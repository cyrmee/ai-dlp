//! The whole redaction of one request: `_redact` in core/ai_dlp.py, step for step.
//!
//! The caller has already listed the request's images and PDFs (`Engine.media_of`) and read
//! them (OCR, in Python); their text comes in as `Job::media_text`. Everything else happens
//! here, in Python's order, with Python's notes, and with the marker labels of this request
//! only: they start as the caller's `MARKER_LABELS`, take every rule found at the point
//! Python updates its set, and are returned in the reply.
//!
//! Where Python raises, or where Rust cannot promise Python's answer, `redact` returns a
//! `ScanError` and the proxy scans with Python. The two places where Python itself carries
//! on after an error are mirrored: gitleaks failing (`GitleaksError::Scan`, Python's
//! `ScanError`: the built-in rules instead, with Python's note) and the loose patterns
//! failing (Python's `except Exception`, which only a `Raises` error stands for).

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::checks::id_plausible;
use crate::engine::Redacted;
use crate::extract::{
    is_image_or_pdf, py_lower, py_prefix, readable_runs, texts_of, Notes, ScanError,
};
use crate::gitleaks::{GitleaksError, Runner};
use crate::json::{self, JsonError, Node};
use crate::marker::{fingerprint, is_own_marker, without_markers, Labels, MarkerKey};
use crate::present::find_bytes;
use crate::present::{
    canonical, contains_secret, forms_of, present_each_of, present_in_body_of, present_in_views_of,
    BodyForms, FormSet, Forms, PresenceKind,
};
use crate::proto;
use crate::pypatterns as pp;
use crate::rebuild::{rebuild_form, rebuild_multipart, scrub, JsonRebuild, Removals, Secrets};
use crate::replace::{encodings, is_binary, is_proto, replace_all, replace_fitting, Counts};
use crate::rules::{
    audit_hits, basic_auth_hits, by_length, encoded_hits_among, fallback_scan, is_code,
    password_rules_cached, pii_scan, Hit, API_WORDS,
};

/// How every note about removed content starts: the marker prefix with a space after the
/// colon, so it is not a marker.
const NOTE: &str = concat!("[", "REDACTED", ": ");

/// The bytes of a request body: the caller's own object where it can lend it (a Python
/// `bytes`, never copied), else a copy.
pub type Body = std::sync::Arc<dyn AsRef<[u8]> + Send + Sync>;

/// One request, as `Engine.redact` takes it. Texts are in surrogatepass form.
pub struct Job {
    pub body: Body,
    pub content_type: Vec<u8>,
    /// The listed values (`known`).
    pub known: Vec<Vec<u8>>,
    /// (rule, value) pairs found in earlier requests.
    pub learned: Arc<Vec<(String, Vec<u8>)>>,
    /// Fingerprints of values marked as not secret.
    pub allow: HashSet<String>,
    /// Personal-data rules on, and email domains exempt (`pii`).
    pub pii_enabled: Vec<String>,
    pub email_allow: Vec<String>,
    /// OCR text by the sha256 digest of each image or PDF, in the order `ocr_media` gave it.
    pub media_text: Vec<(Vec<u8>, Vec<u8>)>,
    /// The notes `ocr_media` wrote (they come right after those of `texts_of`).
    pub ocr_notes: Vec<Vec<u8>>,
    /// `Gitleaks.current_config()`: the config file and a stamp that changes with the rules.
    pub gitleaks_config: Option<String>,
    pub config_stamp: String,
    /// `MARKER_LABELS` as the caller has it.
    pub labels: Vec<String>,
}

/// What every request shares: the marker key and setting, and the gitleaks runner (its
/// cache and its limit on parallel runs).
pub struct EngineState {
    pub key: MarkerKey,
    pub gitleaks: Runner,
    pub lists: Lists,
}

/// Values made ready to look for.
struct Part {
    hits: Vec<Hit>,
    /// Which of `hits` have a value, and which can stand in a body as a form that is not the
    /// value itself.
    of_value: HashMap<Vec<u8>, Vec<usize>>,
    of_form: HashMap<Vec<u8>, Vec<usize>>,
    /// The values, as `present_in_views_of` looks for them, and every form of them.
    views: Arc<Forms>,
    body: BodyForms,
}

impl Part {
    /// `lasting`: it stays while the lists change ([`Base`]).
    fn new(hits: Vec<Hit>, lasting: bool) -> Part {
        let mut of_value: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        let mut of_form: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        let mut forms = FormSet::new();
        for (n, (_, value)) in hits.iter().enumerate() {
            of_value.entry(value.clone()).or_default().push(n);
            for form in encodings(value) {
                if form != *value {
                    of_form.entry(form.clone()).or_default().push(n);
                }
                forms.insert(form);
            }
        }
        let values: FormSet = of_value.keys().cloned().collect();
        let (views, body) = match lasting {
            true => {
                let views = forms_of(values);
                let body = BodyForms::lasting(forms, &views);
                (views, body)
            }
            false => (canonical(values), BodyForms::new(forms)),
        };
        Part {
            hits,
            of_value,
            of_form,
            views,
            body,
        }
    }

    fn with_value(&self, value: &[u8]) -> &[usize] {
        self.of_value.get(value).map_or(&[], Vec::as_slice)
    }

    fn place_of(&self, pair: &Hit) -> Option<usize> {
        let mut same = self.with_value(&pair.1).iter();
        same.find(|&&n| self.hits[n].0 == pair.0).copied()
    }

    /// Which of `hits` stand in a body that holds `forms`.
    fn of_forms<'a>(&'a self, forms: &'a FormSet) -> impl Iterator<Item = usize> + 'a {
        let other = |f: &Vec<u8>| self.of_form.get(f).map_or(&[][..], Vec::as_slice);
        let both = move |f: &'a Vec<u8>| self.with_value(f).iter().chain(other(f)).copied();
        forms.iter().flat_map(both)
    }
}

/// The lists as they were when this was made. There may be thousands of values, and they change
/// by one at a time: the changes are kept apart ([`Listed`]) until there are many.
struct Base {
    known: Vec<Vec<u8>>,
    allow: HashSet<String>,
    /// The listed values first (`known.len()` of them), then the learned ones.
    part: Part,
    /// Learned, but no secret or allowed.
    skipped: HashSet<Hit>,
}

/// The most changes kept apart.
const CHANGES_MAX: usize = 256;

impl Base {
    fn is_for(&self, job: &Job) -> bool {
        self.known == job.known && self.allow == job.allow
    }

    fn new(job: &Job, key: &MarkerKey) -> Result<Base, ScanError> {
        let listed = |s: &Vec<u8>| ("known-secret".to_string(), s.clone());
        let mut hits: Vec<Hit> = job.known.iter().map(listed).collect();
        let known: HashSet<&[u8]> = job.known.iter().map(Vec::as_slice).collect();
        let mut skipped = HashSet::new();
        for pair in job.learned.iter() {
            match !known.contains(pair.1.as_slice()) && counts_as_secret(pair, job, key)? {
                true => hits.push(pair.clone()),
                false => drop(skipped.insert(pair.clone())),
            }
        }
        Ok(Base {
            known: job.known.clone(),
            allow: job.allow.clone(),
            part: Part::new(hits, true),
            skipped,
        })
    }

    /// Whether `other` is this list later on, not another account's: it has half of the learned
    /// values, at least.
    fn grew_into(&self, other: &Base) -> bool {
        let learned = &self.part.hits[self.known.len()..];
        let there = learned.iter().filter(|p| other.part.place_of(p).is_some());
        2 * there.count() >= learned.len()
    }

    /// What of the job's learned values is not here, and which places here are not in the job's.
    /// None when that is too much.
    fn changes(&self, job: &Job) -> Option<(Vec<Hit>, HashSet<usize>)> {
        let listed = self.known.len();
        let mut there = vec![false; self.part.hits.len()];
        there[..listed].fill(true);
        let mut new: Vec<Hit> = Vec::new();
        for pair in job.learned.iter() {
            match self.part.place_of(pair) {
                Some(n) => there[n] = true,
                None if self.skipped.contains(pair) => {}
                None if new.len() == CHANGES_MAX => return None,
                None => new.push(pair.clone()),
            }
        }
        let places = there.iter().enumerate();
        let gone: HashSet<usize> = places
            .filter(|(_, there)| !**there)
            .map(|(n, _)| n)
            .collect();
        (gone.len() <= CHANGES_MAX).then_some((new, gone))
    }
}

/// A learned value that is a word of the API, or code (which 0.6.0 learned), or allowed, is not a
/// secret.
fn counts_as_secret(pair: &Hit, job: &Job, key: &MarkerKey) -> Result<bool, ScanError> {
    let (rule, value) = pair;
    Ok(!api_word(value)
        && !is_code(rule, value)?
        && !job.allow.contains(&fingerprint(&key.key, value)))
}

/// The listed and learned values of a request, made ready to look for: once, not for each
/// request, and a new value without the others being made ready again.
struct Listed {
    base: Arc<Base>,
    /// Learned since: all of them, and those that count.
    changed: (Vec<Hit>, HashSet<usize>),
    new: Part,
}

impl Listed {
    fn new(
        base: Arc<Base>,
        changed: (Vec<Hit>, HashSet<usize>),
        job: &Job,
        key: &MarkerKey,
    ) -> Result<Listed, ScanError> {
        let mut hits: Vec<Hit> = Vec::new();
        for pair in &changed.0 {
            let listed = base.part.with_value(&pair.1).iter();
            let mut listed = listed.filter(|&&n| n < base.known.len());
            if listed.next().is_none() && counts_as_secret(pair, job, key)? && !hits.contains(pair)
            {
                hits.push(pair.clone());
            }
        }
        Ok(Listed {
            base,
            changed,
            new: Part::new(hits, false),
        })
    }

    /// The places in the base of those that are still on the lists.
    fn still<'a>(
        &'a self,
        places: impl Iterator<Item = usize> + 'a,
    ) -> impl Iterator<Item = usize> + 'a {
        places.filter(|n| !self.changed.1.contains(n))
    }

    fn is_empty(&self) -> bool {
        self.new.hits.is_empty() && self.base.part.hits.len() == self.changed.1.len()
    }

    /// The values' hits, with the listed ones first.
    fn with_value<'a>(&'a self, value: &'a [u8]) -> impl Iterator<Item = &'a Hit> + 'a {
        let base = self.still(self.base.part.with_value(value).iter().copied());
        let new = self.new.with_value(value).iter();
        base.map(|n| &self.base.part.hits[n])
            .chain(new.map(|&n| &self.new.hits[n]))
    }

    fn has_value(&self, value: &[u8]) -> bool {
        self.with_value(value).next().is_some()
    }

    fn all(&self) -> impl Iterator<Item = &Hit> {
        let base = self.still(0..self.base.part.hits.len());
        base.map(|n| &self.base.part.hits[n]).chain(&self.new.hits)
    }

    /// Those that are in the job's `body`, in the job's order.
    fn present(&self, job: &Job, body: &[u8]) -> Result<Vec<Hit>, ScanError> {
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let (base, new) = (&self.base.part, &self.new);
        let old = present_in_body_of(body, &base.body, PresenceKind::Listed)?;
        let old: BTreeSet<usize> = self.still(base.of_forms(&old)).collect();
        let mut there: Vec<Hit> = old.into_iter().map(|n| base.hits[n].clone()).collect();
        if !new.hits.is_empty() {
            let kind = PresenceKind::NewListed;
            let forms = present_in_body_of(body, &new.body, kind)?;
            let new_ones: BTreeSet<usize> = new.of_forms(&forms).collect();
            there.extend(new_ones.into_iter().map(|n| new.hits[n].clone()));
        }
        if there.len() > 1 {
            // A listed one has no place there: they stay first, in their order.
            let found: HashSet<&Hit> = there.iter().collect();
            let places = job.learned.iter().zip(1usize..);
            let places: HashMap<Hit, usize> = places
                .filter(|(pair, _)| found.contains(pair))
                .map(|(pair, n)| (pair.clone(), n))
                .collect();
            there.sort_by_key(|h| places.get(h).copied().unwrap_or(0));
        }
        Ok(there)
    }

    /// The values that are in any of `views` (`base`, `new`: what the answers are kept under).
    fn in_views(&self, views: &[impl AsRef<[u8]>], labels: &Labels) -> Result<FormSet, ScanError> {
        let (old, new) = (&self.base.part.views, &self.new.views);
        let mut there = present_in_views_of(views, old, PresenceKind::View, labels)?;
        there.extend(present_in_views_of(
            views,
            new,
            PresenceKind::NewView,
            labels,
        )?);
        Ok(there)
    }

    /// The values that stand in `text`, as they are.
    fn within(&self, text: &[u8]) -> Result<FormSet, ScanError> {
        let (old, new) = (&self.base.part.views, &self.new.views);
        let mut there = FormSet::new();
        for (forms, kind) in [
            (old, PresenceKind::Decoded),
            (new, PresenceKind::NewDecoded),
        ] {
            let found = present_each_of(&[text], forms, kind)?;
            there.extend(found[0].iter().cloned());
        }
        Ok(there)
    }
}

/// The [`Listed`] of the last requests, the last used at the end: one for each account at work.
/// Each with the learned list it was last used for.
#[derive(Default)]
pub struct Lists(Mutex<Vec<ListedFor>>);

type ListedFor = (Arc<Listed>, Arc<Vec<Hit>>);

impl Lists {
    const KEPT: usize = 4;

    fn of(&self, job: &Job, key: &MarkerKey) -> Result<Arc<Listed>, ScanError> {
        let lock = || self.0.lock().unwrap_or_else(|e| e.into_inner());
        let kept: Vec<ListedFor> = {
            let mut kept = lock();
            let same =
                |(l, last): &ListedFor| Arc::ptr_eq(last, &job.learned) && l.base.is_for(job);
            if let Some(n) = kept.iter().rposition(same) {
                kept[n..].rotate_left(1);
                return Ok(kept.last().expect("just found").0.clone());
            }
            kept.iter()
                .filter(|(l, _)| l.base.is_for(job))
                .cloned()
                .collect()
        };
        // The one with the fewest changes: another account's has many.
        let near = kept.iter().rev().filter_map(|(old, _)| {
            let changed = old.base.changes(job)?;
            Some((changed.0.len() + changed.1.len(), old, changed))
        });
        let (old, listed) = match near.min_by_key(|(n, ..)| *n) {
            Some((_, old, changed)) if changed == old.changed => (Some(old), old.clone()),
            Some((_, old, changed)) => {
                let made = Listed::new(old.base.clone(), changed, job, key)?;
                (Some(old), Arc::new(made))
            }
            None => {
                let base = Arc::new(Base::new(job, key)?);
                let made = Listed::new(base, Default::default(), job, key)?;
                (None, Arc::new(made))
            }
        };
        let mut kept = lock();
        // In place of the one it was made from: an older state of the same list. A new base is in
        // place of the ones of older lists.
        match old {
            Some(old) => kept.retain(|(l, _)| !Arc::ptr_eq(&l.base, &old.base)),
            None => {
                kept.retain(|(l, _)| l.base.is_for(job) && !l.base.grew_into(&listed.base));
                if kept.len() >= Lists::KEPT {
                    kept.remove(0);
                }
            }
        }
        kept.push((listed.clone(), job.learned.clone()));
        Ok(listed)
    }

    pub fn clear(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// The sha256 digest of an image or PDF: its key in `Job::media_text` (0.6.0's
/// `hashlib.sha256(raw).digest()`), for a caller that reads their OCR text.
pub fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn joined<'a>(rules: impl IntoIterator<Item = &'a String>) -> String {
    rules
        .into_iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn api_word(value: &[u8]) -> bool {
    API_WORDS.iter().any(|w| w.as_bytes() == value)
}

fn str_in(list: &[&str], s: &str) -> bool {
    list.contains(&s)
}

/// `json.loads(body)` (pairs kept), None where Python raises ValueError; nesting too deep
/// to parse is an error (Python's RecursionError).
fn parse_json(body: &[u8]) -> Result<Option<Node>, ScanError> {
    match json::parse(body) {
        Ok(n) => Ok(Some(n)),
        Err(JsonError::NotJson) => Ok(None),
        Err(JsonError::TooDeep) => Err(ScanError::refused("JSON nested deeper than MAX_DEPTH")),
    }
}

/// `_valid_json(body)`.
fn valid_json(body: &[u8]) -> Result<bool, ScanError> {
    match json::is_valid(body) {
        Ok(v) => Ok(v),
        Err(_) => Err(ScanError::refused("JSON nested deeper than MAX_DEPTH")),
    }
}

/// Whether `audit_texts(body, ctype)` calls `texts_of(body, ctype)` (whose notes then go to
/// the request's notes a second time): a body that is not JSON nor a form, and is multipart
/// or not UTF-8.
fn audit_reads_texts_of(body: &[u8], ctype_lower: &[u8], is_json: bool) -> bool {
    !is_json
        && !find_bytes(ctype_lower, b"x-www-form-urlencoded")
        && (ctype_lower.starts_with(b"multipart/") || std::str::from_utf8(body).is_err())
}

/// `redact(body, known, gitleaks, content_type, ocr, notes, learned, allow, found, loose, pii)`.
pub fn redact(job: &Job, eng: &EngineState) -> Result<Redacted, ScanError> {
    let body: &[u8] = (*job.body).as_ref();
    let ctype = job.content_type.as_slice();
    // A protobuf message is scanned field by field: its tags and lengths are no part of any
    // text, and stay as they are.
    if is_proto(ctype) {
        if let Some(contents) = proto::contents(body) {
            let mut done = redact_body(job, eng, &contents)?;
            if done.cleaned.len() != body.len() {
                return Ok(done); // removed whole
            }
            done.cleaned = proto::restore(body, &contents, done.cleaned);
            // Never sent: a listed value that lies across fields.
            let mut left = false;
            for value in &job.known {
                left = left || contains_secret(&done.cleaned, value)?;
            }
            if !left {
                return Ok(done);
            }
        }
    }
    redact_body(job, eng, body)
}

fn redact_body(job: &Job, eng: &EngineState, original: &[u8]) -> Result<Redacted, ScanError> {
    let key = &eng.key;
    let ctype = job.content_type.as_slice();
    let ctype_lower = py_lower(ctype);
    // A binary message (protobuf, say) keeps its length: masks, not markers.
    let replace_all = match is_binary(original, &ctype_lower) {
        true => replace_fitting,
        false => replace_all,
    };
    let labels = Labels::new(job.labels.iter().cloned());
    let mut notes = Notes::new();
    let mut log: Vec<String> = Vec::new();
    let mut counts = Counts::new();

    // 1. Listed and learned values: which of them are in the body at all.
    let listed = eng.lists.of(job, key)?;
    let present_known = listed.present(job, original)?;
    let body: Cow<[u8]> = if present_known.is_empty() {
        Cow::Borrowed(original)
    } else {
        Cow::Owned(replace_all(
            original,
            &present_known,
            &mut counts,
            &labels,
            key,
        )?)
    };

    // 2. The texts of the request, and its images and PDFs.
    let mut media: Vec<Vec<u8>> = Vec::new();
    let texts = texts_of(original, ctype, Some(&mut media), &mut notes)?;
    let texts_notes: Vec<Vec<u8>> = notes.calls().to_vec();

    // 3. Their OCR text, read by the caller (its notes come right after those of texts_of).
    for n in &job.ocr_notes {
        notes.add_stored(n);
    }
    let media_text: HashMap<&[u8], &[u8]> = job
        .media_text
        .iter()
        .map(|(k, t)| (k.as_slice(), t.as_slice()))
        .collect();
    let mut readable: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    for raw in &media {
        let k = digest(raw);
        if !readable.iter().any(|(r, _)| *r == k) {
            readable.push((k, readable_runs(raw)?));
        }
    }
    // The texts and the OCR texts, the texts moved in, not copied (a request's texts are
    // about as big as its body).
    let n_texts = texts.len();
    let mut scanned: Vec<Vec<u8>> = texts;
    scanned.extend(job.media_text.iter().map(|(_, t)| t.clone()));
    let texts: &[Vec<u8>] = &scanned[..n_texts];

    // 4. gitleaks; when it fails (Python's ScanError), the built-in rules.
    let mut hits: BTreeSet<Hit> = BTreeSet::new();
    if !scanned.is_empty() {
        let mut built_in = None;
        match eng.gitleaks.scan(
            &scanned,
            job.gitleaks_config.as_deref().map(Path::new),
            &job.config_stamp,
            original.len() < crate::SMALL_BODY,
        ) {
            Ok(found) => {
                hits.extend(found.hits);
                // A finding that stands nowhere in the texts: what it is about may still be
                // there, so the built-in rules scan too. All that was found stays.
                if let Some(rule) = found.lost.first() {
                    built_in = Some(format!(
                        "gitleaks finding '{rule}' could not be located (encoded secret?)"
                    ));
                }
            }
            Err(GitleaksError::Scan(msg)) => built_in = Some(msg),
            Err(GitleaksError::Other(msg)) => return Err(ScanError::refused(msg)),
        }
        if let Some(msg) = built_in {
            log.push(format!(
                "ai-dlp: gitleaks failed ({msg}); using the built-in rules"
            ));
            let short = String::from_utf8_lossy(py_prefix(msg.as_bytes(), 80)).into_owned();
            notes.add(
                format!("scanned with ai-dlp's built-in rules (gitleaks failed: {short})")
                    .as_bytes(),
            );
            hits.extend(fallback_scan(&scanned, &[])?);
        }
    }

    // 5. ai-dlp's own password rules, personal data, base64 credentials, loose patterns.
    hits.extend(password_rules_cached(&scanned)?);
    let enabled: Vec<&str> = job.pii_enabled.iter().map(String::as_str).collect();
    let email_allow: Vec<&str> = job.email_allow.iter().map(String::as_str).collect();
    hits.extend(pii_scan(&scanned, &enabled, &email_allow)?);
    hits.extend(basic_auth_hits(texts)?);
    let mut loose_hints: HashMap<Hit, Vec<u8>> = HashMap::new();
    let is_json = valid_json(original)?;
    {
        if audit_reads_texts_of(original, &ctype_lower, is_json) {
            for n in &texts_notes {
                notes.add(n);
            }
        }
        let named: HashSet<&[u8]> = hits.iter().map(|(_, s)| s.as_slice()).collect();
        match audit_hits(original, ctype) {
            Ok(found) => {
                for ((r, v), hint) in found {
                    if !named.contains(v.as_slice()) && !listed.has_value(&v) {
                        loose_hints.entry((r, v)).or_insert(hint);
                    }
                }
            }
            // Python's `except Exception`: only an error Python itself raises.
            Err(e) if e.is_raise() => {
                log.push(format!("ai-dlp: loose patterns failed ({})", e.message));
                let short =
                    String::from_utf8_lossy(py_prefix(e.message.as_bytes(), 80)).into_owned();
                notes.add(format!("loose patterns failed: {short}").as_bytes());
            }
            Err(e) => return Err(e),
        }
        hits.extend(loose_hints.keys().cloned());
    }

    // 6. Code and placeholders, words of the API, ai-dlp's own markers, Fayda check digits, personal data that is
    // a Fayda number, allowed values.
    hits.retain(|(_, s)| !api_word(s));
    let mut kept = BTreeSet::new();
    for h in hits {
        if !is_code(&h.0, &h.1)? {
            kept.insert(h);
        }
    }
    let hits = kept;
    for (r, _) in &hits {
        labels.insert(r);
    }
    let mut kept = BTreeSet::new();
    for h in hits {
        if !is_own_marker(&h.1, &labels)? {
            kept.insert(h);
        }
    }
    let mut hits = BTreeSet::new();
    for (r, s) in kept {
        if !str_in(pp::CHECKSUM_RULES, &r) || id_plausible(&s, &scanned)? {
            hits.insert((r, s));
        }
    }
    let fayda: HashSet<Vec<u8>> = hits
        .iter()
        .filter(|(r, _)| str_in(pp::CHECKSUM_RULES, r) || r == "fayda-regid")
        .map(|(_, s)| s.clone())
        .collect();
    hits.retain(|(r, s)| !(str_in(pp::PII_RULES, r) && fayda.contains(s)));
    if !job.allow.is_empty() {
        hits.retain(|(_, s)| !job.allow.contains(&fingerprint(&key.key, s)));
    }
    let loose: Vec<(String, Vec<u8>, Vec<u8>)> = hits
        .iter()
        .filter_map(|h| {
            loose_hints
                .get(h)
                .map(|hint| (h.0.clone(), h.1.clone(), hint.clone()))
        })
        .collect();
    let mut hits: Vec<Hit> = by_length(hits);
    // Of the lists' values and the found ones, those that are in `there`, by length.
    let among = |there: &FormSet, hits: &[Hit]| -> Vec<Hit> {
        let on_lists = there.iter().flat_map(|v| listed.with_value(v)).cloned();
        let found = hits.iter().filter(|(_, s)| there.contains(s)).cloned();
        by_length(on_lists.chain(found))
    };
    // The values that were only found.
    let only_found = |hits: &[Hit]| -> FormSet {
        let values = hits.iter().map(|(_, s)| s);
        values.filter(|s| !listed.has_value(s)).cloned().collect()
    };
    let mut new_ones = only_found(&hits);

    // 7. Base64 whose decoded text holds any of these: the encoded run itself. (Not in a
    // multipart body's raw view: a part sent as base64 is replaced whole when rebuilt.)
    let multipart = ctype_lower.starts_with(b"multipart/");
    let enc_texts: &[Vec<u8>] = if multipart {
        texts.get(1..).unwrap_or(&[])
    } else {
        texts
    };
    let mut encoded = Vec::new();
    let may_be_in = |decoded: &[u8]| {
        let mut there = listed.within(decoded)?;
        there.extend(new_ones.iter().cloned());
        Ok(among(&there, &hits))
    };
    for h in encoded_hits_among(enc_texts, may_be_in)? {
        if !job.allow.contains(&fingerprint(&key.key, &h.1)) {
            encoded.push(h);
        }
    }
    if !encoded.is_empty() {
        hits = by_length(hits.into_iter().chain(encoded.iter().cloned()));
        new_ones = only_found(&hits);
    }
    let found = by_length(hits.iter().cloned().chain(present_known.iter().cloned()));

    // 8. Images and PDFs holding a secret are removed (replaced by a note). Python goes
    // through a set of digests; here the order is the media's, then the OCR texts'.
    let mut removals = Removals::new();
    let mut keys: Vec<Vec<u8>> = readable.iter().map(|(k, _)| k.to_vec()).collect();
    for (k, _) in &job.media_text {
        if !keys.contains(k) {
            keys.push(k.clone());
        }
    }
    for k in keys {
        let views: [&[u8]; 2] = [
            media_text.get(k.as_slice()).copied().unwrap_or(b""),
            readable
                .iter()
                .find(|(r, _)| r[..] == k[..])
                .map_or(&b""[..], |(_, t)| t.as_slice()),
        ];
        let mut rules = BTreeSet::new();
        for v in views {
            let mut there = listed.within(v)?;
            there.extend(new_ones.iter().filter(|s| find_bytes(v, s)).cloned());
            for (rule, sec) in among(&there, &hits) {
                if !rules.contains(&rule) && contains_secret(v, &sec)? {
                    rules.insert(rule);
                }
            }
        }
        if !rules.is_empty() {
            notes.add(format!("removed an image/PDF holding {}", joined(&rules)).as_bytes());
            removals.insert(k, rules);
        }
    }

    let only_found = canonical(new_ones);
    let remaining = |b: &[u8], notes: &mut Notes| -> Result<Vec<String>, ScanError> {
        let mut views = Vec::new();
        for t in texts_of(b, ctype, None, notes)? {
            views.push(without_markers(&t, &labels)?);
        }
        let mut there = listed.in_views(&views, &labels)?;
        there.extend(present_in_views_of(
            &views,
            &only_found,
            PresenceKind::Found,
            &labels,
        )?);
        if there.is_empty() {
            return Ok(Vec::new());
        }
        let there = among(&there, &hits).into_iter();
        Ok(there.map(|(rule, _)| rule).collect())
    };
    let reply = |cleaned: Vec<u8>, counts: Counts, notes: Notes, log: Vec<String>| Redacted {
        cleaned,
        counts,
        notes: notes.into_items(),
        found: found.clone(),
        loose: loose.clone(),
        labels: labels.snapshot().into_iter().collect(),
        log,
    };

    // The texts are done with: what follows reads the body again (memory: a request's texts
    // are about as big as its body).
    drop(scanned);

    // 9. Fast path: replace in place (keeps the request byte for byte otherwise).
    if removals.is_empty() {
        let fast = replace_all(&body, &hits, &mut counts, &labels, key)?;
        drop(body);
        if (!is_json || valid_json(&fast)?) && remaining(&fast, &mut notes)?.is_empty() {
            return Ok(reply(fast, counts, notes, log));
        }
    }

    // Otherwise rebuild the request from its decoded form, so nothing is left behind.
    let mut counts = Counts::new();
    let secrets = by_length(listed.all().chain(&hits).cloned());
    let marked = Secrets::new(&secrets, key)?;
    let mut rebuilt = if let Some(doc) = if is_json { parse_json(original)? } else { None } {
        let doc = JsonRebuild {
            secrets: &marked,
            removals: &removals,
            counts: &mut counts,
        }
        .rebuild(&doc)?;
        json::write(&doc)
    } else if find_bytes(&ctype_lower, b"x-www-form-urlencoded") {
        rebuild_form(original, &marked, &mut counts)?
    } else if ctype_lower.starts_with(b"multipart/") {
        let parts = rebuild_multipart(original, ctype, &marked, &removals, &mut counts)?;
        replace_all(&parts, &secrets, &mut counts, &labels, key)?
    } else if !removals.is_empty() && is_image_or_pdf(&original[..original.len().min(16)]) {
        let rules: BTreeSet<String> = removals.values().flatten().cloned().collect();
        for r in &rules {
            *counts.entry(r.clone()).or_insert(0) += 1;
        }
        format!(
            "{NOTE}file removed by ai-dlp, it contained {}]",
            joined(&rules)
        )
        .into_bytes()
    } else {
        replace_all(original, &secrets, &mut counts, &labels, key)?
    };
    let left = remaining(&rebuilt, &mut notes)?;
    if !left.is_empty() {
        // Last resort, never forwarding a secret that was found: every value still holding
        // one is replaced by a removal note (for a non-JSON body, the whole body).
        let rules: BTreeSet<String> = left.into_iter().collect();
        let note = format!(
            "{NOTE}content removed by ai-dlp, it contained {}]",
            joined(&rules)
        );
        let left_secrets: Vec<Hit> = secrets
            .iter()
            .filter(|(r, _)| rules.contains(r))
            .cloned()
            .collect();
        log.push(format!(
            "ai-dlp: could not redact {} in place; removed the content holding it",
            joined(&rules)
        ));
        notes.add(
            format!(
                "removed content holding {} (it could not be redacted in place)",
                joined(&rules)
            )
            .as_bytes(),
        );
        if let Some(doc) = parse_json(&rebuilt)? {
            rebuilt = json::write(&scrub(
                &doc.collapse_dups(),
                &left_secrets,
                note.as_bytes(),
            )?);
        }
        if !valid_json(&rebuilt)? || !remaining(&rebuilt, &mut notes)?.is_empty() {
            rebuilt = note.into_bytes();
        }
        for r in &rules {
            *counts.entry(r.clone()).or_insert(0) += 1;
        }
    }
    Ok(reply(rebuilt, counts, notes, log))
}
