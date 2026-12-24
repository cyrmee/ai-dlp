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
    canonical, contains_secret, present_each_of, present_in_body_of, present_in_views_of,
    BodyForms, FormSet, Forms, PresenceKind,
};
use crate::proto;
use crate::pypatterns as pp;
use crate::rebuild::{rebuild_form, rebuild_multipart, scrub, JsonRebuild, Removals, Secrets};
use crate::replace::{encodings, is_binary, is_proto, replace_all, replace_fitting, Counts};
use crate::rules::{
    audit_hits, basic_auth_hits, by_length, cmp_length, encoded_hits_among, fallback_scan, is_code,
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

/// The listed and learned values of a request, made ready to look for. There may be thousands,
/// and they are the same from one request to the next: made once, not for each.
struct Listed {
    /// What it was made of.
    known: Vec<Vec<u8>>,
    /// Each with a number of its own, below their count.
    learned: HashMap<Hit, usize>,
    allow: HashSet<String>,
    /// The values that count, the listed ones first.
    hits: Vec<Hit>,
    /// The same, as `by_length` sorts them.
    sorted: Vec<Hit>,
    /// Their values.
    values: HashSet<Vec<u8>>,
    /// The values, as `present_in_views_of` looks for them.
    views: Arc<Forms>,
    /// Every way they can stand in a body, and which of `hits` each stands for.
    body: BodyForms,
    of_form: HashMap<Vec<u8>, Vec<usize>>,
}

impl Listed {
    fn new(job: &Job, key: &MarkerKey) -> Result<Listed, ScanError> {
        let known_set: HashSet<&[u8]> = job.known.iter().map(Vec::as_slice).collect();
        let mut hits: Vec<Hit> = job
            .known
            .iter()
            .map(|s| ("known-secret".to_string(), s.clone()))
            .collect();
        // A learned value that is a word of the API, or code (which 0.6.0 learned), is not a
        // secret.
        for (r, s) in job.learned.iter() {
            if !known_set.contains(s.as_slice())
                && !api_word(s)
                && !is_code(r, s)?
                && !job.allow.contains(&fingerprint(&key.key, s))
            {
                hits.push((r.clone(), s.clone()));
            }
        }
        let mut learned = HashMap::new();
        for pair in job.learned.iter() {
            let n = learned.len();
            learned.entry(pair.clone()).or_insert(n);
        }
        let mut of_form: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        for (n, (_, value)) in hits.iter().enumerate() {
            for form in encodings(value) {
                of_form.entry(form).or_default().push(n);
            }
        }
        Ok(Listed {
            known: job.known.clone(),
            learned,
            allow: job.allow.clone(),
            sorted: by_length(hits.iter().cloned()),
            values: hits.iter().map(|(_, s)| s.clone()).collect(),
            views: canonical(hits.iter().map(|(_, s)| s.clone()).collect()),
            body: BodyForms::new(of_form.keys().cloned()),
            of_form,
            hits,
        })
    }

    /// Whether these are the job's, in any order: a learned value found again moves to the end.
    /// `last`: the learned list it was last used for.
    fn is_of(&self, job: &Job, last: &Arc<Vec<Hit>>) -> bool {
        if self.known != job.known || self.allow != job.allow {
            return false;
        }
        if Arc::ptr_eq(last, &job.learned) {
            return true;
        }
        let mut seen = vec![false; self.learned.len()];
        job.learned.iter().all(|pair| {
            let n = self.learned.get(pair);
            n.is_some_and(|&n| {
                seen[n] = true;
                true
            })
        }) && seen.iter().all(|&s| s)
    }

    /// Those that are in the job's `body`, in the job's order.
    fn present(&self, job: &Job, body: &[u8], labels: &Labels) -> Result<Vec<Hit>, ScanError> {
        if self.hits.is_empty() {
            return Ok(Vec::new());
        }
        let there = present_in_body_of(body, &self.body, labels)?;
        let there: BTreeSet<usize> = there
            .iter()
            .flat_map(|f| &self.of_form[f])
            .copied()
            .collect();
        let mut there: Vec<Hit> = there.into_iter().map(|n| self.hits[n].clone()).collect();
        if there.len() > 1 {
            let places: HashMap<&Hit, usize> = job.learned.iter().zip(1..).collect();
            // A listed one has no place there: they stay first, in their order.
            there.sort_by_key(|h| places.get(h).copied().unwrap_or(0));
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
        {
            let mut kept = lock();
            if let Some(n) = kept.iter().rposition(|(l, last)| l.is_of(job, last)) {
                let (listed, _) = kept.remove(n);
                kept.push((listed.clone(), job.learned.clone()));
                return Ok(listed);
            }
        }
        let made = Arc::new(Listed::new(job, key)?);
        let mut kept = lock();
        if kept.len() >= Lists::KEPT {
            kept.remove(0);
        }
        kept.push((made.clone(), job.learned.clone()));
        Ok(made)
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
    let present_known = listed.present(job, original, &labels)?;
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
    hits.extend(basic_auth_hits(&texts)?);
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
                    if !named.contains(v.as_slice()) && !listed.values.contains(&v) {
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
    // The lists' values and what was found, by length; and the values only found.
    let with_lists = |hits: &[Hit]| -> (Cow<[Hit]>, FormSet) {
        let known = |h: &&Hit| {
            listed
                .sorted
                .binary_search_by(|l| cmp_length(l, h))
                .is_err()
        };
        let more: Vec<&Hit> = hits.iter().filter(known).collect();
        let all = match more.is_empty() {
            true => Cow::Borrowed(listed.sorted.as_slice()),
            false => {
                let more = more.iter().copied();
                Cow::Owned(by_length(listed.sorted.iter().chain(more).cloned()))
            }
        };
        let values = more.iter().map(|(_, s)| s.clone());
        (all, values.filter(|s| !listed.values.contains(s)).collect())
    };
    let (mut secrets, mut only_found) = with_lists(&hits);

    // 7. Base64 whose decoded text holds any of these: the encoded run itself. (Not in a
    // multipart body's raw view: a part sent as base64 is replaced whole when rebuilt.)
    let multipart = ctype_lower.starts_with(b"multipart/");
    let enc_texts: &[Vec<u8>] = if multipart {
        texts.get(1..).unwrap_or(&[])
    } else {
        &texts
    };
    let mut encoded = Vec::new();
    let among = |decoded: &[u8]| {
        let there = present_each_of(&[decoded], &listed.views, PresenceKind::Decoded, &labels)?;
        let may = |s: &Vec<u8>| there[0].contains(s) || only_found.contains(s);
        Ok(match there[0].is_empty() && only_found.is_empty() {
            true => Vec::new(),
            false => secrets.iter().filter(|(_, s)| may(s)).collect(),
        })
    };
    for h in encoded_hits_among(enc_texts, among)? {
        if !job.allow.contains(&fingerprint(&key.key, &h.1)) {
            encoded.push(h);
        }
    }
    if !encoded.is_empty() {
        hits = by_length(hits.into_iter().chain(encoded.iter().cloned()));
        (secrets, only_found) = with_lists(&hits);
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
        for (rule, sec) in secrets.iter() {
            if rules.contains(rule) {
                continue;
            }
            for v in views {
                if contains_secret(v, sec)? {
                    rules.insert(rule.clone());
                    break;
                }
            }
        }
        if !rules.is_empty() {
            notes.add(format!("removed an image/PDF holding {}", joined(&rules)).as_bytes());
            removals.insert(k, rules);
        }
    }

    let only_found = canonical(only_found);
    let remaining = |b: &[u8], notes: &mut Notes| -> Result<Vec<String>, ScanError> {
        let mut views = Vec::new();
        for t in texts_of(b, ctype, None, notes)? {
            views.push(without_markers(&t, &labels)?);
        }
        let mut there = present_in_views_of(&views, &listed.views, PresenceKind::View, &labels)?;
        there.extend(present_in_views_of(
            &views,
            &only_found,
            PresenceKind::Found,
            &labels,
        )?);
        if there.is_empty() {
            return Ok(Vec::new());
        }
        Ok(secrets
            .iter()
            .filter(|(_, s)| there.contains(s))
            .map(|(r, _)| r.clone())
            .collect())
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
