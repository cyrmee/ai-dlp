//! What scans a body when the engine does not: 0.6.0's last resort, and the declined path.
//!
//! - [`last_resort`] is 0.6.0's `_fallback_redact` (core/ai_dlp.py): the listed values and
//!   the built-in rules (`fallback_scan`, `pii_scan` with the default personal-data rules)
//!   over the body read as text, replaced wherever they appear (`replace_all`). It is what
//!   an engine failure, a panic, a scan past the deadline, a hung engine and a body the
//!   crash guard remembers get. 0.6.0 used it only after its Python engine failed too.
//! - [`every_view`] is for a body the engine declines (very deep JSON or multipart, a
//!   Content-Type outside its grammar, a lone surrogate next to U+10F800-U+10FFFF, too many
//!   listed values for its matcher). 0.6.0 scanned those with its Python engine; here every
//!   readable view of the body is scanned with all the rules (gitleaks, the built-in and
//!   password rules, personal data, base64 credentials, the loose patterns, listed and
//!   learned values), every finding is replaced wherever it appears, and the result is
//!   checked: if any finding is still readable in any view of it, the whole body is
//!   replaced by the removal note.
//!
//! Both work on views made safe for the regex engine: a character in U+10F800-U+10FFFF
//! becomes U+FFFD in a view (never in the body), as the engine's regex mapping of lone
//! surrogates uses that range. A value holding such a character is not found then, and
//! nothing a rule finds ever does. And both replace the values in batches when the engine's
//! value matcher would be too large for all of them at once.

use aidlp_scan::extract::{ScanError, decoded_pairs, readable_runs};
use aidlp_scan::gitleaks::{GitleaksError, Runner};
use aidlp_scan::marker::{Labels, MarkerKey, fingerprint, is_own_marker, without_markers};
use aidlp_scan::pypatterns as pp;
use aidlp_scan::replace::{Counts, is_binary, replace_all, replace_fitting};
use aidlp_scan::rules::{self, Hit};
use aidlp_scan::text::{decode_surrogateescape, py_len, unquote_plus};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

/// The body that replaces one nothing could scan (0.6.0's `_fallback_redact`).
pub(crate) const UNSCANNABLE: &[u8] =
    b"[REDACTED: request content removed by ai-dlp, it could not be scanned]";

/// Values per `replace_all` (and presence check) when all of them at once are too many for
/// the engine's value matcher.
const BATCH: usize = 256;

/// `_fallback_redact(body, known)` without its except: the redacted body and its counts.
/// The account's `learned` values (filtered as the engine filters them) are replaced too,
/// with their rules: the last resort stands in for 0.6.0's Python engine, which gets them.
pub(crate) fn last_resort(
    body: &[u8],
    known: &[Vec<u8>],
    learned: &[(String, Vec<u8>)],
    key: &MarkerKey,
    labels: &Labels,
) -> Result<(Vec<u8>, Counts), ScanError> {
    let texts = vec![safe(&decode_surrogateescape(body))];
    let mut secrets: Vec<Hit> = known
        .iter()
        .map(|s| ("known-secret".to_string(), s.clone()))
        .collect();
    secrets.extend(learned.iter().cloned());
    secrets.extend(rules::fallback_scan(&texts, &[])?);
    secrets.extend(rules::pii_scan(&texts, pp::PII_DEFAULT, &[])?);
    let mut counts = Counts::new();
    let cleaned = replace_batched(body, &secrets, &mut counts, labels, key)?;
    Ok((cleaned, counts))
}

/// What a declined body's scan needs: the request's settings, as the engine gets them.
pub(crate) struct Settings<'a> {
    pub known: &'a [Vec<u8>],
    pub learned: &'a [(String, Vec<u8>)],
    pub allow: &'a HashSet<String>,
    pub pii_enabled: &'a [String],
    pub email_allow: &'a [String],
    pub gitleaks: &'a Runner,
    pub gitleaks_config: Option<&'a str>,
    pub config_stamp: &'a str,
    pub key: &'a MarkerKey,
    pub labels: &'a Labels,
    /// The images and PDFs found in the body's readable forms ([`media_blobs`]) with their
    /// OCR text: the text is scanned with the rest, and a file whose text holds a secret is
    /// removed wherever it appears, as 0.6.0's Python engine removes it.
    pub media: &'a [BlobText],
}

/// An image or PDF of a declined body and its OCR text.
pub(crate) type BlobText = (Blob, crate::ocr::Text);

/// A declined body, scanned.
pub(crate) struct Swept {
    pub cleaned: Vec<u8>,
    pub counts: Counts,
    /// A finding was still readable after the replacements: the body is the removal note.
    pub removed: bool,
    /// What failed in the scan, for the request's one note (gitleaks, the loose patterns).
    pub failures: Vec<String>,
    /// (rule, value): what the body held, as 0.6.0's `found` (rule findings and the listed
    /// and learned values present), for learning and the reveal vault.
    pub found: Vec<Hit>,
    /// Lines for proxy.log.
    pub log: Vec<String>,
}

/// Every readable view of a declined body, scanned with all the rules (the module's doc).
pub(crate) fn every_view(body: &[u8], s: &Settings) -> Result<Swept, ScanError> {
    let mut views = views_of(body)?;
    // The OCR text of its images and PDFs: scanned as views.
    for (_, text) in s.media {
        let text = safe(text);
        if !text.is_empty() && !views.contains(&text) {
            views.push(text);
        }
    }
    let mut failures = Vec::new();
    let mut log = Vec::new();
    let mut hits: BTreeSet<Hit> = BTreeSet::new();
    // gitleaks; when it fails, the built-in rules stand in (they run anyway, below).
    match s.gitleaks.scan(
        &views,
        s.gitleaks_config.map(Path::new),
        s.config_stamp,
        body.len() < aidlp_scan::SMALL_BODY,
    ) {
        Ok(found) => {
            hits.extend(found.hits);
            for rule in found.lost {
                failures.push(format!(
                    "a gitleaks finding ('{rule}') could not be located, the built-in rules ran too"
                ));
            }
        }
        Err(GitleaksError::Scan(msg) | GitleaksError::Other(msg)) => {
            log.push(format!(
                "ai-dlp: gitleaks failed ({msg}); using the built-in rules"
            ));
            let short: String = msg.chars().take(80).collect();
            failures.push(format!(
                "gitleaks failed ({short}), the built-in rules stood in"
            ));
        }
    }
    hits.extend(rules::fallback_scan(&views, &[])?);
    hits.extend(rules::password_rules_cached(&views)?);
    let enabled: Vec<&str> = s.pii_enabled.iter().map(String::as_str).collect();
    let email_allow: Vec<&str> = s.email_allow.iter().map(String::as_str).collect();
    hits.extend(rules::pii_scan(&views, &enabled, &email_allow)?);
    hits.extend(rules::basic_auth_hits(&views)?);
    for view in &views {
        match rules::loose::audit_text(view) {
            Ok(found) => {
                hits.extend(found.into_iter().map(|f| (f.rule.to_string(), f.value)));
            }
            Err(e) if e.is_raise() => {
                log.push(format!("ai-dlp: loose patterns failed ({})", e.message));
                let short: String = e.message.chars().take(80).collect();
                failures.push(format!("the loose patterns failed ({short})"));
            }
            Err(e) => return Err(e),
        }
    }

    // As the engine filters them: code and placeholders, words of the API, ai-dlp's own markers, Fayda numbers
    // whose check digit is wrong and that are not labelled, personal data that is a Fayda
    // number, allowed values.
    let api_word = |v: &[u8]| rules::API_WORDS.iter().any(|w| w.as_bytes() == v);
    hits.retain(|(_, v)| !api_word(v));
    for (rule, _) in &hits {
        s.labels.insert(rule);
    }
    let mut kept = BTreeSet::new();
    for (rule, value) in hits {
        if rules::is_code(&rule, &value)? || is_own_marker(&value, s.labels)? {
            continue;
        }
        if pp::CHECKSUM_RULES.contains(&rule.as_str())
            && !aidlp_scan::checks::id_plausible(&value, &views)?
        {
            continue;
        }
        kept.insert((rule, value));
    }
    let fayda: HashSet<Vec<u8>> = kept
        .iter()
        .filter(|(r, _)| pp::CHECKSUM_RULES.contains(&r.as_str()) || r == "fayda-regid")
        .map(|(_, v)| v.clone())
        .collect();
    kept.retain(|(r, v)| !(pp::PII_RULES.contains(&r.as_str()) && fayda.contains(v)));
    kept.retain(|(_, v)| !s.allow.contains(&fingerprint(&s.key.key, v)));

    // The listed and learned values that are in the body.
    let known_set: HashSet<&[u8]> = s.known.iter().map(Vec::as_slice).collect();
    let mut listed: Vec<Hit> = s
        .known
        .iter()
        .map(|v| ("known-secret".to_string(), v.clone()))
        .collect();
    for (rule, value) in s.learned {
        if !known_set.contains(value.as_slice())
            && !api_word(value)
            && !rules::is_code(rule, value)?
            && !s.allow.contains(&fingerprint(&s.key.key, value))
        {
            listed.push((rule.clone(), value.clone()));
        }
    }
    let mut haystacks = views.clone();
    haystacks.push(body.to_vec());
    let there = present(
        &haystacks,
        listed.iter().map(|(_, v)| v.as_slice()),
        s.labels,
    )?;
    listed.retain(|(_, v)| there.contains(v.as_slice()));

    let mut secrets = longest_first(listed.into_iter().chain(kept));
    // Base64 runs whose decoded text holds one of them: the run itself.
    let encoded: Vec<Hit> = rules::encoded_hits(&views, &secrets)?
        .into_iter()
        .filter(|(_, v)| !s.allow.contains(&fingerprint(&s.key.key, v)))
        .collect();
    if !encoded.is_empty() {
        secrets = longest_first(secrets.into_iter().chain(encoded));
    }

    let mut counts = Counts::new();
    let mut cleaned = replace_batched(body, &secrets, &mut counts, s.labels, s.key)?;
    // An image or PDF whose OCR text holds a secret: each form of it in the body replaced by
    // 0.6.0's note (`_rebuild_json`'s), counted under its rules.
    let mut gone = Vec::new();
    for (blob, text) in s.media {
        let there = present(
            std::slice::from_ref(&safe(text)),
            secrets.iter().map(|(_, v)| v.as_slice()),
            s.labels,
        )?;
        let rules: BTreeSet<&str> = secrets
            .iter()
            .filter(|(_, v)| there.contains(v.as_slice()))
            .map(|(r, _)| r.as_str())
            .collect();
        if rules.is_empty() {
            continue;
        }
        let kind = match blob.pdf {
            true => "document",
            false => "image",
        };
        let note = format!(
            "[REDACTED: {kind} removed by ai-dlp, it contained {}]",
            rules.iter().copied().collect::<Vec<_>>().join(", ")
        );
        for rule in &rules {
            *counts.entry(rule.to_string()).or_insert(0) += 1;
        }
        for form in &blob.forms {
            cleaned = replaced(&cleaned, form, note.as_bytes());
            gone.push((form.as_slice(), rules.clone()));
        }
    }
    // Nothing found may be left readable, in any view of what would be sent.
    let mut after = views_of(&cleaned)?;
    after.push(cleaned.clone());
    let left = present(&after, secrets.iter().map(|(_, v)| v.as_slice()), s.labels)?;
    // A form not found as it is in the body (escaped there, say): still readable.
    let mut rules: BTreeSet<&str> = BTreeSet::new();
    for (form, form_rules) in gone {
        if after.iter().any(|view| holds(view, form)) {
            rules.extend(form_rules);
        }
    }
    if left.is_empty() && rules.is_empty() {
        return Ok(Swept {
            cleaned,
            counts,
            removed: false,
            failures,
            log,
            found: secrets,
        });
    }
    rules.extend(
        secrets
            .iter()
            .filter(|(_, v)| left.contains(v.as_slice()))
            .map(|(r, _)| r.as_str()),
    );
    for rule in &rules {
        *counts.entry(rule.to_string()).or_insert(0) += 1;
    }
    log.push(format!(
        "ai-dlp: could not redact {} in place; removed the content holding it",
        rules.iter().copied().collect::<Vec<_>>().join(", ")
    ));
    Ok(Swept {
        cleaned: crate::scan::REMOVED_NOTE.to_vec(),
        counts,
        removed: true,
        failures,
        log,
        found: secrets,
    })
}

/// `sorted(..., key=len, reverse=True)`, then by rule and value, without repeats.
fn longest_first(hits: impl IntoIterator<Item = Hit>) -> Vec<Hit> {
    let mut v: Vec<Hit> = hits.into_iter().collect();
    v.sort_by(|a, b| {
        (std::cmp::Reverse(py_len(&a.1)), &a.0, &a.1).cmp(&(
            std::cmp::Reverse(py_len(&b.1)),
            &b.0,
            &b.1,
        ))
    });
    v.dedup();
    v
}

/// The readable views of a body, each made safe (see the module's doc), without repeats:
/// the body as text; its printable runs; percent-decoded (a form); quoted-printable
/// decoded (a mail part); the decoded text of every JSON string in it, one per line,
/// whatever its nesting; then the readable base64 inside any of these, decoded.
fn views_of(body: &[u8]) -> Result<Vec<Vec<u8>>, ScanError> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let add = |v: Vec<u8>, out: &mut Vec<Vec<u8>>| {
        if !v.is_empty() && !out.contains(&v) {
            out.push(v);
        }
    };
    let text = safe(&decode_surrogateescape(body));
    add(text.clone(), &mut out);
    add(readable_runs(body)?, &mut out);
    add(safe(&decode_surrogateescape(&unquote_plus(body))), &mut out);
    add(
        safe(&decode_surrogateescape(&aidlp_scan::pybin::a2b_qp(body))),
        &mut out,
    );
    add(safe(&json_strings(&text)), &mut out);
    let plain = out.len();
    for i in 0..plain {
        let pairs = decoded_pairs(&out[i])?;
        for (_, decoded, _) in pairs.iter() {
            add(safe(decoded), &mut out);
        }
    }
    Ok(out)
}

/// Every JSON string literal in `text` (read without parsing the document, so at any
/// depth), decoded, one per line: escapes undone, a pair of surrogates joined, a lone
/// surrogate in its surrogatepass form. A string left open ends the reading.
fn json_strings(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(start) = text[i..].iter().position(|&b| b == b'"') {
        i += start + 1;
        let mut s = Vec::new();
        let mut closed = false;
        while i < text.len() {
            match text[i] {
                b'"' => {
                    closed = true;
                    i += 1;
                    break;
                }
                b'\\' if i + 1 < text.len() => {
                    let e = text[i + 1];
                    i += 2;
                    match e {
                        b'n' => s.push(b'\n'),
                        b't' => s.push(b'\t'),
                        b'r' => s.push(b'\r'),
                        b'b' => s.push(8),
                        b'f' => s.push(12),
                        b'u' => {
                            let Some(cp) = hex4(&text[i..]) else {
                                s.extend_from_slice(b"\\u");
                                continue;
                            };
                            i += 4;
                            let mut cp = cp;
                            if (0xD800..0xDC00).contains(&cp)
                                && text[i..].starts_with(b"\\u")
                                && let Some(low) = hex4(&text[i + 2..])
                                && (0xDC00..0xE000).contains(&low)
                            {
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                                i += 6;
                            }
                            push_code_point(&mut s, cp);
                        }
                        other => s.push(other),
                    }
                }
                b => {
                    s.push(b);
                    i += 1;
                }
            }
        }
        if !closed {
            break;
        }
        if !s.is_empty() {
            out.extend_from_slice(&s);
            out.push(b'\n');
        }
    }
    out
}

fn hex4(s: &[u8]) -> Option<u32> {
    let digits = s.get(..4)?;
    let text = std::str::from_utf8(digits).ok()?;
    u32::from_str_radix(text, 16).ok()
}

/// A code point as UTF-8; a surrogate in its 3-byte surrogatepass form.
fn push_code_point(out: &mut Vec<u8>, cp: u32) {
    match cp {
        0..=0x7F => out.push(cp as u8),
        0x80..=0x7FF => out.extend_from_slice(&[0xC0 | (cp >> 6) as u8, 0x80 | (cp & 0x3F) as u8]),
        0x800..=0xFFFF => out.extend_from_slice(&[
            0xE0 | (cp >> 12) as u8,
            0x80 | ((cp >> 6) & 0x3F) as u8,
            0x80 | (cp & 0x3F) as u8,
        ]),
        _ => out.extend_from_slice(&[
            0xF0 | (cp >> 18) as u8,
            0x80 | ((cp >> 12) & 0x3F) as u8,
            0x80 | ((cp >> 6) & 0x3F) as u8,
            0x80 | (cp & 0x3F) as u8,
        ]),
    }
}

/// A view the regex engine can read: each character in U+10F800-U+10FFFF (UTF-8 F4 8F
/// A0-BF 80-BF) becomes U+FFFD.
fn safe(view: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(view.len());
    let mut i = 0;
    while i < view.len() {
        if view[i] == 0xF4
            && view.get(i + 1) == Some(&0x8F)
            && view.get(i + 2).is_some_and(|b| (0xA0..=0xBF).contains(b))
            && view.get(i + 3).is_some_and(|b| (0x80..=0xBF).contains(b))
        {
            out.extend_from_slice("\u{FFFD}".as_bytes());
            i += 4;
        } else {
            out.push(view[i]);
            i += 1;
        }
    }
    out
}

/// The values `contains_secret` finds in any of `views`, ai-dlp's markers blanked out: in
/// batches of the value matcher's size, and one value at a time for a batch it refuses.
fn present<'a>(
    views: &[Vec<u8>],
    values: impl IntoIterator<Item = &'a [u8]>,
    labels: &Labels,
) -> Result<HashSet<Vec<u8>>, ScanError> {
    let values: Vec<&[u8]> = values.into_iter().collect();
    let mut found = HashSet::new();
    let mut blanked: Option<Vec<Vec<u8>>> = None;
    for chunk in values.chunks(BATCH) {
        match aidlp_scan::present::present_in_views(views, chunk.iter().copied(), labels) {
            Ok(there) => found.extend(there),
            Err(e) if e.kind == aidlp_scan::extract::ErrorKind::Failed => return Err(e),
            Err(_) => {
                if blanked.is_none() {
                    let mut b = Vec::with_capacity(views.len());
                    for v in views {
                        b.push(without_markers(v, labels)?);
                    }
                    blanked = Some(b);
                }
                let blanked = blanked.as_ref().expect("made above");
                for value in chunk {
                    for view in blanked {
                        if aidlp_scan::present::contains_secret(view, value)? {
                            found.insert(value.to_vec());
                            break;
                        }
                    }
                }
            }
        }
    }
    Ok(found)
}

/// `replace_all`, and when the engine refuses that many values at once, the same in
/// batches (each over the previous one's output), down to one value at a time.
fn replace_batched(
    body: &[u8],
    secrets: &[Hit],
    counts: &mut Counts,
    labels: &Labels,
    key: &MarkerKey,
) -> Result<Vec<u8>, ScanError> {
    let mut tried = counts.clone();
    // As the engine: a binary message keeps its length. The type is not known here.
    let replace_all = match is_binary(body, b"") {
        true => replace_fitting,
        false => replace_all,
    };
    match replace_all(body, secrets, &mut tried, labels, key) {
        Ok(out) => {
            *counts = tried;
            Ok(out)
        }
        Err(e) if e.kind == aidlp_scan::extract::ErrorKind::Failed || secrets.len() <= 1 => Err(e),
        Err(_) => {
            let size = BATCH.min(secrets.len().div_ceil(2));
            let mut out = body.to_vec();
            for chunk in secrets.chunks(size) {
                out = replace_batched(&out, chunk, counts, labels, key)?;
            }
            Ok(out)
        }
    }
}

/// `hay` with every `needle` replaced by `with` (memmem: linear).
fn replaced(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut at = 0;
    for i in memchr::memmem::find_iter(hay, needle) {
        if i < at {
            continue; // overlapping a replaced one
        }
        out.extend_from_slice(&hay[at..i]);
        out.extend_from_slice(with);
        at = i + needle.len();
    }
    out.extend_from_slice(&hay[at..]);
    out
}

/// Whether `needle` is in `hay` (memmem: linear).
fn holds(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}

/// An image or PDF in a declined body's readable forms: its bytes and digest, and each
/// form it takes there (a base64 run, or its bytes as they are).
#[derive(Clone, Debug)]
pub(crate) struct Blob {
    pub raw: Vec<u8>,
    pub digest: [u8; 32],
    /// A PDF (its note says "document"), not an image.
    pub pdf: bool,
    pub forms: Vec<Vec<u8>>,
}

/// Base64 runs shorter than this are not looked at (a PNG header alone is 44 characters).
const MIN_RUN: usize = 16;

/// Whether `head` starts like an image or PDF (`_is_image_or_pdf`).
fn is_media(head: &[u8]) -> bool {
    pp::_MAGIC.iter().any(|m| head.starts_with(m))
        || (head.get(..4) == Some(b"RIFF") && head.get(8..12) == Some(b"WEBP"))
}

/// At most this many images and PDFs are taken from a declined body (OCR reads at most
/// `OCR_MAX_ITEMS` of them; the rest only make the note).
pub(crate) const MAX_BLOBS: usize = 4 * pp::OCR_MAX_ITEMS as usize;

/// The images and PDFs in a body the engine declines, for OCR (0.6.0's Python engine finds
/// them by parsing it): every base64 run in any readable form of it ([`views_of`]: a JSON
/// string at any depth, a data URI, a form field) that decodes to one, and the files in it
/// as they are where a file starts (the start of the body, or of a multipart part's
/// content), each to the next such start or part boundary. In the order found, without
/// repeats; at most [`MAX_BLOBS`] candidates looked at, and at most `limit` bytes (their
/// bytes and their forms) kept, so a crafted body cannot make it hold more than that.
pub(crate) fn media_blobs(body: &[u8], limit: usize) -> Result<Vec<Blob>, ScanError> {
    let mut blobs: Vec<Blob> = Vec::new();
    let mut by_digest: std::collections::HashMap<[u8; 32], usize> =
        std::collections::HashMap::new();
    let mut candidates = 0usize;
    let mut kept = 0usize;
    let mut full = false;
    // Takes a candidate: false once no more are looked at.
    let mut add = |raw: Vec<u8>, form: Vec<u8>| -> bool {
        candidates += 1;
        let digest = aidlp_scan::redact::digest(&raw);
        match by_digest.get(&digest) {
            Some(&i) => {
                let b = &mut blobs[i];
                if kept + form.len() <= limit && !b.forms.contains(&form) {
                    kept += form.len();
                    b.forms.push(form);
                }
            }
            None if kept + raw.len() + form.len() <= limit => {
                kept += raw.len() + form.len();
                by_digest.insert(digest, blobs.len());
                blobs.push(Blob {
                    pdf: raw.starts_with(b"%PDF-"),
                    raw,
                    digest,
                    forms: vec![form],
                });
            }
            None => {}
        }
        candidates < MAX_BLOBS
    };
    'views: for view in &views_of(body)? {
        let mut i = 0;
        while i < view.len() {
            if !is_b64(view[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < view.len() && is_b64(view[i]) {
                i += 1;
            }
            let mut pad = 0;
            while pad < 2 && i < view.len() && view[i] == b'=' {
                i += 1;
                pad += 1;
            }
            let run = &view[start..i];
            if run.len() < MIN_RUN {
                continue;
            }
            // Its first characters decode to the file's first 12 bytes.
            let head = aidlp_scan::pybin::a2b_base64(&run[..MIN_RUN], false).unwrap_or_default();
            if !is_media(&head) {
                continue;
            }
            let whole = run.len() - run.len() % 4;
            if let Ok(raw) = aidlp_scan::pybin::a2b_base64(&run[..whole], false)
                && is_media(&raw)
                && !add(raw, run.to_vec())
            {
                full = true;
                break 'views;
            }
        }
    }
    if full {
        drop(add);
        return Ok(blobs);
    }
    // Files as they are: where the body starts, and after a part's headers; each ends at
    // the next start or part boundary.
    let mut starts = std::iter::once(0)
        .chain(memchr::memmem::find_iter(body, b"\r\n\r\n").map(|i| i + 4))
        .peekable();
    while let Some(start) = starts.next() {
        let next = starts.peek().copied().unwrap_or(body.len()).max(start);
        let part = &body[start..next];
        if !is_media(part) {
            continue;
        }
        let end = memchr::memmem::find(part, b"\r\n--").unwrap_or(part.len());
        if !add(part[..end].to_vec(), part[..end].to_vec()) {
            break;
        }
    }
    drop(add);
    Ok(blobs)
}

fn is_b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MarkerKey {
        MarkerKey {
            key: vec![9; 32],
            ids: true,
        }
    }

    fn aws_like(seed: u8) -> Vec<u8> {
        const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut v = ["AK", "IA"].concat().into_bytes();
        let mut x = 0x9e37_79b9_u32.wrapping_mul(seed as u32 + 1);
        for _ in 0..16 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            v.push(BASE32[(x % 32) as usize]);
        }
        v
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// The bytes `media_blobs` keeps: files and their forms.
    fn kept(blobs: &[Blob]) -> usize {
        blobs
            .iter()
            .map(|b| b.raw.len() + b.forms.iter().map(Vec::len).sum::<usize>())
            .sum()
    }

    /// A body of many part starts, each with a PDF's magic and no part boundary (the
    /// review's `"[" * 600 + "\r\n\r\n%PDF-" * K`, declined as too deep): each file ends at
    /// the next start, and at most MAX_BLOBS are looked at.
    #[test]
    fn media_blobs_of_many_starts_stay_small() {
        let mut body = "[".repeat(600).into_bytes();
        for _ in 0..4000 {
            body.extend_from_slice(b"\r\n\r\n%PDF-");
        }
        let started = std::time::Instant::now();
        let blobs = media_blobs(&body, 12 << 20).unwrap();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert!(kept(&blobs) < 2 << 20, "{} bytes kept", kept(&blobs));
        assert_eq!(blobs.len(), 1, "one file, many times");
        assert_eq!(blobs[0].raw, b"%PDF-\r\n\r\n");
    }

    /// 20,000 base64 image headers: at most MAX_BLOBS taken, in time linear in the body
    /// (about 85 ms here in a debug build, alone), and the bytes kept bounded by the limit
    /// given.
    #[test]
    fn media_blobs_of_many_images_are_capped() {
        let b64 = |data: &[u8]| -> String {
            const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            data.chunks(3)
                .flat_map(|c| {
                    let n = c
                        .iter()
                        .enumerate()
                        .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
                    (0..4).map(move |i| match i <= c.len() {
                        true => ABC[(n >> (18 - 6 * i) & 63) as usize] as char,
                        false => '=',
                    })
                })
                .collect()
        };
        let mut body = String::from("{\"x\":[");
        for n in 0u32..20_000 {
            let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x10\0\0\0\x10".to_vec();
            png.extend_from_slice(&n.to_be_bytes());
            body.push_str(&format!("\"{}\",", b64(&png)));
        }
        body.push_str("1]}");
        // Linear: no slower than a few times reading the body's views once (which it does
        // too), whatever the machine's load.
        let started = std::time::Instant::now();
        views_of(body.as_bytes()).unwrap();
        let views = started.elapsed();
        let started = std::time::Instant::now();
        let blobs = media_blobs(body.as_bytes(), 12 << 20).unwrap();
        let took = started.elapsed();
        assert!(
            took < views * 4 + std::time::Duration::from_millis(500),
            "{took:?}, the views alone {views:?}"
        );
        assert_eq!(blobs.len(), MAX_BLOBS);
        let small = media_blobs(body.as_bytes(), 1000).unwrap();
        assert!(kept(&small) <= 1000);
        assert!(!small.is_empty());
    }

    #[test]
    fn json_strings_are_read_at_any_depth() {
        let mut deep = String::new();
        for _ in 0..800 {
            deep.push('[');
        }
        deep.push_str(r#""a\u0041\n\"q\" \ud83d\ude00 \udc80""#);
        for _ in 0..800 {
            deep.push(']');
        }
        let got = json_strings(deep.as_bytes());
        let mut want = "aA\n\"q\" \u{1F600} ".as_bytes().to_vec();
        want.extend_from_slice(&[0xED, 0xB2, 0x80, b'\n']);
        assert_eq!(got, want);
    }

    #[test]
    fn high_private_characters_are_made_safe() {
        let text = "x\u{10F800}y\u{10FFFF}z\u{10F7FF}".to_string();
        assert_eq!(
            safe(text.as_bytes()),
            "x\u{FFFD}y\u{FFFD}z\u{10F7FF}".as_bytes()
        );
    }

    #[test]
    fn last_resort_redacts_listed_values_and_built_in_rules() {
        let listed = b"listed-value-0123456789abcdef".to_vec();
        let aws = aws_like(3);
        let body = [b"{\"text\":\"".as_slice(), &aws, b" and ", &listed, b"\"}"].concat();
        let labels = Labels::default();
        let (cleaned, counts) =
            last_resort(&body, std::slice::from_ref(&listed), &[], &key(), &labels).unwrap();
        assert!(!contains(&cleaned, &aws));
        assert!(!contains(&cleaned, &listed));
        assert_eq!(counts.get("known-secret"), Some(&1));
        assert_eq!(counts.values().sum::<u64>(), 2, "{counts:?}");
    }

    #[test]
    fn many_listed_values_are_replaced_in_batches() {
        // More values than one matcher takes (the engine refuses them all at once).
        let values: Vec<Vec<u8>> = (0..120_000u32)
            .map(|i| format!("v{i:07}x{:032x}", u128::from(i) * 0x9e37_79b9_7f4a_7c15).into_bytes())
            .collect();
        let body = [b"take ".as_slice(), &values[17], b" and ", &values[59_000]].concat();
        let labels = Labels::default();
        let mut counts = Counts::new();
        let hits: Vec<Hit> = values
            .iter()
            .map(|v| ("known-secret".to_string(), v.clone()))
            .collect();
        assert!(replace_all(&body, &hits, &mut Counts::new(), &labels, &key()).is_err());
        let out = replace_batched(&body, &hits, &mut counts, &labels, &key()).unwrap();
        assert!(!contains(&out, &values[17]) && !contains(&out, &values[59_000]));
        assert_eq!(counts.get("known-secret"), Some(&2));
    }
}
