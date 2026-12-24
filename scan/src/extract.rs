//! The texts of a request body that must be scanned: `texts_of` in core/ai_dlp.py (with
//! `_plain_texts_of`, `json_strings`, `_bytes_views`, `_multipart_views`, `_readable_runs`,
//! `_b64_text` and `decoded_pairs`), giving the same list in the same order.
//!
//! A text is bytes in surrogatepass form (see text.rs). The images and PDFs that Python
//! collects for OCR (`_MEDIA`) and the notes it writes (`_note`) are collected the same way.

use crate::cache::Lru;
use crate::json::{self, JsonError, Node};
use crate::mime;
use crate::pybin;
use crate::pypatterns as pp;
use crate::pyre::Rx;
use crate::text::{decode_surrogateescape, py_chars, py_len, unquote_plus, PyChar};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

pub const MIN_LEN: usize = pp::MIN_LEN as usize;
pub const CACHE_SIZE: usize = pp::CACHE_SIZE as usize;
pub const B64_RUN_MAX: usize = pp::B64_RUN_MAX as usize;
pub const B64_RUNS_PER_TEXT: usize = pp::B64_RUNS_PER_TEXT as usize;
/// Byte cap of the decoded-base64 cache (the Python one counts entries only).
pub const DECODED_CACHE_BYTES: usize = 16 << 20;

/// Why a body cannot be scanned here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// A Python exception would escape at this point (an `IndexError` from the email
    /// parser, a failed decode). Code that mirrors a Python `except Exception` catches
    /// exactly these.
    Raises,
    /// Rust cannot guarantee Python's answer (a header outside the grammar read here, a
    /// regex engine error, a depth limit). Never caught: the proxy scans with Python.
    Refused,
    /// The engine itself failed (a panic, no thread to run on): not a body it declines.
    /// Never caught: the proxy scans with Python.
    Failed,
}

/// The body cannot be scanned here; the proxy scans with Python.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanError {
    pub kind: ErrorKind,
    pub message: String,
}

impl ScanError {
    pub fn refused(message: impl Into<String>) -> Self {
        ScanError {
            kind: ErrorKind::Refused,
            message: message.into(),
        }
    }

    pub fn failed(message: impl Into<String>) -> Self {
        ScanError {
            kind: ErrorKind::Failed,
            message: message.into(),
        }
    }

    pub fn raises(message: impl Into<String>) -> Self {
        ScanError {
            kind: ErrorKind::Raises,
            message: message.into(),
        }
    }

    /// Python raises an exception here (and a Python `except Exception` would catch it).
    pub fn is_raise(&self) -> bool {
        self.kind == ErrorKind::Raises
    }
}

impl From<crate::pyre::Error> for ScanError {
    fn from(e: crate::pyre::Error) -> Self {
        ScanError::refused(format!("regular expression engine error: {}", e.0))
    }
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

// ---------------------------------------------------------------- notes

/// `_note`: notes about the request, in order, without repeats, at most 20.
#[derive(Debug, Default, Clone)]
pub struct Notes {
    items: Vec<Vec<u8>>,
    /// Every text `add` was called with, in order (kept or not): what a second identical
    /// call sequence would add again (`redact` replays the notes of `texts_of`).
    calls: Vec<Vec<u8>>,
}

impl Notes {
    pub fn new() -> Self {
        Notes::default()
    }

    /// Python adds `text[:200]` unless `text` itself is already there (so a note longer than
    /// 200 characters is added again each time), and never beyond 20.
    pub fn add(&mut self, text: &[u8]) {
        self.calls.push(text.to_vec());
        if self.items.len() < 20 && !self.items.iter().any(|n| n == text) {
            self.items.push(py_prefix(text, 200).to_vec());
        }
    }

    /// A note as another notes list stored it (`text[:200]`, already without repeats there):
    /// what `add(text)` did. A stored note of 200 characters may stand for a longer text,
    /// which Python never finds among the notes: it is added again.
    pub fn add_stored(&mut self, stored: &[u8]) {
        if py_len(stored) >= 200 {
            self.calls.push(stored.to_vec());
            if self.items.len() < 20 {
                self.items.push(stored.to_vec());
            }
        } else {
            self.add(stored);
        }
    }

    pub fn items(&self) -> &[Vec<u8>] {
        &self.items
    }

    /// Every text `add` was called with so far, in order.
    pub fn calls(&self) -> &[Vec<u8>] {
        &self.calls
    }

    pub fn into_items(self) -> Vec<Vec<u8>> {
        self.items
    }
}

// ---------------------------------------------------------------- str helpers

/// `text[:n]`.
pub fn py_prefix(text: &[u8], n: usize) -> &[u8] {
    match py_chars(text).nth(n) {
        Some((i, _)) => &text[..i],
        None => text,
    }
}

/// `text.lower()`; a surrogate is not a letter, so the pieces between them lower on their own.
pub fn py_lower(text: &[u8]) -> Vec<u8> {
    if let Ok(s) = std::str::from_utf8(text) {
        return s.to_lowercase().into_bytes();
    }
    let mut out = Vec::with_capacity(text.len());
    let mut run_start = 0;
    let mut i = 0;
    for (at, c) in py_chars(text) {
        if !matches!(c, PyChar::Char(_)) {
            if let Ok(s) = std::str::from_utf8(&text[run_start..at]) {
                out.extend_from_slice(s.to_lowercase().as_bytes());
            }
            out.extend_from_slice(&text[at..at + c.len_utf8()]);
            run_start = at + c.len_utf8();
        }
        i = at + c.len_utf8();
    }
    if let Ok(s) = std::str::from_utf8(&text[run_start..i]) {
        out.extend_from_slice(s.to_lowercase().as_bytes());
    }
    out
}

/// `text.strip()`.
pub fn py_strip(text: &[u8]) -> &[u8] {
    if let Ok(text) = std::str::from_utf8(text) {
        // Only the ends are looked at.
        return text.trim_matches(|c| PyChar::Char(c).is_space()).as_bytes();
    }
    let mut start = 0;
    let mut end = 0;
    let mut seen = false;
    for (at, c) in py_chars(text) {
        if !c.is_space() {
            if !seen {
                start = at;
                seen = true;
            }
            end = at + c.len_utf8();
        }
    }
    if seen {
        &text[start..end]
    } else {
        &[]
    }
}

/// `repr(str)`.
fn py_str_repr(s: &[u8], out: &mut Vec<u8>) {
    let has = |b: u8| s.contains(&b);
    let quote = if has(b'\'') && !has(b'"') {
        b'"'
    } else {
        b'\''
    };
    out.push(quote);
    for (at, c) in py_chars(s) {
        match c {
            PyChar::Char(ch) => match ch {
                '\\' => out.extend_from_slice(b"\\\\"),
                '\t' => out.extend_from_slice(b"\\t"),
                '\n' => out.extend_from_slice(b"\\n"),
                '\r' => out.extend_from_slice(b"\\r"),
                c if c as u32 == quote as u32 => {
                    out.push(b'\\');
                    out.push(quote);
                }
                c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                    out.extend_from_slice(format!("\\x{:02x}", c as u32).as_bytes())
                }
                c if c.is_ascii() || PyChar::Char(c).is_printable() => {
                    out.extend_from_slice(&s[at..at + c.len_utf8()])
                }
                c if (c as u32) < 0x100 => {
                    out.extend_from_slice(format!("\\x{:02x}", c as u32).as_bytes())
                }
                c if (c as u32) < 0x10000 => {
                    out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes())
                }
                c => out.extend_from_slice(format!("\\U{:08x}", c as u32).as_bytes()),
            },
            other => out.extend_from_slice(format!("\\u{:04x}", other.code()).as_bytes()),
        }
    }
    out.push(quote);
}

/// `str(float)`.
fn py_float_str(f: f64) -> String {
    if f.is_nan() {
        "nan".into()
    } else if f.is_infinite() {
        if f < 0.0 { "-inf" } else { "inf" }.into()
    } else {
        json::py_float_repr(f)
    }
}

/// `repr(value)` of a parsed JSON value, where an object is a `_Pairs` list of tuples.
fn py_repr(node: &Node, out: &mut Vec<u8>) {
    match node {
        Node::Null => out.extend_from_slice(b"None"),
        Node::Bool(true) => out.extend_from_slice(b"True"),
        Node::Bool(false) => out.extend_from_slice(b"False"),
        Node::Int(i) => out.extend_from_slice(i.as_bytes()),
        Node::Float(f) => out.extend_from_slice(py_float_str(*f).as_bytes()),
        Node::Str(s) => py_str_repr(s, out),
        Node::Array(a) => {
            out.push(b'[');
            for (n, v) in a.iter().enumerate() {
                if n > 0 {
                    out.extend_from_slice(b", ");
                }
                py_repr(v, out);
            }
            out.push(b']');
        }
        Node::Object(pairs) => {
            out.push(b'[');
            for (n, (k, v)) in pairs.iter().enumerate() {
                if n > 0 {
                    out.extend_from_slice(b", ");
                }
                out.push(b'(');
                py_str_repr(k, out);
                out.extend_from_slice(b", ");
                py_repr(v, out);
                out.push(b')');
            }
            out.push(b']');
        }
    }
}

/// `str(value)`.
fn py_str(node: &Node) -> Vec<u8> {
    match node {
        Node::Str(s) => s.clone(),
        other => {
            let mut out = Vec::new();
            py_repr(other, &mut out);
            out
        }
    }
}

// ---------------------------------------------------------------- patterns

macro_rules! rx {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Rx {
            static R: OnceLock<Rx> = OnceLock::new();
            R.get_or_init(|| Rx::pat(&$pat).expect("the pattern compiles"))
        }
    };
}

rx!(b64_rx, pp::_B64_RX);
rx!(printable_run_rx, pp::_PRINTABLE_RUN);
rx!(b64_run_rx, pp::_B64_RUN);
rx!(b64_cred_before_rx, pp::_B64_CRED_BEFORE);
rx!(b64_cred_rx, pp::_B64_CRED);

// ---------------------------------------------------------------- small checks

/// `_is_base64(data)`.
pub fn is_base64(data: &[u8]) -> Result<bool, ScanError> {
    Ok(py_len(data) % 4 == 0 && b64_rx().fullmatch(data)?.is_some())
}

/// `_is_image_or_pdf(head)`: the bytes start like a PNG, JPEG, GIF, WebP or PDF file.
pub fn is_image_or_pdf(head: &[u8]) -> bool {
    pp::_MAGIC.iter().any(|m| head.starts_with(m))
        || (head.len() >= 4 && &head[..4] == b"RIFF" && head.get(8..12) == Some(b"WEBP"))
}

/// `_readable_runs(raw)`: the printable ASCII runs of binary data, one per line.
pub fn readable_runs(raw: &[u8]) -> Result<Vec<u8>, ScanError> {
    let mut out = Vec::new();
    for (n, (a, b)) in printable_run_rx().find_iter(raw)?.into_iter().enumerate() {
        if n > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(&raw[a..b]);
    }
    Ok(out)
}

// ---------------------------------------------------------------- views

/// Where `_bytes_views` and the JSON walk put what Python puts in `_MEDIA` and `_NOTES`.
pub struct Ctx<'a> {
    pub media: Option<&'a mut Vec<Vec<u8>>>,
    pub notes: &'a mut Notes,
}

/// `_bytes_views(raw, media)`.
fn bytes_views(
    raw: &[u8],
    media: &[u8],
    ctx: &mut Ctx,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), ScanError> {
    let lowered = py_lower(media);
    let first = lowered.split(|&b| b == b';').next().unwrap_or(&[]);
    let media = py_strip(first);
    if is_image_or_pdf(&raw[..raw.len().min(16)]) {
        if let Some(m) = ctx.media.as_deref_mut() {
            m.push(raw.to_vec());
        }
        out.push(readable_runs(raw)?);
        return Ok(());
    }
    if std::str::from_utf8(raw).is_ok() {
        out.push(raw.to_vec());
        return Ok(());
    }
    if media.starts_with(b"audio/") || media.starts_with(b"video/") {
        return Ok(());
    }
    let shown: &[u8] = if media.is_empty() {
        b"unknown type"
    } else {
        media
    };
    let mut note = b"binary content (".to_vec();
    note.extend_from_slice(shown);
    note.extend_from_slice(b") sent; only its readable text was scanned");
    ctx.notes.add(&note);
    out.push(readable_runs(raw)?);
    Ok(())
}

/// `_multipart_views(body, content_type)`.
fn multipart_views(
    body: &[u8],
    ctype: &[u8],
    ctx: &mut Ctx,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), ScanError> {
    let raw_view = decode_surrogateescape(body);
    let Some(leaves) = mime::parse_multipart(body, ctype)? else {
        ctx.notes
            .add(b"malformed multipart body: scanned as plain text");
        out.push(raw_view);
        return Ok(());
    };
    out.push(raw_view);
    for leaf in leaves {
        bytes_views(&leaf.payload, &leaf.ctype, ctx, out)?;
    }
    Ok(())
}

const SCHEMA_NUMBER_KEYS: &[&str] = pp::_SCHEMA_NUMBER_KEYS;

/// `_numbers_only(value)`.
fn numbers_only(node: &Node) -> bool {
    match node {
        Node::Array(a) => a.iter().all(numbers_only),
        Node::Int(_) | Node::Float(_) => true,
        _ => false,
    }
}

/// `json_strings(obj, out, in_tools, top)`.
fn json_strings(
    node: &Node,
    ctx: &mut Ctx,
    out: &mut Vec<Vec<u8>>,
    in_tools: bool,
    top: bool,
) -> Result<(), ScanError> {
    match node {
        Node::Str(s) => {
            if py_len(s) >= MIN_LEN {
                out.push(s.clone());
            }
        }
        Node::Int(digits) => {
            // 10 ** (MIN_LEN - 1) or more
            if !digits.starts_with('-') && digits.len() >= MIN_LEN {
                out.push(digits.clone().into_bytes());
            }
        }
        Node::Object(pairs) => {
            let get = |name: &[u8]| pairs.iter().find(|(k, _)| k == name).map(|(_, v)| v);
            let mut payload: Option<&[u8]> = None;
            if matches!(get(b"type"), Some(Node::Str(t)) if t == b"base64") {
                if let Some(Node::Str(data)) = get(b"data") {
                    // `unique` exists only when no key repeats.
                    let mut seen = HashSet::with_capacity(pairs.len());
                    if pairs.iter().all(|(k, _)| seen.insert(k.as_slice())) {
                        let media = match get(b"media_type") {
                            Some(v) => py_str(v),
                            None => Vec::new(),
                        };
                        let media = py_prefix(&py_lower(&media), 60).to_vec();
                        if is_base64(data)? {
                            let raw = pybin::a2b_base64(data, false)
                                .map_err(|()| ScanError::raises("base64 payload"))?;
                            bytes_views(&raw, &media, ctx, out)?;
                            payload = Some(data);
                        }
                    }
                }
            }
            for (key, value) in pairs {
                if py_len(key) >= MIN_LEN {
                    out.push(key.clone());
                }
                if payload.is_some() && key == b"data" {
                    continue;
                }
                if in_tools
                    && SCHEMA_NUMBER_KEYS
                        .iter()
                        .any(|k| k.as_bytes() == key.as_slice())
                    && numbers_only(value)
                {
                    continue;
                }
                json_strings(value, ctx, out, in_tools || (top && key == b"tools"), false)?;
            }
        }
        Node::Array(items) => {
            for item in items {
                json_strings(item, ctx, out, in_tools, false)?;
            }
        }
        Node::Null | Node::Bool(_) | Node::Float(_) => {}
    }
    Ok(())
}

/// `_plain_texts_of(body, content_type)`.
fn plain_texts_of(body: &[u8], ctype: &[u8], ctx: &mut Ctx) -> Result<Vec<Vec<u8>>, ScanError> {
    let mut out = Vec::new();
    match json::parse(body) {
        Ok(doc) => {
            json_strings(&doc, ctx, &mut out, false, true)?;
            return Ok(out);
        }
        Err(JsonError::TooDeep) => {
            return Err(ScanError::refused(
                "JSON nests too deeply to be scanned here",
            ))
        }
        Err(JsonError::NotJson) => {}
    }
    if ctype.len() >= 10 && ctype[..10].eq_ignore_ascii_case(b"multipart/") {
        multipart_views(body, ctype, ctx, &mut out)?;
        return Ok(out);
    }
    match std::str::from_utf8(body) {
        Err(_) => {
            out.push(decode_surrogateescape(body));
            bytes_views(body, ctype, ctx, &mut out)?;
        }
        Ok(_) => {
            out.push(body.to_vec());
            if body.contains(&b'%') || body.contains(&b'+') {
                let decoded = unquote_plus(body);
                if decoded != body {
                    out.push(decoded);
                }
            }
        }
    }
    Ok(out)
}

/// `texts_of(body, content_type)`: every text view that must be scanned, then the decoded
/// text of the readable base64 inside them. `media` collects the images and PDFs to OCR.
pub fn texts_of(
    body: &[u8],
    ctype: &[u8],
    media: Option<&mut Vec<Vec<u8>>>,
    notes: &mut Notes,
) -> Result<Vec<Vec<u8>>, ScanError> {
    let mut ctx = Ctx { media, notes };
    let mut texts = plain_texts_of(body, ctype, &mut ctx)?;
    let views = texts.len();
    for i in 0..views {
        for (_, decoded, _) in decoded_pairs(&texts[i])?.iter() {
            texts.push(decoded.clone());
        }
    }
    Ok(texts)
}

// ---------------------------------------------------------------- encoded secrets

/// `_b64_text(run)`: the text a base64 (or base64url) run decodes to, if it is readable.
pub fn b64_text(run: &[u8]) -> Option<Vec<u8>> {
    let end = run.iter().rposition(|&b| b != b'=').map_or(0, |i| i + 1);
    let s = &run[..end];
    if s.len() % 4 == 1 || s.len() > B64_RUN_MAX {
        return None;
    }
    let url = s.iter().any(|&b| b == b'-' || b == b'_');
    let mut padded: Vec<u8> = s
        .iter()
        .map(|&b| match (url, b) {
            (true, b'-') => b'+',
            (true, b'_') => b'/',
            _ => b,
        })
        .collect();
    padded.resize(s.len() + (4 - s.len() % 4) % 4, b'=');
    let raw = pybin::b64decode_validate(&padded).ok()?;
    let text = String::from_utf8(raw).ok()?;
    let mut chars = 0usize;
    let mut printable = 0usize;
    for c in text.chars() {
        chars += 1;
        if PyChar::Char(c).is_printable() || matches!(c, '\n' | '\r' | '\t') {
            printable += 1;
        }
    }
    if chars < 6 || (printable as f64) < (chars as f64) * 0.95 {
        return None;
    }
    Some(text.into_bytes())
}

pub type Pair = (Vec<u8>, Vec<u8>, bool);

fn decoded_cache() -> &'static Lru<[u8; 32], Arc<[Pair]>> {
    static C: OnceLock<Lru<[u8; 32], Arc<[Pair]>>> = OnceLock::new();
    C.get_or_init(|| {
        Lru::new(CACHE_SIZE, DECODED_CACHE_BYTES, |_, pairs| {
            pairs
                .iter()
                .map(|(a, b, _)| a.len() + b.len() + 48)
                .sum::<usize>()
                + 64
        })
    })
}

/// The byte offset of the character `n` characters before `at`.
pub(crate) fn back_chars(text: &[u8], at: usize, n: usize) -> usize {
    let mut i = at;
    let mut left = n;
    while i > 0 && left > 0 {
        i -= 1;
        while i > 0 && text[i] & 0xC0 == 0x80 {
            i -= 1;
        }
        left -= 1;
    }
    i
}

/// `decoded_pairs(text)`: (encoded run, decoded text, is a credential) for the readable
/// base64 in the text.
pub fn decoded_pairs(text: &[u8]) -> Result<Arc<[Pair]>, ScanError> {
    if text.len() < 16 || py_len(text) < 16 {
        return Ok(Arc::from(Vec::new()));
    }
    let key: [u8; 32] = Sha256::digest(text).into();
    let cache = decoded_cache();
    if let Some(hit) = cache.get(&key) {
        return Ok(hit);
    }
    let mut out: Vec<Pair> = Vec::new();
    for caps in b64_run_rx().captures_iter(text)? {
        if out.len() >= B64_RUNS_PER_TEXT {
            break;
        }
        let Some((a, b)) = caps.get(1) else { continue };
        let run = &text[a..b];
        let Some(decoded) = b64_text(run) else {
            continue;
        };
        let start = caps.start();
        let cred = b64_cred_rx().match_at(&decoded, 0)?.is_some()
            && b64_cred_before_rx()
                .search_at(&text[back_chars(text, start, 40)..start], 0)?
                .is_some();
        out.push((run.to_vec(), decoded, cred));
    }
    let hit: Arc<[Pair]> = Arc::from(out);
    cache.insert(key, hit.clone());
    Ok(hit)
}

/// (entries, bytes) of the decoded-base64 cache.
pub fn cache_stats() -> Vec<(&'static str, usize, usize)> {
    vec![("decoded", decoded_cache().len(), decoded_cache().bytes())]
}

/// Forget the decoded-base64 cache (tests).
pub fn clear_caches() {
    decoded_cache().clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(body: &[u8], ctype: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut media = Vec::new();
        let mut notes = Notes::new();
        let t = texts_of(body, ctype, Some(&mut media), &mut notes).unwrap();
        (t, media, notes.into_items())
    }

    #[test]
    fn json_strings_keys_ints_and_tools() {
        let (t, _, _) = texts(br#"{"name":"abcd","n":12345,"s":"ab","tools":[{"minLength":[1000],"x":"toolsvalue"}]}"#, b"");
        let t: Vec<&[u8]> = t.iter().map(|v| v.as_slice()).collect();
        assert_eq!(
            t,
            vec![
                &b"name"[..],
                b"abcd",
                b"12345",
                b"tools",
                b"minLength",
                b"toolsvalue"
            ]
        );
    }

    #[test]
    fn form_body_has_a_decoded_view() {
        let (t, _, _) = texts(b"a=b%20c+d", b"");
        assert_eq!(t, vec![b"a=b%20c+d".to_vec(), b"a=b c d".to_vec()]);
    }

    #[test]
    fn binary_body_notes_and_views() {
        let (t, _, n) = texts(b"\xc3(\xc3( hello world", b"application/x-thing");
        assert_eq!(t.len(), 2);
        assert_eq!(
            n,
            vec![
                b"binary content (application/x-thing) sent; only its readable text was scanned"
                    .to_vec()
            ]
        );
    }

    #[test]
    fn base64_run_is_decoded() {
        let (t, _, _) = texts(b"x SGVsbG8gd29ybGQgdGhpcyBpcyBhIHRlc3Q= y", b"");
        assert_eq!(t.len(), 2);
        assert_eq!(t[1], b"Hello world this is a test");
    }

    #[test]
    fn too_deep_json_is_an_error() {
        let body = [vec![b'['; 600], vec![b']'; 600]].concat();
        let mut notes = Notes::new();
        assert!(texts_of(&body, b"", None, &mut notes).is_err());
    }
}
