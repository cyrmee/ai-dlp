//! In-place replacement: `replace_all` in core/ai_dlp.py with `_replace_piece`,
//! `_replace_whole`, `_sub_pass`, `_letter_at`, `_escape_at`, `_tools_span`,
//! `_schema_limit`, `_json_string_spans`, `_inside` and `encodings`, ported line by line.
//!
//! This writes the bytes that leave the machine. Each step does what Python's does, in the
//! same order, with Python's own patterns (the value matcher of present.rs, `_U_ESCAPE`,
//! `_SCHEMA_KEY_BEFORE`). Where Rust cannot promise Python's answer (a regex engine error,
//! a prefix tree too deep, a matched value with no marker) it refuses (`ScanError`,
//! Refused), and Python does the work.
//!
//! Texts (the findings) are in surrogatepass form; the forms looked for in the body and
//! everything written into it are `_utf8` bytes (`py_utf8`).

use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock};

use sha2::{Digest, Sha256};

use crate::cache::Lru;
use crate::extract::ScanError;
use crate::json;
use crate::marker::{Labels, MarkerKey};
use crate::present::{self, find_bytes, FormSet, Kind, Matcher, Mode, PresenceKind, SHORT_LEN};
use crate::pypatterns as pp;
use crate::pyre::{Caps, Rx};
use crate::text::{py_len, py_utf8, quote, quote_plus, PyChar};

pub const SEG_CACHE_SIZE: usize = pp::SEG_CACHE_SIZE as usize;
pub const SEG_CACHE_BYTES: usize = pp::SEG_CACHE_BYTES as usize;
pub const MAX_REPLACE_PASSES: usize = pp::MAX_REPLACE_PASSES as usize;

/// Replacements per rule (Python's `Counter`).
pub type Counts = BTreeMap<String, u64>;

fn bump(counts: &mut Counts, rule: &str, n: u64) {
    match counts.get_mut(rule) {
        Some(c) => *c += n,
        None => {
            counts.insert(rule.to_string(), n);
        }
    }
}

// --- forms ----------------------------------------------------------------------------------

/// `json.dumps(value, ensure_ascii=ascii)[1:-1]` of a text.
fn json_inner(value: &[u8], ascii: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 2);
    json::write_string(&mut out, value, ascii);
    out[1..out.len() - 1].to_vec()
}

/// `encodings(value)`: the ways a text can appear in a raw body (as it is, JSON-escaped
/// with and without `ensure_ascii`, percent-encoded with `quote` and `quote_plus` of its
/// `_utf8` bytes), each as `_utf8` bytes, without repeats.
pub fn encodings(value: &[u8]) -> FormSet {
    let raw = py_utf8(value);
    [
        value.to_vec(),
        json_inner(value, false),
        json_inner(value, true),
        quote(&raw),
        quote_plus(&raw),
    ]
    .iter()
    .map(|f| py_utf8(f))
    .collect()
}

/// What a form is replaced with, and how it is matched.
struct Mark {
    rule: String,
    mark: Vec<u8>,
    kind: Kind,
}

/// Encoded form -> its marker (`marks` and `kind` in Python).
type Marks = HashMap<Vec<u8>, Arc<Mark>>;

fn mark_of<'a>(marks: &'a Marks, form: &[u8]) -> Result<&'a Arc<Mark>, ScanError> {
    marks
        .get(form)
        .ok_or_else(|| ScanError::refused("a matched value has no marker"))
}

/// (numbers, short, long) of these forms, by the kind of the value each came from.
fn by_kind<'a>(
    forms: impl IntoIterator<Item = &'a Vec<u8>>,
    marks: &Marks,
) -> Result<present::Split, ScanError> {
    let (mut numbers, mut short, mut long) = (Vec::new(), Vec::new(), Vec::new());
    for f in forms {
        match mark_of(marks, f)?.kind {
            Kind::Number => numbers.push(f.clone()),
            Kind::Short => short.push(f.clone()),
            Kind::Long => long.push(f.clone()),
        }
    }
    Ok((numbers, short, long))
}

// --- replace_all ----------------------------------------------------------------------------

/// `replace_all(body, hits, counts)`: every encoding of each secret replaced in the raw body
/// (short ones as whole words, numbers where they stand alone). A bare JSON number becomes
/// a quoted marker so the request stays valid JSON; a JSON-schema limit inside the
/// top-level "tools" is left alone. Done piece by piece (`segments`), only in the pieces
/// that hold one of the values; a piece seen before with the same values is not done
/// again. `hits` are (rule, value) in Python's order (longest first): a form two values
/// share goes to the first. One snapshot of `labels` serves the whole call.
pub fn replace_all(
    body: &[u8],
    hits: &[(String, Vec<u8>)],
    counts: &mut Counts,
    labels: &Labels,
    key: &MarkerKey,
) -> Result<Vec<u8>, ScanError> {
    replace_with(body, hits, counts, labels, key, false)
}

/// [`replace_all`] for a body that is a binary message ([`is_binary`]; protobuf, say), which
/// carries the length of each text in front of it: every value gives way to a mask of its own
/// length ([`mask`]), not to a marker, so the message can still be read where it goes. New;
/// 0.6.0 writes markers there, and the service then refuses the message.
pub fn replace_fitting(
    body: &[u8],
    hits: &[(String, Vec<u8>)],
    counts: &mut Counts,
    labels: &Labels,
    key: &MarkerKey,
) -> Result<Vec<u8>, ScanError> {
    replace_with(body, hits, counts, labels, key, true)
}

/// `len` bytes that say something was taken out, as far as they fit.
pub fn mask(len: usize) -> Vec<u8> {
    const WORD: &[u8] = b"[REDACTED]";
    let mut out = if len >= WORD.len() {
        WORD.to_vec()
    } else {
        Vec::new()
    };
    out.resize(len, b'*');
    out
}

/// Whether a body's type says that it is protobuf, alone or in a gRPC or Connect stream.
pub fn is_proto(content_type: &[u8]) -> bool {
    let lower = content_type.to_ascii_lowercase();
    let has = |part: &[u8]| find_bytes(&lower, part);
    (has(b"proto") || has(b"grpc")) && !has(b"json") && !has(b"text")
}

/// Whether a body is a binary message rather than a text: by its type (`content_type`, may
/// be empty), or by bytes no text has. Texts, JSON, forms and multipart bodies never are: they
/// carry no lengths, and get markers.
pub fn is_binary(body: &[u8], content_type: &[u8]) -> bool {
    let lower = content_type.to_ascii_lowercase();
    let has = |part: &[u8]| find_bytes(&lower, part);
    if is_proto(content_type) {
        return true;
    }
    if lower.starts_with(b"text/")
        || lower.starts_with(b"multipart/")
        || has(b"json")
        || has(b"x-www-form-urlencoded")
    {
        return false;
    }
    body.iter().any(|&b| matches!(b, 0..=8 | 14..=26 | 28..=31))
        || std::str::from_utf8(body).is_err()
}

fn replace_with(
    body: &[u8],
    hits: &[(String, Vec<u8>)],
    counts: &mut Counts,
    labels: &Labels,
    key: &MarkerKey,
    fitting: bool,
) -> Result<Vec<u8>, ScanError> {
    if hits.is_empty() {
        return Ok(body.to_vec());
    }
    let snapshot = labels.snapshot();
    let label_key: Arc<[String]> = snapshot.iter().cloned().collect();
    let labels = Labels::new(snapshot);
    let mut marks: Marks = HashMap::new();
    for (rule, secret) in hits {
        let mark = key.placeholder(rule, Some(secret));
        let (forms, kind) = if present::is_number(secret)? {
            // ASCII digits, spaces and dashes: its `_utf8` bytes are its text.
            let forms: FormSet = [secret.clone(), quote(secret), quote_plus(secret)]
                .into_iter()
                .collect();
            (forms, Kind::Number)
        } else if py_len(secret) >= SHORT_LEN {
            (encodings(secret), Kind::Long)
        } else {
            (encodings(secret), Kind::Short)
        };
        let m = Arc::new(Mark {
            rule: rule.clone(),
            mark,
            kind,
        });
        for form in forms {
            let m = match fitting {
                false => m.clone(),
                true => Arc::new(Mark {
                    rule: rule.clone(),
                    mark: mask(form.len()),
                    kind,
                }),
            };
            marks.entry(form).or_insert(m);
        }
    }
    let quoted = |f: &Vec<u8>| f.contains(&b'"');
    if marks.keys().any(|f| quoted(f) && find_bytes(body, f)) {
        // Rare: a value holding '"' can span two pieces, and its neighbours' boundaries
        // depend on it: everything is done on the whole body at once, as one piece.
        return replace_whole(body, &marks, counts, &labels, fitting);
    }
    let segs = present::segments(body)?;
    let pieces: Vec<(usize, usize, Option<bool>)> = match &segs {
        Some(s) => s.iter().map(|&(a, b, lit)| (a, b, Some(lit))).collect(),
        None => vec![(0, body.len(), None)],
    };
    let texts: Vec<&[u8]> = pieces.iter().map(|&(a, b, _)| &body[a..b]).collect();
    let forms: FormSet = marks.keys().filter(|f| !quoted(f)).cloned().collect();
    let present = present::present_each(&texts, forms, PresenceKind::Raw, &labels)?;
    // The top-level "tools" range, found only if a bare number needs it.
    let tools: OnceCell<Option<(usize, usize)>> = OnceCell::new();
    let limit_at = |pos: usize| schema_limit(body, pos, *tools.get_or_init(|| tools_span(body)));
    let mut out = Vec::with_capacity(body.len());
    for (&(a, b, lit), there) in pieces.iter().zip(&present) {
        let piece = &body[a..b];
        if there.is_empty() {
            out.extend_from_slice(piece);
            continue;
        }
        let ctx = Piece {
            marks: &marks,
            labels: &labels,
            label_key: &label_key,
            bare: lit == Some(false) && !fitting,
            limit_at: &|pos| limit_at(a + pos),
        };
        out.extend_from_slice(&ctx.replace(piece, there, counts)?);
    }
    Ok(out)
}

// --- per piece, cached ------------------------------------------------------------------

/// What a piece's result is cached under (Python's key): the piece, its forms with their
/// kinds and markers, the labels. (Bare pieces are never cached.)
#[derive(Clone, PartialEq, Eq, Hash)]
struct PieceKey {
    digest: [u8; 32],
    marks: Vec<(Vec<u8>, Kind, Vec<u8>)>,
    labels: Arc<[String]>,
}

/// A rewritten piece and its replacements per rule.
type PieceDone = Arc<(Vec<u8>, Vec<(String, u64)>)>;

/// `_SEG_DONE`: at most `SEG_CACHE_SIZE` pieces and `SEG_CACHE_BYTES` (Python counts the
/// rewritten pieces' bytes; their keys are counted here too). One shard, so a piece of up
/// to `SEG_CACHE_BYTES / 8` is never silently refused.
fn piece_cache() -> &'static Lru<PieceKey, PieceDone> {
    static C: OnceLock<Lru<PieceKey, PieceDone>> = OnceLock::new();
    C.get_or_init(|| {
        Lru::new(SEG_CACHE_SIZE, SEG_CACHE_BYTES, |k, v| {
            let key: usize = k.marks.iter().map(|(f, _, m)| f.len() + m.len() + 48).sum();
            v.0.len() + key + 128
        })
    })
}

/// (entries, bytes) of the cache of rewritten pieces.
pub fn cache_stats() -> Vec<(&'static str, usize, usize)> {
    vec![("pieces", piece_cache().len(), piece_cache().bytes())]
}

/// Empties the cache of rewritten pieces (tests and benchmarks).
pub fn clear_cache() {
    piece_cache().clear();
}

/// What `_replace_piece` takes besides the piece and its forms.
struct Piece<'a> {
    marks: &'a Marks,
    labels: &'a Labels,
    label_key: &'a Arc<[String]>,
    /// Between string literals of a JSON body: a number here is a bare JSON number.
    bare: bool,
    /// `limit_at(pos)`, pos in the piece (mapped onto the whole body, as Python does).
    limit_at: &'a dyn Fn(usize) -> Result<bool, ScanError>,
}

impl Piece<'_> {
    /// `_replace_piece(piece, marks, kind, counts, labels, bare, limit_at)`.
    fn replace(
        &self,
        piece: &[u8],
        there: &FormSet,
        counts: &mut Counts,
    ) -> Result<Vec<u8>, ScanError> {
        // A bare number's result depends on where it sits: not cached.
        let key = if self.bare {
            None
        } else {
            let mut pairs = Vec::with_capacity(there.len());
            for f in there {
                let m = mark_of(self.marks, f)?;
                pairs.push((f.clone(), m.kind, m.mark.clone()));
            }
            Some(PieceKey {
                digest: Sha256::digest(piece).into(),
                marks: pairs,
                labels: self.label_key.clone(),
            })
        };
        if let Some(k) = &key {
            if let Some(hit) = piece_cache().get(k) {
                for (rule, n) in &hit.1 {
                    bump(counts, rule, *n);
                }
                return Ok(hit.0.clone());
            }
        }
        let (numbers, short, long) = by_kind(there, self.marks)?;
        let mut done = Counts::new();
        let mut out = piece.to_vec();
        for n_pass in 0..MAX_REPLACE_PASSES {
            let rx = Matcher::new(
                &numbers,
                &short,
                &long,
                Mode::Bytes,
                false,
                n_pass > 0,
                self.labels,
            )?;
            let new = sub_pass(
                &rx,
                &out,
                self.marks,
                &mut done,
                &|_| self.bare,
                self.limit_at,
            )?;
            let unchanged = new == out;
            out = new;
            if unchanged {
                break;
            }
        }
        let done: Vec<(String, u64)> = done.into_iter().collect();
        for (rule, n) in &done {
            bump(counts, rule, *n);
        }
        if let Some(k) = key {
            if out.len() <= SEG_CACHE_BYTES / 8 {
                piece_cache().insert(k, Arc::new((out.clone(), done)));
            }
        }
        Ok(out)
    }
}

/// `_replace_whole(body, marks, kind, counts)`: the same replacement on a whole body,
/// string literals located by `_json_string_spans`.
fn replace_whole(
    body: &[u8],
    marks: &Marks,
    counts: &mut Counts,
    labels: &Labels,
    fitting: bool,
) -> Result<Vec<u8>, ScanError> {
    let (numbers, short, long) = by_kind(marks.keys(), marks)?;
    let mut body = body.to_vec();
    for n_pass in 0..MAX_REPLACE_PASSES {
        // Where a bare JSON number is quoted, which a mask never is (its length counts).
        let spans = if numbers.is_empty() || fitting {
            None
        } else {
            json_string_spans(&body)
        };
        let tools = if spans.is_some() {
            tools_span(&body)
        } else {
            None
        };
        let rx = Matcher::new(
            &numbers,
            &short,
            &long,
            Mode::Bytes,
            false,
            n_pass > 0,
            labels,
        )?;
        let new = sub_pass(
            &rx,
            &body,
            marks,
            counts,
            &|pos| spans.as_ref().is_some_and(|s| !inside(s, pos)),
            &|pos| schema_limit(&body, pos, tools),
        )?;
        if new == body {
            break;
        }
        body = new;
    }
    Ok(body)
}

// --- one pass ---------------------------------------------------------------------------------

/// `_sub_pass(rx, data, marks, counts, bare_at, limit_at)`: Python's `rx.sub(repl, data)`,
/// each non-overlapping match replaced left to right.
fn sub_pass(
    rx: &Matcher,
    data: &[u8],
    marks: &Marks,
    counts: &mut Counts,
    bare_at: &dyn Fn(usize) -> bool,
    limit_at: &dyn Fn(usize) -> Result<bool, ScanError>,
) -> Result<Vec<u8>, ScanError> {
    let found = rx.matches(data)?;
    let mut out = Vec::with_capacity(data.len() + found.len() * 24);
    let mut last = 0;
    for m in &found {
        let (s, e) = m.span();
        out.extend_from_slice(&data[last..s]);
        last = e;
        repl(m, data, marks, counts, bare_at, limit_at, &mut out)?;
    }
    out.extend_from_slice(&data[last..]);
    Ok(out)
}

/// `repl(m)` of `_sub_pass`, written to `out`.
fn repl(
    m: &Caps,
    data: &[u8],
    marks: &Marks,
    counts: &mut Counts,
    bare_at: &dyn Fn(usize) -> bool,
    limit_at: &dyn Fn(usize) -> Result<bool, ScanError>,
    out: &mut Vec<u8>,
) -> Result<(), ScanError> {
    let group = |g: usize| m.get(g).map(|(a, b)| &data[a..b]);
    if let Some(marker) = group(2) {
        out.extend_from_slice(marker); // one of ai-dlp's markers: never rewritten
        return Ok(());
    }
    if let Some((a, b)) = m.get(3) {
        if letter_at(data, a, true)? || letter_at(data, b, false)? {
            out.extend_from_slice(&data[m.start()..m.end()]); // a short value inside a longer word
            return Ok(());
        }
    }
    // `m.group(1) or m.group(3) or m.group(4)`: an empty group is false in Python.
    let value = [group(1), group(3)]
        .into_iter()
        .flatten()
        .find(|v| !v.is_empty())
        .or(group(4))
        .ok_or_else(|| ScanError::refused("a match without a value"))?;
    let mark = mark_of(marks, value)?;
    if m.get(4).is_some() && bare_at(m.start()) {
        if limit_at(m.start())? {
            out.extend_from_slice(value); // a JSON-schema limit, not data
            return Ok(());
        }
        // A bare JSON number: keep the JSON valid.
        out.push(b'"');
        out.extend_from_slice(&mark.mark);
        out.push(b'"');
    } else {
        out.extend_from_slice(&mark.mark);
    }
    bump(counts, &mark.rule, 1);
    Ok(())
}

// --- letters next to a short value ----------------------------------------------------------

fn u_escape_rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx::pat(&pp::_U_ESCAPE).expect("the pattern compiles"))
}

/// `_escape_at(data, i)`: the code unit of a JSON `\uXXXX` escape starting at i, or None
/// (also when the backslash is itself escaped: an odd number of backslashes before it).
fn escape_at(data: &[u8], i: isize) -> Result<Option<u32>, ScanError> {
    if i < 0 || i as usize > data.len() {
        return Ok(None);
    }
    let i = i as usize;
    // The pattern is six bytes long, without lookaround: matching on those six is matching at i.
    let window = &data[i..(i + 6).min(data.len())];
    let Some(m) = u_escape_rx().match_at(window, 0)? else {
        return Ok(None);
    };
    let (a, b) = m
        .get(1)
        .ok_or_else(|| ScanError::refused("an escape without its digits"))?;
    let digits =
        std::str::from_utf8(&window[a..b]).map_err(|_| ScanError::refused("escape digits"))?;
    let unit = u32::from_str_radix(digits, 16).map_err(|_| ScanError::refused("escape digits"))?;
    let mut n = 0;
    while i > n && data[i - n - 1] == b'\\' {
        n += 1;
    }
    Ok(if n % 2 == 0 { Some(unit) } else { None })
}

/// `chr(cp).isalnum()`.
fn alnum(cp: u32) -> bool {
    char::from_u32(cp).is_some_and(|c| PyChar::Char(c).is_alnum())
}

/// `_letter_at(data, pos, before)`: is the character just before (or at) pos a letter or
/// digit that is not ASCII: raw UTF-8, or a JSON `\uXXXX` escape (a surrogate pair is put
/// together; half a pair is no letter)? ASCII neighbours are the pattern's own business
/// (but an escaped ASCII letter or digit counts, as in Python).
fn letter_at(data: &[u8], pos: usize, before: bool) -> Result<bool, ScanError> {
    let p = pos as isize;
    let cp = if before {
        escape_at(data, p - 6)?
    } else {
        escape_at(data, p)?
    };
    if let Some(mut cp) = cp {
        if before && (0xDC00..=0xDFFF).contains(&cp) {
            match escape_at(data, p - 12)? {
                Some(high) if (0xD800..=0xDBFF).contains(&high) => {
                    cp = 0x10000 + ((high - 0xD800) << 10) + (cp - 0xDC00);
                }
                _ => return Ok(false),
            }
        } else if !before && (0xD800..=0xDBFF).contains(&cp) {
            match escape_at(data, p + 6)? {
                Some(low) if (0xDC00..=0xDFFF).contains(&low) => {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                }
                _ => return Ok(false),
            }
        } else if (0xD800..=0xDFFF).contains(&cp) {
            return Ok(false);
        }
        return Ok(alnum(cp));
    }
    for k in 1..=4 {
        let chunk = if before {
            if pos < k {
                break;
            }
            &data[pos - k..pos]
        } else {
            if pos + k > data.len() {
                break;
            }
            &data[pos..pos + k]
        };
        let Ok(text) = std::str::from_utf8(chunk) else {
            continue;
        };
        let mut chars = text.chars();
        return Ok(match (chars.next(), chars.next()) {
            (Some(c), None) => !c.is_ascii() && PyChar::Char(c).is_alnum(),
            _ => false,
        });
    }
    Ok(false)
}

// --- JSON structure -----------------------------------------------------------------------------

/// `body.lstrip()[:1] in (b"{", b"[")`.
fn json_shaped(body: &[u8]) -> bool {
    let first = body.iter().find(|b| !b" \t\n\r\x0b\x0c".contains(b));
    matches!(first, Some(b'{') | Some(b'['))
}

/// The index after a string literal's content, scanning from `i` (just after its opening
/// quote): at its closing quote, or past the end for an unterminated one.
fn string_end(body: &[u8], mut i: usize) -> usize {
    while i < body.len() && body[i] != b'"' {
        i += if body[i] == b'\\' { 2 } else { 1 }; // skip escaped characters
    }
    i
}

/// `_json_string_spans(body)`: (start, end) of every string literal in a JSON body, or None
/// if it is not JSON-shaped.
fn json_string_spans(body: &[u8]) -> Option<Vec<(usize, usize)>> {
    if !json_shaped(body) {
        return None;
    }
    let mut spans = Vec::new();
    let mut i = 0;
    while i < body.len() {
        if body[i] == b'"' {
            let start = i;
            i = string_end(body, i + 1);
            spans.push((start, i));
        }
        i += 1;
    }
    Some(spans)
}

/// `_inside(spans, pos)`: pos lies strictly inside the last span starting at or before it.
fn inside(spans: &[(usize, usize)], pos: usize) -> bool {
    let k = spans.partition_point(|&(start, _)| start <= pos);
    k > 0 && spans[k - 1].0 < pos && pos < spans[k - 1].1
}

/// `_tools_span(body)`: byte range of the value of the top-level "tools" key in a JSON
/// object body.
fn tools_span(body: &[u8]) -> Option<(usize, usize)> {
    let n = body.len();
    let ws = |b: u8| b" \t\r\n".contains(&b);
    let (mut i, mut depth) = (0usize, 0i64);
    while i < n {
        let c = body[i];
        if c == b'"' {
            let start = i;
            i = string_end(body, i + 1);
            if depth == 1 && &body[start + 1..i.min(n)] == b"tools" {
                let mut j = i + 1;
                while j < n && ws(body[j]) {
                    j += 1;
                }
                if j < n && body[j] == b':' {
                    // this string is the key
                    j += 1;
                    while j < n && ws(body[j]) {
                        j += 1;
                    }
                    if j >= n || !b"[{".contains(&body[j]) {
                        return None; // only a list or object can hold tool definitions
                    }
                    let (mut k, mut d) = (j, 0i64);
                    while k < n {
                        // find the end of the value
                        let b = body[k];
                        if b == b'"' {
                            k = string_end(body, k + 1);
                        } else if b"[{".contains(&b) {
                            d += 1;
                        } else if b"]}".contains(&b) {
                            d -= 1;
                            if d == 0 {
                                return Some((j, k + 1));
                            }
                        }
                        k += 1;
                    }
                    return None;
                }
            }
        } else if b"[{".contains(&c) {
            depth += 1;
        } else if b"]}".contains(&c) {
            depth -= 1;
        }
        i += 1;
    }
    None
}

fn schema_key_before() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx::pat(&pp::_SCHEMA_KEY_BEFORE).expect("the pattern compiles"))
}

/// `_schema_limit(body, pos, tools)`: the bare number at pos is a schema limit inside the
/// top-level "tools".
fn schema_limit(body: &[u8], pos: usize, tools: Option<(usize, usize)>) -> Result<bool, ScanError> {
    let Some((t0, t1)) = tools else {
        return Ok(false);
    };
    if !(t0 <= pos && pos < t1) {
        return Ok(false);
    }
    let from = t0.max(pos.saturating_sub(80));
    let window = &body[from.min(body.len())..pos.min(body.len())];
    Ok(schema_key_before().search_at(window, 0)?.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How a marker starts, written in pieces.
    const M: &str = concat!("[", "REDACTED", ":");

    fn key(ids: bool) -> MarkerKey {
        MarkerKey {
            key: (0u8..32).collect(),
            ids,
        }
    }

    fn hits(items: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
        items
            .iter()
            .map(|(r, v)| (r.to_string(), v.as_bytes().to_vec()))
            .collect()
    }

    /// A 12-digit number (built here: no ID-shaped value in the source).
    fn fin_shaped() -> String {
        (0..12u8).map(|i| char::from(b'1' + (i * 7) % 9)).collect()
    }

    fn run(body: &str, items: &[(&str, &str)]) -> (String, Counts) {
        let mut counts = Counts::new();
        let out = replace_all(
            body.as_bytes(),
            &hits(items),
            &mut counts,
            &Labels::default(),
            &key(false),
        )
        .unwrap();
        (String::from_utf8(out).unwrap(), counts)
    }

    #[test]
    fn a_fitting_mask_has_the_values_length() {
        let body = b"\x0a\x1ekey abcdefghijklmnop and short7\x1a\x02ok";
        let mut counts = Counts::new();
        let found = hits(&[("long", "abcdefghijklmnop"), ("short", "short7")]);
        let out = replace_fitting(body, &found, &mut counts, &Labels::default(), &key(true));
        assert_eq!(
            out.unwrap(),
            b"\x0a\x1ekey [REDACTED]****** and ******\x1a\x02ok"
        );
        assert_eq!((counts["long"], counts["short"]), (1, 1));
        // A number between what looks like JSON strings is not quoted.
        let fin = fin_shaped();
        for body in [
            format!("\u{1}{{\"a\": {fin}, \"b\": \"x\"}}"),
            format!("{{\"a\": {fin}, \"b\": \"x\"}}"),
        ] {
            let found = hits(&[("fayda-fin", &fin)]);
            let labels = Labels::default();
            let out = replace_fitting(
                body.as_bytes(),
                &found,
                &mut Counts::new(),
                &labels,
                &key(true),
            );
            let want = body.replace(&fin, "[REDACTED]**");
            assert_eq!(out.unwrap(), want.as_bytes());
        }
        assert_eq!(mask(3), b"***");
        assert_eq!(mask(10), b"[REDACTED]");
    }

    #[test]
    fn binary_or_text() {
        for (body, ctype) in [
            (&b"\x0a\x02ok"[..], "application/proto"),
            (b"plain", "application/connect+proto"),
            (b"plain", "application/grpc-web"),
            (b"\x0a\x12\x02ok", ""),
            (b"\xff\xfe", "application/octet-stream"),
            (b"a\0b", "audio/x-websocket-binary"),
        ] {
            assert!(is_binary(body, ctype.as_bytes()), "{ctype} {body:?}");
        }
        for (body, ctype) in [
            (&b"a\tb\r\nc\x1b[0m"[..], ""),
            (b"\xff\0", "text/plain; charset=latin-1"),
            (b"[1]", "application/json+protobuf"),
            (b"\0", "multipart/form-data; boundary=x"),
            (b"a=\x01", "application/x-www-form-urlencoded"),
            ("caf\u{e9}".as_bytes(), "application/octet-stream"),
        ] {
            assert!(!is_binary(body, ctype.as_bytes()), "{ctype} {body:?}");
        }
    }

    #[test]
    fn spans_and_inside() {
        let body = br#"{"a": "x\"y", "b": 1}"#;
        let spans = json_string_spans(body).unwrap();
        assert_eq!(spans, vec![(1, 3), (6, 11), (14, 16)]);
        assert!(
            inside(&spans, 7) && !inside(&spans, 6) && !inside(&spans, 11) && !inside(&spans, 19)
        );
        assert_eq!(json_string_spans(b"x [1]"), None);
        assert_eq!(json_string_spans(b"[\"a\\").unwrap(), vec![(1, 5)]);
    }

    #[test]
    fn tools_range() {
        let body = br#"{"x": "tools", "tools" : [{"maximum": 1}], "y": 2}"#;
        let (a, b) = tools_span(body).unwrap();
        assert_eq!(&body[a..b], br#"[{"maximum": 1}]"#);
        assert_eq!(tools_span(br#"{"a": {"tools": []}}"#), None);
        assert_eq!(tools_span(br#"{"tools": "x", "b": []}"#), None);
        let pos = body.windows(1).position(|w| w == b"1").unwrap();
        assert!(schema_limit(body, pos, Some((a, b))).unwrap());
        assert!(!schema_limit(body, pos, None).unwrap());
    }

    #[test]
    fn escapes_and_letters() {
        assert_eq!(escape_at(b"\\u12a0", 0).unwrap(), Some(0x12a0));
        assert_eq!(escape_at(b"\\\\u12a0", 1).unwrap(), None);
        assert_eq!(escape_at(b"\\\\\\u12a0", 2).unwrap(), Some(0x12a0));
        assert_eq!(escape_at(b"\\u12a", 0).unwrap(), None);
        assert_eq!(escape_at(b"x", -1).unwrap(), None);
        assert!(letter_at(b"\\u12a0abc", 6, true).unwrap());
        assert!(letter_at(b"\\u0041abc", 6, true).unwrap());
        assert!(!letter_at(b"\\u0020abc", 6, true).unwrap());
        assert!(!letter_at(b"\\ud83d\\ude00abc", 12, true).unwrap()); // an emoji is no letter
        assert!(letter_at(b"\\ud835\\udc00abc", 12, true).unwrap()); // a mathematical letter is
        assert!(!letter_at(b"\\udc00abc", 6, true).unwrap()); // half a pair
        assert!(letter_at(b"abc\\ud835\\udc00", 3, false).unwrap());
        assert!(!letter_at(b"abc\\ud835x", 3, false).unwrap());
        assert!(letter_at("\u{1230}abc".as_bytes(), 3, true).unwrap());
        assert!(letter_at("abc\u{1230}".as_bytes(), 3, false).unwrap());
        assert!(!letter_at("abc\u{1361}".as_bytes(), 3, false).unwrap());
        assert!(!letter_at(b"xabc", 1, true).unwrap()); // ASCII: the pattern's business
    }

    #[test]
    fn replaces_forms_numbers_and_short_words() {
        let fin = &fin_shaped();
        let body = format!(r#"{{"fin": {fin}, "t": "id {fin} and abcde, xabcde"}}"#);
        let (out, counts) = run(&body, &[("fayda-fin-uin", fin), ("known-secret", "abcde")]);
        let nm = format!("{M}fayda-fin-uin]");
        let sm = format!("{M}known-secret]");
        assert_eq!(
            out,
            format!(r#"{{"fin": "{nm}", "t": "id {nm} and {sm}, xabcde"}}"#)
        );
        assert_eq!(counts.get("fayda-fin-uin"), Some(&2));
        assert_eq!(counts.get("known-secret"), Some(&1));
    }

    #[test]
    fn schema_limits_are_left_alone() {
        let fin = &fin_shaped();
        let body = format!(r#"{{"tools": [{{"maximum": {fin}}}], "n": {fin}}}"#);
        let (out, counts) = run(&body, &[("fayda-fin-uin", fin)]);
        assert_eq!(
            out,
            format!(r#"{{"tools": [{{"maximum": {fin}}}], "n": "{M}fayda-fin-uin]"}}"#)
        );
        assert_eq!(counts.get("fayda-fin-uin"), Some(&1));
    }

    #[test]
    fn values_back_to_back_take_several_passes() {
        let (out, _) = run(
            r#"["abcdefghijxyz"]"#,
            &[("known-secret", "abcdefghij"), ("token-like", "xyz")],
        );
        assert_eq!(out, format!(r#"["{M}known-secret]{M}token-like]"]"#));
    }

    #[test]
    fn a_quoted_value_is_done_on_the_whole_body() {
        let (out, counts) = run(
            r#"{"a": "pa\"ssword1", "b": "pa"}"#,
            &[("known-secret", "pa\"ssword1")],
        );
        assert_eq!(out, format!(r#"{{"a": "{M}known-secret]", "b": "pa"}}"#));
        assert_eq!(counts.get("known-secret"), Some(&1));
    }

    #[test]
    fn encodings_of_a_value() {
        let got = encodings("a\"b é".as_bytes());
        let want: FormSet = [
            "a\"b é".as_bytes().to_vec(),
            b"a\\\"b \\u00e9".to_vec(),
            "a\\\"b é".as_bytes().to_vec(),
            b"a%22b%20%C3%A9".to_vec(),
            b"a%22b+%C3%A9".to_vec(),
        ]
        .into_iter()
        .collect();
        assert_eq!(got, want);
    }
}
