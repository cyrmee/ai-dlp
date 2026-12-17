//! Rebuilding a request from its decoded form, when replacing in place is not enough:
//! `_rebuild_json`, `_media_payload`, `_rebuild_form`, `_rebuild_multipart`, `_redact_str`,
//! `_subn_outside_markers` and `_scrub` of core/ai_dlp.py, ported line by line.
//!
//! Texts (JSON strings, keys, findings) are in surrogatepass form (text.rs); a JSON document
//! is a `json::Node` whose objects keep every pair (Python's `_Pairs`) until a step builds a
//! dict, where `dict` semantics apply (a repeated key keeps its first position and its last
//! value).

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::extract::{is_base64, readable_runs, ScanError};
use crate::json::Node;
use crate::marker::MarkerKey;
use crate::present::{contains_secret, find_bytes, kind_of, number_rx, word_rx, Kind};
use crate::pybin;
use crate::pypatterns as pp;
use crate::pyre::{Prepared, Rx};
use crate::replace::Counts;
use crate::text::{quote, unquote_plus};

/// How every note about removed content starts: the marker prefix with a space after the
/// colon, so it is not a marker.
const NOTE: &str = concat!("[", "REDACTED", ": ");

/// The sha256 digest of an image, PDF or part -> the rules whose secrets it held.
pub type Removals = HashMap<Vec<u8>, BTreeSet<String>>;

fn bump(counts: &mut Counts, rule: &str, n: u64) {
    if n > 0 {
        *counts.entry(rule.to_string()).or_insert(0) += n;
    }
}

// --- secrets --------------------------------------------------------------------------------

/// A (rule, value) pair with what `_redact_str` needs: its marker and how it is matched.
pub struct Secret {
    pub rule: String,
    pub value: Vec<u8>,
    /// `placeholder(rule, value).decode()`.
    pub mark: Vec<u8>,
    kind: Kind,
    /// A number's value without spaces and dashes (what a JSON integer is compared with).
    digits: Vec<u8>,
}

/// The secrets of a request, in Python's order (`_by_length`).
pub struct Secrets(pub Vec<Secret>);

impl Secrets {
    pub fn new(pairs: &[(String, Vec<u8>)], key: &MarkerKey) -> Result<Secrets, ScanError> {
        let mut out = Vec::with_capacity(pairs.len());
        for (rule, value) in pairs {
            let kind = kind_of(value)?;
            let digits = if kind == Kind::Number {
                value
                    .iter()
                    .copied()
                    .filter(|&b| b != b' ' && b != b'-')
                    .collect()
            } else {
                Vec::new()
            };
            out.push(Secret {
                rule: rule.clone(),
                value: value.clone(),
                mark: key.placeholder(rule, Some(value)),
                kind,
                digits,
            });
        }
        Ok(Secrets(out))
    }

    fn pairs(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.0.iter().map(|s| (s.rule.as_str(), s.value.as_slice()))
    }
}

// --- _redact_str ------------------------------------------------------------------------------

fn marker_rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx::pat(&pp::MARKER_RX).expect("the pattern compiles"))
}

/// What every marker starts with: MARKER_RX begins with these characters.
const MARKER_START: &[u8] = concat!("[", "REDACTED", ":").as_bytes();

/// `rx.subn(repl, text)` with a literal replacement: (the new text, the number of matches).
fn subn(rx: &Rx, repl: &[u8], text: &[u8]) -> Result<(Vec<u8>, u64), ScanError> {
    let found = rx.captures_iter_in(&Prepared::text(text))?;
    if found.is_empty() {
        return Ok((text.to_vec(), 0));
    }
    let mut out = Vec::with_capacity(text.len() + found.len() * repl.len());
    let mut last = 0;
    for m in &found {
        let (a, b) = m.span();
        out.extend_from_slice(&text[last..a]);
        out.extend_from_slice(repl);
        last = b;
    }
    out.extend_from_slice(&text[last..]);
    Ok((out, found.len() as u64))
}

/// `_subn_outside_markers(rx, repl, data)` on a text: `rx.subn` on each stretch between the
/// markers (MARKER_RX), each stretch on its own, the markers left as they are.
pub fn subn_outside_markers(
    rx: &Rx,
    repl: &[u8],
    data: &[u8],
) -> Result<(Vec<u8>, u64), ScanError> {
    // MARKER_RX starts with a literal: without it there is one stretch, the whole text.
    if !find_bytes(data, MARKER_START) {
        return subn(rx, repl, data);
    }
    let mut out = Vec::with_capacity(data.len());
    let (mut total, mut pos) = (0, 0);
    for m in marker_rx().captures_iter_in(&Prepared::text(data))? {
        let (a, b) = m.span();
        let (seg, n) = subn(rx, repl, &data[pos..a])?;
        out.extend_from_slice(&seg);
        out.extend_from_slice(&data[a..b]);
        total += n;
        pos = b;
    }
    let (seg, n) = subn(rx, repl, &data[pos..])?;
    out.extend_from_slice(&seg);
    Ok((out, total + n))
}

/// `re.sub` reads `\` in a replacement as an escape; ai-dlp's markers never hold one.
fn template_safe(mark: &[u8]) -> Result<(), ScanError> {
    if mark.contains(&b'\\') {
        return Err(ScanError::refused("a marker holding a backslash"));
    }
    Ok(())
}

/// `_redact_str(text, secrets, counts)`: every secret replaced by its marker, in order (a
/// number where it stands alone, a short value as a whole word outside markers, a long one
/// anywhere).
pub fn redact_str(
    text: &[u8],
    secrets: &Secrets,
    counts: &mut Counts,
) -> Result<Vec<u8>, ScanError> {
    let mut text = text.to_vec();
    for s in &secrets.0 {
        // Every match of each of the three ways is the value itself: where the value does not
        // occur, nothing changes.
        if !find_bytes(&text, &s.value) {
            continue;
        }
        let n = match s.kind {
            Kind::Number => {
                template_safe(&s.mark)?;
                let (t, n) = subn(&*number_rx(&s.value)?, &s.mark, &text)?;
                text = t;
                n
            }
            Kind::Long => {
                let at: Vec<usize> = memchr::memmem::find_iter(&text, &s.value).collect();
                if at.is_empty() {
                    0
                } else {
                    let mut out = Vec::with_capacity(text.len() + at.len() * s.mark.len());
                    let mut last = 0;
                    for &a in &at {
                        out.extend_from_slice(&text[last..a]);
                        out.extend_from_slice(&s.mark);
                        last = a + s.value.len();
                    }
                    out.extend_from_slice(&text[last..]);
                    text = out;
                    at.len() as u64
                }
            }
            Kind::Short => {
                template_safe(&s.mark)?;
                let (t, n) = subn_outside_markers(&*word_rx(&s.value)?, &s.mark, &text)?;
                text = t;
                n
            }
        };
        bump(counts, &s.rule, n);
    }
    Ok(text)
}

// --- small helpers ----------------------------------------------------------------------------

/// `raw.decode("utf-8", errors="ignore")`.
pub fn decode_ignore(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for chunk in raw.utf8_chunks() {
        out.extend_from_slice(chunk.valid().as_bytes());
    }
    out
}

/// `base64.b64encode(data)`.
pub fn b64encode(data: &[u8]) -> Vec<u8> {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(ABC[(n >> 18) as usize & 63]);
        out.push(ABC[(n >> 12) as usize & 63]);
        out.push(if c.len() > 1 {
            ABC[(n >> 6) as usize & 63]
        } else {
            b'='
        });
        out.push(if c.len() > 2 {
            ABC[n as usize & 63]
        } else {
            b'='
        });
    }
    out
}

/// `base64.b64decode(data)` (not validating, as binascii reads it).
fn b64decode(data: &[u8]) -> Result<Vec<u8>, ScanError> {
    pybin::a2b_base64(data, false).map_err(|_| ScanError::raises("binascii.Error: invalid base64"))
}

fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// The rules of the secrets `contains_secret` finds in text.
fn rules_in(text: &[u8], secrets: &Secrets) -> Result<BTreeSet<String>, ScanError> {
    let mut rules = BTreeSet::new();
    for (rule, value) in secrets.pairs() {
        if !rules.contains(rule) && contains_secret(text, value)? {
            rules.insert(rule.to_string());
        }
    }
    Ok(rules)
}

fn joined(rules: &BTreeSet<String>) -> String {
    rules
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

// --- JSON -------------------------------------------------------------------------------------

fn is_str(node: Option<&Node>, s: &[u8]) -> bool {
    matches!(node, Some(Node::Str(v)) if v == s)
}

/// `dict(pairs).get(name)`: the last value of the key.
fn last<'a>(pairs: &'a [(Vec<u8>, Node)], name: &[u8]) -> Option<&'a Node> {
    pairs.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v)
}

/// `_media_payload(node)`: the decoded bytes of a `{"type": "base64", "data": ...}` object.
fn media_payload(node: Option<&Node>) -> Result<Option<Vec<u8>>, ScanError> {
    let Some(Node::Object(pairs)) = node else {
        return Ok(None);
    };
    if !is_str(last(pairs, b"type"), b"base64") {
        return Ok(None);
    }
    match last(pairs, b"data") {
        Some(Node::Str(data)) if is_base64(data)? => Ok(Some(b64decode(data)?)),
        _ => Ok(None),
    }
}

/// A parsed `_Pairs` value as `json.dumps` writes it: a list, its pairs as `[key, value]`.
fn as_lists(node: &Node) -> Node {
    match node {
        Node::Object(pairs) => Node::Array(
            pairs
                .iter()
                .map(|(k, v)| Node::Array(vec![Node::Str(k.clone()), as_lists(v)]))
                .collect(),
        ),
        Node::Array(items) => Node::Array(items.iter().map(as_lists).collect()),
        other => other.clone(),
    }
}

/// A dict built pair by pair (`out[k] = v`): a repeated key keeps its first position and
/// takes the new value.
fn dict_insert(
    out: &mut Vec<(Vec<u8>, Node)>,
    at: &mut HashMap<Vec<u8>, usize>,
    k: Vec<u8>,
    v: Node,
) {
    match at.get(&k) {
        Some(&i) => out[i].1 = v,
        None => {
            at.insert(k.clone(), out.len());
            out.push((k, v));
        }
    }
}

/// `_rebuild_json`: a copy of the parsed request with every secret replaced in every string
/// (and ID-shaped JSON integer), and every image or document holding a secret replaced by a
/// short note.
pub struct JsonRebuild<'a> {
    pub secrets: &'a Secrets,
    pub removals: &'a Removals,
    pub counts: &'a mut Counts,
}

impl JsonRebuild<'_> {
    pub fn rebuild(&mut self, doc: &Node) -> Result<Node, ScanError> {
        self.node(doc, false, true, None)
    }

    fn node(
        &mut self,
        obj: &Node,
        in_tools: bool,
        top: bool,
        key: Option<&[u8]>,
    ) -> Result<Node, ScanError> {
        match obj {
            Node::Str(s) => Ok(Node::Str(redact_str(s, self.secrets, self.counts)?)),
            Node::Int(text) => {
                let schema_limit = in_tools
                    && key
                        .is_some_and(|k| pp::_SCHEMA_NUMBER_KEYS.iter().any(|n| n.as_bytes() == k));
                if !schema_limit {
                    for s in &self.secrets.0 {
                        if s.kind == Kind::Number && s.digits == text.as_bytes() {
                            bump(self.counts, &s.rule, 1);
                            return Ok(Node::Str(s.mark.clone()));
                        }
                    }
                }
                Ok(obj.clone())
            }
            Node::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for v in items {
                    out.push(self.node(v, in_tools, false, key)?);
                }
                Ok(Node::Array(out))
            }
            Node::Object(pairs) => self.object(pairs, in_tools, top),
            other => Ok(other.clone()),
        }
    }

    fn object(
        &mut self,
        pairs: &[(Vec<u8>, Node)],
        in_tools: bool,
        top: bool,
    ) -> Result<Node, ScanError> {
        // d = dict(obj) if its keys are unique, else {}
        let unique = {
            let mut seen = std::collections::HashSet::with_capacity(pairs.len());
            pairs.iter().all(|(k, _)| seen.insert(k.as_slice()))
        };
        let d = |name: &[u8]| -> Option<&Node> {
            if unique {
                last(pairs, name)
            } else {
                None
            }
        };
        let block = is_str(d(b"type"), b"image") || is_str(d(b"type"), b"document");
        let raw = if block {
            media_payload(d(b"source"))?
        } else {
            let whole = Node::Object(pairs.to_vec());
            media_payload(Some(&whole))?
        };
        if let Some(raw) = raw {
            let mut rules = self
                .removals
                .get(&digest(&raw)[..])
                .cloned()
                .unwrap_or_default();
            if rules.is_empty() {
                rules = rules_in(&decode_ignore(&raw), self.secrets)?;
            }
            if !rules.is_empty() {
                let kind = if !raw.is_empty()
                    && !raw.starts_with(b"%PDF-")
                    && !is_str(d(b"type"), b"document")
                {
                    "image"
                } else {
                    "document"
                };
                let note = format!(
                    "{NOTE}{kind} removed by ai-dlp, it contained {}]",
                    joined(&rules)
                );
                for r in &rules {
                    bump(self.counts, r, 1);
                }
                if block {
                    // an API content block becomes a text block
                    return Ok(Node::Object(vec![
                        (b"type".to_vec(), Node::Str(b"text".to_vec())),
                        (b"text".to_vec(), Node::Str(note.into_bytes())),
                    ]));
                }
                let mut out = Vec::with_capacity(pairs.len());
                let mut at = HashMap::new();
                for (k, v) in pairs {
                    let v = if k == b"data" {
                        Node::Str(b64encode(note.as_bytes()))
                    } else if k == b"media_type" {
                        Node::Str(b"text/plain".to_vec())
                    } else {
                        as_lists(v)
                    };
                    dict_insert(&mut out, &mut at, k.clone(), v);
                }
                return Ok(Node::Object(out));
            }
        }
        let mut out = Vec::with_capacity(pairs.len());
        let mut at = HashMap::new();
        for (k, v) in pairs {
            // out[_redact_str(k)] = _rebuild_json(v, ...): the value is rebuilt first
            let v = self.node(v, in_tools || (top && k == b"tools"), false, Some(k))?;
            let k = redact_str(k, self.secrets, self.counts)?;
            dict_insert(&mut out, &mut at, k, v);
        }
        Ok(Node::Object(out))
    }
}

// --- forms ------------------------------------------------------------------------------------

/// `_rebuild_form(body, secrets, counts)`: `parse_qsl(body.decode("utf-8", errors="replace"),
/// keep_blank_values=True)`, each name and value redacted, written back with
/// `urlencode(..., quote_via=quote)`.
pub fn rebuild_form(
    body: &[u8],
    secrets: &Secrets,
    counts: &mut Counts,
) -> Result<Vec<u8>, ScanError> {
    let text = String::from_utf8_lossy(body);
    let mut out: Vec<u8> = Vec::with_capacity(body.len());
    let mut first = true;
    for name_value in text.as_bytes().split(|&b| b == b'&') {
        if name_value.is_empty() {
            continue;
        }
        let (name, value) = match name_value.iter().position(|&b| b == b'=') {
            Some(i) => (&name_value[..i], &name_value[i + 1..]),
            None => (name_value, &b""[..]),
        };
        let name = redact_str(&unquote_plus(name), secrets, counts)?;
        let value = redact_str(&unquote_plus(value), secrets, counts)?;
        // quote(str) encodes the text as UTF-8 (strict).
        if std::str::from_utf8(&name).is_err() || std::str::from_utf8(&value).is_err() {
            return Err(ScanError::raises(
                "UnicodeEncodeError: a form field holding a surrogate",
            ));
        }
        if !first {
            out.push(b'&');
        }
        first = false;
        out.extend_from_slice(&quote(&name));
        out.push(b'=');
        out.extend_from_slice(&quote(&value));
    }
    Ok(out)
}

// --- multipart --------------------------------------------------------------------------------

fn boundary_rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx::pat(&pp::_BOUNDARY).expect("the pattern compiles"))
}

fn base64_transfer_rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx::pat(&pp::_BASE64_TRANSFER).expect("the pattern compiles"))
}

/// `bytes.split(sep)` (sep not empty).
fn split_on<'a>(data: &'a [u8], sep: &[u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut last = 0;
    for at in memchr::memmem::find_iter(data, sep) {
        out.push(&data[last..at]);
        last = at + sep.len();
    }
    out.push(&data[last..]);
    out
}

/// `_rebuild_multipart(body, content_type, secrets, removals, counts)`: the content of every
/// part that still holds a secret (an encoded text part, or a file holding one) replaced by
/// a short note; everything else kept byte for byte.
pub fn rebuild_multipart(
    body: &[u8],
    content_type: &[u8],
    secrets: &Secrets,
    removals: &Removals,
    counts: &mut Counts,
) -> Result<Vec<u8>, ScanError> {
    let Some(m) = boundary_rx().search_at(content_type, 0)? else {
        return Ok(body.to_vec());
    };
    let (a, b) = m
        .get(1)
        .ok_or_else(|| ScanError::refused("boundary without its group"))?;
    let boundary = &content_type[a..b];
    // m.group(1).encode(): strict UTF-8
    if std::str::from_utf8(boundary).is_err() {
        return Err(ScanError::raises(
            "UnicodeEncodeError: a boundary holding a surrogate",
        ));
    }
    let mut sep = b"--".to_vec();
    sep.extend_from_slice(boundary);
    let mut pieces: Vec<Vec<u8>> = split_on(body, &sep)
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect();
    for piece in pieces.iter_mut() {
        let Some(at) = memchr::memmem::find(piece, b"\r\n\r\n") else {
            continue;
        };
        let (head, content) = (&piece[..at], &piece[at + 4..]);
        let tail: &[u8] = if content.ends_with(b"\r\n") {
            b"\r\n"
        } else {
            b""
        };
        let payload = &content[..content.len() - tail.len()];
        let b64 = base64_transfer_rx().search_at(head, 0)?.is_some();
        let data = if b64 {
            match pybin::a2b_base64(payload, false) {
                Ok(d) => d,
                Err(()) => continue,
            }
        } else {
            payload.to_vec()
        };
        let mut rules = removals
            .get(&digest(&data)[..])
            .cloned()
            .unwrap_or_default();
        rules.extend(rules_in(&decode_ignore(&data), secrets)?);
        if !rules.is_empty() {
            let note = format!(
                "{NOTE}content removed by ai-dlp, it contained {}]",
                joined(&rules)
            );
            for r in &rules {
                bump(counts, r, 1);
            }
            let mut new = head.to_vec();
            new.extend_from_slice(b"\r\n\r\n");
            new.extend_from_slice(&if b64 {
                b64encode(note.as_bytes())
            } else {
                note.into_bytes()
            });
            new.extend_from_slice(tail);
            *piece = new;
        }
    }
    Ok(pieces.join(sep.as_slice()))
}

// --- _scrub -----------------------------------------------------------------------------------

/// `_scrub(obj, secrets, note)` on a parsed document (dict semantics): every string that still
/// holds one of these secrets (as text, or as decoded base64 content) replaced by the note.
pub fn scrub(obj: &Node, secrets: &[(String, Vec<u8>)], note: &[u8]) -> Result<Node, ScanError> {
    match obj {
        Node::Object(pairs) => {
            let mut out = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                out.push((k.clone(), scrub(v, secrets, note)?));
            }
            Ok(Node::Object(out))
        }
        Node::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for v in items {
                out.push(scrub(v, secrets, note)?);
            }
            Ok(Node::Array(out))
        }
        Node::Str(s) => {
            let mut views = vec![s.clone()];
            if crate::text::py_len(s) >= 8 && is_base64(s)? {
                let raw = b64decode(s)?;
                views.push(decode_ignore(&raw));
                views.push(readable_runs(&raw)?);
            }
            for v in &views {
                for (_, sec) in secrets {
                    if contains_secret(v, sec)? {
                        return Ok(Node::Str(note.to_vec()));
                    }
                }
            }
            Ok(obj.clone())
        }
        other => Ok(other.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MarkerKey {
        MarkerKey {
            key: vec![7; 32],
            ids: false,
        }
    }

    fn secrets(pairs: &[(&str, &str)]) -> Secrets {
        let pairs: Vec<(String, Vec<u8>)> = pairs
            .iter()
            .map(|(r, v)| (r.to_string(), v.as_bytes().to_vec()))
            .collect();
        Secrets::new(&pairs, &key()).unwrap()
    }

    fn mark(rule: &str) -> String {
        format!("{}{rule}]", concat!("[", "REDACTED", ":"))
    }

    #[test]
    fn redact_str_three_ways() {
        let s = secrets(&[
            ("long", "abcdefghij"),
            ("num", "123456789012"),
            ("short", "xyz"),
        ]);
        let mut counts = Counts::new();
        let out = redact_str(
            b"abcdefghij abcdefghijabcdefghij 123456789012 1234567890123 xyz xyzw",
            &s,
            &mut counts,
        )
        .unwrap();
        let want = format!(
            "{l} {l}{l} {n} 1234567890123 {s} xyzw",
            l = mark("long"),
            n = mark("num"),
            s = mark("short")
        );
        assert_eq!(String::from_utf8(out).unwrap(), want);
        assert_eq!(counts.get("long"), Some(&3));
        assert_eq!(counts.get("num"), Some(&1));
        assert_eq!(counts.get("short"), Some(&1));
    }

    #[test]
    fn short_values_inside_markers_are_left_alone() {
        let s = secrets(&[("short", "abc")]);
        let mut counts = Counts::new();
        let text = format!("abc {} abc", mark("abc"));
        let out = redact_str(text.as_bytes(), &s, &mut counts).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{m} {} {m}", mark("abc"), m = mark("short"))
        );
        assert_eq!(counts.get("short"), Some(&2));
    }

    #[test]
    fn b64_and_decode_ignore() {
        assert_eq!(b64encode(b""), b"");
        assert_eq!(b64encode(b"f"), b"Zg==");
        assert_eq!(b64encode(b"fo"), b"Zm8=");
        assert_eq!(b64encode(b"foo"), b"Zm9v");
        assert_eq!(b64encode(b"\xff\xfe\xfd\xfc"), b"//79/A==");
        assert_eq!(decode_ignore(b"a\xffb\xed\xa0\x80c\xe1\x88"), b"abc");
    }

    #[test]
    fn json_dicts_and_media() {
        let s = secrets(&[("long", "abcdefghij")]);
        let removals = Removals::new();
        let mut counts = Counts::new();
        let doc = crate::json::parse(br#"{"a":"abcdefghij","a":"x","n":{"k":1,"k":2}}"#).unwrap();
        let out = JsonRebuild {
            secrets: &s,
            removals: &removals,
            counts: &mut counts,
        }
        .rebuild(&doc)
        .unwrap();
        assert_eq!(crate::json::write(&out), br#"{"a":"x","n":{"k":2}}"#);
        // both values were rebuilt: the one dropped by the dict counts too
        assert_eq!(counts.get("long"), Some(&1));
    }

    #[test]
    fn form_round_trip() {
        let s = secrets(&[("long", "abcdefghij")]);
        let mut counts = Counts::new();
        let out = rebuild_form(b"a=abcdefghij+x&&b&c=%zz%E1%88%B0", &s, &mut counts).unwrap();
        let m = String::from_utf8(quote(mark("long").as_bytes())).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("a={m}%20x&b=&c=%25zz%E1%88%B0")
        );
    }
}
