//! A JSON parser and writer that read and write exactly like Python's `json` module
//! (`json.loads(bytes)` and `_json_text(obj, separators=(",", ":")).encode()` in ai_dlp.py).
//!
//! Texts (`Node::Str`, object keys) are held in surrogatepass form: a lone surrogate is its
//! 3-byte encoding; an escaped surrogate pair is joined into one 4-byte character.

use crate::text::{py_chars, PyChar};
use std::collections::HashMap;

/// Deepest nesting (arrays and objects inside each other) that is parsed. Deeper input is
/// `JsonError::TooDeep`, which the engine reports as an error so the proxy scans with Python.
pub const MAX_DEPTH: usize = 500;

/// Python's `sys.get_int_max_str_digits()` default: `json.loads` fails on longer integers.
pub const INT_MAX_STR_DIGITS: usize = 4300;

thread_local! {
    /// The limit in force on this thread (0: none).
    static INT_MAX: std::cell::Cell<usize> = const { std::cell::Cell::new(INT_MAX_STR_DIGITS) };
}

/// Runs `f` with the integer digit limit `n` (the Python process's
/// `sys.get_int_max_str_digits()`, 0 for none) on this thread.
pub fn with_int_max_str_digits<R>(n: usize, f: impl FnOnce() -> R) -> R {
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            INT_MAX.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(INT_MAX.with(|c| c.replace(n)));
    f()
}

/// The integer digit limit in force on this thread (0: none).
pub fn int_max_str_digits() -> usize {
    INT_MAX.with(|c| c.get())
}

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Null,
    Bool(bool),
    /// The text Python's `str(int)` prints.
    Int(String),
    Float(f64),
    Str(Vec<u8>),
    Array(Vec<Node>),
    /// Every pair, in order (duplicate keys included).
    Object(Vec<(Vec<u8>, Node)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonError {
    NotJson,
    TooDeep,
}

type R<T> = Result<T, JsonError>;

impl Node {
    /// Dict semantics: a repeated key keeps the position of its first occurrence and the
    /// value of its last.
    pub fn collapse_dups(&self) -> Node {
        match self {
            Node::Array(a) => Node::Array(a.iter().map(Node::collapse_dups).collect()),
            Node::Object(pairs) => {
                let mut out: Vec<(Vec<u8>, Node)> = Vec::with_capacity(pairs.len());
                let mut at: HashMap<&[u8], usize> = HashMap::with_capacity(pairs.len());
                for (k, v) in pairs {
                    let v = v.collapse_dups();
                    match at.get(k.as_slice()) {
                        Some(&i) => out[i].1 = v,
                        None => {
                            at.insert(k.as_slice(), out.len());
                            out.push((k.clone(), v));
                        }
                    }
                }
                Node::Object(out)
            }
            other => other.clone(),
        }
    }
}

// ---------------------------------------------------------------- decoding the body

fn has_escaped(text: &[u8]) -> bool {
    py_chars(text).any(|(_, c)| matches!(c, PyChar::Escaped(_)))
}

fn push_cp(out: &mut Vec<u8>, cp: u32) {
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

/// `body.decode(json.detect_encoding(body), "surrogatepass")`, as a surrogatepass text.
fn decode_body(b: &[u8]) -> R<Vec<u8>> {
    #[derive(Clone, Copy, PartialEq)]
    enum Enc {
        U8Sig,
        U8,
        U16Bom,
        U16Be,
        U16Le,
        U32Bom,
        U32Be,
        U32Le,
    }
    let enc = if b.starts_with(&[0xFF, 0xFE, 0, 0]) || b.starts_with(&[0, 0, 0xFE, 0xFF]) {
        Enc::U32Bom
    } else if b.starts_with(&[0xFF, 0xFE]) || b.starts_with(&[0xFE, 0xFF]) {
        Enc::U16Bom
    } else if b.starts_with(&[0xEF, 0xBB, 0xBF]) {
        Enc::U8Sig
    } else if b.len() >= 4 {
        if b[0] == 0 {
            if b[1] != 0 {
                Enc::U16Be
            } else {
                Enc::U32Be
            }
        } else if b[1] == 0 {
            if b[2] != 0 || b[3] != 0 {
                Enc::U16Le
            } else {
                Enc::U32Le
            }
        } else {
            Enc::U8
        }
    } else if b.len() == 2 {
        if b[0] == 0 {
            Enc::U16Be
        } else if b[1] == 0 {
            Enc::U16Le
        } else {
            Enc::U8
        }
    } else {
        Enc::U8
    };
    match enc {
        Enc::U8 | Enc::U8Sig => {
            let b = if enc == Enc::U8Sig { &b[3..] } else { b };
            if std::str::from_utf8(b).is_err() && has_escaped(b) {
                return Err(JsonError::NotJson);
            }
            Ok(b.to_vec())
        }
        Enc::U16Bom | Enc::U16Be | Enc::U16Le => {
            let (le, b) = match enc {
                Enc::U16Bom => (b[0] == 0xFF, &b[2..]),
                Enc::U16Le => (true, b),
                _ => (false, b),
            };
            if b.len() % 2 != 0 {
                return Err(JsonError::NotJson);
            }
            let units: Vec<u32> = b
                .chunks_exact(2)
                .map(|c| {
                    if le {
                        u32::from(c[0]) | u32::from(c[1]) << 8
                    } else {
                        u32::from(c[1]) | u32::from(c[0]) << 8
                    }
                })
                .collect();
            let mut out = Vec::with_capacity(b.len());
            let mut i = 0;
            while i < units.len() {
                let u = units[i];
                i += 1;
                if (0xD800..0xDC00).contains(&u)
                    && i < units.len()
                    && (0xDC00..0xE000).contains(&units[i])
                {
                    push_cp(
                        &mut out,
                        0x10000 + ((u - 0xD800) << 10) + (units[i] - 0xDC00),
                    );
                    i += 1;
                } else {
                    push_cp(&mut out, u);
                }
            }
            Ok(out)
        }
        Enc::U32Bom | Enc::U32Be | Enc::U32Le => {
            let (le, b) = match enc {
                Enc::U32Bom => (b[0] == 0xFF, &b[4..]),
                Enc::U32Le => (true, b),
                _ => (false, b),
            };
            if b.len() % 4 != 0 {
                return Err(JsonError::NotJson);
            }
            let mut out = Vec::with_capacity(b.len());
            for c in b.chunks_exact(4) {
                let cp = if le {
                    u32::from_le_bytes([c[0], c[1], c[2], c[3]])
                } else {
                    u32::from_be_bytes([c[0], c[1], c[2], c[3]])
                };
                if cp > 0x10FFFF {
                    return Err(JsonError::NotJson);
                }
                push_cp(&mut out, cp);
            }
            Ok(out)
        }
    }
}

// ---------------------------------------------------------------- parsing

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

fn hex4(s: &[u8]) -> Option<u32> {
    if s.len() < 4 {
        return None;
    }
    let mut v = 0;
    for &c in &s[..4] {
        v = v * 16 + (c as char).to_digit(16)?;
    }
    Some(v)
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn lit(&mut self, word: &[u8]) -> bool {
        if self.s[self.i..].starts_with(word) {
            self.i += word.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> R<Node> {
        match self.s.get(self.i).copied() {
            Some(b'"') => {
                self.i += 1;
                Ok(Node::Str(self.string()?))
            }
            Some(b'{') => {
                if depth >= MAX_DEPTH {
                    return Err(JsonError::TooDeep);
                }
                self.i += 1;
                self.object(depth + 1)
            }
            Some(b'[') => {
                if depth >= MAX_DEPTH {
                    return Err(JsonError::TooDeep);
                }
                self.i += 1;
                self.array(depth + 1)
            }
            Some(b'n') if self.lit(b"null") => Ok(Node::Null),
            Some(b't') if self.lit(b"true") => Ok(Node::Bool(true)),
            Some(b'f') if self.lit(b"false") => Ok(Node::Bool(false)),
            Some(b'N') if self.lit(b"NaN") => Ok(Node::Float(f64::NAN)),
            Some(b'I') if self.lit(b"Infinity") => Ok(Node::Float(f64::INFINITY)),
            Some(b'-') if self.s[self.i..].starts_with(b"-Infinity") => {
                self.i += 9;
                Ok(Node::Float(f64::NEG_INFINITY))
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(JsonError::NotJson),
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }

    /// `-?(0|[1-9]\d*)(\.\d+)?([eE][-+]?\d+)?`; whatever follows is left to the caller, which
    /// fails on it (as Python's "Extra data" or "Expecting ',' delimiter").
    fn number(&mut self) -> R<Node> {
        let start = self.i;
        let neg = self.s[self.i] == b'-';
        if neg {
            self.i += 1;
        }
        let int_start = self.i;
        match self.s.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(JsonError::NotJson),
        }
        let int_end = self.i;
        let mut float = false;
        if self.s.get(self.i) == Some(&b'.') && matches!(self.s.get(self.i + 1), Some(b'0'..=b'9'))
        {
            self.i += 1;
            self.digits();
            float = true;
        }
        if matches!(self.s.get(self.i), Some(b'e' | b'E')) {
            let mut j = self.i + 1;
            if matches!(self.s.get(j), Some(b'+' | b'-')) {
                j += 1;
            }
            if matches!(self.s.get(j), Some(b'0'..=b'9')) {
                self.i = j;
                self.digits();
                float = true;
            }
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| JsonError::NotJson)?;
        if float {
            return text
                .parse::<f64>()
                .map(Node::Float)
                .map_err(|_| JsonError::NotJson);
        }
        let digits = &text[int_start - start..int_end - start];
        let limit = int_max_str_digits();
        if limit != 0 && digits.len() > limit {
            return Err(JsonError::NotJson);
        }
        Ok(Node::Int(if neg && digits != "0" {
            text.to_string()
        } else {
            digits.to_string()
        }))
    }

    /// After the opening quote: the string's text, in surrogatepass form.
    fn string(&mut self) -> R<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let run = self.i;
            while let Some(&c) = self.s.get(self.i) {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.i += 1;
            }
            out.extend_from_slice(&self.s[run..self.i]);
            match self.s.get(self.i) {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    let esc = *self.s.get(self.i + 1).ok_or(JsonError::NotJson)?;
                    self.i += 2;
                    let c = match esc {
                        b'"' => b'"',
                        b'\\' => b'\\',
                        b'/' => b'/',
                        b'b' => 8,
                        b'f' => 12,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'u' => {
                            let mut cp = self.u_escape()?;
                            if (0xD800..0xDC00).contains(&cp)
                                && self.s[self.i..].starts_with(b"\\u")
                            {
                                let lo = hex4(&self.s[self.i + 2..]).ok_or(JsonError::NotJson)?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    self.i += 6;
                                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                }
                            }
                            push_cp(&mut out, cp);
                            continue;
                        }
                        _ => return Err(JsonError::NotJson),
                    };
                    out.push(c);
                }
                _ => return Err(JsonError::NotJson), // raw control character, or unterminated
            }
        }
    }

    fn u_escape(&mut self) -> R<u32> {
        let v = hex4(&self.s[self.i..]).ok_or(JsonError::NotJson)?;
        self.i += 4;
        Ok(v)
    }

    fn array(&mut self, depth: usize) -> R<Node> {
        let mut items = Vec::new();
        self.ws();
        if self.s.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Node::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth)?);
            self.ws();
            match self.s.get(self.i) {
                Some(b']') => {
                    self.i += 1;
                    return Ok(Node::Array(items));
                }
                Some(b',') => self.i += 1,
                _ => return Err(JsonError::NotJson),
            }
        }
    }

    fn object(&mut self, depth: usize) -> R<Node> {
        let mut pairs = Vec::new();
        self.ws();
        if self.s.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Node::Object(pairs));
        }
        loop {
            self.ws();
            if self.s.get(self.i) != Some(&b'"') {
                return Err(JsonError::NotJson);
            }
            self.i += 1;
            let key = self.string()?;
            self.ws();
            if self.s.get(self.i) != Some(&b':') {
                return Err(JsonError::NotJson);
            }
            self.i += 1;
            self.ws();
            let v = self.value(depth)?;
            pairs.push((key, v));
            self.ws();
            match self.s.get(self.i) {
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Node::Object(pairs));
                }
                Some(b',') => self.i += 1,
                _ => return Err(JsonError::NotJson),
            }
        }
    }
}

/// `json.loads(body)`, for what it accepts.
pub fn parse(body: &[u8]) -> Result<Node, JsonError> {
    let text = decode_body(body)?;
    let mut p = Parser { s: &text, i: 0 };
    p.ws();
    let node = p.value(0)?;
    p.ws();
    if p.i != text.len() {
        return Err(JsonError::NotJson);
    }
    Ok(node)
}

/// Why [`parse`] refuses `body`, in words for a person: with where it stopped, as Python's
/// `JSONDecodeError` counts it (lines and columns from 1, characters from 0), and never any
/// of the text. None when it does not refuse it.
pub fn explain_error(body: &[u8]) -> Option<String> {
    let Ok(text) = decode_body(body) else {
        return Some("not valid UTF-8, UTF-16 or UTF-32 text".to_string());
    };
    let mut p = Parser { s: &text, i: 0 };
    p.ws();
    match p.value(0) {
        Err(JsonError::TooDeep) => {
            return Some(format!("nested deeper than {MAX_DEPTH} levels"));
        }
        Err(JsonError::NotJson) => {}
        Ok(_) => {
            p.ws();
            if p.i == text.len() {
                return None;
            }
        }
    }
    let before = &text[..p.i.min(text.len())];
    let line_start = before
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |n| n + 1);
    let line = before.iter().filter(|&&b| b == b'\n').count() + 1;
    let column = py_chars(&before[line_start..]).count() + 1;
    let at = py_chars(before).count();
    Some(format!(
        "not valid JSON: line {line} column {column} (char {at})"
    ))
}

/// `_valid_json(body)`; too deep to parse is an error, as Python's RecursionError is.
pub fn is_valid(body: &[u8]) -> Result<bool, JsonError> {
    match parse(body) {
        Ok(_) => Ok(true),
        Err(JsonError::NotJson) => Ok(false),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------- writing

/// `repr(float)`, with Python json's spelling of NaN and the infinities.
pub fn py_float_repr(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f < 0.0 { "-Infinity" } else { "Infinity" }.into();
    }
    let sign = if f.is_sign_negative() { "-" } else { "" };
    if f == 0.0 {
        return format!("{sign}0.0");
    }
    // The shortest digits that read back as `f`, rounded the way Python rounds the exact
    // value (half to even); Rust's shortest form rounds a tie up.
    let mut sci = format!("{:e}", f.abs());
    let n = sci
        .split_once('e')
        .expect("exponent form")
        .0
        .replace('.', "")
        .len();
    let exact = format!("{:.*e}", n - 1, f.abs());
    if exact != sci && exact.parse::<f64>() == Ok(f.abs()) {
        sci = exact;
    }
    let (mant, exp) = sci.split_once('e').expect("exponent form");
    let digits: String = mant.chars().filter(|&c| c != '.').collect();
    let decpt = exp.parse::<i32>().expect("exponent") + 1;
    let n = digits.len() as i32;
    let body = if decpt > 16 || decpt <= -4 {
        let e = decpt - 1;
        let m = if n == 1 {
            digits
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        format!("{m}e{}{:02}", if e < 0 { '-' } else { '+' }, e.abs())
    } else if decpt <= 0 {
        format!("0.{}{digits}", "0".repeat((-decpt) as usize))
    } else if n <= decpt {
        format!("{digits}{}.0", "0".repeat((decpt - n) as usize))
    } else {
        format!(
            "{}.{}",
            &digits[..decpt as usize],
            &digits[decpt as usize..]
        )
    };
    format!("{sign}{body}")
}

fn holds_surrogate(node: &Node) -> bool {
    let in_text = |t: &[u8]| {
        std::str::from_utf8(t).is_err()
            && py_chars(t).any(|(_, c)| matches!(c, PyChar::Surrogate(_)))
    };
    match node {
        Node::Str(s) => in_text(s),
        Node::Array(a) => a.iter().any(holds_surrogate),
        Node::Object(p) => p.iter().any(|(k, v)| in_text(k) || holds_surrogate(v)),
        _ => false,
    }
}

fn u_esc(out: &mut Vec<u8>, u: u32) {
    out.extend_from_slice(format!("\\u{u:04x}").as_bytes());
}

/// `json.dumps(s, ensure_ascii=ascii)` of a text, appended to `out`.
pub fn write_string(out: &mut Vec<u8>, s: &[u8], ascii: bool) {
    out.push(b'"');
    if ascii {
        for (_, c) in py_chars(s) {
            let cp = c.code();
            match cp {
                0x22 => out.extend_from_slice(b"\\\""),
                0x5C => out.extend_from_slice(b"\\\\"),
                0x0A => out.extend_from_slice(b"\\n"),
                0x0D => out.extend_from_slice(b"\\r"),
                0x09 => out.extend_from_slice(b"\\t"),
                0x08 => out.extend_from_slice(b"\\b"),
                0x0C => out.extend_from_slice(b"\\f"),
                0x20..=0x7E => out.push(cp as u8),
                0x10000.. => {
                    let v = cp - 0x10000;
                    u_esc(out, 0xD800 | (v >> 10));
                    u_esc(out, 0xDC00 | (v & 0x3FF));
                }
                _ => u_esc(out, cp),
            }
        }
    } else {
        for &b in s {
            match b {
                b'"' => out.extend_from_slice(b"\\\""),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                8 => out.extend_from_slice(b"\\b"),
                12 => out.extend_from_slice(b"\\f"),
                0..=0x1F => u_esc(out, u32::from(b)),
                _ => out.push(b),
            }
        }
    }
    out.push(b'"');
}

/// The separators between items and between a key and its value.
type Seps = (&'static [u8], &'static [u8]);

/// `_json_text`'s compact separators.
const COMPACT: Seps = (b",", b":");

fn write_node(out: &mut Vec<u8>, node: &Node, ascii: bool, seps: Seps) {
    match node {
        Node::Null => out.extend_from_slice(b"null"),
        Node::Bool(true) => out.extend_from_slice(b"true"),
        Node::Bool(false) => out.extend_from_slice(b"false"),
        Node::Int(i) => out.extend_from_slice(i.as_bytes()),
        Node::Float(f) => out.extend_from_slice(py_float_repr(*f).as_bytes()),
        Node::Str(s) => write_string(out, s, ascii),
        Node::Array(a) => {
            out.push(b'[');
            for (n, v) in a.iter().enumerate() {
                if n > 0 {
                    out.extend_from_slice(seps.0);
                }
                write_node(out, v, ascii, seps);
            }
            out.push(b']');
        }
        Node::Object(p) => {
            out.push(b'{');
            for (n, (k, v)) in p.iter().enumerate() {
                if n > 0 {
                    out.extend_from_slice(seps.0);
                }
                write_string(out, k, ascii);
                out.extend_from_slice(seps.1);
                write_node(out, v, ascii, seps);
            }
            out.push(b'}');
        }
    }
}

/// `_json_text(obj, separators=(",", ":")).encode()`: text as it is, unless some string holds
/// a lone surrogate; then every character outside ASCII is a `\uXXXX` escape.
pub fn write(node: &Node) -> Vec<u8> {
    let mut out = Vec::new();
    write_node(&mut out, node, holds_surrogate(node), COMPACT);
    out
}

/// `json.dumps(obj)` (and `json.dump(obj, f)`) with Python's defaults: every character
/// outside ASCII a `\uXXXX` escape (`ensure_ascii=True`), separators `", "` and `": "`,
/// NaN and the infinities spelled as Python spells them. For files 0.6.0 writes this way
/// (the learned values, `learned.json`).
pub fn dumps(node: &Node) -> Vec<u8> {
    let mut out = Vec::new();
    write_node(&mut out, node, true, (b", ", b": "));
    out
}

/// `_json_text(obj)`: `json.dumps(obj, ensure_ascii=False)` with Python's default separators
/// (`", "` and `": "`), unless some string holds a lone surrogate; then every character
/// outside ASCII is a `\uXXXX` escape. For the files 0.6.0 writes this way (stored requests,
/// the loose-hits log).
pub fn text(node: &Node) -> Vec<u8> {
    let mut out = Vec::new();
    write_node(&mut out, node, holds_surrogate(node), (b", ", b": "));
    out
}

fn pretty(out: &mut Vec<u8>, node: &Node, ascii: bool, indent: usize, level: usize) {
    let pad = |out: &mut Vec<u8>, level: usize| {
        out.push(b'\n');
        out.resize(out.len() + indent * level, b' ');
    };
    match node {
        Node::Array(a) if !a.is_empty() => {
            out.push(b'[');
            for (n, v) in a.iter().enumerate() {
                if n > 0 {
                    out.push(b',');
                }
                pad(out, level + 1);
                pretty(out, v, ascii, indent, level + 1);
            }
            pad(out, level);
            out.push(b']');
        }
        Node::Object(p) if !p.is_empty() => {
            out.push(b'{');
            for (n, (k, v)) in p.iter().enumerate() {
                if n > 0 {
                    out.push(b',');
                }
                pad(out, level + 1);
                write_string(out, k, ascii);
                out.extend_from_slice(b": ");
                pretty(out, v, ascii, indent, level + 1);
            }
            pad(out, level);
            out.push(b'}');
        }
        other => write_node(out, other, ascii, (b", ", b": ")),
    }
}

/// `_json_text(obj, indent=n)`: as [`text`], laid out over lines with `indent` spaces per
/// level (Python's `indent=`: items separated by `","` and a new line, `": "` after a key,
/// empty arrays and objects as `[]` and `{}`).
pub fn text_indent(node: &Node, indent: usize) -> Vec<u8> {
    let mut out = Vec::new();
    pretty(&mut out, node, holds_surrogate(node), indent, 0);
    out
}

/// `json.dumps(obj, indent=n)`: as [`dumps`] (`ensure_ascii=True`), laid out as
/// [`text_indent`]. For the files 0.6.0 writes this way (the team's state.json and
/// policy.json).
pub fn dumps_indent(node: &Node, indent: usize) -> Vec<u8> {
    let mut out = Vec::new();
    pretty(&mut out, node, true, indent, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dumps_indent_is_python_json_dumps() {
        // json.dumps({"a": ["\u00e9", {}], "b": []}, indent=2), from CPython.
        let node = parse("{\"a\": [\"\u{e9}\", {}], \"b\": []}".as_bytes()).unwrap();
        assert_eq!(
            String::from_utf8(dumps_indent(&node, 2)).unwrap(),
            "{\n  \"a\": [\n    \"\\u00e9\",\n    {}\n  ],\n  \"b\": []\n}"
        );
    }

    #[test]
    fn errors_say_where() {
        for (body, want) in [
            (&b"{}"[..], None),
            (b" [1, 2] ", None),
            (b"[1 2]", Some("not valid JSON: line 1 column 4 (char 3)")),
            (
                b"[1,\n\n  x]",
                Some("not valid JSON: line 3 column 3 (char 7)"),
            ),
            (b"\xff", Some("not valid UTF-8, UTF-16 or UTF-32 text")),
        ] {
            assert_eq!(explain_error(body).as_deref(), want, "{body:?}");
            assert_eq!(parse(body).is_ok(), want.is_none());
        }
        assert_eq!(
            explain_error(&depth(MAX_DEPTH + 1)).as_deref(),
            Some("nested deeper than 500 levels")
        );
    }

    #[test]
    fn float_repr_pairs() {
        for (f, want) in [
            (1.0, "1.0"),
            (0.1, "0.1"),
            (1e16, "1e+16"),
            (1.5e-5, "1.5e-05"),
            (1e-4, "0.0001"),
            (123456789012345680.0, "1.2345678901234568e+17"),
            (-0.0, "-0.0"),
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
            (f64::NAN, "NaN"),
            (1e15, "1000000000000000.0"),
            (5e-324, "5e-324"),
            (1059438285926254.25, "1059438285926254.2"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
        ] {
            assert_eq!(py_float_repr(f), want);
        }
    }

    #[test]
    fn dumps_is_python_json_dumps() {
        // json.dumps({"1000": [["r", "a\u00e9\U0001f600\udc80\"\n", 1.5, 2, True, None]], "-1": []})
        let lone = [0xED, 0xB2, 0x80]; // U+DC80, surrogatepass
        let text = [
            b"a".as_slice(),
            "\u{e9}\u{1F600}".as_bytes(),
            &lone,
            b"\"\n",
        ]
        .concat();
        let node = Node::Object(vec![
            (
                b"1000".to_vec(),
                Node::Array(vec![Node::Array(vec![
                    Node::Str(b"r".to_vec()),
                    Node::Str(text),
                    Node::Float(1.5),
                    Node::Int("2".into()),
                    Node::Bool(true),
                    Node::Null,
                ])]),
            ),
            (b"-1".to_vec(), Node::Array(vec![])),
        ]);
        assert_eq!(
            String::from_utf8(dumps(&node)).unwrap(),
            r#"{"1000": [["r", "a\u00e9\ud83d\ude00\udc80\"\n", 1.5, 2, true, null]], "-1": []}"#
        );
        assert_eq!(parse(&dumps(&node)), Ok(node));
    }

    #[test]
    fn text_and_indent_are_python_json_text() {
        // _json_text(o) and _json_text(o, indent=2) of this document, from CPython; the
        // second form is the one a lone surrogate forces to ASCII.
        let doc = |lone: bool| {
            let mut pairs = vec![
                (
                    b"a".to_vec(),
                    Node::Array(vec![
                        Node::Int("1".into()),
                        Node::Object(vec![
                            (b"b".to_vec(), Node::Array(vec![])),
                            (b"c".to_vec(), Node::Object(vec![])),
                        ]),
                        Node::Str("\u{e9}\u{2028}".as_bytes().to_vec()),
                    ]),
                ),
                (b"d".to_vec(), Node::Str(b"x\"y".to_vec())),
                (
                    b"e".to_vec(),
                    Node::Array(vec![Node::Array(vec![
                        Node::Float(1.5),
                        Node::Null,
                        Node::Bool(true),
                    ])]),
                ),
            ];
            if lone {
                pairs.push((b"f".to_vec(), Node::Str(vec![0xED, 0xB2, 0x80])));
            }
            Node::Object(pairs)
        };
        let show = |b: Vec<u8>| String::from_utf8(b).unwrap();
        assert_eq!(
            show(text(&doc(false))),
            "{\"a\": [1, {\"b\": [], \"c\": {}}, \"\u{e9}\u{2028}\"], \"d\": \"x\\\"y\", \"e\": [[1.5, null, true]]}"
        );
        assert_eq!(
            show(text_indent(&doc(false), 2)),
            "{\n  \"a\": [\n    1,\n    {\n      \"b\": [],\n      \"c\": {}\n    },\n    \"\u{e9}\u{2028}\"\n  ],\n  \"d\": \"x\\\"y\",\n  \"e\": [\n    [\n      1.5,\n      null,\n      true\n    ]\n  ]\n}"
        );
        assert_eq!(
            show(text(&doc(true))),
            r#"{"a": [1, {"b": [], "c": {}}, "\u00e9\u2028"], "d": "x\"y", "e": [[1.5, null, true]], "f": "\udc80"}"#
        );
        assert_eq!(
            show(text_indent(&doc(true), 2)),
            "{\n  \"a\": [\n    1,\n    {\n      \"b\": [],\n      \"c\": {}\n    },\n    \"\\u00e9\\u2028\"\n  ],\n  \"d\": \"x\\\"y\",\n  \"e\": [\n    [\n      1.5,\n      null,\n      true\n    ]\n  ],\n  \"f\": \"\\udc80\"\n}"
        );
    }

    fn depth(n: usize) -> Vec<u8> {
        [vec![b'['; n], vec![b']'; n]].concat()
    }

    #[test]
    fn depth_limit() {
        assert!(parse(&depth(MAX_DEPTH)).is_ok());
        assert_eq!(parse(&depth(MAX_DEPTH + 1)), Err(JsonError::TooDeep));
        assert_eq!(parse(&vec![b'['; 1_000_000]), Err(JsonError::TooDeep));
        assert_eq!(is_valid(&depth(MAX_DEPTH + 1)), Err(JsonError::TooDeep));
        let obj = [
            b"{\"a\":".repeat(MAX_DEPTH),
            b"1".to_vec(),
            b"}".repeat(MAX_DEPTH),
        ]
        .concat();
        assert!(parse(&obj).is_ok());
    }

    #[test]
    fn surrogates_and_pairs() {
        assert_eq!(parse(br#""\ud83d""#), Ok(Node::Str(vec![0xED, 0xA0, 0xBD])));
        assert_eq!(
            parse(br#""\ud83d\ude00""#),
            Ok(Node::Str("\u{1F600}".as_bytes().to_vec()))
        );
        assert_eq!(
            write(&parse(br#""\ud83d\u0041""#).unwrap()),
            br#""\ud83dA""#
        );
    }

    #[test]
    fn dups_collapse() {
        let n = parse(br#"{"a":1,"b":2,"a":{"x":1,"x":2}}"#)
            .unwrap()
            .collapse_dups();
        assert_eq!(write(&n), br#"{"a":{"x":2},"b":2}"#);
    }
}
