//! Python's email parser, as far as ai_dlp's `_multipart_views` uses it:
//! `BytesParser(policy=policy.HTTP).parsebytes(b"Content-Type: " + ctype + b"\r\n\r\n" + body)`,
//! then `walk()` over the parts and `get_payload(decode=True)` on each leaf.
//!
//! `email.feedparser` is ported line by line (including its quirks: a lone CR ends a line,
//! the end-of-part matchers of enclosing boundaries, the empty part after a trailing
//! boundary). The header values it needs (Content-Type, its boundary, Content-Transfer-
//! Encoding) are read the way `email._header_value_parser` reads them, for the cases that
//! occur; see `boundary_of`.

use crate::extract::ScanError;
use crate::pybin;
use std::collections::VecDeque;

/// Deepest nesting of parts that is parsed (Python fails with RecursionError somewhere
/// below 1000 frames); deeper input is a `ScanError`, and the proxy scans with Python.
const MAX_MIME_DEPTH: usize = 150;

/// A part that is not a container: its content type (lower case, as `get_content_type()`)
/// and `get_payload(decode=True) or b""`.
pub struct Leaf {
    pub ctype: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Parse `body` sent with `ctype`. `None`: the message is not multipart (Python notes
/// "malformed multipart body").
pub fn parse_multipart(body: &[u8], ctype: &str) -> Result<Option<Vec<Leaf>>, ScanError> {
    // b"Content-Type: " + content_type.encode("latin-1", "replace") + b"\r\n\r\n" + body
    let mut raw = b"Content-Type: ".to_vec();
    for c in ctype.chars() {
        raw.push(if (c as u32) < 256 {
            c as u32 as u8
        } else {
            b'?'
        });
    }
    raw.extend_from_slice(b"\r\n\r\n");
    raw.extend_from_slice(body);
    let mut p = Parser::new(&raw);
    p.parsegen(0)?;
    if p.crashed {
        return Err(ScanError(
            "a Content-Type header that Python cannot parse".into(),
        ));
    }
    let root = 0;
    if !matches!(p.msgs[root].payload, Payload::List(_)) {
        return Ok(None);
    }
    let mut leaves = Vec::new();
    p.leaves(root, &mut leaves)?;
    Ok(Some(leaves))
}

// ---------------------------------------------------------------- lines

/// `StringIO(newline="").readlines()`: lines end with \n, \r or \r\n, kept.
fn split_lines(b: &[u8]) -> VecDeque<&[u8]> {
    let mut out = VecDeque::new();
    let (mut s, mut i) = (0, 0);
    while i < b.len() {
        match b[i] {
            b'\n' => {
                i += 1;
                out.push_back(&b[s..i]);
                s = i;
            }
            b'\r' => {
                i += 1;
                if b.get(i) == Some(&b'\n') {
                    i += 1;
                }
                out.push_back(&b[s..i]);
                s = i;
            }
            _ => i += 1,
        }
    }
    if s < b.len() {
        out.push_back(&b[s..]);
    }
    out
}

/// `headerRE`: `^(From |[\041-\071\073-\176]*:|[\t ])`.
fn header_re(line: &[u8]) -> bool {
    if line.starts_with(b"From ") || matches!(line.first(), Some(b'\t') | Some(b' ')) {
        return true;
    }
    for &b in line {
        match b {
            b':' => return true,
            0x21..=0x39 | 0x3b..=0x7e => {}
            _ => return false,
        }
    }
    false
}

fn starts_with_newline(line: &[u8]) -> bool {
    matches!(line.first(), Some(b'\r') | Some(b'\n'))
}

/// `boundarymatch(line)`: Some(is the closing boundary) if the line is a boundary line.
fn boundary_match(line: &[u8], sep: &[u8]) -> Option<bool> {
    let rest = line.strip_prefix(sep)?;
    let (end, rest) = match rest.strip_prefix(b"--") {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let mut i = 0;
    while matches!(rest.get(i), Some(b' ') | Some(b'\t')) {
        i += 1;
    }
    match &rest[i..] {
        [] | [b'\n'] | [b'\r'] | [b'\r', b'\n'] => Some(end),
        _ => None,
    }
}

// ---------------------------------------------------------------- messages

enum Payload {
    None,
    Str(Vec<u8>),
    List(Vec<usize>),
}

struct Msg {
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    default_type: &'static str,
    payload: Payload,
}

#[derive(Clone)]
enum Matcher {
    /// The enclosing multipart's boundary; `None` can never match (a boundary with 8-bit
    /// characters, which Python's header parser turns into characters no line holds).
    Boundary(Option<Vec<u8>>),
    /// A blank line (message/delivery-status blocks).
    Blank,
}

struct Parser<'a> {
    lines: VecDeque<&'a [u8]>,
    eof: Vec<Matcher>,
    msgs: Vec<Msg>,
    stack: Vec<usize>,
    cur: Option<usize>,
    last: usize,
    /// A Content-Type header that makes Python's header parser raise.
    crashed: bool,
}

impl<'a> Parser<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Parser {
            lines: split_lines(raw),
            eof: Vec::new(),
            msgs: Vec::new(),
            stack: Vec::new(),
            cur: None,
            last: 0,
            crashed: false,
        }
    }

    /// `BufferedSubFile.readline()`: "" at the end of the input and at the line of any
    /// enclosing boundary.
    fn readline(&mut self) -> &'a [u8] {
        let Some(line) = self.lines.pop_front() else {
            return b"";
        };
        for m in self.eof.iter().rev() {
            let hit = match m {
                Matcher::Boundary(Some(sep)) => boundary_match(line, sep).is_some(),
                Matcher::Boundary(None) => false,
                Matcher::Blank => starts_with_newline(line),
            };
            if hit {
                self.lines.push_front(line);
                return b"";
            }
        }
        line
    }

    fn unread(&mut self, line: &'a [u8]) {
        self.lines.push_front(line);
    }

    fn new_message(&mut self) -> usize {
        let digest = match self.cur {
            Some(c) => self.content_type(c) == "multipart/digest",
            None => false,
        };
        let id = self.msgs.len();
        self.msgs.push(Msg {
            headers: Vec::new(),
            default_type: if digest {
                "message/rfc822"
            } else {
                "text/plain"
            },
            payload: Payload::None,
        });
        if let Some(&top) = self.stack.last() {
            match &mut self.msgs[top].payload {
                Payload::List(v) => v.push(id),
                p => *p = Payload::List(vec![id]),
            }
        }
        self.stack.push(id);
        self.cur = Some(id);
        self.last = id;
        id
    }

    fn pop_message(&mut self) {
        self.stack.pop();
        self.cur = self.stack.last().copied();
    }

    fn header(&self, m: usize, name: &str) -> Option<&[u8]> {
        self.msgs[m]
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, v)| v.as_slice())
    }

    /// `get_content_type()`.
    fn content_type(&self, m: usize) -> String {
        match self.header(m, "content-type") {
            None => self.msgs[m].default_type.to_string(),
            Some(v) => main_type(v),
        }
    }

    fn maintype(&self, m: usize) -> String {
        self.content_type(m)
            .split('/')
            .next()
            .unwrap_or("")
            .to_string()
    }

    fn set_payload(&mut self, m: usize, lines: &[&[u8]]) {
        self.msgs[m].payload = Payload::Str(lines.concat());
    }

    fn parse_headers(&mut self, m: usize, lines: &[&'a [u8]]) {
        let mut last: Option<(&[u8], Vec<&[u8]>)> = None;
        let flush = |msgs: &mut Vec<Msg>, last: &mut Option<(&[u8], Vec<&[u8]>)>| {
            if let Some((name, parts)) = last.take() {
                // header_source_parse: the value after the colon without leading blanks,
                // then the continuation lines; header_fetch_parse drops every CR and LF.
                let first = &parts[0][name.len() + 1..];
                let first = &first[first
                    .iter()
                    .position(|&b| b != b' ' && b != b'\t')
                    .unwrap_or(first.len())..];
                let mut value = Vec::new();
                for part in std::iter::once(first).chain(parts[1..].iter().copied()) {
                    value.extend(part.iter().copied().filter(|&b| b != b'\r' && b != b'\n'));
                }
                msgs[m].headers.push((name.to_vec(), value));
            }
        };
        for (lineno, &line) in lines.iter().enumerate() {
            if matches!(line[0], b' ' | b'\t') {
                if let Some((_, parts)) = last.as_mut() {
                    parts.push(line);
                }
                continue;
            }
            flush(&mut self.msgs, &mut last);
            if line.starts_with(b"From ") {
                if lineno == 0 {
                    continue;
                } else if lineno == lines.len() - 1 {
                    self.unread(line);
                    return;
                } else {
                    continue;
                }
            }
            let i = line.iter().position(|&b| b == b':').expect("a header line");
            if i == 0 {
                continue;
            }
            last = Some((&line[..i], vec![line]));
        }
        flush(&mut self.msgs, &mut last);
    }

    /// `FeedParser._parsegen`.
    fn parsegen(&mut self, depth: usize) -> Result<(), ScanError> {
        if depth > MAX_MIME_DEPTH {
            return Err(ScanError("multipart body nests too deeply".into()));
        }
        let me = self.new_message();
        let mut headers = Vec::new();
        loop {
            let line = self.readline();
            if line.is_empty() {
                break;
            }
            if !header_re(line) {
                if !starts_with_newline(line) {
                    self.unread(line);
                }
                break;
            }
            headers.push(line);
        }
        self.parse_headers(me, &headers);
        // Python reads the Content-Type header (and so parses its parameters) of every part.
        if let Some(v) = self.header(me, "content-type") {
            if boundary_of(v).is_err() {
                self.crashed = true;
            }
        }
        let ctype = self.content_type(me);
        if ctype == "message/delivery-status" {
            loop {
                self.eof.push(Matcher::Blank);
                self.parsegen(depth + 1)?;
                self.pop_message();
                self.eof.pop();
                self.readline();
                let line = self.readline();
                if line.is_empty() {
                    break;
                }
                self.unread(line);
            }
            return Ok(());
        }
        let maintype = ctype.split('/').next().unwrap_or("");
        if maintype == "message" {
            self.parsegen(depth + 1)?;
            self.pop_message();
            return Ok(());
        }
        if maintype == "multipart" {
            let boundary = boundary_of(self.header(me, "content-type").unwrap_or(b""))
                .map_err(|()| ScanError("a Content-Type header that Python cannot parse".into()))?;
            let Some(boundary) = boundary else {
                let mut lines = Vec::new();
                loop {
                    let line = self.readline();
                    if line.is_empty() {
                        break;
                    }
                    lines.push(line);
                }
                self.set_payload(me, &lines);
                return Ok(());
            };
            let (sep, matcher) = match boundary {
                Boundary::Ascii(b) => {
                    let mut s = b"--".to_vec();
                    s.extend_from_slice(&b);
                    (Some(s.clone()), Matcher::Boundary(Some(s)))
                }
                Boundary::Unmatchable => (None, Matcher::Boundary(None)),
            };
            let bmatch = |line: &[u8]| -> Option<bool> {
                sep.as_ref().and_then(|s| boundary_match(line, s))
            };
            let mut capturing_preamble = true;
            let mut preamble: Vec<&[u8]> = Vec::new();
            let mut close_seen = false;
            loop {
                let line = self.readline();
                if line.is_empty() {
                    break;
                }
                match bmatch(line) {
                    Some(true) => {
                        close_seen = true;
                        break;
                    }
                    Some(false) => {
                        if capturing_preamble {
                            capturing_preamble = false;
                            self.unread(line);
                            continue;
                        }
                        loop {
                            let l = self.readline();
                            if bmatch(l).is_none() {
                                self.unread(l);
                                break;
                            }
                        }
                        self.eof.push(matcher.clone());
                        self.parsegen(depth + 1)?;
                        // The newline before a boundary belongs to the boundary.
                        let last = self.last;
                        if self.maintype(last) != "multipart" {
                            if let Payload::Str(p) = &mut self.msgs[last].payload {
                                if p.ends_with(b"\r\n") {
                                    p.truncate(p.len() - 2);
                                } else if p.ends_with(b"\n") || p.ends_with(b"\r") {
                                    p.truncate(p.len() - 1);
                                }
                            }
                        }
                        self.eof.pop();
                        self.pop_message();
                        self.last = self.cur.expect("the multipart itself");
                    }
                    None => preamble.push(line),
                }
            }
            if capturing_preamble {
                self.set_payload(me, &preamble);
                loop {
                    if self.readline().is_empty() {
                        break;
                    }
                }
                return Ok(());
            }
            let _ = close_seen;
            return Ok(());
        }
        let mut lines = Vec::new();
        loop {
            let line = self.readline();
            if line.is_empty() {
                break;
            }
            lines.push(line);
        }
        self.set_payload(me, &lines);
        Ok(())
    }

    /// The leaves under `m` in `walk()` order, decoded.
    fn leaves(&self, m: usize, out: &mut Vec<Leaf>) -> Result<(), ScanError> {
        match &self.msgs[m].payload {
            Payload::List(children) => {
                for &c in children {
                    self.leaves(c, out)?;
                }
                Ok(())
            }
            payload => {
                let raw = match payload {
                    Payload::Str(s) => Some(s.as_slice()),
                    _ => None,
                };
                let cte = self
                    .header(m, "content-transfer-encoding")
                    .map(cte_of)
                    .unwrap_or_default();
                let decoded = pybin::decode_payload(raw, &cte)
                    .map_err(|()| ScanError("a multipart part has no payload to decode".into()))?;
                out.push(Leaf {
                    ctype: self.content_type(m).into_bytes(),
                    payload: decoded,
                });
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------- header values

/// A boundary as Python's parameter parser hands it to the feed parser.
pub enum Boundary {
    Ascii(Vec<u8>),
    Unmatchable,
}

const TSPECIAL_ENDS: &[u8] = b"()<>@,:;\"\\/[]?=";

/// White space in a header value (`WSP`): a space or a tab (CR and LF were removed when the
/// folded lines were joined).
fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

/// Skip white space and `(comments)` (which nest and take `\` escapes).
fn skip_cfws(s: &[u8], mut i: usize) -> usize {
    loop {
        while i < s.len() && is_ws(s[i]) {
            i += 1;
        }
        if i < s.len() && s[i] == b'(' {
            let mut depth = 0;
            while i < s.len() {
                match s[i] {
                    b'\\' => i += 1,
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            continue;
        }
        return i.min(s.len());
    }
}

/// What `get_content_type()` reads from a Content-Type value: the text up to the first `;`,
/// lower-cased, or `text/plain` unless it has exactly one `/`.
fn main_type(value: &[u8]) -> String {
    let end = value.iter().position(|&b| b == b';').unwrap_or(value.len());
    let main = sanitize(&value[..end]);
    let main = main.trim().to_lowercase();
    if main.matches('/').count() == 1 {
        main
    } else {
        "text/plain".to_string()
    }
}

/// What Python makes of 8-bit bytes in a header: decoded as UTF-8, bad bytes to U+FFFD.
fn sanitize(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

struct Param {
    name: Vec<u8>,
    /// The name had a `*` (an RFC 2231 section or extended value).
    starred: bool,
    section: Option<u32>,
    /// The value is still percent-encoded (and may start with `charset'language'`).
    extended: bool,
    value: Vec<u8>,
}

const VALUE_ENDS_EXTRA: &[u8] = b"*'";

/// `str.strip()` on the ASCII characters it strips: `_parseparam` strips a parameter's value,
/// and a token may hold \x0b, \x0c and \x1c-\x1f, which the header parser does not end on.
fn strip_py_ws(v: &[u8]) -> &[u8] {
    let ws = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | 0x1c..=0x1f);
    let a = v.iter().position(|b| !ws(b)).unwrap_or(v.len());
    let z = v.iter().rposition(|b| !ws(b)).map_or(a, |i| i + 1);
    &v[a..z]
}

fn value_end(s: &[u8], mut i: usize) -> usize {
    while i < s.len()
        && !is_ws(s[i])
        && !TSPECIAL_ENDS.contains(&s[i])
        && !VALUE_ENDS_EXTRA.contains(&s[i])
    {
        i += 1;
    }
    i
}

/// The parameters after the first `;`, as `get_mime_parameters` reads them. A parameter
/// without a usable value is dropped.
fn params_of(s: &[u8]) -> Result<Vec<Param>, ()> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        while i < s.len() && (s[i] == b';' || is_ws(s[i])) {
            i += 1;
        }
        if i >= s.len() {
            break;
        }
        i = skip_cfws(s, i);
        let name_start = i;
        const NAME_ENDS: &[u8] = b"()<>@,:;\"\\/[]?=*'%";
        while i < s.len() && !is_ws(s[i]) && !NAME_ENDS.contains(&s[i]) {
            i += 1;
        }
        let name = s[name_start..i].to_vec();
        let mut starred = false;
        let mut section = None;
        let mut extended = false;
        if i < s.len() && s[i] == b'*' {
            starred = true;
            i += 1;
            let ds = i;
            while i < s.len() && s[i].is_ascii_digit() {
                i += 1;
            }
            if i > ds {
                section = std::str::from_utf8(&s[ds..i])
                    .ok()
                    .and_then(|d| d.parse().ok());
                if i < s.len() && s[i] == b'*' {
                    extended = true;
                    i += 1;
                }
            } else {
                extended = true;
                if i >= s.len() && !name.is_empty() {
                    // `get_parameter` reads value[0] of nothing: Python's IndexError.
                    return Err(());
                }
            }
        }
        i = skip_cfws(s, i);
        if name.is_empty() || i >= s.len() || s[i] != b'=' {
            while i < s.len() && s[i] != b';' {
                i += 1;
            }
            continue;
        }
        i = skip_cfws(s, i + 1);
        let mut value: Option<Vec<u8>> = None;
        let mut done_extended = extended;
        if i < s.len() && s[i] == b'"' {
            i += 1;
            let mut v = Vec::new();
            while i < s.len() && s[i] != b'"' {
                if s[i] == b'\\' && i + 1 < s.len() {
                    i += 1;
                }
                v.push(s[i]);
                i += 1;
            }
            i += 1;
            value = Some(v);
        } else if i < s.len() && s[i] != b'\'' {
            let vs = i;
            i = value_end(s, i);
            if i > vs {
                value = Some(strip_py_ws(&s[vs..i]).to_vec());
            }
        }
        // charset'language'value, after the value or instead of it
        let at = skip_cfws(s, i);
        if at < s.len() && s[at] == b'\'' {
            value = None;
            if let Some(q) = s[at + 1..].iter().position(|&b| b == b'\'') {
                let rest = skip_cfws(s, at + 1 + q + 1);
                if rest < s.len() && s[rest] == b'"' {
                    let mut v = Vec::new();
                    let mut j = rest + 1;
                    while j < s.len() && s[j] != b'"' {
                        if s[j] == b'\\' && j + 1 < s.len() {
                            j += 1;
                        }
                        v.push(s[j]);
                        j += 1;
                    }
                    value = Some(v);
                    done_extended = false;
                    i = j + 1;
                } else {
                    let end = value_end(s, rest);
                    if end > rest {
                        value = Some(strip_py_ws(&pct_decode(&s[rest..end])).to_vec());
                        done_extended = false;
                    }
                    i = end;
                }
            } else {
                i = at;
            }
        }
        if let Some(value) = value {
            out.push(Param {
                name: name.to_ascii_lowercase(),
                starred,
                section,
                extended: done_extended,
                value,
            });
        }
        while i < s.len() && s[i] != b';' {
            i += 1;
        }
    }
    Ok(out)
}

fn pct_decode(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if v[i] == b'%'
            && i + 2 < v.len()
            && v[i + 1].is_ascii_hexdigit()
            && v[i + 2].is_ascii_hexdigit()
        {
            out.push(
                u8::from_str_radix(std::str::from_utf8(&v[i + 1..i + 3]).unwrap(), 16).unwrap(),
            );
            i += 3;
        } else {
            out.push(v[i]);
            i += 1;
        }
    }
    out
}

/// `get_boundary()` of a Content-Type value. Err: Python's header parser raises on it. Python's
/// `decode_params` puts the plain parameters first and the RFC 2231 ones after them.
fn boundary_of(value: &[u8]) -> Result<Option<Boundary>, ()> {
    let end = value.iter().position(|&b| b == b';').unwrap_or(value.len());
    let params = params_of(&value[end..])?;
    let bytes = match params.iter().find(|p| p.name == b"boundary" && !p.starred) {
        Some(p) => p.value.clone(),
        None => {
            let mut group: Vec<&Param> = params.iter().filter(|p| p.name == b"boundary").collect();
            if group.is_empty() {
                return Ok(None);
            }
            group.sort_by_key(|p| p.section.unwrap_or(0));
            group
                .iter()
                .flat_map(|p| {
                    if p.extended {
                        pct_decode(&p.value)
                    } else {
                        p.value.clone()
                    }
                })
                .collect()
        }
    };
    if bytes.iter().any(|&b| b >= 0x80) {
        Ok(Some(Boundary::Unmatchable))
    } else {
        Ok(Some(Boundary::Ascii(bytes)))
    }
}

/// `Content-Transfer-Encoding` as `.cte`: the first token (after comments and white space),
/// lower-cased; "7bit" when the value does not start with a token.
fn cte_of(value: &[u8]) -> String {
    let i = skip_cfws(value, 0);
    let v = &value[i..];
    if v.first()
        .map_or(true, |&b| is_ws(b) || TSPECIAL_ENDS.contains(&b))
    {
        return "7bit".to_string();
    }
    let end = v
        .iter()
        .position(|&b| is_ws(b) || TSPECIAL_ENDS.contains(&b))
        .unwrap_or(v.len());
    sanitize(&v[..end]).trim().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(body: &[u8], ctype: &str) -> Vec<(String, Vec<u8>)> {
        parse_multipart(body, ctype)
            .unwrap()
            .expect("multipart")
            .into_iter()
            .map(|l| (String::from_utf8(l.ctype).unwrap(), l.payload))
            .collect()
    }

    #[test]
    fn parts_in_order_with_decoding() {
        let body = b"--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b\r\nContent-Transfer-Encoding: base64\r\n\r\naGk=\r\n--b--\r\n";
        assert_eq!(
            leaves(body, "multipart/mixed; boundary=b"),
            vec![
                ("text/plain".to_string(), b"hello".to_vec()),
                ("text/plain".to_string(), b"hi".to_vec()),
            ]
        );
    }

    #[test]
    fn nested_and_trailing_boundary() {
        let body = b"--o\r\nContent-Type: multipart/mixed; boundary=i\r\n\r\n--i\r\n\r\nx1\r\n--i--\r\n--o\r\n\r\ny2\r\n--o--\r\n";
        let l = leaves(body, "multipart/mixed; boundary=o");
        assert_eq!(
            l.iter().map(|p| p.1.clone()).collect::<Vec<_>>(),
            vec![b"x1".to_vec(), b"y2".to_vec()]
        );
        // A boundary line at the very end starts one more, empty, part.
        let l = leaves(b"--b\r\n\r\nx\r\n--b\r\n", "multipart/mixed; boundary=b");
        assert_eq!(l.len(), 2);
        assert_eq!(l[1].1, b"");
    }

    #[test]
    fn not_multipart() {
        assert!(parse_multipart(b"plain", "multipart/mixed")
            .unwrap()
            .is_none());
        assert!(
            parse_multipart(b"no boundary line", "multipart/mixed; boundary=b")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn boundaries_as_python_reads_them() {
        let b = |v: &str| match boundary_of(v.as_bytes()).unwrap() {
            Some(Boundary::Ascii(b)) => Some(String::from_utf8(b).unwrap()),
            _ => None,
        };
        assert_eq!(b("multipart/mixed; boundary=abc"), Some("abc".into()));
        assert_eq!(
            b("multipart/mixed; BOUNDARY = \"a b\" ; x=y"),
            Some("a b".into())
        );
        assert_eq!(b("multipart/mixed; boundary=a/b"), Some("a".into()));
        assert_eq!(b("multipart/mixed; boundary='abc'"), None);
        assert_eq!(
            b("multipart/mixed; boundary*0=ab; boundary*1=cd"),
            Some("abcd".into())
        );
        assert_eq!(
            b("multipart/mixed; boundary*=utf-8''a%41"),
            Some("aA".into())
        );
        assert_eq!(main_type(b"Multipart/Mixed; x=1"), "multipart/mixed");
        assert_eq!(main_type(b"multipart/mixed/x"), "text/plain");
        assert!(boundary_of(b"multipart/mixed; x*").is_err());
    }

    #[test]
    fn deep_nesting_is_an_error() {
        let mut body = Vec::new();
        for i in 0..200 {
            body.extend_from_slice(
                format!(
                    "--b{i}\r\nContent-Type: multipart/mixed; boundary=b{}\r\n\r\n",
                    i + 1
                )
                .as_bytes(),
            );
        }
        assert!(parse_multipart(&body, "multipart/mixed; boundary=b0").is_err());
    }
}
