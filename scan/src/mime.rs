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
use crate::text::{py_chars, PyChar};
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
pub fn parse_multipart(body: &[u8], ctype: &[u8]) -> Result<Option<Vec<Leaf>>, ScanError> {
    // b"Content-Type: " + content_type.encode("latin-1", "replace") + b"\r\n\r\n" + body
    let mut raw = b"Content-Type: ".to_vec();
    for (_, c) in py_chars(ctype) {
        raw.push(match c {
            PyChar::Char(c) if (c as u32) < 256 => c as u32 as u8,
            _ => b'?',
        });
    }
    raw.extend_from_slice(b"\r\n\r\n");
    raw.extend_from_slice(body);
    let mut p = Parser::new(&raw);
    p.parsegen(0)?;
    if let Some(e) = p.error.take() {
        return Err(e);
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
    ctype: Option<CType>,
}

#[derive(Clone)]
enum Matcher {
    /// The enclosing multipart's boundary line start (`--` and the boundary).
    Boundary(Vec<u8>),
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
    /// A header outside what `parse_ctype` and `parse_cte` read.
    error: Option<ScanError>,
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
            error: None,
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
                Matcher::Boundary(sep) => boundary_match(line, sep).is_some(),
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
            ctype: None,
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
            Some(_) => self.msgs[m]
                .ctype
                .as_ref()
                .map_or("text/plain".to_string(), |c| c.main.clone()),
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
            return Err(ScanError::refused("multipart body nests too deeply"));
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
        // Every part's Content-Type is read here, and must be one `parse_ctype` reads.
        if let Some(v) = self.header(me, "content-type") {
            match parse_ctype(v) {
                Ok(c) => self.msgs[me].ctype = Some(c),
                Err(e) => {
                    self.error.get_or_insert(e);
                }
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
            let boundary = self.msgs[me]
                .ctype
                .as_ref()
                .and_then(|c| c.boundary.clone());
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
            let mut sep = b"--".to_vec();
            sep.extend_from_slice(&boundary);
            let matcher = Matcher::Boundary(sep.clone());
            let bmatch = |line: &[u8]| -> Option<bool> { boundary_match(line, &sep) };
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
                let cte = match self.header(m, "content-transfer-encoding") {
                    Some(v) => parse_cte(v)?,
                    None => String::new(),
                };
                let decoded = pybin::decode_payload(raw, &cte)
                    .map_err(|()| ScanError::raises("a multipart part has no payload to decode"))?;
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

/// A Content-Type value Rust has read: the lower-cased `type/subtype` and the boundary.
#[derive(Clone)]
struct CType {
    main: String,
    boundary: Option<Vec<u8>>,
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&+^_`{|}~.-".contains(&b)
}

fn skip_ws(v: &[u8], mut i: usize) -> usize {
    while i < v.len() && (v[i] == b' ' || v[i] == b'\t') {
        i += 1;
    }
    i
}

fn unsupported(what: &str) -> ScanError {
    ScanError::refused(format!(
        "a {what} that is not read here (Python's header parser is used instead)"
    ))
}

/// Read a Content-Type value, but only the plain forms: `type/subtype` and `; name=value`
/// parameters, a value being a token or a quoted string without backslashes (and, for the
/// boundary, without white space or `;`). On these Python's header parser gives exactly this
/// result (verified against it by fuzzing). Anything else is a ScanError: comments, RFC 2231
/// names (`*`), encoded words (`=?`), control and non-ASCII characters, backslashes, a
/// repeated or empty boundary, junk between parameters. The proxy then scans with Python.
fn parse_ctype(v: &[u8]) -> Result<CType, ScanError> {
    parse_plain_ctype(v).map_err(|e| {
        if python_raises_on_ctype(v) {
            ScanError::raises("Python's header parser raises IndexError on this Content-Type")
        } else {
            e
        }
    })
}

/// The one header shape that makes Python's email parser raise `IndexError` (and that this
/// reads exactly): `type/subtype`, plain parameters, then a last extended parameter whose
/// value is a quoted string holding only the charset and language delimiters,
/// `name*="A'B'"`, `name*="A'"` or `name*="'"` (A and B plain names, possibly empty). Python
/// then builds an empty value and fails in `stripped_value`. Anything else is not claimed.
fn python_raises_on_ctype(v: &[u8]) -> bool {
    if !v.iter().all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
        || v.windows(2).any(|w| w == b"=?")
    {
        return false;
    }
    let token = |i: usize| -> usize {
        let mut j = i;
        while j < v.len() && is_token_char(v[j]) {
            j += 1;
        }
        j
    };
    let name_char = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut i = skip_ws(v, 0);
    let t_end = token(i);
    if t_end == i || v.get(t_end) != Some(&b'/') {
        return false;
    }
    let s_end = token(t_end + 1);
    if s_end == t_end + 1 {
        return false;
    }
    i = skip_ws(v, s_end);
    while i < v.len() {
        if v[i] != b';' {
            return false;
        }
        i = skip_ws(v, i + 1);
        let n_end = {
            let mut j = i;
            while j < v.len() && (v[j].is_ascii_alphanumeric() || b"._-".contains(&v[j])) {
                j += 1;
            }
            j
        };
        if n_end == i {
            return false;
        }
        if v.get(n_end) == Some(&b'*') {
            // the extended parameter: name*="..." then the end of the header
            if !v[i..n_end].iter().all(|&b| name_char(b))
                || v.get(n_end + 1..n_end + 3) != Some(b"=\"")
            {
                return false;
            }
            let Some(close) = v[n_end + 3..].iter().position(|&b| b == b'"') else {
                return false;
            };
            let inner = &v[n_end + 3..n_end + 3 + close];
            if skip_ws(v, n_end + 4 + close) != v.len() {
                return false;
            }
            // A ' [B ']
            let Some(q1) = inner.iter().position(|&b| b == b'\'') else {
                return false;
            };
            if !inner[..q1].iter().all(|&b| name_char(b)) {
                return false;
            }
            let rest = &inner[q1 + 1..];
            // "'" and "A'" end after one delimiter, "''", "'B'" and "A'B'" after two;
            // "'B" is a HeaderParseError that Python handles
            return rest.is_empty()
                || (rest.ends_with(b"'") && rest[..rest.len() - 1].iter().all(|&b| name_char(b)));
        }
        if v.get(n_end) != Some(&b'=') {
            return false;
        }
        i = n_end + 1;
        if v.get(i) == Some(&b'"') {
            let Some(close) = v[i + 1..].iter().position(|&b| b == b'"') else {
                return false;
            };
            if v[i + 1..i + 1 + close].contains(&b'\\') {
                return false;
            }
            i += close + 2;
        } else {
            i = token(i);
        }
        i = skip_ws(v, i);
    }
    false
}

fn parse_plain_ctype(v: &[u8]) -> Result<CType, ScanError> {
    let bad = || unsupported("Content-Type header");
    if !v.iter().all(|&b| b == b'\t' || (0x20..0x7f).contains(&b)) {
        return Err(bad());
    }
    if v.windows(2).any(|w| w == b"=?") {
        return Err(bad());
    }
    let token = |i: usize| -> usize {
        let mut j = i;
        while j < v.len() && is_token_char(v[j]) {
            j += 1;
        }
        j
    };
    let mut i = skip_ws(v, 0);
    let t_end = token(i);
    if t_end == i || v.get(t_end) != Some(&b'/') {
        return Err(bad());
    }
    let s_end = token(t_end + 1);
    if s_end == t_end + 1 {
        return Err(bad());
    }
    let main = String::from_utf8_lossy(&v[i..s_end]).to_ascii_lowercase();
    i = skip_ws(v, s_end);
    let mut boundary: Option<Vec<u8>> = None;
    while i < v.len() {
        if v[i] != b';' {
            return Err(bad());
        }
        i = skip_ws(v, i + 1);
        if i >= v.len() {
            break;
        }
        let n_end = {
            let mut j = i;
            while j < v.len() && (v[j].is_ascii_alphanumeric() || b"._-".contains(&v[j])) {
                j += 1;
            }
            j
        };
        if n_end == i || v.get(n_end) != Some(&b'=') {
            return Err(bad());
        }
        let is_boundary = v[i..n_end].eq_ignore_ascii_case(b"boundary");
        i = n_end + 1;
        let value: &[u8];
        if v.get(i) == Some(&b'"') {
            let close = v[i + 1..].iter().position(|&b| b == b'"').ok_or_else(bad)? + i + 1;
            value = &v[i + 1..close];
            let ok = |b: &u8| {
                if is_boundary {
                    (0x21..0x7f).contains(b) && !b"\\;<>".contains(b)
                } else {
                    *b != b'\\'
                }
            };
            if !value.iter().all(ok) {
                return Err(bad());
            }
            i = close + 1;
        } else {
            let end = token(i);
            value = &v[i..end];
            i = end;
        }
        if is_boundary {
            if boundary.is_some() || value.is_empty() {
                return Err(bad());
            }
            boundary = Some(value.to_vec());
        }
        i = skip_ws(v, i);
    }
    Ok(CType { main, boundary })
}

/// `Content-Transfer-Encoding` as `.cte`: lower-cased; "7bit" when empty. Only plain tokens.
fn parse_cte(v: &[u8]) -> Result<String, ScanError> {
    let a = skip_ws(v, 0);
    let mut z = v.len();
    while z > a && (v[z - 1] == b' ' || v[z - 1] == b'\t') {
        z -= 1;
    }
    let t = &v[a..z];
    if t.is_empty() {
        return Ok("7bit".to_string());
    }
    if !t
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(unsupported("Content-Transfer-Encoding header"));
    }
    Ok(String::from_utf8_lossy(t).to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(body: &[u8], ctype: &[u8]) -> Vec<(String, Vec<u8>)> {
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
            leaves(body, b"multipart/mixed; boundary=b"),
            vec![
                ("text/plain".to_string(), b"hello".to_vec()),
                ("text/plain".to_string(), b"hi".to_vec()),
            ]
        );
    }

    #[test]
    fn nested_and_trailing_boundary() {
        let body = b"--o\r\nContent-Type: multipart/mixed; boundary=i\r\n\r\n--i\r\n\r\nx1\r\n--i--\r\n--o\r\n\r\ny2\r\n--o--\r\n";
        let l = leaves(body, b"multipart/mixed; boundary=o");
        assert_eq!(
            l.iter().map(|p| p.1.clone()).collect::<Vec<_>>(),
            vec![b"x1".to_vec(), b"y2".to_vec()]
        );
        // A boundary line at the very end starts one more, empty, part.
        let l = leaves(b"--b\r\n\r\nx\r\n--b\r\n", b"multipart/mixed; boundary=b");
        assert_eq!(l.len(), 2);
        assert_eq!(l[1].1, b"");
    }

    #[test]
    fn not_multipart() {
        assert!(parse_multipart(b"plain", b"multipart/mixed")
            .unwrap()
            .is_none());
        assert!(
            parse_multipart(b"no boundary line", b"multipart/mixed; boundary=b")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn plain_content_types_are_read() {
        let ok = |v: &str| parse_ctype(v.as_bytes()).unwrap();
        let c = ok("Multipart/Mixed; boundary=abc");
        assert_eq!(
            (c.main.as_str(), c.boundary),
            ("multipart/mixed", Some(b"abc".to_vec()))
        );
        assert_eq!(
            ok("multipart/mixed ; boundary=\"a=b:c\" ; x=y").boundary,
            Some(b"a=b:c".to_vec())
        );
        assert_eq!(
            ok("text/plain; charset=\"utf-8\"; name=\"a b.txt\"").boundary,
            None
        );
        for v in [
            "multipart/mixed; x*",
            "multipart/mixed; boundary=a; boundary=b",
            "multipart",
            "a/b/c",
            "multipart/mixed; boundary='abc'",
            "multipart/mixed; boundary=\"a b\"",
            "multipart/mixed; boundary=\"=?utf-8?q?b?=\"",
            "multipart/mixed; boundary=a\u{1c}",
            "multipart/mixed (c); boundary=a",
            "multipart/mixed; boundary=\"a\\b\"",
            "multipart/mixed; boundary=\"\"",
            "multipart/mixed; boundary=a junk",
        ] {
            assert!(parse_ctype(v.as_bytes()).is_err(), "{v}");
        }
    }

    #[test]
    fn real_clients_headers_are_read() {
        for (v, b) in [
            ("multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW", "----WebKitFormBoundary7MA4YWxkTrZu0gW"),
            ("multipart/form-data; boundary=---------------------------41184676334", "---------------------------41184676334"),
            ("multipart/form-data; boundary=------------------------d74496d66958873e", "------------------------d74496d66958873e"),
            ("multipart/form-data; boundary=3b8f1a2c9d7e4f60a1b2c3d4e5f60718", "3b8f1a2c9d7e4f60a1b2c3d4e5f60718"),
            ("multipart/mixed; boundary=\"===============1234567890==\"", "===============1234567890=="),
            ("multipart/related; boundary=\"----=_Part_0_123456789.1700000000000\"; type=\"text/html\"", "----=_Part_0_123456789.1700000000000"),
            ("multipart/related; type=\"application/xop+xml\"; boundary=\"uuid:0b9a1d2e-1111-2222-3333-444455556666\"; start=\"<root>\"", "uuid:0b9a1d2e-1111-2222-3333-444455556666"),
            ("multipart/form-data; charset=utf-8; boundary=\"a1b2C3\"", "a1b2C3"),
            ("multipart/mixed;boundary=abc", "abc"),
            ("multipart/form-data; boundary=abc ", "abc"),
        ] {
            let c = parse_ctype(v.as_bytes()).unwrap_or_else(|e| panic!("{v}: {e}"));
            assert_eq!(c.boundary.as_deref(), Some(b.as_bytes()), "{v}");
        }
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
        assert!(parse_multipart(&body, b"multipart/mixed; boundary=b0").is_err());
    }
}
