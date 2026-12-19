//! Python's `str.splitlines()`, `str.strip()` and `str.split()` as 0.6.0 reads its files
//! with them, on Python 3.12's tables (aidlp_scan's `PyChar`): one implementation for every
//! file the proxy reads (domains.txt, options.conf, the value lists, allow.txt).

use aidlp_scan::text::{PyChar, py_chars};

/// Python's `str.splitlines()` of a text in surrogatepass form: the lines, without their
/// ends (\n, \r, \r\n, \v, \f, \x1c, \x1d, \x1e, \x85, U+2028, U+2029), and no empty last
/// line after a final end.
pub(crate) fn py_splitlines(text: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = py_chars(text).peekable();
    while let Some((i, c)) = chars.next() {
        let end = match c {
            PyChar::Char('\r') => {
                if let Some((_, PyChar::Char('\n'))) = chars.peek() {
                    chars.next();
                    i + 2
                } else {
                    i + 1
                }
            }
            PyChar::Char(
                '\n' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}'
                | '\u{2029}',
            ) => i + c.len_utf8(),
            _ => continue,
        };
        lines.push(&text[start..i]);
        start = end;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

pub(crate) fn is_space(c: char) -> bool {
    PyChar::Char(c).is_space()
}

/// Python's `str.strip()`.
pub(crate) fn py_strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// The first word of Python's `str.split()`.
pub(crate) fn first_word(s: &str) -> Option<&str> {
    s.split(is_space).find(|w| !w.is_empty())
}

/// [`py_splitlines`] of a text that is valid UTF-8.
pub(crate) fn py_splitlines_str(text: &str) -> Vec<&str> {
    py_splitlines(text.as_bytes())
        .into_iter()
        // Lines end before a line break, so each is whole UTF-8.
        .map(|l| std::str::from_utf8(l).unwrap_or_default())
        .collect()
}
