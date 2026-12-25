//! Python's `str.splitlines()`, `str.strip()` and `str.split()` as 0.6.0 reads its files
//! with them, on Python 3.12's tables (aidlp_scan's `PyChar`): one implementation for every
//! file the proxy reads (domains.txt, options.conf, the value lists, allow.txt). Also
//! `repr()`, which 0.6.0's messages show values with (the proxy's option warnings, and the
//! ai-dlp commands through `aidlp_cli::py::repr`).

use aidlp_scan::text::{PyChar, py_chars};
use std::fmt::Write as _;

/// Python's `str.splitlines()` of a text in surrogatepass form: the lines, without their
/// ends (\n, \r, \r\n, \v, \f, \x1c, \x1d, \x1e, \x85, U+2028, U+2029), and no empty last
/// line after a final end.
pub fn py_splitlines(text: &[u8]) -> Vec<&[u8]> {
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

pub fn is_space(c: char) -> bool {
    PyChar::Char(c).is_space()
}

/// Python's `str.strip()`.
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// The first word of Python's `str.split()`.
pub fn first_word(s: &str) -> Option<&str> {
    s.split(is_space).find(|w| !w.is_empty())
}

/// [`py_splitlines`] of a text that is valid UTF-8.
pub fn py_splitlines_str(text: &str) -> Vec<&str> {
    py_splitlines(text.as_bytes())
        .into_iter()
        // Lines end before a line break, so each is whole UTF-8.
        .map(|l| std::str::from_utf8(l).unwrap_or_default())
        .collect()
}

/// Python 3.12's `repr(s)` of a `str` in surrogatepass form (a `&str` is one): single
/// quotes unless the text holds `'` and no `"`; the quote and `\` escaped; `\t`, `\n`,
/// `\r`; other characters below U+0020 and U+007F as `\xNN`; characters Python does not
/// print (`str.isprintable`) as `\xNN`, `\uNNNN` or `\UNNNNNNNN`; everything else as it
/// is.
pub fn py_repr(s: impl AsRef<[u8]>) -> String {
    let s = s.as_ref();
    let has = |b: u8| s.contains(&b);
    let quote = if has(b'\'') && !has(b'"') { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for (_, c) in py_chars(s) {
        match c {
            PyChar::Char(ch) if ch == quote || ch == '\\' => {
                out.push('\\');
                out.push(ch);
            }
            PyChar::Char('\t') => out.push_str("\\t"),
            PyChar::Char('\n') => out.push_str("\\n"),
            PyChar::Char('\r') => out.push_str("\\r"),
            PyChar::Char(ch) if ch < ' ' || ch == '\x7f' => {
                let _ = write!(out, "\\x{:02x}", ch as u32);
            }
            PyChar::Char(ch) if ch.is_ascii() => out.push(ch),
            PyChar::Char(ch) if c.is_printable() => out.push(ch),
            _ => {
                let code = c.code();
                let _ = match code {
                    0..=0xff => write!(out, "\\x{code:02x}"),
                    0x100..=0xffff => write!(out, "\\u{code:04x}"),
                    _ => write!(out, "\\U{code:08x}"),
                };
            }
        }
    }
    out.push(quote);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repr_quotes() {
        assert_eq!(py_repr("a"), "'a'");
        assert_eq!(py_repr("it's"), "\"it's\"");
        assert_eq!(py_repr("it's \"x\""), "'it\\'s \"x\"'");
        assert_eq!(py_repr("\\"), "'\\\\'");
        assert_eq!(py_repr("\u{1}\u{7f}\u{a0}é"), "'\\x01\\x7f\\xa0é'");
    }
}
