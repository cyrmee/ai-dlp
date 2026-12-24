//! Python `str` semantics over text in its internal form: the bytes of
//! `text.encode("utf-8", "surrogatepass")`, which is also how text crosses the Python/Rust
//! boundary (Python decodes replies with `.decode("utf-8", "surrogatepass")`).
//!
//! Each 3-byte sequence of a lone surrogate (ED A0..BF xx) is one character
//! (`PyChar::Surrogate`). A byte that is neither UTF-8 nor part of such a sequence, which
//! a well-formed text never holds, is one character too (`PyChar::Escaped`).
//!
//! Python's two conversions on this form are here too: `decode_surrogateescape` (a raw
//! body as Python views it, `raw.decode("utf-8", "surrogateescape")`) and `py_utf8`
//! (`_utf8()` in core/ai_dlp.py: the bytes Python hashes and looks for in a raw body).

use crate::pyre::in_ranges;
use crate::tables as t;

/// One character of a Python `str`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PyChar {
    Char(char),
    Surrogate(u16),
    Escaped(u8),
}

impl PyChar {
    /// The character's code point in Python (U+DC80..U+DCFF for an escaped byte).
    pub fn code(self) -> u32 {
        match self {
            PyChar::Char(c) => c as u32,
            PyChar::Surrogate(u) => u as u32,
            PyChar::Escaped(b) => 0xDC00 + b as u32,
        }
    }

    /// Its length in bytes in the text.
    pub fn len_utf8(self) -> usize {
        match self {
            PyChar::Char(c) => c.len_utf8(),
            PyChar::Surrogate(_) => 3,
            PyChar::Escaped(_) => 1,
        }
    }

    fn is(self, table: &[(u32, u32)]) -> bool {
        match self {
            PyChar::Char(c) => in_ranges(table, c as u32),
            _ => false,
        }
    }

    pub fn is_alnum(self) -> bool {
        self.is(t::ISALNUM)
    }
    pub fn is_alpha(self) -> bool {
        self.is(t::ISALPHA)
    }
    pub fn is_decimal(self) -> bool {
        self.is(t::ISDECIMAL)
    }
    pub fn is_digit(self) -> bool {
        self.is(t::ISDIGIT)
    }
    pub fn is_printable(self) -> bool {
        self.is(t::ISPRINTABLE)
    }
    pub fn is_space(self) -> bool {
        self.is(t::ISSPACE)
    }
    pub fn is_lower(self) -> bool {
        self.is(t::ISLOWER)
    }
    pub fn is_upper(self) -> bool {
        self.is(t::ISUPPER)
    }
    pub fn is_ascii(self) -> bool {
        matches!(self, PyChar::Char(c) if c.is_ascii())
    }
}

/// The code point and length of the UTF-8 sequence at s[i], if valid. With
/// `surrogates`, the 3-byte form of a surrogate (ED A0..BF xx) is accepted too.
fn decode_at(s: &[u8], i: usize, surrogates: bool) -> Option<(u32, usize)> {
    let b0 = *s.get(i)?;
    let cont = |k: usize| s.get(i + k).copied().filter(|b| b & 0xC0 == 0x80);
    match b0 {
        0x00..=0x7F => Some((b0 as u32, 1)),
        0xC2..=0xDF => {
            let b1 = cont(1)?;
            Some((((b0 as u32 & 0x1F) << 6) | (b1 as u32 & 0x3F), 2))
        }
        0xE0..=0xEF => {
            let b1 = cont(1)?;
            let ok = match b0 {
                0xE0 => b1 >= 0xA0,
                0xED => surrogates || b1 <= 0x9F,
                _ => true,
            };
            if !ok {
                return None;
            }
            let b2 = cont(2)?;
            Some((
                ((b0 as u32 & 0x0F) << 12) | ((b1 as u32 & 0x3F) << 6) | (b2 as u32 & 0x3F),
                3,
            ))
        }
        0xF0..=0xF4 => {
            let b1 = cont(1)?;
            let ok = match b0 {
                0xF0 => b1 >= 0x90,
                0xF4 => b1 <= 0x8F,
                _ => true,
            };
            if !ok {
                return None;
            }
            let b2 = cont(2)?;
            let b3 = cont(3)?;
            Some((
                ((b0 as u32 & 0x07) << 18)
                    | ((b1 as u32 & 0x3F) << 12)
                    | ((b2 as u32 & 0x3F) << 6)
                    | (b3 as u32 & 0x3F),
                4,
            ))
        }
        _ => None,
    }
}

/// The characters of a text, with their byte offsets.
pub struct PyChars<'a> {
    s: &'a [u8],
    i: usize,
}

impl Iterator for PyChars<'_> {
    type Item = (usize, PyChar);

    fn next(&mut self) -> Option<(usize, PyChar)> {
        let i = self.i;
        if i >= self.s.len() {
            return None;
        }
        let c = match decode_at(self.s, i, true) {
            Some((cp, n)) => {
                self.i += n;
                match char::from_u32(cp) {
                    Some(c) => PyChar::Char(c),
                    None => PyChar::Surrogate(cp as u16),
                }
            }
            None => {
                self.i += 1;
                PyChar::Escaped(self.s[i])
            }
        };
        Some((i, c))
    }
}

/// The characters of the text `s` (surrogatepass form), each with its byte offset.
pub fn py_chars(s: &[u8]) -> PyChars<'_> {
    PyChars { s, i: 0 }
}

/// The text's length in Python characters.
pub fn py_len(s: &[u8]) -> usize {
    if let Ok(text) = std::str::from_utf8(s) {
        return text.chars().count(); // std counts many bytes at once
    }
    py_chars(s).count()
}

/// The 3-byte surrogatepass form of a lone surrogate.
fn push_surrogate(out: &mut Vec<u8>, cp: u32) {
    out.extend_from_slice(&[
        0xED,
        0x80 | ((cp >> 6) & 0x3F) as u8,
        0x80 | (cp & 0x3F) as u8,
    ]);
}

/// `raw.decode("utf-8", "surrogateescape")`, as a text: every byte that is not part of valid
/// UTF-8 (by Python's rules: surrogate sequences, overlong forms, bytes F5..FF and truncated
/// sequences are not) becomes the surrogate U+DC00+byte.
pub fn decode_surrogateescape(raw: &[u8]) -> Vec<u8> {
    if std::str::from_utf8(raw).is_ok() {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 2);
    let mut i = 0;
    while i < raw.len() {
        match decode_at(raw, i, false) {
            Some((_, n)) => {
                out.extend_from_slice(&raw[i..i + n]);
                i += n;
            }
            None => {
                push_surrogate(&mut out, 0xDC00 + raw[i] as u32);
                i += 1;
            }
        }
    }
    out
}

/// `_utf8(text)`: each U+DC80..U+DCFF back to the byte it stands for (surrogateescape),
/// unless the text holds any other surrogate; then the text as it is (surrogatepass).
pub fn py_utf8(text: &[u8]) -> Vec<u8> {
    if std::str::from_utf8(text).is_ok() {
        return text.to_vec();
    }
    let escapable = py_chars(text).all(|(_, c)| match c {
        PyChar::Surrogate(u) => (0xDC80..=0xDCFF).contains(&u),
        _ => true,
    });
    if !escapable {
        return text.to_vec();
    }
    let mut out = Vec::with_capacity(text.len());
    for (i, c) in py_chars(text) {
        match c {
            PyChar::Surrogate(u) => out.push((u - 0xDC00) as u8),
            _ => out.extend_from_slice(&text[i..i + c.len_utf8()]),
        }
    }
    out
}

// --- urllib.parse ------------------------------------------------------------------------

fn always_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_.-~".contains(&b)
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// `quote(s, safe="")` of bytes. ai_dlp quotes `_utf8(value)`: pass `py_utf8(text)`.
pub fn quote(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 3);
    for &b in s {
        if always_safe(b) {
            out.push(b);
        } else {
            out.extend_from_slice(&[
                b'%',
                HEX_UPPER[(b >> 4) as usize],
                HEX_UPPER[(b & 15) as usize],
            ]);
        }
    }
    out
}

/// `quote_plus(s, safe="")`: as quote, with a space written as "+".
pub fn quote_plus(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 3);
    for &b in s {
        if b == b' ' {
            out.push(b'+');
        } else if always_safe(b) {
            out.push(b);
        } else {
            out.extend_from_slice(&[
                b'%',
                HEX_UPPER[(b >> 4) as usize],
                HEX_UPPER[(b & 15) as usize],
            ]);
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|v| v as u8)
}

/// urllib's _unquote_impl on an ASCII run: %XX sequences decoded, the rest kept.
fn unquote_ascii(run: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(run.len());
    let mut i = 0;
    while i < run.len() {
        if run[i] == b'%' {
            if let (Some(h), Some(l)) = (
                run.get(i + 1).and_then(|&b| hex_val(b)),
                run.get(i + 2).and_then(|&b| hex_val(b)),
            ) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(run[i]);
        i += 1;
    }
    out
}

/// `unquote(text)` (UTF-8, errors="replace") on a text:
/// each ASCII run is percent-decoded and decoded as UTF-8 with U+FFFD for what is not;
/// everything else (non-ASCII characters, escaped bytes, surrogates) is kept as it is.
pub fn unquote(s: &[u8]) -> Vec<u8> {
    if !s.contains(&b'%') {
        return s.to_vec();
    }
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let ascii = s[i] < 0x80;
        let mut j = i;
        while j < s.len() && (s[j] < 0x80) == ascii {
            j += 1;
        }
        if ascii {
            out.extend_from_slice(String::from_utf8_lossy(&unquote_ascii(&s[i..j])).as_bytes());
        } else {
            out.extend_from_slice(&s[i..j]);
        }
        i = j;
    }
    out
}

/// `unquote_plus(text)`: "+" is a space, then unquote.
pub fn unquote_plus(s: &[u8]) -> Vec<u8> {
    let spaced: Vec<u8> = s
        .iter()
        .map(|&b| if b == b'+' { b' ' } else { b })
        .collect();
    unquote(&spaced)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(s: &[u8]) -> Vec<u32> {
        py_chars(s).map(|(_, c)| c.code()).collect()
    }

    #[test]
    fn chars_of_a_text() {
        assert_eq!(codes("aሰ😀".as_bytes()), vec![0x61, 0x1230, 0x1F600]);
        // A surrogate's 3-byte form is one character, wherever it is.
        assert_eq!(codes(b"a\xed\xa0\x80b"), vec![0x61, 0xD800, 0x62]);
        assert_eq!(codes(b"\xed\xa0\x80\xff"), vec![0xD800, 0xDCFF]);
        // Malformed bytes (not a text's form) are one character each.
        assert_eq!(codes(b"\xe2\x82a"), vec![0xDCE2, 0xDC82, 0x61]);
        assert_eq!(py_len(b"\xe2\x82a"), 3);
        assert_eq!(py_len("ሰላም".as_bytes()), 3);
    }

    #[test]
    fn conversions() {
        // raw.decode("utf-8", "surrogateescape"): a surrogate's 3 bytes are 3 escapes.
        assert_eq!(
            decode_surrogateescape(b"a\xed\xb2\x80"),
            b"a\xed\xb3\xad\xed\xb2\xb2\xed\xb2\x80"
        );
        assert_eq!(py_len(&decode_surrogateescape(b"a\xed\xb2\x80")), 4);
        assert_eq!(
            decode_surrogateescape(b"\xc0\x80"),
            b"\xed\xb3\x80\xed\xb2\x80"
        );
        assert_eq!(decode_surrogateescape("ሰ".as_bytes()), "ሰ".as_bytes());
        // _utf8: escapes back to bytes, unless another surrogate is there.
        assert_eq!(
            py_utf8(&decode_surrogateescape(b"a\xff\xed\xa0\x80")),
            b"a\xff\xed\xa0\x80"
        );
        assert_eq!(
            py_utf8(b"\xed\xb3\xbf\xed\xa0\x80"),
            b"\xed\xb3\xbf\xed\xa0\x80"
        );
        assert_eq!(py_utf8(b"\xed\xb3\xbf"), b"\xff");
    }

    #[test]
    fn char_classes() {
        let c = |s: &str| PyChar::Char(s.chars().next().unwrap());
        assert!(c("ሰ").is_alpha() && c("١").is_decimal() && c("\u{85}").is_space());
        assert!(!PyChar::Surrogate(0xD800).is_printable() && !PyChar::Escaped(0xFF).is_alnum());
    }

    #[test]
    fn quoting() {
        assert_eq!(quote(b"a b/~\xff"), b"a%20b%2F~%FF");
        assert_eq!(quote_plus(b"a b+"), b"a+b%2B");
        assert_eq!(unquote(b"%41%e1%88%b0%zz%"), "Aሰ%zz%".as_bytes());
        assert_eq!(unquote(b"%ED%A0%80"), "\u{fffd}\u{fffd}\u{fffd}".as_bytes());
        assert_eq!(unquote_plus(b"a+b%2B\xff"), b"a b+\xff");
    }
}
