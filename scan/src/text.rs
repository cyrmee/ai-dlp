//! Python `str` semantics over bytes in `_utf8` form (see `_utf8` and `_from_utf8` in
//! core/ai_dlp.py).
//!
//! The Python text a byte string stands for is `_from_utf8(bytes)`: when the bytes are
//! UTF-8 except for lone surrogates in their 3-byte form, each such surrogate is one
//! character (`PyChar::Surrogate`); otherwise every byte that is not part of valid UTF-8
//! (including each byte of a surrogate's 3-byte form) is one character, U+DC80..U+DCFF in
//! Python (`PyChar::Escaped`).

use crate::pyre::in_ranges;
use crate::pytables as t;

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

    /// Its length in `_utf8` bytes.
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Valid UTF-8.
    Valid,
    /// UTF-8 with lone surrogates in their 3-byte form.
    Surrogates,
    /// Anything else: every byte outside valid UTF-8 is a character of its own.
    Escapes,
}

fn mode(s: &[u8]) -> Mode {
    if std::str::from_utf8(s).is_ok() {
        return Mode::Valid;
    }
    let mut i = 0;
    while i < s.len() {
        match decode_at(s, i, true) {
            Some((_, n)) => i += n,
            None => return Mode::Escapes,
        }
    }
    Mode::Surrogates
}

/// The characters of the Python text, with their byte offsets.
pub struct PyChars<'a> {
    s: &'a [u8],
    i: usize,
    mode: Mode,
}

impl Iterator for PyChars<'_> {
    type Item = (usize, PyChar);

    fn next(&mut self) -> Option<(usize, PyChar)> {
        let i = self.i;
        if i >= self.s.len() {
            return None;
        }
        let c = match decode_at(self.s, i, self.mode == Mode::Surrogates) {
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

/// The characters of `_from_utf8(s)`, each with its byte offset in s.
pub fn py_chars(s: &[u8]) -> PyChars<'_> {
    PyChars {
        s,
        i: 0,
        mode: mode(s),
    }
}

/// `len(_from_utf8(s))`.
pub fn py_len(s: &[u8]) -> usize {
    if std::str::from_utf8(s).is_ok() {
        return s.iter().filter(|&&b| b & 0xC0 != 0x80).count();
    }
    py_chars(s).count()
}

// --- urllib.parse ------------------------------------------------------------------------

fn always_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_.-~".contains(&b)
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// `quote(s, safe="")` of the bytes (what `quote` does to a str's UTF-8 bytes).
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

/// `unquote(text)` (UTF-8, errors="replace") on a str's `_utf8` bytes, as `_utf8` bytes:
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
    fn chars_like_from_utf8() {
        assert_eq!(codes("aሰ😀".as_bytes()), vec![0x61, 0x1230, 0x1F600]);
        assert_eq!(codes(b"a\xed\xa0\x80b"), vec![0x61, 0xD800, 0x62]);
        // Not UTF-8 even with surrogates: every bad byte is escaped, surrogate bytes too.
        assert_eq!(
            codes(b"\xed\xa0\x80\xff"),
            vec![0xDCED, 0xDCA0, 0xDC80, 0xDCFF]
        );
        assert_eq!(codes(b"\xe2\x82a"), vec![0xDCE2, 0xDC82, 0x61]);
        assert_eq!(py_len(b"\xe2\x82a"), 3);
        assert_eq!(py_len("ሰላም".as_bytes()), 3);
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
