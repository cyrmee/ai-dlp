//! Python's formatting, ordering and error text, which 0.6.0's output is made of.
//!
//! Text is taken in the form the scan engine uses for Python `str`s
//! (`aidlp_scan::text`): UTF-8, with a lone surrogate as its 3-byte sequence and a byte
//! that is not UTF-8 as the surrogate surrogateescape decodes it to (U+DC80..U+DCFF). A
//! `&str` is such a text too.

use aidlp_scan::text::{PyChar, decode_surrogateescape, py_chars, py_len};
use std::fmt::Write as _;
use std::path::Path;

/// Python 3.12's `repr(s)` of a `str`: single quotes unless the text holds `'` and no `"`;
/// the quote and `\` escaped; `\t`, `\n`, `\r`; other characters below U+0020 and U+007F as
/// `\xNN`; characters Python does not print (`str.isprintable`) as `\xNN`, `\uNNNN` or
/// `\UNNNNNNNN`; everything else as it is.
pub fn repr(s: impl AsRef<[u8]>) -> String {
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

/// `s[:n]`: the first `n` characters (a lone surrogate, or a byte that is not UTF-8, is
/// one).
pub fn chars<T: AsRef<[u8]> + ?Sized>(s: &T, n: usize) -> &[u8] {
    let s = s.as_ref();
    match py_chars(s).nth(n) {
        Some((at, _)) => &s[..at],
        None => s,
    }
}

/// `s.ljust(width)`: padded with spaces on the right to `width` characters.
pub fn ljust(s: impl AsRef<[u8]>, width: usize) -> Vec<u8> {
    let s = s.as_ref();
    let pad = width.saturating_sub(len(s));
    let mut out = Vec::with_capacity(s.len() + pad);
    out.extend_from_slice(s);
    out.resize(s.len() + pad, b' ');
    out
}

/// `s.rjust(width)`: padded with spaces on the left to `width` characters.
pub fn rjust(s: impl AsRef<[u8]>, width: usize) -> Vec<u8> {
    let s = s.as_ref();
    let pad = width.saturating_sub(len(s));
    let mut out = vec![b' '; pad];
    out.extend_from_slice(s);
    out
}

/// `len(s)`: characters, a lone surrogate (or a byte that is not UTF-8) counted as one.
pub fn len(s: impl AsRef<[u8]>) -> usize {
    py_len(s.as_ref())
}

/// `sorted()` of values read as Python reads them (`raw.decode("utf-8",
/// "surrogateescape")`): by code point, so a byte that is not UTF-8 (U+DC80..U+DCFF) sorts
/// after U+D7FF and before U+E000, not by its byte value. Equal values keep their order.
pub fn sort(values: &mut [Vec<u8>]) {
    values.sort_by_cached_key(|v| code_points(v));
}

/// The code points of `raw` decoded with surrogateescape.
fn code_points(raw: &[u8]) -> Vec<u32> {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.chars().map(|c| c as u32).collect();
    }
    let text = decode_surrogateescape(raw);
    py_chars(&text).map(|(_, c)| c.code()).collect()
}

/// `str(e)` of the `OSError` Python raises for `path`: `[Errno N] <strerror>: '<path>'`,
/// the path as `repr` shows it.
pub fn os_error(e: &std::io::Error, path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let shown = repr(decode_surrogateescape(path.as_os_str().as_bytes()));
    match e.raw_os_error() {
        Some(errno) => format!("[Errno {errno}] {}: {shown}", strerror(errno)),
        None => format!("{e}: {shown}"),
    }
}

/// The C library's message for `errno`, as Python's `os.strerror`.
pub fn strerror(errno: i32) -> String {
    let mut buf = [0u8; 256];
    // SAFETY: strerror_r (XSI; the libc crate links glibc's __xpg_strerror_r) writes a
    // NUL-terminated message of at most buf.len() bytes into buf.
    let rc = unsafe { libc::strerror_r(errno, buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return format!("Unknown error {errno}");
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repr_quotes() {
        assert_eq!(repr("a"), "'a'");
        assert_eq!(repr("it's"), "\"it's\"");
        assert_eq!(repr("it's \"x\""), "'it\\'s \"x\"'");
        assert_eq!(repr("\\"), "'\\\\'");
        assert_eq!(repr("\u{1}\u{7f}\u{a0}é"), "'\\x01\\x7f\\xa0é'");
    }

    #[test]
    fn chars_and_padding() {
        assert_eq!(chars("日本語", 2), "日本".as_bytes());
        assert_eq!(chars("ab", 5), b"ab");
        assert_eq!(ljust("日本", 4), "日本  ".as_bytes());
        assert_eq!(rjust("abc", 2), b"abc");
        // A lone surrogate (ED A0 80) and a byte that is not UTF-8 are one character each.
        let text = [b'a', 0xed, 0xa0, 0x80, 0xff, b'b'];
        assert_eq!(chars(&text, 2), &text[..4]);
        assert_eq!(chars(&text[..], 3), &text[..5]);
        assert_eq!(rjust(text, 5), [b" ".as_slice(), &text].concat());
    }

    #[test]
    fn errno_text() {
        let e = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(
            os_error(&e, Path::new("/x/y")),
            "[Errno 2] No such file or directory: '/x/y'"
        );
    }
}
