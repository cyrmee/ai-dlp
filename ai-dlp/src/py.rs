//! Python's formatting, ordering and error text, which 0.6.0's output is made of.
//!
//! Text is taken in the form the scan engine uses for Python `str`s
//! (`aidlp_scan::text`): UTF-8, with a lone surrogate as its 3-byte sequence and a byte
//! that is not UTF-8 as the surrogate surrogateescape decodes it to (U+DC80..U+DCFF). A
//! `&str` is such a text too.

use aidlp_scan::text::{decode_surrogateescape, py_chars, py_len};
use std::path::{Path, PathBuf};

/// Python 3.12's `repr(s)` of a `str` (`proxy::pytext::py_repr`, which the proxy's
/// messages use too): single quotes unless the text holds `'` and no `"`; the quote and `\`
/// escaped; `\t`, `\n`, `\r`; other characters below U+0020 and U+007F as `\xNN`;
/// characters Python does not print (`str.isprintable`) as `\xNN`, `\uNNNN` or
/// `\UNNNNNNNN`; everything else as it is.
pub fn repr(s: impl AsRef<[u8]>) -> String {
    proxy::pytext::py_repr(s)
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

/// `s` as Python writes it to stderr (UTF-8, errors `backslashreplace`): a lone surrogate
/// as `\uXXXX`, so a byte that is not UTF-8 (surrogateescape's U+DC80..U+DCFF, whether
/// given decoded or raw) as `\udcNN`; everything else as it is.
pub fn backslashreplace(s: impl AsRef<[u8]>) -> Vec<u8> {
    use aidlp_scan::text::PyChar;
    let s = s.as_ref();
    if std::str::from_utf8(s).is_ok() {
        return s.to_vec();
    }
    let mut out = Vec::with_capacity(s.len());
    for (i, c) in py_chars(s) {
        match c {
            PyChar::Surrogate(u) => out.extend_from_slice(format!("\\u{u:04x}").as_bytes()),
            PyChar::Escaped(b) => out.extend_from_slice(format!("\\udc{b:02x}").as_bytes()),
            PyChar::Char(_) => out.extend_from_slice(&s[i..i + c.len_utf8()]),
        }
    }
    out
}

/// `len(s)`: characters, a lone surrogate (or a byte that is not UTF-8) counted as one.
pub fn len(s: impl AsRef<[u8]>) -> usize {
    py_len(s.as_ref())
}

/// `len(raw.decode("utf-8", "surrogateescape"))`: characters, each byte that is not UTF-8
/// counted as one (so a surrogate's three bytes are three, where [`len`] of a text that
/// holds the surrogate counts one).
pub fn raw_len(raw: &[u8]) -> usize {
    len(decode_surrogateescape(raw))
}

/// `int(s)`: Python's whitespace around it, a sign, digits of any script with single `_`
/// between them; None where Python raises ValueError. Past 128 bits it saturates.
pub fn int(s: &str) -> Option<i128> {
    use aidlp_scan::text::PyChar;
    // int() strips the C library's six spaces and the ones past ASCII, but not
    // U+001C..U+001F, which str.strip() does.
    let s = s.trim_matches(|c: char| {
        matches!(c, ' ' | '\t'..='\r') || (!c.is_ascii() && proxy::pytext::is_space(c))
    });
    let (negative, digits) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let (mut n, mut count, mut after_digit) = (0i128, 0, false);
    for c in digits.chars() {
        if c == '_' && after_digit {
            after_digit = false;
            continue;
        }
        n = n.saturating_mul(10).saturating_add(digit(c)?);
        count += 1;
        after_digit = true;
    }
    if !after_digit || count > aidlp_scan::json::INT_MAX_STR_DIGITS {
        return None;
    }
    return Some(if negative { -n } else { n });

    /// `unicodedata.decimal(c)`: each script's digits are a run from 0 to 9 (the
    /// mathematical ones, five runs end to end).
    fn digit(c: char) -> Option<i128> {
        let decimal = |c: char| PyChar::Char(c).is_decimal();
        if c.is_ascii() || !decimal(c) {
            return c.to_digit(10).map(i128::from);
        }
        let before = (1..c as u32)
            .take_while(|i| char::from_u32(c as u32 - i).is_some_and(decimal))
            .count();
        Some(before as i128 % 10)
    }
}

/// `sorted()` of values read as Python reads them (`raw.decode("utf-8",
/// "surrogateescape")`): by code point, so a byte that is not UTF-8 (U+DC80..U+DCFF) sorts
/// after U+D7FF and before U+E000, not by its byte value. Equal values keep their order.
pub fn sort(values: &mut [Vec<u8>]) {
    values.sort_by_cached_key(|v| code_points(v));
}

/// The code points of `raw` decoded with surrogateescape.
pub(crate) fn code_points(raw: &[u8]) -> Vec<u32> {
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

/// `Path(p)`: the path as Python's pathlib keeps it, with repeated slashes and `.` parts
/// dropped (`/etc//ai-dlp/./x/` is `/etc/ai-dlp/x`; two leading slashes stay, as POSIX
/// allows), and `.` for an empty path.
pub fn pathlib(p: &Path) -> PathBuf {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let raw = p.as_os_str().as_bytes();
    let root: &[u8] = if raw.starts_with(b"//") && !raw.starts_with(b"///") {
        b"//"
    } else if raw.starts_with(b"/") {
        b"/"
    } else {
        b""
    };
    let parts: Vec<&[u8]> = raw
        .split(|&b| b == b'/')
        .filter(|part| !part.is_empty() && *part != b".")
        .collect();
    if root.is_empty() && parts.is_empty() {
        return PathBuf::from(".");
    }
    let out = [root, &parts.join(&b'/')].concat();
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// `str(Path(p))` ([`pathlib`]). Bytes that are not UTF-8 are shown replaced.
pub fn path(p: &Path) -> String {
    pathlib(p).to_string_lossy().into_owned()
}

/// `Path(p).expanduser()` (Python 3.12's pathlib): a first part `~` becomes `$HOME` (the
/// account's home folder when HOME is not set), `~name` that account's home folder; any
/// other path is returned as it is. Err when the home folder cannot be found (pathlib's
/// `RuntimeError: Could not determine home directory.`), as for an unknown account.
pub fn expanduser(p: &str) -> Result<String, String> {
    let shown = path(Path::new(p));
    let Some(rest) = shown.strip_prefix('~') else {
        return Ok(shown);
    };
    let (name, tail) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    let home = if name.is_empty() {
        match crate::env::var("HOME") {
            Some(home) => Some(home.to_string_lossy().into_owned()),
            None => home_of(None),
        }
    } else {
        home_of(Some(name))
    };
    let Some(home) = home else {
        return Err("Could not determine home directory.".to_string());
    };
    // os.path.expanduser: the home folder without its trailing slashes, then the rest;
    // "/" when that leaves nothing.
    let joined = format!("{}{tail}", home.trim_end_matches('/'));
    Ok(if joined.is_empty() {
        "/".to_string()
    } else {
        joined
    })
}

/// The home folder of account `name` (None: this process's account) from the password
/// database (`pwd.getpwnam`, `pwd.getpwuid(os.getuid())`).
fn home_of(name: Option<&str>) -> Option<String> {
    let name = match name {
        Some(n) => Some(std::ffi::CString::new(n).ok()?),
        None => None,
    };
    let mut buf = vec![0u8; 16 << 10];
    // SAFETY: getpwnam_r/getpwuid_r write the entry into `pwd` and its strings into `buf`
    // (its length given); `found` points at `pwd` on success. pw_dir is read before `buf`
    // goes out of scope.
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        let rc = match &name {
            Some(n) => libc::getpwnam_r(
                n.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut found,
            ),
            None => libc::getpwuid_r(
                libc::getuid(),
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut found,
            ),
        };
        if rc != 0 || found.is_null() || pwd.pw_dir.is_null() {
            return None;
        }
        Some(
            std::ffi::CStr::from_ptr(pwd.pw_dir)
                .to_string_lossy()
                .into_owned(),
        )
    }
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
    fn int_like_python() {
        for (s, want) in [
            ("7", Some(7)),
            (" +1_0\n", Some(10)),
            ("-3", Some(-3)),
            ("１６", Some(16)),
            ("٣", Some(3)),
            ("𝟗𝟎", Some(90)),
            ("", None),
            ("_1", None),
            ("1_", None),
            ("1__0", None),
            ("- 1", None),
            ("²", None),
            ("1.5", None),
        ] {
            assert_eq!(int(s), want, "{s:?}");
        }
    }

    #[test]
    fn paths_as_pathlib_shows_them() {
        assert_eq!(path(Path::new("/etc//ai-dlp/./x/")), "/etc/ai-dlp/x");
        assert_eq!(path(Path::new("//net/x")), "//net/x");
        assert_eq!(path(Path::new("///x")), "/x");
        assert_eq!(path(Path::new("")), ".");
        assert_eq!(path(Path::new("a/../b")), "a/../b");
    }

    #[test]
    fn expanduser_like_pathlib() {
        assert_eq!(expanduser("/abs/~x").unwrap(), "/abs/~x");
        assert_eq!(expanduser("rel//x").unwrap(), "rel/x");
        assert!(expanduser("~no_such_account_q9/x").is_err());
        let root = expanduser("~root/x").unwrap();
        assert!(root.ends_with("/x") && !root.starts_with('~'), "{root}");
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
