//! `ai-dlp admin allow-values [--fp HEX]...`: 0.6.0's linux/allow-values, which runs
//! `aidlp_tool.py allow /etc/ai-dlp/allow.txt /var/lib/ai-dlp/marker.key "$@"`
//! (core/aidlp_tool.py `cmd_allow`).
//!
//! - Each `--fp` takes a fingerprint of 64 hex digits, kept in lower case; any other
//!   argument is refused, `bad argument: <its first 20 characters>` on stderr, exit 2
//!   ([`parse_args`], which `ai-dlp allow` runs too before it elevates).
//! - The values on stdin (when it is not a terminal; empty lines skipped) become
//!   HMAC-SHA256 fingerprints under marker.key, of their bytes as they came.
//! - Fingerprints allow.txt does not have yet (by each line's first word) are appended as
//!   `<fp>  # YYYY-MM-DD` (the local date); the file is rewritten line by line
//!   ([`super::write_atomic`], 0644 when new, an existing file keeps its owner and mode).
//! - Prints `Marked N value(s) as not secret.`; never a value.
//!
//! Where 0.6.0 stopped with a traceback (no marker.key, an allow.txt that is not UTF-8),
//! one line `ai-dlp: ...` on stderr, exit 1, and nothing written. Stricter than 0.6.0: the
//! arguments are checked before marker.key is read; marker.key and allow.txt are read only
//! as regular files with one link, never through a link; stdin is read up to 64 MiB.

use super::{AdminPaths, MARKER_KEY_LIMIT, Owner};
use crate::out::Out;
use proxy::pytext::{first_word, py_splitlines, py_splitlines_str};
use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{self, Write};

/// The fingerprints the arguments give (`--fp HEX`, lower case), or the line 0.6.0 prints
/// for the first bad argument: `bad argument: <first 20 characters>`, as Python writes it to
/// stderr (a byte that is not UTF-8 as `\udcNN`).
pub fn parse_args(args: &[OsString]) -> Result<Vec<String>, Vec<u8>> {
    let mut fps = Vec::new();
    let mut rest = args;
    while let Some(first) = rest.first() {
        match rest {
            [flag, hex, ..] if flag == "--fp" && is_fingerprint(hex.as_encoded_bytes()) => {
                fps.push(hex.to_string_lossy().to_ascii_lowercase());
                rest = &rest[2..];
            }
            _ => {
                let arg = super::py_arg(first);
                let mut line = b"bad argument: ".to_vec();
                line.extend(crate::py::backslashreplace(crate::py::chars(&arg, 20)));
                line.push(b'\n');
                return Err(line);
            }
        }
    }
    Ok(fps)
}

/// `re.fullmatch(r"[0-9a-fA-F]{64}", s)`.
fn is_fingerprint(s: &[u8]) -> bool {
    s.len() == 64 && s.iter().all(u8::is_ascii_hexdigit)
}

/// The helper: see the module doc.
pub fn run(args: &[OsString]) -> i32 {
    let mut fps = match parse_args(args) {
        Ok(fps) => fps,
        Err(line) => {
            let _ = io::stderr().write_all(&line);
            return 2;
        }
    };
    let paths = AdminPaths::get();
    let key = match super::read_private(&paths.marker_key, MARKER_KEY_LIMIT) {
        Ok(key) => key,
        Err(e) => return fail("cannot read the marker key", &e, &paths.marker_key),
    };
    let input = match super::read_stdin() {
        Ok(input) => input.unwrap_or_default(),
        Err(e) => {
            eprintln!("ai-dlp: cannot read the values: {e}; nothing was written");
            return 1;
        }
    };
    // sys.stdin's text (surrogateescape, universal newlines), `splitlines()`, each value
    // encoded back with surrogateescape: the bytes of each line as they came.
    for value in py_splitlines(&input) {
        if !value.is_empty() {
            let text = aidlp_scan::text::decode_surrogateescape(value);
            fps.push(aidlp_scan::marker::fingerprint(&key, &text));
        }
    }
    let raw = match super::read_private(&paths.allow, super::INPUT_LIMIT) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return fail("cannot read the allow list", &e, &paths.allow),
    };
    let existing = match std::str::from_utf8(&raw) {
        Ok(text) => py_splitlines_str(text),
        Err(e) => {
            let why = crate::commands::config::utf8_error(&raw, &e);
            eprintln!(
                "ai-dlp: cannot read the allow list: {}: {why}",
                crate::py::path(&paths.allow)
            );
            return 1;
        }
    };
    let have: HashSet<&str> = existing.iter().filter_map(|l| first_word(l)).collect();
    let mut seen = HashSet::new();
    let new: Vec<&String> = fps
        .iter()
        .filter(|fp| seen.insert(fp.as_str()) && !have.contains(fp.as_str()))
        .collect();
    let today = crate::time::today();
    let mut data = Vec::with_capacity(raw.len() + new.len() * 80);
    for line in &existing {
        data.extend_from_slice(line.as_bytes());
        data.push(b'\n');
    }
    for fp in &new {
        data.extend_from_slice(format!("{fp}  # {today}\n").as_bytes());
    }
    if let Err(e) = super::write_atomic(&paths.allow, &data, 0o644, Owner::Keep) {
        return fail("cannot write the allow list", &e, &paths.allow);
    }
    let mut out = Out::stdout();
    out.line(format!("Marked {} value(s) as not secret.", new.len()));
    out.exit_code(0)
}

/// One line for an error about `path` (never what it holds), exit 1.
fn fail(what: &str, e: &io::Error, path: &std::path::Path) -> i32 {
    eprintln!("ai-dlp: {what}: {}", super::error_text(e, path));
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn fingerprints_from_the_arguments() {
        let hex = "aB".repeat(32);
        assert_eq!(
            parse_args(&args(&["--fp", &hex, "--fp", &hex])).unwrap(),
            ["ab".repeat(32), "ab".repeat(32)]
        );
        assert_eq!(parse_args(&[]).unwrap(), Vec::<String>::new());
        let bad = |list: &[&str]| String::from_utf8(parse_args(&args(list)).unwrap_err()).unwrap();
        assert_eq!(bad(&["--fp"]), "bad argument: --fp\n");
        assert_eq!(bad(&["--fp", &hex[..63]]), "bad argument: --fp\n");
        assert_eq!(bad(&["--fp", &hex, "x"]), "bad argument: x\n");
        assert_eq!(
            bad(&["abcdefghijklmnopqrstuvwxyz"]),
            "bad argument: abcdefghijklmnopqrst\n"
        );
        assert_eq!(bad(&[""]), "bad argument: \n");
        assert_eq!(
            bad(&["--fp", &"\u{ff11}".repeat(64)]),
            "bad argument: --fp\n"
        );
    }
}
