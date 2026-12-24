//! `ai-dlp admin merge-secrets`: 0.6.0's linux/merge-secrets, which `ai-dlp add-secrets`
//! elevates. Adds the values on stdin, one per line, to /etc/ai-dlp/secrets.txt.
//!
//! - The list's own lines come first, then stdin's; a line shorter than [`MIN_LEN`]
//!   characters goes, and so does one that was there before ([`merge`]).
//! - The file is root:ai-dlp 0640 (the proxy reads it, nobody else), replaced whole.
//! - Prints `ai-dlp secret list now holds N value(s).`: a count, never a value. No error
//!   holds one either: each names the file or the limit.
//! - stdin is read to its end even from a terminal, as 0.6.0's `cat` does.

use super::{AdminPaths, INPUT_LIMIT, Owner, fail};
use crate::out::Out;
use crate::py;
use std::collections::HashSet;
use std::io;

/// The shortest value the proxy looks for, in characters.
pub const MIN_LEN: usize = 4;

/// The lines of `existing`, then those of `new`, each ended by a newline: those of
/// [`MIN_LEN`] characters or more (a byte that is not UTF-8 is one), the first of equal ones.
/// Only `\n` ends a line, as for awk.
pub fn merge(existing: &[u8], new: &[u8]) -> Vec<u8> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(existing.len() + new.len() + 2);
    for line in [existing, new]
        .into_iter()
        .flat_map(|text| text.split(|&b| b == b'\n'))
    {
        if py::raw_len(line) >= MIN_LEN && seen.insert(line) {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
    }
    out
}

/// The helper: see the module doc. It takes no arguments (0.6.0 ignored any).
pub fn run(paths: &AdminPaths) -> i32 {
    let path = &paths.secrets;
    let new = match super::read_bounded(io::stdin().lock(), INPUT_LIMIT) {
        Ok(new) => new,
        Err(e) => {
            eprintln!("ai-dlp: cannot read the values: {e}; nothing was written");
            return 1;
        }
    };
    let lock = match super::lock() {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let existing = match super::read_private(path, INPUT_LIMIT) {
        Ok(existing) => existing,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return fail("cannot read the secret list", &e, path),
    };
    let merged = merge(&existing, &new);
    if let Err(e) = super::write_atomic(
        &lock,
        path,
        &merged,
        0o640,
        Owner::RootGroup(super::ACCOUNT),
    ) {
        return fail("cannot write the secret list", &e, path);
    }
    let count = merged.iter().filter(|&&b| b == b'\n').count();
    let mut out = Out::stdout();
    out.line(format!("ai-dlp secret list now holds {count} value(s)."));
    out.exit_code(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_merge_in_order_once_each() {
        assert_eq!(merge(b"", b""), b"");
        assert_eq!(
            merge(b"bbbb\nabc", b"aaaa\nbbbb\ncccc"),
            b"bbbb\naaaa\ncccc\n"
        );
        // Four characters: three bytes that are not UTF-8 (a surrogate's) and one more.
        assert_eq!(merge(b"\xed\xa0\x80", b"\xed\xa0\x80x"), b"\xed\xa0\x80x\n");
    }
}
