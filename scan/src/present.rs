//! Is a secret present in a text: `contains_secret` in core/ai_dlp.py, with `_is_number`,
//! `_number_rx` and `_word_rx`.
//!
//! This is the minimal form (Python's three-way logic). Task 10 replaces its body with the
//! shared matcher and keeps the signature.

use crate::cache::Lru;
use crate::extract::ScanError;
use crate::pypatterns as pp;
use crate::pyre::Rx;
use crate::text::py_len;
use std::sync::{Arc, OnceLock};

pub const SHORT_LEN: usize = pp::SHORT_LEN as usize;

/// Python's `re.escape` on a text in surrogatepass form. Every character it escapes is
/// ASCII, so working on the bytes is exact.
pub fn escape(text: &[u8]) -> Vec<u8> {
    const SPECIAL: &[u8] = b"()[]{}?*+-|^$\\.&~# \t\n\r\x0b\x0c";
    let mut out = Vec::with_capacity(text.len() + 8);
    for &b in text {
        if SPECIAL.contains(&b) {
            out.push(b'\\');
        }
        out.push(b);
    }
    out
}

fn digits_rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx::pat(&pp::_DIGITS).expect("the pattern compiles"))
}

/// `_is_number`: ID numbers and the like, matched only where they stand alone.
pub fn is_number(secret: &[u8]) -> Result<bool, ScanError> {
    Ok(digits_rx().fullmatch(secret)?.is_some())
}

/// Entries of the compiled-pattern cache (Python's `re` keeps 512), and its byte cap.
const RX_CACHE_ENTRIES: usize = 512;
const RX_CACHE_BYTES: usize = 64 << 20;

fn cached(kind: u8, before: &str, value: &[u8], after: &str) -> Result<Arc<Rx>, ScanError> {
    static C: OnceLock<Lru<Vec<u8>, Arc<Rx>>> = OnceLock::new();
    let cache =
        C.get_or_init(|| Lru::new(RX_CACHE_ENTRIES, RX_CACHE_BYTES, |k, _| k.len() * 64 + 256));
    let mut key = Vec::with_capacity(value.len() + 1);
    key.push(kind);
    key.extend_from_slice(value);
    if let Some(rx) = cache.get(&key) {
        return Ok(rx);
    }
    let mut pattern = before.as_bytes().to_vec();
    pattern.extend_from_slice(&escape(value));
    pattern.extend_from_slice(after.as_bytes());
    // A pattern that does not compile is an error, never cached.
    let rx = Arc::new(Rx::text_of(&pattern)?);
    cache.insert(key, rx.clone());
    Ok(rx)
}

/// `_number_rx(value)` for a str: not next to letters, digits, `_` or `-`, not after `.`,
/// and not before `.` and a digit.
pub fn number_rx(value: &[u8]) -> Result<Arc<Rx>, ScanError> {
    cached(b'n', pp::_NUM_BEFORE, value, pp::_NUM_AFTER)
}

/// `_word_rx(value)` for a str: not part of a longer word (letters and digits of any script).
pub fn word_rx(value: &[u8]) -> Result<Arc<Rx>, ScanError> {
    cached(b'w', pp::_WORD_BEFORE_U, value, pp::_WORD_AFTER_U)
}

/// `secret in text`, on texts in surrogatepass form (UTF-8 is self-synchronizing: a match
/// of whole characters never starts inside another one).
fn substring(text: &[u8], secret: &[u8]) -> bool {
    let Some((&first, _)) = secret.split_first() else {
        return true;
    };
    let mut at = 0;
    while let Some(i) = text[at..].iter().position(|&b| b == first) {
        let start = at + i;
        if text.len() - start < secret.len() {
            return false;
        }
        if &text[start..start + secret.len()] == secret {
            return true;
        }
        at = start + 1;
    }
    false
}

/// `contains_secret(text, secret)`.
pub fn contains_secret(text: &[u8], secret: &[u8]) -> Result<bool, ScanError> {
    if is_number(secret)? {
        return Ok(number_rx(secret)?.search_at(text, 0)?.is_some());
    }
    if py_len(secret) >= SHORT_LEN {
        return Ok(substring(text, secret));
    }
    Ok(word_rx(secret)?.search_at(text, 0)?.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_ways() {
        // a number stands alone
        assert!(contains_secret(b"id 123456789012 x", b"123456789012").unwrap());
        assert!(!contains_secret(b"id 1234567890123 x", b"123456789012").unwrap());
        assert!(!contains_secret(b"v 0.123456789012", b"123456789012").unwrap());
        // long: a plain substring
        assert!(contains_secret(b"xxpassword12xx", b"password12").unwrap());
        // short: not inside a word
        assert!(contains_secret(b"a abc b", b"abc").unwrap());
        assert!(!contains_secret(b"xabc", b"abc").unwrap());
        assert!(!contains_secret("\u{1230}abc".as_bytes(), b"abc").unwrap());
    }

    #[test]
    fn a_lone_surrogate_in_the_secret_matches() {
        let s = [b'*', 0xED, 0xB2, 0x80];
        assert!(contains_secret(&s, &s).unwrap());
    }

    #[test]
    fn escape_matches_python() {
        assert_eq!(escape(b"a.b c-d_e"), b"a\\.b\\ c\\-d_e".to_vec());
    }
}
