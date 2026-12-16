//! Redaction markers: the keyed fingerprint of a value and the placeholder written in its
//! place. Mirrors `fingerprint`, `marker_id` and `placeholder` in core/ai_dlp.py.

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Characters of the fingerprint that make a marker's id (`MARKER_ID_LEN` in ai_dlp.py).
pub const MARKER_ID_LEN: usize = 4;

/// How every marker starts. Written in pieces so no marker-shaped text sits in the source.
const PREFIX: &str = concat!("[", "REDACTED", ":");

const HEX: &[u8; 16] = b"0123456789abcdef";

/// HMAC-SHA256 of `value` under `key`, as lowercase hex.
pub fn fingerprint(key: &[u8], value: &[u8]) -> String {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(value);
    let digest = mac.finalize().into_bytes();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
    out
}

/// The first `MARKER_ID_LEN` characters of the fingerprint.
pub fn marker_id(key: &[u8], value: &[u8]) -> String {
    fingerprint(key, value)[..MARKER_ID_LEN].to_string()
}

/// `<PREFIX>rule]`, or `<PREFIX>rule:id]` when marker ids are on and there is a value.
pub fn placeholder(key: &[u8], ids: bool, rule: &str, value: Option<&[u8]>) -> Vec<u8> {
    let mut out = PREFIX.as_bytes().to_vec();
    out.extend_from_slice(rule.as_bytes());
    if let (true, Some(v)) = (ids, value) {
        out.push(b':');
        out.extend_from_slice(marker_id(key, v).as_bytes());
    }
    out.push(b']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_hmac_sha256_hex() {
        // RFC 4231 test case 2.
        assert_eq!(
            fingerprint(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn placeholder_forms() {
        let key = [7u8; 32];
        let bare = format!("{PREFIX}x]").into_bytes();
        assert_eq!(placeholder(&key, true, "x", None), bare);
        assert_eq!(placeholder(&key, false, "x", Some(b"v")), bare);
        let with_id = placeholder(&key, true, "x", Some(b"v"));
        let start = format!("{PREFIX}x:").into_bytes();
        assert_eq!(with_id.len(), start.len() + MARKER_ID_LEN + 1);
        assert!(with_id.starts_with(&start) && with_id.ends_with(b"]"));
    }
}
