//! The allow-list fingerprint of a value.

use sha2::{Digest, Sha256};

/// HMAC-SHA256 (RFC 2104), lowercase hex: how 0.6.0 fingerprints a value for allow.txt
/// (`hmac.new(marker key, value, sha256).hexdigest()`).
pub fn fingerprint(key: &[u8], value: &str) -> String {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |b: u8| block.map(|k| k ^ b);
    let mut inner = Sha256::new();
    inner.update(pad(0x36));
    inner.update(value.as_bytes());
    let mut outer = Sha256::new();
    outer.update(pad(0x5c));
    outer.update(inner.finalize());
    outer
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
