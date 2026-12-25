//! Redaction markers: the keyed fingerprint of a value, the placeholder written in its
//! place, and recognising markers ai-dlp wrote. Mirrors `fingerprint`, `marker_id`,
//! `placeholder`, `is_own_marker` and `_without_markers` in core/ai_dlp.py.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::pypatterns;
use crate::pyre::{escape, Error, Rx};
use crate::text::py_utf8;

/// Characters of the fingerprint that make a marker's id (`MARKER_ID_LEN` in ai_dlp.py).
pub const MARKER_ID_LEN: usize = 4;

/// How every marker starts. Written in pieces so no marker-shaped text sits in the source;
/// public so the commands build their marker patterns from it rather than typing it out.
pub const PREFIX: &str = concat!("[", "REDACTED", ":");

const HEX: &[u8; 16] = b"0123456789abcdef";

/// `fingerprint(value)`: HMAC-SHA256 under `key` of `_utf8(value)` (value is a text), as
/// lowercase hex.
pub fn fingerprint(key: &[u8], value: &[u8]) -> String {
    let value = py_utf8(value);
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(&value);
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

/// The marker key and the marker-id setting: what markers are written with. (No `Debug`:
/// the key is secret.)
#[derive(Clone)]
pub struct MarkerKey {
    pub key: Vec<u8>,
    pub ids: bool,
}

impl MarkerKey {
    /// `placeholder(rule, value)`.
    pub fn placeholder(&self, rule: &str, value: Option<&[u8]>) -> Vec<u8> {
        placeholder(&self.key, self.ids, rule, value)
    }
}

/// The labels ai-dlp writes in markers (`MARKER_LABELS`): seeded with Python's initial set,
/// extended as rules are seen. Keeps the compiled marker pattern of the current set.
pub struct Labels {
    set: RwLock<BTreeSet<String>>,
    rx: Mutex<Option<(BTreeSet<String>, Arc<Rx>)>>,
}

impl Default for Labels {
    fn default() -> Self {
        Labels::new(pypatterns::MARKER_LABELS.iter().map(|s| s.to_string()))
    }
}

impl Labels {
    pub fn new(labels: impl IntoIterator<Item = String>) -> Labels {
        Labels {
            set: RwLock::new(labels.into_iter().collect()),
            rx: Mutex::new(None),
        }
    }

    pub fn insert(&self, label: &str) {
        if !self.contains(label) {
            self.set
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(label.to_string());
        }
    }

    pub fn contains(&self, label: &str) -> bool {
        self.set
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(label)
    }

    pub fn snapshot(&self) -> BTreeSet<String> {
        self.set.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The pattern `_without_markers` builds: a marker with one of these exact labels.
    fn marker_rx(&self) -> Result<Option<Arc<Rx>>, Error> {
        let labels = self.snapshot();
        if labels.is_empty() {
            return Ok(None);
        }
        let mut cached = self.rx.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((set, rx)) = cached.as_ref() {
            if *set == labels {
                return Ok(Some(rx.clone()));
            }
        }
        let alts: Vec<String> = labels.iter().map(|l| escape(l)).collect();
        let pattern = format!(
            "{}(?:{})(?::[0-9a-f]{{{}}})?\\]",
            concat!("\\[", "REDACTED", ":"),
            alts.join("|"),
            MARKER_ID_LEN
        );
        let rx = Arc::new(Rx::text(&pattern)?);
        *cached = Some((labels, rx.clone()));
        Ok(Some(rx))
    }
}

/// `MARKER_RX`: any marker ai-dlp writes, with or without an id (reveal finds the markers
/// it fills with it).
pub fn marker_rx() -> &'static Rx {
    static RX: OnceLock<Rx> = OnceLock::new();
    RX.get_or_init(|| Rx::pat(&pypatterns::MARKER_RX).expect("MARKER_RX compiles"))
}

/// True if value is exactly a marker ai-dlp writes (`is_own_marker`): MARKER_RX matches all
/// of it and its label is one of `labels`.
pub fn is_own_marker(value: &[u8], labels: &Labels) -> Result<bool, Error> {
    if is_own_mask(value) {
        return Ok(true);
    }
    Ok(match marker_rx().fullmatch(value)? {
        Some(m) => match m.get(1) {
            Some((a, b)) => std::str::from_utf8(&value[a..b]).is_ok_and(|l| labels.contains(l)),
            None => false,
        },
        None => false,
    })
}

/// What a value gives way to in a binary message (`replace::mask`), or a part of it: a rule
/// that finds a password by its name sees `[REDACTED]**` as one when the text is sent again.
fn is_own_mask(value: &[u8]) -> bool {
    const WORD: &[u8] = b"[REDACTED]";
    let word = value.trim_ascii_end();
    let stars = word.iter().rev().take_while(|&&b| b == b'*').count();
    let word = &word[..word.len() - stars];
    match word.len() {
        0 => stars > 0,
        // The whole word, or its end when a rule leaves the bracket out.
        _ => word == WORD || word == &WORD[1..] || (stars > 0 && WORD.ends_with(word)),
    }
}

/// `_without_markers`: text with every marker carrying one of `labels` replaced by a space.
pub fn without_markers(text: &[u8], labels: &Labels) -> Result<Vec<u8>, Error> {
    match labels.marker_rx()? {
        None => Ok(text.to_vec()),
        Some(rx) => rx.replace_all_with(text, |_| b" ".to_vec()),
    }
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
    fn fingerprint_hashes_python_utf8() {
        let key = [3u8; 32];
        // The text "\udcff" (a raw 0xFF byte as Python views it) hashes as the byte 0xFF.
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
        mac.update(b"\xff");
        let want: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(fingerprint(&key, b"\xed\xb3\xbf"), want);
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

    #[test]
    fn own_markers() {
        let labels = Labels::new(["known-secret".to_string(), "url-password".to_string()]);
        let m = |rest: &str| format!("{PREFIX}{rest}").into_bytes();
        assert!(is_own_marker(&m("known-secret]"), &labels).unwrap());
        assert!(is_own_marker(&m("known-secret:3f9a]"), &labels).unwrap());
        assert!(!is_own_marker(&m("other]"), &labels).unwrap());
        assert!(!is_own_marker(&m("known-secret]x"), &labels).unwrap());
        let mask = |s: &str| is_own_marker(s.as_bytes(), &labels).unwrap();
        for own in ["[REDACTED]", "[REDACTED]***", "REDACTED]**", "****"] {
            assert!(mask(own), "{own}");
        }
        for other in [
            "",
            "[REDACTED]x**",
            "a****",
            "REDACTED",
            "ED",
            "**a**",
            "]a*",
        ] {
            assert!(!mask(other), "{other}");
        }
        let text = [m("url-password:abcd]"), b"x".to_vec(), m("nope]")].concat();
        assert_eq!(
            without_markers(&text, &labels).unwrap(),
            [b" x".to_vec(), m("nope]")].concat()
        );
        labels.insert("nope");
        assert_eq!(without_markers(&text, &labels).unwrap(), b" x ".to_vec());
        assert_eq!(without_markers(&text, &Labels::new([])).unwrap(), text);
    }
}
