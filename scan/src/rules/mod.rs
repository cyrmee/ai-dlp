//! The built-in rules: `fallback_scan` and `password_rules_cached` (fallback.rs), and
//! `basic_auth_hits` and `encoded_hits` of core/ai_dlp.py.
//!
//! Python returns `sorted(set, key=len, reverse=True)` where the order of equal lengths
//! depends on the set; here the order is by length (descending), then rule, then value.

pub mod fallback;
pub mod loose;
pub mod pii;
pub mod shapes;

use crate::cache::Lru;
use crate::extract::{decoded_pairs, ScanError};
use crate::present::contains_secret;
use crate::pypatterns as pp;
use crate::pyre::Rx;
use crate::text::py_len;
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::sync::OnceLock;

pub use fallback::fallback_scan;
pub use loose::{audit_hits, entropy, not_a_secret_value};
pub use pii::{email_exempt, pii_scan};
pub use shapes::is_code;

pub const MIN_LEN: usize = pp::MIN_LEN as usize;
pub const AUDIT_CACHE_MAX: usize = pp::AUDIT_CACHE_MAX as usize;
/// Byte cap of the password-rules cache (the Python one counts entries only).
pub const PASSWORD_CACHE_BYTES: usize = 8 << 20;

/// `_NOT_SECRET_ALTS`: values that are not secrets, whatever the setting is called.
pub const NOT_SECRET_ALTS: &str = pp::_NOT_SECRET_ALTS;
/// Words of the AI services' APIs.
pub const API_WORDS: &[&str] = pp::API_WORDS;
pub const PASSWORD_RULES: &[&str] = pp::PASSWORD_RULES;

pub type Hit = (String, Vec<u8>);

/// `sorted(found, key=len, reverse=True)` with a fixed order among equals.
pub(crate) fn by_length(found: impl IntoIterator<Item = Hit>) -> Vec<Hit> {
    let mut v: Vec<Hit> = found.into_iter().collect();
    v.sort_by(cmp_length);
    v.dedup();
    v
}

/// The order of [`by_length`].
pub(crate) fn cmp_length(a: &Hit, b: &Hit) -> std::cmp::Ordering {
    (Reverse(py_len(&a.1)), &a.0, &a.1).cmp(&(Reverse(py_len(&b.1)), &b.0, &b.1))
}

fn password_cache() -> &'static Lru<[u8; 32], std::sync::Arc<Vec<Hit>>> {
    static C: OnceLock<Lru<[u8; 32], std::sync::Arc<Vec<Hit>>>> = OnceLock::new();
    C.get_or_init(|| {
        Lru::new(AUDIT_CACHE_MAX, PASSWORD_CACHE_BYTES, |_, hits| {
            hits.iter()
                .map(|(r, v)| r.len() + v.len() + 48)
                .sum::<usize>()
                + 64
        })
    })
}

/// `password_rules_cached(texts)`: `fallback_scan(texts, PASSWORD_RULES)`, cached per text.
/// A text whose scan failed is not cached.
pub fn password_rules_cached(texts: &[Vec<u8>]) -> Result<Vec<Hit>, ScanError> {
    let cache = password_cache();
    let mut found: BTreeSet<Hit> = BTreeSet::new();
    for text in texts {
        let key: [u8; 32] = Sha256::digest(text).into();
        let hit = match cache.get(&key) {
            Some(h) => h,
            None => {
                let h =
                    std::sync::Arc::new(fallback_scan(std::slice::from_ref(text), PASSWORD_RULES)?);
                cache.insert(key, h.clone());
                h
            }
        };
        found.extend(hit.iter().cloned());
    }
    Ok(by_length(found))
}

/// (entries, bytes) of the password-rules, personal-data and loose-pattern caches.
pub fn cache_stats() -> Vec<(&'static str, usize, usize)> {
    let mut out = vec![(
        "passwords",
        password_cache().len(),
        password_cache().bytes(),
    )];
    out.extend(pii::cache_stats());
    out.extend(loose::cache_stats());
    out
}

/// Forget the password-rules cache (tests).
pub fn clear_caches() {
    password_cache().clear();
    pii::clear_pii_cache();
    loose::clear_audit_cache();
}

macro_rules! rx {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Rx {
            static R: OnceLock<Rx> = OnceLock::new();
            R.get_or_init(|| Rx::pat(&$pat).expect("the pattern compiles"))
        }
    };
}

rx!(b64_cred_rx, pp::_B64_CRED);
rx!(pw_placeholders_rx, pp::_FALLBACK_PW_PLACEHOLDERS);
rx!(varref_rx, pp::_FALLBACK_VARREF);

/// `basic_auth_hits(texts)`: credentials sent as base64 user:password: the encoded run and
/// the password itself. Sorted.
pub fn basic_auth_hits(texts: &[Vec<u8>]) -> Result<Vec<Hit>, ScanError> {
    let mut out: BTreeSet<Hit> = BTreeSet::new();
    for t in texts {
        for (run, decoded, cred) in decoded_pairs(t)?.iter() {
            if !cred {
                continue;
            }
            // `_B64_CRED.match(decoded).group(2)`: the match is what made it a credential.
            let Some(caps) = b64_cred_rx().match_at(decoded, 0)? else {
                continue;
            };
            let Some((a, b)) = caps.get(2) else { continue };
            let pw = &decoded[a..b];
            if pw_placeholders_rx().match_at(pw, 0)?.is_some()
                || varref_rx().match_at(pw, 0)?.is_some()
            {
                continue;
            }
            out.insert(("basic-auth".to_string(), run.clone()));
            if py_len(pw) >= MIN_LEN {
                out.insert(("basic-auth".to_string(), pw.to_vec()));
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// `encoded_hits(texts, secrets)`: (rule, encoded run) for each readable base64 run whose
/// decoded text holds a secret. A listed value ("known-secret") names it first, then the
/// rule that sorts first. Sorted.
pub fn encoded_hits(texts: &[Vec<u8>], secrets: &[Hit]) -> Result<Vec<Hit>, ScanError> {
    encoded_hits_among(texts, |_| Ok(secrets.iter().collect()))
}

/// [`encoded_hits`], where `among(decoded)` gives the secrets that may be in a decoded text, in
/// their order.
pub fn encoded_hits_among<'a>(
    texts: &[Vec<u8>],
    among: impl Fn(&[u8]) -> Result<Vec<&'a Hit>, ScanError>,
) -> Result<Vec<Hit>, ScanError> {
    let rank = |r: &str| (r != "known-secret", r.to_string());
    let mut out: BTreeSet<Hit> = BTreeSet::new();
    for t in texts {
        for (run, decoded, _) in decoded_pairs(t)?.iter() {
            let mut best: Option<(bool, String)> = None;
            for (r, s) in among(decoded)? {
                if s == run {
                    continue;
                }
                let key = rank(r);
                // Only a rule that would sort before the best so far can change the answer.
                if best.as_ref().is_some_and(|b| key >= *b) {
                    continue;
                }
                if contains_secret(decoded, s)? {
                    best = Some(key);
                }
            }
            if let Some((_, rule)) = best {
                out.insert((rule, run.clone()));
            }
        }
    }
    Ok(out.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Vec<Vec<u8>> {
        vec![s.as_bytes().to_vec()]
    }

    #[test]
    fn password_rules_order_and_placeholders() {
        clear_caches();
        let got =
            password_rules_cached(&t("password=abcd1234\npwd=zzzz\npassword=changeme")).unwrap();
        let values: Vec<&[u8]> = got.iter().map(|(_, v)| v.as_slice()).collect();
        assert_eq!(values, [b"abcd1234".as_slice(), b"zzzz"]);
        assert_eq!(
            password_rules_cached(&t("password=abcd1234\npwd=zzzz\npassword=changeme")).unwrap(),
            got
        );
    }

    #[test]
    fn pwd_of_the_shell_is_not_a_password() {
        let got = fallback_scan(&t("export PWD=/home/me/x\nOLDPWD=/y\n"), &[]).unwrap();
        assert!(got.is_empty(), "{got:?}");
        let got = fallback_scan(&t("echo PWD=/home/me/x"), &[]).unwrap();
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn basic_auth_adds_the_password_only_when_long_enough() {
        // "bob:abcd" and "bob:abc", base64
        let long = basic_auth_hits(&t("Authorization: Basic YWRtaW5pc3RyYXRvcjphYmNk")).unwrap();
        assert_eq!(long.len(), 2, "{long:?}");
        let short = basic_auth_hits(&t("Authorization: Basic YWRtaW5pc3RyYXRvcjphYmM=")).unwrap();
        assert_eq!(short.len(), 1, "{short:?}");
    }

    #[test]
    fn encoded_hits_names_a_listed_value_first() {
        // base64 of "xx secret1234 and tok_abcdefgh yy"
        let text = "data: eHggc2VjcmV0MTIzNCBhbmQgdG9rX2FiY2RlZmdoIHl5";
        let secrets = vec![
            ("aaa".to_string(), b"tok_abcdefgh".to_vec()),
            ("known-secret".to_string(), b"secret1234".to_vec()),
        ];
        let got = encoded_hits(&t(text), &secrets).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "known-secret");
    }
}
