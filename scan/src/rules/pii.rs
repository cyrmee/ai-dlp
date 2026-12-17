//! The personal-data rules of core/ai_dlp.py: `_pii_candidates`, `pii_scan`,
//! `email_exempt`, `_url_password_spans` and `_login_not_email`.
//!
//! Spans are byte offsets of the text; Python's character indexes only ever stand next to
//! each other here (a window start, a slice), so the same positions in bytes give the same
//! slices.

use super::fallback::{rules as fallback_rules, url_placeholders, urlvar};
use super::{by_length, Hit, AUDIT_CACHE_MAX};
use crate::cache::Lru;
use crate::checks::{card_ok, iban_ok};
use crate::extract::{back_chars, ScanError};
use crate::pypatterns as pp;
use crate::pyre::{Prepared, Rx};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, OnceLock};

/// Byte cap of the candidates cache (the Python one counts entries only).
pub const PII_CACHE_BYTES: usize = 64 << 20;

macro_rules! rx {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Rx {
            static R: OnceLock<Rx> = OnceLock::new();
            R.get_or_init(|| Rx::pat(&$pat).expect("the pattern compiles"))
        }
    };
}

rx!(email_noreply, pp::_EMAIL_NOREPLY);
rx!(url_user_before, pp::_URL_USER_BEFORE);
rx!(ssh_before, pp::_SSH_BEFORE);
rx!(remote_path_after, pp::_REMOTE_PATH_AFTER);
rx!(copy_command, pp::_COPY_COMMAND);
rx!(time_after, pp::_TIME_AFTER);
rx!(date_and_hour, pp::_DATE_AND_HOUR);
rx!(placeholders, pp::_FALLBACK_PLACEHOLDERS);

/// `_PII_RX`: rule id and pattern, in Python's order.
fn pii_rx() -> &'static [(&'static str, Rx)] {
    static R: OnceLock<Vec<(&'static str, Rx)>> = OnceLock::new();
    R.get_or_init(|| {
        pp::_PII_RX
            .iter()
            .map(|(rule, pat)| (*rule, Rx::pat(pat).expect("the pattern compiles")))
            .collect()
    })
}

type Candidates = Arc<Vec<(&'static str, Vec<u8>)>>;

fn pii_cache() -> &'static Lru<[u8; 32], Candidates> {
    static C: OnceLock<Lru<[u8; 32], Candidates>> = OnceLock::new();
    C.get_or_init(|| {
        Lru::new(AUDIT_CACHE_MAX, PII_CACHE_BYTES, |_, hits| {
            hits.iter()
                .map(|(r, v)| r.len() + v.len() + 48)
                .sum::<usize>()
                + 64
        })
    })
}

/// (entries, bytes) of the personal-data cache.
pub fn cache_stats() -> Vec<(&'static str, usize, usize)> {
    vec![("pii", pii_cache().len(), pii_cache().bytes())]
}

/// Forget the candidates cache (tests).
pub fn clear_pii_cache() {
    pii_cache().clear();
}

/// `email_exempt(address, allow_domains)`: a system account, a no-reply sender, or a
/// reserved, example or allowed domain. An address is ASCII (the pattern sees to it), so
/// ASCII lowering is Python's `.lower()`.
pub fn email_exempt(address: &[u8], allow_domains: &[&str]) -> Result<bool, ScanError> {
    let at = address.iter().rposition(|&b| b == b'@');
    let (local, domain) = match at {
        Some(i) => (&address[..i], &address[i + 1..]),
        None => (&address[..0], address),
    };
    let domain = domain.to_ascii_lowercase();
    let lower_local = local.to_ascii_lowercase();
    if pp::_EMAIL_SYSTEM_USERS
        .iter()
        .any(|u| u.as_bytes() == lower_local.as_slice())
        || email_noreply().match_at(local, 0)?.is_some()
    {
        return Ok(true);
    }
    let exempt = |d: &[u8]| {
        domain == d
            || (domain.len() > d.len()
                && domain.ends_with(d)
                && domain[domain.len() - d.len() - 1] == b'.')
    };
    Ok(pp::_EMAIL_DOMAINS_EXEMPT
        .iter()
        .any(|d| exempt(d.as_bytes()))
        || allow_domains.iter().any(|d| exempt(d.as_bytes())))
}

/// `_login_not_email(text, start, end)`: user@host is a login, not an email address.
fn login_not_email(
    text: &[u8],
    prep: &Prepared,
    start: usize,
    end: usize,
) -> Result<bool, ScanError> {
    // this line only, and at most 300 characters: the newline is looked for in those only
    let window = back_chars(text, start, 300);
    let from = text[window..start]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(window, |i| window + i + 1);
    let before = &text[from..start];
    if url_user_before().search_at(before, 0)?.is_some()
        || ssh_before().search_at(before, 0)?.is_some()
    {
        return Ok(true);
    }
    // user@host:path, as an argument (after a space or a quote) of scp, rsync, git, ...
    Ok(remote_path_after().match_in(prep, end)?.is_some()
        && matches!(before.last(), Some(b' ' | b'\t' | b'"' | b'\''))
        && copy_command().search_at(before, 0)?.is_some())
}

/// `_url_password_spans(text)`: (start, end) of every password the url-password rule redacts.
fn url_password_spans(text: &[u8]) -> Result<HashSet<(usize, usize)>, ScanError> {
    let rule = fallback_rules()
        .iter()
        .find(|r| r.name == "url-password")
        .expect("the url-password rule exists");
    let mut spans = HashSet::new();
    for m in rule.rx.captures_iter_in(&Prepared::text(text))? {
        let Some((a, b)) = m.get(1) else { continue };
        let pw = &text[a..b];
        if !(placeholders().match_at(pw, 0)?.is_some()
            || urlvar().match_at(pw, 0)?.is_some()
            || url_placeholders().match_at(pw, 0)?.is_some())
        {
            spans.insert((a, b));
        }
    }
    Ok(spans)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}

/// `_pii_candidates(text)`: (rule, value) for every match that passes its checks.
fn pii_candidates(text: &[u8]) -> Result<Vec<(&'static str, Vec<u8>)>, ScanError> {
    let prep = Prepared::text(text);
    let mut out = Vec::new();
    let mut url_passwords: Option<HashSet<(usize, usize)>> = None;
    let has_scheme = contains(text, b"://");
    for (rule, rx) in pii_rx() {
        let rule: &'static str = rule;
        for m in rx.captures_iter_in(&prep)? {
            let (a, b) = m.get(1).expect("every personal-data pattern has a group 1");
            let value = &text[a..b];
            if rule == "email-address" {
                if login_not_email(text, &prep, a, b)? {
                    continue; // ssh://user@host, ssh user@host, user@host:/path
                }
                if has_scheme {
                    // scheme://user:password@host: skipped only where the url-password rule
                    // itself redacts exactly this "local part" (the password), never otherwise.
                    if url_passwords.is_none() {
                        url_passwords = Some(url_password_spans(text)?);
                    }
                    let at = value
                        .iter()
                        .rposition(|&c| c == b'@')
                        .expect("an address has an @");
                    if url_passwords
                        .as_ref()
                        .is_some_and(|s| s.contains(&(a, a + at)))
                    {
                        continue;
                    }
                }
            }
            if rule == "et-phone"
                && (time_after().match_in(&prep, b)?.is_some()
                    || date_and_hour().match_at(value, 0)?.is_some())
            {
                continue; // 09...:45: a date and a time
            }
            if rule == "credit-card" || rule == "bank-account" {
                let digits: Vec<u8> = value.iter().copied().filter(u8::is_ascii_digit).collect();
                if rule == "credit-card" && !card_ok(&digits) {
                    continue;
                }
                if rule == "bank-account" && digits.iter().collect::<BTreeSet<_>>().len() == 1 {
                    continue; // 00000000: a placeholder
                }
            }
            if rule == "iban" && !iban_ok(value) {
                continue;
            }
            if rule == "person-name" {
                let first = value
                    .split(|b| b.is_ascii_whitespace())
                    .next()
                    .unwrap_or(value);
                if pp::_NAME_NOT
                    .iter()
                    .any(|n| n.as_bytes() == value || n.as_bytes() == first)
                {
                    continue;
                }
            }
            out.push((rule, value.to_vec()));
        }
    }
    Ok(out)
}

/// `pii_scan(texts, enabled, email_allow)`: (rule, value) for the personal data in the texts,
/// for the enabled rule ids; a value two rules match is named by the more specific one.
/// Longest first, then by rule and value. A text whose scan failed is not cached.
pub fn pii_scan(
    texts: &[Vec<u8>],
    enabled: &[&str],
    email_allow: &[&str],
) -> Result<Vec<Hit>, ScanError> {
    if enabled.is_empty() {
        return Ok(Vec::new());
    }
    let cache = pii_cache();
    let mut found: BTreeSet<(&'static str, Vec<u8>)> = BTreeSet::new();
    for text in texts {
        let key: [u8; 32] = Sha256::digest(text).into();
        let hit = match cache.get(&key) {
            Some(h) => h,
            None => {
                let h = Arc::new(pii_candidates(text)?);
                cache.insert(key, h.clone());
                h
            }
        };
        for (rule, value) in hit.iter() {
            if enabled.contains(rule)
                && !(*rule == "email-address" && email_exempt(value, email_allow)?)
            {
                found.insert((rule, value.clone()));
            }
        }
    }
    // The priority index is unique to a rule, so the winner does not depend on the order.
    let priority = |rule: &str| pp::_PII_PRIORITY.iter().position(|p| *p == rule);
    let mut best: HashMap<Vec<u8>, &'static str> = HashMap::new();
    for (rule, value) in found {
        match best.get(&value) {
            Some(cur) if priority(cur) <= priority(rule) => {}
            _ => {
                best.insert(value, rule);
            }
        }
    }
    Ok(by_length(best.into_iter().map(|(v, r)| (r.to_string(), v))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Vec<Vec<u8>> {
        vec![s.as_bytes().to_vec()]
    }

    const ALL: &[&str] = pp::PII_DEFAULT;

    #[test]
    fn exempt_addresses() {
        assert!(email_exempt(b"git@host.et", &[]).unwrap());
        assert!(email_exempt(b"No-Reply+x@host.et", &[]).unwrap());
        assert!(email_exempt(b"a@Sub.Example.COM", &[]).unwrap());
        assert!(!email_exempt(b"a@notexample.com", &[]).unwrap());
        assert!(!email_exempt(b"a@host.et", &[]).unwrap());
        assert!(email_exempt(b"a@x.host.et", &["host.et"]).unwrap());
    }

    #[test]
    fn logins_and_url_passwords_are_not_addresses() {
        clear_pii_cache();
        for s in [
            "ssh alice@host.et",
            "ssh://alice@host.et/x",
            "scp f alice@host.et:/srv",
            "https://u:hunter22@host.et/",
        ] {
            assert!(pii_scan(&t(s), ALL, &[]).unwrap().is_empty(), "{s}");
        }
        let got = pii_scan(&t("mail alice@host.et now"), ALL, &[]).unwrap();
        assert_eq!(
            got,
            vec![("email-address".to_string(), b"alice@host.et".to_vec())]
        );
    }

    #[test]
    fn the_more_specific_rule_names_a_shared_value() {
        clear_pii_cache();
        let got = pii_scan(&t("TIN: 0912345678"), ALL, &[]).unwrap();
        assert_eq!(got, vec![("et-tin".to_string(), b"0912345678".to_vec())]);
        let got = pii_scan(&t("0912345678"), ALL, &[]).unwrap();
        assert_eq!(got[0].0, "et-phone");
        assert!(pii_scan(&t("0912345678"), &[], &[]).unwrap().is_empty());
    }

    #[test]
    fn a_date_and_a_time_are_not_a_phone_number() {
        clear_pii_cache();
        assert!(pii_scan(&t("0912345678:45"), ALL, &[]).unwrap().is_empty());
        assert!(pii_scan(&t("07-03-2021 11"), ALL, &[]).unwrap().is_empty());
    }
}
