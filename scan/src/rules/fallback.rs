//! `fallback_scan` of core/ai_dlp.py: the built-in patterns, used when gitleaks fails and
//! for the password rules.

use super::{by_length, Hit};
use crate::extract::{back_chars, ScanError};
use crate::pypatterns as pp;
use crate::pyre::{Prepared, Rx};
use std::sync::OnceLock;

macro_rules! rx {
    ($name:ident, $pat:expr) => {
        pub(super) fn $name() -> &'static Rx {
            static R: OnceLock<Rx> = OnceLock::new();
            R.get_or_init(|| Rx::pat(&$pat).expect("the pattern compiles"))
        }
    };
}

rx!(placeholders, pp::_FALLBACK_PLACEHOLDERS);
rx!(pw_placeholders, pp::_FALLBACK_PW_PLACEHOLDERS);
rx!(url_placeholders, pp::_FALLBACK_URL_PLACEHOLDERS);
rx!(varref, pp::_FALLBACK_VARREF);
rx!(code, pp::_FALLBACK_CODE);
rx!(urlvar, pp::_FALLBACK_URLVAR);
rx!(pwd, pp::_FALLBACK_PWD);
rx!(pwd_line_start, pp::_PWD_LINE_START);
rx!(not_secret, pp::_FALLBACK_NOT_SECRET);

pub(super) struct Rule {
    pub(super) name: &'static str,
    pub(super) rx: Rx,
    group: Option<usize>,
}

pub(super) fn rules() -> &'static [Rule] {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        pp::_FALLBACK_RULES
            .iter()
            .map(|(name, pat, group)| Rule {
                name,
                rx: Rx::pat(pat).expect("the pattern compiles"),
                group: group.map(|g| g as usize),
            })
            .collect()
    })
}

/// `_PWD_LINE_START.search(text, max(0, start - 16), start)`: Python's pos and endpos, in
/// characters. The text is cut at `start` (endpos: `$` matches there); a window that does
/// not begin the text starts one character earlier and the search starts after it, so that
/// `^` (only the real start of the text) cannot match inside the window.
fn at_line_start(text: &[u8], start: usize) -> Result<bool, ScanError> {
    let from = back_chars(text, start, 16);
    let (cut, pos) = if from == 0 {
        (0, 0)
    } else {
        let c = back_chars(text, from, 1);
        (c, from - c)
    };
    Ok(pwd_line_start()
        .search_at(&text[cut..start], pos)?
        .is_some())
}

/// `fallback_scan(texts, only)`: (rule, secret) for every built-in rule (only those named in
/// `only`, if it is not empty) that matches. Longest secret first.
pub fn fallback_scan(texts: &[Vec<u8>], only: &[&str]) -> Result<Vec<Hit>, ScanError> {
    let mut found: std::collections::BTreeSet<Hit> = Default::default();
    let chosen: Vec<&Rule> = rules()
        .iter()
        .filter(|r| only.is_empty() || only.contains(&r.name))
        .collect();
    for text in texts {
        let text = text.as_slice();
        let prep = Prepared::text(text);
        for rule in &chosen {
            for m in rule.rx.captures_iter_in(&prep)? {
                // group None: the first alternative that matched (quoted or not)
                let span = match rule.group {
                    Some(g) => m.get(g),
                    None => (1..=rule.rx.groups())
                        .filter_map(|g| m.get(g))
                        .find(|&(a, b)| b > a),
                };
                let Some((a, b)) = span else { continue };
                let secret = &text[a..b];
                if secret.is_empty() || placeholders().match_at(secret, 0)?.is_some() {
                    continue;
                }
                if rule.name == "url-password"
                    && (urlvar().match_at(secret, 0)?.is_some()
                        || url_placeholders().match_at(secret, 0)?.is_some())
                {
                    continue;
                }
                let whole = &text[m.start()..m.end()];
                if rule.name == "password-assignment"
                    && pwd().match_at(whole, 0)?.is_some()
                    && at_line_start(text, m.start())?
                {
                    continue; // PWD=/home/me/project in `env` output: the shell's working folder
                }
                if rule.name == "password-assignment"
                    && (varref().match_at(secret, 0)?.is_some()
                        || pw_placeholders().match_at(secret, 0)?.is_some()
                        || code().search_at(whole, 0)?.is_some()
                        || not_secret().search_at(whole, 0)?.is_some())
                {
                    continue;
                }
                found.insert((rule.name.to_string(), secret.to_vec()));
            }
        }
    }
    Ok(by_length(found))
}
