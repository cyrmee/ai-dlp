//! The reveal vault: 0.6.0's `self.vault` (core/ai_dlp.py `_remember`). For each account
//! (uid; an unidentified account is -1, as 0.6.0 keys None), the markers of the values its
//! requests held, each with its value, so reveal can put a value back into the model's
//! answer for that account (Task 4 reads it with [`Vault::get`]).
//!
//! Bounds: VAULT_MAX markers per account, the oldest first out (a marker seen again is
//! moved to the end), as 0.6.0; and at most [`crate::learned::MAX_ACCOUNTS`] accounts, the
//! one that remembered least recently going first (0.6.0 has no limit). Nothing here is
//! ever logged or written to disk.

use crate::learned::{MAX_ACCOUNTS, account_key};
use crate::lru::Ordered;
use aidlp_scan::marker::MarkerKey;
use aidlp_scan::pypatterns as pp;
use std::collections::HashMap;
use std::sync::Mutex;

/// Markers remembered per account.
pub(crate) const VAULT_MAX: usize = pp::VAULT_MAX as usize;

/// An account's markers and their values, as reveal reads them.
pub(crate) type Snapshot = HashMap<Vec<u8>, Vec<u8>>;

/// One account's markers and their values, oldest first.
type Markers = Ordered<Vec<u8>, Vec<u8>>;

pub(crate) struct Vault {
    key: MarkerKey,
    accounts: Mutex<Ordered<i64, Markers>>,
}

impl Vault {
    /// An empty vault; markers are made with `key` (the engine's marker key and setting).
    pub(crate) fn new(key: MarkerKey) -> Vault {
        Vault {
            key,
            accounts: Mutex::new(Ordered::default()),
        }
    }

    /// `_remember`'s vault part: for each (rule, value) the request held,
    /// `vault[placeholder(rule, value)] = value`, moved to the end; then the oldest go
    /// until VAULT_MAX are left.
    pub(crate) fn remember(&self, uid: Option<u32>, found: &[(String, Vec<u8>)]) {
        if found.is_empty() {
            return;
        }
        let mut accounts = self.accounts.lock().unwrap_or_else(|e| e.into_inner());
        let markers = accounts.entry(account_key(uid), Ordered::default, true);
        for (rule, value) in found {
            markers.set_last(self.key.placeholder(rule, Some(value)), value.clone());
        }
        markers.trim(VAULT_MAX);
        accounts.trim(MAX_ACCOUNTS);
    }

    /// `dict(vault[uid]) if vault[uid] else None`: the account's markers and values now.
    #[cfg_attr(not(test), allow(dead_code))] // read by reveal (phase 3, Task 4)
    pub(crate) fn get(&self, uid: Option<u32>) -> Option<Snapshot> {
        let accounts = self.accounts.lock().unwrap_or_else(|e| e.into_inner());
        let markers = accounts.get(&account_key(uid))?;
        match markers.is_empty() {
            true => None,
            false => Some(
                markers
                    .iter()
                    .map(|(m, v)| (m.clone(), v.clone()))
                    .collect(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> Vault {
        Vault::new(MarkerKey {
            key: vec![7; 32],
            ids: true,
        })
    }

    fn value(n: usize) -> Vec<u8> {
        format!("v{n:06}-{}", "x".repeat(4)).into_bytes()
    }

    #[test]
    fn markers_map_to_values_per_account() {
        let v = vault();
        let key = MarkerKey {
            key: vec![7; 32],
            ids: true,
        };
        v.remember(Some(1000), &[("rule-a".into(), value(1))]);
        v.remember(None, &[("rule-b".into(), value(2))]);
        let mine = v.get(Some(1000)).unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[&key.placeholder("rule-a", Some(&value(1)))], value(1));
        // An unidentified account is -1: its own vault, not another's.
        assert_eq!(v.get(None).unwrap().len(), 1);
        assert!(v.get(Some(1001)).is_none());
        // Nothing found: nothing kept.
        v.remember(Some(1002), &[]);
        assert!(v.get(Some(1002)).is_none());
    }

    #[test]
    fn oldest_markers_go_first_at_vault_max() {
        let v = vault();
        // One rule per value: markers carry a 16-bit id, and two values of one rule may
        // share a marker (0.6.0's vault, keyed by marker, keeps one of them too).
        let rule = |n: usize| format!("r{n}");
        let found: Vec<(String, Vec<u8>)> = (0..VAULT_MAX).map(|n| (rule(n), value(n))).collect();
        v.remember(Some(1), &found);
        // Seen again: moved to the end, so it outlives the ones after it.
        v.remember(Some(1), &[(rule(0), value(0))]);
        v.remember(
            Some(1),
            &[
                (rule(VAULT_MAX), value(VAULT_MAX)),
                (rule(VAULT_MAX + 1), value(VAULT_MAX + 1)),
            ],
        );
        let snap = v.get(Some(1)).unwrap();
        assert_eq!(snap.len(), VAULT_MAX);
        let held = |n: usize| snap.values().any(|x| *x == value(n));
        assert!(held(0) && held(VAULT_MAX) && held(VAULT_MAX + 1));
        assert!(!held(1) && !held(2) && held(3));
    }

    #[test]
    fn accounts_are_bounded_least_recent_first() {
        let v = vault();
        for uid in 0..MAX_ACCOUNTS as u32 {
            v.remember(Some(uid), &[("r".into(), value(uid as usize))]);
        }
        v.remember(Some(0), &[("r".into(), value(0))]); // used again
        v.remember(Some(99_999), &[("r".into(), value(1))]);
        assert!(v.get(Some(0)).is_some());
        assert!(
            v.get(Some(1)).is_none(),
            "the least recently used account goes"
        );
        assert!(v.get(Some(99_999)).is_some());
    }
}
