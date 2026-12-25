//! The reveal vault: 0.6.0's `self.vault` (core/ai_dlp.py `_remember`). For each account
//! (uid; an unidentified account is -1, as 0.6.0 keys None), the markers of the values its
//! requests held, each with its value, so reveal can put a value back into the model's
//! answer for that account (Task 4 reads it with [`Vault::get`]).
//!
//! Bounds: VAULT_MAX markers per account, the oldest first out (a marker seen again is
//! moved to the end), as 0.6.0; and, as the learned values (R-3.5, [`crate::learned`]): no
//! value longer than VALUE_MAX is kept (its marker is not filled), at most BYTES_MAX bytes
//! of markers and values for all accounts together, and at most MAX_ACCOUNTS accounts.
//! What must go goes from the unidentified account (-1) first, then the other accounts
//! (oldest markers first, or the least recently used account), and the installer's
//! account (`requests_uid`) never goes for another account's sake. 0.6.0 has none of these
//! three bounds. Nothing here is ever logged or written to disk.

use crate::learned::{Limits, VALUE_MAX, account_key};
use crate::lru::Ordered;
use aidlp_scan::marker::MarkerKey;
use aidlp_scan::pypatterns as pp;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Markers remembered per account.
pub(crate) const VAULT_MAX: usize = pp::VAULT_MAX as usize;

/// An account's markers and their values, as reveal reads them.
pub(crate) type Snapshot = HashMap<Vec<u8>, Vec<u8>>;

/// The bytes a marker and its value take here (with their keeping).
fn cost(marker: &[u8], value: &[u8]) -> usize {
    marker.len() + value.len() + 64
}

/// One account's markers, oldest first: each with its value and when it was last seen.
#[derive(Default)]
struct Markers {
    map: Ordered<Vec<u8>, (Vec<u8>, u64)>,
    bytes: usize,
    /// What [`Vault::get`] hands out, made at the first call after a change and shared
    /// until the next (as the learned values' snapshot): a revealed response holds an Arc,
    /// not a copy of up to VAULT_MAX values. It sits beside `map`, so an account's markers
    /// can take about twice `bytes` while one is out: still bounded, by twice the cap.
    snapshot: Option<Arc<Snapshot>>,
}

impl Markers {
    fn pop_first(&mut self) {
        if let Some((marker, (value, _))) = self.map.pop_first() {
            self.bytes -= cost(&marker, &value);
            self.snapshot = None;
        }
    }

    /// When the oldest marker was last seen.
    fn first_seen(&self) -> f64 {
        self.map
            .iter()
            .next()
            .map_or(f64::INFINITY, |(_, (_, seen))| *seen as f64)
    }

    /// When the account last remembered anything.
    fn last_seen(&self) -> f64 {
        self.map
            .iter()
            .last()
            .map_or(f64::MIN, |(_, (_, seen))| *seen as f64)
    }
}

#[derive(Default)]
struct State {
    accounts: Ordered<i64, Markers>,
    /// Counts remembered markers, for their age.
    tick: u64,
}

pub(crate) struct Vault {
    key: MarkerKey,
    limits: Limits,
    state: Mutex<State>,
}

impl Vault {
    /// An empty vault; markers are made with `key` (the engine's marker key and setting);
    /// `requests_uid`'s markers never go for another account's sake.
    pub(crate) fn new(key: MarkerKey, requests_uid: Option<u32>) -> Vault {
        Vault::with_limits(key, Limits::new(requests_uid))
    }

    pub(crate) fn with_limits(key: MarkerKey, limits: Limits) -> Vault {
        Vault {
            key,
            limits,
            state: Mutex::new(State::default()),
        }
    }

    /// `_remember`'s vault part: for each (rule, value) the request held,
    /// `vault[placeholder(rule, value)] = value`, moved to the end; then the oldest go
    /// until VAULT_MAX are left; then the bounds of the module's doc.
    pub(crate) fn remember(&self, uid: Option<u32>, found: &[(String, Vec<u8>)]) {
        let found: Vec<&(String, Vec<u8>)> =
            found.iter().filter(|(_, v)| v.len() <= VALUE_MAX).collect();
        if found.is_empty() {
            return;
        }
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let s = &mut *s;
        let markers = s.accounts.entry(account_key(uid), Markers::default, true);
        markers.snapshot = None;
        for (rule, value) in found {
            s.tick += 1;
            let marker = self.key.placeholder(rule, Some(value));
            if let Some((old, _)) = markers.map.get(&marker) {
                markers.bytes -= cost(&marker, old);
            }
            markers.bytes += cost(&marker, value);
            markers.map.set_last(marker, (value.clone(), s.tick));
        }
        while markers.map.len() > VAULT_MAX {
            markers.pop_first();
        }
        while s.accounts.len() > self.limits.accounts {
            match self.limits.victim(&s.accounts, |m| m.last_seen(), false) {
                Some(key) => s.accounts.remove(&key),
                None => break,
            };
        }
        let mut total: usize = s.accounts.iter().map(|(_, m)| m.bytes).sum();
        while total > self.limits.bytes {
            let Some(key) = self.limits.victim(&s.accounts, Markers::first_seen, true) else {
                break;
            };
            let markers = s.accounts.get_mut(&key).expect("a victim is there");
            let before = markers.bytes;
            markers.pop_first();
            total -= before - markers.bytes;
            if markers.map.is_empty() {
                s.accounts.remove(&key);
            }
        }
    }

    /// `dict(vault[uid]) if vault[uid] else None`: the account's markers and values now,
    /// shared until they change (made again only then).
    pub(crate) fn get(&self, uid: Option<u32>) -> Option<Arc<Snapshot>> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let markers = s.accounts.get_mut(&account_key(uid))?;
        if markers.map.is_empty() {
            return None;
        }
        let map = &markers.map;
        Some(
            markers
                .snapshot
                .get_or_insert_with(|| {
                    Arc::new(
                        map.iter()
                            .map(|(m, (v, _))| (m.clone(), v.clone()))
                            .collect(),
                    )
                })
                .clone(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::learned::{BYTES_MAX, MAX_ACCOUNTS};

    fn key() -> MarkerKey {
        MarkerKey {
            key: vec![7; 32],
            ids: true,
        }
    }

    fn vault() -> Vault {
        Vault::new(key(), None)
    }

    fn value(n: usize) -> Vec<u8> {
        format!("v{n:06}-{}", "x".repeat(4)).into_bytes()
    }

    #[test]
    fn markers_map_to_values_per_account() {
        let v = vault();
        v.remember(Some(1000), &[("rule-a".into(), value(1))]);
        v.remember(None, &[("rule-b".into(), value(2))]);
        let mine = v.get(Some(1000)).unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(
            mine[&key().placeholder("rule-a", Some(&value(1)))],
            value(1)
        );
        // An unidentified account is -1: its own vault, not another's.
        assert_eq!(v.get(None).unwrap().len(), 1);
        assert!(v.get(Some(1001)).is_none());
        // Nothing found: nothing kept.
        v.remember(Some(1002), &[]);
        assert!(v.get(Some(1002)).is_none());
        // A value over VALUE_MAX is not kept.
        v.remember(Some(1003), &[("r".into(), vec![b'x'; VALUE_MAX + 1])]);
        assert!(v.get(Some(1003)).is_none());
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

    /// A snapshot is shared, not copied, until the account's markers change (final review
    /// M-1: each revealed response cloned the whole vault); one taken before a change stays
    /// as it was.
    #[test]
    fn snapshots_are_shared_until_a_change() {
        let v = vault();
        v.remember(Some(1), &[("rule-a".into(), value(1))]);
        let first = v.get(Some(1)).unwrap();
        let again = v.get(Some(1)).unwrap();
        assert!(Arc::ptr_eq(&first, &again), "copied without a change");
        v.remember(Some(2), &[("rule-a".into(), value(2))]);
        assert!(
            Arc::ptr_eq(&first, &v.get(Some(1)).unwrap()),
            "another account"
        );
        v.remember(Some(1), &[("rule-b".into(), value(3))]);
        let changed = v.get(Some(1)).unwrap();
        assert!(!Arc::ptr_eq(&first, &changed));
        assert_eq!((first.len(), changed.len()), (1, 2));
        // Pushed out by the bounds: a change too.
        for n in 0..VAULT_MAX {
            v.remember(Some(1), &[(format!("r{n}"), value(100 + n))]);
        }
        let pushed = v.get(Some(1)).unwrap();
        assert_eq!(pushed.len(), VAULT_MAX);
        assert!(!pushed.values().any(|x| *x == value(1)));
    }

    /// Accounts: -1 first, then the least recently used; the installer's never.
    #[test]
    fn accounts_are_bounded_and_the_installers_stays() {
        let v = Vault::new(key(), Some(0));
        v.remember(None, &[("r".into(), value(0))]);
        for uid in 0..MAX_ACCOUNTS as u32 {
            v.remember(Some(uid), &[("r".into(), value(uid as usize))]);
        }
        assert!(v.get(None).is_none(), "-1 goes first");
        v.remember(Some(1), &[("r".into(), value(1))]); // used again
        for uid in 100_000..100_300 {
            v.remember(Some(uid), &[("r".into(), value(1))]);
        }
        assert!(v.get(Some(0)).is_some(), "the installer's account stays");
        assert!(v.get(Some(1)).is_none() && v.get(Some(2)).is_none());
        assert!(v.get(Some(100_299)).is_some());
    }

    /// Bytes, with values at VALUE_MAX and a budget of 30 of them: -1 first, the
    /// installer's last.
    #[test]
    fn bytes_are_bounded() {
        let big = |n: usize| {
            let mut x = value(n);
            x.resize(VALUE_MAX, b'z');
            (format!("r{n}"), x)
        };
        let per = cost(
            &key().placeholder("r10000", Some(&big(10_000).1)),
            &big(0).1,
        );
        let limits = Limits {
            accounts: 10,
            bytes: 30 * per,
            protected: Some(5),
        };
        let v = Vault::with_limits(key(), limits);
        let batch = |from: usize, n: usize| (from..from + n).map(big).collect::<Vec<_>>();
        let count = |u: Option<u32>| v.get(u).map_or(0, |s| s.len());
        v.remember(Some(5), &batch(10_000, 15));
        v.remember(None, &batch(20_000, 15));
        v.remember(Some(6), &batch(30_000, 15));
        assert_eq!((count(Some(5)), count(None), count(Some(6))), (15, 0, 15));
        // The installer's alone over the budget: the others go whole, then its own oldest.
        v.remember(Some(5), &batch(40_000, 40));
        assert_eq!((count(Some(5)), count(Some(6))), (30, 0));
        let snap = v.get(Some(5)).unwrap();
        assert!(
            snap.values().any(|x| *x == big(40_039).1)
                && !snap.values().any(|x| *x == big(10_000).1)
        );
        let total: usize = v
            .state
            .lock()
            .unwrap()
            .accounts
            .iter()
            .map(|(_, m)| m.bytes)
            .sum();
        assert!(total <= 30 * per);
        assert!(BYTES_MAX >= 30 * per);
    }
}
