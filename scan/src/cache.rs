//! A shared cache with an entry limit and a byte cap (`quick_cache` underneath).
//!
//! quick_cache limits the total *weight* of its entries. An entry weighs its byte size, but
//! never less than `max_bytes / max_entries`, so the weight cap holds both limits: at most
//! `max_entries` entries, and at most `max_bytes` of entries' bytes. Eviction is
//! quick_cache's (a CLOCK-Pro variant of LRU), not strict least-recently-used.
//!
//! The caches' byte caps together stay under `CACHES_MAX_BYTES` (160 MB): they are not part
//! of `scan-memory`, so they are what the engine keeps beyond the scans in progress.

use quick_cache::sync::Cache;
use quick_cache::{OptionsBuilder, Weighter};
use std::hash::Hash;

/// What all the caches' byte caps may add up to (the plan's 160 MB).
pub const CACHES_MAX_BYTES: usize = 160_000_000;

/// What an entry weighs: `weigh(key, value)` bytes, at least `floor`.
struct Weigh<K, V> {
    weigh: fn(&K, &V) -> usize,
    floor: usize,
}

impl<K, V> Clone for Weigh<K, V> {
    fn clone(&self) -> Self {
        Weigh {
            weigh: self.weigh,
            floor: self.floor,
        }
    }
}

impl<K, V> Weighter<K, V> for Weigh<K, V> {
    fn weight(&self, key: &K, val: &V) -> u64 {
        (self.weigh)(key, val).max(self.floor) as u64
    }
}

pub struct Lru<K, V> {
    cache: Cache<K, V, Weigh<K, V>>,
}

impl<K: Eq + Hash, V: Clone> Lru<K, V> {
    /// A cache of at most `max_entries` entries and `max_bytes` bytes; `weigh` gives an
    /// entry's size in bytes. It is one shard, so any entry may use (nearly) the whole byte
    /// cap: quick_cache otherwise splits the cap across shards (as many as four per core,
    /// at least 32 entries each) and silently refuses an entry heavier than its shard's
    /// share, which is then computed again on every request. (One shard is one lock; a
    /// lookup takes it for reading, and the engine looks up once per text, not per match.)
    pub fn new(max_entries: usize, max_bytes: usize, weigh: fn(&K, &V) -> usize) -> Self {
        let max_entries = max_entries.max(1);
        let floor = (max_bytes / max_entries).max(1);
        let options = OptionsBuilder::new()
            .shards(1)
            .estimated_items_capacity(max_entries)
            .weight_capacity(max_bytes.max(1) as u64)
            .build()
            .expect("the options are complete");
        Lru {
            cache: Cache::with_options(
                options,
                Weigh { weigh, floor },
                Default::default(),
                Default::default(),
            ),
        }
    }

    pub fn get(&self, key: &K) -> Option<V> {
        self.cache.get(key)
    }

    pub fn insert(&self, key: K, value: V) {
        self.cache.insert(key, value);
    }

    pub fn clear(&self) {
        self.cache.clear();
    }

    /// The entries' total weight (their bytes, each counted as at least the floor).
    pub fn bytes(&self) -> usize {
        self.cache.weight() as usize
    }

    pub fn len(&self) -> usize {
        self.cache.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_and_clears() {
        let c: Lru<u32, Vec<u8>> = Lru::new(100, 10_000, |_, v| v.len());
        assert!(c.get(&1).is_none());
        c.insert(1, vec![0; 50]);
        assert_eq!(c.get(&1).map(|v| v.len()), Some(50));
        assert_eq!(c.len(), 1);
        assert!(c.bytes() >= 50);
        c.clear();
        assert!(c.is_empty());
        assert!(c.get(&1).is_none());
    }

    #[test]
    fn one_shard_holds_an_entry_of_most_of_the_cap() {
        // As every cache is made: 50,000 entries would make 64 shards on a 12-core machine,
        // and an entry over 1/64 of the cap was dropped.
        let c: Lru<u32, Vec<u8>> = Lru::new(50_000, 1_000_000, |_, v| v.len());
        c.insert(1, vec![0; 900_000]);
        assert_eq!(c.get(&1).map(|v| v.len()), Some(900_000));
        let c: Lru<u32, Vec<u8>> = Lru::new(64, 100_000, |_, v| v.len());
        c.insert(1, vec![0; 90_000]);
        assert_eq!(c.get(&1).map(|v| v.len()), Some(90_000));
        for i in 0..200u32 {
            c.insert(i, vec![0; 1_000]);
        }
        assert!(c.len() <= 64 && c.bytes() <= 100_000);
    }

    #[test]
    fn all_caps_together_stay_under_the_limit() {
        let caps = [
            crate::present::MATCHER_CACHE_BYTES,
            crate::present::PRESENCE_CACHE_BYTES,
            crate::present::RX_CACHE_BYTES,
            crate::replace::SEG_CACHE_BYTES,
            crate::extract::DECODED_CACHE_BYTES,
            crate::gitleaks::CACHE_BYTES,
            crate::rules::PASSWORD_CACHE_BYTES,
            crate::rules::pii::PII_CACHE_BYTES,
            crate::rules::loose::AUDIT_CACHE_BYTES,
        ];
        let total: usize = caps.iter().sum();
        assert!(total < CACHES_MAX_BYTES, "{total} bytes");
    }

    #[test]
    fn entry_limit_and_byte_cap_hold() {
        let c: Lru<u32, Vec<u8>> = Lru::new(50, 100_000, |_, v| v.len());
        for i in 0..1000u32 {
            c.insert(i, vec![0; 10]);
        }
        assert!(c.len() <= 50, "{} entries", c.len());
        let c: Lru<u32, Vec<u8>> = Lru::new(1000, 10_000, |_, v| v.len());
        for i in 0..1000u32 {
            c.insert(i, vec![0; 1000]);
        }
        assert!(c.bytes() <= 10_000, "{} bytes", c.bytes());
        assert!(c.len() <= 10);
    }
}
