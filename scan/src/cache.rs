//! A shared cache with an entry limit and a byte cap (`quick_cache` underneath).
//!
//! quick_cache limits the total *weight* of its entries. An entry weighs its byte size, but
//! never less than `max_bytes / max_entries`, so the weight cap holds both limits: at most
//! `max_entries` entries, and at most `max_bytes` of entries' bytes. Eviction is
//! quick_cache's (a CLOCK-Pro variant of LRU), not strict least-recently-used.

use quick_cache::sync::Cache;
use quick_cache::Weighter;
use std::hash::Hash;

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
    /// entry's size in bytes.
    pub fn new(max_entries: usize, max_bytes: usize, weigh: fn(&K, &V) -> usize) -> Self {
        let max_entries = max_entries.max(1);
        let floor = (max_bytes / max_entries).max(1);
        Lru {
            cache: Cache::with_weighter(
                max_entries,
                max_bytes.max(1) as u64,
                Weigh { weigh, floor },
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
