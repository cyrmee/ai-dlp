//! A small bounded map that forgets the least recently used entry when full: the leaf
//! certificate cache and the upstream clients. Lookups are O(1); an insert into a full map
//! scans it once for the oldest entry, which is cheap at the sizes used here (1024 at most).
//!
//! And [`Ordered`], Python's `OrderedDict` as 0.6.0 uses it for learned values and the reveal
//! vault: keys in insertion order, moved to the end on demand, the oldest popped first.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

pub(crate) struct Lru<K, V> {
    cap: usize,
    tick: u64,
    map: HashMap<K, (V, u64)>,
}

impl<K: Hash + Eq + Clone, V: Clone> Lru<K, V> {
    /// A map that holds at most `cap` entries (at least one).
    pub(crate) fn new(cap: usize) -> Lru<K, V> {
        Lru {
            cap: cap.max(1),
            tick: 0,
            map: HashMap::new(),
        }
    }

    /// The value for `key`, which becomes the most recently used.
    pub(crate) fn get(&mut self, key: &K) -> Option<V> {
        self.tick += 1;
        let tick = self.tick;
        self.map.get_mut(key).map(|(v, used)| {
            *used = tick;
            v.clone()
        })
    }

    /// Stores `value` for `key`, forgetting the least recently used entry if the map is full.
    pub(crate) fn insert(&mut self, key: K, value: V) {
        self.tick += 1;
        if !self.map.contains_key(&key) && self.map.len() >= self.cap {
            let oldest = self
                .map
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                self.map.remove(&oldest);
            }
        }
        self.map.insert(key, (value, self.tick));
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

/// Keys in order, as an `OrderedDict`: lookups O(1), order changes O(log n).
#[derive(Clone, Debug)]
pub(crate) struct Ordered<K, V> {
    next: u64,
    map: HashMap<K, (V, u64)>,
    order: BTreeMap<u64, K>,
}

impl<K: Hash + Eq + Clone, V> Default for Ordered<K, V> {
    fn default() -> Ordered<K, V> {
        Ordered {
            next: 0,
            map: HashMap::new(),
            order: BTreeMap::new(),
        }
    }
}

impl<K: Hash + Eq + Clone, V> Ordered<K, V> {
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(v, _)| v)
    }

    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.get_mut(key).map(|(v, _)| v)
    }

    /// `od[key] = value`: a new key goes last, a key already there keeps its place.
    pub(crate) fn set(&mut self, key: K, value: V) {
        match self.map.get_mut(&key) {
            Some((v, _)) => *v = value,
            None => {
                self.order.insert(self.next, key.clone());
                self.map.insert(key, (value, self.next));
                self.next += 1;
            }
        }
    }

    /// `od[key] = value; od.move_to_end(key)`.
    pub(crate) fn set_last(&mut self, key: K, value: V) {
        if let Some((_, at)) = self.map.remove(&key) {
            self.order.remove(&at);
        }
        self.set(key, value);
    }

    /// `od.setdefault(key, default())`, moved to the end if `last`.
    pub(crate) fn entry(&mut self, key: K, default: impl FnOnce() -> V, last: bool) -> &mut V {
        match self.map.remove(&key) {
            Some((v, at)) if last => {
                self.order.remove(&at);
                self.set(key.clone(), v);
            }
            Some(kept) => {
                self.map.insert(key.clone(), kept);
            }
            None => self.set(key.clone(), default()),
        }
        &mut self.map.get_mut(&key).expect("just set").0
    }

    /// `od.popitem(last=False)`.
    pub(crate) fn pop_first(&mut self) -> Option<(K, V)> {
        let (_, key) = self.order.pop_first()?;
        let (value, _) = self.map.remove(&key)?;
        Some((key, value))
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        let (value, at) = self.map.remove(key)?;
        self.order.remove(&at);
        Some(value)
    }

    /// Keeps the entries `keep` says yes to; returns how many went.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&K, &V) -> bool) -> usize {
        let gone: Vec<K> = self
            .iter()
            .filter(|(k, v)| !keep(k, v))
            .map(|(k, _)| k.clone())
            .collect();
        for key in &gone {
            self.remove(key);
        }
        gone.len()
    }

    /// The entries, oldest first.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.order.values().map(|k| (k, &self.map[k].0))
    }

    /// Pops the oldest entries until at most `cap` are left.
    pub(crate) fn trim(&mut self, cap: usize) {
        while self.len() > cap {
            self.pop_first();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forgets_the_least_recently_used() {
        let mut lru = Lru::new(2);
        lru.insert("a", 1);
        lru.insert("b", 2);
        assert_eq!(lru.get(&"a"), Some(1)); // a is now newer than b
        lru.insert("c", 3);
        assert_eq!(lru.len(), 2);
        assert_eq!(lru.get(&"b"), None);
        assert_eq!(lru.get(&"a"), Some(1));
        assert_eq!(lru.get(&"c"), Some(3));
        // Replacing a value does not evict anything.
        lru.insert("c", 4);
        assert_eq!(lru.len(), 2);
        assert_eq!(lru.get(&"c"), Some(4));
    }

    #[test]
    fn ordered_is_an_ordered_dict() {
        let mut od = Ordered::default();
        od.set("a", 1);
        od.set("b", 2);
        od.set("a", 3); // keeps its place
        assert_eq!(od.iter().collect::<Vec<_>>(), [(&"a", &3), (&"b", &2)]);
        od.set_last("a", 4); // moved to the end
        assert_eq!(od.iter().collect::<Vec<_>>(), [(&"b", &2), (&"a", &4)]);
        *od.entry("b", || 0, true) += 10;
        *od.entry("c", || 7, false) += 1;
        assert_eq!(
            od.iter().collect::<Vec<_>>(),
            [(&"a", &4), (&"b", &12), (&"c", &8)]
        );
        assert_eq!(od.retain(|_, v| *v != 12), 1);
        od.trim(1);
        assert_eq!(od.iter().collect::<Vec<_>>(), [(&"c", &8)]);
        assert_eq!(od.pop_first(), Some(("c", 8)));
        assert!(od.is_empty() && od.get(&"a").is_none());
    }
}
