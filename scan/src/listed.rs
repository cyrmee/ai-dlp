//! How large a list of values the engine takes: every value of secrets.txt and harvested.txt
//! goes, in each form a body can hold it (`replace::encodings`), into one matcher, and the
//! engine declines every request when that matcher is too heavy or its prefix tree too deep
//! (present.rs). What writes a list keeps it within these bounds.

use std::collections::BTreeMap;

use crate::present::{
    MATCHER_CACHE_BYTES, MATCHER_MAX_WEIGHT, MATCHER_WEIGHT_PER_BYTE, MAX_NESTING,
};
use crate::replace::encodings;

/// The most the listed values may weigh together for the engine to stay fast: a request needs
/// two matchers of them, one for the raw body and one for its texts, and both must stay in
/// the matcher cache (40 MiB) or each request compiles them again, for seconds. Within
/// `MATCHER_MAX_WEIGHT`, past which the engine declines.
const LISTED_MAX_WEIGHT: usize = MATCHER_CACHE_BYTES / 2;
const _: () = assert!(LISTED_MAX_WEIGHT < MATCHER_MAX_WEIGHT);

/// The most the harvested values may weigh together ([`weight`]): three quarters of that, so
/// secrets.txt and the learned values have the rest.
pub const HARVESTED_MAX_WEIGHT: usize = LISTED_MAX_WEIGHT / 4 * 3;

/// The deepest a harvested value's branch may nest ([`too_deep`]): half of what the engine
/// takes.
const HARVESTED_MAX_NESTING: usize = MAX_NESTING / 2;

/// What `value` (a text) adds to the matcher's weight, all its forms together.
pub fn weight(value: &[u8]) -> usize {
    let bytes: usize = encodings(value).iter().map(|form| form.len() + 8).sum();
    bytes * MATCHER_WEIGHT_PER_BYTE
}

/// Which of `values` (texts) have a form whose branch of the prefix tree nests deeper than
/// a harvested value may: values that are each other's beginnings, or part from one another
/// at place after place.
pub fn too_deep(values: &[Vec<u8>]) -> Vec<bool> {
    too_deep_at(values, HARVESTED_MAX_NESTING)
}

/// A node of the prefix tree where words end or part.
struct Node {
    parent: usize,
    depth: usize,
    ends: bool,
    children: usize,
}

fn too_deep_at(values: &[Vec<u8>], limit: usize) -> Vec<bool> {
    // form -> the values it is a form of (two values can share one).
    let mut words: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    for (n, value) in values.iter().enumerate() {
        for form in encodings(value) {
            words.entry(form).or_default().push(n);
        }
    }
    let mut nodes = vec![Node {
        parent: 0,
        depth: 0,
        ends: false,
        children: 0,
    }];
    let mut path = vec![0];
    let mut leaves = Vec::with_capacity(words.len());
    let mut before: &[u8] = b"";
    for word in words.keys() {
        let shared = before.iter().zip(word).take_while(|(a, b)| a == b).count();
        let mut last = None;
        while path.last().is_some_and(|&n| nodes[n].depth > shared) {
            last = path.pop();
        }
        let mut top = *path.last().expect("the root stays");
        if let (Some(last), true) = (last, nodes[top].depth < shared) {
            // They part inside a run of characters: a node there, above the last one.
            nodes.push(Node {
                parent: top,
                depth: shared,
                ends: false,
                children: 1,
            });
            top = nodes.len() - 1;
            nodes[last].parent = top;
            path.push(top);
        }
        nodes[top].children += 1;
        nodes.push(Node {
            parent: top,
            depth: word.len(),
            ends: true,
            children: 0,
        });
        leaves.push(nodes.len() - 1);
        path.push(nodes.len() - 1);
        before = word;
    }
    // The groups the pattern opens on the way to each node: one where words part, one where
    // a word ends and others go on (`Trie::build`). A parent is always less deep.
    let mut order: Vec<usize> = (1..nodes.len()).collect();
    order.sort_unstable_by_key(|&n| nodes[n].depth);
    let groups = |n: &Node| usize::from(n.children > 1) + usize::from(n.ends && n.children > 0);
    let mut nesting = vec![0; nodes.len()];
    nesting[0] = groups(&nodes[0]);
    for n in order {
        nesting[n] = nesting[nodes[n].parent] + groups(&nodes[n]);
    }
    let mut deep = vec![false; values.len()];
    for (owners, leaf) in words.values().zip(leaves) {
        if nesting[leaf] > limit {
            owners.iter().for_each(|&n| deep[n] = true);
        }
    }
    deep
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::present::{pattern, Mode};

    /// The nesting computed here is the pattern's own: a list is within `n` levels just when
    /// the pattern's parentheses are.
    #[test]
    fn nesting_is_the_patterns() {
        let lists: Vec<Vec<Vec<u8>>> = vec![
            (1..=60).map(|n| b"a".repeat(n)).collect(),
            (1..=60)
                .map(|n| [&b"a".repeat(n)[..], b"!"].concat())
                .collect(),
            (1..=40)
                .flat_map(|n| [b"ab".repeat(n), [&b"ab".repeat(n)[..], b"x"].concat()])
                .collect(),
            vec![b"one".to_vec(), b"two".to_vec()],
            vec![b"one".to_vec()],
        ];
        for values in lists {
            let forms: Vec<Vec<u8>> = values.iter().flat_map(|v| encodings(v)).collect();
            let text = pattern(
                &[],
                &[],
                &forms,
                Mode::Bytes,
                false,
                false,
                &Default::default(),
            )
            .unwrap();
            let (mut depth, mut deepest, mut escaped) = (0usize, 0usize, false);
            for c in text {
                match char::from_u32(c).unwrap() {
                    _ if escaped => escaped = false,
                    '\\' => escaped = true,
                    '(' => {
                        depth += 1;
                        deepest = deepest.max(depth);
                    }
                    ')' => depth -= 1,
                    _ => {}
                }
            }
            // One group around the values; the marker's own go two deep.
            let ours = (0..)
                .find(|&n| too_deep_at(&values, n).iter().all(|d| !d))
                .unwrap();
            assert_eq!(deepest.max(3), (ours + 1).max(3));
        }
    }
}
