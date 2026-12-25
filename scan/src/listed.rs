//! How large a list of values the engine takes: every value of secrets.txt and harvested.txt
//! goes, in each form a body can hold it (`replace::encodings`), into one matcher, and the
//! engine declines every request when that matcher is too heavy or its prefix tree too deep
//! (present.rs). What writes a list keeps it within these bounds.

use std::collections::BTreeMap;

use crate::present::{
    MATCHER_CACHE_BYTES, MATCHER_MAX_WEIGHT, MATCHER_WEIGHT_PER_BYTE, MAX_NESTING, SEARCH_PREFIX,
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

/// However long the learned values are, and in all five forms, they and the harvested ones leave
/// room: the engine never declines for them.
const LEARNED_MAX_WEIGHT: usize =
    crate::pypatterns::LEARN_MAX as usize * 5 * (SEARCH_PREFIX + 8) * MATCHER_WEIGHT_PER_BYTE;
const _: () = assert!(HARVESTED_MAX_WEIGHT + LEARNED_MAX_WEIGHT < MATCHER_MAX_WEIGHT / 5 * 4);

/// The deepest a harvested value's branch may nest ([`Nesting`]): half of what the engine
/// takes.
const HARVESTED_MAX_NESTING: usize = MAX_NESTING / 2;

/// What `value` (a text) adds to the matcher's weight, all its forms together.
pub fn weight(value: &[u8]) -> usize {
    let bytes: usize = encodings(value).iter().map(|form| form.len() + 8).sum();
    bytes * MATCHER_WEIGHT_PER_BYTE
}

/// The prefix tree of a list as it grows, and how deep the matcher's pattern nests along each
/// branch (`Trie::build` in present.rs): a group where values part, and one where a value
/// ends and others go on. Values that are each other's beginnings, or part from one another
/// at place after place, nest deep.
///
/// A value is refused rather than let any branch pass the limit, its own or another's: so
/// what is in the tree is never the worse for what comes later.
pub struct Nesting {
    limit: usize,
    nodes: Vec<Node>,
    /// The forms the nodes' texts are parts of.
    forms: Vec<Vec<u8>>,
}

/// A place where forms end or part. Its text, from its parent's end on, is
/// `forms[form][parent's end..end]`.
struct Node {
    form: usize,
    end: usize,
    ends: bool,
    /// By the first byte of their text.
    children: BTreeMap<u8, usize>,
    /// The most groups on the way from a child to the end of a branch.
    below: usize,
}

impl Node {
    /// The groups the pattern opens here.
    fn groups(&self) -> usize {
        usize::from(self.children.len() > 1) + usize::from(self.ends && !self.children.is_empty())
    }

    /// The most groups from here to the end of a branch.
    fn height(&self) -> usize {
        self.groups() + self.below
    }
}

/// Where a form leaves the tree.
struct Place {
    /// The nodes passed, the root first; the form shares their whole text.
    path: Vec<usize>,
    /// The groups at the nodes of `path` but the last.
    above: usize,
    /// How much of the form the tree has, and the child it leaves in the middle of.
    shared: usize,
    inside: Option<usize>,
}

impl Default for Nesting {
    fn default() -> Nesting {
        Nesting::with_limit(HARVESTED_MAX_NESTING)
    }
}

impl Nesting {
    fn with_limit(limit: usize) -> Nesting {
        let root = Node {
            form: 0,
            end: 0,
            ends: false,
            children: BTreeMap::new(),
            below: 0,
        };
        Nesting {
            limit,
            nodes: vec![root],
            forms: vec![Vec::new()],
        }
    }

    /// Adds `value` (a text) in all its forms, unless a branch would then nest too deep;
    /// whether it did. For values of a list that may be within the limit as a whole: it then
    /// takes them all, in any order. (Of a value it refuses, some forms may stay counted.)
    pub fn takes(&mut self, value: &[u8]) -> bool {
        encodings(value)
            .into_iter()
            .all(|form| self.takes_form(form, self.limit))
    }

    /// [`Nesting::takes`] for any other value: one it refuses leaves nothing in the tree. A
    /// form adds one group to a branch at most, so all fit when each fits with that much to
    /// spare for the others; a value a few groups from the limit is refused though it may fit.
    pub fn takes_new(&mut self, value: &[u8]) -> bool {
        let forms = encodings(value);
        let limit = self.limit.saturating_sub(forms.len() - 1);
        let fit = forms
            .iter()
            .all(|form| self.depth_with(form, &self.place(form)) <= limit);
        fit && forms
            .into_iter()
            .all(|form| self.takes_form(form, self.limit))
    }

    fn place(&self, form: &[u8]) -> Place {
        let mut place = Place {
            path: vec![0],
            above: 0,
            shared: 0,
            inside: None,
        };
        let mut at = 0;
        while let Some(&child) = form
            .get(place.shared)
            .and_then(|b| self.nodes[at].children.get(b))
        {
            let node = &self.nodes[child];
            let text = &self.forms[node.form][place.shared..node.end];
            let rest = &form[place.shared..];
            let same = text.iter().zip(rest).take_while(|(a, b)| a == b).count();
            place.shared += same;
            if same < text.len() {
                place.inside = Some(child);
                break;
            }
            place.above += self.nodes[at].groups();
            place.path.push(child);
            at = child;
        }
        place
    }

    /// The most groups on a branch through where `form` goes, once it is there.
    fn depth_with(&self, form: &[u8], place: &Place) -> usize {
        let node = &self.nodes[*place.path.last().expect("the root")];
        if let Some(child) = place.inside {
            // A new node before the child, where the form ends or parts from it.
            return place.above + node.groups() + 1 + self.nodes[child].height();
        }
        let more = if place.shared == form.len() {
            !node.ends && !node.children.is_empty()
        } else {
            node.children.len() == 1 || (node.ends && node.children.is_empty())
        };
        place.above + usize::from(more) + node.height()
    }

    fn takes_form(&mut self, form: Vec<u8>, limit: usize) -> bool {
        let mut place = self.place(&form);
        if self.depth_with(&form, &place) > limit {
            return false;
        }
        let mut at = *place.path.last().expect("the root");
        let (number, len) = (self.forms.len(), form.len());
        let node = |end, ends, children, below| Node {
            form: number,
            end,
            ends,
            children,
            below,
        };
        if let Some(child) = place.inside {
            let start = self.nodes[at].end;
            let next = self.forms[self.nodes[child].form][place.shared];
            let below = self.nodes[child].height();
            let split = node(place.shared, false, BTreeMap::from([(next, child)]), below);
            self.nodes.push(split);
            let split = self.nodes.len() - 1;
            self.nodes[at].children.insert(form[start], split);
            place.path.push(split);
            at = split;
        }
        if place.shared == len {
            self.nodes[at].ends = true;
        } else {
            self.nodes.push(node(len, true, BTreeMap::new(), 0));
            let leaf = self.nodes.len() - 1;
            self.nodes[at].children.insert(form[place.shared], leaf);
        }
        self.forms.push(form);
        for pair in place.path.windows(2).rev() {
            let height = self.nodes[pair[1]].height();
            let above = &mut self.nodes[pair[0]];
            above.below = above.below.max(height);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::present::{pattern, Mode};

    /// How deep the groups of the matcher's own pattern of `values` nest, without the one
    /// around the values. (The marker's go one deeper.)
    fn patterns_nesting(values: &[Vec<u8>]) -> usize {
        let forms: Vec<Vec<u8>> = values.iter().flat_map(|v| encodings(v)).collect();
        let labels = Default::default();
        let text = pattern(&[], &[], &forms, Mode::Bytes, false, false, &labels).unwrap();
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
        deepest - 1
    }

    /// What is taken is within the limit by the pattern's own parentheses; what is refused
    /// would pass it (or, for a new value, come within its forms of it); and a list within
    /// the limit is taken whole, in any order.
    #[test]
    fn nesting_is_the_patterns() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            ((seed >> 11) % n as u64) as usize
        };
        let (mut refused, mut whole) = (0, 0);
        for round in 0..400 {
            let limit = 4 + below(12);
            let values: Vec<Vec<u8>> = (0..below(40))
                .map(|_| (0..1 + below(14)).map(|_| b"aab\"\\%"[below(6)]).collect())
                .collect();
            let mut nesting = Nesting::with_limit(limit);
            let mut taken: Vec<Vec<u8>> = Vec::new();
            for value in &values {
                let with = [&taken[..], std::slice::from_ref(value)].concat();
                let depth = patterns_nesting(&with);
                let size = (nesting.nodes.len(), nesting.forms.len());
                if nesting.takes_new(value) {
                    assert!(depth <= limit.max(2), "round {round}: took one too many");
                    taken = with;
                } else {
                    let forms = encodings(value).len();
                    assert!(
                        depth + forms > limit,
                        "round {round}: refused one that fits"
                    );
                    let left = (nesting.nodes.len(), nesting.forms.len());
                    assert_eq!(left, size, "round {round}: a refused value left something");
                    refused += 1;
                }
            }
            let mut nesting = Nesting::with_limit(limit);
            taken.reverse();
            assert!(taken.iter().all(|v| nesting.takes(v)), "round {round}");
            let mut nesting = Nesting::with_limit(limit);
            let all = values.iter().all(|v| nesting.takes(v));
            assert_eq!(all, patterns_nesting(&values) <= limit, "round {round}");
            whole += usize::from(all);
        }
        assert!(
            refused > 100 && (50..350).contains(&whole),
            "{refused} {whole}"
        );
    }
}
