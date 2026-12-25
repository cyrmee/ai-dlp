//! Which listed, learned and found values occur in a request, and where: `_matcher` (one
//! regex for many values), `_split`, `contains_secret`, `present_values`,
//! `present_in_body` and `present_in_views` in core/ai_dlp.py, with `_segments`,
//! `_present_each` (and its cache) and `_substrings_in`.
//!
//! The matcher is Python's own: `_trie_rx` and `_matcher` are ported string for string (the
//! same escaping, child order, chain collapsing, group layout, boundaries and lookahead),
//! and the resulting pattern text is compiled with pyre in text or bytes mode, as Python
//! compiles it. Its matches then equal Python's by construction: alternation order, the
//! greedy prefix tree backing off where a boundary fails, the longest value at a position,
//! leftmost scanning. A pattern of thousands of values needs PCRE2 built with LINK_SIZE=4
//! (scan/.cargo/config.toml).
//!
//! Texts are in surrogatepass form (text.rs). Raw-body forms are `_utf8` bytes (`py_utf8`).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind};
use sha2::{Digest, Sha256};

use crate::cache::Lru;
use crate::extract::ScanError;
use crate::marker::{without_markers, Labels};
use crate::pypatterns as pp;
use crate::pyre::{self, Caps, Prepared, Rx};
use crate::text::{py_chars, py_len};

pub const SHORT_LEN: usize = pp::SHORT_LEN as usize;
pub const MARKER_ID_LEN: usize = pp::MARKER_ID_LEN as usize;
pub const MATCHER_CACHE_SIZE: usize = pp::MATCHER_CACHE_SIZE as usize;
pub const PRESENCE_CACHE_SIZE: usize = pp::PRESENCE_CACHE_SIZE as usize;
/// Byte cap of the matcher cache (Python's counts entries only), in one shard so a single
/// matcher may use nearly all of it. A matcher is weighed at `MATCHER_WEIGHT_PER_BYTE`
/// times the bytes of its values plus 64 KiB: what it keeps once pyre has dropped the parse
/// (PCRE2's compiled and JIT code, the pattern text). Measured after malloc_trim, 5,000
/// values: 4-40 ASCII characters (0.11 MB) 1.7 MB, Ethiopic (0.33 MB) 1.8 MB as text and
/// 2.3 MB as bytes; Python's compiled patterns 2.2, 2.5 and 4.5 MB. Every cache's cap is
/// within `cache::CACHES_MAX_BYTES` together.
pub(crate) const MATCHER_CACHE_BYTES: usize = 40 << 20;
pub(crate) const MATCHER_WEIGHT_PER_BYTE: usize = 16;
/// Byte cap of the presence cache (Python's: "about 15 MB a process when full").
pub(crate) const PRESENCE_CACHE_BYTES: usize = 12 << 20;
/// At or below this many forms, `_substrings_in` checks each one as a plain substring.
const SUBSTRING_LOOP_MAX: usize = 24;
/// Distinct form sets kept for identity checks (Python's `_FORM_SETS`), and the bytes they
/// may take together. A set of 5,000 learned values takes 0.6 MB, one of the largest list
/// (`listed::LISTED_MAX_WEIGHT`) 2.4 MB, and each new learned value makes another set.
const FORM_SETS_MAX: usize = 64;
pub(crate) const FORM_SETS_BYTES: usize = 8 << 20;
/// The newest sets, kept whatever they take: a request uses about this many.
const FORM_SETS_MIN: usize = 4;
/// Deepest group nesting of a matcher pattern (as Python's pattern text nests). Python's
/// own parser stops near 490 (RecursionError, sooner from deeper in a call stack; measured
/// on 3.12 and 3.14: a chain of 492 values that are prefixes of each other, or 246 levels
/// that also branch). pyre writes at most two PCRE2 groups per Python group, within
/// PCRE2's PARENS_NEST_LIMIT of 1000 (scan/.cargo/config.toml). Deeper patterns are
/// refused, and Python scans.
pub(crate) const MAX_NESTING: usize = 400;

/// A set of values or forms, sorted (the order only makes results reproducible).
pub type FormSet = BTreeSet<Vec<u8>>;

// --- substrings ---------------------------------------------------------------------------

/// `needle in hay` on bytes. On texts in surrogatepass form it is Python's `in` on the
/// strings: UTF-8 (and a surrogate's 3-byte form) is self-synchronizing, so a match of
/// whole characters never starts inside another character.
pub fn find_bytes(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}

// --- contains_secret ----------------------------------------------------------------------

/// Python's `re.escape` on a text in surrogatepass form. Every character it escapes is
/// ASCII, so working on the bytes is exact.
pub fn escape(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + 8);
    for &b in text {
        if is_special(b as u32) {
            out.push(b'\\');
        }
        out.push(b);
    }
    out
}

/// The characters `re.escape` escapes.
fn is_special(c: u32) -> bool {
    const SPECIAL: &[u8] = b"()[]{}?*+-|^$\\.&~# \t\n\r\x0b\x0c";
    c < 128 && SPECIAL.contains(&(c as u8))
}

fn digits_rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx::pat(&pp::_DIGITS).expect("the pattern compiles"))
}

/// `_is_number`: ID numbers and the like, matched only where they stand alone.
pub fn is_number(secret: &[u8]) -> Result<bool, ScanError> {
    Ok(digits_rx().fullmatch(secret)?.is_some())
}

/// Entries of the compiled-pattern cache (Python's `re` keeps 512), and its byte cap.
const RX_CACHE_ENTRIES: usize = 512;
pub(crate) const RX_CACHE_BYTES: usize = 8 << 20;

fn rx_cache() -> &'static Lru<Vec<u8>, Arc<Rx>> {
    static C: OnceLock<Lru<Vec<u8>, Arc<Rx>>> = OnceLock::new();
    C.get_or_init(|| Lru::new(RX_CACHE_ENTRIES, RX_CACHE_BYTES, |k, _| k.len() * 64 + 256))
}

fn cached(kind: u8, before: &str, value: &[u8], after: &str) -> Result<Arc<Rx>, ScanError> {
    let cache = rx_cache();
    let mut key = Vec::with_capacity(value.len() + 1);
    key.push(kind);
    key.extend_from_slice(value);
    if let Some(rx) = cache.get(&key) {
        return Ok(rx);
    }
    let mut pattern = before.as_bytes().to_vec();
    pattern.extend_from_slice(&escape(value));
    pattern.extend_from_slice(after.as_bytes());
    // A pattern that does not compile is an error, never cached.
    let rx = Arc::new(Rx::text_of(&pattern)?);
    cache.insert(key, rx.clone());
    Ok(rx)
}

/// `_number_rx(value)` for a str: not next to letters, digits, `_` or `-`, not after `.`,
/// and not before `.` and a digit.
pub fn number_rx(value: &[u8]) -> Result<Arc<Rx>, ScanError> {
    cached(b'n', pp::_NUM_BEFORE, value, pp::_NUM_AFTER)
}

/// `_word_rx(value)` for a str: not part of a longer word (letters and digits of any script).
pub fn word_rx(value: &[u8]) -> Result<Arc<Rx>, ScanError> {
    cached(b'w', pp::_WORD_BEFORE_U, value, pp::_WORD_AFTER_U)
}

/// How a value is matched (`_split`, `contains_secret`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// An ID number: stands alone (`_number_rx`).
    Number,
    /// Shorter than `SHORT_LEN`: a whole word (`_word_rx`).
    Short,
    /// Anywhere, as a plain substring.
    Long,
}

/// The kind of a value (a text).
pub fn kind_of(value: &[u8]) -> Result<Kind, ScanError> {
    Ok(if is_number(value)? {
        Kind::Number
    } else if py_len(value) >= SHORT_LEN {
        Kind::Long
    } else {
        Kind::Short
    })
}

/// (numbers, short, long).
pub type Split = (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>);

/// `_split(values)`: (numbers, short, long), by how each value is matched.
pub fn split<'a>(values: impl IntoIterator<Item = &'a Vec<u8>>) -> Result<Split, ScanError> {
    let (mut numbers, mut short, mut long) = (Vec::new(), Vec::new(), Vec::new());
    for v in values {
        match kind_of(v)? {
            Kind::Number => numbers.push(v.clone()),
            Kind::Short => short.push(v.clone()),
            Kind::Long => long.push(v.clone()),
        }
    }
    Ok((numbers, short, long))
}

/// `contains_secret(text, secret)`.
pub fn contains_secret(text: &[u8], secret: &[u8]) -> Result<bool, ScanError> {
    Ok(match kind_of(secret)? {
        Kind::Number => number_rx(secret)?.search_at(text, 0)?.is_some(),
        Kind::Long => find_bytes(text, secret),
        Kind::Short => word_rx(secret)?.search_at(text, 0)?.is_some(),
    })
}

// --- the pattern ----------------------------------------------------------------------------

/// Text or bytes: what a matcher runs on (a text in surrogatepass form, or raw bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    Text,
    Bytes,
}

fn push_str(out: &mut Vec<u32>, s: &str) {
    out.extend(s.chars().map(|c| c as u32));
}

fn push_escaped(out: &mut Vec<u32>, c: u32) {
    if is_special(c) {
        out.push('\\' as u32);
    }
    out.push(c);
}

/// The characters of a value as the pattern holds them: a text's code points (a lone
/// surrogate is one), or in bytes mode its bytes as latin-1 characters (Python builds the
/// bytes pattern from `_utf8(v).decode("latin-1")`).
fn codes(value: &[u8], mode: Mode) -> Vec<u32> {
    match mode {
        Mode::Text => py_chars(value).map(|(_, c)| c.code()).collect(),
        Mode::Bytes => value.iter().map(|&b| b as u32).collect(),
    }
}

/// A prefix tree of words (`_trie_rx`): children in code-point order, as Python's
/// `sorted()` of one-character keys.
#[derive(Default)]
struct Trie {
    nodes: Vec<(bool, std::collections::BTreeMap<u32, usize>)>,
}

impl Trie {
    fn new<'a>(words: impl IntoIterator<Item = &'a [u32]>) -> Trie {
        let mut t = Trie {
            nodes: vec![(false, Default::default())],
        };
        for w in words {
            let mut n = 0;
            for &c in w {
                n = match t.nodes[n].1.get(&c) {
                    Some(&k) => k,
                    None => {
                        let k = t.nodes.len();
                        t.nodes.push((false, Default::default()));
                        t.nodes[n].1.insert(c, k);
                        k
                    }
                };
            }
            t.nodes[n].0 = true;
        }
        t
    }

    /// `build(node)` of `_trie_rx`.
    fn build(&self, mut n: usize, out: &mut Vec<u32>, depth: usize) -> Result<(), ScanError> {
        if depth > MAX_NESTING {
            return Err(ScanError::refused(
                "the values' prefix tree is too deep for the regex engine",
            ));
        }
        // Collapse a single-child chain into one literal.
        while !self.nodes[n].0 && self.nodes[n].1.len() == 1 {
            let (&c, &k) = self.nodes[n].1.iter().next().expect("one child");
            push_escaped(out, c);
            n = k;
        }
        let (end, kids) = &self.nodes[n];
        if kids.is_empty() {
            return Ok(());
        }
        if *end {
            push_str(out, "(?:");
        }
        if kids.len() > 1 {
            push_str(out, "(?:");
        }
        for (i, (&c, &k)) in kids.iter().enumerate() {
            if i > 0 {
                out.push('|' as u32);
            }
            push_escaped(out, c);
            self.build(k, out, depth + 1)?;
        }
        if kids.len() > 1 {
            out.push(')' as u32);
        }
        if *end {
            push_str(out, ")?");
        }
        Ok(())
    }
}

/// `_trie_rx(words)` appended to `out`.
fn trie_rx(words: &[Vec<u8>], mode: Mode, out: &mut Vec<u32>) -> Result<(), ScanError> {
    if words.is_empty() {
        push_str(out, "(?!)");
        return Ok(());
    }
    let words: Vec<Vec<u32>> = words.iter().map(|w| codes(w, mode)).collect();
    Trie::new(words.iter().map(|w| w.as_slice())).build(0, out, 0)
}

/// The pattern text `_matcher` compiles, as code points (latin-1 characters in bytes mode).
/// Groups: 1 a long value, 2 a marker with one of `labels`, 3 a short value, 4 a number.
pub fn pattern(
    numbers: &[Vec<u8>],
    short: &[Vec<u8>],
    long: &[Vec<u8>],
    mode: Mode,
    find_all: bool,
    markers_first: bool,
    labels: &BTreeSet<String>,
) -> Result<Vec<u32>, ScanError> {
    let (num_b, word_b, word_a) = match mode {
        Mode::Bytes => (
            format!("(?:{}|{})", pp::_ESC_BEFORE, pp::_NUM_BEFORE),
            format!("(?:{}|{})", pp::_ESC_BEFORE, pp::_WORD_BEFORE),
            pp::_WORD_AFTER,
        ),
        Mode::Text => (
            pp::_NUM_BEFORE.to_string(),
            pp::_WORD_BEFORE_U.to_string(),
            pp::_WORD_AFTER_U,
        ),
    };
    // Written in pieces, so no marker-shaped text sits in the source.
    let alts: Vec<String> = labels.iter().map(|l| pyre::escape(l)).collect();
    let marker = format!(
        "({}(?:{})(?::[0-9a-f]{{{}}})?\\])",
        concat!("\\[", "REDACTED", ":"),
        alts.join("|"),
        MARKER_ID_LEN
    );
    let mut out = Vec::new();
    if find_all {
        push_str(&mut out, "(?=(?:");
    }
    if long.is_empty() {
        push_str(&mut out, "((?!))");
    } else {
        if markers_first {
            // Long values never start where a marker does.
            push_str(&mut out, "(?!");
            push_str(&mut out, &marker[1..marker.len() - 1]);
            push_str(&mut out, ")");
        }
        push_str(&mut out, "(");
        trie_rx(long, mode, &mut out)?;
        push_str(&mut out, ")");
    }
    push_str(&mut out, "|");
    push_str(&mut out, &marker);
    push_str(&mut out, "|");
    if short.is_empty() {
        push_str(&mut out, "((?!))");
    } else {
        push_str(&mut out, &word_b);
        push_str(&mut out, "(");
        trie_rx(short, mode, &mut out)?;
        push_str(&mut out, ")");
        push_str(&mut out, word_a);
    }
    push_str(&mut out, "|");
    if numbers.is_empty() {
        push_str(&mut out, "((?!))");
    } else {
        push_str(&mut out, &num_b);
        push_str(&mut out, "(");
        trie_rx(numbers, mode, &mut out)?;
        push_str(&mut out, ")");
        push_str(&mut out, pp::_NUM_AFTER);
    }
    if find_all {
        push_str(&mut out, "))");
    }
    if nesting(&out) > MAX_NESTING {
        return Err(ScanError::refused(
            "the values' prefix tree nests deeper than the regex engines compile",
        ));
    }
    Ok(out)
}

/// The deepest group nesting of a matcher pattern: unescaped parentheses (every value
/// character is escaped as `re.escape` does, and no fixed piece has a parenthesis inside a
/// character class).
fn nesting(pattern: &[u32]) -> usize {
    let (mut depth, mut deepest, mut escaped) = (0usize, 0usize, false);
    for &c in pattern {
        if escaped {
            escaped = false;
        } else if c == '\\' as u32 {
            escaped = true;
        } else if c == '(' as u32 {
            depth += 1;
            deepest = deepest.max(depth);
        } else if c == ')' as u32 {
            depth = depth.saturating_sub(1);
        }
    }
    deepest
}

/// A pattern's text as Python holds it: a text pattern in surrogatepass form, a bytes
/// pattern as its bytes.
pub fn pattern_bytes(codes: &[u32], mode: Mode) -> Vec<u8> {
    match mode {
        Mode::Bytes => codes.iter().map(|&c| c as u8).collect(),
        Mode::Text => pyre::encode_codes(codes),
    }
}

// --- the matcher ----------------------------------------------------------------------------

/// `_matcher(numbers, short, long, as_bytes, find_all, markers_first)` compiled.
pub struct Matcher {
    rx: Rx,
    mode: Mode,
    find_all: bool,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct MatcherKey {
    numbers: Vec<Vec<u8>>,
    short: Vec<Vec<u8>>,
    long: Vec<Vec<u8>>,
    mode: Mode,
    find_all: bool,
    markers_first: bool,
    labels: Vec<String>,
}

fn sorted_set(values: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut v = values.to_vec();
    v.sort_unstable();
    v.dedup();
    v
}

/// What a cached matcher weighs (see `MATCHER_CACHE_BYTES`).
fn matcher_weight(k: &MatcherKey) -> usize {
    let bytes: usize = [&k.numbers, &k.short, &k.long]
        .iter()
        .flat_map(|vs| vs.iter())
        .map(|v| v.len() + 8)
        .sum();
    bytes * MATCHER_WEIGHT_PER_BYTE + 65_536
}

/// The heaviest matcher the cache takes: quick_cache admits no entry heavier than its hot
/// share (97% of the cap, `DEFAULT_HOT_ALLOCATION`). A heavier one would be compiled again
/// on every call (well over a second, and above 1 GB at its peak), so it is refused and
/// Python, which caches its own, does the work.
pub const MATCHER_MAX_WEIGHT: usize = MATCHER_CACHE_BYTES / 100 * 97;

fn matchers() -> &'static Lru<MatcherKey, Arc<Matcher>> {
    static C: OnceLock<Lru<MatcherKey, Arc<Matcher>>> = OnceLock::new();
    C.get_or_init(|| {
        Lru::new(MATCHER_CACHE_SIZE, MATCHER_CACHE_BYTES, |k, _| {
            matcher_weight(k)
        })
    })
}

/// (entries, bytes) of the matcher, presence and compiled-pattern caches.
pub fn cache_stats() -> Vec<(&'static str, usize, usize)> {
    vec![
        ("matchers", matchers().len(), matchers().bytes()),
        ("presence", presence().len(), presence().bytes()),
        ("patterns", rx_cache().len(), rx_cache().bytes()),
    ]
}

impl Matcher {
    /// The matcher of these values (cached, as Python's `_MATCHER_CACHE`): in text mode
    /// the values are texts; in bytes mode each is `_utf8(v)` of Python's str value. The
    /// current marker labels are part of the pattern (and of the cache key).
    pub fn new(
        numbers: &[Vec<u8>],
        short: &[Vec<u8>],
        long: &[Vec<u8>],
        mode: Mode,
        find_all: bool,
        markers_first: bool,
        labels: &Labels,
    ) -> Result<Arc<Matcher>, ScanError> {
        let labels = labels.snapshot();
        let key = MatcherKey {
            numbers: sorted_set(numbers),
            short: sorted_set(short),
            long: sorted_set(long),
            mode,
            find_all,
            markers_first,
            labels: labels.iter().cloned().collect(),
        };
        if let Some(m) = matchers().get(&key) {
            return Ok(m);
        }
        let weight = matcher_weight(&key);
        if weight > MATCHER_MAX_WEIGHT {
            return Err(ScanError::refused(format!(
                "value matcher too large to cache ({weight} bytes, at most {MATCHER_MAX_WEIGHT})"
            )));
        }
        let codes = pattern(
            &key.numbers,
            &key.short,
            &key.long,
            mode,
            find_all,
            markers_first,
            &labels,
        )?;
        // A pattern that does not compile is an error, never cached.
        let rx = Rx::from_codes(codes, pyre::DOTALL, mode == Mode::Bytes)?;
        // Keep the compiled program, not the parse (many times its size).
        rx.shrink();
        let m = Arc::new(Matcher { rx, mode, find_all });
        matchers().insert(key, m.clone());
        Ok(m)
    }

    /// Python's `finditer(subject)`: every match with its groups (1 long, 2 marker, 3 short,
    /// 4 number), offsets in bytes of the subject.
    pub fn matches(&self, subject: &[u8]) -> Result<Vec<Caps>, ScanError> {
        let p = Prepared::new(subject, self.mode == Mode::Bytes);
        if !self.find_all {
            return Ok(self.rx.captures_iter_in(&p)?);
        }
        // Every match of the lookahead form is empty: after one at `s`, Python's finditer
        // looks for the next from the character after `s`.
        let mut out = Vec::new();
        let mut pos = 0;
        while let Some(m) = self.rx.search_in(&p, pos)? {
            let s = m.start();
            out.push(m);
            if s >= subject.len() {
                break;
            }
            pos = s + match self.mode {
                Mode::Bytes => 1,
                Mode::Text => py_chars(&subject[s..])
                    .next()
                    .map_or(1, |(_, c)| c.len_utf8()),
            };
        }
        Ok(out)
    }
}

// --- one pass per text ------------------------------------------------------------------

/// `present_values(texts, values)`: the values `contains_secret` would find in any of
/// texts, one pass per text.
pub fn present_values<'a>(
    texts: &[impl AsRef<[u8]>],
    values: impl IntoIterator<Item = &'a [u8]>,
    labels: &Labels,
) -> Result<FormSet, ScanError> {
    let values: FormSet = values.into_iter().map(|v| v.to_vec()).collect();
    let (numbers, short, long) = split(&values)?;
    let mut found = FormSet::new();
    if values.is_empty() || texts.is_empty() {
        return Ok(found);
    }
    let m = Matcher::new(&numbers, &short, &long, Mode::Text, true, false, labels)?;
    let mut needles = None;
    for text in texts {
        let text = text.as_ref();
        let mut hits = FormSet::new();
        for caps in m.matches(text)? {
            for g in [1, 3, 4] {
                if let Some((a, b)) = caps.get(g) {
                    hits.insert(text[a..b].to_vec());
                }
            }
        }
        // A value may also sit inside a longer one found at the same position (a FIN
        // inside a grouped FAN, a short value inside a long one): checked one by one.
        if !hits.is_empty() {
            let needles = needles.get_or_insert_with(|| Needles::new(&values));
            let mut inner = Vec::new();
            for (v, finder) in values.iter().zip(&needles.0) {
                if !hits.contains(v)
                    && inside_any(finder, v.len(), &hits)
                    && contains_secret(text, v)?
                {
                    inner.push(v.clone());
                }
            }
            hits.extend(inner);
        }
        found.extend(hits);
    }
    Ok(found)
}

/// A substring searcher for each member of a set, in the set's order, built once: memmem's
/// setup costs more than searching a value-sized text, and the "inside a longer one"
/// checks search thousands of values in each hit.
struct Needles(Vec<memchr::memmem::Finder<'static>>);

impl Needles {
    fn new(set: &FormSet) -> Needles {
        Needles(
            set.iter()
                .map(|f| memchr::memmem::Finder::new(f).into_owned())
                .collect(),
        )
    }
}

/// `any(v in h for h in hits)` for a `v` that is not one of `hits`: only a longer hit can
/// hold it.
fn inside_any(finder: &memchr::memmem::Finder, v_len: usize, hits: &FormSet) -> bool {
    hits.iter()
        .any(|h| h.len() > v_len && finder.find(h).is_some())
}

/// The forms found as group 1 of a find-all matcher of `forms` (as plain substrings), plus
/// the forms inside a longer form found at the same position, checked one by one.
fn by_matcher(
    text: &[u8],
    forms: &FormSet,
    needles: &OnceLock<Needles>,
    m: &Matcher,
) -> Result<FormSet, ScanError> {
    let mut found = FormSet::new();
    for caps in m.matches(text)? {
        if let Some((a, b)) = caps.get(1) {
            found.insert(text[a..b].to_vec());
        }
    }
    if !found.is_empty() {
        let needles = needles.get_or_init(|| Needles::new(forms));
        let inner: Vec<Vec<u8>> = forms
            .iter()
            .zip(&needles.0)
            .filter(|(f, finder)| {
                !found.contains(*f)
                    && inside_any(finder, f.len(), &found)
                    && finder.find(text).is_some()
            })
            .map(|(f, _)| f.clone())
            .collect();
        found.extend(inner);
    }
    Ok(found)
}

/// `_present_anywhere(text, forms)`: the forms (texts) that occur in text as plain
/// substrings, in one pass (no boundaries). Python no longer calls it; kept with its
/// siblings.
pub fn present_anywhere(
    text: &[u8],
    forms: &FormSet,
    labels: &Labels,
) -> Result<FormSet, ScanError> {
    if forms.is_empty() {
        return Ok(FormSet::new());
    }
    let long: Vec<Vec<u8>> = forms.iter().cloned().collect();
    let m = Matcher::new(&[], &[], &long, Mode::Text, true, false, labels)?;
    by_matcher(text, forms, &OnceLock::new(), &m)
}

// --- per piece, cached --------------------------------------------------------------------

/// How much of a form the searcher looks for; the rest is compared where that much is found. A
/// value may be thousands of bytes long (an encoded file that held a secret), and its length must
/// not count: past [`MATCHER_MAX_WEIGHT`] the engine declines every request.
pub(crate) const SEARCH_PREFIX: usize = 32;

/// A searcher for the starts of a set's forms.
struct Search {
    starts: AhoCorasick,
    /// Of each start, where its forms are in the set's order: they stand side by side in it.
    forms: Vec<std::ops::Range<usize>>,
    /// Of each form, the longest other one with the same start that it begins with.
    within: Vec<Option<usize>>,
}

/// How many bytes `a` and `b` have in common from `from` on, and before it (known to be the same).
fn common(a: &[u8], b: &[u8], from: usize) -> usize {
    let mut n = from;
    let same = |(x, y): &(&[u8; 64], &[u8; 64])| x == y;
    n += 64
        * a[n..]
            .as_chunks::<64>()
            .0
            .iter()
            .zip(b[n..].as_chunks::<64>().0)
            .take_while(same)
            .count();
    n + a[n..]
        .iter()
        .zip(&b[n..])
        .take_while(|(x, y)| x == y)
        .count()
}

/// The last of `forms` (in order, all with the same first [`SEARCH_PREFIX`] bytes) that is not
/// after `text`, and how much of it `text` begins with. Any form that `text` begins with is that
/// one, or one it begins with. A value in thousands with the same start (JSON web tokens have one)
/// costs a few steps, and what two steps have compared is not compared again.
fn last_not_after(forms: &[&Vec<u8>], text: &[u8]) -> Option<(usize, usize)> {
    let (mut low, mut high) = (0, forms.len());
    let (mut low_common, mut high_common) = (0, 0);
    while low < high {
        let mid = low + (high - low) / 2;
        let form = forms[mid];
        let n = common(form, text, low_common.min(high_common));
        if n == form.len() || (n < text.len() && form[n] < text[n]) {
            (low, low_common) = (mid + 1, n);
        } else {
            (high, high_common) = (mid, n);
        }
    }
    low.checked_sub(1).map(|n| (n, low_common))
}

/// A set of forms, with a searcher for all of them at once, built when first needed.
pub struct Forms {
    set: FormSet,
    search: OnceLock<Search>,
}

impl Forms {
    fn new(set: FormSet) -> Forms {
        Forms {
            set,
            search: OnceLock::new(),
        }
    }

    /// The searcher. (Python has one regular expression for them all, [`Matcher`], which takes far
    /// longer to make and to run.)
    fn search(&self) -> Result<&Search, ScanError> {
        if let Some(search) = self.search.get() {
            return Ok(search);
        }
        let mut starts: Vec<&[u8]> = Vec::new();
        let mut forms: Vec<std::ops::Range<usize>> = Vec::new();
        let mut within: Vec<Option<usize>> = Vec::with_capacity(self.set.len());
        // The form before, the longest it begins with, and so on.
        let mut open: Vec<(usize, &Vec<u8>)> = Vec::new();
        for (n, form) in self.set.iter().enumerate() {
            let start = &form[..form.len().min(SEARCH_PREFIX)];
            match forms.last_mut() {
                Some(last) if starts.last() == Some(&start) => last.end = n + 1,
                _ => {
                    starts.push(start);
                    forms.push(n..n + 1);
                    open.clear();
                }
            }
            while open.last().is_some_and(|(_, o)| !form.starts_with(o)) {
                open.pop();
            }
            within.push(open.last().map(|(o, _)| *o));
            open.push((n, form));
        }
        // Past this the searcher would take hundreds of megabytes: the proxy looks for the values
        // in batches. The learned and the harvested values together never come near (listed.rs).
        let bytes: usize = starts.iter().map(|start| start.len() + 8).sum();
        let weight = bytes * MATCHER_WEIGHT_PER_BYTE + 65_536;
        if weight > MATCHER_MAX_WEIGHT {
            return Err(ScanError::refused(format!(
                "value matcher too large to cache ({weight} bytes, at most {MATCHER_MAX_WEIGHT})"
            )));
        }
        let starts = AhoCorasickBuilder::new()
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .build(&starts)
            .map_err(|e| ScanError::refused(format!("too many values to look for: {e}")))?;
        Ok(self.search.get_or_init(|| Search {
            starts,
            forms,
            within,
        }))
    }

    /// `_substrings_in(text, forms)`. On texts in surrogatepass form, as on bytes, a substring
    /// is one of the bytes ([`find_bytes`]).
    fn substrings_in(&self, text: &[u8]) -> Result<FormSet, ScanError> {
        if self.set.len() <= SUBSTRING_LOOP_MAX {
            let there = self.set.iter().filter(|f| find_bytes(text, f));
            return Ok(there.cloned().collect());
        }
        let search = self.search()?;
        // The set's forms by their place, made when a start is found.
        let mut all: Vec<&Vec<u8>> = Vec::new();
        let mut there: BTreeSet<usize> = BTreeSet::new();
        for found in search.starts.find_overlapping_iter(text) {
            if all.is_empty() {
                all.extend(&self.set);
            }
            let forms = search.forms[found.pattern().as_usize()].clone();
            let first = forms.start;
            let Some((n, same)) = last_not_after(&all[forms], &text[found.start()..]) else {
                continue;
            };
            let mut form = Some(first + n);
            while let Some(n) = form {
                // Those within one that was found before were found with it.
                if all[n].len() <= same && !there.insert(n) {
                    break;
                }
                form = search.within[n];
            }
        }
        Ok(there.into_iter().map(|n| all[n].clone()).collect())
    }
}

/// `_substrings_in(text, forms)`: the forms (texts in text mode, bytes in bytes mode) that
/// occur in text as plain substrings.
pub fn substrings_in(text: &[u8], forms: FormSet) -> Result<FormSet, ScanError> {
    Forms::new(forms).substrings_in(text)
}

/// What `_present_each` caches its findings under (Python's `kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PresenceKind {
    /// Pieces of a raw body, for `present_in_body` ("listed").
    Listed,
    /// Pieces of a raw body, for the replacement ("raw").
    Raw,
    /// Texts the scanner sees, for `present_in_views` ("view").
    View,
    /// The same texts, checked for what this request's rules found besides the lists.
    Found,
    /// Texts decoded from base64, for `encoded_hits`.
    Decoded,
    /// As `Listed`, `View` and `Decoded`, for the values new on the lists (redact.rs `Listed`).
    NewListed,
    NewView,
    NewDecoded,
}

/// What a text is known by. Python's `_digest` hashes `_utf8(text)`, which is the same for a
/// character and for its bytes as surrogates ("\udcc3\udca9" in a JSON body): the second of
/// the two then got the answer for the first. The surrogatepass form is another for each text.
fn digest(text: &[u8]) -> [u8; 32] {
    Sha256::digest(text).into()
}

/// One entry of the presence cache: the forms a text was checked for, those present. It does
/// not keep the forms alive: only [`form_sets`] does, within its bounds (each new learned
/// value makes a set of every value there is).
struct Seen {
    checked: Weak<Forms>,
    present: Arc<FormSet>,
}

/// (kind, digest of a text).
type PresenceKey = (PresenceKind, [u8; 32]);

fn presence() -> &'static Lru<PresenceKey, Arc<Seen>> {
    static C: OnceLock<Lru<PresenceKey, Arc<Seen>>> = OnceLock::new();
    C.get_or_init(|| {
        Lru::new(PRESENCE_CACHE_SIZE, PRESENCE_CACHE_BYTES, |_, v| {
            64 + v.present.iter().map(|f| f.len() + 24).sum::<usize>()
        })
    })
}

fn none_present() -> Arc<FormSet> {
    static E: OnceLock<Arc<FormSet>> = OnceLock::new();
    E.get_or_init(|| Arc::new(FormSet::new())).clone()
}

fn no_forms() -> Arc<Forms> {
    static E: OnceLock<Arc<Forms>> = OnceLock::new();
    E.get_or_init(|| Arc::new(Forms::new(FormSet::new())))
        .clone()
}

/// What a set of forms takes, about (measured with glibc's malloc): each form's allocation,
/// and its place in the tree.
fn form_set_bytes(set: &FormSet) -> usize {
    set.iter()
        .map(|f| 28 + ((f.len() + 23) & !15).max(32))
        .sum::<usize>()
}

/// The sets of forms kept, the last used at the end, each with what it takes.
#[derive(Default)]
struct FormSets {
    sets: Vec<(Arc<Forms>, usize)>,
    bytes: usize,
}

impl FormSets {
    fn canonical(&mut self, set: FormSet) -> Arc<Forms> {
        if let Some(i) = self.sets.iter().position(|(f, _)| f.set == set) {
            self.sets[i..].rotate_left(1);
        } else {
            let bytes = form_set_bytes(&set);
            self.bytes += bytes;
            self.sets.push((Arc::new(Forms::new(set)), bytes));
            while self.sets.len() > FORM_SETS_MAX
                || (self.sets.len() > FORM_SETS_MIN && self.bytes > FORM_SETS_BYTES)
            {
                self.bytes -= self.sets.remove(0).1;
            }
        }
        self.sets.last().expect("just put there").0.clone()
    }
}

fn form_sets() -> &'static Mutex<FormSets> {
    static SETS: OnceLock<Mutex<FormSets>> = OnceLock::new();
    SETS.get_or_init(Default::default)
}

/// `_canonical(forms)`: one object per distinct set of forms, while it is kept, so a text
/// checked for the same forms before is recognised without comparing the sets.
pub fn canonical(set: FormSet) -> Arc<Forms> {
    let mut sets = form_sets().lock().unwrap_or_else(|e| e.into_inner());
    sets.canonical(set)
}

/// `_present_each(texts, forms, kind)`: for each text, the forms that occur in it as
/// substrings. PresenceKind per text: a text seen before is only checked for the forms it was
/// not checked for yet. The results never depend on what the cache holds.
pub fn present_each(
    texts: &[&[u8]],
    forms: FormSet,
    kind: PresenceKind,
) -> Result<Vec<Arc<FormSet>>, ScanError> {
    present_each_of(texts, &canonical(forms), kind)
}

/// [`present_each`] for a set the caller keeps.
pub fn present_each_of(
    texts: &[&[u8]],
    forms: &Arc<Forms>,
    kind: PresenceKind,
) -> Result<Vec<Arc<FormSet>>, ScanError> {
    if forms.set.is_empty() {
        return Ok(vec![none_present(); texts.len()]);
    }
    let cache = presence();
    let mut out = Vec::with_capacity(texts.len());
    // The forms checked before (by identity) -> those forms, and the forms still to check.
    let mut need_from: HashMap<usize, (Arc<Forms>, Arc<Forms>)> = HashMap::new();
    for &text in texts {
        let key = (kind, digest(text));
        // A text whose forms are gone is checked anew.
        let hit = cache
            .get(&key)
            .and_then(|h| Some((h.checked.upgrade()?, h.present.clone())));
        let (checked, present) = hit.unwrap_or_else(|| (no_forms(), none_present()));
        if Arc::ptr_eq(&checked, forms) {
            out.push(present);
            continue;
        }
        let (_, need) = need_from
            .entry(Arc::as_ptr(&checked) as usize)
            .or_insert_with(|| {
                // All of them: the set itself, whose matcher stays from request to request.
                let need = match checked.set.is_empty() {
                    true => forms.clone(),
                    false => {
                        let need = forms.set.difference(&checked.set).cloned().collect();
                        Arc::new(Forms::new(need))
                    }
                };
                (checked.clone(), need)
            });
        let mut found: FormSet = present.intersection(&forms.set).cloned().collect();
        found.extend(need.substrings_in(text)?);
        let found = if found.is_empty() {
            none_present()
        } else {
            Arc::new(found)
        };
        cache.insert(
            key,
            Arc::new(Seen {
                checked: Arc::downgrade(forms),
                present: found.clone(),
            }),
        );
        out.push(found);
    }
    Ok(out)
}

/// `(start, end, is_string_literal)` pieces of a JSON-shaped body.
pub type Segments = Arc<Vec<(usize, usize, bool)>>;

fn str_literal_rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx::pat(&pp::_STR_LITERAL).expect("the pattern compiles"))
}

/// `_segments(body)`: every string literal of a JSON-shaped body, quotes included, and
/// the bytes between them; None if the body is not JSON-shaped. A value that does not
/// contain `"` never spans two pieces. The last body's split is kept (`_LAST_SEGMENTS`).
/// The last body split: (its digest, its segments).
type LastSegments = Mutex<Option<([u8; 32], Segments)>>;

fn last_segments() -> &'static LastSegments {
    static LAST: OnceLock<LastSegments> = OnceLock::new();
    LAST.get_or_init(Default::default)
}

pub fn segments(body: &[u8]) -> Result<Option<Segments>, ScanError> {
    // bytes.lstrip(): ASCII whitespace.
    let first = body.iter().find(|b| !b" \t\n\r\x0b\x0c".contains(b));
    if !matches!(first, Some(b'{') | Some(b'[')) {
        return Ok(None);
    }
    let key: [u8; 32] = Sha256::digest(body).into();
    let last = last_segments();
    if let Some((k, segs)) = last.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        if *k == key {
            return Ok(Some(segs.clone()));
        }
    }
    let mut out = Vec::new();
    let mut pos = 0;
    for m in str_literal_rx().captures_iter_in(&Prepared::new(body, true))? {
        let (a, b) = m.span();
        if a > pos {
            out.push((pos, a, false));
        }
        out.push((a, b, true));
        pos = b;
    }
    if pos < body.len() {
        out.push((pos, body.len(), false));
    }
    let segs = Arc::new(out);
    *last.lock().unwrap_or_else(|e| e.into_inner()) = Some((key, segs.clone()));
    Ok(Some(segs))
}

/// `present_in_body(body, forms)`: the forms (`_utf8` bytes) that occur anywhere in a raw
/// body, piece by piece, cached.
pub fn present_in_body<'a>(
    body: &[u8],
    forms: impl IntoIterator<Item = &'a [u8]>,
) -> Result<FormSet, ScanError> {
    let forms = BodyForms::new(forms.into_iter().map(|f| f.to_vec()));
    present_in_body_of(body, &forms, PresenceKind::Listed)
}

/// The forms of [`present_in_body`], kept from request to request.
pub struct BodyForms {
    /// Those that hold a '"'.
    quoted: FormSet,
    rest: Arc<Forms>,
}

/// The forms of `set` for a caller that keeps them: they are not among the sets kept here.
pub fn forms_of(set: FormSet) -> Arc<Forms> {
    Arc::new(Forms::new(set))
}

impl BodyForms {
    /// The forms of values that stay on the lists, whose plain values are `values`: often the same
    /// set, which is then held once.
    pub fn lasting(forms: impl IntoIterator<Item = Vec<u8>>, values: &Arc<Forms>) -> BodyForms {
        let (quoted, rest): (FormSet, FormSet) = forms.into_iter().partition(|f| f.contains(&b'"'));
        let rest = match rest == values.set {
            true => values.clone(),
            false => forms_of(rest),
        };
        BodyForms { quoted, rest }
    }

    pub fn new(forms: impl IntoIterator<Item = Vec<u8>>) -> BodyForms {
        let (quoted, rest) = forms.into_iter().partition(|f| f.contains(&b'"'));
        BodyForms {
            quoted,
            rest: canonical(rest),
        }
    }
}

pub fn present_in_body_of(
    body: &[u8],
    forms: &BodyForms,
    kind: PresenceKind,
) -> Result<FormSet, ScanError> {
    let segs = segments(body)?;
    let pieces: Vec<&[u8]> = match &segs {
        Some(s) => s.iter().map(|&(a, b, _)| &body[a..b]).collect(),
        None => vec![body],
    };
    let mut found = FormSet::new();
    if !pieces.is_empty() {
        for set in present_each_of(&pieces, &forms.rest, kind)? {
            found.extend(set.iter().cloned());
        }
    }
    // A form holding '"' may span two pieces: checked on the whole body.
    let quoted = forms.quoted.iter().filter(|f| find_bytes(body, f));
    found.extend(quoted.cloned());
    Ok(found)
}

/// `present_in_views(views, values)`: the values `contains_secret` finds in any of views
/// (with ai-dlp's markers of `labels` blanked out): a cached substring check per view, then
/// the exact check where one occurs.
pub fn present_in_views<'a>(
    views: &[impl AsRef<[u8]>],
    values: impl IntoIterator<Item = &'a [u8]>,
    labels: &Labels,
) -> Result<FormSet, ScanError> {
    let values: FormSet = values.into_iter().map(|v| v.to_vec()).collect();
    present_in_views_of(views, &canonical(values), PresenceKind::View, labels)
}

/// [`present_in_views`] for a set the caller keeps.
pub fn present_in_views_of(
    views: &[impl AsRef<[u8]>],
    values: &Arc<Forms>,
    kind: PresenceKind,
    labels: &Labels,
) -> Result<FormSet, ScanError> {
    let mut found = FormSet::new();
    if values.set.is_empty() {
        return Ok(found);
    }
    let views: Vec<&[u8]> = views.iter().map(|v| v.as_ref()).collect();
    for (view, there) in views.iter().zip(present_each_of(&views, values, kind)?) {
        let new: Vec<&Vec<u8>> = there.difference(&found).collect();
        if new.is_empty() {
            continue;
        }
        let blank = without_markers(view, labels)?;
        let mut hits = Vec::new();
        for v in new {
            if contains_secret(&blank, v)? {
                hits.push(v.clone());
            }
        }
        found.extend(hits);
    }
    Ok(found)
}

/// Lets the kept sets of forms go: the texts checked for them are checked anew.
fn forget_form_sets() {
    *form_sets().lock().unwrap_or_else(|e| e.into_inner()) = FormSets::default();
}

/// Empties the matcher, compiled-pattern, presence and segment caches and the form sets.
pub fn clear_caches() {
    matchers().clear();
    rx_cache().clear();
    presence().clear();
    forget_form_sets();
    *last_segments().lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_pattern(long: &[&str]) -> String {
        let long: Vec<Vec<u8>> = long.iter().map(|s| s.as_bytes().to_vec()).collect();
        let labels = BTreeSet::from(["x".to_string()]);
        let codes = pattern(&[], &[], &long, Mode::Text, false, false, &labels).unwrap();
        String::from_utf8(pattern_bytes(&codes, Mode::Text)).unwrap()
    }

    /// Each new learned value makes a new set of forms. The texts checked for an old one stay
    /// in the cache without it: only the last `FORM_SETS_MAX` sets are kept.
    #[test]
    fn old_form_sets_are_let_go() {
        let look = |text: &[u8], n: usize| {
            let forms = (0..=n).map(|i| format!("old-form-{i:04}-end").into_bytes());
            present_each(&[text], forms.collect(), PresenceKind::Listed).unwrap()
        };
        let first = canonical(FormSet::from([b"old-form-0000-end".to_vec()]));
        let held = Arc::downgrade(&first);
        drop(first);
        for n in 0..3 * FORM_SETS_MAX {
            let text = format!("text {n} with old-form-{n:04}-end in it");
            assert_eq!(look(text.as_bytes(), n)[0].len(), 1);
        }
        assert!(held.upgrade().is_none(), "the first set is still kept");
        assert!(form_sets().lock().unwrap().sets.len() <= FORM_SETS_MAX);
        // A text whose forms are gone: checked anew, the same answer.
        assert_eq!(look(b"text 0 with old-form-0000-end in it", 0)[0].len(), 1);
        assert_eq!(look(b"text 0 with old-form-0000-end in it", 5)[0].len(), 1);
    }

    /// The kept sets are bounded by what they take, and one in use is not the first to go.
    #[test]
    fn form_sets_are_bounded_by_bytes() {
        // Python's largest account: 5,000 learned values, one more new each time.
        let set = |n: usize| -> FormSet {
            (n..n + 5000)
                .map(|i| format!("bounded-{i:08}-value").into_bytes())
                .collect()
        };
        let mut sets = FormSets::default();
        let first = sets.canonical(set(0));
        for n in 1..40 {
            sets.canonical(set(n));
            assert!(Arc::ptr_eq(&first, &sets.canonical(set(0))));
            let real: usize = sets.sets.iter().map(|(f, _)| form_set_bytes(&f.set)).sum();
            assert_eq!(sets.bytes, real);
            assert!(real <= FORM_SETS_BYTES, "{real} bytes");
        }
        assert!((8..40).contains(&sets.sets.len()), "{}", sets.sets.len());
        // Sets each larger than the bound: the newest few are kept all the same.
        let huge = |n: u8| FormSet::from([vec![n; FORM_SETS_BYTES + 1]]);
        for n in 0..10 {
            sets.canonical(huge(n));
        }
        assert_eq!(sets.sets.len(), FORM_SETS_MIN);
    }

    /// The cached answers against a plain search of each form, over many sets of forms: from
    /// several threads at once, while the sets and the entries are let go in the middle of it.
    #[test]
    fn cached_answers_are_the_uncached_ones() {
        // xorshift: the same run each time.
        fn next(x: &mut u64, below: usize) -> usize {
            *x ^= *x << 13;
            *x ^= *x >> 7;
            *x ^= *x << 17;
            (*x >> 11) as usize % below
        }
        // Few letters, so that forms overlap, hold each other and occur often; the last two
        // are the same bytes to `py_utf8`, one as itself and one as escaped bytes.
        const PARTS: [&[u8]; 6] = [
            b"a",
            b"b",
            b"-",
            b"0",
            b"\xc3\xa9",
            b"\xed\xb3\x83\xed\xb2\xa9",
        ];
        fn word(x: &mut u64, least: usize, more: usize) -> Vec<u8> {
            let n = least + next(x, more);
            (0..n).flat_map(|_| PARTS[next(x, 6)].to_vec()).collect()
        }
        let mut x = 0x9e37_79b9_7f4a_7c15;
        let pool: Vec<Vec<u8>> = (0..150).map(|_| word(&mut x, 2, 5)).collect();
        // More sets than are kept, on both sides of `SUBSTRING_LOOP_MAX`.
        let sets: Vec<FormSet> = (0..3 * FORM_SETS_MAX)
            .map(|_| {
                let n = next(&mut x, 60);
                (0..n).map(|_| pool[next(&mut x, 150)].clone()).collect()
            })
            .collect();
        let mut texts: Vec<Vec<u8>> = (0..40).map(|_| word(&mut x, 0, 60)).collect();
        // The same bytes to `py_utf8`, and another text.
        texts.push(b"ab\xc3\xa9ab".to_vec());
        texts.push(b"ab\xed\xb3\x83\xed\xb2\xa9ab".to_vec());
        const KINDS: [PresenceKind; 3] =
            [PresenceKind::Listed, PresenceKind::Raw, PresenceKind::View];
        std::thread::scope(|threads| {
            for seed in 1..=4u64 {
                let (sets, texts) = (&sets, &texts);
                threads.spawn(move || {
                    let mut x = seed.wrapping_mul(0x2545_f491_4f6c_dd1d);
                    for round in 0..300 {
                        if round % 97 == 96 {
                            presence().clear();
                        }
                        if round % 61 == 60 {
                            forget_form_sets();
                        }
                        let set = &sets[next(&mut x, sets.len())];
                        let some: Vec<&[u8]> = (0..1 + next(&mut x, 6))
                            .map(|_| texts[next(&mut x, texts.len())].as_slice())
                            .collect();
                        let kind = KINDS[next(&mut x, 3)];
                        let got = present_each(&some, set.clone(), kind).unwrap();
                        assert_eq!(got.len(), some.len());
                        for (text, got) in some.iter().zip(&got) {
                            let want: FormSet = set
                                .iter()
                                .filter(|f| find_bytes(text, f))
                                .cloned()
                                .collect();
                            assert_eq!(**got, want, "{kind:?}, in {text:?}");
                        }
                    }
                });
            }
        });
    }

    #[test]
    fn three_ways() {
        // a number stands alone
        assert!(contains_secret(b"id 123456789012 x", b"123456789012").unwrap());
        assert!(!contains_secret(b"id 1234567890123 x", b"123456789012").unwrap());
        assert!(!contains_secret(b"v 0.123456789012", b"123456789012").unwrap());
        // long: a plain substring
        assert!(contains_secret(b"xxpassword12xx", b"password12").unwrap());
        // short: not inside a word
        assert!(contains_secret(b"a abc b", b"abc").unwrap());
        assert!(!contains_secret(b"xabc", b"abc").unwrap());
        assert!(!contains_secret("\u{1230}abc".as_bytes(), b"abc").unwrap());
    }

    #[test]
    fn a_lone_surrogate_in_the_secret_matches() {
        let s = [b'*', 0xED, 0xB2, 0x80];
        assert!(contains_secret(&s, &s).unwrap());
    }

    #[test]
    fn escape_matches_python() {
        assert_eq!(escape(b"a.b c-d_e"), b"a\\.b\\ c\\-d_e".to_vec());
    }

    #[test]
    fn find_bytes_is_substring() {
        assert!(find_bytes(b"abc", b""));
        assert!(find_bytes(b"abc", b"abc"));
        assert!(find_bytes(b"aab", b"ab"));
        assert!(!find_bytes(b"ab", b"abc"));
        assert!(!find_bytes(b"abd", b"abc"));
        assert!(find_bytes(b"xxabcabd", b"abd"));
    }

    #[test]
    fn trie_like_python() {
        // Python: _matcher((), (), [...], False).pattern
        assert!(text_pattern(&["ab", "abc"]).starts_with("(ab(?:c)?)|"));
        assert!(text_pattern(&["b", "a.c", "ad"]).starts_with("((?:a(?:\\.c|d)|b))|"));
        assert!(text_pattern(&["abc"]).starts_with("(abc)|"));
        assert!(text_pattern(&[""]).starts_with("()|"));
        assert!(text_pattern(&["", "x"]).starts_with("((?:x)?)|"));
    }

    #[test]
    fn deep_tries_are_refused() {
        let labels = BTreeSet::new();
        for depth in [MAX_NESTING, 5_000] {
            let words: Vec<Vec<u8>> = (1..=depth).map(|n| vec![b'a'; n]).collect();
            let err = pattern(&[], &[], &words, Mode::Text, true, false, &labels).unwrap_err();
            assert!(!err.is_raise());
        }
    }

    /// A chain of 390 values that are prefixes of each other (one group per level) compiles
    /// and matches. On a thread with the engine's 16 MiB stack: a debug build takes ~4 KB
    /// of stack per level (release: pyre::size_tests::deepest_pattern_fits_a_small_stack).
    #[test]
    fn deep_tries_compile() {
        std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(|| {
                let words: Vec<Vec<u8>> = (1..=390).map(|n| vec![b'a'; n]).collect();
                let text = [b"x ".as_slice(), &[b'a'; 200], b" y"].concat();
                let found = present_values(
                    &[text],
                    words.iter().map(|w| w.as_slice()),
                    &Labels::default(),
                )
                .unwrap();
                // values shorter than SHORT_LEN are whole words only: none here
                assert_eq!(found.len(), 200 - (SHORT_LEN - 1));
            })
            .expect("a thread")
            .join()
            .expect("no panic");
    }

    #[test]
    fn five_thousand_values() {
        let mut state = 11u64;
        let mut next = |n: u64| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) % n
        };
        let mut values = Vec::new();
        for _ in 0..5000 {
            let len = 4 + next(30) as usize;
            values.push((0..len).map(|_| b'a' + next(26) as u8).collect::<Vec<u8>>());
        }
        let text = [b"x ".as_slice(), &values[1234], b" y ", &values[4321]].concat();
        let labels = Labels::default();
        let t = std::time::Instant::now();
        let found = present_values(
            &[text.clone()],
            values.iter().map(|v| v.as_slice()),
            &labels,
        )
        .unwrap();
        eprintln!("5,000 values: {:?}", t.elapsed());
        assert!(found.contains(&values[1234]) && found.contains(&values[4321]));
        let set: FormSet = values.iter().cloned().collect();
        let got = substrings_in(&text, set.clone()).unwrap();
        // As the regular expression of them all finds them.
        assert_eq!(got, present_anywhere(&text, &set, &labels).unwrap());
        assert!(got.contains(&values[1234]) && got.contains(&values[4321]));
    }

    /// Thousands of forms with the same start, in a text full of it, take no time to speak of: they
    /// were once compared one by one at each place, some 30 s for the second text here.
    #[test]
    fn many_forms_with_the_same_start_are_fast() {
        let start = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.";
        let token = |n: usize| format!("{start}{:032x}", (n as u128 + 1) * 0x9e37_79b9_7f4a_7c15);
        let tokens: FormSet = (0..5000).map(|n| token(n).into_bytes()).collect();
        let text: String = (2500..30_000).map(|n| token(n) + " ").collect();
        let round = "abcdefgh1";
        let long = |n: usize| format!("{}-{n:05}", round.repeat(100)).into_bytes();
        let longs: FormSet = (0..5000).map(long).collect();
        let mut rounds = round.repeat(200_000).into_bytes();
        rounds.extend(long(77));
        let began = std::time::Instant::now();
        assert_eq!(substrings_in(text.as_bytes(), tokens).unwrap().len(), 2500);
        let there = substrings_in(&rounds, longs).unwrap();
        assert_eq!(there.into_iter().collect::<Vec<_>>(), [long(77)]);
        let took = began.elapsed();
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    }

    /// Forms longer than what is looked for, with the same start, one the start of another, cut
    /// off at the text's end: found as each one alone is.
    #[test]
    fn long_forms_are_found_whole() {
        let start = "s".repeat(SEARCH_PREFIX - 2);
        let mut set: FormSet = (0..300)
            .map(|n| format!("{start}{}{}-end", ["ab", "a", "abc"][n % 3], n / 3).into_bytes())
            .collect();
        for n in [
            SEARCH_PREFIX - 1,
            SEARCH_PREFIX,
            SEARCH_PREFIX + 1,
            90,
            5000,
        ] {
            set.insert(vec![b's'; n]);
            set.insert([vec![b't'; n], b"!".to_vec()].concat());
        }
        let forms: Vec<Vec<u8>> = set.iter().cloned().collect();
        let mut state = 3u64;
        let mut next = |n: usize| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(11);
            (state >> 33) as usize % n
        };
        for round in 0..300 {
            let mut text = Vec::new();
            for _ in 0..next(6) {
                let form = &forms[next(forms.len())];
                // Whole, or cut short.
                let end = if next(2) == 0 {
                    form.len()
                } else {
                    next(form.len())
                };
                text.extend_from_slice(&form[..end]);
                text.extend_from_slice([&b""[..], b" ", b"s"][next(3)]);
            }
            let want: FormSet = set
                .iter()
                .filter(|f| find_bytes(&text, f))
                .cloned()
                .collect();
            assert_eq!(substrings_in(&text, set.clone()).unwrap(), want, "{round}");
        }
    }

    #[test]
    fn segments_of_a_body() {
        let body = br#" {"a": "b\"c", "d": 1}"#;
        let segs = segments(body).unwrap().unwrap();
        let pieces: Vec<&[u8]> = segs.iter().map(|&(a, b, _)| &body[a..b]).collect();
        assert_eq!(
            pieces,
            vec![
                &b" {"[..],
                b"\"a\"",
                b": ",
                b"\"b\\\"c\"",
                b", ",
                b"\"d\"",
                b": 1}"
            ]
        );
        assert!(segments(b"x{}").unwrap().is_none());
    }
}
