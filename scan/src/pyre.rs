//! Python `re` patterns, matched by PCRE2 exactly as Python matches them.
//!
//! A pattern written for Python is parsed here the way `re._parser` parses it and written
//! out again as a PCRE2 pattern that leaves nothing to PCRE2's own interpretation:
//!
//! - every character class, `\w`, `\d`, `\s` and their negations becomes an explicit list of
//!   code-point ranges, built from the tables of the Python the module is built for
//!   (tables.rs): `\w` is `str.isalnum()` or `_`, `\d` is `str.isdecimal()`, `\s` is
//!   `str.isspace()`; in bytes patterns and under ASCII they have their ASCII meanings;
//! - IGNORECASE is resolved here, with Python's rules (re's lower and upper case mappings,
//!   its extra equivalences, and how a class is matched against the lower-cased character),
//!   so PCRE2's own case folding is never used;
//! - `.`, `^`, `$`, `\A`, `\Z`, `\b` and `\B` become explicit classes and assertions, so
//!   MULTILINE and DOTALL are resolved here too, and VERBOSE is handled by the parser.
//!
//! Text patterns match texts in their internal form (surrogatepass UTF-8, see text.rs), as
//! Python's `str`: each lone surrogate (and each malformed byte) is one character, matched
//! by `.` and negated classes and by nothing else, as in Python. They are
//! matched by mapping each to a private-use code point (U+10F800 + its offset in the
//! surrogate block) in a copy of the subject, and offsets are mapped back. That range is
//! then not available to real characters: when a match runs on such a copy (a subject that
//! holds a surrogate or an escaped byte) and the subject holds a real code point in
//! U+10F800..U+10FFFF, or the pattern names one (a literal, or a class that holds part of
//! the range), the match is refused with an Error rather than risk a different answer from
//! Python (callers turn it into a ScanError and Python scans). Subjects without surrogates
//! are matched exactly, plane 16 included.
//!
//! Matches are found the way Python's `finditer`, `search`, `match`, `fullmatch` and `sub`
//! find them, including Python's rule for empty matches.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use pcre2::bytes::{CaptureLocations, Regex, RegexBuilder};

use crate::tables;
use crate::text::{py_chars, PyChar};

/// Python's `re` flags.
pub const IGNORECASE: u32 = 2;
pub const LOCALE: u32 = 4;
pub const MULTILINE: u32 = 8;
pub const DOTALL: u32 = 16;
pub const UNICODE: u32 = 32;
pub const VERBOSE: u32 = 64;
pub const ASCII: u32 = 256;

/// Largest repeat count PCRE2 accepts (Python allows more; no ai_dlp pattern needs it).
const MAX_REPEAT: u32 = 65_535;
/// Deepest group nesting parsed. Parsing and writing recurse once or twice per level, so
/// this bounds the stack a pattern takes (static patterns nest a few levels; the value
/// matcher at most 400, present.rs). PCRE2 is built for 1000 nested parentheses and about
/// 750 nested `(?:` (scan/.cargo/config.toml); a Python `(?:...)?` is written as one group.
const MAX_NESTING: usize = 500;
/// Largest JIT stack one match may use. A match that needs more (a JSON string literal of
/// about 210,000 escapes, say: `_STR_LITERAL` keeps a 40-byte backtracking frame per
/// escape) is run again with up to `JIT_STACK_DEEP`, on a stack of its own that is freed
/// after that match. (Python's `re` takes about 170 bytes per escape for the same match,
/// and PCRE2's interpreter about 550.)
const JIT_STACK: usize = 8 << 20;
/// The JIT stack of a match run again after it ran out of `JIT_STACK`. Only what the match
/// touches is ever committed.
const JIT_STACK_DEEP: usize = 1 << 30;
/// Where a surrogate (or escaped byte) is mapped to in a text subject that is not UTF-8.
const MAPPED_BASE: u32 = 0x10_F800;
const SURROGATES: (u32, u32) = (0xD800, 0xDFFF);
const MAX_TEXT: u32 = 0x10_FFFF;
const MAX_BYTE: u32 = 0xFF;

/// A compiled pattern of ai_dlp.py: its text, `re` flags and whether it is a bytes pattern
/// (whose text is then the latin-1 decoding of its bytes).
#[derive(Clone, Copy, Debug)]
pub struct Pat {
    pub pattern: &'static str,
    pub flags: u32,
    pub bytes: bool,
}

/// A pattern that cannot be translated or compiled, or a match that PCRE2 could not finish
/// (JIT stack or match limit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error(msg.into()))
}

// --- sets of code points ---------------------------------------------------------------

/// A set of code points: sorted, disjoint, non-adjacent inclusive ranges.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Set(Vec<(u32, u32)>);

impl Set {
    pub fn new(mut r: Vec<(u32, u32)>) -> Set {
        r.sort_unstable();
        let mut out: Vec<(u32, u32)> = Vec::with_capacity(r.len());
        for (a, b) in r {
            match out.last_mut() {
                Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
                _ => out.push((a, b)),
            }
        }
        Set(out)
    }

    pub fn from_table(t: &[(u32, u32)]) -> Set {
        Set::new(t.to_vec())
    }

    pub fn one(c: u32) -> Set {
        Set(vec![(c, c)])
    }

    pub fn ranges(&self) -> &[(u32, u32)] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, c: u32) -> bool {
        in_ranges(&self.0, c)
    }

    pub fn union(&self, o: &Set) -> Set {
        let mut v = self.0.clone();
        v.extend_from_slice(&o.0);
        Set::new(v)
    }

    /// Everything in [0, max] that is not in the set.
    pub fn complement(&self, max: u32) -> Set {
        let mut out = Vec::new();
        let mut next = 0u32;
        for &(a, b) in &self.0 {
            if a > max {
                break;
            }
            if a > next {
                out.push((next, a - 1));
            }
            next = b.saturating_add(1);
        }
        if next <= max {
            out.push((next, max));
        }
        Set(out)
    }

    pub fn intersect(&self, o: &Set) -> Set {
        let (mut i, mut j) = (0, 0);
        let mut out = Vec::new();
        while i < self.0.len() && j < o.0.len() {
            let (a, b) = self.0[i];
            let (c, d) = o.0[j];
            let lo = a.max(c);
            let hi = b.min(d);
            if lo <= hi {
                out.push((lo, hi));
            }
            if b < d {
                i += 1;
            } else {
                j += 1;
            }
        }
        Set(out)
    }

    pub fn minus(&self, o: &Set) -> Set {
        self.intersect(&o.complement(MAX_TEXT))
    }

    fn single(&self) -> Option<u32> {
        match self.0.as_slice() {
            [(a, b)] if a == b => Some(*a),
            _ => None,
        }
    }
}

/// True if `c` lies in one of the sorted inclusive ranges.
pub fn in_ranges(t: &[(u32, u32)], c: u32) -> bool {
    let i = t.partition_point(|&(_, b)| b < c);
    i < t.len() && t[i].0 <= c
}

// --- Python's case rules ---------------------------------------------------------------

/// re's IGNORECASE data for str patterns (Unicode), built once from tables.rs.
struct Case {
    lower: HashMap<u32, u32>,
    upper: HashMap<u32, u32>,
    lower_domain: Set,
    cased: Set,
    fixes: HashMap<u32, &'static [u32]>,
}

fn case() -> &'static Case {
    static CASE: OnceLock<Case> = OnceLock::new();
    CASE.get_or_init(|| Case {
        lower: tables::RE_LOWER.iter().copied().collect(),
        upper: tables::RE_UPPER.iter().copied().collect(),
        lower_domain: Set::new(tables::RE_LOWER.iter().map(|&(c, _)| (c, c)).collect()),
        cased: Set::from_table(tables::RE_CASED),
        fixes: tables::RE_EXTRA_CASES.iter().copied().collect(),
    })
}

/// The case rules in force: Unicode (str patterns) or ASCII (bytes patterns, and str
/// patterns under ASCII).
#[derive(Clone, Copy)]
enum Fold {
    Unicode,
    Ascii,
}

impl Fold {
    fn lower(self, c: u32) -> u32 {
        match self {
            Fold::Unicode => *case().lower.get(&c).unwrap_or(&c),
            Fold::Ascii => {
                if (b'A' as u32..=b'Z' as u32).contains(&c) {
                    c + 32
                } else {
                    c
                }
            }
        }
    }

    fn is_cased(self, c: u32) -> bool {
        match self {
            Fold::Unicode => case().cased.contains(c),
            Fold::Ascii => c < 128 && (c as u8).is_ascii_alphabetic(),
        }
    }

    fn any_cased(self, s: &Set) -> bool {
        match self {
            Fold::Unicode => !s.intersect(&case().cased).is_empty(),
            Fold::Ascii => !s.intersect(&Set(vec![(65, 90), (97, 122)])).is_empty(),
        }
    }

    fn fixes(self, lo: u32) -> &'static [u32] {
        match self {
            Fold::Unicode => case().fixes.get(&lo).copied().unwrap_or(&[]),
            Fold::Ascii => &[],
        }
    }

    /// The code points whose lower case is in `p`.
    fn lower_preimage(self, p: &Set) -> Set {
        match self {
            Fold::Unicode => {
                let c = case();
                let mut extra: Vec<(u32, u32)> = Vec::new();
                for (&x, &lo) in &c.lower {
                    if p.contains(lo) {
                        extra.push((x, x));
                    }
                }
                p.minus(&c.lower_domain).union(&Set::new(extra))
            }
            Fold::Ascii => {
                let upper = Set(vec![(65, 90)]);
                let mut extra = Vec::new();
                for x in 65..=90u32 {
                    if p.contains(x + 32) {
                        extra.push((x, x));
                    }
                }
                p.minus(&upper).union(&Set::new(extra))
            }
        }
    }

    /// The image of `s` under lower(), plus re's extra equivalences of every lowered char.
    fn lower_image_with_fixes(self, s: &Set) -> Set {
        let (domain, pairs): (Set, Vec<(u32, u32)>) = match self {
            Fold::Unicode => {
                let c = case();
                (
                    c.lower_domain.clone(),
                    c.lower.iter().map(|(&a, &b)| (a, b)).collect(),
                )
            }
            Fold::Ascii => (
                Set(vec![(65, 90)]),
                (65..=90u32).map(|x| (x, x + 32)).collect(),
            ),
        };
        let mut img = s.minus(&domain).0;
        for (x, lo) in pairs {
            if s.contains(x) {
                img.push((lo, lo));
            }
        }
        let img = Set::new(img);
        if let Fold::Unicode = self {
            let mut extra = Vec::new();
            for (&k, vs) in &case().fixes {
                if img.contains(k) {
                    extra.extend(vs.iter().map(|&v| (v, v)));
                }
            }
            return img.union(&Set::new(extra));
        }
        img
    }
}

/// Code points whose (Unicode, re) upper case lies in [a, b], plus [a, b] itself: what
/// re's RANGE_UNI_IGNORE accepts of an already lower-cased character.
fn range_uni_ignore(a: u32, b: u32) -> Set {
    let c = case();
    let r = Set(vec![(a, b)]);
    let mut extra = Vec::new();
    for (&x, &u) in &c.upper {
        if a <= u && u <= b {
            extra.push((x, x));
        }
    }
    r.union(&Set::new(extra))
}

// --- categories --------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cat {
    Word,
    NotWord,
    Digit,
    NotDigit,
    Space,
    NotSpace,
}

fn unicode_word() -> &'static Set {
    static W: OnceLock<Set> = OnceLock::new();
    W.get_or_init(|| Set::from_table(tables::ISALNUM).union(&Set::one('_' as u32)))
}

fn unicode_digit() -> &'static Set {
    static D: OnceLock<Set> = OnceLock::new();
    D.get_or_init(|| Set::from_table(tables::ISDECIMAL))
}

fn unicode_space() -> &'static Set {
    static S: OnceLock<Set> = OnceLock::new();
    S.get_or_init(|| Set::from_table(tables::ISSPACE))
}

fn ascii_word() -> Set {
    Set::new(vec![(48, 57), (65, 90), (95, 95), (97, 122)])
}

#[derive(Clone, Copy)]
struct Ctx {
    flags: u32,
    bytes: bool,
}

impl Ctx {
    fn ic(self) -> bool {
        self.flags & IGNORECASE != 0
    }
    fn ascii(self) -> bool {
        self.bytes || self.flags & ASCII != 0
    }
    fn fold(self) -> Fold {
        if self.ascii() {
            Fold::Ascii
        } else {
            Fold::Unicode
        }
    }
    fn max(self) -> u32 {
        if self.bytes {
            MAX_BYTE
        } else {
            MAX_TEXT
        }
    }
    fn word(self) -> Set {
        if self.ascii() {
            ascii_word()
        } else {
            unicode_word().clone()
        }
    }
    fn cat(self, c: Cat) -> Set {
        let (base, neg) = match c {
            Cat::Word => (self.word(), false),
            Cat::NotWord => (self.word(), true),
            Cat::Digit | Cat::NotDigit => (
                if self.ascii() {
                    Set(vec![(48, 57)])
                } else {
                    unicode_digit().clone()
                },
                c == Cat::NotDigit,
            ),
            Cat::Space | Cat::NotSpace => (
                if self.ascii() {
                    Set::new(vec![(9, 13), (32, 32)])
                } else {
                    unicode_space().clone()
                },
                c == Cat::NotSpace,
            ),
        };
        if neg {
            base.complement(self.max())
        } else {
            base
        }
    }

    /// What a literal character matches (re's LITERAL, LITERAL_IGNORE, LITERAL_UNI_IGNORE).
    fn literal(self, c: u32) -> Set {
        let fold = self.fold();
        if !self.ic() || !fold.is_cased(c) {
            return Set::one(c);
        }
        let lo = fold.lower(c);
        let mut targets = vec![(lo, lo)];
        targets.extend(fold.fixes(lo).iter().map(|&v| (v, v)));
        fold.lower_preimage(&Set::new(targets))
    }

    /// What a character class matches (re's _optimize_charset, then IN, IN_IGNORE or
    /// IN_UNI_IGNORE).
    fn class(self, items: &[Item], negate: bool) -> Result<Set, Error> {
        let set = if !self.ic() {
            let mut v = Vec::new();
            for it in items {
                match *it {
                    Item::Lit(c) => v.push((c, c)),
                    Item::Range(a, b) => v.push((a, b)),
                    Item::Cat(c) => v.extend_from_slice(&self.cat(c).0),
                }
            }
            Set::new(v)
        } else {
            let fold = self.fold();
            let mut p = Set::default(); // tested against the lower-cased character
            let mut hascased = false;
            for it in items {
                match *it {
                    Item::Lit(c) => {
                        let lo = fold.lower(c);
                        if lo < 0x10000 {
                            let mut v = vec![(lo, lo)];
                            v.extend(fold.fixes(lo).iter().map(|&x| (x, x)));
                            p = p.union(&Set::new(v));
                            hascased |= fold.is_cased(c);
                        } else {
                            // re keeps the character as written, compared with the
                            // lower-cased subject character.
                            if let Fold::Ascii = fold {
                                return err(
                                    "IGNORECASE class with a character outside the BMP under ASCII",
                                );
                            }
                            p = p.union(&Set::one(c));
                            hascased = true;
                        }
                    }
                    Item::Range(a, b) => {
                        // re lowers the range into its charmap until a character lowers to
                        // one outside the BMP; a range reaching past the BMP is also kept
                        // as RANGE_UNI_IGNORE.
                        let stop = self.first_lowering_outside_bmp(a, b);
                        let processed_hi = stop.map(|s| s.saturating_sub(1)).unwrap_or(b);
                        if stop != Some(a) && a <= processed_hi {
                            p = p
                                .union(&fold.lower_image_with_fixes(&Set(vec![(a, processed_hi)])));
                        }
                        if stop.is_some() {
                            if let Fold::Ascii = fold {
                                return err(
                                    "IGNORECASE class with a range outside the BMP under ASCII",
                                );
                            }
                            hascased = true;
                            p = p.union(&range_uni_ignore(a, b));
                        } else {
                            hascased |= fold.any_cased(&Set(vec![(a, b)]));
                        }
                    }
                    Item::Cat(c) => p = p.union(&self.cat(c)),
                }
            }
            if hascased {
                fold.lower_preimage(&p)
            } else {
                p
            }
        };
        Ok(if negate {
            set.complement(self.max())
        } else {
            set
        })
    }

    /// The first character of [a, b] that lowers to a code point outside the BMP.
    fn first_lowering_outside_bmp(self, a: u32, b: u32) -> Option<u32> {
        let mut first = if b >= 0x10000 {
            Some(a.max(0x10000))
        } else {
            None
        };
        if let Fold::Unicode = self.fold() {
            for (&x, &lo) in &case().lower {
                if a <= x && x <= b && lo >= 0x10000 && first.is_none_or(|f| x < f) {
                    first = Some(x);
                }
            }
        }
        first
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Item {
    Lit(u32),
    Range(u32, u32),
    Cat(Cat),
}

// --- the parsed pattern ---------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Greedy,
    Lazy,
    Possessive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    Begin,
    BeginLine,
    End,
    EndLine,
    EndString,
    Boundary { ascii: bool },
    NonBoundary { ascii: bool },
}

#[derive(Clone, Debug)]
enum Node {
    Set(Set),
    Seq(Vec<Node>),
    Alt(Vec<Node>),
    Group(Box<Node>),
    NonCap(Box<Node>),
    Atomic(Box<Node>),
    Look {
        behind: bool,
        neg: bool,
        inner: Box<Node>,
    },
    Repeat {
        min: u32,
        max: Option<u32>,
        kind: Kind,
        inner: Box<Node>,
    },
    Backref(u32),
    Cond {
        group: u32,
        yes: Box<Node>,
        no: Option<Box<Node>>,
    },
    At(At),
    Fail,
}

impl Node {
    /// True if the node can consume a cased character (for backreferences under IGNORECASE).
    fn may_match_cased(&self, fold: Fold) -> bool {
        match self {
            Node::Set(s) => fold.any_cased(s),
            Node::Seq(v) | Node::Alt(v) => v.iter().any(|n| n.may_match_cased(fold)),
            Node::Group(n) | Node::NonCap(n) | Node::Atomic(n) => n.may_match_cased(fold),
            Node::Look { .. } | Node::At(_) | Node::Fail => false,
            Node::Repeat { inner, .. } => inner.may_match_cased(fold),
            Node::Backref(_) => true,
            Node::Cond { yes, no, .. } => {
                yes.may_match_cased(fold) || no.as_ref().is_some_and(|n| n.may_match_cased(fold))
            }
        }
    }
}

// --- the parser (re._parser) -----------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tok {
    Ch(u32),
    Esc(u32),
}

const SPECIAL: &str = ".\\[{()*+?^$|";
const WHITESPACE: [u32; 6] = [b' ' as u32, 9, 10, 13, 11, 12];

fn is_hex(c: u32) -> bool {
    char::from_u32(c).is_some_and(|c| c.is_ascii_hexdigit())
}

fn is_digit(c: u32) -> bool {
    (b'0' as u32..=b'9' as u32).contains(&c)
}

fn is_oct(c: u32) -> bool {
    (b'0' as u32..=b'7' as u32).contains(&c)
}

fn is_ascii_letter(c: u32) -> bool {
    c < 128 && (c as u8).is_ascii_alphabetic()
}

fn ch(c: char) -> Tok {
    Tok::Ch(c as u32)
}

struct Parser {
    src: Vec<u32>,
    pos: usize,
    bytes: bool,
    groups: u32,
    closed: Vec<bool>,
    group_nodes: Vec<Option<Node>>,
    names: HashMap<String, u32>,
    max_cond: u32,
    /// Alternations open (group nesting), at most `MAX_NESTING`.
    depth: usize,
}

impl Parser {
    fn tok_at(&self, i: usize) -> Result<Option<(Tok, usize)>, Error> {
        match self.src.get(i) {
            None => Ok(None),
            Some(&c) if c == '\\' as u32 => match self.src.get(i + 1) {
                None => err("bad escape (end of pattern)"),
                Some(&d) => Ok(Some((Tok::Esc(d), 2))),
            },
            Some(&c) => Ok(Some((Tok::Ch(c), 1))),
        }
    }

    fn next(&self) -> Result<Option<Tok>, Error> {
        Ok(self.tok_at(self.pos)?.map(|t| t.0))
    }

    fn get(&mut self) -> Result<Option<Tok>, Error> {
        match self.tok_at(self.pos)? {
            None => Ok(None),
            Some((t, n)) => {
                self.pos += n;
                Ok(Some(t))
            }
        }
    }

    fn eat(&mut self, c: char) -> Result<bool, Error> {
        if self.next()? == Some(ch(c)) {
            self.pos += 1;
            return Ok(true);
        }
        Ok(false)
    }

    /// Up to n plain characters satisfying f (re's getwhile).
    fn get_while(&mut self, n: usize, f: impl Fn(u32) -> bool) -> Result<Vec<u32>, Error> {
        let mut out = Vec::new();
        while out.len() < n {
            match self.next()? {
                Some(Tok::Ch(c)) if f(c) => {
                    out.push(c);
                    self.pos += 1;
                }
                _ => break,
            }
        }
        Ok(out)
    }

    /// Characters up to `term` (re's getuntil); escapes are kept as written.
    fn get_until(&mut self, term: char, what: &str) -> Result<String, Error> {
        let mut out = String::new();
        loop {
            match self.get()? {
                None => return err(format!("missing {term}, unterminated {what}")),
                Some(Tok::Ch(c)) if c == term as u32 => break,
                Some(Tok::Ch(c)) => out.push(char::from_u32(c).unwrap_or('\u{fffd}')),
                Some(Tok::Esc(c)) => {
                    out.push('\\');
                    out.push(char::from_u32(c).unwrap_or('\u{fffd}'));
                }
            }
        }
        if out.is_empty() {
            return err(format!("missing {what}"));
        }
        Ok(out)
    }

    fn hex(&mut self, n: usize, esc: char) -> Result<u32, Error> {
        let d = self.get_while(n, is_hex)?;
        if d.len() != n {
            return err(format!("incomplete escape \\{esc}"));
        }
        let s: String = d.iter().map(|&c| c as u8 as char).collect();
        Ok(u32::from_str_radix(&s, 16).expect("hex digits"))
    }

    /// The escapes valid in and out of classes that stand for one character.
    fn char_escape(&mut self, c: u32) -> Result<Option<u32>, Error> {
        let v = match char::from_u32(c).unwrap_or('\0') {
            'a' => 7,
            'f' => 12,
            'n' => 10,
            'r' => 13,
            't' => 9,
            'v' => 11,
            '\\' => '\\' as u32,
            'x' => self.hex(2, 'x')?,
            'u' if !self.bytes => self.hex(4, 'u')?,
            'U' if !self.bytes => {
                let v = self.hex(8, 'U')?;
                if v > MAX_TEXT {
                    return err("bad escape \\U");
                }
                v
            }
            'N' if !self.bytes => return err("\\N{...} escapes are not supported"),
            _ => return Ok(None),
        };
        Ok(Some(v))
    }

    fn class_escape(&mut self, c: u32) -> Result<Item, Error> {
        if c == 'b' as u32 {
            return Ok(Item::Lit(8));
        }
        if let Some(v) = self.char_escape(c)? {
            return Ok(Item::Lit(v));
        }
        if let Some(cat) = cat_of(c) {
            return Ok(Item::Cat(cat));
        }
        if is_oct(c) {
            let more = self.get_while(2, is_oct)?;
            let mut v = c - '0' as u32;
            for d in more {
                v = v * 8 + (d - '0' as u32);
            }
            if v > 0o377 {
                return err("octal escape value outside of range 0-0o377");
            }
            return Ok(Item::Lit(v));
        }
        if is_digit(c) || is_ascii_letter(c) {
            return err(format!("bad escape \\{}", char::from_u32(c).unwrap_or('?')));
        }
        Ok(Item::Lit(c))
    }

    fn escape(&mut self, c: u32, ctx: Ctx) -> Result<Node, Error> {
        match char::from_u32(c).unwrap_or('\0') {
            'A' => return Ok(Node::At(At::Begin)),
            'b' => return Ok(Node::At(At::Boundary { ascii: ctx.ascii() })),
            'B' => return Ok(Node::At(At::NonBoundary { ascii: ctx.ascii() })),
            'z' | 'Z' => return Ok(Node::At(At::EndString)),
            _ => {}
        }
        if let Some(cat) = cat_of(c) {
            return Ok(Node::Set(ctx.cat(cat)));
        }
        if let Some(v) = self.char_escape(c)? {
            return Ok(Node::Set(ctx.literal(v)));
        }
        if c == '0' as u32 {
            let more = self.get_while(2, is_oct)?;
            let mut v = 0;
            for d in more {
                v = v * 8 + (d - '0' as u32);
            }
            return Ok(Node::Set(ctx.literal(v)));
        }
        if is_digit(c) {
            let mut digits = vec![c];
            if let Some(Tok::Ch(d)) = self.next()? {
                if is_digit(d) {
                    self.pos += 1;
                    digits.push(d);
                    if is_oct(digits[0]) && is_oct(digits[1]) {
                        if let Some(Tok::Ch(e)) = self.next()? {
                            if is_oct(e) {
                                self.pos += 1;
                                let v = digits
                                    .iter()
                                    .chain([&e])
                                    .fold(0, |v, &d| v * 8 + (d - '0' as u32));
                                if v > 0o377 {
                                    return err("octal escape value outside of range 0-0o377");
                                }
                                return Ok(Node::Set(ctx.literal(v)));
                            }
                        }
                    }
                }
            }
            let group = digits.iter().fold(0, |v, &d| v * 10 + (d - '0' as u32));
            return self.backref(group, ctx);
        }
        if is_ascii_letter(c) {
            return err(format!("bad escape \\{}", char::from_u32(c).unwrap_or('?')));
        }
        Ok(Node::Set(ctx.literal(c)))
    }

    fn backref(&mut self, group: u32, ctx: Ctx) -> Result<Node, Error> {
        if group == 0 || group > self.groups {
            return err(format!("invalid group reference {group}"));
        }
        if !self.closed[group as usize] {
            return err("cannot refer to an open group");
        }
        if ctx.ic() {
            let cased = self.group_nodes[group as usize]
                .as_ref()
                .is_none_or(|n| n.may_match_cased(ctx.fold()));
            if cased {
                return err("a backreference under IGNORECASE to a group that can match cased characters is not supported");
            }
        }
        Ok(Node::Backref(group))
    }

    fn class(&mut self, ctx: Ctx) -> Result<Node, Error> {
        let negate = self.eat('^')?;
        let mut items: Vec<Item> = Vec::new();
        loop {
            let this = match self.get()? {
                None => return err("unterminated character set"),
                Some(t) => t,
            };
            if this == ch(']') && !items.is_empty() {
                break;
            }
            let code1 = match this {
                Tok::Esc(c) => self.class_escape(c)?,
                Tok::Ch(c) => Item::Lit(c),
            };
            if self.eat('-')? {
                let that = match self.get()? {
                    None => return err("unterminated character set"),
                    Some(t) => t,
                };
                if that == ch(']') {
                    items.push(code1);
                    items.push(Item::Lit('-' as u32));
                    break;
                }
                let code2 = match that {
                    Tok::Esc(c) => self.class_escape(c)?,
                    Tok::Ch(c) => Item::Lit(c),
                };
                match (code1, code2) {
                    (Item::Lit(lo), Item::Lit(hi)) if lo <= hi => items.push(Item::Range(lo, hi)),
                    _ => return err("bad character range"),
                }
            } else {
                items.push(code1);
            }
        }
        let mut uniq: Vec<Item> = Vec::new();
        for it in items {
            if !uniq.contains(&it) {
                uniq.push(it);
            }
        }
        // re turns a class of one character into a (NOT_)LITERAL.
        if let [Item::Lit(c)] = uniq.as_slice() {
            let s = ctx.literal(*c);
            return Ok(Node::Set(if negate { s.complement(ctx.max()) } else { s }));
        }
        Ok(Node::Set(ctx.class(&uniq, negate)?))
    }

    fn quantifier(&mut self, c: u32) -> Result<Option<(u32, Option<u32>)>, Error> {
        Ok(Some(match char::from_u32(c).unwrap_or('\0') {
            '?' => (0, Some(1)),
            '*' => (0, None),
            '+' => (1, None),
            '{' => {
                if self.next()? == Some(ch('}')) {
                    return Ok(None);
                }
                let here = self.pos;
                let lo = self.get_while(usize::MAX, is_digit)?;
                let hi = if self.eat(',')? {
                    self.get_while(usize::MAX, is_digit)?
                } else {
                    lo.clone()
                };
                if !self.eat('}')? {
                    self.pos = here;
                    return Ok(None);
                }
                let num = |d: &[u32]| -> Result<u32, Error> {
                    let s: String = d.iter().map(|&c| c as u8 as char).collect();
                    match s.parse::<u64>() {
                        Ok(v) if v <= MAX_REPEAT as u64 => Ok(v as u32),
                        _ => err(format!(
                            "repeat count {s} is larger than PCRE2 allows ({MAX_REPEAT})"
                        )),
                    }
                };
                let min = if lo.is_empty() { 0 } else { num(&lo)? };
                let max = if hi.is_empty() { None } else { Some(num(&hi)?) };
                if let Some(m) = max {
                    if m < min {
                        return err("min repeat greater than max repeat");
                    }
                }
                (min, max)
            }
            _ => unreachable!(),
        }))
    }

    fn flags(&mut self, first: char) -> Result<(u32, u32, bool), Error> {
        // (?aiLmsux) (global) or (?aiLmsux-imsx:...) (scoped); returns (add, del, global).
        let flag = |c: char| -> Option<u32> {
            Some(match c {
                'i' => IGNORECASE,
                'L' => LOCALE,
                'm' => MULTILINE,
                's' => DOTALL,
                'x' => VERBOSE,
                'a' => ASCII,
                'u' => UNICODE,
                _ => return None,
            })
        };
        let mut add = 0;
        let mut del = 0;
        let mut c = first;
        if c != '-' {
            loop {
                add |= flag(c).ok_or_else(|| Error("unknown flag".into()))?;
                c = match self.get()? {
                    Some(Tok::Ch(x)) => char::from_u32(x).unwrap_or('\0'),
                    _ => return err("missing -, : or )"),
                };
                if ")-:".contains(c) {
                    break;
                }
            }
        }
        if c == ')' {
            return Ok((add, 0, true));
        }
        if c == '-' {
            loop {
                c = match self.get()? {
                    Some(Tok::Ch(x)) => char::from_u32(x).unwrap_or('\0'),
                    _ => return err("missing :"),
                };
                if c == ':' {
                    break;
                }
                let f = flag(c).ok_or_else(|| Error("unknown flag".into()))?;
                if f & (ASCII | LOCALE | UNICODE) != 0 {
                    return err("bad inline flags: cannot turn off flags 'a', 'u' and 'L'");
                }
                del |= f;
            }
        }
        if add & del != 0 {
            return err("bad inline flags: flag turned on and off");
        }
        Ok((add, del, false))
    }

    /// An alternation (re's _parse_sub).
    fn parse_sub(&mut self, ctx: Ctx) -> Result<Node, Error> {
        if self.depth >= MAX_NESTING {
            return err("groups nested too deeply");
        }
        self.depth += 1;
        let out = self.parse_sub_items(ctx);
        self.depth -= 1;
        out
    }

    fn parse_sub_items(&mut self, ctx: Ctx) -> Result<Node, Error> {
        let mut items = vec![self.parse_seq(ctx)?];
        while self.eat('|')? {
            items.push(self.parse_seq(ctx)?);
        }
        Ok(if items.len() == 1 {
            items.pop().expect("one")
        } else {
            Node::Alt(items)
        })
    }

    /// A sequence (re's _parse).
    fn parse_seq(&mut self, ctx: Ctx) -> Result<Node, Error> {
        let mut seq: Vec<Node> = Vec::new();
        let verbose = ctx.flags & VERBOSE != 0;
        loop {
            let this = match self.next()? {
                None => break,
                Some(t) if t == ch('|') || t == ch(')') => break,
                Some(t) => t,
            };
            self.get()?;
            if verbose {
                if let Tok::Ch(c) = this {
                    if WHITESPACE.contains(&c) {
                        continue;
                    }
                    if c == '#' as u32 {
                        loop {
                            match self.get()? {
                                None => break,
                                Some(t) if t == ch('\n') => break,
                                _ => {}
                            }
                        }
                        continue;
                    }
                }
            }
            let c = match this {
                Tok::Esc(c) => {
                    seq.push(self.escape(c, ctx)?);
                    continue;
                }
                Tok::Ch(c) => c,
            };
            let special = char::from_u32(c).is_some_and(|x| SPECIAL.contains(x));
            if !special {
                seq.push(Node::Set(ctx.literal(c)));
                continue;
            }
            match char::from_u32(c).expect("special") {
                '[' => seq.push(self.class(ctx)?),
                '*' | '+' | '?' | '{' => {
                    let (min, max) = match self.quantifier(c)? {
                        Some(q) => q,
                        None => {
                            seq.push(Node::Set(ctx.literal(c)));
                            continue;
                        }
                    };
                    let item = match seq.pop() {
                        None | Some(Node::At(_)) => return err("nothing to repeat"),
                        Some(Node::Repeat { .. }) => return err("multiple repeat"),
                        Some(Node::Look { .. }) => {
                            return err("a repeated lookaround is not supported")
                        }
                        Some(n) => n,
                    };
                    let kind = if self.eat('?')? {
                        Kind::Lazy
                    } else if self.eat('+')? {
                        Kind::Possessive
                    } else {
                        Kind::Greedy
                    };
                    seq.push(Node::Repeat {
                        min,
                        max,
                        kind,
                        inner: Box::new(item),
                    });
                }
                '.' => {
                    let all = Set(vec![(0, ctx.max())]);
                    seq.push(Node::Set(if ctx.flags & DOTALL != 0 {
                        all
                    } else {
                        all.minus(&Set::one(10))
                    }));
                }
                '^' => seq.push(Node::At(if ctx.flags & MULTILINE != 0 {
                    At::BeginLine
                } else {
                    At::Begin
                })),
                '$' => seq.push(Node::At(if ctx.flags & MULTILINE != 0 {
                    At::EndLine
                } else {
                    At::End
                })),
                '(' => {
                    if let Some(n) = self.group(ctx)? {
                        seq.push(n);
                    }
                }
                _ => unreachable!(),
            }
        }
        Ok(if seq.len() == 1 {
            seq.pop().expect("one")
        } else {
            Node::Seq(seq)
        })
    }

    fn group(&mut self, ctx: Ctx) -> Result<Option<Node>, Error> {
        let mut capture = true;
        let mut name: Option<String> = None;
        let mut sub = ctx;
        let mut atomic = false;
        if self.eat('?')? {
            let c = match self.get()? {
                Some(Tok::Ch(c)) => char::from_u32(c).unwrap_or('\0'),
                _ => return err("unexpected end of pattern"),
            };
            match c {
                'P' => {
                    if self.eat('<')? {
                        name = Some(self.get_until('>', "group name")?);
                    } else if self.eat('=')? {
                        let n = self.get_until(')', "group name")?;
                        let g = *self
                            .names
                            .get(&n)
                            .ok_or_else(|| Error(format!("unknown group name {n:?}")))?;
                        return self.backref(g, ctx).map(Some);
                    } else {
                        return err("unknown extension ?P");
                    }
                }
                ':' => capture = false,
                '#' => {
                    loop {
                        match self.get()? {
                            None => return err("missing ), unterminated comment"),
                            Some(t) if t == ch(')') => break,
                            _ => {}
                        }
                    }
                    return Ok(None);
                }
                '=' | '!' | '<' => {
                    let (behind, kind) = if c == '<' {
                        match self.get()? {
                            Some(Tok::Ch(k)) if k == '=' as u32 || k == '!' as u32 => {
                                (true, char::from_u32(k).expect("ascii"))
                            }
                            _ => return err("unknown extension ?<"),
                        }
                    } else {
                        (false, c)
                    };
                    let inner = self.parse_sub(ctx)?;
                    if !self.eat(')')? {
                        return err("missing ), unterminated subpattern");
                    }
                    let empty = matches!(&inner, Node::Seq(v) if v.is_empty());
                    if kind == '!' && empty {
                        return Ok(Some(Node::Fail));
                    }
                    return Ok(Some(Node::Look {
                        behind,
                        neg: kind == '!',
                        inner: Box::new(inner),
                    }));
                }
                '(' => {
                    let cond = self.get_until(')', "group name")?;
                    let group = if cond.bytes().all(|b| b.is_ascii_digit()) {
                        let g: u32 = cond.parse().map_err(|_| Error("bad group number".into()))?;
                        if g == 0 {
                            return err("bad group number");
                        }
                        g
                    } else {
                        *self
                            .names
                            .get(&cond)
                            .ok_or_else(|| Error(format!("unknown group name {cond:?}")))?
                    };
                    // Python checks the number at the end: the group may come later.
                    self.max_cond = self.max_cond.max(group);
                    let yes = self.parse_seq(ctx)?;
                    let no = if self.eat('|')? {
                        let n = self.parse_seq(ctx)?;
                        if self.next()? == Some(ch('|')) {
                            return err("conditional backref with more than two branches");
                        }
                        Some(Box::new(n))
                    } else {
                        None
                    };
                    if !self.eat(')')? {
                        return err("missing ), unterminated subpattern");
                    }
                    return Ok(Some(Node::Cond {
                        group,
                        yes: Box::new(yes),
                        no,
                    }));
                }
                '>' => {
                    capture = false;
                    atomic = true;
                }
                c if "iLmsxau-".contains(c) => {
                    let (add, del, global) = self.flags(c)?;
                    if global {
                        return err("global flags not at the start of the expression");
                    }
                    if add & LOCALE != 0 {
                        return err("the LOCALE flag is not supported");
                    }
                    let mut f = sub.flags;
                    if add & (ASCII | UNICODE) != 0 {
                        f &= !(ASCII | UNICODE);
                    }
                    sub.flags = (f | add) & !del;
                    capture = false;
                }
                _ => return err(format!("unknown extension ?{c}")),
            }
        }
        let index = if capture {
            self.groups += 1;
            self.closed.push(false);
            self.group_nodes.push(None);
            if let Some(n) = name {
                if self.names.insert(n.clone(), self.groups).is_some() {
                    return err(format!("redefinition of group name {n:?}"));
                }
            }
            Some(self.groups)
        } else {
            None
        };
        let inner = self.parse_sub(sub)?;
        if !self.eat(')')? {
            return err("missing ), unterminated subpattern");
        }
        Ok(Some(match index {
            Some(i) => {
                self.closed[i as usize] = true;
                self.group_nodes[i as usize] = Some(inner.clone());
                Node::Group(Box::new(inner))
            }
            None if atomic => Node::Atomic(Box::new(inner)),
            None => Node::NonCap(Box::new(inner)),
        }))
    }
}

fn cat_of(c: u32) -> Option<Cat> {
    Some(match char::from_u32(c)? {
        'd' => Cat::Digit,
        'D' => Cat::NotDigit,
        's' => Cat::Space,
        'S' => Cat::NotSpace,
        'w' => Cat::Word,
        'W' => Cat::NotWord,
        _ => return None,
    })
}

struct Parsed {
    node: Node,
    groups: u32,
    names: HashMap<String, u32>,
}

fn parse(src: Vec<u32>, flags: u32, bytes: bool) -> Result<Parsed, Error> {
    if bytes && src.iter().any(|&c| c > MAX_BYTE) {
        return err("a bytes pattern holds a character above U+00FF");
    }
    let mut p = Parser {
        src,
        pos: 0,
        bytes,
        groups: 0,
        closed: vec![true],
        group_nodes: vec![None],
        names: HashMap::new(),
        max_cond: 0,
        depth: 0,
    };
    // Global flags may only come first (possibly after VERBOSE whitespace and comments).
    let mut flags = flags;
    loop {
        if flags & VERBOSE != 0 {
            while let Some(Tok::Ch(c)) = p.next()? {
                if WHITESPACE.contains(&c) {
                    p.pos += 1;
                } else if c == '#' as u32 {
                    while let Some(t) = p.get()? {
                        if t == ch('\n') {
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
        }
        let save = p.pos;
        if p.eat('(')? && p.eat('?')? {
            if let Some(Tok::Ch(c)) = p.next()? {
                let c = char::from_u32(c).unwrap_or('\0');
                if "iLmsxau".contains(c) {
                    p.pos += 1;
                    let (add, _, global) = p.flags(c)?;
                    if global {
                        flags |= add;
                        continue;
                    }
                }
            }
        }
        p.pos = save;
        break;
    }
    if flags & LOCALE != 0 {
        return err("the LOCALE flag is not supported");
    }
    if bytes {
        if flags & UNICODE != 0 {
            return err("cannot use UNICODE flag with a bytes pattern");
        }
    } else if flags & ASCII == 0 {
        flags |= UNICODE;
    } else if flags & UNICODE != 0 {
        return err("ASCII and UNICODE flags are incompatible");
    }
    let node = p.parse_sub(Ctx { flags, bytes })?;
    if p.next()?.is_some() {
        return err("unbalanced parenthesis");
    }
    if p.max_cond > p.groups {
        return err(format!("invalid group reference {}", p.max_cond));
    }
    Ok(Parsed {
        node,
        groups: p.groups,
        names: p.names,
    })
}

// --- writing PCRE2 ---------------------------------------------------------------------

/// How a pattern is written out: for a bytes or a text subject, a text subject whose
/// surrogates are mapped, and whether large classes are written once and called.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Style {
    bytes: bool,
    mapped: bool,
    define: bool,
}

struct Writer {
    style: Style,
    out: String,
    defs: Vec<String>,
    def_ids: HashMap<String, usize>,
}

/// Classes with more ranges than this are written once and called, in the define style.
const DEFINE_RANGES: usize = 12;

impl Writer {
    fn adjust(&self, s: &Set) -> Set {
        if self.style.bytes {
            return s.clone();
        }
        let sur = Set(vec![SURROGATES]);
        let rest = s.minus(&sur);
        if !self.style.mapped {
            return rest;
        }
        let target = Set(vec![(
            MAPPED_BASE,
            MAPPED_BASE + (SURROGATES.1 - SURROGATES.0),
        )]);
        let moved: Vec<(u32, u32)> = s
            .intersect(&sur)
            .0
            .iter()
            .map(|&(a, b)| {
                (
                    a - SURROGATES.0 + MAPPED_BASE,
                    b - SURROGATES.0 + MAPPED_BASE,
                )
            })
            .collect();
        rest.minus(&target).union(&Set::new(moved))
    }

    fn lit(c: u32) -> String {
        if c < 128 && (c as u8).is_ascii_alphanumeric() {
            (c as u8 as char).to_string()
        } else {
            format!("\\x{{{c:x}}}")
        }
    }

    fn class_text(s: &Set) -> String {
        let mut t = String::from("[");
        for &(a, b) in &s.0 {
            t.push_str(&format!("\\x{{{a:x}}}"));
            if b > a {
                t.push_str(&format!("-\\x{{{b:x}}}"));
            }
        }
        t.push(']');
        t
    }

    fn set_text(&mut self, s: &Set) -> String {
        let s = self.adjust(s);
        if s.is_empty() {
            return "(?!)".into();
        }
        if let Some(c) = s.single() {
            return Self::lit(c);
        }
        let text = Self::class_text(&s);
        if self.style.define && s.0.len() > DEFINE_RANGES {
            let n = self.defs.len();
            let id = *self.def_ids.entry(text.clone()).or_insert(n);
            if id == n {
                self.defs.push(text);
            }
            return format!("(?&aidlp{id})");
        }
        text
    }

    fn set(&mut self, s: &Set) {
        let t = self.set_text(s);
        self.out.push_str(&t);
    }

    fn word(&mut self, ascii: bool) -> String {
        let w = if ascii {
            ascii_word()
        } else {
            unicode_word().clone()
        };
        self.set_text(&w)
    }

    fn node(&mut self, n: &Node) {
        match n {
            Node::Set(s) => self.set(s),
            Node::Seq(v) => v.iter().for_each(|x| self.node(x)),
            Node::Alt(v) => {
                self.out.push_str("(?:");
                for (i, x) in v.iter().enumerate() {
                    if i > 0 {
                        self.out.push('|');
                    }
                    self.node(x);
                }
                self.out.push(')');
            }
            Node::Group(x) => self.wrap("(", x),
            // A non-capturing group around what is written as one group already adds
            // nothing but nesting (PCRE2 allows ~750 nested `(?:`).
            Node::NonCap(x) if Self::one_group(x) => self.node(x),
            Node::NonCap(x) => self.wrap("(?:", x),
            Node::Atomic(x) => self.wrap("(?>", x),
            Node::Look { behind, neg, inner } => {
                let open = match (behind, neg) {
                    (false, false) => "(?=",
                    (false, true) => "(?!",
                    (true, false) => "(?<=",
                    (true, true) => "(?<!",
                };
                self.wrap(open, inner)
            }
            Node::Repeat {
                min,
                max,
                kind,
                inner,
            } => {
                match inner.as_ref() {
                    Node::Set(s) => {
                        let t = self.set_text(s);
                        if t == "(?!)" {
                            self.out.push_str("(?:(?!))");
                        } else {
                            self.out.push_str(&t);
                        }
                    }
                    // Already one group (a Python `(?:...)?`): quantified as it is.
                    other if Self::one_group(other) => self.node(other),
                    other => self.wrap("(?:", other),
                }
                let q = match (min, max) {
                    (0, None) => "*".to_string(),
                    (1, None) => "+".to_string(),
                    (0, Some(1)) => "?".to_string(),
                    (m, None) => format!("{{{m},}}"),
                    (m, Some(x)) if m == x => format!("{{{m}}}"),
                    (m, Some(x)) => format!("{{{m},{x}}}"),
                };
                self.out.push_str(&q);
                match kind {
                    Kind::Greedy => {}
                    Kind::Lazy => self.out.push('?'),
                    Kind::Possessive => self.out.push('+'),
                }
            }
            Node::Backref(g) => self.out.push_str(&format!("\\g{{{g}}}")),
            Node::Cond { group, yes, no } => {
                self.out.push_str(&format!("(?({group})"));
                self.node(yes);
                if let Some(no) = no {
                    self.out.push('|');
                    self.node(no);
                }
                self.out.push(')');
            }
            Node::At(a) => {
                let t = match *a {
                    At::Begin => "\\A".to_string(),
                    At::BeginLine => "(?<![^\\n])".to_string(),
                    At::End => "(?=\\n?\\z)".to_string(),
                    At::EndLine => "(?=\\n|\\z)".to_string(),
                    At::EndString => "\\z".to_string(),
                    At::Boundary { ascii } => {
                        let w = self.word(ascii);
                        format!("(?(?<={w})(?!{w})|(?={w}))")
                    }
                    At::NonBoundary { ascii } => {
                        let w = self.word(ascii);
                        let empty = if tables::NON_BOUNDARY_MATCHES_EMPTY {
                            ""
                        } else {
                            "(?!\\A\\z)"
                        };
                        format!("{empty}(?(?<={w})(?={w})|(?!{w}))")
                    }
                };
                self.out.push_str(&t);
            }
            Node::Fail => self.out.push_str("(?!)"),
        }
    }

    /// Written as one non-capturing group, `(?:...)`.
    fn one_group(n: &Node) -> bool {
        matches!(n, Node::Alt(_) | Node::NonCap(_))
    }

    fn wrap(&mut self, open: &str, inner: &Node) {
        self.out.push_str(open);
        self.node(inner);
        self.out.push(')');
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    /// Python's search.
    Search,
    /// Python's match: anchored at the start position.
    Anchored,
    /// Anchored and not empty: the first try after an empty match (Python's must_advance).
    NonEmpty,
    /// Python's fullmatch.
    Full,
}

fn write(node: &Node, style: Style, variant: Variant) -> String {
    let mut w = Writer {
        style,
        out: String::new(),
        defs: Vec::new(),
        def_ids: HashMap::new(),
    };
    match variant {
        Variant::Search => w.node(node),
        Variant::Anchored => w.wrap("\\G(?:", node),
        Variant::NonEmpty => {
            w.wrap("\\G(?:", node);
            w.out.push_str("(?!\\G)");
        }
        Variant::Full => {
            w.wrap("\\G(?:", node);
            w.out.push_str("\\z");
        }
    }
    if !w.defs.is_empty() {
        w.out.push_str("(?(DEFINE)");
        for (i, d) in w.defs.iter().enumerate() {
            w.out.push_str(&format!("(?<aidlp{i}>{d})"));
        }
        w.out.push(')');
    }
    w.out
}

/// JIT-compiled when available, with matches of up to `jit_stack` bytes of JIT stack.
fn compile_as(pattern: &str, bytes: bool, jit_stack: usize) -> Result<Regex, Error> {
    let mut b = RegexBuilder::new();
    if !bytes {
        // UTF mode, and PCRE2_MATCH_INVALID_UTF (no UTF check on every call). UCP changes
        // only \d \s \w \b and POSIX classes, which the translation never writes.
        b.ucp(true);
    }
    b.jit_if_available(true).max_jit_stack_size(Some(jit_stack));
    b.build(pattern).map_err(|e| Error(format!("PCRE2: {e}")))
}

// --- compiled patterns -----------------------------------------------------------------

/// A byte span: start and end offsets into the subject.
pub type Span = (usize, usize);

/// The spans of a match's groups; group 0 is the whole match, None a group that did not
/// take part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caps(pub Vec<Option<Span>>);

impl Caps {
    pub fn get(&self, i: usize) -> Option<Span> {
        self.0.get(i).copied().flatten()
    }
    pub fn span(&self) -> Span {
        self.0[0].expect("group 0 always matches")
    }
    pub fn start(&self) -> usize {
        self.span().0
    }
    pub fn end(&self) -> usize {
        self.span().1
    }
}

/// A match's groups, as offsets of the original subject.
fn caps_of(locs: &CaptureLocations, groups: usize, sub: &Subject) -> Caps {
    Caps(
        (0..=groups)
            .map(|g| locs.get(g).map(|(s, e)| (sub.to_orig(s), sub.to_orig(e))))
            .collect(),
    )
}

/// The match data a program keeps between matches: one for each match that ran at once. Each
/// has a JIT stack, which stays as large as its largest match made it (up to `JIT_STACK`),
/// outside malloc.
type LocsPool = Mutex<Vec<CaptureLocations>>;

/// Every program's match data, for [`drop_match_data`].
fn locs_pools() -> &'static Mutex<Vec<Weak<LocsPool>>> {
    static ALL: OnceLock<Mutex<Vec<Weak<LocsPool>>>> = OnceLock::new();
    ALL.get_or_init(Default::default)
}

/// A new program's pool of match data, known to [`drop_match_data`].
fn locs_pool() -> Arc<LocsPool> {
    let pool = Arc::new(LocsPool::default());
    let mut all = locs_pools().lock().unwrap_or_else(|e| e.into_inner());
    if all.len() == all.capacity() {
        // Before it grows, those of the programs that are gone (values' matchers) go.
        all.retain(|p| p.strong_count() > 0);
    }
    all.push(Arc::downgrade(&pool));
    pool
}

/// Drops the match data kept between matches, with their JIT stacks. The next match of a
/// pattern makes its own again.
pub fn drop_match_data() {
    let mut all = locs_pools().lock().unwrap_or_else(|e| e.into_inner());
    all.retain(|p| match p.upgrade() {
        Some(pool) => {
            pool.lock().unwrap_or_else(|e| e.into_inner()).clear();
            true
        }
        None => false,
    });
    all.shrink_to_fit();
}

struct Program {
    regex: Regex,
    locs: Arc<LocsPool>,
    /// The same pattern with `JIT_STACK_DEEP`, compiled the first time a match runs out of
    /// `JIT_STACK`.
    deep: OnceLock<Result<Regex, Error>>,
}

/// A Python pattern compiled for PCRE2.
pub struct Rx {
    /// The parsed pattern, which writes each variant's PCRE2 pattern. `shrink` drops it
    /// (it can take many times PCRE2's compiled size); a variant compiled later parses
    /// `src` again.
    node: Mutex<Option<Node>>,
    /// The pattern's code points, as `encode_codes` writes them, and its flags.
    src: Box<[u8]>,
    flags: u32,
    shrunk: AtomicBool,
    bytes: bool,
    groups: usize,
    names: HashMap<String, u32>,
    /// Whether the mapped style differs from the plain one (a class names surrogates).
    mapped_differs: bool,
    /// The pattern names a code point of U+10F800..U+10FFFF (see the module comment).
    plane16: bool,
    progs: [OnceLock<Result<Program, Error>>; 8],
}

/// PCRE2_ERROR_JIT_STACKLIMIT: the match needed more than `JIT_STACK`.
const JIT_STACKLIMIT: i32 = -46;

impl std::fmt::Debug for Rx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Rx({} groups, bytes: {})", self.groups, self.bytes)
    }
}

/// A subject as PCRE2 sees it: the bytes themselves, or (text mode, not UTF-8) a copy with
/// every surrogate and escaped byte mapped to a private-use character.
struct Subject<'a> {
    /// A mapped copy that also holds a real code point of the mapped-to range.
    plane16: bool,
    work: Cow<'a, [u8]>,
    /// For a mapped copy: (offset in the copy, offset in the original, original length) of
    /// every mapped character.
    marks: Option<Vec<(usize, usize, usize)>>,
}

impl Subject<'_> {
    fn to_orig(&self, pos: usize) -> usize {
        match &self.marks {
            None => pos,
            Some(m) => {
                let i = m.partition_point(|&(new, _, _)| new <= pos);
                if i == 0 {
                    return pos;
                }
                let (new, old, len) = m[i - 1];
                if pos == new {
                    old
                } else {
                    old + len + (pos - new - 4)
                }
            }
        }
    }

    fn to_work(&self, pos: usize) -> usize {
        match &self.marks {
            None => pos,
            Some(m) => {
                let i = m.partition_point(|&(_, old, _)| old <= pos);
                if i == 0 {
                    return pos;
                }
                let (new, old, len) = m[i - 1];
                if pos == old {
                    new
                } else {
                    new + 4 + (pos - old).saturating_sub(len)
                }
            }
        }
    }

    /// The position of the character after `pos` in the working bytes.
    fn next_char(&self, pos: usize, bytes: bool) -> usize {
        if bytes {
            return pos + 1;
        }
        let w = &self.work;
        let mut p = pos + 1;
        while p < w.len() && (w[p] & 0xC0) == 0x80 {
            p += 1;
        }
        p
    }
}

/// A subject prepared once (UTF-8 checked once; surrogates mapped once, with the offset
/// map), for any number of searches and matches at any position: a lookup then costs what
/// Python's `search(text, pos)` costs. Offsets are those of the original text.
pub struct Prepared<'a> {
    sub: Subject<'a>,
    bytes: bool,
}

impl<'a> Prepared<'a> {
    /// `s` as a subject of a text pattern (`bytes` false) or of a bytes pattern.
    pub fn new(s: &'a [u8], bytes: bool) -> Prepared<'a> {
        Prepared {
            sub: subject(s, bytes),
            bytes,
        }
    }

    /// `s` as the subject of a text (str) pattern.
    pub fn text(s: &'a [u8]) -> Prepared<'a> {
        Prepared::new(s, false)
    }
}

fn subject(s: &[u8], bytes: bool) -> Subject<'_> {
    if bytes || std::str::from_utf8(s).is_ok() {
        return Subject {
            plane16: false,
            work: Cow::Borrowed(s),
            marks: None,
        };
    }
    let mut work = Vec::with_capacity(s.len() + 16);
    let mut marks = Vec::new();
    let mut plane16 = false;
    for (off, c) in py_chars(s) {
        let mapped = match c {
            PyChar::Char(c) => {
                plane16 |= c as u32 >= MAPPED_BASE;
                let mut buf = [0u8; 4];
                work.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                continue;
            }
            PyChar::Surrogate(u) => (u as u32, 3),
            PyChar::Escaped(b) => (0xDC00 + b as u32, 1),
        };
        let cp = mapped.0 - SURROGATES.0 + MAPPED_BASE;
        marks.push((work.len(), off, mapped.1));
        let mut buf = [0u8; 4];
        work.extend_from_slice(
            char::from_u32(cp)
                .expect("private use")
                .encode_utf8(&mut buf)
                .as_bytes(),
        );
    }
    Subject {
        plane16,
        work: Cow::Owned(work),
        marks: Some(marks),
    }
}

/// Does the pattern name part of U+10F800..U+10FFFF (a class holding all of it, as a negated
/// class does, is not naming it)?
fn names_plane16(n: &Node) -> bool {
    match n {
        Node::Set(s) => {
            let range = Set(vec![(MAPPED_BASE, MAX_TEXT)]);
            !s.intersect(&range).is_empty() && !range.minus(s).is_empty()
        }
        Node::Seq(v) | Node::Alt(v) => v.iter().any(names_plane16),
        Node::Group(n) | Node::NonCap(n) | Node::Atomic(n) => names_plane16(n),
        Node::Look { inner, .. } | Node::Repeat { inner, .. } => names_plane16(inner),
        Node::Cond { yes, no, .. } => {
            names_plane16(yes) || no.as_ref().is_some_and(|n| names_plane16(n))
        }
        Node::Backref(_) | Node::At(_) | Node::Fail => false,
    }
}

impl Rx {
    /// A pattern with Python `re` flags; `bytes` for a bytes pattern, whose text is then the
    /// latin-1 decoding of its bytes.
    pub fn new(pattern: &str, flags: u32, bytes: bool) -> Result<Rx, Error> {
        Rx::from_codes(pattern.chars().map(|c| c as u32).collect(), flags, bytes)
    }

    /// A pattern given as code points (a str pattern may hold lone surrogates).
    pub fn from_codes(src: Vec<u32>, flags: u32, bytes: bool) -> Result<Rx, Error> {
        let text = encode_codes(&src).into_boxed_slice();
        let parsed = parse(src, flags, bytes)?;
        let plain = write(
            &parsed.node,
            Style {
                bytes,
                mapped: false,
                define: false,
            },
            Variant::Search,
        );
        let mapped_differs = !bytes
            && plain
                != write(
                    &parsed.node,
                    Style {
                        bytes,
                        mapped: true,
                        define: false,
                    },
                    Variant::Search,
                );
        let plane16 = !bytes && names_plane16(&parsed.node);
        let rx = Rx {
            node: Mutex::new(Some(parsed.node)),
            src: text,
            flags,
            shrunk: AtomicBool::new(false),
            bytes,
            groups: parsed.groups as usize,
            names: parsed.names,
            mapped_differs,
            plane16,
            progs: Default::default(),
        };
        rx.program(Variant::Search, false).map_err(|e| e.clone())?;
        Ok(rx)
    }

    /// A str pattern (flags may be given inline).
    pub fn text(pattern: &str) -> Result<Rx, Error> {
        Rx::new(pattern, 0, false)
    }

    /// A str pattern held as a text in surrogatepass form (a lone surrogate in it is matched
    /// as the same character in a subject, as in Python).
    pub fn text_of(pattern: &[u8]) -> Result<Rx, Error> {
        let codes = py_chars(pattern).map(|(_, c)| c.code()).collect();
        Rx::from_codes(codes, 0, false)
    }

    /// A bytes pattern, written as its latin-1 text.
    pub fn bytes(pattern: &str) -> Result<Rx, Error> {
        Rx::new(pattern, 0, true)
    }

    /// One of ai_dlp's compiled patterns.
    pub fn pat(p: &Pat) -> Result<Rx, Error> {
        Rx::new(p.pattern, p.flags, p.bytes)
    }

    /// The number of capturing groups.
    pub fn groups(&self) -> usize {
        self.groups
    }

    /// The number of a named group.
    pub fn group_index(&self, name: &str) -> Option<usize> {
        self.names.get(name).map(|&g| g as usize)
    }

    /// Drops the parsed pattern, keeping the programs compiled so far (each a fraction of
    /// its size). A program needed later is written from the pattern parsed again then, and
    /// the parse is dropped again.
    pub fn shrink(&self) {
        self.shrunk.store(true, Ordering::Relaxed);
        *self.node.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// `f` on the parsed pattern (parsed again if `shrink` dropped it).
    fn with_node<T>(&self, f: impl FnOnce(&Node) -> T) -> Result<T, Error> {
        let mut node = self.node.lock().unwrap_or_else(|e| e.into_inner());
        if node.is_none() {
            let codes = py_chars(&self.src).map(|(_, c)| c.code()).collect();
            *node = Some(parse(codes, self.flags, self.bytes)?.node);
        }
        let out = f(node.as_ref().expect("parsed"));
        if self.shrunk.load(Ordering::Relaxed) {
            *node = None;
        }
        Ok(out)
    }

    fn program(&self, v: Variant, mapped: bool) -> Result<&Program, Error> {
        let mapped = mapped && self.mapped_differs;
        let i = v as usize * 2 + mapped as usize;
        self.progs[i]
            .get_or_init(|| {
                Ok(Program {
                    regex: self.build(v, mapped, JIT_STACK)?,
                    locs: locs_pool(),
                    deep: OnceLock::new(),
                })
            })
            .as_ref()
            .map_err(|e| e.clone())
    }

    /// A variant compiled (see `compile_as`).
    fn build(&self, v: Variant, mapped: bool, jit_stack: usize) -> Result<Regex, Error> {
        let style = Style {
            bytes: self.bytes,
            mapped,
            define: false,
        };
        self.with_node(|node| {
            match compile_as(&write(node, style, v), self.bytes, jit_stack) {
                Ok(r) => Ok(r),
                // Too large for PCRE2 with every class written in place: write the large
                // classes once and call them.
                Err(first) => compile_as(
                    &write(
                        node,
                        Style {
                            define: true,
                            ..style
                        },
                        v,
                    ),
                    self.bytes,
                    jit_stack,
                )
                .map_err(|e| Error(format!("{first}; with subroutines: {e}"))),
            }
        })?
    }

    /// One match of a variant at `start` (a position in the working subject).
    fn exec(&self, sub: &Subject, v: Variant, start: usize) -> Result<Option<Caps>, Error> {
        if sub.marks.is_some() && (sub.plane16 || self.plane16) {
            return err("a text with a lone surrogate and a character of U+10F800..U+10FFFF");
        }
        let prog = self.program(v, sub.marks.is_some())?;
        let mut locs = prog
            .locs
            .lock()
            .ok()
            .and_then(|mut p| p.pop())
            .unwrap_or_else(|| prog.regex.capture_locations());
        let found = prog.regex.captures_read_at(&mut locs, &sub.work, start);
        if matches!(&found, Err(e) if e.code() == JIT_STACKLIMIT) {
            // Out of JIT stack: again with JIT_STACK_DEEP, on match data of its own, freed
            // with its stack once the match is done. (The match data that ran out is not
            // pooled again either: its stack grew to JIT_STACK.)
            drop(locs);
            let mapped = sub.marks.is_some() && self.mapped_differs;
            let deep = prog
                .deep
                .get_or_init(|| self.build(v, mapped, JIT_STACK_DEEP))
                .as_ref()
                .map_err(|e| e.clone())?;
            let mut own = deep.capture_locations();
            return match deep.captures_read_at(&mut own, &sub.work, start) {
                Err(e) => Err(Error(format!("PCRE2 match: {e}"))),
                Ok(None) => Ok(None),
                Ok(Some(_)) => Ok(Some(caps_of(&own, self.groups, sub))),
            };
        }
        let out = match found {
            Err(e) => Err(Error(format!("PCRE2 match: {e}"))),
            Ok(None) => Ok(None),
            Ok(Some(_)) => Ok(Some(caps_of(&locs, self.groups, sub))),
        };
        if let Ok(mut pool) = prog.locs.lock() {
            pool.push(locs);
        }
        out
    }

    fn check_kind(&self, p: &Prepared) -> Result<(), Error> {
        if p.bytes != self.bytes {
            return err("a prepared subject of the other kind (text or bytes)");
        }
        Ok(())
    }

    /// Like Python's `search(s, pos)`.
    pub fn search_at(&self, s: &[u8], pos: usize) -> Result<Option<Caps>, Error> {
        self.search_in(&Prepared::new(s, self.bytes), pos)
    }

    /// `search_at` on a prepared subject.
    pub fn search_in(&self, p: &Prepared, pos: usize) -> Result<Option<Caps>, Error> {
        self.check_kind(p)?;
        let sub = &p.sub;
        let start = sub.to_work(pos);
        if start > sub.work.len() {
            return Ok(None);
        }
        self.exec(sub, Variant::Search, start)
    }

    /// The span of the first match at or after `pos`.
    pub fn find_at(&self, s: &[u8], pos: usize) -> Result<Option<Span>, Error> {
        Ok(self.search_at(s, pos)?.map(|c| c.span()))
    }

    /// Like Python's `search(s) is not None`.
    pub fn is_match(&self, s: &[u8]) -> Result<bool, Error> {
        Ok(self.search_at(s, 0)?.is_some())
    }

    /// Like Python's `match(s, pos)`: a match starting exactly at `pos`.
    pub fn match_at(&self, s: &[u8], pos: usize) -> Result<Option<Caps>, Error> {
        self.match_in(&Prepared::new(s, self.bytes), pos)
    }

    /// `match_at` on a prepared subject.
    pub fn match_in(&self, p: &Prepared, pos: usize) -> Result<Option<Caps>, Error> {
        self.check_kind(p)?;
        let sub = &p.sub;
        let start = sub.to_work(pos);
        if start > sub.work.len() {
            return Ok(None);
        }
        self.exec(sub, Variant::Anchored, start)
    }

    /// Like Python's `fullmatch(s)`.
    pub fn fullmatch(&self, s: &[u8]) -> Result<Option<Caps>, Error> {
        let sub = subject(s, self.bytes);
        self.exec(&sub, Variant::Full, 0)
    }

    /// Like Python's `finditer(s)`: every match with its groups.
    pub fn captures_iter(&self, s: &[u8]) -> Result<Vec<Caps>, Error> {
        self.captures_iter_in(&Prepared::new(s, self.bytes))
    }

    /// `captures_iter` on a prepared subject.
    pub fn captures_iter_in(&self, p: &Prepared) -> Result<Vec<Caps>, Error> {
        self.check_kind(p)?;
        let sub = &p.sub;
        let len = sub.work.len();
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut must_advance = false;
        while pos <= len {
            let m = if must_advance {
                match self.exec(sub, Variant::NonEmpty, pos)? {
                    Some(m) => Some(m),
                    None => {
                        let next = sub.next_char(pos, self.bytes);
                        if next > len {
                            break;
                        }
                        self.exec(sub, Variant::Search, next)?
                    }
                }
            } else {
                self.exec(sub, Variant::Search, pos)?
            };
            let Some(m) = m else { break };
            let (s0, e0) = m.span();
            must_advance = s0 == e0;
            pos = sub.to_work(e0);
            out.push(m);
        }
        Ok(out)
    }

    /// Like Python's `[m.span() for m in finditer(s)]`.
    pub fn find_iter(&self, s: &[u8]) -> Result<Vec<Span>, Error> {
        Ok(self
            .captures_iter(s)?
            .into_iter()
            .map(|c| c.span())
            .collect())
    }

    /// Like Python's `sub(f, s)`: every match replaced by what `f` returns for it.
    pub fn replace_all_with(
        &self,
        s: &[u8],
        mut f: impl FnMut(&Caps) -> Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(s.len());
        let mut last = 0;
        for m in self.captures_iter(s)? {
            let (a, b) = m.span();
            out.extend_from_slice(&s[last..a]);
            out.extend_from_slice(&f(&m));
            last = b;
        }
        out.extend_from_slice(&s[last..]);
        Ok(out)
    }
}

/// Code points as generalized UTF-8: a character's UTF-8, a lone surrogate's 3-byte form
/// (the surrogatepass form of a text; `py_chars` reads it back).
pub fn encode_codes(codes: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(codes.len());
    for &c in codes {
        match char::from_u32(c) {
            Some(ch) => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            None => out.extend_from_slice(&[
                0xE0 | (c >> 12) as u8,
                0x80 | ((c >> 6) & 0x3F) as u8,
                0x80 | (c & 0x3F) as u8,
            ]),
        }
    }
    out
}

/// Python's `re.escape` for a str pattern (on text; also right for a bytes pattern's latin-1
/// text).
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if "()[]{}?*+-|^$\\.&~# \t\n\r\u{b}\u{c}".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(p: &str, s: &[u8]) -> Vec<Span> {
        Rx::text(p).unwrap().find_iter(s).unwrap()
    }

    #[test]
    fn a_match_past_the_jit_stack_runs_again_deeper() {
        // _STR_LITERAL keeps a backtracking frame per escape: 300,000 need more than JIT_STACK.
        let rx = Rx::pat(&crate::pypatterns::_STR_LITERAL).unwrap();
        let mut s = b"x \"".to_vec();
        for _ in 0..300_000 {
            s.extend_from_slice(b"ab\\n");
        }
        s.extend_from_slice(b"\" y \"z\"");
        let n = s.len();
        assert_eq!(rx.find_iter(&s).unwrap(), vec![(2, n - 6), (n - 3, n)]);
        // and again, now that the deeper program exists
        assert_eq!(rx.find_iter(&s).unwrap().len(), 2);
    }

    #[test]
    fn word_but_not_underscore() {
        let rx = Rx::text(r"[^\W_]").unwrap();
        for s in ["ሰ", "a", "١"] {
            assert!(rx.is_match(s.as_bytes()).unwrap(), "{s}");
        }
        for s in ["_", "-"] {
            assert!(!rx.is_match(s.as_bytes()).unwrap(), "{s}");
        }
    }

    #[test]
    fn end_of_string() {
        assert!(!Rx::text(r"abc\Z").unwrap().is_match(b"abc\n").unwrap());
        assert!(Rx::text(r"abc\Z").unwrap().is_match(b"abc").unwrap());
        assert!(Rx::text(r"abc$").unwrap().is_match(b"abc\n").unwrap());
    }

    #[test]
    fn invalid_utf8_text() {
        assert_eq!(spans("abc", b"\xff\xfeabc"), vec![(2, 5)]);
        // Each invalid byte, and a lone surrogate's 3 bytes, is one character.
        assert_eq!(spans(".", b"\xff\xed\xa0\x80"), vec![(0, 1), (1, 4)]);
        // A raw body as Python views it: each byte of a surrogate sequence is escaped.
        let body = crate::text::decode_surrogateescape(b"ab\xed\xb2\x80cd");
        assert_eq!(crate::text::py_len(&body), 7);
        assert_eq!(spans("b.c", &body), vec![]);
        assert_eq!(spans("b...c", &body), vec![(1, 12)]);
        assert_eq!(spans(".", b"a\xed\xa0\x80b"), vec![(0, 1), (1, 4), (4, 5)]);
        assert_eq!(spans(r"\w+", b"ab\xed\xa0\x80cd"), vec![(0, 2), (5, 7)]);
        assert_eq!(spans(r"[^a]", b"a\xffb"), vec![(1, 2), (2, 3)]);
        assert_eq!(spans(r"\b", b"x\xff"), vec![(0, 0), (1, 1)]);
    }

    #[test]
    fn class_with_word_category() {
        assert_eq!(
            spans(r"[\w.-]+", "ሰ.a-b c".as_bytes()),
            vec![(0, 7), (8, 9)]
        );
        assert_eq!(spans(r"[\s\S]", b"a\n"), vec![(0, 1), (1, 2)]);
    }

    #[test]
    fn bad_patterns_fail_to_compile() {
        for p in [
            r"[\w-z]",
            r"\q",
            "(a",
            "a)",
            "*",
            r"(?<=a)(?P=x)",
            r"a{3,2}",
            r"\N{EM DASH}",
            "(?i)(a)\\1",
        ] {
            assert!(Rx::text(p).is_err(), "{p}");
        }
    }

    #[test]
    fn empty_matches_like_python() {
        // re.finditer("x*", "axxb") spans: (0,0) (1,3) (3,3) (4,4)
        assert_eq!(spans("x*", b"axxb"), vec![(0, 0), (1, 3), (3, 3), (4, 4)]);
        assert_eq!(spans("", "ሰ".as_bytes()), vec![(0, 0), (3, 3)]);
    }

    #[test]
    fn ignorecase() {
        let rx = Rx::new("k", IGNORECASE, false).unwrap();
        assert_eq!(rx.find_iter("kK\u{212a}x".as_bytes()).unwrap().len(), 3);
        let rx = Rx::new("s", IGNORECASE, false).unwrap();
        assert_eq!(rx.find_iter("sSſ".as_bytes()).unwrap().len(), 3);
        let rx = Rx::new("i", IGNORECASE, false).unwrap();
        assert_eq!(rx.find_iter("iIİı".as_bytes()).unwrap().len(), 4);
        let rx = Rx::new("k", IGNORECASE | ASCII, false).unwrap();
        assert_eq!(rx.find_iter("kK\u{212a}".as_bytes()).unwrap().len(), 2);
    }

    #[test]
    fn match_fullmatch_and_sub() {
        let rx = Rx::text(r"(\d+)-(\d+)?").unwrap();
        assert_eq!(
            rx.match_at(b"a12-", 1).unwrap(),
            Some(Caps(vec![Some((1, 4)), Some((1, 3)), None]))
        );
        assert_eq!(rx.match_at(b"a12-", 0).unwrap(), None);
        assert!(rx.fullmatch(b"12-3").unwrap().is_some());
        assert!(rx.fullmatch(b"12-3x").unwrap().is_none());
        let out = Rx::text("b+")
            .unwrap()
            .replace_all_with(b"abbcb", |_| b"X".to_vec())
            .unwrap();
        assert_eq!(out, b"aXcX");
    }

    #[test]
    fn bytes_patterns() {
        let rx = Rx::bytes(r"\w+").unwrap();
        assert_eq!(rx.find_iter(b"ab\xffc").unwrap(), vec![(0, 2), (3, 4)]);
        let rx = Rx::bytes("\u{ff}.").unwrap();
        assert_eq!(rx.find_iter(b"\xff\xfe").unwrap(), vec![(0, 2)]);
    }

    #[test]
    fn conditional_on_a_later_group() {
        let rx = Rx::text("(?(2)a|b)(x)(y)?").unwrap();
        assert_eq!(rx.find_iter(b"bx").unwrap(), vec![(0, 2)]);
        assert!(Rx::text("(?(3)a|b)(x)(y)").is_err());
    }

    #[test]
    fn escape_like_python() {
        assert_eq!(escape("a.b-c d"), r"a\.b\-c\ d");
    }
}

#[cfg(test)]
mod plane16_tests {
    use super::*;

    #[test]
    fn refused_only_on_a_mapped_subject() {
        let rx = Rx::text(r"b").unwrap();
        // a lone surrogate (3 bytes) and a real U+10FFFD
        let both = "\u{10fffd} b "
            .as_bytes()
            .iter()
            .copied()
            .chain([0xED, 0xB2, 0xBF])
            .collect::<Vec<u8>>();
        assert!(rx.is_match(&both).is_err());
        assert!(rx.is_match("\u{10fffd} b".as_bytes()).unwrap());
        // a pattern naming plane 16
        let p = Rx::text("\u{10f800}").unwrap();
        assert!(p.is_match(&[0xED, 0xB2, 0xBF, b'x']).is_err());
        assert!(p.is_match("a\u{10f800}".as_bytes()).unwrap());
        // a surrogate alone is fine, and so is a negated class on it
        assert!(Rx::text(r"[^a]")
            .unwrap()
            .is_match(&[0xED, 0xB2, 0xBF])
            .unwrap());
    }
}

#[cfg(test)]
mod size_tests {
    use super::*;

    /// A compiled pattern over 64 KB: PCRE2 must be built with LINK_SIZE=4 (scan/.cargo/
    /// config.toml). With the default LINK_SIZE=2 this fails ("regular expression is too
    /// large"), and every matcher of a few thousand values would be refused.
    #[test]
    fn a_pattern_over_64_kilobytes_compiles() {
        let mut state = 7u64;
        let mut words = Vec::new();
        for _ in 0..5000 {
            let w: String = (0..20)
                .map(|_| {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (b'a' + ((state >> 33) % 26) as u8) as char
                })
                .collect();
            words.push(w);
        }
        let pattern = format!("(?:{})", words.join("|"));
        let rx = Rx::text(&pattern).expect("a 100 KB alternation compiles");
        assert!(rx
            .is_match(format!("xx {} yy", words[4321]).as_bytes())
            .unwrap());
        let rx = Rx::bytes(&pattern).expect("and as a bytes pattern");
        assert!(rx.is_match(format!("{}", words[17]).as_bytes()).unwrap());
    }

    /// 480 nested groups compile: over PCRE2's default limit of 250 (PARENS_NEST_LIMIT is
    /// 1000 here), within pyre's own 500. Deeper is an error, not a stack overflow. Run on a
    /// thread with the engine's 16 MiB stack: a debug build takes ~4 KB per level.
    #[test]
    fn deep_nesting_compiles() {
        std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(|| {
                for open in ["(", "(?:"] {
                    let rx = Rx::text(&format!("{}a{}", open.repeat(480), ")?".repeat(480)))
                        .expect("480 nested groups compile");
                    assert!(rx.is_match(b"xa").unwrap());
                }
                for n in [501, 100_000] {
                    assert!(Rx::text(&format!("{}a{}", "(".repeat(n), ")".repeat(n))).is_err());
                }
            })
            .expect("a thread")
            .join()
            .expect("no panic");
    }

    /// The release build parses and compiles the deepest pattern pyre accepts on a 2 MB
    /// stack (Python's main thread has 8 MB).
    #[cfg(not(debug_assertions))]
    #[test]
    fn deepest_pattern_fits_a_small_stack() {
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(|| {
                let p = format!("{}a{}", "(?:".repeat(499), ")?".repeat(499));
                assert!(Rx::text(&p).unwrap().is_match(b"a").unwrap());
            })
            .expect("a thread")
            .join()
            .expect("no overflow");
    }
}
