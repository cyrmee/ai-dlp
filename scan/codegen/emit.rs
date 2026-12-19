//! The Rust text of the rules: what build.rs writes to OUT_DIR/rules.rs from core/rules and
//! core/ai_dlp.py's VERSION line, with no Python. It is the output of the former
//! scan/gen_patterns.py, item for item and byte for byte (tests/rules_codegen.rs compares it
//! with that output, kept as tests/rules.snapshot.rs), without the comments'
//! wording and the inner `#![allow]` lines (lib.rs puts them on `rules_data`):
//!
//! - every rule whose value is a str, bytes, int, float, bool or compiled pattern, or a
//!   tuple, list, set, frozenset or dict of those (nested), as `pub const NAME: TYPE = EXPR;`.
//!   Naming: the Python name unchanged. Types: int -> i64, float -> f64, bool -> bool,
//!   str -> &str, bytes -> &[u8], pattern -> Pat (pattern text, flags, and whether it is a
//!   bytes pattern; a bytes pattern's text is its latin-1 decoding). Sets are sorted as
//!   Python sorts them, dicts become slices of (key, value) pairs in their order, a tuple or
//!   list whose items share a type becomes a slice, other tuples a Rust tuple, and None next
//!   to values of a type T makes them Option<T>. Text is written as escaped string literals
//!   (`"`, `\` escaped, everything outside printable ASCII as `\u{..}` or `\x..`), so no
//!   pattern text can end a literal early.
//! - skipped, as a `// skipped NAME: why` line: an empty container (no element type), items
//!   of mixed types, None alone, an int outside i64, a float that is not finite;
//! - VERSION, from the literal line `VERSION = "x.y.z"` of ai_dlp.py, after the rules;
//! - SOURCE_DIGEST (see digest.rs);
//! - ALL_PATTERNS: every pattern, also those inside containers, under its Python expression
//!   (`_DOMAIN_RX`, `_FALLBACK_RULES[3]`, `_PII_RX['iban']`), as the former
//!   gen_patterns.py's iter_patterns() listed them, for the parity tests.
//!
//! Used by build.rs and by tests/rules_codegen.rs (no serde_json here: rules.rs decodes the
//! files into `Val`s).

use std::cmp::Ordering;

/// Names that are settings read at run time, never constants (the former gen_patterns.py's RUNTIME).
pub const RUNTIME: [&str; 7] = [
    "GITLEAKS_CMD",
    "MARKER_IDS",
    "SCAN_WORKERS",
    "KEEP_REQUESTS",
    "REQUESTS_UID",
    "_IS_WORKER",
    "_PY_VERSION",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Tuple,
    List,
    Set,
    FrozenSet,
}

/// A rule's value, as ai_dlp.py's load_rules() makes it in Python.
#[derive(Clone, Debug)]
pub enum Val {
    None,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    /// text is a Str or Bytes; flags is re.Pattern.flags.
    Pattern {
        text: Box<Val>,
        flags: i64,
    },
    Seq(Kind, Vec<Val>),
    Dict(Vec<(Val, Val)>),
}

/// Why a value has no Rust form: Skip (a `// skipped` line, as the former gen_patterns.py
/// wrote) or Error (gen_patterns.py failed too: the build fails).
#[derive(Debug, PartialEq)]
pub enum Fail {
    Skip(String),
    Error(String),
}

fn skip(why: &str) -> Fail {
    Fail::Skip(why.to_string())
}

impl Val {
    fn number(&self) -> Option<Result<i128, f64>> {
        match *self {
            Val::Bool(b) => Some(Ok(b as i128)),
            Val::Int(i) => Some(Ok(i)),
            Val::Float(f) => Some(Err(f)),
            _ => None,
        }
    }

    /// Python's `hash(v)` succeeds.
    pub fn hashable(&self) -> bool {
        match self {
            Val::Seq(Kind::Tuple, items) => items.iter().all(Val::hashable),
            Val::Seq(Kind::List | Kind::Set, _) | Val::Dict(_) => false,
            _ => true,
        }
    }

    /// Python's `self == other`.
    pub fn py_eq(&self, other: &Val) -> bool {
        if let (Some(a), Some(b)) = (self.number(), other.number()) {
            return match (a, b) {
                (Ok(a), Ok(b)) => a == b,
                (a, b) => a.map_or_else(|f| f, |i| i as f64) == b.map_or_else(|f| f, |i| i as f64),
            };
        }
        let all_eq =
            |a: &[Val], b: &[Val]| a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.py_eq(y));
        let has = |s: &[Val], x: &Val| s.iter().any(|y| x.py_eq(y));
        match (self, other) {
            (Val::None, Val::None) => true,
            (Val::Str(a), Val::Str(b)) => a == b,
            (Val::Bytes(a), Val::Bytes(b)) => a == b,
            (Val::Pattern { text: a, flags: f }, Val::Pattern { text: b, flags: g }) => {
                f == g && a.py_eq(b)
            }
            (Val::Seq(Kind::Tuple, a), Val::Seq(Kind::Tuple, b)) => all_eq(a, b),
            (Val::Seq(Kind::List, a), Val::Seq(Kind::List, b)) => all_eq(a, b),
            (
                Val::Seq(Kind::Set | Kind::FrozenSet, a),
                Val::Seq(Kind::Set | Kind::FrozenSet, b),
            ) => a.len() == b.len() && a.iter().all(|x| has(b, x)),
            (Val::Dict(a), Val::Dict(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(k, v)| b.iter().any(|(j, w)| k.py_eq(j) && v.py_eq(w)))
            }
            _ => false,
        }
    }

    /// Python's ordering of the two, as `sorted()` uses it; Err where Python raises
    /// TypeError or the order is not total (NaN, sets).
    pub fn py_cmp(&self, other: &Val) -> Result<Ordering, String> {
        if let (Some(a), Some(b)) = (self.number(), other.number()) {
            return match (a, b) {
                (Ok(a), Ok(b)) => Ok(a.cmp(&b)),
                (a, b) => a
                    .map_or_else(|f| f, |i| i as f64)
                    .partial_cmp(&b.map_or_else(|f| f, |i| i as f64))
                    .ok_or_else(|| "a set holding NaN".to_string()),
            };
        }
        match (self, other) {
            (Val::Str(a), Val::Str(b)) => Ok(a.cmp(b)), // UTF-8 byte order is code point order
            (Val::Bytes(a), Val::Bytes(b)) => Ok(a.cmp(b)),
            (Val::Seq(Kind::Tuple, a), Val::Seq(Kind::Tuple, b))
            | (Val::Seq(Kind::List, a), Val::Seq(Kind::List, b)) => {
                for (x, y) in a.iter().zip(b) {
                    if !x.py_eq(y) {
                        return x.py_cmp(y);
                    }
                }
                Ok(a.len().cmp(&b.len()))
            }
            _ => Err("a set whose items Python cannot sort".to_string()),
        }
    }
}

/// A Rust literal of s: `"`, `\` escaped, printable ASCII as is, any other character as
/// `\u{hex}` (the former gen_patterns.py's str_lit).
pub fn str_lit(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(ch),
            _ => out.push_str(&format!("\\u{{{:x}}}", ch as u32)),
        }
    }
    out.push('"');
    out
}

/// A Rust byte string literal of b (the former gen_patterns.py's bytes_lit).
pub fn bytes_lit(b: &[u8]) -> String {
    let mut out = String::from("b\"");
    for &c in b {
        match c {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(c as char),
            _ => out.push_str(&format!("\\x{c:02x}")),
        }
    }
    out.push('"');
    out
}

/// The `Pat { .. }` of a pattern (the former gen_patterns.py's pat_lit).
fn pat_lit(text: &Val, flags: i64) -> Result<String, Fail> {
    let (lit, bytes) = match text {
        Val::Str(s) => (str_lit(s), "false"),
        Val::Bytes(b) => (
            str_lit(&b.iter().map(|&c| c as char).collect::<String>()),
            "true",
        ),
        _ => {
            return Err(Fail::Error(
                "a pattern whose text is not str or bytes".into(),
            ))
        }
    };
    Ok(format!(
        "Pat {{ pattern: {lit}, flags: {flags}, bytes: {bytes} }}"
    ))
}

/// Python's `repr(v)` of a float.
pub fn py_float_repr(v: f64) -> String {
    if v.is_nan() {
        return "nan".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "inf" } else { "-inf" }.into();
    }
    let sign = if v.is_sign_negative() { "-" } else { "" };
    if v == 0.0 {
        return format!("{sign}0.0");
    }
    // The shortest digits that read back as v, as Python's repr finds them.
    let e = format!("{:e}", v.abs());
    let (mantissa, exp) = e.split_once('e').expect("{:e} writes an exponent");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let decpt = exp.parse::<i32>().expect("{:e}'s exponent") + 1;
    let n = digits.len() as i32;
    if -4 < decpt && decpt <= 16 {
        if decpt <= 0 {
            format!("{sign}0.{}{digits}", "0".repeat(-decpt as usize))
        } else if decpt >= n {
            format!("{sign}{digits}{}.0", "0".repeat((decpt - n) as usize))
        } else {
            let (a, b) = digits.split_at(decpt as usize);
            format!("{sign}{a}.{b}")
        }
    } else {
        let (first, rest) = digits.split_at(1);
        let x = decpt - 1;
        let dot = if rest.is_empty() {
            String::new()
        } else {
            format!(".{rest}")
        };
        format!(
            "{sign}{first}{dot}e{}{:02}",
            if x < 0 { '-' } else { '+' },
            x.abs()
        )
    }
}

/// Python's quote choice and escapes in repr() of a str or bytes (ASCII only).
fn py_quoted(chars: impl Iterator<Item = u32> + Clone, prefix: &str) -> Result<String, Fail> {
    let quote =
        if chars.clone().any(|c| c == '\'' as u32) && !chars.clone().any(|c| c == '"' as u32) {
            '"'
        } else {
            '\''
        };
    let mut out = format!("{prefix}{quote}");
    for c in chars {
        match c {
            0x5c => out.push_str("\\\\"),
            0x09 => out.push_str("\\t"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            c if c == quote as u32 => {
                out.push('\\');
                out.push(quote)
            }
            0x20..=0x7e => out.push(char::from_u32(c).unwrap()),
            0..=0x1f | 0x7f..=0xff if !prefix.is_empty() || c <= 0x7f => out.push_str(&format!("\\x{c:02x}")),
            _ => {
                return Err(Fail::Error(
                    "a dict key holding a character outside ASCII (Python's repr of it is not reproduced)".into(),
                ))
            }
        }
    }
    out.push(quote);
    Ok(out)
}

/// Python's `repr(v)` of a dict key, as iter_patterns writes it into an expression.
pub fn py_repr(v: &Val) -> Result<String, Fail> {
    Ok(match v {
        Val::None => "None".into(),
        Val::Bool(b) => if *b { "True" } else { "False" }.into(),
        Val::Int(i) => i.to_string(),
        Val::Float(f) => py_float_repr(*f),
        Val::Str(s) => py_quoted(s.chars().map(|c| c as u32), "")?,
        Val::Bytes(b) => py_quoted(b.iter().map(|&c| c as u32), "b")?,
        Val::Seq(Kind::Tuple, items) => {
            let parts = items.iter().map(py_repr).collect::<Result<Vec<_>, _>>()?;
            if parts.len() == 1 {
                format!("({},)", parts[0])
            } else {
                format!("({})", parts.join(", "))
            }
        }
        _ => {
            return Err(Fail::Error(
                "a dict key whose Python repr is not reproduced".into(),
            ))
        }
    })
}

// A value is first turned into a node, then given a type (the former gen_patterns.py's node,
// type_of, unify, type_str and render).
#[derive(Debug)]
enum Node {
    None,
    V(&'static str, String),
    Seq(Vec<Node>, bool),
    Dict(Vec<(Node, Node)>),
}

#[derive(Clone, Debug, PartialEq)]
enum Ty {
    S(&'static str),
    None,
    Opt(Box<Ty>),
    Slice(Box<Ty>),
    Tuple(Vec<Ty>),
}

fn node(v: &Val) -> Result<Node, Fail> {
    Ok(match v {
        Val::None => Node::None,
        Val::Bool(b) => Node::V("bool", if *b { "true" } else { "false" }.into()),
        Val::Int(i) => {
            if !(i64::MIN as i128..=i64::MAX as i128).contains(i) {
                return Err(skip("int out of i64 range"));
            }
            Node::V("i64", i.to_string())
        }
        Val::Float(f) => {
            let r = py_float_repr(*f);
            if matches!(r.as_str(), "inf" | "-inf" | "nan") {
                return Err(skip("not a finite float"));
            }
            Node::V(
                "f64",
                if r.contains('.') || r.contains('e') {
                    r
                } else {
                    r + ".0"
                },
            )
        }
        Val::Str(s) => Node::V("&str", str_lit(s)),
        Val::Bytes(b) => Node::V("&[u8]", bytes_lit(b)),
        Val::Pattern { text, flags } => Node::V("Pat", pat_lit(text, *flags)?),
        Val::Dict(kv) => Node::Dict(
            kv.iter()
                .map(|(k, x)| Ok((node(k)?, node(x)?)))
                .collect::<Result<_, Fail>>()?,
        ),
        Val::Seq(Kind::Set | Kind::FrozenSet, items) => {
            let mut sorted = items.clone();
            let mut err = None;
            sorted.sort_by(|a, b| {
                a.py_cmp(b).unwrap_or_else(|e| {
                    err.get_or_insert(e);
                    Ordering::Equal
                })
            });
            if let Some(e) = err {
                return Err(Fail::Error(e));
            }
            Node::Seq(sorted.iter().map(node).collect::<Result<_, _>>()?, false)
        }
        Val::Seq(kind, items) => Node::Seq(
            items.iter().map(node).collect::<Result<_, _>>()?,
            *kind == Kind::Tuple,
        ),
    })
}

fn unify(a: &Ty, b: &Ty) -> Result<Ty, Fail> {
    if a == b {
        return Ok(a.clone());
    }
    match (a, b) {
        (Ty::None, Ty::Opt(_)) => Ok(b.clone()),
        (Ty::None, _) => Ok(Ty::Opt(Box::new(b.clone()))),
        (_, Ty::None) => unify(b, a),
        (Ty::Opt(x), _) => {
            let y = match b {
                Ty::Opt(y) => y,
                _ => b,
            };
            Ok(Ty::Opt(Box::new(unify(x, y)?)))
        }
        (_, Ty::Opt(_)) => unify(b, a),
        (Ty::Slice(x), Ty::Slice(y)) => Ok(Ty::Slice(Box::new(unify(x, y)?))),
        (Ty::Tuple(x), Ty::Tuple(y)) if x.len() == y.len() => Ok(Ty::Tuple(
            x.iter()
                .zip(y)
                .map(|(x, y)| unify(x, y))
                .collect::<Result<_, _>>()?,
        )),
        _ => Err(skip("items of mixed types")),
    }
}

fn unify_all(types: &[Ty]) -> Result<Ty, Fail> {
    let (first, rest) = types.split_first().ok_or_else(|| skip("empty container"))?;
    rest.iter().try_fold(first.clone(), |t, u| unify(&t, u))
}

fn type_of(n: &Node) -> Result<Ty, Fail> {
    match n {
        Node::None => Ok(Ty::None),
        Node::V(t, _) => Ok(Ty::S(t)),
        Node::Dict(kv) => {
            let pairs = kv
                .iter()
                .map(|(k, v)| Ok(Ty::Tuple(vec![type_of(k)?, type_of(v)?])))
                .collect::<Result<Vec<_>, Fail>>()?;
            Ok(Ty::Slice(Box::new(unify_all(&pairs)?)))
        }
        Node::Seq(items, is_tuple) => {
            let types = items.iter().map(type_of).collect::<Result<Vec<_>, _>>()?;
            match unify_all(&types) {
                Ok(t) => Ok(Ty::Slice(Box::new(t))),
                Err(Fail::Skip(_)) if *is_tuple && !types.is_empty() => Ok(Ty::Tuple(types)),
                Err(e) => Err(e),
            }
        }
    }
}

fn type_str(t: &Ty) -> Result<String, Fail> {
    Ok(match t {
        Ty::None => return Err(skip("only None")),
        Ty::S(s) => s.to_string(),
        Ty::Opt(t) => format!("Option<{}>", type_str(t)?),
        Ty::Slice(t) => format!("&[{}]", type_str(t)?),
        Ty::Tuple(ts) => format!(
            "({})",
            ts.iter()
                .map(type_str)
                .collect::<Result<Vec<_>, _>>()?
                .join(", ")
        ),
    })
}

fn render(n: &Node, t: &Ty) -> Result<String, Fail> {
    if let Ty::Opt(inner) = t {
        return Ok(match n {
            Node::None => "None".into(),
            _ => format!("Some({})", render(n, inner)?),
        });
    }
    let join = |parts: Result<Vec<String>, Fail>| parts.map(|p| p.join(", "));
    Ok(match (n, t) {
        (Node::V(_, e), _) => e.clone(),
        (Node::Dict(kv), Ty::Slice(pair)) => match &**pair {
            Ty::Tuple(kt) if kt.len() == 2 => format!(
                "&[{}]",
                join(
                    kv.iter()
                        .map(|(k, v)| Ok(format!(
                            "({}, {})",
                            render(k, &kt[0])?,
                            render(v, &kt[1])?
                        )))
                        .collect()
                )?
            ),
            _ => return Err(Fail::Error("a dict typed as no pair".into())),
        },
        (Node::Seq(items, _), Ty::Slice(u)) => {
            format!("&[{}]", join(items.iter().map(|x| render(x, u)).collect())?)
        }
        (Node::Seq(items, _), Ty::Tuple(us)) => {
            format!(
                "({})",
                join(items.iter().zip(us).map(|(x, u)| render(x, u)).collect())?
            )
        }
        _ => {
            return Err(Fail::Error(format!(
                "a value that does not fit its type {t:?}"
            )))
        }
    })
}

/// (Rust type, Rust expression) of a value, or why it has none (the former gen_patterns.py's rust).
pub fn rust(v: &Val) -> Result<(String, String), Fail> {
    let n = node(v)?;
    let t = type_of(&n)?;
    Ok((type_str(&t)?, render(&n, &t)?))
}

/// (Python expression, text, flags) of every pattern in a value, as iter_patterns() walks
/// it: dicts, tuples and lists, three levels down (not sets).
fn walk<'a>(
    expr: String,
    v: &'a Val,
    depth: usize,
    out: &mut Vec<(String, &'a Val, i64)>,
) -> Result<(), Fail> {
    match v {
        Val::Pattern { text, flags } => out.push((expr, text, *flags)),
        _ if depth > 3 => {}
        Val::Dict(kv) => {
            for (k, x) in kv {
                walk(format!("{expr}[{}]", py_repr(k)?), x, depth + 1, out)?;
            }
        }
        Val::Seq(Kind::Tuple | Kind::List, items) => {
            for (i, x) in items.iter().enumerate() {
                walk(format!("{expr}[{i}]"), x, depth + 1, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// The VERSION of ai_dlp.py's text: its one line `VERSION = "x.y.z"` (the line the release
/// scripts read with sed -n 's/^VERSION = "\(.*\)"$/\1/p'). One `\r` before a line's `\n` is
/// part of its line ending: a Windows checkout with autocrlf has CRLF lines (.gitattributes
/// keeps core/ LF, but a checkout made before it, or with other settings, may not).
pub fn version_of(source: &[u8]) -> Result<String, String> {
    let found: Vec<&[u8]> = source
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter_map(|line| line.strip_prefix(b"VERSION = \"")?.strip_suffix(b"\""))
        .collect();
    let [version] = found[..] else {
        return Err(format!(
            "{} lines `VERSION = \"x.y.z\"`, there must be exactly one",
            found.len()
        ));
    };
    let version =
        std::str::from_utf8(version).map_err(|_| "a VERSION line that is not UTF-8".to_string())?;
    if version.is_empty() || version.contains(['"', '\\']) {
        return Err(format!(
            "VERSION = {version:?} is not a plain version string"
        ));
    }
    Ok(version.to_string())
}

/// The whole of rules.rs: the rules (name, value) in load order, VERSION and the digest.
pub fn generate(rules: &[(String, Val)], version: &str, digest: &str) -> Result<String, String> {
    let mut lines: Vec<String> = [
        "// Written by scan/build.rs from core/rules/*.json and core/ai_dlp.py's VERSION line. Do not edit.",
        "// Each item has its Python name; see scan/codegen/emit.rs for the types and what is skipped.",
        "use crate::pyre::Pat;",
        "",
    ]
    .map(String::from)
    .into();
    let mut patterns = Vec::new();
    for (name, v) in rules {
        if name == "VERSION" {
            return Err(
                "VERSION is not a rule: it is the literal VERSION line of ai_dlp.py".into(),
            );
        }
        if RUNTIME.contains(&name.as_str()) {
            lines.push(format!("// skipped {name}: a setting read at run time"));
            continue;
        }
        match rust(v) {
            Ok((t, e)) => lines.push(format!("pub const {name}: {t} = {e};")),
            Err(Fail::Skip(why)) => lines.push(format!("// skipped {name}: {why}")),
            Err(Fail::Error(e)) => return Err(format!("{name}: {e}")),
        }
        walk(name.clone(), v, 0, &mut patterns).map_err(|e| format!("{name}: {e:?}"))?;
    }
    lines.push(format!("pub const VERSION: &str = {};", str_lit(version)));
    lines.push(String::new());
    lines.push("/// sha256 (hex) of core/ai_dlp.py's bytes, then each core/rules/*.json file's name, a 0 byte".into());
    lines.push("/// and its bytes (scan/codegen/digest.rs): the module exports it, and the proxy refuses a".into());
    lines.push("/// module whose digest differs from that of its own ai_dlp.py and rules.".into());
    lines.push(format!("pub const SOURCE_DIGEST: &str = \"{digest}\";"));
    lines.push(String::new());
    lines.push("/// Every pattern, under its Python expression (`_DOMAIN_RX`, `_PII_RX['iban']`), for the parity tests.".into());
    lines.push("pub const ALL_PATTERNS: &[(&str, Pat)] = &[".into());
    for (expr, text, flags) in patterns {
        let pat = pat_lit(text, flags).map_err(|e| format!("{expr}: {e:?}"))?;
        lines.push(format!("    ({}, {pat}),", str_lit(&expr)));
    }
    lines.push("];".into());
    Ok(lines.join("\n") + "\n")
}
