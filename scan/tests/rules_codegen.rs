//! The Rust rules build.rs writes (OUT_DIR/rules.rs, from core/rules) against the committed
//! snapshot tests/rules.snapshot.rs, and the source digest's definition, which
//! core/ai_dlp.py's _read_source_digest() shares.
//!
//! The snapshot is the output of the generator that first wrote these rules (checked, in
//! Task 2, line by line against the former scan/gen_patterns.py's output on Python 3.12).
//! When core/rules or the generator change on purpose, regenerate it and review the diff:
//!
//!     AIDLP_BLESS_SNAPSHOT=1 cargo test --test rules_codegen generated_rules_equal_the_snapshot
//!
//! (from scan/; it rewrites tests/rules.snapshot.rs from what build.rs wrote).

use std::path::Path;

#[path = "../codegen/digest.rs"]
mod digest;
#[allow(dead_code)]
#[path = "../codegen/emit.rs"]
mod emit;

use emit::{Kind, Val};

/// What build.rs wrote.
const GENERATED: &str = include_str!(concat!(env!("OUT_DIR"), "/rules.rs"));

/// The committed snapshot.
const SNAPSHOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/rules.snapshot.rs");

/// The lines that are compared and kept in the snapshot: every line but
/// - comments (`//`, `///`);
/// - the SOURCE_DIGEST line, which changes whenever core/ai_dlp.py or a rules file does (its
///   definition is tested below);
/// - the former generator's two inner attributes, which `include!` does not allow (lib.rs puts
///   `#[allow(dead_code, clippy::all)]` on `rules_data`); only its own expected text has them.
fn compared(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .filter(|(_, l)| !l.starts_with("pub const SOURCE_DIGEST: &str = "))
        .filter(|(_, l)| !matches!(*l, "#![allow(dead_code)]" | "#![allow(clippy::all)]"))
        .map(|(i, l)| (i + 1, l))
        .collect()
}

/// Whether this run rewrites the snapshot: `AIDLP_BLESS_SNAPSHOT=1` only. Unset or empty:
/// the snapshot is compared. Any other value is a mistake, not a yes: the test fails.
fn bless_snapshot() -> bool {
    bless_switch(std::env::var_os("AIDLP_BLESS_SNAPSHOT").as_deref())
}

fn bless_switch(value: Option<&std::ffi::OsStr>) -> bool {
    let Some(value) = value else { return false };
    match value.to_str() {
        Some("") => false,
        Some("1") => true,
        _ => panic!(
            "AIDLP_BLESS_SNAPSHOT={:?}: set it to 1 to rewrite the snapshot, or leave it unset",
            value.to_string_lossy()
        ),
    }
}

#[test]
fn only_one_blesses_the_snapshot() {
    use std::ffi::OsStr;
    assert!(!bless_switch(None));
    assert!(!bless_switch(Some(OsStr::new(""))));
    assert!(bless_switch(Some(OsStr::new("1"))));
    for other in ["0", "true", "yes", "11", " 1"] {
        let got = std::panic::catch_unwind(|| bless_switch(Some(OsStr::new(other))));
        assert!(got.is_err(), "AIDLP_BLESS_SNAPSHOT={other:?} was accepted");
    }
}

#[test]
fn generated_rules_equal_the_snapshot() {
    assert!(!GENERATED.contains("#!["));
    let got = compared(GENERATED);
    if bless_snapshot() {
        let text: String = got.iter().map(|(_, l)| format!("{l}\n")).collect();
        std::fs::write(SNAPSHOT, text).unwrap_or_else(|e| panic!("{SNAPSHOT}: {e}"));
        return;
    }
    let snapshot = std::fs::read(SNAPSHOT).unwrap_or_else(|e| {
        panic!("{SNAPSHOT}: {e}; regenerate the snapshot with AIDLP_BLESS_SNAPSHOT=1 cargo test --test rules_codegen")
    });
    let snapshot = String::from_utf8(snapshot).expect("the snapshot is UTF-8");
    let want = compared(&snapshot);
    for (w, g) in want.iter().zip(&got) {
        assert!(
            w.1.as_bytes() == g.1.as_bytes(),
            "snapshot line {} and rules.rs line {} differ (lengths {} and {}); if the rules \
             changed on purpose, regenerate the snapshot with \
             AIDLP_BLESS_SNAPSHOT=1 cargo test --test rules_codegen",
            w.0,
            g.0,
            w.1.len(),
            g.1.len()
        );
    }
    assert_eq!(
        want.len(),
        got.len(),
        "number of compared lines; regenerate the snapshot with \
         AIDLP_BLESS_SNAPSHOT=1 cargo test --test rules_codegen"
    );
    assert!(want.len() > 100, "only {} lines compared", want.len());
    // The digest is there, in its place, and is lowercase hex.
    let digest = GENERATED
        .lines()
        .find_map(|l| l.strip_prefix("pub const SOURCE_DIGEST: &str = \""))
        .and_then(|l| l.strip_suffix("\";"))
        .expect("a SOURCE_DIGEST line");
    assert!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
}

/// A small tree: ai_dlp.py, and rules/ with two .json files (given out of order), a file
/// that is not .json and a directory named like one (both left out).
fn fake_tree(root: &Path) {
    std::fs::write(root.join("ai_dlp.py"), b"VERSION = \"9.9.9\"\n").unwrap();
    let rules = root.join("rules");
    std::fs::create_dir(&rules).unwrap();
    std::fs::write(
        rules.join("b.json"),
        b"{\"format\": 1, \"items\": [\"\xc3\xa9\"]}\n",
    )
    .unwrap();
    std::fs::write(rules.join("a.json"), b"{}").unwrap();
    std::fs::write(rules.join("notes.txt"), b"not hashed").unwrap();
    std::fs::create_dir(rules.join("dir.json")).unwrap();
}

/// The same tree and the same hex as ScanGateTests.test_digest_of_a_fixed_tree in
/// tests/test_ai_dlp.py: sha256(ai_dlp.py || "a.json" 0x00 a.json || "b.json" 0x00 b.json).
#[test]
fn digest_of_a_fixed_tree() {
    let dir = tempfile::tempdir().unwrap();
    fake_tree(dir.path());
    let (hex, files) =
        digest::source_digest(&dir.path().join("ai_dlp.py"), &dir.path().join("rules")).unwrap();
    assert_eq!(
        hex,
        "42f90ca86c6c18beb89ea9fdb482975ee9a70616710e6ad37e97f346e76c13a2"
    );
    let names: Vec<_> = files
        .iter()
        .map(|p| p.file_name().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["a.json", "b.json"]);
}

#[test]
fn digest_changes_with_one_byte_of_a_rules_file() {
    let dir = tempfile::tempdir().unwrap();
    fake_tree(dir.path());
    let (py, rules) = (dir.path().join("ai_dlp.py"), dir.path().join("rules"));
    let before = digest::source_digest(&py, &rules).unwrap().0;
    std::fs::write(rules.join("a.json"), b"{ ").unwrap();
    assert_ne!(digest::source_digest(&py, &rules).unwrap().0, before);
    assert!(digest::source_digest(&py, &dir.path().join("missing")).is_err());
}

/// the former gen_patterns.py's own output (generate()) for a fake module holding `synthetic_rules()`,
/// then VERSION = "1.2.3": written by code from it, never by hand.
const SYNTHETIC_EXPECTED: &str = r###"// Generated by scan/gen_patterns.py from core/ai_dlp.py. Do not edit.
// Each item has its Python name; see gen_patterns.py for the types and what is skipped.
#![allow(dead_code)]
#![allow(clippy::all)]
use crate::pyre::Pat;

pub const _LIST_OPT: &[Option<i64>] = &[Some(1), None, Some(2)];
pub const _TUP: (&str, i64) = ("a", 1);
pub const _DICT: &[(&str, (&str, bool))] = &[("k", ("x", true)), ("it's", ("y", false))];
pub const _SET: &[&str] = &["a", "b", "c"];
pub const _FROZEN: &[i64] = &[1, 2, 3];
// skipped _MIXED_SET: items of mixed types
pub const _TUPLE_SET: &[(&str, i64)] = &[("a", 1), ("a", 2), ("b", 1)];
// skipped _EMPTY: empty container
// skipped _EMPTY_DICT: empty container
// skipped _MIXED: items of mixed types
// skipped _NONE: only None
// skipped _NONES: only None
// skipped _BIG: int out of i64 range
pub const _NEG: i64 = -9223372036854775808;
// skipped _INF: not a finite float
pub const _FLOATS: &[f64] = &[0.005, 1e-05, 1e+16, -0.0, 2.5, 1e+22];
pub const _NESTED_OPT: &[Option<&[i64]>] = &[None, Some(&[1])];
// skipped _QUIRK: items of mixed types
pub const _ONE: &[&str] = &["solo"];
// skipped _TUPLE_NONE: only None
pub const _BYTES: &[u8] = b"\x00\\z\"\xff\x7f";
pub const _BYTES_LIST: &[&[u8]] = &[b"ab", b"\x01"];
pub const _TEXT: &str = "\u{e9}\u{9}\"\\ ~\u{7f}\u{1f600}";
pub const _PAT_B: Pat = Pat { pattern: "a\u{ff}\"\\d", flags: 0, bytes: true };
pub const _PAT_S: Pat = Pat { pattern: "(?i)x\u{e9}\\w", flags: 34, bytes: false };
// skipped _PATS: items of mixed types
pub const _DEEP4: &[&[&[&[Pat]]]] = &[&[&[&[Pat { pattern: "d4", flags: 32, bytes: false }]]]];
pub const _DEEP5: &[&[&[&[&[Pat]]]]] = &[&[&[&[&[Pat { pattern: "d5", flags: 32, bytes: false }]]]]];
pub const _TUPLE_PATS: (Pat, i64) = (Pat { pattern: "t", flags: 34, bytes: false }, 5);
// skipped _DICT_OF_LISTS: empty container
// skipped GITLEAKS_CMD: a setting read at run time
pub const VERSION: &str = "1.2.3";

/// sha256 (hex) of the bytes of the core/ai_dlp.py these were read from; the module exports it
/// and the proxy refuses a module whose digest differs from its own ai_dlp.py's.
pub const SOURCE_DIGEST: &str = "d13e881e48bd9e1ad183fc305e313139bb4609c1a44f6fe654010d5363b22a30";

/// Every pattern, under its Python expression (see iter_patterns in gen_patterns.py).
pub const ALL_PATTERNS: &[(&str, Pat)] = &[
    ("_PAT_B", Pat { pattern: "a\u{ff}\"\\d", flags: 0, bytes: true }),
    ("_PAT_S", Pat { pattern: "(?i)x\u{e9}\\w", flags: 34, bytes: false }),
    ("_PATS['one']", Pat { pattern: "1", flags: 32, bytes: false }),
    ("_PATS[\"it's\"]", Pat { pattern: "2", flags: 32, bytes: false }),
    ("_PATS['q\"\\'']", Pat { pattern: "2b", flags: 32, bytes: false }),
    ("_PATS[b'k']", Pat { pattern: "3", flags: 0, bytes: true }),
    ("_PATS[7]", Pat { pattern: "4", flags: 32, bytes: false }),
    ("_PATS[(1, 'a')]", Pat { pattern: "5", flags: 32, bytes: false }),
    ("_PATS[(1,)]", Pat { pattern: "6", flags: 32, bytes: false }),
    ("_PATS[None]", Pat { pattern: "7", flags: 32, bytes: false }),
    ("_PATS[2.5]", Pat { pattern: "8", flags: 32, bytes: false }),
    ("_PATS[False]", Pat { pattern: "9", flags: 32, bytes: false }),
    ("_PATS['t\\tn\\n\\\\']", Pat { pattern: "10", flags: 32, bytes: false }),
    ("_DEEP4[0][0][0][0]", Pat { pattern: "d4", flags: 32, bytes: false }),
    ("_TUPLE_PATS[0]", Pat { pattern: "t", flags: 34, bytes: false }),
    ("_DICT_OF_LISTS['a'][0]", Pat { pattern: "x", flags: 32, bytes: false }),
    ("_DICT_OF_LISTS['a'][1]", Pat { pattern: "y", flags: 40, bytes: false }),
];
"###;

fn synthetic_rules() -> Vec<(String, Val)> {
    vec![
        (
            "_LIST_OPT".to_string(),
            Val::Seq(Kind::List, vec![Val::Int(1), Val::None, Val::Int(2)]),
        ),
        (
            "_TUP".to_string(),
            Val::Seq(Kind::Tuple, vec![Val::Str("a".into()), Val::Int(1)]),
        ),
        (
            "_DICT".to_string(),
            Val::Dict(vec![
                (
                    Val::Str("k".into()),
                    Val::Seq(Kind::Tuple, vec![Val::Str("x".into()), Val::Bool(true)]),
                ),
                (
                    Val::Str("it's".into()),
                    Val::Seq(Kind::Tuple, vec![Val::Str("y".into()), Val::Bool(false)]),
                ),
            ]),
        ),
        (
            "_SET".to_string(),
            Val::Seq(
                Kind::Set,
                vec![
                    Val::Str("b".into()),
                    Val::Str("c".into()),
                    Val::Str("a".into()),
                ],
            ),
        ),
        (
            "_FROZEN".to_string(),
            Val::Seq(Kind::FrozenSet, vec![Val::Int(1), Val::Int(2), Val::Int(3)]),
        ),
        (
            "_MIXED_SET".to_string(),
            Val::Seq(
                Kind::FrozenSet,
                vec![Val::Bool(true), Val::Float(2.5), Val::Int(3)],
            ),
        ),
        (
            "_TUPLE_SET".to_string(),
            Val::Seq(
                Kind::FrozenSet,
                vec![
                    Val::Seq(Kind::Tuple, vec![Val::Str("b".into()), Val::Int(1)]),
                    Val::Seq(Kind::Tuple, vec![Val::Str("a".into()), Val::Int(2)]),
                    Val::Seq(Kind::Tuple, vec![Val::Str("a".into()), Val::Int(1)]),
                ],
            ),
        ),
        ("_EMPTY".to_string(), Val::Seq(Kind::List, vec![])),
        ("_EMPTY_DICT".to_string(), Val::Dict(vec![])),
        (
            "_MIXED".to_string(),
            Val::Seq(Kind::List, vec![Val::Int(1), Val::Str("a".into())]),
        ),
        ("_NONE".to_string(), Val::None),
        (
            "_NONES".to_string(),
            Val::Seq(Kind::List, vec![Val::None, Val::None]),
        ),
        ("_BIG".to_string(), Val::Int(9223372036854775808)),
        ("_NEG".to_string(), Val::Int(-9223372036854775808)),
        ("_INF".to_string(), Val::Float(f64::INFINITY)),
        (
            "_FLOATS".to_string(),
            Val::Seq(
                Kind::Tuple,
                vec![
                    Val::Float(0.005),
                    Val::Float(1e-05),
                    Val::Float(1e+16),
                    Val::Float(-0.0),
                    Val::Float(2.5),
                    Val::Float(1e+22),
                ],
            ),
        ),
        (
            "_NESTED_OPT".to_string(),
            Val::Seq(
                Kind::Tuple,
                vec![Val::None, Val::Seq(Kind::List, vec![Val::Int(1)])],
            ),
        ),
        (
            "_QUIRK".to_string(),
            Val::Seq(
                Kind::List,
                vec![
                    Val::Seq(Kind::Tuple, vec![Val::Str("a".into()), Val::None]),
                    Val::Seq(Kind::Tuple, vec![Val::Str("b".into()), Val::Int(2)]),
                ],
            ),
        ),
        (
            "_ONE".to_string(),
            Val::Seq(Kind::Tuple, vec![Val::Str("solo".into())]),
        ),
        (
            "_TUPLE_NONE".to_string(),
            Val::Seq(
                Kind::Tuple,
                vec![Val::Str("a".into()), Val::Int(1), Val::None],
            ),
        ),
        (
            "_BYTES".to_string(),
            Val::Bytes(b"\x00\\z\"\xff\x7f".to_vec()),
        ),
        (
            "_BYTES_LIST".to_string(),
            Val::Seq(
                Kind::List,
                vec![Val::Bytes(b"ab".to_vec()), Val::Bytes(b"\x01".to_vec())],
            ),
        ),
        (
            "_TEXT".to_string(),
            Val::Str("\u{e9}\u{9}\"\\ ~\u{7f}\u{1f600}".into()),
        ),
        (
            "_PAT_B".to_string(),
            Val::Pattern {
                text: Box::new(Val::Bytes(b"a\xff\"\\d".to_vec())),
                flags: 0,
            },
        ),
        (
            "_PAT_S".to_string(),
            Val::Pattern {
                text: Box::new(Val::Str("(?i)x\u{e9}\\w".into())),
                flags: 34,
            },
        ),
        (
            "_PATS".to_string(),
            Val::Dict(vec![
                (
                    Val::Str("one".into()),
                    Val::Pattern {
                        text: Box::new(Val::Str("1".into())),
                        flags: 32,
                    },
                ),
                (
                    Val::Str("it's".into()),
                    Val::Pattern {
                        text: Box::new(Val::Str("2".into())),
                        flags: 32,
                    },
                ),
                (
                    Val::Str("q\"'".into()),
                    Val::Pattern {
                        text: Box::new(Val::Str("2b".into())),
                        flags: 32,
                    },
                ),
                (
                    Val::Bytes(b"k".to_vec()),
                    Val::Pattern {
                        text: Box::new(Val::Bytes(b"3".to_vec())),
                        flags: 0,
                    },
                ),
                (
                    Val::Int(7),
                    Val::Pattern {
                        text: Box::new(Val::Str("4".into())),
                        flags: 32,
                    },
                ),
                (
                    Val::Seq(Kind::Tuple, vec![Val::Int(1), Val::Str("a".into())]),
                    Val::Pattern {
                        text: Box::new(Val::Str("5".into())),
                        flags: 32,
                    },
                ),
                (
                    Val::Seq(Kind::Tuple, vec![Val::Int(1)]),
                    Val::Pattern {
                        text: Box::new(Val::Str("6".into())),
                        flags: 32,
                    },
                ),
                (
                    Val::None,
                    Val::Pattern {
                        text: Box::new(Val::Str("7".into())),
                        flags: 32,
                    },
                ),
                (
                    Val::Float(2.5),
                    Val::Pattern {
                        text: Box::new(Val::Str("8".into())),
                        flags: 32,
                    },
                ),
                (
                    Val::Bool(false),
                    Val::Pattern {
                        text: Box::new(Val::Str("9".into())),
                        flags: 32,
                    },
                ),
                (
                    Val::Str("t\u{9}n\u{a}\\".into()),
                    Val::Pattern {
                        text: Box::new(Val::Str("10".into())),
                        flags: 32,
                    },
                ),
            ]),
        ),
        (
            "_DEEP4".to_string(),
            Val::Seq(
                Kind::List,
                vec![Val::Seq(
                    Kind::List,
                    vec![Val::Seq(
                        Kind::List,
                        vec![Val::Seq(
                            Kind::List,
                            vec![Val::Pattern {
                                text: Box::new(Val::Str("d4".into())),
                                flags: 32,
                            }],
                        )],
                    )],
                )],
            ),
        ),
        (
            "_DEEP5".to_string(),
            Val::Seq(
                Kind::List,
                vec![Val::Seq(
                    Kind::List,
                    vec![Val::Seq(
                        Kind::List,
                        vec![Val::Seq(
                            Kind::List,
                            vec![Val::Seq(
                                Kind::List,
                                vec![Val::Pattern {
                                    text: Box::new(Val::Str("d5".into())),
                                    flags: 32,
                                }],
                            )],
                        )],
                    )],
                )],
            ),
        ),
        (
            "_TUPLE_PATS".to_string(),
            Val::Seq(
                Kind::Tuple,
                vec![
                    Val::Pattern {
                        text: Box::new(Val::Str("t".into())),
                        flags: 34,
                    },
                    Val::Int(5),
                ],
            ),
        ),
        (
            "_DICT_OF_LISTS".to_string(),
            Val::Dict(vec![
                (
                    Val::Str("a".into()),
                    Val::Seq(
                        Kind::List,
                        vec![
                            Val::Pattern {
                                text: Box::new(Val::Str("x".into())),
                                flags: 32,
                            },
                            Val::Pattern {
                                text: Box::new(Val::Str("y".into())),
                                flags: 40,
                            },
                        ],
                    ),
                ),
                (Val::Str("b".into()), Val::Seq(Kind::List, vec![])),
            ]),
        ),
        (
            "GITLEAKS_CMD".to_string(),
            Val::Seq(Kind::List, vec![Val::Str("x".into())]),
        ),
    ]
}

/// (value, Python's repr of it), from Python.
const FLOAT_REPRS: &[(f64, &str)] = &[
    (0.005, "0.005"),
    (1e-05, "1e-05"),
    (0.0001, "0.0001"),
    (1e+16, "1e+16"),
    (1000000000000000.0, "1000000000000000.0"),
    (-0.0, "-0.0"),
    (0.0, "0.0"),
    (0.1, "0.1"),
    (0.30000000000000004, "0.30000000000000004"),
    (0.3333333333333333, "0.3333333333333333"),
    (5e-324, "5e-324"),
    (1.7976931348623157e+308, "1.7976931348623157e+308"),
    (1.2345678901234568e+17, "1.2345678901234568e+17"),
    (1e+22, "1e+22"),
    (9007199254740992.0, "9007199254740992.0"),
    (1.234e-05, "1.234e-05"),
    (2.5, "2.5"),
    (-1.5e-07, "-1.5e-07"),
    (100.0, "100.0"),
    (f64::INFINITY, "inf"),
    (-f64::INFINITY, "-inf"),
    (f64::NAN, "nan"),
    (120.0, "120.0"),
    (1234567890123456.8, "1234567890123456.8"),
];

/// The emit rules on values the rules files do not hold today: Option, tuples, skips, sets
/// sorted as Python sorts them, dict keys of every kind in ALL_PATTERNS's expressions, the
/// depth limit of iter_patterns, RUNTIME names, escapes of text and bytes.
#[test]
fn synthetic_rules_equal_the_python_generator() {
    let got = emit::generate(&synthetic_rules(), "1.2.3", &"0".repeat(64)).unwrap();
    let (want, got) = (compared(SYNTHETIC_EXPECTED), compared(&got));
    for (w, g) in want.iter().zip(&got) {
        assert_eq!(w.1, g.1, "expected line {} and generated line {}", w.0, g.0);
    }
    assert_eq!(want.len(), got.len());
    // The skipped names are skipped for the same reasons.
    let skipped = |t: &str| -> Vec<String> {
        t.lines()
            .filter(|l| l.starts_with("// skipped"))
            .map(String::from)
            .collect()
    };
    let got = emit::generate(&synthetic_rules(), "1.2.3", &"0".repeat(64)).unwrap();
    assert_eq!(skipped(SYNTHETIC_EXPECTED), skipped(&got));
}

#[test]
fn float_repr_is_pythons() {
    for &(v, want) in FLOAT_REPRS {
        assert_eq!(emit::py_float_repr(v), want, "{v:?}");
    }
}

#[test]
fn version_is_the_one_version_line() {
    let v = |s: &str| emit::version_of(s.as_bytes());
    assert_eq!(v("x = 1\nVERSION = \"0.6.0\"\ny = 2\n").unwrap(), "0.6.0");
    assert_eq!(v("VERSION = \"1.2.3-rc1\"").unwrap(), "1.2.3-rc1"); // no newline at the end

    // CRLF (a Windows checkout with autocrlf): one \r before the \n is the line ending, as
    // for build-msi.ps1's Select-String.
    assert_eq!(
        v("x = 1\r\nVERSION = \"1.2.3\"\r\ny = 2\r\n").unwrap(),
        "1.2.3"
    );
    assert_eq!(v("VERSION = \"1.2.3\"\r").unwrap(), "1.2.3");
    for bad in [
        "",                                             // none
        "VERSION = '0.6.0'\n",                          // not the line the scripts read
        " VERSION = \"0.6.0\"\n",                       // not at the start of the line
        "VERSION = \"0.6.0\"\r\r\n",                    // only one \r is a line ending
        "VERSION = \"0.6.0\" \r\n",                     // text after the literal
        "VERSION = \"0.6.0\"\nVERSION = \"0.7.0\"\r\n", // two
        "VERSION = \"\"\n",                             // empty
        "VERSION = \"a\" + \"b\"\n",                    // not one literal
        "VERSION = \"0.6\\x2e0\"\n",                    // an escape: Python's value would differ
    ] {
        assert!(v(bad).is_err(), "{bad:?}");
    }
    assert!(emit::version_of(b"VERSION = \"\xff\"\n").is_err());
}

#[test]
fn a_rule_named_version_fails() {
    let rules = vec![("VERSION".to_string(), Val::Str("9".into()))];
    assert!(emit::generate(&rules, "1.2.3", "").is_err());
    let rules = vec![(
        "_S".to_string(),
        Val::Seq(Kind::Set, vec![Val::Int(1), Val::Str("a".into())]),
    )];
    assert!(emit::generate(&rules, "1.2.3", "")
        .unwrap_err()
        .contains("_S"));
}
