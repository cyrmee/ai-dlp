//! `aidlp_scan::leaks` against the real gitleaks: the same findings in the same texts. The texts
//! are made here from the rules' own expressions (nothing that looks like a secret is in this
//! file), alone, in lines of settings and code, near misses, and encoded.
//!
//! The real one is `AI_DLP_GITLEAKS`, else `gitleaks` on PATH; without it nothing is checked (an
//! error under `AIDLP_E2E_STRICT=1`). `AIDLP_LEAKS_TEXTS=<file>` compares on the texts of a file
//! too (each ended by a NUL), such as a machine's own.

use aidlp_scan::leaks::{goregex, Rules};
use regex_syntax::hir::{Class, Hir, HirKind};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn checkout() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

fn gitleaks() -> Option<String> {
    let program = std::env::var("AI_DLP_GITLEAKS").unwrap_or_else(|_| "gitleaks".into());
    let runs = Command::new(&program).arg("version").output();
    if runs.is_ok_and(|ran| ran.status.success()) {
        return Some(program);
    }
    let strict = std::env::var_os("AIDLP_E2E_STRICT").is_some_and(|v| v == "1");
    assert!(!strict, "AIDLP_E2E_STRICT=1: no gitleaks");
    eprintln!("skipped: no gitleaks");
    None
}

/// (rule, secret, match, decoded) of each finding.
type Found = BTreeSet<(String, String, String, bool)>;

fn theirs(program: &str, config: Option<&Path>, text: &str) -> Found {
    let dir = tempfile::tempdir().unwrap();
    let (input, report) = (dir.path().join("in"), dir.path().join("out"));
    std::fs::write(&input, text).unwrap();
    let mut cmd = Command::new(program);
    cmd.args(["stdin", "--no-banner", "--log-level", "error"])
        .args(["--exit-code", "0", "--report-format", "json"])
        .arg("--report-path")
        .arg(&report)
        .current_dir(dir.path())
        .stdin(std::fs::File::open(&input).unwrap())
        .stdout(Stdio::null());
    if let Some(config) = config {
        cmd.arg("--config").arg(config);
    }
    assert!(cmd.status().unwrap().success());
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    let text = |f: &serde_json::Value, key: &str| f[key].as_str().unwrap().to_string();
    report
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let tags = f["Tags"].as_array().unwrap();
            let decoded = tags
                .iter()
                .any(|t| t.as_str().unwrap().starts_with("decoded:"));
            (
                text(f, "RuleID"),
                text(f, "Secret"),
                text(f, "Match"),
                decoded,
            )
        })
        .collect()
}

fn ours(rules: &Rules, text: &str) -> Found {
    let found = rules.detect(text).into_iter();
    found
        .map(|f| (f.rule, f.secret, f.matched, f.encoded.is_some()))
        .collect()
}

/// xorshift: the same texts on every run.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) % n as u64) as usize
    }
}

/// A text that the expression matches (but for its anchors).
fn make(hir: &Hir, random: &mut Random, out: &mut String) {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(l) => out.push_str(std::str::from_utf8(&l.0).unwrap()),
        HirKind::Class(Class::Unicode(class)) => {
            let ranges: Vec<(u32, u32)> = class
                .ranges()
                .iter()
                .map(|r| (r.start() as u32, r.end() as u32))
                .collect();
            // ASCII that can be seen, where the class has some.
            let seen: Vec<char> = (0x21..0x7F)
                .filter(|c| ranges.iter().any(|(a, b)| (a..=b).contains(&c)))
                .filter_map(char::from_u32)
                .collect();
            out.push(match seen.len() {
                0 => char::from_u32(ranges[0].0).unwrap(),
                n => seen[random.below(n)],
            });
        }
        HirKind::Class(Class::Bytes(_)) => panic!("a class of bytes"),
        HirKind::Repetition(r) => {
            let (min, more) = (r.min as usize, r.max.map_or(12, |max| max - r.min).min(12));
            for _ in 0..min + random.below(more as usize + 1) {
                make(&r.sub, random, out);
            }
        }
        HirKind::Capture(c) => make(&c.sub, random, out),
        HirKind::Concat(all) => all.iter().for_each(|h| make(h, random, out)),
        HirKind::Alternation(all) => make(&all[random.below(all.len())], random, out),
    }
}

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for three in data.chunks(3) {
        let at = |i: usize| u32::from(three.get(i).copied().unwrap_or(0));
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..4 {
            match i <= three.len() {
                true => out.push(ALPHABET[(bits >> (18 - 6 * i) & 63) as usize] as char),
                false => out.push('='),
            }
        }
    }
    out
}

/// Texts for one expression: what it matches, in the places a secret stands, and changed.
fn texts_of(pattern: &str, keyword: &str, random: &mut Random) -> Vec<String> {
    let hir = regex_syntax::parse(&goregex::translate(pattern).unwrap()).unwrap();
    let mut texts = Vec::new();
    for n in 0..14 {
        let mut value = String::new();
        make(&hir, random, &mut value);
        let v = value.as_str();
        let percent: String = v.bytes().map(|b| format!("%{b:02X}")).collect();
        let unicode: String = v.encode_utf16().map(|c| format!("\\u{c:04x}")).collect();
        texts.push(match n {
            0 => v.to_string(),
            1 => format!("{keyword} = \"{v}\"\nnext line {keyword}"),
            2 => format!("first\r\n\t{keyword}: {v}\r\nlast"),
            3 => format!("é {v}\u{a0}ſ K {keyword}"),
            4 => format!("x={v}; # gitleaks:allow\ny"),
            5 => format!("{keyword}{v}{v}"),
            6 => format!("{keyword}\n{}\nend", base64(format!("a {v} b").as_bytes())),
            7 => format!("{keyword} {} z", hex(v)),
            8 => format!("a\n{keyword} {percent} b\n"),
            9 => format!("{keyword}\n\"{unicode}\" b"),
            10 => format!(
                "{keyword} {}",
                base64(base64(format!("9 {v} 9").as_bytes()).as_bytes())
            ),
            // One character less, and one changed.
            11 => format!("{keyword} '{}'", v.chars().skip(1).collect::<String>()),
            12 => format!("{keyword}='{}' ", v.to_uppercase()),
            _ => format!("<{keyword}>{v}</{keyword}> {}", "=".repeat(random.below(3))),
        });
    }
    texts
}

struct Case {
    config: Option<PathBuf>,
    texts: Vec<String>,
}

/// The rules and kinds of what gitleaks found, and the texts where the two differ.
fn compare(program: &str, case: &Case) -> (Vec<(String, bool)>, Vec<String>) {
    let file = case
        .config
        .as_ref()
        .map(|f| std::fs::read_to_string(f).unwrap());
    let rules = Rules::read(file.as_deref()).unwrap();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results = std::sync::Mutex::new((Vec::new(), Vec::new()));
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(4, usize::from) {
            scope.spawn(|| loop {
                let n = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some(text) = case.texts.get(n) else {
                    return;
                };
                let (want, got) = (
                    theirs(program, case.config.as_deref(), text),
                    ours(&rules, text),
                );
                let mut results = results.lock().unwrap();
                results.0.extend(want.iter().map(|f| (f.0.clone(), f.3)));
                if want != got {
                    // The rules only, and how long: a machine's own texts may be among them.
                    let of = |f: &Found, g: &Found| -> Vec<String> {
                        let only = f.difference(g);
                        only.map(|(r, s, m, d)| {
                            format!("{r} ({}/{}, decoded {d})", s.len(), m.len())
                        })
                        .collect()
                    };
                    let (missed, more) = (of(&want, &got), of(&got, &want));
                    let shown = match std::env::var_os("AIDLP_LEAKS_TEXTS") {
                        None => text.chars().take(300).collect(),
                        Some(_) => String::new(),
                    };
                    results.1.push(format!(
                        "text {n}: missed {missed:?}, more {more:?} {shown:?}"
                    ));
                }
            });
        }
    });
    results.into_inner().unwrap()
}

/// Each rule on its own texts: many small texts in one run of gitleaks would be one text to it.
#[test]
fn every_rule_finds_what_gitleaks_finds() {
    let Some(program) = gitleaks() else { return };
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let mut texts = Vec::new();
    let default = include_str!("../../core/gitleaks/default.toml");
    for file in [default, include_str!("../../core/gitleaks.toml")] {
        let doc: toml::Table = file.parse().unwrap();
        for rule in doc["rules"].as_array().unwrap() {
            let Some(regex) = rule.get("regex") else {
                continue;
            };
            let keyword = rule
                .get("keywords")
                .and_then(|k| k.as_array()?.first()?.as_str());
            texts.extend(texts_of(
                regex.as_str().unwrap(),
                keyword.unwrap_or("id"),
                &mut random,
            ));
        }
    }
    let config = Some(checkout().join("core/gitleaks.toml"));
    let (found, wrong) = compare(
        &program,
        &Case {
            config: config.clone(),
            texts,
        },
    );
    assert!(
        wrong.is_empty(),
        "{} texts:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    // The texts reach every rule that looks at a text, and both ways of finding.
    let names: BTreeSet<&str> = found.iter().map(|(rule, _)| rule.as_str()).collect();
    let file = std::fs::read_to_string(config.as_ref().unwrap()).unwrap();
    let all = Rules::read(Some(&file)).unwrap().rules;
    let never: Vec<&str> = all
        .iter()
        .map(|r| r.id.as_str())
        .filter(|r| !names.contains(r))
        .collect();
    let decoded = found.iter().filter(|(_, decoded)| *decoded).count();
    eprintln!(
        "{} findings, {decoded} decoded; never: {never:?}",
        found.len()
    );
    assert!(never.len() <= 3 && decoded > 400, "{never:?}, {decoded}");
}

/// This repository, and the texts of `AIDLP_LEAKS_TEXTS`, in pieces gitleaks reads at once.
#[test]
fn real_texts() {
    let Some(program) = gitleaks() else { return };
    let mut all: Vec<String> = Vec::new();
    let files = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(checkout())
        .output()
        .unwrap();
    for name in files.stdout.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let file = checkout().join(std::str::from_utf8(name).unwrap());
        all.extend(std::fs::read_to_string(file));
    }
    if let Some(file) = std::env::var_os("AIDLP_LEAKS_TEXTS") {
        let raw = std::fs::read(file).unwrap();
        all.extend(
            raw.split(|b| *b == 0)
                .map(|t| String::from_utf8_lossy(t).into_owned()),
        );
    }
    let mut texts = vec!["# ".to_string()];
    for text in &all {
        let mut rest = text.as_str();
        while !rest.is_empty() {
            let mut end = rest.len().min(90_000);
            while !rest.is_char_boundary(end) {
                end -= 1;
            }
            let (piece, more) = rest.split_at(end);
            if texts.last().unwrap().len() + piece.len() > 95_000 {
                texts.push("# ".to_string()); // never the first bytes of a program
            }
            let last = texts.last_mut().unwrap();
            last.push_str(piece);
            last.push_str("\n\n");
            rest = more;
        }
    }
    let config = Some(checkout().join("core/gitleaks.toml"));
    let (found, wrong) = compare(&program, &Case { config, texts });
    eprintln!("{} findings", found.len());
    assert!(
        wrong.is_empty(),
        "{} texts:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
