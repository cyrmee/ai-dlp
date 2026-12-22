//! `ai-dlp team check-policy` and `ai-dlp team` against 0.6.0's `aidlp_team.py`
//! (`validate_policy`, `cmd_check_policy`, `status_lines`), and the parts Task 13's sync
//! shares with them: team.conf, the policy, the state and ISO dates.

mod common;

use aidlp_cli::team::{conf, policy, state::State};
use aidlp_cli::{isodate, pytoml};
use aidlp_scan::json::{self, Node};
use common::{Ran, Sandbox};
use std::ffi::{OsStr, OsString};
use std::path::Path;

/// The rules every document is checked against (`gitleaks.toml` in the config folder): ids
/// that are a string, an int, a float, a date, and a rule without one.
const BASE_RULES: &str = "\
[[rules]]\nid = \"base-rule\"\nregex = 'x'\n[[rules]]\nid = 7\nregex = 'x'\n\
[[rules]]\nid = 2.5\nregex = 'x'\n[[rules]]\nid = 2020-01-02\nregex = 'x'\n[[rules]]\nregex = 'x'\n";

/// A policy document with `rest` after its version and serial.
fn doc(rest: &str) -> String {
    format!("{{\"version\": 1, \"serial\": 3{rest}}}")
}

/// A policy document whose only other field is `rules`, the TOML text `toml`.
fn rules(toml: &str) -> String {
    let mut text = Vec::new();
    json::write_string(&mut text, toml.as_bytes(), true);
    doc(&format!(
        ", \"rules\": {}",
        String::from_utf8(text).unwrap()
    ))
}

/// The documents: each field with values 0.6.0 takes and values it refuses, at the limits of
/// serial, domains, allow and the rules' length; the rules with TOML dates and times, floats
/// and nesting on which the two parsers agree. Not here: what Rust alone refuses
/// (`stricter_than_0_6_0`), and dates and times in full (`toml_dates_match_tomllib`).
fn documents() -> Vec<String> {
    let list = |n: usize, item: &str| vec![item; n].join(", ");
    let long = |n: usize| "a".repeat(n);
    let mut docs: Vec<String> = [
        // Not a policy.
        "[]", "3", "null", "\"text\"", "{}", "{\"version\": 2, \"serial\": 1}",
        "{\"version\": \"1\", \"serial\": 1}",
        // Python's 1 == 1.0 == True.
        "{\"version\": 1.0, \"serial\": 1}", "{\"version\": true, \"serial\": 1}",
        // A repeated key: the last one counts.
        "{\"version\": 2, \"serial\": 1, \"version\": 1, \"serial\": 9}",
        // Serials.
        "{\"version\": 1}",
        "{\"version\": 1, \"serial\": true}", "{\"version\": 1, \"serial\": 1.0}",
        "{\"version\": 1, \"serial\": 0}", "{\"version\": 1, \"serial\": -1}",
        "{\"version\": 1, \"serial\": 9007199254740991}",
        "{\"version\": 1, \"serial\": 9007199254740992}",
        "{\"version\": 1, \"serial\": 99999999999999999999999999999999999999999999}",
        "{\"version\": 1, \"serial\": \"7\"}", "{\"version\": 1, \"serial\": null}",
        // Everything wrong at once: the order of the problems.
        "{\"zz\": 1, \"rules\": 1, \"allow\": 1, \"options\": 1, \"domains\": 1, \"expires\": 1, \"serial\": 0, \"version\": 1, \"\u{e9}\": 1, \"Zed\": 1, \"\u{1f600}\": 1, \"\u{ffee}\": 1}",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for expires in [
        "null",
        "\"20990630\"",
        "\"2099-W26-1\"",
        "\"2099W26\"",
        "\"2027-06-31\"",
        "20270630",
        "\"2001-01-01\"",
        "\"2001-W01-1\"",
        "\"\"",
        "\"2099-06-30T00:00\"",
        "false",
        "[]",
    ] {
        docs.push(doc(&format!(", \"expires\": {expires}")));
    }
    for domains in [
        "[]".to_string(),
        "null".into(),
        "\"example.org\"".into(),
        "{\"example.org\": 1}".into(),
        format!("[{}]", list(200, "\"example.org\"")),
        format!("[{}]", list(201, "\"example.org\"")),
        "[1, null, [\"example.org\"], true]".into(),
        "[\"b.example.org.\", \"A.Example.ORG..\", \"b.example.org\", \"example.org\\n\"]".into(),
        "[\"it's\", \"\", \"*.example.org\", \"b\u{fc}cher.example\", \"\\ud800.org\", \"\u{212a}elvin.org\"]".into(),
        format!("[\"{}\"]", "\u{e9}'\\t".repeat(60)),
        format!("[\"{}.org\", \"{}.org\"]", long(63), long(64)),
    ] {
        docs.push(doc(&format!(", \"domains\": {domains}")));
    }
    for options in [
        "{}",
        "null",
        "[[\"reveal\", \"off\"]]",
        "{\"reveal\": 0}",
        "{\"reveal\": \"on\"}",
        "{\"REVEAL\": \"OFF\", \"Pii-Email\": \"On\", \"email-allow\": \"Corp.Example,x.org\"}",
        "{\"pii-card\": \"on\", \"reveal\": \"off\", \"PII-CARD\": \"off\"}",
        "{\"scan-engine\": \"python\", \"containers\": \"on\", \"pii-bogus\": \"on\", \"it's\": \"\"}",
        "{\"pii-email\": \"maybe\", \"email-allow\": \"a b\", \"pii-card\": \" on\", \"reveal\": \"o'ff\"}",
    ] {
        docs.push(doc(&format!(", \"options\": {options}")));
    }
    for allow in [
        "null".to_string(),
        "\"TESTVALUE-1\"".into(),
        "[\"TESTVALUE-1\", \"TESTVALUE-2\", \"TESTVALUE-1\", \"TESTVALUE-\u{e9}\u{1f600}\"]".into(),
        format!("[{}]", list(5000, "\"TESTVALUE-1\"")),
        format!("[{}]", list(5001, "\"TESTVALUE-1\"")),
        format!("[\"{}\"]", "\u{65e5}".repeat(512)),
        format!("[\"{}\"]", "\u{65e5}".repeat(513)),
        "[\"TESTVALUE-1\\nTESTVALUE-2\"]".into(),
        "[\"TESTVALUE-1\\r\"]".into(),
        "[\"TESTVALUE-1\\u2028\"]".into(),
        "[\"\"]".into(),
        "[\"TESTVALUE-1\", 5]".into(),
    ] {
        docs.push(doc(&format!(", \"allow\": {allow}")));
    }
    docs.push(doc(
        ", \"rules\": null, \"comment\": [\"any\", {\"thing\": 1}]",
    ));
    let filler = |bytes: usize| format!("# {}", "\u{e9}".repeat((bytes - 2) / 2));
    for toml in [
        String::new(),
        filler(200_000),
        filler(200_002),
        "[[rules]]\nid = \"a\"\nregex = '''x'''\n[[rules]]\nid = \"b\"\npath = 'p'\n".into(),
        "[extend]\nuseDefault = true\n".into(),
        "title = \"t\"\n[allowlist]\npaths = ['x']\n[[rules]]\nid = \"a\"\nregex = 'x'\n".into(),
        "[[rules]]\nid = \"a\"\n[[rules]]\nregex = 'x'\n[[rules]]\nid = \"\"\nregex = 'x'\n[[rules]]\nid = 0\nregex = 'x'\n".into(),
        // Ids the base rules have, by Python's equality.
        "[[rules]]\nid = \"base-rule\"\nregex = 'x'\n[[rules]]\nid = \"Base-rule\"\nregex = 'x'\n".into(),
        "[[rules]]\nid = 7\nregex = 'x'\n[[rules]]\nid = 7.0\nregex = 'x'\n[[rules]]\nid = 8\nregex = 'x'\n".into(),
        "[[rules]]\nid = 2.5\nregex = 'x'\n[[rules]]\nid = 2020-01-02\nregex = 'x'\n".into(),
        // Where Python raises: what came before stays.
        "[[rules]]\nid = [1]\nregex = 'x'\n".into(),
        "rules = [{regex = 'x'}, 3, {id = 'base-rule', regex = 'x'}]\n".into(),
        "rules = 3\n".into(),
        "rules = \"text\"\n".into(),
        "rules = \"\"\n".into(),
        "[rules]\nid = 'x'\n".into(),
        "rules = {}\nx = 1\n".into(),
        // Not TOML, or not quite.
        "[[rules]\n".into(),
        "a = 1\na = 2\n".into(),
        "\u{feff}a = 1\n".into(),
        "[[rules]]\r\nid = \"a\"\r\nregex = '''x\r\ny'''\r\n".into(),
        "a = 1\rb = 2\n".into(),
        "rules = '''x\ry'''\n".into(),
        "# c\rd\n".into(),
        "a = 1\r".into(),
        // Dates and times no calendar or clock has, at any depth.
        "[[rules]]\nid = \"a\"\nregex = 'x'\nd = 0000-01-01\n".into(),
        "[[rules]]\nid = \"a\"\nregex = 'x'\nd = 07:32:60\n".into(),
        "[[rules]]\nid = \"a\"\nregex = 'x'\nd = 2020-01-02T23:59:60\n".into(),
        "[[rules]]\nid = \"a\"\nregex = 'x'\nd = [1, {b.c = [0000-02-29T00:00:00Z]}]\n".into(),
        "[[rules]]\nid = \"a\"\nregex = 'x'\n[rules.x.y]\nz = {t = 23:59:60.5}\n".into(),
        "[[rules]]\nid = \"a\"\nregex = 'x'\nd = [0001-01-01, 23:59:59.999999999, 2020-02-29 00:00:00-23:59]\n".into(),
        // Floats and nesting both take.
        "[[rules]]\nid = \"a\"\nregex = 'x'\nf = [1e308, -inf, nan, 5e-324, 1e-999]\n".into(),
        format!("[[rules]]\nid = \"a\"\nregex = 'x'\nn = {}{}\n", "[".repeat(75), "]".repeat(75)),
        format!("[[rules]]\nid = \"a\"\nregex = 'x'\nk.{} = {{a.b = {{c.d = 1}}}}\n", ["k"; 70].join(".")),
    ] {
        docs.push(rules(&toml));
    }
    docs
}

/// 0.6.0's answers for the policy files `files`, one JSON line each: the policy and its
/// problems (`validate_policy` with the base rules of the config folder), and what
/// `cmd_check_policy` prints and returns.
const DRIVER: &str = r#"
import contextlib, io, json
from pathlib import Path
import aidlp_team as t
conf = Path(sys.argv[1])
for name in sys.argv[2:]:
    path = Path(name)
    policy, problems = t.validate_policy(json.loads(path.read_bytes()), t.base_rule_ids(conf))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = t.cmd_check_policy(path, conf)
    print(json.dumps([policy, problems, out.getvalue(), code]))
"#;

fn str_of(node: &Node) -> String {
    match node {
        Node::Str(s) => String::from_utf8_lossy(s).into_owned(),
        other => panic!("not a string: {other:?}"),
    }
}

/// `text` with every parser message (`not valid TOML (...)`) cut at its parenthesis.
fn without_parser_text(text: &str) -> String {
    text.split_inclusive('\n')
        .map(|line| match line.split_once("not valid TOML (") {
            Some((before, _)) => format!("{before}not valid TOML (\n"),
            None => line.to_string(),
        })
        .collect()
}

#[test]
fn validate_matches_0_6_0() {
    let sandbox = Sandbox::new("team-validate");
    sandbox.write("etc/gitleaks.toml", BASE_RULES);
    let base = policy::read_base_rule_ids(&sandbox.path("etc/gitleaks.toml"));
    assert_eq!(base.as_ref().map(Vec::len), Ok(4), "{base:?}");
    let docs = documents();
    let mut args = vec![sandbox.etc().into_os_string()];
    for (n, text) in docs.iter().enumerate() {
        args.push(
            sandbox
                .write(&format!("policies/{n}.json"), text)
                .into_os_string(),
        );
    }
    let refs: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let want = common::run(sandbox.python_code(DRIVER, &refs), None);
    assert_eq!(want.code, 0, "{}", want.stderr());
    let want = want.stdout();
    let want: Vec<&str> = want.lines().collect();
    assert_eq!(want.len(), docs.len());
    let mut accepted = 0;
    for ((n, text), want) in docs.iter().enumerate().zip(want) {
        let shown: String = text.chars().take(200).collect();
        let Ok(Node::Array(want)) = json::parse(want.as_bytes()) else {
            panic!("{shown}: {want}");
        };
        let [want_policy, Node::Array(want_problems), want_out, want_code] = &want[..] else {
            panic!("{shown}: {want:?}");
        };
        let got_doc = policy::parse(text.as_bytes()).expect("JSON");
        let (got, problems) = policy::validate(Some(&got_doc), &base);
        let lines = |all: Vec<String>| without_parser_text(&(all.join("\n") + "\n"));
        assert_eq!(
            lines(problems.clone()),
            lines(want_problems.iter().map(str_of).collect()),
            "{shown}: problems"
        );
        if *want_policy != Node::Object(vec![]) {
            assert_eq!(
                json::dumps(&got.to_node()),
                json::dumps(want_policy),
                "{shown}: the normalised policy"
            );
        }
        let ran = sandbox.run(&["team", "check-policy", args[n + 1].to_str().unwrap()]);
        assert_eq!(
            without_parser_text(&ran.stdout()),
            without_parser_text(&str_of(want_out)),
            "{shown}: output"
        );
        assert_eq!(ran.stderr(), "", "{shown}");
        assert_eq!(Node::Int(ran.code.to_string()), *want_code, "{shown}");
        accepted += usize::from(ran.code == 0);
        // A value the policy allows is never shown, not by Debug either.
        for text in [
            ran.stdout(),
            problems.join("\n"),
            format!("{got:?}"),
            format!("{got:#?}"),
        ] {
            assert!(!text.contains("TESTVALUE"), "{shown}: an allow value shown");
        }
    }
    assert!(accepted > 20 && accepted < docs.len() - 30, "{accepted}");
}

/// A TOML text of `bytes` bytes at most, whose values nest as deep as the parser's own caps
/// let them, all forms combined: arrays of tables on every part of a 79-part header, a
/// 79-part key, then 79 inline tables of 79-part keys. Repeated until the size is reached.
fn deepest_toml(bytes: usize) -> String {
    let path = |k: &str| [k; 79].join(".");
    let mut out = String::new();
    for n in 1..=79 {
        out += &format!("[[{}]]\n", ["a"; 79][..n].join("."));
    }
    let nested = format!(
        "{}1{}",
        format!("{{{} = ", path("c")).repeat(79),
        "}".repeat(79)
    );
    let mut n = 0;
    loop {
        let line = format!("k{n}.{} = {nested}\n", ["b"; 78].join("."));
        if out.len() + line.len() > bytes {
            assert!(n > 0, "room for one");
            return out;
        }
        out += &line;
        n += 1;
    }
}

/// No TOML text ends the process (a stack overflow aborts, and nothing can catch it): the
/// deepest values the parser builds are refused, on a small stack too.
#[test]
fn deep_toml_is_refused_not_fatal() {
    let sandbox = Sandbox::new("team-deep");
    sandbox.write("etc/gitleaks.toml", BASE_RULES);
    let deepest = deepest_toml(policy::MAX_RULES_BYTES);
    assert!(deepest.len() > 180_000, "{}", deepest.len());
    let nest =
        |open: &str, n: usize, close: &str| format!("x = {}1{}\n", open.repeat(n), close.repeat(n));
    let key = format!("{{{} = ", ["a"; 79].join("."));
    let mixed = format!("[{{{} = ", ["a"; 79].join("."));
    let refused = "nested deeper than 100 levels";
    for (toml, want) in [
        (deepest.clone(), refused),
        // Cut off, so the parser fails with the values built.
        (deepest[..deepest.len() - 2].to_string(), ""),
        (nest(&key, 79, "}"), refused),
        (nest(&key, 25, "}"), refused),
        (nest(&mixed, 39, "}]"), refused),
        (nest(&key, 5_000, "}"), ""),
        (nest("[", 90_000, "]"), ""),
        (format!("{} = 1\n", ["a"; 90_000].join(".")), ""),
        // What only looks deep, in strings and comments, is not.
        (
            format!(
                "# {}\nx = \"\"\"{}\"\"\"\n",
                nest(&key, 9, "}").trim(),
                deepest
            ),
            "ok",
        ),
    ] {
        let shown: String = toml.chars().take(60).collect();
        // The caller's stack does not matter.
        let got = std::thread::Builder::new()
            .stack_size(256 << 10)
            .spawn({
                let toml = toml.clone();
                move || pytoml::loads(&toml).map(|_| ())
            })
            .unwrap()
            .join()
            .unwrap();
        match want {
            "ok" => assert_eq!(got, Ok(()), "{shown}"),
            _ => assert!(
                got.as_ref().is_err_and(|e| e.to_string().contains(want)),
                "{shown}: {got:?}"
            ),
        }
        if toml.len() <= policy::MAX_RULES_BYTES && want != "ok" {
            let file = sandbox.write("p.json", rules(&toml));
            let ran = sandbox.run(&["team", "check-policy", file.to_str().unwrap()]);
            assert_eq!(ran.code, 1, "{shown}: {}", ran.stderr());
            assert!(
                ran.stdout().starts_with("  FAIL  rules: not valid TOML ("),
                "{}",
                ran.stdout()
            );
            assert_eq!(ran.stderr(), "", "{shown}");
        }
    }
    // The base rules are read the same way (for a policy with a rule of its own).
    sandbox.write("etc/gitleaks.toml", &deepest);
    let rule = "[[rules]]\nid = \"own\"\nregex = 'x'\n";
    let file = sandbox.write("p.json", rules(rule));
    let ran = sandbox.run(&["team", "check-policy", file.to_str().unwrap()]);
    assert_eq!(ran.code, 1, "{}", ran.stderr());
    assert!(ran.stdout().contains(refused), "{}", ran.stdout());
}

/// What 0.6.0 accepts and Rust refuses in the rules (README "Differences").
#[test]
fn stricter_than_0_6_0() {
    let sandbox = Sandbox::new("team-stricter");
    let head = "[[rules]]\nid = \"a\"\nregex = 'x'\n";
    for extra in [
        "n = 9223372036854775808\n".to_string(),
        "f = 1e999\n".into(),
        format!("n = {}{}\n", "[".repeat(100), "]".repeat(100)),
        // The key the parser marks its own dates with, however it is written.
        "d = {\"$__toml_private_datetime\" = \"2020-01-02\"}\n".into(),
        "d = {\"\\u0024__toml_private\\U0000005fdatetime\" = \"2020-01-02\"}\n".into(),
    ] {
        let file = sandbox.write("p.json", rules(&format!("{head}{extra}")));
        let (got, want) = both_check(&sandbox, &[file.to_str().unwrap()], &[]);
        assert_eq!((got.code, want.code), (1, 0), "{extra}: {}", want.stdout());
        assert!(
            got.stdout().starts_with("  FAIL  rules: not valid TOML ("),
            "{}",
            got.stdout()
        );
    }
}

/// The base rules' ids fail closed: a gitleaks.toml that is there and cannot be used refuses
/// every policy with rules of its own (0.6.0 takes it as having no ids, so a policy could reuse one). A missing
/// one is no ids, as in 0.6.0.
#[test]
fn unusable_base_rules_refuse_the_policy() {
    let sandbox = Sandbox::new("team-base");
    let clash = "[[rules]]\nid = \"base-rule\"\nregex = 'x'\n";
    let file = sandbox.write("p.json", rules(clash));
    let file = file.to_str().unwrap();
    let ran = sandbox.run(&["team", "check-policy", file]);
    assert_eq!(ran.code, 0, "no gitleaks.toml: {}", ran.stdout());
    let rules_file = sandbox.path("etc/gitleaks.toml");
    let shown = rules_file.display().to_string();
    let start = format!("  FAIL  rules: cannot check their ids against {shown}: ");
    for (extra, clashes) in [
        ("n = 1e999\n", true),
        ("n = 99999999999999999999\n", true),
        ("not toml", false),
        ("[[rules]]\nid = [1]\n", false),
        ("[[rules]]\nid = 0000-01-01\n", false),
        ("\u{feff}", false),
    ] {
        let text = if extra == "\u{feff}" {
            format!("{extra}{clash}")
        } else {
            format!("{clash}{extra}")
        };
        sandbox.write("etc/gitleaks.toml", &text);
        let (got, want) = both_check(&sandbox, &[file], &[]);
        assert!(
            got.stdout().starts_with(&start),
            "{extra}: {}",
            got.stdout()
        );
        assert_eq!((got.code, got.stdout().lines().count()), (1, 1), "{extra}");
        assert_eq!(want.code == 1, clashes, "{extra}: {}", want.stdout());
    }
    // Not UTF-8, and a folder: there, and not readable as rules.
    sandbox.write("etc/gitleaks.toml", b"\xff");
    assert!(
        sandbox
            .run(&["team", "check-policy", file])
            .stdout()
            .starts_with(&start)
    );
    std::fs::remove_file(&rules_file).unwrap();
    std::fs::create_dir(&rules_file).unwrap();
    let ran = sandbox.run(&["team", "check-policy", file]);
    assert_eq!(
        ran.stdout(),
        format!("{start}[Errno 21] Is a directory: '{shown}'\n")
    );
    // A policy without rules needs no ids: it is accepted, as in 0.6.0.
    let plain = sandbox.write("plain.json", doc(""));
    let ran = sandbox.run(&["team", "check-policy", plain.to_str().unwrap()]);
    assert_eq!(ran.code, 0, "{}", ran.stdout());
}

/// A policy at the sync's 1 MiB limit is checked in a moment, whatever fills it: the bound
/// is far above what it takes (0.1 s) and far below what a quadratic check took.
#[test]
fn a_large_policy_is_checked_quickly() {
    let options: Vec<String> = (0..85_000).map(|n| format!("\"K{n:05}\":\"\"")).collect();
    let text = doc(&format!(",\"options\":{{{}}}", options.join(",")));
    assert!(
        text.len() > 1_000_000 && text.len() < 1 << 20,
        "{}",
        text.len()
    );
    let parsed = policy::parse(text.as_bytes()).unwrap();
    let start = std::time::Instant::now();
    let (got, problems) = policy::validate(Some(&parsed), &Ok(vec![]));
    let took = start.elapsed();
    assert_eq!((got.options.len(), problems.len()), (85_000, 170_000));
    assert!(took.as_secs() < 15, "{took:?}");
}

/// TOML's dates and times, and what is close to one: the same texts taken, with the same
/// value, as tomllib's.
#[test]
fn toml_dates_match_tomllib() {
    let sandbox = Sandbox::new("toml-dates");
    let mut texts: Vec<String> = [
        "0000-01-01",
        "0000-02-29",
        "0001-01-01",
        "9999-12-31",
        "2020-02-29",
        "2021-02-29",
        "1900-02-29",
        "2000-02-29",
        "2020-04-31",
        "0000-01-01T00:00:00Z",
        "00:00:00",
        "24:00:00",
        "23:59:59",
        "23:59:60",
        "23:60:00",
        "23:59",
        "23:59:59.",
        "23:59:59.5",
        "1:02:03",
        "23:59:59.123456789012",
        "23:59:60.0",
        "07:32:00Z",
        "07:32:00+01:00",
        "2020-01-02T03:04:05",
        "2020-01-02t03:04:05z",
        "2020-01-02 03:04:05",
        "2020-01-02  03:04:05",
        "2020-01-02\t03:04:05",
        "2020-01-02T",
        "2020-01-02 ",
        "2020-01-02 # c",
        "2020-01-02T03:04",
        "2020-01-02T03:04:05.000001+00:00",
        "2020-01-02T03:04:05-00:00",
        "2020-01-02T03:04:05+24:00",
        "2020-01-02T03:04:05-23:59",
        "2020-01-02T03:04:05+23:60",
        "2020-01-02T03:04:05+0100",
        "2020-01-02T03:04:05 Z",
        "2020-01-02T03:04:05Zz",
        "2016-12-31T23:59:60Z",
        "2020-1-2",
        "20-01-02",
        "02020-01-02",
        "2020-01-021",
        "+2020-01-02",
        "2020-01-02_",
        "2020_01-02",
        "[0000-01-01]",
        "{a = [{b = 23:59:60}]}",
        "{a.b = 0000-01-01}",
        "[2020-01-02, 07:32:59]",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // Every pair of characters replaced.
    for base in ["2020-02-29T23:59:59.1+23:59", "0001-01-01", "19:59:50.12"] {
        for (i, j) in (0..base.len()).flat_map(|i| (i..base.len()).map(move |j| (i, j))) {
            for (c, d) in b"01369-:T. Z+"
                .iter()
                .flat_map(|c| b"0269-:Tz. +".map(|d| (*c, d)))
            {
                let mut text = base.as_bytes().to_vec();
                (text[i], text[j]) = (c, d);
                texts.push(String::from_utf8(text).unwrap());
            }
        }
    }
    let input = json::dumps(&Node::Array(
        texts.iter().map(|t| Node::Str(t.clone().into())).collect(),
    ));
    let code = "import json, tomllib\n\
                for s in json.load(sys.stdin):\n    \
                try: print(repr(tomllib.loads('x = ' + s)['x']))\n    \
                except ValueError: print('-')\n";
    let want = common::run(sandbox.python_code(code, &[]), Some(&input));
    assert_eq!(want.code, 0, "{}", want.stderr());
    let want = want.stdout();
    assert_eq!(want.lines().count(), texts.len());
    let mut taken = 0;
    for (text, want) in texts.iter().zip(want.lines()) {
        let got =
            pytoml::loads(&format!("x = {text}")).map_or("-".into(), |t| pytoml::repr(&t["x"]));
        assert_eq!(got, want, "{text:?}");
        taken += usize::from(want != "-");
    }
    assert!(
        taken > 1_000 && taken < texts.len() / 2,
        "{taken} of {}",
        texts.len()
    );
}

/// Text no file can hold (a lone surrogate): 0.6.0 stops with a traceback in the rules, and
/// passes an `allow` value that its sync then cannot write. Both are refused here.
#[test]
fn lone_surrogates_are_refused() {
    let sandbox = Sandbox::new("team-surrogates");
    for (rest, want) in [
        (
            ", \"rules\": \"# \\ud800\"",
            "  FAIL  rules: a TOML string of at most 200000 bytes\n",
        ),
        (
            ", \"allow\": [\"TESTVALUE-\\ud800\"]",
            "  FAIL  allow: a list of at most 5000 one-line values (512 characters at most)\n",
        ),
        (", \"\\ud800\": 1", "  FAIL  unknown fields: \\ud800\n"),
    ] {
        let file = sandbox.write("p.json", doc(rest));
        let ran = sandbox.run(&["team", "check-policy", file.to_str().unwrap()]);
        assert_eq!((ran.stdout().as_str(), ran.code), (want, 1), "{rest}");
        assert_eq!(ran.stderr(), "", "{rest}");
    }
}

/// `ai-dlp team check-policy <args>` and 0.6.0's tool as linux/ai-dlp runs it
/// (`check-policy "${2:-}" /etc/ai-dlp`).
fn both_check(sandbox: &Sandbox, args: &[&str], envs: &[(&str, &str)]) -> (Ran, Ran) {
    let first = OsString::from(args.first().copied().unwrap_or_default());
    let mut py = sandbox.python(
        "aidlp_tool.py",
        &[&"check-policy".into(), &first, &sandbox.etc().into()],
    );
    let mut rs = sandbox.ai_dlp(&[&["team", "check-policy"], args].concat());
    for (k, v) in envs {
        py.env(k, v);
        rs.env(k, v);
    }
    (common::run(rs, None), common::run(py, None))
}

#[test]
fn check_policy_errors_like_python() {
    let sandbox = Sandbox::new("team-errors");
    sandbox.write("policies/ok.json", doc(""));
    sandbox.write("policies/it's.json", "[]");
    let abs = |rel: &str| sandbox.path(rel).display().to_string();
    for args in [
        &["policies/nope.json"][..],
        &[&abs("policies/nope.json")],
        &["./policies//nope\u{e9}\n.json"],
        &["policies"],
        &["policies/ok.json/x"],
        &[""],
        &[],
        // Not errors: the path as pathlib shows it, and more arguments ignored.
        &[".//policies/./ok.json", "more"],
        &["policies/it's.json"],
    ] {
        let (got, want) = both_check(&sandbox, args, &[]);
        assert_eq!(got.stdout(), want.stdout(), "{args:?}");
        assert_eq!(got.code, want.code, "{args:?}");
        assert_eq!(got.stderr(), want.stderr(), "{args:?}");
    }
    let (got, _) = both_check(&sandbox, &[], &[]);
    assert_eq!(got.stdout(), "  FAIL  .: [Errno 21] Is a directory: '.'\n");
    // Not JSON: the parser's own words after the path, with where; never the text itself.
    for (raw, what) in [
        (&b""[..], "not valid JSON: line 1 column 1 (char 0)"),
        (b"TESTVALUE", "not valid JSON: line 1 column 1 (char 0)"),
        (
            b"{\"version\": 1,\n \"\xc3\xa9\": TESTVALUE}",
            "not valid JSON: line 2 column 7 (char 21)",
        ),
        (b"{} TESTVALUE", "not valid JSON: line 1 column 4 (char 3)"),
        (b"\"\xff\"", "not valid UTF-8, UTF-16 or UTF-32 text"),
    ] {
        let path = sandbox
            .write("policies/bad.json", raw)
            .display()
            .to_string();
        let (got, want) = both_check(&sandbox, &[&path], &[]);
        assert_eq!(got.stdout(), format!("  FAIL  {path}: {what}\n"));
        assert!(want.stdout().starts_with(&format!("  FAIL  {path}: ")));
        assert_eq!((got.code, want.code), (1, 1));
    }
    let deep = sandbox.write("policies/deep.json", "[".repeat(100_000));
    let got = sandbox.run(&["team", "check-policy", deep.to_str().unwrap()]);
    assert_eq!(
        got.stdout(),
        format!(
            "  FAIL  {}: nested deeper than 500 levels\n",
            deep.display()
        )
    );
    assert_eq!(got.code, 1);
}

/// "Today" is the local date: a policy that expires today is still good, in any zone.
#[test]
fn expiry_is_by_the_local_date() {
    let sandbox = Sandbox::new("team-expiry");
    let mut seen = std::collections::HashSet::new();
    for days in -1..=1 {
        let at = isodate::today().plus_days(days);
        let file = sandbox.write("p.json", doc(&format!(", \"expires\": \"{}\"", at.iso())));
        for tz in ["UTC", "Pacific/Kiritimati", "Etc/GMT+12"] {
            // Again when midnight passed between the two.
            let same = (0..3).any(|_| {
                let (got, want) = both_check(&sandbox, &[file.to_str().unwrap()], &[("TZ", tz)]);
                seen.insert(got.code);
                (got.stdout(), got.code) == (want.stdout(), want.code)
            });
            assert!(same, "{days} {tz}");
        }
    }
    assert_eq!(seen.len(), 2, "one in force and one expired");
}

#[test]
fn iso_dates_match_python() {
    let sandbox = Sandbox::new("team-dates");
    let mut texts: Vec<String> = [
        "2027-06-30",
        "20270630",
        "2027W26",
        "2027W261",
        "2027-W26",
        "2027-W26-1",
        "2027-W261",
        "2027W26-1",
        "2027-0630",
        "202706-30",
        "2027-06-31",
        "2027-02-29",
        "2028-02-29",
        "1900-02-29",
        "2000-02-29",
        "2027-00-01",
        "2027-13-01",
        "2027-01-00",
        "2027-W00-1",
        "2027-W26-0",
        "2027-W26-8",
        "2020-W53-1",
        "2020-W53-7",
        "2027-W53-1",
        "2026-W53-5",
        "2027-W54-1",
        "9999-W52-5",
        "9999-W52-6",
        "9999-W52-7",
        "9999-12-31",
        "0001-01-01",
        "0001-W01-1",
        "0000-01-01",
        "0000-W01-1",
        "0000-W52-7",
        "2027-W2-1",
        "2027061",
        "2027-06",
        "2027",
        "",
        "202706301",
        " 2027-06-30",
        "2027-06-30 ",
        "-027-06-30",
        "+027-06-30",
        // What follows a whole date in a text of 8 or 10 bytes is not looked at.
        "20270630-1",
        "20270630xx",
        "20270630\u{e9}",
        "2027W2611x",
        "2027W26x",
        "2027-W26xx",
        "2027W26-1x",
        "2027-06-3x",
        "\u{ff12}\u{ff10}\u{ff12}\u{ff17}-06-30",
        "\u{ff12}\u{ff10}27",
        "2027-W26-\u{661}",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // Every week's first and last day over a 400-year cycle's kinds of year.
    for year in 1995..2030 {
        for week in [1, 52, 53] {
            texts.push(format!("{year}-W{week:02}-1"));
            texts.push(format!("{year}W{week:02}7"));
        }
    }
    // Every pair of characters of each form replaced: separators, digits, letters moved.
    for base in [
        "2027-06-30",
        "20270630",
        "2027W26",
        "2027W261",
        "2027-W26",
        "2027-W26-1",
        "2020-W53-7",
        "9999-W52-7",
        "0001-W01-1",
    ] {
        for (i, j) in (0..base.len()).flat_map(|i| (i..base.len()).map(move |j| (i, j))) {
            for (c, d) in b"0179-Wx "
                .iter()
                .flat_map(|c| b"0179-Wx ".map(|d| (*c, d)))
            {
                let mut text = base.as_bytes().to_vec();
                (text[i], text[j]) = (c, d);
                texts.push(String::from_utf8(text).unwrap());
            }
        }
    }
    let input = json::dumps(&Node::Array(
        texts.iter().map(|t| Node::Str(t.clone().into())).collect(),
    ));
    let code = "import datetime, json\n\
                for s in json.load(sys.stdin):\n    \
                try: print(datetime.date.fromisoformat(s).isoformat())\n    \
                except ValueError: print('-')\n";
    let want = common::run(sandbox.python_code(code, &[]), Some(&input));
    assert_eq!(want.code, 0, "{}", want.stderr());
    let want = want.stdout();
    let want: Vec<&str> = want.lines().collect();
    assert_eq!(want.len(), texts.len());
    for (text, want) in texts.iter().zip(want) {
        let got = isodate::from_iso(text.as_bytes()).map_or("-".to_string(), |d| d.iso());
        assert_eq!(got, want, "{text:?}");
    }
    assert_eq!(isodate::from_iso(b"2027063\xff"), None);
}

/// The state is a Python dict: the operations sync_policy and send_report use leave the keys
/// in the same order, and the file is `json.dumps(state, indent=2) + "\n"`.
#[test]
fn state_dict_order_like_python() {
    let sandbox = Sandbox::new("team-state");
    let start = "{\"b\": 1, \"a\": {\"x\": [], \"y\": [1.5, null]}, \"b\": \"\u{e9}\\ud83d\\ude00\\udc80\", \"c\": {}}";
    let code = r#"
import json
s = json.loads(sys.stdin.read())
s["a2"] = 1
s["b"] = 2
gone = s.pop("a", None)
assert s.pop("none", None) is None
s["a"] = gone
s.setdefault("id", "first")
s.setdefault("id", "second")
s.update(c=[], z=True, b=3)
sys.stdout.write(json.dumps(s, indent=2) + "\n")
"#;
    let want = common::run(sandbox.python_code(code, &[]), Some(start.as_bytes()));
    assert_eq!(want.code, 0, "{}", want.stderr());
    let int = |n: i32| Node::Int(n.to_string());
    let text = |s: &str| Node::Str(s.as_bytes().to_vec());
    let mut s = State::parse(start.as_bytes());
    s.set("a2", int(1));
    s.set("b", int(2));
    let gone = s.pop("a").expect("a");
    assert_eq!(s.pop("none"), None);
    s.set("a", gone);
    assert_eq!(s.setdefault("id", text("first")), &text("first"));
    assert_eq!(s.setdefault("id", text("second")), &text("first"));
    s.update([
        ("c", Node::Array(vec![])),
        ("z", Node::Bool(true)),
        ("b", int(3)),
    ]);
    assert_eq!(String::from_utf8(s.to_bytes()).unwrap(), want.stdout());
    assert_eq!(State::parse(&s.to_bytes()), s, "it reads back");
    // Anything but a JSON object in UTF-8 is an empty state, which is written as `{}`.
    for raw in [
        &b""[..],
        b"[1]",
        b"{",
        b"\xff",
        b"\xef\xbb\xbf{\"a\": 1}",
        b"{\"a\": \"\xff\"}",
    ] {
        assert_eq!(State::parse(raw), State::default(), "{raw:?}");
    }
    assert_eq!(State::default().to_bytes(), b"{}\n");
}

/// A public key as `ssh-keygen` writes it: a type, then base64.
fn signer() -> String {
    format!("ssh-ed25519 {}", "AAAA".repeat(17))
}

/// team.conf texts and their problems, against 0.6.0's read_conf and conf_problems.
#[test]
fn conf_and_its_problems_match_0_6_0() {
    let sandbox = Sandbox::new("team-conf");
    let key = signer();
    let mut confs: Vec<String> = [
        "",
        "# nothing\n",
        "no equals\n",
        "Policy-URL = https://a.example/p.json  # c\r\nPOLICY-SIGNER=KEY\rreport-url=https://a/r",
        "policy-url = https://a.example/p\n",
        "policy-url =\nreport-url = \npolicy-signer = x\n",
        "report-url = http://a.example/\nreport-url = https://b.example/r\nother = 1\nit's = 2\n",
        "\u{feff}policy-url = https://a.example/p\n",
        "a = 1 = 2\n = 3\na = 4\n\u{2003}B\u{a0}=\u{2003}x\u{85}c = 5\x0cd = 6\n",
    ]
    .iter()
    .map(|c| c.replace("KEY", &key))
    .collect();
    for url in [
        "https://a.example",
        "https://a.example/",
        "https://a.example:8443/x/y.json",
        "https://a.example:123456/x",
        "https://a.example:/x",
        "https://a.example:8443",
        "https://a.example:80a/x",
        "https://",
        "https:///x",
        "http://a.example/x",
        "HTTPS://a.example/x",
        "https://u@a.example/x",
        "https://a.example/x?q=1",
        "https://a.example/a b",
        "https://a.example/%20~_+-.",
        "https://\u{e9}.example/x",
        "https://a.example:\u{661}/x",
        "https://a.example/\u{e9}",
        "file:///srv/p.json",
        "file:///",
        "file://srv/p.json",
        "file:/srv/p",
        "file:///srv/a b",
        "ftp://a.example/x",
    ] {
        confs.push(format!(
            "report-url = {url}\npolicy-url = {url}\npolicy-signer = {key}\n"
        ));
    }
    for signer in [
        "ssh-ed25519 AAAA=",
        "ssh-ed25519 AAAA===",
        "ssh-ed25519 AAAA====",
        "ssh-ed25519 =",
        "ssh-ed25519",
        "ssh-ed25519  AAAA",
        "ssh-ed25519 AAAA me@host",
        "ssh-ed25519 AA=AA",
        "ssh-rsa AAAA+/9",
        "ssh-dss AAAA",
        "ecdsa-sha2-nistp256 AAAA",
        "ecdsa-sha2-nistp384 AAAA",
        "ecdsa-sha2-nistp521 AAAA",
        "ecdsa-sha2-nistp512 AAAA",
        "sk-ssh-ed25519@openssh.com AAAA",
        "sk-ssh-ed25519@opensshXcom AAAA",
        "sk-ecdsa-sha2-nistp256@openssh.com AAAA",
        "ssh-ed25519 \u{ff21}AAA",
        "",
    ] {
        confs.push(format!(
            "policy-url = https://a.example/p\npolicy-signer = {signer}\n"
        ));
    }
    let args: Vec<OsString> = confs
        .iter()
        .enumerate()
        .map(|(n, c)| sandbox.write(&format!("confs/{n}"), c).into_os_string())
        .collect();
    let refs: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let code = "import json\nfrom pathlib import Path\nimport aidlp_team as t\n\
                for name in sys.argv[1:]:\n    c = t.read_conf(Path(name))\n    \
                print(json.dumps([[list(i) for i in c.items()], t.conf_problems(c)]))\n";
    let want = common::run(sandbox.python_code(code, &refs), None);
    assert_eq!(want.code, 0, "{}", want.stderr());
    let want = want.stdout();
    assert_eq!(want.lines().count(), confs.len());
    let text = |s: &String| Node::Str(s.clone().into());
    for ((text_in, path), want) in confs.iter().zip(&args).zip(want.lines()) {
        let got = conf::read_conf(Path::new(path)).unwrap();
        assert_eq!(got, conf::parse(text_in.as_bytes()).unwrap());
        let node = Node::Array(vec![
            Node::Array(
                got.iter()
                    .map(|(k, v)| Node::Array(vec![text(k), text(v)]))
                    .collect(),
            ),
            Node::Array(conf::conf_problems(&got).iter().map(text).collect()),
        ]);
        assert_eq!(
            String::from_utf8(json::dumps(&node)).unwrap(),
            want,
            "{text_in:?}"
        );
    }
    assert_eq!(conf::read_conf(&sandbox.path("none")), Ok(vec![]));
    // A URL or a key with a line break is refused (0.6.0's `$` takes a final one).
    assert!(!conf::url_ok("https://a.example/x\n") && !conf::signer_ok("ssh-rsa AAAA\n"));
}

/// `ai-dlp team` and 0.6.0's `team-status`: the same lines, or one line where 0.6.0 gives a
/// traceback. Returns the output.
fn same_status(sandbox: &Sandbox, tz: &str, case: &str) -> String {
    let mut py = sandbox.python(
        "aidlp_tool.py",
        &[&"team-status".into(), &sandbox.etc().into()],
    );
    py.env("TZ", tz);
    let want = common::run(py, None);
    let mut rs = sandbox.ai_dlp(&["team"]);
    rs.env("TZ", tz);
    let got = common::run(rs, None);
    assert_eq!(got.stdout(), want.stdout(), "{case}: {}", want.stderr());
    assert_eq!(got.code, want.code, "{case}: {}", got.stderr());
    if want.stderr().contains("Traceback") {
        let err = got.stderr();
        assert!(
            err.starts_with("ai-dlp: cannot read the team settings: ") && err.lines().count() == 1,
            "{case}: {err}"
        );
    } else {
        assert_eq!(got.stderr(), want.stderr(), "{case}");
    }
    got.stdout()
}

#[test]
fn status_matches_0_6_0() {
    let sandbox = Sandbox::new("team-status");
    let none = same_status(&sandbox, "UTC", "no team.conf");
    assert!(none.starts_with("  SKIP  no team policy"), "{none}");
    // No first argument, or an empty one, is the status.
    assert_eq!(sandbox.run(&["team", ""]).stdout(), none);
    let full = format!(
        "policy-url = https://a.example/p.json\npolicy-signer = {}\nreport-url = file:///srv/r\n",
        signer()
    );
    let confs = [
        full.clone(),
        "policy-url = https://a.example/p.json\n".into(),
        "policy-url = http://a.example/p.json\npolicy-signer = x\nmore = 1\n".into(),
        "report-url = https://a.example/r\n".into(),
        "more = 1\n".into(),
    ];
    let states = [
        "",
        "{}",
        "[]",
        "{\"policy_serial\": 7, \"policy_checked\": 1790000000, \"policy_sha256\": \"0123456789abcdef0123\", \"policy_applied\": 1780000000, \"install_id\": \"x\", \"report_until\": 1790000000123}",
        "{\"policy_error\": \"signature missing, wrong or by another key\", \"report_error\": \"no route\\u00e9\", \"policy_serial\": 7, \"policy_sha256\": \"0123456789abcdef\", \"policy_applied\": 1780000000.9}",
        // Values of other types, as Python shows them.
        "{\"policy_error\": [1, \"a'b\", null], \"policy_serial\": {\"a\": true}, \"policy_sha256\": 12345678901234567890, \"policy_applied\": true, \"policy_checked\": -5, \"report_until\": 100000000000}",
        "{\"policy_error\": \"\", \"report_error\": 0, \"policy_serial\": null, \"policy_sha256\": null, \"policy_applied\": 0, \"policy_checked\": \"\", \"report_until\": 100000000001}",
        // Years of other than four digits.
        "{\"policy_applied\": -50000000000, \"policy_checked\": -62000000000, \"report_until\": 9223372036854775808}",
        // Times 0.6.0 stops at.
        "{\"policy_applied\": \"yesterday\", \"report_until\": \"now\"}",
        "{\"policy_checked\": [1], \"report_until\": {\"a\": 1}}",
        "{\"policy_checked\": NaN, \"report_until\": Infinity}",
        "{\"policy_checked\": -1e300, \"report_until\": 1e300}",
    ];
    for conf in &confs {
        sandbox.write("etc/team.conf", conf);
        for state in states {
            sandbox.write("team-state/state.json", state);
            same_status(&sandbox, "America/New_York", &format!("{conf:?} {state}"));
        }
    }
    sandbox.write("etc/team.conf", &full);
    std::fs::remove_file(sandbox.path("team-state/state.json")).unwrap();
    let fresh = same_status(&sandbox, "UTC", "no state");
    assert!(
        fresh.contains("  WARN  team policy serial - (not applied ) from "),
        "{fresh}"
    );
    // Bytes that are not UTF-8: a traceback in team.conf, no state in state.json.
    sandbox.write("team-state/state.json", b"{\"policy_serial\": \"\xff\"}");
    same_status(&sandbox, "UTC", "a state that is not UTF-8");
    sandbox.write("etc/team.conf", b"policy-url = \xff\n");
    assert_eq!(same_status(&sandbox, "UTC", "a conf that is not UTF-8"), "");
}

/// The commands later tasks bring say so, and exit 2 (any other word: the usage, in
/// tests/dispatch.rs).
#[test]
fn other_team_commands_wait() {
    let sandbox = Sandbox::new("team-later");
    for args in [
        &["team", "sync"][..],
        &["team", "policy", "off"],
        &["team", "report", "off"],
    ] {
        let ran = sandbox.run(args);
        assert_eq!((ran.stdout().as_str(), ran.code), ("", 2), "{args:?}");
        assert_eq!(
            ran.stderr(),
            format!(
                "ai-dlp: `ai-dlp team {}` is not in this build yet; nothing was changed\n",
                args[1]
            )
        );
    }
}

/// TOML line ends as tomllib takes them (json strings may hold any).
#[test]
fn toml_line_ends() {
    assert!(pytoml::loads("a = 1\r\nb = 2\r\n").is_ok());
    for bad in [
        "a = 1\rb = 2",
        "a = '''x\ry'''",
        "# c\rd\n",
        "a = 1\r\r\n",
        "a = '''x\r\r\n'''",
        "a = 1\r",
        "\u{feff}a = 1",
    ] {
        assert!(pytoml::loads(bad).is_err(), "{bad:?}");
    }
}

/// Rules the parser's thread could not be started for (no memory for its stack) are refused
/// as unchecked, not as invalid TOML; so are ai-dlp's own rules' ids.
#[test]
fn rules_that_could_not_be_parsed_are_not_called_invalid() {
    let sandbox = Sandbox::new("team-no-thread");
    sandbox.write("etc/gitleaks.toml", BASE_RULES);
    let file = sandbox.write("p.json", rules("[[rules]]\nid = \"own\"\nregex = 'x'\n"));
    let mut cmd = sandbox.ai_dlp(&["team", "check-policy", file.to_str().unwrap()]);
    common::limit_address_space(&mut cmd, 200 << 20);
    let got = common::run(cmd, None);
    let out = got.stdout();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}{}", got.stderr());
    assert!(
        lines[0].starts_with("  FAIL  rules: could not be checked (no thread to parse it: "),
        "{out}"
    );
    assert!(
        lines[1].starts_with("  FAIL  rules: cannot check their ids against ")
            && lines[1].contains(": could not be checked (no thread to parse it: "),
        "{out}"
    );
    assert!(!out.contains("not valid TOML"), "{out}");
    assert_eq!((got.code, got.stderr().as_str()), (1, ""));
}
