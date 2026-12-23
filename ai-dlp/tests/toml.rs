//! `aidlp_cli::pytoml` against Python's `tomllib`, and the depth no TOML text goes past
//! (`check-config` on gitleaks.toml: tests/config.rs).

mod common;

use aidlp_cli::pytoml;
use aidlp_scan::json::{self, Node};
use common::Sandbox;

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
    let deepest = deepest_toml(200_000);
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
    }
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
