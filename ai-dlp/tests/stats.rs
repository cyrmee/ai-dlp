//! `ai-dlp stats` against 0.6.0's `aidlp_tool.py stats EVENTS [--days N]` (what
//! linux/ai-dlp runs, with /var/log/ai-dlp/events.jsonl) on the same scratch event log, and
//! the lines only the Rust version has (README "ALLOWED_DIFFS", `RUST_ONLY_LINES`).

mod common;

use common::{Ran, Sandbox};
use std::ffi::OsString;
use std::path::PathBuf;

const HOUR: i64 = 3_600_000;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn log(sandbox: &Sandbox) -> PathBuf {
    sandbox.path("log/events.jsonl")
}

/// `ai-dlp stats <args>` and 0.6.0's tool, in time zone `tz`. The first line names the
/// minute, so a pair that straddles one is run again.
fn both(sandbox: &Sandbox, args: &[&str], tz: &str) -> (Ran, Ran) {
    let mut py_args = vec![OsString::from("stats"), log(sandbox).into_os_string()];
    py_args.extend(args.iter().map(OsString::from));
    let py_args: Vec<&OsString> = py_args.iter().collect();
    let first = |r: &Ran| r.stdout().lines().next().map(str::to_string);
    let mut pair = None;
    for _ in 0..3 {
        let mut py = sandbox.python("aidlp_tool.py", &py_args);
        py.env("TZ", tz);
        let want = common::run(py, None);
        let mut rs = sandbox.ai_dlp(&[&["stats"], args].concat());
        rs.env("TZ", tz);
        let got = common::run(rs, None);
        let same = first(&got) == first(&want);
        pair = Some((got, want));
        if same {
            break;
        }
    }
    pair.unwrap()
}

/// Both print the same and end the same; returns the output.
fn same_as_0_6_0(sandbox: &Sandbox, args: &[&str], tz: &str, case: &str) -> String {
    let (got, want) = both(sandbox, args, tz);
    assert_eq!(
        got.stdout(),
        want.stdout(),
        "{case}: stdout differs (0.6.0 stderr: {})",
        want.stderr()
    );
    assert_eq!(got.stderr(), want.stderr(), "{case}: stderr");
    assert_eq!(got.code, want.code, "{case}: exit code");
    got.stdout()
}

/// A log with what 0.6.0's reader meets: (`events.jsonl.1`, `events.jsonl`).
fn odd_events(now: i64) -> (Vec<u8>, Vec<u8>) {
    let t = now - HOUR;
    let mut old = String::new();
    // Every five hours of the last 364 days: days on both sides of both DST changes.
    for i in 0..(364 * 24 / 5) {
        let at = now - 364 * 24 * HOUR + i * 5 * HOUR;
        let action = ["allowed", "redacted", "rejected"][(i % 3) as usize];
        old += &format!(
            "{{\"time\":{at},\"action\":\"{action}\",\"host\":\"h{}.example\",\"rules\":{{\"r{}\":1}}}}\n",
            i % 17,
            i % 23
        );
    }
    let long = "x".repeat(1 << 20);
    let lines: Vec<String> = [
        // Not events: other JSON values, a time that is not an int, tests, other actions.
        "[1, 2]", "3", "null", "\"text\"", "{}", "", "not json", "{\"time\":",
        "{\"time\":\"T\",\"action\":\"allowed\",\"host\":\"skipped\"}",
        "{\"time\":T.0,\"action\":\"allowed\",\"host\":\"skipped\"}",
        "{\"time\":1e13,\"action\":\"allowed\",\"host\":\"skipped\"}",
        "{\"time\":true,\"action\":\"allowed\",\"host\":\"skipped\"}",
        "{\"time\":null,\"action\":\"allowed\",\"host\":\"skipped\"}",
        "{\"time\":-T,\"action\":\"allowed\",\"host\":\"skipped\"}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"skipped\",\"test\":true}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"skipped\",\"test\":[0]}",
        "{\"time\":T,\"action\":[\"allowed\"],\"host\":\"skipped\"}",
        "{\"time\":T,\"action\":\"Allowed\",\"host\":\"skipped\"}",
        "{\"time\":T,\"host\":\"skipped\"}",
        "\u{feff}{\"time\":T,\"action\":\"allowed\",\"host\":\"bom\"}",
        // A `test` that is false in every way Python has.
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"t0\",\"test\":0}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"t0\",\"test\":-0.0}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"t0\",\"test\":\"\"}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"t0\",\"test\":{}}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"t0\",\"test\":[]}",
        // A repeated key keeps its last value.
        "{\"time\":1,\"action\":\"allowed\",\"host\":\"skipped\",\"time\":T,\"host\":\"dup\"}",
        // Hosts that are not strings: Python's str().
        "{\"time\":T,\"action\":\"allowed\"}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":null}",
        "{\"time\":T,\"action\":\"redacted\",\"host\":true}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":1.0}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":-12345678901234567890123}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":{\"a\":[1,\"b'c\",null],\"a\":2,\"n\":NaN}}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":[1e400,\"\\u00e9\\n\"]}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"日本語.example\"}",
        // Rules: bool, float, negative and string counts, a long name, not there.
        "{\"time\":T,\"action\":\"redacted\",\"host\":\"r\",\"rules\":{\"yes\":true,\"no\":false,\"f\":2.5,\"s\":\"3\",\"neg\":-4,\"n\":7}}",
        "{\"time\":T,\"action\":\"redacted\",\"host\":\"r\",\"rules\":{\"日本LONG\":2}}",
        "{\"time\":T,\"action\":\"redacted\",\"host\":\"r\",\"rules\":[],\"notes\":null}",
        // Reveal events are not requests; the day still counts them.
        "{\"time\":T,\"action\":\"redacted\",\"host\":\"skipped\",\"method\":\"REVEAL\",\"rules\":{\"no-rule\":9}}",
        "{\"time\":T,\"action\":\"redacted\",\"host\":\"ws\",\"method\":\"WS\"}",
        "{\"time\":T,\"action\":\"rejected\",\"host\":\"pin\",\"method\":\"TLS\"}",
        // Notes, and what is not a list of strings.
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"n\",\"notes\":[\"gitleaks failed (x)\",\"scanner error (y) unscanned\",\"z sent unscanned\"]}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"n\",\"notes\":[\"only its readable text\",\"image sent without OCR\",5,null,[\"unscanned\"]]}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"n\",\"notes\":{\"unscanned\":1}}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"n\",\"notes\":\"unscanned\"}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"HOSTLONG\"}",
        // Line ends inside a line, as str.splitlines() sees them.
        "{\"time\":T,\"action\":\"allowed\",\u{2028}\"host\":\"skipped\"}",
        "{\"time\":T,\"action\":\"allowed\",\"host\":\"cr\"}\r",
    ]
    .iter()
    .map(|l| {
        l.replace("HOSTLONG", &long)
            .replace("LONG", &"L".repeat(80))
            .replace("T,", &format!("{t},"))
            .replace("T.0", &format!("{t}.0"))
            .replace("\"T\"", &format!("\"{t}\""))
    })
    .collect();
    let mut new = lines.join("\n").into_bytes();
    // Bytes that are not UTF-8, a line with NULs (UTF-16 to json.loads(bytes)), a cut line.
    new.extend(format!("\n{{\"time\":{t},\"action\":\"allowed\",\"host\":\"b").as_bytes());
    new.extend(b"\xff\xe2\x82.example\"}\n{\0}\0\n");
    new.extend(format!("{{\"time\":{t},\"action\":\"allo").as_bytes());
    (old.into_bytes(), new)
}

#[test]
fn stats_matches_0_6_0_on_odd_events() {
    let sandbox = Sandbox::new("stats-odd");
    // No log at all, then only the rotated one, then both.
    let out = same_as_0_6_0(&sandbox, &[], "UTC", "no log");
    assert!(out.contains("  requests inspected      0\n"), "{out}");
    let (old, new) = odd_events(now_ms());
    sandbox.write("log/events.jsonl.1", old);
    same_as_0_6_0(&sandbox, &["--days", "365"], "UTC", "the rotated log alone");
    sandbox.write("log/events.jsonl", new);
    for tz in ["UTC", "America/New_York", "Asia/Kathmandu"] {
        for days in ["365", "7", "1"] {
            let out = same_as_0_6_0(&sandbox, &["--days", days], tz, &format!("{tz} {days}"));
            assert!(!out.contains("skipped"), "{out}");
        }
    }
    // The odd lines a few at a time: the lists' limits (15 hosts) hide none of them.
    std::fs::remove_file(sandbox.path("log/events.jsonl.1")).unwrap();
    let (_, new) = odd_events(now_ms());
    let lines: Vec<&[u8]> = new.split_inclusive(|&b| b == b'\n').collect();
    let mut all = String::new();
    for (i, group) in lines.chunks(6).enumerate() {
        sandbox.write("log/events.jsonl", group.concat());
        all += &same_as_0_6_0(&sandbox, &[], "UTC", &format!("group {i}"));
    }
    for host in [
        "t0",
        "dup",
        "None",
        "True",
        "1.0",
        "{'a': 2, 'n': nan}",
        "日本語.example",
        "cr",
    ] {
        assert!(all.contains(&format!("\n  {host} ")), "{host}: {all}");
    }
    assert!(!all.contains("skipped"), "{all}");
    // A log that cannot be read counts as none.
    std::fs::remove_file(log(&sandbox)).unwrap();
    std::fs::create_dir(log(&sandbox)).unwrap();
    same_as_0_6_0(&sandbox, &["--days", "365"], "UTC", "the log is a folder");
}

/// Where 0.6.0 stops with a traceback: nothing on stdout, one line on stderr, exit 1.
#[test]
fn stats_tracebacks_are_one_line() {
    let sandbox = Sandbox::new("stats-tracebacks");
    let t = now_ms() - HOUR;
    for (case, extra) in [
        ("notes is a number", "\"notes\":5".to_string()),
        ("notes is true", "\"notes\":true".to_string()),
        ("rules is a list", "\"rules\":[1]".to_string()),
        ("rules is a string", "\"rules\":\"x\"".to_string()),
        (
            "a time past the calendar",
            format!("\"time\":1{}", "0".repeat(30)),
        ),
    ] {
        let line = format!("{{\"time\":{t},\"action\":\"allowed\",\"host\":\"h\",{extra}}}\n");
        sandbox.write("log/events.jsonl", line);
        let (got, want) = both(&sandbox, &[], "UTC");
        assert_eq!((want.code, want.stdout().as_str()), (1, ""), "{case}");
        assert_eq!((got.code, got.stdout().as_str()), (1, ""), "{case}");
        let err = got.stderr();
        assert!(
            err.starts_with("ai-dlp: cannot read the event log: ") && err.lines().count() == 1,
            "{case}: {err}"
        );
    }
}

#[test]
fn days_argument() {
    let sandbox = Sandbox::new("stats-days");
    for args in [
        &["--days", "x"][..],
        &["--days"],
        &["--days", ""],
        &["--days", "1.5"],
        &["--days", "1__0"],
        &["--days", "--days", "3"],
        &["--days", "0"],
        &["--days", "-3"],
        &["--days", "400"],
        &["--days", "99999999999999999999999"],
        &["--days", " +3 "],
        &["--days", "\u{1f}7"],
        &["--days", "\u{1f}１"],
        &["--days", "1_0"],
        &["--days", "１６"],
        &["--days", "٣"],
        &["--other", "--days", "2", "--days", "9"],
        &["--other"],
    ] {
        same_as_0_6_0(&sandbox, args, "UTC", &format!("{args:?}"));
    }
}

/// The notes of the Rust proxy (README "Never unscanned"), each counted once under its
/// kind; `refused` events; and 0.6.0's own fallback notes, still in the log after an
/// upgrade, which count nowhere: Python scanned those requests in full.
#[test]
fn stats_kinds_and_refused() {
    let sandbox = Sandbox::new("stats-kinds");
    let t = now_ms() - HOUR;
    let event = |action: &str, note: &str| {
        format!("{{\"time\":{t},\"action\":\"{action}\",\"host\":\"h\",\"notes\":[\"{note}\"]}}\n")
    };
    let rules = "redacted with ai-dlp's built-in rules only";
    let python = "scanned by the Python engine";
    let mut events = String::new();
    for note in [
        "Rust scan engine declined (deep); scanned in every readable form with all rules".into(),
        "Rust scan engine declined (deep); content removed (it could not be redacted in place)".into(),
        "Rust scan engine declined (deep); content removed (it could not be scanned)".into(),
        format!("Rust scan engine failed (error); {rules}"),
        format!("Rust scan engine failed (panic); {rules}"),
        "Rust scan engine failed (panic); content removed, not scanned".into(),
        format!("Rust scan engine did not answer in 360 s while busy; {rules}"),
        format!("Rust scan engine did not answer in 360 s and no other scan ended (hung); {rules}"),
        format!("Rust scan engine failed (crash on an earlier try); {rules}"),
        "the proxy stopped while this request body was in its last resort: content removed, not scanned".into(),
        format!("Rust scan engine declined (deep); {python}"),
        format!("Rust scan engine failed (TimeoutError); {python}"),
        format!("Rust scan engine too busy (TimeoutError); {python}"),
    ] {
        events += &event("allowed", &note);
    }
    events += &event("refused", "400: bad");
    events += &event("refused", "415: bad");
    sandbox.write("log/events.jsonl", &events);
    let out = sandbox.run(&["stats"]);
    assert_eq!((out.code, out.stderr().as_str()), (0, ""));
    let out = out.stdout();
    assert!(out.contains("  requests inspected      13\n"), "{out}");
    assert!(
        out.contains(
            "  certificates refused    0\n  requests refused        2  (by ai-dlp itself, \
             nothing was sent; repeats in 10 minutes count once)\n"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "\n\nNot scanned by the engine alone (see the proxy's log):\n\
             \x20 declined     3  by design: scanned in every readable form with all rules\n\
             \x20 last resort  5  the engine failed or did not answer in time: built-in rules and listed values only\n\
             \x20 crash guard  1  the body crashed the proxy on an earlier try: built-in rules and listed values only\n\n"
        ),
        "{out}"
    );
    assert!(!out.contains("Python"), "{out}");

    // Only 0.6.0's notes: no section.
    sandbox.write(
        "log/events.jsonl",
        event(
            "allowed",
            &format!("Rust scan engine declined (deep); {python}"),
        ),
    );
    let out = sandbox.run(&["stats"]).stdout();
    assert!(
        !out.contains("engine") && !out.contains("requests refused"),
        "{out}"
    );
}
