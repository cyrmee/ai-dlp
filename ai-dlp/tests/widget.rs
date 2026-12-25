//! `ai-dlp widget` (src/commands/widget.rs), as the bar widget runs it.
#![cfg(feature = "test-harness")]

mod common;

use aidlp_scan::json::{self, Node};
use common::Sandbox;
use std::io::{BufRead, BufReader};

const ID: &str = "1796000000000-0a1b2c3d";

fn ask(sandbox: &Sandbox, args: &[&str]) -> Node {
    let ran = sandbox.run(&[&["widget"], args].concat());
    assert_eq!((ran.code, ran.stderr().as_str()), (0, ""), "{args:?}");
    json::parse(&ran.stdout).unwrap()
}

/// The value at `path` (keys and positions), as JSON.
fn at(node: &Node, path: &[&str]) -> String {
    let mut node = node;
    for key in path {
        node = match node {
            Node::Object(all) => &all.iter().find(|(k, _)| k == key.as_bytes()).unwrap().1,
            Node::Array(all) => &all[key.parse::<usize>().unwrap()],
            other => panic!("{key} in {other:?}"),
        };
    }
    String::from_utf8(json::dumps(node)).unwrap()
}

fn now_ms() -> u128 {
    let now = std::time::SystemTime::now();
    now.duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

fn sandbox(name: &str) -> Sandbox {
    let sandbox = Sandbox::new(name);
    sandbox.fake("systemctl", "echo active");
    sandbox.write("sysroot/etc/systemd/system/ai-dlp-proxy.service", "");
    // The latest version is known: GitHub is not asked.
    let latest = format!("{{\"checked\": {}, \"latest\": \"9.9.9\"}}", now_ms());
    sandbox.write("home/.cache/ai-dlp-widget/latest.json", latest);
    sandbox
}

#[test]
fn the_state() {
    let sandbox = sandbox("widget-state");
    let now = now_ms();
    let old = now - 30 * 86_400_000;
    sandbox.write(
        "log/events.jsonl.1",
        format!("{{\"time\": {old}, \"action\": \"redacted\", \"host\": \"old\"}}\n"),
    );
    sandbox.write(
        "log/events.jsonl",
        format!(
            "{{\"time\": {now}, \"action\": \"redacted\", \"host\": \"a\", \"id\": \"{ID}\", \"rules\": {{\"r\": 2}},
             \"port\": 4000, \"attachments\": [{{\"kind\": \"image\", \"bytes\": 7}}, 5]}}\n\
             {{\"time\": {now}, \"action\": \"allowed\", \"host\": \"b\", \"id\": \"../../x\", \"notes\": [\"n\", 5]}}\n\
             {{\"time\": {now}, \"action\": \"blocked\", \"host\": \"skipped\"}}\nnot json\n\
             {{\"time\": {now}, \"action\": \"refused\", \"host\": \"{}\", \"test\": true, \"attachments\": [{{}}]}}\n",
            "h".repeat(400)
        )
        .replace(",\n             \"port\"", ", \"port\""),
    );
    let plugin = sandbox.path("plugin");
    sandbox.write("plugin/manifest.json", "{\"version\": \"1.4.0\"}");
    sandbox.write("etc/options.conf", "reveal = on\n");
    let state = ask(&sandbox, &["status", plugin.to_str().unwrap()]);
    let is = |path: &[&str], want: &str| assert_eq!(at(&state, path), want, "{path:?}");
    is(&["installed"], "true");
    is(&["proxy"], "\"active\"");
    is(&["firewall"], "\"active\"");
    is(
        &["counts"],
        "{\"allowed\": 1, \"redacted\": 1, \"rejected\": 0, \"refused\": 1, \"attachments\": 1}",
    );
    is(&["version"], &format!("\"{}\"", aidlp_scan::VERSION));
    is(&["latest"], "\"9.9.9\"");
    is(&["widgetVersion"], "\"1.4.0\"");
    is(&["caTrusted"], "false");
    is(&["reveal"], "true");
    is(&["error"], "\"\"");
    // Newest first, nothing unknown, nothing long.
    is(&["recent", "0", "action"], "\"refused\"");
    is(&["recent", "0", "test"], "true");
    is(
        &["recent", "0", "host"],
        &format!("\"{}\"", "h".repeat(253)),
    );
    is(&["recent", "1", "id"], "\"\"");
    is(&["recent", "1", "notes"], "[\"n\"]");
    is(&["recent", "2", "id"], &format!("\"{ID}\""));
    is(&["recent", "2", "rules"], "{\"r\": 2}");
    is(&["recent", "2", "port"], "4000");
    is(&["recent", "2", "attachments", "0", "kind"], "\"image\"");
    is(&["recent", "3", "host"], "\"old\"");

    // A proxy that is not installed.
    std::fs::remove_file(sandbox.path("sysroot/etc/systemd/system/ai-dlp-proxy.service")).unwrap();
    let state = ask(&sandbox, &["status"]);
    assert_eq!(at(&state, &["installed"]), "false");
    assert_eq!(at(&state, &["proxy"]), "\"missing\"");
}

/// The whole stored request, but not the fingerprints beside it.
#[test]
fn a_whole_request() {
    let sandbox = sandbox("widget-request");
    let kept = r#""method": "POST", "host": "h", "path": "/p", "headers": [["a", "b"]], "body": "{\n}", "truncated": false"#;
    sandbox.write(
        &format!("log/requests/{ID}.json"),
        format!(r#"{{"id": "{ID}", {kept}, "redactions": [{{"fp": "x"}}]}}"#),
    );
    let got = ask(&sandbox, &["request", ID]);
    assert_eq!(at(&got, &[]), format!("{{{kept}}}"));
    for id in ["../../etc/passwd", "1796000000000-00000000"] {
        let got = ask(&sandbox, &["request", id]);
        assert!(at(&got, &["error"]).len() > 2, "{id}");
    }
}

#[test]
fn one_request_and_not_a_secret() {
    let sandbox = sandbox("widget-detail");
    // In two pieces, so that nothing takes this file for a stored request.
    let marker = ["[REDACTED:password", "-assignment:3f9a]"].concat();
    let body =
        format!("{{\\\"content\\\": [\\\"pass={marker} done\\\", \\\"pass={marker} done\\\"]}}");
    let fp = "b".repeat(64);
    sandbox.write(
        &format!("log/requests/{ID}.json"),
        format!(
            "{{\"method\": \"POST\", \"host\": \"h\", \"path\": \"/p\", \"body\": \"{body}\", \
             \"redactions\": [{{\"rule\": \"r\", \"marker\": \"{marker}\", \"fp\": \"{fp}\"}}], \
             \"suspects\": [{{\"value\": \"SeCrEt\"}}]}}"
        ),
    );
    let got = ask(&sandbox, &["detail", ID]);
    let is = |path: &[&str], want: &str| assert_eq!(at(&got, path), want, "{path:?}");
    is(&["stored"], "true");
    is(&["total"], "2");
    is(&["distinct"], "1");
    is(&["changes", "0", "rule"], "\"password-assignment\"");
    is(&["changes", "0", "marker"], &format!("\"{marker}\""));
    is(&["changes", "0", "before"], "\"pass=\"");
    is(&["changes", "0", "after"], "\" done\"");
    is(&["changes", "0", "count"], "2");
    is(&["changes", "0", "allowable"], "true");
    assert!(!at(&got, &[]).contains("SeCrEt"));

    for (id, why) in [
        ("../../etc/x", "invalid request id"),
        ("1796000000000-ffffffff", "not stored any more"),
    ] {
        let got = at(&ask(&sandbox, &["detail", id]), &["error"]);
        assert!(got.contains(why), "{got}");
    }

    sandbox.fake(
        "pkexec",
        "echo first; echo 'Marked 1 value(s) as not secret.'",
    );
    let got = ask(&sandbox, &["allowfp", ID, &marker]);
    assert_eq!(at(&got, &["ok"]), "true");
    assert_eq!(
        at(&got, &["message"]),
        "\"Marked 1 value(s) as not secret.\""
    );
    let calls = sandbox.fake_calls("pkexec");
    assert_eq!(calls[0][1..], ["admin", "allow-values", "--fp", &fp]);
    let got = ask(&sandbox, &["allowfp", ID, "another"]);
    assert_eq!(at(&got, &["ok"]), "false");
    sandbox.fake("pkexec", "echo no >&2; exit 126");
    let got = ask(&sandbox, &["allowfp", ID, &marker]);
    assert_eq!(at(&got, &[]), "{\"ok\": false, \"message\": \"no\"}");
    assert_eq!(sandbox.fake_calls("pkexec").len(), 2);
}

#[test]
fn the_week() {
    let sandbox = sandbox("widget-week");
    let line = |ago: u128, action: &str, host: &str, rest: &str| {
        let time = now_ms() - ago * 86_400_000;
        format!("{{\"time\": {time}, \"action\": \"{action}\", \"host\": \"{host}\"{rest}}}\n")
    };
    sandbox.write(
        "log/events.jsonl",
        [
            line(30, "redacted", "old", ", \"rules\": {\"x\": 1}"),
            line(0, "redacted", "a", ", \"rules\": {\"r\": 2, \"s\": 3}"),
            line(0, "allowed", "b", ""),
            line(0, "rejected", "c", ""),
            line(
                0,
                "redacted",
                "d",
                ", \"rules\": {\"r\": 9}, \"test\": true",
            ),
        ]
        .concat(),
    );
    let got = ask(&sandbox, &["history"]);
    assert_eq!(at(&got, &["days"]).matches("date").count(), 7);
    assert_eq!(at(&got, &["days", "6", "allowed"]), "1");
    assert_eq!(at(&got, &["days", "6", "redacted"]), "1");
    let rules = "[{\"name\": \"s\", \"count\": 3}, {\"name\": \"r\", \"count\": 2}]";
    assert_eq!(at(&got, &["rules"]), rules);
    assert_eq!(at(&got, &["hosts"]), "[{\"name\": \"a\", \"count\": 1}]");
}

#[test]
fn watch_says_what_changes_and_ends_with_its_reader() {
    let sandbox = sandbox("widget-watch");
    sandbox.write("log/events.jsonl", "");
    let mut cmd = sandbox.ai_dlp(&["widget", "watch"]);
    let mut child = cmd.stdout(std::process::Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut next = || json::parse(lines.next().unwrap().unwrap().as_bytes()).unwrap();
    assert_eq!(at(&next(), &["recent"]), "[]");
    let event = format!(
        "{{\"time\": {}, \"action\": \"redacted\", \"host\": \"a\"}}\n",
        now_ms()
    );
    sandbox.write("log/events.jsonl", event);
    let state = next();
    assert_eq!(at(&state, &["recent", "0", "host"]), "\"a\"");
    assert_eq!(at(&state, &["counts", "redacted"]), "1");
    drop(lines);
    for _ in 0..100 {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(0));
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    panic!("watch goes on with nobody reading");
}

#[test]
fn other_words_are_an_error() {
    let sandbox = sandbox("widget-usage");
    for args in [
        &["widget"][..],
        &["widget", "x"],
        &["widget", "detail"],
        &["widget", "request"],
    ] {
        let got = sandbox.run(args);
        assert_eq!((got.code, got.stdout().as_str()), (2, ""));
        assert!(got.stderr().starts_with("usage: ai-dlp widget "));
    }
}
