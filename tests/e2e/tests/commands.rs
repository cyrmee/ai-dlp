//! The `ai-dlp` commands that need no root, run against a world: stats, check-config,
//! domains, doctor, team check-policy and the value-to-fingerprint part of allow.
//!
//! Outputs are pinned as goldens in `golden/<command>.txt` after normalising what varies
//! (see `cmd::normalize`). Rewrite one deliberately with `AIDLP_E2E_BLESS=1`.
//!
//! `ALLOWED_DIFFS` in each test: line prefixes of the golden that may differ, or be missing,
//! in the Rust version (applied on the Rust target only; on Python every line must match).

use aidlp_e2e::client::Req;
use aidlp_e2e::cmd::{compare_golden, normalize, Cli};
use aidlp_e2e::fingerprint::fingerprint;
use aidlp_e2e::gen::Gen;
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::upstream::{FakeUpstream, Reply};
use aidlp_e2e::world::{World, WorldConfig};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const HOST: &str = "api.anthropic.com";

/// Lines about the scan engine and workers: the design drops them in the Rust version
/// (including any "left to Python" lines).
const ENGINE_LINES: &[&str] = &[
    "  PASS  scans run in",
    "  WARN  scans run in",
    "  PASS  the Rust engine",
    "  WARN  the Rust engine",
    "Scanned by the Python engine instead of the Rust engine:",
    "  failed ",
    "  busy ",
    "  declined ",
    "  hung ",
];

fn wait_for<T>(what: &str, within: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + within;
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn json_body(text: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"messages": [{"role": "user", "content": text}]}))
        .unwrap()
}

// ---- stats ----

/// Five requests to one host, three with a key in them.
fn stats_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = FakeUpstream::start(
        Ipv4Addr::LOCALHOST,
        &[HOST],
        world.upstream_ca(),
        Reply::Json(br#"{"ok":true}"#.to_vec()),
    );
    let mut gen = Gen::new(80);
    for i in 0..5 {
        let text = if i < 3 {
            format!("key {}", gen.aws_key())
        } else {
            format!("hello {i}")
        };
        let resp = world.client().send(
            Some(HOST),
            up.addr(),
            Req::post_json(HOST, "/v1/messages", json_body(&text)),
        );
        assert_eq!(resp.status, 200);
    }
    // Only the addon records these: without it there are no events at all.
    let events = wait_for("5 events in the log", Duration::from_secs(10), || {
        let e = world.events();
        (e.len() >= 5).then_some(e)
    });
    let redacted = events.iter().filter(|e| e["action"] == "redacted").count();
    assert_eq!(
        redacted, 3,
        "three redacted events from the addon: {events:?}"
    );

    let cli = Cli::new(&world);
    let out = cli.run(&["stats"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    let first = |s: &str| s.lines().next().unwrap().to_string();
    assert!(
        out.stdout.contains("requests inspected      5"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("with redactions         3  (60.0%)"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("certificates refused    0"),
        "{}",
        out.stdout
    );
    assert!(out
        .stdout
        .contains("By service (requests, with redactions):"));
    let host_line = out
        .stdout
        .lines()
        .find(|l| l.trim_start().starts_with(HOST));
    let cols: Vec<&str> = host_line
        .expect("the host is named")
        .split_whitespace()
        .collect();
    assert_eq!(cols, [HOST, "5", "3"], "{}", out.stdout);
    assert!(first(&out.stdout).starts_with("ai-dlp, last 7 day(s) (since "));

    // --days 1 covers the same five requests: the same report, but for its first line.
    let day = cli.run(&["stats", "--days", "1"]);
    assert_eq!(day.code, 0, "{}{}", day.stdout, day.stderr);
    assert!(first(&day.stdout).starts_with("ai-dlp, last 1 day(s) (since "));
    let rest = |s: &str| s.lines().skip(1).collect::<Vec<_>>().join("\n");
    assert_eq!(rest(&day.stdout), rest(&out.stdout));

    // Not a number: refused, exit 2.
    let bad = cli.run(&["stats", "--days", "x"]);
    assert_eq!(bad.code, 2);
    assert_eq!(bad.stderr.trim(), "--days needs a number");

    const ALLOWED_DIFFS: &[&str] = ENGINE_LINES;
    compare_golden(
        kind,
        "stats",
        &normalize(&out.stdout, cli.root()),
        ALLOWED_DIFFS,
    );
}

#[test]
fn stats_counts_requests_and_redactions() {
    stats_run(target_or_skip!());
}

#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn stats_counts_requests_and_redactions_fails_without_addon() {
    World::expect_fails_without_addon("timed out waiting for 5 events", stats_run);
}

// ---- check-config ----

#[test]
fn check_config_names_a_bad_option_and_passes_a_clean_config() {
    let kind = target_or_skip!();
    let clean = World::start(kind, WorldConfig::default());
    let out = Cli::new(&clean).run(&["check-config"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(out.stdout, "  PASS  settings are valid\n");
    const ALLOWED_DIFFS: &[&str] = &[];
    compare_golden(kind, "check-config-clean", &out.stdout, ALLOWED_DIFFS);

    let bad = World::start(
        kind,
        WorldConfig {
            options: vec![("scan-wrkers".into(), "2".into())],
            ..Default::default()
        },
    );
    let cli = Cli::new(&bad);
    let out = cli.run(&["check-config"]);
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("scan-wrkers"), "{}", out.stdout);
    assert!(
        out.stdout.starts_with("  WARN  <WORLD>/etc/options.conf:") || out.stdout.contains("WARN")
    );
    compare_golden(
        kind,
        "check-config-bad-option",
        &normalize(&out.stdout, cli.root()),
        ALLOWED_DIFFS,
    );
}

// ---- domains ----

#[test]
fn domains_lists_the_inspected_names() {
    let kind = target_or_skip!();
    let world = World::start(kind, WorldConfig::default());
    let cli = Cli::new(&world);
    let out = cli.run(&["domains"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(
        out.stdout
            .lines()
            .any(|l| l.split_whitespace().eq(["inspected", "anthropic.com"])),
        "{}",
        out.stdout
    );
    assert!(!out.stdout.contains("NOT inspected"), "{}", out.stdout);
    const ALLOWED_DIFFS: &[&str] = &[];
    compare_golden(
        kind,
        "domains",
        &normalize(&out.stdout, cli.root()),
        ALLOWED_DIFFS,
    );
}

// ---- doctor ----

/// The doctor, run with `--no-live` and with no systemctl, docker or OCR program on PATH.
/// The golden's lines, and which tier checks which:
///
/// - Checked here and by the full tier: the version line, CA validity, gitleaks, settings,
///   personal data, the engine line (until Rust drops it), the team lines, the summary.
/// - Full tier only (Task 10, needs the installed units and trust store): `proxy service
///   running`, `routing on`, `harvest timer active`, `CA trusted system-wide`,
///   `NODE_EXTRA_CA_CERTS set in /etc/environment`, `OCR tools present`, and the live
///   redaction test. Here those are absent or FAIL/WARN by construction: this world has no
///   units, its CA is not in the host's trust store, and the PATH has no OCR program.
#[test]
fn doctor_reports_the_world_without_systemd() {
    let kind = target_or_skip!();
    // scan-workers fixed: under auto the engine line counts this machine's CPUs and memory.
    let world = World::start(
        kind,
        WorldConfig {
            options: vec![("scan-workers".into(), "2".into())],
            ..Default::default()
        },
    );
    let cli = Cli::new(&world);
    let out = cli.run(&["doctor"]);
    assert_eq!(out.stderr, "");
    assert!(
        out.stdout
            .contains("  PASS  ai-dlp 0.6.0 on linux, Python "),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout
            .contains(&format!("CA {}/etc/ca.pem valid for", cli.root().display())),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("  PASS  settings are valid"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("  PASS  personal data redacted: "),
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("gitleaks "), "{}", out.stdout);
    assert!(
        !out.stdout.contains("proxy service"),
        "no units in this tier: {}",
        out.stdout
    );
    // The summary line and exit code agree.
    let failed = out.stdout.lines().any(|l| l.starts_with("  FAIL"));
    assert_eq!(out.code, i32::from(failed), "{}", out.stdout);
    assert!(out.stdout.trim_end().ends_with(if failed {
        "Problems found (FAIL lines above)."
    } else {
        "No problems found."
    }));
    const ALLOWED_DIFFS: &[&str] = ENGINE_LINES;
    compare_golden(
        kind,
        "doctor",
        &normalize(&out.stdout, cli.root()),
        ALLOWED_DIFFS,
    );
}

// ---- team check-policy ----

#[test]
fn team_check_policy_accepts_a_valid_policy_and_names_what_is_wrong() {
    let kind = target_or_skip!();
    let world = World::start(kind, WorldConfig::default());
    let cli = Cli::new(&world);
    let dir = cli.root().join("policies");
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, text: &str| {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.display().to_string()
    };

    let valid = write(
        "valid.json",
        r#"{"version": 1, "serial": 3, "expires": "2999-01-01", "domains": ["example.org"],
            "options": {"reveal": "off", "email-allow": "example.org"},
            "allow": ["not-a-secret-value"],
            "rules": "[[rules]]\nid = \"team-token\"\nregex = '''tt_[a-z0-9]{12}'''\n"}"#,
    );
    let ok = cli.run(&["team", "check-policy", &valid]);
    assert_eq!(ok.code, 0, "{}{}", ok.stdout, ok.stderr);
    assert!(ok.stdout.starts_with(
        "  PASS  serial 3: 1 domain(s), 2 option(s), 1 allowed value(s), extra rules\n"
    ));
    assert!(ok
        .stdout
        .contains("sign it with: ssh-keygen -Y sign -f KEY -n "));

    let cases = [
        ("not-json.json", "this is not json", "  FAIL  "),
        (
            "no-version.json",
            r#"{"serial": 1}"#,
            "  FAIL  not an ai-dlp policy (needs \"version\": 1)\n",
        ),
        (
            "no-serial.json",
            r#"{"version": 1}"#,
            "  FAIL  serial: a positive whole number, raised with every change\n",
        ),
        (
            "expired.json",
            r#"{"version": 1, "serial": 1, "expires": "2001-01-01"}"#,
            "  FAIL  expired on 2001-01-01\n",
        ),
        (
            "unknown-field.json",
            r#"{"version": 1, "serial": 1, "colour": "red"}"#,
            "  FAIL  unknown fields: colour\n",
        ),
        (
            "bad-domain.json",
            r#"{"version": 1, "serial": 1, "domains": ["not a domain"]}"#,
            "  FAIL  domains: not a domain name: 'not a domain'\n",
        ),
        (
            "reveal-on.json",
            r#"{"version": 1, "serial": 1, "options": {"reveal": "on"}}"#,
            "  FAIL  options: a policy may only set reveal to off\n",
        ),
        (
            "forbidden-option.json",
            r#"{"version": 1, "serial": 1, "options": {"scan-engine": "python"}}"#,
            "  FAIL  options: 'scan-engine' cannot be set by a policy\n",
        ),
        (
            "bad-toml.json",
            r#"{"version": 1, "serial": 1, "rules": "[[rules"}"#,
            "  FAIL  rules: not valid TOML",
        ),
    ];
    for (name, text, expect) in cases {
        let file = write(name, text);
        let out = cli.run(&["team", "check-policy", &file]);
        assert_eq!(out.code, 1, "{name}: {}{}", out.stdout, out.stderr);
        assert!(out.stdout.contains(expect), "{name}: {}", out.stdout);
        assert!(!out.stdout.contains("PASS"), "{name}: {}", out.stdout);
    }
    // A rule id the base rules already have is refused (the config dir's gitleaks.toml).
    let base = std::fs::read_to_string(aidlp_e2e::checkout().join("core/gitleaks.toml")).unwrap();
    std::fs::write(world.paths().etc.join("gitleaks.toml"), &base).unwrap();
    let id = base
        .lines()
        .find_map(|l| l.strip_prefix("id = \"").and_then(|r| r.strip_suffix('"')))
        .expect("a rule id in gitleaks.toml")
        .to_string();
    let clash = write(
        "clash.json",
        &format!(
            r#"{{"version": 1, "serial": 1, "rules": "[[rules]]\nid = \"{id}\"\nregex = '''x+'''\n"}}"#
        ),
    );
    let out = cli.run(&["team", "check-policy", &clash]);
    assert_eq!(out.code, 1, "{}", out.stdout);
    assert!(
        out.stdout.contains("is already one of ai-dlp's rules"),
        "{}",
        out.stdout
    );
    // A missing file is a FAIL line too.
    let missing = cli.run(&[
        "team",
        "check-policy",
        &dir.join("nope.json").display().to_string(),
    ]);
    assert_eq!(missing.code, 1);
    assert!(missing.stdout.starts_with("  FAIL  "), "{}", missing.stdout);

    const ALLOWED_DIFFS: &[&str] = &[];
    compare_golden(
        kind,
        "team-check-policy",
        &normalize(&ok.stdout, cli.root()),
        ALLOWED_DIFFS,
    );
}

// ---- allow ----

#[test]
fn allow_writes_the_fingerprints_the_proxy_uses() {
    let kind = target_or_skip!();
    let world = World::start(kind, WorldConfig::default());
    let cli = Cli::new(&world);
    let mut gen = Gen::new(90);
    let (a, b) = (gen.aws_key(), gen.github_token());

    let out = cli.run_with_stdin(&["allow"], &format!("{a}\n{b}\n\n"));
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(out.stdout, "Marked 2 value(s) as not secret.\n");
    assert!(
        !out.stdout.contains(&a) && !out.stderr.contains(&a),
        "values are never printed"
    );
    let file = std::fs::read_to_string(world.paths().etc.join("allow.txt")).unwrap();
    let fps: Vec<&str> = file
        .lines()
        .map(|l| l.split_whitespace().next().unwrap())
        .collect();
    // The world's marker key is [7; 32] (WorldConfig::default).
    assert_eq!(fps, [fingerprint(&[7; 32], &a), fingerprint(&[7; 32], &b)]);
    assert!(file.lines().all(|l| l.contains("  # ")), "{file}");
    assert!(!file.contains(&a), "the value itself is never stored");

    // Again: nothing new. A new value is added; `--fp` takes a ready fingerprint.
    let c = gen.aws_key();
    let known = fingerprint(&[7; 32], &a);
    let again = cli.run_with_stdin(&["allow", "--fp", &known], &format!("{a}\n{c}\n"));
    assert_eq!(again.stdout, "Marked 1 value(s) as not secret.\n");
    let file = std::fs::read_to_string(world.paths().etc.join("allow.txt")).unwrap();
    assert_eq!(file.lines().count(), 3);
    assert!(file.contains(&fingerprint(&[7; 32], &c)));

    // Not a fingerprint: refused.
    let bad = cli.run_with_stdin(&["allow", "--fp", "abc"], "");
    assert_eq!(bad.code, 2);
    assert_eq!(bad.stderr, "bad argument: --fp\n");
}
