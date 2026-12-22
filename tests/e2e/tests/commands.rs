//! The `ai-dlp` commands that need no root, run against a world: stats, check-config,
//! domains, doctor, team check-policy and the value-to-fingerprint part of allow.
//!
//! Outputs are pinned as goldens in `golden/<command>.txt` after normalising what varies
//! (see `cmd::normalize`). Rewrite one deliberately with `AIDLP_E2E_BLESS=1`.
//!
//! `ALLOWED_DIFFS` (`allowed_diffs` in the doctor test) in each test: line prefixes of the
//! golden that may differ, or be missing, in the Rust version (applied on the Rust target only;
//! on Python every line must match). The goldens mask the ai-dlp version; the doctor test
//! checks 0.6.0 itself on python.

use aidlp_e2e::cli_or_skip;
use aidlp_e2e::client::Req;
use aidlp_e2e::cmd::{compare_golden, normalize, ENGINE_LINES, PLATFORM_LINES, RUST_ONLY_LINES};
use aidlp_e2e::fingerprint::fingerprint;
use aidlp_e2e::gen::Gen;
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::upstream::{FakeUpstream, Reply};
use aidlp_e2e::world::{World, WorldConfig};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const HOST: &str = "api.anthropic.com";

/// The marker key of a default world (the HMAC key of its allow.txt fingerprints).
fn marker_key() -> [u8; 32] {
    WorldConfig::default().marker_key
}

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

    let cli = cli_or_skip!(&world, "stats");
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

    let allowed_diffs = [ENGINE_LINES, RUST_ONLY_LINES].concat();
    compare_golden(
        kind,
        "stats",
        &normalize(&out.stdout, cli.root()),
        &allowed_diffs,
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
    let out = cli_or_skip!(&clean, "check-config").run(&["check-config"]);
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
    let cli = cli_or_skip!(&bad, "check-config");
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

// ---- pii ----

/// `ai-dlp pii`: one line per category (on or off, what it redacts, and whether it is off
/// by default), then the email domains never redacted (aidlp_tool.py `cmd_pii`). The
/// `email-allow` value is lowercased, and its `@` makes it a bad option, which 0.6.0's
/// `Options.get` warns about on stderr.
#[test]
fn pii_lists_the_categories_and_email_allow() {
    let kind = target_or_skip!();
    let world = World::start(
        kind,
        WorldConfig {
            options: vec![
                ("pii-names".into(), "on".into()),
                ("pii-card".into(), "off".into()),
                ("email-allow".into(), "Corp.Example, @x.org".into()),
            ],
            ..Default::default()
        },
    );
    let cli = cli_or_skip!(&world, "pii");
    let out = cli.run(&["pii"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(
        out.stdout,
        "  phone         on   Ethiopian mobile numbers (09.., 07.., +251)\n\
         \x20 email         on   email addresses\n\
         \x20 card          off  card numbers (Luhn-checked)\n\
         \x20 iban          on   IBANs (check digits)\n\
         \x20 tin           on   TIN after a TIN label\n\
         \x20 bank-account  on   account numbers after an account label\n\
         \x20 passport      on   passport numbers after a passport label\n\
         \x20 names         on   names after a person-name label (full_name: ...)  (off by default)\n\
         \x20 email addresses never redacted at: corp.example, x.org\n"
    );
    assert_eq!(
        normalize(&out.stderr, cli.root()),
        "ai-dlp: <WORLD>/etc/options.conf: option email-allow = 'corp.example, @x.org': \
         expected a comma-separated list of domains\n"
    );
}

// ---- domains ----

#[test]
fn domains_lists_the_inspected_names() {
    let kind = target_or_skip!();
    let world = World::start(kind, WorldConfig::default());
    let cli = cli_or_skip!(&world, "domains");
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

/// Doctor lines whose content depends on the host the test runs on, not on the world: the tool
/// reads /etc/environment, the system CA bundles and the host's systemd drop-in
/// (aidlp_tool.py: doctor_checks, _ca_in_bundles, _linux_gitleaks), none with an override, and
/// the summary follows from those verdicts. They are left out of the golden on every target.
/// When present each must still have a known shape (level and subject; the verdict is not
/// checked). The full tier (Task 10), where the host is a container, checks the verdicts.
const HOST_LINES: &[(&str, &[&str])] = &[
    (
        "NODE_EXTRA_CA_CERTS",
        &[
            "  PASS  NODE_EXTRA_CA_CERTS set in /etc/environment",
            "  WARN  NODE_EXTRA_CA_CERTS not set in /etc/environment",
        ],
    ),
    (
        "system-wide",
        &[
            "  PASS  CA trusted system-wide",
            "  FAIL  CA NOT trusted system-wide",
        ],
    ),
    ("gitleaks", &["  PASS  gitleaks ", "  FAIL  gitleaks "]),
    (
        "problems found",
        &["Problems found (FAIL lines above).", "No problems found."],
    ),
];

/// `text` without the host-dependent lines, after checking each of them has a known shape.
fn without_host_lines(text: &str) -> String {
    let mut kept = String::new();
    for line in text.lines() {
        let subject = HOST_LINES
            .iter()
            .find(|(word, _)| line.to_lowercase().contains(word.to_lowercase().as_str()));
        match subject {
            Some((word, shapes)) => assert!(
                shapes.iter().any(|s| line.starts_with(s)),
                "a {word} line with an unknown shape: {line:?}"
            ),
            None => {
                kept.push_str(line);
                kept.push('\n');
            }
        }
    }
    kept
}

/// The doctor, run with `--no-live` and with no systemctl, docker or OCR program on PATH.
///
/// Host-independent (golden, checked here): the version line, the world's CA and its validity,
/// the settings, personal data, the engine line (until Rust drops it), the OCR line (the PATH
/// is ours), the team line. Host-dependent (`HOST_LINES`, shape only here; the full tier,
/// Task 10, checks the verdicts): the /etc/environment line, the system-trust line, the
/// gitleaks line and the summary. Also the full tier only: `proxy service running`, `routing
/// on`, `harvest timer active`, `OCR tools present` and the live redaction test; here there are
/// no units and no OCR program.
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
    let cli = cli_or_skip!(&world, "doctor");
    let out = cli.run(&["doctor"]);
    assert_eq!(out.stderr, "");
    // The golden masks the version (and allows this line to differ on rust): 0.6.0 is checked here.
    let version_line = match kind {
        TargetKind::Rust => "  PASS  ai-dlp ",
        TargetKind::Python | TargetKind::PythonNoAddon => "  PASS  ai-dlp 0.6.0 on linux, Python ",
    };
    assert!(out.stdout.starts_with(version_line), "{}", out.stdout);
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
    assert!(
        !out.stdout.contains("proxy service"),
        "no units in this tier: {}",
        out.stdout
    );
    // The exit code follows a host line (whether the host trusts the world's CA is the
    // host's affair), so it is not pinned: non-zero exactly when a FAIL line is present, and
    // the summary line says the same.
    let failed = out.stdout.lines().any(|l| l.starts_with("  FAIL"));
    assert_eq!(out.code, i32::from(failed), "{}", out.stdout);
    assert!(out.stdout.trim_end().ends_with(if failed {
        "Problems found (FAIL lines above)."
    } else {
        "No problems found."
    }));
    let allowed_diffs = [ENGINE_LINES, PLATFORM_LINES].concat();
    compare_golden(
        kind,
        "doctor",
        &without_host_lines(&normalize(&out.stdout, cli.root())),
        &allowed_diffs,
    );
}

// ---- team check-policy ----

#[test]
fn team_check_policy_accepts_a_valid_policy_and_names_what_is_wrong() {
    let kind = target_or_skip!();
    let world = World::start(kind, WorldConfig::default());
    let cli = cli_or_skip!(&world, "team");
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

// ---- team ----

/// `ai-dlp team`: the settings in team.conf and the team service's last results.
#[test]
fn team_status_reports_the_settings() {
    let kind = target_or_skip!();
    let world = World::start(kind, WorldConfig::default());
    let cli = cli_or_skip!(&world, "team");
    let status = || {
        let out = cli.run(&["team"]);
        assert_eq!((out.code, out.stderr.as_str()), (0, ""), "{}", out.stdout);
        out.stdout
    };
    assert_eq!(
        status(),
        "  SKIP  no team policy or reports configured (optional: ai-dlp team)\n"
    );

    std::fs::write(
        world.paths().etc.join("team.conf"),
        "policy-url = https://policy.example/ai-dlp.json\n\
         policy-signer = ssh-ed25519 AAAA\n\
         report-url = file:///srv/reports\n",
    )
    .unwrap();
    // The signer shows as the start of its SHA-256.
    let from = "from https://policy.example/ai-dlp.json";
    let signer = "(signer 9de8a23119db6492)";
    assert_eq!(
        status(),
        format!(
            "  WARN  team policy serial - (not applied ) {from} {signer}, applied never, last checked never\n  \
             PASS  anonymous reports to file:///srv/reports, last sent never\n"
        )
    );

    std::fs::write(
        cli.team_state(),
        r#"{"policy_serial": 7, "policy_checked": 1790003600, "policy_sha256": "0123456789abcdef",
            "policy_applied": 1790000000, "report_until": 1790000000123}"#,
    )
    .unwrap();
    let applied = format!(
        "  PASS  team policy serial 7 (0123456789ab) {from} {signer}, applied 2026-09-21 14:13, last checked 2026-09-21 15:13\n"
    );
    let sent = "anonymous reports to file:///srv/reports, last sent 2026-09-21 14:13";
    assert_eq!(status(), format!("{applied}  PASS  {sent}\n"));

    // After a failed attempt: the policy in force stays, with why the last one failed.
    std::fs::write(
        cli.team_state(),
        r#"{"policy_serial": 7, "policy_checked": 1790003600, "policy_sha256": "0123456789abcdef",
            "policy_applied": 1790000000, "report_until": 1790000000123,
            "policy_error": "signature missing, wrong or by another key", "report_error": "no route"}"#,
    )
    .unwrap();
    assert_eq!(
        status(),
        format!(
            "  WARN  team policy {from}: last attempt failed: signature missing, wrong or by another key\n\
             {applied}  WARN  {sent} (last attempt failed: no route)\n"
        )
    );
}

// ---- allow ----

#[test]
fn allow_writes_the_fingerprints_the_proxy_uses() {
    let kind = target_or_skip!();
    let world = World::start(kind, WorldConfig::default());
    let cli = cli_or_skip!(&world, "allow");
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
    // The world's marker key is WorldConfig::default()'s.
    assert_eq!(
        fps,
        [
            fingerprint(&marker_key(), &a),
            fingerprint(&marker_key(), &b)
        ]
    );
    assert!(file.lines().all(|l| l.contains("  # ")), "{file}");
    assert!(!file.contains(&a), "the value itself is never stored");

    // Again: nothing new. A new value is added; `--fp` takes a ready fingerprint.
    let c = gen.aws_key();
    let known = fingerprint(&marker_key(), &a);
    let again = cli.run_with_stdin(&["allow", "--fp", &known], &format!("{a}\n{c}\n"));
    assert_eq!(again.stdout, "Marked 1 value(s) as not secret.\n");
    let file = std::fs::read_to_string(world.paths().etc.join("allow.txt")).unwrap();
    assert_eq!(file.lines().count(), 3);
    assert!(file.contains(&fingerprint(&marker_key(), &c)));

    // Not a fingerprint: refused.
    let bad = cli.run_with_stdin(&["allow", "--fp", "abc"], "");
    assert_eq!(bad.code, 2);
    assert_eq!(bad.stderr, "bad argument: --fp\n");
}
