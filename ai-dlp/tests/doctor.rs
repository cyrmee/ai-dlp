//! `ai-dlp doctor` against 0.6.0's `aidlp_tool.py doctor` on the same scratch files, with
//! fake programs (systemctl, gitleaks, docker, ...) on the sandbox's PATH and the host paths
//! 0.6.0 hard-codes (/etc/environment, the CA bundles, the unit's drop-in) under the test
//! root in both. The live test goes to local servers (`common/local.rs`). Nothing here runs
//! or reads anything of the host's own ai-dlp.
#![cfg(feature = "test-harness")]

mod common;
#[path = "common/local.rs"]
mod local;

use common::{Ran, Sandbox};
use local::{CLOSED, Front, ProxyChild, Route, ai_dlp_ca, answer, https};
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ENVIRONMENT: &str = "sysroot/etc/environment";
const DROP_IN: &str = "sysroot/etc/systemd/system/ai-dlp-proxy.service.d/runtime.conf";
const BUNDLES: [&str; 3] = [
    "sysroot/etc/ca-certificates/extracted/tls-ca-bundle.pem",
    "sysroot/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "sysroot/etc/ssl/certs/ca-certificates.crt",
];
const OCR: [&str; 3] = ["tesseract", "pdftotext", "pdftoppm"];

const NO_TEAM: &str = "  SKIP  no team policy or reports configured";

/// The lines that may differ from 0.6.0's (tests/e2e/src/cmd.rs `PLATFORM_LINES`,
/// `ENGINE_LINES` and `RUST_ONLY_LINES`).
const MAY_DIFFER: &[&str] = &[
    "  PASS  ai-dlp ",
    "  PASS  scans run in",
    "  WARN  scans run in",
    "  PASS  the Rust engine declined ",
    "  WARN  the Rust engine left requests to Python",
    "  WARN  the Rust engine stopped answering",
    "  WARN  the last resort handled ",
    "  WARN  requests refused by ai-dlp in the last day: ",
    // 0.6.0's team feature, which this version does not have.
    NO_TEAM,
];

fn same_lines(text: &str) -> String {
    text.split_inclusive('\n')
        .filter(|line| !MAY_DIFFER.iter().any(|start| line.starts_with(start)))
        .map(without_far_days)
        .collect()
}

/// A CA of `ai_dlp_ca` ends on a fixed day in 4096, so the days it has left are fewer each day
/// than when 0.6.0's answer was recorded. (Those of `ca_for` are counted from now: they stay.)
fn without_far_days(line: &str) -> String {
    let days = |rest: &str| rest.split(' ').next().and_then(|n| n.parse::<u64>().ok());
    match line.split_once(" valid for ") {
        Some((ca, rest)) if days(rest).is_some_and(|n| n > 700_000) => {
            format!("{ca} valid until 4096\n")
        }
        _ => line.to_string(),
    }
}

/// `ai-dlp doctor <args>` and 0.6.0's, as linux/ai-dlp runs it (with `args` too), with the
/// variables `env` set: (ours, 0.6.0's, its gitleaks line as [`BUILT_IN`] when ours is).
fn both(sandbox: &Sandbox, args: &[&str], env: &[(&str, &str)]) -> (Ran, Ran) {
    let mut ours = sandbox.ai_dlp(&[&["doctor"], args].concat());
    let (etc, events) = (sandbox.etc(), sandbox.path("log/events.jsonl"));
    let harvest = sandbox.path("home/.config/ai-dlp/harvest.conf");
    let mut theirs = sandbox.old(&[&etc, &events]);
    theirs.arg("--harvest").arg(harvest).args(args);
    ours.envs(env.iter().copied());
    theirs.envs(env.iter().copied());
    let mut theirs = common::run(theirs, None);
    let ours = common::run(ours, None);
    // 0.6.0 cuts an error at 100 characters, and the recorded one had a shorter path in it.
    let text = theirs.stdout();
    let lines = text
        .lines()
        .map(|line| match line.split_once(" unreadable: ") {
            Some((ca, why)) => {
                let why: String = why.chars().take(100).collect();
                format!("{ca} unreadable: {why}\n")
            }
            None => format!("{line}\n"),
        });
    theirs.stdout = lines.collect::<String>().into_bytes();
    if ours.stdout().lines().any(|line| line == BUILT_IN) {
        let text = theirs.stdout();
        let lines = text.lines().map(|line| match line {
            line if line.starts_with("  PASS  gitleaks ") => BUILT_IN,
            line => line,
        });
        let text: String = lines.map(|line| format!("{line}\n")).collect();
        theirs.stdout = text.into_bytes();
    }
    (ours, theirs)
}

/// The line that stands for 0.6.0's about the gitleaks program, which it always runs.
const BUILT_IN: &str = "  PASS  gitleaks 8.30.1 (built in)";

/// Both say the same, but for [`MAY_DIFFER`], and end the same; returns our output.
fn same_as_0_6_0(sandbox: &Sandbox, args: &[&str], env: &[(&str, &str)]) -> String {
    let (got, want) = both(sandbox, args, env);
    assert_eq!(
        same_lines(&got.stdout()),
        same_lines(&want.stdout()),
        "stderr: {}0.6.0's: {}",
        got.stderr(),
        want.stderr()
    );
    assert_eq!(got.stderr(), want.stderr());
    assert_eq!(got.code, want.code, "{}", got.stdout());
    let failed = got.stdout().contains("\n  FAIL  ");
    let last = match failed {
        true => "\nProblems found (FAIL lines above).\n",
        false => "\nNo problems found.\n",
    };
    assert!(got.stdout().ends_with(last), "{}", got.stdout());
    assert_eq!(got.code, i32::from(failed));
    got.stdout()
}

/// [`same_as_0_6_0`] without the live test.
fn quiet(sandbox: &Sandbox) -> String {
    same_as_0_6_0(sandbox, &["--no-live"], &[])
}

/// `line` is one of the lines of `out`.
#[track_caller]
fn has(out: &str, line: &str) {
    assert!(out.lines().any(|l| l == line), "no {line:?} in:\n{out}");
}

/// No line of `out` holds `text`.
#[track_caller]
fn lacks(out: &str, text: &str) {
    assert!(!out.contains(text), "{text:?} in:\n{out}");
}

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
}

/// A CA certificate that is valid for `hours` more hours (a negative number: expired).
fn ca_for(hours: i64) -> String {
    let end = now().as_secs() as i64 + hours * 3600;
    let mut params = rcgen::CertificateParams::default();
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(end as u64);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let key = rcgen::KeyPair::generate().unwrap();
    params.self_signed(&key).unwrap().pem()
}

/// A systemctl whose units are active, but the ones in `inactive`; the last harvest's
/// `Result` is `harvest`.
fn systemctl(sandbox: &Sandbox, inactive: &[&str], harvest: &str) {
    sandbox.fake(
        "systemctl",
        &format!(
            "case \"$1\" in\n\
             is-active) [[ $2 == --quiet && ' {} ' != *\" $3 \"* ]] ;;\n\
             show) echo '{harvest}' ;;\n\
             *) exit 9 ;;\n\
             esac",
            inactive.join(" ")
        ),
    );
}

/// A sandbox where the doctor finds nothing wrong: its CA is `ca`.
fn healthy(name: &str, ca: &str) -> Sandbox {
    let sandbox = Sandbox::new(name);
    let path = sandbox.write("etc/ca.pem", ca);
    sandbox.write(BUNDLES[0], format!("# a CA\n{ca}\n# another\n"));
    let line = format!("LANG=C\nNODE_EXTRA_CA_CERTS={}\n", path.display());
    sandbox.write(ENVIRONMENT, line);
    sandbox.write("etc/domains.txt", "anthropic.com\n");
    let options = "scan-workers = 3\nscan-memory = 300M\n";
    sandbox.write("etc/options.conf", options);
    sandbox.fake("gitleaks", "echo 8.30.1");
    for tool in OCR {
        sandbox.fake(tool, "exit 9");
    }
    systemctl(&sandbox, &[], "success");
    sandbox
}

/// One event of `hours_ago`, with more fields in `rest`.
fn event(hours_ago: u64, action: &str, rest: &str) -> String {
    let at = (now() - Duration::from_secs(hours_ago * 3600)).as_millis();
    format!("{{\"time\": {at}, \"action\": \"{action}\"{rest}}}\n")
}

/// Everything in order, line by line.
#[test]
fn doctor_finds_nothing_wrong() {
    let sandbox = healthy("doctor-ok", &ca_for(100 * 24 + 1));
    sandbox.write("log/events.jsonl", event(1, "allowed", ""));
    let out = quiet(&sandbox);
    let etc = sandbox.etc();
    let version = aidlp_scan::VERSION;
    let want = format!(
        "  PASS  ai-dlp {version} on linux
  PASS  proxy service running
  PASS  routing on
  PASS  harvest timer active
  PASS  CA {etc}/ca.pem valid for 100 more day(s)
  PASS  CA trusted system-wide
  PASS  NODE_EXTRA_CA_CERTS set in /etc/environment
  PASS  gitleaks 8.30.1 (built in)
  PASS  OCR tools present
  PASS  settings are valid
  PASS  personal data redacted: phone, email, card, iban, tin, bank-account, passport
  PASS  scans run in the Rust engine: up to 3 threads, 300 MB for scans in progress \
         (scan-workers = 3, scan-memory = 300m)
No problems found.\n",
        etc = etc.display()
    );
    assert_eq!(out, want);
    for tool in OCR {
        assert!(sandbox.fake_calls(tool).is_empty(), "{tool} was run");
    }
    // The wrapper passes no argument on: others are ignored.
    let got = sandbox.run(&["doctor", "x", "--no-live"]);
    assert_eq!((got.stdout(), got.code), (want, 0));
}

#[test]
fn units() {
    let sandbox = healthy("doctor-units", &ca_for(1000));
    let units = ["ai-dlp-proxy", "ai-dlp-firewall", "ai-dlp-harvest.timer"];
    systemctl(&sandbox, &units, "exit-code");
    let out = quiet(&sandbox);
    for line in [
        "  FAIL  proxy service NOT running (sudo systemctl start ai-dlp-proxy)",
        "  FAIL  routing OFF: AI traffic is not scanned (ai-dlp on)",
        "  WARN  harvest timer inactive",
        "  WARN  the last harvest run failed (exit-code): journalctl -u ai-dlp-harvest",
    ] {
        has(&out, line);
    }
    // Both ran it the same way.
    let calls = sandbox.fake_calls("systemctl");
    let show = ["show", "ai-dlp-harvest.service", "-p", "Result", "--value"];
    assert_eq!(calls.iter().filter(|c| **c == show).count(), 2);
    assert_eq!(calls.len(), 8, "{calls:?}");

    systemctl(&sandbox, &["ai-dlp-harvest.timer"], "");
    let out = quiet(&sandbox);
    has(&out, "  WARN  harvest timer inactive");
    lacks(&out, "the last harvest run");

    // No systemctl: no unit lines, and routing counts as on.
    std::fs::remove_file(sandbox.path("bin/systemctl")).unwrap();
    sandbox.write("log/events.jsonl", "");
    let out = quiet(&sandbox);
    lacks(&out, "proxy service");
    lacks(&out, "routing");
    lacks(&out, "harvest");
    lacks(&out, "FAIL");
    assert!(out.contains("  WARN  no AI requests inspected in the last day"));
}

#[test]
fn ca_validity() {
    let sandbox = healthy("doctor-ca", "");
    let ca = sandbox.path("etc/ca.pem");
    let shown = ca.display().to_string();
    let again = ": run the installer again";
    for (hours, line) in [
        (
            30 * 24 + 12,
            format!("  PASS  CA {shown} valid for 30 more day(s)"),
        ),
        (
            10 * 24 + 12,
            format!("  WARN  CA {shown} valid for 10 more day(s){again}"),
        ),
        (
            12,
            format!("  WARN  CA {shown} valid for 0 more day(s){again}"),
        ),
        // `int()` cuts towards zero.
        (
            -12,
            format!("  FAIL  CA {shown} valid for 0 more day(s){again}"),
        ),
        (
            -60,
            format!("  FAIL  CA {shown} valid for -2 more day(s){again}"),
        ),
    ] {
        std::fs::write(&ca, ca_for(hours)).unwrap();
        has(&quiet(&sandbox), &line);
    }

    std::fs::remove_file(&ca).unwrap();
    let out = quiet(&sandbox);
    has(
        &out,
        &format!("  FAIL  no CA at {shown}: run the installer"),
    );
    lacks(&out, "system-wide");

    std::fs::create_dir(&ca).unwrap();
    let out = quiet(&sandbox);
    let why = format!("[Errno 21] Is a directory: '{shown}'");
    let why: String = why.chars().take(100).collect();
    has(&out, &format!("  FAIL  CA {shown} unreadable: {why}"));
    lacks(&out, "system-wide");

    // What the parser says is Rust's: the same line up to there.
    std::fs::remove_dir(&ca).unwrap();
    let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    for text in ["", "not PEM\n", broken] {
        std::fs::write(&ca, text).unwrap();
        let (got, want) = both(&sandbox, &["--no-live"], &[]);
        let start = format!("  FAIL  CA {shown} unreadable: ");
        for out in [got.stdout(), want.stdout()] {
            let line = out.lines().find(|l| l.starts_with(&start));
            let line = line.unwrap_or_else(|| panic!("{text:?}: {out}"));
            let why = line.strip_prefix(&start).unwrap().chars().count();
            assert!((1..=100).contains(&why), "{line}");
        }
        assert_eq!((got.code, want.code), (1, 1));
    }
}

#[test]
fn ca_trust() {
    let ca = ca_for(1000);
    let sandbox = healthy("doctor-trust", &ca);
    let yes = "  PASS  CA trusted system-wide";
    let no = "  FAIL  CA NOT trusted system-wide: run the installer again";
    std::fs::remove_file(sandbox.path(BUNDLES[0])).unwrap();
    has(&quiet(&sandbox), no);
    let other = ca_for(1000);
    for bundle in BUNDLES {
        sandbox.write(bundle, &other);
        has(&quiet(&sandbox), no);
        // Bytes that are not UTF-8, other line ends and line lengths do not matter.
        let body = ca.replace('\n', "\r\n");
        sandbox.write(
            bundle,
            [b"# \xff\n", other.as_bytes(), body.as_bytes()].concat(),
        );
        has(&quiet(&sandbox), yes);
        std::fs::remove_file(sandbox.path(bundle)).unwrap();
    }
    // Only the lines between the first and the last count.
    let lines: Vec<&str> = ca.lines().collect();
    sandbox.write(BUNDLES[2], lines[1..lines.len() - 1].join("\n"));
    has(&quiet(&sandbox), yes);
    // The CA file's own line ends, and one without a last line end.
    sandbox.write(BUNDLES[2], &ca);
    for text in [ca.replace('\n', "\r\n"), ca.trim_end().to_string()] {
        sandbox.write("etc/ca.pem", text);
        has(&quiet(&sandbox), yes);
    }
}

#[test]
fn node_extra_ca_certs() {
    let sandbox = healthy("doctor-node", &ca_for(1000));
    let ca = sandbox.path("etc/ca.pem").display().to_string();
    sandbox.write(
        ENVIRONMENT,
        b"LANG=C\n# \xff\nNODE_EXTRA_CA_CERTS=/other.pem\n",
    );
    let unset = "  WARN  NODE_EXTRA_CA_CERTS not set in /etc/environment (Node apps)";
    has(&quiet(&sandbox), unset);
    std::fs::remove_file(sandbox.path(ENVIRONMENT)).unwrap();
    lacks(&quiet(&sandbox), "NODE_EXTRA_CA_CERTS");

    // This shell's.
    let same = format!("{}//./ca.pem", sandbox.etc().display());
    for (value, wrong) in [
        (&*ca, false),
        (&*same, false),
        ("", false),
        ("/o.pem", true),
    ] {
        let env = [("NODE_EXTRA_CA_CERTS", value)];
        let out = same_as_0_6_0(&sandbox, &["--no-live"], &env);
        let line = format!("  WARN  NODE_EXTRA_CA_CERTS in this shell points to {value}, not {ca}");
        match wrong {
            true => has(&out, &line),
            false => lacks(&out, "NODE_EXTRA_CA_CERTS"),
        }
    }
}

#[test]
fn gitleaks() {
    let sandbox = healthy("doctor-gitleaks", &ca_for(1000));
    // Built in: the program need not be there.
    let program = sandbox.path("bin/gitleaks");
    std::fs::rename(&program, sandbox.path("bin/not-now")).unwrap();
    has(&sandbox.run(&["doctor", "--no-live"]).stdout(), BUILT_IN);
    std::fs::rename(sandbox.path("bin/not-now"), &program).unwrap();
    // A file the built-in rules do not know all of: the program scans.
    sandbox.write("etc/gitleaks.toml", "[extend]\npath = \"other.toml\"\n");
    let shown = sandbox.path("bin/gitleaks").display().to_string();
    let none = "(this build does not report its version)";
    // Arch's build: pacman knows.
    sandbox.fake("gitleaks", "echo version is set by build process");
    has(
        &quiet(&sandbox),
        &format!("  PASS  gitleaks {none} ({shown})"),
    );
    sandbox.fake("pacman", "exit 1");
    has(
        &quiet(&sandbox),
        &format!("  PASS  gitleaks {none} ({shown})"),
    );
    sandbox.fake("pacman", "echo gitleaks 8.30.1-2");
    let line = format!("  PASS  gitleaks 8.30.1-2 (from pacman) ({shown})");
    has(&quiet(&sandbox), &line);
    assert_eq!(sandbox.fake_calls("pacman")[0], ["-Q", "gitleaks"]);
    // Its first line, wherever it is printed; one that fails.
    sandbox.fake("gitleaks", "echo ' v8.31.0 '; echo more; exit 3");
    has(
        &quiet(&sandbox),
        &format!("  FAIL  gitleaks v8.31.0 ({shown})"),
    );
    sandbox.fake("gitleaks", "echo 8.32.0 >&2");
    has(
        &quiet(&sandbox),
        &format!("  PASS  gitleaks 8.32.0 ({shown})"),
    );

    // The proxy unit's own gitleaks comes first, even when it is not there.
    let own = sandbox.fake("own-gitleaks", "echo 8.29.0");
    let own = own.display();
    let unit =
        format!("[Service]\nEnvironment=AI_DLP_GITLEAKS= \nEnvironment=AI_DLP_GITLEAKS={own}\n");
    sandbox.write(DROP_IN, unit);
    has(
        &quiet(&sandbox),
        &format!("  PASS  gitleaks 8.29.0 ({own})"),
    );
    std::fs::remove_file(sandbox.path("bin/own-gitleaks")).unwrap();
    std::fs::remove_file(sandbox.path("bin/pacman")).unwrap();
    has(
        &quiet(&sandbox),
        &format!("  FAIL  gitleaks {none} ({own})"),
    );

    std::fs::remove_file(sandbox.path(DROP_IN)).unwrap();
    std::fs::remove_file(sandbox.path("bin/gitleaks")).unwrap();
    let line = "  FAIL  gitleaks not found: only ai-dlp's built-in rules run";
    has(&quiet(&sandbox), line);
}

/// A program that does not answer is given up after 10 seconds.
#[test]
fn a_program_that_hangs() {
    let sandbox = healthy("doctor-hang", &ca_for(1000));
    // The folder's name has a version, so the message shows.
    let hangs = sandbox.fake("8.1-gitleaks", "exec /usr/bin/sleep 60");
    let hangs = hangs.display();
    sandbox.write(DROP_IN, format!("Environment=AI_DLP_GITLEAKS={hangs}\n"));
    let out = quiet(&sandbox);
    let why = format!("Command '['{hangs}', 'version']' timed out after 10 seconds");
    has(&out, &format!("  FAIL  gitleaks {why} ({hangs})"));
}

#[test]
fn ocr_tools() {
    let sandbox = healthy("doctor-ocr", &ca_for(1000));
    let end = "images and PDFs get the readable-text scan only";
    std::fs::remove_file(sandbox.path("bin/pdftotext")).unwrap();
    let line = format!("  WARN  OCR tools missing (pdftotext): {end}");
    has(&quiet(&sandbox), &line);
    std::fs::remove_file(sandbox.path("bin/tesseract")).unwrap();
    std::fs::remove_file(sandbox.path("bin/pdftoppm")).unwrap();
    let line = format!("  WARN  OCR tools missing (tesseract, pdftotext, pdftoppm): {end}");
    has(&quiet(&sandbox), &line);
}

/// The settings' problems, on stdout and (as 0.6.0 logs them each time it reads the file) on
/// stderr; a file 0.6.0 stops at with a traceback is a FAIL line.
#[test]
fn settings() {
    let sandbox = healthy("doctor-settings", &ca_for(1000));
    let options = sandbox.write(
        "etc/options.conf",
        "colour = red\npii-email = off\npii-names = on\nscan-workers = 1\nscan-memory = 64M\n",
    );
    sandbox.write("home/.config/ai-dlp/harvest.conf", "/no/such/folder\n");
    sandbox.write("etc/domains.txt", "");
    let out = quiet(&sandbox);
    lacks(&out, "settings are valid");
    for part in [
        format!("  WARN  {}: ", options.display()),
        ": /no/such/folder is not a folder (skipped when harvesting)".to_string(),
        "  FAIL  ".to_string(),
        ": no domains listed: nothing is inspected".to_string(),
    ] {
        assert!(out.contains(&part), "no {part:?} in:\n{out}");
    }
    let line =
        "  PASS  personal data redacted: phone, card, iban, tin, bank-account, passport, names";
    has(&out, line);
    let none: String = [
        "phone",
        "email",
        "card",
        "iban",
        "tin",
        "bank-account",
        "passport",
    ]
    .iter()
    .map(|c| format!("pii-{c} = off\n"))
    .collect();
    sandbox.write("etc/options.conf", none);
    has(&quiet(&sandbox), "  PASS  personal data redacted: none");

    let domains = sandbox.path("etc/domains.txt");
    std::fs::set_permissions(&domains, std::fs::Permissions::from_mode(0o000)).unwrap();
    let out = goes_on(&sandbox, &["--no-live"], &[], "  PASS  OCR tools present\n");
    let why = format!("[Errno 13] Permission denied: '{}'", domains.display());
    has(&out, &format!("  FAIL  cannot read the settings: {why}"));
    // The files after it are still checked.
    assert!(out.contains(": /no/such/folder is not a folder"), "{out}");
    lacks(&out, "settings are valid");
    has(&out, "  PASS  personal data redacted: none");
}

/// 0.6.0 stops with a traceback after the line `last`; ours says the same up to there, then
/// goes on to the summary, with nothing on stderr. Returns our output.
fn goes_on(sandbox: &Sandbox, args: &[&str], env: &[(&str, &str)], last: &str) -> String {
    let (got, want) = both(sandbox, args, env);
    let (ours, theirs) = (same_lines(&got.stdout()), same_lines(&want.stdout()));
    assert!(theirs.ends_with(last), "{theirs}{}", want.stderr());
    assert!(ours.starts_with(&theirs), "{ours}\n0.6.0's:\n{theirs}");
    assert_eq!((got.code, want.code), (1, 1));
    assert!(want.stderr().contains("Traceback"));
    assert_eq!(got.stderr(), "");
    let end = "\nProblems found (FAIL lines above).\n";
    assert!(got.stdout().ends_with(end), "{}", got.stdout());
    got.stdout()
}

/// A settings file or log that is there and cannot be read is said (0.6.0 says nothing).
#[test]
fn files_that_cannot_be_read() {
    let sandbox = healthy("doctor-closed", &ca_for(41 * 24));
    let mode = |path: &std::path::Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    sandbox.write("log/events.jsonl", event(1, "allowed", ""));
    sandbox.write("log/events.jsonl.1", "");
    // An option turned off and a container engine: each has its lines.
    sandbox.write("etc/options.conf", "pii-phone = off\ncontainers = off\n");
    sandbox.fake("docker", "exit 9");
    lacks(&quiet(&sandbox), "cannot read");
    let run = || {
        let got = sandbox.run(&["doctor", "--no-live"]);
        assert_eq!((got.code, got.stderr()), (0, String::new()));
        got.stdout()
    };
    for file in ["etc/options.conf", "log/events.jsonl", "log/events.jsonl.1"] {
        let path = sandbox.path(file);
        mode(&path, 0o000);
        let out = run();
        let line = format!(
            "  WARN  cannot read a file: [Errno 13] Permission denied: '{}'",
            path.display()
        );
        assert!(out.contains(&line), "no {line:?} in:\n{out}");
        assert_eq!(out.matches("  WARN  ").count(), 1, "{out}");
        assert_eq!(out.contains("settings are valid"), file.starts_with("log"));
        // What the file would have said is left out, not told from the defaults.
        let options = file != "etc/options.conf";
        for line in [
            "personal data redacted",
            "scans run in",
            "container networks",
        ] {
            assert_eq!(out.contains(line), options, "{file}, {line}:\n{out}");
        }
        mode(&path, 0o644);
    }
    mode(&sandbox.path("log"), 0o000);
    let out = run();
    mode(&sandbox.path("log"), 0o755);
    assert!(out.contains("events.jsonl'"), "{out}");
    // check-config says what 0.6.0's does.
    mode(&sandbox.path("etc/options.conf"), 0o000);
    let got = sandbox.run(&["check-config"]);
    assert_eq!(got.stdout(), "  PASS  settings are valid\n");
}

#[test]
fn engine_line() {
    let sandbox = healthy("doctor-engine", &ca_for(1000));
    let line = |options: &str| {
        sandbox.write("etc/options.conf", options);
        let out = sandbox.run(&["doctor", "--no-live"]).stdout();
        let start = "  PASS  scans run in the Rust engine: up to ";
        let line = out.lines().find(|l| l.starts_with(start));
        line.unwrap_or_else(|| panic!("{options:?}: {out}"))[start.len()..].to_string()
    };
    let set = "scan-workers = 0\nscan-memory = 1G\n";
    let shown = "1 threads, 1024 MB for scans in progress (scan-workers = 0, scan-memory = 1g)";
    for engine in ["", "scan-engine = auto\n", "scan-engine = Rust\n"] {
        assert_eq!(line(&format!("{set}{engine}")), shown);
    }
    for engine in ["python", "other"] {
        assert_eq!(
            line(&format!("{set}scan-engine = {engine}\n")),
            format!("{shown}; scan-engine = {engine} has no effect (one engine on Linux)")
        );
    }
    // auto: what the proxy itself would take.
    let (threads, budget) = proxy::inputs::rust_scan_limits(
        &Default::default(),
        proxy::inputs::cpu_count(),
        proxy::inputs::total_ram(),
    );
    let auto = format!(
        "{threads} threads, {} MB for scans in progress (scan-workers = auto, scan-memory = auto)",
        budget >> 20
    );
    assert_eq!(line(""), auto);
}

#[test]
fn containers() {
    let sandbox = healthy("doctor-docker", &ca_for(1000));
    lacks(&quiet(&sandbox), "container");
    let off = |name: &str| {
        format!(
            "  SKIP  container networks not inspected ({name} is installed; optional: ai-dlp \
             containers on)"
        )
    };
    sandbox.fake("podman", "exit 9");
    has(&quiet(&sandbox), &off("podman"));
    sandbox.fake("docker", "exit 9");
    has(&quiet(&sandbox), &off("docker"));
    let on = "  PASS  container networks inspected (Docker/Podman; containers must trust the CA)";
    sandbox.write("etc/options.conf", "containers = on\n");
    let rules = sandbox.path("etc/ai-dlp-containers.nft");
    let missing = format!(
        "  FAIL  container networks NOT inspected: containers is on, but {} is missing or empty \
         (run the installer again)",
        rules.display()
    );
    // 0.6.0 does not look at the rules.
    let alone = || sandbox.run(&["doctor", "--no-live"]);
    has(&alone().stdout(), &missing);
    assert_eq!(alone().code, 1);
    std::fs::write(&rules, "# nothing\n").unwrap();
    has(&alone().stdout(), &missing);
    std::fs::write(&rules, "table inet ai_dlp {\n}\n").unwrap();
    let marker = sandbox.write("sysroot/run/ai-dlp-containers-refused", "");
    let refused = format!(
        "  FAIL  container networks NOT inspected: containers is on, but nft refused the rules in \
         {} (run the installer again)",
        rules.display()
    );
    has(&alone().stdout(), &refused);
    std::fs::remove_file(marker).unwrap();
    for value in ["on", "true", "yes", "1"] {
        sandbox.write("etc/options.conf", format!("containers = {value}\n"));
        has(&quiet(&sandbox), on);
    }
    sandbox.write("etc/options.conf", "containers = off\n");
    has(&quiet(&sandbox), &off("docker"));
    assert!(sandbox.fake_calls("docker").is_empty());
    assert!(sandbox.fake_calls("podman").is_empty());
}

#[test]
fn last_day_of_events() {
    let sandbox = healthy("doctor-events", &ca_for(1000));
    let idle = "  WARN  no AI requests inspected in the last day (is anything using the listed \
                services?)";
    lacks(&quiet(&sandbox), "in the last day");
    let mut log = event(25, "allowed", "");
    let write = |log: &str| {
        sandbox.write("log/events.jsonl", log);
    };
    write(&log);
    has(&quiet(&sandbox), idle);
    // Refused certificates: the five hosts with the most, equal ones as first seen.
    for host in ["one", "b", "b", "a", "c", "d", "e"] {
        log += &event(2, "rejected", &format!(", \"host\": \"{host}\""));
    }
    write(&log);
    let out = quiet(&sandbox);
    has(&out, idle);
    has(
        &out,
        "  WARN  apps refused the certificate for b, one, a, c, d in the last day: they pin \
         certificates or do not trust the CA (restart them; NODE_EXTRA_CA_CERTS for Node apps)",
    );
    systemctl(&sandbox, &["ai-dlp-firewall"], "success");
    lacks(&quiet(&sandbox), "no AI requests");
    systemctl(&sandbox, &[], "success");
    // Not scanned in full: as first seen.
    for note in [
        "image sent unscanned",
        "scanner error (x)",
        "scanner error (y)",
    ] {
        log += &event(
            1,
            "redacted",
            &format!(", \"host\": \"h\", \"notes\": [\"{note}\"]"),
        );
    }
    write(&log);
    let out = quiet(&sandbox);
    lacks(&out, "no AI requests");
    let first = "  WARN  1 request(s) in the last day: content sent without a full scan (OCR \
                 limit, unreadable file)\n";
    let second = "  WARN  2 request(s) in the last day: scanned with the built-in rules only \
                  (scanner error)\n";
    assert!(out.contains(&format!("{first}{second}")), "{out}");

    // An event 0.6.0 stops at with a traceback.
    write(&event(1, "allowed", ", \"notes\": 5"));
    let engine = "tin, bank-account, passport\n";
    let out = goes_on(&sandbox, &["--no-live"], &[], engine);
    assert!(
        out.contains("\n  FAIL  cannot read the event log: "),
        "{out}"
    );
    lacks(&out, "no AI requests");
    assert_eq!(
        out.lines().filter(|l| l.contains("team")).count(),
        0,
        "{out}"
    );
}

/// The requests the engine alone did not scan, and those the proxy refused.
#[test]
fn engine_events() {
    let sandbox = healthy("doctor-fallback", &ca_for(1000));
    let lines = |notes: &[(&str, usize)], refused: usize| -> [String; 3] {
        let mut log = event(1, "allowed", "");
        for (note, times) in notes {
            let rest = format!(", \"notes\": [\"Rust scan engine {note}\"]");
            log += &event(1, "allowed", &rest).repeat(*times);
        }
        log += &event(1, "refused", ", \"host\": \"h\"").repeat(refused);
        sandbox.write("log/events.jsonl", log);
        let out = quiet(&sandbox);
        [
            "  WARN  the last resort ",
            "  PASS  the Rust engine ",
            "  WARN  requests refused ",
        ]
        .map(|start| {
            let line = out.lines().find(|l| l.starts_with(start));
            line.unwrap_or_default().to_string()
        })
    };
    let none = String::new;
    let declined = |n: usize| {
        format!(
            "  PASS  the Rust engine declined {n} request(s) in the last day, by design; each was \
             scanned in every readable form with all rules"
        )
    };
    assert_eq!(lines(&[], 0), [none(), none(), none()]);
    let by_design = ("declined (deep); scanned in every readable form", 2);
    assert_eq!(lines(&[by_design], 0), [none(), declined(2), none()]);
    let all = [
        by_design,
        ("failed (error); redacted", 1),
        ("did not answer in 360 s while busy; redacted", 2),
        (
            "did not answer in 360 s and no other scan ended (hung); redacted",
            3,
        ),
        ("failed (crash on an earlier try); redacted", 4),
        // 0.6.0's own: scanned in full.
        ("failed (error); scanned by the Python engine", 5),
    ];
    let last_resort = "  WARN  the last resort handled 10 request(s) in the last day (failed 1, \
                       busy 2, hung 3, crash guard 4): see the proxy's log";
    let refused = "  WARN  requests refused by ai-dlp in the last day: 3 (nothing was sent; repeats \
                   in 10 minutes count once; see the proxy's log)";
    assert_eq!(
        lines(&all, 3),
        [last_resort.to_string(), declined(2), refused.to_string()]
    );
    assert_eq!(lines(&all[5..], 0), [none(), none(), none()]);
}

/// A team.conf left by 0.6.0 is not read, and nothing is said about teams.
#[test]
fn a_leftover_team_conf_says_nothing() {
    let sandbox = healthy("doctor-leftover", &ca_for(41 * 24));
    sandbox.write("etc/team.conf", b"policy-url = ftp://x\xff\n");
    let got = sandbox.run(&["doctor", "--no-live"]);
    assert_eq!((got.code, got.stderr()), (0, String::new()));
    lacks(&got.stdout(), "team");
}

/// A gitleaks that works: it finds the four fake tokens (the built-in rules miss some of the
/// random values), and writes its report.
const WORKING_GITLEAKS: &str = r#"
[[ $1 == version ]] && { echo 8.30.1; exit; }
IFS= read -rd '' text
while (($#)) && [[ $1 != --report-path ]]; do shift; done
found=
for rule in '(AK''IA[A-Z2-7]{16})' '(gh''p_[A-Za-z0-9]{36})' '(sk''-ant-api03-[A-Za-z0-9_-]+)' \
    '(gl''pat-[A-Za-z0-9]{20})'; do
    [[ $text =~ $rule ]] && found+="{\"RuleID\": \"fake\", \"Secret\": \"${BASH_REMATCH[1]}\"},"
done
echo "[${found%,}]" > "$2"
"#;

/// The live test through this build's own proxy.
#[test]
fn live_through_a_real_proxy() {
    let ca = ai_dlp_ca();
    let sandbox = healthy("doctor-live", &ca.cert_pem);
    sandbox.fake("gitleaks", WORKING_GITLEAKS);
    // The proxy writes its log during the test: here from the start, so both runs see one.
    sandbox.write("log/events.jsonl", event(1, "allowed", ""));
    let proxy = ProxyChild::start(&sandbox, &ca);
    let front = Front::new(Route::Through(proxy.addr));
    let env = [("https_proxy", front.url())];
    let env = env.each_ref().map(|(name, url)| (*name, url.as_str()));
    let out = same_as_0_6_0(&sandbox, &[], &env);
    let line = "  PASS  live test: fake secrets sent to api.anthropic.com came back redacted";
    has(&out, line);
    assert_eq!(front.hosts(), ["api.anthropic.com:443"]);
}

/// The live test's failures in one line, and no live test when routing is off.
#[test]
fn live_failures() {
    let ca = ai_dlp_ca();
    let sandbox = healthy("doctor-live-fails", &ca.cert_pem);
    let failed = "  FAIL  live test failed: ";
    let front = |body: Option<Vec<u8>>| {
        let server = https(ca.server(&["api.anthropic.com"]), move |got, to| {
            let body = body.as_deref().unwrap_or(&got.body);
            let _ = to.write_all(&answer("200 OK", "", body));
        });
        Front::new(Route::To(server.addr))
    };
    // Every value came back: the lines joined, cut to 300 characters.
    let echo = front(None);
    let out = same_as_0_6_0(&sandbox, &[], &[("https_proxy", &echo.url())]);
    let line = out.lines().find(|l| l.starts_with(failed)).expect(&out);
    let start = "FAIL (leaked)  AWS access key redacted / FAIL (leaked)  GitHub token redacted / ";
    assert!(line[failed.len()..].starts_with(start), "{line}");
    let odd = "\u{e9}\n FAIL two \u{2028}three FAIL\nfour\n".repeat(20);
    let odd = front(Some(odd.into_bytes()));
    let out = same_as_0_6_0(&sandbox, &[], &[("https_proxy", &odd.url())]);
    let line = out.lines().find(|l| l.starts_with(failed)).expect(&out);
    assert!(line.contains(" / FAIL two / three FAIL / "), "{line}");

    // The reason is Rust's.
    let env = [("https_proxy", &*format!("http://{CLOSED}"))];
    let (got, want) = both(&sandbox, &[], &env);
    let why = "FAIL  could not reach the proxy: ";
    has(
        &got.stdout(),
        &format!("{failed}{why}[Errno 111] Connection refused"),
    );
    assert!(want.stdout().contains(&format!("{failed}{why}")));
    assert_eq!((got.code, want.code), (1, 1));

    // Cut to 300 characters.
    let refusal = format!("HTTP/1.1 403 {}\r\n\r\n", "\u{e9}".repeat(400));
    let refusing = Front::new(Route::Answer(refusal.into_bytes()));
    let (got, want) = both(&sandbox, &[], &[("https_proxy", &refusing.url())]);
    for out in [got.stdout(), want.stdout()] {
        let line = out.lines().find(|l| l.starts_with(failed)).expect(&out);
        assert_eq!(line[failed.len()..].chars().count(), 300, "{line}");
    }

    // Routing off: nothing is sent.
    let unused = front(None);
    systemctl(&sandbox, &["ai-dlp-firewall"], "success");
    let out = same_as_0_6_0(&sandbox, &[], &[("https_proxy", &unused.url())]);
    has(&out, "  SKIP  live redaction test (routing is off)");
    assert!(unused.hosts().is_empty());

    // No CA to trust: 0.6.0 stops with a traceback.
    systemctl(&sandbox, &[], "success");
    std::fs::remove_file(sandbox.path("etc/ca.pem")).unwrap();
    let env = [("https_proxy", &*unused.url())];
    let last = "tin, bank-account, passport\n";
    let out = goes_on(&sandbox, &[], &env, last);
    let why = "cannot read the CA certificate: [Errno 2] ";
    assert!(out.contains(&format!("\n{failed}{why}")), "{out}");
    assert!(unused.hosts().is_empty());
}

const PASSED: &str = "  PASS  live test: fake secrets sent to api.anthropic.com came back redacted";
const INCOMPLETE: &str = "  FAIL  the live test's scan was incomplete (";
const UNCONFIRMED: &str = "  WARN  the live test's scan could not be confirmed: ";

/// The doctor with its live test through a real proxy whose gitleaks answers `version` and
/// runs `scan` for anything else; `secs` is how long the proxy waits for a scan.
fn live_with_gitleaks(name: &str, scan: &str, secs: &str) -> String {
    let ca = ai_dlp_ca();
    let sandbox = healthy(name, &ca.cert_pem);
    let script = format!("[[ $1 == version ]] && {{ echo 8.30.1; exit; }}\n{scan}");
    sandbox.fake("gitleaks", &script);
    let env = [("AIDLP_TEST_WORKER_TIMEOUT", secs)];
    let proxy = ProxyChild::start_with(&sandbox, &ca, &env);
    let front = Front::new(Route::Through(proxy.addr));
    let mut cmd = sandbox.ai_dlp(&["doctor"]);
    cmd.env("https_proxy", front.url());
    let got = common::run(cmd, None);
    let out = got.stdout();
    assert!(out.contains("  PASS  gitleaks 8.30.1 ("), "{out}");
    assert_eq!(got.code, 1, "{out}{}", got.stderr());
    assert!(out.ends_with("\nProblems found (FAIL lines above).\n"));
    out
}

/// A gitleaks that fails every scan: the built-in rules catch the fake secrets, so only the
/// test's event tells.
#[test]
fn live_with_a_gitleaks_that_fails() {
    let out = live_with_gitleaks("doctor-live-gitleaks", "exit 1", "360");
    has(&out, PASSED);
    let line = out.lines().find(|l| l.starts_with(INCOMPLETE)).expect(&out);
    assert!(line.contains("gitleaks failed"), "{line}");
    lacks(&out, UNCONFIRMED);
}

/// An engine that does not answer in time: the last resort takes over. It misses one of the
/// fake secrets, so the live test fails as well, and the event says why.
#[test]
fn live_with_an_engine_that_hangs() {
    let out = live_with_gitleaks("doctor-live-engine", "exec /usr/bin/sleep 20", "2");
    let line = out.lines().find(|l| l.starts_with(INCOMPLETE)).expect(&out);
    assert!(
        line.contains("Rust scan engine did not answer in 2 s"),
        "{line}"
    );
}

/// Which events count: the tests' own, since the live test began, in either file. With none,
/// the engine is not confirmed.
#[test]
fn live_events() {
    let ca = ai_dlp_ca();
    let sandbox = healthy("doctor-live-events", &ca.cert_pem);
    let server = https(ca.server(&["api.anthropic.com"]), |_, to| {
        let _ = to.write_all(&answer("200 OK", "", b"{\"role\": \"\"}"));
    });
    let front = Front::new(Route::To(server.addr));
    let run = || {
        let mut cmd = sandbox.ai_dlp(&["doctor"]);
        cmd.env("https_proxy", front.url());
        let got = common::run(cmd, None);
        has(&got.stdout(), PASSED);
        assert_eq!(got.code, i32::from(got.stdout().contains(INCOMPLETE)));
        got.stdout()
    };
    let later = |test: bool, note: &str| {
        let at = (now() + Duration::from_secs(600)).as_millis();
        format!(
            "{{\"time\": {at}, \"action\": \"redacted\", \"test\": {test}, \"notes\": [\"{note}\"]}}\n"
        )
    };
    let old = |note: &str| {
        event(
            1,
            "redacted",
            &format!(", \"test\": true, \"notes\": [\"{note}\"]"),
        )
    };
    let bad = "scanned with ai-dlp's built-in rules (gitleaks failed: x)";
    let unconfirmed = |out: &str| {
        assert!(out.contains(UNCONFIRMED), "{out}");
        lacks(out, INCOMPLETE);
    };
    // No log; other people's events, and an earlier test's.
    unconfirmed(&run());
    let log = sandbox.write("log/events.jsonl", later(false, bad) + &old(bad));
    unconfirmed(&run());
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o000)).unwrap();
    unconfirmed(&run());
    std::fs::remove_file(&log).unwrap();
    // This one's: in order, also when the log was rotated since.
    for file in ["log/events.jsonl", "log/events.jsonl.1"] {
        let path = sandbox.write(file, later(true, "a note"));
        let out = run();
        lacks(&out, UNCONFIRMED);
        lacks(&out, INCOMPLETE);
        for note in [
            bad,
            "scanner error (x): request content removed",
            "Rust scan engine failed (error); redacted",
            "Rust scan engine failed (crash on an earlier try); redacted",
        ] {
            sandbox.write(file, later(true, "a note") + &later(true, note));
            has(&run(), &format!("{INCOMPLETE}{note}): see the proxy's log"));
        }
        std::fs::remove_file(path).unwrap();
    }
}

/// The log is rotated between the doctor's reads of its two files (another request filled it):
/// the event of the live test is still found. The first `.1` is a FIFO, so the read of it
/// waits here until the log has moved.
#[test]
fn a_rotation_during_the_read_hides_no_event() {
    let sandbox = Sandbox::new("doctor-rotation");
    let log = sandbox.write("log/events.jsonl", event(0, "redacted", ", \"test\": true"));
    let rotated = sandbox.path("log/events.jsonl.1");
    let name = std::ffi::CString::new(rotated.to_str().unwrap()).unwrap();
    // SAFETY: mkfifo reads the NUL-terminated path only.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let since = (now() - Duration::from_secs(3600)).as_millis() as i64;
    let notes = std::thread::scope(|scope| {
        let reader = scope.spawn(|| aidlp_cli::events::test_notes(&log, since));
        // Opened once the reader has it open too.
        let fifo = std::fs::OpenOptions::new()
            .write(true)
            .open(&rotated)
            .unwrap();
        std::fs::rename(&log, &rotated).unwrap();
        std::fs::write(&log, "").unwrap();
        drop(fifo);
        reader.join().unwrap()
    });
    assert_eq!(notes, Some(Vec::new()));
}

/// The files the proxy reads, where a variable names another (README, "Differences from
/// 0.6.0"), and the whole output against 0.6.0's with problems everywhere.
#[test]
fn doctor_matches_0_6_0_where_host_independent() {
    let sandbox = healthy("doctor-all", &ca_for(10 * 24 + 1));
    sandbox.write(
        "etc/options.conf",
        "colour = red\ncontainers = on\nscan-workers = 2\n",
    );
    sandbox.write("etc/ai-dlp-containers.nft", "table inet ai_dlp {\n}\n");
    sandbox.write("etc/allow.txt", "not-a-fingerprint\n");
    sandbox.write("etc/gitleaks.toml", "[[rules]]\nregex = 'x'\n");
    sandbox.write(
        "log/events.jsonl.1",
        event(3, "rejected", ", \"host\": \"pin\\ud800\""),
    );
    let quoted = event(
        1,
        "redacted",
        ", \"host\": \"h\", \"notes\": [\"gitleaks failed (x)\"]",
    );
    sandbox.write("log/events.jsonl", format!("not json\n{quoted}"));
    std::fs::remove_file(sandbox.path("bin/tesseract")).unwrap();
    // Python cannot print the lone surrogate: without it, all is the same.
    let got = sandbox.run(&["doctor", "--no-live"]);
    assert!(got.stdout().contains(" for pin\\ud800 in the last day"));
    sandbox.write(
        "log/events.jsonl.1",
        event(3, "rejected", ", \"host\": \"pin\""),
    );
    let out = quiet(&sandbox);
    assert_eq!(out.matches("\n  WARN  ").count(), 6, "{out}");
    assert_eq!(out.matches("\n  FAIL  ").count(), 1, "{out}");

    let ca = sandbox.write("other/ca.pem", ca_for(100 * 24 + 1));
    let options = sandbox.write("other/options", "containers = off\n");
    let mut cmd = sandbox.ai_dlp(&["doctor", "--no-live"]);
    cmd.env("AI_DLP_CA", &ca).env("AI_DLP_OPTIONS", &options);
    let out = common::run(cmd, None).stdout();
    has(
        &out,
        &format!("  PASS  CA {} valid for 100 more day(s)", ca.display()),
    );
    lacks(&out, "container");
    lacks(&out, "colour");
}
