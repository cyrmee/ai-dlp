//! The commands about the services: `ai-dlp status`, `version`, `on`, `off` and `log`
//! (linux/ai-dlp).
//!
//! The reference is this checkout's own wrapper, patched to the sandbox's paths
//! (tests/common/shell.rs). systemctl, journalctl, sudo, pkexec and curl are recording
//! fakes, and GitHub is a server of the test's own; the real ones are never run or asked.
#![cfg_attr(not(feature = "test-harness"), allow(dead_code, unused_imports))]

mod common;
#[path = "common/local.rs"]
mod local;
#[path = "common/shell.rs"]
mod shell;

use aidlp_cli::commands::services::version_newer;
use common::{OnPty, Ran, Sandbox};
use local::{Front, Route, TestCa, answer, https};
use shell::{reference, run_args, system_fake, take_calls};
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const NEW: &str = aidlp_scan::VERSION;

const NOTICE: &str = "
All HTTPS from your apps now goes through the proxy; only the listed domains
(ai-dlp domains) are decrypted and inspected. AI apps started before the
current certificate was installed cannot connect: restart them.
";
const IS_OFF: &str = "Routing is off: AI traffic goes out unscanned.\n";
const IS_ON: &str = "Routing is on: HTTPS from your apps goes to the proxy.\n";

fn display(sandbox: &Sandbox, rel: &str) -> String {
    sandbox.path(rel).display().to_string()
}

/// The bundle of Debian's, in the test root.
const BUNDLE: &str = "sysroot/etc/ssl/certs/ca-certificates.crt";

/// 0.6.0's wrapper on the sandbox's files. Its installed version is this build's.
fn old_wrapper(sandbox: &Sandbox) -> Command {
    sandbox.write("reference/ai_dlp.py", format!("VERSION = \"{NEW}\"\n"));
    let root = |rel: &str| display(sandbox, &format!("sysroot{rel}"));
    reference(
        sandbox,
        "ai-dlp",
        &[
            (
                "CA=/etc/ai-dlp/ca.pem",
                &format!("CA={}", display(sandbox, "etc/ca.pem")),
            ),
            (
                "/etc/ai-dlp/options.conf",
                &display(sandbox, "etc/options.conf"),
            ),
            (
                "/etc/ai-dlp/ai_dlp.py",
                &display(sandbox, "reference/ai_dlp.py"),
            ),
            ("/etc/ssl/certs/", &root("/etc/ssl/certs/")),
            ("/etc/pki/", &root("/etc/pki/")),
            ("/etc/ca-certificates/", &root("/etc/ca-certificates/")),
        ],
    )
}

/// Units in these states, a systemctl that reports and changes them as systemd does (the
/// stop of an active routing unit runs its ExecStop, that of a failed one nothing), an nft
/// whose table is loaded while `units/table` is there, and a pkexec and sudo that run what
/// they are given. `systemctl disable|enable` run `change` (bash) first.
fn units(sandbox: &Sandbox, proxy: &str, firewall: &str, change: &str) {
    set_unit(sandbox, "ai-dlp-proxy", proxy);
    set_unit(sandbox, "ai-dlp-firewall", firewall);
    sandbox.write("units/invocation", "\n");
    let table = sandbox.path("units/table");
    let _ = std::fs::remove_file(&table);
    if firewall == "active" {
        std::fs::write(&table, "").unwrap();
    }
    let units = display(sandbox, "units");
    system_fake(
        sandbox,
        "systemctl",
        &format!(
            "units='{units}'\n\
             case $1 in\n\
             is-active) state=$(< \"$units/$2\"); echo \"$state\"; [[ $state == active ]] ;;\n\
             show) echo \"$(< \"$units/invocation\")\" ;;\n\
             reset-failed) echo inactive > \"$units/$2\" ;;\n\
             enable) {change}\n : > \"$units/table\"; for u in \"${{@:3}}\"; do echo active > \"$units/$u\"; done ;;\n\
             disable) {change}\n [[ $(< \"$units/$3\") == active ]] || exit 0\n\
             /usr/bin/rm -f \"$units/table\"; echo inactive > \"$units/$3\" ;;\n\
             esac"
        ),
    );
    nft(sandbox, "");
    sandbox.fake("pkexec", "exec \"$@\"");
    sandbox.fake("sudo", "exec \"$@\"");
}

/// The fake nft of [`units`], running `first` (bash) before anything.
fn nft(sandbox: &Sandbox, first: &str) {
    let table = display(sandbox, "units/table");
    system_fake(
        sandbox,
        "nft",
        &format!(
            "{first}\n\
             case \"$*\" in\n\
             'list tables') echo 'table ip nat'; echo 'table inet ai_dlp_guard'\n\
             [[ ! -e '{table}' ]] || echo 'table inet ai_dlp' ;;\n\
             'delete table inet ai_dlp') [[ -e '{table}' ]] && /usr/bin/rm '{table}' ;;\n\
             *) exit 9 ;;\n\
             esac"
        ),
    );
}

fn table_loaded(sandbox: &Sandbox) -> bool {
    sandbox.path("units/table").exists()
}

fn set_unit(sandbox: &Sandbox, unit: &str, state: &str) {
    sandbox.write(&format!("units/{unit}"), format!("{state}\n"));
}

/// Checks two runs printed the same and ended the same.
fn same(what: &str, got: &Ran, want: &Ran) {
    assert_eq!(got.stdout(), want.stdout(), "{what}");
    assert_eq!(got.stderr(), want.stderr(), "{what}");
    assert_eq!(got.code, want.code, "{what}");
}

/// A CA in etc/ca.pem, trusted by the system or not.
fn ca(sandbox: &Sandbox, trusted: bool) {
    let ca = TestCa::named("services test CA");
    let other = TestCa::named("another CA");
    sandbox.write("etc/ca.pem", &ca.cert_pem);
    let bundle = match trusted {
        true => format!("# a comment\n{}{}", other.cert_pem, ca.cert_pem),
        false => other.cert_pem,
    };
    sandbox.write(BUNDLE, bundle);
}

#[cfg(feature = "test-harness")]
#[test]
fn status_lines() {
    let sandbox = Sandbox::new("status");
    let check = |what: &str, node: Option<&str>| {
        let [want, got] = [old_wrapper(&sandbox), sandbox.ai_dlp(&[])].map(|mut cmd| {
            if let Some(node) = node {
                cmd.env("NODE_EXTRA_CA_CERTS", node);
            }
            run_args(cmd, &["status", "ignored"], None)
        });
        same(what, &got, &want);
        assert_eq!(got.code, 0, "{what}");
        got.stdout()
    };
    units(&sandbox, "active", "active", "");
    ca(&sandbox, true);
    let shown = check("all well", None);
    assert_eq!(
        shown,
        format!(
            "proxy:    active\nrouting:  active\nCA:       trusted ({})\nversion:  {NEW}\n\
             reveal:   off\nNODE_EXTRA_CA_CERTS in this shell: <not set>\n",
            display(&sandbox, "etc/ca.pem")
        )
    );
    units(&sandbox, "failed", "inactive", "");
    ca(&sandbox, false);
    sandbox.write("etc/options.conf", "reveal=on # x\n");
    let shown = check("the other way", Some("/x/ca.pem"));
    assert!(shown.contains("\nCA:       NOT trusted (re-run the installer)\n"));
    assert!(shown.contains("\nreveal:   on\n") && shown.ends_with("shell: /x/ca.pem\n"));
    check("an empty variable", Some(""));
    std::fs::remove_file(sandbox.path("etc/ca.pem")).unwrap();
    check("no CA", None);

    // Decision 4: reveal as it is in effect, a team policy's included.
    for (own, policy, on) in [
        ("REVEAL = on\n", "", true),
        ("reveal = true\n", "", true),
        ("reveal = onx\n", "", false),
        ("reveal = on\nreveal = off\n", "", false),
        ("reveal = on\n", "reveal = off\n", false),
    ] {
        sandbox.write("etc/options.conf", own);
        sandbox.write("etc/policy/options.conf", policy);
        let shown = sandbox.run(&["status"]).stdout();
        let line = format!("\nreveal:   {}\n", if on { "on" } else { "off" });
        assert!(shown.contains(&line), "{own:?}, {policy:?}: {shown}");
    }

    // An empty CA file is trusted by no one (0.6.0 found its empty text in any bundle).
    sandbox.write("etc/ca.pem", "");
    assert!(sandbox.run(&["status"]).stdout().contains("NOT trusted"));
}

/// A systemctl that says nothing, or that is not there: `unknown`, never a guess.
#[cfg(feature = "test-harness")]
#[test]
fn status_without_an_answer_says_unknown() {
    let sandbox = Sandbox::new("status-unknown");
    for script in [None, Some("echo 'Failed to connect to bus' >&2; exit 1")] {
        if let Some(script) = script {
            sandbox.fake("systemctl", script);
        }
        let got = sandbox.run(&["status"]);
        assert!(
            got.stdout()
                .starts_with("proxy:    unknown\nrouting:  unknown\nCA:  "),
            "{}",
            got.stdout()
        );
        assert_eq!(got.code, 0);
    }
}

/// Runs 0.6.0's `on` and Rust's from the same unit states.
fn switch_on(sandbox: &Sandbox, change: &str) -> (Ran, Ran) {
    units(sandbox, "inactive", "inactive", change);
    let want = run_args(old_wrapper(sandbox), &["on"], None);
    let elevated = take_calls(sandbox, "pkexec");
    units(sandbox, "inactive", "inactive", change);
    let got = sandbox.run(&["on"]);
    assert_eq!(take_calls(sandbox, "pkexec"), elevated);
    assert_eq!(elevated.len(), 1);
    (got, want)
}

#[cfg(feature = "test-harness")]
#[test]
fn off_turns_routing_off_and_says_so() {
    let sandbox = Sandbox::new("off");
    ca(&sandbox, true);
    let helper = [
        display(&sandbox, "sysroot/usr/bin/ai-dlp"),
        "admin".into(),
        "firewall-down".into(),
    ];
    for state in ["active", "inactive"] {
        units(&sandbox, "active", state, "");
        let want = run_args(old_wrapper(&sandbox), &["off"], None);
        take_calls(&sandbox, "pkexec");
        units(&sandbox, "active", state, "");
        let got = sandbox.run(&["off"]);
        assert_eq!(got.stdout(), want.stdout() + IS_OFF, "{state}");
        assert_eq!((got.code, got.stderr()), (0, want.stderr()), "{state}");
        assert!(got.stdout().contains("\nrouting:  inactive\n"));
        assert_eq!(
            take_calls(&sandbox, "pkexec"),
            std::slice::from_ref(&helper)
        );
        assert!(!table_loaded(&sandbox));
    }
    let mut cmd = sandbox.ai_dlp(&["off"]);
    cmd.current_dir(sandbox.root());
    let got = common::run_on_pty(cmd, OnPty::Stdin);
    assert_eq!(got.code, 0);
    assert_eq!(take_calls(&sandbox, "sudo"), [helper]);
}

/// Stopping a failed unit does nothing, and a stop can fail: the rules go all the same
/// (0.6.0 left them, and showed `routing:  failed`).
#[cfg(feature = "test-harness")]
#[test]
fn off_removes_the_rules_of_a_failed_unit() {
    let sandbox = Sandbox::new("off-failed");
    let stop_fails = "echo failed > \"$units/$3\"; exit 0";
    for (state, change) in [("failed", ""), ("active", stop_fails), ("inactive", "")] {
        units(&sandbox, "failed", state, change);
        sandbox.write("units/table", "");
        run_args(old_wrapper(&sandbox), &["off"], None);
        assert!(table_loaded(&sandbox), "{state}: 0.6.0 leaves the rules");
        units(&sandbox, "failed", state, change);
        sandbox.write("units/table", "");
        let got = sandbox.run(&["off"]);
        assert_eq!((got.code, got.stderr().as_str()), (0, ""), "{state}");
        assert!(!table_loaded(&sandbox), "{state}");
        assert!(
            got.stdout().contains("\nrouting:  inactive\n"),
            "{}",
            got.stdout()
        );
        assert!(got.stdout().ends_with(IS_OFF), "{}", got.stdout());
    }
}

/// The user turns routing off because something is wrong: a dead proxy, no CA, settings
/// that cannot be read, no folders at all, or a helper that holds the lock do not stop it.
#[cfg(feature = "test-harness")]
#[test]
fn off_works_when_everything_else_is_broken() {
    use std::os::fd::AsRawFd;
    let sandbox = Sandbox::new("off-broken");
    std::fs::create_dir(sandbox.path("etc/options.conf")).unwrap();
    std::fs::create_dir(sandbox.path("etc/policy/options.conf")).unwrap();
    sandbox.write("etc/domains.txt", b"\xff\xfe");
    let off = |what: &str| {
        units(&sandbox, "failed", "active", "");
        let got = sandbox.run(&["off"]);
        assert_eq!((got.code, got.stderr().as_str()), (0, ""), "{what}");
        assert!(got.stdout().ends_with(IS_OFF), "{what}: {}", got.stdout());
        assert!(
            got.stdout()
                .starts_with("proxy:    failed\nrouting:  inactive\n")
        );
        assert!(!table_loaded(&sandbox), "{what}");
    };
    off("broken settings, no CA");
    for folder in ["etc", "state", "log", "home"] {
        std::fs::remove_dir_all(sandbox.path(folder)).unwrap();
    }
    off("no folders");
    let lock = std::fs::File::create(sandbox.path("sysroot/run/ai-dlp-admin.lock")).unwrap();
    // SAFETY: flock on a descriptor we own.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    off("the lock is held");
    std::fs::remove_dir_all(sandbox.path("sysroot/run")).unwrap();
    off("no place for the lock");
}

/// Whatever went wrong, the last line is what routing really is, and the exit code is not 0.
#[cfg(feature = "test-harness")]
#[test]
fn off_never_claims_what_did_not_happen() {
    let sandbox = Sandbox::new("off-fails");
    let by_hand = "ai-dlp: routing was not turned off; to do it by hand: \
                   sudo systemctl disable --now ai-dlp-firewall; \
                   sudo nft delete table inet ai_dlp\n";
    // Not elevated: the password was refused, or there is no pkexec.
    units(&sandbox, "active", "active", "");
    sandbox.fake("pkexec", "exit 126");
    let got = sandbox.run(&["off"]);
    assert_eq!((got.code, got.stdout().as_str()), (126, IS_ON));
    assert_eq!(got.stderr(), by_hand);
    std::fs::remove_file(sandbox.path("bin/pkexec")).unwrap();
    let got = sandbox.run(&["off"]);
    assert_eq!((got.code, got.stdout().as_str()), (127, IS_ON));
    assert!(got.stderr().ends_with(by_hand), "{}", got.stderr());
    // systemctl fails: the rules go, but the unit is still enabled.
    units(&sandbox, "active", "active", "exit 5");
    let got = sandbox.run(&["off"]);
    assert!(!table_loaded(&sandbox));
    assert_eq!(got.code, 3);
    assert_eq!(
        got.stderr(),
        "ai-dlp: systemctl disable --now ai-dlp-firewall: exit code 5\n"
    );
    assert_eq!(
        got.stdout(),
        "Routing is off now, but it comes back at the next start: ai-dlp-firewall could not be \
         disabled (sudo systemctl disable ai-dlp-firewall).\n"
    );
    // nft does not remove the rules.
    let still = "Routing may still be on: its rules could not be removed.\n";
    units(&sandbox, "active", "failed", "");
    sandbox.write("units/table", "");
    nft(&sandbox, "[[ $1 != delete ]] || exit 1");
    let got = sandbox.run(&["off"]);
    assert_eq!((got.code, got.stdout().as_str()), (4, still));
    assert!(got.stderr().ends_with(by_hand), "{}", got.stderr());
    // Nor say whether they are there.
    nft(&sandbox, "exit 1");
    let got = sandbox.run(&["off"]);
    assert_eq!((got.code, got.stdout().as_str()), (4, still));
    assert!(
        got.stderr()
            .contains("ai-dlp: cannot look at the routing rules: ")
    );
}

/// The helper reads nothing of the environment.
#[cfg(feature = "test-harness")]
#[test]
fn firewall_down_reads_only_the_test_root_and_tz() {
    let sandbox = Sandbox::new("off-env");
    units(&sandbox, "active", "failed", "exit 1");
    sandbox.write("units/table", "");
    let got = common::run_admin_checking_env(sandbox.ai_dlp(&["admin", "firewall-down"]), None);
    assert_eq!((got.code, got.stdout().as_str()), (3, ""));
    assert_eq!(
        take_calls(&sandbox, "systemctl"),
        [
            vec!["disable", "--now", "ai-dlp-firewall"],
            vec!["is-active", "ai-dlp-firewall"],
            vec!["reset-failed", "ai-dlp-firewall"],
        ]
    );
}

#[cfg(feature = "test-harness")]
#[test]
fn on_turns_routing_on() {
    let sandbox = Sandbox::new("on");
    ca(&sandbox, true);
    let (got, want) = switch_on(&sandbox, "");
    same("on", &got, &want);
    assert_eq!(got.code, 0);
    assert!(got.stdout().ends_with(NOTICE), "{}", got.stdout());
    // In a terminal, through sudo.
    units(&sandbox, "inactive", "inactive", "");
    let got = common::run_on_pty(sandbox.ai_dlp(&["on"]), OnPty::Stdin);
    assert_eq!(got.code, 0);
    assert_eq!(
        take_calls(&sandbox, "sudo"),
        [[
            "systemctl",
            "enable",
            "--now",
            "ai-dlp-proxy",
            "ai-dlp-firewall"
        ]]
    );
}

/// The notice that HTTPS goes through the proxy comes only when it does, and the exit code
/// is not 0 otherwise (0.6.0 printed it, and gave 0, in any case).
#[cfg(feature = "test-harness")]
#[test]
fn on_never_claims_what_did_not_happen() {
    let sandbox = Sandbox::new("on-fails");
    let (got, want) = switch_on(&sandbox, "exit 1");
    assert_eq!((want.code, want.stdout().as_str()), (0, NOTICE));
    assert_eq!((got.code, got.stdout().as_str()), (1, IS_OFF));
    assert_eq!(
        got.stderr(),
        "ai-dlp: routing was not turned on; to do it by hand: \
         sudo systemctl enable --now ai-dlp-proxy ai-dlp-firewall\n"
    );
    units(&sandbox, "inactive", "inactive", "");
    std::fs::remove_file(sandbox.path("bin/pkexec")).unwrap();
    let got = sandbox.run(&["on"]);
    assert_eq!((got.code, got.stdout().as_str()), (127, IS_OFF));
    // systemctl says it is done: routing is not on, or the proxy is not running.
    for (proxy, firewall, last) in [
        ("active", "inactive", "Routing is off: "),
        ("active", "failed", "Routing may still be on: "),
        ("active", "activating", "Routing is changing (activating): "),
        (
            "failed",
            "active",
            "Routing is on, but the proxy is not running (failed): ",
        ),
        (
            "activating",
            "active",
            "Routing is on, but the proxy is not running (activating): ",
        ),
    ] {
        let change = format!(
            "echo {proxy} > \"$units/ai-dlp-proxy\"; echo {firewall} > \"$units/ai-dlp-firewall\"; exit 0"
        );
        let (got, _) = switch_on(&sandbox, &change);
        let out = got.stdout();
        assert_eq!(got.code, 1, "{proxy}, {firewall}: {out}");
        assert!(out.lines().last().unwrap().starts_with(last), "{out}");
        assert!(!out.contains("now goes through the proxy"), "{out}");
    }
}

/// A proxy that dies as soon as it has started is not one that runs.
#[cfg(feature = "test-harness")]
#[test]
fn on_sees_a_proxy_that_dies_at_once() {
    let sandbox = Sandbox::new("on-dies");
    units(
        &sandbox,
        "inactive",
        "inactive",
        "for u in ai-dlp-proxy ai-dlp-firewall; do echo active > \"$units/$u\"; done\n\
         { /usr/bin/sleep 0.4; echo activating > \"$units/ai-dlp-proxy\"; } >/dev/null 2>&1 & exit 0",
    );
    let got = sandbox.run(&["on"]);
    assert_eq!(got.code, 1, "{}", got.stdout());
    assert!(
        got.stdout()
            .contains("the proxy is not running (activating)")
    );
}

/// A journalctl that answers from files: `invocation` for a query by invocation (or
/// failure 1, as one without --grep), `journal` for the unit's last lines.
fn journal(sandbox: &Sandbox, invocation: Option<&str>, journal: &str) {
    let by_run = sandbox.write("units/by-run", invocation.unwrap_or_default());
    let all = sandbox.write("units/journal", journal);
    sandbox.fake(
        "journalctl",
        &format!(
            "case $1 in _SYSTEMD_*) echo \"$(< '{}')\"; exit {} ;; *) echo \"$(< '{}')\" ;; esac",
            by_run.display(),
            i32::from(invocation.is_none()),
            all.display()
        ),
    );
}

/// GitHub: a server that sends `/releases/latest` on to `location` with `status`, reached
/// through the test's own CONNECT proxy.
fn github(sandbox: &Sandbox, status: &'static str, location: &str) -> (Front, local::Https) {
    let ca = TestCa::named("GitHub's CA");
    sandbox.write("etc/system-ca.pem", &ca.cert_pem);
    let headers = match location {
        "" => String::new(),
        to => format!("location: {to}\r\n"),
    };
    let server = https(ca.server(&["github.com"]), move |_, to| {
        let _ = to.write_all(&answer(status, &headers, b""));
    });
    (Front::new(Route::To(server.addr)), server)
}

#[cfg(feature = "test-harness")]
#[test]
fn version_lines() {
    let sandbox = Sandbox::new("version");
    units(&sandbox, "active", "active", "");
    let tag = "https://github.com/cyrmee/ai-dlp/releases/tag/";
    let ran = |v: &str| format!("ai-dlp {v} running\n");
    let own = ran(NEW);
    type Case<'a> = (
        &'a str,
        &'a str,
        Option<String>,
        String,
        &'static str,
        String,
    );
    let cases: Vec<Case> = vec![
        (
            "up to date",
            "1f",
            Some(own.clone()),
            "".into(),
            "302 Found",
            format!("{tag}v{NEW}"),
        ),
        (
            "newer, pending",
            "1f",
            Some(ran("0.5.9")),
            "".into(),
            "302 Found",
            format!("{tag}v99.0.1"),
        ),
        (
            "older",
            "1f",
            Some(own.clone()),
            "".into(),
            "302 Found",
            format!("{tag}0.0.1"),
        ),
        (
            "no invocation",
            "",
            None,
            format!("x\n{}{own}y\n", ran("0.1")),
            "302 Found",
            format!("{tag}v{NEW}"),
        ),
        (
            "no --grep",
            "1f",
            None,
            format!("a ai-dlp 1.2 running b {own}"),
            "301 Moved",
            format!("{tag}v{NEW}"),
        ),
        (
            "nothing in the journal",
            "1f",
            None,
            "ai-dlp x running\n".into(),
            "302 Found",
            format!("{tag}v{NEW}"),
        ),
        (
            "no release",
            "1f",
            Some(own.clone()),
            "".into(),
            "302 Found",
            "https://github.com/cyrmee/ai-dlp/releases".into(),
        ),
        (
            "an error",
            "1f",
            Some(own.clone()),
            "".into(),
            "404 Not Found",
            String::new(),
        ),
        (
            "no redirect",
            "1f",
            Some(own.clone()),
            "".into(),
            "200 OK",
            String::new(),
        ),
    ];
    for (what, id, by_run, all, status, location) in &cases {
        sandbox.write("units/invocation", format!("{id}\n"));
        journal(&sandbox, by_run.as_deref(), all);
        sandbox.fake("curl", &format!("printf '%s' '{location}'"));
        let want = run_args(old_wrapper(&sandbox), &["version"], None);
        let want_calls = [
            take_calls(&sandbox, "systemctl"),
            take_calls(&sandbox, "journalctl"),
        ];
        let (front, server) = github(&sandbox, status, location);
        for name in ["version", "--version"] {
            let mut cmd = sandbox.ai_dlp(&[name]);
            cmd.env("https_proxy", front.url());
            let got = common::run(cmd, None);
            same(what, &got, &want);
            assert_eq!(got.code, 0, "{what}");
            let calls = [
                take_calls(&sandbox, "systemctl"),
                take_calls(&sandbox, "journalctl"),
            ];
            assert_eq!(calls, want_calls, "{what}");
        }
        assert_eq!(
            front.hosts(),
            ["github.com:443", "github.com:443"],
            "{what}"
        );
        let got = server.got.lock().unwrap();
        assert!(
            got[0]
                .head
                .starts_with("HEAD /cyrmee/ai-dlp/releases/latest HTTP/1.1\r\n"),
            "{what}: {}",
            got[0].head
        );
    }
}

/// GitHub out of reach, or silent: the rest is printed at once, and `latest` is unknown.
#[cfg(feature = "test-harness")]
#[test]
fn version_without_github() {
    let sandbox = Sandbox::new("version-offline");
    units(&sandbox, "active", "active", "");
    sandbox.write("units/invocation", "1f\n");
    journal(&sandbox, Some(&format!("ai-dlp {NEW} running")), "");
    let whole = format!("installed: {NEW}\nrunning:   {NEW}\nlatest:    unknown (offline?)\n");
    // The sandbox's https_proxy is a closed port.
    let got = sandbox.run(&["version"]);
    assert_eq!(
        (got.code, got.stdout(), got.stderr()),
        (0, whole.clone(), String::new())
    );

    let front = Front::new(Route::Silent);
    let mut cmd = sandbox.ai_dlp(&["version"]);
    cmd.env("https_proxy", front.url()).stdout(Stdio::piped());
    let start = Instant::now();
    let mut child = cmd.spawn().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut text = String::new();
    out.read_line(&mut text).unwrap();
    out.read_line(&mut text).unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    out.read_line(&mut text).unwrap();
    assert_eq!(text, whole);
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert!(
        start.elapsed() < Duration::from_secs(14),
        "{:?}",
        start.elapsed()
    );
    // Neither systemctl nor journalctl.
    for name in ["systemctl", "journalctl"] {
        std::fs::remove_file(sandbox.path("bin").join(name)).unwrap();
    }
    let got = sandbox.run(&["version"]);
    assert_eq!((got.code, got.stderr().as_str()), (0, ""));
    assert!(got.stdout().contains("\nrunning:   unknown\n"));
}

/// Every pair of these, against the system's `sort -V`.
#[test]
fn sort_v_matches_gnu() {
    let versions = [
        "0.6.0",
        "0.6.1",
        "0.10.0",
        "0.6",
        "0.6.0.1",
        "1.0",
        "1.00",
        "01.0",
        "10.0",
        "2.0",
        "0.7.0-rc1",
        "0.7.0-rc10",
        "0.7.0-rc2",
        "0.7.0",
        "0.7.0~rc1",
        "0.7.0+b1",
        "0.7.0a",
        "0.7.0.tar",
        "0.7.0.tar.gz",
        "a",
        "B",
        ".",
        "..",
        ".5",
        "v1",
        "1.0.x86",
        "0.7.0_1",
        "1..2",
        "1.a~b.c",
    ];
    for a in versions {
        for b in versions {
            let mut cmd = Command::new("/usr/bin/sort");
            cmd.arg("-V").env_clear().env("LC_ALL", "C");
            let sorted = common::run(cmd, Some(format!("{a}\n{b}\n").as_bytes())).stdout();
            let last = sorted.lines().last().unwrap();
            assert_eq!(
                version_newer(a, b),
                a != b && last == b,
                "{a} {b}: {sorted}"
            );
        }
    }
}

#[cfg(feature = "test-harness")]
#[test]
fn log_filters_and_exit_codes() {
    let sandbox = Sandbox::new("log");
    for (what, script) in [
        (
            "some lines",
            "printf 'x ai-dlp: one\\nother\\nTraceback (most\\nan Error: y\\nerror\\nai-dlp last'",
        ),
        ("none", "echo other"),
        ("nothing", ""),
        ("a failure after lines", "echo ai-dlp; echo why >&2; exit 3"),
        ("a failure without", "exit 3"),
        ("bytes", "printf 'ai-dlp \\xc3\\xa9\\r\\n'"),
    ] {
        sandbox.fake("journalctl", script);
        for args in [
            &["log"][..],
            &["log", "-n", "5", "--since", "a day ago", ""],
        ] {
            let want = run_args(old_wrapper(&sandbox), args, None);
            let want_calls = take_calls(&sandbox, "journalctl");
            let got = sandbox.run(args);
            same(what, &got, &want);
            assert_eq!(take_calls(&sandbox, "journalctl"), want_calls, "{what}");
        }
    }
    std::fs::remove_file(sandbox.path("bin/journalctl")).unwrap();
    let got = sandbox.run(&["log"]);
    assert_eq!((got.code, got.stdout().as_str()), (1, ""));
    assert_eq!(
        got.stderr(),
        "ai-dlp: cannot read the log: journalctl not found\n"
    );
}

/// `log -f`: each line as it comes; and once the reader has gone, the command ends, and
/// journalctl with it.
#[cfg(feature = "test-harness")]
#[test]
fn log_follows_and_ends_with_its_reader() {
    let sandbox = Sandbox::new("log-follow");
    let pid = display(&sandbox, "fakes/pid");
    sandbox.fake(
        "journalctl",
        &format!(
            "echo $$ > '{pid}'; echo ai-dlp one; /usr/bin/sleep 1; echo ai-dlp two; exec /usr/bin/sleep 30"
        ),
    );
    let mut cmd = sandbox.ai_dlp(&["log", "-f"]);
    cmd.stdout(Stdio::piped());
    let start = Instant::now();
    let mut child = cmd.spawn().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert_eq!(line, "ai-dlp one\n");
    drop(out);
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
    let pid = std::fs::read_to_string(pid).unwrap();
    assert!(!std::path::Path::new("/proc").join(pid.trim()).exists());
}
