//! `ai-dlp admin set-option` and `admin firewall-up` (0.6.0's root helpers linux/set-option
//! and linux/firewall-up), and the user commands that change or show one option: `reveal`,
//! `pii`, `containers`, `workers`, `engine`, `scan-memory` (linux/ai-dlp).
//!
//! The reference is this checkout's own script, patched to the sandbox's paths
//! (tests/common/shell.rs). sudo, pkexec, systemctl and nft are recording fakes; the real
//! ones are never run.
#![cfg_attr(not(feature = "test-harness"), allow(dead_code, unused_imports))]

mod common;
#[path = "common/shell.rs"]
mod shell;

use common::{OnPty, Ran, Sandbox};
use shell::{reference, run_args, system_fake, take_calls};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

/// The usage 0.6.0's set-option prints for anything it refuses.
const SET_OPTION_USAGE: &str = "\
usage: set-option reveal|containers|pii-<category> on|off
       set-option email-allow DOMAIN[,DOMAIN...]   (empty to clear)
       set-option scan-workers auto|0-16
       set-option scan-engine auto|rust|python
       set-option scan-memory auto|64M-16384M|1G-16G
";

/// A fake systemctl by whose word routing is off (it says nothing to 0.6.0's restart).
const FIREWALL_OFF: &str = "[[ $1 != is-active ]] || { echo inactive; exit 3; }";

/// Every option with two values set-option takes.
const OPTIONS: &[(&str, [&str; 2])] = &[
    ("reveal", ["on", "off"]),
    ("containers", ["on", "off"]),
    ("pii-phone", ["on", "off"]),
    ("pii-email", ["on", "off"]),
    ("pii-card", ["on", "off"]),
    ("pii-iban", ["on", "off"]),
    ("pii-tin", ["on", "off"]),
    ("pii-bank-account", ["on", "off"]),
    ("pii-passport", ["on", "off"]),
    ("pii-names", ["on", "off"]),
    ("scan-workers", ["auto", "16"]),
    ("scan-engine", ["rust", "python"]),
    ("scan-memory", ["64m", "16g"]),
    ("email-allow", ["Example.ORG,a-b.example", ""]),
];

fn display(sandbox: &Sandbox, rel: &str) -> String {
    sandbox.path(rel).display().to_string()
}

/// 0.6.0's set-option on the sandbox's options.conf; its systemctl is the fake, by path.
fn old_set_option(sandbox: &Sandbox) -> Command {
    let systemctl = format!("  {} ", display(sandbox, "bin/systemctl"));
    reference(
        sandbox,
        "set-option",
        &[
            (
                "/etc/ai-dlp/options.conf",
                &display(sandbox, "etc/options.conf"),
            ),
            ("  systemctl ", &systemctl),
        ],
    )
}

fn new_set_option(sandbox: &Sandbox) -> Command {
    sandbox.ai_dlp(&["admin", "set-option"])
}

/// Puts options.conf at `text` with `mode` (None: no file).
fn set_options(sandbox: &Sandbox, text: Option<&[u8]>, mode: u32) {
    let path = sandbox.path("etc/options.conf");
    let _ = std::fs::remove_file(&path);
    if let Some(text) = text {
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

/// options.conf's bytes and mode, or None when there is none.
fn options_state(sandbox: &Sandbox) -> Option<(Vec<u8>, u32)> {
    let path = sandbox.path("etc/options.conf");
    let meta = std::fs::symlink_metadata(&path).ok()?;
    Some((
        std::fs::read(&path).unwrap(),
        meta.permissions().mode() & 0o7777,
    ))
}

/// Checks two runs printed the same and ended the same.
fn same(what: &str, got: &Ran, want: &Ran) {
    assert_eq!(got.stdout(), want.stdout(), "{what}");
    assert_eq!(got.stderr(), want.stderr(), "{what}");
    assert_eq!(got.code, want.code, "{what}");
}

/// options.conf texts for option `key`, by name. Each ends in a newline, or its last line
/// is one of `key`'s: a text whose last line is another's without a newline is
/// [`a_new_line_after_a_file_without_a_final_newline`].
fn odd_files(key: &str) -> Vec<(&'static str, Option<Vec<u8>>)> {
    let text = |s: String| Some(s.into_bytes());
    vec![
        ("missing", None),
        ("empty", text(String::new())),
        ("set", text(format!("# ai-dlp\n\n{key} = x\n"))),
        (
            "duplicates",
            text(format!("{key} = a\nother = 1\n{key}=b\n  {key}  =  c  \n")),
        ),
        (
            "commented out",
            text(format!("# {key} = on\n#{key} = on\n")),
        ),
        ("CRLF", text(format!("a = 1\r\n{key} = on\r\nb = 2\r\n"))),
        ("tabs", text(format!("\t{key}\t=\ton\t\n"))),
        (
            "a trailing comment",
            text(format!("{key} = on # caf\u{e9} = {key} = x\n")),
        ),
        ("no value", text(format!("{key} =\n{key}=\n"))),
        ("no equals sign", text(format!("{key}\n{key} on\n"))),
        (
            "other keys that hold it",
            text(format!(
                "{key}x = 1\nx{key} = 1\nx-{key} = 1\n{key}-x = 1\n"
            )),
        ),
        (
            "no final newline after its own line",
            text(format!("a = 1\n{key} = on")),
        ),
        ("only blank lines", text("\n \n\t\n".to_string())),
    ]
}

/// Files whose `key` lines the proxy reads and sed does not, or the other way round: 0.6.0
/// left such a line in effect, or lost what followed it. By name, with what the lines that
/// do not set `key` must still be afterwards.
fn files_sed_misreads(key: &str) -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    let upper = key.to_uppercase();
    let case = |name, text: String, kept: &str| (name, text.into_bytes(), kept.as_bytes().to_vec());
    vec![
        case("upper case", format!("{upper} = x\n"), ""),
        case(
            "upper case after its own line",
            format!("{key} = x\na = 1\n{upper} = y\n"),
            "a = 1\n",
        ),
        case(
            "a non-breaking space",
            format!("\u{a0}{key}\u{3000}= x\n"),
            "",
        ),
        case(
            "CR ends a line",
            format!("a = 1\r{key} = x\rb = 2\n"),
            "a = 1\rb = 2\n",
        ),
        case("CR after it", format!("{key} = x\rb = 2\n"), "b = 2\n"),
        case(
            "line ends of Python's own",
            format!("a = 1\u{2028}{key} = x\x0c{upper} = y\u{85}b = 2"),
            "a = 1\u{2028}b = 2",
        ),
        case(
            "blanks that end lines",
            format!(" \t\r\x0b\x0c{key} \t\r\x0b\x0c= x\n"),
            &format!(" \t\r\x0b\x0c{key} \t\r\x0b\x0c= x\n"),
        ),
    ]
}

/// `key`'s value as the proxy reads options.conf.
fn in_effect(sandbox: &Sandbox, key: &str) -> Option<String> {
    let (text, _) = options_state(sandbox).expect("options.conf");
    proxy::inputs::parse_options_ordered(&String::from_utf8_lossy(&text))
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

/// R-4.4: once set, a value is the one the proxy takes, whatever the file held.
#[cfg(feature = "test-harness")]
#[test]
fn the_value_set_is_the_value_in_effect() {
    let sandbox = Sandbox::new("set-option-effect");
    system_fake(&sandbox, "systemctl", FIREWALL_OFF);
    for (key, values) in OPTIONS {
        let odd = odd_files(key)
            .into_iter()
            .map(|(name, file)| (name, file, None));
        let misread = files_sed_misreads(key)
            .into_iter()
            .map(|(name, file, kept)| (name, Some(file), Some(kept)));
        for (name, file, kept) in odd.chain(misread) {
            for value in values {
                let what = format!("{key} = {value:?}, {name}");
                set_options(&sandbox, file.as_deref(), 0o644);
                let got = run_args(new_set_option(&sandbox), &[*key, value], None);
                assert_eq!((got.code, got.stderr().as_str()), (0, ""), "{what}");
                assert_eq!(
                    in_effect(&sandbox, key),
                    Some(value.to_lowercase()),
                    "{what}"
                );
                // Its own lines aside, the file is as it was.
                let Some(kept) = &kept else { continue };
                let after = String::from_utf8(options_state(&sandbox).unwrap().0).unwrap();
                let line = got.stdout().trim_end_matches('\n').to_string();
                assert!(after.contains(&line), "{what}");
                let rest = without_line(&after, &line);
                assert_eq!(rest.as_bytes(), kept, "{what}: {after:?}");
            }
        }
    }
}

/// `text` without each `line` and the line end after it.
fn without_line(text: &str, line: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(line) {
        out.push_str(&rest[..at]);
        rest = &rest[at + line.len()..];
        let mut chars = rest.chars();
        chars.next();
        rest = chars.as_str();
    }
    out.push_str(rest);
    out
}

#[cfg(feature = "test-harness")]
#[test]
fn set_option_matches_0_6_0_on_odd_files() {
    let sandbox = Sandbox::new("set-option");
    system_fake(&sandbox, "systemctl", FIREWALL_OFF);
    for (key, values) in OPTIONS {
        for (name, file) in odd_files(key) {
            for (value, mode) in values.iter().zip([0o644, 0o600]) {
                let what = format!("{key} = {value:?}, {name}");
                set_options(&sandbox, file.as_deref(), mode);
                let want = run_args(old_set_option(&sandbox), &[*key, value], None);
                let want_file = options_state(&sandbox);
                let want_calls = take_calls(&sandbox, "systemctl");
                assert_eq!(want.code, 0, "{what}: {}", want.stderr());

                set_options(&sandbox, file.as_deref(), mode);
                let got = run_args(new_set_option(&sandbox), &[*key, value], None);
                same(&what, &got, &want);
                assert_eq!(options_state(&sandbox), want_file, "{what}");
                assert_eq!(want_file.map(|f| f.1), Some(0o644), "{what}");
                // `containers`: 0.6.0 restarts the unit, Rust asks whether it runs.
                assert_eq!(
                    take_calls(&sandbox, "systemctl").len(),
                    want_calls.len(),
                    "{what}"
                );
                assert!(!sandbox.path("etc/.options.conf.tmp").exists(), "{what}");
            }
        }
    }
}

/// Bytes that are not UTF-8 on the option's own line go with the line, and stay anywhere
/// else, as sed does it in the C locale (pkexec's).
#[cfg(feature = "test-harness")]
#[test]
fn set_option_keeps_bytes_that_are_not_utf8() {
    let sandbox = Sandbox::new("set-option-bytes");
    let file = b"# caf\xe9\nreveal = on # \xff\xfe\nx = \xe9\n";
    set_options(&sandbox, Some(file), 0o644);
    let mut old = reference(
        &sandbox,
        "set-option",
        &[(
            "/etc/ai-dlp/options.conf",
            &display(&sandbox, "etc/options.conf"),
        )],
    );
    old.env("LC_ALL", "C");
    let want = run_args(old, &["reveal", "off"], None);
    let want_file = options_state(&sandbox);
    set_options(&sandbox, Some(file), 0o644);
    let got = run_args(new_set_option(&sandbox), &["reveal", "off"], None);
    same("bytes", &got, &want);
    assert_eq!(options_state(&sandbox), want_file);
    assert_eq!(want_file.unwrap().0, b"# caf\xe9\nreveal = off\nx = \xe9\n");
}

/// 0.6.0 glued the new line to a last line that has no newline, which spoiled both; here
/// the newline comes first (README, "Differences from 0.6.0").
#[cfg(feature = "test-harness")]
#[test]
fn a_new_line_after_a_file_without_a_final_newline() {
    let sandbox = Sandbox::new("set-option-eof");
    set_options(&sandbox, Some(b"scan-workers = 4"), 0o644);
    let got = run_args(new_set_option(&sandbox), &["reveal", "on"], None);
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert_eq!(got.stdout(), "reveal = on\n");
    assert_eq!(
        options_state(&sandbox).unwrap().0,
        b"scan-workers = 4\nreveal = on\n"
    );
}

/// Every pair here gets the same verdict from both; `written` says which.
#[cfg(feature = "test-harness")]
#[test]
fn set_option_refuses_what_0_6_0_refuses() {
    let sandbox = Sandbox::new("set-option-refuse");
    system_fake(&sandbox, "systemctl", FIREWALL_OFF);
    let long = "a".repeat(100_000) + "_";
    let refused: Vec<Vec<&[u8]>> = vec![
        vec![],
        vec![b"reveal"],
        vec![b""],
        vec![b"", b"on"],
        vec![b"reveal", b""],
        vec![b"reveal", b"On"],
        vec![b"reveal", b"on "],
        vec![b"reveal", b" on"],
        vec![b"reveal", b"on\n"],
        vec![b"reveal", b"on\nreveal = off"],
        vec![b"reveal", b"true"],
        vec![b"reveal", b"\xff"],
        vec![b"Reveal", b"on"],
        vec![b"reveal ", b"on"],
        vec![b"rev.al", b"on"],
        vec![b"reveal\n", b"on"],
        vec![b"pii-", b"on"],
        vec![b"pii-bogus", b"on"],
        vec![b"pii-phone=x", b"on"],
        vec![b"scan-wrkers", b"auto"],
        vec!["scan-workers".as_bytes(), "\u{ff11}\u{ff16}".as_bytes()],
        vec!["scan-workers".as_bytes(), "\u{663}".as_bytes()],
        vec![b"scan-workers", b"016"],
        vec![b"scan-workers", b"17"],
        vec![b"scan-workers", b"-1"],
        vec![b"scan-workers", b"+1"],
        vec![b"scan-workers", b""],
        vec![b"scan-workers", b"auto "],
        vec![b"scan-workers", b"AUTO"],
        vec![b"scan-engine", b"pypy"],
        vec![b"scan-engine", b"Rust"],
        vec![b"scan-memory", b"63M"],
        vec![b"scan-memory", b"16385M"],
        vec![b"scan-memory", b"99999M"],
        vec![b"scan-memory", b"100000M"],
        vec![b"scan-memory", b"17G"],
        vec![b"scan-memory", b"0G"],
        vec![b"scan-memory", b"064M"],
        vec![b"scan-memory", b"512"],
        vec![b"scan-memory", b"512K"],
        vec![b"scan-memory", b"512MB"],
        vec![b"scan-memory", b"G"],
        vec![b"scan-memory", b"auto "],
        vec!["scan-memory".as_bytes(), "\u{ff11}G".as_bytes()],
        vec![b"scan-memory", b"1G\n"],
        vec![b"email-allow", b"a,b,"],
        vec![b"email-allow", b"a,,b"],
        vec![b"email-allow", b","],
        vec![b"email-allow", b"a b"],
        vec![b"email-allow", b"@a.org"],
        vec![b"email-allow", b"a/e;w x"],
        vec![b"email-allow", b"a&b"],
        vec![b"email-allow", b"a\\1"],
        vec![b"email-allow", b"a.org\nreveal = on"],
        vec![b"email-allow", b"a=b"],
        vec!["email-allow".as_bytes(), "caf\u{e9}.org".as_bytes()],
        vec![b"email-allow", b"a\xff"],
        vec![b"email-allow", long.as_bytes()],
    ];
    for args in &refused {
        let args: Vec<&OsStr> = args.iter().map(|a| OsStr::from_bytes(a)).collect();
        let what: String = format!("{args:?}").chars().take(100).collect();
        let want = run_args(old_set_option(&sandbox), &args, None);
        assert_eq!(want.code, 2, "{what}: {}", want.stdout());
        assert_eq!(options_state(&sandbox), None, "{what}");
        let got = run_args(new_set_option(&sandbox), &args, None);
        same(&what, &got, &want);
        assert_eq!(got.stderr(), SET_OPTION_USAGE, "{what}");
        assert_eq!(options_state(&sandbox), None, "{what}");
    }
    assert!(take_calls(&sandbox, "systemctl").is_empty());

    // The edges both take. (`,x` is one: the first name of the list may be empty.)
    for args in [
        &["scan-workers", "0"][..],
        &["scan-workers", "9"],
        &["scan-workers", "10"],
        &["scan-memory", "auto"],
        &["scan-memory", "64M"],
        &["scan-memory", "16384m"],
        &["scan-memory", "1g"],
        &["scan-memory", "16G"],
        &["email-allow", ",x"],
        &["email-allow", "-.-"],
        &["email-allow"],
        // More arguments are ignored.
        &["reveal", "on", "off"],
    ] {
        set_options(&sandbox, None, 0);
        let want = run_args(old_set_option(&sandbox), args, None);
        assert_eq!(want.code, 0, "{args:?}");
        let want_file = options_state(&sandbox);
        set_options(&sandbox, None, 0);
        let got = run_args(new_set_option(&sandbox), args, None);
        same(&format!("{args:?}"), &got, &want);
        assert_eq!(options_state(&sandbox), want_file, "{args:?}");
    }
    // Stricter: ASCII only. In a UTF-8 locale bash lower-cases U+212A (the Kelvin sign) to
    // `k`; here it is refused.
    set_options(&sandbox, None, 0);
    let got = run_args(
        new_set_option(&sandbox),
        &["email-allow", "\u{212a}.org"],
        None,
    );
    assert_eq!((got.code, got.stderr().as_str()), (2, SET_OPTION_USAGE));
    assert_eq!(options_state(&sandbox), None);
}

#[cfg(feature = "test-harness")]
#[test]
fn email_allow_lowercased() {
    let sandbox = Sandbox::new("email-allow");
    let got = run_args(
        new_set_option(&sandbox),
        &["email-allow", "Example.ORG,B.Example"],
        None,
    );
    assert_eq!(got.stdout(), "email-allow = example.org,b.example\n");
    assert_eq!(
        options_state(&sandbox).unwrap().0,
        b"email-allow = example.org,b.example\n"
    );
    let got = run_args(new_set_option(&sandbox), &["email-allow", ""], None);
    assert_eq!(got.stdout(), "email-allow = \n");
    assert_eq!(options_state(&sandbox).unwrap().0, b"email-allow = \n");
}

/// While routing is on, `containers` loads the rules again in place, as firewall-up does:
/// nothing stops the unit, so there is no moment without rules (0.6.0 restarted it). When
/// routing is off it loads nothing. No other option asks.
#[cfg(feature = "test-harness")]
#[test]
fn containers_reloads_the_rules_in_place() {
    let sandbox = Sandbox::new("containers-reload");
    sandbox.write("etc/ai-dlp.nft", "base\n");
    sandbox.write("etc/ai-dlp-containers.nft", "containers\n");
    fake_nft(&sandbox, 0);
    let asked = [["is-active", "ai-dlp-firewall.service"]];
    system_fake(&sandbox, "systemctl", "echo active");
    for (value, rules) in [("on", &b"base\ncontainers\n"[..]), ("off", b"base\n")] {
        let got = run_args(new_set_option(&sandbox), &["containers", value], None);
        assert_eq!((got.code, got.stderr().as_str()), (0, ""), "{value}");
        assert_eq!(got.stdout(), format!("containers = {value}\nloaded\n"));
        assert_eq!(take_nft(&sandbox).as_deref(), Some(rules), "{value}");
        assert_eq!(take_calls(&sandbox, "systemctl"), asked, "{value}");
    }
    system_fake(&sandbox, "systemctl", "echo inactive; exit 3");
    let got = run_args(new_set_option(&sandbox), &["containers", "on"], None);
    assert_eq!((got.code, got.stdout().as_str()), (0, "containers = on\n"));
    assert_eq!(take_nft(&sandbox), None);
    take_calls(&sandbox, "systemctl");
    run_args(new_set_option(&sandbox), &["reveal", "on"], None);
    assert!(take_calls(&sandbox, "systemctl").is_empty());

    // nft refuses the rules: its exit code; the rules there were stay (one transaction).
    system_fake(&sandbox, "systemctl", "echo active");
    fake_nft(&sandbox, 3);
    let got = run_args(new_set_option(&sandbox), &["containers", "on"], None);
    assert_eq!(got.code, 3);
    // systemctl does not say, or is not there.
    take_nft(&sandbox);
    let cannot = |why: &str| {
        let got = run_args(new_set_option(&sandbox), &["containers", "off"], None);
        assert_eq!((got.code, got.stdout().as_str()), (1, "containers = off\n"));
        assert_eq!(
            got.stderr(),
            format!(
                "ai-dlp: containers is set, but the routing rules were not loaded again: {why}\n"
            )
        );
        assert_eq!(take_nft(&sandbox), None);
    };
    system_fake(&sandbox, "systemctl", "exit 1");
    cannot("systemctl did not say whether routing is on");
    std::fs::remove_file(sandbox.path("sysroot/usr/bin/systemctl")).unwrap();
    cannot("systemctl not found");
}

/// What a helper must not follow or overwrite, and what it cannot write.
#[cfg(feature = "test-harness")]
#[test]
fn set_option_follows_no_link_and_says_what_it_cannot_write() {
    let sandbox = Sandbox::new("set-option-links");
    let outside = sandbox.write("outside.conf", "reveal = on\n");
    let options = sandbox.path("etc/options.conf");
    let tmp = sandbox.path("etc/.options.conf.tmp");
    // At the temp name: removed, not written through.
    std::os::unix::fs::symlink(&outside, &tmp).unwrap();
    let got = run_args(new_set_option(&sandbox), &["reveal", "off"], None);
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert!(std::fs::symlink_metadata(&tmp).is_err());
    assert_eq!(options_state(&sandbox).unwrap().0, b"reveal = off\n");
    // At options.conf, and a folder there: refused, one line, exit 1.
    std::fs::remove_file(&options).unwrap();
    std::os::unix::fs::symlink(&outside, &options).unwrap();
    let refused = |what: &str| {
        let got = run_args(new_set_option(&sandbox), &["reveal", "off"], None);
        assert_eq!(got.code, 1, "{what}");
        assert_eq!(got.stdout(), "", "{what}");
        let err = got.stderr();
        assert!(
            err.starts_with("ai-dlp: cannot read the settings: ") && err.lines().count() == 1,
            "{what}: {err}"
        );
        assert!(!tmp.exists(), "{what}");
    };
    refused("a link");
    assert!(options.is_symlink());
    std::fs::remove_file(&options).unwrap();
    std::fs::create_dir(&options).unwrap();
    refused("a folder");
    assert_eq!(std::fs::read(&outside).unwrap(), b"reveal = on\n");
}

/// The option's whole path: an existing file, the restart, and the environment read.
#[cfg(feature = "test-harness")]
#[test]
fn the_helpers_read_only_the_test_root_and_tz() {
    let sandbox = Sandbox::new("options-env");
    system_fake(&sandbox, "systemctl", FIREWALL_OFF);
    system_fake(&sandbox, "nft", "exit 0");
    set_options(&sandbox, Some(b"containers = off\n"), 0o600);
    let mut cmd = new_set_option(&sandbox);
    cmd.args(["containers", "on"]);
    let got = common::run_admin_checking_env(cmd, None);
    assert_eq!((got.code, got.stderr().as_str()), (0, ""));
    assert_eq!(take_calls(&sandbox, "systemctl").len(), 1);

    sandbox.write("etc/ai-dlp.nft", "one\n");
    sandbox.write("etc/ai-dlp-containers.nft", "two\n");
    let got = common::run_admin_checking_env(sandbox.ai_dlp(&["admin", "firewall-up"]), None);
    assert_eq!((got.code, got.stderr().as_str()), (0, ""));
    assert_eq!(take_calls(&sandbox, "nft"), [["-f", "-"]]);
    // And with nothing it needs.
    std::fs::remove_file(sandbox.path("etc/ai-dlp.nft")).unwrap();
    let got = common::run_admin_checking_env(sandbox.ai_dlp(&["admin", "firewall-up"]), None);
    assert_eq!(got.code, 1);
}

/// The fake nft: keeps what it was fed in `<sandbox>/fakes/nft.stdin`.
fn fake_nft(sandbox: &Sandbox, code: i32) {
    let to = display(sandbox, "fakes/nft.stdin");
    system_fake(
        sandbox,
        "nft",
        &format!("/usr/bin/cat > '{to}'; echo loaded; exit {code}"),
    );
}

/// What nft was fed, forgotten (None: it did not run).
fn take_nft(sandbox: &Sandbox) -> Option<Vec<u8>> {
    let file = sandbox.path("fakes/nft.stdin");
    let got = std::fs::read(&file).ok();
    let _ = std::fs::remove_file(&file);
    got
}

fn old_firewall_up(sandbox: &Sandbox) -> Command {
    reference(
        sandbox,
        "firewall-up",
        &[
            ("/etc/ai-dlp/", &format!("{}/", display(sandbox, "etc"))),
            ("/usr/bin/nft", &display(sandbox, "bin/nft")),
        ],
    )
}

#[cfg(feature = "test-harness")]
#[test]
fn firewall_up_matches_0_6_0() {
    let sandbox = Sandbox::new("firewall-up");
    fake_nft(&sandbox, 0);
    let base = b"table inet ai_dlp {\n}\n# \xff no newline";
    let containers = b"table inet ai_dlp_containers {\n}\n";
    sandbox.write("etc/ai-dlp.nft", base);
    sandbox.write("etc/ai-dlp-containers.nft", containers);
    let both = [&base[..], containers].concat();
    let cases: &[(Option<&str>, bool)] = &[
        (None, false),
        (Some(""), false),
        (Some("containers = on\n"), true),
        (Some("containers = true\n"), true),
        (Some("containers = yes\n"), true),
        (Some("containers = 1\n"), true),
        (Some("containers = on # x\n"), true),
        (Some("containers=on#x"), true),
        (Some("\tcontainers\t=\ton\t\r\n"), true),
        (Some("containers = on x\n"), false),
        (Some("containers = off\n"), false),
        (Some("containers = only\n"), false),
        (Some("containers = 10\n"), false),
        (Some("containers = On\n"), false),
        (Some("Containers = on\n"), false),
        (Some("containers =\n"), false),
        (Some("# containers = on\n"), false),
        (Some("xcontainers = on\n"), false),
        (Some("containers on\n"), false),
    ];
    for (options, with_containers) in cases {
        let what = format!("{options:?}");
        set_options(&sandbox, options.map(str::as_bytes), 0o644);
        let want = common::run(old_firewall_up(&sandbox), None);
        let want_rules = take_nft(&sandbox);
        let got = sandbox.run(&["admin", "firewall-up"]);
        same(&what, &got, &want);
        let rules = take_nft(&sandbox);
        assert_eq!(rules, want_rules, "{what}");
        let expected = if *with_containers { &both[..] } else { base };
        assert_eq!(rules.as_deref(), Some(expected), "{what}");
        assert_eq!(take_calls(&sandbox, "nft"), [["-f", "-"], ["-f", "-"]]);
    }
    // nft's own failure is the helper's.
    fake_nft(&sandbox, 3);
    let want = common::run(old_firewall_up(&sandbox), None);
    let got = sandbox.run(&["admin", "firewall-up"]);
    same("nft fails", &got, &want);
    assert_eq!(got.code, 3);
}

/// The container rules missing, blank or unreadable: the base rules load all the same, with
/// one line, exit 0 (a unit that failed after loading could not be stopped). Only without
/// base rules is nothing loaded.
#[cfg(feature = "test-harness")]
#[test]
fn firewall_up_loads_the_base_rules_whatever_the_container_rules_are() {
    let sandbox = Sandbox::new("firewall-missing");
    fake_nft(&sandbox, 0);
    let base = sandbox.write("etc/ai-dlp.nft", "base\n");
    let containers = sandbox.path("etc/ai-dlp-containers.nft");
    set_options(&sandbox, Some(b"containers = on\n"), 0o644);
    let up = |what: &str, code: i32, rules: Option<&[u8]>, start: &str| {
        let got = sandbox.run(&["admin", "firewall-up"]);
        assert_eq!(got.code, code, "{what}: {}", got.stderr());
        assert_eq!(take_nft(&sandbox).as_deref(), rules, "{what}");
        let err = got.stderr();
        assert!(
            err.starts_with(start) && err.lines().count() == 1,
            "{what}: {err}"
        );
    };
    let listing = |first: &str| {
        let got = sandbox.run(&["containers"]);
        assert!(got.stdout().starts_with(first), "{}", got.stdout());
    };
    let not = format!(
        "containers: NOT inspected: containers is on, but {} is missing or empty (run the \
         installer again)\n\nA container",
        containers.display()
    );
    let line = "ai-dlp: containers are NOT inspected, only this machine's own traffic: ";
    up("missing", 0, Some(b"base\n"), line);
    listing(&not);
    for blank in ["", " \n\t\r\n", "# only a comment\n\n"] {
        std::fs::write(&containers, blank).unwrap();
        up("blank", 0, Some(b"base\n"), line);
        listing(&not);
    }
    std::fs::remove_file(&containers).unwrap();
    std::fs::create_dir(&containers).unwrap();
    up("a folder", 0, Some(b"base\n"), line);
    std::fs::remove_dir(&containers).unwrap();
    std::fs::write(&containers, "containers\n").unwrap();
    listing("containers: inspected (");

    let refused = "ai-dlp: cannot load the routing rules: ";
    for blank in ["", "\n", "#!/usr/sbin/nft -f\n"] {
        std::fs::write(&base, blank).unwrap();
        up("a blank base", 1, None, refused);
    }
    std::fs::remove_file(&base).unwrap();
    up("no base", 1, None, refused);
    std::fs::write(&base, "base\n").unwrap();
    // Settings that cannot be read: the base rules load all the same (routing must not stay
    // off), and one line says so.
    std::fs::remove_file(sandbox.path("etc/options.conf")).unwrap();
    std::fs::create_dir(sandbox.path("etc/options.conf")).unwrap();
    let got = sandbox.run(&["admin", "firewall-up"]);
    assert_eq!(got.code, 0);
    assert_eq!(take_nft(&sandbox).as_deref(), Some(&b"base\n"[..]));
    let err = got.stderr();
    assert!(
        err.starts_with("ai-dlp: cannot read the settings, containers are not routed: ")
            && err.lines().count() == 1,
        "{err}"
    );
    // No nft: 127, as bash.
    std::fs::remove_file(sandbox.path("sysroot/usr/bin/nft")).unwrap();
    std::fs::remove_dir(sandbox.path("etc/options.conf")).unwrap();
    let got = sandbox.run(&["admin", "firewall-up"]);
    assert_eq!(got.code, 127);
    assert_eq!(
        got.stderr(),
        "ai-dlp: cannot load the routing rules: nft not found\n"
    );
}

/// Container rules nft refuses (a file cut short): the base rules load alone, with one
/// warning and exit 0, and the listing says so until rules of both kinds load.
#[cfg(feature = "test-harness")]
#[test]
fn firewall_up_loads_the_base_rules_when_nft_refuses_the_others() {
    let sandbox = Sandbox::new("firewall-refused");
    let to = display(&sandbox, "fakes/nft.stdin");
    system_fake(
        &sandbox,
        "nft",
        &format!(
            "text=$(/usr/bin/cat; echo x); [[ $text != *broken* ]] || {{ echo 'syntax error' >&2; exit 1; }}\n\
             printf '%s' \"${{text%x}}\" > '{to}'"
        ),
    );
    let base = sandbox.write("etc/ai-dlp.nft", "base\n");
    let containers = sandbox.write("etc/ai-dlp-containers.nft", "broken\n");
    set_options(&sandbox, Some(b"containers = on\n"), 0o644);
    let warning = "ai-dlp: containers are NOT inspected, only this machine's own traffic: nft \
                   refuses the rules in ";
    let first = || {
        let out = sandbox.run(&["containers"]).stdout();
        out.lines().next().unwrap().to_string()
    };
    let up = |code: i32, rules: Option<&[u8]>| {
        let got = sandbox.run(&["admin", "firewall-up"]);
        assert_eq!(got.code, code, "{}", got.stderr());
        assert_eq!(take_nft(&sandbox).as_deref(), rules);
        got.stderr()
    };
    let err = up(0, Some(b"base\n"));
    assert!(
        err.starts_with("syntax error\n") && err.contains(warning),
        "{err}"
    );
    let refused = format!(
        "containers: NOT inspected: containers is on, but nft refused the rules in {} (run the \
         installer again)",
        containers.display()
    );
    assert_eq!(first(), refused);
    // The setter too: the option is set, the warning is there.
    system_fake(&sandbox, "systemctl", "echo active");
    let got = run_args(new_set_option(&sandbox), &["containers", "on"], None);
    assert_eq!(got.code, 0);
    assert!(got.stderr().contains(warning), "{}", got.stderr());
    assert_eq!(take_nft(&sandbox).as_deref(), Some(&b"base\n"[..]));
    // Base rules nft refuses too: its exit code, and no word of what loaded.
    std::fs::write(&base, "broken\n").unwrap();
    let err = up(1, None);
    assert!(!err.contains(warning), "{err}");
    std::fs::write(&base, "base\n").unwrap();
    // Good rules again.
    std::fs::write(&containers, "good\n").unwrap();
    assert_eq!(first(), refused, "not loaded yet");
    assert_eq!(up(0, Some(b"base\ngood\n")), "");
    assert!(first().starts_with("containers: inspected ("));
}

/// 0.6.0's wrapper on the sandbox's files, elevating the program `/HELPERS/<name>`.
fn old_wrapper(sandbox: &Sandbox) -> Command {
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
            ("/usr/local/lib/ai-dlp/", "/HELPERS/"),
            ("/usr/bin/python3", "/NO-PYTHON"),
        ],
    )
}

/// Each setter's command line: what the wrapper elevates, or how it refuses. The Rust
/// command elevates `<root>/usr/bin/ai-dlp admin <helper> ...` with the same arguments, and
/// ends with the elevated program's exit code.
#[cfg(feature = "test-harness")]
#[test]
fn setters_elevate_the_right_argv() {
    let sandbox = Sandbox::new("setters");
    sandbox.fake("pkexec", "echo elevated; exit 7");
    sandbox.fake("sudo", "exit 99");
    let exe = display(&sandbox, "sysroot/usr/bin/ai-dlp");
    let elevating: &[&[&str]] = &[
        &["reveal", "on"],
        &["reveal", "off", "more"],
        &["pii", "phone", "on"],
        &["pii", "email", "off"],
        &["pii", "card", "on"],
        &["pii", "iban", "on"],
        &["pii", "tin", "on"],
        &["pii", "bank-account", "on"],
        &["pii", "passport", "on"],
        &["pii", "names", "on"],
        &["pii", "email-allow", "Example.org,b"],
        &["pii", "email-allow", ",x"],
        &["pii", "email-allow", ""],
        &["pii", "email-allow"],
        &["containers", "on"],
        &["containers", "off"],
        &["workers", "auto"],
        &["workers", "0"],
        &["workers", "16"],
        &["engine", "auto"],
        &["engine", "rust"],
        &["engine", "python"],
        &["scan-memory", "auto"],
        &["scan-memory", "512m"],
        // The wrapper checks the form only; the helper refuses the size.
        &["scan-memory", "63M"],
        &["scan-memory", "99999G"],
    ];
    for args in elevating {
        let want = run_args(old_wrapper(&sandbox), args, None);
        let mut want_calls = take_calls(&sandbox, "pkexec");
        assert_eq!(want_calls.len(), 1, "{args:?}: {}", want.stderr());
        let got = run_args(sandbox.ai_dlp(&[]), args, None);
        same(&format!("{args:?}"), &got, &want);
        assert_eq!(got.code, 7, "{args:?}");
        assert_eq!(want_calls[0].remove(0), "/HELPERS/set-option");
        let mut argv = vec![exe.clone(), "admin".to_string(), "set-option".to_string()];
        argv.append(&mut want_calls[0]);
        assert_eq!(take_calls(&sandbox, "pkexec"), [argv], "{args:?}");
    }
    let refused: Vec<Vec<&[u8]>> = vec![
        vec![b"reveal"],
        vec![b"reveal", b""],
        vec![b"reveal", b"ON"],
        vec![b"reveal", b"on\n"],
        vec![b"pii", b"bogus", b"on"],
        vec![b"pii", b"phone"],
        vec![b"pii", b"phone", b"maybe"],
        vec![b"pii", b"PHONE", b"on"],
        vec![b"pii", b"phone\n", b"on"],
        vec![b"pii", b"\xff", b"on"],
        vec![b"pii", b"email-allow", b"a,b,"],
        vec![b"pii", b"email-allow", b"a b"],
        vec![b"pii", b"email-allow", b"a\nb"],
        vec!["pii".as_bytes(), b"email-allow", "\u{e9}".as_bytes()],
        vec![b"containers", b"yes"],
        vec![b"containers", b"on "],
        vec![b"workers", b"17"],
        vec![b"workers", b"01"],
        vec!["workers".as_bytes(), "\u{ff11}".as_bytes()],
        vec![b"workers", b"auto\n"],
        vec![b"engine", b"pypy"],
        vec![b"scan-memory", b"0G"],
        vec![b"scan-memory", b"512"],
        vec![b"scan-memory", b"100000M"],
    ];
    for args in &refused {
        let args: Vec<&OsStr> = args.iter().map(|a| OsStr::from_bytes(a)).collect();
        let want = run_args(old_wrapper(&sandbox), &args, None);
        let got = run_args(sandbox.ai_dlp(&[]), &args, None);
        same(&format!("{args:?}"), &got, &want);
        assert_eq!(got.code, 2, "{args:?}");
        assert!(got.stderr().starts_with("usage: ai-dlp "), "{args:?}");
    }
    assert!(take_calls(&sandbox, "pkexec").is_empty());
    assert!(take_calls(&sandbox, "sudo").is_empty());
}

/// In a terminal a setter elevates through sudo, in this process's own process group (the
/// foreground one), where sudo can ask for the password.
#[cfg(feature = "test-harness")]
#[test]
fn setters_run_sudo_in_the_foreground_group() {
    let sandbox = Sandbox::new("setters-tty");
    sandbox.fake("pkexec", "exit 99");
    // /proc/<pid>/stat: pid (comm) state ppid pgrp ...
    sandbox.fake(
        "sudo",
        "read -r _ _ _ _ mine _ < /proc/$$/stat\n\
         read -r _ _ _ _ parents _ < /proc/$PPID/stat\n\
         [[ -t 0 && $mine == \"$parents\" ]] || exit 98\n\
         exec \"$@\"",
    );
    system_fake(&sandbox, "systemctl", FIREWALL_OFF);
    let got = common::run_on_pty(sandbox.ai_dlp(&["containers", "on"]), OnPty::Stdin);
    assert_eq!((got.code, got.stderr().as_str()), (0, ""));
    assert_eq!(got.stdout(), "containers = on\n");
    assert_eq!(options_state(&sandbox).unwrap().0, b"containers = on\n");
    assert_eq!(take_calls(&sandbox, "systemctl").len(), 1);
    assert_eq!(take_calls(&sandbox, "sudo").len(), 1);
    assert!(take_calls(&sandbox, "pkexec").is_empty());
}

/// Checks a getter's line: `KEY = VALUE  (note)`, the note 0.6.0's but for `engine` (Linux
/// has one engine).
fn getter_line(command: &str, key: &str, value: &str) -> String {
    let note = match command {
        "workers" => "change with: ai-dlp workers auto|N; takes effect at the next request",
        "engine" => {
            "Linux has one scan engine; the setting is kept so older options.conf files keep \
             working"
        }
        _ => {
            "change with: ai-dlp scan-memory auto|SIZE, SIZE from 64M to 16G; takes effect at \
             the next request"
        }
    };
    format!("{key} = {value}  ({note})\n")
}

/// `workers`, `engine` and `scan-memory` without a value, on files both read alike.
#[cfg(feature = "test-harness")]
#[test]
fn readers_match_the_wrapper() {
    let sandbox = Sandbox::new("readers");
    for (command, key, a, b) in [
        ("workers", "scan-workers", "4", "auto"),
        ("engine", "scan-engine", "rust", "python"),
        ("scan-memory", "scan-memory", "512M", "2G"),
    ] {
        let files = [
            (None, "auto"),
            (Some(String::new()), "auto"),
            (Some(format!("{key} = {a}\n")), a),
            (Some(format!("{key} = {a}\nx = 1\n\t{key}={b}#x\n")), b),
            (Some(format!("# {key} = {a}\n{key}x = {a}\n")), "auto"),
            (Some(format!("{key} = {a}\r\n")), a),
            (Some(format!("{key} = {a}\n{key} =\n")), "auto"),
            (Some(format!("{key} = # none\n")), "auto"),
        ];
        for (file, value) in files {
            set_options(&sandbox, file.as_ref().map(|f| f.as_bytes()), 0o644);
            for args in [&[command][..], &[command, ""], &[command, "", "x"]] {
                let what = format!("{args:?}, {file:?}");
                let want = run_args(old_wrapper(&sandbox), args, None);
                let got = run_args(sandbox.ai_dlp(&[]), args, None);
                assert_eq!(got.stdout(), getter_line(command, key, value), "{what}");
                if command == "engine" {
                    assert!(
                        want.stdout().starts_with(&format!("{key} = {value}  (")),
                        "{what}"
                    );
                    assert_eq!(
                        (got.code, got.stderr()),
                        (want.code, want.stderr()),
                        "{what}"
                    );
                } else {
                    same(&what, &got, &want);
                }
            }
        }
    }
}

/// R-4.5: where 0.6.0's sed and the proxy read a file differently, the getters say what the
/// proxy takes: names in any case, the last line, and auto for a value that is not valid.
#[cfg(feature = "test-harness")]
#[test]
fn readers_show_the_value_in_effect() {
    let sandbox = Sandbox::new("readers-effect");
    for (command, key, text, value) in [
        (
            "workers",
            "scan-workers",
            "scan-workers = 2\nSCAN-WORKERS = 5\n",
            "5",
        ),
        ("workers", "scan-workers", "\u{a0}scan-workers = 3\n", "3"),
        ("workers", "scan-workers", "scan-workers = 17\n", "auto"),
        ("workers", "scan-workers", "scan-workers = 2 3\n", "auto"),
        (
            "workers",
            "scan-workers",
            "scan-workers = 2\nscan-workers = many\n",
            "auto",
        ),
        ("workers", "scan-workers", "scan-workers = AUTO\n", "auto"),
        ("engine", "scan-engine", "Scan-Engine = Python\n", "python"),
        ("engine", "scan-engine", "scan-engine = pypy\n", "auto"),
        ("scan-memory", "scan-memory", "scan-memory = 512m\n", "512M"),
        ("scan-memory", "scan-memory", "scan-memory = 63M\n", "auto"),
        ("scan-memory", "scan-memory", "scan-memory = Auto\n", "auto"),
    ] {
        set_options(&sandbox, Some(text.as_bytes()), 0o644);
        let got = sandbox.run(&[command]);
        assert_eq!(got.stdout(), getter_line(command, key, value), "{text:?}");
        assert_eq!((got.code, got.stderr().as_str()), (0, ""), "{text:?}");
    }
}

/// R-4.5: the listing says what firewall-up does with the same file; and where the last
/// `containers` line in any case is off, neither loads the container rules (0.6.0 loaded
/// them for any line that said on).
#[cfg(feature = "test-harness")]
#[test]
fn the_containers_listing_says_what_the_firewall_loads() {
    let sandbox = Sandbox::new("containers-effect");
    fake_nft(&sandbox, 0);
    sandbox.write("etc/ai-dlp.nft", "base\n");
    sandbox.write("etc/ai-dlp-containers.nft", "containers\n");
    for (text, on) in [
        ("containers = true\n", true),
        ("containers = yes # x\n", true),
        ("containers=1", true),
        ("containers = off\ncontainers = on\n", true),
        ("containers = on\nCONTAINERS = on\n", true),
        ("containers = on\ncontainers = off\n", false),
        ("containers = on\nContainers = OFF\n", false),
        ("containers = on\ncontainers =\n", false),
        ("containers = only\n", false),
        ("containers = on x\n", false),
        // On to the proxy's reading, but 0.6.0 never loaded rules for these.
        ("Containers = on\n", false),
        ("containers = On\n", false),
        ("containers = off\nCONTAINERS = on\n", false),
        ("a = 1\rcontainers = on\n", false),
    ] {
        set_options(&sandbox, Some(text.as_bytes()), 0o644);
        assert_eq!(sandbox.run(&["admin", "firewall-up"]).code, 0, "{text:?}");
        let rules = take_nft(&sandbox).unwrap();
        let expected: &[u8] = if on { b"base\ncontainers\n" } else { b"base\n" };
        assert_eq!(rules, expected, "{text:?}");
        let listing = sandbox.run(&["containers"]).stdout();
        let first = if on {
            "containers: inspected ("
        } else {
            "containers: NOT inspected ("
        };
        assert!(listing.starts_with(first), "{text:?}: {listing}");
    }
}

/// R-4.5: `pii` lists what a team policy's options leave in effect, as the proxy reads both.
#[cfg(feature = "test-harness")]
#[test]
fn pii_lists_a_policys_options_too() {
    let sandbox = Sandbox::new("pii-policy");
    set_options(
        &sandbox,
        Some(b"pii-phone = off\nemail-allow = a.org\n"),
        0o644,
    );
    sandbox.write(
        "etc/policy/options.conf",
        "pii-phone = on\nemail-allow = b.org\nbogus = 1\n",
    );
    let got = sandbox.run(&["pii"]);
    assert!(
        got.stdout().contains("  phone         on "),
        "{}",
        got.stdout()
    );
    assert!(
        got.stdout().ends_with("never redacted at: b.org\n"),
        "{}",
        got.stdout()
    );
    // The policy's own problems are not this file's.
    assert_eq!((got.code, got.stderr().as_str()), (0, ""));
}

#[cfg(feature = "test-harness")]
#[test]
fn containers_listing_text() {
    let sandbox = Sandbox::new("containers-list");
    sandbox.write("etc/ai-dlp-containers.nft", "containers\n");
    for (text, on) in [
        (None, false),
        (Some("containers = off\n"), false),
        (Some("containers = on\n"), true),
        (Some("  containers=on # x\n"), true),
        (Some("# containers = on\n"), false),
        (Some("Containers = on\n"), false),
    ] {
        set_options(&sandbox, text.map(str::as_bytes), 0o644);
        for args in [&["containers"][..], &["containers", ""]] {
            let want = run_args(old_wrapper(&sandbox), args, None);
            let got = run_args(sandbox.ai_dlp(&[]), args, None);
            same(&format!("{text:?}"), &got, &want);
            let first = if on {
                "containers: inspected (HTTPS from"
            } else {
                "containers: NOT inspected (turn on"
            };
            assert!(got.stdout().starts_with(first), "{text:?}");
            assert_eq!(got.code, 0);
        }
    }
}

/// `pii ""` lists the settings, as `pii` does.
#[cfg(feature = "test-harness")]
#[test]
fn pii_with_an_empty_argument_still_lists() {
    let sandbox = Sandbox::new("pii-empty");
    sandbox.fake("pkexec", "exit 0");
    let list = sandbox.run(&["pii"]);
    assert_eq!(list.code, 0);
    assert!(list.stdout().starts_with("  phone "), "{}", list.stdout());
    same("pii \"\"", &sandbox.run(&["pii", ""]), &list);
    same("pii \"\" on", &sandbox.run(&["pii", "", "on"]), &list);
    assert!(take_calls(&sandbox, "pkexec").is_empty());
}
