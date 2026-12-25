//! A packaged build (no `test-harness` feature) has no test-only flags: the CONNECT
//! front-end and the extra upstream CA cannot be turned on, not merely default to off.

mod common;

/// A scratch folder of this test's own (under the target folder, never /tmp), removed when
/// the test ends (R-3.15).
fn scratch_dir(name: &str) -> common::Scratch {
    common::Scratch::new_in(&format!("flags-{name}"), env!("CARGO_TARGET_TMPDIR"))
}

use std::path::{Path, PathBuf};
use std::process::Command;

/// ai-dlp/ next to this crate.
fn ai_dlp_crate() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ai-dlp")
}

/// Builds ai-dlp as a package does (no features), in a target folder of its own so the
/// test-harness build in ai-dlp/target is left alone, and returns the binary.
fn packaged_binary() -> PathBuf {
    build("ai-dlp-packaged", &[])
}

/// ai-dlp built with `extra` cargo arguments in its own folder under the tests' tmp dir.
fn build(folder: &str, extra: &[&str]) -> PathBuf {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join(folder);
    let status = Command::new(env!("CARGO"))
        .current_dir(ai_dlp_crate())
        .args(["build", "--locked"])
        .args(extra)
        .arg("--target-dir")
        .arg(&target)
        .status()
        .expect("run cargo build in ai-dlp/");
    assert!(status.success(), "cargo build in ai-dlp/ failed: {status}");
    target
        .join("debug")
        .join(format!("ai-dlp{}", std::env::consts::EXE_SUFFIX))
}

#[test]
fn packaged_build_has_no_test_flags() {
    let bin = packaged_binary();
    let confdir = std::env::temp_dir();
    for flag in [
        "--connect-listen=127.0.0.1:1",
        "--trust-upstream-ca=/nonexistent/upstream-ca.pem",
        "--no-address-lookup",
    ] {
        let out = Command::new(&bin)
            .arg("proxy")
            .arg(format!("--confdir={}", confdir.display()))
            .arg(flag)
            .output()
            .expect("run ai-dlp");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "ai-dlp proxy {flag}: want exit 2, got {}; stderr: {stderr}",
            out.status
        );
        assert!(
            stderr.contains(&format!("unknown argument: {flag}")),
            "stderr does not name {flag}: {stderr}"
        );
        assert!(stderr.contains("usage: ai-dlp proxy"), "no usage: {stderr}");
        assert!(
            !stderr.contains("connect-listen=HOST"),
            "the packaged usage mentions a test-only flag: {stderr}"
        );
    }
}

#[test]
fn packaged_build_takes_transparent_listeners() {
    let bin = packaged_binary();
    let help = Command::new(&bin)
        .args(["proxy", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(help.contains("--listen=HOST:PORT"), "{help}");
    assert!(help.contains("127.0.0.1:18443"), "{help}");
    assert!(help.contains("0.0.0.0:18444"), "{help}");
    assert!(help.contains("AI_DLP_MAX_CONNECTIONS"), "{help}");
    assert!(!help.contains("connect-listen"), "{help}");
    // A listen address that is not HOST:PORT is a usage error; a port in use is not "no
    // listener to run" any more, it is a bind failure.
    let out = Command::new(&bin)
        .args(["proxy", "--listen=localhost:1"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--listen=localhost:1"));
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let scratch = scratch_dir("bind-failure");
    let out = common::command(&bin, &scratch, &[])
        .arg("proxy")
        .arg(format!("--confdir={}", scratch.display()))
        .arg(format!("--listen={addr}"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!("cannot listen at {addr}")),
        "{stderr}"
    );
}

/// A test harness build never falls back to 18443/18444 (the host's own proxy uses them):
/// with no listener flag it is a usage error. Ports are never bound by this test.
#[test]
fn harness_build_requires_an_explicit_listener() {
    let bin = build("ai-dlp-harness", &["--features", "test-harness"]);
    let scratch = scratch_dir("no-listener");
    let out = common::command(&bin, &scratch, &[])
        .arg("proxy")
        .arg(format!("--confdir={}", scratch.display()))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("needs --listen or --connect-listen"),
        "{stderr}"
    );
    assert!(stderr.contains("usage: ai-dlp proxy"), "{stderr}");
}

/// The socket-table override of the account tests, and the flag that turns address lookups
/// off, are compiled into test harness builds only: their names are in that binary, and
/// nowhere in a packaged one.
#[test]
fn packaged_build_has_no_proc_net_override() {
    for name in ["AIDLP_TEST_PROC_NET", "--no-address-lookup"] {
        only_in_the_harness_build(name.as_bytes());
    }
}

fn only_in_the_harness_build(name: &[u8]) {
    let shown = String::from_utf8_lossy(name);
    let has = |bin: &Path| {
        let bytes = std::fs::read(bin).unwrap();
        bytes.windows(name.len()).any(|w| w == name)
    };
    assert!(
        has(&build("ai-dlp-harness", &["--features", "test-harness"])),
        "the harness build lost {shown} (this test would prove nothing)"
    );
    assert!(!has(&packaged_binary()), "a packaged build has {shown}");
}
