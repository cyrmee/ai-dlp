//! A packaged build (no `test-harness` feature) has no test-only flags: the CONNECT
//! front-end and the extra upstream CA cannot be turned on, not merely default to off.

use std::path::{Path, PathBuf};
use std::process::Command;

/// ai-dlp/ next to this crate.
fn ai_dlp_crate() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ai-dlp")
}

/// Builds ai-dlp as a package does (no features), in a target folder of its own so the
/// test-harness build in ai-dlp/target is left alone, and returns the binary.
fn packaged_binary() -> PathBuf {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ai-dlp-packaged");
    let status = Command::new(env!("CARGO"))
        .current_dir(ai_dlp_crate())
        .args(["build", "--locked", "--target-dir"])
        .arg(&target)
        .status()
        .expect("run cargo build in ai-dlp/");
    assert!(status.success(), "cargo build in ai-dlp/ failed: {status}");
    target.join("debug/ai-dlp")
}

#[test]
fn packaged_build_has_no_test_flags() {
    let bin = packaged_binary();
    let confdir = std::env::temp_dir();
    for flag in [
        "--connect-listen=127.0.0.1:1",
        "--trust-upstream-ca=/nonexistent/upstream-ca.pem",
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
