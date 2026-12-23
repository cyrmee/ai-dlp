//! Skipping a test, and finding programs.

use std::path::{Path, PathBuf};

/// Whether `AIDLP_E2E_STRICT=1`: then a test that would skip (and pass without checking
/// anything) fails instead, so a CI run cannot go green on tests that checked nothing. Only
/// [`skip_expected`] skips are let through. CI sets it.
pub fn strict() -> bool {
    std::env::var_os("AIDLP_E2E_STRICT").is_some_and(|v| v == "1")
}

/// A test is about to return without checking anything: prints `skipped: <why>`, the
/// wording every skip uses. Under `AIDLP_E2E_STRICT=1` it panics instead. The caller returns
/// right after.
pub fn skip(why: &str) {
    eprintln!("skipped: {why}");
    assert!(
        !strict(),
        "AIDLP_E2E_STRICT=1: this test would have skipped: {why}"
    );
}

/// A skip that is the expected outcome, never an error even under `AIDLP_E2E_STRICT=1`: the full
/// tier outside its container (container/run-arch.sh). Prints `skipped: <why>`; the caller
/// returns.
pub fn skip_expected(why: &str) {
    eprintln!("skipped: {why}");
}

/// `name` found on PATH, like `which`.
pub fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|p| is_executable(p))
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.metadata()
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}
