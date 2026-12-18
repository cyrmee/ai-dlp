//! Which ai-dlp the tests run against: `AIDLP_E2E_TARGET`.

use std::path::{Path, PathBuf};

/// The proxy under test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    /// ai-dlp 0.6.0: mitmdump plus this checkout's core/ai_dlp.py (`python`, the default).
    Python,
    /// mitmdump without the addon (`python-no-addon`): it decrypts and forwards but never
    /// scans. Only for proving that a test can fail (see `World::expect_fails_without_addon`).
    PythonNoAddon,
    /// The Rust proxy (`rust`). Until it exists every test skips.
    Rust,
}

/// What a test prints when it skips because the Rust target does not exist yet.
pub const RUST_SKIP: &str = "rust target arrives in phase 2";

impl TargetKind {
    /// `AIDLP_E2E_TARGET`: `python` (default, also when unset or empty), `python-no-addon`
    /// or `rust`. Anything else panics, so a typo never silently runs the wrong target.
    pub fn from_env() -> TargetKind {
        match std::env::var("AIDLP_E2E_TARGET").as_deref() {
            Err(_) | Ok("") | Ok("python") => TargetKind::Python,
            Ok("python-no-addon") => TargetKind::PythonNoAddon,
            Ok("rust") => TargetKind::Rust,
            Ok(other) => {
                panic!("AIDLP_E2E_TARGET={other:?}: expected python, python-no-addon or rust")
            }
        }
    }

    /// Why tests skip on this target, if they do.
    pub fn skip_reason(self) -> Option<&'static str> {
        match self {
            TargetKind::Rust => Some(RUST_SKIP),
            TargetKind::Python | TargetKind::PythonNoAddon => None,
        }
    }
}

/// Whether `AIDLP_E2E_STRICT=1`: then a test that would skip (and pass without checking
/// anything) fails instead, so a CI run cannot go green on tests that checked nothing. Only
/// [`skip_expected`] skips are let through. CI's python `e2e` job sets it.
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

/// A skip that is the expected outcome, never an error even under `AIDLP_E2E_STRICT=1`:
/// the Rust-only tests on the python targets (`why` starts with "0.6.0 bug:", see
/// KNOWN_0_6_0_BUGS in the README), and the full tier outside its container (it runs in
/// container/run.sh, CI's `e2e-system` job). Prints `skipped: <why>`; the caller returns.
pub fn skip_expected(why: &str) {
    eprintln!("skipped: {why}");
}

/// The target from `AIDLP_E2E_TARGET`; on a target that cannot run yet, prints why and
/// returns from the calling test (which then passes as skipped; see [`skip`]). Start every
/// test with it:
///
/// ```text
/// let kind = aidlp_e2e::target_or_skip!();
/// ```
#[macro_export]
macro_rules! target_or_skip {
    () => {{
        let kind = $crate::target::TargetKind::from_env();
        if let Some(why) = kind.skip_reason() {
            $crate::target::skip(why);
            return;
        }
        kind
    }};
}

/// The Python an ai-dlp script runs with when [`python`] finds no other.
pub const DEFAULT_PYTHON: &str = "/usr/bin/python3";

/// The Python every ai-dlp script (core/make_ca.py, core/aidlp_tool.py) runs with: the one
/// the mitmdump on PATH runs with, always with `-I`. That is what an install does: linux/install.sh
/// points every script at the Python of the mitmproxy it uses (`/opt/ai-dlp/venv/bin/python`
/// in the .deb and .rpm, Python 3.12 with mitmproxy's own `cryptography`; `/usr/bin/python3`
/// with Arch's mitmproxy). On Ubuntu 24.04, `/usr/bin/python3` has apt's `cryptography` 41,
/// with which `ai-dlp doctor` cannot read the CA: no installed 0.6.0 runs that way.
/// Read from mitmdump's `#!` line; [`DEFAULT_PYTHON`] when that line names no Python by an
/// absolute path, or there is no mitmdump.
pub fn python() -> PathBuf {
    static PYTHON: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PYTHON
        .get_or_init(|| {
            which("mitmdump")
                .and_then(|m| shebang_python(&m))
                .unwrap_or_else(|| PathBuf::from(DEFAULT_PYTHON))
        })
        .clone()
}

/// The interpreter a script's `#!` line names, if it is an executable Python given by an
/// absolute path (`#!/usr/bin/env python3` is not).
fn shebang_python(script: &Path) -> Option<PathBuf> {
    use std::io::Read;
    let mut head = [0u8; 256];
    let n = std::fs::File::open(script).ok()?.read(&mut head).ok()?;
    let line = head[..n].split(|b| *b == b'\n').next()?;
    let line = std::str::from_utf8(line.strip_prefix(b"#!")?).ok()?;
    let interpreter = PathBuf::from(line.split_whitespace().next()?);
    let named_python = interpreter
        .file_name()
        .is_some_and(|f| f.to_string_lossy().starts_with("python"));
    (interpreter.is_absolute() && named_python && is_executable(&interpreter))
        .then_some(interpreter)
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
