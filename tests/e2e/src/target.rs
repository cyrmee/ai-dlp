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

/// The target from `AIDLP_E2E_TARGET`; on a target that cannot run yet, prints why and
/// returns from the calling test (which then passes as skipped). Start every test with it:
///
/// ```text
/// let kind = aidlp_e2e::target_or_skip!();
/// ```
#[macro_export]
macro_rules! target_or_skip {
    () => {{
        let kind = $crate::target::TargetKind::from_env();
        if let Some(why) = kind.skip_reason() {
            eprintln!("skipped: {why}");
            return;
        }
        kind
    }};
}

/// The Python every ai-dlp script runs with (the one the installed mitmproxy uses).
pub const PYTHON: &str = "/usr/bin/python3";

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
