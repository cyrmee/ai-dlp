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
    /// The Rust proxy (`rust`): `$AIDLP_E2E_RUST_BIN proxy`. Only the tests listed in
    /// tests/e2e/rust-ready.txt run on it; every other test skips (see [`rust_ready`]).
    Rust,
}

/// What a test prints when it skips because the Rust proxy cannot pass it yet (it is not
/// listed in tests/e2e/rust-ready.txt). An expected skip: strict mode lets it through.
pub const RUST_NOT_READY: &str = "rust target: not ready yet";

/// tests/e2e/rust-ready.txt: the tests the Rust proxy must pass, one name per line (the
/// `#[test]` function's name, without its file); `#` starts a comment. Each phase-2 task
/// adds the tests it makes pass.
const RUST_READY: &str = include_str!("../rust-ready.txt");

/// The test names listed in rust-ready.txt.
pub fn rust_ready_list() -> impl Iterator<Item = &'static str> {
    RUST_READY
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
}

/// Whether the test named `test` (its function name) is listed in rust-ready.txt.
pub fn rust_ready(test: &str) -> bool {
    rust_ready_list().any(|t| t == test)
}

/// The name of the test function a `std::any::type_name` path points into: the last
/// segment before `marker`, past any closures (`decisions::my_test::{{closure}}::marker`
/// gives `my_test`). Used by [`target_or_skip!`] with a function it defines in the test.
pub fn test_name_from_path<'a>(path: &'a str, marker: &str) -> &'a str {
    let mut segments: Vec<&str> = path.split("::").collect();
    if segments.last() == Some(&marker) {
        segments.pop();
    }
    while segments.last() == Some(&"{{closure}}") {
        segments.pop();
    }
    segments.last().copied().unwrap_or("")
}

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

    /// Why the test named `test` skips on this target, if it does: on rust, every test
    /// that rust-ready.txt does not list.
    pub fn skip_reason(self, test: &str) -> Option<&'static str> {
        match self {
            TargetKind::Rust if !rust_ready(test) => Some(RUST_NOT_READY),
            TargetKind::Rust | TargetKind::Python | TargetKind::PythonNoAddon => None,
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
/// KNOWN_0_6_0_BUGS in the README), the full tier outside its container (it runs in
/// container/run.sh, CI's `e2e-system` job), and the tests rust-ready.txt does not list yet
/// on the rust target ([`RUST_NOT_READY`]). Prints `skipped: <why>`; the caller returns.
pub fn skip_expected(why: &str) {
    eprintln!("skipped: {why}");
}

/// The target from `AIDLP_E2E_TARGET`. On the rust target, a test that rust-ready.txt
/// does not list prints `skipped: rust target: not ready yet` and returns (an expected
/// skip, see [`skip_expected`]). Start every test with it, in the test function itself (it
/// names the test by the function it is expanded in):
///
/// ```text
/// let kind = aidlp_e2e::target_or_skip!();
/// ```
#[macro_export]
macro_rules! target_or_skip {
    () => {{
        fn __aidlp_e2e_here() {}
        let test = $crate::target::test_name_from_path(
            ::std::any::type_name_of_val(&__aidlp_e2e_here),
            "__aidlp_e2e_here",
        );
        let kind = $crate::target::TargetKind::from_env();
        if let Some(why) = kind.skip_reason(test) {
            $crate::target::skip_expected(why);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_name_is_the_enclosing_function() {
        fn marker() {}
        let path = std::any::type_name_of_val(&marker);
        assert_eq!(
            test_name_from_path(path, "marker"),
            "test_name_is_the_enclosing_function"
        );
        let in_closure = || {
            fn marker() {}
            test_name_from_path(std::any::type_name_of_val(&marker), "marker")
        };
        assert_eq!(in_closure(), "test_name_is_the_enclosing_function");
    }

    /// Every name in rust-ready.txt is exactly one test in tests/*.rs: a typo would skip
    /// silently, and the gate matches bare names, so a name in two files would be ambiguous.
    #[test]
    fn rust_ready_names_real_tests() {
        let dir = crate::checkout().join("tests/e2e/tests");
        let mut sources = Vec::new();
        for entry in std::fs::read_dir(&dir).expect("tests/e2e/tests").flatten() {
            if entry.path().extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(entry.path()).expect("test source");
                sources.push((entry.file_name().to_string_lossy().into_owned(), text));
            }
        }
        for name in rust_ready_list() {
            let defines = format!("fn {name}() {{");
            let found: Vec<&str> = sources
                .iter()
                .flat_map(|(file, text)| text.matches(&defines).map(move |_| file.as_str()))
                .collect();
            assert!(
                !found.is_empty(),
                "rust-ready.txt names {name:?}, which is no #[test] function in tests/*.rs"
            );
            assert_eq!(
                found.len(),
                1,
                "rust-ready.txt names {name:?}, defined more than once ({found:?}): the gate \
                 matches bare names, so rename one"
            );
        }
    }

    #[test]
    fn only_listed_tests_run_on_rust() {
        let listed = rust_ready_list()
            .next()
            .expect("rust-ready.txt lists a test");
        assert_eq!(TargetKind::Rust.skip_reason(listed), None);
        assert_eq!(
            TargetKind::Rust.skip_reason("not_a_listed_test"),
            Some(RUST_NOT_READY)
        );
        assert_eq!(TargetKind::Python.skip_reason("not_a_listed_test"), None);
    }
}
