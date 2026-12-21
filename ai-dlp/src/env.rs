//! The one place this crate reads the environment. Every read goes through [`var`], with the
//! variable's name as a literal (`&'static str`), so the tests can list every name read and
//! check that their sandbox sets it (ai-dlp/tests/dispatch.rs,
//! `drift_every_variable_is_set_by_the_sandbox`, fails on any other read of the
//! environment in src/).

use std::ffi::OsString;

/// A lookup of environment variables: [`var`], or a test's own.
pub type Lookup<'a> = &'a dyn Fn(&'static str) -> Option<OsString>;

/// The variable `name` of this process's environment, as it is (None when unset). A test
/// harness build also records the name ([`report_reads`]).
pub fn var(name: &'static str) -> Option<OsString> {
    #[cfg(feature = "test-harness")]
    reads::record(name);
    std::env::var_os(name)
}

/// The test harness build's record of the names [`var`] was asked for, so a test can check
/// at run time what a root helper read (ai-dlp/tests/common/mod.rs,
/// `run_admin_checking_env`). A packaged build has none of it.
#[cfg(feature = "test-harness")]
mod reads {
    use std::sync::Mutex;

    /// The variable that turns the report on (`1`); read here directly, so it is not in
    /// the record itself.
    const REPORT_VAR: &str = "AIDLP_TEST_ENV_READS";

    /// How the report line starts; the names follow, sorted, separated by spaces.
    const REPORT_PREFIX: &str = "ai-dlp test harness: environment read:";

    static NAMES: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

    pub fn record(name: &'static str) {
        let mut names = NAMES.lock().unwrap_or_else(|e| e.into_inner());
        if !names.contains(&name) {
            names.push(name);
        }
    }

    pub fn report() {
        if std::env::var_os(REPORT_VAR).is_none_or(|v| v != "1") {
            return;
        }
        let mut names = NAMES.lock().unwrap_or_else(|e| e.into_inner()).clone();
        names.sort_unstable();
        let mut line = REPORT_PREFIX.to_string();
        for name in names {
            line.push(' ');
            line.push_str(name);
        }
        eprintln!("{line}");
    }
}

/// In a test harness build with `AIDLP_TEST_ENV_READS=1`: one last line on stderr, the
/// names [`var`] was asked for so far. Nothing otherwise, and nothing at all in a packaged
/// build. `ai-dlp admin` calls it as it ends.
pub fn report_reads() {
    #[cfg(feature = "test-harness")]
    reads::report();
}

/// Removes `TZ` from this process's environment when it names a file: it starts with `/`
/// or `:`, or holds `..` (sudo's rule for a safe TZ). Removes `TZDIR` always: a relative
/// `TZ` is looked up under it. The C library would open that file when the time is first
/// read, and a root helper must not open a path from its caller (a FIFO there blocks the
/// open). Called first thing in `ai-dlp admin`, before any thread is started.
pub fn drop_file_time_zone() {
    // SAFETY (both removals): called at the start of `admin::run`, while this process has
    // one thread, so nothing reads the environment at the same time.
    unsafe { std::env::remove_var("TZDIR") };
    if var("TZ").is_some_and(|tz| names_a_file(&tz)) {
        unsafe { std::env::remove_var("TZ") };
    }
}

/// Whether the time zone `tz` names a file (see [`drop_file_time_zone`]).
fn names_a_file(tz: &std::ffi::OsStr) -> bool {
    let tz = tz.as_encoded_bytes();
    tz.starts_with(b"/") || tz.starts_with(b":") || tz.windows(2).any(|w| w == b"..")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn time_zones_that_name_a_file() {
        for tz in [
            ":/x/fifo",
            "/etc/localtime",
            "../../x",
            "Europe/../../x",
            ":UTC",
        ] {
            assert!(names_a_file(OsStr::new(tz)), "{tz}");
        }
        for tz in ["UTC", "Europe/Berlin", "EST5EDT", "", "<+03>-3"] {
            assert!(!names_a_file(OsStr::new(tz)), "{tz}");
        }
    }
}
