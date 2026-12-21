//! The one place this crate reads the environment. Every read goes through [`var`], with the
//! variable's name as a literal (`&'static str`), so the tests can list every name read and
//! check that their sandbox sets it (ai-dlp/tests/dispatch.rs,
//! `drift_every_variable_is_set_by_the_sandbox`, fails on any other read of the
//! environment in src/).

use std::ffi::OsString;

/// A lookup of environment variables: [`var`], or a test's own.
pub type Lookup<'a> = &'a dyn Fn(&'static str) -> Option<OsString>;

/// The variable `name` of this process's environment, as it is (None when unset).
pub fn var(name: &'static str) -> Option<OsString> {
    std::env::var_os(name)
}

/// Removes `TZ` from this process's environment when it names a file: it starts with `/`
/// or `:`, or holds `..` (sudo's rule for a safe TZ). The C library would open that file
/// when the time is first read, and a root helper must not open a path from its caller (a
/// FIFO there blocks the open). Called first thing in `ai-dlp admin`, before any thread is
/// started.
pub fn drop_file_time_zone() {
    if var("TZ").is_some_and(|tz| names_a_file(&tz)) {
        // SAFETY: called at the start of `admin::run`, while this process has one thread,
        // so nothing reads the environment at the same time.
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
