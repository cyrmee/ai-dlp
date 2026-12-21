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
