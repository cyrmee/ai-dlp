//! The one way a proxy test starts a proxy (ruling R-3.10): every path the proxy reads is
//! the test's own scratch folder, never the host's /etc/ai-dlp, /var/lib/ai-dlp or
//! /var/log/ai-dlp, and nothing is inherited from the environment the tests run in.
//!
//! - [`PATH_VARS`] lists every `AI_DLP_*` variable that names a path (config.rs reads each
//!   through `path(...)`); the test `path_vars_match_config_rs` (src/config.rs) fails when
//!   config.rs gains one that is not listed here.
//! - [`vars`] is the lookup for `Config::from_vars` (an in-process proxy): the path
//!   variables, then `extra`, nothing else.
//! - [`command`] is a child process: every inherited `AI_DLP_*` variable removed, the path
//!   variables, then `extra`.
//!
//! The in-crate tests (src/) include this file by path (lib.rs, `test_support`).
#![allow(dead_code)]

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

/// Each path variable and where it points under the scratch folder (empty: the folder).
pub const PATH_VARS: &[(&str, &str)] = &[
    ("AI_DLP_CONFIG_DIR", ""),
    ("AI_DLP_STATE_DIR", ""),
    ("AI_DLP_LOG_DIR", ""),
    ("AI_DLP_DOMAINS", "domains.txt"),
    ("AI_DLP_SECRETS", "secrets.txt"),
    ("AI_DLP_HARVESTED", "harvested.txt"),
    ("AI_DLP_ALLOW", "allow.txt"),
    ("AI_DLP_OPTIONS", "options.conf"),
    ("AI_DLP_GITLEAKS_CONFIG", "gitleaks.toml"),
    ("AI_DLP_POLICY_DIR", "policy"),
    ("AI_DLP_CA", "ca.pem"),
    ("AI_DLP_EVENTS", "events.jsonl"),
    ("AI_DLP_REQUESTS_DIR", "requests"),
];

/// The value of a path variable under `dir`; None for any other name.
pub fn scratch(name: &str, dir: &Path) -> Option<OsString> {
    PATH_VARS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, leaf)| match leaf.is_empty() {
            true => dir.as_os_str().to_os_string(),
            false => dir.join(leaf).into_os_string(),
        })
}

/// The lookup for `Config::from_vars`: the scratch paths, then `extra` (a value that is
/// `None` is unset), and nothing else.
pub fn vars(
    dir: &Path,
    extra: &[(&str, Option<String>)],
) -> impl Fn(&str) -> Option<OsString> + use<> {
    let dir = dir.to_path_buf();
    let extra: Vec<(String, Option<String>)> = extra
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    move |name: &str| match extra.iter().find(|(k, _)| k == name) {
        Some((_, v)) => v.clone().map(OsString::from),
        None => scratch(name, &dir),
    }
}

/// `program` as a child that sees only the scratch paths (and `extra`, which wins): no
/// `AI_DLP_*` variable of the environment it runs in reaches it.
pub fn command(
    program: impl AsRef<std::ffi::OsStr>,
    dir: &Path,
    extra: &[(&str, &str)],
) -> Command {
    let mut cmd = Command::new(program);
    for (name, _) in std::env::vars_os()
        .filter_map(|(k, v)| k.into_string().ok().map(|k| (k, v)))
        .filter(|(k, _)| k.starts_with("AI_DLP_"))
    {
        cmd.env_remove(name);
    }
    for (name, _) in PATH_VARS {
        if let Some(value) = scratch(name, dir) {
            cmd.env(name, value);
        }
    }
    cmd.envs(extra.iter().copied());
    cmd
}
