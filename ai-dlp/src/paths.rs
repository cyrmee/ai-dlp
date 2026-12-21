//! Where the commands read and write.
//!
//! - The paths 0.6.0 takes from its `AI_DLP_*` variables are read as the proxy reads them
//!   (`proxy::Config`): a variable that is set is used as given, even when empty.
//! - The paths 0.6.0 hard-codes (/etc/ai-dlp/ca.pem in linux/ai-dlp, /usr/bin/systemctl, the
//!   system CA bundles, ...) go through [`UserPaths::fixed`]. In a test harness build with
//!   `AIDLP_TEST_ROOT` set, they are resolved under that folder, and so are the defaults of
//!   the variables above: a test never reaches the host's own ai-dlp. A packaged build has no
//!   such variable: [`test_root`] is None there by `cfg`, and the name is not in the binary.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// 0.6.0's folders (core/ai_dlp.py, linux/ai-dlp).
pub use proxy::config::{DEFAULT_CONFIG_DIR, DEFAULT_LOG_DIR, DEFAULT_STATE_DIR};

/// The team service's state folder when `STATE_DIRECTORY` is not set (core/aidlp_team.py).
pub const DEFAULT_TEAM_STATE_DIR: &str = "/var/lib/ai-dlp-team";

/// The variable a test harness build resolves the fixed paths under.
#[cfg(feature = "test-harness")]
const TEST_ROOT_VAR: &str = "AIDLP_TEST_ROOT";

/// The paths of the user commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserPaths {
    /// `AI_DLP_CONFIG_DIR`, default /etc/ai-dlp: domains.txt, options.conf, the CA copy, ...
    pub config_dir: PathBuf,
    /// `AI_DLP_STATE_DIR`, default /var/lib/ai-dlp: the proxy's private state.
    pub state_dir: PathBuf,
    /// `AI_DLP_LOG_DIR`, default /var/log/ai-dlp.
    pub log_dir: PathBuf,
    /// `AI_DLP_EVENTS`, default `<log_dir>/events.jsonl`.
    pub events: PathBuf,
    /// `AI_DLP_REQUESTS_DIR`, default `<log_dir>/requests`.
    pub requests_dir: PathBuf,
    /// `<config_dir>/domains.txt`: the file linux/ai-dlp hands `domains` and the CA maker
    /// (/etc/ai-dlp/domains.txt).
    pub domains: PathBuf,
    /// `<config_dir>/ca.pem`: the wrapper's `$CA`, the CA certificate the system trusts.
    pub ca: PathBuf,
    /// `${XDG_CONFIG_HOME:-$HOME/.config}/ai-dlp/harvest.conf` (the wrapper's
    /// `HARVEST_CONF`).
    pub harvest_conf: PathBuf,
    /// `$STATE_DIRECTORY/state.json`, default /var/lib/ai-dlp-team/state.json: the team
    /// service's last results (core/aidlp_team.py `state_file`).
    pub team_state: PathBuf,
    /// [`test_root`], as `var` gave it.
    test_root: Option<PathBuf>,
}

impl UserPaths {
    /// The paths from the variables `var` returns.
    pub fn from_env(var: &dyn Fn(&str) -> Option<OsString>) -> UserPaths {
        let test_root = test_root_from(var);
        let fixed = |abs: &str| under(test_root.as_deref(), abs);
        let path = |name: &str, default: PathBuf| var(name).map(PathBuf::from).unwrap_or(default);
        let config_dir = path("AI_DLP_CONFIG_DIR", fixed(DEFAULT_CONFIG_DIR));
        let state_dir = path("AI_DLP_STATE_DIR", fixed(DEFAULT_STATE_DIR));
        let log_dir = path("AI_DLP_LOG_DIR", fixed(DEFAULT_LOG_DIR));
        let events = path("AI_DLP_EVENTS", log_dir.join("events.jsonl"));
        let requests_dir = path("AI_DLP_REQUESTS_DIR", log_dir.join("requests"));
        // bash's `${XDG_CONFIG_HOME:-...}`: unset or empty takes the default.
        let config_home = match var("XDG_CONFIG_HOME") {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => {
                let mut home = var("HOME").unwrap_or_default();
                home.push("/.config");
                PathBuf::from(home)
            }
        };
        // Python's `os.environ.get("STATE_DIRECTORY", default)`: set is used as given.
        let team_state = path("STATE_DIRECTORY", fixed(DEFAULT_TEAM_STATE_DIR)).join("state.json");
        UserPaths {
            domains: config_dir.join("domains.txt"),
            ca: config_dir.join("ca.pem"),
            config_dir,
            state_dir,
            log_dir,
            events,
            requests_dir,
            harvest_conf: config_home.join("ai-dlp/harvest.conf"),
            team_state,
            test_root,
        }
    }

    /// [`UserPaths::from_env`] with this process's environment.
    pub fn from_process_env() -> UserPaths {
        UserPaths::from_env(&|name| std::env::var_os(name))
    }

    /// The absolute path `abs` that 0.6.0 hard-codes, under the test root when there is one.
    pub fn fixed(&self, abs: &str) -> PathBuf {
        under(self.test_root.as_deref(), abs)
    }
}

/// `AIDLP_TEST_ROOT` (not empty) in a test harness build; always None in a packaged one.
pub fn test_root() -> Option<PathBuf> {
    test_root_from(&|name| std::env::var_os(name))
}

#[cfg(feature = "test-harness")]
fn test_root_from(var: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    var(TEST_ROOT_VAR)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(not(feature = "test-harness"))]
fn test_root_from(_var: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    None
}

/// `abs` under `root` (`/etc/x` under `/r` is `/r/etc/x`), or `abs` itself.
pub fn under(root: Option<&Path>, abs: &str) -> PathBuf {
    match root {
        Some(root) => root.join(abs.trim_start_matches('/')),
        None => PathBuf::from(abs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + use<> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), OsString::from(v)))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn defaults_are_0_6_0s() {
        let p = UserPaths::from_env(&vars(&[("HOME", "/home/u")]));
        assert_eq!(p.config_dir, Path::new("/etc/ai-dlp"));
        assert_eq!(p.domains, Path::new("/etc/ai-dlp/domains.txt"));
        assert_eq!(p.ca, Path::new("/etc/ai-dlp/ca.pem"));
        assert_eq!(p.state_dir, Path::new("/var/lib/ai-dlp"));
        assert_eq!(p.events, Path::new("/var/log/ai-dlp/events.jsonl"));
        assert_eq!(p.requests_dir, Path::new("/var/log/ai-dlp/requests"));
        assert_eq!(
            p.harvest_conf,
            Path::new("/home/u/.config/ai-dlp/harvest.conf")
        );
        assert_eq!(p.team_state, Path::new("/var/lib/ai-dlp-team/state.json"));
        assert_eq!(
            p.fixed("/usr/bin/systemctl"),
            Path::new("/usr/bin/systemctl")
        );
    }

    #[test]
    fn variables_as_0_6_0_reads_them() {
        let p = UserPaths::from_env(&vars(&[
            ("AI_DLP_CONFIG_DIR", "/c"),
            ("AI_DLP_LOG_DIR", "/l"),
            ("AI_DLP_REQUESTS_DIR", "/r"),
            ("XDG_CONFIG_HOME", "/x"),
            ("HOME", "/home/u"),
            ("STATE_DIRECTORY", "/s"),
        ]));
        assert_eq!(p.ca, Path::new("/c/ca.pem"));
        assert_eq!(p.domains, Path::new("/c/domains.txt"));
        assert_eq!(p.events, Path::new("/l/events.jsonl"));
        assert_eq!(p.requests_dir, Path::new("/r"));
        assert_eq!(p.harvest_conf, Path::new("/x/ai-dlp/harvest.conf"));
        assert_eq!(p.team_state, Path::new("/s/state.json"));
        // An empty XDG_CONFIG_HOME is bash's unset; an empty STATE_DIRECTORY is Python's
        // "" (the current folder).
        let p = UserPaths::from_env(&vars(&[
            ("XDG_CONFIG_HOME", ""),
            ("HOME", "/h"),
            ("STATE_DIRECTORY", ""),
        ]));
        assert_eq!(p.harvest_conf, Path::new("/h/.config/ai-dlp/harvest.conf"));
        assert_eq!(p.team_state, Path::new("state.json"));
    }

    #[cfg(feature = "test-harness")]
    #[test]
    fn test_root_holds_the_fixed_paths_and_the_defaults() {
        let p = UserPaths::from_env(&vars(&[("AIDLP_TEST_ROOT", "/t"), ("HOME", "/h")]));
        assert_eq!(
            p.fixed("/usr/bin/systemctl"),
            Path::new("/t/usr/bin/systemctl")
        );
        assert_eq!(p.ca, Path::new("/t/etc/ai-dlp/ca.pem"));
        assert_eq!(p.events, Path::new("/t/var/log/ai-dlp/events.jsonl"));
        assert_eq!(p.team_state, Path::new("/t/var/lib/ai-dlp-team/state.json"));
        // A variable still wins.
        let p = UserPaths::from_env(&vars(&[
            ("AIDLP_TEST_ROOT", "/t"),
            ("AI_DLP_CONFIG_DIR", "/c"),
        ]));
        assert_eq!(p.ca, Path::new("/c/ca.pem"));
        // Empty is no root.
        let p = UserPaths::from_env(&vars(&[("AIDLP_TEST_ROOT", "")]));
        assert_eq!(p.fixed("/etc/x"), Path::new("/etc/x"));
    }

    #[cfg(not(feature = "test-harness"))]
    #[test]
    fn a_packaged_build_has_no_test_root() {
        let p = UserPaths::from_env(&vars(&[("AIDLP_TEST_ROOT", "/t")]));
        assert_eq!(
            p.fixed("/usr/bin/systemctl"),
            Path::new("/usr/bin/systemctl")
        );
        assert_eq!(p.ca, Path::new("/etc/ai-dlp/ca.pem"));
    }
}
