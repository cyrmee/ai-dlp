//! Where the commands read and write.
//!
//! - The paths 0.6.0 takes from its `AI_DLP_*` variables are read as the proxy reads them
//!   (`proxy::Config`): a variable that is set is used as given, even when empty.
//! - The paths 0.6.0 hard-codes (/etc/ai-dlp/ca.pem in linux/ai-dlp, /usr/bin/systemctl, the
//!   system CA bundles, ...) go through [`UserPaths::fixed`]. In a test harness build with
//!   `AIDLP_TEST_ROOT` set, they are resolved under that folder, and so are the defaults of
//!   the variables above: a test never reaches the host's own ai-dlp. A packaged build has no
//!   such variable: [`test_root`] is None there by `cfg`, and the name is not in the binary.

use crate::env::Lookup;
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
    /// `AI_DLP_DOMAINS`, default `<config_dir>/domains.txt`: the domain list the proxy
    /// reads (linux/ai-dlp hard-codes /etc/ai-dlp/domains.txt).
    pub domains: PathBuf,
    /// `AI_DLP_CA`, default `<config_dir>/ca.pem`: the CA certificate the system trusts, the
    /// one the proxy checks coverage with (the wrapper's `$CA`, /etc/ai-dlp/ca.pem).
    pub ca: PathBuf,
    /// `AI_DLP_OPTIONS`, default `<config_dir>/options.conf`: the options the proxy reads
    /// (linux/ai-dlp hard-codes /etc/ai-dlp/options.conf).
    pub options: PathBuf,
    /// `AI_DLP_POLICY_DIR`, default `<config_dir>/policy`: its options.conf, a team policy's
    /// options, which win over `options`.
    pub policy_options: PathBuf,
    /// `AI_DLP_ALLOW`, default `<config_dir>/allow.txt`: the fingerprints of values marked
    /// as not secret.
    pub allow: PathBuf,
    /// `AI_DLP_GITLEAKS_CONFIG`, default `<config_dir>/gitleaks.toml`: the extra gitleaks
    /// rules.
    pub gitleaks_config: PathBuf,
    /// `<config_dir>/ai-dlp-containers.nft`: the container networks' routing rules.
    pub container_rules: PathBuf,
    /// `<config_dir>/team.conf`: the team policy and report settings (0.6.0 has no variable
    /// for it).
    pub team_conf: PathBuf,
    /// `<config_dir>/harvest-status`: how the last harvest went (`admin harvest`).
    pub harvest_status: PathBuf,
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
    pub fn from_env(var: Lookup) -> UserPaths {
        let test_root = test_root_from(var);
        let fixed = |abs: &str| under(test_root.as_deref(), abs);
        let path =
            |name: &'static str, default: PathBuf| var(name).map(PathBuf::from).unwrap_or(default);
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
            domains: path("AI_DLP_DOMAINS", config_dir.join("domains.txt")),
            ca: path("AI_DLP_CA", config_dir.join("ca.pem")),
            options: path("AI_DLP_OPTIONS", config_dir.join("options.conf")),
            policy_options: path("AI_DLP_POLICY_DIR", config_dir.join("policy"))
                .join("options.conf"),
            allow: path("AI_DLP_ALLOW", config_dir.join("allow.txt")),
            gitleaks_config: path("AI_DLP_GITLEAKS_CONFIG", config_dir.join("gitleaks.toml")),
            container_rules: config_dir.join("ai-dlp-containers.nft"),
            team_conf: config_dir.join("team.conf"),
            harvest_status: config_dir.join("harvest-status"),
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
        UserPaths::from_env(&crate::env::var)
    }

    /// The absolute path `abs` that 0.6.0 hard-codes, under the test root when there is one.
    pub fn fixed(&self, abs: &str) -> PathBuf {
        under(self.test_root.as_deref(), abs)
    }
}

/// `AIDLP_TEST_ROOT` (not empty) in a test harness build; always None in a packaged one.
pub fn test_root() -> Option<PathBuf> {
    test_root_from(&crate::env::var)
}

/// Whether the commands may run. A test harness build runs every command but `proxy` only
/// under a test root: `AIDLP_TEST_ROOT` set to an existing folder by absolute path. Without
/// one, the fixed paths and the defaults would be the host's (/etc/ai-dlp, /usr/bin, ...),
/// so the command is refused with one line to print (exit 2). A packaged build always may.
#[cfg(feature = "test-harness")]
pub fn check_test_root(var: Lookup) -> Result<(), String> {
    let why = match var(TEST_ROOT_VAR) {
        None => "it is not set",
        Some(v) if v.is_empty() => "it is empty",
        Some(v) if !Path::new(&v).is_absolute() => "it is not an absolute path",
        Some(v) if !Path::new(&v).is_dir() => "it is not an existing folder",
        Some(_) => return Ok(()),
    };
    Err(format!(
        "ai-dlp: a test harness build runs its commands only under {TEST_ROOT_VAR}, an \
         existing folder by absolute path ({why})"
    ))
}

/// Whether the commands may run: always, in a packaged build.
#[cfg(not(feature = "test-harness"))]
pub fn check_test_root(_var: Lookup) -> Result<(), String> {
    Ok(())
}

#[cfg(feature = "test-harness")]
fn test_root_from(var: Lookup) -> Option<PathBuf> {
    var(TEST_ROOT_VAR)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(not(feature = "test-harness"))]
fn test_root_from(_var: Lookup) -> Option<PathBuf> {
    None
}

/// `AIDLP_TEST_ROOT=<root>`, for a program a root helper starts with an environment of its
/// own (`admin harvest`); None in a packaged build, and without a test root.
pub fn test_root_assignment(root: Option<&Path>) -> Option<std::ffi::OsString> {
    #[cfg(feature = "test-harness")]
    if let Some(root) = root {
        let mut assignment = std::ffi::OsString::from(TEST_ROOT_VAR);
        assignment.push("=");
        assignment.push(root);
        return Some(assignment);
    }
    let _ = root;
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
    use std::ffi::OsString;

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
        assert_eq!(p.options, Path::new("/etc/ai-dlp/options.conf"));
        assert_eq!(
            p.policy_options,
            Path::new("/etc/ai-dlp/policy/options.conf")
        );
        assert_eq!(p.allow, Path::new("/etc/ai-dlp/allow.txt"));
        assert_eq!(p.gitleaks_config, Path::new("/etc/ai-dlp/gitleaks.toml"));
        assert_eq!(p.team_conf, Path::new("/etc/ai-dlp/team.conf"));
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
        assert_eq!(p.options, Path::new("/c/options.conf"));
        assert_eq!(p.allow, Path::new("/c/allow.txt"));
        assert_eq!(p.gitleaks_config, Path::new("/c/gitleaks.toml"));
        assert_eq!(p.team_conf, Path::new("/c/team.conf"));
        assert_eq!(p.events, Path::new("/l/events.jsonl"));
        assert_eq!(p.requests_dir, Path::new("/r"));
        assert_eq!(p.harvest_conf, Path::new("/x/ai-dlp/harvest.conf"));
        assert_eq!(p.team_state, Path::new("/s/state.json"));
        let p = UserPaths::from_env(&vars(&[
            ("AI_DLP_CONFIG_DIR", "/c"),
            ("AI_DLP_DOMAINS", "/d/list.txt"),
            ("AI_DLP_CA", "/k/ca.pem"),
            ("AI_DLP_OPTIONS", "/o/opts"),
            ("AI_DLP_ALLOW", "/a/allow"),
            ("AI_DLP_GITLEAKS_CONFIG", "/g/rules.toml"),
        ]));
        assert_eq!(p.domains, Path::new("/d/list.txt"));
        assert_eq!(p.ca, Path::new("/k/ca.pem"));
        assert_eq!(p.options, Path::new("/o/opts"));
        assert_eq!(p.allow, Path::new("/a/allow"));
        assert_eq!(p.gitleaks_config, Path::new("/g/rules.toml"));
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

    /// A packaged build has no test root, and does not even look for one: the lookup
    /// (`AdminPaths::get` and the root check go through it) never calls the environment.
    #[cfg(not(feature = "test-harness"))]
    #[test]
    fn a_packaged_build_never_reads_the_test_root() {
        assert_eq!(test_root_from(&|name| panic!("read {name}")), None);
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
