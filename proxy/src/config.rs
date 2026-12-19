//! The proxy's settings: the confdir from the command line, everything else from the
//! `AI_DLP_*` variables 0.6.0 reads (core/ai_dlp.py, the module-level paths), with 0.6.0's
//! Linux defaults.
//!
//! Each setting is one field, read in [`Config::from_vars`] with the variable 0.6.0 reads
//! and its default. A later task adds the fields it needs there (AI_DLP_CA,
//! AI_DLP_EVENTS, ...); nothing else reads the environment.

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

/// 0.6.0's config folder on Linux (CONFIG_DIR).
pub const DEFAULT_CONFIG_DIR: &str = "/etc/ai-dlp";
/// 0.6.0's log folder on Linux (LOG_DIR).
pub const DEFAULT_LOG_DIR: &str = "/var/log/ai-dlp";
/// 0.6.0's state folder on Linux (STATE_DIR), which the service also passes to mitmdump as
/// its confdir (`--set confdir=/var/lib/ai-dlp` in linux/ai-dlp-proxy.service).
pub const DEFAULT_STATE_DIR: &str = "/var/lib/ai-dlp";

/// The default of `AI_DLP_MAX_CONNECTIONS`.
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;

/// What the proxy runs with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// mitmproxy's confdir: `mitmproxy-ca.pem` there holds the CA's key and certificate
    /// (`--confdir`).
    pub confdir: PathBuf,
    /// `AI_DLP_CONFIG_DIR` (CONFIG_DIR), default /etc/ai-dlp.
    pub config_dir: PathBuf,
    /// `AI_DLP_DOMAINS` (DOMAINS_FILE), default `<config dir>/domains.txt`: the inspected
    /// domains, and the relayed ones on `relay <domain>` lines.
    pub domains_file: PathBuf,
    /// `AI_DLP_STATE_DIR` (STATE_DIR), default /var/lib/ai-dlp: `marker.key`, and the
    /// gitleaks rules combined with a team policy's.
    pub state_dir: PathBuf,
    /// `AI_DLP_SECRETS` (SECRETS_FILE), default `<config dir>/secrets.txt`: listed values.
    pub secrets_file: PathBuf,
    /// `AI_DLP_HARVESTED` (HARVESTED_FILE), default `harvested.txt` beside the secrets file.
    pub harvested_file: PathBuf,
    /// `AI_DLP_ALLOW` (ALLOW_FILE), default `<config dir>/allow.txt`: fingerprints of values
    /// marked as not secret.
    pub allow_file: PathBuf,
    /// `AI_DLP_OPTIONS` (OPTIONS_FILE), default `<config dir>/options.conf`.
    pub options_file: PathBuf,
    /// `AI_DLP_GITLEAKS_CONFIG` (GITLEAKS_CONFIG), default `<config dir>/gitleaks.toml`.
    pub gitleaks_config: PathBuf,
    /// `AI_DLP_POLICY_DIR` (POLICY_DIR), default `<config dir>/policy`: a team policy's
    /// options.conf, allow-values.txt and rules.toml.
    pub policy_dir: PathBuf,
    /// `AI_DLP_EVENTS` (EVENTS_FILE), default `<log dir>/events.jsonl` with the log dir
    /// `AI_DLP_LOG_DIR` or /var/log/ai-dlp: one JSON line per request.
    pub events_file: PathBuf,
    /// The gitleaks command (GITLEAKS_CMD): `AI_DLP_GITLEAKS` when set and not empty, else
    /// `gitleaks` found on PATH, else `gitleaks`.
    pub gitleaks_cmd: String,
    /// `AI_DLP_MARKER_IDS` (MARKER_IDS): ids in the markers unless it is `0`.
    pub marker_ids: bool,
    /// `WORKER_TIMEOUT` (360 s): a scan running longer gets the last resort, and the
    /// watchdog's window. Test harness builds read `AIDLP_TEST_WORKER_TIMEOUT` (whole
    /// seconds, at least 1) to shorten it.
    pub worker_timeout: Duration,
    /// `AI_DLP_MAX_CONNECTIONS` (new in the Rust proxy; mitmproxy has no cap), default 4096:
    /// the most client connections open at once, over all listeners.
    pub max_connections: usize,
    /// An extra CA the upstream connections trust (`--trust-upstream-ca`): the e2e fake
    /// upstreams' CA. Used from the upstream TLS on (Task 3).
    #[cfg(feature = "test-harness")]
    pub extra_upstream_ca: Option<PathBuf>,
}

/// A setting the proxy cannot run with.
#[derive(Debug)]
pub enum ConfigError {
    /// The confdir is not an existing folder.
    Confdir { path: PathBuf, why: String },
    /// `AI_DLP_MAX_CONNECTIONS` is not a whole number from 1 on.
    MaxConnections(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Confdir { path, why } => {
                write!(f, "confdir {}: {why}", path.display())
            }
            ConfigError::MaxConnections(v) => write!(
                f,
                "AI_DLP_MAX_CONNECTIONS={v}: expected a whole number from 1 on"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

/// The confdir when `--confdir` is not given: the state folder, `AI_DLP_STATE_DIR` or
/// /var/lib/ai-dlp, as the 0.6.0 service passes it.
pub fn default_confdir() -> PathBuf {
    std::env::var_os("AI_DLP_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR))
}

impl Config {
    /// The settings from this process's environment.
    pub fn from_env(confdir: PathBuf) -> Result<Config, ConfigError> {
        Config::from_vars(confdir, |name| std::env::var_os(name))
    }

    /// The settings from the variables `var` returns. As in 0.6.0
    /// (`os.environ.get(NAME, default)`), a variable that is set is used as given, even
    /// when empty.
    pub fn from_vars(
        confdir: PathBuf,
        var: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Config, ConfigError> {
        match std::fs::metadata(&confdir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(ConfigError::Confdir {
                    path: confdir,
                    why: "not a folder".into(),
                });
            }
            Err(e) => {
                return Err(ConfigError::Confdir {
                    path: confdir,
                    why: e.to_string(),
                });
            }
        }
        let path = |name: &str, default: PathBuf| var(name).map(PathBuf::from).unwrap_or(default);
        let config_dir = path("AI_DLP_CONFIG_DIR", PathBuf::from(DEFAULT_CONFIG_DIR));
        let domains_file = path("AI_DLP_DOMAINS", config_dir.join("domains.txt"));
        let state_dir = path("AI_DLP_STATE_DIR", PathBuf::from(DEFAULT_STATE_DIR));
        let secrets_file = path("AI_DLP_SECRETS", config_dir.join("secrets.txt"));
        let harvested_file = path(
            "AI_DLP_HARVESTED",
            secrets_file.with_file_name("harvested.txt"),
        );
        let log_dir = path("AI_DLP_LOG_DIR", PathBuf::from(DEFAULT_LOG_DIR));
        let gitleaks_cmd = match var("AI_DLP_GITLEAKS") {
            Some(cmd) if !cmd.is_empty() => cmd.to_string_lossy().into_owned(),
            _ => which("gitleaks", var("PATH"))
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "gitleaks".to_string()),
        };
        let max_connections = match var("AI_DLP_MAX_CONNECTIONS") {
            None => DEFAULT_MAX_CONNECTIONS,
            Some(v) => v
                .to_str()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|&n| n >= 1)
                .ok_or_else(|| ConfigError::MaxConnections(v.to_string_lossy().into_owned()))?,
        };
        Ok(Config {
            max_connections,
            confdir,
            allow_file: path("AI_DLP_ALLOW", config_dir.join("allow.txt")),
            options_file: path("AI_DLP_OPTIONS", config_dir.join("options.conf")),
            gitleaks_config: path("AI_DLP_GITLEAKS_CONFIG", config_dir.join("gitleaks.toml")),
            policy_dir: path("AI_DLP_POLICY_DIR", config_dir.join("policy")),
            events_file: path("AI_DLP_EVENTS", log_dir.join("events.jsonl")),
            marker_ids: var("AI_DLP_MARKER_IDS").is_none_or(|v| v != "0"),
            worker_timeout: worker_timeout(&var),
            state_dir,
            secrets_file,
            harvested_file,
            gitleaks_cmd,
            config_dir,
            domains_file,
            #[cfg(feature = "test-harness")]
            extra_upstream_ca: None,
        })
    }
}

/// `WORKER_TIMEOUT`; in a test harness build, `AIDLP_TEST_WORKER_TIMEOUT` seconds when it
/// is a whole number from 1 on.
fn worker_timeout(var: &impl Fn(&str) -> Option<OsString>) -> Duration {
    let default = Duration::from_secs(aidlp_scan::pypatterns::WORKER_TIMEOUT as u64);
    // Compiled only into test harness builds: a packaged build has no such variable.
    #[cfg(feature = "test-harness")]
    if let Some(secs) = var("AIDLP_TEST_WORKER_TIMEOUT")
        .and_then(|v| v.to_str()?.parse::<u64>().ok())
        .filter(|&s| s >= 1)
    {
        return Duration::from_secs(secs);
    }
    #[cfg(not(feature = "test-harness"))]
    let _ = var;
    default
}

/// `shutil.which(name)` for a bare name: the first file `name` in a folder of `path` (as
/// PATH) that is executable and not a folder. An empty PATH entry is the current folder.
fn which(name: &str, path: Option<OsString>) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let path = path?;
    std::env::split_paths(&path)
        .map(|dir| {
            if dir.as_os_str().is_empty() {
                PathBuf::from(".").join(name)
            } else {
                dir.join(name)
            }
        })
        .find(|file| {
            std::fs::metadata(file)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), OsString::from(v)))
            .collect();
        move |name| map.get(name).cloned()
    }

    fn confdir() -> PathBuf {
        std::env::temp_dir()
    }

    #[test]
    fn defaults_are_0_6_0_linux_paths() {
        let c = Config::from_vars(confdir(), vars(&[])).unwrap();
        assert_eq!(c.config_dir, PathBuf::from("/etc/ai-dlp"));
        assert_eq!(c.domains_file, PathBuf::from("/etc/ai-dlp/domains.txt"));
        assert_eq!(c.confdir, confdir());
    }

    #[test]
    fn domains_file_follows_the_config_dir() {
        let c = Config::from_vars(confdir(), vars(&[("AI_DLP_CONFIG_DIR", "/x/etc")])).unwrap();
        assert_eq!(c.domains_file, PathBuf::from("/x/etc/domains.txt"));
    }

    #[test]
    fn ai_dlp_domains_wins() {
        let c = Config::from_vars(
            confdir(),
            vars(&[
                ("AI_DLP_CONFIG_DIR", "/x/etc"),
                ("AI_DLP_DOMAINS", "/y/d.txt"),
            ]),
        )
        .unwrap();
        assert_eq!(c.domains_file, PathBuf::from("/y/d.txt"));
    }

    #[test]
    fn scan_inputs_follow_0_6_0() {
        let c = Config::from_vars(confdir(), vars(&[("AI_DLP_CONFIG_DIR", "/x/etc")])).unwrap();
        assert_eq!(c.state_dir, PathBuf::from("/var/lib/ai-dlp"));
        assert_eq!(c.secrets_file, PathBuf::from("/x/etc/secrets.txt"));
        assert_eq!(c.harvested_file, PathBuf::from("/x/etc/harvested.txt"));
        assert_eq!(c.allow_file, PathBuf::from("/x/etc/allow.txt"));
        assert_eq!(c.options_file, PathBuf::from("/x/etc/options.conf"));
        assert_eq!(c.gitleaks_config, PathBuf::from("/x/etc/gitleaks.toml"));
        assert_eq!(c.policy_dir, PathBuf::from("/x/etc/policy"));
        assert!(c.marker_ids);
        assert_eq!(c.events_file, PathBuf::from("/var/log/ai-dlp/events.jsonl"));
        assert_eq!(c.gitleaks_cmd, "gitleaks", "no PATH: the bare name");
        let c = Config::from_vars(
            confdir(),
            vars(&[
                ("AI_DLP_SECRETS", "/s/list.txt"),
                ("AI_DLP_STATE_DIR", "/st"),
                ("AI_DLP_MARKER_IDS", "0"),
                ("AI_DLP_GITLEAKS", "/opt/gl"),
            ]),
        )
        .unwrap();
        assert_eq!(c.harvested_file, PathBuf::from("/s/harvested.txt"));
        assert_eq!(c.state_dir, PathBuf::from("/st"));
        assert!(!c.marker_ids);
        assert_eq!(c.gitleaks_cmd, "/opt/gl");
    }

    #[test]
    fn events_file_follows_the_log_dir_unless_set() {
        let c = Config::from_vars(confdir(), vars(&[("AI_DLP_LOG_DIR", "/x/log")])).unwrap();
        assert_eq!(c.events_file, PathBuf::from("/x/log/events.jsonl"));
        let c = Config::from_vars(
            confdir(),
            vars(&[
                ("AI_DLP_LOG_DIR", "/x/log"),
                ("AI_DLP_EVENTS", "/e/ev.jsonl"),
            ]),
        )
        .unwrap();
        assert_eq!(c.events_file, PathBuf::from("/e/ev.jsonl"));
    }

    #[test]
    fn gitleaks_is_looked_up_on_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("aidlp-which-{}", std::process::id()));
        let (plain, exec) = (dir.join("plain"), dir.join("exec"));
        std::fs::create_dir_all(&plain).unwrap();
        std::fs::create_dir_all(&exec).unwrap();
        std::fs::write(plain.join("gitleaks"), "").unwrap();
        std::fs::write(exec.join("gitleaks"), "").unwrap();
        std::fs::set_permissions(
            exec.join("gitleaks"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let path = std::env::join_paths([&plain, &exec]).unwrap();
        let path = path.to_str().unwrap().to_string();
        let c = Config::from_vars(confdir(), vars(&[("PATH", &path), ("AI_DLP_GITLEAKS", "")]))
            .unwrap();
        assert_eq!(c.gitleaks_cmd, exec.join("gitleaks").display().to_string());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn max_connections() {
        let max = |v: &[(&str, &str)]| Config::from_vars(confdir(), vars(v));
        assert_eq!(max(&[]).unwrap().max_connections, 4096);
        let set = max(&[("AI_DLP_MAX_CONNECTIONS", "4")]).unwrap();
        assert_eq!(set.max_connections, 4);
        for bad in ["0", "", "-1", "many", "1.5"] {
            let err = max(&[("AI_DLP_MAX_CONNECTIONS", bad)]).unwrap_err();
            assert!(err.to_string().contains("AI_DLP_MAX_CONNECTIONS"), "{bad}");
        }
    }

    #[test]
    fn missing_confdir_is_an_error() {
        let missing = std::env::temp_dir().join("aidlp-proxy-no-such-confdir");
        let err = Config::from_vars(missing.clone(), vars(&[])).unwrap_err();
        assert!(err.to_string().contains(&missing.display().to_string()));
    }
}
