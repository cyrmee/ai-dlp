//! The proxy's settings: the confdir from the command line, everything else from the
//! `AI_DLP_*` variables 0.6.0 reads (core/ai_dlp.py, the module-level paths), with 0.6.0's
//! Linux defaults.
//!
//! Each setting is one field, read in [`Config::from_vars`] with the variable 0.6.0 reads
//! and its default. A later task adds the fields it needs there (AI_DLP_CA,
//! AI_DLP_EVENTS, AI_DLP_SECRETS, ...); nothing else reads the environment.

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

/// 0.6.0's config folder on Linux (CONFIG_DIR).
pub const DEFAULT_CONFIG_DIR: &str = "/etc/ai-dlp";
/// 0.6.0's state folder on Linux (STATE_DIR), which the service also passes to mitmdump as
/// its confdir (`--set confdir=/var/lib/ai-dlp` in linux/ai-dlp-proxy.service).
pub const DEFAULT_STATE_DIR: &str = "/var/lib/ai-dlp";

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
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Confdir { path, why } => {
                write!(f, "confdir {}: {why}", path.display())
            }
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
        Ok(Config {
            confdir,
            config_dir,
            domains_file,
            #[cfg(feature = "test-harness")]
            extra_upstream_ca: None,
        })
    }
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
    fn missing_confdir_is_an_error() {
        let missing = std::env::temp_dir().join("aidlp-proxy-no-such-confdir");
        let err = Config::from_vars(missing.clone(), vars(&[])).unwrap_err();
        assert!(err.to_string().contains(&missing.display().to_string()));
    }
}
