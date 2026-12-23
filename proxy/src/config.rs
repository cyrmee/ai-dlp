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
    /// `AI_DLP_STATE_DIR` (STATE_DIR), default /var/lib/ai-dlp: `marker.key`.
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
    /// `AI_DLP_CA` (CA_FILE), default `<config dir>/ca.pem`: the CA certificate the system
    /// trusts, whose name constraint is what domains.txt is checked against.
    pub ca_file: PathBuf,
    /// `AI_DLP_EVENTS` (EVENTS_FILE), default `<log dir>/events.jsonl` with the log dir
    /// `AI_DLP_LOG_DIR` or /var/log/ai-dlp: one JSON line per request.
    pub events_file: PathBuf,
    /// The gitleaks command (GITLEAKS_CMD): `AI_DLP_GITLEAKS` when set and not empty, else
    /// `gitleaks` found on PATH, else `gitleaks`.
    pub gitleaks_cmd: String,
    /// `AI_DLP_GITLEAKS` is not set: gitleaks' rules run inside the proxy, and the program is
    /// started only for a gitleaks.toml they do not know. Set, that program always scans.
    pub builtin_rules: bool,
    /// `AI_DLP_MARKER_IDS` (MARKER_IDS): ids in the markers unless it is `0`.
    pub marker_ids: bool,
    /// `WORKER_TIMEOUT` (360 s): a scan running longer gets the last resort, and the
    /// watchdog's window. Test harness builds read `AIDLP_TEST_WORKER_TIMEOUT` (whole
    /// seconds, at least 1) to shorten it.
    pub worker_timeout: Duration,
    /// `AI_DLP_MAX_CONNECTIONS` (new in the Rust proxy; mitmproxy has no cap), default 4096:
    /// the most client connections open at once, over all listeners.
    pub max_connections: usize,
    /// `AI_DLP_REQUESTS_UID` (REQUESTS_UID), set by the installer: the one account whose
    /// requests are stored and named in events (by the sending port). None: unset, empty or
    /// negative (0.6.0's -1), so no account is.
    pub requests_uid: Option<u32>,
    /// `AI_DLP_REQUESTS_DIR` (REQUESTS_DIR), default `<log dir>/requests`: the stored copies
    /// of requests (`<id>.json`) and the loose-hits log (`loose.jsonl`).
    pub requests_dir: PathBuf,
    /// `AI_DLP_KEEP_REQUESTS` (KEEP_REQUESTS), default 0: how many stored copies to keep;
    /// 0 (or less) stores none.
    pub keep_requests: u64,
    /// The folder holding `tcp` and `tcp6`, the socket tables the sending account is read
    /// from: `/proc/net`. A test harness build reads `AIDLP_TEST_PROC_NET` instead, when
    /// set, so a test can map its socket to a chosen uid.
    pub proc_net: PathBuf,
    /// An extra CA the upstream connections trust (`--trust-upstream-ca`): the e2e fake
    /// upstreams' CA. Used from the upstream TLS on (Task 3).
    #[cfg(feature = "test-harness")]
    pub extra_upstream_ca: Option<PathBuf>,
    /// Whether the listed domains' addresses are looked up (`--no-address-lookup` turns it
    /// off): a test must not ask a name server for real names.
    #[cfg(feature = "test-harness")]
    pub address_lookup: bool,
    /// The OCR tools (0.6.0's `OCR.__init__`): each found on PATH as `shutil.which` finds
    /// it, never from a request.
    pub ocr_tools: OcrTools,
}

/// The tools OCR runs, as 0.6.0's `OCR` finds them (`shutil.which(name)`); None when not
/// installed. Without tesseract there is no OCR; without poppler's four, no PDF OCR.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OcrTools {
    pub tesseract: Option<PathBuf>,
    pub pdftotext: Option<PathBuf>,
    pub pdftoppm: Option<PathBuf>,
    pub pdfimages: Option<PathBuf>,
    pub pdfinfo: Option<PathBuf>,
}

impl OcrTools {
    /// Each tool found in the folders of `path` (as PATH).
    pub fn find(path: Option<OsString>) -> OcrTools {
        let find = |name: &str| which(name, path.clone());
        OcrTools {
            tesseract: find("tesseract"),
            pdftotext: find("pdftotext"),
            pdftoppm: find("pdftoppm"),
            pdfimages: find("pdfimages"),
            pdfinfo: find("pdfinfo"),
        }
    }
}

/// A setting the proxy cannot run with.
#[derive(Debug)]
pub enum ConfigError {
    /// The confdir is not an existing folder.
    Confdir { path: PathBuf, why: String },
    /// `AI_DLP_MAX_CONNECTIONS` is not a whole number from 1 on.
    MaxConnections(String),
    /// `AI_DLP_REQUESTS_UID` or `AI_DLP_KEEP_REQUESTS` is not a whole number (0.6.0 fails
    /// to start on it, too).
    Number { name: &'static str, value: String },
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
            ConfigError::Number { name, value } => {
                write!(f, "{name}={value}: expected a whole number")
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
        let requests_uid = whole("AI_DLP_REQUESTS_UID", -1, &var)?;
        let keep_requests = whole("AI_DLP_KEEP_REQUESTS", 0, &var)?;
        Ok(Config {
            max_connections,
            requests_uid: u32::try_from(requests_uid).ok(),
            keep_requests: u64::try_from(keep_requests).unwrap_or(0),
            proc_net: proc_net(&var),
            requests_dir: path("AI_DLP_REQUESTS_DIR", log_dir.join("requests")),
            confdir,
            allow_file: path("AI_DLP_ALLOW", config_dir.join("allow.txt")),
            options_file: path("AI_DLP_OPTIONS", config_dir.join("options.conf")),
            gitleaks_config: path("AI_DLP_GITLEAKS_CONFIG", config_dir.join("gitleaks.toml")),
            ca_file: path("AI_DLP_CA", config_dir.join("ca.pem")),
            events_file: path("AI_DLP_EVENTS", log_dir.join("events.jsonl")),
            marker_ids: var("AI_DLP_MARKER_IDS").is_none_or(|v| v != "0"),
            worker_timeout: worker_timeout(&var),
            state_dir,
            secrets_file,
            harvested_file,
            gitleaks_cmd,
            builtin_rules: var("AI_DLP_GITLEAKS").is_none_or(|v| v.is_empty()),
            config_dir,
            domains_file,
            #[cfg(feature = "test-harness")]
            extra_upstream_ca: None,
            #[cfg(feature = "test-harness")]
            address_lookup: true,
            ocr_tools: OcrTools::find(var("PATH")),
        })
    }
}

/// `int(os.environ.get(name, default) or default)`: unset or empty is the default.
fn whole(
    name: &'static str,
    default: i64,
    var: &impl Fn(&str) -> Option<OsString>,
) -> Result<i64, ConfigError> {
    match var(name) {
        None => Ok(default),
        Some(v) if v.is_empty() => Ok(default),
        Some(v) => v
            .to_str()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .ok_or_else(|| ConfigError::Number {
                name,
                value: v.to_string_lossy().into_owned(),
            }),
    }
}

/// `/proc/net`; in a test harness build, `AIDLP_TEST_PROC_NET` when set.
fn proc_net(var: &impl Fn(&str) -> Option<OsString>) -> PathBuf {
    // Compiled only into test harness builds: a packaged build has no such variable.
    #[cfg(feature = "test-harness")]
    if let Some(dir) = var("AIDLP_TEST_PROC_NET").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    #[cfg(not(feature = "test-harness"))]
    let _ = var;
    PathBuf::from("/proc/net")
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
/// PATH unset is the system's default (`os.confstr("CS_PATH")`, else `os.defpath`); PATH
/// set but empty finds nothing.
pub fn which(name: &str, path: Option<OsString>) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let path = path.unwrap_or_else(default_path);
    if path.is_empty() {
        return None;
    }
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

/// `os.confstr("CS_PATH")` (glibc: `/bin:/usr/bin`), else `os.defpath` (`/bin:/usr/bin`).
fn default_path() -> OsString {
    use std::os::unix::ffi::OsStringExt;
    let mut buf = vec![0u8; 256];
    // SAFETY: confstr writes at most buf.len() bytes, NUL included, into buf.
    let n = unsafe { libc::confstr(libc::_CS_PATH, buf.as_mut_ptr().cast(), buf.len()) };
    match n {
        n if n > 1 && n <= buf.len() => {
            buf.truncate(n - 1);
            OsString::from_vec(buf)
        }
        _ => OsString::from("/bin:/usr/bin"),
    }
}

#[cfg(test)]
mod tests {
    /// Every `AI_DLP_*` variable config.rs reads as a path is one the test helper points at
    /// the test's scratch folder (tests/common/mod.rs, ruling R-3.10); a new one fails here
    /// until the helper sets it, so no test can reach a folder of the host.
    #[test]
    fn path_vars_match_config_rs() {
        let source = include_str!("config.rs");
        let mut read: Vec<&str> = source
            .split("path(")
            .skip(1)
            .filter_map(|rest| {
                let rest = rest.trim_start().strip_prefix('"')?;
                rest.split('"').next().filter(|n| n.starts_with("AI_DLP_"))
            })
            .collect();
        read.sort_unstable();
        read.dedup();
        let mut set: Vec<&str> = crate::test_support::PATH_VARS
            .iter()
            .map(|(n, _)| *n)
            .collect();
        set.sort_unstable();
        assert_eq!(
            read, set,
            "config.rs reads a path variable the test helper does not set (or the reverse)"
        );
        // The state folder is also read straight from the environment (`default_confdir`).
        assert!(set.contains(&"AI_DLP_STATE_DIR"));
    }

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
        assert!(c.marker_ids);
        assert_eq!(c.events_file, PathBuf::from("/var/log/ai-dlp/events.jsonl"));
        // No PATH: found in the system's default path (shutil.which), else the bare name.
        let default =
            which("gitleaks", None).map_or("gitleaks".into(), |p| p.display().to_string());
        assert_eq!(c.gitleaks_cmd, default);
        assert!(c.builtin_rules);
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
        assert_eq!(
            (c.gitleaks_cmd.as_str(), c.builtin_rules),
            ("/opt/gl", false)
        );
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
        let dir = crate::test_support::Scratch::new("aidlp-which");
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
    }

    /// As `shutil.which`: PATH unset is the system's default path, PATH empty finds nothing.
    #[test]
    fn which_without_path_is_shutil_which() {
        assert_eq!(super::default_path(), OsString::from("/bin:/usr/bin"));
        let sh = super::which("sh", None).expect("sh in /bin or /usr/bin");
        assert!(sh == std::path::Path::new("/bin/sh") || sh == std::path::Path::new("/usr/bin/sh"));
        assert_eq!(super::which("sh", Some(OsString::new())), None);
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

    #[test]
    fn requests_dir_follows_the_log_dir_unless_set() {
        let c = Config::from_vars(confdir(), vars(&[])).unwrap();
        assert_eq!(c.requests_dir, PathBuf::from("/var/log/ai-dlp/requests"));
        let c = Config::from_vars(confdir(), vars(&[("AI_DLP_LOG_DIR", "/x/log")])).unwrap();
        assert_eq!(c.requests_dir, PathBuf::from("/x/log/requests"));
        let c = Config::from_vars(
            confdir(),
            vars(&[("AI_DLP_LOG_DIR", "/x/log"), ("AI_DLP_REQUESTS_DIR", "/r")]),
        )
        .unwrap();
        assert_eq!(c.requests_dir, PathBuf::from("/r"));
    }

    #[test]
    fn requests_uid_and_keep_requests_follow_0_6_0() {
        let c = Config::from_vars(confdir(), vars(&[])).unwrap();
        assert_eq!((c.requests_uid, c.keep_requests), (None, 0));
        let c = Config::from_vars(
            confdir(),
            vars(&[
                ("AI_DLP_REQUESTS_UID", "1000"),
                ("AI_DLP_KEEP_REQUESTS", "50"),
            ]),
        )
        .unwrap();
        assert_eq!((c.requests_uid, c.keep_requests), (Some(1000), 50));
        // empty is the default; a negative uid is "no account"; so is a negative count
        let c = Config::from_vars(
            confdir(),
            vars(&[("AI_DLP_REQUESTS_UID", ""), ("AI_DLP_KEEP_REQUESTS", "-3")]),
        )
        .unwrap();
        assert_eq!((c.requests_uid, c.keep_requests), (None, 0));
        let c = Config::from_vars(confdir(), vars(&[("AI_DLP_REQUESTS_UID", "-1")])).unwrap();
        assert_eq!(c.requests_uid, None);
        let c = Config::from_vars(confdir(), vars(&[("AI_DLP_REQUESTS_UID", "0")])).unwrap();
        assert_eq!(c.requests_uid, Some(0));
        for name in ["AI_DLP_REQUESTS_UID", "AI_DLP_KEEP_REQUESTS"] {
            let err = Config::from_vars(confdir(), vars(&[(name, "me")])).unwrap_err();
            assert!(err.to_string().contains(name));
        }
    }

    /// A packaged build ignores `AIDLP_TEST_PROC_NET`: the tables are /proc/net's.
    #[cfg(not(feature = "test-harness"))]
    #[test]
    fn packaged_build_ignores_the_proc_net_override() {
        let c = Config::from_vars(confdir(), vars(&[("AIDLP_TEST_PROC_NET", "/fake")])).unwrap();
        assert_eq!(c.proc_net, PathBuf::from("/proc/net"));
    }

    #[cfg(feature = "test-harness")]
    #[test]
    fn harness_build_reads_the_proc_net_override() {
        let c = Config::from_vars(confdir(), vars(&[])).unwrap();
        assert_eq!(c.proc_net, PathBuf::from("/proc/net"));
        let c = Config::from_vars(confdir(), vars(&[("AIDLP_TEST_PROC_NET", "/fake")])).unwrap();
        assert_eq!(c.proc_net, PathBuf::from("/fake"));
    }
}
