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
//! - [`Scratch`] is a test's scratch folder, removed when it is dropped however the test
//!   ends (ruling R-3.15): no test leaves a folder in /tmp or the target folder.
//!
//! The in-crate tests (src/) include this file by path (lib.rs, `test_support`).
#![allow(dead_code)]

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

/// A scratch folder of a test's own (`<prefix>-` and a unique suffix), removed with all it
/// holds when dropped, also when the test fails. It derefs to its path.
pub struct Scratch(tempfile::TempDir);

impl Scratch {
    /// A new folder in the system's temp folder (unit tests: they have no target folder of
    /// their own).
    pub fn new(prefix: &str) -> Scratch {
        Scratch::new_in(prefix, std::env::temp_dir())
    }

    /// A new folder in `base`.
    pub fn new_in(prefix: &str, base: impl AsRef<Path>) -> Scratch {
        let dir = tempfile::Builder::new()
            .prefix(&format!("{prefix}-"))
            .tempdir_in(base)
            .expect("make a scratch folder");
        Scratch(dir)
    }

    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

impl std::ops::Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.0.path()
    }
}

/// `base` made unique to this process and call, as a test CA's common name: a client that
/// reaches another test's proxy then fails with an unknown issuer, which says what
/// happened, rather than a bad signature.
pub fn unique_cn(base: &str) -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    format!(
        "{base} {}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

/// A listener on 127.0.0.1 at a port the system chose, kept open until the proxy takes it
/// (test harness: `proxy::Bound`), and its address.
pub fn loopback_listener() -> (std::net::TcpListener, std::net::SocketAddr) {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

/// An address nothing listens on, so a connection to it is refused: a port the system had
/// free on 127.X.Y.Z, a loopback address of this process's own (X in 200..=255 from the
/// process id's high bits, Y.Z from its low 16). No other test (nor another copy of the
/// suite) listens there, so the port stays closed; a port just closed on 127.0.0.1 can be
/// taken by another test's listener meanwhile. Two processes share the address only when
/// their ids are equal modulo 56 x 65536 (3.7 million), and then also need the same port.
pub fn dead_addr() -> std::net::SocketAddr {
    let pid = std::process::id();
    let high = 200 + (pid >> 16) % 56;
    let ip = std::net::Ipv4Addr::new(127, high as u8, (pid >> 8) as u8, pid as u8);
    // macOS has only the addresses it is given: .9 is, for the tests on GitHub.
    #[cfg(target_os = "macos")]
    let ip = {
        let _ = ip;
        std::net::Ipv4Addr::new(127, 0, 0, 9)
    };
    std::net::TcpListener::bind((ip, 0))
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Whether a made-up key is one the rules find: gitleaks reports an access key only when
/// its Shannon entropy is over 3 bits per character, which about 1 in 5,000 keys of 20
/// random base32 characters is not (they would leave unredacted, as they should). A margin
/// keeps the test keys well clear of it.
pub fn findable_key(key: &str) -> bool {
    let mut counts = std::collections::HashMap::new();
    for c in key.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
    }
    let n = key.chars().count() as f64;
    let entropy: f64 = counts
        .values()
        .map(|&k| {
            let p = k as f64 / n;
            -p * p.log2()
        })
        .sum();
    entropy >= 3.5
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        self.0.path()
    }
}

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
    // The child's temporary files (gitleaks' report folders, OCR's) go in the scratch
    // folder too: a child killed mid-scan runs no destructor, and what it leaves goes with
    // the folder rather than staying in /tmp.
    let tmp = dir.join("tmp");
    std::fs::create_dir_all(&tmp).expect("make the child's TMPDIR");
    cmd.env("TMPDIR", tmp);
    cmd.envs(extra.iter().copied());
    cmd
}

/// The file's mode; as asked, where files have none (Windows).
#[allow(dead_code)]
pub fn mode_or(path: &std::path::Path, asked: u32) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = asked;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }
    #[cfg(windows)]
    {
        assert!(path.exists());
        asked
    }
}

/// Gives the file a mode, where files have one.
#[allow(dead_code)]
pub fn set_mode(path: impl AsRef<std::path::Path>, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(windows)]
    let _ = (path.as_ref(), mode);
}
