//! A test world: a temp folder holding the proxy's config, state and logs, the proxy under
//! test listening on 127.0.0.1, and the CA the fake upstreams use.

use crate::ca::{certs_from_pem, subject_cn, TestCa};
use crate::checkout;
use crate::client::{Client, Req};
use crate::target::{python, which, TargetKind};
use crate::upstream::{FakeUpstream, Reply};
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;

/// How long the proxy may take to start (mitmdump plus the addon import is slow).
pub const START_TIMEOUT: Duration = Duration::from_secs(30);

/// The unlisted name the readiness probe asks for: passed through, never inspected.
const PROBE_NAME: &str = "unlisted-probe.example.net";

/// How long one readiness probe may take (several fit in `START_TIMEOUT`).
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// World folders are `<temp dir>/aidlp-e2e-*`.
const WORLD_PREFIX: &str = "aidlp-e2e-";
/// In a world folder: the pid of the test process that owns it.
const OWNER_PID: &str = "owner.pid";
/// In a world folder: the proxy's pid.
const PROXY_PID: &str = "proxy.pid";
/// In a world folder kept with AIDLP_E2E_KEEP=1: never removed as stale.
const KEPT: &str = "kept";

/// What a world is set up with.
#[derive(Clone, Debug)]
pub struct WorldConfig {
    /// Domains to inspect. Default: the inspected entries of the checkout's core/domains.txt.
    pub domains: Vec<String>,
    /// Domains to relay (`relay <domain>` lines). Default: the relay entries of the
    /// checkout's core/domains.txt, so the default world lists what a fresh install lists.
    pub relay: Vec<String>,
    /// Exact secret values (secrets.txt), one per line.
    pub secrets: Vec<String>,
    /// options.conf, as `key = value` lines.
    pub options: Vec<(String, String)>,
    /// The marker key (state/marker.key): fixes the ids in the redaction markers.
    pub marker_key: [u8; 32],
    /// The gitleaks binary the proxy runs.
    pub gitleaks: PathBuf,
}

impl Default for WorldConfig {
    fn default() -> WorldConfig {
        let file = checkout().join("core/domains.txt");
        let text =
            fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        let (domains, relay) = parse_domains(&text);
        WorldConfig {
            domains,
            relay,
            secrets: Vec::new(),
            options: Vec::new(),
            marker_key: [7; 32],
            gitleaks: which("gitleaks").unwrap_or_else(|| {
                panic!("gitleaks not found on PATH: install it (GITLEAKS_VERSION in packaging/runtime.env)")
            }),
        }
    }
}

/// (inspected, relayed) entries of a domains.txt text.
fn parse_domains(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut domains, mut relay) = (Vec::new(), Vec::new());
    for line in text.lines() {
        let entry = line.split('#').next().unwrap_or("").trim().to_lowercase();
        if let Some(name) = entry.strip_prefix("relay ") {
            relay.push(name.trim().to_string());
        } else if !entry.is_empty() {
            domains.push(entry);
        }
    }
    (domains, relay)
}

/// The world's folders, as the proxy sees them.
#[derive(Clone, Debug)]
pub struct WorldPaths {
    /// Config: domains.txt, secrets.txt, options.conf, allow.txt, policy/.
    pub etc: PathBuf,
    /// Private state: the CA key (mitmproxy's confdir), marker.key, learned.json.
    pub state: PathBuf,
    /// Logs: events.jsonl, requests/, proxy.log (the proxy's own output).
    pub log: PathBuf,
    /// The ai-dlp CA certificate the apps trust.
    pub ca_pem: PathBuf,
}

/// A running proxy and everything it needs. Dropping it stops the proxy (and every
/// process it started) and deletes the folder.
pub struct World {
    // Dropped in this order: the proxy first, the folder last.
    proxy: ProxyProcess,
    _probe: FakeUpstream,
    kind: TargetKind,
    paths: WorldPaths,
    ca_pem: String,
    upstream_ca: TestCa,
    env: Vec<(String, String)>,
    _dir: TempDir,
}

impl World {
    /// Sets up the folders, creates the CA, starts the proxy and waits until it is ready.
    /// Panics if it is not ready within `START_TIMEOUT` (with the proxy's output).
    /// Tests get `kind` from `target_or_skip!()`, which hands over `Rust` only to the tests
    /// rust-ready.txt lists.
    pub fn start(kind: TargetKind, cfg: WorldConfig) -> World {
        assert!(
            !cfg.domains.is_empty() || !cfg.relay.is_empty(),
            "WorldConfig lists no domains and no relay domains: there is no CA for nothing"
        );
        assert!(
            cfg.gitleaks.is_file(),
            "gitleaks {} does not exist (WorldConfig.gitleaks)",
            cfg.gitleaks.display()
        );
        remove_stale_worlds();
        // AIDLP_E2E_KEEP=1 keeps the folder (config, logs, proxy.log) for a look after the test.
        let keep = std::env::var_os("AIDLP_E2E_KEEP").is_some_and(|v| v == "1");
        let dir = tempfile::Builder::new()
            .prefix(WORLD_PREFIX)
            .disable_cleanup(keep)
            .tempdir()
            .expect("world folder");
        if keep {
            eprintln!("world folder kept: {}", dir.path().display());
        }
        let root = dir.path().to_path_buf();
        // Who owns the folder: once that process is gone, the next world removes it.
        fs::write(root.join(OWNER_PID), std::process::id().to_string()).expect("owner.pid");
        if keep {
            fs::write(root.join(KEPT), "").expect("kept marker");
        }
        let paths = WorldPaths {
            etc: root.join("etc"),
            state: root.join("state"),
            log: root.join("log"),
            ca_pem: root.join("etc/ca.pem"),
        };
        for d in [
            &paths.etc,
            &paths.state,
            &paths.log,
            &root.join("lib"),
            &root.join("home"),
        ] {
            fs::create_dir_all(d).expect("world folder");
        }
        fs::set_permissions(&paths.state, fs::Permissions::from_mode(0o700))
            .expect("state folder mode");

        let mut domains_txt = String::new();
        for d in &cfg.domains {
            domains_txt += &format!("{d}\n");
        }
        for d in &cfg.relay {
            domains_txt += &format!("relay {d}\n");
        }
        fs::write(paths.etc.join("domains.txt"), domains_txt).expect("domains.txt");
        write_lines(&paths.etc.join("secrets.txt"), &cfg.secrets);
        let options: Vec<String> = cfg
            .options
            .iter()
            .map(|(k, v)| format!("{k} = {v}"))
            .collect();
        write_lines(&paths.etc.join("options.conf"), &options);
        write_private(&paths.state.join("marker.key"), &cfg.marker_key);

        let upstream_ca = TestCa::new("ai-dlp e2e upstream CA");
        let upstream_ca_file = root.join("upstream-ca.pem");
        fs::write(&upstream_ca_file, upstream_ca.pem()).expect("upstream CA file");

        let env = proxy_env(&root, &paths, &cfg);
        // The target's own CA maker: ai-dlp make-ca on rust, core/make_ca.py on python.
        let mut make_ca = if kind == TargetKind::Rust {
            let mut cmd = Command::new(rust_bin());
            // A test harness build runs its commands only under a test root; make-ca reads
            // and writes only the paths it is given.
            cmd.arg("make-ca").env("AIDLP_TEST_ROOT", &root);
            cmd
        } else {
            let mut cmd = Command::new(python());
            // -B: no __pycache__ written into the checkout (-I ignores PYTHONDONTWRITEBYTECODE).
            cmd.args(["-I", "-B"])
                .arg(checkout().join("core/make_ca.py"));
            cmd
        };
        without_inherited_ai_dlp_env(&mut make_ca);
        let made = make_ca
            .arg(paths.etc.join("domains.txt"))
            .arg(&paths.state)
            .arg(&paths.ca_pem)
            .envs(env.iter().cloned())
            .output()
            .unwrap_or_else(|e| panic!("run {make_ca:?}: {e}"));
        assert!(
            made.status.success(),
            "{make_ca:?} failed: {}{}",
            String::from_utf8_lossy(&made.stdout),
            String::from_utf8_lossy(&made.stderr)
        );
        let ca_pem = fs::read_to_string(&paths.ca_pem).expect("the ai-dlp CA");

        // The probe upstream also answers for the first listed name: without the addon,
        // mitmdump intercepts everything, and only a listed name passes the CA's constraints.
        let listed = cfg
            .domains
            .first()
            .or(cfg.relay.first())
            .cloned()
            .expect("a listed name (checked above)");
        let probe = FakeUpstream::start(
            Ipv4Addr::LOCALHOST,
            &[PROBE_NAME, listed.as_str()],
            &upstream_ca,
            Reply::Status(204),
        );

        let mut tries = 0;
        let proxy = loop {
            tries += 1;
            let mut proxy = ProxyProcess::spawn(kind, &root, &paths, &upstream_ca_file, &env);
            fs::write(root.join(PROXY_PID), proxy.child.id().to_string()).expect("proxy.pid");
            let client = Client::new(proxy.addr, vec![ca_pem.clone()]);
            // Passed through untouched: the proxy decides by SNI (on python: the addon is loaded).
            let passed_through = || {
                let req = Req::get(PROBE_NAME, "/ready");
                let resp = client.try_send_trusting_within(
                    PROBE_TIMEOUT,
                    &[upstream_ca.pem()],
                    Some(PROBE_NAME),
                    probe.addr(),
                    req,
                )?;
                if resp.peer_cert_issuer_cn != upstream_ca.cn() {
                    return Err(format!(
                        "probe intercepted (issuer {:?})",
                        resp.peer_cert_issuer_cn
                    ));
                }
                Ok(())
            };
            // Intercepted with the world's CA and answered: mitmdump without the addon
            // intercepts every name, and decides nothing by SNI.
            let intercepted = || {
                let req = Req::get(&listed, "/ready");
                let world_ca = [ca_pem.clone()];
                client
                    .try_send_trusting_within(
                        PROBE_TIMEOUT,
                        &world_ca,
                        Some(&listed),
                        probe.addr(),
                        req,
                    )
                    .map(|_| ())
            };
            let ready = || match kind {
                TargetKind::Python => passed_through(),
                // The Rust proxy decides by SNI as 0.6.0 does.
                TargetKind::Rust => passed_through(),
                TargetKind::PythonNoAddon => intercepted(),
            };
            match proxy.wait_ready(ready) {
                Ok(()) => break proxy,
                Err(StartError::Exited(why)) if tries < 3 => {
                    eprintln!("the proxy exited while starting ({why}); trying another port")
                }
                Err(StartError::Exited(why) | StartError::NotReady(why)) => {
                    panic!(
                        "{} did not get ready: {why}\n--- proxy.log ---\n{}",
                        kind_name(kind),
                        proxy.log_tail()
                    )
                }
            }
        };
        World {
            proxy,
            _probe: probe,
            kind,
            paths,
            ca_pem,
            upstream_ca,
            env,
            _dir: dir,
        }
    }

    /// Runs `body` against mitmdump without the addon and checks that it fails, on a
    /// panic message containing `expected`. This proves the test can catch a proxy that
    /// does not scan. Use it in an `#[ignore]`d twin of each test, named
    /// `<test>_fails_without_addon`, which CI runs with `cargo test -- --ignored`:
    ///
    /// ```text
    /// #[test]
    /// #[ignore = "no-addon proof: run with --ignored"]
    /// fn my_test_fails_without_addon() {
    ///     World::expect_fails_without_addon("the upstream got the key", my_test_body);
    /// }
    /// ```
    ///
    /// The same check by hand: `AIDLP_E2E_TARGET=python-no-addon cargo test --test <file>`
    /// must fail on that assertion.
    pub fn expect_fails_without_addon(expected: &str, body: impl FnOnce(TargetKind)) {
        // The twins prove something about the python targets only.
        if TargetKind::from_env() == TargetKind::Rust {
            crate::target::skip_expected("no-addon twins run on the python targets only");
            return;
        }
        let outcome =
            std::panic::catch_unwind(AssertUnwindSafe(|| body(TargetKind::PythonNoAddon)));
        let payload = match outcome {
            Ok(()) => panic!("the test passed against mitmdump without the ai-dlp addon: it cannot catch a proxy that does not scan"),
            Err(payload) => payload,
        };
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        assert!(
            message.contains(expected),
            "without the addon the test failed, but not on the expected check {expected:?}: {message}"
        );
        eprintln!("as expected, without the addon the test failed: {message}");
    }

    /// The proxy's process id.
    pub fn proxy_pid(&self) -> u32 {
        self.proxy.child.id()
    }

    /// Where the proxy listens (127.0.0.1).
    pub fn proxy_addr(&self) -> SocketAddr {
        self.proxy.addr
    }

    /// The environment the proxy runs with (every ai-dlp path inside the world). The
    /// command-line tools get the same, so they read nothing from the host's ai-dlp.
    pub fn env(&self) -> &[(String, String)] {
        &self.env
    }

    pub fn paths(&self) -> &WorldPaths {
        &self.paths
    }

    /// A client for this world's proxy, trusting the world's ai-dlp CA.
    pub fn client(&self) -> Client {
        Client::new(self.proxy.addr, vec![self.ca_pem.clone()])
    }

    /// The CA the fake upstreams' certificates come from (the proxy trusts it).
    pub fn upstream_ca(&self) -> &TestCa {
        &self.upstream_ca
    }

    /// The ai-dlp CA certificate, PEM.
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// The ai-dlp CA's common name: the issuer of every certificate the proxy makes.
    pub fn ca_cn(&self) -> String {
        let cert = certs_from_pem(&self.ca_pem)
            .into_iter()
            .next()
            .expect("a CA certificate");
        subject_cn(&cert).expect("the CA's common name")
    }

    pub fn kind(&self) -> TargetKind {
        self.kind
    }

    /// The lines of log/events.jsonl (none if it does not exist yet).
    pub fn events(&self) -> Vec<serde_json::Value> {
        let text = match fs::read_to_string(self.paths.log.join("events.jsonl")) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(e) => panic!("read events.jsonl: {e}"),
        };
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                serde_json::from_str(l)
                    .unwrap_or_else(|e| panic!("events.jsonl line is not JSON ({e}): {l}"))
            })
            .collect()
    }

    /// Rewrites secrets.txt with `values`. The proxy reloads it when its mtime changes,
    /// at its next request; the mtime is moved forward so that change is never missed.
    pub fn set_secrets(&self, values: &[String]) {
        let path = self.paths.etc.join("secrets.txt");
        let before = fs::metadata(&path).and_then(|m| m.modified()).ok();
        write_lines(&path, values);
        let mut when = SystemTime::now();
        if let Some(before) = before {
            when = when.max(before + Duration::from_millis(10));
        }
        fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(when))
            .expect("secrets.txt mtime");
    }

    /// The end of the proxy's own output (log/proxy.log), for failure messages.
    pub fn proxy_log(&self) -> String {
        self.proxy.log_tail()
    }
}

fn kind_name(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Python => "mitmdump with core/ai_dlp.py",
        TargetKind::PythonNoAddon => "mitmdump without the addon",
        TargetKind::Rust => "the Rust proxy",
    }
}

fn write_lines(path: &Path, lines: &[String]) {
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    fs::write(path, text).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

fn write_private(path: &Path, data: &[u8]) {
    let mut f = fs::File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    f.write_all(data).expect("write private file");
}

/// The proxy's environment: every ai-dlp path inside the world, nothing from the host.
fn proxy_env(root: &Path, paths: &WorldPaths, cfg: &WorldConfig) -> Vec<(String, String)> {
    let p = |path: &Path| path.display().to_string();
    let core = checkout().join("core");
    vec![
        ("AI_DLP_CONFIG_DIR".into(), p(&paths.etc)),
        ("AI_DLP_STATE_DIR".into(), p(&paths.state)),
        ("AI_DLP_LOG_DIR".into(), p(&paths.log)),
        ("AI_DLP_SECRETS".into(), p(&paths.etc.join("secrets.txt"))),
        (
            "AI_DLP_HARVESTED".into(),
            p(&paths.etc.join("harvested.txt")),
        ),
        ("AI_DLP_ALLOW".into(), p(&paths.etc.join("allow.txt"))),
        ("AI_DLP_OPTIONS".into(), p(&paths.etc.join("options.conf"))),
        ("AI_DLP_DOMAINS".into(), p(&paths.etc.join("domains.txt"))),
        ("AI_DLP_CA".into(), p(&paths.ca_pem)),
        ("AI_DLP_POLICY_DIR".into(), p(&paths.etc.join("policy"))),
        ("AI_DLP_EVENTS".into(), p(&paths.log.join("events.jsonl"))),
        ("AI_DLP_REQUESTS_DIR".into(), p(&paths.log.join("requests"))),
        ("AI_DLP_GITLEAKS".into(), p(&cfg.gitleaks)),
        (
            "AI_DLP_GITLEAKS_CONFIG".into(),
            p(&core.join("gitleaks.toml")),
        ),
        ("AI_DLP_KEEP_REQUESTS".into(), "50".into()),
        ("AI_DLP_REQUESTS_UID".into(), own_uid().to_string()),
        ("AI_DLP_SCAN_WORKERS".into(), "2".into()),
        // An empty folder: the host's compiled scan engine (/usr/lib/ai-dlp) is never loaded.
        // AIDLP_E2E_LIB_DIR names another folder instead: one holding a scan engine module
        // built for the Python that runs the proxy (run-unprivileged.sh's AIDLP_E2E_BUILD_SCAN=1).
        ("AI_DLP_LIB_DIR".into(), lib_dir(root)),
        // Nothing read from or written to the real home (mitmproxy's ~/.mitmproxy).
        ("HOME".into(), p(&root.join("home"))),
        ("PYTHONDONTWRITEBYTECODE".into(), "1".into()),
        // proxy.log is written as it happens (readiness reads it; failures show it).
        ("PYTHONUNBUFFERED".into(), "1".into()),
    ]
}

/// The proxy's AI_DLP_LIB_DIR: AIDLP_E2E_LIB_DIR when it is set and not empty, else the
/// world's own empty `lib` folder.
fn lib_dir(root: &Path) -> String {
    match std::env::var_os("AIDLP_E2E_LIB_DIR") {
        Some(dir) if !dir.is_empty() => {
            let dir = PathBuf::from(dir);
            assert!(
                dir.is_dir(),
                "AIDLP_E2E_LIB_DIR={}: not a folder",
                dir.display()
            );
            dir.display().to_string()
        }
        _ => root.join("lib").display().to_string(),
    }
}

fn own_uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

/// Signals every process in the group `pgid` (the proxy and what it started).
fn kill_group(pgid: u32, sig: i32) {
    // SAFETY: kill(2) with a negative pid signals a process group; no memory is involved.
    unsafe {
        libc::kill(-(pgid as i32), sig);
    }
}

/// Whether process `pid` exists (it may belong to another user).
fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    pid > 0
        && (unsafe { libc::kill(pid, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

/// Removes world folders left by test processes that are gone (killed before their
/// worlds were dropped: Ctrl-C, a timeout). They hold a CA key and a marker key. A proxy
/// still running for such a folder (one started before proxies died with their test
/// process) is killed first. Folders of live test processes, kept folders
/// (AIDLP_E2E_KEEP=1) and other users' folders are left alone. `World::start` calls it.
pub fn remove_stale_worlds() {
    let Ok(entries) = fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    let me = own_uid();
    for entry in entries.flatten() {
        let dir = entry.path();
        let named = entry
            .file_name()
            .to_string_lossy()
            .starts_with(WORLD_PREFIX);
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        use std::os::unix::fs::MetadataExt;
        if !named || !meta.is_dir() || meta.uid() != me || dir.join(KEPT).exists() {
            continue;
        }
        let pid_in = |file: &str| {
            fs::read_to_string(dir.join(file))
                .ok()
                .and_then(|t| t.trim().parse::<i32>().ok())
        };
        match pid_in(OWNER_PID) {
            Some(owner) if alive(owner) => continue,
            Some(_) => {}
            // Being set up right now (owner.pid is written first thing), or from before
            // owner.pid existed: only an old one is stale.
            None => {
                let old = meta
                    .modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_some_and(|age| age > Duration::from_secs(600));
                if !old {
                    continue;
                }
            }
        }
        if let Some(proxy) = pid_in(PROXY_PID) {
            let ours = fs::read(format!("/proc/{proxy}/cmdline"))
                .is_ok_and(|c| cmdline_names_confdir(&c, &dir.join("state")));
            if ours {
                // SAFETY: kill(2) on a pid just checked to be this folder's proxy.
                unsafe { libc::kill(proxy, libc::SIGKILL) };
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Whether a /proc/PID/cmdline names `state` as the proxy's confdir: mitmdump's
/// `--set confdir=<state>` or ai-dlp's `--confdir=<state>`. Used to find a world's proxy
/// (stale-world cleanup, tests/interrupt.rs).
pub fn cmdline_names_confdir(cmdline: &[u8], state: &Path) -> bool {
    let confdir = format!("confdir={}", state.display());
    let flag = format!("--{confdir}");
    cmdline
        .split(|b| *b == 0)
        .any(|arg| arg == confdir.as_bytes() || arg == flag.as_bytes())
}

/// The Rust proxy binary: `AIDLP_E2E_RUST_BIN`, an ai-dlp built with `--features
/// test-harness` (only that build has the CONNECT front-end and the extra upstream CA).
pub(crate) fn rust_bin() -> PathBuf {
    let bin = std::env::var_os("AIDLP_E2E_RUST_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            panic!(
                "AIDLP_E2E_TARGET=rust needs AIDLP_E2E_RUST_BIN: the absolute path of an ai-dlp \
                 built with `cargo build --features test-harness` in ai-dlp/"
            )
        });
    assert!(
        bin.is_absolute() && bin.is_file(),
        "AIDLP_E2E_RUST_BIN={}: not an absolute path to a file (build it with \
         `cargo build --features test-harness` in ai-dlp/)",
        bin.display()
    );
    assert!(
        is_harness_build(&bin),
        "AIDLP_E2E_RUST_BIN={}: not a test harness build (its `proxy --help` has no \
         --connect-listen; a packaged build also ignores AIDLP_TEST_ROOT, so the commands \
         would read the host's paths): build it with `cargo build --features test-harness`",
        bin.display()
    );
    bin
}

/// Whether `bin` is an ai-dlp built with `--features test-harness`: only that build lists
/// the CONNECT front-end in `proxy --help`. Asked once per binary and test process.
fn is_harness_build(bin: &Path) -> bool {
    static SEEN: OnceLock<std::sync::Mutex<Vec<(PathBuf, bool)>>> = OnceLock::new();
    let seen = SEEN.get_or_init(Default::default);
    let mut seen = seen.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, harness)) = seen.iter().find(|(b, _)| b == bin) {
        return *harness;
    }
    let harness = Command::new(bin)
        .args(["proxy", "--help"])
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|out| {
            out.status.success()
                && String::from_utf8_lossy(&out.stdout).contains("--connect-listen")
        });
    seen.push((bin.to_path_buf(), harness));
    harness
}

/// Spawns `cmd` from a thread that lives as long as the test process. The proxy is told
/// to die with its parent (PR_SET_PDEATHSIG), and Linux sends that signal when the
/// *thread* that forked it ends: from a test's own thread, the proxy would die when that
/// test's thread ends, even if its World was moved elsewhere and is still alive. From
/// this thread it dies only with the test process (Ctrl-C, a timeout, SIGKILL).
fn spawn_from_keeper_thread(cmd: Command) -> std::io::Result<Child> {
    type Job = (Command, mpsc::Sender<std::io::Result<Child>>);
    static KEEPER: OnceLock<mpsc::Sender<Job>> = OnceLock::new();
    let keeper = KEEPER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("e2e-proxy-parent".into())
            .spawn(move || {
                // Never ends: the sender lives in a static.
                for (mut cmd, reply) in rx {
                    let _ = reply.send(cmd.spawn());
                }
            })
            .expect("proxy parent thread");
        tx
    });
    let (tx, rx) = mpsc::channel();
    keeper.send((cmd, tx)).expect("proxy parent thread");
    rx.recv().expect("proxy parent thread")
}

/// Strips `AI_DLP_*` variables this test process inherited: the world sets its own.
fn without_inherited_ai_dlp_env(cmd: &mut Command) {
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("AI_DLP_") {
            cmd.env_remove(name);
        }
    }
}

enum StartError {
    /// The process ended (a port clash, a broken addon): worth another try.
    Exited(String),
    NotReady(String),
}

/// The proxy, in a process group of its own so its scan workers and gitleaks runs are
/// stopped with it.
struct ProxyProcess {
    child: Child,
    addr: SocketAddr,
    log: PathBuf,
    /// Where this process's output starts in proxy.log (earlier tries come before it).
    log_from: u64,
}

impl ProxyProcess {
    fn spawn(
        kind: TargetKind,
        root: &Path,
        paths: &WorldPaths,
        upstream_ca: &Path,
        env: &[(String, String)],
    ) -> ProxyProcess {
        let port = free_port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let log = paths.log.join("proxy.log");
        let out = fs::File::options()
            .create(true)
            .append(true)
            .open(&log)
            .expect("proxy.log");
        let log_from = out.metadata().map(|m| m.len()).unwrap_or(0);
        let mut cmd = match kind {
            TargetKind::Rust => {
                let mut cmd = Command::new(rust_bin());
                // `--confdir=` in one argument: `cmdline_names_confdir` finds it.
                cmd.arg("proxy")
                    .arg(format!("--confdir={}", paths.state.display()))
                    .arg(format!("--connect-listen={addr}"))
                    .arg(format!("--trust-upstream-ca={}", upstream_ca.display()))
                    // The worlds list real names: none is looked up.
                    .arg("--no-address-lookup");
                cmd
            }
            TargetKind::Python | TargetKind::PythonNoAddon => {
                let mitmdump =
                    which("mitmdump").expect("mitmdump not found on PATH (install mitmproxy 12)");
                let mut cmd = Command::new(mitmdump);
                cmd.args([
                    "--mode",
                    "regular",
                    "--listen-host",
                    "127.0.0.1",
                    "--listen-port",
                    &port.to_string(),
                ])
                .args(["--set", &format!("confdir={}", paths.state.display())])
                .args(["--set", "upstream_cert=false"])
                .args([
                    "--set",
                    &format!("ssl_verify_upstream_trusted_ca={}", upstream_ca.display()),
                ])
                .args(["--set", "flow_detail=0"]);
                if kind == TargetKind::Python {
                    cmd.arg("-s").arg(checkout().join("core/ai_dlp.py"));
                }
                cmd
            }
        };
        without_inherited_ai_dlp_env(&mut cmd);
        let parent = std::process::id() as libc::pid_t;
        // SAFETY: the closure runs between fork and exec and only makes async-signal-safe
        // system calls (prctl, getppid); it allocates nothing.
        unsafe {
            cmd.pre_exec(move || {
                // Killed the moment the test process dies, however it dies.
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // The test process died before prctl took effect: do not run orphaned.
                if libc::getppid() != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        cmd.envs(env.iter().cloned())
            .current_dir(root)
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("proxy.log"))
            .stderr(out)
            .process_group(0);
        let child = spawn_from_keeper_thread(cmd)
            .unwrap_or_else(|e| panic!("start {}: {e}", kind_name(kind)));
        ProxyProcess {
            child,
            addr,
            log,
            log_from,
        }
    }

    /// Waits until this process says it listens on its port (so the port is not some
    /// other world's proxy that took it first), the port accepts, and `probe` succeeds.
    fn wait_ready(&mut self, probe: impl Fn() -> Result<(), String>) -> Result<(), StartError> {
        let deadline = Instant::now() + START_TIMEOUT;
        let mut last = "the port never accepted a connection".to_string();
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Err(StartError::Exited(format!("it exited with {status}")));
            }
            if !self.says_listening() {
                last = format!("no \"listening at {}\" in proxy.log yet", self.addr);
            } else if TcpStream::connect_timeout(&self.addr, Duration::from_secs(1)).is_ok() {
                match probe() {
                    Ok(()) => return Ok(()),
                    Err(e) => last = format!("probe failed: {e}"),
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(StartError::NotReady(format!(
            "not ready after {START_TIMEOUT:?}; last: {last}"
        )))
    }

    /// mitmdump prints "HTTP(S) proxy listening at 127.0.0.1:PORT." once it has bound the
    /// port; the Rust proxy prints a line with "listening at 127.0.0.1:PORT" (on stderr).
    fn says_listening(&self) -> bool {
        let Ok(bytes) = fs::read(&self.log) else {
            return false;
        };
        let ours = String::from_utf8_lossy(bytes.get(self.log_from as usize..).unwrap_or_default());
        let needle = format!("listening at {}", self.addr);
        ours.match_indices(&needle)
            .any(|(at, _)| !ours[at + needle.len()..].starts_with(|c: char| c.is_ascii_digit()))
    }

    fn log_tail(&self) -> String {
        let text = fs::read_to_string(&self.log).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(60)..].join("\n")
    }
}

impl Drop for ProxyProcess {
    fn drop(&mut self) {
        let pgid = self.child.id();
        kill_group(pgid, libc::SIGTERM);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // Whatever is left of the group (scan workers, gitleaks), and the proxy if it hung.
        kill_group(pgid, libc::SIGKILL);
        let _ = self.child.wait();
    }
}

/// A port nobody listens on right now (the proxy binds it a moment later; a clash makes
/// it exit, and `World::start` tries another).
fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port()
}
