//! The full tier (tests/system.rs): ai-dlp installed from its package in a systemd container,
//! with the real nftables redirect (tests/e2e/container/run.sh sets it up).
//!
//! The tests run as root inside the container. Requests go out as the ordinary accounts
//! `alice` (who installed the package, so the proxy keeps request details and reveals for her
//! account only) and `bob`: [`SystemWorld::send`] runs the `e2e-helper` program under
//! `runuser`, so the socket the proxy looks up in /proc/net/tcp belongs to that account. The
//! app connects straight to the fake AI service at [`UPSTREAM`] (203.0.113.10:443, which
//! api.anthropic.com and example.org name in the container's /etc/hosts); the firewall
//! redirects the connection to the proxy, as it does for every app on a real machine.
//!
//! There is one proxy, at its fixed paths, for every test: tests run one at a time
//! (`--test-threads=1`), and [`SystemWorld::start`] puts the settings back as installed and
//! restarts the proxy with an empty event log, request store and learned list.

use crate::ca::{certs_from_pem, subject_cn, TestCa};
use crate::client::{Client, Req, Resp};
use crate::cmd::CmdOut;
use crate::target::TargetKind;
use crate::upstream::{FakeUpstream, Reply};
use hyper::header::{HeaderName, HeaderValue};
use hyper::{HeaderMap, Version};
use serde_json::{json, Value};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

/// The fake AI service's address: TEST-NET-3, not among the firewall's local exemptions.
pub const UPSTREAM_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
/// The fake AI service's IPv6 address (the Arch container only): documentation space.
pub const UPSTREAM6: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
    443,
);
/// The fake AI service: what the apps connect to (port 443, so the firewall redirects it).
pub const UPSTREAM: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(UPSTREAM_IP), 443);
/// A listed (inspected) name that resolves to `UPSTREAM` in the container.
pub const LISTED: &str = "api.anthropic.com";
/// An unlisted (passed through) name that resolves to `UPSTREAM` in the container.
pub const UNLISTED: &str = "example.org";
/// The unlisted site `ai-dlp test` opens; the Arch container names `UPSTREAM` for it too.
pub const PASSTHROUGH: &str = "example.com";
/// The account that installed the package (`SUDO_USER=alice`): AI_DLP_REQUESTS_UID.
pub const INSTALLER: &str = "alice";
/// Another ordinary account.
pub const OTHER: &str = "bob";

pub const ETC: &str = "/etc/ai-dlp";
pub const CA_PEM: &str = "/etc/ai-dlp/ca.pem";
pub const OPTIONS: &str = "/etc/ai-dlp/options.conf";
pub const SECRETS: &str = "/etc/ai-dlp/secrets.txt";
pub const ALLOW: &str = "/etc/ai-dlp/allow.txt";
pub const LEARNED: &str = "/var/lib/ai-dlp/learned.json";
pub const EVENTS: &str = "/var/log/ai-dlp/events.jsonl";
pub const REQUESTS_DIR: &str = "/var/log/ai-dlp/requests";
/// The proxy's unit.
pub const PROXY_UNIT: &str = "ai-dlp-proxy";
/// The firewall's unit (routing).
pub const FIREWALL_UNIT: &str = "ai-dlp-firewall";
/// Where the container keeps the fake service's CA (run.sh makes it with `e2e-helper make-ca`)
/// and the settings files as installed.
pub const E2E_DIR: &str = "/etc/aidlp-e2e";
/// The fake service's CA's common name. Without "ai-dlp" in it: `ai-dlp test` takes that for
/// the proxy's own CA.
pub const UPSTREAM_CA_CN: &str = "e2e upstream CA";

/// Where `e2e-helper serve` (the Arch container's `e2e-upstream.service`) writes each body.
pub const UPSTREAM_LOG: &str = "/run/e2e-upstream.log";

/// How long the proxy may take to be ready after a (re)start.
pub const READY_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one request may take.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// The PATH every command runs with (the container's own programs).
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Whether the full tier runs here (`AIDLP_E2E_SYSTEM=1`, set by run.sh in its container).
pub fn enabled() -> bool {
    std::env::var("AIDLP_E2E_SYSTEM").is_ok_and(|v| v == "1")
}

/// Whether nothing is to be scanned (`AIDLP_E2E_NO_SCAN=1`): every test must then fail.
pub fn no_scan() -> bool {
    std::env::var("AIDLP_E2E_NO_SCAN").is_ok_and(|v| v == "1")
}

/// Starts a full-tier test: on a target that cannot run yet, or outside the container
/// (`AIDLP_E2E_SYSTEM` unset), prints why and returns from the calling test. Otherwise
/// evaluates to a fresh [`SystemWorld`]:
///
/// ```text
/// let sw = aidlp_e2e::system_or_skip!();
/// ```
#[macro_export]
macro_rules! system_or_skip {
    () => {{
        let kind = $crate::target_or_skip!();
        match $crate::system::skip_reason(kind) {
            // Outside its container the full tier is expected to skip (it has its own CI
            // job); a no-addon run of it is not.
            Some(why) if !$crate::system::enabled() => {
                $crate::target::skip_expected(why);
                return;
            }
            Some(why) => {
                $crate::target::skip(why);
                return;
            }
            None => $crate::system::SystemWorld::start(kind),
        }
    }};
}

/// Whether this process runs inside a container: podman's /run/.containerenv, docker's
/// /.dockerenv, or the `container` variable systemd-style runtimes set.
pub fn in_container() -> bool {
    Path::new("/run/.containerenv").exists()
        || Path::new("/.dockerenv").exists()
        || std::env::var_os("container").is_some_and(|v| !v.is_empty())
}

/// Panics unless this process runs inside a container: the full tier restarts services,
/// rewrites /etc/ai-dlp and runs commands as root, which must never happen on a real machine.
fn require_container(what: &str) {
    assert!(
        in_container(),
        "refusing to {what}: not inside a container (no /run/.containerenv, no /.dockerenv, \
         no $container). The full tier changes the installed ai-dlp and runs commands as root; \
         run it only with tests/e2e/container/run.sh or run-arch.sh"
    );
}

/// Why a full-tier test does not run here, if it does not.
///
/// The rust target runs the same tests on the Rust version (run-arch.sh system-rust): the
/// unit's `ExecStart` is then `ai-dlp proxy`, and the proxy writes the same readiness line
/// ("ai-dlp <version> running", [`SystemWorld::wait_ready`]). A rust run on a machine whose
/// unit still runs mitmproxy is a setup error, and says so.
pub fn skip_reason(kind: TargetKind) -> Option<&'static str> {
    if !enabled() {
        return Some(
            "the full tier runs in its container: tests/e2e/container/run.sh or run-arch.sh",
        );
    }
    if kind == TargetKind::PythonNoAddon {
        return Some("the full tier runs the installed package: there is no no-addon variant");
    }
    if kind == TargetKind::Rust && installed_proxy_runs_mitmproxy() {
        return Some(
            "rust target: the installed proxy unit runs mitmproxy (0.6.0): use run-arch.sh \
             system-rust",
        );
    }
    None
}

/// Whether the installed proxy unit runs mitmproxy (0.6.0's package) rather than the Rust
/// `ai-dlp proxy`.
fn installed_proxy_runs_mitmproxy() -> bool {
    unit_property(PROXY_UNIT, "ExecStart").contains("mitmdump")
}

/// Makes the fake service's CA and saves it in `dir` (upstream-ca.pem, upstream-ca.key).
pub fn make_upstream_ca(dir: &Path) {
    let ca = TestCa::new(UPSTREAM_CA_CN);
    std::fs::write(dir.join("upstream-ca.pem"), ca.pem()).expect("upstream-ca.pem");
    let mut key = std::fs::File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dir.join("upstream-ca.key"))
        .expect("upstream-ca.key");
    key.write_all(ca.key_pem().as_bytes())
        .expect("upstream-ca.key");
}

use std::os::unix::fs::OpenOptionsExt;

/// The fake service's CA, as `make_upstream_ca` saved it in `E2E_DIR`.
pub(crate) fn load_upstream_ca() -> TestCa {
    let read = |name: &str| {
        std::fs::read_to_string(Path::new(E2E_DIR).join(name))
            .unwrap_or_else(|e| panic!("read {E2E_DIR}/{name} (made by e2e-helper make-ca): {e}"))
    };
    TestCa::load(
        UPSTREAM_CA_CN,
        &read("upstream-ca.pem"),
        &read("upstream-ca.key"),
    )
}

/// e2e-helper's `serve`: the fake AI service on `UPSTREAM` and `UPSTREAM6` until it is
/// killed. Each body it receives, cut off or not, is a line of `UPSTREAM_LOG` before its
/// answer goes out.
pub fn serve() -> ! {
    require_container("run the fake AI service");
    let ca = load_upstream_ca();
    let log = std::fs::File::options()
        .create(true)
        .append(true)
        .open(UPSTREAM_LOG)
        .unwrap_or_else(|e| panic!("{UPSTREAM_LOG}: {e}"));
    let _running = [UPSTREAM, UPSTREAM6].map(|addr| {
        FakeUpstream::start_logged(
            addr,
            &[LISTED, UNLISTED, PASSTHROUGH],
            &ca,
            Reply::Json(br#"{"ok":true}"#.to_vec()),
            log.try_clone().expect("the log"),
        )
    });
    loop {
        std::thread::park();
    }
}

/// Installs the real 0.6.0 in the Arch container (run-arch.sh), as alice would from a
/// checkout: its own install.sh, with its scan engine module already in place (built for
/// this Python by build-arch.sh; the installer would compile it for minutes each time).
/// Routing stays off. Returns what the installer printed.
pub fn install_060() -> String {
    let out = root_ok(&format!(
        "install -Dm644 /e2e/aidlp_scan060.abi3.so /usr/lib/ai-dlp/aidlp_scan.abi3.so \\
         && SUDO_USER={INSTALLER} AI_DLP_NO_PACMAN=1 /src060/linux/install.sh 2>&1"
    ));
    wait_ready(READY_TIMEOUT);
    out
}

/// e2e-helper's `probe`: what comes of a TCP connection, or of a UDP datagram, to `address`.
pub fn run_probe(protocol: &str, address: &str) -> String {
    use std::io::ErrorKind;
    const PATIENCE: Duration = Duration::from_secs(3);
    let to: SocketAddr = address.parse().expect("an address and port");
    let udp = || {
        let any: SocketAddr = match to {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let socket = std::net::UdpSocket::bind(any)?;
        socket.set_read_timeout(Some(PATIENCE))?;
        socket.connect(to)?;
        socket.send(b"probe")?;
        socket.recv(&mut [0; 16])
    };
    let result = match protocol {
        "tcp" => std::net::TcpStream::connect_timeout(&to, PATIENCE).map(|_| 0),
        _ => udp(),
    };
    match result.map_err(|e| e.kind()) {
        Ok(_) => "ok".into(),
        // EPERM: the firewall refused this machine's own datagram as it was sent.
        Err(ErrorKind::ConnectionRefused | ErrorKind::PermissionDenied) => "refused".into(),
        Err(ErrorKind::ConnectionReset) => "reset".into(),
        Err(ErrorKind::TimedOut | ErrorKind::WouldBlock) => "timeout".into(),
        Err(other) => format!("{other:?}"),
    }
}

// ---- the request a test hands to e2e-helper, and the answer ----

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|e| format!("hex: {e}")))
        .collect()
}

fn version_name(v: Version) -> &'static str {
    if v == Version::HTTP_2 {
        "2"
    } else {
        "1.1"
    }
}

fn version_from(name: &str) -> Version {
    if name == "2" {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    }
}

/// The job e2e-helper's `send` reads on stdin: `req` to `to` with TLS name `sni`, trusting
/// `roots`, connecting straight to `to` (the firewall redirects it).
pub fn job_json(
    roots: &[String],
    sni: &str,
    to: SocketAddr,
    req: &Req,
    timeout: Duration,
) -> String {
    json!({
        "roots": roots,
        "sni": sni,
        "to": to.to_string(),
        "timeout_ms": timeout.as_millis() as u64,
        "req": {
            "method": req.method,
            "path": req.path,
            "headers": req.headers,
            "body": hex(&req.body),
            "version": version_name(req.version),
            "split_at": req.split_at,
        },
    })
    .to_string()
}

/// e2e-helper's `send`: runs a job (`job_json`) and returns the answer as JSON
/// (`{"ok": {...}}` or `{"err": "..."}`).
pub fn run_job(job: &str) -> String {
    match run_job_inner(job) {
        Ok(resp) => json!({"ok": {
            "status": resp.status,
            "headers": resp.headers.iter()
                .map(|(k, v)| [k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()])
                .collect::<Vec<_>>(),
            "body": hex(&resp.body),
            "issuer": resp.peer_cert_issuer_cn,
            "version": version_name(resp.version),
            "frames": resp.body_frames.iter().map(|(t, n)| [t.as_millis() as u64, *n as u64]).collect::<Vec<_>>(),
            "local_port": resp.local_port,
        }}),
        Err(e) => json!({ "err": e }),
    }
    .to_string()
}

fn run_job_inner(job: &str) -> Result<Resp, String> {
    let job: Value = serde_json::from_str(job).map_err(|e| format!("job: {e}"))?;
    let strs = |v: &Value| -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let roots = strs(&job["roots"]);
    let sni = job["sni"].as_str().ok_or("job: sni")?.to_string();
    let to: SocketAddr = job["to"]
        .as_str()
        .ok_or("job: to")?
        .parse()
        .map_err(|e| format!("job: to: {e}"))?;
    let timeout = Duration::from_millis(job["timeout_ms"].as_u64().unwrap_or(30_000));
    let r = &job["req"];
    let headers = r["headers"]
        .as_array()
        .ok_or("job: headers")?
        .iter()
        .map(|pair| {
            let p = strs(pair);
            (p[0].clone(), p[1].clone())
        })
        .collect();
    let req = Req {
        method: r["method"].as_str().ok_or("job: method")?.to_string(),
        path: r["path"].as_str().ok_or("job: path")?.to_string(),
        headers,
        body: unhex(r["body"].as_str().ok_or("job: body")?)?,
        version: version_from(r["version"].as_str().unwrap_or("1.1")),
        split_at: r["split_at"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|n| n.as_u64().map(|n| n as usize))
                    .collect()
            })
            .unwrap_or_default(),
    };
    Client::direct(roots.clone()).try_send_trusting_within(timeout, &roots, Some(&sni), to, req)
}

/// The answer `run_job` printed, back as a `Resp` (or the error).
pub fn parse_answer(out: &str) -> Result<Resp, String> {
    let v: Value = serde_json::from_str(out.trim())
        .map_err(|e| format!("e2e-helper printed no answer ({e}): {out:?}"))?;
    if let Some(e) = v["err"].as_str() {
        return Err(e.to_string());
    }
    let ok = &v["ok"];
    let mut headers = HeaderMap::new();
    for pair in ok["headers"].as_array().into_iter().flatten() {
        let (Some(k), Some(val)) = (pair[0].as_str(), pair[1].as_str()) else {
            continue;
        };
        if let (Ok(k), Ok(val)) = (HeaderName::try_from(k), HeaderValue::try_from(val)) {
            headers.append(k, val);
        }
    }
    Ok(Resp {
        status: ok["status"].as_u64().ok_or("answer: status")? as u16,
        headers,
        body: unhex(ok["body"].as_str().ok_or("answer: body")?)?,
        peer_cert_issuer_cn: ok["issuer"].as_str().unwrap_or_default().to_string(),
        version: version_from(ok["version"].as_str().unwrap_or("1.1")),
        body_frames: ok["frames"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| {
                (
                    Duration::from_millis(f[0].as_u64().unwrap_or(0)),
                    f[1].as_u64().unwrap_or(0) as usize,
                )
            })
            .collect(),
        local_port: ok["local_port"].as_u64().unwrap_or(0) as u16,
    })
}

// ---- the world ----

/// The helper program, as the tests run it for other accounts.
pub fn helper() -> PathBuf {
    std::env::var_os("AIDLP_E2E_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/e2e/e2e-helper"))
}

/// Starts sending `req` to `UPSTREAM` with TLS name `sni`, as `user`, trusting `roots` only.
pub fn spawn_send_as(helper: &Path, user: &str, roots: &[String], sni: &str, req: &Req) -> Pending {
    let job = job_json(roots, sni, UPSTREAM, req, SEND_TIMEOUT);
    spawn_job(helper, &["runuser", "-u", user, "--"], &job)
}

/// Starts `helper send` with `job` ([`job_json`]), through the command `prefix`.
pub fn spawn_job(helper: &Path, prefix: &[&str], job: &str) -> Pending {
    let mut child = Command::new(prefix[0])
        .args(&prefix[1..])
        .arg(helper)
        .arg("send")
        .env_clear()
        .env("PATH", PATH)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{prefix:?} e2e-helper: {e}"));
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(job.as_bytes())
        .expect("send the job to e2e-helper");
    Pending { child }
}

/// Runs `ai-dlp <args>` as `user` (None: root); see [`SystemWorld::ai_dlp`].
pub fn ai_dlp(user: Option<&str>, args: &[&str], stdin: &str) -> CmdOut {
    let mut cmd = match user {
        Some(user) => {
            let mut c = Command::new("runuser");
            c.args(["-u", user, "--", "env", "-i"])
                .arg(format!("HOME=/home/{user}"))
                .arg(format!("USER={user}"));
            c
        }
        None => {
            let mut c = Command::new("env");
            c.args(["-i", "HOME=/root", "USER=root"]);
            c
        }
    };
    cmd.args([&format!("PATH={PATH}"), "LANG=C.UTF-8", "TZ=UTC", "ai-dlp"])
        .args(args);
    run(cmd, stdin)
}

/// The installed ai-dlp in this container, put back as installed for one test.
pub struct SystemWorld {
    kind: TargetKind,
    upstream_ca: TestCa,
    ca_pem: String,
    helper: PathBuf,
}

/// A request sent in the background by [`SystemWorld::spawn_send`].
pub struct Pending {
    child: Child,
}

impl Pending {
    /// Waits for the request to end.
    pub fn wait(self) -> Result<Resp, String> {
        let out = self.child.wait_with_output().expect("e2e-helper output");
        parse_answer(&String::from_utf8_lossy(&out.stdout)).map_err(|e| {
            format!(
                "{e} (stderr: {})",
                String::from_utf8_lossy(&out.stderr).trim()
            )
        })
    }
}

impl SystemWorld {
    /// Puts the settings back as installed (options, secrets, allow list), empties the event
    /// log, the request store and the learned values, restarts the proxy with routing on, and
    /// waits until it is ready.
    pub fn start(kind: TargetKind) -> SystemWorld {
        assert!(
            enabled(),
            "SystemWorld runs only in the full tier's container"
        );
        require_container("set up the full tier");
        let dir = Path::new(E2E_DIR);
        let upstream_ca = load_upstream_ca();
        // The settings as the package installed them: saved the first time, restored after.
        for file in [OPTIONS, SECRETS, ALLOW] {
            let saved = dir.join(format!("installed-{}", base(file)));
            if !saved.exists() {
                std::fs::copy(file, &saved).unwrap_or_else(|e| panic!("save {file}: {e}"));
            }
        }
        root(&format!("systemctl stop {PROXY_UNIT}"));
        for file in [OPTIONS, SECRETS, ALLOW] {
            let saved = std::fs::read(dir.join(format!("installed-{}", base(file)))).unwrap();
            // Written in place: the owner and mode stay the package's.
            std::fs::write(file, saved).unwrap_or_else(|e| panic!("restore {file}: {e}"));
        }
        root(&format!(
            "rm -f {LEARNED} {REQUESTS_DIR}/*.json && : > {EVENTS} && chown ai-dlp:ai-dlp {EVENTS}"
        ));
        // reset-failed clears systemd's start rate limit (5 starts in 10 s by default): tests
        // that fail fast restart the proxy more often than that.
        root(&format!(
            "systemctl reset-failed {PROXY_UNIT}; systemctl start {PROXY_UNIT} && systemctl start {FIREWALL_UNIT}"
        ));
        let sw = SystemWorld {
            kind,
            upstream_ca,
            ca_pem: std::fs::read_to_string(CA_PEM).expect("the ai-dlp CA"),
            helper: helper(),
        };
        sw.wait_ready(READY_TIMEOUT);
        // The proof that the tests can fail: nothing is scanned any more. (The python target's
        // is run.sh's, which patches the addon.)
        if no_scan() && kind == TargetKind::Rust {
            root_ok(&format!("systemctl stop {FIREWALL_UNIT}"));
        }
        sw
    }

    pub fn kind(&self) -> TargetKind {
        self.kind
    }

    /// The fake service's CA.
    pub fn upstream_ca(&self) -> &TestCa {
        &self.upstream_ca
    }

    /// The ai-dlp CA's common name: the issuer of every certificate the proxy makes.
    pub fn ca_cn(&self) -> String {
        let cert = certs_from_pem(&self.ca_pem)
            .into_iter()
            .next()
            .expect("a CA certificate");
        subject_cn(&cert).expect("the CA's common name")
    }

    /// The fake AI service on `UPSTREAM`, answering for `LISTED` and `UNLISTED`.
    pub fn upstream(&self, reply: Reply) -> FakeUpstream {
        FakeUpstream::start_at(UPSTREAM, &[LISTED, UNLISTED], &self.upstream_ca, reply)
    }

    /// Sends `req` to `UPSTREAM` with TLS name `sni`, as the account `user`, trusting the
    /// ai-dlp CA and the fake service's CA (`Resp::peer_cert_issuer_cn` tells which answered).
    pub fn send(&self, user: &str, sni: &str, req: Req) -> Result<Resp, String> {
        self.spawn_send(user, sni, req).wait()
    }

    /// Like `send`, but panics on an error.
    pub fn send_ok(&self, user: &str, sni: &str, req: Req) -> Resp {
        self.send(user, sni, req)
            .unwrap_or_else(|e| panic!("request as {user} to {sni} failed: {e}"))
    }

    /// Starts `send` in the background.
    pub fn spawn_send(&self, user: &str, sni: &str, req: Req) -> Pending {
        let roots = [self.ca_pem.clone(), self.upstream_ca.pem()];
        spawn_send_as(&self.helper, user, &roots, sni, &req)
    }

    /// Runs `ai-dlp <args>` with `stdin` as its input, as `user` (None: root, as `podman
    /// exec` is: `ai-dlp` elevates with pkexec, which lets root through without asking).
    pub fn ai_dlp(&self, user: Option<&str>, args: &[&str], stdin: &str) -> CmdOut {
        ai_dlp(user, args, stdin)
    }

    /// Whether `user` can read the file at `path`.
    pub fn can_read(&self, user: &str, path: &str) -> bool {
        let mut cmd = Command::new("runuser");
        cmd.args(["-u", user, "--", "cat", path])
            .env_clear()
            .env("PATH", PATH);
        run(cmd, "").code == 0
    }

    /// The lines of the event log (emptied when the test started).
    pub fn events(&self) -> Vec<Value> {
        let text = std::fs::read_to_string(EVENTS).unwrap_or_default();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                serde_json::from_str(l)
                    .unwrap_or_else(|e| panic!("events.jsonl line is not JSON ({e}): {l}"))
            })
            .collect()
    }

    /// The stored requests, oldest first: (file name, record).
    pub fn stored_requests(&self) -> Vec<(String, Value)> {
        let mut names: Vec<String> = match std::fs::read_dir(REQUESTS_DIR) {
            Ok(rd) => rd
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => panic!("read {REQUESTS_DIR}: {e}"),
        };
        names.sort();
        names
            .into_iter()
            .map(|n| {
                let text = std::fs::read_to_string(Path::new(REQUESTS_DIR).join(&n))
                    .unwrap_or_else(|e| panic!("read {n}: {e}"));
                let v =
                    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{n} is not JSON ({e})"));
                (n, v)
            })
            .collect()
    }

    /// Rewrites secrets.txt (in place: owner and mode stay) and moves its mtime forward, so
    /// the proxy reloads it at its next request.
    pub fn set_secrets(&self, values: &[String]) {
        let before = std::fs::metadata(SECRETS).and_then(|m| m.modified()).ok();
        let mut text = values.join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        std::fs::write(SECRETS, text).expect("write secrets.txt");
        let mut when = SystemTime::now();
        if let Some(before) = before {
            when = when.max(before + Duration::from_millis(10));
        }
        std::fs::File::options()
            .write(true)
            .open(SECRETS)
            .and_then(|f| f.set_modified(when))
            .expect("secrets.txt mtime");
    }

    /// The proxy's main process id (0 when it is not running).
    pub fn proxy_pid(&self) -> u32 {
        unit_property(PROXY_UNIT, "MainPID").parse().unwrap_or(0)
    }

    /// How often systemd restarted the proxy since it was last started by hand.
    pub fn proxy_restarts(&self) -> u32 {
        unit_property(PROXY_UNIT, "NRestarts").parse().unwrap_or(0)
    }

    /// Whether a unit is active.
    pub fn unit_active(&self, unit: &str) -> bool {
        unit_active(unit)
    }

    /// A journal cursor: `journal_since` returns what the proxy logged after it.
    pub fn journal_cursor(&self) -> String {
        let out = root(&format!(
            "journalctl -u {PROXY_UNIT} -n 1 --show-cursor -o cat --no-pager"
        ));
        out.stdout
            .lines()
            .find_map(|l| l.strip_prefix("-- cursor: "))
            .unwrap_or_default()
            .to_string()
    }

    /// The proxy's journal lines (message text) after `cursor`.
    pub fn journal_since(&self, cursor: &str) -> String {
        let args = if cursor.is_empty() {
            String::new()
        } else {
            format!("--after-cursor='{cursor}'")
        };
        root(&format!(
            "journalctl -u {PROXY_UNIT} {args} -o cat --no-pager"
        ))
        .stdout
    }

    /// See [`wait_ready`].
    pub fn wait_ready(&self, within: Duration) {
        wait_ready(within)
    }
}

/// Waits until the proxy runs, listens on 127.0.0.1:18443 and has logged that it is
/// running, in its current run: 0.6.0's addon logs "[time] ai-dlp 0.6.0 running", and
/// the Rust proxy "ai-dlp 0.6.0 running" once its listeners are bound (proxy/src/lib.rs).
pub fn wait_ready(within: Duration) {
    let end = Instant::now() + within;
    let mut last = String::new();
    while Instant::now() < end {
        let id = unit_property(PROXY_UNIT, "InvocationID");
        if !unit_active(PROXY_UNIT) || id.is_empty() {
            last = "the proxy is not active".into();
        } else if !listening(18443) {
            last = "nothing listens on 127.0.0.1:18443".into();
        } else {
            let log = root(&format!(
                "journalctl _SYSTEMD_INVOCATION_ID={id} -o cat --no-pager"
            ))
            .stdout;
            if log
                .lines()
                .any(|l| l.contains("ai-dlp ") && l.ends_with(" running"))
            {
                return;
            }
            last = "no \"ai-dlp ... running\" line in this run's log yet".into();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!(
        "the proxy was not ready within {within:?}: {last}\n{}",
        root(&format!(
            "journalctl -u {PROXY_UNIT} -n 40 -o cat --no-pager"
        ))
        .stdout
    );
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Runs a shell command as root (this process) and returns what it printed. Panics if it
/// cannot be started; the exit code is the caller's affair.
pub fn root(script: &str) -> CmdOut {
    require_container("run a root command");
    let mut cmd = Command::new("bash");
    cmd.args(["-c", script]).env("PATH", PATH);
    run(cmd, "")
}

/// Like `root`, and panics when the command fails.
pub fn root_ok(script: &str) -> String {
    let out = root(script);
    assert_eq!(
        out.code, 0,
        "`{script}` failed: {}{}",
        out.stdout, out.stderr
    );
    out.stdout
}

fn run(mut cmd: Command, stdin: &str) -> CmdOut {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("run {cmd:?}: {e}"));
    let mut input = child.stdin.take().expect("stdin");
    let data = stdin.as_bytes().to_vec();
    let writer = std::thread::spawn(move || {
        let _ = input.write_all(&data);
    });
    let out = child.wait_with_output().expect("command output");
    let _ = writer.join();
    CmdOut {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Whether a unit is active.
pub fn unit_active(unit: &str) -> bool {
    unit_property(unit, "ActiveState") == "active"
}

/// One property of a unit, as `systemctl show` prints it.
pub fn unit_property(unit: &str, name: &str) -> String {
    root(&format!("systemctl show -p {name} --value {unit}"))
        .stdout
        .trim()
        .to_string()
}

/// Whether something listens on 127.0.0.1:`port` (from /proc/net/tcp: 0A = listening).
fn listening(port: u16) -> bool {
    let want = format!("0100007F:{port:04X}");
    std::fs::read_to_string("/proc/net/tcp")
        .unwrap_or_default()
        .lines()
        .skip(1)
        .any(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            cols.len() > 3 && cols[1] == want && cols[3] == "0A"
        })
}

/// Polls `f` every 100 ms until it returns a value; panics naming `what` after `within`.
pub fn wait_for<T>(what: &str, within: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + within;
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_and_answer_round_trip() {
        let req = Req::post_json(LISTED, "/v1/messages", b"{\"a\":1}".to_vec())
            .with_header("authorization", "Bearer x")
            .with_version(Version::HTTP_2);
        let job: Value = serde_json::from_str(&job_json(
            &["pem".into()],
            LISTED,
            UPSTREAM,
            &req,
            Duration::from_secs(3),
        ))
        .unwrap();
        assert_eq!(job["to"], "203.0.113.10:443");
        assert_eq!(job["req"]["version"], "2");
        assert_eq!(
            unhex(job["req"]["body"].as_str().unwrap()).unwrap(),
            req.body
        );
        let answer = json!({"ok": {"status": 200, "headers": [["content-type", "text/plain"]],
            "body": hex(b"hi"), "issuer": "x", "version": "1.1", "frames": [[5, 2]], "local_port": 4242}});
        let resp = parse_answer(&answer.to_string()).unwrap();
        assert_eq!(
            (resp.status, resp.body.as_slice(), resp.local_port),
            (200, &b"hi"[..], 4242)
        );
        assert_eq!(resp.headers["content-type"], "text/plain");
        assert_eq!(parse_answer(r#"{"err":"refused"}"#).unwrap_err(), "refused");
    }

    #[test]
    fn root_commands_refuse_to_run_outside_a_container() {
        if in_container() {
            return; // (the unit tests run inside one: nothing to check here)
        }
        let refused = std::panic::catch_unwind(|| root("true")).expect_err("root() ran");
        let message = refused
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(message.contains("not inside a container"), "{message}");
    }

    #[test]
    fn upstream_ca_survives_save_and_load() {
        let ca = TestCa::new(UPSTREAM_CA_CN);
        let loaded = TestCa::load(UPSTREAM_CA_CN, &ca.pem(), &ca.key_pem());
        assert_eq!(loaded.pem(), ca.pem());
        let (chain, _) = loaded.leaf(&[LISTED]);
        assert_eq!(
            crate::ca::issuer_cn(&chain[0]).as_deref(),
            Some(UPSTREAM_CA_CN)
        );
    }
}
