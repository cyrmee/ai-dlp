//! The transparent listeners, as far as they can be tested without root: the loop guard (a
//! direct connection to a listener), the fallback when `SO_ORIGINAL_DST` has nothing to
//! report, the connection cap, and the listeners binding to the configured addresses. The
//! redirect itself (nftables) is the full tier's (phase 5).

mod common;

use proxy::{Config, Listeners};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The tests that run a proxy in this process run one at a time: the connection count
/// (`proxy::stats::open_connections`) is process-wide, so another test's connections would
/// show in the cap test's.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A scratch folder of the test's own, removed when it ends (R-3.15).
fn scratch(what: &str) -> common::Scratch {
    common::Scratch::new_in(&format!("transparent-{what}"), env!("CARGO_TARGET_TMPDIR"))
}

/// An address for a listener the proxy binds itself (`Listeners`, as the packaged unit
/// configures it): a free port on a loopback address of this process's own, 127.X.Y.Z with
/// X from a counter and Y.Z from the process id. The other tests (and other copies of this
/// suite) listen on 127.0.0.1 or their own such address, so none can take the port between
/// this choice and the proxy's bind, and a probe that connects reached this proxy (R-3.16).
/// Limit, left as is: Y.Z holds only the id's low 16 bits, so two test processes whose ids
/// are equal modulo 65536 share the addresses (and would also need the same free port to
/// collide); X in 100..=199 stays apart from `common::dead_addr`'s 200..=255.
fn free_addr() -> SocketAddr {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    assert!(n < 100, "more listeners than addresses");
    let pid = std::process::id();
    let ip = Ipv4Addr::new(127, 100 + n as u8, (pid >> 8) as u8, pid as u8);
    TcpListener::bind((ip, 0)).unwrap().local_addr().unwrap()
}

/// An empty domains.txt in `dir`: the proxy looks up the names it lists (the built-in ones
/// when there is no such file), and a packaged build has no flag against that. No test here
/// needs a listed name.
fn list_no_domain(dir: &Path) {
    std::fs::write(dir.join("domains.txt"), "").unwrap();
}

/// Settings that read nothing from the machine: a scratch confdir, `max` as the cap.
fn config(dir: &Path, max: Option<usize>) -> Config {
    list_no_domain(dir);
    let dir = dir.to_path_buf();
    let max = max.map(|m| m.to_string());
    let vars = common::vars(&dir, &[("AI_DLP_MAX_CONNECTIONS", max)]);
    Config::from_vars(dir, vars).unwrap()
}

/// Starts the proxy in this process on `listeners` and waits until they answer.
fn start(config: Config, listeners: Listeners, ready: &[SocketAddr]) {
    std::thread::spawn(move || {
        let _ = proxy::run_blocking(config, listeners);
    });
    let until = Instant::now() + Duration::from_secs(5);
    for addr in ready {
        while TcpStream::connect(addr).is_err() {
            assert!(Instant::now() < until, "{addr} is not listening");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[cfg(feature = "test-harness")]
fn wait_for_open(want: usize, within: Duration) {
    let until = Instant::now() + within;
    while proxy::stats::open_connections() != want {
        assert!(
            Instant::now() < until,
            "open connections: {} (want {want})",
            proxy::stats::open_connections()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Whether the peer closes the connection within `within`: Ok(true) on EOF or a reset.
fn closed_within(conn: &mut TcpStream, within: Duration) -> bool {
    conn.set_read_timeout(Some(within)).unwrap();
    let mut buf = [0u8; 64];
    match conn.read(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

/// `ai-dlp` built as a package is (no features), in a target folder of its own.
fn packaged_binary() -> PathBuf {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ai-dlp-packaged");
    let status = Command::new(env!("CARGO"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../ai-dlp"))
        .args(["build", "--locked", "--target-dir"])
        .arg(&target)
        .status()
        .expect("run cargo build in ai-dlp/");
    assert!(status.success(), "cargo build in ai-dlp/ failed: {status}");
    target.join("debug/ai-dlp")
}

/// A running `ai-dlp proxy`, killed when dropped.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A TLS record holding a ClientHello that names `sni`.
fn client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut entry = vec![0u8];
    entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
    entry.extend_from_slice(name);
    let mut list = (entry.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entry);
    let mut exts = vec![0x00, 0x00];
    exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
    exts.extend_from_slice(&list);
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02, 0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut msg = vec![0x01];
    msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    let mut out = vec![0x16, 0x03, 0x01];
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(&msg);
    out
}

/// Starts `ai-dlp proxy --listen=<free port>` (the packaged build, as the unit runs it) in
/// `dir`, with `extra_env`, and waits until it listens. Its stderr is `dir/proxy.log`.
fn spawn_daemon(dir: &Path, extra_env: &[(&str, &str)], wrap: &[&str]) -> (Daemon, SocketAddr) {
    list_no_domain(dir);
    spawn_daemon_as_listed(dir, extra_env, wrap)
}

/// [`spawn_daemon`] with the domains.txt that is in `dir`.
fn spawn_daemon_as_listed(
    dir: &Path,
    extra_env: &[(&str, &str)],
    wrap: &[&str],
) -> (Daemon, SocketAddr) {
    let log = std::fs::File::create(dir.join("proxy.log")).unwrap();
    let bin = packaged_binary();
    let mut cmd = match wrap.split_first() {
        Some((first, rest)) => {
            let mut c = common::command(first, dir, extra_env);
            c.args(rest).arg(&bin);
            c
        }
        None => common::command(&bin, dir, extra_env),
    };
    cmd.arg("proxy")
        .arg(format!("--confdir={}", dir.display()))
        // Port 0: the address is the one its listening line names (R-3.16).
        .arg("--listen=127.0.0.1:0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log);
    let mut daemon = Daemon(cmd.spawn().expect("run ai-dlp proxy"));
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(dir.join("proxy.log")).unwrap_or_default();
        let listening = text.lines().find_map(|l| {
            l.strip_prefix("ai-dlp: transparent proxy listening at ")
                .and_then(|a| a.trim().parse::<SocketAddr>().ok())
        });
        if let Some(addr) = listening {
            assert!(
                daemon.0.try_wait().unwrap().is_none(),
                "the daemon exited: {text}"
            );
            return (daemon, addr);
        }
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "the daemon exited at start: {text}"
        );
        assert!(
            Instant::now() < until,
            "the daemon is not listening: {text}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn log_lines(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("proxy.log"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

/// What each kind of first bytes does when sent straight at a listener: the connection is
/// closed by the loop guard, with its log line, once, and the proxy makes no upstream
/// connection (no passthrough line, no second refusal from a loop).
#[test]
fn direct_connection_to_listener_is_refused_not_looped() {
    for (what, payload) in [
        ("tls", client_hello("example.org")),
        ("raw", b"\x01\x02\x03 no newline, not http".to_vec()),
    ] {
        let dir = scratch(&format!("direct-{what}"));
        let (_daemon, addr) = spawn_daemon(&dir, &[], &[]);
        let mut conn = TcpStream::connect(addr).unwrap();
        let client = conn.local_addr().unwrap();
        conn.write_all(&payload).unwrap();
        assert!(
            closed_within(&mut conn, Duration::from_secs(5)),
            "{what}: the connection to the listener itself was not closed"
        );
        // Give a loop (the same connection coming back) time to show itself.
        std::thread::sleep(Duration::from_millis(500));
        let lines = log_lines(&dir);
        let guard: Vec<_> = lines
            .iter()
            .filter(|l| l.starts_with("ai-dlp: refusing a connection from"))
            .collect();
        let want = format!(
            "ai-dlp: refusing a connection from {client} to {addr}: it is the proxy's own listener"
        );
        assert!(
            guard.len() == 1 && guard[0].starts_with(&want),
            "{what}: want one `{want}`, log:\n{}",
            lines.join("\n")
        );
        assert!(
            !lines.iter().any(|l| l.contains("cannot pass a connection")
                || l.contains("refusing a connection to")),
            "{what}: the proxy tried an upstream connection:\n{}",
            lines.join("\n")
        );
    }
}

/// A `getaddrinfo` that writes the name it is asked for to the file `LOOKUP_LOG` names, one
/// per line, and finds nothing: with it preloaded, no lookup leaves the process.
const LOGGING_GETADDRINFO: &str = r#"
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                struct addrinfo **res) {
    char line[512];
    int n = snprintf(line, sizeof line, "%s\n", node ? node : "(none)");
    int fd = open(getenv("LOOKUP_LOG"), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (n < 0 || n >= (int)sizeof line || fd < 0 || write(fd, line, n) != n)
        abort();
    close(fd);
    return EAI_NONAME;
}
"#;

/// The packaged proxy looks up the domains it lists as it starts (0.6.0's `running`), each
/// with its `api.` and `www.` forms. Every other test turns the lookups off or lists no
/// domain, so only this one fails when the loop is not started. If the preload did not work,
/// a name server could be asked for these names, of the reserved `.invalid`, and for nothing
/// else: the empty `LOCALDOMAIN` keeps glibc from trying them under resolv.conf's search
/// domains.
#[test]
fn packaged_proxy_looks_up_the_listed_domains() {
    let dir = scratch("lookup");
    let (source, library) = (dir.join("lookup.c"), dir.join("lookup.so"));
    std::fs::write(&source, LOGGING_GETADDRINFO).unwrap();
    let built = common::command("cc", &dir, &[])
        .args(["-shared", "-fPIC", "-o"])
        .args([&library, &source])
        .status()
        .expect("this test needs a C compiler (cc)");
    assert!(built.success(), "cc failed: {built}");
    std::fs::write(dir.join("domains.txt"), "lookup.invalid\n").unwrap();
    let names = dir.join("names");
    let (_daemon, _addr) = spawn_daemon_as_listed(
        &dir,
        &[
            ("LD_PRELOAD", library.to_str().unwrap()),
            ("LOOKUP_LOG", names.to_str().unwrap()),
            ("LOCALDOMAIN", ""),
        ],
        &[],
    );
    let want = ["api.lookup.invalid", "lookup.invalid", "www.lookup.invalid"];
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let text = std::fs::read_to_string(&names).unwrap_or_default();
        let mut asked: Vec<&str> = text.lines().collect();
        asked.sort_unstable();
        if asked == want {
            break;
        }
        assert!(
            Instant::now() < until,
            "asked for {asked:?}, log:\n{}",
            log_lines(&dir).join("\n")
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// R-2.23: a hard open-file limit too low for the cap lowers the cap, with one log line.
/// Each connection counts 3 descriptors, and the idle upstream pool its maximum, 8192
/// (final review 17).
#[test]
fn low_open_file_limit_lowers_the_cap() {
    let dir = scratch("nofile");
    // `prlimit` runs the daemon with a soft and hard limit of 9000:
    // (9000 - 64 - 8192) / 3 = 248.
    let (_daemon, _addr) = spawn_daemon(
        &dir,
        &[("AI_DLP_MAX_CONNECTIONS", "4096")],
        &["prlimit", "--nofile=9000:9000"],
    );
    let lines = log_lines(&dir);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("open-file limit 9000")
                && l.contains("connection cap is 248, not 4096")),
        "log:\n{}",
        lines.join("\n")
    );
    // A roomy limit says nothing.
    let dir = scratch("nofile-roomy");
    let (_daemon, _addr) = spawn_daemon(
        &dir,
        &[("AI_DLP_MAX_CONNECTIONS", "100")],
        &["prlimit", "--nofile=100000:100000"],
    );
    assert!(
        !log_lines(&dir)
            .iter()
            .any(|l| l.contains("open-file limit"))
    );
}

/// What a connection nobody redirected reports. Without conntrack state the option fails
/// (ENOENT) and the fallback is the local address. With conntrack loaded (this host has it
/// for its firewall) the kernel answers with the connection's own destination, which is
/// the local address too. Either way, the destination is the listener's own address.
fn check_unredirected(conn: &tokio::net::TcpStream, local: SocketAddr) {
    if let Ok(addr) = proxy::listen::original_destination(conn) {
        assert_eq!(addr, local, "SO_ORIGINAL_DST of an unredirected connection");
    }
    let (dest, _from_conntrack) = proxy::listen::destination_or_local(conn).unwrap();
    assert_eq!(dest, local);
}

#[test]
fn original_dst_falls_back_to_local_addr_when_not_redirected() {
    // A connection nftables did not redirect has no conntrack entry: SO_ORIGINAL_DST fails
    // and the "original destination" is the socket's own local address, which is a
    // listener's address (the loop guard's case).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let local = listener.local_addr().unwrap();
        let _client = tokio::net::TcpStream::connect(local).await.unwrap();
        let (conn, _) = listener.accept().await.unwrap();
        check_unredirected(&conn, local);
    });
}

#[test]
fn original_dst_falls_back_on_ipv6_too() {
    let Ok(std_listener) = TcpListener::bind("[::1]:0") else {
        eprintln!("no IPv6 loopback here: skipped");
        return;
    };
    std_listener.set_nonblocking(true).unwrap();
    let local = std_listener.local_addr().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
        let _client = tokio::net::TcpStream::connect(local).await.unwrap();
        let (conn, _) = listener.accept().await.unwrap();
        check_unredirected(&conn, local);
    });
}

#[test]
fn listeners_bind_to_the_configured_addresses() {
    let _serial = serial();
    let (a, b) = (free_addr(), free_addr());
    let dir = scratch("bind");
    start(
        config(&dir, None),
        Listeners {
            transparent: vec![a, b],
            #[cfg(feature = "test-harness")]
            connect: vec![],
        },
        &[a, b],
    );
    // Both answer, and both refuse a direct connection the same way.
    for addr in [a, b] {
        let mut conn = TcpStream::connect(addr).unwrap();
        assert!(closed_within(&mut conn, Duration::from_secs(5)), "{addr}");
    }
}

#[test]
fn a_bound_port_is_an_error_not_a_silent_skip() {
    let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = taken.local_addr().unwrap();
    let dir = scratch("taken");
    let err = proxy::run_blocking(
        config(&dir, None),
        Listeners {
            transparent: vec![addr],
            #[cfg(feature = "test-harness")]
            connect: vec![],
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains(&addr.to_string()), "{err}");
}

/// The cap, through the CONNECT front-end (test harness): its idle clients stay open
/// (waiting to send a request), which a direct connection to a transparent listener
/// cannot do, since that one is closed at once.
#[cfg(feature = "test-harness")]
#[test]
fn connection_cap_holds_and_frees() {
    let _serial = serial();
    const CAP: usize = 4;
    let (connect_listener, connect) = common::loopback_listener();
    let (transparent_listener, transparent) = common::loopback_listener();
    let dir = scratch("cap");
    let config = config(&dir, Some(CAP));
    // Bound here and kept open: the ports are the proxy's from the start (R-3.16).
    std::thread::spawn(move || {
        let _ = proxy::run_bound_blocking(
            config,
            proxy::Bound {
                connect: vec![connect_listener],
                transparent: vec![transparent_listener],
            },
        );
    });
    // Serving: a direct connection to the transparent listener is closed by its guard.
    let until = Instant::now() + Duration::from_secs(10);
    while !closed_within(
        &mut TcpStream::connect(transparent).unwrap(),
        Duration::from_millis(500),
    ) {
        assert!(Instant::now() < until, "the proxy did not start");
    }
    wait_for_open(0, Duration::from_secs(5));
    // 10 idle clients: 4 are admitted, 6 wait in the kernel's backlog, unaccepted.
    let mut idle: Vec<TcpStream> = (0..10)
        .map(|_| TcpStream::connect(connect).unwrap())
        .collect();
    let until = Instant::now() + Duration::from_millis(1500);
    let mut peak = 0;
    while Instant::now() < until {
        peak = peak.max(proxy::stats::open_connections());
        assert!(proxy::stats::open_connections() <= CAP);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(peak, CAP, "the cap was not reached");
    // The transparent listener shares the cap: a direct connection to it is not served
    // (not accepted, so not closed either) while the cap is full.
    let mut late = TcpStream::connect(transparent).unwrap();
    assert!(
        !closed_within(&mut late, Duration::from_millis(500)),
        "a connection was served over the cap"
    );
    assert!(proxy::stats::open_connections() <= CAP);
    // Closing the idle clients frees their places: the waiting ones are admitted in turn
    // (and never more than the cap at once), and the late client is served (it is refused
    // as a loop, which shows the proxy handled it).
    drop(idle.drain(..2));
    assert!(
        closed_within(&mut late, Duration::from_secs(5)),
        "the late client was not served after places were freed"
    );
    assert!(proxy::stats::open_connections() <= CAP);
    drop(idle);
    wait_for_open(0, Duration::from_secs(10));
}

/// `containers = on|off` (options.conf, or a team policy's) changes only the firewall
/// (linux/firewall-up loads ai-dlp-containers.nft for it): the proxy listens on its container
/// listener whatever the option says, because the unit's guard table (ai-dlp-guard.nft)
/// already admits only redirected connections there. The packaged listeners are both, and
/// the proxy binds every listener it is given, with the option off or on.
#[test]
#[allow(clippy::needless_update)] // the test-harness field
fn the_containers_option_does_not_change_the_listeners() {
    let _serial = serial();
    let packaged = Listeners::packaged_default();
    assert_eq!(
        packaged.transparent,
        [proxy::listen::HOST_LISTEN, proxy::listen::CONTAINERS_LISTEN]
    );
    assert_eq!(proxy::listen::CONTAINERS_LISTEN.port(), 18444);
    let mut folders = Vec::new();
    for (local, policy) in [
        ("containers = off\n", None),
        ("containers = on\n", None),
        ("", Some("containers = off\n")),
        ("containers = on\n", Some("containers = off\n")),
    ] {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("options.conf"), local).unwrap();
        if let Some(policy) = policy {
            std::fs::create_dir(dir.path().join("policy")).unwrap();
            std::fs::write(dir.path().join("policy/options.conf"), policy).unwrap();
        }
        let (host, containers) = (free_addr(), free_addr());
        let config = config(dir.path(), None);
        start(
            config,
            Listeners {
                transparent: vec![host, containers],
                ..Listeners::default()
            },
            &[host, containers],
        );
        folders.push(dir);
    }
}
