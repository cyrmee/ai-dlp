//! The transparent listeners, as far as they can be tested without root: the loop guard (a
//! direct connection to a listener), the fallback when `SO_ORIGINAL_DST` has nothing to
//! report, the connection cap, and the listeners binding to the configured addresses. The
//! redirect itself (nftables) is the full tier's (phase 5).

use proxy::{Config, Listeners};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The tests that read the process-wide connection count run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn scratch(what: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir: PathBuf = [
        env!("CARGO_TARGET_TMPDIR"),
        &format!(
            "transparent-{what}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ),
    ]
    .iter()
    .collect();
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_addr() -> SocketAddr {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Settings that read nothing from the machine: a scratch confdir, `max` as the cap.
fn config(dir: &Path, max: Option<usize>) -> Config {
    let domains = dir.join("domains.txt");
    std::fs::write(&domains, "anthropic.com\n").unwrap();
    let dir = dir.to_path_buf();
    let vars = {
        let dir = dir.clone();
        move |name: &str| match name {
            "AI_DLP_CONFIG_DIR" | "AI_DLP_STATE_DIR" => Some(dir.clone().into_os_string()),
            "AI_DLP_DOMAINS" => Some(domains.clone().into_os_string()),
            "AI_DLP_EVENTS" => Some(dir.join("events.jsonl").into_os_string()),
            "AI_DLP_MAX_CONNECTIONS" => max.map(|m| m.to_string().into()),
            _ => None,
        }
    };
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

#[test]
fn direct_connection_to_listener_is_refused_not_looped() {
    // The packaged binary, configured as the unit configures it: `--listen`.
    let dir = scratch("direct");
    let addr = free_addr();
    let log = std::fs::File::create(dir.join("proxy.log")).unwrap();
    let child = Command::new(packaged_binary())
        .arg("proxy")
        .arg(format!("--confdir={}", dir.display()))
        .arg(format!("--listen={addr}"))
        .env("AI_DLP_CONFIG_DIR", &dir)
        .env("AI_DLP_STATE_DIR", &dir)
        .env("AI_DLP_LOG_DIR", &dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .expect("run ai-dlp proxy");
    let _daemon = Daemon(child);
    let until = Instant::now() + Duration::from_secs(10);
    let mut conn = loop {
        if let Ok(c) = TcpStream::connect(addr) {
            break c;
        }
        assert!(Instant::now() < until, "the daemon is not listening");
        std::thread::sleep(Duration::from_millis(50));
    };
    // Not TLS, not HTTP: before the guard this would have been passed through to the
    // listener itself, again and again.
    conn.write_all(b"\x01\x02\x03 no newline, not http")
        .unwrap();
    assert!(
        closed_within(&mut conn, Duration::from_secs(5)),
        "the connection to the listener itself was not closed"
    );
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let text = std::fs::read_to_string(dir.join("proxy.log")).unwrap();
        if text.contains(&format!("listening at {addr}"))
            && text.contains("is the proxy's own listener")
        {
            break;
        }
        assert!(Instant::now() < until, "proxy.log:\n{text}");
        std::thread::sleep(Duration::from_millis(50));
    }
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
    let connect = free_addr();
    let transparent = free_addr();
    let dir = scratch("cap");
    start(
        config(&dir, Some(CAP)),
        Listeners {
            connect: vec![connect],
            transparent: vec![transparent],
        },
        &[connect, transparent],
    );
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
