//! Listeners, and what happens on each accepted connection: the ClientHello peek, the
//! decision, then passthrough or interception (and inspection), or for a stream that is not
//! TLS, plain HTTP or passthrough.
//!
//! Two kinds of listener:
//! - the transparent ones, which the nftables redirect sends traffic to (127.0.0.1:18443
//!   for the host, 0.0.0.0:18444 for container networks, as 0.6.0's service runs
//!   mitmdump): the destination a client meant is read from conntrack with
//!   `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST`;
//! - the explicit-proxy CONNECT front-end, which exists only with the `test-harness`
//!   feature (the e2e harness's way in). A CONNECT tunnel is handled like a transparent
//!   connection to the CONNECT target.
//!
//! Every accept loop takes a place under the connection cap before it accepts, and counts
//! the connection with a `stats::ConnectionGuard` ([`accept_admitted`]).

use crate::Shared;
use crate::clienthello::{self, Peek};
use crate::decision::{self, Decision};
use crate::intercept;
use crate::log;
use crate::passthrough::{self, SpliceError};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OwnedSemaphorePermit;

/// Where the host's nftables redirect sends IPv4 HTTPS (linux/ai-dlp.nft): 0.6.0's
/// `--listen-host 127.0.0.1 --listen-port 18443`.
pub const HOST_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18443);
/// Where container networks are redirected (linux/ai-dlp-containers.nft): 0.6.0's
/// `--mode transparent@0.0.0.0:18444`, on every interface.
pub const CONTAINERS_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 18444);

/// Where a connection was headed: the CONNECT target, or (Task 8) the original destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    /// A name or an IP address (an IPv6 address without brackets).
    pub host: String,
    pub port: u16,
}

impl Destination {
    /// `host:port` or `[v6 address]:port`, as in a CONNECT request line. The port must be
    /// 1 to 65535; the host must not be empty or hold whitespace, controls, `/` or `@`.
    pub fn from_authority(authority: &str) -> Option<Destination> {
        let (host, port) = match authority.strip_prefix('[') {
            Some(rest) => {
                let (host, port) = rest.split_once("]:")?;
                host.parse::<std::net::Ipv6Addr>().ok()?;
                (host, port)
            }
            None => {
                let (host, port) = authority.rsplit_once(':')?;
                if host.contains(':') {
                    return None;
                }
                (host, port)
            }
        };
        let bad =
            |c: char| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | '[' | ']');
        if host.is_empty() || host.contains(bad) || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
        Some(Destination {
            host: host.to_string(),
            port,
        })
    }

    /// The destination's address, when it is given as one.
    pub fn ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// What the proxy listens on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listeners {
    /// Transparent listeners (`--listen=HOST:PORT`, repeatable).
    pub transparent: Vec<SocketAddr>,
    /// Explicit-proxy CONNECT listeners (`--connect-listen`, test harness only).
    #[cfg(feature = "test-harness")]
    pub connect: Vec<SocketAddr>,
}

impl Listeners {
    /// 0.6.0's listeners: [`HOST_LISTEN`] and [`CONTAINERS_LISTEN`].
    #[allow(clippy::needless_update)] // the test-harness field
    pub fn packaged_default() -> Listeners {
        Listeners {
            transparent: vec![HOST_LISTEN, CONTAINERS_LISTEN],
            ..Listeners::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        #[cfg(feature = "test-harness")]
        if !self.connect.is_empty() {
            return false;
        }
        self.transparent.is_empty()
    }
}

// `SO_ORIGINAL_DST` (linux/netfilter_ipv4.h) and `IP6T_SO_ORIGINAL_DST`
// (linux/netfilter_ipv6/ip6_tables.h), both 80, at levels SOL_IP and SOL_IPV6.
const SO_ORIGINAL_DST: libc::c_int = 80;
const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

/// `addr` with an IPv4-mapped IPv6 address turned into the IPv4 address.
fn fold_mapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        v4 => v4,
    }
}

fn original_v4(fd: libc::c_int) -> io::Result<SocketAddr> {
    // SAFETY: `fd` is open for the call; `raw` and `len` are valid for the kernel to write.
    let mut raw: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&raw mut raw).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let ip = Ipv4Addr::from(u32::from_be(raw.sin_addr.s_addr));
    Ok(SocketAddr::new(IpAddr::V4(ip), u16::from_be(raw.sin_port)))
}

fn original_v6(fd: libc::c_int) -> io::Result<SocketAddr> {
    // SAFETY: as in `original_v4`.
    let mut raw: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IPV6,
            IP6T_SO_ORIGINAL_DST,
            (&raw mut raw).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let ip = Ipv6Addr::from(raw.sin6_addr.s6_addr);
    Ok(SocketAddr::new(IpAddr::V6(ip), u16::from_be(raw.sin6_port)))
}

/// The destination the client meant before the redirect, from conntrack: `SO_ORIGINAL_DST`
/// for an IPv4 connection, `IP6T_SO_ORIGINAL_DST` for IPv6 (an IPv6 socket is asked for
/// both, since an IPv4 client reaches it as a mapped address). An IPv4-mapped answer is
/// folded to IPv4. Fails when the connection was not redirected (no conntrack entry).
pub fn original_destination(conn: &TcpStream) -> io::Result<SocketAddr> {
    let fd = conn.as_raw_fd();
    if conn.local_addr()?.is_ipv6() {
        match original_v6(fd) {
            Ok(addr) => return Ok(fold_mapped(addr)),
            Err(e6) => return original_v4(fd).map_err(|_| e6),
        }
    }
    original_v4(fd)
}

/// [`original_destination`], or when it fails the socket's local address, which for a
/// connection nothing redirected is the listener's own address. The flag says whether the
/// destination came from conntrack (a connection nothing redirected may still have an
/// entry, whose destination is then the local address as well).
pub fn destination_or_local(conn: &TcpStream) -> io::Result<(SocketAddr, bool)> {
    match original_destination(conn) {
        Ok(addr) => Ok((addr, true)),
        Err(_) => Ok((fold_mapped(conn.local_addr()?), false)),
    }
}

/// A place under the connection cap plus the count of one accepted connection. Both are
/// released when it is dropped, however the connection's task ends.
pub(crate) struct Admitted {
    pub conn: TcpStream,
    _count: crate::stats::ConnectionGuard,
    _place: OwnedSemaphorePermit,
}

/// How long accept errors are logged apart.
const ACCEPT_LOG_EVERY: Duration = Duration::from_secs(60);
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(50);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// One accept loop's error state: its backoff and log throttle live as long as the loop,
/// so a successful accept does not reopen the log.
pub(crate) struct AcceptErrors {
    pause: Duration,
    last_log: Option<Instant>,
    quiet: u64,
}

impl AcceptErrors {
    pub(crate) fn new() -> AcceptErrors {
        AcceptErrors {
            pause: ACCEPT_BACKOFF_MIN,
            last_log: None,
            quiet: 0,
        }
    }
}

/// The next connection on `listener`, once there is a place for it under the cap
/// (`AI_DLP_MAX_CONNECTIONS`, shared by every listener). At the cap this does not accept:
/// waiting clients queue in the kernel's backlog and are taken as connections end, so the
/// loop neither spins nor accepts only to close. An `accept` error (out of file
/// descriptors, say) is retried after a pause that doubles up to a second; the error is
/// logged once a minute at most.
pub(crate) async fn accept_admitted(
    listener: &TcpListener,
    shared: &Shared,
    errors: &mut AcceptErrors,
) -> Admitted {
    loop {
        // Wait for a free place without holding it: a loop that held one while idle would
        // take places from the cap, one per listener.
        drop(
            shared
                .places
                .acquire()
                .await
                .expect("the connection cap is never closed"),
        );
        match listener.accept().await {
            Ok((conn, _)) => {
                let _ = conn.set_nodelay(true);
                errors.pause = ACCEPT_BACKOFF_MIN;
                // Normally free at once. Another listener may have taken the place in the
                // meantime: then this connection (one per listener at most) waits here,
                // accepted but not counted, so open_connections() never exceeds the cap.
                let place = shared
                    .places
                    .clone()
                    .acquire_owned()
                    .await
                    .expect("the connection cap is never closed");
                return Admitted {
                    conn,
                    // Counted from accept to the end of the task.
                    _count: crate::stats::ConnectionGuard::new(),
                    _place: place,
                };
            }
            Err(e) => {
                if errors
                    .last_log
                    .is_none_or(|at| at.elapsed() >= ACCEPT_LOG_EVERY)
                {
                    log::line(format_args!(
                        "ai-dlp: accept failed: {e} ({} more error(s) since the last line)",
                        errors.quiet
                    ));
                    errors.last_log = Some(Instant::now());
                    errors.quiet = 0;
                } else {
                    errors.quiet += 1;
                }
                tokio::time::sleep(errors.pause).await;
                errors.pause = (errors.pause * 2).min(ACCEPT_BACKOFF_MAX);
            }
        }
    }
}

/// The transparent listeners' accept loop and per-connection step.
pub(crate) mod transparent {
    use super::{AcceptErrors, Destination, accept_admitted, destination_or_local, handle, log};
    use crate::Shared;
    use crate::passthrough::is_own_listener;
    use std::sync::Arc;
    use tokio::net::{TcpListener, TcpStream};

    /// Accepts connections on `listener` for as long as the proxy runs.
    pub(crate) async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
        let mut errors = AcceptErrors::new();
        loop {
            let admitted = accept_admitted(&listener, &shared, &mut errors).await;
            let shared = shared.clone();
            tokio::spawn(async move {
                let admitted = admitted;
                serve(admitted.conn, &shared).await
            });
        }
    }

    /// Finds where the client was going. A connection whose destination is one of the
    /// proxy's own listeners, or that nothing redirected, is closed: serving it would
    /// connect the proxy to itself, over and over.
    async fn serve(conn: TcpStream, shared: &Arc<Shared>) {
        let client = conn.peer_addr().ok();
        let peer = client.map_or_else(|| "?".into(), |a| a.to_string());
        let (dest, redirected) = match destination_or_local(&conn) {
            Ok(found) => found,
            Err(e) => {
                log::line(format_args!(
                    "ai-dlp: closing a connection from {peer}: no destination: {e}"
                ));
                return;
            }
        };
        if !redirected || is_own_listener(dest, &shared.own_listeners) {
            let how = if redirected {
                ""
            } else {
                " (not redirected: no original destination)"
            };
            log::line(format_args!(
                "ai-dlp: refusing a connection from {peer} to {dest}: it is the proxy's own \
                 listener{how}"
            ));
            return;
        }
        let dest = Destination {
            host: dest.ip().to_string(),
            port: dest.port(),
        };
        handle(conn, Vec::new(), dest, client, shared).await
    }
}

/// One connection headed for `dest`, after whatever front-end it came through: `already_read`
/// holds bytes of it read already (none, or what followed a CONNECT request).
pub(crate) async fn handle<C>(
    mut conn: C,
    mut already_read: Vec<u8>,
    dest: Destination,
    peer: Option<SocketAddr>,
    shared: &Arc<Shared>,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let hello = match clienthello::peek(&mut conn, &mut already_read).await {
        Ok(Peek::Hello(hello)) => hello,
        Ok(Peek::NotTls) => return not_tls(conn, already_read, dest, peer, shared).await,
        // mitmproxy's TLS layer refuses a hello it cannot parse ("Cannot parse
        // ClientHello") before the addon is asked: closed, whatever the destination.
        Ok(Peek::Malformed(why)) => {
            log::line(format_args!(
                "ai-dlp: closing a connection to {dest}: {why}"
            ));
            return;
        }
        Ok(Peek::Closed | Peek::TimedOut) | Err(_) => return,
    };
    let known = shared.addresses.contains(&dest.host);
    let lists = shared.domains.current().await;
    match decision::decide(&hello, &lists, known) {
        Decision::PassThrough => splice_or_log(conn, already_read, dest, shared).await,
        Decision::Relay => {
            intercept::intercept(
                conn,
                already_read,
                dest,
                peer,
                hello.sni,
                false,
                shared.clone(),
            )
            .await
        }
        Decision::Inspect => {
            // 0.6.0 learns the destination of every connection to a listed name.
            shared.addresses.learn(&dest.host);
            intercept::intercept(
                conn,
                already_read,
                dest,
                peer,
                hello.sni,
                false,
                shared.clone(),
            )
            .await
        }
        Decision::Forced { ech } => {
            // 0.6.0's journal line (core/ai_dlp.py `tls_clienthello`).
            let why = if ech {
                "Encrypted Client Hello"
            } else {
                "no server name"
            };
            log::line(format_args!(
                "ai-dlp: forcing inspection of a connection to AI address {} ({why})",
                dest.host
            ));
            let sni = hello.sni.filter(|s| !s.is_empty());
            intercept::intercept(conn, already_read, dest, peer, sni, true, shared.clone()).await
        }
    }
}

/// How long a connection that is not TLS may take to show what it is, once its first bytes
/// are in: until a first line, 1 KiB, or this.
const CLASSIFY_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
const CLASSIFY_BYTES: usize = 1024;

/// A connection whose first bytes are not TLS. 0.6.0 (mitmproxy's NextLayer, before the
/// addon runs) sends it to its HTTP layer, whose requests the addon inspects by Host, or
/// to a raw TCP relay when it does not look like an HTTP request line. Here:
/// - HTTP is served as plain HTTP: each request is inspected when its host or the
///   destination is listed, as on TLS (ruling R-2.4), and forwarded to the destination;
/// - other bytes to a destination named in the lists, or to a known AI address, are
///   closed: nothing for it passes uninspected;
/// - anything else is passed through as raw bytes, as 0.6.0 does.
async fn not_tls<C>(
    mut conn: C,
    mut seen: Vec<u8>,
    dest: Destination,
    peer: Option<SocketAddr>,
    shared: &Arc<Shared>,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::AsyncReadExt;
    // Let the first line arrive, so a request line cut by TCP is still seen as one.
    let more = async {
        let mut chunk = [0u8; 512];
        while !seen.contains(&b'\n') && seen.len() < CLASSIFY_BYTES {
            match conn.read(&mut chunk).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => seen.extend_from_slice(&chunk[..n]),
            }
        }
        true
    };
    if tokio::time::timeout(CLASSIFY_WAIT, more).await == Ok(false) && seen.is_empty() {
        return;
    }
    if !clienthello::is_raw_tcp(&seen) {
        return intercept::serve_plain(conn, seen, dest, peer, shared.clone()).await;
    }
    let lists = shared.domains.current().await;
    if lists.inspected(Some(&dest.host)) || lists.relayed(Some(&dest.host)) {
        log::line(format_args!(
            "ai-dlp: closing a connection to {dest}: it does not start with TLS, and the \
             destination is listed"
        ));
        return;
    }
    // R-2.5: raw bytes to a known AI address are closed, never spliced unscanned. (0.6.0
    // passes them; plain HTTP to one is inspected whatever its Host, above.)
    if shared.addresses.contains(&dest.host) {
        log::line(format_args!(
            "ai-dlp: closing a connection to {dest}: it does not start with TLS, and the \
             destination is a known AI address"
        ));
        return;
    }
    splice_or_log(conn, seen, dest, shared).await
}

async fn splice_or_log<C>(mut conn: C, already_read: Vec<u8>, dest: Destination, shared: &Shared)
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let own = &shared.own_listeners;
    match passthrough::splice(&mut conn, &already_read, &dest, own).await {
        Ok(()) | Err(SpliceError::Copy(_)) => {}
        Err(SpliceError::Connect(e)) => log::line(format_args!(
            "ai-dlp: cannot pass a connection through to {dest}: {e}"
        )),
        Err(SpliceError::SelfConnect(addr)) => log::line(format_args!(
            "ai-dlp: refusing a connection to {dest}: it is the proxy's own listener at {addr}"
        )),
    }
}

/// The explicit-proxy CONNECT front-end: test harness only, never in a packaged build.
#[cfg(feature = "test-harness")]
pub(crate) mod connect {
    use super::{AcceptErrors, Destination, accept_admitted, handle};
    use crate::Shared;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// The longest CONNECT request head read.
    const MAX_HEAD: usize = 8 * 1024;
    /// How long a client may take to send its CONNECT request.
    const HEAD_TIMEOUT: Duration = Duration::from_secs(10);

    /// Accepts connections on `listener` for as long as the proxy runs.
    pub(crate) async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
        let mut errors = AcceptErrors::new();
        loop {
            let admitted = accept_admitted(&listener, &shared, &mut errors).await;
            let shared = shared.clone();
            tokio::spawn(async move {
                let admitted = admitted;
                serve(admitted.conn, &shared).await
            });
        }
    }

    /// Why a CONNECT request is refused, and the status it gets.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum Refused {
        /// Not a CONNECT request: 405.
        Method,
        /// A malformed request or target: 400.
        Bad,
    }

    /// The CONNECT target of a request head (everything up to the blank line).
    pub(crate) fn parse_connect(head: &[u8]) -> Result<Destination, Refused> {
        let line_end = head
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(Refused::Bad)?;
        let line = std::str::from_utf8(&head[..line_end]).map_err(|_| Refused::Bad)?;
        let mut parts = line.split(' ');
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Refused::Bad);
        };
        if !version.starts_with("HTTP/1.") {
            return Err(Refused::Bad);
        }
        if method != "CONNECT" {
            return Err(Refused::Method);
        }
        Destination::from_authority(target).ok_or(Refused::Bad)
    }

    /// Reads up to and including the blank line that ends the request head. Returns the
    /// head and the bytes after it, or None if the client closed, sent too much, or was slow.
    async fn read_head(conn: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
        let read = async {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let rest = buf.split_off(at + 4);
                    return Some((buf, rest));
                }
                if buf.len() >= MAX_HEAD {
                    return None;
                }
                let n = conn.read(&mut chunk).await.ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
        };
        tokio::time::timeout(HEAD_TIMEOUT, read)
            .await
            .ok()
            .flatten()
    }

    async fn serve(mut conn: TcpStream, shared: &Arc<Shared>) {
        let Some((head, rest)) = read_head(&mut conn).await else {
            return;
        };
        let conn_peer = conn.peer_addr().ok();
        let answer: &[u8] = match parse_connect(&head) {
            Ok(dest) => {
                if conn
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                return handle(conn, rest, dest, conn_peer, shared).await;
            }
            Err(Refused::Method) => {
                b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
            Err(Refused::Bad) => {
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
        };
        let _ = conn.write_all(answer).await;
        let _ = conn.shutdown().await;
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn dest(host: &str, port: u16) -> Destination {
            Destination {
                host: host.into(),
                port,
            }
        }

        #[test]
        fn connect_requests() {
            assert_eq!(
                parse_connect(b"CONNECT 127.0.0.3:4433 HTTP/1.1\r\nHost: 127.0.0.3:4433\r\n\r\n"),
                Ok(dest("127.0.0.3", 4433))
            );
            assert_eq!(
                parse_connect(b"CONNECT api.anthropic.com:443 HTTP/1.0\r\n\r\n"),
                Ok(dest("api.anthropic.com", 443))
            );
            assert_eq!(
                parse_connect(b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n"),
                Ok(dest("::1", 443))
            );
            assert_eq!(
                parse_connect(b"GET / HTTP/1.1\r\n\r\n"),
                Err(Refused::Method)
            );
            assert_eq!(
                parse_connect(b"CONNECT example.org HTTP/1.1\r\n\r\n"),
                Err(Refused::Bad)
            );
            assert_eq!(
                parse_connect(b"CONNECT example.org:0 HTTP/1.1\r\n\r\n"),
                Err(Refused::Bad)
            );
            assert_eq!(
                parse_connect(b"CONNECT example.org:443 SPDY/3\r\n\r\n"),
                Err(Refused::Bad)
            );
            assert_eq!(
                parse_connect(b"CONNECT  example.org:443 HTTP/1.1\r\n\r\n"),
                Err(Refused::Bad)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorities() {
        let d = |s: &str| Destination::from_authority(s).map(|d| (d.host, d.port));
        assert_eq!(d("example.org:443"), Some(("example.org".into(), 443)));
        assert_eq!(d("127.0.0.5:65535"), Some(("127.0.0.5".into(), 65535)));
        assert_eq!(d("[2001:db8::1]:8443"), Some(("2001:db8::1".into(), 8443)));
        for bad in [
            "example.org",
            ":443",
            "example.org:",
            "example.org:65536",
            "example.org:+1",
            "::1:443",
            "[::1]",
            "[nope]:443",
            "a b:443",
            "user@host:443",
            "host/x:443",
        ] {
            assert_eq!(d(bad), None, "{bad}");
        }
    }

    #[test]
    fn display_and_ip() {
        let v6 = Destination::from_authority("[::1]:443").unwrap();
        assert_eq!(v6.to_string(), "[::1]:443");
        assert_eq!(v6.ip(), Some("::1".parse().unwrap()));
        let name = Destination::from_authority("example.org:443").unwrap();
        assert_eq!(name.to_string(), "example.org:443");
        assert_eq!(name.ip(), None);
    }
}
