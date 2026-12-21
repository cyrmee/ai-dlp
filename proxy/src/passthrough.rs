//! Passthrough: the connection is spliced to its original destination untouched. The bytes
//! the ClientHello peek read are sent first, then both directions are copied until each
//! side has closed its half.
//!
//! A destination that is one of the proxy's own listeners is refused: connecting to it would
//! hand the connection back to the proxy, which would pass it through to itself again, until
//! file descriptors run out (a CONNECT to the front-end's own address does this).

use crate::listen::Destination;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// How long connecting to the destination may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a spliced connection may be silent in both directions before it is closed:
/// mitmproxy's `tcp_timeout` default (600 s), which applies to every connection 0.6.0 runs.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// Why a splice ended early.
#[derive(Debug)]
pub enum SpliceError {
    /// The destination could not be reached (within [`CONNECT_TIMEOUT`]).
    Connect(io::Error),
    /// A side reset or failed while bytes were copied.
    Copy(io::Error),
    /// The destination resolves to this address, one of the proxy's own listeners.
    SelfConnect(SocketAddr),
}

/// Whether connecting to `addr` reaches one of the listeners bound at `own`: the same
/// address and port, or the same port when the listener is bound to the unspecified address
/// and `addr` is a loopback or unspecified one, or any address of this host's interfaces
/// (a listener on 0.0.0.0 answers on all of them). An IPv4-mapped IPv6 `addr` counts as its
/// IPv4 address.
pub fn is_own_listener(addr: SocketAddr, own: &[SocketAddr]) -> bool {
    let ip = match addr.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        ip => ip,
    };
    let mut interfaces: Option<Vec<IpAddr>> = None;
    own.iter().any(|l| {
        if l.port() != addr.port() {
            return false;
        }
        if l.ip() == ip {
            return true;
        }
        if !l.ip().is_unspecified() {
            return false;
        }
        ip.is_loopback()
            || ip.is_unspecified()
            || interfaces
                .get_or_insert_with(interface_addresses)
                .contains(&ip)
    })
}

/// The addresses of this host's network interfaces (`getifaddrs`); empty if it fails.
fn interface_addresses() -> Vec<IpAddr> {
    let mut found = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` is filled by getifaddrs and freed below; every node is read only
    // while the list is alive, and `ifa_addr` is checked for null and its family before it
    // is read as a sockaddr_in or sockaddr_in6.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return found;
        }
        let mut node = list;
        while !node.is_null() {
            let addr = (*node).ifa_addr;
            if !addr.is_null() {
                match i32::from((*addr).sa_family) {
                    libc::AF_INET => {
                        let a = &*addr.cast::<libc::sockaddr_in>();
                        found.push(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                            a.sin_addr.s_addr,
                        ))));
                    }
                    libc::AF_INET6 => {
                        let a = &*addr.cast::<libc::sockaddr_in6>();
                        found.push(IpAddr::V6(std::net::Ipv6Addr::from(a.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            node = (*node).ifa_next;
        }
        libc::freeifaddrs(list);
    }
    found
}

/// Resolves `dest`, refuses it if it is one of `own` (the proxy's listeners), connects,
/// replays `already_read`, then splices `client` and the destination.
pub async fn splice<C>(
    client: &mut C,
    already_read: &[u8],
    dest: &Destination,
    own: &[SocketAddr],
) -> Result<(), SpliceError>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    let timed_out = |_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out");
    let lookup = tokio::net::lookup_host((dest.host.as_str(), dest.port));
    let addrs: Vec<SocketAddr> = tokio::time::timeout_at(deadline, lookup)
        .await
        .map_err(timed_out)
        .and_then(|r| r)
        .map_err(SpliceError::Connect)?
        .collect();
    if let Some(addr) = addrs.iter().find(|a| is_own_listener(**a, own)) {
        return Err(SpliceError::SelfConnect(*addr));
    }
    let mut upstream = tokio::time::timeout_at(deadline, TcpStream::connect(&addrs[..]))
        .await
        .map_err(timed_out)
        .and_then(|r| r)
        .map_err(SpliceError::Connect)?;
    let _ = upstream.set_nodelay(true);
    upstream
        .write_all(already_read)
        .await
        .map_err(SpliceError::Copy)?;
    copy_until_idle(client, &mut upstream, IDLE_TIMEOUT)
        .await
        .map_err(SpliceError::Copy)?;
    Ok(())
}

/// One direction of [`copy_until_idle`]: copies until `from` ends, then shuts `to`'s write
/// side. Every read and write is noted in `last` (milliseconds since `start`). Each write is
/// flushed: a no-op on a socket, but a TLS stream (a relayed WebSocket's, crate::websocket)
/// may otherwise keep what was written.
async fn half<R, W>(
    from: &mut R,
    to: &mut W,
    last: &std::sync::atomic::AtomicU64,
    start: tokio::time::Instant,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncReadExt;
    let note = || last.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return to.shutdown().await;
        }
        note();
        to.write_all(&buf[..n]).await?;
        to.flush().await?;
        note();
    }
}

/// Copies both ways until each side has closed its half (a read of 0 shuts the other
/// side's write), or until neither has sent anything for `idle` (a `TimedOut` error).
pub(crate) async fn copy_until_idle<A, B>(a: &mut A, b: &mut B, idle: Duration) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    use std::sync::atomic::{AtomicU64, Ordering};
    let start = tokio::time::Instant::now();
    let last = AtomicU64::new(0);
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let watch = async {
        loop {
            let seen = std::time::Duration::from_millis(last.load(Ordering::Relaxed));
            let until = start + seen + idle;
            tokio::time::sleep_until(until).await;
            if last.load(Ordering::Relaxed) == seen.as_millis() as u64 {
                return io::Error::new(io::ErrorKind::TimedOut, "idle connection");
            }
        }
    };
    tokio::select! {
        done = async { tokio::try_join!(half(&mut ar, &mut bw, &last, start), half(&mut br, &mut aw, &last, start)) } => done.map(|_| ()),
        err = watch => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn replays_the_peeked_bytes_then_copies_both_ways() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let (mut s, _) = server.accept().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            s.write_all(b"reply:").await.unwrap();
            s.write_all(&got).await.unwrap();
        });
        let (mut app, mut proxy_side) = tokio::io::duplex(1024);
        let dest = Destination {
            host: "127.0.0.1".into(),
            port,
        };
        let spliced =
            tokio::spawn(async move { splice(&mut proxy_side, b"peeked ", &dest, &[]).await });
        app.write_all(b"rest").await.unwrap();
        app.shutdown().await.unwrap();
        let mut back = Vec::new();
        app.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"reply:peeked rest");
        spliced.await.unwrap().unwrap();
        echo.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn silent_connection_is_closed_after_the_idle_time() {
        let (mut app, mut proxy_side) = tokio::io::duplex(1024);
        let (mut far, mut near) = tokio::io::duplex(1024);
        let idle = Duration::from_secs(600);
        let copy =
            tokio::spawn(async move { copy_until_idle(&mut proxy_side, &mut near, idle).await });
        // Traffic now and then keeps it open past the idle time in total.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_secs(400)).await;
            app.write_all(b"x").await.unwrap();
            let mut one = [0u8; 1];
            far.read_exact(&mut one).await.unwrap();
        }
        assert!(!copy.is_finished());
        tokio::time::sleep(Duration::from_secs(601)).await;
        let got = copy.await.unwrap();
        assert_eq!(got.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn unreachable_destination_is_an_error() {
        // Refused for sure: a port just closed on 127.0.0.1 may be another test's by now.
        let dead = crate::test_support::dead_addr();
        let (_app, mut proxy_side) = tokio::io::duplex(64);
        let dest = Destination {
            host: dead.ip().to_string(),
            port: dead.port(),
        };
        assert!(matches!(
            splice(&mut proxy_side, b"", &dest, &[]).await,
            Err(SpliceError::Connect(_))
        ));
    }

    #[tokio::test]
    async fn own_listener_is_refused_without_connecting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let own = listener.local_addr().unwrap();
        let (_app, mut proxy_side) = tokio::io::duplex(64);
        let dest = Destination {
            host: "127.0.0.1".into(),
            port: own.port(),
        };
        let got = splice(&mut proxy_side, b"hello", &dest, &[own]).await;
        assert!(
            matches!(got, Err(SpliceError::SelfConnect(a)) if a == own),
            "{got:?}"
        );
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "the proxy connected to its own listener");
    }

    #[test]
    fn own_listener_addresses() {
        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        let own = [at("127.0.0.1:8080")];
        assert!(is_own_listener(at("127.0.0.1:8080"), &own));
        assert!(!is_own_listener(at("127.0.0.1:8081"), &own));
        assert!(!is_own_listener(at("127.0.0.2:8080"), &own));
        let any = [at("0.0.0.0:8080"), at("[::]:9090")];
        assert!(is_own_listener(at("127.0.0.5:8080"), &any));
        assert!(is_own_listener(at("0.0.0.0:8080"), &any));
        assert!(is_own_listener(at("[::1]:9090"), &any));
        assert!(!is_own_listener(at("192.0.2.1:8080"), &any));
        assert!(!is_own_listener(at("127.0.0.1:8080"), &[]));
    }
}
