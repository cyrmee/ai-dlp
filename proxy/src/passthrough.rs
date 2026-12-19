//! Passthrough: the connection is spliced to its original destination untouched. The bytes
//! the ClientHello peek read are sent first, then both directions are copied until each
//! side has closed its half.
//!
//! A destination that is one of the proxy's own listeners is refused: connecting to it would
//! hand the connection back to the proxy, which would pass it through to itself again, until
//! file descriptors run out (a CONNECT to the front-end's own address does this).

use crate::listen::Destination;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// How long connecting to the destination may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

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
/// and `addr` is a loopback or unspecified one.
pub fn is_own_listener(addr: SocketAddr, own: &[SocketAddr]) -> bool {
    own.iter().any(|l| {
        l.port() == addr.port()
            && (l.ip() == addr.ip()
                || (l.ip().is_unspecified()
                    && (addr.ip().is_loopback() || addr.ip().is_unspecified())))
    })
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
    tokio::io::copy_bidirectional(client, &mut upstream)
        .await
        .map_err(SpliceError::Copy)?;
    Ok(())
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

    #[tokio::test]
    async fn unreachable_destination_is_an_error() {
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let (_app, mut proxy_side) = tokio::io::duplex(64);
        let dest = Destination {
            host: "127.0.0.1".into(),
            port,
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
