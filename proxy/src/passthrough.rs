//! Passthrough: the connection is spliced to its original destination untouched. The bytes
//! the ClientHello peek read are sent first, then both directions are copied until each
//! side has closed its half.

use crate::listen::Destination;
use std::io;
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
}

/// Connects to `dest`, replays `already_read`, then splices `client` and the destination.
pub async fn splice<C>(
    client: &mut C,
    already_read: &[u8],
    dest: &Destination,
) -> Result<(), SpliceError>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let connect = TcpStream::connect((dest.host.as_str(), dest.port));
    let mut upstream = tokio::time::timeout(CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))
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
        let spliced = tokio::spawn(async move { splice(&mut proxy_side, b"peeked ", &dest).await });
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
            splice(&mut proxy_side, b"", &dest).await,
            Err(SpliceError::Connect(_))
        ));
    }
}
