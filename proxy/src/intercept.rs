//! Interception: TLS with the client, served with a leaf certificate from the CA
//! ([`crate::ca`]), then HTTP ([`crate::http`]). Plain HTTP is served the same way without
//! TLS ([`serve_plain`]).
//!
//! The bytes the ClientHello peek read are replayed to the TLS server first. ALPN follows
//! mitmproxy's `alpn_select_callback` before any upstream exists: the client's first offer
//! that is h2 or http/1.1, in the client's order; a client offering ALPN but neither of
//! those is refused, as mitmproxy refuses it (no overlapping protocols).

use crate::Shared;
use crate::http::{self, Conn};
use crate::idle::{self, Activity, IDLE_TIMEOUT, Watched};
use crate::listen::Destination;
use crate::log;
use crate::refusal::{self, Stage as RefusalStage};
use rustls::ServerConfig;
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::LazyConfigAcceptor;

/// How long the client may take to finish its TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The HTTP protocols offered to the client (mitmproxy's HTTP_ALPNS, http2 on).
const HTTP_ALPNS: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// Intercepts a connection headed for `dest` whose client asked for `sni`, and serves its
/// requests; `forced`: it is intercepted only because its destination is a known AI
/// address, so every request on it is inspected (R-2.18). `already_read` holds the bytes of it read so far (the ClientHello).
pub(crate) async fn intercept<C>(
    conn: C,
    already_read: Vec<u8>,
    dest: Destination,
    peer: Option<SocketAddr>,
    sni: Option<String>,
    forced: bool,
    shared: Arc<Shared>,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // The account behind the connection, looked up from now on (crate::account).
    let uid = shared.accounts.start(peer, &dest);
    let no_sni = sni.is_none();
    let hello_sni = sni.clone();
    let name = sni.unwrap_or_else(|| dest.host.clone());
    let snap = shared.ca.current().await;
    let Some(ca) = snap.ca.clone() else {
        log::line(format_args!(
            "ai-dlp: closing a connection to {name} ({dest}): there is no CA to intercept it with"
        ));
        return;
    };
    // A name the CA certificate covers but the CA in use does not: the files disagree mid-renewal.
    // Closed, never passed through (the client would refuse the leaf). Addresses are not
    // DNS names: the name constraint does not apply to them.
    if name.parse::<std::net::IpAddr>().is_err() && snap.covers(&name) && !snap.signs(&name) {
        snap.log_mismatch(&name);
        return;
    }
    let address = dest.ip();
    let leaf = {
        let for_leaf = name.clone();
        match tokio::task::spawn_blocking(move || ca.leaf(&for_leaf, address)).await {
            Ok(Ok(leaf)) => leaf,
            Ok(Err(e)) => {
                log::line(format_args!("ai-dlp: {name} ({dest}): {e}"));
                return;
            }
            Err(_) => return,
        }
    };
    // mitmproxy's tcp_timeout: the connection closes after IDLE_TIMEOUT without a byte.
    let activity = Arc::new(Activity::new());
    let io = Watched::new(Prefixed::new(already_read, conn), activity.clone());
    let handshake = async {
        let start = LazyConfigAcceptor::new(Acceptor::default(), io)
            .await
            .map_err(|e| (Stage::Hello, e))?;
        let config =
            server_config(&shared, leaf, start.client_hello()).map_err(|e| (Stage::Setup, e))?;
        start
            .into_stream(Arc::new(config))
            .await
            .map_err(|e| (Stage::Handshake, e))
    };
    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(tls)) => tls,
        // A client that refuses the certificate or goes away: nothing was sent. Real
        // refusals, and hang-ups that keep happening, are recorded (crate::refusal).
        Ok(Err((stage, e))) => {
            if let Some(stage) = stage.refusal_stage() {
                let flight = activity.wrote();
                let at = Failing {
                    shared: &shared,
                    host: hello_sni.as_deref(),
                    dest: &name,
                    uid: &uid,
                    peer,
                    to: &dest,
                };
                at.record(&e, stage, flight).await;
            }
            return;
        }
        // The client never finished: it neither refused nor left (nothing to record).
        Err(_) => return,
    };
    // A handshake for this host worked: earlier hang-ups were not a refused certificate.
    if let Some(host) = &hello_sni {
        shared.refusals.established(host);
    }
    let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let conn = Arc::new(Conn {
        dest,
        server_name: name,
        alpn,
        tls: true,
        no_sni,
        forced,
        peer,
        uid,
    });
    let served = idle::until_idle(http::serve(tls, conn, shared), &activity, IDLE_TIMEOUT);
    let _ = served.await;
}

/// Where a handshake failed (see [`RefusalStage`]): `Setup` is the proxy's own failure,
/// which says nothing about the client.
enum Stage {
    Hello,
    Setup,
    Handshake,
}

impl Stage {
    fn refusal_stage(&self) -> Option<RefusalStage> {
        match self {
            Stage::Hello => Some(RefusalStage::Hello),
            Stage::Handshake => Some(RefusalStage::Handshake),
            Stage::Setup => None,
        }
    }
}

/// A failed client handshake, and what is needed to record it as 0.6.0's `tls_failed_client`
/// does.
struct Failing<'a> {
    shared: &'a Arc<Shared>,
    /// The client's server name, as sent.
    host: Option<&'a str>,
    /// What mitmproxy names: the server name, else the destination.
    dest: &'a str,
    uid: &'a Arc<crate::account::UidCell>,
    peer: Option<SocketAddr>,
    to: &'a Destination,
}

impl Failing<'_> {
    /// Logs the failure as mitmproxy does (a hang-up as `The client disconnected during the
    /// handshake...`, once for each, counted or not: tests/e2e/README.md "Log contracts"),
    /// then records a refusal if it is one that counts.
    async fn record(&self, err: &std::io::Error, stage: RefusalStage, flight: bool) {
        let failure = refusal::failure(err, stage, flight, self.dest);
        if let Some(line) = &failure.log {
            log::line(format_args!("{line}"));
        }
        let host = self.host.unwrap_or("").to_lowercase();
        let host = host.trim_end_matches('.');
        if host.is_empty() || !self.shared.domains.current().await.inspected(Some(host)) {
            return;
        }
        let Some(kind) = refusal::refusal_kind(&failure.error) else {
            return;
        };
        let Some(reason) =
            self.shared
                .refusals
                .failed(host, kind, &failure.error, std::time::Instant::now())
        else {
            return;
        };
        log::line(format_args!(
            "ai-dlp: an app refused the certificate for {host} ({}): it pins certificates or \
             does not trust the ai-dlp CA",
            match reason.is_empty() {
                true => "no reason given",
                false => &reason,
            }
        ));
        // The port lets the widget name the app, for the installer's own account only.
        let own = match self.peer {
            Some(peer) => {
                let uid = self
                    .shared
                    .accounts
                    .uid_in_cell(self.uid, self.peer, self.to)
                    .await;
                self.shared.accounts.installer(uid).map(|_| peer.port())
            }
            None => None,
        };
        let scanner = self.shared.scanner.clone();
        let host = host.to_string();
        let _ =
            tokio::task::spawn_blocking(move || scanner.record_rejected(&host, &reason, own)).await;
    }
}

/// Serves a plain-HTTP connection headed for `dest` (its first bytes, already read, are
/// `already_read`): HTTP/1.1, each request inspected by its host as on TLS (0.6.0 inspects
/// plain HTTP by Host), forwarded upstream as plain HTTP to `dest`.
pub(crate) async fn serve_plain<C>(
    conn: C,
    already_read: Vec<u8>,
    dest: Destination,
    peer: Option<SocketAddr>,
    shared: Arc<Shared>,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let uid = shared.accounts.start(peer, &dest);
    let activity = Arc::new(Activity::new());
    let io = Watched::new(Prefixed::new(already_read, conn), activity.clone());
    let conn = Arc::new(Conn {
        server_name: dest.host.clone(),
        dest,
        alpn: None,
        tls: false,
        no_sni: true,
        forced: false,
        peer,
        uid,
    });
    let served = idle::until_idle(http::serve(io, conn, shared), &activity, IDLE_TIMEOUT);
    let _ = served.await;
}

/// The TLS server settings for one client: its leaf, and the ALPN protocol mitmproxy picks.
fn server_config(
    shared: &Shared,
    leaf: Arc<CertifiedKey>,
    hello: ClientHello<'_>,
) -> io::Result<ServerConfig> {
    let offers: Vec<&[u8]> = hello.alpn().map(|a| a.collect()).unwrap_or_default();
    let mut config = ServerConfig::builder_with_provider(shared.provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Leaf(leaf)));
    config.alpn_protocols = match offers.iter().find(|p| HTTP_ALPNS.contains(p)) {
        Some(chosen) => vec![chosen.to_vec()],
        // None of ours: rustls then refuses the client (no_application_protocol).
        None if !offers.is_empty() => HTTP_ALPNS.iter().map(|p| p.to_vec()).collect(),
        None => Vec::new(),
    };
    Ok(config)
}

/// Serves every handshake on one connection with its leaf.
#[derive(Debug)]
struct Leaf(Arc<CertifiedKey>);

impl ResolvesServerCert for Leaf {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// A connection with bytes already read from it put back in front.
pub(crate) struct Prefixed<C> {
    prefix: Vec<u8>,
    at: usize,
    inner: C,
}

impl<C> Prefixed<C> {
    pub(crate) fn new(prefix: Vec<u8>, inner: C) -> Prefixed<C> {
        Prefixed {
            prefix,
            at: 0,
            inner,
        }
    }
}

impl<C: AsyncRead + Unpin> AsyncRead for Prefixed<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.at < this.prefix.len() {
            let n = buf.remaining().min(this.prefix.len() - this.at);
            buf.put_slice(&this.prefix[this.at..this.at + n]);
            this.at += n;
            if this.at == this.prefix.len() {
                this.prefix = Vec::new();
                this.at = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for Prefixed<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn prefixed_replays_then_reads_on() {
        let (mut a, b) = tokio::io::duplex(64);
        a.write_all(b" world").await.unwrap();
        drop(a);
        let mut p = Prefixed::new(b"hello".to_vec(), b);
        let mut got = String::new();
        p.read_to_string(&mut got).await.unwrap();
        assert_eq!(got, "hello world");
    }
}
