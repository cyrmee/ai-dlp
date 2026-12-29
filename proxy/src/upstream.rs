//! The upstream side of an intercepted connection: TLS to the destination, verified against
//! Mozilla's roots (webpki-roots, ruling R-P2c; with the `test-harness` feature, also the
//! `--trust-upstream-ca` PEM), and hyper-util's pooled HTTP client on top.
//!
//! As in 0.6.0 (mitmproxy, upstream_cert=false):
//! - the connection goes to the connection's destination (the CONNECT target, or the
//!   original destination), never to where a Host header points;
//! - the server name sent and verified is the client's SNI, else the destination address;
//! - the upstream connection speaks the protocol the client chose: that ALPN protocol is the
//!   only one offered (none when the client offered none). An upstream that ignores ALPN
//!   is spoken to in HTTP/1.1, and hyper translates.
//!
//! Plain HTTP (a non-TLS stream that starts with an HTTP request line) goes upstream as
//! plain HTTP/1.1 to the same destination ([`Route::tls`] false).
//!
//! One pooled client per [`Route`] (address, port, server name, ALPN, TLS or not), kept in
//! a bounded LRU.

use crate::lru::Lru;
use crate::passthrough::{CONNECT_TIMEOUT, is_own_listener};
use http_body_util::combinators::BoxBody;
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::ClientConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// A request or response body, as it streams through.
pub type Body = BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

/// How many routes keep a pooled client.
pub(crate) const ROUTES: usize = 256;
/// How long an idle pooled connection is kept.
const POOL_IDLE: Duration = Duration::from_secs(90);
/// How many idle connections a route keeps (HTTP/1; an h2 connection is shared).
pub(crate) const POOL_MAX_IDLE: usize = 32;

/// The most bytes the headers of one h2 message add up to, from the upstream or the client:
/// 256 KiB, what Chrome accepts. hyper's default is 16 KiB, and gemini.google.com answers
/// with 27 KiB (its content-security-policy alone has 20): hyper then resets the stream.
pub(crate) const MAX_HEADER_LIST: u32 = 256 << 10;

/// Where and how an intercepted connection's requests go upstream.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Route {
    /// The destination: a name or an address, and the port.
    pub host: String,
    pub port: u16,
    /// Sent as SNI (unless an address) and checked against the upstream's certificate.
    pub server_name: String,
    /// The ALPN protocol the client chose, offered alone; None: no ALPN.
    pub alpn: Option<Vec<u8>>,
    /// TLS to the upstream; false for plain HTTP.
    pub tls: bool,
}

pub struct Upstream {
    tls: Arc<ClientConfig>,
    own_listeners: Arc<Vec<SocketAddr>>,
    clients: Mutex<Lru<Route, Client<Connector, Body>>>,
}

impl Upstream {
    /// Upstream TLS trusting Mozilla's roots and `extra_roots`. `own_listeners`: the proxy's
    /// listener addresses, never connected to.
    pub fn new(
        provider: Arc<CryptoProvider>,
        extra_roots: Vec<CertificateDer<'static>>,
        own_listeners: Vec<SocketAddr>,
    ) -> Result<Upstream, rustls::Error> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for cert in extra_roots {
            roots.add(cert)?;
        }
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Upstream {
            tls: Arc::new(tls),
            own_listeners: Arc::new(own_listeners),
            clients: Mutex::new(Lru::new(ROUTES)),
        })
    }

    /// Sends `req` (its URI absolute) along `route`, over a pooled connection or a new one.
    pub async fn send(
        &self,
        route: &Route,
        req: Request<Body>,
    ) -> Result<Response<Incoming>, hyper_util::client::legacy::Error> {
        let client = self.client(route);
        client.request(req).await
    }

    fn client(&self, route: &Route) -> Client<Connector, Body> {
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(client) = clients.get(route) {
            return client;
        }
        let mut tls = (*self.tls).clone();
        tls.alpn_protocols = route.alpn.iter().cloned().collect();
        let connector = Connector {
            route: Arc::new(route.clone()),
            tls: TlsConnector::from(Arc::new(tls)),
            own_listeners: self.own_listeners.clone(),
        };
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(POOL_IDLE)
            .pool_max_idle_per_host(POOL_MAX_IDLE)
            .pool_timer(TokioTimer::new())
            .timer(TokioTimer::new())
            .http2_max_header_list_size(MAX_HEADER_LIST)
            .build(connector);
        clients.insert(route.clone(), client.clone());
        client
    }
}

/// Opens the TLS connections of one route (the URI hyper-util passes is ignored: the route
/// says where to go).
#[derive(Clone)]
pub struct Connector {
    route: Arc<Route>,
    tls: TlsConnector,
    own_listeners: Arc<Vec<SocketAddr>>,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl tower_service::Service<Uri> for Connector {
    type Response = UpstreamIo;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<UpstreamIo, BoxError>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(async move { this.connect().await })
    }
}

impl Connector {
    async fn connect(self) -> Result<UpstreamIo, BoxError> {
        let route = &self.route;
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "connect timed out");
        let addrs: Vec<SocketAddr> = tokio::time::timeout_at(
            deadline,
            tokio::net::lookup_host((route.host.as_str(), route.port)),
        )
        .await
        .map_err(|_| timed_out())??
        .collect();
        if let Some(addr) = addrs
            .iter()
            .find(|a| is_own_listener(**a, &self.own_listeners))
        {
            return Err(format!("{addr} is the proxy's own listener").into());
        }
        let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(&addrs[..]))
            .await
            .map_err(|_| timed_out())??;
        let _ = tcp.set_nodelay(true);
        if !route.tls {
            return Ok(UpstreamIo {
                io: Io::Plain(TokioIo::new(tcp)),
                h2: false,
            });
        }
        let name = ServerName::try_from(route.server_name.clone())?;
        let tls = tokio::time::timeout_at(deadline, self.tls.connect(name, tcp))
            .await
            .map_err(|_| timed_out())??;
        let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok(UpstreamIo {
            io: Io::Tls(Box::new(TokioIo::new(tls))),
            h2,
        })
    }
}

/// An upstream connection, telling hyper-util whether h2 was negotiated.
pub struct UpstreamIo {
    io: Io,
    h2: bool,
}

enum Io {
    Tls(Box<TokioIo<tokio_rustls::client::TlsStream<TcpStream>>>),
    Plain(TokioIo<TcpStream>),
}

/// `$io.$method($args)` on whichever connection it is.
macro_rules! on_io {
    ($io:expr, $method:ident($($arg:expr),*)) => {
        match $io {
            Io::Tls(io) => Pin::new(io.as_mut()).$method($($arg),*),
            Io::Plain(io) => Pin::new(io).$method($($arg),*),
        }
    };
}

impl Connection for UpstreamIo {
    fn connected(&self) -> Connected {
        let connected = Connected::new();
        if self.h2 {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

impl hyper::rt::Read for UpstreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        on_io!(&mut self.get_mut().io, poll_read(cx, buf))
    }
}

impl hyper::rt::Write for UpstreamIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        on_io!(&mut self.get_mut().io, poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        on_io!(&mut self.get_mut().io, poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        on_io!(&mut self.get_mut().io, poll_shutdown(cx))
    }

    fn is_write_vectored(&self) -> bool {
        match &self.io {
            Io::Tls(io) => io.is_write_vectored(),
            Io::Plain(io) => io.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        on_io!(&mut self.get_mut().io, poll_write_vectored(cx, bufs))
    }
}
