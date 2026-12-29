//! The app side: sends a request through the proxy under test, as an app behind an
//! explicit HTTPS proxy does.

use crate::ca::{certs_from_pem, issuer_cn};
use crate::rt;
use futures_util::{SinkExt, StreamExt};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Bytes, Frame};
use hyper::Request;
pub use hyper::{HeaderMap, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

/// How long one request may take, CONNECT to the last body byte.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// A request. `headers` should hold `host`: it becomes the Host header (HTTP/1.1) or the
/// `:authority` (h2). Without one, the SNI (or the upstream address) is used.
#[derive(Clone, Debug)]
pub struct Req {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// `HTTP_11` offers ALPN http/1.1 only; `HTTP_2` offers h2 only.
    pub version: Version,
    /// Offsets into `body` where a new piece starts (see `split_at`). Empty: one piece,
    /// sent with a content-length.
    pub split_at: Vec<usize>,
}

impl Req {
    /// `POST path` to `host`, `content-type: application/json`, HTTP/1.1.
    pub fn post_json(host: &str, path: &str, body: Vec<u8>) -> Req {
        Req {
            method: "POST".into(),
            path: path.into(),
            headers: vec![
                ("host".into(), host.into()),
                ("content-type".into(), "application/json".into()),
            ],
            body,
            version: Version::HTTP_11,
            split_at: Vec::new(),
        }
    }

    /// `GET path` from `host`, HTTP/1.1.
    pub fn get(host: &str, path: &str) -> Req {
        Req {
            method: "GET".into(),
            path: path.into(),
            headers: vec![("host".into(), host.into())],
            body: Vec::new(),
            version: Version::HTTP_11,
            split_at: Vec::new(),
        }
    }

    /// The same request over another HTTP version.
    pub fn with_version(mut self, version: Version) -> Req {
        self.version = version;
        self
    }

    /// The same request with one more header.
    pub fn with_header(mut self, name: &str, value: &str) -> Req {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// The same request with its body sent in pieces, cut at these offsets (ascending,
    /// inside the body): one h2 DATA frame or one HTTP/1.1 chunk per piece
    /// (`transfer-encoding: chunked`, no content-length), with `PIECE_GAP` between them so
    /// no layer below can join them.
    pub fn split_at(mut self, offsets: &[usize]) -> Req {
        assert!(
            offsets.windows(2).all(|w| w[0] < w[1])
                && offsets.iter().all(|&o| o > 0 && o < self.body.len()),
            "split offsets must be ascending and inside the body"
        );
        self.split_at = offsets.to_vec();
        self
    }

    /// The body's pieces, as `split_at` cuts it.
    pub fn pieces(&self) -> Vec<&[u8]> {
        let mut bounds = vec![0];
        bounds.extend(&self.split_at);
        bounds.push(self.body.len());
        bounds.windows(2).map(|w| &self.body[w[0]..w[1]]).collect()
    }

    fn host(&self) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.as_str())
    }
}

/// What the client got back.
#[derive(Clone, Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    /// Common name of the issuer of the certificate the client was shown: the ai-dlp CA
    /// when the proxy intercepted, the upstream's CA when it passed the connection through.
    pub peer_cert_issuer_cn: String,
    pub version: Version,
    /// Each piece of the body as it arrived: when (from the moment the response head
    /// arrived) and how many bytes. Shows whether a response was streamed or buffered.
    pub body_frames: Vec<(Duration, usize)>,
    /// The client's own TCP port (what the proxy's events name as `port`).
    pub local_port: u16,
}

/// The pause between the pieces of a split request body.
pub const PIECE_GAP: Duration = Duration::from_millis(50);

/// Sends requests through one proxy, trusting a set of roots (PEM).
#[derive(Clone, Debug)]
pub struct Client {
    /// None: no explicit proxy; the app connects to the destination itself (the full tier,
    /// where the firewall redirects the connection to the proxy).
    proxy: Option<SocketAddr>,
    roots: Vec<String>,
}

impl Client {
    /// A client for the proxy at `proxy` that trusts `roots`.
    pub fn new(proxy: SocketAddr, roots: Vec<String>) -> Client {
        Client {
            proxy: Some(proxy),
            roots,
        }
    }

    /// A client that connects straight to the destination (no CONNECT), as an app does
    /// when the system redirects its traffic (the full tier).
    pub fn direct(roots: Vec<String>) -> Client {
        Client { proxy: None, roots }
    }

    /// `CONNECT to`, TLS with `sni` (none: no SNI is sent), then `req`. Panics on any error.
    pub fn send(&self, sni: Option<&str>, to: SocketAddr, req: Req) -> Resp {
        self.try_send(sni, to, req)
            .unwrap_or_else(|e| panic!("request through the proxy failed: {e}"))
    }

    /// Like `send`, with the error (refused certificate, closed connection, timeout) as a value.
    pub fn try_send(&self, sni: Option<&str>, to: SocketAddr, req: Req) -> Result<Resp, String> {
        self.exchange(REQUEST_TIMEOUT, &self.roots, sni, to, req)
    }

    /// Like `send`, trusting `roots` instead of the world's CA (passthrough checks).
    pub fn send_trusting(
        &self,
        roots: &[String],
        sni: Option<&str>,
        to: SocketAddr,
        req: Req,
    ) -> Resp {
        self.try_send_trusting(roots, sni, to, req)
            .unwrap_or_else(|e| panic!("request through the proxy failed: {e}"))
    }

    /// Like `send_trusting`, with the error as a value.
    pub fn try_send_trusting(
        &self,
        roots: &[String],
        sni: Option<&str>,
        to: SocketAddr,
        req: Req,
    ) -> Result<Resp, String> {
        self.exchange(REQUEST_TIMEOUT, roots, sni, to, req)
    }

    /// Like `try_send_trusting`, giving up after `timeout` instead of `REQUEST_TIMEOUT`.
    pub fn try_send_trusting_within(
        &self,
        timeout: Duration,
        roots: &[String],
        sni: Option<&str>,
        to: SocketAddr,
        req: Req,
    ) -> Result<Resp, String> {
        self.exchange(timeout, roots, sni, to, req)
    }

    /// `CONNECT to`, TLS with `sni` and h2, then every request of `reqs` at once as its own
    /// stream of that ONE h2 connection (each `Req` must ask for h2). The responses come
    /// back in `reqs` order. Panics on any error.
    pub fn send_h2_streams(&self, sni: Option<&str>, to: SocketAddr, reqs: Vec<Req>) -> Vec<Resp> {
        assert!(
            reqs.iter().all(|r| r.version == Version::HTTP_2),
            "send_h2_streams sends h2 requests only"
        );
        let config = tls_config(&self.roots, sni.is_some(), Version::HTTP_2)
            .unwrap_or_else(|e| panic!("h2 TLS config: {e}"));
        let fut = exchange_h2_streams(self.proxy, config, sni.map(str::to_string), to, reqs);
        rt().block_on(async {
            tokio::time::timeout(REQUEST_TIMEOUT, fut)
                .await
                .map_err(|_| format!("timed out after {REQUEST_TIMEOUT:?}"))?
        })
        .unwrap_or_else(|e| panic!("h2 streams through the proxy failed: {e}"))
    }

    /// `CONNECT to`, TLS with `sni` (HTTP/1.1 only), then a WebSocket upgrade of `path` on
    /// host `sni`. Panics on any error.
    pub fn websocket(&self, sni: &str, to: SocketAddr, path: &str) -> WsConn {
        let config = tls_config(&self.roots, true, Version::HTTP_11)
            .unwrap_or_else(|e| panic!("websocket TLS config: {e}"));
        let fut = ws_connect(self.proxy, config, sni.to_string(), to, path.to_string());
        let ws = rt()
            .block_on(async {
                tokio::time::timeout(REQUEST_TIMEOUT, fut)
                    .await
                    .map_err(|_| "timed out".to_string())?
            })
            .unwrap_or_else(|e| panic!("websocket through the proxy failed: {e}"));
        WsConn { ws }
    }

    fn exchange(
        &self,
        timeout: Duration,
        roots: &[String],
        sni: Option<&str>,
        to: SocketAddr,
        req: Req,
    ) -> Result<Resp, String> {
        let config = tls_config(roots, sni.is_some(), req.version)?;
        let fut = exchange(self.proxy, config, sni.map(str::to_string), to, req);
        rt().block_on(async {
            tokio::time::timeout(timeout, fut)
                .await
                .map_err(|_| format!("timed out after {timeout:?}"))?
        })
    }
}

fn tls_config(pems: &[String], send_sni: bool, version: Version) -> Result<ClientConfig, String> {
    let mut roots = RootCertStore::empty();
    for pem in pems {
        for cert in certs_from_pem(pem) {
            roots.add(cert).map_err(|e| format!("bad root: {e}"))?;
        }
    }
    let mut config = ClientConfig::builder_with_provider(crate::tls_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.enable_sni = send_sni;
    config.alpn_protocols = if version == Version::HTTP_2 {
        vec![b"h2".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(config)
}

async fn exchange(
    proxy: Option<SocketAddr>,
    config: ClientConfig,
    sni: Option<String>,
    to: SocketAddr,
    req: Req,
) -> Result<Resp, String> {
    let version = req.version;
    let conn = open(proxy, config, sni, to, version).await?;
    let request = build_request(&conn, req)?;
    let io = TokioIo::new(conn.tls);
    let response = if conn.h2 {
        let (mut sender, c) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .max_header_list_size(crate::MAX_HEADER_LIST)
            .handshake(io)
            .await
            .map_err(|e| format!("h2 handshake: {e}"))?;
        tokio::spawn(c);
        sender.send_request(request).await
    } else {
        let (mut sender, c) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("http/1.1 handshake: {e}"))?;
        tokio::spawn(c);
        sender.send_request(request).await
    }
    .map_err(|e| format!("send request: {e}"))?;
    read_response(response, &conn.issuer, conn.local_port).await
}

/// `reqs` (all h2) as concurrent streams of ONE h2 connection: CONNECT, TLS, one h2
/// handshake, then every request sent at once. The responses come back in `reqs` order.
async fn exchange_h2_streams(
    proxy: Option<SocketAddr>,
    config: ClientConfig,
    sni: Option<String>,
    to: SocketAddr,
    reqs: Vec<Req>,
) -> Result<Vec<Resp>, String> {
    let conn = open(proxy, config, sni, to, Version::HTTP_2).await?;
    let requests = reqs
        .into_iter()
        .map(|req| build_request(&conn, req))
        .collect::<Result<Vec<_>, _>>()?;
    let (sender, c) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(conn.tls))
            .await
            .map_err(|e| format!("h2 handshake: {e}"))?;
    tokio::spawn(c);
    let (issuer, local_port) = (conn.issuer, conn.local_port);
    let streams = requests.into_iter().enumerate().map(|(i, request)| {
        let mut sender = sender.clone();
        let issuer = issuer.clone();
        async move {
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| format!("stream {i}: send request: {e}"))?;
            read_response(response, &issuer, local_port)
                .await
                .map_err(|e| format!("stream {i}: {e}"))
        }
    });
    futures_util::future::join_all(streams)
        .await
        .into_iter()
        .collect()
}

/// A TLS connection to `to` through the proxy (or straight to it).
struct Open {
    tls: tokio_rustls::client::TlsStream<TcpStream>,
    h2: bool,
    issuer: String,
    local_port: u16,
    sni: Option<String>,
    to: SocketAddr,
}

/// `CONNECT to` (when there is a proxy), then TLS with `sni`; checks that the server chose
/// the protocol `version` asks for.
async fn open(
    proxy: Option<SocketAddr>,
    config: ClientConfig,
    sni: Option<String>,
    to: SocketAddr,
    version: Version,
) -> Result<Open, String> {
    let tcp = match proxy {
        Some(proxy) => {
            let mut tcp = TcpStream::connect(proxy)
                .await
                .map_err(|e| format!("connect to the proxy {proxy}: {e}"))?;
            tcp.set_nodelay(true).ok();
            tcp.write_all(format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n").as_bytes())
                .await
                .map_err(|e| format!("send CONNECT: {e}"))?;
            let head = read_head(&mut tcp).await?;
            let status_line = head.lines().next().unwrap_or_default();
            if status_line.split_whitespace().nth(1) != Some("200") {
                return Err(format!("CONNECT {to} refused: {status_line}"));
            }
            tcp
        }
        None => {
            let tcp = TcpStream::connect(to)
                .await
                .map_err(|e| format!("connect to {to}: {e}"))?;
            tcp.set_nodelay(true).ok();
            tcp
        }
    };
    let local_port = tcp.local_addr().map(|a| a.port()).unwrap_or(0);

    // The name the certificate is checked against: the SNI, else (an app that connects by
    // address and sends no name) the address.
    let verify_name = sni.clone().unwrap_or_else(|| to.ip().to_string());
    let server_name = ServerName::try_from(verify_name.clone())
        .map_err(|e| format!("server name {verify_name:?}: {e}"))?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS handshake (as {verify_name}): {e}"))?;
    let issuer = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|cert| issuer_cn(cert))
        .unwrap_or_default();
    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    if h2 != (version == Version::HTTP_2) {
        return Err(format!(
            "asked for {:?}, the server chose {}",
            version,
            if h2 { "h2" } else { "http/1.1" }
        ));
    }
    Ok(Open {
        tls,
        h2,
        issuer,
        local_port,
        sni,
        to,
    })
}

/// `req` as hyper sends it on `conn`.
fn build_request(conn: &Open, req: Req) -> Result<Request<BoxBody<Bytes, Infallible>>, String> {
    let h2 = conn.h2;
    let authority = req
        .host()
        .map(str::to_string)
        .or(conn.sni.clone())
        .unwrap_or_else(|| conn.to.to_string());
    let mut builder = Request::builder()
        .method(req.method.as_str())
        .version(req.version);
    builder = if h2 {
        builder.uri(format!("https://{authority}{}", req.path))
    } else {
        builder.uri(req.path.as_str())
    };
    for (name, value) in &req.headers {
        if h2 && name.eq_ignore_ascii_case("host") {
            continue; // h2 carries it as :authority
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    if !h2 && req.host().is_none() {
        builder = builder.header("host", authority.as_str());
    }
    let body: BoxBody<Bytes, Infallible> = if req.split_at.is_empty() {
        Full::new(Bytes::from(req.body)).boxed()
    } else {
        let pieces: Vec<Bytes> = req
            .pieces()
            .into_iter()
            .map(Bytes::copy_from_slice)
            .collect();
        let frames = futures_util::stream::iter(pieces.into_iter().enumerate()).then(
            |(i, piece)| async move {
                if i > 0 {
                    tokio::time::sleep(PIECE_GAP).await;
                }
                Ok::<_, Infallible>(Frame::data(piece))
            },
        );
        BodyExt::boxed(StreamBody::new(frames))
    };
    builder
        .body(body)
        .map_err(|e| format!("build request: {e}"))
}

/// The response head and its whole body, with when each body piece arrived.
async fn read_response(
    response: hyper::Response<hyper::body::Incoming>,
    issuer: &str,
    local_port: u16,
) -> Result<Resp, String> {
    let (parts, mut incoming) = response.into_parts();
    let head_at = Instant::now();
    let (mut body, mut body_frames) = (Vec::new(), Vec::new());
    while let Some(frame) = incoming.frame().await {
        let frame = frame.map_err(|e| format!("read response body: {e}"))?;
        if let Ok(data) = frame.into_data() {
            if !data.is_empty() {
                body_frames.push((head_at.elapsed(), data.len()));
                body.extend_from_slice(&data);
            }
        }
    }
    Ok(Resp {
        status: parts.status.as_u16(),
        headers: parts.headers,
        body,
        peer_cert_issuer_cn: issuer.to_string(),
        version: parts.version,
        body_frames,
        local_port,
    })
}

/// The proxy's answer to CONNECT, up to the blank line (byte by byte: nothing after it is consumed).
async fn read_head(tcp: &mut TcpStream) -> Result<String, String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 {
            return Err("CONNECT answer too long".into());
        }
        match tcp.read(&mut byte).await {
            Ok(0) => {
                return Err(format!(
                    "the proxy closed the connection after CONNECT ({} bytes)",
                    head.len()
                ))
            }
            Ok(_) => head.push(byte[0]),
            Err(e) => return Err(format!("read CONNECT answer: {e}")),
        }
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// A message the client received on a WebSocket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsMsg {
    Text(String),
    Binary(Vec<u8>),
}

/// A WebSocket opened through the proxy.
pub struct WsConn {
    ws: WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
}

impl WsConn {
    pub fn send_text(&mut self, text: &str) {
        rt().block_on(self.ws.send(Message::text(text)))
            .unwrap_or_else(|e| panic!("send a WebSocket text frame: {e}"));
    }

    pub fn send_binary(&mut self, data: &[u8]) {
        rt().block_on(self.ws.send(Message::binary(data.to_vec())))
            .unwrap_or_else(|e| panic!("send a WebSocket binary frame: {e}"));
    }

    /// The next text or binary message, or `None` if none arrives within `timeout` or the
    /// connection ends.
    pub fn recv(&mut self, timeout: Duration) -> Option<WsMsg> {
        rt().block_on(async {
            tokio::time::timeout(timeout, async {
                while let Some(Ok(msg)) = self.ws.next().await {
                    match msg {
                        Message::Text(t) => return Some(WsMsg::Text(t.as_str().to_string())),
                        Message::Binary(b) => return Some(WsMsg::Binary(b.to_vec())),
                        Message::Close(_) => return None,
                        _ => {}
                    }
                }
                None
            })
            .await
            .unwrap_or(None)
        })
    }
}

async fn ws_connect(
    proxy: Option<SocketAddr>,
    config: ClientConfig,
    sni: String,
    to: SocketAddr,
    path: String,
) -> Result<WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>, String> {
    // Without an explicit proxy, straight there: the firewall redirects it.
    let first = proxy.unwrap_or(to);
    let mut tcp = TcpStream::connect(first)
        .await
        .map_err(|e| format!("connect to {first}: {e}"))?;
    tcp.set_nodelay(true).ok();
    if proxy.is_some() {
        tcp.write_all(format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n").as_bytes())
            .await
            .map_err(|e| format!("send CONNECT: {e}"))?;
        let head = read_head(&mut tcp).await?;
        let status_line = head.lines().next().unwrap_or_default();
        if status_line.split_whitespace().nth(1) != Some("200") {
            return Err(format!("CONNECT {to} refused: {status_line}"));
        }
    }
    let server_name =
        ServerName::try_from(sni.clone()).map_err(|e| format!("server name {sni:?}: {e}"))?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS handshake (as {sni}): {e}"))?;
    let request = format!("wss://{sni}{path}")
        .into_client_request()
        .map_err(|e| format!("build the upgrade request: {e}"))?;
    let (ws, _) = tokio_tungstenite::client_async(request, tls)
        .await
        .map_err(|e| format!("WebSocket upgrade: {e}"))?;
    Ok(ws)
}
