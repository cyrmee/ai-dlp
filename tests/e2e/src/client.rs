//! The app side: sends a request through the proxy under test, as an app behind an
//! explicit HTTPS proxy does.

use crate::ca::{certs_from_pem, issuer_cn};
use crate::rt;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::Request;
pub use hyper::{HeaderMap, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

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
}

/// Sends requests through one proxy, trusting a set of roots (PEM).
#[derive(Clone, Debug)]
pub struct Client {
    proxy: SocketAddr,
    roots: Vec<String>,
}

impl Client {
    /// A client for the proxy at `proxy` that trusts `roots`.
    pub fn new(proxy: SocketAddr, roots: Vec<String>) -> Client {
        Client { proxy, roots }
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
    proxy: SocketAddr,
    config: ClientConfig,
    sni: Option<String>,
    to: SocketAddr,
    req: Req,
) -> Result<Resp, String> {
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

    // The name the certificate is checked against: the SNI, else the Host, else the address.
    let verify_name = sni
        .clone()
        .or_else(|| req.host().map(str::to_string))
        .unwrap_or_else(|| to.ip().to_string());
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
    if h2 != (req.version == Version::HTTP_2) {
        return Err(format!(
            "asked for {:?}, the server chose {}",
            req.version,
            if h2 { "h2" } else { "http/1.1" }
        ));
    }

    let authority = req
        .host()
        .map(str::to_string)
        .or(sni)
        .unwrap_or_else(|| to.to_string());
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
    let request = builder
        .body(Full::new(Bytes::from(req.body)))
        .map_err(|e| format!("build request: {e}"))?;

    let io = TokioIo::new(tls);
    let response = if h2 {
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .map_err(|e| format!("h2 handshake: {e}"))?;
        tokio::spawn(conn);
        sender.send_request(request).await
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("http/1.1 handshake: {e}"))?;
        tokio::spawn(conn);
        sender.send_request(request).await
    }
    .map_err(|e| format!("send request: {e}"))?;
    let (parts, body) = response.into_parts();
    let body = body
        .collect()
        .await
        .map_err(|e| format!("read response body: {e}"))?
        .to_bytes()
        .to_vec();
    Ok(Resp {
        status: parts.status.as_u16(),
        headers: parts.headers,
        body,
        peer_cert_issuer_cn: issuer,
        version: parts.version,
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
