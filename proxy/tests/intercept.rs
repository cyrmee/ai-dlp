//! Interception through a running proxy (the CONNECT front-end, so test-harness only): the
//! CA's leaf certificates, upstream TLS, the relay path, and the scan hook: what must be
//! inspected leaves only redacted, and never when it cannot be scanned.
//!
//! Each test has its own proxy, CA (ECDSA, quick to make; ca.rs's unit tests and the e2e
//! suite cover make_ca.py's RSA-3072 CA), upstream CA and TLS upstream, all on 127.0.0.1.
#![cfg(feature = "test-harness")]

mod common;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::{Request, Response, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxy::Config;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::convert::Infallible;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CA_CN: &str = "ai-dlp intercept test CA";
const UPSTREAM_CN: &str = "intercept test upstream CA";
/// What the proxy's CA may vouch for: `other.test` is relayed but not covered.
const CA_DOMAINS: [&str; 3] = ["anthropic.com", "relay.test", "cover.test"];
const DOMAINS_TXT: &str = "anthropic.com\nrelay relay.test\nrelay other.test\n";

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    proxy::ca::provider()
}

/// A CA certificate and its key: the proxy's (name constrained) or the upstream's.
struct TestCa {
    key: rcgen::KeyPair,
    cert: rcgen::Certificate,
    params: rcgen::CertificateParams,
    /// Its common name: the name it was made with, made unique (`common::unique_cn`).
    cn: String,
}

impl TestCa {
    fn new(cn: &str, constrained_to: &[&str]) -> TestCa {
        let cn = common::unique_cn(cn);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn.as_str());
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        if !constrained_to.is_empty() {
            params.name_constraints = Some(rcgen::NameConstraints {
                permitted_subtrees: constrained_to
                    .iter()
                    .map(|d| rcgen::GeneralSubtree::DnsName(d.to_string()))
                    .collect(),
                excluded_subtrees: vec![],
            });
        }
        let cert = params.self_signed(&key).unwrap();
        TestCa {
            key,
            cert,
            params,
            cn,
        }
    }

    /// What `mitmproxy-ca.pem` holds: the key, then the certificate.
    fn pem_with_key(&self) -> String {
        format!("{}{}", self.key.serialize_pem(), self.cert.pem())
    }

    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    /// A server certificate for `names` (DNS names or addresses) and its key.
    fn leaf(&self, names: &[&str]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        (vec![cert.der().clone()], key)
    }
}

/// One request as the upstream got it.
#[derive(Clone, Debug)]
struct Recorded {
    version: Version,
    host: Option<String>,
    path: String,
    body: Vec<u8>,
    /// The request carried an Upgrade header.
    upgrade: bool,
}

/// What the upstream answers: the response body for /json, or 5 server-sent events 400 ms
/// apart for /sse.
const JSON_REPLY: &[u8] = br#"{"content":[{"type":"text","text":"answer kept as sent"}]}"#;
const SSE_EVENTS: usize = 5;
const SSE_GAP: Duration = Duration::from_millis(400);

fn sse_event(i: usize) -> Vec<u8> {
    format!("event: tick\ndata: {{\"n\":{i}}}\n\n").into_bytes()
}

/// A TLS upstream on 127.0.0.1 with a certificate from its own CA, speaking h2 or
/// HTTP/1.1 as the client negotiates.
struct Upstream {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    recorded: Arc<Mutex<Vec<Recorded>>>,
}

impl Upstream {
    fn start(ca: &TestCa) -> Upstream {
        let (chain, key) = ca.leaf(&[
            "relay.test",
            "other.test",
            "api.anthropic.com",
            "cover.test",
            "127.0.0.1",
        ]);
        let mut config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let (count, record) = (connections.clone(), recorded.clone());
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                while let Ok((tcp, _)) = listener.accept().await {
                    count.fetch_add(1, Ordering::SeqCst);
                    let (acceptor, record) = (acceptor.clone(), record.clone());
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let service = hyper::service::service_fn(move |req| {
                            let record = record.clone();
                            async move { Ok::<_, Infallible>(answer(req, record).await) }
                        });
                        let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), service)
                            .await;
                    });
                }
            });
        });
        Upstream {
            addr,
            connections,
            recorded,
        }
    }

    fn requests(&self) -> Vec<Recorded> {
        self.recorded.lock().unwrap().clone()
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type TestBody = http_body_util::combinators::BoxBody<Bytes, BoxError>;

async fn answer(req: Request<Incoming>, record: Arc<Mutex<Vec<Recorded>>>) -> Response<TestBody> {
    let version = req.version();
    let host = if version == Version::HTTP_2 {
        req.uri().authority().map(|a| a.to_string())
    } else {
        req.headers()
            .get("host")
            .map(|h| h.to_str().unwrap().to_string())
    };
    let path = req.uri().path().to_string();
    let upgrade = req.headers().contains_key("upgrade");
    let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
    record.lock().unwrap().push(Recorded {
        version,
        host,
        path: path.clone(),
        body,
        upgrade,
    });
    if path == "/sse" {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            for i in 0..SSE_EVENTS {
                if i > 0 {
                    tokio::time::sleep(SSE_GAP).await;
                }
                if tx
                    .send(Ok(Frame::data(Bytes::from(sse_event(i)))))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        let mut resp = Response::new(ChannelBody(rx).boxed());
        resp.headers_mut()
            .insert("content-type", "text/event-stream".parse().unwrap());
        return resp;
    }
    // h2 stream ends: /reset fails after its first piece (the stream is reset), /trailers
    // ends with trailers.
    if path == "/reset" || path == "/trailers" {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let reset = path == "/reset";
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(Frame::data(Bytes::from_static(b"first piece "))))
                .await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            let last = if reset {
                Err("the upstream gives up mid-body".to_string())
            } else {
                let mut trailers = hyper::HeaderMap::new();
                trailers.insert("x-checksum", "1234".parse().unwrap());
                Ok(Frame::trailers(trailers))
            };
            let _ = tx.send(last).await;
        });
        return Response::new(ChannelBody(rx).boxed());
    }
    let full = Full::new(Bytes::from_static(JSON_REPLY)).map_err(|never| match never {});
    let mut resp = Response::new(full.boxed());
    resp.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    resp
}

/// A response body fed by a channel, one frame (or error) per message.
struct ChannelBody(tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, String>>);

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.get_mut()
            .0
            .poll_recv(cx)
            .map(|b| b.map(|b| b.map_err(Into::into)))
    }
}

/// A proxy on a loopback port of its own, in this process, with its CA in a scratch
/// confdir (removed when the test ends), DOMAINS_TXT as its domains, and the upstream CA
/// trusted upstream.
fn start_proxy(ca: &TestCa, upstream_ca: &TestCa) -> (SocketAddr, common::Scratch) {
    let dir = common::Scratch::new_in("intercept", env!("CARGO_TARGET_TMPDIR"));
    let addr = start_proxy_in(&dir, Some(ca), upstream_ca);
    (addr, dir)
}

/// [`start_proxy`] in `dir`, with `ca` as the signing CA (None: no CA file yet).
fn start_proxy_in(dir: &std::path::Path, ca: Option<&TestCa>, upstream_ca: &TestCa) -> SocketAddr {
    if let Some(ca) = ca {
        std::fs::write(dir.join("mitmproxy-ca.pem"), ca.pem_with_key()).unwrap();
    }
    let upstream_ca_file = dir.join("upstream-ca.pem");
    std::fs::write(&upstream_ca_file, upstream_ca.cert.pem()).unwrap();
    std::fs::write(dir.join("domains.txt"), DOMAINS_TXT).unwrap();
    let vars = common::vars(dir, &[]);
    let mut config = Config::from_vars(dir.to_path_buf(), vars).unwrap();
    config.extra_upstream_ca = Some(upstream_ca_file);
    config.address_lookup = false;
    // Bound here and kept open: the port is the proxy's from the start (R-3.16), and a
    // connection made before it serves waits in the backlog.
    let (listener, addr) = common::loopback_listener();
    let bound = proxy::Bound {
        connect: vec![listener],
        transparent: vec![],
    };
    std::thread::spawn(move || {
        let e = proxy::run_bound_blocking(config, bound);
        panic!("the proxy stopped: {e:?}");
    });
    addr
}

/// What the client got.
#[derive(Debug)]
struct Got {
    status: u16,
    version: Version,
    issuer_cn: String,
    body: Vec<u8>,
    /// When each body frame arrived.
    frames: Vec<Instant>,
    content_type: Option<String>,
}

/// One request through the proxy: CONNECT to `to`, TLS with `sni` trusting `roots`, then
/// `path` over h2 or HTTP/1.1 with `host` as the Host (or :authority).
#[allow(clippy::too_many_arguments)]
async fn send(
    proxy: SocketAddr,
    to: SocketAddr,
    sni: &str,
    roots: &[CertificateDer<'static>],
    h2: bool,
    host: &str,
    path: &str,
    body: &[u8],
) -> Result<Got, String> {
    send_with(proxy, to, sni, roots, h2, host, path, body, &[]).await
}

/// [`send`], with `extra` headers after the others (a second Host, say). A `path` that is
/// an absolute URL is sent as it is (HTTP/1.1 absolute-form; h2 :authority from it).
#[allow(clippy::too_many_arguments)]
async fn send_with(
    proxy: SocketAddr,
    to: SocketAddr,
    sni: &str,
    roots: &[CertificateDer<'static>],
    h2: bool,
    host: &str,
    path: &str,
    body: &[u8],
    extra: &[(&str, &str)],
) -> Result<Got, String> {
    let mut tcp = tokio::net::TcpStream::connect(proxy)
        .await
        .map_err(|e| e.to_string())?;
    tcp.write_all(format!("CONNECT {to} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        if tcp.read(&mut b).await.map_err(|e| e.to_string())? == 0 {
            return Err("CONNECT: closed".into());
        }
        head.push(b[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"), "{head:?}");
    let mut store = rustls::RootCertStore::empty();
    for r in roots {
        store.add(r.clone()).unwrap();
    }
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    config.alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(sni.to_string()).unwrap(), tcp)
        .await
        .map_err(|e| format!("TLS: {e}"))?;
    let issuer_cn = {
        let cert = &tls.get_ref().1.peer_certificates().unwrap()[0];
        let (_, cert) = x509_parser::parse_x509_certificate(cert).unwrap();
        cert.issuer()
            .iter_common_name()
            .next()
            .map(|c| c.as_str().unwrap().to_string())
            .unwrap_or_default()
    };
    let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    assert_eq!(
        negotiated_h2, h2,
        "the client gets the protocol it asked for"
    );
    let io = TokioIo::new(tls);
    let body = Full::new(Bytes::copy_from_slice(body));
    let resp = if h2 {
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(conn);
        let uri = if path.starts_with('/') {
            format!("https://{host}{path}")
        } else {
            path.to_string()
        };
        let mut req = Request::post(uri)
            .version(Version::HTTP_2)
            .header("content-type", "application/json");
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        sender.send_request(req.body(body).unwrap()).await
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(conn);
        let mut req = Request::post(path)
            .header("host", host)
            .header("content-type", "application/json");
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        sender.send_request(req.body(body).unwrap()).await
    }
    .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let version = resp.version();
    let content_type = resp
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_string());
    let mut body = resp.into_body();
    let (mut bytes, mut frames) = (Vec::new(), Vec::new());
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(|e| e.to_string())?.into_data() {
            frames.push(Instant::now());
            bytes.extend_from_slice(&data);
        }
    }
    Ok(Got {
        status,
        version,
        issuer_cn,
        body: bytes,
        frames,
        content_type,
    })
}

struct World {
    ca: TestCa,
    upstream_ca: TestCa,
    upstream: Upstream,
    proxy: SocketAddr,
    /// The proxy's scratch folder (its events.jsonl).
    dir: common::Scratch,
}

fn world() -> World {
    let ca = TestCa::new(CA_CN, &CA_DOMAINS);
    let upstream_ca = TestCa::new(UPSTREAM_CN, &[]);
    let upstream = Upstream::start(&upstream_ca);
    let (proxy, dir) = start_proxy(&ca, &upstream_ca);
    World {
        ca,
        upstream_ca,
        upstream,
        proxy,
        dir,
    }
}

impl World {
    /// The events written so far, as lines without their `time`.
    fn events(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("events.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| {
                let (_, rest) = l.split_once(", \"action\"").expect("an event line");
                format!("{{\"action\"{rest}")
            })
            .collect()
    }

    /// The events with this `action`, once there are `n` of them (up to 10 s).
    async fn events_of(&self, action: &str, n: usize) -> Vec<String> {
        let want = format!("{{\"action\": \"{action}\", ");
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            let found: Vec<_> = self
                .events()
                .into_iter()
                .filter(|e| e.starts_with(&want))
                .collect();
            if found.len() >= n || Instant::now() > until {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// A request trusting only the proxy's CA.
    async fn send(
        &self,
        sni: &str,
        h2: bool,
        host: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Got, String> {
        send(
            self.proxy,
            self.upstream.addr,
            sni,
            &[self.ca.der()],
            h2,
            host,
            path,
            body,
        )
        .await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn relayed_requests_are_intercepted_and_forwarded_unchanged() {
    let w = world();
    for (i, h2) in [false, true].into_iter().enumerate() {
        let body = format!(r#"{{"messages":[{{"role":"user","content":"request {i}"}}]}}"#);
        let got = w
            .send("relay.test", h2, "relay.test", "/json", body.as_bytes())
            .await
            .unwrap();
        assert_eq!(got.status, 200);
        assert_eq!(
            got.issuer_cn, w.ca.cn,
            "intercepted: the client sees the CA's leaf"
        );
        assert_eq!(
            got.version,
            if h2 {
                Version::HTTP_2
            } else {
                Version::HTTP_11
            }
        );
        assert_eq!(
            got.body, JSON_REPLY,
            "the response arrives as the upstream sent it"
        );
        let rec = &w.upstream.requests()[i];
        assert_eq!(rec.body, body.as_bytes(), "a relayed body is not changed");
        assert_eq!(rec.path, "/json");
        assert_eq!(rec.host.as_deref(), Some("relay.test"));
        assert_eq!(
            rec.version, got.version,
            "the upstream connection uses the client's protocol"
        );
    }
    // Pooled: the h1 and the h2 request each opened one upstream connection; a second h2
    // request reuses its connection.
    w.send("relay.test", true, "relay.test", "/json", b"{}")
        .await
        .unwrap();
    assert_eq!(w.upstream.connections.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn relayed_event_streams_are_streamed() {
    let w = world();
    for h2 in [false, true] {
        let got = w
            .send("relay.test", h2, "relay.test", "/sse", b"{}")
            .await
            .unwrap();
        assert_eq!(got.status, 200);
        let all: Vec<u8> = (0..SSE_EVENTS).flat_map(sse_event).collect();
        assert_eq!(got.body, all, "the events arrive whole and in order");
        let spread = *got.frames.last().unwrap() - got.frames[0];
        assert!(
            spread >= Duration::from_secs(1),
            "h2={h2}: buffered: first and last bytes arrived {spread:?} apart"
        );
    }
}

/// An AWS-style access key made at run time (the prefix is split so no scanner reads this
/// file as holding one): every scan rule set redacts it.
fn aws_key() -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    loop {
        let mut x = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
            ^ ((N.fetch_add(1, Ordering::SeqCst) as u64) << 48)
            ^ u64::from(std::process::id());
        let mut key = ["AK", "IA"].concat();
        for _ in 0..16 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            key.push(BASE32[(x % 32) as usize] as char);
        }
        // One the rules find (gitleaks' entropy floor), so a key that leaves is a bug.
        if common::findable_key(&key) {
            return key;
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn message_with(text: &str) -> Vec<u8> {
    format!(r#"{{"messages":[{{"role":"user","content":"{text}"}}]}}"#).into_bytes()
}

/// What must be inspected leaves only redacted: a listed server name, and on a relayed
/// connection a request naming a listed host (every host candidate gates it). A relayed
/// request is not changed. Requests whose host is ambiguous or malformed are refused.
#[tokio::test(flavor = "multi_thread")]
async fn inspected_requests_leave_only_redacted() {
    let w = world();
    let key = aws_key();
    let secret = message_with(&format!("key {key} here"));
    for h2 in [false, true] {
        for (sni, host) in [
            ("api.anthropic.com", "api.anthropic.com"),
            ("relay.test", "api.anthropic.com"),
        ] {
            let got = w.send(sni, h2, host, "/json", &secret).await.unwrap();
            assert_eq!(got.status, 200, "h2={h2} {sni} {host}");
            assert_eq!(got.issuer_cn, w.ca.cn);
            assert_eq!(got.body, JSON_REPLY);
        }
        // Relayed: forwarded as it is.
        let got = w
            .send("relay.test", h2, "relay.test", "/relayed", &secret)
            .await
            .unwrap();
        assert_eq!(got.status, 200);
    }
    // Every host a request names gates it, and a request whose host is ambiguous or
    // malformed is refused: 0.6.0 joins repeated Host values (so `relay.test,
    // api.anthropic.com` is inspected), and refuses an h2 :authority/host mismatch.
    let roots = [w.ca.der()];
    let to = w.upstream.addr;
    // (what, h2, host or :authority, path, extra headers)
    type Case<'a> = (&'a str, bool, &'a str, &'a str, &'a [(&'a str, &'a str)]);
    let cases: [Case; 7] = [
        (
            "h1, a second Host",
            false,
            "relay.test",
            "/json",
            &[("host", "api.anthropic.com")],
        ),
        (
            "h1, a Host that does not parse",
            false,
            "api.anthropic.com/",
            "/json",
            &[],
        ),
        (
            "h1, a listed absolute-form URI",
            false,
            "relay.test",
            "https://api.anthropic.com/json",
            &[],
        ),
        (
            "h2, a host header unlike :authority",
            true,
            "relay.test",
            "/json",
            &[("host", "api.anthropic.com")],
        ),
        (
            "h2, two host headers",
            true,
            "relay.test",
            "/json",
            &[("host", "relay.test"), ("host", "api.anthropic.com")],
        ),
        (
            "h2, two host headers, both the relay name",
            true,
            "relay.test",
            "/json",
            &[("host", "relay.test"), ("host", "relay.test")],
        ),
        (
            "h2, a listed :authority with a relay host",
            true,
            "api.anthropic.com",
            "/json",
            &[("host", "relay.test")],
        ),
    ];
    for (what, h2, host, path, extra) in cases {
        // An error (refused before an answer) is fine too: what counts is that nothing
        // left unredacted (checked below).
        if let Ok(got) = send_with(
            w.proxy,
            to,
            "relay.test",
            &roots,
            h2,
            host,
            path,
            &secret,
            extra,
        )
        .await
        {
            assert!(
                got.status == 400 || got.status == 200,
                "{what}: answered {}",
                got.status
            );
        }
    }
    // One strict grammar for every request authority (h1 Host, an absolute-form URI, h2
    // :authority and host): a DNS-style name, an IPv4 or bracketed IPv6 literal, and an
    // optional port 1-65535; no userinfo. Anything else is refused with 400, so a lenient
    // upstream can never route on a listed name hidden where the gate does not look.
    const BAD: [&str; 8] = [
        "api.anthropic.com@relay.test",
        "api.anthropic.com,relay.test",
        "api.anthropic.com;relay.test",
        "*",
        "relay.test:abc",
        "relay.test:0",
        "relay.test:65536",
        "relay.test api.anthropic.com",
    ];
    for bad in BAD {
        let uri = format!("https://{bad}/json");
        let host_too = [("host", bad)];
        let forms: [Case; 4] = [
            ("h1 Host", false, bad, "/json", &[]),
            ("h1 absolute-form URI", false, "relay.test", &uri, &[]),
            ("h2 :authority", true, "relay.test", &uri, &[]),
            (
                "h2 :authority and host",
                true,
                "relay.test",
                &uri,
                &host_too,
            ),
        ];
        for (what, h2, host, path, extra) in forms {
            if path.parse::<hyper::Uri>().is_err() {
                continue; // a client cannot even send that URI (a space in it)
            }
            let sent = send_with(
                w.proxy,
                to,
                "relay.test",
                &roots,
                h2,
                host,
                path,
                &secret,
                extra,
            )
            .await;
            // An error: the client could not send it, or the proxy closed. Fine as long as
            // nothing left (checked below).
            if let Ok(got) = sent {
                assert_eq!(got.status, 400, "{what} {bad:?}");
            }
        }
    }
    // The key left only in the relayed requests; every other request that reached the
    // upstream was redacted.
    let got = w.upstream.requests();
    let (relayed, inspected): (Vec<_>, Vec<_>) = got.iter().partition(|r| r.path == "/relayed");
    assert_eq!(relayed.len(), 2);
    assert!(relayed.iter().all(|r| r.body == secret));
    // 2 per protocol, and the listed absolute-form URI.
    assert_eq!(inspected.len(), 5, "{inspected:?}");
    for r in inspected {
        assert!(
            !contains(&r.body, key.as_bytes()),
            "an inspected request left with the key: {:?}",
            r.host
        );
        assert!(contains(&r.body, b"[REDACTED:"), "no marker");
        assert!(contains(&r.body, b"key "), "the rest of the body is kept");
    }
}

/// A request the engine declines or fails on is neither refused nor sent unscanned (Task
/// 7): the declined path or the last resort redacts it, on h1 and h2; with an unknown
/// content-encoding whose raw scan fails, the body is replaced by the removal note.
#[tokio::test(flavor = "multi_thread")]
async fn unscannable_requests_leave_only_redacted() {
    let w = world();
    let key = aws_key();
    let secret = message_with(&format!("key {key} here"));
    for h2 in [false, true] {
        for fault in ["decline", "fail"] {
            for encoding in ["identity", "x-unknown"] {
                let headers = [
                    ("x-ai-dlp-test-fault", fault),
                    ("content-encoding", encoding),
                ];
                let got = send_with(
                    w.proxy,
                    w.upstream.addr,
                    "api.anthropic.com",
                    &[w.ca.der()],
                    h2,
                    "api.anthropic.com",
                    "/json",
                    &secret,
                    &headers,
                )
                .await
                .unwrap();
                assert_eq!(got.status, 200, "h2={h2} {fault} {encoding}");
            }
        }
    }
    let got = w.upstream.requests();
    assert_eq!(got.len(), 8);
    for r in got {
        assert!(!contains(&r.body, key.as_bytes()), "the key left");
        assert!(
            contains(&r.body, b"[REDACTED:")
                || r.body
                    == b"[REDACTED: request content removed by ai-dlp, it could not be scanned]",
            "{:?}",
            String::from_utf8_lossy(&r.body)
        );
    }
}

/// `x-ai-dlp-echo: 1`: the proxy answers with the body as it would have left, and forwards
/// nothing (also when the content-encoding cannot be decoded, which 0.6.0 forwards).
#[tokio::test(flavor = "multi_thread")]
async fn echo_requests_are_answered_and_never_forwarded() {
    let w = world();
    let key = aws_key();
    let secret = message_with(&format!("key {key} here"));
    for h2 in [false, true] {
        let echo = [("x-ai-dlp-echo", "1")];
        let got = send_with(
            w.proxy,
            w.upstream.addr,
            "api.anthropic.com",
            &[w.ca.der()],
            h2,
            "api.anthropic.com",
            "/json",
            &secret,
            &echo,
        )
        .await
        .unwrap();
        assert_eq!(got.status, 200);
        assert_eq!(
            got.content_type.as_deref(),
            Some("application/octet-stream")
        );
        assert!(!contains(&got.body, key.as_bytes()));
        assert!(contains(&got.body, b"[REDACTED:"));
        let unknown = [("x-ai-dlp-echo", "1"), ("content-encoding", "x-unknown")];
        let got = send_with(
            w.proxy,
            w.upstream.addr,
            "api.anthropic.com",
            &[w.ca.der()],
            h2,
            "api.anthropic.com",
            "/json",
            &secret,
            &unknown,
        )
        .await
        .unwrap();
        assert_eq!(got.status, 200);
        assert_eq!(
            got.body,
            b"[REDACTED: request content removed by ai-dlp, it contained a secret]"
        );
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(w.upstream.connections.load(Ordering::SeqCst), 0);
    assert!(w.upstream.requests().is_empty());
}

/// One stream's answer on a shared h2 connection: (status, body, trailers), or the error.
type StreamResult = Result<(u16, Vec<u8>, Option<hyper::HeaderMap>), String>;

/// `paths` as concurrent streams of one h2 connection to a listed name.
async fn h2_streams(
    sender: &hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    paths: &[&str],
    body: &[u8],
) -> Vec<StreamResult> {
    let streams = paths.iter().map(|path| {
        let mut sender = sender.clone();
        let req = Request::post(format!("https://api.anthropic.com{path}"))
            .version(Version::HTTP_2)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::copy_from_slice(body)))
            .unwrap();
        async move {
            let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
            let status = resp.status().as_u16();
            let mut body = resp.into_body();
            let (mut bytes, mut trailers) = (Vec::new(), None);
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|e| format!("body: {e}"))?;
                match frame.into_data() {
                    Ok(data) => bytes.extend_from_slice(&data),
                    Err(frame) => trailers = frame.into_trailers().ok(),
                }
            }
            Ok((status, bytes, trailers))
        }
    });
    let mut out = Vec::new();
    for s in streams.collect::<Vec<_>>() {
        out.push(s);
    }
    let mut results = Vec::new();
    let handles: Vec<_> = out.into_iter().map(tokio::spawn).collect();
    for h in handles {
        results.push(h.await.unwrap());
    }
    results
}

/// On one h2 connection to a listed name: an upstream that resets a stream mid-body fails
/// that stream only, trailers come through, and the other streams (and a later one on the
/// same connection) are answered.
#[tokio::test(flavor = "multi_thread")]
async fn upstream_reset_and_trailers_leave_other_streams_alone() {
    let w = world();
    let mut tcp = tokio::net::TcpStream::connect(w.proxy).await.unwrap();
    tcp.write_all(format!("CONNECT {} HTTP/1.1\r\n\r\n", w.upstream.addr).as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        assert_eq!(tcp.read(&mut b).await.unwrap(), 1, "CONNECT: closed");
        head.push(b[0]);
    }
    let mut store = rustls::RootCertStore::empty();
    store.add(w.ca.der()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("api.anthropic.com").unwrap(), tcp)
        .await
        .unwrap();
    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let body = message_with("hello");
    let got = h2_streams(&sender, &["/reset", "/trailers", "/json", "/json"], &body).await;
    assert!(got[0].is_err(), "the reset stream: {:?}", got[0]);
    let (status, bytes, trailers) = got[1].clone().unwrap();
    assert_eq!(status, 200);
    assert_eq!(bytes, b"first piece ");
    assert_eq!(
        trailers.and_then(|t| t.get("x-checksum").cloned()),
        Some("1234".parse().unwrap()),
        "the trailers came through"
    );
    for other in &got[2..] {
        let (status, bytes, _) = other.clone().unwrap();
        assert_eq!((status, bytes.as_slice()), (200, JSON_REPLY));
    }
    // The connection still serves.
    let later = h2_streams(&sender, &["/json"], &body).await;
    assert_eq!(later[0].clone().unwrap().0, 200);
    assert_eq!(w.upstream.requests().len(), 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn uncovered_relay_domain_is_passed_through() {
    let w = world();
    // other.test is relayed in domains.txt but outside the CA's name constraint: passed
    // through, so the client sees the upstream's own certificate.
    let got = send(
        w.proxy,
        w.upstream.addr,
        "other.test",
        &[w.upstream_ca.der()],
        false,
        "other.test",
        "/json",
        b"{}",
    )
    .await
    .unwrap();
    assert_eq!(got.status, 200);
    assert_eq!(got.issuer_cn, w.upstream_ca.cn);
}

#[tokio::test(flavor = "multi_thread")]
async fn dead_upstream_gets_502_and_the_proxy_survives() {
    let w = world();
    // Refused for sure: a port just closed on 127.0.0.1 may be another test's by now.
    let dead = common::dead_addr();
    let started = Instant::now();
    let got = send(
        w.proxy,
        dead,
        "relay.test",
        &[w.ca.der()],
        false,
        "relay.test",
        "/json",
        b"{}",
    )
    .await
    .unwrap();
    assert_eq!(got.status, 502);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let got = w
        .send("relay.test", true, "relay.test", "/json", b"{}")
        .await
        .unwrap();
    assert_eq!(got.status, 200);
}

/// TLS to the proxy for `sni` over CONNECT to `to`, offering no ALPN.
async fn tls_without_alpn(
    proxy: SocketAddr,
    to: SocketAddr,
    sni: &str,
    roots: &[CertificateDer<'static>],
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let mut tcp = tokio::net::TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(format!("CONNECT {to} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        assert_eq!(tcp.read(&mut b).await.unwrap(), 1, "CONNECT: closed");
        head.push(b[0]);
    }
    let mut store = rustls::RootCertStore::empty();
    for r in roots {
        store.add(r.clone()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(sni.to_string()).unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), None);
    tls
}

/// A client that offers no ALPN speaks HTTP/1, as with mitmproxy: an h2 prior-knowledge
/// preface is not served as h2, and an HTTP/1.1 request is (to an HTTP/1.1 upstream).
#[tokio::test(flavor = "multi_thread")]
async fn client_without_alpn_gets_http1_only() {
    let w = world();
    let roots = [w.ca.der()];
    let mut tls = tls_without_alpn(w.proxy, w.upstream.addr, "relay.test", &roots).await;
    tls.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut reply)).await;
    assert!(
        reply.is_empty() || reply.starts_with(b"HTTP/1.1 "),
        "answered the h2 preface with {:?}",
        &reply[..reply.len().min(16)]
    );

    let tls = tls_without_alpn(w.proxy, w.upstream.addr, "relay.test", &roots).await;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = Request::post("/json")
        .header("host", "relay.test")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(w.upstream.requests()[0].version, Version::HTTP_11);
}

/// A client that sends its whole request and then shuts its write side (TLS close_notify,
/// then FIN) is still answered, on a relayed and on an inspected request, as mitmproxy
/// answers it. (hyper's HTTP/1 server, half-closes refused, dropped the request.)
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_half_closes_after_its_request_is_answered() {
    let w = world();
    let roots = [w.ca.der()];
    for (sni, path) in [
        ("relay.test", "/relayed"),
        ("api.anthropic.com", "/inspected"),
    ] {
        let mut tls = tls_without_alpn(w.proxy, w.upstream.addr, sni, &roots).await;
        let body = br#"{"messages":[]}"#;
        let head = format!(
            "POST {path} HTTP/1.1\r\nhost: {sni}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\n\r\n",
            body.len()
        );
        tls.write_all(head.as_bytes()).await.unwrap();
        tls.write_all(body).await.unwrap();
        tls.shutdown().await.unwrap();
        let mut reply = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut reply)).await;
        assert!(read.is_ok(), "{sni}: no answer in 10 s");
        assert!(
            reply.starts_with(b"HTTP/1.1 200"),
            "{sni}: answered {:?}",
            String::from_utf8_lossy(&reply[..reply.len().min(40)])
        );
        assert!(
            w.upstream.requests().iter().any(|r| r.path == path),
            "{sni}: not forwarded"
        );
    }
}

/// A transfer-coding other than chunked (hyper undoes chunked only) on an inspected
/// request: 501, and nothing is sent. A gzip transfer-coding would otherwise be scanned
/// still compressed and forwarded as it came.
#[tokio::test(flavor = "multi_thread")]
async fn other_transfer_codings_are_refused_on_inspected_requests() {
    let w = world();
    let key = aws_key();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, &message_with(&format!("key {key} here"))).unwrap();
    let gz = gz.finish().unwrap();
    for te in ["gzip, chunked", "identity, chunked", "deflate,chunked"] {
        let mut tls =
            tls_without_alpn(w.proxy, w.upstream.addr, "api.anthropic.com", &[w.ca.der()]).await;
        let mut req = format!(
            "POST /json HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Type: application/json\r\n\
             Transfer-Encoding: {te}\r\nConnection: close\r\n\r\n{:x}\r\n",
            gz.len()
        )
        .into_bytes();
        req.extend_from_slice(&gz);
        req.extend_from_slice(b"\r\n0\r\n\r\n");
        tls.write_all(&req).await.unwrap();
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut reply)).await;
        let reply = String::from_utf8_lossy(&reply);
        assert!(reply.starts_with("HTTP/1.1 501 "), "{te}: {reply}");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(w.upstream.requests().is_empty());
}

/// bz2 as a content-encoding (any name Python's codecs map to it, alone or in a list):
/// 0.6.0 decodes and scans it, the Rust proxy cannot decode it, so it refuses it (415)
/// rather than send it unscanned.
#[tokio::test(flavor = "multi_thread")]
async fn bz2_bodies_are_refused_on_inspected_requests() {
    let w = world();
    let secret = message_with(&format!("key {} here", aws_key()));
    for h2 in [false, true] {
        for encoding in ["bz2", "BZ2", "bz2_codec", "gzip, bz2", "bz2,identity"] {
            let got = send_with(
                w.proxy,
                w.upstream.addr,
                "api.anthropic.com",
                &[w.ca.der()],
                h2,
                "api.anthropic.com",
                "/json",
                &secret,
                &[("content-encoding", encoding)],
            )
            .await
            .unwrap();
            assert_eq!(got.status, 415, "h2={h2} {encoding}");
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(w.upstream.requests().is_empty());
}

/// R-2.15 rule 1: an encoded body is never forwarded as it came, even when the scan
/// changes nothing. It is re-encoded from the decoded content, so what is not content (gzip
/// header fields, a second member's header) never reaches the upstream, secret or not.
#[tokio::test(flavor = "multi_thread")]
async fn encoded_bodies_are_reencoded_from_the_content() {
    let w = world();
    let content = message_with("nothing secret in here");
    let gz = |b: flate2::GzBuilder, data: &[u8]| {
        let mut e = b.write(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut e, data).unwrap();
        e.finish().unwrap()
    };
    let named = gz(
        flate2::GzBuilder::new()
            .filename(&b"harmless-name-field"[..])
            .comment(&b"harmless-comment-field"[..])
            .extra(&b"harmless-extra-field"[..]),
        &content,
    );
    let mut two = gz(flate2::GzBuilder::new(), &content[..10]);
    two.extend(gz(
        flate2::GzBuilder::new().filename(&b"harmless-name-field"[..]),
        &content[10..],
    ));
    for (i, body) in [named, two].into_iter().enumerate() {
        let got = send_with(
            w.proxy,
            w.upstream.addr,
            "api.anthropic.com",
            &[w.ca.der()],
            i == 1,
            "api.anthropic.com",
            "/json",
            &body,
            &[("content-encoding", "gzip")],
        )
        .await
        .unwrap();
        assert_eq!(got.status, 200);
        let sent = &w.upstream.requests()[i].body;
        assert_ne!(sent, &body, "the body was forwarded as it came");
        assert!(!contains(sent, b"harmless"), "a header field was forwarded");
        let mut decoded = Vec::new();
        std::io::Read::read_to_end(
            &mut flate2::read::MultiGzDecoder::new(&sent[..]),
            &mut decoded,
        )
        .unwrap();
        assert_eq!(decoded, content);
        assert_eq!(sent[3], 0, "one member without header fields");
    }
}

/// R-2.18: a connection intercepted only because its destination is a learned AI address
/// (no server name, or ECH with an outer name) inspects every request on it, whatever its
/// Host.
#[tokio::test(flavor = "multi_thread")]
async fn address_forced_connection_inspects_every_request() {
    let w = world();
    let roots = [w.ca.der()];
    // Teaches the proxy 127.0.0.1: a request with a listed server name.
    let got = w
        .send(
            "api.anthropic.com",
            false,
            "api.anthropic.com",
            "/json",
            b"{}",
        )
        .await
        .unwrap();
    assert_eq!(got.status, 200);

    let key = aws_key();
    let secret = message_with(&format!("key {key} here"));
    for h2 in [false, true] {
        // No server name (an address as the name), a Host that is not listed.
        let got = send(
            w.proxy,
            w.upstream.addr,
            "127.0.0.1",
            &roots,
            h2,
            "unlisted.example",
            "/json",
            &secret,
        )
        .await
        .unwrap();
        assert_eq!(got.status, 200, "h2={h2}");
        assert_eq!(got.issuer_cn, w.ca.cn);
    }
    let seen = w.upstream.requests();
    assert_eq!(seen.len(), 3);
    for r in &seen[1..] {
        assert_eq!(r.host.as_deref(), Some("unlisted.example"));
        assert!(!contains(&r.body, key.as_bytes()), "the key left");
        assert!(contains(&r.body, b"[REDACTED:"), "{:?}", r.body);
    }
}

/// An upgrade the upstream does not switch to never opens a tunnel, and only a WebSocket
/// handshake keeps its Upgrade header. On an inspected connection and on an address-forced
/// one: the WebSocket handshake reaches the upstream with `Upgrade: websocket` (it is
/// scanned like any request, and its messages would be: tests/websocket.rs), an h2c upgrade
/// without it; the upstream answers 200 to both, and bytes sent afterwards are parsed as
/// HTTP, never relayed. (Phase 3 Task 5: before it, every Upgrade header was dropped.)
#[tokio::test(flavor = "multi_thread")]
async fn upgrade_requests_never_open_a_tunnel() {
    let w = world();
    let roots = [w.ca.der()];
    w.send(
        "api.anthropic.com",
        false,
        "api.anthropic.com",
        "/json",
        b"{}",
    )
    .await
    .unwrap();
    let before = w.upstream.requests().len();
    let nonce = "x".repeat(22) + "==";
    let upgrades = [
        (
            true,
            format!(
                "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: {nonce}\r\n"
            ),
        ),
        (
            false,
            "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
             HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n"
                .to_string(),
        ),
    ];
    let mut expected = Vec::new();
    for (sni, host) in [
        ("api.anthropic.com", "api.anthropic.com"),
        ("127.0.0.1", "unlisted.example"),
    ] {
        for (websocket, headers) in &upgrades {
            let mut tls = tls_without_alpn(w.proxy, w.upstream.addr, sni, &roots).await;
            tls.write_all(format!("GET /ws HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n").as_bytes())
                .await
                .unwrap();
            let mut reply = Vec::new();
            let mut buf = [0u8; 1024];
            while !reply.windows(4).any(|w| w == b"\r\n\r\n") {
                match tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => reply.extend_from_slice(&buf[..n]),
                    other => panic!("no answer to the upgrade request: {other:?}"),
                }
            }
            assert!(
                reply.starts_with(b"HTTP/1.1 200"),
                "{:?}",
                String::from_utf8_lossy(&reply)
            );
            // What a client that thought it had a tunnel would send.
            tls.write_all(b"RAWTUNNELBYTES not an http request\r\n\r\n")
                .await
                .unwrap();
            tls.flush().await.unwrap();
            let mut rest = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(1), tls.read_to_end(&mut rest)).await;
            expected.push(*websocket);
        }
    }
    let seen = &w.upstream.requests()[before..];
    assert_eq!(seen.len(), expected.len(), "{seen:?}");
    for (r, websocket) in seen.iter().zip(expected) {
        assert_eq!(
            r.upgrade, websocket,
            "only the WebSocket handshake keeps its Upgrade header"
        );
        assert!(!contains(&r.body, b"RAWTUNNELBYTES"));
        assert_eq!(r.path, "/ws");
    }
}

/// The ECH half of R-2.18: a ClientHello with an Encrypted Client Hello extension (rustls
/// GREASE, a placeholder P-256 key) and an outer name that is not listed, to a learned
/// address. The outer name is no reason to inspect; the address is.
#[tokio::test(flavor = "multi_thread")]
async fn ech_with_an_outer_name_to_a_learned_address_inspects_every_request() {
    let w = world();
    w.send(
        "api.anthropic.com",
        false,
        "api.anthropic.com",
        "/json",
        b"{}",
    )
    .await
    .unwrap();
    let before = w.upstream.requests().len();

    let mut store = rustls::RootCertStore::empty();
    store.add(w.ca.der()).unwrap();
    let suite = rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES[0];
    let (placeholder, _private) = suite.generate_key_pair().unwrap();
    let grease = rustls::client::EchGreaseConfig::new(suite, placeholder);
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_ech(rustls::client::EchMode::Grease(grease))
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut tcp = tokio::net::TcpStream::connect(w.proxy).await.unwrap();
    tcp.write_all(format!("CONNECT {} HTTP/1.1\r\n\r\n", w.upstream.addr).as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        assert_eq!(tcp.read(&mut b).await.unwrap(), 1, "CONNECT: closed");
        head.push(b[0]);
    }
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("cover.test").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let key = aws_key();
    let req = Request::post("/json")
        .header("host", "unlisted.example")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(message_with(&format!(
            "key {key} here"
        )))))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let seen = &w.upstream.requests()[before..];
    assert_eq!(seen.len(), 1);
    assert!(!contains(&seen[0].body, key.as_bytes()), "the key left");
    assert!(contains(&seen[0].body, b"[REDACTED:"));
}

// ---- certificate refusals and refused requests (phase 3, task 6) ----

/// Trusting only the upstream's CA, the client refuses the proxy's certificate with an alert
/// (unknown ca): a `rejected` event, the 0.6.0 one, and nothing reaches the upstream.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_certificate_is_recorded_once_per_host() {
    let w = world();
    let roots = [w.upstream_ca.der()];
    let refuse = |sni: &'static str| {
        send(
            w.proxy,
            w.upstream.addr,
            sni,
            &roots,
            false,
            sni,
            "/json",
            b"{}",
        )
    };
    assert!(refuse("api.anthropic.com").await.is_err());
    let events = w.events_of("rejected", 1).await;
    assert_eq!(events.len(), 1, "{events:?}");
    let e = &events[0];
    // 0.6.0's `record_event("rejected", host, "", "TLS", reason=, notes=)`.
    assert!(
        e.starts_with(
            "{\"action\": \"rejected\", \"host\": \"api.anthropic.com\", \"method\": \"TLS\", \
             \"path\": \"\", \"bytes\": 0, \"notes\": [\"the app refused ai-dlp's certificate (it \
             pins certificates or does not trust the CA); nothing was sent\"], \"reason\": \
             \"The client does not trust the proxy's certificate for api.anthropic.com ("
        ),
        "{e}"
    );
    assert!(e.ends_with(")\"}"), "no port in this tier: {e}");
    // The app retries in a loop: one event per host per REJECTED_EVERY.
    for _ in 0..3 {
        assert!(refuse("api.anthropic.com").await.is_err());
    }
    // A subdomain is its own host.
    assert!(refuse("eu.api.anthropic.com").await.is_err());
    let events = w.events_of("rejected", 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let events_now = w.events_of("rejected", 3).await;
    assert_eq!(events.len(), 2);
    assert_eq!(events_now.len(), 2, "{events_now:?}");
    assert!(events_now[1].contains("\"host\": \"eu.api.anthropic.com\""));
    // A relayed host is not a listed one: its refusal is nobody's business here.
    assert!(refuse("relay.test").await.is_err());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(w.events_of("rejected", 3).await.len(), 2);
    assert!(w.upstream.requests().is_empty());
}

/// CONNECT, a ClientHello, the wait for the proxy's first flight, then a clean close with
/// no alert.
fn hang_up(w: &World, sni: &str) {
    let mut tcp = TcpStream::connect(w.proxy).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(tcp, "CONNECT {} HTTP/1.1\r\n\r\n", w.upstream.addr).unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = ServerName::try_from(sni.to_string()).unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let mut hello = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut hello).unwrap();
    }
    tcp.write_all(&hello).unwrap();
    // The first flight is out: the certificate the app now "dislikes".
    tcp.read_exact(&mut byte).unwrap();
    tcp.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut sink = [0u8; 4096];
    while matches!(tcp.read(&mut sink), Ok(n) if n > 0) {}
    tcp.shutdown(std::net::Shutdown::Write).unwrap();
}

/// Three hang-ups for a host in two minutes, with no handshake that worked in between,
/// are a refusal; fewer are not, and a handshake that works starts the count again.
#[tokio::test(flavor = "multi_thread")]
async fn three_hangups_in_a_row_are_a_refusal_and_a_good_handshake_clears_the_count() {
    let w = world();
    let sni = "api.anthropic.com";
    for _ in 0..2 {
        hang_up(&w, sni);
    }
    // A handshake that works (a whole request) clears them.
    let got = w.send(sni, false, sni, "/json", b"{}").await.unwrap();
    assert_eq!(got.status, 200);
    for _ in 0..2 {
        hang_up(&w, sni);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        w.events().iter().all(|e| !e.contains("rejected")),
        "{:?}",
        w.events()
    );
    hang_up(&w, sni);
    let events = w.events_of("rejected", 1).await;
    assert_eq!(events.len(), 1, "{:?}", w.events());
    assert!(
        events[0].contains(
            "\"method\": \"TLS\", \"path\": \"\", \"bytes\": 0, \"notes\": [\"the app refused \
             ai-dlp's certificate (it pins certificates or does not trust the CA); nothing was \
             sent\"], \"reason\": \"the app hung up during the handshake 3 times in a row\"}"
        ),
        "{}",
        events[0]
    );
    // The upstream saw the one request that worked, nothing else.
    assert_eq!(w.upstream.requests().len(), 1);
}

/// An app that leaves before it sees the certificate (a close with the hello unanswered), a
/// hello that cannot be parsed, and a TLS version the proxy does not speak are not refusals.
#[tokio::test(flavor = "multi_thread")]
async fn leaving_before_the_certificate_is_not_a_refusal() {
    let w = world();
    for _ in 0..5 {
        // A hello cut short, then gone: the proxy never answers it.
        let mut tcp = TcpStream::connect(w.proxy).unwrap();
        write!(tcp, "CONNECT {} HTTP/1.1\r\n\r\n", w.upstream.addr).unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tcp.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        tcp.write_all(&[0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00])
            .unwrap();
        drop(tcp);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(w.events().is_empty(), "{:?}", w.events());
}

/// R-2.17, revisited: a request the Rust proxy refuses on its own (400, 415, 501) leaves a
/// `refused` event (an action 0.6.0's `ai-dlp stats` and the widget skip), with the fixed
/// note and never a value from the request.
#[tokio::test(flavor = "multi_thread")]
async fn requests_the_proxy_refuses_leave_a_refused_event() {
    let w = world();
    let key = aws_key();
    let body = message_with(&format!("key {key} here"));
    // 415: bz2.
    let got = send_with(
        w.proxy,
        w.upstream.addr,
        "api.anthropic.com",
        &[w.ca.der()],
        false,
        "api.anthropic.com",
        "/bz2?q=secret-query",
        &body,
        &[("content-encoding", "bz2")],
    )
    .await
    .unwrap();
    assert_eq!(got.status, 415);
    // 400: a body that does not decode under its content-encoding.
    let got = send_with(
        w.proxy,
        w.upstream.addr,
        "api.anthropic.com",
        &[w.ca.der()],
        false,
        "api.anthropic.com",
        "/gz",
        b"this is not gzip",
        &[("content-encoding", "gzip")],
    )
    .await
    .unwrap();
    assert_eq!(got.status, 400);
    // 501 and 400 (two Host headers), by hand.
    for (head, status) in [
        (
            "POST /te HTTP/1.1\r\nHost: api.anthropic.com\r\nTransfer-Encoding: gzip, chunked\r\n",
            "501",
        ),
        (
            "POST /host HTTP/1.1\r\nHost: api.anthropic.com\r\nHost: evil.test\r\nContent-Length: 0\r\n",
            "400",
        ),
    ] {
        let mut tls =
            tls_without_alpn(w.proxy, w.upstream.addr, "api.anthropic.com", &[w.ca.der()]).await;
        let req = match status {
            "501" => format!("{head}Connection: close\r\n\r\n0\r\n\r\n"),
            _ => format!("{head}Connection: close\r\n\r\n"),
        };
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut reply)).await;
        let reply = String::from_utf8_lossy(&reply);
        assert!(reply.starts_with(&format!("HTTP/1.1 {status} ")), "{reply}");
    }
    let events = w.events_of("refused", 4).await;
    assert_eq!(events.len(), 4, "{events:?}");
    let line = |path: &str, note: &str| {
        format!(
            "{{\"action\": \"refused\", \"host\": \"api.anthropic.com\", \"method\": \"POST\", \
             \"path\": \"{path}\", \"bytes\": 0, \"notes\": [\"{note}\"]}}"
        )
    };
    let want = [
        line(
            "/bz2",
            "refused by ai-dlp (415): a bz2 or compress content-encoding cannot be inspected; \
             nothing was sent",
        ),
        line(
            "/gz",
            "refused by ai-dlp (400): the request body does not decode whole under its \
             content-encoding; nothing was sent",
        ),
        line(
            "/te",
            "refused by ai-dlp (501): a transfer-encoding other than chunked cannot be \
             inspected; nothing was sent",
        ),
        line(
            "/host",
            "refused by ai-dlp (400): the request's host is ambiguous or malformed; nothing \
             was sent",
        ),
    ];
    for want in &want {
        assert!(events.contains(want), "{want}\n{events:?}");
    }
    // No other event: a refused request is not a scanned one.
    assert_eq!(w.events().len(), 4);
    let text = std::fs::read_to_string(w.dir.join("events.jsonl")).unwrap();
    assert!(!text.contains(&key) && !text.contains("secret-query") && !text.contains("evil.test"));
    assert!(w.upstream.requests().is_empty());
}

/// A loop of bad requests writes one `refused` event per host and reason, not one each
/// (as `rejected` is limited by REJECTED_EVERY), so events.jsonl keeps its real history.
#[tokio::test(flavor = "multi_thread")]
async fn a_hundred_refused_requests_write_one_event() {
    let w = world();
    for i in 0..100 {
        let got = send_with(
            w.proxy,
            w.upstream.addr,
            "api.anthropic.com",
            &[w.ca.der()],
            false,
            "api.anthropic.com",
            &format!("/bz2/{i}"),
            b"{}",
            &[("content-encoding", "bz2")],
        )
        .await
        .unwrap();
        assert_eq!(got.status, 415);
    }
    let events = w.events_of("refused", 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(w.events().len(), 1, "{:?}", w.events());
    // Another host (a subdomain) is its own turn.
    let got = send_with(
        w.proxy,
        w.upstream.addr,
        "eu.api.anthropic.com",
        &[w.ca.der()],
        false,
        "eu.api.anthropic.com",
        "/bz2",
        b"{}",
        &[("content-encoding", "bz2")],
    )
    .await
    .unwrap();
    assert_eq!(got.status, 415);
    assert_eq!(w.events_of("refused", 2).await.len(), 2);
}

/// 0.6.0 never records relay traffic: a bad host on a relay connection gets its 400 and
/// leaves no event.
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_host_on_a_relay_connection_is_refused_without_an_event() {
    let w = world();
    let mut tls = tls_without_alpn(w.proxy, w.upstream.addr, "relay.test", &[w.ca.der()]).await;
    tls.write_all(
        b"POST /host HTTP/1.1\r\nHost: relay.test\r\nHost: other.test\r\nContent-Length: 0\r\n\
          Connection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut reply)).await;
    let reply = String::from_utf8_lossy(&reply);
    assert!(reply.starts_with("HTTP/1.1 400 "), "{reply}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(w.events().is_empty(), "{:?}", w.events());
    assert!(w.upstream.requests().is_empty());
}

// ---- live reload of the CA and of the CA's coverage (phase 3, Task 8) ----

const RELOADED_CN: &str = "ai-dlp reloaded test CA";

/// A proxy in a scratch folder (removed when this drops) whose CA files the test rewrites.
struct Reload {
    dir: tempfile::TempDir,
    proxy: SocketAddr,
    upstream: Upstream,
    upstream_ca: TestCa,
}

impl Reload {
    /// `ca`: the signing CA the proxy starts with, also written as AI_DLP_CA (None: none yet).
    fn start(ca: Option<&TestCa>) -> Reload {
        let dir = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let upstream_ca = TestCa::new(UPSTREAM_CN, &[]);
        let upstream = Upstream::start(&upstream_ca);
        if let Some(ca) = ca {
            std::fs::write(dir.path().join("ca.pem"), ca.cert.pem()).unwrap();
        }
        let proxy = start_proxy_in(dir.path(), ca, &upstream_ca);
        Reload {
            dir,
            proxy,
            upstream,
            upstream_ca,
        }
    }

    /// The signing CA file (key and certificate), as the installer writes it.
    fn write_key(&self, ca: &TestCa) {
        std::fs::write(self.dir.path().join("mitmproxy-ca.pem"), ca.pem_with_key()).unwrap();
    }

    /// The certificate the system trusts (AI_DLP_CA).
    fn write_cert(&self, ca: &TestCa) {
        std::fs::write(self.dir.path().join("ca.pem"), ca.cert.pem()).unwrap();
    }

    fn write_domains(&self, text: &str) {
        std::fs::write(self.dir.path().join("domains.txt"), text).unwrap();
    }

    /// One request to `host`, trusting `roots`.
    async fn get(&self, host: &str, roots: &[CertificateDer<'static>]) -> Result<Got, String> {
        send(
            self.proxy,
            self.upstream.addr,
            host,
            roots,
            false,
            host,
            "/json",
            b"{}",
        )
        .await
    }

    /// Requests to `host` trusting `roots` until one is answered by a certificate issued by
    /// `cn` (up to 10 s).
    async fn until_issued_by(&self, host: &str, roots: &[CertificateDer<'static>], cn: &str) {
        let end = Instant::now() + Duration::from_secs(10);
        let mut last = String::new();
        while Instant::now() < end {
            match self.get(host, roots).await {
                Ok(got) if got.issuer_cn == cn => return,
                other => last = format!("{other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{host} never got a certificate from {cn}; last: {last}");
    }
}

/// A CA swapped while the proxy runs: connections made after it use the new CA, and one
/// already intercepted finishes on the CA it started with (an event stream that spans the
/// swap arrives whole).
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_ca_serves_new_connections_and_lets_open_ones_finish() {
    let old = TestCa::new(CA_CN, &CA_DOMAINS);
    let new = TestCa::new(RELOADED_CN, &CA_DOMAINS);
    let w = Reload::start(Some(&old));
    let streaming = {
        let (proxy, to, roots) = (w.proxy, w.upstream.addr, [old.der()]);
        tokio::spawn(async move {
            send(
                proxy,
                to,
                "relay.test",
                &roots,
                false,
                "relay.test",
                "/sse",
                b"{}",
            )
            .await
        })
    };
    // Past the handshake and the first event, then the swap, as the installer does it.
    tokio::time::sleep(Duration::from_millis(600)).await;
    w.write_key(&new);
    w.write_cert(&new);
    w.until_issued_by("relay.test", &[new.der()], &new.cn).await;
    assert!(
        w.get("relay.test", &[old.der()]).await.is_err(),
        "the old CA no longer serves new connections"
    );
    let done = streaming.await.unwrap().unwrap();
    assert_eq!(done.issuer_cn, old.cn, "the open connection kept its CA");
    let all: Vec<u8> = (0..SSE_EVENTS).flat_map(sse_event).collect();
    assert_eq!(done.body, all, "and finished");
}

/// A listed domain the CA did not cover is inspected, without a restart, once it is added to
/// domains.txt and to the CA, in separate writes and in any order; until both files agree it
/// is passed through (never served a certificate the system's CA may refuse).
#[tokio::test(flavor = "multi_thread")]
async fn a_domain_added_to_domains_txt_and_the_ca_in_separate_writes_is_inspected() {
    let old = TestCa::new(CA_CN, &CA_DOMAINS);
    let wider: Vec<&str> = CA_DOMAINS.iter().copied().chain(["other.test"]).collect();
    let new = TestCa::new(RELOADED_CN, &wider);
    let w = Reload::start(Some(&old));
    let upstream_only = [w.upstream_ca.der()];
    let passed_through = |got: Result<Got, String>| {
        let got = got.expect("passed through");
        assert_eq!(
            got.issuer_cn, w.upstream_ca.cn,
            "the upstream's own certificate"
        );
    };
    // other.test is relayed in domains.txt but not covered: passed through.
    passed_through(w.get("other.test", &upstream_only).await);
    // The signing CA first: the certificate the system trusts does not cover it yet.
    w.write_key(&new);
    passed_through(w.get("other.test", &upstream_only).await);
    w.write_cert(&new);
    w.until_issued_by("other.test", &[new.der()], &new.cn).await;

    // The same with the name added to domains.txt after the CA is renewed, then removed.
    w.write_domains("anthropic.com\nrelay relay.test\n");
    passed_through(w.get("other.test", &upstream_only).await);
    w.write_domains("anthropic.com\nrelay relay.test\nrelay other.test\n");
    w.until_issued_by("other.test", &[new.der()], &new.cn).await;
    // Back to the old CA, the certificate file first: not inspected again.
    w.write_cert(&old);
    passed_through(w.get("other.test", &upstream_only).await);
}

/// While a CA is replaced (each file in two writes, one of them truncated first), a covered
/// listed host is never passed through: every answer is from one of the two CAs.
#[tokio::test(flavor = "multi_thread")]
async fn a_listed_host_is_never_passed_through_during_a_ca_swap() {
    let a = TestCa::new(CA_CN, &CA_DOMAINS);
    let b = TestCa::new(RELOADED_CN, &CA_DOMAINS);
    let w = Reload::start(Some(&a));
    let roots = [a.der(), b.der(), w.upstream_ca.der()];
    let answers = Arc::new(AtomicUsize::new(0));
    let swapping = {
        let (dir, a_pem, b_pem) = (
            w.dir.path().to_path_buf(),
            [a.pem_with_key(), a.cert.pem()],
            [b.pem_with_key(), b.cert.pem()],
        );
        let answers = answers.clone();
        std::thread::spawn(move || {
            for round in 0..1200 {
                // Twenty swaps, and more on a machine that is slow to answer.
                if round >= 20 && round % 2 == 0 && answers.load(Ordering::Relaxed) > 5 {
                    break;
                }
                let [key, cert] = if round % 2 == 0 { &b_pem } else { &a_pem };
                std::fs::write(dir.join("mitmproxy-ca.pem"), key).unwrap();
                std::thread::sleep(Duration::from_millis(15));
                std::fs::write(dir.join("ca.pem"), cert).unwrap();
                std::thread::sleep(Duration::from_millis(15));
            }
        })
    };
    let (mut served, mut seen) = (0, std::collections::HashSet::new());
    while !swapping.is_finished() {
        if let Ok(got) = w.get("anthropic.com", &roots).await {
            assert_ne!(
                got.issuer_cn, w.upstream_ca.cn,
                "a listed host passed through"
            );
            seen.insert(got.issuer_cn);
            served += 1;
            answers.store(served, Ordering::Relaxed);
        }
    }
    swapping.join().unwrap();
    assert!(served > 5, "served {served}");
    assert_eq!(seen.len(), 2, "both CAs served during the swaps: {seen:?}");
}

/// No CA at start: listed and relayed connections are closed, never passed through; the CA
/// is used as soon as it exists, without a restart. Unlisted names are passed through all along.
#[tokio::test(flavor = "multi_thread")]
async fn a_ca_that_appears_later_is_used_and_until_then_listed_hosts_are_closed() {
    let ca = TestCa::new(CA_CN, &CA_DOMAINS);
    let w = Reload::start(None);
    let roots = [ca.der(), w.upstream_ca.der()];
    for host in ["anthropic.com", "relay.test"] {
        assert!(w.get(host, &roots).await.is_err(), "{host}: closed");
    }
    w.write_key(&ca);
    w.write_cert(&ca);
    w.until_issued_by("anthropic.com", &[ca.der()], &ca.cn)
        .await;
}

/// AI_DLP_CA covers a listed host that the signing CA does not (a renewal caught between its
/// two files): the connection is closed, never passed through, and nothing reaches the
/// upstream. A host AI_DLP_CA does not cover is passed through, as 0.6.0 does ("NOT
/// inspecting"), also when a new CA drops it.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_the_certificate_covers_but_the_signing_ca_does_not_is_closed() {
    let old = TestCa::new(CA_CN, &CA_DOMAINS);
    let wider: Vec<&str> = CA_DOMAINS.iter().copied().chain(["other.test"]).collect();
    let new = TestCa::new(RELOADED_CN, &wider);
    let w = Reload::start(Some(&old));
    let roots = [new.der(), old.der(), w.upstream_ca.der()];
    // Not covered by AI_DLP_CA: passed through.
    let got = w.get("other.test", &roots).await.unwrap();
    assert_eq!(got.issuer_cn, w.upstream_ca.cn);

    // The certificate file first: covered by it, not by the signing CA: closed.
    w.write_cert(&new);
    let before = w.upstream.connections.load(Ordering::SeqCst);
    for _ in 0..3 {
        let got = w.get("other.test", &roots).await;
        // Closed by the proxy before any certificate is sent (a leaf from the old CA would
        // be refused by the client instead: "invalid peer certificate").
        let err = got.expect_err("closed, not passed through");
        assert!(err.contains("eof"), "closed before the certificate: {err}");
    }
    assert_eq!(
        w.upstream.connections.load(Ordering::SeqCst),
        before,
        "nothing reached the upstream"
    );
    // The hosts both cover are served all along.
    let got = w.get("relay.test", &roots).await.unwrap();
    assert_eq!(got.issuer_cn, old.cn);

    // The signing CA follows: inspected. Then a new CA that drops the host: passed through.
    w.write_key(&new);
    w.until_issued_by("other.test", &[new.der()], &new.cn).await;
    w.write_cert(&old);
    w.write_key(&old);
    let got = w.get("other.test", &roots).await.unwrap();
    assert_eq!(got.issuer_cn, w.upstream_ca.cn);
}
