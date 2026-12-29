//! Fake HTTPS upstreams: stand-ins for the AI services, on 127.0.0.0/8.

use crate::ca::TestCa;
use crate::rt;
use futures_util::{SinkExt, StreamExt};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response, StatusCode, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::{AbortHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::WebSocketStream;

/// What the upstream answers to every request.
#[derive(Clone, Debug)]
pub enum Reply {
    /// 200, `content-type: application/json`, this body.
    Json(Vec<u8>),
    /// 200, `content-type: text/event-stream`: each chunk sent as soon as it is due, with
    /// `gap` between chunks (the first goes at once).
    Sse { chunks: Vec<Vec<u8>>, gap: Duration },
    /// This status, empty body.
    Status(u16),
    /// 200, empty body, with this header.
    Header(&'static str, String),
    /// A WebSocket (HTTP/1.1 upgrade) that sends back every text and binary message.
    WsEcho,
    /// Like `WsEcho`, but the upstream first sends this text frame of its own, before
    /// anything arrives from the client.
    WsPush(String),
}

/// One request as the upstream received it.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub method: String,
    /// Path and query, as sent.
    pub path: String,
    pub version: Version,
    pub headers: HeaderMap,
    /// The body as far as it arrived.
    pub body: Vec<u8>,
    /// Why the body could not be read to its end (the request was cut off), if it could not.
    pub body_error: Option<String>,
}

/// A TLS server for some names, recording every request. Stops when dropped.
pub struct FakeUpstream {
    addr: SocketAddr,
    recorded: Arc<Mutex<Vec<Recorded>>>,
    tasks: Arc<Mutex<Vec<AbortHandle>>>,
}

type Body = BoxBody<Bytes, Infallible>;

impl FakeUpstream {
    /// Listens on `ip`, a free port, with a certificate for `names` from `ca`. Offers ALPN
    /// h2 and http/1.1.
    pub fn start(ip: Ipv4Addr, names: &[&str], ca: &TestCa, reply: Reply) -> FakeUpstream {
        assert!(
            ip.is_loopback(),
            "fake upstreams listen only on 127.0.0.0/8, not {ip}"
        );
        FakeUpstream::listen(SocketAddr::from((ip, 0)), names, ca, reply, None)
    }

    /// Like `start`, on a fixed address: for the full tier only, which runs inside a
    /// container and puts the fake AI service on 203.0.113.10:443 (TEST-NET-3, an address
    /// the firewall redirects), or on 2001:db8::/32, and services of a local network on
    /// private addresses. Panics on any other address but loopback ones.
    pub fn start_at(addr: SocketAddr, names: &[&str], ca: &TestCa, reply: Reply) -> FakeUpstream {
        FakeUpstream::start_checked(addr, names, ca, reply, None)
    }

    /// Like `start_at`, but each body received, cut off or not, is written to `log` as a
    /// line of its own before the answer goes out, and nothing is kept in memory
    /// (`requests` stays empty): for a service that runs as long as its container.
    pub fn start_logged(
        addr: SocketAddr,
        names: &[&str],
        ca: &TestCa,
        reply: Reply,
        log: std::fs::File,
    ) -> FakeUpstream {
        FakeUpstream::start_checked(addr, names, ca, reply, Some(log))
    }

    fn start_checked(
        addr: SocketAddr,
        names: &[&str],
        ca: &TestCa,
        reply: Reply,
        log: Option<std::fs::File>,
    ) -> FakeUpstream {
        // Documentation addresses, and private ones, are the container's own to give out.
        let ok = match addr.ip() {
            std::net::IpAddr::V4(ip) => {
                let shared = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
                ip.is_loopback()
                    || ip.is_documentation()
                    || ip.is_private()
                    || ip.is_link_local()
                    || shared
            }
            std::net::IpAddr::V6(ip) => {
                ip.is_loopback()
                    || ip.segments()[..2] == [0x2001, 0xdb8]
                    || ip.is_unique_local()
                    || ip.is_unicast_link_local()
            }
        };
        assert!(
            ok && (addr.ip().is_loopback() || crate::system::in_container()),
            "fake upstreams listen only on loopback addresses (in the full tier's containers, also on documentation and private ones), not {addr}"
        );
        FakeUpstream::listen(addr, names, ca, reply, log)
    }

    fn listen(
        addr: SocketAddr,
        names: &[&str],
        ca: &TestCa,
        reply: Reply,
        log: Option<std::fs::File>,
    ) -> FakeUpstream {
        let (chain, key) = ca.leaf(names);
        let mut config = rustls::ServerConfig::builder_with_provider(crate::tls_provider())
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("upstream TLS config");
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = rt()
            .block_on(bind(addr))
            .unwrap_or_else(|e| panic!("bind {addr}: {e}"));
        let addr = listener.local_addr().expect("upstream address");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let tasks = Arc::new(Mutex::new(Vec::new()));
        let shared = Shared {
            reply: Arc::new(reply),
            recorded: recorded.clone(),
            tasks: tasks.clone(),
            log: log.map(Arc::new),
        };
        let accept = rt().spawn(async move {
            let mut connections = JoinSet::new(); // dropped (and so aborted) with this task
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else {
                            // Out of file descriptors, say: wait instead of spinning.
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        };
                        connections.spawn(serve(acceptor.clone(), tcp, shared.clone()));
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        tasks.lock().unwrap().push(accept.abort_handle());
        FakeUpstream {
            addr,
            recorded,
            tasks,
        }
    }

    /// Where it listens: the address to send `CONNECT` for.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Every request received so far, in order of arrival. Panics if a body was cut off:
    /// a test that only checks that a value is absent must not pass on half a request.
    /// (`requests_as_received` returns those too.)
    pub fn requests(&self) -> Vec<Recorded> {
        let all = self.requests_as_received();
        if let Some(cut) = all.iter().find(|r| r.body_error.is_some()) {
            panic!(
                "the upstream got a cut-off body for {} {} after {} bytes: {}",
                cut.method,
                cut.path,
                cut.body.len(),
                cut.body_error.as_deref().unwrap_or_default()
            );
        }
        all
    }

    /// Every request received so far, cut-off bodies included (see `Recorded::body_error`).
    pub fn requests_as_received(&self) -> Vec<Recorded> {
        self.recorded.lock().unwrap().clone()
    }
}

impl Drop for FakeUpstream {
    fn drop(&mut self) {
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

/// Binds `addr`. A fixed port that the previous upstream still holds (its listener closes a
/// moment after it is dropped) is tried again for up to 2 s.
async fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        match TcpListener::bind(addr).await {
            Err(e)
                if e.kind() == std::io::ErrorKind::AddrInUse
                    && addr.port() != 0
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await
            }
            other => return other,
        }
    }
}

#[derive(Clone)]
struct Shared {
    reply: Arc<Reply>,
    recorded: Arc<Mutex<Vec<Recorded>>>,
    tasks: Arc<Mutex<Vec<AbortHandle>>>,
    log: Option<Arc<std::fs::File>>,
}

async fn serve(acceptor: TlsAcceptor, tcp: tokio::net::TcpStream, shared: Shared) {
    let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(30), acceptor.accept(tcp)).await
    else {
        return;
    };
    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    let io = TokioIo::new(tls);
    let service = service_fn(move |req| handle(req, shared.clone()));
    if h2 {
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .max_header_list_size(crate::MAX_HEADER_LIST)
            .serve_connection(io, service)
            .await;
    } else {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .with_upgrades()
            .await;
    }
}

async fn handle(mut req: Request<Incoming>, shared: Shared) -> Result<Response<Body>, Infallible> {
    let upgrade = matches!(*shared.reply, Reply::WsEcho | Reply::WsPush(_))
        .then(|| hyper::upgrade::on(&mut req));
    let (parts, mut incoming) = req.into_parts();
    let (mut body, mut body_error) = (Vec::new(), None);
    while let Some(frame) = incoming.frame().await {
        match frame {
            Ok(frame) => {
                if let Ok(data) = frame.into_data() {
                    body.extend_from_slice(&data);
                }
            }
            Err(e) => {
                body_error = Some(e.to_string());
                break;
            }
        }
    }
    let cut_off = body_error.is_some();
    if let Some(log) = &shared.log {
        // One write to a file opened for appending: lines of parallel requests never mix.
        body.push(b'\n');
        (&**log).write_all(&body).expect("the upstream's log");
    } else {
        shared.recorded.lock().unwrap().push(Recorded {
            method: parts.method.to_string(),
            path: parts
                .uri
                .path_and_query()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "/".into()),
            version: parts.version,
            headers: parts.headers.clone(),
            body,
            body_error,
        });
    }
    if cut_off {
        return Ok(respond(
            400,
            "text/plain",
            full(b"request body cut off".to_vec()),
        ));
    }
    Ok(match &*shared.reply {
        Reply::Json(body) => respond(200, "application/json", full(body.clone())),
        Reply::Status(code) => respond(*code, "", full(Vec::new())),
        Reply::Header(name, value) => {
            let mut resp = respond(200, "", full(Vec::new()));
            resp.headers_mut()
                .insert(*name, value.parse().expect("a header value"));
            resp
        }
        Reply::Sse { chunks, gap } => respond(200, "text/event-stream", sse(chunks.clone(), *gap)),
        Reply::WsEcho => ws_echo(
            &parts.headers,
            upgrade.expect("upgrade handle"),
            &shared,
            None,
        ),
        Reply::WsPush(text) => ws_echo(
            &parts.headers,
            upgrade.expect("upgrade handle"),
            &shared,
            Some(text.clone()),
        ),
    })
}

fn respond(status: u16, content_type: &str, body: Body) -> Response<Body> {
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::from_u16(status).expect("valid status");
    if !content_type.is_empty() {
        resp.headers_mut()
            .insert("content-type", content_type.parse().unwrap());
    }
    resp
}

fn full(body: Vec<u8>) -> Body {
    Full::new(Bytes::from(body)).boxed()
}

fn sse(chunks: Vec<Vec<u8>>, gap: Duration) -> Body {
    let frames = futures_util::stream::unfold(
        (chunks.into_iter(), true),
        move |(mut rest, first)| async move {
            let chunk = rest.next()?;
            if !first {
                tokio::time::sleep(gap).await;
            }
            Some((
                Ok::<_, Infallible>(Frame::data(Bytes::from(chunk))),
                (rest, false),
            ))
        },
    );
    BodyExt::boxed(StreamBody::new(frames))
}

fn ws_echo(
    headers: &HeaderMap,
    upgrade: hyper::upgrade::OnUpgrade,
    shared: &Shared,
    push: Option<String>,
) -> Response<Body> {
    let wants = headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let Some(key) = headers.get("sec-websocket-key").filter(|_| wants).cloned() else {
        return respond(
            400,
            "text/plain",
            full(b"expected a WebSocket upgrade".to_vec()),
        );
    };
    let task = rt().spawn(async move {
        let Ok(upgraded) = upgrade.await else { return };
        let mut ws =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
        if let Some(text) = push {
            if ws
                .send(tokio_tungstenite::tungstenite::Message::text(text))
                .await
                .is_err()
            {
                return;
            }
        }
        while let Some(Ok(msg)) = ws.next().await {
            if msg.is_text() || msg.is_binary() {
                if ws.send(msg).await.is_err() {
                    break;
                }
            } else if msg.is_close() {
                break;
            }
        }
    });
    shared.tasks.lock().unwrap().push(task.abort_handle());
    let mut resp = respond(101, "", full(Vec::new()));
    let headers = resp.headers_mut();
    headers.insert("upgrade", "websocket".parse().unwrap());
    headers.insert("connection", "Upgrade".parse().unwrap());
    headers.insert(
        "sec-websocket-accept",
        derive_accept_key(key.as_bytes()).parse().unwrap(),
    );
    resp
}
