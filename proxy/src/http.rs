//! HTTP on an intercepted connection, or on a plain-HTTP one: hyper serves the client
//! (HTTP/1.1 or h2, as the TLS handshake negotiated; HTTP/1.1 without ALPN or TLS), and each
//! request goes upstream ([`crate::upstream`]) with the response streamed back.
//!
//! A request is inspected when the connection's server name or any host the request names
//! is a listed domain (0.6.0's `_inspected`; [`inspected`]). An inspected request's body is
//! buffered whole, under the scan memory budget ([`crate::buffers`]), decoded
//! ([`crate::encoding`]), scanned ([`crate::scan`]) and re-encoded before anything of it
//! leaves; one that cannot be scanned is answered by the proxy and
//! never forwarded. Every other request, and every response, streams through, but the
//! answers [`crate::reveal`] fills when reveal is on.
//!
//! A WebSocket handshake (and no other upgrade) keeps its `Upgrade` header, and the
//! upstream's 101 hands both connections to [`crate::websocket`]: scanned on an inspected
//! request, a tunnel otherwise. Any other 101 is refused.

use crate::Shared;
use crate::buffers::Reservation;
use crate::domains::Lists;
use crate::idle::{self, Activity, IDLE_TIMEOUT, Watch};
use crate::listen::Destination;
use crate::log;
use crate::reveal;
#[cfg(feature = "test-harness")]
use crate::scan::Fault;
use crate::scan::{self, Outcome};
use crate::upstream::{Body, Route};
use crate::websocket;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::request::Parts;
use hyper::{Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

/// The header that asks the proxy to answer with the redacted body itself, instead of
/// forwarding the request (0.6.0's ECHO_HEADER, value `1`).
const ECHO_HEADER: &str = aidlp_scan::pypatterns::ECHO_HEADER;

/// The most h2 streams a client connection has open at once (mitmproxy's, python-h2's
/// MAX_CONCURRENT_STREAMS default).
const MAX_STREAMS: u32 = 100;
/// An h2 stream's flow-control window: 256 KiB (hyper's default is 1 MiB). Large enough
/// for uploads at full speed (64 KiB slowed a 14 MB upload past 2 s in a debug build),
/// small enough that the connection window below stays moderate.
const STREAM_WINDOW: u32 = 256 << 10;
/// The connection's window holds every stream's (25 MiB; hyper's default, 1 MiB, is one
/// stream's): data a stream waiting for scan memory leaves unread holds that stream's share
/// of the connection window, and never the share the stream whose turn it is needs
/// (crate::buffers). It is also the most a connection can hold unread.
const CONNECTION_WINDOW: u32 = MAX_STREAMS * STREAM_WINDOW;

/// One intercepted (or plain-HTTP) connection, as its requests need it.
#[derive(Debug)]
pub(crate) struct Conn {
    /// Where its requests go.
    pub dest: Destination,
    /// The client's server name (else the destination): the upstream's too.
    pub server_name: String,
    /// The protocol negotiated with the client, if any.
    pub alpn: Option<Vec<u8>>,
    /// TLS on both sides; false for plain HTTP.
    pub tls: bool,
    /// The client sent no server name (always so for plain HTTP): the connection is
    /// inspected when its destination is a known AI address.
    pub no_sni: bool,
    /// Intercepted only because the destination is a known AI address (no name, or ECH):
    /// every request on it is inspected, whatever its Host (R-2.18).
    pub forced: bool,
    /// The client's address, as the listener accepted it (None when the socket could not
    /// say).
    pub peer: Option<std::net::SocketAddr>,
    /// The account that opened the connection, once looked up (crate::account).
    pub uid: Arc<crate::account::UidCell>,
}

/// Serves the client's requests on `io` until the connection ends.
pub(crate) async fn serve<I>(io: I, conn: Arc<Conn>, shared: Arc<Shared>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Where a WebSocket's relay waits: it runs once hyper has handed the connection over
    // (after the 101), here, so it stays within the connection's task, its place under the
    // connection cap and its idle bound.
    let slot = Arc::new(websocket::Slot::default());
    let relay = slot.clone();
    let h2 = conn.alpn.as_deref() == Some(b"h2");
    let service = hyper::service::service_fn(move |req| {
        let conn = conn.clone();
        let shared = shared.clone();
        let slot = slot.clone();
        async move { Ok::<_, Infallible>(forward(req, &conn, &shared, &slot).await) }
    });
    let io = TokioIo::new(io);
    // h2 only when negotiated: a client without ALPN speaks HTTP/1, as with mitmproxy
    // (no h2 prior knowledge).
    if h2 {
        let mut builder = auto::Builder::new(TokioExecutor::new());
        // As mitmproxy (python-h2's default): at most 100 streams at once on a connection
        // (hyper's own default is 200).
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(MAX_STREAMS)
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW);
        let _ = builder.http2_only().serve_connection(io, service).await;
        return;
    }
    // HTTP/1 with upgrades (a WebSocket's 101). hyper's own builder: hyper-util's
    // `serve_connection_with_upgrades` would detect h2 prior knowledge whatever it is told.
    let mut builder = hyper::server::conn::http1::Builder::new();
    // A client that sends its request and then shuts its write side is answered, as with
    // mitmproxy (hyper's default closes the connection at that EOF).
    builder.timer(TokioTimer::new()).half_close(true);
    let _ = builder.serve_connection(io, service).with_upgrades().await;
    if let Some(relay) = relay.take() {
        relay.await;
    }
}

/// 0.6.0's `_inspected`: the connection's server name or a host the request names is a
/// listed domain, so a mismatched Host cannot skip the scan; or the client sent no server
/// name and the destination is a known AI address (`address_known`). Every candidate counts
/// ([`request_hosts`]), not only the one mitmproxy's `pretty_host` would pick, so a parser
/// difference cannot let a listed host through.
pub(crate) fn inspected(
    lists: &Lists,
    server_name: &str,
    hosts: &[String],
    address_known: bool,
) -> bool {
    address_known
        || lists.inspected(Some(server_name))
        || hosts.iter().any(|h| lists.inspected(Some(h)))
}

async fn forward(
    mut req: Request<Incoming>,
    conn: &Conn,
    shared: &Arc<Shared>,
    slot: &Arc<websocket::Slot>,
) -> Response<Body> {
    // A WebSocket handshake, under the same host gate as any request.
    let ws = websocket::asked(&mut req, slot);
    let hosts = match request_hosts(&req) {
        Ok(hosts) => hosts,
        Err(why) => {
            log::line(format_args!(
                "ai-dlp: refusing a request on a connection to {}: {why}",
                conn.server_name
            ));
            // An event only for a connection 0.6.0 would inspect (by its server name or
            // address, not by the request's own host: that is what was refused); relay
            // traffic is never recorded. The event names the connection's server name.
            let lists = shared.domains.current().await;
            let known = conn.forced || (conn.no_sni && shared.addresses.contains(&conn.dest.host));
            if inspected(&lists, &conn.server_name, &[], known) {
                let (method, path) = (req.method().to_string(), req.uri().path().to_string());
                refused(
                    shared,
                    conn,
                    &conn.server_name,
                    &method,
                    &path,
                    scan::REFUSED_HOST,
                )
                .await;
            }
            return text(StatusCode::BAD_REQUEST, &format!("ai-dlp: refused: {why}"));
        }
    };
    let lists = shared.domains.current().await;
    let address_known = conn.forced || (conn.no_sni && shared.addresses.contains(&conn.dest.host));
    if inspected(&lists, &conn.server_name, &hosts, address_known) {
        return inspect(req, conn, shared, ws).await;
    }
    // The exchange's idle bound (crate::idle): the wait for the response head ends after
    // IDLE_TIMEOUT with neither a request-body frame nor an answer, and the response body
    // fails after IDLE_TIMEOUT without a frame.
    let activity = Arc::new(Activity::new());
    let mut req = to_upstream(req, conn, activity.clone());
    // Not inspected (a relay host's, say): its WebSocket is a tunnel, as 0.6.0 scans no
    // message of a request it does not inspect.
    let ws = ws.map(|asked| {
        asked.tunnelled(websocket::Gate {
            server_name: conn.server_name.clone(),
            hosts: hosts.clone(),
            forced: conn.forced,
            no_sni_dest: conn.no_sni.then(|| conn.dest.host.clone()),
        })
    });
    if let Some(ws) = &ws {
        websocket::prepare(req.headers_mut(), ws);
    }
    send(req, conn, shared, activity, None, ws).await
}

/// The `refused` event of a request the proxy refused itself (ruling R-2.17): who sent it
/// is named by `port` for the installer's account only, as any event (0.6.0's `_may_store`).
async fn refused(
    shared: &Arc<Shared>,
    conn: &Conn,
    host: &str,
    method: &str,
    path: &str,
    note: &'static str,
) {
    let port = match conn.peer {
        Some(peer) if shared.accounts.may_store(conn).await => Some(peer.port()),
        _ => None,
    };
    let scanner = shared.scanner.clone();
    if !scanner.refused_allowed(host, note) {
        return;
    }
    let (host, method, path) = (host.to_string(), method.to_string(), path.to_string());
    let _ = tokio::task::spawn_blocking(move || {
        scanner.record_refusal(&host, &method, &path, note, port);
    })
    .await;
}

/// An inspected request: its whole body is read, then decoded, scanned and re-encoded
/// ([`scan::Scanner::inspect`]). The upstream sees nothing of it before the scan has
/// answered, and nothing at all when the scan does not answer. A WebSocket handshake is
/// such a request too (0.6.0's `request()` sees it), and its messages are scanned after.
async fn inspect(
    req: Request<Incoming>,
    conn: &Conn,
    shared: &Arc<Shared>,
    ws: Option<websocket::Asked>,
) -> Response<Body> {
    let (parts, body) = req.into_parts();
    // 0.6.0's `where`: mitmproxy's `pretty_host` (the Host header, else the URI's host)
    // and the path without the query.
    let path = parts.uri.path();
    let host = pretty_host(&parts).unwrap_or_else(|| conn.server_name.clone());
    let place = format!("{host} {}", if path.is_empty() { "/" } else { path });
    // hyper undoes chunked and nothing else: a body in any other transfer-coding would be
    // scanned still coded. 501, as RFC 9112 6.1 asks of a coding the server cannot decode.
    if let Some(te) = joined(&parts.headers, &header::TRANSFER_ENCODING)
        && !te.trim_ascii().eq_ignore_ascii_case(b"chunked")
    {
        log::line(format_args!(
            "ai-dlp: {place}: transfer-encoding {:?} is not supported on inspected requests; \
             not sent",
            String::from_utf8_lossy(&te)
        ));
        refused(
            shared,
            conn,
            &host,
            parts.method.as_str(),
            path,
            scan::REFUSED_TRANSFER_ENCODING,
        )
        .await;
        return text(
            StatusCode::NOT_IMPLEMENTED,
            "ai-dlp: a transfer-encoding other than chunked cannot be inspected; the request \
             was not sent",
        );
    }
    // Read under the scan memory budget (crate::buffers): a reader that has no room stops
    // reading, and the client is held back by flow control.
    let mut held = shared.scanner.buffers().reader();
    let raw = match read_body(body, &mut held).await {
        Ok(raw) => raw,
        Err(e) => {
            log::line(format_args!(
                "ai-dlp: {place}: the request body did not arrive whole ({e}); not sent"
            ));
            refused(
                shared,
                conn,
                &host,
                parts.method.as_str(),
                path,
                scan::REFUSED_BODY,
            )
            .await;
            return text(
                StatusCode::BAD_REQUEST,
                "ai-dlp: the request body did not arrive whole; it was not sent",
            );
        }
    };
    held.read_whole();
    // The sending account: its learned values are scanned for, and it learns (0.6.0's
    // `client_uid(flow)` in request()).
    let uid = shared.accounts.uid(conn).await;
    // 0.6.0's `_may_store`: the event names the sending port for the installer's account.
    let store = shared.accounts.may_store(conn).await;
    let port = match conn.peer {
        Some(peer) if store => Some(peer.port()),
        _ => None,
    };
    // The answer may be revealed: the request is inspected, and it is the installer's
    // account's (0.6.0's `_reveal_vault`; the option and the vault are read as it comes).
    let reveal = shared.accounts.installer(uid).map(|uid| reveal::Ask {
        uid,
        host: host.clone(),
        path: parts.uri.path().to_string(),
    });
    // Its messages are scanned for the same account, and their events name the same host
    // and path.
    let ws = ws.map(|asked| {
        asked.scanned(websocket::Context {
            host: host.clone(),
            path: parts.uri.path().to_string(),
            uid,
            #[cfg(feature = "test-harness")]
            fault: fault_of(&parts.headers),
        })
    });
    let mut input = scan_input(&parts, raw, place, host, port, uid, store);
    input.held = held.bytes();
    let outcome = shared.scanner.inspect(input).await;
    // The scan has ended: its body's bytes go back to the budget.
    drop(held);
    let (body, changed, drop_encoding) = match outcome {
        Outcome::Forward {
            body,
            changed,
            drop_encoding,
        } => (body, changed, drop_encoding),
        Outcome::Echo(body) => return echo_answer(body),
        Outcome::Answer(status, message) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            return text(status, &message);
        }
    };
    let chunked = parts.headers.contains_key(header::TRANSFER_ENCODING);
    let activity = Arc::new(Activity::new());
    let len = body.len();
    let body = Full::new(body).map_err(|never| match never {});
    let mut up = to_upstream(Request::from_parts(parts, body), conn, activity.clone());
    let headers = up.headers_mut();
    if drop_encoding {
        headers.remove(header::CONTENT_ENCODING);
    }
    // Framing as 0.6.0 (mitmproxy's set_content): chunked when the client sent chunked,
    // else a content-length that is the length of what is sent (the note's too: that is
    // the KNOWN_0_6_0_BUGS fix).
    if chunked {
        headers.remove(header::CONTENT_LENGTH);
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    } else if changed {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    }
    #[cfg(feature = "test-harness")]
    up.headers_mut().remove(scan::FAULT_HEADER);
    if let Some(ws) = &ws {
        websocket::prepare(up.headers_mut(), ws);
    }
    send(up, conn, shared, activity, reveal, ws).await
}

/// An inspected request's body, whole: each frame's bytes are taken from the budget
/// before the next is read (waiting for room as long as it takes), and a body that sends no
/// frame for IDLE_TIMEOUT fails, so on h2 a silent stream does not wait forever while
/// others keep the connection busy (as a response body). Trailers are dropped.
async fn read_body(mut body: Incoming, held: &mut Reservation) -> Result<Bytes, String> {
    let mut parts: Vec<Bytes> = Vec::new();
    loop {
        let frame = match tokio::time::timeout(IDLE_TIMEOUT, body.frame()).await {
            Err(_) => return Err(format!("no data for {} s", IDLE_TIMEOUT.as_secs())),
            Ok(None) => break,
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Ok(Some(Ok(frame))) => frame,
        };
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            held.take(data.len()).await;
            parts.push(data);
        }
    }
    Ok(match parts.len() {
        0 => Bytes::new(),
        1 => parts.pop().unwrap_or_default(),
        _ => Bytes::from(parts.concat()),
    })
}

/// mitmproxy's `pretty_host`: the host of `host_header` (HTTP/1: the Host header; h2: the
/// :authority), else of the URI; lowercased, without the port.
fn pretty_host(parts: &Parts) -> Option<String> {
    let host_header = if parts.version == Version::HTTP_2 {
        parts.uri.authority().map(|a| a.as_str().to_string())
    } else {
        parts
            .headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let authority = host_header.or_else(|| parts.uri.authority().map(|a| a.to_string()))?;
    plain_authority(&authority)
        .ok()
        .map(|h| h.to_ascii_lowercase())
}

/// Every value of a header, joined with ", " as mitmproxy's `headers.get` joins them; None
/// when there is none.
fn joined(headers: &HeaderMap, name: &HeaderName) -> Option<Vec<u8>> {
    let mut values = headers.get_all(name).iter();
    let mut out = values.next()?.as_bytes().to_vec();
    for v in values {
        out.extend_from_slice(b", ");
        out.extend_from_slice(v.as_bytes());
    }
    Some(out)
}

/// What the scan of an inspected request is given: its body and, from its head, the
/// content-encoding, content-type, the echo header (and in a test harness build the fault
/// header), and what the log and the event name.
fn scan_input(
    parts: &Parts,
    raw: Bytes,
    place: String,
    host: String,
    port: Option<u16>,
    uid: Option<u32>,
    store: bool,
) -> scan::Inspected {
    scan::Inspected {
        raw,
        content_encoding: joined(&parts.headers, &header::CONTENT_ENCODING),
        content_type: aidlp_scan::text::decode_surrogateescape(
            &joined(&parts.headers, &header::CONTENT_TYPE).unwrap_or_default(),
        ),
        #[cfg(feature = "test-harness")]
        fault: fault_of(&parts.headers),
        echo: parts
            .headers
            .get(ECHO_HEADER)
            .is_some_and(|v| v.as_bytes() == b"1"),
        place,
        host,
        method: parts.method.as_str().to_string(),
        path: parts.uri.path().to_string(),
        port,
        uid,
        store,
        headers: if store {
            header_fields(parts)
        } else {
            Vec::new()
        },
        chunked: parts.headers.contains_key(header::TRANSFER_ENCODING),
        websocket: false,
        held: 0,
    }
}

/// The request's headers as 0.6.0's `req.headers.fields` holds them, for the stored copy
/// (the installer's account only): in the order received, names as hyper holds them (lower
/// case). An HTTP/2 request has no `host` header of its own; mitmproxy adds the authority
/// as one, first, and so is it here.
fn header_fields(parts: &Parts) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut fields: Vec<(Vec<u8>, Vec<u8>)> = parts
        .headers
        .iter()
        .map(|(name, value)| (name.as_str().as_bytes().to_vec(), value.as_bytes().to_vec()))
        .collect();
    if !parts.headers.contains_key(header::HOST)
        && let Some(authority) = parts.uri.authority()
    {
        fields.insert(
            0,
            (b"host".to_vec(), authority.as_str().as_bytes().to_vec()),
        );
    }
    fields
}

/// The fault a request asks for (test harness builds only; see [`scan::FAULT_HEADER`]).
#[cfg(feature = "test-harness")]
pub(crate) fn fault_of(headers: &HeaderMap) -> Option<Fault> {
    Fault::parse(headers.get(scan::FAULT_HEADER)?.as_bytes())
}

/// The answer to an echo request: the body as it would have left (0.6.0's
/// `Response.make(200, cleaned, {"content-type": "application/octet-stream"})`). The request
/// is never forwarded.
fn echo_answer(body: Bytes) -> Response<Body> {
    let mut resp = Response::new(Full::new(body).map_err(|never| match never {}).boxed());
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp
}

/// Sends `req` upstream along the connection's route and streams the answer back; a 502
/// from the proxy when there is none. The answer to an inspected request of the installer's
/// account (`reveal`) goes through [`reveal::respond`], which fills markers in the model's
/// tool calls when reveal is on; every other answer streams as it came. A 101 is accepted
/// only for a WebSocket handshake (`ws`), whose relay [`websocket::accept`] sets up.
async fn send(
    req: Request<Body>,
    conn: &Conn,
    shared: &Arc<Shared>,
    activity: Arc<Activity>,
    reveal: Option<reveal::Ask>,
    ws: Option<websocket::Upgrade>,
) -> Response<Body> {
    let route = Route {
        host: conn.dest.host.clone(),
        port: conn.dest.port,
        server_name: conn.server_name.clone(),
        alpn: conn.alpn.clone(),
        tls: conn.tls,
    };
    let sent = idle::until_idle(shared.upstream.send(&route, req), &activity, IDLE_TIMEOUT);
    match sent.await {
        // A WebSocket handshake the upstream accepted: the relay takes both connections.
        Some(Ok(resp)) if resp.status() == StatusCode::SWITCHING_PROTOCOLS && ws.is_some() => {
            let ws = ws.expect("a WebSocket handshake");
            websocket::accept(resp, ws, shared).unwrap_or_else(|why| {
                log::line(format_args!(
                    "ai-dlp: {} ({}): {why}; refused",
                    conn.server_name, conn.dest
                ));
                text(StatusCode::BAD_GATEWAY, &format!("ai-dlp: {why}; refused"))
            })
        }
        // Any other request's Upgrade header was dropped, so a 101 is the upstream's own
        // doing. It is refused: no tunnel is opened, so a client must not believe it has one.
        Some(Ok(resp)) if resp.status() == StatusCode::SWITCHING_PROTOCOLS => {
            log::line(format_args!(
                "ai-dlp: {} ({}): the upstream tried to switch protocols; refused",
                conn.server_name, conn.dest
            ));
            text(
                StatusCode::BAD_GATEWAY,
                "ai-dlp: protocol upgrades are not supported",
            )
        }
        Some(Ok(resp)) => {
            let (mut parts, body) = resp.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            parts.version = Version::default();
            let body = Watch::bounded(body, activity, IDLE_TIMEOUT).boxed();
            match reveal {
                Some(ask) => reveal::respond(parts, body, ask, &shared.scanner).await,
                None => Response::from_parts(parts, body),
            }
        }
        None => {
            log::line(format_args!(
                "ai-dlp: {} ({}): no answer in {} s",
                conn.server_name,
                conn.dest,
                IDLE_TIMEOUT.as_secs()
            ));
            text(
                StatusCode::BAD_GATEWAY,
                &format!("ai-dlp: {} did not answer", conn.server_name),
            )
        }
        Some(Err(e)) => {
            let why = error_chain(&e);
            log::line(format_args!(
                "ai-dlp: {} ({}): upstream error: {why}",
                conn.server_name, conn.dest
            ));
            text(
                StatusCode::BAD_GATEWAY,
                &format!("ai-dlp: cannot reach {}: {why}", conn.server_name),
            )
        }
    }
}

/// Every host a request names: the URI's (h2 :authority, or an HTTP/1 absolute-form URI)
/// and its Host header's, lowercased, without port or brackets. A request whose host is
/// ambiguous or malformed is refused (the reason is the error):
/// - more than one Host header (mitmproxy joins them, so 0.6.0 matched the joined text);
/// - any authority (Host, :authority, absolute-form URI) outside [`plain_authority`]'s
///   grammar: userinfo, commas, `*` and the like could carry a listed name past the gate
///   to an upstream that routes on it;
/// - over h2, a host header unlike :authority (mitmproxy's h2 validation refuses it).
pub(crate) fn request_hosts<B>(req: &Request<B>) -> Result<Vec<String>, &'static str> {
    let values: Vec<&HeaderValue> = req.headers().get_all(header::HOST).iter().collect();
    if values.len() > 1 {
        return Err("more than one Host header");
    }
    let mut hosts = Vec::new();
    let mut add = |host: &str| {
        let host = host.to_ascii_lowercase();
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    };
    if let Some(authority) = req.uri().authority() {
        add(plain_authority(authority.as_str())?);
    }
    if let Some(value) = values.first() {
        let text = value
            .to_str()
            .map_err(|_| "a Host header that is not text")?;
        add(plain_authority(text)?);
        if req.version() == Version::HTTP_2
            && req
                .uri()
                .authority()
                .is_some_and(|a| !a.as_str().eq_ignore_ascii_case(text))
        {
            return Err("a host header unlike :authority");
        }
    }
    Ok(hosts)
}

/// The host of a request authority (Host, :authority, absolute-form URI) in the one grammar
/// accepted: a DNS-style name (`[A-Za-z0-9._-]+`, which covers IPv4 literals) or a
/// bracketed IPv6 literal, then optionally `:` and a port of 1 to 5 digits, 1-65535. No
/// userinfo; nothing else. Returns the host without brackets.
pub(crate) fn plain_authority(text: &str) -> Result<&str, &'static str> {
    const BAD: &str = "a request host that is not a plain host[:port]";
    if text.contains('@') {
        return Err("userinfo in a request host");
    }
    let (host, port) = match text.strip_prefix('[') {
        Some(rest) => {
            let (v6, after) = rest.split_once(']').ok_or(BAD)?;
            v6.parse::<std::net::Ipv6Addr>().map_err(|_| BAD)?;
            let port = match after {
                "" => None,
                _ => Some(after.strip_prefix(':').ok_or(BAD)?),
            };
            (v6, port)
        }
        None => match text.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        },
    };
    let dns_style = |h: &str| {
        !h.is_empty()
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if !text.starts_with('[') && !dns_style(host) {
        return Err(BAD);
    }
    if let Some(port) = port {
        let digits = (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit());
        if !digits || !(1..=65535).contains(&port.parse::<u32>().unwrap_or(0)) {
            return Err(BAD);
        }
    }
    Ok(host)
}

/// The request as it goes upstream: an absolute URI (the client's authority, else the
/// server name; `http` for plain HTTP), hop-by-hop headers dropped, and HTTP/1.1 as the
/// version, so the pooled client picks the protocol from what the upstream negotiated.
fn to_upstream<B>(req: Request<B>, conn: &Conn, activity: Arc<Activity>) -> Request<Body>
where
    B: hyper::body::Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Into<idle::BoxError>,
{
    let (mut parts, body) = req.into_parts();
    set_upstream_uri(&mut parts, conn);
    parts.version = Version::HTTP_11;
    strip_hop_by_hop(&mut parts.headers);
    strip_expect_continue(&mut parts.headers);
    Request::from_parts(parts, Watch::recording(body, activity).boxed())
}

fn set_upstream_uri(parts: &mut Parts, conn: &Conn) {
    let authority = if parts.version == Version::HTTP_2 {
        parts.uri.authority().map(|a| a.to_string())
    } else {
        None
    }
    .or_else(|| {
        parts
            .headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    })
    .or_else(|| parts.uri.authority().map(|a| a.to_string()));
    let path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();
    let (scheme, default_port) = if conn.tls {
        ("https", 443)
    } else {
        ("http", 80)
    };
    let build = |authority: &str| {
        Uri::builder()
            .scheme(scheme)
            .authority(authority)
            .path_and_query(path.as_str())
            .build()
    };
    let fallback = if conn.dest.port == default_port {
        conn.server_name.clone()
    } else {
        format!("{}:{}", conn.server_name, conn.dest.port)
    };
    parts.uri = authority
        .and_then(|a| build(&a).ok())
        .or_else(|| build(&fallback).ok())
        .unwrap_or_else(|| Uri::from_static("https://invalid/"));
}

/// Drops the headers that describe one connection, not the message (RFC 9110 7.6.1): those
/// named in Connection, and Connection, Keep-Alive, Proxy-Connection, Transfer-Encoding
/// (hyper frames bodies itself), Upgrade, and TE other than "trailers".
pub(crate) fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| HeaderName::from_bytes(n.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
    let te_trailers = headers
        .get_all(header::TE)
        .iter()
        .all(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
    if !te_trailers {
        headers.remove(header::TE);
    }
}

/// mitmproxy answers `expect: 100-continue` itself and drops the header (hyper's server
/// sends the 100 when the body is first read), so the upstream never sees it.
fn strip_expect_continue(headers: &mut HeaderMap) {
    if headers
        .get(header::EXPECT)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"))
    {
        headers.remove(header::EXPECT);
    }
}

/// A short text answer from the proxy itself.
fn text(status: StatusCode, message: &str) -> Response<Body> {
    let mut resp = Response::new(
        Full::new(Bytes::from(format!("{message}\n")))
            .map_err(|never| match never {})
            .boxed(),
    );
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

/// An error and its causes, for a log line.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header `x-ai-dlp-test-fault` through the request path (the head to the scan's
    /// input, then the scan and its event): each value, sent with a key, gives `(the
    /// outcome's body, the event lines)`.
    async fn with_fault_header(values: &[&str]) -> (Vec<Bytes>, Vec<String>) {
        let dir = std::env::temp_dir().join(format!(
            "http-fault-{}-{}",
            std::process::id(),
            values.len()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vars = crate::test_support::vars(&dir, &[]);
        let config = crate::Config::from_vars(dir.clone(), vars).unwrap();
        let scanner = Arc::new(scan::Scanner::new(&config, &crate::ca::provider()));
        // An access-key-shaped value with 16 different characters after its prefix (entropy
        // 4 bits, over gitleaks' 3 for this rule), the same on every run (R-3.4): a fixed
        // shuffle of the base32 alphabet (Fisher-Yates with a fixed xorshift seed).
        let mut alphabet = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for i in (1..alphabet.len()).rev() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            alphabet.swap(i, (x % (i as u64 + 1)) as usize);
        }
        let key = ["AK", "IA", std::str::from_utf8(&alphabet[..16]).unwrap()].concat();
        let body = format!(r#"{{"messages":[{{"role":"user","content":"use {key} now"}}]}}"#);
        let mut bodies = Vec::new();
        for value in values {
            let (parts, ()) = Request::post("/v1/messages")
                .header("host", "api.anthropic.com")
                .header("content-type", "application/json")
                .header("x-ai-dlp-test-fault", *value)
                .body(())
                .unwrap()
                .into_parts();
            let input = scan_input(
                &parts,
                Bytes::from(body.clone()),
                "api.anthropic.com /v1/messages".into(),
                "api.anthropic.com".into(),
                None,
                None,
                false,
            );
            let outcome =
                tokio::time::timeout(std::time::Duration::from_secs(60), scanner.inspect(input))
                    .await
                    .expect("answered");
            let Outcome::Forward { body: sent, .. } = outcome else {
                panic!("{value}: not forwarded");
            };
            assert!(
                !sent.windows(key.len()).any(|w| w == key.as_bytes()),
                "{value}: the key left"
            );
            bodies.push(sent);
        }
        let events = std::fs::read_to_string(dir.join("events.jsonl"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        (bodies, events)
    }

    /// Without the test harness the header has no effect on any value: each request is
    /// scanned by the engine as usual (and `abort` or `hang` would end or stop this test).
    #[cfg(not(feature = "test-harness"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn fault_header_is_ignored_without_test_harness() {
        let values = [
            "decline",
            "fail",
            "panic",
            "hang",
            "abort",
            "abort-last-resort",
        ];
        let (_, events) = with_fault_header(&values).await;
        assert_eq!(events.len(), values.len());
        for e in &events {
            assert!(e.contains("\"action\": \"redacted\""), "{e}");
            assert!(!e.contains("Rust scan engine"), "{e}");
        }
    }

    /// The same path in a test harness build: the header does act (the twin of the test
    /// above, so that one is known to look at the right place).
    #[cfg(feature = "test-harness")]
    #[tokio::test(flavor = "multi_thread")]
    async fn fault_header_acts_with_test_harness() {
        let (_, events) = with_fault_header(&["decline", "fail"]).await;
        assert!(
            events[0].contains("Rust scan engine declined (test fault)"),
            "{}",
            events[0]
        );
        assert!(
            events[1].contains("Rust scan engine failed (error)"),
            "{}",
            events[1]
        );
    }

    fn req(version: Version, uri: &str, host: Option<&str>) -> Request<()> {
        let mut b = Request::builder().version(version).uri(uri);
        if let Some(h) = host {
            b = b.header("host", h);
        }
        b.body(()).unwrap()
    }

    #[test]
    fn every_host_a_request_names() {
        let h = |v, uri, host| request_hosts(&req(v, uri, host));
        let ok = |v: &[&str]| Ok(v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            h(Version::HTTP_11, "/x", Some("API.Anthropic.com:443")),
            ok(&["api.anthropic.com"])
        );
        assert_eq!(
            h(Version::HTTP_11, "https://a.example/x", Some("b.example")),
            ok(&["a.example", "b.example"])
        );
        assert_eq!(
            h(Version::HTTP_11, "https://a.example/x", None),
            ok(&["a.example"])
        );
        assert_eq!(
            h(Version::HTTP_2, "https://a.example/x", Some("A.example")),
            ok(&["a.example"])
        );
        assert_eq!(
            h(Version::HTTP_2, "/x", Some("b.example")),
            ok(&["b.example"])
        );
        assert_eq!(h(Version::HTTP_11, "/x", Some("[::1]:8443")), ok(&["::1"]));
        assert_eq!(h(Version::HTTP_11, "/x", None), ok(&[]));
        assert!(h(Version::HTTP_11, "/x", Some("api.anthropic.com/")).is_err());
        for bad in [
            "api.anthropic.com@relay.test",
            "user:pw@relay.test",
            "api.anthropic.com,relay.test",
            "api.anthropic.com;relay.test",
            "*",
            "relay.test:abc",
            "relay.test:0",
            "relay.test:65536",
            "relay.test:000443",
            "relay.test:",
            ":443",
            "",
            "a:1:2",
            "[::1",
            "[nope]:443",
            "[::1]x",
            "relay.test api",
            "relay%2etest",
        ] {
            assert!(plain_authority(bad).is_err(), "{bad:?}");
        }
        for (good, host) in [
            ("relay.test", "relay.test"),
            ("relay.test:443", "relay.test"),
            ("127.0.0.1:65535", "127.0.0.1"),
            ("[2001:db8::1]:8443", "2001:db8::1"),
            ("[::1]", "::1"),
            ("under_score-x.example:1", "under_score-x.example"),
        ] {
            assert_eq!(plain_authority(good), Ok(host), "{good:?}");
        }
        assert!(h(Version::HTTP_11, "/x", Some("a b")).is_err());
        assert!(h(Version::HTTP_2, "https://a.example/x", Some("b.example")).is_err());
        let mut two = req(Version::HTTP_11, "/x", Some("relay.test"));
        two.headers_mut()
            .append("host", HeaderValue::from_static("api.anthropic.com"));
        assert_eq!(request_hosts(&two), Err("more than one Host header"));
    }

    #[test]
    fn listed_server_name_or_host_is_inspected() {
        let lists = Lists::parse("anthropic.com\nrelay relay.test\n", |_| {});
        let hosts = |h: &[&str]| h.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(!inspected(
            &lists,
            "relay.test",
            &hosts(&["relay.test"]),
            false
        ));
        assert!(!inspected(&lists, "relay.test", &[], false));
        // No server name to a known AI address: inspected, whatever the Host.
        assert!(inspected(&lists, "relay.test", &[], true));
        assert!(inspected(
            &lists,
            "relay.test",
            &hosts(&["api.anthropic.com"]),
            false
        ));
        assert!(inspected(
            &lists,
            "relay.test",
            &hosts(&["relay.test", "api.anthropic.com"]),
            false
        ));
        assert!(inspected(
            &lists,
            "api.anthropic.com",
            &hosts(&["relay.test"]),
            false
        ));
    }

    #[test]
    fn hop_by_hop_headers_are_dropped() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("connection", "keep-alive, x-private"),
            ("x-private", "1"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "keep-alive"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "websocket"),
            ("te", "gzip"),
            ("content-type", "application/json"),
            ("content-length", "2"),
        ] {
            h.append(k, HeaderValue::from_static(v));
        }
        strip_hop_by_hop(&mut h);
        let mut left: Vec<_> = h.keys().map(|k| k.as_str()).collect();
        left.sort();
        assert_eq!(left, ["content-length", "content-type"]);
        let mut h = HeaderMap::new();
        h.insert("te", HeaderValue::from_static("trailers"));
        strip_hop_by_hop(&mut h);
        assert!(h.contains_key("te"));
    }

    #[test]
    fn expect_continue_is_answered_not_forwarded() {
        let mut h = HeaderMap::new();
        h.insert("expect", HeaderValue::from_static("100-Continue"));
        strip_expect_continue(&mut h);
        assert!(!h.contains_key("expect"));
        h.insert("expect", HeaderValue::from_static("something-else"));
        strip_expect_continue(&mut h);
        assert!(h.contains_key("expect"));
    }
}
