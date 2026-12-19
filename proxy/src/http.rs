//! HTTP on an intercepted connection: hyper serves the client (HTTP/1.1 or h2, as the TLS
//! handshake negotiated; either when no ALPN was), and each request is forwarded upstream
//! ([`crate::upstream`]) with its body and the response streamed through.
//!
//! Only relayed connections reach this module in this task, and only their requests that
//! 0.6.0 would not inspect: a request is inspected when the connection's server name or the
//! request's host is a listed domain (0.6.0's `_inspected`), and until the scan hook exists
//! such a request is refused here, never forwarded ([`inspected`]).

use crate::Shared;
use crate::domains::Lists;
use crate::idle::{self, Activity, IDLE_TIMEOUT, Watch};
use crate::listen::Destination;
use crate::log;
use crate::upstream::{Body, Route};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

/// One intercepted connection, as its requests need it.
#[derive(Debug)]
pub(crate) struct Conn {
    /// Where its requests go.
    pub dest: Destination,
    /// The client's server name (else the destination address): the upstream's too.
    pub server_name: String,
    /// The protocol negotiated with the client, if any.
    pub alpn: Option<Vec<u8>>,
}

/// Serves the client's requests on `io` until the connection ends.
pub(crate) async fn serve<I>(io: I, conn: Arc<Conn>, shared: Arc<Shared>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder.http1().timer(TokioTimer::new());
    builder.http2().timer(TokioTimer::new());
    // h2 only when negotiated: a client without ALPN speaks HTTP/1, as with mitmproxy
    // (no h2 prior knowledge).
    let builder = match conn.alpn.as_deref() {
        Some(b"h2") => builder.http2_only(),
        _ => builder.http1_only(),
    };
    let service = hyper::service::service_fn(move |req| {
        let conn = conn.clone();
        let shared = shared.clone();
        async move { Ok::<_, Infallible>(forward(req, &conn, &shared).await) }
    });
    let _ = builder.serve_connection(TokioIo::new(io), service).await;
}

/// 0.6.0's `_inspected` (without the AI-address rule, Task 6): the connection's server name
/// or a host the request names is a listed domain, so a mismatched Host cannot skip the
/// scan. Every candidate counts ([`request_hosts`]), not only the one mitmproxy's
/// `pretty_host` would pick, so a parser difference cannot let a listed host through.
pub(crate) fn inspected(lists: &Lists, server_name: &str, hosts: &[String]) -> bool {
    lists.inspected(Some(server_name)) || hosts.iter().any(|h| lists.inspected(Some(h)))
}

async fn forward(req: Request<Incoming>, conn: &Conn, shared: &Shared) -> Response<Body> {
    let hosts = match request_hosts(&req) {
        Ok(hosts) => hosts,
        Err(why) => {
            log::line(format_args!(
                "ai-dlp: refusing a request on a connection to {}: {why}",
                conn.server_name
            ));
            return text(StatusCode::BAD_REQUEST, &format!("ai-dlp: refused: {why}"));
        }
    };
    let lists = shared.domains.current();
    if inspected(&lists, &conn.server_name, &hosts) {
        // Fail closed: scanning comes with the scan hook (Task 4); until then a request
        // that must be inspected is answered here and never leaves.
        log::line(format_args!(
            "ai-dlp: not forwarding a request for {} on a connection to {}: it must be \
             inspected, and inspection is not implemented yet",
            hosts.join(", "),
            conn.server_name
        ));
        return text(
            StatusCode::BAD_GATEWAY,
            "ai-dlp: this request must be inspected; it was not sent",
        );
    }
    let route = Route {
        host: conn.dest.host.clone(),
        port: conn.dest.port,
        server_name: conn.server_name.clone(),
        alpn: conn.alpn.clone(),
    };
    // The exchange's idle bound (crate::idle): the wait for the response head ends after
    // IDLE_TIMEOUT with neither a request-body frame nor an answer, and the response body
    // fails after IDLE_TIMEOUT without a frame.
    let activity = Arc::new(Activity::new());
    let req = to_upstream(req, conn, activity.clone());
    let sent = idle::until_idle(shared.upstream.send(&route, req), &activity, IDLE_TIMEOUT);
    match sent.await {
        Some(Ok(resp)) => {
            let (mut parts, body) = resp.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            parts.version = Version::default();
            let body = Watch::bounded(body, activity, IDLE_TIMEOUT);
            Response::from_parts(parts, body.boxed())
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
/// server name), hop-by-hop headers dropped, and HTTP/1.1 as the version, so the pooled
/// client picks the protocol from what the upstream negotiated.
fn to_upstream(req: Request<Incoming>, conn: &Conn, activity: Arc<Activity>) -> Request<Body> {
    let (mut parts, body) = req.into_parts();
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
    let build = |authority: &str| {
        Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(path.as_str())
            .build()
    };
    let fallback = if conn.dest.port == 443 {
        conn.server_name.clone()
    } else {
        format!("{}:{}", conn.server_name, conn.dest.port)
    };
    parts.uri = authority
        .and_then(|a| build(&a).ok())
        .or_else(|| build(&fallback).ok())
        .unwrap_or_else(|| Uri::from_static("https://invalid/"));
    parts.version = Version::HTTP_11;
    strip_hop_by_hop(&mut parts.headers);
    Request::from_parts(parts, Watch::recording(body, activity).boxed())
}

/// Drops the headers that describe one connection, not the message (RFC 9110 7.6.1): those
/// named in Connection, and Connection, Keep-Alive, Proxy-Connection, Transfer-Encoding
/// (hyper frames bodies itself), Upgrade, and TE other than "trailers".
fn strip_hop_by_hop(headers: &mut HeaderMap) {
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
        assert!(!inspected(&lists, "relay.test", &hosts(&["relay.test"])));
        assert!(!inspected(&lists, "relay.test", &[]));
        assert!(inspected(
            &lists,
            "relay.test",
            &hosts(&["api.anthropic.com"])
        ));
        assert!(inspected(
            &lists,
            "relay.test",
            &hosts(&["relay.test", "api.anthropic.com"])
        ));
        assert!(inspected(
            &lists,
            "api.anthropic.com",
            &hosts(&["relay.test"])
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
}
