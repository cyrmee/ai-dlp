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
    let builder = match conn.alpn.as_deref() {
        Some(b"h2") => builder.http2_only(),
        Some(_) => builder.http1_only(),
        None => builder,
    };
    let service = hyper::service::service_fn(move |req| {
        let conn = conn.clone();
        let shared = shared.clone();
        async move { Ok::<_, Infallible>(forward(req, &conn, &shared).await) }
    });
    let _ = builder.serve_connection(TokioIo::new(io), service).await;
}

/// 0.6.0's `_inspected` (without the AI-address rule, Task 6): the connection's server name
/// or the request's host is a listed domain, so a mismatched Host cannot skip the scan.
pub(crate) fn inspected(lists: &Lists, server_name: &str, host: Option<&str>) -> bool {
    lists.inspected(Some(server_name)) || lists.inspected(host)
}

async fn forward(req: Request<Incoming>, conn: &Conn, shared: &Shared) -> Response<Body> {
    let host = request_host(&req);
    let lists = shared.domains.current();
    if inspected(&lists, &conn.server_name, host.as_deref()) {
        // Fail closed: scanning comes with the scan hook (Task 4); until then a request
        // that must be inspected is answered here and never leaves.
        log::line(format_args!(
            "ai-dlp: not forwarding a request for {} on a connection to {}: it must be \
             inspected, and inspection is not implemented yet",
            host.as_deref().unwrap_or(&conn.server_name),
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
    let req = to_upstream(req, conn);
    match shared.upstream.send(&route, req).await {
        Ok(resp) => {
            let (mut parts, body) = resp.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            parts.version = Version::default();
            Response::from_parts(parts, body.boxed())
        }
        Err(e) => {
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

/// The request's host as mitmproxy's `pretty_host` reads it: h2's :authority (else Host),
/// HTTP/1's Host header (else the URI's host); without the port, lowercased.
pub(crate) fn request_host<B>(req: &Request<B>) -> Option<String> {
    let from_header = || {
        req.headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<hyper::http::uri::Authority>().ok())
            .map(|a| a.host().to_string())
    };
    let from_uri = || req.uri().host().map(str::to_string);
    let host = if req.version() == Version::HTTP_2 {
        from_uri().or_else(from_header)
    } else {
        from_header().or_else(from_uri)
    }?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Some(host.to_ascii_lowercase())
}

/// The request as it goes upstream: an absolute URI (the client's authority, else the
/// server name), hop-by-hop headers dropped, and HTTP/1.1 as the version, so the pooled
/// client picks the protocol from what the upstream negotiated.
fn to_upstream(req: Request<Incoming>, conn: &Conn) -> Request<Body> {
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
    Request::from_parts(parts, body.boxed())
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
    fn host_as_mitmproxy_pretty_host() {
        let h = |v, uri, host| request_host(&req(v, uri, host));
        assert_eq!(
            h(Version::HTTP_11, "/x", Some("API.Anthropic.com:443")).as_deref(),
            Some("api.anthropic.com")
        );
        assert_eq!(
            h(Version::HTTP_11, "https://a.example/x", Some("b.example")).as_deref(),
            Some("b.example")
        );
        assert_eq!(
            h(Version::HTTP_11, "https://a.example/x", None).as_deref(),
            Some("a.example")
        );
        assert_eq!(
            h(Version::HTTP_2, "https://a.example/x", Some("b.example")).as_deref(),
            Some("a.example")
        );
        assert_eq!(
            h(Version::HTTP_2, "/x", Some("b.example")).as_deref(),
            Some("b.example")
        );
        assert_eq!(
            h(Version::HTTP_11, "/x", Some("[::1]:8443")).as_deref(),
            Some("::1")
        );
        assert_eq!(h(Version::HTTP_11, "/x", None), None);
    }

    #[test]
    fn listed_server_name_or_host_is_inspected() {
        let lists = Lists::parse("anthropic.com\nrelay relay.test\n", |_| {});
        assert!(!inspected(&lists, "relay.test", Some("relay.test")));
        assert!(!inspected(&lists, "relay.test", None));
        assert!(inspected(&lists, "relay.test", Some("api.anthropic.com")));
        assert!(inspected(&lists, "api.anthropic.com", Some("relay.test")));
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
