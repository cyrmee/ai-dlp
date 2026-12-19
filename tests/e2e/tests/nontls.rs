//! Bytes that are not TLS, through the proxy's CONNECT tunnel to a plain TCP upstream.
//!
//! Recorded against 0.6.0 (mitmproxy 12.3.1; the TLS parts of 12.2.3 are identical). The
//! decision is mitmproxy's own, made before the addon's `tls_clienthello` runs, from the
//! first bytes the client sends (addons/next_layer.py): TLS goes to the TLS layers, where
//! the addon sees a ClientHello; anything else is raw TCP (when it does not look like an
//! HTTP request line) or HTTP, whose requests the addon inspects by Host. The listeners
//! the service runs (`--mode transparent`) reach the same code (step 3 onward), so the
//! regular-mode world here pins them both.

use aidlp_e2e::gen::Gen;
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::world::{World, WorldConfig};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A TCP upstream that records what it receives and answers `reply` to the first bytes.
struct PlainUpstream {
    addr: SocketAddr,
    got: Arc<Mutex<Vec<u8>>>,
}

impl PlainUpstream {
    fn start(last_octet: u8, reply: &'static [u8]) -> PlainUpstream {
        let listener = TcpListener::bind((Ipv4Addr::new(127, 0, 0, last_octet), 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let record = got.clone();
        std::thread::spawn(move || {
            while let Ok((mut conn, _)) = listener.accept() {
                let record = record.clone();
                std::thread::spawn(move || {
                    conn.set_read_timeout(Some(Duration::from_secs(5))).ok();
                    let mut buf = [0u8; 4096];
                    let mut answered = false;
                    while let Ok(n) = conn.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        record.lock().unwrap().extend_from_slice(&buf[..n]);
                        if !answered {
                            answered = true;
                            let _ = conn.write_all(reply);
                        }
                    }
                });
            }
        });
        PlainUpstream { addr, got }
    }

    /// What arrived, once something has (or `wait` has passed).
    fn received(&self, wait: Duration) -> Vec<u8> {
        let end = Instant::now() + wait;
        while Instant::now() < end && self.got.lock().unwrap().is_empty() {
            std::thread::sleep(Duration::from_millis(50));
        }
        self.got.lock().unwrap().clone()
    }
}

/// CONNECT to `to` through the proxy, send `bytes`, and read what comes back for up to
/// `wait` (until the proxy closes). Returns what came back.
fn through_connect(world: &World, to: SocketAddr, bytes: &[u8], wait: Duration) -> Vec<u8> {
    let mut tcp = TcpStream::connect(world.proxy_addr()).unwrap();
    tcp.write_all(format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n").as_bytes())
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).expect("the CONNECT answer");
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"), "{head:?}");
    tcp.write_all(bytes).unwrap();
    tcp.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let end = Instant::now() + wait;
    let mut back = Vec::new();
    let mut buf = [0u8; 4096];
    while Instant::now() < end {
        match tcp.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => back.extend_from_slice(&buf[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
        }
    }
    back
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn non_tls_bytes_to_unlisted_destination_are_passed_through_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = PlainUpstream::start(5, b"\x00\x01pong\r\n");
    // Not TLS, and not an HTTP request line (no space in the first line): raw TCP.
    let bytes = b"\x00\x01binary-greeting\xff\xfe\r\nmore".to_vec();

    let back = through_connect(&world, up.addr, &bytes, Duration::from_secs(3));

    assert_eq!(up.received(Duration::from_secs(3)), bytes);
    assert_eq!(back, b"\x00\x01pong\r\n");
    assert_eq!(world.events(), Vec::<serde_json::Value>::new());
}

#[test]
fn non_tls_bytes_to_unlisted_destination_are_passed_through() {
    non_tls_bytes_to_unlisted_destination_are_passed_through_run(target_or_skip!());
}

/// What 0.6.0 does with plain HTTP in the tunnel: its HTTP layer parses the request, and
/// the addon inspects it by Host. A listed Host gets its secret redacted before the
/// upstream sees it; an unlisted one is forwarded as it is. (Not raw bytes either way.)
fn plain_http_in_the_tunnel_is_inspected_by_host_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = PlainUpstream::start(6, b"");
    let key = Gen::new(11).aws_key();
    let body =
        serde_json::json!({"messages": [{"role": "user", "content": format!("key {key} here")}]})
            .to_string();
    let req = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );

    through_connect(&world, up.addr, req.as_bytes(), Duration::from_secs(3));

    let got = up.received(Duration::from_secs(3));
    assert!(
        contains(&got, b"POST /v1/messages"),
        "the request did not arrive: {got:?}"
    );
    assert!(
        !contains(&got, key.as_bytes()),
        "the upstream got the key: plain HTTP to a listed Host was not inspected"
    );
    assert!(contains(&got, b"[REDACTED:"));
}

#[test]
fn plain_http_in_the_tunnel_is_inspected_by_host() {
    plain_http_in_the_tunnel_is_inspected_by_host_run(target_or_skip!());
}

fn plain_http_to_unlisted_host_arrives_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = PlainUpstream::start(7, b"");
    let key = Gen::new(12).aws_key();
    let body = format!("key {key}");
    let req = format!(
        "POST /x HTTP/1.1\r\nHost: example.org\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );

    through_connect(&world, up.addr, req.as_bytes(), Duration::from_secs(3));

    let got = up.received(Duration::from_secs(3));
    assert!(
        contains(&got, key.as_bytes()),
        "an unlisted host's body arrives unchanged: {got:?}"
    );
}

#[test]
fn plain_http_to_unlisted_host_arrives() {
    plain_http_to_unlisted_host_arrives_run(target_or_skip!());
}

/// A TLS handshake record whose ClientHello mitmproxy's parser rejects (it ends inside the
/// random). mitmproxy's TLS layer closes the connection with "Cannot parse ClientHello"
/// before `tls_clienthello` runs, so the upstream gets nothing, whatever the destination.
fn malformed_client_hello_never_reaches_the_upstream_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = PlainUpstream::start(8, b"must-not-be-sent");
    let mut record = vec![0x16, 0x03, 0x01, 0x00, 0x0e, 0x01, 0x00, 0x00, 0x0a];
    record.extend_from_slice(&[0x03, 0x03, 1, 2, 3, 4, 5, 6, 7, 8]);

    let back = through_connect(&world, up.addr, &record, Duration::from_secs(3));

    assert_eq!(back, b"", "the client got bytes back");
    assert_eq!(
        up.received(Duration::from_secs(1)),
        b"",
        "the upstream got bytes"
    );
}

#[test]
fn malformed_client_hello_never_reaches_the_upstream() {
    malformed_client_hello_never_reaches_the_upstream_run(target_or_skip!());
}
