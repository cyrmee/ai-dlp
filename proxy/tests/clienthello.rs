//! The ClientHello peek and the connection limits, through a running proxy (the CONNECT
//! front-end, so test-harness only) and a plain TCP upstream that records what reaches it.
#![cfg(feature = "test-harness")]

use proxy::{Config, Listeners};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The tests share the process-wide connection count: one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A proxy on a free loopback port, in this process, that inspects `anthropic.com`. It reads
/// no settings from the machine (a scratch confdir and domains file).
fn start_proxy() -> SocketAddr {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir: PathBuf = [
        env!("CARGO_TARGET_TMPDIR"),
        &format!(
            "clienthello-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ),
    ]
    .iter()
    .collect();
    std::fs::create_dir_all(&dir).unwrap();
    let domains = dir.join("domains.txt");
    std::fs::write(&domains, "anthropic.com\n").unwrap();
    let vars = {
        let dir = dir.clone();
        move |name: &str| match name {
            "AI_DLP_CONFIG_DIR" => Some(dir.clone().into_os_string()),
            // The marker key and the rest of the state: never the host's /var/lib/ai-dlp.
            "AI_DLP_STATE_DIR" => Some(dir.clone().into_os_string()),
            "AI_DLP_DOMAINS" => Some(domains.clone().into_os_string()),
            "AI_DLP_EVENTS" => Some(dir.join("events.jsonl").into_os_string()),
            _ => None,
        }
    };
    let config = Config::from_vars(dir, vars).unwrap();
    let addr = {
        let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        free.local_addr().unwrap()
    };
    let listeners = Listeners {
        connect: vec![addr],
        transparent: vec![],
    };
    std::thread::spawn(move || {
        let _ = proxy::run_blocking(config, listeners);
    });
    // Ready means the accept loop has taken a connection: a probe that gets an answer
    // (405) and the close has been accepted, counted, and (below) uncounted again. A bare
    // connect is not enough: it succeeds from the backlog before anything is accepted.
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut probe) = TcpStream::connect(addr) {
            probe
                .set_read_timeout(Some(Duration::from_millis(200)))
                .ok();
            let _ = probe.write_all(b"GET / HTTP/1.1\r\n\r\n");
            let mut sink = Vec::new();
            if probe.read_to_end(&mut sink).is_ok() && !sink.is_empty() {
                break;
            }
        }
        assert!(Instant::now() < until, "the proxy did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    wait_for_open(0, Duration::from_secs(5));
    addr
}

/// Waits until the proxy counts `n` open connections.
fn wait_for_open(n: usize, within: Duration) -> Duration {
    let start = Instant::now();
    while proxy::stats::open_connections() != n {
        assert!(
            start.elapsed() < within,
            "{} connections still open after {within:?}, wanted {n}",
            proxy::stats::open_connections()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    start.elapsed()
}

/// A TCP upstream: records every byte that reaches it, and answers `reply` to a first read.
struct Upstream {
    addr: SocketAddr,
    got: Arc<Mutex<Vec<u8>>>,
}

impl Upstream {
    fn start(reply: &'static [u8]) -> Upstream {
        Upstream::start_on(Ipv4Addr::LOCALHOST, reply)
    }

    fn start_on(ip: Ipv4Addr, reply: &'static [u8]) -> Upstream {
        let listener = TcpListener::bind((ip, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let record = got.clone();
        std::thread::spawn(move || {
            while let Ok((mut conn, _)) = listener.accept() {
                let record = record.clone();
                std::thread::spawn(move || {
                    conn.set_read_timeout(Some(Duration::from_secs(8))).ok();
                    let mut buf = [0u8; 4096];
                    let mut answered = false;
                    while let Ok(n) = conn.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        record.lock().unwrap().extend_from_slice(&buf[..n]);
                        if !answered && !reply.is_empty() {
                            answered = true;
                            let _ = conn.write_all(reply);
                        }
                    }
                });
            }
        });
        Upstream { addr, got }
    }

    /// What has arrived, waiting up to `wait` for at least `at_least` bytes.
    fn received(&self, at_least: usize, wait: Duration) -> Vec<u8> {
        let end = Instant::now() + wait;
        while Instant::now() < end && self.got.lock().unwrap().len() < at_least {
            std::thread::sleep(Duration::from_millis(20));
        }
        self.got.lock().unwrap().clone()
    }
}

/// A client connection through the proxy's CONNECT to `to` (an authority).
fn tunnel(proxy: SocketAddr, to: &str) -> TcpStream {
    let mut tcp = TcpStream::connect(proxy).unwrap();
    tcp.set_nodelay(true).unwrap();
    tcp.write_all(format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n").as_bytes())
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).expect("the CONNECT answer");
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"), "{head:?}");
    tcp
}

/// Reads until the proxy closes the connection or `wait` passes; whether it closed, and
/// what came back.
fn read_until_closed(tcp: &mut TcpStream, wait: Duration) -> (bool, Vec<u8>) {
    tcp.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let end = Instant::now() + wait;
    let mut back = Vec::new();
    let mut buf = [0u8; 4096];
    while Instant::now() < end {
        match tcp.read(&mut buf) {
            Ok(0) => return (true, back),
            Ok(n) => back.extend_from_slice(&buf[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return (true, back),
        }
    }
    (false, back)
}

/// A ClientHello message with `sni`, in the records `per_record` bytes apart.
fn hello_records(sni: &str, per_record: usize) -> Vec<u8> {
    hello_records_for(Some(sni), false, per_record)
}

/// The same, with no server name when `sni` is None, and an Encrypted Client Hello
/// extension (0xfe0d) when `ech`.
fn hello_records_for(sni: Option<&str>, ech: bool, per_record: usize) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(sni) = sni {
        let name = sni.as_bytes();
        let mut entry = vec![0u8];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name);
        let mut list = (entry.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&entry);
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&list);
    }
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    if ech {
        exts.extend_from_slice(&[0xfe, 0x0d, 0x00, 0x00]);
    }
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02, 0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut msg = vec![0x01];
    msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    let mut out = Vec::new();
    for piece in msg.chunks(per_record) {
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(piece.len() as u16).to_be_bytes());
        out.extend_from_slice(piece);
    }
    out
}

#[test]
fn split_clienthello_is_assembled() {
    let _one = serial();
    let proxy = start_proxy();
    let up = Upstream::start(b"");
    let hello = hello_records("example.org", 4096);
    let mut client = tunnel(proxy, &up.addr.to_string());

    // Three writes, 50 ms apart, cut inside the record header and inside the hello.
    let (a, rest) = hello.split_at(3);
    let (b, c) = rest.split_at(rest.len() / 2);
    for piece in [a, b, c] {
        client.write_all(piece).unwrap();
        client.flush().unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }

    // Unlisted name: decided only on the whole hello, then passed through byte for byte.
    assert_eq!(up.received(hello.len(), Duration::from_secs(5)), hello);
}

#[test]
fn hello_over_several_records_is_assembled() {
    let _one = serial();
    let proxy = start_proxy();
    let up = Upstream::start(b"");
    let hello = hello_records("example.org", 40);
    let mut client = tunnel(proxy, &up.addr.to_string());
    client.write_all(&hello).unwrap();
    assert_eq!(up.received(hello.len(), Duration::from_secs(5)), hello);
}

#[test]
fn oversized_record_is_refused_without_panic() {
    let _one = serial();
    let proxy = start_proxy();
    let up = Upstream::start(b"");
    let started = Instant::now();

    // A record header claiming 0x4001 bytes (one more than TLS allows), and nothing after
    // it: refused from the header alone, without waiting for a body.
    let mut client = tunnel(proxy, &up.addr.to_string());
    client.write_all(&[0x16, 0x03, 0x01, 0x40, 0x01]).unwrap();
    let (closed, back) = read_until_closed(&mut client, Duration::from_secs(3));
    assert!(closed, "the connection was not refused");
    assert_eq!(back, b"");

    // A well-framed record whose ClientHello claims 16 MiB: refused as soon as it says so.
    let mut client = tunnel(proxy, &up.addr.to_string());
    client
        .write_all(&[
            0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0xff, 0xff, 0xff, 1, 2, 3, 4,
        ])
        .unwrap();
    let (closed, back) = read_until_closed(&mut client, Duration::from_secs(3));
    assert!(closed, "the connection was not refused");
    assert_eq!(back, b"");

    // Both were refused far inside the 10 s peek time, and nothing reached the upstream.
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(up.received(1, Duration::from_millis(300)), b"");

    // The proxy still serves.
    let hello = hello_records("example.org", 4096);
    let mut client = tunnel(proxy, &up.addr.to_string());
    client.write_all(&hello).unwrap();
    assert_eq!(up.received(hello.len(), Duration::from_secs(5)), hello);
}

#[test]
fn idle_connections_time_out() {
    let _one = serial();
    let proxy = start_proxy();
    let up = Upstream::start(b"");
    let baseline = proxy::stats::open_connections();
    assert_eq!(baseline, 0);

    // 200 that never say anything (not even a CONNECT) and 200 that CONNECT, then send the
    // start of a TLS record and stop: each waits for the 10 s limit, all at once.
    let mut held = Vec::new();
    for _ in 0..200 {
        held.push(TcpStream::connect(proxy).unwrap());
    }
    for _ in 0..200 {
        let mut c = tunnel(proxy, &up.addr.to_string());
        c.write_all(&[0x16, 0x03, 0x01, 0x01, 0x00, 0x01]).unwrap();
        held.push(c);
    }
    assert!(proxy::stats::open_connections() >= 400);

    // A normal connection works meanwhile.
    let hello = hello_records("example.org", 4096);
    let mut client = tunnel(proxy, &up.addr.to_string());
    client.write_all(&hello).unwrap();
    assert_eq!(up.received(hello.len(), Duration::from_secs(5)), hello);
    drop(client);

    let took = wait_for_open(baseline, Duration::from_secs(15));
    eprintln!("400 idle and garbage connections gone after {took:?}");
    // The proxy closed them (the clients see the end), none is a leak.
    for c in held.iter_mut().step_by(37) {
        let (closed, _) = read_until_closed(c, Duration::from_secs(1));
        assert!(closed);
    }
}

/// An AWS-style access key made at run time (the prefix split, so no scanner reads this
/// file as holding one).
fn aws_key() -> String {
    const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut x = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
        | 1;
    let mut key = ["AK", "IA"].concat();
    for _ in 0..16 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        key.push(BASE32[(x % 32) as usize] as char);
    }
    key
}

#[test]
fn non_tls_bytes_are_passed_through_or_dropped_as_0_6_0_does() {
    let _one = serial();
    let proxy = start_proxy();
    let up = Upstream::start(b"\x00pong");
    let dest = up.addr.to_string();
    let port = up.addr.port();

    // Not TLS and not an HTTP request line: raw TCP in mitmproxy, so raw bytes here, to an
    // unlisted destination. Both ways.
    let raw = b"\x00\x01binary\xff\r\nhello".to_vec();
    let mut c = tunnel(proxy, &dest);
    c.write_all(&raw).unwrap();
    assert_eq!(up.received(raw.len(), Duration::from_secs(5)), raw);
    let (_, back) = read_until_closed(&mut c, Duration::from_millis(500));
    assert_eq!(back, b"\x00pong");
    drop(c);

    // A listed destination (by name) is closed before anything reaches it.
    let before = up.received(0, Duration::ZERO).len();
    let mut c = tunnel(proxy, &format!("api.anthropic.com:{port}"));
    c.write_all(&raw).unwrap();
    let (closed, back) = read_until_closed(&mut c, Duration::from_secs(5));
    assert!(closed && back.is_empty());

    // Plain HTTP is served, and inspected by Host as 0.6.0 does: a listed Host's body
    // reaches the destination redacted.
    let key = aws_key();
    let body = format!(r#"{{"text":"key {key} here"}}"#);
    let mut c = tunnel(proxy, &dest);
    c.write_all(
        format!(
            "POST /x HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .unwrap();
    let got = up.received(before + 1, Duration::from_secs(10));
    let got = String::from_utf8_lossy(&got[before..]).into_owned();
    assert!(got.starts_with("POST /x HTTP/1.1\r\n"), "{got:?}");
    assert!(!got.contains(&key), "the plain-HTTP body left with the key");
    assert!(got.contains("[REDACTED:"), "{got:?}");
    drop(c);
    let before = up.received(0, Duration::ZERO).len();

    // A ClientHello mitmproxy cannot parse: closed, whatever the destination.
    let mut c = tunnel(proxy, &dest);
    let mut bad = vec![0x16, 0x03, 0x01, 0x00, 0x0e, 0x01, 0x00, 0x00, 0x0a];
    bad.extend_from_slice(&[0x03, 0x03, 1, 2, 3, 4, 5, 6, 7, 8]);
    c.write_all(&bad).unwrap();
    let (closed, back) = read_until_closed(&mut c, Duration::from_secs(5));
    assert!(closed && back.is_empty());

    assert_eq!(up.received(0, Duration::ZERO).len(), before);
}

#[test]
fn nothing_reaches_a_learned_ai_address_unscanned() {
    let _one = serial();
    let proxy = start_proxy();
    // Two upstreams on different loopback addresses: only the first is taught to the proxy.
    let known = Upstream::start(b"\x00pong");

    // The proxy learns 127.0.0.1 from a connection whose ClientHello names a listed domain
    // (it is intercepted; with no CA here it is closed, and nothing reaches the upstream).
    let mut c = tunnel(proxy, &known.addr.to_string());
    c.write_all(&hello_records_for(Some("api.anthropic.com"), false, 4096))
        .unwrap();
    let (closed, back) = read_until_closed(&mut c, Duration::from_secs(5));
    assert!(closed && back.is_empty());
    drop(c);

    // Raw bytes to the learned address are closed, never spliced (R-2.5).
    let raw = b"\x00\x01binary\xff\r\nhello".to_vec();
    let mut c = tunnel(proxy, &known.addr.to_string());
    c.write_all(&raw).unwrap();
    let (closed, back) = read_until_closed(&mut c, Duration::from_secs(5));
    assert!(closed && back.is_empty());
    drop(c);

    // A ClientHello with no name, and one with ECH, to the learned address: intercepted
    // (here closed, no CA), never passed through.
    for hello in [
        hello_records_for(None, false, 4096),
        hello_records_for(None, true, 4096),
        hello_records_for(Some("cover.example"), true, 4096),
    ] {
        let mut c = tunnel(proxy, &known.addr.to_string());
        c.write_all(&hello).unwrap();
        let (closed, back) = read_until_closed(&mut c, Duration::from_secs(5));
        assert!(closed && back.is_empty());
    }

    // Plain HTTP to it is inspected whatever its Host: the secret never arrives.
    let key = aws_key();
    let body = format!(r#"{{"text":"key {key} here"}}"#);
    let mut c = tunnel(proxy, &known.addr.to_string());
    c.write_all(
        format!(
            "POST /x HTTP/1.1\r\nHost: unlisted.example\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .unwrap();
    let got = known.received(1, Duration::from_secs(10));
    let got = String::from_utf8_lossy(&got).into_owned();
    assert!(got.starts_with("POST /x HTTP/1.1\r\n"), "{got:?}");
    assert!(!got.contains(&key), "the body left with the key");
    assert!(got.contains("[REDACTED:"), "{got:?}");
    drop(c);

    // The same plain HTTP to an address the proxy has not learned arrives as sent.
    let other = Upstream::start_on(Ipv4Addr::new(127, 0, 0, 2), b"\x00pong");
    let mut c = tunnel(proxy, &other.addr.to_string());
    c.write_all(
        format!(
            "POST /x HTTP/1.1\r\nHost: unlisted.example\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .unwrap();
    let got = other.received(1, Duration::from_secs(10));
    assert!(String::from_utf8_lossy(&got).contains(&key));
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The frames in what an upstream received after the HTTP head, unmasked (the proxy
/// masks each with a fresh key): each frame's opcode byte and payload.
fn frames_after_head(got: &[u8]) -> Vec<(u8, Vec<u8>)> {
    use tungstenite::protocol::frame::FrameHeader;
    let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Vec::new();
    };
    let mut cursor = std::io::Cursor::new(&got[at + 4..]);
    let mut frames = Vec::new();
    loop {
        let first = cursor.position() as usize;
        let Ok(Some((header, len))) = FrameHeader::parse(&mut cursor) else {
            break;
        };
        let start = cursor.position() as usize;
        let Some(payload) = cursor.get_ref().get(start..start + len as usize) else {
            break;
        };
        let mut payload = payload.to_vec();
        if let Some(mask) = header.mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        frames.push((cursor.get_ref()[first], payload));
        cursor.set_position((start + len as usize) as u64);
    }
    frames
}

/// Over plain HTTP, on an inspected request and on one to a learned AI address (R-2.18):
/// - a WebSocket handshake keeps its Upgrade header and the upstream's 101 is accepted;
///   the client's messages are scanned (a key never reaches the upstream), and bytes that
///   are no WebSocket frame close both sides, never relayed (phase 3 Task 5);
/// - any other upgrade (h2c) loses its Upgrade header, the upstream's 101 to it is refused,
///   and bytes sent after it never reach the upstream.
#[test]
fn plain_http_upgrade_never_opens_a_tunnel() {
    const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                            Upgrade: websocket\r\n\r\n";
    let _one = serial();
    let proxy = start_proxy();
    let listed = Upstream::start_on(Ipv4Addr::new(127, 0, 0, 2), SWITCH);
    let learned = Upstream::start(SWITCH);

    // Teach 127.0.0.1 (a listed-SNI hello is closed here, no CA, after the decision).
    let mut c = tunnel(proxy, &learned.addr.to_string());
    c.write_all(&hello_records_for(Some("api.anthropic.com"), false, 4096))
        .unwrap();
    read_until_closed(&mut c, Duration::from_secs(5));
    drop(c);

    let nonce = "x".repeat(22) + "==";
    for (up, host) in [
        (&listed, "api.anthropic.com"),
        (&learned, "unlisted.example"),
    ] {
        // h2c: refused, header dropped, nothing relayed.
        let mut c = tunnel(proxy, &up.addr.to_string());
        c.write_all(
            format!(
                "GET /h2c HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade, HTTP2-Settings\r\n\
                 Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let (_, back) = read_until_closed(&mut c, Duration::from_secs(2));
        assert!(
            back.starts_with(b"HTTP/1.1 502"),
            "{}",
            String::from_utf8_lossy(&back)
        );
        c.write_all(b"RAWTUNNELBYTES not an http request\r\n\r\n")
            .unwrap();
        read_until_closed(&mut c, Duration::from_secs(1));
        drop(c);
        let got = String::from_utf8_lossy(&up.received(0, Duration::from_secs(1))).to_lowercase();
        assert!(got.starts_with("get /h2c http/1.1"), "{got:?}");
        assert!(
            !got.contains("upgrade"),
            "the Upgrade header reached {host}: {got:?}"
        );
        assert!(
            !got.contains("rawtunnelbytes"),
            "raw bytes reached the upstream: {got:?}"
        );
        up.got.lock().unwrap().clear();

        // WebSocket: switched and scanned.
        let mut c = tunnel(proxy, &up.addr.to_string());
        c.write_all(
            format!(
                "GET /ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {nonce}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let (_, back) = read_until_closed(&mut c, Duration::from_secs(2));
        assert!(
            back.starts_with(b"HTTP/1.1 101"),
            "{}",
            String::from_utf8_lossy(&back)
        );
        let key = aws_key();
        let message = format!("key {key} here");
        let mask = [7u8, 1, 9, 3];
        let mut frame = vec![0x81, 0x80 | message.len() as u8];
        frame.extend_from_slice(&mask);
        frame.extend(message.bytes().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        c.write_all(&frame).unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        while frames_after_head(&up.received(0, Duration::ZERO)).is_empty() && Instant::now() < end
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        c.write_all(b"RAWTUNNELBYTES not an http request\r\n\r\n")
            .unwrap();
        read_until_closed(&mut c, Duration::from_secs(1));
        drop(c);
        // The message, then the close the proxy sends for the bytes that are no frame.
        let end = Instant::now() + Duration::from_secs(10);
        while frames_after_head(&up.received(0, Duration::ZERO)).len() < 2 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        let raw = up.received(0, Duration::from_millis(500));
        let got = String::from_utf8_lossy(&raw).to_lowercase();
        assert!(got.starts_with("get /ws http/1.1"), "{got:?}");
        assert!(got.contains("upgrade: websocket"), "{got:?}");
        assert!(
            !got.contains("rawtunnelbytes"),
            "raw bytes reached the upstream"
        );
        let frames = frames_after_head(&raw);
        assert_eq!(frames.len(), 2, "{frames:?}");
        assert_eq!(frames[0].0, 0x81);
        assert!(!contains(&frames[0].1, key.as_bytes()), "the key left");
        assert!(contains(&frames[0].1, b"[REDACTED:"), "{:?}", frames[0].1);
        // The close the proxy sent for the bytes that are no frame (1002).
        assert_eq!(frames[1].0, 0x88);
        assert_eq!(frames[1].1[..2], 1002u16.to_be_bytes());
        up.got.lock().unwrap().clear();
    }
}
