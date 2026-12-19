//! WebSockets through a running proxy (the CONNECT front-end, so test-harness only), as
//! 0.6.0's `websocket_message` and mitmproxy's WebSocket layer relay them:
//! - a client message to an inspected host is put together from its frames and scanned
//!   before any of it leaves, and goes on redacted, in the fragments it came in when its
//!   length is unchanged (mitmproxy's `Fragmentizer`), with a `WS` event when something was
//!   redacted;
//! - control frames between the fragments go on at once;
//! - a message over the scan limit, or in too many frames, becomes the removal note;
//! - server frames reach the client byte for byte;
//! - a relay host's WebSocket is a tunnel, unscanned;
//! - any other upgrade, and a 101 nobody asked for, is refused.
//!
//! The client and the upstream speak raw frames (tungstenite's frame codec), so each test
//! sees what is on the wire. Test secrets are made at run time.
#![cfg(feature = "test-harness")]

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::io::{Cursor, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tungstenite::Bytes;
use tungstenite::protocol::frame::coding::{Control, Data, OpCode};
use tungstenite::protocol::frame::{Frame, FrameHeader};

const HOST: &str = "api.anthropic.com";
const DOMAINS_TXT: &str = "anthropic.com\nrelay relay.test\n";
const WAIT: Duration = Duration::from_secs(20);
/// The removal note (lastresort.rs UNSCANNABLE), as the upstream must get it.
const UNSCANNABLE: &[u8] =
    b"[REDACTED: request content removed by ai-dlp, it could not be scanned]";

const TEXT: OpCode = OpCode::Data(Data::Text);
const BINARY: OpCode = OpCode::Data(Data::Binary);
const CONTINUE: OpCode = OpCode::Data(Data::Continue);
const PING: OpCode = OpCode::Control(Control::Ping);
const PONG: OpCode = OpCode::Control(Control::Pong);
const CLOSE: OpCode = OpCode::Control(Control::Close);

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    proxy::ca::provider()
}

/// A CA certificate and its key.
struct TestCa {
    key: rcgen::KeyPair,
    cert: rcgen::Certificate,
    params: rcgen::CertificateParams,
}

impl TestCa {
    fn new(cn: &str) -> TestCa {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let cert = params.self_signed(&key).unwrap();
        TestCa { key, cert, params }
    }

    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    fn leaf(&self, names: &[&str]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        (
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
    }
}

/// One frame as it was on the wire: its header fields and its payload, unmasked.
#[derive(Clone, Debug)]
struct Wire {
    at: Instant,
    opcode: OpCode,
    fin: bool,
    mask: Option<[u8; 4]>,
    payload: Vec<u8>,
}

/// One WebSocket connection as the upstream saw it: the request head (lower case) and the
/// frames that came after it.
#[derive(Clone, Debug, Default)]
struct Seen {
    head: String,
    frames: Vec<Wire>,
}

impl Seen {
    fn data(&self) -> Vec<&Wire> {
        self.frames
            .iter()
            .filter(|f| matches!(f.opcode, OpCode::Data(_)))
            .collect()
    }

    /// The data messages, each put together from its frames.
    fn messages(&self) -> Vec<(OpCode, Vec<u8>)> {
        let mut out: Vec<(OpCode, Vec<u8>)> = Vec::new();
        let mut open = false;
        for f in self.data() {
            if open {
                out.last_mut().unwrap().1.extend_from_slice(&f.payload);
            } else {
                out.push((f.opcode, f.payload.clone()));
            }
            open = !f.fin;
        }
        out
    }
}

/// The frame `opcode`/`fin`/`payload`, masked with `mask` (a client's) or not.
fn frame(opcode: OpCode, fin: bool, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let header = FrameHeader {
        is_final: fin,
        rsv1: false,
        rsv2: false,
        rsv3: false,
        opcode,
        mask,
    };
    let mut out = Vec::new();
    Frame::from_payload(header, Bytes::copy_from_slice(payload))
        .format(&mut out)
        .unwrap();
    out
}

/// A client frame (masked with a fixed key: the tests look at payloads, not masks).
fn client(opcode: OpCode, fin: bool, payload: &[u8]) -> Vec<u8> {
    frame(opcode, fin, payload, Some([0x37, 0xfa, 0x21, 0x3d]))
}

/// The next frame on `r`; None at the end of the stream. Also returns its raw bytes.
async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Option<(Wire, Vec<u8>)> {
    let mut raw = vec![0u8; 2];
    r.read_exact(&mut raw).await.ok()?;
    let ext = match raw[1] & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let more = ext + if raw[1] & 0x80 != 0 { 4 } else { 0 };
    raw.resize(2 + more, 0);
    r.read_exact(&mut raw[2..]).await.ok()?;
    let (header, len) = FrameHeader::parse(&mut Cursor::new(&raw)).ok()??;
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await.ok()?;
    raw.extend_from_slice(&payload);
    if let Some(m) = header.mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i % 4];
        }
    }
    Some((
        Wire {
            at: Instant::now(),
            opcode: header.opcode,
            fin: header.is_final,
            mask: header.mask,
            payload,
        },
        raw,
    ))
}

/// An HTTP head, read byte by byte (nothing after it is taken).
async fn read_head<R: AsyncRead + Unpin>(r: &mut R) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        if r.read(&mut b).await.ok()? == 0 {
            return None;
        }
        head.push(b[0]);
    }
    Some(String::from_utf8_lossy(&head).into_owned())
}

/// A TLS WebSocket upstream on 127.0.0.1 that answers any request with a 101 (it checks
/// nothing, so the proxy's own checks are what is tested), then echoes each data message
/// whole in one frame, answers pings, and answers a close and ends. By path:
/// `/ext` answers with a `permessage-deflate` extension; `/push` first sends the bytes set
/// in [`Upstream::push`].
struct Upstream {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    push: Arc<Mutex<Vec<u8>>>,
}

impl Upstream {
    fn start(ca: &TestCa) -> Upstream {
        let (chain, key) = ca.leaf(&[HOST, "relay.test", "127.0.0.1"]);
        let mut config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let push: Arc<Mutex<Vec<u8>>> = Arc::default();
        let (record, pushed) = (seen.clone(), push.clone());
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                while let Ok((tcp, _)) = listener.accept().await {
                    let (acceptor, record, pushed) =
                        (acceptor.clone(), record.clone(), pushed.clone());
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        serve_ws(tls, record, pushed).await;
                    });
                }
            });
        });
        Upstream { addr, seen, push }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// The connections seen once there are `n`, and the last has at least `frames` frames
    /// (or WAIT has passed).
    fn wait_for(&self, n: usize, frames: usize) -> Vec<Seen> {
        let end = Instant::now() + WAIT;
        loop {
            let seen = self.seen();
            if seen.len() >= n && seen[n - 1].frames.len() >= frames || Instant::now() > end {
                return seen;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

async fn serve_ws<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    record: Arc<Mutex<Vec<Seen>>>,
    pushed: Arc<Mutex<Vec<u8>>>,
) {
    let Some(head) = read_head(&mut io).await else {
        return;
    };
    let head = head.to_lowercase();
    let index = {
        let mut seen = record.lock().unwrap();
        seen.push(Seen {
            head: head.clone(),
            frames: Vec::new(),
        });
        seen.len() - 1
    };
    let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
    let mut answer = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                      Connection: Upgrade\r\nSec-WebSocket-Accept: not-checked\r\n"
        .to_string();
    if path == "/ext" {
        answer.push_str("Sec-WebSocket-Extensions: permessage-deflate\r\n");
    }
    answer.push_str("\r\n");
    if io.write_all(answer.as_bytes()).await.is_err() {
        return;
    }
    if path == "/push" {
        let bytes = pushed.lock().unwrap().clone();
        if io.write_all(&bytes).await.is_err() {
            return;
        }
    }
    let _ = io.flush().await;
    let mut message: Option<(OpCode, Vec<u8>)> = None;
    while let Some((wire, _)) = read_frame(&mut io).await {
        record.lock().unwrap()[index].frames.push(wire.clone());
        let reply = match wire.opcode {
            OpCode::Control(Control::Ping) => frame(PONG, true, &wire.payload, None),
            OpCode::Control(Control::Close) => {
                let _ = io.write_all(&frame(CLOSE, true, &wire.payload, None)).await;
                let _ = io.flush().await;
                let _ = io.shutdown().await;
                return;
            }
            OpCode::Control(_) => continue,
            OpCode::Data(Data::Continue) => {
                let Some((_, data)) = message.as_mut() else {
                    continue;
                };
                data.extend_from_slice(&wire.payload);
                if !wire.fin {
                    continue;
                }
                let (opcode, data) = message.take().unwrap();
                frame(opcode, true, &data, None)
            }
            OpCode::Data(_) => {
                if !wire.fin {
                    message = Some((wire.opcode, wire.payload));
                    continue;
                }
                frame(wire.opcode, true, &wire.payload, None)
            }
        };
        if io.write_all(&reply).await.is_err() || io.flush().await.is_err() {
            return;
        }
    }
}

/// A proxy on a free loopback port, in this process, with DOMAINS_TXT, `options` as its
/// options.conf, and the upstream CA trusted; and its state folder.
fn start_proxy(ca: &TestCa, upstream_ca: &TestCa, options: &str) -> (SocketAddr, PathBuf) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir: PathBuf = [
        env!("CARGO_TARGET_TMPDIR"),
        &format!(
            "websocket-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ),
    ]
    .iter()
    .collect();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("mitmproxy-ca.pem"),
        format!("{}{}", ca.key.serialize_pem(), ca.cert.pem()),
    )
    .unwrap();
    std::fs::write(dir.join("options.conf"), options).unwrap();
    let upstream_ca_file = dir.join("upstream-ca.pem");
    std::fs::write(&upstream_ca_file, upstream_ca.cert.pem()).unwrap();
    let domains = dir.join("domains.txt");
    std::fs::write(&domains, DOMAINS_TXT).unwrap();
    let vars = {
        let dir = dir.clone();
        move |name: &str| match name {
            "AI_DLP_CONFIG_DIR" | "AI_DLP_STATE_DIR" => Some(dir.clone().into_os_string()),
            "AI_DLP_DOMAINS" => Some(domains.clone().into_os_string()),
            "AI_DLP_EVENTS" => Some(dir.join("events.jsonl").into_os_string()),
            _ => None,
        }
    };
    let mut config = proxy::Config::from_vars(dir.clone(), vars).unwrap();
    config.extra_upstream_ca = Some(upstream_ca_file);
    let addr = {
        let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        free.local_addr().unwrap()
    };
    let listeners = proxy::Listeners {
        connect: vec![addr],
        transparent: vec![],
    };
    std::thread::spawn(move || {
        let _ = proxy::run_blocking(config, listeners);
    });
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(mut probe) = TcpStream::connect(addr) {
            probe
                .set_read_timeout(Some(Duration::from_millis(500)))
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
    (addr, dir)
}

struct World {
    ca: TestCa,
    upstream: Upstream,
    proxy: SocketAddr,
    dir: PathBuf,
    _turn: Turn,
}

/// The tests run side by side, but one that measures the process's memory runs alone.
static PARALLEL: RwLock<()> = RwLock::new(());

#[allow(dead_code)]
enum Turn {
    Shared(RwLockReadGuard<'static, ()>),
    Alone(RwLockWriteGuard<'static, ()>),
}

fn world(options: &str) -> World {
    let turn = Turn::Shared(PARALLEL.read().unwrap_or_else(|e| e.into_inner()));
    world_with(options, turn)
}

/// A world while no other test of this file runs.
fn world_alone(options: &str) -> World {
    let turn = Turn::Alone(PARALLEL.write().unwrap_or_else(|e| e.into_inner()));
    world_with(options, turn)
}

fn world_with(options: &str, turn: Turn) -> World {
    let ca = TestCa::new("ai-dlp websocket test CA");
    let upstream_ca = TestCa::new("websocket test upstream CA");
    let upstream = Upstream::start(&upstream_ca);
    let (proxy, dir) = start_proxy(&ca, &upstream_ca, options);
    World {
        ca,
        upstream,
        proxy,
        dir,
        _turn: turn,
    }
}

/// This process's resident memory (VmRSS), in bytes.
fn rss() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
    line.split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<usize>()
        .unwrap()
        << 10
}

type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

impl World {
    /// CONNECT to the upstream, TLS as `sni` (ALPN http/1.1), and `request` (a whole HTTP
    /// head); the stream and the answer's head.
    async fn open(&self, sni: &str, request: &str) -> (Tls, String) {
        let mut tcp = tokio::net::TcpStream::connect(self.proxy).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        tcp.write_all(format!("CONNECT {} HTTP/1.1\r\n\r\n", self.upstream.addr).as_bytes())
            .await
            .unwrap();
        let head = read_head(&mut tcp).await.expect("the CONNECT answer");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let mut store = rustls::RootCertStore::empty();
        store.add(self.ca.der()).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(store)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(sni.to_string()).unwrap(), tcp)
            .await
            .unwrap();
        put(&mut tls, request.as_bytes()).await;
        let answer = tokio::time::timeout(WAIT, read_head(&mut tls))
            .await
            .expect("an answer in time")
            .expect("an answer");
        (tls, answer)
    }

    /// A WebSocket handshake for `host` and `path` over TLS as `sni`, with `extra` header
    /// lines; asserts the 101.
    async fn websocket(&self, sni: &str, host: &str, path: &str, extra: &str) -> (Tls, String) {
        let (tls, answer) = self.open(sni, &upgrade_request(host, path, extra)).await;
        assert!(answer.starts_with("HTTP/1.1 101"), "{answer}");
        (tls, answer)
    }

    fn events(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("events.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn ws_events(&self) -> Vec<String> {
        self.events()
            .into_iter()
            .filter(|e| e.contains("\"method\": \"WS\""))
            .collect()
    }

    /// The WS events once there are `n` (or WAIT has passed).
    fn wait_ws_events(&self, n: usize) -> Vec<String> {
        let end = Instant::now() + WAIT;
        loop {
            let events = self.ws_events();
            if events.len() >= n || Instant::now() > end {
                return events;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// A Sec-WebSocket-Key (16 bytes in base64), made here so nothing key-shaped is written.
fn nonce() -> String {
    "x".repeat(22) + "=="
}

fn upgrade_request(host: &str, path: &str, extra: &str) -> String {
    let nonce = nonce();
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {nonce}\r\n{extra}\r\n"
    )
}

/// Writes `bytes` to the proxy and flushes them (tokio-rustls may keep written bytes
/// buffered until the next write or flush).
async fn put(tls: &mut Tls, bytes: &[u8]) {
    tls.write_all(bytes).await.unwrap();
    tls.flush().await.unwrap();
}

/// The next frame from the proxy within WAIT, skipping nothing.
async fn next(tls: &mut Tls) -> Wire {
    tokio::time::timeout(WAIT, read_frame(tls))
        .await
        .expect("a frame in time")
        .expect("a frame")
        .0
}

/// An AWS-style access key made at run time (the prefix is split so no scanner reads this
/// file as holding one).
fn aws_key() -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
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
    key
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Review focus: a text message in three frames with a key cut across all three and a ping
/// between the first two. The ping goes on at once; no fragment leaves before the last has
/// arrived and the message is scanned; the upstream gets the message redacted, in the
/// frames it came in when the length is unchanged, and a WS event is written. A message
/// without a finding keeps its fragments.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_split_across_continuation_frames_with_a_ping_between_is_redacted() {
    let w = world("");
    let (mut tls, _) = w.websocket(HOST, HOST, "/echo?session=1", "").await;
    let key = aws_key();
    let text = format!("{{\"text\":\"key {key} here\"}}");
    let at = text.find(&key).unwrap();
    let (a, b) = (at + 6, at + 13);
    put(&mut tls, &client(TEXT, false, &text.as_bytes()[..a])).await;
    put(&mut tls, &client(PING, true, b"between")).await;
    put(&mut tls, &client(CONTINUE, false, &text.as_bytes()[a..b])).await;
    // The ping went on (the upstream's pong came back) while the message waits.
    let pong = next(&mut tls).await;
    assert_eq!(
        (pong.opcode, pong.payload.as_slice()),
        (PONG, &b"between"[..])
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let early = w.upstream.wait_for(1, 1);
    assert_eq!(early[0].frames.len(), 1, "{:?}", early[0].frames);
    assert_eq!(early[0].frames[0].opcode, PING);
    assert!(
        early[0].data().is_empty(),
        "a fragment left before the message was whole: {:?}",
        early[0].data()
    );
    let last_sent = Instant::now();
    put(&mut tls, &client(CONTINUE, true, &text.as_bytes()[b..])).await;
    let echo = next(&mut tls).await;
    assert_eq!(echo.opcode, TEXT);
    assert!(!contains(&echo.payload, key.as_bytes()), "the key left");
    assert!(contains(&echo.payload, b"[REDACTED:"), "{:?}", echo.payload);
    let seen = w.upstream.wait_for(1, 2);
    let data = seen[0].data();
    assert!(data.iter().all(|f| f.at >= last_sent));
    assert!(data.iter().all(|f| f.mask.is_some()), "unmasked frames");
    let messages = seen[0].messages();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].0, TEXT);
    assert!(!contains(&messages[0].1, key.as_bytes()));
    let events = w.wait_ws_events(1);
    assert_eq!(events.len(), 1, "{events:?}");
    let e = &events[0];
    assert!(e.contains("\"action\": \"redacted\""), "{e}");
    assert!(e.contains(&format!("\"host\": \"{HOST}\"")), "{e}");
    assert!(e.contains("\"path\": \"/echo\""), "{e}");
    assert!(
        e.contains(&format!("\"bytes\": {}", messages[0].1.len())),
        "{e}"
    );
    assert!(e.contains("\"rules\": {"), "{e}");
    assert!(!e.contains("\"port\""), "{e}");
    assert!(
        !w.events().concat().contains(&key),
        "an event holds the key"
    );

    // Nothing to redact: the same three fragments, and no event.
    let frames_before = w.upstream.seen()[0].frames.len();
    for (op, fin, part) in [
        (TEXT, false, "hello "),
        (CONTINUE, false, "wide "),
        (CONTINUE, true, "world"),
    ] {
        put(&mut tls, &client(op, fin, part.as_bytes())).await;
    }
    assert_eq!(next(&mut tls).await.payload, b"hello wide world");
    let seen = w.upstream.wait_for(1, frames_before + 3);
    let tail: Vec<(OpCode, bool, Vec<u8>)> = seen[0].frames[frames_before..]
        .iter()
        .map(|f| (f.opcode, f.fin, f.payload.clone()))
        .collect();
    assert_eq!(
        tail,
        vec![
            (TEXT, false, b"hello ".to_vec()),
            (CONTINUE, false, b"wide ".to_vec()),
            (CONTINUE, true, b"world".to_vec()),
        ]
    );
    assert_eq!(w.ws_events().len(), 1);
}

/// The never-unscanned paths are the bodies' (crate::scan): with the engine failing on
/// every message (the handshake's test fault), a message is redacted by the last resort,
/// and its WS event says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_the_engine_fails_on_gets_the_last_resort() {
    let w = world("");
    let (mut tls, _) = w
        .websocket(HOST, HOST, "/echo", "x-ai-dlp-test-fault: fail\r\n")
        .await;
    let key = aws_key();
    put(
        &mut tls,
        &client(TEXT, true, format!("key {key} here").as_bytes()),
    )
    .await;
    let got = next(&mut tls).await;
    assert!(!contains(&got.payload, key.as_bytes()), "the key left");
    assert!(contains(&got.payload, b"[REDACTED:"));
    let events = w.wait_ws_events(1);
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(
        events[0].contains("Rust scan engine failed (error); redacted with"),
        "{}",
        events[0]
    );
    let seen = w.upstream.wait_for(1, 1);
    assert!(!seen[0].head.contains("x-ai-dlp-test-fault"));
}

/// Messages reach the upstream in the order the client sent them, those with a finding and
/// those without, text and binary; a binary message that is not text passes unchanged
/// with no event, and one holding a key is redacted (0.6.0 scans it as audio).
#[tokio::test(flavor = "multi_thread")]
async fn client_messages_keep_their_order() {
    let w = world("");
    let (mut tls, _) = w.websocket(HOST, HOST, "/echo", "").await;
    let audio: Vec<u8> = (0..=255u8).cycle().take(2048).collect();
    let mut sent: Vec<(OpCode, Vec<u8>, Option<String>)> = Vec::new();
    for i in 0..12 {
        let (op, payload, key) = match i % 4 {
            0 => {
                let key = aws_key();
                (TEXT, format!("text {i} {key}").into_bytes(), Some(key))
            }
            1 => (TEXT, format!("plain {i}").into_bytes(), None),
            2 => {
                let key = aws_key();
                (BINARY, format!("bin {i} {key}").into_bytes(), Some(key))
            }
            _ => (BINARY, audio.clone(), None),
        };
        put(&mut tls, &client(op, true, &payload)).await;
        sent.push((op, payload, key));
    }
    for (op, payload, key) in &sent {
        let got = next(&mut tls).await;
        assert_eq!(got.opcode, *op);
        match key {
            Some(key) => {
                assert!(!contains(&got.payload, key.as_bytes()), "the key left");
                assert!(contains(&got.payload, b"[REDACTED:"));
            }
            None => assert_eq!(&got.payload, payload),
        }
    }
    let events = w.wait_ws_events(6);
    assert_eq!(events.len(), 6, "{events:?}");
}

/// A message over the scan limit (the decoding limit of `scan-memory`, 12 MiB at 64M)
/// becomes the removal note, with an event, and is never sent in part; so does a message
/// in too many frames. The connection goes on: the next message is scanned as usual.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_over_the_scan_limit_becomes_the_note() {
    let w = world("scan-memory = 64M\n");
    let (mut tls, _) = w.websocket(HOST, HOST, "/echo", "").await;
    let key = aws_key();
    let chunk = vec![b'a'; 1 << 20];
    put(
        &mut tls,
        &client(TEXT, false, format!("key {key} ").as_bytes()),
    )
    .await;
    for i in 0..14 {
        put(&mut tls, &client(CONTINUE, i == 13, &chunk)).await;
    }
    let got = next(&mut tls).await;
    assert_eq!((got.opcode, got.payload.as_slice()), (TEXT, UNSCANNABLE));
    let events = w.wait_ws_events(1);
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].contains("\"unscannable\": 1"), "{}", events[0]);
    assert!(events[0].contains("scan limit"), "{}", events[0]);
    assert!(
        events[0].contains(&format!("\"bytes\": {}", UNSCANNABLE.len())),
        "{}",
        events[0]
    );

    // Too many frames: one byte each.
    let mut many = client(BINARY, false, b"k");
    for i in 0..20_000 {
        many.extend_from_slice(&client(CONTINUE, i == 19_999, b"x"));
    }
    put(&mut tls, &many).await;
    let got = next(&mut tls).await;
    assert_eq!((got.opcode, got.payload.as_slice()), (BINARY, UNSCANNABLE));
    assert_eq!(w.wait_ws_events(2).len(), 2);

    // Then a message as usual.
    let next_key = aws_key();
    put(
        &mut tls,
        &client(TEXT, true, format!("now {next_key}").as_bytes()),
    )
    .await;
    let got = next(&mut tls).await;
    assert!(!contains(&got.payload, next_key.as_bytes()));
    assert!(contains(&got.payload, b"[REDACTED:"));
    let seen = w.upstream.wait_for(1, 3);
    for (_, m) in seen[0].messages() {
        assert!(!contains(&m, key.as_bytes()), "the key left");
        assert!(
            !contains(&m, &chunk[..1024]),
            "part of the large message left"
        );
    }
    assert_eq!(seen[0].messages().len(), 3);
}

/// A relay host's WebSocket is a tunnel: frames reach the upstream byte for byte (masks
/// and fragments too), extension offers pass, nothing is scanned and no WS event is
/// written.
#[tokio::test(flavor = "multi_thread")]
async fn a_relay_hosts_websocket_is_tunnelled_unscanned() {
    let w = world("");
    let (mut tls, _) = w
        .websocket(
            "relay.test",
            "relay.test",
            "/echo",
            "Sec-WebSocket-Extensions: permessage-deflate\r\n",
        )
        .await;
    let key = aws_key();
    let first = frame(
        TEXT,
        false,
        format!("key {}", &key[..9]).as_bytes(),
        Some([1, 2, 3, 4]),
    );
    let second = frame(
        CONTINUE,
        true,
        format!("{} end", &key[9..]).as_bytes(),
        Some([5, 6, 7, 8]),
    );
    put(&mut tls, &[first, second].concat()).await;
    let echo = next(&mut tls).await;
    assert!(contains(&echo.payload, key.as_bytes()), "relayed unscanned");
    let seen = w.upstream.wait_for(1, 2);
    assert!(
        seen[0]
            .head
            .contains("sec-websocket-extensions: permessage-deflate"),
        "{}",
        seen[0].head
    );
    let masks: Vec<_> = seen[0].frames.iter().map(|f| f.mask).collect();
    assert_eq!(masks, vec![Some([1, 2, 3, 4]), Some([5, 6, 7, 8])]);
    // Large frames both ways, each arriving whole.
    for len in [3 << 20, 70_000, 5] {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        put(&mut tls, &client(BINARY, true, &data)).await;
        let echo = next(&mut tls).await;
        assert_eq!(echo.payload.len(), len);
        assert!(echo.payload == data, "the tunnel changed the frame");
    }
    assert!(w.ws_events().is_empty(), "{:?}", w.ws_events());
}

/// Server frames reach the client byte for byte, fragments and control frames as sent,
/// and are never scanned: no WS event for a key the server sends.
#[tokio::test(flavor = "multi_thread")]
async fn server_frames_pass_unchanged() {
    let w = world("");
    let key = aws_key();
    let pushed = [
        frame(
            TEXT,
            false,
            format!("server {}", &key[..5]).as_bytes(),
            None,
        ),
        frame(PING, true, b"from the server", None),
        frame(
            CONTINUE,
            true,
            format!("{} end", &key[5..]).as_bytes(),
            None,
        ),
        frame(BINARY, true, &[0, 255, 1, 254], None),
    ]
    .concat();
    *w.upstream.push.lock().unwrap() = pushed.clone();
    let (mut tls, _) = w.websocket(HOST, HOST, "/push", "").await;
    let mut got = Vec::new();
    while got.len() < pushed.len() {
        let (_, raw) = tokio::time::timeout(WAIT, read_frame(&mut tls))
            .await
            .expect("in time")
            .expect("a frame");
        got.extend_from_slice(&raw);
    }
    assert_eq!(got, pushed, "the server's frames changed");
    // The client's pong goes back to the server.
    put(&mut tls, &client(PONG, true, b"from the server")).await;
    let seen = w.upstream.wait_for(1, 1);
    assert_eq!(seen[0].frames[0].opcode, PONG);
    assert!(w.ws_events().is_empty(), "{:?}", w.ws_events());
}

/// On an inspected host the client's extension offers are removed (the proxy would have to
/// inflate what it scans), and an upstream that switches with an extension anyway is
/// refused.
#[tokio::test(flavor = "multi_thread")]
async fn extensions_are_never_negotiated_on_inspected_hosts() {
    let w = world("");
    let offer = "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n";
    let (mut tls, _) = w.websocket(HOST, HOST, "/echo", offer).await;
    put(&mut tls, &client(TEXT, true, b"hi")).await;
    assert_eq!(next(&mut tls).await.payload, b"hi");
    let seen = w.upstream.wait_for(1, 1);
    assert!(
        !seen[0].head.contains("sec-websocket-extensions"),
        "{}",
        seen[0].head
    );
    let (_, answer) = w.open(HOST, &upgrade_request(HOST, "/ext", offer)).await;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
}

/// A client that breaks the protocol gets a close with wsproto's code and the upstream the
/// same close, never the frame: an unmasked frame (1002), a text message that is not UTF-8
/// (1007), a continuation with no message (1002).
#[tokio::test(flavor = "multi_thread")]
async fn protocol_errors_close_both_sides() {
    let w = world("");
    let cases: [(Vec<u8>, u16); 3] = [
        (frame(TEXT, true, b"unmasked", None), 1002),
        (client(TEXT, true, &[b'a', 0xff, 0xfe]), 1007),
        (client(CONTINUE, true, b"orphan"), 1002),
    ];
    for (i, (bad, code)) in cases.into_iter().enumerate() {
        let (mut tls, _) = w.websocket(HOST, HOST, "/echo", "").await;
        put(&mut tls, &bad).await;
        let close = next(&mut tls).await;
        assert_eq!(close.opcode, CLOSE, "case {i}");
        assert_eq!(close.payload[..2], code.to_be_bytes(), "case {i}");
        let seen = w.upstream.wait_for(i + 1, 1);
        let frames = &seen[i].frames;
        assert_eq!(frames.len(), 1, "case {i}: {frames:?}");
        assert_eq!(frames[0].opcode, CLOSE, "case {i}");
        assert_eq!(frames[0].payload[..2], code.to_be_bytes(), "case {i}");
    }
}

/// Any other upgrade is refused: h2c's Upgrade header never reaches the upstream and its
/// 101 is refused, as is a 101 to a request that asked for no upgrade, and bytes sent
/// afterwards are read as HTTP, never relayed.
#[tokio::test(flavor = "multi_thread")]
async fn other_upgrades_are_refused() {
    let w = world("");
    let nonce = nonce();
    let requests = [
        format!(
            "GET /h2c HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade, HTTP2-Settings\r\n\
             Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n"
        ),
        format!("GET /plain HTTP/1.1\r\nHost: {HOST}\r\n\r\n"),
        format!(
            "GET /old HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 8\r\nSec-WebSocket-Key: {nonce}\r\n\r\n"
        ),
    ];
    for (i, request) in requests.iter().enumerate() {
        let (mut tls, answer) = w.open(HOST, request).await;
        assert!(answer.starts_with("HTTP/1.1 502"), "{i}: {answer}");
        put(&mut tls, b"RAWTUNNELBYTES not an http request\r\n\r\n").await;
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(1), tls.read_to_end(&mut rest)).await;
        let seen = w.upstream.wait_for(i + 1, 0);
        assert!(!seen[i].head.contains("upgrade: "), "{}", seen[i].head);
        assert!(seen[i].frames.is_empty());
    }
    assert_eq!(w.upstream.seen().len(), requests.len());
}

/// Fix round 1: a frame header's claimed length is not memory. Twelve WebSockets each send
/// only a header claiming just under the scan limit (12 MiB at 64M), and nothing more: the
/// process's memory stays about where it was (the claims would be 144 MiB), and the proxy
/// goes on serving. (The budget side: websocket.rs's unit test
/// `a_claimed_length_holds_nothing_until_its_bytes_arrive`.)
#[tokio::test(flavor = "multi_thread")]
async fn claimed_lengths_take_no_memory() {
    let w = world_alone("scan-memory = 64M\n");
    let (mut first, _) = w.websocket(HOST, HOST, "/echo", "").await;
    put(&mut first, &client(TEXT, true, b"warm up")).await;
    assert_eq!(next(&mut first).await.payload, b"warm up");
    let before = rss();
    let claim = (12 << 20) - 1;
    let mut open = Vec::new();
    for _ in 0..12 {
        let (mut tls, _) = w.websocket(HOST, HOST, "/echo", "").await;
        let header = FrameHeader {
            is_final: false,
            rsv1: false,
            rsv2: false,
            rsv3: false,
            opcode: TEXT,
            mask: Some([9, 9, 9, 9]),
        };
        let mut head = Vec::new();
        header.format(claim, &mut head).unwrap();
        put(&mut tls, &head).await;
        open.push(tls);
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let grown = rss().saturating_sub(before);
    assert!(
        grown < 40 << 20,
        "memory grew by {} MiB for claims alone",
        grown >> 20
    );
    put(&mut first, &client(TEXT, true, b"still here")).await;
    assert_eq!(next(&mut first).await.payload, b"still here");
}

/// R-3.7: a relay host's WebSocket is a tunnel, and once domains.txt lists its host it is
/// closed (0.6.0 asks for every message whether it is inspected); the client's next
/// WebSocket to it is scanned.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnelled_websocket_closes_when_its_host_becomes_inspected() {
    let w = world("");
    let (mut tls, _) = w.websocket("relay.test", "relay.test", "/echo", "").await;
    put(&mut tls, &client(TEXT, true, b"before")).await;
    assert_eq!(next(&mut tls).await.payload, b"before");
    std::fs::write(w.dir.join("domains.txt"), "anthropic.com\nrelay.test\n").unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(10), read_frame(&mut tls)).await;
    assert!(
        matches!(closed, Ok(None)),
        "the tunnel stayed open: {closed:?}"
    );
    let key = aws_key();
    let (mut tls, _) = w.websocket("relay.test", "relay.test", "/echo", "").await;
    put(
        &mut tls,
        &client(TEXT, true, format!("key {key} here").as_bytes()),
    )
    .await;
    let got = next(&mut tls).await;
    assert!(!contains(&got.payload, key.as_bytes()), "the key left");
    assert!(contains(&got.payload, b"[REDACTED:"));
    assert_eq!(w.wait_ws_events(1).len(), 1);
}
