//! WebSockets: 0.6.0's `websocket_message` (core/ai_dlp.py:4363) over mitmproxy's WebSocket
//! layer (mitmproxy/proxy/layers/websocket.py), as the e2e suite pins them.
//!
//! A WebSocket handshake ([`asked`]: HTTP/1.1 `GET` with `Upgrade: websocket`, `Connection:
//! upgrade`, `Sec-WebSocket-Version: 13` and a key; mitmproxy's own test is the version and
//! the answer's `Upgrade`) goes through the same host gate and, when inspected, the same scan
//! as any request. Its `Upgrade` header goes on ([`prepare`]); any other upgrade (h2c, a
//! WebSocket of another version) loses it, and any 101 but the answer to a handshake is
//! refused (crate::http). An upstream that switches answers 101 with `Upgrade: websocket`
//! ([`accept`]); the relay then takes both connections, within the client connection's
//! task.
//!
//! **Inspected** (the request was): frames are read with tungstenite's frame codec.
//! - A client message is put together from its frames and scanned as a body is
//!   (crate::scan: admission, deadline, crash guard, declined path, last resort), as
//!   `text/plain`, or `audio/x-websocket-binary` when binary (0.6.0's choice). A binary
//!   message is scanned as text all the same (bytes that are not UTF-8 kept as they are);
//!   being "audio" only spares it the extra view of its readable runs and the "binary
//!   content" note. None of it leaves before its scan has answered. It goes on in the fragments it came in when its length is unchanged, else in
//!   4,000-byte fragments (mitmproxy's `Fragmentizer`), each masked afresh.
//! - Its event (method `WS`, the handshake's host and path, `bytes` the length sent) is
//!   written only when something was redacted; what it held is learned for the account that
//!   opened the connection (0.6.0's `_remember`).
//! - Control frames between a message's fragments go on at once, as mitmproxy relays them;
//!   while a message is scanned the client is not read (mitmproxy waits for the hook too).
//! - Server frames go on byte for byte, as they arrive, never gathered or scanned.
//! - Close frames go on both ways; once each side's has, the relay ends.
//! - A client that breaks the protocol is closed on both sides with wsproto's code (1002;
//!   1007 for a text message that is not UTF-8), the frame never sent.
//! - Extensions: the client's offers are removed, so none is agreed and every frame can be
//!   read as it is; an upstream that agrees one anyway is refused. (mitmproxy lets the two
//!   agree `permessage-deflate` and inflates and deflates each message; same messages here,
//!   uncompressed.)
//!
//! **Not inspected** (a relay host's, say; 0.6.0 scans no message there): a tunnel, both ways
//! as they come, extensions and all, its framing not checked. The open tunnels share one
//! watcher ([`TunnelWatch`]) that asks the host gate again every second (one `stat` of
//! domains.txt for all of them), and once a tunnel's handshake would be inspected (a relay
//! host listed since, say) it is closed: the client's next WebSocket is scanned (ruling
//! R-3.7; 0.6.0 asks for every message).
//!
//! Bounds:
//! - a message is scanned up to the decoding limit of the scan memory budget
//!   ([`crate::scan::decode_limit`] of the limits last applied: 12 MiB at the smallest
//!   `scan-memory`), its bytes held under that budget ([`crate::buffers`]) as they arrive,
//!   in pieces of at most 16 KiB, until its scan ends (a frame's claimed length is checked
//!   against the limit, never held or allocated ahead of its bytes); a larger one, or
//!   one in more than [`MAX_FRAMES`] frames, or one that has had no data frame for
//!   [`MESSAGE_IDLE`] (600 s, as a request body read without a frame; control frames such
//!   as pings keep the connection open but not the message), is not kept: what it held
//!   goes back, what comes of it is read and dropped, and the removal note goes in its
//!   place, with an event;
//! - one message in hand per connection, server frames through a 16 KiB buffer, and the
//!   connection's own idle bound (600 s) and place under the connection cap.

use crate::Shared;
use crate::buffers::Reservation;
use crate::http::strip_hop_by_hop;
use crate::idle::IDLE_TIMEOUT;
use crate::lastresort::UNSCANNABLE;
use crate::log;
#[cfg(feature = "test-harness")]
use crate::scan::Fault;
use crate::scan::{Inspected, Outcome};
use crate::upstream::Body;
use http_body_util::{BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, Version};
use hyper_util::rt::TokioIo;
use std::future::Future;
use std::io::{self, Cursor};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Notify;
use tungstenite::protocol::frame::FrameHeader;
use tungstenite::protocol::frame::coding::{Control, Data, OpCode};

/// mitmproxy's `Fragmentizer.FRAGMENT_SIZE`: a changed message goes on in pieces this long.
const FRAGMENT_SIZE: usize = 4000;
/// The most frames a client message may come in; past it, the message is not kept.
pub(crate) const MAX_FRAMES: usize = 16_384;
/// The read buffer of each side, and the most of a server frame in hand at once.
const CHUNK: usize = 16 << 10;
/// The longest a client message is held without a data frame (control frames between its
/// fragments do not count): IDLE_TIMEOUT, as a request body read without a frame
/// (crate::http). Past it, what it held goes back and the removal note goes in its place.
const MESSAGE_IDLE: Duration = IDLE_TIMEOUT;
/// How long a close the proxy sends may take.
const CLOSE_WAIT: Duration = Duration::from_secs(5);
/// A control frame's longest payload (RFC 6455 5.5).
const CONTROL_MAX: u64 = 125;

/// A relay, to run once hyper has handed the connections over.
pub(crate) type Relay = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Where a connection's relay waits for the connection's HTTP to end (crate::http::serve).
#[derive(Default)]
pub(crate) struct Slot(Mutex<Option<Relay>>);

impl Slot {
    fn put(&self, relay: Relay) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(relay);
    }

    pub(crate) fn take(&self) -> Option<Relay> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// A WebSocket handshake a client sent: its side of the upgrade.
pub(crate) struct Asked {
    client: OnUpgrade,
    slot: Arc<Slot>,
}

/// What the messages of an inspected WebSocket are scanned as.
pub(crate) struct Context {
    /// The handshake's `pretty_host` and path (no query), for the events and the log.
    pub host: String,
    pub path: String,
    /// The account that opened the connection: its learned values are scanned for, and it
    /// learns.
    pub uid: Option<u32>,
    /// The handshake's `x-ai-dlp-test-fault`, acted out on every message (test harness).
    #[cfg(feature = "test-harness")]
    pub fault: Option<Fault>,
}

/// What the host gate looked at for a tunnelled WebSocket's handshake, to ask it again
/// when the domains change (ruling R-3.7).
pub(crate) struct Gate {
    /// The connection's server name, and every host the handshake named.
    pub server_name: String,
    pub hosts: Vec<String>,
    /// The connection is inspected whatever its hosts (R-2.18).
    pub forced: bool,
    /// The client sent no server name: the destination, which is inspected once it is a
    /// known AI address.
    pub no_sni_dest: Option<String>,
}

impl Gate {
    /// Whether the handshake would be inspected under `lists` and the addresses known now.
    fn inspected_by(&self, lists: &crate::domains::Lists, shared: &Shared) -> bool {
        let address_known = self.forced
            || self
                .no_sni_dest
                .as_deref()
                .is_some_and(|dest| shared.addresses.contains(dest));
        crate::http::inspected(lists, &self.server_name, &self.hosts, address_known)
    }
}

/// What the open tunnels decide by, as the watcher last saw it: the domain lists, and how
/// many AI addresses are known (the set only grows).
#[derive(Clone)]
struct Seen {
    lists: Arc<crate::domains::Lists>,
    addresses: usize,
}

/// One watcher for every tunnelled WebSocket (final review M-3; before, each open tunnel
/// asked the host gate itself every second): while any tunnel watches, a ticker asks for
/// the domain lists every GATE_RECHECK ([`tunnel_watch_loop`]: one `stat` of domains.txt
/// and the CA's files, a read when they changed) and the count of known addresses, and
/// publishes them when they changed; each tunnel decides again only then.
pub(crate) struct TunnelWatch {
    seen: tokio::sync::watch::Sender<Option<Seen>>,
    /// How often the ticker asked for the lists (what the tests count).
    asked: std::sync::atomic::AtomicU64,
}

impl Default for TunnelWatch {
    fn default() -> TunnelWatch {
        TunnelWatch {
            seen: tokio::sync::watch::Sender::new(None),
            asked: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

impl TunnelWatch {
    #[cfg(test)]
    fn asked(&self) -> u64 {
        self.asked.load(Ordering::SeqCst)
    }
}

/// The ticker of [`TunnelWatch`], for as long as the proxy runs; with no tunnel open it
/// asks for nothing.
pub(crate) async fn tunnel_watch_loop(shared: Arc<Shared>) {
    let mut tick = tokio::time::interval(GATE_RECHECK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let watch = &shared.tunnels;
        if watch.seen.receiver_count() == 0 {
            continue;
        }
        watch.asked.fetch_add(1, Ordering::SeqCst);
        let now = Seen {
            lists: shared.domains.current().await,
            addresses: shared.addresses.count(),
        };
        watch.seen.send_if_modified(|seen| {
            let same = seen
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(&s.lists, &now.lists) && s.addresses == now.addresses);
            if !same {
                *seen = Some(now);
            }
            !same
        });
    }
}

enum Mode {
    Scan(Context),
    Tunnel(Gate),
}

/// A handshake on its way upstream, and what becomes of its messages.
pub(crate) struct Upgrade {
    asked: Asked,
    mode: Mode,
}

impl Asked {
    pub(crate) fn scanned(self, context: Context) -> Upgrade {
        Upgrade {
            asked: self,
            mode: Mode::Scan(context),
        }
    }

    pub(crate) fn tunnelled(self, gate: Gate) -> Upgrade {
        Upgrade {
            asked: self,
            mode: Mode::Tunnel(gate),
        }
    }
}

/// The client's side of the upgrade, when `req` is a WebSocket handshake.
pub(crate) fn asked(req: &mut Request<Incoming>, slot: &Arc<Slot>) -> Option<Asked> {
    requested(req).then(|| Asked {
        client: hyper::upgrade::on(req),
        slot: slot.clone(),
    })
}

/// A WebSocket handshake (RFC 6455 4.1): HTTP/1.1, GET, `Upgrade: websocket` alone,
/// `upgrade` among the Connection tokens, version 13 and a key.
fn requested<B>(req: &Request<B>) -> bool {
    let headers = req.headers();
    req.version() == Version::HTTP_11
        && req.method() == Method::GET
        && only(headers, &header::UPGRADE).is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        && only(headers, &header::SEC_WEBSOCKET_VERSION) == Some("13")
        && only(headers, &header::SEC_WEBSOCKET_KEY).is_some()
}

/// The one value of a header, trimmed; None when it has none, several, or one that is not
/// text.
fn only<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    match values.next() {
        Some(_) => None,
        None => value.to_str().ok().map(str::trim),
    }
}

/// The handshake as it goes upstream (its hop-by-hop headers were dropped): the upgrade
/// asked for again, and on an inspected request no extension offered.
pub(crate) fn prepare(headers: &mut HeaderMap, ws: &Upgrade) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    if let Mode::Scan(_) = ws.mode {
        headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
    }
}

/// The upstream's 101 to a handshake: the client gets it, and the relay waits in the
/// connection's slot. Refused (the reason) when it switches to anything but WebSocket, or
/// agrees an extension on an inspected request.
pub(crate) fn accept(
    mut resp: Response<Incoming>,
    ws: Upgrade,
    shared: &Arc<Shared>,
) -> Result<Response<Body>, &'static str> {
    if !only(resp.headers(), &header::UPGRADE).is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
    {
        return Err("the upstream switched to a protocol other than WebSocket");
    }
    if matches!(ws.mode, Mode::Scan(_))
        && resp
            .headers()
            .contains_key(header::SEC_WEBSOCKET_EXTENSIONS)
    {
        return Err("the upstream agreed a WebSocket extension that was not offered");
    }
    let server = hyper::upgrade::on(&mut resp);
    let (mut parts, _) = resp.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    parts
        .headers
        .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    parts
        .headers
        .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    parts.version = Version::default();
    let Upgrade {
        asked: Asked { client, slot },
        mode,
    } = ws;
    slot.put(Box::pin(relay(client, server, mode, shared.clone())));
    let body = Empty::new().map_err(|never| match never {}).boxed();
    Ok(Response::from_parts(parts, body))
}

/// Both connections once hyper hands them over: a tunnel, or the scanned relay.
async fn relay(client: OnUpgrade, server: OnUpgrade, mode: Mode, shared: Arc<Shared>) {
    let (mut client, mut server) = match tokio::join!(client, server) {
        (Ok(client), Ok(server)) => (TokioIo::new(client), TokioIo::new(server)),
        (client, server) => {
            if let Some(e) = client.err().or(server.err()) {
                log::line(format_args!(
                    "ai-dlp: a WebSocket could not be set up ({e})"
                ));
            }
            return;
        }
    };
    match mode {
        Mode::Tunnel(gate) => {
            let copied =
                crate::passthrough::copy_until_idle(&mut client, &mut server, IDLE_TIMEOUT);
            tokio::select! {
                _ = copied => {}
                () = until_inspected(&gate, &shared) => {
                    // Closed (both connections dropped): the client connects again, and that
                    // WebSocket is scanned. 0.6.0 asks `_inspected` for every message.
                    log::line(format_args!(
                        "ai-dlp: closing a WebSocket to {}: its host is inspected now",
                        gate.server_name
                    ));
                }
            }
        }
        Mode::Scan(context) => scanned(client, server, context, shared).await,
    }
}

/// How often the open tunnelled WebSockets' watcher asks the host gate again
/// ([`TunnelWatch`]).
const GATE_RECHECK: Duration = Duration::from_secs(1);

/// Returns once the tunnelled WebSocket's handshake would be inspected (R-3.7): decided
/// again each time the shared watcher sees the lists or the known addresses change (and
/// at once by what it saw last, which may be a tick older than the handshake's: a tunnel
/// is then closed rather than left open).
async fn until_inspected(gate: &Gate, shared: &Arc<Shared>) {
    let mut seen = shared.tunnels.seen.subscribe();
    loop {
        let now = seen.borrow_and_update().clone();
        if now.is_some_and(|now| gate.inspected_by(&now.lists, shared)) {
            return;
        }
        if seen.changed().await.is_err() {
            // The proxy is going away.
            return std::future::pending().await;
        }
    }
}

/// Which side's close frames have gone on; and the end, once both have or a side failed.
#[derive(Default)]
struct Ends {
    client: AtomicBool,
    server: AtomicBool,
    done: Notify,
}

impl Ends {
    fn closed(&self, by_client: bool) {
        let (own, other) = match by_client {
            true => (&self.client, &self.server),
            false => (&self.server, &self.client),
        };
        own.store(true, Ordering::SeqCst);
        if other.load(Ordering::SeqCst) {
            self.done.notify_one();
        }
    }

    fn fail(&self) {
        self.done.notify_one();
    }
}

/// The relay of an inspected WebSocket: client messages scanned ([`Upward`]), server frames
/// passed ([`downward`]). It ends when both sides have ended, once close frames have gone
/// on both ways, or when a side fails.
async fn scanned<C, S>(client: C, server: S, context: Context, shared: Arc<Shared>)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    scanned_within(client, server, context, shared, MESSAGE_IDLE).await;
}

/// [`scanned`], a message held at most `message_idle` without a data frame.
async fn scanned_within<C, S>(
    client: C,
    server: S,
    context: Context,
    shared: Arc<Shared>,
    message_idle: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (client_r, client_w) = tokio::io::split(client);
    let (server_r, server_w) = tokio::io::split(server);
    // The client's writer: server frames, and the close the proxy sends on a protocol
    // error, each whole, never interleaved.
    let to_client = tokio::sync::Mutex::new(client_w);
    let ends = Ends::default();
    let mut up = Upward {
        from: BufReader::with_capacity(CHUNK, client_r),
        to: server_w,
        context,
        shared,
        message_idle,
    };
    let down = downward(BufReader::with_capacity(CHUNK, server_r), &to_client, &ends);
    tokio::select! {
        _ = async { tokio::join!(up.run(&to_client, &ends), down) } => {}
        () = ends.done.notified() => {}
    }
}

/// A frame header as it came: its fields, its payload's length and its bytes.
struct Head {
    header: FrameHeader,
    len: u64,
    raw: Vec<u8>,
}

enum Broken {
    /// The stream failed or ended inside a frame header.
    Io,
    /// Not a frame the codec reads (a reserved opcode): the bytes read.
    Opcode(Vec<u8>),
}

/// The next frame header; None when the stream ends before one starts.
async fn read_head<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Head>, Broken> {
    let mut raw = vec![0u8; 2];
    match r.read(&mut raw[..1]).await {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(_) => return Err(Broken::Io),
    }
    r.read_exact(&mut raw[1..]).await.map_err(|_| Broken::Io)?;
    let extended = match raw[1] & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let mask = if raw[1] & 0x80 != 0 { 4 } else { 0 };
    raw.resize(2 + extended + mask, 0);
    r.read_exact(&mut raw[2..]).await.map_err(|_| Broken::Io)?;
    match FrameHeader::parse(&mut Cursor::new(&raw)) {
        Ok(Some((header, len))) => Ok(Some(Head { header, len, raw })),
        Ok(None) => Err(Broken::Io),
        Err(_) => Err(Broken::Opcode(raw)),
    }
}

/// XORs `data` with `mask` (RFC 6455 5.3), from the start of a payload.
fn apply_mask(data: &mut [u8], mask: [u8; 4]) {
    apply_mask_at(data, mask, 0);
}

/// XORs `data`, the payload's bytes from `offset` on, with `mask`.
fn apply_mask_at(data: &mut [u8], mask: [u8; 4], offset: usize) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= mask[(offset + i) % 4];
    }
}

/// Copies exactly `len` bytes from `from` to `to` through `buf`.
async fn copy_exact<R, W>(from: &mut R, to: &mut W, mut len: u64, buf: &mut [u8]) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while len > 0 {
        let want = buf.len().min(usize::try_from(len).unwrap_or(usize::MAX));
        let n = from.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        to.write_all(&buf[..n]).await?;
        len -= n as u64;
    }
    Ok(())
}

/// Server to client: each frame byte for byte as it arrives (its header, then its payload
/// through the buffer), never scanned. A server close is noted; the server's end shuts the
/// client's write side and ends the relay (mitmproxy closes both connections then).
async fn downward<R, W>(mut from: R, to: &tokio::sync::Mutex<W>, ends: &Ends)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; CHUNK];
    loop {
        let head = match read_head(&mut from).await {
            Ok(Some(head)) => head,
            Ok(None) => break,
            Err(Broken::Io) => return ends.fail(),
            Err(Broken::Opcode(raw)) => {
                // Not a frame the codec reads: the rest goes on as it comes.
                let mut to = to.lock().await;
                if to.write_all(&raw).await.is_ok() {
                    let _ = tokio::io::copy(&mut from, &mut *to).await;
                }
                let _ = to.shutdown().await;
                return ends.fail();
            }
        };
        let close = head.header.opcode == OpCode::Control(Control::Close);
        let mut to = to.lock().await;
        let sent = async {
            to.write_all(&head.raw).await?;
            copy_exact(&mut from, &mut *to, head.len, &mut buf).await?;
            to.flush().await
        };
        if sent.await.is_err() {
            return ends.fail();
        }
        drop(to);
        if close {
            ends.closed(false);
        }
    }
    let _ = to.lock().await.shutdown().await;
    ends.fail();
}

/// Why the client's side stopped.
enum Stop {
    /// The client ended its stream (a message it did not finish is never sent).
    End,
    /// A side failed.
    Gone,
    /// The client broke the protocol: the close code and what it did.
    Protocol(u16, &'static str),
}

/// A client message being put together.
struct Message {
    text: bool,
    data: Vec<u8>,
    /// Each frame's payload length, for the fragments it goes on in.
    fragments: Vec<usize>,
    frames: usize,
    /// Its bytes under the scan memory budget.
    held: Reservation,
    /// The most it may hold to be scanned.
    limit: usize,
    /// Why it is not kept (too large, too many frames, no data frame for MESSAGE_IDLE):
    /// what comes of it is dropped.
    over: Option<String>,
    /// When its last data frame came.
    last_data: std::time::Instant,
}

/// Client to server: messages scanned, control frames passed.
struct Upward<R, W> {
    from: R,
    to: W,
    context: Context,
    shared: Arc<Shared>,
    /// The longest a message is held without a data frame ([`MESSAGE_IDLE`]).
    message_idle: Duration,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Upward<R, W> {
    async fn run<C: AsyncWrite + Unpin>(&mut self, client: &tokio::sync::Mutex<C>, ends: &Ends) {
        match self.relay(ends).await {
            Stop::End => {
                let _ = self.to.shutdown().await;
            }
            Stop::Gone => ends.fail(),
            Stop::Protocol(code, what) => {
                log::line(format_args!(
                    "ai-dlp: websocket {}: the client sent {what}; closed ({code})",
                    self.context.host
                ));
                let code = code.to_be_bytes();
                // The client first, then the upstream (whose answering close the relay then
                // never passes on).
                if let Ok(mut client) = tokio::time::timeout(CLOSE_WAIT, client.lock()).await {
                    let mut close = Vec::new();
                    if frame_header(OpCode::Control(Control::Close), true, None, 2, &mut close) {
                        close.extend_from_slice(&code);
                        let _ = tokio::time::timeout(CLOSE_WAIT, async {
                            client.write_all(&close).await?;
                            client.flush().await
                        })
                        .await;
                    }
                }
                let _ = tokio::time::timeout(CLOSE_WAIT, async {
                    self.write_frame(OpCode::Control(Control::Close), true, &code)
                        .await?;
                    self.to.flush().await
                })
                .await;
                ends.fail();
            }
        }
    }

    async fn relay(&mut self, ends: &Ends) -> Stop {
        let mut message: Option<Message> = None;
        loop {
            let head = match read_head(&mut self.from).await {
                Ok(Some(head)) => head,
                Ok(None) => return Stop::End,
                Err(Broken::Io) => return Stop::Gone,
                Err(Broken::Opcode(_)) => return Stop::Protocol(1002, "a reserved opcode"),
            };
            // A message held open by control frames alone (pings) lets go of its bytes once
            // it has had no data frame for its bound, as one over the limit does.
            if let Some(m) = message.as_mut()
                && m.over.is_none()
                && m.last_data.elapsed() >= self.message_idle
            {
                m.over = Some(format!(
                    "websocket message without a data frame for {} s",
                    self.message_idle.as_secs()
                ));
                m.data = Vec::new();
                m.fragments = Vec::new();
                m.held = self.shared.scanner.buffers().reader();
            }
            let h = &head.header;
            let Some(mask) = h.mask else {
                return Stop::Protocol(1002, "an unmasked frame");
            };
            if h.rsv1 || h.rsv2 || h.rsv3 {
                return Stop::Protocol(1002, "a frame with reserved bits set");
            }
            let text = match h.opcode {
                OpCode::Control(control) => {
                    if !h.is_final || head.len > CONTROL_MAX {
                        return Stop::Protocol(
                            1002,
                            "a control frame fragmented or over 125 bytes",
                        );
                    }
                    let mut payload = vec![0u8; head.len as usize];
                    if self.from.read_exact(&mut payload).await.is_err() {
                        return Stop::Gone;
                    }
                    apply_mask(&mut payload, mask);
                    // At once, between the fragments of a message too (as mitmproxy).
                    let sent = async {
                        self.write_frame(h.opcode, true, &payload).await?;
                        self.to.flush().await
                    };
                    if sent.await.is_err() {
                        return Stop::Gone;
                    }
                    if control == Control::Close {
                        ends.closed(true);
                    }
                    continue;
                }
                OpCode::Data(Data::Continue) => match &message {
                    Some(m) => m.text,
                    None => return Stop::Protocol(1002, "a continuation frame outside a message"),
                },
                OpCode::Data(Data::Text | Data::Binary) if message.is_some() => {
                    return Stop::Protocol(1002, "a new message inside another");
                }
                OpCode::Data(Data::Text) => true,
                OpCode::Data(Data::Binary) => false,
                OpCode::Data(Data::Reserved(_)) => {
                    return Stop::Protocol(1002, "a reserved opcode");
                }
            };
            let is_final = h.is_final;
            if message.is_none() {
                // The limits the scanner applied last (at the latest, to the handshake's
                // own scan): no file read and no blocking hop per message.
                let limit = self.shared.scanner.message_limit();
                message = Some(Message {
                    text,
                    data: Vec::new(),
                    fragments: Vec::new(),
                    frames: 0,
                    held: self.shared.scanner.buffers().reader(),
                    limit,
                    over: None,
                    last_data: std::time::Instant::now(),
                });
            }
            let Some(m) = message.as_mut() else {
                unreachable!("made above")
            };
            if self.add(m, head.len, mask).await.is_err() {
                return Stop::Gone;
            }
            if is_final {
                let Some(m) = message.take() else {
                    unreachable!("made above")
                };
                if let Err(stop) = self.finish(m).await {
                    return stop;
                }
            }
        }
    }

    /// A data frame's payload into the message, under the budget; or read and dropped once
    /// the message is too large or in too many frames.
    async fn add(&mut self, m: &mut Message, len: u64, mask: [u8; 4]) -> io::Result<()> {
        m.frames += 1;
        m.last_data = std::time::Instant::now();
        if m.over.is_none() {
            if m.frames > MAX_FRAMES {
                m.over = Some(format!(
                    "websocket message in more than {MAX_FRAMES} frames"
                ));
            } else if (m.data.len() as u64).saturating_add(len) > m.limit as u64 {
                m.over = Some(format!(
                    "websocket message over {} MiB (the scan limit)",
                    m.limit >> 20
                ));
            }
            if m.over.is_some() {
                // What it held goes back.
                m.data = Vec::new();
                m.fragments = Vec::new();
                m.held = self.shared.scanner.buffers().reader();
            }
        }
        if m.over.is_some() {
            let mut buf = vec![0u8; CHUNK];
            return copy_exact(&mut self.from, &mut tokio::io::sink(), len, &mut buf).await;
        }
        // The claimed length is only a claim: the payload is read in pieces of at most
        // CHUNK, and each piece's bytes are taken from the budget (and held) only once they
        // have arrived, as a body's frames are.
        let len = len as usize;
        let mut piece = vec![0u8; CHUNK.min(len)];
        let mut done = 0;
        while done < len {
            let want = piece.len().min(len - done);
            let n = self.from.read(&mut piece[..want]).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            m.held.take(n).await;
            let start = m.data.len();
            m.data.extend_from_slice(&piece[..n]);
            apply_mask_at(&mut m.data[start..], mask, done);
            done += n;
        }
        m.fragments.push(len);
        Ok(())
    }

    /// A whole message: scanned and sent, or its note sent in its place.
    async fn finish(&mut self, m: Message) -> Result<(), Stop> {
        let text = m.text;
        let (body, fragments) = match m.over {
            Some(why) => {
                let req = self.inspected(text, Bytes::new());
                (self.shared.scanner.message_removed(req, why).await, None)
            }
            None => {
                // wsproto's check: a text message is UTF-8.
                if text && std::str::from_utf8(&m.data).is_err() {
                    return Err(Stop::Protocol(1007, "a text message that is not UTF-8"));
                }
                let Message {
                    data,
                    fragments,
                    mut held,
                    ..
                } = m;
                held.read_whole();
                let raw = Bytes::from(data);
                let len = raw.len();
                let mut input = self.inspected(text, raw);
                input.held = held.bytes();
                let outcome = self.shared.scanner.inspect(input).await;
                drop(held);
                let body = match outcome {
                    Outcome::Forward { body, .. } | Outcome::Echo(body) => body,
                    Outcome::Answer(..) => Bytes::from_static(UNSCANNABLE),
                };
                let same = body.len() == len;
                (body, same.then_some(fragments))
            }
        };
        self.send_message(text, &body, fragments.as_deref())
            .await
            .map_err(|_| Stop::Gone)
    }

    /// What the scan of one message is given: 0.6.0's `_scan(pretty_host, msg.content,
    /// kind, ...)` for the connection's account.
    fn inspected(&self, text: bool, raw: Bytes) -> Inspected {
        let c = &self.context;
        Inspected {
            raw,
            content_encoding: None,
            content_type: match text {
                true => b"text/plain".to_vec(),
                false => b"audio/x-websocket-binary".to_vec(),
            },
            #[cfg(feature = "test-harness")]
            fault: c.fault,
            echo: false,
            place: format!("websocket {}", c.host),
            host: c.host.clone(),
            method: "WS".into(),
            path: c.path.clone(),
            port: None,
            uid: c.uid,
            store: false,
            headers: Vec::new(),
            chunked: false,
            websocket: true,
            held: 0,
        }
    }

    /// A message to the upstream: in `fragments` when given (its length unchanged), else
    /// in FRAGMENT_SIZE pieces (mitmproxy's `Fragmentizer`).
    async fn send_message(
        &mut self,
        text: bool,
        body: &[u8],
        fragments: Option<&[usize]>,
    ) -> io::Result<()> {
        let mut pieces = Vec::new();
        match fragments {
            Some(lengths) if !lengths.is_empty() => {
                let mut at = 0;
                for len in lengths {
                    pieces.push(at..at + len);
                    at += len;
                }
            }
            _ => {
                let mut at = 0;
                while at + FRAGMENT_SIZE < body.len() {
                    pieces.push(at..at + FRAGMENT_SIZE);
                    at += FRAGMENT_SIZE;
                }
                pieces.push(at..body.len());
            }
        }
        let last = pieces.len() - 1;
        for (i, piece) in pieces.into_iter().enumerate() {
            let opcode = match (i, text) {
                (0, true) => OpCode::Data(Data::Text),
                (0, false) => OpCode::Data(Data::Binary),
                _ => OpCode::Data(Data::Continue),
            };
            self.write_frame(opcode, i == last, &body[piece]).await?;
        }
        self.to.flush().await
    }

    /// One frame to the upstream, masked with a fresh key (RFC 6455 5.3).
    async fn write_frame(&mut self, opcode: OpCode, fin: bool, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        self.shared
            .provider
            .secure_random
            .fill(&mut mask)
            .map_err(|_| io::Error::other("no random masking key"))?;
        let mut out = Vec::with_capacity(payload.len() + 14);
        if !frame_header(opcode, fin, Some(mask), payload.len(), &mut out) {
            return Err(io::Error::other("a frame header could not be written"));
        }
        let start = out.len();
        out.extend_from_slice(payload);
        apply_mask(&mut out[start..], mask);
        self.to.write_all(&out).await
    }
}

/// A frame header into `out` (tungstenite's `FrameHeader::format`); false if it failed.
fn frame_header(
    opcode: OpCode,
    fin: bool,
    mask: Option<[u8; 4]>,
    len: usize,
    out: &mut Vec<u8>,
) -> bool {
    FrameHeader {
        is_final: fin,
        rsv1: false,
        rsv2: false,
        rsv3: false,
        opcode,
        mask,
    }
    .format(len as u64, out)
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a proxy's connections share, in a scratch folder with `options` as options.conf.
    fn shared_in(name: &str, options: &str) -> (Arc<Shared>, crate::test_support::Scratch) {
        let dir = crate::test_support::Scratch::new(&format!("ws-{name}"));
        std::fs::write(dir.join("options.conf"), options).unwrap();
        let vars = crate::test_support::vars(&dir, &[]);
        let config = crate::Config::from_vars(dir.to_path_buf(), vars).unwrap();
        let provider = crate::ca::provider();
        let ca_watch = Arc::new(crate::ca::CaWatch::none());
        let shared = Arc::new(Shared {
            domains: Arc::new(crate::domains::DomainList::new(
                dir.join("domains.txt"),
                ca_watch.clone(),
            )),
            addresses: crate::addresses::Addresses::new(),
            own_listeners: Vec::new(),
            ca: ca_watch,
            provider: provider.clone(),
            upstream: crate::upstream::Upstream::new(provider.clone(), Vec::new(), Vec::new())
                .unwrap(),
            scanner: Arc::new(crate::scan::Scanner::new(&config, &provider)),
            places: Arc::new(tokio::sync::Semaphore::new(16)),
            accounts: Arc::new(crate::account::Accounts::new(&config)),
            refusals: crate::refusal::Refusals::default(),
            tunnels: TunnelWatch::default(),
        });
        (shared, dir)
    }

    fn context() -> Context {
        Context {
            host: "api.anthropic.com".into(),
            path: "/v1/realtime".into(),
            uid: None,
            #[cfg(feature = "test-harness")]
            fault: None,
        }
    }

    /// Fix round 1: a frame header's claimed length is a claim, not memory. Twelve
    /// connections each send only a header claiming just under the scan limit: nothing is
    /// held under the budget. Bytes are held as they arrive, and a payload read in pieces is
    /// unmasked across them.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_claimed_length_holds_nothing_until_its_bytes_arrive() {
        let (shared, _dir) = shared_in("claim", "scan-memory = 64M\n");
        let limit = shared.scanner.message_limit();
        assert_eq!(limit >> 20, 12);
        let mask = [0x11, 0x22, 0x33, 0x44];
        let mut ends = Vec::new();
        for _ in 0..12 {
            let (mut client, proxy_client) = tokio::io::duplex(64 << 10);
            let (proxy_server, server) = tokio::io::duplex(64 << 10);
            tokio::spawn(scanned(
                proxy_client,
                proxy_server,
                context(),
                shared.clone(),
            ));
            let mut head = Vec::new();
            assert!(frame_header(
                OpCode::Data(Data::Text),
                false,
                Some(mask),
                limit - 1,
                &mut head
            ));
            client.write_all(&head).await.unwrap();
            ends.push((client, server));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(shared.scanner.buffers().held(), 0, "a claim held memory");
        // Some of one payload: only what arrived is held.
        ends[0].0.write_all(&[b'a' ^ 0x11; 1000]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(shared.scanner.buffers().held(), 1000);
        drop(ends);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(shared.scanner.buffers().held(), 0, "given back");

        // A 50,001-byte message, written in odd pieces, arrives whole and unmasked.
        let (mut client, proxy_client) = tokio::io::duplex(64 << 10);
        let (proxy_server, mut server) = tokio::io::duplex(64 << 10);
        tokio::spawn(scanned(
            proxy_client,
            proxy_server,
            context(),
            shared.clone(),
        ));
        let text: Vec<u8> = (0..50_001).map(|i| b'a' + (i % 26) as u8).collect();
        let mut wire = Vec::new();
        assert!(frame_header(
            OpCode::Data(Data::Text),
            true,
            Some(mask),
            text.len(),
            &mut wire
        ));
        let start = wire.len();
        wire.extend_from_slice(&text);
        apply_mask(&mut wire[start..], mask);
        let writer = tokio::spawn(async move {
            for piece in wire.chunks(7_777) {
                client.write_all(piece).await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            client
        });
        let Ok(Some(head)) = read_head(&mut server).await else {
            panic!("no frame upstream")
        };
        let mut got = vec![0u8; head.len as usize];
        server.read_exact(&mut got).await.unwrap();
        if let Some(m) = head.header.mask {
            apply_mask(&mut got, m);
        }
        assert!(got == text, "the message changed");
        drop(writer.await.unwrap());
    }

    /// One masked client frame.
    fn client_frame(opcode: OpCode, fin: bool, payload: &[u8]) -> Vec<u8> {
        let mask = [0x5a, 0x01, 0xc3, 0x7e];
        let mut out = Vec::new();
        assert!(frame_header(
            opcode,
            fin,
            Some(mask),
            payload.len(),
            &mut out
        ));
        let start = out.len();
        out.extend_from_slice(payload);
        apply_mask(&mut out[start..], mask);
        out
    }

    /// The next frame the upstream gets: its opcode, whether final, and its payload.
    async fn upstream_frame<R: AsyncRead + Unpin>(server: &mut R) -> (OpCode, bool, Vec<u8>) {
        let Ok(Some(head)) = read_head(server).await else {
            panic!("no frame upstream")
        };
        let mut got = vec![0u8; head.len as usize];
        server.read_exact(&mut got).await.unwrap();
        if let Some(m) = head.header.mask {
            apply_mask(&mut got, m);
        }
        (head.header.opcode, head.header.is_final, got)
    }

    /// Final review M-2: a message whose first fragment came, followed by pings only, does
    /// not hold its bytes under `scan-memory` for ever. Once it has had no data frame for
    /// its bound (IDLE_TIMEOUT, here shortened), what it held goes back and the removal
    /// note goes in its place, as for a message over the limit; the pings go on meanwhile.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_message_held_open_by_pings_lets_go_of_its_bytes() {
        let (shared, dir) = shared_in("held-open", "");
        let bound = Duration::from_millis(400);
        let (mut client, proxy_client) = tokio::io::duplex(64 << 10);
        let (proxy_server, mut server) = tokio::io::duplex(64 << 10);
        tokio::spawn(scanned_within(
            proxy_client,
            proxy_server,
            context(),
            shared.clone(),
            bound,
        ));
        let part = vec![b'q'; 10_000];
        client
            .write_all(&client_frame(OpCode::Data(Data::Text), false, &part))
            .await
            .unwrap();
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while shared.scanner.buffers().held() != part.len() {
            assert!(
                std::time::Instant::now() < until,
                "the fragment was not held"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Pings only, for three times the bound: each goes on at once.
        let started = std::time::Instant::now();
        while started.elapsed() < bound * 3 {
            client
                .write_all(&client_frame(OpCode::Control(Control::Ping), true, b"hi"))
                .await
                .unwrap();
            let (opcode, _, payload) = upstream_frame(&mut server).await;
            assert_eq!(opcode, OpCode::Control(Control::Ping));
            assert_eq!(payload, b"hi");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            shared.scanner.buffers().held(),
            0,
            "a message held open by pings kept its bytes"
        );
        // Its end: the note goes in its place, with its event.
        client
            .write_all(&client_frame(OpCode::Data(Data::Continue), true, b"end"))
            .await
            .unwrap();
        let (opcode, fin, payload) = upstream_frame(&mut server).await;
        assert_eq!((opcode, fin), (OpCode::Data(Data::Text), true));
        assert_eq!(payload, UNSCANNABLE);
        let events = std::fs::read_to_string(dir.join("events.jsonl")).unwrap();
        assert!(
            events.contains("websocket message without a data frame for 0 s"),
            "{events}"
        );
        // The next message is scanned as usual.
        client
            .write_all(&client_frame(OpCode::Data(Data::Text), true, b"hello"))
            .await
            .unwrap();
        let (_, _, payload) = upstream_frame(&mut server).await;
        assert_eq!(payload, b"hello");
    }

    /// Final review M-3: open tunnels share one watcher. However many there are, the domain
    /// lists are asked for once per tick (before, each tunnel asked every second), and a
    /// change reaches every one of them: here the address a tunnel without a server name
    /// goes to becoming a known AI address.
    #[tokio::test(flavor = "multi_thread")]
    async fn tunnels_share_one_watcher() {
        let (shared, _dir) = shared_in("watch", "");
        tokio::spawn(tunnel_watch_loop(shared.clone()));
        let gate = Arc::new(Gate {
            server_name: String::new(),
            hosts: vec!["relay.test".into()],
            forced: false,
            no_sni_dest: Some("192.0.2.77".into()),
        });
        let tunnels: Vec<_> = (0..50)
            .map(|_| {
                let (gate, shared) = (gate.clone(), shared.clone());
                tokio::spawn(async move { until_inspected(&gate, &shared).await })
            })
            .collect();
        let asked = shared.tunnels.asked();
        tokio::time::sleep(GATE_RECHECK * 3 + GATE_RECHECK / 2).await;
        let asked = shared.tunnels.asked() - asked;
        assert!(
            (1..=5).contains(&asked),
            "the lists were asked for {asked} times in 3 ticks for 50 tunnels"
        );
        assert!(tunnels.iter().all(|t| !t.is_finished()), "closed early");
        shared.addresses.learn("192.0.2.77");
        for t in tunnels {
            tokio::time::timeout(GATE_RECHECK * 5, t)
                .await
                .expect("the change reached every tunnel")
                .unwrap();
        }
    }

    fn handshake(edit: impl FnOnce(&mut Request<()>)) -> bool {
        let mut req = Request::get("/ws")
            .header("host", "api.anthropic.com")
            .header("connection", "keep-alive, Upgrade")
            .header("upgrade", "WebSocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "x".repeat(22) + "==")
            .body(())
            .unwrap();
        edit(&mut req);
        requested(&req)
    }

    #[test]
    fn only_websocket_handshakes_are_asked_for() {
        assert!(handshake(|_| {}));
        assert!(!handshake(|r| *r.version_mut() = Version::HTTP_10));
        assert!(!handshake(|r| *r.version_mut() = Version::HTTP_2));
        assert!(!handshake(|r| *r.method_mut() = Method::POST));
        let set = |name: &'static str, value: &'static str| {
            move |r: &mut Request<()>| {
                r.headers_mut()
                    .insert(name, HeaderValue::from_static(value));
            }
        };
        assert!(!handshake(set("upgrade", "h2c")));
        assert!(!handshake(set("upgrade", "websocket, h2c")));
        assert!(!handshake(set("connection", "keep-alive")));
        assert!(!handshake(set("sec-websocket-version", "8")));
        assert!(!handshake(|r| {
            r.headers_mut().remove("sec-websocket-key");
        }));
        assert!(!handshake(|r| {
            r.headers_mut()
                .append("upgrade", HeaderValue::from_static("websocket"));
        }));
    }

    #[test]
    fn masking_is_its_own_inverse() {
        let mut data = b"a payload longer than four bytes".to_vec();
        apply_mask(&mut data, [1, 2, 3, 4]);
        assert_ne!(&data[..], b"a payload longer than four bytes");
        apply_mask(&mut data, [1, 2, 3, 4]);
        assert_eq!(&data[..], b"a payload longer than four bytes");
    }

    #[tokio::test]
    async fn frame_headers_are_read_as_they_came() {
        let mut out = Vec::new();
        assert!(frame_header(
            OpCode::Data(Data::Binary),
            false,
            Some([9, 8, 7, 6]),
            70_000,
            &mut out
        ));
        let mut bytes = out.clone();
        bytes.extend_from_slice(b"rest");
        let mut r = &bytes[..];
        let Ok(Some(head)) = read_head(&mut r).await else {
            panic!("no header")
        };
        assert_eq!(head.len, 70_000);
        assert_eq!(head.raw, out);
        assert_eq!(head.header.mask, Some([9, 8, 7, 6]));
        assert!(!head.header.is_final);
        assert_eq!(r, b"rest");
        // The end before a header, and inside one.
        assert!(matches!(read_head(&mut &b""[..]).await, Ok(None)));
        assert!(matches!(read_head(&mut &out[..3]).await, Err(Broken::Io)));
        // A reserved opcode.
        assert!(matches!(
            read_head(&mut &[0x83u8, 0x00][..]).await,
            Err(Broken::Opcode(_))
        ));
    }
}
