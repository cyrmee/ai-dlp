//! Reveal: with `reveal = on`, a marker the model writes into a tool call is replaced by the
//! real value on its way back to the agent, so the agent's tool runs with it. Only markers
//! of the same account's own requests are filled (the vault, [`crate::vault`]), only for
//! the installer's account (`requests_uid`), and only inside tool-call input, never in
//! text. 0.6.0's `RevealStream`, `responseheaders()`, `response()`, `_reveal_vault` and
//! `_revealed` (core/ai_dlp.py:2610-2700, :4294-4361).
//!
//! When it applies ([`respond`]): the request was inspected, its account is the installer's,
//! `reveal` is on (options.conf, read again as it changes), the account's vault is not
//! empty, and the response's content-type starts with `text/event-stream` or
//! `application/json` (case as written, as 0.6.0's `startswith`). Every other response
//! streams byte for byte, as before.
//!
//! - **Server-sent events** ([`Rewriter`]) are rewritten as they stream, as 0.6.0's
//!   `RevealStream`: Anthropic's `content_block_start` of a `tool_use` or `server_tool_use`
//!   block marks its index; each `input_json_delta` of such a block has the markers in its
//!   `partial_json` filled with the value written as JSON string content (what
//!   `json.dumps(value)[1:-1]` writes), and its `data:` line written again compactly. A
//!   marker cut between two deltas is held back from the first (at most REVEAL_HOLD
//!   characters from the last `[`) and put in front of the next delta's text, or sent
//!   alone before the block's `content_block_stop`. Any other event (text, thinking,
//!   OpenAI-style `data:` lines, `[DONE]`, lines that are not JSON) passes as it came, CRLF
//!   written as LF and blank stretches between events dropped, as 0.6.0.
//! - **JSON** is read whole (up to [`JSON_MAX`]), decoded from its content-encoding as
//!   mitmproxy's `get_content`, and each `tool_use`/`server_tool_use` block's `input` in
//!   the top-level `content` list has its markers filled (strings only, keys never). When
//!   something was filled the document is written again as `_json_text` writes it,
//!   encoded again with the same coding, with a content-length that is its length.
//! - One `REVEAL` event and one log line per response that filled at least one marker.
//!
//! Bounds (0.6.0 has none):
//! - An event is held at most [`EVENT_MAX`] bytes: a longer one is passed on as it comes
//!   (its markers left in). Only the end of a delta that may be the start of a marker is
//!   held past its event: at most REVEAL_HOLD characters per block, for at most
//!   [`PENDING_MAX`] blocks at once (the oldest is sent on first), and at most
//!   [`TOOL_BLOCKS_MAX`] tool blocks are tracked per stream, each by an index key of at most
//!   [`INDEX_KEY_MAX`] bytes (a longer index is never a tool block). So a stream holds at
//!   most EVENT_MAX plus a chunk, 4096 x 64 bytes of keys and 64 x (2 x 64 + 4 x HOLD)
//!   bytes of held text, whatever it sends.
//! - A `content_block_start` of any other type ends its index's tool block (0.6.0 keeps a
//!   reused index a tool block; this fills less).
//! - A JSON response over [`JSON_MAX`] (as sent, or decoded) is passed on unchanged.
//! - A server-sent event stream with a content-encoding is passed on unchanged: 0.6.0's
//!   stream rewriter was given the encoded bytes, so it never filled one either (and could
//!   corrupt it).
//!
//! What is left unfilled is always the marker: the safe way to fail.

use crate::encoding::{self, Encoding};
use crate::idle::BoxError;
use crate::scan::Scanner;
use crate::upstream::Body;
use crate::vault::Snapshot;
use aidlp_scan::json::{self, Node};
use aidlp_scan::pypatterns as pp;
use aidlp_scan::text::py_len;
use http_body_util::{BodyExt, Full};
use hyper::Response;
use hyper::body::{Bytes, Frame, SizeHint};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::http::response::Parts;
use std::collections::{HashSet, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

/// The longest marker that may still be cut off at a delta's end, in characters.
pub(crate) const HOLD: usize = pp::REVEAL_HOLD as usize;
/// The most bytes of one server-sent event that are held to be read whole.
pub(crate) const EVENT_MAX: usize = 1 << 20;
/// The largest JSON response that is read whole to be filled (as sent, and decoded).
pub(crate) const JSON_MAX: usize = 8 << 20;
/// The most tool blocks with text held back at once.
pub(crate) const PENDING_MAX: usize = 64;
/// The most tool blocks tracked in one stream.
pub(crate) const TOOL_BLOCKS_MAX: usize = 4096;
/// The longest index key (`index_key`) tracked: real indices are small integers. A block
/// whose index is longer is never a tool block here (its input is not filled), so what a
/// stream can make the rewriter keep is TOOL_BLOCKS_MAX and PENDING_MAX keys of this size.
pub(crate) const INDEX_KEY_MAX: usize = 64;

/// What every marker starts with. Written in pieces so no marker-shaped text sits here.
const PREFIX: &[u8] = concat!("[", "REDACTED", ":").as_bytes();
/// The content blocks whose input is filled.
const TOOL_TYPES: [&[u8]; 2] = [b"tool_use", b"server_tool_use"];

/// A response that may be revealed: the inspected request's account (the installer's), and
/// what its event names.
#[derive(Clone, Debug)]
pub(crate) struct Ask {
    pub uid: u32,
    /// mitmproxy's `pretty_host`.
    pub host: String,
    /// The request's path, without a query.
    pub path: String,
}

/// `MARKER_RX.sub(...)` over `text`: each marker the vault holds replaced by `render(value)`
/// and counted; every other marker left as it is.
fn fill(
    vault: &Snapshot,
    text: &[u8],
    count: &mut usize,
    render: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    if !text.windows(PREFIX.len()).any(|w| w == PREFIX) {
        return text.to_vec();
    }
    aidlp_scan::marker::marker_rx()
        .replace_all_with(text, |m| {
            let found = &text[m.start()..m.end()];
            match vault.get(found) {
                Some(value) => {
                    *count += 1;
                    render(value)
                }
                None => found.to_vec(),
            }
        })
        .unwrap_or_else(|_| text.to_vec())
}

/// `json.dumps(value, ensure_ascii=False)[1:-1]`: the value as the inside of a JSON string
/// (`partial_json` is JSON text). A lone surrogate stays as it is, as in Python; the line
/// it ends up in is then written with ASCII escapes ([`json::write`]).
fn json_inner(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 2);
    json::write_string(&mut out, value, false);
    out[1..out.len() - 1].to_vec()
}

/// `RevealStream._split`: where the text held back starts (a possible marker cut off at the
/// end: from the last `[`, with no `]` after it, at most HOLD characters long, and a prefix
/// of the marker's start); the text's length when nothing is held.
fn split(text: &[u8]) -> usize {
    if let Some(cut) = text.iter().rposition(|&b| b == b'[') {
        let tail = &text[cut..];
        // `PREFIX.startswith(text[cut:cut + 10])` in 0.6.0: the start is ASCII, so its first
        // ten characters are its first ten bytes, and a non-ASCII byte there never matches.
        if !tail.contains(&b']')
            && py_len(tail) <= HOLD
            && PREFIX.starts_with(&tail[..tail.len().min(PREFIX.len())])
        {
            return cut;
        }
    }
    text.len()
}

/// The value of `key` in an object's pairs (duplicates already collapsed).
fn get<'a>(pairs: &'a [(Vec<u8>, Node)], key: &[u8]) -> Option<&'a Node> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn is_str(node: Option<&Node>, want: &[u8]) -> bool {
    matches!(node, Some(Node::Str(s)) if s == want)
}

/// An `index` as a set key with Python's equality (`1 == 1.0 == True`); None for one that
/// is never equal to another (NaN), cannot be a key (a list or an object: 0.6.0 raises), or
/// whose key is over INDEX_KEY_MAX bytes (not tracked: never filled).
fn index_key(index: &Node) -> Option<Vec<u8>> {
    match index {
        Node::Str(s) if s.len() >= INDEX_KEY_MAX => return None,
        Node::Int(s) if s.len() >= INDEX_KEY_MAX => return None,
        _ => {}
    }
    let key = match index {
        Node::Null => b"n".to_vec(),
        Node::Bool(b) => format!("i{}", u8::from(*b)).into_bytes(),
        Node::Int(s) => format!("i{s}").into_bytes(),
        Node::Float(f) if f.is_nan() => return None,
        Node::Float(f) if *f == 0.0 => b"i0".to_vec(),
        Node::Float(f) if f.is_finite() && f.fract() == 0.0 => format!("i{f:.0}").into_bytes(),
        Node::Float(f) => format!("f{f}").into_bytes(),
        Node::Str(s) => [b"s".as_slice(), s].concat(),
        Node::Array(_) | Node::Object(_) => return None,
    };
    (key.len() <= INDEX_KEY_MAX).then_some(key)
}

/// Python's `str()` of a `partial_json` that is not a string; None for a list or an object
/// (the event is then passed on as it came).
fn py_str(node: &Node) -> Option<Vec<u8>> {
    Some(match node {
        Node::Str(s) => s.clone(),
        Node::Null => b"None".to_vec(),
        Node::Bool(true) => b"True".to_vec(),
        Node::Bool(false) => b"False".to_vec(),
        Node::Int(s) => s.as_bytes().to_vec(),
        Node::Float(f) if f.is_nan() => b"nan".to_vec(),
        Node::Float(f) if f.is_infinite() => match *f > 0.0 {
            true => b"inf".to_vec(),
            false => b"-inf".to_vec(),
        },
        Node::Float(f) => json::py_float_repr(*f).into_bytes(),
        Node::Array(_) | Node::Object(_) => return None,
    })
}

/// `bytes.strip()` leaves nothing.
fn is_blank(raw: &[u8]) -> bool {
    raw.iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'))
}

/// One text held back from a tool block's last delta.
struct Held {
    key: Vec<u8>,
    /// The index as that delta wrote it (the event that sends the text names it so).
    index: Node,
    text: Vec<u8>,
}

/// 0.6.0's `RevealStream`: rewrites a server-sent event stream as it comes ([`Rewriter::feed`]
/// each chunk, [`Rewriter::finish`] at its end), filling markers inside tool-call input.
pub(crate) struct Rewriter {
    vault: Arc<Snapshot>,
    /// The events not yet whole, CRLF already LF.
    buf: Vec<u8>,
    /// `buf[..searched]` holds no event end.
    searched: usize,
    /// A CR that ended the last chunk (a CRLF may be cut there).
    cr: bool,
    /// An event over EVENT_MAX is being passed on as it comes, up to its end; and whether
    /// the last byte passed on was LF.
    passing: bool,
    last_lf: bool,
    tool_blocks: HashSet<Vec<u8>>,
    /// Held text per block, oldest first (`self.pending`, a dict, in its order).
    pending: Vec<Held>,
    revealed: usize,
}

impl Rewriter {
    pub(crate) fn new(vault: Arc<Snapshot>) -> Rewriter {
        Rewriter {
            vault,
            buf: Vec::new(),
            searched: 0,
            cr: false,
            passing: false,
            last_lf: false,
            tool_blocks: HashSet::new(),
            pending: Vec::new(),
            revealed: 0,
        }
    }

    /// Markers filled so far.
    pub(crate) fn revealed(&self) -> usize {
        self.revealed
    }

    /// What to send for the next chunk of the stream.
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        let data = self.crlf(chunk);
        let mut out = Vec::new();
        let mut data = data.as_slice();
        if self.passing {
            match self.passing_end(data) {
                Some(end) => {
                    out.extend_from_slice(&data[..end]);
                    data = &data[end..];
                    self.passing = false;
                }
                None => {
                    out.extend_from_slice(data);
                    return out;
                }
            }
        }
        self.buf.extend_from_slice(data);
        let buf = std::mem::take(&mut self.buf);
        let mut start = 0;
        let mut from = self.searched.saturating_sub(1);
        while let Some(p) = buf[from..].windows(2).position(|w| w == b"\n\n") {
            let end = from + p;
            let raw = &buf[start..end];
            if !is_blank(raw) {
                let event = self.process(raw);
                out.extend_from_slice(&event);
            }
            start = end + 2;
            from = start;
        }
        self.buf = buf;
        self.buf.drain(..start);
        self.searched = self.buf.len();
        if self.buf.len() > EVENT_MAX {
            // Too long to hold: what is held goes first (so each block's text stays in
            // order), then this event as it came, up to its end.
            self.flush_pending(&mut out);
            self.last_lf = self.buf.last() == Some(&b'\n');
            out.append(&mut self.buf);
            self.searched = 0;
            self.passing = true;
        }
        out
    }

    /// What to send at the end of the stream: the last event, if it had no blank line
    /// after it, and every text still held.
    pub(crate) fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if std::mem::take(&mut self.cr) {
            match self.passing {
                true => out.push(b'\r'),
                false => self.buf.push(b'\r'),
            }
        }
        let buf = std::mem::take(&mut self.buf);
        self.searched = 0;
        if !self.passing && !is_blank(&buf) {
            let end = buf.iter().rposition(|&b| b != b'\n').map_or(0, |i| i + 1);
            let event = self.process(&buf[..end]);
            out.extend_from_slice(&event);
        }
        self.passing = false;
        self.flush_pending(&mut out);
        out
    }

    /// The chunk with each CRLF written as LF (0.6.0's `chunk.replace(b"\r\n", b"\n")`,
    /// here also when a chunk ends between the two).
    fn crlf(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(chunk.len() + 1);
        let mut cr = std::mem::take(&mut self.cr);
        for &b in chunk {
            if cr && b != b'\n' {
                out.push(b'\r');
            }
            cr = b == b'\r';
            if !cr {
                out.push(b);
            }
        }
        self.cr = cr;
        out
    }

    /// Where the event being passed on ends in `data` (after its blank line), if it does.
    fn passing_end(&mut self, data: &[u8]) -> Option<usize> {
        for (i, &b) in data.iter().enumerate() {
            if b == b'\n' {
                if self.last_lf {
                    self.last_lf = false;
                    return Some(i + 1);
                }
                self.last_lf = true;
            } else {
                self.last_lf = false;
            }
        }
        None
    }

    /// `RevealStream._process`: one event (without its blank line), as it is sent on.
    fn process(&mut self, raw: &[u8]) -> Vec<u8> {
        let as_it_came = || [raw, b"\n\n"].concat();
        let lines: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
        let Some(at) = lines.iter().position(|l| l.starts_with(b"data:")) else {
            return as_it_came();
        };
        let Ok(node) = json::parse(&lines[at][5..]) else {
            return as_it_came();
        };
        let Node::Object(mut data) = node.collapse_dups() else {
            return as_it_came();
        };
        let kind = get(&data, b"type");
        let index = get(&data, b"index").cloned().unwrap_or(Node::Null);
        let key = index_key(&index);
        let mut out = Vec::new();
        let mut line = None;
        let tool_start = matches!(get(&data, b"content_block"), Some(Node::Object(block))
            if TOOL_TYPES.iter().any(|t| is_str(get(block, b"type"), t)));
        let in_tool = key.as_ref().is_some_and(|k| self.tool_blocks.contains(k));
        let json_delta = matches!(get(&data, b"delta"), Some(Node::Object(delta))
            if is_str(get(delta, b"type"), b"input_json_delta"));
        if is_str(kind, b"content_block_start") {
            // A start that is not a tool's ends what its index was: a reused index stops
            // being a tool's (0.6.0 keeps it one; filling less is the safe side).
            match (key, tool_start) {
                (Some(key), true) if self.tool_blocks.len() < TOOL_BLOCKS_MAX => {
                    self.tool_blocks.insert(key);
                }
                (Some(key), false) => {
                    self.tool_blocks.remove(&key);
                }
                _ => {}
            }
        } else if is_str(kind, b"content_block_delta")
            && in_tool
            && json_delta
            && let Some(key) = key
        {
            let Some((_, Node::Object(delta))) = data.iter_mut().find(|(k, _)| k == b"delta")
            else {
                return as_it_came();
            };
            let more = match get(delta, b"partial_json") {
                Some(node) => match py_str(node) {
                    Some(text) => text,
                    None => return as_it_came(),
                },
                None => Vec::new(),
            };
            let mut text = self.take_pending(&key).unwrap_or_default();
            text.extend_from_slice(&more);
            let held = text.split_off(split(&text));
            if !held.is_empty() {
                self.hold(key, index, held, &mut out);
            }
            let filled = Node::Str(fill(&self.vault, &text, &mut self.revealed, json_inner));
            match delta.iter_mut().find(|(k, _)| k == b"partial_json") {
                Some((_, v)) => *v = filled,
                None => delta.push((b"partial_json".to_vec(), filled)),
            }
            line = Some([b"data: ".as_slice(), &json::write(&Node::Object(data))].concat());
        } else if is_str(kind, b"content_block_stop")
            && let Some(key) = key
            && let Some(text) = self.take_pending(&key)
        {
            let event = self.delta_event(&index, &text);
            out.extend_from_slice(&event);
        }
        for (i, l) in lines.iter().enumerate() {
            if i > 0 {
                out.push(b'\n');
            }
            match (&line, i == at) {
                (Some(line), true) => out.extend_from_slice(line),
                _ => out.extend_from_slice(l),
            }
        }
        out.extend_from_slice(b"\n\n");
        out
    }

    fn take_pending(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        let at = self.pending.iter().position(|h| h.key == key)?;
        Some(self.pending.remove(at).text)
    }

    /// Holds `text` back for the block `key`; past PENDING_MAX blocks the oldest's text is
    /// sent on first, into `out`.
    fn hold(&mut self, key: Vec<u8>, index: Node, text: Vec<u8>, out: &mut Vec<u8>) {
        if self.pending.len() >= PENDING_MAX {
            let oldest = self.pending.remove(0);
            let event = self.delta_event(&oldest.index, &oldest.text);
            out.extend_from_slice(&event);
        }
        self.pending.push(Held { key, index, text });
    }

    fn flush_pending(&mut self, out: &mut Vec<u8>) {
        for held in std::mem::take(&mut self.pending) {
            let event = self.delta_event(&held.index, &held.text);
            out.extend_from_slice(&event);
        }
    }

    /// `RevealStream._event`: an `input_json_delta` event of its own for held text, filled.
    fn delta_event(&mut self, index: &Node, text: &[u8]) -> Vec<u8> {
        let filled = fill(&self.vault, text, &mut self.revealed, json_inner);
        let s = |b: &[u8]| Node::Str(b.to_vec());
        let data = Node::Object(vec![
            (b"type".to_vec(), s(b"content_block_delta")),
            (b"index".to_vec(), index.clone()),
            (
                b"delta".to_vec(),
                Node::Object(vec![
                    (b"type".to_vec(), s(b"input_json_delta")),
                    (b"partial_json".to_vec(), Node::Str(filled)),
                ]),
            ),
        ]);
        [
            b"event: content_block_delta\ndata: ".as_slice(),
            &json::write(&data),
            b"\n\n",
        ]
        .concat()
    }
}

/// `response()`'s fill of a JSON body (decoded): each tool block's `input` in the top-level
/// `content` list, its strings only. The document written again as `_json_text` writes it,
/// and the markers filled; None when it is not such a document or nothing was filled.
pub(crate) fn fill_json(vault: &Snapshot, body: &[u8]) -> Option<(Vec<u8>, usize)> {
    fn walk(vault: &Snapshot, node: &mut Node, count: &mut usize) {
        match node {
            Node::Str(s) => *s = fill(vault, s, count, <[u8]>::to_vec),
            Node::Array(items) => items.iter_mut().for_each(|v| walk(vault, v, count)),
            Node::Object(pairs) => pairs.iter_mut().for_each(|(_, v)| walk(vault, v, count)),
            _ => {}
        }
    }
    // No marker, nothing to fill: not parsed at all.
    if !body.windows(PREFIX.len()).any(|w| w == PREFIX) {
        return None;
    }
    let mut doc = json::parse(body).ok()?.collapse_dups();
    let Node::Object(pairs) = &mut doc else {
        return None;
    };
    let Some((_, Node::Array(content))) = pairs.iter_mut().find(|(k, _)| k == b"content") else {
        return None;
    };
    let mut count = 0;
    for block in content {
        let Node::Object(block) = block else {
            continue;
        };
        if !TOOL_TYPES.iter().any(|t| is_str(get(block, b"type"), t)) {
            continue;
        }
        if let Some((_, input)) = block.iter_mut().find(|(k, _)| k == b"input") {
            walk(vault, input, &mut count);
        }
    }
    (count > 0).then(|| (json::text(&doc), count))
}

/// A JSON response as sent (`raw`, with `coding` its content-encoding), filled: (the body
/// to send, whether the content-encoding goes because it could not be applied again, the
/// markers filled). None: not decodable here, over JSON_MAX decoded, or nothing filled.
pub(crate) fn rewrite_json(
    vault: &Snapshot,
    raw: &Bytes,
    coding: Option<&[u8]>,
) -> Option<(Vec<u8>, bool, usize)> {
    let encoding = coding.map(encoding::classify);
    let decoded = match &encoding {
        None => raw.to_vec(),
        Some(Encoding::Codings(c)) => c.decode(raw, JSON_MAX).ok()?.to_vec(),
        Some(Encoding::Codec(c)) => c.decode(raw, JSON_MAX).ok()?,
        Some(Encoding::Unsupported(_) | Encoding::Unknown) => return None,
    };
    let (text, n) = fill_json(vault, &decoded)?;
    Some(match &encoding {
        Some(Encoding::Codings(c)) => match c.encode(&text) {
            Ok(body) => (body, false, n),
            // mitmproxy's set_content: the coding cannot be applied, so none is.
            Err(_) => (text, true, n),
        },
        Some(Encoding::Codec(c)) => (c.encode(&text), false, n),
        _ => (text, false, n),
    })
}

/// Every value of a header, joined with ", " (mitmproxy's `headers.get`).
fn joined(headers: &HeaderMap, name: &header::HeaderName) -> Option<Vec<u8>> {
    let mut values = headers.get_all(name).iter();
    let mut out = values.next()?.as_bytes().to_vec();
    for v in values {
        out.extend_from_slice(b", ");
        out.extend_from_slice(v.as_bytes());
    }
    Some(out)
}

/// `_reveal_vault`'s remaining checks, as of now: `reveal` is on and the account's vault
/// is not empty (the account is the installer's: [`Ask`]). The vault's snapshot is shared,
/// not copied (made again, off the runtime, only after a change).
async fn vault_for(scanner: &Arc<Scanner>, uid: u32) -> Option<Arc<Snapshot>> {
    let s = scanner.clone();
    tokio::task::spawn_blocking(move || match s.option_on("reveal") {
        true => s.vault().get(Some(uid)),
        false => None,
    })
    .await
    .ok()
    .flatten()
}

/// The response to an inspected request of the installer's account (`responseheaders()`
/// and `response()`): rewritten when reveal applies, else as it came.
pub(crate) async fn respond(
    mut parts: Parts,
    body: Body,
    ask: Ask,
    scanner: &Arc<Scanner>,
) -> Response<Body> {
    let ctype = joined(&parts.headers, &header::CONTENT_TYPE).unwrap_or_default();
    let sse = ctype.starts_with(b"text/event-stream");
    if !sse && !ctype.starts_with(b"application/json") {
        return Response::from_parts(parts, body);
    }
    let Some(vault) = vault_for(scanner, ask.uid).await else {
        return Response::from_parts(parts, body);
    };
    if !sse {
        return json_response(parts, body, ask, scanner).await;
    }
    let identity = match joined(&parts.headers, &header::CONTENT_ENCODING) {
        None => true,
        Some(v) => std::str::from_utf8(&v)
            .ok()
            .and_then(encoding::Codings::parse)
            .is_some_and(|c| c.is_identity()),
    };
    if !identity {
        return Response::from_parts(parts, body);
    }
    // Rewritten, its length is not known: sent chunked (HTTP/1.1) or as h2 frames.
    parts.headers.remove(header::CONTENT_LENGTH);
    let body = SseBody {
        inner: body,
        rewriter: Rewriter::new(vault),
        report: Report {
            scanner: scanner.clone(),
            ask,
            done: false,
        },
        trailers: None,
        ended: false,
    };
    Response::from_parts(parts, body.boxed())
}

fn full(body: impl Into<Bytes>) -> Body {
    Full::new(body.into())
        .map_err(|never| match never {})
        .boxed()
}

/// A JSON response: read whole up to JSON_MAX, then filled ([`rewrite_json`]) or sent as it
/// came; a longer one (or one that fails, or has trailers) goes on as it came, what was read
/// first.
async fn json_response(
    mut parts: Parts,
    mut body: Body,
    ask: Ask,
    scanner: &Arc<Scanner>,
) -> Response<Body> {
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > JSON_MAX as u64) {
        return Response::from_parts(parts, body);
    }
    let mut read: VecDeque<Frame<Bytes>> = VecDeque::new();
    let mut total = 0usize;
    loop {
        let rest = match body.frame().await {
            None => break,
            Some(Err(e)) => Prefixed {
                read,
                rest: None,
                error: Some(e),
            },
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => {
                    total += data.len();
                    read.push_back(Frame::data(data));
                    if total <= JSON_MAX {
                        continue;
                    }
                    Prefixed {
                        read,
                        rest: Some(body),
                        error: None,
                    }
                }
                Err(trailers) => {
                    read.push_back(trailers);
                    Prefixed {
                        read,
                        rest: Some(body),
                        error: None,
                    }
                }
            },
        };
        return Response::from_parts(parts, rest.boxed());
    }
    let mut raw = Vec::with_capacity(total);
    for frame in read {
        if let Ok(data) = frame.into_data() {
            raw.extend_from_slice(&data);
        }
    }
    let raw = Bytes::from(raw);
    // `response()` asks for the vault again, now that the body is here.
    let Some(vault) = vault_for(scanner, ask.uid).await else {
        return Response::from_parts(parts, full(raw));
    };
    let coding = joined(&parts.headers, &header::CONTENT_ENCODING);
    let (s, r) = (scanner.clone(), raw.clone());
    let filled = tokio::task::spawn_blocking(move || {
        let filled = rewrite_json(&vault, &r, coding.as_deref());
        if let Some((_, _, n)) = &filled {
            s.record_reveal(&ask.host, &ask.path, *n);
        }
        filled
    })
    .await
    .ok()
    .flatten();
    match filled {
        None => Response::from_parts(parts, full(raw)),
        Some((body, drop_coding, _)) => {
            if drop_coding {
                parts.headers.remove(header::CONTENT_ENCODING);
            }
            parts
                .headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
            Response::from_parts(parts, full(body))
        }
    }
}

/// The event and log line of a revealed response, once (`_revealed`).
struct Report {
    scanner: Arc<Scanner>,
    ask: Ask,
    done: bool,
}

impl Report {
    fn send(&mut self, n: usize) {
        if std::mem::replace(&mut self.done, true) || n == 0 {
            return;
        }
        let (scanner, ask) = (self.scanner.clone(), self.ask.clone());
        let record = move || scanner.record_reveal(&ask.host, &ask.path, n);
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => drop(rt.spawn_blocking(record)),
            Err(_) => record(),
        }
    }
}

/// A server-sent event stream rewritten by a [`Rewriter`] as it is sent.
struct SseBody {
    inner: Body,
    rewriter: Rewriter,
    report: Report,
    /// Trailers that came at the end, sent after the rewriter's last output.
    trailers: Option<Frame<Bytes>>,
    ended: bool,
}

impl SseBody {
    fn end(&mut self) -> Vec<u8> {
        self.ended = true;
        let out = self.rewriter.finish();
        self.report.send(self.rewriter.revealed());
        out
    }
}

impl hyper::body::Body for SseBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        loop {
            if let Some(trailers) = this.trailers.take() {
                return Poll::Ready(Some(Ok(trailers)));
            }
            if this.ended {
                return Poll::Ready(None);
            }
            let frame = match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(frame) => frame,
            };
            let out = match frame {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => this.rewriter.feed(&data),
                    Err(trailers) => {
                        this.trailers = Some(trailers);
                        this.end()
                    }
                },
                Some(Err(e)) => {
                    // What was filled was sent: it is recorded.
                    this.ended = true;
                    this.report.send(this.rewriter.revealed());
                    return Poll::Ready(Some(Err(e)));
                }
                None => this.end(),
            };
            if !out.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.ended && self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

impl Drop for SseBody {
    /// A stream the client left: what was filled was sent, so it is recorded.
    fn drop(&mut self) {
        self.report.send(self.rewriter.revealed());
    }
}

/// Frames already read, then the rest of the body (or the error that ended it).
struct Prefixed {
    read: VecDeque<Frame<Bytes>>,
    rest: Option<Body>,
    error: Option<BoxError>,
}

impl hyper::body::Body for Prefixed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if let Some(frame) = this.read.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        if let Some(e) = this.error.take() {
            return Poll::Ready(Some(Err(e)));
        }
        match &mut this.rest {
            Some(rest) => Pin::new(rest).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A marker as the engine writes it, made at run time.
    fn marker(rule: &str, id: &str) -> Vec<u8> {
        [PREFIX, rule.as_bytes(), b":", id.as_bytes(), b"]"].concat()
    }

    /// `text` as a JSON string (Python's `ensure_ascii=False`).
    fn jstr(text: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        json::write_string(&mut out, text, false);
        out
    }

    fn ev(name: &str, data: &[u8]) -> Vec<u8> {
        [b"event: ", name.as_bytes(), b"\ndata: ", data, b"\n\n"].concat()
    }

    fn delta(index: usize, kind: &str, field: &str, text: &[u8]) -> Vec<u8> {
        ev(
            "content_block_delta",
            &[
                format!(
                    r#"{{"type":"content_block_delta","index":{index},"delta":{{"type":"{kind}","{field}":"#
                )
                .as_bytes(),
                &jstr(text),
                b"}}",
            ]
            .concat(),
        )
    }

    fn start(index: usize, block: &str) -> Vec<u8> {
        ev(
            "content_block_start",
            format!(r#"{{"type":"content_block_start","index":{index},"content_block":{block}}}"#)
                .as_bytes(),
        )
    }

    fn stop(index: usize) -> Vec<u8> {
        ev(
            "content_block_stop",
            format!(r#"{{"type":"content_block_stop","index":{index}}}"#).as_bytes(),
        )
    }

    /// An Anthropic stream: a thinking block and a text block holding `text`, then a tool
    /// block whose input comes in `fragments`.
    fn stream(text: &[u8], fragments: &[&[u8]]) -> Vec<u8> {
        let mut out = ev(
            "message_start",
            br#"{"type":"message_start","message":{"id":"msg_1","role":"assistant","content":[]}}"#,
        );
        out.extend(start(0, r#"{"type":"thinking","thinking":""}"#));
        out.extend(delta(0, "thinking_delta", "thinking", text));
        out.extend(stop(0));
        out.extend(start(1, r#"{"type":"text","text":""}"#));
        out.extend(delta(1, "text_delta", "text", text));
        out.extend(stop(1));
        out.extend(start(
            2,
            r#"{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}"#,
        ));
        for f in fragments {
            out.extend(delta(2, "input_json_delta", "partial_json", f));
        }
        out.extend(stop(2));
        out.extend(ev("message_stop", br#"{"type":"message_stop"}"#));
        out
    }

    /// What a client reads: (the tool input joined from its deltas, the text block's
    /// text, the thinking block's).
    fn read(stream: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let (mut tool, mut text, mut thinking) = (Vec::new(), Vec::new(), Vec::new());
        for line in stream.split(|&b| b == b'\n') {
            let Some(data) = line.strip_prefix(b"data:") else {
                continue;
            };
            let Ok(Node::Object(d)) = json::parse(data) else {
                panic!("not JSON: {}", String::from_utf8_lossy(data));
            };
            let Some(Node::Object(delta)) = get(&d, b"delta") else {
                continue;
            };
            for (field, into) in [
                (b"partial_json".as_slice(), &mut tool),
                (b"text", &mut text),
                (b"thinking", &mut thinking),
            ] {
                if let Some(Node::Str(s)) = get(delta, field) {
                    into.extend_from_slice(s);
                }
            }
        }
        (tool, text, thinking)
    }

    /// The stream through a rewriter, fed in pieces cut at `cuts`: (output, filled).
    fn run(vault: &Snapshot, stream: &[u8], cuts: &[usize]) -> (Vec<u8>, usize) {
        let mut rw = Rewriter::new(Arc::new(vault.clone()));
        let mut out = Vec::new();
        let mut at = 0;
        for &cut in cuts.iter().chain([stream.len()].iter()) {
            out.extend(rw.feed(&stream[at..cut]));
            at = cut;
        }
        out.extend(rw.finish());
        (out, rw.revealed())
    }

    fn vault_of(pairs: &[(&[u8], &[u8])]) -> Snapshot {
        pairs
            .iter()
            .map(|(m, v)| (m.to_vec(), v.to_vec()))
            .collect()
    }

    /// A surrogatepass text as a UTF-16 client holds it: two halves of a pair, even from two
    /// strings, are one character.
    fn utf16(text: &[u8]) -> Vec<u8> {
        let mut units: Vec<u16> = Vec::new();
        for (_, c) in aidlp_scan::text::py_chars(text) {
            match c {
                aidlp_scan::text::PyChar::Char(c) => {
                    let mut buf = [0u16; 2];
                    units.extend_from_slice(c.encode_utf16(&mut buf));
                }
                aidlp_scan::text::PyChar::Surrogate(u) => units.push(u),
                aidlp_scan::text::PyChar::Escaped(b) => units.push(0xDC00 | u16::from(b)),
            }
        }
        String::from_utf16_lossy(&units).into_bytes()
    }

    /// The character boundaries of a UTF-8 text.
    fn boundaries(text: &[u8]) -> Vec<usize> {
        (0..=text.len())
            .filter(|&i| i == text.len() || text[i] & 0xC0 != 0x80)
            .collect()
    }

    #[test]
    fn tool_input_is_filled_and_text_and_thinking_are_not() {
        let m = marker("password-like", "3f9a");
        let value = b"s3cr3t-value".as_slice();
        let vault = vault_of(&[(&m, value)]);
        let text = [b"the value is ".as_slice(), &m, b" ok"].concat();
        let input = [br#"{"command":"psql "#.as_slice(), &m, br#""}"#].concat();
        let (out, n) = run(&vault, &stream(&text, &[&input]), &[]);
        let (tool, got_text, thinking) = read(&out);
        assert_eq!(
            tool,
            [br#"{"command":"psql "#.as_slice(), value, br#""}"#].concat()
        );
        assert_eq!(got_text, text, "the text block was changed");
        assert_eq!(thinking, text, "the thinking block was changed");
        assert_eq!(n, 1);
        // An event that is not a tool delta passes byte for byte.
        let text_event = delta(1, "text_delta", "text", &text);
        assert!(out.windows(text_event.len()).any(|w| w == text_event));
    }

    #[test]
    fn markers_the_vault_does_not_hold_stay() {
        let (m, other) = (marker("password-like", "3f9a"), marker("aws-key", "0b1c"));
        let vault = vault_of(&[(&m, b"v")]);
        let bare = [PREFIX, b"password-like]"].concat();
        let input = [br#"{"a":""#.as_slice(), &other, b" ", &bare, br#""}"#].concat();
        let (out, n) = run(&vault, &stream(b"", &[&input]), &[]);
        assert_eq!(read(&out).0, input);
        assert_eq!(n, 0);
        // An empty vault: never rewritten at all (respond() passes it on), and the rewriter
        // on its own fills nothing.
        let (_, n) = run(&Snapshot::new(), &stream(b"", &[&input]), &[]);
        assert_eq!(n, 0);
    }

    /// Review focus: a marker cut between two `partial_json` deltas at every character
    /// offset, next to multi-byte characters, and each of those streams cut into two
    /// network chunks at every byte offset (inside those characters too). The tool input
    /// gets the value exactly once, the text and thinking blocks keep the marker, and the
    /// output does not depend on where the chunks were cut.
    #[test]
    fn a_marker_cut_anywhere_is_filled_exactly_once_and_only_in_tool_input() {
        let m = marker("password-like", "3f9a");
        let value = "va\"l\\ue \u{e9}\u{1F600}".as_bytes();
        let vault = vault_of(&[(&m, value)]);
        let text = [b"\xc3\xa9".as_slice(), &m, "\u{1F600}".as_bytes()].concat();
        let fragment = [
            br#"{"cmd":"a"#.as_slice(),
            "\u{e9}".as_bytes(),
            &m,
            "\u{1F600}b\"}".as_bytes(),
        ]
        .concat();
        let want = [
            br#"{"cmd":"a"#.as_slice(),
            "\u{e9}".as_bytes(),
            &json_inner(value),
            "\u{1F600}b\"}".as_bytes(),
        ]
        .concat();
        for k in boundaries(&fragment) {
            let s = stream(&text, &[&fragment[..k], &fragment[k..]]);
            let (whole, n) = run(&vault, &s, &[]);
            let (tool, got_text, thinking) = read(&whole);
            assert_eq!(tool, want, "cut at {k}");
            assert_eq!(n, 1, "cut at {k}");
            assert_eq!((&got_text, &thinking), (&text, &text), "cut at {k}");
            assert!(
                !whole.windows(m.len()).any(|w| w == m.as_slice()) || {
                    // The marker is still there: in the text and thinking blocks only.
                    let in_text = delta(1, "text_delta", "text", &text);
                    whole.windows(in_text.len()).any(|w| w == in_text)
                }
            );
            for b in 0..=s.len() {
                let (out, n) = run(&vault, &s, &[b]);
                assert_eq!(out, whole, "cut at {k}, chunk cut at {b}");
                assert_eq!(n, 1, "cut at {k}, chunk cut at {b}");
            }
        }
    }

    /// A cut between the two halves of a character written as an escaped surrogate pair
    /// (`\ud83d` | `\ude00`), right before and right after the marker: filled once, and the
    /// character arrives whole.
    #[test]
    fn a_surrogate_pair_cut_next_to_the_marker() {
        let m = marker("password-like", "3f9a");
        let vault = vault_of(&[(&m, b"v")]);
        let mut s = ev(
            "content_block_start",
            br#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"x","input":{}}}"#,
        );
        let d = |text: &[u8]| {
            ev(
                "content_block_delta",
                &[
                    br#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":""#.as_slice(),
                    text,
                    br#""}}"#,
                ]
                .concat(),
            )
        };
        let half = m.len() / 2;
        s.extend(d(&[b"{\\\"a\\\":\\\"".as_slice(), &m[..half]].concat()));
        s.extend(d(&[&m[half..], b"\\ud83d".as_slice()].concat()));
        s.extend(d(b"\\ude00\\\"}"));
        s.extend(stop(0));
        for b in 0..=s.len() {
            let (out, n) = run(&vault, &s, &[b]);
            // Joined as a client joins strings (UTF-16: the two halves make one character).
            let tool = utf16(&read(&out).0);
            assert_eq!(n, 1, "chunk cut at {b}");
            let Ok(Node::Object(input)) = json::parse(&tool) else {
                panic!("not JSON: {}", String::from_utf8_lossy(&tool));
            };
            assert_eq!(
                get(&input, b"a"),
                Some(&Node::Str("v\u{1F600}".as_bytes().to_vec()))
            );
        }
    }

    /// A delta cut inside a UTF-8 character is not JSON (the bytes are not UTF-8): 0.6.0's
    /// `json.loads` fails and the event goes on as it came. So it does here, byte for byte.
    #[test]
    fn a_delta_cut_inside_a_utf8_character_passes_as_it_came() {
        let m = marker("password-like", "3f9a");
        let vault = vault_of(&[(&m, b"v")]);
        let fragment = [br#"{"a":""#.as_slice(), &m, "\u{e9}\"}".as_bytes()].concat();
        let cut = fragment.len() - 3; // between the two bytes of the e-acute
        let s = stream(b"", &[&fragment[..cut], &fragment[cut..]]);
        let (out, n) = run(&vault, &s, &[]);
        assert_eq!(n, 0);
        let bad = delta(2, "input_json_delta", "partial_json", &fragment[cut..]);
        assert!(out.windows(bad.len()).any(|w| w == bad));
    }

    /// A value that needs escaping inside a JSON string is written escaped: the tool gets
    /// it exactly, a lone surrogate (a byte that was not UTF-8) included.
    #[test]
    fn values_are_escaped_as_json_string_content() {
        let m = marker("password-assignment", "a1b2");
        let values: [&[u8]; 4] = [
            b"q\"uo\\te\nnl\ttab\x01\x1f\x7f",
            "caf\u{e9} \u{2028} \u{1F600}".as_bytes(),
            b"lone \xed\xb3\xbf surrogate",
            b"</script>{}[]",
        ];
        for value in values {
            let vault = vault_of(&[(&m, value)]);
            let input = [br#"{"x":""#.as_slice(), &m, br#""}"#].concat();
            for k in boundaries(&input) {
                let (out, n) = run(&vault, &stream(b"", &[&input[..k], &input[k..]]), &[]);
                assert_eq!(n, 1);
                let tool = read(&out).0;
                let Ok(Node::Object(parsed)) = json::parse(&tool) else {
                    panic!("not JSON: {}", String::from_utf8_lossy(&tool));
                };
                assert_eq!(
                    get(&parsed, b"x"),
                    Some(&Node::Str(value.to_vec())),
                    "cut at {k}"
                );
            }
        }
    }

    /// Held text is sent before the block's stop when no delta follows, and at the end of
    /// the stream when no stop comes; held at most HOLD characters.
    #[test]
    fn held_text_goes_out_before_the_stop_or_at_the_end() {
        let m = marker("password-like", "3f9a");
        let vault = vault_of(&[(&m, b"v")]);
        let start_of_marker = &m[..6];
        let s = [
            start(0, r#"{"type":"tool_use","id":"t","name":"x","input":{}}"#),
            delta(0, "input_json_delta", "partial_json", start_of_marker),
            stop(0),
        ]
        .concat();
        let (out, _) = run(&vault, &s, &[]);
        let held = [
            b"event: content_block_delta\ndata: ".as_slice(),
            br#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"#,
            &jstr(start_of_marker),
            b"}}\n\n",
        ]
        .concat();
        let want = [
            start(0, r#"{"type":"tool_use","id":"t","name":"x","input":{}}"#),
            delta(0, "input_json_delta", "partial_json", b""),
            held.clone(),
            stop(0),
        ]
        .concat();
        assert_eq!(
            String::from_utf8_lossy(&out),
            String::from_utf8_lossy(&want)
        );
        // No stop: at the end.
        let (out, _) = run(&vault, &s[..s.len() - stop(0).len()], &[]);
        assert!(out.ends_with(&held));
        // Over HOLD characters after the last `[`: nothing held.
        let long = [&m[..10], "x".repeat(HOLD).as_bytes()].concat();
        let mut rw = Rewriter::new(Arc::new(vault.clone()));
        rw.feed(&start(
            0,
            r#"{"type":"tool_use","id":"t","name":"x","input":{}}"#,
        ));
        rw.feed(&delta(0, "input_json_delta", "partial_json", &long));
        assert!(rw.pending.is_empty());
        rw.feed(&delta(0, "input_json_delta", "partial_json", &long[..HOLD]));
        assert_eq!(py_len(&rw.pending[0].text), HOLD);
    }

    /// 0.6.0's framing (checked against `RevealStream`): CRLF read as LF, a blank stretch
    /// between two blank lines dropped (an odd LF after it stays), every event ended by one
    /// blank line, a last event without one ended.
    #[test]
    fn framing_as_0_6_0() {
        let vault = vault_of(&[(b"x", b"y")]);
        let s = b"\r\n\r\nevent: ping\r\ndata: {}\r\n\r\n\n\n\n: comment\r\n\r\ndata: [DONE]\r\n";
        for b in 0..=s.len() {
            let (out, _) = run(&vault, s, &[b]);
            assert_eq!(
                String::from_utf8_lossy(&out),
                "event: ping\ndata: {}\n\n\n: comment\n\ndata: [DONE]\n\n",
                "cut at {b}"
            );
        }
        // A CR on its own stays.
        let (out, _) = run(&vault, b"data: 1\r\rx\n\n", &[7]);
        assert_eq!(out, b"data: 1\r\rx\n\n");
    }

    /// An event over EVENT_MAX is passed on as it comes, never held whole; held text goes
    /// first, and the events after it are rewritten again.
    #[test]
    fn an_event_over_the_bound_passes_through() {
        let m = marker("password-like", "3f9a");
        let vault = vault_of(&[(&m, b"v")]);
        let tool = start(0, r#"{"type":"tool_use","id":"t","name":"x","input":{}}"#);
        let big = delta(1, "text_delta", "text", &vec![b'a'; 2 * EVENT_MAX]);
        let s = [
            tool.clone(),
            delta(0, "input_json_delta", "partial_json", &m[..4]),
            big.clone(),
            delta(0, "input_json_delta", "partial_json", &m[4..]),
            delta(0, "input_json_delta", "partial_json", &m),
            stop(0),
        ]
        .concat();
        let mut rw = Rewriter::new(Arc::new(vault.clone()));
        let mut out = Vec::new();
        for chunk in s.chunks(16 << 10) {
            out.extend(rw.feed(chunk));
            assert!(rw.buf.len() <= EVENT_MAX + (16 << 10));
        }
        out.extend(rw.finish());
        assert!(
            out.windows(big.len()).any(|w| w == big),
            "the big event changed"
        );
        // The cut marker went out unfilled (safe), the whole one after was filled.
        assert_eq!(rw.revealed(), 1);
        assert_eq!(read(&out).0, [m.as_slice(), b"v"].concat());
    }

    /// Long indices are never tracked: a stream of tool starts with 100 KiB string (and
    /// integer) indices leaves nothing behind, and its deltas are passed on unfilled; the
    /// keys kept stay within TOOL_BLOCKS_MAX x INDEX_KEY_MAX bytes whatever is sent.
    #[test]
    fn long_indices_are_never_tracked() {
        let m = marker("password-like", "3f9a");
        let vault = vault_of(&[(&m, b"v")]);
        let mut rw = Rewriter::new(Arc::new(vault.clone()));
        let tracked = |rw: &Rewriter| -> usize {
            rw.tool_blocks.iter().map(Vec::len).sum::<usize>()
                + rw.pending
                    .iter()
                    .map(|h| h.key.len() + h.text.len())
                    .sum::<usize>()
        };
        for i in 0..200 {
            let long = format!("{i}-{}", "x".repeat(100 << 10));
            let digits = format!("{i}{}", "7".repeat(100 << 10));
            for index in [jstr(long.as_bytes()), digits.into_bytes()] {
                let index = String::from_utf8(index).unwrap();
                let start = format!(
                    r#"{{"type":"content_block_start","index":{index},"content_block":{{"type":"tool_use"}}}}"#
                );
                let d = [
                    format!(
                        r#"{{"type":"content_block_delta","index":{index},"delta":{{"type":"input_json_delta","partial_json":"#
                    )
                    .into_bytes(),
                    jstr(&m[..5]),
                    b"}}".to_vec(),
                ]
                .concat();
                let events = [
                    ev("content_block_start", start.as_bytes()),
                    ev("content_block_delta", &d),
                ]
                .concat();
                let out = rw.feed(&events);
                assert_eq!(
                    out, events,
                    "a long index's events are passed on as they came"
                );
            }
        }
        assert_eq!(tracked(&rw), 0);
        // Short ones are tracked, up to the bound, a key at most INDEX_KEY_MAX bytes.
        let short = "s".repeat(INDEX_KEY_MAX - 1);
        let start = format!(
            r#"{{"type":"content_block_start","index":"{short}","content_block":{{"type":"tool_use"}}}}"#
        );
        rw.feed(&ev("content_block_start", start.as_bytes()));
        assert_eq!(rw.tool_blocks.len(), 1);
        assert!(rw.tool_blocks.iter().all(|k| k.len() <= INDEX_KEY_MAX));
        for i in 0..TOOL_BLOCKS_MAX + 100 {
            rw.feed(&start_n(i));
        }
        assert_eq!(rw.tool_blocks.len(), TOOL_BLOCKS_MAX);
        assert!(tracked(&rw) <= TOOL_BLOCKS_MAX * INDEX_KEY_MAX);
        // A 1e300 float index (an integral float, 301 digits as a key): not tracked.
        let mut rw = Rewriter::new(Arc::new(vault));
        let s = [
            ev(
                "content_block_start",
                br#"{"type":"content_block_start","index":1e300,"content_block":{"type":"tool_use"}}"#,
            ),
            ev(
                "content_block_delta",
                &[
                    br#"{"type":"content_block_delta","index":1e300,"delta":{"type":"input_json_delta","partial_json":"#.as_slice(),
                    &jstr(&m),
                    b"}}",
                ]
                .concat(),
            ),
        ]
        .concat();
        assert_eq!(rw.feed(&s), s);
        assert_eq!(rw.revealed(), 0);
    }

    fn start_n(i: usize) -> Vec<u8> {
        start(i, r#"{"type":"tool_use","id":"t","name":"x","input":{}}"#)
    }

    /// A reused index: a later start of another type ends its tool block, so deltas of the
    /// new block are never filled (0.6.0 keeps the index a tool block).
    #[test]
    fn a_reused_index_stops_being_a_tools() {
        let m = marker("password-like", "3f9a");
        let vault = vault_of(&[(&m, b"v")]);
        let s = [
            start_n(0),
            delta(0, "input_json_delta", "partial_json", &m),
            stop(0),
            start(0, r#"{"type":"text","text":""}"#),
            delta(0, "input_json_delta", "partial_json", &m),
            stop(0),
            start_n(0),
            delta(0, "input_json_delta", "partial_json", &m),
        ]
        .concat();
        let (out, n) = run(&vault, &s, &[]);
        assert_eq!(n, 2);
        assert_eq!(read(&out).0, [b"v".as_slice(), &m, b"v"].concat());
    }

    /// Held text is bounded by PENDING_MAX blocks: the oldest goes out first.
    #[test]
    fn held_blocks_are_bounded() {
        let m = marker("password-like", "3f9a");
        let vault = vault_of(&[(&m, b"v")]);
        let mut rw = Rewriter::new(Arc::new(vault));
        let mut out = Vec::new();
        for i in 0..PENDING_MAX + 10 {
            out.extend(rw.feed(&start(
                i,
                r#"{"type":"tool_use","id":"t","name":"x","input":{}}"#,
            )));
            out.extend(rw.feed(&delta(i, "input_json_delta", "partial_json", &m[..5])));
            assert!(rw.pending.len() <= PENDING_MAX);
        }
        out.extend(rw.finish());
        // Every block's text went out, once.
        assert_eq!(read(&out).0, m[..5].repeat(PENDING_MAX + 10));
    }

    /// The index as Python compares it: 1, 1.0 and true are one block; a list is none.
    #[test]
    fn index_equality_as_python() {
        let m = marker("password-like", "3f9a");
        let vault = vault_of(&[(&m, b"v")]);
        let start = br#"{"type":"content_block_start","index":1.0,"content_block":{"type":"server_tool_use"}}"#;
        let d = [
            br#"{"type":"content_block_delta","index":true,"delta":{"type":"input_json_delta","partial_json":"#.as_slice(),
            &jstr(&m),
            b"}}",
        ]
        .concat();
        let s = [
            ev("content_block_start", start),
            ev("content_block_delta", &d),
        ]
        .concat();
        assert_eq!(run(&vault, &s, &[]).1, 1);
        let start =
            br#"{"type":"content_block_start","index":[1],"content_block":{"type":"tool_use"}}"#;
        let d = [
            br#"{"type":"content_block_delta","index":[1],"delta":{"type":"input_json_delta","partial_json":"#.as_slice(),
            &jstr(&m),
            b"}}",
        ]
        .concat();
        let s = [
            ev("content_block_start", start),
            ev("content_block_delta", &d),
        ]
        .concat();
        assert_eq!(run(&vault, &s, &[]), (s.clone(), 0));
    }

    fn doc(m: &[u8]) -> Vec<u8> {
        let s = String::from_utf8(jstr(m)).unwrap();
        format!(
            r#"{{"id":"msg_1","content":[{{"type":"text","text":{s}}},{{"type":"tool_use","id":"t","name":"Bash","input":{{"command":{s},"list":[{s},1],{s}:{s}}}}},{{"type":"server_tool_use","input":{s}}},{{"type":"thinking","thinking":{s}}}],"stop_reason":"tool_use","n":1.50}}"#
        )
        .into_bytes()
    }

    /// `response()`: the tool blocks' input strings are filled (keys never), the text and
    /// thinking blocks are not, and the document is written as `_json_text` writes it.
    #[test]
    fn json_tool_input_is_filled_and_text_is_not() {
        let m = marker("password-like", "3f9a");
        let value = b"v\"\\\n\xc3\xa9".as_slice();
        let vault = vault_of(&[(&m, value)]);
        let (out, n) = fill_json(&vault, &doc(&m)).unwrap();
        assert_eq!(n, 4);
        let (sm, sv) = (
            String::from_utf8(jstr(&m)).unwrap(),
            String::from_utf8(jstr(value)).unwrap(),
        );
        let want = format!(
            r#"{{"id": "msg_1", "content": [{{"type": "text", "text": {sm}}}, {{"type": "tool_use", "id": "t", "name": "Bash", "input": {{"command": {sv}, "list": [{sv}, 1], {sm}: {sv}}}}}, {{"type": "server_tool_use", "input": {sv}}}, {{"type": "thinking", "thinking": {sm}}}], "stop_reason": "tool_use", "n": 1.5}}"#
        );
        assert_eq!(String::from_utf8_lossy(&out), want);
        // Nothing to fill, not a document, no content list: not rewritten.
        assert!(fill_json(&vault_of(&[(b"x", b"y")]), &doc(&m)).is_none());
        for body in [&b""[..], b"not json", b"[1]", br#"{"content":{}}"#] {
            assert!(fill_json(&vault, body).is_none());
        }
    }

    /// Through the content-encoding, as mitmproxy's get_content and set_content: decoded,
    /// filled, encoded again with the same coding; an undecodable body is left as it is.
    #[test]
    fn json_is_filled_through_its_encoding() {
        let m = marker("password-like", "3f9a");
        let vault = vault_of(&[(&m, b"v")]);
        let plain = doc(&m);
        for coding in [
            &b"gzip"[..],
            b"br",
            b"zstd",
            b"deflate",
            b"identity",
            b"gzip, br",
        ] {
            let codings = encoding::Codings::parse(std::str::from_utf8(coding).unwrap()).unwrap();
            let raw = Bytes::from(codings.encode(&plain).unwrap());
            let (body, dropped, n) = rewrite_json(&vault, &raw, Some(coding)).unwrap();
            assert!(!dropped);
            assert_eq!(n, 4);
            let back = codings.decode(&Bytes::from(body), JSON_MAX).unwrap();
            assert_eq!(back, fill_json(&vault, &plain).unwrap().0);
        }
        let b64 = encoding::Codec::Base64.encode(&plain);
        let (body, _, _) = rewrite_json(&vault, &Bytes::from(b64), Some(b"base64")).unwrap();
        assert_eq!(
            encoding::Codec::Base64.decode(&body, JSON_MAX).unwrap(),
            fill_json(&vault, &plain).unwrap().0
        );
        assert!(rewrite_json(&vault, &Bytes::from(plain.clone()), Some(b"gzip")).is_none());
        assert!(rewrite_json(&vault, &Bytes::from(plain.clone()), Some(b"compress")).is_none());
        assert!(rewrite_json(&vault, &Bytes::from(plain.clone()), Some(b"x-unknown")).is_none());
        assert_eq!(
            rewrite_json(&vault, &Bytes::from(plain), None).unwrap().2,
            4
        );
    }

    /// Parity with 0.6.0 (run by hand): `AIDLP_REVEAL_PARITY=<dir>` names a folder whose
    /// `cases.json` lists cases (`kind` "sse" with its `chunks`, or "json" with its `body`,
    /// and the `vault` pairs; every text hex-encoded). Writes `rust-out.json`: per case, the
    /// output (hex, or null when a JSON body is not rewritten) and the markers filled, for a
    /// script to compare with 0.6.0's `RevealStream` and `response()` on the same cases.
    #[test]
    #[ignore = "parity with 0.6.0: run with AIDLP_REVEAL_PARITY=<dir>"]
    fn parity_files() {
        let Some(dir) = std::env::var_os("AIDLP_REVEAL_PARITY") else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        let unhex = |n: &Node| -> Vec<u8> {
            let Node::Str(s) = n else {
                panic!("not a text")
            };
            s.chunks(2)
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect()
        };
        let hex = |b: &[u8]| -> Vec<u8> {
            b.iter()
                .flat_map(|x| format!("{x:02x}").into_bytes())
                .collect()
        };
        let Ok(Node::Array(cases)) = json::parse(&std::fs::read(dir.join("cases.json")).unwrap())
        else {
            panic!("cases.json");
        };
        let mut outs = Vec::new();
        for case in &cases {
            let Node::Object(c) = case else {
                panic!("a case")
            };
            let Some(Node::Array(pairs)) = get(c, b"vault") else {
                panic!("vault")
            };
            let vault: Snapshot = pairs
                .iter()
                .map(|p| match p {
                    Node::Array(mv) => (unhex(&mv[0]), unhex(&mv[1])),
                    _ => panic!("a pair"),
                })
                .collect();
            let (out, n) = if is_str(get(c, b"kind"), b"sse") {
                let Some(Node::Array(chunks)) = get(c, b"chunks") else {
                    panic!("chunks")
                };
                let mut rw = Rewriter::new(Arc::new(vault));
                let mut out = Vec::new();
                for chunk in chunks {
                    out.extend(rw.feed(&unhex(chunk)));
                }
                out.extend(rw.finish());
                (Some(out), rw.revealed())
            } else {
                match fill_json(&vault, &unhex(get(c, b"body").unwrap())) {
                    Some((out, n)) => (Some(out), n),
                    None => (None, 0),
                }
            };
            outs.push(Node::Array(vec![
                out.map_or(Node::Null, |o| Node::Str(hex(&o))),
                Node::Int(n.to_string()),
            ]));
        }
        std::fs::write(dir.join("rust-out.json"), json::write(&Node::Array(outs))).unwrap();
    }
}
