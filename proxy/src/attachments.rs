//! Images, PDFs and files in an inspected request, as 0.6.0's `AttachmentTracker` finds them
//! (core/ai_dlp.py): each is reported once, the first time it is seen, in the request's
//! event. Only a description is kept (kind, media type, size, where it came from, a name or
//! a scheme and host), never the content; what is remembered of an attachment is a 128-bit
//! hash of it.

use aidlp_scan::json::{self, Node};
use aidlp_scan::pyre::Rx;
use aidlp_scan::text::{py_chars, py_len};
use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Mutex, OnceLock};

/// An event field value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Val {
    /// A Python str, in surrogatepass form.
    Str(Vec<u8>),
    Int(u64),
}

/// One attachment's description: the fields of 0.6.0's dict, in its order.
pub(crate) type Attachment = Vec<(&'static str, Val)>;

/// What has been seen, oldest first (`ATTACHMENTS_SEEN_MAX` entries).
pub(crate) struct Tracker {
    seen: Mutex<Seen>,
}

#[derive(Default)]
struct Seen {
    tick: u64,
    at: HashMap<u128, u64>,
    order: BTreeMap<u64, u128>,
}

impl Tracker {
    pub(crate) fn new() -> Tracker {
        Tracker {
            seen: Mutex::new(Seen::default()),
        }
    }

    /// `AttachmentTracker.find(body, content_type)`: the attachments in `body` that were not
    /// seen before. Where 0.6.0 raises (a lone surrogate in a string it encodes) nothing is
    /// reported, as its caller does.
    pub(crate) fn find(&self, body: &[u8], content_type: &[u8]) -> Vec<Attachment> {
        match found(body, content_type) {
            Ok(list) => list
                .into_iter()
                .filter(|(fingerprint, _)| self.new_one(fingerprint))
                .map(|(_, info)| info)
                .collect(),
            Err(()) => Vec::new(),
        }
    }

    /// `_new`: true the first time; a repeat becomes the most recently seen.
    fn new_one(&self, fingerprint: &[u8]) -> bool {
        let key = digest(fingerprint);
        let mut s = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        s.tick += 1;
        let tick = s.tick;
        if let Some(old) = s.at.insert(key, tick) {
            s.order.remove(&old);
            s.order.insert(tick, key);
            return false;
        }
        s.order.insert(tick, key);
        let max = aidlp_scan::pypatterns::ATTACHMENTS_SEEN_MAX as usize;
        while s.at.len() > max {
            let Some((_, oldest)) = s.order.pop_first() else {
                break;
            };
            s.at.remove(&oldest);
        }
        true
    }
}

/// 128 bits of two keyed-by-nothing SipHash runs: the fingerprint is only compared with
/// earlier ones, and no crate is added for it.
fn digest(data: &[u8]) -> u128 {
    let one = |salt: u8| {
        let mut h = DefaultHasher::new();
        salt.hash(&mut h);
        data.hash(&mut h);
        h.finish()
    };
    (u128::from(one(1)) << 64) | u128::from(one(2))
}

type Found = Vec<(Vec<u8>, Attachment)>;

fn found(body: &[u8], content_type: &[u8]) -> Result<Found, ()> {
    let mut out: Found = Vec::new();
    // (content_type or "").split(";")[0].strip().lower()
    let ctype = String::from_utf8_lossy(content_type);
    let ctype = ctype.split(';').next().unwrap_or("").trim().to_lowercase();
    if ctype.starts_with("image/") || ctype == "application/pdf" {
        out.push((
            body.to_vec(),
            vec![
                ("kind", text(kind(&ctype))),
                ("media", text(&ctype)),
                ("bytes", Val::Int(body.len() as u64)),
                ("source", text("upload")),
            ],
        ));
    } else if ctype.starts_with("multipart/") {
        let (part, filename) = patterns();
        for caps in part.captures_iter(body).map_err(|_| ())? {
            let (Some(disposition), Some(media)) = (caps.get(1), caps.get(2)) else {
                continue;
            };
            let (disposition, media) =
                (&body[disposition.0..disposition.1], &body[media.0..media.1]);
            let name = match filename.search_at(disposition, 0).map_err(|_| ())? {
                Some(m) => m.get(1).map_or(&[][..], |s| &disposition[s.0..s.1]),
                None => &[],
            };
            let media_s = String::from_utf8_lossy(media).to_lowercase();
            if media_s.starts_with("text/") || media_s.starts_with("application/json") {
                continue;
            }
            let mut info = vec![
                ("kind", text(kind(&media_s))),
                ("media", text(&media_s)),
                ("bytes", Val::Int(body.len() as u64)),
                ("source", text("upload")),
            ];
            if !name.is_empty() {
                let name = String::from_utf8_lossy(name);
                info.push(("name", Val::Str(truncate(name.as_bytes(), 120))));
            }
            let mut fingerprint = body.to_vec();
            fingerprint.extend_from_slice(media);
            fingerprint.extend_from_slice(name);
            out.push((fingerprint, info));
        }
    } else if let Ok(doc) = json::parse(body) {
        walk(&doc.collapse_dups(), &mut out)?;
    }
    Ok(out)
}

/// 0.6.0's `_MULTIPART_PART` and `_FILENAME`.
fn patterns() -> &'static (Rx, Rx) {
    static RX: OnceLock<(Rx, Rx)> = OnceLock::new();
    RX.get_or_init(|| {
        use aidlp_scan::pypatterns::{_FILENAME, _MULTIPART_PART};
        (
            Rx::pat(&_MULTIPART_PART).expect("_MULTIPART_PART compiles"),
            Rx::pat(&_FILENAME).expect("_FILENAME compiles"),
        )
    })
}

/// `_kind(media)`.
fn kind(media: &str) -> &'static str {
    let media = media.to_lowercase();
    if media.starts_with("image/") {
        "image"
    } else if media == "application/pdf" {
        "pdf"
    } else {
        "file"
    }
}

fn text(s: &str) -> Val {
    Val::Str(s.as_bytes().to_vec())
}

/// The first `n` characters of `s` (`s[:n]`).
pub(crate) fn truncate(s: &[u8], n: usize) -> Vec<u8> {
    match py_chars(s).nth(n) {
        Some((end, _)) => s[..end].to_vec(),
        None => s.to_vec(),
    }
}

fn get<'a>(pairs: &'a [(Vec<u8>, Node)], key: &str) -> Option<&'a Node> {
    pairs
        .iter()
        .find(|(k, _)| k == key.as_bytes())
        .map(|(_, v)| v)
}

fn is_str(node: Option<&Node>, value: &str) -> bool {
    matches!(node, Some(Node::Str(s)) if s == value.as_bytes())
}

/// Python truthiness of a parsed value (`None` for a missing key is falsy).
fn truthy(node: Option<&Node>) -> bool {
    match node {
        None | Some(Node::Null) => false,
        Some(Node::Bool(b)) => *b,
        Some(Node::Int(i)) => i != "0",
        Some(Node::Float(f)) => *f != 0.0,
        Some(Node::Str(s)) => !s.is_empty(),
        Some(Node::Array(a)) => !a.is_empty(),
        Some(Node::Object(o)) => !o.is_empty(),
    }
}

/// `str(value)`, for what a JSON document holds. A string is itself; the other scalars
/// print as Python prints them. A list or dict prints as its JSON text here, where Python
/// prints its repr (only the spelling of a media type or source name that is not a string).
fn py_str(node: &Node) -> Vec<u8> {
    match node {
        Node::Null => b"None".to_vec(),
        Node::Bool(true) => b"True".to_vec(),
        Node::Bool(false) => b"False".to_vec(),
        Node::Int(i) => i.as_bytes().to_vec(),
        Node::Float(f) => json::py_float_repr(*f).into_bytes(),
        Node::Str(s) => s.clone(),
        other => json::write(other),
    }
}

/// `value.encode()`: UTF-8; a lone surrogate raises in Python.
fn encode(s: &[u8]) -> Result<Vec<u8>, ()> {
    match std::str::from_utf8(s) {
        Ok(_) => Ok(s.to_vec()),
        Err(_) => Err(()),
    }
}

/// `len(data) * 3 // 4`.
fn base64_len(data: &[u8]) -> u64 {
    (py_len(data) * 3 / 4) as u64
}

/// `_walk`.
fn walk(obj: &Node, out: &mut Found) -> Result<(), ()> {
    let pairs = match obj {
        Node::Array(items) => {
            for item in items {
                walk(item, out)?;
            }
            return Ok(());
        }
        Node::Object(pairs) => pairs,
        _ => return Ok(()),
    };
    let ty = get(pairs, "type");
    if let (true, Some(Node::Object(source))) = (
        is_str(ty, "image") || is_str(ty, "document"),
        get(pairs, "source"),
    ) {
        let is_image = is_str(ty, "image");
        let stype = get(source, "type");
        let media = match get(source, "media_type") {
            m if truthy(m) => py_str(m.expect("truthy")),
            _ if is_image => b"image/*".to_vec(),
            _ => b"application/pdf".to_vec(),
        };
        let media_text = String::from_utf8_lossy(&media).into_owned();
        let k = if !is_image || media_text.starts_with("image/") {
            kind(&media_text)
        } else {
            "image"
        };
        let mut info: Attachment = vec![
            ("kind", text(k)),
            ("media", Val::Str(truncate(&media, 80))),
            (
                "source",
                Val::Str(truncate(&stype.map_or(b"None".to_vec(), py_str), 20)),
            ),
        ];
        let data = match get(source, "data") {
            Some(Node::Str(d)) => Some(d),
            _ => None,
        };
        let fingerprint = match (data, stype) {
            (Some(d), s) if is_str(s, "base64") => {
                info.push(("bytes", Val::Int(base64_len(d))));
                encode(d)?
            }
            (Some(d), s) if is_str(s, "text") => {
                let d = encode(d)?;
                set(&mut info, "kind", text("document"));
                info.push(("bytes", Val::Int(d.len() as u64)));
                d
            }
            _ => {
                let url = get(source, "url");
                let reference = if truthy(url) {
                    py_str(url.expect("truthy"))
                } else if truthy(get(source, "file_id")) {
                    py_str(get(source, "file_id").expect("truthy"))
                } else {
                    let mut dump = json::write(&sorted(&Node::Object(source.clone())));
                    dump.truncate(2000);
                    dump
                };
                if truthy(url) {
                    // Scheme and host only: signed URLs carry access tokens in the path/query.
                    let url = py_str(url.expect("truthy"));
                    let (scheme, host) = scheme_and_host(&String::from_utf8_lossy(&url));
                    let shown = format!("{scheme}://{host}");
                    info.push(("url", Val::Str(truncate(shown.as_bytes(), 120))));
                }
                reference
            }
        };
        if let Some(Node::Str(title)) = get(pairs, "title") {
            info.push(("name", Val::Str(truncate(title, 120))));
        }
        out.push((fingerprint, info));
        return Ok(());
    }
    if is_str(ty, "base64")
        && let Some(Node::Str(data)) = get(pairs, "data")
    {
        let media = match get(pairs, "media_type") {
            m if truthy(m) => py_str(m.expect("truthy")),
            _ => b"application/octet-stream".to_vec(),
        };
        let media = truncate(&media, 80);
        let media_text = String::from_utf8_lossy(&media).into_owned();
        out.push((
            encode(data)?,
            vec![
                ("kind", text(kind(&media_text))),
                ("media", Val::Str(media)),
                ("bytes", Val::Int(base64_len(data))),
                ("source", text("base64")),
            ],
        ));
        return Ok(());
    }
    for (_, value) in pairs {
        walk(value, out)?;
    }
    Ok(())
}

/// Replaces the value of a field that is there already (a Python dict keeps its position).
fn set(info: &mut Attachment, key: &str, value: Val) {
    if let Some(slot) = info.iter_mut().find(|(k, _)| *k == key) {
        slot.1 = value;
    }
}

/// The same document with every object's keys in order (`json.dumps(sort_keys=True)`).
fn sorted(node: &Node) -> Node {
    match node {
        Node::Array(a) => Node::Array(a.iter().map(sorted).collect()),
        Node::Object(o) => {
            let mut pairs: Vec<_> = o.iter().map(|(k, v)| (k.clone(), sorted(v))).collect();
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            Node::Object(pairs)
        }
        other => other.clone(),
    }
}

/// `urlsplit(url)`'s scheme and `.hostname or ""`: the scheme is what is before the first
/// colon when that is a scheme name; the host is the netloc without userinfo and port,
/// lowercased.
fn scheme_and_host(url: &str) -> (String, String) {
    let url = url.trim_start_matches(|c: char| c <= ' ');
    let scheme = match url.split_once(':') {
        Some((s, _))
            if s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) =>
        {
            s.to_lowercase()
        }
        _ => String::new(),
    };
    let rest = &url[if scheme.is_empty() {
        0
    } else {
        scheme.len() + 1
    }..];
    let host = match rest.strip_prefix("//") {
        Some(after) => {
            let netloc = after.split(['/', '?', '#']).next().unwrap_or("");
            let hostport = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
            let host = match hostport.strip_prefix('[') {
                Some(v6) => v6.split(']').next().unwrap_or(""),
                None => hostport.split(':').next().unwrap_or(""),
            };
            host.to_lowercase()
        }
        None => String::new(),
    };
    (scheme, host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &Val) -> String {
        match v {
            Val::Str(b) => String::from_utf8_lossy(b).into_owned(),
            Val::Int(i) => i.to_string(),
        }
    }

    fn fields(a: &Attachment) -> Vec<(String, String)> {
        a.iter().map(|(k, v)| (k.to_string(), s(v))).collect()
    }

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn an_image_body_is_one_upload_reported_once() {
        let t = Tracker::new();
        let first = t.find(b"\x89PNGxx", b"Image/PNG; q=1");
        assert_eq!(
            fields(&first[0]),
            pairs(&[
                ("kind", "image"),
                ("media", "image/png"),
                ("bytes", "6"),
                ("source", "upload")
            ])
        );
        assert!(t.find(b"\x89PNGxx", b"image/png").is_empty(), "seen before");
        assert_eq!(t.find(b"\x89PNGyy", b"image/png").len(), 1);
    }

    #[test]
    fn json_base64_image_and_document_blocks() {
        let t = Tracker::new();
        let body = br#"{"messages":[{"content":[
            {"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"AAAAAAAA"}},
            {"type":"document","source":{"type":"url","url":"https://Files.Example.com:8443/a?sig=x"},"title":"T"}]}]}"#;
        let got = t.find(body, b"application/json");
        assert_eq!(got.len(), 2);
        assert_eq!(
            fields(&got[0]),
            pairs(&[
                ("kind", "image"),
                ("media", "image/jpeg"),
                ("source", "base64"),
                ("bytes", "6")
            ])
        );
        assert_eq!(
            fields(&got[1]),
            pairs(&[
                ("kind", "pdf"),
                ("media", "application/pdf"),
                ("source", "url"),
                ("url", "https://files.example.com"),
                ("name", "T")
            ])
        );
        assert!(t.find(body, b"application/json").is_empty());
    }

    #[test]
    fn multipart_parts_that_are_not_text_or_json() {
        let t = Tracker::new();
        let body = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.pdf\"\r\n\
                     Content-Type: application/pdf\r\n\r\n%PDF\r\n--b\r\nContent-Disposition: \
                     form-data; name=\"t\"\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--\r\n";
        let got = t.find(body, b"multipart/form-data; boundary=b");
        assert_eq!(got.len(), 1);
        assert_eq!(
            fields(&got[0]),
            pairs(&[
                ("kind", "pdf"),
                ("media", "application/pdf"),
                ("bytes", &body.len().to_string()),
                ("source", "upload"),
                ("name", "a.pdf")
            ])
        );
    }

    #[test]
    fn plain_text_has_none() {
        let t = Tracker::new();
        assert!(t.find(b"hello", b"text/plain").is_empty());
        assert!(t.find(br#"{"a":1}"#, b"application/json").is_empty());
    }
}
