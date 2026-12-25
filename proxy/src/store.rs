//! The request store: a redacted copy of each request of the installer's account, for the
//! bar widget's detail view. 0.6.0's `store_request`, `safe_headers` and `displayable_body`
//! (core/ai_dlp.py), byte for byte; 0.6.x reads every file written here.
//!
//! - **Who.** Only requests of `AI_DLP_REQUESTS_UID`, and only while `AI_DLP_KEEP_REQUESTS`
//!   is above 0 ([`crate::account::Accounts::may_store`], 0.6.0's `_may_store`); the caller
//!   asks, this module stores what it is given. Nothing is stored for another or an
//!   unidentified account.
//! - **Where.** `AI_DLP_REQUESTS_DIR`, default `<log dir>/requests`. The folder is made with
//!   mode 0750 (the umask applies) when missing; its parent is not made. A file is
//!   `<id>.json`, mode 0640, where the id is `<milliseconds>-<8 hex digits>`: the time is
//!   strictly increasing, so sorting the names gives the oldest first. It is written as
//!   `.<id>.tmp` (O_EXCL, O_NOFOLLOW) and renamed, so a reader never sees half a file. After
//!   each store the oldest `*.json` beyond KEEP_REQUESTS are removed.
//! - **What.** One JSON object, `_json_text(record)` (`", "` and `": "`, characters as they
//!   are unless one is a lone surrogate): `id`, `method` (10 characters), `host` (253),
//!   `path` (without its query, 2000), `headers` (`[name, value]` pairs: the value only for
//!   the known-harmless headers, [`safe_headers`], else `[hidden]`; name 100 and value 2000
//!   characters), `body` (the redacted body as text, [`displayable_body`]: JSON laid out
//!   with 2 spaces, long base64 strings replaced by their size; at most REQUEST_MAX_BYTES),
//!   `truncated` and `redactions` (`rule`, `marker`, `fp` of each finding but the listed
//!   values, at most 200: lets the widget mark a value as not secret).
//! - **Bounds.** The body is cut at REQUEST_MAX_BYTES, headers at their per-field cut, and
//!   only KEEP_REQUESTS files stay (or the option `keep-requests`), of
//!   ALL_MAX_BYTES together. All of it runs on the blocking thread of the scan, never
//!   on the runtime.
//!
//! Differences from 0.6.0, listed in tests/e2e/README.md: a header's name is as hyper holds
//! it (lower case), the HTTP/2 `host` header is the request's authority, a JSON body nested
//! deeper than the parser's limit is not stored (0.6.0 hits Python's recursion limit
//! somewhere deeper), a copy's temporary file is removed when its write fails, and a
//! retention pass that cannot remove an old copy still returns the new copy's id.

use crate::attachments::truncate;
use crate::log;
use aidlp_scan::extract::{is_base64, py_lower};
use aidlp_scan::json::{self, Node};
use aidlp_scan::marker::{MarkerKey, fingerprint};
use aidlp_scan::pypatterns as pp;
use aidlp_scan::text::py_len;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// The longest body kept in a copy: the largest request the AI services take. (0.6.0 cut at
/// 1,000,000 bytes, and a long conversation's newest message is at its end.)
const REQUEST_MAX_BYTES: usize = 32 << 20;

/// The most that all copies take on the disk; the oldest go first.
const ALL_MAX_BYTES: u64 = 512 << 20;

/// The most copies `keep-requests` may ask for.
pub(crate) const KEEP_MAX: usize = 10 * 100;

/// A string longer than this that is base64 is shown as its size.
const BASE64_SHOWN: usize = 1000;

/// What a stored copy needs of a request and of its scan.
pub(crate) struct Copy<'a> {
    pub method: &'a str,
    pub host: &'a str,
    /// The path, without its query.
    pub path: &'a str,
    /// The request's headers as they left (name, value), in order.
    pub headers: &'a [(Vec<u8>, Vec<u8>)],
    /// The content-type, in surrogatepass form.
    pub content_type: &'a [u8],
    /// The body that left, decoded and redacted.
    pub body: &'a [u8],
    /// (rule, value) of what the request held (`found`).
    pub found: &'a [(String, Vec<u8>)],
    /// The listed values, redacted from header values too.
    pub known: &'a [Vec<u8>],
}

/// The folder of stored copies and the loose-hits log (`REQUESTS_DIR`).
pub(crate) struct Requests {
    dir: PathBuf,
    /// `AI_DLP_KEEP_REQUESTS`, unless the option `keep-requests` says otherwise.
    default_keep: usize,
    keep: AtomicUsize,
    /// Whether the last removal of everything failed.
    failing: AtomicBool,
    key: MarkerKey,
    /// `_last_request_ms`, and the lock that makes a store one step: ids stay in order and
    /// the retention pass never races another store's.
    state: Mutex<u128>,
}

impl Requests {
    pub(crate) fn new(dir: PathBuf, keep: u64, key: MarkerKey) -> Requests {
        let keep = usize::try_from(keep).unwrap_or(usize::MAX);
        Requests {
            dir,
            default_keep: keep,
            keep: AtomicUsize::new(keep),
            failing: AtomicBool::new(false),
            key,
            state: Mutex::new(0),
        }
    }

    /// Takes over the option `keep-requests`, as it is now (None: not set). At 0 everything in
    /// the folder goes, and each call sees to it again: at every request, and every few seconds
    /// (crate::memory), so that nobody has to wait for a request or a failure to pass.
    pub(crate) fn set_keep(&self, option: Option<&str>) {
        let asked = option
            .and_then(|n| n.parse().ok())
            .filter(|n| *n <= KEEP_MAX);
        let keep = asked.unwrap_or(self.default_keep);
        self.keep.store(keep, Ordering::SeqCst);
        // Asked for, not just a proxy that was started without copies.
        if asked == Some(0) {
            let _state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.remove_all();
        }
    }

    /// Whether nothing of a request may be written.
    pub(crate) fn is_off(&self) -> bool {
        self.keep.load(Ordering::SeqCst) == 0
    }

    /// The copies, those half written, and the loose-pattern log.
    fn remove_all(&self) {
        let failed = match std::fs::read_dir(&self.dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => Some(e),
            Ok(entries) => entries
                .filter_map(|entry| entry.ok())
                .filter(|entry| {
                    let name = entry.file_name();
                    let name = name.as_encoded_bytes();
                    let half = name.starts_with(b".") && name.ends_with(b".tmp");
                    half || name.ends_with(b".json") || name.starts_with(b"loose.jsonl")
                })
                .filter_map(|entry| std::fs::remove_file(entry.path()).err())
                .find(|e| e.kind() != std::io::ErrorKind::NotFound),
        };
        // Said once, not every few seconds.
        if !self.failing.swap(failed.is_some(), Ordering::Relaxed)
            && let Some(e) = failed
        {
            log::line(format_args!(
                "ai-dlp: could not remove the stored requests, trying again: {e}"
            ));
        }
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn key(&self) -> &MarkerKey {
        &self.key
    }

    /// Stores one copy; its id, or None when copies are off or it could not be written
    /// (logged). Blocking: the caller is on the scan's thread.
    pub(crate) fn store(&self, copy: &Copy) -> Option<String> {
        if self.is_off() {
            return None;
        }
        let (text, truncated) = match displayable_body(copy.body, copy.content_type) {
            Ok(shown) => shown,
            Err(why) => {
                log::line(format_args!(
                    "ai-dlp: could not store request details: {why}"
                ));
                return None;
            }
        };
        let redactions = Node::Array(
            copy.found
                .iter()
                .filter(|(rule, _)| rule != "known-secret")
                .take(200)
                .map(|(rule, value)| {
                    Node::Object(vec![
                        (b"rule".to_vec(), Node::Str(rule.as_bytes().to_vec())),
                        (
                            b"marker".to_vec(),
                            Node::Str(self.key.placeholder(rule, Some(value))),
                        ),
                        (
                            b"fp".to_vec(),
                            Node::Str(fingerprint(&self.key.key, value).into_bytes()),
                        ),
                    ])
                })
                .collect(),
        );
        let headers = safe_headers(copy.headers, copy.known);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Turned off meanwhile, and what was there is gone.
        if self.is_off() {
            return None;
        }
        // Ids start with a strictly increasing millisecond time, so sorting them by name
        // orders them oldest first even when several arrive in the same millisecond.
        *state = now_ms().max(*state + 1);
        let id = format!("{}-{}", *state, random_hex());
        let record = Node::Object(vec![
            (b"id".to_vec(), Node::Str(id.clone().into_bytes())),
            (
                b"method".to_vec(),
                Node::Str(truncate(copy.method.as_bytes(), 10)),
            ),
            (
                b"host".to_vec(),
                Node::Str(truncate(copy.host.as_bytes(), 253)),
            ),
            (
                b"path".to_vec(),
                Node::Str(truncate(
                    copy.path.split('?').next().unwrap_or("").as_bytes(),
                    2000,
                )),
            ),
            (b"headers".to_vec(), headers),
            (b"body".to_vec(), Node::Str(text)),
            (b"truncated".to_vec(), Node::Bool(truncated)),
            (b"redactions".to_vec(), redactions),
        ]);
        match self.write(&id, &json::text(&record)) {
            Ok(()) => Some(id),
            Err(e) => {
                log::line(format_args!("ai-dlp: could not store request details: {e}"));
                None
            }
        }
    }

    /// The copy as `<id>.json`, atomically, then the retention pass.
    fn write(&self, id: &str, data: &[u8]) -> std::io::Result<()> {
        make_dir(&self.dir)?;
        let tmp = self.dir.join(format!(".{id}.tmp"));
        let file = self.dir.join(format!("{id}.json"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        let written = crate::sys::private(&mut options, 0o640)
            .open(&tmp)
            .and_then(|mut f| f.write_all(data))
            .and_then(|()| std::fs::rename(&tmp, &file));
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        self.remove_old();
        Ok(())
    }

    /// The retention pass: the oldest copies past the number and the size kept go.
    fn remove_old(&self) {
        // `*.json`, oldest first: the names start with the time.
        let mut stored: Vec<std::ffi::OsString> = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries
                .filter_map(|e| e.ok())
                .map(|e| e.file_name())
                .filter(|n| n.as_encoded_bytes().ends_with(b".json"))
                .collect(),
            Err(e) => {
                log::line(format_args!(
                    "ai-dlp: could not list the stored requests: {e}"
                ));
                return;
            }
        };
        stored.sort_by(|a, b| a.as_encoded_bytes().cmp(b.as_encoded_bytes()));
        let mut excess = stored
            .len()
            .saturating_sub(self.keep.load(Ordering::Relaxed));
        // The newest stays, whatever its size.
        let mut room = ALL_MAX_BYTES;
        for (n, name) in stored.iter().enumerate().skip(excess).rev() {
            let size = std::fs::metadata(self.dir.join(name)).map_or(0, |m| m.len());
            if size > room && n + 1 < stored.len() {
                excess = n + 1;
                break;
            }
            room = room.saturating_sub(size);
        }
        for old in &stored[..excess] {
            match std::fs::remove_file(self.dir.join(old)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    log::line(format_args!(
                        "ai-dlp: could not remove an old stored request: {e}"
                    ));
                }
                _ => {}
            }
        }
    }
}

/// `REQUESTS_DIR.mkdir(mode=0o750, exist_ok=True)`: not its parents; an existing folder is
/// fine.
pub(crate) fn make_dir(dir: &Path) -> std::io::Result<()> {
    match crate::sys::make_dir(dir, 0o750) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        other => other,
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

/// `os.urandom(4).hex()`.
fn random_hex() -> String {
    let mut bytes = [0u8; 4];
    if !crate::sys::random(&mut bytes) {
        // No entropy source (a sandbox without it): the clock's low bits and the
        // address of a local make ids that still differ between requests.
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        bytes = (t ^ (std::ptr::addr_of!(bytes) as usize as u32)).to_le_bytes();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `safe_headers(fields, known)`: the header values fit to store. A name in `_SAFE_HEADERS`
/// (or starting `x-stainless-`) keeps its value, with each listed value in it replaced by
/// `[REDACTED:known-secret]`; any other header's value is `[hidden]`. Bytes read as Latin-1,
/// as 0.6.0 reads them; name cut at 100 characters, value at 2000.
pub(crate) fn safe_headers(fields: &[(Vec<u8>, Vec<u8>)], known: &[Vec<u8>]) -> Node {
    let mut out = Vec::with_capacity(fields.len());
    for (name, value) in fields {
        let name = latin1(name);
        let lower = py_lower(&name);
        let value = if !pp::_SAFE_HEADERS.iter().any(|h| h.as_bytes() == lower)
            && !lower.starts_with(b"x-stainless-")
        {
            b"[hidden]".to_vec()
        } else {
            let mut value = latin1(value);
            for secret in known {
                if aidlp_scan::present::contains_secret(&value, secret).unwrap_or(false) {
                    value = replace_all(&value, secret, b"[REDACTED:known-secret]");
                }
            }
            value
        };
        out.push(Node::Array(vec![
            Node::Str(truncate(&name, 100)),
            Node::Str(truncate(&value, 2000)),
        ]));
    }
    Node::Array(out)
}

/// The bytes as the Latin-1 text Python decodes them to, in UTF-8.
fn latin1(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|&b| b as char)
        .collect::<String>()
        .into_bytes()
}

/// `text.replace(old, new)`: every non-overlapping occurrence, from the left.
fn replace_all(text: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    if old.is_empty() {
        return text.to_vec();
    }
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i..].starts_with(old) {
            out.extend_from_slice(new);
            i += old.len();
        } else {
            out.push(text[i]);
            i += 1;
        }
    }
    out
}

/// `_compact(obj)`: long base64 strings (images, PDFs) as a short description.
fn compact(node: Node) -> Node {
    match node {
        Node::Object(pairs) => {
            Node::Object(pairs.into_iter().map(|(k, v)| (k, compact(v))).collect())
        }
        Node::Array(items) => Node::Array(items.into_iter().map(compact).collect()),
        Node::Str(s) if py_len(&s) > BASE64_SHOWN && is_base64(&s).unwrap_or(false) => {
            Node::Str(format!("[base64 data, {} KB]", py_len(&s) * 3 / 4 / 1024).into_bytes())
        }
        other => other,
    }
}

/// `displayable_body(body, content_type)`: (text, truncated). JSON is laid out with 2
/// spaces and its long base64 strings shortened; any other text as it is; a body that is not
/// UTF-8 is described. Cut at REQUEST_MAX_BYTES (at a character). Err: JSON nested deeper
/// than the parser reads.
pub(crate) fn displayable_body(
    body: &[u8],
    content_type: &[u8],
) -> Result<(Vec<u8>, bool), String> {
    let text = match json::parse(body) {
        Ok(doc) => json::text_indent(&compact(doc.collapse_dups()), 2),
        Err(json::JsonError::TooDeep) => return Err("the body is nested too deeply".into()),
        Err(json::JsonError::NotJson) => match std::str::from_utf8(body) {
            Ok(_) => body.to_vec(),
            Err(_) => {
                let shown = match content_type.is_empty() {
                    true => b"unknown type".to_vec(),
                    false => content_type.to_vec(),
                };
                let mut note = format!("[binary body, {} bytes, ", body.len()).into_bytes();
                note.extend_from_slice(&shown);
                note.push(b']');
                return Ok((note, false));
            }
        },
    };
    if text.len() > REQUEST_MAX_BYTES {
        // `.decode("utf-8", "ignore")` of the cut: the half character at its end goes.
        let cut = &text[..REQUEST_MAX_BYTES];
        let valid = match std::str::from_utf8(cut) {
            Ok(_) => cut.len(),
            Err(e) => e.valid_up_to(),
        };
        return Ok((cut[..valid].to_vec(), true));
    }
    Ok((text, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(pairs: &[(&str, &[u8])]) -> Vec<(Vec<u8>, Vec<u8>)> {
        pairs
            .iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.to_vec()))
            .collect()
    }

    fn show(node: &Node) -> String {
        String::from_utf8(json::text(node)).unwrap()
    }

    #[test]
    fn headers_keep_only_the_known_harmless_values() {
        let headers = fields(&[
            ("Authorization", b"Bearer abc"),
            ("COOKIE", b"a=b"),
            ("User-Agent", b"curl/8"),
            ("x-stainless-lang", b"js"),
            ("X-Stainless-Os", b"Linux"),
            ("accept", b"caf\xe9"),
            ("x-api-key", b"k"),
        ]);
        // 0.6.0: [["Authorization", "[hidden]"], ["COOKIE", "[hidden]"], ...] with the value
        // of `accept` read as Latin-1 (U+00E9) and written as it is.
        assert_eq!(
            show(&safe_headers(&headers, &[])),
            "[[\"Authorization\", \"[hidden]\"], [\"COOKIE\", \"[hidden]\"], \
             [\"User-Agent\", \"curl/8\"], [\"x-stainless-lang\", \"js\"], \
             [\"X-Stainless-Os\", \"Linux\"], [\"accept\", \"caf\u{e9}\"], \
             [\"x-api-key\", \"[hidden]\"]]"
        );
    }

    #[test]
    fn listed_values_and_long_fields_in_a_kept_header() {
        let long = "y".repeat(2100);
        let headers = fields(&[
            ("user-agent", b"agent hunter2hunter2 and hunter2hunter2"),
            ("accept", long.as_bytes()),
            (&"n".repeat(150), b"x"),
        ]);
        let known = vec![b"hunter2hunter2".to_vec()];
        let shown = show(&safe_headers(&headers, &known));
        assert!(shown.starts_with(
            "[[\"user-agent\", \"agent [REDACTED:known-secret] and [REDACTED:known-secret]\"], [\"accept\", \"yyy"
        ));
        assert!(shown.contains(&format!(
            "\"{}\"], [\"{}\", \"[hidden]\"]]",
            "y".repeat(2000),
            "n".repeat(100)
        )));
        // A short listed value is a word: found as a word only, but replaced wherever it is.
        let headers = fields(&[("accept", b"abc abcd")]);
        let known = vec![b"abc".to_vec()];
        assert_eq!(
            show(&safe_headers(&headers, &known)),
            "[[\"accept\", \"[REDACTED:known-secret] [REDACTED:known-secret]d\"]]"
        );
    }

    #[test]
    fn a_json_body_is_laid_out_and_long_base64_is_shortened() {
        let b64 = "QUJD".repeat(300); // 1200 characters, base64
        let body = format!(
            "{{\"a\": [1, 2.50, {{\"k\": \"v\"}}], \"img\": \"{b64}\", \"short\": \"QUJD\", \"dup\": 1, \"dup\": 2, \"e\": [], \"f\": {{}}, \"u\": \"\\u00e9\\ud800\"}}"
        );
        let (text, truncated) = displayable_body(body.as_bytes(), b"application/json").unwrap();
        assert!(!truncated);
        // CPython: json.dumps(_compact(json.loads(body)), ensure_ascii=True, indent=2) (the
        // lone surrogate forces ASCII), "[base64 data, 0 KB]" being 900 bytes // 1024.
        assert_eq!(
            String::from_utf8(text).unwrap(),
            "{\n  \"a\": [\n    1,\n    2.5,\n    {\n      \"k\": \"v\"\n    }\n  ],\n  \
             \"img\": \"[base64 data, 0 KB]\",\n  \"short\": \"QUJD\",\n  \"dup\": 2,\n  \
             \"e\": [],\n  \"f\": {},\n  \"u\": \"\\u00e9\\ud800\"\n}"
        );
    }

    #[test]
    fn other_bodies_are_shown_as_they_are_or_described() {
        let shown = |body: &[u8], ctype: &[u8]| {
            let (t, c) = displayable_body(body, ctype).unwrap();
            (String::from_utf8(t).unwrap(), c)
        };
        assert_eq!(
            shown(b"plain \xc3\xa9 text", b"text/plain"),
            ("plain \u{e9} text".into(), false)
        );
        assert_eq!(
            shown(b"\xff\xfe\x00", b"image/png"),
            ("[binary body, 3 bytes, image/png]".into(), false)
        );
        assert_eq!(
            shown(b"\xff", b""),
            ("[binary body, 1 bytes, unknown type]".into(), false)
        );
        assert_eq!(shown(b"", b""), ("".into(), false));
        assert!(displayable_body(&vec![b'['; 1000], b"").is_err());
    }

    #[test]
    fn a_long_body_is_cut_at_a_character() {
        let body = "\u{e9}".repeat(REQUEST_MAX_BYTES); // 2 bytes each
        let (text, truncated) = displayable_body(body.as_bytes(), b"text/plain").unwrap();
        assert!(truncated);
        assert_eq!(text.len(), REQUEST_MAX_BYTES);
        let odd = format!("a{}", "\u{e9}".repeat(REQUEST_MAX_BYTES));
        let (text, _) = displayable_body(odd.as_bytes(), b"text/plain").unwrap();
        // 1 + 2n bytes cut at REQUEST_MAX_BYTES (even): the half character at the end goes.
        assert_eq!(text.len(), REQUEST_MAX_BYTES - 1);
        let exact = "x".repeat(REQUEST_MAX_BYTES);
        assert!(!displayable_body(exact.as_bytes(), b"").unwrap().1);
    }

    fn dir(name: &str) -> crate::test_support::Scratch {
        crate::test_support::Scratch::new(&format!("aidlp-store-{name}"))
    }

    fn requests(dir: &Path, keep: u64) -> Requests {
        Requests::new(
            dir.join("requests"),
            keep,
            MarkerKey {
                key: vec![7; 32],
                ids: true,
            },
        )
    }

    fn copy<'a>(headers: &'a [(Vec<u8>, Vec<u8>)], found: &'a [(String, Vec<u8>)]) -> Copy<'a> {
        Copy {
            method: "POST",
            host: "api.example.com",
            path: "/v1/x?key=1",
            headers,
            content_type: b"application/json",
            body: b"{\"a\": 1}",
            found,
            known: &[],
        }
    }

    #[test]
    fn a_copy_is_written_atomically_and_only_keep_remain() {
        let base = dir("keep");
        let store = requests(&base, 3);
        let headers = fields(&[("x-app", b"cli")]);
        let found = vec![
            ("aws-access-token".to_string(), b"VALUE1".to_vec()),
            ("known-secret".to_string(), b"VALUE2".to_vec()),
        ];
        let mut ids = Vec::new();
        for _ in 0..5 {
            ids.push(store.store(&copy(&headers, &found)).expect("stored"));
        }
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted, ids, "strictly increasing, so sorted by name");
        let dir = base.join("requests");
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        let want: Vec<String> = ids[2..].iter().map(|id| format!("{id}.json")).collect();
        assert_eq!(names, want);
        let mode = crate::test_support::mode_or;
        assert_eq!(mode(&dir, 0o750) & !0o750, 0);
        assert_eq!(mode(&dir.join(&names[0]), 0o640) & !0o640, 0);
        let text = std::fs::read_to_string(dir.join(&names[2])).unwrap();
        let key = &store.key;
        let marker =
            String::from_utf8(key.placeholder("aws-access-token", Some(b"VALUE1"))).unwrap();
        let fp = fingerprint(&key.key, b"VALUE1");
        assert_eq!(
            text,
            format!(
                "{{\"id\": \"{}\", \"method\": \"POST\", \"host\": \"api.example.com\", \
                 \"path\": \"/v1/x\", \"headers\": [[\"x-app\", \"cli\"]], \
                 \"body\": \"{{\\n  \\\"a\\\": 1\\n}}\", \"truncated\": false, \
                 \"redactions\": [{{\"rule\": \"aws-access-token\", \"marker\": \"{marker}\", \"fp\": \"{fp}\"}}]}}",
                ids[4]
            )
        );
    }

    /// The option `keep-requests` counts from the next request on; 0 takes away what is there.
    #[test]
    fn the_option_says_how_many_remain() {
        let base = dir("option");
        let store = requests(&base, 3);
        let count = || {
            let all = std::fs::read_dir(base.join("requests"));
            all.unwrap().count()
        };
        let add = |option: Option<&str>| {
            store.set_keep(option);
            store.store(&copy(&[], &[])).is_some()
        };
        for _ in 0..6 {
            assert!(add(Some("5")));
        }
        assert_eq!(count(), 5);
        assert!(add(None) && count() == 3);
        assert!(add(Some("9999")) && count() == 3, "not a number it takes");
        // The side log and a copy half written go with them, each time it is looked at.
        for _ in 0..2 {
            for file in ["loose.jsonl", "loose.jsonl.1", ".1-a.tmp"] {
                std::fs::write(base.join("requests").join(file), "x").unwrap();
            }
            store.set_keep(Some("0"));
            assert!(store.is_off() && count() == 0);
        }
        assert!(!add(Some("0")) && count() == 0);
        assert!(add(Some("1")) && count() == 1);
    }

    #[test]
    fn nothing_is_written_when_copies_are_off_or_the_parent_is_missing() {
        let base = dir("off");
        let store = requests(&base, 0);
        assert!(store.store(&copy(&[], &[])).is_none());
        assert!(!base.join("requests").exists());
        // The folder's parent is not made (as `mkdir` without parents).
        let store = Requests::new(
            base.join("no/such/requests"),
            5,
            MarkerKey {
                key: vec![7; 32],
                ids: true,
            },
        );
        assert!(store.store(&copy(&[], &[])).is_none());
        assert!(!base.join("no").exists());
    }
}
