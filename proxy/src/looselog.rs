//! The loose-hits log: what only the loose patterns found, for tuning them later (false
//! positives, misses). 0.6.0's `loose_log_lines` and `write_loose_log` (core/ai_dlp.py),
//! byte for byte.
//!
//! - **Where.** `loose.jsonl` in the stored requests' folder (`AI_DLP_REQUESTS_DIR`), so it
//!   is readable by the same account only: mode 0640 and the folder's 0750, the installer's
//!   account through the folder's ACL. It is written only for a request that is stored
//!   (the installer's account, KEEP_REQUESTS above 0), after the copy so its `request_id`
//!   is the copy's id.
//! - **What.** One line per value the loose patterns found (and no rule or list named),
//!   `_json_text(line) + "\n"`: `time` (milliseconds), `host` (253 characters), `path` (no
//!   query, 200), `request_id` (the copy's id, or null), `rule`, `hint` (80), `marker` (what
//!   the value became), `fp` (its keyed fingerprint, as allow.txt holds), `shape` (length,
//!   upper, lower, digits, other, entropy to 2 places) and the text `before` and `after` the
//!   marker as it was sent (already redacted; LOOSE_CONTEXT = 80 characters each, white
//!   space collapsed). Never the value.
//! - **Bounds.** Past LOOSE_LOG_MAX_BYTES the file becomes `loose.jsonl.1` (an older one is
//!   replaced) and a new one starts, as 0.6.0. 0.6.0 writes every hit of a request; here at
//!   most [`LINES_MAX`] lines per request, so one request cannot write more than a few
//!   megabytes. The marker's place in the text is found in one pass over the texts.

use crate::attachments::truncate;
use crate::log;
use crate::store::{Requests, make_dir};
use aidlp_scan::extract::py_prefix;
use aidlp_scan::json::{self, Node};
use aidlp_scan::marker::fingerprint;
use aidlp_scan::pypatterns as pp;
use aidlp_scan::rules::loose::{audit_texts, entropy};
use aidlp_scan::text::{PyChar, py_chars};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// The most lines one request adds (0.6.0: no limit).
pub(crate) const LINES_MAX: usize = 5000;

const CONTEXT: usize = pp::LOOSE_CONTEXT as usize;
const MAX_BYTES: u64 = pp::LOOSE_LOG_MAX_BYTES as u64;

/// What the loose patterns found in one request: (rule, value, hint).
pub(crate) type Hit = (String, Vec<u8>, Vec<u8>);

/// The log's file, shared by every request (one writer at a time).
pub(crate) struct LooseLog {
    write: Mutex<()>,
}

impl LooseLog {
    pub(crate) fn new() -> LooseLog {
        LooseLog {
            write: Mutex::new(()),
        }
    }

    /// Appends the lines for the hits of a request that left as `sent.body`. Blocking, on
    /// the scan's thread. Failures are logged, never raised (a log only).
    pub(crate) fn record(&self, requests: &Requests, sent: &Sent, request_id: Option<&str>) {
        if sent.hits.is_empty() {
            return;
        }
        let lines = match lines(requests, sent, request_id) {
            Ok(lines) => lines,
            Err(why) => {
                log::line(format_args!("ai-dlp: loose-pattern log failed: {why}"));
                return;
            }
        };
        if let Err(e) = self.append(requests, &lines) {
            log::line(format_args!(
                "ai-dlp: could not write the loose-pattern log: {e}"
            ));
        }
    }

    fn append(&self, requests: &Requests, lines: &[u8]) -> std::io::Result<()> {
        let _guard = self.write.lock().unwrap_or_else(|e| e.into_inner());
        make_dir(requests.dir())?;
        let path = requests.dir().join("loose.jsonl");
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_BYTES) {
            std::fs::rename(&path, requests.dir().join("loose.jsonl.1"))?;
        }
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o640)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?
            .write_all(lines)
    }
}

/// What the loose log needs of a request.
pub(crate) struct Sent<'a> {
    pub hits: &'a [Hit],
    /// The body that left.
    pub body: &'a [u8],
    pub content_type: &'a [u8],
    pub host: &'a str,
    /// The path, without its query.
    pub path: &'a str,
}

/// The lines, each `_json_text(line)` and a newline.
fn lines(requests: &Requests, sent: &Sent, request_id: Option<&str>) -> Result<Vec<u8>, String> {
    let Sent {
        hits,
        body,
        content_type,
        host,
        path,
    } = *sent;
    let hits = &hits[..hits.len().min(LINES_MAX)];
    let key = requests.key();
    let texts = audit_texts(body, content_type).map_err(|e| e.message.clone())?;
    let marks: Vec<Vec<u8>> = hits
        .iter()
        .map(|(rule, value, _)| key.placeholder(rule, Some(value)))
        .collect();
    let places = find_marks(&texts, &marks);
    let mut out = Vec::new();
    for ((rule, value, hint), mark) in hits.iter().zip(&marks) {
        let (before, after) = match places.get(mark) {
            Some(&(t, at)) => context(&texts[t], at, mark.len()),
            None => (Vec::new(), Vec::new()),
        };
        let line = Node::Object(vec![
            (b"time".to_vec(), Node::Int(now_ms().to_string())),
            (b"host".to_vec(), Node::Str(truncate(host.as_bytes(), 253))),
            (
                b"path".to_vec(),
                Node::Str(truncate(
                    path.split('?').next().unwrap_or("").as_bytes(),
                    200,
                )),
            ),
            (
                b"request_id".to_vec(),
                request_id.map_or(Node::Null, |id| Node::Str(id.as_bytes().to_vec())),
            ),
            (b"rule".to_vec(), Node::Str(rule.as_bytes().to_vec())),
            (b"hint".to_vec(), Node::Str(truncate(hint, 80))),
            (b"marker".to_vec(), Node::Str(mark.clone())),
            (
                b"fp".to_vec(),
                Node::Str(fingerprint(&key.key, value).into_bytes()),
            ),
            (b"shape".to_vec(), shape(value)),
            (b"before".to_vec(), Node::Str(before)),
            (b"after".to_vec(), Node::Str(after)),
        ]);
        out.extend_from_slice(&json::text(&line));
        out.push(b'\n');
    }
    Ok(out)
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

/// For each marker, where `t.find(marker)` first finds it: the first of the texts holding it,
/// and its place in that text. One pass: a marker is `[REDACTED:` up to the next `]`; a marker
/// with a `]` of its own in the rule name is looked for on its own.
fn find_marks(texts: &[Vec<u8>], marks: &[Vec<u8>]) -> HashMap<Vec<u8>, (usize, usize)> {
    const PREFIX: &[u8] = b"[REDACTED:";
    let mut places: HashMap<Vec<u8>, (usize, usize)> = HashMap::new();
    let mut wanted: HashSet<&[u8]> = HashSet::new();
    let mut odd: Vec<&Vec<u8>> = Vec::new();
    for mark in marks {
        match mark.iter().filter(|&&b| b == b']').count() {
            1 => {
                wanted.insert(mark.as_slice());
            }
            _ => odd.push(mark),
        }
    }
    let mut missing = wanted.len();
    for (t, text) in texts.iter().enumerate() {
        if missing == 0 {
            break;
        }
        let mut from = 0;
        while missing > 0
            && let Some(i) = find(&text[from..], PREFIX).map(|i| i + from)
        {
            if let Some(end) = text[i..].iter().position(|&b| b == b']') {
                let candidate = &text[i..=i + end];
                if wanted.contains(candidate) && !places.contains_key(candidate) {
                    places.insert(candidate.to_vec(), (t, i));
                    missing -= 1;
                }
            }
            from = i + 1;
        }
    }
    for mark in odd {
        if places.contains_key(mark) {
            continue;
        }
        if let Some((t, i)) = texts
            .iter()
            .enumerate()
            .find_map(|(t, text)| find(text, mark).map(|i| (t, i)))
        {
            places.insert(mark.clone(), (t, i));
        }
    }
    places
}

fn find(text: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || text.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut from = 0;
    while let Some(i) = text[from..].iter().position(|&b| b == first) {
        let at = from + i;
        if text.len() - at < needle.len() {
            return None;
        }
        if text[at..].starts_with(needle) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// The CONTEXT characters before and after the marker at `at`, white space runs as one space
/// (`re.sub(r"\s+", " ", ...)`).
fn context(text: &[u8], at: usize, len: usize) -> (Vec<u8>, Vec<u8>) {
    // Back CONTEXT characters from `at`: a character starts at a byte that is not a UTF-8
    // continuation (the text is a Python str in surrogatepass form).
    let mut start = at;
    let mut seen = 0;
    while start > 0 && seen < CONTEXT {
        start -= 1;
        while start > 0 && text[start] & 0xC0 == 0x80 {
            start -= 1;
        }
        seen += 1;
    }
    let after = &text[at + len..];
    (
        squeeze(&text[start..at]),
        squeeze(py_prefix(after, CONTEXT)),
    )
}

/// `re.sub(r"\s+", " ", text)`.
fn squeeze(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut in_space = false;
    for (i, c) in py_chars(text) {
        let space = match c {
            PyChar::Char(_) => c.is_space(),
            _ => false,
        };
        if space {
            if !in_space {
                out.push(b' ');
            }
            in_space = true;
        } else {
            in_space = false;
            out.extend_from_slice(&text[i..i + c.len_utf8()]);
        }
    }
    out
}

/// `_shape(value)`.
fn shape(value: &[u8]) -> Node {
    let (mut length, mut upper, mut lower, mut digits, mut other) = (0usize, 0, 0, 0, 0);
    for (_, c) in py_chars(value) {
        length += 1;
        upper += usize::from(c.is_upper());
        lower += usize::from(c.is_lower());
        digits += usize::from(c.is_digit());
        other += usize::from(!c.is_alnum());
    }
    let int = |n: usize| Node::Int(n.to_string());
    Node::Object(vec![
        (b"length".to_vec(), int(length)),
        (b"upper".to_vec(), int(upper)),
        (b"lower".to_vec(), int(lower)),
        (b"digits".to_vec(), int(digits)),
        (b"other".to_vec(), int(other)),
        (b"entropy".to_vec(), Node::Float(round2(entropy(value)))),
    ])
}

/// Python's `round(x, 2)`: the double nearest the decimal that is x to 2 places (ties to
/// even on x's exact value), which is what a correctly rounded `{:.2}` gives.
pub(crate) fn round2(x: f64) -> f64 {
    format!("{x:.2}").parse().unwrap_or(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round2_is_pythons_round() {
        // round(x, 2) of CPython 3.14.
        for (x, want) in [
            (0.125, 0.12),
            (0.375, 0.38),
            (2.675, 2.67),
            (1.005, 1.0),
            (3.5849625007211565, 3.58),
            (4.0, 4.0),
            (0.0, 0.0),
            (2.5, 2.5),
            (1e-9, 0.0),
        ] {
            assert_eq!(round2(x), want, "{x}");
        }
    }

    #[test]
    fn white_space_runs_are_one_space() {
        assert_eq!(squeeze(b"a \n\t b\xc2\xa0\xc2\xa0c"), b"a b c");
        assert_eq!(squeeze(b""), b"");
    }

    #[test]
    fn context_is_80_characters_each_side() {
        let mut text = "\u{e9}".repeat(100).into_bytes();
        let at = text.len();
        text.extend_from_slice(b"[REDACTED:x:abcd]");
        text.extend_from_slice("\u{e9}".repeat(100).as_bytes());
        let (before, after) = context(&text, at, 17);
        assert_eq!(before, "\u{e9}".repeat(80).into_bytes());
        assert_eq!(after, "\u{e9}".repeat(80).into_bytes());
        let (before, after) = context(b"ab[REDACTED:x:abcd]c", 2, 17);
        assert_eq!(
            (before.as_slice(), after.as_slice()),
            (&b"ab"[..], &b"c"[..])
        );
    }

    #[test]
    fn marks_are_found_where_find_finds_them() {
        let texts = vec![
            b"no marker here [REDACTED:other:0000]".to_vec(),
            b"x [REDACTED:a:1111] y [REDACTED:b:2222] [REDACTED:a:1111]".to_vec(),
            b"[REDACTED:b:2222] [REDACTED:we]ird:3333]".to_vec(),
        ];
        let marks = vec![
            b"[REDACTED:b:2222]".to_vec(),
            b"[REDACTED:a:1111]".to_vec(),
            b"[REDACTED:we]ird:3333]".to_vec(),
            b"[REDACTED:absent:4444]".to_vec(),
        ];
        let places = find_marks(&texts, &marks);
        assert_eq!(places[&marks[0]], (1, 22));
        assert_eq!(places[&marks[1]], (1, 2));
        assert_eq!(places[&marks[2]], (2, 18));
        assert!(!places.contains_key(&marks[3]));
    }
}
