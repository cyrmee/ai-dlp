//! The request events: one JSON line per inspected request in events.jsonl, as 0.6.0's
//! `record_event` writes it (core/ai_dlp.py), for the bar widget and `ai-dlp stats`.
//!
//! The line is `json.dumps(event)` of 0.6.0: keys in its order, `", "` and `": "` between
//! items, non-ASCII escaped. Fields, in order: `time` (milliseconds since the epoch),
//! `action` (`redacted`, `allowed`, `rejected` or `refused`), `host` (at most 253 characters), `method` (10),
//! `path` (without its query, 200), `bytes` (the decoded body's length), then, only when
//! there is something to say: `notes` (at most 20, 200 characters each), `rules` (rule name
//! to count, never a value), `reason` (certificate refusals), `test` (`true` on an echo request) and `attachments` (at most
//! 50), and last `port` (the sending port, for the installer's account only). `id` (the
//! stored copy) comes after `bytes`.
//!
//! A line never holds a value from the request: the notes are the engine's, which name
//! rules and counts, and the rules are rule names.

use crate::attachments::{Attachment, Val, truncate};
use crate::log;
use aidlp_scan::replace::Counts;
use aidlp_scan::text::{PyChar, py_chars};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// What one event says (0.6.0's `record_event` arguments).
pub(crate) struct Event<'a> {
    /// `redacted`, `allowed`, `rejected` (a refused certificate) or `refused` (a request the
    /// proxy itself refused; no 0.6.0 action, which `ai-dlp stats` and the widget skip).
    pub action: &'static str,
    pub host: &'a str,
    pub method: &'a str,
    /// The request target's path, without a query.
    pub path: &'a str,
    pub size: usize,
    /// Surrogatepass text, in the engine's order.
    pub notes: &'a [Vec<u8>],
    pub counts: &'a Counts,
    /// Why a certificate was refused (`reason`, at most 200 characters); `rejected` only.
    pub reason: Option<&'a str>,
    /// The request asked for the echo answer.
    pub test: bool,
    pub attachments: &'a [Attachment],
    /// The stored copy's id (`id`): the installer's account's requests only, once they are
    /// stored.
    pub id: Option<&'a str>,
    /// The sending port (`port`): the installer's account's requests only, so the widget
    /// can name the app. Never for another account's, or an unknown one.
    pub port: Option<u16>,
}

/// The events file.
pub(crate) struct Events {
    file: PathBuf,
    /// Rotation and the write of a line are one step; lines of concurrent requests never
    /// interleave (each is one `write` on an append-only descriptor besides).
    write: Mutex<()>,
}

impl Events {
    pub(crate) fn new(file: PathBuf) -> Events {
        Events {
            file,
            write: Mutex::new(()),
        }
    }

    /// Appends the event's line. As in 0.6.0, the log folder is not made and the file is
    /// made with the process's umask; a failure is logged and nothing else happens.
    pub(crate) fn record(&self, event: &Event) {
        let line = line(event, now_ms());
        if let Err(e) = self.append(&line) {
            log::line(format_args!("ai-dlp: could not write event log: {e}"));
        }
    }

    fn append(&self, line: &[u8]) -> std::io::Result<()> {
        let _guard = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let max = aidlp_scan::pypatterns::EVENTS_MAX_BYTES as u64;
        // events.jsonl past EVENTS_MAX_BYTES becomes events.jsonl.1 (the older one is replaced).
        if std::fs::metadata(&self.file).is_ok_and(|m| m.len() > max) {
            let mut old = self.file.clone().into_os_string();
            old.push(".1");
            std::fs::rename(&self.file, old)?;
        }
        OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.file)?
            .write_all(line)
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

/// The event as one line, newline included.
fn line(e: &Event, time: u128) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(format!("{{\"time\": {time}, \"action\": ").as_bytes());
    string(&mut out, e.action.as_bytes(), usize::MAX);
    out.extend_from_slice(b", \"host\": ");
    string(&mut out, e.host.as_bytes(), 253);
    out.extend_from_slice(b", \"method\": ");
    string(&mut out, e.method.as_bytes(), 10);
    out.extend_from_slice(b", \"path\": ");
    string(&mut out, e.path.as_bytes(), 200);
    out.extend_from_slice(format!(", \"bytes\": {}", e.size).as_bytes());
    if let Some(id) = e.id.filter(|id| !id.is_empty()) {
        out.extend_from_slice(b", \"id\": ");
        string(&mut out, id.as_bytes(), usize::MAX);
    }
    if !e.notes.is_empty() {
        out.extend_from_slice(b", \"notes\": [");
        for (i, note) in e.notes.iter().take(20).enumerate() {
            if i > 0 {
                out.extend_from_slice(b", ");
            }
            string(&mut out, note, 200);
        }
        out.push(b']');
    }
    if !e.counts.is_empty() {
        out.extend_from_slice(b", \"rules\": {");
        for (i, (rule, n)) in e.counts.iter().enumerate() {
            if i > 0 {
                out.extend_from_slice(b", ");
            }
            string(&mut out, rule.as_bytes(), usize::MAX);
            out.extend_from_slice(format!(": {n}").as_bytes());
        }
        out.push(b'}');
    }
    if let Some(reason) = e.reason.filter(|r| !r.is_empty()) {
        out.extend_from_slice(b", \"reason\": ");
        string(&mut out, reason.as_bytes(), 200);
    }
    if e.test {
        out.extend_from_slice(b", \"test\": true");
    }
    if !e.attachments.is_empty() {
        out.extend_from_slice(b", \"attachments\": [");
        for (i, a) in e.attachments.iter().take(50).enumerate() {
            if i > 0 {
                out.extend_from_slice(b", ");
            }
            out.push(b'{');
            for (j, (key, value)) in a.iter().enumerate() {
                if j > 0 {
                    out.extend_from_slice(b", ");
                }
                string(&mut out, key.as_bytes(), usize::MAX);
                out.extend_from_slice(b": ");
                match value {
                    Val::Str(s) => string(&mut out, s, usize::MAX),
                    Val::Int(n) => out.extend_from_slice(n.to_string().as_bytes()),
                }
            }
            out.push(b'}');
        }
        out.push(b']');
    }
    // `if client_port:` (0 is no port).
    if let Some(port) = e.port.filter(|&p| p != 0) {
        out.extend_from_slice(format!(", \"port\": {port}").as_bytes());
    }
    out.extend_from_slice(b"}\n");
    out
}

/// `json.dumps(text[:max_chars])` of a Python str given in surrogatepass form: quotes,
/// backslash and control characters escaped as Python does, every non-ASCII character as
/// `\uXXXX` (a pair for one beyond the BMP, a lone surrogate by itself).
fn string(out: &mut Vec<u8>, text: &[u8], max_chars: usize) {
    let text = if max_chars == usize::MAX {
        text.to_vec()
    } else {
        truncate(text, max_chars)
    };
    out.push(b'"');
    for (_, c) in py_chars(&text) {
        let cp = match c {
            PyChar::Char('"') => {
                out.extend_from_slice(b"\\\"");
                continue;
            }
            PyChar::Char('\\') => {
                out.extend_from_slice(b"\\\\");
                continue;
            }
            PyChar::Char('\n') => {
                out.extend_from_slice(b"\\n");
                continue;
            }
            PyChar::Char('\r') => {
                out.extend_from_slice(b"\\r");
                continue;
            }
            PyChar::Char('\t') => {
                out.extend_from_slice(b"\\t");
                continue;
            }
            PyChar::Char('\u{8}') => {
                out.extend_from_slice(b"\\b");
                continue;
            }
            PyChar::Char('\u{c}') => {
                out.extend_from_slice(b"\\f");
                continue;
            }
            PyChar::Char(c) if (' '..='~').contains(&c) => {
                out.push(c as u8);
                continue;
            }
            other => other.code(),
        };
        if cp > 0xFFFF {
            let v = cp - 0x10000;
            for unit in [0xD800 | (v >> 10), 0xDC00 | (v & 0x3FF)] {
                out.extend_from_slice(format!("\\u{unit:04x}").as_bytes());
            }
        } else {
            out.extend_from_slice(format!("\\u{cp:04x}").as_bytes());
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event<'a>(counts: &'a Counts, notes: &'a [Vec<u8>]) -> Event<'a> {
        Event {
            action: "redacted",
            host: "api.anthropic.com",
            method: "POST",
            path: "/v1/messages",
            size: 42,
            notes,
            counts,
            reason: None,
            test: false,
            attachments: &[],
            id: None,
            port: None,
        }
    }

    #[test]
    fn a_plain_event_is_0_6_0s_json_dumps() {
        let mut counts = Counts::new();
        counts.insert("aws-access-token".into(), 2);
        counts.insert("email".into(), 1);
        let got = line(&event(&counts, &[]), 1_700_000_000_123);
        assert_eq!(
            String::from_utf8(got).unwrap(),
            "{\"time\": 1700000000123, \"action\": \"redacted\", \"host\": \"api.anthropic.com\", \
             \"method\": \"POST\", \"path\": \"/v1/messages\", \"bytes\": 42, \
             \"rules\": {\"aws-access-token\": 2, \"email\": 1}}\n"
        );
    }

    #[test]
    fn an_allowed_event_has_no_rules_and_the_optional_fields_come_in_order() {
        let counts = Counts::new();
        let notes = vec![b"a \"note\"".to_vec()];
        let mut e = event(&counts, &notes);
        e.action = "allowed";
        e.test = true;
        let att: Attachment = vec![
            ("kind", Val::Str(b"image".to_vec())),
            ("bytes", Val::Int(6)),
        ];
        e.attachments = std::slice::from_ref(&att);
        let got = String::from_utf8(line(&e, 5)).unwrap();
        assert_eq!(
            got,
            "{\"time\": 5, \"action\": \"allowed\", \"host\": \"api.anthropic.com\", \
             \"method\": \"POST\", \"path\": \"/v1/messages\", \"bytes\": 42, \
             \"notes\": [\"a \\\"note\\\"\"], \"test\": true, \
             \"attachments\": [{\"kind\": \"image\", \"bytes\": 6}]}\n"
        );
    }

    /// `id` follows `bytes`, `port` is last; neither is written when absent (or 0).
    #[test]
    fn id_and_port_are_where_0_6_0_puts_them() {
        let mut counts = Counts::new();
        counts.insert("email".into(), 1);
        let mut e = event(&counts, &[]);
        e.id = Some("1700000000123-ab12cd");
        e.port = Some(40000);
        e.test = true;
        assert_eq!(
            String::from_utf8(line(&e, 5)).unwrap(),
            "{\"time\": 5, \"action\": \"redacted\", \"host\": \"api.anthropic.com\", \
             \"method\": \"POST\", \"path\": \"/v1/messages\", \"bytes\": 42, \
             \"id\": \"1700000000123-ab12cd\", \"rules\": {\"email\": 1}, \"test\": true, \
             \"port\": 40000}\n"
        );
        e.id = Some("");
        e.port = Some(0);
        let got = String::from_utf8(line(&e, 5)).unwrap();
        assert!(
            !got.contains("\"id\"") && !got.contains("\"port\""),
            "{got}"
        );
        e.id = None;
        e.port = None;
        let got = String::from_utf8(line(&e, 5)).unwrap();
        assert!(
            !got.contains("\"id\"") && !got.contains("\"port\""),
            "{got}"
        );
    }

    /// A certificate refusal (0.6.0's `record_event("rejected", host, "", "TLS", reason=,
    /// notes=, client_port=)`): `reason` after `rules` and before `test`, cut at 200
    /// characters; `port` last; neither when empty.
    #[test]
    fn a_rejected_event_has_its_reason_and_port_in_0_6_0s_order() {
        let counts = Counts::new();
        let notes = vec![b"the app refused it".to_vec()];
        let reason = "r".repeat(300);
        let mut e = event(&counts, &notes);
        e.action = "rejected";
        e.method = "TLS";
        e.path = "";
        e.size = 0;
        e.reason = Some(&reason);
        e.port = Some(41000);
        assert_eq!(
            String::from_utf8(line(&e, 7)).unwrap(),
            format!(
                "{{\"time\": 7, \"action\": \"rejected\", \"host\": \"api.anthropic.com\", \
                 \"method\": \"TLS\", \"path\": \"\", \"bytes\": 0, \"notes\": \
                 [\"the app refused it\"], \"reason\": \"{}\", \"port\": 41000}}\n",
                "r".repeat(200)
            )
        );
        e.reason = Some("");
        e.port = None;
        let got = String::from_utf8(line(&e, 7)).unwrap();
        assert!(!got.contains("reason") && !got.contains("port"), "{got}");
    }

    /// A request the proxy refused: `refused`, the request's method and path, bytes 0, one
    /// note, no rules (R-2.17).
    #[test]
    fn a_refused_event_has_one_note_and_no_counts() {
        let counts = Counts::new();
        let notes = vec![b"refused by ai-dlp (501): nothing was sent".to_vec()];
        let mut e = event(&counts, &notes);
        e.action = "refused";
        e.size = 0;
        assert_eq!(
            String::from_utf8(line(&e, 3)).unwrap(),
            "{\"time\": 3, \"action\": \"refused\", \"host\": \"api.anthropic.com\", \
             \"method\": \"POST\", \"path\": \"/v1/messages\", \"bytes\": 0, \"notes\": \
             [\"refused by ai-dlp (501): nothing was sent\"]}\n"
        );
    }

    #[test]
    fn strings_are_cut_and_escaped_like_python() {
        let mut out = Vec::new();
        string(&mut out, "é\u{1F600}\n\u{1}\x7f".as_bytes(), usize::MAX);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\"\\u00e9\\ud83d\\ude00\\n\\u0001\\u007f\""
        );
        let mut out = Vec::new();
        string(&mut out, &[0xED, 0xB2, 0x80, b'a'], usize::MAX);
        assert_eq!(String::from_utf8(out).unwrap(), "\"\\udc80a\"");
        let mut out = Vec::new();
        string(&mut out, "ééé".as_bytes(), 2);
        assert_eq!(String::from_utf8(out).unwrap(), "\"\\u00e9\\u00e9\"");
        let counts = Counts::new();
        let notes: Vec<Vec<u8>> = (0..25).map(|i| format!("n{i}").into_bytes()).collect();
        let got = String::from_utf8(line(&event(&counts, &notes), 1)).unwrap();
        assert!(got.contains("\"n19\"") && !got.contains("\"n20\""));
    }

    #[test]
    fn lines_are_appended_and_the_file_rotates_past_the_limit() {
        let dir = std::env::temp_dir().join(format!("aidlp-events-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("events.jsonl");
        let events = Events::new(file.clone());
        let counts = Counts::new();
        for _ in 0..3 {
            events.record(&event(&counts, &[]));
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap().lines().count(), 3);
        let max = aidlp_scan::pypatterns::EVENTS_MAX_BYTES as usize;
        std::fs::write(&file, vec![b'x'; max + 1]).unwrap();
        events.record(&event(&counts, &[]));
        assert_eq!(
            std::fs::metadata(dir.join("events.jsonl.1")).unwrap().len() as usize,
            max + 1
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap().lines().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
