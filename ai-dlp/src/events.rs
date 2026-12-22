//! The event log (events.jsonl and its rotated copy), as 0.6.0's `aidlp_tool.py` reads and
//! counts it (`read_events`, `summarize`), for the user commands. A root helper must read
//! the log through `admin::read_private` instead: the proxy's user owns its folder.

use crate::py;
use crate::time;
use aidlp_scan::json::{self, Node};
use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::path::Path;

/// Python's `collections.Counter`: counts in the order their keys were first seen.
#[derive(Clone, Debug)]
pub struct Counter<K> {
    at: HashMap<K, usize>,
    items: Vec<(K, i128)>,
}

impl<K> Default for Counter<K> {
    fn default() -> Self {
        Counter {
            at: HashMap::new(),
            items: Vec::new(),
        }
    }
}

impl<K: Clone + Eq + Hash> Counter<K> {
    /// `counter[key] += n` (0 makes the key exist too).
    pub fn add(&mut self, key: K, n: i128) {
        match self.at.get(&key) {
            Some(&i) => self.items[i].1 = self.items[i].1.saturating_add(n),
            None => {
                self.at.insert(key.clone(), self.items.len());
                self.items.push((key, n));
            }
        }
    }

    /// `counter[key]`: 0 for a key not seen.
    pub fn get(&self, key: &K) -> i128 {
        self.at.get(key).map_or(0, |&i| self.items[i].1)
    }

    /// `sum(counter.values())`.
    pub fn total(&self) -> i128 {
        self.items
            .iter()
            .fold(0, |sum, (_, n)| sum.saturating_add(*n))
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// `counter.most_common(n)`: the highest counts first, equal ones as first seen.
    pub fn most_common(&self, n: usize) -> Vec<&(K, i128)> {
        let mut items: Vec<_> = self.items.iter().collect();
        items.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        items.truncate(n);
        items
    }
}

/// Why the engine alone did not scan a request, from one of the proxy's notes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// By design: scanned in every readable form with all rules.
    Declined,
    /// The engine failed: the last resort.
    Failed,
    /// No answer in time while other scans ended: the last resort.
    Busy,
    /// No answer in time and no other scan ended: the last resort.
    Hung,
    /// The body crashed the proxy on an earlier try: the last resort.
    CrashGuard,
}

/// The kind a note names (README "Never unscanned"). None for any other note, and for
/// 0.6.0's own (`...; scanned by the Python engine`), which an upgraded log still holds:
/// that request was scanned in full.
pub fn kind(note: &str) -> Option<Kind> {
    if note.ends_with("; scanned by the Python engine") {
        return None;
    }
    if note.starts_with("Rust scan engine declined (") {
        return Some(Kind::Declined);
    }
    if note.starts_with("Rust scan engine failed (crash on an earlier try)") {
        return Some(Kind::CrashGuard);
    }
    if note.starts_with("Rust scan engine failed (") {
        return Some(Kind::Failed);
    }
    let rest = note.strip_prefix("Rust scan engine did not answer in ")?;
    // The reason ends at the first `;`; what was done about it follows.
    let reason = rest.split(';').next().unwrap_or(rest);
    if reason.contains("while busy") {
        Some(Kind::Busy)
    } else if reason.contains("(hung)") {
        Some(Kind::Hung)
    } else {
        None
    }
}

/// `event.get(key)`.
pub fn get<'a>(event: &'a Node, key: &str) -> Option<&'a Node> {
    match event {
        Node::Object(pairs) => pairs
            .iter()
            .find(|(k, _)| k == key.as_bytes())
            .map(|(_, v)| v),
        _ => None,
    }
}

/// `bool(value)`; false for a missing one.
fn truthy(value: Option<&Node>) -> bool {
    match value {
        None | Some(Node::Null) => false,
        Some(Node::Bool(b)) => *b,
        Some(Node::Int(i)) => i != "0",
        Some(Node::Float(f)) => *f != 0.0,
        Some(Node::Str(s)) => !s.is_empty(),
        Some(Node::Array(a)) => !a.is_empty(),
        Some(Node::Object(o)) => !o.is_empty(),
    }
}

/// The value of a Python int (a bool is one); None for another type. Past 128 bits it
/// saturates.
fn int(value: &Node) -> Option<i128> {
    match value {
        Node::Bool(b) => Some(i128::from(*b)),
        Node::Int(i) => Some(i.parse().unwrap_or(if i.starts_with('-') {
            i128::MIN
        } else {
            i128::MAX
        })),
        _ => None,
    }
}

/// `str(value)` of a parsed JSON value (an object is a dict).
fn py_str(value: &Node) -> Vec<u8> {
    match value {
        Node::Str(s) => s.clone(),
        other => {
            let mut out = Vec::new();
            py_repr(other, &mut out);
            out
        }
    }
}

fn py_repr(value: &Node, out: &mut Vec<u8>) {
    match value {
        Node::Null => out.extend_from_slice(b"None"),
        Node::Bool(true) => out.extend_from_slice(b"True"),
        Node::Bool(false) => out.extend_from_slice(b"False"),
        Node::Int(i) => out.extend_from_slice(i.as_bytes()),
        Node::Float(f) if f.is_nan() => out.extend_from_slice(b"nan"),
        Node::Float(f) if f.is_infinite() => {
            out.extend_from_slice(if *f < 0.0 { b"-inf" } else { b"inf" })
        }
        Node::Float(f) => out.extend_from_slice(json::py_float_repr(*f).as_bytes()),
        Node::Str(s) => out.extend_from_slice(py::repr(s).as_bytes()),
        Node::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                py_repr(item, out);
            }
            out.push(b']');
        }
        Node::Object(pairs) => {
            out.push(b'{');
            for (i, (key, item)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                out.extend_from_slice(py::repr(key).as_bytes());
                out.extend_from_slice(b": ");
                py_repr(item, out);
            }
            out.push(b'}');
        }
    }
}

/// The events since `since_ms`, from `<path>.1` then `path`, test events left out. A file
/// that cannot be read counts as empty, and a line that is not an event is skipped.
pub fn read_events(path: &Path, since_ms: i64) -> Vec<Node> {
    let mut rotated = path.as_os_str().to_owned();
    rotated.push(".1");
    let mut out = Vec::new();
    for file in [Path::new(&rotated), path] {
        let Ok(bytes) = std::fs::read(file) else {
            continue;
        };
        // `read_text(encoding="utf-8", errors="replace").splitlines()`.
        let text = String::from_utf8_lossy(&bytes);
        for line in proxy::pytext::py_splitlines_str(&text) {
            // 0.6.0 parses text, so a NUL or a byte order mark is an error, not a sign of
            // UTF-16 or UTF-8-SIG as in bytes.
            if line.contains('\0') || line.starts_with('\u{feff}') {
                continue;
            }
            let Ok(event @ Node::Object(_)) = json::parse(line.as_bytes()) else {
                continue;
            };
            let event = event.collapse_dups();
            if !truthy(get(&event, "test"))
                && get(&event, "time")
                    .and_then(int)
                    .is_some_and(|t| t >= i128::from(since_ms))
            {
                out.push(event);
            }
        }
    }
    out
}

/// The three actions 0.6.0 counts, per day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Day {
    pub allowed: u64,
    pub redacted: u64,
    pub rejected: u64,
}

/// What `summarize` counts. Hosts and rules are Python texts (`crate::py`).
#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub allowed: u64,
    pub redacted: u64,
    pub rules: Counter<Vec<u8>>,
    pub hosts: Counter<Vec<u8>>,
    pub redacted_hosts: Counter<Vec<u8>>,
    pub rejected: Counter<Vec<u8>>,
    pub days: BTreeMap<String, Day>,
    pub degraded: Counter<&'static str>,
    /// Requests the engine alone did not scan, by why.
    pub fallback: Counter<Kind>,
    /// Requests the proxy itself refused (`refused` events; 0.6.0 has none).
    pub refused: u64,
}

/// 0.6.0's `summarize(events)`. Err where Python stops with an exception: an event whose
/// `notes` or `rules` is not what the proxy writes, or whose time no calendar holds.
pub fn summarize(events: &[Node]) -> Result<Summary, String> {
    let mut s = Summary::default();
    for event in events {
        let action = match get(event, "action") {
            Some(Node::Str(a)) => a.as_slice(),
            _ => continue,
        };
        if action == b"refused" {
            s.refused += 1;
            continue;
        }
        if !matches!(action, b"allowed" | b"redacted" | b"rejected") {
            continue;
        }
        let host = get(event, "host").map(py_str).unwrap_or_default();
        let host = py::chars(&host, 253).to_vec();
        let day = get(event, "time")
            .and_then(int)
            .and_then(|t| i64::try_from(t).ok())
            .and_then(time::local)
            .ok_or("an event's time is out of range")?;
        let day = s.days.entry(time::fmt_ymd(&day)).or_default();
        match action {
            b"allowed" => day.allowed += 1,
            b"redacted" => day.redacted += 1,
            _ => {
                day.rejected += 1;
                s.rejected.add(host, 1);
                continue;
            }
        }
        if matches!(get(event, "method"), Some(Node::Str(m)) if m == b"REVEAL") {
            continue;
        }
        let redacted = action == b"redacted";
        if redacted {
            s.redacted += 1;
        } else {
            s.allowed += 1;
        }
        s.hosts.add(host.clone(), 1);
        let notes = notes(event)?;
        let mut kinds: Vec<Kind> = Vec::new();
        for k in notes.iter().filter_map(|n| kind(n)) {
            if !kinds.contains(&k) {
                kinds.push(k);
                s.fallback.add(k, 1);
            }
        }
        if redacted {
            s.redacted_hosts.add(host, 1);
        }
        match get(event, "rules") {
            Some(Node::Object(rules)) => {
                for (rule, n) in rules {
                    if let Some(n) = int(n) {
                        s.rules.add(py::chars(rule, 64).to_vec(), n);
                    }
                }
            }
            other if truthy(other) => return Err("an event's rules are not counts".into()),
            _ => {}
        }
        for note in &notes {
            let has = |text: &str| note.contains(text);
            if has("scanner error") || has("gitleaks failed") {
                s.degraded
                    .add("scanned with the built-in rules only (scanner error)", 1);
            } else if has("only its readable text") {
                s.degraded
                    .add("binary content: only its readable text could be scanned", 1);
            } else if has("without OCR") || has("unscanned") {
                s.degraded.add(
                    "content sent without a full scan (OCR limit, unreadable file)",
                    1,
                );
            }
        }
    }
    Ok(s)
}

/// `[str(n) for n in event.get("notes") or []]`.
fn notes(event: &Node) -> Result<Vec<String>, String> {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    match get(event, "notes") {
        Some(Node::Array(items)) => Ok(items.iter().map(|n| text(&py_str(n))).collect()),
        // Python goes through a dict's keys, and a string's characters (no note is one
        // character long).
        Some(Node::Object(pairs)) => Ok(pairs.iter().map(|(k, _)| text(k)).collect()),
        Some(Node::Str(_)) => Ok(Vec::new()),
        other if truthy(other) => Err("an event's notes are not a list".into()),
        _ => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_keeps_first_seen_order_on_ties() {
        let mut c = Counter::default();
        for k in ["b", "a", "c", "a", "d"] {
            c.add(k, 1);
        }
        c.add("e", 0);
        let keys: Vec<_> = c.most_common(4).iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, ["a", "b", "c", "d"]);
        assert_eq!((c.get(&"a"), c.get(&"zz"), c.total()), (2, 0, 5));
    }

    #[test]
    fn a_reason_is_read_before_the_semicolon() {
        // What was done about it never decides the kind.
        let note = "Rust scan engine did not answer in 9 s while busy; x (hung)";
        assert_eq!(kind(note), Some(Kind::Busy));
        assert_eq!(
            kind("Rust scan engine did not answer in 9 s; while busy"),
            None
        );
        assert_eq!(kind("gitleaks failed (x)"), None);
    }
}
