//! `ai-dlp widget <mode>`: what the Omarchy bar widget (omarchy/ai-dlp.widget) shows. Not in the
//! usage text.
//!
//! - `watch [PLUGIN_DIR]`: one JSON state per line, whenever something changes;
//! - `feed`: the same for the desktop app (app/), without the `sync-logs` part, which is the
//!   bar widget's;
//! - `status [PLUGIN_DIR]`: the state once;
//! - `detail ID`: what was redacted in one stored request;
//! - `history`: the last 7 days per day, and the rules and services most counted;
//! - `allowfp ID MARKER`: marks the value behind a marker as not secret;
//! - `sync-logs`: copies new lines of the proxy's loose-pattern log to ~/ai-dlp-logs (`watch`
//!   does it every few seconds).
//!
//! It runs as the user and reads what the user may read: the event log and the stored requests,
//! which hold no secret value. No value passes through its output.

use crate::commands::services;
use crate::events::{self, Counter, get, int, py_str};
use crate::out::Out;
use crate::paths::UserPaths;
use crate::run::{capture, which_on_path};
use crate::{elevate, time};
use aidlp_scan::json::{self, Node};
use aidlp_scan::pyre::Rx;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The events a state carries.
const RECENT: usize = 200;
/// Characters of the text shown on each side of a redaction.
const CONTEXT: usize = 70;
const MAX_CHANGES: usize = 30;
const POLL: Duration = Duration::from_millis(500);
const STATUS_EVERY: Duration = Duration::from_secs(5);
const HEALTH_EVERY: Duration = Duration::from_secs(60);
const LATEST_EVERY_MS: i64 = 6 * 3_600_000;
/// `refused`: ai-dlp refused the request itself; `rejected`: an app refused its certificate.
const ACTIONS: [&str; 4] = ["allowed", "redacted", "rejected", "refused"];

/// Process names and what the widget calls them; the first that a name starts with.
const APPS: [(&str, &str); 16] = [
    ("claude", "Claude Code"),
    ("chrome", "Chrome"),
    ("chromium", "Chromium"),
    ("brave", "Brave"),
    ("firefox", "Firefox"),
    ("antigravity", "Antigravity"),
    ("codex", "Codex"),
    ("code", "VS Code"),
    ("cursor", "Cursor"),
    ("python", "Python"),
    ("curl", "curl"),
    ("gemini", "Gemini CLI"),
    ("zed", "Zed"),
    ("windsurf", "Windsurf"),
    ("node", "Node"),
    ("opencode", "OpenCode"),
];

pub fn run(paths: &UserPaths, args: &[OsString]) -> i32 {
    let words: Vec<&str> = args
        .iter()
        .map(|a| a.to_str().unwrap_or_default())
        .collect();
    let mut out = Out::stdout();
    let answer = match words[..] {
        ["watch"] | ["watch", _] => {
            return watch_requests(paths, words.get(1).copied(), true, out);
        }
        ["feed"] => return watch_requests(paths, None, false, out),
        ["status"] | ["status", _] => {
            let mut feed = Feed::new(paths, words.get(1).copied());
            feed.state()
        }
        ["detail", id] => detail(paths, id),
        ["history"] => history(paths),
        ["allowfp", id, marker] => allow_marker(paths, id, marker),
        ["sync-logs"] => object([("copied", number(sync_loose_log(paths) as i64))]),
        _ => {
            eprintln!(
                "usage: ai-dlp widget watch|status [PLUGIN_DIR] | feed | detail ID | history | \
                 allowfp ID MARKER | sync-logs"
            );
            return 2;
        }
    };
    out.line(json::dumps(&answer));
    out.exit_code(0)
}

// ---- JSON ----

pub(super) fn object<const N: usize>(fields: [(&str, Node); N]) -> Node {
    Node::Object(
        fields
            .into_iter()
            .map(|(k, v)| (k.as_bytes().to_vec(), v))
            .collect(),
    )
}

pub(super) fn text(s: impl AsRef<str>) -> Node {
    Node::Str(s.as_ref().as_bytes().to_vec())
}

fn number(n: i64) -> Node {
    Node::Int(n.to_string())
}

/// A value of an untrusted record as text, at most `limit` characters.
fn bounded(value: Option<&Node>, limit: usize) -> String {
    match value {
        None | Some(Node::Null) => String::new(),
        Some(v) => String::from_utf8_lossy(&py_str(v))
            .chars()
            .take(limit)
            .collect(),
    }
}

/// A whole number from 0 on; 0 for anything else.
fn count(value: Option<&Node>) -> i64 {
    let n = match value {
        Some(Node::Float(f)) => *f as i128,
        Some(v) => int(v).unwrap_or(0),
        None => 0,
    };
    n.clamp(0, i64::MAX.into()) as i64
}

fn is_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 22
        && b[13] == b'-'
        && b[..13].iter().all(u8::is_ascii_digit)
        && b[14..]
            .iter()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

// ---- the events ----

/// One request of the event log, its known fields only, bounded.
#[derive(Clone)]
struct Event {
    time: i64,
    action: &'static str,
    host: String,
    rules: Vec<(String, i64)>,
    test: bool,
    port: u16,
    attachments: i64,
    app: String,
    /// The other fields, as shown.
    shown: Vec<(&'static str, Node)>,
}

impl Event {
    fn parse(line: &str) -> Option<Event> {
        let event = events::parse_line(line)?;
        let action = bounded(get(&event, "action"), 20);
        let action = ACTIONS.into_iter().find(|a| *a == action)?;
        let list = |key: &str| match get(&event, key) {
            Some(Node::Array(items)) => items.as_slice(),
            _ => &[],
        };
        let rules = match get(&event, "rules") {
            Some(Node::Object(rules)) => rules.as_slice(),
            _ => &[],
        };
        let attachments: Vec<Node> = list("attachments")
            .iter()
            .filter(|a| matches!(a, Node::Object(_)))
            .take(20)
            .map(|a| {
                object([
                    ("kind", text(bounded(get(a, "kind"), 16))),
                    ("media", text(bounded(get(a, "media"), 80))),
                    ("bytes", number(count(get(a, "bytes")))),
                    ("name", text(bounded(get(a, "name"), 120))),
                    ("source", text(bounded(get(a, "source"), 20))),
                ])
            })
            .collect();
        let notes = list("notes")
            .iter()
            .filter(|n| matches!(n, Node::Str(_)))
            .take(20)
            .map(|n| text(bounded(Some(n), 200)))
            .collect();
        let id = bounded(get(&event, "id"), 40);
        Some(Event {
            time: count(get(&event, "time")),
            action,
            host: bounded(get(&event, "host"), 253),
            rules: rules
                .iter()
                .take(20)
                .map(|(k, n)| (bounded(Some(&Node::Str(k.clone())), 64), count(Some(n))))
                .collect(),
            test: get(&event, "test") == Some(&Node::Bool(true)),
            port: u16::try_from(count(get(&event, "port"))).unwrap_or(0),
            attachments: attachments.len() as i64,
            app: String::new(),
            shown: vec![
                ("method", text(bounded(get(&event, "method"), 10))),
                ("path", text(bounded(get(&event, "path"), 200))),
                ("bytes", number(count(get(&event, "bytes")))),
                ("reason", text(bounded(get(&event, "reason"), 200))),
                ("id", text(if is_id(&id) { &id } else { "" })),
                ("notes", Node::Array(notes)),
                ("attachments", Node::Array(attachments)),
            ],
        })
    }

    fn day(&self) -> String {
        time::local(self.time).map_or(String::new(), |tm| time::fmt_ymd(&tm))
    }

    fn json(&self) -> Node {
        let rules = self.rules.iter();
        let mut fields = vec![
            ("time", number(self.time)),
            ("action", text(self.action)),
            ("host", text(&self.host)),
            (
                "rules",
                Node::Object(
                    rules
                        .map(|(k, n)| (k.as_bytes().to_vec(), number(*n)))
                        .collect(),
                ),
            ),
            ("test", Node::Bool(self.test)),
            ("port", number(self.port.into())),
            ("app", text(&self.app)),
        ];
        fields.extend(self.shown.iter().cloned());
        Node::Object(
            fields
                .into_iter()
                .map(|(k, v)| (k.as_bytes().to_vec(), v))
                .collect(),
        )
    }
}

/// The events of the rotated log, then of the log.
fn logged(paths: &UserPaths) -> Vec<Event> {
    let mut rotated = paths.events.clone().into_os_string();
    rotated.push(".1");
    let mut all = Vec::new();
    for file in [Path::new(&rotated), &paths.events] {
        let raw = std::fs::read(file).unwrap_or_default();
        let lines = raw.split(|b| *b == b'\n');
        all.extend(lines.filter_map(|l| Event::parse(&String::from_utf8_lossy(l))));
    }
    all
}

/// The event log, read as it grows; read from its start again when it is another file.
struct Log {
    path: PathBuf,
    open: Option<(File, u64)>,
    rest: Vec<u8>,
}

impl Log {
    /// From the end of what is there now.
    fn at_end(path: &Path) -> Log {
        let mut log = Log {
            path: path.to_path_buf(),
            open: None,
            rest: Vec::new(),
        };
        log.reopen();
        if let Some((file, _)) = &mut log.open {
            let _ = file.seek(SeekFrom::End(0));
        }
        log
    }

    fn reopen(&mut self) {
        self.rest.clear();
        self.open = File::open(&self.path)
            .ok()
            .and_then(|f| f.metadata().ok().map(|m| (f, m.ino())));
    }

    fn new_events(&mut self) -> Vec<Event> {
        let now = std::fs::metadata(&self.path).ok();
        let same = match (&mut self.open, &now) {
            (Some((file, ino)), Some(now)) => {
                *ino == now.ino() && file.stream_position().is_ok_and(|at| at <= now.len())
            }
            (open, now) => open.is_none() && now.is_none(),
        };
        if !same {
            self.reopen();
        }
        if let Some((file, _)) = &mut self.open {
            let _ = file.take(4 << 20).read_to_end(&mut self.rest);
        }
        let Some(end) = self.rest.iter().rposition(|b| *b == b'\n') else {
            return Vec::new();
        };
        let lines: Vec<u8> = self.rest.drain(..=end).collect();
        lines
            .split(|b| *b == b'\n')
            .filter_map(|l| Event::parse(&String::from_utf8_lossy(l)))
            .collect()
    }
}

// ---- which app sent a request ----

/// The inode of this account's TCP socket whose local port is `port`.
fn socket_inode(port: u16) -> Option<String> {
    // SAFETY: getuid has no arguments and cannot fail.
    let me = unsafe { libc::getuid() }.to_string();
    let end = format!(":{port:04X}");
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .find_map(|table| {
            let table = std::fs::read_to_string(table).ok()?;
            table.lines().skip(1).find_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                (f.len() > 9 && f[1].ends_with(&end) && f[7] == me && f[9] != "0")
                    .then(|| f[9].to_string())
            })
        })
}

/// The name of this account's process at the other end of the connection. (Other accounts'
/// processes cannot be seen, by design.)
fn app_at(port: u16) -> Option<String> {
    let target = PathBuf::from(format!("socket:[{}]", socket_inode(port)?));
    for process in std::fs::read_dir("/proc").ok()?.flatten() {
        let name = process.file_name();
        if !name.as_encoded_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if std::fs::read_link(fd.path()).is_ok_and(|to| to == target) {
                let comm = std::fs::read_to_string(process.path().join("comm")).ok()?;
                return Some(app_name(comm.trim()));
            }
        }
    }
    None
}

fn app_name(comm: &str) -> String {
    let base = comm.rsplit('/').next().unwrap_or_default().to_lowercase();
    match APPS.iter().find(|(start, _)| base.starts_with(start)) {
        Some((_, label)) => label.to_string(),
        None => comm.chars().take(40).collect(),
    }
}

/// `${XDG_CACHE_HOME:-~/.cache}/ai-dlp-widget`.
fn cache_dir() -> PathBuf {
    match crate::env::var("XDG_CACHE_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => home().join(".cache"),
    }
    .join("ai-dlp-widget")
}

fn home() -> PathBuf {
    crate::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// Replaces `file` whole; a failure changes nothing and is not said (it is a cache).
fn save(file: &Path, data: &[u8]) {
    let Some(dir) = file.parent() else { return };
    let tmp = file.with_extension("tmp");
    let _ = std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::write(&tmp, data))
        .and_then(|()| std::fs::rename(&tmp, file));
}

fn read_json(file: &Path) -> Option<Node> {
    let raw = std::fs::read(file).ok()?;
    json::parse(&raw).ok().map(|doc| doc.collapse_dups())
}

/// Which app sent each event: looked up while its connection is open, then remembered.
struct Apps {
    file: PathBuf,
    names: BTreeMap<String, String>,
}

impl Apps {
    fn new() -> Apps {
        let file = cache_dir().join("apps.json");
        let names = match read_json(&file) {
            Some(Node::Object(pairs)) => pairs
                .iter()
                .map(|(k, v)| (String::from_utf8_lossy(k).into(), bounded(Some(v), 40)))
                .collect(),
            _ => BTreeMap::new(),
        };
        Apps { file, names }
    }

    fn known(&self, event: &Event) -> String {
        let key = format!("{}-{}", event.time, event.port);
        self.names.get(&key).cloned().unwrap_or_default()
    }

    fn look_up(&mut self, event: &Event) -> String {
        let known = self.known(event);
        if !known.is_empty() || event.port == 0 {
            return known;
        }
        let Some(name) = app_at(event.port) else {
            return String::new();
        };
        let key = format!("{}-{}", event.time, event.port);
        self.names.insert(key, name.clone());
        // The keys start with the time, so the first are the oldest.
        while self.names.len() > 2000 {
            self.names.pop_first();
        }
        let pairs = self.names.iter();
        let pairs = pairs.map(|(k, v)| (k.as_bytes().to_vec(), text(v)));
        save(&self.file, &json::dumps(&Node::Object(pairs.collect())));
        name
    }
}

// ---- the state ----

struct Feed<'a> {
    paths: &'a UserPaths,
    /// The widget's own folder: its manifest has the version of the files on disk.
    plugin: Option<PathBuf>,
    apps: Apps,
    day: String,
    counts: [i64; ACTIONS.len()],
    attachments: i64,
    /// Newest first.
    recent: Vec<Event>,
    status: [String; 3],
    health: Node,
}

impl<'a> Feed<'a> {
    fn new(paths: &'a UserPaths, plugin: Option<&str>) -> Feed<'a> {
        let mut feed = Feed {
            paths,
            plugin: plugin.map(PathBuf::from),
            apps: Apps::new(),
            day: time::today(),
            counts: [0; ACTIONS.len()],
            attachments: 0,
            recent: Vec::new(),
            status: Default::default(),
            health: Node::Null,
        };
        for mut event in logged(paths) {
            event.app = feed.apps.known(&event);
            feed.add(event);
        }
        feed.poll_status();
        feed.poll_health();
        feed
    }

    fn add(&mut self, event: Event) {
        if event.day() == self.day {
            let action = ACTIONS.iter().position(|a| *a == event.action);
            self.counts[action.expect("one of them")] += 1;
            if !event.test {
                self.attachments += event.attachments;
            }
        }
        self.recent.insert(0, event);
        self.recent.truncate(RECENT);
    }

    /// Takes what is new in the log; whether anything changed.
    fn poll_log(&mut self, log: &mut Log) -> bool {
        let today = time::today();
        let mut changed = today != self.day;
        if changed {
            (self.day, self.counts, self.attachments) = (today, [0; ACTIONS.len()], 0);
        }
        for mut event in log.new_events() {
            event.app = self.apps.look_up(&event);
            self.add(event);
            changed = true;
        }
        changed
    }

    fn poll_status(&mut self) -> bool {
        let unit = Path::new("/etc/systemd/system/ai-dlp-proxy.service");
        let unit = self.paths.fixed(&unit.display().to_string());
        let now = if unit.exists() {
            let proxy = services::shown_state("ai-dlp-proxy");
            let log = self.paths.events.parent().is_some_and(Path::exists);
            let error = if log || proxy != "active" {
                ""
            } else {
                "event log missing"
            };
            let routing = services::shown_state("ai-dlp-firewall");
            [proxy, routing, error.to_string()]
        } else {
            ["missing".into(), "missing".into(), String::new()]
        };
        let changed = now != self.status;
        self.status = now;
        changed
    }

    fn poll_health(&mut self) -> bool {
        let manifest = self.plugin.as_ref().map(|dir| dir.join("manifest.json"));
        let manifest = manifest.and_then(|file| read_json(&file));
        let widget = manifest.as_ref().and_then(|m| get(m, "version"));
        let now = object([
            ("version", text(aidlp_scan::VERSION)),
            ("latest", text(latest_version())),
            ("caTrusted", Node::Bool(services::ca_is_trusted(self.paths))),
            ("reveal", Node::Bool(services::reveal_is_on(self.paths))),
            ("widgetVersion", text(bounded(widget, 20))),
        ]);
        let changed = now != self.health;
        self.health = now;
        changed
    }

    fn state(&mut self) -> Node {
        let [proxy, routing, error] = &self.status;
        let mut counts: Vec<_> = ACTIONS
            .iter()
            .zip(self.counts)
            .map(|(a, n)| (a.as_bytes().to_vec(), number(n)))
            .collect();
        counts.push((b"attachments".to_vec(), number(self.attachments)));
        let recent = self.recent.iter().map(Event::json).collect();
        let state = object([
            ("installed", Node::Bool(proxy != "missing")),
            ("proxy", text(proxy)),
            ("firewall", text(routing)),
            ("counts", Node::Object(counts)),
            ("recent", Node::Array(recent)),
            ("error", text(error)),
        ]);
        match (state, self.health.clone()) {
            (Node::Object(mut all), Node::Object(health)) => {
                all.extend(health);
                Node::Object(all)
            }
            (state, _) => state,
        }
    }
}

/// The latest release on GitHub, asked every six hours at most; empty when it is not known.
/// `AI_DLP_CHECK_UPDATES=0`: never asked.
fn latest_version() -> String {
    let file = cache_dir().join("latest.json");
    let cached = read_json(&file).unwrap_or(Node::Null);
    let latest = bounded(get(&cached, "latest"), 20);
    let checked = count(get(&cached, "checked"));
    let now = time::now_ms();
    let off = crate::env::var("AI_DLP_CHECK_UPDATES").is_some_and(|v| v == "0");
    if off || (0..LATEST_EVERY_MS).contains(&(now - checked)) {
        return latest;
    }
    let latest = services::latest_version()
        .filter(|v| {
            v.starts_with(|c: char| c.is_ascii_digit())
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        })
        .unwrap_or(latest);
    let record = object([("checked", number(now)), ("latest", text(&latest))]);
    save(&file, &json::dumps(&record));
    latest.chars().take(20).collect()
}

fn watch_requests(paths: &UserPaths, plugin: Option<&str>, sync_logs: bool, mut out: Out) -> i32 {
    let mut log = Log::at_end(&paths.events);
    let mut feed = Feed::new(paths, plugin);
    let (mut status, mut health) = (Instant::now(), Instant::now());
    let mut changed = true;
    loop {
        if changed {
            let state = feed.state();
            out.line(json::dumps(&state));
        }
        // The shell that reads this has gone (it may be long before there is more to say).
        if out.closed() || reader_gone() {
            return out.exit_code(0);
        }
        std::thread::sleep(POLL);
        changed = feed.poll_log(&mut log);
        if status.elapsed() >= STATUS_EVERY {
            status = Instant::now();
            changed |= feed.poll_status();
            if sync_logs {
                sync_loose_log(paths);
            }
        }
        if health.elapsed() >= HEALTH_EVERY {
            health = Instant::now();
            changed |= feed.poll_health();
        }
    }
}

/// Whether stdout is a pipe nobody reads any more.
fn reader_gone() -> bool {
    let mut fd = libc::pollfd {
        fd: 1,
        events: 0,
        revents: 0,
    };
    // SAFETY: one pollfd of ours, and no waiting.
    let n = unsafe { libc::poll(&mut fd, 1, 0) };
    n > 0 && fd.revents & libc::POLLERR != 0
}

// ---- one request ----

fn read_record(paths: &UserPaths, id: &str) -> Result<Node, String> {
    if !is_id(id) {
        return Err("invalid request id".into());
    }
    let file = paths.requests_dir.join(format!("{id}.json"));
    let raw = std::fs::read(&file).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => {
            "not stored any more (only the last requests are kept)".to_string()
        }
        std::io::ErrorKind::PermissionDenied => {
            "no permission to read stored requests (re-run the installer)".to_string()
        }
        _ => format!("could not read the stored request: {e}"),
    })?;
    match json::parse(&raw).map(|doc| doc.collapse_dups()) {
        Ok(record @ Node::Object(_)) => Ok(record),
        _ => Err("could not read the stored request: it is not JSON".into()),
    }
}

/// The redactions of a stored request that can be marked: (marker, fingerprint).
fn markable(record: &Node) -> Vec<(String, String)> {
    let Some(Node::Array(all)) = get(record, "redactions") else {
        return Vec::new();
    };
    all.iter()
        .map(|r| (bounded(get(r, "marker"), 200), bounded(get(r, "fp"), 100)))
        .collect()
}

fn detail(paths: &UserPaths, id: &str) -> Node {
    let record = match read_record(paths, id) {
        Ok(record) => record,
        Err(why) => return object([("error", text(why))]),
    };
    let body = match get(&record, "body") {
        Some(Node::Str(body)) => Some(String::from_utf8_lossy(body).into_owned()),
        _ => None,
    };
    let (changes, total) = changes(body.as_deref().unwrap_or_default(), &markable(&record));
    let distinct = changes.len() as i64;
    let file = paths.requests_dir.join(format!("{id}.json"));
    object([
        ("method", text(bounded(get(&record, "method"), 10))),
        ("host", text(bounded(get(&record, "host"), 253))),
        ("path", text(bounded(get(&record, "path"), 2000))),
        ("stored", Node::Bool(body.is_some())),
        (
            "changes",
            Node::Array(changes.into_iter().take(MAX_CHANGES).collect()),
        ),
        ("total", number(total)),
        ("distinct", number(distinct)),
        ("file", text(file.display().to_string())),
    ])
}

fn strings(node: &Node, out: &mut Vec<String>) {
    match node {
        Node::Str(s) => out.push(String::from_utf8_lossy(s).into_owned()),
        Node::Array(items) => items.iter().for_each(|v| strings(v, out)),
        Node::Object(pairs) => pairs.iter().for_each(|(_, v)| strings(v, out)),
        _ => {}
    }
}

fn marker() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| {
        Rx::text(r"\[REDACTED:([A-Za-z0-9_.\-]{1,64})(?::[0-9a-f]{4})?\]")
            .expect("the pattern compiles")
    })
}

/// Each run of white space as one space.
fn squash(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c.is_whitespace() {
            true if out.ends_with(' ') => {}
            true => out.push(' '),
            false => out.push(c),
        }
    }
    out
}

/// The end of `s`, or its start, for one side of a redaction: "…" where more was cut.
fn beside(s: &str, before: bool) -> String {
    let window: String = if before {
        let mut last: Vec<char> = s.chars().rev().take(2 * CONTEXT).collect();
        last.reverse();
        last.into_iter().collect()
    } else {
        s.chars().take(2 * CONTEXT).collect()
    };
    let more = window.len() < s.len();
    let near = squash(&window);
    let n = near.chars().count();
    if n <= CONTEXT && !more {
        return near;
    }
    if before {
        let kept: String = near.chars().skip(n.saturating_sub(CONTEXT)).collect();
        format!("…{}", kept.trim_start())
    } else {
        let kept: String = near.chars().take(CONTEXT).collect();
        format!("{}…", kept.trim_end())
    }
}

/// Each redaction in the texts of a stored body, with a little of the text around it, and how
/// many there are in all. The same one with the same text around it (a conversation is sent
/// again at each turn) is listed once, with its count.
fn changes(body: &str, markable: &[(String, String)]) -> (Vec<Node>, i64) {
    let mut texts = Vec::new();
    match json::parse(body.as_bytes()) {
        Ok(doc) => strings(&doc, &mut texts),
        Err(_) => texts.push(body.to_string()),
    }
    let mut found: Counter<[String; 4]> = Counter::default();
    for t in &texts {
        for m in marker().captures_iter(t.as_bytes()).unwrap_or_default() {
            let (rule, at) = (m.get(1).expect("the rule"), m.span());
            let key = [
                t[rule.0..rule.1].to_string(),
                t[at.0..at.1].to_string(),
                beside(&t[..at.0], true),
                beside(&t[at.1..], false),
            ];
            found.add(key, 1);
        }
    }
    let total = i64::try_from(found.total()).unwrap_or(i64::MAX);
    let all = found.iter().map(|([rule, marker, before, after], n)| {
        let known = markable.iter().any(|(m, _)| m == marker);
        object([
            ("rule", text(rule)),
            ("marker", text(marker)),
            ("before", text(before)),
            ("after", text(after)),
            ("count", Node::Int(n.to_string())),
            ("allowable", Node::Bool(known)),
        ])
    });
    (all.collect(), total)
}

/// The value itself is not needed: the stored request has its fingerprint.
fn allow_marker(paths: &UserPaths, id: &str, marker: &str) -> Node {
    let answer = |ok: bool, message: String| {
        let message: String = message.chars().take(200).collect();
        object([("ok", Node::Bool(ok)), ("message", text(message))])
    };
    let record = match read_record(paths, id) {
        Ok(record) => record,
        Err(why) => return answer(false, why),
    };
    let is_fp = |fp: &str| fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_hexdigit());
    let known = markable(&record);
    let Some((_, fp)) = known.iter().find(|(m, fp)| m == marker && is_fp(fp)) else {
        let why = "this redaction cannot be marked (a listed secret, or an old request)";
        return answer(false, why.into());
    };
    let argv = elevate::admin_argv("allow-values", &["--fp".into(), fp.into()]);
    let Some(pkexec) = which_on_path("pkexec") else {
        return answer(false, "pkexec not found".into());
    };
    let mut cmd = Command::new(pkexec);
    cmd.args(argv);
    match capture(&mut cmd, Some(b""), Duration::from_secs(300)) {
        Err(e) => answer(false, format!("could not run pkexec: {e}")),
        Ok(ran) => {
            let said = if ran.stdout.is_empty() {
                &ran.stderr
            } else {
                &ran.stdout
            };
            let said = String::from_utf8_lossy(said);
            let last = said.trim().lines().last().unwrap_or_default();
            answer(ran.code() == Some(0), last.to_string())
        }
    }
}

// ---- the week ----

fn history(paths: &UserPaths) -> Node {
    // Noon: a day later or earlier is the next or the last date, also when clocks change.
    let now = time::now_ms();
    let noon = time::local(now).map_or(now, |tm| {
        now + (12 - i64::from(tm.hour)) * 3_600_000 - i64::from(tm.minute) * 60_000
    });
    let mut days: Vec<(String, [i64; 2])> = (0..7)
        .rev()
        .filter_map(|ago| time::local(noon - ago * 86_400_000))
        .map(|tm| (time::fmt_ymd(&tm), [0, 0]))
        .collect();
    let (mut rules, mut hosts) = (Counter::<String>::default(), Counter::<String>::default());
    for event in logged(paths).into_iter().filter(|e| !e.test) {
        let day = event.day();
        let Some((_, counts)) = days.iter_mut().find(|(d, _)| *d == day) else {
            continue;
        };
        match event.action {
            "allowed" => counts[0] += 1,
            "redacted" => counts[1] += 1,
            _ => {}
        }
        for (rule, n) in &event.rules {
            rules.add(rule.clone(), i128::from(*n));
        }
        if event.action == "redacted" {
            hosts.add(event.host, 1);
        }
    }
    let top = |counter: &Counter<String>| {
        let most = counter.most_common(8).into_iter();
        let most = most
            .map(|(name, n)| object([("name", text(name)), ("count", Node::Int(n.to_string()))]));
        Node::Array(most.collect())
    };
    let days = days.iter().map(|(date, [allowed, redacted])| {
        object([
            ("date", text(date)),
            ("allowed", number(*allowed)),
            ("redacted", number(*redacted)),
        ])
    });
    object([
        ("days", Node::Array(days.collect())),
        ("rules", top(&rules)),
        ("hosts", top(&hosts)),
    ])
}

// ---- the loose-pattern log ----

/// Appends the whole lines of the proxy's loose-pattern log that were not copied yet to
/// ~/ai-dlp-logs/loose-hits.jsonl; how many. What was read (the file's inode, and how far) is
/// in ~/ai-dlp-logs/.loose-offset.
fn sync_loose_log(paths: &UserPaths) -> usize {
    copy_loose_log(
        &paths.requests_dir.join("loose.jsonl"),
        &home().join("ai-dlp-logs"),
    )
    .unwrap_or(0)
}

fn copy_loose_log(log: &Path, to: &Path) -> std::io::Result<usize> {
    use std::os::unix::fs::DirBuilderExt;
    let mut file = File::open(log)?;
    let now = file.metadata()?;
    let mark = to.join(".loose-offset");
    let read = std::fs::read_to_string(&mark).unwrap_or_default();
    let read: Vec<u64> = read.split(' ').flat_map(|n| n.trim().parse()).collect();
    let at = match read[..] {
        [ino, at] if ino == now.ino() && at <= now.len() => at,
        _ => 0, // another file (rotated), or none read before
    };
    if at == now.len() {
        return Ok(0);
    }
    file.seek(SeekFrom::Start(at))?;
    let mut chunk = Vec::new();
    file.take(5_000_000).read_to_end(&mut chunk)?;
    let whole = chunk.iter().rposition(|b| *b == b'\n').map_or(0, |n| n + 1);
    chunk.truncate(whole);
    if chunk.is_empty() {
        return Ok(0);
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(to)?;
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(to.join("loose-hits.jsonl"))?
        .write_all(&chunk)?;
    save(
        &mark,
        format!("{} {}\n", now.ino(), at + whole as u64).as_bytes(),
    );
    Ok(chunk.iter().filter(|b| **b == b'\n').count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_loose_log_is_copied_once_and_followed_when_it_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let (log, home) = (dir.path().join("loose.jsonl"), dir.path().join("home"));
        let copy = || copy_loose_log(&log, &home).unwrap();
        assert!(copy_loose_log(&log, &home).is_err());
        // The last line is still being written.
        std::fs::write(&log, "{\"n\": 1}\n{\"n\": 2}\n{\"n\": 3").unwrap();
        assert_eq!((copy(), copy()), (2, 0));
        let mut more = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        more.write_all(b"}\n").unwrap();
        assert_eq!((copy(), copy()), (1, 0));
        std::fs::rename(&log, dir.path().join("loose.jsonl.1")).unwrap();
        std::fs::write(&log, "{\"n\": 4}\n").unwrap();
        assert_eq!(copy(), 1);
        let copied = home.join("loose-hits.jsonl");
        let want = "{\"n\": 1}\n{\"n\": 2}\n{\"n\": 3}\n{\"n\": 4}\n";
        assert_eq!(std::fs::read_to_string(&copied).unwrap(), want);
        assert_eq!(std::fs::metadata(&copied).unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn text_beside_a_redaction_is_short() {
        assert_eq!(beside("a \n\t b", true), "a b");
        let long = "word ".repeat(100);
        let before = beside(&long, true);
        assert!(before.starts_with('…') && before.ends_with("word "));
        assert!(before.chars().count() <= CONTEXT + 1);
        let after = beside(&long, false);
        assert!(after.starts_with("word") && after.ends_with('…'));
        assert!(after.chars().count() <= CONTEXT + 1);
    }

    #[test]
    fn apps_by_their_process() {
        for (comm, name) in [
            ("claude", "Claude Code"),
            ("codex", "Codex"),
            ("code-oss", "VS Code"),
            ("python3.13", "Python"),
            ("something", "something"),
        ] {
            assert_eq!(app_name(comm), name);
        }
        // Our own connection, to a listener of ours.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert!(app_at(open.local_addr().unwrap().port()).is_some());
    }

    #[test]
    fn a_log_is_read_as_it_grows_and_when_it_is_another_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("events.jsonl");
        let line = |host: &str| format!("{{\"action\":\"allowed\",\"host\":\"{host}\"}}\n");
        let hosts = |log: &mut Log| -> Vec<String> {
            log.new_events().into_iter().map(|e| e.host).collect()
        };
        let mut log = Log::at_end(&file);
        assert!(hosts(&mut log).is_empty());
        std::fs::write(&file, line("a")).unwrap();
        assert_eq!(hosts(&mut log), ["a"]);
        let mut more = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .unwrap();
        more.write_all(line("b").as_bytes()).unwrap();
        more.write_all(b"not json\n{\"action\":").unwrap();
        assert_eq!(hosts(&mut log), ["b"]);
        more.write_all(b"\"refused\",\"host\":\"c\"}\n").unwrap();
        assert_eq!(hosts(&mut log), ["c"]);
        std::fs::rename(&file, dir.path().join("events.jsonl.1")).unwrap();
        std::fs::write(&file, line("d")).unwrap();
        assert_eq!(hosts(&mut log), ["d"]);
        assert!(hosts(&mut Log::at_end(&file)).is_empty());
    }
}
