//! Learned secrets: 0.6.0's `LearnedSecrets` (core/ai_dlp.py). A value a rule found once is
//! remembered per local account (uid; an unidentified account is -1, as 0.6.0 keys None),
//! and redacted wherever it appears in that account's later requests, with the same
//! marker. Kept per account so one user cannot probe another's secrets.
//!
//! The file is 0.6.0's, byte for byte: `<state>/learned.json`, `json.dump` of
//! `{"<uid>": [[rule, value, time], ...], ...}` (ASCII, Python's separators and float
//! repr), oldest first per account, written owner-only (0600) through
//! `.learned.json.<pid>.tmp` and a rename. Reading it is 0.6.0's `_load`: a missing or
//! malformed file is empty; an item is kept when it is `[str, str, number]`, younger than
//! LEARN_TTL, and `learnable` (which drops what an earlier version learned by mistake).
//!
//! Saving is 0.6.0's: at most every LEARN_SAVE_EVERY seconds when something was learned,
//! and once more when the proxy is stopped (SIGTERM, SIGINT: [`save_on_exit`]). Here a timer
//! saves too ([`flush_loop`]), so a value learned just after a save is not left unsaved
//! until the next one.
//!
//! Unlike 0.6.0, which reads the file only at start, it is read again when it changes on
//! disk, under the (mtime, size, inode) rule of the other inputs ([`crate::inputs`]): a
//! value removed from it is forgotten. What was learned since the last save is kept across
//! such a read (it is not in the file yet).
//!
//! Bounds: LEARN_MAX values per account (0.6.0 applies it when it learns; here also on
//! read), at most [`MAX_ACCOUNTS`] accounts (the one that learned least recently goes), a
//! file larger than [`FILE_MAX`] is not read. Learned values never appear in a log line.

use crate::inputs::{FileStamp, settled, stamp};
use crate::log;
use crate::lru::Ordered;
use aidlp_scan::json::{self, Node};
use aidlp_scan::pypatterns as pp;
use aidlp_scan::pyre::Rx;
use aidlp_scan::text::{decode_surrogateescape, py_chars, py_len};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A learned value and the rule that found it (the value in surrogatepass form).
pub(crate) type Pair = (String, Vec<u8>);

/// One account's values, oldest first, with the time each was (last) learned.
type Values = Ordered<Pair, f64>;

/// Every account's values, in 0.6.0's order (as first learned, or as in the file).
type Accounts = Ordered<i64, Values>;

/// A value found once is redacted everywhere for this long (seconds).
const LEARN_TTL: f64 = pp::LEARN_TTL as f64;
/// Values per account.
const LEARN_MAX: usize = pp::LEARN_MAX as usize;
/// Seconds between saves.
const LEARN_SAVE_EVERY: f64 = pp::LEARN_SAVE_EVERY as f64;
/// Accounts kept (0.6.0 has no limit).
pub(crate) const MAX_ACCOUNTS: usize = 256;
/// The largest file read (0.6.0 has no limit): LEARN_MAX values of about 50 bytes for each of
/// MAX_ACCOUNTS accounts is about 64 MiB.
pub(crate) const FILE_MAX: u64 = 64 << 20;
/// Values learned since the last save that are kept for a read of a changed file: at most
/// this many, the oldest dropped first.
const PENDING_MAX: usize = 4 * LEARN_MAX;

/// 0.6.0's key for an account: the uid, or -1 for an unidentified one.
pub(crate) fn account_key(uid: Option<u32>) -> i64 {
    uid.map_or(-1, i64::from)
}

fn audit_words() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx::pat(&pp::_AUDIT_WORDS).expect("the pattern compiles"))
}

/// `learnable(value)`: distinctive enough to redact everywhere: ID numbers, 8+ characters,
/// or 6+ with three kinds of character. A short or plain value a rule matched by mistake
/// (pwd=test) is redacted where it was found, but not remembered. A pattern that fails
/// (a regex engine limit) counts as not learnable.
pub(crate) fn learnable(value: &[u8]) -> bool {
    let check = || -> Result<bool, String> {
        if aidlp_scan::rules::not_a_secret_value(value).map_err(|e| e.message)? {
            return Ok(false);
        }
        if aidlp_scan::present::is_number(value).map_err(|e| e.message)? {
            return Ok(true);
        }
        let len = py_len(value);
        if len < 12 && audit_words().match_at(value, 0).map_err(|e| e.0)?.is_some() {
            return Ok(false);
        }
        let (mut lower, mut upper, mut digit, mut other) = (false, false, false, false);
        for (_, c) in py_chars(value) {
            lower |= c.is_lower();
            upper |= c.is_upper();
            digit |= c.is_digit();
            other |= !c.is_alnum();
        }
        let kinds = [lower, upper, digit, other].iter().filter(|&&k| k).count();
        Ok(len >= 8 || (len >= 6 && kinds >= 3))
    };
    check().unwrap_or(false)
}

/// Seconds since the epoch, as `time.time()`.
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// `int(text)` for an account key: optional white space, an optional sign, digits (with
/// single underscores between them). None for anything else (0.6.0 then fails to start).
fn python_int(text: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(text)
        .ok()?
        .trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (sign, digits) = match text.as_bytes().first()? {
        b'-' => (-1, &text[1..]),
        b'+' => (1, &text[1..]),
        _ => (1, text),
    };
    let ok = !digits.is_empty()
        && !digits.starts_with('_')
        && !digits.ends_with('_')
        && !digits.contains("__")
        && digits.bytes().all(|b| b.is_ascii_digit() || b == b'_');
    if !ok {
        return None;
    }
    let n: i64 = digits.replace('_', "").parse().ok()?;
    Some(sign * n)
}

/// An item's time, for `isinstance(item[2], (int, float))` (a bool is an int); None for
/// anything else, and for an integer too large for a float (0.6.0 raises there).
fn number(node: &Node) -> Option<f64> {
    match node {
        Node::Float(f) => Some(*f),
        Node::Bool(b) => Some(f64::from(u8::from(*b))),
        Node::Int(text) => text.parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

/// 0.6.0's `_load` of a file's bytes at time `now`, then the bounds.
fn parse(raw: &[u8], now: f64) -> Accounts {
    let mut accounts = Accounts::default();
    // Python reads the file as UTF-8 text (surrogateescape), then json.loads(str): a BOM
    // or a NUL is not JSON there (json.loads(bytes) would take them as another encoding).
    let bom = [&[0xEF, 0xBB, 0xBF][..], &[0xFF, 0xFE], &[0xFE, 0xFF]]
        .iter()
        .any(|b| raw.starts_with(b));
    if bom || raw.contains(&0) {
        return accounts;
    }
    let Ok(Node::Object(pairs)) =
        json::parse(&decode_surrogateescape(raw)).map(|n| n.collapse_dups())
    else {
        return accounts;
    };
    for (key, items) in pairs {
        let Some(uid) = python_int(&key) else {
            continue;
        };
        let mut values = Values::default();
        if let Node::Array(items) = items {
            for item in items {
                let Node::Array(item) = item else { continue };
                let [Node::Str(rule), Node::Str(value), t] = item.as_slice() else {
                    continue;
                };
                let (Ok(rule), Some(t)) = (String::from_utf8(rule.clone()), number(t)) else {
                    continue;
                };
                if now - t < LEARN_TTL && learnable(value) {
                    values.set((rule, value.clone()), t);
                }
            }
        }
        if !values.is_empty() {
            accounts.set(uid, values);
        }
    }
    bound(&mut accounts);
    accounts
}

/// LEARN_MAX values per account, the oldest dropped; at most MAX_ACCOUNTS accounts, the
/// one whose newest value is oldest dropped.
fn bound(accounts: &mut Accounts) {
    let keys: Vec<i64> = accounts.iter().map(|(k, _)| *k).collect();
    for key in keys {
        if let Some(values) = accounts.get_mut(&key) {
            values.trim(LEARN_MAX);
        }
    }
    while accounts.len() > MAX_ACCOUNTS {
        let newest = |values: &Values| values.iter().map(|(_, t)| *t).fold(f64::MIN, f64::max);
        let stalest = accounts
            .iter()
            .min_by(|a, b| newest(a.1).total_cmp(&newest(b.1)))
            .map(|(k, _)| *k);
        match stalest {
            Some(key) => accounts.remove(&key),
            None => break,
        };
    }
}

/// The file's bytes for these accounts: `json.dump(data, f)` of 0.6.0's `save`.
fn serialize(accounts: &Accounts) -> Vec<u8> {
    let data = accounts
        .iter()
        .map(|(uid, values)| {
            let items = values
                .iter()
                .map(|((rule, value), t)| {
                    Node::Array(vec![
                        Node::Str(rule.as_bytes().to_vec()),
                        Node::Str(value.clone()),
                        Node::Float(*t),
                    ])
                })
                .collect();
            (uid.to_string().into_bytes(), Node::Array(items))
        })
        .collect();
    json::dumps(&Node::Object(data))
}

/// A digest of a file's bytes, to tell a read of the file as it was last seen (our own
/// write within its mtime tick) from a change.
fn digest(raw: &[u8]) -> u64 {
    use std::hash::{DefaultHasher, Hasher};
    let mut h = DefaultHasher::new();
    h.write(raw);
    h.finish()
}

/// Writes `path` as 0.6.0 does: `.<name>.<pid>.tmp` beside it, new (O_EXCL, O_NOFOLLOW),
/// mode 0600, then renamed over `path`. Here the file is also synced before the rename, and
/// the temporary file removed when anything fails.
fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut name = OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".{}.tmp", std::process::id()));
    let tmp = path.with_file_name(name);
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    let done = f
        .write_all(data)
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// The file as last read or written.
struct Seen {
    stamp: Option<FileStamp>,
    /// It may be kept without reading the file again ([`settled`]).
    keep: bool,
    digest: u64,
}

#[derive(Default)]
struct State {
    accounts: Accounts,
    /// What was learned since the last save, in order: (account, pair, time).
    pending: Vec<(i64, Pair, f64)>,
    dirty: bool,
    /// When the last save was tried (0.6.0's `_saved`, 0.0 at start).
    saved: f64,
    seen: Option<Seen>,
    /// The stamp of the file when it last could not be read (logged once per stamp).
    warned: Option<Option<FileStamp>>,
}

/// 0.6.0's `LearnedSecrets`, read again when its file changes (the module's doc).
pub(crate) struct Learned {
    path: PathBuf,
    state: Mutex<State>,
}

impl Learned {
    /// The values in `path` (`<state>/learned.json`), read now.
    pub(crate) fn new(path: PathBuf) -> Learned {
        let learned = Learned {
            path,
            state: Mutex::new(State::default()),
        };
        learned.read_if_changed(&mut learned.lock(), now());
        learned
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `current(uid)`: the account's values, oldest first, without those older than
    /// LEARN_TTL (forgotten now).
    pub(crate) fn current(&self, uid: Option<u32>) -> Vec<Pair> {
        let now = now();
        let mut s = self.lock();
        self.read_if_changed(&mut s, now);
        let Some(values) = s.accounts.get_mut(&account_key(uid)) else {
            return Vec::new();
        };
        let cutoff = now - LEARN_TTL;
        let gone = values.retain(|_, t| *t >= cutoff || t.is_nan());
        let pairs = values.iter().map(|(p, _)| p.clone()).collect();
        if gone > 0 {
            s.dirty = true;
        }
        pairs
    }

    /// `add(uid, pairs)`: each pair learned now (moved to the end if it was known), the
    /// account trimmed to LEARN_MAX, then saved if the last save is LEARN_SAVE_EVERY ago.
    pub(crate) fn add(&self, uid: Option<u32>, pairs: Vec<Pair>) {
        if pairs.is_empty() {
            return;
        }
        let now = now();
        let mut s = self.lock();
        self.read_if_changed(&mut s, now);
        let key = account_key(uid);
        let State {
            accounts, pending, ..
        } = &mut *s;
        let values = accounts.entry(key, Values::default, false);
        for pair in pairs {
            values.set_last(pair.clone(), now);
            pending.push((key, pair, now));
        }
        values.trim(LEARN_MAX);
        if pending.len() > PENDING_MAX {
            pending.drain(..pending.len() - PENDING_MAX);
        }
        bound(accounts);
        s.dirty = true;
        self.save_locked(&mut s, false, now);
    }

    /// `save(force)`: written when something changed and, unless `force`, the last save
    /// is LEARN_SAVE_EVERY ago. A failure is logged (as 0.6.0: "could not save learned
    /// secrets"), and tried again at the next change.
    pub(crate) fn save(&self, force: bool) {
        let now = now();
        self.save_locked(&mut self.lock(), force, now);
    }

    fn save_locked(&self, s: &mut State, force: bool, now: f64) {
        if !s.dirty || (!force && now - s.saved < LEARN_SAVE_EVERY) {
            return;
        }
        s.saved = now;
        s.dirty = false;
        let data = serialize(&s.accounts);
        match write_atomic(&self.path, &data) {
            Ok(()) => {
                s.pending.clear();
                let stamp = stamp(&self.path);
                s.seen = Some(Seen {
                    keep: settled(&stamp),
                    stamp,
                    digest: digest(&data),
                });
            }
            Err(e) => log::line(format_args!("ai-dlp: could not save learned secrets: {e}")),
        }
    }

    /// Reads the file again when it is not as last seen (its stamp changed, or it changed
    /// within the last second): its values, then what was learned since the last save. A
    /// file that cannot be read leaves the values as they are.
    fn read_if_changed(&self, s: &mut State, now: f64) {
        let st = stamp(&self.path);
        if s.seen
            .as_ref()
            .is_some_and(|seen| seen.keep && seen.stamp == st)
        {
            return;
        }
        let raw = match read_capped(&self.path) {
            Ok(raw) => raw,
            Err(why) => {
                if s.warned != Some(st) {
                    s.warned = Some(st);
                    log::line(format_args!(
                        "ai-dlp: cannot read {} ({why}); keeping the learned values as they are",
                        self.path.display()
                    ));
                }
                return;
            }
        };
        s.warned = None;
        let digest = digest(&raw);
        let keep = settled(&st);
        if s.seen.as_ref().is_some_and(|seen| seen.digest == digest) {
            s.seen = Some(Seen {
                stamp: st,
                keep,
                digest,
            });
            return;
        }
        let mut accounts = parse(&raw, now);
        for (key, pair, t) in &s.pending {
            accounts
                .entry(*key, Values::default, false)
                .set_last(pair.clone(), *t);
        }
        bound(&mut accounts);
        s.accounts = accounts;
        s.seen = Some(Seen {
            stamp: st,
            keep,
            digest,
        });
    }
}

/// The file's bytes; a missing file is empty. Larger than FILE_MAX is an error.
fn read_capped(path: &Path) -> Result<Vec<u8>, String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mut raw = Vec::new();
    file.take(FILE_MAX + 1)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() as u64 > FILE_MAX {
        return Err(format!("larger than {} MiB", FILE_MAX >> 20));
    }
    Ok(raw)
}

/// Saves every LEARN_SAVE_EVERY seconds what was learned since the last save (off the
/// runtime).
pub(crate) async fn flush_loop(learned: Arc<Learned>) {
    let mut tick = tokio::time::interval(Duration::from_secs_f64(LEARN_SAVE_EVERY));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let learned = learned.clone();
        let _ = tokio::task::spawn_blocking(move || learned.save(false)).await;
    }
}

/// The write end of the pipe the stop signals are reported on.
static SIGNAL_PIPE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

extern "C" fn on_stop_signal(sig: libc::c_int) {
    let byte = sig as u8;
    // SAFETY: write(2) is async-signal-safe; the byte is on this stack frame.
    unsafe {
        libc::write(
            SIGNAL_PIPE.load(std::sync::atomic::Ordering::Relaxed),
            (&raw const byte).cast(),
            1,
        );
    }
}

/// 0.6.0's `done()`: when the proxy is stopped (SIGTERM or SIGINT), what was learned since
/// the last save is saved (within a few seconds), then the signal takes its default course
/// (the process ends by it, as before). A second signal while saving ends it at once.
pub(crate) fn save_on_exit(learned: Arc<Learned>) {
    let mut fds = [-1; 2];
    // SAFETY: pipe2 fills the two descriptors it is given.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return;
    }
    SIGNAL_PIPE.store(fds[1], std::sync::atomic::Ordering::Relaxed);
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: a plain sigaction with a handler that only writes one byte; SA_RESETHAND
        // gives the signal back its default action once it has been caught.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_stop_signal as *const () as libc::sighandler_t;
            action.sa_flags = libc::SA_RESETHAND | libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(sig, &action, std::ptr::null_mut());
        }
    }
    let read_fd = fds[0];
    let spawned = std::thread::Builder::new()
        .name("ai-dlp-stop".into())
        .spawn(move || {
            let mut byte = 0u8;
            // SAFETY: reads one byte into a local.
            let n = unsafe { libc::read(read_fd, (&raw mut byte).cast(), 1) };
            if n != 1 {
                return;
            }
            let sig = libc::c_int::from(byte);
            let (done, wait) = std::sync::mpsc::channel();
            let saver = std::thread::Builder::new()
                .name("ai-dlp-save".into())
                .spawn(move || {
                    learned.save(true);
                    let _ = done.send(());
                });
            if saver.is_ok() {
                let _ = wait.recv_timeout(Duration::from_secs(5));
            }
            // SAFETY: the handler was reset (SA_RESETHAND): raising the signal again gives
            // it its default action.
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
                libc::raise(sig);
            }
        });
    if spawned.is_err() {
        log::line(format_args!(
            "ai-dlp: learned secrets are saved only every {LEARN_SAVE_EVERY} s (no thread \
             for the stop signal)"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("learned-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A password-shaped value made at run time (no rule finds it bare).
    fn secret(n: u64) -> Vec<u8> {
        let mut x = (std::process::id() as u64) << 20 ^ (n << 1 | 1);
        let mut out = Vec::new();
        for set in [
            &b"ABCDEFGHJKLMNPQRSTUVWXYZ"[..],
            b"abcdefghijkmnopqrstuvwxyz",
            b"23456789",
        ] {
            for _ in 0..4 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                out.push(set[(x % set.len() as u64) as usize]);
            }
        }
        out.extend_from_slice(b"#_");
        out
    }

    fn pair(rule: &str, value: Vec<u8>) -> Pair {
        (rule.to_string(), value)
    }

    #[test]
    fn learnable_like_0_6_0() {
        // Checked against 0.6.0's learnable() with /usr/bin/python3 -I (task-2 report).
        for (value, want) in [
            (&b"test"[..], false),
            (b"pwd12345", true),
            (b"sha256", false),
            (b"1.2.3", false),
            (b"2026-01-01", false),
            (b"Ab1!xy", true),
            (b"Ab1xyz", true),
            (b"abc!12", true),
            (b"abcdef", false),
            (b"channels", false),
            (b"fake-key", false),
            (b"abcdefghijklm", true),
            (b"settings.token", true),
            (b"123456789012", true),
            (b"1234", true),
            (b"x\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa91", false),
            (b"\xed\xb2\x80b1!c", false),
            (b"\xc3\x89b1!cd", true),
        ] {
            assert_eq!(learnable(value), want, "{}", String::from_utf8_lossy(value));
        }
    }

    /// The bytes 0.6.0 writes, for a state made of known pairs and times: json.dump with
    /// ASCII escapes, ", " and ": ", Python's float repr, accounts and values in order.
    #[test]
    fn file_bytes_are_0_6_0s() {
        let mut accounts = Accounts::default();
        let mut mine = Values::default();
        mine.set(
            pair("password-assignment", b"Abc\xc3\xa9\"\\\n12".to_vec()),
            1766150000.25,
        );
        mine.set(
            pair("generic-api-key", b"\xed\xb2\x80\xf0\x9f\x98\x80x".to_vec()),
            1766150000.0,
        );
        accounts.set(1000, mine);
        let mut none = Values::default();
        none.set(pair("aws-access-token", b"v".to_vec()), 1e16);
        accounts.set(-1, none);
        accounts.set(7, Values::default());
        // json.dump({"1000": [["password-assignment", "Abc\u00e9\"\\\n12", 1766150000.25],
        //   ["generic-api-key", "\udc80\U0001F600x", 1766150000.0]],
        //   "-1": [["aws-access-token", "v", 1e16]], "7": []}, f)
        let want = concat!(
            r#"{"1000": [["password-assignment", "Abc\u00e9\"\\\n12", 1766150000.25], "#,
            r#"["generic-api-key", "\udc80\ud83d\ude00x", 1766150000.0]], "#,
            r#""-1": [["aws-access-token", "v", 1e+16]], "7": []}"#
        );
        assert_eq!(String::from_utf8(serialize(&accounts)).unwrap(), want);
    }

    #[test]
    fn load_keeps_what_0_6_0_keeps() {
        let dir = scratch("load");
        let path = dir.join("learned.json");
        let t = now() - 10.0;
        let old = now() - LEARN_TTL - 10.0;
        let (a, b, c) = (secret(1), secret(2), secret(3));
        let s = |v: &[u8]| String::from_utf8(v.to_vec()).unwrap();
        let text = format!(
            concat!(
                r#"{{"1000": [["r1", "{a}", {t}], ["r2", "{b}", {old}], ["r3", "pwd=1", {t}], "#,
                r#"["r4", "{c}"], ["r5", 5, {t}], "x", ["r6", "{c}", "{t}"], ["r7", "{c}", true], "#,
                r#"["r1", "{a}", {t2}], ["r8", "{b}", {ti}]], "#,
                r#""-1": [["r9", "{c}", {t}]], " 01_000 ": [["r10", "{c}", {t}]], "#,
                r#""abc": [["r11", "{a}", {t}]], "5": [], "6": [["r2", "{b}", {old}]], "#,
                r#""2": {{}}}}"#
            ),
            a = s(&a),
            b = s(&b),
            c = s(&c),
            t = t,
            t2 = t + 1.0,
            ti = now() as i64,
            old = old,
        );
        std::fs::write(&path, &text).unwrap();
        let learned = Learned::new(path.clone());
        let state = learned.lock();
        let got: Vec<(i64, Vec<(Pair, f64)>)> = state
            .accounts
            .iter()
            .map(|(k, v)| (*k, v.iter().map(|(p, t)| (p.clone(), *t)).collect()))
            .collect();
        // "1000" and " 01_000 " are both int 1000: the later list replaces the earlier one,
        // in the first one's place. "abc" is not an int (0.6.0 fails to start), "5" and "6"
        // are left empty, "2" is not a list.
        assert_eq!(
            got,
            vec![
                (1000, vec![(pair("r10", c.clone()), t)]),
                (-1, vec![(pair("r9", c.clone()), t)]),
            ]
        );
        drop(state);
        // The first "1000" alone: a repeated pair keeps its place and its last time; too old,
        // not learnable, wrong shapes, and a bool time (now - True is old) are dropped; an
        // integer time is read as a float.
        std::fs::write(&path, text.replacen(" 01_000 ", "1001", 1)).unwrap();
        let learned = Learned::new(path.clone());
        assert_eq!(
            learned.current(Some(1000)),
            vec![pair("r1", a.clone()), pair("r8", b.clone())]
        );
        assert_eq!(
            learned
                .lock()
                .accounts
                .get(&1000)
                .unwrap()
                .get(&pair("r1", a)),
            Some(&(t + 1.0))
        );
        assert_eq!(learned.current(None), vec![pair("r9", c.clone())]);
        assert_eq!(learned.current(Some(1001)), vec![pair("r10", c.clone())]);
        // Not JSON, a BOM, a NUL, not an object: nothing.
        for bad in [
            &b"{"[..],
            b"\xef\xbb\xbf{}",
            b"{\"1\": []}\0",
            b"[1, 2]",
            b"",
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(Learned::new(path.clone()).lock().accounts.is_empty());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn writes_owner_only_through_a_temporary_file() {
        let dir = scratch("write");
        let path = dir.join("learned.json");
        let learned = Learned::new(path.clone());
        assert!(!path.exists(), "nothing learned, nothing written");
        learned.add(Some(1000), vec![pair("r", secret(1))]);
        // The first value is saved at once (0.6.0's _saved starts at 0).
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.uid(), unsafe { libc::geteuid() });
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["learned.json"], "no temporary file left");
        // A second within LEARN_SAVE_EVERY waits; a forced save writes it.
        learned.add(Some(1000), vec![pair("r", secret(2))]);
        assert_eq!(Learned::new(path.clone()).current(Some(1000)).len(), 1);
        learned.save(true);
        assert_eq!(
            Learned::new(path.clone()).current(Some(1000)),
            vec![pair("r", secret(1)), pair("r", secret(2))]
        );
        // A leftover temporary file of ours is replaced; a symlink there is not followed.
        let tmp = dir.join(format!(".learned.json.{}.tmp", std::process::id()));
        std::os::unix::fs::symlink(dir.join("elsewhere"), &tmp).unwrap();
        learned.add(Some(1000), vec![pair("r", secret(3))]);
        learned.save(true);
        assert!(!dir.join("elsewhere").exists() && !tmp.exists());
        assert_eq!(Learned::new(path.clone()).current(Some(1000)).len(), 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn per_account_and_bounded() {
        let dir = scratch("bound");
        let learned = Learned::new(dir.join("learned.json"));
        let many: Vec<Pair> = (0..LEARN_MAX as u64 + 3)
            .map(|n| pair("r", secret(n)))
            .collect();
        learned.add(Some(1), many.clone());
        let mine = learned.current(Some(1));
        assert_eq!(mine.len(), LEARN_MAX);
        assert_eq!(mine[0], many[3], "the oldest go first");
        // Learned again: moved to the end, so it outlives the ones after it.
        learned.add(Some(1), vec![many[3].clone(), pair("r", secret(999_999))]);
        let mine = learned.current(Some(1));
        assert_eq!(mine.len(), LEARN_MAX);
        assert_eq!(
            (&mine[0], mine.last()),
            (&many[5], Some(&pair("r", secret(999_999))))
        );
        assert!(learned.current(Some(2)).is_empty() && learned.current(None).is_empty());
        // Accounts: the one that learned least recently goes.
        for uid in 2..=MAX_ACCOUNTS as u32 {
            learned.add(Some(uid), vec![pair("r", secret(u64::from(uid)))]);
        }
        assert_eq!(learned.lock().accounts.len(), MAX_ACCOUNTS);
        learned.add(None, vec![pair("r", secret(7))]);
        assert_eq!(learned.lock().accounts.len(), MAX_ACCOUNTS);
        assert!(learned.current(Some(1)).is_empty());
        assert_eq!(learned.current(None).len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn expired_values_are_forgotten() {
        let dir = scratch("ttl");
        let path = dir.join("learned.json");
        let (a, b) = (secret(1), secret(2));
        let expiring = now() - LEARN_TTL + 0.5;
        std::fs::write(
            &path,
            format!(
                r#"{{"3": [["r", "{}", {expiring}], ["r", "{}", {}]]}}"#,
                String::from_utf8(a).unwrap(),
                String::from_utf8(b.clone()).unwrap(),
                now()
            ),
        )
        .unwrap();
        let learned = Learned::new(path);
        assert_eq!(learned.current(Some(3)).len(), 2);
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(learned.current(Some(3)), vec![pair("r", b)]);
        assert!(
            learned.lock().dirty,
            "the expiry is saved with the next save"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn set_mtime(file: &Path, when: SystemTime) {
        std::fs::File::options()
            .write(true)
            .open(file)
            .unwrap()
            .set_modified(when)
            .unwrap();
    }

    /// The file is read again under the (mtime, size, inode) rule, a change within the last
    /// second at every use; what was learned since the last save survives the read.
    #[test]
    fn edits_on_disk_are_read_again() {
        let dir = scratch("reload");
        let path = dir.join("learned.json");
        let t = now().floor();
        let line = |v: &[u8]| {
            format!(
                r#"{{"4": [["r", "{}", {}]]}}"#,
                String::from_utf8(v.to_vec()).unwrap(),
                t
            )
        };
        let (a, b, c) = (secret(1), secret(2), secret(3));
        let tick = SystemTime::now() - Duration::from_secs(5);
        std::fs::write(&path, line(&a)).unwrap();
        set_mtime(&path, tick);
        let learned = Learned::new(path.clone());
        assert_eq!(learned.current(Some(4)), vec![pair("r", a.clone())]);
        // Same size, same mtime, same inode: an old stamp is kept, not read again.
        std::fs::write(&path, line(&b)).unwrap();
        set_mtime(&path, tick);
        assert_eq!(learned.current(Some(4)), vec![pair("r", a.clone())]);
        // A rename over it (another inode) is read.
        std::fs::write(dir.join("new"), line(&b)).unwrap();
        set_mtime(&dir.join("new"), tick);
        std::fs::rename(dir.join("new"), &path).unwrap();
        assert_eq!(learned.current(Some(4)), vec![pair("r", b.clone())]);
        // Within the last second: read at every use, whatever the stamp.
        let fresh = SystemTime::now();
        std::fs::write(&path, line(&a)).unwrap();
        set_mtime(&path, fresh);
        assert_eq!(learned.current(Some(4)), vec![pair("r", a.clone())]);
        std::fs::write(&path, line(&c)).unwrap();
        set_mtime(&path, fresh);
        assert_eq!(learned.current(Some(4)), vec![pair("r", c.clone())]);
        // Learned but not saved yet (within LEARN_SAVE_EVERY of the first save): kept when
        // the file changes; a value removed from the file is forgotten.
        learned.add(Some(4), vec![pair("r", a.clone())]); // saved at once (the first)
        learned.add(Some(4), vec![pair("r", b.clone())]); // not saved yet
        std::fs::write(&path, r#"{"4": []}"#).unwrap();
        assert_eq!(learned.current(Some(4)), vec![pair("r", b.clone())]);
        // Deleted: only what was not saved yet is left.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(learned.current(Some(4)), vec![pair("r", b.clone())]);
        // The proxy's own write is not taken for an edit: nothing is lost or read twice.
        learned.save(true);
        assert!(learned.lock().pending.is_empty());
        assert_eq!(learned.current(Some(4)), vec![pair("r", b.clone())]);
        // Unreadable: the values stay as they are.
        std::fs::write(&path, vec![b' '; FILE_MAX as usize + 1]).unwrap();
        assert_eq!(learned.current(Some(4)), vec![pair("r", b)]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The one-off check against 0.6.0 (task-2 report): each `in:out` pair of
    /// AIDLP_LEARNED_ROUND_TRIP is read as the proxy reads learned.json, and written to
    /// `out` as the proxy writes it. A Python script compares that with 0.6.0's own.
    #[test]
    #[ignore = "run by hand with AIDLP_LEARNED_ROUND_TRIP set"]
    fn round_trip_files() {
        let list = std::env::var("AIDLP_LEARNED_ROUND_TRIP").expect("AIDLP_LEARNED_ROUND_TRIP");
        for item in list.split(',') {
            let (src, dst) = item.split_once(':').expect("in:out");
            let learned = Learned::new(PathBuf::from(src));
            let data = serialize(&learned.lock().accounts);
            write_atomic(Path::new(dst), &data).unwrap();
        }
    }
}
