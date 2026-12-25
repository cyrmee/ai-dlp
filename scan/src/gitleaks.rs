//! How ai-dlp runs gitleaks: `gitleaks_text` (windows over long stretches), `Gitleaks.scan`
//! (cache, locating findings), `_run_chunked` (chunks, parallel limit) and `Gitleaks.run`
//! (one process, its report) of core/ai_dlp.py.
//!
//! Texts are in surrogatepass form (see text.rs). Python sends gitleaks `_utf8()` of the
//! joined chunk, once for the whole chunk; so does `Runner`.

use crate::cache::Lru;
use crate::json::{self, Node};
use crate::leaks::Rules;
use crate::pool::PASS_LIMIT;
use crate::pypatterns as pp;
use crate::pyre::Rx;
use crate::text::{py_chars, py_len, py_utf8, PyChar};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const STRETCH: usize = pp::GITLEAKS_STRETCH as usize;
const WINDOW: usize = pp::GITLEAKS_WINDOW as usize;
const OVERLAP: usize = pp::GITLEAKS_OVERLAP as usize;
const SLACK: usize = pp::_GITLEAKS_SLACK as usize;
const CHUNK: usize = pp::GITLEAKS_CHUNK as usize;
const PARALLEL: usize = pp::GITLEAKS_PARALLEL as usize;
const CACHE_SIZE: usize = pp::CACHE_SIZE as usize;
/// Most bytes of cached findings (Rust only; Python's cache has an entry limit alone).
pub(crate) const CACHE_BYTES: usize = 16 << 20;
/// `err.decode(errors='replace')[:300]`.
const STDERR_CHARS: usize = 300;

fn blank_line() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx::pat(&pp::_BLANK_LINE).expect("the pattern compiles"))
}

/// `text.isascii()`.
fn is_ascii(text: &[u8]) -> bool {
    text.is_ascii()
}

/// Where each character of `seg` starts in `seg`, and `seg.len()` at the end.
fn char_offsets(seg: &[u8]) -> Vec<usize> {
    let mut offs: Vec<usize> = py_chars(seg).map(|(i, _)| i).collect();
    offs.push(seg.len());
    offs
}

/// `seg.find("\n", start, stop)` in characters, as an index.
fn find_newline(seg: &[u8], offs: &[usize], start: usize, stop: usize) -> Option<usize> {
    let stop = stop.min(offs.len() - 1);
    (start..stop).find(|&i| seg[offs[i]] == b'\n')
}

/// `gitleaks_text(text)`: the text as it is sent to gitleaks. Lengths and positions are in
/// Python characters.
///
/// An error is the regex engine refusing the text (see pyre.rs); Python's version cannot
/// fail, so the caller must not scan with the built-in rules but let Python scan.
pub fn window(text: &[u8]) -> Result<Cow<'_, [u8]>, crate::pyre::Error> {
    if py_len(text) * 4 <= STRETCH {
        return Ok(Cow::Borrowed(text));
    }
    let blanks = blank_line().find_iter(text)?;
    let mut out: Vec<u8> = Vec::with_capacity(text.len() + text.len() / 4);
    let (mut pos, mut changed) = (0, false);
    for (a, b) in blanks.into_iter().chain([(text.len(), text.len())]) {
        let seg = &text[pos..a];
        let width = if is_ascii(seg) { 1 } else { 4 };
        let n = if width == 1 { seg.len() } else { py_len(seg) };
        if n * width > STRETCH {
            let win = (WINDOW - SLACK) / width;
            let step = win - OVERLAP / width;
            let slack = SLACK / width;
            let offs = char_offsets(seg);
            let mut windows: Vec<&[u8]> = Vec::new();
            let mut i = 0;
            loop {
                let end = i + win;
                if end >= n {
                    windows.push(&seg[offs[i]..]);
                    break;
                }
                let stop = match find_newline(seg, &offs, end, end + slack) {
                    Some(nl) => nl + 1,
                    None => end,
                };
                windows.push(&seg[offs[i]..offs[stop]]);
                i += step;
            }
            for (k, w) in windows.iter().enumerate() {
                if k > 0 {
                    out.extend_from_slice(b"\n\n");
                }
                out.extend_from_slice(w);
            }
            changed = true;
        } else {
            out.extend_from_slice(seg);
        }
        out.extend_from_slice(&text[a..b]);
        pos = b;
    }
    Ok(if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(text)
    })
}

/// `candidate in text`, both in surrogatepass form (UTF-8 and a surrogate's 3-byte form
/// are self-synchronizing: a byte match is a match of whole characters).
fn contains(text: &[u8], candidate: &[u8]) -> bool {
    memchr::memmem::find(text, candidate).is_some()
}

// ---------------------------------------------------------------- the process

/// How a gitleaks run fails. `Scan` is Python's `ScanError` (the caller scans with the built-in
/// rules and a note); `Other` is anything else Python would raise (OSError, JSONDecodeError, ...),
/// which the proxy answers with its fallback redaction.
#[derive(Debug, Clone, PartialEq)]
pub enum GitleaksError {
    Scan(String),
    Other(String),
}

impl std::fmt::Display for GitleaksError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GitleaksError::Scan(m) | GitleaksError::Other(m) => f.write_str(m),
        }
    }
}

/// A counting semaphore whose urgent waiters go first: a free slot goes to a waiting urgent
/// acquirer (a small request's run) before any other. With one limit for the whole engine,
/// a small request's run would otherwise wait behind every chunk of the big requests in
/// progress (tens of seconds when 20 conversations of 8 MB arrive at once), holding an
/// engine thread all along.
///
/// A request's worker that has run a chunk keeps its slot for its next chunk (`again`)
/// unless an urgent run waits for it, so a request's chunks run one after another on the
/// slots it has. (One place in line per acquisition instead let every request's chunks
/// interleave, and sessions' p95 went from 0.45 s to 1 s. Serving whole requests in arrival
/// order did not help either, 1.15 s: a resent conversation's cheap next turn then waited
/// behind every other session's cold first turn.) A free slot goes to any waiting run.
///
/// Each request has a `Turn`, a place in arrival order. As in the pool, only the oldest
/// request waiting keeps a clock: it starts when an urgent run first takes a slot ahead of
/// it, and once it has run `PASS_LIMIT` that request takes the next free slot ahead of any
/// urgent run; the next one starts with no clock. So a steady stream of small requests
/// cannot keep a big one's chunks waiting (each wait counts toward the proxy's deadline for
/// the whole request), and a small run waits for at most one such turn.
struct Limit {
    state: Mutex<LimitState>,
    cv: Condvar,
}

struct LimitState {
    free: usize,
    urgent_waiting: usize,
    /// The requests with a run waiting (non-urgent), by turn: how many of their runs wait.
    waiting: BTreeMap<u64, usize>,
    next_turn: u64,
    /// When an urgent run first took a slot ahead of the oldest request waiting.
    passed_at: Option<Instant>,
}

impl LimitState {
    /// The oldest request waiting is owed its turn.
    fn owed(&self, now: Instant) -> bool {
        self.passed_at
            .is_some_and(|t| now.duration_since(t) > PASS_LIMIT)
    }

    fn oldest(&self) -> Option<u64> {
        self.waiting.keys().next().copied()
    }
}

/// A request's place among the users of the limit.
struct Turn {
    turn: u64,
    urgent: bool,
}

struct Permit<'a>(&'a Limit);

impl Limit {
    fn new(n: usize) -> Limit {
        Limit {
            state: Mutex::new(LimitState {
                free: n,
                urgent_waiting: 0,
                waiting: BTreeMap::new(),
                next_turn: 0,
                passed_at: None,
            }),
            cv: Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LimitState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A request's place in line (`urgent`: a small request's).
    fn turn(&self, urgent: bool) -> Turn {
        let mut st = self.lock();
        let turn = st.next_turn;
        st.next_turn += 1;
        Turn { turn, urgent }
    }

    fn acquire(&self, turn: &Turn) -> Permit<'_> {
        let mut st = self.lock();
        if turn.urgent {
            st.urgent_waiting += 1;
            while st.free == 0 || st.owed(Instant::now()) {
                st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            st.urgent_waiting -= 1;
            if !st.waiting.is_empty() && st.passed_at.is_none() {
                // passing the oldest request waiting: its clock starts (it waits for it)
                st.passed_at = Some(Instant::now());
                self.cv.notify_all();
            }
        } else {
            *st.waiting.entry(turn.turn).or_insert(0) += 1;
            loop {
                let now = Instant::now();
                let first = st.oldest() == Some(turn.turn);
                if st.free > 0 && (st.urgent_waiting == 0 || (first && st.owed(now))) {
                    break;
                }
                st = match st.passed_at.filter(|_| first && !st.owed(now)) {
                    // woken when it is owed its turn, if no slot frees up before
                    Some(t) => {
                        let owed_at = t + PASS_LIMIT + Duration::from_millis(1);
                        self.cv
                            .wait_timeout(st, owed_at.saturating_duration_since(now))
                            .unwrap_or_else(|e| e.into_inner())
                            .0
                    }
                    None => self.cv.wait(st).unwrap_or_else(|e| e.into_inner()),
                };
            }
            let first = st.oldest() == Some(turn.turn);
            let left = st.waiting.get_mut(&turn.turn).expect("it waits");
            *left -= 1;
            if *left == 0 {
                st.waiting.remove(&turn.turn);
            }
            if first {
                // the oldest request had its turn: the next one starts with no clock, and
                // urgent runs may go again
                st.passed_at = None;
                self.cv.notify_all();
            }
        }
        st.free -= 1;
        Permit(self)
    }

    /// The slot for a request's next run: the one it holds, unless an urgent run waits for it
    /// (or, for an urgent run, a request is owed its turn); then it goes back, and the run
    /// waits for one as `acquire` does.
    fn again<'a>(&'a self, permit: Permit<'a>, turn: &Turn) -> Permit<'a> {
        let keep = {
            let st = self.lock();
            if turn.urgent {
                !st.owed(Instant::now())
            } else {
                st.urgent_waiting == 0
            }
        };
        if keep {
            return permit;
        }
        drop(permit);
        self.acquire(turn)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.lock().free += 1;
        // every waiter looks: an urgent one, if any, takes the slot, unless an owed one does
        self.0.cv.notify_all();
    }
}

/// A finding of gitleaks. `secret` and `matched` are decoded text when gitleaks found it by
/// decoding (base64, hex, `%67`, `\\u0067`); `encoded` is then the stretch of the input that
/// holds it ([`encoded_stretch`]).
#[derive(Debug, PartialEq)]
struct Finding {
    rule: String,
    secret: Vec<u8>,
    matched: Vec<u8>,
    encoded: Option<Vec<u8>>,
}

/// What a scan found: the unique (rule id, literal text), longest first, and the rules of
/// findings that stand nowhere in the texts (the caller then scans with the built-in rules
/// too).
#[derive(Debug, Default)]
pub struct Found {
    pub hits: Vec<(String, Vec<u8>)>,
    pub lost: BTreeSet<String>,
}

/// One entry of the cache: the findings for a text, valid for the rules of `stamp`.
struct Entry {
    stamp: String,
    hits: Vec<(String, Vec<u8>)>,
}

pub struct Runner {
    cmd: Vec<String>,
    /// Scan with the built-in rules (crate::leaks); the program only for a rules file they do
    /// not know.
    builtin: bool,
    timeout: Duration,
    limit: Limit,
    cache: Lru<[u8; 32], Arc<Entry>>,
    stamp: Mutex<Option<String>>,
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl Runner {
    pub fn new(cmd: Vec<String>, timeout: Duration) -> Runner {
        Runner {
            cmd,
            builtin: false,
            timeout,
            limit: Limit::new(PARALLEL),
            cache: Lru::new(CACHE_SIZE, CACHE_BYTES, |_, e: &Arc<Entry>| {
                e.stamp.len()
                    + e.hits
                        .iter()
                        .map(|(r, s)| r.len() + s.len() + 48)
                        .sum::<usize>()
                    + 64
            }),
            stamp: Mutex::new(None),
        }
    }

    /// A runner that scans with the built-in rules, and starts `cmd` only when they cannot read
    /// the rules file.
    pub fn builtin(cmd: Vec<String>, timeout: Duration) -> Runner {
        Runner {
            builtin: true,
            ..Runner::new(cmd, timeout)
        }
    }

    /// Empties the findings cache.
    pub fn clear_cache(&self) {
        self.cache.clear();
    }

    /// (entries, bytes) of the findings cache.
    pub fn cache_stats(&self) -> (usize, usize) {
        (self.cache.len(), self.cache.bytes())
    }

    /// `Gitleaks.scan`: the unique (rule id, literal secret text) found across `texts`,
    /// longest secret first. `config` and `stamp` come from `Gitleaks.current_config()`:
    /// the config file to pass (used when it exists) and a value that changes with the rules.
    /// `urgent`: a small request's, whose runs start ahead of the others waiting (`Limit`).
    pub fn scan(
        &self,
        texts: &[Vec<u8>],
        config: Option<&Path>,
        stamp: &str,
        urgent: bool,
    ) -> Result<Found, GitleaksError> {
        {
            let mut last = self.stamp.lock().unwrap_or_else(|e| e.into_inner());
            if last.as_deref() != Some(stamp) {
                self.cache.clear();
                *last = Some(stamp.to_string());
            }
        }
        let mut keyed: Vec<([u8; 32], &Vec<u8>)> = Vec::new();
        let mut seen = HashSet::new();
        for t in texts {
            let k: [u8; 32] = Sha256::digest(t).into();
            if seen.insert(k) {
                keyed.push((k, t));
            }
        }
        // Results already cached are taken now: the cache can change while this scan runs.
        let mut known: Vec<Option<Arc<Entry>>> = keyed
            .iter()
            .map(|(k, _)| self.cache.get(k).filter(|e| e.stamp == stamp))
            .collect();
        let pending: Vec<usize> = (0..keyed.len()).filter(|&i| known[i].is_none()).collect();
        let mut lost = BTreeSet::new();
        if !pending.is_empty() {
            let ptexts: Vec<&[u8]> = pending.iter().map(|&i| keyed[i].1.as_slice()).collect();
            let rules = self.builtin.then(|| builtin_rules(config, stamp)).flatten();
            let found = self.run_chunked(&ptexts, config, rules.as_deref(), urgent)?;
            let mut per_text: Vec<Vec<(String, Vec<u8>)>> = vec![Vec::new(); pending.len()];
            for f in found {
                let mut place = |candidate: &[u8]| {
                    let mut located = false;
                    for (j, t) in ptexts.iter().enumerate() {
                        if !candidate.is_empty() && contains(t, candidate) {
                            per_text[j].push((f.rule.clone(), candidate.to_vec()));
                            located = true;
                        }
                    }
                    located
                };
                // Readable base64 is among the texts, decoded, and a secret's own encodings are
                // replaced with it: the encoded stretch is for what stands nowhere as text.
                if place(&f.secret) {
                    continue;
                }
                // A form's text as it was sent: its words are joined by "+", so a password
                // seems to run on through them. The same rules read its decoded view.
                if f.secret.contains(&b'+') {
                    let words = f.secret.iter().map(|c| if *c == b'+' { b' ' } else { *c });
                    let words: Vec<_> = words.collect();
                    if keyed.iter().any(|(_, t)| contains(t, &words)) {
                        continue;
                    }
                }
                if !(f.encoded.as_deref().is_some_and(&mut place) || place(&f.matched)) {
                    lost.insert(f.rule);
                }
            }
            for (j, hits) in per_text.into_iter().enumerate() {
                let entry = Arc::new(Entry {
                    stamp: stamp.to_string(),
                    hits,
                });
                // A lost finding is in one of these texts: they are scanned again next time.
                if lost.is_empty() {
                    self.cache.insert(keyed[pending[j]].0, entry.clone());
                }
                known[pending[j]] = Some(entry);
            }
        }
        let mut results: HashSet<(String, Vec<u8>)> = HashSet::new();
        for e in known.into_iter().flatten() {
            results.extend(e.hits.iter().cloned());
        }
        let mut results: Vec<_> = results.into_iter().collect();
        // Python sorts a set by length alone, so equal lengths have no fixed order; this order
        // is at least the same on every run.
        results.sort_by(|a, b| py_len(&b.1).cmp(&py_len(&a.1)).then_with(|| a.cmp(b)));
        Ok(Found {
            hits: results,
            lost,
        })
    }

    /// `_run_chunked`: chunks of about `GITLEAKS_CHUNK` characters, several at once (at most
    /// `GITLEAKS_PARALLEL` across this runner: processes, or working memories of the built-in
    /// rules).
    fn run_chunked(
        &self,
        texts: &[&[u8]],
        config: Option<&Path>,
        rules: Option<&Rules>,
        urgent: bool,
    ) -> Result<Vec<Finding>, GitleaksError> {
        let mut chunks: Vec<Vec<&[u8]>> = Vec::new();
        let (mut cur, mut size): (Vec<&[u8]>, usize) = (Vec::new(), 0);
        for t in texts {
            let n = py_len(t);
            if !cur.is_empty() && size + n > CHUNK {
                chunks.push(std::mem::take(&mut cur));
                size = 0;
            }
            cur.push(t);
            size += n + 2;
        }
        if !cur.is_empty() {
            chunks.push(cur);
        }
        let results: Vec<Mutex<Option<Result<Vec<Finding>, GitleaksError>>>> =
            chunks.iter().map(|_| Mutex::new(None)).collect();
        let next = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let turn = self.limit.turn(urgent);
        let work = || {
            // A worker keeps its slot from one chunk to the next while no one else is owed it.
            let mut permit: Option<Permit> = None;
            loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= chunks.len() || failed.load(Ordering::SeqCst) {
                    return;
                }
                let r = {
                    // The chunk is built only once it may be scanned: waiting workers hold none.
                    permit = Some(match permit.take() {
                        Some(p) => self.limit.again(p, &turn),
                        None => self.limit.acquire(&turn),
                    });
                    let mut joined: Vec<u8> = Vec::new();
                    let mut refused = None;
                    for (k, t) in chunks[i].iter().enumerate() {
                        if k > 0 {
                            joined.extend_from_slice(b"\n\n");
                        }
                        match window(t) {
                            Ok(w) => joined.extend_from_slice(&w),
                            Err(e) => {
                                refused = Some(e);
                                break;
                            }
                        }
                    }
                    match refused {
                        // Not a gitleaks failure: Python's gitleaks_text cannot fail, so the
                        // built-in rules must not stand in; the proxy scans with Python.
                        Some(e) => Err(GitleaksError::Other(format!(
                            "regular expression engine error: {e}"
                        ))),
                        None => {
                            let data = Arc::new(py_utf8(&joined));
                            drop(joined);
                            match rules {
                                Some(rules) => Ok(find(rules, &data)),
                                None => self.run(data, config),
                            }
                        }
                    }
                };
                if r.is_err() {
                    failed.store(true, Ordering::SeqCst);
                }
                *results[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
            }
        };
        std::thread::scope(|s| {
            for _ in 1..PARALLEL.min(chunks.len()) {
                s.spawn(work);
            }
            work();
        });
        let mut found = Vec::new();
        for r in results {
            match r.into_inner().unwrap_or_else(|e| e.into_inner()) {
                Some(Ok(part)) => found.extend(part),
                Some(Err(e)) => return Err(e),
                None => {}
            }
        }
        Ok(found)
    }

    /// `Gitleaks.run`: every finding in `data` (what gitleaks
    /// reads on stdin).
    fn run(
        &self,
        data: Arc<Vec<u8>>,
        config: Option<&Path>,
    ) -> Result<Vec<Finding>, GitleaksError> {
        use GitleaksError::{Other, Scan};
        let Some((program, rest)) = self.cmd.split_first() else {
            return Err(Other("gitleaks command is empty".to_string()));
        };
        let tmp = tempfile::Builder::new()
            .prefix("ai-dlp-")
            .tempdir()
            .map_err(|e| Other(format!("gitleaks could not be started: {e}")))?;
        let report = tmp.path().join("report.json");
        let mut cmd = Command::new(program);
        cmd.args(rest).args([
            "stdin",
            "--no-banner",
            "--log-level",
            "error",
            "--exit-code",
            "0",
            "--report-format",
            "json",
            "--report-path",
        ]);
        cmd.arg(&report);
        if let Some(c) = config.filter(|c| c.exists()) {
            cmd.arg("--config").arg(c);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| Other(format!("gitleaks could not be started: {e}")))?;
        let started = Instant::now();
        let input = data.clone();
        let mut stdin = child.stdin.take();
        let mut stderr = child.stderr.take();
        // Detached threads: a wrapper's own child can keep a pipe open long after gitleaks is
        // gone, and nothing here may wait for that beyond the timeout.
        std::thread::spawn(move || {
            if let Some(mut w) = stdin.take() {
                let _ = w.write_all(&input); // a process that exits early closes the pipe
            }
        });
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(r) = stderr.as_mut() {
                let _ = r.read_to_end(&mut buf);
            }
            let _ = tx.send(buf);
        });
        // Polling: wait-timeout would install a process-wide SIGCHLD handler that breaks
        // when Python installs its own.
        let mut pause = Duration::from_millis(2);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {}
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Other(format!("gitleaks could not be waited for: {e}")));
                }
            }
            let left = self.timeout.saturating_sub(started.elapsed());
            if left.is_zero() {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Scan("gitleaks timed out".to_string()));
            }
            std::thread::sleep(pause.min(left));
            pause = (pause * 2).min(Duration::from_millis(50));
        };
        // Python's communicate() also waits for stderr to close, within the same timeout.
        let err = match rx.recv_timeout(self.timeout.saturating_sub(started.elapsed())) {
            Ok(buf) => buf,
            Err(_) => return Err(Scan("gitleaks timed out".to_string())),
        };
        if !status.success() {
            let msg: String = lossy(&err).chars().take(STDERR_CHARS).collect();
            return Err(Scan(format!(
                "gitleaks exited {}: {msg}",
                exit_code(&status)
            )));
        }
        let raw = match std::fs::read(&report) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(Other(format!("gitleaks report could not be read: {e}"))),
        };
        parse_report(&raw, &data)
    }
}

type RulesRead = (Option<PathBuf>, String, Option<Arc<Rules>>);
static LAST: Mutex<Option<RulesRead>> = Mutex::new(None);

/// Frees the built-in rules and what they work in (some megabytes for each scan that ran at
/// once); the next scan reads them again, which takes about 25 ms.
pub fn forget_rules() {
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// The built-in rules with those of the file `config` (gitleaks' own alone when there is none),
/// read again when `stamp` changes. None when they do not know something in the file: gitleaks
/// itself must scan (said once).
fn builtin_rules(config: Option<&Path>, stamp: &str) -> Option<Arc<Rules>> {
    let config = config.filter(|c| c.exists());
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((of, at, rules)) = &*last {
        if of.as_deref() == config && at == stamp {
            return rules.clone();
        }
    }
    let rules = match config {
        None => Rules::read(None),
        Some(file) => std::fs::read_to_string(file)
            .map_err(|e| e.to_string())
            .and_then(|text| Rules::read(Some(&text))),
    };
    if let (Err(why), Some(file)) = (&rules, config) {
        let why: String = why.chars().take(200).collect();
        let file = file.display();
        eprintln!("ai-dlp: the built-in rules cannot read {file} ({why}): gitleaks itself scans");
    }
    let rules = rules.ok().map(Arc::new);
    *last = Some((
        config.map(Path::to_path_buf),
        stamp.to_string(),
        rules.clone(),
    ));
    rules
}

/// What the built-in rules find in `data`.
fn find(rules: &Rules, data: &[u8]) -> Vec<Finding> {
    let text = String::from_utf8_lossy(data);
    let found = rules.detect(&text).into_iter();
    found
        .map(|f| {
            let secret = f.secret.into_bytes();
            let encoded = f
                .encoded
                .filter(|_| !contains(data, &secret))
                .and_then(|(a, b)| encoded_stretch(data, a, b, &secret));
            Finding {
                rule: f.rule,
                secret,
                matched: f.matched.into_bytes(),
                encoded,
            }
        })
        .collect()
}

/// `proc.returncode`: the exit code, or minus the signal number.
fn exit_code(status: &std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(status) {
        return -signal;
    }
    status.code().unwrap_or(-1)
}

/// What Python does with a report: read it as UTF-8 with errors replaced, `json.loads` it
/// unless it is blank, and take `RuleID` (default "secret"), `Secret` and `Match` (default "").
/// `data` is what gitleaks read.
fn parse_report(raw: &[u8], data: &[u8]) -> Result<Vec<Finding>, GitleaksError> {
    let text = String::from_utf8_lossy(raw);
    if py_chars(text.as_bytes()).all(|(_, c)| matches!(c, PyChar::Char(c) if c.is_whitespace())) {
        return Ok(Vec::new());
    }
    let bad =
        || GitleaksError::Other("gitleaks wrote a report that is not JSON findings".to_string());
    // json::parse sniffs the encoding of bytes; Python parses this as a str.
    if text.starts_with('\u{feff}') || raw.iter().take(4).any(|&b| b == 0) {
        return Err(bad());
    }
    let Node::Array(items) = json::parse(text.as_bytes()).map_err(|_| bad())? else {
        return Err(bad());
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Node::Object(_) = item else {
            return Err(bad());
        };
        let Node::Object(pairs) = item.collapse_dups() else {
            return Err(bad());
        };
        let get = |key: &str| {
            pairs
                .iter()
                .find(|(k, _)| k == key.as_bytes())
                .map(|(_, v)| v)
        };
        let rule = match get("RuleID") {
            None => b"secret".to_vec(),
            Some(Node::Str(s)) => s.clone(),
            Some(_) => return Err(bad()),
        };
        let field = |key: &str| -> Result<Vec<u8>, GitleaksError> {
            match get(key) {
                None | Some(Node::Null) | Some(Node::Bool(false)) => Ok(Vec::new()),
                Some(Node::Str(s)) => Ok(s.clone()),
                Some(Node::Int(i)) if i == "0" => Ok(Vec::new()),
                _ => Err(bad()),
            }
        };
        let secret = field("Secret")?;
        let matched = field("Match")?;
        let decoded = matches!(get("Tags"), Some(Node::Array(tags)) if tags.iter()
            .any(|t| matches!(t, Node::Str(t) if t.starts_with(b"decoded:"))));
        // One that stands there as text needs no search.
        let encoded = if decoded && !contains(data, &secret) {
            let number = |key: &str| match get(key) {
                Some(Node::Int(i)) => i.parse::<usize>().ok(),
                _ => None,
            };
            let place =
                |line: &str, column: &str| line_start(data, number(line)?).zip(number(column));
            place("StartLine", "StartColumn")
                .zip(place("EndLine", "EndColumn"))
                .and_then(|(start, end)| {
                    // Its columns count from 1 on the first line of what it reads at once, from
                    // 2 on others.
                    let a = start.0 + start.1.saturating_sub(2);
                    encoded_stretch(data, a, end.0 + end.1 + 1, &secret)
                })
        } else {
            None
        };
        out.push(Finding {
            rule: lossy(&rule),
            secret,
            matched,
            encoded,
        });
    }
    Ok(out)
}

/// Where line `line` (from 1) starts in `data`.
fn line_start(data: &[u8], line: usize) -> Option<usize> {
    match line {
        0 => None,
        1 => Some(0),
        n => memchr::memchr_iter(b'\n', data).nth(n - 2).map(|at| at + 1),
    }
}

/// How many times gitleaks decodes what it decoded (its `--max-decode-depth`).
const DECODE_DEPTH: usize = 5;

/// The stretch of `data` that the decoded `value` was decoded from. `a` to `b` is where gitleaks
/// says it is: a place that holds the stretch, and often far more (it reaches from the first
/// encoded piece near the finding to the last). So the place is decoded here again, with where
/// each byte came from. None when the value is not in it.
fn encoded_stretch(data: &[u8], a: usize, b: usize, value: &[u8]) -> Option<Vec<u8>> {
    let place = data
        .get(a.min(data.len())..b.min(data.len()))
        .filter(|_| !value.is_empty())?;
    let mut text = place.to_vec();
    let mut from: Vec<(usize, usize)> = (0..place.len()).map(|i| (i, i + 1)).collect();
    for _ in 0..DECODE_DEPTH {
        (text, from) = decode_once(&text, &from)?;
        if let Some(at) = memchr::memmem::find(&text, value) {
            let spans = &from[at..at + value.len()];
            let first = spans.iter().map(|s| s.0).min()?;
            let last = spans.iter().map(|s| s.1).max()?;
            return Some(place[first..last].to_vec());
        }
    }
    None
}

/// Decoded text, and the stretch each of its bytes came from.
type Decoded = (Vec<u8>, Vec<(usize, usize)>);

/// One round of what gitleaks decodes: `%67`, `\u0067`, `U+0067`, and runs of hex and base64
/// that hold readable text (such a run is one piece: each byte came from all of it). None when
/// there is nothing encoded in `text`.
fn decode_once(text: &[u8], from: &[(usize, usize)]) -> Option<Decoded> {
    let code = |at: usize, digits: usize| {
        let hex = text.get(at..at + digits)?;
        let hex = std::str::from_utf8(hex)
            .ok()
            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
        u32::from_str_radix(hex?, 16).ok().and_then(char::from_u32)
    };
    let in_run = |c: u8| c.is_ascii_alphanumeric() || b"+/_-".contains(&c);
    let mut out: Decoded = (
        Vec::with_capacity(text.len()),
        Vec::with_capacity(text.len()),
    );
    let mut changed = false;
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        let slashes = rest.iter().take_while(|c| **c == b'\\').count();
        let one = if rest[0] == b'%' {
            code(i + 1, 2).map(|c| (vec![c as u32 as u8], 3))
        } else if slashes > 0 && rest.get(slashes) == Some(&b'u') {
            code(i + slashes + 1, 4).map(|c| (c.to_string().into_bytes(), slashes + 5))
        } else if rest.starts_with(b"U+") {
            code(i + 2, 4).map(|c| (c.to_string().into_bytes(), 6))
        } else {
            None
        };
        let starts_run = in_run(rest[0]) && (i == 0 || !in_run(text[i - 1]));
        let piece = one.or_else(|| {
            let run = rest.iter().take_while(|c| in_run(**c)).count();
            let readable = |t: &Vec<u8>| t.iter().all(|c| matches!(c, 9 | 10 | 13 | 32..=126));
            if !starts_run || run < 16 {
                return None;
            }
            let decoded = hex_text(&rest[..run])
                .filter(readable)
                .or_else(|| base64_text(&rest[..run]).filter(readable))?;
            let padding = rest[run..].iter().take_while(|c| **c == b'=').count();
            Some((decoded, run + padding.min(2)))
        });
        match piece {
            Some((bytes, len)) => {
                let span = (from[i].0, from[i + len - 1].1);
                out.1.extend(bytes.iter().map(|_| span));
                out.0.extend(bytes);
                changed = true;
                i += len;
            }
            None => {
                out.0.push(text[i]);
                out.1.push(from[i]);
                i += 1;
            }
        }
    }
    changed.then_some(out)
}

fn hex_text(run: &[u8]) -> Option<Vec<u8>> {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let (pairs, []) = run.as_chunks::<2>() else {
        return None;
    };
    pairs
        .iter()
        .map(|[a, b]| Some(digit(*a)? << 4 | digit(*b)?))
        .collect()
}

/// `run` as base64 or base64url without its padding.
fn base64_text(run: &[u8]) -> Option<Vec<u8>> {
    let mut plain: Vec<u8> = run
        .iter()
        .map(|c| match c {
            b'-' => b'+',
            b'_' => b'/',
            c => *c,
        })
        .collect();
    if plain.len() % 4 == 1 {
        return None;
    }
    plain.resize(plain.len().next_multiple_of(4), b'=');
    crate::pybin::a2b_base64(&plain, false).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_urgent_waiter_takes_the_next_slot() {
        use std::sync::Arc;
        let limit = Arc::new(Limit::new(1));
        let held = limit.acquire(&limit.turn(false));
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut threads = Vec::new();
        for (name, urgent) in [("large", false), ("small", true)] {
            let (limit, order) = (limit.clone(), order.clone());
            threads.push(std::thread::spawn(move || {
                let _p = limit.acquire(&limit.turn(urgent));
                order.lock().unwrap().push(name);
                std::thread::sleep(Duration::from_millis(20));
            }));
            // the large one waits first
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(held);
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(*order.lock().unwrap(), ["small", "large"]);
    }

    #[test]
    fn urgent_waiters_cannot_starve_a_large_one() {
        // Three threads take the only slot in turn, urgently, for 30 ms each, so an urgent
        // waiter is always there. The large one waiting among them gets its turn once it has
        // waited PASS_LIMIT: it acquires while the stream still runs, with urgent
        // acquisitions after it, not only once the stream stops (after 6 s).
        use std::sync::Arc;
        let limit = Arc::new(Limit::new(1));
        let order = Arc::new(Mutex::new(Vec::new()));
        let large_done = Arc::new(AtomicBool::new(false));
        let stop_at = Instant::now() + Duration::from_secs(6);
        let streams: Vec<_> = (0..3)
            .map(|k| {
                let (limit, order, done) = (limit.clone(), order.clone(), large_done.clone());
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(5 * k));
                    let mut n = 0;
                    // a few more after the large one, to show the stream was still running
                    while n < 200 && Instant::now() < stop_at {
                        let _p = limit.acquire(&limit.turn(true));
                        order.lock().unwrap().push("small");
                        std::thread::sleep(Duration::from_millis(30));
                        if done.load(Ordering::SeqCst) {
                            n += 1;
                            if n >= 3 {
                                break;
                            }
                        }
                    }
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(100));
        let waited = Instant::now();
        {
            let _p = limit.acquire(&limit.turn(false));
            order.lock().unwrap().push("large");
            large_done.store(true, Ordering::SeqCst);
        }
        let waited = waited.elapsed();
        for s in streams {
            s.join().unwrap();
        }
        let order = order.lock().unwrap().clone();
        let at = order.iter().position(|&o| o == "large").unwrap();
        assert!(at > 0, "the urgent ones went first at all");
        assert!(
            order[at + 1..].contains(&"small"),
            "the large one waited for the urgent stream to stop ({waited:?})"
        );
        assert!(waited < PASS_LIMIT * 2, "waited {waited:?}");
    }

    #[test]
    fn long_waiting_large_ones_owe_no_turn_until_passed() {
        // Five large acquirers have waited 1.3 s when an urgent one comes: none of them has
        // been passed yet, so none is owed a turn, and the urgent one takes the next slot.
        // (Owed from their arrival, all five went first.)
        use std::sync::Arc;
        let limit = Arc::new(Limit::new(1));
        let held = limit.acquire(&limit.turn(false));
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut threads = Vec::new();
        for (name, urgent, after) in [
            ("large", false, 0),
            ("large", false, 0),
            ("large", false, 0),
            ("large", false, 0),
            ("large", false, 0),
            ("small", true, 1300),
        ] {
            let (limit, order) = (limit.clone(), order.clone());
            threads.push(std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(after));
                let _p = limit.acquire(&limit.turn(urgent));
                order.lock().unwrap().push(name);
                std::thread::sleep(Duration::from_millis(20));
            }));
        }
        std::thread::sleep(Duration::from_millis(1400));
        drop(held);
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(order.lock().unwrap()[0], "small");
    }

    #[test]
    fn a_request_keeps_its_slot_from_chunk_to_chunk() {
        // One slot. Request A runs three chunks; request B comes while A runs its first:
        // A's worker keeps the slot for its next chunks (no one older or urgent waits), and
        // B's chunks run after A's, not interleaved with them.
        use std::sync::Arc;
        let limit = Arc::new(Limit::new(1));
        let order = Arc::new(Mutex::new(Vec::new()));
        let run = |name: &'static str, start_ms: u64| {
            let (limit, order) = (limit.clone(), order.clone());
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(start_ms));
                let turn = limit.turn(false);
                let mut permit = limit.acquire(&turn);
                for k in 0..3 {
                    if k > 0 {
                        permit = limit.again(permit, &turn);
                    }
                    order.lock().unwrap().push(name);
                    std::thread::sleep(Duration::from_millis(40));
                }
                drop(permit);
            })
        };
        let a = run("A", 0);
        let b = run("B", 20);
        a.join().unwrap();
        b.join().unwrap();
        assert_eq!(*order.lock().unwrap(), ["A", "A", "A", "B", "B", "B"]);
    }

    #[test]
    fn a_request_gives_its_slot_up_to_an_urgent_run() {
        // One slot. Request A runs three chunks; an urgent run arrives during A's first
        // chunk (A's first chunk ends only once the urgent run waits for a slot): A's worker
        // gives the slot up before its second chunk, the urgent run goes, then A's other
        // chunks (it keeps the slot again once no urgent run waits).
        use std::sync::Arc;
        let limit = Arc::new(Limit::new(1));
        let order = Arc::new(Mutex::new(Vec::new()));
        let a = {
            let (limit, order) = (limit.clone(), order.clone());
            std::thread::spawn(move || {
                let turn = limit.turn(false);
                let mut permit = limit.acquire(&turn);
                for k in 0..3 {
                    if k > 0 {
                        permit = limit.again(permit, &turn);
                    }
                    order.lock().unwrap().push("A");
                    if k == 0 {
                        let until = Instant::now() + Duration::from_secs(5);
                        while limit.lock().urgent_waiting != 1 {
                            assert!(
                                Instant::now() < until,
                                "the urgent run never waited for a slot"
                            );
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                }
                drop(permit);
            })
        };
        let urgent = {
            let (limit, order) = (limit.clone(), order.clone());
            std::thread::spawn(move || {
                // comes once A holds the slot (it has started its first chunk)
                while order.lock().unwrap().is_empty() {
                    std::thread::sleep(Duration::from_millis(1));
                }
                let _p = limit.acquire(&limit.turn(true));
                order.lock().unwrap().push("urgent");
            })
        };
        a.join().unwrap();
        urgent.join().unwrap();
        assert_eq!(*order.lock().unwrap(), ["A", "urgent", "A", "A"]);
    }

    #[test]
    fn short_texts_are_not_windowed() {
        let t = "abc\n\ndef".repeat(100);
        assert!(matches!(window(t.as_bytes()).unwrap(), Cow::Borrowed(_)));
    }

    #[test]
    fn long_stretch_becomes_overlapping_windows() {
        let t = "x".repeat(40_000);
        let w = window(t.as_bytes()).unwrap().into_owned();
        let parts: Vec<&[u8]> = w.split(|&b| b == b'\n').filter(|p| !p.is_empty()).collect();
        assert!(parts.len() > 2);
        assert_eq!(parts[0].len(), WINDOW - SLACK);
    }

    #[test]
    fn report_defaults() {
        let r = parse_report(
            br#"[{"Secret": "s"}, {"RuleID": "r", "Secret": null, "Match": "m"}]"#,
            b"",
        )
        .unwrap();
        let finding = |rule: &str, found: (&[u8], &[u8])| Finding {
            rule: rule.to_string(),
            secret: found.0.to_vec(),
            matched: found.1.to_vec(),
            encoded: None,
        };
        assert_eq!(r[0], finding("secret", (b"s", b"")));
        assert_eq!(r[1], finding("r", (b"", b"m")));
        assert!(parse_report(b"  \n", b"").unwrap().is_empty());
        assert!(parse_report(b"{", b"").is_err());
    }

    #[test]
    fn report_lone_surrogate_escape_is_kept() {
        let r = parse_report(br#"[{"Secret": "a\ud800b"}]"#, b"").unwrap();
        assert_eq!(r[0].secret, b"a\xed\xa0\x80b".to_vec());
    }

    /// Secrets gitleaks finds by decoding, on the first and later lines, after a character of
    /// several bytes, at the ends of a line and in quotes: the encoded stretch is found, and
    /// nothing around it but at most one delimiter goes with it. Needs the real gitleaks, as
    /// the machines that build ai-dlp have (AI_DLP_GITLEAKS or on PATH).
    #[test]
    fn a_decoded_finding_is_the_stretch_it_was_decoded_from() {
        let cmd = std::env::var("AI_DLP_GITLEAKS").unwrap_or("gitleaks".into());
        if Command::new(&cmd).arg("version").output().is_err() {
            eprintln!("skipped: no gitleaks");
            return;
        }
        // Built here, so that no scanner takes this file for one that holds a token.
        let token: String = ["gh", "p_", "x7Kq2Vn9Rt4", "Lw8Zp3Hs6Yb1", "Mc5Dg0Fj7Ua2e"].concat();
        assert_eq!(token.len(), 40);
        let every = |f: fn(u8) -> String| token.bytes().map(f).collect::<String>();
        let runners = [Runner::new, Runner::builtin]
            .map(|new| new(vec![cmd.clone()], Duration::from_secs(20)));
        let encoded = [
            every(|b| format!("%{b:02X}")),
            every(|b| format!("\\u{b:04x}")),
            every(|b| format!("{b:02x}")),
        ];
        for (n, code) in encoded.iter().enumerate() {
            for (m, (before, after)) in [
                ("", ""),
                ("key ", " end"),
                ("one\ntwo\nx \"", "\" y\nz"),
                ("one\n", "\ntwo"),
                ("caf\u{e9}\n\u{e9}\u{20ac} '", "'\u{e9}\n"),
            ]
            .into_iter()
            .enumerate()
            {
                let text = format!("{before}{code}{after}").into_bytes();
                for runner in &runners {
                    let found = runner
                        .scan(std::slice::from_ref(&text), None, "s", true)
                        .unwrap();
                    assert!(found.lost.is_empty(), "{n}, {m}: {found:?}");
                    let hit = found
                        .hits
                        .iter()
                        .find(|(_, v)| contains(v, code.as_bytes()))
                        .unwrap_or_else(|| panic!("{n}, {m}: {found:?}"));
                    assert_eq!(hit.1, code.as_bytes(), "{n}, {m}");
                }
            }
        }
    }

    /// Exactly the value's own characters are taken, wherever in the place they are, however
    /// often they were encoded; a place that does not hold the value gives nothing.
    #[test]
    fn encoded_stretches() {
        let get = |data: &str, value: &str| {
            encoded_stretch(data.as_bytes(), 0, data.len(), value.as_bytes())
                .map(|v| String::from_utf8(v).unwrap())
        };
        // The place of a form's finding reaches over the whole form.
        let form = "a%3A+some+words%0Akey%3D%41b%43d%0Amore+words&b=%20end";
        assert_eq!(get(form, "AbCd").as_deref(), Some("%41b%43d"));
        assert_eq!(
            get("x \\u0041b\\\\u0043 y", "AbC").as_deref(),
            Some("\\u0041b\\\\u0043")
        );
        assert_eq!(get("x U+0041b", "Ab").as_deref(), Some("U+0041b"));
        // base64 of "the value is AbCd here", and that encoded again as %XX.
        let run = "dGhlIHZhbHVlIGlzIEFiQ2QgaGVyZQ==";
        assert_eq!(get(&format!("x: \"{run}\""), "AbCd").as_deref(), Some(run));
        let twice: String = run.bytes().map(|b| format!("%{b:02x}")).collect();
        assert_eq!(get(&twice, "AbCd").as_deref(), Some(twice.as_str()));
        for (data, value) in [
            ("nothing here", "x"),
            ("%41b", "zz"),
            ("%41b", ""),
            ("%4", "A"),
            ("%", "A"),
        ] {
            assert_eq!(get(data, value), None, "{data}");
        }
        let plain = b"a\nb%41";
        assert_eq!(encoded_stretch(plain, 90, 95, b"A"), None);
        assert_eq!(encoded_stretch(plain, 5, 0, b"A"), None);
        assert_eq!(
            (
                line_start(plain, 0),
                line_start(plain, 2),
                line_start(plain, 3)
            ),
            (None, Some(2), None)
        );
    }

    #[test]
    fn containment() {
        assert!(contains(b"hello world", b"o w"));
        assert!(!contains(b"hello", b"world"));
        assert!(contains(b"a\xed\xa0\x80b", b"\xed\xa0\x80"));
    }
}
