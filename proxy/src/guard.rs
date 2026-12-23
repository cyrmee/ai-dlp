//! The crash guard: one bad body costs at most two restarts, never a loop.
//!
//! A crash the process cannot catch (a C library's abort, a stack overflow, an
//! out-of-memory kill) ends the proxy mid-scan, and the app sends the same request again
//! once the proxy is back. So before a body is scanned, its fingerprint is written to
//! `<state>/scan-in-progress`; it is taken out again when the scan ends, whatever the
//! outcome. A fingerprint still there at start belongs to a scan the process died in:
//!
//! - **Suspect** (a plain line): the body died in the engine, or in decoding. It is not
//!   given to the engine again for as long as this process runs: it gets the last resort,
//!   with a note. While that runs, its line says `last-resort`, and it is a
//!   plain line again once that scan ends (until newer lines push it out), so that the next
//!   process does not give the body to the engine again.
//! - **Doomed** (a `last-resort` line): the body died in the last resort. For as long as
//!   this process runs it gets the removal note, with nothing decoded or scanned, and its
//!   line stays (until newer lines push it out), so a restart remembers it too.
//!
//! Every last resort is listed with a `last-resort` line, whatever sent the body there (a
//! suspect, an engine failure, the deadline, a hung engine), and every path to it checks
//! the body's status first: a body whose last resort took the process down is never
//! decoded or scanned again, so one body costs at most two restarts.
//!
//! - **The file.** One line per body: its fingerprint in lowercase hex (HMAC-SHA256 of the
//!   body as it came, keyed with the marker key: `aidlp_scan::marker::fingerprint`, as
//!   allow.txt's), then ` last-resort` when the last resort was running. At most
//!   `MAX_ENTRIES` lines, the oldest dropped first. Written whole each time to a temporary
//!   file (O_EXCL, O_NOFOLLOW, mode 0600, as 0.6.0 writes its state files) that is then
//!   renamed over it. No value from a request is ever in it. A line not of this form is
//!   skipped at start (logged), the others kept.
//! - **Failures.** A file that cannot be written is logged once; scans go on.
//! - **Not started.** A scan's line is written before its body is decoded, and the engine's
//!   own pool may then queue the scan behind others. A line whose scan still waits in that
//!   queue names a body nothing has run on yet: when the watchdog ends the process
//!   ([`crate::watchdog`]), those lines are taken out first ([`CrashGuard::forget_queued`]),
//!   and the lines of scans that ran are kept (the body that hung is among them).
//! - **Stopped on purpose.** A stop signal (SIGTERM, SIGINT: a restart, an upgrade) is not
//!   a crash. Before the process ends by it ([`crate::learned::save_on_exit`]), the lines of
//!   this process's scans are taken out and nothing more is written
//!   ([`CrashGuard::stop`]); the lines a crash left before stay as they were read. So a
//!   body being scanned at a restart, sent again, gets the engine's full scan, as 0.6.0
//!   (which has no crash guard) gives it. A kill (SIGKILL, an out-of-memory kill), an
//!   abort or the watchdog's exit leave their lines as above.
//! - **Leftovers.** Temporary files of a process that died while it wrote
//!   (`.scan-in-progress.<pid>.tmp`) are removed at start.

use crate::log;
use std::collections::HashMap;
use std::collections::{HashSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The most lines the file holds.
pub(crate) const MAX_ENTRIES: usize = 64;

/// What follows the fingerprint on the line of a body whose last resort was running.
const LAST_RESORT: &str = "last-resort";

pub(crate) struct CrashGuard {
    path: PathBuf,
    key: Vec<u8>,
    state: Mutex<State>,
}

/// One line of the file.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Line {
    /// This process's name for the line (not written).
    id: u64,
    fingerprint: String,
    last_resort: bool,
    /// Listed by a scan of this process (else read at start).
    ours: bool,
    /// Read at start (a crash left it), whether or not a scan of this process took it
    /// over since.
    inherited: bool,
}

struct State {
    /// The file's lines, oldest first.
    lines: VecDeque<Line>,
    /// Bodies a scan died on (for the whole process lifetime).
    suspects: HashSet<String>,
    /// Bodies whose last resort died too (for the whole process lifetime).
    doomed: HashSet<String>,
    next_id: u64,
    /// The lines whose scan was handed to the engine, by id: true while it waits in the
    /// engine's queue (set false by the engine when it starts the scan).
    queued: HashMap<u64, Arc<AtomicBool>>,
    /// A write failed (logged once).
    failed: bool,
    /// The process is being stopped on purpose ([`CrashGuard::stop`]): nothing more is
    /// written.
    stopping: bool,
    /// Writes of the file so far (what the tests count).
    writes: usize,
}

/// What the guard knows of a body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    /// Nothing: the engine scans it.
    Fresh,
    /// A scan died on it: the last resort.
    Suspect,
    /// Its last resort died too: the removal note, nothing scanned.
    Doomed,
}

/// A body's line while it is scanned; the line goes when this is dropped. It may be
/// handed from a body's first pass to its scan (crate::scan).
pub(crate) struct Entry {
    guard: Arc<CrashGuard>,
    id: u64,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.guard.leave(self.id);
    }
}

impl Entry {
    /// The flag that says the body waits in the engine's queue: set when it is handed to
    /// the engine, cleared by the engine as the scan starts.
    pub(crate) fn engine_queue(&self) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        self.guard.lock().queued.insert(self.id, flag.clone());
        flag
    }
}

impl CrashGuard {
    /// The guard of `<state_dir>/scan-in-progress`: what it lists now are the suspects and
    /// the doomed.
    pub(crate) fn new(state_dir: &Path, key: &[u8]) -> Arc<CrashGuard> {
        let path = state_dir.join("scan-in-progress");
        sweep_leftovers(state_dir);
        let bytes = std::fs::read(&path).unwrap_or_default();
        let mut lines = VecDeque::new();
        let mut skipped = 0;
        for raw in bytes.split(|&b| b == b'\n') {
            let raw = raw.trim_ascii();
            if raw.is_empty() {
                continue;
            }
            match parse(raw, lines.len() as u64) {
                Some(line) => lines.push_back(line),
                None => skipped += 1,
            }
        }
        if skipped > 0 {
            log::line(format_args!(
                "ai-dlp: {}: {skipped} line(s) not understood, skipped",
                path.display()
            ));
        }
        while lines.len() > MAX_ENTRIES {
            lines.pop_front();
        }
        let doomed: HashSet<String> = lines
            .iter()
            .filter(|l| l.last_resort)
            .map(|l| l.fingerprint.clone())
            .collect();
        let suspects: HashSet<String> = lines
            .iter()
            .filter(|l| !l.last_resort && !doomed.contains(&l.fingerprint))
            .map(|l| l.fingerprint.clone())
            .collect();
        if !suspects.is_empty() || !doomed.is_empty() {
            log::line(format_args!(
                "ai-dlp: {} scan(s) were in progress when the proxy last stopped; the same \
                 request body, if sent again, gets the built-in rules only ({} of them: the \
                 removal note, as their last resort stopped too)",
                suspects.len() + doomed.len(),
                doomed.len()
            ));
        }
        Arc::new(CrashGuard {
            path,
            key: key.to_vec(),
            state: Mutex::new(State {
                next_id: lines.len() as u64,
                queued: HashMap::new(),
                lines,
                suspects,
                doomed,
                failed: false,
                stopping: false,
                writes: 0,
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The body's keyed fingerprint.
    pub(crate) fn fingerprint(&self, body: &[u8]) -> String {
        aidlp_scan::marker::fingerprint(&self.key, body)
    }

    pub(crate) fn status(&self, fingerprint: &str) -> Status {
        let st = self.lock();
        if st.doomed.contains(fingerprint) {
            Status::Doomed
        } else if st.suspects.contains(fingerprint) {
            Status::Suspect
        } else {
            Status::Fresh
        }
    }

    /// Lists the body as being scanned by the engine, until the entry is dropped (a plain
    /// line; the last resort of a suspect, see [`CrashGuard::enter_last_resort`]).
    pub(crate) fn enter(self: &Arc<Self>, fingerprint: String) -> Entry {
        if self.status(&fingerprint) == Status::Suspect {
            return self.enter_last_resort(fingerprint);
        }
        self.add(fingerprint, false)
    }

    /// Lists the body as being scanned by the last resort (a `last-resort` line), until the
    /// entry is dropped. A doomed body is never scanned and needs no entry.
    pub(crate) fn enter_last_resort(self: &Arc<Self>, fingerprint: String) -> Entry {
        self.add(fingerprint, true)
    }

    fn add(self: &Arc<Self>, fingerprint: String, last_resort: bool) -> Entry {
        let mut st = self.lock();
        let id = st.next_id;
        st.next_id += 1;
        if st.stopping {
            // Stopped on purpose: a scan still starting is not a crash.
            return Entry {
                guard: self.clone(),
                id,
            };
        }
        // A suspect's line from before: it now says the last resort runs, and is a plain
        // line again when that ends.
        let before = st
            .lines
            .iter()
            .position(|l| last_resort && !l.ours && !l.last_resort && l.fingerprint == fingerprint);
        match before {
            Some(i) => {
                let line = &mut st.lines[i];
                line.id = id;
                line.last_resort = true;
                line.ours = true;
            }
            None => {
                st.lines.push_back(Line {
                    id,
                    fingerprint,
                    last_resort,
                    ours: true,
                    inherited: false,
                });
                while st.lines.len() > MAX_ENTRIES {
                    st.lines.pop_front();
                }
            }
        }
        self.write(&mut st);
        Entry {
            guard: self.clone(),
            id,
        }
    }

    fn leave(&self, id: u64) {
        let mut st = self.lock();
        st.queued.remove(&id);
        if let Some(i) = st.lines.iter().position(|l| l.ours && l.id == id) {
            if st.lines[i].inherited {
                // Its engine scan ended a process: were this one to die of something else, the
                // next must not give the body to the engine again (a third restart).
                let line = &mut st.lines[i];
                line.ours = false;
                line.last_resort = false;
            } else {
                st.lines.remove(i);
            }
            self.write(&mut st);
        }
    }

    /// Takes out the lines of scans that still wait in the engine's queue (nothing ran on
    /// their bodies), before the process ends on purpose. Returns how many.
    pub(crate) fn forget_queued(&self) -> usize {
        let mut st = self.lock();
        let waiting: HashSet<u64> = st
            .queued
            .iter()
            .filter(|(_, flag)| flag.load(Ordering::SeqCst))
            .map(|(id, _)| *id)
            .collect();
        let before = st.lines.len();
        st.lines.retain(|l| !(l.ours && waiting.contains(&l.id)));
        let gone = before - st.lines.len();
        if gone > 0 {
            self.write(&mut st);
        }
        gone
    }

    /// Before the process ends on a stop signal (SIGTERM, SIGINT): a deliberate stop is
    /// not a crash, so the lines of this process's scans go, and the lines a crash left
    /// before stay as they were read (a suspect whose last resort runs is a plain line
    /// again). Nothing is written after this. Returns how many lines went. A write that
    /// fails is logged as any other, and leaves the file as it was. A body that ends the
    /// process (abort, watchdog) within the stop window, after this, is not remembered:
    /// at worst it costs one more restart before its line is written again.
    pub(crate) fn stop(&self) -> usize {
        let mut st = self.lock();
        st.stopping = true;
        let mut changed = false;
        let before = st.lines.len();
        st.lines
            .retain_mut(|line| match (line.ours, line.inherited) {
                (false, _) => true,
                (true, false) => false,
                (true, true) => {
                    changed = true;
                    line.ours = false;
                    line.last_resort = false;
                    true
                }
            });
        let gone = before - st.lines.len();
        if changed || gone > 0 {
            self.write(&mut st);
        }
        gone
    }

    /// How many times the file was written.
    #[cfg(test)]
    pub(crate) fn writes(&self) -> usize {
        self.lock().writes
    }

    /// The file, whole: a temporary file renamed over it.
    fn write(&self, st: &mut State) {
        st.writes += 1;
        let mut text = String::with_capacity(st.lines.len() * 77);
        for line in &st.lines {
            text.push_str(&line.fingerprint);
            if line.last_resort {
                text.push(' ');
                text.push_str(LAST_RESORT);
            }
            text.push('\n');
        }
        let tmp = self
            .path
            .with_file_name(format!(".scan-in-progress.{}.tmp", std::process::id()));
        let written =
            write_private(&tmp, text.as_bytes()).and_then(|()| std::fs::rename(&tmp, &self.path));
        match written {
            Ok(()) => st.failed = false,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                if !st.failed {
                    log::line(format_args!(
                        "ai-dlp: could not write {}: {e}; a crash mid-scan would not be \
                         remembered",
                        self.path.display()
                    ));
                }
                st.failed = true;
            }
        }
    }
}

/// Removes the temporary files of processes that died while writing the file.
fn sweep_leftovers(state_dir: &Path) {
    let own = format!(".scan-in-progress.{}.tmp", std::process::id());
    let Ok(dir) = std::fs::read_dir(state_dir) else {
        return;
    };
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let leftover = name
            .strip_prefix(".scan-in-progress.")
            .and_then(|rest| rest.strip_suffix(".tmp"))
            .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()));
        if leftover && name != own {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// A line of the file: 64 hex digits, then optionally a space and `last-resort`.
fn parse(raw: &[u8], id: u64) -> Option<Line> {
    let text = std::str::from_utf8(raw).ok()?;
    let (fingerprint, rest) = match text.split_once(' ') {
        Some((fp, rest)) => (fp, Some(rest.trim())),
        None => (text, None),
    };
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let last_resort = match rest {
        None => false,
        Some(LAST_RESORT) => true,
        Some(_) => return None,
    };
    Some(Line {
        id,
        fingerprint: fingerprint.to_ascii_lowercase(),
        last_resort,
        ours: false,
        inherited: true,
    })
}

/// A new file only its owner can read (O_EXCL, O_NOFOLLOW, mode 0600), replacing a
/// leftover one.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn scratch(name: &str) -> crate::test_support::Scratch {
        crate::test_support::Scratch::new(&format!("guard-{name}"))
    }

    fn listed(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("scan-in-progress"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn a_crash_makes_a_suspect_and_a_crash_in_its_last_resort_a_doomed_body() {
        let dir = scratch("life");
        let key = [7u8; 32];
        let guard = CrashGuard::new(&dir, &key);
        let fp = guard.fingerprint(b"body one");
        assert_eq!(fp, aidlp_scan::marker::fingerprint(&key, b"body one"));
        assert_eq!(guard.status(&fp), Status::Fresh);
        let entry = guard.enter(fp.clone());
        assert_eq!(listed(&dir), vec![fp.clone()]);
        let mode = std::fs::metadata(dir.join("scan-in-progress"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // The process "dies" here: the entry is never dropped.
        std::mem::forget(entry);
        let after = CrashGuard::new(&dir, &key);
        assert_eq!(after.status(&fp), Status::Suspect);
        assert_eq!(after.status(&after.fingerprint(b"another")), Status::Fresh);
        let entry = after.enter(fp.clone());
        assert_eq!(listed(&dir), vec![format!("{fp} last-resort")]);
        drop(entry);
        // A plain line again: were the process to die of something else now, the next one must
        // not give the body to the engine again.
        assert_eq!(listed(&dir), vec![fp.clone()]);
        assert_eq!(CrashGuard::new(&dir, &key).status(&fp), Status::Suspect);
        // Sent again, it uses the same line.
        drop(after.enter(fp.clone()));
        assert_eq!(listed(&dir), vec![fp.clone()]);
        // Still a suspect for the rest of this process's life.
        assert_eq!(after.status(&fp), Status::Suspect);
        // Its last resort "dies" this time.
        std::mem::forget(after.enter(fp.clone()));
        let third = CrashGuard::new(&dir, &key);
        assert_eq!(third.status(&fp), Status::Doomed);
        // A doomed body's line stays.
        assert_eq!(listed(&dir), vec![format!("{fp} last-resort")]);
    }

    #[test]
    fn at_most_64_entries_oldest_dropped() {
        let dir = scratch("bound");
        let guard = CrashGuard::new(&dir, &[1u8; 32]);
        let entries: Vec<_> = (0..70)
            .map(|i| guard.enter(guard.fingerprint(format!("body {i}").as_bytes())))
            .collect();
        let lines = listed(&dir);
        assert_eq!(lines.len(), MAX_ENTRIES);
        assert_eq!(lines[0], guard.fingerprint(b"body 6"));
        drop(entries);
        assert!(listed(&dir).is_empty());
    }

    /// The last resort of a body sent there by the deadline (or a hung engine, an engine
    /// failure) is listed `last-resort` too, beside the engine's own line: if it takes the
    /// process down, the body is doomed after the restart.
    #[test]
    fn a_last_resort_of_any_origin_is_listed_and_a_crash_in_it_dooms_the_body() {
        let dir = scratch("origin");
        let key = [3u8; 32];
        let guard = CrashGuard::new(&dir, &key);
        let fp = guard.fingerprint(b"slow body");
        let engine = guard.enter(fp.clone());
        let last = guard.enter_last_resort(fp.clone());
        assert_eq!(listed(&dir), vec![fp.clone(), format!("{fp} last-resort")]);
        drop(last);
        assert_eq!(listed(&dir), vec![fp.clone()]);
        // The last resort "dies" this time, the engine's scan still running.
        std::mem::forget(guard.enter_last_resort(fp.clone()));
        std::mem::forget(engine);
        let after = CrashGuard::new(&dir, &key);
        assert_eq!(after.status(&fp), Status::Doomed);
    }

    /// Before a deliberate exit, the lines of scans still queued in the engine go; those
    /// of scans that started, or are in another phase (decoding, the last resort), stay.
    #[test]
    fn queued_lines_are_forgotten_and_started_ones_kept() {
        let dir = scratch("queued");
        let guard = CrashGuard::new(&dir, &[5u8; 32]);
        let (ran, waits, decoding) = (
            guard.fingerprint(b"ran"),
            guard.fingerprint(b"waits"),
            guard.fingerprint(b"decoding"),
        );
        let a = guard.enter(ran.clone());
        let b = guard.enter(waits.clone());
        let c = guard.enter(decoding.clone());
        let started = a.engine_queue();
        started.store(true, Ordering::SeqCst); // handed to the engine
        started.store(false, Ordering::SeqCst); // the engine started it
        b.engine_queue().store(true, Ordering::SeqCst); // handed to it, not started
        assert_eq!(guard.forget_queued(), 1);
        assert_eq!(listed(&dir), vec![ran.clone(), decoding.clone()]);
        std::mem::forget((a, b, c));
        let after = CrashGuard::new(&dir, &[5u8; 32]);
        assert_eq!(after.status(&ran), Status::Suspect);
        assert_eq!(after.status(&waits), Status::Fresh);
    }

    /// A deliberate stop (SIGTERM, SIGINT) is not a crash: the lines this process wrote
    /// go, those a crash left before stay as they were read (a suspect whose last resort
    /// runs is a plain line again), and nothing new is written after.
    #[test]
    fn a_stop_forgets_its_own_lines_and_keeps_a_crashs() {
        let dir = scratch("stop");
        let key = [9u8; 32];
        let (suspect, doomed, retried, running) = (
            "ab".repeat(32),
            "cd".repeat(32),
            "ef".repeat(32),
            "01".repeat(32),
        );
        std::fs::write(
            dir.join("scan-in-progress"),
            format!("{suspect}\n{doomed} last-resort\n{retried}\n"),
        )
        .unwrap();
        let guard = CrashGuard::new(&dir, &key);
        let own = guard.enter(running.clone());
        let last = guard.enter(retried.clone()); // a suspect: its last resort runs
        let deadline = guard.enter_last_resort(running.clone());
        assert_eq!(
            listed(&dir),
            vec![
                suspect.clone(),
                format!("{doomed} last-resort"),
                format!("{retried} last-resort"),
                running.clone(),
                format!("{running} last-resort"),
            ]
        );
        guard.stop();
        let kept = vec![
            suspect.clone(),
            format!("{doomed} last-resort"),
            retried.clone(),
        ];
        assert_eq!(listed(&dir), kept);
        // Scans that end, or start, after the stop write nothing.
        drop((own, last, deadline));
        std::mem::forget(guard.enter(guard.fingerprint(b"after the stop")));
        std::mem::forget(guard.enter_last_resort(guard.fingerprint(b"its last resort")));
        assert_eq!(listed(&dir), kept);
        let after = CrashGuard::new(&dir, &key);
        assert_eq!(after.status(&suspect), Status::Suspect);
        assert_eq!(after.status(&retried), Status::Suspect);
        assert_eq!(after.status(&doomed), Status::Doomed);
        assert_eq!(after.status(&running), Status::Fresh);
    }

    /// A stop whose write fails changes nothing on disk, and the stop still holds.
    #[test]
    fn a_stop_that_cannot_write_is_safe() {
        let dir = scratch("stop-fail");
        let guard = CrashGuard::new(&dir, &[2u8; 32]);
        std::mem::forget(guard.enter("12".repeat(32)));
        let path = dir.join("scan-in-progress");
        let before = std::fs::read(&path).unwrap();
        std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        guard.stop();
        std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        drop(guard.enter("34".repeat(32)));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "nothing after the stop"
        );
    }

    #[test]
    fn leftover_temporary_files_are_removed_at_start() {
        let dir = scratch("leftover");
        let stale = dir.join(".scan-in-progress.4242.tmp");
        let other = dir.join(".scan-in-progress.x.tmp");
        std::fs::write(&stale, "x").unwrap();
        std::fs::write(&other, "x").unwrap();
        let _guard = CrashGuard::new(&dir, &[1u8; 32]);
        assert!(!stale.exists());
        assert!(other.exists(), "not a pid: not ours to remove");
    }

    #[test]
    fn bad_lines_are_skipped_and_the_good_ones_kept() {
        let dir = scratch("junk");
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        let mut file = format!("not hex\n{a}\n{}\n", "c".repeat(63)).into_bytes();
        file.extend_from_slice(b"\xff\xfe\n");
        file.extend_from_slice(format!("{b} last-resort\n{a} later\n").as_bytes());
        std::fs::write(dir.join("scan-in-progress"), file).unwrap();
        let guard = CrashGuard::new(&dir, &[1u8; 32]);
        assert_eq!(guard.status(&a), Status::Suspect);
        assert_eq!(guard.status(&b), Status::Doomed);
        assert_eq!(guard.lock().lines.len(), 2);
    }
}
