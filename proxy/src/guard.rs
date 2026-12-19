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
//!   with a note. While that runs, its line says `last-resort`, and the line goes once
//!   that scan ends.
//! - **Doomed** (a `last-resort` line): the body died in the last resort too. For as long
//!   as this process runs it gets the removal note, with nothing decoded or scanned, and
//!   its line stays (until newer lines push it out), so a restart remembers it too.
//!
//! - **The file.** One line per body: its fingerprint in lowercase hex (HMAC-SHA256 of the
//!   body as it came, keyed with the marker key: `aidlp_scan::marker::fingerprint`, as
//!   allow.txt's), then ` last-resort` when the last resort was running. At most
//!   `MAX_ENTRIES` lines, the oldest dropped first. Written whole each time to a temporary
//!   file (O_EXCL, O_NOFOLLOW, mode 0600, as 0.6.0 writes its state files) that is then
//!   renamed over it. No value from a request is ever in it. A line not of this form is
//!   skipped at start (logged), the others kept.
//! - **Failures.** A file that cannot be written is logged once; scans go on.

use crate::log;
use std::collections::{HashSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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
    fingerprint: String,
    last_resort: bool,
}

struct State {
    /// The file's lines, oldest first.
    lines: VecDeque<Line>,
    /// Bodies a scan died on (for the whole process lifetime).
    suspects: HashSet<String>,
    /// Bodies whose last resort died too (for the whole process lifetime).
    doomed: HashSet<String>,
    /// A write failed (logged once).
    failed: bool,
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

/// A body's line while it is scanned; the line goes when this is dropped.
pub(crate) struct Entry<'a> {
    guard: &'a CrashGuard,
    line: Line,
}

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        self.guard.leave(&self.line);
    }
}

impl CrashGuard {
    /// The guard of `<state_dir>/scan-in-progress`: what it lists now are the suspects and
    /// the doomed.
    pub(crate) fn new(state_dir: &Path, key: &[u8]) -> CrashGuard {
        let path = state_dir.join("scan-in-progress");
        let bytes = std::fs::read(&path).unwrap_or_default();
        let mut lines = VecDeque::new();
        let mut skipped = 0;
        for raw in bytes.split(|&b| b == b'\n') {
            let raw = raw.trim_ascii();
            if raw.is_empty() {
                continue;
            }
            match parse(raw) {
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
        CrashGuard {
            path,
            key: key.to_vec(),
            state: Mutex::new(State {
                lines,
                suspects,
                doomed,
                failed: false,
            }),
        }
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

    /// Lists the body as being scanned, until the entry is dropped: by the engine (a fresh
    /// body), or by the last resort (a suspect: its line says so). A doomed body is never
    /// scanned and needs no entry.
    pub(crate) fn enter(&self, fingerprint: String) -> Entry<'_> {
        let mut st = self.lock();
        let last_resort = st.suspects.contains(&fingerprint);
        let line = Line {
            fingerprint,
            last_resort,
        };
        let plain = Line {
            last_resort: false,
            ..line.clone()
        };
        match st.lines.iter().position(|l| last_resort && *l == plain) {
            // A suspect's line from before: it now says the last resort runs.
            Some(i) => st.lines[i].last_resort = true,
            None => {
                st.lines.push_back(line.clone());
                while st.lines.len() > MAX_ENTRIES {
                    st.lines.pop_front();
                }
            }
        }
        self.write(&mut st);
        Entry { guard: self, line }
    }

    fn leave(&self, line: &Line) {
        let mut st = self.lock();
        let at = st.lines.iter().position(|l| l == line).or_else(|| {
            st.lines.iter().position(|l| {
                l.fingerprint == line.fingerprint && !st.doomed.contains(&l.fingerprint)
            })
        });
        if let Some(i) = at {
            st.lines.remove(i);
            self.write(&mut st);
        }
    }

    /// The file, whole: a temporary file renamed over it.
    fn write(&self, st: &mut State) {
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

/// A line of the file: 64 hex digits, then optionally a space and `last-resort`.
fn parse(raw: &[u8]) -> Option<Line> {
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
        fingerprint: fingerprint.to_ascii_lowercase(),
        last_resort,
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

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("guard-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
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
        assert!(listed(&dir).is_empty());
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
