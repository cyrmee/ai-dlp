//! The crash guard: one bad body costs one restart, never a loop.
//!
//! A crash the process cannot catch (a C library's abort, a stack overflow, an
//! out-of-memory kill) ends the proxy mid-scan, and the app sends the same request again
//! once the proxy is back. So before a body is scanned, its fingerprint is written to
//! `<state>/scan-in-progress`; it is taken out again when the scan ends, whatever the
//! outcome. A fingerprint still there at start belongs to a scan the process died in: a
//! body with that fingerprint is not given to the engine again, it gets the last resort
//! (with a note), and its line is taken out once that scan ends.
//!
//! - **The file.** One lowercase hex fingerprint per line (HMAC-SHA256 of the body as it
//!   came, keyed with the marker key: `aidlp_scan::marker::fingerprint`, as allow.txt's),
//!   at most `MAX_ENTRIES`, the oldest dropped first. Written whole each time to a
//!   temporary file (O_EXCL, O_NOFOLLOW, mode 0600, as 0.6.0 writes its state files) that
//!   is then renamed over it. No value from a request is ever in it.
//! - **Failures.** A file that cannot be written is logged once; scans go on.

use crate::log;
use std::collections::{HashSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The most fingerprints the file holds.
pub(crate) const MAX_ENTRIES: usize = 64;

pub(crate) struct CrashGuard {
    path: PathBuf,
    key: Vec<u8>,
    state: Mutex<State>,
}

struct State {
    /// The file's lines, oldest first.
    lines: VecDeque<String>,
    /// The fingerprints listed at start whose body has not been scanned since.
    suspects: HashSet<String>,
    /// A write failed (logged once).
    failed: bool,
}

/// A body's place in the file while it is scanned; its line goes when this is dropped.
pub(crate) struct Entry<'a> {
    guard: &'a CrashGuard,
    fingerprint: String,
}

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        self.guard.leave(&self.fingerprint);
    }
}

impl CrashGuard {
    /// The guard of `<state_dir>/scan-in-progress`: what it lists now are the suspects.
    pub(crate) fn new(state_dir: &Path, key: &[u8]) -> CrashGuard {
        let path = state_dir.join("scan-in-progress");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut lines: VecDeque<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| l.len() == 64 && l.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_ascii_lowercase)
            .collect();
        while lines.len() > MAX_ENTRIES {
            lines.pop_front();
        }
        let suspects: HashSet<String> = lines.iter().cloned().collect();
        if !suspects.is_empty() {
            log::line(format_args!(
                "ai-dlp: {} scan(s) were in progress when the proxy last stopped; the same \
                 request body, if sent again, gets the built-in rules only",
                suspects.len()
            ));
        }
        CrashGuard {
            path,
            key: key.to_vec(),
            state: Mutex::new(State {
                lines,
                suspects,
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

    /// Whether a scan of this body was in progress when the proxy last died.
    pub(crate) fn is_suspect(&self, fingerprint: &str) -> bool {
        self.lock().suspects.contains(fingerprint)
    }

    /// Lists the body as being scanned (a suspect's line is there already), until the
    /// entry is dropped.
    pub(crate) fn enter(&self, fingerprint: String) -> Entry<'_> {
        let mut st = self.lock();
        if !st.suspects.contains(&fingerprint) {
            st.lines.push_back(fingerprint.clone());
            while st.lines.len() > MAX_ENTRIES {
                st.lines.pop_front();
            }
            self.write(&mut st);
        }
        Entry {
            guard: self,
            fingerprint,
        }
    }

    fn leave(&self, fingerprint: &str) {
        let mut st = self.lock();
        st.suspects.remove(fingerprint);
        if let Some(i) = st.lines.iter().position(|l| l == fingerprint) {
            st.lines.remove(i);
            self.write(&mut st);
        }
    }

    /// The file, whole: a temporary file renamed over it.
    fn write(&self, st: &mut State) {
        let mut text = String::with_capacity(st.lines.len() * 65);
        for line in &st.lines {
            text.push_str(line);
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
    fn a_scan_is_listed_while_it_runs_and_a_leftover_is_a_suspect_once() {
        let dir = scratch("life");
        let key = [7u8; 32];
        let guard = CrashGuard::new(&dir, &key);
        let fp = guard.fingerprint(b"body one");
        assert_eq!(fp, aidlp_scan::marker::fingerprint(&key, b"body one"));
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
        assert!(after.is_suspect(&fp));
        assert!(!after.is_suspect(&after.fingerprint(b"another")));
        let entry = after.enter(fp.clone());
        assert_eq!(listed(&dir), vec![fp.clone()], "not listed twice");
        drop(entry);
        assert!(listed(&dir).is_empty());
        assert!(!after.is_suspect(&fp));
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
    fn junk_lines_are_ignored() {
        let dir = scratch("junk");
        let fp = "ab".repeat(32);
        std::fs::write(
            dir.join("scan-in-progress"),
            format!("not hex\n{fp}\n{}\n", "c".repeat(63)),
        )
        .unwrap();
        let guard = CrashGuard::new(&dir, &[1u8; 32]);
        assert!(guard.is_suspect(&fp));
        assert_eq!(guard.lock().lines.len(), 1);
    }
}
