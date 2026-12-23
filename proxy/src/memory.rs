//! What the proxy gives back when it has nothing to do. Freed memory stays with the process:
//! the allocator returns a page only when all of it is free, and mostly not by itself. And the
//! engine keeps caches (scan/src/cache.rs), sets of values and the regexes' stacks for the
//! next request. So, once no request has been inspected
//!
//! - for [`TRIM_AFTER`]: the allocator gives its free pages back to the system;
//! - for [`RULES_AFTER`]: gitleaks' rules go too, with what they work in (they are read again
//!   in 25 ms);
//! - for [`FORGET_AFTER`]: the engine's caches go too, and then their pages. The next turn of
//!   a long conversation is then scanned as its first one was.
//!
//! Each happens once, until a request is inspected again.

use crate::scan::Scanner;
use std::sync::Arc;
use std::time::{Duration, Instant};

const TRIM_AFTER: Duration = Duration::from_secs(10);
const RULES_AFTER: Duration = Duration::from_secs(60);
const FORGET_AFTER: Duration = Duration::from_secs(600);
const TICK: Duration = Duration::from_secs(10);

/// What a tick finds to be done.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rest {
    /// Return the free pages.
    Trim,
    /// Forget gitleaks' rules, then return the free pages.
    Rules,
    /// Empty the caches too, then return the free pages.
    Forget,
}

/// What is remembered between ticks.
struct Quiet {
    /// Scans that had ended at the last tick, and since when there were no more.
    finished: u64,
    since: Instant,
    /// What was done since then. At the start there is nothing to give back.
    done: Option<Rest>,
}

impl Quiet {
    fn new(now: Instant) -> Quiet {
        Quiet {
            finished: 0,
            since: now,
            done: Some(Rest::Forget),
        }
    }

    /// `finished`: the scans that ended so far; `busy`: a request is being inspected.
    fn check(&mut self, now: Instant, finished: u64, busy: bool) -> Option<Rest> {
        if busy || finished != self.finished {
            (self.finished, self.since, self.done) = (finished, now, None);
            return None;
        }
        let quiet = now.duration_since(self.since);
        let due = if quiet >= FORGET_AFTER {
            Rest::Forget
        } else if quiet >= RULES_AFTER {
            Rest::Rules
        } else if quiet >= TRIM_AFTER {
            Rest::Trim
        } else {
            return None;
        };
        if self.done >= Some(due) {
            return None;
        }
        self.done = Some(due);
        Some(due)
    }
}

/// Above this much memory in use, free pages go back while requests keep coming too, at most
/// every [`TRIM_EVERY`]: a user who never stops would otherwise keep the peak.
const LARGE: u64 = 96 << 20;
const TRIM_EVERY: Duration = Duration::from_secs(60);

/// Runs for as long as the proxy does.
pub(crate) async fn run(scanner: Arc<Scanner>) {
    let mut quiet = Quiet::new(Instant::now());
    let mut trimmed = Instant::now();
    loop {
        tokio::time::sleep(TICK).await;
        let (finished, busy) = (scanner.gate().finished(), scanner.inspecting() > 0);
        let now = Instant::now();
        let mut rest = quiet.check(now, finished, busy);
        if rest.is_none()
            && !busy
            && quiet.done.is_none()
            && now.duration_since(trimmed) >= TRIM_EVERY
            && resident() > LARGE
        {
            rest = Some(Rest::Trim);
        }
        if let Some(rest) = rest {
            trimmed = now;
            let scanner = scanner.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if rest == Rest::Forget {
                    scanner.clear_caches();
                }
                if rest >= Rest::Rules {
                    aidlp_scan::gitleaks::forget_rules();
                }
                trim();
            })
            .await;
        }
    }
}

/// How glibc's allocator is used, once, before the first request. By itself it takes ever
/// larger blocks from its heaps after the first large one is freed (its mmap threshold grows),
/// and a freed block inside a heap stays with the process.
pub(crate) fn settle() {
    #[cfg(target_env = "gnu")]
    // SAFETY: mallopt takes two integers; a value it does not take changes nothing.
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 256 << 10);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 1 << 20);
    }
}

/// Gives the allocator's free pages back to the system.
fn trim() {
    #[cfg(target_env = "gnu")]
    // SAFETY: malloc_trim takes an integer and locks what it needs.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// The memory in use (resident), in bytes; 0 when it is not known.
fn resident() -> u64 {
    let pages = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok());
    // SAFETY: sysconf takes an integer.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    pages.unwrap_or(0) * u64::try_from(page).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_happens_once_until_the_next_request() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut quiet = Quiet::new(start);
        assert_eq!(
            quiet.check(at(1000), 0, false),
            None,
            "nothing was inspected"
        );
        assert_eq!(quiet.check(at(1010), 3, false), None);
        assert_eq!(quiet.check(at(1019), 3, false), None);
        assert_eq!(quiet.check(at(1020), 3, false), Some(Rest::Trim));
        assert_eq!(quiet.check(at(1060), 3, false), None);
        assert_eq!(quiet.check(at(1070), 3, false), Some(Rest::Rules));
        assert_eq!(quiet.check(at(1080), 3, false), None);
        assert_eq!(quiet.check(at(1610), 3, false), Some(Rest::Forget));
        assert_eq!(quiet.check(at(9000), 3, false), None);
        // A request in progress is no rest, however long it takes; then it starts again.
        assert_eq!(quiet.check(at(9010), 3, true), None);
        assert_eq!(quiet.check(at(9900), 3, true), None);
        assert_eq!(quiet.check(at(9910), 4, false), None);
        assert_eq!(quiet.check(at(9920), 4, false), Some(Rest::Trim));
        // A tick that came late: all at once.
        let mut quiet = Quiet::new(start);
        quiet.check(at(0), 1, false);
        assert_eq!(quiet.check(at(700), 1, false), Some(Rest::Forget));
        assert_eq!(quiet.check(at(800), 1, false), None);
    }

    #[test]
    fn the_memory_in_use_is_known() {
        assert!(resident() > 1 << 20);
    }
}
