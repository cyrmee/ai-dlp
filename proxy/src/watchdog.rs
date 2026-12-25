//! The watchdog: 0.6.0's "busy versus hung" made a restart.
//!
//! 0.6.0 told a busy engine (a request's call missed the deadline while others' calls
//! ended) from a hung one (none ended): a hung engine was turned off until the proxy
//! restarted, and Python scanned everything meanwhile. Here there is nothing to fall back
//! to for good, so a hung engine ends the process and systemd starts it again:
//!
//! - **When.** Scans wait (for admission, [`crate::admission`], or inside the engine's own
//!   pool), and no scan has ended for the whole window (`WORKER_TIMEOUT`, 360 s), counted
//!   from the later of the last scan's end and the moment this wait began. (A wait in the
//!   engine's pool is seen from the first tick that sees it.) With nothing waiting nothing
//!   fires, however long a scan runs: a scan past the deadline gets the last resort on its
//!   own ([`crate::scan`]), and the others are not held up by it.
//! - **What.** It logs the hung line and declares the engine hung: every request being
//!   inspected (waiting for admission, waiting in the engine's pool, or scanning) and every
//!   one that comes in meanwhile gets the last resort with the hung note in its event,
//!   as 0.6.0 noted every request after its engine hung. Once no request is being
//!   inspected (or after `DRAIN` at most), and `GRACE` later for their forwarding, the
//!   process exits with status 1. Before it does, the crash guard forgets the scans that
//!   only waited in the engine's queue, and keeps those that ran ([`crate::guard`]).
//! - **The last resort's pool.** Its two threads are watched the same way, apart from the
//!   engine: requests wait for one of them, and no last resort has ended for the whole
//!   window. The pool is then declared stuck: every request waiting for it, and every one
//!   that comes after, gets the "could not be scanned" note at once (the engine goes on
//!   scanning meanwhile), and the process exits as above.

use crate::admission::{LastResortProgress, Progress};
use crate::log;
use crate::scan::Scanner;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The longest the watchdog waits for the requests being inspected before it exits.
const DRAIN: Duration = Duration::from_secs(30);
/// Then this long for what was scanned to be sent on.
const GRACE: Duration = Duration::from_secs(1);
/// The exit status of a proxy whose engine hung.
pub(crate) const HUNG_EXIT: i32 = 1;

/// What the watchdog remembers between ticks.
#[derive(Debug, Default)]
struct Watch {
    /// Since when the engine's own pool has had scans waiting (as first seen).
    engine_since: Option<Instant>,
}

/// What the watchdog found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stuck {
    /// So many scans wait, and none has ended for the whole window.
    Engine(usize),
    /// So many requests wait for a last-resort thread, and no last resort has ended for
    /// the whole window.
    LastResort(usize),
}

impl Watch {
    /// What is stuck: scans that wait while none has ended for the whole `window`, or
    /// requests that wait for the last resort's pool while no last resort has.
    fn check(
        &mut self,
        now: Instant,
        gate: &Progress,
        engine_queued: usize,
        last_resort: &LastResortProgress,
        window: Duration,
    ) -> Option<Stuck> {
        if engine_queued == 0 {
            self.engine_since = None;
        } else if self.engine_since.is_none() {
            self.engine_since = Some(now);
        }
        let waiting = gate.waiting + engine_queued;
        let began = [gate.waiting_since, self.engine_since]
            .into_iter()
            .flatten()
            .min();
        if let Some(began) = began
            && waiting > 0
            && now.duration_since(began.max(gate.last_finish)) >= window
        {
            return Some(Stuck::Engine(waiting));
        }
        let since = last_resort.waiting_since?.max(last_resort.last_finish);
        (last_resort.waiting > 0 && now.duration_since(since) >= window)
            .then_some(Stuck::LastResort(last_resort.waiting))
    }
}

/// Runs for as long as the proxy does.
pub(crate) async fn run(scanner: Arc<Scanner>) {
    let window = scanner.worker_timeout();
    let tick = (window / 4).clamp(Duration::from_millis(100), Duration::from_secs(1));
    let mut watch = Watch::default();
    loop {
        tokio::time::sleep(tick).await;
        let progress = scanner.gate().progress();
        let last_resort = scanner.last_resorts().progress();
        let found = watch.check(
            Instant::now(),
            &progress,
            scanner.engine_queued(),
            &last_resort,
            window,
        );
        let secs = window.as_secs();
        match found {
            None => continue,
            Some(Stuck::Engine(waiting)) => {
                log::line(format_args!(
                    "ai-dlp: the Rust scan engine did not answer in {secs} s: no scan finished \
                     in {secs} s while {waiting} waited; those are redacted with the built-in \
                     rules only, and the proxy exits to be restarted"
                ));
                scanner.gate().declare_hung();
            }
            Some(Stuck::LastResort(waiting)) => {
                log::line(format_args!(
                    "ai-dlp: the last resort did not answer in {secs} s: none finished in \
                     {secs} s while {waiting} waited; those get the \"could not be scanned\" \
                     note, and the proxy exits to be restarted"
                ));
                scanner.last_resorts().declare_stuck();
            }
        }
        let until = Instant::now() + DRAIN;
        while Instant::now() < until
            && (scanner.gate().progress().waiting > 0
                || scanner.last_resorts().progress().waiting > 0
                || scanner.inspecting() > 0)
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(GRACE).await;
        // A deliberate exit is not a crash: the crash guard keeps the lines of scans that
        // ran (the hung body is among them) and forgets those still queued in the engine.
        let forgotten = scanner.forget_queued();
        if forgotten > 0 {
            log::line(format_args!(
                "ai-dlp: {forgotten} scan(s) still queued in the engine were never started; \
                 their bodies are not remembered as suspect"
            ));
        }
        std::process::exit(HUNG_EXIT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(360);

    fn last_resort(
        waiting: usize,
        since: Option<Instant>,
        last_finish: Instant,
    ) -> LastResortProgress {
        LastResortProgress {
            waiting,
            waiting_since: since,
            last_finish,
        }
    }

    fn progress(waiting: usize, since: Option<Instant>, last_finish: Instant) -> Progress {
        Progress {
            waiting,
            waiting_since: since,
            last_finish,
        }
    }

    /// Idle for longer than the window, then one scan waits in the engine's own pool (a
    /// content-encoded body, say): the window starts when the wait is first seen.
    #[test]
    fn an_engine_queue_after_a_long_idle_spell_does_not_fire_at_once() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        let idle = progress(0, None, t0);
        let lr = last_resort(0, None, t0);
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert_eq!(w.check(at(400), &idle, 0, &lr, WINDOW), None);
        assert_eq!(w.check(at(401), &idle, 1, &lr, WINDOW), None);
        assert_eq!(w.check(at(700), &idle, 1, &lr, WINDOW), None);
        assert_eq!(
            w.check(at(761), &idle, 1, &lr, WINDOW),
            Some(Stuck::Engine(1))
        );
        // The queue empties: the next wait starts afresh.
        assert_eq!(w.check(at(762), &idle, 0, &lr, WINDOW), None);
        assert_eq!(w.check(at(763), &idle, 1, &lr, WINDOW), None);
    }

    #[test]
    fn admission_waits_count_from_their_start_or_the_last_end() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let lr = last_resort(0, None, t0);
        let mut w = Watch::default();
        // waiting since 10 s, the last scan ended at 100 s
        let p = progress(3, Some(at(10)), at(100));
        assert_eq!(w.check(at(459), &p, 0, &lr, WINDOW), None);
        assert_eq!(w.check(at(460), &p, 0, &lr, WINDOW), Some(Stuck::Engine(3)));
        // nothing waits: nothing fires, however long since the last end
        let none = progress(0, None, at(0));
        assert_eq!(
            Watch::default().check(at(10_000), &none, 0, &lr, WINDOW),
            None
        );
    }

    /// Requests waiting for a last-resort thread are watched too, with the last resort's own
    /// ends as progress (an engine scan ending says nothing of the last resort's pool).
    #[test]
    fn last_resort_waits_count_from_their_start_or_the_last_last_resort() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let engine = progress(0, None, at(500));
        let mut w = Watch::default();
        let lr = last_resort(2, Some(at(10)), at(100));
        assert_eq!(w.check(at(459), &engine, 0, &lr, WINDOW), None);
        assert_eq!(
            w.check(at(460), &engine, 0, &lr, WINDOW),
            Some(Stuck::LastResort(2))
        );
        // Nothing waits for it: a last resort running for long fires nothing.
        let idle = last_resort(0, None, at(0));
        assert_eq!(w.check(at(10_000), &engine, 0, &idle, WINDOW), None);
    }
}
