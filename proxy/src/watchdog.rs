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
//!   one that comes in meanwhile gets the last resort with 0.6.0's hung note in its event,
//!   as 0.6.0 noted every request after its engine hung. Once no request is being
//!   inspected (or after `DRAIN` at most), and `GRACE` later for their forwarding, the
//!   process exits with status 1.

use crate::admission::Progress;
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

impl Watch {
    /// How many wait, when no scan has ended for the whole `window` while they did.
    fn check(
        &mut self,
        now: Instant,
        gate: &Progress,
        engine_queued: usize,
        window: Duration,
    ) -> Option<usize> {
        if engine_queued == 0 {
            self.engine_since = None;
        } else if self.engine_since.is_none() {
            self.engine_since = Some(now);
        }
        let waiting = gate.waiting + engine_queued;
        let began = [gate.waiting_since, self.engine_since]
            .into_iter()
            .flatten()
            .min()?;
        let since = began.max(gate.last_finish);
        (waiting > 0 && now.duration_since(since) >= window).then_some(waiting)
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
        let Some(waiting) = watch.check(Instant::now(), &progress, scanner.engine_queued(), window)
        else {
            continue;
        };
        let secs = window.as_secs();
        log::line(format_args!(
            "ai-dlp: the Rust scan engine did not answer in {secs} s: no scan finished in \
             {secs} s while {waiting} waited; those are redacted with the built-in rules only, \
             and the proxy exits to be restarted"
        ));
        scanner.gate().declare_hung();
        let until = Instant::now() + DRAIN;
        while Instant::now() < until
            && (scanner.gate().progress().waiting > 0 || scanner.inspecting() > 0)
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(GRACE).await;
        std::process::exit(HUNG_EXIT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(360);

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
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert_eq!(w.check(at(400), &idle, 0, WINDOW), None);
        assert_eq!(w.check(at(401), &idle, 1, WINDOW), None);
        assert_eq!(w.check(at(700), &idle, 1, WINDOW), None);
        assert_eq!(w.check(at(761), &idle, 1, WINDOW), Some(1));
        // The queue empties: the next wait starts afresh.
        assert_eq!(w.check(at(762), &idle, 0, WINDOW), None);
        assert_eq!(w.check(at(763), &idle, 1, WINDOW), None);
    }

    #[test]
    fn admission_waits_count_from_their_start_or_the_last_end() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut w = Watch::default();
        // waiting since 10 s, the last scan ended at 100 s
        let p = progress(3, Some(at(10)), at(100));
        assert_eq!(w.check(at(459), &p, 0, WINDOW), None);
        assert_eq!(w.check(at(460), &p, 0, WINDOW), Some(3));
        // nothing waits: nothing fires, however long since the last end
        let none = progress(0, None, at(0));
        assert_eq!(Watch::default().check(at(10_000), &none, 0, WINDOW), None);
    }
}
