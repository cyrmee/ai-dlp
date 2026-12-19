//! The watchdog: 0.6.0's "busy versus hung" made a restart.
//!
//! 0.6.0 told a busy engine (a request's call missed the deadline while others' calls
//! ended) from a hung one (none ended): a hung engine was turned off until the proxy
//! restarted, and Python scanned everything meanwhile. Here there is nothing to fall back
//! to for good, so a hung engine ends the process and systemd starts it again:
//!
//! - **When.** Scans wait (for admission, [`crate::admission`], or inside the engine's own
//!   pool), and no scan has ended for the whole window (`WORKER_TIMEOUT`, 360 s), counted
//!   from the later of the last scan's end and the moment the wait began. With nothing
//!   waiting nothing fires, however long a scan runs: a scan past the deadline gets the
//!   last resort on its own ([`crate::scan`]), and the others are not held up by it.
//! - **What.** It logs the hung line, and every waiting request (and every one that comes
//!   in meanwhile) gets the last resort with 0.6.0's hung note in its event, as 0.6.0 noted
//!   every request after its engine hung. Once no request is being scanned (or after
//!   `DRAIN` at most), and `GRACE` later for their forwarding, the process exits with
//!   status 1.

use crate::log;
use crate::scan::Scanner;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The longest the watchdog waits for the requests being scanned before it exits.
const DRAIN: Duration = Duration::from_secs(30);
/// Then this long for what was scanned to be sent on.
const GRACE: Duration = Duration::from_secs(1);
/// The exit status of a proxy whose engine hung.
pub(crate) const HUNG_EXIT: i32 = 1;

/// Runs for as long as the proxy does.
pub(crate) async fn run(scanner: Arc<Scanner>) {
    let window = scanner.worker_timeout();
    let tick = (window / 4).clamp(Duration::from_millis(100), Duration::from_secs(1));
    loop {
        tokio::time::sleep(tick).await;
        let p = scanner.gate().progress();
        let waiting = p.waiting + scanner.engine_queued();
        if waiting == 0 {
            continue;
        }
        let since = p
            .waiting_since
            .map_or(p.last_finish, |t| t.max(p.last_finish));
        if since.elapsed() < window {
            continue;
        }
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
