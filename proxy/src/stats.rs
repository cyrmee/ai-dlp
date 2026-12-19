//! Counters the daemon keeps about itself.

use std::sync::atomic::{AtomicUsize, Ordering};

static OPEN_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

/// How many client connections are open right now: counted from accept until the
/// connection's task ends (its end, an error, a timeout or a panic).
pub fn open_connections() -> usize {
    OPEN_CONNECTIONS.load(Ordering::SeqCst)
}

/// One open client connection; dropping it ends the count.
#[derive(Debug)]
pub struct ConnectionGuard(());

impl ConnectionGuard {
    /// Counts a connection that was just accepted.
    pub fn new() -> ConnectionGuard {
        OPEN_CONNECTIONS.fetch_add(1, Ordering::SeqCst);
        ConnectionGuard(())
    }
}

impl Default for ConnectionGuard {
    fn default() -> ConnectionGuard {
        ConnectionGuard::new()
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        OPEN_CONNECTIONS.fetch_sub(1, Ordering::SeqCst);
    }
}
