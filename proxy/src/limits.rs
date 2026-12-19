//! The open-file limit (R-2.23, final review 17). What the proxy's descriptors add up to:
//!
//! - **Per client connection, 3:** its own socket; the upstream socket its requests use;
//!   and one more for an upstream connection opened while another is in use (a request
//!   that cannot reuse its route's pooled connection, or two requests of one h2 client
//!   connection to an upstream that speaks HTTP/1).
//! - **The idle upstream pool:** at most [`POOLED`], `upstream::ROUTES` routes keeping
//!   `upstream::POOL_MAX_IDLE` idle connections each (a route's client, and its idle
//!   connections, go when the route falls out of the LRU).
//! - **[`HEADROOM`]** for the rest: the listeners, the scan engine's files and gitleaks's
//!   pipes, the logs, the state files.
//!
//! At start the soft limit is raised to the hard one, and the connection cap lowered to
//! what fits. Not covered: an h2 client connection whose streams go, many at once, to an
//! upstream that speaks only HTTP/1 opens one upstream connection per stream in flight (at
//! most 100, the stream limit). Past the limit a new upstream connection fails (the
//! request gets 502, logged) and an accept waits; nothing is forwarded unscanned.

use crate::log;
use crate::upstream;

/// Descriptors kept back for everything that is not a client connection or the pool.
const HEADROOM: u64 = 64;
/// Descriptors one client connection can hold.
const PER_CONNECTION: u64 = 3;
/// The most idle upstream connections the pool keeps.
pub(crate) const POOLED: u64 = (upstream::ROUTES * upstream::POOL_MAX_IDLE) as u64;
/// The lowest cap the limit can force.
const FLOOR: usize = 16;

/// The connection cap that fits a descriptor limit of `limit` with `pooled` idle upstream
/// connections: `cap` when `limit` holds `3 * cap + pooled + 64`, else what does, never below
/// 16 (nor above `cap`).
pub(crate) fn fitting_cap(cap: usize, limit: u64, pooled: u64) -> usize {
    let fixed = pooled.saturating_add(HEADROOM);
    let need = (cap as u64)
        .saturating_mul(PER_CONNECTION)
        .saturating_add(fixed);
    if limit >= need {
        return cap;
    }
    let fit = usize::try_from(limit.saturating_sub(fixed) / PER_CONNECTION).unwrap_or(usize::MAX);
    fit.max(FLOOR).min(cap)
}

/// Raises the soft `RLIMIT_NOFILE` to the hard limit, and returns the cap that fits the
/// limit now in force (logging one line when it is lower than asked).
pub(crate) fn apply(cap: usize) -> usize {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is valid for the kernel to write and read.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return cap;
    }
    let mut now = lim.rlim_cur;
    if lim.rlim_cur < lim.rlim_max {
        let raised = libc::rlimit {
            rlim_cur: lim.rlim_max,
            rlim_max: lim.rlim_max,
        };
        // SAFETY: as above.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            now = lim.rlim_max;
        } else {
            log::line(format_args!(
                "ai-dlp: cannot raise the open-file limit above {}: {}",
                lim.rlim_cur,
                std::io::Error::last_os_error()
            ));
        }
    }
    if now == libc::RLIM_INFINITY {
        return cap;
    }
    let fitted = fitting_cap(cap, now, POOLED);
    if fitted < cap {
        log::line(format_args!(
            "ai-dlp: open-file limit {now}: the connection cap is {fitted}, not {cap} (each \
             connection can hold {PER_CONNECTION} descriptors, and idle upstream connections \
             up to {POOLED})"
        ));
    }
    fitted
}

#[cfg(test)]
mod tests {
    use super::{POOLED, fitting_cap};

    #[test]
    fn cap_fits_the_limit() {
        const P: u64 = 8192;
        assert_eq!(fitting_cap(4096, 1_048_576, P), 4096);
        assert_eq!(fitting_cap(4096, 3 * 4096 + P + 64, P), 4096);
        assert_eq!(
            fitting_cap(4096, 3 * 4096 + P + 63, P),
            ((3 * 4096 - 1) / 3) as usize
        );
        assert_eq!(
            fitting_cap(4096, 16_384, P),
            ((16_384 - P - 64) / 3) as usize
        );
        assert_eq!(fitting_cap(4096, 1024, 0), (1024 - 64) / 3);
        assert_eq!(fitting_cap(4096, 200, 0), 45);
        assert_eq!(fitting_cap(4096, 8000, P), 16, "below the pool: floor");
        assert_eq!(fitting_cap(4096, 10, 0), 16, "below the headroom: floor");
        assert_eq!(fitting_cap(8, 100, 0), 8, "never above the asked cap");
        assert_eq!(fitting_cap(100, u64::MAX, P), 100);
    }

    /// The pool the model counts is the one upstream.rs keeps.
    #[test]
    fn the_pool_counted_is_the_upstream_pool() {
        assert_eq!(POOLED, 256 * 32);
    }
}
