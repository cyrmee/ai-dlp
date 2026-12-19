//! The open-file limit (R-2.23). Each client connection can hold two sockets (the client's
//! and the upstream's), plus the listeners, the scan engine's files and the logs.

use crate::log;

/// Descriptors kept back for everything that is not a client connection.
const HEADROOM: u64 = 64;
/// The lowest cap the limit can force.
const FLOOR: usize = 16;

/// The connection cap that fits a descriptor limit of `limit`: `cap` when `limit` holds
/// `2 * cap + 64`, else `(limit - 64) / 2`, never below 16 (nor above `cap`).
pub(crate) fn fitting_cap(cap: usize, limit: u64) -> usize {
    let need = (cap as u64).saturating_mul(2).saturating_add(HEADROOM);
    if limit >= need {
        return cap;
    }
    let fit = usize::try_from(limit.saturating_sub(HEADROOM) / 2).unwrap_or(usize::MAX);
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
    let fitted = fitting_cap(cap, now);
    if fitted < cap {
        log::line(format_args!(
            "ai-dlp: open-file limit {now}: the connection cap is {fitted}, not {cap} \
             (each connection can hold two descriptors)"
        ));
    }
    fitted
}

#[cfg(test)]
mod tests {
    use super::fitting_cap;

    #[test]
    fn cap_fits_the_limit() {
        assert_eq!(fitting_cap(4096, 1_048_576), 4096);
        assert_eq!(fitting_cap(4096, 2 * 4096 + 64), 4096);
        assert_eq!(fitting_cap(4096, 2 * 4096 + 63), (2 * 4096 - 1) / 2);
        assert_eq!(fitting_cap(4096, 1024), (1024 - 64) / 2);
        assert_eq!(fitting_cap(4096, 200), 68);
        assert_eq!(fitting_cap(4096, 64), 16, "floor");
        assert_eq!(fitting_cap(4096, 10), 16, "below the headroom: floor");
        assert_eq!(fitting_cap(8, 100), 8, "never above the asked cap");
        assert_eq!(fitting_cap(4, 70), 4);
        assert_eq!(fitting_cap(100, u64::MAX), 100);
    }
}
