//! Local dates, as Python's `time.localtime` and `time.strftime` give them: in the
//! process's time zone (`TZ`, else the system's), through the C library's `localtime_r`.

unsafe extern "C" {
    /// POSIX `tzset` (the libc crate does not declare it).
    fn tzset();
}

/// `time.strftime('%Y-%m-%d')`: today's date in the local time zone.
pub fn today() -> String {
    // SAFETY: time(NULL) only returns the current time.
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    date(now)
}

/// `time.strftime('%Y-%m-%d', time.localtime(t))`. A time past the C library's year range
/// (which Python refuses with OverflowError) is shown as its number of seconds.
pub fn date(t: libc::time_t) -> String {
    // SAFETY: tzset reads the time zone settings into the C library's own state, as Python's
    // time module does at import; localtime_r writes only into `tm`, a zeroed struct of ours.
    let tm = unsafe {
        tzset();
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return format!("{t}");
        }
        tm
    };
    format!(
        "{:04}-{:02}-{:02}",
        tm.tm_year as i64 + 1900,
        tm.tm_mon + 1,
        tm.tm_mday
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_iso() {
        let d = today();
        assert_eq!(d.len(), 10, "{d}");
        assert_eq!(&d[4..5], "-");
        assert_eq!(&d[7..8], "-");
    }
}
