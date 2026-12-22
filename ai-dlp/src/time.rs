//! Local dates, as Python's `time.localtime` and `time.strftime` give them: in the
//! process's time zone (`TZ`, else the system's), through the C library's `localtime_r`.

unsafe extern "C" {
    /// POSIX `tzset` (the libc crate does not declare it).
    fn tzset();
}

/// A local date and time (Python's `struct_time`, the parts the commands show).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tm {
    pub year: i64,
    pub month: i32,
    pub day: i32,
    pub hour: i32,
    pub minute: i32,
}

/// `int(time.time() * 1000)`.
pub fn now_ms() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

/// `time.localtime(seconds)`; None past the C library's year range, where Python raises.
pub fn local_seconds(seconds: i64) -> Option<Tm> {
    let t = seconds as libc::time_t;
    // SAFETY: tzset reads the time zone settings into the C library's own state, as Python's
    // time module does at import; localtime_r writes only into `tm`, a zeroed struct of ours.
    let tm = unsafe {
        tzset();
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return None;
        }
        tm
    };
    Some(Tm {
        year: i64::from(tm.tm_year) + 1900,
        month: tm.tm_mon + 1,
        day: tm.tm_mday,
        hour: tm.tm_hour,
        minute: tm.tm_min,
    })
}

/// `time.localtime(ms / 1000)`; None past the C library's year range, where Python raises.
pub fn local(ms: i64) -> Option<Tm> {
    local_seconds(ms.div_euclid(1000))
}

/// `time.strftime('%Y-%m-%d', tm)`: the C library's `%Y`, a year of fewer than four digits
/// as it is.
pub fn fmt_ymd(tm: &Tm) -> String {
    format!("{}-{:02}-{:02}", tm.year, tm.month, tm.day)
}

/// `time.strftime('%Y-%m-%d %H:%M', tm)`.
pub fn fmt_ymd_hm(tm: &Tm) -> String {
    format!("{} {:02}:{:02}", fmt_ymd(tm), tm.hour, tm.minute)
}

/// `time.strftime('%Y-%m-%d')`: today's date in the local time zone. A clock past the C
/// library's year range is shown as its number of seconds.
pub fn today() -> String {
    let now = now_ms();
    match local(now) {
        Some(tm) => fmt_ymd(&tm),
        None => format!("{}", now.div_euclid(1000)),
    }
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
