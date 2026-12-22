//! Calendar dates as Python's `datetime.date` reads and shows them (a team policy's
//! `expires`).

use crate::time;

/// A date of the proleptic Gregorian calendar, from year 1 to 9999 (Python's `date`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    year: i64,
    month: i64,
    day: i64,
}

impl Date {
    /// The date, when there is one (`date(year, month, day)`).
    pub fn new(year: i64, month: i64, day: i64) -> Option<Date> {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match month {
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => 31,
        };
        ((1..=9999).contains(&year) && (1..=12).contains(&month) && (1..=days).contains(&day))
            .then_some(Date { year, month, day })
    }

    /// `d.isoformat()`: `YYYY-MM-DD`.
    pub fn iso(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// `d + timedelta(days=n)`; the last or first date there is when that is past it.
    pub fn plus_days(&self, n: i64) -> Date {
        let days = days_from_civil(self.year, self.month, self.day).saturating_add(n);
        civil_from_days(days).unwrap_or(if n < 0 {
            Date {
                year: 1,
                month: 1,
                day: 1,
            }
        } else {
            Date {
                year: 9999,
                month: 12,
                day: 31,
            }
        })
    }
}

/// `date.today()`: the local date. A clock no calendar holds counts as past every date.
pub fn today() -> Date {
    time::local(time::now_ms())
        .and_then(|tm| Date::new(tm.year, tm.month.into(), tm.day.into()))
        .unwrap_or(Date {
            year: 9999,
            month: 12,
            day: 31,
        })
}

/// `date.fromisoformat(text)` as Python 3.11 and later (3.12 is 0.6.0's) read it; None where
/// it raises. The text is 7, 8 or 10 bytes: `YYYY-MM-DD`, `YYYYMMDD`, `YYYY-Www`, `YYYYWww`
/// (the week's Monday), `YYYY-Www-D` or `YYYYWwwD`. CPython reads the date from the front
/// and does not look at what follows a whole one in those lengths (`20270630-1`), so neither
/// does this.
pub fn from_iso(text: &[u8]) -> Option<Date> {
    if !matches!(text.len(), 7 | 8 | 10) || std::str::from_utf8(text).is_err() {
        return None;
    }
    let digits = |from: usize, n: usize| -> Option<i64> {
        text.get(from..from + n)?.iter().try_fold(0, |all, b| {
            b.is_ascii_digit().then(|| all * 10 + i64::from(b - b'0'))
        })
    };
    let year = digits(0, 4)?;
    let dashes = text[4] == b'-';
    let mut at = 4 + usize::from(dashes);
    // The dash before the last part, when the first one was there.
    let dash = |at: &mut usize| {
        if dashes {
            *at += 1;
            return text.get(*at - 1) == Some(&b'-');
        }
        true
    };
    if text.get(at) == Some(&b'W') {
        let week = digits(at + 1, 2)?;
        at += 3;
        let day = if at == text.len() {
            1
        } else {
            if !dash(&mut at) {
                return None;
            }
            digits(at, 1)?
        };
        return from_week(year, week, day);
    }
    let month = digits(at, 2)?;
    at += 2;
    if !dash(&mut at) {
        return None;
    }
    Date::new(year, month, digits(at, 2)?)
}

/// `date.fromisocalendar(year, week, day)`: day 1 is Monday; week 1 holds the year's first
/// Thursday.
fn from_week(year: i64, week: i64, day: i64) -> Option<Date> {
    // The Monday of week 1 of `year`: of the week 4 January is in.
    let first = |year: i64| {
        let jan4 = days_from_civil(year, 1, 4);
        jan4 - (jan4 + 3).rem_euclid(7) // 1970-01-01 was a Thursday
    };
    let weeks = (first(year + 1) - first(year)) / 7;
    if !(1..=9999).contains(&year) || !(1..=weeks).contains(&week) || !(1..=7).contains(&day) {
        return None;
    }
    civil_from_days(first(year) + (week - 1) * 7 + day - 1)
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date that many days after 1970-01-01; None outside [`Date`]'s years.
fn civil_from_days(days: i64) -> Option<Date> {
    if !(days_from_civil(1, 1, 1)..=days_from_civil(9999, 12, 31)).contains(&days) {
        return None;
    }
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Date::new(year, month, doy - (153 * mp + 2) / 5 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_and_dates_round_trip() {
        let mut date = Date::new(1896, 2, 27).unwrap();
        let start = days_from_civil(1896, 2, 27);
        for n in 0..80_000 {
            assert_eq!(civil_from_days(start + n), Some(date), "{n}");
            let next = date.plus_days(1);
            assert!(next > date);
            date = next;
        }
        let last = Date::new(9999, 12, 31).unwrap();
        assert_eq!(last.plus_days(1), last);
        assert_eq!(last.plus_days(-1).iso(), "9999-12-30");
        assert_eq!(Date::new(2027, 2, 29), None);
    }
}
