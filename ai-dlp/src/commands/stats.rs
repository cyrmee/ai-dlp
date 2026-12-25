//! `ai-dlp stats [--days N]` (0.6.0: linux/ai-dlp runs `aidlp_tool.py stats
//! /var/log/ai-dlp/events.jsonl ...`, aidlp_tool.py `cmd_stats`): what was inspected and
//! redacted, from the event log. The section on requests left to the Python engine is
//! replaced by one on the declined, last-resort and crash-guard requests, and requests the
//! proxy refused get a line (tests/e2e/README.md, `RUST_ONLY_LINES`).

use crate::events::{self, Kind, Summary};
use crate::out::Out;
use crate::paths::UserPaths;
use crate::{py, time};
use std::ffi::OsString;

/// Prints the counts; exit 0, 2 for a `--days` that is not a number, 1 for an event
/// 0.6.0's tool stops at with a traceback.
pub fn run(paths: &UserPaths, args: &[OsString]) -> i32 {
    let mut days = 7;
    if let Some(at) = args.iter().position(|a| a == "--days") {
        match args.get(at + 1).and_then(|n| n.to_str()).and_then(py::int) {
            Some(n) => days = n.clamp(1, 365) as i64,
            None => {
                eprintln!("--days needs a number");
                return 2;
            }
        }
    }
    let now = time::now_ms();
    // A test compares the output with one recorded at that time.
    #[cfg(feature = "test-harness")]
    let now = crate::env::var("AIDLP_TEST_NOW")
        .and_then(|at| at.to_str()?.parse().ok())
        .unwrap_or(now);
    let since = now - days * 86_400_000;
    let summary = events::summarize(&events::read_events(&paths.events, since));
    let (s, from) = match (summary, time::local(since)) {
        (Ok(s), Some(from)) => (s, time::fmt_ymd_hm(&from)),
        (Err(why), _) => {
            eprintln!("ai-dlp: cannot read the event log: {why}");
            return 1;
        }
        (_, None) => {
            eprintln!("ai-dlp: the system clock is out of range");
            return 1;
        }
    };
    let mut out = Out::stdout();
    out.line(format!("ai-dlp, last {days} day(s) (since {from})"));
    print(&mut out, &s);
    out.exit_code(0)
}

/// `f"  {key:<{width}} {rest}"`.
fn row(out: &mut Out, key: &[u8], width: usize, rest: String) {
    let mut line = b"  ".to_vec();
    line.extend(py::ljust(key, width));
    line.extend(format!(" {rest}").as_bytes());
    // A lone surrogate, which Python cannot print either, is shown escaped.
    out.line(py::backslashreplace(line));
}

fn print(out: &mut Out, s: &Summary) {
    let total = s.allowed + s.redacted;
    let share = match total {
        0 => String::new(),
        _ => format!("  ({:.1}%)", (100 * s.redacted) as f64 / total as f64),
    };
    out.line(format!("  requests inspected      {total}"));
    out.line(format!("  with redactions         {}{share}", s.redacted));
    out.line(format!(
        "  redactions made         {}  (a value is counted every time it is sent)",
        s.rules.total()
    ));
    out.line(format!("  certificates refused    {}", s.rejected.total()));
    if s.refused > 0 {
        out.line(format!(
            "  requests refused        {}  (by ai-dlp itself, nothing was sent; repeats in 10 minutes count once)",
            s.refused
        ));
    }
    if !s.rules.is_empty() {
        out.line("\nRedactions by rule:");
        for (rule, n) in s.rules.most_common(20) {
            row(out, rule, 32, format!("{n}"));
        }
    }
    if !s.hosts.is_empty() {
        out.line("\nBy service (requests, with redactions):");
        for (host, n) in s.hosts.most_common(15) {
            row(
                out,
                host,
                40,
                format!("{n:>6}  {:>5}", s.redacted_hosts.get(host)),
            );
        }
    }
    if !s.rejected.is_empty() {
        out.line("\nApps refused the certificate for (pinning, or the CA is not trusted):");
        for (host, n) in s.rejected.most_common(10) {
            row(out, host, 40, format!("{n}"));
        }
    }
    if !s.fallback.is_empty() {
        let count = |kinds: &[Kind]| kinds.iter().map(|k| s.fallback.get(k)).sum::<i128>();
        out.line("\nNot scanned by the engine alone (see the proxy's log):");
        for (what, n, how) in [
            (
                "declined",
                count(&[Kind::Declined]),
                "by design: scanned in every readable form with all rules",
            ),
            (
                "last resort",
                count(&[Kind::Failed, Kind::Busy, Kind::Hung]),
                "the engine failed or did not answer in time: built-in rules and listed values only",
            ),
            (
                "crash guard",
                count(&[Kind::CrashGuard]),
                "the body crashed the proxy on an earlier try: built-in rules and listed values only",
            ),
        ] {
            out.line(format!("  {what:<11}  {n}  {how}"));
        }
    }
    if !s.degraded.is_empty() {
        out.line("\nRequests not fully scanned:");
        for (what, n) in s.degraded.most_common(usize::MAX) {
            out.line(format!("  {n:>6}  {what}"));
        }
    }
    if !s.days.is_empty() {
        out.line("\nPer day (inspected, with redactions, certificates refused):");
        let mut days: Vec<_> = s.days.iter().collect();
        days.sort_by(|a, b| a.0.cmp(&b.0));
        for (day, c) in days {
            out.line(format!(
                "  {day}  {:>6}  {:>5}  {:>4}",
                c.allowed + c.redacted,
                c.redacted,
                c.rejected
            ));
        }
    }
}
