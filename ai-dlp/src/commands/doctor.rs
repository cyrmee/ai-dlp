//! `ai-dlp doctor [--no-live]` (0.6.0: linux/ai-dlp runs `aidlp_tool.py doctor /etc/ai-dlp
//! /var/log/ai-dlp/events.jsonl --harvest $HARVEST_CONF`, aidlp_tool.py `doctor_checks`):
//! everything ai-dlp needs, one `  PASS|WARN|FAIL|SKIP  <message>` line each, with a live
//! test at the end. The lines about the scan engine are this version's
//! (tests/e2e/README.md, ALLOWED_DIFFS).

use super::config::{Level, all_problems, read_options};
use super::options::{Containers, container_routing};
use super::selftest::check_redaction;
use crate::events::{self, Kind, Summary};
use crate::out::Out;
use crate::paths::UserPaths;
use crate::run::{capture, which_on_path};
use crate::{harvest, py, time};
use aidlp_scan::pypatterns::PII_CATEGORIES;
use proxy::inputs::{cpu_count, pii_settings, rust_scan_limits, total_ram};
use proxy::pytext::{is_space, py_splitlines_str, py_strip};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// How long a program may take (`_run`'s timeout).
const PROGRAM_TIMEOUT: Duration = Duration::from_secs(10);

/// The proxy unit's settings the installer writes: which gitleaks it runs.
const DROP_IN: &str = "/etc/systemd/system/ai-dlp-proxy.service.d/runtime.conf";

/// The system's CA bundles: Arch, Fedora, Debian.
pub(crate) const BUNDLES: [&str; 3] = [
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/certs/ca-certificates.crt",
];

/// `ai-dlp doctor ARGS...`: exit 0, 1 when a check failed. Arguments
/// other than `--no-live` are ignored, as 0.6.0's wrapper ignores them all.
pub fn run(paths: &UserPaths, args: &[OsString]) -> i32 {
    let live = !args.iter().any(|a| a == "--no-live");
    let mut out = Out::stdout();
    let mut failed = false;
    doctor_checks(paths, live, &mut |level, message| {
        out.line(format!("  {}  {message}", level.as_str()));
        failed |= level == Level::Fail;
    });
    out.line(match failed {
        true => "Problems found (FAIL lines above).",
        false => "No problems found.",
    });
    out.exit_code(i32::from(failed))
}

/// 0.6.0's `doctor_checks`: gives `say` each check's (level, message) as it is made.
/// Where 0.6.0 stops with a traceback, a FAIL, and the other checks are still made.
pub fn doctor_checks(paths: &UserPaths, live: bool, say: &mut dyn FnMut(Level, String)) {
    say(
        Level::Pass,
        format!("ai-dlp {} on linux", aidlp_scan::VERSION),
    );
    let routing = check_units(say);
    check_harvest(paths, say);
    check_ca(paths, say);
    check_gitleaks(paths, say);
    let on_path = |tool: &&str| which_on_path(tool).is_some();
    let ocr = ["tesseract", "pdftotext", "pdftoppm"];
    let missing: Vec<&str> = ocr.into_iter().filter(|t| !on_path(t)).collect();
    match missing.is_empty() {
        true => say(Level::Pass, "OCR tools present".into()),
        false => say(
            Level::Warn,
            format!(
                "OCR tools missing ({}): images and PDFs get the readable-text scan only",
                missing.join(", ")
            ),
        ),
    }
    check_settings(paths, say);
    check_events(paths, routing, say);
    match (live, routing) {
        (false, _) => {}
        (true, false) => say(
            Level::Skip,
            "live redaction test (routing is off)".to_string(),
        ),
        (true, true) => live_test(paths, say),
    }
}

/// `text[:n]`.
fn first_chars(text: &str, n: usize) -> String {
    text.chars().take(n).collect()
}

/// `text` with Python's universal newlines.
fn newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// `_run`: whether `args` (a program and its arguments) ended with 0, and its stdout and
/// stderr, stripped; the error's text when it could not be run or took too long.
fn output(args: &[&str]) -> (bool, String) {
    let (program, rest) = args.split_first().expect("a program");
    match capture(Command::new(program).args(rest), None, PROGRAM_TIMEOUT) {
        Err(e) => (false, py::os_error(&e, Path::new(program))),
        Ok(ran) if ran.timed_out() => {
            let args: Vec<String> = args.iter().map(py::repr).collect();
            let why = "timed out after 10 seconds";
            (false, format!("Command '[{}]' {why}", args.join(", ")))
        }
        Ok(ran) => {
            let text = [&ran.stdout[..], &ran.stderr].concat();
            let text = newlines(&String::from_utf8_lossy(&text));
            (ran.code() == Some(0), py_strip(&text).to_string())
        }
    }
}

/// The services, where there is a systemctl; whether AI traffic is routed to the proxy (true
/// where there is none).
fn check_units(say: &mut dyn FnMut(Level, String)) -> bool {
    if which_on_path("systemctl").is_none() {
        return true;
    }
    let active = |unit| output(&["systemctl", "is-active", "--quiet", unit]).0;
    match active("ai-dlp-proxy") {
        true => say(Level::Pass, "proxy service running".into()),
        false => say(
            Level::Fail,
            "proxy service NOT running (sudo systemctl start ai-dlp-proxy)".into(),
        ),
    }
    let routing = active("ai-dlp-firewall");
    match routing {
        true => say(Level::Pass, "routing on".into()),
        false => say(
            Level::Fail,
            "routing OFF: AI traffic is not scanned (ai-dlp on)".into(),
        ),
    }
    match active("ai-dlp-harvest.timer") {
        true => say(Level::Pass, "harvest timer active".into()),
        false => say(Level::Warn, "harvest timer inactive".into()),
    }
    let show = ["show", "ai-dlp-harvest.service", "-p", "Result", "--value"];
    let (shown, result) = output(&[&["systemctl"], &show[..]].concat());
    if shown && !result.is_empty() && result != "success" {
        say(
            Level::Warn,
            format!("the last harvest run failed ({result}): journalctl -u ai-dlp-harvest"),
        );
    }
    routing
}

/// What the last harvest told ([`harvest::Status`]): nothing to say when it was complete and
/// all had a place, or has not run yet.
fn check_harvest(paths: &UserPaths, say: &mut dyn FnMut(Level, String)) {
    let status = harvest::Status::parse(&std::fs::read(&paths.harvest_status).unwrap_or_default());
    if !status.gaps.is_empty() {
        let why = harvest::gap_words(&status.gaps);
        let mut line =
            format!("the last harvest was not complete ({why}): it took no value off its list.");
        // Only the root helper knows how many folders gave values before.
        if status.gaps.contains(&harvest::Gap::Gave) {
            line.push_str(
                " Mount the folder's disk; or, if its secrets are really gone, take the folder \
                 out of harvest.conf (ai-dlp harvest remove DIR).",
            );
        }
        if status.gaps.iter().any(|gap| *gap != harvest::Gap::Gave) {
            line.push_str(
                " See where with: ai-dlp harvest-values ~/.config/ai-dlp/harvest.conf > /dev/null",
            );
        }
        say(Level::Warn, line);
    }
    if status.full {
        say(
            Level::Warn,
            "the harvested list is full: values were left out and are not redacted by it (list \
             fewer folders)"
                .into(),
        );
    }
}

/// The CA: there, valid for long enough, trusted by the system and by Node.
fn check_ca(paths: &UserPaths, say: &mut dyn FnMut(Level, String)) {
    let ca = &paths.ca;
    let shown = py::path(ca);
    let pem = std::fs::read(ca);
    match &pem {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            say(Level::Fail, format!("no CA at {shown}: run the installer"))
        }
        read => {
            let end = match read {
                Ok(pem) => expiry(pem),
                Err(e) => Err(py::os_error(e, ca)),
            };
            match end {
                Ok(end) => {
                    let left = (end as f64 - time::now_ms() as f64 / 1e3) / 86400.0;
                    let (level, hint) = match left {
                        n if n > 30.0 => (Level::Pass, ""),
                        n if n > 0.0 => (Level::Warn, ": run the installer again"),
                        _ => (Level::Fail, ": run the installer again"),
                    };
                    // `int()`: cut towards zero.
                    let days = left as i64;
                    say(
                        level,
                        format!("CA {shown} valid for {days} more day(s){hint}"),
                    );
                }
                Err(why) => say(
                    Level::Fail,
                    format!("CA {shown} unreadable: {}", first_chars(&why, 100)),
                ),
            }
        }
    }
    if let Ok(pem) = &pem {
        let bundles = BUNDLES.map(|bundle| paths.fixed(bundle));
        match in_bundles(pem, &bundles) {
            true => say(Level::Pass, "CA trusted system-wide".into()),
            false => say(
                Level::Fail,
                "CA NOT trusted system-wide: run the installer again".into(),
            ),
        }
    }
    if let Ok(text) = std::fs::read(paths.fixed("/etc/environment")) {
        let set = format!("NODE_EXTRA_CA_CERTS={shown}");
        match String::from_utf8_lossy(&text).contains(&set) {
            true => say(
                Level::Pass,
                "NODE_EXTRA_CA_CERTS set in /etc/environment".into(),
            ),
            false => say(
                Level::Warn,
                "NODE_EXTRA_CA_CERTS not set in /etc/environment (Node apps)".into(),
            ),
        }
    }
    let here = crate::env::var("NODE_EXTRA_CA_CERTS").unwrap_or_default();
    if !here.is_empty() && py::pathlib(Path::new(&here)) != py::pathlib(ca) {
        let here = here.to_string_lossy();
        say(
            Level::Warn,
            format!("NODE_EXTRA_CA_CERTS in this shell points to {here}, not {shown}"),
        );
    }
}

/// When the first certificate of `pem` ends, in seconds since 1970.
fn expiry(pem: &[u8]) -> Result<i64, String> {
    let der = CertificateDer::from_pem_slice(pem).map_err(|e| match e {
        rustls::pki_types::pem::Error::NoItemsFound => "no certificate in the file".to_string(),
        e => e.to_string(),
    })?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).map_err(|e| e.to_string())?;
    Ok(cert.validity().not_after.timestamp())
}

/// `_ca_in_bundles`: whether one of `bundles` holds the certificate `pem`, looked up as
/// text: its lines but the first and the last, joined.
pub(super) fn in_bundles(pem: &[u8], bundles: &[PathBuf]) -> bool {
    let text = newlines(&String::from_utf8_lossy(pem));
    let lines: Vec<&str> = text.split('\n').collect();
    // `[1:-2]`: the text after the last line end is a line too.
    let body = match lines.len() {
        0..=3 => String::new(),
        n => lines[1..n - 2].concat(),
    };
    !body.is_empty()
        && bundles.iter().any(|bundle| {
            std::fs::read(bundle).is_ok_and(|text| {
                String::from_utf8_lossy(&text)
                    .replace(['\r', '\n'], "")
                    .contains(&body)
            })
        })
}

/// Whose rules scan: gitleaks' own, built in, unless the proxy unit names a program or the
/// built-in ones cannot read gitleaks.toml. Then the gitleaks the proxy runs, and its version.
fn check_gitleaks(paths: &UserPaths, say: &mut dyn FnMut(Level, String)) {
    let own = std::fs::read(paths.fixed(DROP_IN))
        .ok()
        .and_then(|text| gitleaks_setting(&String::from_utf8_lossy(&text)));
    if own.is_none() && builtin_rules_scan(&paths.gitleaks_config) {
        let version = aidlp_scan::leaks::VERSION;
        return say(Level::Pass, format!("gitleaks {version} (built in)"));
    }
    let on_path = || which_on_path("gitleaks").map(|p| p.to_string_lossy().into_owned());
    let Some(program) = own.or_else(on_path) else {
        return say(
            Level::Fail,
            "gitleaks not found: only ai-dlp's built-in rules run".into(),
        );
    };
    let (ok, reported) = output(&[&program, "version"]);
    let level = if ok { Level::Pass } else { Level::Fail };
    let version = gitleaks_version(&reported);
    say(level, format!("gitleaks {version} ({program})"));
}

/// Whether the built-in rules can read the file `config` (or there is none).
fn builtin_rules_scan(config: &Path) -> bool {
    match std::fs::read_to_string(config) {
        Ok(text) => aidlp_scan::leaks::Rules::read(Some(&text)).is_ok(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// `re.search(r"AI_DLP_GITLEAKS=(\S+)", text)`.
fn gitleaks_setting(text: &str) -> Option<String> {
    text.split("AI_DLP_GITLEAKS=")
        .skip(1)
        .map(|rest| rest.split(is_space).next().unwrap_or_default())
        .find(|value| !value.is_empty())
        .map(str::to_string)
}

/// The version `gitleaks version` printed, or, when the build does not carry one (Arch's
/// prints "version is set by build process"), the package manager's.
fn gitleaks_version(reported: &str) -> String {
    let first = py_splitlines_str(reported).first().copied();
    let first = py_strip(first.unwrap_or_default());
    // `re.search(r"\d+\.\d+", first)`.
    let numbered = first
        .as_bytes()
        .windows(3)
        .any(|w| matches!(w, [a, b'.', b] if a.is_ascii_digit() && b.is_ascii_digit()));
    if numbered {
        return first.to_string();
    }
    if which_on_path("pacman").is_some() {
        let (ok, out) = output(&["pacman", "-Q", "gitleaks"]);
        let version = out.split(is_space).filter(|w| !w.is_empty()).nth(1);
        if let (true, Some(version)) = (ok, version) {
            return format!("{version} (from pacman)");
        }
    }
    "(this build does not report its version)".to_string()
}

/// Whether the file `path` is there (or may be: its folder is closed) and cannot be read; if
/// so, a WARN. 0.6.0 takes such a file as empty, or not there.
fn warn_unreadable(path: &Path, say: &mut dyn FnMut(Level, String)) -> bool {
    let read = std::fs::File::open(path).and_then(|mut file| file.read(&mut [0]));
    match read {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            let why = py::os_error(&e, path);
            say(Level::Warn, format!("cannot read a file: {why}"));
            true
        }
        _ => false,
    }
}

/// The settings files, and what the options turn on (nothing when options.conf is there and
/// cannot be read: the defaults may not be what is set). 0.6.0 reads options.conf again for
/// each line, and names its problems on stderr each time.
fn check_settings(paths: &UserPaths, say: &mut dyn FnMut(Level, String)) {
    let (problems, unread) = all_problems(paths);
    let closed = warn_unreadable(&paths.options, say);
    if problems.is_empty() && unread.is_empty() && !closed {
        say(Level::Pass, "settings are valid".into());
    }
    problems
        .into_iter()
        .for_each(|(level, line)| say(level, line));
    unread.into_iter().for_each(|why| say(Level::Fail, why));
    if closed {
        return;
    }
    let (enabled, _) = pii_settings(&read_options(&paths.options));
    let names: Vec<&str> = PII_CATEGORIES
        .iter()
        .filter(|(_, (rule, _))| enabled.iter().any(|on| on == rule))
        .map(|(category, _)| *category)
        .collect();
    let names = match names.is_empty() {
        true => "none".to_string(),
        false => names.join(", "),
    };
    say(Level::Pass, format!("personal data redacted: {names}"));
    say(Level::Pass, engine_line(&read_options(&paths.options)));
    // 0.6.0 reads the options a third time here, and names their problems again.
    read_options(&paths.options);
    let containers = container_routing(paths);
    let engine = ["docker", "podman"]
        .into_iter()
        .find(|name| which_on_path(name).is_some());
    match (containers, engine) {
        (Containers::On, _) => say(
            Level::Pass,
            "container networks inspected (Docker/Podman; containers must trust the CA)".into(),
        ),
        (Containers::NoRules, _) => say(
            Level::Fail,
            format!(
                "container networks NOT inspected: containers is on, but {} is missing or empty \
                 (run the installer again)",
                paths.container_rules.display()
            ),
        ),
        (Containers::Refused, _) => say(
            Level::Fail,
            format!(
                "container networks NOT inspected: containers is on, but nft refused the rules \
                 in {} (run the installer again)",
                paths.container_rules.display()
            ),
        ),
        (Containers::Off, Some(engine)) => say(
            Level::Skip,
            format!(
                "container networks not inspected ({engine} is installed; optional: ai-dlp \
                 containers on)"
            ),
        ),
        (Containers::Off, None) => {}
    }
}

/// The scan engine's limits, as the proxy takes them from `options` and this machine.
fn engine_line(options: &HashMap<String, String>) -> String {
    let get = |key: &str| options.get(key).map_or("auto", String::as_str);
    let (threads, budget) = rust_scan_limits(options, cpu_count(), total_ram());
    let mut line = format!(
        "scans run in the Rust engine: up to {threads} threads, {} MB for scans in progress \
         (scan-workers = {}, scan-memory = {})",
        budget >> 20,
        get("scan-workers"),
        get("scan-memory")
    );
    let engine = get("scan-engine");
    if !matches!(engine, "auto" | "rust") {
        line.push_str(&format!(
            "; scan-engine = {engine} has no effect (one engine on Linux)"
        ));
    }
    line
}

/// The last day of events.
fn check_events(paths: &UserPaths, routing: bool, say: &mut dyn FnMut(Level, String)) {
    let mut rotated = paths.events.clone().into_os_string();
    rotated.push(".1");
    let closed = [Path::new(&rotated), &paths.events].map(|file| warn_unreadable(file, say));
    let since = time::now_ms() - 86_400_000;
    let day = match events::summarize(&events::read_events(&paths.events, since)) {
        Ok(day) => day,
        Err(why) => return say(Level::Fail, format!("cannot read the event log: {why}")),
    };
    last_day(&day, say);
    let idle = day.allowed + day.redacted == 0 && closed == [false, false];
    if paths.events.exists() && idle && routing {
        say(
            Level::Warn,
            "no AI requests inspected in the last day (is anything using the listed services?)"
                .into(),
        );
    }
}

/// What the last day's events say went wrong.
fn last_day(day: &Summary, say: &mut dyn FnMut(Level, String)) {
    if !day.rejected.is_empty() {
        let hosts: Vec<String> = day
            .rejected
            .most_common(5)
            .into_iter()
            .map(|(host, _)| String::from_utf8_lossy(&py::backslashreplace(host)).into_owned())
            .collect();
        say(
            Level::Warn,
            format!(
                "apps refused the certificate for {} in the last day: they pin certificates or \
                 do not trust the CA (restart them; NODE_EXTRA_CA_CERTS for Node apps)",
                hosts.join(", ")
            ),
        );
    }
    for (what, n) in day.degraded.iter() {
        say(
            Level::Warn,
            format!("{n} request(s) in the last day: {what}"),
        );
    }
    let count = |kind| day.fallback.get(&kind);
    let (failed, busy) = (count(Kind::Failed), count(Kind::Busy));
    let (hung, crash) = (count(Kind::Hung), count(Kind::CrashGuard));
    let last_resort = failed + busy + hung + crash;
    if last_resort > 0 {
        say(
            Level::Warn,
            format!(
                "the last resort handled {last_resort} request(s) in the last day (failed \
                 {failed}, busy {busy}, hung {hung}, crash guard {crash}): see the proxy's log"
            ),
        );
    }
    let declined = count(Kind::Declined);
    if declined > 0 {
        say(
            Level::Pass,
            format!(
                "the Rust engine declined {declined} request(s) in the last day, by design; each \
                 was scanned in every readable form with all rules"
            ),
        );
    }
    if day.refused > 0 {
        say(
            Level::Warn,
            format!(
                "requests refused by ai-dlp in the last day: {} (nothing was sent; repeats in 10 \
                 minutes count once; see the proxy's log)",
                day.refused
            ),
        );
    }
}

/// A request with fake secrets, answered by the proxy itself: `ai-dlp test`'s first check,
/// in one line. The built-in rules know every fake secret, so the values come back redacted
/// when gitleaks or the engine does not work, too: the event the proxy writes before it
/// answers says so.
fn live_test(paths: &UserPaths, say: &mut dyn FnMut(Level, String)) {
    let start = time::now_ms();
    let mut out = Out::new(Vec::new());
    let checked = check_redaction(&paths.ca, &mut out);
    let passed = checked == Ok(true);
    let why = match checked {
        Ok(true) => String::new(),
        Ok(false) => {
            let printed = String::from_utf8_lossy(&out.into_inner()).into_owned();
            let failed: Vec<&str> = py_splitlines_str(&printed)
                .into_iter()
                .filter(|line| line.contains("FAIL"))
                .map(py_strip)
                .collect();
            failed.join(" / ")
        }
        Err(why) => why,
    };
    match passed {
        true => say(
            Level::Pass,
            "live test: fake secrets sent to api.anthropic.com came back redacted".into(),
        ),
        false => say(
            Level::Fail,
            format!("live test failed: {}", first_chars(&why, 300)),
        ),
    }
    let Some(notes) = events::test_notes(&paths.events, start) else {
        if passed {
            say(
                Level::Warn,
                format!(
                    "the live test's scan could not be confirmed: no event of it in {}, so \
                     gitleaks and the scan engine may not work",
                    py::path(&paths.events)
                ),
            );
        }
        return;
    };
    let bad: Vec<String> = notes
        .into_iter()
        .filter(|n| events::incomplete(n))
        .collect();
    if !bad.is_empty() {
        let bad = first_chars(&bad.join(" / "), 300);
        say(
            Level::Fail,
            format!("the live test's scan was incomplete ({bad}): see the proxy's log"),
        );
    }
}
