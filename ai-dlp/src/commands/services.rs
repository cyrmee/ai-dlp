//! The commands about the services: `ai-dlp status`, `version`, `on` and `off`
//! (linux/ai-dlp).
//!
//! `on` and `off` end with what is true, not with what was asked for:
//! - They elevate first and read nothing before that, so `off` works with the proxy dead,
//!   the settings broken or the CA gone.
//! - `off` elevates `admin firewall-down`, which removes the rules even when systemd would
//!   not, and looks whether they are gone. Its last line says what routing is.
//! - `on` elevates `admin turn-on`, which routes only to a proxy that answers. 0.6.0's
//!   notice comes only when it is so.
//! - Only a root helper's look at the rules leads to the word "off".
//! - When the state is not the one asked for, the exit code is not 0.

use super::config::options_in_effect;
#[cfg(target_os = "linux")]
use super::doctor::{BUNDLES, in_bundles};
#[cfg(unix)]
use crate::admin::firewall_down::{COMES_BACK, OFF, STILL_ON};
#[cfg(unix)]
use crate::admin::turn_on::{BLOCKED, NOT_ON, ON, STAYS_ON, TAKEN, UNCHANGED};
#[cfg(unix)]
use crate::elevate::{self, Tty};
use crate::net::{Client, Environment, Roots};
use crate::out::Out;
use crate::paths::UserPaths;
use crate::run::{capture, which_on_path};
use aidlp_scan::VERSION;
#[cfg(unix)]
use std::ffi::OsString;
use std::process::Command;
use std::time::Duration;

const PROXY: &str = "ai-dlp-proxy";
const ROUTING: &str = "ai-dlp-firewall";

/// How long systemctl and journalctl may take to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(5);

/// The page GitHub redirects to the latest release's.
const RELEASES: &str = "https://github.com/cyrmee/ai-dlp/releases/latest";

/// How long GitHub may take (curl's `--max-time`).
const RELEASES_TIMEOUT: Duration = Duration::from_secs(8);

/// `ai-dlp status`: always exit 0.
#[cfg(unix)]
pub fn status_command(paths: &UserPaths) -> i32 {
    let mut out = Out::stdout();
    print_status(paths, &shown_state(PROXY), &shown_state(ROUTING), &mut out);
    out.exit_code(0)
}

#[cfg(unix)]
fn print_status(paths: &UserPaths, proxy: &str, routing: &str, out: &mut Out) {
    out.line(format!("proxy:    {proxy}"));
    out.line(format!("routing:  {routing}"));
    out.line(match ca_is_trusted(paths) {
        true => [
            b"CA:       trusted (",
            paths.ca.as_os_str().as_encoded_bytes(),
            b")",
        ]
        .concat(),
        false => b"CA:       NOT trusted (re-run the installer)".to_vec(),
    });
    out.line(format!("version:  {VERSION}"));
    let reveal = if reveal_is_on(paths) { "on" } else { "off" };
    out.line(format!("reveal:   {reveal}"));
    let node = crate::env::var("NODE_EXTRA_CA_CERTS")
        .filter(|v| !v.is_empty())
        .map_or(b"<not set>".to_vec(), OsString::into_encoded_bytes);
    out.line([b"NODE_EXTRA_CA_CERTS in this shell: ", &node[..]].concat());
}

/// The states of the proxy and of the routing, as `systemctl is-active` names them; None when
/// ai-dlp is not installed.
#[cfg(target_os = "linux")]
pub(crate) fn states(paths: &UserPaths) -> Option<[String; 2]> {
    let unit = paths.fixed("/etc/systemd/system/ai-dlp-proxy.service");
    unit.exists().then(|| [PROXY, ROUTING].map(shown_state))
}

#[cfg(target_os = "macos")]
pub(crate) use crate::macos::{ca_is_trusted, states};
#[cfg(windows)]
pub(crate) use crate::windows::{ca_is_trusted, states};

/// Whether the system trusts ai-dlp's CA.
#[cfg(target_os = "linux")]
pub(crate) fn ca_is_trusted(paths: &UserPaths) -> bool {
    let bundles = BUNDLES.map(|bundle| paths.fixed(bundle));
    std::fs::read(&paths.ca).is_ok_and(|pem| in_bundles(&pem, &bundles))
}

/// Whether reveal is on, as the proxy takes options.conf.
pub(crate) fn reveal_is_on(paths: &UserPaths) -> bool {
    options_in_effect(paths)
        .get("reveal")
        .is_some_and(|v| matches!(v.as_str(), "on" | "true" | "yes" | "1"))
}

/// What `program ARGS` prints on stdout, without its last line ends; None when it cannot be
/// run or does not end in time.
fn ask_program(program: &str, args: &[&str]) -> Option<String> {
    let program = which_on_path(program)?;
    let ran = capture(Command::new(program).args(args), None, ANSWER_TIMEOUT).ok()?;
    if ran.timed_out() {
        return None;
    }
    let text = String::from_utf8_lossy(&ran.stdout);
    Some(text.trim_end_matches('\n').to_string())
}

/// `systemctl is-active UNIT`: `active`, `inactive`, `failed`, ...; `unknown` when it does
/// not say.
pub(crate) fn shown_state(unit: &str) -> String {
    ask_program("systemctl", &["is-active", unit])
        .filter(|state| !state.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

#[cfg(unix)]
const IS_OFF: &str = "Routing is off: AI traffic goes out unscanned.";

#[cfg(unix)]
const STILL_ON_LINE: &str = "Routing may still be on: its rules could not be removed.";

#[cfg(unix)]
const COMES_BACK_LINE: &str = "Routing is off now, but it comes back at the next start: \
                               ai-dlp-firewall could not be disabled (sudo systemctl disable \
                               ai-dlp-firewall).";

/// What is known when the root part did not run: the unit's state, which does not say whether
/// nft has the rules (only root can look).
#[cfg(unix)]
fn unchecked_line() -> String {
    let state = shown_state(ROUTING);
    format!("{ROUTING} is {state}; whether its rules are loaded was not checked.")
}

/// Elevates `argv`; its exit code (elevate's own when it could not be run).
#[cfg(unix)]
fn elevate_for_code(argv: &[OsString]) -> i32 {
    let argv: Vec<_> = argv.iter().map(OsString::as_os_str).collect();
    elevate::exit_code(elevate::elevate(&argv, None, Tty::Stdin))
}

/// `ai-dlp off`: exit 0 only when routing is off, and stays off.
#[cfg(unix)]
pub fn off_command(paths: &UserPaths) -> i32 {
    let mut out = Out::stdout();
    let code = elevate_for_code(&elevate::admin_argv("firewall-down", &[]));
    match code {
        OFF => {
            print_status(paths, &shown_state(PROXY), &shown_state(ROUTING), &mut out);
            out.line(IS_OFF);
            return out.exit_code(code);
        }
        COMES_BACK => {
            out.line(COMES_BACK_LINE);
            return out.exit_code(code);
        }
        STILL_ON => out.line(STILL_ON_LINE),
        _ => out.line(unchecked_line()),
    }
    let what = match code {
        STILL_ON => "routing was not turned off",
        _ => "`off` did not finish",
    };
    eprintln!(
        "ai-dlp: {what}; to do it by hand: sudo systemctl disable --now \
         {ROUTING}; sudo nft delete table inet ai_dlp"
    );
    out.exit_code(code)
}

/// `ai-dlp on`: exit 0 only when routing is on and the proxy answers.
#[cfg(unix)]
pub fn on_command(paths: &UserPaths) -> i32 {
    let mut out = Out::stdout();
    let code = elevate_for_code(&elevate::admin_argv("turn-on", &[]));
    let last = match code {
        ON => {
            "\nAll HTTPS from your apps now goes through the proxy; only the listed domains\n\
             (ai-dlp domains) are decrypted and inspected. AI apps started before the\n\
             current certificate was installed cannot connect: restart them."
        }
        NOT_ON => IS_OFF,
        BLOCKED => {
            "\nHTTPS IS BLOCKED: routing is on, as it was before, but the proxy does not answer.\n\
             Your apps cannot connect until it is back. See why with: ai-dlp log\n\
             To let them connect without ai-dlp (AI traffic goes out unscanned): ai-dlp off"
        }
        STAYS_ON => {
            "Routing is on, as it was before, and the proxy answers; but not everything asked \
             for was done (see above)."
        }
        TAKEN => {
            "\nANOTHER PROGRAM HAS THE PROXY'S PORT: routing is on, as it was before, so HTTPS from\n\
             your apps goes to that program, not to ai-dlp (see above). Stop it, then run ai-dlp on\n\
             again; or turn routing off (AI traffic goes out unscanned): ai-dlp off"
        }
        UNCHANGED => "The routing was not changed (see above): try again in a moment.",
        COMES_BACK => COMES_BACK_LINE,
        STILL_ON => STILL_ON_LINE,
        _ => {
            eprintln!("ai-dlp: `on` did not finish; try again, or as root: ai-dlp admin turn-on");
            out.line(unchecked_line());
            return out.exit_code(code);
        }
    };
    print_status(paths, &shown_state(PROXY), &shown_state(ROUTING), &mut out);
    out.line(last);
    out.exit_code(code)
}

/// `ai-dlp version`: always exit 0. GitHub is asked last, when the rest is printed.
pub fn version_command() -> i32 {
    let mut out = Out::stdout();
    out.line(format!("installed: {VERSION}"));
    let running = running_version();
    let pending = match &running {
        Some(running) if running != VERSION => {
            "  (restart pending: sudo systemctl restart ai-dlp-proxy)"
        }
        _ => "",
    };
    let running = running.as_deref().unwrap_or("unknown");
    out.line(format!("running:   {running}{pending}"));
    let latest = latest_version();
    let shown = latest.as_deref().unwrap_or("unknown (offline?)");
    out.line(format!("latest:    {shown}"));
    if latest.is_some_and(|latest| version_newer(VERSION, &latest)) {
        out.line(format!("An update is available: {RELEASES}"));
    }
    out.exit_code(0)
}

/// The version the proxy logged when it started: in this run of the service, else (a
/// journalctl without --grep) in its last 2000 lines.
fn running_version() -> Option<String> {
    let show = ["show", "-p", "InvocationID", "--value", PROXY];
    let run = ask_program("systemctl", &show).filter(|id| !id.is_empty());
    let of_run = run.and_then(|id| {
        let id = format!("_SYSTEMD_INVOCATION_ID={id}");
        let grep = "ai-dlp [0-9][0-9.]* running";
        let lines = [&id, "-o", "cat", "--no-pager", "--grep", grep, "-n", "1"];
        logged_version(&ask_program("journalctl", &lines)?)
    });
    of_run.or_else(|| {
        let lines = ["-u", PROXY, "-o", "cat", "--no-pager", "-n", "2000"];
        logged_version(&ask_program("journalctl", &lines)?)
    })
}

/// `s/.*ai-dlp \([0-9][0-9.]*\) running.*/\1/p | tail -1`: the last one in `log`.
fn logged_version(log: &str) -> Option<String> {
    log.rmatch_indices(" running").find_map(|(at, _)| {
        let start = log[..at].rfind("ai-dlp ")? + "ai-dlp ".len();
        let version = &log[start..at];
        let digits = version.starts_with(|c: char| c.is_ascii_digit());
        let plain = version.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        (digits && plain).then(|| version.to_string())
    })
}

/// The latest release's version: what follows `/tag/` (and a `v`) in the address GitHub
/// redirects [`RELEASES`] to. None when it cannot be reached or does not say.
pub(crate) fn latest_version() -> Option<String> {
    let client = Client::new(Roots::System, Environment::of_process(), RELEASES_TIMEOUT).ok()?;
    let to = client.head_location(RELEASES).ok()??;
    let (_, tag) = to.rsplit_once("/tag/")?;
    let version = tag.strip_prefix('v').unwrap_or(tag);
    (!version.is_empty()).then(|| version.to_string())
}

/// Whether `latest` is another version than `installed` and comes after it in GNU
/// `sort -V`.
pub fn version_newer(installed: &str, latest: &str) -> bool {
    let (a, b) = (installed.as_bytes(), latest.as_bytes());
    // Versions sort calls equal (`1.0`, `1.00`) go by their bytes.
    file_version_order(a, b).then_with(|| a.cmp(b)).is_lt()
}

/// gnulib's `filenvercmp`, which `sort -V` orders by.
fn file_version_order(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    // Empty first, then `.`, `..`, other names that start with a dot, and the rest.
    let rank = |s: &[u8]| match s {
        [] => 0,
        b"." => 1,
        b".." => 2,
        [b'.', ..] => 3,
        _ => 4,
    };
    let order = rank(a).cmp(&rank(b));
    if order.is_ne() || rank(a) < 3 {
        return order;
    }
    let (a_stem, b_stem) = (without_suffix(a), without_suffix(b));
    version_order(a_stem, b_stem).then_with(|| version_order(a, b))
}

/// `s` without its file suffix, `(\.[A-Za-z~][A-Za-z0-9~]*)*$`; never empty.
fn without_suffix(s: &[u8]) -> &[u8] {
    let letter = |i: usize| {
        s.get(i)
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'~')
    };
    let digit = |i: usize| s.get(i).is_some_and(u8::is_ascii_digit);
    let (mut i, mut stem) = (0, 0);
    while i < s.len() {
        i += 1;
        stem = i;
        while s.get(i) == Some(&b'.') && letter(i + 1) {
            i += 2;
            while letter(i) || digit(i) {
                i += 1;
            }
        }
    }
    &s[..stem]
}

/// gnulib's `verrevcmp`: runs of other characters and runs of digits in turn, the first in
/// character order (`~` before the end, the end before letters, letters before the rest),
/// the second as numbers.
fn version_order(mut a: &[u8], mut b: &[u8]) -> std::cmp::Ordering {
    let weight = |s: &[u8]| match s.first() {
        None => -1,
        Some(b'~') => -2,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(*c),
        Some(c) => i32::from(*c) + 256,
    };
    let text = |s: &[u8]| s.first().is_some_and(|c| !c.is_ascii_digit());
    /// The number `s` starts with, without its zeros, and the rest.
    fn number(s: &[u8]) -> (&[u8], &[u8]) {
        let zeros = s.iter().take_while(|c| **c == b'0').count();
        let s = &s[zeros..];
        s.split_at(s.iter().take_while(|c| c.is_ascii_digit()).count())
    }
    while !a.is_empty() || !b.is_empty() {
        while text(a) || text(b) {
            let order = weight(a).cmp(&weight(b));
            if order.is_ne() {
                return order;
            }
            (a, b) = (&a[1..], &b[1..]);
        }
        let ((a_number, a_rest), (b_number, b_rest)) = (number(a), number(b));
        let longer = a_number.len().cmp(&b_number.len());
        let order = longer.then_with(|| a_number.cmp(b_number));
        if order.is_ne() {
            return order;
        }
        (a, b) = (a_rest, b_rest);
    }
    std::cmp::Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_the_proxy_logged_last() {
        let of = |log: &str| logged_version(log);
        assert_eq!(
            of("ai-dlp 0.6.0 running\nx ai-dlp 1.2 running y").as_deref(),
            Some("1.2")
        );
        assert_eq!(
            of("ai-dlp 0.6.0 running\nai-dlp x running").as_deref(),
            Some("0.6.0")
        );
        assert_eq!(of("ai-dlp .5 running, ai-dlp 1 is running"), None);
        assert_eq!(of(" running"), None);
    }
}
