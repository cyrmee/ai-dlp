//! `ai-dlp admin turn-on`: what `ai-dlp on` elevates. Routes HTTPS to the proxy only once the
//! proxy is known to answer (0.6.0 started both units at once, and looked at neither).
//!
//! 1. The proxy is enabled and started, and must take connections at the address the rules
//!    redirect to, in one and the same run of its service, for [`Waits::steady`]. The socket
//!    there must be the proxy's account's, not another program's.
//! 2. The CA it signs with must be there, and be the one the system trusts ([`check_ca`]):
//!    without it the proxy runs, but no site it inspects can connect.
//! 3. Then ai-dlp-firewall is enabled and started, and nft must have the rules. The unit
//!    stays active when its rules are gone (`nft flush ruleset`), and starting it again does
//!    nothing: they are loaded here then.
//! 4. The proxy is looked at once more.
//!
//! When a step fails, routing goes back to what it was:
//! - Off before: it is taken down whole ([`firewall_down::take_down`]).
//! - On before: it stays. Taking it down would send AI traffic out unscanned while the user
//!   believes it is scanned; with no proxy, HTTPS is blocked instead.
//!
//! Why is on stderr. The exit code says what is true then, for `ai-dlp on` to tell: [`ON`],
//! [`NOT_ON`], [`BLOCKED`], [`STAYS_ON`], [`TAKEN`], [`UNCHANGED`], or firewall-down's codes.
//! The helpers' lock is held from step 2 on, not while the proxy is waited for. Without it
//! the routing is left as it is: another helper is at work on it.

use super::firewall_down::{self, COMES_BACK, OFF, STILL_ON, table_loaded, tool};
use super::{ANSWER_TIMEOUT, AdminPaths, firewall_up, system_tool};
use proxy::ca::Ca;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

/// Routing is on, and the proxy answers.
pub const ON: i32 = 0;
/// Routing is off (looked at), and stays off.
pub const NOT_ON: i32 = 5;
/// Routing is on, as before, and the proxy does not answer.
pub const BLOCKED: i32 = 6;
/// Routing is on, as before, and the proxy answers, but a step failed.
pub const STAYS_ON: i32 = 7;

/// Routing is on, as before, and another account's program listens in the proxy's place.
pub const TAKEN: i32 = 8;
/// The lock could not be had: the routing is as it was.
pub const UNCHANGED: i32 = 9;

const PROXY: &str = "ai-dlp-proxy";
const ROUTING: &str = "ai-dlp-firewall";

/// The most a CA file may be.
const CA_LIMIT: u64 = 1 << 20;

/// How long a unit's start may take.
const START_LIMIT: Duration = Duration::from_secs(60);

/// Where the proxy is looked for, and how long.
struct Waits {
    address: SocketAddr,
    /// Until it first answers.
    answer: Duration,
    /// It must go on answering for this long: more than the unit's RestartSec, so a proxy
    /// that keeps dying is seen to.
    steady: Duration,
}

/// The proxy's own address, which the rules redirect to.
#[cfg(not(feature = "test-harness"))]
fn waits() -> Result<Waits, String> {
    Ok(Waits {
        address: proxy::listen::HOST_LISTEN,
        answer: Duration::from_secs(20),
        steady: Duration::from_secs(4),
    })
}

/// A test's: `ADDRESS ANSWER_MS STEADY_MS` in `<test root>/run/ai-dlp-test-proxy`. Without
/// it nothing is looked at: 18443 may be the host's own proxy.
#[cfg(feature = "test-harness")]
fn waits() -> Result<Waits, String> {
    let file = crate::paths::under(
        crate::paths::test_root().as_deref(),
        "/run/ai-dlp-test-proxy",
    );
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let words: Vec<&str> = text.split_whitespace().collect();
    let parsed = match words[..] {
        [address, answer, steady] => address
            .parse()
            .ok()
            .zip(answer.parse().ok())
            .zip(steady.parse().ok()),
        _ => None,
    };
    let ((address, answer), steady) = parsed.ok_or("no ai-dlp-test-proxy in the test root")?;
    Ok(Waits {
        address,
        answer: Duration::from_millis(answer),
        steady: Duration::from_millis(steady),
    })
}

/// The helper: see the module doc. It takes no arguments.
pub fn run(paths: &AdminPaths) -> i32 {
    let before = table_loaded();
    let started = tool("systemctl", &["enable", "--now", PROXY], START_LIMIT);
    let mut waits = waits();
    if let (Ok(waits), false) = (&mut waits, started) {
        // Nothing to wait for; but one that ran before may answer still.
        waits.answer = Duration::ZERO;
    }
    let steady = match &waits {
        Ok(waits) => wait_for_proxy(waits),
        Err(why) => Err(why.clone()),
    };
    let Ok(_lock) = super::lock() else {
        // The lock's own error is on stderr.
        if let Err(why) = steady {
            eprintln!("ai-dlp: {why}");
        }
        let now = match table_loaded() {
            Ok(true) => "it is on".to_string(),
            Ok(false) => "it is off".to_string(),
            Err(why) => format!("it cannot be looked at ({why})"),
        };
        eprintln!("ai-dlp: the routing was not changed; right now {now}");
        return UNCHANGED;
    };
    // Someone else may have turned routing on while the proxy was waited for.
    let was_on = before == Ok(true) || table_loaded() == Ok(true);
    let was_steady = steady.is_ok();
    let done = match (steady, &waits) {
        // systemctl's failure is on stderr.
        (Ok(_), _) if !started => Err(None),
        (Ok(run), Ok(waits)) => check_ca(paths)
            .map_err(Some)
            .and_then(|()| route(paths))
            .and_then(|()| match answers(waits) {
                Ok(now) if now == run => Ok(()),
                Ok(_) => Err(Some("the proxy started again meanwhile".to_string())),
                Err(why) => Err(Some(why)),
            }),
        (Err(why), _) => Err(Some(why)),
        (_, Err(why)) => Err(Some(why.clone())),
    };
    let why = match done {
        Ok(()) => return ON,
        Err(why) => why,
    };
    if let Some(why) = why {
        eprintln!("ai-dlp: {why}");
    }
    if was_on {
        return match waits {
            Ok(waits) if was_steady && answers(&waits).is_ok() => STAYS_ON,
            Ok(waits) if matches!(listener(&waits), Ok(Listener::Other(_))) => TAKEN,
            _ => BLOCKED,
        };
    }
    match firewall_down::take_down() {
        OFF => NOT_ON,
        code @ (COMES_BACK | STILL_ON) => code,
        _ => STILL_ON,
    }
}

/// Whether the proxy has a CA to sign with, as it reads it itself, and its certificate is
/// ca.pem's, the one the system trusts. Err: why the sites it inspects could not connect.
fn check_ca(paths: &AdminPaths) -> Result<(), String> {
    let read = |file: &Path| {
        super::read_private(file, CA_LIMIT)
            .map_err(|e| format!("cannot read the CA: {}", super::error_text(&e, file)))
    };
    let check = || {
        let file = paths.state_dir.join(proxy::ca::CA_FILE);
        let ca =
            Ca::from_pem(&file, &read(&file)?, proxy::ca::provider()).map_err(|e| e.to_string())?;
        let trusted = CertificateDer::from_pem_slice(&read(&paths.ca)?)
            .map_err(|_| format!("{}: no certificate", paths.ca.display()))?;
        match *ca.cert() == trusted {
            true => Ok(()),
            false => Err(format!(
                "the proxy's CA is not the one in {}, which the system trusts",
                paths.ca.display()
            )),
        }
    };
    check().map_err(|why: String| {
        format!("the sites ai-dlp inspects could not connect: {why}; run the installer again")
    })
}

/// Starts the routing unit, and sees that its rules are loaded. Err (why; None when it is on
/// stderr already).
fn route(paths: &AdminPaths) -> Result<(), Option<String>> {
    if !tool("systemctl", &["enable", "--now", ROUTING], START_LIMIT) {
        return Err(None);
    }
    let cannot_look = |why| Some(format!("cannot look at the routing rules: {why}"));
    if table_loaded().map_err(cannot_look)? {
        return Ok(());
    }
    if firewall_up::run(paths) != 0 {
        return Err(None);
    }
    match table_loaded().map_err(cannot_look)? {
        true => Ok(()),
        false => Err(Some("nft took the routing rules, but has none".to_string())),
    }
}

/// Waits until the proxy has answered for [`Waits::steady`] in one run of its service; that
/// run's id. Err (why) when it has not within [`Waits::answer`] and that.
fn wait_for_proxy(waits: &Waits) -> Result<String, String> {
    let start = Instant::now();
    let mut since: Option<(String, Instant)> = None;
    loop {
        let now = answers(waits);
        since = match (now, since.take()) {
            (Ok(run), Some((known, at))) if run == known => {
                if at.elapsed() >= waits.steady {
                    return Ok(run);
                }
                Some((known, at))
            }
            (Ok(run), _) => Some((run, Instant::now())),
            (Err(why), _) if start.elapsed() >= waits.answer => return Err(why),
            (Err(_), _) => None,
        };
        if start.elapsed() >= waits.answer + waits.steady + Duration::from_secs(1) {
            return Err("the proxy keeps stopping and starting again".to_string());
        }
        // The proxy logs each connection it refuses, as it does these.
        std::thread::sleep(match since {
            Some(_) => waits.steady.min(Duration::from_secs(1)),
            None => Duration::from_millis(100),
        });
    }
}

/// Whose socket takes the connections the rules redirect.
enum Listener {
    Proxy,
    /// Another account's, by its id.
    Other(u32),
    Nobody,
}

fn listener(waits: &Waits) -> Result<Listener, String> {
    let own = super::user_id(super::ACCOUNT).map_err(|e| e.to_string())?;
    let table = Path::new("/proc/net");
    let uids = proxy::listener_uids(table, waits.address)
        .map_err(|e| format!("cannot see who listens: {}", super::error_text(&e, table)))?;
    Ok(match uids.iter().find(|uid| **uid != own) {
        Some(other) => Listener::Other(*other),
        None if uids.is_empty() => Listener::Nobody,
        None => Listener::Proxy,
    })
}

/// Whether the proxy's service is active, listens and takes a connection: the id of this run.
/// Err: why not.
fn answers(waits: &Waits) -> Result<String, String> {
    let address = waits.address;
    let listener = listener(waits);
    // Said first: it is why the proxy cannot run then.
    if let Ok(Listener::Other(uid)) = listener {
        return Err(format!(
            "the program that listens at {address} is not ai-dlp's (it runs as uid {uid})"
        ));
    }
    let (state, run) = proxy_state()?;
    if state != "active" || run.is_empty() {
        return Err(format!("the proxy is not running ({PROXY} is {state})"));
    }
    if let Listener::Nobody = listener? {
        return Err(format!("the proxy does not listen at {address}"));
    }
    match TcpStream::connect_timeout(&address, Duration::from_secs(1)) {
        Ok(_) => Ok(run),
        Err(e) => Err(format!("the proxy does not answer at {address}: {e}")),
    }
}

/// The proxy unit's ActiveState and InvocationID, both of one moment.
fn proxy_state() -> Result<(String, String), String> {
    let systemctl = system_tool("systemctl").ok_or("systemctl not found")?;
    let args = ["show", PROXY, "-p", "ActiveState", "-p", "InvocationID"];
    let ran = crate::run::capture(Command::new(&systemctl).args(args), None, ANSWER_TIMEOUT)
        .map_err(|e| super::error_text(&e, &systemctl))?;
    let text = String::from_utf8_lossy(&ran.stdout);
    let value = |name: &str| {
        let line = text.lines().find_map(|l| l.strip_prefix(name));
        line.unwrap_or_default().trim().to_string()
    };
    match value("ActiveState=") {
        state if state.is_empty() => Err("systemctl did not say whether the proxy runs".into()),
        state => Ok((state, value("InvocationID="))),
    }
}
