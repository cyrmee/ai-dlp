//! `ai-dlp admin turn-on`: what `ai-dlp on` elevates. Routes HTTPS to the proxy only once the
//! proxy is known to answer (0.6.0 started both units at once, and looked at neither).
//!
//! 1. The proxy is enabled and started, and must take connections at the address the rules
//!    redirect to, in one and the same run of its service, for [`Waits::steady`].
//! 2. Then ai-dlp-firewall is enabled and started, and nft must have the rules. The unit
//!    stays active when its rules are gone (`nft flush ruleset`), and starting it again does
//!    nothing: they are loaded here then.
//! 3. The proxy is looked at once more.
//!
//! When a step fails, routing goes back to what it was:
//! - Off before: it is taken down whole ([`firewall_down::take_down`]).
//! - On before: it stays. Taking it down would send AI traffic out unscanned while the user
//!   believes it is scanned; with no proxy, HTTPS is blocked instead.
//!
//! Why is on stderr. The exit code says what is true then, for `ai-dlp on` to tell: [`ON`],
//! [`NOT_ON`], [`BLOCKED`], [`STAYS_ON`], or firewall-down's codes. The helpers' lock is held
//! from step 2 on, not while the proxy is waited for.

use super::firewall_down::{self, COMES_BACK, OFF, STILL_ON, table_loaded, tool};
use super::{ANSWER_TIMEOUT, AdminPaths, firewall_up, system_tool};
use std::net::{SocketAddr, TcpStream};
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

const PROXY: &str = "ai-dlp-proxy";
const ROUTING: &str = "ai-dlp-firewall";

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
    let lock = super::lock();
    // Someone else may have turned routing on while the proxy was waited for.
    let was_on = before == Ok(true) || table_loaded() == Ok(true);
    let was_steady = steady.is_ok();
    let done = match (steady, &waits, &lock) {
        // systemctl's failure is on stderr.
        (Ok(_), _, _) if !started => Err(None),
        // The lock's own error is on stderr.
        (Ok(_), _, Err(_)) => Err(None),
        (Ok(run), Ok(waits), Ok(_)) => route(paths).and_then(|()| match answers(waits) {
            Ok(now) if now == run => Ok(()),
            Ok(_) => Err(Some("the proxy started again meanwhile".to_string())),
            Err(why) => Err(Some(why)),
        }),
        (Err(why), _, _) => Err(Some(why)),
        (_, Err(why), _) => Err(Some(why.clone())),
    };
    let why = match done {
        Ok(()) => return ON,
        Err(why) => why,
    };
    if let Some(why) = why {
        eprintln!("ai-dlp: {why}");
    }
    if was_on {
        let answers = was_steady && waits.is_ok_and(|waits| answers(&waits).is_ok());
        return if answers { STAYS_ON } else { BLOCKED };
    }
    match firewall_down::take_down() {
        OFF => NOT_ON,
        code @ (COMES_BACK | STILL_ON) => code,
        _ => STILL_ON,
    }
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
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Whether the proxy's service is active and takes a connection: the id of this run of it.
/// Err: why not.
fn answers(waits: &Waits) -> Result<String, String> {
    let (state, run) = proxy_state()?;
    if state != "active" || run.is_empty() {
        return Err(format!("the proxy is not running ({PROXY} is {state})"));
    }
    match TcpStream::connect_timeout(&waits.address, Duration::from_secs(1)) {
        Ok(_) => Ok(run),
        Err(e) => Err(format!(
            "the proxy does not answer at {}: {e}",
            waits.address
        )),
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
