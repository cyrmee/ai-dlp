//! `ai-dlp admin firewall-down`: what `ai-dlp off` elevates. Turns routing off, and makes
//! sure it is: 0.6.0 ran only `systemctl disable --now ai-dlp-firewall`, but systemd runs a
//! unit's ExecStop (`nft delete table inet ai_dlp`) only when the unit is active. With the
//! unit failed, or its stop failing, the rules stayed and nothing said so.
//!
//! - Each step is tried whatever became of the one before: disable and stop the unit; when
//!   the table is still loaded, delete it; clear the unit's failed state.
//! - Nothing of ai-dlp's own is read, so broken settings do not matter. It takes the
//!   helpers' lock, so that a `set-option containers` under way cannot load the rules again
//!   after it, but goes on without it.
//! - The exit code says what is true, for `ai-dlp off` to tell: [`OFF`], [`COMES_BACK`] or
//!   [`STILL_ON`]. Why is on stderr.

use super::{ANSWER_TIMEOUT, status_code, system_tool};
use std::process::Command;
use std::time::Duration;

/// The rules are not loaded, and will not be at the next start.
pub const OFF: i32 = 0;
/// The rules are not loaded now, but the unit could not be disabled.
pub const COMES_BACK: i32 = 3;
/// The rules are loaded, or whether they are is not known.
pub const STILL_ON: i32 = 4;

const UNIT: &str = "ai-dlp-firewall";
const TABLE: [&str; 3] = ["table", "inet", "ai_dlp"];

/// How long systemctl may take to stop the unit, and nft to delete the table. A stuck one is
/// killed, and the next step tried.
const STOP_LIMIT: Duration = Duration::from_secs(20);

/// The helper: see the module doc. It takes no arguments.
pub fn run() -> i32 {
    let _lock = super::lock::try_lock();
    take_down()
}

/// The helper's work, for a caller that holds the lock.
pub fn take_down() -> i32 {
    let disabled = tool("systemctl", &["disable", "--now", UNIT], STOP_LIMIT);
    let mut loaded = table_loaded();
    if loaded != Ok(false) {
        let delete = [&["delete"], &TABLE[..]].concat();
        let deleted = tool("nft", &delete, STOP_LIMIT);
        loaded = table_loaded().or_else(|why| if deleted { Ok(false) } else { Err(why) });
    }
    // `failed` would stay the unit's state, though nothing is loaded.
    if let Ok(state) = super::unit_state(UNIT)
        && state == "failed"
    {
        tool("systemctl", &["reset-failed", UNIT], STOP_LIMIT);
    }
    match loaded {
        Ok(false) if disabled => OFF,
        Ok(false) => COMES_BACK,
        Ok(true) => STILL_ON,
        Err(why) => {
            eprintln!("ai-dlp: cannot look at the routing rules: {why}");
            STILL_ON
        }
    }
}

/// Runs the system program `name`; whether it ended well within `limit`. If not, one line.
pub fn tool(name: &str, args: &[&str], limit: Duration) -> bool {
    let what = || format!("{name} {}", args.join(" "));
    let Some(program) = system_tool(name) else {
        eprintln!("ai-dlp: {}: {name} not found", what());
        return false;
    };
    let why = match crate::run::status_within(Command::new(&program).args(args), limit) {
        Ok(Some(status)) if status.success() => return true,
        Ok(Some(status)) => format!("exit code {}", status_code(status)),
        Ok(None) => format!("did not end in {} s", limit.as_secs()),
        Err(e) => super::error_text(&e, &program),
    };
    eprintln!("ai-dlp: {}: {why}", what());
    false
}

/// Whether nft has ai-dlp's table; why not known, when it does not say.
pub fn table_loaded() -> Result<bool, String> {
    let nft = system_tool("nft").ok_or("nft not found")?;
    let mut cmd = Command::new(&nft);
    let ran = crate::run::capture(cmd.args(["list", "tables"]), None, ANSWER_TIMEOUT)
        .map_err(|e| super::error_text(&e, &nft))?;
    match ran.code() {
        Some(0) => {}
        Some(code) => return Err(format!("nft list tables: exit code {code}")),
        None => return Err("nft list tables did not end".to_string()),
    }
    let text = String::from_utf8_lossy(&ran.stdout);
    let words = |line: &str| line.split_whitespace().eq(TABLE);
    Ok(text.lines().any(words))
}
