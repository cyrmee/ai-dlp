//! What `ai-dlp team` and the doctor say about the team settings (0.6.0: aidlp_team.py
//! `status_lines`).

use super::conf::{self, get};
use super::state::State;
use super::{sha256_hex, shown};
use crate::commands::config::Level;
use crate::events::{int, py_str, truthy};
use crate::paths::UserPaths;
use crate::{py, time};
use aidlp_scan::json::Node;

/// [`status_lines`] of the files in `paths`. A state.json only root may read (0.6.0's
/// folder is 0700) counts as empty, as in 0.6.0.
pub fn read(paths: &UserPaths) -> Result<Vec<(Level, String)>, String> {
    status_lines(
        &conf::read_conf(&paths.team_conf)?,
        &State::read(&paths.team_state),
    )
}

/// (level, message) about the settings `conf` and the sync's last results in `state`. Err
/// (Python's error text) where 0.6.0 raises: a time in the state that is not one.
pub fn status_lines(
    conf: &[(String, String)],
    state: &State,
) -> Result<Vec<(Level, String)>, String> {
    if conf.is_empty() {
        let none = "no team policy or reports configured (optional: ai-dlp team)";
        return Ok(vec![(Level::Skip, none.to_string())]);
    }
    let mut out: Vec<(Level, String)> = conf::conf_problems(conf)
        .into_iter()
        .map(|p| (Level::Fail, format!("team.conf: {p}")))
        .collect();
    // `state.get(key, default)`, as an f-string shows it.
    let value = |key: &str, default: &str| match state.get(key) {
        Some(v) => py_str(v),
        None => default.as_bytes().to_vec(),
    };
    let failed = |key: &str| truthy(state.get(key)).then(|| shown(value(key, "")));
    let url = get(conf, "policy-url");
    if !url.is_empty() {
        let signer = match get(conf, "policy-signer") {
            "" => "none".to_string(),
            key => sha256_hex(key.as_bytes())[..16].to_string(),
        };
        if let Some(why) = failed("policy_error") {
            out.push((
                Level::Warn,
                format!("team policy from {url}: last attempt failed: {why}"),
            ));
        }
        let level = if truthy(state.get("policy_sha256")) {
            Level::Pass
        } else {
            Level::Warn
        };
        let digest = value("policy_sha256", "not applied yet");
        out.push((
            level,
            format!(
                "team policy serial {} ({}) from {url} (signer {signer}), applied {}, last checked {}",
                shown(value("policy_serial", "-")),
                shown(py::chars(&digest, 12)),
                ago(state.get("policy_applied"))?,
                ago(state.get("policy_checked"))?
            ),
        ));
    }
    let url = get(conf, "report-url");
    if !url.is_empty() {
        let sent = ago(state.get("report_until"))?;
        let mut message = format!("anonymous reports to {url}, last sent {sent}");
        let mut level = Level::Pass;
        if let Some(why) = failed("report_error") {
            level = Level::Warn;
            message.push_str(&format!(" (last attempt failed: {why})"));
        }
        out.push((level, message));
    }
    Ok(out)
}

/// `_ago(ts)`: the local time of `ts`, in seconds, or in milliseconds when it is past 1e11;
/// `never` for none. Err where Python raises.
fn ago(ts: Option<&Node>) -> Result<String, String> {
    if !truthy(ts) {
        return Ok("never".to_string());
    }
    let ts = match ts {
        Some(Node::Float(f)) => *f,
        Some(n @ (Node::Int(_) | Node::Bool(_))) => int(n).unwrap_or_default() as f64,
        other => {
            let kind = match other {
                Some(Node::Str(_)) => "str",
                Some(Node::Array(_)) => "list",
                _ => "dict",
            };
            return Err(format!(
                "'>' not supported between instances of '{kind}' and 'float'"
            ));
        }
    };
    if ts.is_nan() {
        return Err("Invalid value NaN (not a number)".to_string());
    }
    let seconds = if ts > 1e11 { ts / 1e3 } else { ts }.floor();
    // Far past any calendar, and within an i64 of milliseconds.
    if seconds.abs() > 1e15 {
        return Err("timestamp out of range for platform time_t".to_string());
    }
    time::local(seconds as i64 * 1_000)
        .map(|tm| time::fmt_ymd_hm(&tm))
        .ok_or_else(|| "year is out of range".to_string())
}
