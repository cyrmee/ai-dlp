//! `ai-dlp team` (0.6.0: linux/ai-dlp `cmd_team`):
//! - no argument: the team settings and the last results (`aidlp_tool.py team-status`);
//! - `check-policy FILE`: for admins, whether a policy file is valid before it is signed
//!   (`aidlp_tool.py check-policy`).
//!
//! `policy`, `report` and `sync` run as root and come later (phase 4's Tasks 10 and 13): each
//! says so, exit 2. Another word is the usage, exit 2.

use crate::out::Out;
use crate::paths::UserPaths;
use crate::py;
use crate::team::{NAMESPACE, policy, status};
use std::ffi::OsString;
use std::path::Path;

pub fn run(paths: &UserPaths, args: &[OsString]) -> i32 {
    // The wrapper's `${1:-}` and `${2:-}`: a missing argument is an empty one.
    let arg = |n: usize| args.get(n).map(OsString::as_os_str).unwrap_or_default();
    match arg(0).to_str() {
        Some("") => team_status(paths),
        Some("check-policy") => check_policy(paths, Path::new(arg(1))),
        Some(name @ ("policy" | "report" | "sync")) => {
            eprintln!("ai-dlp: `ai-dlp team {name}` is not in this build yet; nothing was changed");
            2
        }
        _ => {
            let mut out = Out::stdout();
            out.write(crate::USAGE);
            out.exit_code(2)
        }
    }
}

/// `ai-dlp team`: one line per setting and result; exit 0, 1 where 0.6.0 stops with a
/// traceback.
fn team_status(paths: &UserPaths) -> i32 {
    let lines = match status::read(paths) {
        Ok(lines) => lines,
        Err(why) => {
            eprintln!("ai-dlp: cannot read the team settings: {why}");
            return 1;
        }
    };
    let mut out = Out::stdout();
    for (level, message) in lines {
        out.line(format!("  {}  {message}", level.as_str()));
    }
    out.exit_code(0)
}

/// `ai-dlp team check-policy FILE`: what is wrong with the policy (exit 1), or what it holds
/// and how to sign it (exit 0). The policy's `allow` values are only counted.
fn check_policy(paths: &UserPaths, file: &Path) -> i32 {
    let file = py::pathlib(file);
    let shown = py::path(&file);
    let mut out = Out::stdout();
    let doc = std::fs::read(&file)
        .map_err(|e| py::os_error(&e, &file))
        .and_then(|raw| policy::parse(&raw));
    let doc = match doc {
        Ok(doc) => doc,
        Err(why) => {
            out.line(format!("  FAIL  {shown}: {why}"));
            return out.exit_code(1);
        }
    };
    let base_ids = policy::read_base_rule_ids(&paths.gitleaks_config);
    let (policy, problems) = policy::validate(Some(&doc), &base_ids);
    for problem in &problems {
        out.line(format!("  FAIL  {problem}"));
    }
    if !problems.is_empty() {
        return out.exit_code(1);
    }
    out.line(format!(
        "  PASS  serial {}: {}",
        policy.serial,
        policy.counts()
    ));
    out.line(format!(
        "        sign it with: ssh-keygen -Y sign -f KEY -n {NAMESPACE} {shown}"
    ));
    out.exit_code(0)
}
