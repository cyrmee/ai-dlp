//! `ai-dlp admin harvest` (0.6.0's linux/harvest, run by ai-dlp-harvest.service): replaces
//! /etc/ai-dlp/harvested.txt with the secret values in the folders the owner lists.
//!
//! **Root never looks in the owner's folders.** It takes the account's name from
//! /etc/ai-dlp/owner and its home folder from the account database, and only names that
//! folder's harvest.conf to a child that runs as the owner:
//! `runuser -u OWNER -- env -i HOME=H /usr/bin/ai-dlp harvest-values --need-list CONF`. The
//! child opens, stats and follows everything; even whether there is a list is its answer
//! ([`NO_LIST`]).
//!
//! The owner can change what the child does, so its answer is only data:
//! - its environment is made here, and it starts in `/`, with no input;
//! - at most [`INPUT_LIMIT`] of its output is taken, within [`TIME_LIMIT`]; more, or a child
//!   that fails, leaves the list as it was. (0.6.0 then wrote what had come, often nothing.)
//! - its output is lines to list, never a path or a message. Of its stderr only the count
//!   line passes, by its exact form, and the fixed note that the scan stopped early.

use super::{AdminPaths, INPUT_LIMIT, Owner};
use crate::commands::harvest::{CUT_NOTE, NEED_LIST, NO_LIST};
use crate::harvest::{MAX_VALUES, MIN_LEN, lines};
use crate::out::Out;
use crate::paths;
use aidlp_scan::text::{decode_surrogateescape, py_len, py_utf8};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// How long the child may take: the time between two runs of the timer.
const TIME_LIMIT: Duration = Duration::from_secs(15 * 60);

/// The helper: see the module doc.
pub fn run(args: &[OsString]) -> i32 {
    if !args.is_empty() {
        eprintln!("usage: ai-dlp admin harvest");
        return 2;
    }
    match update(&AdminPaths::get()) {
        Ok(line) => {
            let mut out = Out::stdout();
            out.line(line);
            out.exit_code(0)
        }
        Err((code, why)) => {
            eprintln!("ai-dlp: harvest: {why}");
            code
        }
    }
}

/// Runs the scan and writes the list; the line to print, or the exit code and why not.
fn update(admin: &AdminPaths) -> Result<String, (i32, String)> {
    let fail = |why: String| (1, why);
    let owner = match super::read_private(&admin.owner, 4 << 10) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(fail(super::error_text(&e, &admin.owner))),
    };
    let end = owner.iter().rposition(|&b| b != b'\n').map_or(0, |n| n + 1);
    if end == 0 {
        return Ok("harvest: no owner recorded (re-run the installer)".to_string());
    }
    let owner = account_name(&owner[..end]).ok_or_else(|| {
        fail(format!(
            "{} does not hold an account name",
            admin.owner.display()
        ))
    })?;
    // getent's exit code for an unknown account.
    let account = account(owner)
        .map_err(|e| fail(format!("cannot look up {owner}: {e}")))?
        .ok_or_else(|| (2, format!("there is no account {owner}")))?;
    if account.uid == 0 {
        return Err(fail(format!(
            "{owner} is root: only a user's folders are scanned"
        )));
    }
    if !account.home.is_absolute() {
        return Err(fail(format!("{owner} has no home folder")));
    }
    let mut conf = account.home.clone().into_os_string();
    conf.push("/.config/ai-dlp/harvest.conf");

    let scan = scan_as(owner, &account.home, &conf, admin).map_err(fail)?;
    let status = scan.status.ok_or_else(|| {
        let minutes = TIME_LIMIT.as_secs() / 60;
        fail(format!(
            "the scan as {owner} took over {minutes} minutes; the list is unchanged"
        ))
    })?;
    if status.code() == Some(NO_LIST) {
        let conf = conf.to_string_lossy();
        return Ok(format!("harvest: {conf} not found; nothing to do"));
    }
    if !status.success() {
        let (code, how) = match status.code() {
            Some(code) => (code, format!("exit {code}")),
            None => {
                let signal = status.signal().unwrap_or(0);
                (128 + signal, format!("signal {signal}"))
            }
        };
        // Its own words may hold anything: they are shown to the owner, not logged here.
        return Err((
            code,
            format!(
                "the scan as {owner} failed ({how}); the list is unchanged. As {owner}, see why \
                 with: ai-dlp harvest-values ~/.config/ai-dlp/harvest.conf > /dev/null"
            ),
        ));
    }
    if scan.truncated || scan.stdout.len() as u64 > INPUT_LIMIT {
        return Err(fail(format!(
            "the scan as {owner} gave more than {} MiB; the list is unchanged",
            INPUT_LIMIT >> 20
        )));
    }
    for line in scan.stderr.split(|&b| b == b'\n') {
        if is_count_line(line) || line == CUT_NOTE.as_bytes() {
            eprintln!("{}", String::from_utf8_lossy(line));
        }
    }
    let (list, count) = value_list(&scan.stdout);
    let lock = super::lock().map_err(|code| (code, "the list is unchanged".to_string()))?;
    // An existing list keeps its owner and mode; a new one is the proxy's to read.
    let as_whose = match std::fs::symlink_metadata(&admin.harvested) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Owner::RootGroup("ai-dlp"),
        _ => Owner::Keep,
    };
    super::write_atomic(&lock, &admin.harvested, &list, 0o640, as_whose).map_err(|e| {
        let why = super::error_text(&e, &admin.harvested);
        fail(format!("cannot write the list: {why}"))
    })?;
    Ok(format!("harvested list now holds {count} value(s)"))
}

/// Runs `harvest-values` as `owner`.
fn scan_as(
    owner: &str,
    home: &Path,
    conf: &OsStr,
    admin: &AdminPaths,
) -> Result<crate::run::Captured, String> {
    let tool = |name: &str| super::system_tool(name).ok_or(format!("{name} is not installed"));
    let mut home_is = OsString::from("HOME=");
    home_is.push(home);
    let mut cmd = Command::new(tool("runuser")?);
    cmd.env_clear().current_dir("/");
    // `env -i`: not what runuser and PAM add either.
    cmd.args(["-u", owner, "--"])
        .arg(tool("env")?)
        .arg("-i")
        .arg(home_is);
    cmd.args(paths::test_root_assignment(paths::test_root().as_deref()));
    cmd.arg(&admin.admin_exe)
        .args(["harvest-values", NEED_LIST])
        .arg(conf);
    crate::run::capture_up_to(&mut cmd, None, TIME_LIMIT, INPUT_LIMIT as usize)
        .map_err(|e| format!("cannot run runuser: {e}"))
}

/// `harvest: N value(s) from M file(s)`, and nothing else.
fn is_count_line(line: &[u8]) -> bool {
    let number = |s: &str| (1..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    std::str::from_utf8(line)
        .ok()
        .and_then(|line| line.strip_prefix("harvest: ")?.strip_suffix(" file(s)"))
        .and_then(|counts| counts.split_once(" value(s) from "))
        .is_some_and(|(values, files)| number(values) && number(files))
}

/// harvested.txt from the values in `data`, a line each: once each, of [`MIN_LEN`]
/// characters or more, sorted as Python sorts them, the first [`MAX_VALUES`]
/// (`cmd_write_list`); and how many. Never holds more than those, whatever `data` is.
fn value_list(data: &[u8]) -> (Vec<u8>, usize) {
    // Decoded, their bytes sort in code point order: Python's.
    let mut values = BTreeSet::new();
    for line in lines(data) {
        if line.len() < MIN_LEN {
            continue;
        }
        let value = decode_surrogateescape(line);
        if py_len(&value) >= MIN_LEN && values.insert(value) && values.len() > MAX_VALUES {
            values.pop_last();
        }
    }
    let mut list = Vec::new();
    for value in &values {
        list.extend(py_utf8(value));
        list.push(b'\n');
    }
    (list, values.len())
}

/// `name` when it is an account name as useradd makes them:
/// `^[a-z_][a-z0-9_-]{0,31}$`. Never an option, a path or a number.
fn account_name(name: &[u8]) -> Option<&str> {
    let (first, rest) = name.split_first()?;
    let good = (first.is_ascii_lowercase() || *first == b'_')
        && rest.len() <= 31
        && rest
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    std::str::from_utf8(name).ok().filter(|_| good)
}

/// An account's entry in the password database.
struct Account {
    uid: u32,
    home: PathBuf,
}

/// The account `name`: from the system's database (`getpwnam_r`), or under a test root from
/// `<root>/etc/passwd`, never the host's.
fn account(name: &str) -> io::Result<Option<Account>> {
    match paths::test_root() {
        Some(root) => account_in(&paths::under(Some(&root), "/etc/passwd"), name),
        None => account_nss(name),
    }
}

fn account_nss(name: &str) -> io::Result<Option<Account>> {
    let name = CString::new(name)?;
    let mut buf: Vec<libc::c_char> = vec![0; 1 << 10];
    loop {
        // SAFETY: getpwnam_r writes the entry into `entry`, its strings into `buf` (of the
        // length given) and `found`, all ours; pw_dir is read while `buf` is alive.
        let (rc, account) = unsafe {
            let mut entry = std::mem::zeroed();
            let mut found = std::ptr::null_mut();
            let rc = libc::getpwnam_r(
                name.as_ptr(),
                &mut entry,
                buf.as_mut_ptr(),
                buf.len(),
                &mut found,
            );
            let account = (rc == 0 && !found.is_null() && !entry.pw_dir.is_null()).then(|| {
                let home = CStr::from_ptr(entry.pw_dir).to_bytes().to_vec();
                Account {
                    uid: entry.pw_uid,
                    home: OsString::from_vec(home).into(),
                }
            });
            (rc, account)
        };
        match rc {
            0 => return Ok(account),
            libc::ERANGE if buf.len() < 1 << 20 => buf.resize(buf.len() * 2, 0),
            _ => return Err(io::Error::from_raw_os_error(rc)),
        }
    }
}

/// The account `name` in the file `file` (`name:x:uid:gid:gecos:home:shell`).
fn account_in(file: &Path, name: &str) -> io::Result<Option<Account>> {
    let text = super::read_private(file, 4 << 20)?;
    Ok(text.split(|&b| b == b'\n').find_map(|line| {
        let fields: Vec<_> = line.split(|&b| b == b':').collect();
        if fields.len() != 7 || fields[0] != name.as_bytes() {
            return None;
        }
        Some(Account {
            uid: std::str::from_utf8(fields[2]).ok()?.parse().ok()?,
            home: OsStr::from_bytes(fields[5]).into(),
        })
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_names() {
        for good in ["a", "_x", "dev-user_1", &"a".repeat(32)] {
            assert_eq!(account_name(good.as_bytes()), Some(good));
        }
        for bad in [
            "",
            "-u",
            "1a",
            "A",
            "a.b",
            "a/b",
            "a\n",
            "a$",
            "\u{e9}",
            &"a".repeat(33),
        ] {
            assert_eq!(account_name(bad.as_bytes()), None, "{bad:?}");
        }
    }

    #[test]
    fn count_lines() {
        assert!(is_count_line(b"harvest: 0 value(s) from 12 file(s)"));
        for bad in [
            "harvest:  value(s) from 12 file(s)",
            "harvest: 1 value(s) from x file(s)",
            "harvest: 1 value(s) from 2 file(s) ",
            " harvest: 1 value(s) from 2 file(s)",
            "harvest: 111111111111111111111 value(s) from 2 file(s)",
            "harvest: \u{661} value(s) from 2 file(s)",
        ] {
            assert!(!is_count_line(bad.as_bytes()), "{bad}");
        }
    }

    /// The system's account database, as a packaged build looks accounts up.
    #[test]
    fn accounts_from_the_system_database() {
        let root = account_nss("root").unwrap().unwrap();
        assert_eq!(root.uid, 0);
        assert!(root.home.is_absolute());
        assert!(account_nss("no-such-account-q9z").unwrap().is_none());
    }
}
