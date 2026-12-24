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
//! - its environment is made here, it starts in `/` with no input, no terminal and no other
//!   descriptor ([`capture_apart`]);
//! - at most [`INPUT_LIMIT`] of its output is taken, within [`TIME_LIMIT`]. More, a child
//!   that fails, or output that does not end with the scan's own result line
//!   ([`split_result`]) leaves the list as it was. (0.6.0 wrote whatever had come.)
//! - its output is lines to list, never a path or a message. Of its stderr only the count
//!   line passes, by its exact form.
//!
//! **A listed value is never dropped unseen.** Only a complete scan takes values off the
//! list; one with a [`Gap`](crate::harvest::Gap) adds to it, and says why. The list is
//! bounded by what the proxy's engine can match ([`HARVESTED_MAX_WEIGHT`]); values already
//! on it have their place before new ones, and any left out is told ([`choose`]). What a run
//! told is in /etc/ai-dlp/harvest-status too ([`Status`]: no path, no value), for the doctor.

use super::merge_secrets::MIN_LEN;
use super::{AdminPaths, INPUT_LIMIT, Owner};
use crate::commands::harvest::{NEED_LIST, NO_LIST};
use crate::harvest::{Gap, MAX_VALUE, MAX_VALUES, Status, gap_words, lines, split_result};
use crate::out::Out;
use crate::paths;
use crate::run::{Captured, capture_apart};
use aidlp_scan::listed::{self, HARVESTED_MAX_WEIGHT, Nesting};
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

/// [`TIME_LIMIT`]; in a test harness build, the seconds in `<root>/harvest-seconds`.
fn time_limit() -> Duration {
    #[cfg(feature = "test-harness")]
    if let Some(root) = paths::test_root()
        && let Ok(text) = std::fs::read_to_string(root.join("harvest-seconds"))
        && let Ok(seconds) = text.trim().parse()
    {
        return Duration::from_secs(seconds);
    }
    TIME_LIMIT
}

/// The helper: see the module doc.
pub fn run(args: &[OsString]) -> i32 {
    if !args.is_empty() {
        eprintln!("usage: ai-dlp admin harvest");
        return 2;
    }
    #[cfg(target_os = "macos")]
    let _one = match one_at_a_time() {
        Ok(lock) => lock,
        Err(why) => {
            eprintln!("ai-dlp: harvest: {why}");
            return 1;
        }
    };
    match update(&AdminPaths::get()) {
        Ok(line) => {
            let mut out = Out::stdout();
            out.line(line);
            out.exit_code(0)
        }
        Err((code, why)) => {
            if !why.is_empty() {
                eprintln!("ai-dlp: harvest: {why}");
            }
            code
        }
    }
}

/// Waits for a scan that runs already: launchd's and `harvest now` may meet, and the one that
/// looked first must not write last. (On Linux both are the same unit, which runs once.) At most
/// as long as a scan may take.
#[cfg(target_os = "macos")]
fn one_at_a_time() -> Result<std::fs::File, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    // Only root writes in this folder; and only root opens the file, or anyone could hold the lock.
    let path = paths::under(
        paths::test_root().as_deref(),
        "/var/run/ai-dlp-harvest.lock",
    );
    let cannot = |e: io::Error| format!("cannot lock the scan: {}", super::error_text(&e, &path));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(false).mode(0o600);
    let file = options
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(cannot)?;
    let private = std::fs::Permissions::from_mode(0o600);
    file.set_permissions(private).map_err(cannot)?;
    let since = std::time::Instant::now();
    // SAFETY: the descriptor is open; the lock goes when it is closed.
    while unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = io::Error::last_os_error();
        if !matches!(e.raw_os_error(), Some(libc::EWOULDBLOCK | libc::EINTR)) {
            return Err(cannot(e));
        }
        if since.elapsed() > time_limit() {
            return Err("another scan does not end".to_string());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(file)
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
        nothing_to_do(admin)?;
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
    if !account.home_dir.is_absolute() {
        return Err(fail(format!("{owner} has no home folder")));
    }
    let mut conf = account.home_dir.clone().into_os_string();
    conf.push("/.config/ai-dlp/harvest.conf");

    let scan = scan_as(owner, &account.home_dir, &conf, admin).map_err(fail)?;
    if scan.truncated {
        return Err(fail(format!(
            "the scan as {owner} gave more than {} MiB; the list is unchanged",
            INPUT_LIMIT >> 20
        )));
    }
    let status = scan.status.ok_or_else(|| {
        let minutes = TIME_LIMIT.as_secs() / 60;
        fail(format!(
            "the scan as {owner} took over {minutes} minutes; the list is unchanged"
        ))
    })?;
    if status.code() == Some(NO_LIST) {
        nothing_to_do(admin)?;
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
    let (values, mut gaps, folders) = split_result(&scan.stdout).ok_or_else(|| {
        fail(format!(
            "the scan as {owner} did not come to its end; the list is unchanged"
        ))
    })?;
    // From here on only: the scan may take minutes, and must not hold the other helpers up.
    // `lock` has said why it was not had.
    let lock = super::lock().map_err(|code| (code, String::new()))?;
    // An existing list keeps its owner and mode; a new one is the proxy's to read.
    let (before, as_whose) = match super::read_private(&admin.harvested, INPUT_LIMIT) {
        Ok(list) => (list, Owner::Keep),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            (Vec::new(), Owner::RootGroup(super::ACCOUNT))
        }
        Err(e) => {
            let why = super::error_text(&e, &admin.harvested);
            return Err(fail(format!("cannot read the list: {why}")));
        }
    };
    let status = super::read_private(&admin.harvest_status, 4 << 10).unwrap_or_default();
    let last = Status::parse(&status).folders;
    if gaps.is_empty() && last.is_some_and(|last| folders.lost_one_since(last)) {
        gaps.insert(Gap::Gave);
    }
    let chosen = choose(&before, values, gaps.is_empty());
    super::write_atomic(&lock, &admin.harvested, &chosen.list, 0o640, as_whose).map_err(|e| {
        let why = super::error_text(&e, &admin.harvested);
        fail(format!("cannot write the list: {why}"))
    })?;
    let status = Status {
        full: chosen.left_out_new || chosen.left_out_old,
        folders: if gaps.is_empty() { Some(folders) } else { last },
        gaps: gaps.clone(),
    };
    write_status(&lock, admin, &status)?;
    for line in scan.stderr.split(|&b| b == b'\n') {
        if is_count_line(line) {
            eprintln!("{}", String::from_utf8_lossy(line));
        }
    }
    if !gaps.is_empty() {
        let why = gap_words(&gaps);
        eprintln!("harvest: the scan is not complete ({why}): no value was taken off the list");
    }
    if chosen.left_out_new {
        eprintln!("harvest: the list is full: new values were left out");
    }
    if chosen.left_out_old {
        eprintln!("harvest: the list is full: values that were on it were left out");
    }
    let count = chosen.count;
    Ok(format!("harvested list now holds {count} value(s)"))
}

fn write_status(
    lock: &super::Lock,
    admin: &AdminPaths,
    status: &Status,
) -> Result<(), (i32, String)> {
    let path = &admin.harvest_status;
    super::write_atomic(lock, path, &status.text(), 0o644, Owner::Root).map_err(|e| {
        let why = super::error_text(&e, path);
        (1, format!("cannot write the status: {why}"))
    })
}

/// No folder is scanned any more: what the last scan missed or left out is no longer news.
/// The folders' numbers stay, for when they are listed again. Without a status, none is made.
fn nothing_to_do(admin: &AdminPaths) -> Result<(), (i32, String)> {
    let old = || super::read_private(&admin.harvest_status, 4 << 10);
    let told = |status: &Status| status.full || !status.gaps.is_empty();
    if !old().is_ok_and(|text| told(&Status::parse(&text))) {
        return Ok(());
    }
    let lock = super::lock().map_err(|code| (code, String::new()))?;
    let status = Status {
        folders: Status::parse(&old().unwrap_or_default()).folders,
        ..Status::default()
    };
    write_status(&lock, admin, &status)
}

/// What runs a program as another account, with the same arguments on both systems.
const AS_USER: &str = if cfg!(target_os = "macos") {
    "sudo"
} else {
    "runuser"
};

/// Runs `harvest-values` as `owner`.
fn scan_as(
    owner: &str,
    home_dir: &Path,
    conf: &OsStr,
    admin: &AdminPaths,
) -> Result<Captured, String> {
    let tool = |name: &str| super::system_tool(name).ok_or(format!("{name} is not installed"));
    let mut home_is = OsString::from("HOME=");
    home_is.push(home_dir);
    let mut cmd = Command::new(tool(AS_USER)?);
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
    capture_apart(&mut cmd, time_limit(), INPUT_LIMIT as usize)
        .map_err(|e| format!("cannot run {AS_USER}: {e}"))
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

/// A new harvested.txt.
struct Chosen {
    /// The file: a value per line, sorted as Python sorts them.
    list: Vec<u8>,
    count: usize,
    /// Whether a new value, or one of the list before, had no place.
    left_out_new: bool,
    left_out_old: bool,
}

/// The values chosen so far, decoded: their bytes sort in code point order, Python's.
#[derive(Default)]
struct Choice {
    values: BTreeSet<Vec<u8>>,
    weight: usize,
    nesting: Nesting,
}

impl Choice {
    /// Whether `line` is on the list, or no value (under [`MIN_LEN`] characters): false when
    /// there is no place for it. Never holds more than the list may; what it holds stays.
    /// `old`: the line was on the list before.
    fn takes(&mut self, line: &[u8], old: bool) -> bool {
        if line.len() < MIN_LEN {
            return true;
        }
        if line.len() > MAX_VALUE {
            return false;
        }
        let value = decode_surrogateescape(line);
        if py_len(&value) < MIN_LEN || self.values.contains(&value) {
            return true;
        }
        if self.values.len() == MAX_VALUES {
            return false;
        }
        let weight = self.weight + listed::weight(&value);
        if weight > HARVESTED_MAX_WEIGHT {
            return false;
        }
        let fits = match old {
            true => self.nesting.takes(&value),
            false => self.nesting.takes_new(&value),
        };
        if fits {
            self.weight = weight;
            self.values.insert(value);
        }
        fits
    }
}

/// harvested.txt from the list `before` and the values a scan `found`, a line each: what was
/// found, and, unless the scan was `complete`, all that was on the list.
///
/// **No new value pushes an old one off.** When the list `before` is within the limits (every
/// list written here is), each of its values that is to stay does, whatever is new: the old
/// ones are taken first, a part of a list within the limits is within them too, and
/// [`Choice::takes`] refuses what would put a value it holds past them. Then the new ones, in
/// the order they were found.
fn choose(before: &[u8], found: &[u8], complete: bool) -> Chosen {
    let old: BTreeSet<&[u8]> = lines(before).filter(|line| !line.is_empty()).collect();
    let mut choice = Choice::default();
    let (mut left_out_new, mut left_out_old) = (false, false);
    if complete {
        for line in lines(found).filter(|line| old.contains(line)) {
            left_out_old |= !choice.takes(line, true);
        }
    } else {
        for line in &old {
            left_out_old |= !choice.takes(line, true);
        }
    }
    for line in lines(found) {
        if !old.contains(line) {
            left_out_new |= !choice.takes(line, false);
        }
    }
    let mut list = Vec::new();
    for value in &choice.values {
        list.extend(py_utf8(value));
        list.push(b'\n');
    }
    Chosen {
        list,
        count: choice.values.len(),
        left_out_new,
        left_out_old,
    }
}

/// `name` when it can be an account's: `^[A-Za-z_][A-Za-z0-9._@-]{0,254}$` (a directory
/// service's `First.Last@example`, too). Never an option, a path or a number.
fn account_name(name: &[u8]) -> Option<&str> {
    let (first, rest) = name.split_first()?;
    let good = (first.is_ascii_alphabetic() || *first == b'_')
        && rest.len() <= 254
        && rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(b));
    std::str::from_utf8(name).ok().filter(|_| good)
}

/// An account's entry in the password database.
struct Account {
    uid: u32,
    home_dir: PathBuf,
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
                let home_dir = CStr::from_ptr(entry.pw_dir).to_bytes().to_vec();
                Account {
                    uid: entry.pw_uid,
                    home_dir: OsString::from_vec(home_dir).into(),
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
            home_dir: OsStr::from_bytes(fields[5]).into(),
        })
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_names() {
        let long = "a".repeat(255);
        for good in ["a", "_x", "dev-user_1", "First.Last@Example", &long] {
            assert_eq!(account_name(good.as_bytes()), Some(good));
        }
        let long = "a".repeat(256);
        for bad in [
            "", "-u", "1a", ".a", "@a", "a/b", "a b", "a:b", "a\\b", "a\n", "a$", "\u{e9}", &long,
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
        assert!(root.home_dir.is_absolute());
        assert!(account_nss("no-such-account-q9z").unwrap().is_none());
    }

    /// A list from before the limits (0.6.0's) is cut to them, and that is told, also when
    /// nothing new comes.
    #[test]
    fn a_list_past_the_limits_is_cut_aloud() {
        let list = |values: &mut dyn Iterator<Item = String>| -> Vec<u8> {
            values.flat_map(|v| (v + "\n").into_bytes()).collect()
        };
        let many = list(&mut (0..MAX_VALUES + 5).map(|n| format!("!{n:06}")));
        let deep = list(&mut (4..600).map(|n| "7a".repeat(n)));
        let heavy = list(&mut (0..200).map(|n| format!("{n:05}").repeat(3000)));
        for (name, before) in [("many", many), ("deep", deep), ("heavy", heavy)] {
            for (found, complete) in [(&b""[..], false), (&before[..], true)] {
                let chosen = choose(&before, found, complete);
                assert!(chosen.left_out_old && !chosen.left_out_new, "{name}");
                assert!(
                    chosen.count > 50 && chosen.list.len() < before.len(),
                    "{name}"
                );
                // What is left is within the limits.
                let again = choose(&chosen.list, b"", false);
                assert!(!again.left_out_old && again.list == chosen.list, "{name}");
            }
        }
    }

    /// The rule [`choose`] keeps, on random lists and values made against them: when a list is
    /// within the limits, each of its values stays (when the scan found it, or was not
    /// complete), whatever is new; and the new list is within the limits too.
    #[test]
    fn no_new_value_pushes_an_old_one_off() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            ((seed >> 11) % n as u64) as usize
        };
        for round in 0..60 {
            // Values with long shared beginnings, over few characters, some escaped in JSON.
            let mut stems = vec![Vec::new()];
            let mut old: Vec<Vec<u8>> = Vec::new();
            for _ in 0..2 + below(12) {
                let mut value: Vec<u8> = stems[below(stems.len())].clone();
                for _ in 0..4 + below(250) {
                    value.push(b"ab7\"%\xc3"[below(6)]);
                }
                stems.push(value[..below(value.len())].to_vec());
                old.push(value);
            }
            let mut new: Vec<Vec<u8>> = Vec::new();
            for value in &old {
                for n in 0..value.len() {
                    match below(4) {
                        0 => new.push(value[..n].to_vec()),
                        1 => new.push([&value[..n], b"!1"].concat()),
                        2 => new.push([&value[..n], b"\xff"].concat()),
                        _ => {}
                    }
                }
            }
            if round % 10 == 0 {
                // And more than the list may weigh.
                new.extend((0..200).map(|n| format!("{n:05}").repeat(2000).into_bytes()));
            }
            let text = |values: &[Vec<u8>]| values.join(&b'\n');
            let before = choose(b"", &text(&old), true);
            assert!(
                !before.left_out_new,
                "round {round}: the old list is past the limits"
            );
            // As files are read: the crafted one first.
            let found = [text(&new), text(&old)].join(&b'\n');
            for (found, complete) in [(&found, true), (&text(&new), false)] {
                let after = choose(&before.list, found, complete);
                let kept: BTreeSet<&[u8]> = lines(&after.list).collect();
                let gone = lines(&before.list).filter(|v| !kept.contains(v)).count();
                assert_eq!(
                    gone, 0,
                    "round {round}, complete {complete}: old values gone"
                );
                assert!(!after.left_out_old, "round {round}");
                let again = choose(&after.list, b"", false);
                assert!(
                    again.list == after.list && !again.left_out_old,
                    "round {round}"
                );
            }
        }
    }
}
