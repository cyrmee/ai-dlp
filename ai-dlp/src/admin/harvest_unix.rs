//! The scan for secret values, run as the owner of ai-dlp, on Linux and macOS.

use super::Scanned;
use crate::admin::{AdminPaths, INPUT_LIMIT, error_text, read_private, system_tool};
use crate::commands::harvest::NEED_LIST;
use crate::paths;
use crate::run::{Captured, capture_apart};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Runs `harvest-values` as the account in /etc/ai-dlp/owner, for at most `limit`.
pub fn scan(admin: &AdminPaths, limit: Duration) -> Result<Scanned, (i32, String)> {
    let fail = |why: String| (1, why);
    let owner = match read_private(&admin.owner, 4 << 10) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(fail(error_text(&e, &admin.owner))),
    };
    let end = owner.iter().rposition(|&b| b != b'\n').map_or(0, |n| n + 1);
    if end == 0 {
        return Ok(Scanned::NoOwner);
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

    let scan = scan_as(owner, &account.home_dir, &conf, admin, limit).map_err(fail)?;
    Ok(Scanned::Ran {
        owner: owner.to_string(),
        conf,
        scan,
    })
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
    limit: Duration,
) -> Result<Captured, String> {
    let tool = |name: &str| system_tool(name).ok_or(format!("{name} is not installed"));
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
    capture_apart(&mut cmd, limit, INPUT_LIMIT as usize)
        .map_err(|e| format!("cannot run {AS_USER}: {e}"))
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
    let text = read_private(file, 4 << 20)?;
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

    /// The system's account database, as a packaged build looks accounts up.
    #[test]
    fn accounts_from_the_system_database() {
        let root = account_nss("root").unwrap().unwrap();
        assert_eq!(root.uid, 0);
        assert!(root.home_dir.is_absolute());
        assert!(account_nss("no-such-account-q9z").unwrap().is_none());
    }
}
