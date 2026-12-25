//! The root helpers, `ai-dlp admin <name> ...`: what 0.6.0's /usr/local/lib/ai-dlp/<name>
//! scripts do, run through sudo or pkexec by the user commands ([`crate::elevate`]) or by a
//! unit.
//!
//! The rules every helper keeps (the plan's Global Constraints, "Root helpers"):
//! - **Root only.** [`run`] refuses, before anything else, unless the effective uid is 0
//!   ([`require_root`]): `Run as root`, exit 1.
//! - **No caller paths.** Every path is a compiled-in constant of [`AdminPaths`]. Nothing is
//!   taken from the arguments, the environment or stdin. A test harness build alone puts
//!   the constants under `AIDLP_TEST_ROOT` (and skips the root check when it is set); a
//!   packaged build has no such variable, by `cfg`.
//! - **No links followed.** Files are read with [`read_private`] (`O_NOFOLLOW`, a regular
//!   file with one link, bounded) and written with [`write_atomic`] (a temp file in the same
//!   folder made `O_CREAT|O_EXCL|O_NOFOLLOW`, its owner and mode set on the descriptor,
//!   fsync, rename). Root never writes in the proxy user's folders
//!   ([`AdminPaths::state_dir`], [`AdminPaths::log_dir`]), and never a file over
//!   [`INPUT_LIMIT`].
//! - **No time zone file.** A `TZ` that names a file is dropped before anything reads the
//!   time ([`crate::env::drop_unsafe_variables`]).
//! - **Groups** come from the system's group database (`getgrnam_r`); only under a test
//!   root from `<root>/etc/group`. A missing group, or gid 4294967295, fails the write.
//! - **Bounded input.** stdin is read up to [`INPUT_LIMIT`] ([`read_stdin`]).
//! - **No values in messages.** Errors name files and counts, never what a file or stdin
//!   holds.

pub mod allow_values;
pub mod configure;
pub mod firewall_down;
pub mod firewall_up;
pub mod harvest;
pub mod lock;
pub mod merge_secrets;
pub mod renew_ca;
pub mod set_option;
pub mod turn_on;

use crate::paths;
pub use lock::{Lock, lock};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::Duration;

/// The program the user commands elevate: `ADMIN_EXE admin <name> ...`.
#[cfg(not(target_os = "macos"))]
pub const ADMIN_EXE: &str = "/usr/bin/ai-dlp";
/// /usr/local is a user's to write in where Homebrew is: root runs the one under /Library.
#[cfg(target_os = "macos")]
pub const ADMIN_EXE: &str = "/Library/ai-dlp/bin/ai-dlp";

/// The proxy's account, and its group.
pub const ACCOUNT: &str = if cfg!(target_os = "macos") {
    "_ai-dlp"
} else {
    "ai-dlp"
};

/// The helpers, by 0.6.0's file names (`firewall-down`, `turn-on` and `configure` are new).
pub const HELPERS: &[&str] = &[
    "allow-values",
    "set-option",
    "merge-secrets",
    "renew-ca",
    "harvest",
    "firewall-up",
    "firewall-down",
    "turn-on",
    "configure",
];

/// The usage line for a name that is not a helper (exit 2).
pub const USAGE: &str = "usage: ai-dlp admin allow-values|set-option|merge-secrets|renew-ca|harvest|firewall-up|firewall-down|turn-on|configure ...";

/// The most a helper reads from stdin, and from a list it rewrites (0.6.0 read without a
/// bound).
pub const INPUT_LIMIT: u64 = 64 << 20;

/// The most marker.key may hold (the installer writes 32 bytes).
pub const MARKER_KEY_LIMIT: u64 = 4 << 10;

/// The fixed paths of the root helpers, as 0.6.0's helpers hard-code them. In a test harness
/// build each is under the test root ([`paths::test_root`]); nothing else is ever read to
/// make them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminPaths {
    /// /etc/ai-dlp.
    pub config_dir: PathBuf,
    /// /etc/ai-dlp/options.conf.
    pub options: PathBuf,
    /// /etc/ai-dlp/allow.txt.
    pub allow: PathBuf,
    /// /etc/ai-dlp/secrets.txt.
    pub secrets: PathBuf,
    /// /etc/ai-dlp/harvested.txt.
    pub harvested: PathBuf,
    /// /etc/ai-dlp/harvest-status: how the last harvest went, for the doctor.
    pub harvest_status: PathBuf,
    /// /etc/ai-dlp/domains.txt.
    pub domains: PathBuf,
    /// /etc/ai-dlp/ca.pem.
    pub ca: PathBuf,
    /// /etc/ai-dlp/owner: the installer's account.
    pub owner: PathBuf,
    /// /etc/ai-dlp/ai-dlp.nft: the routing rules.
    pub nft: PathBuf,
    /// /etc/ai-dlp/ai-dlp-containers.nft: the container networks' rules.
    pub nft_containers: PathBuf,
    /// /var/lib/ai-dlp: the proxy user's folder. Root reads marker.key there and writes
    /// nothing.
    pub state_dir: PathBuf,
    /// /var/lib/ai-dlp/marker.key.
    pub marker_key: PathBuf,
    /// /var/log/ai-dlp: the proxy user's too. Root writes nothing there.
    pub log_dir: PathBuf,
    /// /var/log/ai-dlp/events.jsonl.
    pub events: PathBuf,
    /// /usr/local/share/ca-certificates/ai-dlp.crt: the CA for update-ca-certificates.
    pub ca_install: PathBuf,
    /// The system's CA bundles, by distribution: a machine has the first that exists.
    pub bundles: [PathBuf; 3],
    /// /run/ai-dlp-containers-refused ([`firewall_up::REFUSED`]).
    pub containers_refused: PathBuf,
    /// /run/ai-dlp-admin.lock ([`lock`](mod@lock)).
    pub lock: PathBuf,
    /// [`ADMIN_EXE`].
    pub admin_exe: PathBuf,
}

impl AdminPaths {
    /// The paths: the constants, under the test root in a test harness build.
    pub fn get() -> AdminPaths {
        AdminPaths::under(paths::test_root().as_deref())
    }

    /// The constants under `root` (None: as they are).
    fn under(root: Option<&Path>) -> AdminPaths {
        let at = |abs: &str| paths::under(root, abs);
        AdminPaths {
            config_dir: at("/etc/ai-dlp"),
            options: at("/etc/ai-dlp/options.conf"),
            allow: at("/etc/ai-dlp/allow.txt"),
            secrets: at("/etc/ai-dlp/secrets.txt"),
            harvested: at("/etc/ai-dlp/harvested.txt"),
            harvest_status: at("/etc/ai-dlp/harvest-status"),
            domains: at("/etc/ai-dlp/domains.txt"),
            ca: at("/etc/ai-dlp/ca.pem"),
            owner: at("/etc/ai-dlp/owner"),
            nft: at("/etc/ai-dlp/ai-dlp.nft"),
            nft_containers: at("/etc/ai-dlp/ai-dlp-containers.nft"),
            state_dir: at("/var/lib/ai-dlp"),
            marker_key: at("/var/lib/ai-dlp/marker.key"),
            log_dir: at("/var/log/ai-dlp"),
            events: at("/var/log/ai-dlp/events.jsonl"),
            ca_install: at("/usr/local/share/ca-certificates/ai-dlp.crt"),
            bundles: crate::commands::doctor::BUNDLES.map(at),
            containers_refused: at(firewall_up::REFUSED),
            lock: at(if cfg!(target_os = "macos") {
                "/var/run/ai-dlp-admin.lock"
            } else {
                "/run/ai-dlp-admin.lock"
            }),
            admin_exe: at(ADMIN_EXE),
        }
    }
}

/// `ai-dlp admin <args>`: the root check, then the helper `args[0]` with the rest.
pub fn run(args: &[OsString]) -> i32 {
    // Before anything reads the time or looks a name up: no file or name of the caller's.
    crate::env::drop_unsafe_variables();
    let code = helper(args);
    crate::env::report_reads();
    code
}

/// [`run`] once the environment is safe.
fn helper(args: &[OsString]) -> i32 {
    if let Err(code) = require_root() {
        return code;
    }
    // A test harness build runs a helper only under a valid test root (it may be root).
    if let Err(why) = paths::check_test_root(&crate::env::var) {
        eprintln!("{why}");
        return 2;
    }
    let (name, rest) = match args.split_first() {
        Some((name, rest)) => (name.to_str().unwrap_or_default(), rest),
        None => ("", &[][..]),
    };
    #[cfg(target_os = "macos")]
    match name {
        "firewall-up" => return crate::macos::firewall_up(),
        "firewall-down" => return crate::macos::turn_off(),
        "turn-on" => return crate::macos::turn_on(),
        "renew-ca" => return crate::macos::renew_ca(),
        _ => {}
    }
    match name {
        "allow-values" => allow_values::run(rest),
        "harvest" => harvest::run(rest),
        "set-option" => set_option::run(rest),
        "merge-secrets" => merge_secrets::run(&AdminPaths::get()),
        "firewall-up" => firewall_up::run(&AdminPaths::get()),
        "firewall-down" => firewall_down::run(),
        "turn-on" => turn_on::run(&AdminPaths::get()),
        "renew-ca" => renew_ca::run(),
        "configure" => configure::run(&AdminPaths::get()),
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

/// Whether this process may run a helper: its effective uid is 0. Otherwise prints
/// `Run as root` and gives exit 1. A test harness build with `AIDLP_TEST_ROOT` set skips
/// the check (its paths are all under that folder).
pub fn require_root() -> Result<(), i32> {
    if paths::test_root().is_some() || is_root() {
        return Ok(());
    }
    eprintln!("Run as root");
    Err(1)
}

/// Whether the effective uid is 0.
pub fn is_root() -> bool {
    // SAFETY: geteuid has no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// The system program `name` in /usr/sbin, /usr/bin, /sbin or /bin (under the test root in
/// a test harness build), never looked up on PATH.
pub fn system_tool(name: &str) -> Option<PathBuf> {
    crate::run::system_tool(name)
}

/// Whose a file [`write_atomic`] writes is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// An existing file's owner, group and mode (0.6.0's `_write_private`); a new file is
    /// the process's, with the mode given.
    Keep,
    /// root:root.
    Root,
    /// root and this group ([`group_id`]).
    RootGroup(&'static str),
}

/// Replaces `path` with `data`, under the helpers' `lock` (held since `path` was read, so
/// no other helper's change is lost): a temp file `.<name>.<random>.tmp` in the same folder,
/// made `O_CREAT|O_EXCL|O_NOFOLLOW` (what killed runs left is removed first);
/// its owner (when root) and mode set on the descriptor; the
/// data written and synced; then renamed over `path`. `mode` is a new file's mode, and
/// every file's with [`Owner::Root`] and [`Owner::RootGroup`]. Nothing is ever written in
/// [`AdminPaths::state_dir`] or [`AdminPaths::log_dir`], nor more than [`INPUT_LIMIT`]
/// bytes (a short input can make a long list: each value becomes a line), and `path` must
/// be a regular file when it exists.
pub fn write_atomic(
    _lock: &Lock,
    path: &Path,
    data: &[u8],
    mode: u32,
    owner: Owner,
) -> io::Result<()> {
    writable(path, &AdminPaths::get())?;
    if data.len() as u64 > INPUT_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} would be larger than {} MiB",
                path.display(),
                INPUT_LIMIT >> 20
            ),
        ));
    }
    let (ids, mode) = match owner {
        Owner::Keep => match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_file() => (Some((m.uid(), m.gid())), m.mode() & 0o777),
            Ok(_) => return Err(not_regular(path)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (None, mode),
            Err(e) => return Err(e),
        },
        Owner::Root => (Some((0, 0)), mode),
        Owner::RootGroup(group) => (Some((0, group_id(group)?)), mode),
    };
    let tmp = write_temp(path, data, mode, ids)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // The rename itself, on disk (best effort: the file is in place either way).
    if let Some(Ok(dir)) = path.parent().map(File::open) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// The first half of [`write_atomic`]: the temp file for `path`, written and synced, to be
/// renamed over it; removed again when that fails. What killed runs left is removed first. `ids`: its owner and group, set when
/// root. It is 0600 from the moment it exists until `mode` is set, before any data. It has
/// none of [`write_atomic`]'s checks: the CA maker, which runs as the proxy's user, writes
/// that user's own files with it.
pub fn write_temp(
    path: &Path,
    data: &[u8],
    mode: u32,
    ids: Option<(u32, u32)>,
) -> io::Result<PathBuf> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: not a file path", path.display()),
        ));
    };
    remove_leftovers(dir, name);
    let mut tmp_name = OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{:016x}.tmp", random()?));
    let tmp = dir.join(tmp_name);
    // 0600 until the owner and mode are set below.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    let written = (|| {
        if let Some((uid, gid)) = ids
            && is_root()
        {
            // SAFETY: fchown on a descriptor we own; it changes only that file.
            if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(data)?;
        file.sync_all()
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(tmp)
}

/// A random number, for a name nobody can guess.
fn random() -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    // SAFETY: getentropy fills the length given of `bytes`.
    if unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u64::from_ne_bytes(bytes))
}

/// Removes the temp files that killed runs left for the file `name` of `dir` (best effort):
/// under the lock none is in use (the CA maker runs under renew-ca's). A link among them is removed, not followed.
fn remove_leftovers(dir: &Path, name: &OsStr) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let file = entry.file_name();
        let middle = file
            .as_bytes()
            .strip_prefix(b".")
            .and_then(|rest| rest.strip_prefix(name.as_bytes()))
            .and_then(|rest| rest.strip_suffix(b".tmp"));
        let ours = middle.is_some_and(|middle| match middle {
            [] => true,
            [b'.', id @ ..] => id.len() == 16 && id.iter().all(u8::is_ascii_hexdigit),
            _ => false,
        });
        if ours {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Whether root may write `path`: not in a folder the proxy user owns.
fn writable(path: &Path, admin: &AdminPaths) -> io::Result<()> {
    for dir in [&admin.state_dir, &admin.log_dir] {
        if path.starts_with(dir) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{}: root never writes in {}", path.display(), dir.display()),
            ));
        }
    }
    Ok(())
}

/// The group id of `name`: from the system's group database (`getgrnam_r`, NSS), or under
/// a test root (test harness builds) from `<root>/etc/group`, never the host's.
pub fn group_id(name: &str) -> io::Result<u32> {
    match paths::test_root() {
        Some(root) => group_id_in(&paths::under(Some(&root), "/etc/group"), name),
        None => group_id_nss(name),
    }
}

/// The user id of `name`, from where [`group_id`] looks (under a test root,
/// `<root>/etc/passwd`, whose third field is the id too).
pub fn user_id(name: &str) -> io::Result<u32> {
    match paths::test_root() {
        Some(root) => group_id_in(&paths::under(Some(&root), "/etc/passwd"), name),
        None => user_id_nss(name),
    }
}

/// `getpwnam_r(name)`: the uid, or an error when there is no such user.
fn user_id_nss(name: &str) -> io::Result<u32> {
    let cname = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a user name with a NUL"))?;
    let mut buf: Vec<libc::c_char> = vec![0; 1 << 10];
    loop {
        // SAFETY: as in group_id_nss: the entry, its strings and `result` are ours and live
        // through the call.
        let (rc, found, uid) = unsafe {
            let mut pwd: libc::passwd = std::mem::zeroed();
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = libc::getpwnam_r(
                cname.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            );
            (rc, !result.is_null(), pwd.pw_uid)
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if !found {
            let why = format!("no user {name}");
            return Err(io::Error::new(io::ErrorKind::NotFound, why));
        }
        return usable_gid(uid, name);
    }
}

/// `getgrnam_r(name)`: the gid, or an error when there is no such group.
fn group_id_nss(name: &str) -> io::Result<u32> {
    let cname = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a group name with a NUL"))?;
    let mut buf: Vec<libc::c_char> = vec![0; 1 << 10];
    loop {
        // SAFETY: getgrnam_r writes the entry into `grp`, its strings into `buf` (of the
        // length given), and `result`; all three are ours and live through the call.
        let (rc, found, gid) = unsafe {
            let mut grp: libc::group = std::mem::zeroed();
            let mut result: *mut libc::group = std::ptr::null_mut();
            let rc = libc::getgrnam_r(
                cname.as_ptr(),
                &mut grp,
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            );
            (rc, !result.is_null(), grp.gr_gid)
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if !found {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no group {name}"),
            ));
        }
        return usable_gid(gid, name);
    }
}

/// `gid` (or a uid) when chown can take it: not (gid_t)-1, which means "leave it".
fn usable_gid(gid: u32, name: &str) -> io::Result<u32> {
    if gid == u32::MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{name} has id {gid}, which chown takes as none"),
        ));
    }
    Ok(gid)
}

/// The group id of `name` in the group file `file` (`name:x:gid:...`).
fn group_id_in(file: &Path, name: &str) -> io::Result<u32> {
    let text = read_private(file, 4 << 20)?;
    text.split(|&b| b == b'\n')
        .find_map(|line| {
            let mut fields = line.split(|&b| b == b':');
            if fields.next()? != name.as_bytes() {
                return None;
            }
            std::str::from_utf8(fields.nth(1)?).ok()?.parse().ok()
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no group {name} in {}", file.display()),
            )
        })
        .and_then(|gid| usable_gid(gid, name))
}

/// The bytes of `path`, read without following a link at it (`O_NOFOLLOW`) or blocking on a
/// FIFO (`O_NONBLOCK`), and only from a regular file with one link and at most `max` bytes.
/// Anything else is an error that names the file, never its content.
pub fn read_private(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(not_regular(path));
    }
    if meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} has more than one link", path.display()),
        ));
    }
    let mut data = Vec::new();
    file.take(max + 1).read_to_end(&mut data)?;
    if meta.len() > max || data.len() as u64 > max {
        return Err(too_large(&path.display().to_string(), max));
    }
    Ok(data)
}

/// All of stdin, or None when stdin is a terminal (0.6.0 reads stdin only when it is not
/// one). More than [`INPUT_LIMIT`] bytes is an error.
pub fn read_stdin() -> io::Result<Option<Vec<u8>>> {
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Ok(None);
    }
    read_bounded(io::stdin().lock(), INPUT_LIMIT).map(Some)
}

/// Everything `input` gives, if that is at most `max` bytes.
pub fn read_bounded(input: impl Read, max: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    input.take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err(too_large("the input", max));
    }
    Ok(data)
}

/// An error's text for a message about `path`: Python's `[Errno N] <strerror>: '<path>'` for
/// an OS error, else the error's own text (which names the file).
pub fn error_text(e: &io::Error, path: &Path) -> String {
    if e.raw_os_error().is_some() {
        crate::py::os_error(e, path)
    } else {
        e.to_string()
    }
}

/// One line for an error about `path` (never what it holds): `ai-dlp: <what>: <error>` on
/// stderr. Gives exit 1.
fn fail(what: &str, e: &io::Error, path: &Path) -> i32 {
    eprintln!("ai-dlp: {what}: {}", error_text(e, path));
    1
}

/// How long a system program that only answers a question may take.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// `systemctl is-active UNIT`: the state it prints, empty when it prints none. Err (why)
/// when it cannot be run or does not end in time.
fn unit_state(unit: &str) -> Result<String, String> {
    let systemctl = system_tool("systemctl").ok_or("systemctl not found")?;
    let mut cmd = Command::new(&systemctl);
    let ran = crate::run::capture(cmd.args(["is-active", unit]), None, ANSWER_TIMEOUT)
        .map_err(|e| error_text(&e, &systemctl))?;
    if ran.timed_out() {
        return Err("systemctl did not answer".to_string());
    }
    Ok(String::from_utf8_lossy(&ran.stdout).trim().to_string())
}

/// The exit code of a helper that ends with the program it ran: the program's own, or 128
/// plus the signal that ended it, as bash.
fn status_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

fn not_regular(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{} is not a regular file", path.display()),
    )
}

fn too_large(what: &str, max: u64) -> io::Error {
    let size = if max >= 1 << 20 && max.is_multiple_of(1 << 20) {
        format!("{} MiB", max >> 20)
    } else if max >= 1 << 10 && max.is_multiple_of(1 << 10) {
        format!("{} KiB", max >> 10)
    } else {
        format!("{max} bytes")
    };
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{what} is larger than {size}"),
    )
}

/// A helper's argument in the form Python's `sys.argv` has it (decoded with
/// surrogateescape), for the text helpers of [`crate::py`].
pub fn py_arg(arg: &OsStr) -> Vec<u8> {
    aidlp_scan::text::decode_surrogateescape(arg.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lock of the test's own, in `dir`.
    fn held(dir: &Path) -> Lock {
        let lock = Lock::at(&dir.join("lock"), std::time::Duration::ZERO);
        lock.unwrap().expect("nobody else has it")
    }

    #[test]
    fn admin_paths_are_the_constants_or_under_the_root() {
        let p = AdminPaths::under(None);
        assert_eq!(p.allow, Path::new("/etc/ai-dlp/allow.txt"));
        assert_eq!(p.marker_key, Path::new("/var/lib/ai-dlp/marker.key"));
        assert_eq!(p.events, Path::new("/var/log/ai-dlp/events.jsonl"));
        assert_eq!(
            p.ca_install,
            Path::new("/usr/local/share/ca-certificates/ai-dlp.crt")
        );
        assert_eq!(p.admin_exe, Path::new(ADMIN_EXE));
        let p = AdminPaths::under(Some(Path::new("/t")));
        assert_eq!(p.allow, Path::new("/t/etc/ai-dlp/allow.txt"));
        assert_eq!(p.log_dir, Path::new("/t/var/log/ai-dlp"));
        assert_eq!(p.admin_exe, paths::under(Some(Path::new("/t")), ADMIN_EXE));
    }

    #[cfg(not(feature = "test-harness"))]
    #[test]
    fn a_packaged_build_has_only_the_constants() {
        assert_eq!(AdminPaths::get(), AdminPaths::under(None));
    }

    #[test]
    fn read_bounded_stops_past_the_limit() {
        assert_eq!(read_bounded(&b"abcd"[..], 4).unwrap(), b"abcd");
        let e = read_bounded(&b"abcde"[..], 4).unwrap_err();
        assert_eq!(e.to_string(), "the input is larger than 4 bytes");
        let e = read_bounded(&vec![0u8; (64 << 20) + 1][..], INPUT_LIMIT).unwrap_err();
        assert_eq!(e.to_string(), "the input is larger than 64 MiB");
    }

    #[test]
    fn group_ids_from_the_group_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("group");
        fs::write(
            &file,
            "root:x:0:\nwheel:x:998:u\nai-dlp:x:961:\nbad:x:nan:\nnogid:x:4294967295:\n",
        )
        .unwrap();
        assert_eq!(group_id_in(&file, "ai-dlp").unwrap(), 961);
        assert_eq!(group_id_in(&file, "root").unwrap(), 0);
        assert!(group_id_in(&file, "ai").is_err());
        assert!(group_id_in(&file, "bad").is_err());
        // (gid_t)-1 means "no change" to chown: refused.
        assert!(group_id_in(&file, "nogid").is_err());
        assert!(group_id_in(&dir.path().join("missing"), "root").is_err());
    }

    /// The system's group database (NSS), as a packaged build looks groups up.
    #[test]
    fn group_ids_from_the_system_database() {
        let root = if cfg!(target_os = "macos") {
            "wheel"
        } else {
            "root"
        };
        assert_eq!(group_id_nss(root).unwrap(), 0);
        let e = group_id_nss("no-such-group-q9z").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(group_id_nss("a\0b").is_err());
        assert_eq!(user_id_nss("root").unwrap(), 0);
        let e = user_id_nss("no-such-user-q9z").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(user_id_nss("a\0b").is_err());
        assert!(usable_gid(u32::MAX, "x").is_err());
        assert_eq!(usable_gid(961, "x").unwrap(), 961);
    }

    /// Root never writes in the proxy user's folders.
    #[test]
    fn the_proxy_users_folders_are_not_writable() {
        let admin = AdminPaths::under(Some(Path::new("/t")));
        for path in [
            "/t/var/lib/ai-dlp/marker.key",
            "/t/var/lib/ai-dlp/x/y",
            "/t/var/log/ai-dlp/events.jsonl",
            "/t/var/log/ai-dlp/requests/x.json",
        ] {
            let e = writable(Path::new(path), &admin).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{path}");
        }
        for path in ["/t/etc/ai-dlp/allow.txt", "/t/etc/ai-dlp/ca.pem"] {
            assert!(writable(Path::new(path), &admin).is_ok(), "{path}");
        }
    }

    /// Nothing over INPUT_LIMIT is written, whoever the caller is.
    #[test]
    fn write_atomic_refuses_more_than_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("list.txt");
        fs::write(&file, b"before\n").unwrap();
        let big = vec![b'x'; INPUT_LIMIT as usize + 1];
        let e = write_atomic(&held(dir.path()), &file, &big, 0o644, Owner::Keep).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!("{} would be larger than 64 MiB", file.display())
        );
        assert_eq!(fs::read(&file).unwrap(), b"before\n");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        let exact = vec![b'x'; INPUT_LIMIT as usize];
        write_atomic(&held(dir.path()), &file, &exact, 0o644, Owner::Keep).unwrap();
        assert_eq!(fs::metadata(&file).unwrap().len(), INPUT_LIMIT);
    }

    #[test]
    fn write_atomic_keeps_or_sets_the_mode() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("list.txt");
        write_atomic(&held(dir.path()), &file, b"one\n", 0o644, Owner::Keep).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"one\n");
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&file), 0o644);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        write_atomic(&held(dir.path()), &file, b"two\n", 0o644, Owner::Keep).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"two\n");
        assert_eq!(mode(&file), 0o600);
        // Not a regular file: refused, nothing written.
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(write_atomic(&held(dir.path()), &link, b"x\n", 0o644, Owner::Keep).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"two\n");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    #[test]
    fn read_private_refuses_what_is_not_a_plain_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key");
        fs::write(&file, b"0123").unwrap();
        assert_eq!(read_private(&file, 4).unwrap(), b"0123");
        assert!(read_private(&file, 3).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let e = read_private(&link, 4).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP));
        let hard = dir.path().join("hard");
        fs::hard_link(&file, &hard).unwrap();
        assert!(read_private(&hard, 4).is_err());
        assert!(read_private(dir.path(), 4).is_err());
    }
}
