//! What Linux and macOS do alike and Windows does in its own way (windows/os.rs has the same
//! functions), so that the commands above it do not ask which system they are on.

use std::ffi::{OsStr, OsString};
use std::fs::{Metadata, OpenOptions};
use std::io;
use std::path::PathBuf;
use std::process::ExitStatus;

/// The C library's text for `errno`.
pub fn strerror(errno: i32) -> String {
    let mut buf = [0u8; 256];
    // SAFETY: strerror_r (XSI; the libc crate links glibc's __xpg_strerror_r) writes a
    // NUL-terminated message of at most buf.len() bytes into buf.
    let rc = unsafe { libc::strerror_r(errno, buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return format!("Unknown error {errno}");
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// The variable that names the user's home folder.
pub fn home_variable() -> Option<OsString> {
    crate::env::var("HOME")
}

/// [`home_variable`], from the variables `var` returns.
pub fn home_from(var: crate::env::Lookup) -> Option<OsString> {
    var("HOME")
}

/// The home folder of the account `name` (None: this process's), from the account database.
pub fn home_of(name: Option<&str>) -> Option<String> {
    let name = match name {
        Some(n) => Some(std::ffi::CString::new(n).ok()?),
        None => None,
    };
    let mut buf = vec![0u8; 16 << 10];
    // SAFETY: getpwnam_r/getpwuid_r write the entry into `pwd` and its strings into `buf`
    // (its length given); `found` points at `pwd` on success. pw_dir is read before `buf`
    // goes out of scope.
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        let rc = match &name {
            Some(n) => libc::getpwnam_r(
                n.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut found,
            ),
            None => libc::getpwuid_r(
                libc::getuid(),
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut found,
            ),
        };
        if rc != 0 || found.is_null() || pwd.pw_dir.is_null() {
            return None;
        }
        Some(
            std::ffi::CStr::from_ptr(pwd.pw_dir)
                .to_string_lossy()
                .into_owned(),
        )
    }
}

/// The local time of `seconds` since 1970: year, month, day, hour, minute.
pub fn local_time(seconds: i64) -> Option<(i64, [i32; 4])> {
    unsafe extern "C" {
        fn tzset();
    }
    let t = seconds as libc::time_t;
    // SAFETY: tzset reads the time zone settings into the C library's own state, as Python's
    // time module does at import; localtime_r writes only into `tm`, a zeroed struct of ours.
    let tm = unsafe {
        tzset();
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return None;
        }
        tm
    };
    let rest = [tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min];
    Some((i64::from(tm.tm_year) + 1900, rest))
}

/// The name whose bytes ([`OsStr::as_encoded_bytes`]) are `bytes`.
pub fn from_bytes(bytes: Vec<u8>) -> OsString {
    std::os::unix::ffi::OsStringExt::from_vec(bytes)
}

/// `options` for a user's file that is only read: never waited for (a FIFO), and with
/// `links` false not through a link.
pub fn reading(options: &mut OpenOptions, links: bool) -> &mut OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    let link = if links { 0 } else { libc::O_NOFOLLOW };
    options
        .read(true)
        .custom_flags(link | libc::O_NONBLOCK | libc::O_NOCTTY)
}

/// `options` for a new file that only the user reads.
pub fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600)
}

/// Makes `dir`, and what is above it, for the user alone.
pub fn private_folder(dir: &std::path::Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// Whether reading the file would have to fetch it from somewhere else first.
pub fn is_elsewhere(_: &Metadata) -> bool {
    false
}

/// `path` with every link resolved.
pub fn resolved(path: &std::path::Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(path)
}

/// The disk a file is on.
pub fn disk(meta: &Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::dev(meta)
}

/// What tells a file from another that had its name before.
pub fn file_id(meta: &Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(meta)
}

/// Whether `e` says there is nothing (of that kind) at the path.
pub fn gone(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
    )
}

/// Whether `e` says that no file is there, or a socket.
pub fn no_file(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOENT | libc::ENOTDIR | libc::ENXIO)
    )
}

/// The signal that ended a program; 0 for none.
pub fn signal(status: &ExitStatus) -> i32 {
    std::os::unix::process::ExitStatusExt::signal(status).unwrap_or(0)
}

/// `path` as pathlib's `PurePosixPath` keeps it.
pub fn pathlib(path: &OsStr) -> PathBuf {
    let raw = path.as_encoded_bytes();
    let root: &[u8] = if raw.starts_with(b"//") && !raw.starts_with(b"///") {
        b"//"
    } else if raw.starts_with(b"/") {
        b"/"
    } else {
        b""
    };
    let parts: Vec<&[u8]> = raw
        .split(|&b| b == b'/')
        .filter(|part| !part.is_empty() && *part != b".")
        .collect();
    if root.is_empty() && parts.is_empty() {
        return PathBuf::from(".");
    }
    PathBuf::from(from_bytes([root, &parts.join(&b'/')].concat()))
}

/// Whether stdout is a pipe nobody reads any more.
pub fn reader_gone() -> bool {
    let mut fd = libc::pollfd {
        fd: 1,
        events: 0,
        revents: 0,
    };
    // SAFETY: one pollfd of ours, and no waiting.
    let n = unsafe { libc::poll(&mut fd, 1, 0) };
    n > 0 && fd.revents & libc::POLLERR != 0
}
