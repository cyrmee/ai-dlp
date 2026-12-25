//! What Windows does in its own way: the functions of ../os.rs.

use std::ffi::{OsStr, OsString};
use std::fs::{Metadata, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

/// `FILE_FLAG_OPEN_REPARSE_POINT`: a link is opened itself, not followed.
const NO_LINK: u32 = 0x0020_0000;

pub fn strerror(errno: i32) -> String {
    let text = io::Error::from_raw_os_error(errno).to_string();
    match text.rsplit_once(" (os error ") {
        Some((text, _)) => text.trim_end_matches('.').to_string(),
        None => text,
    }
}

pub fn home_variable() -> Option<OsString> {
    crate::env::var("USERPROFILE")
}

pub fn home_from(var: crate::env::Lookup) -> Option<OsString> {
    var("USERPROFILE")
}

/// Only this process's own account's.
pub fn home_of(name: Option<&str>) -> Option<String> {
    match name {
        None => home_variable().map(|home| home.to_string_lossy().into_owned()),
        Some(_) => None,
    }
}

pub fn local_time(seconds: i64) -> Option<(i64, [i32; 4])> {
    // SAFETY: localtime_s writes only into `tm`, a zeroed struct of ours.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_s(&mut tm, &(seconds as libc::time_t)) != 0 {
            return None;
        }
        tm
    };
    let rest = [tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min];
    Some((i64::from(tm.tm_year) + 1900, rest))
}

pub fn from_bytes(bytes: Vec<u8>) -> OsString {
    match String::from_utf8(bytes) {
        Ok(text) => text.into(),
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned().into(),
    }
}

pub fn reading(options: &mut OpenOptions, links: bool) -> &mut OpenOptions {
    options
        .read(true)
        .custom_flags(if links { 0 } else { NO_LINK })
}

/// The folder it is made in says who may read it: one in the user's profile is the user's alone.
pub fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    options
}

pub fn private_folder(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// OneDrive's files that are not on this machine: reading one would fetch it.
pub fn is_elsewhere(meta: &Metadata) -> bool {
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x0004_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    meta.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}

/// Without the `\\\\?\\` in front that Windows adds, where the path is as good without.
pub fn resolved(path: &Path) -> io::Result<PathBuf> {
    let path = std::fs::canonicalize(path)?;
    let plain = path.to_str().and_then(|p| p.strip_prefix(r"\\?\"));
    Ok(match plain {
        Some(plain) if plain.as_bytes().get(1) == Some(&b':') => plain.into(),
        _ => path,
    })
}

/// Another disk below a folder is behind a link here, and links are not followed.
pub fn disk(_: &Metadata) -> u64 {
    0
}

pub fn file_id(meta: &Metadata) -> u64 {
    meta.creation_time()
}

pub fn gone(e: &io::Error) -> bool {
    // ERROR_INVALID_NAME, ERROR_BAD_PATHNAME, ERROR_CANT_ACCESS_FILE (a link of a kind that
    // nothing here can follow).
    let nothing_there = matches!(e.raw_os_error(), Some(123 | 161 | 1920));
    nothing_there
        || matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        )
}

pub fn no_file(e: &io::Error) -> bool {
    gone(e)
}

pub fn signal(_: &ExitStatus) -> i32 {
    0
}

pub fn pathlib(path: &OsStr) -> PathBuf {
    PathBuf::from(path)
}

/// Whether stdout is a pipe nobody reads any more. Windows says so only when it is written to: an
/// empty line now and then, which a reader of JSON lines passes over.
pub fn reader_gone() -> bool {
    use std::sync::atomic::{AtomicU32, Ordering};
    static CALLS: AtomicU32 = AtomicU32::new(0);
    if !CALLS.fetch_add(1, Ordering::Relaxed).is_multiple_of(60) {
        return false;
    }
    let mut out = io::stdout();
    out.write_all(b"\n").and_then(|()| out.flush()).is_err()
}
