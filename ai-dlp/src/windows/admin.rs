//! Reading and writing ai-dlp's own files on Windows, for the CA (`crate::ca`). The folders are
//! locked by the installer: only SYSTEM and administrators write in them.

use crate::py;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW,
};
use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;

#[path = "../admin/allow_values.rs"]
pub mod allow_values;
#[path = "../admin/configure.rs"]
pub mod configure;
#[path = "../admin/harvest.rs"]
pub mod harvest;
#[path = "../admin/merge_secrets.rs"]
pub mod merge_secrets;
#[path = "../admin/set_option.rs"]
pub mod set_option;

/// The most that is read of a list, or from stdin.
pub const INPUT_LIMIT: u64 = 64 << 20;

/// The most marker.key may hold.
pub const MARKER_KEY_LIMIT: u64 = 4 << 10;

/// Not an account here: the folders' own rights say who reads what.
pub const ACCOUNT: &str = "ai-dlp";

/// `FILE_FLAG_OPEN_REPARSE_POINT`: a link is opened itself, not followed.
const NO_LINK: u32 = 0x0020_0000;

/// The fixed paths of the helpers.
pub struct AdminPaths {
    pub config_dir: PathBuf,
    pub options: PathBuf,
    pub allow: PathBuf,
    pub secrets: PathBuf,
    pub harvested: PathBuf,
    pub harvest_status: PathBuf,
    pub domains: PathBuf,
    pub owner: PathBuf,
    pub state_dir: PathBuf,
    pub marker_key: PathBuf,
    pub admin_exe: PathBuf,
}

impl AdminPaths {
    pub fn get() -> AdminPaths {
        let config = Path::new(proxy::config::DEFAULT_CONFIG_DIR);
        let state = Path::new(proxy::config::DEFAULT_STATE_DIR);
        AdminPaths {
            config_dir: config.into(),
            options: config.join("options.conf"),
            allow: config.join("allow.txt"),
            secrets: config.join("secrets.txt"),
            harvested: config.join("harvested.txt"),
            harvest_status: config.join("harvest-status"),
            domains: config.join("domains.txt"),
            owner: config.join("owner"),
            state_dir: state.into(),
            marker_key: state.join("marker.key"),
            admin_exe: std::env::current_exe().unwrap_or_else(|_| "ai-dlp.exe".into()),
        }
    }
}

/// `ai-dlp admin NAME ...`
pub fn run(args: &[OsString]) -> i32 {
    if !crate::elevate::is_admin() {
        eprintln!("ai-dlp: run this in a terminal opened with \"Run as administrator\"");
        return 1;
    }
    let (name, rest) = match args.split_first() {
        Some((name, rest)) => (name.to_str().unwrap_or_default(), rest),
        None => ("", &[][..]),
    };
    let paths = AdminPaths::get();
    match name {
        "allow-values" => allow_values::run(rest),
        "configure" => configure::run(&paths),
        "harvest" => harvest::run(rest),
        "harvest-now" => crate::windows::harvest_now(),
        "merge-secrets" => merge_secrets::run(&paths),
        "set-option" => set_option::run(rest),
        "renew-ca" => crate::windows::renew_ca(),
        "turn-on" => crate::windows::on(),
        "firewall-down" => crate::windows::off(),
        _ => {
            eprintln!(
                "usage: ai-dlp admin allow-values|configure|harvest|harvest-now|merge-secrets|\
                 set-option|renew-ca|turn-on|firewall-down ..."
            );
            2
        }
    }
}

/// Whose a file is: all are administrators' here. A file that is replaced keeps its rights
/// ([`write_atomic`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Keep,
    Root,
    RootGroup(&'static str),
}

/// One helper at a time changes ai-dlp's files.
pub struct Lock(#[expect(dead_code, reason = "the open file is the lock")] File);

/// The lock: a file only administrators can open, opened for this process alone. Windows lets go
/// of it when the process ends, however it ends.
pub fn lock() -> Result<Lock, i32> {
    let path = AdminPaths::get().state_dir.join("admin.lock");
    let since = Instant::now();
    loop {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false);
        match options.share_mode(0).custom_flags(NO_LINK).open(&path) {
            Ok(file) => return Ok(Lock(file)),
            // ERROR_SHARING_VIOLATION
            Err(e) if e.raw_os_error() == Some(32) && since.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) if e.raw_os_error() == Some(32) => {
                eprintln!("ai-dlp: another ai-dlp command is at work; try again");
                return Err(1);
            }
            Err(e) => return Err(fail("cannot take the lock", &e, &path)),
        }
    }
}

/// Replaces `path` with `data`. The new text is written in the state folder first, which only
/// administrators can read, then takes the place of the old file and its rights; a file that is
/// new gets those of its folder. A file with a `mode` that others may not read is for SYSTEM and
/// administrators alone, whatever the old one's rights were: it is closed before it is in place.
pub fn write_atomic(
    _lock: &Lock,
    path: &Path,
    data: &[u8],
    mode: u32,
    _owner: Owner,
) -> io::Result<()> {
    if data.len() as u64 > INPUT_LIMIT {
        return Err(too_large(&path.display().to_string(), INPUT_LIMIT));
    }
    let name = path.file_name().unwrap_or_default();
    let tmp = write_temp(&AdminPaths::get().state_dir.join(name), data, 0, None)?;
    let done = match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(not_regular(path)),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        // A rename takes the file's own rights along.
        _ if mode & 0o007 == 0 => close_to_others(&tmp).and_then(|()| fs::rename(&tmp, path)),
        Ok(_) => {
            let (old, new) = (crate::elevate::wide(path), crate::elevate::wide(&tmp));
            // SAFETY: both names end with a NUL.
            let replaced = unsafe {
                ReplaceFileW(
                    old.as_ptr(),
                    new.as_ptr(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            match replaced {
                0 => Err(io::Error::last_os_error()),
                _ => Ok(()),
            }
        }
        // A rename would keep the state folder's rights: written anew, it gets its folder's.
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::copy(&tmp, path).map(drop),
        Err(e) => Err(e),
    };
    let _ = fs::remove_file(&tmp);
    done
}

/// Leaves `path` to SYSTEM and administrators, and takes nothing over from its folder.
fn close_to_others(path: &Path) -> io::Result<()> {
    let descriptor = crate::elevate::descriptor("D:P(A;;FA;;;SY)(A;;FA;;;BA)")?;
    let name = crate::elevate::wide(path);
    let what = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    // SAFETY: the name ends with a NUL; the descriptor is Windows' own, freed after its use.
    unsafe {
        let done = SetFileSecurityW(name.as_ptr(), what, descriptor);
        let error = io::Error::last_os_error();
        LocalFree(descriptor);
        if done == 0 { Err(error) } else { Ok(()) }
    }
}

fn not_regular(path: &Path) -> io::Error {
    let text = format!("{} is not a regular file", path.display());
    io::Error::new(io::ErrorKind::InvalidData, text)
}

/// All of stdin, or None when it is a terminal.
pub fn read_stdin() -> io::Result<Option<Vec<u8>>> {
    if io::stdin().is_terminal() {
        return Ok(None);
    }
    read_bounded(io::stdin().lock(), INPUT_LIMIT).map(Some)
}

/// One line for an error about `path`; gives exit 1.
fn fail(what: &str, e: &io::Error, path: &Path) -> i32 {
    eprintln!("ai-dlp: {what}: {}", error_text(e, path));
    1
}

/// An argument as text.
pub fn py_arg(arg: &OsStr) -> Vec<u8> {
    aidlp_scan::text::decode_surrogateescape(arg.as_encoded_bytes())
}

fn too_large(what: &str, max: u64) -> io::Error {
    let text = format!("{what} is larger than {max} bytes");
    io::Error::new(io::ErrorKind::InvalidData, text)
}

/// The bytes of `path`, a plain file of at most `max` bytes.
pub fn read_private(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(NO_LINK)
        .open(path)
        // As on other systems: a missing file has no number (crate::ca reads that as none).
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => io::Error::new(io::ErrorKind::NotFound, e.to_string()),
            _ => e,
        })?;
    if !file.metadata()?.file_type().is_file() {
        return Err(not_regular(path));
    }
    read_bounded(file, max)
}

/// Everything `input` gives, if that is at most `max` bytes.
pub fn read_bounded(input: impl Read, max: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    input.take(max + 1).read_to_end(&mut data)?;
    match data.len() as u64 > max {
        true => Err(too_large("the input", max)),
        false => Ok(data),
    }
}

/// A temp file beside `path` with `data`, written and synced, to be renamed over it.
pub fn write_temp(
    path: &Path,
    data: &[u8],
    _mode: u32,
    _ids: Option<(u32, u32)>,
) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a file path"))?;
    let mut tmp = OsString::from(".");
    tmp.push(name);
    tmp.push(".tmp");
    let tmp = path.with_file_name(tmp);
    let _ = fs::remove_file(&tmp);
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut file| {
            file.write_all(data)?;
            file.sync_all()
        });
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(tmp)
}

pub fn error_text(e: &io::Error, path: &Path) -> String {
    match e.raw_os_error() {
        Some(_) => py::os_error(e, path),
        None => e.to_string(),
    }
}
