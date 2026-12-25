//! Reading and writing ai-dlp's own files on Windows, for the CA (`crate::ca`). The folders are
//! locked by the installer: only SYSTEM and administrators write in them.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// The most that is read of a list.
pub const INPUT_LIMIT: u64 = 64 << 20;

/// `FILE_FLAG_OPEN_REPARSE_POINT`: a link is opened itself, not followed.
const NO_LINK: u32 = 0x0020_0000;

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
        let text = format!("{} is not a regular file", path.display());
        return Err(io::Error::new(io::ErrorKind::InvalidData, text));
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
    format!("{e}: '{}'", path.display())
}
