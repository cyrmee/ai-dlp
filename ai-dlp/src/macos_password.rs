//! macOS asks for the password in a window of its own, through AppleScript, which runs a line of
//! shell as root. It gives that line no input, so the input goes through a named pipe that only
//! this account and root can open: it is never in a file or an argument.

use std::ffi::{CString, OsStr};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

const SCRIPT: [&str; 3] = [
    "on run argv",
    "do shell script (item 1 of argv) with prompt \"ai-dlp needs your password for this.\" \
     with administrator privileges without altering line endings",
    "end run",
];

/// Before the program's exit code, at the end of what it printed.
const CODE: &str = "\nai-dlp ended with ";

/// An argument as the shell reads it back.
fn quoted(arg: &[u8]) -> Vec<u8> {
    let mut out = b"'".to_vec();
    for &b in arg {
        match b {
            b'\'' => out.extend(b"'\\''"),
            b => out.push(b),
        }
    }
    out.push(b'\'');
    out
}

/// The line of shell: `args`, reading `input`, both streams, then the exit code.
fn line(args: &[&OsStr], input: &Path) -> Vec<u8> {
    let mut line = Vec::new();
    for arg in args {
        line.extend(quoted(arg.as_bytes()));
        line.push(b' ');
    }
    line.extend(b"< ");
    line.extend(quoted(input.as_os_str().as_bytes()));
    line.extend(b" 2>&1; printf '\\nai-dlp ended with %s' $?");
    line
}

/// What was printed, and the exit code.
fn split(output: &[u8]) -> Option<(&[u8], i32)> {
    let at = output
        .windows(CODE.len())
        .rposition(|w| w == CODE.as_bytes())?;
    let code = std::str::from_utf8(&output[at + CODE.len()..]).ok()?;
    Some((&output[..at], code.trim().parse().ok()?))
}

/// A folder of this account's alone, removed with what is in it.
struct Folder(PathBuf);

impl Folder {
    fn new() -> io::Result<Folder> {
        let template = std::env::temp_dir().join("ai-dlp-XXXXXX");
        let mut template = CString::new(template.as_os_str().as_bytes())?.into_bytes_with_nul();
        // SAFETY: mkdtemp writes the name into the template, which ends with a NUL.
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        template.pop();
        Ok(Folder(OsStr::from_bytes(&template).into()))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn elevate(args: &[&OsStr], input: Option<&[u8]>) -> io::Result<ExitStatus> {
    let folder = Folder::new()?;
    let pipe = folder.0.join("input");
    let from = match input {
        None => Path::new("/dev/null"),
        Some(input) => {
            let name = CString::new(pipe.as_os_str().as_bytes())?;
            // SAFETY: the name ends with a NUL.
            if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let (input, to) = (input.to_vec(), pipe.clone());
            // Opening waits until the other end is opened.
            std::thread::spawn(move || {
                let opened = std::fs::OpenOptions::new().write(true).open(to);
                opened.and_then(|mut to| to.write_all(&input))
            });
            &pipe
        }
    };
    let mut cmd = Command::new("/usr/bin/osascript");
    for line in SCRIPT {
        cmd.arg("-e").arg(line);
    }
    cmd.arg(OsStr::from_bytes(&line(args, from)));
    let ran = cmd.stdin(Stdio::null()).output()?;
    if input.is_some() {
        // Nobody read it: the thread that waits for a reader is let go.
        let _ = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&pipe);
    }
    let Some((said, code)) = split(&ran.stdout) else {
        // The window was closed, or there is no one to ask.
        io::stderr().write_all(&ran.stderr)?;
        eprintln!("ai-dlp: Not authorized");
        return Ok(ExitStatus::from_raw(126 << 8));
    };
    io::stdout().write_all(said)?;
    Ok(ExitStatus::from_raw((code & 0xff) << 8))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The line, run by a shell as AppleScript's would: every argument arrives as it is, the
    /// input too, and the exit code comes back.
    #[test]
    fn the_line_of_shell() {
        let folder = Folder::new().unwrap();
        let input = folder.0.join("it's input");
        std::fs::write(&input, "value").unwrap();
        let odd = "a 'b' $(c) \\ \"d\"\n";
        let script = "printf '%s|' \"$@\"; cat; exit 7";
        let args = ["sh", "-c", script, "sh", odd, ""].map(OsStr::new);
        let line = line(&args, &input);
        let ran = Command::new("sh")
            .arg("-c")
            .arg(OsStr::from_bytes(&line))
            .output()
            .unwrap();
        let want = format!("{odd}||value");
        assert_eq!(split(&ran.stdout), Some((want.as_bytes(), 7)));
        assert_eq!(split(b"cut short"), None);
    }
}
