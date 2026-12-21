//! The programs a command runs.
//!
//! - [`which`]: a user command finds a program on PATH, as 0.6.0 does (`shutil.which`,
//!   `command -v`).
//! - [`system_tool`]: a root helper finds a system program only in the fixed folders
//!   ([`SYSTEM_DIRS`]), never through PATH.
//! - [`capture`]: runs a program and collects its output, killing it (and everything it
//!   started) at a timeout, as Python's `subprocess.run(..., timeout=)`.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Where a root helper looks for a system program, in this order.
pub const SYSTEM_DIRS: &[&str] = &["/usr/sbin", "/usr/bin", "/sbin", "/bin"];

/// `shutil.which(name)` with `path` as PATH (None: PATH is not set). The proxy's own
/// lookup, so the two cannot differ.
pub fn which(name: &str, path: Option<OsString>) -> Option<PathBuf> {
    proxy::config::which(name, path)
}

/// [`which`] with this process's PATH.
pub fn which_on_path(name: &str) -> Option<PathBuf> {
    which(name, std::env::var_os("PATH"))
}

/// The system program `name` in [`SYSTEM_DIRS`] (under the test root in a test harness
/// build, [`crate::paths::test_root`]): an executable file, never looked up on PATH.
pub fn system_tool(name: &str) -> Option<PathBuf> {
    system_tool_in(crate::paths::test_root().as_deref(), name)
}

/// [`system_tool`] with the fixed folders under `root`.
pub fn system_tool_in(root: Option<&Path>, name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    SYSTEM_DIRS
        .iter()
        .map(|dir| crate::paths::under(root, dir).join(name))
        .find(|file| {
            std::fs::metadata(file)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// What a program printed and how it ended.
#[derive(Debug)]
pub struct Captured {
    /// None when it was killed at the timeout.
    pub status: Option<ExitStatus>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Captured {
    /// Whether it was killed at the timeout.
    pub fn timed_out(&self) -> bool {
        self.status.is_none()
    }

    /// Its exit code; None when it timed out or was killed by a signal.
    pub fn code(&self) -> Option<i32> {
        self.status.and_then(|s| s.code())
    }
}

/// Runs `cmd` with `stdin` as its input (None: no input, stdin is /dev/null), collects its
/// stdout and stderr until both close, and waits for it, all within `timeout`, as Python's
/// `subprocess.run(..., capture_output=True, timeout=)`. The program runs in a process
/// group of its own; at the timeout the whole group is killed, so nothing it started is
/// left running or holding the pipes, and the result has no status. An error is a program
/// that could not be started.
pub fn capture(cmd: &mut Command, stdin: Option<&[u8]>, timeout: Duration) -> io::Result<Captured> {
    use std::os::unix::process::CommandExt;
    use std::sync::mpsc::{RecvTimeoutError, channel};
    enum Event {
        Exited(io::Result<ExitStatus>),
        Stdout(Vec<u8>),
        Stderr(Vec<u8>),
    }
    let deadline = Instant::now() + timeout;
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .process_group(0);
    let mut child = cmd.spawn()?;
    let pid = child.id() as libc::pid_t;
    let (tx, rx) = channel();
    if let (Some(mut input), Some(data)) = (child.stdin.take(), stdin) {
        let data = data.to_vec();
        // A program that does not read all of its input closes the pipe: not an error.
        std::thread::spawn(move || {
            let _ = input.write_all(&data);
        });
    }
    let read = |pipe: Option<Box<dyn Read + Send>>, wrap: fn(Vec<u8>) -> Event| {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            let _ = tx.send(wrap(buf));
        });
    };
    read(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
        Event::Stdout,
    );
    read(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
        Event::Stderr,
    );
    std::thread::spawn(move || {
        let _ = tx.send(Event::Exited(child.wait()));
    });
    let (mut status, mut stdout, mut stderr) = (None, None, None);
    let mut killed = false;
    while status.is_none() || stdout.is_none() || stderr.is_none() {
        let event = if killed {
            rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
        } else {
            rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        };
        match event {
            Ok(Event::Exited(s)) => status = Some(s?),
            Ok(Event::Stdout(b)) => stdout = Some(b),
            Ok(Event::Stderr(b)) => stderr = Some(b),
            Err(RecvTimeoutError::Timeout) => {
                // SAFETY: kill(2) on the program's group. Before the program is reaped
                // its id is its own; after, the group lives on in what it started (which
                // holds the pipes still open), and an id in use as a group's is not reused.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                killed = true;
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("lost a program's output"));
            }
        }
    }
    Ok(Captured {
        status: if killed { None } else { status },
        stdout: stdout.unwrap_or_default(),
        stderr: stderr.unwrap_or_default(),
    })
}

/// [`capture`] of `program args...`.
pub fn capture_args(
    program: impl AsRef<OsStr>,
    args: &[&OsStr],
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> io::Result<Captured> {
    capture(Command::new(program).args(args), stdin, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_tools_are_found_only_in_the_fixed_folders() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(system_tool_in(Some(root.path()), "systemctl"), None);
        let sbin = root.path().join("usr/sbin");
        let bin = root.path().join("bin");
        std::fs::create_dir_all(&sbin).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let make = |path: &Path, mode: u32| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(path, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        make(&bin.join("nft"), 0o755);
        make(&sbin.join("nft"), 0o644);
        // Not executable in /usr/sbin: the next folder's.
        assert_eq!(
            system_tool_in(Some(root.path()), "nft"),
            Some(bin.join("nft"))
        );
        make(&sbin.join("nft"), 0o755);
        assert_eq!(
            system_tool_in(Some(root.path()), "nft"),
            Some(sbin.join("nft"))
        );
        assert_eq!(system_tool_in(Some(root.path()), "../bin/nft"), None);
        assert_eq!(system_tool_in(Some(root.path()), ""), None);
    }

    #[test]
    fn capture_collects_output_and_input() {
        let got = capture(
            Command::new("/bin/sh").args(["-c", "cat; echo err >&2; exit 3"]),
            Some(b"in"),
            Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(got.code(), Some(3));
        assert_eq!(got.stdout, b"in");
        assert_eq!(got.stderr, b"err\n");
        assert!(!got.timed_out());
    }

    #[test]
    fn capture_kills_the_group_at_the_timeout() {
        let started = Instant::now();
        // The background sleep holds the pipes: it is killed with the group.
        let got = capture(
            Command::new("/bin/sh").args(["-c", "sleep 30 & echo started; sleep 30"]),
            None,
            Duration::from_millis(300),
        )
        .unwrap();
        assert!(got.timed_out());
        assert_eq!(got.stdout, b"started\n");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn capture_reports_a_program_that_cannot_start() {
        let err = capture(
            &mut Command::new("/nonexistent/program"),
            None,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
