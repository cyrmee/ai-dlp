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
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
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
    which(name, crate::env::var("PATH"))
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

/// Runs `cmd` with this process's stdin, stdout and stderr, and waits for its end; None when
/// it had not ended within `limit`, and was killed. Not for a program that asks for a
/// password: it has only `limit` for the answer.
pub fn status_within(cmd: &mut Command, limit: Duration) -> io::Result<Option<ExitStatus>> {
    let end = Instant::now() + limit;
    let mut child = cmd.spawn()?;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= end {
            child.kill()?;
            child.wait()?;
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The most of each stream [`capture`] keeps: the programs the commands capture print a
/// version, a few status lines or a page of journal. Past it the rest is read and dropped
/// (so the program is never blocked on a full pipe), and [`Captured::truncated`] is set.
pub const CAPTURE_LIMIT: usize = 16 << 20;

/// How long [`capture`] waits for the pipes once the program is dead (killed at the
/// timeout): a descendant that left its process group may hold them open for ever.
pub const PIPE_GRACE: Duration = Duration::from_millis(200);

/// What a program printed and how it ended.
#[derive(Debug)]
pub struct Captured {
    /// None when it was killed at the timeout.
    pub status: Option<ExitStatus>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Whether stdout or stderr passed [`CAPTURE_LIMIT`] (the rest was dropped).
    pub truncated: bool,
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

/// One stream's output, filled as it is read (so a stream still open at the end gives
/// what came so far).
#[derive(Default)]
struct Collected {
    bytes: Vec<u8>,
    truncated: bool,
}

/// Reads `pipe` to its end into `into`, keeping at most [`CAPTURE_LIMIT`] bytes; then
/// sends `done`.
fn collect(
    mut pipe: impl Read + Send + 'static,
    into: Arc<Mutex<Collected>>,
    done: Sender<Event>,
    event: Event,
) {
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 64 << 10];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let mut c = into.lock().unwrap_or_else(|e| e.into_inner());
                    let room = CAPTURE_LIMIT.saturating_sub(c.bytes.len());
                    c.bytes.extend_from_slice(&buf[..n.min(room)]);
                    c.truncated |= n > room;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = done.send(event);
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Event {
    Exited,
    Stdout,
    Stderr,
    /// The program cannot be waited for (`waitid` failed with this errno, not EINTR).
    Unwaitable(i32),
}

/// Waits, without reaping it, until the process `pid` has ended (`waitid` with
/// `WNOWAIT`): until it is reaped its id stays its own, so its process group can be
/// killed safely at any moment. An error (other than EINTR, which is retried) means the
/// program cannot be waited for: ECHILD when it was reaped elsewhere, as with SIGCHLD
/// ignored.
fn wait_unreaped(pid: libc::pid_t) -> io::Result<()> {
    loop {
        // SAFETY: waitid writes only into `info`, a zeroed siginfo_t of our own.
        let rc = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// The error of a program [`wait_unreaped`] could not wait for.
fn unwaitable(errno: i32) -> io::Error {
    io::Error::other(format!(
        "cannot wait for the program: {}",
        io::Error::from_raw_os_error(errno)
    ))
}

/// Runs `cmd` with `stdin` as its input (None: no input, stdin is /dev/null) and collects
/// its stdout and stderr, as Python's `subprocess.run(..., capture_output=True,
/// timeout=)`: the program must end, and both pipes close, within `timeout`.
///
/// - The program runs in a process group of its own. At the timeout the program and its
///   group are killed; [`capture`] waits for the program's end, then at most
///   [`PIPE_GRACE`] for the pipes (a descendant that left the group, a daemon, may hold
///   them for ever), and returns what was collected, with no status. So it returns
///   within about `timeout` + [`PIPE_GRACE`].
/// - At most [`CAPTURE_LIMIT`] bytes of each stream are kept.
/// - An error is a program that could not be started, or one that cannot be waited for
///   (`waitid` fails: reaped elsewhere). That error is returned at once, without waiting
///   for the program or killing it (its id may no longer be its own), so the call never
///   blocks past the deadline.
///
/// Never use it for a program that may read the terminal: in a process group of its own,
/// a read from the terminal stops it (SIGTTIN) until the timeout. Elevation (`sudo`,
/// `pkexec`, which may ask for a password) runs in the foreground group instead (Task 3's
/// `elevate`), never through `capture`.
pub fn capture(cmd: &mut Command, stdin: Option<&[u8]>, timeout: Duration) -> io::Result<Captured> {
    capture_with(cmd, stdin, timeout, wait_unreaped)
}

/// [`capture`] of a program run as a less trusted user, with no input: in a session of its
/// own (`setsid`; so also a group of its own, killed at the timeout), without this process's
/// terminal, into which it could otherwise push input (TIOCSTI).
pub fn capture_in_new_session(cmd: &mut Command, timeout: Duration) -> io::Result<Captured> {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure runs in the child between fork and exec and calls only setsid,
    // which is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| match libc::setsid() {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
    collect_output(cmd, None, timeout, wait_unreaped)
}

/// [`capture`], with `wait` in place of [`wait_unreaped`] (tests).
fn capture_with(
    cmd: &mut Command,
    stdin: Option<&[u8]>,
    timeout: Duration,
    wait: fn(libc::pid_t) -> io::Result<()>,
) -> io::Result<Captured> {
    use std::os::unix::process::CommandExt;
    collect_output(cmd.process_group(0), stdin, timeout, wait)
}

/// The rest of [`capture`]: `cmd` must put itself in a process group of its own.
fn collect_output(
    cmd: &mut Command,
    stdin: Option<&[u8]>,
    timeout: Duration,
    wait: fn(libc::pid_t) -> io::Result<()>,
) -> io::Result<Captured> {
    use std::sync::mpsc::{RecvTimeoutError, channel};
    let deadline = Instant::now() + timeout;
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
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
    let stdout = Arc::new(Mutex::new(Collected::default()));
    let stderr = Arc::new(Mutex::new(Collected::default()));
    let mut open = Vec::new();
    if let Some(pipe) = child.stdout.take() {
        collect(pipe, stdout.clone(), tx.clone(), Event::Stdout);
        open.push(Event::Stdout);
    }
    if let Some(pipe) = child.stderr.take() {
        collect(pipe, stderr.clone(), tx.clone(), Event::Stderr);
        open.push(Event::Stderr);
    }
    std::thread::spawn(move || {
        let event = match wait(pid) {
            Ok(()) => Event::Exited,
            Err(e) => Event::Unwaitable(e.raw_os_error().unwrap_or(libc::ECHILD)),
        };
        let _ = tx.send(event);
    });
    let mut exited = false;
    let mut timed_out = false;
    // Until the program has ended and both pipes are closed, or the deadline.
    while !(exited && open.is_empty()) {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Event::Exited) => exited = true,
            Ok(Event::Unwaitable(errno)) => return Err(unwaitable(errno)),
            Ok(stream) => open.retain(|e| *e != stream),
            Err(RecvTimeoutError::Timeout) => {
                timed_out = true;
                break;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    if timed_out {
        // SAFETY: kill(2) on the program and on its group. The program is not reaped yet
        // (only `child.wait()` below reaps it), so its id, and its group's, are still its
        // own: no other process can have them.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::kill(-pid, libc::SIGKILL);
        }
        // SIGKILL ends it: wait for that, then give the pipes a short grace.
        while !exited {
            match rx.recv() {
                Ok(Event::Exited) | Err(_) => exited = true,
                Ok(Event::Unwaitable(errno)) => return Err(unwaitable(errno)),
                Ok(stream) => open.retain(|e| *e != stream),
            }
        }
        let grace = Instant::now() + PIPE_GRACE;
        while !open.is_empty() {
            match rx.recv_timeout(grace.saturating_duration_since(Instant::now())) {
                Ok(stream) => open.retain(|e| *e != stream),
                Err(_) => break,
            }
        }
    }
    // Reaps it (it has ended, so this does not block). A reader still blocked on a pipe
    // a descendant holds is left to end on its own; what it read so far is taken now.
    let status = child.wait()?;
    let take = |c: &Arc<Mutex<Collected>>| {
        let mut c = c.lock().unwrap_or_else(|e| e.into_inner());
        (std::mem::take(&mut c.bytes), c.truncated)
    };
    let (stdout, out_cut) = take(&stdout);
    let (stderr, err_cut) = take(&stderr);
    Ok(Captured {
        status: (!timed_out).then_some(status),
        stdout,
        stderr,
        truncated: out_cut || err_cut,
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

    /// A descendant that left the process group (setsid) keeps the pipes open: the
    /// timeout still bounds the wait (timeout + the pipes' grace).
    #[test]
    fn capture_returns_at_the_timeout_when_a_daemon_holds_the_pipes() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("daemon.pid");
        let started = Instant::now();
        let got = capture(
            Command::new("/bin/sh")
                .args([
                    "-c",
                    "setsid sleep 30 & echo $! > \"$1\"; echo started; sleep 30",
                    "sh",
                ])
                .arg(&pidfile),
            None,
            Duration::from_millis(300),
        )
        .unwrap();
        let took = started.elapsed();
        // Stop the daemon this test started.
        let daemon: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // SAFETY: kill(2) on the sleep this test started (setsid execs it in place).
        unsafe {
            libc::kill(daemon, libc::SIGKILL);
        }
        assert!(got.timed_out());
        assert_eq!(got.stdout, b"started\n");
        assert!(
            took < Duration::from_millis(300) + Duration::from_millis(500),
            "took {took:?}"
        );
    }

    /// The program ended but a daemon it left holds the pipes: at the deadline it is a
    /// timeout (Python's `run` raises TimeoutExpired), with the output so far.
    #[test]
    fn capture_counts_open_pipes_against_the_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("daemon.pid");
        let started = Instant::now();
        let got = capture(
            Command::new("/bin/sh")
                .args(["-c", "setsid sleep 30 & echo $! > \"$1\"; echo done", "sh"])
                .arg(&pidfile),
            None,
            Duration::from_millis(300),
        )
        .unwrap();
        let took = started.elapsed();
        let daemon: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // SAFETY: as above.
        unsafe {
            libc::kill(daemon, libc::SIGKILL);
        }
        assert!(got.timed_out());
        assert_eq!(got.stdout, b"done\n");
        assert!(took < Duration::from_millis(800), "took {took:?}");
    }

    #[test]
    fn capture_keeps_at_most_the_limit() {
        let got = capture(
            Command::new("/bin/sh").args([
                "-c",
                &format!("head -c {} /dev/zero", CAPTURE_LIMIT + 100_000),
            ]),
            None,
            Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(got.code(), Some(0));
        assert_eq!(got.stdout.len(), CAPTURE_LIMIT);
        assert!(got.truncated);
    }

    /// A `waitid` that fails (here at once, as with SIGCHLD ignored, the program reaped
    /// elsewhere) is an error: `capture` never goes on to `child.wait()`, which would
    /// block until a program that closed its output has ended.
    #[test]
    fn capture_fails_at_once_when_the_program_cannot_be_waited_for() {
        use std::sync::atomic::{AtomicI32, Ordering};
        static PID: AtomicI32 = AtomicI32::new(0);
        fn fails(pid: libc::pid_t) -> io::Result<()> {
            PID.store(pid, Ordering::SeqCst);
            Err(io::Error::from_raw_os_error(libc::ECHILD))
        }
        let started = Instant::now();
        let got = capture_with(
            Command::new("/bin/sh").args(["-c", "exec >&- 2>&-; sleep 30"]),
            None,
            Duration::from_secs(60),
            fails,
        );
        let took = started.elapsed();
        // Stop and reap the program this test started.
        let pid = PID.load(Ordering::SeqCst);
        // SAFETY: kill(2) and waitpid(2) on this test's own child, not reaped yet.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        let err = got.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other, "{err}");
        assert!(
            err.to_string().starts_with("cannot wait for the program: "),
            "{err}"
        );
        assert!(took < Duration::from_secs(5), "took {took:?}");
    }

    #[test]
    fn wait_unreaped_reports_a_process_that_is_not_a_child() {
        let err = wait_unreaped(1).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ECHILD));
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
