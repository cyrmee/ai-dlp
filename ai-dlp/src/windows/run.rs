//! Running programs on Windows: the functions of ../run.rs that the commands need.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

/// The most of each stream that is kept.
pub const CAPTURE_LIMIT: usize = 16 << 20;

/// No console window comes up for a program that a window started.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// What a program printed and how it ended.
pub struct Captured {
    /// None when it was killed at the timeout, or for printing too much.
    pub status: Option<ExitStatus>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
}

impl Captured {
    pub fn timed_out(&self) -> bool {
        self.status.is_none()
    }

    pub fn code(&self) -> Option<i32> {
        self.status.and_then(|s| s.code())
    }
}

pub fn which(name: &str, path: Option<OsString>) -> Option<PathBuf> {
    proxy::config::which(name, path)
}

pub fn which_on_path(name: &str) -> Option<PathBuf> {
    which(name, crate::env::var("PATH"))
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

/// At most `limit` bytes of `pipe`, and whether there was more (read, and dropped).
pub fn read_some(mut pipe: impl Read, limit: usize) -> (Vec<u8>, bool) {
    let mut data = Vec::new();
    let _ = pipe.by_ref().take(limit as u64).read_to_end(&mut data);
    let more = io::copy(&mut pipe, &mut io::sink()).unwrap_or(0) > 0;
    (data, more)
}

/// Runs `cmd` with `stdin` as its input (None: no input) and collects what it prints; it is
/// killed after `timeout`.
pub fn capture(cmd: &mut Command, stdin: Option<&[u8]>, timeout: Duration) -> io::Result<Captured> {
    let deadline = Instant::now() + timeout;
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(match stdin {
        Some(_) => Stdio::piped(),
        None => Stdio::null(),
    });
    let mut child = cmd.creation_flags(CREATE_NO_WINDOW).spawn()?;
    if let (Some(mut input), Some(data)) = (child.stdin.take(), stdin) {
        let data = data.to_vec();
        std::thread::spawn(move || input.write_all(&data));
    }
    let collect = |pipe: Option<Box<dyn Read + Send>>| {
        let (send, receive) = channel();
        std::thread::spawn(move || {
            let read = pipe.map(|pipe| read_some(pipe, CAPTURE_LIMIT));
            let _ = send.send(read.unwrap_or_default());
        });
        receive
    };
    let stdout = collect(child.stdout.take().map(|p| Box::new(p) as Box<_>));
    let stderr = collect(child.stderr.take().map(|p| Box::new(p) as Box<_>));
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // A program it started may still hold them open.
    let grace = Duration::from_secs(2);
    let (stdout, out_cut) = stdout.recv_timeout(grace).unwrap_or_default();
    let (stderr, err_cut) = stderr.recv_timeout(grace).unwrap_or_default();
    Ok(Captured {
        status,
        stdout,
        stderr,
        truncated: out_cut || err_cut,
    })
}
