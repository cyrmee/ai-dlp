//! One root helper at a time changes ai-dlp's files: [`lock`], held from the read of a file
//! to the write of what was made of it. [`super::write_atomic`] asks for it.
//!
//! The lock is `flock` on [`AdminPaths::lock`], in /run: only root can make a file there
//! (/run/lock is open to every user on Debian), and only root can open this one, so no
//! other user can hold it. The kernel lets go of it when the helper ends, however it ends,
//! and the programs a helper runs do not inherit it. The file itself stays.
//!
//! Take it once stdin has been read: a caller who is slow to write must not hold others up.

use super::AdminPaths;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// How long a helper waits for another to finish.
const WAIT: Duration = Duration::from_secs(10);

/// The lock, held until it is dropped.
#[derive(Debug)]
pub struct Lock(#[expect(dead_code, reason = "the open file is the lock")] File);

impl Lock {
    /// Takes the lock at `path`, waiting at most `wait`; None when another holds it still.
    pub fn at(path: &Path, wait: Duration) -> io::Result<Option<Lock>> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        let end = Instant::now() + wait;
        loop {
            // SAFETY: flock on a descriptor we own.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Some(Lock(file)));
            }
            let e = io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(libc::EWOULDBLOCK | libc::EINTR)) {
                return Err(e);
            }
            if Instant::now() >= end {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The helpers' lock, for a helper that goes on without it when it cannot be had.
pub fn try_lock() -> Option<Lock> {
    Lock::at(&AdminPaths::get().lock, WAIT).ok().flatten()
}

/// The helpers' lock; or one line on stderr, and the exit code.
pub fn lock() -> Result<Lock, i32> {
    let path = AdminPaths::get().lock;
    match Lock::at(&path, WAIT) {
        Ok(Some(lock)) => Ok(lock),
        Ok(None) => {
            eprintln!(
                "ai-dlp: another ai-dlp command is still changing the settings; nothing was \
                 written, try again"
            );
            Err(1)
        }
        Err(e) => Err(super::fail("cannot lock the settings", &e, &path)),
    }
}
