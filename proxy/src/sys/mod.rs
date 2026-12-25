//! What each system does in its own way: private files, random bytes, limits, the memory in use,
//! the stop. The same functions for each, so that nothing else asks which system it is on.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;
#[cfg(windows)]
pub use windows::{log_to, run_stop_jobs, system_folder};

/// What is done when the proxy is stopped.
pub(crate) type StopJob = Box<dyn FnOnce() + Send>;

/// How long a stop waits for them.
const STOP_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);

/// Runs `jobs`, each on a thread of its own, and waits [`STOP_WINDOW`] for them together.
fn run_jobs(jobs: Vec<(&'static str, StopJob)>) {
    let until = std::time::Instant::now() + STOP_WINDOW;
    let (done, wait) = std::sync::mpsc::channel();
    let mut started = 0;
    for (name, job) in jobs {
        let done = done.clone();
        let spawned = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                job();
                let _ = done.send(());
            });
        started += usize::from(spawned.is_ok());
    }
    for _ in 0..started {
        let left = until.saturating_duration_since(std::time::Instant::now());
        if wait.recv_timeout(left).is_err() {
            break;
        }
    }
}
