//! The engine's own threads: every scan runs on one of them, never on the calling Python
//! thread. Their stacks are `THREAD_STACK` (pyre needs about 1.3-1.7 KB of stack per nesting
//! level of a pattern in release builds, 4 KB in debug builds; a secondary thread's default
//! stack can be as small as 128 KB). A job runs inside `catch_unwind`: a panic becomes a
//! `ScanError` ("engine panic: <message>") and the thread lives on.
//!
//! This is a fixed pool: `Pool::new(threads)` starts that many threads, which wait for jobs
//! in arrival order. (The elastic pool, with admission by memory budget, comes later and
//! keeps `submit`'s signature.)

use std::any::Any;
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};

use crate::extract::ScanError;

/// Stack size of an engine thread.
pub const THREAD_STACK: usize = 16 << 20;

type Task = Box<dyn FnOnce() + Send + 'static>;

struct Queue {
    tasks: VecDeque<Task>,
    closed: bool,
}

struct Shared {
    queue: Mutex<Queue>,
    ready: Condvar,
}

/// A fixed set of engine threads.
pub struct Pool {
    shared: Arc<Shared>,
    threads: usize,
}

/// The text of a panic's payload.
pub fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

fn worker(shared: Arc<Shared>) {
    loop {
        let task = {
            let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(t) = q.tasks.pop_front() {
                    break t;
                }
                if q.closed {
                    return;
                }
                q = shared.ready.wait(q).unwrap_or_else(|e| e.into_inner());
            }
        };
        // A task never unwinds (submit wraps it), but a thread must outlive anything.
        let _ = catch_unwind(AssertUnwindSafe(task));
    }
}

impl Pool {
    /// Starts `threads` engine threads (at least one).
    pub fn new(threads: usize) -> Result<Pool, ScanError> {
        let threads = threads.max(1);
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue {
                tasks: VecDeque::new(),
                closed: false,
            }),
            ready: Condvar::new(),
        });
        for i in 0..threads {
            let s = shared.clone();
            std::thread::Builder::new()
                .name(format!("aidlp-scan-{i}"))
                .stack_size(THREAD_STACK)
                .spawn(move || worker(s))
                .map_err(|e| {
                    ScanError::refused(format!("could not start an engine thread: {e}"))
                })?;
        }
        Ok(Pool { shared, threads })
    }

    /// How many threads the pool has.
    pub fn threads(&self) -> usize {
        self.threads
    }

    /// Runs `job` on an engine thread and waits for it (the caller releases the GIL around
    /// this). A panic in the job is `ScanError("engine panic: <message>")`. `cost` and `small`
    /// are what the elastic pool admits a job by; this pool runs jobs in arrival order.
    pub fn submit<R: Send + 'static>(
        &self,
        _cost: usize,
        _small: bool,
        job: impl FnOnce() -> R + Send + 'static,
    ) -> Result<R, ScanError> {
        let (tx, rx) = mpsc::sync_channel::<Result<R, ScanError>>(1);
        let task: Task = Box::new(move || {
            let out = match catch_unwind(AssertUnwindSafe(job)) {
                Ok(r) => Ok(r),
                Err(p) => Err(ScanError::refused(format!(
                    "engine panic: {}",
                    panic_message(&*p)
                ))),
            };
            let _ = tx.send(out);
        });
        {
            let mut q = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.tasks.push_back(task);
        }
        self.shared.ready.notify_one();
        rx.recv()
            .unwrap_or_else(|_| Err(ScanError::refused("engine panic: an engine thread stopped")))
    }
}

impl Drop for Pool {
    /// The threads finish the jobs queued and exit.
    fn drop(&mut self) {
        self.shared
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed = true;
        self.shared.ready.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    #[test]
    fn runs_on_its_own_threads_with_big_stacks() {
        let pool = Pool::new(2).unwrap();
        let name = pool
            .submit(0, true, || {
                std::thread::current().name().map(str::to_string)
            })
            .unwrap();
        assert!(name.unwrap().starts_with("aidlp-scan-"));
        // 8 MB on the stack: only a big stack takes it.
        let n = pool
            .submit(0, true, || {
                let big = [1u8; 8 << 20];
                std::hint::black_box(&big)
                    .iter()
                    .map(|&b| b as usize)
                    .sum::<usize>()
            })
            .unwrap();
        assert_eq!(n, 8 << 20);
    }

    #[test]
    fn a_panic_is_an_error_and_the_thread_lives_on() {
        let pool = Pool::new(1).unwrap();
        let e = pool
            .submit(0, true, || -> u32 { panic!("boom {}", 7) })
            .unwrap_err();
        assert_eq!(e.message, "engine panic: boom 7");
        assert!(!e.is_raise());
        assert_eq!(pool.submit(0, true, || 5).unwrap(), 5);
    }

    #[test]
    fn at_most_threads_jobs_at_once() {
        let pool = Arc::new(Pool::new(3).unwrap());
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let t = Instant::now();
        let handles: Vec<_> = (0..9)
            .map(|_| {
                let (pool, running, peak) = (pool.clone(), running.clone(), peak.clone());
                std::thread::spawn(move || {
                    pool.submit(0, true, move || {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(100));
                        running.fetch_sub(1, Ordering::SeqCst);
                    })
                    .unwrap()
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(peak.load(Ordering::SeqCst), 3);
        assert!(t.elapsed() >= Duration::from_millis(300));
    }
}
