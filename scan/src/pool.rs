//! The engine's own threads: every scan runs on one of them, never on the calling Python
//! thread. Their stacks are `THREAD_STACK` (pyre needs about 1.3-1.7 KB of stack per nesting
//! level of a pattern in release builds, 4 KB in debug builds; a secondary thread's default
//! stack can be as small as 128 KB). A job runs inside `catch_unwind`: a panic becomes a
//! `ScanError` ("engine panic: <message>") and the thread lives on.
//!
//! The pool is elastic, and its admission is bounded by a memory budget:
//!
//! - **Threads.** `MIN_THREADS` threads live from the start. Another is started only when a
//!   job is admitted and no thread is free, never beyond `max_threads`. A thread idle for
//!   `IDLE_EXIT` exits, down to `MIN_THREADS`. When `max_threads` is lowered, running jobs
//!   go on; the surplus threads exit as their jobs end (and idle ones at once).
//! - **Admission.** A job is admitted when fewer than `max_threads` jobs are admitted and
//!   either none is, or the costs of the admitted jobs plus its own fit in the budget; for
//!   a large job, in the budget less `SMALL_RESERVE`, which large jobs leave to small ones.
//!   A job costing more than the whole budget thus runs alone, once nothing else runs.
//!   Nothing is ever refused, and a caller waits for as long as it takes, with no deadline.
//! - **Order.** Small jobs keep their arrival order among themselves, as large ones do. The
//!   next job admitted is the oldest small one if it fits and the oldest large one arrived
//!   before it is not owed its turn (below), so a free thread or free budget goes to a small
//!   job ahead of waiting large ones, whichever of the two is what large jobs wait for.
//!   Otherwise it is the oldest job, if it fits; if not, admission stops.
//! - **No starvation.** Only the oldest waiting large job keeps a clock: it starts when a
//!   small job first passes it. Once it is more than `PASS_LIMIT` (1 s) old, the large job
//!   is owed its turn, and no small job passes it until it has started (the jobs admitted
//!   drain, and it fits, or runs alone). The next large job then becomes the oldest, with
//!   no clock yet. A small job thus waits for at most one large job's turn.
//!   Except while the large jobs admitted alone keep it out: their costs plus its own are
//!   over the budget (and some are admitted). Then small jobs are not what it waits for,
//!   and they still pass it, as long as they leave a thread for it. (Otherwise, with 20
//!   conversations of 8 MB at once, every small request waited for a large scan to end,
//!   tens of seconds.) Once a large job ends and it would fit but for the small jobs, they
//!   stop passing it, and it starts as soon as those admitted have drained.
//! - **Spawn failure.** If a thread cannot be started, the admitted job waits for one of the
//!   threads the pool has. A pool with no thread at all refuses the job with
//!   `ScanError("could not start an engine thread: <reason>")`.
//!
//! All of it is one `Mutex` over the pool's state and one `Condvar` the idle threads wait
//! on (with a timeout, for the idle exit). Admission runs, under the lock, whenever the
//! state changes: a job submitted, a job ended, `configure`. Admitted jobs go to a ready
//! queue that idle threads take from; a caller waits on its own channel for its result.

use std::any::Any;
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::extract::ScanError;

/// Threads that stay alive when idle.
pub const MIN_THREADS: usize = 1;
/// The most threads `scan-workers = auto` gives (the caller caps the CPU count with it).
pub const MAX_THREADS_CAP: usize = 16;
/// A thread idle this long exits (down to `MIN_THREADS`).
pub const IDLE_EXIT: Duration = Duration::from_secs(60);
/// Stack size of an engine thread.
pub const THREAD_STACK: usize = 16 << 20;
/// How long small jobs may go on overtaking a large job, from the first time one passed it.
pub const PASS_LIMIT: Duration = Duration::from_secs(1);
/// The part of the budget large jobs leave to small ones: what 8 small jobs cost at most.
/// Large jobs that fill the budget (6 conversations of 8 MB in 256 MiB) otherwise leave no
/// room for a 1 MiB small one, which then waits for a large scan to end.
pub const SMALL_RESERVE: usize = 8 * (crate::COST_FACTOR * crate::SMALL_BODY + crate::COST_BASE);

type Task = Box<dyn FnOnce() + Send + 'static>;

/// A job waiting for admission.
struct Waiting {
    cost: usize,
    small: bool,
    /// When a small job first passed this one (kept for the oldest large job only).
    overtaken_at: Option<Instant>,
    task: Task,
}

struct State {
    max_threads: usize,
    budget: usize,
    idle_exit: Duration,
    /// Threads alive: each is idle or running a job.
    threads: usize,
    threads_peak: usize,
    idle: usize,
    running: usize,
    /// The costs of the jobs admitted (ready or running).
    in_flight: usize,
    /// The large jobs admitted, and their costs.
    large_admitted: usize,
    large_in_flight: usize,
    waiting: VecDeque<Waiting>,
    /// Admitted jobs, with their cost and size, for an idle thread to take.
    ready: VecDeque<(Charge, Task)>,
    spawned: usize,
    spawn_error: Option<String>,
    closed: bool,
    /// Tests: how many more threads may be started (None: no limit).
    #[cfg(test)]
    spawns_left: Option<usize>,
}

impl State {
    fn admitted(&self) -> usize {
        self.running + self.ready.len()
    }

    /// Too many threads for `max_threads` (never below `MIN_THREADS`).
    fn surplus(&self) -> bool {
        self.threads > self.max_threads.max(MIN_THREADS)
    }
}

struct Shared {
    state: Mutex<State>,
    /// Idle threads wait on it: a job ready, the pool closed, the limits changed.
    work: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The engine's threads.
pub struct Pool {
    shared: Arc<Shared>,
}

/// A snapshot of the pool. `busy` counts the jobs admitted, `queued` those waiting for
/// admission, `in_flight_bytes` the costs of the admitted ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolStats {
    pub threads: usize,
    pub threads_peak: usize,
    pub busy: usize,
    pub queued: usize,
    pub in_flight_bytes: usize,
    pub budget: usize,
    pub max_threads: usize,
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

/// Starts a thread, counted idle until it takes a job.
fn spawn(st: &mut State, shared: &Arc<Shared>) -> Result<(), String> {
    #[cfg(test)]
    if let Some(n) = st.spawns_left.as_mut() {
        if *n == 0 {
            return Err("no more threads (test)".to_string());
        }
        *n -= 1;
    }
    let s = shared.clone();
    std::thread::Builder::new()
        .name(format!("aidlp-scan-{}", st.spawned))
        .stack_size(THREAD_STACK)
        .spawn(move || worker(s))
        .map_err(|e| e.to_string())?;
    st.spawned += 1;
    st.threads += 1;
    st.idle += 1;
    st.threads_peak = st.threads_peak.max(st.threads);
    Ok(())
}

/// What an admitted job holds until it ends.
#[derive(Clone, Copy)]
struct Charge {
    cost: usize,
    small: bool,
}

impl State {
    fn charge(&mut self, c: Charge) {
        if !c.small {
            self.large_admitted += 1;
            self.large_in_flight += c.cost;
        }
    }

    fn release(&mut self, c: Charge) {
        self.in_flight -= c.cost;
        if !c.small {
            self.large_admitted -= 1;
            self.large_in_flight -= c.cost;
        }
    }

    /// The waiting large job at `l` would not fit even with no small job admitted, and a
    /// small job admitted now leaves a thread for it.
    fn kept_out_by_large(&self, l: usize) -> bool {
        self.large_admitted > 0
            && self.large_in_flight.saturating_add(self.waiting[l].cost) > self.limit(false)
            && self.admitted() + 1 < self.max_threads
    }

    /// What the admitted jobs may cost in all once a job of this size is admitted: the
    /// budget, less `SMALL_RESERVE` for a large one.
    fn limit(&self, small: bool) -> usize {
        if small {
            self.budget
        } else {
            self.budget.saturating_sub(SMALL_RESERVE)
        }
    }
}

/// `in_flight` with the job at `i` admitted, if it may be: nothing admitted, or it fits
/// (a large job within the budget less `SMALL_RESERVE`).
fn fits(st: &State, i: usize) -> Option<usize> {
    let w = &st.waiting[i];
    st.in_flight
        .checked_add(w.cost)
        .filter(|&total| st.admitted() == 0 || total <= st.limit(w.small))
}

/// Moves the waiting jobs that may start to the ready queue (see the module's doc).
fn admit(st: &mut State) {
    let now = Instant::now();
    while st.admitted() < st.max_threads {
        let small = st.waiting.iter().position(|w| w.small);
        let large = st.waiting.iter().position(|w| !w.small);
        let (i, total) = match (small, large) {
            (None, None) => return,
            // a large job is the oldest: a small one that fits passes it, unless it is owed
            // (and not kept out by the large jobs admitted)
            (Some(s), Some(l)) if l < s => {
                let owed = st.waiting[l]
                    .overtaken_at
                    .is_some_and(|t| now.duration_since(t) > PASS_LIMIT);
                let may_pass = !owed || st.kept_out_by_large(l);
                match fits(st, s).filter(|_| may_pass) {
                    Some(total) => {
                        st.waiting[l].overtaken_at.get_or_insert(now);
                        (s, total)
                    }
                    None => match fits(st, l) {
                        Some(total) => (l, total),
                        None => return,
                    },
                }
            }
            // otherwise the oldest job, if it fits
            (Some(i), _) | (None, Some(i)) => match fits(st, i) {
                Some(total) => (i, total),
                None => return,
            },
        };
        let w = st.waiting.remove(i).expect("index in range");
        st.in_flight = total;
        let charge = Charge {
            cost: w.cost,
            small: w.small,
        };
        st.charge(charge);
        st.ready.push_back((charge, w.task));
    }
}

/// Admission, then threads for the admitted jobs. Called under the lock whenever the state
/// changes.
fn dispatch(st: &mut State, shared: &Arc<Shared>) {
    loop {
        admit(st);
        while st.ready.len() > st.idle && st.threads < st.max_threads {
            if let Err(e) = spawn(st, shared) {
                st.spawn_error = Some(e);
                break;
            }
        }
        if st.threads == 0 && !st.ready.is_empty() {
            // No thread to run them: dropping a job drops its result channel, and its caller
            // gets the spawn error. The jobs waiting behind are admitted, and refused, in turn.
            while let Some((charge, task)) = st.ready.pop_front() {
                st.release(charge);
                drop(task);
            }
            continue;
        }
        break;
    }
    if !st.ready.is_empty() {
        shared.work.notify_all();
    }
}

fn worker(shared: Arc<Shared>) {
    let mut st = shared.lock();
    loop {
        let idle_since = Instant::now();
        let (charge, task) = loop {
            if let Some(job) = st.ready.pop_front() {
                break job;
            }
            let now = Instant::now();
            // None: past what an Instant holds, never
            let left = idle_since
                .checked_add(st.idle_exit)
                .map(|t| t.saturating_duration_since(now))
                .filter(|_| st.threads > MIN_THREADS);
            if st.closed || st.surplus() || left == Some(Duration::ZERO) {
                st.idle -= 1;
                st.threads -= 1;
                return;
            }
            st = match left {
                Some(left) => {
                    shared
                        .work
                        .wait_timeout(st, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => shared.work.wait(st).unwrap_or_else(PoisonError::into_inner),
            };
        };
        st.idle -= 1;
        st.running += 1;
        drop(st);
        // A task never unwinds (submit wraps it), but a thread must outlive anything.
        let _ = catch_unwind(AssertUnwindSafe(task));
        st = shared.lock();
        st.running -= 1;
        st.release(charge);
        st.idle += 1;
        // the jobs this one held back; a surplus thread exits on its way back to idle
        dispatch(&mut st, &shared);
    }
}

impl Pool {
    /// A pool that admits jobs by `budget` (bytes) on at most `max_threads` threads (0 counts
    /// as 1), with `MIN_THREADS` started. If they cannot all start, those started exit.
    pub fn new(max_threads: usize, budget: usize) -> Result<Pool, ScanError> {
        let pool = Pool::bare(max_threads, budget);
        pool.start(MIN_THREADS)?;
        Ok(pool)
    }

    /// The pool without its threads.
    fn bare(max_threads: usize, budget: usize) -> Pool {
        Pool {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    max_threads: max_threads.max(1),
                    budget,
                    idle_exit: IDLE_EXIT,
                    threads: 0,
                    threads_peak: 0,
                    idle: 0,
                    running: 0,
                    in_flight: 0,
                    large_admitted: 0,
                    large_in_flight: 0,
                    waiting: VecDeque::new(),
                    ready: VecDeque::new(),
                    spawned: 0,
                    spawn_error: None,
                    closed: false,
                    #[cfg(test)]
                    spawns_left: None,
                }),
                work: Condvar::new(),
            }),
        }
    }

    /// Starts `n` threads. On an error, the pool's drop makes those started exit.
    fn start(&self, n: usize) -> Result<(), ScanError> {
        let mut st = self.shared.lock();
        for _ in 0..n {
            spawn(&mut st, &self.shared).map_err(|e| {
                ScanError::refused(format!("could not start an engine thread: {e}"))
            })?;
        }
        Ok(())
    }

    /// Idle threads exit after `idle_exit` instead of `IDLE_EXIT` (for tests).
    pub fn with_idle_exit(self, idle_exit: Duration) -> Pool {
        self.shared.lock().idle_exit = idle_exit;
        self.shared.work.notify_all();
        self
    }

    /// New limits, applied from the next admission on (which this runs). Running jobs are
    /// never stopped; surplus threads exit when idle.
    pub fn configure(&self, max_threads: usize, budget: usize) {
        let mut st = self.shared.lock();
        st.max_threads = max_threads.max(1);
        st.budget = budget;
        dispatch(&mut st, &self.shared);
        self.shared.work.notify_all();
    }

    pub fn stats(&self) -> PoolStats {
        let st = self.shared.lock();
        PoolStats {
            threads: st.threads,
            threads_peak: st.threads_peak,
            busy: st.admitted(),
            queued: st.waiting.len(),
            in_flight_bytes: st.in_flight,
            budget: st.budget,
            max_threads: st.max_threads,
        }
    }

    #[cfg(test)]
    fn lock(&self) -> MutexGuard<'_, State> {
        self.shared.lock()
    }

    /// Runs `job` on an engine thread once admitted (see the module's doc), and waits for it
    /// with no deadline (the caller releases the GIL around this). `cost` is the job's
    /// estimated memory in bytes; a `small` job may pass waiting larger ones. A panic in the
    /// job is `ScanError("engine panic: <message>")`.
    pub fn submit<R: Send + 'static>(
        &self,
        cost: usize,
        small: bool,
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
            let mut st = self.shared.lock();
            st.waiting.push_back(Waiting {
                cost,
                small,
                overtaken_at: None,
                task,
            });
            dispatch(&mut st, &self.shared);
        }
        rx.recv().unwrap_or_else(|_| {
            // dropped unrun: the pool had no thread and could start none
            let reason = self.shared.lock().spawn_error.clone();
            Err(ScanError::refused(format!(
                "could not start an engine thread: {}",
                reason.as_deref().unwrap_or("no thread")
            )))
        })
    }
}

impl Drop for Pool {
    /// The idle threads exit (no job can be running or waiting: `submit` borrows the pool).
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.work.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Weak;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    const MIB: usize = 1 << 20;
    const GIB: usize = 1 << 30;

    /// When a job ran: its id, start and end.
    #[derive(Clone, Copy, Debug)]
    struct Span {
        id: usize,
        start: Instant,
        end: Instant,
    }

    type Log = Arc<Mutex<Vec<Span>>>;

    fn log() -> Log {
        Arc::new(Mutex::new(Vec::new()))
    }

    fn spans(log: &Log) -> Vec<Span> {
        let mut v = log.lock().unwrap().clone();
        v.sort_by_key(|s| s.id);
        v
    }

    fn span(log: &Log, id: usize) -> Span {
        spans(log).into_iter().find(|s| s.id == id).unwrap()
    }

    /// A job that records when it ran and sleeps `ms` in between.
    fn job(log: &Log, id: usize, ms: u64) -> impl FnOnce() + Send + 'static {
        let log = log.clone();
        move || {
            let start = Instant::now();
            std::thread::sleep(Duration::from_millis(ms));
            let end = Instant::now();
            log.lock().unwrap().push(Span { id, start, end });
        }
    }

    /// Submits the job from its own thread.
    fn submit(
        pool: &Arc<Pool>,
        log: &Log,
        id: usize,
        cost: usize,
        small: bool,
        ms: u64,
    ) -> JoinHandle<Result<(), ScanError>> {
        let (pool, j) = (pool.clone(), job(log, id, ms));
        std::thread::spawn(move || pool.submit(cost, small, j))
    }

    fn join_all(handles: Vec<JoinHandle<Result<(), ScanError>>>) {
        for h in handles {
            h.join().unwrap().unwrap();
        }
    }

    /// The most jobs that ran at the same time.
    fn max_overlap(spans: &[Span]) -> usize {
        spans
            .iter()
            .map(|a| {
                spans
                    .iter()
                    .filter(|b| b.start <= a.start && a.start < b.end)
                    .count()
            })
            .max()
            .unwrap_or(0)
    }

    /// Waits (test only: the pool itself never polls) until `cond` holds, at most 10 s.
    fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn grow(pool: &Arc<Pool>) -> Vec<Span> {
        let log = log();
        join_all(
            (0..10)
                .map(|i| submit(pool, &log, i, 0, false, 200))
                .collect(),
        );
        spans(&log)
    }

    #[test]
    fn starts_with_min_threads() {
        let pool = Pool::new(4, GIB).unwrap();
        let s = pool.stats();
        assert_eq!(
            s,
            PoolStats {
                threads: MIN_THREADS,
                threads_peak: MIN_THREADS,
                busy: 0,
                queued: 0,
                in_flight_bytes: 0,
                budget: GIB,
                max_threads: 4,
            }
        );
    }

    #[test]
    fn grows_to_max_under_load() {
        let pool = Arc::new(Pool::new(4, GIB).unwrap());
        let spans = grow(&pool);
        assert_eq!(spans.len(), 10);
        assert_eq!(pool.stats().threads_peak, 4);
        assert!(max_overlap(&spans) <= 4, "{}", max_overlap(&spans));
        // the thread releases the cost just after the caller has its result
        wait_until("the cost to be released", || {
            pool.stats().in_flight_bytes == 0
        });
    }

    #[test]
    fn shrinks_when_idle() {
        let pool = Arc::new(
            Pool::new(4, GIB)
                .unwrap()
                .with_idle_exit(Duration::from_millis(200)),
        );
        grow(&pool);
        assert_eq!(pool.stats().threads_peak, 4);
        std::thread::sleep(Duration::from_secs(1));
        wait_until("idle threads to exit", || {
            pool.stats().threads == MIN_THREADS
        });
        // and it grows again
        let spans = grow(&pool);
        assert_eq!(spans.len(), 10);
    }

    #[test]
    fn a_huge_idle_exit_never_expires() {
        let pool = Arc::new(Pool::new(4, GIB).unwrap().with_idle_exit(Duration::MAX));
        grow(&pool);
        let s = pool.stats();
        assert_eq!((s.threads, s.threads_peak), (4, 4));
        // no thread died holding the lock (a panic outside a job), and the threads still work
        assert!(!pool.shared.state.is_poisoned());
        let (tx, rx) = mpsc::channel();
        let p = pool.clone();
        std::thread::spawn(move || tx.send(p.submit(0, true, || 3)));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap(),
            3
        );
    }

    #[test]
    fn budget_limits_in_flight() {
        let pool = Arc::new(Pool::new(8, 100 * MIB).unwrap());
        let log = log();
        join_all(
            (0..6)
                .map(|i| submit(&pool, &log, i, 40 * MIB, false, 100))
                .collect(),
        );
        let spans = spans(&log);
        assert_eq!(spans.len(), 6);
        assert!(max_overlap(&spans) <= 2, "{}", max_overlap(&spans));
        assert!(pool.stats().threads_peak <= 2);
        // the thread releases the cost just after the caller has its result
        wait_until("the cost to be released", || {
            pool.stats().in_flight_bytes == 0
        });
    }

    #[test]
    fn oversized_job_runs_alone() {
        let pool = Arc::new(Pool::new(4, 10 * MIB).unwrap());
        let log = log();
        let (tx, rx) = mpsc::channel();
        let big = {
            let (pool, j) = (pool.clone(), job(&log, 0, 300));
            std::thread::spawn(move || {
                pool.submit(50 * MIB, false, move || {
                    tx.send(()).unwrap();
                    j()
                })
            })
        };
        rx.recv().unwrap();
        let s = pool.stats();
        assert_eq!((s.busy, s.in_flight_bytes), (1, 50 * MIB));
        let small = submit(&pool, &log, 1, MIB, true, 10);
        join_all(vec![big, small]);
        let (a, b) = (span(&log, 0), span(&log, 1));
        assert!(
            b.start >= a.end,
            "the 1 MiB job ran during the oversized one"
        );
    }

    #[test]
    fn small_jobs_pass_waiting_big() {
        let pool = Arc::new(Pool::new(4, 100 * MIB).unwrap());
        let log = log();
        let a = submit(&pool, &log, 0, 80 * MIB, false, 500);
        wait_until("A to start", || pool.stats().busy == 1);
        let b = submit(&pool, &log, 1, 80 * MIB, false, 10);
        wait_until("B to wait", || pool.stats().queued == 1);
        let c = submit(&pool, &log, 2, MIB, true, 10);
        join_all(vec![a, b, c]);
        let (a, b, c) = (span(&log, 0), span(&log, 1), span(&log, 2));
        assert!(c.end <= b.start, "C did not pass B");
        assert!(b.start >= a.end, "B ran during A");
    }

    #[test]
    fn small_job_takes_the_next_free_thread() {
        // The thread limit binds, not the budget: when a thread frees up, the small job
        // takes it ahead of the large jobs queued before it.
        let pool = Arc::new(Pool::new(2, GIB).unwrap());
        let log = log();
        let mut handles: Vec<_> = (0..2)
            .map(|i| submit(&pool, &log, i, 80 * MIB, false, 300))
            .collect();
        wait_until("2 jobs to run", || pool.stats().busy == 2);
        for i in 2..6 {
            handles.push(submit(&pool, &log, i, 80 * MIB, false, 300));
        }
        wait_until("4 jobs to wait", || pool.stats().queued == 4);
        handles.push(submit(&pool, &log, 9, MIB, true, 10));
        wait_until("the small job to wait", || pool.stats().queued == 5);
        join_all(handles);
        let spans = spans(&log);
        let small = span(&log, 9);
        let first_free = spans[..2].iter().map(|s| s.end).min().unwrap();
        assert!(small.start >= first_free);
        for queued in &spans[2..6] {
            assert!(
                small.start < queued.end,
                "the small job waited for queued large job {}",
                queued.id
            );
        }
    }

    #[test]
    fn small_jobs_wait_for_one_large_turn_at_most() {
        // 4 large jobs queued behind a steady stream of small ones: each large job gets its
        // turn, and no small job waits through the turns of two large ones.
        let pool = Arc::new(Pool::new(4, 100 * MIB).unwrap());
        let log = log();
        let larges_done = Arc::new(AtomicUsize::new(0));
        let stop_at = Instant::now() + Duration::from_secs(30);
        let waits = Arc::new(Mutex::new(Vec::new())); // (submitted, id) of each small job
        let streams: Vec<_> = (0..3)
            .map(|k| {
                let (pool, log, done, waits) = (
                    pool.clone(),
                    log.clone(),
                    larges_done.clone(),
                    waits.clone(),
                );
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(40 * k));
                    let mut n = 0;
                    while done.load(Ordering::SeqCst) < 4 && Instant::now() < stop_at {
                        let id = 1000 + 1000 * k as usize + n;
                        waits.lock().unwrap().push((Instant::now(), id));
                        pool.submit(30 * MIB, true, job(&log, id, 120)).unwrap();
                        n += 1;
                    }
                })
            })
            .collect();
        wait_until("the small jobs to run", || pool.stats().busy >= 2);
        let larges: Vec<_> = (0..4)
            .map(|i| {
                let (pool, j, done) = (pool.clone(), job(&log, i, 200), larges_done.clone());
                std::thread::spawn(move || {
                    let r = pool.submit(80 * MIB, false, j);
                    done.fetch_add(1, Ordering::SeqCst);
                    r
                })
            })
            .collect();
        join_all(larges);
        for s in streams {
            s.join().unwrap();
        }
        let spans = spans(&log);
        let large_starts: Vec<Instant> =
            spans.iter().filter(|s| s.id < 4).map(|s| s.start).collect();
        assert_eq!(large_starts.len(), 4);
        assert!(
            large_starts.iter().all(|&t| t < stop_at),
            "a large job starved"
        );
        let waits = waits.lock().unwrap().clone();
        let mut passes = 0;
        for (submitted, id) in waits {
            let Some(small) = spans.iter().find(|s| s.id == id) else {
                continue;
            };
            let turns = large_starts
                .iter()
                .filter(|&&t| submitted < t && t < small.start)
                .count();
            assert!(
                turns <= 1,
                "small job {id} waited through {turns} large turns"
            );
            passes += (turns == 0 && large_starts.iter().any(|&t| t > small.start)) as usize;
        }
        assert!(passes > 0, "no small job passed a large one");
    }

    #[test]
    fn a_cost_near_usize_max_never_overflows() {
        let pool = Arc::new(Pool::new(4, usize::MAX).unwrap());
        let log = log();
        let (tx, rx) = mpsc::channel();
        let big = {
            let (pool, j) = (pool.clone(), job(&log, 0, 200));
            std::thread::spawn(move || {
                pool.submit(usize::MAX, false, move || {
                    tx.send(()).unwrap();
                    j()
                })
            })
        };
        rx.recv().unwrap();
        let one = submit(&pool, &log, 1, 1, true, 10);
        join_all(vec![big, one]);
        assert!(span(&log, 1).start >= span(&log, 0).end);
        wait_until("the cost to be released", || {
            pool.stats().in_flight_bytes == 0
        });
    }

    #[test]
    fn random_load_keeps_the_limits() {
        // 8 callers, 150 jobs each: random costs (some above the budget), small or not,
        // 0-3 ms, 2% panics; max_threads changed at random. Every job ends, the admitted
        // costs never exceed the budget unless one job runs, and nothing is left behind.
        let budget = 64 * MIB;
        let pool = Arc::new(Pool::new(4, budget).unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let sampler = {
            let (pool, stop) = (pool.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut seed = 99u64;
                while !stop.load(Ordering::SeqCst) {
                    let s = pool.stats();
                    assert!(s.in_flight_bytes <= budget || s.busy == 1, "{s:?}");
                    seed = seed
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    if seed >> 60 == 0 {
                        pool.configure(1 + (seed >> 33) as usize % 8, budget);
                    }
                    std::thread::sleep(Duration::from_micros(300));
                }
            })
        };
        let callers: Vec<_> = (0..8u64)
            .map(|k| {
                let pool = pool.clone();
                std::thread::spawn(move || {
                    let mut seed = k + 1;
                    let mut next = move || {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        seed
                    };
                    for _ in 0..150 {
                        let r = next();
                        let cost = match r % 10 {
                            0 => 100 * MIB,
                            1..=3 => (r >> 8) as usize % (40 * MIB),
                            _ => (r >> 8) as usize % (2 * MIB),
                        };
                        let small = r % 3 == 0;
                        let ms = (r >> 40) % 4;
                        let panics = r % 50 == 7;
                        let out = pool.submit(cost, small, move || {
                            std::thread::sleep(Duration::from_millis(ms));
                            if panics {
                                panic!("random panic");
                            }
                            1
                        });
                        assert_eq!(out.is_err(), panics);
                    }
                })
            })
            .collect();
        for c in callers {
            c.join().unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        sampler.join().unwrap();
        wait_until("the pool to drain", || {
            let s = pool.stats();
            (s.busy, s.queued, s.in_flight_bytes) == (0, 0, 0)
        });
        assert!(!pool.shared.state.is_poisoned());
    }

    #[test]
    fn big_jobs_keep_order() {
        let pool = Arc::new(Pool::new(4, 100 * MIB).unwrap());
        let log = log();
        let mut handles = Vec::new();
        for i in 0..5 {
            handles.push(submit(&pool, &log, i, 80 * MIB, false, 80));
            // each one in the queue before the next is submitted
            wait_until("the job to arrive", || {
                let s = pool.stats();
                s.busy + s.queued + log.lock().unwrap().len() > i
            });
            std::thread::sleep(Duration::from_millis(10));
        }
        join_all(handles);
        let spans = spans(&log);
        assert_eq!(spans.len(), 5);
        for w in spans.windows(2) {
            assert!(
                w[0].end <= w[1].start,
                "{} and {} out of order or overlapping",
                w[0].id,
                w[1].id
            );
        }
    }

    #[test]
    fn configure_applies_live() {
        let pool = Arc::new(Pool::new(1, GIB).unwrap());
        let log = log();
        let mut handles = vec![submit(&pool, &log, 0, MIB, false, 300)];
        wait_until("the first job to start", || pool.stats().busy == 1);
        for i in 1..4 {
            handles.push(submit(&pool, &log, i, MIB, false, 300));
        }
        wait_until("3 jobs to wait", || pool.stats().queued == 3);
        pool.configure(4, GIB);
        assert_eq!(pool.stats().max_threads, 4);
        join_all(handles);
        let rest = &spans(&log)[1..];
        let first_end = rest.iter().map(|s| s.end).min().unwrap();
        assert!(
            rest.iter().all(|s| s.start < first_end),
            "the queued jobs did not overlap"
        );
        assert_eq!(pool.stats().threads_peak, 4);
    }

    #[test]
    fn lowering_max_lets_running_jobs_finish() {
        let pool = Arc::new(Pool::new(4, GIB).unwrap());
        let log = log();
        let handles: Vec<_> = (0..4)
            .map(|i| submit(&pool, &log, i, MIB, false, 200))
            .collect();
        wait_until("4 jobs to run", || pool.stats().busy == 4);
        pool.configure(1, GIB);
        join_all(handles);
        assert_eq!(spans(&log).len(), 4);
        // the surplus threads exit when their jobs end, not after IDLE_EXIT
        wait_until("surplus threads to exit", || pool.stats().threads == 1);
        let more: Vec<_> = (4..7)
            .map(|i| submit(&pool, &log, i, MIB, false, 50))
            .collect();
        join_all(more);
        assert_eq!(max_overlap(&spans(&log)[4..]), 1);
        assert_eq!(pool.stats().threads, 1);
    }

    #[test]
    fn panic_frees_its_budget() {
        let pool = Pool::new(4, 100 * MIB).unwrap();
        let e = pool
            .submit(90 * MIB, false, || -> u32 { panic!("boom {}", 7) })
            .unwrap_err();
        assert_eq!(e.message, "engine panic: boom 7");
        assert!(!e.is_raise());
        // the thread releases the cost just after the caller has its result
        wait_until("the cost to be released", || {
            pool.stats().in_flight_bytes == 0
        });
        assert_eq!(pool.submit(90 * MIB, false, || 5).unwrap(), 5);
    }

    #[test]
    fn small_jobs_pass_a_large_one_the_large_ones_keep_out() {
        // Two large jobs run for 3 s and a third waits for budget (3 x 40 of 100 MiB): it is
        // owed its turn after PASS_LIMIT, but small jobs are not what keeps it out, so they
        // go on passing it; it starts as soon as a large one ends.
        let pool = Arc::new(Pool::new(4, 100 * MIB).unwrap());
        let log = log();
        let mut larges: Vec<_> = (0..2)
            .map(|i| submit(&pool, &log, i, 40 * MIB, false, 3000))
            .collect();
        wait_until("2 large jobs to run", || pool.stats().busy == 2);
        larges.push(submit(&pool, &log, 2, 40 * MIB, false, 10));
        wait_until("the third to wait", || pool.stats().queued == 1);
        let mut waits = Vec::new();
        for n in 0..120 {
            let t = Instant::now();
            pool.submit(MIB, true, job(&log, 1000 + n, 5)).unwrap();
            waits.push(t.elapsed());
            std::thread::sleep(Duration::from_millis(15));
        }
        join_all(larges);
        let worst = waits.iter().max().unwrap();
        assert!(
            *worst < Duration::from_millis(500),
            "a small job waited {worst:?}"
        );
        let first_end = span(&log, 0).end.min(span(&log, 1).end);
        let third = span(&log, 2);
        assert!(third.start >= first_end);
        assert!(
            third.start - first_end < Duration::from_millis(300),
            "the third large job started {:?} after a large one ended",
            third.start - first_end
        );
    }

    #[test]
    fn large_jobs_leave_room_for_small_ones() {
        // Two large jobs of 49.5 MiB would fill a 100 MiB budget to within 1 MiB: they run
        // one after the other instead, and a small job starts at once.
        let pool = Arc::new(Pool::new(4, 100 * MIB).unwrap());
        let log = log();
        let large = 50 * MIB - MIB / 2;
        let a = submit(&pool, &log, 0, large, false, 600);
        wait_until("A to start", || pool.stats().busy == 1);
        let b = submit(&pool, &log, 1, large, false, 600);
        wait_until("B to wait", || pool.stats().queued == 1);
        let c = submit(&pool, &log, 2, MIB, true, 10);
        join_all(vec![a, b, c]);
        let (a, b, c) = (span(&log, 0), span(&log, 1), span(&log, 2));
        assert!(c.end <= a.end, "the small job waited for a large one");
        assert!(b.start >= a.end, "the large jobs left no room");
        assert!(SMALL_RESERVE < 10 * MIB);
    }

    #[test]
    fn small_jobs_cannot_starve_a_big_one() {
        // Three streams of small jobs keep more than 20 MiB in flight at every moment, so
        // the big job (80 MiB of a 100 MiB budget) would never fit if small jobs could
        // always pass it.
        let pool = Arc::new(Pool::new(4, 100 * MIB).unwrap());
        let log = log();
        let big_started = Arc::new(AtomicBool::new(false));
        let stop_at = Instant::now() + Duration::from_secs(8);
        let streams: Vec<_> = (0..3)
            .map(|k| {
                let (pool, log, big_started) = (pool.clone(), log.clone(), big_started.clone());
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(40 * k));
                    let mut n = 0;
                    while !big_started.load(Ordering::SeqCst) && Instant::now() < stop_at {
                        pool.submit(30 * MIB, true, job(&log, 1000 + 100 * k as usize + n, 120))
                            .unwrap();
                        n += 1;
                    }
                })
            })
            .collect();
        wait_until("the small jobs to run", || pool.stats().busy >= 2);
        let submitted = Instant::now();
        let big = {
            let (pool, j, flag) = (pool.clone(), job(&log, 0, 10), big_started.clone());
            std::thread::spawn(move || {
                pool.submit(80 * MIB, false, move || {
                    flag.store(true, Ordering::SeqCst);
                    j()
                })
            })
        };
        big.join().unwrap().unwrap();
        for s in streams {
            s.join().unwrap();
        }
        let b = span(&log, 0);
        assert!(
            b.start < stop_at,
            "the big job waited until the small ones stopped"
        );
        // small jobs passed it at first: some started after it was submitted, before it ran
        let overtook = spans(&log)
            .iter()
            .filter(|s| s.id >= 1000 && s.start > submitted && s.start < b.start)
            .count();
        assert!(overtook > 0, "no small job passed the big one");
    }

    #[test]
    fn a_failed_spawn_keeps_the_threads_it_has() {
        let pool = Arc::new(Pool::new(4, GIB).unwrap());
        pool.lock().spawns_left = Some(0);
        let log = log();
        join_all(
            (0..4)
                .map(|i| submit(&pool, &log, i, MIB, false, 50))
                .collect(),
        );
        let spans = spans(&log);
        assert_eq!(spans.len(), 4);
        assert_eq!(max_overlap(&spans), 1);
        assert_eq!(pool.stats().threads_peak, 1);
        // spawning works again: the pool grows again
        pool.lock().spawns_left = None;
        let log2 = self::log();
        join_all(
            (0..4)
                .map(|i| submit(&pool, &log2, i, MIB, false, 200))
                .collect(),
        );
        assert!(pool.stats().threads_peak > 1);
    }

    #[test]
    fn no_thread_at_all_is_refused() {
        let pool = Pool::bare(4, GIB);
        pool.lock().spawns_left = Some(0);
        let e = pool.submit(MIB, true, || 1).unwrap_err();
        assert!(!e.is_raise());
        assert!(
            e.message.starts_with("could not start an engine thread: "),
            "{}",
            e.message
        );
        let s = pool.stats();
        assert_eq!((s.busy, s.queued, s.in_flight_bytes), (0, 0, 0));
        pool.lock().spawns_left = None;
        assert_eq!(pool.submit(MIB, true, || 2).unwrap(), 2);
    }

    #[test]
    fn a_failed_start_releases_the_threads_started() {
        let pool = Pool::bare(4, GIB);
        pool.lock().spawns_left = Some(2);
        let shared: Weak<Shared> = Arc::downgrade(&pool.shared);
        assert!(pool.start(3).is_err());
        assert_eq!(pool.stats().threads, 2);
        drop(pool);
        wait_until("the started threads to exit", || shared.upgrade().is_none());
    }

    #[test]
    fn runs_on_its_own_threads_with_big_stacks() {
        let pool = Pool::new(2, GIB).unwrap();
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
}
