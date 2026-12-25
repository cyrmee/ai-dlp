//! Admission of scans under `scan-memory`, ahead of the blocking threads they run on.
//!
//! The engine admits its jobs by their estimated memory (aidlp_scan's pool.rs), but its
//! callers wait for that admission blocking a thread each: every request waiting its turn
//! would hold one of tokio's blocking threads, and their cap (512) would end up the real
//! limit. So a request waits here instead, on a future, holding no thread, and only takes a
//! blocking thread once admitted: by the engine's own rule, with the same limits, so the
//! engine then admits it at once.
//!
//! - **Cost.** `aidlp_scan::admission(len)` of the body as it came: `COST_FACTOR` times
//!   its size plus `COST_BASE`, and small below `SMALL_BODY`. (A content-encoded body's
//!   decoded size is not known before it is decoded; it is bounded by the decoding limit,
//!   and the engine admits its scan by that size.)
//! - **Rule.** As the pool's: at most `max_threads` scans admitted, and a scan is admitted
//!   when none is, or when the admitted costs plus its own fit in the budget (less
//!   `SMALL_RESERVE` for a large one). A scan costing more than the whole budget runs alone.
//! - **Order.** First come, first admitted, except that a small scan may pass the oldest
//!   waiting large one when it fits, for at most `PASS_LIMIT` from the first time one
//!   passed it; then the large one is owed its turn. Nothing is ever dropped or refused.
//! - **Hung.** The watchdog ([`crate::watchdog`]) can declare the engine hung: every
//!   request waiting, and every one that comes after, is then told so at once, and takes
//!   the last resort instead.
//!
//! It also keeps what the watchdog reads: how many wait, since when, and when a scan last
//! ended; the same of the last resort's own pool ([`LastResortPool`]).

use aidlp_scan::pool::{PASS_LIMIT, SMALL_RESERVE};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;
use tokio::sync::{Notify, oneshot};

pub(crate) struct Gate {
    state: Mutex<State>,
    hung: AtomicBool,
    hung_notify: Notify,
}

struct State {
    max_threads: usize,
    budget: usize,
    /// The costs of the admitted scans, and how many there are.
    in_flight: usize,
    admitted: usize,
    waiting: VecDeque<Waiter>,
    next_id: u64,
    /// Scans that ended, ever; and when the last one did (or the gate was made).
    finished: u64,
    last_finish: Instant,
    /// Since when some scan has waited without a break (None: none waits).
    waiting_since: Option<Instant>,
}

struct Waiter {
    id: u64,
    cost: usize,
    small: bool,
    /// When a small scan first passed this one (kept for the oldest large one).
    overtaken_at: Option<Instant>,
    admit: oneshot::Sender<()>,
}

/// What the watchdog reads.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Progress {
    pub waiting: usize,
    pub waiting_since: Option<Instant>,
    pub last_finish: Instant,
}

/// The engine was declared hung: the request takes the last resort.
#[derive(Debug)]
pub(crate) struct Hung;

/// An admitted scan's place: released (and counted as ended) when dropped.
pub(crate) struct Permit {
    gate: Arc<Gate>,
    cost: usize,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut st = self.gate.lock();
        st.in_flight -= self.cost;
        st.admitted -= 1;
        st.finished += 1;
        st.last_finish = Instant::now();
        admit(&mut st);
    }
}

/// A request waiting: taken out of the queue (or its admission given back) if it stops
/// waiting before its permit is made. It owns the receiver of its admission, so the
/// receiver outlives `drop` below: while the waiter is in the queue, a send to it never
/// fails, and a waiter not in the queue was admitted (its place is given back here, once).
struct Pending {
    gate: Arc<Gate>,
    id: u64,
    cost: usize,
    armed: bool,
    rx: oneshot::Receiver<()>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut st = self.gate.lock();
        if let Some(i) = st.waiting.iter().position(|w| w.id == self.id) {
            st.waiting.remove(i);
            if st.waiting.is_empty() {
                st.waiting_since = None;
            }
        } else {
            // Admitted, but nobody took the permit: give its place back (not an end).
            st.in_flight -= self.cost;
            st.admitted -= 1;
        }
        admit(&mut st);
    }
}

impl Gate {
    pub(crate) fn new(max_threads: usize, budget: usize) -> Arc<Gate> {
        Arc::new(Gate {
            state: Mutex::new(State {
                max_threads: max_threads.max(1),
                budget,
                in_flight: 0,
                admitted: 0,
                waiting: VecDeque::new(),
                next_id: 0,
                finished: 0,
                last_finish: Instant::now(),
                waiting_since: None,
            }),
            hung: AtomicBool::new(false),
            hung_notify: Notify::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits, holding no thread, until a scan of a body of `len` bytes may start.
    pub(crate) async fn acquire(self: &Arc<Self>, len: usize) -> Result<Permit, Hung> {
        let (cost, small) = aidlp_scan::admission(len);
        let hung = self.hung_notify.notified();
        tokio::pin!(hung);
        hung.as_mut().enable();
        if self.hung.load(Ordering::SeqCst) {
            return Err(Hung);
        }
        let (tx, rx) = oneshot::channel();
        let mut pending = {
            let mut st = self.lock();
            let id = st.next_id;
            st.next_id += 1;
            if st.waiting.is_empty() {
                st.waiting_since = Some(Instant::now());
            }
            st.waiting.push_back(Waiter {
                id,
                cost,
                small,
                overtaken_at: None,
                admit: tx,
            });
            admit(&mut st);
            Pending {
                gate: self.clone(),
                id,
                cost,
                armed: true,
                rx,
            }
        };
        tokio::select! {
            biased;
            admitted = &mut pending.rx => {
                admitted.expect("the gate never drops a waiter's sender unsent");
                pending.armed = false;
                Ok(Permit { gate: self.clone(), cost })
            }
            _ = &mut hung => Err(Hung),
        }
    }

    /// Whether the engine was declared hung.
    pub(crate) fn hung(&self) -> bool {
        self.hung.load(Ordering::SeqCst)
    }

    /// Resolves once the engine is declared hung.
    pub(crate) async fn wait_hung(&self) {
        let hung = self.hung_notify.notified();
        tokio::pin!(hung);
        hung.as_mut().enable();
        if self.hung.load(Ordering::SeqCst) {
            return;
        }
        hung.await;
    }

    /// New limits, from the next admission on (as the engine's `configure`).
    pub(crate) fn configure(&self, max_threads: usize, budget: usize) {
        let mut st = self.lock();
        st.max_threads = max_threads.max(1);
        st.budget = budget;
        admit(&mut st);
    }

    pub(crate) fn progress(&self) -> Progress {
        let st = self.lock();
        Progress {
            waiting: st.waiting.len(),
            waiting_since: st.waiting_since,
            last_finish: st.last_finish,
        }
    }

    /// How many scans have ended so far.
    pub(crate) fn finished(&self) -> u64 {
        self.lock().finished
    }

    /// Declares the engine hung: every waiting request, and every later one, gets `Hung`.
    pub(crate) fn declare_hung(&self) {
        self.hung.store(true, Ordering::SeqCst);
        self.hung_notify.notify_waiters();
    }
}

/// The last resort's own pool (`threads` threads, apart from the engine's): who waits for
/// one of its threads, since when, and when a last resort last ended, for the watchdog; and
/// whether the watchdog found it stuck (none ended for its whole window while some
/// waited), which ends every wait for it at once.
pub(crate) struct LastResortPool {
    threads: Arc<tokio::sync::Semaphore>,
    state: Mutex<LastResortState>,
    stuck: AtomicBool,
    stuck_notify: Notify,
}

struct LastResortState {
    waiting: usize,
    waiting_since: Option<Instant>,
    last_finish: Instant,
}

/// What the watchdog reads of the last resort's pool.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LastResortProgress {
    pub waiting: usize,
    pub waiting_since: Option<Instant>,
    pub last_finish: Instant,
}

/// One request waiting for a last-resort thread, counted until dropped.
pub(crate) struct LastResortWait<'a>(&'a LastResortPool);

impl Drop for LastResortWait<'_> {
    fn drop(&mut self) {
        let mut st = self.0.lock();
        st.waiting -= 1;
        if st.waiting == 0 {
            st.waiting_since = None;
        }
    }
}

/// A last resort running on its thread: its end is recorded when dropped (also when the
/// request stopped waiting for it).
pub(crate) struct LastResortRun {
    pool: Arc<LastResortPool>,
    _thread: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for LastResortRun {
    fn drop(&mut self) {
        self.pool.lock().last_finish = Instant::now();
    }
}

impl LastResortPool {
    pub(crate) fn new(threads: usize) -> Arc<LastResortPool> {
        Arc::new(LastResortPool {
            threads: Arc::new(tokio::sync::Semaphore::new(threads)),
            state: Mutex::new(LastResortState {
                waiting: 0,
                waiting_since: None,
                last_finish: Instant::now(),
            }),
            stuck: AtomicBool::new(false),
            stuck_notify: Notify::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, LastResortState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits, holding no thread, for one of the pool's threads; None after `bound`, or at
    /// once when the pool is (or is found) stuck.
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        bound: std::time::Duration,
    ) -> Option<LastResortRun> {
        let stuck = self.stuck_notify.notified();
        tokio::pin!(stuck);
        stuck.as_mut().enable();
        if self.stuck.load(Ordering::SeqCst) {
            return None;
        }
        let _waiting = {
            let mut st = self.lock();
            st.waiting += 1;
            st.waiting_since.get_or_insert_with(Instant::now);
            LastResortWait(self)
        };
        tokio::select! {
            permit = self.threads.clone().acquire_owned() => Some(LastResortRun {
                pool: self.clone(),
                _thread: permit.expect("the pool is never closed"),
            }),
            () = tokio::time::sleep(bound) => None,
            _ = &mut stuck => None,
        }
    }

    /// Resolves once the pool is declared stuck.
    pub(crate) async fn wait_stuck(&self) {
        let stuck = self.stuck_notify.notified();
        tokio::pin!(stuck);
        stuck.as_mut().enable();
        if self.stuck.load(Ordering::SeqCst) {
            return;
        }
        stuck.await;
    }

    /// Declares the pool stuck: every wait for it, and every later one, ends at once.
    pub(crate) fn declare_stuck(&self) {
        self.stuck.store(true, Ordering::SeqCst);
        self.stuck_notify.notify_waiters();
    }

    pub(crate) fn progress(&self) -> LastResortProgress {
        let st = self.lock();
        LastResortProgress {
            waiting: st.waiting,
            waiting_since: st.waiting_since,
            last_finish: st.last_finish,
        }
    }
}

impl State {
    /// What the admitted scans may cost in all once one of this size is admitted.
    fn limit(&self, small: bool) -> usize {
        match small {
            true => self.budget,
            false => self.budget.saturating_sub(SMALL_RESERVE),
        }
    }

    fn fits(&self, i: usize) -> bool {
        let w = &self.waiting[i];
        self.admitted == 0
            || self
                .in_flight
                .checked_add(w.cost)
                .is_some_and(|total| total <= self.limit(w.small))
    }
}

/// Admits the waiting scans that may start (the module's rule and order).
fn admit(st: &mut State) {
    let now = Instant::now();
    while st.admitted < st.max_threads {
        let small = st.waiting.iter().position(|w| w.small);
        let large = st.waiting.iter().position(|w| !w.small);
        let i = match (small, large) {
            (None, None) => break,
            (Some(s), Some(l)) if l < s => {
                let owed = st.waiting[l]
                    .overtaken_at
                    .is_some_and(|t| now.duration_since(t) > PASS_LIMIT);
                if !owed && st.fits(s) {
                    st.waiting[l].overtaken_at.get_or_insert(now);
                    s
                } else if st.fits(l) {
                    l
                } else {
                    break;
                }
            }
            (Some(i), _) | (None, Some(i)) => match st.fits(i) {
                true => i,
                false => break,
            },
        };
        let w = st.waiting.remove(i).expect("an index of the queue");
        if st.waiting.is_empty() {
            st.waiting_since = None;
        }
        st.in_flight += w.cost;
        st.admitted += 1;
        // A waiter whose future is gone has already left the queue (Pending), so the
        // receiver is there; if not, its place is given back at once.
        if w.admit.send(()).is_err() {
            st.in_flight -= w.cost;
            st.admitted -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const MB: usize = 1 << 20;

    #[tokio::test]
    async fn a_scan_over_the_budget_runs_alone_and_the_rest_wait() {
        let gate = Gate::new(4, 64 * MB);
        let big = gate.acquire(20 * MB).await.unwrap();
        let g = gate.clone();
        let next = tokio::spawn(async move { g.acquire(20 * MB).await.map(|_| ()) });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!next.is_finished());
        assert_eq!(gate.progress().waiting, 1);
        drop(big);
        next.await.unwrap().unwrap();
        assert_eq!(gate.progress().waiting, 0);
        assert_eq!(gate.finished(), 2);
    }

    #[tokio::test]
    async fn small_scans_pass_a_waiting_large_one_and_threads_bound_all() {
        let gate = Gate::new(2, 64 * MB);
        let a = gate.acquire(5 * MB).await.unwrap();
        let g = gate.clone();
        let large = tokio::spawn(async move { g.acquire(12 * MB).await.map(|_| ()) });
        tokio::time::sleep(Duration::from_millis(20)).await;
        // The large one does not fit beside `a` (less SMALL_RESERVE); a small one does.
        let small = gate.acquire(1000).await.unwrap();
        assert!(!large.is_finished());
        // Two admitted: the thread limit holds even a small one back.
        let g = gate.clone();
        let third = tokio::spawn(async move { g.acquire(1000).await.map(|_| ()) });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!third.is_finished());
        drop(a);
        drop(small);
        large.await.unwrap().unwrap();
        third.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_request_that_stops_waiting_leaves_no_trace() {
        let gate = Gate::new(1, 64 * MB);
        let held = gate.acquire(1000).await.unwrap();
        let g = gate.clone();
        let gone = tokio::spawn(async move { g.acquire(1000).await.map(|_| ()) });
        tokio::time::sleep(Duration::from_millis(20)).await;
        gone.abort();
        let _ = gone.await;
        assert_eq!(gate.progress().waiting, 0);
        drop(held);
        let again = gate.acquire(1000).await.unwrap();
        drop(again);
        assert_eq!(gate.finished(), 2);
    }

    /// Waiters cancelled at random while permits drop on other threads: every place is
    /// given back exactly once, and the counters return to zero.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn cancelled_waiters_and_dropped_permits_leave_the_counters_at_zero() {
        let gate = Gate::new(3, 8 * MB);
        let mut tasks = Vec::new();
        for t in 0..64u64 {
            let gate = gate.clone();
            tasks.push(tokio::spawn(async move {
                let mut x = t.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
                for _ in 0..300 {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let len = match x % 3 {
                        0 => 4 << 8,
                        1 => MB,
                        _ => 2 * MB,
                    };
                    let wait = Duration::from_micros(x % 400);
                    if let Ok(Ok(permit)) = tokio::time::timeout(wait, gate.acquire(len)).await {
                        if x % 2 == 0 {
                            tokio::task::yield_now().await;
                        }
                        drop(permit);
                    }
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let st = gate.lock();
        assert_eq!(
            (
                st.in_flight,
                st.admitted,
                st.waiting.len(),
                st.waiting_since
            ),
            (0, 0, 0, None)
        );
        assert!(st.finished > 0);
    }

    #[tokio::test]
    async fn hung_releases_every_waiter_and_refuses_later_ones() {
        let gate = Gate::new(1, 64 * MB);
        let _held = gate.acquire(1000).await.unwrap();
        let g = gate.clone();
        let waiting = tokio::spawn(async move { g.acquire(1000).await.map(|_| ()) });
        tokio::time::sleep(Duration::from_millis(20)).await;
        gate.declare_hung();
        assert!(waiting.await.unwrap().is_err());
        assert!(gate.acquire(1000).await.is_err());
        assert_eq!(gate.progress().waiting, 0);
    }
}
