//! Inspected request bodies, as they are read, under `scan-memory` (final review 2).
//!
//! An inspected body is read whole before its scan is admitted ([`crate::admission`]), and
//! nothing bounded how many were read at once: every h2 stream of every connection, any
//! size. So the bytes read count against a budget, the scan memory budget, while they are
//! read and until the body's scan ends:
//!
//! - **Reading.** Before it asks for the next frame, a body's reader takes the bytes of the
//!   one it got. While it cannot, it stops reading, so the client is held back by h2 flow
//!   control or TCP; nothing is dropped and nothing is refused.
//! - **Rule.** Bytes are taken when they fit in the budget, and no older reader waits for
//!   room (first come, first served). A body larger than the whole budget is still read:
//!   when every byte held belongs to it, it goes on alone. And when every byte held belongs
//!   to bodies still being read (none waits for its scan, so none will give bytes back),
//!   the oldest reader goes on past the budget, so readers never wait on each other. Held
//!   bytes are then at most the budget plus one body, plus the frame each reader holds.
//! - **Release.** A body's bytes are given back when its scan has ended (the
//!   [`Reservation`] is dropped), or when its request goes away while it is read.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::Notify;

pub(crate) struct Buffers {
    state: Mutex<State>,
    changed: Notify,
}

struct State {
    budget: usize,
    /// Bytes held, in all.
    held: usize,
    next_id: u64,
    /// The readers still reading, oldest first, with what each holds and whether it waits.
    reading: BTreeMap<u64, Reader>,
    /// Bytes held by bodies read whole (waiting for their scan, or in it).
    read_whole: usize,
}

#[derive(Default)]
struct Reader {
    held: usize,
    waiting: bool,
}

/// One body's bytes: given back when dropped.
pub(crate) struct Reservation {
    buffers: Arc<Buffers>,
    id: u64,
    held: usize,
    reading: bool,
}

impl Buffers {
    pub(crate) fn new(budget: usize) -> Arc<Buffers> {
        Arc::new(Buffers {
            state: Mutex::new(State {
                budget,
                held: 0,
                next_id: 0,
                reading: BTreeMap::new(),
                read_whole: 0,
            }),
            changed: Notify::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new budget (scan-memory changed), from the next reservation on.
    pub(crate) fn configure(&self, budget: usize) {
        self.lock().budget = budget;
        self.changed.notify_waiters();
    }

    /// A body about to be read.
    pub(crate) fn reader(self: &Arc<Self>) -> Reservation {
        let mut st = self.lock();
        let id = st.next_id;
        st.next_id += 1;
        st.reading.insert(id, Reader::default());
        Reservation {
            buffers: self.clone(),
            id,
            held: 0,
            reading: true,
        }
    }

    /// Bytes held now.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.lock().held
    }
}

impl State {
    /// Whether reader `id` may take `n` more bytes now (the module's rule).
    fn may_take(&self, id: u64, n: usize) -> bool {
        let own = self.reading.get(&id).map_or(0, |r| r.held);
        if self.held - own == 0 {
            return true;
        }
        let older_waits = self.reading.range(..id).any(|(_, r)| r.waiting);
        if !older_waits && self.held.saturating_add(n) <= self.budget {
            return true;
        }
        self.read_whole == 0 && self.reading.keys().next() == Some(&id)
    }
}

impl Reservation {
    /// Waits until `n` more bytes may be held, then holds them.
    pub(crate) async fn take(&mut self, n: usize) {
        // Marks the reader as waiting while this runs, also when it is cancelled.
        struct Waiting<'a>(&'a Buffers, u64);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                if let Some(r) = self.0.lock().reading.get_mut(&self.1) {
                    r.waiting = false;
                }
            }
        }
        let _waiting = Waiting(&self.buffers, self.id);
        loop {
            let changed = self.buffers.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut st = self.buffers.lock();
                if st.may_take(self.id, n) {
                    st.held += n;
                    if let Some(r) = st.reading.get_mut(&self.id) {
                        r.held += n;
                    }
                    self.held += n;
                    return;
                }
                if let Some(r) = st.reading.get_mut(&self.id) {
                    r.waiting = true;
                }
            }
            changed.await;
        }
    }

    /// The body is read whole: its bytes now wait for its scan.
    pub(crate) fn read_whole(&mut self) {
        if !self.reading {
            return;
        }
        self.reading = false;
        let mut st = self.buffers.lock();
        st.reading.remove(&self.id);
        st.read_whole += self.held;
        drop(st);
        self.buffers.changed.notify_waiters();
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut st = self.buffers.lock();
        st.held -= self.held;
        if self.reading {
            st.reading.remove(&self.id);
        } else {
            st.read_whole -= self.held;
        }
        drop(st);
        self.buffers.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const MB: usize = 1 << 20;

    async fn blocked(r: &mut Reservation, n: usize) -> bool {
        tokio::time::timeout(Duration::from_millis(50), r.take(n))
            .await
            .is_err()
    }

    #[tokio::test]
    async fn readers_wait_for_room_and_get_it_back_when_a_scan_ends() {
        let b = Buffers::new(10 * MB);
        let mut one = b.reader();
        one.take(6 * MB).await;
        one.read_whole();
        let mut two = b.reader();
        two.take(4 * MB).await;
        assert!(blocked(&mut two, MB).await, "over the budget");
        drop(one);
        two.take(MB).await;
        assert_eq!(b.held(), 5 * MB);
        drop(two);
        assert_eq!(b.held(), 0);
    }

    #[tokio::test]
    async fn a_body_larger_than_the_budget_is_read_alone() {
        let b = Buffers::new(10 * MB);
        let mut big = b.reader();
        for _ in 0..30 {
            big.take(MB).await;
        }
        big.read_whole();
        let mut next = b.reader();
        assert!(blocked(&mut next, MB).await, "the big body is held");
        drop(big);
        next.take(MB).await;
    }

    #[tokio::test]
    async fn readers_holding_the_whole_budget_never_wait_on_each_other() {
        let b = Buffers::new(10 * MB);
        let mut old = b.reader();
        let mut young = b.reader();
        old.take(5 * MB).await;
        young.take(5 * MB).await;
        assert!(blocked(&mut young, MB).await, "the younger one waits");
        // Nobody waits for a scan, so the oldest reader goes on past the budget.
        old.take(MB).await;
        old.read_whole();
        assert!(
            blocked(&mut young, MB).await,
            "until the old body's scan ends"
        );
        drop(old);
        young.take(MB).await;
    }

    #[tokio::test]
    async fn an_older_waiting_reader_is_served_first() {
        let b = Buffers::new(10 * MB);
        let mut holder = b.reader();
        holder.take(8 * MB).await;
        holder.read_whole();
        let mut old = b.reader();
        assert!(blocked(&mut old, 4 * MB).await);
        let mut young = b.reader();
        // The old one waits (its own task): the young one, with room, waits behind it.
        let old_task = tokio::spawn(async move {
            old.take(4 * MB).await;
            old
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            blocked(&mut young, MB).await,
            "room for it, but an older one waits"
        );
        drop(holder);
        let old = old_task.await.unwrap();
        young.take(MB).await;
        assert_eq!(b.held(), 5 * MB);
        drop(old);
    }

    #[tokio::test]
    async fn a_reader_that_goes_away_gives_its_bytes_back() {
        let b = Buffers::new(10 * MB);
        let mut gone = b.reader();
        gone.take(10 * MB).await;
        let mut other = b.reader();
        assert!(blocked(&mut other, MB).await);
        drop(gone);
        other.take(MB).await;
        assert_eq!(b.held(), MB);
    }
}
