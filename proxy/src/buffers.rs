//! Inspected request bodies, as they are read, under `scan-memory` (final review 2, N1).
//!
//! An inspected body is read whole before its scan is admitted ([`crate::admission`]), and
//! nothing bounded how many were read at once: every h2 stream of every connection, any
//! size. So the bytes read count against a budget, the scan memory budget, while they are
//! read and until the body's scan ends:
//!
//! - **Reading.** Before it asks for the next frame, a body's reader takes the bytes of the
//!   one it got. While it cannot, it stops reading, so the client is held back by h2 flow
//!   control or TCP; nothing is dropped and nothing is refused.
//! - **Within the budget.** Bytes are taken when they fit in the budget and no older reader
//!   waits for room (first come, first served).
//! - **Alone.** A body larger than the whole budget is still read: when every byte held is
//!   its own, it goes on alone.
//! - **Turns.** When every byte held belongs to bodies still being read (none waits for its
//!   scan, so none will give bytes back), one waiting reader at a time has the turn and goes
//!   on past the budget: the oldest that waits. The turn passes, in arrival order, to the
//!   next reader that waits once it has been held for [`TURN`] (5 s), or at once when its
//!   reader is read whole or gone. So no reader depends on any one other: a client that
//!   trickles its body, or a stream its client stopped sending, holds the turn 5 s at most.
//!   Past the budget, then, only turn holders read, each for its turn; once a body is read
//!   whole, everyone waits for room again until scans end.
//! - **h2.** A stream that waits for room keeps the data it was sent unread, which holds
//!   that much of its connection's flow-control window. The connection window is sized so
//!   the streams that wait cannot hold all of it ([`crate::http`]), and the turn holder's
//!   stream still gets its frames.
//! - **Release.** A body's bytes are given back when its scan has ended (the
//!   [`Reservation`] is dropped), or when its request goes away while it is read.
//! - **In hand** ([`Buffers::try_hold`], for [`crate::scan`]'s OCR; final review I-1).
//!   The images and PDFs a request's first pass decoded (for a body the engine declines,
//!   the files found in its readable forms and those base64 forms) are held as a body read
//!   whole from the moment the first pass ends, when they fit in the budget: while the
//!   request waits for OCR room, while its tools run, and (the forms) until its scan ends;
//!   the files are given back once OCR is done with them. When they do not fit, the
//!   request lets them go and waits for room for them and its text together (OCR room,
//!   below), then finds them again. So no request keeps files the budget has no room for,
//!   and new bodies wait to be read once it is used, as for any other bytes held.
//! - **OCR room** ([`Buffers::room`], for [`crate::scan`]'s OCR). Before its tools run, a
//!   request takes room for the most OCR text it may get (the decoding limit; and for its
//!   files when they were let go), and holds it as a body read whole until its scan ends, less
//!   what the text did not use. Its wait is apart from the readers' queue: it is never
//!   marked waiting, so no body being read (text-only ones included) waits behind it. It
//!   takes the room when it fits in the budget, or when nothing else is held, checking
//!   again whenever the bytes held change, until the OCR deadline. The bytes of its own
//!   body and its files in hand cannot come free while it waits, so when every byte held by
//!   bodies read whole belongs to requests waiting for OCR room (no scan can give any
//!   back), the oldest of them goes on past the budget, one at a time: once it holds its
//!   room, its bytes are the ones that will come free.
//! - **Past the budget.** So what is held passes the budget only by the body read alone
//!   or on its turn (above), and by the one OCR waiter let past (its files and text, each
//!   at most the decoding limit). Files a first pass found are in memory, uncounted, only
//!   until it ends (first passes run under [`crate::admission`], each decoding at most the
//!   decoding limit).
//! - **OCR is best-effort.** OCR room is taken only when it fits (the exception above
//!   needs every body read whole to be an OCR waiter's), so steady text traffic that keeps
//!   the budget near full can hold a request's OCR until its deadline: its images and PDFs
//!   then go on with the readable-text scan only, logged (`no scan memory came free for
//!   OCR`) and noted as an OCR stopped at its deadline. As in 0.6.0, an OCR that cannot
//!   finish is a note, never a refusal; the text bodies are never held back for it.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// How long a turn lasts once another reader waits for it.
pub(crate) const TURN: Duration = Duration::from_secs(5);
/// How often a waiting reader looks again, whatever it was told (turns pass by time).
const RECHECK: Duration = Duration::from_secs(1);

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
    /// The reader whose turn it is, and since when.
    turn: Option<(u64, Instant)>,
    /// How long a turn lasts once another reader waits ([`TURN`]; shorter in unit tests).
    turn_len: Duration,
    /// Requests waiting for OCR room ([`Buffers::room`]), oldest first, with the bytes of
    /// their own bodies (read whole), which cannot come free while they wait.
    ocr_waiting: BTreeMap<u64, usize>,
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
        Buffers::with_turn(budget, TURN)
    }

    fn with_turn(budget: usize, turn_len: Duration) -> Arc<Buffers> {
        Arc::new(Buffers {
            state: Mutex::new(State {
                budget,
                held: 0,
                next_id: 0,
                reading: BTreeMap::new(),
                read_whole: 0,
                turn: None,
                turn_len,
                ocr_waiting: BTreeMap::new(),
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

    /// `n` bytes already in memory, held from now on as a body read whole, until the
    /// reservation is dropped (or they are given back): what a request's first pass found
    /// ([`crate::scan`]). Never waits.
    pub(crate) fn hold(self: &Arc<Self>, n: usize) -> Reservation {
        let mut st = self.lock();
        self.held_whole(&mut st, n)
    }

    /// `n` bytes held as a body read whole, under the lock.
    fn held_whole(self: &Arc<Self>, st: &mut State, n: usize) -> Reservation {
        let id = st.next_id;
        st.next_id += 1;
        st.held += n;
        st.read_whole += n;
        Reservation {
            buffers: self.clone(),
            id,
            held: n,
            reading: false,
        }
    }

    /// [`Buffers::hold`] when the `n` bytes fit in the budget (or nothing is held); None
    /// otherwise, and nothing is held.
    pub(crate) fn try_hold(self: &Arc<Self>, n: usize) -> Option<Reservation> {
        let mut st = self.lock();
        if st.held != 0 && st.held.saturating_add(n) > st.budget {
            return None;
        }
        Some(self.held_whole(&mut st, n))
    }

    /// Requests waiting for OCR room now.
    #[cfg(test)]
    pub(crate) fn ocr_waiting(&self) -> usize {
        self.lock().ocr_waiting.len()
    }

    /// Room for a request's OCR ([`crate::scan`]): `n` bytes, held until the reservation is
    /// dropped, as a body read whole. Apart from the readers' queue: it is never marked
    /// waiting, so no body being read waits behind it. It takes the bytes when they fit in
    /// the budget (or nothing else is held), checking again whenever the bytes held change,
    /// until `until` (None then).
    ///
    /// `body` is the bytes the request holds, read whole, which cannot come free while it
    /// waits: its own body's and what its first pass found ([`Buffers::hold`]). When every byte held by bodies read whole belongs to requests
    /// waiting for OCR room (so no scan can give any back), the oldest of them goes on past
    /// the budget: one at a time, as once it holds its room its bytes are the ones that
    /// will come free.
    pub(crate) async fn room(
        self: &Arc<Self>,
        n: usize,
        body: usize,
        until: Duration,
    ) -> Option<Reservation> {
        struct Waiting<'a>(&'a Buffers, u64);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.lock().ocr_waiting.remove(&self.1);
                self.0.changed.notify_waiters();
            }
        }
        let id = {
            let mut st = self.lock();
            let id = st.next_id;
            st.next_id += 1;
            st.ocr_waiting.insert(id, body);
            id
        };
        let _waiting = Waiting(self, id);
        self.changed.notify_waiters();
        let end = tokio::time::Instant::now() + until;
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut st = self.lock();
                if st.ocr_may_take(id, n) {
                    st.held += n;
                    st.read_whole += n;
                    return Some(Reservation {
                        buffers: self.clone(),
                        id,
                        held: n,
                        reading: false,
                    });
                }
            }
            tokio::select! {
                () = &mut changed => {}
                () = tokio::time::sleep(RECHECK) => {}
                () = tokio::time::sleep_until(end) => return None,
            }
        }
    }
}

impl State {
    /// Whether OCR waiter `id` may take `n` bytes now ([`Buffers::room`]).
    fn ocr_may_take(&self, id: u64, n: usize) -> bool {
        if self.held == 0 || self.held.saturating_add(n) <= self.budget {
            return true;
        }
        // Bodies read whole that can come free: those not of a request waiting here.
        let stuck: usize = self.ocr_waiting.values().sum();
        self.read_whole.saturating_sub(stuck) == 0 && self.ocr_waiting.keys().next() == Some(&id)
    }

    /// Whether reader `id` (marked waiting) may take `n` more bytes now (the module's
    /// rule), and whether the turn moved meanwhile.
    fn may_take(&mut self, id: u64, n: usize, now: Instant) -> (bool, bool) {
        let own = self.reading.get(&id).map_or(0, |r| r.held);
        if self.held - own == 0 {
            return (true, false);
        }
        let older_waits = self.reading.range(..id).any(|(_, r)| r.waiting);
        if !older_waits && self.held.saturating_add(n) <= self.budget {
            return (true, false);
        }
        if self.read_whole != 0 {
            return (false, false);
        }
        let moved = self.pass_turn(now);
        (self.turn.is_some_and(|(t, _)| t == id), moved)
    }

    /// Gives the turn to the oldest waiting reader when nobody holds it (or its reader is
    /// done), and passes it on to the next waiting reader in arrival order once it has been
    /// held for TURN. Whether it moved.
    fn pass_turn(&mut self, now: Instant) -> bool {
        let waits = |(id, r): (&u64, &Reader)| r.waiting.then_some(*id);
        let next = match self.turn {
            Some((t, since)) if self.reading.contains_key(&t) => {
                if now.duration_since(since) < self.turn_len {
                    return false;
                }
                self.reading
                    .range(t + 1..)
                    .find_map(waits)
                    .or_else(|| self.reading.range(..t).find_map(waits))
            }
            _ => self.reading.iter().find_map(waits),
        };
        match next {
            Some(id) => {
                self.turn = Some((id, now));
                true
            }
            None => false,
        }
    }
}

impl Reservation {
    /// Waits until `n` more bytes may be held, then holds them.
    pub(crate) async fn take(&mut self, n: usize) {
        // Marks the reader as waiting while this runs, also when it is cancelled; when it
        // stops waiting, the readers behind it are told (an older reader that waits holds
        // them back).
        struct Waiting<'a>(&'a Buffers, u64);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                if let Some(r) = self.0.lock().reading.get_mut(&self.1) {
                    r.waiting = false;
                }
                self.0.changed.notify_waiters();
            }
        }
        let _waiting = Waiting(&self.buffers, self.id);
        let recheck = RECHECK.min(self.buffers.lock().turn_len / 2);
        loop {
            let changed = self.buffers.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let moved = {
                let mut st = self.buffers.lock();
                if let Some(r) = st.reading.get_mut(&self.id) {
                    r.waiting = true;
                }
                let (ok, moved) = st.may_take(self.id, n, Instant::now());
                if ok {
                    st.held += n;
                    if let Some(r) = st.reading.get_mut(&self.id) {
                        r.held += n;
                    }
                    self.held += n;
                    return;
                }
                moved
            };
            if moved {
                self.buffers.changed.notify_waiters();
            }
            tokio::select! {
                () = &mut changed => {}
                () = tokio::time::sleep(recheck) => {}
            }
        }
    }

    /// The bytes held now.
    pub(crate) fn bytes(&self) -> usize {
        self.held
    }

    /// Gives back `n` of the bytes held (at most all of them), as they are no longer needed.
    pub(crate) fn give_back(&mut self, n: usize) {
        let n = n.min(self.held);
        if n == 0 {
            return;
        }
        self.held -= n;
        let mut st = self.buffers.lock();
        st.held -= n;
        match self.reading {
            true => {
                if let Some(r) = st.reading.get_mut(&self.id) {
                    r.held -= n;
                }
            }
            false => st.read_whole -= n,
        }
        drop(st);
        self.buffers.changed.notify_waiters();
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

    const MB: usize = 1 << 20;

    async fn blocked(r: &mut Reservation, n: usize) -> bool {
        tokio::time::timeout(Duration::from_millis(50), r.take(n))
            .await
            .is_err()
    }

    /// Returns once reader `id` waits for room (looked at, not slept for, so the load does
    /// not matter); fails the test if it has not within 30 s.
    async fn waits(b: &Arc<Buffers>, id: u64) {
        let until = Instant::now() + Duration::from_secs(30);
        while !b.lock().reading.get(&id).is_some_and(|r| r.waiting) {
            assert!(Instant::now() < until, "reader {id} never waited");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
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

    /// The budget full of part-read bodies: the first reader that waits gets the turn and
    /// goes on past the budget; another that waits gets it once the turn has lasted its
    /// time, whether or not its holder still reads.
    #[tokio::test(flavor = "multi_thread")]
    async fn turns_pass_on_when_the_budget_is_full_of_part_read_bodies() {
        let turn = Duration::from_millis(300);
        let b = Buffers::with_turn(10 * MB, turn);
        let mut old = b.reader();
        let mut young = b.reader();
        old.take(5 * MB).await;
        young.take(5 * MB).await;
        // The young one waits first: its turn.
        young.take(MB).await;
        assert!(blocked(&mut old, MB).await, "not its turn");
        // The holder stops asking (a trickling client); the old one gets the turn later.
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), old.take(MB))
            .await
            .expect("the turn passed on");
        assert!(started.elapsed() >= turn / 2, "{:?}", started.elapsed());
        assert!(
            blocked(&mut young, MB).await,
            "the turn is the old one's now"
        );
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
        let old_id = old.id;
        let old_task = tokio::spawn(async move {
            old.take(4 * MB).await;
            old
        });
        waits(&b, old_id).await;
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

    /// An older reader that stops waiting wakes the younger one it held back, at once
    /// rather than at its next look (N2).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reader_that_stops_waiting_wakes_the_ones_behind() {
        let b = Buffers::with_turn(10 * MB, Duration::from_secs(10));
        let mut holder = b.reader();
        holder.take(8 * MB).await;
        holder.read_whole();
        let mut old = b.reader();
        let mut young = b.reader();
        let (old_id, young_id) = (old.id, young.id);
        let waiter = b.clone();
        let young_task = tokio::spawn(async move {
            // Only once the older one waits, whatever the load: the young one then waits
            // behind it though there is room for it.
            waits(&waiter, old_id).await;
            young.take(MB).await;
            young
        });
        // The old one waits for room it does not get, until the young one waits behind it,
        // then stops waiting (its reservation stays).
        {
            let take = old.take(4 * MB);
            tokio::pin!(take);
            tokio::select! {
                () = &mut take => panic!("the old one got room it cannot have"),
                () = waits(&b, young_id) => {}
            }
            // Still waiting (its future is alive): the young one is held back.
            assert!(!young_task.is_finished(), "an older one waited");
        }
        // The turn lasts 10 s: only the old one's stopping can wake it sooner.
        let young = tokio::time::timeout(Duration::from_secs(5), young_task)
            .await
            .expect("woken when the older one stopped waiting")
            .unwrap();
        assert_eq!(b.held(), 9 * MB);
        drop((young, old, holder));
    }

    #[tokio::test]
    async fn a_reader_that_goes_away_gives_its_bytes_back() {
        let b = Buffers::new(10 * MB);
        let mut gone = b.reader();
        gone.take(10 * MB).await;
        gone.read_whole();
        let mut other = b.reader();
        assert!(blocked(&mut other, MB).await);
        drop(gone);
        other.take(MB).await;
        assert_eq!(b.held(), MB);
    }
    /// A first pass's files are held when they fit (or nothing is held), else not at all;
    /// once held, a newer body waits to be read as for any bytes held (final review I-1).
    #[tokio::test]
    async fn files_in_hand_are_held_when_they_fit() {
        let b = Buffers::new(10 * MB);
        let alone = b.try_hold(12 * MB).expect("nothing else held");
        assert!(b.try_hold(MB).is_none(), "over the budget");
        assert_eq!(b.held(), 12 * MB);
        drop(alone);
        let mut body = b.reader();
        body.take(MB).await;
        body.read_whole();
        let mut files = b.try_hold(8 * MB).expect("fits");
        assert!(b.try_hold(2 * MB).is_none(), "would pass the budget");
        let mut newer = b.reader();
        assert!(
            blocked(&mut newer, 2 * MB).await,
            "read past the files held"
        );
        files.give_back(8 * MB);
        newer.take(2 * MB).await;
        assert_eq!(b.held(), 3 * MB);
        drop((files, newer, body));
        assert_eq!(b.held(), 0);
    }

    /// A request waiting for OCR room is not in the readers' queue: a newer body whose
    /// bytes fit is read at once (R-3.17).
    #[tokio::test(flavor = "multi_thread")]
    async fn ocr_room_holds_no_reader_back() {
        let b = Buffers::new(10 * MB);
        let mut body = b.reader();
        body.take(8 * MB).await;
        body.read_whole();
        let waiting = tokio::spawn({
            let b = b.clone();
            async move { b.room(4 * MB, 0, Duration::from_secs(30)).await }
        });
        while b.ocr_waiting() == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let mut newer = b.reader();
        assert!(!blocked(&mut newer, MB).await, "held back behind OCR room");
        drop(newer);
        drop(body);
        let room = waiting
            .await
            .unwrap()
            .expect("room once the body's scan ended");
        assert_eq!(b.held(), 4 * MB);
        drop(room);
        assert_eq!(b.held(), 0);
    }

    /// Every body read whole belongs to a request waiting for OCR room: the oldest goes on
    /// past the budget, one at a time (its room is then what will come free); none waits
    /// for its deadline.
    #[tokio::test(flavor = "multi_thread")]
    async fn ocr_room_waiters_cannot_starve_one_another() {
        let b = Buffers::new(10 * MB);
        let mut bodies = Vec::new();
        for _ in 0..2 {
            let mut body = b.reader();
            body.take(4 * MB).await;
            body.read_whole();
            bodies.push(body);
        }
        let wait = |b: &Arc<Buffers>| {
            let b = b.clone();
            tokio::spawn(async move { b.room(4 * MB, 4 * MB, Duration::from_secs(30)).await })
        };
        let first = wait(&b);
        while b.ocr_waiting() == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // One waiter: the other body can still come free, so it waits.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !first.is_finished(),
            "past the budget while a body could come free"
        );
        let mut second = wait(&b);
        // Both bodies now wait for room: the oldest is let past the budget.
        let first = tokio::time::timeout(Duration::from_secs(5), first)
            .await
            .expect("the oldest waiter is let through")
            .unwrap()
            .expect("room");
        assert_eq!(b.held(), 12 * MB);
        // Not a second one while the first's bytes can still come free.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut second)
                .await
                .is_err(),
            "two past the budget at once"
        );
        // The first's scan ends: its body and its room come free, and the second fits.
        drop(first);
        drop(bodies.remove(0));
        let second = tokio::time::timeout(Duration::from_secs(5), second)
            .await
            .expect("the next waiter gets room")
            .unwrap()
            .expect("room");
        assert_eq!(b.held(), 8 * MB);
        drop(second);
        drop(bodies);
        assert_eq!(b.held(), 0);
    }
}
