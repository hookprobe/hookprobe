// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One node's side of the exchange, whole: the records it sends each peer, the ones it takes,
//! the clocks it measures, and what it finds that both heard.
//!
//! [`Node`] puts [`Outbox`], [`Peers`], [`PeerClock`] and [`Together`] together, and settles
//! what none of them does alone:
//!
//! - **When to ask for a peer's clock.** At once for a new peer and when a record shows that a
//!   peer started again, then every so often. While no answer comes the questions grow
//!   rarer.
//! - **What becomes of a span whose place is not known yet**, or only poorly. It waits for the
//!   next answer, unless a good one has come since the span began: then what is left is
//!   drift, as after a long break, and no answer takes that away. When room is needed the
//!   oldest is told with the place it has, or let go and counted.
//! - **Which datagram is what**, and what is sent back.
//!
//! Every window is told to [`Together`] on this node's steady clock, so neither node needs a
//! source of common time. Each peer has room of its own: one that floods or lies takes none
//! from another.
//!
//! Nothing here opens a channel, stores a record or reads a clock. The caller hands in
//! datagrams that a peer's channel opened, and sends what [`Node::poll`] and
//! [`Node::on_datagram`] give.

use crate::clocks::{self, answer, Drifts, Measured, PeerClock, Unusable};
use crate::together::{self, HeardByBoth, Together, Window};
use crate::{Ack, Common, Declared, Detail, Field, Heard, Limits, Outbox, Peers, Position, Received, Sent, Summary, Verdict, Waits, RECORD_LEN};

/// What a node is set up with. There is no default: nothing has been measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setup {
    /// This node's key reference.
    pub origin: u32,
    pub waits: Waits,
    pub limits: Limits,
    pub drifts: Drifts,
    /// How often to ask for a peer's clock once it answers, and at least how often while it
    /// does not. It must be longer than a question and its answer take: a new question
    /// takes the place of one on its way.
    pub ask_every_us: u64,
    /// A peer's span waits until its place is known to within this.
    pub place_within_us: u64,
    pub together: together::Config,
}

/// A datagram for a peer's channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    bytes: [u8; RECORD_LEN],
    len: usize,
}

impl Frame {
    fn of(from: &[u8]) -> Frame {
        let mut bytes = [0; RECORD_LEN];
        bytes[..from.len()].copy_from_slice(from);
        Frame { bytes, len: from.len() }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    #[cfg(test)]
    pub(crate) fn of_ack(ack: &Ack) -> Frame {
        Frame::of(&ack.encode())
    }
}

/// What a datagram was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Came {
    /// A record, or nothing that can be read. Keep a record that was taken, then the
    /// [`Node::position`], and only then send what goes back.
    Record(Verdict),
    /// The peer's word on what it has of this node's.
    Ack(Heard),
    /// The peer asked for this node's clock.
    Question,
    /// The peer answered for its own.
    Clock(Result<Measured, Unusable>),
}

/// What became of the peers' spans that were taken. The counts never go down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Told with a place within [`Setup::place_within_us`].
    pub placed: u64,
    /// Told with a poorer place, because no answer would better it or room was needed.
    pub poorly: u64,
    /// Let go with none: of a life of the peer whose clock was never measured, or from before
    /// this node's own clock began.
    pub nowhere: u64,
}

/// Everything counted for one peer since it was enrolled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerStats {
    pub sent: Sent,
    pub received: Received,
    pub clock: clocks::Stats,
    pub spans: Stats,
    pub together: together::Stats,
}

/// What this node keeps for one peer. Each has room of its own, so that none can take
/// another's.
#[derive(Debug, Clone)]
struct Link<const N: usize, const K: usize, const S: usize, const W: usize> {
    epoch: u32,
    outbox: Outbox<N>,
    clock: PeerClock,
    ask_due_us: u64,
    ask_wait_us: u64,
    together: Together<K, S>,
    place_within_us: u64,
    /// Spans that wait for a place, the oldest first.
    unplaced: [Option<Declared>; W],
    stats: Stats,
}

impl<const N: usize, const K: usize, const S: usize, const W: usize> Link<N, K, S, W> {
    fn new(setup: &Setup, peer: u32, epoch: u32, now_us: u64) -> Option<Self> {
        if W == 0 || setup.ask_every_us < setup.waits.first_us {
            return None;
        }
        Some(Link {
            epoch,
            outbox: Outbox::new(setup.origin, epoch, setup.waits)?,
            clock: PeerClock::new(setup.drifts, peer, epoch)?,
            ask_due_us: now_us,
            ask_wait_us: setup.waits.first_us,
            together: Together::new(setup.together)?,
            place_within_us: setup.place_within_us,
            unplaced: [None; W],
            stats: Stats::default(),
        })
    }

    /// Tells the comparison of a span if its place is known well enough or will not be known
    /// better; when it is the `last` chance, with any place. `true` when the span is done with.
    fn tell(&mut self, d: &Declared, last: bool, sink: &mut impl FnMut(HeardByBoth)) -> bool {
        // no later answer betters a place this one left poor: what is left is drift
        let settled = |k: &clocks::Last| k.within_us <= self.place_within_us;
        let known = self.clock.last();
        let Some(w) = self.clock.window(d) else {
            // from a life of the peer that is over, or from before this node's clock began
            let never = last || known.is_some_and(|k| d.epoch < k.epoch || d.epoch == k.epoch && settled(&k));
            self.stats.nowhere += never as u64;
            return never;
        };
        if w.within_us <= self.place_within_us {
            self.stats.placed += 1;
        } else if last || known.is_some_and(|k| settled(&k) && k.at_us >= w.start_us) {
            self.stats.poorly += 1;
        } else {
            return false;
        }
        self.together.declared(d, &w, sink);
        true
    }

    /// A span the peer declared: told at once, or kept until its place is known.
    fn span(&mut self, d: &Declared, sink: &mut impl FnMut(HeardByBoth)) {
        if self.tell(d, false, sink) {
            return;
        }
        if self.unplaced.iter().all(Option::is_some) {
            if let Some(oldest) = self.unplaced[0].take() {
                self.tell(&oldest, true, sink);
            }
            self.unplaced.rotate_left(1);
        }
        if let Some(free) = self.unplaced.iter_mut().find(|u| u.is_none()) {
            *free = Some(*d);
        }
    }

    /// The clock was measured: each span that waits is looked at again, the oldest first.
    fn settle(&mut self, sink: &mut impl FnMut(HeardByBoth)) {
        let mut kept = 0;
        for at in 0..W {
            let Some(d) = self.unplaced[at].take() else { continue };
            if !self.tell(&d, false, sink) {
                self.unplaced[kept] = Some(d);
                kept += 1;
            }
        }
    }
}

/// A node with room for `P` peers, and for each of them `N` records on their way, the last `K`
/// spans of either side in `S` series, and `W` spans that wait for a place. Fixed size.
#[derive(Debug, Clone)]
pub struct Node<const P: usize, const N: usize, const K: usize, const S: usize, const W: usize> {
    setup: Setup,
    peers: Peers<P>,
    links: [Option<Link<N, K, S, W>>; P],
    own: u64,
}

impl<const P: usize, const N: usize, const K: usize, const S: usize, const W: usize> Node<P, N, K, S, W> {
    /// `None` when a part cannot be set up so, there is no room for a span to wait, or the
    /// longest time between two questions is shorter than the first wait.
    pub fn new(setup: Setup) -> Option<Self> {
        Link::<N, K, S, W>::new(&setup, 0, 0, 0)?;
        Some(Node { setup, peers: Peers::new(setup.limits)?, links: [const { None }; P], own: 0 })
    }

    /// Puts a peer in `slot`, replacing what was there. `epoch` must be higher than any this
    /// node has used towards that peer. `at` is as for [`Peers::enroll`]. `false` without that
    /// slot.
    pub fn enroll(&mut self, slot: usize, peer: u32, epoch: u32, at: Option<Position>, now_us: u64) -> bool {
        let link = Link::new(&self.setup, peer, epoch, now_us);
        if link.is_none() || !self.peers.enroll(slot, peer, at, now_us) {
            return false;
        }
        self.links[slot] = link;
        true
    }

    /// Forgets the peer in `slot` and everything kept for it.
    pub fn withdraw(&mut self, slot: usize) {
        self.peers.withdraw(slot);
        if let Some(link) = self.links.get_mut(slot) {
            *link = None;
        }
    }

    fn link(&self, slot: usize) -> Option<&Link<N, K, S, W>> {
        self.links.get(slot)?.as_ref()
    }

    /// What to keep across a restart, for each peer.
    pub fn position(&self, slot: usize) -> Option<Position> {
        self.peers.position(slot)
    }

    pub fn stats(&self, slot: usize) -> Option<PeerStats> {
        let link = self.link(slot)?;
        Some(PeerStats { sent: link.outbox.stats(), received: self.peers.stats(slot)?, clock: link.clock.stats(), spans: link.stats, together: link.together.stats() })
    }

    /// Records the peer in `slot` does not have yet.
    pub fn waiting(&self, slot: usize) -> Option<u64> {
        Some(self.link(slot)?.outbox.waiting())
    }

    /// Spans of the peer in `slot` that wait for a place.
    pub fn unplaced(&self, slot: usize) -> Option<usize> {
        Some(self.link(slot)?.unplaced.iter().flatten().count())
    }

    /// The last measurement of the clock of the peer in `slot`.
    pub fn clock(&self, slot: usize) -> Option<clocks::Last> {
        self.link(slot)?.clock.last()
    }

    /// What one of this node's receivers measured: kept for every peer, and compared with what
    /// they declared. Gives this node's own number for it.
    pub fn measured(&mut self, summary: &Summary, mut sink: impl FnMut(HeardByBoth)) -> Result<u64, Field> {
        summary.check()?;
        let number = self.own;
        self.own += 1;
        for link in self.links.iter_mut().flatten() {
            link.outbox.push(*summary)?;
            link.together.own(number, summary, &Window::steady(summary), &mut sink);
        }
        Ok(number)
    }

    /// The next datagram to send at `now_us` on this node's steady clock, and to whom. Ask
    /// until there is none.
    pub fn poll(&mut self, now_us: u64) -> Option<(usize, Frame)> {
        for (slot, link) in self.links.iter_mut().enumerate() {
            let Some(link) = link else { continue };
            if now_us >= link.ask_due_us {
                link.ask_due_us = now_us.saturating_add(link.ask_wait_us);
                link.ask_wait_us = link.ask_wait_us.saturating_mul(2).min(self.setup.ask_every_us);
                return Some((slot, Frame::of(&link.clock.ask(now_us))));
            }
            if let Some(record) = link.outbox.poll(now_us) {
                return Some((slot, Frame::of(&record)));
            }
        }
        None
    }

    /// When [`Node::poll`] has to be asked again although nothing else happens. `None` without
    /// a peer.
    pub fn due_us(&self) -> Option<u64> {
        self.links.iter().flatten().map(|l| l.outbox.due_us().map_or(l.ask_due_us, |due| due.min(l.ask_due_us))).min()
    }

    /// A datagram the channel of the peer in `slot` opened, at `now_us` on this node's steady
    /// clock, read once it was there: what it was, and what to send back. `None` when nobody is
    /// enrolled there. `common` is this node's estimate of common time, if it has one.
    pub fn on_datagram(&mut self, slot: usize, bytes: &[u8], now_us: u64, common: Option<Common>, mut sink: impl FnMut(HeardByBoth)) -> Option<(Came, Option<Frame>)> {
        let link = self.links.get_mut(slot)?.as_mut()?;
        if let Some(ack) = Ack::decode(bytes) {
            return Some((Came::Ack(link.outbox.on_ack(&ack, now_us)), None));
        }
        if let Some(back) = answer(self.setup.origin, link.epoch, bytes, now_us, now_us) {
            return Some((Came::Question, Some(Frame::of(&back))));
        }
        if bytes.len() == clocks::ANSWER_LEN {
            let told = link.clock.on_answer(bytes, now_us);
            if told.is_ok() {
                link.ask_due_us = now_us.saturating_add(self.setup.ask_every_us);
                link.ask_wait_us = self.setup.waits.first_us;
                link.settle(&mut sink);
            }
            return Some((Came::Clock(told), None));
        }
        let taken = self.peers.on_record(slot, bytes, now_us, common);
        if let Verdict::Taken(d) = &taken.verdict {
            if d.restarted {
                link.ask_due_us = now_us;
                link.ask_wait_us = self.setup.waits.first_us;
            }
            if matches!(d.summary.detail, Detail::Span { .. }) {
                link.span(d, &mut sink);
            }
        }
        Some((Came::Record(taken.verdict), taken.ack.map(|ack| Frame::of(&ack.encode()))))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::Refusal;
    use sensor_ingest::{TimeSource, Unit};
    use std::vec::Vec;

    const S: u64 = 1_000_000;
    const SETUP: Setup = Setup {
        origin: 1,
        waits: Waits { first_us: S / 10, most_us: S },
        limits: Limits { rate_per_s: 1_000, burst: 1_000, max_uncertainty_us: 0 },
        drifts: Drifts { own_ppm: 100, peer_ppm: 100 },
        ask_every_us: 10 * S,
        place_within_us: 5_000,
        together: together::Config { min_together_us: 5 * S, min_pairs: 2, gap_us: S },
    };
    type Small = Node<2, 8, 8, 2, 3>;

    /// Two nodes, the second's steady clock 700 s behind the first's.
    fn two() -> (Small, Small) {
        let (mut a, mut b) = (Small::new(SETUP).unwrap(), Small::new(Setup { origin: 2, ..SETUP }).unwrap());
        assert!(a.enroll(0, 2, 1, None, 1_000 * S) && b.enroll(1, 1, 1, None, 300 * S) && !a.enroll(2, 2, 1, None, 0));
        (a, b)
    }

    /// A span over the 3 s before `now_us`, from a node that was never told the time.
    fn span(now_us: u64) -> Summary {
        Summary { receiver: 1, start_us: 0, uncertainty_us: 0, source: TimeSource::None, steady_us: now_us - 3 * S, steady_within_us: 0, window_us: 3_000_000, centre_khz: 5_800_000, width_khz: 18_000, value_cdb: 0, uncertainty_cdb: 0, unit: Unit::CentiDbm, detail: Detail::Span { above_floor_cdb: 0, on_air_pm: Some(1_000), clipped: false } }
    }

    /// Everything either has to say at `now_us` on the first one's clock, and all that follows.
    fn talk(a: &mut Small, b: &mut Small, now_us: u64, out: &mut Vec<(char, HeardByBoth)>) -> usize {
        let mut frames = 0;
        loop {
            let (x, y) = (a.poll(now_us), b.poll(now_us - 700 * S));
            if x.is_none() && y.is_none() {
                return frames;
            }
            frames += 1;
            if let Some((0, f)) = x {
                let (_, back) = b.on_datagram(1, f.as_bytes(), now_us - 700 * S, None, |h| out.push(('b', h))).unwrap();
                back.map(|f| a.on_datagram(0, f.as_bytes(), now_us, None, |h| out.push(('a', h))));
            }
            if let Some((1, f)) = y {
                let (_, back) = a.on_datagram(0, f.as_bytes(), now_us, None, |h| out.push(('a', h))).unwrap();
                back.map(|f| b.on_datagram(1, f.as_bytes(), now_us - 700 * S, None, |h| out.push(('b', h))));
            }
        }
    }

    #[test]
    fn two_nodes_that_were_never_told_the_time_find_what_both_heard() {
        let (mut a, mut b) = two();
        let mut out = Vec::new();
        for n in 1..=4 {
            let now = 1_000 * S + 3 * S * n;
            a.measured(&span(now), |h| out.push(('a', h))).unwrap();
            b.measured(&span(now - 700 * S), |h| out.push(('b', h))).unwrap();
            talk(&mut a, &mut b, now, &mut out);
        }
        assert_eq!(out.iter().map(|(who, h)| (*who, h.peer, h.pairs)).collect::<Vec<_>>(), [('b', 1, 2), ('a', 2, 2)]);
        assert_eq!((a.waiting(0), a.unplaced(0)), (Some(0), Some(0)));
        let s = a.stats(0).unwrap();
        assert_eq!((s.spans, s.received.taken, s.clock.measured), (Stats { placed: 4, ..Stats::default() }, 4, 1));
    }

    #[test]
    fn a_break_in_the_link_loses_no_match_and_no_order() {
        let (mut a, mut b) = two();
        let mut out = Vec::new();
        let mut now = 1_000 * S;
        for _ in 0..5 {
            now += 3 * S;
            a.measured(&span(now), |h| out.push(('a', h))).unwrap();
            b.measured(&span(now - 700 * S), |h| out.push(('b', h))).unwrap();
            // nothing sent arrives
            while a.poll(now).is_some() || b.poll(now - 700 * S).is_some() {}
        }
        assert!(out.is_empty());
        for _ in 0..3 {
            now += 10 * S;
            talk(&mut a, &mut b, now, &mut out);
        }
        assert_eq!(out.len(), 2);
        // 25 s and two times 100 ppm are 5 ms: the first is told all the same
        assert_eq!((a.waiting(0), b.waiting(1), a.unplaced(0), a.stats(0).unwrap().spans), (Some(0), Some(0), Some(0), Stats { placed: 4, poorly: 1, nowhere: 0 }));
        // the same records again
        let mut old = crate::encode(&crate::Head { origin: 2, epoch: 1, number: 0, oldest: 0 }, &span(now));
        assert!(matches!(a.on_datagram(0, &old, now, None, |_| ()).unwrap().0, Came::Record(Verdict::Refused(Refusal::Repeated))));
        old[4] = 3;
        assert!(matches!(a.on_datagram(0, &old, now, None, |_| ()).unwrap().0, Came::Record(Verdict::Refused(Refusal::WrongOrigin { named: 3 }))));
    }

    #[test]
    fn a_silent_peer_is_asked_ever_more_rarely() {
        let (mut a, _) = two();
        let mut asked = Vec::new();
        let mut now = 1_000 * S;
        while now < 1_060 * S {
            now = a.due_us().unwrap().max(now);
            while let Some((0, f)) = a.poll(now) {
                assert_eq!(f.as_bytes().len(), clocks::QUESTION_LEN);
                asked.push((now - 1_000 * S) / (S / 10));
            }
        }
        assert_eq!(asked, [0, 1, 3, 7, 15, 31, 63, 127, 227, 327, 427, 527, 627]);
    }

    #[test]
    fn a_span_waits_for_its_place_and_the_oldest_makes_room() {
        let (mut a, _) = two();
        let now = 1_010 * S;
        let record = |epoch, number| crate::encode(&crate::Head { origin: 2, epoch, number, oldest: number }, &span(now - 700 * S));
        for n in 0..4 {
            assert!(matches!(a.on_datagram(0, &record(1, n), now, None, |_| ()).unwrap().0, Came::Record(Verdict::Taken(_))));
        }
        assert_eq!((a.unplaced(0).unwrap(), a.stats(0).unwrap().spans), (3, Stats { nowhere: 1, ..Stats::default() }));
        // a poor answer, 1 s on its way: they still wait, and the oldest goes with what it has
        let (_, q) = a.poll(now).unwrap();
        let back = answer(2, 1, q.as_bytes(), 310 * S, 310 * S).unwrap();
        assert!(matches!(a.on_datagram(0, &back, now + S, None, |_| ()).unwrap().0, Came::Clock(Ok(_))));
        a.on_datagram(0, &record(1, 4), now + S, None, |_| ()).unwrap();
        assert_eq!((a.unplaced(0).unwrap(), a.stats(0).unwrap().spans), (3, Stats { nowhere: 1, poorly: 1, placed: 0 }));
        // the peer starts again: it is asked at once, and what waits of the life before has no
        // place once the new one is measured
        a.on_datagram(0, &record(2, 0), now + S, None, |_| ()).unwrap();
        assert_eq!(a.due_us(), Some(now + S));
        let (_, q) = a.poll(now + S).unwrap();
        a.on_datagram(0, &answer(2, 2, q.as_bytes(), 310 * S, 310 * S).unwrap(), now + S + 10, None, |_| ()).unwrap();
        assert_eq!((a.unplaced(0).unwrap(), a.stats(0).unwrap().spans, a.due_us()), (0, Stats { nowhere: 3, poorly: 2, placed: 1 }, Some(now + 11 * S + 10)));
        a.withdraw(0);
        assert_eq!((a.due_us(), a.poll(now), a.position(0), a.waiting(0)), (None, None, None, None));
        assert!(a.on_datagram(0, &back, now, None, |_| ()).is_none());
    }

    #[test]
    fn a_set_up_that_cannot_be_is_refused() {
        assert!(Node::<1, 0, 1, 1, 1>::new(SETUP).is_none() && Node::<1, 1, 0, 1, 1>::new(SETUP).is_none() && Node::<1, 1, 1, 0, 1>::new(SETUP).is_none() && Node::<1, 1, 1, 1, 0>::new(SETUP).is_none());
        assert!(Small::new(Setup { ask_every_us: S / 10 - 1, ..SETUP }).is_none() && Small::new(Setup { drifts: Drifts { own_ppm: 0, peer_ppm: 1 }, ..SETUP }).is_none());
        assert!(Small::new(Setup { limits: Limits { burst: 0, ..SETUP.limits }, ..SETUP }).is_none());
    }

    #[test]
    fn a_node_numbers_what_it_measured() {
        let (mut a, _) = two();
        for number in 0..3 {
            assert_eq!(a.measured(&span(1_000 * S), |_| ()), Ok(number));
        }
    }

    #[test]
    fn a_span_from_before_this_nodes_clock_is_given_up_once_the_peers_is_known_well() {
        let mut a = Small::new(SETUP).unwrap();
        assert!(a.enroll(0, 2, 1, None, S) && a.clock(0).is_none() && a.clock(1).is_none());
        // the answer to the question asked at `now`, `waited` later; the peer's clock is 299 s ahead
        let answered = |a: &mut Small, now: u64, waited: u64, epoch: u32| {
            let question = loop {
                let (_, f) = a.poll(now).unwrap();
                if let Some(back) = answer(2, epoch, f.as_bytes(), now + 299 * S, now + 299 * S) {
                    break back;
                }
            };
            a.on_datagram(0, &question, now + waited, None, |_| ()).unwrap();
        };
        answered(&mut a, S, 20_000, 1);
        assert_eq!(a.clock(0).map(|k| (k.epoch, k.at_us, k.within_us > SETUP.place_within_us)), Some((1, S + 20_000, true)));
        // measured nine seconds before this node's clock began: it waits, for a better answer
        // may place it
        let old = crate::encode(&crate::Head { origin: 2, epoch: 1, number: 0, oldest: 0 }, &span(293 * S));
        a.on_datagram(0, &old, 2 * S, None, |_| ()).unwrap();
        assert_eq!((a.unplaced(0), a.stats(0).unwrap().spans), (Some(1), Stats::default()));
        answered(&mut a, 20 * S, 100, 1);
        assert_eq!((a.unplaced(0), a.stats(0).unwrap().spans), (Some(0), Stats { nowhere: 1, ..Stats::default() }));
        // one from a life of the peer that its clock is not known in waits
        let newer = crate::encode(&crate::Head { origin: 2, epoch: 2, number: 0, oldest: 0 }, &span(400 * S));
        a.on_datagram(0, &newer, 21 * S, None, |_| ()).unwrap();
        assert_eq!((a.unplaced(0), a.stats(0).unwrap().spans.nowhere), (Some(1), 1));
        // and is given up when the answer comes from the life after it
        answered(&mut a, 40 * S, 100, 3);
        assert_eq!((a.unplaced(0), a.stats(0).unwrap().spans.nowhere), (Some(0), 2));
    }
}
