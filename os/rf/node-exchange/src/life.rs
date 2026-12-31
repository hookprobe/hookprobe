// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One life of a node, from what its store holds to what it leaves there.
//!
//! [`Node`] says what to send, and [`Keeper`] what may be sent and what has to be written
//! first. Each alone leaves the order of things to the caller. Here the two are one, and
//! the order is not the caller's to get wrong:
//!
//! - **A life begins from the two copies** ([`Start::read`]). A store that holds a life
//!   before is resumed: the caller says which records it holds ([`Start::holds`]), and the
//!   peers are put back where the node stood with them ([`Start::resume`]). A store that
//!   holds nothing is begun anew, and only over two erased copies ([`Start::anew`]).
//! - **Nothing leaves until the epoch is whole in both copies**: [`Life::poll`] gives
//!   nothing, and what a datagram asks to be sent back is held or dropped.
//! - **An acknowledgement leaves after the write that covers it**, by [`Life::poll`], ahead
//!   of anything else.
//! - **A peer may be enrolled while the node runs** ([`Life::enroll`]). Once the node has
//!   sent anything in this epoch, that takes another epoch, written to both copies before
//!   anything leaves again: the numbers of the epoch before may have been used towards
//!   that peer.
//!
//! What stays the caller's: to keep a record it took where it survives before it does the
//! write [`Life::write`] names, to write those bytes to that copy and no other, and to
//! tell [`Life::written`] only of a write it read back.
//!
//! Nothing here opens a channel, holds a store or reads a clock.

use crate::kept::{Keeper, Kept, Lost, Refusal, Write, COPY_LEN, PEERS};
use crate::node::{Came, Frame, Node, Setup};
use crate::together::HeardByBoth;
use crate::{Common, Field, Summary};

/// What the store held when the node started, before its life begins.
#[derive(Debug, Clone)]
pub struct Start {
    keeper: Keeper,
}

/// Why a life did not begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotBegun {
    /// The node cannot be set up so, it has more places than a copy has room for, or the
    /// store names a peer in a place this node does not have.
    Setup,
    /// The store holds a life before this one: [`Start::resume`] it.
    Known,
    /// The store holds nothing: [`Start::anew`].
    Unknown,
    /// A copy is not [`COPY_LEN`] bytes all zeros or all ones. Read the store again once
    /// both are erased.
    NotErased,
}

impl Start {
    /// From the two copies as they were read.
    pub fn read(copies: [&[u8]; 2]) -> Result<Start, Lost> {
        Keeper::start(copies).map(|keeper| Start { keeper })
    }

    /// Nothing was read. If this node had peers, each has to enrol it anew over a channel
    /// set up anew.
    pub fn fresh(&self) -> bool {
        self.keeper.fresh()
    }

    /// The epoch this life will have, and the peers the store names with where the node
    /// stood with them.
    pub fn kept(&self) -> &Kept {
        self.keeper.kept()
    }

    /// A record of the peer in `slot` that the node holds, as for [`Keeper::holds`]: every
    /// one kept since that peer was enrolled, in any order, or the newest alone.
    pub fn holds(&mut self, slot: usize, epoch: u32, number: u64) {
        self.keeper.holds(slot, epoch, number);
    }

    /// The life after the one in the store, with its peers where the node stood with them.
    pub fn resume<const P: usize, const N: usize, const K: usize, const S: usize, const W: usize>(self, setup: Setup, now_us: u64) -> Result<Life<P, N, K, S, W>, NotBegun> {
        if self.fresh() {
            return Err(NotBegun::Unknown);
        }
        let mut life = Life::of(setup, self.keeper)?;
        let kept = *life.keeper.kept();
        for (slot, known) in kept.peers.iter().enumerate() {
            let Some(known) = known else { continue };
            if !life.node.enroll(slot, known.key_ref, kept.epoch, known.at, now_us) {
                return Err(NotBegun::Setup);
            }
        }
        Ok(life)
    }

    /// The first life of a node that knows nothing, with no peer. `erased` is the two
    /// copies as they are now.
    pub fn anew<const P: usize, const N: usize, const K: usize, const S: usize, const W: usize>(self, setup: Setup, erased: [&[u8]; 2]) -> Result<Life<P, N, K, S, W>, NotBegun> {
        if !self.fresh() {
            return Err(NotBegun::Known);
        }
        // a write cut short over bytes that are not erased can make an old copy whole again
        if !erased.iter().all(|copy| copy.len() == COPY_LEN && (copy.iter().all(|b| *b == 0) || copy.iter().all(|b| *b == 0xFF))) {
            return Err(NotBegun::NotErased);
        }
        Life::of(setup, self.keeper)
    }
}

/// Why a peer was not enrolled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotEnrolled {
    /// There is no such place.
    NoPlace,
    /// The node has spoken in the highest epoch there is.
    EpochsSpent,
}

/// One life of a node: a [`Node`] that sends only what its store lets it.
#[derive(Debug, Clone)]
pub struct Life<const P: usize, const N: usize, const K: usize, const S: usize, const W: usize> {
    node: Node<P, N, K, S, W>,
    keeper: Keeper,
    /// Something left in the epoch the keeper has now.
    spoke: bool,
}

impl<const P: usize, const N: usize, const K: usize, const S: usize, const W: usize> Life<P, N, K, S, W> {
    fn of(setup: Setup, keeper: Keeper) -> Result<Self, NotBegun> {
        let room = P <= PEERS && keeper.kept().peers.iter().skip(P).all(Option::is_none);
        let node = Node::new(setup).filter(|_| room).ok_or(NotBegun::Setup)?;
        Ok(Life { node, keeper, spoke: false })
    }

    /// Puts a peer in `slot` with nothing known of it, replacing what was there. Once
    /// anything has left in this epoch the peer gets another, and nothing leaves until
    /// that one is whole in both copies.
    pub fn enroll(&mut self, slot: usize, peer: u32, now_us: u64) -> Result<(), NotEnrolled> {
        if slot >= P {
            return Err(NotEnrolled::NoPlace);
        }
        if self.spoke {
            if !self.keeper.raise() {
                return Err(NotEnrolled::EpochsSpent);
            }
            self.spoke = false;
        }
        if !self.node.enroll(slot, peer, self.keeper.kept().epoch, None, now_us) || !self.keeper.enrolled(slot, peer) {
            return Err(NotEnrolled::NoPlace);
        }
        Ok(())
    }

    /// Forgets the peer in `slot`, everything kept for it and what was held back for it.
    pub fn withdraw(&mut self, slot: usize) {
        self.node.withdraw(slot);
        self.keeper.withdrawn(slot);
    }

    /// As [`Node::measured`].
    pub fn measured(&mut self, summary: &Summary, sink: impl FnMut(HeardByBoth)) -> Result<u64, Field> {
        self.node.measured(summary, sink)
    }

    /// As [`Node::on_datagram`]. What comes back with it may be sent at once. An
    /// acknowledgement the store does not cover yet is held, and comes from
    /// [`Life::poll`] after the write. A record that was taken has to be kept where it
    /// survives before that write is begun.
    pub fn on_datagram(&mut self, slot: usize, bytes: &[u8], now_us: u64, common: Option<Common>, sink: impl FnMut(HeardByBoth)) -> Option<(Came, Option<Frame>)> {
        let (came, back) = self.node.on_datagram(slot, bytes, now_us, common, sink)?;
        let back = self.keeper.after(slot, self.node.position(slot), back);
        self.spoke |= back.is_some();
        Some((came, back))
    }

    /// The next datagram to send, and to whom: an acknowledgement that waited for the
    /// store, or what [`Node::poll`] gives. Nothing until the epoch is whole in both
    /// copies. Ask until there is none, and after every [`Life::written`].
    pub fn poll(&mut self, now_us: u64) -> Option<(usize, Frame)> {
        if !self.keeper.may_send() {
            return None;
        }
        let out = self.keeper.release().or_else(|| self.node.poll(now_us));
        self.spoke |= out.is_some();
        out
    }

    /// When [`Life::poll`] has to be asked again although nothing else happens. `None`
    /// without a peer, and while a write has to come first.
    pub fn due_us(&self) -> Option<u64> {
        self.keeper.may_send().then(|| self.node.due_us()).flatten()
    }

    /// The write that is due, if the store does not hold where the node stands.
    pub fn write(&self) -> Result<Option<Write>, Refusal> {
        self.keeper.write()
    }

    /// That write is in the store, and was read back. `false` for any other write.
    pub fn written(&mut self, write: &Write) -> bool {
        self.keeper.written(write)
    }

    /// The epoch is whole in both copies.
    pub fn may_send(&self) -> bool {
        self.keeper.may_send()
    }

    /// The epoch a peer enrolled now would be sent records under.
    pub fn epoch(&self) -> u32 {
        self.keeper.kept().epoch
    }

    /// What the two copies of the store hold, once both are known. A record is let go of
    /// only when both stand past it ([`Ring::release`](crate::held::Ring::release)).
    pub fn stored(&self) -> Option<[&Kept; 2]> {
        self.keeper.stored()
    }

    /// Asks for one more write though nothing changed, so that both copies hold where the
    /// node stands and what it holds can be let go of. `false` when they do.
    pub fn level(&mut self) -> bool {
        self.keeper.level()
    }

    /// An acknowledgement for the peer in `slot` waits for the store.
    pub fn holds_answer(&self, slot: usize) -> bool {
        self.keeper.holding(slot)
    }

    /// The node, to read what it knows. What it would send comes through this life only.
    pub fn node(&self) -> &Node<P, N, K, S, W> {
        &self.node
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::clocks::Drifts;
    use crate::kept::decode;
    use crate::{encode as record, together, Ack, Detail, Head, Limits, Verdict, Waits};
    use sensor_ingest::{TimeSource, Unit};

    const OWN: u32 = 0xA1;
    const PEER: u32 = 0xB2;
    type L = Life<2, 4, 2, 2, 2>;

    fn setup() -> Setup {
        Setup {
            origin: OWN,
            waits: Waits { first_us: 100_000, most_us: 800_000 },
            limits: Limits { rate_per_s: 1_000, burst: 1_000, max_uncertainty_us: 0 },
            drifts: Drifts { own_ppm: 100, peer_ppm: 100 },
            ask_every_us: 2_000_000,
            place_within_us: 5_000,
            together: together::Config { min_together_us: 1_000_000, min_pairs: 2, gap_us: 1_000_000 },
        }
    }

    fn floor() -> Summary {
        Summary { receiver: 0, start_us: 0, uncertainty_us: 0, source: TimeSource::None, steady_us: 0, steady_within_us: 0, window_us: 1, centre_khz: 1, width_khz: 1, value_cdb: 0, uncertainty_cdb: 0, unit: Unit::CentiDbm, detail: Detail::Floor { covered_pm: 1 } }
    }

    /// Every write that is due, done whole.
    fn store_all(life: &mut L, store: &mut [[u8; COPY_LEN]; 2]) -> u32 {
        let mut writes = 0;
        while let Some(w) = life.write().unwrap() {
            store[w.copy as usize] = w.bytes;
            // the write to the other copy was not asked for, and this one counts once
            assert!(!life.written(&crate::kept::Write { copy: 1 - w.copy, ..w }));
            assert!(life.written(&w) && !life.written(&w));
            writes += 1;
        }
        writes
    }

    fn begun(store: &mut [[u8; COPY_LEN]; 2]) -> L {
        let start = Start::read([&store[0], &store[1]]).unwrap();
        let mut life: L = if start.fresh() { start.anew(setup(), [&store[0], &store[1]]).unwrap() } else { start.resume(setup(), 0).unwrap() };
        store_all(&mut life, store);
        life
    }

    #[test]
    fn a_life_begins_anew_over_erased_copies_only_and_resumes_only_what_was_kept() {
        let mut store = [[0u8; COPY_LEN]; 2];
        let start = || Start::read([&[0u8; COPY_LEN], &[0xFFu8; COPY_LEN]]).unwrap();
        assert!(start().fresh());
        assert_eq!(start().resume::<2, 4, 2, 2, 2>(setup(), 0).err(), Some(NotBegun::Unknown));
        // one byte that is not erased, a copy of mixed zeros and ones, and no store at all
        let (mut one, mut mixed) = ([0u8; COPY_LEN], [0u8; COPY_LEN]);
        (one[COPY_LEN - 1], mixed[0]) = (1, 0xFF);
        for dirty in [[&one[..], &store[1][..]], [&store[0][..], &mixed[..]], [&[][..], &store[1][..]]] {
            assert_eq!(start().anew::<2, 4, 2, 2, 2>(setup(), dirty).err(), Some(NotBegun::NotErased));
        }
        assert_eq!(start().anew::<2, 4, 2, 2, 2>(Setup { ask_every_us: 1, ..setup() }, [&store[0], &store[1]]).err(), Some(NotBegun::Setup));
        assert_eq!(start().anew::<9, 4, 2, 2, 2>(setup(), [&store[0], &store[1]]).err(), Some(NotBegun::Setup));

        let mut life = begun(&mut store);
        assert_eq!((life.epoch(), life.enroll(1, PEER, 0), life.enroll(2, PEER, 0)), (1, Ok(()), Err(NotEnrolled::NoPlace)));
        store_all(&mut life, &mut store);

        let known = || Start::read([&store[0], &store[1]]).unwrap();
        assert!(!known().fresh() && known().kept().epoch == 2);
        assert_eq!(known().anew::<2, 4, 2, 2, 2>(setup(), [&[0u8; COPY_LEN], &[0u8; COPY_LEN]]).err(), Some(NotBegun::Known));
        // a node with one place cannot take up a store that names a peer in the second
        assert_eq!(known().resume::<1, 4, 2, 2, 2>(setup(), 0).err(), Some(NotBegun::Setup));
        let life: L = known().resume(setup(), 0).unwrap();
        assert_eq!((life.epoch(), life.may_send(), life.node().waiting(1), life.node().waiting(0)), (2, false, Some(0), None));
    }

    #[test]
    fn nothing_leaves_before_the_epoch_is_kept_and_an_answer_waits_for_its_place() {
        let mut store = [[0u8; COPY_LEN]; 2];
        let start = Start::read([&store[0], &store[1]]).unwrap();
        let mut life: L = start.anew(setup(), [&store[0], &store[1]]).unwrap();
        life.enroll(0, PEER, 0).unwrap();
        life.measured(&floor(), |_| ()).unwrap();
        let frame = |number| record(&Head { origin: PEER, epoch: 4, number, oldest: 0 }, &floor());

        // a record is taken while the epoch is in one copy: nothing comes back, nothing leaves
        let w = life.write().unwrap().unwrap();
        store[w.copy as usize] = w.bytes;
        assert!(life.written(&w) && !life.may_send());
        let (came, back) = life.on_datagram(0, &frame(0), 0, None, |_| ()).unwrap();
        assert!(matches!(came, Came::Record(Verdict::Taken(_))) && back.is_none() && life.holds_answer(0));
        assert_eq!((life.poll(0), life.due_us()), (None, None));

        // both copies hold the epoch and the place: the answer leaves first, then the rest
        assert!(store_all(&mut life, &mut store) >= 1 && life.may_send() && life.due_us().is_some());
        assert_eq!(decode(&store[0]).unwrap().1.epoch, decode(&store[1]).unwrap().1.epoch);
        let (slot, first) = life.poll(0).unwrap();
        assert_eq!((slot, Ack::decode(first.as_bytes())), (0, Some(Ack { origin: PEER, epoch: 4, next: 1 })));
        assert!(!life.holds_answer(0) && life.poll(0).is_some());
        while life.poll(0).is_some() {}

        // the next answer waits for its own write
        let (_, back) = life.on_datagram(0, &frame(1), 0, None, |_| ()).unwrap();
        assert!(back.is_none() && life.poll(0).is_none());
        assert_eq!(store_all(&mut life, &mut store), 1);
        assert_eq!(life.poll(0).and_then(|(_, f)| Ack::decode(f.as_bytes())).map(|a| a.next), Some(2));
    }

    #[test]
    fn a_record_kept_is_let_go_of_only_when_both_copies_stand_past_it() {
        use crate::held::{decode as entry, NotYet, Ring, What, PLACE_LEN};
        let mut store = [[0u8; COPY_LEN]; 2];
        let mut places = [[0u8; PLACE_LEN]; 2];
        let mut ring: Ring<2> = Ring::read([&places[0], &places[1]]);
        let start = Start::read([&store[0], &store[1]]).unwrap();
        let mut life: L = start.anew(setup(), [&store[0], &store[1]]).unwrap();
        life.enroll(0, PEER, 0).unwrap();
        // one copy written over a store that held nothing: the other is not known
        let w = life.write().unwrap().unwrap();
        store[w.copy as usize] = w.bytes;
        assert!(life.stored().is_none() && life.written(&w) && life.stored().is_none());
        store_all(&mut life, &mut store);
        assert!(life.stored().is_some_and(|[newer, older]| newer == older) && !life.level());

        // a record is taken and kept, and then the place the node stands at
        let frame = record(&Head { origin: PEER, epoch: 4, number: 0, oldest: 0 }, &floor());
        let (Came::Record(Verdict::Taken(taken)), _) = life.on_datagram(0, &frame, 0, None, |_| ()).unwrap() else { panic!() };
        let put = ring.put(0, &taken).unwrap();
        places[put.place] = put.bytes;
        assert!(ring.written(&put, &places[put.place]));
        assert_eq!(ring.release(put.place, life.stored().unwrap()), Err(NotYet::NotStored));
        assert_eq!(store_all(&mut life, &mut store), 1);
        // one copy stands past it, and nothing asks for another write
        assert_eq!(ring.release(put.place, life.stored().unwrap()), Err(NotYet::NotStored));
        assert_eq!(life.write(), Ok(None));
        // until it is asked for: then both do, and losing either changes nothing
        assert!(life.level());
        assert_eq!(store_all(&mut life, &mut store), 1);
        assert!(!life.level() && life.write() == Ok(None));
        for lost in 0..2 {
            let mut one = store;
            one[lost] = [0xFF; COPY_LEN];
            let next = Start::read([&one[0], &one[1]]).unwrap();
            assert_eq!(next.kept().peers[0].and_then(|k| k.at).map(|at| (at.epoch, at.next)), Some((4, 1)));
        }
        assert_eq!(entry(&places[put.place]).map(|e| e.what), Some(What::Record(taken)));
        assert_eq!(ring.release(put.place, life.stored().unwrap()), Ok(()));

        // the next life knows one copy until it has written the other
        let life = begun(&mut store);
        assert!(life.stored().is_some_and(|[newer, older]| newer == older && newer.epoch == life.epoch()));
    }

    #[test]
    fn a_peer_enrolled_after_the_node_spoke_gets_another_epoch() {
        let mut store = [[0u8; COPY_LEN]; 2];
        let mut life = begun(&mut store);
        // before anything left, as often as one likes
        for _ in 0..3 {
            life.enroll(0, PEER, 0).unwrap();
        }
        assert_eq!((life.epoch(), store_all(&mut life, &mut store), life.may_send()), (1, 1, true));
        // a question for the peer's clock leaves
        assert!(life.poll(0).is_some());
        while life.poll(0).is_some() {}

        // a second peer: another epoch, and nothing leaves until both copies hold it
        life.enroll(1, 0xC3, 0).unwrap();
        assert_eq!((life.epoch(), life.may_send(), life.poll(0)), (2, false, None));
        let w = life.write().unwrap().unwrap();
        store[w.copy as usize] = w.bytes;
        assert!(life.written(&w) && !life.may_send() && life.poll(0).is_none());
        assert_eq!(store_all(&mut life, &mut store), 1);
        assert_eq!((decode(&store[0]).unwrap().1.epoch, decode(&store[1]).unwrap().1.epoch), (2, 2));
        // the new peer is asked for its clock, under the new epoch; a third comes free again
        assert_eq!(life.poll(0).map(|(slot, _)| slot), Some(1));
        while life.poll(0).is_some() {}
        life.withdraw(0);
        life.enroll(0, PEER, 0).unwrap();
        assert_eq!(life.epoch(), 3);
        life.enroll(0, PEER, 0).unwrap();
        assert_eq!(life.epoch(), 3);

        // the next life is above every epoch of this one, whichever copy is lost
        store_all(&mut life, &mut store);
        for lost in 0..2 {
            let mut after = store;
            after[lost] = [0xFF; COPY_LEN];
            assert_eq!(Start::read([&after[0], &after[1]]).unwrap().kept().epoch, 4);
        }
    }

    #[test]
    fn a_node_that_only_answered_has_spoken_too() {
        let mut store = [[0u8; COPY_LEN]; 2];
        let mut life = begun(&mut store);
        life.enroll(0, PEER, 0).unwrap();
        store_all(&mut life, &mut store);
        let mut asks = crate::clocks::PeerClock::new(setup().drifts, OWN, 1).unwrap();
        let (came, back) = life.on_datagram(0, &asks.ask(0), 0, None, |_| ()).unwrap();
        assert!(matches!(came, Came::Question) && back.is_some());
        // the answer named the epoch, so the next peer gets another
        life.enroll(1, 0xC3, 0).unwrap();
        assert_eq!(life.epoch(), 2);
    }

    #[test]
    fn what_was_measured_is_numbered_from_zero() {
        let mut life = begun(&mut [[0u8; COPY_LEN]; 2]);
        for number in 0..3 {
            assert_eq!(life.measured(&floor(), |_| ()), Ok(number));
        }
    }
}
