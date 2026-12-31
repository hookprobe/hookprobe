// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a node keeps across a restart, and in what order it keeps and sends.
//!
//! Two things have to outlast a node's power: the number of its life (its epoch), which
//! must never be used twice towards a peer, and where it stood with each peer
//! ([`Position`]), so that it neither takes for new what it had nor calls missing what it
//! holds. [`Kept`] is both, as bytes in two copies, so that a write cut short is not read
//! as a whole one. [`Keeper`] is the order of things:
//!
//! - **A life begins with a write.** The epoch is raised in the store, in both copies,
//!   before anything is sent ([`Keeper::may_send`]). A start cut short at any byte has sent
//!   nothing, and the next one raises again. With both copies written, losing either
//!   later still does not bring an epoch back.
//! - **An answer waits for the store.** The peer lets go of what is acknowledged. So an
//!   acknowledgement is held ([`Keeper::after`]) until the position it speaks for is whole
//!   in the store, and given out then ([`Keeper::release`]). How often to write is the
//!   caller's choice between wear and how long a peer waits; one write covers every
//!   record taken until then.
//! - **What a record still has to say is kept with the position**: how many went missing
//!   before it, and that the peer started again ([`Owed`]).
//!
//! This module holds no storage and does no input or output.
//!
//! # A copy
//!
//! [`COPY_LEN`] bytes, numbers little-endian: the write's number, 1 to 2³² − 2 (4); the
//! layout, 1 (1); zero (3); this node's epoch (4); then [`PEERS`] places of 28 bytes: 0 for
//! nobody, 1 for a peer with whom nothing is known, 2 for one with a position (1); 1 when
//! the peer began another epoch of which no record was taken yet (1); zero (2); the peer's
//! key reference (4); its epoch (4); the next number (8); how many are owed as missing
//! (8). Then the write's number again (4) and CRC-32 of everything before it (4).
//!
//! A state has one form. A copy is whole only when it is, byte for byte, what [`encode`]
//! gives for what was read from it.
//!
//! # What is promised, and on what
//!
//! **If** a write changes no byte outside the copy it is aimed at, and a copy is written
//! from its first byte to its last, over a whole copy or over bytes all erased to zeros or
//! all to ones, **then** after a write cut at any byte [`load`] gives the state before the
//! write or the one being written. For anything else in a cut copy only the checksum
//! stands in the way.
//!
//! **If** what was taken is kept where it survives before the write that follows it is
//! begun, and `written` is told only of writes that were read back, **then** a peer never
//! lets go of a record this node does not hold, and no epoch is used twice. **If** the
//! node also says at each start which records of each peer it holds
//! ([`Keeper::holds`]), it takes no record twice and calls none missing that it holds.
//!
//! # What is not
//!
//! - **One copy lost can take a position back one write.** The epoch does not go back, and
//!   [`Keeper::holds`] brings the node up to its last record. What a peer that lies had
//!   set aside in between is then counted as missing.
//! - **Both copies lost** is a node that knows nothing: [`Keeper::fresh`]. It begins at epoch
//!   1 again, so every peer has to enrol it anew over a channel set up anew. It erases both
//!   copies before its first write: a write cut short over a damaged copy can make that
//!   copy whole again as it was, with peers and places from before.
//! - The checksum is against accidents, not against whoever can write the store.
//! - Records that were measured and not yet sent are not kept here; the change of epoch
//!   tells the peer.
//! - Wear. Every write is a write to the store, and the number ends at 2³² − 2.

use crate::node::Frame;
use crate::{Ack, Owed, Position};

/// The peers a copy has places for.
pub const PEERS: usize = 8;
const PLACE: usize = 28;
const PLACES: usize = 12;
/// The bytes the checksum covers.
const BODY: usize = PLACES + PLACE * PEERS + 4;
/// The bytes of one copy.
pub const COPY_LEN: usize = BODY + 4;
const LAYOUT: u8 = 1;

/// A peer this node has enrolled, and where it stands with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Known {
    pub key_ref: u32,
    pub at: Option<Position>,
}

/// What a node keeps across a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    /// The life the node is in, or was in last.
    pub epoch: u32,
    pub peers: [Option<Known>; PEERS],
}

/// CRC-32 as zlib computes it, bit by bit, as in `sensor-update`'s store.
pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= *byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// The bytes of a copy holding `kept` as write number `seq`. `None` for the numbers 0 and
/// 2³² − 1.
pub fn encode(seq: u32, kept: &Kept) -> Option<[u8; COPY_LEN]> {
    if seq == 0 || seq == u32::MAX {
        return None;
    }
    let mut out = [0u8; COPY_LEN];
    out[0..4].copy_from_slice(&seq.to_le_bytes());
    out[4] = LAYOUT;
    out[8..12].copy_from_slice(&kept.epoch.to_le_bytes());
    for (known, place) in kept.peers.iter().zip(out[PLACES..].as_chunks_mut::<PLACE>().0) {
        let Some(known) = known else { continue };
        place[0] = 1;
        place[4..8].copy_from_slice(&known.key_ref.to_le_bytes());
        if let Some(at) = known.at {
            place[0] = 2;
            place[1] = at.owed.restarted as u8;
            place[8..12].copy_from_slice(&at.epoch.to_le_bytes());
            place[12..20].copy_from_slice(&at.next.to_le_bytes());
            place[20..28].copy_from_slice(&at.owed.missing.to_le_bytes());
        }
    }
    out[BODY - 4..BODY].copy_from_slice(&seq.to_le_bytes());
    let sum = crc32(&out[..BODY]);
    out[BODY..].copy_from_slice(&sum.to_le_bytes());
    Some(out)
}

/// The write's number and the state in a copy, if the copy is whole.
pub fn decode(bytes: &[u8]) -> Option<(u32, Kept)> {
    let bytes: &[u8; COPY_LEN] = bytes.try_into().ok()?;
    let word = |from: &[u8]| u32::from_le_bytes([from[0], from[1], from[2], from[3]]);
    let long = |from: &[u8]| u64::from_le_bytes([from[0], from[1], from[2], from[3], from[4], from[5], from[6], from[7]]);
    let mut kept = Kept { epoch: word(&bytes[8..]), peers: [None; PEERS] };
    for (known, place) in kept.peers.iter_mut().zip(bytes[PLACES..].as_chunks::<PLACE>().0) {
        let owed = Owed { missing: long(&place[20..]), restarted: place[1] & 1 != 0 };
        let at = (place[0] == 2).then(|| Position { epoch: word(&place[8..]), next: long(&place[12..]), owed });
        *known = (place[0] != 0).then(|| Known { key_ref: word(&place[4..]), at });
    }
    // Whole only as the one form this state has: the layout, zeros where nothing is, the
    // number at both ends and the checksum are all in this one comparison.
    let seq = word(bytes);
    (encode(seq, &kept)? == *bytes).then_some((seq, kept))
}

/// The newest state the two copies hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loaded {
    pub kept: Kept,
    /// The number of the write that put it there.
    pub seq: u32,
    /// The copy it was read from: 0 or 1.
    pub copy: u8,
}

/// What two copies hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// one state by value: there is no heap here, and it is copied only when a write is done
#[allow(clippy::large_enum_variant)]
pub enum Read {
    /// Neither copy is whole.
    Nothing,
    /// Both are whole, and this code did not write both: their numbers are not neighbours,
    /// or the newer one has the lower epoch. Nothing is taken from either.
    Contradiction,
    Loaded(Loaded),
}

/// Read both copies. A slice of another length than [`COPY_LEN`] is a copy that is not whole.
pub fn load(copies: [&[u8]; 2]) -> Read {
    let found = |kept, seq, copy| Read::Loaded(Loaded { kept, seq, copy });
    match (decode(copies[0]), decode(copies[1])) {
        (None, None) => Read::Nothing,
        (Some((seq, kept)), None) => found(kept, seq, 0),
        (None, Some((seq, kept))) => found(kept, seq, 1),
        (Some(first), Some(second)) => {
            let (copy, newer, older) = if first.0 > second.0 { (0, first, second) } else { (1, second, first) };
            if newer.0 - older.0 != 1 || newer.1.epoch < older.1.epoch {
                return Read::Contradiction;
            }
            found(newer.1, newer.0, copy)
        }
    }
}

/// One write: these bytes to this copy, and to no other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Write {
    pub copy: u8,
    pub bytes: [u8; COPY_LEN],
}

/// Why no write is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The store holds a [`Read::Contradiction`].
    Contradiction,
    /// The state has a lower epoch than the one the store holds.
    EpochWouldFall,
    /// The store has been written 2³² − 2 times.
    Spent,
}

/// The write that stores `kept` after what was read: to the copy that does not hold the
/// newest state, or to copy 0 of a store that holds nothing.
pub fn next(read: &Read, kept: &Kept) -> Result<Write, Refusal> {
    let (copy, seq) = match read {
        Read::Nothing => (0, Some(1)),
        Read::Contradiction => return Err(Refusal::Contradiction),
        Read::Loaded(held) if kept.epoch < held.kept.epoch => return Err(Refusal::EpochWouldFall),
        Read::Loaded(held) => ((held.copy == 0) as u8, held.seq.checked_add(1)),
    };
    let bytes = seq.and_then(|seq| encode(seq, kept)).ok_or(Refusal::Spent)?;
    Ok(Write { copy, bytes })
}

/// Why a life cannot begin from what the store holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lost {
    /// The two copies contradict each other. Both have to be erased, and every peer
    /// enrolled anew.
    Contradiction,
    /// The last life had the highest number there is.
    EpochsSpent,
}

/// The order in which one life of a node keeps and sends.
#[derive(Debug, Clone)]
pub struct Keeper {
    /// What the store holds, as far as whole writes were reported.
    store: Read,
    /// Where the node stands.
    reached: Kept,
    /// Whole writes still to come before anything may be sent.
    settle: u8,
    /// What the copy that does not hold the newest state holds, once this life wrote the
    /// other one.
    older: Option<Kept>,
    /// One more write was asked for though nothing changed.
    level: bool,
    fresh: bool,
    /// The newest acknowledgement not yet given out, for each peer.
    held: [Option<Frame>; PEERS],
}

impl Keeper {
    /// Begins a life from the two copies as they were read.
    pub fn start(copies: [&[u8]; 2]) -> Result<Keeper, Lost> {
        let store = load(copies);
        let reached = match &store {
            Read::Contradiction => return Err(Lost::Contradiction),
            Read::Nothing => Kept { epoch: 1, peers: [None; PEERS] },
            Read::Loaded(l) => Kept { epoch: l.kept.epoch.checked_add(1).ok_or(Lost::EpochsSpent)?, peers: l.kept.peers },
        };
        Ok(Keeper { fresh: store == Read::Nothing, store, reached, settle: 2, older: None, level: false, held: [None; PEERS] })
    }

    /// Nothing was read: this node knows of no life before and of no peer. If it had any,
    /// each has to enrol it anew over a channel set up anew. Both copies have to be erased
    /// before the first write.
    pub fn fresh(&self) -> bool {
        self.fresh
    }

    /// The epoch of this life, and the peers to enrol with where the node stands with them.
    pub fn kept(&self) -> &Kept {
        &self.reached
    }

    /// What the two copies hold, the newer first: the next life begins from one of them,
    /// whichever is lost. `None` until this life has written a copy over a store that held
    /// something, and so knows both.
    pub fn stored(&self) -> Option<[&Kept; 2]> {
        match (&self.store, &self.older) {
            (Read::Loaded(newer), Some(older)) => Some([&newer.kept, older]),
            _ => None,
        }
    }

    /// Asks for one more write though nothing changed, so that both copies hold where the
    /// node stands. `false`, and none is asked for, when they do.
    pub fn level(&mut self) -> bool {
        let both = matches!(&self.store, Read::Loaded(l) if l.kept == self.reached) && self.older == Some(self.reached);
        self.level = !both;
        self.level
    }

    /// The epoch of this life is whole in both copies. Until then nothing is sent, and
    /// [`Keeper::after`] gives nothing out.
    pub fn may_send(&self) -> bool {
        self.settle == 0
    }

    /// Another epoch within this life, for a peer that is enrolled after the node has sent
    /// under the one before. Nothing may be sent until it is whole in both copies, as at
    /// the start. `false` when there is no higher one.
    pub fn raise(&mut self) -> bool {
        let Some(epoch) = self.reached.epoch.checked_add(1) else { return false };
        (self.reached.epoch, self.settle) = (epoch, 2);
        true
    }

    /// An acknowledgement for the peer in `slot` is held back.
    pub fn holding(&self, slot: usize) -> bool {
        self.held.get(slot).is_some_and(Option::is_some)
    }

    /// A peer was put in `slot`, with nothing known of it. `false` without that place.
    pub fn enrolled(&mut self, slot: usize, key_ref: u32) -> bool {
        let Some(place) = self.reached.peers.get_mut(slot) else { return false };
        *place = Some(Known { key_ref, at: None });
        self.held[slot] = None;
        true
    }

    pub fn withdrawn(&mut self, slot: usize) {
        if let Some(place) = self.reached.peers.get_mut(slot) {
            *place = None;
            self.held[slot] = None;
        }
    }

    /// Say at the start of a life, before the peers are enrolled, of a record of the peer
    /// in `slot` that the node holds, kept since that peer was enrolled: of every one, in
    /// any order, or of the newest alone. The power may have gone after a record was kept
    /// and before the place was: the node then stands behind that record, and neither
    /// takes it again nor calls it missing. A record the node stands behind already
    /// changes nothing.
    pub fn holds(&mut self, slot: usize, epoch: u32, number: u64) {
        let Some(Some(known)) = self.reached.peers.get_mut(slot) else { return };
        if known.at.is_none_or(|at| (at.epoch, at.next) <= (epoch, number)) {
            known.at = Some(Position { epoch, next: number.saturating_add(1), owed: Owed::default() });
        }
    }

    /// The write that is due, if the store does not hold where the node stands. Whatever
    /// was taken until now has to be kept where it survives before this write is begun.
    pub fn write(&self) -> Result<Option<Write>, Refusal> {
        let stored = matches!(&self.store, Read::Loaded(l) if l.kept == self.reached);
        if stored && self.settle == 0 && !self.level {
            return Ok(None);
        }
        next(&self.store, &self.reached).map(Some)
    }

    /// A write that [`Keeper::write`] gave is whole in the store, and was read back.
    /// `false`, and nothing changes, for any other write.
    pub fn written(&mut self, write: &Write) -> bool {
        let Some((seq, kept)) = decode(&write.bytes) else { return false };
        if next(&self.store, &kept) != Ok(*write) || kept.epoch != self.reached.epoch {
            return false;
        }
        self.older = match &self.store {
            Read::Loaded(before) => Some(before.kept),
            _ => None,
        };
        self.store = Read::Loaded(Loaded { kept, seq, copy: write.copy });
        self.settle = self.settle.saturating_sub(1);
        self.level = false;
        true
    }

    /// After a datagram from the peer in `slot` was handed to the node: where the node
    /// stands with that peer now, and what it wants sent back. Gives what may be sent at
    /// once. An acknowledgement the store does not cover yet is held, the newest in place
    /// of one held before.
    pub fn after(&mut self, slot: usize, stands: Option<Position>, back: Option<Frame>) -> Option<Frame> {
        let known = self.reached.peers.get_mut(slot)?.as_mut()?;
        known.at = stands;
        let back = back?;
        if Ack::decode(back.as_bytes()).is_none() {
            return self.may_send().then_some(back);
        }
        self.held[slot] = Some(back);
        self.take(slot)
    }

    /// An acknowledgement that was held and may be sent now, and to whom. Ask until there is
    /// none, after every [`Keeper::written`].
    pub fn release(&mut self) -> Option<(usize, Frame)> {
        (0..PEERS).find_map(|slot| Some((slot, self.take(slot)?)))
    }

    /// The acknowledgement held for `slot`, if the store covers it.
    fn take(&mut self, slot: usize) -> Option<Frame> {
        let ack = Ack::decode(self.held[slot]?.as_bytes())?;
        let known = self.reached.peers[slot]?;
        let covered = match (&self.store, known.at) {
            // nothing was taken from this peer yet, and such an answer lets go of nothing
            (_, None) => true,
            (Read::Loaded(l), Some(_)) => l.kept.peers[slot].and_then(|k| k.at.filter(|_| k.key_ref == known.key_ref)).is_some_and(|at| (at.epoch, at.next) >= (ack.epoch, ack.next)),
            _ => false,
        };
        (covered && self.may_send()).then(|| self.held[slot].take()).flatten()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::{encode as record, Detail, Head, Limits, Peers, Summary, Verdict};
    use sensor_ingest::{TimeSource, Unit};
    use std::vec::Vec;

    const PEER: u32 = 0xB2;

    fn some() -> Kept {
        let mut kept = Kept { epoch: 7, peers: [None; PEERS] };
        kept.peers[0] = Some(Known { key_ref: PEER, at: Some(Position { epoch: 3, next: 41, owed: Owed { missing: 2, restarted: true } }) });
        kept.peers[5] = Some(Known { key_ref: 9, at: None });
        kept.peers[7] = Some(Known { key_ref: u32::MAX, at: Some(Position { epoch: u32::MAX, next: u64::MAX, owed: Owed { missing: u64::MAX, restarted: false } }) });
        kept
    }

    /// A store of two copies, and a life begun from it with both start writes done.
    fn begun(store: &mut [[u8; COPY_LEN]; 2]) -> Keeper {
        let mut k = Keeper::start([&store[0], &store[1]]).unwrap();
        while !k.may_send() {
            let w = k.write().unwrap().unwrap();
            store[w.copy as usize] = w.bytes;
            assert!(k.written(&w));
        }
        k
    }

    #[test]
    fn a_copy_is_whole_in_one_form_only() {
        let copy = encode(5, &some()).unwrap();
        assert_eq!(decode(&copy), Some((5, some())));
        assert_eq!((encode(0, &some()), encode(u32::MAX, &some()), decode(&copy[1..]), decode(&[0; COPY_LEN]), decode(&[0xFF; COPY_LEN])), (None, None, None, None, None));
        for bit in 0..COPY_LEN * 8 {
            let mut other = copy;
            other[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(decode(&other), None, "bit {bit}");
        }
        // a place for nobody with something in it, a third kind of place, a byte that should
        // be zero, and a mark with more in it than the mark
        for (at, value) in [(PLACES + PLACE + 4, 1), (PLACES + PLACE, 3), (5, 1), (PLACES + 1, 3), (PLACES + 1, 2)] {
            let mut other = copy;
            other[at] = value;
            let sum = crc32(&other[..BODY]);
            other[BODY..].copy_from_slice(&sum.to_le_bytes());
            assert_eq!(decode(&other), None, "byte {at}");
        }
    }

    #[test]
    fn a_write_cut_at_any_byte_leaves_the_state_before_or_the_new_one() {
        let (before, mut new) = (some(), some());
        new.peers[0].as_mut().unwrap().at.as_mut().unwrap().next = 42;
        for erased in [None, Some(0u8), Some(0xFF)] {
            let mut store = [encode(8, &before).unwrap(), encode(9, &before).unwrap()];
            let read = load([&store[0], &store[1]]);
            let w = next(&read, &new).unwrap();
            assert_eq!((w.copy, decode(&w.bytes).unwrap().0), (0, 10));
            if let Some(fill) = erased {
                store[0] = [fill; COPY_LEN];
            }
            for cut in 0..=COPY_LEN {
                store[0][..cut].copy_from_slice(&w.bytes[..cut]);
                let Read::Loaded(l) = load([&store[0], &store[1]]) else { panic!("cut at {cut}") };
                assert_eq!(l.kept, if cut == COPY_LEN { new } else { before }, "cut at {cut}");
            }
        }
        // two copies this code did not write
        let far = [encode(8, &before).unwrap(), encode(10, &before).unwrap()];
        let back = [encode(8, &Kept { epoch: 8, ..before }).unwrap(), encode(9, &before).unwrap()];
        assert_eq!((load([&far[0], &far[1]]), load([&back[0], &back[1]])), (Read::Contradiction, Read::Contradiction));
        assert_eq!(next(&Read::Contradiction, &new), Err(Refusal::Contradiction));
        assert_eq!(next(&load([&[], &far[1]]), &Kept { epoch: 6, ..before }), Err(Refusal::EpochWouldFall));
        let last = encode(u32::MAX - 1, &before).unwrap();
        assert_eq!(next(&load([&last, &[]]), &before), Err(Refusal::Spent));
        assert!(matches!(Keeper::start([&far[0], &far[1]]), Err(Lost::Contradiction)));
        assert!(matches!(Keeper::start([&encode(1, &Kept { epoch: u32::MAX, ..before }).unwrap(), &[]]), Err(Lost::EpochsSpent)));
    }

    #[test]
    fn a_life_begins_with_its_epoch_in_both_copies_and_no_epoch_comes_twice() {
        let mut store = [[0u8; COPY_LEN]; 2];
        let k = Keeper::start([&store[0], &store[1]]).unwrap();
        assert!(k.fresh() && !k.may_send() && k.kept().epoch == 1);
        let mut k = begun(&mut store);
        assert_eq!((k.write(), k.kept().epoch, decode(&store[0]).unwrap().1.epoch, decode(&store[1]).unwrap().1.epoch), (Ok(None), 1, 1, 1));
        assert!(k.enrolled(0, PEER) && !k.enrolled(PEERS, PEER));

        // every way a start can be cut, and either copy lost after it: the epochs used go up
        let mut used = Vec::from([1]);
        for round in 0..3 {
            for cut in (0..COPY_LEN).step_by(7) {
                // this start is cut in its first write, or its second
                let mut k = Keeper::start([&store[0], &store[1]]).unwrap();
                assert!(!k.fresh());
                for write in 0..2 {
                    let w = k.write().unwrap().unwrap();
                    if write == round % 2 {
                        store[w.copy as usize][..cut].copy_from_slice(&w.bytes[..cut]);
                        break;
                    }
                    store[w.copy as usize] = w.bytes;
                    assert!(k.written(&w) && !k.may_send());
                }
            }
            let k = begun(&mut store);
            assert!(k.kept().epoch > *used.last().unwrap(), "{used:?}");
            used.push(k.kept().epoch);
            // one copy is lost
            store[round % 2] = [0xFF; COPY_LEN];
        }
        assert_eq!(used.len(), 4);
    }

    #[test]
    fn an_answer_waits_until_the_store_holds_what_it_speaks_for() {
        let limits = Limits { rate_per_s: 1_000, burst: 1_000, max_uncertainty_us: 0 };
        let floor = Summary { receiver: 0, start_us: 0, uncertainty_us: 0, source: TimeSource::None, steady_us: 0, steady_within_us: 0, window_us: 1, centre_khz: 1, width_khz: 1, value_cdb: 0, uncertainty_cdb: 0, unit: Unit::CentiDbm, detail: Detail::Floor { covered_pm: 1 } };
        let frame = |number, oldest| record(&Head { origin: PEER, epoch: 4, number, oldest }, &floor);
        let mut store = [[0u8; COPY_LEN]; 2];
        let mut k = begun(&mut store);
        k.enrolled(0, PEER);
        let mut peers = Peers::<1>::new(limits).unwrap();
        peers.enroll(0, PEER, None, 0);
        let ack = |next| Frame::of_ack(&Ack { origin: PEER, epoch: 4, next });

        // before anything is taken an answer lets go of nothing, and leaves at once
        let early = peers.on_record(0, &frame(3, 2), 0, None);
        assert_eq!(k.after(0, peers.position(0), early.ack.map(|a| Frame::of_ack(&a))), Some(ack(2)));
        // two records are taken: the answers wait, the newest in place of the older
        for number in 2..4 {
            let taken = peers.on_record(0, &frame(number, 2), 0, None);
            assert!(matches!(taken.verdict, Verdict::Taken(_)));
            assert_eq!(k.after(0, peers.position(0), taken.ack.map(|a| Frame::of_ack(&a))), None);
        }
        assert_eq!(k.release(), None);
        let w = k.write().unwrap().unwrap();
        assert!(!k.written(&Write { copy: 1 - w.copy, ..w }) && k.release().is_none());
        assert!(k.written(&w) && !k.written(&w));
        assert_eq!((k.release(), k.release(), k.write()), (Some((0, ack(4))), None, Ok(None)));
        // a repeat is answered at once: the store holds that place
        let again = peers.on_record(0, &frame(3, 2), 0, None);
        assert_eq!(k.after(0, peers.position(0), again.ack.map(|a| Frame::of_ack(&a))), Some(ack(4)));
        // nobody in that place, and no such place
        assert_eq!((k.after(1, None, Some(ack(1))), k.after(PEERS, None, Some(ack(1)))), (None, None));
        k.withdrawn(0);
        assert_eq!(k.after(0, None, Some(ack(9))), None);
    }

    #[test]
    fn an_answer_the_store_covers_waits_for_an_epoch_that_is_in_one_copy() {
        let limits = Limits { rate_per_s: 1_000, burst: 1_000, max_uncertainty_us: 0 };
        let floor = Summary { receiver: 0, start_us: 0, uncertainty_us: 0, source: TimeSource::None, steady_us: 0, steady_within_us: 0, window_us: 1, centre_khz: 1, width_khz: 1, value_cdb: 0, uncertainty_cdb: 0, unit: Unit::CentiDbm, detail: Detail::Floor { covered_pm: 1 } };
        let frame = record(&Head { origin: PEER, epoch: 4, number: 0, oldest: 0 }, &floor);
        let mut store = [[0u8; COPY_LEN]; 2];
        let mut k = begun(&mut store);
        k.enrolled(0, PEER);
        let mut peers = Peers::<1>::new(limits).unwrap();
        peers.enroll(0, PEER, None, 0);
        let ack = Frame::of_ack(&Ack { origin: PEER, epoch: 4, next: 1 });
        let taken = peers.on_record(0, &frame, 0, None);
        assert_eq!(k.after(0, peers.position(0), taken.ack.map(|a| Frame::of_ack(&a))), None);
        let w = k.write().unwrap().unwrap();
        assert!(k.written(&w));
        assert_eq!(k.release(), Some((0, ack)));

        // Another epoch within this life. The store holds that place, and still a repeat is
        // not answered: nothing leaves until the epoch is whole in both copies.
        assert!(k.raise() && !k.may_send());
        let again = peers.on_record(0, &frame, 0, None);
        assert_eq!(k.after(0, peers.position(0), again.ack.map(|a| Frame::of_ack(&a))), None);
        assert!(k.holding(0) && k.release().is_none());
        let first = k.write().unwrap().unwrap();
        assert!(k.written(&first) && !k.may_send());
        assert_eq!(k.release(), None);
        let second = k.write().unwrap().unwrap();
        assert!(second.copy != first.copy && k.written(&second) && k.may_send());
        assert_eq!((k.release(), k.release()), (Some((0, ack)), None));
    }

    #[test]
    fn what_a_record_still_has_to_say_outlasts_a_restart() {
        let limits = Limits { rate_per_s: 1_000, burst: 1_000, max_uncertainty_us: 0 };
        let floor = Summary { receiver: 0, start_us: 0, uncertainty_us: 0, source: TimeSource::None, steady_us: 0, steady_within_us: 0, window_us: 1, centre_khz: 1, width_khz: 1, value_cdb: 0, uncertainty_cdb: 0, unit: Unit::CentiDbm, detail: Detail::Floor { covered_pm: 1 } };
        let frame = |epoch, number, oldest| record(&Head { origin: PEER, epoch, number, oldest }, &floor);
        let mut store = [[0u8; COPY_LEN]; 2];
        let mut k = begun(&mut store);
        k.enrolled(0, PEER);
        let mut peers = Peers::<1>::new(limits).unwrap();
        peers.enroll(0, PEER, None, 0);
        peers.on_record(0, &frame(4, 0, 0), 0, None);
        // the peer overwrote three; the one that shows it comes out of its turn
        let early = peers.on_record(0, &frame(4, 5, 4), 0, None);
        k.after(0, peers.position(0), early.ack.map(|a| Frame::of_ack(&a)));
        let w = k.write().unwrap().unwrap();
        store[w.copy as usize] = w.bytes;
        assert!(k.written(&w));

        // the power goes; the next life says what the last one owed
        let k = begun(&mut store);
        let at = k.kept().peers[0].unwrap().at;
        assert_eq!(at, Some(Position { epoch: 4, next: 4, owed: Owed { missing: 3, restarted: false } }));
        let mut peers = Peers::<1>::new(limits).unwrap();
        peers.enroll(0, PEER, at, 0);
        let Verdict::Taken(d) = peers.on_record(0, &frame(4, 4, 4), 0, None).verdict else { panic!() };
        assert_eq!((d.missing_before, d.restarted, peers.position(0).unwrap().owed), (3, false, Owed::default()));
        // the power goes after a record was kept and before its place was
        let mut k = begun(&mut store);
        k.holds(0, 4, 6);
        k.holds(0, 4, 5);
        k.holds(0, 3, 9);
        k.holds(1, 4, 9);
        assert_eq!(k.kept().peers[0].unwrap().at, Some(Position { epoch: 4, next: 7, owed: Owed::default() }));
        // and so with a peer that started again
        peers.on_record(0, &frame(5, 1, 0), 0, None);
        let at = peers.position(0);
        assert_eq!(at.unwrap().owed, Owed { missing: 0, restarted: true });
        let mut peers = Peers::<1>::new(limits).unwrap();
        peers.enroll(0, PEER, at, 0);
        let Verdict::Taken(d) = peers.on_record(0, &frame(5, 0, 0), 0, None).verdict else { panic!() };
        assert!(d.restarted);
    }
    #[test]
    fn an_answer_held_for_a_peer_that_is_gone_or_enrolled_anew_never_leaves() {
        let limits = Limits { rate_per_s: 1_000, burst: 1_000, max_uncertainty_us: 0 };
        let floor = Summary { receiver: 0, start_us: 0, uncertainty_us: 0, source: TimeSource::None, steady_us: 0, steady_within_us: 0, window_us: 1, centre_khz: 1, width_khz: 1, value_cdb: 0, uncertainty_cdb: 0, unit: Unit::CentiDbm, detail: Detail::Floor { covered_pm: 1 } };
        for anew in [true, false] {
            let mut store = [[0u8; COPY_LEN]; 2];
            let mut k = begun(&mut store);
            k.enrolled(0, PEER);
            let mut peers = Peers::<1>::new(limits).unwrap();
            peers.enroll(0, PEER, None, 0);
            let taken = peers.on_record(0, &record(&Head { origin: PEER, epoch: 4, number: 0, oldest: 0 }, &floor), 0, None);
            assert!(matches!(taken.verdict, Verdict::Taken(_)));
            assert_eq!(k.after(0, peers.position(0), taken.ack.map(|a| Frame::of_ack(&a))), None);
            // the peer is enrolled anew, or withdrawn, before the store held that place
            if anew {
                assert!(k.enrolled(0, PEER));
            } else {
                k.withdrawn(0);
            }
            while let Some(w) = k.write().unwrap() {
                store[w.copy as usize] = w.bytes;
                assert!(k.written(&w));
            }
            assert_eq!((k.release(), k.kept().peers[0].and_then(|p| p.at)), (None, None), "anew: {anew}");
        }
    }

    #[test]
    fn the_checksum_and_the_form_of_a_copy_are_the_ones_stated() {
        // zlib's, over the digits its check value is stated for
        assert_eq!((crc32(b"123456789"), crc32(b"")), (0xCBF4_3926, 0));
        // twelve bytes, eight places of 28, four more, and the checksum
        assert_eq!((BODY, COPY_LEN), (240, 244));
        let copy = encode(5, &some()).unwrap();
        assert_eq!(copy[240..], crc32(&copy[..240]).to_le_bytes());
    }
}
