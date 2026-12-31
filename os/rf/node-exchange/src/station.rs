// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A node with the store it lives from: what to write next, in the one order that is safe.
//!
//! [`Life`] is a node that sends only what the two copies of its store let it, and
//! [`Ring`] is the places its records are kept in. Between the two there is still an
//! order: a record goes into its place before the copy that stands past it is written; a
//! place is marked before the copy that names another enrolment; a spent place is erased
//! before it is written. Here the two are one, and the order is [`Station::todo`]: the one
//! thing to write or erase next, or nothing.
//!
//! - **A start reads both** ([`Begin::read`]) and says to the life what the places hold
//!   ([`Begin::resume`]). A node that knows nothing begins only once what its places held
//!   has been handed on and let go of ([`Begin::left`], [`Begin::forget`], [`Begin::anew`]).
//! - **Who the peers are is in both copies before a record is taken.** After a start, and
//!   after a place changed hands, the store is written until both copies hold the same.
//!   With it in one copy only, losing that copy would leave records of a peer the node
//!   no longer knows, or knows as it was enrolled before.
//! - **One record at a time.** A record is handed to the node only when a place is free
//!   and no record or mark is waiting to be written; otherwise [`Station::on_datagram`] says
//!   [`NotNow`], takes nothing, and the same datagram can be handed in again.
//! - **A record is let go of through [`Station::release`]**, which holds it to both copies
//!   of the store and asks for the write that brings them up when one is behind.
//!
//! What stays the caller's: to do what [`Station::todo`] names, to those bytes and that
//! place or copy and no other; to read it back and say what came back; to hand records on.
//!
//! Nothing here opens a channel, holds a store or reads a clock.

use crate::held::{NotPut, NotYet, Ring, Write as PlaceWrite};
use crate::kept::{Kept, Lost, Refusal, Write as CopyWrite, PEERS};
use crate::life::{Life, NotBegun, NotEnrolled, Start};
use crate::node::{Came, Frame, Node, Setup};
use crate::together::HeardByBoth;
use crate::{head, Common, Declared, Field, Summary, Verdict};

/// What the store and the places held when the node started.
#[derive(Debug, Clone)]
pub struct Begin<const R: usize> {
    start: Start,
    ring: Ring<R>,
}

/// Why a station did not begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotStarted {
    Life(NotBegun),
    /// The node knows nothing and its places still hold entries: hand them on and
    /// [`Begin::forget`] them first.
    RecordsHeld,
}

impl<const R: usize> Begin<R> {
    /// From the two copies and the places as they were read.
    pub fn read(copies: [&[u8]; 2], places: [&[u8]; R]) -> Result<Self, Lost> {
        Ok(Begin { start: Start::read(copies)?, ring: Ring::read(places) })
    }

    /// The store held nothing. If this node had peers, each has to enrol it anew over a
    /// channel set up anew.
    pub fn fresh(&self) -> bool {
        self.start.fresh()
    }

    /// The epoch this life will have, and the peers the store names.
    pub fn kept(&self) -> &Kept {
        self.start.kept()
    }

    /// The place of the oldest entry the places hold. For a node that knows nothing: no
    /// enrolment it has is a record's, so each is handed on and let go of before it begins.
    pub fn left(&self) -> Option<usize> {
        self.ring.oldest()
    }

    /// Lets go of the entry in a place. Only for a node that knows nothing.
    pub fn forget(&mut self, place: usize) -> bool {
        self.fresh() && self.ring.forget(place)
    }

    /// The life after the one in the store. The node stands behind every record its
    /// places hold of a peer since that peer was enrolled.
    pub fn resume<const P: usize, const N: usize, const K: usize, const S: usize, const W: usize>(mut self, setup: Setup, now_us: u64) -> Result<Station<P, N, K, S, W, R>, NotStarted> {
        for (slot, epoch, number) in self.ring.holds() {
            self.start.holds(slot, epoch, number);
        }
        let life = self.start.resume(setup, now_us).map_err(NotStarted::Life)?;
        Ok(Station { life, ring: self.ring, taken: None, mark: None, both: true })
    }

    /// The first life of a node that knows nothing, with no peer. `erased` is the two
    /// copies as they are now. Places that are not erased come first in
    /// [`Station::todo`].
    pub fn anew<const P: usize, const N: usize, const K: usize, const S: usize, const W: usize>(self, setup: Setup, erased: [&[u8]; 2]) -> Result<Station<P, N, K, S, W, R>, NotStarted> {
        if self.fresh() && self.ring.entries() > 0 {
            return Err(NotStarted::RecordsHeld);
        }
        let life = self.start.anew(setup, erased).map_err(NotStarted::Life)?;
        Ok(Station { life, ring: self.ring, taken: None, mark: None, both: true })
    }
}

/// The one thing to do next. Do it, read back what the place or copy holds, and tell
/// [`Station::done`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// one write by value: there is no heap here
#[allow(clippy::large_enum_variant)]
pub enum Todo {
    /// Erase this place of the records, to all zeros or all ones.
    Erase { place: usize },
    /// Write these bytes to this place of the records.
    Place(PlaceWrite),
    /// Write these bytes to this copy of the node's store.
    Copy(CopyWrite),
}

/// Why nothing was taken from a datagram, or a peer's place was left as it is. Nothing
/// changed: do what [`Station::todo`] names, or hand records on, and ask again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotNow {
    /// A record that was taken, or the mark of another enrolment, is waiting to be
    /// written; or, for a record, the two copies of the store do not yet hold the same.
    Busy,
    /// No place is free.
    Full,
}

/// Why a peer was not enrolled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Wait(NotNow),
    Enrol(NotEnrolled),
}

/// A node, the two copies of its store and the places of its records, as one.
#[derive(Debug, Clone)]
pub struct Station<const P: usize, const N: usize, const K: usize, const S: usize, const W: usize, const R: usize> {
    life: Life<P, N, K, S, W>,
    ring: Ring<R>,
    /// A record the node took that is not in a place yet, and whose it is.
    taken: Option<(usize, Declared)>,
    /// A peer's place that got another enrolment and is not marked yet.
    mark: Option<usize>,
    /// Since the start, or since a place changed hands, the two copies of the store have
    /// not held the same.
    both: bool,
}

impl<const P: usize, const N: usize, const K: usize, const S: usize, const W: usize, const R: usize> Station<P, N, K, S, W, R> {
    /// A record or a mark has to be written before a record is taken or a place changes
    /// hands. Several places may change hands before the store is written.
    fn busy(&self) -> bool {
        self.taken.is_some() || self.mark_due().is_some()
    }

    /// The mark that is still to be written, or why it cannot be. A mark is owed only
    /// while records of the enrolment before are in a place.
    fn mark_due(&self) -> Option<Result<PlaceWrite, NotPut>> {
        self.ring.enrolled(self.mark?).transpose()
    }

    /// With the records it was to set apart gone, a mark is not written later either:
    /// by then it would set apart records of the enrolment the place has now.
    fn settle_mark(&mut self) {
        if self.mark_due().is_none() {
            self.mark = None;
        }
    }

    /// The one thing to do next: a place to erase, then the record that was taken, then
    /// the mark of another enrolment, and only then a copy of the node's own store, and
    /// the other copy too after a start or when a place changed hands. `None` when
    /// nothing is due.
    pub fn todo(&self) -> Result<Option<Todo>, Refusal> {
        if let Some(place) = self.ring.to_erase() {
            return Ok(Some(Todo::Erase { place }));
        }
        if let Some((slot, taken)) = &self.taken {
            // without its place nothing is written that stands past it
            return Ok(self.ring.put(*slot, taken).ok().map(Todo::Place));
        }
        match self.mark_due() {
            Some(Ok(write)) => return Ok(Some(Todo::Place(write))),
            // no place for it: until one is free nothing is written that names the enrolment
            Some(Err(_)) => return Ok(None),
            None => {}
        }
        Ok(self.life.write()?.map(Todo::Copy))
    }

    /// What [`Station::todo`] named was done, and the place or copy read back as these
    /// bytes. `false` when that did not get it done: ask [`Station::todo`] again. `false`,
    /// and nothing changes, for anything else than what it names now.
    pub fn done(&mut self, todo: &Todo, read_back: &[u8]) -> bool {
        if self.todo().ok().flatten().as_ref() != Some(todo) {
            return false;
        }
        match todo {
            Todo::Erase { place } => self.ring.erased(*place, read_back),
            Todo::Place(write) => {
                let kept = self.ring.written(write, read_back);
                if kept {
                    self.taken = None;
                    self.settle_mark();
                }
                kept
            }
            Todo::Copy(write) => {
                let whole = read_back == write.bytes && self.life.written(write);
                if whole && self.both {
                    // one more write, unless both copies hold where the node stands
                    self.both = self.life.level();
                }
                whole
            }
        }
    }

    /// Puts a peer in `slot` with nothing known of it, as [`Life::enroll`]. The records
    /// held of whoever was there are set apart by a mark, which is written before the
    /// node's store is.
    pub fn enroll(&mut self, slot: usize, peer: u32, now_us: u64) -> Result<(), Refused> {
        let mark = self.changes_hands(slot).map_err(Refused::Wait)?;
        self.life.enroll(slot, peer, now_us).map_err(Refused::Enrol)?;
        // an enrolment that changes nothing the store holds asks for no write
        (self.mark, self.both) = (mark, self.life.level());
        Ok(())
    }

    /// Forgets the peer in `slot`, as [`Life::withdraw`]. The records held of it stay
    /// until they are handed on.
    pub fn withdraw(&mut self, slot: usize) -> Result<(), NotNow> {
        let mark = self.changes_hands(slot)?;
        self.life.withdraw(slot);
        (self.mark, self.both) = (mark, self.life.level());
        Ok(())
    }

    /// Whether the place of the peer in `slot` may get another enrolment now, and the
    /// mark that is then due.
    fn changes_hands(&self, slot: usize) -> Result<Option<usize>, NotNow> {
        if self.busy() {
            return Err(NotNow::Busy);
        }
        match self.ring.enrolled(slot) {
            Ok(mark) => Ok(mark.map(|_| slot)),
            Err(NotPut::Full) => Err(NotNow::Full),
            // no such place: the life says so
            Err(NotPut::CannotBe) => Ok(None),
        }
    }

    /// As [`Life::measured`].
    pub fn measured(&mut self, summary: &Summary, sink: impl FnMut(HeardByBoth)) -> Result<u64, Field> {
        self.life.measured(summary, sink)
    }

    /// As [`Life::on_datagram`]. A record is handed to the node only when a place is free
    /// for it and no record or mark waits to be written; anything else always is.
    pub fn on_datagram(&mut self, slot: usize, bytes: &[u8], now_us: u64, common: Option<Common>, sink: impl FnMut(HeardByBoth)) -> Result<Option<(Came, Option<Frame>)>, NotNow> {
        if head(bytes).is_some() {
            // and both copies of the store hold who the peers are
            if self.busy() || self.both {
                return Err(NotNow::Busy);
            }
            if self.ring.free() == 0 {
                return Err(NotNow::Full);
            }
        }
        let came = self.life.on_datagram(slot, bytes, now_us, common, sink);
        if let Some((Came::Record(Verdict::Taken(taken)), _)) = &came {
            self.taken = Some((slot, *taken));
        }
        Ok(came)
    }

    /// As [`Life::poll`].
    pub fn poll(&mut self, now_us: u64) -> Option<(usize, Frame)> {
        self.life.poll(now_us)
    }

    /// As [`Life::due_us`].
    pub fn due_us(&self) -> Option<u64> {
        self.life.due_us()
    }

    /// The place of the entry kept first: the next to hand on. Read the place and
    /// [`decode`](crate::held::decode) it.
    pub fn oldest(&self) -> Option<usize> {
        self.ring.oldest()
    }

    /// Lets go of the entry in a place, as [`Ring::release`], held to what both copies of
    /// the node's store hold. When a copy is behind, the write that brings it up is asked
    /// for: do what [`Station::todo`] names and ask again.
    pub fn release(&mut self, place: usize) -> Result<(), NotYet> {
        // until this life has written a copy it does not know both: then no record of an
        // enrolment it has goes, and a mark or a record of an enrolment before still does
        let nobody = Kept { epoch: 0, peers: [None; PEERS] };
        let gone = self.ring.release(place, self.life.stored().unwrap_or([&nobody, &nobody]));
        if gone == Err(NotYet::NotStored) {
            self.life.level();
        }
        self.settle_mark();
        gone
    }

    /// The life, to read what it knows.
    pub fn life(&self) -> &Life<P, N, K, S, W> {
        &self.life
    }

    /// The node, to read what it knows.
    pub fn node(&self) -> &Node<P, N, K, S, W> {
        self.life.node()
    }

    /// The places, to read what they hold.
    pub fn ring(&self) -> &Ring<R> {
        &self.ring
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::clocks::Drifts;
    use crate::held::{decode as entry, What, PLACE_LEN};
    use crate::kept::COPY_LEN;
    use crate::{encode as record, together, Ack, Detail, Head, Limits, Waits};
    use sensor_ingest::{TimeSource, Unit};
    use std::vec::Vec;

    const OWN: u32 = 0xA1;
    const PEER: u32 = 0xB2;
    type St<const R: usize> = Station<2, 4, 2, 2, 2, R>;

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

    fn frame(epoch: u32, number: u64) -> [u8; crate::RECORD_LEN] {
        let floor = Summary { receiver: 0, start_us: 0, uncertainty_us: 0, source: TimeSource::None, steady_us: 0, steady_within_us: 0, window_us: 1, centre_khz: 1, width_khz: 1, value_cdb: 0, uncertainty_cdb: 0, unit: Unit::CentiDbm, detail: Detail::Floor { covered_pm: 1 } };
        record(&Head { origin: PEER, epoch, number, oldest: 0 }, &floor)
    }

    /// The storage a station is given.
    struct Disk<const R: usize> {
        copies: [[u8; COPY_LEN]; 2],
        places: [[u8; PLACE_LEN]; R],
        /// What was done, in order: 'e' an erasure, 'p' a place, 'c' a copy.
        log: Vec<char>,
    }

    impl<const R: usize> Disk<R> {
        fn new() -> Self {
            Disk { copies: [[0; COPY_LEN]; 2], places: [[0; PLACE_LEN]; R], log: Vec::new() }
        }

        fn begin(&self) -> Begin<R> {
            Begin::read([&self.copies[0], &self.copies[1]], core::array::from_fn(|at| &self.places[at][..])).unwrap()
        }

        /// Does the one thing that is due. `false` when nothing is.
        fn step(&mut self, station: &mut St<R>) -> bool {
            let Some(todo) = station.todo().unwrap() else { return false };
            let read_back: &[u8] = match &todo {
                Todo::Erase { place } => {
                    self.places[*place] = [0xFF; PLACE_LEN];
                    self.log.push('e');
                    &self.places[*place]
                }
                Todo::Place(write) => {
                    assert!(self.places[write.place].iter().all(|b| *b == 0) || self.places[write.place].iter().all(|b| *b == 0xFF));
                    self.places[write.place] = write.bytes;
                    self.log.push('p');
                    &self.places[write.place]
                }
                Todo::Copy(write) => {
                    self.copies[write.copy as usize] = write.bytes;
                    self.log.push('c');
                    &self.copies[write.copy as usize]
                }
            };
            assert!(station.done(&todo, read_back));
            assert!(!station.done(&todo, read_back), "the same thing counts twice");
            true
        }

        fn all(&mut self, station: &mut St<R>) -> std::string::String {
            let from = self.log.len();
            while self.step(station) {}
            self.log[from..].iter().collect()
        }

        fn started(&mut self) -> St<R> {
            let begin = self.begin();
            let mut station: St<R> = if begin.fresh() { begin.anew(setup(), [&self.copies[0], &self.copies[1]]).unwrap() } else { begin.resume(setup(), 0).unwrap() };
            self.all(&mut station);
            station
        }
    }

    fn takes<const R: usize>(station: &mut St<R>, epoch: u32, number: u64) -> Result<bool, NotNow> {
        let came = station.on_datagram(0, &frame(epoch, number), 0, None, |_| ())?;
        Ok(matches!(came, Some((Came::Record(Verdict::Taken(_)), None))))
    }

    #[test]
    fn a_record_goes_into_its_place_before_the_copy_that_stands_past_it() {
        let mut disk = Disk::<3>::new();
        let mut station = disk.started();
        station.enroll(0, PEER, 0).unwrap();
        assert_eq!(disk.all(&mut station), "cc");
        assert_eq!(takes(&mut station, 4, 0), Ok(true));
        // one at a time: the next waits, and is not lost by waiting
        assert_eq!(takes(&mut station, 4, 1), Err(NotNow::Busy));
        assert_eq!(station.enroll(1, PEER, 0), Err(Refused::Wait(NotNow::Busy)));
        assert_eq!(station.withdraw(1), Err(NotNow::Busy));
        // the place, then the copy; no answer before both
        let Some(Todo::Place(place)) = station.todo().unwrap() else { panic!() };
        assert!(station.poll(0).is_none_or(|(_, f)| Ack::decode(f.as_bytes()).is_none()));
        // another write than the one named, or one that did not read back, counts for nothing
        assert!(!station.done(&Todo::Erase { place: place.place }, &[0; PLACE_LEN]));
        let mut wrong = place.bytes;
        wrong[50] ^= 1;
        assert!(!station.done(&Todo::Place(place), &wrong));
        // the place is spent: it is erased before anything else, and an erasure that did
        // not read back as one counts for nothing
        disk.places[place.place] = wrong;
        let erase = Todo::Erase { place: place.place };
        assert_eq!(station.todo(), Ok(Some(erase)));
        assert!(!station.done(&erase, &wrong));
        assert_eq!(disk.all(&mut station), "epc");
        assert_eq!((station.ring().entries(), station.ring().free(), station.ring().to_erase()), (1, 2, None));
        assert_eq!(station.poll(0).and_then(|(_, f)| Ack::decode(f.as_bytes())).map(|a| a.next), Some(1));
        while station.poll(0).is_some() {}
        assert_eq!(takes(&mut station, 4, 1), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");
        assert_eq!(station.poll(0).and_then(|(_, f)| Ack::decode(f.as_bytes())).map(|a| a.next), Some(2));

        // a copy that did not read back is written again
        assert_eq!(takes(&mut station, 4, 2), Ok(true));
        assert!(disk.step(&mut station));
        let Some(Todo::Copy(copy)) = station.todo().unwrap() else { panic!() };
        assert!(!station.done(&Todo::Copy(copy), &[0; COPY_LEN]) && station.todo() == Ok(Some(Todo::Copy(copy))));
        assert_eq!(disk.all(&mut station), "c");
    }

    #[test]
    fn with_no_place_free_nothing_is_taken_until_a_record_is_let_go_of() {
        let mut disk = Disk::<1>::new();
        let mut station = disk.started();
        station.enroll(0, PEER, 0).unwrap();
        disk.all(&mut station);
        assert_eq!(takes(&mut station, 4, 0), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");
        assert_eq!(takes(&mut station, 4, 1), Err(NotNow::Full));
        // anything but a record still comes in
        let ack = Ack { origin: OWN, epoch: station.life().epoch(), next: 0 }.encode();
        assert!(station.on_datagram(0, &ack, 0, None, |_| ()).is_ok());
        // one copy stands past the record: it stays, and the write that brings the other up is asked for
        let place = station.oldest().unwrap();
        assert_eq!((station.todo(), station.release(place)), (Ok(None), Err(NotYet::NotStored)));
        assert_eq!(disk.all(&mut station), "c");
        assert!(matches!(entry(&disk.places[place]).map(|e| e.what), Some(What::Record(d)) if (d.epoch, d.number) == (4, 0)));
        assert_eq!(station.release(place), Ok(()));
        // its place is free once it is erased
        assert_eq!(takes(&mut station, 4, 1), Err(NotNow::Full));
        assert_eq!(disk.all(&mut station), "e");
        assert_eq!(takes(&mut station, 4, 1), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");
        // the next life stands behind what the place holds, whatever the copies say
        disk.copies = [[0xFF; COPY_LEN]; 2];
        assert!(disk.begin().fresh());
    }

    #[test]
    fn a_place_is_marked_before_the_copy_that_names_another_enrolment() {
        let mut disk = Disk::<3>::new();
        let mut station = disk.started();
        station.enroll(0, PEER, 0).unwrap();
        disk.all(&mut station);
        assert_eq!(takes(&mut station, 4, 0), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");
        while station.poll(0).is_some() {}

        // the peer is enrolled anew: the mark, then the copies of another epoch
        station.enroll(0, PEER, 0).unwrap();
        assert_eq!(takes(&mut station, 1, 0), Err(NotNow::Busy));
        let Some(Todo::Place(mark)) = station.todo().unwrap() else { panic!() };
        assert_eq!(entry(&mark.bytes).map(|e| e.what), Some(What::Anew));
        assert!(disk.step(&mut station));

        // the power goes with the mark in its place and the store as it was: the record of
        // the enrolment before is not said to be held, and the caller enrols again
        let again = disk.begin();
        assert_eq!(again.kept().peers[0].and_then(|k| k.at).map(|at| (at.epoch, at.next)), Some((4, 1)));
        let mut next: St<3> = again.resume(setup(), 0).unwrap();
        assert_eq!(next.ring().holds().count(), 0);
        next.enroll(0, PEER, 0).unwrap();
        assert!(matches!(next.todo(), Ok(Some(Todo::Copy(_)))), "a second mark where one is in its place");

        // the node had spoken: the new enrolment has another epoch, in both copies
        assert_eq!(disk.all(&mut station), "cc");
        assert_eq!(takes(&mut station, 1, 0), Ok(true));
        assert_eq!(takes(&mut station, 1, 1), Err(NotNow::Busy));
        assert_eq!(disk.all(&mut station), "pc");
        assert_eq!(disk.begin().ring.holds().collect::<Vec<_>>(), [(0, 1, 0)]);

        // with no place free for a mark the next enrolment waits, and nothing has changed
        let before = (station.life().epoch(), station.node().position(0));
        assert_eq!(takes(&mut station, 1, 1), Err(NotNow::Full));
        assert_eq!(station.enroll(0, PEER, 0), Err(Refused::Wait(NotNow::Full)));
        assert_eq!(station.withdraw(0), Err(NotNow::Full));
        assert_eq!((station.life().epoch(), station.node().position(0), station.todo()), (before.0, before.1, Ok(None)));
        // a place that holds nothing of the peer changes hands without one
        assert_eq!(station.enroll(1, PEER, 0), Ok(()));
        assert!(matches!(station.todo(), Ok(Some(Todo::Copy(_)))));
    }

    #[test]
    fn a_mark_whose_records_are_gone_is_not_written_later() {
        let mut disk = Disk::<3>::new();
        let mut station = disk.started();
        station.enroll(0, PEER, 0).unwrap();
        disk.all(&mut station);
        assert_eq!(takes(&mut station, 4, 0), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");
        while station.poll(0).is_some() {}
        // both copies are brought past the record, and the peer is enrolled anew: a mark is owed
        let place = station.oldest().unwrap();
        assert_eq!(station.release(place), Err(NotYet::NotStored));
        assert_eq!(disk.all(&mut station), "c");
        station.enroll(0, PEER, 0).unwrap();
        assert!(matches!(station.todo(), Ok(Some(Todo::Place(w))) if entry(&w.bytes).map(|e| e.what) == Some(What::Anew)));
        // the record goes before the mark is written: there is nothing left to set apart
        assert_eq!(station.release(place), Ok(()));
        assert_eq!(disk.all(&mut station), "ecc");
        // and the records of the new enrolment are not set apart by a mark that comes late
        assert_eq!(takes(&mut station, 1, 0), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");
        assert_eq!(takes(&mut station, 1, 1), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");
        assert_eq!((station.ring().entries(), station.ring().holds().count()), (2, 2));
    }

    #[test]
    fn before_a_life_knows_both_copies_only_what_no_enrolment_of_its_has_goes() {
        let mut disk = Disk::<3>::new();
        let mut station = disk.started();
        station.enroll(0, PEER, 0).unwrap();
        disk.all(&mut station);
        assert_eq!(takes(&mut station, 4, 0), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");
        while station.poll(0).is_some() {}
        station.enroll(0, PEER, 0).unwrap();
        assert_eq!(disk.all(&mut station), "pcc");
        assert_eq!(takes(&mut station, 1, 0), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");

        // the next life has written nothing yet
        let mut next: St<3> = disk.begin().resume(setup(), 0).unwrap();
        assert!(next.life().stored().is_none());
        let mut gone = Vec::new();
        while let Some(place) = next.oldest() {
            match next.release(place) {
                Ok(()) => gone.push(entry(&disk.places[place]).map(|e| e.what)),
                Err(why) => {
                    assert_eq!(why, NotYet::NotStored);
                    break;
                }
            }
            assert!(disk.step(&mut next));
        }
        // the record of the enrolment before and its mark; the record of this one stays
        assert!(matches!(gone[..], [Some(What::Record(d)), Some(What::Anew)] if (d.epoch, d.number) == (4, 0)), "{gone:?}");
        assert_eq!(next.ring().holds().collect::<Vec<_>>(), [(0, 1, 0)]);
        // until both copies are written in this life
        disk.all(&mut next);
        assert_eq!(next.oldest().map(|place| next.release(place)), Some(Ok(())));
    }

    #[test]
    fn a_peer_withdrawn_leaves_its_records_behind_a_mark() {
        let mut disk = Disk::<3>::new();
        let mut station = disk.started();
        station.enroll(0, PEER, 0).unwrap();
        station.enroll(1, PEER + 1, 0).unwrap();
        disk.all(&mut station);
        assert_eq!(takes(&mut station, 4, 0), Ok(true));
        // while the record is in no place, no place changes hands
        assert_eq!(station.withdraw(0), Err(NotNow::Busy));
        assert_eq!(station.enroll(1, PEER + 1, 0), Err(Refused::Wait(NotNow::Busy)));
        assert_eq!(disk.all(&mut station), "pc");
        // a peer of whom nothing is held goes without a mark; the other gets one, ahead of the store
        assert_eq!(station.withdraw(1), Ok(()));
        assert!(matches!(station.todo(), Ok(Some(Todo::Copy(_)))));
        assert_eq!(station.withdraw(0), Ok(()));
        assert_eq!(station.withdraw(1), Err(NotNow::Busy));
        let Some(Todo::Place(mark)) = station.todo().unwrap() else { panic!() };
        assert_eq!(entry(&mark.bytes).map(|e| (e.slot, e.what)), Some((0, What::Anew)));
        disk.all(&mut station);
        assert_eq!((station.node().position(0), station.ring().entries(), station.ring().holds().count()), (None, 2, 0));
        // the record is still there to hand on, and goes whatever the copies hold
        let next: St<3> = disk.begin().resume(setup(), 0).unwrap();
        assert!(matches!(next.oldest().and_then(|place| entry(&disk.places[place])).map(|e| e.what), Some(What::Record(d)) if (d.epoch, d.number) == (4, 0)));
        assert_eq!(disk.begin().kept().peers[0], None);
    }

    #[test]
    fn an_enrolment_that_is_refused_leaves_no_mark_to_write() {
        use crate::kept::encode as copy;
        // a store one epoch short of the last there is
        let mut disk = Disk::<3>::new();
        let kept = Kept { epoch: u32::MAX - 1, peers: [None; PEERS] };
        disk.copies = [copy(1, &kept).unwrap(), copy(2, &kept).unwrap()];
        let mut station = disk.started();
        assert_eq!(station.life().epoch(), u32::MAX);
        station.enroll(0, PEER, 0).unwrap();
        disk.all(&mut station);
        assert_eq!(takes(&mut station, 4, 0), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");
        // the node speaks: its answer leaves
        assert!(station.poll(0).is_some());
        // no epoch is left for another enrolment, and the records held are not set apart
        assert_eq!(station.enroll(0, PEER, 0), Err(Refused::Enrol(NotEnrolled::EpochsSpent)));
        assert_eq!((station.todo(), station.ring().holds().count()), (Ok(None), 1));
        assert_eq!(takes(&mut station, 4, 1), Ok(true));
    }

    #[test]
    fn who_the_peers_are_is_in_both_copies_before_a_record_is_taken() {
        let peers = |copy: &[u8; COPY_LEN]| crate::kept::decode(copy).map(|(_, kept)| kept.peers.map(|p| p.map(|known| known.key_ref)));
        let mut disk = Disk::<3>::new();
        // a start: no record until both copies hold this life
        let mut station: St<3> = disk.begin().anew(setup(), [&disk.copies[0], &disk.copies[1]]).unwrap();
        station.enroll(0, PEER, 0).unwrap();
        assert_eq!(takes(&mut station, 4, 0), Err(NotNow::Busy));
        assert!(disk.step(&mut station));
        assert_eq!(takes(&mut station, 4, 0), Err(NotNow::Busy));
        assert_eq!(disk.all(&mut station), "c");
        assert!(peers(&disk.copies[0]).is_some() && peers(&disk.copies[0]) == peers(&disk.copies[1]));
        // an enrolment that changes nothing the store holds asks for no write, and nothing waits for one
        station.enroll(0, PEER, 0).unwrap();
        assert_eq!(station.todo(), Ok(None));
        assert_eq!(takes(&mut station, 4, 0), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");

        // two places change hands before the store is written; both are in both copies after two writes
        station.enroll(1, PEER + 1, 0).unwrap();
        station.withdraw(1).unwrap();
        station.enroll(1, PEER + 2, 0).unwrap();
        assert_eq!(takes(&mut station, 4, 1), Err(NotNow::Busy));
        assert!(disk.step(&mut station));
        // with one copy written a record still waits: losing that copy would leave a record of a peer the node does not know
        assert_eq!(takes(&mut station, 4, 1), Err(NotNow::Busy));
        assert_ne!(peers(&disk.copies[0]), peers(&disk.copies[1]));
        assert_eq!(disk.all(&mut station), "c");
        assert_eq!(peers(&disk.copies[0]), peers(&disk.copies[1]));
        assert_eq!(peers(&disk.copies[0]).map(|p| (p[0], p[1])), Some((Some(PEER), Some(PEER + 2))));
        assert_eq!(takes(&mut station, 4, 1), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");

        // the next life: the same, whichever copy it lost while the power was off
        for lost in 0..2 {
            let mut after = Disk::<3> { copies: disk.copies, places: disk.places, log: Vec::new() };
            after.copies[lost] = [0; COPY_LEN];
            let mut next: St<3> = after.begin().resume(setup(), 0).unwrap();
            assert_eq!((next.node().waiting(0), next.node().waiting(1), next.node().position(0).map(|at| at.next)), (Some(0), Some(0), Some(2)), "copy {lost} lost");
            assert_eq!(takes(&mut next, 4, 2), Err(NotNow::Busy));
            assert_eq!(after.all(&mut next), "cc");
            assert_eq!(takes(&mut next, 4, 2), Ok(true));
        }
    }

    #[test]
    fn a_node_that_knows_nothing_begins_only_with_its_places_let_go_of() {
        let mut disk = Disk::<2>::new();
        let mut station = disk.started();
        station.enroll(0, PEER, 0).unwrap();
        disk.all(&mut station);
        assert_eq!(takes(&mut station, 4, 0), Ok(true));
        assert_eq!(disk.all(&mut station), "pc");

        // a start that knows the life before lets go of nothing this way
        let mut known = disk.begin();
        assert!(!known.fresh() && known.left() == Some(0) && !known.forget(0));
        assert_eq!(known.clone().anew::<2, 4, 2, 2, 2>(setup(), [&disk.copies[0], &disk.copies[1]]).err(), Some(NotStarted::Life(NotBegun::Known)));
        let resumed: St<2> = known.resume(setup(), 0).unwrap();
        assert_eq!(resumed.node().position(0).map(|at| (at.epoch, at.next)), Some((4, 1)));

        // both copies are lost: the record is handed on and let go of before anything begins
        disk.copies = [[0; COPY_LEN]; 2];
        let mut begin = disk.begin();
        assert!(begin.fresh());
        assert_eq!(begin.clone().resume::<2, 4, 2, 2, 2>(setup(), 0).err(), Some(NotStarted::Life(NotBegun::Unknown)));
        assert_eq!(begin.clone().anew::<2, 4, 2, 2, 2>(setup(), [&disk.copies[0], &disk.copies[1]]).err(), Some(NotStarted::RecordsHeld));
        let place = begin.left().unwrap();
        assert!(begin.forget(place) && !begin.forget(place) && begin.left().is_none());
        let mut station: St<2> = begin.anew(setup(), [&disk.copies[0], &disk.copies[1]]).unwrap();
        // the place is erased before any copy is written
        assert_eq!(disk.all(&mut station), "ecc");
        assert_eq!(station.enroll(0, PEER, 0), Ok(()));
        assert_eq!(station.enroll(2, PEER, 0), Err(Refused::Enrol(NotEnrolled::NoPlace)));
        assert_eq!((station.todo().map(|t| t.is_some()), station.ring().entries()), (Ok(true), 0));
    }

    #[test]
    fn a_station_numbers_what_was_measured_and_says_when_to_ask_again() {
        let mut disk = Disk::<4>::new();
        let mut station = disk.started();
        assert_eq!(station.due_us(), None);
        let floor = crate::body(&frame(1, 0)).unwrap();
        for number in 0..3 {
            assert_eq!(station.measured(&floor, |_| ()), Ok(number));
        }
        station.enroll(0, PEER, 5_000_000).unwrap();
        disk.all(&mut station);
        while station.poll(5_000_000).is_some() {}
        // the first question again, or the first record, after the first wait
        station.measured(&floor, |_| ()).unwrap();
        assert!(station.poll(5_000_000).is_some());
        assert_eq!(station.due_us(), Some(5_100_000));
    }
}
