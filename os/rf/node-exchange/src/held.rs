// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The records a node took, where they outlast its power.
//!
//! [`kept`](crate::kept) asks two things of its caller: that a record taken is kept where
//! it survives before the write that follows, and that the node says at each start which
//! records it holds. This module is that keeping, as bytes for a store of [`PLACE_LEN`]
//! bytes a place, and [`Ring`] is the order of things:
//!
//! - **A record goes into a place that was erased**, and counts as kept once the place was
//!   read back ([`Ring::written`]). With no place free, none is taken: the caller does not
//!   hand the node a record then, and the peer sends it again.
//! - **A record leaves in the order it was kept** ([`Ring::oldest`]), and only when both
//!   copies of the node's own store stand past it ([`Ring::release`]): let go of sooner,
//!   it could be taken a second time, or the next one could call it missing, after the
//!   power went or a copy was lost. It may be handed on sooner; its place may not be
//!   erased sooner.
//! - **A place that gets another enrolment is marked** ([`Ring::enrolled`]). The records
//!   of the enrolment before stay until they are handed on, and are no longer said to be
//!   held ([`Ring::holds`]): the numbers of the new enrolment are other numbers.
//!
//! This module holds no storage and does no input or output.
//!
//! # A place
//!
//! [`PLACE_LEN`] bytes, numbers little-endian: the layout, 1 (1); 1 for a record, 2 for the
//! mark of another enrolment (1); which of the node's peers (1); for a record, bit 0 the
//! first since the peer was known, bit 1 the first of another epoch of the peer, bit 2 the
//! time was held against this node's own (1); the order of keeping, from 1 (8); for a
//! record, this node's running number when it took it (8), when it came in on this node's
//! clock (8), how many of the peer's were missing before it (8), and the record as it is
//! exchanged, with its own number as the lowest held (76); for a mark, zeros. Then CRC-32
//! of everything before it (4).
//!
//! An entry has one form. A place holds one only when it is, byte for byte, what
//! [`encode`] gives for what was read from it.
//!
//! # What is promised, and on what
//!
//! **If** a write changes no byte outside the place it is aimed at, and a place is written
//! from its first byte to its last and only when the ring gave it as erased, **then** after
//! a write cut at any byte the place reads as nothing or as the entry being written, and
//! every other entry reads as before. For anything else in a cut place only the checksum
//! stands in the way.
//!
//! **If** also what was taken from an enrolment is kept before the place is marked for the
//! next, and a mark is in its place before the write of the node's own store that follows
//! the enrolment, **then** what [`Ring::holds`] says at a start is what was kept since
//! each peer was enrolled, and a node that passes it on takes no record twice.
//!
//! # What is not
//!
//! - **A record can be handed on twice.** The power can go after a record was handed on and
//!   before its place was erased; it is there again at the next start. Whoever takes the
//!   records compares peer, epoch and number.
//! - **A node that begins knowing nothing** has no enrolment its records belong to. It
//!   hands on what it holds, lets go of it ([`Ring::forget`]) and erases every place
//!   before it enrols anyone.
//! - **The last records wait for a write.** Both copies stand past a record only after
//!   the node's store was written twice since it was taken, and nothing writes it while
//!   nothing changes. [`Life::level`](crate::life::Life::level) asks for that write.
//! - A peer enrolled anew under a lower epoch than it had: if the newer copy of the
//!   node's store is then lost, the older one names the enrolment before, and a record
//!   already let go of can be taken again once the caller has enrolled the peer again.
//! - The checksum is against accidents, not against whoever can write the store.
//! - The layout is this crate's own, for a store it does not have. What becomes of a
//!   record once it is handed on, and in what form, is not decided here.
//! - Wear. Every record is one write and one erasure of a place.

use crate::kept::{crc32, Kept};
use crate::{body, head, Declared, Head, RECORD_LEN};

const HEAD: usize = 36;
/// The bytes the checksum covers.
const BODY: usize = HEAD + RECORD_LEN;
/// The bytes of one place.
pub const PLACE_LEN: usize = BODY + 4;
const LAYOUT: u8 = 1;

/// What a place holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    /// A record as it was taken.
    Record(Declared),
    /// The peer's place got another enrolment: the records kept before are of the one
    /// before.
    Anew,
}

/// One place's entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The order of keeping, from 1.
    pub seq: u64,
    /// Which of the node's peers.
    pub slot: u8,
    pub what: What,
}

/// The bytes of a place holding `entry`. `None` for the order 0, and for a record that
/// cannot be.
pub fn encode(entry: &Entry) -> Option<[u8; PLACE_LEN]> {
    if entry.seq == 0 {
        return None;
    }
    let mut out = [0; PLACE_LEN];
    out[0] = LAYOUT;
    out[2] = entry.slot;
    out[4..12].copy_from_slice(&entry.seq.to_le_bytes());
    match entry.what {
        What::Anew => out[1] = 2,
        What::Record(d) => {
            if d.summary.check().is_err() || d.number == u64::MAX {
                return None;
            }
            out[1] = 1;
            out[3] = d.first as u8 | (d.restarted as u8) << 1 | (d.time_checked as u8) << 2;
            out[12..20].copy_from_slice(&d.receipt.to_le_bytes());
            out[20..28].copy_from_slice(&d.received_us.to_le_bytes());
            out[28..36].copy_from_slice(&d.missing_before.to_le_bytes());
            let record = Head { origin: d.peer, epoch: d.epoch, number: d.number, oldest: d.number };
            out[HEAD..BODY].copy_from_slice(&crate::encode(&record, &d.summary));
        }
    }
    let sum = crc32(&out[..BODY]);
    out[BODY..].copy_from_slice(&sum.to_le_bytes());
    Some(out)
}

fn number(bytes: &[u8], at: usize) -> u64 {
    let mut out = [0; 8];
    out.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(out)
}

/// What a place holds. `None` for anything that is not, byte for byte, an entry.
pub fn decode(bytes: &[u8]) -> Option<Entry> {
    if bytes.len() != PLACE_LEN || bytes[0] != LAYOUT {
        return None;
    }
    let what = match bytes[1] {
        1 => {
            let record = &bytes[HEAD..BODY];
            let (at, summary) = (head(record)?, body(record).ok()?);
            What::Record(Declared {
                peer: at.origin,
                epoch: at.epoch,
                number: at.number,
                receipt: number(bytes, 12),
                received_us: number(bytes, 20),
                missing_before: number(bytes, 28),
                first: bytes[3] & 1 != 0,
                restarted: bytes[3] & 2 != 0,
                time_checked: bytes[3] & 4 != 0,
                summary,
            })
        }
        2 => What::Anew,
        _ => return None,
    };
    let entry = Entry { seq: number(bytes, 4), slot: bytes[2], what };
    // the checksum is in the bytes compared
    (encode(&entry)?[..] == *bytes).then_some(entry)
}

fn erased(bytes: &[u8]) -> bool {
    bytes.len() == PLACE_LEN && (bytes.iter().all(|b| *b == 0) || bytes.iter().all(|b| *b == 0xFF))
}

/// What the ring knows of a place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Erased,
    /// Neither erased nor an entry that counts: to be erased before anything is written.
    Spent,
    /// An entry that was let go of, in its place until that is erased: with the power gone
    /// before, it is an entry again.
    Gone { seq: u64 },
    Record { seq: u64, slot: u8, epoch: u32, number: u64 },
    Anew { seq: u64, slot: u8 },
}

impl Place {
    fn of(entry: &Entry) -> Place {
        match entry.what {
            What::Record(d) => Place::Record { seq: entry.seq, slot: entry.slot, epoch: d.epoch, number: d.number },
            What::Anew => Place::Anew { seq: entry.seq, slot: entry.slot },
        }
    }

    fn seq(&self) -> Option<u64> {
        match *self {
            Place::Record { seq, .. } | Place::Anew { seq, .. } => Some(seq),
            _ => None,
        }
    }
}

/// A write to do: these bytes to that place, and nowhere else. Read the place back and
/// tell [`Ring::written`], whatever came back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Write {
    pub place: usize,
    pub bytes: [u8; PLACE_LEN],
}

/// Why nothing can be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotPut {
    /// No place is erased. Hand records on, or erase what [`Ring::to_erase`] names.
    Full,
    /// Not a record that can be, or more peers than a place can name, or the order of
    /// keeping is spent.
    CannotBe,
}

/// Why an entry stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotYet {
    /// A copy of the node's store does not stand past this record: begun from that copy,
    /// the node would take it again.
    NotStored,
    /// A mark with records of its place still before it.
    RecordsBefore,
    /// No entry is in that place.
    Nothing,
}

/// The places of a store, and what each holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ring<const R: usize> {
    places: [Place; R],
    /// The order the next entry is kept under.
    next: u64,
}

impl<const R: usize> Ring<R> {
    /// The places as they were read at a start.
    pub fn read(places: [&[u8]; R]) -> Self {
        let mut ring = Ring { places: [Place::Spent; R], next: 1 };
        for (place, bytes) in ring.places.iter_mut().zip(places) {
            *place = match decode(bytes) {
                Some(entry) => Place::of(&entry),
                None if erased(bytes) => Place::Erased,
                None => Place::Spent,
            };
            ring.next = ring.next.max(place.seq().map_or(1, |seq| seq.saturating_add(1)));
        }
        ring
    }

    /// Places a record or a mark can go into.
    pub fn free(&self) -> usize {
        self.places.iter().filter(|p| **p == Place::Erased).count()
    }

    /// Entries held.
    pub fn entries(&self) -> usize {
        self.places.iter().filter(|p| p.seq().is_some()).count()
    }

    /// The place to erase next: one whose entry was let go of, in the order the entries
    /// were kept, and then one that holds neither an entry nor erased bytes. Erase it,
    /// read it back and tell [`Ring::erased`]. The order is part of the promise: a mark
    /// erased ahead of the records it sets apart would, with the power gone in between,
    /// leave them as records of the enrolment the place has now.
    pub fn to_erase(&self) -> Option<usize> {
        let gone = |at: &usize| match self.places[*at] {
            Place::Gone { seq } => Some(seq),
            _ => None,
        };
        (0..R).filter(|at| gone(at).is_some()).min_by_key(gone).or_else(|| self.places.iter().position(|p| *p == Place::Spent))
    }

    /// The place [`Ring::to_erase`] names was erased, and read back as these bytes.
    /// `false`, and nothing changes, for another place, and unless they are all zeros
    /// or all ones.
    pub fn erased(&mut self, place: usize, read_back: &[u8]) -> bool {
        let fits = self.to_erase() == Some(place) && erased(read_back);
        if fits {
            self.places[place] = Place::Erased;
        }
        fits
    }

    fn write(&self, entry: Entry) -> Result<Write, NotPut> {
        let bytes = encode(&entry).filter(|_| entry.seq < u64::MAX).ok_or(NotPut::CannotBe)?;
        let place = self.places.iter().position(|p| *p == Place::Erased).ok_or(NotPut::Full)?;
        Ok(Write { place, bytes })
    }

    /// The write that keeps a record taken from the peer in `slot`.
    pub fn put(&self, slot: usize, taken: &Declared) -> Result<Write, NotPut> {
        let slot = u8::try_from(slot).map_err(|_| NotPut::CannotBe)?;
        self.write(Entry { seq: self.next, slot, what: What::Record(*taken) })
    }

    /// An entry of `slot`'s is of an enrolment before the one the place has now.
    fn before(&self, seq: u64, slot: u8) -> bool {
        self.places.iter().any(|p| matches!(*p, Place::Anew { seq: mark, slot: s } if s == slot && mark > seq))
    }

    /// The place of the peer in `slot` gets another enrolment, or none. The write that
    /// marks it, if records are held that would be taken for the new one's. Keep what was
    /// taken from the enrolment before first; and have the mark in its place before the
    /// write of the node's own store that follows.
    pub fn enrolled(&self, slot: usize) -> Result<Option<Write>, NotPut> {
        let slot = u8::try_from(slot).map_err(|_| NotPut::CannotBe)?;
        let open = self.places.iter().any(|p| matches!(*p, Place::Record { seq, slot: s, .. } if s == slot && !self.before(seq, slot)));
        if !open {
            return Ok(None);
        }
        self.write(Entry { seq: self.next, slot, what: What::Anew }).map(Some)
    }

    /// A write [`Ring::put`] or [`Ring::enrolled`] gave was done, and the place read back
    /// as these bytes. `true` when the entry is kept. When other bytes came back the place
    /// counts as spent, to be erased. `false`, and nothing changes, for any other write.
    pub fn written(&mut self, write: &Write, read_back: &[u8]) -> bool {
        let asked = self.places.get(write.place) == Some(&Place::Erased) && decode(&write.bytes).is_some_and(|e| e.seq == self.next);
        if !asked {
            return false;
        }
        match decode(read_back).filter(|_| read_back == write.bytes) {
            Some(entry) => {
                self.places[write.place] = Place::of(&entry);
                self.next += 1;
                true
            }
            None => {
                self.places[write.place] = Place::Spent;
                false
            }
        }
    }

    /// What the node holds of each peer since that peer was enrolled: the peer's place,
    /// the epoch and the number of each record. For [`Start::holds`](crate::life::Start::holds).
    pub fn holds(&self) -> impl Iterator<Item = (usize, u32, u64)> + '_ {
        self.places.iter().filter_map(|p| match *p {
            Place::Record { seq, slot, epoch, number } if !self.before(seq, slot) => Some((slot as usize, epoch, number)),
            _ => None,
        })
    }

    /// The place of the entry kept first: the next to hand on. Read the place and
    /// [`decode`] it for what it holds.
    pub fn oldest(&self) -> Option<usize> {
        (0..R).filter(|at| self.places[*at].seq().is_some()).min_by_key(|at| self.places[*at].seq())
    }

    /// Lets go of the entry in a place, which is then to be erased. A record goes only
    /// when it is of an enrolment before, or both copies of the node's own store
    /// ([`Life::stored`](crate::life::Life::stored)) stand past it; a mark only when no
    /// record of its place is before it.
    pub fn release(&mut self, place: usize, stored: [&Kept; 2]) -> Result<(), NotYet> {
        match self.places.get(place).copied() {
            Some(Place::Record { seq, slot, epoch, number }) => {
                let past = |copy: &Kept| {
                    let at = copy.peers.get(slot as usize).copied().flatten().and_then(|known| known.at);
                    at.is_some_and(|at| (at.epoch, at.next) > (epoch, number))
                };
                if !self.before(seq, slot) && !stored.iter().all(|copy| past(copy)) {
                    return Err(NotYet::NotStored);
                }
            }
            Some(Place::Anew { seq, slot }) => {
                if self.places.iter().any(|p| matches!(*p, Place::Record { seq: record, slot: s, .. } if s == slot && record < seq)) {
                    return Err(NotYet::RecordsBefore);
                }
            }
            _ => return Err(NotYet::Nothing),
        }
        self.places[place] = Place::Gone { seq: self.places[place].seq().unwrap_or(0) };
        Ok(())
    }

    /// Lets go of the entry in a place whatever the node's store says. For a node that
    /// begins knowing nothing, before it enrols anyone: no enrolment it has is the
    /// record's. Anywhere else the node may take the record again.
    pub fn forget(&mut self, place: usize) -> bool {
        let held = self.places.get(place).and_then(|p| p.seq());
        if let Some(seq) = held {
            self.places[place] = Place::Gone { seq };
        }
        held.is_some()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;
    use crate::kept::Known;
    use crate::{Detail, Owed, Position, Summary};
    use sensor_ingest::{TimeSource, Unit};

    fn taken(epoch: u32, number: u64) -> Declared {
        let floor = Summary { receiver: 7, start_us: 0, uncertainty_us: 0, source: TimeSource::None, steady_us: 9, steady_within_us: 3, window_us: 1, centre_khz: 1, width_khz: 1, value_cdb: -4, uncertainty_cdb: 2, unit: Unit::CentiDbm, detail: Detail::Floor { covered_pm: 1 } };
        Declared { peer: 0xABCD, epoch, number, receipt: number.wrapping_add(100), received_us: 55, missing_before: 3, first: number == 0, restarted: number == 1, time_checked: false, summary: floor }
    }

    fn stands(slot: usize, epoch: u32, next: u64) -> Kept {
        let mut kept = Kept { epoch: 1, peers: [None; crate::kept::PEERS] };
        kept.peers[slot] = Some(Known { key_ref: 0xABCD, at: Some(Position { epoch, next, owed: Owed::default() }) });
        kept
    }

    /// Does a write the ring gave, whole.
    fn done<const R: usize>(ring: &mut Ring<R>, store: &mut [[u8; PLACE_LEN]; R], write: Write) {
        store[write.place] = write.bytes;
        assert!(ring.written(&write, &store[write.place]));
    }

    fn read<const R: usize>(store: &[[u8; PLACE_LEN]; R]) -> Ring<R> {
        Ring::read(core::array::from_fn(|at| &store[at][..]))
    }

    #[test]
    fn an_entry_has_one_form_and_a_cut_write_reads_as_nothing_or_as_the_entry() {
        for what in [What::Record(taken(4, 0)), What::Record(taken(4, 1)), What::Record(taken(u32::MAX, u64::MAX - 1)), What::Anew] {
            let entry = Entry { seq: 9, slot: 3, what };
            let bytes = encode(&entry).unwrap();
            assert_eq!(decode(&bytes), Some(entry));
            for bit in 0..PLACE_LEN * 8 {
                let mut other = bytes;
                other[bit / 8] ^= 1 << (bit % 8);
                assert_eq!(decode(&other), None, "bit {bit}");
            }
            for blank in [0u8, 0xFF] {
                for cut in 0..PLACE_LEN {
                    let mut place = [blank; PLACE_LEN];
                    place[..cut].copy_from_slice(&bytes[..cut]);
                    assert!(decode(&place).is_none_or(|e| e == entry), "cut at {cut}");
                    assert!(cut > BODY || decode(&place).is_none(), "cut at {cut}");
                }
            }
        }
        assert_eq!(encode(&Entry { seq: 0, slot: 0, what: What::Anew }), None);
        assert_eq!(encode(&Entry { seq: 1, slot: 0, what: What::Record(taken(1, u64::MAX)) }), None);
        assert_eq!(decode(&[0; PLACE_LEN]), None);
        assert_eq!(decode(&[0; PLACE_LEN - 1]), None);
    }

    #[test]
    fn what_was_kept_is_read_again_and_leaves_in_the_order_it_was_kept() {
        let mut store = [[0u8; PLACE_LEN]; 4];
        let mut ring = read(&store);
        assert_eq!((ring.free(), ring.entries(), ring.oldest()), (4, 0, None));
        for number in 0..3 {
            let write = ring.put(1, &taken(2, number)).unwrap();
            done(&mut ring, &mut store, write);
        }
        // a start reads what the ring knew
        assert_eq!(read(&store), ring);
        assert_eq!(ring.holds().collect::<Vec<_>>(), [(1, 2, 0), (1, 2, 1), (1, 2, 2)]);
        // the oldest goes first, and its place is written again only once erased
        let mut order = Vec::new();
        let (behind, stored) = (stands(1, 2, 3), stands(1, 2, 4));
        while let Some(place) = ring.oldest() {
            let Some(Entry { what: What::Record(d), .. }) = decode(&store[place]) else { panic!() };
            assert_eq!(d, taken(2, d.number));
            order.push(d.number);
            // the store has to stand past the record, not at it
            assert_eq!(ring.release(place, [&behind, &behind]).is_ok(), d.number < 3);
            // and both copies, whichever is the newer
            assert!(d.number < 3 || ring.release(place, [&stored, &behind]).is_err() && ring.release(place, [&behind, &stored]).is_err());
            assert!(d.number < 3 || ring.release(place, [&stored, &stored]).is_ok());
            assert_eq!(ring.release(place, [&stored, &stored]), Err(NotYet::Nothing));
            if d.number == 0 {
                // the power goes before the place is erased: the record is there again
                assert_eq!(read(&store).oldest(), Some(place));
                // and a record kept now goes behind the ones still held
                let write = ring.put(1, &taken(2, 3)).unwrap();
                assert_ne!(write.place, place);
                done(&mut ring, &mut store, write);
            }
            assert_eq!(ring.to_erase(), Some(place));
            assert!(!ring.erased(place, &store[place]), "a place that was not erased counts as erased");
            store[place] = [0xFF; PLACE_LEN];
            assert!(ring.erased(place, &store[place]) && !ring.erased(place, &store[place]));
        }
        assert_eq!(order, [0, 1, 2, 3]);
        assert_eq!((ring.free(), ring.entries()), (4, 0));
    }

    #[test]
    fn nothing_is_written_to_a_place_that_is_not_erased() {
        let mut store = [[0u8; PLACE_LEN]; 2];
        store[1][5] = 1;
        let mut ring = read(&store);
        assert_eq!((ring.free(), ring.to_erase()), (1, Some(1)));
        let write = ring.put(0, &taken(1, 0)).unwrap();
        assert_eq!(write.place, 0);
        // another write than the one asked for counts for nothing
        assert!(!ring.written(&Write { place: 1, ..write }, &write.bytes));
        let other = Write { place: 0, bytes: encode(&Entry { seq: 2, slot: 0, what: What::Record(taken(1, 0)) }).unwrap() };
        assert!(!ring.written(&other, &other.bytes));
        assert_eq!(ring.free(), 1);
        // a write that did not read back spends the place
        let mut came_back = write.bytes;
        came_back[40] ^= 1;
        assert!(!ring.written(&write, &came_back));
        assert_eq!((ring.free(), ring.entries()), (0, 0));
        assert_eq!(ring.put(0, &taken(1, 0)), Err(NotPut::Full));
        assert_eq!(ring.put(256, &taken(1, 0)), Err(NotPut::CannotBe));
        assert!(ring.erased(0, &[0; PLACE_LEN]));
        // the same number of the order again: the one before was never kept
        let again = ring.put(0, &taken(1, 0)).unwrap();
        assert_eq!(again, write);
        done(&mut ring, &mut store, again);
        assert_eq!(ring.put(0, &taken(1, 1)), Err(NotPut::Full));
        // a write cut short is a place to erase at the next start, and no entry
        let mut cut = [[0u8; PLACE_LEN]; 2];
        cut[0][..50].copy_from_slice(&write.bytes[..50]);
        let found = read(&cut);
        assert_eq!((found.entries(), found.free(), found.to_erase()), (0, 1, Some(0)));
    }

    #[test]
    fn a_record_goes_only_when_the_store_stands_past_it() {
        let mut store = [[0u8; PLACE_LEN]; 3];
        let mut ring = read(&store);
        for (slot, epoch, number) in [(0, 5, 7), (2, 1, 0)] {
            let write = ring.put(slot, &taken(epoch, number)).unwrap();
            done(&mut ring, &mut store, write);
        }
        let nobody = Kept { epoch: 1, peers: [None; crate::kept::PEERS] };
        let mut unknown = stands(0, 5, 8);
        unknown.peers[0].as_mut().unwrap().at = None;
        for behind in [nobody, unknown, stands(0, 5, 7), stands(0, 4, 900), stands(1, 9, 9), stands(2, 5, 8)] {
            assert_eq!(ring.release(0, [&behind, &behind]), Err(NotYet::NotStored), "{behind:?}");
            assert_eq!(ring.release(0, [&stands(0, 5, 8), &behind]), Err(NotYet::NotStored), "{behind:?}");
            assert_eq!(ring.release(0, [&behind, &stands(0, 5, 8)]), Err(NotYet::NotStored), "{behind:?}");
        }
        assert_eq!(ring.release(2, [&nobody, &nobody]), Err(NotYet::Nothing));
        assert_eq!(ring.release(3, [&nobody, &nobody]), Err(NotYet::Nothing));
        let mut later = ring.clone();
        assert_eq!(later.release(0, [&stands(0, 6, 0), &stands(0, 5, 8)]), Ok(()));
        assert_eq!(ring.release(0, [&stands(0, 5, 8), &stands(0, 5, 8)]), Ok(()));
        assert_eq!(ring.oldest(), Some(1));
        // a node that knows nothing lets go of what no enrolment of its has
        assert!(ring.forget(1) && !ring.forget(1) && !ring.forget(2) && !ring.forget(3));
        assert_eq!((ring.entries(), ring.free()), (0, 1));
    }

    #[test]
    fn records_of_an_enrolment_before_are_not_said_to_be_held() {
        let mut store = [[0u8; PLACE_LEN]; 5];
        let mut ring = read(&store);
        assert_eq!(ring.enrolled(0), Ok(None));
        for (slot, number) in [(0, 0), (1, 0), (0, 1)] {
            let write = ring.put(slot, &taken(3, number)).unwrap();
            done(&mut ring, &mut store, write);
        }
        assert_eq!(ring.enrolled(2), Ok(None));
        let mark = ring.enrolled(0).unwrap().expect("records of the enrolment before are held");
        assert_eq!(decode(&mark.bytes), Some(Entry { seq: 4, slot: 0, what: What::Anew }));
        // until the mark is in its place they are still said to be held
        assert_eq!(ring.holds().count(), 3);
        done(&mut ring, &mut store, mark);
        assert_eq!(ring.holds().collect::<Vec<_>>(), [(1, 3, 0)]);
        assert_eq!(ring.enrolled(0), Ok(None));
        // a record of the new enrolment, under a lower epoch and the same number
        let write = ring.put(0, &taken(1, 0)).unwrap();
        done(&mut ring, &mut store, write);
        assert_eq!(read(&store), ring);
        assert_eq!(ring.holds().collect::<Vec<_>>(), [(1, 3, 0), (0, 1, 0)]);
        // with no place free a mark cannot be written: the enrolment waits
        assert_eq!(ring.enrolled(0), Err(NotPut::Full));
        // the mark stays while a record of its place is before it; those go whatever the store says
        let nobody = Kept { epoch: 1, peers: [None; crate::kept::PEERS] };
        let nobody = [&nobody, &nobody];
        assert_eq!(ring.release(3, nobody), Err(NotYet::RecordsBefore));
        assert_eq!(ring.release(4, nobody), Err(NotYet::NotStored));
        assert_eq!((ring.release(0, nobody), ring.release(2, nobody)), (Ok(()), Ok(())));
        assert_eq!(ring.release(3, nobody), Ok(()));
        // and with the mark gone the record after it is still the only one of its place
        assert_eq!(ring.holds().collect::<Vec<_>>(), [(1, 3, 0), (0, 1, 0)]);
    }

    #[test]
    fn a_mark_is_erased_after_the_records_it_sets_apart() {
        let mut store = [[0u8; PLACE_LEN]; 3];
        let mut ring = read(&store);
        for number in 0..3 {
            let write = ring.put(0, &taken(3, number)).unwrap();
            done(&mut ring, &mut store, write);
        }
        // the first record goes, so that the mark comes to lie in a lower place than the others
        let past = stands(0, 3, 1);
        assert_eq!(ring.release(0, [&past, &past]), Ok(()));
        store[0] = [0xFF; PLACE_LEN];
        assert!(ring.erased(0, &store[0]));
        let mark = ring.enrolled(0).unwrap().unwrap();
        assert_eq!(mark.place, 0);
        done(&mut ring, &mut store, mark);
        let nobody = Kept { epoch: 1, peers: [None; crate::kept::PEERS] };
        for place in [1, 2, 0] {
            assert_eq!(ring.release(place, [&nobody, &nobody]), Ok(()));
        }
        assert_eq!((ring.entries(), ring.free()), (0, 0));
        // the places are erased in the order their entries were kept, and no other counts
        for place in [1, 2, 0] {
            // with the power gone here, no record is back without its mark
            assert_eq!(read(&store).holds().count(), 0);
            assert_eq!(ring.to_erase(), Some(place));
            let other = (place + 1) % 3;
            assert!(!ring.erased(other, &[0xFF; PLACE_LEN]) && !ring.erased(place, &store[place]));
            store[place] = [0xFF; PLACE_LEN];
            assert!(ring.erased(place, &store[place]));
        }
        assert_eq!((ring.to_erase(), ring.free()), (None, 3));
        // a place that holds neither comes after those that were let go of
        let write = ring.put(0, &taken(3, 5)).unwrap();
        assert!(!ring.written(&write, &[1; PLACE_LEN]));
        let write = ring.put(0, &taken(3, 5)).unwrap();
        done(&mut ring, &mut store, write);
        let past = stands(0, 3, 6);
        assert_eq!((ring.release(write.place, [&past, &past]), ring.to_erase()), (Ok(()), Some(write.place)));
    }

    #[test]
    fn what_was_checked_is_kept_and_another_layout_is_not_read() {
        for (first, restarted, time_checked) in [(false, false, true), (true, true, true), (true, false, false)] {
            let entry = Entry { seq: 9, slot: 3, what: What::Record(Declared { first, restarted, time_checked, ..taken(4, 7) }) };
            let bytes = encode(&entry).unwrap();
            assert_eq!((bytes[3], decode(&bytes)), (first as u8 + 2 * restarted as u8 + 4 * time_checked as u8, Some(entry)));
            let mut other = bytes;
            other[0] = LAYOUT + 1;
            let sum = crc32(&other[..BODY]);
            other[BODY..].copy_from_slice(&sum.to_le_bytes());
            assert_eq!((decode(&other), decode(&bytes[..PLACE_LEN - 1]), decode(&[])), (None, None, None));
        }
    }

    #[test]
    fn the_last_number_there_is_is_not_written() {
        let mut store = [[0u8; PLACE_LEN]; 3];
        store[0] = encode(&Entry { seq: u64::MAX - 2, slot: 0, what: What::Record(taken(4, 0)) }).unwrap();
        let mut ring = read(&store);
        let write = ring.put(0, &taken(4, 1)).unwrap();
        done(&mut ring, &mut store, write);
        assert_eq!(ring.put(0, &taken(4, 2)), Err(NotPut::CannotBe));
    }
}
