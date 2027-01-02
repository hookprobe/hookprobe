// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0092 D9: what a machine of the cloud service remembers of each customer **outside** the database: the note of
//! `heqk_idhost` (number and digest of the last change, and the change that is being written). Without it nobody would
//! notice a database that lost its newest change. Pure over a block device, so every write can be the last one before the
//! power goes in a test.
//!
//! Each customer has a place, and each place two copies of 16 sectors: 15 for the note, and the tail.
//!
//! **The old note or the new one.** A note goes over the copy that does not count, its tail last. After a power cut the place has what
//! it had, or what was written. **A note that was there and cannot be read any more is said to be damaged,** never missing and never
//! the one before it: for `heqk_idhost` a missing note is an alarm, and an older one lets people in who were removed.
//!
//! **Sealed.** Customer, place and version are sealed with the note, so no note can stand in for another one. Whoever writes to the
//! disk can bring back an older state of it, which `heqk_idhost` notices when the database is newer, or destroy it. The customer's
//! number stands in clear: it is random and says nothing.
//!
//! **Not noticed here:** a disk that loses exactly the last sector of the newest copy. It looks like a write that the power cut short, and the
//! note before it counts.

use crate::{BlockDev, BlockErr};

/// Customers of one machine.
pub const CUSTOMERS: usize = 1024;
/// The longest note.
pub const NOTE: usize = COPY - 512;
/// One copy: the note, and a sector with its tail.
pub const COPY: usize = 16 * 512;
/// Sectors for all.
pub const SECTORS: u64 = CUSTOMERS as u64 * 2 * (COPY / 512) as u64;

const MAGIC: &[u8; 8] = b"HQINOT1\0";
// the tail: 24 bytes nonce, 16 bytes tag, version, customer, length, name
const VERSION: usize = NOTE + 40;
const WHOSE: usize = NOTE + 48;
const LENGTH: usize = NOTE + 64;
const NAME: usize = NOTE + 66;
const LAST: u64 = (NOTE / 512) as u64;

/// A customer's number. All zero is nobody's.
pub type Customer = [u8; 16];
const NOBODY: Customer = [0; 16];
/// Not a customer but the machine itself: what its owner entered for the connection to the database ([`crate::lineset`]). It is
/// kept like a note, and [`Notes::customers`] leaves it out. No customer gets this number: theirs is the beginning of a hash.
pub const LINE: Customer = *b"heqk: line addr\0";

/// Seals `copy[..NOTE]`. `named` is sealed too, and has to be the same to open it. The first 40 bytes of the tail are the seal's.
/// The nonce has to be a fresh random one each time: after a power cut the same version is written again with other bytes.
pub trait Seal {
    fn seal(&self, named: &[u8], copy: &mut [u8; COPY]) -> bool;
    fn open(&self, named: &[u8], copy: &mut [u8; COPY]) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Got {
    /// The note is in the buffer, so long.
    Note(usize),
    /// This customer has none here.
    Nothing,
    /// There was one.
    Damaged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Free,
    Of(Customer),
    /// Its two copies name two customers. Nobody gets it.
    Unclear,
}

/// Who has which place, in memory.
pub struct Notes {
    start: u64,
    places: [Place; CUSTOMERS],
}

/// What of a copy can be said without opening it.
#[derive(Clone, Copy)]
struct Tail {
    whose: Customer,
    version: u64,
    len: usize,
}

fn tail(s: &[u8; 512]) -> Option<Tail> {
    let at = |from: usize, n: usize| &s[from - NOTE..from - NOTE + n];
    let t = Tail {
        whose: at(WHOSE, 16).try_into().ok()?,
        version: u64::from_le_bytes(at(VERSION, 8).try_into().ok()?),
        len: u16::from_le_bytes(at(LENGTH, 2).try_into().ok()?) as usize,
    };
    (at(NAME, 8) == MAGIC && t.whose != NOBODY && (1..=NOTE).contains(&t.len)).then_some(t)
}

impl Notes {
    pub const fn new(start: u64) -> Self {
        Self { start, places: [Place::Free; CUSTOMERS] }
    }

    fn sector(&self, place: usize, copy: u64) -> u64 {
        self.start + (2 * place as u64 + copy) * (COPY / 512) as u64
    }

    fn tail<D: BlockDev + ?Sized>(&self, dev: &D, place: usize, copy: u64) -> Result<Option<Tail>, BlockErr> {
        let mut s = [0; 512];
        dev.read_block(self.sector(place, copy) + LAST, &mut s)?;
        Ok(tail(&s))
    }

    /// Who is here. Once at the start, before anything else. An error: nobody is known, and nothing may be written.
    pub fn look<D: BlockDev + ?Sized>(&mut self, dev: &D) -> Result<usize, BlockErr> {
        for i in 0..CUSTOMERS {
            self.places[i] = match (self.tail(dev, i, 0)?, self.tail(dev, i, 1)?) {
                (None, None) => Place::Free,
                (Some(a), Some(b)) if a.whose != b.whose => Place::Unclear,
                (Some(t), _) | (_, Some(t)) => Place::Of(t.whose),
            };
        }
        Ok(self.customers().count())
    }

    pub fn customers(&self) -> impl Iterator<Item = &Customer> {
        self.places.iter().filter_map(|p| match p {
            Place::Of(c) if *c != LINE => Some(c),
            _ => None,
        })
    }

    fn place(&self, who: &Customer) -> Option<usize> {
        self.places.iter().position(|p| *p == Place::Of(*who))
    }

    fn named(place: usize, t: &Tail) -> [u8; 30] {
        let mut n = [0; 30];
        n[..16].copy_from_slice(&t.whose);
        n[16..20].copy_from_slice(&(place as u32).to_le_bytes());
        n[20..28].copy_from_slice(&t.version.to_le_bytes());
        n[28..].copy_from_slice(&(t.len as u16).to_le_bytes());
        n
    }

    /// Read a copy and open it: its tail as it stands there, and whether it is good.
    fn copy<D: BlockDev + ?Sized>(&self, dev: &D, key: &impl Seal, place: usize, copy: u64, page: &mut [u8; COPY]) -> Result<Option<(Tail, bool)>, BlockErr> {
        dev.read_blocks(self.sector(place, copy), page)?;
        let t = page[NOTE..].try_into().ok().and_then(tail);
        Ok(t.map(|t| (t, key.open(&Self::named(place, &t), page))))
    }

    /// The version and the length of the note that counts, which copy it is, and which copy was newer and is damaged.
    fn both<D: BlockDev + ?Sized>(&self, dev: &D, key: &impl Seal, place: usize, page: &mut [u8; COPY]) -> Result<(Option<(Tail, u64)>, Option<u64>), BlockErr> {
        let mut best: Option<(Tail, u64)> = None;
        let mut broken: Option<(u64, u64)> = None;
        for copy in 0..2 {
            match self.copy(dev, key, place, copy, page)? {
                Some((t, true)) if best.is_none_or(|(b, _)| t.version > b.version) => best = Some((t, copy)),
                Some((t, false)) => broken = broken.max(Some((t.version, copy))),
                _ => {}
            }
        }
        // The tail is written last. So a copy with a tail was whole once.
        Ok((best, broken.filter(|(v, _)| best.is_none_or(|(b, _)| *v >= b.version)).map(|(_, copy)| copy)))
    }

    /// This customer's note, in `page`. An error is not `Nothing`: try again, and let nobody in.
    pub fn read<D: BlockDev + ?Sized>(&self, dev: &D, key: &impl Seal, who: &Customer, page: &mut [u8; COPY]) -> Result<Got, BlockErr> {
        let Some(place) = self.place(who) else {
            page.fill(0);
            // a place that is not clear may have been theirs
            return Ok(if self.places.contains(&Place::Unclear) { Got::Damaged } else { Got::Nothing });
        };
        let (best, lost) = self.both(dev, key, place, page)?;
        if let (Some((t, copy)), None) = (best, lost) {
            return match self.copy(dev, key, place, copy, page)? {
                Some((_, true)) => Ok(Got::Note(t.len)),
                _ => Err(BlockErr::Io), // it was good a moment ago
            };
        }
        page.fill(0);
        Ok(Got::Damaged)
    }

    /// Keep this note in place of the one before. `Ok` only when it stands on the disk and was read back. A customer without a place
    /// gets a free one; `OutOfRange`: there is none, or this is no note. `page` is used up.
    pub fn write<D: BlockDev + ?Sized>(&mut self, dev: &mut D, key: &impl Seal, who: &Customer, note: &[u8], page: &mut [u8; COPY]) -> Result<(), BlockErr> {
        if *who == NOBODY || !(1..=NOTE).contains(&note.len()) {
            return Err(BlockErr::OutOfRange);
        }
        let place = self.place(who).or_else(|| self.places.iter().position(|p| *p == Place::Free)).ok_or(BlockErr::OutOfRange)?;
        let (best, lost) = self.both(dev, key, place, page)?;
        // above everything that stands there, also above a damaged one: else that one would go on saying that something is lost
        let mut version = 0;
        for copy in 0..2 {
            version = self.tail(dev, place, copy)?.map_or(version, |t| t.version.max(version));
        }
        let t = Tail { whose: *who, version: version.checked_add(1).ok_or(BlockErr::OutOfRange)?, len: note.len() };
        // Over the copy that does not count. When the newest one is damaged, that is the other one, good or not: until the new note stands
        // there, the damaged one goes on saying that something is lost, also after a power cut.
        let to = lost.or(best.map(|(_, copy)| copy)).map_or(0, |copy| 1 - copy);
        page.fill(0);
        page[..note.len()].copy_from_slice(note);
        page[VERSION..WHOSE].copy_from_slice(&t.version.to_le_bytes());
        page[WHOSE..LENGTH].copy_from_slice(who);
        page[LENGTH..NAME].copy_from_slice(&(t.len as u16).to_le_bytes());
        page[NAME..NAME + 8].copy_from_slice(MAGIC);
        if !key.seal(&Self::named(place, &t), page) {
            return Err(BlockErr::Io);
        }
        // An old tail must not stand behind a new note: it goes first, and the new one comes last.
        let at = self.sector(place, to);
        dev.write_block(at + LAST, &[0; 512])?;
        dev.flush()?;
        let (sectors, _) = page.as_chunks::<512>();
        for (k, s) in sectors.iter().enumerate() {
            if k as u64 == LAST {
                dev.flush()?;
            }
            dev.write_block(at + k as u64, s)?;
        }
        dev.flush()?;
        self.places[place] = Place::Of(*who);
        if matches!(self.copy(dev, key, place, to, page)?, Some((r, true)) if r.version == t.version && page[..note.len()] == *note) { Ok(()) } else { Err(BlockErr::Io) }
    }

    /// The customer is gone, for good, and what was sealed is overwritten too: the key that opens it stays on this machine. The older
    /// copy goes first, and of each its tail, so that a power cut leaves the newest note or none. After a cut the sealed bytes of a
    /// copy without a tail may still be there, until the place is used again.
    pub fn erase<D: BlockDev + ?Sized>(&mut self, dev: &mut D, who: &Customer) -> Result<(), BlockErr> {
        let Some(place) = self.place(who) else { return Ok(()) };
        let version = |t: Option<Tail>| t.map_or(0, |t| t.version);
        let first = u64::from(version(self.tail(dev, place, 0)?) > version(self.tail(dev, place, 1)?));
        for copy in [first, 1 - first] {
            dev.write_block(self.sector(place, copy) + LAST, &[0; 512])?;
            dev.flush()?;
            for k in 0..LAST {
                dev.write_block(self.sector(place, copy) + k, &[0; 512])?;
            }
            dev.flush()?;
        }
        self.places[place] = Place::Free;
        Ok(())
    }
}

#[cfg(test)]
#[path = "idnotes_tests.rs"]
mod tests;
