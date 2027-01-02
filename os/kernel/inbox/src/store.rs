// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! Where the messages lie.
//!
//! The store is cut into places of [`SLOT_BLOCKS`] blocks, so far from each other that a torn write in one never hurts another. A place is
//! empty, all zeros, or holds one message: its number, its times, the sealed bytes, and a checksum over all of it.
//!
//! - **The first block is written first and wiped last**, each time with a flush between it and the others. So a place whose first block is zeros
//!   is empty to its end, and one that was cut off in the middle of either has a wrong checksum. It is wiped at the next start.
//! - **Nothing is changed in place.** A new time is written with the whole message to a free place, with a higher revision, and then the old one is
//!   wiped. After a power cut between the two, the higher revision counts. One place always stays free for this.
//! - **The version is under the checksum**, so a changed bit in it is damage like any other and does not look like a newer program's place.
//!   Every later version keeps the mark, the version, the length and the checksum where they are: only so can this one tell a newer place
//!   from a damaged one without knowing what is in it.
//! - **Each message names the key pair that closed it**, by its generation. So the messages of a pair that was given up can be told from the others,
//!   also when the power went in the middle of giving it up.
//! - The checksum finds accidents, not attacks: whoever writes to the store can change the times or delete, but not read, and [`crate::Seal`] says
//!   that a changed or exchanged message does not open.

use crate::{limits::Limits, Done, AFTER_ANSWER, AT_THE_LATEST};
use alloc::{vec, vec::Vec};

pub const BLOCK: usize = 512;
/// A message with everything around it, and at least [`SEALING`] bytes for what sealing adds.
pub const SLOT_BLOCKS: u32 = 20;
/// So much may sealing add to a message.
pub const SEALING: usize = 1136;
const _: () = assert!(HEAD + crate::MOST + SEALING <= SLOT);

const SLOT: usize = BLOCK * SLOT_BLOCKS as usize;
const MARK: [u8; 4] = *b"HQIN";
const VERSION: u8 = 1;
/// Mark, version, answered, length, checksum, revision, key pair, id, came in, answered at.
const HEAD: usize = 4 + 1 + 1 + 2 + 4 + 4 + 4 + 8 + 8 + 8;

/// The caller's. What is read and written is always whole blocks.
pub trait Store {
    /// How many blocks there are. Always the same number.
    fn blocks(&self) -> u32;
    /// `false`: it could not be read.
    fn read(&mut self, block: u32, out: &mut [u8]) -> bool;
    /// It may still be in a cache after this, and reach the disk in any order.
    fn write(&mut self, block: u32, data: &[u8]) -> bool;
    /// `true`: everything written before is there for good.
    fn flush(&mut self) -> bool;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BadStore {
    /// No room for two places, or `apart` is 0.
    Small,
    /// A block could not be read. Nothing was changed: try again.
    Unread,
    /// A newer version of this crate wrote it: a place has a higher version and its checksum holds. Nothing was changed.
    Newer,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    pub id: u64,
    /// Seconds since 1970. `None`: the clock was not trusted then, and has not been since.
    pub came_in: Option<u64>,
    pub answered: Option<Answered>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answered {
    At(u64),
    /// The clock was not trusted.
    Sometime,
}

impl Entry {
    fn too_old(&self, now: u64) -> bool {
        let since = |at: u64, most| now.saturating_sub(at) >= most;
        self.came_in.is_some_and(|at| since(at, AT_THE_LATEST)) || matches!(self.answered, Some(Answered::At(at)) if since(at, AFTER_ANSWER))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Slot {
    Empty,
    /// To be wiped.
    Waste,
    Used(Entry, Print),
}

/// What only the store asks for: which writing of the message this is, and the generation of the key pair that closed it.
#[derive(Clone, Copy, PartialEq)]
struct Print {
    revision: u32,
    key: u32,
}

pub(crate) struct Slots<S> {
    pub(crate) store: S,
    apart: u32,
    slots: Vec<Slot>,
}

/// A store that is being read, a piece at a time: a large one takes longer than a machine may stand still.
pub struct Opening<S> {
    all: Slots<S>,
    count: usize,
    pub(crate) limits: Limits,
}

impl<S: Store> Opening<S> {
    /// See [`crate::Inbox::open`].
    pub fn new(store: S, apart: u32) -> Result<Self, BadStore> {
        // From the last block of a place to the first of the next one are `apart` blocks.
        let stride = apart.checked_add(SLOT_BLOCKS - 1).ok_or(BadStore::Small)?;
        let count = store.blocks().checked_add(apart.saturating_sub(1)).ok_or(BadStore::Small)?.checked_div(stride).unwrap_or(0);
        if apart == 0 || count < 2 {
            return Err(BadStore::Small);
        }
        Ok(Self { all: Slots { store, apart, slots: Vec::with_capacity(count as usize) }, count: count as usize, limits: Limits::default() })
    }

    /// Reads so many places more. `true`: that was all of them.
    pub fn step(&mut self, places: usize) -> Result<bool, BadStore> {
        for i in self.all.slots.len()..self.count.min(self.all.slots.len().saturating_add(places)) {
            let slot = self.all.look(i)?;
            self.all.slots.push(slot);
        }
        Ok(self.all.slots.len() == self.count)
    }

    /// Reads what is left, and wipes what was damaged or is there twice.
    pub(crate) fn slots(mut self) -> Result<(Slots<S>, Limits, usize), BadStore> {
        self.step(usize::MAX)?;
        let (mut all, limits) = (self.all, self.limits);
        let damaged = all.slots.iter().filter(|s| **s == Slot::Waste).count();
        // Of two with the same number, the one with the higher revision
        let mut used: Vec<(u64, u32, usize)> = Vec::with_capacity(all.entries().count());
        used.extend(all.slots.iter().enumerate().filter_map(|(i, s)| if let Slot::Used(e, r) = s { Some((e.id, r.revision, i)) } else { None }));
        used.sort_unstable();
        for (older, newer) in used.iter().zip(used.iter().skip(1)) {
            if older.0 == newer.0 {
                all.set(older.2, Slot::Waste);
            }
        }
        all.wipe_waste();
        Ok((all, limits, damaged))
    }
}

impl<S: Store> Slots<S> {
    /// How many places are taken, and how many messages there is room for. One place more always stays free.
    pub(crate) fn taken(&self) -> (usize, usize) {
        (self.slots.iter().filter(|s| **s != Slot::Empty).count(), self.slots.len().saturating_sub(1))
    }

    fn set(&mut self, i: usize, slot: Slot) {
        if let Some(s) = self.slots.get_mut(i) {
            *s = slot;
        }
    }

    fn block(&self, i: usize, n: usize) -> Option<u32> {
        let stride = self.apart.checked_add(SLOT_BLOCKS - 1)?;
        u32::try_from(i).ok()?.checked_mul(stride)?.checked_add(u32::try_from(n).ok()?)
    }

    fn first(&mut self, i: usize) -> Option<[u8; BLOCK]> {
        let (mut raw, block) = ([0; BLOCK], self.block(i, 0)?);
        self.store.read(block, &mut raw).then_some(raw)
    }

    /// For good before the next one begins.
    fn write(&mut self, i: usize, n: usize, data: &[u8]) -> bool {
        self.block(i, n).is_some_and(|b| self.store.write(b, data)) && self.store.flush()
    }

    /// What lies in a place, before anything is changed.
    fn look(&mut self, i: usize) -> Result<Slot, BadStore> {
        let first = self.first(i).ok_or(BadStore::Unread)?;
        if first.iter().all(|b| *b == 0) {
            return Ok(Slot::Empty);
        }
        let raw = self.rest(i, first).ok_or(BadStore::Unread)?;
        // Only a place that is whole says that a newer program was here. A higher version over a wrong checksum is damage
        if first.starts_with(&MARK) && first.get(4).is_some_and(|v| *v > VERSION) && whole(&raw) {
            return Err(BadStore::Newer);
        }
        Ok(unpack(&raw).map_or(Slot::Waste, |(entry, print, _)| Slot::Used(entry, print)))
    }

    /// As many blocks as the head asks for.
    fn rest(&mut self, i: usize, first: [u8; BLOCK]) -> Option<Vec<u8>> {
        let len = first.get(6..8).and_then(|l| l.try_into().ok()).map_or(0, |l| usize::from(u16::from_le_bytes(l)));
        let mut raw = Vec::from(first);
        raw.resize(len.saturating_add(HEAD).min(SLOT).next_multiple_of(BLOCK).max(BLOCK), 0);
        let (block, rest) = (self.block(i, 1)?, raw.get_mut(BLOCK..)?);
        (rest.is_empty() || self.store.read(block, rest)).then_some(raw)
    }

    fn find(&self, id: u64) -> Option<(usize, Entry, Print)> {
        self.slots.iter().enumerate().find_map(|(i, s)| match s {
            Slot::Used(e, r) if e.id == id => Some((i, *e, *r)),
            _ => None,
        })
    }

    /// The number of the next message, if there is a place for it and one more. `random` in it: a number is not used again when the newest message
    /// was deleted, so an old page cannot delete another one.
    pub(crate) fn room(&self, random: u32) -> Option<u64> {
        let last = self.slots.iter().filter_map(|s| if let Slot::Used(e, _) = s { Some(e.id >> 32) } else { None }).max().unwrap_or(0);
        let free = self.slots.iter().filter(|s| **s == Slot::Empty).count();
        // The highest number is never reached by counting; a damaged store must not stop everything
        (free > 1).then(|| last.saturating_add(1).min(u64::from(u32::MAX)) << 32 | u64::from(random))
    }

    pub(crate) fn add(&mut self, id: u64, came_in: Option<u64>, key: u32, sealed: &[u8]) -> bool {
        self.find(id).is_none() && self.put(Entry { id, came_in, answered: None }, Print { revision: 0, key }, sealed)
    }

    /// Into an empty place.
    fn put(&mut self, entry: Entry, print: Print, sealed: &[u8]) -> bool {
        let Some(i) = self.slots.iter().position(|s| *s == Slot::Empty) else { return false };
        let Some(raw) = pack(&entry, print, sealed) else { return false };
        let Some((first, rest)) = raw.split_at_checked(BLOCK) else { return false };
        if !(self.write(i, 0, first) && (rest.is_empty() || self.write(i, 1, rest))) {
            self.set(i, Slot::Waste);
            self.wipe(i);
            return false;
        }
        self.set(i, Slot::Used(entry, print));
        true
    }

    /// All its blocks, the first one last.
    fn wipe(&mut self, i: usize) -> bool {
        let done = self.write(i, 1, &vec![0; SLOT - BLOCK]) && self.write(i, 0, &[0; BLOCK]);
        if done {
            self.set(i, Slot::Empty);
        }
        done
    }

    fn wipe_waste(&mut self) -> bool {
        let mut ok = true;
        for i in 0..self.slots.len() {
            ok &= self.slots.get(i) != Some(&Slot::Waste) || self.wipe(i);
        }
        ok
    }

    fn entries(&self) -> impl Iterator<Item = Entry> + '_ {
        self.slots.iter().filter_map(|s| if let Slot::Used(e, _) = s { Some(*e) } else { None })
    }

    pub(crate) fn list(&self) -> Vec<Entry> {
        let mut out = Vec::with_capacity(self.entries().count());
        out.extend(self.entries());
        out.sort_unstable_by_key(|e| core::cmp::Reverse(e.id));
        out
    }

    pub(crate) fn before(&self, id: u64) -> Option<Entry> {
        self.entries().filter(|e| e.id < id).max_by_key(|e| e.id)
    }

    pub(crate) fn sealed(&mut self, id: u64) -> Option<Vec<u8>> {
        let (i, ..) = self.find(id)?;
        let first = self.first(i)?;
        let raw = self.rest(i, first)?;
        unpack(&raw).filter(|(e, ..)| e.id == id).map(|(.., sealed)| Vec::from(sealed))
    }

    /// The same message with other times, in another place.
    fn change(&mut self, entry: Entry) -> bool {
        let Some((i, _, print)) = self.find(entry.id) else { return false };
        let Some(sealed) = self.sealed(entry.id) else { return false };
        if !self.put(entry, Print { revision: print.revision.saturating_add(1), ..print }, &sealed) {
            return false;
        }
        self.set(i, Slot::Waste);
        self.wipe(i);
        true
    }

    pub(crate) fn answered(&mut self, id: u64, clock: Option<u64>) -> Done {
        match self.find(id) {
            None => Done::Unknown,
            Some((_, Entry { answered: Some(_), .. }, _)) => Done::Yes,
            Some((_, entry, _)) if self.change(Entry { answered: Some(clock.map_or(Answered::Sometime, Answered::At)), ..entry }) => Done::Yes,
            Some(_) => Done::Failed,
        }
    }

    pub(crate) fn delete(&mut self, id: u64) -> Done {
        let Some((i, ..)) = self.find(id) else { return Done::Unknown };
        self.set(i, Slot::Waste);
        // With an older copy that could not be wiped yet: it would come back at the next start
        if self.wipe_waste() { Done::Yes } else { Done::Failed }
    }

    /// The highest generation that any message names; 0: there is none.
    pub(crate) fn newest_key(&self) -> u32 {
        self.slots.iter().filter_map(|s| if let Slot::Used(_, p) = s { Some(p.key) } else { None }).max().unwrap_or(0)
    }

    /// Deletes up to `most` messages that a key pair before this generation closed. `true`: there is none left.
    pub(crate) fn give_up(&mut self, before: u32, most: usize) -> bool {
        let old = |s: &Slot| matches!(s, Slot::Used(_, p) if p.key < before);
        for _ in 0..most {
            let Some(i) = self.slots.iter().position(old) else { break };
            self.set(i, Slot::Waste);
        }
        self.wipe_waste() && !self.slots.iter().any(old)
    }

    pub(crate) fn tidy(&mut self, clock: Option<u64>) -> bool {
        let mut ok = self.wipe_waste();
        let Some(now) = clock else { return ok };
        for i in 0..self.slots.len() {
            // One that is written anew goes to another place. Met again there, nothing of it is left to change
            let Some(Slot::Used(entry, _)) = self.slots.get(i).copied() else { continue };
            if entry.too_old(now) {
                ok &= self.delete(entry.id) == Done::Yes;
                continue;
            }
            // Its time was not known. From now on it is: at the latest now
            let answered = entry.answered.map(|a| if a == Answered::Sometime { Answered::At(now) } else { a });
            let known = Entry { came_in: entry.came_in.or(Some(now)), answered, ..entry };
            ok &= known == entry || self.change(known);
        }
        ok
    }
}

fn pack(entry: &Entry, print: Print, sealed: &[u8]) -> Option<Vec<u8>> {
    let (answered, at) = match entry.answered {
        None => (0, 0),
        Some(Answered::Sometime) => (1, 0),
        Some(Answered::At(at)) => (2, at),
    };
    // 0 stands for a time that is not known
    let mut rest = Vec::with_capacity(sealed.len().saturating_add(HEAD));
    rest.extend(print.revision.to_le_bytes());
    rest.extend(print.key.to_le_bytes());
    rest.extend(entry.id.to_le_bytes());
    rest.extend(entry.came_in.unwrap_or(0).to_le_bytes());
    rest.extend(at.to_le_bytes());
    rest.extend(sealed);
    let len = u16::try_from(sealed.len()).ok().filter(|l| usize::from(*l) <= SLOT - HEAD)?.to_le_bytes();
    let mut raw = Vec::from(MARK);
    raw.extend([VERSION, answered]);
    raw.extend(len);
    raw.extend(checksum(&[&[VERSION, answered], &len, &rest]).to_le_bytes());
    raw.extend(rest);
    raw.resize(raw.len().next_multiple_of(BLOCK), 0);
    Some(raw)
}

fn unpack(raw: &[u8]) -> Option<(Entry, Print, &[u8])> {
    let mut left = raw;
    let (mark, [version, answered]) = (take::<4>(&mut left)?, take::<2>(&mut left)?);
    let (len, sum) = (take::<2>(&mut left)?, take::<4>(&mut left)?);
    let rest = left.get(..usize::from(u16::from_le_bytes(len)).checked_add(HEAD - 12)?)?;
    if mark != MARK || version != VERSION || checksum(&[&[version, answered], &len, rest]) != u32::from_le_bytes(sum) {
        return None;
    }
    let mut left = rest;
    let [revision, key] = [take(&mut left)?, take(&mut left)?].map(u32::from_le_bytes);
    let [id, came_in, at] = [take(&mut left)?, take(&mut left)?, take(&mut left)?].map(u64::from_le_bytes);
    let answered = match answered {
        0 => None,
        1 => Some(Answered::Sometime),
        2 => Some(Answered::At(at)),
        _ => return None,
    };
    Some((Entry { id, came_in: (came_in != 0).then_some(came_in), answered }, Print { revision, key }, left))
}

/// Does the checksum of this place hold, read the way every version writes it? Asked of a place with a higher version.
fn whole(raw: &[u8]) -> bool {
    let mut left = raw.get(4..).unwrap_or_default();
    let (Some(head), Some(len), Some(sum)) = (take::<2>(&mut left), take::<2>(&mut left), take::<4>(&mut left)) else { return false };
    left.get(..usize::from(u16::from_le_bytes(len)).saturating_add(HEAD - 12)).is_some_and(|rest| checksum(&[&head, &len, rest]) == u32::from_le_bytes(sum))
}

fn take<const N: usize>(left: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = left.split_first_chunk::<N>()?;
    *left = rest;
    Some(*head)
}

/// CRC-32 (IEEE 802.3).
fn checksum(parts: &[&[u8]]) -> u32 {
    !parts.iter().flat_map(|p| p.iter()).fold(u32::MAX, |sum, b| {
        (0..8).fold(sum ^ u32::from(*b), |s, _| if s & 1 == 1 { s >> 1 ^ 0xedb8_8320 } else { s >> 1 })
    })
}

#[cfg(test)]
mod tests {
    /// The value that everybody uses to compare. With another checksum, old messages could not be read any more.
    #[test]
    fn the_checksum_is_the_standard_one() {
        assert_eq!(super::checksum(&[b"1234", b"", b"56789"]), 0xcbf4_3926);
    }
}
