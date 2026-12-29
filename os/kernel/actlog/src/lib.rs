// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The lasting record of who did what on one device (ADR 0092 D8). No account, no database and no network are needed.
//!
//! An act is written down **before** it is done ([`Ring::begin`]) and its outcome afterwards ([`Ring::end`]). When the power
//! goes in between, the record says that it was begun and that the outcome is not known. When it cannot be written, `begin`
//! says so, and the caller decides whether to go on. What was only seen, such as a refused sign-in, is noted
//! ([`Ring::note`]) and written once a minute ([`Ring::tick`]), so a stranger cannot wear out the store.
//!
//! **Use two rings,** each with an area and an id of its own: one for what signed-in people do, one for what strangers are refused.
//! When a ring is full, the oldest entries are overwritten, and guessing must not push out the others.
//!
//! An entry holds numbers only, never a name, a key or a code. The same act again within [`FOLD_SECS`] counts up in the same
//! entry. That is still written before the act, and takes no more space: [`PER_PAGE`] entries in one block of [`BLOCK`] bytes.
//!
//! # In the store
//!
//! The newest page has two places that take turns, [`Ring::open`]'s `apart` blocks from each other and from everything else. Every
//! change writes all of it to the place that does not hold the latest version, so a torn write never destroys what was there, and
//! neither does one that damages its neighbours too. A full page is copied to its place in the ring, behind those two, and only
//! then a new one begins. Every block is sealed with its page number, so the store may be a raw one: whoever reads it sees
//! nothing but page numbers, and what they change does not open.
//!
//! **Not noticed:** somebody with the store in hand who puts back an older copy of all of it. That takes a counter outside. **Not
//! prevented:** when a write also damages its neighbours, the copy of a full page can cost older pages next to it. They are
//! then missing in the numbers. An eMMC's reliable write avoids that.
//!
//! `no_std`, no allocation, no panic.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use heqk_idstore::{CustomerKey, Kind, SEAL};

pub const BLOCK: usize = 512;
/// Entries in a page.
pub const PER_PAGE: usize = 8;
/// The same act again within this time is the same entry.
pub const FOLD_SECS: u64 = 60;
/// Noted entries are written after this at the latest, if [`Ring::tick`] is called.
pub const WRITE_SECS: u64 = 60;
/// `what` of an outcome that came after its entry's page was closed. `user` is the number of that entry.
pub const OUTCOME: u8 = 255;

const VERSION: u8 = 1;
/// Version, entries, revision, not written, how many older pages there are.
const HEAD: usize = 1 + 1 + 4 + 4 + 4;
/// What, flags, action, target, reason, user, session, address, first, last, begun, done, failed.
const ENTRY: usize = 1 + 1 + 2 + 4 + 2 + 8 + 4 + 16 + 8 + 4 + 2 + 2 + 2;
/// The page's number stands in front of the sealed part, because it is needed to open it.
const PLAIN: usize = BLOCK - SEAL - 8;
const NOBODY: u64 = u64::MAX;

const _: () = assert!(HEAD + PER_PAGE * ENTRY <= PLAIN);

/// Where the ring lives. The caller's.
pub trait Store {
    /// How many blocks there are. Always the same number.
    fn blocks(&self) -> u32;
    /// `false`: it could not be read.
    fn read(&mut self, block: u32, out: &mut [u8; BLOCK]) -> bool;
    /// `true`: it is durable, not only in a cache. When the power goes, this block may be damaged, and others less than
    /// `apart` away from it.
    fn write(&mut self, block: u32, data: &[u8; BLOCK]) -> bool;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Time {
    /// Seconds since the start. Never goes back.
    pub up: u64,
    /// Seconds since 1970, or since the start when there is no clock.
    pub clock: u64,
    /// Is the clock set from a source that is trusted?
    pub trusted: bool,
}

/// What somebody does. All numbers are the caller's, and must keep their meaning for as long as entries are kept.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Act {
    /// What kind of entry. [`OUTCOME`] is taken.
    pub what: u8,
    pub action: u16,
    /// On what.
    pub target: u32,
    /// Why it was refused, for example.
    pub reason: u16,
    /// `None`: not known.
    pub user: Option<u64>,
    pub session: [u8; 4],
    /// IPv6, or IPv4 in its IPv6 form.
    pub address: [u8; 16],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    pub act: Act,
    /// The first time.
    pub first: u64,
    /// Was the clock trusted?
    pub trusted: bool,
    /// Seconds from the first time to the last one.
    pub span: u32,
    /// How many times it was begun, done, and tried without success. The rest has no known outcome.
    pub begun: u16,
    pub done: u16,
    pub failed: u16,
}

/// Some entries that follow each other.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Page {
    pub number: u64,
    entries: [Option<Entry>; PER_PAGE],
}
impl Page {
    /// The entries with their numbers, the oldest first.
    pub fn entries(&self) -> impl DoubleEndedIterator<Item = (u64, &Entry)> + '_ {
        let first = self.number.saturating_mul(PER_PAGE as u64);
        self.entries.iter().enumerate().filter_map(move |(i, e)| Some((first.saturating_add(i as u64), e.as_ref()?)))
    }
}

/// What the record can still show. Say it wherever entries are shown.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Window {
    /// The pages there are: from this one ...
    pub oldest: u64,
    /// ... to this one, which is still being written.
    pub newest: u64,
    /// Pages that were overwritten or were too old.
    pub gone: u64,
    /// Entries that could not be written, or had no room, since the beginning.
    pub lost: u32,
}

/// What was found at the start.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Opened {
    /// There is nothing in the store: a new device, or somebody emptied it. The caller knows which.
    Empty,
    /// The record goes on.
    There,
    /// The newest page is gone, and it was no power cut. **Raise an alert.** The record goes on behind what is left.
    Damaged,
}

/// For [`Ring::end`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[must_use = "say what became of it"]
pub struct Ticket(u64);

/// The act is not on record. When it is done all the same, say that the record is failing. With a ticket: it is in memory, and
/// written as soon as the store takes it, so say what became of it as well.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NotWritten(pub Option<Ticket>);

pub struct Ring<S> {
    store: S,
    apart: u32,
    key: CustomerKey,
    id: [u8; 16],
    page: u64,
    revision: u32,
    /// Which of the two front blocks has the latest version.
    front: u32,
    entries: [Option<Entry>; PER_PAGE],
    /// Entries before this one are from before the start. They are not counted up any more.
    old: usize,
    oldest: u64,
    lost: u32,
    /// The store does not have the latest version.
    dirty: bool,
    /// When it was written last because of [`Ring::tick`].
    written: u64,
    /// A page was closed since then because of [`Ring::note`].
    turned: bool,
}

struct Content {
    revision: u32,
    lost: u32,
    oldest: u64,
    entries: [Option<Entry>; PER_PAGE],
}

impl<S: Store> Ring<S> {
    /// `secret`: 32 bytes that belong to this device alone, and to this use alone. `id`: another one for each ring. `apart`:
    /// how many blocks a torn write may hurt; 128 are 64 KiB. Always the same number. `None`: it is 0, or the store has no two blocks
    /// left behind twice as many.
    pub fn open(store: S, secret: &[u8; 32], id: [u8; 16], apart: u32) -> Option<(Self, Opened)> {
        if apart == 0 || store.blocks().checked_sub(apart.checked_mul(2)?)? < 2 {
            return None;
        }
        let mut r = Ring {
            store,
            apart,
            key: CustomerKey::new(secret),
            id,
            page: 0,
            revision: 0,
            front: 0,
            entries: [None; PER_PAGE],
            old: 0,
            oldest: 0,
            lost: 0,
            dirty: false,
            written: 0,
            turned: false,
        };
        let found = r.find();
        Some((r, found))
    }

    fn find(&mut self) -> Opened {
        let mut best: Option<(u64, u32, Content)> = None;
        let mut empty = true;
        for front in 0..2 {
            let mut raw = [0; BLOCK];
            empty &= self.store.read(self.front_place(front), &mut raw) && raw.iter().all(|b| *b == 0);
            if let Some((page, c)) = self.unseal(&raw) {
                if best.as_ref().is_none_or(|(p, _, b)| (page, c.revision) > (*p, b.revision)) {
                    best = Some((page, front, c));
                }
            }
        }
        if let Some((page, front, c)) = best {
            self.old = c.entries.iter().flatten().count();
            (self.page, self.front, self.revision, self.entries, self.lost, self.oldest) = (page, front, c.revision, c.entries, c.lost, c.oldest);
            self.wipe();
            return Opened::There;
        }
        // Behind everything there is, so that no number is used twice.
        for block in self.apart.saturating_mul(2)..self.store.blocks() {
            let mut raw = [0; BLOCK];
            empty &= self.store.read(block, &mut raw) && raw.iter().all(|b| *b == 0);
            if let Some((page, c)) = self.unseal(&raw) {
                if page >= self.page {
                    (self.page, self.lost, self.oldest) = (page.saturating_add(1), c.lost, c.oldest);
                }
            }
        }
        if empty { Opened::Empty } else { Opened::Damaged }
    }

    /// Write down that this is about to be done. Do it only after `Ok`, or decide what an act without a record is worth.
    pub fn begin(&mut self, act: Act, time: Time) -> Result<Ticket, NotWritten> {
        let Some(ticket) = self.add(act, time, (1, 0, 0)) else {
            self.lost = self.lost.saturating_add(1);
            return Err(NotWritten(None));
        };
        if self.keep() { Ok(ticket) } else { Err(NotWritten(Some(ticket))) }
    }

    /// Write down what became of it. `false`: not written yet; [`Ring::tick`] tries again.
    pub fn end(&mut self, ticket: Ticket, done: bool, time: Time) -> bool {
        let (page, i) = split(ticket.0);
        if page != self.page {
            let act = Act { what: OUTCOME, action: 0, target: 0, reason: 0, user: Some(ticket.0), session: [0; 4], address: [0; 16] };
            return self.add(act, time, (0, u16::from(done), u16::from(!done))).is_some() && self.keep();
        }
        if let Some(e) = self.entries.get_mut(i).and_then(Option::as_mut) {
            let n = if done { &mut e.done } else { &mut e.failed };
            *n = n.saturating_add(1);
            e.span = span(e, time);
            self.dirty = true;
        }
        self.keep()
    }

    /// Something that was seen. It is written by the next [`Ring::tick`] that is due. `false`: there was no room for it in this
    /// minute, and it is only counted.
    pub fn note(&mut self, act: Act, time: Time) -> bool {
        if self.fold(&act, time).is_none() && self.full() {
            if self.turned {
                self.lost = self.lost.saturating_add(1);
                self.dirty = true;
                return false;
            }
            self.turned = true;
        }
        let there = self.add(act, time, (1, 1, 0)).is_some();
        if !there {
            self.lost = self.lost.saturating_add(1);
        }
        there
    }

    /// Call it every few seconds: it writes what was noted, once a minute. `keep`: delete what is older than this many seconds;
    /// `None`: only when the room is needed. `false`: the store does not take it.
    pub fn tick(&mut self, time: Time, keep: Option<u64>) -> bool {
        if time.up.saturating_sub(self.written) < WRITE_SECS {
            return true;
        }
        (self.written, self.turned) = (time.up, false);
        // never by a clock that may be years ahead
        if let (Some(keep), true) = (keep, time.trusted) {
            self.expire(time.clock.saturating_sub(keep));
        }
        self.keep()
    }

    /// Everything that can still be read lies in this window.
    pub fn window(&self) -> Window {
        let oldest = self.first();
        Window { oldest, newest: self.page, gone: oldest, lost: self.lost }
    }

    /// One page. To show the newest first, begin with [`Window::newest`]. `None`: it is not in the window, or damaged. Say so.
    pub fn page(&mut self, number: u64) -> Option<Page> {
        if number == self.page {
            return Some(Page { number, entries: self.entries });
        }
        if !(self.first()..self.page).contains(&number) {
            return None;
        }
        let mut raw = [0; BLOCK];
        if !self.store.read(self.place(number), &mut raw) {
            return None;
        }
        self.unseal(&raw).filter(|(page, _)| *page == number).map(|(_, c)| Page { number, entries: c.entries })
    }

    /// Empty the whole store, for a device that is given away. `false`: not all of it.
    pub fn erase(&mut self) -> bool {
        let mut done = true;
        for block in 0..self.store.blocks() {
            done &= self.store.write(block, &[0; BLOCK]);
        }
        (self.page, self.revision, self.front, self.entries, self.old, self.oldest, self.lost) = (0, 0, 0, [None; PER_PAGE], 0, 0, 0);
        (self.dirty, self.turned) = (false, false);
        done
    }

    // ------------------------------------------------------------ inside

    /// The oldest page. One less than there is room for, because the next copy overwrites that one, and a power cut then leaves
    /// neither of the two.
    fn first(&self) -> u64 {
        self.oldest.max(self.page.saturating_sub(self.room().saturating_sub(1)))
    }

    /// How many pages the ring holds.
    fn room(&self) -> u64 {
        u64::from(self.store.blocks().saturating_sub(self.apart.saturating_mul(2)))
    }

    fn place(&self, page: u64) -> u32 {
        let n = page.checked_rem(self.room()).and_then(|n| u32::try_from(n).ok()).unwrap_or(0);
        self.apart.saturating_mul(2).saturating_add(n)
    }

    fn front_place(&self, front: u32) -> u32 {
        self.apart.saturating_mul(front)
    }

    fn full(&self) -> bool {
        self.entries.iter().all(Option::is_some)
    }

    /// The entry that counts this act up.
    fn fold(&self, act: &Act, time: Time) -> Option<usize> {
        self.entries.iter().enumerate().skip(self.old).find_map(|(i, e)| {
            let e = e.as_ref()?;
            let last = e.first.saturating_add(u64::from(e.span));
            let soon = time.clock >= last && time.clock.saturating_sub(last) < FOLD_SECS;
            (e.act == *act && e.act.what != OUTCOME && e.trusted == time.trusted && soon && e.begun < u16::MAX).then_some(i)
        })
    }

    /// Take it into the page in memory. `None`: the full page could not be closed.
    fn add(&mut self, act: Act, time: Time, (begun, done, failed): (u16, u16, u16)) -> Option<Ticket> {
        let i = match self.fold(&act, time) {
            Some(i) => {
                let e = self.entries.get_mut(i)?.as_mut()?;
                (e.begun, e.done, e.failed) = (e.begun.saturating_add(begun), e.done.saturating_add(done), e.failed.saturating_add(failed));
                e.span = span(e, time);
                i
            }
            None => {
                if self.full() && !self.turn() {
                    return None;
                }
                let i = self.entries.iter().position(Option::is_none)?;
                *self.entries.get_mut(i)? = Some(Entry { act, first: time.clock, trusted: time.trusted, span: 0, begun, done, failed });
                i
            }
        };
        self.dirty = true;
        Some(Ticket(self.page.saturating_mul(PER_PAGE as u64).saturating_add(i as u64)))
    }

    /// Copy the page to the ring and begin a new one.
    fn turn(&mut self) -> bool {
        let Some(raw) = self.seal() else { return false };
        if !self.store.write(self.place(self.page), &raw) {
            return false;
        }
        (self.page, self.revision, self.entries, self.old) = (self.page.saturating_add(1), 0, [None; PER_PAGE], 0);
        true
    }

    /// Bring the store up to date.
    fn keep(&mut self) -> bool {
        if !self.dirty {
            return true;
        }
        self.revision = self.revision.saturating_add(1);
        let to = 1u32.saturating_sub(self.front);
        let Some(raw) = self.seal() else { return false };
        if !self.store.write(self.front_place(to), &raw) {
            return false;
        }
        (self.front, self.dirty) = (to, false);
        true
    }

    /// Delete pages whose last entry is older than this.
    fn expire(&mut self, before: u64) {
        let old = |p: &Page| p.entries().all(|(_, e)| e.trusted && e.first.saturating_add(u64::from(e.span)) < before);
        let first = self.first();
        // one a minute is more than can come in for long
        if first < self.page {
            if self.page(first).is_none_or(|p| old(&p)) {
                // First say that it is gone. A power cut before it is: `wipe` at the next start.
                (self.oldest, self.dirty) = (first.saturating_add(1), true);
                if self.keep() {
                    self.wipe();
                }
            }
        } else if self.entries.iter().any(Option::is_some) && self.page(self.page).is_some_and(|p| old(&p)) && self.turn() {
            // It is in the ring now, and in both front blocks. One of them is written now, the other when the page is deleted from
            // the ring, a minute from now.
            self.dirty = true;
        }
    }

    /// Delete the page before the window, if it is still there.
    fn wipe(&mut self) {
        let Some(last) = self.first().checked_sub(1) else { return };
        let (place, mut raw) = (self.place(last), [0; BLOCK]);
        if self.store.read(place, &mut raw) && self.unseal(&raw).is_some_and(|(page, _)| page == last) {
            self.store.write(place, &[0; BLOCK]);
        }
    }

    fn seal(&self) -> Option<[u8; BLOCK]> {
        let mut plain = [0; PLAIN];
        let mut w = Writer(&mut plain);
        w.put(&[VERSION, u8::try_from(self.entries.iter().flatten().count()).ok()?])?;
        w.put(&self.revision.to_be_bytes())?;
        w.put(&self.lost.to_be_bytes())?;
        w.put(&u32::try_from(self.page.saturating_sub(self.first())).ok()?.to_be_bytes())?;
        for e in self.entries.iter().flatten() {
            w.put(&[e.act.what, u8::from(e.trusted)])?;
            w.put(&e.act.action.to_be_bytes())?;
            w.put(&e.act.target.to_be_bytes())?;
            w.put(&e.act.reason.to_be_bytes())?;
            w.put(&e.act.user.unwrap_or(NOBODY).to_be_bytes())?;
            w.put(&e.act.session)?;
            w.put(&e.act.address)?;
            w.put(&e.first.to_be_bytes())?;
            w.put(&e.span.to_be_bytes())?;
            for n in [e.begun, e.done, e.failed] {
                w.put(&n.to_be_bytes())?;
            }
        }
        let mut raw = [0; BLOCK];
        let (number, sealed) = raw.split_first_chunk_mut::<8>()?;
        *number = self.page.to_be_bytes();
        self.key.seal(Kind::Change, &self.id, self.page, &plain, sealed)?;
        Some(raw)
    }

    fn unseal(&self, raw: &[u8; BLOCK]) -> Option<(u64, Content)> {
        let (number, sealed) = raw.split_first_chunk::<8>()?;
        let page = u64::from_be_bytes(*number);
        let mut plain = [0; PLAIN];
        self.key.open(Kind::Change, &self.id, page, sealed, &mut plain)?;
        let mut r = Reader(&plain);
        let [version, n] = r.take()?;
        if version != VERSION || usize::from(n) > PER_PAGE {
            return None;
        }
        let (revision, lost, older) = (u32::from_be_bytes(r.take()?), u32::from_be_bytes(r.take()?), u32::from_be_bytes(r.take()?));
        let mut entries = [None; PER_PAGE];
        for e in entries.iter_mut().take(n.into()) {
            let [what, trusted] = r.take()?;
            let act = Act {
                what,
                action: u16::from_be_bytes(r.take()?),
                target: u32::from_be_bytes(r.take()?),
                reason: u16::from_be_bytes(r.take()?),
                user: Some(u64::from_be_bytes(r.take()?)).filter(|u| *u != NOBODY),
                session: r.take()?,
                address: r.take()?,
            };
            let (first, span) = (u64::from_be_bytes(r.take()?), u32::from_be_bytes(r.take()?));
            let [begun, done, failed] = [r.take()?, r.take()?, r.take()?].map(u16::from_be_bytes);
            *e = Some(Entry { act, first, trusted: trusted == 1, span, begun, done, failed });
        }
        Some((page, Content { revision, lost, oldest: page.saturating_sub(older.into()), entries }))
    }
}

fn split(number: u64) -> (u64, usize) {
    let n = PER_PAGE as u64;
    (number.checked_div(n).unwrap_or(0), usize::try_from(number.checked_rem(n).unwrap_or(0)).unwrap_or(0))
}

/// From the first time to now.
fn span(e: &Entry, time: Time) -> u32 {
    u32::try_from(time.clock.saturating_sub(e.first)).unwrap_or(u32::MAX).max(e.span)
}

struct Writer<'a>(&'a mut [u8]);
impl Writer<'_> {
    fn put(&mut self, b: &[u8]) -> Option<()> {
        let (here, rest) = core::mem::take(&mut self.0).split_at_mut_checked(b.len())?;
        here.copy_from_slice(b);
        self.0 = rest;
        Some(())
    }
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (here, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*here)
    }
}
