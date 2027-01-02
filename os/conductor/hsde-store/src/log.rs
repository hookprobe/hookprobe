// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The newest events on the disk: a ring of pages, one save at a time, all of it or nothing.
//!
//! **There is no journal.** The [`Store`] below (HPSF on a device) makes everything up to a [`Store::commit`] lasting
//! together, or nothing of it. [`Log::save`] writes a whole batch of [`Intake`] and one head, commits, and only then lets
//! the events go. So a power cut leaves the state of a save, never a part of one. **Nothing else may commit the same store**
//! between a save that failed and the next one that succeeds, and the oldest page may not be readable in that time.
//!
//! **A save that fails is done again with the same batch, at the same places.** Whether the failed one reached the disk makes
//! no difference: it holds the same bytes. No event is there twice. 
//!
//! **On HPSF, save and clear inside `Fs::run`.** It undoes what a failed one had put. A volume that says it is full is then asked for its
//! old blocks (`Fs::reclaim`), and the save is done again. Without `run` that reclaim would commit the half that was put.
//!
//! **Each start is marked.** The first save after a start begins with an [`Entry::Opened`]. Events that waited in memory when
//! the power went are gone, and nobody can count them, so an answer over this place has to say that some may be missing.
//!
//! **When the ring is full** the oldest page goes, unless it is held ([`Log::hold`]). [`Log::oldest`] says from which number on the
//! entries are there. Pages that are kept elsewhere can go before that ([`Log::clear`]).
//!
//! **The layout is a lasting one** (`HSDELOG1`, 2026-12-30): every later HSDE reads it, and `tests/lasting.rs` holds it to that.
//! Events lie here as they came, not packed; a chapter packs them.
//!
//! | Page | |
//! |---|---|
//! | 0..8 | the page's number, from 0 |
//! | 8..16 | the number of its first entry, from 1 |
//! | 16..20 | the start it belongs to |
//! | 20..22 | how many entries |
//! | 32.. | entries of [`ENTRY`] bytes; the rest is zero. The last 64 bytes always are: they are for the [`crate::seal`] |

use crate::intake::{Clock, Event, Intake, Kind, Loss, Many, Why, RECORD};
use crate::named::{Piece, What};

pub const PAGE: usize = 4096;
pub type Page = [u8; PAGE];
pub const ENTRY: usize = 80;
const HEAD: usize = 32;
/// Entries in a page.
pub const PER_PAGE: usize = (PAGE - HEAD) / ENTRY;
const MAGIC: &[u8; 8] = b"HSDELOG1";

/// What a [`Store`] or a [`crate::catalogue::Shelf`] has under a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Got {
    /// Nothing was ever put there, or it was removed.
    Nothing,
    Page,
    /// Something is there, and it is not what was put there ([`crate::seal`]).
    Broken,
}
impl From<bool> for Got {
    fn from(there: bool) -> Got {
        if there { Got::Page } else { Got::Nothing }
    }
}

/// What holds the pages. Keys are 0 (the head) to the ring's length.
pub trait Store {
    type Error;
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, Self::Error>;
    fn put(&mut self, key: u64, page: &Page) -> Result<(), Self::Error>;
    /// Everything put since the last commit lasts from now on, together. After an error it may or may not.
    fn commit(&mut self) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError<E> {
    Store(E),
    /// What is there is not a log of this layout, or it contradicts itself. Never opened as an empty one.
    Damaged,
    /// Made by another version of HSDE, most likely a newer one. Keep it, and do not begin a new one in its place.
    Layout,
    /// The ring is too short for this batch, or not as long as the one on the disk.
    Size,
    /// The ring is full of pages that must stay: [`Log::hold`]. Nothing was written.
    Held,
    /// A [`Log::save`] or a [`Log::clear`] failed before: that one has to be done again first.
    Unfinished,
}

impl<E> From<E> for LogError<E> {
    fn from(e: E) -> Self {
        LogError::Store(e)
    }
}

/// An event as it was saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Saved {
    pub event: Event,
    pub source: u8,
    pub tenant: u16,
    pub observed: bool,
    /// Milliseconds since the start that the page belongs to.
    pub received: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    Event(Saved),
    Loss(Loss),
    /// Counted in a [`Loss`] too.
    Many(Many),
    /// HSDE started here for the so-manieth time. Events just before it may be missing uncounted.
    Opened(u32),
    /// What a number in later events stands for, or a part of it: [`crate::named::Join`].
    Named(Piece),
}

/// Do these bytes begin with the name? `Some(false)`: with that of another version, which differs in the last letter.
pub(crate) fn named(b: &[u8], name: &[u8; 8]) -> Option<bool> {
    let (is, name) = (b.first_chunk::<8>()?.split_last()?, name.split_last()?);
    (is.1 == name.1).then_some(is.0 == name.0)
}
pub(crate) fn put<const L: usize>(to: &mut [u8], at: usize, v: [u8; L]) {
    if let Some(t) = to.get_mut(at..at + L) {
        t.copy_from_slice(&v);
    }
}
pub(crate) fn get<const L: usize>(from: &[u8], at: usize) -> [u8; L] {
    from.get(at..).and_then(|x| x.first_chunk()).copied().unwrap_or([0; L])
}
pub(crate) fn u64_at(from: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(get(from, at))
}
pub(crate) fn u32_at(from: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(get(from, at))
}

impl Entry {
    /// | Bytes | Event | Loss | Start |
    /// |---|---|---|---|
    /// | 0, 1 | 1, source | 2, source | 3, 0 |
    /// | 2, 3 | observed, 0 | why, 0 | 0 |
    /// | 4..6 | tenant | 0 | 0 |
    /// | 8..16 | received | noticed first | 0 |
    /// | 16..80 | the record | count, first and last (start, number), noticed last | which start |
    ///
    /// Too many of one device: 4, kind; 4..6 tenant; 8..16 first; 16..24 count; 24..28 device; 32..40 last.
    /// A place: 5, what (and 128 when shared), where its bytes begin, how long it is; 4..6 tenant; 8..12 number; 12..16 device; 16..80 bytes.
    pub(crate) fn write(&self) -> [u8; ENTRY] {
        let mut e = [0; ENTRY];
        match self {
            Entry::Event(s) => {
                put(&mut e, 0, [1, s.source, u8::from(s.observed)]);
                put(&mut e, 4, s.tenant.to_le_bytes());
                put(&mut e, 8, s.received.to_le_bytes());
                put(&mut e, 16, s.event.write());
            }
            Entry::Loss(l) => {
                put(&mut e, 0, [2, l.source, l.why as u8]);
                put(&mut e, 8, l.from.to_le_bytes());
                put(&mut e, 16, l.count.to_le_bytes());
                put(&mut e, 24, l.first.0.to_le_bytes());
                put(&mut e, 28, l.last.0.to_le_bytes());
                put(&mut e, 32, l.first.1.to_le_bytes());
                put(&mut e, 40, l.last.1.to_le_bytes());
                put(&mut e, 48, l.to.to_le_bytes());
            }
            Entry::Many(m) => {
                put(&mut e, 0, [4, m.kind as u8]);
                put(&mut e, 4, m.tenant.to_le_bytes());
                put(&mut e, 8, m.from.to_le_bytes());
                put(&mut e, 16, m.count.to_le_bytes());
                put(&mut e, 24, m.device.to_le_bytes());
                put(&mut e, 32, m.to.to_le_bytes());
            }
            Entry::Opened(n) => {
                put(&mut e, 0, [3]);
                put(&mut e, 16, n.to_le_bytes());
            }
            Entry::Named(p) => {
                put(&mut e, 0, [5, p.what as u8 | u8::from(p.shared) << 7, p.at, p.len]);
                put(&mut e, 4, p.tenant.to_le_bytes());
                put(&mut e, 8, p.number.to_le_bytes());
                put(&mut e, 12, p.by.to_le_bytes());
                put(&mut e, 16, p.bytes);
            }
        }
        e
    }

    /// Only what [`Entry::write`] writes, byte for byte.
    pub(crate) fn read(e: &[u8; ENTRY]) -> Option<Entry> {
        let [kind, source, flag] = get(e, 0);
        let found = match kind {
            1 => {
                let record: [u8; RECORD] = get(e, 16);
                let event = Event::read(&record)?;
                Entry::Event(Saved { event, source, tenant: u16::from_le_bytes(get(e, 4)), observed: flag == 1, received: u64_at(e, 8) })
            }
            2 => Entry::Loss(Loss {
                source,
                why: [Why::Missing, Why::Refused, Why::NoRoom, Why::TooMany].into_iter().find(|w| *w as u8 == flag)?,
                count: u64_at(e, 16),
                first: (u32_at(e, 24), u64_at(e, 32)),
                last: (u32_at(e, 28), u64_at(e, 40)),
                from: u64_at(e, 8),
                to: u64_at(e, 48),
            }),
            3 => Entry::Opened(u32_at(e, 16)),
            4 => Entry::Many(Many {
                tenant: u16::from_le_bytes(get(e, 4)),
                device: u32_at(e, 24),
                kind: Kind::ALL.into_iter().find(|k| *k as u8 == source)?,
                count: u64_at(e, 16),
                from: u64_at(e, 8),
                to: u64_at(e, 32),
            }),
            5 => {
                let [at, len] = get(e, 2);
                let p = Piece { tenant: u16::from_le_bytes(get(e, 4)), number: u32_at(e, 8), what: What::from(source & 127)?, by: u32_at(e, 12), shared: source & 128 != 0, at, len, bytes: get(e, 16) };
                Entry::Named(Some(p).filter(Piece::sound)?)
            }
            _ => return None,
        };
        (found.write() == *e).then_some(found)
    }

    /// The time an entry stands for, if its clock was trusted at all.
    pub fn occurred(&self) -> Option<u64> {
        match self {
            Entry::Event(s) if s.event.clock != Clock::Unknown => Some(s.event.occurred),
            _ => None,
        }
    }
}

/// Where the log stands. It changes only when a save is confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    /// The oldest page that is there, and the one that is filled now.
    first: u64,
    page: u64,
    /// Entries in it, and the number of the next one.
    fill: usize,
    next: u64,
    /// Which start this is, and whether it is on the disk yet.
    opened: u32,
    marked: bool,
}

/// The log. It holds one page in memory.
pub struct Log {
    /// Pages in the ring.
    ring: u64,
    at: State,
    tail: Page,
    /// Pages from this one on are not written over.
    hold: u64,
    /// A save failed: the page in memory may be ahead of `at`.
    stale: bool,
    /// So many of the oldest pages are being cleared, and it is not confirmed.
    clearing: u64,
}

impl Log {
    /// Open the log in `store`, or begin one where there is none. `ring`: how many pages, for good.
    pub fn open<S: Store>(store: &mut S, ring: u64) -> Result<Log, LogError<S::Error>> {
        if ring < 2 {
            return Err(LogError::Size);
        }
        let mut b = [0; PAGE];
        let got = store.get(0, &mut b)?;
        if got == Got::Broken {
            return Err(LogError::Damaged);
        }
        let at = if got == Got::Page {
            let (first, page, fill) = (u64_at(&b, 16), u64_at(&b, 24), usize::from(u16::from_le_bytes(get(&b, 44))));
            let (next, opened) = (u64_at(&b, 32), u32_at(&b, 40));
            if named(&b, MAGIC) == Some(false) {
                return Err(LogError::Layout);
            }
            let sound = b.starts_with(MAGIC) && b.iter().skip(46).all(|x| *x == 0);
            let sound = sound && first <= page && page - first < u64_at(&b, 8) && page < u64::MAX && next > 1 && (1..=PER_PAGE).contains(&fill);
            if !sound {
                return Err(LogError::Damaged);
            }
            if u64_at(&b, 8) != ring {
                return Err(LogError::Size);
            }
            // a start has pages of its own
            State { first, page: page + 1, fill: 0, next, opened: opened.checked_add(1).ok_or(LogError::Damaged)?, marked: false }
        } else {
            State { first: 0, page: 0, fill: 0, next: 1, opened: 1, marked: false }
        };
        Ok(Log { ring, at, hold: u64::MAX, tail: [0; PAGE], stale: false, clearing: 0 })
    }

    /// The pages that are there, the oldest first: for [`Log::read`].
    pub fn pages(&self) -> core::ops::Range<u64> {
        self.at.first..self.at.page + u64::from(self.at.fill > 0)
    }
    /// The number of the next entry. All before it were saved.
    pub fn next(&self) -> u64 {
        self.at.next
    }
    /// How many pages it can have.
    pub fn ring(&self) -> u64 {
        self.ring
    }
    /// Which start this is.
    pub fn opened(&self) -> u32 {
        self.at.opened
    }

    /// The last save failed and has to be done again: until then no page is turned and nothing is cleared.
    pub fn failed(&self) -> bool {
        self.stale
    }

    /// Never write over `page` or a later one: they are not kept anywhere else yet. Until the first call nothing is held.
    pub fn hold(&mut self, page: u64) {
        self.hold = page;
    }

    /// The next save begins a page of its own, as after a start, and the page that was being filled is never written again. `false`: a save or
    /// a clearing failed and has to be done again first.
    pub fn turn(&mut self) -> bool {
        if self.stale || self.clearing > 0 {
            return false;
        }
        if self.at.fill > 0 {
            (self.at.page, self.at.fill) = (self.at.page + 1, 0);
        }
        true
    }

    /// Write zeros over up to `most` of the oldest pages that are kept elsewhere ([`Log::hold`]), and let them go. How many; 0 when
    /// none is left. For when somebody was taken out of the chapters, or a chapter went by age: the log still has those events.
    ///
    /// The page that was written last stays. **Whoever takes a person out therefore leaves their events in it out at the next sealing,** too. After an error, and after a start, do it again. **What lies below may keep the old bytes for
    /// a while:** HPSF writes to a new place, and a snapshot holds the old one until it goes.
    pub fn clear<S: Store>(&mut self, store: &mut S, most: u64) -> Result<u64, LogError<S::Error>> {
        if self.stale {
            return Err(LogError::Unfinished);
        }
        if self.hold == u64::MAX {
            return Err(LogError::Held);
        }
        let old = self.hold.min(self.pages().end.saturating_sub(1)).saturating_sub(self.at.first);
        let n = old.min(most).max(self.clearing);
        if n == 0 {
            return Ok(0);
        }
        self.clearing = n;
        let first = self.at.first + n;
        let mut head = [0; PAGE];
        if store.get(0, &mut head)? != Got::Page {
            return Err(LogError::Damaged);
        }
        for page in self.at.first..first {
            store.put(self.key(page), &[0; PAGE])?;
        }
        put(&mut head, 16, first.to_le_bytes());
        store.put(0, &head)?;
        store.commit()?;
        (self.at.first, self.clearing) = (first, 0);
        Ok(n)
    }

    pub(crate) fn key(&self, page: u64) -> u64 {
        1 + page % self.ring
    }

    /// The number of the oldest entry that is still there. What came before it was let go because the ring was full.
    pub fn oldest<S: Store>(&self, store: &mut S, scratch: &mut Page) -> Result<u64, LogError<S::Error>> {
        if self.pages().is_empty() {
            return Ok(self.at.next);
        }
        self.load(store, self.at.first, scratch)?;
        Ok(u64_at(scratch, 8))
    }

    /// Read a page and check its head. The entries in it that count.
    fn load<S: Store>(&self, store: &mut S, page: u64, out: &mut Page) -> Result<usize, LogError<S::Error>> {
        if !self.pages().contains(&page) || store.get(self.key(page), out)? != Got::Page {
            return Err(LogError::Damaged);
        }
        let n = usize::from(u16::from_le_bytes(get(out, 20)));
        let first = u64_at(out, 8);
        // a page may hold more than the head knows, when a failed save reached the disk
        let n = if page == self.at.page { n.min(self.at.fill) } else { n };
        let end = first.checked_add(n as u64);
        if u64_at(out, 0) != page || first == 0 || !(1..=PER_PAGE).contains(&n) || end.is_none_or(|e| e > self.at.next) {
            return Err(LogError::Damaged);
        }
        Ok(n)
    }

    /// The entries of one page with their numbers. A page with a single entry that is none is damaged as a whole: it is never
    /// read by halves.
    pub fn read<'a, S: Store>(&self, store: &mut S, page: u64, scratch: &'a mut Page) -> Result<impl Iterator<Item = (u64, Entry)> + use<'a, S>, LogError<S::Error>> {
        let n = self.load(store, page, scratch)?;
        let first = u64_at(scratch, 8);
        let entries = move |b: &'a Page| b.get(HEAD..).unwrap_or(&[]).as_chunks::<ENTRY>().0.iter().take(n).map(Entry::read);
        let page: &'a Page = scratch;
        if entries(page).any(|e| e.is_none()) {
            return Err(LogError::Damaged);
        }
        Ok((first..).zip(entries(page).flatten()))
    }

    /// Save what waits in `intake`, and let go of it when it lasts. The number of entries. After an error nothing is lost: call
    /// it again.
    pub fn save<S: Store, const N: usize>(&mut self, store: &mut S, intake: &mut Intake<N>, now: u64) -> Result<usize, LogError<S::Error>> {
        if self.clearing > 0 {
            return Err(LogError::Unfinished);
        }
        let cut = intake.cut(now);
        let losses = intake.losses().count() + intake.many().count() + intake.names().count();
        if cut.events + losses == 0 {
            intake.saved(cut, now);
            return Ok(0);
        }
        let all = usize::from(!self.at.marked) + losses + cut.events;
        // the page that is filled now stays until the batch lasts: a failed save has to read it again
        if (self.at.fill + all).div_ceil(PER_PAGE) as u64 >= self.ring {
            return Err(LogError::Size);
        }
        let last = self.at.page + ((self.at.fill + all).div_ceil(PER_PAGE) as u64).saturating_sub(1);
        if (last + 1).saturating_sub(self.ring) > self.hold {
            return Err(LogError::Held);
        }
        if self.stale && self.at.fill > 0 {
            // it may hold entries of the failed save already: they are written again, the same bytes at the same places
            let mut again = [0; PAGE];
            self.load(store, self.at.page, &mut again)?;
            self.tail = again;
        }
        self.stale = true;
        let mut s = self.at;
        let mark = (!s.marked).then_some(Entry::Opened(s.opened));
        let events = intake.events().map(|k| {
            Entry::Event(Saved { event: k.event, source: k.writer.source, tenant: k.writer.tenant, observed: k.writer.observed, received: k.received })
        });
        for e in mark.into_iter().chain(intake.losses().map(|l| Entry::Loss(*l))).chain(intake.many().map(|m| Entry::Many(*m))).chain(intake.names().map(|p| Entry::Named(*p))).chain(events) {
            if s.fill == PER_PAGE {
                store.put(self.key(s.page), &self.tail)?;
                (s.page, s.fill) = (s.page + 1, 0);
            }
            if s.fill == 0 {
                self.tail = [0; PAGE];
                put(&mut self.tail, 0, s.page.to_le_bytes());
                put(&mut self.tail, 8, s.next.to_le_bytes());
                put(&mut self.tail, 16, s.opened.to_le_bytes());
            }
            put(&mut self.tail, HEAD + s.fill * ENTRY, e.write());
            (s.fill, s.next) = (s.fill + 1, s.next + 1);
            put(&mut self.tail, 20, (s.fill as u16).to_le_bytes());
        }
        store.put(self.key(s.page), &self.tail)?;
        s.first = s.first.max((s.page + 1).saturating_sub(self.ring));
        s.marked = true;
        let mut head = [0; PAGE];
        put(&mut head, 0, *MAGIC);
        put(&mut head, 8, self.ring.to_le_bytes());
        put(&mut head, 16, s.first.to_le_bytes());
        put(&mut head, 24, s.page.to_le_bytes());
        put(&mut head, 32, s.next.to_le_bytes());
        put(&mut head, 40, s.opened.to_le_bytes());
        put(&mut head, 44, (s.fill as u16).to_le_bytes());
        store.put(0, &head)?;
        store.commit()?;
        (self.at, self.stale) = (s, false);
        intake.saved(cut, now);
        Ok(all)
    }
}
