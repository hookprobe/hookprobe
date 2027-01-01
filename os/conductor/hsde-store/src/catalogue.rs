// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The catalogue: which chapters there are, where they lie, and what goes when.
//!
//! **Nothing is let go before its chapter lasts.** [`Catalogue::sealed`] is the first page of the log that no chapter has. Given to
//! [`crate::log::Log::hold`], the log refuses to write over it or anything after it; events then wait in the intake, and what does
//! not fit there is counted.
//!
//! **What goes:**
//! - **by age** ([`Catalogue::age`]), measured from the moment before the oldest event of a chapter came in, by the clock of this
//!   machine. The times that events carry are not asked: somebody who sends events could otherwise make them last or vanish;
//! - **for want of room** when a new chapter comes: the oldest chapter of the tenant that has the most, so one tenant cannot push out
//!   the past of another. **Nor can one device push out that of the others:** while the companions ([`crate::chapter::Loud`]) have more
//!   than a quarter of what this tenant has, one of them goes in its place, the one with the most pages for its time and age. So what
//!   was written ten times as fast stays a tenth as long, and all of it goes sooner than a chapter of the others;
//! - **a person or device** by [`Catalogue::replace`]: the same chapter, written anew without them.
//!
//! **A cut at any write is harmless.** New things are written under names that nothing uses, then the list, then the head, and only
//! then is anything removed. Whatever the head does not lead to is removed at the next start. This holds even on a disk that keeps
//! only some first part of the writes; HPSF keeps all or none.
//!
//! **A long write can be split** ([`Catalogue::ahead`]): the pages of new chapters and of the list that the change makes, a few in each step, so that
//! an alert can be saved in between. They may last before the head leads to them. A start removes them, and never uses their names again.
//! Until the head is written nothing has changed, here or on the disk.
//!
//! **Encryption** is around this ([`crate::seal`]): each page is sealed under its name, so that one cannot stand in for another. A name
//! is used again only if what had it never lasted; so it must not serve as a nonce.
//!
//! **The layout is a lasting one** (`HSDECAT2`, 2026-12-30), like those of [`crate::log`] and [`crate::segment`]; `tests/lasting.rs` holds
//! every later HSDE to it. Thing 0 is the head:
//!
//! | Bytes | |
//! |---|---|
//! | 0, 8, 16, 24 | name, the list's place, the next unused place, pages of the log that are sealed |
//! | 32, 36 | chapters, 1 when the next field is known |
//! | 40 | when the last chapters were sealed |
//!
//! The list has 96 bytes for each chapter: place, from, to, length, first time, since, earliest, latest, tenant, sources, flags (1 a first time, 2 a moment,
//! 4 something without a time, 8 a companion), end. A companion stands directly behind its chapter.

use crate::chapter::{places_at, Body, Chapter, Place, PLACE};
use crate::named::{self, Named};
use crate::keeper::TENANTS;
use crate::log::{get, named, put, u32_at, u64_at, Got, Page, PAGE};
use crate::seal::DATA;
use crate::segment::Times;

const MAGIC: &[u8; 8] = b"HSDECAT2";
const ROW: usize = 64 + 4 + PLACE;
const PER_PAGE: usize = DATA / ROW;

/// What holds the things. Each has a number and pages from 0.
pub trait Shelf {
    type Error;
    /// `tenant`: whose chapter it is, for its key; `None` for the head and the list, which are about all.
    fn get(&mut self, thing: u64, page: u64, tenant: Option<u16>, out: &mut Page) -> Result<Got, Self::Error>;
    fn put(&mut self, thing: u64, page: u64, tenant: Option<u16>, from: &Page) -> Result<(), Self::Error>;
    /// The whole thing. It is no error when there is none.
    fn remove(&mut self, thing: u64) -> Result<(), Self::Error>;
    /// The thing with the smallest number above this one.
    fn after(&mut self, thing: u64) -> Result<Option<u64>, Self::Error>;
    /// Everything since the last commit lasts from now on, together. After an error it may or may not.
    fn commit(&mut self) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogueError<E> {
    Shelf(E),
    /// What is there is no catalogue, or it contradicts itself. Never opened as an empty one.
    Damaged,
    /// Made by another version of HSDE, most likely a newer one. Nothing was removed. Keep it, and do not begin a new one in its place.
    Layout,
    /// The chapters do not go on where the last ones ended, one is there twice, or a tenant that has some is missing.
    Chapters,
    /// It would not fit if everything else went.
    Room,
    /// There is no such chapter.
    Unknown,
    /// A change failed before. What lasts is only known after [`Catalogue::open`].
    Reopen,
}
use CatalogueError::{Chapters, Damaged, Layout, Reopen, Room, Unknown};

impl<E> From<E> for CatalogueError<E> {
    fn from(e: E) -> Self {
        CatalogueError::Shelf(e)
    }
}

/// One chapter in the catalogue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    /// Where its bytes lie.
    pub thing: u64,
    pub tenant: u16,
    pub sources: u8,
    /// Pages of the log.
    pub from: u64,
    pub to: u64,
    /// Bytes.
    pub len: u64,
    /// As in [`Chapter`].
    pub first: Option<u64>,
    pub end: Place,
    /// Its events came in after this moment, by this machine's clock.
    pub since: Option<u64>,
    /// The earliest and the latest time in it ([`Body::times`]), so that a question can pass it by. `undated` is 1 when something in it
    /// has no time.
    pub times: Times,
    /// The companion of the chapter before it.
    pub loud: bool,
}

impl Row {
    const NONE: Row = Row { thing: 0, tenant: 0, sources: 0, from: 0, to: 0, len: 0, first: None, end: Place::NONE, since: None, times: Times::NONE, loud: false };

    /// Pages that its bytes use.
    pub fn pages(&self) -> u64 {
        self.len.div_ceil(DATA as u64)
    }
    fn write(&self) -> [u8; ROW] {
        let mut b = [0; ROW];
        for (i, v) in [self.thing, self.from, self.to, self.len, self.first.unwrap_or(0), self.since.unwrap_or(0), self.times.first, self.times.last].into_iter().enumerate() {
            put(&mut b, i * 8, v.to_le_bytes());
        }
        put(&mut b, 64, self.tenant.to_le_bytes());
        put(&mut b, 66, [self.sources, u8::from(self.first.is_some()) | u8::from(self.since.is_some()) << 1 | (self.times.undated as u8) << 2 | u8::from(self.loud) << 3]);
        put(&mut b, 68, self.end.write());
        b
    }
    /// [`list`] shows whether it was written like that.
    fn read(b: &[u8; ROW]) -> Option<Row> {
        let [sources, flags] = get(b, 66);
        Some(Row {
            thing: u64_at(b, 0),
            from: u64_at(b, 8),
            to: u64_at(b, 16),
            len: u64_at(b, 24),
            first: (flags & 1 != 0).then_some(u64_at(b, 32)),
            since: (flags & 2 != 0).then_some(u64_at(b, 40)),
            times: Times { first: u64_at(b, 48), last: u64_at(b, 56), undated: u32::from(flags >> 2 & 1) },
            tenant: u16::from_le_bytes(get(b, 64)),
            sources,
            end: Place::read(&get(b, 68))?,
            loud: flags & 8 != 0,
        })
    }
}

/// Goes through the places of all chapters of a tenant, the newest chapter first. Only their pages are read. For two uses: to name the numbers in
/// an answer, and to give them back to the giver of numbers after a start (take the first of each number, and before that
/// what the log has).
pub struct Names {
    tenant: u16,
    /// Chapters before this one (its last page, is it a companion) are still to come.
    before: (u64, bool),
    /// The one that is being read, the next page of its beginning, and the next one of its places.
    now: Option<(Row, u64, Option<u64>)>,
    /// Chapters whose places could not be read, or not all.
    pub damaged: u64,
}

impl Names {
    pub fn new(tenant: u16) -> Names {
        Names { tenant, before: (u64::MAX, true), now: None, damaged: 0 }
    }
    /// Read one page. `true` when there are no more. `memory`: as long as the longest chapter ([`Row::len`]) and left alone between two steps, or this is
    /// [`Room`](CatalogueError::Room). A chapter that was written anew meanwhile is read again; one that went is passed by.
    pub fn step<S: Shelf, const N: usize>(&mut self, c: &Catalogue<N>, shelf: &mut S, memory: &mut [u8], mut each: impl FnMut(&Row, Named)) -> Result<bool, CatalogueError<S::Error>> {
        let (row, start, places) = match self.now.filter(|(r, ..)| c.rows().contains(r)) {
            Some(now) => now,
            None => match c.rows().iter().rev().find(|r| r.tenant == self.tenant && (r.to, r.loud) < self.before) {
                Some(r) => (*r, 0, None),
                None => return Ok(true),
            },
        };
        let page = places.unwrap_or(start);
        self.now = {
            match c.page(shelf, &row, page, memory) {
                Ok(()) => {
                    let there = |pages: u64| memory.get(..usize::try_from((pages * DATA as u64).min(row.len)).unwrap_or(0)).unwrap_or(&[]);
                    let read = if places.is_some() { page } else { start } + 1;
                    let start = if places.is_some() { start } else { read };
                    match places_at(there(start), row.len) {
                        Some(Ok(r)) if r.is_empty() => None,
                        // the first page of the places that is not there with the beginning
                        Some(Ok(r)) => {
                            let next = places.map_or((r.start / DATA as u64).max(start), |_| read);
                            if next < row.pages() {
                                Some((row, start, Some(next)))
                            } else {
                                let bytes = usize::try_from(r.start).ok().and_then(|from| memory.get(from..usize::try_from(r.end).ok()?)).unwrap_or(&[]);
                                for p in named::read(bytes) {
                                    match p {
                                        Ok(p) => each(&row, p),
                                        Err(()) => self.damaged += 1,
                                    }
                                }
                                None
                            }
                        }
                        Some(Err(_)) => Some((row, start, None)),
                        _ => {
                            self.damaged += 1;
                            None
                        }
                    }
                }
                Err(Damaged) => {
                    self.damaged += 1;
                    None
                }
                Err(e) => return Err(e),
            }
        };
        if self.now.is_none() {
            self.before = (row.to, row.loud);
        }
        Ok(false)
    }
}

/// The times of a chapter's bytes. What is no chapter is never passed by.
fn times(bytes: &[u8]) -> Times {
    let t = Body::open(bytes).map_or(Times { undated: 1, ..Times::NONE }, |b| b.times());
    Times { undated: t.undated.min(1), ..t }
}

/// One page of the list.
fn list(rows: &[Row]) -> Page {
    let mut b = [0; PAGE];
    for (i, r) in rows.iter().enumerate() {
        put(&mut b, i * ROW, r.write());
    }
    b
}

/// What can happen to the chapters.
#[derive(Clone, Copy)]
pub enum Change<'a> {
    /// As [`Catalogue::add`].
    Add { now: Option<u64>, new: &'a [(Chapter, &'a [u8])] },
    /// As [`Catalogue::age`].
    Age { now: u64, most: u64 },
    /// As [`Catalogue::replace`].
    Replace { thing: u64, first: Option<u64>, bytes: &'a [u8] },
    /// As [`Catalogue::renew`].
    Renew,
}

/// The chapters as they are after a change, beside [`Catalogue::goes`] and [`Catalogue::come`].
struct Plan<'a> {
    bytes: [(u16, &'a [u8]); 2 * TENANTS],
    /// Chapters in it.
    new: usize,
    /// The first of them in the place of this one, or all of them at the end.
    at: Option<usize>,
    sealed: u64,
    when: Option<u64>,
}
impl<'a> Plan<'a> {
    fn bytes(&self) -> &[(u16, &'a [u8])] {
        self.bytes.get(..self.new).unwrap_or(&[])
    }
}

/// At most `N` chapters. It holds their rows in memory, not the chapters.
pub struct Catalogue<const N: usize> {
    /// Pages that all chapters together may use.
    room: u64,
    rows: [Row; N],
    len: usize,
    /// Those that go with the change that is being made.
    goes: [bool; N],
    /// Its new chapters. `thing` counts from the next unused name.
    come: [Row; 2 * TENANTS],
    /// Where the list lies, and the next unused place.
    list: u64,
    next: u64,
    sealed: u64,
    /// When the last chapters were sealed, or the catalogue was begun.
    at: Option<u64>,
    stale: bool,
    /// Pages of the next change that are written, under the next names, and a sum of what is in them. How many names it has.
    ahead: Ahead,
}
#[derive(Clone, Copy, Default)]
struct Ahead {
    pages: u64,
    sum: u64,
    names: u64,
}

/// Goes on with a sum of pages. It only has to notice when somebody gives other bytes than before.
fn sum(h: u64, thing: u64, page: u64, b: &Page) -> u64 {
    let mix = |h: u64, v: u64| (h ^ v).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29);
    b.as_chunks::<8>().0.iter().map(|w| u64::from_le_bytes(*w)).fold([thing, page].into_iter().fold(h, mix), mix)
}

impl<const N: usize> Catalogue<N> {
    /// Open the catalogue, or begin one where there is nothing: before the first event is saved, for the age of the first
    /// chapters. `now`: milliseconds since 1970 by a clock that can be trusted, or `None`. Removes what an interrupted change left.
    ///
    /// **The list is made on the stack here,** 161 bytes a chapter. Where that is too much: [`Catalogue::empty`] in a place of its own, and [`Catalogue::load`].
    pub fn open<S: Shelf>(shelf: &mut S, room: u64, now: Option<u64>) -> Result<Self, CatalogueError<S::Error>> {
        let mut c = Catalogue::empty();
        c.load(shelf, room, now)?;
        Ok(c)
    }
    /// One that was not opened yet. It refuses every change until [`Catalogue::load`] went well.
    pub const fn empty() -> Self {
        Catalogue { room: 0, rows: [Row::NONE; N], len: 0, goes: [false; N], come: [Row::NONE; 2 * TENANTS], list: 0, next: 1, sealed: 0, at: None, stale: true, ahead: Ahead { pages: 0, sum: 0, names: 0 } }
    }
    /// As [`Catalogue::open`], in the memory that this one has, and as often as needed. After an error it has no chapters and refuses every change.
    pub fn load<S: Shelf>(&mut self, shelf: &mut S, room: u64, now: Option<u64>) -> Result<(), CatalogueError<S::Error>> {
        (self.room, self.len, self.list, self.next, self.sealed, self.at, self.stale) = (room, 0, 0, 1, 0, now, true);
        self.ahead = Ahead::default();
        let done = self.fill(shelf);
        match done {
            Ok(()) => self.stale = false,
            Err(_) => (self.len, self.sealed) = (0, 0),
        }
        done
    }
    fn fill<S: Shelf>(&mut self, shelf: &mut S) -> Result<(), CatalogueError<S::Error>> {
        let mut b = [0; PAGE];
        let got = shelf.get(0, 0, None, &mut b)?;
        if got == Got::Broken {
            return Err(Damaged);
        }
        if got == Got::Nothing {
            if shelf.after(0)?.is_some() {
                return Err(Damaged);
            }
            shelf.put(0, 0, None, &self.head())?;
            shelf.commit()?;
            return Ok(());
        }
        if named(&b, MAGIC) == Some(false) {
            return Err(Layout);
        }
        (self.list, self.next, self.sealed, self.len) = (u64_at(&b, 8), u64_at(&b, 16), u64_at(&b, 24), u32_at(&b, 32) as usize);
        self.at = (u32_at(&b, 36) != 0).then_some(u64_at(&b, 40));
        // the head is what this writes, byte for byte
        if self.head() != b || self.next > u64::MAX / 2 || self.list >= self.next || (self.list == 0) != (self.sealed == 0) {
            return Err(Damaged);
        }
        for (page, rows) in (0..).zip(self.rows.get_mut(..self.len).ok_or(Room)?.chunks_mut(PER_PAGE)) {
            if shelf.get(self.list, page, None, &mut b)? != Got::Page {
                return Err(Damaged);
            }
            for (to, from) in rows.iter_mut().zip(b.as_chunks().0) {
                *to = Row::read(from).ok_or(Damaged)?;
            }
            if list(rows) != b {
                return Err(Damaged);
            }
        }
        if !self.sound() {
            return Err(Damaged);
        }
        // what was written ahead has lasted, so its names are not used again: the head has to say so before it is removed. The list goes with the head,
        // as always, so that both have the same key
        let (mut last, mut at) = (0, self.next - 1);
        while let Some(thing) = shelf.after(at)? {
            (last, at) = (if thing < u64::MAX / 4 { thing } else { last }, thing);
        }
        if last > 0 {
            self.next = last + 1;
            self.stale = false;
            return self.renew(shelf);
        }
        if self.sweep(shelf)? {
            shelf.commit()?;
        }
        Ok(())
    }

    /// The chapters, in the order they were sealed.
    pub fn rows(&self) -> &[Row] {
        self.rows.get(..self.len).unwrap_or(&[])
    }
    /// The first page of the log that is in no chapter: for [`crate::log::Log::hold`] and the next [`crate::chapter::Sealer`].
    pub fn sealed(&self) -> u64 {
        self.sealed
    }
    /// Events that are in no chapter came in after this moment. `None`: nobody knew the time.
    pub fn at(&self) -> Option<u64> {
        self.at
    }
    /// Pages that the chapters use.
    pub fn pages(&self) -> u64 {
        self.rows().iter().map(Row::pages).sum()
    }

    /// Write some pages of what this change needs, of its chapters and its list. Call it until it says `true`: it had nothing left to write. The change
    /// itself then writes only the head.
    ///
    /// Other changes may come in between, and this one may be another than before: then it begins again, or the change writes everything itself.
    pub fn ahead<S: Shelf>(&mut self, shelf: &mut S, change: &Change, pages: u64) -> Result<bool, CatalogueError<S::Error>> {
        self.fresh()?;
        let Some(plan) = self.plan(change)? else { return Ok(true) };
        self.run(shelf, &plan, Some(pages))
    }
    /// Make this change. How many chapters went.
    pub fn change<S: Shelf>(&mut self, shelf: &mut S, change: &Change) -> Result<usize, CatalogueError<S::Error>> {
        self.fresh()?;
        let Some(plan) = self.plan(change)? else { return Ok(0) };
        let gone = self.goes.iter().take(self.len).filter(|g| **g).count();
        self.stale = true;
        self.run(shelf, &plan, None)?;
        Ok(gone)
    }

    /// Use nothing of what was written ahead.
    pub(crate) fn begin_again(&mut self) {
        self.next += self.ahead.names;
        self.ahead = Ahead::default();
    }

    /// What is there after this change, and who goes. `None`: nothing would change.
    fn plan<'a, E>(&mut self, change: &Change<'a>) -> Result<Option<Plan<'a>>, CatalogueError<E>> {
        self.goes.fill(false);
        let mut plan = Plan { bytes: [(0, &[]); 2 * TENANTS], new: 0, at: None, sealed: self.sealed, when: self.at };
        match *change {
            Change::Renew => {}
            Change::Age { now, most } => {
                // where nobody knew the time, the next chapter's moment is later than all events of this one
                let due = self.rows().iter().rev().find(|r| r.since.is_some_and(|s| now.saturating_sub(s) >= most)).map(|r| r.to);
                let Some(due) = due else { return Ok(None) };
                self.go(|r| r.to <= due);
            }
            Change::Replace { thing, first, bytes } => {
                let at = self.rows().iter().position(|r| r.thing == thing).ok_or(Unknown)?;
                let old = self.rows.get(at).copied().ok_or(Unknown)?;
                if self.pages() - old.pages() + bytes.len().div_ceil(DATA) as u64 > self.room {
                    return Err(Room);
                }
                (plan.at, plan.new) = (Some(at), 1);
                plan.bytes[0] = (old.tenant, bytes);
                self.come[0] = Row { thing: 0, first, len: bytes.len() as u64, times: times(bytes), ..old };
            }
            Change::Add { now, new } => {
                let to = new.first().ok_or(Chapters)?.0.to;
                let twice = new.iter().enumerate().any(|(i, (c, _))| new.iter().take(i).any(|(d, _)| (c.tenant, c.loud) == (d.tenant, d.loud)));
                let alone = new.iter().enumerate().any(|(i, (c, _))| c.loud && !i.checked_sub(1).and_then(|i| new.get(i)).is_some_and(|(d, _)| Chapter { loud: true, ..*d } == *c));
                if to <= self.sealed || twice || alone || new.iter().any(|(c, _)| (c.from, c.to) != (self.sealed, to)) || self.rows().iter().any(|r| !new.iter().any(|(c, _)| c.tenant == r.tenant)) {
                    return Err(Chapters);
                }
                let need = new.iter().map(|(_, b)| b.len().div_ceil(DATA) as u64).sum::<u64>();
                if need > self.room || new.len() > N.min(2 * TENANTS) {
                    return Err(Room);
                }
                while self.left().map(Row::pages).sum::<u64>() + need > self.room || self.left().count() + new.len() > N {
                    // every tenant that has chapters is among the new ones
                    let most = new.iter().map(|(c, _)| self.used(c.tenant)).max().unwrap_or(0);
                    let most = self.left().map(|r| r.tenant).filter(|t| new.iter().any(|(c, _)| c.tenant == *t && self.used(*t) == most)).last().ok_or(Room)?;
                    let goes = self.loudest(most, self.left().count() + new.len() > N).or_else(|| self.left().find(|r| r.tenant == most).copied()).ok_or(Room)?;
                    // a chapter takes its companion with it
                    self.go(|r| r.tenant == most && r.to == goes.to && (!goes.loud || r.loud));
                }
                for ((i, (c, bytes)), (row, b)) in (0..).zip(new).zip(self.come.iter_mut().zip(&mut plan.bytes)) {
                    *row = Row { thing: i, tenant: c.tenant, sources: c.sources, from: c.from, to, len: bytes.len() as u64, first: c.first, end: c.end, since: self.at, times: times(bytes), loud: c.loud };
                    *b = (c.tenant, bytes);
                }
                (plan.new, plan.sealed, plan.when) = (new.len(), to, now.or(self.at));
            }
        }
        Ok(Some(plan))
    }
    fn go(&mut self, goes: impl Fn(&Row) -> bool) {
        self.goes.iter_mut().zip(&self.rows).take(self.len).filter(|(_, r)| goes(r)).for_each(|(g, _)| *g = true);
    }
    /// The chapters that stay.
    fn left(&self) -> impl Iterator<Item = &Row> {
        self.rows().iter().zip(&self.goes).filter(|(_, g)| !**g).map(|(r, _)| r)
    }

    /// The first `to` pages of what a change writes before the head, in their order: which of its things, whose, which page.
    fn each<E>(&self, plan: &Plan, to: u64, mut f: impl FnMut(u64, u64, Option<u16>, u64, &Page) -> Result<(), E>) -> Result<u64, E> {
        let mut n = 0;
        for (thing, (tenant, bytes)) in (0..).zip(plan.bytes()) {
            for (page, part) in (0..).zip(bytes.chunks(DATA)) {
                if n >= to {
                    return Ok(n);
                }
                let mut b = [0; PAGE];
                b.iter_mut().zip(part).for_each(|(to, x)| *to = *x);
                f(n, thing, Some(*tenant), page, &b)?;
                n += 1;
            }
        }
        // no chapter yet, so no list either
        if plan.sealed == 0 {
            return Ok(n);
        }
        let named = |r: &Row| Row { thing: self.next + r.thing, ..*r };
        let new = self.come.get(..plan.new).unwrap_or(&[]);
        let old = self.rows().iter().zip(&self.goes).enumerate().filter(|(_, (_, g))| !**g);
        let old = old.map(|(i, (r, _))| if plan.at == Some(i) { new.first().map_or(*r, named) } else { *r });
        let mut rows = old.chain(new.iter().filter(|_| plan.at.is_none()).map(named)).peekable();
        for page in 0.. {
            if n >= to || rows.peek().is_none() {
                break;
            }
            let mut b = [0; PAGE];
            b.as_chunks_mut::<ROW>().0.iter_mut().take(PER_PAGE).zip(rows.by_ref()).for_each(|(to, r)| *to = r.write());
            f(n, plan.new as u64, None, page, &b)?;
            n += 1;
        }
        Ok(n)
    }

    /// Some more pages of this change, or all that are left and then the head, and only then the removals. `true` when there was nothing left to write.
    fn run<S: Shelf>(&mut self, shelf: &mut S, plan: &Plan, pages: Option<u64>) -> Result<bool, CatalogueError<S::Error>> {
        let names = plan.new as u64 + u64::from(plan.sealed > 0);
        // what is written ahead is used when it is the beginning of this. Otherwise its names are not used again, and the next head has it removed
        let (a, mut h) = (self.ahead, 0);
        if a.pages > 0 {
            let n = self.each(plan, a.pages, |_, thing, _, page, b| {
                h = sum(h, thing, page, b);
                Ok::<_, S::Error>(())
            })?;
            if (n, h, names) != (a.pages, a.sum, a.names) {
                self.begin_again();
                h = 0;
            }
        }
        let (from, to) = (self.ahead.pages, pages.map_or(u64::MAX, |p| self.ahead.pages.saturating_add(p)));
        // the one after the last says whether there is more; it is not written
        self.stale = true;
        let (next, mut wrote) = (self.next, from);
        self.each(plan, to, |n, thing, tenant, page, b| {
            if n >= from {
                h = sum(h, thing, page, b);
                shelf.put(next + thing, page, tenant, b)?;
                wrote = n + 1;
            }
            Ok::<_, S::Error>(())
        })?;
        if pages.is_some() {
            if wrote > from {
                shelf.commit()?;
                self.ahead = Ahead { pages: wrote, sum: h, names };
            }
            self.stale = false;
            return Ok(wrote == from);
        }
        let new = self.come.get(..plan.new).unwrap_or(&[]);
        if let Some((r, n)) = plan.at.and_then(|i| self.rows.get_mut(i)).zip(new.first()) {
            *r = Row { thing: next + n.thing, ..*n };
        }
        let mut len = 0;
        for i in 0..self.len {
            if self.goes.get(i) == Some(&false) {
                self.rows.swap(len, i);
                len += 1;
            }
        }
        self.len = len;
        for n in new.iter().filter(|_| plan.at.is_none()) {
            *self.rows.get_mut(self.len).ok_or(Room)? = Row { thing: next + n.thing, ..*n };
            self.len += 1;
        }
        if plan.sealed > 0 {
            self.list = next + plan.new as u64;
        }
        (self.next, self.sealed, self.at, self.ahead) = (next + names, plan.sealed, plan.when, Ahead::default());
        shelf.put(0, 0, None, &self.head())?;
        self.sweep(shelf)?;
        shelf.commit()?;
        self.stale = false;
        Ok(true)
    }

    /// Keep the next chapter of each tenant, all of the same pages of the log, with their bytes. A tenant that has chapters must be
    /// among them, also when nothing of it came. A companion follows its chapter and is the same but for its bytes. How many old chapters went to make room.
    ///
    /// `now`: a time before all that is in the log from the end of these chapters on, by a clock that can be trusted; `None` when nobody knows one.
    pub fn add<S: Shelf>(&mut self, shelf: &mut S, now: Option<u64>, new: &[(Chapter, &[u8])]) -> Result<usize, CatalogueError<S::Error>> {
        self.change(shelf, &Change::Add { now, new })
    }

    /// Let go of every chapter with an event that may have come in `most` milliseconds ago or earlier, and of all before it. How many.
    /// `now`: by a clock that can be trusted, for a wrong one removes too much.
    pub fn age<S: Shelf>(&mut self, shelf: &mut S, now: u64, most: u64) -> Result<usize, CatalogueError<S::Error>> {
        self.change(shelf, &Change::Age { now, most })
    }

    /// Put `bytes` in the place of the chapter at `thing`: the same pages of the log, written anew without somebody. `first`: as in
    /// [`Chapter`], of the events that are left.
    pub fn replace<S: Shelf>(&mut self, shelf: &mut S, thing: u64, first: Option<u64>, bytes: &[u8]) -> Result<(), CatalogueError<S::Error>> {
        self.change(shelf, &Change::Replace { thing, first, bytes }).map(|_| ())
    }

    /// The same chapters, with the list and the head written once more: under the newer key ([`crate::round`]).
    pub fn renew<S: Shelf>(&mut self, shelf: &mut S) -> Result<(), CatalogueError<S::Error>> {
        self.change(shelf, &Change::Renew).map(|_| ())
    }

    /// The bytes of a chapter into `out`. [`Damaged`](CatalogueError::Damaged) when they are not all there: leave that chapter out of
    /// the question, and the answer tells it.
    pub fn read<'o, S: Shelf>(&self, shelf: &mut S, row: &Row, out: &'o mut [u8]) -> Result<&'o [u8], CatalogueError<S::Error>> {
        let out = usize::try_from(row.len).ok().and_then(|n| out.get_mut(..n)).ok_or(Room)?;
        for page in 0..row.pages() {
            self.page(shelf, row, page, out)?;
        }
        Ok(out)
    }
    /// One page of them, to its place in `out`.
    pub fn page<S: Shelf>(&self, shelf: &mut S, row: &Row, page: u64, out: &mut [u8]) -> Result<(), CatalogueError<S::Error>> {
        // no memory would be enough for one without bytes, and it must not stop whoever goes through all of them
        if row.len == 0 {
            return Err(Damaged);
        }
        let out = usize::try_from(row.len).ok().and_then(|n| out.get_mut(..n)).ok_or(Room)?;
        let to = usize::try_from(page).ok().and_then(|p| out.chunks_mut(DATA).nth(p)).ok_or(Room)?;
        let mut b = [0; PAGE];
        if shelf.get(row.thing, page, Some(row.tenant), &mut b)? != Got::Page {
            return Err(Damaged);
        }
        to.iter_mut().zip(b).for_each(|(to, x)| *to = x);
        Ok(())
    }

    fn fresh<E>(&self) -> Result<(), CatalogueError<E>> {
        if self.stale { Err(Reopen) } else { Ok(()) }
    }
    /// The companion that goes next, while they have more than a quarter of what the tenant has.
    fn loudest(&self, tenant: u16, places: bool) -> Option<Row> {
        let mine = || self.left().filter(|r| r.tenant == tenant);
        let share = |size: fn(&Row) -> u64| mine().filter(|r| r.loud).map(size).sum::<u64>().saturating_mul(4) > mine().map(size).sum();
        if !(share(Row::pages) || places && share(|_| 1)) {
            return None;
        }
        // pages times age, and the time that they cover, both small enough to be multiplied
        let weight = |r: &Row| {
            let next = mine().find(|n| n.from >= r.to).map_or(self.at, |n| n.since);
            let (since, next, now) = (r.since?, next?, self.at?);
            let ms = |t: u64| u128::from(t.clamp(1, 1 << 44));
            Some((u128::from(r.pages().clamp(1, 1 << 32)) * ms(now.saturating_sub(since)), ms(next.saturating_sub(since))))
        };
        // of two alike the older one; those of unknown age are the oldest of all
        mine().filter(|r| r.loud).copied().reduce(|a, b| match (weight(&a), weight(&b)) {
            (Some((a_size, a_time)), Some((b_size, b_time))) if b_size * a_time > a_size * b_time => b,
            _ => a,
        })
    }
    fn used(&self, tenant: u16) -> u64 {
        self.left().filter(|r| r.tenant == tenant).map(Row::pages).sum()
    }
    /// Every chapter ends where the next one of the same tenant begins, the last one where everything sealed ends; a companion stands
    /// behind its chapter; and nothing has two places.
    fn sound(&self) -> bool {
        let rows = self.rows();
        rows.iter().enumerate().all(|(i, r)| {
            let earlier = rows.get(..i).unwrap_or(&[]);
            let after = earlier.iter().all(|e| e.thing != r.thing && e.to <= r.to);
            let paired = !r.loud || earlier.last().is_some_and(|e| !e.loud && (e.tenant, e.from, e.to) == (r.tenant, r.from, r.to));
            let next = rows.iter().skip(i + 1).find(|n| n.tenant == r.tenant && !n.loud).map_or(self.sealed, |n| n.from);
            after && paired && (1..self.next).contains(&r.thing) && r.thing != self.list && r.from < r.to && r.to == next
        })
    }

    /// Where the list lies, 0 when there is none yet. Its first page is the one that was written first ([`crate::round`]).
    pub(crate) fn list(&self) -> u64 {
        self.list
    }
    fn head(&self) -> Page {
        let mut b = [0; PAGE];
        put(&mut b, 0, *MAGIC);
        put(&mut b, 8, self.list.to_le_bytes());
        put(&mut b, 16, self.next.to_le_bytes());
        put(&mut b, 24, self.sealed.to_le_bytes());
        put(&mut b, 32, (self.len as u32).to_le_bytes());
        put(&mut b, 36, u32::from(self.at.is_some()).to_le_bytes());
        put(&mut b, 40, self.at.unwrap_or(0).to_le_bytes());
        b
    }

    /// Remove what the head does not lead to. Was there anything?
    fn sweep<S: Shelf>(&self, shelf: &mut S) -> Result<bool, S::Error> {
        let (mut at, mut any) = (0, false);
        while let Some(thing) = shelf.after(at)? {
            if thing != self.list && !self.rows().iter().any(|r| r.thing == thing) {
                shelf.remove(thing)?;
                any = true;
            }
            at = thing;
        }
        Ok(any)
    }
}
