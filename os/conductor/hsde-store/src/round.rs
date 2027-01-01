// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Taking people and devices out for good: one round for all that were asked for since the last one.
//!
//! **Writing a chapter anew does not erase the old one:** its blocks stay on the disk until they are used again, and in snapshots.
//! So a round changes the keys (approved by the operator, 2026-12-30). New pages are sealed with the newer of two keys; everything that is
//! still under the older one is written anew without those who go; then the older key is overwritten. From then on the device cannot
//! read any old block, wherever it lies. *A flash chip may keep an old cell of the key for a while, so say "no longer readable by the device".*
//!
//! **Nothing about a round is saved here.** Two keys for the machine say that one is under way, and each page says which key it has. So
//! it can be cut off anywhere; after a start [`Round::begin`] goes on with it.
//!
//! **What the caller does:**
//! 1. Note on the disk who goes, and delete that only after [`Step::Done`]. **From then on they are in no answer** (`hsde_query::Right::without`) and in no chapter that is
//!    sealed, and nothing of them is taken any more. Whoever is asked for while a round is under way is out of view too, and waits for the next one.
//! 2. **First forget them in the table of numbers** (`Places::keep` for the places of all who stay, then `Places::erase`), so that [`Gone`] knows their places. After every start, too.
//! 3. Only then seal the log as far as it goes, and save what waits in the intake. The other way round is wrong after a power cut: the newer key is there already, so a
//!    chapter that is sealed before the table forgets could name one of them as the one who brought a place, and the round passes it by.
//!    **Not later than the first [`Round::step`]:** a round takes the name of a place out of a chapter where only somebody who goes used it. An event of somebody
//!    who stays, in the log alone, could not be explained after a power cut. [`crate::keeper`] keeps to all of this.
//! 4. [`Round::step`] until it is done. At [`Step::Log`] the log still has them: seal its pages, [`crate::log::Log::clear`], save, and ask again.
//!    The last page can be sealed after one more save, so on a machine where nothing happens a round waits for that.
//! 5. Stop questions that are under way ([`crate::catalogue`]).

use crate::catalogue::{Catalogue, CatalogueError, Change, Row, Shelf};
use crate::chapter::{write_named, Body, Note};
use crate::log::{Entry, Got, Log, LogError, Page, Store, PAGE};
use crate::named::{self, Named};
use crate::seal::{Name, Seal, Sealed, SealedError};
use crate::segment::{self, Numbered, SegmentError, Want, COLUMNS};
use crate::pack::BLOCK;

/// Whose keys: the machine's are for the log and the catalogue's list, a tenant's for its chapters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Of {
    Machine,
    Tenant(u16),
}

/// Two generations of each key. What a call changed lasts when it returns.
pub trait Keys: Seal {
    /// Is the older one still there?
    fn two(&mut self, of: Of) -> Result<bool, Self::Error>;
    /// A new one, for all that is sealed from now on. Only when there is one.
    fn begin(&mut self, of: Of) -> Result<(), Self::Error>;
    /// Overwrite the older one. Only when there are two.
    fn end(&mut self, of: Of) -> Result<(), Self::Error>;
    /// Does the page, as it lies on the disk, say that it has the older one? One that lies does not open.
    fn old(&self, name: &Name, page: &Page) -> bool;
}

/// Who goes, by the numbers in events.
pub trait Gone {
    fn device(&self, tenant: u16, device: u32) -> bool;
    /// A place that nobody else used either, so its name goes as well.
    fn place(&self, tenant: u16, number: u32) -> bool;
    /// May anybody of this tenant go? Where nobody does, its chapters and its key stay as they are, and the round is as much shorter. The answer has to be the
    /// same until the round is done, after a start too.
    fn any(&self, _tenant: u16) -> bool {
        true
    }
}

/// The device that brought a place and is gone (as in `neuro-core::placenum`).
pub const NOBODY: u32 = u32::MAX;
/// Segments that a chapter may have here.
pub const SEGMENTS: usize = 32;
/// Pages of a chapter that one step writes, so that an alert does not wait long for its save.
pub const PIECE: u64 = 16;

/// For the largest chapter; what is too small is [`SegmentError::Room`].
pub struct Memory<'m> {
    /// Its bytes, before and after. [`crate::keeper`] makes the chapters of all tenants in `new`: with room for one only, many of them become short.
    pub old: &'m mut [u8],
    pub new: &'m mut [u8],
    /// Its segments and places while they are made: as long as one chapter, and [`segment::room`] for the last segment.
    pub parts: &'m mut [u8],
    /// For each event of its largest segment.
    pub events: &'m mut [Numbered],
    pub sort: &'m mut [u32],
    /// Two for each event.
    pub used: &'m mut [u64],
    pub notes: &'m mut [Note],
    pub columns: &'m mut [[u32; BLOCK]; COLUMNS],
}

/// A chapter of `tenant` without those who go, from `m.old` into `m.new`: its length, and the time of its first event that has one.
pub fn without(tenant: u16, len: usize, gone: &impl Gone, m: &mut Memory) -> Result<(usize, Option<u64>), SegmentError> {
    let body = Body::open(m.old.get(..len).ok_or(SegmentError::Room)?)?;
    let (mut ends, mut segments, mut at, mut uses) = ([0; SEGMENTS], 0, 0, 0);
    let mut first: Option<(u64, u64)> = None;
    for s in body.segments() {
        let s = s?;
        let mut n = 0;
        for block in 0..s.blocks() {
            for e in s.pick(block, Want::ALL, &mut core::iter::empty(), m.columns)? {
                let goes = gone.device(tenant, e.saved.event.device);
                for place in named::places(&e.saved).into_iter().filter(|p| *p != 0) {
                    *m.used.get_mut(uses).ok_or(SegmentError::Room)? = u64::from(place) << 1 | u64::from(!goes);
                    uses += 1;
                }
                if !goes {
                    *m.events.get_mut(n).ok_or(SegmentError::Room)? = e;
                    n += 1;
                    if let Some(t) = Entry::Event(e.saved).occurred() {
                        first = Some(first.map_or((e.number, t), |f| f.min((e.number, t))));
                    }
                }
            }
        }
        if n > 0 {
            at += segment::write(m.events.get(..n).unwrap_or(&[]), m.sort, m.parts.get_mut(at..).ok_or(SegmentError::Room)?)?;
            *ends.get_mut(segments).ok_or(SegmentError::Room)? = at;
            segments += 1;
        }
    }
    let used = m.used.get_mut(..uses).ok_or(SegmentError::Room)?;
    used.sort_unstable();
    // a place stays with an event that uses it. One that no event here ever used came for one of the next chapter
    let stays = |p: &Named| {
        let is = |v: u64| used.binary_search(&v).is_ok();
        let number = u64::from(p.number) << 1;
        is(number | 1) || (!is(number) && !gone.place(tenant, p.number))
    };
    let mut damage = Ok(());
    let places = body.places().map_while(|p| p.map_err(|e| damage = Err(e)).ok()).filter(stays);
    let places = places.map(|p| if gone.device(tenant, p.by) { Named { by: NOBODY, shared: true, ..p } } else { p });
    let (parts, rest) = m.parts.split_at_mut_checked(at).ok_or(SegmentError::Room)?;
    let named = named::write(places, rest).ok_or(SegmentError::Room)?;
    damage?;
    let mut notes = 0;
    for n in body.notes() {
        let n = n?;
        if !matches!(n, Note::Many(w, _) | Note::Apart(w, _) if gone.device(tenant, w.device)) {
            *m.notes.get_mut(notes).ok_or(SegmentError::Room)? = n;
            notes += 1;
        }
    }
    let mut all: [&[u8]; SEGMENTS] = [&[]; SEGMENTS];
    let mut from = 0;
    for (to, end) in all.iter_mut().zip(ends).take(segments) {
        *to = parts.get(from..end).unwrap_or(&[]);
        from = end;
    }
    let (all, notes, named) = (all.get(..segments).unwrap_or(&[]), m.notes.get(..notes).unwrap_or(&[]), rest.get(..named).unwrap_or(&[]));
    let len = write_named(all, notes, named, m.new).ok_or(SegmentError::Room)?;
    Ok((len, first.map(|f| f.1)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Ask again.
    More,
    /// The log still has them, or a page under the older key.
    Log,
    /// The older keys are overwritten.
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundError<S, K> {
    Catalogue(CatalogueError<SealedError<S, K>>),
    Log(LogError<SealedError<S, K>>),
    Disk(S),
    Keys(K),
    /// A chapter needs more memory.
    Room,
    /// A chapter is from a later HSDE, which alone can take somebody out of it. The older key stays until then.
    Layout,
}

/// Where chapters stand in a round: the catalogue only adds at the end.
pub(crate) type Key = (u64, u16, bool);
pub(crate) fn key(r: &Row) -> Key {
    (r.to, r.tenant, r.loud)
}

#[derive(Clone, Copy)]
enum At {
    /// Chapters up to this one are done.
    Chapters(Option<Key>),
    /// This one is made anew, so long, with its first time, and is being written.
    Write(Row, usize, Option<u64>),
    List,
    /// Pages of the log before this one are done.
    Log(u64),
    End,
    Done,
}

/// A round for these tenants. After an error of the catalogue that asks for it, open that again and [`Round::begin`] anew.
pub struct Round<'t> {
    of: &'t [u16],
    at: At,
    wrote: bool,
}

type Failed<P, K> = RoundError<<P as Store>::Error, <K as Seal>::Error>;

impl<'t> Round<'t> {
    /// Begin a round, or go on with the one that was cut off, with the same tenants.
    ///
    /// The machine's key begins last and ends last. So when it has two, all tenants had begun that have to, and one that has a single key is done.
    ///
    /// The log begins a new page: to go on with the last one would write what is in it once more, under the newer key.
    pub fn begin<P: Store, K: Keys>(log: &mut Log, place: &mut Sealed<P, K>, of: &'t [u16]) -> Result<Round<'t>, Failed<P, K>> {
        Round::begin_for(log, place, of, |_| true)
    }
    /// The same, where only some tenants have somebody who goes ([`Gone::any`]).
    pub fn begin_for<P: Store, K: Keys>(log: &mut Log, place: &mut Sealed<P, K>, of: &'t [u16], any: impl Fn(u16) -> bool) -> Result<Round<'t>, Failed<P, K>> {
        if !log.turn() {
            return Err(RoundError::Log(LogError::Unfinished));
        }
        Round::keys(&mut place.keys, of, any).map_err(RoundError::Keys)?;
        Ok(Round { of, at: At::Chapters(None), wrote: false })
    }
    /// Did the last step finish a chapter that was written anew?
    pub fn wrote(&self) -> bool {
        self.wrote
    }
    /// Is a chapter in [`Memory::new`] that the next steps write? Leave that alone meanwhile.
    pub fn writing(&self) -> bool {
        matches!(self.at, At::Write(..))
    }
    fn keys<K: Keys>(keys: &mut K, of: &[u16], any: impl Fn(u16) -> bool) -> Result<(), K::Error> {
        if !keys.two(Of::Machine)? {
            for t in of.iter().filter(|t| any(**t)) {
                if !keys.two(Of::Tenant(*t))? {
                    keys.begin(Of::Tenant(*t))?;
                }
            }
            keys.begin(Of::Machine)?;
        }
        Ok(())
    }

    /// Look at one page, make one chapter anew, or write [`PIECE`] pages of it or of the list.
    pub fn step<P, K: Keys, const N: usize>(&mut self, c: &mut Catalogue<N>, log: &Log, place: &mut Sealed<P, K>, gone: &impl Gone, m: &mut Memory) -> Result<Step, Failed<P, K>>
    where
        P: Store + Shelf<Error = <P as Store>::Error>,
    {
        let mut b = [0; PAGE];
        self.wrote = false;
        match self.at {
            At::Chapters(after) => {
                if after.is_none() {
                    // it may have the older key, and would come to those that were looked at already
                    c.begin_again();
                }
                let Some(row) = c.rows().iter().filter(|r| self.of.contains(&r.tenant) && after.is_none_or(|a| key(r) > a)).min_by_key(|r| key(r)).copied() else {
                    self.at = At::List;
                    return Ok(Step::More);
                };
                if lies_old(place, row.thing, 0, Some(row.tenant), &mut b)? {
                    let read = match c.read(place, &row, m.old) {
                        Ok(_) => without(row.tenant, row.len as usize, gone, m),
                        Err(CatalogueError::Damaged) => Err(SegmentError::Damaged),
                        Err(CatalogueError::Room) => Err(SegmentError::Room),
                        Err(e) => return Err(RoundError::Catalogue(e)),
                    };
                    let (len, first) = match read {
                        Ok(made) => made,
                        Err(SegmentError::Layout) => return Err(RoundError::Layout),
                        // nobody can read it now, and nobody could later; an answer goes on saying so
                        Err(SegmentError::Damaged) => (write_named(&[], &[Note::Damaged], &[], m.new).ok_or(RoundError::Room)?, None),
                        Err(_) => return Err(RoundError::Room),
                    };
                    self.at = At::Write(row, len, first);
                    return Ok(Step::More);
                }
                self.at = At::Chapters(Some(key(&row)));
            }
            At::Write(row, len, first) => {
                let new = m.new.get(..len).ok_or(RoundError::Room)?;
                // it may have become too old meanwhile
                if c.rows().contains(&row) {
                    if !c.ahead(place, &Change::Replace { thing: row.thing, first, bytes: new }, PIECE).map_err(RoundError::Catalogue)? {
                        return Ok(Step::More);
                    }
                    c.replace(place, row.thing, first, new).map_err(RoundError::Catalogue)?;
                    self.wrote = true;
                }
                self.at = At::Chapters(Some(key(&row)));
            }
            At::List => {
                // its first page is written first and the head last, so with the newer key on that page all of them have it
                if lies_old(place, c.list(), 0, None, &mut b)? || lies_old(place, 0, 0, None, &mut b)? {
                    if !c.ahead(place, &Change::Renew, PIECE).map_err(RoundError::Catalogue)? {
                        return Ok(Step::More);
                    }
                    c.renew(place).map_err(RoundError::Catalogue)?;
                }
                self.at = At::Log(0);
            }
            At::Log(page) => {
                let pages = log.pages();
                let page = page.max(pages.start);
                if page >= pages.end {
                    // the head
                    if log_old(place, 0, &mut b)? {
                        return Ok(Step::Log);
                    }
                    self.at = At::End;
                    return Ok(Step::More);
                }
                if log_old(place, log.key(page), &mut b)? {
                    return Ok(Step::Log);
                }
                let there = match log.read(place, page, &mut b) {
                    Ok(mut entries) => entries.any(|(_, e)| goes(&e, gone)),
                    // it has nobody that can be read
                    Err(LogError::Damaged) => false,
                    Err(e) => return Err(RoundError::Log(e)),
                };
                if there {
                    return Ok(Step::Log);
                }
                self.at = At::Log(page + 1);
            }
            At::End => {
                for of in self.of.iter().map(|t| Of::Tenant(*t)).chain([Of::Machine]) {
                    if place.keys.two(of).map_err(RoundError::Keys)? {
                        place.keys.end(of).map_err(RoundError::Keys)?;
                    }
                }
                self.at = At::Done;
            }
            At::Done => return Ok(Step::Done),
        }
        Ok(Step::More)
    }
}

/// Does this entry tell of somebody who goes?
fn goes(e: &Entry, gone: &impl Gone) -> bool {
    match e {
        Entry::Event(s) => gone.device(s.tenant, s.event.device),
        Entry::Many(m) => gone.device(m.tenant, m.device),
        Entry::Named(p) => gone.device(p.tenant, p.by) || gone.place(p.tenant, p.number),
        Entry::Loss(_) | Entry::Opened(_) => false,
    }
}
fn lies_old<P: Store + Shelf<Error = <P as Store>::Error>, K: Keys>(place: &mut Sealed<P, K>, thing: u64, page: u64, tenant: Option<u16>, b: &mut Page) -> Result<bool, Failed<P, K>> {
    let got = Shelf::get(&mut place.under, thing, page, tenant, b).map_err(RoundError::Disk)?;
    Ok(got == Got::Page && place.keys.old(&crate::seal::name(thing, page, tenant), b))
}
fn log_old<P: Store, K: Keys>(place: &mut Sealed<P, K>, key: u64, b: &mut Page) -> Result<bool, Failed<P, K>> {
    let got = Store::get(&mut place.under, key, b).map_err(RoundError::Disk)?;
    Ok(got == Got::Page && place.keys.old(&Name::Log(key), b))
}
