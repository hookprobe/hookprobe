// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! When to save, when to seal, when to let go of what is a year old, and when to take people out: decided in one place, so that no caller has to know
//! the order. **Nobody calls it on a device yet.**
//!
//! [`Keeper::step`] does one bounded piece of work. Call it again at once while it did something, and otherwise once a second. What it does, the first that
//! is due:
//!
//! 1. **Save** what waits in the intake ([`Intake::due`]). It is always first: when sealing or a round fails, alerts are still saved.
//! 2. **Seal** the log into the next chapters: after [`SEAL`], or when two thirds of the ring are not sealed. More than the memory takes becomes several chapters.
//!    Their pages are written a few at a time ([`PIECE`]), and what is urgent is saved in between.
//! 3. **Let go** of what is a year old, in the chapters and in the log.
//! 4. **A round** for those who asked ([`crate::round`]): at once when the last one began [`ROUND`] ago or longer, otherwise then. So nobody waits longer than
//!    that for its beginning, and [`LATE`] is reached only by a machine that is off, fails, or has nothing to save.
//!
//! **The order that a round needs is kept here:** the table forgets before the first new key, and after a start in the middle of a round nothing is sealed until it
//! has forgotten once more.
//!
//! **Two clocks:** milliseconds since the start, which always go on, and the time since 1970, only when it can be trusted. Without the second one nothing goes for its age, sealing goes
//! by the first one, and a round begins as soon as somebody asks.
//!
//! **A clock that jumps is not believed.** The time often comes from the network, where it can be forged, and one that says "in two years" would have all chapters
//! let go within the hour. So a clock has to go on from what was known: in one run by the time since the start, [`SLIP`] more or less; after a start it lies less than
//! [`FAR`] after the last sealing. Any other needs [`Keeper::confirm`], from a second source or from the owner. **However long it goes on evenly is no proof:** a clock that was set
//! wrong once, right after the start, does that too. Until then the store counts on from the time it knew, or after a start has none and lets nothing go for its age.
//! Nothing of that is saved. **Not covered:** a time that is forged by less than [`FAR`] at each of many starts, and a second source that lies as well.
//!
//! **When a chapter is sealed, the log begins a new page first,** and the time is taken then. So all that is left in the log came later, and the age of the next chapter
//! is never too small. It is sealed after the next save.

use crate::catalogue::{Catalogue, CatalogueError, Change, Row, Shelf};
use crate::chapter::{write_named, Body, Chapter, Loud, Note, Sealer};
use crate::intake::{Intake, Many};
use crate::log::{Entry, Log, LogError, Page, Saved, Store, PAGE, PER_PAGE};
use crate::named::{self, Named};
use crate::round::{key, Gone, Key, Keys, Memory, Of, Round, RoundError, Step, PIECE, SEGMENTS};
use crate::seal::{Seal, Sealed, SealedError};
use crate::segment::{self, Column, Numbered, SegmentError, Want};

pub const DAY: u64 = 86_400_000;
/// Seal when the oldest event may be so old. **It has to be before 8 days** (ADR 0089): a day is left for a machine that is off or fails.
pub const SEAL: u64 = 7 * DAY;
/// Between the beginnings of two rounds.
pub const ROUND: u64 = 14 * DAY;
/// Whoever asked is out of everything by then. The operator's limit is 30 days.
pub const LATE: u64 = 28 * DAY;
/// A chapter goes when its oldest event may be so old: a day before the year is over.
pub const YEAR: u64 = 364 * DAY;
/// How often the age is looked at.
const HOUR: u64 = 3_600_000;
/// A clock may go wrong by so much against the time since the start, and by one part in [`DRIFT`] of that time: two boards' clocks differ by up to one in 10,000.
pub const SLIP: u64 = HOUR;
pub const DRIFT: u64 = 4_096;
/// After a start the time is believed at once when the last sealing was not so long ago: [`SEAL`], and a week switched off.
pub const FAR: u64 = 14 * DAY;
/// So long after a start what is in the log waits for a time that is believed. Then it is sealed without one, and counts from the last that was known.
pub const WAITS: u64 = 20 * HOUR;
/// Between two chapters that a round writes anew, so that a full year does not hold up the disk.
pub const PAUSE: u64 = 60_000;
/// Tenants of one machine.
pub const TENANTS: usize = 8;
/// Events in one segment of a chapter.
pub const SEGMENT: usize = 8_192;
/// Pages of the log that are cleared in one step.
const CLEAR: u64 = 16;

/// Who asked to be taken out, as it is noted on the disk. Times since 1970, 0 when nobody knew it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Asked {
    /// Since when the one waits who waits longest, those of the round that is under way included. `None`: nobody.
    pub since: Option<u64>,
    /// When the last round began.
    pub began: Option<u64>,
    /// It is not done: [`People::begin`] was called, and [`People::done`] was not.
    pub open: bool,
}
impl Asked {
    /// Somebody waits for longer than was promised: tell the owner.
    pub fn late(&self, now: u64) -> bool {
        self.since.is_some_and(|s| now.saturating_sub(s) >= LATE)
    }
    fn due(&self, wall: Option<u64>) -> bool {
        // a round that will begin tomorrow never was: the clock was wrong
        let soon = |(began, now): (u64, u64)| began <= now && now - began < ROUND;
        self.since.is_some() && !self.began.zip(wall).is_some_and(soon)
    }
}

/// What the caller has beside the store: the table of numbers, and the note of who goes. What [`Gone`] says is about **those of the round** and stays the same from
/// [`People::begin`] to [`People::done`].
///
/// **After a start with an open note, fill the table without them:** a place that one of them brought was brought by nobody. A name that is saved before the table forgets lies
/// under the newer key already, and would say until the next round who brought it.
pub trait People: Gone {
    type Error;
    /// What a number stands for, or `None` when its row has gone. After [`People::forget`] nobody who goes is the one that brought it.
    fn named(&self, tenant: u16, number: u32) -> Option<Named<'_>>;
    fn asked(&self) -> Asked;
    /// All who have asked by now are the ones that go in the round which begins at `now`. It lasts when this returns.
    fn begin(&mut self, now: Option<u64>) -> Result<(), Self::Error>;
    /// Somebody who stays has an event with this place (`Places::keep`).
    fn keep(&mut self, tenant: u16, number: u32);
    /// The table forgets those who go, and all places that were not kept since the last call (`Places::erase`).
    fn forget(&mut self);
    /// They are out of everything. Delete the note, for good when this returns. It comes again when it failed.
    fn done(&mut self) -> Result<(), Self::Error>;
}

/// For the largest chapter. The more events it has room for, the longer a chapter can be; 16,384 suit a home (`tests/year.rs`).
pub struct Work<'m> {
    pub round: Memory<'m>,
    /// One for each event.
    pub came: &'m mut [u32],
    /// Three for each event.
    pub numbers: &'m mut [u32],
}

/// The store's parts, for one step.
pub struct Parts<'a, P, K, G, const I: usize, const N: usize> {
    pub intake: &'a mut Intake<I>,
    pub log: &'a mut Log,
    pub chapters: &'a mut Catalogue<N>,
    pub place: &'a mut Sealed<P, K>,
    pub people: &'a mut G,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Did {
    /// So many entries last now.
    Saved(usize),
    /// So many pages of the log are in chapters now. `went`: old chapters that made room for them, **before their year was over.**
    Sealed { pages: u64, went: usize },
    /// So many chapters were a year old.
    Aged(usize),
    /// A piece of something longer.
    Worked,
    /// The round is done.
    Round,
    /// The round goes on after the next save, or after [`PAUSE`].
    Waits,
    Nothing,
}

/// Nothing is lost: ask again after a while. When [`Trouble::open`] says so, only after the catalogue was opened again, with a new [`Keeper`]. **The log and the
/// intake stay as they are:** a save whose end nobody heard of is done again by the same log, and a new one would write it twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble<S, K, G> {
    Log(LogError<SealedError<S, K>>),
    Chapters(CatalogueError<SealedError<S, K>>),
    Round(RoundError<S, K>),
    Keys(K),
    People(G),
    /// The memory is too small for a chapter with a single page of the log, or for one that is there.
    Room,
    /// A chapter is from a later HSDE.
    Layout,
    /// The log has something of a tenant or a source that this keeper was not told of. It is not sealed, so that nothing goes unnoticed.
    Stranger { tenant: Option<u16>, source: u8 },
}
impl<S, K, G> Trouble<S, K, G> {
    pub fn open(&self) -> bool {
        matches!(self, Trouble::Chapters(_) | Trouble::Round(RoundError::Catalogue(_)))
    }
}
type Failed<P, K, G> = Trouble<<P as Store>::Error, <K as Seal>::Error, <G as People>::Error>;

/// Chapters that are being made: one tenant after another goes through the same pages.
struct Sealing {
    from: u64,
    to: u64,
    /// Which tenant.
    at: usize,
    page: u64,
    sealer: Sealer,
    events: usize,
    notes: usize,
    came: usize,
    /// Each with the end of its bytes.
    made: [Option<(Chapter, usize)>; 2 * TENANTS],
}

enum Going<'t> {
    /// After a start nobody knows yet whether a round was cut off.
    Unknown,
    No,
    /// Looking for the places of those who stay: chapters after this one, then the pages of the log from this one on. `blind`: a start came in between, and
    /// some of the newer keys may be there.
    Keep { blind: bool, after: Option<Key>, page: u64 },
    /// The table has forgotten. What waits has to be saved, and all of the log sealed.
    Save,
    /// Until the pages before this one are sealed. Then the keys.
    Seal(u64),
    Round(Round<'t>),
    Done,
}

#[derive(Clone, Copy)]
struct Goal {
    page: u64,
    wall: Option<u64>,
    up: u64,
}

/// What a clock said at a moment.
#[derive(Clone, Copy)]
struct Hand {
    up: u64,
    wall: u64,
}
impl Hand {
    /// What the same clock would say now.
    fn then(&self, up: u64) -> u64 {
        self.wall.saturating_add(up.saturating_sub(self.up))
    }
    fn fits(&self, up: u64, wall: u64) -> bool {
        self.then(up).abs_diff(wall) <= SLIP + up.saturating_sub(self.up) / DRIFT
    }
}

/// Decides what is next.
pub struct Keeper<'t> {
    tenants: &'t [u16],
    /// Each source and whose it is.
    sources: &'t [(u8, u16)],
    going: Going<'t>,
    sealing: Option<Sealing>,
    /// Pages before this one have to be sealed, and all from it on came after this moment.
    goal: Option<Goal>,
    /// The ring is full: seal what can be.
    full: bool,
    /// Pages for one chapter; fewer after one did not fit.
    most: u64,
    /// When there was nothing old in the log, since the start.
    since: u64,
    aged: Option<u64>,
    clear: bool,
    paused: Option<u64>,
    /// The clock that is believed in this run, and whether the last one was another.
    sure: Option<Hand>,
    doubt: bool,
}

impl<'t> Keeper<'t> {
    /// After every opening of the log and the catalogue. `tenants`: all of this machine, at most [`TENANTS`]. `sources`: which source writes for which of them.
    /// `None`: too many, or one is there twice.
    pub fn new<const N: usize>(tenants: &'t [u16], sources: &'t [(u8, u16)], log: &mut Log, chapters: &Catalogue<N>, up: u64) -> Option<Keeper<'t>> {
        let twice = tenants.iter().enumerate().any(|(i, t)| tenants.iter().take(i).any(|o| o == t));
        let other = sources.iter().enumerate().any(|(i, s)| !tenants.contains(&s.1) || sources.iter().take(i).any(|o| o.0 == s.0));
        if tenants.is_empty() || tenants.len() > TENANTS || twice || other {
            return None;
        }
        log.hold(chapters.sealed());
        Some(Keeper { tenants, sources, going: Going::Unknown, sealing: None, goal: None, full: false, most: u64::MAX, since: up, aged: None, clear: false, paused: None, sure: None, doubt: false })
    }

    /// Is a round under way? `None` before the first step.
    pub fn round(&self) -> Option<bool> {
        match self.going {
            Going::Unknown => None,
            Going::No => Some(false),
            _ => Some(true),
        }
    }

    /// The clock does not fit what was known, and is not believed: ask a second source, or show the owner its time.
    pub fn doubts(&self) -> bool {
        self.doubt
    }

    /// The same with what another keeper of this run knew of the clock, when the catalogue had to be opened again.
    pub fn after(self, before: &Keeper) -> Keeper<'t> {
        Keeper { sure: before.sure, ..self }
    }

    /// The owner says that this time is right, or a second source that does not come the same way as the first.
    pub fn confirm(&mut self, up: u64, wall: u64) {
        (self.sure, self.doubt) = (Some(Hand { up, wall }), false);
    }

    /// The time, if it can be believed. `at`: the last sealing.
    fn believed(&mut self, up: u64, wall: Option<u64>, at: Option<u64>) -> Option<u64> {
        self.doubt = false;
        let now = wall?;
        if self.sure.is_some_and(|h| h.fits(up, now)) {
            return wall;
        }
        // without a last sealing there is nothing yet that could go for its age
        if self.sure.is_none() && at.is_none_or(|at| now.saturating_add(SLIP) >= at && now.saturating_sub(at) < FAR) {
            self.sure = Some(Hand { up, wall: now });
            return wall;
        }
        self.doubt = true;
        self.sure.map(|h| h.then(up))
    }

    /// The next piece of work. `up`: milliseconds since the start. `wall`: since 1970, when a clock says it that was set.
    pub fn step<P, K: Keys, G: People, const I: usize, const N: usize>(&mut self, up: u64, wall: Option<u64>, p: &mut Parts<P, K, G, I, N>, w: &mut Work) -> Result<Did, Failed<P, K, G>>
    where
        P: Store + Shelf<Error = <P as Store>::Error>,
    {
        let wall = self.believed(up, wall, p.chapters.at());
        // a save that failed is done again at once, due or not: a clearing and a round wait for it
        if p.intake.due(up) || p.log.failed() {
            match p.log.save(p.place, p.intake, up) {
                Ok(0) => {}
                Ok(n) => return Ok(Did::Saved(n)),
                // what is in no chapter is never written over: make room
                Err(LogError::Held) if p.log.pages().end.saturating_sub(1) > p.chapters.sealed() => self.full = true,
                // a clearing that failed has to be done again first
                Err(LogError::Unfinished) => return self.clear(p),
                Err(e) => return Err(Trouble::Log(e)),
            }
        }
        if let Going::Unknown = self.going {
            let two = p.place.keys.two(Of::Machine).map_err(Trouble::Keys)?;
            self.going = if two || p.people.asked().open { Going::Keep { blind: true, after: None, page: 0 } } else { Going::No };
        }
        // the table has not forgotten yet, and a newer key is there already: the round would pass by a chapter that is made now
        let blind = matches!(self.going, Going::Keep { blind: true, .. });
        // it needs the memory that the round is writing from
        let writing = matches!(&self.going, Going::Round(r) if r.writing());
        if !blind && !writing && self.seal_due(up, wall, p.intake, p.log, p.chapters, w) {
            return self.seal(p, w);
        }
        if let Some(now) = wall.filter(|_| self.aged.is_none_or(|a| up.saturating_sub(a) >= HOUR)) {
            let change = Change::Age { now, most: YEAR };
            if !p.chapters.ahead(p.place, &change, PIECE).map_err(Trouble::Chapters)? {
                return Ok(Did::Worked);
            }
            let n = p.chapters.change(p.place, &change).map_err(Trouble::Chapters)?;
            self.aged = Some(up);
            if n > 0 {
                // the log may still have them
                self.clear = true;
                return Ok(Did::Aged(n));
            }
        }
        if self.clear {
            return self.clear(p);
        }
        self.go(up, wall, p, w)
    }

    /// Clear some of the log's pages that are in chapters.
    fn clear<P: Store, K: Keys, G: People, const I: usize, const N: usize>(&mut self, p: &mut Parts<P, K, G, I, N>) -> Result<Did, Failed<P, K, G>> {
        self.clear = p.log.clear(p.place, CLEAR).map_err(Trouble::Log)? > 0;
        Ok(Did::Worked)
    }

    /// Is there a page to seal now?
    fn seal_due<const I: usize, const N: usize>(&mut self, up: u64, wall: Option<u64>, intake: &Intake<I>, log: &mut Log, chapters: &Catalogue<N>, w: &Work) -> bool {
        let (from, end) = (chapters.sealed(), log.pages().end);
        // as many as fit when all tenants have as much; when one has more, it does not fit and is tried with fewer
        let room = w.round.events.len().min(SEGMENTS / 2 * SEGMENT) / PER_PAGE * self.tenants.len();
        self.most = self.most.min(room as u64).max(1);
        if self.sealing.is_some() {
            return true;
        }
        if let Some(g) = self.goal.filter(|g| g.page <= from) {
            (self.goal, self.since) = (None, g.up);
        }
        let old = wall.is_some_and(|now| chapters.at().is_none_or(|at| now.saturating_sub(at) >= SEAL)) || up.saturating_sub(self.since) >= SEAL;
        let much = end.saturating_sub(from).saturating_mul(3) >= log.ring().saturating_mul(2);
        if self.goal.is_none() && end > from && (old || much) {
            self.aim(up, wall, log, intake);
        }
        // after a start with a time in doubt: what came before it goes into chapters of its own, when it is known how late it is. Somebody who asked does not wait for that,
        // and nobody for longer than [`WAITS`]
        let doubt = wall.is_none() && self.doubt && up < WAITS && !much && matches!(self.going, Going::No);
        if doubt && self.goal.is_none() && end > from {
            self.aim(up, wall, log, intake);
        }
        if let Some((g, now)) = self.goal.as_mut().zip(wall) {
            g.wall.get_or_insert(now.saturating_sub(up.saturating_sub(g.up)));
        }
        if doubt && self.sealing.is_none() {
            return false;
        }
        // the last page may still be filled
        self.full || self.goal.is_some_and(|g| g.page < end)
    }
    /// All that is in the log now has to be sealed.
    fn aim<const I: usize>(&mut self, up: u64, wall: Option<u64>, log: &mut Log, intake: &Intake<I>) {
        if log.turn() {
            // what waits came before now, and is saved after this
            let waits = intake.all().map(|e| up.saturating_sub(e.received)).max().unwrap_or(0);
            self.goal = Some(Goal { page: log.pages().end, wall: wall.map(|w| w.saturating_sub(waits)), up: up.saturating_sub(waits) });
        }
    }

    fn sealer<const N: usize>(&self, at: usize, page: u64, chapters: &Catalogue<N>) -> Option<Sealer> {
        let tenant = *self.tenants.get(at)?;
        let before = chapters.rows().iter().rev().find(|r| r.tenant == tenant).map(|r| (r.to, r.end));
        let mut mine = [0; crate::intake::SOURCES];
        let mut n = 0;
        for (to, s) in mine.iter_mut().zip(self.sources.iter().filter(|s| s.1 == tenant)) {
            *to = s.0;
            n += 1;
        }
        Some(Sealer::new(tenant, mine.get(..n)?, page, before))
    }

    /// One page of the log, or the bytes of one tenant's chapter, or all of them into the catalogue.
    fn seal<P, K: Keys, G: People, const I: usize, const N: usize>(&mut self, p: &mut Parts<P, K, G, I, N>, w: &mut Work) -> Result<Did, Failed<P, K, G>>
    where
        P: Store + Shelf<Error = <P as Store>::Error>,
    {
        let mut s = match self.sealing.take() {
            Some(s) => s,
            None => {
                let from = p.chapters.sealed();
                let sealer = self.sealer(0, from, p.chapters).ok_or(Trouble::Room)?;
                let to = p.log.pages().end.saturating_sub(1).min(from + self.most);
                Sealing { from, to: self.goal.map_or(to, |g| to.min(g.page)), at: 0, page: from, sealer, events: 0, notes: 0, came: 0, made: [None; 2 * TENANTS] }
            }
        };
        if s.page < s.to {
            let mut b = [0; PAGE];
            if s.at == 0 {
                self.known::<P, K, G>(p.log, p.place, s.page, &mut b)?;
            }
            let (mut events, mut notes, mut came) = (List(w.round.events, s.events), List(w.round.notes, s.notes), List(w.came, s.came));
            let read = s.sealer.page(p.log, p.place, &mut b, |e| events.push(e), |n| notes.push(n), |n| came.push(n));
            (s.events, s.notes, s.came, s.page) = (events.1, notes.1, came.1, s.page + 1);
            read.map_err(Trouble::Log)?;
            if s.events > w.round.events.len() {
                return self.smaller(&s);
            }
            self.sealing = Some(s);
            return Ok(Did::Worked);
        }
        if s.at < self.tenants.len() {
            let next = self.sealer(s.at + 1, s.from, p.chapters);
            if made(&mut s, p.people, w).is_none() {
                return self.smaller(&s);
            }
            (s.at, s.page) = (s.at + 1, s.to);
            if let Some(n) = next {
                (s.sealer, s.page, s.events, s.notes, s.came) = (n, s.from, 0, 0, 0);
            }
            self.sealing = Some(s);
            return Ok(Did::Worked);
        }
        let none: (Chapter, &[u8]) = (Sealer::new(0, &[], 0, None).end(), &[]);
        let (mut new, mut n, mut from) = ([none; 2 * TENANTS], 0, 0);
        for ((chapter, end), to) in s.made.iter().flatten().zip(&mut new) {
            *to = (*chapter, w.round.new.get(from..*end).unwrap_or(&[]));
            (from, n) = (*end, n + 1);
        }
        // of what is left, some may be older when this is not all
        let now = self.goal.filter(|g| g.page == s.to).and_then(|g| g.wall);
        let change = Change::Add { now, new: new.get(..n).unwrap_or(&[]) };
        // an alert that comes now is saved in between
        if !p.chapters.ahead(p.place, &change, PIECE).map_err(Trouble::Chapters)? {
            self.sealing = Some(s);
            return Ok(Did::Worked);
        }
        let went = p.chapters.change(p.place, &change).map_err(Trouble::Chapters)?;
        p.log.hold(p.chapters.sealed());
        (self.full, self.most) = (false, self.most.saturating_add(self.most / 8 + 1));
        Ok(Did::Sealed { pages: s.to - s.from, went })
    }

    /// It did not fit into the memory: once more with half as many pages.
    fn smaller<S, K, G>(&mut self, s: &Sealing) -> Result<Did, Trouble<S, K, G>> {
        if s.to - s.from <= 1 {
            return Err(Trouble::Room);
        }
        self.most = (s.to - s.from) / 2;
        Ok(Did::Worked)
    }

    /// Whatever is in this page belongs to somebody who gets a chapter.
    fn known<P: Store, K: Keys, G: People>(&self, log: &Log, place: &mut Sealed<P, K>, page: u64, b: &mut Page) -> Result<(), Failed<P, K, G>> {
        let entries = match log.read(place, page, b) {
            Ok(e) => e,
            // the sealer notes it
            Err(LogError::Damaged) => return Ok(()),
            Err(e) => return Err(Trouble::Log(e)),
        };
        for (_, e) in entries {
            let (tenant, source) = match e {
                Entry::Event(Saved { tenant, source, .. }) => (Some(tenant), source),
                Entry::Many(Many { tenant, .. }) => (Some(tenant), 0),
                Entry::Named(p) => (Some(p.tenant), 0),
                Entry::Loss(l) => (None, l.source),
                Entry::Opened(_) => continue,
            };
            if !tenant.map_or_else(|| self.sources.iter().any(|s| s.0 == source), |t| self.tenants.contains(&t)) {
                return Err(Trouble::Stranger { tenant, source });
            }
        }
        Ok(())
    }

    /// The round for those who asked.
    fn go<P, K: Keys, G: People, const I: usize, const N: usize>(&mut self, up: u64, wall: Option<u64>, p: &mut Parts<P, K, G, I, N>, w: &mut Work) -> Result<Did, Failed<P, K, G>>
    where
        P: Store + Shelf<Error = <P as Store>::Error>,
    {
        match &mut self.going {
            Going::Unknown => {}
            Going::No => {
                let asked = p.people.asked();
                // the note may last although its writing failed
                if !asked.open {
                    if !asked.due(wall) {
                        return Ok(Did::Nothing);
                    }
                    p.people.begin(wall).map_err(Trouble::People)?;
                }
                self.going = Going::Keep { blind: false, after: None, page: 0 };
            }
            Going::Keep { after, page, .. } => {
                let next = p.chapters.rows().iter().filter(|r| after.is_none_or(|a| key(r) > a)).min_by_key(|r| key(r)).copied();
                if let Some(row) = next {
                    keep_chapter(&row, p.chapters, p.place, p.people, &mut w.round)?;
                    *after = Some(key(&row));
                    return Ok(Did::Worked);
                }
                let mut b = [0; PAGE];
                *page = p.log.pages().start.max(*page);
                if *page + 1 < p.log.pages().end {
                    keep_page(p.log, p.place, *page, p.people, &mut b)?;
                    *page += 1;
                    return Ok(Did::Worked);
                }
                // from here to the end nothing comes in between
                for page in *page..p.log.pages().end {
                    keep_page(p.log, p.place, page, p.people, &mut b)?;
                }
                for e in p.intake.all() {
                    keep(&Saved { event: e.event, source: e.writer.source, tenant: e.writer.tenant, observed: e.writer.observed, received: e.received }, p.people);
                }
                p.people.forget();
                self.going = Going::Save;
            }
            // the round takes the name of a place out of a chapter where only somebody who goes used it. When somebody who stays used it too, that has to be in a
            // chapter by then: in the log alone, a power cut would leave an event that nobody can explain
            Going::Save => {
                let saved = match p.log.save(p.place, p.intake, up) {
                    Ok(n) => n,
                    Err(LogError::Held) if p.log.pages().end.saturating_sub(1) > p.chapters.sealed() => {
                        self.full = true;
                        return Ok(Did::Worked);
                    }
                    Err(LogError::Unfinished) => return self.clear(p),
                    Err(e) => return Err(Trouble::Log(e)),
                };
                if p.log.pages().end > p.chapters.sealed() {
                    self.aim(up, wall, p.log, p.intake);
                }
                self.going = Going::Seal(p.log.pages().end);
                return Ok(if saved > 0 { Did::Saved(saved) } else { Did::Worked });
            }
            Going::Seal(page) => {
                if p.chapters.sealed() < *page {
                    return Ok(Did::Waits);
                }
                let r = Round::begin_for(p.log, p.place, self.tenants, |t| p.people.any(t)).map_err(Trouble::Round)?;
                self.going = Going::Round(r);
            }
            Going::Round(r) => {
                if self.paused.is_some_and(|t| up.saturating_sub(t) < PAUSE) {
                    return Ok(Did::Waits);
                }
                match r.step(p.chapters, p.log, p.place, &*p.people, &mut w.round).map_err(Trouble::Round)? {
                    Step::More => self.paused = r.wrote().then_some(up),
                    Step::Done => self.going = Going::Done,
                    Step::Log => {
                        if p.log.clear(p.place, CLEAR).map_err(Trouble::Log)? > 0 {
                            return Ok(Did::Worked);
                        }
                        if p.log.pages().end > p.chapters.sealed() {
                            self.aim(up, wall, p.log, p.intake);
                        }
                        return Ok(Did::Waits);
                    }
                }
            }
            Going::Done => {
                p.people.done().map_err(Trouble::People)?;
                self.going = Going::No;
                return Ok(Did::Round);
            }
        }
        Ok(Did::Worked)
    }
}

/// Memory that is filled from the front, and how much would be in it with enough room.
struct List<'a, T>(&'a mut [T], usize);
impl<T> List<'_, T> {
    fn push(&mut self, v: T) {
        if let Some(to) = self.0.get_mut(self.1) {
            *to = v;
        }
        self.1 += 1;
    }
}

/// The places of an event of somebody who stays.
fn keep<G: People>(s: &Saved, people: &mut G) {
    if !people.device(s.tenant, s.event.device) {
        named::places(s).into_iter().filter(|n| *n != 0).for_each(|n| people.keep(s.tenant, n));
    }
}
fn keep_page<P: Store, K: Keys, G: People>(log: &Log, place: &mut Sealed<P, K>, page: u64, people: &mut G, b: &mut Page) -> Result<(), Failed<P, K, G>> {
    match log.read(place, page, b) {
        Ok(entries) => entries.for_each(|(_, e)| if let Entry::Event(s) = e { keep(&s, people) }),
        // nobody can read it, so nobody needs its names
        Err(LogError::Damaged) => {}
        Err(e) => return Err(Trouble::Log(e)),
    }
    Ok(())
}
fn keep_chapter<P: Store + Shelf<Error = <P as Store>::Error>, K: Keys, G: People, const N: usize>(row: &Row, c: &Catalogue<N>, place: &mut Sealed<P, K>, people: &mut G, m: &mut Memory) -> Result<(), Failed<P, K, G>> {
    let bytes = match c.read(place, row, m.old) {
        Ok(b) => b,
        Err(CatalogueError::Damaged) => return Ok(()),
        Err(CatalogueError::Room) => return Err(Trouble::Room),
        Err(e) => return Err(Trouble::Chapters(e)),
    };
    // what `keep` looks at
    let want = Want::TIME.with(Column::Device).with(Column::Body(0)).with(Column::Body(1));
    let mut all = || -> Result<(), SegmentError> {
        for s in Body::open(bytes)?.segments() {
            let s = s?;
            for block in 0..s.blocks() {
                s.pick(block, want, &mut core::iter::empty(), m.columns)?.for_each(|e| keep(&e.saved, people));
            }
        }
        Ok(())
    };
    match all() {
        Ok(()) | Err(SegmentError::Damaged) => Ok(()),
        Err(SegmentError::Layout) => Err(Trouble::Layout),
        Err(_) => Err(Trouble::Room),
    }
}

/// The chapter of the tenant whose pages were read, and its companion when a device fills much of it, without those who go. `None`: no room.
fn made<G: People>(s: &mut Sealing, people: &G, w: &mut Work) -> Option<()> {
    let chapter = core::mem::replace(&mut s.sealer, Sealer::new(0, &[], 0, None)).end();
    let tenant = chapter.tenant;
    let events = w.round.events.get_mut(..s.events)?;
    let mut n = 0;
    for i in 0..events.len() {
        if events.get(i).is_some_and(|e| !people.device(tenant, e.saved.event.device)) {
            events.swap(n, i);
            n += 1;
        }
    }
    let events = events.get_mut(..n)?;
    let loud = Loud::find(events.iter());
    let mut notes = 0;
    for i in 0..s.notes {
        let note = *w.round.notes.get(i)?;
        if !matches!(note, Note::Many(m, _) if people.device(tenant, m.device)) {
            *w.round.notes.get_mut(notes)? = note;
            notes += 1;
        }
    }
    for note in loud.notes() {
        *w.round.notes.get_mut(notes)? = note;
        notes += 1;
    }
    // a segment has one kind and one schema, in the order of the log
    events.sort_unstable_by_key(|e| (loud.has(e), e.saved.event.kind as u8, e.saved.event.schema, e.number));
    let (main, theirs) = events.split_at(events.partition_point(|e| !loud.has(e)));
    let came = w.came.get_mut(..s.came)?;
    let mut n = 0;
    for i in 0..came.len() {
        if came.get(i).is_some_and(|c| !people.place(tenant, *c)) {
            came.swap(n, i);
            n += 1;
        }
    }
    let (theirs_room, main_room) = w.numbers.split_at_mut_checked(2 * theirs.len())?;
    let but = named::numbers(theirs.iter().map(|e| &e.saved), &[], &[], theirs_room)?;
    let mine = named::numbers(main.iter().map(|e| &e.saved), came.get(..n)?, but, main_room)?;
    let mut at = s.made.iter().flatten().last().map_or(0, |m| m.1);
    let bodies = [(chapter, main, w.round.notes.get(..notes)?, mine), (Chapter { loud: true, ..chapter }, theirs, &[], but)];
    for (chapter, events, notes, numbers) in bodies.into_iter().filter(|b| !b.0.loud || !b.1.is_empty()) {
        at += body(events, notes, numbers, tenant, people, w.round.parts, w.round.sort, w.round.new.get_mut(at..)?)?;
        *s.made.iter_mut().find(|m| m.is_none())? = Some((chapter, at));
    }
    Some(())
}

/// The bytes of a chapter into `out`.
#[allow(clippy::too_many_arguments)]
fn body<G: People>(events: &[Numbered], notes: &[Note], numbers: &[u32], tenant: u16, people: &G, parts: &mut [u8], sort: &mut [u32], out: &mut [u8]) -> Option<usize> {
    let (mut ends, mut n, mut at) = ([0; SEGMENTS], 0, 0);
    let same = |a: &Numbered, b: &Numbered| (a.saved.event.kind, a.saved.event.schema) == (b.saved.event.kind, b.saved.event.schema);
    for part in events.chunk_by(same).flat_map(|k| k.chunks(SEGMENT)) {
        at += segment::write(part, sort, parts.get_mut(at..)?).ok()?;
        *ends.get_mut(n)? = at;
        n += 1;
    }
    let (parts, rest) = parts.split_at_mut_checked(at)?;
    // a number without a row stays without a name
    let places = numbers.iter().filter_map(|n| people.named(tenant, *n).filter(|p| p.number == *n && p.sound()));
    let named = named::write(places, rest)?;
    let (mut all, mut from): ([&[u8]; SEGMENTS], _) = ([&[]; SEGMENTS], 0);
    for (to, end) in all.iter_mut().zip(ends).take(n) {
        *to = parts.get(from..end)?;
        from = end;
    }
    write_named(all.get(..n)?, notes, rest.get(..named)?, out)
}
