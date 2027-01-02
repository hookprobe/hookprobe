// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HSDE as one service (`docs/design/hsde-architecture-2026-12-29.md`, section 6a): the events that come in, the work on the disk, the door and the questions, in one
//! thread and with memory that is there from the start.
//!
//! The program around it does two things: [`Service::turn`] again and again, and [`Service::ask`] when somebody asks. What each part leaves to its caller is done here:
//!
//! - **Saving goes before asking.** A question reads one page or one block at a time. Before each it lets new events come in, and a save that is due is done first.
//! - **Who is erased is in no answer, also when the owner says so while a question runs:** it begins again without them.
//! - **A question begins again when the store changed under it,** at most [`AGAIN`] times, and with more passes when its groups do not fit the memory. Above the
//!   budget of pages it is refused.
//! - **After a failure the store rests for [`REST`]** and tries again. Where the keeper needs the list of chapters opened anew, that is done first, and nobody gets an
//!   answer until then.
//! - **Nobody asks past the door:** there is no other way to a question here.
//!
//! **Not covered:** one question at a time; a second has to wait or to be refused by the program around it. The form of the messages between programs ([`message`]) is a proposal.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod message;

use hsde_query::{Answer, Count, Group, Pair, Right, Run, Side, Source, Split, Stop, Table, Value, Which};
use hsde_store::catalogue::{Catalogue, CatalogueError, Shelf};
use hsde_store::intake::{Clock, Intake, Kind, SOURCES};
use hsde_store::keeper::{Did, Keeper, Parts, People, Trouble, Work};
use hsde_store::log::{Log, LogError, PAGE, Store};
use hsde_store::round::Keys;
use hsde_store::seal::{Seal, Sealed, SealedError};
use hsde_store::segment::{Columns, Numbered};
use hsde_trust::{Asked, Caller, Door, Form, No, Policy, When};

/// After a failure, in milliseconds.
pub const REST: u64 = 1_000;
/// So often a question begins again because the store changed under it.
pub const AGAIN: u32 = 3;
/// The most passes that a count gets by itself.
pub const PASSES: u32 = 16;
/// While a question runs the keeper has every so many-th step, also when nothing is due.
pub const SHARE: u32 = 4;

const KINDS: usize = Kind::ALL.len();

/// The device's times.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    /// Milliseconds since the start.
    pub up: u64,
    /// Milliseconds since 1970, when something has set the clock.
    pub wall: Option<u64>,
}

/// The people of the store, and who of them is in no answer any more.
pub trait Erased: People {
    /// The devices of this tenant that the owner has erased, **from the moment they ask until the round is done.** How many; `None` when there are more than `out` has room for.
    fn erased(&self, tenant: u16, out: &mut [u32]) -> Option<usize>;
    /// Another number after each change of that.
    fn mark(&self) -> u64;
}

/// What the program around gives while a question runs. None of it may wait for anything.
pub trait Around<G, const I: usize> {
    fn now(&mut self) -> Now;
    /// Bring in what has come since the last call: events, names, and who was erased.
    fn bring(&mut self, intake: &mut Intake<I>, people: &mut G);
    /// Does the one who asked still wait for the answer?
    fn waits(&mut self) -> bool;
}

/// A question.
#[derive(Clone, Copy, Debug)]
pub struct Question<'q> {
    pub what: What<'q>,
    /// For pairs: the second half.
    pub which: Which<'q>,
    /// [`Source::with`]
    pub tables: &'q [Table<'q>],
}
#[derive(Clone, Copy, Debug)]
pub enum What<'q> {
    Count(Count),
    List,
    Pairs { first: Side<'q>, within: u64 },
}
impl Question<'_> {
    /// For the door: the form, all kinds, and the time from its beginning.
    fn asked<'k>(&self, kinds: &'k mut [Kind; KINDS]) -> Asked<'k> {
        let (form, from, more): (_, _, &[Kind]) = match &self.what {
            What::Count(_) => (Form::Count, self.which.from, &[]),
            What::List => (Form::List, self.which.from, &[]),
            What::Pairs { first, within } => (Form::Pairs, self.which.from.saturating_sub(*within), first.kinds),
        };
        let mut n = 0;
        for k in Kind::ALL.into_iter().filter(|k| self.which.kinds.contains(k) || more.contains(k)) {
            if let Some(to) = kinds.get_mut(n) {
                *to = k;
                n += 1;
            }
        }
        // a half without a kind makes no sense, and is not to be recorded as something else
        let none = self.which.kinds.is_empty() || matches!(&self.what, What::Pairs { first, .. } if first.kinds.is_empty());
        Asked { form, kinds: kinds.get(..if none { 0 } else { n }).unwrap_or(&[]), from, to: self.which.to }
    }
}

/// Memory for one question. What was in it does not matter.
pub struct Memory<'m> {
    /// As long as the longest chapter.
    pub bytes: &'m mut [u8],
    pub block: &'m mut Columns,
    pub table: &'m mut [Group],
    /// The list that a count in several passes fills. Empty: one pass only.
    pub best: &'m mut [Group],
    pub values: &'m mut [Value],
    pub events: &'m mut [Option<Numbered>],
    pub pairs: &'m mut [Pair],
    /// The devices of one tenant that are being erased.
    pub gone: &'m mut [u32],
}

/// The rows of an answer, in order.
#[derive(Clone, Copy, Debug)]
pub enum Rows<'m> {
    Groups(&'m [Group]),
    Events(&'m [Option<Numbered>]),
    Pairs(&'m [Pair]),
}
#[derive(Clone, Copy, Debug)]
pub struct Reply<'m> {
    pub answer: Answer,
    pub rows: Rows<'m>,
    /// How many passes it took, and how often it began again.
    pub passes: u32,
    pub again: u32,
    /// [`Erased::mark`] when it was made. With another one, somebody in it may be erased by now.
    pub mark: u64,
}

/// Why there is no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused<E> {
    /// The door said no.
    No(No),
    Stop(Stop<E>),
    /// The store changed too often under it. Ask later.
    Busy,
    /// More devices are being erased than there is memory for. An answer could have one of them in it.
    Erased,
    /// Nobody waits for it any more.
    Left,
    /// The store has to open its list of chapters first. Ask later.
    Down,
}

/// What a turn did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn<T> {
    Did(Did),
    /// The list of chapters was opened anew.
    Opened,
    /// It rests after a failure.
    Rests,
    Failed(T),
}

/// Why the store does not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closed<E> {
    /// The tenants and sources are not as [`Keeper::new`] and the door need them.
    Setup,
    Log(LogError<E>),
    Chapters(CatalogueError<E>),
}

/// What the owner should be able to see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Health {
    /// The clock does not fit what was known: ask a second source, or show the owner its time ([`Service::confirm`]).
    pub doubts: bool,
    /// Events that wait in memory.
    pub waiting: usize,
    /// Failures since the store last wrote something, and whether its list of chapters has to be opened first.
    pub failed: u32,
    pub down: bool,
    /// Somebody's data should have been gone by now.
    pub late: bool,
    /// Records that belong to no source, and refusals that found no room for their record.
    pub strays: u64,
    pub missed: u64,
}

/// Who writes for whom, and who may see what.
#[derive(Clone, Copy)]
pub struct Setup<'t> {
    /// As in [`Keeper::new`].
    pub tenants: &'t [u16],
    pub sources: &'t [(u8, u16)],
    /// The door's own source; in `sources` nobody else has it.
    pub door: u8,
    pub policy: Policy,
    /// Pages of the log's ring, and of all chapters together.
    pub ring: u64,
    pub room: u64,
    /// The most pages that one question may read, all passes together.
    pub pages: u64,
}

type Shut<P, K> = SealedError<<P as Store>::Error, <K as Seal>::Error>;
type Failed<P, K, G> = Trouble<<P as Store>::Error, <K as Seal>::Error, <G as People>::Error>;
type Fate<P, K> = Result<Answer, End<Shut<P, K>>>;

/// How one attempt ended without an answer.
enum End<E> {
    Again,
    More,
    No(Refused<E>),
}

pub struct Service<'t, P, K, G, const I: usize, const N: usize> {
    setup: Setup<'t>,
    intake: &'t mut Intake<I>,
    chapters: &'t mut Catalogue<N>,
    work: Work<'t>,
    log: Log,
    place: Sealed<P, K>,
    pub people: G,
    keeper: Keeper<'t>,
    door: Door,
    rest: Option<u64>,
    failed: u32,
    down: bool,
}

impl<'t, P, K, G, const I: usize, const N: usize> Service<'t, P, K, G, I, N>
where
    P: Store + Shelf<Error = <P as Store>::Error>,
    K: Keys,
    G: Erased,
{
    /// Open what is on the disk. `now`: only a new disk takes the time from it, and that one has nothing yet that could go for its age.
    pub fn open(setup: Setup<'t>, intake: &'t mut Intake<I>, chapters: &'t mut Catalogue<N>, work: Work<'t>, mut place: Sealed<P, K>, people: G, now: Now) -> Result<Self, Closed<Shut<P, K>>> {
        if usize::from(setup.door) >= SOURCES || setup.sources.iter().any(|s| s.0 == setup.door) {
            return Err(Closed::Setup);
        }
        let mut log = Log::open(&mut place, setup.ring).map_err(Closed::Log)?;
        chapters.load(&mut place, setup.room, now.wall).map_err(Closed::Chapters)?;
        let keeper = Keeper::new(setup.tenants, setup.sources, &mut log, chapters, now.up).ok_or(Closed::Setup)?;
        let door = Door::new(setup.policy, setup.door, log.opened());
        Ok(Service { setup, intake, chapters, work, log, place, people, keeper, door, rest: None, failed: 0, down: false })
    }

    /// For the events that come in between questions.
    pub fn intake(&mut self) -> &mut Intake<I> {
        self.intake
    }
    /// The number of this start, for whoever writes events.
    pub fn start(&self) -> u32 {
        self.log.opened()
    }
    /// Give the disk and the people back, for example to close the service.
    pub fn close(self) -> (Sealed<P, K>, G) {
        (self.place, self.people)
    }
    /// The owner says that the clock is right, or a second source that does not come the same way as the first ([`Keeper::confirm`]).
    pub fn confirm(&mut self, up: u64, wall: u64) {
        self.keeper.confirm(up, wall);
    }
    /// `wall`: the time, if it is believed.
    pub fn health(&self, wall: Option<u64>) -> Health {
        let late = wall.is_some_and(|w| self.people.asked().late(w));
        Health { doubts: self.keeper.doubts(), waiting: self.intake.waiting(), failed: self.failed, down: self.down, late, strays: self.intake.strays(), missed: self.door.missed() }
    }

    /// The next piece of work on the disk, at most a few pages. With [`Did::Nothing`], [`Did::Waits`] or [`Turn::Rests`] the program may sleep until something comes, or for a second.
    pub fn turn(&mut self, now: Now) -> Turn<Failed<P, K, G>> {
        if self.rest.is_some_and(|until| now.up < until) {
            return Turn::Rests;
        }
        let did = if self.down { self.again(now).map(|()| Turn::Opened) } else { self.step(now).map(Turn::Did) };
        match did {
            Ok(t) => {
                // reading alone does not show that the disk takes anything
                if matches!(t, Turn::Did(Did::Saved(_) | Did::Sealed { .. } | Did::Aged(_) | Did::Round)) {
                    self.failed = 0;
                }
                t
            }
            Err(t) => {
                self.down |= t.open();
                (self.rest, self.failed) = (Some(now.up.saturating_add(REST)), self.failed.saturating_add(1));
                Turn::Failed(t)
            }
        }
    }
    fn step(&mut self, now: Now) -> Result<Did, Failed<P, K, G>> {
        let mut parts = Parts { intake: &mut *self.intake, log: &mut self.log, chapters: &mut *self.chapters, place: &mut self.place, people: &mut self.people };
        self.keeper.step(now.up, now.wall, &mut parts, &mut self.work)
    }
    /// Open the list of chapters after a change whose end nobody knows.
    fn again(&mut self, now: Now) -> Result<(), Failed<P, K, G>> {
        self.chapters.load(&mut self.place, self.setup.room, None).map_err(Trouble::Chapters)?;
        let keeper = Keeper::new(self.setup.tenants, self.setup.sources, &mut self.log, self.chapters, now.up).ok_or(Trouble::Room)?;
        self.keeper = keeper.after(&self.keeper);
        self.down = false;
        Ok(())
    }

    /// Answer a question of somebody who is signed in. Events come in and are saved meanwhile. `key`: secret and new for each start, as in [`Run::count`].
    pub fn ask<'m, A: Around<G, I>>(&mut self, who: &Caller, q: &Question, key: [u64; 2], m: Memory<'m>, around: &mut A) -> Result<Reply<'m>, Refused<Shut<P, K>>> {
        if self.down {
            return Err(Refused::Down);
        }
        let now = around.now();
        let when = When { now: now.up, occurred: now.wall.unwrap_or(0), clock: if now.wall.is_some() { Clock::Network } else { Clock::Unknown } };
        let (mut sources, mut kinds) = ([0; SOURCES], [Kind::Flow; KINDS]);
        let mut n = 0;
        for (to, s) in sources.iter_mut().zip(self.setup.sources.iter().filter(|s| s.1 == who.tenant)) {
            *to = s.0;
            n += 1;
        }
        let right = self.door.ask(self.intake, who, &q.asked(&mut kinds), sources.get(..n).unwrap_or(&[]), &[], when).map_err(Refused::No)?;
        let (mut passes, mut again) = (1, 0);
        let Memory { bytes, block, table, best, values, events, pairs, gone } = m;
        let (answer, mark) = loop {
            let mark = self.people.mark();
            let n = self.people.erased(who.tenant, gone).ok_or(Refused::Erased)?;
            let right = right.without(gone.get(..n).ok_or(Refused::Erased)?);
            let m = Memory { bytes, block, table, best, values, events, pairs, gone: &mut [] };
            match self.attempt(right, q, key, passes, mark, m, around) {
                Ok(answer) => break (answer, mark),
                Err(End::Again) if again < AGAIN => again += 1,
                Err(End::Again) => return Err(Refused::Busy),
                Err(End::More) => passes *= 2,
                Err(End::No(r)) => return Err(r),
            }
        };
        let rows = match q.what {
            What::Count(_) => Rows::Groups((if passes > 1 { best } else { table }).get(..answer.rows).unwrap_or(&[])),
            What::List => Rows::Events(events.get(..answer.rows).unwrap_or(&[])),
            What::Pairs { .. } => Rows::Pairs(pairs.get(..answer.rows).unwrap_or(&[])),
        };
        Ok(Reply { answer, rows, passes, again, mark })
    }

    #[allow(clippy::too_many_arguments)]
    fn attempt<A: Around<G, I>>(&mut self, right: Right, q: &Question, key: [u64; 2], passes: u32, mark: u64, m: Memory, around: &mut A) -> Fate<P, K> {
        let more = passes < PASSES && !m.best.is_empty() && matches!(q.what, What::Count(_));
        let stopped = |s| match s {
            Stop::Groups if more => End::More,
            Stop::Overtaken => End::Again,
            s => End::No(Refused::Stop(s)),
        };
        let pages = self.setup.pages;
        let source = Source::new(&self.log, self.chapters, m.bytes, m.block).with(q.tables);
        let mut run = match &q.what {
            What::Count(how) => {
                let values = if how.distinct.is_some() { m.values } else { &mut [] };
                let run = Run::count(source, right, &q.which, *how, m.table, values, key, pages);
                if passes > 1 { run.and_then(|r| r.passes(passes, Split::Groups(m.best), pages)) } else { run }
            }
            What::List => Run::events(source, right, &q.which, m.events, pages),
            What::Pairs { first, within } => Run::pairs(source, right, first, &q.which, *within, m.pairs, pages),
        }
        .map_err(stopped)?;
        let mut page = [0; PAGE];
        for step in 1u32.. {
            let now = around.now();
            around.bring(self.intake, &mut self.people);
            if !around.waits() {
                return Err(End::No(Refused::Left));
            }
            if self.intake.due(now.up) || step % SHARE == 0 {
                self.turn(now);
                if self.down {
                    return Err(End::No(Refused::Down));
                }
            }
            // the turn may end a round, and the one who was erased is not in the store any more
            if self.people.mark() != mark {
                return Err(End::Again);
            }
            if run.older(self.chapters, &mut self.place).map_err(stopped)? {
                if let Some(answer) = run.step(&self.log, &mut self.place, &mut page).map_err(stopped)? {
                    return Ok(answer);
                }
            }
        }
        Err(End::Again)
    }
}
