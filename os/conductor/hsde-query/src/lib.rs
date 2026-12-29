// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The question half of HSDE (`docs/design/hsde-architecture-2026-12-29.md`, section 5): typed questions, no SQL.
//!
//! **What is here today:** one [`Run`] reads the newest events ([`hsde_store::log`]) and counts them in groups, or lists the
//! newest ones that fit. Longer times wait for the segments.
//!
//! What the evidence graph needs (ADR 0089, A6.3) are three of these: "the last of each device, place and port" is a count by
//! these three in the order [`Order::Last`], one kind at a time; "the events of this device with this address" is a list with two tests; "has any
//! device been there before" is a count with a test for the place, and [`Group::first`].
//!
//! - **The right comes from the caller, never from the question.** [`Right`] names the tenant, the kinds and the sources. A
//!   question for more is refused; it is not answered with less. Nothing of another tenant changes a number in the answer, except
//!   through the shared ring: how far back it reaches, and which of its pages are damaged.
//! - **The cost is known before the start.** The pages to read are compared with the budget first. The memory is the caller's.
//! - **One page a step.** The caller may do something else in between, or drop the run. Saves may go on meanwhile: the
//!   answer stands for the moment of the start.
//! - **A part is never given out as the whole.** Too many groups, or a page that a save has taken over meanwhile, end the run with
//!   the reason, and the memory is emptied.
//! - **[`Answer`] says what may be missing:** counted losses, restarts, events without a time, damaged pages, and whether
//!   older events are gone.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::hash::Hasher;
use hsde_store::intake::{BODY, Clock, Kind, Loss, Many, SOURCES};
use hsde_store::log::{Entry, Log, LogError, Page, Saved, Store};

/// Tests in one question; all of them must hold.
pub const TESTS: usize = 4;
/// Fields in one group.
pub const BY: usize = 3;

/// What the one who asks may see. Filled in by the service for each caller.
#[derive(Clone, Copy, Debug)]
pub struct Right {
    tenant: u16,
    kinds: u8,
    sources: u8,
}

fn kinds(of: &[Kind]) -> u8 {
    of.iter().fold(0, |all, k| all | 1 << (*k as u8 - 1))
}

impl Right {
    /// `sources`: those that write for this tenant only. Their losses are told; a loss does not say whose it was.
    pub fn new(tenant: u16, of: &[Kind], sources: &[u8]) -> Right {
        let sources = sources.iter().filter(|s| usize::from(**s) < SOURCES).fold(0, |all, s| all | 1u8 << s);
        Right { tenant, kinds: kinds(of), sources }
    }
}

/// A part of an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Kind,
    Device,
    /// One of the numbers in the body. What it means depends on the kind, so the question must be about one kind only.
    Body(u8),
    /// The time, in steps of so many milliseconds since 1970. For groups only.
    Step(u64),
}

impl Field {
    fn of(self, s: &Saved) -> u64 {
        match self {
            Field::Kind => s.event.kind as u64,
            Field::Device => s.event.device.into(),
            Field::Body(i) => s.event.body.get(usize::from(i)).copied().unwrap_or(0).into(),
            Field::Step(ms) => s.event.occurred / ms.max(1),
        }
    }
}

/// `low <= field <= high`, or the opposite.
#[derive(Clone, Copy, Debug)]
pub struct Test {
    pub field: Field,
    pub low: u64,
    pub high: u64,
    pub not: bool,
}

/// Which events. The time is always given: `from <= occurred < to`, in milliseconds since 1970.
#[derive(Clone, Copy, Debug)]
pub struct Which<'q> {
    pub from: u64,
    pub to: u64,
    pub kinds: &'q [Kind],
    /// At most [`TESTS`].
    pub tests: &'q [Test],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// Most events first.
    Count,
    /// Largest sum first.
    Sum,
    /// The latest event first.
    Last,
    /// By the group itself, smallest first.
    Key,
}

/// How to count.
#[derive(Clone, Copy, Debug)]
pub struct Count {
    /// Up to [`BY`] fields together, such as device, place and port.
    pub by: [Option<Field>; BY],
    /// The number of the body that is added up.
    pub sum: Option<u8>,
    pub order: Order,
}

/// One group, or an empty place in the table when `count` is 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Group {
    pub key: [u64; BY],
    pub count: u64,
    pub sum: u64,
    pub first: u64,
    pub last: u64,
}

/// Why there is no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop<E> {
    /// The question makes no sense: an empty time, no kind, a field that is none, too many tests, no memory.
    Question,
    /// It asks for a kind that the caller may not see.
    Right,
    /// It would read so many pages, more than allowed.
    Pages(u64),
    /// More groups than the table holds. Ask for a shorter time or larger steps.
    Groups,
    /// A save took over a page that was still to be read. Ask again.
    Overtaken,
    /// The run had ended before.
    Ended,
    Store(E),
}

/// What the answer rests on. The rows are in the memory that the caller gave.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    /// Rows at the front of the memory, in order.
    pub rows: usize,
    /// Events that fit, also those that are not in a row because the list was too short for them.
    pub events: u64,
    /// Among them: how many carry the time of a clock that nothing had set right.
    pub own_clock: u64,
    /// Events that would fit, but nobody knows when they happened. They are in no row.
    pub undated: u64,
    /// Events lost by the caller's sources and noticed in this time, of any kind. The place in time is estimated from the
    /// tenant's own events around.
    pub lost: u64,
    /// The same, where the time cannot be estimated.
    pub lost_undated: u64,
    /// Events of the kinds and devices asked for that were not kept, because the device brought more than its share. Tests of
    /// other fields cannot be made on them, so it is the most that may be missing here. Where the caller sees the losses of the
    /// source, they are in `lost` or `lost_undated` too. Those whose time cannot be estimated are included.
    pub above: u64,
    /// Restarts that may lie in this time. Events just before each may be missing, and nobody counted them.
    pub restarts: u32,
    /// Pages that cannot be read. What was in them is unknown.
    pub damaged: u64,
    /// Older events were let go, and the time asked for begins before what is left.
    pub older_gone: bool,
    /// The answer holds all entries below this number.
    pub upto: u64,
}

enum Rows<'a> {
    Groups { table: &'a mut [Group], used: usize, how: Count, key: [u64; 2] },
    /// The newest that fit, as a ring.
    Events { list: &'a mut [Option<Saved>], next: usize },
}

/// A question under way.
pub struct Run<'a> {
    right: Right,
    from: u64,
    to: u64,
    kinds: u8,
    tests: [Option<Test>; TESTS],
    rows: Rows<'a>,
    page: u64,
    pages: u64,
    answer: Answer,
    ended: bool,
    /// The tenant's first and latest time so far.
    first: Option<u64>,
    last: Option<u64>,
    /// Network or device time minus the time since the start.
    offset: Option<i128>,
    /// Restarts since the tenant's latest event with a time.
    open: u32,
}

impl<'a> Run<'a> {
    /// Count in groups. The table holds at most seven eighths of its places. `key`: secret, new at each start, so that nobody
    /// can choose addresses that fall on one place.
    pub fn count<E>(log: &Log, right: Right, which: &Which, how: Count, table: &'a mut [Group], key: [u64; 2], pages: u64) -> Result<Run<'a>, Stop<E>> {
        let fields = how.by.into_iter().flatten().chain(how.sum.map(Field::Body));
        let step = how.by.contains(&Some(Field::Step(0)));
        if table.is_empty() || step || (how.order == Order::Sum && how.sum.is_none()) {
            return Err(Stop::Question);
        }
        table.fill(Group::default());
        Run::new(log, right, which, fields, Rows::Groups { table, used: 0, how, key }, pages)
    }

    /// List the newest events, the newest first.
    pub fn events<E>(log: &Log, right: Right, which: &Which, list: &'a mut [Option<Saved>], pages: u64) -> Result<Run<'a>, Stop<E>> {
        if list.is_empty() {
            return Err(Stop::Question);
        }
        list.fill(None);
        Run::new(log, right, which, core::iter::empty(), Rows::Events { list, next: 0 }, pages)
    }

    fn new<E>(log: &Log, right: Right, w: &Which, fields: impl Iterator<Item = Field>, rows: Rows<'a>, pages: u64) -> Result<Run<'a>, Stop<E>> {
        let asked = kinds(w.kinds);
        let sound = |f: Field| match f {
            Field::Body(i) => usize::from(i) < BODY && asked.count_ones() == 1,
            _ => true,
        };
        let step = w.tests.iter().any(|t| matches!(t.field, Field::Step(_)) || t.low > t.high);
        if w.from >= w.to || asked == 0 || w.tests.len() > TESTS || step || !fields.chain(w.tests.iter().map(|t| t.field)).all(sound) {
            return Err(Stop::Question);
        }
        if asked & !right.kinds != 0 {
            return Err(Stop::Right);
        }
        let all = log.pages();
        let need = all.end - all.start;
        if need > pages {
            return Err(Stop::Pages(need));
        }
        let mut tests = [None; TESTS];
        for (to, t) in tests.iter_mut().zip(w.tests) {
            *to = Some(*t);
        }
        let answer = Answer { upto: log.next(), older_gone: all.start > 0, ..Answer::default() };
        let (from, to) = (w.from, w.to);
        Ok(Run { right, from, to, kinds: asked, tests, rows, page: all.start, pages: all.end, answer, ended: false, first: None, last: None, offset: None, open: 0 })
    }

    /// Read the next page. The answer after the last one.
    pub fn step<S: Store>(&mut self, log: &Log, store: &mut S, scratch: &mut Page) -> Result<Option<Answer>, Stop<S::Error>> {
        if self.ended {
            return Err(Stop::Ended);
        }
        let done = self.advance(log, store, scratch);
        if done.is_err() {
            match &mut self.rows {
                Rows::Groups { table, .. } => table.fill(Group::default()),
                Rows::Events { list, .. } => list.fill(None),
            }
        }
        self.ended = !matches!(done, Ok(None));
        done
    }

    fn advance<S: Store>(&mut self, log: &Log, store: &mut S, scratch: &mut Page) -> Result<Option<Answer>, Stop<S::Error>> {
        if self.page < self.pages {
            if self.page < log.pages().start {
                return Err(Stop::Overtaken);
            }
            match log.read(store, self.page, scratch) {
                Ok(entries) => {
                    // a save may have added to the last page since the start
                    let upto = self.answer.upto;
                    for (_, e) in entries.take_while(|(n, _)| *n < upto) {
                        match e {
                            Entry::Event(s) => self.event(&s)?,
                            Entry::Loss(l) => self.loss(&l),
                            Entry::Many(m) => self.many(&m),
                            Entry::Opened(n) => {
                                self.offset = None;
                                self.open += u32::from(n > 1);
                            }
                        }
                    }
                }
                Err(LogError::Store(e)) => return Err(Stop::Store(e)),
                Err(_) => {
                    // a start may have been marked in it
                    self.answer.damaged += 1;
                    self.offset = None;
                }
            }
            self.page += 1;
        }
        Ok((self.page >= self.pages).then(|| self.finish()))
    }

    fn event<E>(&mut self, s: &Saved) -> Result<(), Stop<E>> {
        if s.tenant != self.right.tenant {
            return Ok(());
        }
        let at = s.event.occurred;
        let dated = s.event.clock != Clock::Unknown;
        if dated {
            self.first = self.first.or(Some(at));
            self.restarts(at);
            self.last = Some(at);
            self.offset = Some(i128::from(at) - i128::from(s.received));
        }
        let fits = |t: &Test| (t.low..=t.high).contains(&t.field.of(s)) != t.not;
        if self.kinds & 1 << (s.event.kind as u8 - 1) == 0 || !self.tests.iter().flatten().all(fits) {
            return Ok(());
        }
        if !dated {
            self.answer.undated += 1;
            return Ok(());
        }
        if !(self.from..self.to).contains(&at) {
            return Ok(());
        }
        self.answer.events += 1;
        self.answer.own_clock += u64::from(s.event.clock == Clock::Own);
        match &mut self.rows {
            Rows::Events { list, next } => {
                if let Some(to) = list.get_mut(*next) {
                    *to = Some(*s);
                }
                *next = (*next + 1) % list.len().max(1);
            }
            Rows::Groups { table, used, how, key } => {
                let k = how.by.map(|f| f.map_or(0, |f| f.of(s)));
                let g = place(table, used, *key, k).ok_or(Stop::Groups)?;
                (g.first, g.last) = if g.count == 0 { (at, at) } else { (g.first.min(at), g.last.max(at)) };
                g.key = k;
                g.count += 1;
                g.sum += how.sum.map_or(0, |i| Field::Body(i).of(s));
            }
        }
        Ok(())
    }

    /// The restarts since the latest event lie between it and `until`.
    fn restarts(&mut self, until: u64) {
        let since = self.last.unwrap_or(0);
        if since.min(until) < self.to && self.from <= since.max(until) {
            self.answer.restarts += self.open;
        }
        self.open = 0;
    }

    fn loss(&mut self, l: &Loss) {
        if self.right.sources & 1u8.checked_shl(l.source.into()).unwrap_or(0) == 0 {
            return;
        }
        match self.within(l.from, l.to) {
            None => self.answer.lost_undated += l.count,
            Some(true) => self.answer.lost += l.count,
            Some(false) => {}
        }
    }

    fn many(&mut self, m: &Many) {
        let fits = |t: &Test| t.field != Field::Device || (t.low..=t.high).contains(&m.device.into()) != t.not;
        if m.tenant == self.right.tenant && self.kinds & 1 << (m.kind as u8 - 1) != 0 && self.tests.iter().flatten().all(fits) && self.within(m.from, m.to) != Some(false) {
            self.answer.above += m.count;
        }
    }

    /// Does this span of the time since the start touch the time asked for? `None` when nobody can say.
    fn within(&self, first: u64, last: u64) -> Option<bool> {
        let o = self.offset?;
        Some(o + i128::from(first) < i128::from(self.to) && i128::from(self.from) <= o + i128::from(last))
    }

    fn finish(&mut self) -> Answer {
        self.restarts(u64::MAX);
        self.answer.older_gone &= self.first.is_none_or(|f| self.from < f);
        self.answer.rows = match &mut self.rows {
            Rows::Groups { table, used, how, .. } => {
                let order = how.order;
                // the empty places last
                table.sort_unstable_by(|a, b| {
                    let first = match order {
                        Order::Count => b.count.cmp(&a.count),
                        Order::Sum => b.sum.cmp(&a.sum),
                        Order::Last => b.last.cmp(&a.last),
                        Order::Key => core::cmp::Ordering::Equal,
                    };
                    (a.count == 0).cmp(&(b.count == 0)).then(first).then(a.key.cmp(&b.key))
                });
                *used
            }
            Rows::Events { list, next } => {
                list.rotate_left(*next);
                list.reverse();
                list.iter().flatten().count()
            }
        };
        self.answer
    }
}

/// The place of a group in the table, taken now if it is new. `None` when the table is full.
fn place<'t>(table: &'t mut [Group], used: &mut usize, key: [u64; 2], k: [u64; BY]) -> Option<&'t mut Group> {
    // SipHash 2-4 from the core library: deprecated there for hash maps of the standard library, not for being unsafe
    #[allow(deprecated)]
    let mut h = core::hash::SipHasher::new_with_keys(key[0], key[1]);
    k.iter().for_each(|k| h.write_u64(*k));
    let size = table.len();
    let start = usize::try_from(h.finish() % size as u64).ok()?;
    let at = (start..size).chain(0..start).find(|i| table.get(*i).is_some_and(|g| g.count == 0 || g.key == k))?;
    let g = table.get_mut(at)?;
    if g.count == 0 {
        if *used >= size - size / 8 {
            return None;
        }
        *used += 1;
    }
    Some(g)
}
