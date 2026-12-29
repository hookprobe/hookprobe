// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The question half of HSDE (`docs/design/hsde-architecture-2026-12-29.md`, section 5): typed questions, no SQL.
//!
//! **What is here today:** one [`Run`] reads the newest events ([`hsde_store::log`]) and counts them in groups, with the exact
//! number of different values if asked; or lists the newest ones that fit; or finds "A, then B from the same device" ([`Run::pairs`]).
//! Longer times wait for the segments.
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
    /// 1 when the writer saw what it reports, 0 when it concluded it.
    Observed,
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
            Field::Observed => s.observed.into(),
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

/// One half of "A, then B".
#[derive(Clone, Copy, Debug)]
pub struct Side<'q> {
    pub kinds: &'q [Kind],
    /// At most [`TESTS`].
    pub tests: &'q [Test],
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
    /// Most different values first.
    Distinct,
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
    /// How many different values of this field each group has. Exact, so it needs memory for each of them: [`Value`].
    pub distinct: Option<Field>,
    pub order: Order,
}

/// One group, or an empty place in the table when `count` is 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Group {
    pub key: [u64; BY],
    pub count: u64,
    pub sum: u64,
    pub distinct: u64,
    pub first: u64,
    pub last: u64,
}

/// Memory for one value that a group has. Its contents mean nothing outside. What was in it before does not matter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Value {
    /// The group's place in the table and 1, or 0 for an empty place.
    group: u32,
    value: u64,
}

/// An event in a pair: enough to find it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Point {
    pub at: u64,
    pub source: u8,
    pub start: u32,
    pub seq: u64,
}

/// `then` came from the same device as `first`, later, and `first` is the last such event before it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pair {
    pub device: u32,
    /// In an answer both are there.
    pub first: Option<Point>,
    pub then: Option<Point>,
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
    /// More groups, different values, or events for pairs than the memory holds. Ask for a shorter time or larger steps.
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
    /// Events that fit, also those that are not in a row because the list was too short for them. For pairs: those that fit
    /// the second half, with or without a first.
    pub events: u64,
    /// Among them: how many carry the time of a clock that nothing had set right.
    pub own_clock: u64,
    /// Events that would fit, but nobody knows when they happened. They are in no row.
    pub undated: u64,
    /// For pairs: events that fit, of a device that nobody could name. Two of them may be of two devices, so they are in no pair.
    pub nameless: u64,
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
    Groups { table: &'a mut [Group], used: usize, values: &'a mut [Value], held: usize, how: Count, key: [u64; 2] },
    /// The newest that fit, as a ring.
    Events { list: &'a mut [Option<Saved>], next: usize },
    /// Every event of either half until the end. `begin`: the second half counts from here, the first from `within` before it.
    Pairs { list: &'a mut [Pair], used: usize, then: Fit, begin: u64, within: u64 },
}

/// The kinds and the tests of a question, checked.
#[derive(Clone, Copy)]
struct Fit {
    kinds: u8,
    tests: [Option<Test>; TESTS],
}

impl Fit {
    fn new<E>(right: Right, of: &[Kind], tests: &[Test], fields: impl Iterator<Item = Field>) -> Result<Fit, Stop<E>> {
        let asked = kinds(of);
        let sound = |f: Field| match f {
            Field::Body(i) => usize::from(i) < BODY && asked.count_ones() == 1,
            Field::Step(ms) => ms > 0,
            _ => true,
        };
        let odd = tests.iter().any(|t| matches!(t.field, Field::Step(_)) || t.low > t.high);
        if asked == 0 || tests.len() > TESTS || odd || !fields.chain(tests.iter().map(|t| t.field)).all(sound) {
            return Err(Stop::Question);
        }
        if asked & !right.kinds != 0 {
            return Err(Stop::Right);
        }
        let mut all = [None; TESTS];
        for (to, t) in all.iter_mut().zip(tests) {
            *to = Some(*t);
        }
        Ok(Fit { kinds: asked, tests: all })
    }
    fn event(&self, s: &Saved) -> bool {
        self.of(s.event.kind) && self.tests.iter().flatten().all(|t| (t.low..=t.high).contains(&t.field.of(s)) != t.not)
    }
    /// Only kind and device are known of what was above a share.
    fn many(&self, m: &Many) -> bool {
        self.of(m.kind) && self.tests.iter().flatten().all(|t| t.field != Field::Device || (t.low..=t.high).contains(&m.device.into()) != t.not)
    }
    fn of(&self, k: Kind) -> bool {
        self.kinds & 1 << (k as u8 - 1) != 0
    }
}

/// A question under way.
pub struct Run<'a> {
    right: Right,
    from: u64,
    to: u64,
    fit: Fit,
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
    /// Count in groups. `table` and `values` hold at most seven eighths of their places. `values` is for [`Count::distinct`], one
    /// place for each different value of each group; empty without it. `key`: secret, new at each start, so that nobody can
    /// choose addresses that fall on one place.
    #[allow(clippy::too_many_arguments)]
    pub fn count<E>(log: &Log, right: Right, which: &Which, how: Count, table: &'a mut [Group], values: &'a mut [Value], key: [u64; 2], pages: u64) -> Result<Run<'a>, Stop<E>> {
        let without = (how.order == Order::Sum && how.sum.is_none()) || (how.order == Order::Distinct && how.distinct.is_none());
        if table.is_empty() || without || how.distinct.is_some() == values.is_empty() {
            return Err(Stop::Question);
        }
        let fields = how.by.into_iter().flatten().chain(how.sum.map(Field::Body)).chain(how.distinct);
        let fit = Fit::new(right, which.kinds, which.tests, fields)?;
        table.fill(Group::default());
        values.fill(Value::default());
        Run::new(log, right, which.from, which.to, fit, Rows::Groups { table, used: 0, values, held: 0, how, key }, pages)
    }

    /// List the newest events, the newest first.
    pub fn events<E>(log: &Log, right: Right, which: &Which, list: &'a mut [Option<Saved>], pages: u64) -> Result<Run<'a>, Stop<E>> {
        if list.is_empty() {
            return Err(Stop::Question);
        }
        let fit = Fit::new(right, which.kinds, which.tests, core::iter::empty())?;
        list.fill(None);
        Run::new(log, right, which.from, which.to, fit, Rows::Events { list, next: 0 }, pages)
    }

    /// "A, then B from the same device within so many milliseconds": every B in the time of `then` that has an A before it, with
    /// the last such A, the newest B first. The A may lie before that time, the losses and restarts there count as well.
    ///
    /// - **Later means later:** two events of the same millisecond have no known order and are no pair.
    /// - The order in which events were stored does not matter, so all A and B of the time must fit into `list`.
    /// - The times are those that the events carry. [`Answer::own_clock`] says how many come from a clock that nothing had set
    ///   right; their distance to others may be wrong.
    pub fn pairs<E>(log: &Log, right: Right, first: &Side, then: &Which, within: u64, list: &'a mut [Pair], pages: u64) -> Result<Run<'a>, Stop<E>> {
        if list.is_empty() || within == 0 || then.from >= then.to {
            return Err(Stop::Question);
        }
        let fit = Fit::new(right, first.kinds, first.tests, core::iter::empty())?;
        let second = Fit::new(right, then.kinds, then.tests, core::iter::empty())?;
        list.fill(Pair::default());
        let rows = Rows::Pairs { list, used: 0, then: second, begin: then.from, within };
        Run::new(log, right, then.from.saturating_sub(within), then.to, fit, rows, pages)
    }

    fn new<E>(log: &Log, right: Right, from: u64, to: u64, fit: Fit, rows: Rows<'a>, pages: u64) -> Result<Run<'a>, Stop<E>> {
        if from >= to {
            return Err(Stop::Question);
        }
        let all = log.pages();
        let need = all.end - all.start;
        if need > pages {
            return Err(Stop::Pages(need));
        }
        let answer = Answer { upto: log.next(), older_gone: all.start > 0, ..Answer::default() };
        Ok(Run { right, from, to, fit, rows, page: all.start, pages: all.end, answer, ended: false, first: None, last: None, offset: None, open: 0 })
    }

    /// Read the next page. The answer after the last one.
    pub fn step<S: Store>(&mut self, log: &Log, store: &mut S, scratch: &mut Page) -> Result<Option<Answer>, Stop<S::Error>> {
        if self.ended {
            return Err(Stop::Ended);
        }
        let done = self.advance(log, store, scratch);
        if done.is_err() {
            match &mut self.rows {
                Rows::Groups { table, values, .. } => {
                    table.fill(Group::default());
                    values.fill(Value::default());
                }
                Rows::Events { list, .. } => list.fill(None),
                Rows::Pairs { list, .. } => list.fill(Pair::default()),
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
        let first = self.fit.event(s);
        let second = matches!(&self.rows, Rows::Pairs { then, .. } if then.event(s));
        if !first && !second {
            return Ok(());
        }
        if !dated {
            self.answer.undated += 1;
            return Ok(());
        }
        if !(self.from..self.to).contains(&at) {
            return Ok(());
        }
        let own = u64::from(s.event.clock == Clock::Own);
        match &mut self.rows {
            Rows::Events { list, next } => {
                if let Some(to) = list.get_mut(*next) {
                    *to = Some(*s);
                }
                *next = (*next + 1) % list.len().max(1);
            }
            Rows::Groups { table, used, values, held, how, key } => {
                let k = how.by.map(|f| f.map_or(0, |f| f.of(s)));
                let i = slot(table.len(), *key, &k, |i| table.get(i).is_some_and(|g| g.count == 0 || g.key == k)).ok_or(Stop::Groups)?;
                let size = table.len();
                let g = table.get_mut(i).ok_or(Stop::Groups)?;
                if g.count == 0 {
                    take(used, size).ok_or(Stop::Groups)?;
                }
                (g.first, g.last) = if g.count == 0 { (at, at) } else { (g.first.min(at), g.last.max(at)) };
                g.key = k;
                g.count += 1;
                g.sum += how.sum.map_or(0, |i| Field::Body(i).of(s));
                if let Some(f) = how.distinct {
                    let new = Value { group: u32::try_from(i + 1).map_err(|_| Stop::Groups)?, value: f.of(s) };
                    let size = values.len();
                    let j = slot(size, *key, &[i as u64, new.value], |j| values.get(j).is_some_and(|v| v.group == 0 || *v == new)).ok_or(Stop::Groups)?;
                    let v = values.get_mut(j).ok_or(Stop::Groups)?;
                    if v.group == 0 {
                        take(held, size).ok_or(Stop::Groups)?;
                        *v = new;
                        g.distinct += 1;
                    }
                }
            }
            Rows::Pairs { list, used, begin, .. } => {
                let second = second && at >= *begin;
                if !first && !second {
                    return Ok(());
                }
                self.answer.own_clock += own;
                if s.event.device == 0 {
                    self.answer.nameless += 1;
                    return Ok(());
                }
                self.answer.events += u64::from(second);
                let p = Some(Point { at, source: s.source, start: s.event.start, seq: s.event.seq });
                // an event may be both: it stands there twice, and never forms a pair with itself
                for (is, pair) in [(first, Pair { device: s.event.device, first: p, then: None }), (second, Pair { device: s.event.device, first: None, then: p })] {
                    if is {
                        *list.get_mut(*used).ok_or(Stop::Groups)? = pair;
                        *used += 1;
                    }
                }
                return Ok(());
            }
        }
        self.answer.events += 1;
        self.answer.own_clock += own;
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
        let fits = self.fit.many(m) || matches!(&self.rows, Rows::Pairs { then, .. } if then.many(m));
        if m.tenant == self.right.tenant && fits && self.within(m.from, m.to) != Some(false) {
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
                        Order::Distinct => b.distinct.cmp(&a.distinct),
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
            Rows::Pairs { list, used, within, .. } => join(list.get_mut(..*used).unwrap_or(&mut []), *within),
        };
        self.answer
    }
}

/// Find the first half of each second one, and put the pairs to the front, the newest first. How many.
fn join(list: &mut [Pair], within: u64) -> usize {
    // of the same time the second half stands first: what it finds before it is earlier
    list.sort_unstable_by_key(|p| (p.device, p.first.or(p.then).map(|x| x.at), p.first.is_some(), p.first));
    let mut last: Option<(u32, Point)> = None;
    for p in list.iter_mut() {
        match (p.first, p.then) {
            (Some(x), _) => (last, *p) = (Some((p.device, x)), Pair::default()),
            (None, Some(x)) => match last {
                Some((device, a)) if device == p.device && x.at - a.at <= within => p.first = Some(a),
                _ => *p = Pair::default(),
            },
            _ => {}
        }
    }
    list.sort_unstable_by_key(|p| core::cmp::Reverse(p.then));
    list.iter().filter(|p| p.then.is_some()).count()
}

/// The place in a table of `size` for these words: the one that has them, or the first empty one.
fn slot(size: usize, key: [u64; 2], words: &[u64], fits: impl Fn(usize) -> bool) -> Option<usize> {
    // SipHash 2-4 from the core library: deprecated there for hash maps of the standard library, not for being unsafe
    #[allow(deprecated)]
    let mut h = core::hash::SipHasher::new_with_keys(key[0], key[1]);
    words.iter().for_each(|w| h.write_u64(*w));
    let start = usize::try_from(h.finish().checked_rem(size as u64)?).ok()?;
    (start..size).chain(0..start).find(|i| fits(*i))
}

/// Take an empty place, if the table is not seven eighths full.
fn take(used: &mut usize, size: usize) -> Option<()> {
    (*used < size - size / 8).then(|| *used += 1)
}
