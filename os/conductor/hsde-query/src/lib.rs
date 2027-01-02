// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The question half of HSDE (`docs/design/hsde-architecture-2026-12-29.md`, section 5): typed questions, no SQL.
//!
//! **What is here today:** one [`Run`] reads the newest events ([`hsde_store::log`]) and counts them in groups, with the exact
//! number of different values if asked; or lists the newest ones that fit; or finds "A, then B from the same device" ([`Run::pairs`]).
//! **Older events** come from the chapters of a catalogue ([`Source::new`], [`Run::older`]), one after another through the same memory.
//! A chapter is passed by where its times allow it, a segment by time, device and body, and the answer is the same as if the log still
//! had everything.
//! **Small tables of the caller** say what a number stands for ([`Table`]): the kind of a device, or that a place is on a list. A question can test, group and
//! count by that ([`Field::Joined`]).
//!
//! What the evidence graph needs (ADR 0089, A6.3) are three of these: "the last of each device, place and port" is a count by
//! these three in the order [`Order::Last`], one kind at a time; "the events of this device with this address" is a list with two tests; "has any
//! device been there before" is a count with a test for the place, and [`Group::first`].
//!
//! - **The right comes from the caller, never from the question.** [`Right`] names the tenant, the kinds and the sources. A
//!   question for more is refused; it is not answered with less. Nothing of another tenant changes a number in the answer, except
//!   through the shared ring: how far back it reaches, and which of its pages are damaged.
//! - **The cost is known before the start.** The most pages it may read are compared with the budget first; of a chapter
//!   only the pages are read that the question looks at ([`hsde_store::partly`]), so it is often far less. The memory is the caller's.
//! - **One page or one block a step.** The caller may do something else in between, or drop the run. Saves may go on meanwhile: the
//!   answer stands for the moment of the start.
//! - **A part is never given out as the whole.** Too many groups, or a page that a save has taken over meanwhile, end the run with
//!   the reason, and the memory is emptied.
//! - **[`Answer`] says what may be missing:** counted losses, restarts, events without a time, damaged pages, and whether
//!   older events are gone.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::hash::Hasher;
use hsde_store::catalogue::{Catalogue, CatalogueError, Row, Shelf};
use hsde_store::chapter::{Body, Note, Place};
use hsde_store::intake::{BODY, Clock, Kind, Many, SOURCES};
use hsde_store::log::{Entry, Log, LogError, Page, Saved, Store};
use hsde_store::partly::Partly;
use hsde_store::segment::{Among, Column, Columns, Numbered, Segment, SegmentError, Want};

/// Tests in one question; all of them must hold.
pub const TESTS: usize = 4;
/// Fields in one group.
pub const BY: usize = 3;

/// What the one who asks may see. Filled in by the service for each caller.
#[derive(Clone, Copy, Debug)]
pub struct Right<'g> {
    tenant: u16,
    kinds: u8,
    sources: u8,
    gone: &'g [u32],
    /// Only events of this time.
    from: u64,
    to: u64,
}

fn kinds(of: &[Kind]) -> u8 {
    of.iter().fold(0, |all, k| all | 1 << (*k as u8 - 1))
}

impl<'g> Right<'g> {
    /// `sources`: those that write for this tenant only. Their losses are told; a loss does not say whose it was.
    pub fn new(tenant: u16, of: &[Kind], sources: &[u8]) -> Right<'g> {
        let sources = sources.iter().filter(|s| usize::from(**s) < SOURCES).fold(0, |all, s| all | 1u8 << s);
        Right { tenant, kinds: kinds(of), sources, gone: &[], from: 0, to: u64::MAX }
    }
    /// The same without these devices of the tenant: **those that the owner has erased, from the moment they ask until the round is done**
    /// ([`hsde_store::round`]). The answer is as if they had never been there; only [`Answer::older_gone`] may still rest on the time of one of
    /// their events. A device that nobody could name has the number 0 and cannot be erased.
    pub fn without(self, gone: &'g [u32]) -> Right<'g> {
        Right { gone, ..self }
    }
    /// The same for this time only, `from <= occurred < to`. A question for more is refused; for pairs, the time in which the first of two may lie counts too.
    pub fn during(self, from: u64, to: u64) -> Right<'g> {
        Right { from: self.from.max(from), to: self.to.min(to), ..self }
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
    /// What the caller's table with this number says ([`Source::with`]), and 0 where it says nothing.
    Joined(u8),
}

/// A small table that the caller has beside the events: what a number in them stands for. The kind of each device, or the places on a list of bad ones.
///
/// **A place can have had several numbers** (ADR 0089). A table that gives them all the same label makes one of them again, so a question over the whole
/// year asks by the place and not by a number.
#[derive(Clone, Copy, Debug)]
pub struct Table<'a> {
    /// [`Field::Device`] or [`Field::Body`].
    pub field: Field,
    /// The number and its label, in ascending order of the numbers, each once. A label is never 0.
    pub rows: &'a [(u32, u32)],
}
impl Table<'_> {
    fn sound(&self) -> bool {
        matches!(self.field, Field::Device | Field::Body(_)) && self.rows.is_sorted_by(|a, b| a.0 < b.0) && self.rows.iter().all(|r| r.1 != 0)
    }
    fn label(&self, number: u32) -> u64 {
        let i = self.rows.binary_search_by_key(&number, |r| r.0).ok();
        i.and_then(|i| self.rows.get(i)).map_or(0, |r| r.1.into())
    }
}

impl Field {
    /// Its column in a segment, if it has one of its own or its table stands for one.
    fn column(self, tables: &[Table]) -> Option<Column> {
        match self.under(tables) {
            Field::Device => Some(Column::Device),
            Field::Body(i) => Some(Column::Body(i)),
            Field::Kind | Field::Observed | Field::Step(_) | Field::Joined(_) => None,
        }
    }
    /// The field that a table explains; any other is itself.
    fn under(self, tables: &[Table]) -> Field {
        match self {
            Field::Joined(i) => tables.get(usize::from(i)).map_or(self, |t| t.field),
            f => f,
        }
    }
    fn of(self, s: &Saved, tables: &[Table]) -> u64 {
        match self {
            Field::Joined(i) => tables.get(usize::from(i)).map_or(0, |t| match t.field {
                Field::Device => t.label(s.event.device),
                Field::Body(f) => t.label(s.event.body.get(usize::from(f)).copied().unwrap_or(0)),
                _ => 0,
            }),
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
impl Test {
    fn holds(&self, value: u64) -> bool {
        (self.low..=self.high).contains(&value) != self.not
    }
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

impl Order {
    /// The empty places last.
    fn rank(self, a: &Group, b: &Group) -> core::cmp::Ordering {
        let first = match self {
            Order::Count => b.count.cmp(&a.count),
            Order::Sum => b.sum.cmp(&a.sum),
            Order::Distinct => b.distinct.cmp(&a.distinct),
            Order::Last => b.last.cmp(&a.last),
            Order::Key => core::cmp::Ordering::Equal,
        };
        (a.count == 0).cmp(&(b.count == 0)).then(first).then(a.key.cmp(&b.key))
    }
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

/// What is split when a count takes several passes: [`Run::passes`].
pub enum Split<'a> {
    /// The different values. All groups fit into the table.
    Values,
    /// The groups, with all that each has. The best of all passes stand in this list, in order; the table is empty at the end.
    Groups(&'a mut [Group]),
}

/// Where a question reads: the log alone (`&log.into()`), or first the chapters of a catalogue and then the log from where they end.
pub struct Source<'l, 'a> {
    log: &'l Log,
    sealed: Option<(&'l [Row], u64, Room<'a>)>,
    tables: &'a [Table<'a>],
}
/// Memory for the bytes of one chapter and for one block of it.
struct Room<'a> {
    bytes: &'a mut [u8],
    block: &'a mut Columns,
}
impl<'l> From<&'l Log> for Source<'l, '_> {
    fn from(log: &'l Log) -> Self {
        Source { log, sealed: None, tables: &[] }
    }
}
impl<'l, 'a> Source<'l, 'a> {
    /// `bytes`: at least as long as the longest chapter that has to be read, or the question is refused with [`Stop::Memory`].
    pub fn new<const N: usize>(log: &'l Log, catalogue: &'l Catalogue<N>, bytes: &'a mut [u8], block: &'a mut Columns) -> Source<'l, 'a> {
        Source { log, sealed: Some((catalogue.rows(), catalogue.sealed(), Room { bytes, block })), tables: &[] }
    }
    /// With small tables, for [`Field::Joined`]. **They are read once in full before the start,** and one that is not in order is refused with
    /// [`Stop::Question`].
    pub fn with(self, tables: &'a [Table<'a>]) -> Source<'l, 'a> {
        Source { tables, ..self }
    }
}

/// Why there is no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop<E> {
    /// The question makes no sense: an empty time, no kind, a field that is none, too many tests, a table that is not in order, no memory.
    Question,
    /// It asks for a kind or a time that the caller may not see, or a chapter lacks the losses of a source.
    Right,
    /// It would read so many pages of chapters and of the log, more than allowed.
    Pages(u64),
    /// The longest chapter has so many bytes, more than there is memory for.
    Memory(u64),
    /// The chapters come first: [`Run::older`].
    Older,
    /// More groups, different values, or events for pairs than the memory holds. Ask for a shorter time or larger steps, or count in more
    /// passes ([`Run::passes`]).
    Groups,
    /// A page or a chapter that was still to be read has gone or was replaced, or a later pass did not find what the first one did. Ask again.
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
    /// For counts: how many groups there are, also those that a list of [`Split::Groups`] had no room for.
    pub groups: u64,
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
    /// source, they are in `lost` or `lost_undated` too. **Also those that were kept and let go of later,** before the rest of their time,
    /// because their device had filled much of it; these are in no other number. Those whose time cannot be estimated are included.
    pub above: u64,
    /// Restarts that may lie in this time. Events just before each may be missing, and nobody counted them.
    pub restarts: u32,
    /// Pages of the log, chapters, segments, or blocks of them, that cannot be read. What was in them is unknown.
    pub damaged: u64,
    /// Older events were let go, and the time asked for begins before what is left.
    pub older_gone: bool,
    /// The answer holds all entries below this number.
    pub upto: u64,
}

enum Rows<'a> {
    Groups { table: &'a mut [Group], used: usize, values: &'a mut [Value], held: usize, how: Count, key: [u64; 2] },
    /// The newest that fit, by their number in the log. The oldest of them stands first, each before the two behind it (a heap).
    Events { list: &'a mut [Option<Numbered>], used: usize },
    /// Every event of either half until the end. `begin`: the second half counts from here, the first from `within` before it.
    Pairs { list: &'a mut [Pair], used: usize, then: Fit<'a>, begin: u64, within: u64 },
}

/// The kinds and the tests of a question, checked.
#[derive(Clone, Copy)]
struct Fit<'a> {
    kinds: u8,
    tests: [Option<Test>; TESTS],
    tables: &'a [Table<'a>],
}

/// Is it true of one of them? An error before that ends it.
fn any<T, E>(mut of: impl Iterator<Item = T>, is: impl Fn(T) -> Result<bool, E>) -> Result<bool, E> {
    of.try_fold(false, |found, t| Ok(found || is(t)?))
}

/// Up to so many numbers of a table are looked for one by one before a segment is read, and only their span above that.
const FEW: usize = 64;

impl<'a> Fit<'a> {
    fn new<E>(right: Right, of: &[Kind], tests: &[Test], fields: impl Iterator<Item = Field>, tables: &'a [Table<'a>]) -> Result<Fit<'a>, Stop<E>> {
        let asked = kinds(of);
        let sound = |f: Field| match f.under(tables) {
            Field::Joined(_) => false,
            Field::Body(i) => usize::from(i) < BODY && asked.count_ones() == 1,
            Field::Step(ms) => ms > 0,
            _ => true,
        };
        let odd = tests.iter().any(|t| matches!(t.field, Field::Step(_)) || t.low > t.high);
        if asked == 0 || tests.len() > TESTS || odd || !tables.iter().all(Table::sound) || !fields.chain(tests.iter().map(|t| t.field)).all(sound) {
            return Err(Stop::Question);
        }
        if asked & !right.kinds != 0 {
            return Err(Stop::Right);
        }
        let mut all = [None; TESTS];
        for (to, t) in all.iter_mut().zip(tests) {
            *to = Some(*t);
        }
        Ok(Fit { kinds: asked, tests: all, tables })
    }
    fn event(&self, s: &Saved) -> bool {
        self.of(s.event.kind) && self.tests.iter().flatten().all(|t| t.holds(t.field.of(s, self.tables)))
    }
    /// Only kind and device are known of what was above a share.
    fn many(&self, m: &Many) -> bool {
        self.of(m.kind)
            && self.tests.iter().flatten().all(|t| match t.field {
                Field::Device => t.holds(m.device.into()),
                Field::Joined(i) => self.tables.get(usize::from(i)).is_none_or(|x| x.field != Field::Device || t.holds(x.label(m.device))),
                _ => true,
            })
    }
    /// May an event that fits be in this segment? Its lists know, without reading a block. `Err`: this part of the chapter is needed for that.
    fn segment(&self, s: &Segment) -> Result<bool, u16> {
        let there = |t: &Test| {
            let Some(column) = t.field.column(self.tables) else { return Ok(true) };
            let has = |low, high| match s.has(column, low, high) {
                Err(SegmentError::Wanted(part)) => Err(part),
                // a list that cannot be read: reading the blocks will tell
                has => Ok(has.ok().flatten().unwrap_or(true)),
            };
            if matches!(t.field, Field::Joined(_)) {
                return match self.listed(t) {
                    None => Ok(true),
                    Some(rows) if rows.clone().count() <= FEW => any(rows.into_iter(), |n| has(n, n)),
                    Some(rows) => any(rows.clone().min().zip(rows.max()).into_iter(), |(low, high)| has(low, high)),
                };
            }
            let (Ok(low), high) = (u32::try_from(t.low), u32::try_from(t.high).unwrap_or(u32::MAX)) else { return Ok(t.not) };
            if t.not { Ok(true) } else { has(low, high) }
        };
        Ok(self.of(s.kind) && !any(self.tests.iter().flatten(), |t| there(t).map(|there| !there))?)
    }
    /// The numbers whose label passes the test. `None`: one that is not in the table passes too.
    fn listed(&self, t: &Test) -> Option<impl Iterator<Item = u32> + Clone + 'a> {
        let Field::Joined(i) = t.field else { return None };
        let (t, table) = (*t, self.tables.get(usize::from(i))?);
        (!t.holds(0)).then(|| table.rows.iter().filter(move |r| t.holds(r.1.into())).map(|r| r.0))
    }
    fn fields(&self) -> impl Iterator<Item = Field> + '_ {
        self.tests.iter().flatten().map(|t| t.field)
    }
    /// The tests that can be made on a column. [`Fit::event`] makes all of them again.
    fn among(&self) -> impl Iterator<Item = Among> + '_ {
        self.tests.iter().flatten().filter_map(|t| {
            let column = t.field.column(self.tables)?;
            if matches!(t.field, Field::Joined(_)) {
                let rows = self.listed(t)?;
                let (low, high) = rows.clone().min().zip(rows.max())?;
                return Some(Among { column, low, high, not: false });
            }
            let (low, high) = (u32::try_from(t.low).ok()?, u32::try_from(t.high).unwrap_or(u32::MAX));
            Some(Among { column, low, high, not: t.not })
        })
    }
    fn of(&self, k: Kind) -> bool {
        self.kinds & 1 << (k as u8 - 1) != 0
    }
}

/// The chapters that are still to be read.
struct Older<'a> {
    room: Room<'a>,
    /// Those after this one (its last page, is it a companion), of the log's pages up to `to`, so many.
    after: (u64, bool),
    to: u64,
    left: usize,
    now: Option<Now>,
}
/// The chapter that is being read.
struct Now {
    row: Row,
    /// What is there of it, the part that is being read, and the next page of that.
    partly: Partly,
    reading: Option<(u16, u64)>,
    noted: bool,
    /// Its next segment, and the next block of that.
    segment: (usize, usize),
    block: usize,
}

/// How a step in a chapter ended.
enum Go {
    /// A block was counted.
    On,
    /// This part of the chapter has to be read first.
    Read(u16),
    Done,
}

/// A question under way.
pub struct Run<'a> {
    right: Right<'a>,
    from: u64,
    to: u64,
    fit: Fit<'a>,
    rows: Rows<'a>,
    older: Option<Older<'a>>,
    /// The next page of the log.
    page: u64,
    pages: u64,
    answer: Answer,
    ended: bool,
    /// The tenant's first time.
    first: Option<u64>,
    place: Place,
    passes: Passes<'a>,
}

/// Which pass this is, and what the next one begins with.
struct Passes<'a> {
    now: u32,
    of: u32,
    split: Split<'a>,
    /// Groups of the passes before.
    groups: u64,
    /// The pages of one pass.
    need: u64,
    begin: Begin,
    /// What the pass before found.
    found: Answer,
}
#[derive(Clone, Copy)]
struct Begin {
    page: u64,
    left: usize,
    place: Place,
    answer: Answer,
}

impl Passes<'_> {
    /// Is this the pass for it?
    fn mine(&self, key: [u64; 2], words: &[u64]) -> bool {
        // the upper half: the place in a table comes from the rest of a division, and would depend on it
        self.of == 1 || (hash(key, words) >> 32) % u64::from(self.of) == u64::from(self.now)
    }
}

impl<'a> Run<'a> {
    /// Count in groups. `table` and `values` hold at most seven eighths of their places. `values` is for [`Count::distinct`], one
    /// place for each different value of each group; empty without it. `key`: secret, new at each start, so that nobody can
    /// choose addresses that fall on one place.
    #[allow(clippy::too_many_arguments)]
    pub fn count<'l, E>(source: impl Into<Source<'l, 'a>>, right: Right<'a>, which: &Which, how: Count, table: &'a mut [Group], values: &'a mut [Value], key: [u64; 2], pages: u64) -> Result<Run<'a>, Stop<E>> {
        let without = (how.order == Order::Sum && how.sum.is_none()) || (how.order == Order::Distinct && how.distinct.is_none());
        if table.is_empty() || without || how.distinct.is_some() == values.is_empty() {
            return Err(Stop::Question);
        }
        let fields = how.by.into_iter().flatten().chain(how.sum.map(Field::Body)).chain(how.distinct);
        let source = source.into();
        let fit = Fit::new(right, which.kinds, which.tests, fields, source.tables)?;
        table.fill(Group::default());
        values.fill(Value::default());
        Run::new(source, right, which.from, which.to, fit, Rows::Groups { table, used: 0, values, held: 0, how, key }, pages)
    }

    /// List the newest events, the newest first.
    pub fn events<'l, E>(source: impl Into<Source<'l, 'a>>, right: Right<'a>, which: &Which, list: &'a mut [Option<Numbered>], pages: u64) -> Result<Run<'a>, Stop<E>> {
        if list.is_empty() {
            return Err(Stop::Question);
        }
        let source = source.into();
        let fit = Fit::new(right, which.kinds, which.tests, core::iter::empty(), source.tables)?;
        list.fill(None);
        Run::new(source, right, which.from, which.to, fit, Rows::Events { list, used: 0 }, pages)
    }

    /// "A, then B from the same device within so many milliseconds": every B in the time of `then` that has an A before it, with
    /// the last such A, the newest B first. The A may lie before that time, the losses and restarts there count as well.
    ///
    /// - **Later means later:** two events of the same millisecond have no known order and are no pair.
    /// - The order in which events were stored does not matter, so all A and B of the time must fit into `list`.
    /// - The times are those that the events carry. [`Answer::own_clock`] says how many come from a clock that nothing had set
    ///   right; their distance to others may be wrong.
    pub fn pairs<'l, E>(source: impl Into<Source<'l, 'a>>, right: Right<'a>, first: &Side, then: &Which, within: u64, list: &'a mut [Pair], pages: u64) -> Result<Run<'a>, Stop<E>> {
        if list.is_empty() || within == 0 || then.from >= then.to {
            return Err(Stop::Question);
        }
        let source = source.into();
        let fit = Fit::new(right, first.kinds, first.tests, core::iter::empty(), source.tables)?;
        let second = Fit::new(right, then.kinds, then.tests, core::iter::empty(), source.tables)?;
        list.fill(Pair::default());
        let rows = Rows::Pairs { list, used: 0, then: second, begin: then.from, within };
        Run::new(source, right, then.from.saturating_sub(within), then.to, fit, rows, pages)
    }

    fn new<E>(source: Source<'_, 'a>, right: Right<'a>, from: u64, to: u64, fit: Fit<'a>, rows: Rows<'a>, budget: u64) -> Result<Run<'a>, Stop<E>> {
        if from >= to {
            return Err(Stop::Question);
        }
        if from < right.from || to > right.to {
            return Err(Stop::Right);
        }
        let Source { log, sealed, .. } = source;
        let pages = log.pages();
        let mut answer = Answer { upto: log.next(), older_gone: pages.start > 0, ..Answer::default() };
        let (mut place, mut first, mut older, mut page, mut need) = (Place::default(), None, None, pages.start, 0);
        if let Some((rows, end, room)) = sealed {
            let mine = || rows.iter().filter(|r| r.tenant == right.tenant);
            // losses that a chapter does not know of would be missing without a word
            if mine().any(|r| right.sources & !r.sources != 0) {
                return Err(Stop::Right);
            }
            // a catalogue of another log
            if end > pages.end {
                return Err(Stop::Question);
            }
            let read = || mine().filter(|r| r.times.needed(from, to));
            need = read().map(Row::pages).sum();
            let longest = read().map(|r| r.len).max().unwrap_or(0);
            if longest > room.bytes.len() as u64 {
                return Err(Stop::Memory(longest));
            }
            (first, place) = (mine().find_map(|r| r.first), mine().next_back().map_or(place, |r| r.end));
            answer.older_gone = mine().next().map_or(end, |r| r.from) > 0;
            // pages between the chapters and the log that nobody sealed
            answer.damaged = pages.start.saturating_sub(end);
            if end < pages.start {
                place.blind();
            }
            page = end.max(pages.start);
            older = Some(Older { room, after: (0, false), to: end, left: read().count(), now: None });
        }
        need += pages.end - page;
        if need > budget {
            return Err(Stop::Pages(need));
        }
        let begin = Begin { page, left: older.as_ref().map_or(0, |o| o.left), place, answer };
        let passes = Passes { now: 0, of: 1, split: Split::Values, groups: 0, need, begin, found: answer };
        Ok(Run { right, from, to, fit, rows, older, page, pages: pages.end, answer, ended: false, first, place, passes })
    }

    /// Count in `n` passes over the same events, when there are more groups or different values than the memory holds. Every number stays exact. Each pass
    /// has about one part in `n` of them; when that is still too many, the question ends with [`Stop::Groups`] and needs more passes.
    ///
    /// - **The cost is known before the start:** `n` times the pages, compared with `pages`.
    /// - **Call [`Run::older`] before every [`Run::step`],** as after the last page the chapters come again. It does nothing when it has nothing to do.
    /// - The answer stands for the moment of the first start. When something that was read has gone since, the question ends with [`Stop::Overtaken`].
    pub fn passes<E>(mut self, n: u32, split: Split<'a>, pages: u64) -> Result<Run<'a>, Stop<E>> {
        let sound = match (&self.rows, &split) {
            (Rows::Groups { how, .. }, Split::Values) => how.distinct.is_some(),
            (Rows::Groups { .. }, Split::Groups(list)) => !list.is_empty(),
            _ => false,
        };
        if n == 0 || !sound || self.passes.of != 1 {
            return Err(Stop::Question);
        }
        let need = self.passes.need.saturating_mul(n.into());
        if need > pages {
            return Err(Stop::Pages(need));
        }
        (self.passes.of, self.passes.split) = (n, split);
        if let Split::Groups(list) = &mut self.passes.split {
            list.fill(Group::default());
        }
        Ok(self)
    }

    /// Read the next page of a chapter, or its next block. `true` when all chapters are read and [`Run::step`] may go on with the log.
    ///
    /// **When somebody is taken out of the chapters, drop the runs under way:** what they have counted already stays counted.
    pub fn older<S: Shelf, const N: usize>(&mut self, catalogue: &Catalogue<N>, shelf: &mut S) -> Result<bool, Stop<S::Error>> {
        if self.ended {
            return Err(Stop::Ended);
        }
        let Some(mut older) = self.older.take_if(|o| o.left > 0) else { return Ok(true) };
        let done = self.chapter(&mut older, catalogue, shelf);
        if done.is_err() {
            self.fail();
        }
        let left = older.left;
        self.older = Some(older);
        done.map(|()| left == 0)
    }

    fn chapter<S: Shelf, const N: usize>(&mut self, o: &mut Older, catalogue: &Catalogue<N>, shelf: &mut S) -> Result<(), Stop<S::Error>> {
        let now = match &mut o.now {
            Some(now) => now,
            None => {
                let mut rows = catalogue.rows().iter().filter(|r| r.tenant == self.right.tenant && (r.to, r.loud) > o.after && r.to <= o.to && r.times.needed(self.from, self.to));
                if rows.clone().count() != o.left {
                    return Err(Stop::Overtaken);
                }
                let Some(row) = rows.next() else { return Ok(()) };
                o.now.insert(Now { row: *row, partly: Partly::new(row.pages()), reading: None, noted: false, segment: (0, 0), block: 0 })
            }
        };
        if !catalogue.rows().contains(&now.row) {
            return Err(Stop::Overtaken);
        }
        if now.reading.is_none() {
            match self.go(now, o.room.bytes, o.room.block, catalogue)? {
                Go::On => return Ok(()),
                Go::Read(part) => now.reading = Some((part, now.partly.pages(part).start)),
                Go::Done => {
                    (o.after, o.left, o.now) = ((now.row.to, now.row.loud), o.left - 1, None);
                    return Ok(());
                }
            }
        }
        let Some((part, page)) = now.reading else { return Ok(()) };
        let whole = match catalogue.page(shelf, &now.row, page, o.room.bytes) {
            Ok(()) => true,
            Err(CatalogueError::Shelf(e)) => return Err(Stop::Store(e)),
            Err(CatalogueError::Room) => return Err(Stop::Memory(now.row.len)),
            Err(_) => false,
        };
        self.answer.damaged += u64::from(!whole);
        now.reading = (whole && page + 1 < now.partly.pages(part).end).then_some((part, page + 1));
        if now.reading.is_none() {
            now.partly.came(part, whole);
        }
        Ok(())
    }

    /// Go on with a chapter as far as what is there of it allows.
    fn go<E, const N: usize>(&mut self, now: &mut Now, bytes: &[u8], memory: &mut Columns, catalogue: &Catalogue<N>) -> Result<Go, Stop<E>> {
        let partly = now.partly;
        let body = match Body::open_partly(bytes.get(..now.row.len as usize).unwrap_or(&[]), &partly) {
            Ok(body) => body,
            Err(e) => return Ok(self.without(e).unwrap_or(Go::Done)),
        };
        if !now.noted {
            match body.noted() {
                Ok(()) => {
                    // when it goes later, the question ends as overtaken
                    let apart = catalogue.rows().iter().any(|r| r.loud && (r.tenant, r.to) == (now.row.tenant, now.row.to));
                    for n in body.notes() {
                        // one that cannot be read may have been anything
                        match n.unwrap_or(Note::Damaged) {
                            Note::Apart(..) if apart => {}
                            n => self.note(&n),
                        }
                    }
                }
                Err(e) => if let Some(read) = self.without(e) {
                    return Ok(read);
                }
            }
            now.noted = true;
        }
        self.block(&body, now, memory)
    }
    /// What to read, when that is all that is missing. Anything else is counted here, but a page that cannot be read was counted when it did not come.
    fn without(&mut self, e: SegmentError) -> Option<Go> {
        match e {
            SegmentError::Wanted(part) => return Some(Go::Read(part)),
            SegmentError::Lost => {}
            _ => self.answer.damaged += 1,
        }
        None
    }

    /// The columns that [`Run::event`] looks at.
    fn want(&self) -> Want {
        let and = |w: Want, f: Field| f.column(self.fit.tables).map_or(w, |c| w.with(c));
        // a column that is not read has no device in it, so nobody could be left out by it
        let named = self.fit.fields().chain((!self.right.gone.is_empty()).then_some(Field::Device));
        let tested = named.fold(Want::TIME, and);
        match &self.rows {
            Rows::Events { .. } => Want::ALL,
            Rows::Groups { how, .. } => how.by.into_iter().flatten().chain(how.sum.map(Field::Body)).chain(how.distinct).fold(tested, and),
            Rows::Pairs { then, .. } => then.fields().chain([Field::Device]).fold(tested, and).and(Want::NAME),
        }
    }

    /// Count the next block that the question needs.
    fn block<E>(&mut self, body: &Body, now: &mut Now, memory: &mut Columns) -> Result<Go, Stop<E>> {
        while let Some((segment, next)) = body.segment(now.segment) {
            match segment {
                Ok(s) if self.fit.of(s.kind) || matches!(&self.rows, Rows::Pairs { then, .. } if then.of(s.kind)) => {
                    // times that cannot be read: reading the block will tell
                    let needed = |b: &usize| s.times(*b).map_or(true, |t| t.needed(self.from, self.to));
                    let block = (now.block..s.blocks()).find(needed);
                    // its lists are only asked when its times do not rule it out
                    let fits = match (block, &self.rows) {
                        (None, _) => Ok(false),
                        (_, Rows::Pairs { then, .. }) => self.fit.segment(&s).and_then(|first| Ok(first || then.segment(&s)?)),
                        _ => self.fit.segment(&s),
                    };
                    match (block, fits) {
                        (_, Err(part)) => return Ok(Go::Read(part)),
                        (Some(b), Ok(true)) => {
                            // either half of a pair will do, so its tests wait for the whole event
                            let (fit, both) = (self.fit, matches!(self.rows, Rows::Pairs { .. }));
                            match s.pick(b, self.want(), &mut fit.among().filter(|_| !both), memory) {
                                Ok(mut events) => events.try_for_each(|n| self.event(&n))?,
                                Err(e) => if let Some(read) = self.without(e) {
                                    return Ok(read);
                                }
                            }
                            now.block = b + 1;
                            return Ok(Go::On);
                        }
                        _ => {}
                    }
                }
                Ok(_) => {}
                Err(e) => if let Some(read) = self.without(e) {
                    return Ok(read);
                }
            }
            (now.segment, now.block) = (next, 0);
        }
        Ok(Go::Done)
    }

    /// Read the next page of the log. The answer after the last one.
    pub fn step<S: Store>(&mut self, log: &Log, store: &mut S, scratch: &mut Page) -> Result<Option<Answer>, Stop<S::Error>> {
        if self.ended {
            return Err(Stop::Ended);
        }
        let done = self.advance(log, store, scratch);
        if done.is_err() {
            self.fail();
        }
        self.ended = !matches!(done, Ok(None));
        done
    }

    /// Nothing of a part is given out.
    fn fail(&mut self) {
        self.ended = true;
        if let Split::Groups(list) = &mut self.passes.split {
            list.fill(Group::default());
        }
        match &mut self.rows {
            Rows::Groups { table, values, .. } => {
                table.fill(Group::default());
                values.fill(Value::default());
            }
            Rows::Events { list, .. } => list.fill(None),
            Rows::Pairs { list, .. } => list.fill(Pair::default()),
        }
    }

    fn advance<S: Store>(&mut self, log: &Log, store: &mut S, scratch: &mut Page) -> Result<Option<Answer>, Stop<S::Error>> {
        if self.older.as_ref().is_some_and(|o| o.left > 0) {
            return Err(Stop::Older);
        }
        if self.page < self.pages {
            if self.page < log.pages().start {
                return Err(Stop::Overtaken);
            }
            match log.read(store, self.page, scratch) {
                Ok(entries) => {
                    // a save may have added to the last page since the start
                    let upto = self.answer.upto;
                    for (number, e) in entries.take_while(|(n, _)| *n < upto) {
                        self.place.pass(self.right.tenant, &e).iter().for_each(|n| self.note(n));
                        if let Entry::Event(saved) = e {
                            if saved.tenant == self.right.tenant {
                                self.first = self.first.or(e.occurred());
                            }
                            self.event(&Numbered { number, saved })?;
                        }
                    }
                }
                Err(LogError::Store(e)) => return Err(Stop::Store(e)),
                Err(_) => {
                    self.answer.damaged += 1;
                    self.place.blind();
                }
            }
            self.page += 1;
        }
        if self.page < self.pages { Ok(None) } else { self.end() }
    }

    /// The end of a pass: the next one, or the answer.
    fn end<E>(&mut self) -> Result<Option<Answer>, Stop<E>> {
        self.place.end().iter().for_each(|n| self.note(n));
        self.answer.older_gone &= self.first.is_none_or(|f| self.from < f);
        // every pass sees all events that fit. One that finds other numbers did not read the same
        if self.passes.now > 0 && self.answer != self.passes.found {
            return Err(Stop::Overtaken);
        }
        self.passes.found = self.answer;
        self.passes.now += 1;
        let last = self.passes.now >= self.passes.of;
        if let Rows::Groups { table, used, values, held, how, .. } = &mut self.rows {
            if let Split::Groups(list) = &mut self.passes.split {
                self.passes.groups += *used as u64;
                table.iter().filter(|g| g.count > 0).for_each(|g| best(list, g, how.order));
                table.fill(Group::default());
                *used = 0;
            }
            if !last {
                values.fill(Value::default());
                *held = 0;
            }
        }
        if last {
            return Ok(Some(self.finish()));
        }
        let b = self.passes.begin;
        (self.page, self.place, self.answer) = (b.page, b.place, b.answer);
        if let Some(o) = &mut self.older {
            (o.after, o.left, o.now) = ((0, false), b.left, None);
        }
        Ok(None)
    }

    fn event<E>(&mut self, n: &Numbered) -> Result<(), Stop<E>> {
        let s = &n.saved;
        if s.tenant != self.right.tenant {
            return Ok(());
        }
        let at = s.event.occurred;
        let dated = s.event.clock != Clock::Unknown;
        let first = self.fit.event(s);
        let second = matches!(&self.rows, Rows::Pairs { then, .. } if then.event(s));
        if (!first && !second) || self.right.gone.contains(&s.event.device) {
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
            Rows::Events { list, used } => newest(list, used, n),
            Rows::Groups { table, used, values, held, how, key } => {
                let k = how.by.map(|f| f.map_or(0, |f| f.of(s, self.fit.tables)));
                self.answer.events += 1;
                self.answer.own_clock += own;
                let split = matches!(self.passes.split, Split::Groups(_));
                if split && !self.passes.mine(*key, &k) {
                    return Ok(());
                }
                // the values alone are split: the first pass has counted everything else
                let counted = !split && self.passes.now > 0;
                let i = slot(table.len(), *key, &k, |i| table.get(i).is_some_and(|g| g.count == 0 || g.key == k)).ok_or(Stop::Groups)?;
                let size = table.len();
                let g = table.get_mut(i).ok_or(Stop::Groups)?;
                if g.count == 0 {
                    take(used, size).ok_or(Stop::Groups)?;
                }
                if !counted {
                    (g.first, g.last) = if g.count == 0 { (at, at) } else { (g.first.min(at), g.last.max(at)) };
                    g.key = k;
                    g.count += 1;
                    g.sum += how.sum.map_or(0, |i| Field::Body(i).of(s, &[]));
                }
                if let Some(f) = how.distinct.filter(|f| split || self.passes.mine(*key, &[i as u64, f.of(s, self.fit.tables)])) {
                    let new = Value { group: u32::try_from(i + 1).map_err(|_| Stop::Groups)?, value: f.of(s, self.fit.tables) };
                    let size = values.len();
                    let j = slot(size, *key, &[i as u64, new.value], |j| values.get(j).is_some_and(|v| v.group == 0 || *v == new)).ok_or(Stop::Groups)?;
                    let v = values.get_mut(j).ok_or(Stop::Groups)?;
                    if v.group == 0 {
                        take(held, size).ok_or(Stop::Groups)?;
                        *v = new;
                        g.distinct += 1;
                    }
                }
                return Ok(());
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

    fn note(&mut self, n: &Note) {
        let (from, to) = (self.from, self.to);
        let within = |span: &Option<(u64, u64)>| span.map(|(a, b)| a < to && from <= b);
        match n {
            Note::Loss(l, span) if self.right.sources & 1u8.checked_shl(l.source.into()).unwrap_or(0) != 0 => match within(span) {
                None => self.answer.lost_undated += l.count,
                Some(true) => self.answer.lost += l.count,
                Some(false) => {}
            },
            Note::Many(m, _) | Note::Apart(m, _) if self.right.gone.contains(&m.device) => {}
            Note::Many(m, span) | Note::Apart(m, span) => {
                let fits = self.fit.many(m) || matches!(&self.rows, Rows::Pairs { then, .. } if then.many(m));
                if fits && within(span) != Some(false) {
                    self.answer.above += m.count;
                }
            }
            Note::Restarts(n, span) if within(&Some(*span)) == Some(true) => self.answer.restarts += n,
            Note::Damaged => self.answer.damaged += 1,
            Note::Loss(..) | Note::Restarts(..) => {}
        }
    }

    fn finish(&mut self) -> Answer {
        let list = match &self.passes.split {
            Split::Groups(list) => Some(list.iter().filter(|g| g.count > 0).count()),
            Split::Values => None,
        };
        self.answer.groups = match &self.rows {
            Rows::Groups { used, .. } => self.passes.groups + *used as u64,
            _ => 0,
        };
        self.answer.rows = match &mut self.rows {
            Rows::Groups { table, used, how, .. } => {
                let order = how.order;
                table.sort_unstable_by(|a, b| order.rank(a, b));
                list.unwrap_or(*used)
            }
            Rows::Events { list, used } => {
                list.sort_unstable_by_key(|n| core::cmp::Reverse(n.map(|n| n.number)));
                *used
            }
            Rows::Pairs { list, used, within, .. } => join(list.get_mut(..*used).unwrap_or(&mut []), *within),
        };
        self.answer
    }
}

/// Keep `n` if it is one of the newest that fit. Blocks of several kinds come one after another, not in the order of the log.
fn newest(list: &mut [Option<Numbered>], used: &mut usize, n: &Numbered) {
    let key = |l: &[Option<Numbered>], i: usize| l.get(i).copied().flatten().map(|n| n.number);
    if *used < list.len() {
        // up from the end
        let mut i = *used;
        *used += 1;
        while i > 0 && key(list, (i - 1) / 2) > Some(n.number) {
            list.swap(i, (i - 1) / 2);
            i = (i - 1) / 2;
        }
        list.get_mut(i).into_iter().for_each(|to| *to = Some(*n));
    } else if key(list, 0) < Some(n.number) {
        // down from the front, in place of the oldest
        let mut i = 0;
        while let Some(least) = [2 * i + 1, 2 * i + 2].into_iter().filter(|c| *c < *used).min_by_key(|c| key(list, *c)) {
            if key(list, least) > Some(n.number) {
                break;
            }
            list.swap(i, least);
            i = least;
        }
        list.get_mut(i).into_iter().for_each(|to| *to = Some(*n));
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

/// Put a group into its place in a list that is in order, when it is better than the last one there.
fn best(list: &mut [Group], g: &Group, order: Order) {
    let at = list.partition_point(|l| order.rank(l, g).is_lt());
    if let Some(rest) = list.get_mut(at..).filter(|r| !r.is_empty()) {
        rest.rotate_right(1);
        rest.first_mut().into_iter().for_each(|to| *to = *g);
    }
}

fn hash(key: [u64; 2], words: &[u64]) -> u64 {
    // SipHash 2-4 from the core library: deprecated there for hash maps of the standard library, not for being unsafe
    #[allow(deprecated)]
    let mut h = core::hash::SipHasher::new_with_keys(key[0], key[1]);
    words.iter().for_each(|w| h.write_u64(*w));
    h.finish()
}

/// The place in a table of `size` for these words: the one that has them, or the first empty one.
fn slot(size: usize, key: [u64; 2], words: &[u64], fits: impl Fn(usize) -> bool) -> Option<usize> {
    let start = usize::try_from(hash(key, words).checked_rem(size as u64)?).ok()?;
    (start..size).chain(0..start).find(|i| fits(*i))
}

/// Take an empty place, if the table is not seven eighths full.
fn take(used: &mut usize, size: usize) -> Option<()> {
    (*used < size - size / 8).then(|| *used += 1)
}
