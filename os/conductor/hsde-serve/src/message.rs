// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What goes between a program that asks and the service: a proposal (`docs/design/hsde-architecture-2026-12-29.md`, section 6b). **Nothing stores it.**
//!
//! - **Who asks is not in it.** The tenant, the person and the role come from whoever carries the message, never from the message.
//! - **Each message has one form.** Numbers are little-endian; what is not used is zero; anything else is refused. What a question means is not judged here:
//!   the door and the query do that, so that a refusal is recorded.
//! - **A long answer goes over in pieces.** [`Kept`] holds it for the one who asked, for [`HOLD`]. **Somebody can be erased between two pieces:** then the rest is not
//!   given out any more, and the program asks anew.
//! - **A reason says no more than the one who asks needs.** What failed on the disk is for the owner ([`crate::Health`]).

use crate::{Question, Refused, Reply, Rows, What};
use hsde_query::{Answer, BY, Count, Field, Group, Order, Pair, Point, Side, Stop, TESTS, Table, Test, Which};
use hsde_store::intake::{Event, Kind, RECORD};
use hsde_store::log::Saved;
use hsde_store::segment::Numbered;
use hsde_trust::{Caller, No};

/// The first byte of each message.
pub const VERSION: u8 = 1;
/// The most tables in one question.
pub const TABLES: usize = 4;
/// So long an answer waits for its next piece, in milliseconds.
pub const HOLD: u64 = 60_000;
/// A piece without rows, and one row of each sort.
pub const HEAD: usize = 136;
pub const GROUP: usize = 64;
pub const EVENT: usize = 88;
pub const PAIR: usize = 48;
/// The smallest place that a piece always fits into.
pub const LEAST: usize = HEAD + EVENT;

const KINDS: usize = Kind::ALL.len();

/// Writes from the front; once something does not fit, all is refused.
struct Out<'o> {
    to: &'o mut [u8],
    at: usize,
    full: bool,
}
impl<'o> Out<'o> {
    fn new(to: &'o mut [u8]) -> Self {
        Out { to, at: 0, full: false }
    }
    fn put<const L: usize>(&mut self, b: [u8; L]) -> &mut Self {
        match self.to.get_mut(self.at..).and_then(|t| t.first_chunk_mut()) {
            Some(t) => (*t, self.at) = (b, self.at + L),
            _ => self.full = true,
        }
        self
    }
    fn n(&mut self, n: u64) -> &mut Self {
        self.put(n.to_le_bytes())
    }
    fn end(&self) -> Option<usize> {
        (!self.full).then_some(self.at)
    }
}

/// Reads from the front.
struct In<'b>(&'b [u8]);
impl In<'_> {
    fn get<const L: usize>(&mut self) -> Option<[u8; L]> {
        let (b, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*b)
    }
    fn n(&mut self) -> Option<u64> {
        self.get().map(u64::from_le_bytes)
    }
    fn n4(&mut self) -> Option<u32> {
        self.get().map(u32::from_le_bytes)
    }
    fn zero<const L: usize>(&mut self) -> Option<()> {
        (self.get::<L>()? == [0; L]).then_some(())
    }
}

/// Its number, which one, and the length of a step. 0 stands for none.
fn field(f: Option<Field>) -> (u8, u8, u64) {
    match f {
        None => (0, 0, 0),
        Some(Field::Kind) => (1, 0, 0),
        Some(Field::Device) => (2, 0, 0),
        Some(Field::Observed) => (3, 0, 0),
        Some(Field::Body(i)) => (4, i, 0),
        Some(Field::Step(ms)) => (5, 0, ms),
        Some(Field::Joined(i)) => (6, i, 0),
    }
}
fn unfield(number: u8, which: u8, step: u64) -> Option<Option<Field>> {
    let f = match number {
        0 => None,
        1 => Some(Field::Kind),
        2 => Some(Field::Device),
        3 => Some(Field::Observed),
        4 => Some(Field::Body(which)),
        5 => Some(Field::Step(step)),
        6 => Some(Field::Joined(which)),
        _ => return None,
    };
    (field(f) == (number, which, step)).then_some(f)
}
const ORDERS: [Order; 5] = [Order::Count, Order::Sum, Order::Distinct, Order::Last, Order::Key];

fn bits(kinds: &[Kind]) -> u8 {
    kinds.iter().fold(0, |all, k| all | 1 << (*k as u8 - 1))
}

/// The kinds and tests of one half, as they came.
#[derive(Clone, Copy)]
struct Half {
    kinds: [Kind; KINDS],
    of: usize,
    tests: [Test; TESTS],
    used: usize,
}
impl Half {
    fn new(bits: u8, used: u8) -> Option<Half> {
        let mut h = Half { kinds: Kind::ALL, of: 0, tests: [Test { field: Field::Kind, low: 0, high: 0, not: false }; TESTS], used: used.into() };
        for (to, k) in h.kinds.iter_mut().zip(Kind::ALL.into_iter().filter(|k| bits >> (*k as u8 - 1) & 1 == 1)) {
            *to = k;
            h.of += 1;
        }
        (bits >> KINDS == 0 && h.used <= TESTS).then_some(h)
    }
    fn read(&mut self, b: &mut In) -> Option<()> {
        for t in self.tests.iter_mut().take(self.used) {
            let [number, which, not @ 0..=1] = b.get()? else { return None };
            b.zero::<5>()?;
            *t = Test { field: unfield(number, which, 0)??, low: b.n()?, high: b.n()?, not: not == 1 };
        }
        Some(())
    }
    fn side(&self) -> Side<'_> {
        Side { kinds: self.kinds.get(..self.of).unwrap_or(&[]), tests: self.tests.get(..self.used).unwrap_or(&[]) }
    }
}

/// A question as it came, with its parts in order.
pub struct Held<'r> {
    what: Form,
    first: Half,
    which: Half,
    from: u64,
    to: u64,
    tables: [Table<'r>; TABLES],
    used: usize,
}
enum Form {
    Count(Count),
    List,
    Pairs(u64),
}
impl Held<'_> {
    pub fn question(&self) -> Question<'_> {
        let (Side { kinds, tests }, first) = (self.which.side(), self.first.side());
        let what = match self.what {
            Form::Count(c) => What::Count(c),
            Form::List => What::List,
            Form::Pairs(within) => What::Pairs { first, within },
        };
        Question { what, which: Which { from: self.from, to: self.to, kinds, tests }, tables: self.tables.get(..self.used).unwrap_or(&[]) }
    }
}

/// What a program sends. There is one at a time and no heap, so its size does not matter. `id`: its own number for the question; the answer carries it.
#[allow(clippy::large_enum_variant)]
pub enum Request<'r> {
    Ask { id: u64, question: Held<'r> },
    /// The piece of the answer that begins with this row.
    More { id: u64, first: u64 },
}

/// The bytes of a question; how many. `None`: no room, more than [`TESTS`] tests in a half or [`TABLES`] tables, or a test of a [`Field::Step`], which no question can have.
///
/// | Bytes | |
/// |---|---|
/// | 0, 1, 2..8 | version, 1, zero |
/// | 8..16 | the program's number |
/// | 16..24 | form, kinds, tests, kinds and tests of the first half, tables, order, number to add up and 1 |
/// | 24..48 | from, to, within |
/// | 48..112 | four fields of 16: number, which, six zeros, step; the last is the one whose values are counted |
/// | then | tests of the first half and of the other, 24 each: field, which, not, five zeros, low, high |
/// | then | each table: field, which, two zeros, rows, and 8 for each row |
pub fn ask(id: u64, q: &Question, out: &mut [u8]) -> Option<usize> {
    let (form, within, how, first) = match q.what {
        What::Count(c) => (1, 0, Some(c), Side { kinds: &[], tests: &[] }),
        What::List => (2, 0, None, Side { kinds: &[], tests: &[] }),
        What::Pairs { first, within } => (3, within, None, first),
    };
    let few = |n: usize, most: usize| u8::try_from(n).ok().filter(|_| n <= most);
    let sum = match how.and_then(|h| h.sum) {
        Some(i) => i.checked_add(1)?,
        None => 0,
    };
    let mut o = Out::new(out);
    o.put([VERSION, 1, 0, 0, 0, 0, 0, 0]).n(id);
    o.put([form, bits(q.which.kinds), few(q.which.tests.len(), TESTS)?, bits(first.kinds), few(first.tests.len(), TESTS)?, few(q.tables.len(), TABLES)?]);
    o.put([how.map_or(0, |h| h.order as u8), sum]).n(q.which.from).n(q.which.to).n(within);
    let [a, b, c] = how.map_or([None; BY], |h| h.by);
    for f in [a, b, c, how.and_then(|h| h.distinct)] {
        let (number, which, step) = field(f);
        o.put([number, which, 0, 0, 0, 0, 0, 0]).n(step);
    }
    for t in first.tests.iter().chain(q.which.tests) {
        let (number, which, 0) = field(Some(t.field)) else { return None };
        o.put([number, which, t.not.into(), 0, 0, 0, 0, 0]).n(t.low).n(t.high);
    }
    for t in q.tables {
        let (number, which, 0) = field(Some(t.field)) else { return None };
        o.put([number, which, 0, 0]).put(u32::try_from(t.rows.len()).ok()?.to_le_bytes());
        for (number, label) in t.rows {
            o.put(number.to_le_bytes()).put(label.to_le_bytes());
        }
    }
    o.end()
}

/// The bytes that ask for the piece from this row on: version, 2, zero; the number; the row.
pub fn more(id: u64, first: u64) -> [u8; 24] {
    let mut b = [0; 24];
    Out::new(&mut b).put([VERSION, 2, 0, 0, 0, 0, 0, 0]).n(id).n(first);
    b
}

/// What came. `rows`: memory for the rows of all tables of a question. `None`: it is no message, or its tables do not fit.
pub fn read<'r>(bytes: &[u8], mut rows: &'r mut [(u32, u32)]) -> Option<Request<'r>> {
    let mut b = In(bytes);
    let [VERSION, what] = b.get()? else { return None };
    b.zero::<6>()?;
    let id = b.n()?;
    if what == 2 {
        let first = b.n()?;
        return b.0.is_empty().then_some(Request::More { id, first });
    }
    if what != 1 {
        return None;
    }
    let [form, kinds, tests, kinds1, tests1, used, order, sum] = b.get()?;
    let (from, to, within) = (b.n()?, b.n()?, b.n()?);
    let mut by = [None; BY + 1];
    for f in &mut by {
        let [number, which] = b.get()?;
        b.zero::<6>()?;
        *f = unfield(number, which, b.n()?)?;
    }
    let [x, y, z, distinct] = by;
    let count = form == 1;
    // what only another form has must be empty
    if (!count && (order, sum, by) != (0, 0, [None; BY + 1])) || (form != 3 && (within, kinds1, tests1) != (0, 0, 0)) {
        return None;
    }
    let what = match form {
        1 => Form::Count(Count { by: [x, y, z], sum: sum.checked_sub(1), distinct, order: *ORDERS.get(usize::from(order))? }),
        2 => Form::List,
        3 => Form::Pairs(within),
        _ => return None,
    };
    let (mut first, mut which) = (Half::new(kinds1, tests1)?, Half::new(kinds, tests)?);
    first.read(&mut b)?;
    which.read(&mut b)?;
    let mut tables = [Table { field: Field::Device, rows: &[] }; TABLES];
    let used = usize::from(used);
    for t in tables.get_mut(..used)? {
        let [number, which] = b.get()?;
        b.zero::<2>()?;
        let n = usize::try_from(b.n4()?).ok()?;
        let (mine, rest) = core::mem::take(&mut rows).split_at_mut_checked(n)?;
        for r in &mut *mine {
            *r = (b.n4()?, b.n4()?);
        }
        (*t, rows) = (Table { field: unfield(number, which, 0)??, rows: mine }, rest);
    }
    b.0.is_empty().then_some(Request::Ask { id, question: Held { what, first, which, from, to, tables, used } })
}

/// Why there is no answer, as the one who asks is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Why {
    /// The question makes no sense.
    Question = 1,
    /// This role, or this tenant, may not see that.
    Right = 2,
    /// Too many questions in this minute.
    Often = 3,
    /// Nothing is wrong with the question. Ask again in a moment.
    Later = 4,
    /// It would read so many pages, more than allowed. Ask for a shorter time.
    Pages = 5,
    /// More groups, different values or pairs than there is memory for. Ask for a shorter time or larger steps.
    Groups = 6,
    /// The store could not read what it needs. The owner sees more.
    Broken = 7,
    /// The rest of this answer is not there any more: too late, another question came, or the store changed. Ask the question anew.
    Gone = 8,
}
const WHYS: [Why; 8] = [Why::Question, Why::Right, Why::Often, Why::Later, Why::Pages, Why::Groups, Why::Broken, Why::Gone];

impl Why {
    /// With a number for [`Why::Pages`]. `None`: nobody waits for it.
    pub fn of<E>(r: &Refused<E>) -> Option<(Why, u64)> {
        Some(match r {
            Refused::No(No::Question) | Refused::Stop(Stop::Question) => (Why::Question, 0),
            Refused::No(No::Role) | Refused::Stop(Stop::Right) => (Why::Right, 0),
            Refused::No(No::Often) => (Why::Often, 0),
            Refused::No(No::Unrecorded) | Refused::Busy | Refused::Erased | Refused::Down | Refused::Stop(Stop::Overtaken) => (Why::Later, 0),
            Refused::Stop(Stop::Pages(n)) => (Why::Pages, *n),
            Refused::Stop(Stop::Groups) => (Why::Groups, 0),
            Refused::Stop(Stop::Memory(_) | Stop::Older | Stop::Ended | Stop::Store(_)) => (Why::Broken, 0),
            Refused::Left => return None,
        })
    }
}

/// The bytes of a refusal: version, 0, reason, zero; the program's number; the number that belongs to the reason.
pub fn refuse(id: u64, why: Why, number: u64) -> [u8; 24] {
    let mut b = [0; 24];
    let number = if why == Why::Pages { number } else { 0 };
    Out::new(&mut b).put([VERSION, 0, why as u8, 0, 0, 0, 0, 0]).n(id).n(number);
    b
}

/// An answer that is given out piece by piece. The service has one question at a time, and so one of these; the next question ends it.
pub struct Kept<'m> {
    reply: Reply<'m>,
    who: Caller,
    id: u64,
    since: u64,
}
impl<'m> Kept<'m> {
    /// `who` asked it; `up`: when, in milliseconds since the start.
    pub fn new(reply: Reply<'m>, who: Caller, id: u64, up: u64) -> Kept<'m> {
        Kept { reply, who, id, since: up }
    }
    /// The rows from `first` on, as many as fit; how many bytes. `mark`: that of the people now ([`crate::Erased::mark`]). [`Why::Gone`] also for another person, and
    /// for the same with another role. `out` must have room for [`LEAST`], or it is [`Why::Broken`].
    ///
    /// | Bytes | |
    /// |---|---|
    /// | 0, 1, 2, 3, 4..8 | version, sort of rows (1 to 3), older events are gone, zero, rows in this piece |
    /// | 8..32 | the program's number, its first row, all rows |
    /// | 32..44, 44..48 | passes, how often it began again, restarts, zero |
    /// | 48..136 | events, own clock, undated, nameless, lost, lost undated, above, damaged, up to, groups, zero |
    pub fn piece(&self, who: &Caller, id: u64, first: u64, mark: u64, up: u64, out: &mut [u8]) -> Result<usize, Why> {
        if *who != self.who || id != self.id || mark != self.reply.mark || up.saturating_sub(self.since) >= HOLD {
            return Err(Why::Gone);
        }
        let (sort, all, size) = match self.reply.rows {
            Rows::Groups(r) => (1, r.len(), GROUP),
            Rows::Events(r) => (2, r.len(), EVENT),
            Rows::Pairs(r) => (3, r.len(), PAIR),
        };
        let from = usize::try_from(first).ok().filter(|f| *f <= all).ok_or(Why::Question)?;
        let room = out.len().checked_sub(HEAD).ok_or(Why::Broken)? / size;
        let n = (all - from).min(room).min(u32::MAX as usize);
        if n == 0 && from < all {
            return Err(Why::Broken);
        }
        let a = &self.reply.answer;
        let mut o = Out::new(out);
        o.put([VERSION, sort, a.older_gone.into(), 0]).put((n as u32).to_le_bytes()).n(id).n(first).n(all as u64);
        o.put(self.reply.passes.to_le_bytes()).put(self.reply.again.to_le_bytes()).put(a.restarts.to_le_bytes()).put([0; 4]);
        for x in [a.events, a.own_clock, a.undated, a.nameless, a.lost, a.lost_undated, a.above, a.damaged, a.upto, a.groups, 0] {
            o.n(x);
        }
        match self.reply.rows {
            Rows::Groups(r) => r.iter().skip(from).take(n).for_each(|g| {
                g.key.into_iter().chain([g.count, g.sum, g.distinct, g.first, g.last]).for_each(|x| {
                    o.n(x);
                })
            }),
            Rows::Events(r) => {
                for e in r.iter().skip(from).take(n) {
                    let Numbered { number, saved: s } = e.ok_or(Why::Broken)?;
                    o.put(s.event.write()).n(number).n(s.received).put([s.source, s.observed.into()]).put(s.tenant.to_le_bytes()).put([0; 4]);
                }
            }
            Rows::Pairs(r) => {
                for p in r.iter().skip(from).take(n) {
                    let (Some(a), Some(b)) = (p.first, p.then) else { return Err(Why::Broken) };
                    o.put(p.device.to_le_bytes()).put([a.source, b.source, 0, 0]).put(a.start.to_le_bytes()).put(b.start.to_le_bytes());
                    o.n(a.at).n(a.seq).n(b.at).n(b.seq);
                }
            }
        }
        o.end().ok_or(Why::Broken)
    }
}

/// One row of an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OneRow {
    Group(Group),
    Event(Numbered),
    Pair(Pair),
}

/// What comes back to the program.
#[derive(Clone, Copy, Debug)]
pub enum Response<'b> {
    Refused { id: u64, why: Why, number: u64 },
    Piece(Piece<'b>),
}
#[derive(Clone, Copy, Debug)]
pub struct Piece<'b> {
    pub id: u64,
    /// The number of its first row; the next piece begins at [`Piece::next`].
    pub first: u64,
    /// The same in every piece of an answer. `rows` counts those of all pieces.
    pub answer: Answer,
    pub passes: u32,
    pub again: u32,
    sort: u8,
    bytes: &'b [u8],
}

fn row(sort: u8, b: &mut In) -> Option<OneRow> {
    Some(match sort {
        1 => {
            let key = [b.n()?, b.n()?, b.n()?];
            OneRow::Group(Group { key, count: b.n()?, sum: b.n()?, distinct: b.n()?, first: b.n()?, last: b.n()? })
        }
        2 => {
            let event = Event::read(&b.get::<RECORD>()?)?;
            let (number, received) = (b.n()?, b.n()?);
            let [source, observed @ 0..=1] = b.get()? else { return None };
            let tenant = u16::from_le_bytes(b.get()?);
            b.zero::<4>()?;
            OneRow::Event(Numbered { number, saved: Saved { event, source, tenant, observed: observed == 1, received } })
        }
        3 => {
            let device = b.n4()?;
            let [one, two, 0, 0] = b.get()? else { return None };
            let (start1, start2) = (b.n4()?, b.n4()?);
            let first = Some(Point { at: b.n()?, seq: b.n()?, source: one, start: start1 });
            OneRow::Pair(Pair { device, first, then: Some(Point { at: b.n()?, seq: b.n()?, source: two, start: start2 }) })
        }
        _ => return None,
    })
}

impl<'b> Piece<'b> {
    pub fn rows(&self) -> impl Iterator<Item = OneRow> + 'b {
        let (sort, mut b) = (self.sort, In(self.bytes));
        core::iter::from_fn(move || row(sort, &mut b))
    }
    /// Where the next piece begins; `None` after the last.
    pub fn next(&self) -> Option<u64> {
        let next = self.first + self.rows().count() as u64;
        (next < self.answer.rows as u64).then_some(next)
    }
}

/// Read what came back. Every row has been looked at, so [`Piece::rows`] leaves none out. `None`: it is no such message.
pub fn response(bytes: &[u8]) -> Option<Response<'_>> {
    let mut b = In(bytes);
    let [VERSION, sort, x, 0] = b.get()? else { return None };
    let n = b.n4()?;
    let id = b.n()?;
    if sort == 0 {
        let (why, number) = (*WHYS.iter().find(|w| **w as u8 == x)?, b.n()?);
        return (n == 0 && b.0.is_empty() && (number == 0 || why == Why::Pages)).then_some(Response::Refused { id, why, number });
    }
    let (first, all) = (b.n()?, b.n()?);
    let (passes, again, restarts) = (b.n4()?, b.n4()?, b.n4()?);
    b.zero::<4>()?;
    let mut a = Answer { rows: usize::try_from(all).ok()?, restarts, older_gone: x == 1, ..Answer::default() };
    for to in [&mut a.events, &mut a.own_clock, &mut a.undated, &mut a.nameless, &mut a.lost, &mut a.lost_undated, &mut a.above, &mut a.damaged, &mut a.upto, &mut a.groups] {
        *to = b.n()?;
    }
    b.zero::<8>()?;
    let bytes = b.0;
    for _ in 0..n {
        row(sort, &mut b)?;
    }
    // no piece is empty before the end, or the program would ask for ever
    let whole = first.checked_add(n.into()).is_some_and(|end| end <= all && (n > 0 || end == all));
    (x <= 1 && sort <= 3 && b.0.is_empty() && whole).then_some(Response::Piece(Piece { id, first, answer: a, passes, again, sort, bytes }))
}
