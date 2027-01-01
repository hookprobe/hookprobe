// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A segment: up to [`MOST`] events of one tenant and one kind, packed by column and never changed.
//!
//! **What a question need not read.** The front says for each block of 1,024 events which times are in it. A column with few
//! different numbers has them in a sorted list, so whether a device or an address is in the segment at all is known exactly
//! ([`Segment::has`]) before any block is unpacked. Each column can be unpacked alone.
//!
//! **Taking one person out** is writing the segment again without their events: the lists are made anew, so nothing of them
//! stays in one.
//!
//! **What it does not hold:** losses, starts, and what was above a share. They stand in the notes of a [`crate::chapter`].
//!
//! **The layout is a lasting one** (`HSDESEG1`, 2026-12-30), with that of [`crate::pack`] in it: every later HSDE reads it, and
//! `tests/lasting.rs` holds it to that. What an A76 needs for it was measured before (KR-13).
//!
//! | Bytes | |
//! |---|---|
//! | 8, 4, 4 | name, events, bytes in all |
//! | 2, 1, 1, 4 | tenant, kind, schema, how many events have no time |
//! | 8, 8 | first and last time |
//! | 8 for each column | its list: how many, where; zero without one |
//! | 24 for each block | first and last time, events without one, zero |
//! | 4 for each block and column | where it is |
//! | | lists (4 bytes a number, rising) and packed blocks |
//!
//! **Damaged input** never panics, and an event is only given if [`Event::read`] would take it too. That the numbers are the right
//! ones is the duty of the encryption tag around a segment, as with [`crate::pack`].

use crate::intake::{Clock, Event, Kind, BODY};
use crate::log::{named, Saved};
use crate::pack::{self, Values, BLOCK};
use crate::partly::Partly;

/// The most events of one segment.
pub const MOST: usize = 65_536;
/// Columns before the device: see [`split`].
const FIXED: usize = 10;
pub const COLUMNS: usize = FIXED + 1 + BODY;
const NAME: &[u8; 8] = b"HSDESEG1";
const HEAD: usize = 40;
const LISTS: usize = HEAD + 8 * COLUMNS;
const TIMES: usize = 24;

/// Memory for one unpacked block of every column.
pub type Columns = [Values; COLUMNS];

/// A column that a question may name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    Device,
    /// One of the eight numbers of the kind.
    Body(u8),
}
impl Column {
    fn at(self) -> Option<usize> {
        match self {
            Column::Device => Some(FIXED),
            Column::Body(i) => (usize::from(i) < BODY).then_some(FIXED + 1 + usize::from(i)),
        }
    }
}

/// The columns that somebody needs. The time and what kind of clock it is from are always read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Want(u32);
impl Want {
    pub const ALL: Want = Want((1 << COLUMNS) - 1);
    /// Flags, when it came, and the distance to when it happened.
    pub const TIME: Want = Want(1 | 0b1111 << 6);
    /// The event's own number: start and sequence.
    pub const NAME: Want = Want(0b111 << 3);

    pub fn and(self, o: Want) -> Want {
        Want(self.0 | o.0)
    }
    /// A column that does not exist adds nothing.
    pub fn with(self, c: Column) -> Want {
        Want(self.0 | c.at().map_or(0, |c| 1 << c))
    }
    fn has(self, c: usize) -> bool {
        self.0 >> c & 1 == 1
    }
}

/// `low <= column <= high`, or the opposite: a test that is made on the packed column's numbers, before any event is put together.
#[derive(Clone, Copy, Debug)]
pub struct Among {
    pub column: Column,
    pub low: u32,
    pub high: u32,
    pub not: bool,
}

/// An event with its number in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Numbered {
    pub number: u64,
    pub saved: Saved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentError {
    /// No event, more than [`MOST`], or one of another tenant, kind or schema.
    Events,
    /// The room for the bytes, or the memory to sort in, is too small.
    Room,
    /// Not a segment, or it contradicts itself.
    Damaged,
    /// Made by another version of HSDE, most likely a newer one: a name, a part, a kind or a schema that this one does not know.
    Layout,
    /// This part of the chapter has to be read first. Only from what was opened with a [`Partly`].
    Wanted(u16),
    /// It lies in a part of the chapter that cannot be read. Only from what was opened with a [`Partly`].
    Lost,
}
use SegmentError::{Damaged, Events, Layout, Room};

/// The times of a block or of a whole segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    /// First and last. Without any, `first` is the larger one.
    pub first: u64,
    pub last: u64,
    /// Events without a time.
    pub undated: u32,
}
impl Times {
    pub(crate) const NONE: Times = Times { first: u64::MAX, last: 0, undated: 0 };

    pub(crate) fn join(self, o: Times) -> Times {
        Times { first: self.first.min(o.first), last: self.last.max(o.last), undated: self.undated.saturating_add(o.undated) }
    }
    /// 0 is the time of an event without one, and of no other ([`Event::sound`]).
    fn add(&mut self, occurred: u64) {
        if occurred == 0 {
            self.undated += 1;
        } else {
            (self.first, self.last) = (self.first.min(occurred), self.last.max(occurred));
        }
    }
    pub(crate) fn with(mut self, occurred: u64) -> Times {
        self.add(occurred);
        self
    }
    /// Has a question for `from..to` to read this? Events without a time always count: it has to say how many there are.
    pub fn needed(&self, from: u64, to: u64) -> bool {
        self.undated > 0 || (self.first < to && self.last >= from)
    }
}

fn halves(v: u64) -> [u32; 2] {
    [v as u32, (v >> 32) as u32]
}
fn whole(low: u32, high: u32) -> u64 {
    u64::from(low) | u64::from(high) << 32
}

/// One event as its columns. The time is kept as its distance to when the event came, which hardly changes.
fn split(n: &Numbered) -> [u32; COLUMNS] {
    let (s, e) = (&n.saved, &n.saved.event);
    let flags = u32::from(s.source) | (e.clock as u32) << 8 | u32::from(s.observed) << 10;
    let ([n0, n1], [q0, q1], [r0, r1], [o0, o1]) = (halves(n.number), halves(e.seq), halves(s.received), halves(e.occurred.wrapping_sub(s.received)));
    let [b0, b1, b2, b3, b4, b5, b6, b7] = e.body;
    [flags, n0, n1, e.start, q0, q1, r0, r1, o0, o1, e.device, b0, b1, b2, b3, b4, b5, b6, b7]
}

/// The columns back as an event. [`Segment::pick`] has looked at all the rules of [`Event::sound`].
fn join(c: [u32; COLUMNS], tenant: u16, kind: Kind, schema: u8) -> Option<Numbered> {
    let [flags, n0, n1, start, q0, q1, r0, r1, o0, o1, device, body @ ..] = c;
    let clock = [Clock::Unknown, Clock::Own, Clock::Network].into_iter().find(|c| *c as u32 == flags >> 8 & 3)?;
    let received = whole(r0, r1);
    let event = Event { kind, schema, clock, start, seq: whole(q0, q1), occurred: whole(o0, o1).wrapping_add(received), device, body };
    Some(Numbered { number: whole(n0, n1), saved: Saved { event, source: flags as u8, tenant, observed: flags >> 10 == 1, received } })
}

/// Bytes taken one after another.
struct Out<'a> {
    to: &'a mut [u8],
    used: usize,
}
impl Out<'_> {
    fn put(&mut self, at: usize, v: &[u8]) -> Result<(), SegmentError> {
        self.to.get_mut(at..at + v.len()).ok_or(Room)?.copy_from_slice(v);
        Ok(())
    }
    fn place(&self) -> Result<u32, SegmentError> {
        u32::try_from(self.used).map_err(|_| Room)
    }
}

fn rising(list: &[[u8; 4]]) -> bool {
    list.is_sorted_by(|a, b| u32::from_le_bytes(*a) < u32::from_le_bytes(*b))
}
/// The place of `v` in a sorted list of `n` numbers.
fn find(list: &[[u8; 4]], v: u32) -> Option<usize> {
    list.binary_search_by_key(&v, |x| u32::from_le_bytes(*x)).ok()
}

/// One column of a block: the numbers, or their places in the sorted list. How many.
fn load(part: &[Numbered], c: usize, list: Option<&[[u8; 4]]>, to: &mut Values) -> usize {
    for (to, n) in to.iter_mut().zip(part) {
        let v = split(n).get(c).copied().unwrap_or(0);
        *to = list.map_or(v, |l| find(l, v).unwrap_or(0) as u32);
    }
    part.len()
}

/// Bytes that are always enough for [`write`]. What it uses is far less. (A list is made where its own column will lie.)
pub const fn room(events: usize) -> usize {
    let blocks = events.div_ceil(BLOCK);
    LISTS + blocks * (TIMES + COLUMNS * (4 + pack::MAX_PACKED))
}

/// Pack `events`, in the order they were saved, into `out`; the bytes used. `sort`: memory for a number of each event.
pub fn write(events: &[Numbered], sort: &mut [u32], out: &mut [u8]) -> Result<usize, SegmentError> {
    let first = events.first().ok_or(Events)?.saved;
    let (tenant, kind, schema) = (first.tenant, first.event.kind, first.event.schema);
    if events.len() > MOST || events.iter().any(|n| (n.saved.tenant, n.saved.event.kind, n.saved.event.schema) != (tenant, kind, schema)) {
        return Err(Events);
    }
    let sort = sort.get_mut(..events.len()).ok_or(Room)?;
    let blocks = events.len().div_ceil(BLOCK);
    let places = LISTS + blocks * TIMES;
    let front = places + blocks * COLUMNS * 4;
    out.get_mut(..front).ok_or(Room)?.fill(0);
    let mut out = Out { to: out, used: front };

    let mut all = Times::NONE;
    for (b, part) in events.chunks(BLOCK).enumerate() {
        let mut t = Times::NONE;
        part.iter().for_each(|n| t.add(n.saved.event.occurred));
        part.iter().for_each(|n| all.add(n.saved.event.occurred));
        let at = LISTS + b * TIMES;
        out.put(at, &t.first.to_le_bytes())?;
        out.put(at + 8, &t.last.to_le_bytes())?;
        out.put(at + 16, &t.undated.to_le_bytes())?;
    }

    let mut values = [0; BLOCK];
    for c in 0..COLUMNS {
        let mut listed = None;
        if c >= FIXED {
            // the numbers themselves, or their places in a sorted list: what is smaller
            for (to, n) in sort.iter_mut().zip(events) {
                *to = split(n).get(c).copied().unwrap_or(0);
            }
            sort.sort_unstable();
            let (at, mut n, mut before) = (out.used, 0, None);
            for v in sort.iter().filter(|v| before.replace(**v) != Some(**v)) {
                out.put(at + 4 * n, &v.to_le_bytes())?;
                n += 1;
            }
            let list = out.to.get(at..at + 4 * n).ok_or(Room)?.as_chunks::<4>().0;
            let mut size = |list| -> usize {
                events.chunks(BLOCK).map(|p| { let n = load(p, c, list, &mut values); pack::size(values.get(..n).unwrap_or(&[])) }).sum()
            };
            if 4 * n + size(Some(list)) < size(None) {
                out.put(HEAD + 8 * c, &(n as u32).to_le_bytes())?;
                out.put(HEAD + 8 * c + 4, &out.place()?.to_le_bytes())?;
                out.used += 4 * n;
                listed = Some(at..at + 4 * n);
            }
        }
        for (b, part) in events.chunks(BLOCK).enumerate() {
            let list = listed.clone().and_then(|r| out.to.get(r)).map(|l| l.as_chunks::<4>().0);
            let n = load(part, c, list, &mut values);
            out.put(places + (b * COLUMNS + c) * 4, &out.place()?.to_le_bytes())?;
            let room = out.to.get_mut(out.used..).ok_or(Room)?;
            out.used += pack::pack(values.get(..n).ok_or(Room)?, room).map_err(|_| Room)?;
        }
    }

    let bytes = out.place()?;
    out.put(0, NAME)?;
    out.put(8, &(events.len() as u32).to_le_bytes())?;
    out.put(12, &bytes.to_le_bytes())?;
    out.put(16, &tenant.to_le_bytes())?;
    out.put(18, &[kind as u8, schema])?;
    out.put(20, &all.undated.to_le_bytes())?;
    out.put(24, &all.first.to_le_bytes())?;
    out.put(32, &all.last.to_le_bytes())?;
    Ok(out.used)
}

/// A segment as it lies in memory.
#[derive(Clone, Copy, Debug)]
pub struct Segment<'a> {
    bytes: &'a [u8],
    /// What is there of the chapter, and where this segment begins in it. `None`: all is there.
    partly: Option<(&'a Partly, usize)>,
    pub tenant: u16,
    pub kind: Kind,
    schema: u8,
    /// Events in it.
    pub events: usize,
    pub times: Times,
}

impl<'a> Segment<'a> {
    pub fn open(bytes: &'a [u8]) -> Result<Segment<'a>, SegmentError> {
        Segment::make(bytes, None)
    }
    /// One that begins at byte `at` of a chapter of which only some parts are there. **Only its front is read here.** A list is looked at when
    /// somebody needs it, and a column that nobody needs may be damaged or missing without a word. [`Segment::has`] then trusts that a list is sorted: it looks at a few of its numbers only.
    pub fn open_partly(bytes: &'a [u8], partly: &'a Partly, at: usize) -> Result<Segment<'a>, SegmentError> {
        Segment::make(bytes, Some((partly, at)))
    }
    fn make(bytes: &'a [u8], partly: Option<(&'a Partly, usize)>) -> Result<Segment<'a>, SegmentError> {
        let s = Segment { bytes, partly, tenant: 0, kind: Kind::Flow, schema: 0, events: 0, times: Times::NONE };
        let head: &[u8; HEAD] = s.get(0, HEAD)?.first_chunk().ok_or(Damaged)?;
        if named(head, NAME) == Some(false) {
            return Err(Layout);
        }
        let (events, used) = (s.u32(8)? as usize, s.u32(12)? as usize);
        let [t0, t1, kind, schema] = s.u32(16)?.to_le_bytes();
        if !head.starts_with(NAME) || !(1..=MOST).contains(&events) {
            return Err(Damaged);
        }
        let kind = Kind::ALL.into_iter().find(|k| *k as u8 == kind && schema == 1).ok_or(Layout)?;
        let times = Times { first: s.u64(24)?, last: s.u64(32)?, undated: s.u32(20)? };
        let s = Segment { bytes: bytes.get(..used).ok_or(Damaged)?, partly, tenant: u16::from_le_bytes([t0, t1]), kind, schema, events, times };
        // the front is read once here, so that a question can rely on it
        let mut all = Times::NONE;
        for b in 0..s.blocks() {
            let t = s.times(b)?;
            all = all.join(t);
            if t.undated as usize > s.len(b) || (t.first > t.last) != (t.undated as usize == s.len(b)) {
                return Err(Damaged);
            }
        }
        for c in 0..COLUMNS {
            let listed = s.place(c)?.is_some();
            if listed && (c < FIXED || partly.is_none() && !s.list(c)?.is_some_and(rising)) {
                return Err(Damaged);
            }
        }
        if all == times { Ok(s) } else { Err(Damaged) }
    }

    fn part<const L: usize>(&self, at: usize) -> Result<[u8; L], SegmentError> {
        self.get(at, L)?.first_chunk().copied().ok_or(Damaged)
    }
    /// So many bytes from `at`. **Every byte of a segment is read through here.**
    fn get(&self, at: usize, len: usize) -> Result<&'a [u8], SegmentError> {
        let bytes = at.checked_add(len).and_then(|to| self.bytes.get(at..to)).ok_or(Damaged)?;
        if let Some((partly, base)) = self.partly {
            partly.look(base + at..base + at + len)?;
        }
        Ok(bytes)
    }
    fn u32(&self, at: usize) -> Result<u32, SegmentError> {
        self.part(at).map(u32::from_le_bytes)
    }
    fn u64(&self, at: usize) -> Result<u64, SegmentError> {
        self.part(at).map(u64::from_le_bytes)
    }

    /// The segment as it lies in memory.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// How many blocks. All hold [`BLOCK`] events but the last.
    pub fn blocks(&self) -> usize {
        self.events.div_ceil(BLOCK)
    }
    fn len(&self, block: usize) -> usize {
        self.events.saturating_sub(block * BLOCK).min(BLOCK)
    }
    /// The times in one block.
    pub fn times(&self, block: usize) -> Result<Times, SegmentError> {
        if block >= self.blocks() {
            return Err(Damaged);
        }
        let at = LISTS + block * TIMES;
        Ok(Times { first: self.u64(at)?, last: self.u64(at + 8)?, undated: self.u32(at + 16)? })
    }

    /// Where the list of a column lies, if it has one, and how many numbers it has.
    fn place(&self, c: usize) -> Result<Option<(usize, usize)>, SegmentError> {
        let (n, at) = (self.u32(HEAD + 8 * c)? as usize, self.u32(HEAD + 8 * c + 4)? as usize);
        if n == 0 {
            return Ok(None);
        }
        let end = n.checked_mul(4).and_then(|l| l.checked_add(at)).ok_or(Damaged)?;
        if end <= self.bytes.len() { Ok(Some((at, n))) } else { Err(Damaged) }
    }
    /// The sorted list of a column, if it has one.
    fn list(&self, c: usize) -> Result<Option<&'a [[u8; 4]]>, SegmentError> {
        let Some((at, n)) = self.place(c)? else { return Ok(None) };
        let list = self.get(at, 4 * n)?.as_chunks().0;
        // what lies there whole was looked at when it was opened
        if self.partly.is_none() || rising(list) { Ok(Some(list)) } else { Err(Damaged) }
    }

    /// Is a number from `low` to `high` in the column anywhere in the segment? `None`: the column has no list, only reading it
    /// tells.
    pub fn has(&self, column: Column, low: u32, high: u32) -> Result<Option<bool>, SegmentError> {
        let Some((at, n)) = self.place(column.at().ok_or(Damaged)?)? else { return Ok(None) };
        // number by number, so that of a long list only the pages on the way are read
        let (mut from, mut to) = (0, n);
        while from < to {
            let half = from + (to - from) / 2;
            if self.u32(at + 4 * half)? < low { from = half + 1 } else { to = half }
        }
        Ok(Some(from < n && self.u32(at + 4 * from)? <= high))
    }

    /// Unpack one column of a block; how many numbers. After an error `out` holds nothing of use.
    pub fn column(&self, block: usize, column: Column, out: &mut Values) -> Result<usize, SegmentError> {
        self.unpack(block, column.at().ok_or(Damaged)?, out)
    }

    fn unpack(&self, block: usize, c: usize, out: &mut Values) -> Result<usize, SegmentError> {
        if block >= self.blocks() {
            return Err(Damaged);
        }
        let at = self.u32(LISTS + self.blocks() * TIMES + (block * COLUMNS + c) * 4)? as usize;
        let long = pack::need(&self.part(at)?);
        let (n, _) = pack::unpack(self.get(at, long)?, out).map_err(|_| Damaged)?;
        if n != self.len(block) {
            return Err(Damaged);
        }
        if let Some(l) = self.list(c)? {
            for v in out.iter_mut().take(n) {
                *v = u32::from_le_bytes(*l.get(*v as usize).ok_or(Damaged)?);
            }
        }
        Ok(n)
    }

    /// The events of one block, in the order they were saved. A block with a single event that is none is damaged as a whole.
    pub fn read<'m>(&self, block: usize, memory: &'m mut Columns) -> Result<impl Iterator<Item = Numbered> + use<'m>, SegmentError> {
        self.pick(block, Want::ALL, &mut core::iter::empty(), memory)
    }

    /// As [`Segment::read`], but only events that pass every test, and only the columns that are wanted: **the other parts of an event
    /// mean nothing.** When no event passes, only the tested columns were looked at. A column that is not read may be damaged
    /// without a word.
    pub fn pick<'m>(&self, block: usize, want: Want, tests: &mut dyn Iterator<Item = Among>, memory: &'m mut Columns) -> Result<impl Iterator<Item = Numbered> + use<'m>, SegmentError> {
        let (n, mut read, mut keep) = (self.len(block), 0, [true; BLOCK]);
        for t in tests {
            let c = t.column.at().ok_or(Damaged)?;
            let values = memory.get_mut(c).ok_or(Damaged)?;
            if !Want(read).has(c) {
                self.unpack(block, c, values)?;
                read |= 1 << c;
            }
            for (k, v) in keep.iter_mut().zip(values.iter()) {
                *k &= (t.low <= *v && *v <= t.high) != t.not;
            }
        }
        let any = n > 0 && keep.iter().take(n).any(|k| *k);
        for (c, to) in memory.iter_mut().enumerate().filter(|(c, _)| any && !Want(read).has(*c)) {
            if want.and(Want::TIME).has(c) {
                self.unpack(block, c, to)?;
            } else {
                // not 0, which no event has as its number
                to.fill(1);
            }
        }
        let (memory, tenant, kind, schema) = (&*memory, self.tenant, self.kind, self.schema);
        let event = move |i: usize| join(memory.each_ref().map(|c| c.get(i).copied().unwrap_or(0)), tenant, kind, schema);
        if any {
            // every event is one, also those that are not given out; and the front is what questions skip by, so it has to be true
            let mut found = Times::NONE;
            let [flags, _, _, _, q0, q1, r0, r1, o0, o1, ..] = memory;
            for (((((((f, q0), q1), r0), r1), o0), o1), _) in flags.iter().zip(q0).zip(q1).zip(r0).zip(r1).zip(o0).zip(o1).zip(0..n) {
                let occurred = whole(*o0, *o1).wrapping_add(whole(*r0, *r1));
                let clock = f >> 8 & 3;
                if f >> 11 != 0 || clock == 3 || (clock == 0) != (occurred == 0) || *q0 | *q1 == 0 {
                    return Err(Damaged);
                }
                found.add(occurred);
            }
            if found != self.times(block)? {
                return Err(Damaged);
            }
        } else if block >= self.blocks() {
            return Err(Damaged);
        }
        Ok((0..if any { n } else { 0 }).filter(move |i| keep.get(*i).is_some_and(|k| *k)).filter_map(event))
    }
}
