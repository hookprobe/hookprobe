// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The way in: every event is checked once, waits in fixed memory, and leaves it only when it is saved.
//!
//! **Every number is accounted for.** A source numbers its events 1, 2, 3 for each start of the device. Each number up to the
//! highest one seen is exactly one of: kept, never arrived, refused, or without room. What was not kept is a [`Loss`], which
//! is saved with the events, so that an answer can say how many events are missing in its time. An event that comes twice is
//! kept once. **Not noticed:** events lost after the last one that arrived before a restart; no later number shows them.
//!
//! **A flood of one kind takes room from no other.** Each kind has a lane of its own, `N` events long. A full lane refuses the
//! new event and never drops one that waits.
//!
//! **Tenant and class come from the [`Writer`],** which the kernel fills in, never from the event. A writer that only infers
//! cannot bring a detection (ADR 0089, Amendment A6).
//!
//! **Saving:** [`Intake::due`] says when, [`Intake::cut`] fixes a batch, [`Intake::saved`] lets go of it. After a failed save the
//! next `cut` gives the same batch again. A save that failed and is on the disk all the same must be found by the numbers.
//!
//! The 64 bytes of a record are a proposal for the queue between the kernel and HSDE. **Nothing stores them.**

/// A record in the queue.
pub const RECORD: usize = 64;
/// Numbers an event can carry; what they mean depends on kind and schema.
pub const BODY: usize = 8;
/// The most sources.
pub const SOURCES: usize = 8;
/// Ordinary events wait at most so long, and at most so many of them.
pub const WAIT_MS: u64 = 60_000;
pub const WAIT_EVENTS: usize = 4096;
/// The first urgent event is due at once. While more follow, there is one save in this time, so a flood does not wear out the disk.
pub const URGENT_MS: u64 = 1_000;

const KINDS: usize = Kind::ALL.len();
const WHYS: usize = 3;

/// What an event is. The numbers are a proposal, as the record is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Detection = 1,
    Action = 2,
    SignIn = 3,
    Flow = 4,
    Name = 5,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::Detection, Kind::Action, Kind::SignIn, Kind::Flow, Kind::Name];

    /// Saved at once.
    pub const fn urgent(self) -> bool {
        matches!(self, Kind::Detection | Kind::Action | Kind::SignIn)
    }
    const fn bit(self) -> u8 {
        1 << (self as u8 - 1)
    }
}

/// How far the time of an event is to be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Clock {
    /// Nobody knows when. The time is 0 and stays 0.
    Unknown = 0,
    /// The device's own clock, not compared with another.
    Own = 1,
    /// Set by the network.
    Network = 2,
}

/// Who brings an event: filled in by the kernel for each queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Writer {
    /// Below [`SOURCES`].
    pub source: u8,
    pub tenant: u16,
    /// It saw what it reports. Otherwise it concluded it.
    pub observed: bool,
    kinds: u8,
}

impl Writer {
    pub fn new(source: u8, tenant: u16, observed: bool, kinds: &[Kind]) -> Writer {
        Writer { source, tenant, observed, kinds: kinds.iter().fold(0, |all, k| all | k.bit()) }
    }
    fn may(&self, k: Kind) -> bool {
        self.kinds & k.bit() != 0 && (self.observed || k != Kind::Detection)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: Kind,
    pub schema: u8,
    pub clock: Clock,
    /// The device's start number and the source's number in it.
    pub start: u32,
    pub seq: u64,
    /// Milliseconds since 1970, or 0.
    pub occurred: u64,
    pub device: u32,
    pub body: [u32; BODY],
}

/// An event as it waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept {
    pub event: Event,
    pub writer: Writer,
    /// Milliseconds since the device started. Never goes back.
    pub received: u64,
    ticket: u64,
}

/// Why an event was not kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Why {
    /// Its number was left out: lost before it came here.
    Missing = 0,
    /// Not a valid event, or not this writer's to bring.
    Refused = 1,
    /// Its lane was full.
    NoRoom = 2,
}

/// Events of one source that were not kept, for one reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Loss {
    pub source: u8,
    pub why: Why,
    pub count: u64,
    /// The first and the last of them, as start and number. Others between them may have been kept.
    pub first: (u32, u64),
    pub last: (u32, u64),
    /// When it was noticed, first and last.
    pub from: u64,
    pub to: u64,
}

/// What became of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    Kept,
    /// This number, or a later one, was here already. Nothing is counted as lost.
    Again,
    Lost(Why),
    /// The writer's source is not one, or the record has no number. This is a fault of the caller, and is in [`Intake::strays`].
    Stray,
}

/// The names of a batch: give it back to [`Intake::saved`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    upto: u64,
    pub events: usize,
}

fn le<const L: usize>(r: &[u8; RECORD], at: usize) -> [u8; L] {
    r.get(at..).and_then(|x| x.first_chunk()).copied().unwrap_or([0; L])
}

/// The start and the number of a record. Both exist in every one, also in one that is refused.
fn number(r: &[u8; RECORD]) -> (u32, u64) {
    (u32::from_le_bytes(le(r, 4)), u64::from_le_bytes(le(r, 8)))
}

impl Event {
    /// | Bytes | |
    /// |---|---|
    /// | 0, 1, 2, 3 | kind, schema (1), clock, zero |
    /// | 4..8, 8..16 | start, number |
    /// | 16..24, 24..28, 28..32 | occurred, device, zero |
    /// | 32..64 | eight numbers |
    pub fn read(r: &[u8; RECORD]) -> Option<Event> {
        let [kind, schema, clock, zero] = le(r, 0);
        let kind = Kind::ALL.into_iter().find(|k| *k as u8 == kind)?;
        let clock = [Clock::Unknown, Clock::Own, Clock::Network].into_iter().find(|c| *c as u8 == clock)?;
        let (start, seq) = number(r);
        let occurred = u64::from_le_bytes(le(r, 16));
        if schema != 1 || zero != 0 || le(r, 28) != [0; 4] || seq == 0 || (clock == Clock::Unknown) != (occurred == 0) {
            return None;
        }
        let mut body = [0; BODY];
        for (i, b) in body.iter_mut().enumerate() {
            *b = u32::from_le_bytes(le(r, 32 + 4 * i));
        }
        Some(Event { kind, schema, clock, start, seq, occurred, device: u32::from_le_bytes(le(r, 24)), body })
    }

    pub fn write(&self) -> [u8; RECORD] {
        let mut r = [0; RECORD];
        let head = [self.kind as u8, self.schema, self.clock as u8, 0];
        let parts = head.into_iter().chain(self.start.to_le_bytes()).chain(self.seq.to_le_bytes()).chain(self.occurred.to_le_bytes());
        let parts = parts.chain(self.device.to_le_bytes()).chain([0; 4]).chain(self.body.into_iter().flat_map(u32::to_le_bytes));
        for (to, from) in r.iter_mut().zip(parts) {
            *to = from;
        }
        r
    }
}

struct Lane<const N: usize> {
    at: [Option<Kept>; N],
    head: usize,
    len: usize,
}

impl<const N: usize> Lane<N> {
    const NEW: Self = Lane { at: [None; N], head: 0, len: 0 };

    fn get(&self, i: usize) -> Option<&Kept> {
        if i < self.len { self.at.get((self.head + i) % N)?.as_ref() } else { None }
    }
    fn push(&mut self, k: Kept) -> bool {
        if self.len >= N {
            return false;
        }
        let Some(to) = self.at.get_mut((self.head + self.len) % N) else { return false };
        *to = Some(k);
        self.len += 1;
        true
    }
    fn drop_upto(&mut self, ticket: u64) {
        while self.get(0).is_some_and(|k| k.ticket <= ticket) {
            self.head = (self.head + 1) % N;
            self.len -= 1;
        }
    }
}

type Losses = [[Option<Loss>; WHYS]; SOURCES];

/// All of the way in. `N` is the length of each kind's lane. It is large (about 440 bytes for each `N`), so it belongs in a
/// `static` and not on a stack.
pub struct Intake<const N: usize> {
    lanes: [Lane<N>; KINDS],
    /// Start and highest number of each source.
    seen: [Option<(u32, u64)>; SOURCES],
    /// Since the last cut, and those of the cut that is not saved yet.
    losses: Losses,
    cut_losses: Losses,
    cut: Option<Cut>,
    /// When a save was begun last.
    tried: u64,
    ticket: u64,
    now: u64,
    urgent_saved: Option<u64>,
    strays: u64,
}

impl<const N: usize> Default for Intake<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Intake<N> {
    pub const fn new() -> Self {
        const { assert!(N > 0) };
        Intake {
            lanes: [const { Lane::NEW }; KINDS],
            seen: [None; SOURCES],
            losses: [[None; WHYS]; SOURCES],
            cut_losses: [[None; WHYS]; SOURCES],
            cut: None,
            tried: 0,
            ticket: 0,
            now: 0,
            urgent_saved: None,
            strays: 0,
        }
    }

    /// Records that belong to no source or have no number.
    pub fn strays(&self) -> u64 {
        self.strays
    }

    /// Events that wait, those of an unsaved cut included.
    pub fn waiting(&self) -> usize {
        self.lanes.iter().map(|l| l.len).sum()
    }

    fn lose(&mut self, w: &Writer, why: Why, count: u64, first: (u32, u64), last: (u32, u64)) {
        let now = self.now;
        let Some(slot) = self.losses.get_mut(usize::from(w.source)).and_then(|s| s.get_mut(why as usize)) else { return };
        match slot {
            Some(l) => (l.count, l.last, l.to) = (l.count.saturating_add(count), last, now),
            None => *slot = Some(Loss { source: w.source, why, count, first, last, from: now, to: now }),
        }
    }

    /// Take one record. `now` is the time since the device started, in milliseconds; a step back is taken as no step.
    pub fn take(&mut self, w: &Writer, record: &[u8; RECORD], now: u64) -> Taken {
        self.now = self.now.max(now);
        let (start, seq) = number(record);
        let Some(seen) = self.seen.get_mut(usize::from(w.source)).filter(|_| seq != 0) else {
            self.strays = self.strays.saturating_add(1);
            return Taken::Stray;
        };
        let highest = match *seen {
            Some((s, n)) if s == start => n,
            Some((s, _)) if s > start => return Taken::Again,
            _ => 0,
        };
        if seq <= highest {
            return Taken::Again;
        }
        *seen = Some((start, seq));
        let left_out = seq - highest - 1;
        if left_out > 0 {
            self.lose(w, Why::Missing, left_out, (start, highest + 1), (start, seq - 1));
        }
        let why = match Event::read(record).filter(|e| w.may(e.kind)) {
            None => Why::Refused,
            Some(event) => {
                let kept = Kept { event, writer: *w, received: self.now, ticket: self.ticket + 1 };
                if self.lanes.get_mut(event.kind as usize - 1).is_some_and(|l| l.push(kept)) {
                    self.ticket += 1;
                    return Taken::Kept;
                }
                Why::NoRoom
            }
        };
        self.lose(w, why, 1, (start, seq), (start, seq));
        Taken::Lost(why)
    }

    /// Is it time to save? A loss alone waits like an ordinary event, a lane that is half full does not wait, and a save that
    /// failed is tried again after [`URGENT_MS`].
    pub fn due(&self, now: u64) -> bool {
        let now = self.now.max(now);
        if self.cut.is_some() {
            return now.saturating_sub(self.tried) >= URGENT_MS;
        }
        let urgent = Kind::ALL.iter().zip(&self.lanes).any(|(k, l)| k.urgent() && l.len > 0);
        if urgent && self.urgent_saved.is_none_or(|t| now.saturating_sub(t) >= URGENT_MS) {
            return true;
        }
        let oldest = self.lanes.iter().filter_map(|l| l.get(0)).map(|k| k.received);
        let oldest = oldest.chain(self.losses.iter().flatten().flatten().map(|l| l.from)).min();
        oldest.is_some_and(|t| now.saturating_sub(t) >= WAIT_MS)
            || self.waiting() >= WAIT_EVENTS
            || self.lanes.iter().any(|l| l.len * 2 >= N)
    }

    /// Fix what waits now as one batch. While a batch is not saved, this gives the same one again.
    pub fn cut(&mut self, now: u64) -> Cut {
        self.now = self.now.max(now);
        self.tried = self.now;
        if let Some(c) = self.cut {
            return c;
        }
        self.cut_losses = core::mem::replace(&mut self.losses, [[None; WHYS]; SOURCES]);
        let c = Cut { upto: self.ticket, events: self.waiting() };
        self.cut = Some(c);
        c
    }

    /// The events of the open cut, in the order they came.
    pub fn events(&self) -> impl Iterator<Item = &Kept> {
        let (upto, mut at) = (self.cut.map_or(0, |c| c.upto), [0usize; KINDS]);
        core::iter::from_fn(move || {
            let next = self.lanes.iter().zip(at.iter_mut()).filter_map(|(l, i)| Some((l.get(*i)?, i))).min_by_key(|(k, _)| k.ticket);
            let (k, i) = next.filter(|(k, _)| k.ticket <= upto)?;
            *i += 1;
            Some(k)
        })
    }

    /// The losses of the open cut.
    pub fn losses(&self) -> impl Iterator<Item = &Loss> {
        self.cut_losses.iter().flatten().flatten()
    }

    /// The batch is on the disk. `false`, and nothing changes, when it is not the open one.
    pub fn saved(&mut self, c: Cut, now: u64) -> bool {
        if self.cut != Some(c) {
            return false;
        }
        self.now = self.now.max(now);
        if self.events().any(|k| k.event.kind.urgent()) {
            self.urgent_saved = Some(self.now);
        }
        for l in &mut self.lanes {
            l.drop_upto(c.upto);
        }
        self.cut_losses = [[None; WHYS]; SOURCES];
        self.cut = None;
        true
    }
}
