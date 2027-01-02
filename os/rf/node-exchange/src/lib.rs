// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What two enrolled nodes tell each other about what their receivers measured.
//!
//! Backlog item M-1 asks that "a peer's record enters as declared-by-peer; replays
//! rejected; partition recovery". This is the part of it with no kernel, channel or key
//! in it. [`Outbox`] is the sending side, one for each peer; [`Peers`] the receiving
//! side. [`node::Node`] is one node's whole side, with the clocks and the comparison.
//! [`kept`] is what a node keeps across a restart, and [`life`] is the two together: a
//! node that sends only what its store lets it.
//!
//! - **Aggregates only.** A [`Summary`] is a band's occupancy, a band's noise floor or
//!   one occupied span over one window. It has no field for an address, an identifier, a
//!   position or a message, and no single burst is one.
//! - **Declared, never observed.** What is taken comes out as a [`Declared`], which names
//!   the peer. Nothing outside this crate can make one.
//! - **A node speaks for itself.** A record that names another origin than the peer whose
//!   channel it came through is refused, so nothing is passed on for a third node.
//! - **In order, once.** Records are numbered within an epoch, which is one life of the
//!   sending side. The receiving side takes the next number only.
//! - **What is lost is counted.** Each frame says the lowest number its sender still
//!   holds. What lies between the number expected and that one can never arrive.
//!
//! The caller has opened the datagram on the peer's authenticated channel; "authentic" is
//! its word. A record here opens no alert and leads to no action.
//!
//! # Layout
//!
//! Version 0, a proposal; little-endian. A record, [`RECORD_LEN`] bytes: version (1),
//! kind (1), receiver (2), origin (4), epoch (4), window in microseconds (4), number (8),
//! lowest number held (8), start (8), its uncertainty in microseconds (4), centre in kHz
//! (4), width in kHz (4), value (2, signed), measurement uncertainty (2), unit (1: 1 dBm,
//! 2 dB below full scale), time source (1: 0 none, 1 real-time clock, 2 SNTP, 3 PTP, 4 GNSS), two
//! fields of the kind (2, 2), flags (1), reserved (1), start on the sender's steady clock (8),
//! how far off that may be (4). An acknowledgement, [`ACK_LEN`]
//! bytes: version (1), `0xA1` (1), reserved (2), origin of the records (4), epoch (4),
//! reserved (4), the next number expected (8).
#![no_std]
#![forbid(unsafe_code)]

pub mod clocks;
pub mod held;
pub mod kept;
pub mod life;
pub mod node;
pub mod station;
pub mod together;

use sensor_ingest::{Observation, TimeSource, Unit};

pub const VERSION: u8 = 0;
pub const RECORD_LEN: usize = 76;
pub const ACK_LEN: usize = 24;
/// Records on their way at once, not yet acknowledged.
pub const IN_FLIGHT: u64 = 8;

const ACK_KIND: u8 = 0xA1;
const NOT_MEASURED: u16 = u16::MAX;
/// One record's worth of a peer's allowance, in records times microseconds a second.
const TOKEN: u64 = 1_000_000;

// ---------------------------------------------------------------------------------
// What is exchanged
// ---------------------------------------------------------------------------------

/// What a [`Summary`] says beyond its common fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail {
    /// Kind 1. The value is the band's mean level over the window; beside it the peak and
    /// the share of the window the band was occupied, per mille.
    Occupancy { peak_cdb: i16, occupancy_pm: u16 },
    /// Kind 2. The value is the band's noise floor; beside it the share of the window it
    /// was measured in, per mille, from 1.
    Floor { covered_pm: u16 },
    /// Kind 3. The value is the mean level of one occupied span; beside it how far that is
    /// above the floor, the share of the window it was on air if that was measured, and
    /// whether it touches the edge of what the receiver watches.
    Span { above_floor_cdb: u16, on_air_pm: Option<u16>, clipped: bool },
}

/// One aggregate, as the node that measured it states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// Which of the node's own receivers. A number with no meaning at another node.
    pub receiver: u16,
    /// The window's start in the node's estimate of common time, microseconds, and how far
    /// off that may be.
    pub start_us: u64,
    pub uncertainty_us: u32,
    /// Where the node's clock was set from. With [`TimeSource::None`] the node has no common
    /// time, and both fields above are zero.
    pub source: TimeSource,
    /// The window's start on the node's own steady clock, which runs from one start of the
    /// node to the next and is never set, and how far off that may be: what [`clocks`]
    /// places on another node's.
    pub steady_us: u64,
    pub steady_within_us: u32,
    pub window_us: u32,
    pub centre_khz: u32,
    pub width_khz: u32,
    /// Hundredths of a dB, and the uncertainty of the measurement.
    pub value_cdb: i16,
    pub uncertainty_cdb: u16,
    pub unit: Unit,
    pub detail: Detail,
}

/// When a window began: a [`Summary`]'s first five fields of time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct When {
    pub start_us: u64,
    pub uncertainty_us: u32,
    pub source: TimeSource,
    pub steady_us: u64,
    pub steady_within_us: u32,
}

/// The field of a [`Summary`] that cannot be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// A kind this version does not know.
    Kind,
    /// No common time and yet one stated, or a window that ends after the end of a counter.
    Time,
    Window,
    Band,
    Unit,
    /// A share above the whole, or a floor measured in none of the window.
    Share,
    /// A flag, or a byte that must be zero.
    Reserved,
}

/// Why an observation is not one two nodes exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotExchanged {
    /// A single burst, or a list of them.
    NotAnAggregate,
    /// A broadcast message: it carries what its sender claimed about itself.
    Identifying,
    Field(Field),
}

impl Summary {
    /// The aggregate in an observation of one of this node's own receivers. When a span came
    /// on air and how regularly is left behind.
    pub fn of(receiver: u16, seen: &Observation<'_>, when: When) -> Result<Summary, NotExchanged> {
        use sensor_ingest::Detail as Seen;
        let detail = match seen.detail {
            Seen::Aggregate { peak_cdb, occupancy_pm } => Detail::Occupancy { peak_cdb, occupancy_pm },
            Seen::Floor { covered_pm } => Detail::Floor { covered_pm },
            Seen::Span { above_floor_cdb, on_air_pm, clipped, .. } => Detail::Span { above_floor_cdb, on_air_pm, clipped },
            Seen::Burst { .. } | Seen::Bursts(_) => return Err(NotExchanged::NotAnAggregate),
            Seen::Message { .. } => return Err(NotExchanged::Identifying),
        };
        let summary = Summary {
            receiver,
            start_us: when.start_us,
            uncertainty_us: when.uncertainty_us,
            source: when.source,
            steady_us: when.steady_us,
            steady_within_us: when.steady_within_us,
            window_us: seen.window_us,
            centre_khz: seen.centre_khz,
            width_khz: seen.width_khz,
            value_cdb: seen.value_cdb,
            uncertainty_cdb: seen.uncertainty_cdb,
            unit: seen.unit,
            detail,
        };
        summary.check().map_err(NotExchanged::Field)?;
        Ok(summary)
    }

    /// Whether every field is one that can be. Both sides ask.
    pub fn check(&self) -> Result<(), Field> {
        if self.window_us == 0 {
            return Err(Field::Window);
        }
        let ends = |start_us: u64| start_us.checked_add(self.window_us as u64).is_some();
        // a node's own clock means nothing to another node, and a date somebody typed in is
        // good to minutes: neither lines two nodes' windows up, so the summary has no source
        if matches!(self.source, TimeSource::Node | TimeSource::Owner) {
            return Err(Field::Time);
        }
        if self.source == TimeSource::None && (self.start_us, self.uncertainty_us) != (0, 0) || !ends(self.start_us) || !ends(self.steady_us) {
            return Err(Field::Time);
        }
        if self.centre_khz == 0 || self.width_khz == 0 {
            return Err(Field::Band);
        }
        let share = match self.detail {
            Detail::Occupancy { occupancy_pm, .. } => occupancy_pm <= 1_000,
            Detail::Floor { covered_pm } => (1..=1_000).contains(&covered_pm),
            Detail::Span { on_air_pm, .. } => on_air_pm.is_none_or(|pm| pm <= 1_000),
        };
        if share { Ok(()) } else { Err(Field::Share) }
    }
}

// ---------------------------------------------------------------------------------
// Bytes
// ---------------------------------------------------------------------------------

/// What a record says of itself before what was measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub origin: u32,
    pub epoch: u32,
    pub number: u64,
    /// The lowest number the sender still holds. Not above `number`.
    pub oldest: u64,
}

/// The receiving side's word that it is done with every number below `next`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    /// Whose records.
    pub origin: u32,
    pub epoch: u32,
    pub next: u64,
}

fn put<const L: usize>(out: &mut [u8], at: usize, bytes: [u8; L]) {
    out[at..at + L].copy_from_slice(&bytes);
}

fn get<const L: usize>(bytes: &[u8], at: usize) -> [u8; L] {
    let mut out = [0; L];
    out.copy_from_slice(&bytes[at..at + L]);
    out
}

/// A record as bytes.
pub fn encode(head: &Head, s: &Summary) -> [u8; RECORD_LEN] {
    let mut out = [0; RECORD_LEN];
    let (kind, a, b, flags) = match s.detail {
        Detail::Occupancy { peak_cdb, occupancy_pm } => (1, peak_cdb as u16, occupancy_pm, 0),
        Detail::Floor { covered_pm } => (2, covered_pm, 0, 0),
        Detail::Span { above_floor_cdb, on_air_pm, clipped } => (3, above_floor_cdb, on_air_pm.unwrap_or(NOT_MEASURED), clipped as u8),
    };
    out[0] = VERSION;
    out[1] = kind;
    put(&mut out, 2, s.receiver.to_le_bytes());
    put(&mut out, 4, head.origin.to_le_bytes());
    put(&mut out, 8, head.epoch.to_le_bytes());
    put(&mut out, 12, s.window_us.to_le_bytes());
    put(&mut out, 16, head.number.to_le_bytes());
    put(&mut out, 24, head.oldest.to_le_bytes());
    put(&mut out, 32, s.start_us.to_le_bytes());
    put(&mut out, 40, s.uncertainty_us.to_le_bytes());
    put(&mut out, 44, s.centre_khz.to_le_bytes());
    put(&mut out, 48, s.width_khz.to_le_bytes());
    put(&mut out, 52, s.value_cdb.to_le_bytes());
    put(&mut out, 54, s.uncertainty_cdb.to_le_bytes());
    out[56] = match s.unit {
        Unit::CentiDbm => 1,
        Unit::CentiDbfs => 2,
    };
    out[57] = match s.source {
        TimeSource::None => 0,
        TimeSource::Rtc => 1,
        TimeSource::Sntp => 2,
        TimeSource::Ptp => 3,
        TimeSource::Gnss => 4,
        // [`Summary::check`] refuses them, and so does the reader
        TimeSource::Owner => 5,
        TimeSource::Node => 6,
    };
    put(&mut out, 58, a.to_le_bytes());
    put(&mut out, 60, b.to_le_bytes());
    out[62] = flags;
    put(&mut out, 64, s.steady_us.to_le_bytes());
    put(&mut out, 72, s.steady_within_us.to_le_bytes());
    out
}

/// The head of a record. `None` when the length or the version is another, or the numbers
/// cannot be: then not even its place in the order is known.
pub fn head(bytes: &[u8]) -> Option<Head> {
    if bytes.len() != RECORD_LEN || bytes[0] != VERSION {
        return None;
    }
    let head = Head {
        origin: u32::from_le_bytes(get(bytes, 4)),
        epoch: u32::from_le_bytes(get(bytes, 8)),
        number: u64::from_le_bytes(get(bytes, 16)),
        oldest: u64::from_le_bytes(get(bytes, 24)),
    };
    (head.oldest <= head.number && head.number < u64::MAX).then_some(head)
}

/// What a record says was measured. For bytes [`head`] takes; others are refused.
pub fn body(bytes: &[u8]) -> Result<Summary, Field> {
    if bytes.len() != RECORD_LEN {
        return Err(Field::Reserved);
    }
    let (a, b, flags) = (u16::from_le_bytes(get(bytes, 58)), u16::from_le_bytes(get(bytes, 60)), bytes[62]);
    let (detail, spare) = match bytes[1] {
        1 => (Detail::Occupancy { peak_cdb: a as i16, occupancy_pm: b }, flags == 0),
        2 => (Detail::Floor { covered_pm: a }, b == 0 && flags == 0),
        3 => (Detail::Span { above_floor_cdb: a, on_air_pm: (b != NOT_MEASURED).then_some(b), clipped: flags == 1 }, flags <= 1),
        _ => return Err(Field::Kind),
    };
    if !spare || bytes[63] != 0 {
        return Err(Field::Reserved);
    }
    let summary = Summary {
        receiver: u16::from_le_bytes(get(bytes, 2)),
        start_us: u64::from_le_bytes(get(bytes, 32)),
        uncertainty_us: u32::from_le_bytes(get(bytes, 40)),
        source: match bytes[57] {
            0 => TimeSource::None,
            1 => TimeSource::Rtc,
            2 => TimeSource::Sntp,
            3 => TimeSource::Ptp,
            4 => TimeSource::Gnss,
            _ => return Err(Field::Time),
        },
        steady_us: u64::from_le_bytes(get(bytes, 64)),
        steady_within_us: u32::from_le_bytes(get(bytes, 72)),
        window_us: u32::from_le_bytes(get(bytes, 12)),
        centre_khz: u32::from_le_bytes(get(bytes, 44)),
        width_khz: u32::from_le_bytes(get(bytes, 48)),
        value_cdb: i16::from_le_bytes(get(bytes, 52)),
        uncertainty_cdb: u16::from_le_bytes(get(bytes, 54)),
        unit: match bytes[56] {
            1 => Unit::CentiDbm,
            2 => Unit::CentiDbfs,
            _ => return Err(Field::Unit),
        },
        detail,
    };
    summary.check()?;
    Ok(summary)
}

impl Ack {
    pub fn encode(&self) -> [u8; ACK_LEN] {
        let mut out = [0; ACK_LEN];
        out[0] = VERSION;
        out[1] = ACK_KIND;
        put(&mut out, 4, self.origin.to_le_bytes());
        put(&mut out, 8, self.epoch.to_le_bytes());
        put(&mut out, 16, self.next.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Ack> {
        let ack = Ack { origin: u32::from_le_bytes(*bytes.get(4..8)?.as_array()?), epoch: u32::from_le_bytes(*bytes.get(8..12)?.as_array()?), next: u64::from_le_bytes(*bytes.get(16..24)?.as_array()?) };
        // one form for one acknowledgement: version, kind, length and the reserved bytes
        (ack.encode() == bytes).then_some(ack)
    }
}

// ---------------------------------------------------------------------------------
// The sending side
// ---------------------------------------------------------------------------------

/// How long to wait for an acknowledgement: at first, and at most. The wait doubles each
/// time it runs out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waits {
    pub first_us: u64,
    pub most_us: u64,
}

/// What became of an acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// The peer is done with this many more numbers.
    Advanced(u64),
    /// Nothing new: a repeated or a late one.
    Nothing,
    /// Another node's records, or another epoch's.
    NotOurs,
    /// It names a number that was never sent. The peer knows a longer life of this epoch:
    /// the epoch was used twice.
    NeverSent,
}

/// Counts of the sending side. They never go down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sent {
    /// Frames, repeated ones included.
    pub frames: u64,
    /// Waits that ran out.
    pub waits_out: u64,
    /// Records overwritten before the peer acknowledged them. One may have arrived all the
    /// same; the exact count of what did not is the peer's ([`Received::missing`]).
    pub overwritten: u64,
}

/// Records for one peer, the last `N` of them, kept until the peer has them.
///
/// With the link down it goes on taking records, the newest over the oldest, and sends
/// one frame each time the wait runs out. When the peer answers, the rest follows in order.
#[derive(Debug, Clone)]
pub struct Outbox<const N: usize> {
    origin: u32,
    epoch: u32,
    waits: Waits,
    held: [Option<Summary>; N],
    /// The lowest number held, the next to be given, and the next to go out.
    oldest: u64,
    next: u64,
    cursor: u64,
    /// One past the highest number ever sent, and the highest the peer acknowledged.
    reached: u64,
    acked: u64,
    wait_us: u64,
    due_us: Option<u64>,
    /// A wait ran out and nothing was heard since: one frame a wait.
    probing: bool,
    stats: Sent,
}

impl<const N: usize> Outbox<N> {
    /// `origin` is this node's key reference. `epoch` must be higher than any this node
    /// has used towards the peer: a number kept across restarts, by the caller. `None`
    /// without room for a record, without a first wait, or with a longer first wait than
    /// the longest.
    pub fn new(origin: u32, epoch: u32, waits: Waits) -> Option<Self> {
        if N == 0 || waits.first_us == 0 || waits.first_us > waits.most_us {
            return None;
        }
        Some(Outbox { origin, epoch, waits, held: [None; N], oldest: 0, next: 0, cursor: 0, reached: 0, acked: 0, wait_us: waits.first_us, due_us: None, probing: false, stats: Sent::default() })
    }

    /// Keeps a record for the peer and gives its number. When there is no room, the oldest
    /// goes.
    pub fn push(&mut self, summary: Summary) -> Result<u64, Field> {
        summary.check()?;
        if self.next - self.oldest == N as u64 {
            self.oldest += 1;
            self.cursor = self.cursor.max(self.oldest);
            self.stats.overwritten += 1;
        }
        let number = self.next;
        self.held[(number % N as u64) as usize] = Some(summary);
        self.next += 1;
        Ok(number)
    }

    /// The next frame to send at `now_us` on this node's own clock, if one is due. Ask
    /// until there is none.
    pub fn poll(&mut self, now_us: u64) -> Option<[u8; RECORD_LEN]> {
        if self.due_us.is_some_and(|due| now_us >= due) {
            self.due_us = None;
            self.cursor = self.oldest;
            self.probing = true;
            self.wait_us = self.wait_us.saturating_mul(2).min(self.waits.most_us);
            self.stats.waits_out += 1;
        }
        if self.probing && self.due_us.is_some() {
            return None;
        }
        if self.cursor == self.next || self.cursor - self.oldest >= IN_FLIGHT {
            return None;
        }
        let summary = self.held[(self.cursor % N as u64) as usize]?;
        let head = Head { origin: self.origin, epoch: self.epoch, number: self.cursor, oldest: self.oldest };
        self.cursor += 1;
        self.reached = self.reached.max(self.cursor);
        self.due_us = self.due_us.or(Some(now_us.saturating_add(self.wait_us)));
        self.stats.frames += 1;
        Some(encode(&head, &summary))
    }

    /// An acknowledgement that came over the peer's channel. Only one that names a number
    /// that was sent, and more than any before it, moves anything.
    pub fn on_ack(&mut self, ack: &Ack, now_us: u64) -> Heard {
        if ack.origin != self.origin || ack.epoch != self.epoch {
            return Heard::NotOurs;
        }
        if ack.next > self.reached {
            return Heard::NeverSent;
        }
        if ack.next <= self.acked {
            return Heard::Nothing;
        }
        let more = ack.next - self.acked;
        self.acked = ack.next;
        self.oldest = self.oldest.max(ack.next);
        self.cursor = self.cursor.max(self.oldest);
        self.probing = false;
        self.wait_us = self.waits.first_us;
        self.due_us = (self.cursor > self.oldest).then_some(now_us.saturating_add(self.wait_us));
        Heard::Advanced(more)
    }

    /// Records held, acknowledged ones not.
    pub fn waiting(&self) -> u64 {
        self.next - self.oldest
    }

    /// When [`Outbox::poll`] has to be asked again although nothing else happens.
    pub fn due_us(&self) -> Option<u64> {
        self.due_us
    }

    pub fn stats(&self) -> Sent {
        self.stats
    }
}

// ---------------------------------------------------------------------------------
// The receiving side
// ---------------------------------------------------------------------------------

/// What a peer may do. There is no default: nothing has been measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Records a peer may send each second, over time, and at once after a quiet spell.
    pub rate_per_s: u16,
    pub burst: u16,
    /// A record whose stated common time may be further off than this is set aside. One that
    /// states none is not.
    pub max_uncertainty_us: u32,
}

/// Where the receiving side stands with a peer. Kept across a restart by the caller, with
/// the records it stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub epoch: u32,
    pub next: u64,
    /// What the next record taken from the peer has still to say.
    pub owed: Owed,
}

/// What is known of a peer's records and not yet said by one that was taken: it goes into
/// the next [`Declared`], and until then it is part of where this node stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Owed {
    /// Numbers that can never arrive.
    pub missing: u64,
    /// The peer began another epoch, and no record of it was taken yet.
    pub restarted: bool,
}

/// This node's own estimate of common time, and how far off it may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Common {
    pub now_us: u64,
    pub uncertainty_us: u32,
}

/// Why a record with a place in the order was not taken. Its place is used up, so that it
/// does not hold up those behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aside {
    Field(Field),
    /// Its time may be further off than the limit.
    Uncertain,
    /// Its window ends in the future, whatever the two bounds.
    Future,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotEnrolled,
    OverRate,
    /// Another length or version, or numbers that cannot be.
    Unreadable,
    /// It names another node than the one whose channel it came through.
    WrongOrigin { named: u32 },
    /// From a life of the peer before the one now known.
    OldEpoch { epoch: u32 },
    /// Its number was dealt with.
    Repeated,
    /// A number before it is still to come.
    Early { expected: u64 },
    SetAside(Aside),
}

/// An aggregate as the peer declared it. It is the peer's word: never `Observed` here, no
/// evidence of anything at this node, and no ground for an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Declared {
    pub peer: u32,
    pub epoch: u32,
    pub number: u64,
    /// This node's own running number for what it took, over all peers.
    pub receipt: u64,
    /// When it came in, on this node's own clock.
    pub received_us: u64,
    /// Numbers of the peer's that can never arrive, since the last record taken from it.
    pub missing_before: u64,
    /// The first record since this node began to know the peer. How many went missing
    /// before it is not known, and not counted.
    pub first: bool,
    /// The first record of another epoch than the one known: what the peer still held of
    /// the epoch before is lost, and how much that was is not known.
    pub restarted: bool,
    /// Whether the time was held against this node's own estimate of common time. Without
    /// one of its own, or where the record states none, it cannot be.
    pub time_checked: bool,
    pub summary: Summary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Taken(Declared),
    Refused(Refusal),
}

/// A verdict, and what to send back. Keep the record first, and only then send it: the
/// peer lets go of what is acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub verdict: Verdict,
    pub ack: Option<Ack>,
}

/// Counts for one peer since it was enrolled. They never go down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Received {
    pub taken: u64,
    pub set_aside: u64,
    /// Numbers that can never arrive.
    pub missing: u64,
    pub repeated: u64,
    pub early: u64,
    pub over_rate: u64,
    pub unreadable: u64,
    pub wrong_origin: u64,
    pub old_epoch: u64,
    pub restarts: u64,
}

#[derive(Debug, Clone, Copy)]
struct Peer {
    key_ref: u32,
    at: Option<Position>,
    /// Missing, a first contact and a change of epoch, since the last record taken.
    gap: u64,
    first: bool,
    restarted: bool,
    tokens: u64,
    filled_us: u64,
    stats: Received,
}

/// The table of up to `N` enrolled peers. Fixed size; nothing a peer sends makes it grow.
#[derive(Debug, Clone)]
pub struct Peers<const N: usize> {
    limits: Limits,
    peers: [Option<Peer>; N],
    receipt: u64,
}

impl<const N: usize> Peers<N> {
    /// `None` when a peer could never send anything.
    pub fn new(limits: Limits) -> Option<Self> {
        (limits.rate_per_s != 0 && limits.burst != 0).then_some(Peers { limits, peers: [None; N], receipt: 0 })
    }

    /// Puts a peer in `slot`, replacing what was there. `at` is where this node stood with
    /// it, if that was kept. Enrolment is the caller's decision. `false` without that slot.
    ///
    /// Without `at`, no record and no answer sent before may still come in on either side,
    /// or what this node had and forgot could be counted as missing. A channel that was
    /// set up anew sees to that.
    pub fn enroll(&mut self, slot: usize, key_ref: u32, at: Option<Position>, now_us: u64) -> bool {
        let tokens = self.limits.burst as u64 * TOKEN;
        self.peers.get_mut(slot).is_some_and(|p| {
            let owed = at.map(|at| at.owed).unwrap_or_default();
            *p = Some(Peer { key_ref, at, gap: owed.missing, first: false, restarted: owed.restarted, tokens, filled_us: now_us, stats: Received::default() });
            true
        })
    }

    pub fn withdraw(&mut self, slot: usize) {
        if let Some(p) = self.peers.get_mut(slot) {
            *p = None;
        }
    }

    /// What to keep across a restart.
    pub fn position(&self, slot: usize) -> Option<Position> {
        let p = self.peers.get(slot)?.as_ref()?;
        Some(Position { owed: Owed { missing: p.gap, restarted: p.restarted }, ..p.at? })
    }

    pub fn stats(&self, slot: usize) -> Option<Received> {
        Some(self.peers.get(slot)?.as_ref()?.stats)
    }

    /// One datagram the channel of the peer in `slot` opened, at `now_us` on this node's
    /// own clock. `common` is this node's estimate of common time, if it has one.
    ///
    /// In order: the slot is enrolled; the peer is within its rate, which every datagram
    /// spends from; the head can be read; it names this peer; its epoch is not an earlier
    /// one; its number is the next. Then what it says is read, and it is taken or set
    /// aside. A datagram over the rate is not answered: the peer keeps the record and sends
    /// it again.
    pub fn on_record(&mut self, slot: usize, bytes: &[u8], now_us: u64, common: Option<Common>) -> Answer {
        let limits = self.limits;
        let refused = |why, ack| Answer { verdict: Verdict::Refused(why), ack };
        let Some(p) = self.peers.get_mut(slot).and_then(Option::as_mut) else {
            return refused(Refusal::NotEnrolled, None);
        };
        let more = now_us.saturating_sub(p.filled_us).saturating_mul(limits.rate_per_s as u64);
        p.filled_us = p.filled_us.max(now_us);
        p.tokens = p.tokens.saturating_add(more).min(limits.burst as u64 * TOKEN);
        if p.tokens < TOKEN {
            p.stats.over_rate += 1;
            return refused(Refusal::OverRate, None);
        }
        p.tokens -= TOKEN;

        let Some(head) = head(bytes) else {
            p.stats.unreadable += 1;
            return refused(Refusal::Unreadable, None);
        };
        if head.origin != p.key_ref {
            p.stats.wrong_origin += 1;
            return refused(Refusal::WrongOrigin { named: head.origin }, None);
        }
        let mut next = match p.at {
            Some(at) if head.epoch < at.epoch => {
                p.stats.old_epoch += 1;
                return refused(Refusal::OldEpoch { epoch: head.epoch }, None);
            }
            Some(at) if head.epoch == at.epoch => at.next,
            // Another life of the peer: it numbers from zero.
            Some(_) => {
                p.stats.restarts += 1;
                p.restarted = true;
                0
            }
            // Nothing is known of what came before, so nothing of it is called missing. Only
            // a record in its turn fixes the place: what the peer lets go of until then may
            // be what this node had and forgot.
            None if head.number > head.oldest => {
                p.stats.early += 1;
                let ack = Ack { origin: head.origin, epoch: head.epoch, next: head.oldest };
                return refused(Refusal::Early { expected: head.oldest }, Some(ack));
            }
            None => {
                p.first = true;
                head.oldest
            }
        };
        if head.oldest > next {
            let lost = head.oldest - next;
            p.gap = p.gap.saturating_add(lost);
            p.stats.missing = p.stats.missing.saturating_add(lost);
            next = head.oldest;
        }
        let why = if head.number < next {
            p.stats.repeated += 1;
            Some(Refusal::Repeated)
        } else if head.number > next {
            p.stats.early += 1;
            Some(Refusal::Early { expected: next })
        } else {
            next += 1;
            None
        };
        p.at = Some(Position { epoch: head.epoch, next, owed: Owed::default() });
        let ack = Some(Ack { origin: head.origin, epoch: head.epoch, next });
        if let Some(why) = why {
            return refused(why, ack);
        }

        let read = body(bytes).map_err(Aside::Field).and_then(|s| {
            if s.uncertainty_us > limits.max_uncertainty_us {
                return Err(Aside::Uncertain);
            }
            let ends = (s.start_us + s.window_us as u64).saturating_sub(s.uncertainty_us as u64);
            match common {
                _ if s.source == TimeSource::None => Ok(s),
                Some(own) if ends > own.now_us.saturating_add(own.uncertainty_us as u64) => Err(Aside::Future),
                _ => Ok(s),
            }
        });
        match read {
            Err(why) => {
                p.stats.set_aside += 1;
                refused(Refusal::SetAside(why), ack)
            }
            Ok(summary) => {
                p.stats.taken += 1;
                let taken = Declared {
                    peer: p.key_ref,
                    epoch: head.epoch,
                    number: head.number,
                    receipt: self.receipt,
                    received_us: now_us,
                    missing_before: core::mem::take(&mut p.gap),
                    first: core::mem::take(&mut p.first),
                    restarted: core::mem::take(&mut p.restarted),
                    time_checked: common.is_some() && summary.source != TimeSource::None,
                    summary,
                };
                self.receipt += 1;
                Answer { verdict: Verdict::Taken(taken), ack }
            }
        }
    }
}

#[cfg(test)]
mod tests;
