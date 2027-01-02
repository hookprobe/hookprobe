// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The decision core of the sensor-ingest service: one record from a sensor unit in, one
//! verdict out.
//!
//! Backlog item I-1 ("sensor-ingest service against a simulated unit": accepts authentic
//! records; rejects replayed, out-of-quota and malformed ones; never blocks the packet
//! path), at its first validation level. This is the part of zone E of the sensor
//! firmware trust-boundary document that has no kernel in it: the reader of a record's
//! bytes, and the table that says whether the record is taken.
//!
//! # Where it sits
//!
//! The kernel's secure channel opens a datagram from an enrolled sensor and hands the
//! plain record to the service, saying which enrolled sensor's channel it came through.
//! [`Ingest::on_record`] answers [`Verdict::Accepted`] with the validated fields, or
//! [`Verdict::Refused`] with the reason. The kernel writes the evidence; this code writes
//! none and holds no key.
//!
//! "Authentic" here therefore means: it came through that sensor's channel (the caller's
//! word), **and** it names that sensor, **and** its boot counter and sequence number were
//! not seen before. The channel's own cryptography is not in this crate.
//!
//! # What is refused, and what it shows
//!
//! | Refusal | Condition of the schema's closed list it shows |
//! |---|---|
//! | Larger than the size limit, or beyond the rate limit | OP-08, records dropped |
//! | Names another sensor; an older boot; a sequence number seen before or too old | OP-02 |
//! | Cannot be read; a major version not known | **None.** The list has no condition for it; it is counted |
//! | From a slot that is not enrolled | None; counted |
//!
//! Accepted records set or clear the conditions their fields state (OP-03 to OP-07, OP-09
//! to OP-11, OP-13, OP-14). [`Ingest::tick`] sets OP-01 for a sensor that has been silent
//! past the limit. OP-12 is about the radio environment and is never set here.
//!
//! # What this is not
//!
//! - **Not the service.** No EL0 entry, no channel, no supervisor table row. Nothing in
//!   the kernel calls it.
//! - **Not an accepted format.** The layout below is a proposal that makes the telemetry
//!   contract's version 0 concrete enough to test.
//!   No unit firmware exists that emits it, and the kernel owner fixes record formats.
//! - **Not limits.** The contract leaves size and rate "to be set from bench
//!   measurements". [`Limits`] has no default.
//! - **Not proof that the packet path is never blocked.** Each call does a bounded amount
//!   of work on fixed storage: it reads at most [`MAX_RECORD`] bytes once, allocates
//!   nothing and waits for nothing. That the service cannot stall forwarding is backlog
//!   item I-2, shown by fault injection, not here.
//!
//! # The record layout, version 0 (a proposal)
//!
//! Little-endian. A 44-byte header, then a body whose length the header states. The
//! record is exactly the header and the body.
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | Schema major. This code knows 0 and refuses any other |
//! | 1 | 1 | Schema minor |
//! | 2 | 1 | Record type: 1 boot report, 2 heartbeat, 3 health, 4 observation, 5 update status |
//! | 3 | 1 | Reserved, zero |
//! | 4 | 4 | Sensor key reference |
//! | 8 | 4 | Boot counter |
//! | 12 | 8 | Sequence number within the boot |
//! | 20 | 8 | The unit's monotonic time, microseconds |
//! | 28 | 8 | The unit's estimate of common time, or with source 6 of the node's monotonic time, microseconds; zero with source 0 |
//! | 36 | 4 | Time uncertainty, microseconds; all ones is "no bound", required with source 0 |
//! | 40 | 1 | Synchronisation source: 0 none, 1 RTC, 2 SNTP, 3 PTP, 4 GNSS, 5 the owner, 6 the node's own clock |
//! | 41 | 1 | Reserved, zero |
//! | 42 | 2 | Body length |
//!
//! Bodies are on [`BootReport`], [`Heartbeat`], [`Health`], [`Observation`] and
//! [`UpdateStatus`]. An observation is a band aggregate, one burst, one broadcast message,
//! a list of bursts, a band's noise floor or a span that stays on air ([`Detail`]). With a minor version above [`MINOR`], reserved bytes are not checked
//! and a fixed-size body may be longer than this version knows; the rest is ignored.
//!
//! `no_std`, no dependency, no heap, no floating point, no `unsafe`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// The schema major version this code reads.
pub const MAJOR: u8 = 0;
/// The schema minor version whose layout this code knows in full.
pub const MINOR: u8 = 0;
/// Bytes of the header.
pub const HEADER_LEN: usize = 44;
/// The longest record this code will read, whatever [`Limits::max_record`] says.
pub const MAX_RECORD: usize = 512;
/// The longest broadcast message an observation may carry.
pub const MAX_MESSAGE: usize = 250;
/// The protocol byte of a broadcast message that is a Remote ID payload: one message or
/// a message pack.
pub const PROTOCOL_REMOTE_ID: u8 = 1;
/// The protocol byte of a broadcast message that is a DJI DroneID payload.
pub const PROTOCOL_DJI_DRONEID: u8 = 2;
/// Bytes of one burst in a burst list.
pub const LISTED_BURST_LEN: usize = 16;
/// The most bursts one burst list holds: what the longest record has room for.
pub const MAX_LISTED_BURSTS: usize = (MAX_RECORD - HEADER_LEN - OBS_LEN) / LISTED_BURST_LEN;
/// How far behind the highest sequence number a late record is still taken.
pub const REPLAY_WINDOW: u64 = 64;
/// Bytes of a firmware measurement.
pub const MEASUREMENT_LEN: usize = 32;

const BOOT_LEN: usize = 44;
const HEARTBEAT_LEN: usize = 8;
const HEALTH_LEN: usize = 8;
const OBS_LEN: usize = 20;
const AGGREGATE_LEN: usize = 4;
const FLOOR_LEN: usize = 4;
const SPAN_LEN: usize = 12;
/// In a span: its share of the window on air was not measured.
const NOT_MEASURED: u16 = u16::MAX;
const BURST_LEN: usize = 8;
const UPDATE_LEN: usize = 8;
const NO_BOUND: u32 = u32::MAX;
const TOKEN: u64 = 1_000_000;

// ---------------------------------------------------------------------------------
// Operational conditions
// ---------------------------------------------------------------------------------

/// A condition of the evidence schema's closed list (section 4). Each states a fact
/// about a sensor or about reception; none states a cause or an actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    Silent = 1,
    TelemetryRefused = 2,
    MeasurementDiffers = 3,
    ClockUnsynchronised = 4,
    Overload = 5,
    Temperature = 6,
    Calibration = 7,
    RecordsDropped = 8,
    SelfTestFailed = 9,
    Tamper = 10,
    GnssFault = 11,
    /// Never set by this crate: it is a fact about a band, found from observations.
    ReceptionDegraded = 12,
    ConfigurationDiffers = 13,
    Restarted = 14,
}

impl Op {
    pub const ALL: [Op; 14] = [
        Op::Silent,
        Op::TelemetryRefused,
        Op::MeasurementDiffers,
        Op::ClockUnsynchronised,
        Op::Overload,
        Op::Temperature,
        Op::Calibration,
        Op::RecordsDropped,
        Op::SelfTestFailed,
        Op::Tamper,
        Op::GnssFault,
        Op::ReceptionDegraded,
        Op::ConfigurationDiffers,
        Op::Restarted,
    ];

    /// The number in "OP-nn".
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// The schema's wording.
    pub const fn name(self) -> &'static str {
        match self {
            Op::Silent => "sensor silent",
            Op::TelemetryRefused => "telemetry failed authentication, or a replayed or out-of-order record was refused",
            Op::MeasurementDiffers => "firmware or bitstream measurement differs from the enrolled one",
            Op::ClockUnsynchronised => "sensor clock unsynchronised, or time uncertainty above the configured bound",
            Op::Overload => "converter overload or saturation",
            Op::Temperature => "front-end or board temperature outside limits",
            Op::Calibration => "calibration expired or missing",
            Op::RecordsDropped => "records dropped",
            Op::SelfTestFailed => "self-test failed",
            Op::Tamper => "tamper input asserted",
            Op::GnssFault => "GNSS fix lost or antenna fault",
            Op::ReceptionDegraded => "reception degraded",
            Op::ConfigurationDiffers => "sensor configuration differs from the commanded one",
            Op::Restarted => "sensor restarted",
        }
    }

    /// Whether the condition is a happening (a refused record, a drop, a restart) and
    /// not a standing state. A happening is read once with [`Ingest::take_events`].
    pub const fn is_event(self) -> bool {
        matches!(self, Op::TelemetryRefused | Op::RecordsDropped | Op::Restarted)
    }
}

/// A set of conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpSet(u16);

impl OpSet {
    pub const EMPTY: OpSet = OpSet(0);

    pub const fn of(op: Op) -> OpSet {
        OpSet(1 << (op as u8 - 1))
    }
    pub const fn contains(self, op: Op) -> bool {
        self.0 & OpSet::of(op).0 != 0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub const fn len(self) -> u32 {
        self.0.count_ones()
    }
    pub const fn with(self, op: Op) -> OpSet {
        OpSet(self.0 | OpSet::of(op).0)
    }
    pub const fn without(self, op: Op) -> OpSet {
        OpSet(self.0 & !OpSet::of(op).0)
    }
    pub const fn union(self, other: OpSet) -> OpSet {
        OpSet(self.0 | other.0)
    }
    const fn minus(self, other: OpSet) -> OpSet {
        OpSet(self.0 & !other.0)
    }
    fn set(&mut self, op: Op, on: bool) {
        *self = if on { self.with(op) } else { self.without(op) };
    }
}

/// The conditions a health record states, in the order of its condition bits (bit 0
/// first).
pub const HEALTH_CONDITIONS: [Op; 7] = [
    Op::Overload,
    Op::Temperature,
    Op::Calibration,
    Op::SelfTestFailed,
    Op::Tamper,
    Op::GnssFault,
    Op::ConfigurationDiffers,
];

fn health_from_bits(bits: u16) -> Option<OpSet> {
    if bits >> HEALTH_CONDITIONS.len() != 0 {
        return None;
    }
    let mut set = OpSet::EMPTY;
    for (i, op) in HEALTH_CONDITIONS.iter().enumerate() {
        if bits & (1 << i) != 0 {
            set = set.with(*op);
        }
    }
    Some(set)
}

fn health_to_bits(set: OpSet) -> Option<u16> {
    let mut bits = 0u16;
    let mut rest = set;
    for (i, op) in HEALTH_CONDITIONS.iter().enumerate() {
        if set.contains(*op) {
            bits |= 1 << i;
            rest = rest.without(*op);
        }
    }
    if rest.is_empty() {
        Some(bits)
    } else {
        None
    }
}

fn health_mask() -> OpSet {
    let mut set = OpSet::EMPTY;
    for op in HEALTH_CONDITIONS {
        set = set.with(op);
    }
    set
}

// ---------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------

/// Where the unit's clock was last set from. The list is ADR 0101 D1's, with the
/// node of D6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSource {
    None,
    Rtc,
    Sntp,
    Ptp,
    Gnss,
    Owner,
    /// The monotonic clock of the unit's own node, in the node's start that opened the
    /// present channel. It is no date. [`Op::ClockUnsynchronised`] then says whether the
    /// unit knows **that** clock; whether the node knows the date is the node's matter.
    Node,
}

/// The time fields of a record, as the unit stated them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitTime {
    pub mono_us: u64,
    /// `None` exactly when `source` is [`TimeSource::None`].
    pub wall_us: Option<u64>,
    /// `None` is "no bound".
    pub uncertainty_us: Option<u32>,
    pub source: TimeSource,
}

/// What every record carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub minor: u8,
    pub key_ref: u32,
    pub boot: u32,
    pub seq: u64,
    pub time: UnitTime,
}

/// Why the unit started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    PowerOn,
    Watchdog,
    Commanded,
    Update,
    Fault,
}

/// Body of record type 1, 44 bytes: firmware version (4), version counter (4),
/// measurement of what is running (32), restart reason (1: 0 power-on, 1 watchdog,
/// 2 commanded, 3 update, 4 fault), reserved (3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootReport {
    pub firmware_version: u32,
    pub version_counter: u32,
    pub measurement: [u8; MEASUREMENT_LEN],
    pub reason: Reason,
}

/// Body of record type 2, 8 bytes: observations the unit dropped since it started (4),
/// records waiting in its buffer (2), reserved (2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heartbeat {
    pub dropped: u32,
    pub buffered: u16,
}

/// Body of record type 3, 8 bytes: condition bits (2, see [`HEALTH_CONDITIONS`]; a bit
/// outside the list is refused), temperature in tenths of a degree Celsius (2, signed),
/// band plan index (1), gain mode (1), reserved (2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Health {
    pub conditions: OpSet,
    pub temperature_dc: i16,
    pub band_plan: u8,
    pub gain_mode: u8,
}

/// What a measured value is relative to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    /// Hundredths of a dB relative to one milliwatt: the unit is calibrated.
    CentiDbm,
    /// Hundredths of a dB relative to the converter's full scale.
    CentiDbfs,
}

/// What an observation holds beyond the common fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail<'a> {
    /// Kind 1, 4 bytes: peak (2, signed, same unit as the value), share of the window
    /// the band was occupied, per mille (2, at most 1,000). The value is the mean.
    Aggregate { peak_cdb: i16, occupancy_pm: u16 },
    /// Kind 2, 8 bytes: start within the window (4) and duration (4), microseconds;
    /// the burst ends inside the window. The value is the burst's power.
    Burst { offset_us: u32, duration_us: u32 },
    /// Kind 3: protocol (1: [`PROTOCOL_REMOTE_ID`] or [`PROTOCOL_DJI_DRONEID`]; any
    /// other value is refused), then the broadcast message as received,
    /// 1 to [`MAX_MESSAGE`] bytes. Not read here: its decoder judges it.
    Message { protocol: u8, bytes: &'a [u8] },
    /// Kind 4: 1 to [`MAX_LISTED_BURSTS`] bursts of [`LISTED_BURST_LEN`] bytes each, in
    /// the order they began. The common fields are then of the whole list: the band its
    /// bursts lie in, the stretch from the record's time to the last one's end, and the
    /// strongest burst's power.
    Bursts(BurstList<'a>),
    /// Kind 5, 4 bytes: share of the window the band was measured in, per mille (2, from
    /// 1 to 1,000), reserved (2). The value is the band's noise floor over the window:
    /// the level that is there when nothing transmits, as the unit estimates it.
    Floor { covered_pm: u16 },
    /// Kind 6, 12 bytes: one occupied span of the band over one window, for what stays
    /// on air and so is no burst. How far its mean level is above the band's floor,
    /// hundredths of a dB (2); the share of the window it was on air, per mille (2: at
    /// most 1,000, or 65,535 for not measured); flags (1: bit 0 says the span touches
    /// the edge of what the unit watches, so its real width is not known; the other bits
    /// zero); reserved (1); the times it came on air in the window (2); the median time
    /// from one start to the next, microseconds (4: 0 for none, otherwise shorter than
    /// the window and with at least two starts). A span whose time on air was not
    /// measured states no starts and no period. The common fields are the span's: its
    /// centre and width, the window it was measured over, and its mean level.
    Span { above_floor_cdb: u16, on_air_pm: Option<u16>, clipped: bool, starts: u16, period_us: Option<u32> },
}

/// One burst of a burst list, 16 bytes: start within the window (4) and duration (4,
/// not zero), microseconds, the burst ending inside the window; centre frequency in kHz
/// (4, not zero); width in kHz (2, not zero); power (2, signed, the observation's unit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedBurst {
    pub offset_us: u32,
    pub duration_us: u32,
    pub centre_khz: u32,
    pub width_khz: u16,
    pub value_cdb: i16,
}

/// The bursts of a burst list, as they lie in a record. One read from a record holds
/// what the reader checked: a whole number of bursts, at least one and at most
/// [`MAX_LISTED_BURSTS`], each inside the window, none beginning before the one before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurstList<'a>(&'a [u8]);

impl<'a> BurstList<'a> {
    /// Lay `bursts` out in `buf` for a record. `None` for no burst, more than
    /// [`MAX_LISTED_BURSTS`], or a buffer too short. Whether the list is one the reader
    /// takes is decided when the record is written.
    pub fn pack(bursts: &[ListedBurst], buf: &'a mut [u8]) -> Option<BurstList<'a>> {
        if bursts.is_empty() || bursts.len() > MAX_LISTED_BURSTS {
            return None;
        }
        let bytes = buf.get_mut(..bursts.len() * LISTED_BURST_LEN)?;
        for (b, at) in bursts.iter().zip(bytes.as_chunks_mut::<LISTED_BURST_LEN>().0) {
            at[0..4].copy_from_slice(&b.offset_us.to_le_bytes());
            at[4..8].copy_from_slice(&b.duration_us.to_le_bytes());
            at[8..12].copy_from_slice(&b.centre_khz.to_le_bytes());
            at[12..14].copy_from_slice(&b.width_khz.to_le_bytes());
            at[14..16].copy_from_slice(&b.value_cdb.to_le_bytes());
        }
        Some(BurstList(bytes))
    }

    /// How many bursts.
    pub fn len(&self) -> usize {
        self.0.len() / LISTED_BURST_LEN
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = ListedBurst> + 'a {
        self.0.as_chunks::<LISTED_BURST_LEN>().0.iter().map(|at| ListedBurst {
            offset_us: u32_at(at, 0),
            duration_us: u32_at(at, 4),
            centre_khz: u32_at(at, 8),
            width_khz: u16_at(at, 12),
            value_cdb: i16_at(at, 14),
        })
    }
}

/// Body of record type 4, 20 bytes and a detail: kind (1), gain state (1), measurement
/// uncertainty in hundredths of a dB (2), centre frequency in kHz (4, not zero), width
/// in kHz (4, not zero), window length in microseconds (4, not zero; the window starts
/// at the header's monotonic time), value (2, signed), unit (1: 1 dBm, 2 dBFS),
/// reserved (1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation<'a> {
    pub gain: u8,
    pub uncertainty_cdb: u16,
    pub centre_khz: u32,
    pub width_khz: u32,
    pub window_us: u32,
    pub value_cdb: i16,
    pub unit: Unit,
    pub detail: Detail<'a>,
}

impl Observation<'_> {
    /// Whether the record can single out a device or a person. Decided here from the
    /// kind, never taken from the unit: a broadcast message carries what its sender
    /// claimed about itself.
    pub const fn identifying(&self) -> bool {
        matches!(self.detail, Detail::Message { .. })
    }
}

/// Where an update stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateState {
    Offered,
    Verifying,
    Trial,
    Kept,
    RefusedSignature,
    RefusedVersion,
    ReturnedToPrevious,
}

/// Body of record type 5, 8 bytes: state (1: 1 offered, 2 verifying, 3 on trial, 4 kept,
/// 5 refused for its signature, 6 refused for its version, 7 returned to the previous
/// slot), slot (1: 0 or 1), reserved (2), version counter (4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateStatus {
    pub state: UpdateState,
    pub slot: u8,
    pub version_counter: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body<'a> {
    Boot(BootReport),
    Heartbeat(Heartbeat),
    Health(Health),
    Observation(Observation<'a>),
    Update(UpdateStatus),
}

/// One record, read and checked. It borrows a broadcast message from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    pub header: Header,
    pub body: Body<'a>,
}

// ---------------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------------

/// The part of a record that could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The stated body length is not the record's, or not the type's.
    Length,
    /// A reserved byte is not zero.
    Reserved,
    Time,
    Boot,
    Health,
    Observation,
    Update,
}

/// Why a record was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The slot holds no enrolled sensor.
    NotEnrolled,
    /// Longer than the size limit.
    TooLarge { len: usize },
    /// The sensor is past its rate limit.
    OverRate,
    /// Shorter than a header.
    Truncated,
    UnknownVersion { major: u8 },
    UnknownType { kind: u8 },
    Malformed(Field),
    /// It came through one sensor's channel and names another.
    WrongSensor { named: u32 },
    /// Its boot counter is below the sensor's current one.
    OldBoot { boot: u32 },
    /// Its sequence number was taken before.
    Duplicate,
    /// Its sequence number is more than [`REPLAY_WINDOW`] behind the highest taken.
    TooOld,
}

/// What kind of refusal it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    NotEnrolled,
    Quota,
    Malformed,
    Identity,
    Replay,
}

impl Refusal {
    pub const fn class(&self) -> Class {
        match self {
            Refusal::NotEnrolled => Class::NotEnrolled,
            Refusal::TooLarge { .. } | Refusal::OverRate => Class::Quota,
            Refusal::Truncated | Refusal::UnknownVersion { .. } | Refusal::UnknownType { .. } | Refusal::Malformed(_) => {
                Class::Malformed
            }
            Refusal::WrongSensor { .. } => Class::Identity,
            Refusal::OldBoot { .. } | Refusal::Duplicate | Refusal::TooOld => Class::Replay,
        }
    }

    /// The condition of the closed list the refusal shows. `None` for a record that
    /// could not be read and for a slot that is not enrolled: the list has no condition
    /// for either.
    pub const fn condition(&self) -> Option<Op> {
        match self.class() {
            Class::Quota => Some(Op::RecordsDropped),
            Class::Identity | Class::Replay => Some(Op::TelemetryRefused),
            Class::Malformed | Class::NotEnrolled => None,
        }
    }
}

// ---------------------------------------------------------------------------------
// Reading and writing a record
// ---------------------------------------------------------------------------------

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn i16_at(b: &[u8], at: usize) -> i16 {
    i16::from_le_bytes([b[at], b[at + 1]])
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}

/// A body of fixed size: exactly that size in a version this code knows in full, at
/// least that size in a later minor version.
fn sized(body: &[u8], len: usize, strict: bool) -> Result<(), Refusal> {
    if body.len() == len || (!strict && body.len() > len) {
        Ok(())
    } else {
        Err(Refusal::Malformed(Field::Length))
    }
}

fn zero(bytes: &[u8], strict: bool) -> Result<(), Refusal> {
    if strict && bytes.iter().any(|b| *b != 0) {
        Err(Refusal::Malformed(Field::Reserved))
    } else {
        Ok(())
    }
}

/// Reads one record. Keeps no state: whether the record is *taken* is
/// [`Ingest::on_record`]'s answer. Never panics, for any input.
pub fn decode(bytes: &[u8]) -> Result<Record<'_>, Refusal> {
    if bytes.len() > MAX_RECORD {
        return Err(Refusal::TooLarge { len: bytes.len() });
    }
    if bytes.len() < HEADER_LEN {
        return Err(Refusal::Truncated);
    }
    if bytes[0] != MAJOR {
        return Err(Refusal::UnknownVersion { major: bytes[0] });
    }
    let minor = bytes[1];
    // Every minor up to the one known in full is read strictly. While that one is zero
    // the comparison can only be an equality, which the lint points out.
    #[allow(clippy::absurd_extreme_comparisons)]
    let strict = minor <= MINOR;
    let kind = bytes[2];
    if !(1..=5).contains(&kind) {
        return Err(Refusal::UnknownType { kind });
    }
    zero(&bytes[3..4], strict)?;
    zero(&bytes[41..42], strict)?;
    let body = &bytes[HEADER_LEN..];
    if u16_at(bytes, 42) as usize != body.len() {
        return Err(Refusal::Malformed(Field::Length));
    }

    let wall = u64_at(bytes, 28);
    let bound = u32_at(bytes, 36);
    let source = match bytes[40] {
        0 => TimeSource::None,
        1 => TimeSource::Rtc,
        2 => TimeSource::Sntp,
        3 => TimeSource::Ptp,
        4 => TimeSource::Gnss,
        5 => TimeSource::Owner,
        6 => TimeSource::Node,
        _ => return Err(Refusal::Malformed(Field::Time)),
    };
    // A clock that was never set states no time and no bound.
    if source == TimeSource::None && (wall != 0 || bound != NO_BOUND) {
        return Err(Refusal::Malformed(Field::Time));
    }
    let header = Header {
        minor,
        key_ref: u32_at(bytes, 4),
        boot: u32_at(bytes, 8),
        seq: u64_at(bytes, 12),
        time: UnitTime {
            mono_us: u64_at(bytes, 20),
            wall_us: if source == TimeSource::None { None } else { Some(wall) },
            uncertainty_us: if bound == NO_BOUND { None } else { Some(bound) },
            source,
        },
    };

    let body = match kind {
        1 => {
            sized(body, BOOT_LEN, strict)?;
            let reason = match body[40] {
                0 => Reason::PowerOn,
                1 => Reason::Watchdog,
                2 => Reason::Commanded,
                3 => Reason::Update,
                4 => Reason::Fault,
                _ => return Err(Refusal::Malformed(Field::Boot)),
            };
            zero(&body[41..44], strict)?;
            let mut measurement = [0u8; MEASUREMENT_LEN];
            measurement.copy_from_slice(&body[8..40]);
            Body::Boot(BootReport {
                firmware_version: u32_at(body, 0),
                version_counter: u32_at(body, 4),
                measurement,
                reason,
            })
        }
        2 => {
            sized(body, HEARTBEAT_LEN, strict)?;
            zero(&body[6..8], strict)?;
            Body::Heartbeat(Heartbeat { dropped: u32_at(body, 0), buffered: u16_at(body, 4) })
        }
        3 => {
            sized(body, HEALTH_LEN, strict)?;
            zero(&body[6..8], strict)?;
            let Some(conditions) = health_from_bits(u16_at(body, 0)) else {
                return Err(Refusal::Malformed(Field::Health));
            };
            Body::Health(Health {
                conditions,
                temperature_dc: i16_at(body, 2),
                band_plan: body[4],
                gain_mode: body[5],
            })
        }
        4 => Body::Observation(observation(body, strict)?),
        _ => {
            sized(body, UPDATE_LEN, strict)?;
            zero(&body[2..4], strict)?;
            let state = match body[0] {
                1 => UpdateState::Offered,
                2 => UpdateState::Verifying,
                3 => UpdateState::Trial,
                4 => UpdateState::Kept,
                5 => UpdateState::RefusedSignature,
                6 => UpdateState::RefusedVersion,
                7 => UpdateState::ReturnedToPrevious,
                _ => return Err(Refusal::Malformed(Field::Update)),
            };
            if body[1] > 1 {
                return Err(Refusal::Malformed(Field::Update));
            }
            Body::Update(UpdateStatus { state, slot: body[1], version_counter: u32_at(body, 4) })
        }
    };
    Ok(Record { header, body })
}

fn observation(body: &[u8], strict: bool) -> Result<Observation<'_>, Refusal> {
    const BAD: Refusal = Refusal::Malformed(Field::Observation);
    if body.len() < OBS_LEN {
        return Err(Refusal::Malformed(Field::Length));
    }
    let (common, tail) = body.split_at(OBS_LEN);
    zero(&common[19..20], strict)?;
    let centre_khz = u32_at(common, 4);
    let width_khz = u32_at(common, 8);
    let window_us = u32_at(common, 12);
    if centre_khz == 0 || width_khz == 0 || window_us == 0 {
        return Err(BAD);
    }
    let unit = match common[18] {
        1 => Unit::CentiDbm,
        2 => Unit::CentiDbfs,
        _ => return Err(BAD),
    };
    let detail = match common[0] {
        1 => {
            sized(tail, AGGREGATE_LEN, strict)?;
            let occupancy_pm = u16_at(tail, 2);
            if occupancy_pm > 1000 {
                return Err(BAD);
            }
            Detail::Aggregate { peak_cdb: i16_at(tail, 0), occupancy_pm }
        }
        2 => {
            sized(tail, BURST_LEN, strict)?;
            let offset_us = u32_at(tail, 0);
            let duration_us = u32_at(tail, 4);
            if duration_us == 0 || offset_us as u64 + duration_us as u64 > window_us as u64 {
                return Err(BAD);
            }
            Detail::Burst { offset_us, duration_us }
        }
        3 => {
            if tail.len() < 2 || tail.len() > 1 + MAX_MESSAGE {
                return Err(Refusal::Malformed(Field::Length));
            }
            if !matches!(tail[0], PROTOCOL_REMOTE_ID | PROTOCOL_DJI_DRONEID) {
                return Err(BAD);
            }
            Detail::Message { protocol: tail[0], bytes: &tail[1..] }
        }
        5 => {
            sized(tail, FLOOR_LEN, strict)?;
            zero(&tail[2..4], strict)?;
            let covered_pm = u16_at(tail, 0);
            if covered_pm == 0 || covered_pm > 1000 {
                return Err(BAD);
            }
            Detail::Floor { covered_pm }
        }
        6 => {
            sized(tail, SPAN_LEN, strict)?;
            zero(&tail[5..6], strict)?;
            let (flags, starts, period) = (tail[4], u16_at(tail, 6), u32_at(tail, 8));
            if strict && flags > 1 {
                return Err(Refusal::Malformed(Field::Reserved));
            }
            let on_air_pm = match u16_at(tail, 2) {
                NOT_MEASURED => None,
                pm if pm <= 1000 => Some(pm),
                _ => return Err(BAD),
            };
            // (a period beside no starts is refused by the last test, measured or not)
            let unmeasured_but_counted = on_air_pm.is_none() && starts != 0;
            if unmeasured_but_counted || period >= window_us || (period != 0 && starts < 2) {
                return Err(BAD);
            }
            Detail::Span { above_floor_cdb: u16_at(tail, 0), on_air_pm, clipped: flags & 1 == 1, starts, period_us: (period != 0).then_some(period) }
        }
        4 => {
            if tail.is_empty() || !tail.len().is_multiple_of(LISTED_BURST_LEN) || tail.len() > MAX_LISTED_BURSTS * LISTED_BURST_LEN {
                return Err(Refusal::Malformed(Field::Length));
            }
            let list = BurstList(tail);
            let mut began = 0u32;
            for b in list.iter() {
                let inside = b.offset_us as u64 + b.duration_us as u64 <= window_us as u64;
                if b.duration_us == 0 || b.centre_khz == 0 || b.width_khz == 0 || !inside || b.offset_us < began {
                    return Err(BAD);
                }
                began = b.offset_us;
            }
            Detail::Bursts(list)
        }
        _ => return Err(BAD),
    };
    Ok(Observation {
        gain: common[1],
        uncertainty_cdb: u16_at(common, 2),
        centre_khz,
        width_khz,
        window_us,
        value_cdb: i16_at(common, 16),
        unit,
        detail,
    })
}

struct Out<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl Out<'_> {
    fn put(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.at.checked_add(bytes.len())?;
        self.buf.get_mut(self.at..end)?.copy_from_slice(bytes);
        self.at = end;
        Some(())
    }
}

/// Writes one record in this version's layout and returns its length. `None` if `out`
/// is too short or the record states something the layout cannot hold (a message that
/// is empty or too long, an occupancy above 1,000 per mille, a burst that ends outside
/// its window, a health condition a health record cannot state, a time with no source).
///
/// Whatever this writes, [`decode`] reads back as the same record. A unit and a
/// simulated unit use it; the ingest path does not.
pub fn encode(record: &Record<'_>, out: &mut [u8]) -> Option<usize> {
    let h = &record.header;
    let kind: u8 = match record.body {
        Body::Boot(_) => 1,
        Body::Heartbeat(_) => 2,
        Body::Health(_) => 3,
        Body::Observation(_) => 4,
        Body::Update(_) => 5,
    };
    let source: u8 = match h.time.source {
        TimeSource::None => 0,
        TimeSource::Rtc => 1,
        TimeSource::Sntp => 2,
        TimeSource::Ptp => 3,
        TimeSource::Gnss => 4,
        TimeSource::Owner => 5,
        TimeSource::Node => 6,
    };
    let len = {
        let mut w = Out { buf: &mut *out, at: 0 };
        w.put(&[MAJOR, h.minor, kind, 0])?;
        w.put(&h.key_ref.to_le_bytes())?;
        w.put(&h.boot.to_le_bytes())?;
        w.put(&h.seq.to_le_bytes())?;
        w.put(&h.time.mono_us.to_le_bytes())?;
        w.put(&h.time.wall_us.unwrap_or(0).to_le_bytes())?;
        w.put(&h.time.uncertainty_us.unwrap_or(NO_BOUND).to_le_bytes())?;
        w.put(&[source, 0, 0, 0])?;
        match &record.body {
            Body::Boot(b) => {
                let reason: u8 = match b.reason {
                    Reason::PowerOn => 0,
                    Reason::Watchdog => 1,
                    Reason::Commanded => 2,
                    Reason::Update => 3,
                    Reason::Fault => 4,
                };
                w.put(&b.firmware_version.to_le_bytes())?;
                w.put(&b.version_counter.to_le_bytes())?;
                w.put(&b.measurement)?;
                w.put(&[reason, 0, 0, 0])?;
            }
            Body::Heartbeat(b) => {
                w.put(&b.dropped.to_le_bytes())?;
                w.put(&b.buffered.to_le_bytes())?;
                w.put(&[0, 0])?;
            }
            Body::Health(b) => {
                w.put(&health_to_bits(b.conditions)?.to_le_bytes())?;
                w.put(&b.temperature_dc.to_le_bytes())?;
                w.put(&[b.band_plan, b.gain_mode, 0, 0])?;
            }
            Body::Observation(b) => {
                let kind: u8 = match b.detail {
                    Detail::Aggregate { .. } => 1,
                    Detail::Burst { .. } => 2,
                    Detail::Message { .. } => 3,
                    Detail::Bursts(_) => 4,
                    Detail::Floor { .. } => 5,
                    Detail::Span { .. } => 6,
                };
                let unit: u8 = match b.unit {
                    Unit::CentiDbm => 1,
                    Unit::CentiDbfs => 2,
                };
                w.put(&[kind, b.gain])?;
                w.put(&b.uncertainty_cdb.to_le_bytes())?;
                w.put(&b.centre_khz.to_le_bytes())?;
                w.put(&b.width_khz.to_le_bytes())?;
                w.put(&b.window_us.to_le_bytes())?;
                w.put(&b.value_cdb.to_le_bytes())?;
                w.put(&[unit, 0])?;
                match b.detail {
                    Detail::Aggregate { peak_cdb, occupancy_pm } => {
                        w.put(&peak_cdb.to_le_bytes())?;
                        w.put(&occupancy_pm.to_le_bytes())?;
                    }
                    Detail::Burst { offset_us, duration_us } => {
                        w.put(&offset_us.to_le_bytes())?;
                        w.put(&duration_us.to_le_bytes())?;
                    }
                    Detail::Message { protocol, bytes } => {
                        w.put(&[protocol])?;
                        w.put(bytes)?;
                    }
                    Detail::Bursts(list) => w.put(list.0)?,
                    Detail::Floor { covered_pm } => {
                        w.put(&covered_pm.to_le_bytes())?;
                        w.put(&[0, 0])?;
                    }
                    Detail::Span { above_floor_cdb, on_air_pm, clipped, starts, period_us } => {
                        w.put(&above_floor_cdb.to_le_bytes())?;
                        w.put(&on_air_pm.unwrap_or(NOT_MEASURED).to_le_bytes())?;
                        w.put(&[clipped as u8, 0])?;
                        w.put(&starts.to_le_bytes())?;
                        w.put(&period_us.unwrap_or(0).to_le_bytes())?;
                    }
                }
            }
            Body::Update(b) => {
                let state: u8 = match b.state {
                    UpdateState::Offered => 1,
                    UpdateState::Verifying => 2,
                    UpdateState::Trial => 3,
                    UpdateState::Kept => 4,
                    UpdateState::RefusedSignature => 5,
                    UpdateState::RefusedVersion => 6,
                    UpdateState::ReturnedToPrevious => 7,
                };
                w.put(&[state, b.slot, 0, 0])?;
                w.put(&b.version_counter.to_le_bytes())?;
            }
        }
        w.at
    };
    let body_len = u16::try_from(len - HEADER_LEN).ok()?;
    out[42..44].copy_from_slice(&body_len.to_le_bytes());
    // The layout holds exactly what the reader takes: a record the reader would refuse,
    // or read as something else, is not written.
    match decode(&out[..len]) {
        Ok(back) if back == *record => Some(len),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------------

/// The limits the telemetry contract leaves to bench measurement. There is no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The longest record taken, bytes. At most [`MAX_RECORD`].
    pub max_record: u16,
    /// Records a sensor may send each second, over time.
    pub rate_per_s: u16,
    /// Records a sensor may send at once after a quiet spell.
    pub burst: u16,
    /// A sensor from which no record was taken for longer than this is silent (OP-01).
    pub heartbeat_limit_us: u64,
    /// A record whose stated time uncertainty is above this shows OP-04.
    pub max_time_uncertainty_us: u32,
}

/// Why [`Ingest::new`] refused its limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitError {
    /// Shorter than the shortest record, or longer than [`MAX_RECORD`].
    RecordSize,
    Rate,
    Burst,
    Heartbeat,
}

/// Counts for one slot since it was enrolled. They never go down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub accepted: u64,
    pub over_size: u64,
    pub over_rate: u64,
    /// Could not be read, a major version not known included.
    pub malformed: u64,
    pub wrong_sensor: u64,
    pub replayed: u64,
    /// Datagrams the channel could not open, as the caller reported them.
    pub auth_failures: u64,
    /// Sequence numbers passed over and not seen since. A late record takes one back.
    pub missing: u64,
    /// Observations the unit said it dropped, summed over its boots.
    pub unit_dropped: u64,
    pub restarts: u32,
}

/// A record that was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accepted<'a> {
    pub record: Record<'a>,
    /// The first record taken of a boot.
    pub new_boot: bool,
    /// Conditions this record made true: states that were not set before it, and
    /// happenings it caused.
    pub raised: OpSet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict<'a> {
    Accepted(Accepted<'a>),
    Refused(Refusal),
}

impl Verdict<'_> {
    pub const fn is_accepted(&self) -> bool {
        matches!(self, Verdict::Accepted(_))
    }
}

#[derive(Debug, Clone, Copy)]
struct Sensor {
    enrolled: bool,
    key_ref: u32,
    expected: Option<[u8; MEASUREMENT_LEN]>,
    boot: Option<u32>,
    /// The highest sequence number taken in this boot.
    highest: u64,
    /// Bit `i` is set when `highest - i` was taken.
    seen: u64,
    tokens_u: u64,
    filled_us: u64,
    heard_us: u64,
    states: OpSet,
    events: OpSet,
    dropped_seen: u32,
    reason: Option<Reason>,
    stats: Stats,
}

impl Sensor {
    const EMPTY: Sensor = Sensor {
        enrolled: false,
        key_ref: 0,
        expected: None,
        boot: None,
        highest: 0,
        seen: 0,
        tokens_u: 0,
        filled_us: 0,
        heard_us: 0,
        states: OpSet::EMPTY,
        events: OpSet::EMPTY,
        dropped_seen: 0,
        reason: None,
        stats: Stats {
            accepted: 0,
            over_size: 0,
            over_rate: 0,
            malformed: 0,
            wrong_sensor: 0,
            replayed: 0,
            auth_failures: 0,
            missing: 0,
            unit_dropped: 0,
            restarts: 0,
        },
    };

    fn refuse(&mut self, why: Refusal) {
        let count = match why.class() {
            Class::Quota if matches!(why, Refusal::OverRate) => &mut self.stats.over_rate,
            Class::Quota => &mut self.stats.over_size,
            Class::Malformed | Class::NotEnrolled => &mut self.stats.malformed,
            Class::Identity => &mut self.stats.wrong_sensor,
            Class::Replay => &mut self.stats.replayed,
        };
        *count = count.saturating_add(1);
        if let Some(op) = why.condition() {
            self.events = self.events.with(op);
        }
    }
}

/// The table of `N` enrolled sensors. Fixed size; nothing a sensor sends makes it grow.
#[derive(Debug, Clone)]
pub struct Ingest<const N: usize> {
    limits: Limits,
    sensors: [Sensor; N],
    stray: u64,
}

impl<const N: usize> Ingest<N> {
    pub fn new(limits: Limits) -> Result<Self, LimitError> {
        if (limits.max_record as usize) < HEADER_LEN + HEARTBEAT_LEN || limits.max_record as usize > MAX_RECORD {
            return Err(LimitError::RecordSize);
        }
        if limits.rate_per_s == 0 {
            return Err(LimitError::Rate);
        }
        if limits.burst == 0 {
            return Err(LimitError::Burst);
        }
        if limits.heartbeat_limit_us == 0 {
            return Err(LimitError::Heartbeat);
        }
        Ok(Ingest { limits, sensors: [Sensor::EMPTY; N], stray: 0 })
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Puts a sensor in `slot`, replacing what was there and forgetting its counts.
    /// `key_ref` is the reference every record of the sensor must carry; `expected` is
    /// the firmware measurement it was enrolled with, if one was recorded. Returns
    /// `false` if there is no such slot.
    ///
    /// Enrolment is the caller's decision. This code takes its word for it.
    pub fn enroll(&mut self, slot: usize, key_ref: u32, expected: Option<[u8; MEASUREMENT_LEN]>, now_us: u64) -> bool {
        let burst = self.limits.burst as u64 * TOKEN;
        let Some(s) = self.sensors.get_mut(slot) else {
            return false;
        };
        *s = Sensor { enrolled: true, key_ref, expected, tokens_u: burst, filled_us: now_us, heard_us: now_us, ..Sensor::EMPTY };
        true
    }

    /// Empties `slot`. Records for it are refused from now on.
    pub fn withdraw(&mut self, slot: usize) {
        if let Some(s) = self.sensors.get_mut(slot) {
            *s = Sensor::EMPTY;
        }
    }

    pub fn enrolled(&self, slot: usize) -> bool {
        self.sensors.get(slot).is_some_and(|s| s.enrolled)
    }

    /// One record that the channel of the sensor in `slot` opened, at `now_us` on the
    /// node's own monotonic clock.
    ///
    /// In order: the slot is enrolled; the record is within the size limit; the sensor
    /// is within its rate (every record past this point spends from it, taken or not);
    /// the record can be read; it names this sensor; its boot counter and sequence
    /// number were not seen. Only a record that passes all of them changes what the
    /// table knows about the sensor.
    pub fn on_record<'a>(&mut self, slot: usize, bytes: &'a [u8], now_us: u64) -> Verdict<'a> {
        let limits = self.limits;
        let Some(s) = self.sensors.get_mut(slot).filter(|s| s.enrolled) else {
            self.stray = self.stray.saturating_add(1);
            return Verdict::Refused(Refusal::NotEnrolled);
        };
        let refused = |s: &mut Sensor, why: Refusal| {
            s.refuse(why);
            Verdict::Refused(why)
        };
        if bytes.len() > limits.max_record as usize {
            return refused(s, Refusal::TooLarge { len: bytes.len() });
        }
        let elapsed = now_us.saturating_sub(s.filled_us);
        s.filled_us = s.filled_us.max(now_us);
        s.tokens_u = s
            .tokens_u
            .saturating_add(elapsed.saturating_mul(limits.rate_per_s as u64))
            .min(limits.burst as u64 * TOKEN);
        if s.tokens_u < TOKEN {
            return refused(s, Refusal::OverRate);
        }
        s.tokens_u -= TOKEN;

        let record = match decode(bytes) {
            Ok(record) => record,
            Err(why) => return refused(s, why),
        };
        let h = record.header;
        if h.key_ref != s.key_ref {
            return refused(s, Refusal::WrongSensor { named: h.key_ref });
        }

        let before = s.states;
        let mut events = OpSet::EMPTY;
        let new_boot = match s.boot {
            Some(boot) if h.boot < boot => return refused(s, Refusal::OldBoot { boot: h.boot }),
            Some(boot) if h.boot == boot => {
                if h.seq > s.highest {
                    let ahead = h.seq - s.highest;
                    s.seen = if ahead >= REPLAY_WINDOW { 0 } else { s.seen << ahead };
                    s.seen |= 1;
                    s.highest = h.seq;
                    s.stats.missing = s.stats.missing.saturating_add(ahead - 1);
                } else {
                    let behind = s.highest - h.seq;
                    if behind >= REPLAY_WINDOW {
                        return refused(s, Refusal::TooOld);
                    }
                    if s.seen & (1 << behind) != 0 {
                        return refused(s, Refusal::Duplicate);
                    }
                    s.seen |= 1 << behind;
                    s.stats.missing = s.stats.missing.saturating_sub(1);
                }
                false
            }
            previous => {
                if previous.is_some() {
                    s.stats.restarts = s.stats.restarts.saturating_add(1);
                    events = events.with(Op::Restarted);
                }
                s.boot = Some(h.boot);
                s.highest = h.seq;
                s.seen = 1;
                s.dropped_seen = 0;
                s.reason = None;
                true
            }
        };

        match &record.body {
            Body::Boot(boot) => {
                s.reason = Some(boot.reason);
                let differs = s.expected.is_some_and(|expected| expected != boot.measurement);
                s.states.set(Op::MeasurementDiffers, differs);
            }
            Body::Heartbeat(beat) => {
                if beat.dropped > s.dropped_seen {
                    let more = (beat.dropped - s.dropped_seen) as u64;
                    s.stats.unit_dropped = s.stats.unit_dropped.saturating_add(more);
                    s.dropped_seen = beat.dropped;
                    events = events.with(Op::RecordsDropped);
                }
            }
            Body::Health(health) => {
                s.states = s.states.minus(health_mask()).union(health.conditions);
            }
            Body::Observation(_) | Body::Update(_) => {}
        }
        let unsynchronised = match h.time.uncertainty_us {
            None => true,
            Some(bound) => h.time.source == TimeSource::None || bound > limits.max_time_uncertainty_us,
        };
        s.states.set(Op::ClockUnsynchronised, unsynchronised);
        s.states.set(Op::Silent, false);
        s.heard_us = now_us;
        s.events = s.events.union(events);
        s.stats.accepted = s.stats.accepted.saturating_add(1);

        Verdict::Accepted(Accepted { record, new_boot, raised: s.states.minus(before).union(events) })
    }

    /// The channel could not open a datagram that claimed to come from the sensor in
    /// `slot`. Counted, and shown as OP-02.
    pub fn on_auth_failure(&mut self, slot: usize) {
        match self.sensors.get_mut(slot).filter(|s| s.enrolled) {
            Some(s) => {
                s.stats.auth_failures = s.stats.auth_failures.saturating_add(1);
                s.events = s.events.with(Op::TelemetryRefused);
            }
            None => self.stray = self.stray.saturating_add(1),
        }
    }

    /// Marks every sensor from which no record was taken for longer than the heartbeat
    /// limit as silent (OP-01), and calls `newly` with the slot of each that was not
    /// marked before. A record taken later clears the mark.
    pub fn tick(&mut self, now_us: u64, mut newly: impl FnMut(usize)) {
        let limit = self.limits.heartbeat_limit_us;
        for (slot, s) in self.sensors.iter_mut().enumerate() {
            if s.enrolled && !s.states.contains(Op::Silent) && now_us.saturating_sub(s.heard_us) > limit {
                s.states = s.states.with(Op::Silent);
                newly(slot);
            }
        }
    }

    /// The standing conditions of the sensor in `slot`, as of the last record taken and
    /// the last [`Ingest::tick`].
    pub fn conditions(&self, slot: usize) -> OpSet {
        self.sensors.get(slot).map_or(OpSet::EMPTY, |s| s.states)
    }

    /// The happenings since this was last called (OP-02, OP-08, OP-14), and forgets
    /// them. However many records were refused, each shows once: a flood of refusals
    /// cannot become a flood of alerts through here. The counts are in
    /// [`Ingest::stats`].
    pub fn take_events(&mut self, slot: usize) -> OpSet {
        self.sensors.get_mut(slot).map_or(OpSet::EMPTY, |s| core::mem::take(&mut s.events))
    }

    pub fn stats(&self, slot: usize) -> Stats {
        self.sensors.get(slot).map_or(Stats::default(), |s| s.stats)
    }

    /// The boot counter of the sensor's current boot, once a record of it was taken.
    pub fn boot(&self, slot: usize) -> Option<u32> {
        self.sensors.get(slot).and_then(|s| s.boot)
    }

    /// Why the sensor's current boot started, once its boot report was taken.
    pub fn restart_reason(&self, slot: usize) -> Option<Reason> {
        self.sensors.get(slot).and_then(|s| s.reason)
    }

    /// Records and failures reported for a slot that holds no sensor.
    pub fn stray(&self) -> u64 {
        self.stray
    }
}

#[cfg(test)]
mod tests;
