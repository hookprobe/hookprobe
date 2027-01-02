// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The telemetry side of a sensor unit's firmware: the part with no hardware in it.
//!
//! Backlog item B-2 ("unit firmware skeleton") asks for the handshake and record
//! sealing on the unit's processor, with code and stack size recorded. The handshake
//! has a first emulated result elsewhere. This crate is the piece before sealing: what
//! the unit sends, in which order, and what it does when it cannot send. Of the eight
//! functions the operator's decision DEC-04 permits a unit, it covers **bounded
//! buffering** and the numbering and cadence of **authenticated telemetry**, and
//! nothing else.
//!
//! # What it does
//!
//! - [`Unit::observe`] takes one observation into a fixed buffer of `N`. When the
//!   buffer is full the oldest observation is dropped and counted. It never waits and
//!   never grows: acquisition is not held up by the link.
//! - [`Unit::poll`] writes the next record to send, in the node's layout
//!   (`sensor-ingest`), or says there is none. The order is: the boot report, first on
//!   every new channel; an update status; a health record when the health changed or
//!   its period passed; a heartbeat when its period passed, with the drop count and the
//!   buffer's fill; then the oldest observation.
//! - Bursts that wait leave together. When two or more bursts are the oldest things in
//!   the buffer, up to [`Config::bursts_per_record`] of them go out as one record with a
//!   list, which costs one record of the rate. A unit that is behind catches up without
//!   sending more records; a unit that keeps up sends each burst alone, as before.
//! - Records are numbered when they are sent, so the numbers of what leaves the unit
//!   have no gaps. A gap the node sees is a loss on the link; what the unit itself
//!   dropped is in the heartbeat.
//! - The unit keeps the same size and rate limits the node enforces
//!   ([`Config::max_record`], [`Config::rate_per_s`], [`Config::burst`]), so a record
//!   waits in the buffer instead of being sent and refused.
//! - [`Unit::on_command`] reads one command from the node (`sensor-command`) and says
//!   what the firmware may do about it, or why not. It takes a command only on an open
//!   channel, for this sensor and this boot, with a number above the last one taken,
//!   and with a value inside the image's own tables ([`Tables`]). It does nothing
//!   itself: the answer is one bounded [`Action`].
//! - The node's time comes as the answer to one of the unit's heartbeats. The unit knows
//!   when that heartbeat left and when the answer arrived, so it knows the node wrote
//!   the answer between the two: the [`TimeFix`] it hands back states common time with
//!   a bound that holds wherever in that stretch the delay was.
//!
//! # What this is not
//!
//! - **Not firmware.** No processor is chosen, there is no start-up code, no driver, no
//!   channel, no watchdog and no update verifier. Nothing calls this.
//! - **Not the secure channel.** [`Unit::link_up`] and [`Unit::link_down`] are the
//!   caller's word that a handshake completed or the channel was lost. Records come out
//!   plain, for the channel to seal.
//! - **Not a decoder, detector or policy.** It carries what it is given.
//! - **Not a delivery guarantee.** The telemetry contract has no acknowledgement: a
//!   record that was sent and lost on the link is gone, and the node sees the gap.
//! - **Not measured on a processor.** No code size, no stack bound, no timing.
//!
//! The boot counter must come from storage on the unit that only counts up. This crate
//! takes it as given.
//!
//! `no_std`, no heap, no floating point, no `unsafe`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use sensor_command::{Command, Order};
use sensor_ingest::{
    encode, Body, BootReport, BurstList, Detail, Header, Health, Heartbeat, ListedBurst, Observation, Reason, Record, TimeSource, UnitTime,
    UpdateStatus, HEADER_LEN, LISTED_BURST_LEN, MAX_LISTED_BURSTS, MAX_MESSAGE, MAX_RECORD, MEASUREMENT_LEN, MINOR,
};

const TOKEN: u64 = 1_000_000;
/// Bytes of an observation before its detail, as the layout has them.
const OBSERVATION_LEN: usize = 20;

/// What the unit is set up with. The limits are the telemetry contract's, enforced on
/// both sides; the contract leaves their values to bench measurement, so there is no
/// default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// The reference of the key the unit is enrolled with. Every record carries it.
    pub key_ref: u32,
    /// The longest record the unit sends, bytes.
    pub max_record: u16,
    /// Records the unit sends each second, over time.
    pub rate_per_s: u16,
    /// Records the unit sends at once after a quiet spell.
    pub burst: u16,
    /// A heartbeat is sent this often, microseconds of the unit's monotonic time.
    pub heartbeat_period_us: u64,
    /// The health is sent again this often when it has not changed.
    pub health_period_us: u64,
    /// The most bursts one record carries. With 1 every burst has a record of its own.
    /// With more, the oldest bursts waiting go out together as one list, so a unit that
    /// is behind catches up without sending more records.
    pub bursts_per_record: u8,
}

/// Why [`Unit::new`] refused a configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// Shorter than a boot report, or longer than the layout's longest record.
    RecordSize,
    Rate,
    Burst,
    Heartbeat,
    Health,
    /// `N` is zero or above 65,535 (the heartbeat states the fill in 16 bits).
    Buffer,
    /// No burst to a record, or more than the longest record allowed holds.
    BurstList,
}

/// What is running, as the boot report states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Firmware {
    pub version: u32,
    pub version_counter: u32,
    pub measurement: [u8; MEASUREMENT_LEN],
}

/// What [`Unit::observe`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observed {
    Held,
    /// Held, and the oldest observation in the buffer was dropped to make room.
    HeldDroppingOldest,
    /// Not held: the layout cannot state it, or its record would be over the size
    /// limit. Counted.
    Refused,
}

/// The kind of record [`Unit::poll`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Boot,
    Update,
    Health,
    Heartbeat,
    Observation,
}

/// What [`Unit::poll`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poll {
    /// A record of `len` bytes is in the buffer handed over, to seal and send.
    Record { len: usize, kind: Kind, seq: u64 },
    /// Nothing to send now: no channel, nothing due, or the rate is spent.
    Idle,
    /// A record is due and could not be written: the buffer handed over is too short,
    /// or the time handed over is one the layout cannot state. Nothing changed.
    Unwritable,
}

/// Counts since the unit started. They never go down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Observations taken into the buffer.
    pub observed: u64,
    /// Observations dropped from the buffer to make room. The heartbeat states it.
    pub dropped: u32,
    /// Observations not taken: not statable, or over the size limit.
    pub refused: u32,
    /// Observations handed to the channel.
    pub observations_sent: u64,
    /// Records of every kind handed to the channel.
    pub records_sent: u64,
    /// Of those, the ones that carried a list of bursts.
    pub lists_sent: u64,
    /// Commands taken.
    pub commands_taken: u32,
    /// Commands refused, for any reason.
    pub commands_refused: u32,
}

/// What the signed image says the unit can be asked for. Nothing here has a default:
/// each is a fact about the image or the hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tables {
    /// How many band plans the image holds. A command may name index 0 up to this,
    /// not included.
    pub band_plans: u8,
    /// How many gain modes the image holds.
    pub gain_modes: u8,
    /// A time answer that arrives later than this after the heartbeat it answers is
    /// refused: its bound would be at least half of this wide.
    pub max_round_trip_us: u32,
    /// The most the unit's oscillator can gain or lose, in parts per million. The time
    /// between a heartbeat and its answer is measured on it. For a node that hands out its
    /// own clock: the sum of this and what the node's may drift.
    pub drift_ppm: u32,
}

/// What the firmware may do about a command that was taken. One bounded value each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Use this band plan. The index is inside [`Tables::band_plans`].
    SelectBandPlan(u8),
    /// Use this gain mode. It is inside [`Tables::gain_modes`].
    SelectGainMode(u8),
    SelfTest,
    /// An image is on offer whose version counter is not below the running one. Whether
    /// it is taken is the verifier's decision, on the image itself.
    ConsiderUpdate { version_counter: u32, length: u32, measurement: [u8; MEASUREMENT_LEN] },
    /// Start again. The next boot report gives the reason as commanded.
    Restart,
    SetTime(TimeFix),
}

/// Common time as the node stated it, placed on the unit's own clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeFix {
    /// The unit's monotonic time when the answer arrived.
    pub mono_us: u64,
    /// The estimate of common time at that moment: the node's time plus half the round
    /// trip.
    pub wall_us: u64,
    /// Common time at that moment was within this of `wall_us`: the node's own bound,
    /// half the round trip, and what the unit's oscillator can have mismeasured of it.
    pub uncertainty_us: u32,
    /// What the node's time rests on. The hop from the node is in the bound, not here.
    pub source: TimeSource,
    /// From the heartbeat leaving to its answer arriving, on the unit's clock.
    pub round_trip_us: u32,
}

/// Why [`Unit::on_command`] took no command. Nothing changed but the count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandRefusal {
    /// No channel is open: the unit accepts nothing unsolicited.
    NotLinked,
    Unreadable(sensor_command::Refusal),
    /// It names another sensor.
    WrongSensor { named: u32 },
    /// It is for another boot of this unit.
    WrongBoot { boot: u32 },
    /// Its number is not above the last command taken in this boot.
    NotNewer { seq: u64 },
    /// It names a band plan or gain mode the image does not hold.
    OutOfTable { value: u8, entries: u8 },
    /// The image on offer has a version counter below the running one.
    OlderImage { offered: u32, running: u32 },
    /// The time answers a record that is not the last heartbeat sent on this channel,
    /// or that heartbeat was answered before.
    NoSuchHeartbeat { echo_seq: u64 },
    /// The answer took longer than [`Tables::max_round_trip_us`].
    TooSlow { round_trip_us: u64 },
    /// The bound of the time would not fit, or the drift stated is not a drift.
    NoBound,
}

// Every slot of the buffer is the size of the largest thing it may hold: there is no
// heap to put a message on, and a slot that could not take a message would be no slot.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy)]
enum HeldDetail {
    Aggregate { peak_cdb: i16, occupancy_pm: u16 },
    Burst { offset_us: u32, duration_us: u32 },
    Message { protocol: u8, len: u8, bytes: [u8; MAX_MESSAGE] },
    Floor { covered_pm: u16 },
    Span { above_floor_cdb: u16, on_air_pm: Option<u16>, clipped: bool, starts: u16, period_us: Option<u32> },
}

/// The time of a unit that knows its own clock alone.
fn undated(mono_us: u64) -> UnitTime {
    UnitTime { mono_us, wall_us: None, uncertainty_us: None, source: TimeSource::None }
}

/// An observation with its own copy of what it carries, and the time it was made.
#[derive(Debug, Clone, Copy)]
struct Held {
    time: UnitTime,
    gain: u8,
    uncertainty_cdb: u16,
    centre_khz: u32,
    width_khz: u32,
    window_us: u32,
    value_cdb: i16,
    unit: sensor_ingest::Unit,
    detail: HeldDetail,
}

impl Held {
    const EMPTY: Held = Held {
        time: UnitTime { mono_us: 0, wall_us: None, uncertainty_us: None, source: TimeSource::None },
        gain: 0,
        uncertainty_cdb: 0,
        centre_khz: 0,
        width_khz: 0,
        window_us: 0,
        value_cdb: 0,
        unit: sensor_ingest::Unit::CentiDbfs,
        detail: HeldDetail::Aggregate { peak_cdb: 0, occupancy_pm: 0 },
    };

    fn of(time: UnitTime, o: &Observation<'_>) -> Option<Held> {
        let detail = match o.detail {
            Detail::Aggregate { peak_cdb, occupancy_pm } => HeldDetail::Aggregate { peak_cdb, occupancy_pm },
            Detail::Burst { offset_us, duration_us } => HeldDetail::Burst { offset_us, duration_us },
            Detail::Message { protocol, bytes } => {
                let mut copy = [0u8; MAX_MESSAGE];
                copy.get_mut(..bytes.len())?.copy_from_slice(bytes);
                HeldDetail::Message { protocol, len: bytes.len() as u8, bytes: copy }
            }
            // The unit makes the lists. It is given one burst at a time.
            Detail::Bursts(_) => return None,
            Detail::Floor { covered_pm } => HeldDetail::Floor { covered_pm },
            Detail::Span { above_floor_cdb, on_air_pm, clipped, starts, period_us } => HeldDetail::Span { above_floor_cdb, on_air_pm, clipped, starts, period_us },
        };
        Some(Held {
            time,
            gain: o.gain,
            uncertainty_cdb: o.uncertainty_cdb,
            centre_khz: o.centre_khz,
            width_khz: o.width_khz,
            window_us: o.window_us,
            value_cdb: o.value_cdb,
            unit: o.unit,
            detail,
        })
    }

    fn observation(&self) -> Observation<'_> {
        Observation {
            gain: self.gain,
            uncertainty_cdb: self.uncertainty_cdb,
            centre_khz: self.centre_khz,
            width_khz: self.width_khz,
            window_us: self.window_us,
            value_cdb: self.value_cdb,
            unit: self.unit,
            detail: match &self.detail {
                HeldDetail::Aggregate { peak_cdb, occupancy_pm } => Detail::Aggregate { peak_cdb: *peak_cdb, occupancy_pm: *occupancy_pm },
                HeldDetail::Burst { offset_us, duration_us } => Detail::Burst { offset_us: *offset_us, duration_us: *duration_us },
                HeldDetail::Message { protocol, len, bytes } => Detail::Message { protocol: *protocol, bytes: &bytes[..*len as usize] },
                HeldDetail::Floor { covered_pm } => Detail::Floor { covered_pm: *covered_pm },
                HeldDetail::Span { above_floor_cdb, on_air_pm, clipped, starts, period_us } => {
                    Detail::Span { above_floor_cdb: *above_floor_cdb, on_air_pm: *on_air_pm, clipped: *clipped, starts: *starts, period_us: *period_us }
                }
            },
        }
    }
}

/// One boot of a unit, with a buffer of `N` observations.
#[derive(Debug, Clone)]
pub struct Unit<const N: usize> {
    cfg: Config,
    firmware: Firmware,
    boot: u32,
    reason: Reason,
    seq: u64,
    slots: [Held; N],
    head: usize,
    len: usize,
    link: bool,
    boot_sent: bool,
    health: Option<Health>,
    health_due: bool,
    health_sent_us: u64,
    update: Option<UpdateStatus>,
    heartbeat_sent_us: Option<u64>,
    /// The number and the leaving time of the last heartbeat sent on this channel,
    /// until a time answers it.
    probe: Option<(u64, u64)>,
    /// The node gave its own clock over this channel. Without that, a time on the node's
    /// clock is from an earlier channel, and the node may have started again since.
    node_time: bool,
    last_command: Option<u64>,
    tokens_u: u64,
    filled_us: u64,
    stats: Stats,
}

impl<const N: usize> Unit<N> {
    /// A unit that has just started, for the `boot`th time, for `reason`. `now_us` is
    /// its monotonic time.
    pub fn new(cfg: Config, firmware: Firmware, boot: u32, reason: Reason, now_us: u64) -> Result<Self, ConfigError> {
        // The boot report is the longest record the unit must always be able to send.
        if (cfg.max_record as usize) < HEADER_LEN + 44 || cfg.max_record as usize > MAX_RECORD {
            return Err(ConfigError::RecordSize);
        }
        if cfg.rate_per_s == 0 {
            return Err(ConfigError::Rate);
        }
        if cfg.burst == 0 {
            return Err(ConfigError::Burst);
        }
        if cfg.heartbeat_period_us == 0 {
            return Err(ConfigError::Heartbeat);
        }
        if cfg.health_period_us == 0 {
            return Err(ConfigError::Health);
        }
        if N == 0 || N > u16::MAX as usize {
            return Err(ConfigError::Buffer);
        }
        let room = (cfg.max_record as usize - HEADER_LEN - OBSERVATION_LEN) / LISTED_BURST_LEN;
        if cfg.bursts_per_record == 0 || cfg.bursts_per_record as usize > room.min(MAX_LISTED_BURSTS) {
            return Err(ConfigError::BurstList);
        }
        Ok(Unit {
            cfg,
            firmware,
            boot,
            reason,
            seq: 0,
            slots: [Held::EMPTY; N],
            head: 0,
            len: 0,
            link: false,
            boot_sent: false,
            health: None,
            health_due: false,
            health_sent_us: now_us,
            update: None,
            heartbeat_sent_us: None,
            probe: None,
            node_time: false,
            last_command: None,
            tokens_u: cfg.burst as u64 * TOKEN,
            filled_us: now_us,
            stats: Stats::default(),
        })
    }

    pub fn config(&self) -> Config {
        self.cfg
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Observations waiting in the buffer.
    pub fn buffered(&self) -> usize {
        self.len
    }

    /// The number the next record sent will carry.
    pub fn next_seq(&self) -> u64 {
        self.seq
    }

    pub fn linked(&self) -> bool {
        self.link
    }

    /// `time`, without a node's clock from before this channel.
    fn known_here(&self, time: UnitTime) -> UnitTime {
        if time.source == TimeSource::Node && !self.node_time {
            return undated(time.mono_us);
        }
        time
    }

    /// One observation, made at `time`. Bounded work, whatever the state of the link:
    /// when the buffer is full the oldest observation goes and is counted.
    pub fn observe(&mut self, time: UnitTime, observation: &Observation<'_>) -> Observed {
        let time = self.known_here(time);
        // What the node would refuse to read is not held: it is written once here, with
        // the header it would carry, to find out.
        let fits = Held::of(time, observation).filter(|_| {
            let header = Header { minor: MINOR, key_ref: self.cfg.key_ref, boot: self.boot, seq: 0, time };
            let mut trial = [0u8; MAX_RECORD];
            encode(&Record { header, body: Body::Observation(*observation) }, &mut trial).is_some_and(|len| len <= self.cfg.max_record as usize)
        });
        let Some(held) = fits else {
            self.stats.refused = self.stats.refused.saturating_add(1);
            return Observed::Refused;
        };
        let dropping = self.len == N;
        if dropping {
            self.head = (self.head + 1) % N;
            self.len -= 1;
            self.stats.dropped = self.stats.dropped.saturating_add(1);
        }
        self.slots[(self.head + self.len) % N] = held;
        self.len += 1;
        self.stats.observed = self.stats.observed.saturating_add(1);
        if dropping {
            Observed::HeldDroppingOldest
        } else {
            Observed::Held
        }
    }

    /// The oldest bursts in the buffer as one list, and how many it holds: `None` unless
    /// at least two can share a record. Bursts share one while they follow each other
    /// in the buffer, were made with the same gain, unit and measurement uncertainty and
    /// under the same state of the clock (its source, and whether it states a bound),
    /// began in the order they were handed over, and the list's stretch can be stated. The record carries the oldest one's time.
    fn list<'a>(&self, packed: &'a mut [u8]) -> Option<(Observation<'a>, usize)> {
        let most = (self.cfg.bursts_per_record as usize).min(self.len);
        let first = self.slots[self.head];
        let mut bursts = [ListedBurst { offset_us: 0, duration_us: 0, centre_khz: 0, width_khz: 0, value_cdb: 0 }; MAX_LISTED_BURSTS];
        let (mut count, mut began, mut ends) = (0usize, 0u32, 0u32);
        let (mut low_khz, mut high_khz, mut strongest) = (u32::MAX, 0u32, i16::MIN);
        for i in 0..most {
            let h = &self.slots[(self.head + i) % N];
            let HeldDetail::Burst { offset_us, duration_us } = h.detail else { break };
            // (an observation that is held has an estimate of common time exactly when it has a source)
            let same = (h.gain, h.unit, h.uncertainty_cdb, h.time.source, h.time.uncertainty_us.is_some())
                == (first.gain, first.unit, first.uncertainty_cdb, first.time.source, first.time.uncertainty_us.is_some());
            let start = h.time.mono_us.checked_sub(first.time.mono_us).and_then(|d| d.checked_add(offset_us as u64)).and_then(|d| u32::try_from(d).ok());
            let (Some(start), Ok(width_khz)) = (start, u16::try_from(h.width_khz)) else { break };
            let Some(end) = start.checked_add(duration_us) else { break };
            if !same || start < began {
                break;
            }
            bursts[count] = ListedBurst { offset_us: start, duration_us, centre_khz: h.centre_khz, width_khz, value_cdb: h.value_cdb };
            count += 1;
            (began, ends) = (start, ends.max(end));
            low_khz = low_khz.min(h.centre_khz.saturating_sub(h.width_khz / 2));
            high_khz = high_khz.max(h.centre_khz.saturating_add(h.width_khz.div_ceil(2)));
            strongest = strongest.max(h.value_cdb);
        }
        if count < 2 {
            return None;
        }
        let list = BurstList::pack(&bursts[..count], packed)?;
        let observation = Observation {
            gain: first.gain,
            uncertainty_cdb: first.uncertainty_cdb,
            // the band the listed bursts lie in, and the stretch from the record's time to the last one's end
            centre_khz: low_khz + (high_khz - low_khz) / 2,
            width_khz: (high_khz - low_khz).max(1),
            window_us: ends.max(1),
            value_cdb: strongest,
            unit: first.unit,
            detail: Detail::Bursts(list),
        };
        Some((observation, count))
    }

    /// The unit's health as of now. Sent at the next [`Unit::poll`] if it differs from
    /// what was last set, and again every health period.
    pub fn set_health(&mut self, health: Health) {
        if self.health != Some(health) {
            self.health = Some(health);
            self.health_due = true;
        }
    }

    /// Where an update stands. The latest status replaces one not yet sent.
    pub fn set_update(&mut self, status: UpdateStatus) {
        self.update = Some(status);
    }

    /// A channel to the node is open: a handshake completed. The boot report goes first
    /// on it, then the health as it stands and a heartbeat, whatever was sent on an
    /// earlier channel. There is no acknowledgement to say the node has them.
    ///
    /// What is known of the **node's own clock** ends here ([`TimeSource::Node`]): a channel
    /// is also opened anew because the node started again, and then its clock began again
    /// too. Observations in the buffer that were stamped with it keep the unit's monotonic
    /// time and no other. A date is kept.
    pub fn link_up(&mut self) {
        self.node_time = false;
        for held in self.slots.iter_mut().filter(|h| h.time.source == TimeSource::Node) {
            held.time = undated(held.time.mono_us);
        }
        self.link = true;
        self.boot_sent = false;
        self.health_due = self.health.is_some();
        self.heartbeat_sent_us = None;
        self.probe = None;
    }

    /// The channel is lost. Nothing is sent until [`Unit::link_up`]; observations keep
    /// going into the buffer.
    pub fn link_down(&mut self) {
        self.link = false;
        self.probe = None;
    }

    /// The number of the last command taken in this boot.
    pub fn last_command(&self) -> Option<u64> {
        self.last_command
    }

    /// One datagram from the node, opened by the channel, arriving at `now_us` of the
    /// unit's monotonic time. Answers what the firmware may do, or why the command was
    /// not taken. Bounded work; a refused command changes nothing but the count.
    ///
    /// The checks, in order: a channel is open; the bytes read as a command; it names
    /// this sensor; it is for this boot; its number is above the last one taken; what it
    /// asks is inside `tables`.
    pub fn on_command(&mut self, tables: &Tables, bytes: &[u8], now_us: u64) -> Result<Action, CommandRefusal> {
        let taken = self.command(tables, bytes, now_us);
        match taken {
            Ok(_) => self.stats.commands_taken = self.stats.commands_taken.saturating_add(1),
            Err(_) => self.stats.commands_refused = self.stats.commands_refused.saturating_add(1),
        }
        taken
    }

    fn command(&mut self, tables: &Tables, bytes: &[u8], now_us: u64) -> Result<Action, CommandRefusal> {
        if !self.link {
            return Err(CommandRefusal::NotLinked);
        }
        let Command { header, order } = sensor_command::decode(bytes).map_err(CommandRefusal::Unreadable)?;
        if header.key_ref != self.cfg.key_ref {
            return Err(CommandRefusal::WrongSensor { named: header.key_ref });
        }
        if header.boot != self.boot {
            return Err(CommandRefusal::WrongBoot { boot: header.boot });
        }
        if self.last_command.is_some_and(|last| header.seq <= last) {
            return Err(CommandRefusal::NotNewer { seq: header.seq });
        }
        let within = |value: u8, entries: u8| if value < entries { Ok(value) } else { Err(CommandRefusal::OutOfTable { value, entries }) };
        let action = match order {
            Order::BandPlan { index } => Action::SelectBandPlan(within(index, tables.band_plans)?),
            Order::GainMode { mode } => Action::SelectGainMode(within(mode, tables.gain_modes)?),
            Order::SelfTest => Action::SelfTest,
            Order::OfferUpdate { version_counter, length, measurement } => {
                if version_counter < self.firmware.version_counter {
                    return Err(CommandRefusal::OlderImage { offered: version_counter, running: self.firmware.version_counter });
                }
                Action::ConsiderUpdate { version_counter, length, measurement }
            }
            Order::Restart => Action::Restart,
            Order::Time { echo_seq, wall_us, uncertainty_us, source } => {
                let Some((_, left_us)) = self.probe.filter(|(seq, _)| *seq == echo_seq) else {
                    return Err(CommandRefusal::NoSuchHeartbeat { echo_seq });
                };
                // The node wrote its time after the heartbeat left and before the answer
                // arrived. So at this moment common time is between the node's time and
                // the node's time plus the round trip: the middle, give or take half.
                let round_trip_us = now_us.saturating_sub(left_us);
                if round_trip_us > tables.max_round_trip_us as u64 {
                    return Err(CommandRefusal::TooSlow { round_trip_us });
                }
                let half_down = round_trip_us / 2;
                let half_up = round_trip_us - half_down;
                // The round trip was measured on the unit's oscillator, which may run slow.
                let ppm = tables.drift_ppm as u64;
                let mismeasured = 1_000_000u64.checked_sub(ppm).filter(|d| *d > 0).map(|d| (round_trip_us * ppm).div_ceil(d));
                let bound = mismeasured
                    .and_then(|m| m.checked_add(half_up))
                    .and_then(|b| b.checked_add(uncertainty_us as u64))
                    .and_then(|b| u32::try_from(b).ok())
                    .filter(|b| *b != u32::MAX);
                let (Some(uncertainty_us), Some(wall_us)) = (bound, wall_us.checked_add(half_down)) else {
                    return Err(CommandRefusal::NoBound);
                };
                self.probe = None;
                self.node_time |= source == TimeSource::Node;
                Action::SetTime(TimeFix { mono_us: now_us, wall_us, uncertainty_us, source, round_trip_us: round_trip_us as u32 })
            }
        };
        self.last_command = Some(header.seq);
        Ok(action)
    }

    /// Writes the next record to send into `out`, if one is due and the rate allows.
    /// `now` is the unit's time: its monotonic part drives the cadence and the rate, and
    /// all of it is the time a boot report, a status, a health record or a heartbeat
    /// carries. An observation carries the time it was made.
    ///
    /// Call it until it answers [`Poll::Idle`].
    pub fn poll(&mut self, now: UnitTime, out: &mut [u8]) -> Poll {
        let now = self.known_here(now);
        if !self.link {
            return Poll::Idle;
        }
        let elapsed = now.mono_us.saturating_sub(self.filled_us);
        self.filled_us = self.filled_us.max(now.mono_us);
        self.tokens_u =
            self.tokens_u.saturating_add(elapsed.saturating_mul(self.cfg.rate_per_s as u64)).min(self.cfg.burst as u64 * TOKEN);

        let health_due = self.health.is_some()
            && (self.health_due || now.mono_us.saturating_sub(self.health_sent_us) >= self.cfg.health_period_us);
        let heartbeat_due = self.heartbeat_sent_us.is_none_or(|sent| now.mono_us.saturating_sub(sent) >= self.cfg.heartbeat_period_us);
        let kind = if !self.boot_sent {
            Kind::Boot
        } else if self.update.is_some() {
            Kind::Update
        } else if health_due {
            Kind::Health
        } else if heartbeat_due {
            Kind::Heartbeat
        } else if self.len > 0 {
            Kind::Observation
        } else {
            return Poll::Idle;
        };
        if self.tokens_u < TOKEN {
            return Poll::Idle;
        }

        let oldest = self.slots[self.head];
        // The oldest bursts waiting, as one record, if there are two or more that can
        // share one. If that record cannot be written, the oldest goes alone as before.
        let mut packed = [0u8; MAX_LISTED_BURSTS * LISTED_BURST_LEN];
        if kind == Kind::Observation {
            if let Some((list, count)) = self.list(&mut packed) {
                let header = Header { minor: MINOR, key_ref: self.cfg.key_ref, boot: self.boot, seq: self.seq, time: oldest.time };
                let fits = encode(&Record { header, body: Body::Observation(list) }, out).filter(|len| *len <= self.cfg.max_record as usize);
                if let Some(len) = fits {
                    self.head = (self.head + count) % N;
                    self.len -= count;
                    self.stats.observations_sent = self.stats.observations_sent.saturating_add(count as u64);
                    self.stats.lists_sent = self.stats.lists_sent.saturating_add(1);
                    let seq = self.seq;
                    self.seq = self.seq.saturating_add(1);
                    self.tokens_u -= TOKEN;
                    self.stats.records_sent = self.stats.records_sent.saturating_add(1);
                    return Poll::Record { len, kind, seq };
                }
            }
        }
        let (time, body) = match kind {
            Kind::Boot => (
                now,
                Body::Boot(BootReport {
                    firmware_version: self.firmware.version,
                    version_counter: self.firmware.version_counter,
                    measurement: self.firmware.measurement,
                    reason: self.reason,
                }),
            ),
            Kind::Update => match self.update {
                Some(status) => (now, Body::Update(status)),
                None => return Poll::Idle,
            },
            Kind::Health => match self.health {
                Some(health) => (now, Body::Health(health)),
                None => return Poll::Idle,
            },
            Kind::Heartbeat => (now, Body::Heartbeat(Heartbeat { dropped: self.stats.dropped, buffered: self.len as u16 })),
            Kind::Observation => (oldest.time, Body::Observation(oldest.observation())),
        };
        let header = Header { minor: MINOR, key_ref: self.cfg.key_ref, boot: self.boot, seq: self.seq, time };
        let Some(len) = encode(&Record { header, body }, out) else {
            return Poll::Unwritable;
        };

        match kind {
            Kind::Boot => self.boot_sent = true,
            Kind::Update => self.update = None,
            Kind::Health => {
                self.health_due = false;
                self.health_sent_us = now.mono_us;
            }
            Kind::Heartbeat => {
                self.heartbeat_sent_us = Some(now.mono_us);
                self.probe = Some((self.seq, now.mono_us));
            }
            Kind::Observation => {
                self.head = (self.head + 1) % N;
                self.len -= 1;
                self.stats.observations_sent = self.stats.observations_sent.saturating_add(1);
            }
        }
        let seq = self.seq;
        self.seq = self.seq.saturating_add(1);
        self.tokens_u -= TOKEN;
        self.stats.records_sent = self.stats.records_sent.saturating_add(1);
        Poll::Record { len, kind, seq }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_buffer_is_as_large_as_its_slots_and_no_larger() {
        // On this host. A slot holds a whole message, so its size is set by MAX_MESSAGE.
        let slot = core::mem::size_of::<Held>();
        println!("a slot is {slot} bytes; a unit with 64 is {} bytes", core::mem::size_of::<Unit<64>>());
        assert!((MAX_MESSAGE..=320).contains(&slot), "{slot}");
        let grows_by = core::mem::size_of::<Unit<65>>() - core::mem::size_of::<Unit<64>>();
        assert_eq!(grows_by, slot);
    }

    /// The node's own clock lasts as long as the channel it was given over: a date lasts on.
    #[test]
    fn a_nodes_clock_from_an_earlier_channel_is_never_stated() {
        let cfg = Config { key_ref: 9, max_record: 320, rate_per_s: 100, burst: 100, heartbeat_period_us: 1_000_000, health_period_us: 9_000_000, bursts_per_record: 1 };
        let tables = Tables { band_plans: 1, gain_modes: 1, max_round_trip_us: 50_000, drift_ppm: 150 };
        let on = |source, mono_us| UnitTime { mono_us, wall_us: Some(mono_us + 7), uncertainty_us: Some(40), source };
        let detail = Detail::Aggregate { peak_cdb: -5_000, occupancy_pm: 1 };
        let seen = Observation { gain: 0, uncertainty_cdb: 1, centre_khz: 868_300, width_khz: 200, window_us: 1, value_cdb: -7_000, unit: sensor_ingest::Unit::CentiDbfs, detail };
        let sent = |u: &mut Unit<8>, now: UnitTime| {
            let (mut out, mut got) = ([0u8; MAX_RECORD], Vec::new());
            while let Poll::Record { len, kind, seq } = u.poll(now, &mut out) {
                got.push((kind, seq, sensor_ingest::decode(&out[..len]).unwrap().header.time));
            }
            got
        };
        for source in [TimeSource::Node, TimeSource::Sntp] {
            let keeps = source != TimeSource::Node;
            let given = |t: UnitTime| if keeps { t } else { undated(t.mono_us) };
            let mut u = Unit::<8>::new(cfg, Firmware { version: 1, version_counter: 1, measurement: [1; 32] }, 1, Reason::PowerOn, 0).unwrap();
            u.link_up();
            // before the node gave it on this channel, whatever the caller says
            let first = sent(&mut u, on(source, 10));
            assert!(!first.is_empty() && first.iter().all(|r| r.2 == given(on(source, 10))), "{first:?}");
            let beat = first.iter().find(|r| r.0 == Kind::Heartbeat).unwrap().1;
            let order = Order::Time { echo_seq: beat, wall_us: 5_000, uncertainty_us: 3, source };
            let mut wire = [0u8; sensor_command::MAX_COMMAND];
            let header = sensor_command::Header { minor: 0, key_ref: 9, boot: 1, seq: 1 };
            let n = sensor_command::encode(&Command { header, order }, &mut wire).unwrap();
            assert!(matches!(u.on_command(&tables, &wire[..n], 1_010), Ok(Action::SetTime(f)) if f.source == source && f.wall_us == 5_500));
            // now it is stated
            u.observe(on(source, 20), &seen);
            assert_eq!(sent(&mut u, on(source, 30)).iter().map(|r| r.2).collect::<Vec<_>>(), [on(source, 20)]);
            // held while the link is away, and sent over the next channel
            u.observe(on(source, 40), &seen);
            u.link_down();
            u.observe(on(source, 50), &seen);
            u.link_up();
            u.observe(on(source, 60), &seen);
            let held: Vec<_> = sent(&mut u, on(source, 70)).iter().filter(|r| r.0 == Kind::Observation).map(|r| r.2).collect();
            assert_eq!(held, [40, 50, 60].map(|t| given(on(source, t))));
        }
    }

    /// A record with a list of bursts spends as much of the rate as any other.
    #[test]
    fn a_list_of_bursts_is_held_to_the_rate_and_takes_a_number() {
        let cfg = Config { key_ref: 7, max_record: 320, rate_per_s: 1, burst: 3, heartbeat_period_us: 60_000_000, health_period_us: 60_000_000, bursts_per_record: 2 };
        let firmware = Firmware { version: 1, version_counter: 1, measurement: [0; MEASUREMENT_LEN] };
        let time = |mono_us| UnitTime { mono_us, wall_us: Some(1), uncertainty_us: Some(1), source: TimeSource::Sntp };
        let mut unit = Unit::<8>::new(cfg, firmware, 1, Reason::PowerOn, 0).unwrap();
        assert!(!unit.linked());
        unit.link_up();
        assert!(unit.linked());
        let mut out = [0u8; MAX_RECORD];
        for (seq, kind) in [(0, Kind::Boot), (1, Kind::Heartbeat)] {
            assert_eq!(unit.next_seq(), seq);
            assert!(matches!(unit.poll(time(1_000), &mut out), Poll::Record { kind: k, seq: s, .. } if (k, s) == (kind, seq)));
        }
        for n in 0..6 {
            let burst = Observation {
                gain: 1,
                uncertainty_cdb: 0,
                centre_khz: 868_250,
                width_khz: 200,
                window_us: 2_000,
                value_cdb: -6_000,
                unit: sensor_ingest::Unit::CentiDbm,
                detail: Detail::Burst { offset_us: 300, duration_us: 1_000 },
            };
            assert_eq!(unit.observe(time(1_000 + n * 4_000), &burst), Observed::Held);
        }
        // three records at once were allowed and two have gone: one list, and no more
        assert!(matches!(unit.poll(time(30_000), &mut out), Poll::Record { kind: Kind::Observation, seq: 2, .. }));
        assert_eq!((unit.stats().lists_sent, unit.buffered(), unit.next_seq()), (1, 4, 3));
        assert_eq!(unit.poll(time(30_000), &mut out), Poll::Idle);
        // one more for each second after that
        assert!(matches!(unit.poll(time(1_100_000), &mut out), Poll::Record { seq: 3, .. }));
        assert_eq!(unit.poll(time(1_100_000), &mut out), Poll::Idle);
        unit.link_down();
        assert!(!unit.linked());
    }
}
