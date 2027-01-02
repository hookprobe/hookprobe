// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # sensor-command
//!
//! The commands a node may send a sensor unit, as bytes. The telemetry contract
//! (`docs/hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md`, section 5, version 0) lists
//! six and says what they may be: "Commands are bounded values or indexes. There is no
//! command that writes memory, sets an arbitrary register or supplies logic."
//!
//! | Command | [`Order`] | What it carries |
//! |---|---|---|
//! | Select a band plan | [`Order::BandPlan`] | An index into a table inside the signed image |
//! | Select a gain mode | [`Order::GainMode`] | A mode number |
//! | Request self-test | [`Order::SelfTest`] | Nothing |
//! | Offer an update image | [`Order::OfferUpdate`] | A version counter, a length and a measurement |
//! | Restart | [`Order::Restart`] | Nothing |
//! | Time synchronisation | [`Order::Time`] | The node's time, and which of the unit's records it answers |
//!
//! [`decode`] is the unit's reader and [`encode`] the node's writer. [`Issuer`] numbers
//! a node's commands for one sensor.
//!
//! **The layout is a proposal**, as the record layout in `sensor-ingest` is: the
//! contract names the commands and fixes no bytes. No unit exists.
//!
//! ## Layout, version 0
//!
//! Little-endian. A 24-byte header, then the body.
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | Major version (0) |
//! | 1 | 1 | Minor version |
//! | 2 | 1 | Type (1 band plan, 2 gain mode, 3 self-test, 4 offer update, 5 restart, 6 time) |
//! | 3 | 1 | Reserved, zero |
//! | 4 | 4 | The key reference of the sensor it is for |
//! | 8 | 4 | The boot of the unit it is for |
//! | 12 | 8 | Command number, counted from zero within that boot |
//! | 20 | 2 | Body length |
//! | 22 | 2 | Reserved, zero |
//!
//! | Type | Body |
//! |---|---|
//! | Band plan | index (1), reserved (3) |
//! | Gain mode | mode (1), reserved (3) |
//! | Self-test | none |
//! | Offer update | version counter (4), image length in bytes (4, not zero), measurement (32) |
//! | Restart | none |
//! | Time | the sequence number of the record answered (8), common time in microseconds since the Unix epoch, or with source 6 the node's monotonic time (8, not zero), its uncertainty in microseconds (4, not all ones), source (1: 1 RTC, 2 SNTP, 3 PTP, 4 GNSS, 5 the owner, 6 the node's own clock), reserved (3) |
//!
//! A command is one datagram: its length is the header's and the body's and nothing
//! more. A minor version above the one known here may have used the reserved bytes and
//! lengthened a body, so those two checks are not made for it. An unknown major version
//! is refused, as the contract asks of the node for records.
//!
//! ## Not here
//!
//! - **Whether to obey.** A command that reads well may still name a band plan the
//!   image does not hold, or an older boot. The unit decides that (`sensor-unit`).
//! - **The secure channel.** Commands come and go as plain bytes for the channel to
//!   seal and open.
//! - **The image.** An offer names an image. How its bytes reach the unit is not
//!   defined in the contract and not here (`image-fetch` proposes a way); the unit verifies the image itself.
//!
//! `no_std`, no heap, no floating point.

pub use sensor_ingest::{TimeSource, MEASUREMENT_LEN};

pub const MAJOR: u8 = 0;
pub const MINOR: u8 = 0;
pub const HEADER_LEN: usize = 24;
/// The longest command of the minor version known here.
pub const MAX_COMMAND: usize = HEADER_LEN + 8 + MEASUREMENT_LEN;
/// The longest datagram [`decode`] reads, so that a later minor version has room.
pub const MAX_DATAGRAM: usize = 128;

/// What every command states about itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub minor: u8,
    /// The key reference of the sensor the command is for.
    pub key_ref: u32,
    /// The boot of the unit the command is for.
    pub boot: u32,
    /// The command's number within that boot.
    pub seq: u64,
}

/// What a command asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// Use the band plan at this index of the table inside the signed image.
    BandPlan { index: u8 },
    GainMode { mode: u8 },
    SelfTest,
    /// An image exists with this version counter, length and measurement.
    OfferUpdate { version_counter: u32, length: u32, measurement: [u8; MEASUREMENT_LEN] },
    Restart,
    /// The node's answer to the unit's record numbered `echo_seq`: when the node wrote
    /// this, common time was `wall_us`, to within `uncertainty_us`. `source` is never
    /// [`TimeSource::None`].
    ///
    /// With [`TimeSource::Node`] it is the node's own monotonic clock instead (ADR 0101
    /// D6): a node needs no date to give its units a time they can be compared by. The unit
    /// holds it only as long as the channel it came over, so a node that started again is
    /// never read on its old clock. A node hands out this or a date, and always the same.
    Time { echo_seq: u64, wall_us: u64, uncertainty_us: u32, source: TimeSource },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Command {
    pub header: Header,
    pub order: Order,
}

/// The part of a command that could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The stated body length is not the datagram's, or not the type's.
    Length,
    /// A reserved byte is not zero.
    Reserved,
    Update,
    Time,
}

/// Why [`decode`] did not read a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Shorter than a header.
    Truncated,
    /// Longer than [`MAX_DATAGRAM`].
    TooLarge { len: usize },
    UnknownVersion { major: u8 },
    UnknownType { kind: u8 },
    Malformed(Field),
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    (u32_at(b, at) as u64) | ((u32_at(b, at + 4) as u64) << 32)
}

fn source_of(wire: u8) -> Option<TimeSource> {
    match wire {
        1 => Some(TimeSource::Rtc),
        2 => Some(TimeSource::Sntp),
        3 => Some(TimeSource::Ptp),
        4 => Some(TimeSource::Gnss),
        5 => Some(TimeSource::Owner),
        6 => Some(TimeSource::Node),
        _ => None,
    }
}

fn source_wire(source: TimeSource) -> Option<u8> {
    match source {
        TimeSource::None => None,
        TimeSource::Rtc => Some(1),
        TimeSource::Sntp => Some(2),
        TimeSource::Ptp => Some(3),
        TimeSource::Gnss => Some(4),
        TimeSource::Owner => Some(5),
        TimeSource::Node => Some(6),
    }
}

/// Reads one command from one datagram. Bounded work: every length is checked before
/// it is used, and nothing is copied but the measurement of an offer.
pub fn decode(bytes: &[u8]) -> Result<Command, Refusal> {
    if bytes.len() < HEADER_LEN {
        return Err(Refusal::Truncated);
    }
    if bytes.len() > MAX_DATAGRAM {
        return Err(Refusal::TooLarge { len: bytes.len() });
    }
    if bytes[0] != MAJOR {
        return Err(Refusal::UnknownVersion { major: bytes[0] });
    }
    let minor = bytes[1];
    // A later minor version may have used the reserved bytes and lengthened a body.
    #[allow(clippy::absurd_extreme_comparisons)]
    let strict = minor <= MINOR;
    let kind = bytes[2];
    let body = &bytes[HEADER_LEN..];
    if u16_at(bytes, 20) as usize != body.len() {
        return Err(Refusal::Malformed(Field::Length));
    }
    if strict && (bytes[3] != 0 || u16_at(bytes, 22) != 0) {
        return Err(Refusal::Malformed(Field::Reserved));
    }
    let sized = |len: usize| if body.len() == len || (!strict && body.len() > len) { Ok(()) } else { Err(Refusal::Malformed(Field::Length)) };
    let zero = |range: core::ops::Range<usize>| {
        if strict && body[range].iter().any(|b| *b != 0) {
            Err(Refusal::Malformed(Field::Reserved))
        } else {
            Ok(())
        }
    };
    let order = match kind {
        1 => {
            sized(4)?;
            zero(1..4)?;
            Order::BandPlan { index: body[0] }
        }
        2 => {
            sized(4)?;
            zero(1..4)?;
            Order::GainMode { mode: body[0] }
        }
        3 => {
            sized(0)?;
            Order::SelfTest
        }
        4 => {
            sized(8 + MEASUREMENT_LEN)?;
            let length = u32_at(body, 4);
            if length == 0 {
                return Err(Refusal::Malformed(Field::Update));
            }
            let mut measurement = [0u8; MEASUREMENT_LEN];
            measurement.copy_from_slice(&body[8..8 + MEASUREMENT_LEN]);
            Order::OfferUpdate { version_counter: u32_at(body, 0), length, measurement }
        }
        5 => {
            sized(0)?;
            Order::Restart
        }
        6 => {
            sized(24)?;
            zero(21..24)?;
            let (wall_us, uncertainty_us) = (u64_at(body, 8), u32_at(body, 16));
            let source = source_of(body[20]).ok_or(Refusal::Malformed(Field::Time))?;
            if wall_us == 0 || uncertainty_us == u32::MAX {
                return Err(Refusal::Malformed(Field::Time));
            }
            Order::Time { echo_seq: u64_at(body, 0), wall_us, uncertainty_us, source }
        }
        _ => return Err(Refusal::UnknownType { kind }),
    };
    Ok(Command { header: Header { minor, key_ref: u32_at(bytes, 4), boot: u32_at(bytes, 8), seq: u64_at(bytes, 12) }, order })
}

/// Writes a command into `out` and answers its length. `None` if `out` is too short or
/// the command is one [`decode`] would not read back as it is: nothing leaves the node
/// that the unit would refuse to read.
pub fn encode(command: &Command, out: &mut [u8]) -> Option<usize> {
    let mut body = [0u8; 8 + MEASUREMENT_LEN];
    let (kind, body_len) = match command.order {
        Order::BandPlan { index } => {
            body[0] = index;
            (1u8, 4usize)
        }
        Order::GainMode { mode } => {
            body[0] = mode;
            (2, 4)
        }
        Order::SelfTest => (3, 0),
        Order::OfferUpdate { version_counter, length, measurement } => {
            body[0..4].copy_from_slice(&version_counter.to_le_bytes());
            body[4..8].copy_from_slice(&length.to_le_bytes());
            body[8..].copy_from_slice(&measurement);
            (4, 8 + MEASUREMENT_LEN)
        }
        Order::Restart => (5, 0),
        Order::Time { echo_seq, wall_us, uncertainty_us, source } => {
            body[0..8].copy_from_slice(&echo_seq.to_le_bytes());
            body[8..16].copy_from_slice(&wall_us.to_le_bytes());
            body[16..20].copy_from_slice(&uncertainty_us.to_le_bytes());
            body[20] = source_wire(source)?;
            (6, 24)
        }
    };
    let len = HEADER_LEN + body_len;
    let slot = out.get_mut(..len)?;
    slot[0] = MAJOR;
    slot[1] = command.header.minor;
    slot[2] = kind;
    slot[3] = 0;
    slot[4..8].copy_from_slice(&command.header.key_ref.to_le_bytes());
    slot[8..12].copy_from_slice(&command.header.boot.to_le_bytes());
    slot[12..20].copy_from_slice(&command.header.seq.to_le_bytes());
    slot[20..22].copy_from_slice(&(body_len as u16).to_le_bytes());
    slot[22..24].copy_from_slice(&[0, 0]);
    slot[HEADER_LEN..].copy_from_slice(&body[..body_len]);
    (decode(slot) == Ok(*command)).then_some(len)
}

/// What a node last asked of a sensor's configuration, to compare with what the
/// sensor's health records state (condition OP-13 of the evidence schema: "sensor
/// configuration differs from the commanded one").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Wanted {
    pub band_plan: Option<u8>,
    pub gain_mode: Option<u8>,
}

impl Wanted {
    /// Whether a health record that states this band plan and gain mode differs from
    /// what was asked. Nothing asked, nothing differs.
    pub fn differs(&self, band_plan: u8, gain_mode: u8) -> bool {
        self.band_plan.is_some_and(|w| w != band_plan) || self.gain_mode.is_some_and(|w| w != gain_mode)
    }
}

/// A node's commands to one sensor: numbered from zero within each boot of the unit,
/// so that the unit can refuse one it has taken before and one meant for a boot that
/// is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Issuer {
    key_ref: u32,
    boot: Option<u32>,
    next: u64,
    wanted: Wanted,
}

impl Issuer {
    pub fn new(key_ref: u32) -> Self {
        Issuer { key_ref, boot: None, next: 0, wanted: Wanted::default() }
    }

    /// The next command for the unit's boot `boot`, as the node's table of sensors
    /// states it. A boot not seen before starts the numbers again. `None` when the
    /// numbers of this boot are used up.
    pub fn command(&mut self, boot: u32, order: Order) -> Option<Command> {
        if self.boot != Some(boot) {
            self.boot = Some(boot);
            self.next = 0;
        }
        let seq = self.next;
        self.next = seq.checked_add(1)?;
        match order {
            Order::BandPlan { index } => self.wanted.band_plan = Some(index),
            Order::GainMode { mode } => self.wanted.gain_mode = Some(mode),
            _ => {}
        }
        Some(Command { header: Header { minor: MINOR, key_ref: self.key_ref, boot, seq }, order })
    }

    /// What was last asked of the configuration. A unit that starts again comes up with
    /// the configuration in its image, so what was asked before may have to be asked
    /// again: this keeps it for that.
    pub fn wanted(&self) -> Wanted {
        self.wanted
    }
}

#[cfg(test)]
mod tests;
