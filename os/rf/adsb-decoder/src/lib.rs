// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # adsb-decoder
//!
//! Receive-only reader of what an aircraft broadcasts about itself on 1090 MHz: the
//! 112-bit extended squitter, and in it the airborne position report and the airborne
//! velocity report.
//!
//! Four steps, each of which can refuse:
//!
//! - [`pulses::Reader`] finds frames in samples of the band around 1090 MHz.
//! - [`read`] takes the 14 bytes of one frame as a receiver hands them over, checks the
//!   parity, and reads the message in it. Nothing is corrected: a frame whose parity
//!   does not hold is refused.
//! - A position report carries only the low bits of a position. [`cpr::global`] joins an
//!   even and an odd report into a place, and [`cpr::local`] reads one report beside a
//!   place known to be near. Both are done in whole numbers.
//! - [`track`] says when two places of one sender cannot both be true: an "implausible
//!   track", never more.
//!
//! ## What is read and what is not
//!
//! Read: the 24-bit address, the airborne position report (type codes 9 to 18 and 20 to
//! 22) and the airborne velocity report (type code 19, subtypes 1 to 4). Every other
//! message is named by its type code and not read. That includes the identification
//! message, which carries a call sign: no reader for it exists here.
//!
//! An aircraft's address is a broadcast identifier. A private aircraft's can lead to its
//! owner, so what is kept of it downstream, and in what form, follows the rules for
//! Remote ID identifiers. This crate keeps nothing and builds no record.
//!
//! ## Where the layout was read
//!
//! Read on 2026-12-27. No code was ported; the sources are prose, tables and equations.
//!
//! - Annex 10 to the Convention on International Civil Aviation, Volume III (pages of
//!   Amendment 77: the message tables and the compact position reporting equations) and
//!   Volume IV, fourth edition 2007 (the frame, the parity, the altitude code), as
//!   copies held by a university library, not from the publisher. These are the formats
//!   called version 0 and 1.
//! - "The 1090 Megahertz Riddle", second edition, an open-access book by Junzi Sun. It
//!   agrees with the Annex on every field read here and adds what the Annex copies do
//!   not state: see the notes on single-source figures below.
//! - Two papers from NASA Langley on the position coding, for the special cases of the
//!   zone count and for the encoding used by this crate's tests.
//!
//! The documents that define the current formats (ICAO Doc 9871, RTCA DO-260B) were not
//! read: they are sold, and no copy was found.
//!
//! The pulses of a frame ([`pulses`]) were read on 2026-12-29, in a state's publication
//! of Volume IV with Amendment 92 (3.1.2.2.5.1), in FAA Order 6365.1A of 1983 (2.3.5.2)
//! and in the same book. The three agree.
//!
//! Figures that rest on one source: that a height in type codes 20 to 22 is the whole
//! 12-bit field in metres; that a longitude of 180° or more has 360° taken off. Where
//! the sources differ, the Annex is followed: a difference of 127 between the two
//! altitudes means "more than 3137.5 ft", which the book reads as "not available".
//!
//! `no_std`, no heap, no floating point. Not validated against a receiver.

pub mod cpr;
pub mod places;
pub mod pulses;

/// The check on two reports of one sender, from [`track_check`], with a place in the
/// unit this crate hands on.
pub mod track {
    pub use track_check::{metres_at_least, verdict, Limits, Verdict, RADIUS_LOW_M};

    /// Latitude and longitude are handed on in this many units to the degree.
    pub const UNITS_PER_DEGREE: i64 = 10_000_000;
    /// A decoded place in that unit.
    pub type Place = track_check::Place<UNITS_PER_DEGREE>;

    pub use track_check::several::{Refused, Setup, Stats, Step};
    /// The last place of up to `N` senders, and how many had an implausible step within
    /// a set time: `track_check::several`, in the unit of these places.
    pub type Tracker<const N: usize> = track_check::several::Tracker<N, UNITS_PER_DEGREE>;
    /// What the tracker is handed for one place: see [`crate::places::sighting`].
    pub type Sighting = track_check::several::Report<UNITS_PER_DEGREE>;
}

#[cfg(test)]
mod tests;

/// A frame is this long: 112 bits.
pub const FRAME_BYTES: usize = 14;

/// The generator of the parity, as the sources give it: x²⁴ + x²³ + … + x¹² + x¹⁰ + x³ + 1.
pub const GENERATOR: u32 = 0x1FF_F409;

/// The parity of `data`: the remainder of the data with 24 zero bits after it, divided
/// by [`GENERATOR`]. For the first 11 bytes of a frame this is what its last 3 bytes
/// must be.
pub fn parity(data: &[u8]) -> u32 {
    let mut rest: u32 = 0;
    for byte in data {
        rest ^= (*byte as u32) << 16;
        for _ in 0..8 {
            rest <<= 1;
            if rest & (1 << 24) != 0 {
                rest ^= GENERATOR;
            }
        }
    }
    rest
}

/// The remainder of a whole frame divided by the generator. Zero for a frame received
/// as an extended squitter was sent.
pub fn remainder(frame: &[u8; FRAME_BYTES]) -> u32 {
    parity(&frame[..11]) ^ ((frame[11] as u32) << 16 | (frame[12] as u32) << 8 | frame[13] as u32)
}

/// Why a frame was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Not 14 bytes.
    Length { bytes: usize },
    /// Not a broadcast read here: a downlink format other than 17 and 18, or format 18
    /// with a control field other than 0, where the address is not an aircraft's own or
    /// the message is a ground station's. `control` is the three bits after the format.
    NotRead { downlink_format: u8, control: u8 },
    /// The parity does not hold. Nothing is corrected.
    Parity,
}

/// Who sent an extended squitter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sender {
    /// A transponder (downlink format 17), with the capability field it sent, 0 to 7.
    Transponder { capability: u8 },
    /// A device that is not a transponder, reporting its own address (format 18,
    /// control field 0).
    Other,
}

/// One extended squitter with its parity checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Squitter {
    /// The sender's 24-bit address.
    pub address: u32,
    pub sender: Sender,
    pub message: Message,
}

/// The message in an extended squitter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    AirbornePosition(AirbornePosition),
    AirborneVelocity(AirborneVelocity),
    /// Any other message, named and not read: among them identification (type codes 1
    /// to 4), position on the surface (5 to 8), and type code 19 with a subtype the
    /// sources reserve.
    Other { type_code: u8 },
}

/// The altitude field of a position report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Altitude {
    /// Pressure altitude in steps of 25 ft, from −1000 to 50 175 ft.
    Feet(i32),
    /// Pressure altitude in the older code of 100 ft steps. Handed on as the 12 bits
    /// sent and not decoded.
    Coded100 { bits: u16 },
    /// All twelve bits zero in a report of pressure altitude: not available.
    NotAvailable,
    /// Height above the ellipsoid from a navigation receiver (type codes 20 to 22),
    /// metres. One source gives the unit; see the top of this file.
    HeightMetres(u16),
}

/// An airborne position report. The place itself is in `coded` and needs [`cpr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AirbornePosition {
    /// 9 to 18, or 20 to 22. It grades the report's accuracy; it is handed on unread.
    pub type_code: u8,
    /// 0 none, 1 permanent alert, 2 temporary alert, 3 special position identification.
    pub surveillance: u8,
    /// Bit 8 of the message: "single antenna" in the formats read at the sources, and
    /// used otherwise in the current one. Handed on unread.
    pub bit_8: bool,
    pub altitude: Altitude,
    /// The time of applicability is tied to UTC.
    pub utc: bool,
    pub coded: cpr::Coded,
}

/// One component of velocity over the ground, knots. East and north are positive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Component {
    Knots(i16),
    /// The field is full: more than this many knots that way (1021 or 4086 by magnitude).
    MoreThan(i16),
    NotAvailable,
}

/// A speed through the air, knots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Airspeed {
    Knots(u16),
    /// The field is full: more than this many knots.
    MoreThan(u16),
    NotAvailable,
}

/// How the aircraft moves, by the subtype of the report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motion {
    /// Subtypes 1 and 2: velocity over the ground.
    OverGround { east: Component, north: Component },
    /// Subtypes 3 and 4: heading and airspeed. `heading` is magnetic, in 1024ths of a
    /// turn from north, when the report says it has one.
    ThroughAir { heading: Option<u16>, true_airspeed: bool, airspeed: Airspeed },
}

impl Motion {
    /// The speed over the ground, whole knots rounded down, when both components are
    /// measurements.
    pub fn ground_speed_knots(&self) -> Option<u16> {
        match self {
            Motion::OverGround { east: Component::Knots(e), north: Component::Knots(n) } => {
                Some(((*e as i32 * *e as i32 + *n as i32 * *n as i32) as u32).isqrt() as u16)
            }
            _ => None,
        }
    }
}

/// A rate of climb, feet a minute, up positive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerticalRate {
    FeetPerMinute(i32),
    /// The field is full: more than 32 608 ft/min that way.
    MoreThan(i32),
    NotAvailable,
}

/// The navigation receiver's altitude less the pressure altitude, feet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Difference {
    Feet(i16),
    /// The field is full: more than 3137 ft that way.
    MoreThan(i16),
    NotAvailable,
}

/// An airborne velocity report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AirborneVelocity {
    /// 1 to 4. Subtypes 2 and 4 count speed in steps of 4 knots.
    pub subtype: u8,
    pub intent_change: bool,
    /// Bit 10 of the message: "IFR capability" in the formats read at the sources.
    pub bit_10: bool,
    /// Bits 11 to 13: the grade of the velocity's accuracy, 0 to 7, handed on unread.
    pub uncertainty: u8,
    pub motion: Motion,
    pub vertical_rate: VerticalRate,
    /// The vertical rate comes from pressure, not from a navigation receiver.
    pub vertical_rate_from_pressure: bool,
    pub height_difference: Difference,
}

/// The bits `first..=last` of a 56-bit message, numbered from 1 as the sources' tables do.
fn field(me: u64, first: u32, last: u32) -> u32 {
    ((me >> (56 - last)) & ((1u64 << (last + 1 - first)) - 1)) as u32
}

fn airborne_position(me: u64, type_code: u8) -> AirbornePosition {
    let bits = field(me, 9, 20) as u16;
    let altitude = if type_code >= 20 {
        Altitude::HeightMetres(bits)
    } else if bits == 0 {
        Altitude::NotAvailable
    } else if bits & 0x010 != 0 {
        // the eighth of the twelve bits set: steps of 25 ft, counted by the other eleven
        let n = ((bits >> 5) << 4 | bits & 0x00F) as i32;
        Altitude::Feet(25 * n - 1000)
    } else {
        Altitude::Coded100 { bits }
    };
    AirbornePosition {
        type_code,
        surveillance: field(me, 6, 7) as u8,
        bit_8: field(me, 8, 8) == 1,
        altitude,
        utc: field(me, 21, 21) == 1,
        coded: cpr::Coded { odd: field(me, 22, 22) == 1, lat: field(me, 23, 39), lon: field(me, 40, 56) },
    }
}

fn airborne_velocity(me: u64, subtype: u8) -> AirborneVelocity {
    // subtypes 2 and 4 are the supersonic ones
    let (step, full): (i16, i16) = if matches!(subtype, 2 | 4) { (4, 4086) } else { (1, 1021) };
    let component = |value: u32, negative: bool| {
        let sign: i16 = if negative { -1 } else { 1 };
        match value {
            0 => Component::NotAvailable,
            1023 => Component::MoreThan(sign * full),
            v => Component::Knots(sign * (v as i16 - 1) * step),
        }
    };
    let motion = if subtype <= 2 {
        // bit 14 set is west, bit 25 set is south
        Motion::OverGround { east: component(field(me, 15, 24), field(me, 14, 14) == 1), north: component(field(me, 26, 35), field(me, 25, 25) == 1) }
    } else {
        let airspeed = match field(me, 26, 35) {
            0 => Airspeed::NotAvailable,
            1023 => Airspeed::MoreThan(full as u16),
            v => Airspeed::Knots((v as u16 - 1) * step as u16),
        };
        Motion::ThroughAir { heading: (field(me, 14, 14) == 1).then_some(field(me, 15, 24) as u16), true_airspeed: field(me, 25, 25) == 1, airspeed }
    };
    let down = field(me, 37, 37) == 1;
    let vertical_rate = match field(me, 38, 46) as i32 {
        0 => VerticalRate::NotAvailable,
        511 => VerticalRate::MoreThan(if down { -32_608 } else { 32_608 }),
        v => VerticalRate::FeetPerMinute(if down { -64 * (v - 1) } else { 64 * (v - 1) }),
    };
    let below = field(me, 49, 49) == 1;
    let height_difference = match field(me, 50, 56) as i16 {
        0 => Difference::NotAvailable,
        127 => Difference::MoreThan(if below { -3_137 } else { 3_137 }),
        v => Difference::Feet(if below { -25 * (v - 1) } else { 25 * (v - 1) }),
    };
    AirborneVelocity {
        subtype,
        intent_change: field(me, 9, 9) == 1,
        bit_10: field(me, 10, 10) == 1,
        uncertainty: field(me, 11, 13) as u8,
        motion,
        vertical_rate,
        vertical_rate_from_pressure: field(me, 36, 36) == 1,
        height_difference,
    }
}

/// Reads one frame: 14 bytes, the first bit sent being the high bit of the first byte.
pub fn read(frame: &[u8]) -> Result<Squitter, FrameError> {
    let frame: &[u8; FRAME_BYTES] = frame.try_into().map_err(|_| FrameError::Length { bytes: frame.len() })?;
    let (downlink_format, control) = (frame[0] >> 3, frame[0] & 0x07);
    if !matches!(downlink_format, 17 | 18) {
        return Err(FrameError::NotRead { downlink_format, control });
    }
    if remainder(frame) != 0 {
        return Err(FrameError::Parity);
    }
    let sender = match (downlink_format, control) {
        (17, capability) => Sender::Transponder { capability },
        (_, 0) => Sender::Other,
        _ => return Err(FrameError::NotRead { downlink_format, control }),
    };
    let address = (frame[1] as u32) << 16 | (frame[2] as u32) << 8 | frame[3] as u32;
    let me = frame[4..11].iter().fold(0u64, |me, byte| me << 8 | *byte as u64);
    let type_code = field(me, 1, 5) as u8;
    let message = match (type_code, field(me, 6, 8) as u8) {
        (9..=18 | 20..=22, _) => Message::AirbornePosition(airborne_position(me, type_code)),
        (19, subtype @ 1..=4) => Message::AirborneVelocity(airborne_velocity(me, subtype)),
        _ => Message::Other { type_code },
    };
    Ok(Squitter { address, sender, message })
}
