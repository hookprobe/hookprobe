// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # adsl-decoder
//!
//! Receive-only reader of what light aircraft, gliders, parachutists and some drones
//! broadcast about themselves near 868 MHz: ADS-L 4 SRD860, the format the European
//! Union Aviation Safety Agency publishes so that anyone can receive it.
//!
//! - [`signal::Reader`] finds packets in samples of one channel (868.2 or 868.4 MHz).
//! - [`read`] takes the bytes of one packet, checks the 24-bit check sequence, undoes the
//!   scrambling and reads the traffic report. Nothing is corrected: a packet whose check
//!   sequence does not hold is refused.
//! - [`track`] says when two places of one sender cannot both be true: an "implausible
//!   track", never more.
//!
//! ## What is read and what is not
//!
//! Read: the sender's address and the traffic report (payload type 2). Every other payload
//! is named by its number and not read. Among them are the relayed traffic and weather a
//! ground station sends, and the payload set aside for the identification of drones, which
//! the document leaves for later.
//!
//! **Scrambled is not encrypted.** The document has every sender scramble its packet under
//! a key of 32 zero bits, printed in the document, so that one wrong bit spoils the whole.
//! That is undone here. It sets two key numbers aside for encryption in a later version. A
//! packet that names one of those is refused and not tried: no key is held, and there is no
//! way to hand one in.
//!
//! A sender can choose a random address so as not to disclose who it is
//! ([`Sender::is_random`]). Any other address can lead to an owner. What is kept of either
//! downstream follows the rules for Remote ID identifiers. This crate keeps nothing and
//! builds no record.
//!
//! **A report is a claim.** A packet can carry a signature. Whether one was announced is
//! handed on ([`Packet::signed`]); it is not checked, and no key to check it with is known.
//!
//! ## Where the layout was read
//!
//! Read on 2027-01-01 at the publisher: "Technical Specification for ADS-L transmissions
//! using SRD-860 frequency band (ADS-L 4 SRD-860)", Issue 2 of 1 December 2025, and Issue
//! 1 of December 2022, which devices sold before then follow. The agency's site allows
//! reproduction with the source named; no code was taken from the document's examples.
//!
//! The two issues lay out the traffic report alike and differ in what a few values mean.
//! The packet says which issue it follows, and each is read by its own rules:
//!
//! | Field | Issue 1 (version 0) | Issue 2 (version 1) |
//! |---|---|---|
//! | no position | `0xFFFFFF` | `0x800000` |
//! | all ones in speed, altitude, rate of climb | the largest value | not available |
//! | key number 3 | reserved | not scrambled |
//! | aircraft categories 3, 6, 7, 14 to 17 | wider, or reserved | narrower |
//!
//! Where the document contradicts itself:
//!
//! - It gives the scrambled block of a traffic report as 6 words in one table. Its rule (a
//!   quarter of the block's length in bytes) and its layout (5 + 15 bytes) make 5. The rule
//!   is followed. **Until a packet from a real device has been read, that is a reading.**
//! - In its example of the bit order the last byte is printed as `0x55` and in bits as
//!   `11010101`. The bits follow from its rule.
//!
//! `no_std`, no heap, no floating point. Not validated against a receiver or a recording.

pub mod signal;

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
    /// What the tracker is handed for one report: see [`crate::Packet::sighting`].
    pub type Sighting = track_check::several::Report<UNITS_PER_DEGREE>;
}

#[cfg(test)]
mod tests;

/// The network header, the data and the check sequence of a traffic report, bytes: what
/// the length field before them says.
pub const TRAFFIC_LENGTH: u8 = 24;
/// The signature and its time, which follow a packet that announces them, bytes.
pub const SIGNATURE_BYTES: usize = 68;

const NETWORK_HEADER: usize = 1;
const CHECK_BYTES: usize = 3;
/// The most whole words a packet of 255 bytes can hold.
const MAX_WORDS: usize = (255 - NETWORK_HEADER - CHECK_BYTES) / 4;
/// The header of the data and the traffic report, in words.
const TRAFFIC_WORDS: usize = 5;
/// The header of the data, bits.
const HEADER_BITS: usize = 40;

/// Why a packet was not read. The first that applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not as many as the length field says, or too few for a header.
    Length,
    /// The error control is the one that can correct (Reed-Solomon). Not read here.
    ForwardCorrection,
    /// The check sequence does not hold. Nothing is corrected.
    CheckSequence,
    /// A version of the protocol later than Issue 2.
    Version(u8),
    /// A key number the issue it follows sets aside. Refused, and nothing is tried.
    Key(u8),
    /// The data is no whole number of words, or too short for its header.
    DataLength,
    /// It says it is a traffic report and is not as long as one.
    TrafficLength,
}

/// Who a packet says it is from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sender {
    /// Whose numbering the address is from, 0 to 63: 0 random, 5 ICAO, 6 to 8 three
    /// existing systems, 9 and up makers of devices, 1 to 4 reserved.
    pub table: u8,
    /// 24 bits.
    pub address: u32,
}

impl Sender {
    /// The sender chose not to disclose an identity. The address then lasts until the
    /// device is switched off.
    pub const fn is_random(&self) -> bool {
        self.table == 0
    }

    /// An aircraft's ICAO address, the one it would also send on 1090 MHz.
    pub const fn is_icao(&self) -> bool {
        self.table == 5
    }

    /// The table and the address in one number. For comparing only.
    const fn key(&self) -> u32 {
        (self.table as u32) << 24 | self.address
    }
}

/// One packet whose check sequence holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    /// 0 for Issue 1, 1 for Issue 2.
    pub version: u8,
    /// A signature was announced. It is not checked.
    pub signed: bool,
    pub sender: Sender,
    /// Sent again by somebody else on behalf of the sender.
    pub relayed: bool,
    pub message: Message,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    Traffic(Traffic),
    /// Any other payload, named and not read.
    Other { payload_type: u8 },
}

/// Where a report says its sender is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    At(track::Place),
    /// The sender says it has none.
    NotAvailable,
    /// The numbers sent are beyond a pole or beyond 180 degrees.
    OffGlobe,
}

/// A measured value, or why there is none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value<T> {
    Is(T),
    /// The field's last value before "not available": this much or more, or for a negative
    /// one this much or less.
    AtLimit(T),
    /// All ones. In Issue 1 that is the largest value, and no value is set aside for "not
    /// available"; it is not handed on as a measurement in either.
    NotAvailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlightState {
    Undefined,
    OnGround,
    Airborne,
    Reserved,
}

/// What a sender says it is, as far as both issues agree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    NotSaid,
    /// An aircraft with somebody on board, a parachutist among them.
    Crewed,
    /// A drone: the open, the specific or the certified category.
    Uncrewed,
    /// A model aircraft (Issue 2).
    Model,
    Reserved,
}

/// A traffic report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Traffic {
    /// When the position was measured, quarter seconds within a quarter of a minute: 0 to
    /// 59. `None` for the four values that are not to be used.
    pub quarter_seconds: Option<u8>,
    pub state: FlightState,
    /// 0 to 31, by the table of the issue the packet follows. See [`Traffic::kind`].
    pub category: u8,
    pub kind: Kind,
    /// 0 undefined, 1 none, 2 general, 3 medical, 4 no communications, 5 unlawful
    /// interference, 6 downed aircraft, 7 reserved. A claim, handed on as sent.
    pub emergency: u8,
    pub position: Position,
    /// Over the ground, quarters of a metre a second.
    pub speed_quarter_mps: Value<u16>,
    /// Above the WGS-84 ellipsoid, not above the sea or the ground, metres. The lowest
    /// value, -320, also stands for anything under it.
    pub altitude_m: Value<i32>,
    /// Up positive, eighths of a metre a second.
    pub climb_eighth_mps: Value<i16>,
    /// The way it moves, in 512ths of a turn from true north, clockwise. `None` when it
    /// does not move or its speed is not available.
    pub track_512: Option<u16>,
    /// The 15 bits that grade the sender's own accuracy and integrity, unread, the source
    /// integrity level in the lowest two.
    pub quality: u16,
}

/// The remainder of `data` divided by the generator of the check sequence, x²⁴ + x²³ + … +
/// x¹² + x¹⁰ + x³ + 1, with 24 zero bits after the data. The same as on 1090 MHz.
pub fn check_sequence(data: &[u8]) -> u32 {
    let mut rest = 0u32;
    for byte in data {
        rest ^= (*byte as u32) << 16;
        for _ in 0..8 {
            rest = if rest & 0x80_0000 != 0 { rest << 1 ^ 0x1FF_F409 } else { rest << 1 };
        }
    }
    rest
}

/// Undoes the scrambling (XXTEA, six rounds, a key of zeros). `words` are at least two.
fn unscramble(words: &mut [u32]) {
    const STEP: u32 = 0x9E37_79B9;
    let n = words.len();
    for round in (1..=6u32).rev() {
        let sum = STEP.wrapping_mul(round);
        for at in (0..n).rev() {
            let (before, after) = (words[(at + n - 1) % n], words[(at + 1) % n]);
            // the key's words would be added to `before` in the last bracket; they are zero
            let mixed = ((before >> 5 ^ after << 2).wrapping_add(after >> 3 ^ before << 4)) ^ (sum ^ after).wrapping_add(before);
            words[at] = words[at].wrapping_sub(mixed);
        }
    }
}

/// `width` bits from bit `at` on, at most 32, the lowest bit of the first word being bit 0.
fn field(words: &[u32; TRAFFIC_WORDS], at: usize, width: usize) -> u32 {
    let low = words[at / 32] as u64;
    let high = words.get(at / 32 + 1).copied().unwrap_or(0) as u64;
    ((high << 32 | low) >> (at % 32) & ((1 << width) - 1)) as u32
}

/// A value with two bits of exponent over `bits` bits of base.
fn expanded(code: u32, bits: u32) -> u32 {
    let (exponent, base) = (code >> bits, code & ((1 << bits) - 1));
    ((1 << bits | base) << exponent) - (1 << bits)
}

/// A 24-bit number with a sign.
fn signed_24(code: u32) -> i64 {
    ((code << 8) as i32 >> 8) as i64
}

/// `code` divided by `per_degree`, in the unit of a place, to the nearest.
fn in_units(code: u32, per_degree: i64) -> i32 {
    let twice = 2 * signed_24(code) * track::UNITS_PER_DEGREE;
    (twice + per_degree).div_euclid(2 * per_degree) as i32
}

fn position(lat: u32, lon: u32, version: u8) -> Position {
    let none = if version == 0 { 0xFF_FFFF } else { 0x80_0000 };
    if lat == none || lon == none {
        return Position::NotAvailable;
    }
    let place = track::Place { lat: in_units(lat, 93_206), lon: in_units(lon, 46_603) };
    if place.is_on_globe() {
        Position::At(place)
    } else {
        Position::OffGlobe
    }
}

fn kind(category: u8, version: u8) -> Kind {
    match (category, version) {
        (0, _) => Kind::NotSaid,
        (1..=10, _) => Kind::Crewed,
        (11..=13, _) => Kind::Uncrewed,
        (14, 1) => Kind::Model,
        (15..=17, 1) => Kind::Crewed,
        _ => Kind::Reserved,
    }
}

fn traffic(words: &[u32; TRAFFIC_WORDS], version: u8) -> Traffic {
    let of = |at, width| field(words, HEADER_BITS + at, width);
    let quarter = of(0, 6) as u8;
    let category = of(8, 5) as u8;
    let speed = of(64, 8);
    let speed_quarter_mps = match speed {
        0xFF => Value::NotAvailable,
        0xFE => Value::AtLimit(expanded(speed, 6) as u16),
        _ => Value::Is(expanded(speed, 6) as u16),
    };
    let altitude = of(72, 14);
    let metres = expanded(altitude, 12) as i32 - 320;
    let altitude_m = match altitude {
        0x3FFF => Value::NotAvailable,
        0x3FFE | 0 => Value::AtLimit(metres),
        _ => Value::Is(metres),
    };
    let climb = of(86, 9);
    let size = expanded(climb & 0xFF, 6) as i16;
    let climb_eighth_mps = match climb {
        0x1FF => Value::NotAvailable,
        0x0FF => Value::AtLimit(size),
        0x1FE => Value::AtLimit(-size),
        _ if climb & 0x100 != 0 => Value::Is(-size),
        _ => Value::Is(size),
    };
    Traffic {
        quarter_seconds: (quarter < 60).then_some(quarter),
        state: match of(6, 2) {
            0 => FlightState::Undefined,
            1 => FlightState::OnGround,
            2 => FlightState::Airborne,
            _ => FlightState::Reserved,
        },
        category,
        kind: kind(category, version),
        emergency: of(13, 3) as u8,
        position: position(of(16, 24), of(40, 24), version),
        speed_quarter_mps,
        altitude_m,
        climb_eighth_mps,
        track_512: (!matches!(speed, 0 | 0xFF)).then_some(of(95, 9) as u16),
        quality: of(104, 15) as u16,
    }
}

/// Reads one packet as it is on air after the sync word: the length, then that many bytes.
/// The [`SIGNATURE_BYTES`] after them may be there or not when the packet announces them;
/// a receiver that goes by the length alone does not have them.
pub fn read(bytes: &[u8]) -> Result<Packet, Error> {
    let (length, rest) = bytes.split_first().ok_or(Error::Length)?;
    let length = *length as usize;
    if length <= NETWORK_HEADER + CHECK_BYTES || rest.len() < length {
        return Err(Error::Length);
    }
    let (packet, after) = rest.split_at(length);
    let announced = packet[0] >> 4 & 1 == 1;
    if !after.is_empty() && !(announced && after.len() == SIGNATURE_BYTES) {
        return Err(Error::Length);
    }
    read_network(packet)
}

/// Reads one packet without its length field: network header, data and check sequence.
/// These are also the 24 bytes between the fixed header and the last byte of a packet on
/// the slow channel at 869.525 MHz.
pub fn read_network(packet: &[u8]) -> Result<Packet, Error> {
    if !(NETWORK_HEADER + CHECK_BYTES + 1..=255).contains(&packet.len()) {
        return Err(Error::Length);
    }
    let header = packet[0];
    if header & 0x80 != 0 {
        return Err(Error::ForwardCorrection);
    }
    let (checked, sent) = packet.split_at(packet.len() - CHECK_BYTES);
    if check_sequence(checked) != u32::from_be_bytes([0, sent[0], sent[1], sent[2]]) {
        return Err(Error::CheckSequence);
    }
    let (version, key) = (header & 0x0F, header >> 5 & 3);
    if version > 1 {
        return Err(Error::Version(version));
    }
    let scrambled = match (key, version) {
        (0, _) => true,
        (3, 1) => false,
        _ => return Err(Error::Key(key)),
    };
    let (data, rest) = checked[NETWORK_HEADER..].as_chunks::<4>();
    // the header of the data is five bytes long, so one word is too few
    if !rest.is_empty() || data.len() < 2 {
        return Err(Error::DataLength);
    }
    let mut words = [0u32; MAX_WORDS];
    let words = &mut words[..data.len()];
    for (word, four) in words.iter_mut().zip(data) {
        *word = u32::from_le_bytes(*four);
    }
    if scrambled {
        unscramble(words);
    }
    let payload_type = words[0] as u8;
    let message = if payload_type == 2 {
        let words: &[u32; TRAFFIC_WORDS] = (&*words).try_into().map_err(|_| Error::TrafficLength)?;
        Message::Traffic(traffic(words, version))
    } else {
        Message::Other { payload_type }
    };
    let sender = Sender { table: (words[0] >> 8 & 0x3F) as u8, address: (words[1] << 18 | words[0] >> 14) & 0xFF_FFFF };
    Ok(Packet { version, signed: header >> 4 & 1 == 1, sender, relayed: words[1] >> 7 & 1 == 1, message })
}

impl Packet {
    /// What [`track::Tracker`] is handed for this packet, received at `at_ms` on the
    /// receiver's own clock. `None` without a place, and for a packet somebody relayed:
    /// how much older its place is than the sender's own last packet is not known, and two
    /// places in the wrong order can look like a jump.
    pub fn sighting(&self, at_ms: u64) -> Option<track::Sighting> {
        match self.message {
            Message::Traffic(Traffic { position: Position::At(place), .. }) if !self.relayed => {
                Some(track::Sighting { key: self.sender.key(), place, at_ms })
            }
            _ => None,
        }
    }
}
