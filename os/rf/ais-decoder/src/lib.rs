// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
//! The position reports ships broadcast, read from the sentences a receiver hands over.
//!
//! Receive-only. A ship's transponder broadcasts where it is, for anyone to hear, on two
//! channels near 162 MHz. A receiver for that service hands each message over as a line
//! of text. This crate reads such a line ([`parse`]), or finds the message in samples of
//! the channel ([`signal::Reader`]), and reads the two kinds of position
//! report in it ([`decode`]): the one large vessels send (message types 1, 2 and 3) and
//! the one small craft send (type 18). [`track`] says when two reports of one sender
//! cannot both be true.
//!
//! # Where the layout was read
//!
//! - The fields of both reports, their order, widths and special values: the United
//!   States Coast Guard Navigation Center's pages "Class A AIS Position Report (Messages
//!   1, 2, and 3)" and "AIS Standard Class B Equipment Position Report (Message 18)",
//!   which give Recommendation ITU-R M.1371-5 as their source. Read 2026-12-27.
//! - The line of text, how its characters carry six bits each, and the numbering of
//!   bits: the gpsd project's document "AIVDM/AIVDO protocol decoding", version 1.58.
//!   Its author states that he has not seen the standard that defines the line. Two
//!   receiver makers' manuals give the same seven fields.
//!
//! - The signal ([`signal`]): a bachelor's thesis of Tallinn University of Technology,
//!   "Software Defined Radio Implementation of Marine Automatic Identification System
//!   (AIS)" by A. Fjodorov, 2017. Read 2026-12-29. One source; its worked example gave a
//!   check sequence that holds.
//!
//! The ITU and IEC texts themselves were not read. Nothing was ported: the sources are
//! prose and tables, and the code is written from them.
//!
//! # What it does not do
//!
//! - It reads no message but the two position reports. A vessel's name, call sign and
//!   destination travel in another message and no reader for it is here.
//! - A message split over several lines is not joined: both reports fit one line.
//! - It does not pick a channel out of a wider band of samples.
//! - A line with fields after the checksum, or with a tag block before the `!`, is
//!   refused.
//! - It keeps nothing. The sender's number in a report is a vessel's, and a small
//!   craft's can lead to a person: what is kept, and in what form, is for the caller.
//! - Tested on lines built here and on four lines published with their values. No
//!   receiver was connected.
//!
//! `no_std`, no heap, no floating point.

/// The check on two reports of one sender, from [`track_check`], with a place in the
/// unit these reports carry.
pub mod track {
    pub use track_check::{metres_at_least, verdict, Limits, Verdict, RADIUS_LOW_M};

    /// Latitude and longitude come in this many units to the degree: ten-thousandths of
    /// a minute of arc.
    pub const UNITS_PER_DEGREE: i64 = 600_000;
    /// A reported place in that unit.
    pub type Place = track_check::Place<UNITS_PER_DEGREE>;

    pub use track_check::several::{Refused, Setup, Stats, Step};
    /// The last report of up to `N` senders, and how many had an implausible step within
    /// a set time: `track_check::several`, in the unit of these reports.
    pub type Tracker<const N: usize> = track_check::several::Tracker<N, UNITS_PER_DEGREE>;
    /// What the tracker is handed for one position report: see [`crate::Report::sighting`].
    pub type Sighting = track_check::several::Report<UNITS_PER_DEGREE>;
}

pub mod signal;
#[cfg(test)]
mod tests;

use track::{Place, UNITS_PER_DEGREE};

/// The longest payload read, characters. The sources give 82 characters for a whole
/// line; a payload cannot be longer than that.
pub const MAX_PAYLOAD_CHARS: usize = 82;
/// The length of both position reports, bits.
pub const REPORT_BITS: usize = 168;
/// A report may be this many bits longer than [`REPORT_BITS`]: receivers are reported
/// to state their padding wrongly by a few bits.
pub const REPORT_BITS_OVER: usize = 5;

/// Why a line was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineError {
    /// It does not begin with `!`.
    NoStart,
    /// No `*` with two hexadecimal digits at its end.
    NoChecksum,
    /// The checksum is not the one the line states.
    BadChecksum,
    /// Not seven fields.
    Fields,
    /// The first field is not two letters and `VDM` or `VDO`.
    Tag,
    /// The fragment count or number is not a digit from 1 to 9, or the number is past
    /// the count.
    Fragment,
    /// The sequence field is neither empty nor one digit.
    Sequence,
    /// The channel field is longer than one character.
    Channel,
    /// The payload is empty, too long, or holds a character that carries no six bits.
    Payload,
    /// The fill field is not one digit from 0 to 5.
    Fill,
}

/// The channel a line says the message came in on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    /// `A` or `1`: 161.975 MHz.
    A,
    /// `B` or `2`: 162.025 MHz.
    B,
    /// The field is empty.
    NotStated,
    /// Any other character.
    Other(u8),
}

/// The payload of a line: characters that carry six bits each, the first bit first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payload<'a> {
    chars: &'a [u8],
    fill: u8,
}

/// The six bits a payload character carries: 48 is taken off, and 8 more when what is
/// left is over 40. The characters that carry bits are `0` to `W` and `` ` `` to `w`.
pub fn six_bits(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'W' => Some(c - 48),
        b'`'..=b'w' => Some(c - 56),
        _ => None,
    }
}

impl<'a> Payload<'a> {
    /// How many bits it carries: six a character, less the fill.
    pub fn bit_len(&self) -> usize {
        self.chars.len() * 6 - self.fill as usize
    }

    /// `count` bits from bit `first` as a number, the first bit the most significant.
    /// Bit 0 is the most significant bit of the first character. `None` when `count` is
    /// 0 or over 32, or the bits are not all there.
    pub fn bits(&self, first: usize, count: usize) -> Option<u32> {
        if count == 0 || count > 32 || first.checked_add(count)? > self.bit_len() {
            return None;
        }
        let mut value = 0u32;
        for at in first..first + count {
            let six = six_bits(self.chars[at / 6])?;
            value = (value << 1) | ((six >> (5 - at % 6)) & 1) as u32;
        }
        Some(value)
    }

    /// The same bits as a two's-complement number.
    pub fn signed(&self, first: usize, count: usize) -> Option<i32> {
        let value = self.bits(first, count)?;
        let shift = 32 - count as u32;
        Some(((value << shift) as i32) >> shift)
    }

    /// The message type: the first six bits.
    pub fn message_type(&self) -> Option<u8> {
        self.bits(0, 6).map(|t| t as u8)
    }
}

/// One line from a receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line<'a> {
    /// The two letters before `VDM` or `VDO`: what kind of station the receiver is.
    pub talker: [u8; 2],
    /// `VDO`: the report is this station's own, not one it heard.
    pub own: bool,
    /// How many lines the message takes, 1 to 9.
    pub fragments: u8,
    /// Which of them this is, from 1.
    pub fragment: u8,
    /// The number that ties the lines of one message together, if stated.
    pub sequence: Option<u8>,
    pub channel: Channel,
    pub payload: Payload<'a>,
}

fn digit(field: &[u8], low: u8, high: u8) -> Option<u8> {
    match field {
        [c] if (low..=high).contains(c) => Some(c - b'0'),
        _ => None,
    }
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Reads one line: `!AIVDM,1,1,,A,<payload>,0*5C`, with or without the carriage return
/// and line feed at its end. The checksum is the exclusive-or of every character between
/// the `!` and the `*`, and a line whose checksum differs is refused.
pub fn parse(line: &[u8]) -> Result<Line<'_>, LineError> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let body = line.strip_prefix(b"!").ok_or(LineError::NoStart)?;
    let [body @ .., b'*', high, low] = body else {
        return Err(LineError::NoChecksum);
    };
    let stated = hex(*high).zip(hex(*low)).map(|(h, l)| h << 4 | l).ok_or(LineError::NoChecksum)?;
    if body.iter().fold(0u8, |sum, c| sum ^ c) != stated {
        return Err(LineError::BadChecksum);
    }
    let mut fields = body.split(|c| *c == b',');
    let mut next = || fields.next().ok_or(LineError::Fields);
    let (tag, count, number, sequence, channel, chars, fill) = (next()?, next()?, next()?, next()?, next()?, next()?, next()?);
    if fields.next().is_some() {
        return Err(LineError::Fields);
    }
    let (talker, own) = match tag {
        [a, b, b'V', b'D', kind @ (b'M' | b'O')] if a.is_ascii_uppercase() && b.is_ascii_uppercase() => ([*a, *b], *kind == b'O'),
        _ => return Err(LineError::Tag),
    };
    let fragments = digit(count, b'1', b'9').ok_or(LineError::Fragment)?;
    let fragment = digit(number, b'1', b'9').filter(|n| *n <= fragments).ok_or(LineError::Fragment)?;
    let sequence = match sequence {
        [] => None,
        one => Some(digit(one, b'0', b'9').ok_or(LineError::Sequence)?),
    };
    let channel = match channel {
        [] => Channel::NotStated,
        [b'A' | b'1'] => Channel::A,
        [b'B' | b'2'] => Channel::B,
        [other] => Channel::Other(*other),
        _ => return Err(LineError::Channel),
    };
    if chars.is_empty() || chars.len() > MAX_PAYLOAD_CHARS || !chars.iter().all(|c| six_bits(*c).is_some()) {
        return Err(LineError::Payload);
    }
    let fill = digit(fill, b'0', b'5').ok_or(LineError::Fill)?;
    Ok(Line { talker, own, fragments, fragment, sequence, channel, payload: Payload { chars, fill } })
}

/// Speed over the ground.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Speed {
    /// Tenths of a knot, 0 to 1021.
    Knots10(u16),
    /// The value 1022: 102.2 knots or more.
    AtLeast102,
    /// The value 1023.
    NotAvailable,
}

/// Course over the ground.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Course {
    /// Tenths of a degree, 0 to 3599.
    Tenths(u16),
    /// The value 3600.
    NotAvailable,
    /// 3601 to 4095, which the layout says are not to be used.
    NotToBeUsed(u16),
}

/// True heading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heading {
    /// Degrees, 0 to 359.
    Degrees(u16),
    /// The value 511.
    NotAvailable,
    /// 360 to 510, for which the layout gives no meaning.
    NoMeaning(u16),
}

/// The second of the minute the position was fixed at, or why there is none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stamp {
    /// 0 to 59.
    Second(u8),
    /// 60.
    NotAvailable,
    /// 61: the position was put in by hand.
    ManualInput,
    /// 62: the position is estimated by dead reckoning.
    Estimated,
    /// 63: the positioning system is not working.
    Inoperative,
}

/// Rate of turn, as coded. The layout codes a sensor's degrees per minute as 4.733 times
/// its square root; this crate does not turn the code back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    /// −126 to 126 from a turn indicator: right positive.
    Coded(i8),
    /// 127: turning right at more than 5° in 30 s, no turn indicator.
    RightNoIndicator,
    /// −127: the same to the left.
    LeftNoIndicator,
    /// −128.
    NotAvailable,
}

/// What both reports say of where the sender is and how it moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fix {
    pub speed: Speed,
    /// The position is said to be good to 10 m.
    pub accuracy_high: bool,
    /// East positive, ten-thousandths of a minute. 181° means "not available".
    pub lon: i32,
    /// North positive, the same unit. 91° means "not available".
    pub lat: i32,
    pub course: Course,
    pub heading: Heading,
    pub stamp: Stamp,
    /// The position source checks its own integrity.
    pub raim: bool,
}

impl Fix {
    /// The place, when both coordinates are on the globe. The two "not available"
    /// values are off it, and so is anything else a sender should not have sent.
    pub fn place(&self) -> Option<Place> {
        let place = Place { lat: self.lat, lon: self.lon };
        place.is_on_globe().then_some(place)
    }

    /// Whether the sender said it has no position: 181° east and 91° north.
    pub fn says_no_position(&self) -> bool {
        self.lon as i64 == 181 * UNITS_PER_DEGREE && self.lat as i64 == 91 * UNITS_PER_DEGREE
    }
}

/// The position report of a large vessel: message types 1, 2 and 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassA {
    /// 1, 2 or 3.
    pub message_type: u8,
    /// How many times a repeater has passed it on, 0 to 3.
    pub repeat: u8,
    /// The sender's number, 30 bits.
    pub mmsi: u32,
    /// Navigational status, 0 to 15 (0 under way using engine, 1 at anchor, 5 moored,
    /// 15 undefined).
    pub status: u8,
    pub turn: Turn,
    pub fix: Fix,
    /// 0 not available, 1 not engaged in a special manoeuvre, 2 engaged in one.
    pub maneuver: u8,
    /// The 19 bits a transponder plans its next transmission with. Not read further.
    pub communication: u32,
}

/// The position report of a small craft: message type 18.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassB {
    pub repeat: u8,
    pub mmsi: u32,
    pub fix: Fix,
    /// A carrier-sense unit, not a self-organising one.
    pub carrier_sense: bool,
    /// It has a display for text messages.
    pub display: bool,
    /// It has digital selective calling.
    pub dsc: bool,
    /// It works over the whole marine band.
    pub whole_band: bool,
    /// It takes frequency management by message 22.
    pub message_22: bool,
    /// It works in assigned mode.
    pub assigned: bool,
    /// Which kind of communication state follows.
    pub itdma: bool,
    /// The 19 bits of communication state. Not read further.
    pub communication: u32,
}

/// What a payload holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Report {
    ClassA(ClassA),
    ClassB(ClassB),
    /// A message of another type, 0 to 63. Not read.
    Other { message_type: u8 },
}

impl Report {
    /// What [`track::Tracker`] is handed for this report, received at `at_ms` on the
    /// receiver's clock: `None` for a message that is not a position report, and for a
    /// report with no place on the globe (a sender that says it has no position, or
    /// sent something it should not have).
    ///
    /// The key is the sender's number. The tracker compares it and nothing else, wipes
    /// it when the sender has not been heard for the set time, and never hands it on. A
    /// caller that wants something else held puts its own number in `key`.
    ///
    /// A report a repeater passed on is received later than it was sent, and is handed
    /// over like any other: this crate does not know by how much.
    pub fn sighting(&self, at_ms: u64) -> Option<track::Sighting> {
        let (mmsi, fix) = match self {
            Report::ClassA(a) => (a.mmsi, &a.fix),
            Report::ClassB(b) => (b.mmsi, &b.fix),
            Report::Other { .. } => return None,
        };
        Some(track::Sighting { key: mmsi, place: fix.place()?, at_ms })
    }
}

/// Why a payload was not read as a report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The line is one of several. Position reports take one.
    Fragmented,
    /// A position report of the wrong length.
    Length { bits: usize },
}

fn fix(p: &Payload<'_>, first: usize) -> Option<Fix> {
    // speed 10, accuracy 1, longitude 28, latitude 27, course 12, heading 9, time stamp 6
    let speed = match p.bits(first, 10)? {
        1023 => Speed::NotAvailable,
        1022 => Speed::AtLeast102,
        tenths => Speed::Knots10(tenths as u16),
    };
    let course = match p.bits(first + 66, 12)? as u16 {
        3600 => Course::NotAvailable,
        tenths @ 0..=3599 => Course::Tenths(tenths),
        other => Course::NotToBeUsed(other),
    };
    let heading = match p.bits(first + 78, 9)? as u16 {
        511 => Heading::NotAvailable,
        degrees @ 0..=359 => Heading::Degrees(degrees),
        other => Heading::NoMeaning(other),
    };
    let stamp = match p.bits(first + 87, 6)? as u8 {
        60 => Stamp::NotAvailable,
        61 => Stamp::ManualInput,
        62 => Stamp::Estimated,
        63 => Stamp::Inoperative,
        second => Stamp::Second(second),
    };
    Some(Fix { speed, accuracy_high: p.bits(first + 10, 1)? == 1, lon: p.signed(first + 11, 28)?, lat: p.signed(first + 39, 27)?, course, heading, stamp, raim: false })
}

/// Reads the report a line carries.
pub fn decode(line: &Line<'_>) -> Result<Report, Error> {
    let p = &line.payload;
    // one character with five bits of fill has no message type
    let Some(message_type) = p.message_type() else {
        return Err(Error::Length { bits: p.bit_len() });
    };
    if !matches!(message_type, 1..=3 | 18) {
        return Ok(Report::Other { message_type });
    }
    if line.fragments != 1 {
        return Err(Error::Fragmented);
    }
    decode_whole(p)
}

/// Reads the report in a payload that holds a whole message.
fn decode_whole(p: &Payload<'_>) -> Result<Report, Error> {
    let bits = p.bit_len();
    let Some(message_type) = p.message_type() else {
        return Err(Error::Length { bits });
    };
    if !matches!(message_type, 1..=3 | 18) {
        return Ok(Report::Other { message_type });
    }
    if !(REPORT_BITS..=REPORT_BITS + REPORT_BITS_OVER).contains(&bits) {
        return Err(Error::Length { bits });
    }
    let short = Error::Length { bits };
    let field = |first: usize, count: usize| p.bits(first, count).ok_or(short);
    let repeat = field(6, 2)? as u8;
    let mmsi = field(8, 30)?;
    if message_type == 18 {
        // spare 8, the fix from bit 46, spare 2, seven flags, the selector, 19 bits
        let fix = Fix { raim: field(147, 1)? == 1, ..fix(p, 46).ok_or(short)? };
        let flag = |at: usize| Ok::<bool, Error>(field(at, 1)? == 1);
        return Ok(Report::ClassB(ClassB { repeat, mmsi, fix, carrier_sense: flag(141)?, display: flag(142)?, dsc: flag(143)?, whole_band: flag(144)?, message_22: flag(145)?, assigned: flag(146)?, itdma: flag(148)?, communication: field(149, 19)? }));
    }
    // status 4, turn 8, the fix from bit 50, manoeuvre 2, spare 3, integrity 1, 19 bits
    let turn = match p.signed(42, 8).ok_or(short)? {
        -128 => Turn::NotAvailable,
        127 => Turn::RightNoIndicator,
        -127 => Turn::LeftNoIndicator,
        coded => Turn::Coded(coded as i8),
    };
    let fix = Fix { raim: field(148, 1)? == 1, ..fix(p, 50).ok_or(short)? };
    Ok(Report::ClassA(ClassA { message_type, repeat, mmsi, status: field(38, 4)? as u8, turn, fix, maneuver: field(143, 2)? as u8, communication: field(149, 19)? }))
}
