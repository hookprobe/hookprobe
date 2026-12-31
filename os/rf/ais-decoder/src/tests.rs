// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Lines built here from the layout, and four lines that were published with their
//! values.

use super::*;
use crate::track::{verdict, Limits, Refused, Setup, Step, Tracker, Verdict};

struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }
}

/// Bits in the order they are sent, to be turned into payload characters.
#[derive(Default)]
struct Bits(Vec<bool>);
impl Bits {
    /// The low `count` bits of `value`, the most significant first.
    fn put(&mut self, value: i64, count: usize) -> &mut Self {
        assert!(count < 64, "a field of {count} bits");
        for at in (0..count).rev() {
            self.0.push((value >> at) & 1 == 1);
        }
        self
    }

    /// The payload characters and the fill that makes them whole.
    fn armour(&self) -> (String, usize) {
        let fill = (6 - self.0.len() % 6) % 6;
        let mut chars = String::new();
        for six in self.0.chunks(6) {
            let mut v = six.iter().fold(0u8, |v, bit| v << 1 | *bit as u8);
            v <<= 6 - six.len();
            chars.push(if v < 40 { v + 48 } else { v + 56 } as char);
        }
        (chars, fill)
    }
}

/// A whole line round a body, with the checksum worked out.
fn with_checksum(body: &str) -> String {
    format!("!{body}*{:02X}", body.bytes().fold(0u8, |sum, c| sum ^ c))
}

fn one_line(bits: &Bits) -> String {
    let (chars, fill) = bits.armour();
    with_checksum(&format!("AIVDM,1,1,,A,{chars},{fill}"))
}

/// The fields of a large vessel's report, in the order and widths of the layout.
#[derive(Clone, Copy, Debug)]
struct A {
    message_type: i64,
    repeat: i64,
    mmsi: i64,
    status: i64,
    turn: i64,
    speed: i64,
    accuracy: i64,
    lon: i64,
    lat: i64,
    course: i64,
    heading: i64,
    second: i64,
    maneuver: i64,
    spare: i64,
    raim: i64,
    communication: i64,
}

impl A {
    fn bits(&self) -> Bits {
        let mut b = Bits::default();
        b.put(self.message_type, 6).put(self.repeat, 2).put(self.mmsi, 30).put(self.status, 4).put(self.turn, 8).put(self.speed, 10).put(self.accuracy, 1);
        b.put(self.lon, 28).put(self.lat, 27).put(self.course, 12).put(self.heading, 9).put(self.second, 6).put(self.maneuver, 2).put(self.spare, 3).put(self.raim, 1).put(self.communication, 19);
        assert_eq!(b.0.len(), REPORT_BITS);
        b
    }
}

const UNDER_WAY: A = A { message_type: 1, repeat: 0, mmsi: 219_000_001, status: 0, turn: 12, speed: 87, accuracy: 1, lon: 28 * 600_000 + 39_000, lat: 44 * 600_000 + 10_500, course: 1_234, heading: 121, second: 17, maneuver: 1, spare: 0, raim: 1, communication: 0x2_4f31 };

fn class_a(line: &str) -> ClassA {
    match decode(&parse(line.as_bytes()).unwrap()) {
        Ok(Report::ClassA(a)) => a,
        other => panic!("{other:?}"),
    }
}

fn class_b(line: &str) -> ClassB {
    match decode(&parse(line.as_bytes()).unwrap()) {
        Ok(Report::ClassB(b)) => b,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_character_carries_six_bits_as_the_table_says() {
    // "0" is 0, "W" is 39, "`" is 40, "w" is 63; "X" to "_" carry nothing
    assert_eq!((six_bits(b'0'), six_bits(b'9'), six_bits(b':'), six_bits(b'W')), (Some(0), Some(9), Some(10), Some(39)));
    assert_eq!((six_bits(b'`'), six_bits(b'a'), six_bits(b'w')), (Some(40), Some(41), Some(63)));
    for c in [b'/', b'X', b'Y', b'_', b'x', b' ', b',', b'*', 0, 255] {
        assert_eq!(six_bits(c), None, "{c}");
    }
    // 64 characters carry the 64 values, each once
    let mut seen = [false; 64];
    for c in 0..=255u8 {
        if let Some(v) = six_bits(c) {
            assert!(!seen[v as usize]);
            seen[v as usize] = true;
        }
    }
    assert!(seen.iter().all(|s| *s));
}

/// Four lines from the gpsd project's test file `test/sample.aivdm` ("Copyright 2010 by
/// the GPSD project", BSD terms), with the values that file and its companion `.chk`
/// file give for them. They are large vessels' reports, recorded by that project's
/// contributors. The file's small-craft lines were checked on a development machine and
/// are not copied here.
#[test]
fn four_published_lines_decode_to_their_published_values() {
    let a = class_a("!AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ,0*4A");
    assert_eq!((a.message_type, a.repeat, a.mmsi, a.status, a.turn), (1, 0, 371_798_000, 0, Turn::LeftNoIndicator));
    assert_eq!(a.fix, Fix { speed: Speed::Knots10(123), accuracy_high: true, lon: -74_037_230, lat: 29_028_980, course: Course::Tenths(2_240), heading: Heading::Degrees(215), stamp: Stamp::Second(33), raim: false });
    assert_eq!((a.maneuver, a.communication), (0, 0x84e1));

    let a = class_a("!AIVDM,1,1,,A,16SteH0P00Jt63hHaa6SagvJ087r,0*42");
    assert_eq!((a.message_type, a.repeat, a.mmsi, a.status, a.turn), (1, 0, 440_348_000, 0, Turn::NotAvailable));
    assert_eq!(a.fix, Fix { speed: Speed::Knots10(0), accuracy_high: false, lon: -42_454_920, lat: 25_848_090, course: Course::Tenths(934), heading: Heading::NotAvailable, stamp: Stamp::Second(13), raim: false });
    assert_eq!((a.maneuver, a.communication), (0, 0x81fa));

    let a = class_a("!AIVDM,1,1,,B,25Cjtd0Oj;Jp7ilG7=UkKBoB0<06,0*60");
    assert_eq!((a.message_type, a.repeat, a.mmsi, a.status, a.turn), (2, 0, 356_302_000, 0, Turn::RightNoIndicator));
    assert_eq!(a.fix, Fix { speed: Speed::Knots10(139), accuracy_high: false, lon: -42_975_686, lat: 24_235_415, course: Course::Tenths(877), heading: Heading::Degrees(91), stamp: Stamp::Second(41), raim: false });
    assert_eq!((a.maneuver, a.communication), (0, 0xc006));
    assert_eq!(parse(b"!AIVDM,1,1,,B,25Cjtd0Oj;Jp7ilG7=UkKBoB0<06,0*60").unwrap().channel, Channel::B);

    let a = class_a("!AIVDM,1,1,,A,38Id705000rRVJhE7cl9n;160000,0*40");
    assert_eq!((a.message_type, a.repeat, a.mmsi, a.status, a.turn), (3, 0, 563_808_000, 5, Turn::Coded(0)));
    assert_eq!(a.fix, Fix { speed: Speed::Knots10(0), accuracy_high: true, lon: -45_796_520, lat: 22_146_000, course: Course::Tenths(2_520), heading: Heading::Degrees(352), stamp: Stamp::Second(35), raim: false });
    assert_eq!((a.maneuver, a.communication), (0, 0));
    // the published degrees: −76.3275333 east, 36.91 north
    let place = a.fix.place().unwrap();
    assert_eq!((place.lon, place.lat), (-45_796_520, 36 * 600_000 + 546_000));
}

#[test]
fn a_large_vessels_report_built_from_the_layout_reads_back_field_by_field() {
    let a = class_a(&one_line(&UNDER_WAY.bits()));
    assert_eq!(a, ClassA {
        message_type: 1,
        repeat: 0,
        mmsi: 219_000_001,
        status: 0,
        turn: Turn::Coded(12),
        fix: Fix { speed: Speed::Knots10(87), accuracy_high: true, lon: 16_839_000, lat: 26_410_500, course: Course::Tenths(1_234), heading: Heading::Degrees(121), stamp: Stamp::Second(17), raim: true },
        maneuver: 1,
        communication: 0x2_4f31,
    });
    // each field at its widest, so that no field reads a neighbour's bit
    let wide = A { message_type: 3, repeat: 3, mmsi: (1 << 30) - 1, status: 15, turn: -126, speed: 1_021, accuracy: 0, lon: -180 * 600_000, lat: -90 * 600_000, course: 3_599, heading: 359, second: 59, maneuver: 2, spare: 7, raim: 0, communication: (1 << 19) - 1 };
    let a = class_a(&one_line(&wide.bits()));
    assert_eq!((a.message_type, a.repeat, a.mmsi, a.status, a.turn, a.maneuver, a.communication), (3, 3, (1 << 30) - 1, 15, Turn::Coded(-126), 2, (1 << 19) - 1));
    assert_eq!(a.fix, Fix { speed: Speed::Knots10(1_021), accuracy_high: false, lon: -108_000_000, lat: -54_000_000, course: Course::Tenths(3_599), heading: Heading::Degrees(359), stamp: Stamp::Second(59), raim: false });
    // one field set and every other clear, in turn: the field alone changes
    let clear = A { message_type: 1, repeat: 0, mmsi: 0, status: 0, turn: 0, speed: 0, accuracy: 0, lon: 0, lat: 0, course: 0, heading: 0, second: 0, maneuver: 0, spare: 0, raim: 0, communication: 0 };
    let base = class_a(&one_line(&clear.bits()));
    assert_eq!(class_a(&one_line(&A { spare: 7, ..clear }.bits())), base);
    assert_eq!(class_a(&one_line(&A { raim: 1, ..clear }.bits())), ClassA { fix: Fix { raim: true, ..base.fix }, ..base });
    assert_eq!(class_a(&one_line(&A { accuracy: 1, ..clear }.bits())), ClassA { fix: Fix { accuracy_high: true, ..base.fix }, ..base });
    assert_eq!(class_a(&one_line(&A { lat: 1, ..clear }.bits())), ClassA { fix: Fix { lat: 1, ..base.fix }, ..base });
    assert_eq!(class_a(&one_line(&A { lon: -1, ..clear }.bits())), ClassA { fix: Fix { lon: -1, ..base.fix }, ..base });
    assert_eq!(class_a(&one_line(&A { maneuver: 3, ..clear }.bits())), ClassA { maneuver: 3, ..base });
    assert_eq!(class_a(&one_line(&A { status: 8, ..clear }.bits())), ClassA { status: 8, ..base });
}

#[test]
fn the_special_values_are_named_and_not_taken_for_measurements() {
    let read = |a: A| class_a(&one_line(&a.bits()));
    let speeds = [(0, Speed::Knots10(0)), (1_021, Speed::Knots10(1_021)), (1_022, Speed::AtLeast102), (1_023, Speed::NotAvailable)];
    for (raw, want) in speeds {
        assert_eq!(read(A { speed: raw, ..UNDER_WAY }).fix.speed, want);
    }
    let courses = [(3_599, Course::Tenths(3_599)), (3_600, Course::NotAvailable), (3_601, Course::NotToBeUsed(3_601)), (4_095, Course::NotToBeUsed(4_095))];
    for (raw, want) in courses {
        assert_eq!(read(A { course: raw, ..UNDER_WAY }).fix.course, want);
    }
    let headings = [(359, Heading::Degrees(359)), (360, Heading::NoMeaning(360)), (510, Heading::NoMeaning(510)), (511, Heading::NotAvailable)];
    for (raw, want) in headings {
        assert_eq!(read(A { heading: raw, ..UNDER_WAY }).fix.heading, want);
    }
    let stamps = [(0, Stamp::Second(0)), (59, Stamp::Second(59)), (60, Stamp::NotAvailable), (61, Stamp::ManualInput), (62, Stamp::Estimated), (63, Stamp::Inoperative)];
    for (raw, want) in stamps {
        assert_eq!(read(A { second: raw, ..UNDER_WAY }).fix.stamp, want);
    }
    let turns = [(0, Turn::Coded(0)), (126, Turn::Coded(126)), (-126, Turn::Coded(-126)), (127, Turn::RightNoIndicator), (-127, Turn::LeftNoIndicator), (-128, Turn::NotAvailable)];
    for (raw, want) in turns {
        assert_eq!(read(A { turn: raw, ..UNDER_WAY }).turn, want);
    }
}

#[test]
fn a_position_that_is_not_available_or_off_the_globe_is_no_place() {
    let read = |lon: i64, lat: i64| class_a(&one_line(&A { lon, lat, ..UNDER_WAY }.bits())).fix;
    // 181° east and 91° north, 6791AC0 and 3412140 in hexadecimal: no position
    let none = read(0x679_1AC0, 0x341_2140);
    assert_eq!((none.lon, none.lat, none.place(), none.says_no_position()), (108_600_000, 54_600_000, None, true));
    // one of the two alone is not the sender saying so, and is still no place
    for half in [read(0x679_1AC0, 0), read(0, 0x341_2140)] {
        assert_eq!((half.place(), half.says_no_position()), (None, false));
    }
    // the corners of the globe are places; a unit past them is not
    for (lon, lat) in [(108_000_000, 54_000_000), (-108_000_000, -54_000_000)] {
        assert_eq!(read(lon, lat).place(), Some(Place { lat: lat as i32, lon: lon as i32 }));
    }
    for (lon, lat) in [(108_000_001, 0), (-108_000_001, 0), (0, 54_000_001), (0, -54_000_001)] {
        assert_eq!(read(lon, lat).place(), None);
    }
}

/// A small craft's report in the order and widths of the layout.
fn small_craft(mmsi: i64, lon: i64, lat: i64, flags: [i64; 7], selector: i64) -> Bits {
    let mut b = Bits::default();
    b.put(18, 6).put(1, 2).put(mmsi, 30).put(0xff, 8).put(51, 10).put(1, 1).put(lon, 28).put(lat, 27).put(3_490, 12).put(511, 9).put(17, 6).put(3, 2);
    for flag in flags {
        b.put(flag, 1);
    }
    b.put(selector, 1).put(0b110_0000_0000_0000_0110, 19);
    assert_eq!(b.0.len(), REPORT_BITS);
    b
}

#[test]
fn a_small_crafts_report_built_from_the_layout_reads_back_field_by_field() {
    // unit, display, calling, band, message 22, mode, integrity: every other one set
    let b = class_b(&one_line(&small_craft(219_000_002, -3_120_000, 31_000_000, [1, 0, 1, 0, 1, 0, 1], 1)));
    assert_eq!(b, ClassB {
        repeat: 1,
        mmsi: 219_000_002,
        fix: Fix { speed: Speed::Knots10(51), accuracy_high: true, lon: -3_120_000, lat: 31_000_000, course: Course::Tenths(3_490), heading: Heading::NotAvailable, stamp: Stamp::Second(17), raim: true },
        carrier_sense: true,
        display: false,
        dsc: true,
        whole_band: false,
        message_22: true,
        assigned: false,
        itdma: true,
        // the value a carrier-sense unit fills in: 1100000000000000110
        communication: 393_222,
    });
    // the other ones set; the integrity flag clear beside a selector that is set
    let b = class_b(&one_line(&small_craft(1, 5, -7, [0, 1, 0, 1, 0, 1, 0], 1)));
    assert_eq!((b.carrier_sense, b.display, b.dsc, b.whole_band, b.message_22, b.assigned, b.fix.raim, b.itdma), (false, true, false, true, false, true, false, true));
    let b = class_b(&one_line(&small_craft(1, 5, -7, [0, 0, 0, 0, 0, 0, 1], 0)));
    assert_eq!((b.fix.raim, b.itdma), (true, false));
    assert_eq!((b.mmsi, b.fix.lon, b.fix.lat), (1, 5, -7));
}

#[test]
fn many_reports_built_at_random_read_back_as_built() {
    let mut rng = Lcg(18);
    let mut pick = |bits: u32| rng.next(1 << bits) as i64;
    for _ in 0..2_000 {
        let a = A { message_type: 1 + pick(2).min(2), repeat: pick(2), mmsi: pick(30), status: pick(4), turn: pick(8) - 128, speed: pick(10), accuracy: pick(1), lon: pick(28) - (1 << 27), lat: pick(27) - (1 << 26), course: pick(12), heading: pick(9), second: pick(6), maneuver: pick(2), spare: pick(3), raim: pick(1), communication: pick(19) };
        let got = class_a(&one_line(&a.bits()));
        assert_eq!((got.message_type as i64, got.repeat as i64, got.mmsi as i64, got.status as i64, got.maneuver as i64, got.communication as i64), (a.message_type, a.repeat, a.mmsi, a.status, a.maneuver, a.communication));
        assert_eq!((got.fix.lon as i64, got.fix.lat as i64, got.fix.accuracy_high as i64, got.fix.raim as i64), (a.lon, a.lat, a.accuracy, a.raim));
        let turn = match got.turn {
            Turn::Coded(t) => t as i64,
            Turn::RightNoIndicator => 127,
            Turn::LeftNoIndicator => -127,
            Turn::NotAvailable => -128,
        };
        let speed = match got.fix.speed {
            Speed::Knots10(s) => s as i64,
            Speed::AtLeast102 => 1_022,
            Speed::NotAvailable => 1_023,
        };
        let course = match got.fix.course {
            Course::Tenths(c) | Course::NotToBeUsed(c) => c as i64,
            Course::NotAvailable => 3_600,
        };
        let heading = match got.fix.heading {
            Heading::Degrees(h) | Heading::NoMeaning(h) => h as i64,
            Heading::NotAvailable => 511,
        };
        let second = match got.fix.stamp {
            Stamp::Second(s) => s as i64,
            Stamp::NotAvailable => 60,
            Stamp::ManualInput => 61,
            Stamp::Estimated => 62,
            Stamp::Inoperative => 63,
        };
        assert_eq!((turn, speed, course, heading, second), (a.turn, a.speed, a.course, a.heading, a.second));
    }
}

#[test]
fn bits_are_read_from_the_first_character_down_and_never_past_the_end() {
    // "5" carries 000101, "`" carries 101000, "w" carries 111111
    let line = with_checksum("AIVDM,1,1,,A,5`w,2");
    let p = parse(line.as_bytes()).unwrap().payload;
    assert_eq!(p.bit_len(), 16);
    assert_eq!((p.bits(0, 6), p.bits(3, 3), p.bits(4, 4), p.bits(6, 6), p.bits(0, 16)), (Some(5), Some(5), Some(0b0110), Some(40), Some(0b0001_0110_1000_1111)));
    assert_eq!((p.bits(12, 4), p.bits(12, 5), p.bits(16, 1), p.bits(0, 17), p.bits(0, 0), p.bits(usize::MAX, 2)), (Some(15), None, None, None, None, None));
    assert_eq!((p.signed(12, 4), p.signed(11, 5), p.signed(0, 6), p.signed(6, 3), p.signed(0, 17)), (Some(-1), Some(15), Some(5), Some(-3), None));
    assert_eq!(p.message_type(), Some(5));
    // 32 bits at once, and no more
    let line = with_checksum("AIVDM,1,1,,A,wwwwww,0");
    let p = parse(line.as_bytes()).unwrap().payload;
    assert_eq!((p.bits(0, 32), p.bits(4, 32), p.bits(0, 33), p.signed(0, 32)), (Some(u32::MAX), Some(u32::MAX), None, Some(-1)));
}

#[test]
fn a_line_is_read_field_by_field() {
    // the first of two lines of a longer message, built here: 56 characters
    let first_of_two = with_checksum(&format!("AIVDM,2,1,3,B,5{},0", "0".repeat(55)));
    let line = parse(first_of_two.as_bytes()).unwrap();
    assert_eq!((line.talker, line.own, line.fragments, line.fragment, line.sequence, line.channel), (*b"AI", false, 2, 1, Some(3), Channel::B));
    assert_eq!(line.payload.bit_len(), 56 * 6);
    // its own report, a base station as the talker, no channel, with and without the line's end
    let own = with_checksum(&format!("BSVDO,1,1,,,{},0", UNDER_WAY.bits().armour().0));
    for text in [own.clone(), format!("{own}\r\n"), format!("{own}\n")] {
        let line = parse(text.as_bytes()).unwrap();
        assert_eq!((line.talker, line.own, line.fragments, line.fragment, line.sequence, line.channel), (*b"BS", true, 1, 1, None, Channel::NotStated), "{text:?}");
    }
    // some receivers write the checksum's letters small
    assert!(parse(b"!AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ,0*4a").is_ok());
    // only the line's own end is taken off
    assert_eq!(parse(format!("{own}\n\n").as_bytes()), Err(LineError::NoChecksum));
    let channel = |c: &str| parse(with_checksum(&format!("AIVDM,1,1,,{c},0,0")).as_bytes()).map(|l| l.channel);
    assert_eq!((channel("A"), channel("1"), channel("B"), channel("2"), channel("C"), channel("")), (Ok(Channel::A), Ok(Channel::A), Ok(Channel::B), Ok(Channel::B), Ok(Channel::Other(b'C')), Ok(Channel::NotStated)));
    assert_eq!(channel("AB"), Err(LineError::Channel));
}

#[test]
fn a_line_that_is_not_one_is_refused_by_name() {
    let refused = |body: &str| parse(with_checksum(body).as_bytes()).unwrap_err();
    let good = "AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ,0";
    assert!(parse(with_checksum(good).as_bytes()).is_ok());
    assert_eq!(parse(b"$AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ,0*4A"), Err(LineError::NoStart));
    assert_eq!(parse(b""), Err(LineError::NoStart));
    for no_sum in ["!AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ,0", "!AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ,0*4", "!AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ,0*4G", "!AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ,0*G4", "!", "!*", "!4A"] {
        assert_eq!(parse(no_sum.as_bytes()), Err(LineError::NoChecksum), "{no_sum}");
    }
    // one character changed, or the checksum: the sum no longer holds
    assert_eq!(parse(b"!AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ,0*4B"), Err(LineError::BadChecksum));
    assert_eq!(parse(b"!AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CR,0*4A"), Err(LineError::BadChecksum));
    // fields after the checksum, as one logging format adds them
    assert_eq!(parse(b"!AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ,0*4A,r003669958,1085889680"), Err(LineError::NoChecksum));
    assert_eq!(refused("AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ"), LineError::Fields);
    assert_eq!(refused("AIVDM,1,1,,A,15RTgt0PAso;90TKcjM8h6g208CQ,0,"), LineError::Fields);
    assert_eq!(refused(""), LineError::Fields);
    for tag in ["AIVDX", "AIVDm", "aiVDM", "AVDM", "AIIVDM", "A1VDM", ""] {
        assert_eq!(refused(&good.replacen("AIVDM", tag, 1)), LineError::Tag, "{tag}");
    }
    for (count, number) in [("0", "1"), ("1", "0"), ("1", "2"), ("", "1"), ("1", ""), ("10", "1"), ("a", "1"), ("2", "3")] {
        assert_eq!(refused(&format!("AIVDM,{count},{number},,A,15,0")), LineError::Fragment, "{count} {number}");
    }
    assert!(parse(with_checksum("AIVDM,9,9,,A,15,0").as_bytes()).is_ok());
    assert_eq!(parse(with_checksum("AIVDM,2,1,0,A,15,0").as_bytes()).unwrap().sequence, Some(0));
    assert_eq!(parse(with_checksum("AIVDM,2,1,9,A,15,0").as_bytes()).unwrap().sequence, Some(9));
    for sequence in ["a", "10", " "] {
        assert_eq!(refused(&format!("AIVDM,1,1,{sequence},A,15,0")), LineError::Sequence);
    }
    for payload in ["", "15X", "15 ", "x", &"0".repeat(MAX_PAYLOAD_CHARS + 1)] {
        assert_eq!(refused(&format!("AIVDM,1,1,,A,{payload},0")), LineError::Payload, "{payload}");
    }
    assert!(parse(with_checksum(&format!("AIVDM,1,1,,A,{},0", "0".repeat(MAX_PAYLOAD_CHARS))).as_bytes()).is_ok());
    for fill in ["6", "", "00", "a"] {
        assert_eq!(refused(&format!("AIVDM,1,1,,A,15,{fill}")), LineError::Fill, "{fill}");
    }
    assert!(parse(with_checksum("AIVDM,1,1,,A,15,5").as_bytes()).is_ok());
}

#[test]
fn a_report_of_the_wrong_length_or_in_parts_is_not_read() {
    let bits = UNDER_WAY.bits();
    let (chars, _) = bits.armour();
    let line = |chars: &str, fill: usize, parts: &str| with_checksum(&format!("AIVDM,{parts},,A,{chars},{fill}"));
    let read = |text: String| decode(&parse(text.as_bytes()).unwrap());
    assert!(matches!(read(line(&chars, 0, "1,1")), Ok(Report::ClassA(_))));
    // a bit short, by the fill or by a character
    assert_eq!(read(line(&chars, 1, "1,1")), Err(Error::Length { bits: 167 }));
    assert_eq!(read(line(&chars[..27], 0, "1,1")), Err(Error::Length { bits: 162 }));
    // up to five bits over is read, six is not
    let longer = format!("{chars}0");
    assert!(matches!(read(line(&longer, 1, "1,1")), Ok(Report::ClassA(_))));
    assert_eq!(read(line(&longer, 0, "1,1")), Err(Error::Length { bits: 174 }));
    // one of two lines
    assert_eq!(read(line(&chars, 0, "2,1")), Err(Error::Fragmented));
    assert_eq!(read(line(&chars, 0, "2,2")), Err(Error::Fragmented));
    // one character and five bits of fill has no type at all
    assert_eq!(read(line("1", 5, "1,1")), Err(Error::Length { bits: 1 }));
}

#[test]
fn any_other_message_is_named_and_not_read() {
    let read = |text: &str| decode(&parse(text.as_bytes()).unwrap());
    // the first of two lines of a type 5 message, built here. That type carries a name,
    // a call sign and a destination, and none of it is read
    assert_eq!(read(&with_checksum(&format!("AIVDM,2,1,3,B,5{},0", "0".repeat(55)))), Ok(Report::Other { message_type: 5 }));
    for message_type in (0..64).filter(|t| !matches!(t, 1..=3 | 18)) {
        let mut b = Bits::default();
        b.put(message_type, 6).put(0, 54).put(0, 54).put(0, 54);
        assert_eq!(read(&one_line(&b)), Ok(Report::Other { message_type: message_type as u8 }));
        // of any length
        let mut short = Bits::default();
        short.put(message_type, 6);
        assert_eq!(read(&one_line(&short)), Ok(Report::Other { message_type: message_type as u8 }));
    }
}

#[test]
fn two_reports_of_one_sender_go_to_the_track_check() {
    let limits = Limits { max_knots10: 600, place_error_m: 10 };
    let at = |lon: i64, lat: i64| class_a(&one_line(&A { lon, lat, ..UNDER_WAY }.bits())).fix.place().unwrap();
    // 0.2 minutes north in a minute is 12 knots; with 10 m off each place and the low
    // sphere, at least 11
    let (first, later) = (at(16_839_000, 26_410_500), at(16_839_000, 26_412_500));
    assert!(matches!(verdict(first, later, 60_000, &limits), Verdict::Possible { at_least_knots10: 110..=120 }));
    // half a degree east in the same minute is not a ship
    let far = at(16_839_000 + 300_000, 26_410_500);
    assert!(matches!(verdict(first, far, 60_000, &limits), Verdict::ImplausibleTrack { .. }));
}

/// A ship's position report as a line of text, and what the tracker is handed for it.
fn sighting_of(mmsi: i64, lon: i64, lat: i64, second: u64) -> Option<track::Sighting> {
    let line = one_line(&A { mmsi, lon, lat, ..UNDER_WAY }.bits());
    decode(&parse(line.as_bytes()).unwrap()).unwrap().sighting(second * 1_000)
}

/// No ship of interest makes more than 60 knots; a place is good to 10 m and the clock to
/// 2 s; a ship silent for ten minutes is forgotten; steps within a minute are together.
/// The test's own figures: nothing was measured.
const SHIPS: Setup = Setup { limits: Limits { max_knots10: 600, place_error_m: 10 }, time_slack_ms: 2_000, forget_after_ms: 600_000, together_ms: 60_000 };
const HARBOUR: (i64, i64) = (28 * 600_000 + 39_000, 44 * 600_000 + 10_500);

#[test]
fn what_the_tracker_is_handed_is_the_senders_number_its_place_and_the_time() {
    let s = sighting_of(219_000_001, HARBOUR.0, HARBOUR.1, 17).unwrap();
    assert_eq!((s.key, s.place, s.at_ms), (219_000_001, Place { lat: HARBOUR.1 as i32, lon: HARBOUR.0 as i32 }, 17_000));
    // a small craft's report gives the same
    let b = one_line(&small_craft(219_000_002, HARBOUR.0, HARBOUR.1, [0; 7], 0));
    let s = decode(&parse(b.as_bytes()).unwrap()).unwrap().sighting(18_000).unwrap();
    assert_eq!((s.key, s.place, s.at_ms), (219_000_002, Place { lat: HARBOUR.1 as i32, lon: HARBOUR.0 as i32 }, 18_000));
    // a sender that says it has no position is handed over as nothing, and so is a
    // place off the globe, and so is every other message
    assert_eq!(sighting_of(219_000_001, 181 * 600_000, 91 * 600_000, 17), None);
    assert_eq!(sighting_of(219_000_001, HARBOUR.0, 90 * 600_000 + 1, 17), None);
    assert_eq!(Report::Other { message_type: 5 }.sighting(17_000), None);
}

#[test]
fn lines_of_text_from_five_ships_go_to_the_count_of_those_that_jumped_together() {
    let mut tracker = Tracker::<8>::new(SHIPS).unwrap();
    // a ship heard `east` and `north` of the harbour mouth, and how many are together after it
    fn hear(tracker: &mut Tracker<8>, mmsi: i64, east: i64, north: i64, second: u64) -> (Step, u16) {
        let step = tracker.report(&sighting_of(mmsi, HARBOUR.0 + east, HARBOUR.1 + north, second).unwrap()).unwrap();
        (step, tracker.together())
    }
    // five ships, each heard every ten seconds, each 0.02 minutes north of where it was:
    // 37 m in ten seconds is some 7 knots; with 10 m off each place and 2 s on the
    // clock, 17 m in twelve seconds, at least 2.5
    for round in 0..3u64 {
        for ship in 1..=5i64 {
            let (step, _) = hear(&mut tracker, 219_000_000 + ship, ship * 2_000, round as i64 * 200, round * 10 + ship as u64);
            assert!(matches!((round, step), (0, Step::First) | (1.., Step::Possible { at_least_knots10: 22..=28 })), "{round} {ship} {step:?}");
        }
    }
    // then three of them are reported half a degree east within twenty seconds
    let jumped: Vec<_> = [1i64, 3, 4].iter().enumerate().map(|(i, ship)| hear(&mut tracker, 219_000_000 + ship, ship * 2_000 + 300_000, 600, 30 + 8 * i as u64).0).collect();
    assert!(matches!(jumped[..], [Step::Implausible { together: 1, .. }, Step::Implausible { together: 2, .. }, Step::Implausible { together: 3, .. }]), "{jumped:?}");
    // the other two go on as they were, and are told nothing
    assert!(matches!(hear(&mut tracker, 219_000_002, 2 * 2_000, 600, 50), (Step::Possible { .. }, 3)));
    assert!(matches!(hear(&mut tracker, 219_000_005, 5 * 2_000, 600, 51), (Step::Possible { .. }, 3)));
    // from where they were put, the three go on as ships do: the count stands for a
    // minute after the last of them and then falls
    assert!(matches!(hear(&mut tracker, 219_000_001, 2_000 + 300_000, 800, 60), (Step::Possible { .. }, 3)));
    assert!(matches!(hear(&mut tracker, 219_000_002, 2 * 2_000, 800, 107), (Step::Possible { .. }, 0)));
    let stats = tracker.stats();
    assert_eq!((stats.reports, stats.first, stats.possible, stats.implausible, stats.most_together), (22, 5, 14, 3, 3));
    // what the tracker prints names no ship
    assert!(!format!("{tracker:?}").contains("219"));
}

#[test]
fn a_report_with_no_place_between_two_reports_does_not_break_a_track() {
    let mut tracker = Tracker::<4>::new(SHIPS).unwrap();
    assert_eq!(tracker.report(&sighting_of(219_000_001, HARBOUR.0, HARBOUR.1, 0).unwrap()), Ok(Step::First));
    // the ship's position source drops out: there is nothing to hand over
    assert_eq!(sighting_of(219_000_001, 181 * 600_000, 91 * 600_000, 10), None);
    // and its next report is ruled on against the last place it gave
    assert!(matches!(tracker.report(&sighting_of(219_000_001, HARBOUR.0, HARBOUR.1 + 400, 20).unwrap()), Ok(Step::Possible { at_least_knots10: 40..=80 })));
    // a line that arrives with an earlier time than the last is refused, and counted
    assert_eq!(tracker.report(&sighting_of(219_000_001, HARBOUR.0, HARBOUR.1 + 600, 19).unwrap()), Err(Refused::OutOfOrder));
    assert_eq!(tracker.stats().out_of_order, 1);
}

// ---- from samples to reports ----

use crate::signal::{self, Reader, Received};

/// The data bits on air for a message, flags and all, by the steps the source lists.
fn on_air(message: &Bits) -> Vec<bool> {
    assert_eq!(message.0.len() % 8, 0);
    // each byte with its last bit first
    let mut bits: Vec<bool> = message.0.chunks(8).flat_map(|byte| byte.iter().rev().copied()).collect();
    // the check sequence by long division, on the bits in the order they are sent
    let mut rest = 0xffffu32;
    for bit in &bits {
        let top = rest >> 15 & 1 ^ *bit as u32;
        rest = (rest << 1 & 0xffff) ^ (top * 0x1021);
    }
    bits.extend((0..16).rev().map(|at| (rest ^ 0xffff) >> at & 1 == 1));
    let flag = [false, true, true, true, true, true, true, false];
    // 24 bits by turns, the flag, the message with a 0 after every five 1s, the flag
    let mut out: Vec<bool> = (0..24).map(|k| k % 2 == 1).chain(flag).collect();
    let mut ones = 0;
    for bit in bits {
        out.push(bit);
        ones = if bit { ones + 1 } else { 0 };
        if ones == 5 {
            out.push(false);
            ones = 0;
        }
    }
    out.extend(flag);
    out
}

/// A channel's samples. The phase of a carrier with Gaussian filtering, in floating point.
struct Air {
    samples: Vec<(f64, f64)>,
    per_bit: usize,
}

impl Air {
    fn new(per_bit: usize, samples: usize) -> Self {
        Air { samples: vec![(0.0, 0.0); samples], per_bit }
    }
    /// Data bits from sample `at` on, with a carrier `offset_hz` off the channel's middle
    /// and the filter's bandwidth `bt` bit rates.
    fn send(mut self, data: &[bool], at: f64, amplitude: f64, offset_hz: f64, bt: f64) -> Self {
        let mut level = 1.0;
        let levels: Vec<f64> = data.iter().map(|one| { if !one { level = -level }; level }).collect();
        // the filter's answer to one bit: a bit's length averaged under the bell of
        // standard deviation sqrt(ln 2) / (2 pi bt) bits
        let sd = 2f64.ln().sqrt() / (2.0 * std::f64::consts::PI * bt);
        let bell = |x: f64| (-(x / sd).powi(2) / 2.0).exp();
        let pulse = |x: f64| (0..16).map(|k| bell(x - 0.5 + (k as f64 + 0.5) / 16.0)).sum::<f64>() / 16.0 / (sd * (2.0 * std::f64::consts::PI).sqrt());
        let mut phase = 1.0f64;
        let rate = (9_600 * self.per_bit) as f64;
        let last = at + (data.len() * self.per_bit) as f64;
        for n in at.ceil() as usize..(last as usize).min(self.samples.len()) {
            let bit = (n as f64 - at) / self.per_bit as f64;
            let near = (bit as isize - 3).max(0) as usize..(bit as usize + 4).min(levels.len());
            let turn: f64 = near.map(|k| levels[k] * pulse(bit - k as f64 - 0.5)).sum();
            phase += std::f64::consts::PI * (turn / 2.0 / self.per_bit as f64 + 2.0 * offset_hz / rate);
            self.samples[n].0 += amplitude * phase.cos();
            self.samples[n].1 += amplitude * phase.sin();
        }
        self
    }
    fn heard(self, noise: &mut Lcg, spread: f64) -> Vec<[i16; 2]> {
        let mut one = || spread * ((0..12).map(|_| noise.next(1 << 20) as f64 / (1 << 20) as f64).sum::<f64>() - 6.0);
        self.samples.iter().map(|(i, q)| [(i + one()).round() as i16, (q + one()).round() as i16]).collect()
    }
}

fn read_all(per_bit: usize, samples: &[[i16; 2]]) -> (Vec<Received>, signal::Stats) {
    let mut reader = Reader::new(9_600 * per_bit as u32).unwrap();
    let mut out = Vec::new();
    reader.push(samples, |r| out.push(r));
    (out, reader.stats())
}

fn made_up(noise: &mut Lcg) -> Bits {
    let mut flags = [0; 7];
    flags.iter_mut().for_each(|f| *f = noise.next(2) as i64);
    small_craft(noise.next(1 << 30) as i64, noise.next(1 << 27) as i64 - (1 << 26), noise.next(1 << 26) as i64 - (1 << 25), flags, noise.next(2) as i64)
}

/// What `decode` makes of the same message as a line of text.
fn as_a_line(message: &Bits) -> Report {
    decode(&parse(one_line(message).as_bytes()).unwrap()).unwrap()
}

/// How many of 100 made-up messages are read, alone on the channel, in noise of a spread
/// of 300 in each branch; `ratio` is the carrier's amplitude over that.
fn read_of_100(per_bit: usize, ratio: f64, offset_hz: f64) -> usize {
    let mut noise = Lcg(21);
    (0..100)
        .filter(|k| {
            let message = made_up(&mut noise);
            let at = 7.0 + *k as f64 / 100.0 * per_bit as f64;
            let samples = Air::new(per_bit, 300 * per_bit).send(&on_air(&message), at, 300.0 * ratio, offset_hz, 0.4).heard(&mut noise, 300.0);
            let (out, _) = read_all(per_bit, &samples);
            assert!(out.len() <= 1);
            out.first().is_some_and(|r| r.report == as_a_line(&message))
        })
        .count()
}

#[test]
fn a_message_on_air_is_read_at_every_rate_and_wherever_a_bit_begins() {
    for per_bit in [4, 5, 7, 10, 20] {
        assert_eq!(read_of_100(per_bit, 10.0, 0.0), 100, "{per_bit}");
    }
    // the filter on board, by its bandwidth in bit rates: the source gives no figure
    let mut noise = Lcg(22);
    for bt in [0.3, 0.4, 0.5, 1.0] {
        let message = made_up(&mut noise);
        let samples = Air::new(5, 1_500).send(&on_air(&message), 11.0, 3_000.0, 0.0, bt).heard(&mut noise, 30.0);
        assert_eq!(read_all(5, &samples).0.iter().map(|r| r.report).collect::<Vec<_>>(), [as_a_line(&message)], "{bt}");
    }
}

#[test]
fn how_strong_and_how_far_off_a_carrier_may_be() {
    // Figures of this made-up noise, not of any receiver.
    let ratios = [1.0, 2.0, 3.0, 4.0, 5.0];
    assert_eq!(ratios.map(|ratio| read_of_100(5, ratio, 0.0)), [0, 1, 66, 96, 99]);
    assert_eq!(ratios.map(|ratio| read_of_100(10, ratio, 0.0)), [0, 67, 100, 100, 100]);
    for per_bit in [5, 10] {
        let off = [-2_400.0, -1_500.0, -1_000.0, -500.0, 500.0, 1_000.0, 1_500.0, 2_400.0];
        assert_eq!(off.map(|hz| read_of_100(per_bit, 10.0, hz)), [0, 100, 100, 100, 100, 100, 100, 0]);
    }
}

#[test]
fn messages_one_after_another_come_out_once_each_and_the_pieces_do_not_matter() {
    let mut noise = Lcg(23);
    let messages: Vec<Bits> = (0..12).map(|_| made_up(&mut noise)).collect();
    let mut air = Air::new(5, 12 * 1_400);
    for (k, m) in messages.iter().enumerate() {
        // strong and weak by turns, each on its own carrier
        air = air.send(&on_air(m), 1_400.0 * k as f64 + 20.4, if k % 2 == 0 { 20_000.0 } else { 600.0 }, 100.0 * k as f64 - 600.0, 0.4);
    }
    let samples = air.heard(&mut noise, 60.0);
    let (out, stats) = read_all(5, &samples);
    assert_eq!(out.iter().map(|r| r.report).collect::<Vec<_>>(), messages.iter().map(as_a_line).collect::<Vec<_>>());
    assert_eq!((stats.messages, stats.samples), (12, samples.len() as u64));
    // where each ended: the end of its closing flag, to a bit or so
    for ((k, m), r) in messages.iter().enumerate().zip(&out) {
        let end = 1_400.0 * k as f64 + 20.4 + 5.0 * on_air(m).len() as f64;
        assert!((r.last_sample as f64 - end).abs() <= 7.5, "{k}: {} and {end}", r.last_sample);
    }
    let mut reader = Reader::new(48_000).unwrap();
    let (mut pieces, mut rest) = (Vec::new(), &samples[..]);
    while !rest.is_empty() {
        let (piece, after) = rest.split_at((noise.next(400) as usize).min(rest.len()));
        reader.push(piece, |r| pieces.push(r));
        rest = after;
    }
    assert_eq!((pieces, reader.stats()), (out, stats));
}

#[test]
fn a_message_of_another_length_a_changed_bit_and_a_cut_message_give_nothing() {
    let mut noise = Lcg(24);
    let good = made_up(&mut noise);
    let heard = |data: &[bool]| read_all(5, &Air::new(5, 5 * data.len() + 60).send(data, 12.0, 5_000.0, 0.0, 0.4).heard(&mut Lcg(25), 20.0));
    let bits = on_air(&good);
    assert_eq!(heard(&bits).0.len(), 1);
    // the message without its flags: every bit changed in turn
    for at in 32..bits.len() - 8 {
        let mut changed = bits.clone();
        changed[at] = !changed[at];
        assert!(heard(&changed).0.is_empty(), "bit {at}");
    }
    // no flag before, none after
    let first_flag = 24..32;
    assert!(heard(&bits[first_flag.end..]).0.is_empty() && heard(&bits[..bits.len() - 8]).0.is_empty());
    // a bit more than a message, five 1s at its end and no 0 stuffed after them: the
    // flag's own 0 is not to be taken for that
    let (flag, mut data) = ([0, 1, 1, 1, 1, 1, 1, 0].map(|b| b == 1), Vec::new());
    let mut m = Bits::default();
    loop {
        // a message whose check sequence ends in 01111, so that one 1 more makes five
        m.0.clear();
        m.put(5, 6).put(0, 2);
        (0..20).for_each(|_| { m.put(noise.next(256) as i64, 8); });
        let whole = on_air(&m);
        data.clear();
        data.extend_from_slice(&whole[..whole.len() - 8]);
        if data.ends_with(&[false, true, true, true, true]) {
            break;
        }
    }
    data.push(true);
    data.extend(flag);
    assert!(heard(&data).0.is_empty());
    data.remove(data.len() - 9);
    assert_eq!(heard(&data).0.len(), 1);
    // 160 and 176 bits, and the 424 of the message that carries a name: never tried
    for bytes in [20, 22, 53] {
        let mut m = Bits::default();
        (0..bytes).for_each(|k| { m.put(if k == 0 { 5 << 2 } else { noise.next(256) as i64 }, 8); });
        let (out, stats) = heard(&on_air(&m));
        assert!(out.is_empty() && stats.tries == 0, "{bytes} bytes: {stats:?}");
    }
    // 168 bits of another type: the type, and nothing else
    let mut m = Bits::default();
    m.put(24, 6).put(0, 2);
    (0..20).for_each(|_| { m.put(noise.next(256) as i64, 8); });
    assert_eq!(heard(&on_air(&m)).0.iter().map(|r| r.report).collect::<Vec<_>>(), [Report::Other { message_type: 24 }]);
}

#[test]
fn noise_gives_tries_and_no_message_and_silence_gives_neither() {
    let mut noise = Lcg(26);
    // one minute at 96 000 samples a second
    let (out, stats) = read_all(10, &Air::new(10, 5_760_000).heard(&mut noise, 1_000.0));
    assert!(out.is_empty());
    assert_eq!(stats.tries, 99);
    for level in [0i16, 900, i16::MAX, i16::MIN] {
        assert_eq!(read_all(5, &vec![[level, level]; 20_000]).1.tries, 0);
    }
}

#[test]
fn a_reader_is_made_only_for_a_whole_number_of_samples_a_bit() {
    for rate in [0, 9_600, 28_800, 44_100, 48_001, 201_600, u32::MAX] {
        assert!(Reader::new(rate).is_none(), "{rate}");
    }
    assert!([38_400, 48_000, 96_000, 192_000].into_iter().all(|rate| Reader::new(rate).is_some()));
}

#[test]
fn samples_of_three_ships_go_all_the_way_to_the_count_of_those_that_jumped() {
    let limits = Limits { max_knots10: 600, place_error_m: 200 };
    let mut tracker = Tracker::<8>::new(Setup { limits, time_slack_ms: 100, forget_after_ms: 600_000, together_ms: 60_000 }).unwrap();
    let mut reader = Reader::new(48_000).unwrap();
    let mut noise = Lcg(27);
    let mut most_together = 0;
    // Each ship reports every ten seconds; from the fourth report on, two of the three
    // are half a degree east. Between the messages nothing is on air, and the samples
    // are left out: the clock is the test's.
    for k in 0..18u64 {
        let (ship, round) = (k % 3, k / 3);
        let east = if ship < 2 && round >= 3 { 300_000 } else { 0 };
        let m = small_craft(200_000_000 + ship as i64, 17_100_000 + 60_000 * ship as i64 + east, 26_400_000, [0; 7], 0);
        let mut heard = Vec::new();
        reader.push(&Air::new(5, 1_400).send(&on_air(&m), 9.0, 2_000.0, 250.0 * ship as f64, 0.4).heard(&mut noise, 50.0), |r| heard.push(r.report));
        assert_eq!(heard.len(), 1, "message {k}");
        let sighting = heard[0].sighting(10_000 * round + 1_000 * ship).expect("a position report");
        if let Ok(Step::Implausible { together, .. }) = tracker.report(&sighting) {
            most_together = most_together.max(together);
        }
    }
    assert_eq!((most_together, reader.stats().messages), (2, 18));
}

#[test]
fn a_reader_prints_counts_and_nothing_of_a_ship() {
    let reader = Reader::new(48_000).unwrap();
    assert_eq!(format!("{reader:?}"), format!("Reader {{ per_bit: 5, stats: {:?}, .. }}", reader.stats()));
}
