// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Frames are built here from the layout the sources give, by an encoder that is this
//! file's own: the position coding in floating point, as the sources write it, which a
//! test on a host may use and the library may not. No frame is a recording.

use crate::cpr::{self, Coded};
use crate::track::{verdict, Limits, Place, Verdict};
use crate::*;

struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }
    fn between(&mut self, low: f64, high: f64) -> f64 {
        low + (high - low) * self.next(1 << 30) as f64 / (1u64 << 30) as f64
    }
}

/// A 56-bit message put together field by field, in the order sent.
#[derive(Default)]
struct Me(u64, u32);
impl Me {
    fn put(mut self, value: u32, bits: u32) -> Self {
        assert!(bits <= 32 && (value as u64) < 1 << bits, "{value} in {bits} bits");
        self.0 = self.0 << bits | value as u64;
        self.1 += bits;
        self
    }
    fn done(self) -> u64 {
        assert_eq!(self.1, 56, "a message is 56 bits");
        self.0
    }
}

/// A frame: the first byte, the address, the message, and the parity that is right.
fn frame(first: u8, address: u32, me: u64) -> [u8; 14] {
    let mut f = [0u8; 14];
    f[0] = first;
    f[1..4].copy_from_slice(&address.to_be_bytes()[1..]);
    f[4..11].copy_from_slice(&me.to_be_bytes()[1..]);
    let rest = long_division(&f[..11]);
    f[11..].copy_from_slice(&rest.to_be_bytes()[1..]);
    f
}

/// Format 17 from a transponder that says it is airborne.
const DF17: u8 = 17 << 3 | 5;

/// The parity by long division on the bits, as one would do it by hand: the data, 24
/// zero bits after it, and the generator taken off wherever a one leads.
fn long_division(data: &[u8]) -> u32 {
    let mut bits: Vec<bool> = data.iter().flat_map(|byte| (0..8).rev().map(move |at| byte >> at & 1 == 1)).collect();
    bits.extend([false; 24]);
    // x²⁴ + x²³ + … + x¹² + x¹⁰ + x³ + 1, the highest power first
    let generator: Vec<bool> = (0..=24).rev().map(|power| power >= 12 || matches!(power, 10 | 3 | 0)).collect();
    for at in 0..bits.len() - 24 {
        if bits[at] {
            for (k, g) in generator.iter().enumerate() {
                bits[at + k] ^= g;
            }
        }
    }
    bits[bits.len() - 24..].iter().fold(0, |rest, bit| rest << 1 | *bit as u32)
}

fn position_me(type_code: u32, surveillance: u32, bit_8: u32, altitude: u32, utc: u32, coded: Coded) -> u64 {
    Me::default().put(type_code, 5).put(surveillance, 2).put(bit_8, 1).put(altitude, 12).put(utc, 1).put(coded.odd as u32, 1).put(coded.lat, 17).put(coded.lon, 17).done()
}

fn position(f: &[u8]) -> AirbornePosition {
    match read(f) {
        Ok(Squitter { message: Message::AirbornePosition(p), .. }) => p,
        other => panic!("{other:?}"),
    }
}

fn velocity(f: &[u8]) -> AirborneVelocity {
    match read(f) {
        Ok(Squitter { message: Message::AirborneVelocity(v), .. }) => v,
        other => panic!("{other:?}"),
    }
}

// ---- the frame and its parity ----

#[test]
fn the_generator_is_the_one_the_sources_write_out() {
    // one source lists the powers, another gives the bits and the hexadecimal
    let from_powers = (12..=24).chain([10, 3, 0]).fold(0u32, |g, power| g | 1 << power);
    assert_eq!(from_powers, GENERATOR);
    assert_eq!(format!("{GENERATOR:b}"), "1111111111111010000001001");
}

#[test]
fn the_parity_is_the_remainder_of_long_division() {
    let mut rng = Lcg(3);
    for _ in 0..2_000 {
        let data: Vec<u8> = (0..11).map(|_| rng.next(256) as u8).collect();
        assert_eq!(parity(&data), long_division(&data));
        let mut f = [0u8; 14];
        f[..11].copy_from_slice(&data);
        f[11..].copy_from_slice(&parity(&data).to_be_bytes()[1..]);
        assert_eq!(remainder(&f), 0);
        // the remainder of a frame is the same division carried over all 112 bits
        f[13] ^= 0x10;
        assert_eq!(remainder(&f), 0x10);
    }
    assert_eq!(parity(&[]), 0);
    assert_eq!(parity(&[0; 11]), 0);
}

#[test]
fn one_bit_changed_anywhere_is_refused() {
    let f = frame(DF17, 0xABCDEF, position_me(11, 0, 0, 0xC38, 0, Coded { odd: false, lat: 93_000, lon: 51_372 }));
    assert!(read(&f).is_ok());
    for bit in 0..112 {
        let mut g = f;
        g[bit / 8] ^= 0x80 >> (bit % 8);
        match read(&g) {
            Err(FrameError::Parity) => {}
            // a changed format is another kind of frame, whose parity is not ours to check
            Err(FrameError::NotRead { downlink_format, .. }) => assert!(bit < 5 && !matches!(downlink_format, 17 | 18)),
            other => panic!("bit {bit}: {other:?}"),
        }
    }
    // two bits changed, a burst of 24: still refused
    for first in 0..88 {
        let mut g = f;
        for bit in [first, first + 23] {
            g[bit / 8] ^= 0x80 >> (bit % 8);
        }
        assert!(read(&g).is_err(), "bits {first} and {}", first + 23);
    }
}

#[test]
fn a_frame_is_fourteen_bytes_and_format_17_or_18() {
    let me = position_me(11, 0, 0, 0xC38, 0, Coded { odd: false, lat: 1, lon: 2 });
    let f = frame(DF17, 0x123456, me);
    for bytes in [0, 1, 7, 13, 15, 28] {
        let mut longer = f.to_vec();
        longer.resize(bytes, 0);
        assert_eq!(read(&longer), Err(FrameError::Length { bytes }));
    }
    // every other format, with a parity that would be right, is not read
    for downlink_format in (0..32u8).filter(|d| !matches!(d, 17 | 18)) {
        for control in [0, 5, 7] {
            assert_eq!(read(&frame(downlink_format << 3 | control, 0x123456, me)), Err(FrameError::NotRead { downlink_format, control }));
        }
    }
    // format 17: the three bits are the capability, whatever they are
    for capability in 0..8 {
        assert_eq!(read(&frame(17 << 3 | capability, 0x123456, me)).unwrap().sender, Sender::Transponder { capability });
    }
    // format 18: only a device reporting its own address
    assert_eq!(read(&frame(18 << 3, 0x123456, me)).unwrap().sender, Sender::Other);
    for control in 1..8 {
        assert_eq!(read(&frame(18 << 3 | control, 0x123456, me)), Err(FrameError::NotRead { downlink_format: 18, control }));
        // and its parity is looked at first
        let mut broken = frame(18 << 3 | control, 0x123456, me);
        broken[9] ^= 1;
        assert_eq!(read(&broken), Err(FrameError::Parity));
    }
    for address in [0, 1, 0x800000, 0xFFFFFF, 0x40621D] {
        assert_eq!(read(&frame(DF17, address, me)).unwrap().address, address);
    }
}

#[test]
fn any_other_message_is_named_and_not_read() {
    let mut rng = Lcg(5);
    for type_code in (0..32u32).filter(|t| !matches!(t, 9..=22)) {
        let rest = rng.next(1 << 51);
        let me = (type_code as u64) << 51 | rest;
        assert_eq!(read(&frame(DF17, 7, me)).unwrap().message, Message::Other { type_code: type_code as u8 });
    }
    // type code 19 with a subtype the sources reserve
    for subtype in [0u32, 5, 6, 7] {
        let me = Me::default().put(19, 5).put(subtype, 3).put(0xFFFF, 16).put(0xFFFF_FFFF, 32).done();
        assert_eq!(read(&frame(DF17, 7, me)).unwrap().message, Message::Other { type_code: 19 });
    }
    // the identification message, type codes 1 to 4, carries a call sign: there is no reader
    for type_code in 1..=4 {
        let me = Me::default().put(type_code, 5).put(3, 3).put(0x0B2C_C371, 32).put(0xC32C, 16).done();
        assert_eq!(read(&frame(DF17, 7, me)).unwrap().message, Message::Other { type_code: type_code as u8 });
    }
}

// ---- the position report ----

#[test]
fn every_field_of_a_position_report_comes_back() {
    let mut rng = Lcg(9);
    for _ in 0..3_000 {
        let type_code = [9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 20, 21, 22][rng.next(13) as usize];
        let (surveillance, bit_8, altitude, utc) = (rng.next(4) as u32, rng.next(2) as u32, rng.next(4096) as u32, rng.next(2) as u32);
        let coded = Coded { odd: rng.next(2) == 1, lat: rng.next(1 << 17) as u32, lon: rng.next(1 << 17) as u32 };
        let p = position(&frame(DF17, 1, position_me(type_code, surveillance, bit_8, altitude, utc, coded)));
        assert_eq!((p.type_code as u32, p.surveillance as u32, p.bit_8 as u32, p.utc as u32, p.coded), (type_code, surveillance, bit_8, utc, coded));
        let expected = if type_code >= 20 {
            Altitude::HeightMetres(altitude as u16)
        } else if altitude == 0 {
            Altitude::NotAvailable
        } else if altitude >> 4 & 1 == 1 {
            // the eighth bit taken out, the other eleven count 25 ft from −1000 ft
            let n = (0..12).rev().filter(|at| *at != 4).fold(0, |n, at| n << 1 | (altitude >> at & 1) as i32);
            Altitude::Feet(25 * n - 1000)
        } else {
            Altitude::Coded100 { bits: altitude as u16 }
        };
        assert_eq!(p.altitude, expected);
    }
}

#[test]
fn the_altitude_runs_from_1000_feet_below_to_50175_above() {
    let at = |altitude: u32| position(&frame(DF17, 1, position_me(11, 0, 0, altitude, 0, Coded { odd: false, lat: 0, lon: 0 }))).altitude;
    // only the eighth bit set: the count is zero
    assert_eq!(at(0b0000_0001_0000), Altitude::Feet(-1000));
    assert_eq!(at(0b0000_0001_0001), Altitude::Feet(-975));
    // the count's fifth bit sits on the other side of the eighth
    assert_eq!(at(0b0000_0011_0000), Altitude::Feet(-600));
    assert_eq!(at(0b1111_1111_1111), Altitude::Feet(25 * 2047 - 1000));
    assert_eq!(25 * 2047 - 1000, 50_175);
    // 1560 steps
    assert_eq!(at(0b1100_0011_1000), Altitude::Feet(38_000));
    assert_eq!(at(0), Altitude::NotAvailable);
    // the eighth bit clear and something else set: the older code, handed on
    assert_eq!(at(0b1100_0010_1000), Altitude::Coded100 { bits: 0b1100_0010_1000 });
    // a height from a navigation receiver is the field as a number, zero included
    let height = |altitude: u32| position(&frame(DF17, 1, position_me(20, 0, 0, altitude, 0, Coded { odd: false, lat: 0, lon: 0 }))).altitude;
    assert_eq!((height(0), height(0b0000_0001_0000), height(4095)), (Altitude::HeightMetres(0), Altitude::HeightMetres(16), Altitude::HeightMetres(4095)));
}

// ---- the velocity report ----

#[allow(clippy::too_many_arguments)]
fn velocity_me(subtype: u32, flags: (u32, u32, u32), first: (u32, u32), second: (u32, u32), rate: (u32, u32, u32), difference: (u32, u32)) -> u64 {
    Me::default()
        .put(19, 5)
        .put(subtype, 3)
        .put(flags.0, 1)
        .put(flags.1, 1)
        .put(flags.2, 3)
        .put(first.0, 1)
        .put(first.1, 10)
        .put(second.0, 1)
        .put(second.1, 10)
        .put(rate.0, 1)
        .put(rate.1, 1)
        .put(rate.2, 9)
        .put(0, 2)
        .put(difference.0, 1)
        .put(difference.1, 7)
        .done()
}

#[test]
fn velocity_over_the_ground_is_east_and_north_in_knots() {
    let read = |subtype, first, second| velocity(&frame(DF17, 1, velocity_me(subtype, (0, 0, 0), first, second, (0, 0, 0), (0, 0)))).motion;
    // a value is one more than the knots; the direction bit set is west, and south
    assert_eq!(read(1, (1, 9), (1, 160)), Motion::OverGround { east: Component::Knots(-8), north: Component::Knots(-159) });
    assert_eq!(read(1, (0, 9), (0, 160)), Motion::OverGround { east: Component::Knots(8), north: Component::Knots(159) });
    assert_eq!(read(1, (0, 1), (1, 1)), Motion::OverGround { east: Component::Knots(0), north: Component::Knots(0) });
    assert_eq!(read(1, (0, 1022), (1, 1022)), Motion::OverGround { east: Component::Knots(1021), north: Component::Knots(-1021) });
    // the supersonic subtype counts in fours
    assert_eq!(read(2, (1, 2), (0, 1022)), Motion::OverGround { east: Component::Knots(-4), north: Component::Knots(4084) });
    // zero is no information, and a full field is "more than"
    assert_eq!(read(1, (1, 0), (0, 1023)), Motion::OverGround { east: Component::NotAvailable, north: Component::MoreThan(1021) });
    assert_eq!(read(2, (1, 1023), (1, 0)), Motion::OverGround { east: Component::MoreThan(-4086), north: Component::NotAvailable });
    // the speed is the two together, rounded down; none without both
    assert_eq!(read(1, (1, 9), (1, 160)).ground_speed_knots(), Some(159));
    assert_eq!(read(1, (0, 4), (0, 5)).ground_speed_knots(), Some(5));
    assert_eq!(read(2, (0, 1022), (0, 1022)).ground_speed_knots(), Some(5775));
    assert_eq!(read(1, (0, 0), (0, 5)).ground_speed_knots(), None);
    assert_eq!(read(1, (0, 5), (0, 1023)).ground_speed_knots(), None);
}

#[test]
fn heading_and_airspeed_are_read_for_the_other_two_subtypes() {
    let read = |subtype, first, second| velocity(&frame(DF17, 1, velocity_me(subtype, (0, 0, 0), first, second, (0, 0, 0), (0, 0)))).motion;
    assert_eq!(read(3, (1, 694), (1, 376)), Motion::ThroughAir { heading: Some(694), true_airspeed: true, airspeed: Airspeed::Knots(375) });
    // no heading when the report says it has none, whatever the field holds
    assert_eq!(read(3, (0, 694), (0, 1)), Motion::ThroughAir { heading: None, true_airspeed: false, airspeed: Airspeed::Knots(0) });
    assert_eq!(read(4, (1, 0), (0, 1022)), Motion::ThroughAir { heading: Some(0), true_airspeed: false, airspeed: Airspeed::Knots(4084) });
    assert_eq!(read(3, (1, 1023), (0, 0)), Motion::ThroughAir { heading: Some(1023), true_airspeed: false, airspeed: Airspeed::NotAvailable });
    assert_eq!(read(3, (1, 1), (0, 1023)), Motion::ThroughAir { heading: Some(1), true_airspeed: false, airspeed: Airspeed::MoreThan(1021) });
    assert_eq!(read(4, (1, 1), (0, 1023)), Motion::ThroughAir { heading: Some(1), true_airspeed: false, airspeed: Airspeed::MoreThan(4086) });
    assert_eq!(read(3, (1, 1), (0, 5)).ground_speed_knots(), None);
}

#[test]
fn the_rate_of_climb_the_height_difference_and_the_flags_are_read() {
    let read = |flags, rate, difference| velocity(&frame(DF17, 1, velocity_me(1, flags, (0, 1), (0, 1), rate, difference)));
    let v = read((0, 1, 0), (0, 1, 14), (0, 23));
    assert_eq!((v.vertical_rate, v.vertical_rate_from_pressure, v.height_difference), (VerticalRate::FeetPerMinute(-832), false, Difference::Feet(550)));
    assert_eq!((v.subtype, v.intent_change, v.bit_10, v.uncertainty), (1, false, true, 0));
    let v = read((1, 0, 5), (1, 0, 37), (1, 2));
    assert_eq!((v.vertical_rate, v.vertical_rate_from_pressure, v.height_difference), (VerticalRate::FeetPerMinute(2304), true, Difference::Feet(-25)));
    assert_eq!((v.intent_change, v.bit_10, v.uncertainty), (true, false, 5));
    // the ends of each field
    let rate = |sign, value| read((0, 0, 7), (0, sign, value), (0, 0)).vertical_rate;
    assert_eq!((rate(0, 0), rate(1, 0)), (VerticalRate::NotAvailable, VerticalRate::NotAvailable));
    assert_eq!((rate(0, 1), rate(1, 1)), (VerticalRate::FeetPerMinute(0), VerticalRate::FeetPerMinute(0)));
    assert_eq!((rate(0, 2), rate(1, 510)), (VerticalRate::FeetPerMinute(64), VerticalRate::FeetPerMinute(-32_576)));
    assert_eq!((rate(0, 511), rate(1, 511)), (VerticalRate::MoreThan(32_608), VerticalRate::MoreThan(-32_608)));
    let difference = |sign, value| read((0, 0, 0), (0, 0, 0), (sign, value)).height_difference;
    assert_eq!((difference(0, 0), difference(1, 0)), (Difference::NotAvailable, Difference::NotAvailable));
    assert_eq!((difference(0, 1), difference(1, 126)), (Difference::Feet(0), Difference::Feet(-3_125)));
    // the sources differ on a full field; the Annex is followed
    assert_eq!((difference(0, 127), difference(1, 127)), (Difference::MoreThan(3_137), Difference::MoreThan(-3_137)));
    assert_eq!(read((0, 0, 7), (0, 0, 0), (0, 0)).uncertainty, 7);
}

// ---- from the low bits to a place ----

fn modulo(x: f64, y: f64) -> f64 {
    x - y * (x / y).floor()
}

/// The number of longitude zones by the sources' formula and its special cases.
fn zones_by_formula(lat: f64) -> u8 {
    let lat = lat.abs();
    if lat == 0.0 {
        59
    } else if lat == 87.0 {
        2
    } else if lat > 87.0 {
        1
    } else {
        let step = 1.0 - (std::f64::consts::PI / 30.0).cos();
        (2.0 * std::f64::consts::PI / (1.0 - step / lat.to_radians().cos().powi(2)).acos()).floor() as u8
    }
}

/// The encoding as the sources write it, and the place a decoder must come back to:
/// the middle of the step the aircraft is in.
fn encode(lat: f64, lon: f64, odd: bool) -> (Coded, f64, f64) {
    let i = odd as u8 as f64;
    let zone = 360.0 / (60.0 - i);
    let yz = (131_072.0 * modulo(lat, zone) / zone + 0.5).floor();
    let recovered = zone * (yz / 131_072.0 + (lat / zone).floor());
    let wide = 360.0 / (zones_by_formula(recovered) as f64 - i).max(1.0);
    let xz = (131_072.0 * modulo(lon, wide) / wide + 0.5).floor();
    let recovered_lon = wide * (xz / 131_072.0 + (lon / wide).floor());
    (Coded { odd, lat: yz as u32 % 131_072, lon: xz as u32 % 131_072 }, recovered, recovered_lon)
}

fn degrees(place: Place) -> (f64, f64) {
    (place.lat as f64 / 1e7, place.lon as f64 / 1e7)
}

/// How far two longitudes are apart, the short way, degrees.
fn around(a: f64, b: f64) -> f64 {
    let d = modulo(a - b, 360.0);
    d.min(360.0 - d)
}

#[test]
fn the_table_of_zone_changes_is_the_sources_formula() {
    // the latitude at which the count changes to NL, for NL from 2 to 59
    let step = 1.0 - (std::f64::consts::PI / 30.0).cos();
    for nl in 2..=59u8 {
        let change = (step / (1.0 - (2.0 * std::f64::consts::PI / nl as f64).cos())).sqrt().acos().to_degrees();
        let at = (change * 1e9).round() as i64;
        // on it and just inside: NL zones; just outside: one fewer
        assert_eq!(cpr::longitude_zones(at), nl, "at the change to {nl}");
        assert_eq!(cpr::longitude_zones(at - 2), nl);
        assert_eq!(cpr::longitude_zones(-(at - 2)), nl);
        assert_eq!(cpr::longitude_zones(at + 2), nl - 1, "past the change to {nl}");
        assert_eq!(cpr::longitude_zones(-(at + 2)), nl - 1);
    }
    assert_eq!((cpr::longitude_zones(0), cpr::longitude_zones(87_000_000_000), cpr::longitude_zones(-87_000_000_000)), (59, 2, 2));
    assert_eq!((cpr::longitude_zones(87_000_000_001), cpr::longitude_zones(-90_000_000_000), cpr::longitude_zones(i64::MIN)), (1, 1, 1));
    // and between the changes it is the formula with the arc cosine
    let mut rng = Lcg(21);
    for _ in 0..50_000 {
        let lat = rng.between(-90.0, 90.0);
        assert_eq!(cpr::longitude_zones((lat * 1e9).round() as i64), zones_by_formula(lat), "{lat}");
    }
}

#[test]
fn an_even_and_an_odd_report_of_one_place_give_that_place() {
    let mut rng = Lcg(33);
    let mut none = 0;
    for round in 0..40_000 {
        let lat = if round % 8 == 0 { rng.between(-90.0, 90.0) } else { rng.between(-86.9, 86.9) };
        let lon = rng.between(-180.0, 180.0);
        let (even, even_lat, even_lon) = encode(lat, lon, false);
        let (odd, odd_lat, odd_lon) = encode(lat, lon, true);
        for latest_is_odd in [false, true] {
            let Some(place) = cpr::global(even, odd, latest_is_odd) else {
                none += 1;
                continue;
            };
            let (want_lat, want_lon) = if latest_is_odd { (odd_lat, odd_lon) } else { (even_lat, even_lon) };
            let (got_lat, got_lon) = degrees(place);
            // the middle of the step, to the 10⁻⁷ degree handed on
            assert!((got_lat - want_lat).abs() < 1.1e-7, "round {round}: latitude {got_lat} for {want_lat}");
            assert!(around(got_lon, want_lon) < 1.1e-7, "round {round}: longitude {got_lon} for {want_lon} at {lat}");
            // and the step is about five metres: 6° / 2¹⁸ of latitude
            assert!((got_lat - lat).abs() <= 360.0 / 59.0 / 262_144.0 + 1e-7);
        }
    }
    // a place whose two latitudes straddle a change of zone count gives none, and that is rare
    assert!(none <= 40, "{none} pairs gave no place");
}

#[test]
fn a_pair_from_an_aircraft_that_moved_gives_where_it_was_last() {
    let mut rng = Lcg(41);
    let (mut none, mut right) = (0, 0);
    for round in 0..20_000 {
        let (lat, lon) = (rng.between(-80.0, 80.0), rng.between(-180.0, 180.0));
        // up to about a nautical mile and a half between the two reports
        let (then_lat, then_lon) = (lat + rng.between(-0.02, 0.02), lon + rng.between(-0.02, 0.02));
        let latest_is_odd = round % 2 == 0;
        let (even, odd, want) = if latest_is_odd {
            let (odd, want_lat, want_lon) = encode(lat, lon, true);
            (encode(then_lat, then_lon, false).0, odd, (want_lat, want_lon))
        } else {
            let (even, want_lat, want_lon) = encode(lat, lon, false);
            (even, encode(then_lat, then_lon, true).0, (want_lat, want_lon))
        };
        match cpr::global(even, odd, latest_is_odd) {
            None => none += 1,
            Some(place) => {
                let (got_lat, got_lon) = degrees(place);
                assert!((got_lat - want.0).abs() < 1.1e-7 && around(got_lon, want.1) < 1.1e-7, "round {round}: {got_lat} {got_lon} for {want:?}");
                right += 1;
            }
        }
    }
    // the two reports on either side of a change of zone count: wait for another pair
    assert!(right > 19_800 && none < 200, "{right} right, {none} none");
}

#[test]
fn a_pair_is_refused_when_it_is_not_a_pair() {
    let (even, _, _) = encode(52.2572, 3.9194, false);
    let (odd, _, _) = encode(52.2572, 3.9194, true);
    assert!(cpr::global(even, odd, false).is_some());
    // two of one format, or the two in each other's seat
    assert_eq!(cpr::global(even, even, false), None);
    assert_eq!(cpr::global(odd, odd, true), None);
    assert_eq!(cpr::global(odd, even, false), None);
    // a field over 17 bits
    for wide in [Coded { lat: 1 << 17, ..even }, Coded { lon: 1 << 17, ..even }, Coded { lat: u32::MAX, lon: u32::MAX, ..even }] {
        assert_eq!(cpr::global(wide, odd, false), None);
        assert_eq!(cpr::local(wide, Place { lat: 0, lon: 0 }), None);
    }
    assert_eq!(cpr::global(even, Coded { lat: 1 << 17, ..odd }, false), None);
    assert_eq!(cpr::global(even, Coded { lon: odd.lon + (1 << 17), ..odd }, false), None);
    assert_eq!(cpr::global(Coded { lon: even.lon + (1 << 17), ..even }, odd, true), None);
    // the two latitudes on either side of the change at 87°: no place from this pair
    let (below, _, _) = encode(86.9999, 10.0, false);
    let (above, _, _) = encode(87.0001, 10.0, true);
    assert_eq!(cpr::global(below, above, true), None);
    // a pair whose latitude comes out off the globe: zone index 20 is 120° north
    let off = cpr::global(Coded { odd: false, lat: 0, lon: 0 }, Coded { odd: true, lat: 87_381, lon: 0 }, false);
    assert_eq!(off, None);
}

#[test]
fn one_report_beside_a_place_that_is_near_gives_the_place() {
    let mut rng = Lcg(55);
    for round in 0..40_000 {
        let lat = if round % 8 == 0 { rng.between(-90.0, 90.0) } else { rng.between(-85.0, 85.0) };
        let lon = rng.between(-180.0, 180.0);
        let odd = round % 2 == 0;
        let (coded, want_lat, want_lon) = encode(lat, lon, odd);
        // a reference within a degree and a half of latitude, and of longitude where a zone is narrow
        let near_lat = (lat + rng.between(-1.5, 1.5)).clamp(-90.0, 90.0);
        let near_lon = modulo(lon + rng.between(-1.5, 1.5) + 180.0, 360.0) - 180.0;
        let near = Place { lat: (near_lat * 1e7).round() as i32, lon: (near_lon * 1e7).round() as i32 };
        let place = cpr::local(coded, near).unwrap_or_else(|| panic!("round {round}: none for {lat} {lon} near {near:?}"));
        let (got_lat, got_lon) = degrees(place);
        assert!((got_lat - want_lat).abs() < 1.1e-7, "round {round}: latitude {got_lat} for {want_lat}");
        assert!(around(got_lon, want_lon) < 1.1e-7, "round {round}: longitude {got_lon} for {want_lon} at {lat}");
    }
}

#[test]
fn one_report_beside_a_place_that_is_not_near_gives_a_wrong_place_on_the_globe() {
    // the same report read beside a place one latitude zone north: six degrees off, and nothing says so
    let (coded, want_lat, _) = encode(40.0, 20.0, false);
    let right = cpr::local(coded, Place { lat: 400_000_000, lon: 200_000_000 }).unwrap();
    let wrong = cpr::local(coded, Place { lat: 460_000_000, lon: 200_000_000 }).unwrap();
    assert!((degrees(right).0 - want_lat).abs() < 1.1e-7);
    assert!((degrees(wrong).0 - want_lat - 6.0).abs() < 1.1e-7 && wrong.is_on_globe());
    // which is what the check on a pair of places is for
    let limits = Limits { max_knots10: 7_000, place_error_m: 100 };
    assert!(matches!(verdict(right, wrong, 10_000, &limits), Verdict::ImplausibleTrack { .. }));
    // a report whose nearest zone beside the pole lies past it gives none
    assert_eq!(cpr::local(Coded { odd: false, lat: 1_000, lon: 0 }, Place { lat: 900_000_000, lon: 0 }), None);
    assert_eq!(cpr::local(Coded { odd: true, lat: 130_000, lon: 0 }, Place { lat: -900_000_000, lon: 0 }), None);
    // a reference off the globe gives none
    assert_eq!(cpr::local(coded, Place { lat: 900_000_001, lon: 0 }), None);
    assert_eq!(cpr::local(coded, Place { lat: 0, lon: -1_800_000_001 }), None);
}

#[test]
fn a_reference_just_under_half_a_zone_away_still_gives_the_place() {
    let mut rng = Lcg(77);
    for round in 0..20_000 {
        let odd = round % 2 == 0;
        let zone = 360.0 / if odd { 59.0 } else { 60.0 };
        let (lat, lon) = (rng.between(-86.0, 86.0), rng.between(-180.0, 180.0));
        let (coded, want_lat, want_lon) = encode(lat, lon, odd);
        // 0.40 to 0.49 of a latitude zone north or south, about 2.4° to 3°, where the globe has room
        let off = rng.between(0.40, 0.49) * zone * if round % 4 < 2 { 1.0 } else { -1.0 };
        let near_lat = if (lat + off).abs() <= 90.0 { lat + off } else { lat - off };
        let near = Place { lat: (near_lat * 1e7).round() as i32, lon: (lon * 1e7).round() as i32 };
        let (got_lat, got_lon) = degrees(cpr::local(coded, near).unwrap());
        assert!((got_lat - want_lat).abs() < 1.1e-7 && around(got_lon, want_lon) < 1.1e-7, "round {round}: {got_lat} {got_lon} for {want_lat} {want_lon} near {near_lat}");
    }
}

#[test]
fn a_place_is_handed_on_to_the_nearest_unit() {
    // one step into the first zone, even: 6° / 2¹⁷ is 457.76 units north, and 360° / 59 / 2¹⁷ is 465.52 east
    let place = cpr::local(Coded { odd: false, lat: 1, lon: 1 }, Place { lat: 0, lon: 0 }).unwrap();
    assert_eq!((place.lat, place.lon), (458, 466));
    // odd: 360° / 59 / 2¹⁷ north, and 58 zones round: 473.55 east
    let place = cpr::local(Coded { odd: true, lat: 1, lon: 1 }, Place { lat: 0, lon: 0 }).unwrap();
    assert_eq!((place.lat, place.lon), (466, 474));
    // a pair on the meridian opposite Greenwich comes out as 180° west, not east
    let ((even, _, _), (odd, _, _)) = (encode(0.0, 180.0, false), encode(0.0, 180.0, true));
    assert_eq!((even.lon, odd.lon), (65_536, 0));
    for latest_is_odd in [false, true] {
        assert_eq!(cpr::global(even, odd, latest_is_odd), Some(Place { lat: 0, lon: -1_800_000_000 }));
    }
    assert_eq!(cpr::local(even, Place { lat: 0, lon: 1_799_000_000 }), Some(Place { lat: 0, lon: -1_800_000_000 }));
}

#[test]
fn the_edges_of_the_globe_come_out_on_it() {
    // across the line where east meets west, both ways
    for (lat, lon, near_lon) in [(10.0, 179.9999, -179.9), (10.0, -179.9999, 179.9), (-45.0, 180.0, 179.0), (60.0, -180.0, -179.0)] {
        let (coded, want_lat, want_lon) = encode(lat, lon, true);
        let near = Place { lat: (lat * 1e7) as i32, lon: (near_lon * 1e7) as i32 };
        let (got_lat, got_lon) = degrees(cpr::local(coded, near).unwrap());
        assert!((got_lat - want_lat).abs() < 1.1e-7 && around(got_lon, want_lon) < 1.1e-7, "{lat} {lon}: {got_lat} {got_lon}");
        assert!((-180.0..=180.0).contains(&got_lon));
    }
    // the poles and the equator, from a pair
    for (lat, lon) in [(90.0, 0.0), (-90.0, 0.0), (89.9, 100.0), (-89.9, -100.0), (0.0, 0.0), (0.0, -180.0), (87.0, 45.0), (-87.0, 45.0)] {
        let ((even, even_lat, _), (odd, _, _)) = (encode(lat, lon, false), encode(lat, lon, true));
        let place = cpr::global(even, odd, false).unwrap_or_else(|| panic!("{lat} {lon}"));
        assert!((degrees(place).0 - even_lat).abs() < 1.1e-7 && place.is_on_globe(), "{lat} {lon}: {place:?}");
    }
}

#[test]
fn two_frames_of_one_aircraft_go_from_bytes_to_a_place_and_to_the_track_check() {
    // 38 000 ft over 52.2572° north, 3.9194° east, then a pair three kilometres on
    let pair = |lat: f64, lon: f64| {
        let even = frame(DF17, 0x4B1234, position_me(11, 0, 0, 0xC38, 0, encode(lat, lon, false).0));
        let odd = frame(DF17, 0x4B1234, position_me(11, 0, 0, 0xC38, 0, encode(lat, lon, true).0));
        let (even, odd) = (position(&even), position(&odd));
        assert_eq!((even.altitude, even.coded.odd, odd.coded.odd), (Altitude::Feet(38_000), false, true));
        cpr::global(even.coded, odd.coded, true).unwrap()
    };
    let first = pair(52.2572, 3.9194);
    assert!((degrees(first).0 - 52.2572).abs() < 3e-5 && (degrees(first).1 - 3.9194).abs() < 6e-5);
    let limits = Limits { max_knots10: 7_000, place_error_m: 100 };
    // 0.027° of latitude is 3 km: in ten seconds about 560 knots, in one second ten times that
    let second = pair(52.2842, 3.9194);
    assert!(matches!(verdict(first, second, 10_000, &limits), Verdict::Possible { at_least_knots10: 5_000..=5_900 }));
    assert!(matches!(verdict(first, second, 1_000, &limits), Verdict::ImplausibleTrack { .. }));
    // and one report of the second pair beside the first place gives the second place
    let (coded, _, _) = encode(52.2842, 3.9194, false);
    let near = cpr::local(coded, first).unwrap();
    assert!((near.lat - second.lat).abs() <= 300 && (near.lon - second.lon).abs() <= 300, "{near:?} {second:?}");
}

// ---- from the frames of several aircraft to places, and to the count of those that jumped ----

use crate::places::{key, sighting, Keeper, Placed};
use crate::track::{Step, Tracker};

/// Format 18 with control field 0: a sender that is not a transponder.
const DF18: u8 = 18 << 3;
/// A pair within the ten seconds the sources give; an aircraft silent for a minute is
/// forgotten. The second is the test's own figure.
const KEEP: places::Setup = places::Setup { pair_within_ms: cpr::PAIR_MAX_SECONDS as u64 * 1_000, forget_after_ms: 60_000 };

/// A position frame of `address` over a place, read.
fn heard(first: u8, address: u32, lat: f64, lon: f64, odd: bool) -> Squitter {
    read(&frame(first, address, position_me(11, 0, 0, 0xC38, 0, encode(lat, lon, odd).0))).unwrap()
}

fn is_at(placed: Option<Placed>, lat: f64, lon: f64) -> bool {
    matches!(placed, Some(Placed::Place(p)) if (degrees(p).0 - lat).abs() < 3e-5 && around(degrees(p).1, lon) < 6e-5)
}

#[test]
fn an_aircraft_has_a_place_from_its_second_position_report_on() {
    let mut keeper = Keeper::<4>::new(KEEP).unwrap();
    // an even report alone gives none; the odd one a second later gives the place, and
    // from then on every report does, with the one of the other format before it
    assert_eq!(keeper.frame(&heard(DF17, 0x000101, 52.2572, 3.9194, false), 0), Some(Placed::Waiting));
    assert!(is_at(keeper.frame(&heard(DF17, 0x000101, 52.2572, 3.9194, true), 1_000), 52.2572, 3.9194));
    assert!(is_at(keeper.frame(&heard(DF17, 0x000101, 52.2600, 3.9194, false), 2_000), 52.2600, 3.9194));
    // two of one format in a row: the second is paired with the last of the other
    assert!(is_at(keeper.frame(&heard(DF17, 0x000101, 52.2628, 3.9194, false), 3_000), 52.2628, 3.9194));
    let stats = keeper.stats();
    assert_eq!((stats.reports, stats.places, stats.waiting, keeper.senders()), (4, 3, 1, 1));
    // a frame that is no position report is not taken, and changes nothing
    let velocity = read(&frame(DF17, 0x000101, velocity_me(1, (0, 0, 0), (0, 101), (0, 201), (0, 0, 1), (0, 1)))).unwrap();
    assert_eq!((keeper.frame(&velocity, 4_000), keeper.stats()), (None, stats));
}

#[test]
fn a_pair_is_two_reports_no_further_apart_than_the_time() {
    let mut keeper = Keeper::<4>::new(KEEP).unwrap();
    keeper.frame(&heard(DF17, 0x000101, 52.2572, 3.9194, false), 0);
    // ten seconds exactly is a pair
    assert!(is_at(keeper.frame(&heard(DF17, 0x000101, 52.2572, 3.9194, true), 10_000), 52.2572, 3.9194));
    // an even one a millisecond more than ten seconds after that odd one is not
    assert_eq!(keeper.frame(&heard(DF17, 0x000101, 52.2572, 3.9194, false), 20_001), Some(Placed::Waiting));
    // and the next odd one is paired with it
    assert!(is_at(keeper.frame(&heard(DF17, 0x000101, 52.2572, 3.9194, true), 21_000), 52.2572, 3.9194));
    // the two latitudes on either side of a change in the number of zones: no place from this pair
    let mut keeper = Keeper::<4>::new(KEEP).unwrap();
    keeper.frame(&heard(DF17, 0x000102, 86.9999, 10.0, false), 0);
    assert_eq!(keeper.frame(&heard(DF17, 0x000102, 87.0001, 10.0, true), 1_000), Some(Placed::NoPair));
    assert_eq!((keeper.stats().no_pair, keeper.stats().places), (1, 0));
}

#[test]
fn the_frames_of_two_aircraft_mixed_are_never_paired_with_each_other() {
    let mut keeper = Keeper::<4>::new(KEEP).unwrap();
    // one over the North Sea, one over the Alps: an even of each, then an odd of each
    assert_eq!(keeper.frame(&heard(DF17, 0x000101, 52.2572, 3.9194, false), 0), Some(Placed::Waiting));
    assert_eq!(keeper.frame(&heard(DF17, 0x000102, 46.5, 9.8, false), 100), Some(Placed::Waiting));
    assert!(is_at(keeper.frame(&heard(DF17, 0x000102, 46.5, 9.8, true), 200), 46.5, 9.8));
    assert!(is_at(keeper.frame(&heard(DF17, 0x000101, 52.2572, 3.9194, true), 300), 52.2572, 3.9194));
    // the same address from a sender that is not a transponder is another sender
    assert_eq!(keeper.frame(&heard(DF18, 0x000101, 52.2572, 3.9194, false), 400), Some(Placed::Waiting));
    assert_eq!(keeper.senders(), 3);
    assert_ne!(key(&heard(DF18, 0x000101, 0.0, 0.0, false)), key(&heard(DF17, 0x000101, 0.0, 0.0, false)));
    // addresses one bit apart, at every bit, are two senders
    for bit in 0..24 {
        let mut keeper = Keeper::<4>::new(KEEP).unwrap();
        keeper.frame(&heard(DF17, 0x5A5A5A, 52.0, 4.0, false), 0);
        assert_eq!(keeper.frame(&heard(DF17, 0x5A5A5A ^ 1 << bit, 52.0, 4.0, true), 100), Some(Placed::Waiting), "bit {bit}");
    }
}

#[test]
fn a_sender_not_heard_is_forgotten_a_full_table_gives_up_the_oldest_and_an_earlier_frame_is_not_taken() {
    let mut keeper = Keeper::<2>::new(KEEP).unwrap();
    keeper.frame(&heard(DF17, 0x000101, 52.0, 4.0, false), 0);
    keeper.frame(&heard(DF17, 0x000102, 46.5, 9.8, false), 1_000);
    // a third sender takes the place of the one heard longest ago, which loses its report
    // and the newcomer does not inherit it: its odd report beside the place the first
    // one's even report was in has nothing to be paired with
    assert_eq!(keeper.frame(&heard(DF17, 0x000103, 52.0, 4.0, true), 2_000), Some(Placed::Waiting));
    assert_eq!((keeper.senders(), keeper.stats().evicted), (2, 1));
    assert_eq!(keeper.frame(&heard(DF17, 0x000101, 52.0, 4.0, true), 3_000), Some(Placed::Waiting));
    assert_eq!(keeper.stats().evicted, 2);
    // a frame received before the last one handed in is not taken, and counted
    assert_eq!(keeper.frame(&heard(DF17, 0x000103, 52.0, 4.0, false), 2_999), None);
    assert_eq!((keeper.stats().out_of_order, keeper.stats().reports), (1, 4));
    // a minute exactly is not longer than a minute
    keeper.frame(&heard(DF17, 0x000103, 40.0, 20.0, true), 62_000);
    assert_eq!((keeper.senders(), keeper.stats().forgotten), (2, 0));
    // a millisecond more, and both are forgotten: the one that is silent, and the one
    // that sends, which begins again with this report and no other to pair it with
    assert_eq!(keeper.frame(&heard(DF17, 0x000103, 40.0, 20.0, false), 122_001), Some(Placed::Waiting));
    assert_eq!((keeper.senders(), keeper.stats().forgotten), (1, 2));
    // nothing it prints names an aircraft, and a table of no place is refused
    assert!(!format!("{keeper:?}").contains("259") && !format!("{keeper:?}").to_lowercase().contains("103"));
    assert!(Keeper::<0>::new(KEEP).is_none());
}

#[test]
fn frames_of_three_aircraft_go_to_places_and_to_the_count_of_those_that_jumped_together() {
    // an airliner makes under 700 knots; a place is good to 100 m and the clock to a
    // second; steps within a minute are together. The test's own figures.
    let limits = Limits { max_knots10: 7_000, place_error_m: 100 };
    let mut tracker = Tracker::<4>::new(track::Setup { limits, time_slack_ms: 1_000, forget_after_ms: 60_000, together_ms: 60_000 }).unwrap();
    let mut keeper = Keeper::<4>::new(KEEP).unwrap();
    let mut said = Vec::new();
    // three aircraft, a frame of each every second, even and odd in turn, each 0.002° of
    // latitude north of where it was: 222 m a second, some 430 knots. With 100 m off
    // each place and a second on the clock that is at least 22 m in two seconds, 21 knots
    let mut frame_of = |aircraft: u32, lat: f64, lon: f64, n: u64| {
        let at_ms = n * 1_000 + aircraft as u64 * 100;
        let squitter = heard(DF17, 0x000100 + aircraft, lat, lon, n % 2 == 1);
        if let Some(Placed::Place(place)) = keeper.frame(&squitter, at_ms) {
            let step = tracker.report(&sighting(&squitter, place, at_ms)).unwrap();
            said.push((aircraft, n, step));
        }
    };
    for n in 0..6u64 {
        for aircraft in 1..=3u32 {
            frame_of(aircraft, 50.0 + aircraft as f64 + n as f64 * 0.002, 4.0, n);
        }
    }
    // then two of them are reported a degree and a half east, and go on from there
    for n in 6..9u64 {
        for aircraft in 1..=3u32 {
            frame_of(aircraft, 50.0 + aircraft as f64 + n as f64 * 0.002, if aircraft == 2 { 4.0 } else { 5.5 }, n);
        }
    }
    // each aircraft has a place from its second frame on: 8 places of 9 frames
    assert_eq!(said.len(), 24);
    assert!(said.iter().filter(|s| s.1 == 1).all(|s| s.2 == Step::First));
    assert!(said.iter().filter(|s| (2..6).contains(&s.1)).all(|s| matches!(s.2, Step::Possible { at_least_knots10: 150..=250 })), "{said:?}");
    // The first frame after the jump is paired with the last one before it, so the
    // place it gives is one of the two transmitters' zones read against the other's:
    // on the globe and wrong. That and the next are implausible steps, for both aircraft.
    let jumps: Vec<_> = said.iter().filter(|s| matches!(s.2, Step::Implausible { .. })).map(|s| (s.0, s.1)).collect();
    assert!(jumps.contains(&(1, 6)) && jumps.contains(&(3, 6)) && jumps.iter().all(|j| j.0 != 2 && (6..=7).contains(&j.1)), "{jumps:?}");
    assert_eq!((tracker.together(), tracker.stats().most_together), (2, 2));
    // the one that did not jump is told nothing, and the two go on as aircraft do
    assert!(said.iter().filter(|s| s.0 == 2 && s.1 >= 2).all(|s| matches!(s.2, Step::Possible { .. })));
    assert!(said.iter().filter(|s| s.1 == 8).all(|s| matches!(s.2, Step::Possible { .. })), "{said:?}");
}

// ---- from samples to frames ----

use crate::pulses::{Reader, Received, HALVES, MAX_PER_HALF};

/// The pulses of a frame as the sources describe them, one flag to a half microsecond.
fn halves_of(frame: &[u8; 14]) -> Vec<bool> {
    let mut on = vec![false; HALVES];
    // pulses that start 0, 1, 3.5 and 4.5 µs after the first
    [0, 2, 7, 9].iter().for_each(|k| on[*k] = true);
    for bit in 0..112 {
        let one = frame[bit / 8] >> (7 - bit % 8) & 1 == 1;
        on[16 + 2 * bit + !one as usize] = true;
    }
    on
}

/// What is on air, laid onto samples.
struct Air {
    samples: Vec<(f64, f64)>,
    per_half: f64,
}

impl Air {
    fn new(rate_hz: u32, samples: usize) -> Self {
        Air { samples: vec![(0.0, 0.0); samples], per_half: rate_hz as f64 / 2e6 }
    }
    /// A frame whose first pulse starts `at` samples in, on a carrier that turns by
    /// `turn` radians a sample. A sample a pulse covers in part has that part of it.
    fn send(mut self, frame: &[u8; 14], at: f64, amplitude: f64, turn: f64) -> Self {
        for (k, _) in halves_of(frame).iter().enumerate().filter(|(_, on)| **on) {
            let (from, to) = (at + k as f64 * self.per_half, at + (k + 1) as f64 * self.per_half);
            for n in from.floor() as usize..(to.ceil() as usize).min(self.samples.len()) {
                let part = to.min(n as f64 + 1.0) - from.max(n as f64);
                self.samples[n].0 += amplitude * part * (n as f64 * turn).cos();
                self.samples[n].1 += amplitude * part * (n as f64 * turn).sin();
            }
        }
        self
    }
    /// With noise of this spread in each branch, and an offset.
    fn heard(self, noise: &mut Lcg, spread: f64, offset: f64) -> Vec<[i16; 2]> {
        // twelve numbers spread evenly over one, less six: close to a normal spread of 1
        let mut one = || spread * ((0..12).map(|_| noise.between(0.0, 1.0)).sum::<f64>() - 6.0) + offset;
        self.samples.iter().map(|(i, q)| [(i + one()).round() as i16, (q + one()).round() as i16]).collect()
    }
}

const MOST: usize = (HALVES - 1) * MAX_PER_HALF + 1;

fn read_all(rate_hz: u32, samples: &[[i16; 2]]) -> (Vec<Received>, crate::pulses::Stats) {
    let mut reader = Box::new(Reader::<MOST>::new(rate_hz).unwrap());
    let mut out = Vec::new();
    reader.push(samples, |r| out.push(r));
    (out, reader.stats())
}

fn made_up(noise: &mut Lcg) -> [u8; 14] {
    frame(DF17, noise.next(1 << 24) as u32, noise.next(1 << 31) << 25 ^ noise.next(1 << 31))
}

#[test]
fn a_frame_on_air_comes_out_at_every_rate_and_wherever_the_samples_begin() {
    let mut noise = Lcg(11);
    for rate_mhz in [4, 6, 8, 10, 16, 20] {
        for step in 0..20 {
            let f = made_up(&mut noise);
            let at = 100.0 + step as f64 / 20.0;
            let samples = Air::new(rate_mhz * 1_000_000, 100 + 121 * rate_mhz as usize).send(&f, at, 900.0, 0.3).heard(&mut noise, 20.0, 0.0);
            let (out, stats) = read_all(rate_mhz * 1_000_000, &samples);
            assert_eq!(out.iter().map(|r| r.squitter).collect::<Vec<_>>(), [read(&f).unwrap()], "{rate_mhz} MHz, {at}");
            assert!((out[0].first_sample as f64 - at).abs() <= rate_mhz as f64 / 2.0, "{out:?}");
            assert_eq!((stats.frames, stats.samples), (1, samples.len() as u64));
        }
    }
    // One sample to a half microsecond: a frame is read when the samples begin near a
    // pulse's start and lost when they begin in its middle.
    let found = |at: f64| {
        let mut noise = Lcg(12);
        let f = made_up(&mut noise);
        read_all(2_000_000, &Air::new(2_000_000, 400).send(&f, at, 900.0, 0.3).heard(&mut noise, 20.0, 0.0)).0.len()
    };
    assert_eq!([100.0, 100.2, 100.4, 100.5, 100.6, 100.8].map(found), [1, 1, 1, 0, 1, 1]);
}

#[test]
fn frames_one_after_another_all_come_out_and_the_pieces_do_not_matter() {
    let mut noise = Lcg(13);
    let rate = 8_000_000;
    let frames: Vec<_> = (0..20).map(|_| made_up(&mut noise)).collect();
    // back to back, 960 samples each, then the same with a gap, strong and weak in turn
    let mut air = Air::new(rate, 20 * 1_000 + 200);
    for (k, f) in frames.iter().enumerate() {
        air = air.send(f, if k < 10 { 50.0 + 960.0 * k as f64 } else { 100.0 + 1_000.0 * k as f64 }, if k % 2 == 0 { 9_000.0 } else { 150.0 }, 0.7);
    }
    let samples = air.heard(&mut noise, 10.0, 0.0);
    let (out, _) = read_all(rate, &samples);
    assert_eq!(out.iter().map(|r| Ok(r.squitter)).collect::<Vec<_>>(), frames.iter().map(|f| read(f)).collect::<Vec<_>>());

    let mut reader = Box::new(Reader::<957>::new(rate).unwrap());
    let (mut pieces, mut rest) = (Vec::new(), &samples[..]);
    while !rest.is_empty() {
        let (piece, after) = rest.split_at((noise.next(700) as usize).min(rest.len()));
        reader.push(piece, |r| pieces.push(r));
        rest = after;
    }
    assert_eq!(pieces, out);
    // 8 samples are a microsecond
    assert_eq!((reader.time_us(0), reader.time_us(8), reader.time_us(u64::MAX)), (0, 1, u64::MAX / 8));
}

#[test]
fn how_strong_a_frame_has_to_be() {
    // Out of 200 frames at 8 million samples a second, by the amplitude of a pulse
    // against the spread of the noise in one branch. The figures are this made-up
    // noise's: no receiver's.
    let mut noise = Lcg(14);
    let mut found = |ratio: f64| {
        (0..200)
            .filter(|_| {
                let f = made_up(&mut noise);
                let samples = Air::new(8_000_000, 1_100).send(&f, 60.3, 40.0 * ratio, 0.4).heard(&mut noise, 40.0, 0.0);
                read_all(8_000_000, &samples).0.iter().any(|r| Ok(r.squitter) == read(&f))
            })
            .count()
    };
    let by_ratio = [2.0, 3.0, 4.0, 5.0, 6.0].map(&mut found);
    assert_eq!(by_ratio, [0, 144, 200, 200, 200]);
}

#[test]
fn noise_passes_the_first_test_as_often_as_chance_says_and_is_no_frame() {
    let mut noise = Lcg(15);
    let samples = Air::new(2_000_000, 1_000_000).heard(&mut noise, 1_000.0, 0.0);
    let (out, stats) = read_all(2_000_000, &samples);
    // one start in 1820 is 549 of a million
    assert!(out.is_empty());
    assert_eq!(stats.tries, 594);
    // silence, and a carrier that stays on, are never tried
    for level in [0i16, 700, i16::MAX, i16::MIN] {
        assert_eq!(read_all(8_000_000, &vec![[level, level]; 5_000]).1.tries, 0);
    }
}

#[test]
fn a_frame_with_a_bit_changed_or_of_another_format_is_not_handed_on() {
    let mut noise = Lcg(16);
    let good = made_up(&mut noise);
    let on_air = |f: &[u8; 14]| read_all(8_000_000, &Air::new(8_000_000, 1_100).send(f, 40.0, 2_000.0, 0.1).heard(&mut Lcg(17), 5.0, 0.0));
    assert_eq!(on_air(&good).0.len(), 1);
    for bit in 0..112 {
        let mut f = good;
        f[bit / 8] ^= 0x80 >> (bit % 8);
        let (out, stats) = on_air(&f);
        assert!(out.is_empty() && stats.tries > 0, "bit {bit}");
    }
    let mut other = frame(20 << 3, 0x123456, 77);
    assert!(on_air(&other).0.is_empty());
    other = frame(18 << 3 | 2, 0x123456, 77);
    assert!(on_air(&other).0.is_empty());
}

#[test]
fn a_large_offset_of_the_receiver_hides_a_frame() {
    // an offset adds a carrier that never stops, on the tuned frequency
    let read_with = |offset: f64| {
        let mut noise = Lcg(18);
        let f = made_up(&mut noise);
        read_all(8_000_000, &Air::new(8_000_000, 1_100).send(&f, 40.0, 1_000.0, 0.9).heard(&mut noise, 20.0, offset)).0.len()
    };
    // in each branch; the frame's own amplitude is 1000
    assert_eq!([0.0, 100.0, 300.0, 1_000.0, 3_000.0].map(read_with), [1, 1, 1, 0, 0]);
}

#[test]
fn a_reader_is_made_only_for_a_rate_it_can_cut_into_half_microseconds() {
    assert_eq!([2, 4, 8, 20].map(|m| Reader::<1>::kept(m * 1_000_000)), [Some(240), Some(479), Some(957), Some(2_391)]);
    for rate in [0, 1_000_000, 1_999_999, 2_400_000, 3_000_000, 22_000_000, u32::MAX] {
        assert_eq!(Reader::<1>::kept(rate), None);
        assert!(Reader::<MOST>::new(rate).is_none());
    }
    assert!(Reader::<956>::new(8_000_000).is_none() && Reader::<957>::new(8_000_000).is_some());
}

#[test]
fn samples_of_two_aircraft_go_all_the_way_to_the_count_of_those_that_jumped() {
    use crate::places::{sighting, Keeper, Placed, Setup};
    use crate::track::{Setup as TrackSetup, Step, Tracker};
    let rate = 4_000_000;
    let mut noise = Lcg(19);
    let mut reader = Box::new(Reader::<479>::new(rate).unwrap());
    let mut keeper = Keeper::<8>::new(Setup { pair_within_ms: 10_000, forget_after_ms: 60_000 }).unwrap();
    let limits = Limits { max_knots10: 10_000, place_error_m: 200 };
    let mut tracker = Tracker::<8>::new(TrackSetup { limits, time_slack_ms: 100, forget_after_ms: 60_000, together_ms: 30_000 }).unwrap();
    let mut most_together = 0;
    // Two aircraft, a report each every half second, the two in the same stretch of
    // samples; from the sixth on both are reported a degree north. Between the
    // stretches nothing is on air, and the samples are left out: the clock is the test's.
    for k in 0..12u64 {
        let odd = k % 2 == 1;
        let north = if k < 6 { 0.0 } else { 1.0 };
        let report = |lat: f64, lon: f64| position_me(11, 0, 0, 0x5B0, 0, encode(lat + north, lon, odd).0);
        let (a, b) = (frame(DF17, 0x00_1001, report(46.5, 25.5)), frame(DF17, 0x00_1002, report(45.2, 28.1)));
        let samples = Air::new(rate, 1_200).send(&a, 30.0, 800.0, 0.2).send(&b, 600.5, 300.0, 1.1).heard(&mut noise, 15.0, 0.0);
        let mut heard = Vec::new();
        reader.push(&samples, |r| heard.push(r.squitter));
        assert_eq!(heard.len(), 2, "report {k}");
        let at_ms = 500 * k;
        for squitter in heard {
            if let Some(Placed::Place(place)) = keeper.frame(&squitter, at_ms) {
                if let Ok(Step::Implausible { together, .. }) = tracker.report(&sighting(&squitter, place, at_ms)) {
                    most_together = most_together.max(together);
                }
            }
        }
    }
    assert_eq!((most_together, reader.stats().frames), (2, 24));
}

#[test]
fn a_frame_that_starts_inside_the_last_half_microsecond_of_another_is_not_read() {
    let mut noise = Lcg(77);
    // the last bit of the first is 0: its pulse is in the last half microsecond, where
    // the second one's first pulse is
    let first = std::iter::repeat_with(|| made_up(&mut noise)).find(|f| f[13] & 1 == 0).unwrap();
    let second = made_up(&mut noise);
    let frames_at = |apart: usize| {
        let air = Air::new(4_000_000, 1_100).send(&first, 20.0, 1_000.0, 0.0).send(&second, (20 + 2 * apart) as f64, 1_000.0, 0.0);
        read_all(4_000_000, &air.heard(&mut Lcg(1), 0.0, 0.0)).0.iter().map(|r| r.first_sample).collect::<Vec<_>>()
    };
    assert_eq!(frames_at(HALVES), [20, 20 + 2 * HALVES as u64]);
    assert_eq!(frames_at(HALVES - 1), [20]);
}

#[test]
fn a_table_and_a_reader_print_counts_and_nothing_of_a_sender() {
    let mut keeper = Keeper::<4>::new(KEEP).unwrap();
    keeper.frame(&heard(DF17, 0x000101, 52.0, 4.0, false), 5);
    assert_eq!(format!("{keeper:?}"), format!("Keeper {{ senders: 1, now_ms: 5, stats: {:?} }}", keeper.stats()));
    let reader = Reader::<240>::new(2_000_000).unwrap();
    assert_eq!(format!("{reader:?}"), format!("Reader {{ rate_hz: 2000000, stats: {:?}, .. }}", reader.stats()));
}

#[test]
fn a_sender_is_told_apart_by_its_address_and_by_what_it_is() {
    assert_eq!(key(&heard(DF17, 0x000101, 52.0, 4.0, false)), 0x000101);
    assert_eq!(key(&heard(DF18, 0x000101, 52.0, 4.0, false)), 0x0100_0101);
}

#[test]
fn of_senders_heard_in_one_millisecond_the_first_to_come_goes_first() {
    let mut keeper = Keeper::<2>::new(KEEP).unwrap();
    for address in 1..=4 {
        keeper.frame(&heard(DF17, address, 52.0, 4.0, false), 0);
    }
    assert_eq!(keeper.stats().evicted, 2);
    // the third and the fourth are held, and each still has its even report
    for address in [3, 4] {
        assert!(is_at(keeper.frame(&heard(DF17, address, 52.0, 4.0, true), 0), 52.0, 4.0), "{address}");
    }
}

#[test]
fn one_report_from_the_pole_gives_the_pole() {
    // 90 degrees is fifteen even zones of 6: the report holds 0
    for lat in [90, -90] {
        let pole = cpr::local(Coded { odd: false, lat: 0, lon: 0 }, Place { lat: lat * 10_000_000, lon: 0 });
        assert_eq!(pole, Some(Place { lat: lat * 10_000_000, lon: 0 }));
    }
}
