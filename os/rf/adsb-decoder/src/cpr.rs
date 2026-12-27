// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! From the low bits a position report carries to a place.
//!
//! A report holds 17 bits of latitude and 17 of longitude: where the aircraft is inside
//! a zone, and not which zone. The globe is cut into 60 zones of latitude for an "even"
//! report and 59 for an "odd" one, and into a number of zones of longitude that falls
//! from 59 at the equator to 1 near the poles.
//!
//! - [`global`] takes one even and one odd report of the same aircraft and finds the
//!   zone from the two together. The sources require the two to be no more than
//!   [`PAIR_MAX_SECONDS`] apart; the times are the caller's to know.
//! - [`local`] takes one report and a place known to be near, and picks the zone
//!   nearest to that place. It is right only when the aircraft is within about half a
//!   zone of the place; the sources give 180 nautical miles.
//!
//! Neither can tell a wrong answer from a right one by itself. A pair too far apart in
//! time, or a place not near, gives a place that is on the globe and wrong. The NASA
//! papers named at the top of the crate show that even the ten seconds are not enough in
//! rare cases. What comes out is a claim to hold against the next report, which is what
//! [`crate::track`] is for.
//!
//! The arithmetic is in whole numbers: angles in units of 10⁻⁹ degree inside, 10⁻⁷
//! degree handed on. The sources define the number of longitude zones by a formula with
//! an arc cosine; here it is a table of the 58 latitudes at which the count changes,
//! worked out from the sources' formula for those latitudes and checked against the
//! formula in the tests. A latitude within 10⁻⁹ degree of one of them may fall on
//! either side.

use crate::track::Place;

/// The even and the odd report of a pair may be this far apart, by the sources.
pub const PAIR_MAX_SECONDS: u32 = 10;

/// What a position report carries of a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coded {
    /// The format: odd (59 zones of latitude) or even (60).
    pub odd: bool,
    /// 17 bits.
    pub lat: u32,
    /// 17 bits.
    pub lon: u32,
}

/// One zone has this many steps: 2¹⁷.
const STEPS: i128 = 1 << 17;
/// A whole turn in the unit used inside, 10⁻⁹ degree.
const TURN: i128 = 360_000_000_000;
const DEGREE: i128 = 1_000_000_000;

/// The latitudes, 10⁻⁹ degree, at which the number of longitude zones changes: entry
/// `k` is the highest latitude that still has `k + 2` zones.
const CHANGES: [i64; 58] = [
    87_000_000_000, 86_535_369_975, 85_755_416_209, 84_891_661_907, 83_991_735_630, 83_071_994_447,
    82_139_569_805, 81_198_013_493, 80_249_232_133, 79_294_282_255, 78_333_740_829, 77_367_894_613,
    76_396_843_908, 75_420_562_567, 74_438_934_157, 73_451_774_417, 72_458_845_447, 71_459_864_730,
    70_454_510_750, 69_442_426_311, 68_423_220_221, 67_396_467_741, 66_361_710_084, 65_318_453_097,
    64_266_165_226, 63_204_274_794, 62_132_166_592, 61_049_177_742, 59_954_592_767, 58_847_637_761,
    57_727_473_539, 56_593_187_562, 55_443_784_445, 54_278_174_723, 53_095_161_528, 51_893_424_692,
    50_671_501_656, 49_427_764_393, 48_160_391_281, 46_867_332_525, 45_546_267_227, 44_194_549_514,
    42_809_140_122, 41_386_518_323, 39_922_566_843, 38_412_418_924, 36_850_251_076, 35_228_995_978,
    33_539_934_363, 31_772_097_077, 29_911_356_857, 27_938_987_101, 25_829_247_071, 23_545_044_866,
    21_029_394_926, 18_186_263_571, 14_828_174_369, 10_470_471_300,
];

/// The number of longitude zones at a latitude given in 10⁻⁹ degree: 59 at the equator,
/// 2 at 87° exactly, 1 beyond.
pub fn longitude_zones(lat_e9: i64) -> u8 {
    let lat = lat_e9.unsigned_abs();
    1 + CHANGES.iter().filter(|change| lat <= **change as u64).count() as u8
}

/// `n / d` to the nearest whole number, for `d > 0`.
fn nearest(n: i128, d: i128) -> i128 {
    (2 * n + d).div_euclid(2 * d)
}

/// A place from angles in 10⁻⁹ degree that the caller has already held to the globe.
fn place(lat_e9: i128, lon_e9: i128) -> Place {
    Place { lat: nearest(lat_e9, 100) as i32, lon: nearest(lon_e9, 100) as i32 }
}

fn in_range(coded: Coded) -> bool {
    (coded.lat as i128) < STEPS && (coded.lon as i128) < STEPS
}

/// The place of an aircraft from one even and one odd report. `latest_is_odd` says
/// which of the two was received last: the place is the one that report gives.
///
/// `None` when the two do not give a place: a report of the wrong format in either
/// seat, a field over 17 bits, a latitude off the globe, or the two latitudes on
/// different sides of a change in the number of longitude zones, in which case the
/// sources say to wait for another pair.
pub fn global(even: Coded, odd: Coded, latest_is_odd: bool) -> Option<Place> {
    if even.odd || !odd.odd || !in_range(even) || !in_range(odd) {
        return None;
    }
    let (ye, yo, xe, xo) = (even.lat as i128, odd.lat as i128, even.lon as i128, odd.lon as i128);
    // the index of the latitude zone: floor((59·YZ0 − 60·YZ1) / 2¹⁷ + ½)
    let j = (59 * ye - 60 * yo + STEPS / 2).div_euclid(STEPS);
    let latitude = |zones: i128, y: i128| {
        let lat = nearest(TURN * (j.rem_euclid(zones) * STEPS + y), zones * STEPS);
        // the southern hemisphere comes out between 270° and 360°
        let lat = if lat >= 270 * DEGREE { lat - TURN } else { lat };
        (lat.abs() <= 90 * DEGREE).then_some(lat)
    };
    let (lat_even, lat_odd) = (latitude(60, ye)?, latitude(59, yo)?);
    if longitude_zones(lat_even as i64) != longitude_zones(lat_odd as i64) {
        return None;
    }
    let (i, lat, x) = if latest_is_odd { (1, lat_odd, xo) } else { (0, lat_even, xe) };
    let nl = longitude_zones(lat as i64) as i128;
    let zones = (nl - i).max(1);
    // the index of the longitude zone: floor((XZ0·(NL − 1) − XZ1·NL) / 2¹⁷ + ½)
    let m = (xe * (nl - 1) - xo * nl + STEPS / 2).div_euclid(STEPS);
    let lon = nearest(TURN * (m.rem_euclid(zones) * STEPS + x), zones * STEPS);
    let lon = if lon >= 180 * DEGREE { lon - TURN } else { lon };
    Some(place(lat, lon))
}

/// The zone index beside a reference: floor(s / zone) + floor(½ + mod(s, zone) / zone −
/// coded / 2¹⁷), for a reference `s` in 10⁻⁹ degree and `zones` zones to the turn.
fn index_near(s: i128, zones: i128, coded: i128) -> i128 {
    let q = s * zones;
    q.div_euclid(TURN) + ((STEPS / 2) * TURN + STEPS * q.rem_euclid(TURN) - coded * TURN).div_euclid(STEPS * TURN)
}

/// The place one report gives, taken in the zones nearest to `near`.
///
/// `None` for a field over 17 bits, a reference off the globe, or a latitude off the
/// globe. The sources state no wrap for the longitude; it is brought into ±180° here.
pub fn local(report: Coded, near: Place) -> Option<Place> {
    if !in_range(report) || !near.is_on_globe() {
        return None;
    }
    let i = report.odd as i128;
    let (y, x) = (report.lat as i128, report.lon as i128);
    let j = index_near(near.lat as i128 * 100, 60 - i, y);
    let lat = nearest(TURN * (j * STEPS + y), (60 - i) * STEPS);
    if lat.abs() > 90 * DEGREE {
        return None;
    }
    let zones = (longitude_zones(lat as i64) as i128 - i).max(1);
    let m = index_near(near.lon as i128 * 100, zones, x);
    let lon = nearest(TURN * (m * STEPS + x), zones * STEPS);
    let lon = (lon + 180 * DEGREE).rem_euclid(TURN) - 180 * DEGREE;
    Some(place(lat, lon))
}
