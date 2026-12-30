// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The distance bound is held against the distance on a sphere worked out in floating
//! point, which a test on a host may use and the library may not.

use crate::{cosine_low, metres_at_least, sine_low, verdict, Limits, Verdict, ONE, RADIUS_LOW_M};

/// Ten-thousandths of a minute of arc, as ships' reports carry a place.
const UNITS_PER_DEGREE: i64 = 600_000;
type Place = crate::Place<UNITS_PER_DEGREE>;

struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }
    fn between(&mut self, low: i64, high: i64) -> i64 {
        low + self.next((high - low + 1) as u64) as i64
    }
}

const DEGREE: i32 = UNITS_PER_DEGREE as i32;

fn place(lat_deg: f64, lon_deg: f64) -> Place {
    Place { lat: (lat_deg * DEGREE as f64).round() as i32, lon: (lon_deg * DEGREE as f64).round() as i32 }
}

/// The distance on a sphere of the radius the library uses, metres.
fn on_the_sphere(a: Place, b: Place) -> f64 {
    let rad = |units: i32| (units as f64 / DEGREE as f64).to_radians();
    let (p1, p2) = (rad(a.lat), rad(b.lat));
    let (dp, dl) = (p2 - p1, rad(b.lon) - rad(a.lon));
    let h = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * h.sqrt().min(1.0).asin() * RADIUS_LOW_M as f64
}

#[test]
fn a_minute_of_latitude_is_a_little_under_a_nautical_mile() {
    // one minute north: 1852 m by the mile's definition, 1832 m on the low sphere
    let d = metres_at_least(place(45.0, 10.0), place(45.0 + 1.0 / 60.0, 10.0)).unwrap();
    assert!((1_830..=1_833).contains(&d), "{d}");
    // one degree east on the equator and at 60° north, where it is half as far
    let equator = metres_at_least(place(0.0, 10.0), place(0.0, 11.0)).unwrap();
    let north = metres_at_least(place(60.0, 10.0), place(60.0, 11.0)).unwrap();
    assert!((109_900..=109_960).contains(&equator), "{equator}");
    assert!((54_900..=54_980).contains(&north), "{north}");
    assert_eq!(metres_at_least(place(12.5, -70.25), place(12.5, -70.25)), Some(0));
}

#[test]
fn the_bound_is_never_above_the_distance_on_the_sphere_and_close_to_it_nearby() {
    let mut rng = Lcg(7);
    for round in 0..20_000 {
        let a = Place { lat: rng.between(-90 * DEGREE as i64, 90 * DEGREE as i64) as i32, lon: rng.between(-180 * DEGREE as i64, 180 * DEGREE as i64) as i32 };
        // half of the pairs are within about 50 km, the rest anywhere
        let b = if round % 2 == 0 {
            Place { lat: (a.lat as i64 + rng.between(-300_000, 300_000)).clamp(-90 * DEGREE as i64, 90 * DEGREE as i64) as i32, lon: (a.lon as i64 + rng.between(-300_000, 300_000)).clamp(-180 * DEGREE as i64, 180 * DEGREE as i64) as i32 }
        } else {
            Place { lat: rng.between(-90 * DEGREE as i64, 90 * DEGREE as i64) as i32, lon: rng.between(-180 * DEGREE as i64, 180 * DEGREE as i64) as i32 }
        };
        let bound = metres_at_least(a, b).unwrap() as f64;
        let sphere = on_the_sphere(a, b);
        assert!(bound <= sphere + 0.5, "round {round}: {a:?} {b:?} bound {bound} sphere {sphere}");
        // nearby and away from the poles the bound loses under 2 %
        if round % 2 == 0 && a.lat.abs() < 70 * DEGREE && sphere > 100.0 {
            assert!(bound > sphere * 0.98 - 2.0, "round {round}: {a:?} {b:?} bound {bound} sphere {sphere}");
        }
    }
}

#[test]
fn the_sine_and_the_cosine_are_rounded_down_to_the_last_digit() {
    // An angle of nothing has the sine 0 and the cosine 1, and the smallest angle a sine
    // under itself: each comes out at the promise's own side, by no more than it takes.
    assert_eq!((sine_low(0), sine_low(1), sine_low(2)), (0, 0, 1));
    assert_eq!(cosine_low(0), ONE - 2);
    // 2^-15: its square is one in the last digit, so half of it is rounded up before it comes off
    assert_eq!(cosine_low(1 << 15), ONE - 3);
    // and nowhere from 0 to a right angle is either above the true value
    let right = std::f64::consts::FRAC_PI_2;
    for step in 0..=100_000i128 {
        let x = crate::PI_Q30 / 2 * step / 100_000;
        let angle = (x as f64 / ONE as f64).min(right);
        assert!(sine_low(x) as f64 <= angle.sin() * ONE as f64, "sine at step {step}");
        assert!(cosine_low(x) as f64 <= angle.cos() * ONE as f64, "cosine at step {step}");
    }
}

#[test]
fn the_short_way_round_is_taken_across_the_date_line() {
    let d = metres_at_least(place(10.0, 179.9), place(10.0, -179.9)).unwrap();
    // 0.2° of longitude at 10° north: about 21.7 km on the low sphere
    assert!((21_500..=21_700).contains(&d), "{d}");
    // the poles: any two longitudes at 90° north are one place
    assert_eq!(metres_at_least(place(90.0, 0.0), place(90.0, 120.0)), Some(0));
    // the antipode is half way round: the bound stays under it
    let far = metres_at_least(place(0.0, 0.0), place(0.0, 180.0)).unwrap();
    assert!(far as f64 <= std::f64::consts::PI * RADIUS_LOW_M as f64 && far > 11_000_000, "{far}");
}

#[test]
fn a_place_off_the_globe_gives_no_distance() {
    let on = place(10.0, 20.0);
    for off in [Place { lat: 90 * DEGREE + 1, lon: 0 }, Place { lat: -90 * DEGREE - 1, lon: 0 }, Place { lat: 0, lon: 180 * DEGREE + 1 }, Place { lat: 0, lon: -180 * DEGREE - 1 }, Place { lat: i32::MIN, lon: i32::MAX }] {
        assert!(!off.is_on_globe());
        assert_eq!((metres_at_least(on, off), metres_at_least(off, on)), (None, None));
    }
    for edge in [Place { lat: 90 * DEGREE, lon: 180 * DEGREE }, Place { lat: -90 * DEGREE, lon: -180 * DEGREE }] {
        assert!(edge.is_on_globe() && metres_at_least(on, edge).is_some());
    }
}

const LIMITS: Limits = Limits { max_knots10: 600, place_error_m: 10 };

#[test]
fn a_vessel_at_12_knots_is_possible_and_a_jump_of_30_km_in_a_minute_is_an_implausible_track() {
    // 12 knots for 60 s is 370 m north
    let a = place(44.0, 28.7);
    let b = place(44.0 + 370.0 / 1852.0 / 60.0, 28.7);
    match verdict(a, b, 60_000, &LIMITS) {
        Verdict::Possible { at_least_knots10 } => assert!((105..=120).contains(&at_least_knots10), "{at_least_knots10}"),
        other => panic!("{other:?}"),
    }
    // 30 km east in the same minute needs about 970 knots
    let c = place(44.0, 28.7 + 30.0 / 80.0);
    match verdict(a, c, 60_000, &LIMITS) {
        Verdict::ImplausibleTrack { at_least_knots10 } => assert!((9_000..=9_800).contains(&at_least_knots10), "{at_least_knots10}"),
        other => panic!("{other:?}"),
    }
    // the same jump with a day between the reports is nothing
    assert!(matches!(verdict(a, c, 86_400_000, &LIMITS), Verdict::Possible { at_least_knots10: 0..=10 }));
}

#[test]
fn the_limit_itself_is_possible_and_one_tenth_over_is_not() {
    // 1852 m in 60 s is 60 knots exactly; on the low sphere it needs a little more ground
    let a = place(0.0, 0.0);
    let far = |metres: f64| place(metres / (RADIUS_LOW_M as f64).to_radians(), 0.0);
    let exact = Limits { max_knots10: 600, place_error_m: 0 };
    let at = |metres: f64| verdict(a, far(metres), 60_000, &exact);
    assert_eq!(at(1_852.6), Verdict::Possible { at_least_knots10: 600 });
    assert_eq!(at(1_856.0), Verdict::ImplausibleTrack { at_least_knots10: 601 });
}

#[test]
fn the_allowance_for_each_places_error_comes_off_twice() {
    let a = place(0.0, 0.0);
    let b = place(2_000.0 / (RADIUS_LOW_M as f64).to_radians(), 0.0);
    let speed = |place_error_m: u32| match verdict(a, b, 60_000, &Limits { max_knots10: u32::MAX, place_error_m }) {
        Verdict::Possible { at_least_knots10 } => at_least_knots10,
        other => panic!("{other:?}"),
    };
    // about 2000 m, then 2000 − 200, then nothing left
    assert_eq!((speed(0), speed(100), speed(1_000), speed(u32::MAX)), (647, 582, 0, 0));
}

#[test]
fn no_time_or_no_place_is_no_verdict() {
    let a = place(1.0, 1.0);
    assert_eq!(verdict(a, place(2.0, 2.0), 0, &LIMITS), Verdict::Unknown);
    assert_eq!(verdict(a, Place { lat: 91 * DEGREE, lon: 0 }, 1_000, &LIMITS), Verdict::Unknown);
    // the farthest apart in the shortest time overflows nothing
    assert!(matches!(verdict(place(0.0, 0.0), place(0.0, 180.0), 1, &LIMITS), Verdict::ImplausibleTrack { at_least_knots10: u32::MAX }));
    assert!(matches!(verdict(place(0.0, 0.0), place(0.0, 180.0), u64::MAX, &LIMITS), Verdict::Possible { at_least_knots10: 0 }));
}

#[test]
fn a_place_in_another_unit_gives_the_same_distance() {
    // degrees × 10⁷, as aircraft reports are handed on here
    type Fine = crate::Place<10_000_000>;
    let mut rng = Lcg(11);
    for round in 0..5_000 {
        // whole ten-thousandths of a minute, so that both units hold the place exactly
        let (lat_a, lon_a) = (rng.between(-90 * 600_000, 90 * 600_000), rng.between(-180 * 600_000, 180 * 600_000));
        let (lat_b, lon_b) = (rng.between(-90 * 600_000, 90 * 600_000), rng.between(-180 * 600_000, 180 * 600_000));
        // 1 / 600 000 of a degree is 50 / 3 of 10⁻⁷ degree: places on a grid of three units are exact in both
        let (lat_a, lon_a, lat_b, lon_b) = (lat_a / 3 * 3, lon_a / 3 * 3, lat_b / 3 * 3, lon_b / 3 * 3);
        let coarse = metres_at_least(Place { lat: lat_a as i32, lon: lon_a as i32 }, Place { lat: lat_b as i32, lon: lon_b as i32 }).unwrap();
        let fine = metres_at_least(Fine { lat: (lat_a / 3 * 50) as i32, lon: (lon_a / 3 * 50) as i32 }, Fine { lat: (lat_b / 3 * 50) as i32, lon: (lon_b / 3 * 50) as i32 }).unwrap();
        assert!(coarse.abs_diff(fine) <= 1, "round {round}: {coarse} and {fine}");
    }
    let edge = Fine { lat: 900_000_000, lon: -1_800_000_000 };
    assert!(edge.is_on_globe() && !Fine { lat: 900_000_001, lon: 0 }.is_on_globe() && !Fine { lat: 0, lon: 1_800_000_001 }.is_on_globe());
    // an aircraft: 250 m/s for 10 s is 2.5 km, about 486 knots; a limit of 700 knots lets it pass
    let a = Fine { lat: 445_000_000, lon: 260_000_000 };
    let b = Fine { lat: 445_000_000 + 225_000, lon: 260_000_000 };
    let limits = Limits { max_knots10: 7_000, place_error_m: 0 };
    assert!(matches!(verdict(a, b, 10_000, &limits), Verdict::Possible { at_least_knots10: 4_700..=4_900 }));
    assert!(matches!(verdict(a, b, 1_000, &limits), Verdict::ImplausibleTrack { at_least_knots10: 47_000..=49_000 }));
}
