// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Made-up scenes. Every one is built from a place chosen here, so the test knows where
//! the emitter is and can hold the answer to its promise.

use super::*;

/// Numbers that look random and are the same on every machine.
pub(crate) struct Lcg(pub(crate) u64);
impl Lcg {
    pub(crate) fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }
    pub(crate) fn between(&mut self, low: i64, high: i64) -> i64 {
        low + self.next((high - low + 1) as u64) as i64
    }
}

pub(crate) const M: i64 = 1_000;
pub(crate) const KM: i64 = 1_000_000;

/// A square of 4 km searched, emitters between the ground and 150 m, air allowed to slow
/// the signal by one part in a thousand.
pub(crate) fn scene() -> Scene {
    Scene { x_min_mm: -2 * KM, x_max_mm: 2 * KM, y_min_mm: -2 * KM, y_max_mm: 2 * KM, z_min_mm: 0, z_max_mm: 150 * M, slower_ppm: 1_000 }
}

pub(crate) fn limits() -> Limits {
    Limits { max_depth: 16, min_cell_mm: 500, max_extent_mm: 4 * KM as u64 }
}

/// Four masts near the corners of a square of 1 km, at different heights.
pub(crate) const MASTS: [(i64, i64, i64); 4] = [(-500 * M, -500 * M, 3 * M), (520 * M, -480 * M, 12 * M), (490 * M, 510 * M, 6 * M), (-510 * M, 470 * M, 20 * M)];

/// The time a signal takes over a distance at a speed `slower_ppm` under light's, as the
/// two whole nanoseconds it lies between.
pub(crate) fn travel_ns(from: (i64, i64, i64), to: (i64, i64, i64), slower_ppm: u64) -> (u64, u64) {
    let d = |a: i64, b: i64| (a.abs_diff(b) as u128).pow(2);
    let squared = d(from.0, to.0) + d(from.1, to.1) + d(from.2, to.2);
    // mm over (m/s × (1 − ppm)) in ns: mm × 1e6 × 1e6 / (c × (1e6 − ppm))
    let per = LIGHT_M_PER_S as u128 * (1_000_000 - slower_ppm as u128);
    let low = squared.isqrt() * 1_000_000_000_000 / per;
    let high = (sqrt_ceil(squared) * 1_000_000_000_000).div_ceil(per);
    (low as u64, high as u64)
}

/// What each mast would report for a burst sent at `sent_ns` from `emitter`: an interval
/// `bound_ns` either side of a reading that is itself wrong by `error(mast)`, never by
/// more than `bound_ns`.
fn heard(masts: &[(i64, i64, i64)], emitter: (i64, i64, i64), sent_ns: u64, bound_ns: u64, slower_ppm: u64, mut error: impl FnMut(usize) -> i64) -> Vec<Receiver> {
    masts
        .iter()
        .enumerate()
        .map(|(at, mast)| {
            let (low, high) = travel_ns(emitter, *mast, slower_ppm);
            let wrong = error(at);
            assert!(wrong.unsigned_abs() <= bound_ns);
            Receiver {
                x_mm: mast.0,
                y_mm: mast.1,
                z_mm: mast.2,
                position_bound_mm: 0,
                earliest_ns: (sent_ns + low).saturating_add_signed(wrong) - bound_ns,
                latest_ns: (sent_ns + high).saturating_add_signed(wrong) + bound_ns,
            }
        })
        .collect()
}

fn within(outcome: Outcome) -> Area {
    match outcome {
        Outcome::Within(area) => area,
        other => panic!("no area: {other:?}"),
    }
}

#[test]
fn light_covers_299_792_458_mm_in_a_millisecond_and_rounds_outward() {
    assert_eq!((light_mm(1_000_000, false), light_mm(1_000_000, true)), (299_792_458, 299_792_458));
    // 1 ns is 299.792458 mm
    assert_eq!((light_mm(1, false), light_mm(1, true)), (299, 300));
    assert_eq!((light_mm(-1, false), light_mm(-1, true)), (-300, -299));
    assert_eq!((light_mm(0, false), light_mm(0, true)), (0, 0));
    assert_eq!((sqrt_ceil(0), sqrt_ceil(1), sqrt_ceil(2), sqrt_ceil(16), sqrt_ceil(17)), (0, 1, 2, 4, 5));
}

#[test]
fn a_cells_sides_cover_the_area_and_round_outward() {
    // a width of 10 cut in four: 2.5 each
    assert_eq!([side(0, 10, 0, 2), side(0, 10, 1, 2), side(0, 10, 2, 2), side(0, 10, 3, 2)], [(0, 3), (2, 5), (5, 8), (7, 10)]);
    assert_eq!(side(-7, 9, 0, 0), (-7, 9));
    assert_eq!((reach(5, 10, 20), reach(15, 10, 20), reach(26, 10, 20), reach(12, 10, 20)), ((5, 15), (0, 5), (6, 16), (0, 8)));
}

#[test]
fn distances_and_windows_round_outward() {
    let at = |x: i64, y: i64, z: i64, early: u64, late: u64| Receiver { x_mm: x, y_mm: y, z_mm: z, position_bound_mm: 0, earliest_ns: early, latest_ns: late };
    // a box from (1, 1, 0) to (2, 2, 0) seen from the origin: √2 to √8
    assert_eq!(distances(&at(0, 0, 0, 0, 0), (1, 2), (1, 2), (0, 0)), (1, 3));
    // from inside it, the nearest is nothing; with height, 3-4-12 makes 13
    assert_eq!(distances(&at(1, 2, 0, 0, 0), (1, 2), (1, 2), (0, 0)), (0, 2));
    assert_eq!(distances(&at(0, 0, 12, 0, 0), (3, 3), (4, 4), (0, 0)), (13, 13));
    // a heard at 10 to 11 ns, b at 9: a is 1 to 2 ns later, 299.79 to 599.58 mm farther
    assert_eq!(window(&at(0, 0, 0, 10, 11), &at(0, 0, 0, 9, 9)), Window { low_mm: 299, high_mm: 600 });
    assert_eq!(window(&at(0, 0, 0, 9, 9), &at(0, 0, 0, 10, 11)), Window { low_mm: -600, high_mm: -299 });
}

#[test]
fn an_area_holds_its_own_edges_and_nothing_past_them() {
    let area = Area { x_min_mm: -5, x_max_mm: 7, y_min_mm: 10, y_max_mm: 20, depth: 3, cells: 2 };
    assert_eq!((area.x_extent_mm(), area.y_extent_mm()), (12, 10));
    for inside in [(-5, 10), (7, 20), (-5, 20), (7, 10), (0, 15)] {
        assert!(area.contains(inside.0, inside.1), "{inside:?}");
    }
    for outside in [(-6, 15), (8, 15), (0, 9), (0, 21)] {
        assert!(!area.contains(outside.0, outside.1), "{outside:?}");
    }
}

/// `locate` with room for `cells` cells, for the sizes listed.
fn with_room(cells: usize, receivers: &[Receiver], scene: &Scene, limits: &Limits) -> Outcome {
    macro_rules! sizes {
        ($($n:literal)*) => {
            match cells {
                $($n => locate::<$n>(receivers, scene, limits),)*
                _ => panic!("no such size"),
            }
        };
    }
    sizes!(4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32).unwrap()
}

#[test]
fn all_the_room_is_used_before_the_search_stops() {
    // with room for exactly as many cells as some depth leaves, that depth is reached
    let emitter = (130 * M, -220 * M, 60 * M);
    let receivers = heard(&MASTS, emitter, 5_000_000, 10, 0, |_| 0);
    let mut full = Vec::new();
    for room in 4..=32usize {
        match with_room(room, &receivers, &scene(), &limits()) {
            Outcome::Within(area) => {
                assert!(area.contains(emitter.0, emitter.1) && area.cells as usize <= room);
                if area.cells as usize == room {
                    full.push(room);
                }
            }
            // too little room to cut the area far enough to leave its edge
            Outcome::NoBound(Why::ReachesEdge) => {}
            other => panic!("{other:?}"),
        }
    }
    // in this scene some depth leaves 8 cells and a later one 18
    assert_eq!(full, [8, 18]);
}

#[test]
fn four_masts_and_times_good_to_10_ns_give_an_area_round_the_emitter() {
    let emitter = (130 * M, -220 * M, 60 * M);
    let receivers = heard(&MASTS, emitter, 5_000_000, 10, 0, |_| 0);
    let area = within(locate::<256>(&receivers, &scene(), &limits()).unwrap());
    assert!(area.contains(emitter.0, emitter.1), "{area:?}");
    // ±10 ns is ±6 m of distance difference a pair; the box is tens of metres, not hundreds
    assert!(area.x_extent_mm() < 60 * M as u64 && area.y_extent_mm() < 60 * M as u64, "{area:?}");
    assert!(area.x_extent_mm() > 6 * M as u64 && area.y_extent_mm() > 6 * M as u64, "{area:?}");
}

#[test]
fn the_area_grows_with_the_bound_on_the_times() {
    let emitter = (130 * M, -220 * M, 60 * M);
    let extent = |bound_ns: u64| {
        let receivers = heard(&MASTS, emitter, 5_000_000, bound_ns, 0, |_| 0);
        let area = within(locate::<256>(&receivers, &scene(), &limits()).unwrap());
        assert!(area.contains(emitter.0, emitter.1));
        area.x_extent_mm().max(area.y_extent_mm())
    };
    let (tight, loose, looser) = (extent(5), extent(50), extent(300));
    assert!(tight < loose && loose < looser, "{tight} {loose} {looser}");
    // 300 ns is ±180 m a pair: hundreds of metres of box
    assert!(looser > 300 * M as u64, "{looser}");
}

#[test]
fn the_emitter_is_inside_every_area_given_over_many_made_up_scenes() {
    let mut rng = Lcg(2026);
    let (mut given, mut refused) = (0u32, 0u32);
    for round in 0..300 {
        // four to six masts anywhere in the middle square of 2 km, an emitter anywhere in a
        // square of 3 km, inside the 4 km searched
        let count = 4 + rng.next(3) as usize;
        let masts: Vec<(i64, i64, i64)> = (0..count).map(|_| (rng.between(-KM, KM), rng.between(-KM, KM), rng.between(0, 30 * M))).collect();
        let emitter = (rng.between(-1_500 * M, 1_500 * M), rng.between(-1_500 * M, 1_500 * M), rng.between(0, 150 * M));
        let bound_ns = [3, 10, 30, 100, 1_000][rng.next(5) as usize];
        // the air slows this signal by 0 to 600 parts per million; 1000 are allowed for
        let slower = rng.next(601);
        let sent = 1_000_000 + rng.next(1_000_000_000);
        let mut errors = Lcg(round);
        let mut receivers = heard(&masts, emitter, sent, bound_ns, slower, |_| errors.between(-(bound_ns as i64), bound_ns as i64));
        // each mast is up to 2 m from where it says, and says so
        for r in receivers.iter_mut() {
            r.x_mm += errors.between(-1_400, 1_400);
            r.y_mm += errors.between(-1_400, 1_400);
            r.position_bound_mm = 2_000;
        }
        match locate::<128>(&receivers, &scene(), &limits()).unwrap() {
            Outcome::Within(area) => {
                given += 1;
                assert!(area.contains(emitter.0, emitter.1), "round {round}: {emitter:?} not in {area:?}");
            }
            Outcome::NoBound(why) => {
                refused += 1;
                assert_ne!(why, Why::TooFewReceivers);
            }
            Outcome::Inconsistent => panic!("round {round}: times inside their bounds were called inconsistent"),
        }
    }
    // the split is this arithmetic on these scenes, written down so that a change shows
    // (more than half are refused: times good to 1 µs, or an emitter outside the masts)
    assert_eq!((given, refused), (136, 164));
}

#[test]
fn more_room_for_cells_gives_an_area_inside_the_one_less_room_gave() {
    let emitter = (-340 * M, 90 * M, 100 * M);
    let receivers = heard(&MASTS, emitter, 9_000_000, 40, 300, |at| [12, -31, 40, -5][at]);
    let small = within(locate::<16>(&receivers, &scene(), &limits()).unwrap());
    let large = within(locate::<512>(&receivers, &scene(), &limits()).unwrap());
    for area in [small, large] {
        assert!(area.contains(emitter.0, emitter.1), "{area:?}");
    }
    assert!(small.x_min_mm <= large.x_min_mm && large.x_max_mm <= small.x_max_mm && small.y_min_mm <= large.y_min_mm && large.y_max_mm <= small.y_max_mm);
    assert!(large.depth > small.depth && large.x_extent_mm() < small.x_extent_mm());
}

#[test]
fn two_receivers_give_no_area_and_three_in_a_line_give_none_either() {
    let emitter = (130 * M, -220 * M, 60 * M);
    let two = heard(&MASTS[..2], emitter, 5_000_000, 10, 0, |_| 0);
    assert_eq!(locate::<256>(&two, &scene(), &limits()), Ok(Outcome::NoBound(Why::TooFewReceivers)));
    // three masts on one line cannot tell one side of the line from the other, and here
    // the two places are far apart
    let line = [(-600 * M, 0, 5 * M), (0, 0, 5 * M), (600 * M, 0, 5 * M)];
    let emitter = (200 * M, 900 * M, 50 * M);
    let three = heard(&line, emitter, 5_000_000, 10, 0, |_| 0);
    let one_km = Limits { max_extent_mm: KM as u64, ..limits() };
    match locate::<256>(&three, &scene(), &one_km).unwrap() {
        Outcome::NoBound(Why::TooWide { y_extent_mm, .. }) => assert!(y_extent_mm > 1_800 * M as u64, "{y_extent_mm}"),
        other => panic!("{other:?}"),
    }
    // with a limit of 4 km the one box given holds the emitter and its mirror image:
    // true, and of little use
    let area = within(locate::<256>(&three, &scene(), &limits()).unwrap());
    assert!(area.contains(emitter.0, emitter.1) && area.contains(emitter.0, -emitter.1), "{area:?}");
}

#[test]
fn an_emitter_far_outside_the_masts_reaches_the_edge_and_gets_no_area() {
    // 1.9 km east of masts 1 km apart, with times good to 1 µs: the cells left run to the edge
    let emitter = (1_900 * M, 100 * M, 80 * M);
    let receivers = heard(&MASTS, emitter, 5_000_000, 1_000, 0, |_| 0);
    assert_eq!(locate::<256>(&receivers, &scene(), &limits()), Ok(Outcome::NoBound(Why::ReachesEdge)));
}

#[test]
fn each_edge_of_the_searched_area_is_an_edge() {
    // an emitter 1.4 km out to each side in turn, times good to 20 ns: the cells left are
    // a strip about 500 m long that points away from the masts. Searched to 1.5 km, the
    // strip runs into that side's edge
    let near = Scene { x_min_mm: -1_500 * M, x_max_mm: 1_500 * M, y_min_mm: -1_500 * M, y_max_mm: 1_500 * M, ..at_height(80 * M) };
    let wide = Scene { x_min_mm: -5 * KM, x_max_mm: 5 * KM, y_min_mm: -5 * KM, y_max_mm: 5 * KM, ..near };
    for emitter in [(1_400 * M, 0, 80 * M), (-1_400 * M, 0, 80 * M), (0, 1_400 * M, 80 * M), (0, -1_400 * M, 80 * M)] {
        let receivers = heard(&MASTS, emitter, 5_000_000, 20, 0, |_| 0);
        assert_eq!(locate::<256>(&receivers, &near, &limits()), Ok(Outcome::NoBound(Why::ReachesEdge)), "{emitter:?}");
        // searched to 5 km, the same strip ends inside and holds the emitter
        let area = within(locate::<256>(&receivers, &wide, &limits()).unwrap());
        assert!(area.contains(emitter.0, emitter.1), "{area:?}");
        // and it passes the nearer edge on the emitter's side only
        let past = [area.x_max_mm > 1_500 * M, area.x_min_mm < -1_500 * M, area.y_max_mm > 1_500 * M, area.y_min_mm < -1_500 * M];
        assert_eq!(past, [emitter.0 > 0, emitter.0 < 0, emitter.1 > 0, emitter.1 < 0], "{area:?}");
    }
}

#[test]
fn a_slower_path_falls_short_of_lights_by_p_over_one_less_p() {
    // one part in ten slower over at most 900 mm: light would have gone 1000
    assert_eq!(shortfall_mm(900, 100_000), 100);
    assert_eq!((shortfall_mm(900, 0), shortfall_mm(0, 100_000), shortfall_mm(1, 1)), (0, 0, 1));
    // 1.5 km at 1000 parts per million: 1.5015 m, rounded up
    assert_eq!(shortfall_mm(1_500_000, 1_000), 1_502);
}

#[test]
fn an_area_wider_than_the_limit_is_not_given() {
    let emitter = (130 * M, -220 * M, 60 * M);
    let receivers = heard(&MASTS, emitter, 5_000_000, 300, 0, |_| 0);
    let narrow = Limits { max_extent_mm: 100 * M as u64, ..limits() };
    match locate::<256>(&receivers, &scene(), &narrow).unwrap() {
        Outcome::NoBound(Why::TooWide { x_extent_mm, y_extent_mm }) => assert!(x_extent_mm.max(y_extent_mm) > 100 * M as u64),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_time_that_is_wrong_by_more_than_its_bound_is_inconsistent_or_a_wrong_area_never_a_panic() {
    let emitter = (130 * M, -220 * M, 60 * M);
    // one mast reports 3 µs late, 900 m of path, and claims 10 ns: as a reflection would
    let mut receivers = heard(&MASTS, emitter, 5_000_000, 10, 0, |_| 0);
    receivers[2].earliest_ns += 3_000;
    receivers[2].latest_ns += 3_000;
    assert_eq!(locate::<256>(&receivers, &scene(), &limits()), Ok(Outcome::Inconsistent));
    // 100 ns late is 30 m: the times still fit some place, and it is not the emitter's
    let mut receivers = heard(&MASTS, emitter, 5_000_000, 10, 0, |_| 0);
    receivers[2].earliest_ns += 100;
    receivers[2].latest_ns += 100;
    match locate::<256>(&receivers, &scene(), &limits()).unwrap() {
        Outcome::Within(area) => assert!(!area.contains(emitter.0, emitter.1), "{area:?}"),
        Outcome::Inconsistent => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_emitter_above_the_stated_height_range_can_fall_outside_and_inside_it_does_not() {
    // close to one mast and 600 m up: the height is most of the nearest path
    let emitter = (-450 * M, -450 * M, 600 * M);
    let receivers = heard(&MASTS, emitter, 5_000_000, 5, 0, |_| 0);
    let tall = Scene { z_max_mm: 700 * M, ..scene() };
    let area = within(locate::<256>(&receivers, &tall, &limits()).unwrap());
    assert!(area.contains(emitter.0, emitter.1), "{area:?}");
    // a range that stops at 150 m does not hold it: the answer is wrong or none
    match locate::<256>(&receivers, &scene(), &limits()).unwrap() {
        Outcome::Within(area) => assert!(!area.contains(emitter.0, emitter.1), "{area:?}"),
        Outcome::Inconsistent | Outcome::NoBound(_) => {}
    }
}

/// The scene with the emitter's height known: the area is then as small as the times allow.
fn at_height(z_mm: i64) -> Scene {
    Scene { z_min_mm: z_mm, z_max_mm: z_mm, ..scene() }
}

#[test]
fn a_slower_signal_needs_its_allowance() {
    // a signal 2 % under light's speed (far more than air: it makes the effect plain),
    // masts up to 1.5 km away, the height known
    let emitter = (-900 * M, 700 * M, 40 * M);
    let receivers = heard(&MASTS, emitter, 5_000_000, 1, 20_000, |_| 0);
    let allowed = Scene { slower_ppm: 20_000, ..at_height(emitter.2) };
    let area = within(locate::<256>(&receivers, &allowed, &limits()).unwrap());
    assert!(area.contains(emitter.0, emitter.1), "{area:?}");
    // with no allowance the same times do not fit the place they came from
    let none = Scene { slower_ppm: 0, ..at_height(emitter.2) };
    match locate::<256>(&receivers, &none, &limits()).unwrap() {
        Outcome::Within(area) => assert!(!area.contains(emitter.0, emitter.1), "{area:?}"),
        Outcome::Inconsistent => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_mast_that_is_not_where_it_says_needs_its_bound() {
    let emitter = (130 * M, -220 * M, 60 * M);
    let mut receivers = heard(&MASTS, emitter, 5_000_000, 2, 0, |_| 0);
    // the survey put this mast 25 m east of where it stands
    receivers[1].x_mm += 25 * M;
    match locate::<256>(&receivers, &at_height(emitter.2), &limits()).unwrap() {
        Outcome::Within(area) => assert!(!area.contains(emitter.0, emitter.1), "{area:?}"),
        Outcome::Inconsistent => {}
        other => panic!("{other:?}"),
    }
    receivers[1].position_bound_mm = 25_000;
    let area = within(locate::<256>(&receivers, &at_height(emitter.2), &limits()).unwrap());
    assert!(area.contains(emitter.0, emitter.1), "{area:?}");
}

#[test]
fn not_knowing_the_height_costs_width() {
    // the same times, the height known and then anywhere from the ground to 150 m
    let emitter = (130 * M, -220 * M, 60 * M);
    let receivers = heard(&MASTS, emitter, 5_000_000, 2, 0, |_| 0);
    let known = within(locate::<256>(&receivers, &at_height(emitter.2), &limits()).unwrap());
    let unknown = within(locate::<256>(&receivers, &scene(), &limits()).unwrap());
    assert!(known.contains(emitter.0, emitter.1) && unknown.contains(emitter.0, emitter.1));
    // about 3 m by 4 m against about 25 m by 29 m
    assert_eq!((known.x_extent_mm(), known.y_extent_mm(), unknown.x_extent_mm(), unknown.y_extent_mm()), (2_931, 3_907, 25_392, 29_298));
}

#[test]
fn the_search_stops_at_the_depth_and_the_cell_size_it_was_given() {
    let emitter = (130 * M, -220 * M, 60 * M);
    let receivers = heard(&MASTS, emitter, 5_000_000, 0, 0, |_| 0);
    // 4 km cut 6 times is 62.5 m a cell
    let shallow = Limits { max_depth: 6, ..limits() };
    let area = within(locate::<256>(&receivers, &scene(), &shallow).unwrap());
    assert_eq!(area.depth, 6);
    assert!(area.contains(emitter.0, emitter.1));
    assert_eq!(area.x_extent_mm() % 62_500, 0);
    // cells of 20 m or less are not cut: 4 km over 2^8 is 15.6 m
    let coarse = Limits { min_cell_mm: 20_000, ..limits() };
    assert_eq!(within(locate::<256>(&receivers, &scene(), &coarse).unwrap()).depth, 8);
    // a cell of exactly the size is not cut either: 62.5 m is depth 6, a millimetre less is 7
    let exact = |min_cell_mm: u64| within(locate::<256>(&receivers, &scene(), &Limits { min_cell_mm, ..limits() }).unwrap()).depth;
    assert_eq!((exact(62_500), exact(62_499)), (6, 7));
    // no cutting at all leaves the whole area, which is its own edge
    let none = Limits { max_depth: 0, ..limits() };
    assert_eq!(locate::<256>(&receivers, &scene(), &none), Ok(Outcome::NoBound(Why::ReachesEdge)));
}

#[test]
fn input_that_cannot_be_searched_is_refused_by_name() {
    let emitter = (130 * M, -220 * M, 60 * M);
    let good = heard(&MASTS, emitter, 5_000_000, 10, 0, |_| 0);
    assert_eq!(locate::<3>(&good, &scene(), &limits()), Err(Error::NoRoom));
    assert!(locate::<4>(&good, &scene(), &limits()).is_ok());
    let nine = [good[0]; 9];
    assert_eq!(locate::<64>(&nine, &scene(), &limits()), Err(Error::TooManyReceivers));
    assert!(locate::<64>(&nine[..8], &scene(), &limits()).is_ok());
    assert_eq!(locate::<64>(&good, &scene(), &Limits { max_depth: MAX_DEPTH + 1, ..limits() }), Err(Error::DepthOutOfRange));
    assert_eq!(locate::<64>(&good, &Scene { slower_ppm: MAX_SLOWER_PPM + 1, ..scene() }, &limits()), Err(Error::SlowerOutOfRange));
    assert!(locate::<64>(&good, &Scene { slower_ppm: MAX_SLOWER_PPM, ..scene() }, &limits()).is_ok());
    assert_eq!(locate::<64>(&good, &Scene { x_max_mm: MAX_COORD_MM + 1, ..scene() }, &limits()), Err(Error::CoordinateOutOfRange));
    let mut far = good.clone();
    far[3].z_mm = -MAX_COORD_MM - 1;
    assert_eq!(locate::<64>(&far, &scene(), &limits()), Err(Error::CoordinateOutOfRange));
    assert_eq!(locate::<64>(&good, &Scene { x_min_mm: 5, x_max_mm: 5, ..scene() }, &limits()), Err(Error::EmptyScene));
    assert_eq!(locate::<64>(&good, &Scene { y_min_mm: 6, y_max_mm: 5, ..scene() }, &limits()), Err(Error::EmptyScene));
    assert_eq!(locate::<64>(&good, &Scene { y_min_mm: 5, y_max_mm: 5, ..scene() }, &limits()), Err(Error::EmptyScene));
    assert_eq!(locate::<64>(&good, &Scene { z_min_mm: 6, z_max_mm: 5, ..scene() }, &limits()), Err(Error::EmptyScene));
    // one height is a range
    assert!(locate::<64>(&good, &Scene { z_min_mm: 60 * M, z_max_mm: 60 * M, ..scene() }, &limits()).is_ok());
    let mut swapped = good.clone();
    swapped[0].earliest_ns = swapped[0].latest_ns + 1;
    assert_eq!(locate::<64>(&swapped, &scene(), &limits()), Err(Error::TimesOutOfOrder));
}

#[test]
fn the_largest_scene_and_the_largest_times_overflow_nothing() {
    // 20 000 km of area, the deepest cut, times at the top of their range
    let scene = Scene { x_min_mm: -MAX_COORD_MM, x_max_mm: MAX_COORD_MM, y_min_mm: -MAX_COORD_MM, y_max_mm: MAX_COORD_MM, z_min_mm: -MAX_COORD_MM, z_max_mm: MAX_COORD_MM, slower_ppm: MAX_SLOWER_PPM };
    let limits = Limits { max_depth: MAX_DEPTH, min_cell_mm: 0, max_extent_mm: u64::MAX };
    let corner = |x: i64, y: i64, early: u64, late: u64| Receiver { x_mm: x, y_mm: y, z_mm: MAX_COORD_MM, position_bound_mm: u32::MAX, earliest_ns: early, latest_ns: late };
    let receivers = [corner(-MAX_COORD_MM, -MAX_COORD_MM, 0, u64::MAX), corner(MAX_COORD_MM, -MAX_COORD_MM, 0, u64::MAX), corner(0, MAX_COORD_MM, 0, u64::MAX), corner(1, 1, u64::MAX, u64::MAX)];
    // times that say nothing rule nothing out
    assert_eq!(locate::<64>(&receivers, &scene, &limits), Ok(Outcome::NoBound(Why::ReachesEdge)));
    let apart = [corner(-MAX_COORD_MM, -MAX_COORD_MM, 0, 0), corner(MAX_COORD_MM, -MAX_COORD_MM, u64::MAX, u64::MAX), corner(0, MAX_COORD_MM, 0, 0)];
    assert_eq!(locate::<64>(&apart, &scene, &limits), Ok(Outcome::Inconsistent));
}

#[test]
fn an_area_exactly_as_wide_as_the_limit_is_given() {
    let receivers = heard(&MASTS, (130 * M, -220 * M, 60 * M), 5_000_000, 300, 0, |_| 0);
    let area = within(locate::<256>(&receivers, &scene(), &limits()).unwrap());
    let widest = area.x_extent_mm().max(area.y_extent_mm());
    let up_to = |max_extent_mm: u64| locate::<256>(&receivers, &scene(), &Limits { max_extent_mm, ..limits() }).unwrap();
    assert_eq!(up_to(widest), Outcome::Within(area));
    assert!(matches!(up_to(widest - 1), Outcome::NoBound(Why::TooWide { .. })));
    // and with the axes changed over, so that each of the two is once the wider one
    let turned: Vec<Receiver> = receivers.iter().map(|r| Receiver { x_mm: r.y_mm, y_mm: r.x_mm, ..*r }).collect();
    let up_to = |max_extent_mm: u64| locate::<256>(&turned, &scene(), &Limits { max_extent_mm, ..limits() }).unwrap();
    assert!(matches!((up_to(widest), up_to(widest - 1)), (Outcome::Within(_), Outcome::NoBound(Why::TooWide { .. }))));
}

#[test]
fn cells_are_cut_until_both_sides_are_small_enough() {
    let receivers = heard(&MASTS, (130 * M, -220 * M, 60 * M), 5_000_000, 0, 0, |_| 0);
    // 4 km by 2 km, cells of 62.5 m: six cuts for the long side, five for the short one
    for scene in [Scene { x_min_mm: -KM, x_max_mm: KM, ..scene() }, Scene { y_min_mm: -KM, y_max_mm: KM, ..scene() }] {
        let area = within(locate::<256>(&receivers, &scene, &Limits { min_cell_mm: 62_500, ..limits() }).unwrap());
        assert_eq!(area.depth, 6);
    }
}
