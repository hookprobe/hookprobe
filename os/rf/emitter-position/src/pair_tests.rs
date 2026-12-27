// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Made-up scenes: the test places each emitter and sends each burst, so it knows which
//! arrivals are one burst and can hold the groups to their promise.

use super::*;
use crate::tests::{limits, scene, travel_ns, Lcg, KM, M, MASTS};
use crate::{locate, Outcome};

/// The distance light covers in a millisecond, millimetres.
const LIGHT_MS: i64 = 299_792_458;
const MS: u64 = 1_000_000;
const RULE: Rule = Rule { slower_ppm: 0, max_offset_hz: 0 };

fn station(x_mm: i64, y_mm: i64, z_mm: i64) -> Station {
    Station { x_mm, y_mm, z_mm, position_bound_mm: 0 }
}

/// Three stations a millisecond of light from each other.
fn triangle() -> [Station; 3] {
    // an equilateral triangle's height is not a whole number; these three are a
    // millisecond apart along the axes of a cube's corner instead: (a,0,0), (0,a,0),
    // (0,0,a) are each a√2 from the others
    let a = 211_985_280; // 299,792,458 / √2, rounded down
    [station(a, 0, 0), station(0, a, 0), station(0, 0, a)]
}

/// An arrival at a moment known exactly.
fn at(station: u8, ns: u64) -> Arrival {
    Arrival { station, earliest_ns: ns, latest_ns: ns, centre_hz: 868_300_000 }
}

fn groups<const N: usize>(stations: &[Station], arrivals: &[Arrival], rule: &Rule) -> (Vec<Group>, Summary) {
    let mut out = Vec::new();
    let summary = pair::<N>(stations, arrivals, rule, |g| out.push(g)).expect("input the rule takes");
    assert_eq!(summary.groups as usize, out.len());
    assert_eq!((summary.grouped + summary.unclear + summary.alone) as usize, arrivals.len());
    assert_eq!(summary.grouped as usize, out.iter().map(Group::stations).sum::<usize>());
    (out, summary)
}

fn members(of: &[(usize, u16)]) -> Group {
    let mut members = [None; MAX_RECEIVERS];
    for (station, arrival) in of {
        members[*station] = Some(*arrival);
    }
    Group { members }
}

#[test]
fn the_longest_a_signal_takes_between_two_antennas_is_rounded_up() {
    let origin = station(0, 0, 0);
    assert_eq!(travel_at_most_ns(&origin, &station(LIGHT_MS, 0, 0), 0), MS);
    assert_eq!(travel_at_most_ns(&station(LIGHT_MS, 0, 0), &origin, 0), MS);
    assert_eq!(travel_at_most_ns(&origin, &station(0, -LIGHT_MS, 0), 0), MS);
    assert_eq!(travel_at_most_ns(&origin, &station(0, 0, LIGHT_MS), 0), MS);
    assert_eq!(travel_at_most_ns(&origin, &origin, 0), 0);
    // one millimetre more is a nanosecond more, though light needs a 300th of one for it
    assert_eq!(travel_at_most_ns(&origin, &station(LIGHT_MS + 1, 0, 0), 0), MS + 1);
    // a millimetre to the side makes the way a hair longer than a millisecond of light:
    // the distance is rounded up to the next millimetre, and so is the time
    assert_eq!(travel_at_most_ns(&origin, &station(LIGHT_MS, 1, 0), 0), MS + 1);
    // 3, 4 and 12 make 13
    assert_eq!(travel_at_most_ns(&station(3 * LIGHT_MS, 0, 0), &station(0, 4 * LIGHT_MS, 12 * LIGHT_MS), 0), 13 * MS);
    // either antenna may be off its stated place by its bound, away from the other
    let off = |bound| Station { position_bound_mm: bound, ..station(LIGHT_MS, 0, 0) };
    assert_eq!(travel_at_most_ns(&off(LIGHT_MS as u32), &origin, 0), 2 * MS);
    assert_eq!(travel_at_most_ns(&off(LIGHT_MS as u32), &Station { position_bound_mm: 2 * LIGHT_MS as u32, ..origin }, 0), 4 * MS);
    // one part in a thousand slower is 1001.001… µs, a tenth slower 1111.111… µs; an
    // allowance past the most the crate takes is taken as that most
    assert_eq!(travel_at_most_ns(&origin, &station(LIGHT_MS, 0, 0), 1_000), 1_001_002);
    assert_eq!(travel_at_most_ns(&origin, &station(LIGHT_MS, 0, 0), 100_000), 1_111_112);
    assert_eq!(travel_at_most_ns(&origin, &station(LIGHT_MS, 0, 0), 500_000), 1_111_112);
    assert_eq!(travel_at_most_ns(&origin, &station(LIGHT_MS, 0, 0), u32::MAX), 1_111_112);
    // the stations of the other tests are a millisecond apart, to the nanosecond
    let t = triangle();
    assert_eq!([travel_at_most_ns(&t[0], &t[1], 0), travel_at_most_ns(&t[1], &t[2], 0), travel_at_most_ns(&t[0], &t[2], 0)], [MS; 3]);
}

#[test]
fn arrivals_as_far_apart_as_the_way_between_the_antennas_can_be_one_burst_and_no_further() {
    let two = [station(0, 0, 0), station(LIGHT_MS, 0, 0)];
    let pair_of = |a: Arrival, b: Arrival, rule: &Rule| groups::<4>(&two, &[a, b], rule).1;
    let one = Summary { groups: 1, grouped: 2, unclear: 0, alone: 0 };
    let none = Summary { groups: 0, grouped: 0, unclear: 0, alone: 2 };
    for base in [0, 5 * MS] {
        // a millisecond apart, either way round, and a nanosecond more
        assert_eq!(pair_of(at(0, base + MS), at(1, base + 2 * MS), &RULE), one);
        assert_eq!(pair_of(at(0, base + 2 * MS), at(1, base + MS), &RULE), one);
        assert_eq!(pair_of(at(0, base + MS), at(1, base + 2 * MS + 1), &RULE), none);
        assert_eq!(pair_of(at(0, base + 2 * MS + 1), at(1, base + MS), &RULE), none);
    }
    // the same moment at the same station is two bursts
    assert_eq!(pair_of(at(0, MS), at(0, MS), &RULE), none);
    // an interval reaches as far as its nearer end
    let wide = |station, earliest_ns, latest_ns| Arrival { station, earliest_ns, latest_ns, centre_hz: 868_300_000 };
    assert_eq!(pair_of(wide(0, 0, 400), at(1, MS + 400), &RULE), one);
    assert_eq!(pair_of(wide(0, 0, 400), at(1, MS + 401), &RULE), none);
    assert_eq!(pair_of(at(0, MS + 400), wide(1, 0, 400), &RULE), one);
    assert_eq!(pair_of(at(0, MS + 401), wide(1, 0, 400), &RULE), none);
    // a slower signal may take longer
    assert_eq!(pair_of(at(0, 0), at(1, 1_111_112), &Rule { slower_ppm: 100_000, ..RULE }), one);
    assert_eq!(pair_of(at(0, 0), at(1, 1_111_113), &Rule { slower_ppm: 100_000, ..RULE }), none);
    // the centres may differ by what the rule allows, either way, and not a hertz more
    let tuned = |station, hz| Arrival { centre_hz: hz, ..at(station, 0) };
    let allow = Rule { max_offset_hz: 2_500, ..RULE };
    assert_eq!(pair_of(tuned(0, 868_300_000), tuned(1, 868_302_500), &allow), one);
    assert_eq!(pair_of(tuned(0, 868_302_500), tuned(1, 868_300_000), &allow), one);
    assert_eq!(pair_of(tuned(0, 868_300_000), tuned(1, 868_302_501), &allow), none);
    assert_eq!(pair_of(tuned(0, 868_302_501), tuned(1, 868_300_000), &allow), none);
    // times at the end of what 64 bits hold do not wrap round to the start
    assert_eq!(pair_of(at(0, u64::MAX), at(1, 0), &RULE), none);
    assert_eq!(pair_of(at(0, u64::MAX), at(1, u64::MAX - MS), &RULE), one);
}

#[test]
fn a_knot_that_leaves_a_choice_is_not_given() {
    let t = triangle();
    // one burst at three stations, heard a little apart
    let (given, summary) = groups::<8>(&t, &[at(0, 10 * MS), at(1, 10 * MS + 700_000), at(2, 10 * MS + 300_000)], &RULE);
    assert_eq!(given, [members(&[(0, 0), (1, 1), (2, 2)])]);
    assert_eq!((given[0].stations(), summary), (3, Summary { groups: 1, grouped: 3, unclear: 0, alone: 0 }));
    // a chain: the first fits the second and the second the third, the first and the
    // third are two milliseconds apart and cannot be one burst
    let chain = [at(0, 0), at(1, MS), at(2, 2 * MS)];
    assert_eq!(groups::<8>(&t, &chain, &RULE), (vec![], Summary { groups: 0, grouped: 0, unclear: 3, alone: 0 }));
    // with the middle one gone, two alone
    assert_eq!(groups::<8>(&t, &[chain[0], chain[2]], &RULE).1, Summary { groups: 0, grouped: 0, unclear: 0, alone: 2 });
    // two arrivals at one station that both fit one at another
    let twice = [at(0, 0), at(0, 400_000), at(1, 200_000)];
    assert_eq!(groups::<8>(&t, &twice, &RULE), (vec![], Summary { groups: 0, grouped: 0, unclear: 3, alone: 0 }));
    // an unclear knot does not spoil a clear one beside it, nor an arrival alone
    let mut mixed = twice.to_vec();
    mixed.extend([at(1, 50 * MS), at(2, 50 * MS + 1), at(2, 90 * MS)]);
    assert_eq!(groups::<8>(&t, &mixed, &RULE), (vec![members(&[(1, 3), (2, 4)])], Summary { groups: 1, grouped: 2, unclear: 3, alone: 1 }));
    // two emitters at one moment on two channels are two groups, and one unclear knot
    // when the rule lets the channels pass for one
    let on = |station, ns, hz| Arrival { centre_hz: hz, ..at(station, ns) };
    let both = [on(0, 0, 868_100_000), on(0, 100, 868_500_000), on(1, 200, 868_500_000), on(1, 300, 868_100_000), on(2, 400, 868_100_000)];
    let tight = Rule { max_offset_hz: 1_000, ..RULE };
    assert_eq!(groups::<8>(&t, &both, &tight).0, [members(&[(0, 0), (1, 3), (2, 4)]), members(&[(0, 1), (1, 2)])]);
    assert_eq!(groups::<8>(&t, &both, &Rule { max_offset_hz: 400_000, ..RULE }).1, Summary { groups: 0, grouped: 0, unclear: 5, alone: 0 });
    // nothing handed in, nothing found
    assert_eq!(groups::<8>(&t, &[], &RULE), (vec![], Summary::default()));
    assert_eq!(groups::<0>(&[], &[], &RULE), (vec![], Summary::default()));
}

#[test]
fn input_that_cannot_be_meant_is_refused() {
    let t = triangle();
    let try_pair = |stations: &[Station], arrivals: &[Arrival], rule: &Rule| pair::<4>(stations, arrivals, rule, |_| panic!("a group from refused input"));
    assert_eq!(try_pair(&[t[0]; 9], &[], &RULE), Err(PairError::TooManyStations));
    assert!(try_pair(&[t[0]; 8], &[], &RULE).is_ok());
    assert_eq!(try_pair(&t, &[at(0, 0); 5], &RULE), Err(PairError::TooManyArrivals));
    assert!(pair::<4>(&t, &[at(0, 0); 4], &RULE, |_| {}).is_ok());
    assert_eq!(try_pair(&t, &[at(3, 0)], &RULE), Err(PairError::NoSuchStation));
    assert_eq!(try_pair(&[], &[at(0, 0)], &RULE), Err(PairError::NoSuchStation));
    assert_eq!(try_pair(&t, &[Arrival { earliest_ns: 2, latest_ns: 1, ..at(0, 0) }], &RULE), Err(PairError::TimesOutOfOrder));
    for far in [station(crate::MAX_COORD_MM + 1, 0, 0), station(0, -crate::MAX_COORD_MM - 1, 0), station(0, 0, crate::MAX_COORD_MM + 1)] {
        assert_eq!(try_pair(&[t[0], far], &[], &RULE), Err(PairError::CoordinateOutOfRange));
    }
    assert!(try_pair(&[station(crate::MAX_COORD_MM, -crate::MAX_COORD_MM, crate::MAX_COORD_MM)], &[], &RULE).is_ok());
    assert_eq!(try_pair(&t, &[], &Rule { slower_ppm: crate::MAX_SLOWER_PPM + 1, ..RULE }), Err(PairError::SlowerOutOfRange));
    assert!(try_pair(&t, &[], &Rule { slower_ppm: crate::MAX_SLOWER_PPM, ..RULE }).is_ok());
    // more arrivals than 16 bits count, whatever the room
    let many = vec![at(0, 0); 65_536];
    assert_eq!(pair::<65_536>(&t, &many, &RULE, |_| panic!()), Err(PairError::TooManyArrivals));
}

/// A burst of a made-up scene and where each of its arrivals is in the list handed in.
struct Burst {
    emitter: (i64, i64, i64),
    arrivals: Vec<u16>,
}

/// `count` bursts from made-up emitters, `gap_ns` apart on average, each heard by some of
/// the four masts to within `bound_ns`, on one of `channels` channels 200 kHz apart. The
/// arrivals come out shuffled.
fn made_up(rng: &mut Lcg, count: usize, gap_ns: u64, bound_ns: u64, channels: u64, slower_ppm: u64) -> (Vec<Station>, Vec<Arrival>, Vec<Burst>) {
    let stations: Vec<Station> = MASTS.iter().map(|m| station(m.0, m.1, m.2)).collect();
    let mut heard: Vec<(usize, Arrival)> = Vec::new();
    let mut emitters = Vec::new();
    let mut sent_ns = 1_000_000_000u64;
    for burst in 0..count {
        sent_ns += rng.next(2 * gap_ns);
        let emitter = (rng.between(-1_500 * M, 1_500 * M), rng.between(-1_500 * M, 1_500 * M), rng.between(0, 150 * M));
        let centre_hz = 868_100_000 + 200_000 * rng.next(channels);
        emitters.push(emitter);
        for (mast, place) in MASTS.iter().enumerate() {
            // one mast in five does not hear it
            if rng.next(5) == 0 {
                continue;
            }
            let (low, high) = travel_ns(emitter, *place, slower_ppm);
            let wrong = rng.between(-(bound_ns as i64), bound_ns as i64);
            let earliest_ns = (sent_ns + low).saturating_add_signed(wrong) - bound_ns;
            let latest_ns = (sent_ns + high).saturating_add_signed(wrong) + bound_ns;
            // each receiver is a few hertz off in its own way
            heard.push((burst, Arrival { station: mast as u8, earliest_ns, latest_ns, centre_hz: centre_hz + rng.next(400) }));
        }
    }
    for i in (1..heard.len()).rev() {
        heard.swap(i, rng.next(i as u64 + 1) as usize);
    }
    let mut bursts: Vec<Burst> = emitters.into_iter().map(|emitter| Burst { emitter, arrivals: Vec::new() }).collect();
    for (at, (burst, _)) in heard.iter().enumerate() {
        bursts[*burst].arrivals.push(at as u16);
    }
    (stations, heard.into_iter().map(|(_, a)| a).collect(), bursts)
}

fn sorted(group: &Group) -> Vec<u16> {
    let mut held: Vec<u16> = group.members.iter().flatten().copied().collect();
    held.sort_unstable();
    held
}

#[test]
fn bursts_far_apart_each_come_out_as_their_own_group_and_the_area_holds_the_emitter() {
    let mut rng = Lcg(31);
    let rule = Rule { slower_ppm: 1_000, max_offset_hz: 500 };
    let (mut located, mut alone) = (0, 0);
    for _ in 0..6 {
        // about 5 ms from one burst to the next; the masts are 5 µs of light apart
        let (stations, arrivals, bursts) = made_up(&mut rng, 40, 5_000_000, 20, 3, 1_000);
        let (given, summary) = groups::<256>(&stations, &arrivals, &rule);
        assert_eq!(summary.unclear, 0);
        let mut expected: Vec<Vec<u16>> = bursts.iter().filter(|b| b.arrivals.len() >= 2).map(|b| b.arrivals.clone()).collect();
        expected.iter_mut().for_each(|e| e.sort_unstable());
        expected.sort_unstable();
        let mut found: Vec<Vec<u16>> = given.iter().map(sorted).collect();
        // groups come in the order of their first arrival
        assert!(found.windows(2).all(|w| w[0][0] < w[1][0]));
        found.sort_unstable();
        assert_eq!(found, expected);
        alone += summary.alone;
        assert_eq!(summary.alone as usize, bursts.iter().filter(|b| b.arrivals.len() == 1).count());
        // every member sits under its own station
        for g in &given {
            assert!(g.members.iter().enumerate().all(|(s, m)| m.is_none_or(|at| arrivals[at as usize].station as usize == s)));
        }
        // a group of three or four goes on to `locate`, and the emitter is in the area
        for g in given.iter().filter(|g| g.stations() >= 3) {
            let burst = bursts.iter().find(|b| b.arrivals.contains(&g.members.iter().flatten().next().copied().unwrap())).unwrap();
            let (receivers, count) = g.receivers(&stations, &arrivals);
            assert_eq!(count, g.stations());
            match locate::<256>(&receivers[..count], &scene(), &limits()).unwrap() {
                Outcome::Within(area) => {
                    assert!(area.contains(burst.emitter.0, burst.emitter.1), "{area:?} {:?}", burst.emitter);
                    located += 1;
                }
                Outcome::NoBound(_) => {}
                Outcome::Inconsistent => panic!("the times of one burst fit no place"),
            }
        }
    }
    assert!(located >= 40 && alone >= 1, "{located} {alone}");
}

#[test]
fn the_arrivals_of_one_burst_are_never_split_however_crowded_the_air() {
    let mut rng = Lcg(2028);
    let (mut clear, mut unclear, mut mixed) = (0u32, 0u32, 0u32);
    for scene_no in 0..40u64 {
        // from a burst every 100 µs down to one every 2 µs, times good to 20 ns or to 2 µs
        let gap_ns = [100_000, 20_000, 6_000, 2_000][(scene_no % 4) as usize];
        let bound_ns = if scene_no % 8 < 4 { 20 } else { 2_000 };
        let (stations, arrivals, bursts) = made_up(&mut rng, 60, gap_ns, bound_ns, 1 + scene_no % 3, 0);
        let (given, summary) = groups::<512>(&stations, &arrivals, &Rule { slower_ppm: 0, max_offset_hz: 500 });
        let mut seen = vec![false; arrivals.len()];
        for g in &given {
            let held = sorted(g);
            // no arrival is in two groups
            assert!(held.iter().all(|at| !core::mem::replace(&mut seen[*at as usize], true)));
            // a burst with one arrival in the group has all of them in it
            let mut from = 0;
            for b in bursts.iter().filter(|b| b.arrivals.iter().any(|at| held.contains(at))) {
                assert!(b.arrivals.iter().all(|at| held.contains(at)), "scene {scene_no}: {held:?} splits {:?}", b.arrivals);
                from += 1;
            }
            mixed += (from > 1) as u32;
        }
        clear += summary.groups;
        unclear += summary.unclear;
    }
    // crowded air gives knots that are not given, and groups that hold two bursts: the
    // promise is that none is split, not that a group is one burst
    assert!(clear > 300 && unclear > 300 && mixed > 0, "{clear} {unclear} {mixed}");
}

#[test]
fn a_group_is_handed_to_locate_station_by_station() {
    let stations = [Station { position_bound_mm: 70, ..station(1, 2, 3) }, station(4, 5, 6), Station { position_bound_mm: 90, ..station(7, 8, 9) }];
    let arrivals = [Arrival { station: 2, earliest_ns: 30, latest_ns: 31, centre_hz: 1 }, at(1, 999), Arrival { station: 0, earliest_ns: 10, latest_ns: 11, centre_hz: 1 }];
    let (receivers, count) = members(&[(0, 2), (2, 0)]).receivers(&stations, &arrivals);
    assert_eq!(count, 2);
    assert_eq!(receivers[0], Receiver { x_mm: 1, y_mm: 2, z_mm: 3, position_bound_mm: 70, earliest_ns: 10, latest_ns: 11 });
    assert_eq!(receivers[1], Receiver { x_mm: 7, y_mm: 8, z_mm: 9, position_bound_mm: 90, earliest_ns: 30, latest_ns: 31 });
    // a group from other lists names an arrival that is not there: left out, not a panic
    assert_eq!(members(&[(0, 2), (1, 7)]).receivers(&stations, &arrivals).1, 1);
    assert_eq!(members(&[(0, 2), (2, 0)]).receivers(&stations[..1], &arrivals).1, 1);
    assert_eq!(members(&[]).stations(), 0);
    let _ = KM;
}
