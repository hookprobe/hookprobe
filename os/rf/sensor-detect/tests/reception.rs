// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A band's noise floor from one end to the other, on one machine:
//!
//! ```text
//! synthetic spectra → burst-extract → sensor-unit → a link → sensor-ingest → sensor-detect
//!                     (its learned floor,                                    → reception::Watch
//!                      read every 100 ms)
//! ```
//!
//! The spectra are a model: a flat level across the band that is stepped up or down,
//! and rectangular packets from a stand-in transmitter. The floor the unit reports is
//! the one `burst-extract` learns, read at the end of each 100 ms; a real unit may
//! estimate it another way. The calibrated range, the times and the limits are made up.
//! So this shows that the parts fit, how long the fact takes to be said, and what the
//! link between a unit and its node does to it. It shows nothing about a receiver.

use burst_extract::Extractor;
use sensor_detect::reception::{Change, Config as Times, Degraded, Range, Side, Watch};
use sensor_detect::{Config, Event, Floor, Path, Unit as PowerUnit};
use sensor_ingest::{Detail, Ingest, Limits, Observation, Reason, TimeSource, UnitTime, Verdict, MAX_RECORD};
use sensor_unit::{Firmware, Poll, Unit};

const KEY: u32 = 0x005E_0A01;
const MEASUREMENT: [u8; 32] = [0x3C; 32];
const FIRMWARE: Firmware = Firmware { version: 0x0001_0000, version_counter: 3, measurement: MEASUREMENT };
const MS: u64 = 1_000;
const SECOND: u64 = 1_000_000;
const EPOCH: u64 = 1_800_000_000_000_000;
/// 64 bins of 100 kHz from 868 MHz, a frame every 50 µs.
const BINS: usize = 64;
const FIRST_BIN_HZ: u64 = 868_000_000;
const BIN_HZ: u32 = 100_000;
const FRAME_US: u64 = 50;
/// The level with nothing on air, tenths of a dB on the spectra's own reference, and
/// what that reference is in dBFS: the quiet band reads -104 dBFS.
const QUIET: i16 = 300;
const REFERENCE_DB10: i16 = 1_340;
/// A packet is 20 dB above the quiet level.
const PACKET: i16 = 200;
/// The unit reads the floor this often, and its figure is good to 1.5 dB.
const READ_EVERY_US: u64 = 100 * MS;
const SURE_TO_CDB: u16 = 150;
/// The band the spectra cover, and the range its floor was "calibrated" to: 5 dB either
/// side of the quiet level.
const BAND: Range = Range { centre_khz: 871_150, width_khz: 6_400, gain: 1, unit: PowerUnit::CentiDbfs, low_cdb: -10_900, high_cdb: -9_900 };
/// Outside for longer than 300 ms, inside for longer than 500 ms, readings at most
/// 150 ms apart: one reading that did not arrive is passed over, two are not.
const TIMES: Times = Times { hold_us: 300 * MS, clear_us: 500 * MS, max_gap_us: 150 * MS, min_covered_pm: 500 };

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

#[derive(Clone, Copy)]
struct Scene {
    seconds: u64,
    /// The level across the band is this far from quiet between 2 s and 4 s, tenths of a dB.
    step_db10: i16,
    /// A hopper is on air throughout: a 1 ms packet every 4.3 ms on one of twelve
    /// channels. (Not every 4 ms: the unit's records, the floor readings and the packets
    /// would then keep step, and which observation a full buffer gives up would be
    /// decided by that and by nothing else.)
    link: bool,
    rate_per_s: u16,
    bursts_per_record: u8,
    lose_one_in: Option<u64>,
    /// The unit restarts at this time: a new boot, and its clock starts again.
    restart_at_us: Option<u64>,
}

/// The link's packet interval.
const EVERY_US: u64 = 4_300;
const STEP_FROM: u64 = 2 * SECOND;
const STEP_UNTIL: u64 = 4 * SECOND;

fn scene(step_db10: i16) -> Scene {
    Scene { seconds: 7, step_db10, link: false, rate_per_s: 400, bursts_per_record: 1, lose_one_in: None, restart_at_us: None }
}

#[derive(Default)]
struct Seen {
    floors: Vec<Floor>,
    changes: Vec<Change>,
    /// Bursts that reached the node, by the second of the scene the unit measured them in.
    bursts_by_second: Vec<u32>,
    firings_by_second: Vec<u32>,
    read: u32,
    lost_on_link: u32,
    unit_dropped: u64,
    watch: sensor_detect::reception::Stats,
    standing: bool,
    last_reading: Option<(u32, u64)>,
}

fn run(s: Scene) -> Seen {
    let spectrum = burst_extract::Config::new(FIRST_BIN_HZ, BIN_HZ, FRAME_US as u32);
    let unit_cfg = sensor_unit::Config {
        key_ref: KEY,
        max_record: 320,
        rate_per_s: s.rate_per_s,
        burst: 20,
        heartbeat_period_us: SECOND,
        health_period_us: 10 * SECOND,
        bursts_per_record: s.bursts_per_record,
    };
    let limits = Limits { max_record: 320, rate_per_s: s.rate_per_s, burst: 40, heartbeat_limit_us: 3 * SECOND, max_time_uncertainty_us: 50_000 };
    let mut node = Ingest::<1>::new(limits).unwrap();
    assert!(node.enroll(0, KEY, Some(MEASUREMENT), 0));
    let mut path = Path::<256>::new(Config::new(KEY, FRAME_US as u32, 100)).unwrap();
    let mut watch = Watch::<2>::new(TIMES, &[BAND]).unwrap();

    let mut boot = 1u32;
    let mut started = 0u64; // scene time when this boot's clock read zero
    let mut extractor = Extractor::<BINS>::new(spectrum).unwrap();
    let mut unit = Unit::<64>::new(unit_cfg, FIRMWARE, boot, Reason::PowerOn, 0).unwrap();
    unit.link_up();
    let at = |started: u64, mono_us: u64| UnitTime { mono_us, wall_us: Some(EPOCH + started + mono_us), uncertainty_us: Some(2_000), source: TimeSource::Sntp };

    let mut seen = Seen { bursts_by_second: vec![0; s.seconds as usize], firings_by_second: vec![0; s.seconds as usize], ..Seen::default() };
    let mut hops = Rng(0x5EED);
    let mut channel = 0u64;
    let mut link = Rng(0x11CE);
    let mut bins = [QUIET; BINS];
    let mut starts = vec![(boot, started)];

    for f in 0..s.seconds * SECOND / FRAME_US {
        let now = f * FRAME_US;
        if s.restart_at_us == Some(now) {
            (boot, started) = (boot + 1, now);
            starts.push((boot, started));
            extractor = Extractor::<BINS>::new(spectrum).unwrap();
            unit = Unit::<64>::new(unit_cfg, FIRMWARE, boot, Reason::Watchdog, 0).unwrap();
            unit.link_up();
        }
        let mono = now - started;

        let level = QUIET + if (STEP_FROM..STEP_UNTIL).contains(&now) { s.step_db10 } else { 0 };
        bins.fill(level);
        if s.link && now >= 8 * MS {
            let since = now - 8 * MS;
            if since.is_multiple_of(EVERY_US) {
                channel = hops.below(12);
            }
            if since % EVERY_US < MS {
                let fc = 868_250_000 + channel * 500_000;
                for (i, b) in bins.iter_mut().enumerate() {
                    if (FIRST_BIN_HZ + i as u64 * BIN_HZ as u64).abs_diff(fc) <= 100_000 {
                        *b = level.max(QUIET + PACKET);
                    }
                }
            }
        }
        extractor
            .push(mono, &bins, |e| {
                let burst = Observation {
                    gain: BAND.gain,
                    uncertainty_cdb: SURE_TO_CDB,
                    centre_khz: ((e.freq_hz + 500) / 1_000) as u32,
                    width_khz: (e.bandwidth_hz / 1_000).max(1),
                    window_us: e.duration_us.max(1),
                    value_cdb: (QUIET - REFERENCE_DB10 + e.peak_db10) * 10,
                    unit: PowerUnit::CentiDbfs,
                    detail: Detail::Burst { offset_us: 0, duration_us: e.duration_us },
                };
                let _ = unit.observe(at(started, e.t_us), &burst);
            })
            .unwrap();

        // the floor as the extractor has learned it, at the end of each 100 ms
        if (mono + FRAME_US).is_multiple_of(READ_EVERY_US) {
            // (the reading that begins at 6.5 s is from three quarters of its window)
            let covered_pm = if now + FRAME_US == 6_600 * MS { 750 } else { 1_000 };
            let floor = Observation {
                gain: BAND.gain,
                uncertainty_cdb: SURE_TO_CDB,
                centre_khz: BAND.centre_khz,
                width_khz: BAND.width_khz,
                window_us: READ_EVERY_US as u32,
                value_cdb: (extractor.floor_mean_db10() - REFERENCE_DB10) * 10,
                unit: PowerUnit::CentiDbfs,
                detail: Detail::Floor { covered_pm },
            };
            let _ = unit.observe(at(started, mono + FRAME_US - READ_EVERY_US), &floor);
            seen.read += 1;
        }

        // the unit is asked for records every millisecond, and once more at the end
        if !f.is_multiple_of(20) && f + 1 != s.seconds * SECOND / FRAME_US {
            continue;
        }
        let mut buf = [0u8; MAX_RECORD];
        while let Poll::Record { len, .. } = unit.poll(at(started, mono), &mut buf) {
            if s.lose_one_in.is_some_and(|n| link.below(n) == 0) {
                seen.lost_on_link += 1;
                continue;
            }
            let Verdict::Accepted(a) = node.on_record(0, &buf[..len], now) else { panic!("a record of the unit's refused") };
            if let sensor_ingest::Body::Observation(o) = a.record.body {
                let scene_us = starts.iter().find(|b| b.0 == a.record.header.boot).unwrap().1 + a.record.header.time.mono_us;
                let n = match o.detail {
                    Detail::Burst { .. } => 1,
                    Detail::Bursts(list) => list.len() as u32,
                    _ => 0,
                };
                seen.bursts_by_second[(scene_us / SECOND) as usize] += n;
            }
            path.on_accepted(&a, |e| take(e, &mut seen, &mut watch, &starts));
        }
    }
    path.finish(|e| take(e, &mut seen, &mut watch, &starts));
    // the path counted every reading it passed on, and the watch was handed each of them
    assert_eq!((path.stats().floors, watch.stats().readings), (seen.floors.len() as u64, seen.floors.len() as u64));
    seen.watch = watch.stats();
    let status = watch.status().next().unwrap();
    (seen.standing, seen.last_reading) = (status.degraded_since.is_some(), status.last_reading);
    seen
}

/// One event of the path: a floor reading goes to the watch, the rest is counted.
fn take(e: Event, seen: &mut Seen, watch: &mut Watch<2>, starts: &[(u32, u64)]) {
    match e {
        Event::Floor(f) => {
            watch.on_floor(&f, |c| seen.changes.push(c));
            seen.floors.push(f);
        }
        Event::Detection(d) => {
            let scene_us = starts.iter().find(|b| b.0 == d.boot).unwrap().1 + d.stamp.mono_us;
            seen.firings_by_second[(scene_us / SECOND) as usize] += 1;
        }
        Event::Dropped(d) => seen.unit_dropped += d.observations as u64,
        _ => {}
    }
}

/// What was said, as (degraded?, since ms, at ms) on the unit's clock.
type Said = Vec<(bool, u64, u64)>;

fn said(seen: &Seen) -> Said {
    seen.changes
        .iter()
        .map(|c| match c {
            Change::Degraded(d) => (true, d.since.mono_us / MS, d.at.mono_us / MS),
            Change::Restored(r) => (false, r.since.mono_us / MS, r.at.mono_us / MS),
        })
        .collect()
}

/// The lowest and highest floor reported, hundredths of a dB.
fn span(floors: &[Floor]) -> (i16, i16) {
    (floors.iter().map(|f| f.floor_cdb).min().unwrap(), floors.iter().map(|f| f.floor_cdb).max().unwrap())
}

#[test]
fn a_quiet_band_and_a_link_in_it_say_nothing() {
    // nothing on air: seventy readings, all at the quiet level
    let quiet = run(scene(0));
    assert_eq!((quiet.read, quiet.floors.len(), span(&quiet.floors)), (70, 70, (-10_400, -10_400)));
    assert!(quiet.changes.is_empty() && !quiet.standing);
    assert_eq!(quiet.watch, sensor_detect::reception::Stats { readings: 70, ..Default::default() });
    // every reading states the 100 ms it is over and when they began, in common time
    for (i, f) in quiet.floors.iter().enumerate() {
        assert_eq!((f.stamp.mono_us, f.window_us, f.covered_pm), (i as u64 * READ_EVERY_US, 100_000, if i == 65 { 750 } else { 1_000 }));
        assert_eq!((f.stamp.wall_us, f.centre_khz, f.width_khz, f.gain, f.uncertainty_cdb), (Some(EPOCH + f.stamp.mono_us), BAND.centre_khz, BAND.width_khz, 1, SURE_TO_CDB));
    }
    assert_eq!(quiet.last_reading, Some((1, 7 * SECOND)));

    // A link hopping in the band, a quarter of the time on air, 20 dB up: the floor the
    // extractor learns does not move with it by more than a twentieth of a dB.
    let busy = run(Scene { link: true, ..scene(0) });
    let (low, high) = span(&busy.floors);
    assert!((-10_400..=-10_395).contains(&low) && (-10_400..=-10_395).contains(&high), "{low} {high}");
    assert!(busy.changes.is_empty());
    assert_eq!(busy.bursts_by_second.iter().sum::<u32>(), 1_626);
    assert_eq!(busy.floors.len(), 70);
}

#[test]
fn a_step_in_the_level_is_said_when_it_is_outside_the_range_and_as_long_after_as_the_floor_takes_to_follow() {
    // The level across the band steps at 2 s and steps back at 4 s. Columns: the step in
    // dB; the highest or lowest floor reported; whether reception was said to be
    // degraded, from when and at which reading; then the same for restored.
    let rows: Vec<(i16, i16, Said)> = [30, 60, 70, 100, 200, 400, -60, -70, -150]
        .into_iter()
        .map(|step| {
            let seen = run(scene(step));
            let (low, high) = span(&seen.floors);
            assert!(!seen.standing && seen.floors.len() == 70);
            (step / 10, if step > 0 { high } else { low }, said(&seen))
        })
        .collect();
    assert_eq!(
        rows,
        [
            // inside the range: 3 dB up is nothing
            (3, -10_100, vec![]),
            // 6 dB up is 1 dB outside, and the figure is sure to 1.5 dB: could be either
            (6, -9_800, vec![]),
            (7, -9_700, vec![(true, 2_000, 2_300), (false, 4_000, 4_500)]),
            (10, -9_400, vec![(true, 2_000, 2_300), (false, 4_000, 4_500)]),
            // above the extractor's threshold the band is one long transmission to it,
            // and its floor climbs at 0.1 dB every 32 frames: the first reading after
            // the step is not yet outside, and the fact is said 100 ms later for it
            (20, -8_400, vec![(true, 2_100, 2_400), (false, 4_000, 4_500)]),
            (40, -6_400, vec![(true, 2_100, 2_400), (false, 4_000, 4_500)]),
            (-6, -11_000, vec![]),
            (-7, -11_100, vec![(true, 2_000, 2_300), (false, 4_000, 4_500)]),
            (-15, -11_900, vec![(true, 2_000, 2_300), (false, 4_000, 4_500)]),
        ]
    );

    // which way, and for how long
    let up = run(scene(100));
    let [Change::Degraded(d), Change::Restored(r)] = up.changes[..] else { panic!() };
    assert_eq!((d.side, d.floor_cdb, d.range, d.boot), (Side::Above, -9_400, BAND, 1));
    assert_eq!((d.since.wall_us, d.since.uncertainty_us), (Some(EPOCH + 2 * SECOND), 2_000 + 50), "the moment and its bound are the unit's");
    assert_eq!((r.lasted_us, r.floor_cdb), (Some(2 * SECOND), -10_400));
    let down = run(scene(-150));
    assert!(matches!(down.changes[..], [Change::Degraded(Degraded { side: Side::Below, .. }), Change::Restored(_)]));
}

#[test]
fn while_the_floor_is_up_the_detectors_see_less_and_the_fact_says_when() {
    // The link's packets are 20 dB above the quiet level; the extractor wants 12 dB over
    // the floor. With the level 10 dB up the packets are 10 dB over it, and are not seen.
    let seen = run(Scene { link: true, ..scene(100) });
    assert_eq!(seen.bursts_by_second, [231, 233, 0, 0, 232, 233, 232]);
    assert_eq!(seen.firings_by_second, [3, 2, 0, 0, 3, 2, 3]);
    // Two seconds with no burst and no firing, and nothing in the detections says why.
    // The floor does: reception in the band was degraded from 2.0 s, and inside its
    // range again from 4.0 s.
    assert_eq!(said(&seen), [(true, 2_000, 2_300), (false, 4_000, 4_500)]);

    // 7 dB up the packets are 13 dB over the floor and all are still seen: the fact is
    // about the floor and its range, not about what was missed
    let seen = run(Scene { link: true, ..scene(70) });
    assert_eq!(seen.bursts_by_second, [231, 233, 232, 233, 232, 233, 232]);
    assert_eq!(said(&seen), [(true, 2_000, 2_300), (false, 4_000, 4_500)]);
}

#[test]
fn readings_wait_behind_bursts_and_a_unit_that_is_behind_gives_them_up_with_the_rest() {
    // A floor reading is an observation like a burst: it waits in the same buffer, is
    // sent in the same order and is given up the same way. The link sends 250 bursts a
    // second and the floor is read 10 times a second, 70 times in all. Columns: records
    // a second; bursts in a record at most; observations the unit gave up; readings that
    // reached the node; what was said.
    let rows: Vec<(u16, u8, u64, usize, Said)> = [(400, 1), (260, 1), (200, 1), (100, 1), (50, 1), (20, 1), (50, 16), (20, 16), (10, 16)]
        .into_iter()
        .map(|(rate_per_s, bursts_per_record)| {
            let seen = run(Scene { link: true, rate_per_s, bursts_per_record, ..scene(70) });
            (rate_per_s, bursts_per_record, seen.unit_dropped, seen.floors.len(), said(&seen))
        })
        .collect();
    assert_eq!(
        rows,
        [
            (400, 1, 0, 70, vec![(true, 2_000, 2_300), (false, 4_000, 4_500)]),
            (260, 1, 0, 70, vec![(true, 2_000, 2_300), (false, 4_000, 4_500)]),
            // a little behind: 12 readings gone, and the fact is said all the same,
            // restored 100 ms late for one that was missing
            (200, 1, 178, 58, vec![(true, 2_000, 2_300), (false, 4_100, 4_600)]),
            // behind: half the readings or fewer reach the node, never four in a row
            // with at most one missing between them, and nothing is said
            (100, 1, 778, 32, vec![]),
            (50, 1, 1_078, 31, vec![]),
            (20, 1, 1_258, 1, vec![]),
            // with lists the unit keeps up at 50 records a second (one reading was
            // still waiting when the scene ended), and at 20 it gives up bursts and
            // nine readings and the fact is still said
            (50, 16, 0, 69, vec![(true, 2_000, 2_300), (false, 4_000, 4_500)]),
            (20, 16, 527, 61, vec![(true, 2_000, 2_300), (false, 4_000, 4_500)]),
            (10, 16, 619, 1, vec![]),
        ]
    );
    // How many readings get through at one rate depends on how the times of the packets,
    // the readings and the records fall against each other, which in a model is exact
    // and on air is not. What the table is for is its direction: a unit that is behind
    // gives up readings of the floor with everything else, and then the node cannot say
    // that reception is degraded, in the one case where it would matter most to know.
}

#[test]
fn records_lost_on_the_link_delay_the_fact_or_keep_it_from_being_said() {
    // Columns: one record in this many is lost; readings that reached the node of 70; what was said.
    let rows: Vec<(u64, usize, Said)> = [20, 10, 5, 3, 2]
        .into_iter()
        .map(|n| {
            let seen = run(Scene { lose_one_in: Some(n), ..scene(100) });
            (n, seen.floors.len(), said(&seen))
        })
        .collect();
    assert_eq!(
        rows,
        [
            (20, 66, vec![(true, 2_000, 2_300), (false, 4_000, 4_500)]),
            (10, 64, vec![(true, 2_000, 2_300), (false, 4_000, 4_500)]),
            // the readings from 2.1 s and 2.2 s were both lost: the stretch starts at 2.3 s
            (5, 61, vec![(true, 2_300, 2_600), (false, 4_000, 4_500)]),
            (3, 43, vec![(true, 2_000, 2_300), (false, 4_500, 5_000)]),
            // every second record lost, and it is still said: half a second late, and
            // restored 600 ms late
            (2, 26, vec![(true, 2_500, 2_800), (false, 4_600, 5_100)]),
        ]
    );
    // Late is the direction of every error here: a lost reading can only shorten a
    // stretch, so the fact is never said early and never said of a floor that was inside.
}

#[test]
fn a_unit_that_restarts_while_the_floor_is_up_does_not_have_it_said_twice() {
    // up from 2 s; the unit restarts at 3 s and learns its floor again, at the raised level
    let seen = run(Scene { restart_at_us: Some(3 * SECOND), ..scene(100) });
    assert_eq!(said(&seen), [(true, 2_000, 2_300), (false, 1_000, 1_500)]);
    let [Change::Degraded(d), Change::Restored(r)] = seen.changes[..] else { panic!() };
    // said in the first boot, restored in the second: no length, since the clocks differ
    assert_eq!((d.boot, r.boot, r.lasted_us), (1, 2, None));
    // in common time the two moments are two seconds apart all the same
    assert_eq!(r.since.wall_us.unwrap() - d.since.wall_us.unwrap(), 2 * SECOND);
    // the first reading of the new boot was the raised level, absolute as it is
    let first_of_second_boot = seen.floors.iter().find(|f| f.boot == 2).unwrap();
    assert_eq!((first_of_second_boot.floor_cdb, first_of_second_boot.stamp.mono_us), (-9_400, 0));
}
