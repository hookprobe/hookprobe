// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The sixteen 802.15.4 channels from one end to the other, on one machine:
//!
//! ```text
//! made-up energy readings → channel-occupancy (a window a second) → sensor-unit → a link
//!   → sensor-ingest → sensor-detect ─ a band aggregate → channel_occupancy::change::Follow
//!                                   └ a noise floor    → reception::Watch
//! ```
//!
//! The readings are a model: a radio that goes round the sixteen channels, listens to
//! each for 10 ms and takes a hundred samples, all at one level but for a channel that is
//! made busy. No radio gave them, and the form of a reading is a proposal. The level a
//! sample counts from, the range a floor belongs in and every time are made up. So this
//! shows that the parts fit, how long each fact takes to be said, and what the two say of
//! a level that rises. It shows nothing about a radio.

use channel_occupancy::change::{Change, Follow, Kind, Share, Times};
use channel_occupancy::{centre_khz, channel_of, Meter, Reading, Setup, FIRST, LAST};
use sensor_detect::occupancy::{Change as BandChange, Followed, Watch as BandWatch};
use sensor_detect::reception::{Change as Reception, Config as WatchTimes, Range, Watch};
use sensor_detect::{Config, Event, Path, Unit as PowerUnit};
use sensor_ingest::{Ingest, Limits, Reason, TimeSource, UnitTime, Verdict, MAX_RECORD};
use sensor_unit::{Firmware, Poll, Unit};

const KEY: u32 = 0x0015_4A01;
const MEASUREMENT: [u8; 32] = [0x5A; 32];
const FIRMWARE: Firmware = Firmware { version: 0x0001_0000, version_counter: 1, measurement: MEASUREMENT };
const MS: u64 = 1_000;
const SECOND: u64 = 1_000_000;
const EPOCH: u64 = 1_800_000_000_000_000;
/// The radio listens to a channel for 10 ms and takes a hundred samples.
const DWELL_US: u32 = 10_000;
const SAMPLES: u16 = 100;
/// With nothing on air the samples of a channel lie within 1 dB of -95 dBm.
const QUIET_CDB: i16 = -9_500;
/// A sample counts from -85 dBm, and a busy channel's loud samples are at -60 dBm.
const LEVEL_CDB: i16 = -8_500;
const LOUD_CDB: i16 = -6_000;
/// The radio's level is said to be good to 1 dB.
const SURE_TO_CDB: u16 = 100;
const SETUP: Setup = Setup { window_us: SECOND as u32, max_dwell_us: 20_000, level_cdb: LEVEL_CDB, min_covered_pm: 10, min_samples: 100, width_khz: 2_000, unit: PowerUnit::CentiDbm, uncertainty_cdb: SURE_TO_CDB };
/// Occupied from a quarter of the samples and quiet up to a twentieth; occupied for
/// longer than 3 s, quiet for longer than 5 s; one window that did not arrive is passed over.
const TIMES: Times = Times { busy_pm: 250, quiet_pm: 50, hold_us: 3 * SECOND, clear_us: 5 * SECOND, max_gap_us: 1_500 * MS };
/// A channel's lowest level belongs within 5 dB of the quiet one's; outside for longer
/// than 3 s, inside for longer than 5 s.
const WATCH: WatchTimes = WatchTimes { hold_us: 3 * SECOND, clear_us: 5 * SECOND, max_gap_us: 1_500 * MS, min_covered_pm: 10 };

fn range(channel: u8) -> Range {
    Range { centre_khz: centre_khz(channel).unwrap(), width_khz: 2_000, gain: 0, unit: PowerUnit::CentiDbm, low_cdb: QUIET_CDB - 600, high_cdb: QUIET_CDB + 400 }
}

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
    /// This channel has four samples in ten at the loud level from `from` to `until`.
    busy: Option<u8>,
    /// Every channel's level is this far above quiet from `from` to `until`, hundredths of a dB.
    raised_cdb: i16,
    from: u64,
    until: u64,
    lose_one_in: Option<u64>,
    /// The radio's side starts again at this time: a new boot, and its clock begins again.
    restart_at: Option<u64>,
}

fn scene() -> Scene {
    Scene { seconds: 40, busy: None, raised_cdb: 0, from: 10 * SECOND, until: 25 * SECOND, lose_one_in: None, restart_at: None }
}

#[derive(Default)]
struct Seen {
    /// What the follower said, as (occupied?, channel, boot, since s, at s, how long after s).
    changes: Vec<(bool, u8, u32, u64, u64, Option<u64>)>,
    /// What the watch said, as (degraded?, channel, since s, at s).
    reception: Vec<(bool, u8, u64, u64)>,
    shares: u32,
    floors: u32,
    /// Floor readings that came from the time the scene's levels were changed in.
    floors_meanwhile: u32,
    lost_on_link: u32,
    shown: Vec<Option<Kind>>,
    follow: channel_occupancy::change::Stats,
    watch: sensor_detect::reception::Stats,
}

fn run(s: Scene) -> Seen {
    let unit_cfg = sensor_unit::Config { key_ref: KEY, max_record: 320, rate_per_s: 100, burst: 40, heartbeat_period_us: SECOND, health_period_us: 10 * SECOND, bursts_per_record: 1 };
    let limits = Limits { max_record: 320, rate_per_s: 100, burst: 80, heartbeat_limit_us: 3 * SECOND, max_time_uncertainty_us: 50_000 };
    let mut node = Ingest::<1>::new(limits).unwrap();
    assert!(node.enroll(0, KEY, Some(MEASUREMENT), 0));
    let mut path = Path::<64>::new(Config::new(KEY, 1_000, 100)).unwrap();
    let ranges: Vec<Range> = (FIRST..=LAST).map(range).collect();
    let mut watch = Watch::<16>::new(WATCH, &ranges).unwrap();
    let mut follow = Follow::new(TIMES).unwrap();
    // the watch for any band, given the sixteen channels as bands: it has to say the same
    let bands: Vec<Followed> = (FIRST..=LAST).map(|c| Followed { centre_khz: centre_khz(c).unwrap(), width_khz: 2_000 }).collect();
    let mut by_band = BandWatch::<16>::new(TIMES, &bands).unwrap();
    let mut said_by_band = Vec::new();

    let (mut boot, mut started) = (1u32, 0u64);
    let mut starts = vec![(boot, started)];
    let mut meter = Meter::new(SETUP).unwrap();
    let mut unit = Unit::<64>::new(unit_cfg, FIRMWARE, boot, Reason::PowerOn, 0).unwrap();
    unit.link_up();
    let at = |started: u64, mono_us: u64| UnitTime { mono_us, wall_us: Some(EPOCH + started + mono_us), uncertainty_us: Some(2_000), source: TimeSource::Sntp };
    let mut link = Rng(0x15_4154);
    let mut seen = Seen::default();

    let mut take = |e: Event, seen: &mut Seen, starts: &[(u32, u64)]| match e {
        Event::Band(b) => {
            let channel = channel_of(b.centre_khz).expect("an aggregate of no channel");
            let share = Share { channel, boot: b.boot, start_us: b.stamp.mono_us, span_us: b.window_us, occupancy_pm: b.occupancy_pm };
            seen.shares += 1;
            if let Some(change) = follow.share(&share).expect("a share of the unit's refused") {
                let c = change.became();
                seen.changes.push((matches!(change, Change::Occupied(_)), c.channel, c.boot, c.since_us / SECOND, c.at_us / SECOND, c.after_us.map(|a| a / SECOND)));
            }
            by_band.on_band(&b, |change| {
                let c = change.became();
                let channel = channel_of(c.band.centre_khz).unwrap();
                said_by_band.push((matches!(change, BandChange::Occupied(_)), channel, c.boot, c.since_us / SECOND, c.at.mono_us / SECOND, c.after_us.map(|a| a / SECOND)));
            });
        }
        Event::Floor(f) => {
            seen.floors += 1;
            let scene_us = starts.iter().find(|b| b.0 == f.boot).unwrap().1 + f.stamp.mono_us;
            seen.floors_meanwhile += (s.from..s.until).contains(&scene_us) as u32;
            let channel = channel_of(f.centre_khz).expect("a floor of no channel");
            watch.on_floor(&f, |c| {
                seen.reception.push(match c {
                    Reception::Degraded(d) => (true, channel, d.since.mono_us / SECOND, d.at.mono_us / SECOND),
                    Reception::Restored(r) => (false, channel, r.since.mono_us / SECOND, r.at.mono_us / SECOND),
                })
            });
        }
        _ => {}
    };

    // one dwell after another, round the sixteen channels
    for d in 0..s.seconds * SECOND / DWELL_US as u64 {
        let now = d * DWELL_US as u64;
        if s.restart_at == Some(now) {
            (boot, started) = (boot + 1, now);
            starts.push((boot, started));
            meter = Meter::new(SETUP).unwrap();
            unit = Unit::<64>::new(unit_cfg, FIRMWARE, boot, Reason::Watchdog, 0).unwrap();
            unit.link_up();
        }
        let mono = now - started;
        let channel = FIRST + (d % 16) as u8;
        let changed = (s.from..s.until).contains(&now);
        let level = QUIET_CDB + if changed { s.raised_cdb } else { 0 };
        let reading = if changed && s.busy == Some(channel) {
            let above = SAMPLES * 4 / 10;
            let mean = (LOUD_CDB as i32 * above as i32 + level as i32 * (SAMPLES - above) as i32) / SAMPLES as i32;
            Reading { channel, start_us: mono, dwell_us: DWELL_US, samples: SAMPLES, above, lowest_cdb: level - 100, mean_cdb: mean as i16, highest_cdb: LOUD_CDB }
        } else {
            // all at one level: above the counting level, every sample counts
            let above = if level - 100 >= LEVEL_CDB { SAMPLES } else { 0 };
            assert!(above == SAMPLES || level + 100 < LEVEL_CDB, "a scene whose level lies across the counting level");
            Reading { channel, start_us: mono, dwell_us: DWELL_US, samples: SAMPLES, above, lowest_cdb: level - 100, mean_cdb: level, highest_cdb: level + 100 }
        };
        if let Some(window) = meter.reading(&reading).expect("a reading of the model's refused") {
            for channel in FIRST..=LAST {
                for observation in [window.aggregate(channel), window.floor(channel)].into_iter().flatten() {
                    let _ = unit.observe(at(started, window.start_us), &observation);
                }
            }
        }
        // the unit is asked for records after every dwell
        let mut buf = [0u8; MAX_RECORD];
        while let Poll::Record { len, .. } = unit.poll(at(started, mono + DWELL_US as u64), &mut buf) {
            if s.lose_one_in.is_some_and(|n| link.below(n) == 0) {
                seen.lost_on_link += 1;
                continue;
            }
            let Verdict::Accepted(a) = node.on_record(0, &buf[..len], now) else { panic!("a record of the unit's refused") };
            path.on_accepted(&a, |e| take(e, &mut seen, &starts));
        }
    }
    path.finish(|e| take(e, &mut seen, &starts));
    assert_eq!((path.stats().aggregates, path.stats().floors), (seen.shares as u64, seen.floors as u64));
    assert_eq!(said_by_band, seen.changes, "the watch for any band and the follower of the channels do not say the same");
    assert_eq!((by_band.stats().used, by_band.stats().not_followed), (seen.shares as u64, 0));
    seen.shown = follow.status().map(|status| status.shown.map(|(kind, ..)| kind)).collect();
    (seen.follow, seen.watch) = (follow.stats(), watch.stats());
    seen
}

#[test]
fn sixteen_quiet_channels_say_nothing() {
    let quiet = run(scene());
    // thirty-nine whole windows reached the node, each with a share and a floor a channel
    assert_eq!((quiet.shares, quiet.floors), (39 * 16, 39 * 16));
    assert!(quiet.changes.is_empty() && quiet.reception.is_empty());
    // every channel was shown quiet, which is not a change
    assert_eq!((quiet.follow.first_quiet, quiet.follow.first_occupied), (16, 0));
    assert!(quiet.shown.iter().all(|shown| *shown == Some(Kind::Quiet)));
    assert_eq!((quiet.watch.readings, quiet.watch.unsure, quiet.watch.thin), (39 * 16, 0, 0));
}

#[test]
fn a_channel_that_becomes_busy_is_said_once_and_no_other_channel_is() {
    let busy = run(Scene { busy: Some(15), ..scene() });
    // occupied from the window that began at 10 s, said with the window of 13 s; quiet
    // from 25 s, said with the window of 30 s, fifteen seconds after
    assert_eq!(busy.changes, [(true, 15, 1, 10, 13, Some(10)), (false, 15, 1, 25, 30, Some(15))]);
    // its lowest level stayed where it was: the reception watch has nothing to say
    assert!(busy.reception.is_empty());
    assert_eq!(busy.floors, 39 * 16);
}

#[test]
fn a_level_that_rises_under_the_counting_level_is_reception_and_not_occupancy() {
    // 8 dB up on every channel: still under the level a sample counts from
    let raised = run(Scene { raised_cdb: 800, ..scene() });
    assert!(raised.changes.is_empty());
    assert_eq!(raised.follow.first_quiet, 16);
    // each channel's floor is outside its range from 10 s, said at 13 s; inside again from 25 s
    assert_eq!(raised.reception.len(), 32);
    for channel in FIRST..=LAST {
        let of: Vec<_> = raised.reception.iter().filter(|r| r.1 == channel).map(|r| (r.0, r.2, r.3)).collect();
        assert_eq!(of, [(true, 10, 13), (false, 25, 30)], "channel {channel}");
    }
}

#[test]
fn a_level_that_rises_over_the_counting_level_shows_as_every_channel_occupied() {
    // 15 dB up: every sample of every channel is at the level or above it
    let raised = run(Scene { raised_cdb: 1_500, ..scene() });
    // the follower says all sixteen became occupied at once, and quiet again
    assert_eq!(raised.changes.len(), 32);
    for channel in FIRST..=LAST {
        let of: Vec<_> = raised.changes.iter().filter(|c| c.1 == channel).map(|c| (c.0, c.3, c.4)).collect();
        assert_eq!(of, [(true, 10, 13), (false, 25, 30)], "channel {channel}");
    }
    // and the reception watch says nothing: a channel where every sample is at the level
    // has no floor, so no reading reached it in that time
    assert_eq!(raised.floors_meanwhile, 0);
    assert!(raised.reception.is_empty());
    assert_eq!(raised.floors, (39 - 15) * 16);
}

#[test]
fn records_lost_on_the_link_delay_what_is_said_and_do_not_invent_it() {
    // one record in six does not arrive
    let lossy = run(Scene { busy: Some(15), lose_one_in: Some(6), ..scene() });
    assert!(lossy.lost_on_link > 150);
    // nothing is said of any other channel, and of channel 15 the same two things in the
    // same order, each no earlier than without the loss
    assert!(lossy.changes.iter().all(|c| c.1 == 15));
    let said: Vec<_> = lossy.changes.iter().map(|c| c.0).collect();
    assert_eq!(said, [true, false]);
    let (occupied, quiet) = (lossy.changes[0], lossy.changes[1]);
    assert!(occupied.3 >= 10 && occupied.4 >= 13 && occupied.4 < 25, "{occupied:?}");
    assert!(quiet.3 >= 25 && quiet.4 >= 30, "{quiet:?}");
    assert!(lossy.reception.is_empty());
}

#[test]
fn what_was_shown_stands_through_a_restart_of_the_radios_side() {
    // busy from 10 s to 25 s; the radio's side starts again at 20 s
    let restarted = run(Scene { busy: Some(15), restart_at: Some(20 * SECOND), ..scene() });
    // occupied is said in the first boot. In the second the channel is busy for five more
    // seconds and nothing is said of that; quiet is said on the new clock, from 5 s there,
    // and how long after is not known across two clocks
    assert_eq!(restarted.changes, [(true, 15, 1, 10, 13, Some(10)), (false, 15, 2, 5, 10, None)]);
    assert!(restarted.reception.is_empty());
}
