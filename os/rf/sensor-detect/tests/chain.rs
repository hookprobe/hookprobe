// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The whole chain on one machine:
//!
//! ```text
//! synthetic spectra → burst-extract → sensor-unit → a link → sensor-ingest → sensor-detect
//!                  └→ spectrum-ingest, which reads the spectra itself: the reference
//! ```
//!
//! Every part is this workspace's code and the spectra are a model with no noise: a flat
//! floor and rectangular packets from a stand-in transmitter. So this shows that the
//! parts fit each other, and what the link between a unit and its node costs the
//! detectors. It shows nothing about a receiver, a unit or a real link: there is none.
//! The limits and the clock figures are made up.

use burst_extract::{Extracted, Extractor};
use elrs_detector::{sim, DOMAINS};
use evidence_time as et;
use sensor_detect::{Config, Event, Fired, Path, Stamp, WindowSummary};
use sensor_ingest::{Detail, Ingest, Limits, Observation, Reason, TimeSource, UnitTime, Verdict, MAX_RECORD};
use sensor_unit::{Firmware, Poll, Unit};
use spectrum_ingest as direct;

const KEY: u32 = 0x005E_0A01;
const MEASUREMENT: [u8; 32] = [0x3C; 32];
const FIRMWARE: Firmware = Firmware { version: 0x0001_0000, version_counter: 3, measurement: MEASUREMENT };
const SECOND: u64 = 1_000_000;
const FLOOR: i16 = 300;
/// A packet is 20 dB above the floor.
const UP: i16 = 200;
/// Common time when the unit's clock reads zero.
const EPOCH: u64 = 1_800_000_000_000_000;
/// The oscillator figure the unit's image states, and the node's path is told.
const DRIFT_PPM: u32 = 100;
/// How sure the node's time is when it reaches the unit.
const FIX_BOUND: u64 = 2_000;

#[derive(Clone, Copy)]
struct Geometry {
    first_bin_hz: u64,
    bin_hz: u32,
    frame_us: u32,
}
/// 64 bins of 100 kHz from 868 MHz, a frame every 50 µs.
const SUB_GHZ: Geometry = Geometry { first_bin_hz: 868_000_000, bin_hz: 100_000, frame_us: 50 };
/// 400 bins of 200 kHz over the 2.4 GHz band, a frame every 64 µs.
const ISM_2G4: Geometry = Geometry { first_bin_hz: 2_399_950_000, bin_hz: 200_000, frame_us: 64 };

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

/// A stand-in transmitter: packet `n` goes out at `t0 + n * interval` for `on_us`, on
/// `freqs[n]` and `half_width_hz` either side.
struct Tx {
    t0: u64,
    interval_us: u64,
    on_us: u64,
    half_width_hz: u64,
    freqs: Vec<u64>,
}

impl Tx {
    fn on_air(&self, t: u64) -> Option<u64> {
        let since = t.checked_sub(self.t0)?;
        let n = (since / self.interval_us) as usize;
        (since % self.interval_us < self.on_us && n < self.freqs.len()).then(|| self.freqs[n])
    }
}

/// A hopper on no known plan: a 1 ms packet every 4 ms on one of twelve channels 500 kHz
/// apart, the first at 868.25 MHz.
fn hopper(seed: u64, seconds: u64) -> Tx {
    let mut rng = Rng(seed);
    let freqs = (0..seconds * 250).map(|_| 868_250_000 + rng.below(12) * 500_000).collect();
    Tx { t0: 8_000, interval_us: 4_000, on_us: 1_000, half_width_hz: 100_000, freqs }
}

/// A link on the ExpressLRS 2.4 GHz channel plan at its 250 Hz timing: a 1.5 ms packet
/// every 4 ms, a new channel every fourth packet. The order of channels is arbitrary.
fn elrs_like(seed: u32, seconds: u64) -> Tx {
    let dom = DOMAINS.iter().find(|d| d.name == "ISM2G4").unwrap();
    let hops: Vec<u64> = (0..seconds * 250 / 4 + 1).map(|h| dom.channel_hz(sim::hop_channel(seed, h, dom.channels))).collect();
    let freqs = (0..seconds * 250).map(|n| hops[(n / 4) as usize]).collect();
    Tx { t0: 8_064, interval_us: 4_000, on_us: 1_500, half_width_hz: 406_000, freqs }
}

/// The unit's clock: an oscillator off by a fixed amount, set from its node's time now
/// and then. The node's time is itself off by `node_off_us`, inside the bound it states.
struct UnitClock {
    clock: et::Clock,
    fast_ppm: i64,
    node_off_us: i64,
    fix_every_us: u64,
    next_fix_us: u64,
}

#[derive(Clone, Copy)]
struct ClockOpts {
    fast_ppm: i64,
    node_off_us: i64,
    first_fix_us: u64,
    fix_every_us: u64,
}
/// An exact oscillator, set at once and every second, from a node that is exactly right.
const EXACT: ClockOpts = ClockOpts { fast_ppm: 0, node_off_us: 0, first_fix_us: 0, fix_every_us: SECOND };

impl UnitClock {
    fn new(o: ClockOpts) -> Self {
        let cfg = et::Config { drift_ppm: DRIFT_PPM, max_resync_step_us: et::UNBOUNDED, limit_us: 50_000 };
        UnitClock {
            clock: et::Clock::new(cfg).unwrap(),
            fast_ppm: o.fast_ppm,
            node_off_us: o.node_off_us,
            fix_every_us: o.fix_every_us,
            next_fix_us: o.first_fix_us,
        }
    }

    /// Common time when the unit's clock, started at `started_us` of common time, reads
    /// `mono_us`: a fast oscillator has counted more than has passed.
    fn truth(fast_ppm: i64, started_us: u64, mono_us: u64) -> u64 {
        started_us + (mono_us as i128 * 1_000_000 / (1_000_000 + fast_ppm as i128)) as u64
    }

    fn advance(&mut self, started_us: u64, mono_us: u64) {
        if mono_us >= self.next_fix_us {
            let wall_us = (Self::truth(self.fast_ppm, started_us, mono_us) as i64 + self.node_off_us) as u64;
            let reading = et::Reading { wall_us, uncertainty_us: FIX_BOUND, source: et::Source::Sntp, authenticated: true };
            let _ = self.clock.offer(mono_us, reading); // "not better" is an answer too
            self.next_fix_us = mono_us + self.fix_every_us;
        }
    }

    fn at(&self, mono_us: u64) -> UnitTime {
        let s = self.clock.stamp(mono_us, 0);
        match (s.wall_us, s.source) {
            (Some(wall_us), et::Source::Sntp) => {
                UnitTime { mono_us, wall_us: Some(wall_us), uncertainty_us: u32::try_from(s.uncertainty_us).ok(), source: TimeSource::Sntp }
            }
            _ => UnitTime { mono_us, wall_us: None, uncertainty_us: None, source: TimeSource::None },
        }
    }
}

#[derive(Clone, Copy)]
struct Opts {
    geometry: Geometry,
    frames: u64,
    /// The unit's allowed rate; the node allows the same and a little more at once.
    rate_per_s: u16,
    burst: u16,
    /// The most bursts the unit puts in one record.
    bursts_per_record: u8,
    lose_one_in: Option<u64>,
    /// The link is down between these times of the unit's clock.
    down: Option<(u64, u64)>,
    /// The unit restarts at this frame: a new boot, and its clock starts again.
    restart_at_frame: Option<u64>,
    /// The unit also receives a Remote ID message pack this often, and sends it on.
    broadcast_every_us: Option<u64>,
    clock: ClockOpts,
}

fn opts(geometry: Geometry, seconds: u64) -> Opts {
    Opts {
        geometry,
        frames: seconds * SECOND / geometry.frame_us as u64,
        rate_per_s: 400,
        burst: 100,
        bursts_per_record: 1,
        lose_one_in: None,
        down: None,
        restart_at_frame: None,
        broadcast_every_us: None,
        clock: EXACT,
    }
}

/// A Message Pack with made-up contents: Basic ID, Location, Operator ID.
fn remote_id_pack() -> Vec<u8> {
    let header = |t: u8| (t << 4) | 2;
    let mut basic = [0u8; 25];
    (basic[0], basic[1]) = (header(0), (1 << 4) | 2);
    basic[2..10].copy_from_slice(b"HP-CHAIN");
    let mut loc = [0u8; 25];
    loc[0] = header(1);
    loc[5..9].copy_from_slice(&471_234_567i32.to_le_bytes());
    loc[9..13].copy_from_slice(&287_654_321i32.to_le_bytes());
    let mut op = [0u8; 25];
    op[0] = header(5);
    op[2..10].copy_from_slice(b"OPERATOR");
    let mut pack = vec![header(0xF), 25, 3];
    for m in [basic, loc, op] {
        pack.extend_from_slice(&m);
    }
    pack
}

struct Outcome {
    ours: Vec<Event>,
    reference: Vec<direct::Detection>,
    unit: sensor_unit::Stats,
    path: sensor_detect::Stats,
    refused: u64,
    lost_on_link: u64,
    /// Of those, the ones lost before the first record that arrived and after the last.
    lost_at_the_start: u64,
    lost_at_the_end: u64,
    delivered: u64,
    /// The largest error of a stated time as a share of its bound, per mille, and how
    /// many stated times had a bound.
    worst_pm: u64,
    bounded: u64,
    unbounded: u64,
}

fn observation_of(e: &Extracted) -> Observation<'static> {
    Observation {
        gain: 1,
        uncertainty_cdb: 150,
        centre_khz: ((e.freq_hz + 500) / 1_000) as u32,
        width_khz: (e.bandwidth_hz / 1_000).max(1),
        window_us: e.duration_us.max(1),
        value_cdb: (FLOOR + e.peak_db10) * 10,
        unit: sensor_ingest::Unit::CentiDbfs,
        detail: Detail::Burst { offset_us: 0, duration_us: e.duration_us },
    }
}

/// Run `o.frames` frames of `txs` through both ways, over spectra of `B` bins.
fn run<const B: usize>(txs: &[Tx], o: Opts) -> Outcome {
    let g = o.geometry;
    let spectrum = burst_extract::Config::new(g.first_bin_hz, g.bin_hz, g.frame_us);
    let mut reference = direct::Ingest::<B, 256>::new(direct::Config { steady: None, ..direct::Config::new(spectrum, KEY, 0) }).unwrap();

    let unit_cfg = sensor_unit::Config {
        key_ref: KEY,
        max_record: 320,
        rate_per_s: o.rate_per_s,
        burst: o.burst,
        heartbeat_period_us: SECOND,
        health_period_us: 10 * SECOND,
        bursts_per_record: o.bursts_per_record,
    };
    let limits = Limits { max_record: 320, rate_per_s: o.rate_per_s, burst: o.burst + 20, heartbeat_limit_us: 3 * SECOND, max_time_uncertainty_us: 50_000 };
    let mut node = Ingest::<1>::new(limits).unwrap();
    assert!(node.enroll(0, KEY, Some(MEASUREMENT), 0));
    let mut path = Path::<256>::new(Config::new(KEY, g.frame_us, DRIFT_PPM)).unwrap();

    let mut boot = 1u32;
    let mut started_us = EPOCH; // common time when this boot's clock read zero
    let mut epoch_frame = 0u64;
    let mut extractor = Extractor::<B>::new(spectrum).unwrap();
    let mut unit = Unit::<64>::new(unit_cfg, FIRMWARE, boot, Reason::PowerOn, 0).unwrap();
    unit.link_up();
    let mut clock = UnitClock::new(o.clock);

    let mut out = Outcome {
        ours: Vec::new(),
        reference: Vec::new(),
        unit: sensor_unit::Stats::default(),
        path: sensor_detect::Stats::default(),
        refused: 0,
        lost_on_link: 0,
        lost_at_the_start: 0,
        lost_at_the_end: 0,
        delivered: 0,
        worst_pm: 0,
        bounded: 0,
        unbounded: 0,
    };
    let mut link_rng = Rng(0x11CE);
    let mut truths: Vec<(u32, u64)> = vec![(boot, started_us)];
    let mut bins = [FLOOR; B];
    let poll_every = (1_000 / g.frame_us as u64).max(1);
    // two seconds more than the capture, with nothing on air, so that everything held leaves
    let total = o.frames + 2 * SECOND / g.frame_us as u64;

    for f in 0..total {
        if o.restart_at_frame == Some(f) {
            let now_common = UnitClock::truth(o.clock.fast_ppm, started_us, (f - epoch_frame) * g.frame_us as u64);
            (boot, started_us, epoch_frame) = (boot + 1, now_common, f);
            truths.push((boot, started_us));
            extractor = Extractor::<B>::new(spectrum).unwrap();
            unit = Unit::<64>::new(unit_cfg, FIRMWARE, boot, Reason::Watchdog, 0).unwrap();
            unit.link_up();
            clock = UnitClock::new(ClockOpts { first_fix_us: SECOND, ..o.clock });
        }
        let mono = (f - epoch_frame) * g.frame_us as u64;
        clock.advance(started_us, mono);

        // what is on air in this frame, as the unit's receiver sees it
        bins.fill(FLOOR);
        if f < o.frames {
            for tx in txs {
                if let Some(fc) = tx.on_air(f * g.frame_us as u64) {
                    for (i, b) in bins.iter_mut().enumerate() {
                        let centre = g.first_bin_hz + i as u64 * g.bin_hz as u64;
                        if centre.abs_diff(fc) <= tx.half_width_hz {
                            *b = FLOOR + UP;
                        }
                    }
                }
            }
            if o.restart_at_frame.is_none() {
                reference
                    .push_frame(mono, &bins, |e| {
                        if let direct::Event::Detection(d) = e {
                            out.reference.push(d)
                        }
                    })
                    .unwrap();
            }
        }
        if f < o.frames && o.broadcast_every_us.is_some_and(|every| mono % every < g.frame_us as u64) {
            let pack = remote_id_pack();
            let heard = Observation {
                gain: 1,
                uncertainty_cdb: 150,
                centre_khz: 2_437_000,
                width_khz: 20_000,
                window_us: 1_000,
                value_cdb: -5_500,
                unit: sensor_ingest::Unit::CentiDbfs,
                detail: Detail::Message { protocol: sensor_ingest::PROTOCOL_REMOTE_ID, bytes: &pack },
            };
            let _ = unit.observe(clock.at(mono), &heard);
        }
        extractor
            .push(mono, &bins, |e| {
                let _ = unit.observe(clock.at(e.t_us), &observation_of(&e));
            })
            .unwrap();

        if let Some((from, until)) = o.down {
            if mono == from {
                unit.link_down();
            } else if mono == until {
                unit.link_up();
            }
        }
        if f % poll_every != 0 {
            continue;
        }
        let mut buf = [0u8; MAX_RECORD];
        while let Poll::Record { len, .. } = unit.poll(clock.at(mono), &mut buf) {
            if o.lose_one_in.is_some_and(|n| link_rng.below(n) == 0) {
                out.lost_on_link += 1;
                out.lost_at_the_end += 1;
                out.lost_at_the_start += (out.delivered == 0) as u64;
                continue;
            }
            (out.lost_at_the_end, out.delivered) = (0, out.delivered + 1);
            match node.on_record(0, &buf[..len], f * g.frame_us as u64) {
                Verdict::Accepted(a) => path.on_accepted(&a, |e| out.ours.push(e)),
                Verdict::Refused(_) => out.refused += 1,
            }
        }
        if o.restart_at_frame == Some(f + 1) {
            out.unit = unit.stats(); // of the boot that ends here
        }
    }
    reference.finish(|e| {
        if let direct::Event::Detection(d) = e {
            out.reference.push(d)
        }
    });
    path.finish(|e| out.ours.push(e));
    if o.restart_at_frame.is_none() {
        out.unit = unit.stats();
    }
    out.path = path.stats();

    // every time the node states, against the simulation's own
    let stamps = out.ours.iter().map(|e| match e {
        Event::Detection(f) => (f.boot, f.stamp),
        Event::Window(w) => (w.boot, w.stamp),
        Event::Broadcast(b) => (b.boot, b.stamp),
        Event::Band(b) => (b.boot, b.stamp),
        Event::Floor(f) => (f.boot, f.stamp),
        Event::Span(s) => (s.boot, s.stamp),
        Event::Steady(s) => (s.boot, s.stamp),
        Event::Periodic(p) => (p.boot, p.stamp),
        Event::Dropped(d) => (d.boot, d.stamp),
    });
    for (boot, s) in stamps {
        let started = truths.iter().find(|t| t.0 == boot).unwrap().1;
        let truth = UnitClock::truth(o.clock.fast_ppm, started, s.mono_us);
        match s.wall_us {
            Some(wall) => {
                let error = wall.abs_diff(truth);
                assert!(error <= s.uncertainty_us, "boot {boot}: stated {wall} within {}, was {truth}", s.uncertainty_us);
                out.worst_pm = out.worst_pm.max(error * 1_000 / s.uncertainty_us.max(1));
                out.bounded += 1;
            }
            None => {
                assert_eq!(s.uncertainty_us, et::UNBOUNDED);
                out.unbounded += 1;
            }
        }
    }
    out
}

fn fired(events: &[Event]) -> Vec<Fired> {
    events.iter().filter_map(|e| if let Event::Detection(f) = e { Some(*f) } else { None }).collect()
}

fn windows(events: &[Event]) -> Vec<WindowSummary> {
    events.iter().filter_map(|e| if let Event::Window(w) = e { Some(*w) } else { None }).collect()
}

/// Firings, and how many of them state the link's own packet interval of 4 ms.
fn firings(o: &Outcome) -> (usize, usize) {
    let all = fired(&o.ours);
    (all.len(), all.iter().filter(|f| f.detection.group.interval_us == 4_000).count())
}

/// The firings that say what the pipeline on the spectra says of the same window: the
/// same group and the same emitter.
fn same_as_reference(o: &Outcome) -> Vec<Fired> {
    let on_spectra = |f: &Fired| {
        let d = f.detection;
        o.reference.iter().any(|r| (r.window.start_us, r.group, r.evidence.emitter) == (d.window.start_us, d.group, d.evidence.emitter))
    };
    fired(&o.ours).into_iter().filter(on_spectra).collect()
}

/// Windows in which the rules fired more than once.
fn told_twice(o: &Outcome) -> usize {
    windows(&o.ours).iter().filter(|w| w.detections > 1).count()
}

/// Firings that are not the one made on the spectra and are not said, at once or by a
/// later report of the unit, to rest on a list with something missing.
fn differ_unmarked(o: &Outcome) -> usize {
    let (same, reports) = (same_as_reference(o), dropped(&o.ours));
    fired(&o.ours).iter().filter(|f| !same.contains(f) && !f.gaps.any() && !reports.iter().any(|d| d.covers(f.boot, &f.detection.window))).count()
}

fn dropped(events: &[Event]) -> Vec<sensor_detect::Dropped> {
    events.iter().filter_map(|e| if let Event::Dropped(d) = e { Some(*d) } else { None }).collect()
}

/// What is said about the firings that state another packet interval than the link's
/// 4 ms, and about those that state the link's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Marked {
    /// Firings with another interval.
    wrong: usize,
    /// Of those: said, when the window ended, to rest on a list with something missing.
    wrong_at_once: usize,
    /// Of those: said so then, or by a report of the unit that came later.
    wrong_in_the_end: usize,
    /// Firings with the link's interval.
    right: usize,
    /// Of those: said in the end to rest on a list with something missing.
    right_in_the_end: usize,
}

fn marked(o: &Outcome) -> Marked {
    let reports = dropped(&o.ours);
    let mut m = Marked { wrong: 0, wrong_at_once: 0, wrong_in_the_end: 0, right: 0, right_in_the_end: 0 };
    for f in fired(&o.ours) {
        let in_the_end = f.gaps.any() || reports.iter().any(|d| d.covers(f.boot, &f.detection.window));
        if f.detection.group.interval_us == 4_000 {
            m.right += 1;
            m.right_in_the_end += in_the_end as usize;
        } else {
            m.wrong += 1;
            m.wrong_at_once += f.gaps.any() as usize;
            m.wrong_in_the_end += in_the_end as usize;
        }
    }
    m
}

#[test]
fn a_firing_on_a_thinned_list_is_said_to_be_one() {
    // the unit is allowed fewer records than the link sends packets, and drops its oldest
    println!("allowed/s  unit dropped  reports  said dropped  wrong interval  said at once  said in the end  right interval  said in the end");
    let mut by_rate = Vec::new();
    for rate in [50u16, 100, 150, 200, 240, 260, 300] {
        let o = run::<64>(&[hopper(2, 8)], Opts { rate_per_s: rate, burst: 20, ..opts(SUB_GHZ, 8) });
        let (m, reports) = (marked(&o), dropped(&o.ours));
        println!(
            "{rate:>9}  {:>12}  {:>7}  {:>12}  {:>14}  {:>12}  {:>15}  {:>14}  {:>15}",
            o.unit.dropped, reports.len(), o.path.unit_dropped, m.wrong, m.wrong_at_once, m.wrong_in_the_end, m.right, m.right_in_the_end
        );
        // every observation the unit dropped is in a report, and no record went missing
        assert_eq!((o.path.unit_dropped, o.path.missing), (o.unit.dropped as u64, 0));
        // every report's stretch holds the moment its heartbeat was made
        assert!(reports.iter().all(|d| d.from_us <= d.until_us && d.observations > 0));
        // no firing with another interval than the link's goes unmarked
        assert_eq!(m.wrong_in_the_end, m.wrong, "at {rate} a second");
        by_rate.push((rate, reports.len(), m.wrong, m.wrong_at_once, m.wrong_in_the_end, m.right, m.right_in_the_end));
    }
    // (allowed, reports, another interval, of those said at once, said in the end, the
    // link's interval, of those said in the end.) Below the link's rate every firing is
    // marked, right or wrong. Just under it the marks cost four right firings of twenty.
    assert_eq!(
        by_rate,
        [(50, 8, 19, 14, 19, 2, 2), (100, 8, 36, 28, 36, 2, 2), (150, 8, 9, 9, 9, 17, 17), (200, 7, 0, 0, 0, 20, 18), (240, 1, 0, 0, 0, 20, 4), (260, 0, 0, 0, 0, 20, 0), (300, 0, 0, 0, 0, 20, 0)]
    );

    // records lost on the link at random
    println!("lost     missing  wrong interval  said at once  right interval  said at once  missing in a firing's window");
    let mut by_loss = Vec::new();
    for one_in in [20u64, 10, 5, 3, 2] {
        let o = run::<64>(&[hopper(4, 8)], Opts { lose_one_in: Some(one_in), ..opts(SUB_GHZ, 8) });
        let m = marked(&o);
        let per_window: Vec<u32> = fired(&o.ours).iter().map(|f| f.gaps.records_missing).collect();
        let (least, most) = (*per_window.iter().min().unwrap(), *per_window.iter().max().unwrap());
        println!("1 in {one_in:<2}  {:>7}  {:>14}  {:>12}  {:>14}  {:>12}  {least:>5} to {most}", o.path.missing, m.wrong, m.wrong_at_once, m.right, m.right_in_the_end);
        // A record lost is a number passed over, whatever it held. One lost before the
        // first record that arrived or after the last is not known to be missing: the
        // count starts at the first number seen, and no number followed the last.
        assert_eq!((o.path.missing, o.path.unit_dropped), (o.lost_on_link - o.lost_at_the_start - o.lost_at_the_end, 0));
        assert_eq!(m.wrong_at_once, m.wrong, "one in {one_in}");
        by_loss.push((one_in, o.path.missing, m.wrong, m.wrong_at_once, m.right, m.right_in_the_end, least, most));
    }
    // (one in, missing, another interval, of those said at once, the link's interval, of
    // those said at once, the least and the most missing in a firing's window.) With
    // loss at random every window misses something, so the mark alone tells a right
    // firing from a wrong one no longer: the count beside it is what there is to weigh.
    assert_eq!(by_loss, [(20, 106, 0, 0, 20, 20, 1, 11), (10, 211, 0, 0, 20, 20, 5, 15), (5, 435, 0, 0, 20, 20, 17, 28), (3, 654, 0, 0, 20, 20, 27, 43), (2, 993, 24, 24, 3, 3, 39, 57)]);

    // with nothing lost and nothing dropped, nothing is marked
    let o = run::<64>(&[hopper(1, 10)], opts(SUB_GHZ, 10));
    let m = marked(&o);
    assert_eq!((m.wrong, m.right, m.right_in_the_end, o.path.short_windows, dropped(&o.ours).len()), (0, 25, 0, 0, 0));
}

#[test]
fn over_a_clean_link_the_node_finds_what_the_pipeline_on_the_spectra_finds() {
    let o = run::<64>(&[hopper(1, 10)], opts(SUB_GHZ, 10));
    let ours = fired(&o.ours);
    assert_eq!((ours.len(), o.reference.len()), (25, 25), "ten seconds in windows of 400 ms");
    for (a, b) in ours.iter().zip(&o.reference) {
        let (a, b) = (a.detection, *b);
        assert_eq!((a.window.start_us, a.group, a.evidence.emitter), (b.window.start_us, b.group, b.evidence.emitter));
        assert_eq!((a.evidence.source, a.evidence.stage, a.evidence.confidence), (b.evidence.source, b.evidence.stage, b.evidence.confidence));
        assert_eq!(a.evidence.provenance.rx_time_us, b.evidence.provenance.rx_time_us);
        assert_eq!(a.evidence.emitter.unwrap().rule.name, "unknown-frequency-hopper");
    }
    // nothing was lost on the way
    assert_eq!((o.unit.observed, o.unit.dropped, o.unit.refused, o.refused, o.path.late), (2_498, 0, 0, 0, 0));
    assert_eq!(o.path.bursts, o.unit.observed);
    // each time stated is the unit's 2 ms, what its clock may have drifted in at most a
    // second, and one frame
    assert_eq!((o.unbounded, o.worst_pm), (0, 0), "an exact clock set from an exact node");
    for f in &ours {
        assert!((2_050..=2_151).contains(&f.stamp.uncertainty_us), "{:?}", f.stamp);
        assert_eq!(f.stamp.wall_us, Some(EPOCH + f.stamp.mono_us));
    }
}

#[test]
fn a_link_on_a_known_channel_plan_is_named_by_both_ways() {
    let o = run::<400>(&[elrs_like(0x00C0_FFEE, 4)], opts(ISM_2G4, 4));
    let ours = fired(&o.ours);
    assert_eq!((ours.len(), o.reference.len()), (10, 10));
    for (a, b) in ours.iter().zip(&o.reference) {
        let (ea, eb) = (a.detection.evidence.emitter.unwrap(), b.evidence.emitter.unwrap());
        assert_eq!((ea.rule.name, ea.domain, ea.interval_us, ea.hop_interval), ("expresslrs-fhss", "ISM2G4", 4_000, 4));
        assert_eq!((ea.rule, ea.domain, ea.interval_us, ea.hop_interval, ea.confidence_pct), (eb.rule, eb.domain, eb.interval_us, eb.hop_interval, eb.confidence_pct));
        assert_eq!((a.detection.window.start_us, a.detection.group.bursts), (b.window.start_us, b.group.bursts));
        // a record states a frequency in kHz: the band's edges agree to that
        assert!(ea.band_low_hz.abs_diff(eb.band_low_hz) < 1_000 && ea.band_high_hz.abs_diff(eb.band_high_hz) < 1_000);
    }
    assert_eq!((o.unit.dropped, o.path.late), (0, 0));
}

#[test]
fn the_record_rate_a_unit_is_allowed_decides_whether_a_link_is_seen() {
    // one record a burst, and the link sends 250 packets a second for 8 s
    println!("allowed/s  dropped at the unit  reached the detectors  firings  with the link's interval");
    let mut table = Vec::new();
    for rate in [50u16, 100, 150, 200, 240, 260, 300] {
        let o = run::<64>(&[hopper(2, 8)], Opts { rate_per_s: rate, burst: 20, ..opts(SUB_GHZ, 8) });
        let (all, right) = firings(&o);
        println!("{rate:>9}  {:>19}  {:>21}  {all:>7}  {right:>24}", o.unit.dropped, o.path.bursts);
        assert_eq!((o.unit.observed, o.refused, o.path.late), (1_998, 0, 0), "the unit keeps to its rate, and what it sends is in order");
        table.push((rate, o.unit.dropped, o.path.bursts, all, right));
    }
    // Twenty windows. Below the link's own rate the unit drops its oldest bursts, and what
    // is left still fires the rule: with a packet interval that is not the link's, and
    // at 100 a second often as two emitters in one window.
    assert_eq!(
        table,
        [(50, 1_524, 474, 21, 2), (100, 1_124, 874, 38, 2), (150, 724, 1_274, 26, 17), (200, 324, 1_674, 20, 20), (240, 5, 1_993, 20, 20), (260, 0, 1_998, 20, 20), (300, 0, 1_998, 20, 20)]
    );
}

#[test]
fn with_lists_of_bursts_the_record_rate_decides_far_less() {
    // the same link as above, 250 packets a second for 8 s, and up to sixteen bursts a record
    println!("allowed/s  dropped at the unit  reached the detectors  lists  firings  as on the spectra  windows with two  differ and unmarked");
    let mut table = Vec::new();
    for rate in [5u16, 10, 16, 17, 20, 50, 100, 300] {
        let o = run::<64>(&[hopper(2, 8)], Opts { rate_per_s: rate, burst: 20, bursts_per_record: 16, ..opts(SUB_GHZ, 8) });
        let (all, right) = firings(&o);
        let (same, twice, unmarked) = (same_as_reference(&o).len(), told_twice(&o), differ_unmarked(&o));
        println!("{rate:>9}  {:>19}  {:>21}  {:>5}  {all:>7}  {same:>17}  {twice:>16}  {unmarked:>19}", o.unit.dropped, o.path.bursts, o.path.lists);
        assert_eq!((o.unit.observed, o.refused, o.path.late, o.path.missing), (1_998, 0, 0, 0));
        assert_eq!((o.unit.lists_sent, o.path.unit_dropped), (o.path.lists, o.unit.dropped as u64));
        // a list keeps a run of packets whole, so what is left has the link's interval
        assert_eq!(right, all, "at {rate} a second");
        // and a firing that is not the one made on the spectra is said to rest on a thinned list
        assert_eq!(unmarked, 0, "at {rate} a second");
        table.push((rate, o.unit.dropped, o.path.bursts, o.path.lists, all, same, twice));
    }
    // (allowed, dropped, reached the detectors, lists, firings, of those as on the
    // spectra, windows with two firings.) One record a burst needed 260 records a second
    // for this link. Sixteen bursts a record need 17: sixteen records of bursts and the
    // heartbeat. Above that nothing is dropped and every firing is the one made on the
    // spectra. A unit that keeps up sends no list at all. Below it, what is dropped is
    // dropped in runs, and a window with a run missing can tell the one link as two.
    assert_eq!(
        table,
        [
            (5, 1_404, 594, 36, 31, 0, 11),
            (10, 775, 1_223, 76, 23, 1, 3),
            (16, 27, 1_971, 123, 20, 15, 0),
            (17, 0, 1_998, 128, 20, 20, 0),
            (20, 0, 1_998, 152, 20, 20, 0),
            (50, 0, 1_998, 388, 20, 20, 0),
            (100, 0, 1_998, 780, 20, 20, 0),
            (300, 0, 1_998, 0, 20, 20, 0)
        ]
    );

    // Records lost at random from a unit that is behind. A record lost is now up to
    // sixteen bursts, one after the other.
    println!("lost     records lost  reached the detectors  firings  link's interval  as on the spectra  windows with two  differ and unmarked  missing in a firing's window");
    let mut by_loss = Vec::new();
    for one_in in [20u64, 10, 5, 3, 2] {
        let o = run::<64>(&[hopper(4, 8)], Opts { rate_per_s: 20, burst: 20, bursts_per_record: 16, lose_one_in: Some(one_in), ..opts(SUB_GHZ, 8) });
        let (all, right) = firings(&o);
        let (same, twice, unmarked) = (same_as_reference(&o).len(), told_twice(&o), differ_unmarked(&o));
        let per_window: Vec<u32> = fired(&o.ours).iter().map(|f| f.gaps.records_missing).collect();
        let (least, most) = (*per_window.iter().min().unwrap(), *per_window.iter().max().unwrap());
        println!("1 in {one_in:<2}  {:>12}  {:>21}  {all:>7}  {right:>15}  {same:>17}  {twice:>16}  {unmarked:>19}  {least:>5} to {most}", o.lost_on_link, o.path.bursts);
        assert_eq!((o.unit.dropped, o.refused, o.path.late), (0, 0, 0));
        assert_eq!(o.path.missing, o.lost_on_link - o.lost_at_the_start - o.lost_at_the_end);
        assert_eq!(unmarked, 0, "one in {one_in}");
        by_loss.push((one_in, o.lost_on_link, o.path.bursts, all, right, same, twice, least, most));
    }
    // (one in, records lost, bursts that reached the detectors, firings, with the link's
    // interval, as on the spectra, windows with two firings, least and most records
    // missing in a firing's window.) One record a burst, on the same link with nothing
    // held back, kept twenty right firings up to one record in three. Here eight
    // records lost are 77 bursts, and at one in three five windows tell the link twice.
    // Every firing that differs from the one made on the spectra says a record is
    // missing; how many bursts that record held, the node cannot know.
    assert_eq!(
        by_loss,
        [
            (20, 8, 1_921, 20, 20, 13, 0, 0, 2),
            (10, 20, 1_760, 20, 20, 5, 0, 0, 3),
            (5, 34, 1_609, 20, 19, 4, 0, 0, 7),
            (3, 64, 1_362, 24, 24, 0, 5, 1, 14),
            (2, 99, 932, 26, 26, 0, 7, 3, 15)
        ]
    );

    // A unit whose clock drifts and that is behind, so that every record of bursts is a
    // list: a burst in a list is timed from the list's first burst by the unit's own
    // counter. Every time stated holds the true one (checked in `run`), by the same
    // margin as with a record a burst.
    let mut by_clock = Vec::new();
    for (fast_ppm, node_off_us, first_fix_us, fix_every_us) in [(80i64, 1_500i64, 0u64, SECOND), (-100, 2_000, 1_500_000, 5 * SECOND)] {
        let clock = ClockOpts { fast_ppm, node_off_us, first_fix_us, fix_every_us };
        let o = run::<64>(&[hopper(6, 12)], Opts { clock, rate_per_s: 20, burst: 20, bursts_per_record: 16, ..opts(SUB_GHZ, 12) });
        assert_eq!(o.unit.observations_sent, o.unit.observed, "nothing dropped, nothing left");
        by_clock.push((fired(&o.ours).len(), o.path.lists, o.unit.dropped, o.bounded, o.unbounded, o.worst_pm));
    }
    assert_eq!(by_clock, [(30, 228, 0, 60, 0, 733), (30, 228, 0, 54, 6, 975)]);
}

#[test]
fn an_outage_costs_the_windows_it_covers_and_the_link_is_found_again_after_it() {
    let o = run::<64>(&[hopper(3, 10)], Opts { down: Some((3 * SECOND, 6 * SECOND)), ..opts(SUB_GHZ, 10) });
    let wins = windows(&o.ours);
    let in_outage = wins.iter().filter(|w| (3 * SECOND..6 * SECOND).contains(&w.window.start_us)).count();
    let firing_in = |from: u64, until: u64| wins.iter().filter(|w| (from..until).contains(&w.window.start_us) && w.detections > 0).count();
    println!("{} observed, {} dropped at the unit, {} reached the detectors, {} late", o.unit.observed, o.unit.dropped, o.path.bursts, o.path.late);
    println!("windows that began in the outage: {in_outage}; with a firing before, in, after: {} {} {}", firing_in(0, 3 * SECOND), firing_in(3 * SECOND, 6 * SECOND), firing_in(6 * SECOND, 11 * SECOND));
    // The unit holds 64 observations: the last quarter of a second before the link came
    // back. Those give the one window of the outage; the 686 before them are gone, and
    // the node is told so by the unit's own count.
    assert_eq!((o.unit.observed, o.unit.dropped, o.path.bursts, o.path.late), (2_498, 686, 1_812, 0));
    assert_eq!(in_outage, 1);
    assert_eq!((firing_in(0, 3 * SECOND), firing_in(3 * SECOND, 6 * SECOND), firing_in(6 * SECOND, 11 * SECOND)), (8, 1, 10));
}

#[test]
fn records_lost_on_the_link_thin_a_window_and_the_rules_hold_up_to_a_point() {
    println!("lost     on the link  reached the detectors  firings  with the link's interval");
    let mut table = Vec::new();
    for one_in in [20u64, 10, 5, 3, 2] {
        let o = run::<64>(&[hopper(4, 8)], Opts { lose_one_in: Some(one_in), ..opts(SUB_GHZ, 8) });
        let (all, right) = firings(&o);
        println!("1 in {one_in:<2}  {:>11}  {:>21}  {all:>7}  {right:>24}", o.lost_on_link, o.path.bursts);
        assert_eq!((o.unit.dropped, o.refused, o.path.late), (0, 0, 0));
        table.push((one_in, o.lost_on_link, o.path.bursts, all, right));
    }
    // Loss at random costs less than a rate too low: a third of the records can go.
    assert_eq!(table, [(20, 107, 1_894, 20, 20), (10, 212, 1_790, 20, 20), (5, 436, 1_566, 20, 20), (3, 654, 1_348, 20, 20), (2, 997, 1_007, 27, 3)]);
}

#[test]
fn a_unit_that_restarts_is_followed_into_its_new_boot() {
    let restart = 5 * SECOND / SUB_GHZ.frame_us as u64;
    let o = run::<64>(&[hopper(5, 10)], Opts { restart_at_frame: Some(restart), ..opts(SUB_GHZ, 10) });
    let ours = fired(&o.ours);
    let (before, after) = (ours.iter().filter(|f| f.boot == 1).count(), ours.iter().filter(|f| f.boot == 2).count());
    println!("firings before and after the restart: {before} {after}; restarts {}, late {}; times without a bound {}", o.path.restarts, o.path.late, o.unbounded);
    assert_eq!((before, after, o.path.restarts, o.path.late, o.refused), (13, 13, 1, 0, 0));
    // the new boot's windows start again near zero on its own clock
    let first_of_new = windows(&o.ours).into_iter().find(|w| w.boot == 2).unwrap();
    assert!(first_of_new.window.start_us < SECOND);
    // until its clock is set, a second into the new boot, its times have no bound: two
    // windows and the firing in each
    assert!(first_of_new.stamp.wall_us.is_none());
    assert_eq!(o.unbounded, 4);
}

#[test]
fn every_time_the_node_states_holds_the_true_one_with_a_unit_whose_clock_drifts() {
    println!("oscillator  node off by  first set  set every  stated  without a bound  largest error, share of its bound");
    let mut table = Vec::new();
    for (fast_ppm, node_off_us, first_fix_us, fix_every_us) in
        [(80i64, 1_500i64, 0u64, SECOND), (-80, -1_500, 0, SECOND), (100, -2_000, 1_500_000, 5 * SECOND), (-100, 2_000, 1_500_000, 5 * SECOND)]
    {
        let clock = ClockOpts { fast_ppm, node_off_us, first_fix_us, fix_every_us };
        let o = run::<64>(&[hopper(6, 12)], Opts { clock, ..opts(SUB_GHZ, 12) });
        println!("{fast_ppm:>+7} ppm  {node_off_us:>+8} µs  {:>6} ms  {:>6} s  {:>6}  {:>15}  {:>5} per mille", first_fix_us / 1_000, fix_every_us / SECOND, o.bounded, o.unbounded, o.worst_pm);
        assert_eq!(fired(&o.ours).len(), 30, "the rule does not rest on the common time");
        table.push((o.bounded, o.unbounded, o.worst_pm));
    }
    assert_eq!(table, [(60, 0, 733), (60, 0, 733), (54, 6, 975), (54, 6, 975)]);
}

#[test]
fn a_bound_is_broken_by_an_oscillator_worse_than_the_image_states() {
    // 1,500 ppm where the image says 100, set once and then left alone for 20 s
    let clock = ClockOpts { fast_ppm: 1_500, node_off_us: 0, first_fix_us: 0, fix_every_us: 3_600 * SECOND };
    let cfg = Config::new(KEY, 50, DRIFT_PPM);
    let mut path = Path::<256>::new(cfg).unwrap();
    let mut unit_clock = UnitClock::new(clock);
    unit_clock.advance(EPOCH, 0);
    let mut stated: Option<Stamp> = None;
    let mut rng = Rng(7);
    for n in 0..100u64 {
        let mono = 20 * SECOND + n * 4_000;
        let e = Extracted { t_us: mono, freq_hz: 868_250_000 + rng.below(12) * 500_000, duration_us: 1_000, bandwidth_hz: 200_000, peak_db10: 200, frames: 20 };
        let record = sensor_ingest::Record {
            header: sensor_ingest::Header { minor: 0, key_ref: KEY, boot: 1, seq: n, time: unit_clock.at(mono) },
            body: sensor_ingest::Body::Observation(observation_of(&e)),
        };
        let accepted = sensor_ingest::Accepted { record, new_boot: n == 0, raised: sensor_ingest::OpSet::EMPTY };
        path.on_accepted(&accepted, |_| {});
    }
    path.finish(|e| {
        if let Event::Detection(f) = e {
            stated = Some(f.stamp)
        }
    });
    let s = stated.unwrap();
    let error = s.wall_us.unwrap().abs_diff(UnitClock::truth(1_500, EPOCH, s.mono_us));
    println!("stated within {} µs, off by {error} µs", s.uncertainty_us);
    assert!(error > s.uncertainty_us, "the bound is only as good as the drift figure");
    assert_eq!((s.uncertainty_us, error), (4_051, 29_956));
}

#[test]
fn a_link_and_a_broadcast_through_the_whole_chain_end_as_one_hypothesis() {
    use rf_correlate::{Candidate, Correlator};
    // six seconds of a link on the ExpressLRS plan, and a Remote ID pack heard every second
    let o = run::<400>(&[elrs_like(0x00C0_FFEE, 6)], Opts { broadcast_every_us: Some(SECOND), ..opts(ISM_2G4, 6) });

    let mut correlator = Correlator::<8>::new(rf_correlate::Config::default()).unwrap();
    let mut hypotheses = Vec::new();
    let (mut firings, mut broadcasts) = (0, 0);
    for e in &o.ours {
        match e {
            Event::Detection(f) => {
                firings += 1;
                correlator.detection(&f.detection, |h| hypotheses.push(h));
            }
            Event::Broadcast(b) => {
                broadcasts += 1;
                // nothing of what the broadcast claimed about a person came this far
                assert!(!b.evidence.contains_personal_data() && b.evidence.drone_position.is_some());
                assert_eq!((b.centre_khz, b.stamp.wall_us), (2_437_000, Some(EPOCH + b.stamp.mono_us)));
                // the record names no sender: every broadcast is followed under one number
                correlator.broadcast(b.evidence.source, 0, b.stamp.mono_us, |h| hypotheses.push(h));
            }
            Event::Window(_) | Event::Band(_) | Event::Floor(_) | Event::Dropped(_) => {}
            Event::Span(_) | Event::Steady(_) | Event::Periodic(_) => unreachable!("the unit sent no span"),
        }
    }
    assert_eq!((firings, broadcasts, o.unit.dropped, o.refused, o.path.late), (15, 6, 0, 0, 0));
    let kinds: Vec<Candidate> = hypotheses.iter().map(|h| h.candidate).collect();
    assert_eq!(kinds, [Candidate::ContinuingEmitter, Candidate::BroadcastWithControlLink]);
    let pair = hypotheses[1];
    assert_eq!((pair.emitter.source, pair.broadcast.unwrap().source), (rf_evidence::Source::ElrsSignature, rf_evidence::Source::RemoteId));
    assert!(pair.confidence_pct <= 30 && !pair.may_open_alert() && !pair.establishes_identity());
    println!("{} firings and {} broadcasts: {:?} at {} ms, confidence {}", firings, broadcasts, pair.candidate, pair.at_us / 1_000, pair.confidence_pct);
}
