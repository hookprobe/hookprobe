// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The time on air in an alarm slice from one end to the other, on one machine:
//!
//! ```text
//! made-up spectra → steady-detector + slice-airtime's meter → sensor-unit → a link
//!                 → sensor-ingest → sensor-detect → slice-airtime's tally
//! ```
//!
//! A simulated unit counts, window after window, the share of the window anything was
//! on air in each alarm slice, and sends it as a band aggregate, a record the link
//! already has. The node reads it back and adds the time up over the hour. The unit
//! keeps a tally of its own from the same readings, so the test can ask whether the
//! node comes to what the unit came to, and what a lost record or a restart does.
//!
//! The spectra are written here: noise at 40 dB ± 2 and one transmitter that sends for
//! 160 ms every two seconds. The levels in the records are made up. There is no
//! receiver and no link, and no firmware that does this exists.

use sensor_detect::{Config, Event, Path};
use sensor_ingest::{Detail, Ingest, Limits, Observation, Reason, TimeSource, UnitTime, Verdict, MAX_RECORD};
use sensor_unit::{Firmware, Kind, Observed, Poll, Unit};
use slice_airtime::meter::Meter;
use slice_airtime::{slices, Above, Change, Reading, Slice, Stats, Tally};
use steady_detector::{Detector, Event as Measured};

const KEY: u32 = 0x005E_0A01;
const MEASUREMENT: [u8; 32] = [0x3C; 32];
const FIRMWARE: Firmware = Firmware { version: 0x0001_0000, version_counter: 3, measurement: MEASUREMENT };
const SECOND: u64 = 1_000_000;
const UNIT: sensor_unit::Config =
    sensor_unit::Config { key_ref: KEY, max_record: 320, rate_per_s: 50, burst: 20, heartbeat_period_us: SECOND, health_period_us: 10 * SECOND, bursts_per_record: 8 };
const NODE: Limits = Limits { max_record: 320, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3 * SECOND, max_time_uncertainty_us: 50_000 };

/// 64 bins of 12.5 kHz from 869.0 MHz, which hold four of the five alarm slices; a
/// spectrum every 400 µs, 1,000 to a window of 400 ms.
const BINS: usize = 64;
const LOW_HZ: u64 = 869_000_000;
const BIN_HZ: u32 = 12_500;
const FRAME_US: u32 = 400;
const FRAMES: u64 = 1_000;
const WINDOW_US: u64 = 400_000;
const MEASURING: steady_detector::Config = steady_detector::Config::narrow(LOW_HZ + BIN_HZ as u64 / 2, BIN_HZ, FRAME_US);

/// Slice c of the alarm annex, 869.25 to 869.3 MHz: 0.1 %, 3.6 s in the hour.
const C: Slice = Slice { low_hz: 869_250_000, high_hz: 869_300_000, limit_pm: 1 };

fn at(mono_us: u64) -> UnitTime {
    UnitTime { mono_us, wall_us: Some(1_800_000_000_000_000 + mono_us), uncertainty_us: Some(4_000), source: TimeSource::Sntp }
}

struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }
}

/// 160 ms on air in two bins of slice c at the start of every fifth window.
fn on_air(window: u64, frame: u64, bin: usize) -> bool {
    (21..=22).contains(&bin) && window.is_multiple_of(5) && frame < 400
}

struct Scene<'a> {
    windows: u64,
    /// The record of this window for the slice that begins at this frequency never arrives.
    lost: &'a dyn Fn(u64, u64) -> bool,
    /// The unit restarts before this window: a new boot, its clock at zero again.
    restart_before: Option<u64>,
}

struct Outcome {
    /// The tally the unit kept from its own readings, and the node's from the records.
    unit: Tally<8>,
    node: Tally<8>,
    said_at_unit: Vec<(u64, Change)>,
    said_at_node: Vec<(u64, Change)>,
    /// Band aggregates the node's path passed on.
    bands: u64,
}

fn sum(t: &Tally<8>, slice: &Slice) -> u64 {
    t.status().find(|s| s.slice == *slice).unwrap().on_air_us
}

fn play(scene: &Scene<'_>) -> Outcome {
    let plan: Vec<Slice> = slices().collect();
    let tally = || Tally::<8>::new(slice_airtime::Config { factor: 1 }, &plan).unwrap();
    let mut out = Outcome { unit: tally(), node: tally(), said_at_unit: Vec::new(), said_at_node: Vec::new(), bands: 0 };
    let mut table = Ingest::<1>::new(NODE).unwrap();
    assert!(table.enroll(0, KEY, Some(MEASUREMENT), 0));
    let mut path: Path<64> = Path::new(Config::new(KEY, 64, 100)).expect("a set-up the path takes");

    let boot = |n: u32, table: &mut Ingest<1>, path: &mut Path<64>, wall_us: u64| {
        let mut unit: Unit<16> = Unit::new(UNIT, FIRMWARE, n, Reason::PowerOn, 0).unwrap();
        unit.link_up();
        let mut buf = [0u8; MAX_RECORD];
        for kind in [Kind::Boot, Kind::Heartbeat] {
            let Poll::Record { len, kind: sent, .. } = unit.poll(at(1_000), &mut buf) else { panic!("a unit that says nothing") };
            assert_eq!(sent, kind);
            let Verdict::Accepted(a) = table.on_record(0, &buf[..len], wall_us) else { panic!("the node refused the unit's {kind:?}") };
            path.on_accepted(&a, |_| {});
        }
        let meter = Meter::<8>::new(&MEASURING, BINS, &plan).expect("slices in the spectra");
        assert_eq!(meter.metered().count(), 4);
        (unit, Detector::<BINS, 8>::new(MEASURING).unwrap(), meter)
    };
    let mut boot_no = 1u32;
    let (mut unit, mut detector, mut meter) = boot(boot_no, &mut table, &mut path, 0);

    // the scene's time when this boot's clock read zero, and the first window of this boot
    let (mut started_us, mut first_window) = (0u64, 0u64);
    let mut rng = Lcg(7);
    for window in 0..scene.windows {
        if scene.restart_before == Some(window) {
            started_us = window * WINDOW_US;
            first_window = window;
            boot_no += 1;
            (unit, detector, meter) = boot(boot_no, &mut table, &mut path, started_us);
        }
        let mut report = None;
        for f in 0..FRAMES {
            let mut frame = [0i16; BINS];
            for (bin, level) in frame.iter_mut().enumerate() {
                *level = 380 + rng.next(41) as i16 + if on_air(window, f, bin) { 200 } else { 0 };
            }
            let n = (window - first_window) * FRAMES + f;
            detector
                .push_frame(n * FRAME_US as u64, &frame, |e| {
                    if let Measured::Window(r) = e {
                        report = Some(r)
                    }
                })
                .unwrap();
            assert!(meter.push_frame(&frame));
        }
        // the window has ended: the unit counts, keeps its own tally, and sends each share
        let report = report.expect("a window of 1,000 frames");
        let now = (window + 1 - first_window) * WINDOW_US;
        let mut readings = Vec::new();
        meter.close(boot_no, &report, WINDOW_US as u32, |r| readings.push(r));
        let mut sent = Vec::new();
        for r in readings {
            out.unit.on_reading(&r, |c| out.said_at_unit.push((window, c)));
            // a window without a share is not sent: the record has no way to say so
            let Some(occupancy_pm) = r.on_air_pm else { continue };
            let o = Observation {
                gain: 1,
                uncertainty_cdb: 200,
                centre_khz: (r.centre_hz / 1_000) as u32,
                width_khz: r.width_hz / 1_000,
                window_us: r.window_us,
                value_cdb: -9_000,
                unit: sensor_ingest::Unit::CentiDbfs,
                detail: Detail::Aggregate { peak_cdb: -7_000, occupancy_pm },
            };
            assert_eq!(unit.observe(at(r.start_us), &o), Observed::Held);
            let mut buf = [0u8; MAX_RECORD];
            loop {
                match unit.poll(at(now), &mut buf) {
                    Poll::Record { len, kind: Kind::Observation, .. } => {
                        if !(scene.lost)(window, r.centre_hz - r.width_hz as u64 / 2) {
                            sent.push(buf[..len].to_vec());
                        }
                        break;
                    }
                    Poll::Record { len, .. } => sent.push(buf[..len].to_vec()),
                    _ => panic!("the unit kept a share back"),
                }
            }
        }
        for bytes in sent {
            let Verdict::Accepted(a) = table.on_record(0, &bytes, started_us + now) else { panic!("the node refused a record of the unit's") };
            path.on_accepted(&a, |e| {
                if let Event::Band(b) = e {
                    out.bands += 1;
                    // the label the node can put beside the record: the row of the band
                    // table the slice was taken from, limit and all
                    let within = sensor_detect::place::place(&e).and_then(|p| p.within).expect("a slice lies in its own row");
                    assert!(slices().any(|s| (s.low_hz, s.high_hz, Some(s.limit_pm)) == (within.low_hz, within.high_hz, within.duty_limit_pm)), "{within}");
                    let r = Reading::of_aggregate(b.boot, b.stamp.mono_us, b.window_us, b.centre_khz, b.width_khz, b.occupancy_pm);
                    out.node.on_reading(&r, |c| out.said_at_node.push((window, c)));
                }
            });
        }
    }
    assert_eq!(path.stats().aggregates, out.bands);
    out
}

#[test]
fn a_slice_s_share_crosses_the_link_and_the_node_comes_to_what_the_unit_came_to() {
    let out = play(&Scene { windows: 120, lost: &|_, _| false, restart_before: None });
    // the 23rd counted transmission, in window 115, makes 3.68 s in a slice that allows
    // one device 3.6 s
    let above = Above { slice: C, boot: 1, on_air_us: 23 * 160_000, limit_us: 3_600_000, from_us: 0, until_us: 116 * WINDOW_US };
    assert_eq!(out.said_at_unit, [(115, Change::Above(above))]);
    assert_eq!(out.said_at_node, out.said_at_unit);
    assert_eq!(out.node.status().collect::<Vec<_>>(), out.unit.status().collect::<Vec<_>>());
    // four slices, 119 windows with a share; the first window has none and is not sent
    assert_eq!(out.bands, 4 * 119);
    assert_eq!(out.node.stats(), Stats { readings: 476, above: 1, ..Stats::default() });
    assert_eq!(out.unit.stats(), Stats { readings: 480, not_measured: 4, above: 1, ..Stats::default() });
}

#[test]
fn a_record_that_never_arrives_is_silence_at_the_node() {
    // every second transmission's record is lost on the way
    let out = play(&Scene { windows: 120, lost: &|window, low_hz| low_hz == C.low_hz && window.is_multiple_of(10), restart_before: None });
    assert_eq!(out.said_at_unit.len(), 1);
    // 12 of the 23 arrive: 1.92 s, under the limit, and the node says nothing
    assert_eq!(out.said_at_node, []);
    assert_eq!((sum(&out.unit, &C), sum(&out.node, &C)), (23 * 160_000, 12 * 160_000));
    assert_eq!(out.bands, 4 * 119 - 11);
    assert_eq!(out.node.stats(), Stats { readings: 465, ..Stats::default() });
}

#[test]
fn a_unit_that_restarts_starts_the_node_s_count_again() {
    let out = play(&Scene { windows: 120, lost: &|_, _| false, restart_before: Some(60) });
    // 11 transmissions before the restart. After it the first window has no share, and
    // it held one; 11 more follow. Neither count comes to 3.6 s.
    assert_eq!((out.said_at_unit.len(), out.said_at_node.len()), (0, 0));
    assert_eq!((sum(&out.unit, &C), sum(&out.node, &C)), (11 * 160_000, 11 * 160_000));
    assert_eq!(out.node.status().collect::<Vec<_>>(), out.unit.status().collect::<Vec<_>>());
    // the four slices in the spectra are in the second boot; the fifth was never heard of
    assert_eq!(out.node.status().map(|s| (s.boot, s.from_us)).collect::<Vec<_>>(), [(None, 0), (Some(2), 0), (Some(2), 0), (Some(2), 0), (Some(2), 0)]);
    assert_eq!(out.bands, 4 * 118);
    assert_eq!(out.node.stats(), Stats { readings: 472, restarts: 4, ..Stats::default() });
    assert_eq!(out.unit.stats(), Stats { readings: 480, not_measured: 8, restarts: 4, ..Stats::default() });
}
