// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Made-up spectra through a detector and a meter side by side. No receiver, no
//! recording: noise at 40 dB ± 2 and emitters written here.

use super::{Meter, Watched};
use crate::tests::Lcg;
use crate::{slices, Above, Change, Config, Reading, Slice, Stats, Tally};
use steady_detector::{Detector, Event, Span};

const BINS: usize = 64;
const BIN_HZ: u32 = 12_500;
const FRAME_US: u32 = 400;
const FRAMES: u64 = 1_000;
const WINDOW_US: u32 = 400_000;

/// Slice a of the alarm annex: 1 %.
const A: Slice = Slice { low_hz: 868_600_000, high_hz: 868_700_000, limit_pm: 10 };
/// Slice c: 0.1 %, 3.6 s in the hour.
const C: Slice = Slice { low_hz: 869_250_000, high_hz: 869_300_000, limit_pm: 1 };

fn plan() -> Vec<Slice> {
    slices().collect()
}

/// The detector's narrow set-up for 64 bins of 12.5 kHz whose lowest edge is `low_hz`.
fn narrow(low_hz: u64) -> steady_detector::Config {
    steady_detector::Config::narrow(low_hz + BIN_HZ as u64 / 2, BIN_HZ, FRAME_US)
}

struct Out {
    readings: Vec<Reading>,
    spans: Vec<Span>,
    said: Vec<(u64, Change)>,
    tally: Tally<8>,
}

/// `windows` windows of noise with `add(frame, bin)` tenths of a decibel on top, through
/// a detector and a meter. The meter's readings go to a tally of factor 1, and the
/// detector's spans too if `spans_too`.
fn run(low_hz: u64, windows: u64, spans_too: bool, add: impl Fn(u64, usize) -> i16) -> Out {
    let cfg = narrow(low_hz);
    let mut det = Detector::<BINS, 8>::new(cfg).unwrap();
    let mut meter = Meter::<8>::new(&cfg, BINS, &plan()).expect("a slice in the spectra");
    let mut out = Out { readings: Vec::new(), spans: Vec::new(), said: Vec::new(), tally: Tally::new(Config { factor: 1 }, &plan()).unwrap() };
    let mut rng = Lcg(7);
    let mut frame = [0i16; BINS];
    for n in 0..windows * FRAMES {
        for (at, level) in frame.iter_mut().enumerate() {
            *level = 380 + rng.next(41) as i16 + add(n, at);
        }
        let mut events = Vec::new();
        det.push_frame(n * FRAME_US as u64, &frame, |e| events.push(e)).unwrap();
        assert!(meter.push_frame(&frame));
        let window = n / FRAMES;
        for e in events {
            match e {
                Event::Span(s) => {
                    out.spans.push(s);
                    if spans_too {
                        let r = Reading::of_span(1, &s, WINDOW_US).expect("a span inside the spectra");
                        out.tally.on_reading(&r, |c| out.said.push((window, c)));
                    }
                }
                Event::Window(report) => {
                    let mut readings = Vec::new();
                    meter.close(1, &report, WINDOW_US, |r| readings.push(r));
                    for r in readings {
                        out.tally.on_reading(&r, |c| out.said.push((window, c)));
                        out.readings.push(r);
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// The shares the meter gave for `slice`, window by window.
fn shares(out: &Out, slice: &Slice) -> Vec<Option<u16>> {
    out.readings.iter().filter(|r| slice.holds(r.centre_hz, r.width_hz)).map(|r| r.on_air_pm).collect()
}

fn sum(out: &Out, slice: &Slice) -> u64 {
    out.tally.status().find(|s| s.slice == *slice).unwrap().on_air_us
}

#[test]
fn a_slice_is_watched_by_the_bins_that_lie_wholly_in_it() {
    let watched = |cfg: &steady_detector::Config, bins: usize| Meter::<8>::new(cfg, bins, &plan()).map(|m| m.metered().collect::<Vec<_>>());
    // 868.4 to 869.2 MHz: slice a alone, and all of it, bins 16 to 23
    assert_eq!(watched(&narrow(868_400_000), BINS).unwrap(), [Watched { slice: A, low_hz: 868_600_000, high_hz: 868_700_000 }]);
    // one bin fewer above and it loses its last bin; with only bins 0 to 16 it has one
    let part = |bins| watched(&narrow(868_400_000), bins).unwrap()[0];
    assert_eq!((part(24).high_hz, part(23).high_hz, part(17)), (868_700_000, 868_687_500, Watched { slice: A, low_hz: 868_600_000, high_hz: 868_612_500 }));
    assert_eq!(watched(&narrow(868_400_000), 16), None);
    // bins half a bin off the slice's edges: one bin is lost at each end
    assert_eq!(watched(&narrow(868_393_750), BINS).unwrap(), [Watched { slice: A, low_hz: 868_606_250, high_hz: 868_693_750 }]);
    // 869.0 to 869.8 MHz: the other four, each whole
    let upper = watched(&narrow(869_000_000), BINS).unwrap();
    assert_eq!(upper.iter().map(|w| (w.slice, w.low_hz, w.high_hz)).collect::<Vec<_>>(), plan()[1..].iter().map(|s| (*s, s.low_hz, s.high_hz)).collect::<Vec<_>>());
    // a bin centred on an odd hertz has its edge on a half: given to the hertz below
    let odd = steady_detector::Config::narrow(868_600_001, 25_001, FRAME_US);
    assert_eq!(watched(&odd, 8).unwrap(), [Watched { slice: A, low_hz: 868_612_501, high_hz: 868_687_504 }]);
    // bins of 100 kHz from 868.6 MHz: slice a is one bin, and a slice of 50 kHz holds none
    let wide = steady_detector::Config::narrow(868_650_000, 100_000, FRAME_US);
    assert_eq!(watched(&wide, 12).unwrap(), [Watched { slice: A, low_hz: 868_600_000, high_hz: 868_700_000 }, Watched { slice: plan()[3], low_hz: 869_300_000, high_hz: 869_400_000 }]);
    // bins of 200 kHz hold no slice whole: nothing to count
    assert_eq!(watched(&steady_detector::Config::narrow(868_500_000, 200_000, FRAME_US), 12), None);
    // spectra somewhere else
    assert_eq!(watched(&narrow(433_000_000), BINS), None);

    let cfg = narrow(868_400_000);
    assert!(Meter::<1>::new(&cfg, BINS, &[A]).is_some());
    assert!(Meter::<1>::new(&cfg, BINS, &[A, C]).is_none() && Meter::<2>::new(&cfg, BINS, &[C, A]).is_some());
    assert!(Meter::<1>::new(&cfg, 0, &[A]).is_none() && Meter::<1>::new(&cfg, BINS, &[]).is_none());
    // bins of no width, even with the spectra's one frequency inside the slice
    assert!(Meter::<1>::new(&steady_detector::Config { bin_hz: 0, first_bin_hz: 868_650_000, ..cfg }, BINS, &[A]).is_none());
    assert!(Meter::<2>::new(&cfg, BINS, &[A, Slice { low_hz: 869_000_000, high_hz: 869_000_000, limit_pm: 1 }]).is_none());
    assert!(Meter::<2>::new(&cfg, BINS, &[A, Slice { low_hz: 869_000_000, high_hz: 869_000_000 + (1 << 32), limit_pm: 1 }]).is_none());
    assert!(Meter::<2>::new(&cfg, BINS, &[A, Slice { low_hz: 869_000_000, high_hz: 869_000_000 + u32::MAX as u64, limit_pm: 1 }]).is_some());
}

#[test]
fn only_what_is_in_the_slice_s_own_bins_is_counted() {
    // a quarter of every window on air in one bin: the bin under the slice, its first,
    // its last, and the bin over it
    for (bin, counted) in [(15usize, false), (16, true), (23, true), (24, false)] {
        let out = run(868_400_000, 3, false, |n, at| if at == bin && n % FRAMES < 250 { 200 } else { 0 });
        // no share in the first window: there is no floor yet
        assert_eq!(shares(&out, &A), [None, Some(if counted { 250 } else { 0 }), Some(if counted { 250 } else { 0 })], "bin {bin}");
        assert_eq!(sum(&out, &A), if counted { 200_000 } else { 0 });
        assert_eq!(out.readings.len(), 3);
    }
    // a reading is a span that is the slice, in whole kilohertz, and lies in no other
    let out = run(869_000_000, 2, false, |_, _| 0);
    assert_eq!(out.readings.len(), 8);
    for r in &out.readings {
        assert_eq!((r.centre_hz % 1_000, r.width_hz % 1_000, r.boot, r.window_us), (0, 0, 1, WINDOW_US));
        assert_eq!(plan().iter().filter(|s| s.holds(r.centre_hz, r.width_hz)).count(), 1);
    }
    assert_eq!(out.readings.iter().map(|r| r.start_us).collect::<Vec<_>>(), [0, 0, 0, 0, 400_000, 400_000, 400_000, 400_000]);
    assert_eq!(out.tally.stats(), Stats { readings: 8, not_measured: 4, ..Stats::default() });
}

#[test]
fn the_share_is_the_frames_on_air_and_never_more() {
    // on air in frames picked by a counter, about one in three, 20 dB over the noise
    let lit = |n: u64| (n.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40).is_multiple_of(3);
    let out = run(868_400_000, 6, false, |n, at| if (18..=19).contains(&at) && lit(n) { 200 } else { 0 });
    let truth: Vec<u64> = (0..6).map(|w| (w * FRAMES..(w + 1) * FRAMES).filter(|n| lit(*n)).count() as u64).collect();
    assert!(truth.iter().all(|t| (250..420).contains(t)), "{truth:?}");
    assert_eq!(shares(&out, &A)[1..], truth[1..].iter().map(|t| Some(*t as u16)).collect::<Vec<_>>()[..]);
    assert_eq!(sum(&out, &A), truth[1..].iter().sum::<u64>() * FRAME_US as u64);
    // 10 dB over the noise is under the detector's 13 dB: on air, and not counted. The
    // threshold is the detector's and was chosen on made-up spectra.
    let out = run(868_400_000, 4, false, |_, at| if (18..=19).contains(&at) { 100 } else { 0 });
    assert_eq!(shares(&out, &A), [None, Some(0), Some(0), Some(0)]);
    // 999 frames in 1,000 are not the whole window
    let out = run(868_400_000, 3, false, |n, at| if at == 20 && n % FRAMES != 0 { 200 } else { 0 });
    assert_eq!(shares(&out, &A), [None, Some(999), Some(999)]);
}

#[test]
fn short_transmissions_far_apart_are_counted_and_come_to_the_limit() {
    // 160 ms on air once every five windows in slice c, which allows one device 3.6 s
    // in the hour. The detector follows nothing here: every span is new to it.
    let sparse = |n: u64, at: usize| if (21..=22).contains(&at) && (n / FRAMES).is_multiple_of(5) && n % FRAMES < 400 { 200 } else { 0 };
    for spans_too in [false, true] {
        let out = run(869_000_000, 120, spans_too, sparse);
        assert_eq!(out.spans.len(), 24);
        assert!(out.spans.iter().all(|s| s.duty_pct.is_none() && C.holds(s.centre_hz, s.width_hz)));
        let mine = shares(&out, &C);
        assert_eq!(mine.len(), 120);
        assert!(mine.iter().enumerate().all(|(w, pm)| *pm == if w == 0 { None } else if w % 5 == 0 { Some(400) } else { Some(0) }));
        // the 23rd counted transmission, in window 115, makes 3.68 s
        let above = Above { slice: C, boot: 1, on_air_us: 23 * 160_000, limit_us: 3_600_000, from_us: 0, until_us: 116 * 400_000 };
        assert_eq!(out.said, [(115, Change::Above(above))]);
        // the other slices in the spectra had nothing
        assert!(out.tally.status().all(|s| s.slice == C || s.on_air_us == 0));
        let spans = if spans_too { 24 } else { 0 };
        assert_eq!(out.tally.stats(), Stats { readings: 480 + spans, not_measured: 4 + spans, above: 1, ..Stats::default() });
    }
}

#[test]
fn a_span_and_the_slice_it_lies_in_are_one_time_on_air() {
    // a carrier held in slice a: the detector follows it and the meter counts it
    let held = |_: u64, at: usize| if (19..=20).contains(&at) { 200 } else { 0 };
    let alone = run(868_400_000, 20, false, held);
    let both = run(868_400_000, 20, true, held);
    assert_eq!(alone.spans.len(), 20);
    assert!(both.spans[1..].iter().all(|s| s.duty_pct == Some(100)));
    assert_eq!(shares(&both, &A)[1..], [Some(1_000); 19]);
    assert_eq!((sum(&alone, &A), sum(&both, &A)), (19 * 400_000, 19 * 400_000));
    assert_eq!(both.tally.stats(), Stats { readings: 40, not_measured: 2, ..Stats::default() });
}

#[test]
fn a_window_whose_floor_moved_gives_no_share() {
    // everything 5 dB up from the fourth window on, as when a receiver steps its gain
    let out = run(868_400_000, 7, false, |n, at| if n / FRAMES >= 3 { 50 } else { 0 } + if (19..=20).contains(&at) { 200 } else { 0 });
    assert_eq!(shares(&out, &A), [None, Some(1_000), Some(1_000), None, Some(1_000), Some(1_000), Some(1_000)]);
    assert_eq!(sum(&out, &A), 5 * 400_000);
}

#[test]
fn a_meter_that_was_not_given_the_detector_s_frames_gives_no_share() {
    let cfg = narrow(868_400_000);
    let mut det = Detector::<BINS, 8>::new(cfg).unwrap();
    let mut meter = Meter::<8>::new(&cfg, BINS, &plan()).unwrap();
    let mut rng = Lcg(7);
    let mut shares = Vec::new();
    for n in 0..6 * FRAMES {
        let mut frame = [0i16; BINS];
        for (at, level) in frame.iter_mut().enumerate() {
            *level = 380 + rng.next(41) as i16 + if at == 20 { 200 } else { 0 };
        }
        let mut report = None;
        det.push_frame(n * FRAME_US as u64, &frame, |e| {
            if let Event::Window(r) = e {
                report = Some(r)
            }
        })
        .unwrap();
        match n {
            // window 2: one frame never reaches the meter; window 4: one comes twice
            2_500 => {}
            4_500 => assert!(meter.push_frame(&frame) && meter.push_frame(&frame)),
            // window 3: a spectrum of another length is refused and changes nothing
            3_500 => {
                let longer = [frame, frame].concat();
                assert!(!meter.push_frame(&frame[1..]) && !meter.push_frame(&[]) && !meter.push_frame(&longer[..BINS + 1]) && meter.push_frame(&frame))
            }
            _ => assert!(meter.push_frame(&frame)),
        }
        if let Some(report) = report {
            meter.close(9, &report, WINDOW_US, |r| shares.push((r.boot, r.start_us, r.on_air_pm)));
        }
    }
    let at = |w: u64| w * FRAMES * FRAME_US as u64;
    assert_eq!(shares, [(9, at(0), None), (9, at(1), Some(1_000)), (9, at(2), None), (9, at(3), Some(1_000)), (9, at(4), None), (9, at(5), Some(1_000))]);
}

#[test]
fn a_share_is_cut_to_a_whole_per_mille_and_the_threshold_is_met_at_its_own_level() {
    use steady_detector::WindowReport;
    let cfg = narrow(868_400_000);
    assert_eq!(cfg.peak_threshold_db10, 130);
    let mut meter = Meter::<1>::new(&cfg, BINS, &[A]).unwrap();
    let report = |start_us: u64, frames: u32| WindowReport { start_us, frames, floor_db10: 400, floor_moved: false, spans: 0, detections: 0, lost: 0 };
    let quiet = [400i16; BINS];
    let with = |level: i16| {
        let mut frame = quiet;
        frame[20] = level;
        frame
    };
    let mut shares = Vec::new();
    // the first window only gives the floor: 40.0 dB
    assert!(meter.push_frame(&with(900)));
    meter.close(1, &report(0, 1), 400, |r| shares.push(r.on_air_pm));
    // 300 frames: one at the threshold to the tenth of a decibel, one a tenth under
    for n in 0..300 {
        assert!(meter.push_frame(&match n {
            7 => with(530),
            8 => with(529),
            _ => quiet,
        }));
    }
    meter.close(1, &report(400, 300), 120_000, |r| shares.push(r.on_air_pm));
    // 1 in 300 is 3.3 per mille; then 299 in 300, 996.7; then a window with no frames
    for _ in 0..299 {
        assert!(meter.push_frame(&with(i16::MAX)));
    }
    assert!(meter.push_frame(&quiet));
    meter.close(1, &report(120_400, 300), 120_000, |r| shares.push(r.on_air_pm));
    meter.close(1, &report(240_400, 0), 120_000, |r| shares.push(r.on_air_pm));
    assert_eq!(shares, [None, Some(3), Some(996), None]);
}

#[test]
fn a_rise_of_the_whole_band_is_time_on_air_in_no_slice_if_so_asked() {
    const WIDE: usize = burst_extract::BAND_RISE_BINS;
    // 868.4 to 871.6 MHz; a sender in slice a for 20 frames of each window's thousand, and
    // the whole band 20 dB up for 30 others
    let cfg = narrow(868_400_000);
    let shares = |rise: i16| {
        let mut meter = Meter::<8>::new(&cfg, WIDE, &plan()).unwrap().passing_over(rise);
        let mut given = Vec::new();
        for window in 0..3u64 {
            for n in 0..FRAMES {
                let frame: [i16; WIDE] = core::array::from_fn(|i| 400 + if (500..530).contains(&n) || ((100..120).contains(&n) && (16..24).contains(&i)) { 200 } else { 0 });
                assert!(meter.push_frame(&frame));
            }
            let report = steady_detector::WindowReport { start_us: window * WINDOW_US as u64, frames: FRAMES as u32, floor_db10: 400, floor_moved: false, spans: 0, detections: 0, lost: 0 };
            meter.close(1, &report, WINDOW_US, |r| given.push((A.holds(r.centre_hz, r.width_hz), r.on_air_pm)));
        }
        let of = |a: bool| given.iter().filter(|g| g.0 == a).filter_map(|g| g.1).collect::<Vec<_>>();
        (of(true), of(false), meter.passed_over())
    };
    // the first window gives no share, as without this
    assert_eq!(shares(0), (vec![50; 2], vec![30; 8], 0));
    assert_eq!(shares(burst_extract::BAND_RISE_DB10), (vec![20; 2], vec![0; 8], 60));
}
