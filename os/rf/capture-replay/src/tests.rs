// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

use super::score::{Expected, Found, Score};
use super::*;

const ELRS: Source = Source::ElrsSignature;
const HOPPER: Source = Source::UnknownHopper;

fn capture(format: Format) -> Capture {
    Capture { format, centre_hz: 866_400_000, sample_rate_hz: 8_000_000, start_us: 0 }
}

#[test]
fn a_floating_point_sample_is_read_as_the_processor_would_read_it() {
    // Against the machine's own arithmetic: times 32,768, cut toward zero, held to the
    // range. Every 65,521st bit pattern, and the ones around every edge.
    let want = |bits: u32| {
        let f = f32::from_bits(bits);
        (!f.is_nan()).then_some((f * 32_768.0) as i16)
    };
    let mut checked = 0u32;
    let mut bits = 0u32;
    loop {
        assert_eq!(float_to_i16(bits), want(bits), "{bits:#010x}");
        checked += 1;
        let Some(next) = bits.checked_add(65_521) else { break };
        bits = next;
    }
    assert_eq!(checked, 65_552);
    for f in [0.0f32, -0.0, 1.0, -1.0, 0.5, -0.5, 0.999_97, -0.999_97, 1.0 / 32_768.0, -1.0 / 32_768.0, 0.9 / 32_768.0, 1.5, -1.5, 2.0, 1e9, -1e9, 3e38, f32::MIN_POSITIVE, 1e-45, f32::MAX, f32::MIN, f32::INFINITY, f32::NEG_INFINITY] {
        for bits in [f.to_bits().wrapping_sub(1), f.to_bits(), f.to_bits().wrapping_add(1)] {
            assert_eq!(float_to_i16(bits), want(bits), "{bits:#010x}");
        }
    }
    assert_eq!((float_to_i16(1.0f32.to_bits()), float_to_i16((-1.0f32).to_bits()), float_to_i16(0.5f32.to_bits())), (Some(32_767), Some(-32_768), Some(16_384)));
    assert_eq!((float_to_i16(f32::NAN.to_bits()), float_to_i16(0x7F80_0001), float_to_i16(0xFFFF_FFFF)), (None, None, None));
}

#[test]
fn each_format_reads_i_then_q() {
    let read = |format: Format, bytes: &[u8]| {
        let mut replay = Replay::<8, 16>::new(Settings::new::<8>(capture(format), 1).unwrap()).unwrap();
        let (half, mut out) = (format.sample_bytes() / 2, Vec::new());
        for raw in bytes.chunks(format.sample_bytes()) {
            out.push((format.component(&raw[..half]).0, format.component(&raw[half..]).0));
        }
        replay.push_bytes(bytes, |_| {});
        (out, replay.finish(|_| {}))
    };
    // 128 is zero for unsigned bytes
    let (samples, report) = read(Format::U8, &[128, 129, 0, 255, 127, 1]);
    assert_eq!(samples, [(0, 1), (-128, 127), (-1, -127)]);
    assert_eq!((report.samples, report.sum_i, report.sum_q, report.sum_i2, report.sum_q2, report.at_full_scale, report.full_scale), (3, -129, 1, 16_385, 32_259, 1, 127));
    let (samples, report) = read(Format::I8, &[0, 1, 0x80, 0x7F, 0xFF, 0x81]);
    assert_eq!(samples, [(0, 1), (-128, 127), (-1, -127)]);
    // -128 and 127 are the ends; -127 is one short of an end
    assert_eq!((report.samples, report.at_full_scale), (3, 1));
    // low byte first
    let (samples, report) = read(Format::I16Le, &[0x34, 0x12, 0xFF, 0xFF, 0x00, 0x80, 0xFF, 0x7F, 0x01, 0x80, 0xFE, 0x7F]);
    assert_eq!(samples, [(0x1234, -1), (i16::MIN, i16::MAX), (-32_767, 32_766)]);
    assert_eq!((report.samples, report.at_full_scale, report.full_scale), (3, 1, i16::MAX));
    let mut bytes = Vec::new();
    for f in [0.25f32, -0.25, 1.0, -1.0, f32::NAN, 0.5, 2.0, f32::NAN] {
        bytes.extend_from_slice(&f.to_le_bytes());
    }
    let (samples, report) = read(Format::F32Le, &bytes);
    assert_eq!(samples, [(8_192, -8_192), (i16::MAX, i16::MIN), (0, 16_384), (i16::MAX, 0)]);
    // two components were not numbers; two samples had a component at full scale or past it
    assert_eq!((report.samples, report.not_numbers, report.at_full_scale), (4, 2, 2));

    assert_eq!([Format::U8, Format::I8, Format::I16Le, Format::F32Le].map(Format::sample_bytes), [2, 2, 4, 8]);
    for (name, format) in [("u8", Format::U8), ("i8", Format::I8), ("i16le", Format::I16Le), ("f32le", Format::F32Le)] {
        assert_eq!(Format::from_name(name), Some(format));
    }
    assert_eq!((Format::from_name("I8"), Format::from_name("i16"), Format::from_name("")), (None, None, None));
}

#[test]
fn the_reports_figures_come_from_its_sums() {
    let empty = Report { full_scale: 127, ..Report::default() };
    assert_eq!((empty.dc_milli(), empty.level_dbfs10(), empty.i_over_q_db10(), empty.at_full_scale_ppm()), (None, None, None, None));

    // a tone at full scale: I and Q swing between the ends, their squares sum to full scale squared
    let mut tone = Report { full_scale: 100, ..Report::default() };
    for (i, q) in [(100, 0), (0, 100), (-100, 0), (0, -100), (60, 80), (-80, 60)] {
        tone.sample(i, q);
    }
    assert_eq!((tone.samples, tone.sum_i, tone.sum_q, tone.sum_i2, tone.sum_q2), (6, -20, 140, 30_000, 30_000));
    // at full scale: the largest value, or anything below its negative (a format's last step down)
    assert_eq!((tone.level_dbfs10(), tone.at_full_scale, tone.at_full_scale_ppm()), (Some(0), 2, Some(333_333)));
    assert_eq!(tone.dc_milli(), Some((-3_333, 23_333)));
    tone.sample(-101, 0);
    assert_eq!(tone.at_full_scale, 3);

    // Half the amplitude is 6 dB down; an offset is not taken for a difference in gain.
    let mut half = Report { full_scale: 1_000, ..Report::default() };
    for k in 0..1_000 {
        let s = if k % 2 == 0 { 1 } else { -1 };
        half.sample(300 + s * 400, -50 + s * 200);
    }
    assert_eq!(half.dc_milli(), Some((300_000, -50_000)));
    // 6.02 dB. Each conversion to decibels is good to a tenth, so a difference of two
    // of them is good to two tenths.
    assert_eq!(half.i_over_q_db10(), Some(61));
    // (400² + 200² + 300² + 50²) / 1000² is 0.2925: 5.3 dB down
    assert_eq!(half.level_dbfs10(), Some(-53));
    assert_eq!(half.at_full_scale, 0);

    // a branch that is dead gives no ratio
    let mut dead = Report { full_scale: 127, ..Report::default() };
    for k in 0..10 {
        dead.sample(k, 7);
    }
    assert_eq!(dead.i_over_q_db10(), None);
    // sums past 32 bits are still turned into decibels: 10 log10(2^40) is 120.4
    assert_eq!((db10(1 << 40), db10(1), db10(1_000_000)), (1_204, 0, 600));
}

#[test]
fn a_setup_that_cannot_work_is_refused() {
    use iq_spectrum::ConfigError;
    let c = capture(Format::I8);
    assert_eq!(Settings::new::<100>(c, 1).err(), Some(Error::Spectrum(ConfigError::FrameLength)));
    assert_eq!(Settings::new::<256>(Capture { sample_rate_hz: 100, ..c }, 1).err(), Some(Error::Spectrum(ConfigError::SampleRate)));
    assert_eq!(Settings::new::<256>(Capture { centre_hz: 1_000_000, ..c }, 1).err(), Some(Error::Spectrum(ConfigError::Centre)));
    assert_eq!(Settings::framed::<256>(c, 1, 0, Window::Hann).err(), Some(Error::Spectrum(ConfigError::Hop)));
    assert_eq!(Settings::framed::<256>(c, 1, 257, Window::Hann).err(), Some(Error::Spectrum(ConfigError::Hop)));
    // settings made for one frame length do not fit another, and the pipeline's own are checked
    let good = Settings::new::<256>(c, 1).unwrap();
    assert!(Replay::<256, 256>::new(good).is_ok());
    assert_eq!(Replay::<256, 256>::new(Settings { hop: 0, ..good }).err(), Some(Error::Spectrum(ConfigError::Hop)));
    let mut bad = good;
    bad.pipeline.window_us = 0;
    assert_eq!(Replay::<256, 256>::new(bad).err(), Some(Error::Pipeline));

    // The shortest burst is 192 µs whatever the frame period, and never fewer than three frames.
    let frames = |rate: u32| {
        let s = Settings::new::<256>(Capture { sample_rate_hz: rate, centre_hz: 2_440_000_000, ..c }, 1).unwrap();
        (s.pipeline.spectrum.frame_us, s.pipeline.spectrum.min_frames, s.pipeline.spectrum.min_duration_us, s.hop, s.pipeline.sensor_id, s.pipeline.clock_uncertainty_us)
    };
    assert_eq!(frames(8_000_000), (32, 3, 192, 256, 1, 0));
    assert_eq!(frames(4_000_000), (64, 3, 192, 256, 1, 0));
    assert_eq!(frames(2_000_000), (128, 3, 192, 256, 1, 0));
    assert_eq!(frames(20_000_000), (13, 3, 192, 256, 1, 0));
    assert_eq!(frames(80_000_000), (3, 3, 192, 256, 1, 0));

    // geometry the caller wrote into the pipeline's settings does not survive
    let mut odd = good;
    odd.pipeline.spectrum.first_bin_hz = 1;
    odd.pipeline.spectrum.bin_hz = 1;
    odd.pipeline.spectrum.frame_us = 1;
    assert_eq!(Replay::<256, 256>::new(odd).unwrap().geometry(), (862_400_000, 31_250, 32));
}

#[test]
fn any_bytes_in_any_format_cut_anywhere_are_read_without_a_fault() {
    let mut state = 0x5EED_u64;
    let mut next = move || {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as u32
    };
    for round in 0..400 {
        let format = [Format::U8, Format::I8, Format::I16Le, Format::F32Le][round % 4];
        let len = next() as usize % 5_000;
        let bytes: Vec<u8> = (0..len).map(|_| if round % 3 == 0 { [0x00, 0x7F, 0x80, 0xFF][next() as usize % 4] } else { next() as u8 }).collect();
        let mut replay = Replay::<16, 32>::new(Settings::new::<16>(capture(format), 1).unwrap()).unwrap();
        let (mut at, mut events) = (0, 0u32);
        while at < len {
            let piece = (1 + next() as usize % 97).min(len - at);
            replay.push_bytes(&bytes[at..at + piece], |_| events += 1);
            at += piece;
        }
        let report = replay.finish(|_| events += 1);
        let whole = (len / format.sample_bytes()) as u64;
        assert_eq!((report.samples, report.trailing_bytes as usize, report.frames, report.frames_refused), (whole, len % format.sample_bytes(), whole / 16, 0));
        assert!(report.not_numbers <= 2 * whole && (format == Format::F32Le || report.not_numbers == 0));
        assert_eq!(replay.duration_us(), whole * 1_000_000 / 8_000_000);
        // nothing is left over for a second recording's worth of bytes to trip on
        assert_eq!(replay.finish(|_| {}).trailing_bytes, 0);
    }
}

#[test]
fn each_windows_report_is_added_into_the_recordings() {
    use spectrum_ingest::{WindowRef, WindowReport};
    let window = |seq: u32, length_us: u32, floor_db10: i16| {
        Event::Window(WindowReport {
            window: WindowRef { seq, start_us: seq as u64 * 400_000, length_us },
            frames: 12_500,
            mean_level_db10: 0,
            floor_db10,
            bursts: 10 + seq as u16,
            groups: 1,
            unassigned: 2,
            detections: 1,
            too_short: 3,
            carriers: 4,
            lost: 5,
            set_aside: 6,
            occupied_spans: 0,
            steady: 0,
            periodic: 0,
        })
    };
    let mut report = Report::default();
    assert_eq!(report.floor_db10, None);
    // the floor falls, rises and falls again; one window ends early and the last is cut off
    for (seq, length, floor) in [(0, 400_000, 300), (1, 400_000, 280), (2, 150_000, 310), (3, 400_000, 290), (4, 399_999, 295)] {
        report.event(&window(seq, length, floor), 866_400_000, 400_000);
    }
    assert_eq!((report.windows, report.short_windows, report.floor_db10), (5, 2, Some((280, 310))));
    assert_eq!((report.bursts, report.unassigned, report.too_short, report.carriers, report.lost, report.set_aside), (60, 10, 15, 20, 25, 30));
    assert_eq!(report.firings, [0; SOURCES]);
}

fn found<const E: usize>(score: &Score<E>) -> Vec<Found> {
    score.found().map(|(_, f)| f).collect()
}

#[test]
fn a_window_counts_for_a_statement_only_if_it_lies_wholly_inside_it() {
    let said = Expected { source: ELRS, from_us: 1_000, until_us: 2_000, band_hz: None };
    // (window, what it is to the statement)
    let mut score = Score::<1>::new(&[said]).unwrap();
    for (start, end) in [(0, 500), (500, 1_000), (900, 1_100), (1_000, 1_400), (1_400, 2_000), (1_900, 2_100), (2_000, 2_400), (0, 3_000)] {
        score.firing(ELRS, (0, u64::MAX));
        score.window(start, end);
    }
    // two inside; three that it begins or ends in, or that hold all of it; three that do not meet it
    assert_eq!(found(&score), [Found { windows: 2, fired: 2, first_fired_us: Some(1_400) }]);
    assert_eq!((score.edge_windows, score.quiet_windows, score.quiet_us), (3, 3, 1_400));
    // a firing in a window that meets the stretch is accounted for; in a quiet one it is not
    assert_eq!(score.unaccounted, [0, 0, 3, 0, 0, 0]);
    assert_eq!(score.not_scored, 0);
}

#[test]
fn a_firing_is_accounted_for_by_rule_band_and_window() {
    let said = [
        Expected { source: ELRS, from_us: 0, until_us: 1_000, band_hz: Some((2_400, 2_480)) },
        Expected { source: HOPPER, from_us: 0, until_us: 1_000, band_hz: None },
        Expected { source: ELRS, from_us: 2_000, until_us: 3_000, band_hz: Some((860, 870)) },
    ];
    let mut score = Score::<4>::new(&said).unwrap();
    // window 1: the right rule on a band that meets the stated one at its edge, and a
    // second firing of it, which is one window fired and no more
    score.firing(ELRS, (2_480, 2_500));
    score.firing(ELRS, (2_400, 2_410));
    score.window(0, 400);
    // window 2: the right rule on another band, and a hopper anywhere
    score.firing(ELRS, (2_481, 2_500));
    score.firing(HOPPER, (5, 6));
    score.window(400, 800);
    // window 3: nothing fired
    score.window(800, 1_000);
    // window 4, where nothing was said: a firing held since the last report is this window's
    score.firing(ELRS, (2_400, 2_480));
    score.firing(Source::SteadyEmitter, (1, 2));
    score.window(1_000, 2_000);
    // window 5: the band of the first statement at the time of the third
    score.firing(ELRS, (2_400, 2_480));
    score.firing(ELRS, (0, 860));
    score.window(2_000, 3_000);

    assert_eq!(
        found(&score),
        [Found { windows: 3, fired: 1, first_fired_us: Some(400) }, Found { windows: 3, fired: 1, first_fired_us: Some(800) }, Found { windows: 1, fired: 1, first_fired_us: Some(3_000) }]
    );
    assert_eq!(score.found().map(|(x, _)| x).collect::<Vec<_>>(), said);
    // the off-band firing of window 2, the two of window 4, the off-band one of window 5
    assert_eq!(score.unaccounted, [0, 0, 3, 0, 1, 0]);
    assert_eq!((score.quiet_windows, score.quiet_us, score.edge_windows), (1, 1_000, 0));
}

#[test]
fn statements_that_cannot_be_and_more_firings_than_can_be_held() {
    let ok = Expected { source: ELRS, from_us: 5, until_us: 5, band_hz: Some((7, 7)) };
    assert!(Score::<1>::new(&[ok]).is_some());
    assert!(Score::<1>::new(&[ok, ok]).is_none());
    assert!(Score::<1>::new(&[Expected { until_us: 4, ..ok }]).is_none());
    assert!(Score::<1>::new(&[Expected { band_hz: Some((7, 6)), ..ok }]).is_none());
    assert!(Score::<0>::new(&[]).is_some());

    let mut score = Score::<1>::new(&[]).unwrap();
    for _ in 0..30 {
        score.firing(HOPPER, (0, 1));
    }
    score.window(0, 10);
    assert_eq!((score.unaccounted[slot(HOPPER)], score.not_scored), (24, 6));
    // the next window starts with nothing held
    score.window(10, 20);
    assert_eq!((score.unaccounted[slot(HOPPER)], score.not_scored, score.quiet_windows), (24, 6, 2));
    assert_eq!([Source::RemoteId, Source::DjiDroneId, ELRS, HOPPER, Source::SteadyEmitter, Source::PeriodicEmitter].map(slot), [0, 1, 2, 3, 4, 5]);
}

/// Samples for the tests of the correction: two branches made alike (the same spread,
/// nothing in common), then spoilt as a receiver would: `leak_pct` of I added to Q, Q
/// times `gain_pct` over 100, and an offset on each.
fn spoilt(n: u32, leak_pct: i32, gain_pct: i32, dc: (i32, i32)) -> Vec<[i16; 2]> {
    let mut x = 0x0123_4567_89AB_CDEFu64;
    let mut next = || {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((x >> 40) % 4_001) as i32 - 2_000
    };
    (0..n)
        .map(|_| {
            let (i, q) = (next(), next());
            [(i + dc.0) as i16, ((q * 100 + leak_pct * i) * gain_pct / 10_000 + dc.1) as i16]
        })
        .collect()
}

fn report_of(samples: &[[i16; 2]]) -> Report {
    let mut report = Report { full_scale: i16::MAX, ..Report::default() };
    samples.iter().for_each(|s| report.sample(s[0], s[1]));
    report
}

/// The two branches' spread about their means and what they have in common, per sample.
fn spread(samples: &[[i16; 2]]) -> (i64, i64, i64) {
    let n = samples.len() as i64;
    let sum = |f: &dyn Fn(i64, i64) -> i64| samples.iter().map(|s| f(s[0] as i64, s[1] as i64)).sum::<i64>();
    let (si, sq) = (sum(&|i, _| i), sum(&|_, q| q));
    ((sum(&|i, _| i * i) - si * si / n) / n, (sum(&|_, q| q * q) - sq * sq / n) / n, (sum(&|i, q| i * q) - si * sq / n) / n)
}

#[test]
fn a_correction_of_nothing_changes_no_sample() {
    for i in (i16::MIN..=i16::MAX).step_by(257).chain([i16::MAX, -1, 0, 1]) {
        for q in (i16::MIN..=i16::MAX).step_by(251).chain([i16::MAX, -1, 0, 1]) {
            assert_eq!(Correction::NONE.apply(i, q), ([i, q], false));
        }
    }
}

#[test]
fn the_correction_makes_spoilt_branches_alike_again() {
    // (how much of I was added to Q in percent, Q's gain in percent, offsets)
    for (leak, gain, dc) in [(0, 100, (0, 0)), (0, 50, (0, 0)), (0, 200, (0, 0)), (25, 100, (0, 0)), (-40, 80, (300, -700)), (100, 13, (-5_000, 9_000)), (-150, 120, (1_000, 1_000))] {
        let samples = spoilt(20_000, leak, gain, dc);
        let report = report_of(&samples);
        let c = report.correction().unwrap_or_else(|| panic!("{leak} {gain}: none"));
        // what was put in comes out: to a part in fifty, from 20,000 samples
        let (leak_q16, gain_q16) = (leak as i64 * 65_536 / 100 * gain as i64 / 100, 65_536 * 100 / gain as i64);
        assert!((c.leak_q16 as i64 - leak_q16).abs() <= 1_311 * gain as i64 / 100 + 2, "{leak} {gain}: {c:?} for a leak of {leak_q16}");
        assert!((c.gain_q16 as i64 - gain_q16).abs() * 50 <= gain_q16, "{leak} {gain}: {c:?} for a gain of {gain_q16}");
        assert_eq!(Some(c.dc_milli), report.dc_milli());
        assert!((c.dc_milli.0 - dc.0 as i64 * 1_000).abs() < 30_000, "{c:?}");

        let mut held = 0;
        let corrected: Vec<[i16; 2]> = samples.iter().map(|s| c.apply(s[0], s[1])).inspect(|(_, h)| held += *h as u32).map(|(s, _)| s).collect();
        let (before, after) = (spread(&samples), spread(&corrected));
        assert_eq!(held, 0, "{leak} {gain}");
        // I is moved and never scaled; Q comes to I's spread, with nothing of I in it
        assert_eq!(after.0, before.0);
        assert!((after.0 - after.1).abs() * 1_000 <= after.0, "{leak} {gain}: {before:?} to {after:?}");
        assert!(after.2.abs() * 1_000 <= after.0, "{leak} {gain}: {before:?} to {after:?}");
        let means = report_of(&corrected).dc_milli().unwrap();
        assert!(means.0.abs() <= 500 && means.1.abs() <= 600, "{leak} {gain}: {means:?}");
    }
}

#[test]
fn no_correction_is_stated_where_there_is_nothing_to_go_by() {
    let alike = spoilt(1_000, 0, 100, (0, 0));
    assert!(report_of(&alike).correction().is_some());
    assert_eq!(report_of(&[]).correction(), None);
    // two samples always lie on one line: one branch is then a copy of the other
    assert_eq!((report_of(&alike[..1]).correction(), report_of(&alike[..2]).correction()), (None, None));
    assert!(report_of(&alike[..3]).correction().is_some_and(|c| c != Correction::NONE));
    // a branch with nothing in it, either one
    let flat = |which: usize| alike.iter().map(|s| if which == 0 { [7, s[1]] } else { [s[0], 7] }).collect::<Vec<_>>();
    assert_eq!((report_of(&flat(0)).correction(), report_of(&flat(1)).correction()), (None, None));
    // one branch a copy of the other, the right way up or turned over: nothing of its own
    let copy = |sign: i16| alike.iter().map(|s| [s[0], sign * s[0]]).collect::<Vec<_>>();
    assert_eq!((report_of(&copy(1)).correction(), report_of(&copy(-1)).correction()), (None, None));
    // Q's gain against I from an eighth to eight, and no further
    let gain = |pct: i32| report_of(&spoilt(20_000, 0, pct, (0, 0))).correction().map(|c| c.gain_q16);
    assert_eq!((gain(12), gain(820)), (None, None));
    assert!(gain(13).is_some_and(|g| g > 7 * ONE_Q16 && g <= 8 * ONE_Q16) && gain(780).is_some_and(|g| (ONE_Q16 / 8..ONE_Q16 / 7).contains(&g)), "{:?} {:?}", gain(13), gain(780));
    // no more of I in Q than twice I
    let leak = |pct: i32| report_of(&spoilt(20_000, pct, 100, (0, 0))).correction().map(|c| c.leak_q16);
    assert_eq!((leak(205), leak(-205)), (None, None));
    assert!(leak(195).is_some_and(|l| l > 0) && leak(-195).is_some_and(|l| l < 0));
}

#[test]
fn the_same_recording_many_times_over_gives_the_same_correction() {
    // Sums as long as a recording of hours makes them: the figures are ratios, and
    // the sums are made shorter before they are multiplied.
    let once = report_of(&spoilt(20_000, -40, 80, (300, -700)));
    let c = once.correction().unwrap();
    let times = |k: u64| Report {
        samples: once.samples * k,
        sum_i: once.sum_i * k as i64,
        sum_q: once.sum_q * k as i64,
        sum_i2: once.sum_i2 * k as u128,
        sum_q2: once.sum_q2 * k as u128,
        sum_iq: once.sum_iq * k as i128,
        ..once
    };
    // 82 million samples; 21 million million, a month at 8 MS/s; and 250,000 times that
    for k in [1 << 12, 1 << 30, 1 << 38] {
        let many = times(k).correction().unwrap();
        assert_eq!(many.dc_milli, c.dc_milli);
        assert!((many.leak_q16 - c.leak_q16).abs() <= 1 && many.gain_q16.abs_diff(c.gain_q16) <= 1, "{k}: {many:?} for {c:?}");
    }
    // past what the arithmetic holds, none is stated, and nothing stops
    let full = Report { samples: u64::MAX, sum_i: i64::MAX, sum_q: i64::MIN, sum_i2: u128::MAX, sum_q2: u128::MAX, sum_iq: i128::MIN, ..once };
    assert_eq!((full.correction(), Report { sum_i2: 1, sum_q2: 1, sum_iq: i128::MAX, ..full }.correction()), (None, None));
}

#[test]
fn a_corrected_sample_that_does_not_fit_is_held_at_the_edge_and_counted() {
    let eight = Correction { gain_q16: 8 * ONE_Q16, ..Correction::NONE };
    assert_eq!(eight.apply(100, 4_095), ([100, 32_760], false));
    assert_eq!(eight.apply(100, 4_096), ([100, i16::MAX], true));
    assert_eq!(eight.apply(100, -4_096), ([100, i16::MIN], false));
    assert_eq!(eight.apply(100, -4_097), ([100, i16::MIN], true));
    let moved = Correction { dc_milli: (-1_000, 1_000), ..Correction::NONE };
    assert_eq!(moved.apply(i16::MAX, i16::MIN), ([i16::MAX, i16::MIN], true));
    assert_eq!(moved.apply(i16::MAX - 1, i16::MIN + 1), ([i16::MAX, i16::MIN], false));
    // a part of a count is rounded to the nearest whole one, a half upward
    let part = |milli: i64, i: i16| Correction { dc_milli: (milli, 0), ..Correction::NONE }.apply(i, 0).0[0];
    assert_eq!([part(400, 0), part(500, 0), part(600, 0), part(-400, 0), part(-500, 0), part(-600, 0), part(1_500, 10)], [0, 0, -1, 0, 1, 1, 9]);
    // I's part is taken out of Q before the gain, and I's own offset before that
    let both = Correction { dc_milli: (10_000, -20_000), leak_q16: ONE_Q16 as i32 / 2, gain_q16: 2 * ONE_Q16 };
    assert_eq!(both.apply(110, 30), ([100, 0], false));
    assert_eq!(both.apply(110, 31), ([100, 2], false));
    assert_eq!(both.apply(-90, -70), ([-100, 0], false));

    // through the reader: the report counts them, and its sums stay those of what was read
    let settings = Settings { correction: Some(eight), ..Settings::new::<256>(capture(Format::I16Le), 1).unwrap() };
    let mut replay = Box::new(Replay::<256, 16>::new(settings).unwrap());
    let bytes: Vec<u8> = [[1i16, 4_095], [2, 4_096], [3, -4_097], [4, 0]].iter().flatten().flat_map(|v| v.to_le_bytes()).collect();
    replay.push_bytes(&bytes, |_| {});
    let report = replay.finish(|_| {});
    assert_eq!((report.samples, report.corrected_held, report.sum_i, report.sum_q, report.sum_iq), (4, 2, 10, 4_094, 4_095 + 2 * 4_096 - 3 * 4_097));
}

#[test]
fn what_is_the_same_in_both_branches_on_air_gives_a_correction_that_is_wrong() {
    // Something on the tuned frequency that swings along one line: the same in I and
    // in Q, as strong as the noise. The receiver's branches are alike. The correction
    // takes half of I out of Q, and nothing here can tell that it should not.
    let noise = spoilt(20_000, 0, 100, (0, 0));
    let mut x = 77u64;
    let on_air: Vec<[i16; 2]> = noise
        .iter()
        .map(|s| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let swing = ((x >> 40) % 4_001) as i16 - 2_000;
            [s[0] + swing, s[1] + swing]
        })
        .collect();
    let c = report_of(&on_air).correction().unwrap();
    assert!((c.leak_q16 - ONE_Q16 as i32 / 2).abs() < 1_400, "{c:?}");
    // √(4/3) = 1.155
    assert!((c.gain_q16 as i64 - 75_674).abs() < 1_500, "{c:?}");
}

/// A steady and a periodic emitter found at `centre_hz`, `width_hz` wide.
fn found_at(centre_hz: u64, width_hz: u32) -> [Event; 2] {
    use spectrum_ingest::{PeriodicDetection, SteadyDetection};
    use steady_detector::{Confidence, Periodic, Steady};
    let from = rf_evidence::Provenance { sensor_id: 1, rx_time_us: 0, time_uncertainty_us: 0 };
    let steady = Steady { window_start_us: 0, first_seen_us: 0, centre_hz, width_hz, level_db10: 200, duty_pct: 100, steady_windows: 3, confidence: Confidence::Low, plan: None };
    let periodic = Periodic { window_start_us: 0, first_seen_us: 0, centre_hz, width_hz, level_db10: 200, duty_pct: 50, period_us: 10_000, starts: 9, periodic_windows: 3, confidence: Confidence::Low, plan: None };
    [
        Event::Steady(SteadyDetection { found: steady, evidence: rf_evidence::from_steady(&steady, from) }),
        Event::Periodic(PeriodicDetection { found: periodic, evidence: rf_evidence::from_periodic(&periodic, from) }),
    ]
}

#[test]
fn what_the_pipeline_found_is_counted_by_kind_and_by_whether_it_lies_over_the_centre() {
    let mut report = Report::default();
    // 100 kHz wide: over the tuned frequency up to 50 kHz from it
    for centre in [866_400_000, 866_450_000, 866_450_001] {
        for event in found_at(centre, 100_000) {
            report.event(&event, 866_400_000, 400_000);
        }
    }
    assert_eq!((report.fired(Source::SteadyEmitter), report.fired(Source::PeriodicEmitter), report.firings_at_centre), (3, 3, 4));
    let floor = spectrum_ingest::Reception { low_hz: 0, high_hz: 0, floor_db10: 0, since_us: 0, at_us: 0 };
    for event in [Event::ReceptionDegraded(floor), Event::ReceptionRestored(floor), Event::ReceptionDegraded(floor)] {
        report.event(&event, 866_400_000, 400_000);
    }
    assert_eq!((report.reception_degraded, report.reception_restored), (2, 1));
}

#[test]
fn an_emitter_meets_a_stated_band_with_half_its_width_on_either_side() {
    for (at, source) in [Source::SteadyEmitter, Source::PeriodicEmitter].into_iter().enumerate() {
        for (centre, fired) in [(949, 0), (950, 1), (2_050, 1), (2_051, 0)] {
            let mut score = Score::<1>::new(&[Expected { source, from_us: 0, until_us: 1_000, band_hz: Some((1_000, 2_000)) }]).unwrap();
            score.on_event(&found_at(centre, 100)[at]);
            score.window(0, 1_000);
            assert_eq!(found(&score)[0].fired, fired, "{source:?} at {centre}");
        }
    }
}

#[test]
fn a_recording_of_zeros_or_with_a_dead_branch_has_no_level_and_no_ratio() {
    let mut zeros = Report { full_scale: 127, ..Report::default() };
    zeros.sample(0, 0);
    assert_eq!((zeros.level_dbfs10(), zeros.at_full_scale_ppm()), (None, Some(0)));
    let mut no_scale = Report::default();
    no_scale.sample(5, 5);
    assert_eq!(no_scale.level_dbfs10(), None);
    let mut dead = Report { full_scale: 127, ..Report::default() };
    for k in 0..10 {
        dead.sample(7, k);
    }
    assert_eq!(dead.i_over_q_db10(), None);
}

#[test]
fn a_reader_of_drone_broadcasts_counts_what_was_no_number_and_what_was_left_over() {
    let mut ids = Box::new(broadcasts::DroneIds::new(Capture { sample_rate_hz: dji_droneid_signal::burst::RATE_HZ, ..capture(Format::F32Le) }, None).unwrap());
    let bytes: Vec<u8> = [f32::NAN, 0.0, 0.0, f32::NAN, f32::NAN, f32::NAN].iter().flat_map(|f| f.to_le_bytes()).collect();
    ids.push_bytes(&bytes, |_| panic!("no burst"));
    assert_eq!((ids.counts().samples, ids.counts().not_numbers, ids.trailing_bytes()), (3, 4, 0));
    ids.push_bytes(&bytes[..5], |_| panic!("no burst"));
    assert_eq!((ids.counts().samples, ids.trailing_bytes()), (3, 5));
}

#[test]
fn the_frames_in_which_the_whole_band_rose_are_counted_if_asked_for() {
    // noise of 10 counts either way, and three frames of it four times as strong
    let mut x = 7u32;
    let mut bytes = Vec::new();
    for n in 0..200 * 256 {
        let times = if (150 * 256..153 * 256).contains(&n) { 4 } else { 1 };
        for _ in 0..2 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            bytes.push(((((x >> 16) % 21) as i8 - 10) * times) as u8);
        }
    }
    let passed = |rise: i16| {
        let mut settings = Settings::new::<256>(capture(Format::I8), 1).unwrap();
        settings.pipeline.spectrum.band_rise_db10 = rise;
        let mut replay = Box::new(Replay::<256, 256>::new(settings).unwrap());
        replay.push_bytes(&bytes, |_| {});
        replay.finish(|_| {}).passed_over
    };
    assert_eq!((passed(0), passed(60)), (0, 3));
}
