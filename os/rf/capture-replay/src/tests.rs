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
