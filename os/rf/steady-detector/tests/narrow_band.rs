// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The narrow set-up on made-up spectra of the 863 to 870 MHz band (backlog U-2).
//!
//! It shows the arithmetic: which spans form, which rule fires, and which band of
//! `band-plan` a span is named by. It shows nothing about a receiver. The levels, the
//! noise and every emitter are written by hand, and the thresholds were chosen on them.

use steady_detector::{Config, Detector, Event, Span, NARROW_MAX_WIDTH_HZ};

/// 560 bins of 12.5 kHz from 863 MHz: the whole band. Bin 0 is centred 6.25 kHz above
/// its start. A frame every 400 µs; a window is 1000 frames, 400 ms.
const BINS: usize = 560;
const BIN_HZ: u32 = 12_500;
const BAND_HZ: u64 = 863_000_000;
const FRAME_US: u32 = 400;
const WINDOW: u64 = 1_000;

fn narrow() -> Config {
    Config::narrow(BAND_HZ + BIN_HZ as u64 / 2, BIN_HZ, FRAME_US)
}

/// The bin a frequency lies in.
fn bin(hz: u64) -> usize {
    ((hz - BAND_HZ) / BIN_HZ as u64) as usize
}

/// Numbers that look random and are the same on every machine.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }
}

/// `windows` windows of noise at 40.0 dB ± 2 with `add(frame, bin)` on top, through a
/// detector of `cfg`. Tenths of a decibel.
fn run(cfg: Config, windows: u64, add: impl Fn(u64, usize) -> i16) -> Vec<Event> {
    let mut det = Detector::<BINS, 8>::new(cfg).unwrap();
    let mut rng = Lcg(7);
    let mut out = Vec::new();
    let mut frame = [0i16; BINS];
    for n in 0..windows * WINDOW {
        for (at, level) in frame.iter_mut().enumerate() {
            *level = 380 + rng.next(41) as i16 + add(n, at);
        }
        det.push_frame(n * FRAME_US as u64, &frame, |e| out.push(e)).unwrap();
    }
    out
}

fn spans(events: &[Event]) -> Vec<Span> {
    events.iter().filter_map(|e| if let Event::Span(s) = e { Some(*s) } else { None }).collect()
}

fn fired(events: &[Event]) -> (usize, usize) {
    (events.iter().filter(|e| matches!(e, Event::Detection(_))).count(), events.iter().filter(|e| matches!(e, Event::Periodic(_))).count())
}

/// What `band-plan` calls the place a span lies in: the narrowest band that holds it.
fn band_of(centre_hz: u64, width_hz: u32) -> Option<&'static band_plan::Band> {
    band_plan::containing(centre_hz, width_hz as u64).next()
}

/// A carrier 25 kHz wide held on 868.65 MHz, 20 dB over the noise.
fn held(_frame: u64, at: usize) -> i16 {
    if (bin(868_637_500)..=bin(868_650_000)).contains(&at) { 200 } else { 0 }
}

#[test]
fn the_narrow_set_up_states_its_widths_in_bins() {
    let cfg = narrow();
    assert_eq!((cfg.min_width_hz, cfg.merge_hz, cfg.max_width_hz), (12_500, 25_000, NARROW_MAX_WIDTH_HZ));
    assert_eq!((cfg.centre_tolerance_hz, cfg.width_tolerance_hz, cfg.plan_tolerance_hz), (25_000, 50_000, 25_000));
    // every other figure is the wide set-up's
    let wide = Config::new(cfg.first_bin_hz, BIN_HZ, FRAME_US);
    assert_eq!(Config { merge_hz: wide.merge_hz, min_width_hz: wide.min_width_hz, max_width_hz: wide.max_width_hz, centre_tolerance_hz: wide.centre_tolerance_hz, width_tolerance_hz: wide.width_tolerance_hz, plan_tolerance_hz: wide.plan_tolerance_hz, ..cfg }, wide);
    assert_eq!(wide.window_frames as u64, WINDOW);
    // it is a set-up a detector takes, for bins from 1 kHz to wider than its own upper width
    for bin_hz in [1_000, 6_250, 12_500, 25_000, 2_000_000] {
        let cfg = Config::narrow(BAND_HZ, bin_hz, FRAME_US);
        assert!(cfg.min_width_hz <= cfg.max_width_hz);
        assert!(Detector::<BINS, 8>::new(cfg).is_ok(), "{bin_hz}");
    }
}

#[test]
fn a_carrier_held_in_an_alarm_slice_fires_and_is_named_by_its_band() {
    let events = run(narrow(), 6, held);
    let seen = spans(&events);
    // one span a window, and nothing else in the band
    assert_eq!(seen.len(), 6);
    for s in &seen {
        assert_eq!((s.centre_hz, s.width_hz, s.clipped), (868_650_000, 25_000, false));
        let band = band_of(s.centre_hz, s.width_hz).expect("the span lies in a band of the table");
        assert_eq!((band.low_hz, band.high_hz, band.service, band.duty_limit_pm), (868_600_000, 868_700_000, band_plan::Service::Alarm, Some(10)));
    }
    // not measured in the window it appears in, on air for all of every window after
    assert_eq!(seen.iter().map(|s| s.duty_pct).collect::<Vec<_>>(), [None, Some(100), Some(100), Some(100), Some(100), Some(100)]);
    // the rule fires from the third window it was measured steady in, and says only that
    let firings: Vec<_> = events.iter().filter_map(|e| if let Event::Detection(d) = e { Some(*d) } else { None }).collect();
    assert_eq!(firings.iter().map(|d| d.steady_windows).collect::<Vec<_>>(), [3, 4, 5]);
    assert!(firings.iter().all(|d| (d.centre_hz, d.width_hz, d.duty_pct, d.plan) == (868_650_000, 25_000, 100, None)));
    assert_eq!(fired(&events).1, 0);
}

#[test]
fn the_wide_set_up_does_not_see_the_same_carrier() {
    let wide = Config::new(narrow().first_bin_hz, BIN_HZ, FRAME_US);
    let events = run(wide, 6, held);
    assert_eq!((spans(&events).len(), fired(&events)), (0, (0, 0)));
}

#[test]
fn a_sensor_that_sends_for_20_ms_every_2_s_forms_no_span() {
    // 20 dB over the noise for 50 frames in every 5000: one frame in a hundred
    let sensor = |frame: u64, at: usize| if (bin(868_300_000)..=bin(868_312_500)).contains(&at) && frame % 5_000 < 50 { 200 } else { 0 };
    let events = run(narrow(), 10, sensor);
    assert_eq!((spans(&events).len(), fired(&events)), (0, (0, 0)));
}

#[test]
fn a_device_on_air_about_two_fifths_of_the_time_at_no_fixed_period_is_a_span_and_fires_nothing() {
    // on or off for stretches of 40 frames, drawn once from the fixed sequence: two in five on
    let mut rng = Lcg(99);
    let stretches: Vec<bool> = (0..8 * WINDOW / 40).map(|_| rng.next(5) < 2).collect();
    let device = move |frame: u64, at: usize| if (bin(869_500_000)..=bin(869_512_500)).contains(&at) && stretches[(frame / 40) as usize] { 200 } else { 0 };
    let events = run(narrow(), 8, device);
    let seen = spans(&events);
    assert_eq!(seen.len(), 8);
    for s in &seen[1..] {
        let duty = s.duty_pct.expect("measured from its second window");
        // 25 stretches a window, each on with a chance of two in five: the share moves from window to window
        assert!((20..=65).contains(&duty), "{duty}");
        assert_eq!(s.period_us, None);
        // 869.4 to 869.65 MHz is a general slice: the table states no limit for it
        assert_eq!(band_of(s.centre_hz, s.width_hz).map(|b| (b.low_hz, b.duty_limit_pm)), Some((869_400_000, None)));
    }
    assert_eq!(fired(&events), (0, 0));
}

#[test]
fn carriers_three_bins_apart_are_two_spans_and_two_bins_apart_are_one() {
    let pair = |gap_bins: usize| move |_frame: u64, at: usize| {
        let first = bin(868_650_000);
        if at == first || at == first + gap_bins + 1 { 200 } else { 0 }
    };
    // a gap of three bins, 37.5 kHz, is wider than what is bridged
    let apart = spans(&run(narrow(), 2, pair(3)));
    assert_eq!(apart.iter().filter(|s| s.window_start_us == 0).map(|s| (s.centre_hz, s.width_hz)).collect::<Vec<_>>(), [(868_656_250, 12_500), (868_706_250, 12_500)]);
    // the second of them lies in the next slice, which is not an alarm slice
    assert_eq!(band_of(868_706_250, 12_500).map(|b| b.service), Some(band_plan::Service::ShortRange));
    // a gap of two bins, 25 kHz, is bridged: one span across both, still inside the alarm slice
    let joined = spans(&run(narrow(), 2, pair(2)));
    assert_eq!(joined.iter().filter(|s| s.window_start_us == 0).map(|s| (s.centre_hz, s.width_hz)).collect::<Vec<_>>(), [(868_675_000, 50_000)]);
    assert_eq!(band_of(868_675_000, 50_000).map(|b| b.service), Some(band_plan::Service::Alarm));
}

/// The windows-in-a-row count of each span of each window, in order of frequency.
fn followed(events: &[Event]) -> Vec<Vec<u16>> {
    let seen = spans(events);
    let mut starts: Vec<u64> = seen.iter().map(|s| s.window_start_us).collect();
    starts.dedup();
    starts.iter().map(|at| seen.iter().filter(|s| s.window_start_us == *at).map(|s| s.windows).collect()).collect()
}

#[test]
fn a_carrier_is_followed_while_it_moves_two_bins_a_window_and_not_three() {
    let moving = |step_bins: usize| move |frame: u64, at: usize| if at == bin(868_100_000) + step_bins * (frame / WINDOW) as usize { 200 } else { 0 };
    assert_eq!(followed(&run(narrow(), 4, moving(2))), [[1], [2], [3], [4]]);
    assert_eq!(followed(&run(narrow(), 4, moving(3))), [[1], [1], [1], [1]]);
}

#[test]
fn a_carrier_is_followed_while_it_widens_four_bins_a_window_and_not_six() {
    // it widens to both sides, so its centre stays
    let widening = |side_bins: usize| move |frame: u64, at: usize| {
        let reach = side_bins * (frame / WINDOW) as usize;
        if at.abs_diff(bin(868_100_000)) <= reach { 200 } else { 0 }
    };
    assert_eq!(followed(&run(narrow(), 4, widening(2))), [[1], [2], [3], [4]]);
    assert_eq!(followed(&run(narrow(), 4, widening(3))), [[1], [1], [1], [1]]);
}

#[test]
fn a_span_wider_than_the_narrow_set_up_rules_on_is_reported_and_never_fires() {
    // 1.25 MHz held for six windows: past the 1 MHz at which the wide set-up takes over
    let wide_carrier = |_frame: u64, at: usize| if (bin(865_000_000)..bin(866_250_000)).contains(&at) { 200 } else { 0 };
    let events = run(narrow(), 6, wide_carrier);
    assert_eq!(spans(&events).iter().map(|s| s.width_hz).collect::<Vec<_>>(), [1_250_000; 6]);
    assert_eq!(fired(&events), (0, 0));
    // one bin narrower than 1 MHz is ruled on
    let under = |_frame: u64, at: usize| if (bin(865_000_000)..bin(865_987_500)).contains(&at) { 200 } else { 0 };
    let events = run(narrow(), 6, under);
    assert_eq!(spans(&events)[0].width_hz, 987_500);
    assert_eq!(fired(&events), (3, 0));
}
