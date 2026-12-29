// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Made-up recordings through the whole chain. See `support/mod.rs` for what is in them.
//! This shows that bytes in a stated format reach the pipeline unchanged, and that the
//! report and the score count what happened. It says nothing about a receiver.

mod support;

use capture_replay::score::{Expected, Found, Score};
use capture_replay::{Capture, Format, Replay, Report, Settings};
use rf_evidence::Source;
use spectrum_ingest::Event;
use support::{Synth, CENTRE_HZ, RATE};

const BINS: usize = 256;
const SECOND: u64 = RATE as u64;

fn settings(format: Format) -> Settings {
    Settings::new::<BINS>(Capture { format, centre_hz: CENTRE_HZ, sample_rate_hz: RATE, start_us: 0 }, 7).unwrap()
}

/// A made-up recording through the chain as it is written.
fn run(synth: &Synth, format: Format) -> (Vec<Event>, Report) {
    let mut replay = Box::new(Replay::<BINS, 256>::new(settings(format)).unwrap());
    let mut events = Vec::new();
    synth.bytes(format, 50_000, |bytes| replay.push_bytes(bytes, |e| events.push(e)));
    let report = replay.finish(|e| events.push(e));
    (events, report)
}

/// The same, with a correction taken out of every sample first.
fn run_corrected(synth: &Synth, format: Format, correction: capture_replay::Correction) -> (Vec<Event>, Report) {
    let mut replay = Box::new(Replay::<BINS, 256>::new(Settings { correction: Some(correction), ..settings(format) }).unwrap());
    let mut events = Vec::new();
    synth.bytes(format, 50_000, |bytes| replay.push_bytes(bytes, |e| events.push(e)));
    let report = replay.finish(|e| events.push(e));
    (events, report)
}

/// The rule and what it measured, for each firing.
fn firings(events: &[Event]) -> Vec<(u64, Source, &'static str, u32, u8)> {
    events
        .iter()
        .filter_map(|e| if let Event::Detection(d) = e { d.evidence.emitter.map(|m| (d.window.start_us, d.evidence.source, m.domain, m.interval_us, m.hop_interval)) } else { None })
        .collect()
}

fn scored<const E: usize>(events: &[Event], expected: &[Expected]) -> Score<E> {
    let mut score = Score::<E>::new(expected).unwrap();
    for e in events {
        score.on_event(e);
    }
    score
}

#[test]
fn the_sine_the_recordings_are_made_with_is_within_a_fifth_of_a_percent() {
    let mut worst = 0.0f64;
    for k in 0..100_000u32 {
        let phase = k.wrapping_mul(42_949);
        let want = 1e6 * (phase as f64 / 4_294_967_296.0 * std::f64::consts::TAU).sin();
        worst = worst.max((support::sine(phase, 1_000_000) as f64 - want).abs());
    }
    assert!(worst < 2_000.0, "worst error {worst} in a million");
}

/// (window start in ms, rule, hop interval in packets) for each firing.
fn brief(events: &[Event]) -> Vec<(u64, Source, u8)> {
    firings(events).iter().map(|f| (f.0 / 1_000, f.1, f.4)).collect()
}

const ELRS: Source = Source::ElrsSignature;
const HOPPER: Source = Source::UnknownHopper;

#[test]
fn a_recording_of_a_link_is_found_where_it_was_said_to_be() {
    // Two seconds in signed bytes; the link on air from 0.4 s to 1.6 s.
    let synth = Synth::new(1, 2 * SECOND, Some((400_000, 1_600_000)));
    let (events, report) = run(&synth, Format::I8);

    // the rule, the plan, the packet interval and the hop cadence, in the three windows
    assert_eq!(firings(&events), [(400_000, ELRS, "EU868", 5_000, 4), (800_000, ELRS, "EU868", 5_000, 4), (1_200_000, ELRS, "EU868", 5_000, 4)]);

    // what the samples show
    assert_eq!((report.samples, report.trailing_bytes, report.not_numbers, report.at_full_scale), (16_000_000, 0, 0, 0));
    // no offset to speak of, 19 dB below full scale, the two branches alike
    assert_eq!((report.dc_milli(), report.level_dbfs10(), report.i_over_q_db10(), report.at_full_scale_ppm()), (Some((2, 3)), Some(-190), Some(0), Some(0)));
    // what the pipeline made of them: 240 packets in 240 bursts
    assert_eq!((report.frames, report.frames_refused, report.windows, report.short_windows), (62_500, 0, 5, 0));
    assert_eq!((report.bursts, report.unassigned, report.set_aside, report.carriers, report.lost), (240, 0, 0, 0, 0));
    assert_eq!((report.fired(ELRS), report.fired(HOPPER), report.firings.iter().sum::<u32>()), (3, 0, 3));
    assert_eq!((report.spans, report.spans_at_centre, report.firings_at_centre, report.reception_degraded), (0, 0, 0, 0));
    assert_eq!(report.floor_db10, Some((359, 360)));

    // Held against what was said: three windows lay inside the stretch, the rule fired
    // in all three, and a reader of the events knew at the end of the first, 0.8 s.
    let band = support::link_band_hz();
    let said = Expected { source: ELRS, from_us: 400_000, until_us: 1_600_000, band_hz: Some(band) };
    let score = scored::<2>(&events, &[said]);
    assert_eq!(score.found().collect::<Vec<_>>(), [(said, Found { windows: 3, fired: 3, first_fired_us: Some(800_000) })]);
    assert_eq!((score.unaccounted, score.quiet_windows, score.quiet_us, score.edge_windows, score.not_scored), ([0; 6], 2, 800_000, 0, 0));

    // A stretch stated a little wide: the windows it begins and ends in count for
    // neither side.
    let wide = Expected { from_us: 300_000, until_us: 1_700_000, ..said };
    let score = scored::<2>(&events, &[wide]);
    assert_eq!(score.found().map(|(_, f)| f).collect::<Vec<_>>(), [Found { windows: 3, fired: 3, first_fired_us: Some(800_000) }]);
    assert_eq!((score.unaccounted, score.quiet_windows, score.edge_windows), ([0; 6], 0, 2));

    // Nothing said: every window is quiet, and the three firings are accounted for by nothing.
    let score = scored::<2>(&events, &[]);
    assert_eq!((score.unaccounted[capture_replay::slot(ELRS)], score.quiet_windows, score.quiet_us), (3, 5, 2_000_000));

    // Said to be on another band, or to be something else: the statement finds
    // nothing, and the firings are accounted for by nothing.
    for wrong in [Expected { band_hz: Some((902_000_000, 928_000_000)), ..said }, Expected { source: HOPPER, ..said }, Expected { source: Source::SteadyEmitter, band_hz: None, ..said }] {
        let score = scored::<2>(&events, &[wrong]);
        assert_eq!(score.found().map(|(_, f)| f).collect::<Vec<_>>(), [Found { windows: 3, fired: 0, first_fired_us: None }]);
        assert_eq!((score.unaccounted[capture_replay::slot(ELRS)], score.quiet_windows), (3, 2));
    }
    // A firing that carries no band cannot be held to one: any statement of its rule
    // and time accounts for it.
    let bandless: Vec<Event> = events
        .iter()
        .map(|e| match e {
            Event::Detection(d) => {
                let mut d = *d;
                d.evidence.emitter = None;
                Event::Detection(d)
            }
            other => *other,
        })
        .collect();
    let score = scored::<2>(&bandless, &[Expected { band_hz: Some((902_000_000, 928_000_000)), ..said }]);
    assert_eq!((score.found().map(|(_, f)| f.fired).collect::<Vec<_>>(), score.unaccounted), (vec![3], [0; 6]));

    // Two statements, one of them true.
    let score = scored::<2>(&events, &[Expected { source: HOPPER, ..said }, said]);
    assert_eq!(score.found().map(|(_, f)| (f.windows, f.fired)).collect::<Vec<_>>(), [(3, 0), (3, 3)]);
    assert_eq!(score.unaccounted, [0; 6]);
}

#[test]
fn noise_alone_fires_nothing() {
    let (events, report) = run(&Synth::new(3, 2 * SECOND, None), Format::I8);
    assert_eq!((report.windows, report.bursts, report.firings, report.spans), (5, 0, [0; 6], 0));
    let score = scored::<1>(&events, &[]);
    assert_eq!((score.unaccounted, score.quiet_windows), ([0; 6], 5));
    // Something said to be on air that was not: five windows, none fired. The score
    // cannot tell this from a rule that failed.
    let said = Expected { source: ELRS, from_us: 0, until_us: 2_000_000, band_hz: None };
    assert_eq!(scored::<1>(&events, &[said]).found().map(|(_, f)| f).collect::<Vec<_>>(), [Found { windows: 5, fired: 0, first_fired_us: None }]);
}

#[test]
fn the_same_samples_in_every_format_give_the_same_events() {
    let synth = Synth::new(4, SECOND * 9 / 10, Some((0, 900_000)));
    let (events, report) = run(&synth, Format::I8);
    assert_eq!(brief(&events), [(0, ELRS, 4), (400, ELRS, 4), (800, ELRS, 4)]);
    for format in [Format::U8, Format::I16Le, Format::F32Le] {
        let (others, other) = run(&synth, format);
        assert_eq!(others, events, "{format:?}");
        // the sums are the same; only what counts as full scale differs
        assert_eq!(Report { full_scale: report.full_scale, ..other }, report, "{format:?}");
        assert_eq!(other.full_scale, format.full_scale());
    }
    // the level is given against the format's own full scale: 48.2 dB further down in 16 bits
    assert_eq!((report.level_dbfs10(), run(&synth, Format::I16Le).1.level_dbfs10()), (Some(-175), Some(-657)));
}

#[test]
fn however_the_bytes_are_cut_the_events_are_the_same() {
    let synth = Synth::new(5, SECOND / 2, Some((0, 500_000)));
    for format in [Format::I16Le, Format::F32Le, Format::I8] {
        let mut bytes = Vec::new();
        synth.bytes(format, 1 << 16, |piece| bytes.extend_from_slice(piece));
        let cut = |bytes: &[u8], piece: usize| {
            let mut replay = Box::new(Replay::<BINS, 256>::new(settings(format)).unwrap());
            let mut events = Vec::new();
            for piece in bytes.chunks(piece) {
                replay.push_bytes(piece, |e| events.push(e));
            }
            let report = replay.finish(|e| events.push(e));
            (events, report)
        };
        let whole = cut(&bytes, bytes.len());
        assert_eq!((brief(&whole.0), whole.1.samples, whole.1.trailing_bytes), (vec![(0, ELRS, 4), (400, ELRS, 4)], 4_000_000, 0));
        for piece in [1, 3, 7, 4_099] {
            assert_eq!(cut(&bytes, piece), whole, "{format:?} in pieces of {piece}");
        }
        // A file cut off inside a sample: the bytes of the broken sample are counted,
        // and everything before them is read as before.
        let short = format.sample_bytes() - 1;
        bytes.extend_from_slice(&[0x55; 8][..short]);
        for piece in [bytes.len(), 5] {
            let (events, report) = cut(&bytes, piece);
            assert_eq!((events, report), (whole.0.clone(), Report { trailing_bytes: short as u8, ..whole.1 }), "{format:?}");
        }
    }
}

#[test]
fn the_stated_start_moves_every_time_and_nothing_else() {
    let synth = Synth::new(4, SECOND * 9 / 10, Some((0, 900_000)));
    let (events, _) = run(&synth, Format::I8);
    let start_us = 1_700_000_000_000_000;
    let mut replay = Box::new(Replay::<BINS, 256>::new(Settings { capture: Capture { start_us, ..settings(Format::I8).capture }, ..settings(Format::I8) }).unwrap());
    let mut later = Vec::new();
    synth.bytes(Format::I8, 50_000, |bytes| replay.push_bytes(bytes, |e| later.push(e)));
    replay.finish(|e| later.push(e));
    assert_eq!(firings(&later).iter().map(|f| (f.0 - start_us, f.1)).collect::<Vec<_>>(), firings(&events).iter().map(|f| (f.0, f.1)).collect::<Vec<_>>());
    assert_eq!(replay.duration_us(), 900_000);
    assert_eq!(replay.geometry(), (862_400_000, 31_250, 32));
    // a statement is on the same clock
    let said = Expected { source: ELRS, from_us: start_us, until_us: start_us + 900_000, band_hz: None };
    assert_eq!(scored::<1>(&later, &[said]).found().map(|(_, f)| f).collect::<Vec<_>>(), [Found { windows: 3, fired: 3, first_fired_us: Some(start_us + 400_000) }]);
}

#[test]
fn frames_that_overlap_by_half_find_the_link_as_well() {
    let synth = Synth::new(4, SECOND * 9 / 10, Some((0, 900_000)));
    let capture = settings(Format::I8).capture;
    let framed = Settings::framed::<BINS>(capture, 7, BINS / 2, capture_replay::Window::Hann).unwrap();
    // a frame every 16 µs, and the shortest burst is the same 192 µs: twelve frames, not six
    let shortest = |s: &Settings| (s.pipeline.spectrum.frame_us, s.pipeline.spectrum.min_frames, s.pipeline.spectrum.min_duration_us);
    assert_eq!((shortest(&framed), shortest(&settings(Format::I8))), ((16, 3, 192), (32, 3, 192)));
    let mut replay = Box::new(Replay::<BINS, 256>::new(framed).unwrap());
    let mut events = Vec::new();
    synth.bytes(Format::I8, 50_000, |bytes| replay.push_bytes(bytes, |e| events.push(e)));
    let report = replay.finish(|e| events.push(e));
    assert_eq!((brief(&events), report.frames), (vec![(0, ELRS, 4), (400, ELRS, 4), (800, ELRS, 4)], 56_249));
}

#[test]
fn a_receivers_offset_is_measured_and_changes_nothing() {
    let clean = Synth::new(2, SECOND * 13 / 10, Some((0, 1_300_000)));
    let (events, _) = run(&clean, Format::I8);
    let (offset_events, report) = run(&Synth { dc: (40, -40), ..clean }, Format::I8);
    // 40 counts in each branch, against noise of 6 and packets of 24
    assert_eq!(report.dc_milli(), Some((40_000, -39_997)));
    assert_eq!((report.spans, report.spans_at_centre, report.firings_at_centre), (0, 0, 0));
    assert_eq!(brief(&offset_events), brief(&events));
    assert_eq!(brief(&events), [(0, ELRS, 4), (400, ELRS, 4), (800, ELRS, 4), (1_200, ELRS, 4)]);
}

#[test]
fn branches_of_unequal_gain_show_a_second_link_that_is_not_there() {
    // Q at a fraction of I. A link then has an image mirrored about the tuned frequency,
    // and the plan of this one is nearly its own mirror image about 866.4 MHz, so the
    // image fits the same rule. (Q gain in percent, packet amplitude, I over Q in tenths
    // of a dB as the report gives it, firings of the two rules.)
    let mut table = Vec::new();
    for (gain, signal) in [(98, 24), (90, 24), (80, 24), (75, 24), (98, 100), (95, 100), (90, 100)] {
        let synth = Synth { q_gain_pct: gain, signal, ..Synth::new(2, SECOND * 13 / 10, Some((0, 1_300_000))) };
        let (events, report) = run(&synth, Format::I8);
        assert_eq!(report.at_full_scale, 0);
        println!("{gain} {signal}: {:?}", brief(&events));
        table.push((gain, signal, report.i_over_q_db10().unwrap(), report.fired(ELRS), report.fired(HOPPER)));
    }
    assert_eq!(
        table,
        [
            // a weak link: nothing to see down to a decibel between the branches
            (98, 24, 1, 4, 0),
            (90, 24, 9, 4, 0),
            // then a second thing in every window, as a hopper or as the same rule
            (80, 24, 19, 5, 3),
            (75, 24, 25, 8, 0),
            // a strong link: its image is out of the noise at half a decibel
            (98, 100, 2, 4, 0),
            (95, 100, 4, 4, 3),
            (90, 100, 9, 5, 3),
        ]
    );
    let said = Expected { source: ELRS, from_us: 0, until_us: 1_300_000, band_hz: Some(support::link_band_hz()) };
    let score_of = |gain, signal| {
        let (events, _) = run(&Synth { q_gain_pct: gain, signal, ..Synth::new(2, SECOND * 13 / 10, Some((0, 1_300_000))) }, Format::I8);
        let score = scored::<1>(&events, &[said]);
        (score.found().map(|(_, f)| (f.windows, f.fired)).collect::<Vec<_>>(), score.unaccounted[capture_replay::slot(ELRS)], score.unaccounted[capture_replay::slot(HOPPER)])
    };
    // Where the image comes out as a hopper, the score has firings nothing accounts for.
    assert_eq!(score_of(95, 100), (vec![(4, 4)], 0, 3));
    // Where it comes out as the same rule on the same band, the score sees nothing
    // wrong: eight firings in four windows, all accounted for. The figure to look at
    // before believing a second link is the report's I over Q.
    assert_eq!(score_of(75, 24), (vec![(4, 4)], 0, 0));
}

#[test]
fn a_recording_that_clips_says_so_and_loses_the_rule() {
    // Packets of 110, 125 and 150 counts in a format that holds 127, and the last in one
    // that holds it. (amplitude, samples at full scale in a million, firings of the two rules)
    let mut table = Vec::new();
    for (signal, format) in [(110, Format::I8), (125, Format::I8), (150, Format::I8), (150, Format::U8), (150, Format::I16Le)] {
        let synth = Synth { signal, ..Synth::new(2, SECOND * 13 / 10, Some((0, 1_300_000))) };
        let (events, report) = run(&synth, format);
        println!("{signal} {format:?}: {:?}", brief(&events));
        table.push((signal, format, report.at_full_scale_ppm().unwrap(), report.fired(ELRS), report.fired(HOPPER)));
    }
    assert_eq!(
        table,
        [
            (110, Format::I8, 0, 4, 0),
            // four samples in a hundred at full scale: the rule still fires
            (125, Format::I8, 40_299, 4, 0),
            // More than a quarter: the link is found as two things that hop, and not as
            // what it is. A clipped packet has energy where the transmitter put none.
            (150, Format::I8, 278_735, 0, 8),
            (150, Format::U8, 278_735, 0, 8),
            // the same samples in a format that holds them
            (150, Format::I16Le, 0, 4, 0),
        ]
    );
}

#[test]
fn something_that_never_pauses_is_found_by_the_other_path_and_scored() {
    // Two seconds of a made-up carrier that sweeps 3 MHz and never pauses, 2.5 MHz above
    // the tuned frequency. The steady path measures it in each of the five windows and
    // its rule fires from the third steady window on: in the windows from 1.2 s and 1.6 s.
    let synth = Synth { steady: Some((2_500_000, 3_000_000, 60)), ..Synth::new(6, 2 * SECOND, None) };
    let (events, report) = run(&synth, Format::I8);
    let steady: Vec<(u64, u64, u32)> = events.iter().filter_map(|e| if let Event::Steady(s) = e { Some((s.found.window_start_us, s.found.centre_hz, s.found.width_hz)) } else { None }).collect();
    assert_eq!(steady, [(1_200_000, 868_900_000, 2_781_250), (1_600_000, 868_900_000, 2_781_250)]);
    assert_eq!((report.fired(Source::SteadyEmitter), report.firings.iter().sum::<u32>(), report.spans, report.spans_at_centre, report.firings_at_centre), (2, 2, 5, 0, 0));

    let said = Expected { source: Source::SteadyEmitter, from_us: 0, until_us: 2_000_000, band_hz: Some((867_000_000, 870_400_000)) };
    let score = scored::<1>(&events, &[said]);
    assert_eq!(score.found().map(|(_, f)| f).collect::<Vec<_>>(), [Found { windows: 5, fired: 2, first_fired_us: Some(1_600_000) }]);
    assert_eq!(score.unaccounted, [0; 6]);
    // said to be at the other end of the band
    let score = scored::<1>(&events, &[Expected { band_hz: Some((862_400_000, 865_000_000)), ..said }]);
    assert_eq!((score.found().map(|(_, f)| f.fired).collect::<Vec<_>>(), score.unaccounted[capture_replay::slot(Source::SteadyEmitter)]), (vec![0], 2));

    // The same over the tuned frequency: counted apart, because that is where a
    // receiver's own leakage shows and this cannot tell the two apart.
    let (_, report) = run(&Synth { steady: Some((0, 3_000_000, 60)), ..synth }, Format::I8);
    assert_eq!((report.fired(Source::SteadyEmitter), report.spans, report.spans_at_centre, report.firings_at_centre), (2, 5, 5, 2));
}

#[test]
fn geometry_written_into_the_pipelines_settings_does_not_survive() {
    let synth = Synth::new(4, SECOND * 9 / 10, Some((0, 900_000)));
    let (events, report) = run(&synth, Format::I8);
    let mut odd = settings(Format::I8);
    odd.pipeline.spectrum.first_bin_hz = 2_400_000_000;
    odd.pipeline.spectrum.bin_hz = 1;
    odd.pipeline.spectrum.frame_us = 1_000;
    let mut replay = Box::new(Replay::<BINS, 256>::new(odd).unwrap());
    let mut same = Vec::new();
    synth.bytes(Format::I8, 50_000, |bytes| replay.push_bytes(bytes, |e| same.push(e)));
    assert_eq!((replay.finish(|e| same.push(e)), same), (report, events));
}

#[test]
fn a_second_run_with_the_first_runs_correction_shows_the_link_once() {
    // The recordings of the test before this one, and three more: some of I in Q (a
    // receiver whose branches are not a quarter turn apart), that with an offset and a
    // gain as well, and branches that are alike. (Q gain and I in Q in percent, packet
    // amplitude, offset; then the two rules' firings, the correction in parts of 65,536,
    // and the two rules' firings in a second run with it.)
    let mut table = Vec::new();
    for (gain, leak, signal, dc) in [(98, 0, 24, 0), (90, 0, 24, 0), (80, 0, 24, 0), (75, 0, 24, 0), (98, 0, 100, 0), (95, 0, 100, 0), (90, 0, 100, 0), (100, 5, 100, 0), (100, 10, 100, 0), (90, -10, 100, 30), (100, 0, 24, 0), (100, 0, 100, 0)] {
        let synth = Synth { q_gain_pct: gain, q_leak_pct: leak, signal, dc: (dc, -dc), ..Synth::new(2, SECOND * 13 / 10, Some((0, 1_300_000))) };
        // (the one with an offset does not fit in eight bits)
        let format = if dc == 0 { Format::I8 } else { Format::I16Le };
        let (events, report) = run(&synth, format);
        let c = report.correction().unwrap();
        let (after, again) = run_corrected(&synth, format, c);
        assert_eq!((report.at_full_scale, again.corrected_held), (0, 0), "{gain} {leak} {signal}");
        // the books of what was read are the same in both runs
        assert_eq!((again.samples, again.sum_i, again.sum_q2, again.sum_iq), (report.samples, report.sum_i, report.sum_q2, report.sum_iq));
        if (gain, leak) == (100, 0) {
            assert_eq!(brief(&after), brief(&events), "branches that were alike, and other events");
        }
        // every corrected run finds the link as the run of a clean recording does
        assert_eq!(brief(&after), [(0, ELRS, 4), (400, ELRS, 4), (800, ELRS, 4), (1_200, ELRS, 4)], "{gain} {leak} {signal}");
        table.push(((gain, leak, signal, dc), (report.fired(ELRS), report.fired(HOPPER)), (c.leak_q16, c.gain_q16), (again.fired(ELRS), again.fired(HOPPER))));
    }
    assert_eq!(
        table,
        [
            // Q weaker than I: Q is multiplied up, and what was a second thing is gone.
            // (The gain is not one over the percentage: the made-up receiver rounds Q to
            // whole counts, and most of a recording is noise of a few counts.)
            ((98, 0, 24, 0), (4, 0), (1, 66_282), (4, 0)),
            ((90, 0, 24, 0), (4, 0), (1, 72_783), (4, 0)),
            ((80, 0, 24, 0), (5, 3), (1, 81_881), (4, 0)),
            ((75, 0, 24, 0), (8, 0), (1, 87_337), (4, 0)),
            ((98, 0, 100, 0), (4, 0), (0, 66_909), (4, 0)),
            ((95, 0, 100, 0), (4, 3), (0, 68_983), (4, 0)),
            ((90, 0, 100, 0), (5, 3), (0, 72_822), (4, 0)),
            // 5 % and 10 % of I in Q show a second thing as well, and it goes: 3,277 and
            // 6,554 are 5 % and 10 % of 65,536
            ((100, 5, 100, 0), (4, 1), (3_270, 65_541), (4, 0)),
            ((100, 10, 100, 0), (5, 3), (6_552, 65_541), (4, 0)),
            // all three at once
            ((90, -10, 100, 30), (4, 4), (-6_553, 72_823), (4, 0)),
            // branches that are alike: next to nothing is taken out
            ((100, 0, 24, 0), (4, 0), (1, 65_534), (4, 0)),
            ((100, 0, 100, 0), (4, 0), (0, 65_542), (4, 0)),
        ]
    );
    // Where the image came out as the same rule on the same band and the score saw
    // nothing wrong, the second run has four firings in four windows and not eight.
    let synth = Synth { q_gain_pct: 75, ..Synth::new(2, SECOND * 13 / 10, Some((0, 1_300_000))) };
    let (events, report) = run(&synth, Format::I8);
    let (after, _) = run_corrected(&synth, Format::I8, report.correction().unwrap());
    let said = Expected { source: ELRS, from_us: 0, until_us: 1_300_000, band_hz: Some(support::link_band_hz()) };
    let fired = |events: &[Event]| events.iter().filter(|e| matches!(e, Event::Detection(d) if d.evidence.source == ELRS)).count();
    let found = |events: &[Event]| scored::<1>(events, &[said]).found().map(|(_, f)| (f.windows, f.fired)).collect::<Vec<_>>();
    assert_eq!((fired(&events), found(&events), fired(&after), found(&after)), (8, vec![(4, 4)], 4, vec![(4, 4)]));
}
