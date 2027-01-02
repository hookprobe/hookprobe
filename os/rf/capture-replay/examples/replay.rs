// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Runs a recording through the chain and prints what came out:
//!
//! ```text
//! cargo run --release -p capture-replay --example replay -- <file> \
//!     --format u8|i8|i16le|f32le --rate <samples per second> --centre <Hz> \
//!     [--bins 256|512|1024|2048] [--start-us <time of the first sample>] \
//!     [--threshold <tenths of a dB above the floor>] [--merge <Hz>] [--band-rise <tenths of a dB>] \
//!     [--narrow <widest signal, Hz>] \
//!     [--windows] [--correct] \
//!     [--expect <rule>:<from ms>:<until ms>[:<low Hz>:<high Hz>]]...
//! ```
//!
//! `<rule>` is `elrs`, `hopper`, `steady` or `periodic`; times are counted from the
//! first sample. The file holds samples and nothing else: no header is read, and what
//! is stated on the command line is believed.
//!
//! `--correct` reads the file twice. The first time it only measures; the second time it
//! takes each branch's offset, the part of Q that is a copy of I and the difference in
//! gain out of every sample, and what is printed is that second run. The correction is
//! right only if what was on air favoured neither branch (see `Report::correction`).
//!
//! `--merge` is how far apart two pieces of a spectrum may lie and still be one burst
//! (`burst_extract::Config::merge_hz`).
//!
//! `--band-rise` passes over the frames in which the whole band rises by so much
//! (`burst_extract::Config::band_rise_db10`); none is without it.
//!
//! `--narrow` holds each bin against the level on both sides of it as well, leaving room for a
//! signal of that width (`burst_extract::Config::narrow_hz`); without it, against its floor alone.
//!
//! A host tool for the bench. It writes nothing and sends nothing.

use capture_replay::score::{Expected, Score};
use capture_replay::{Capture, Format, Replay, Settings};
use rf_evidence::Source;
use spectrum_ingest::Event;
use std::io::Read;

struct Args {
    path: String,
    capture: Capture,
    bins: usize,
    threshold_db10: Option<i16>,
    merge_hz: Option<u32>,
    band_rise_db10: Option<i16>,
    narrow_hz: Option<u32>,
    windows: bool,
    correct: bool,
    expected: Vec<Expected>,
}

fn usage(why: &str) -> ! {
    eprintln!("{why}");
    eprintln!("usage: replay <file> --format u8|i8|i16le|f32le --rate <Hz> --centre <Hz> [--bins 256|512|1024|2048]");
    eprintln!("              [--start-us <µs>] [--threshold <tenths of a dB>] [--merge <Hz>] [--band-rise <tenths of a dB>] [--narrow <Hz>] [--windows] [--correct]");
    eprintln!("              [--expect elrs|hopper|steady|periodic:<from ms>:<until ms>[:<low Hz>:<high Hz>]]...");
    std::process::exit(2);
}

fn expected(text: &str, start_us: u64) -> Option<Expected> {
    let parts: Vec<&str> = text.split(':').collect();
    let source = match *parts.first()? {
        "elrs" => Source::ElrsSignature,
        "hopper" => Source::UnknownHopper,
        "steady" => Source::SteadyEmitter,
        "periodic" => Source::PeriodicEmitter,
        _ => return None,
    };
    let ms = |i: usize| parts.get(i)?.parse::<u64>().ok()?.checked_mul(1_000)?.checked_add(start_us);
    let band_hz = match parts.len() {
        3 => None,
        5 => Some((parts[3].parse().ok()?, parts[4].parse().ok()?)),
        _ => return None,
    };
    Some(Expected { source, from_us: ms(1)?, until_us: ms(2)?, band_hz })
}

fn args() -> Args {
    let mut it = std::env::args().skip(1);
    let (mut path, mut format, mut rate, mut centre, mut bins, mut start_us) = (None, None, None, None, 256usize, 0u64);
    let (mut band_rise_db10, mut narrow_hz) = (None, None);
    let (mut threshold_db10, mut merge_hz, mut windows, mut correct, mut expect) = (None, None, false, false, Vec::new());
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().unwrap_or_else(|| usage(&format!("{name} needs a value")));
        match arg.as_str() {
            "--format" => format = Some(Format::from_name(&value("--format")).unwrap_or_else(|| usage("the format is one of u8, i8, i16le, f32le"))),
            "--rate" => rate = Some(value("--rate").parse::<u32>().unwrap_or_else(|_| usage("the rate is a whole number of samples per second"))),
            "--centre" => centre = Some(value("--centre").parse::<u64>().unwrap_or_else(|_| usage("the centre is a whole number of hertz"))),
            "--bins" => bins = value("--bins").parse().unwrap_or_else(|_| usage("--bins is 256, 512, 1024 or 2048")),
            "--start-us" => start_us = value("--start-us").parse().unwrap_or_else(|_| usage("the start is a whole number of microseconds")),
            "--threshold" => threshold_db10 = Some(value("--threshold").parse().unwrap_or_else(|_| usage("the threshold is in tenths of a decibel"))),
            "--merge" => merge_hz = Some(value("--merge").parse().unwrap_or_else(|_| usage("the merging distance is a whole number of hertz"))),
            "--band-rise" => band_rise_db10 = Some(value("--band-rise").parse().unwrap_or_else(|_| usage("the rise is in tenths of a decibel"))),
            "--narrow" => narrow_hz = Some(value("--narrow").parse().unwrap_or_else(|_| usage("the widest signal is a whole number of hertz"))),
            "--windows" => windows = true,
            "--correct" => correct = true,
            "--expect" => expect.push(value("--expect")),
            other if other.starts_with("--") => usage(&format!("{other} is not an option")),
            other if path.is_none() => path = Some(other.to_string()),
            other => usage(&format!("one file at a time: {other}")),
        }
    }
    let (Some(path), Some(format), Some(sample_rate_hz), Some(centre_hz)) = (path, format, rate, centre) else { usage("a file, --format, --rate and --centre are needed") };
    let expected = expect.iter().map(|text| expected(text, start_us).unwrap_or_else(|| usage(&format!("--expect {text} is not <rule>:<from ms>:<until ms>[:<low Hz>:<high Hz>]")))).collect();
    Args { path, capture: Capture { format, centre_hz, sample_rate_hz, start_us }, bins, threshold_db10, merge_hz, band_rise_db10, narrow_hz, windows, correct, expected }
}

fn name(source: Source) -> &'static str {
    match source {
        Source::RemoteId => "remote-id",
        Source::DjiDroneId => "dji-droneid",
        Source::ElrsSignature => "elrs",
        Source::UnknownHopper => "hopper",
        Source::SteadyEmitter => "steady",
        Source::PeriodicEmitter => "periodic",
    }
}

/// Tenths as a number with one decimal.
fn tenths(v: i32) -> String {
    format!("{}{}.{}", if v < 0 { "-" } else { "" }, v.abs() / 10, v.abs() % 10)
}

/// The whole file through `replay`.
fn read_through<const N: usize>(path: &str, replay: &mut Replay<N, 256>, mut sink: impl FnMut(Event)) {
    let mut file = std::fs::File::open(path).unwrap_or_else(|e| usage(&format!("{path}: {e}")));
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buffer).unwrap_or_else(|e| usage(&format!("{path}: {e}")));
        if n == 0 {
            break;
        }
        replay.push_bytes(&buffer[..n], &mut sink);
    }
}

fn run<const N: usize>(args: &Args) {
    let mut settings = Settings::new::<N>(args.capture, 0).unwrap_or_else(|e| usage(&format!("this recording cannot be set up: {e:?}")));
    if let Some(threshold) = args.threshold_db10 {
        settings.pipeline.spectrum.threshold_db10 = threshold;
    }
    if let Some(merge) = args.merge_hz {
        settings.pipeline.spectrum.merge_hz = merge;
    }
    if let Some(narrow) = args.narrow_hz {
        settings.pipeline.spectrum.narrow_hz = narrow;
    }
    if let Some(rise) = args.band_rise_db10 {
        settings.pipeline.spectrum.band_rise_db10 = rise;
    }
    if args.correct {
        let mut first = Box::new(Replay::<N, 256>::new(settings).unwrap_or_else(|e| usage(&format!("this recording cannot be set up: {e:?}"))));
        read_through(&args.path, &mut first, |_| {});
        let measured = first.finish(|_| {});
        let Some(correction) = measured.correction() else { usage("no correction can be stated for this recording: too few samples, a branch with nothing in it, or branches too far apart") };
        println!(
            "corrected: {} and {} thousandths of a count off I and Q, {} parts in 65536 of I out of Q, Q times {} parts in 65536 (I over Q was {} dB)",
            correction.dc_milli.0,
            correction.dc_milli.1,
            correction.leak_q16,
            correction.gain_q16,
            measured.i_over_q_db10().map_or("-".to_string(), tenths)
        );
        println!("  right only if what was on air favoured neither branch; everything below is the second run");
        settings.correction = Some(correction);
    }
    let mut replay = Box::new(Replay::<N, 256>::new(settings).unwrap_or_else(|e| usage(&format!("this recording cannot be set up: {e:?}"))));
    let Some(mut score) = Score::<32>::new(&args.expected) else { usage("at most 32 statements, each ending after it begins") };
    let (first_bin_hz, bin_hz, frame_us) = replay.geometry();
    println!("spectra: {N} bins of {bin_hz} Hz from {first_bin_hz} Hz, a frame every {frame_us} µs, a burst seen in at least {} frames and for at least {} µs", settings.pipeline.spectrum.min_frames, settings.pipeline.spectrum.min_duration_us);

    let start_us = args.capture.start_us;
    let ms = move |t_us: u64| t_us.saturating_sub(start_us) / 1_000;
    let mut show = |e: Event| {
        score.on_event(&e);
        match e {
            Event::Detection(d) => {
                let m = d.evidence.emitter;
                println!(
                    "{:>8} ms  {:<8} {} plan {:<7} interval {} µs, hop every {} packets, {} to {} Hz, confidence {} %",
                    ms(d.window.start_us),
                    name(d.evidence.source),
                    m.map_or("", |m| m.rule.name),
                    m.map_or("-", |m| if m.domain.is_empty() { "-" } else { m.domain }),
                    m.map_or(0, |m| m.interval_us),
                    m.map_or(0, |m| m.hop_interval),
                    m.map_or(0, |m| m.band_low_hz),
                    m.map_or(0, |m| m.band_high_hz),
                    m.map_or(0, |m| m.confidence_pct),
                );
            }
            Event::Steady(s) => println!("{:>8} ms  steady   at {} Hz, {} Hz wide, on air {} % of the window", ms(s.found.window_start_us), s.found.centre_hz, s.found.width_hz, s.found.duty_pct),
            Event::Periodic(p) => println!("{:>8} ms  periodic at {} Hz, {} Hz wide", ms(p.found.window_start_us), p.found.centre_hz, p.found.width_hz),
            Event::Window(w) if args.windows => println!(
                "{:>8} ms  window   {} ms: floor {}, {} bursts in {} groups, {} in none, {} set aside, {} lost, {} firings",
                ms(w.window.start_us),
                w.window.length_us / 1_000,
                tenths(w.floor_db10 as i32),
                w.bursts,
                w.groups,
                w.unassigned,
                w.set_aside,
                w.lost,
                w.detections
            ),
            Event::ReceptionDegraded(_) | Event::ReceptionRestored(_) | Event::Span(_) | Event::Window(_) => {}
        }
    };

    read_through(&args.path, &mut replay, &mut show);
    let duration_us = replay.duration_us();
    let report = replay.finish(&mut show);

    println!();
    println!("samples: {} ({} ms), {} bytes left over, {} not numbers", report.samples, duration_us / 1_000, report.trailing_bytes, report.not_numbers);
    if let (Some((i, q)), Some(level), Some(full)) = (report.dc_milli(), report.level_dbfs10(), report.at_full_scale_ppm()) {
        println!("  mean of I {} and of Q {} thousandths of a count; level {} dB against full scale", i, q, tenths(level));
        println!("  at full scale: {} in a million; I over Q: {} dB", full, report.i_over_q_db10().map_or("-".to_string(), tenths));
    }
    if args.correct {
        println!("  (these are of the samples as read; the correction moved {} of them out of range)", report.corrected_held);
    }
    println!("pipeline: {} frames, {} windows ({} short), noise floor {}", report.frames, report.windows, report.short_windows, report.floor_db10.map_or("-".to_string(), |(low, high)| format!("{} to {}", tenths(low as i32), tenths(high as i32))));
    println!("  bursts {}: {} in no group, {} set aside, {} lost; too short {}, carriers {}; no burst looked for in {} frames, the whole band having risen", report.bursts, report.unassigned, report.set_aside, report.lost, report.too_short, report.carriers, report.passed_over);
    println!(
        "  firings: elrs {}, hopper {}, steady {}, periodic {}; occupied spans {} ({} over the tuned frequency)",
        report.fired(Source::ElrsSignature),
        report.fired(Source::UnknownHopper),
        report.fired(Source::SteadyEmitter),
        report.fired(Source::PeriodicEmitter),
        report.spans,
        report.spans_at_centre
    );
    println!("against what was said:");
    for (said, found) in score.found() {
        println!(
            "  {} from {} to {} ms: fired in {} of {} windows inside the stretch{}",
            name(said.source),
            ms(said.from_us),
            ms(said.until_us),
            found.fired,
            found.windows,
            found.first_fired_us.map_or(String::new(), |t| format!(", first known at {} ms", ms(t)))
        );
    }
    let unaccounted: Vec<String> = [Source::ElrsSignature, Source::UnknownHopper, Source::SteadyEmitter, Source::PeriodicEmitter]
        .iter()
        .filter(|s| score.unaccounted[capture_replay::slot(**s)] > 0)
        .map(|s| format!("{} {}", name(*s), score.unaccounted[capture_replay::slot(*s)]))
        .collect();
    println!("  firings nothing said accounts for: {}", if unaccounted.is_empty() { "none".to_string() } else { unaccounted.join(", ") });
    println!("  windows with nothing said to be on air: {} ({} ms); windows a stretch began or ended in: {}", score.quiet_windows, score.quiet_us / 1_000, score.edge_windows);
    println!("these are counts from one recording, as it was stated; nothing here is a rate for a receiver");
}

fn main() {
    let args = args();
    match args.bins {
        256 => run::<256>(&args),
        512 => run::<512>(&args),
        1024 => run::<1024>(&args),
        2048 => run::<2048>(&args),
        _ => usage("--bins is 256, 512, 1024 or 2048"),
    }
}
