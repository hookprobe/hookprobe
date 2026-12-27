// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Where the pipeline's thresholds stand on a model of noisy spectra: how strong a link
//! has to be for its rule to fire, what noise alone gives, and what a second emitter in
//! the band does.
//!
//! **The spectra are a model, not a recording**, and every figure here is the model's.
//! Each bin of each frame is one reading of an un-averaged FFT: complex noise of a set
//! mean power, to which a rectangular signal is added as an amplitude, so a weak signal
//! is at times cancelled by the noise and at times raised by it. No receiver is in it:
//! no filter shape, no leakage between bins, no gain steps, no spurs, no fading of the
//! path, no frequency error. All of it is integer arithmetic, so the figures are the same
//! on every machine.

use burst_extract::power_to_db10;
use elrs_detector::{sim, DOMAINS};
use rf_evidence::Source;
use spectrum_ingest::{Config, Event, Ingest};

const BINS: usize = 400;
const FIRST_BIN_HZ: u64 = 2_399_950_000;
const BIN_HZ: u64 = 200_000;
const FRAME_US: u64 = 64;
const WINDOW_FRAMES: u64 = 6_250;
/// Mean noise power in a bin, linear.
const NOISE: u32 = 1_000;

/// A signal's power in a bin it fills, for a level in dB above the mean noise:
/// `1000 * 10^(dB/10)`, rounded.
fn level(db: u8) -> u32 {
    match db {
        6 => 3_981,
        8 => 6_310,
        9 => 7_943,
        10 => 10_000,
        11 => 12_589,
        12 => 15_849,
        13 => 19_953,
        14 => 25_119,
        15 => 31_623,
        16 => 39_811,
        18 => 63_096,
        20 => 100_000,
        26 => 398_107,
        30 => 1_000_000,
        _ => panic!("no level for {db} dB"),
    }
}

/// Exponentially distributed noise from integers. `-ln(u / 2^32)` is
/// `(963.3 - 100 log10 u) * ln(10) / 100`, and `100 log10` is the workspace's own
/// `power_to_db10`, so a reading is a multiple of 0.0023 of the mean: coarse, and the
/// same everywhere.
struct Noise(u64);
impl Noise {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 32) as u32
    }

    fn power(&mut self) -> u32 {
        let u = self.next().max(1);
        let e_micro = (9_633 - 10 * power_to_db10(u) as u64) * 2_303;
        (NOISE as u64 * e_micro / 1_000_000) as u32
    }

    /// One reading of a bin that holds a signal of power `signal`: `|a + n|^2` for a
    /// signal amplitude `a` and complex noise `n`, which is
    /// `signal + noise + 2 sqrt(signal * noise) cos(phase)` with the phase between the
    /// two uniform. The cosine is of a point drawn evenly from a disc.
    fn reading(&mut self, signal: u64) -> u32 {
        let noise = self.power() as u64;
        if signal == 0 {
            return noise as u32;
        }
        let (x, r) = loop {
            let (x, y) = ((self.next() >> 17) as i64 - 16_384, (self.next() >> 17) as i64 - 16_384);
            let r2 = (x * x + y * y) as u64;
            if r2 > 0 && r2 <= 16_384 * 16_384 {
                break (x, r2.isqrt() as i64);
            }
        };
        let cross = 2 * (signal * noise).isqrt() as i64 * x / r.max(1);
        (signal as i64 + noise as i64 + cross).max(0) as u32
    }
}

fn overlap(a0: u64, a1: u64, b0: u64, b1: u64) -> u64 {
    a1.min(b1).saturating_sub(a0.max(b0))
}

/// What is on air besides noise.
#[derive(Clone, Copy)]
enum Emitter {
    /// A link on the ExpressLRS 2.4 GHz plan: a packet of 1.5 ms every `interval_us`,
    /// 812 kHz wide, a new channel every fourth packet.
    Link { seed: u32, interval_us: u64, power: u32 },
    /// Something that stays on one channel and sends when it has something to send:
    /// `width_hz` wide around `centre_hz`, transmissions of 0.2 to 2.2 ms, on air
    /// `duty_pct` of the time.
    Bursty { seed: u64, centre_hz: u64, width_hz: u64, duty_pct: u64, power: u32 },
}

/// Transmissions of a bursty emitter as (start, end), microseconds, up to `until_us`.
fn transmissions(seed: u64, duty_pct: u64, until_us: u64) -> Vec<(u64, u64)> {
    let mut rng = Noise(seed);
    let mut out = Vec::new();
    let mut t = 1_000u64;
    while t < until_us {
        let on = 200 + rng.next() as u64 % 2_000;
        // the mean pause that gives the duty: on * (100 - duty) / duty, spread 0.5x to 1.5x
        let mean_off = 1_200 * (100 - duty_pct) / duty_pct;
        let off = mean_off / 2 + rng.next() as u64 % mean_off.max(1);
        out.push((t, t + on));
        t += on + off;
    }
    out
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Tally {
    /// Windows that ran their full length, and windows that ended early because the
    /// list of bursts was full.
    windows: u32,
    early: u32,
    /// Full windows in which the ExpressLRS rule fired with each of the two packet
    /// intervals a test may put on air (the second link sends every 6,667 µs; the rule's
    /// table says 6,666).
    fired_4000: u32,
    fired_6667: u32,
    /// Firings of the ExpressLRS rule with any other interval, and of the unknown-hopper rule.
    other_elrs: u32,
    unknown: u32,
    bursts: u32,
    groups: u32,
    unassigned: u32,
    too_short: u32,
    carriers: u32,
    lost: u32,
    /// Bursts not shown to the rules for their width.
    set_aside: u32,
}

fn capture(seed: u64, windows: u64, threshold_db10: i16, emitters: &[Emitter]) -> Tally {
    capture_with(seed, windows, threshold_db10, emitters, None)
}

/// `width_outlier`: the factor past which a burst is set aside for its width, or `None`
/// for the one a new pipeline has.
fn capture_with(seed: u64, windows: u64, threshold_db10: i16, emitters: &[Emitter], width_outlier: Option<u8>) -> Tally {
    let spectrum = burst_extract::Config { threshold_db10, ..burst_extract::Config::new(FIRST_BIN_HZ, BIN_HZ as u32, FRAME_US as u32) };
    let cfg = Config::new(spectrum, 7, 20);
    let mut ing = Ingest::<BINS, 256>::new(Config { width_outlier: width_outlier.unwrap_or(cfg.width_outlier), ..cfg }).unwrap();
    let dom = DOMAINS.iter().find(|d| d.name == "ISM2G4").unwrap();
    let frames = windows * WINDOW_FRAMES;
    let bursty: Vec<Vec<(u64, u64)>> = emitters
        .iter()
        .map(|e| match e {
            Emitter::Bursty { seed, duty_pct, .. } => transmissions(*seed, *duty_pct, frames * FRAME_US),
            Emitter::Link { .. } => Vec::new(),
        })
        .collect();
    let mut next = vec![0usize; emitters.len()];
    let mut noise = Noise(seed);
    let mut events = Vec::new();
    let mut bins = [0i16; BINS];
    let mut signal = [0u64; BINS];
    for f in 0..frames {
        let t = f * FRAME_US;
        signal.fill(0);
        for (k, e) in emitters.iter().enumerate() {
            // (share of the frame on air, low edge, high edge, power)
            let on = match *e {
                Emitter::Link { seed, interval_us, power } => (t + FRAME_US).checked_sub(5_017).map(|since| {
                    let n = since / interval_us;
                    let start = 5_017 + n * interval_us;
                    let fc = dom.channel_hz(sim::hop_channel(seed, n / 4, dom.channels));
                    (overlap(t, t + FRAME_US, start, start + 1_500), fc - 406_000, fc + 406_000, power)
                }),
                Emitter::Bursty { centre_hz, width_hz, power, .. } => {
                    while next[k] < bursty[k].len() && bursty[k][next[k]].1 <= t {
                        next[k] += 1;
                    }
                    bursty[k].get(next[k]).map(|&(a, b)| (overlap(t, t + FRAME_US, a, b), centre_hz - width_hz / 2, centre_hz + width_hz / 2, power))
                }
            };
            let Some((share, low, high, power)) = on.filter(|o| o.0 > 0) else { continue };
            for (i, s) in signal.iter_mut().enumerate() {
                let centre = FIRST_BIN_HZ + i as u64 * BIN_HZ;
                *s += power as u64 * share * overlap(centre - BIN_HZ / 2, centre + BIN_HZ / 2, low, high) / (FRAME_US * BIN_HZ);
            }
        }
        for (b, s) in bins.iter_mut().zip(&signal) {
            *b = power_to_db10(noise.reading(*s));
        }
        ing.push_frame(t, &bins, |e| events.push(e)).unwrap();
    }
    ing.finish(|e| events.push(e));

    let mut tally = Tally::default();
    let mut in_window = (0, 0, 0, 0);
    for e in &events {
        match e {
            Event::Detection(d) => match (d.evidence.source, d.evidence.emitter.map(|em| em.interval_us)) {
                (Source::ElrsSignature, Some(4_000)) => in_window.0 += 1,
                (Source::ElrsSignature, Some(6_666)) => in_window.1 += 1,
                (Source::ElrsSignature, _) => in_window.2 += 1,
                _ => in_window.3 += 1,
            },
            Event::Window(w) => {
                tally.early += (w.window.length_us < 400_000) as u32;
                if w.window.length_us == 400_000 {
                    tally.windows += 1;
                    tally.fired_4000 += (in_window.0 > 0) as u32;
                    tally.fired_6667 += (in_window.1 > 0) as u32;
                    tally.other_elrs += in_window.2;
                    tally.unknown += in_window.3;
                    tally.bursts += w.bursts as u32;
                    tally.groups += w.groups as u32;
                    tally.unassigned += w.unassigned as u32;
                    tally.too_short += w.too_short;
                    tally.carriers += w.carriers;
                    tally.lost += w.lost;
                    tally.set_aside += w.set_aside as u32;
                }
                in_window = (0, 0, 0, 0);
            }
            _ => {}
        }
    }
    tally
}

fn link(db: u8) -> Emitter {
    Emitter::Link { seed: 0x00C0_FFEE, interval_us: 4_000, power: level(db) }
}

fn show(t: &Tally) -> String {
    format!("win {:2} early {:3} | elrs@4000 {:2} @6667 {:2} other {} unknown {:2} | bursts {:5} groups {:2} unassigned {:4} short {:6} carriers {} lost {} aside {}", t.windows, t.early, t.fired_4000, t.fired_6667, t.other_elrs, t.unknown, t.bursts, t.groups, t.unassigned, t.too_short, t.carriers, t.lost, t.set_aside)
}

/// The figures a table row pins: full windows, windows the ExpressLRS rule fired in at
/// 4,000 µs, firings of the unknown-hopper rule, bursts.
fn row(t: &Tally) -> (u32, u32, u32, u32) {
    (t.windows, t.fired_4000, t.unknown, t.bursts)
}

#[test]
fn how_strong_a_link_has_to_be_for_its_rule_to_fire() {
    // One link, ten windows, the default threshold of 12 dB above a bin's floor. The
    // level is the signal's power in a bin against the mean noise power in a bin.
    let mut table = Vec::new();
    for db in [8, 9, 10, 11, 12, 13, 14, 16, 20, 30] {
        let t = capture(1, 10, 120, &[link(db)]);
        println!("{db:2} dB: {}", show(&t));
        assert_eq!((t.early, t.lost, t.other_elrs, t.fired_6667), (0, 0, 0, 0));
        table.push((db, t.fired_4000, t.unknown, t.bursts));
    }
    // (level, windows of ten the ExpressLRS rule fired in, firings of the unknown-hopper
    // rule, bursts; the link sends 1,000 packets in ten windows)
    assert_eq!(
        table,
        [
            // too few packets are seen for any lattice
            (8, 0, 0, 288),
            // Seen as something that hops, at the right packet interval, and not as
            // ExpressLRS: packets are missed or cut in two, and the rule wants more.
            (9, 0, 11, 555),
            (10, 0, 10, 851),
            (11, 0, 10, 1026),
            (12, 0, 10, 1016),
            // from 13 dB every window, and nothing changes above it
            (13, 10, 0, 1002),
            (14, 10, 0, 1002),
            (16, 10, 0, 1002),
            (20, 10, 0, 1001),
            (30, 10, 0, 1001),
        ]
    );
}

#[test]
fn noise_alone_fires_no_rule_at_any_threshold_and_fills_the_list_at_a_low_one() {
    let mut table = Vec::new();
    for threshold in [90, 100, 110, 120, 130] {
        let t = capture(200, 10, threshold, &[]);
        println!("threshold {threshold}: {}", show(&t));
        assert_eq!((t.groups, t.fired_4000, t.fired_6667, t.other_elrs, t.unknown), (0, 0, 0, 0, 0), "noise makes no group and fires no rule");
        table.push((threshold, t.windows, t.early, t.bursts, t.lost));
    }
    // (threshold in tenths of a dB, full windows of ten, windows ended early because
    // the list of 256 bursts was full, bursts in the full windows, bursts lost)
    assert_eq!(
        table,
        [
            // 9 dB: the list fills every 95 ms on noise alone and no window runs its length
            (90, 0, 42, 0, 0),
            // 10 dB: 115 stray bursts a window, and the extractor's table loses some
            (100, 10, 0, 1150, 366),
            (110, 10, 0, 68, 0),
            // 12 dB, the default: 3 strays in four seconds of 400 bins
            (120, 10, 0, 3, 0),
            (130, 10, 0, 1, 0),
        ]
    );
}

#[test]
fn a_lower_threshold_buys_a_decibel_or_two_and_pays_in_strays() {
    let mut table = Vec::new();
    for threshold in [100, 110] {
        for db in [10, 11, 12, 14] {
            let t = capture(1, 5, threshold, &[link(db)]);
            println!("threshold {threshold}, {db} dB: {}", show(&t));
            table.push((threshold, db, row(&t), t.unassigned, t.lost));
        }
    }
    // (threshold, level, (full windows, windows ExpressLRS fired in, unknown-hopper
    // firings, bursts), bursts in no group, bursts lost). At the default the rule fires
    // from 13 dB; at 11 dB above the floor from 12 dB, at 10 dB from 11 dB, with 120
    // strays a window to sort out and bursts lost to a full table.
    assert_eq!(
        table,
        [
            (100, 10, (5, 0, 5, 1115), 619, 248),
            (100, 11, (5, 5, 0, 1108), 611, 253),
            (100, 12, (5, 5, 0, 1111), 615, 255),
            (100, 14, (5, 5, 0, 1109), 617, 256),
            (110, 10, (5, 0, 5, 562), 83, 0),
            (110, 11, (5, 0, 5, 544), 46, 0),
            (110, 12, (5, 5, 0, 533), 34, 0),
            (110, 14, (5, 5, 0, 533), 34, 0),
        ]
    );
}

#[test]
fn two_links_at_once_are_each_found() {
    // A second link on the same plan with another hop sequence and a packet every
    // 6,667 µs. The two collide in time often and in frequency seldom.
    let second = |db: u8| Emitter::Link { seed: 0x0BAD_5EED, interval_us: 6_667, power: level(db) };
    let mut table = Vec::new();
    for (a, b) in [(20, 20), (20, 14), (14, 20), (26, 13), (13, 26)] {
        let t = capture(3, 5, 120, &[link(a), second(b)]);
        println!("{a} dB and {b} dB: {}", show(&t));
        assert_eq!((t.windows, t.early, t.lost, t.other_elrs), (5, 0, 0, 0));
        table.push((a, b, t.fired_4000, t.fired_6667, t.unknown, t.groups));
    }
    // (first link's level, second link's, windows of five each fired in, unknown-hopper
    // firings, groups). Two groups a window, each with its own interval. Only with the
    // first link at the edge, 13 dB, beside one 13 dB stronger does it once come out as
    // an unknown hopper.
    assert_eq!(table, [(20, 20, 5, 5, 0, 10), (20, 14, 5, 5, 0, 10), (14, 20, 5, 5, 0, 10), (26, 13, 5, 5, 0, 10), (13, 26, 4, 5, 1, 10)]);
}

#[test]
fn a_wide_emitter_that_comes_and_goes_no_longer_takes_the_links_rule_away() {
    // Something 20 MHz wide in the middle of the band, 6 dB above the link, on air a
    // share of the time in transmissions of 0.2 to 2.2 ms.
    let wide = |duty: u64| Emitter::Bursty { seed: 77, centre_hz: 2_437_000_000, width_hz: 20_000_000, duty_pct: duty, power: level(26) };
    let table = |width_outlier: Option<u8>| {
        let mut table = Vec::new();
        for duty in [10, 20, 30, 40, 60] {
            let t = capture_with(4, 5, 120, &[link(20), wide(duty)], width_outlier);
            println!("factor {width_outlier:?}, on air {duty} %: {}", show(&t));
            assert_eq!((t.other_elrs, t.fired_6667), (0, 0));
            table.push((duty, t.windows, t.fired_4000, t.unknown, t.set_aside));
        }
        table
    };
    // (share of time on air, full windows of five, windows the ExpressLRS rule fired in,
    // unknown-hopper firings, bursts set aside for their width)
    //
    // With no burst set aside, which is how it was: the link is found in every window,
    // but from one transmission in five upward as something that hops at 4 ms and not as
    // ExpressLRS. The rule asks that nine in ten of a group's bursts lie within 100 kHz
    // of a channel of the plan, and a packet that overlaps a wide transmission is
    // measured as one wide burst, centred wherever the two together are.
    assert_eq!(table(Some(0)), [(10, 5, 5, 0, 0), (20, 5, 4, 1, 0), (30, 5, 1, 4, 0), (40, 5, 0, 5, 0), (60, 1, 0, 1, 0)]);
    // As a new pipeline is, with a burst more than four times as wide as the middle one
    // of its group set aside: the rule fires in every window that runs its length. At 60 % the list of 256 still
    // fills before a window is over: the sorter and the list see every burst.
    assert_eq!(table(None), [(10, 5, 5, 0, 13), (20, 5, 5, 0, 36), (30, 5, 5, 0, 43), (40, 5, 5, 0, 51), (60, 1, 1, 0, 22)]);

    // Alone the wide emitter fires nothing: it does not hop.
    let alone = capture(4, 5, 120, &[wide(30)]);
    println!("alone, 30 %: {}", show(&alone));
    assert_eq!((alone.windows, alone.groups, alone.fired_4000, alone.unknown, alone.set_aside), (5, 0, 0, 0, 0));
}

#[test]
fn the_noise_is_what_the_model_says_it_is() {
    // A million readings: the mean power, the share above 4.605 times the mean (1 % for
    // an exponential distribution) and above 9.21 times (0.01 %).
    let mut noise = Noise(9);
    let (mut sum, mut above_1pct, mut above_100ppm) = (0u64, 0u32, 0u32);
    for _ in 0..1_000_000 {
        let p = noise.power() as u64;
        sum += p;
        above_1pct += (p > 4_605) as u32;
        above_100ppm += (p > 9_210) as u32;
    }
    println!("mean {} above 1 %: {above_1pct} above 0.01 %: {above_100ppm}", sum / 1_000_000);
    // (the 1 % point is 1.5 % out: a reading is a multiple of 0.0023 of the mean)
    assert_eq!((sum / 1_000_000, above_1pct, above_100ppm), (999, 10_155, 100));

    // A bin with a signal of ten times the noise: the mean is the two powers added, and
    // single readings lie well to either side, as they do when amplitudes add.
    let (mut sum, mut low, mut high) = (0u64, 0u32, 0u32);
    for _ in 0..1_000_000 {
        let p = noise.reading(10_000) as u64;
        sum += p;
        low += (p < 5_000) as u32;
        high += (p > 20_000) as u32;
    }
    println!("with a signal: mean {} below half the signal: {low} above twice: {high}", sum / 1_000_000);
    assert_eq!((sum / 1_000_000, low, high), (10_998, 74_637, 39_267));
}
