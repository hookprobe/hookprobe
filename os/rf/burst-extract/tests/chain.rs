// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The whole Layer-3 path on a synthetic capture: power spectra in, evidence record out.
//!
//! ```text
//! spectra → burst-extract → Window → burst-sorter → elrs-detector / hop-detector → rf-evidence
//! ```
//!
//! The spectra are a model, not a recording: exponentially distributed noise in every
//! bin (one un-averaged FFT per frame, the hardest case for a threshold) with a
//! rectangular signal added. This shows the stages fit together. It says nothing about
//! how they behave on a real receiver.

use burst_extract::{power_to_db10, Config, Extracted, Extractor, Window};
use elrs_detector::{HopSequence, DOMAINS};
use hop_detector::Classification;
use rf_evidence::{Provenance, Source, Stage};

const BINS: usize = 400;
/// 200 kHz bins, offset so that no channel centre sits on a bin centre.
const FIRST_BIN_HZ: u64 = 2_399_950_000;
const BIN_HZ: u64 = 200_000;
/// Not a divisor of the packet interval, so burst times are quantised unevenly.
const FRAME_US: u64 = 64;
const NOISE: f64 = 1_000.0;
/// Signal power in a fully covered bin and frame: 20 dB above the mean noise.
const SIGNAL: f64 = 100_000.0;

struct Rng(u64);
impl Rng {
    /// An exponentially distributed value with mean 1: the power of one FFT bin of noise.
    fn exp(&mut self) -> f64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        let u = ((self.0 >> 11) as f64 + 1.0) / (1u64 << 53) as f64;
        -u.ln()
    }
}

/// A transmitter: packets of `airtime` µs every `interval` µs from `t0`, each on the
/// frequency `freq(n)`, occupying `half_width` Hz either side.
struct Tx<'a> {
    t0: u64,
    interval: u64,
    airtime: u64,
    packets: u64,
    half_width: u64,
    freq: &'a dyn Fn(u64) -> u64,
}

fn overlap(a0: u64, a1: u64, b0: u64, b1: u64) -> u64 {
    a1.min(b1).saturating_sub(a0.max(b0))
}

/// Run `frames` frames of noise plus `tx` through an extractor; return what it reported.
fn capture(seed: u64, frames: u64, tx: Option<&Tx>) -> (Vec<Extracted>, burst_extract::Stats) {
    let mut ex = Extractor::<BINS>::new(Config::new(FIRST_BIN_HZ, BIN_HZ as u32, FRAME_US as u32)).unwrap();
    let mut rng = Rng(seed);
    let mut out = Vec::new();
    let mut bins = [0i16; BINS];
    for f in 0..frames {
        let t = f * FRAME_US;
        // the packet on air during this frame, if any: (share of the frame, centre frequency)
        let on_air = tx.and_then(|tx| {
            let n = (t + FRAME_US).checked_sub(tx.t0)? / tx.interval;
            let start = tx.t0 + n * tx.interval;
            let share = overlap(t, t + FRAME_US, start, start + tx.airtime);
            (n < tx.packets && share > 0).then(|| (share as f64 / FRAME_US as f64, (tx.freq)(n), tx.half_width))
        });
        for (i, b) in bins.iter_mut().enumerate() {
            let mut p = NOISE * rng.exp();
            if let Some((share, fc, half)) = on_air {
                let centre = FIRST_BIN_HZ + i as u64 * BIN_HZ;
                let covered = overlap(centre - BIN_HZ / 2, centre + BIN_HZ / 2, fc - half, fc + half);
                p += SIGNAL * share * covered as f64 / BIN_HZ as f64;
            }
            *b = power_to_db10(p as u32);
        }
        ex.push(t, &bins, |e| out.push(e)).unwrap();
    }
    ex.flush(|e| out.push(e));
    (out, ex.stats())
}

#[test]
fn an_expresslrs_link_in_noise_goes_from_spectra_to_an_evidence_record() {
    let dom = DOMAINS.iter().find(|d| d.name == "ISM2G4").unwrap();
    let seq = HopSequence::build(0x00C0_FFEE, dom);
    let freq = |n: u64| dom.channel_hz(seq.channel_at((n / 4) as usize));
    let tx = Tx { t0: 5_017, interval: 4_000, airtime: 1_500, packets: 100, half_width: 406_000, freq: &freq };
    let (found, stats) = capture(1, 6_600, Some(&tx));

    // every packet is found, close to where and when it was sent
    let mut matched = 0;
    let (mut worst_t, mut worst_f, mut over_one_frame) = (0u64, 0u64, 0);
    for n in 0..tx.packets {
        let (t, f) = (tx.t0 + n * tx.interval, freq(n));
        if let Some(e) = found.iter().find(|e| e.t_us.abs_diff(t) <= 2 * FRAME_US && e.freq_hz.abs_diff(f) <= 500_000) {
            matched += 1;
            worst_t = worst_t.max(e.t_us.abs_diff(t));
            over_one_frame += (e.t_us.abs_diff(t) > FRAME_US) as u32;
            worst_f = worst_f.max(e.freq_hz.abs_diff(f));
        }
    }
    println!(
        "packets found {matched} of {}; bursts reported {}; worst time error {worst_t} us ({over_one_frame} over one frame); worst frequency error {worst_f} Hz; {stats:?}",
        tx.packets,
        found.len()
    );
    assert_eq!(matched, 100);
    // one frame of quantisation, plus one more when a noise spike directly precedes a packet
    assert!(worst_t <= 2 * FRAME_US && over_one_frame <= 3, "start times: worst {worst_t}, {over_one_frame} over one frame");
    assert!(worst_f <= 100_000, "centre frequencies are good to half a bin: {worst_f}");
    assert!(found.len() <= 103, "few bursts that are not packets: {}", found.len());

    // bursts → time-ordered window → sorter → detectors → evidence
    let mut window = Window::<256>::default();
    for e in &found {
        window.push(e.burst());
    }
    let mut evidence = Vec::new();
    burst_sorter::classify_all(
        window.as_slice(),
        None,
        &burst_sorter::Config::default(),
        &elrs_detector::Config::default(),
        &hop_detector::Config::default(),
        |group, what| {
            let provenance = Provenance { sensor_id: 7, rx_time_us: window.as_slice()[0].t_us, time_uncertainty_us: FRAME_US as u32 };
            evidence.push((*group, matches!(what, Classification::ExpressLrs(_)), rf_evidence::from_classification(what, provenance)));
        },
    );
    assert_eq!(evidence.len(), 1);
    let (group, is_elrs, ev) = evidence[0];
    assert!(is_elrs, "recognised as ExpressLRS, not as an unknown hopper");
    assert!(group.bursts >= 95 && (3_998..=4_002).contains(&group.interval_us), "{group:?}");
    assert_eq!((ev.source, ev.stage), (Source::ElrsSignature, Stage::Detection));
    let emitter = ev.emitter.unwrap();
    assert_eq!((emitter.domain, emitter.interval_us, emitter.hop_interval), ("ISM2G4", 4_000, 4));
    assert!(!ev.raises_threat_alert_alone() && !ev.establishes_identity());
}

#[test]
fn noise_alone_yields_few_bursts_and_no_detection() {
    let (mut bursts, mut blips) = (0, 0);
    for seed in 0..5u64 {
        let (found, stats) = capture(100 + seed, 6_600, None);
        bursts += found.len();
        blips += stats.too_short;

        let mut window = Window::<256>::default();
        for e in &found {
            window.push(e.burst());
        }
        let n = burst_sorter::classify_all(
            window.as_slice(),
            None,
            &burst_sorter::Config::default(),
            &elrs_detector::Config::default(),
            &hop_detector::Config::default(),
            |_, _| {},
        );
        assert_eq!(n, 0);
    }
    // 5 captures x 6600 frames x 400 bins = 13.2 million noise readings
    println!("noise only: {bursts} bursts reported, {blips} blips discarded as too short");
    assert!(bursts <= 5, "a regression bound on this model, not a false-alarm rate: {bursts}");
}
