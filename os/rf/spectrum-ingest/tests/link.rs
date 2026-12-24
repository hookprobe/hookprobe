// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The pipeline on a synthetic capture with noise in every bin: 1.3 seconds of spectra
//! carrying an ExpressLRS-like link, and the same with nothing on air.
//!
//! The spectra are a model, not a recording: exponentially distributed noise (one
//! un-averaged FFT per frame) with a rectangular signal added. This shows the pipeline
//! holds together over several windows. It says nothing about a real receiver.

use burst_extract::power_to_db10;
use elrs_detector::{HopSequence, DOMAINS};
use rf_evidence::{Source, Stage};
use spectrum_ingest::{Config, Event, Ingest};

const BINS: usize = 400;
const FIRST_BIN_HZ: u64 = 2_399_950_000;
const BIN_HZ: u64 = 200_000;
/// Not a divisor of the packet interval, so burst times are quantised unevenly.
const FRAME_US: u64 = 64;
const NOISE: f64 = 1_000.0;
/// 20 dB above the mean noise.
const SIGNAL: f64 = 100_000.0;
/// The mean of 100*log10 of exponentially distributed noise of mean 1000: 300 - 25.
const NOISE_DB10: i16 = 275;

struct Rng(u64);
impl Rng {
    fn exp(&mut self) -> f64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        -(((self.0 >> 11) as f64 + 1.0) / (1u64 << 53) as f64).ln()
    }
}

fn overlap(a0: u64, a1: u64, b0: u64, b1: u64) -> u64 {
    a1.min(b1).saturating_sub(a0.max(b0))
}

/// Run `frames` frames through a pipeline. With `link`, a packet of 1.5 ms goes out
/// every 4 ms from 5.017 ms on the frequency `link(n)`, 406 kHz either side.
fn capture(seed: u64, frames: u64, link: Option<&dyn Fn(u64) -> u64>) -> Vec<Event> {
    let spectrum = burst_extract::Config::new(FIRST_BIN_HZ, BIN_HZ as u32, FRAME_US as u32);
    let cfg = Config { floor_range_db10: Some((NOISE_DB10 - 30, NOISE_DB10 + 30)), degraded_after_us: 400_000, ..Config::new(spectrum, 7, 20) };
    let mut ing = Ingest::<BINS, 256>::new(cfg).unwrap();
    let mut rng = Rng(seed);
    let mut out = Vec::new();
    let mut bins = [0i16; BINS];
    for f in 0..frames {
        let t = f * FRAME_US;
        let on_air = link.and_then(|freq| {
            let n = (t + FRAME_US).checked_sub(5_017)? / 4_000;
            let start = 5_017 + n * 4_000;
            let share = overlap(t, t + FRAME_US, start, start + 1_500);
            (share > 0).then(|| (share as f64 / FRAME_US as f64, freq(n)))
        });
        for (i, b) in bins.iter_mut().enumerate() {
            let mut p = NOISE * rng.exp();
            if let Some((share, fc)) = on_air {
                let centre = FIRST_BIN_HZ + i as u64 * BIN_HZ;
                p += SIGNAL * share * overlap(centre - BIN_HZ / 2, centre + BIN_HZ / 2, fc - 406_000, fc + 406_000) as f64 / BIN_HZ as f64;
            }
            *b = power_to_db10(p as u32);
        }
        ing.push_frame(t, &bins, |e| out.push(e)).unwrap();
    }
    ing.finish(|e| out.push(e));
    out
}

#[test]
fn a_link_in_noise_fires_in_every_window() {
    let dom = DOMAINS.iter().find(|d| d.name == "ISM2G4").unwrap();
    let seq = HopSequence::build(0x00C0_FFEE, dom);
    let freq = |n: u64| dom.channel_hz(seq.channel_at((n / 4) as usize));
    let events = capture(1, 20_313, Some(&freq)); // 1.3 s: three full windows and a short one

    let mut windows = 0;
    let mut fired = 0;
    for e in &events {
        match e {
            Event::Detection(d) => {
                fired += 1;
                assert_eq!((d.evidence.source, d.evidence.stage), (Source::ElrsSignature, Stage::Detection));
                let em = d.evidence.emitter.unwrap();
                assert_eq!((em.rule.name, em.domain, em.interval_us, em.hop_interval), ("expresslrs-fhss", "ISM2G4", 4_000, 4));
                assert_eq!(d.evidence.provenance.time_uncertainty_us, 20 + FRAME_US as u32);
                assert!((d.window.start_us..d.window.start_us + d.window.length_us as u64).contains(&d.evidence.provenance.rx_time_us));
            }
            Event::Window(w) => {
                windows += 1;
                println!("{w:?}");
                assert_eq!(w.lost, 0);
                assert!((NOISE_DB10 - 15..=NOISE_DB10 + 15).contains(&w.floor_db10), "floor {}", w.floor_db10);
                if w.window.length_us == 400_000 {
                    assert_eq!(w.detections, 1);
                    assert!((98..=103).contains(&w.bursts), "about 100 packets and few strays: {}", w.bursts);
                }
            }
            other => panic!("the floor stayed in its range, so no reception event: {other:?}"),
        }
    }
    assert_eq!(windows, 4);
    assert!(fired >= 3, "once in each full window: {fired}");
}

#[test]
fn noise_alone_fires_nothing() {
    let mut strays = 0;
    for seed in 0..3u64 {
        let events = capture(200 + seed, 20_313, None);
        for e in &events {
            match e {
                Event::Window(w) => {
                    strays += w.bursts;
                    assert_eq!((w.detections, w.groups, w.lost), (0, 0, 0));
                }
                other => panic!("nothing but window reports expected: {other:?}"),
            }
        }
        assert_eq!(events.len(), 4);
    }
    // 3 captures x 20313 frames x 400 bins = 24.4 million noise readings
    println!("noise only: {strays} stray bursts");
    assert!(strays <= 10, "a regression bound on this model, not a false-alarm rate: {strays}");
}
