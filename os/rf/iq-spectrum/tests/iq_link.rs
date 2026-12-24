// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Layer 3 from samples to a detection: 1.3 seconds of synthetic complex baseband at
//! 8 MS/s around 866.4 MHz, carrying a link on the EU868 channel plan, and the same with
//! nothing on air.
//!
//! The samples are a model, not a recording: Gaussian noise in I and Q, and for each
//! packet a constant-amplitude chirp that sweeps 500 kHz every 128 µs for 2 ms. The
//! packet length and the chirp are choices made for this test; they are not taken from a
//! real transmitter. There is no DC offset, no I/Q imbalance, no filter slope and no
//! other emitter. This shows the stages fit together from the sample stream on. It says
//! nothing about a real receiver, and nothing about speed.

use elrs_detector::{sim, DOMAINS};
use iq_spectrum::{Config, Spectrum, Window};
use rf_evidence::{Source, Stage};
use spectrum_ingest::{Event, Ingest};
use std::f64::consts::PI;

const BINS: usize = 256;
const RATE: u32 = 8_000_000;
const CENTRE_HZ: u64 = 866_400_000;
/// Standard deviation of the noise in I and in Q, counts.
const NOISE: f64 = 30.0;
/// Amplitude of a packet, counts: about 9 dB above the noise over the whole 8 MHz, and
/// far more than that inside the few bins it occupies at any moment.
const SIGNAL: f64 = 120.0;
const PACKET_EVERY_US: u64 = 5_000;
const PACKET_US: u64 = 2_000;
const FIRST_PACKET_US: u64 = 5_017;
const CHIRP_US: f64 = 128.0;
const CHIRP_HZ: f64 = 500_000.0;
/// Frames a burst must last: 6 x 32 µs = 192 µs.
const MIN_FRAMES: u16 = 6;

struct Rng(u64);
impl Rng {
    fn unit(&mut self) -> f64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 11) as f64 + 1.0) / (1u64 << 53) as f64
    }
    /// Two independent Gaussian values of standard deviation 1.
    fn gauss_pair(&mut self) -> (f64, f64) {
        let r = (-2.0 * self.unit().ln()).sqrt();
        let a = 2.0 * PI * self.unit();
        (r * a.cos(), r * a.sin())
    }
}

/// Run `samples` samples through spectrum → pipeline. With `link`, packet `n` goes out
/// on the frequency `link(n)`.
fn capture(seed: u64, samples: u64, link: Option<&dyn Fn(u64) -> u64>) -> (Vec<Event>, u64) {
    let cfg = Config { centre_hz: CENTRE_HZ, sample_rate_hz: RATE, hop: BINS, window: Window::Hann, start_us: 0 };
    let mut spectrum = Spectrum::<BINS>::new(cfg).unwrap();
    // The extractor's default asks for three frames. Its other tests use 64 µs frames, so
    // that is 192 µs; at 32 µs a frame the same shortest burst is six frames. With three,
    // noise alone gives 26 stray bursts in the run below instead of the number printed.
    let extractor = burst_extract::Config { min_frames: MIN_FRAMES, ..spectrum.extractor_config() };
    let mut ingest = Ingest::<BINS, 256>::new(spectrum_ingest::Config::new(extractor, 7, 20)).unwrap();
    let mut rng = Rng(seed);
    let mut events = Vec::new();
    let mut chunk = Vec::with_capacity(1000);
    let mut phase = 0.0f64;
    for i in 0..samples {
        let t_us = i as f64 * 1e6 / RATE as f64;
        let (ni, nq) = rng.gauss_pair();
        let (mut si, mut sq) = (NOISE * ni, NOISE * nq);
        if let Some(freq) = link {
            let since_first = t_us - FIRST_PACKET_US as f64;
            if since_first >= 0.0 {
                let n = (since_first / PACKET_EVERY_US as f64) as u64;
                let into = since_first - (n * PACKET_EVERY_US) as f64;
                if into < PACKET_US as f64 {
                    // a sawtooth in frequency, 250 kHz either side of the channel centre
                    let sweep = ((into / CHIRP_US).fract() - 0.5) * CHIRP_HZ;
                    let offset_hz = freq(n) as f64 - CENTRE_HZ as f64 + sweep;
                    phase += 2.0 * PI * offset_hz / RATE as f64;
                    si += SIGNAL * phase.cos();
                    sq += SIGNAL * phase.sin();
                }
            }
        }
        chunk.push([si.round() as i16, sq.round() as i16]);
        // samples arrive in blocks that are not a multiple of the frame length
        if chunk.len() == 1000 || i + 1 == samples {
            spectrum.push(&chunk, |t, bins| ingest.push_frame(t, bins, |e| events.push(e)).unwrap());
            chunk.clear();
        }
    }
    ingest.finish(|e| events.push(e));
    (events, spectrum.frames())
}

/// 1.3 s: three full 400 ms windows and a short one.
const SAMPLES: u64 = 10_400_000;

#[test]
fn a_link_in_the_sample_stream_fires_in_every_window() {
    let dom = DOMAINS.iter().find(|d| d.name == "EU868").unwrap();
    let freq = |n: u64| dom.channel_hz(sim::hop_channel(0x00C0_FFEE, n / 4, dom.channels));
    let (events, frames) = capture(1, SAMPLES, Some(&freq));
    assert_eq!(frames, SAMPLES / BINS as u64);

    let mut windows = 0;
    let mut fired = 0;
    for e in &events {
        match e {
            Event::Detection(d) => {
                fired += 1;
                assert_eq!((d.evidence.source, d.evidence.stage), (Source::ElrsSignature, Stage::Detection));
                let em = d.evidence.emitter.unwrap();
                assert_eq!((em.rule.name, em.domain, em.interval_us, em.hop_interval), ("expresslrs-fhss", "EU868", 5_000, 4));
                assert!(!d.evidence.raises_threat_alert_alone() && !d.evidence.establishes_identity());
            }
            Event::Window(w) => {
                windows += 1;
                println!("{w:?}");
                assert_eq!(w.lost, 0);
                if w.window.length_us == 400_000 {
                    assert_eq!(w.detections, 1);
                    assert!((78..=83).contains(&w.bursts), "about 80 packets and few strays: {}", w.bursts);
                }
            }
            other => panic!("no calibrated floor range was set, so no reception event: {other:?}"),
        }
    }
    assert_eq!(windows, 4);
    assert!(fired >= 3, "once in each full window: {fired}");
}

#[test]
fn noise_alone_in_the_sample_stream_fires_nothing() {
    let mut strays = 0;
    for seed in 0..2u64 {
        let (events, frames) = capture(300 + seed, SAMPLES, None);
        for e in &events {
            match e {
                Event::Window(w) => {
                    strays += w.bursts;
                    assert_eq!((w.detections, w.groups, w.lost), (0, 0, 0));
                }
                other => panic!("nothing but window reports expected: {other:?}"),
            }
        }
        assert_eq!((events.len(), frames), (4, SAMPLES / BINS as u64));
    }
    // 2 captures x 40625 frames x 256 bins = 20.8 million noise readings
    println!("noise only: {strays} stray bursts");
    assert!(strays <= 10, "a regression bound on this model, not a false-alarm rate: {strays}");
}
