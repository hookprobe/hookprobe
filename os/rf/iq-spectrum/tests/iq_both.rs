// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Both Layer-3 paths from one sample stream: 1.3 seconds of synthetic complex baseband
//! at 16 MS/s around 868 MHz, through the transform, into the `spectrum-ingest` pipeline.
//!
//! Two signals over Gaussian noise, both made up for this test:
//!
//! - **A hopping link** on the EU868 channel plan: a 2 ms packet every 5 ms, each a
//!   chirp sweeping 500 kHz every 128 µs.
//! - **A steady emitter** around 873 MHz, clear of the link's channels: a carrier that
//!   sweeps 3 MHz as a sawtooth every 64 µs and never pauses.
//!
//! Neither is a model of a real transmitter, and no pairing of a control link with a
//! video link is implied: the two are side by side only to show that each path finds its
//! own and leaves the other's alone. There is no DC offset, no I/Q imbalance and no
//! filter slope. This says nothing about a real receiver, and nothing about speed.

use elrs_detector::{sim, DOMAINS};
use iq_spectrum::{Config, Spectrum, Window};
use rf_evidence::{Source, Stage};
use spectrum_ingest::{Event, Ingest, Span, SteadyDetection, WindowReport};
use std::f64::consts::PI;

const BINS: usize = 256;
const RATE: u32 = 16_000_000;
const CENTRE_HZ: u64 = 868_000_000;
const NOISE: f64 = 30.0;
const LINK: f64 = 120.0;
const STEADY: f64 = 300.0;
const STEADY_HZ: u64 = 873_000_000;
const STEADY_SWEEP_HZ: f64 = 3_000_000.0;
/// Frames a burst must last: 12 x 16 µs = 192 µs, as in the other tests.
const MIN_FRAMES: u16 = 12;
/// The steady path's window: 200 ms of 16 µs frames. The pipeline's own stays 400 ms.
const STEADY_WINDOW: u32 = 12_500;
/// 1.3 s.
const SAMPLES: u64 = 20_800_000;

struct Rng(u64);
impl Rng {
    fn unit(&mut self) -> f64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 11) as f64 + 1.0) / (1u64 << 53) as f64
    }
    fn gauss_pair(&mut self) -> (f64, f64) {
        let r = (-2.0 * self.unit().ln()).sqrt();
        let a = 2.0 * PI * self.unit();
        (r * a.cos(), r * a.sin())
    }
}

struct Seen {
    detections: Vec<spectrum_ingest::Detection>,
    spans: Vec<Span>,
    steady: Vec<SteadyDetection>,
    windows: Vec<WindowReport>,
}

fn capture(seed: u64, link: bool, steady: bool) -> Seen {
    let cfg = Config { centre_hz: CENTRE_HZ, sample_rate_hz: RATE, hop: BINS, window: Window::Hann, start_us: 0 };
    let mut spectrum = Spectrum::<BINS>::new(cfg).unwrap();
    let extractor = burst_extract::Config { min_frames: MIN_FRAMES, ..spectrum.extractor_config() };
    let mut pipeline = spectrum_ingest::Config::new(extractor, 7, 20);
    pipeline.steady.as_mut().unwrap().window_frames = STEADY_WINDOW;
    let mut ingest = Ingest::<BINS, 256>::new(pipeline).unwrap();

    let dom = DOMAINS.iter().find(|d| d.name == "EU868").unwrap();
    let mut rng = Rng(seed);
    let mut seen = Seen { detections: Vec::new(), spans: Vec::new(), steady: Vec::new(), windows: Vec::new() };
    let mut sort = |e: Event| match e {
        Event::Detection(d) => seen.detections.push(d),
        Event::Span(s) => seen.spans.push(s),
        Event::Steady(s) => seen.steady.push(s),
        Event::Window(w) => seen.windows.push(w),
        other => panic!("no calibrated floor range was set, so no reception event: {other:?}"),
    };
    let mut chunk = Vec::with_capacity(1000);
    let (mut link_phase, mut steady_phase) = (0.0f64, 0.0f64);
    for i in 0..SAMPLES {
        let t_us = i as f64 * 1e6 / RATE as f64;
        let (ni, nq) = rng.gauss_pair();
        let (mut si, mut sq) = (NOISE * ni, NOISE * nq);
        if link && t_us >= 5_017.0 {
            let n = ((t_us - 5_017.0) / 5_000.0) as u64;
            let into = t_us - 5_017.0 - (n * 5_000) as f64;
            if into < 2_000.0 {
                let channel = dom.channel_hz(sim::hop_channel(0x00C0_FFEE, n / 4, dom.channels));
                let offset = channel as f64 - CENTRE_HZ as f64 + ((into / 128.0).fract() - 0.5) * 500_000.0;
                link_phase += 2.0 * PI * offset / RATE as f64;
                si += LINK * link_phase.cos();
                sq += LINK * link_phase.sin();
            }
        }
        if steady {
            let offset = STEADY_HZ as f64 - CENTRE_HZ as f64 + ((t_us / 64.0).fract() - 0.5) * STEADY_SWEEP_HZ;
            steady_phase += 2.0 * PI * offset / RATE as f64;
            si += STEADY * steady_phase.cos();
            sq += STEADY * steady_phase.sin();
        }
        chunk.push([si.round() as i16, sq.round() as i16]);
        if chunk.len() == 1000 || i + 1 == SAMPLES {
            spectrum.push(&chunk, |t, bins| ingest.push_frame(t, bins, &mut sort).unwrap());
            chunk.clear();
        }
    }
    ingest.finish(&mut sort);
    seen
}

#[test]
fn a_hopping_link_and_a_steady_emitter_in_one_stream_are_each_found() {
    let seen = capture(1, true, true);
    for w in &seen.windows {
        println!("{w:?}");
    }
    for s in &seen.spans {
        println!("{s:?}");
    }

    // the hopping path: the link, once in each full 400 ms window
    assert_eq!(seen.windows.len(), 4);
    assert!(seen.detections.len() >= 3, "{}", seen.detections.len());
    for d in &seen.detections {
        assert_eq!((d.evidence.source, d.evidence.stage), (Source::ElrsSignature, Stage::Detection));
        let em = d.evidence.emitter.unwrap();
        assert_eq!((em.rule.name, em.domain, em.interval_us, em.hop_interval), ("expresslrs-fhss", "EU868", 5_000, 4));
    }
    for w in seen.windows.iter().filter(|w| w.window.length_us == 400_000) {
        assert_eq!((w.detections, w.lost), (1, 0));
        assert!((78..=84).contains(&w.bursts), "about 80 packets and few strays: {}", w.bursts);
    }

    // the steady path: one span, where the carrier is, in each of its six 200 ms windows
    assert_eq!(seen.spans.len(), 6, "the link's packets are no span");
    for s in &seen.spans {
        assert!(s.centre_hz.abs_diff(STEADY_HZ) <= 150_000, "{s:?}");
        assert!(s.width_hz.abs_diff(3_000_000) <= 400_000 && !s.clipped, "{s:?}");
    }
    // one window to see it, three to measure it: the rule fires in the fourth, fifth and sixth
    assert_eq!(seen.steady.len(), 3);
    for (k, s) in seen.steady.iter().enumerate() {
        println!("{:?}", s.found);
        assert_eq!((s.found.window_start_us, s.found.steady_windows), ((k as u64 + 3) * 200_000, k as u16 + 3));
        assert!(s.found.duty_pct >= 99 && s.found.centre_hz.abs_diff(STEADY_HZ) <= 150_000);
        assert_eq!((s.evidence.source, s.evidence.stage), (Source::SteadyEmitter, Stage::Detection));
        let em = s.evidence.emitter.unwrap();
        assert_eq!((em.rule.name, em.protocol, em.domain), ("steady-emitter", "unknown steady emitter", ""));
        assert!(em.band_low_hz < STEADY_HZ && STEADY_HZ < em.band_high_hz && em.confidence_pct <= 50);
        assert!(!s.evidence.raises_threat_alert_alone() && !s.evidence.establishes_identity());
    }
    assert_eq!(seen.windows.iter().map(|w| w.steady).sum::<u16>(), 3);
    assert_eq!(seen.windows.iter().map(|w| w.occupied_spans).sum::<u16>(), 6);
}

#[test]
fn each_alone_is_found_by_its_own_path_only() {
    let link = capture(2, true, false);
    assert!(link.detections.len() >= 3);
    assert!(link.spans.is_empty() && link.steady.is_empty(), "packets on many channels are no span: {:?}", link.spans);

    let steady = capture(3, false, true);
    assert_eq!((steady.spans.len(), steady.steady.len()), (6, 3));
    assert!(steady.detections.is_empty(), "what stays on air is no hopper");
    for w in &steady.windows {
        println!("{w:?}");
        assert_eq!((w.detections, w.groups), (0, 0));
    }
}
