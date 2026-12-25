// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! From samples to a steady emitter: half a second of synthetic complex baseband at
//! 16 MS/s around 5800 MHz, through the transform, into `steady-detector`.
//!
//! Two signals over Gaussian noise, both made up for this test:
//!
//! - **Steady**, around 5803 MHz: a constant-amplitude carrier whose frequency sweeps
//!   5 MHz as a sawtooth every 64 µs and never pauses. Its energy is in a different
//!   part of its channel in every frame.
//! - **In packets**, around 5796 MHz: a carrier sweeping 3 MHz every 16 µs, on for 2 ms
//!   and off for 2 ms.
//!
//! Neither is a model of a real video transmitter; no such signal has been measured
//! here. There is no DC offset, no I/Q imbalance and no filter slope. This shows the
//! stages fit together, that time on air separates the two, and that the rhythm of the one
//! in packets is found.

use iq_spectrum::{Spectrum, Window};
use std::f64::consts::PI;
use steady_detector::{Config, Detector, Event, Periodic, Span, Steady};

const BINS: usize = 256;
const RATE: u32 = 16_000_000;
const CENTRE_HZ: u64 = 5_800_000_000;
/// 100 ms windows: 6250 frames of 16 µs.
const WINDOW_FRAMES: u32 = 6_250;
const WINDOWS: u64 = 5;
const NOISE: f64 = 30.0;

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

/// A carrier whose offset from the capture centre sweeps as a sawtooth.
struct Sweep {
    centre_offset_hz: f64,
    sweep_hz: f64,
    period_us: f64,
    amplitude: f64,
    /// On for `on_us` out of every `cycle_us`; always on if they are equal.
    on_us: f64,
    cycle_us: f64,
    phase: f64,
}

impl Sweep {
    fn sample(&mut self, t_us: f64) -> (f64, f64) {
        if t_us % self.cycle_us >= self.on_us {
            return (0.0, 0.0);
        }
        let offset = self.centre_offset_hz + ((t_us / self.period_us).fract() - 0.5) * self.sweep_hz;
        self.phase += 2.0 * PI * offset / RATE as f64;
        (self.amplitude * self.phase.cos(), self.amplitude * self.phase.sin())
    }
}

fn capture(seed: u64, mut signals: Vec<Sweep>) -> (Vec<Span>, Vec<Steady>, Vec<Periodic>, u64) {
    let cfg = iq_spectrum::Config { centre_hz: CENTRE_HZ, sample_rate_hz: RATE, hop: BINS, window: Window::Hann, start_us: 0 };
    let mut spectrum = Spectrum::<BINS>::new(cfg).unwrap();
    let det_cfg = Config { window_frames: WINDOW_FRAMES, ..Config::new(spectrum.first_bin_hz(), spectrum.bin_hz(), spectrum.frame_us()) };
    let mut det = Detector::<BINS, 4>::new(det_cfg).unwrap();
    let mut rng = Rng(seed);
    let (mut spans, mut fired, mut periodic) = (Vec::new(), Vec::new(), Vec::new());
    let mut chunk = Vec::with_capacity(4096);
    let samples = WINDOWS * WINDOW_FRAMES as u64 * BINS as u64;
    for i in 0..samples {
        let t_us = i as f64 * 1e6 / RATE as f64;
        let (ni, nq) = rng.gauss_pair();
        let (mut si, mut sq) = (NOISE * ni, NOISE * nq);
        for s in signals.iter_mut() {
            let (a, b) = s.sample(t_us);
            si += a;
            sq += b;
        }
        chunk.push([si.round() as i16, sq.round() as i16]);
        if chunk.len() == 4096 || i + 1 == samples {
            spectrum.push(&chunk, |t, bins| {
                det.push_frame(t, bins, |e| match e {
                    Event::Span(s) => spans.push(s),
                    Event::Detection(d) => fired.push(d),
                    Event::Periodic(p) => periodic.push(p),
                    Event::Window(w) => println!("{w:?}"),
                })
                .unwrap()
            });
            chunk.clear();
        }
    }
    (spans, fired, periodic, det.windows())
}

fn steady() -> Sweep {
    Sweep { centre_offset_hz: 3_000_000.0, sweep_hz: 5_000_000.0, period_us: 64.0, amplitude: 300.0, on_us: 1.0, cycle_us: 1.0, phase: 0.0 }
}

fn packets() -> Sweep {
    Sweep { centre_offset_hz: -4_000_000.0, sweep_hz: 3_000_000.0, period_us: 16.0, amplitude: 300.0, on_us: 2_000.0, cycle_us: 4_000.0, phase: 0.0 }
}

#[test]
fn a_carrier_that_never_pauses_fires_and_one_in_packets_does_not() {
    let (spans, fired, periodic, windows) = capture(1, vec![steady(), packets()]);
    assert_eq!(windows, WINDOWS);
    for s in &spans {
        println!("{s:?}");
    }
    let near = |s: &Span, hz: u64| s.centre_hz.abs_diff(hz) <= 500_000;
    let steady_spans: Vec<_> = spans.iter().filter(|s| near(s, 5_803_000_000)).collect();
    let packet_spans: Vec<_> = spans.iter().filter(|s| near(s, 5_796_000_000)).collect();
    assert_eq!((steady_spans.len(), packet_spans.len(), spans.len()), (5, 5, 10), "both in every window and nothing else");

    for (k, s) in steady_spans.iter().enumerate() {
        assert!(s.width_hz.abs_diff(5_000_000) <= 600_000 && !s.clipped, "{s:?}");
        assert_eq!(s.duty_pct.is_some(), k >= 1);
        assert!(s.duty_pct.is_none_or(|d| d >= 99), "on air all the time: {s:?}");
    }
    for (k, s) in packet_spans.iter().enumerate() {
        assert!(s.width_hz.abs_diff(3_000_000) <= 600_000 && !s.clipped, "{s:?}");
        assert!(s.duty_pct.is_none_or(|d| (48..=53).contains(&d)), "on air half the time: {s:?}");
        assert_eq!(s.duty_pct.is_some(), k >= 1);
    }

    // three measured windows after the one it was first seen in: it fires in the fourth and fifth
    assert_eq!(fired.len(), 2);
    for (d, steady_windows) in fired.iter().zip([3, 4]) {
        assert!(d.centre_hz.abs_diff(5_803_000_000) <= 500_000 && d.width_hz.abs_diff(5_000_000) <= 600_000, "{d:?}");
        assert_eq!((d.steady_windows, d.first_seen_us, d.plan), (steady_windows, 0, None));
        assert!(d.duty_pct >= 99);
    }

    // the one in packets is not steady, and its rhythm is found: 2 ms on, 2 ms off, so a
    // start every 4 ms, 25 of them in each 100 ms window
    assert_eq!(periodic.len(), 2);
    for (p, periodic_windows) in periodic.iter().zip([3, 4]) {
        println!("{p:?}");
        assert!(p.centre_hz.abs_diff(5_796_000_000) <= 500_000 && p.width_hz.abs_diff(3_000_000) <= 600_000, "{p:?}");
        assert!(p.period_us.abs_diff(4_000) <= 16, "good to one frame: {}", p.period_us);
        assert_eq!((p.starts, p.periodic_windows, p.first_seen_us, p.plan), (25, periodic_windows, 0, None));
        assert!((48..=53).contains(&p.duty_pct));
    }
}

#[test]
fn noise_alone_in_the_sample_stream_gives_no_span() {
    let (spans, fired, periodic, windows) = capture(2, Vec::new());
    assert_eq!((spans.len(), fired.len(), periodic.len(), windows), (0, 0, 0, WINDOWS));
}
