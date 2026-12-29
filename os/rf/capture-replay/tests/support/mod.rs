// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A made-up recording, for the tests and for the `synth` example.
//!
//! 8 MS/s around 866.4 MHz. Noise in I and Q, and when a link is on air, for each packet
//! a constant-amplitude chirp that sweeps 500 kHz every 128 µs for 2 ms, a packet every
//! 5 ms, on the EU868 channel plan with a hop sequence made here. The packet length and
//! the chirp are choices made for the tests; they are not taken from a transmitter.
//!
//! Everything is made with integers, so the samples are the same on every machine:
//!
//! - **The noise** in each of I and Q is the sum of three evenly spread numbers. Its
//!   spread is the one asked for; it is roughly bell-shaped and never past three times
//!   its spread. A frame's bin sums 256 of them, which is what the pipeline sees.
//! - **The sine** is Bhaskara's rational approximation, within a fifth of a percent of
//!   the amplitude, so a packet carries faint harmonics a real sine would not.
//!
//! No filter slope, no gain steps, no spurs, no fading, no other emitter.

#![allow(dead_code)]

use capture_replay::Format;
use elrs_detector::{sim, DOMAINS};

pub const RATE: u32 = 8_000_000;
pub const CENTRE_HZ: u64 = 866_400_000;
pub const PACKET_EVERY_US: u64 = 5_000;
pub const PACKET_US: u64 = 2_000;
/// A link's first packet begins this long after it comes on air.
pub const FIRST_PACKET_US: u64 = 17;
const CHIRP_SAMPLES: u64 = 1_024; // 128 µs
const CHIRP_HZ: i64 = 500_000;
pub const LINK_SEED: u32 = 0x00C0_FFEE;

/// `amplitude × sin(phase)`, the phase a fraction of a turn in 32 bits.
pub fn sine(phase: u32, amplitude: i64) -> i64 {
    const HALF: i64 = 1 << 15;
    // the place in the half turn, and Bhaskara: 16 p (H - p) / (5 H² - 4 p (H - p))
    let p = ((phase & 0x7FFF_FFFF) >> 16) as i64;
    let y = p * (HALF - p);
    let v = 16 * y * amplitude / (5 * HALF * HALF - 4 * y);
    if phase >> 31 != 0 {
        -v
    } else {
        v
    }
}

/// The lowest and highest channel of the plan the made-up link is on, Hz.
pub fn link_band_hz() -> (u64, u64) {
    let dom = DOMAINS.iter().find(|d| d.name == "EU868").unwrap();
    (dom.channel_hz(0), dom.channel_hz(dom.channels - 1))
}

/// What a made-up recording holds.
#[derive(Debug, Clone, Copy)]
pub struct Synth {
    pub seed: u64,
    pub samples: u64,
    /// Spread of the noise in I and in Q, counts.
    pub noise: i64,
    /// Amplitude of a packet, counts.
    pub signal: i64,
    /// When the link is on air, microseconds from the first sample.
    pub on_air: Option<(u64, u64)>,
    /// Added to every I and every Q, counts: a receiver's DC offset.
    pub dc: (i64, i64),
    /// Q is multiplied by this over 100: a receiver whose two branches differ in gain.
    pub q_gain_pct: i64,
    /// This much of I over 100 is added to Q: a receiver whose two branches are not a
    /// quarter turn apart.
    pub q_leak_pct: i64,
    /// Something that never pauses: a carrier this far from the tuned frequency, Hz,
    /// sweeping this many Hz as a sawtooth every 64 µs, at this amplitude. Made up.
    pub steady: Option<(i64, i64, i64)>,
}

impl Synth {
    /// Noise of 6 counts and packets of 24: both fit in eight bits.
    pub fn new(seed: u64, samples: u64, on_air: Option<(u64, u64)>) -> Self {
        Synth { seed, samples, noise: 6, signal: 24, on_air, dc: (0, 0), q_gain_pct: 100, q_leak_pct: 0, steady: None }
    }

    /// The samples, in order, to `sink`.
    pub fn samples(&self, mut sink: impl FnMut([i16; 2])) {
        let dom = DOMAINS.iter().find(|d| d.name == "EU868").unwrap();
        let mut state = self.seed;
        let mut noise = || {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let sum = ((state >> 16) & 0xFFFF) + ((state >> 32) & 0xFFFF) + (state >> 48);
            // three numbers evenly spread over one unit have a spread of a half together
            ((sum as i64 - 98_304) * 2 * self.noise + 32_768).div_euclid(65_536)
        };
        let per_packet = PACKET_EVERY_US * RATE as u64 / 1_000_000;
        let packet_samples = PACKET_US * RATE as u64 / 1_000_000;
        let stretch = self.on_air.map(|(from, until)| ((from + FIRST_PACKET_US) * RATE as u64 / 1_000_000, until * RATE as u64 / 1_000_000));
        let (mut phase, mut packet, mut offset_hz) = (0u32, u64::MAX, 0i64);
        let mut steady_phase = 0u32;
        for i in 0..self.samples {
            let (mut si, mut sq) = (noise(), noise());
            if let Some((offset, width, amplitude)) = self.steady {
                let sweep = (i % 512) as i64 * width / 512 - width / 2;
                steady_phase = steady_phase.wrapping_add((((offset + sweep) << 32) / RATE as i64) as u32);
                si += sine(steady_phase.wrapping_add(1 << 30), amplitude);
                sq += sine(steady_phase, amplitude);
            }
            if let Some((first, last)) = stretch.filter(|(first, last)| (*first..*last).contains(&i)) {
                let n = (i - first) / per_packet;
                let into = (i - first) % per_packet;
                if into < packet_samples && first + n * per_packet + packet_samples <= last {
                    if n != packet {
                        packet = n;
                        offset_hz = dom.channel_hz(sim::hop_channel(LINK_SEED, n / 4, dom.channels)) as i64 - CENTRE_HZ as i64;
                    }
                    // a sawtooth in frequency, 250 kHz either side of the channel
                    let sweep = (into % CHIRP_SAMPLES) as i64 * CHIRP_HZ / CHIRP_SAMPLES as i64 - CHIRP_HZ / 2;
                    phase = phase.wrapping_add((((offset_hz + sweep) << 32) / RATE as i64) as u32);
                    si += sine(phase.wrapping_add(1 << 30), self.signal);
                    sq += sine(phase, self.signal);
                }
            }
            let (i_out, q_out) = (si + self.dc.0, (sq * self.q_gain_pct + si * self.q_leak_pct + 50).div_euclid(100) + self.dc.1);
            sink([i_out.clamp(i16::MIN as i64, i16::MAX as i64) as i16, q_out.clamp(i16::MIN as i64, i16::MAX as i64) as i16]);
        }
    }

    /// The recording as bytes in `format`, in pieces of at most `piece` samples. A
    /// value the format cannot hold is held to its range, as a receiver's converter does.
    pub fn bytes(&self, format: Format, piece: usize, mut sink: impl FnMut(&[u8])) {
        let mut out = Vec::with_capacity(piece * format.sample_bytes());
        let mut held = 0;
        self.samples(|sample| {
            for v in sample {
                match format {
                    Format::U8 => out.push((v.clamp(-128, 127) + 128) as u8),
                    Format::I8 => out.push(v.clamp(-128, 127) as i8 as u8),
                    Format::I16Le => out.extend_from_slice(&v.to_le_bytes()),
                    Format::F32Le => out.extend_from_slice(&(v as f32 / 32_768.0).to_le_bytes()),
                }
            }
            held += 1;
            if held == piece {
                sink(&out);
                out.clear();
                held = 0;
            }
        });
        if !out.is_empty() {
            sink(&out);
        }
    }
}
