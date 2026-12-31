// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # iq-spectrum
//!
//! The step before the Layer-3 front end. A receiver delivers complex baseband samples
//! (I and Q); the burst extractor wants a power spectrum several thousand times a
//! second. This crate turns the one into the other: window, Fourier transform, power,
//! decibels.
//!
//! ```text
//! antenna → tuner and sampler → I/Q samples → iq-spectrum → power spectra → burst-extract → …
//!           (radio hardware; not here)        (this crate)
//! ```
//!
//! It measures how much energy is in each slice of the band, frame by frame. It
//! demodulates nothing and never looks at what a transmission carries.
//!
//! ## What it is, and is not
//!
//! - **A software model, not the real-time front end.** It is written to be correct and
//!   readable, and to be the reference an FPGA or a faster implementation is checked
//!   against. Its speed has not been measured on any device, and nothing here says it
//!   keeps up with a given sample rate.
//! - **Not tested on real samples.** Every input is synthetic. A real receiver adds a
//!   DC offset, I/Q imbalance, spurs, gain steps and filter slopes; none is modelled.
//! - **Levels are on an arbitrary reference.** The spectrum is not normalised by the
//!   frame length or the window, so a level means something only against other levels
//!   from the same configuration. The burst extractor compares each bin with its own
//!   floor, which is all it needs.
//! - **The input needs some noise.** With a signal of only a count or two the power in a
//!   bin is a handful of integers and its decibel value jumps in large steps. A receiver
//!   whose gain puts its noise at a few counts or more is fine.
//!
//! ## How it works
//!
//! - **Framing.** `N` samples make a frame; a new frame starts every `hop` samples, so
//!   `hop = N` uses each sample once and `hop = N / 2` overlaps frames by half.
//! - **Window.** Each frame is multiplied by a Hann window (or none), in 15-bit fixed
//!   point.
//! - **Transform.** A radix-2 fast Fourier transform on 32-bit integers with 30-bit
//!   fixed-point sines and cosines. Nothing is scaled down between stages, so no
//!   precision is thrown away; 16-bit input and up to 4096 points cannot overflow.
//! - **Output.** `re² + im²` per bin, converted to tenths of a decibel, in **ascending
//!   frequency**: bin 0 is half the sample rate below the centre frequency.
//!
//! The sine table is computed with integer arithmetic when a [`Spectrum`] is built.
//! `no_std`, no heap, no floating point.

pub mod channel;

use burst_extract::power_to_db10;

/// The smallest and largest frame lengths. `N` must be a power of two between them.
pub const MIN_BINS: usize = 8;
pub const MAX_BINS: usize = 4096;

/// One in the fixed point the sines and cosines use.
const ONE_Q30: i64 = 1 << 30;
/// One in the fixed point the window uses.
const ONE_Q15: i32 = 1 << 15;
/// π/2 with 60 fractional bits.
const HALF_PI_Q60: i128 = 1_811_004_864_519_280_711;

/// The window applied to each frame before the transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// No window. A signal between two bins leaks across the whole spectrum.
    Rectangular,
    /// The Hann window. A signal spreads over about three bins and leaks little beyond.
    Hann,
}

/// What the receiver delivers and how to frame it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// The frequency the receiver is tuned to, Hz: the middle of the spectrum.
    pub centre_hz: u64,
    /// Complex samples per second, which is also the width of the spectrum in Hz.
    pub sample_rate_hz: u32,
    /// Samples from the start of one frame to the start of the next, `1..=N`.
    pub hop: usize,
    pub window: Window,
    /// The time of the first sample, microseconds on the sensor's clock.
    pub start_us: u64,
}

/// Why a configuration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// `N` is not a power of two between [`MIN_BINS`] and [`MAX_BINS`].
    FrameLength,
    /// `hop` is zero or more than `N`.
    Hop,
    /// The sample rate is zero or below `N` samples per second.
    SampleRate,
    /// The spectrum would start below 0 Hz: `centre_hz` is less than half the rate.
    Centre,
    /// A frame lasts less than a microsecond or more than `u32::MAX` of them.
    FramePeriod,
}

/// Turns a stream of complex samples into power spectra of `N` bins.
#[derive(Debug, Clone)]
pub struct Spectrum<const N: usize> {
    cfg: Config,
    tables: Transform<N>,
    /// Window weights, 15 fractional bits.
    win: [i32; N],
    re: [i32; N],
    im: [i32; N],
    /// Samples waiting to fill a frame.
    held: [[i16; 2]; N],
    filled: usize,
    /// Position in the stream of `held[0]`.
    first_index: u64,
    out: [i16; N],
    frames: u64,
}

/// `(cos, sin)` of `2πk/n`, 30 fractional bits. Integer arithmetic only: the angle is
/// folded into the first quarter turn and both are summed from their power series with
/// 60 fractional bits.
pub fn cos_sin_q30(k: usize, n: usize) -> (i32, i32) {
    let k = k % n;
    let quarter = 4 * k / n;
    let rest = 4 * k - quarter * n; // the angle past the quarter is (π/2) * rest / n
    let x = HALF_PI_Q60 * rest as i128 / n as i128;
    let x2 = (x * x) >> 60;

    let mut cos = 1i128 << 60;
    let mut sin = x;
    let mut cos_term = 1i128 << 60;
    let mut sin_term = x;
    let mut i = 1i128;
    while cos_term != 0 || sin_term != 0 {
        cos_term = -((cos_term * x2) >> 60) / ((2 * i - 1) * (2 * i));
        sin_term = -((sin_term * x2) >> 60) / ((2 * i) * (2 * i + 1));
        cos += cos_term;
        sin += sin_term;
        i += 1;
    }
    let round = |v: i128| ((v + (1 << 29)) >> 30) as i32;
    let (c, s) = (round(cos), round(sin));
    match quarter {
        0 => (c, s),
        1 => (-s, c),
        2 => (-c, -s),
        _ => (s, -c),
    }
}

/// `100 * log10(p)` for a 64-bit power, to within a tenth or two.
fn power_db10(p: u64) -> i16 {
    let extra = (64 - p.leading_zeros()).saturating_sub(32);
    // each bit shifted out is a factor of two: 3.0103 dB
    (power_to_db10((p >> extra) as u32) as i32 + (extra as i32 * 30_103 + 500) / 1_000) as i16
}

/// The transform by itself, for a reader that needs the values and not their power.
#[derive(Debug, Clone)]
pub struct Transform<const N: usize> {
    /// `cos(2πk/N)` and `sin(2πk/N)` for `k < N/2`, 30 fractional bits.
    cos: [i32; N],
    sin: [i32; N],
}

impl<const N: usize> Transform<N> {
    /// The tables for `N` bins, a power of two from [`MIN_BINS`] to [`MAX_BINS`].
    pub fn new() -> Option<Self> {
        if !N.is_power_of_two() || !(MIN_BINS..=MAX_BINS).contains(&N) {
            return None;
        }
        let mut t = Transform { cos: [0; N], sin: [0; N] };
        for k in 0..N / 2 {
            (t.cos[k], t.sin[k]) = cos_sin_q30(k, N);
        }
        Some(t)
    }

    /// In-place forward transform of `re`/`im`: `X[k] = Σ x[n] · e^(-2πi·kn/N)`. Values
    /// that began within 16 bits stay within 32.
    pub fn run(&self, re: &mut [i32; N], im: &mut [i32; N]) {
        let bits = N.trailing_zeros();
        for i in 0..N {
            let j = i.reverse_bits() >> (usize::BITS - bits);
            if j > i {
                re.swap(i, j);
                im.swap(i, j);
            }
        }
        let mut len = 2;
        while len <= N {
            let half = len / 2;
            let step = N / len;
            let mut start = 0;
            while start < N {
                for k in 0..half {
                    let wr = self.cos[k * step] as i64;
                    let wi = -(self.sin[k * step] as i64);
                    let (a, b) = (start + k, start + k + half);
                    let (xr, xi) = (re[b] as i64, im[b] as i64);
                    let tr = ((xr * wr - xi * wi + (ONE_Q30 >> 1)) >> 30) as i32;
                    let ti = ((xr * wi + xi * wr + (ONE_Q30 >> 1)) >> 30) as i32;
                    re[b] = re[a] - tr;
                    im[b] = im[a] - ti;
                    re[a] += tr;
                    im[a] += ti;
                }
                start += len;
            }
            len <<= 1;
        }
    }
}

impl<const N: usize> Spectrum<N> {
    /// Build the tables for `N` bins.
    pub fn new(cfg: Config) -> Result<Self, ConfigError> {
        let tables = Transform::new().ok_or(ConfigError::FrameLength)?;
        if cfg.hop == 0 || cfg.hop > N {
            return Err(ConfigError::Hop);
        }
        if (cfg.sample_rate_hz as usize) < N {
            return Err(ConfigError::SampleRate);
        }
        if cfg.centre_hz < cfg.sample_rate_hz as u64 / 2 {
            return Err(ConfigError::Centre);
        }
        let mut s = Spectrum {
            cfg,
            tables,
            win: [ONE_Q15; N],
            re: [0; N],
            im: [0; N],
            held: [[0; 2]; N],
            filled: 0,
            first_index: 0,
            out: [0; N],
            frames: 0,
        };
        if s.frame_us() == 0 {
            return Err(ConfigError::FramePeriod);
        }
        if cfg.window == Window::Hann {
            for (n, w) in s.win.iter_mut().enumerate() {
                // 0.5 - 0.5 cos(2πn/N)
                let (c, _) = cos_sin_q30(n, N);
                *w = ((ONE_Q30 - c as i64) >> 16) as i32;
            }
        }
        Ok(s)
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Spacing between bin centres, Hz (rounded down when `N` does not divide the rate).
    pub fn bin_hz(&self) -> u32 {
        self.cfg.sample_rate_hz / N as u32
    }

    /// Centre frequency of bin 0, Hz.
    pub fn first_bin_hz(&self) -> u64 {
        self.cfg.centre_hz - self.cfg.sample_rate_hz as u64 / 2
    }

    /// Time from one frame to the next, to the nearest microsecond; 0 if it does not
    /// fit (which [`Spectrum::new`] refuses).
    pub fn frame_us(&self) -> u32 {
        let rate = self.cfg.sample_rate_hz as u64;
        let us = (self.cfg.hop as u64 * 1_000_000 + rate / 2) / rate;
        if us > u32::MAX as u64 {
            0
        } else {
            us as u32
        }
    }

    /// The geometry of these spectra, as the burst extractor wants it, with its default
    /// thresholds.
    pub fn extractor_config(&self) -> burst_extract::Config {
        burst_extract::Config::new(self.first_bin_hz(), self.bin_hz(), self.frame_us())
    }

    /// Frames produced so far.
    pub fn frames(&self) -> u64 {
        self.frames
    }

    /// Samples held that have not yet filled a frame.
    pub fn pending(&self) -> usize {
        self.filled
    }

    /// The time of sample number `index` of the stream, microseconds. The start is the
    /// caller's statement: a stream said to begin so late that its samples pass the end
    /// of the time counter has them all at the end, and stops nothing.
    fn time_of(&self, index: u64) -> u64 {
        self.cfg.start_us.saturating_add((index as u128 * 1_000_000 / self.cfg.sample_rate_hz as u128) as u64)
    }

    /// Feed samples as they arrive, `[i, q]` each, in any chunk size. `sink` is called
    /// once per completed frame with the time of the frame's first sample and its `N`
    /// levels in tenths of a decibel, lowest frequency first.
    pub fn push(&mut self, iq: &[[i16; 2]], mut sink: impl FnMut(u64, &[i16; N])) {
        for &sample in iq {
            self.held[self.filled] = sample;
            self.filled += 1;
            if self.filled == N {
                self.run();
                let t = self.time_of(self.first_index);
                self.frames += 1;
                sink(t, &self.out);
                let hop = self.cfg.hop;
                self.held.copy_within(hop.., 0);
                self.filled = N - hop;
                self.first_index += hop as u64;
            }
        }
    }

    /// The spectrum of exactly one frame of samples, without touching the stream that
    /// [`push`](Self::push) keeps.
    pub fn transform(&mut self, frame: &[[i16; 2]; N]) -> &[i16; N] {
        let keep = self.held;
        self.held = *frame;
        self.run();
        self.held = keep;
        &self.out
    }

    /// Window, transform and convert `held` into `out`.
    fn run(&mut self) {
        for n in 0..N {
            let w = self.win[n];
            self.re[n] = (self.held[n][0] as i32 * w + (ONE_Q15 >> 1)) >> 15;
            self.im[n] = (self.held[n][1] as i32 * w + (ONE_Q15 >> 1)) >> 15;
        }
        self.tables.run(&mut self.re, &mut self.im);
        // bin k of the transform is frequency k/N of the rate for k < N/2 and
        // (k - N)/N above that; put the negative half first
        for i in 0..N {
            let k = (i + N / 2) % N;
            let (r, m) = (self.re[k] as i64, self.im[k] as i64);
            self.out[i] = power_db10((r * r + m * m) as u64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    fn cfg(rate: u32, hop: usize, window: Window) -> Config {
        Config { centre_hz: 868_000_000, sample_rate_hz: rate, hop, window, start_us: 0 }
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(0x2F6B_3A91_C4D7_E85B).wrapping_add(0x8B71_E3A5_96D2_4C17);
            self.0 >> 20
        }
        fn sample(&mut self, amplitude: i32) -> i16 {
            ((self.next() % (2 * amplitude as u64 + 1)) as i32 - amplitude) as i16
        }
    }

    /// A complex tone `cycles` cycles long per `n` samples (negative: below the centre).
    fn tone(n: usize, cycles: f64, amplitude: f64) -> Vec<[i16; 2]> {
        (0..n)
            .map(|i| {
                let a = 2.0 * PI * cycles * i as f64 / n as f64;
                [(amplitude * a.cos()).round() as i16, (amplitude * a.sin()).round() as i16]
            })
            .collect()
    }

    fn frame<const N: usize>(v: &[[i16; 2]]) -> [[i16; 2]; N] {
        let mut f = [[0i16; 2]; N];
        f.copy_from_slice(v);
        f
    }

    fn peak(bins: &[i16]) -> (usize, i16) {
        let mut best = (0, i16::MIN);
        for (i, &b) in bins.iter().enumerate() {
            if b > best.1 {
                best = (i, b);
            }
        }
        best
    }

    #[test]
    fn the_sine_table_matches_floating_point() {
        for n in [8usize, 64, 1000, 4096] {
            for k in 0..n {
                let (c, s) = cos_sin_q30(k, n);
                let a = 2.0 * PI * k as f64 / n as f64;
                let (ec, es) = (a.cos() * ONE_Q30 as f64, a.sin() * ONE_Q30 as f64);
                assert!((c as f64 - ec).abs() <= 1.0 && (s as f64 - es).abs() <= 1.0, "k={k} n={n}: {c} {s} vs {ec} {es}");
            }
        }
        assert_eq!(cos_sin_q30(0, 16), (1 << 30, 0));
        assert_eq!(cos_sin_q30(4, 16), (0, 1 << 30));
        assert_eq!(cos_sin_q30(8, 16), (-(1 << 30), 0));
        assert_eq!(cos_sin_q30(12, 16), (0, -(1 << 30)));
    }

    #[test]
    fn the_hann_window_matches_its_formula() {
        let s = Spectrum::<64>::new(cfg(64_000, 64, Window::Hann)).unwrap();
        for (n, &w) in s.win.iter().enumerate() {
            let expect = (0.5 - 0.5 * (2.0 * PI * n as f64 / 64.0).cos()) * ONE_Q15 as f64;
            assert!((w as f64 - expect).abs() <= 1.0, "n={n}: {w} vs {expect}");
        }
        assert_eq!((s.win[0], s.win[32]), (0, ONE_Q15));
        let r = Spectrum::<64>::new(cfg(64_000, 64, Window::Rectangular)).unwrap();
        assert!(r.win.iter().all(|&w| w == ONE_Q15));
    }

    #[test]
    fn the_transform_matches_a_direct_fourier_sum() {
        let mut rng = Rng(7);
        for _ in 0..4 {
            let input: Vec<[i16; 2]> = (0..64).map(|_| [rng.sample(30_000), rng.sample(30_000)]).collect();
            let mut s = Spectrum::<64>::new(cfg(64_000, 64, Window::Rectangular)).unwrap();
            s.held = frame(&input);
            s.run();
            for k in 0..64 {
                let (mut er, mut ei) = (0.0f64, 0.0f64);
                for (n, x) in input.iter().enumerate() {
                    let a = -2.0 * PI * (k * n) as f64 / 64.0;
                    er += x[0] as f64 * a.cos() - x[1] as f64 * a.sin();
                    ei += x[0] as f64 * a.sin() + x[1] as f64 * a.cos();
                }
                assert!((s.re[k] as f64 - er).abs() < 8.0 && (s.im[k] as f64 - ei).abs() < 8.0, "bin {k}: {} {} vs {er} {ei}", s.re[k], s.im[k]);
            }
        }
    }

    #[test]
    fn a_tone_lands_in_its_bin_with_the_level_the_arithmetic_gives() {
        let mut s = Spectrum::<256>::new(cfg(8_000_000, 256, Window::Rectangular)).unwrap();
        for cycles in [0i32, 1, 37, 127, -1, -90, -128] {
            let bins = *s.transform(&frame(&tone(256, cycles as f64, 1000.0)));
            let (at, level) = peak(&bins);
            assert_eq!(at as i32, 128 + cycles, "{cycles} cycles");
            // |X| = N * A, so the level is 100 * log10((256 * 1000)^2) = 1081.6
            assert!((level - 1082).abs() <= 2, "{cycles} cycles: level {level}");
            let next_best = bins.iter().enumerate().filter(|&(i, _)| i != at).map(|(_, &b)| b).max().unwrap();
            assert!(level - next_best > 500, "a tone on a bin centre leaks little: {next_best}");
        }
    }

    #[test]
    fn a_stream_said_to_begin_at_the_end_of_the_time_counter_stops_nothing() {
        // a frame every 64 µs, the first 100 µs before the end of the counter
        let c = Config { start_us: u64::MAX - 100, ..cfg(1_000_000, 64, Window::Hann) };
        let mut s = Spectrum::<64>::new(c).unwrap();
        let mut times = Vec::new();
        s.push(&vec![[100, -100]; 64 * 5], |t, _| times.push(u64::MAX - t));
        assert_eq!(times, [100, 36, 0, 0, 0], "microseconds before the end");
    }

    #[test]
    fn bins_map_to_frequencies_around_the_centre() {
        let s = Spectrum::<256>::new(cfg(8_000_000, 256, Window::Hann)).unwrap();
        assert_eq!((s.first_bin_hz(), s.bin_hz(), s.frame_us()), (864_000_000, 31_250, 32));
        let e = s.extractor_config();
        assert_eq!((e.first_bin_hz, e.bin_hz, e.frame_us), (864_000_000, 31_250, 32));
        // bin 128 is the centre frequency
        assert_eq!(e.first_bin_hz + 128 * e.bin_hz as u64, 868_000_000);
        let half = Spectrum::<256>::new(cfg(8_000_000, 128, Window::Hann)).unwrap();
        assert_eq!(half.frame_us(), 16);
    }

    #[test]
    fn the_hann_window_keeps_a_tone_between_bins_from_leaking() {
        let between = tone(256, 40.5, 1000.0);
        let mut rect = Spectrum::<256>::new(cfg(8_000_000, 256, Window::Rectangular)).unwrap();
        let mut hann = Spectrum::<256>::new(cfg(8_000_000, 256, Window::Hann)).unwrap();
        let r = *rect.transform(&frame(&between));
        let h = *hann.transform(&frame(&between));
        // 30 bins away from the tone
        let far = 128 + 70;
        assert!(r[far] - h[far] > 300, "rectangular {} against Hann {}", r[far], h[far]);
        // and the tone itself is still where it should be
        assert!(matches!(peak(&h).0, 168 | 169));
    }

    #[test]
    fn full_scale_input_at_the_largest_size_does_not_overflow() {
        let mut s = Spectrum::<4096>::new(cfg(8_192_000, 4096, Window::Rectangular)).unwrap();
        let dc = [[i16::MIN, i16::MIN]; 4096];
        let bins = *s.transform(&dc);
        let (at, level) = peak(&bins);
        assert_eq!(at, 2048);
        // |X|^2 = 2 * (4096 * 32768)^2: 100 * log10 of it is 1655.7
        assert!((level - 1656).abs() <= 2, "level {level}");
        let alternating: Vec<[i16; 2]> = (0..4096).map(|i| if i % 2 == 0 { [i16::MAX, i16::MIN] } else { [i16::MIN, i16::MAX] }).collect();
        let bins = *s.transform(&frame(&alternating));
        assert_eq!(peak(&bins).0, 0, "the fastest alternation is the lowest bin, half the rate below the centre");
    }

    #[test]
    fn silence_is_zero_everywhere() {
        let mut s = Spectrum::<64>::new(cfg(64_000, 64, Window::Hann)).unwrap();
        assert!(s.transform(&[[0, 0]; 64]).iter().all(|&b| b == 0));
    }

    #[test]
    fn decibels_of_a_wide_power_agree_with_floating_point() {
        for p in [1u64, 2, 1000, u32::MAX as u64, 1 << 32, (1 << 40) + 12345, 3 << 54, u64::MAX >> 7] {
            let expect = 100.0 * (p as f64).log10();
            assert!((power_db10(p) as f64 - expect).abs() <= 1.5, "{p}: {} vs {expect}", power_db10(p));
        }
        assert_eq!(power_db10(0), 0);
    }

    #[test]
    fn frames_are_cut_on_the_hop_and_stamped_with_their_first_sample() {
        // 1 MS/s: a sample every microsecond
        let c = Config { start_us: 5_000, ..cfg(1_000_000, 64, Window::Hann) };
        let mut whole = Spectrum::<64>::new(c).unwrap();
        let mut rng = Rng(3);
        let stream: Vec<[i16; 2]> = (0..64 * 5 + 20).map(|_| [rng.sample(500), rng.sample(500)]).collect();
        let mut frames = Vec::new();
        whole.push(&stream, |t, bins| frames.push((t, *bins)));
        assert_eq!(frames.iter().map(|f| f.0).collect::<Vec<_>>(), [5_000, 5_064, 5_128, 5_192, 5_256]);
        assert_eq!((whole.frames(), whole.pending()), (5, 20));

        // the same stream in ragged chunks gives the same frames
        let mut ragged = Spectrum::<64>::new(c).unwrap();
        let mut again = Vec::new();
        let mut at = 0;
        for size in [1usize, 63, 7, 100, 64, 2].iter().cycle() {
            if at >= stream.len() {
                break;
            }
            let end = (at + size).min(stream.len());
            ragged.push(&stream[at..end], |t, bins| again.push((t, *bins)));
            at = end;
        }
        assert_eq!(frames, again);

        // each streamed frame is the transform of its own 64 samples
        let mut one = Spectrum::<64>::new(c).unwrap();
        assert_eq!(*one.transform(&frame(&stream[128..192])), frames[2].1);
    }

    #[test]
    fn a_hop_of_half_a_frame_overlaps_frames_by_half() {
        let c = Config { start_us: 0, ..cfg(1_000_000, 32, Window::Hann) };
        let mut s = Spectrum::<64>::new(c).unwrap();
        let mut rng = Rng(9);
        let stream: Vec<[i16; 2]> = (0..64 * 3).map(|_| [rng.sample(500), rng.sample(500)]).collect();
        let mut frames = Vec::new();
        s.push(&stream, |t, bins| frames.push((t, *bins)));
        assert_eq!(frames.iter().map(|f| f.0).collect::<Vec<_>>(), [0, 32, 64, 96, 128]);
        let mut one = Spectrum::<64>::new(c).unwrap();
        assert_eq!(*one.transform(&frame(&stream[32..96])), frames[1].1);
        assert_eq!(*one.transform(&frame(&stream[96..160])), frames[3].1);
    }

    #[test]
    fn transform_does_not_disturb_the_stream() {
        let c = cfg(1_000_000, 64, Window::Hann);
        let mut rng = Rng(4);
        let stream: Vec<[i16; 2]> = (0..128).map(|_| [rng.sample(500), rng.sample(500)]).collect();
        let mut plain = Spectrum::<64>::new(c).unwrap();
        let mut expect = Vec::new();
        plain.push(&stream, |t, bins| expect.push((t, *bins)));

        let mut mixed = Spectrum::<64>::new(c).unwrap();
        let mut got = Vec::new();
        mixed.push(&stream[..40], |t, bins| got.push((t, *bins)));
        mixed.transform(&[[123, -45]; 64]);
        mixed.push(&stream[40..], |t, bins| got.push((t, *bins)));
        assert_eq!(expect, got);
    }

    #[test]
    fn unusable_configurations_are_refused() {
        let ok = cfg(8_000_000, 256, Window::Hann);
        assert!(Spectrum::<256>::new(ok).is_ok());
        assert_eq!(Spectrum::<100>::new(ok).err(), Some(ConfigError::FrameLength));
        assert_eq!(Spectrum::<4>::new(Config { hop: 4, ..ok }).err(), Some(ConfigError::FrameLength));
        assert_eq!(Spectrum::<256>::new(Config { hop: 0, ..ok }).err(), Some(ConfigError::Hop));
        assert_eq!(Spectrum::<256>::new(Config { hop: 257, ..ok }).err(), Some(ConfigError::Hop));
        assert_eq!(Spectrum::<256>::new(Config { sample_rate_hz: 100, ..ok }).err(), Some(ConfigError::SampleRate));
        assert_eq!(Spectrum::<256>::new(Config { centre_hz: 3_999_999, ..ok }).err(), Some(ConfigError::Centre));
        // one sample at 8 MS/s is an eighth of a microsecond
        assert_eq!(Spectrum::<256>::new(Config { hop: 1, ..ok }).err(), Some(ConfigError::FramePeriod));
    }

    #[test]
    fn the_sine_table_is_the_nearest_whole_number_and_not_the_one_below() {
        for k in 0..1_024 {
            let a = 2.0 * PI * k as f64 / 1_024.0;
            let want = [a.cos(), a.sin()].map(|v| (v * (1u64 << 30) as f64).round() as i32);
            assert_eq!(<[i32; 2]>::from(cos_sin_q30(k, 1_024)), want, "{k}");
        }
    }

    #[test]
    fn a_power_past_32_bits_gains_three_decibels_a_bit() {
        for (bits, db10) in [(1, 30), (2, 60), (3, 90), (10, 301), (31, 933)] {
            assert_eq!(power_db10(1 << (31 + bits)), power_to_db10(1 << 31) + db10, "{bits}");
        }
    }

    #[test]
    fn the_frame_period_is_the_nearest_microsecond() {
        // 64, 65 and 67 samples at two million a second: 32, 32.5 and 33.5
        let us = |hop| Spectrum::<128>::new(cfg(2_000_000, hop, Window::Hann)).unwrap().frame_us();
        assert_eq!([64, 65, 67].map(us), [32, 33, 34]);
    }
}
