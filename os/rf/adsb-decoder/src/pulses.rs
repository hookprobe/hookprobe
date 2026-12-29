// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! From samples at 1090 MHz to frames.
//!
//! A frame is on air for 120 µs, as pulses of half a microsecond on one carrier:
//!
//! | From | What |
//! |---|---|
//! | 0 µs | four pulses, starting at 0, 1, 3.5 and 4.5 µs, and nothing between them or up to 8 µs |
//! | 8 µs | 112 bits of 1 µs each: a pulse in the first half is a 1, in the second half a 0 |
//!
//! So the samples are looked at as energy in half microseconds, 240 of them to a frame.
//! A [`Reader`] adds up the power of the samples in each half microsecond, from every
//! sample on, and tries a frame wherever **each of the four pulses holds more than each
//! of the twelve halves that should be empty**. Each bit is the stronger of its two
//! halves. What comes out is read by [`read`], whose parity decides: a frame
//! is handed on only if it holds, and nothing is corrected.
//!
//! No level is set anywhere: the test compares halves of one stretch with each other.
//! That lets a weak frame through as well as a strong one and costs tries: noise alone
//! passes it at one start in 1820, the share of the ways to choose four of sixteen in
//! which the right four are the strongest. A try of noise is taken for a frame when the
//! format and 24 bits of parity happen to fit, about one in 480 million. (Both by
//! arithmetic, for halves that have nothing to do with each other.)
//!
//! What it cannot do: tell two frames on top of each other apart; find a frame that
//! starts while another is being read; or read a carrier that is off for part of a pulse
//! because the receiver's filter is too narrow. The carrier's own frequency does not
//! matter, since only power is looked at. Samples that begin in the middle of a half
//! microsecond spread each pulse over two; with two samples to a half that still leaves
//! the larger part where it belongs, and with one it can leave nothing to go by.

use crate::{read, Squitter};

/// Half microseconds in a frame with its preamble.
pub const HALVES: usize = 240;
/// The half microseconds of the preamble that hold a pulse, the first one leftmost.
pub const PREAMBLE: u16 = 0b1010_0001_0100_0000;
/// The most samples to a half microsecond: 20 million samples a second.
pub const MAX_PER_HALF: usize = 10;

/// A frame found in the samples, with its parity checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    pub squitter: Squitter,
    /// The sample its first pulse was taken to start at, counted from 0. Good to half a
    /// microsecond.
    pub first_sample: u64,
}

/// Running counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub samples: u64,
    /// Places where the preamble fitted.
    pub tries: u64,
    /// Frames handed on.
    pub frames: u64,
}

/// Reads samples of the band around 1090 MHz. `N` is the number of sums it keeps: at
/// least [`Reader::kept`] of the sample rate, 957 for 8 million samples a second.
#[derive(Clone)]
pub struct Reader<const N: usize> {
    rate_hz: u32,
    /// Samples to a half microsecond.
    per_half: usize,
    powers: [u32; MAX_PER_HALF],
    /// The power of the last `per_half` samples.
    sum: u64,
    /// The power of the half microsecond that starts at sample `t`, at `t % N`.
    halves: [u64; N],
    /// No frame starts before this sample: one was read up to here.
    free_from: u64,
    stats: Stats,
}

impl<const N: usize> Reader<N> {
    /// The sums a reader has to keep at this sample rate. `None` for a rate that has no
    /// whole number of samples in half a microsecond, or more than [`MAX_PER_HALF`].
    pub const fn kept(rate_hz: u32) -> Option<usize> {
        let per_half = (rate_hz / 2_000_000) as usize;
        if !rate_hz.is_multiple_of(2_000_000) || per_half == 0 || per_half > MAX_PER_HALF {
            return None;
        }
        Some((HALVES - 1) * per_half + 1)
    }

    /// `None` if the rate cannot be used or `N` is too small for it.
    pub fn new(rate_hz: u32) -> Option<Self> {
        Self::kept(rate_hz).filter(|kept| N >= *kept)?;
        let per_half = (rate_hz / 2_000_000) as usize;
        Some(Reader { rate_hz, per_half, powers: [0; MAX_PER_HALF], sum: 0, halves: [0; N], free_from: 0, stats: Stats::default() })
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// How long after the first sample this one was taken, microseconds.
    pub fn time_us(&self, sample: u64) -> u64 {
        (sample as u128 * 1_000_000 / self.rate_hz as u128) as u64
    }

    /// The next samples, I and Q, in pieces of any length. `sink` is given each frame
    /// once its last half microsecond is in.
    pub fn push(&mut self, samples: &[[i16; 2]], mut sink: impl FnMut(Received)) {
        for [i, q] in samples {
            let power = (*i as i32 * *i as i32) as u32 + (*q as i32 * *q as i32) as u32;
            let place = (self.stats.samples % self.per_half as u64) as usize;
            self.sum = self.sum + power as u64 - self.powers[place] as u64;
            self.powers[place] = power;
            self.stats.samples += 1;
            // the half microsecond that ends with this sample
            let Some(half) = self.stats.samples.checked_sub(self.per_half as u64) else { continue };
            self.halves[(half % N as u64) as usize] = self.sum;
            let Some(start) = half.checked_sub(((HALVES - 1) * self.per_half) as u64) else { continue };
            if start < self.free_from {
                continue;
            }
            if let Some(squitter) = self.try_at(start) {
                self.stats.frames += 1;
                self.free_from = start + (HALVES * self.per_half) as u64;
                sink(Received { squitter, first_sample: start });
            }
        }
    }

    fn try_at(&mut self, start: u64) -> Option<Squitter> {
        let half = |k: usize| self.halves[((start + (k * self.per_half) as u64) % N as u64) as usize];
        let (mut weakest_pulse, mut strongest_gap) = (u64::MAX, 0);
        for k in 0..16 {
            if PREAMBLE & (0x8000 >> k) != 0 {
                weakest_pulse = weakest_pulse.min(half(k));
            } else {
                strongest_gap = strongest_gap.max(half(k));
            }
            if weakest_pulse <= strongest_gap {
                return None;
            }
        }
        let mut frame = [0u8; crate::FRAME_BYTES];
        for bit in 0..8 * crate::FRAME_BYTES {
            let one = half(16 + 2 * bit) > half(17 + 2 * bit);
            frame[bit / 8] |= (one as u8) << (7 - bit % 8);
        }
        self.stats.tries += 1;
        read(&frame).ok()
    }
}

/// Prints counts only: what was received is somebody's position.
impl<const N: usize> core::fmt::Debug for Reader<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader").field("rate_hz", &self.rate_hz).field("stats", &self.stats).finish_non_exhaustive()
    }
}
