// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One channel cut out of a wider band of samples.
//!
//! ```text
//! samples of the band → shifted so that the channel is at nought → four averages
//!                     → one sample in so many
//! ```
//!
//! A reader of one service wants the samples of its channel and nothing beside it, at a
//! rate that suits it. A receiver gives a band many channels wide. A [`Channel`] stands
//! between the two.
//!
//! The filter is four moving averages one after the other, each as long as one turn of a
//! carrier `spacing_hz` away. So whatever lies one channel spacing off, or two, or any
//! whole number, is averaged over whole turns and goes, and what lies near those goes
//! nearly. What passes, by `x`, the distance from the channel's middle in spacings, is
//! `(sin(πx) / πx)⁴`:
//!
//! | x | 0 | 0.1 | 0.2 | 0.3 | 0.5 | 0.8 | 1 | 1.2 | 1.43 |
//! |---|---|---|---|---|---|---|---|---|---|
//! | level, dB | 0 | −0.6 | −2.3 | −5.3 | −15.7 | −51 | nothing | −65 | −53 |
//!
//! It is a filter that costs four additions a sample, and it has no steep edge: a
//! channel that fills most of its spacing loses its edges.
//!
//! The sines are of 1024 steps to a turn, so an emitter elsewhere in the band is found
//! again some 60 dB weaker at other places. Whole numbers throughout.

use crate::cos_sin_q30;

const STEPS: usize = 1 << 10;
/// Parts of a count carried between the averages, in bits.
const PART_BITS: u32 = 8;
/// The most a channel may be raised by, in bits: a factor of 256.
pub const MAX_GAIN_BITS: u32 = PART_BITS;

/// What to cut out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setup {
    /// Complex samples a second that come in.
    pub sample_rate_hz: u32,
    /// The channel's middle, from the frequency the receiver is tuned to.
    pub offset_hz: i32,
    /// How far off the next channel is.
    pub spacing_hz: u32,
    /// Complex samples a second that go out.
    pub output_hz: u32,
    /// The samples that go out are multiplied by two to this. A weak channel in a band
    /// sampled with few bits is less than a count high once the rest is gone.
    pub gain_bits: u32,
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub samples_in: u64,
    pub samples_out: u64,
    /// Samples that went out with a branch held at the edge of 16 bits.
    pub held: u64,
}

/// Cuts one channel out. `N` is the longest average it has room for: at least the sample
/// rate over the channel spacing.
#[derive(Clone)]
pub struct Channel<const N: usize> {
    setup: Setup,
    /// `cos` and `sin` of a turn in [`STEPS`] steps, 14 fractional bits.
    turn: [[i16; 2]; STEPS],
    /// The angle the next sample is turned back by, and what is added each time, in parts
    /// of 2³² of a turn.
    angle: u32,
    each: u32,
    /// Samples averaged, and 2³² over that.
    length: usize,
    inverse: i64,
    past: [[[i32; 2]; N]; 4],
    sums: [[i64; 2]; 4],
    at: usize,
    /// One sample goes out for this many.
    every: u32,
    until_next: u32,
    stats: Stats,
}

impl<const N: usize> Channel<N> {
    /// `None` if the output rate is nought or does not divide the sample rate, if it is
    /// below the channel spacing (what the filter lets pass of the next channels would
    /// then fall on this one), if the average would be longer than `N`, if the channel's
    /// middle is not in the band, or if the gain is above [`MAX_GAIN_BITS`].
    pub fn new(setup: Setup) -> Option<Self> {
        let Setup { sample_rate_hz: rate, offset_hz, spacing_hz, output_hz, gain_bits } = setup;
        if output_hz == 0 || rate < output_hz || !rate.is_multiple_of(output_hz) || spacing_hz == 0 || output_hz < spacing_hz || gain_bits > MAX_GAIN_BITS || offset_hz.unsigned_abs() > rate / 2 {
            return None;
        }
        let length = ((rate as u64 + spacing_hz as u64 / 2) / spacing_hz as u64) as usize;
        if length > N {
            return None;
        }
        let mut turn = [[0; 2]; STEPS];
        for (k, step) in turn.iter_mut().enumerate() {
            let (cos, sin) = cos_sin_q30(k, STEPS);
            *step = [cos, sin].map(|v| ((v + (1 << 15)) >> 16) as i16);
        }
        Some(Channel {
            setup,
            turn,
            angle: 0,
            each: (((offset_hz as i64) << 32).div_euclid(rate as i64)) as u32,
            length,
            inverse: (1i64 << 32) / length as i64,
            past: [[[0; 2]; N]; 4],
            sums: [[0; 2]; 4],
            at: 0,
            every: rate / output_hz,
            until_next: rate / output_hz,
            stats: Stats::default(),
        })
    }

    pub fn setup(&self) -> &Setup {
        &self.setup
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// How many samples that came in the middle of a sample that goes out lies behind
    /// the last one it was made from.
    pub fn delay(&self) -> u64 {
        2 * (self.length as u64 - 1)
    }

    /// The next samples, I and Q, in pieces of any length. `sink` is given each sample
    /// that goes out.
    pub fn push(&mut self, samples: &[[i16; 2]], mut sink: impl FnMut([i16; 2])) {
        for [i, q] in samples.iter().map(|s| s.map(i32::from)) {
            // to the nearest step
            let step = self.angle.wrapping_add(1 << 21) >> 22;
            let [cos, sin] = self.turn[step as usize].map(i32::from);
            self.angle = self.angle.wrapping_add(self.each);
            let mut value = [i * cos + q * sin, q * cos - i * sin].map(|v| (v + (1 << (13 - PART_BITS))) >> (14 - PART_BITS));
            for (past, sums) in self.past.iter_mut().zip(&mut self.sums) {
                let gone = core::mem::replace(&mut past[self.at], value);
                for ((sum, new), old) in sums.iter_mut().zip(value).zip(gone) {
                    *sum += new as i64 - old as i64;
                }
                value = sums.map(|sum| ((sum * self.inverse + (1 << 31)) >> 32) as i32);
            }
            self.at = (self.at + 1) % self.length;
            self.stats.samples_in += 1;
            self.until_next -= 1;
            if self.until_next > 0 {
                continue;
            }
            self.until_next = self.every;
            let whole = value.map(|v| (((v as i64) << self.setup.gain_bits) + (1 << (PART_BITS - 1))) >> PART_BITS);
            let out = whole.map(|v| v.clamp(i16::MIN as i64, i16::MAX as i64) as i16);
            self.stats.samples_out += 1;
            self.stats.held += (out.map(i64::from) != whole) as u64;
            sink(out);
        }
    }
}

impl<const N: usize> core::fmt::Debug for Channel<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Channel").field("setup", &self.setup).field("stats", &self.stats).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    /// Two ship channels are 25 kHz from their neighbours and 50 kHz from each other.
    const SHIPS: Setup = Setup { sample_rate_hz: 2_400_000, offset_hz: 25_000, spacing_hz: 25_000, output_hz: 48_000, gain_bits: 0 };

    fn tone(rate: u32, hz: f64, amplitude: f64, samples: usize) -> Vec<[i16; 2]> {
        (0..samples).map(|n| 2.0 * PI * hz * n as f64 / rate as f64).map(|a| [(amplitude * a.cos()).round() as i16, (amplitude * a.sin()).round() as i16]).collect()
    }

    fn cut(setup: Setup, samples: &[[i16; 2]]) -> Vec<[i16; 2]> {
        let mut out = Vec::new();
        let mut channel = Box::new(Channel::<256>::new(setup).unwrap());
        channel.push(samples, |s| out.push(s));
        out
    }

    /// Root of the mean power once the averages are full.
    fn level(out: &[[i16; 2]]) -> f64 {
        let full = &out[20..];
        (full.iter().map(|[i, q]| (*i as f64).powi(2) + (*q as f64).powi(2)).sum::<f64>() / full.len() as f64).sqrt()
    }

    #[test]
    fn what_passes_is_what_the_formula_says() {
        for off in [0.0f64, 2_500.0, 5_000.0, -5_000.0, 7_500.0, 12_500.0, 20_000.0, -20_000.0, 30_000.0, 35_750.0] {
            let out = cut(Setup { gain_bits: 4, ..SHIPS }, &tone(2_400_000, 25_000.0 + off, 1_500.0, 48_000));
            let x = off / 25_000.0;
            let want = if x == 0.0 { 1.0 } else { ((PI * x).sin() / (96.0 * (PI * x / 96.0).sin())).abs().powi(4) };
            // the sines' steps leave some 60 dB
            assert!((level(&out) / 24_000.0 - want).abs() < 0.0015, "{off}: {} and {want}", level(&out) / 24_000.0);
        }
        // whole channels off: nothing but what the steps leave
        for channels in [-20.0, -2.0, -1.0, 1.0, 2.0, 3.0, 10.0] {
            let out = cut(SHIPS, &tone(2_400_000, 25_000.0 + 25_000.0 * channels, 30_000.0, 48_000));
            assert!(level(&out) < 30.0, "{channels}: {}", level(&out));
        }
    }

    #[test]
    fn a_tone_comes_out_at_its_own_distance_from_the_channels_middle() {
        for (offset_hz, hz) in [(25_000, 26_000.0), (-25_000, -27_000.0), (0, 1_500.0), (1_200_000, 1_199_000.0)] {
            let out = cut(Setup { offset_hz, ..SHIPS }, &tone(2_400_000, hz, 10_000.0, 96_000));
            let angles: Vec<f64> = out[20..].iter().map(|[i, q]| (*q as f64).atan2(*i as f64)).collect();
            let turned: f64 = angles.windows(2).map(|w| (w[1] - w[0] + 3.0 * PI).rem_euclid(2.0 * PI) - PI).sum();
            let measured = turned / (angles.len() - 1) as f64 * 48_000.0 / (2.0 * PI);
            assert!((measured - (hz - offset_hz as f64)).abs() < 1.0, "{offset_hz}: {measured}");
        }
    }

    #[test]
    fn the_pieces_do_not_matter_and_every_sample_is_counted() {
        let samples = tone(2_400_000, 24_000.0, 9_000.0, 10_007);
        let whole = cut(SHIPS, &samples);
        let mut channel = Box::new(Channel::<96>::new(SHIPS).unwrap());
        let (mut out, mut rest, mut size) = (Vec::new(), &samples[..], 1);
        while !rest.is_empty() {
            let (piece, after) = rest.split_at(size.min(rest.len()));
            channel.push(piece, |s| out.push(s));
            (rest, size) = (after, size * 7 % 101 + 1);
        }
        assert_eq!(out, whole);
        assert_eq!(channel.stats(), Stats { samples_in: 10_007, samples_out: 200, held: 0 });
    }

    #[test]
    fn a_step_comes_out_half_way_up_after_the_stated_delay() {
        // nothing, then a constant from sample 480 on; every sample goes out
        let setup = Setup { sample_rate_hz: 96_000, offset_hz: 0, spacing_hz: 3_000, output_hz: 96_000, gain_bits: 0 };
        let samples: Vec<_> = (0..960).map(|n| if n < 480 { [0; 2] } else { [10_000, -10_000] }).collect();
        let out = cut(setup, &samples);
        let delay = Channel::<32>::new(setup).unwrap().delay() as usize;
        assert_eq!((delay, out[479], out[960 - 1]), (62, [0; 2], [10_000, -10_000]));
        assert!(out[480 + delay - 1][0] < 5_000 && out[480 + delay][0] >= 5_000, "{:?}", &out[480 + delay - 1..=480 + delay]);
    }

    #[test]
    fn a_weak_channel_is_raised_and_a_strong_one_is_held_and_counted() {
        // a carrier of one count in a band of eight-bit samples beside one of a hundred
        let weak = tone(2_400_000, 25_000.0, 1.0, 48_000);
        let both: Vec<_> = weak.iter().zip(tone(2_400_000, 300_000.0, 100.0, 48_000)).map(|(a, b)| [a[0] + b[0], a[1] + b[1]]).collect();
        let raised = level(&cut(Setup { gain_bits: 8, ..SHIPS }, &both));
        assert!((200.0..320.0).contains(&raised), "{raised}");
        let mut channel = Box::new(Channel::<96>::new(Setup { gain_bits: 2, ..SHIPS }).unwrap());
        let mut most = 0;
        channel.push(&tone(2_400_000, 25_000.0, 30_000.0, 48_000), |[i, _]| most = most.max(i));
        assert_eq!(most, i16::MAX);
        assert!(channel.stats().held > 900);
        // the largest samples there are, at the highest gain and the longest average
        let mut channel = Box::new(Channel::<4096>::new(Setup { sample_rate_hz: 4_096_000, offset_hz: 512_000, spacing_hz: 1_000, output_hz: 1_000, gain_bits: 8 }).unwrap());
        let worst: Vec<_> = (0..40_960).map(|n| [[i16::MIN, i16::MIN], [i16::MIN, i16::MAX], [i16::MAX, i16::MAX], [i16::MAX, i16::MIN]][n / 2 % 4]).collect();
        channel.push(&worst, |_| {});
        assert_eq!(channel.stats().samples_out, 10);
        let mut channel = Box::new(Channel::<4096>::new(Setup { sample_rate_hz: 4_096_000, offset_hz: 0, spacing_hz: 1_000, output_hz: 1_000, gain_bits: 0 }).unwrap());
        let mut last = [0; 2];
        channel.push(&vec![[i16::MIN, i16::MAX]; 5 * 4_096], |s| last = s);
        assert_eq!((last, channel.stats().held), ([i16::MIN, i16::MAX], 0));
    }

    #[test]
    fn a_setup_that_cannot_work_is_refused() {
        let fits = |setup: Setup| Channel::<96>::new(setup).is_some();
        assert!(fits(SHIPS) && fits(Setup { offset_hz: -1_200_000, output_hz: 25_000, ..SHIPS }));
        for bad in [
            Setup { output_hz: 0, ..SHIPS },
            Setup { output_hz: 44_100, ..SHIPS },
            Setup { output_hz: 24_000, ..SHIPS },
            Setup { spacing_hz: 0, ..SHIPS },
            Setup { spacing_hz: 24_000, ..SHIPS },
            Setup { offset_hz: 1_200_001, ..SHIPS },
            Setup { offset_hz: i32::MIN, ..SHIPS },
            Setup { gain_bits: 9, ..SHIPS },
            Setup { sample_rate_hz: 0, offset_hz: 0, ..SHIPS },
        ] {
            assert!(!fits(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_constant_comes_out_as_it_went_in_and_each_held_sample_is_counted_once() {
        // an average of 27 samples, whose share of 2^32 is not a whole number
        let setup = Setup { sample_rate_hz: 81_000, offset_hz: 0, spacing_hz: 3_000, output_hz: 81_000, gain_bits: 0 };
        for level in [1_000, 999, 1, -1, -1_000] {
            let out = cut(setup, &[[level, -level]; 200]);
            assert!(out[110..].iter().all(|s| *s == [level, -level]), "{level}: {:?}", out[110]);
        }
        let mut channel = Box::new(Channel::<32>::new(Setup { gain_bits: 1, ..setup }).unwrap());
        channel.push(&[[0, 16_383]; 200], |_| {});
        assert_eq!(channel.stats().held, 0);
        channel.push(&[[0, 16_384]; 200], |_| {});
        let before = channel.stats().held;
        channel.push(&[[0, 16_384]; 10], |_| {});
        assert_eq!(channel.stats().held, before + 10);
    }

    #[test]
    fn a_channel_prints_its_setup_and_its_counts_and_no_sample() {
        let channel = Channel::<96>::new(SHIPS).unwrap();
        assert_eq!(format!("{channel:?}"), format!("Channel {{ setup: {SHIPS:?}, stats: {:?}, .. }}", Stats::default()));
    }
}
