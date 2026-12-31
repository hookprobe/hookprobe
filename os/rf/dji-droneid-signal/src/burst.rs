// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! I and Q samples of the band a DroneID burst is in → its 7200 levels, and through
//! [`code`](crate::code) its frame.
//!
//! A burst is eight or nine symbols of 1024 samples at 15.36 million samples a second,
//! each with the last 72 or 80 of its samples sent before it as well. 600 carriers are in
//! use. The symbols are numbered as for a burst of nine: the first carries nothing and
//! some aircraft leave it out, the fourth and sixth are known in advance, the other six
//! carry two bits a carrier.
//!
//! 1. **Something with that spacing.** Samples are compared with those 1024 later. Where
//!    eight stretches 1096 apart agree, a burst may lie there; the turn between the two
//!    copies is the part of the tuning error below half a carrier.
//! 2. **Is it one.** Each of the two known symbols, against what it should be, shows the
//!    path's effect on every carrier. The two must show the same. That is tried with the
//!    burst there, one symbol later and one earlier, and up to [`CARRIERS_OFF`] carriers off: a
//!    wrong shift by a carrier looks like a shift in time in each, but not by as much in
//!    both.
//! 3. **Its levels.** The two known symbols give the path's effect on each carrier and
//!    how it turns from symbol to symbol. With that taken out, the sign and size of the
//!    two parts of each carrier are the levels of its two bits.

use crate::code::{Decoded, Decoder, LEVELS};
use iq_spectrum::{cos_sin_q30, Transform};

/// The one sample rate read.
pub const RATE_HZ: u32 = 15_360_000;
/// How far the tuning may be off, in carriers of 15 kHz to either side.
pub const CARRIERS_OFF: i32 = 12;

const SIZE: usize = 1_024;
const PREFIX: usize = 72;
const SYMBOL: usize = SIZE + PREFIX;
/// Symbols from the second to the ninth.
const SYMBOLS: usize = 8;
/// From the start of the second symbol to the end of the ninth, whose prefix is 80 long.
const BURST: usize = SYMBOLS * SYMBOL + 8;
const CARRIERS: usize = 600;
/// The two known symbols, counted from the second, and their roots.
const KNOWN: [(usize, usize); 2] = [(2, 600), (4, 147)];
const KNOWN_LENGTH: usize = 601;
/// The others in the order of their bits.
const CARRYING: [usize; 6] = [0, 1, 3, 5, 6, 7];
/// The transform starts this many samples before a symbol does, inside its prefix.
const EARLY: usize = 8;
/// Carriers to either side over which the path is taken to be the same.
const ALIKE: usize = 4;
/// Samples kept, and sums kept: more than a burst and two symbols, and seven symbols.
const KEPT: usize = 1 << 14;
const SUMS: usize = 1 << 13;
/// What the copies must agree by, and the known symbols, of 256 for wholly.
const AGREE: i64 = 51;
const KNOWN_AGREE: i64 = 51;
/// How many times its share one carrier may add to that.
const MOST_OF_ONE: i64 = 8;

/// A burst read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    pub decoded: Decoded,
    /// The first sample of its second symbol, counted from the first sample pushed, to a
    /// few samples.
    pub first_sample: u64,
    /// How far above the tuned frequency its middle lay, hertz.
    pub offset_hz: i32,
}

/// Counts. They never go down.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub samples: u64,
    /// Places where the spacing was right.
    pub places: u32,
    /// Of those, the ones with both known symbols.
    pub bursts: u32,
    /// Of those, the ones whose check held.
    pub frames: u32,
}

type Pair = [i64; 2];

/// `a` times the mirror image of `b`.
fn against(a: Pair, b: Pair) -> Pair {
    [a[0] * b[0] + a[1] * b[1], a[1] * b[0] - a[0] * b[1]]
}

/// The whole-number square root, rounded down.
fn length(v: Pair) -> i64 {
    let square = v[0] as i128 * v[0] as i128 + v[1] as i128 * v[1] as i128;
    square.isqrt() as i64
}

/// The direction of a pair below 2^60, in 2^32 parts of a turn. By halves: the pair is turned back
/// by ever smaller known angles.
fn direction(v: Pair) -> i32 {
    // arctan(2^-n) in 2^32 parts of a turn
    const PARTS: [i32; 16] = [536_870_912, 316_933_406, 167_458_907, 85_004_756, 42_667_331, 21_354_465, 10_679_838, 5_340_245, 2_670_163, 1_335_087, 667_544, 333_772, 166_886, 83_443, 41_722, 20_861];
    let shift = (v[0].unsigned_abs().max(v[1].unsigned_abs()).leading_zeros().saturating_sub(3)).min(30);
    let scaled = v.map(|x| x << shift);
    let (mut x, mut y, mut turned) = if scaled[0] < 0 { (-scaled[0], -scaled[1], i32::MIN) } else { (scaled[0], scaled[1], 0) };
    for (n, part) in PARTS.iter().enumerate() {
        if y > 0 {
            (x, y, turned) = (x + (y >> n), y - (x >> n), turned.wrapping_add(*part));
        } else {
            (x, y, turned) = (x - (y >> n), y + (x >> n), turned.wrapping_sub(*part));
        }
    }
    turned
}

/// Finds and reads bursts. It holds some 360 kB.
pub struct Reader {
    transform: Transform<SIZE>,
    /// One turn in 1024 steps, 14 fractional bits.
    turn: [[i16; 2]; SIZE],
    /// The known symbols' carriers, 14 fractional bits.
    known: [[[i16; 2]; CARRIERS]; 2],
    /// The last samples, by their number.
    samples: [[i16; 2]; KEPT],
    /// For the last samples, the sum over 72 of each times the one 1024 before it, and
    /// the power of both.
    sums: [[i64; 3]; SUMS],
    sum: [i64; 3],
    best: Option<Best>,
    /// Nothing is looked for before this sample: a burst was just there.
    after: u64,
    carriers: [[[i32; 2]; CARRIERS]; SYMBOLS],
    path: [Pair; CARRIERS],
    decoder: Decoder,
    stats: Stats,
}

#[derive(Debug, Clone, Copy)]
struct Best {
    agreed: u128,
    /// The last sample of the eighth stretch's later copy.
    last: u64,
    turn: Pair,
}

impl Reader {
    pub fn new() -> Option<Self> {
        let part = |k: usize, n: usize| {
            let (c, s) = cos_sin_q30(k, n);
            [((c + (1 << 15)) >> 16) as i16, ((s + (1 << 15)) >> 16) as i16]
        };
        // e^(-jπ u n (n + 1) / 601), without the one in the middle
        let known = KNOWN.map(|(_, root)| {
            core::array::from_fn(|k| {
                let n = if k < CARRIERS / 2 { k } else { k + 1 };
                let back = root * (n * (n + 1) / 2) % KNOWN_LENGTH;
                part(KNOWN_LENGTH - back, KNOWN_LENGTH)
            })
        });
        Some(Reader {
            transform: Transform::new()?,
            turn: core::array::from_fn(|k| part(k, SIZE)),
            known,
            samples: [[0; 2]; KEPT],
            sums: [[0; 3]; SUMS],
            sum: [0; 3],
            best: None,
            after: 0,
            carriers: [[[0; 2]; CARRIERS]; SYMBOLS],
            path: [[0; 2]; CARRIERS],
            decoder: Decoder::new(),
            stats: Stats::default(),
        })
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The next samples, in pieces of any length. `sink` is given each frame once, about
    /// a symbol after its burst ended.
    pub fn push(&mut self, iq: &[[i16; 2]], mut sink: impl FnMut(Received)) {
        for sample in iq {
            let n = self.stats.samples;
            self.stats.samples += 1;
            let old = self.pair(n, PREFIX);
            self.samples[n as usize % KEPT] = *sample;
            let new = self.pair(n, 0);
            (0..3).for_each(|k| self.sum[k] += new[k] - old[k]);
            self.sums[n as usize % SUMS] = self.sum;
            if n >= self.after {
                self.compare(n);
            }
            if let Some(best) = self.best.filter(|b| n == b.last + SYMBOL as u64 + 8) {
                self.best = None;
                self.stats.places += 1;
                if let Some(found) = self.burst(best) {
                    sink(found);
                }
            }
        }
    }

    /// The samples have ended: a burst that came just before, or that they cut off, is read
    /// as if silence followed. With two of its symbols missing it may still be readable.
    pub fn finish(&mut self, mut sink: impl FnMut(Received)) {
        let samples = self.stats.samples;
        (0..BURST).for_each(|_| self.push(&[[0; 2]], &mut sink));
        self.stats.samples = samples;
    }

    /// A sample `ago` before `n` times the mirror image of the one 1024 before it, and
    /// their powers' sum.
    fn pair(&self, n: u64, ago: usize) -> [i64; 3] {
        let at = |ago: usize| self.samples[(n as usize).wrapping_sub(ago) % KEPT].map(|v| v as i64);
        // the place of `n` itself still holds a sample from long ago when `ago` is 72: not read
        let (a, b) = (at(ago), at(ago + SIZE));
        let both = against(a, b);
        [both[0], both[1], a[0] * a[0] + a[1] * a[1] + b[0] * b[0] + b[1] * b[1]]
    }

    /// Whether eight stretches a symbol apart, the last ending at `n`, agree with their
    /// copies, and better than any lately.
    fn compare(&mut self, n: u64) {
        let mut all = [0i64; 3];
        for symbol in 0..SYMBOLS {
            let sum = &self.sums[(n as usize).wrapping_sub(symbol * SYMBOL) % SUMS];
            (0..3).for_each(|k| all[k] += sum[k]);
        }
        let agreed = all[0].unsigned_abs() as u128 * all[0].unsigned_abs() as u128 + all[1].unsigned_abs() as u128 * all[1].unsigned_abs() as u128;
        // twice the sum's length against the power, both squared
        let power = all[2] as u128;
        if agreed << 18 > power * power * (AGREE * AGREE) as u128 && self.best.is_none_or(|b| agreed > b.agreed) {
            self.best = Some(Best { agreed, last: n, turn: [all[0], all[1]] });
        }
    }

    /// A burst whose spacing was found, read if it is one.
    fn burst(&mut self, best: Best) -> Option<Received> {
        // the turn over 1024 samples is the tuning error, less whole carriers
        let part = direction(best.turn) as i64;
        let first = best.last as i64 + 1 - (BURST - 8) as i64;
        let mut found: Option<(i64, u64, i32)> = None;
        // one that begins with the samples may be judged to begin a few before them
        for start in [first, first + SYMBOL as i64, first - SYMBOL as i64].into_iter().filter(|s| *s > -(PREFIX as i64)).map(|s| s.max(0) as u64) {
            if let Some((agreed, off)) = self.known_symbols(start, part) {
                if found.is_none_or(|f| agreed > f.0) {
                    found = Some((agreed, start, off));
                }
            }
        }
        let (_, start, off) = found.filter(|f| f.0 >= KNOWN_AGREE)?;
        self.stats.bursts += 1;
        self.after = start + 2 * BURST as u64;
        let turn = part + ((off as i64) << 32);
        let levels = self.levels(start, turn);
        let decoded = self.decoder.decode(&levels)?;
        self.stats.frames += 1;
        Some(Received { decoded, first_sample: start, offset_hz: ((turn * 15_000) >> 32) as i32 })
    }

    /// The bins of one symbol, turned back by `turn` for each 1024 samples, with four
    /// bits below the point.
    fn symbol(&self, start: u64, symbol: usize, turn: i64) -> ([i32; SIZE], [i32; SIZE]) {
        let longer = if symbol == SYMBOLS - 1 { 8 } else { 0 };
        let from = symbol * SYMBOL + PREFIX + longer - EARLY;
        let (mut re, mut im) = ([0i32; SIZE], [0i32; SIZE]);
        for n in 0..SIZE {
            let [i, q] = self.samples[(start as usize).wrapping_add(from + n) % KEPT].map(|v| v as i32);
            let [c, s] = self.turned(turn * (from + n) as i64 / SIZE as i64).map(|v| v as i32);
            (re[n], im[n]) = ((i * c + q * s) >> 10, (q * c - i * s) >> 10);
        }
        self.transform.run(&mut re, &mut im);
        (re, im)
    }

    /// The point of the unit circle at an angle in 2^32 parts of a turn.
    fn turned(&self, angle: i64) -> [i16; 2] {
        self.turn[((angle + (1 << 21)) >> 22) as usize % SIZE]
    }

    /// How well the two known symbols agree about the path, of 256, for a burst at `start`,
    /// and how many carriers off it is.
    fn known_symbols(&self, start: u64, part: i64) -> Option<(i64, i32)> {
        let bins = KNOWN.map(|(symbol, _)| self.symbol(start, symbol, part));
        let most = bins.iter().flat_map(|(re, im)| re.iter().chain(im)).map(|v| v.unsigned_abs()).max()?;
        let shift = (32 - most.leading_zeros()).saturating_sub(20);
        let mut best = None;
        for off in -CARRIERS_OFF..=CARRIERS_OFF {
            let paths = |k: usize| {
                let bin = (carrier(k) + off) as usize % SIZE;
                [0, 1].map(|which| {
                    let (re, im) = &bins[which];
                    let y = [(re[bin] >> shift) as i64, (im[bin] >> shift) as i64];
                    against(y, self.known[which][k].map(|v| v as i64)).map(|v| v >> 14)
                })
            };
            let size = |[one, two]: [Pair; 2]| one[0] * one[0] + one[1] * one[1] + two[0] * two[0] + two[1] * two[1];
            let power: i64 = (0..CARRIERS).map(|k| size(paths(k))).sum();
            // a tone is all in one carrier, and there both symbols agree about anything
            let limit = MOST_OF_ONE * power / CARRIERS as i64 + 1;
            let mut sum = [0i64; 2];
            for k in 0..CARRIERS {
                let [one, two] = paths(k);
                let both = against(two, one);
                let over = (size([one, two]) * 32 / limit).max(32);
                sum = [sum[0] + both[0] * 32 / over, sum[1] + both[1] * 32 / over];
            }
            let agreed = length(sum) * 512 / power.max(1);
            if best.is_none_or(|(a, _)| agreed > a) {
                best = Some((agreed, off));
            }
        }
        best
    }

    /// The levels of the bits of a burst at `start`.
    fn levels(&mut self, start: u64, turn: i64) -> [i8; LEVELS] {
        for symbol in 0..SYMBOLS {
            let (re, im) = self.symbol(start, symbol, turn);
            self.carriers[symbol] = core::array::from_fn(|k| {
                let bin = carrier(k) as usize % SIZE;
                [re[bin], im[bin]]
            });
        }
        let most = self.carriers.iter().flatten().flatten().map(|v| v.unsigned_abs()).max().unwrap_or(0);
        let shift = (32 - most.leading_zeros()).saturating_sub(20);
        self.carriers.iter_mut().flatten().flatten().for_each(|v| *v >>= shift);

        // the path in each known symbol; its turn from carrier to carrier, which is the
        // error in the start, and from one symbol to the other
        let path = |reader: &Self, which: usize, k: usize| against(reader.carriers[KNOWN[which].0][k].map(|v| v as i64), reader.known[which][k].map(|v| v as i64)).map(|v| v >> 14);
        let (mut along, mut across) = ([0i64; 2], [0i64; 2]);
        for k in 0..CARRIERS {
            let (one, two) = (path(self, 0, k), path(self, 1, k));
            let step = against(two, one);
            across = [across[0] + step[0], across[1] + step[1]];
            if k != 0 && k != CARRIERS / 2 {
                for (now, which) in [(one, 0), (two, 1)] {
                    let step = against(now, path(self, which, k - 1));
                    along = [along[0] + step[0], along[1] + step[1]];
                }
            }
        }
        let (along, across) = (direction(along) as i64, direction(across) as i64 / 2);
        // both, turned to the symbol between them and without the slope
        for k in 0..CARRIERS {
            let slope = along * carrier(k) as i64;
            let mut sum = [0i64; 2];
            for (which, back) in [(0, -across), (1, across)] {
                let straight = against(path(self, which, k), self.turned(slope + back).map(|v| v as i64));
                sum = [sum[0] + (straight[0] >> 14), sum[1] + (straight[1] >> 14)];
            }
            self.path[k] = sum;
        }
        let mut values = [[0i64; 2]; LEVELS / 2];
        let mut size = 0i64;
        for k in 0..CARRIERS {
            let near = &self.path[k.saturating_sub(ALIKE)..(k + ALIKE + 1).min(CARRIERS)];
            let smooth = near.iter().fold([0i64; 2], |a, b| [a[0] + b[0], a[1] + b[1]]);
            for (place, symbol) in CARRYING.into_iter().enumerate() {
                let angle = along * carrier(k) as i64 + across * (symbol as i64 - 3);
                let y = against(self.carriers[symbol][k].map(|v| v as i64), self.turned(angle).map(|v| v as i64)).map(|v| v >> 14);
                let value = against(y, smooth);
                size += (value[0].abs() + value[1].abs()) / LEVELS as i64;
                values[place * CARRIERS + k] = value;
            }
        }
        let size = size.max(1);
        core::array::from_fn(|n| (values[n / 2][n % 2] * 24 / size).clamp(-127, 127) as i8)
    }
}

/// The number of the `k`-th carrier in use, counted from the middle, which is not.
const fn carrier(k: usize) -> i32 {
    k as i32 - (CARRIERS / 2) as i32 + (k >= CARRIERS / 2) as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::{coded, frame, heard, sent};
    use std::boxed::Box;
    use std::f64::consts::PI;
    use std::vec;
    use std::vec::Vec;

    /// It is made on the stack, more than once in a debug build, and a test's own is 2 MB.
    fn new_reader() -> Box<Reader> {
        let made = || Box::new(Reader::new().unwrap());
        std::thread::Builder::new().stack_size(16 << 20).spawn(made).unwrap().join().unwrap()
    }

    fn read(samples: &[[i16; 2]], piece: usize) -> (Vec<Received>, Stats) {
        let mut reader = new_reader();
        let mut out = Vec::new();
        samples.chunks(piece).for_each(|part| reader.push(part, |r| out.push(r)));
        (out, reader.stats())
    }

    #[test]
    fn a_burst_is_read_at_any_tuning_error_within_reach_and_with_an_echo() {
        for (seed, nine) in [(1, true), (2, false)] {
            let data = frame(seed);
            let wave = sent(&coded(&data), nine);
            for off in [0.0, 7_400.0, -7_600.0, 40_000.0, -187_000.0, 187_000.0] {
                for echo in [None, Some((9, 0.6)), Some((40, 0.5))] {
                    let (got, stats) = read(&heard(&wave, 20_000, 5_003, off, echo, 2_000.0, 0.0, 1), usize::MAX);
                    let [r] = got[..] else { panic!("{nine} {off} {echo:?}: {got:?}") };
                    assert_eq!((&r.decoded.bytes[..173], r.decoded.rounds), (&data[..], 1));
                    assert_eq!(r.first_sample, if nine { 5_003 + 1_104 } else { 5_003 });
                    assert!((r.offset_hz as f64 - off).abs() <= if echo.is_some() { 60.0 } else { 2.0 }, "{off} {}", r.offset_hz);
                    assert_eq!(stats, Stats { samples: 20_000, places: 1, bursts: 1, frames: 1 });
                }
            }
            let (got, stats) = read(&heard(&wave, 20_000, 5_003, 188_000.0, None, 2_000.0, 0.0, 1), usize::MAX);
            assert_eq!((got, stats.bursts), (vec![], 0));
        }
    }

    #[test]
    fn how_much_noise_it_stands() {
        // the spread of the noise on a carrier against the carrier's height
        for (seed, nine) in [(1, true), (2, false)] {
            let data = frame(seed);
            let wave = sent(&coded(&data), nine);
            for (noise, least, most) in [(1.0, 30, 30), (1.3, 29, 30), (1.6, 0, 1)] {
                let right = (0..30).filter(|k| {
                    let got = read(&heard(&wave, 17_000, 3_001, 21_000.0, None, 300.0, noise, *k), usize::MAX).0;
                    assert!(got.iter().all(|r| r.decoded.bytes[..173] == data));
                    !got.is_empty()
                }).count();
                assert!((least..=most).contains(&right), "{nine} {noise}: {right}");
            }
        }
    }

    #[test]
    fn an_echo_nearly_as_strong_and_nearly_a_prefix_late_costs_little() {
        let data = frame(7);
        let wave = sent(&coded(&data), false);
        for (late, noise, least) in [(20, 1.4, 38), (40, 1.4, 38), (60, 1.1, 38)] {
            let got = (0..40).filter(|k| !read(&heard(&wave, 12_000, 1_001, 21_000.0, Some((late, 0.9)), 300.0, noise, *k), usize::MAX).0.is_empty()).count();
            assert!(got >= least, "{late} {noise}: {got}");
        }
    }

    #[test]
    fn height_plays_no_part_from_a_few_counts_to_clipping() {
        let data = frame(4);
        let wave = sent(&coded(&data), true);
        // at 2 counts most of a sample is lost to rounding; at 40 000 most samples are cut off
        for height in [2.0, 10.0, 8_000.0, 40_000.0] {
            let got = read(&heard(&wave, 16_000, 2_000, -5_000.0, None, height, 0.3, 3), usize::MAX).0;
            assert_eq!(got.len(), 1, "{height}");
            assert_eq!(got[0].decoded.bytes[..173], data);
        }
    }

    #[test]
    fn two_bursts_in_pieces_of_any_length_each_come_once() {
        let (one, two) = (frame(5), frame(6));
        let (first, second) = (sent(&coded(&one), false), sent(&coded(&two), true));
        let mut samples = heard(&first, 8_800, 0, 1_000.0, None, 900.0, 0.5, 1);
        samples.extend(heard(&second, 16_000, 0, -30_000.0, None, 90.0, 0.5, 2));
        let whole = read(&samples, usize::MAX);
        assert_eq!(whole.0.iter().map(|r| (r.first_sample, r.decoded.bytes[..173].to_vec())).collect::<Vec<_>>(), [(0, one.to_vec()), (9_904, two.to_vec())]);
        for piece in [1, 777, 1_024] {
            assert_eq!(read(&samples, piece), whole);
        }
        // one that ends with the samples is read when they are said to have ended
        let mut reader = new_reader();
        reader.push(&samples[..8_776], |r| panic!("{r:?}"));
        let mut got = vec![];
        reader.finish(|r| got.push((r.first_sample, r.decoded.bytes[..173].to_vec())));
        assert_eq!((got, reader.stats().samples), (vec![(0, one.to_vec())], 8_776));
        // and so is one that lost its last symbol
        let mut reader = new_reader();
        reader.push(&samples[..8_776 - 1_104], |r| panic!("{r:?}"));
        let mut got = vec![];
        reader.finish(|r| got.push(r.decoded.bytes[..173].to_vec()));
        assert_eq!(got, vec![one.to_vec()]);
    }

    #[test]
    fn a_tone_noise_and_the_loudest_samples_there_can_be_give_nothing() {
        let tone = heard(&[], 60_000, 0, 0.0, None, 1.0, 0.0, 0).iter().enumerate().map(|(n, _)| { let a = 0.37 * n as f64; [(9_000.0 * a.cos()) as i16, (9_000.0 * a.sin()) as i16] }).collect::<Vec<_>>();
        let (got, stats) = read(&tone, usize::MAX);
        assert_eq!((got, stats.bursts, stats.frames), (vec![], 0, 0));
        assert!((1..=60).contains(&stats.places), "{}", stats.places);
        let (got, stats) = read(&heard(&[], 1_000_000, 0, 0.0, None, 100.0, 1.0, 5), usize::MAX);
        assert_eq!((got, stats.places), (vec![], 0));
        for loud in [[i16::MIN; 2], [i16::MAX, i16::MIN]] {
            let (got, stats) = read(&vec![loud; 40_000], usize::MAX);
            assert_eq!((got, stats.frames), (vec![], 0));
        }
        assert_eq!(read(&vec![[0; 2]; 20_000], usize::MAX), (vec![], Stats { samples: 20_000, ..Stats::default() }));
    }

    #[test]
    fn a_direction_is_right_to_a_hundred_thousandth_of_a_turn() {
        for step in 0..720 {
            let a = 2.0 * PI * step as f64 / 720.0 + 0.001;
            for size in [40_000.0, 1e12] {
                let got = direction([(size * a.cos()) as i64, (size * a.sin()) as i64]) as u32 as f64 / 4_294_967_296.0;
                let off = (got - a / 2.0 / PI).rem_euclid(1.0);
                assert!(off.min(1.0 - off) < 1.2e-5, "{step} {size}: {off}");
            }
        }
        assert_eq!((direction([1, 0]).abs() < 50_000, direction([0, 0]).abs() < i32::MAX), (true, true));
    }

    #[test]
    fn a_burst_that_begins_with_the_samples_is_read_wherever_its_start_is_judged_to_be() {
        let mut lost = vec![];
        for seed in 0..60 {
            let one = frame(seed);
            let mut reader = new_reader();
            let mut got = vec![];
            let samples = heard(&sent(&coded(&one), false), 10_000, 0, 0.0, None, 2_000.0, 1.0, seed);
            reader.push(&samples, |r| got.push(r.decoded.bytes[..173].to_vec()));
            if got != vec![one.to_vec()] {
                lost.push(seed);
            }
        }
        assert_eq!(lost, vec![]);
    }

    #[test]
    fn a_burst_whose_first_symbol_is_lost_is_read() {
        // the spacing is then as good one symbol later, and the noise says which is taken
        let mut lost = vec![];
        for seed in 0..40 {
            let one = frame(seed);
            let mut wave = sent(&coded(&one), false);
            wave[..SYMBOL].fill((0.0, 0.0));
            let got = read(&heard(&wave, 13_000, 1_001, 9_000.0, None, 2_000.0, 0.3, seed), usize::MAX).0;
            if got.len() != 1 || got[0].decoded.bytes[..173] != one {
                lost.push(seed);
            }
        }
        assert_eq!(lost, vec![]);
    }

    #[test]
    fn it_holds_what_the_page_says() {
        assert!((350_000..370_000).contains(&size_of::<Reader>()), "{}", size_of::<Reader>());
        assert!((33_000..35_000).contains(&size_of::<Decoder>()), "{}", size_of::<Decoder>());
    }

    /// A reader that holds a clean burst begun at sample 5000, tuned `off` hertz away.
    fn holding(data: &[u8; 173], off: f64) -> Box<Reader> {
        let mut reader = new_reader();
        reader.push(&heard(&sent(&coded(data), false), 14_000, 5_000, off, None, 8_000.0, 0.0, 1), |_| ());
        reader
    }

    #[test]
    fn a_clean_burst_gives_every_bit_the_same_level_with_its_start_and_tuning_a_little_off() {
        let data = frame(11);
        let bits = coded(&data);
        for (start, off, spread) in [(5_000, 0.0, 1), (4_996, 0.0, 1), (5_004, 0.0, 1), (5_000, 300.0, 4), (4_997, -300.0, 4)] {
            let levels = holding(&data, off).levels(start, 0);
            for (n, (level, bit)) in levels.iter().zip(&bits).enumerate() {
                let level = if *bit == 0 { *level as i32 } else { -(*level as i32) };
                // the path is a sum over nine carriers, and over fewer at the band's two ends
                let k = n / 2 % CARRIERS;
                let near = (k + ALIKE + 1).min(CARRIERS) - k.saturating_sub(ALIKE);
                let want = 24 * near as i32 / 9;
                assert!((level - want).abs() <= spread, "{start} {off}: bit {n} is {level}, not {want}");
            }
        }
    }

    #[test]
    fn both_known_symbols_of_a_clean_burst_agree_wholly_and_name_the_carrier() {
        for off in [-12, -1, 0, 5, 12] {
            // 256 is wholly, less what is rounded down
            assert_eq!(holding(&frame(12), off as f64 * 15_000.0).known_symbols(5_000, 0), Some((255, off)));
        }
    }
}
