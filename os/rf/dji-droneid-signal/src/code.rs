// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Levels of 7200 scrambled, coded bits → the 176 bytes of a frame.
//!
//! Each step is the reverse of one in ETSI TS 136 212, with one code block of 1408 bits
//! and redundancy version 0:
//!
//! 1. The bits were scrambled with a Gold sequence: the sign of a level is turned back.
//! 2. The code gives 3 × 1412 bits, which were interleaved and sent one and seven tenths
//!    times over: levels of the same bit are added.
//! 3. The code is two eight-state codes, one on the bits in order and one on the bits
//!    permuted. Each is decoded in turn with what the other found (the larger of two sums
//!    in place of the logarithm of a sum), up to [`ROUNDS`] times.
//! 4. After every round the last 24 of the 1408 bits are checked against the rest. The
//!    first round whose check holds ends the work.

/// Levels taken: 6 symbols of 600 carriers with 2 bits each.
pub const LEVELS: usize = 7_200;
/// Bits in the code block, the check's 24 among them.
pub const BLOCK: usize = 1_408;
/// Bytes in a block. The last three are the check.
pub const BYTES: usize = BLOCK / 8;
/// Rounds at most.
pub const ROUNDS: u8 = 8;

/// Start value of the scrambling sequence.
const SEED: u32 = 0x1234_5678;
/// Values of the sequence that are passed over before the first is used.
const PASSED_OVER: usize = 1_600;
/// The permutation of a block of 1408 bits: `(43 i + 88 i²) mod 1408`.
const F1: usize = 43;
const F2: usize = 88;
/// Each of the three streams of the code: the block and four closing bits.
const STREAM: usize = BLOCK + 4;
const COLUMNS: usize = 32;
const ROWS: usize = STREAM.div_ceil(COLUMNS);
const PADDED: usize = ROWS * COLUMNS;
/// Places at the start of each padded stream that hold no bit.
const EMPTY: usize = PADDED - STREAM;
/// Order in which the columns are read.
const ORDER: [u8; COLUMNS] = [0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6, 22, 14, 30, 1, 17, 9, 25, 5, 21, 13, 29, 3, 19, 11, 27, 7, 23, 15, 31];
/// The largest level one decoder hands the other.
const MOST: i32 = 2_047;
/// Lower than any path that is possible.
const NEVER: i32 = -30_000;

/// The scrambling sequence, one bit after the other.
#[derive(Debug, Clone)]
pub struct Scrambler {
    x1: u32,
    x2: u32,
}

impl Scrambler {
    pub fn new() -> Self {
        let mut s = Scrambler { x1: 1, x2: SEED };
        (0..PASSED_OVER).for_each(|_| {
            s.next_bit();
        });
        s
    }

    /// The next bit.
    pub fn next_bit(&mut self) -> bool {
        let out = (self.x1 ^ self.x2) & 1;
        let one = (self.x1 >> 3 ^ self.x1) & 1;
        let two = (self.x2 >> 3 ^ self.x2 >> 2 ^ self.x2 >> 1 ^ self.x2) & 1;
        self.x1 = self.x1 >> 1 | one << 30;
        self.x2 = self.x2 >> 1 | two << 30;
        out == 1
    }
}

impl Default for Scrambler {
    fn default() -> Self {
        Self::new()
    }
}

/// The check of 24 bits over whole bytes (the standard's `gCRC24A`). Over a frame with its
/// check at the end it is nought.
pub fn check24(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0u32, |mut crc, byte| {
        crc ^= (*byte as u32) << 16;
        for _ in 0..8 {
            crc = crc << 1 ^ if crc & 0x80_0000 != 0 { 0x186_4CFB } else { 0 };
        }
        crc
    })
}

/// Where the `k`-th place of the interleaved ring comes from: the stream, and the bit in
/// it. `None` for a place that holds no bit.
fn origin(k: usize) -> Option<(usize, usize)> {
    let column_wise = |at: usize| ORDER[at / ROWS] as usize + COLUMNS * (at % ROWS);
    // the first stream lies alone, the other two in turn after it
    let (stream, place) = match k.checked_sub(PADDED) {
        None => (0, column_wise(k)),
        Some(rest) if rest % 2 == 0 => (1, column_wise(rest / 2)),
        Some(rest) => (2, (column_wise(rest / 2) + 1) % PADDED),
    };
    Some((stream, place.checked_sub(EMPTY)?))
}

/// The bit a coder adds, and the state it goes to. A state holds the last three bits of
/// the register, the newest highest.
const fn step(state: usize, bit: usize) -> (usize, usize) {
    let (s1, s2, s3) = (state >> 2, state >> 1 & 1, state & 1);
    let fed = bit ^ s2 ^ s3;
    (fed ^ s1 ^ s3, fed << 2 | s1 << 1 | s2)
}

/// One frame read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decoded {
    /// The block, first bit highest in the first byte, with the check at its end.
    pub bytes: [u8; BYTES],
    /// Rounds it took, from 1.
    pub rounds: u8,
}

/// The decoder's memory, some 35 kB. It can be used again for the next burst; nothing of
/// the last one plays a part in it.
pub struct Decoder {
    /// Levels of the three streams, above nought for a 0.
    streams: [[i16; STREAM]; 3],
    /// What the code decoded last found out for the other, in the order of the block.
    found: [i16; BLOCK],
    /// The bits as they stand after both codes.
    bytes: [u8; BYTES],
    /// Best sums from the front, for each state before each bit.
    front: [[i16; 8]; BLOCK],
}

impl Decoder {
    pub const fn new() -> Self {
        Decoder { streams: [[0; STREAM]; 3], found: [0; BLOCK], bytes: [0; BYTES], front: [[0; 8]; BLOCK] }
    }

    /// The frame these levels hold. A level is above nought for a 0, below for a 1, and
    /// the further from nought the surer. `None` if the check held after no round, and
    /// for a frame of nothing but noughts, whose check says nothing.
    pub fn decode(&mut self, levels: &[i8; LEVELS]) -> Option<Decoded> {
        self.streams = [[0; STREAM]; 3];
        self.found = [0; BLOCK];
        let mut scrambler = Scrambler::new();
        let mut ring = (2 * ROWS..3 * PADDED).chain(0..2 * ROWS).cycle().filter_map(origin);
        for level in levels {
            let (stream, bit) = ring.next()?;
            let level = if scrambler.next_bit() { -(*level as i16) } else { *level as i16 };
            // a bit is sent twice at most
            self.streams[stream][bit] += level;
        }
        for rounds in 1..=ROUNDS {
            self.half(false);
            self.half(true);
            if check24(&self.bytes) == 0 && self.bytes.iter().any(|b| *b != 0) {
                return Some(Decoded { bytes: self.bytes, rounds });
            }
        }
        None
    }

    /// The closing bits' levels of one code: three of the bits themselves, three added.
    fn closing(&self, second: bool) -> [(i32, i32); 3] {
        let at = |place: usize| self.streams[place % 3][BLOCK + place / 3] as i32;
        let from = if second { 6 } else { 0 };
        [0, 2, 4].map(|k| (at(from + k), at(from + k + 1)))
    }

    /// One code decoded with what the other left in `found`, where it leaves in turn what
    /// it adds itself. The second also settles the bits, from everything that is known.
    fn half(&mut self, second: bool) {
        if second {
            self.bytes = [0; BYTES];
        }
        let place = |i: usize| if second { (F1 * i + F2 * (i * i % BLOCK)) % BLOCK } else { i };
        let mut front = [NEVER; 8];
        front[0] = 0;
        for i in 0..BLOCK {
            self.front[i] = front.map(|v| v as i16);
            let (own, added) = self.at(place(i), i, second);
            let mut next = [i32::MIN; 8];
            for (state, sum) in front.iter().enumerate() {
                for bit in 0..2 {
                    let (parity, to) = step(state, bit);
                    next[to] = next[to].max(sum + gain(own, bit) + gain(added, parity));
                }
            }
            front = level_off(next);
        }
        // from the end, where the register was run down to nought by the closing bits
        let mut back = [NEVER; 8];
        back[0] = 0;
        for (own, added) in self.closing(second).into_iter().rev() {
            let mut before = [NEVER; 8];
            for (state, sum) in before.iter_mut().enumerate() {
                let bit = (state >> 1 ^ state) & 1;
                let (parity, to) = step(state, bit);
                *sum = back[to] + gain(own, bit) + gain(added, parity);
            }
            back = level_off(before);
        }
        for i in (0..BLOCK).rev() {
            let (own, added) = self.at(place(i), i, second);
            let mut before = [i32::MIN; 8];
            let mut best = [i32::MIN; 2];
            for (state, sum) in before.iter_mut().enumerate() {
                for (bit, best) in best.iter_mut().enumerate() {
                    let (parity, to) = step(state, bit);
                    let rest = back[to] + gain(added, parity);
                    *best = (*best).max(rest + self.front[i][state] as i32);
                    *sum = (*sum).max(rest + gain(own, bit));
                }
            }
            back = level_off(before);
            // what this code adds, three quarters of it: the larger of two sums says too much
            let adds = ((best[0] - best[1]) * 3 / 8).clamp(-MOST, MOST);
            let bit = place(i);
            self.found[bit] = adds as i16;
            if second {
                self.bytes[bit / 8] |= ((own + adds < 0) as u8) << (7 - bit % 8);
            }
        }
    }

    /// The level of a bit without this code's own share, and of the bit it added.
    fn at(&self, place: usize, i: usize, second: bool) -> (i32, i32) {
        (self.streams[0][place] as i32 + self.found[place] as i32, self.streams[1 + second as usize][i] as i32)
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

fn gain(level: i32, bit: usize) -> i32 {
    if bit == 0 { level } else { -level }
}

/// Sums taken against the highest, so that they stay small.
fn level_off(sums: [i32; 8]) -> [i32; 8] {
    let most = sums.iter().copied().fold(i32::MIN, i32::max);
    sums.map(|v| (v - most).max(NEVER))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::vec::Vec;

    /// The coder, written from the standard for the tests alone: a frame of 173 bytes and
    /// its check to 7200 scrambled bits. It keeps the matrix the standard draws, with its
    /// empty places, where the decoder works out each place by itself.
    pub(crate) fn coded(frame: &[u8; 173]) -> Vec<u8> {
        let mut bytes = frame.to_vec();
        bytes.extend(&check24(frame).to_be_bytes()[1..]);
        let bits: Vec<u8> = bytes.iter().flat_map(|b| (0..8).rev().map(move |k| b >> k & 1)).collect();
        let k = bits.len();
        let mixed: Vec<u8> = (0..k).map(|i| bits[(43 * i + 88 * i * i) % k]).collect();
        // each coder gives the added bits, then what closes it: bit and added bit in turn
        let coder = |input: &[u8]| {
            let mut d = [0u8; 3];
            let mut added = Vec::new();
            let mut closing = Vec::new();
            for n in 0..k + 3 {
                let back = d[1] ^ d[2];
                let bit = input.get(n).copied().unwrap_or(back);
                let fed = bit ^ back;
                let z = fed ^ d[0] ^ d[2];
                if n < k { added.push(z) } else { closing.extend([bit, z]) }
                d = [fed, d[0], d[1]];
            }
            assert_eq!(d, [0; 3]);
            (added, closing)
        };
        let ((z, mut end), (z2, end2)) = (coder(&bits), coder(&mixed));
        end.extend(end2);
        let mut streams = [bits, z, z2];
        end.iter().enumerate().for_each(|(n, bit)| streams[n % 3].push(*bit));
        // 45 rows of 32, the first 28 places empty
        let padded = streams.map(|s| std::iter::repeat_n(None, 28).chain(s.into_iter().map(Some)).collect::<Vec<_>>());
        let columns = [0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6, 22, 14, 30, 1, 17, 9, 25, 5, 21, 13, 29, 3, 19, 11, 27, 7, 23, 15, 31];
        let by_column = |s: &[Option<u8>]| columns.iter().flat_map(|c| (0..45).map(move |r| (r, *c))).map(|(r, c)| s[32 * r + c]).collect::<Vec<_>>();
        let shifted: Vec<_> = (0..1440).map(|n| padded[2][(n + 1) % 1440]).collect();
        let (v0, v1, v2) = (by_column(&padded[0]), by_column(&padded[1]), by_column(&shifted));
        let ring: Vec<_> = v0.into_iter().chain(v1.into_iter().zip(v2).flat_map(|(a, b)| [a, b])).collect();
        let mut out: Vec<u8> = ring.iter().cycle().skip(90).filter_map(|b| *b).take(7_200).collect();
        // the sequence by its definition, all of it kept
        let (mut x1, mut x2): (Vec<u8>, Vec<u8>) = ((0..31).map(|n| (n == 0) as u8).collect(), (0..31).map(|n| (0x1234_5678u32 >> n & 1) as u8).collect());
        for n in 0..1_600 + 7_200 {
            x1.push(x1[n + 3] ^ x1[n]);
            x2.push(x2[n + 3] ^ x2[n + 2] ^ x2[n + 1] ^ x2[n]);
        }
        out.iter_mut().enumerate().for_each(|(n, b)| *b ^= x1[n + 1_600] ^ x2[n + 1_600]);
        out
    }

    pub(crate) struct Noise(pub u64);
    impl Noise {
        /// Bell-shaped, of spread 1.
        pub fn next(&mut self) -> f64 {
            (0..12).map(|_| { self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (self.0 >> 33) as f64 / (1u64 << 31) as f64 }).sum::<f64>() - 6.0
        }
    }

    pub(crate) fn frame(seed: u64) -> [u8; 173] {
        let mut noise = Noise(seed);
        core::array::from_fn(|_| { noise.next(); (noise.0 >> 40) as u8 })
    }

    fn levels(bits: &[u8], height: f64, spread: f64, noise: &mut Noise) -> [i8; LEVELS] {
        core::array::from_fn(|n| ((1.0 - 2.0 * bits[n] as f64) * height + spread * noise.next()).round() as i8)
    }

    #[test]
    fn a_frame_comes_back_whole_and_a_single_level_a_bit_is_enough() {
        let mut decoder = std::boxed::Box::new(Decoder::new());
        for seed in 1..6 {
            let sent = frame(seed);
            let bits = coded(&sent);
            for height in [1.0, 40.0, 127.0] {
                let got = decoder.decode(&levels(&bits, height, 0.0, &mut Noise(1))).unwrap();
                assert_eq!((&got.bytes[..173], got.rounds), (&sent[..], 1), "{height}");
            }
        }
    }

    #[test]
    fn how_much_noise_it_stands() {
        // the spread of the noise against the height of a bit
        let mut decoder = std::boxed::Box::new(Decoder::new());
        for (height, spread, least, most) in [(20.0, 1.0, 50, 50), (20.0, 1.4, 48, 50), (20.0, 1.8, 0, 2), (90.0, 1.2, 48, 50)] {
            let mut noise = Noise(9);
            let read: Vec<u8> = (0..50).filter_map(|seed| {
                let sent = frame(100 + seed);
                let got = decoder.decode(&levels(&coded(&sent), height, height * spread, &mut noise))?;
                assert_eq!(got.bytes[..173], sent);
                Some(got.rounds)
            }).collect();
            assert!((least..=most).contains(&read.len()), "{spread}: {}", read.len());
        }
    }

    #[test]
    fn the_closing_bits_give_the_last_bits_when_nothing_else_does() {
        let mut decoder = std::boxed::Box::new(Decoder::new());
        for second in [false, true] {
            // one code alone, and of its last three bits neither the bits nor what was added
            let place = |i: usize| if second { (43 * i + 88 * i * i) % BLOCK } else { i };
            let last = [place(BLOCK - 3), place(BLOCK - 2), place(BLOCK - 1)];
            let gone = |stream: usize, bit: usize| match (stream, bit) {
                (0, bit) if bit < BLOCK => last.contains(&bit),
                (stream, bit) if bit < BLOCK => (stream == 2) != second || bit >= BLOCK - 3,
                (stream, bit) => (3 * (bit - BLOCK) + stream >= 6) != second,
            };
            for seed in 20..36 {
                let sent = frame(seed);
                let bits = coded(&sent);
                let ring = (2 * ROWS..3 * PADDED).chain(0..2 * ROWS).cycle().filter_map(origin);
                let mut levels = levels(&bits, 30.0, 0.0, &mut Noise(1));
                levels.iter_mut().zip(ring).filter(|(_, (s, b))| gone(*s, *b)).for_each(|(level, _)| *level = 0);
                assert_eq!(decoder.decode(&levels).unwrap().bytes[..173], sent, "{second} {seed}");
            }
        }
    }

    #[test]
    fn nothing_noise_and_a_frame_of_noughts_give_no_frame() {
        let mut decoder = std::boxed::Box::new(Decoder::new());
        assert_eq!(decoder.decode(&[0; LEVELS]), None);
        assert_eq!(decoder.decode(&levels(&coded(&[0; 173]), 50.0, 0.0, &mut Noise(1))), None);
        for level in [i8::MIN, i8::MAX] {
            assert_eq!(decoder.decode(&[level; LEVELS]), None);
        }
        let mut noise = Noise(5);
        for _ in 0..50 {
            assert_eq!(decoder.decode(&core::array::from_fn(|_| (60.0 * noise.next()) as i8)), None);
        }
        // and the noise before it changes nothing for the next frame
        let sent = frame(3);
        assert_eq!(decoder.decode(&levels(&coded(&sent), 9.0, 0.0, &mut noise)).unwrap().bytes[..173], sent);
    }

    #[test]
    fn the_check_is_the_standards_and_the_ring_holds_every_bit_once() {
        // the divisor by itself: a one in the last place leaves the polynomial's low bits
        assert_eq!(check24(&[1]), 0x86_4CFB);
        assert_eq!(check24(&[0x01, 0x86, 0x4C, 0xFB]), 0);
        let mut seen = [[0u8; STREAM]; 3];
        (0..3 * PADDED).filter_map(origin).for_each(|(s, b)| seen[s][b] += 1);
        assert_eq!(seen, [[1; STREAM]; 3]);
    }
}
