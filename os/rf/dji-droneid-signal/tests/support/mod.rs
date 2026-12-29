// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a receiver would get of a DroneID burst, made for tests: from the sources the reader
//! was written from, and not from the reader. Only tests are built with it.
#![allow(dead_code)]

use std::f64::consts::PI;
use std::vec;
use std::vec::Vec;

/// The check of 24 bits, as a division of the bits by the standard's polynomial.
fn check(bytes: &[u8]) -> u32 {
    let powers = [24, 23, 18, 17, 14, 11, 10, 7, 6, 5, 4, 3, 1, 0];
    let mut bits: Vec<u8> = bytes.iter().flat_map(|b| (0..8).rev().map(move |k| b >> k & 1)).chain([0; 24]).collect();
    for n in 0..8 * bytes.len() {
        if bits[n] == 1 {
            powers.iter().for_each(|p| bits[n + 24 - p] ^= 1);
        }
    }
    bits[8 * bytes.len()..].iter().fold(0, |all, bit| all << 1 | *bit as u32)
}

/// The coder, written from the standard for the tests alone: a frame of 173 bytes and
/// its check to 7200 scrambled bits. It keeps the matrix the standard draws, with its
/// empty places, where the decoder works out each place by itself.
pub fn coded(frame: &[u8; 173]) -> Vec<u8> {
    let mut bytes = frame.to_vec();
    bytes.extend(&check(frame).to_be_bytes()[1..]);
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

pub struct Noise(pub u64);
impl Noise {
    /// Bell-shaped, of spread 1.
    pub fn next(&mut self) -> f64 {
        (0..12).map(|_| { self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (self.0 >> 33) as f64 / (1u64 << 31) as f64 }).sum::<f64>() - 6.0
    }
}

pub fn frame(seed: u64) -> [u8; 173] {
    let mut noise = Noise(seed);
    core::array::from_fn(|_| { noise.next(); (noise.0 >> 40) as u8 })
}

pub type Wave = Vec<(f64, f64)>;

/// The nine symbols of a burst with their prefixes, a carrier of height 1/600 each: written
/// for the tests alone, from what the sources say and not from the reader.
pub fn sent(bits: &[u8], nine: bool) -> Wave {
    let roots: Vec<(f64, f64)> = (0..1024).map(|n| { let a = 2.0 * PI * n as f64 / 1024.0; (a.cos(), a.sin()) }).collect();
    let mut out = Vec::new();
    let mut bits = bits.chunks(2);
    for symbol in 1..=9 {
        if symbol == 1 && !nine {
            continue;
        }
        let mut values = Vec::new();
        for n in 0..601usize {
            if n == 300 {
                continue;
            }
            let zc = |u: f64| { let a = -PI * u * (n * (n + 1)) as f64 / 601.0; (a.cos(), a.sin()) };
            let half = 0.5f64.sqrt();
            values.push((n as i32 - 300, match symbol {
                1 => (half, if n % 3 == 0 { half } else { -half }),
                4 => zc(600.0),
                6 => zc(147.0),
                _ => { let b = bits.next().unwrap(); (half * (1.0 - 2.0 * b[0] as f64), half * (1.0 - 2.0 * b[1] as f64)) }
            }));
        }
        let body: Wave = (0..1024).map(|t| {
            values.iter().fold((0.0, 0.0), |a, (c, v)| { let (x, y) = roots[(c * t).rem_euclid(1024) as usize]; (a.0 + v.0 * x - v.1 * y, a.1 + v.0 * y + v.1 * x) })
        }).map(|(x, y)| (x / 600f64.sqrt(), y / 600f64.sqrt())).collect();
        let prefix = if symbol == 1 || symbol == 9 { 80 } else { 72 };
        out.extend_from_slice(&body[1024 - prefix..]);
        out.extend(body);
    }
    assert!(bits.next().is_none());
    out
}

#[allow(clippy::too_many_arguments)]
/// What a receiver tuned `off` hertz too low gets: the wave from sample `at` on, by two
/// ways if `echo` says how late and how strong, and noise. The spread of the noise is
/// against the wave's, over the carriers in use.
pub fn heard(wave: &[(f64, f64)], length: usize, at: usize, off: f64, echo: Option<(usize, f64)>, height: f64, noise: f64, seed: u64) -> Vec<[i16; 2]> {
    let mut sum = vec![(0.0, 0.0); length];
    for (late, size) in [Some((0, 1.0)), echo].into_iter().flatten() {
        for (n, v) in wave.iter().enumerate() {
            if let Some(s) = sum.get_mut(at + late + n) {
                *s = (s.0 + size * v.0, s.1 + size * v.1);
            }
        }
    }
    let mut air = Noise(seed);
    // noise over all of the band, 1024 carriers and not 600
    let spread = noise * (0.5f64 * 1024.0 / 600.0).sqrt();
    sum.iter().enumerate().map(|(n, (x, y))| {
        let a = 2.0 * PI * off * n as f64 / 15.36e6 + 0.7;
        let (i, q) = (x * a.cos() - y * a.sin(), x * a.sin() + y * a.cos());
        [i + spread * air.next(), q + spread * air.next()].map(|v| (v * height).round().clamp(-32_768.0, 32_767.0) as i16)
    }).collect()
}
