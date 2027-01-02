// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `neuro_kernels::kq`: the `Q4_K` and `Q6_K` reference kernels.
//! - The reading of the two layouts is checked against llama.cpp's own decoder (`data/kq_vectors.rs`, generated
//!   by `tools/neuro-research/kq_vectors_export.py` from gguf-py).
//! - A row product is checked against `f64` arithmetic on the same decoded weights and quantised activations.
use neuro_kernels::kq::{self, Kq, KB, Q4K_BYTES, Q6K_BYTES};
use neuro_kernels::q8::{self, Act};
use neuro_kernels::Simd;

#[path = "data/kq_vectors.rs"]
mod vectors;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn normal(&mut self) -> f64 {
        let (u, v) = (self.unit().max(1e-12), self.unit());
        (-2.0 * u.ln()).sqrt() * (2.0 * std::f64::consts::PI * v).cos()
    }
}

/// Fraction bits at which every weight of either format is an integer (a binary16 scale has at most 24).
const EXACT: u32 = 24;

fn weights(kind: Kq, row: &[u8]) -> Vec<f64> {
    let mut out = vec![0i64; row.len() / kind.block_bytes() * KB];
    assert!(kq::dequant_row(kind, row, EXACT, &mut out));
    out.iter().map(|&v| v as f64 / (1u64 << EXACT) as f64).collect()
}

#[test]
fn the_layouts_are_read_as_llama_cpp_reads_them() {
    // Q6_K: d · sc · (q − 32) has at most 24 significant bits, so binary32 holds it exactly: equal, bit for bit.
    for (i, (block, bits)) in vectors::Q6K.iter().enumerate() {
        let got = weights(Kq::Q6K, block);
        for (j, (g, b)) in got.iter().zip(bits).enumerate() {
            assert_eq!(*g, f64::from(f32::from_bits(*b)), "Q6_K block {i} value {j}");
        }
    }
    // Q4_K: llama.cpp subtracts two exact binary32 products and rounds the difference once to binary32; this
    // module keeps the difference exact. So the exact value, rounded to binary32, is llama.cpp's value bit for
    // bit, for every value; where no rounding was needed the two are simply equal.
    let (mut same, mut all) = (0usize, 0usize);
    for (i, (block, bits)) in vectors::Q4K.iter().enumerate() {
        let got = weights(Kq::Q4K, block);
        for (j, (g, b)) in got.iter().zip(bits).enumerate() {
            let want = f32::from_bits(*b);
            assert_eq!(*g as f32, want, "Q4_K block {i} value {j}: {g} vs {want}");
            same += usize::from(*g == f64::from(want));
            all += 1;
        }
    }
    println!("Q4_K: {same} of {all} values equal llama.cpp's without rounding; all equal after one rounding to binary32");
    assert!(same * 2 > all);
    // A wrong reading of one field moves many values: the vectors have every scale, minimum and bit pair in use.
    assert_eq!((vectors::Q4K[0].0.len(), vectors::Q6K[0].0.len()), (Q4K_BYTES, Q6K_BYTES));
}

/// A binary16 with a finite value near `x`.
fn half(x: f64) -> [u8; 2] {
    // Round to 11 significant bits by hand: enough for a test scale, and exact in binary16.
    if x == 0.0 {
        return [0, 0];
    }
    let e = x.abs().log2().floor() as i32;
    let m = (x.abs() / 2f64.powi(e) * 1024.0).round() as u32; // 1024..=2048
    let (e, m) = if m == 2048 { (e + 1, 1024) } else { (e, m) };
    let bits = (((e + 15) as u32) << 10 | (m - 1024)) as u16 | if x < 0.0 { 0x8000 } else { 0 };
    bits.to_le_bytes()
}

/// One random row of `cols` columns with scales around `mag`.
fn random_row(kind: Kq, r: &mut Rng, cols: usize, mag: f64) -> Vec<u8> {
    let mut row = vec![];
    for _ in 0..cols / KB {
        let mut b: Vec<u8> = (0..kind.block_bytes()).map(|_| r.next() as u8).collect();
        let d = half(mag * (0.5 + r.unit()) * if r.next() % 5 < 1 { -1.0 } else { 1.0 });
        match kind {
            Kq::Q4K => {
                b[..2].copy_from_slice(&d);
                b[2..4].copy_from_slice(&half(mag * 8.0 * (0.5 + r.unit()) * if r.next() % 5 < 1 { -1.0 } else { 1.0 }));
            }
            Kq::Q6K => b[208..].copy_from_slice(&d),
        }
        row.extend(b);
    }
    row
}

#[test]
fn a_row_matches_f64_on_the_same_operands() {
    let mut r = Rng(0x4b5f4b);
    for kind in [Kq::Q4K, Kq::Q6K] {
        let mut worst = 0f64;
        for case in 0..1500 {
            let cols = KB * (1 + (r.next() % 24) as usize);
            // Weight scales as real matrices have them, and (every fourth case) far outside.
            let mag = [1e-3, 3e-2, 1e-4, [2000.0, 1e-7][case / 4 % 2]][case % 4];
            let amag = [1e-2, 1.0, 40.0, 3000.0][case / 4 % 4];
            let row = random_row(kind, &mut r, cols, mag);
            let mut x: Vec<i64> = (0..cols).map(|_| (r.normal() * amag * 65536.0).round() as i64).collect();
            if case % 3 == 0 {
                x[(r.next() as usize) % cols] = (amag * 200.0 * 65536.0) as i64;
            }
            if case % 50 == 7 {
                x[..64].fill(0);
            }
            let (mut xq, mut xs) = (vec![0i8; cols], vec![(0, 0); cols / 32]);
            assert!(q8::quantize(&x, &mut xq, &mut xs));
            let act = Act { q: &xq, scale: &xs };
            let wexp = kq::wexp(kind, &row);
            let got = kq::row_scalar(kind, &row, &act, wexp).unwrap() as f64;
            // The same product in f64: exact weights times the activations as quantised.
            let w = weights(kind, &row);
            let want: f64 = w.iter().zip(&xq).enumerate().map(|(i, (w, q))| w * f64::from(*q) * f64::from(xs[i / 32].0) * 2f64.powi(xs[i / 32].1)).sum();
            // Each term is rounded once on the grid 2^-K; f64 carries about 2^-50 of the largest term.
            let k = kq::grid(kind, &act, wexp);
            let terms = (cols / 32 * 2) as f64;
            let big: f64 = w.iter().zip(&xq).enumerate().map(|(i, (w, q))| (w * f64::from(*q) * f64::from(xs[i / 32].0) * 2f64.powi(xs[i / 32].1)).abs()).sum();
            let tol = 0.5 + terms * 2f64.powi(-k) + big * 1e-12;
            assert!((got - want).abs() <= tol, "{kind:?} case {case}: {got} vs {want} (tolerance {tol}, K {k})");
            if case % 4 < 2 {
                // Real-sized scales: the grid is far finer than the output unit, so the row is right to a unit.
                assert!((got - want).abs() <= 1.0 + big * 1e-12, "{kind:?} case {case}: {got} vs {want}");
                worst = worst.max((got - want).abs());
            }
        }
        println!("{kind:?}: worst difference from f64 on real-sized scales: {worst:.3} units of 2^-16");
    }
}

#[test]
fn extremes_stay_inside_the_grid() {
    // Every weight and activation at its largest, the scales at theirs: nothing wraps, and the sum is the
    // f64 product.
    let cols = 32 * 1024;
    for kind in [Kq::Q4K, Kq::Q6K] {
        let mut block = vec![0xFFu8; kind.block_bytes()];
        match kind {
            // d = 65504 (the largest binary16), dmin = −65504: both terms add.
            Kq::Q4K => block[..4].copy_from_slice(&[0xFF, 0x7B, 0xFF, 0xFB]),
            // values 31, scales −128 would cancel nothing: use scales 127 and d = 65504.
            Kq::Q6K => {
                block[192..208].fill(0x7F);
                block[208..].copy_from_slice(&[0xFF, 0x7B]);
            }
        }
        let row = block.repeat(cols / KB);
        for sign in [1i64, -1] {
            let x = vec![sign * (i64::MAX >> 2); cols];
            let (mut xq, mut xs) = (vec![0i8; cols], vec![(0, 0); cols / 32]);
            assert!(q8::quantize(&x, &mut xq, &mut xs));
            let act = Act { q: &xq, scale: &xs };
            let wexp = kq::wexp(kind, &row);
            assert_eq!(wexp, 5);
            let got = kq::row_scalar(kind, &row, &act, wexp).unwrap();
            // The true product is far beyond an i64 in the activations' unit: the result saturates, with the sign.
            assert_eq!(got, if sign > 0 { i64::MAX } else { i64::MIN }, "{kind:?}");
        }
        // The same weights against the largest activations whose product still fits: checked against f64.
        let x = vec![1i64 << 20; cols];
        let (mut xq, mut xs) = (vec![0i8; cols], vec![(0, 0); cols / 32]);
        assert!(q8::quantize(&x, &mut xq, &mut xs));
        let act = Act { q: &xq, scale: &xs };
        let got = kq::row_scalar(kind, &row, &act, 5).unwrap() as f64;
        let want: f64 = weights(kind, &row).iter().zip(&xq).enumerate().map(|(i, (w, q))| w * f64::from(*q) * f64::from(xs[i / 32].0) * 2f64.powi(xs[i / 32].1)).sum();
        assert!((got - want).abs() <= want.abs() * 1e-9, "{kind:?}: {got} vs {want}");
    }
}

#[test]
fn lengths_admission_and_the_matrix_form() {
    let mut r = Rng(77);
    for kind in [Kq::Q4K, Kq::Q6K] {
        let cols = 512;
        let rows = 5;
        let m: Vec<u8> = (0..rows).flat_map(|_| random_row(kind, &mut r, cols, 0.02)).collect();
        let x: Vec<i64> = (0..cols).map(|_| (r.normal() * 65536.0) as i64).collect();
        let (mut xq, mut xs) = (vec![0i8; cols], vec![(0, 0); cols / 32]);
        assert!(q8::quantize(&x, &mut xq, &mut xs));
        let act = Act { q: &xq, scale: &xs };
        let wexp = kq::wexp(kind, &m);
        let rb = kind.row_bytes(cols);
        // The matrix form is the row form, row by row.
        let mut got = vec![];
        assert!(kq::matvec_scalar(kind, &m, rows, &act, wexp, |r, v| got.push((r, v))));
        let want: Vec<(usize, i64)> = (0..rows).map(|i| (i, kq::row_scalar(kind, &m[i * rb..(i + 1) * rb], &act, wexp).unwrap())).collect();
        assert_eq!(got, want);
        assert!(got.iter().any(|(_, v)| *v != 0));
        // Lengths that do not fit are refused and call nothing.
        assert!(!kq::matvec_scalar(kind, &m, rows + 1, &act, wexp, |_, _| panic!("called")));
        assert!(!kq::matvec_scalar(kind, &m[1..], rows, &act, wexp, |_, _| panic!("called")));
        assert_eq!(kq::row_scalar(kind, &m[..rb - 1], &act, wexp), None);
        let short = Act { q: &xq[..224], scale: &xs[..7] };
        assert_eq!(kq::row_scalar(kind, &m[..rb], &short, wexp), None, "a row is whole super-blocks");
        let mut out = vec![0i64; cols];
        assert!(!kq::dequant_row(kind, &m[..rb], 41, &mut out) && !kq::dequant_row(kind, &m[..rb - 1], 16, &mut out));
        // Zero activations give zero, whatever the weights.
        let (zq, zs) = (vec![0i8; cols], vec![(0, 0); cols / 32]);
        assert_eq!(kq::row_scalar(kind, &m[..rb], &Act { q: &zq, scale: &zs }, wexp), Some(0));
        // Admission: a scale that is infinity or NaN is refused; wexp is the largest scale's exponent.
        assert!(kq::scales_finite(kind, &m));
        let mut bad = m.clone();
        let at = match kind {
            Kq::Q4K => 3,
            Kq::Q6K => 209,
        };
        bad[at] = 0x7C;
        assert!(!kq::scales_finite(kind, &bad) && !kq::scales_finite(kind, &m[1..]));
        assert_eq!(kq::wexp(kind, &vec![0u8; kind.block_bytes()]), -25, "all scales zero");
    }
}

/// The NEON sets this host has.
fn neon() -> Vec<Simd> {
    #[allow(unused_mut)]
    let mut sets = vec![];
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: every AArch64 host has NEON, and FP/SIMD is on in a hosted process.
        sets.push(unsafe { Simd::neon() });
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if std::arch::is_aarch64_feature_detected!("dotprod") {
        // SAFETY: the host has NEON and DotProd, and FP/SIMD is on in a hosted process.
        sets.push(unsafe { Simd::neon_dot() });
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the host has AVX2, and its OS enables the registers (the macro checks both).
        sets.push(unsafe { Simd::avx2() });
    }
    sets
}

#[test]
fn the_selected_kernels_give_the_reference_bit_for_bit() {
    // With Simd::SCALAR this checks the dispatching forms against the reference; on a host with NEON + DotProd
    // it also checks the NEON kernels. Random bytes: every nibble, bit pair, 6-bit scale and minimum occurs.
    let sets: Vec<Simd> = [vec![Simd::SCALAR], neon()].concat();
    println!("kernels: {:?}", sets.iter().map(|s| s.name()).collect::<Vec<_>>());
    let mut r = Rng(0x6e656f6e);
    let mut checked = 0usize;
    for kind in [Kq::Q4K, Kq::Q6K] {
        for case in 0..400 {
            let cols = KB * (1 + (r.next() % 12) as usize);
            let rows = 1 + (r.next() % 11) as usize;
            let mag = [1e-3, 3e-2, 2000.0, 1e-7][case % 4];
            let m: Vec<u8> = (0..rows).flat_map(|_| random_row(kind, &mut r, cols, mag)).collect();
            let wexp = kq::wexp(kind, &m);
            let rb = kind.row_bytes(cols);
            // Up to three activation vectors of different sizes, so every column has its own grid.
            let n = 1 + case % 3;
            let quantised: Vec<_> = (0..n).map(|j| {
                let amag = [1e-2, 1.0, 40.0, 3000.0][(case / 4 + j) % 4];
                let mut x: Vec<i64> = (0..cols).map(|_| (r.normal() * amag * 65536.0).round() as i64).collect();
                if case % 3 == 0 {
                    x[(r.next() as usize) % cols] = (amag * 200.0 * 65536.0) as i64;
                }
                if case % 7 == 0 {
                    // Saturated blocks: every activation at ±127.
                    x[..32].fill(i64::from(i32::MAX));
                    x[32..64].fill(-i64::from(i32::MAX));
                }
                let (mut xq, mut xs) = (vec![0i8; cols], vec![(0, 0); cols / 32]);
                assert!(q8::quantize(&x, &mut xq, &mut xs));
                (xq, xs)
            }).collect();
            let acts: Vec<Act> = quantised.iter().map(|(q, s)| Act { q, scale: s }).collect();
            let want: Vec<Vec<i64>> = acts.iter().map(|a| (0..rows).map(|i| kq::row_scalar(kind, &m[i * rb..(i + 1) * rb], a, wexp).unwrap()).collect()).collect();
            let list: Vec<u32> = (0..rows as u32).filter(|i| (i + case as u32) % 3 != 1).collect();
            for &simd in &sets {
                let mut got = vec![vec![i64::MIN; rows]; n];
                assert!(kq::matvec_multi(simd, kind, &m, rows, &acts, wexp, |j, i, v| got[j][i] = v));
                assert_eq!(got, want, "{kind:?} case {case} {}: matvec_multi", simd.name());
                let mut one = vec![i64::MIN; rows];
                assert!(kq::matvec(simd, kind, &m, rows, &acts[0], wexp, |i, v| one[i] = v));
                assert_eq!(one, want[0], "{kind:?} case {case} {}: matvec", simd.name());
                assert_eq!(kq::row(simd, kind, &m[..rb], &acts[0], wexp), Some(want[0][0]));
                let mut some = vec![];
                assert!(kq::matvec_rows(simd, kind, &m, rows, &acts[0], wexp, &list, |i, v| some.push((i as u32, v))));
                assert_eq!(some, list.iter().map(|&i| (i, want[0][i as usize])).collect::<Vec<_>>(), "{kind:?} case {case} {}: matvec_rows", simd.name());
                checked += rows * n;
            }
        }
        // The extremes of the reference test: every weight, scale and activation at its largest.
        let mut block = vec![0xFFu8; kind.block_bytes()];
        match kind {
            Kq::Q4K => block[..4].copy_from_slice(&[0xFF, 0x7B, 0xFF, 0xFB]),
            Kq::Q6K => {
                block[192..208].fill(0x7F);
                block[208..].copy_from_slice(&[0xFF, 0x7B]);
            }
        }
        let cols = 32 * 1024;
        let row = block.repeat(cols / KB);
        for v in [i64::MAX >> 2, -(i64::MAX >> 2), 1 << 20, -(1 << 20)] {
            let (mut xq, mut xs) = (vec![0i8; cols], vec![(0, 0); cols / 32]);
            assert!(q8::quantize(&vec![v; cols], &mut xq, &mut xs));
            let act = Act { q: &xq, scale: &xs };
            for &simd in &sets {
                assert_eq!(kq::row(simd, kind, &row, &act, 5), kq::row_scalar(kind, &row, &act, 5), "{kind:?} extremes {}", simd.name());
            }
        }
        // Refusals call nothing, whatever the kernel.
        let (xq, xs) = (vec![1i8; 256], vec![(1 << 14, 0); 8]);
        let act = Act { q: &xq, scale: &xs };
        let m = vec![0u8; 3 * kind.block_bytes()];
        for &simd in &sets {
            assert!(!kq::matvec(simd, kind, &m, 4, &act, 0, |_, _| panic!("called")));
            assert!(!kq::matvec(simd, kind, &m[1..], 3, &act, 0, |_, _| panic!("called")));
            assert!(!kq::matvec_multi(simd, kind, &m, 3, &[], 0, |_, _, _| panic!("called")));
            assert!(!kq::matvec_rows(simd, kind, &m, 3, &act, 0, &[2, 1], |_, _| panic!("called")));
            assert!(!kq::matvec_rows(simd, kind, &m, 3, &act, 0, &[3], |_, _| panic!("called")));
            assert_eq!(kq::row(simd, kind, &m[..kind.block_bytes() - 1], &act, 0), None);
        }
    }
    println!("{checked} row values equal to the reference, bit for bit");
}
