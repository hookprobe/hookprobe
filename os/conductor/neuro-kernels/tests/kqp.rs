// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `neuro_kernels::kqp`: the packed layout of `Q4_K` and `Q6_K` matrices.
//! - Packing is lossless: every row unpacks to its exact GGUF bytes, binary16 −0 and subnormal scales included.
//! - Every value, scalar and NEON, is `kq::row_scalar`'s on the GGUF row, bit for bit: whole matrices, batches,
//!   listed rows, padding rows, extremes.
//! - The embedding lookup equals the GGUF layout's.
//! - Admission refuses records `pack` cannot have written.
use neuro_kernels::kq::{self, Kq, KB};
use neuro_kernels::kqp;
use neuro_kernels::q8::{self, Act};
use neuro_kernels::Simd;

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

/// Cases per tensor type: `default`, times `SOAK` when that is set (a long run of the same random tests).
fn cases(default: usize) -> usize {
    default * std::env::var("SOAK").ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or(1).max(1)
}

fn kernels() -> Vec<Simd> {
    #[allow(unused_mut)]
    let mut sets = vec![Simd::SCALAR];
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: every AArch64 host has NEON, and FP/SIMD is on in a hosted process.
        sets.push(unsafe { Simd::neon() });
        // SAFETY: as above.
        sets.push(unsafe { Simd::neon() }.ahead(512));
        // SAFETY: as above.
        sets.push(unsafe { Simd::neon() }.batch_only());
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if std::arch::is_aarch64_feature_detected!("dotprod") {
        // SAFETY: the host has NEON and DotProd, and FP/SIMD is on in a hosted process.
        sets.push(unsafe { Simd::neon_dot() });
        // The same kernels with the cache hint on: every value below must be the same, and a hint that
        // points past the end of a matrix must be harmless.
        // SAFETY: as above.
        sets.push(unsafe { Simd::neon_dot() }.ahead(512));
        // And with the single-column kernels off: the several-column kernels with one column.
        // SAFETY: as above.
        sets.push(unsafe { Simd::neon_dot() }.batch_only());
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the host has AVX2, and its OS enables the registers (the macro checks both).
        sets.push(unsafe { Simd::avx2() });
    }
    sets
}

/// A finite binary16: any bits, the exponent kept below 31. `class` picks ordinary, zero, −0 or subnormal.
fn scale_bits(r: &mut Rng, class: u64) -> u16 {
    match class % 16 {
        0 => 0x0000,
        1 => 0x8000,
        2 => (r.next() as u16) & 0x83ff, // subnormal, either sign
        _ => {
            let b = r.next() as u16;
            if (b >> 10) & 0x1f == 31 { b & !0x0400 } else { b }
        }
    }
}

/// A random matrix: every byte random, the binary16 scales finite and of every kind.
fn matrix(kind: Kq, r: &mut Rng, rows: usize, cols: usize) -> Vec<u8> {
    let mut m: Vec<u8> = (0..rows * kind.row_bytes(cols)).map(|_| r.next() as u8).collect();
    for b in m.chunks_exact_mut(kind.block_bytes()) {
        let class = r.next();
        match kind {
            Kq::Q4K => {
                b[..2].copy_from_slice(&scale_bits(r, class).to_le_bytes());
                b[2..4].copy_from_slice(&scale_bits(r, class >> 8).to_le_bytes());
            }
            Kq::Q6K => b[208..].copy_from_slice(&scale_bits(r, class).to_le_bytes()),
        }
    }
    m
}

fn quantise(x: &[i64]) -> (Vec<i8>, Vec<(i32, i32)>) {
    let (mut q, mut s) = (vec![0i8; x.len()], vec![(0, 0); x.len() / 32]);
    assert!(q8::quantize(x, &mut q, &mut s));
    (q, s)
}

#[test]
fn packing_is_lossless_and_every_value_is_the_reference() {
    let sets = kernels();
    println!("kernels: {:?}", sets.iter().map(|s| s.name()).collect::<Vec<_>>());
    let mut r = Rng(0x7061636b);
    let (mut values, mut rows_back) = (0usize, 0usize);
    for kind in [Kq::Q4K, Kq::Q6K] {
        for case in 0..cases(300) {
            let cols = KB * (1 + (r.next() % 8) as usize);
            let rows = 1 + (r.next() % 13) as usize;
            let m = matrix(kind, &mut r, rows, cols);
            let rb = kind.row_bytes(cols);
            let mut p = vec![0xA5u8; kqp::packed_bytes(kind, rows, cols)];
            assert!(kqp::pack(kind, &m, rows, cols, &mut p));
            assert!(kqp::packed_valid(kind, &p, rows, cols));
            assert_eq!(kqp::wexp_packed(kind, &p), kq::wexp(kind, &m), "{kind:?} case {case}: wexp");
            // Lossless: every row comes back as its exact GGUF bytes.
            let mut back = vec![0u8; rb];
            for i in 0..rows {
                assert!(kqp::unpack_row(kind, &p, rows, cols, i, &mut back));
                assert_eq!(back, &m[i * rb..(i + 1) * rb], "{kind:?} case {case}: row {i} does not unpack to its bytes");
                rows_back += 1;
            }
            assert!(!kqp::unpack_row(kind, &p, rows, cols, rows, &mut back));
            // The embedding lookup.
            let (mut a, mut b) = (vec![0i64; cols], vec![0i64; cols]);
            let i = (r.next() as usize) % rows;
            assert!(kq::dequant_row(kind, &m[i * rb..(i + 1) * rb], 16, &mut a) && kqp::dequant_row(kind, &p, rows, i, 16, &mut b));
            assert_eq!(a, b, "{kind:?} case {case}: lookup of row {i}");
            // Products: up to three activation vectors, each with its own grid.
            let wexp = kq::wexp(kind, &m);
            let n = 1 + case % 3;
            let quantised: Vec<_> = (0..n).map(|j| {
                let amag = [1e-2, 1.0, 40.0, 3000.0][(case / 4 + j) % 4];
                let mut x: Vec<i64> = (0..cols).map(|_| (r.normal() * amag * 65536.0).round() as i64).collect();
                if case % 3 == 0 {
                    x[(r.next() as usize) % cols] = (amag * 200.0 * 65536.0) as i64;
                }
                if case % 7 == 0 {
                    x[..32].fill(i64::from(i32::MAX));
                    x[32..64].fill(-i64::from(i32::MAX));
                }
                quantise(&x)
            }).collect();
            let acts: Vec<Act> = quantised.iter().map(|(q, s)| Act { q, scale: s }).collect();
            let want: Vec<Vec<i64>> = acts.iter().map(|a| (0..rows).map(|i| kq::row_scalar(kind, &m[i * rb..(i + 1) * rb], a, wexp).unwrap()).collect()).collect();
            let list: Vec<u32> = (0..rows as u32).filter(|i| (i + case as u32) % 3 != 1).collect();
            for &simd in &sets {
                let mut got = vec![vec![i64::MIN; rows]; n];
                assert!(kqp::matvec_multi(simd, kind, &p, rows, &acts, wexp, |j, i, v| {
                    assert_eq!(got[j][i], i64::MIN, "row {i} reported twice");
                    got[j][i] = v;
                }));
                assert_eq!(got, want, "{kind:?} case {case} {}: matvec_multi", simd.name());
                let mut one = vec![i64::MIN; rows];
                assert!(kqp::matvec(simd, kind, &p, rows, &acts[0], wexp, |i, v| one[i] = v));
                assert_eq!(one, want[0], "{kind:?} case {case} {}: matvec", simd.name());
                let mut some = vec![];
                assert!(kqp::matvec_rows(simd, kind, &p, rows, &acts[0], wexp, &list, |i, v| some.push((i as u32, v))));
                assert_eq!(some, list.iter().map(|&i| (i, want[0][i as usize])).collect::<Vec<_>>(), "{kind:?} case {case} {}: matvec_rows", simd.name());
                values += rows * n;
            }
        }
    }
    println!("{rows_back} rows unpack to their exact bytes; {values} packed row values equal to the GGUF reference, bit for bit");
}

/// A prefill pass: 2 to `MAX_BATCH` columns, each with its own grid, against one packed matrix. The batched
/// kernels decode a group once for all columns; every value is still `kq::row_scalar`'s for that column.
#[test]
fn a_full_batch_of_columns_is_the_reference_column_by_column() {
    let sets = kernels();
    let mut r = Rng(0x62617463);
    let mut values = 0usize;
    for kind in [Kq::Q4K, Kq::Q6K] {
        for case in 0..cases(60) {
            let cols = KB * (1 + (r.next() % 5) as usize);
            let rows = 1 + (r.next() % 11) as usize;
            let m = matrix(kind, &mut r, rows, cols);
            let rb = kind.row_bytes(cols);
            let mut p = vec![0u8; kqp::packed_bytes(kind, rows, cols)];
            assert!(kqp::pack(kind, &m, rows, cols, &mut p));
            let wexp = kq::wexp(kind, &m);
            let n = [q8::MAX_BATCH, 2, 5, q8::MAX_BATCH - 1][case % 4];
            let quantised: Vec<_> = (0..n).map(|j| {
                let amag = [1e-3, 1.0, 40.0, 3000.0, 2e5][(case + j) % 5];
                let mut x: Vec<i64> = (0..cols).map(|_| (r.normal() * amag * 65536.0).round() as i64).collect();
                if (case + j) % 5 == 0 {
                    x[..32].fill(i64::from(i32::MAX));
                    x[32..64].fill(-i64::from(i32::MAX));
                }
                quantise(&x)
            }).collect();
            let acts: Vec<Act> = quantised.iter().map(|(q, s)| Act { q, scale: s }).collect();
            let want: Vec<Vec<i64>> = acts.iter().map(|a| (0..rows).map(|i| kq::row_scalar(kind, &m[i * rb..(i + 1) * rb], a, wexp).unwrap()).collect()).collect();
            for &simd in &sets {
                let mut got = vec![vec![i64::MIN; rows]; n];
                assert!(kqp::matvec_multi(simd, kind, &p, rows, &acts, wexp, |j, i, v| {
                    assert_eq!(got[j][i], i64::MIN, "column {j} row {i} reported twice");
                    got[j][i] = v;
                }));
                assert_eq!(got, want, "{kind:?} case {case} {}: {n} columns", simd.name());
                values += n * rows;
                // Cut by rows (the two-core form): each part alone gives its rows of the whole.
                match kqp::split_rows(kind, &p, rows, cols) {
                    None => assert!(rows <= 4, "{rows} rows were not cut"),
                    Some((pa, ra, pb, rb2)) => {
                        assert!(ra % 4 == 0 && ra > 0 && ra + rb2 == rows && pa.len() + pb.len() == p.len());
                        let mut cut = vec![vec![i64::MIN; rows]; n];
                        assert!(kqp::matvec_multi(simd, kind, pa, ra, &acts, wexp, |j, i, v| cut[j][i] = v));
                        assert!(kqp::matvec_multi(simd, kind, pb, rb2, &acts, wexp, |j, i, v| cut[j][ra + i] = v));
                        assert_eq!(cut, want, "{kind:?} case {case} {}: cut at row {ra}", simd.name());
                        // Three parts (a lead and two helpers): cut after a third of the groups, then the rest in two.
                        let groups = rows.div_ceil(4);
                        if let Some((p1, r1, rest, rr)) = kqp::cut_rows(kind, &p, rows, cols, groups / 3) {
                            let mut three = vec![vec![i64::MIN; rows]; n];
                            assert!(kqp::matvec_multi(simd, kind, p1, r1, &acts, wexp, |j, i, v| three[j][i] = v));
                            match kqp::cut_rows(kind, rest, rr, cols, rr.div_ceil(4) / 2) {
                                Some((p2, r2, p3, r3)) => {
                                    assert!(kqp::matvec_multi(simd, kind, p2, r2, &acts, wexp, |j, i, v| three[j][r1 + i] = v));
                                    assert!(kqp::matvec_multi(simd, kind, p3, r3, &acts, wexp, |j, i, v| three[j][r1 + r2 + i] = v));
                                }
                                None => assert!(kqp::matvec_multi(simd, kind, rest, rr, &acts, wexp, |j, i, v| three[j][r1 + i] = v)),
                            }
                            assert_eq!(three, want, "{kind:?} case {case} {}: three parts", simd.name());
                        }
                        assert!(kqp::cut_rows(kind, &p, rows, cols, 0).is_none() && kqp::cut_rows(kind, &p, rows, cols, groups).is_none());
                    }
                }
            }
        }
    }
    println!("batched columns: {values} values equal the reference");
}

#[test]
fn extremes_saturate_as_the_reference_does() {
    let cols = 32 * 1024;
    for kind in [Kq::Q4K, Kq::Q6K] {
        let mut block = vec![0xFFu8; kind.block_bytes()];
        match kind {
            Kq::Q4K => block[..4].copy_from_slice(&[0xFF, 0x7B, 0xFF, 0xFB]),
            Kq::Q6K => {
                block[192..208].fill(0x7F);
                block[208..].copy_from_slice(&[0xFF, 0x7B]);
            }
        }
        let rows = 3;
        let m = block.repeat(rows * cols / KB);
        let mut p = vec![0u8; kqp::packed_bytes(kind, rows, cols)];
        assert!(kqp::pack(kind, &m, rows, cols, &mut p));
        for v in [i64::MAX >> 2, -(i64::MAX >> 2), 1 << 20, -(1 << 20)] {
            let (xq, xs) = quantise(&vec![v; cols]);
            let act = Act { q: &xq, scale: &xs };
            let want = kq::row_scalar(kind, &m[..kind.row_bytes(cols)], &act, 5).unwrap();
            for simd in kernels() {
                let mut got = vec![];
                assert!(kqp::matvec(simd, kind, &p, rows, &act, 5, |_, v| got.push(v)));
                assert_eq!(got, vec![want; rows], "{kind:?} {} activations {v}", simd.name());
            }
        }
    }
}

#[test]
fn admission_refuses_what_pack_cannot_have_written() {
    let mut r = Rng(31);
    for kind in [Kq::Q4K, Kq::Q6K] {
        let (rows, cols) = (5, 512);
        let m = matrix(kind, &mut r, rows, cols);
        let mut p = vec![0u8; kqp::packed_bytes(kind, rows, cols)];
        assert!(kqp::pack(kind, &m, rows, cols, &mut p));
        assert!(kqp::packed_valid(kind, &p, rows, cols));
        // Lengths and shapes.
        assert!(!kqp::packed_valid(kind, &p[1..], rows, cols));
        assert!(!kqp::packed_valid(kind, &p, rows + 4, cols));
        assert!(!kqp::packed_valid(kind, &p, rows, cols + KB));
        assert!(!kqp::pack(kind, &m, rows, cols, &mut p[1..]));
        assert!(!kqp::pack(kind, &m[1..], rows, cols, &mut p));
        assert!(!kqp::pack(kind, &m, rows, 32, &mut p));
        // An infinite scale does not pack.
        let mut inf = m.clone();
        let at = if kind == Kq::Q4K { 2 } else { 208 };
        inf[at..at + 2].copy_from_slice(&0x7c00u16.to_le_bytes());
        assert!(!kqp::pack(kind, &inf, rows, cols, &mut p.clone()));
        // A scale mantissa or exponent outside what a binary16 gives.
        for (off, val) in [(0usize, 2048i16), (0, -2048), (8, 6), (8, -26)] {
            let mut bad = p.clone();
            bad[off..off + 2].copy_from_slice(&val.to_le_bytes());
            assert!(!kqp::packed_valid(kind, &bad, rows, cols), "{kind:?}: header field at {off} = {val}");
        }
        if kind == Kq::Q4K {
            // A 6-bit scale or minimum above 63.
            for off in [32usize, 32 + 8, 32 + 144 + 5, 32 + 3 * 144 + 15] {
                let mut bad = p.clone();
                bad[off] = 64;
                assert!(!kqp::packed_valid(kind, &bad, rows, cols), "Q4_K: 6-bit field at {off}");
            }
        }
        // Calls with lengths that do not fit call nothing.
        let (xq, xs) = quantise(&vec![1 << 16; cols]);
        let act = Act { q: &xq, scale: &xs };
        for simd in kernels() {
            assert!(!kqp::matvec(simd, kind, &p[16..], rows, &act, 0, |_, _| panic!("called")));
            assert!(!kqp::matvec(simd, kind, &p, rows + 4, &act, 0, |_, _| panic!("called")));
            assert!(!kqp::matvec_multi(simd, kind, &p, rows, &[], 0, |_, _, _| panic!("called")));
            assert!(!kqp::matvec_rows(simd, kind, &p, rows, &act, 0, &[3, 3], |_, _| panic!("called")));
            assert!(!kqp::matvec_rows(simd, kind, &p, rows, &act, 0, &[5], |_, _| panic!("called")));
        }
        let mut o = [0i64; 4];
        assert!(!kqp::group_reference(kind, &p[..kqp::group_bytes(kind)], &act, 0, &mut o));
        assert!(kqp::group_reference(kind, &p[..2 * kqp::group_bytes(kind)], &act, 0, &mut o));
    }
}
