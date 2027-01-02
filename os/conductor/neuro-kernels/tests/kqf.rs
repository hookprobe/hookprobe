// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `neuro_kernels::kqf`: the cheaper product for packed `Q4_K` and `Q6_K` matrices (a scale mantissa per 256
//! inputs, a power-of-two step per 32, one rounding per 256 columns).
//! - The input quantiser: values, sums, scale, zero blocks, refusals.
//! - NEON equals the scalar definition bit for bit: whole matrices, batches, listed rows, padding rows.
//! - The definition is anchored to the exact product: on the same quantised input the two differ by no more
//!   than their rounding steps allow, so a wrong field or nibble cannot hide.
//! - Extremes do not overflow or panic.
#![allow(clippy::manual_is_multiple_of, clippy::chunks_exact_to_as_chunks)]
use neuro_kernels::kq::{self, Kq, KB};
use neuro_kernels::kqf;
use neuro_kernels::kqp;
use neuro_kernels::q8::Act;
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
    let (mut q, mut s) = (vec![0i8; x.len()], vec![(7, 7); x.len() / 32]);
    assert!(kqf::quantize(x, &mut q, &mut s));
    (q, s)
}

/// The same quantised input as the exact product reads it: the block's scale in each of its eight entries.
fn for_exact(side: &[(i32, i32)]) -> Vec<(i32, i32)> {
    side.chunks_exact(8).flat_map(|b| core::array::from_fn::<_, 8, _>(|i| (b[0].1, b[1].1 - ((b[2].1 >> (4 * i)) & 15)))).collect()
}

fn inputs(r: &mut Rng, cols: usize, case: usize, j: usize) -> Vec<i64> {
    let amag = [1e-2, 1.0, 40.0, 3000.0][(case / 4 + j) % 4];
    let mut x: Vec<i64> = (0..cols).map(|_| (r.normal() * amag * 65536.0).round() as i64).collect();
    if case % 3 == 0 {
        x[(r.next() as usize) % cols] = (amag * 200.0 * 65536.0) as i64;
    }
    if case % 2 == 0 {
        for (i, sub) in x.chunks_exact_mut(32).enumerate() {
            let cut = ((r.next() >> 3) as usize + i) % 9;
            sub.iter_mut().for_each(|v| *v >>= cut);
        }
    }
    if case % 5 == 0 {
        x[..KB].fill(0);
    }
    if case % 7 == 0 {
        x[cols - 32..].fill(i64::from(i32::MAX));
    }
    x
}

#[test]
fn the_quantiser_gives_one_scale_and_eight_sums_per_256() {
    let mut r = Rng(0x71756b);
    let (mut blocks, mut steps_seen) = (0usize, [0usize; 6]);
    for case in 0..cases(400) {
        let cols = KB * (1 + (r.next() % 4) as usize);
        let mut x = inputs(&mut r, cols, case, 0);
        // Sub-blocks of very different sizes, so every step occurs.
        for (i, sub) in x.chunks_exact_mut(32).enumerate() {
            let cut = ((r.next() >> 3) as usize + i) % 9;
            sub.iter_mut().for_each(|v| *v >>= cut);
        }
        if case % 11 == 0 {
            x[3] = i64::MIN;
        }
        if case % 13 == 0 {
            x[5] = i64::MAX;
        }
        let (q, s) = quantise(&x);
        for ((xb, qb), sb) in x.chunks_exact(KB).zip(q.chunks_exact(KB)).zip(s.chunks_exact(8)) {
            let amax = xb.iter().map(|v| v.unsigned_abs()).max().unwrap();
            let (cm, e) = (sb[0].1, sb[1].1);
            assert!(sb[3..].iter().all(|v| v.1 == 0), "case {case}: the unused fields are zero");
            let step = |i: usize| (sb[2].1 >> (4 * i)) & 15;
            for (i, sub) in qb.chunks_exact(32).enumerate() {
                assert_eq!(sb[i].0, sub.iter().map(|&v| i32::from(v)).sum::<i32>(), "case {case}: sum of sub-block {i}");
            }
            if amax == 0 {
                assert!(qb.iter().all(|&v| v == 0) && (cm, e, sb[2].1) == (0, 0, 0));
                continue;
            }
            assert!((1 << 14..1 << 16).contains(&cm), "case {case}: mantissa {cm}");
            for (i, (xs, qs)) in xb.chunks_exact(32).zip(qb.chunks_exact(32)).enumerate() {
                // The step is the largest (up to 5) that keeps the sub-block's largest value within the block's.
                let (sub, j) = (xs.iter().map(|v| v.unsigned_abs()).max().unwrap(), step(i));
                assert!((0..=kqf::JMAX).contains(&j), "case {case}: step {j}");
                if sub == 0 {
                    assert_eq!(j, kqf::JMAX);
                } else {
                    assert!(u128::from(sub) << j <= u128::from(amax), "case {case}: step {j} overflows");
                    assert!(j == kqf::JMAX || u128::from(sub) << (j + 1) > u128::from(amax), "case {case}: step {j} is not the largest");
                    steps_seen[j as usize] += 1;
                }
                for (&v, &b) in xs.iter().zip(qs) {
                    // round(v · 2^j · 127 / amax), half away from zero
                    let (num, a) = ((i128::from(v) << j) * 127, i128::from(amax));
                    let want = if num >= 0 { (num + a / 2) / a } else { -((-num + a / 2) / a) };
                    assert_eq!(i128::from(b), want, "case {case}: value");
                }
            }
            // cm · 2^e is amax / 127 to within 2^-14.
            let scale = f64::from(cm) * 2f64.powi(e);
            let exact = amax as f64 / 127.0;
            assert!((scale - exact).abs() <= exact / 16384.0, "case {case}: scale {scale} against {exact}");
            blocks += 1;
        }
    }
    let (mut q, mut s) = (vec![0i8; 256], vec![(0, 0); 8]);
    assert!(!kqf::quantize(&[0; 224], &mut q[..224], &mut s[..7]), "224 inputs are not whole super-blocks");
    assert!(!kqf::quantize(&[0; 256], &mut q, &mut s[..7]) && !kqf::quantize(&[0; 256], &mut q[..255], &mut s) && !kqf::quantize(&[], &mut [], &mut []));
    assert!(steps_seen.iter().all(|&n| n > 0), "not every step occurred: {steps_seen:?}");
    println!("{blocks} super-blocks quantised: values, sums, scales and steps as defined (sub-blocks per step 0..=5: {steps_seen:?})");
}

#[test]
fn neon_is_the_scalar_definition_and_the_definition_is_anchored_to_the_exact_product() {
    let sets = kernels();
    println!("kernels: {:?}", sets.iter().map(|s| s.name()).collect::<Vec<_>>());
    let mut r = Rng(0x6b7166);
    let (mut values, mut anchored, mut worst) = (0usize, 0usize, 0f64);
    for kind in [Kq::Q4K, Kq::Q6K] {
        for case in 0..cases(300) {
            let cols = KB * (1 + (r.next() % 8) as usize);
            let rows = 1 + (r.next() % 13) as usize;
            let m = matrix(kind, &mut r, rows, cols);
            let mut p = vec![0xA5u8; kqp::packed_bytes(kind, rows, cols)];
            assert!(kqp::pack(kind, &m, rows, cols, &mut p));
            let wexp = kq::wexp(kind, &m);
            let n = if case % 4 == 0 { 16 } else { 1 + case % 3 };
            let quantised: Vec<_> = (0..n).map(|j| quantise(&inputs(&mut r, cols, case, j))).collect();
            let acts: Vec<Act> = quantised.iter().map(|(q, s)| Act { q, scale: s }).collect();
            // The definition: the scalar form, group by group.
            let gb = cols / KB * kqp::group_bytes(kind);
            let want: Vec<Vec<i64>> = acts.iter().map(|a| {
                let mut all = vec![];
                for grp in p.chunks_exact(gb) {
                    let mut o = [0i64; 4];
                    assert!(kqf::group_reference(kind, grp, a, wexp, &mut o));
                    all.extend(o);
                }
                all.truncate(rows);
                all
            }).collect();
            // Anchor: the exact product on the same quantised values. Both sum the same exact terms; they
            // differ only in where they round (per 32 columns against per 256).
            for (a, w) in acts.iter().zip(&want) {
                let scale = for_exact(a.scale);
                let ex = Act { q: a.q, scale: &scale };
                let k = kq::grid(kind, &ex, wexp);
                assert_eq!(k, kqf::grid(kind, a, wexp), "{kind:?} case {case}: the two products share one grid");
                let terms = (cols / KB * 18) as f64;
                let bound = (terms / 2.0 * 2f64.powi(-k)).ceil() + 2.0;
                let mut i = 0;
                assert!(kqp::matvec(Simd::SCALAR, kind, &p, rows, &ex, wexp, |row, v| {
                    let d = (i128::from(v) - i128::from(w[row])).abs() as f64;
                    assert!(d <= bound, "{kind:?} case {case} row {row}: {v} against {}, apart by {d}, bound {bound}", w[row]);
                    worst = worst.max(d / bound);
                    i += 1;
                }));
                anchored += i;
            }
            let list: Vec<u32> = (0..rows as u32).filter(|i| (i + case as u32) % 3 != 1).collect();
            for &simd in &sets {
                let mut got = vec![vec![i64::MIN; rows]; n];
                assert!(kqf::matvec_multi(simd, kind, &p, rows, &acts, wexp, |j, i, v| {
                    assert_eq!(got[j][i], i64::MIN, "row {i} reported twice");
                    got[j][i] = v;
                }));
                assert_eq!(got, want, "{kind:?} case {case} {}: matvec_multi", simd.name());
                let mut one = vec![i64::MIN; rows];
                assert!(kqf::matvec(simd, kind, &p, rows, &acts[0], wexp, |i, v| one[i] = v));
                assert_eq!(one, want[0], "{kind:?} case {case} {}: matvec", simd.name());
                let mut some = vec![];
                assert!(kqf::matvec_rows(simd, kind, &p, rows, &acts[0], wexp, &list, |i, v| some.push((i as u32, v))));
                assert_eq!(some, list.iter().map(|&i| (i, want[0][i as usize])).collect::<Vec<_>>(), "{kind:?} case {case} {}: matvec_rows", simd.name());
                values += rows * n;
            }
        }
    }
    println!("{values} row values equal to the scalar definition, bit for bit; {anchored} within the rounding bound of the exact product (closest to the bound: {:.2} of it)", worst);
}

#[test]
fn lengths_that_do_not_fit_are_refused_and_extremes_do_not_overflow() {
    let mut r = Rng(0x65787472);
    for kind in [Kq::Q4K, Kq::Q6K] {
        let (rows, cols) = (5usize, 512usize);
        // Every weight and scale byte at its largest, every input at its largest, both signs.
        for fill in [0xffu8, 0x7f, 0x00] {
            let mut m = vec![fill; rows * kind.row_bytes(cols)];
            for b in m.chunks_exact_mut(kind.block_bytes()) {
                match kind {
                    Kq::Q4K => b[..4].copy_from_slice(&[0xff, 0x7b, 0xff, 0xfb]),
                    Kq::Q6K => b[208..].copy_from_slice(&[0xff, 0x7b]),
                }
            }
            let mut p = vec![0u8; kqp::packed_bytes(kind, rows, cols)];
            assert!(kqp::pack(kind, &m, rows, cols, &mut p));
            let wexp = kq::wexp(kind, &m);
            for x in [vec![i64::MAX; cols], vec![i64::MIN; cols], (0..cols).map(|i| if i % 2 == 0 { i64::MAX } else { i64::MIN }).collect()] {
                let (q, s) = quantise(&x);
                let a = Act { q: &q, scale: &s };
                let mut want = vec![];
                assert!(kqf::matvec(Simd::SCALAR, kind, &p, rows, &a, wexp, |_, v| want.push(v)));
                for &simd in &kernels() {
                    let mut got = vec![];
                    assert!(kqf::matvec(simd, kind, &p, rows, &a, wexp, |_, v| got.push(v)));
                    assert_eq!(got, want, "{kind:?} fill {fill:#x} {}", simd.name());
                }
            }
        }
        let m = matrix(kind, &mut r, rows, cols);
        let mut p = vec![0u8; kqp::packed_bytes(kind, rows, cols)];
        assert!(kqp::pack(kind, &m, rows, cols, &mut p));
        let (q, s) = quantise(&vec![1i64 << 16; cols]);
        let a = Act { q: &q, scale: &s };
        assert!(!kqf::matvec(Simd::SCALAR, kind, &p[..p.len() - 16], rows, &a, 0, |_, _| panic!("called")));
        assert!(!kqf::matvec(Simd::SCALAR, kind, &p, rows + 4, &a, 0, |_, _| panic!("called")));
        assert!(!kqf::matvec(Simd::SCALAR, kind, &p, rows, &Act { q: &q[..256], scale: &s[..8] }, 0, |_, _| panic!("called")));
        assert!(!kqf::matvec(Simd::SCALAR, kind, &p, rows, &Act { q: &q, scale: &s[..15] }, 0, |_, _| panic!("called")));
        assert!(!kqf::matvec_rows(Simd::SCALAR, kind, &p, rows, &a, 0, &[2, 1], |_, _| panic!("called")));
        assert!(!kqf::matvec_rows(Simd::SCALAR, kind, &p, rows, &a, 0, &[5], |_, _| panic!("called")));
        let acts = vec![a; 17];
        assert!(!kqf::matvec_multi(Simd::SCALAR, kind, &p, rows, &acts, 0, |_, _, _| panic!("called")));
    }
}

/// What the packer and the quantiser never write today, and the kernels still read as the definition does: scale
/// bytes up to 255, and steps up to 15 (from `JMAX` on they all mean the same).
#[test]
fn every_scale_byte_and_every_step_gives_the_definitions_value() {
    let sets = kernels();
    let mut r = Rng(0x73746570);
    for kind in [Kq::Q4K, Kq::Q6K] {
        for case in 0..cases(100) {
            let (rows, cols) = (4usize, KB * (1 + case % 3));
            let m = matrix(kind, &mut r, rows, cols);
            let mut p = vec![0u8; kqp::packed_bytes(kind, rows, cols)];
            assert!(kqp::pack(kind, &m, rows, cols, &mut p));
            for rec in p.chunks_exact_mut(kqp::group_bytes(kind)) {
                // The sixteen side bytes of each pair, or the 32 of each half.
                let (first, every, n) = match kind {
                    Kq::Q4K => (32, 144, 16),
                    Kq::Q6K => (16, 416, 32),
                };
                rec[first..].chunks_mut(every).for_each(|c| c[..n].iter_mut().for_each(|b| *b = r.next() as u8));
            }
            let wexp = kq::wexp(kind, &m) + 2;
            let quantised: Vec<_> = (0..3).map(|j| {
                let (q, mut s) = quantise(&inputs(&mut r, cols, case, j));
                s.chunks_exact_mut(8).for_each(|b| b[2].1 = r.next() as i32);
                (q, s)
            }).collect();
            let acts: Vec<Act> = quantised.iter().map(|(q, s)| Act { q, scale: s }).collect();
            let want: Vec<[i64; 4]> = acts.iter().map(|a| {
                let mut o = [0i64; 4];
                assert!(kqf::group_reference(kind, &p, a, wexp, &mut o));
                o
            }).collect();
            for &simd in &sets {
                let mut got = vec![[i64::MIN; 4]; 3];
                assert!(kqf::matvec_multi(simd, kind, &p, rows, &acts, wexp, |j, i, v| got[j][i] = v));
                assert_eq!(got, want, "{kind:?} case {case} {}: several", simd.name());
                let mut one = [i64::MIN; 4];
                assert!(kqf::matvec(simd, kind, &p, rows, &acts[0], wexp, |i, v| one[i] = v));
                assert_eq!(one, want[0], "{kind:?} case {case} {}: one", simd.name());
            }
        }
    }
}
