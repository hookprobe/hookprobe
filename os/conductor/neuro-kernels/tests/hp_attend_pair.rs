// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `hp::attend_pair_with`: two query heads over the same cached keys and values, each key and value read
//! once. Each output must be `hp::attend`'s (the scalar reference) for its own query, bit for bit, under
//! both kernel sets: the paired form only changes the order in which the same integer products are added.
use neuro_kernels::{hp, Simd};

fn kernels() -> Vec<Simd> {
    #[allow(unused_mut)]
    let mut sets = vec![Simd::SCALAR];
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

fn single(q: &[i64], k: &[i16], ks: &[u8], v: &[i16], vs: &[u8], t: usize, scale: u32) -> Vec<i64> {
    let d = q.len();
    let (mut qq, mut w, mut out) = (vec![0i32; d], vec![0i64; t], vec![0i64; d]);
    assert!(hp::attend(q, k, ks, v, vs, t, scale, &mut qq, &mut w, &mut out));
    out
}

#[allow(clippy::too_many_arguments)]
fn pair(simd: Simd, qa: &[i64], qb: &[i64], k: &[i16], ks: &[u8], v: &[i16], vs: &[u8], t: usize, scale: u32) -> (Vec<i64>, Vec<i64>) {
    let d = qa.len();
    let (mut qqa, mut qqb) = (vec![0i32; d], vec![0i32; d]);
    // Scratch longer than `t`, as the engine's is.
    let (mut wa, mut wb) = (vec![7i64; t + 3], vec![-7i64; t + 3]);
    let (mut oa, mut ob) = (vec![1i64; d], vec![2i64; d]);
    assert!(hp::attend_pair_with(simd, [qa, qb], k, ks, v, vs, t, scale, [&mut qqa, &mut qqb], [&mut wa, &mut wb], [&mut oa, &mut ob]));
    (oa, ob)
}

#[test]
fn each_head_of_a_pair_gets_the_single_heads_bits() {
    let mut s = 0x2468_ace0_1357_9bdfu64;
    let mut rnd = || {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        s >> 16
    };
    let scale = (1.0f32 / (128.0f32).sqrt()).to_bits();
    let mut cases = 0;
    // Head lengths that are and are not a multiple of four; one position and many.
    for (d, t) in [(128usize, 1usize), (128, 7), (128, 300), (128, 1200), (32, 64), (64, 129), (100, 33), (101, 5), (3, 9), (256, 20)] {
        // The two queries differ in size, so their quantisation shifts and their sets of zero weights differ:
        // a large query has a sharp distribution (most weights 0), a tiny one a flat one (none 0).
        for (abits, bbits) in [(3u32, 45u32), (14, 16), (31, 31), (45, 3), (20, 24), (40, 40)] {
            let mut q = |bits: u32| -> Vec<i64> { (0..d).map(|_| (rnd() as i64 % (1i64 << bits)) - (1i64 << (bits - 1))).collect() };
            let (qa, qb) = (q(abits), q(bbits));
            let k: Vec<i16> = (0..t * d).map(|_| rnd() as i16).collect();
            let v: Vec<i16> = (0..t * d).map(|_| rnd() as i16).collect();
            let ks: Vec<u8> = (0..t).map(|_| (rnd() % 6) as u8).collect();
            let vs: Vec<u8> = (0..t).map(|_| (rnd() % 6) as u8).collect();
            let want = (single(&qa, &k, &ks, &v, &vs, t, scale), single(&qb, &k, &ks, &v, &vs, t, scale));
            for simd in kernels() {
                assert_eq!(pair(simd, &qa, &qb, &k, &ks, &v, &vs, t, scale), want, "d {d} t {t} query bits {abits}/{bbits} {}", simd.name());
                // The same query twice gives the same output twice.
                let twice = pair(simd, &qa, &qa, &k, &ks, &v, &vs, t, scale);
                assert_eq!((&twice.0, &twice.1), (&want.0, &want.0));
                cases += 1;
            }
        }
    }
    // Extremes: every key at a bound and both queries at their clamp, in the four sign combinations.
    let (d, t) = (128usize, 5usize);
    for (qv, kv) in [(i64::MAX / 4, i16::MIN), (i64::MIN / 4, i16::MIN), (i64::MAX / 4, i16::MAX), (-32_767, i16::MIN)] {
        let (qa, qb, k) = (vec![qv; d], vec![-qv; d], vec![kv; t * d]);
        let v: Vec<i16> = (0..t * d).map(|i| (i as i16).wrapping_mul(257)).collect();
        let (ks, vs) = (vec![0u8; t], vec![5u8; t]);
        let want = (single(&qa, &k, &ks, &v, &vs, t, scale), single(&qb, &k, &ks, &v, &vs, t, scale));
        for simd in kernels() {
            assert_eq!(pair(simd, &qa, &qb, &k, &ks, &v, &vs, t, scale), want, "query {qv} key {kv}");
            cases += 1;
        }
    }
    println!("attention in pairs: {cases} cases, both heads bit for bit the single head's");
}

#[test]
fn lengths_that_do_not_fit_are_refused() {
    let scale = (1.0f32 / (8.0f32).sqrt()).to_bits();
    let (d, t) = (8usize, 4usize);
    let (q, k, v, ks, vs) = (vec![5i64; d], vec![1i16; t * d], vec![1i16; t * d], vec![0u8; t], vec![0u8; t]);
    for simd in kernels() {
        let run = |qb: &[i64], k: &[i16], t: usize, wlen: usize, olen: usize| {
            let (mut qqa, mut qqb) = (vec![0i32; d], vec![0i32; d]);
            let (mut wa, mut wb) = (vec![0i64; 8], vec![0i64; wlen]);
            let (mut oa, mut ob) = (vec![0i64; d], vec![0i64; olen]);
            hp::attend_pair_with(simd, [&q, qb], k, &ks, &v, &vs, t, scale, [&mut qqa, &mut qqb], [&mut wa, &mut wb], [&mut oa, &mut ob])
        };
        assert!(run(&q, &k, t, 8, d));
        assert!(!run(&q[..d - 1], &k, t, 8, d), "a second query of another length");
        assert!(!run(&q, &k[..t * d - 1], t, 8, d), "too few keys");
        assert!(!run(&q, &k, 0, 8, d), "no position");
        assert!(!run(&q, &k, t, t - 1, d), "scratch shorter than the positions");
        assert!(!run(&q, &k, t, 8, d - 1), "an output of another length");
    }
}
