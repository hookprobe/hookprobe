// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The experiment `attn15` (attention scores from a query at 15 bits; in no build, see the README): the NEON
//! form of its dot product is the scalar one in another order, so `hp::attend_with` gives the same bits under
//! both kernel sets. Runs only with `--features attn15`; the feature changes the numbers of `hp::attend`, so
//! this file does not compare against the exact scores (the engine's reference answers do, in the README).
#![cfg(feature = "attn15")]
use neuro_kernels::{hp, Simd};

#[test]
fn the_neon_scores_are_the_scalar_scores() {
    let mut s = 0x1357_9bdf_0246_8aceu64;
    let mut rnd = || {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        s >> 16
    };
    // SAFETY: the test runs on a host; on AArch64 hosts NEON is always present, elsewhere `is_neon` paths are
    // not compiled and the two calls are the same code.
    let neon = unsafe { Simd::neon_dot() };
    let scale = (1.0f32 / (128.0f32).sqrt()).to_bits();
    for (d, t) in [(128usize, 1usize), (128, 7), (128, 300), (32, 64), (64, 129), (100, 33), (256, 20)] {
        // Queries from tiny to huge: the quantisation shift changes, and the clamp at the top is reached.
        for qbits in [3u32, 14, 15, 16, 20, 31, 45] {
            let q: Vec<i64> = (0..d).map(|_| (rnd() as i64 % (1i64 << qbits)) - (1i64 << (qbits - 1))).collect();
            let k: Vec<i16> = (0..t * d).map(|_| rnd() as i16).collect();
            let v: Vec<i16> = (0..t * d).map(|_| rnd() as i16).collect();
            let ks: Vec<u8> = (0..t).map(|_| (rnd() % 6) as u8).collect();
            let vs: Vec<u8> = (0..t).map(|_| (rnd() % 6) as u8).collect();
            let run = |simd: Simd| {
                let (mut qq, mut w, mut out) = (vec![0i32; d], vec![0i64; t], vec![0i64; d]);
                assert!(hp::attend_with(simd, &q, &k, &ks, &v, &vs, t, scale, &mut qq, &mut w, &mut out));
                out
            };
            assert_eq!(run(Simd::SCALAR), run(neon), "d {d} t {t} query bits {qbits}");
        }
    }
}

/// With every key the extreme value and the query at its clamp, each product is `(2^15 - 1) · -2^15`: the pair
/// sum the NEON form makes in 32 bits is at its bound and must not wrap.
#[test]
fn the_pair_sum_does_not_wrap_at_the_extremes() {
    let neon = unsafe { Simd::neon_dot() };
    let (d, t) = (128usize, 5usize);
    let scale = (1.0f32 / (128.0f32).sqrt()).to_bits();
    for (qv, kv) in [(i64::MAX / 4, i16::MIN), (i64::MIN / 4, i16::MIN), (i64::MAX / 4, i16::MAX), (32_767, i16::MIN), (-32_767, i16::MIN)] {
        let (q, k) = (vec![qv; d], vec![kv; t * d]);
        let v: Vec<i16> = (0..t * d).map(|i| (i as i16).wrapping_mul(257)).collect();
        let (ks, vs) = (vec![0u8; t], vec![0u8; t]);
        let run = |simd: Simd| {
            let (mut qq, mut w, mut out) = (vec![0i32; d], vec![0i64; t], vec![0i64; d]);
            assert!(hp::attend_with(simd, &q, &k, &ks, &v, &vs, t, scale, &mut qq, &mut w, &mut out));
            out
        };
        assert_eq!(run(Simd::SCALAR), run(neon), "query {qv} key {kv}");
    }
}
