// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The NEON kernels of [`kqf`](super) for cores without the dot-product instructions (Cortex-A72, A53).
//!
//! **Why not the other set's loop with its dot products replaced.** That was the first form. On a Cortex-A72 it reached 2.4
//! products a cycle of the 8 that the one multiply unit can give: each pair of sub-blocks took 115 instructions, and the core
//! cannot see past about one such round. Here the sums stay in 16 bits until they meet their scale, and that one
//! widening multiply takes the scale and the step together, so a round has neither 32-bit products (two slots each) nor shifts.
//!
//! **What fits 16 bits.** `Q4_K`: 16 products of at most 15 · 128 are 30,720. `Q6_K`: 8 products of at most 32 · 127 are 32,512.
//! A scale (a byte) times 2^[`JMAX`] is at most 8,160, and a sub-block's sum at most 32 · 127. The last two need what
//! [`quantize`](super::quantize) promises: no byte is −128, and the sums are those of the bytes. For a side array or bytes from
//! elsewhere the result is defined, touches no other memory, and may differ from the scalar form's.

use super::{eb, finish, Act, G4, G6, JMAX, KB, MAX_BATCH, SUBS};
use core::arch::aarch64::*;

/// [`min_q4`] reads the sums through a pointer: each in the first four bytes of its side entry.
const _: () = assert!(core::mem::offset_of!((i32, i32), 0) == 0 && size_of::<(i32, i32)>() == 8);

/// A scale for every step it can meet: `JMAX + 1` of them.
const STEPS: usize = JMAX as usize + 1;
/// Per row two equal neighbours: where [`rows`] leaves a row's two partial sums.
type Scales = int16x8_t;

/// How far the sums of a sub-block with the step in `steps`' low four bits are shifted left.
#[inline(always)]
fn up(steps: i32) -> usize {
    (JMAX - (steps & 15)).max(0) as usize
}

/// Four bytes at `p`, one per row, as [`Scales`].
#[inline(always)]
unsafe fn scales<const SIGNED: bool>(p: *const u8) -> Scales {
    let b = vreinterpret_u8_u32(vdup_n_u32(p.cast::<u32>().read_unaligned()));
    let b = vzip1_u8(b, b);
    if SIGNED {
        vmovl_s8(vreinterpret_s8_u8(b))
    } else {
        vreinterpretq_s16_u16(vmovl_u8(b))
    }
}

/// [`scales`] times 2^0 to 2^JMAX.
#[inline(always)]
unsafe fn every_step(s: Scales) -> [Scales; STEPS] {
    [s, vshlq_n_s16::<1>(s), vshlq_n_s16::<2>(s), vshlq_n_s16::<3>(s), vshlq_n_s16::<4>(s), vshlq_n_s16::<5>(s)]
}

/// Products of four rows in 16 bits, added up to two neighbours per row.
#[inline(always)]
unsafe fn rows(t: [int16x8_t; 4]) -> int16x8_t {
    vpaddq_s16(vpaddq_s16(t[0], t[1]), vpaddq_s16(t[2], t[3]))
}

/// `a · x`, sixteen products in eight lanes.
#[inline(always)]
unsafe fn mul(a: int8x16_t, x: int8x16_t) -> int16x8_t {
    vmlal_high_s8(vmull_s8(vget_low_s8(a), vget_low_s8(x)), a, x)
}

/// `t` plus `a · x`.
#[inline(always)]
unsafe fn mla(t: int16x8_t, a: int8x16_t, x: int8x16_t) -> int16x8_t {
    vmlal_high_s8(vmlal_s8(t, vget_low_s8(a), vget_low_s8(x)), a, x)
}

/// Rows 0 and 1, rows 2 and 3, two lanes each.
type Sums = (int32x4_t, int32x4_t);

#[inline(always)]
unsafe fn scaled(s: Sums, d: int16x8_t, by: Scales) -> Sums {
    (vmlal_s16(s.0, vget_low_s16(d), vget_low_s16(by)), vmlal_high_s16(s.1, d, by))
}

/// Two 64-bit accumulators (rows 0-1 and 2-3) plus `sign · round(a · b · 2^sh)` per row; `|a · b| < 2^62`.
#[inline(always)]
unsafe fn add_terms(acc: &mut (int64x2_t, int64x2_t), a: int32x4_t, b: int32x4_t, sh: int32x4_t, sub: bool) {
    let t01 = vrshlq_s64(vmull_s32(vget_low_s32(a), vget_low_s32(b)), vmovl_s32(vget_low_s32(sh)));
    let t23 = vrshlq_s64(vmull_high_s32(a, b), vmovl_high_s32(sh));
    *acc = if sub { (vsubq_s64(acc.0, t01), vsubq_s64(acc.1, t23)) } else { (vaddq_s64(acc.0, t01), vaddq_s64(acc.1, t23)) };
}

#[inline(always)]
unsafe fn store(acc: (int64x2_t, int64x2_t), k: i32, out: &mut [i64; 4]) {
    let a = [vgetq_lane_s64::<0>(acc.0), vgetq_lane_s64::<1>(acc.0), vgetq_lane_s64::<0>(acc.1), vgetq_lane_s64::<1>(acc.1)];
    *out = a.map(|v| finish(v, k));
}

/// A record's mantissa or exponent per row.
#[inline(always)]
unsafe fn head(p: *const u8) -> int32x4_t {
    vmovl_s16(vld1_s16(p.cast()))
}

/// Two sub-blocks of 32 columns of `Q4_K`: `w[row]` are the row's 32 bytes, a sub-block in each half of every byte.
#[inline(always)]
unsafe fn pair_q4(w: impl Fn(usize, usize) -> int8x16_t, xp: *const i8, by: [Scales; 2], s: Sums) -> Sums {
    let (x0, x1) = (vld1q_s8(xp), vld1q_s8(xp.add(16)));
    let lo = rows([mla(mul(w(0, 0), x0), w(0, 1), x1), mla(mul(w(1, 0), x0), w(1, 1), x1), mla(mul(w(2, 0), x0), w(2, 1), x1), mla(mul(w(3, 0), x0), w(3, 1), x1)]);
    let (x2, x3) = (vld1q_s8(xp.add(32)), vld1q_s8(xp.add(48)));
    let hi = rows([mla(mul(w(0, 2), x2), w(0, 3), x3), mla(mul(w(1, 2), x2), w(1, 3), x3), mla(mul(w(2, 2), x2), w(2, 3), x3), mla(mul(w(3, 2), x2), w(3, 3), x3)]);
    scaled(scaled(s, lo, by[0]), hi, by[1])
}

/// The minimum's part of the same two sub-blocks: `sums` are their two side entries, whose low 16 bits are the sums.
#[inline(always)]
unsafe fn min_q4(m: int32x4_t, sums: *const (i32, i32), by: [int16x4_t; 2]) -> int32x4_t {
    let s = vld1q_s16(sums.cast());
    vmlal_laneq_s16::<4>(vmlal_laneq_s16::<0>(m, by[0], s), by[1], s)
}

/// One `Q4_K` group against one column: what [`group_q4k`] gives for `xs = [x]`.
///
/// # Safety
/// As [`group_q4k`] for the one column `x` with its grid `k`.
#[target_feature(enable = "neon")]
pub unsafe fn group_q4k_lone(g: *const u8, x: &Act, k: i32, ahead: usize, out: &mut [i64; 4]) {
    let m4 = vdupq_n_u8(0x0f);
    let mut acc = (vdupq_n_s64(0), vdupq_n_s64(0));
    let (mut p, mut xp) = (g, x.q.as_ptr());
    for s in 0..x.q.len() / KB {
        let sb = x.scale.as_ptr().add(SUBS * s);
        let steps = (*sb.add(2)).1;
        let (mut sa, mut ma) = ((vdupq_n_s32(0), vdupq_n_s32(0)), vdupq_n_s32(0));
        for pair in 0..4 {
            let q = p.add(32 + 144 * pair);
            if ahead != 0 {
                crate::prefetch(q.wrapping_add(ahead), 3);
            }
            let w = |r: usize, i: usize| {
                let v = vld1q_u8(q.add(16 + 32 * r + 16 * (i & 1)));
                vreinterpretq_s8_u8(if i < 2 { vandq_u8(v, m4) } else { vshrq_n_u8::<4>(v) })
            };
            let (u0, u1) = (vdupq_n_s16(up(steps >> (8 * pair)) as i16), vdupq_n_s16(up(steps >> (8 * pair + 4)) as i16));
            sa = pair_q4(w, xp, [vshlq_s16(scales::<false>(q), u0), vshlq_s16(scales::<false>(q.add(4)), u1)], sa);
            let mn = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(q.add(8))));
            let mn = vshlq_s16(mn, vcombine_s16(vget_low_s16(u0), vget_low_s16(u1)));
            ma = min_q4(ma, sb.add(2 * pair), [vget_low_s16(mn), vget_high_s16(mn)]);
            xp = xp.add(64);
        }
        let (cm, e) = ((*sb).1, (*sb.add(1)).1);
        let ek = vdupq_n_s32(eb(e - JMAX, k));
        add_terms(&mut acc, vpaddq_s32(sa.0, sa.1), vmulq_n_s32(head(p), cm), vaddq_s32(head(p.add(8)), ek), false);
        add_terms(&mut acc, ma, vmulq_n_s32(head(p.add(16)), cm), vaddq_s32(head(p.add(24)), ek), true);
        p = p.add(G4);
    }
    store(acc, k, out);
}

/// One `Q4_K` group (four rows, `cols / 256` records of 608 bytes) against `xs.len()` columns.
///
/// # Safety
/// `1 <= xs.len() <= MAX_BATCH`; every `xs[j]` has the same `q.len()`, a multiple of 256, and
/// `scale.len() == q.len() / 32`; `g` points at `q.len() / 256 * 608` readable bytes; the CPU has NEON with FP/SIMD enabled.
#[target_feature(enable = "neon")]
pub unsafe fn group_q4k(g: *const u8, xs: &[Act], ks: &[i32; MAX_BATCH], ahead: usize, out: &mut [[i64; 4]; MAX_BATCH]) {
    let m4 = vdupq_n_u8(0x0f);
    let n = xs.len();
    let mut acc = [(vdupq_n_s64(0), vdupq_n_s64(0)); MAX_BATCH];
    let mut p = g;
    for s in 0..xs.get_unchecked(0).q.len() / KB {
        // The record once in the form the columns read it, pair by pair; then a column at a time through all of it.
        let mut w = [[[vdupq_n_s8(0); 4]; 4]; 4];
        // Two sub-blocks' scales, then their minima, the first sub-block's in the low half; each for every step.
        let mut by = [[[vdupq_n_s16(0); STEPS]; 3]; 4];
        for (pair, (w, by)) in w.iter_mut().zip(by.iter_mut()).enumerate() {
            let q = p.add(32 + 144 * pair);
            if ahead != 0 {
                crate::prefetch(q.wrapping_add(ahead), 3);
            }
            for (r, w) in w.iter_mut().enumerate() {
                let (v0, v1) = (vld1q_u8(q.add(16 + 32 * r)), vld1q_u8(q.add(32 + 32 * r)));
                *w = [vandq_u8(v0, m4), vandq_u8(v1, m4), vshrq_n_u8::<4>(v0), vshrq_n_u8::<4>(v1)].map(|v| vreinterpretq_s8_u8(v));
            }
            *by = [every_step(scales::<false>(q)), every_step(scales::<false>(q.add(4))), every_step(vreinterpretq_s16_u16(vmovl_u8(vld1_u8(q.add(8)))))];
        }
        let (md, ed, mm, em) = (head(p), head(p.add(8)), head(p.add(16)), head(p.add(24)));
        for j in 0..n {
            let x = xs.get_unchecked(j);
            let (xp, sb) = (x.q.as_ptr().add(s * KB), x.scale.as_ptr().add(SUBS * s));
            // This column's next bytes: sixteen columns fill the first cache of these cores, so they are not there any more.
            crate::prefetch(xp.wrapping_add(KB).cast(), 4);
            let mut steps = (*sb.add(2)).1;
            let (mut sa, mut ma) = ((vdupq_n_s32(0), vdupq_n_s32(0)), vdupq_n_s32(0));
            for pair in 0..4 {
                let (w, by) = (w.get_unchecked(pair), by.get_unchecked(pair));
                let (u0, u1) = (up(steps), up(steps >> 4));
                steps >>= 8;
                sa = pair_q4(|r, i| *w.get_unchecked(r).get_unchecked(i), xp.add(64 * pair), [*by[0].get_unchecked(u0), *by[1].get_unchecked(u1)], sa);
                ma = min_q4(ma, sb.add(2 * pair), [vget_low_s16(*by[2].get_unchecked(u0)), vget_high_s16(*by[2].get_unchecked(u1))]);
            }
            let (cm, e) = ((*sb).1, (*sb.add(1)).1);
            let ek = vdupq_n_s32(eb(e - JMAX, *ks.get_unchecked(j)));
            let a = acc.get_unchecked_mut(j);
            add_terms(a, vpaddq_s32(sa.0, sa.1), vmulq_n_s32(md, cm), vaddq_s32(ed, ek), false);
            add_terms(a, ma, vmulq_n_s32(mm, cm), vaddq_s32(em, ek), true);
        }
        p = p.add(G4);
    }
    for j in 0..n {
        store(*acc.get_unchecked(j), *ks.get_unchecked(j), out.get_unchecked_mut(j));
    }
}

/// Row `r`'s 128 weights of a half record at `q`, as the eight 16s they are in the columns' order.
#[inline(always)]
unsafe fn row_q6(q: *const u8, r: usize) -> [int8x16_t; 8] {
    let (m4, top, off) = (vdupq_n_u8(0x0f), vdupq_n_u8(0x30), vdupq_n_u8(32));
    // Bits 0-3 and bits 4-5 in their places, minus 32. Not by shift-and-insert, which takes two slots on these cores.
    let join = |nib: uint8x16_t, h: uint8x16_t| vreinterpretq_s8_u8(vsubq_u8(vorrq_u8(nib, vandq_u8(h, top)), off));
    let w = q.add(32 + 96 * r);
    let (a0, a1, b0, b1) = (vld1q_u8(w), vld1q_u8(w.add(16)), vld1q_u8(w.add(32)), vld1q_u8(w.add(48)));
    let (h0, h1) = (vld1q_u8(w.add(64)), vld1q_u8(w.add(80)));
    [
        join(vandq_u8(a0, m4), vshlq_n_u8::<4>(h0)),
        join(vandq_u8(a1, m4), vshlq_n_u8::<4>(h1)),
        join(vandq_u8(b0, m4), vshlq_n_u8::<2>(h0)),
        join(vandq_u8(b1, m4), vshlq_n_u8::<2>(h1)),
        join(vshrq_n_u8::<4>(a0), h0),
        join(vshrq_n_u8::<4>(a1), h1),
        join(vshrq_n_u8::<4>(b0), vshrq_n_u8::<2>(h0)),
        join(vshrq_n_u8::<4>(b1), vshrq_n_u8::<2>(h1)),
    ]
}

/// One `Q6_K` group against one column: what [`group_q6k`] gives for `xs = [x]`.
///
/// # Safety
/// As [`group_q6k`] for the one column `x` with its grid `k`.
#[target_feature(enable = "neon")]
pub unsafe fn group_q6k_lone(g: *const u8, x: &Act, k: i32, ahead: usize, out: &mut [i64; 4]) {
    let mut acc = (vdupq_n_s64(0), vdupq_n_s64(0));
    let (mut p, mut xp) = (g, x.q.as_ptr());
    for s in 0..x.q.len() / KB {
        let sb = x.scale.as_ptr().add(SUBS * s);
        let (cm, e) = ((*sb).1, (*sb.add(1)).1);
        let (b, ek) = (vmulq_n_s32(head(p), cm), vaddq_s32(head(p.add(8)), vdupq_n_s32(eb(e - JMAX, k))));
        for half in 0..2 {
            let q = p.add(16 + 416 * half);
            if ahead != 0 {
                crate::prefetch(q.wrapping_add(ahead), 7);
            }
            let steps = (*sb.add(2)).1 >> (16 * half);
            let u = |part: i32| vdup_n_s16(up(steps >> (4 * part)) as i16);
            let (ua, ub) = (vcombine_s16(u(0), u(1)), vcombine_s16(u(2), u(3)));
            // A row at a time, so that nothing decoded has to be kept in memory: `sc` has the row's eight scales.
            let sc = vld4_s8(q.cast());
            let row = |r: usize, sc: int8x8_t| {
                let w = row_q6(q, r);
                let d = |i: usize| mul(*w.get_unchecked(i), vld1q_s8(xp.add(16 * i)));
                let (da, db) = (rows([d(0), d(1), d(2), d(3)]), rows([d(4), d(5), d(6), d(7)]));
                let (sa, sb) = (vshlq_s16(vmovl_s8(vzip1_s8(sc, sc)), ua), vshlq_s16(vmovl_s8(vzip2_s8(sc, sc)), ub));
                let t = vmlal_high_s16(vmull_s16(vget_low_s16(da), vget_low_s16(sa)), da, sa);
                vmlal_high_s16(vmlal_s16(t, vget_low_s16(db), vget_low_s16(sb)), db, sb)
            };
            let (r0, r1, r2, r3) = (row(0, sc.0), row(1, sc.1), row(2, sc.2), row(3, sc.3));
            add_terms(&mut acc, vpaddq_s32(vpaddq_s32(r0, r1), vpaddq_s32(r2, r3)), b, ek, false);
            xp = xp.add(128);
        }
        p = p.add(G6);
    }
    store(acc, k, out);
}

/// One `Q6_K` group (four rows, `cols / 256` records of 848 bytes) against `xs.len()` columns.
///
/// # Safety
/// As [`group_q4k`], with records of 848 bytes.
#[target_feature(enable = "neon")]
pub unsafe fn group_q6k(g: *const u8, xs: &[Act], ks: &[i32; MAX_BATCH], ahead: usize, out: &mut [[i64; 4]; MAX_BATCH]) {
    let zero = vdupq_n_s32(0);
    let n = xs.len();
    let mut acc = [(vdupq_n_s64(0), vdupq_n_s64(0)); MAX_BATCH];
    let mut p = g;
    for s in 0..xs.get_unchecked(0).q.len() / KB {
        let (md, ed) = (head(p), head(p.add(8)));
        for half in 0..2 {
            let q = p.add(16 + 416 * half);
            if ahead != 0 {
                crate::prefetch(q.wrapping_add(ahead), 7);
            }
            let w = [row_q6(q, 0), row_q6(q, 1), row_q6(q, 2), row_q6(q, 3)];
            let mut sc = [[vdupq_n_s16(0); STEPS]; 8];
            for (i, sc) in sc.iter_mut().enumerate() {
                *sc = every_step(scales::<true>(q.add(4 * i)));
            }
            for j in 0..n {
                let x = xs.get_unchecked(j);
                let xp = x.q.as_ptr().add(s * KB + 128 * half);
                crate::prefetch(xp.wrapping_add(KB).cast(), 2);
                let sb = x.scale.as_ptr().add(SUBS * s);
                let (cm, e, steps) = ((*sb).1, (*sb.add(1)).1, (*sb.add(2)).1 >> (16 * half));
                let mut sa = (zero, zero);
                for i in 0..8 {
                    let xv = vld1q_s8(xp.add(16 * i));
                    let d = rows([mul(*w[0].get_unchecked(i), xv), mul(*w[1].get_unchecked(i), xv), mul(*w[2].get_unchecked(i), xv), mul(*w[3].get_unchecked(i), xv)]);
                    sa = scaled(sa, d, *sc.get_unchecked(i).get_unchecked(up(steps >> (4 * (i / 2)))));
                }
                let ek = vdupq_n_s32(eb(e - JMAX, *ks.get_unchecked(j)));
                add_terms(acc.get_unchecked_mut(j), vpaddq_s32(sa.0, sa.1), vmulq_n_s32(md, cm), vaddq_s32(ed, ek), false);
            }
        }
        p = p.add(G6);
    }
    for j in 0..n {
        store(*acc.get_unchecked(j), *ks.get_unchecked(j), out.get_unchecked_mut(j));
    }
}
