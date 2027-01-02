// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A second, cheaper product for packed `Q4_K` and `Q6_K` matrices ([`kqp`](crate::kqp)'s layout): the inputs
//! carry one scale mantissa per 256 columns and a power-of-two step per 32, and a row's value is rounded once
//! per 256 columns (`Q6_K`: per 128).
//!
//! It is integer only and deterministic, as the exact product is: the same inputs give the same bits on every
//! machine. It is **not** the exact product's value: [`kqp`](crate::kqp) gives every 32 inputs their own scale
//! (`amax / 127`) and rounds every 32-column term. A model's answers under the two differ, and each has its own
//! golden files.
//!
//! **Why it is cheaper.** In the exact product every 32-column sub-block of every row goes into a 64-bit
//! accumulator with its own multiply and rounding shift, twice for `Q4_K` (scale and minimum): about twice the
//! instructions of the dot products themselves. Here the sub-blocks are summed in 32 bits, each shifted left
//! by its step, and the 64-bit step is done once per super-block (`Q6_K`: once per half). The sums of the
//! inputs that the minimum needs are computed once when the input is quantised, not once per group of rows.
//!
//! **Why a step per 32.** A first form had one scale per 256 and nothing else (llama.cpp's `Q8_K`). Against
//! llama.cpp's own floating-point reference it left twice the near-ties of the exact product and one case of
//! 270 beyond a near-tie (2026-12-05): a block with one large input leaves the other 255 only a few levels.
//! With a step per 32, a sub-block up to 32 times smaller than its block's largest input still uses at least
//! half of the 127 levels.
//!
//! **Inputs** ([`quantize`]). `q`: signed bytes in −127..=127. The side array has the exact product's shape
//! (one pair per 32 columns), so the same buffers serve, with other contents. Per super-block of eight
//! entries: entry `i`'s first field is the sum of sub-block `i`'s 32 bytes; entry 0's second field is the
//! mantissa `cm` (2^14 ≤ cm < 2^16, or 0 for an all-zero block), entry 1's the exponent `e`, entry 2's the
//! eight steps `j_i` (0..=[`JMAX`]), four bits each, sub-block 0 lowest; `x ≈ q · cm · 2^(e − j_i)`. An input
//! quantised for one product must not be given to the other: the result is defined (no memory is touched that
//! should not be) and meaningless.
//!
//! **One row** = `Σ_blocks round(S · md · cm · 2^(ed + e − JMAX + K)) − round(M · mm · cm · 2^(em + e − JMAX + K))`
//! with `S = Σ_i (sc_i · dot_i) << (JMAX − j_i)` and `M = Σ_i (m_i · sum_i) << (JMAX − j_i)`, on the same grid
//! `2^-K` as the exact product (the terms are sums of its terms, so its overflow bound holds), then
//! [`finish`](crate::q8::finish). `Q6_K` has no minimum term and one `S` per half.
//!
//! **32-bit bounds, for any input.** `Q4_K`: `|sc · dot| ≤ 63 · 32 · 15 · 127 < 2^22`, times 2^5, eight
//! sub-blocks: below 2^30; `|m · sum| ≤ 63 · 32 · 127 < 2^18`: below 2^26. `Q6_K`: a pair of 16s gives
//! `|sc · dot| ≤ 128 · 32 · 32 · 127 < 2^24`, times 2^5, four pairs per half: 2,130,706,432, below 2^31.

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
use crate::dot::of_set;
use crate::kq::{Kq, KB, SUBS};
use crate::kqp::{group_bytes, packed_bytes, G4, G6};
use crate::q8::{eb, finish, Act, MAX_BATCH, MAX_COLS, QK};
use crate::Simd;

/// Largest step: a sub-block may be quantised up to `2^JMAX` times finer than its super-block's largest input.
pub const JMAX: i32 = 5;

/// Quantise `x` (any fixed-point unit) into `q` and the side array described in the module text. `x.len()` a
/// multiple of 256, `q.len() == x.len()`, `side.len() == x.len() / 32`. Returns false (changing nothing) on a
/// length mismatch.
pub fn quantize(x: &[i64], q: &mut [i8], side: &mut [(i32, i32)]) -> bool {
    if x.is_empty() || x.len() % KB != 0 || x.len() > MAX_COLS || q.len() != x.len() || side.len() != x.len() / QK {
        return false;
    }
    for ((xb, qb), sb) in x.chunks_exact(KB).zip(q.chunks_exact_mut(KB)).zip(side.chunks_exact_mut(SUBS)) {
        sb.fill((0, 0));
        let amax = xb.iter().map(|v| v.unsigned_abs()).max().unwrap_or(0);
        if amax == 0 {
            qb.fill(0);
            continue;
        }
        let half = amax / 2;
        let mut steps = 0i32;
        for (i, ((xs, qs), s)) in xb.chunks_exact(QK).zip(qb.chunks_exact_mut(QK)).zip(sb.iter_mut()).enumerate() {
            // The largest step that keeps every value of the sub-block within 127: |v| · 2^j ≤ amax.
            let sub = xs.iter().map(|v| v.unsigned_abs()).max().unwrap_or(0);
            let j = if sub == 0 { JMAX } else { ((sub.leading_zeros() as i32 - amax.leading_zeros() as i32) - i32::from(sub << (sub.leading_zeros() - amax.leading_zeros()) > amax)).clamp(0, JMAX) };
            steps |= j << (4 * i);
            let mut sum = 0i32;
            for (o, &v) in qs.iter_mut().zip(xs) {
                // round(|v| · 2^j · 127 / amax): at most 127, since |v| · 2^j ≤ amax.
                let a = v.unsigned_abs();
                let r = if amax < 1 << 56 { ((((a << j) * 127) + half) / amax) as i8 } else { (((u128::from(a) << j) * 127 + u128::from(half)) / u128::from(amax)) as i8 };
                *o = if v < 0 { -r } else { r };
                sum += i32::from(*o);
            }
            s.0 = sum;
        }
        // scale = amax / 127 = cm · 2^-t with 2^14 ≤ cm < 2^16, as `q8::quantize` computes it.
        let t = 22 - (64 - amax.leading_zeros() as i32);
        let cm = if t >= 0 {
            (((amax << t) + 63) / 127) as i32
        } else {
            let den = 127u64 << (-t);
            ((amax + den / 2) / den) as i32
        };
        if let [a, b, c, ..] = sb {
            a.1 = cm;
            b.1 = -t;
            c.1 = steps;
        }
    }
    true
}

/// A super-block's scale: `(cm, e)` from its eight side entries.
#[inline(always)]
fn scale_of(sb: &[(i32, i32)]) -> (i32, i32) {
    match sb {
        [a, b, ..] => (a.1, b.1),
        _ => (0, 0),
    }
}

/// How far sub-block `i`'s partial sums are shifted left: `JMAX − j_i`, kept within 0..=JMAX whatever the
/// side array holds.
#[inline(always)]
fn up(sb: &[(i32, i32)], i: usize) -> u32 {
    (JMAX - ((sb.get(2).map_or(0, |v| v.1) >> (4 * i)) & 15)).clamp(0, JMAX) as u32
}

fn act_ok(x: &Act) -> bool {
    let n = x.q.len();
    n > 0 && n % KB == 0 && n <= MAX_COLS && x.scale.len() == n / QK
}

fn fits(kind: Kq, w: &[u8], rows: usize, x: &Act) -> bool {
    act_ok(x) && rows > 0 && w.len() == packed_bytes(kind, rows, x.q.len())
}

/// The grid exponent for one call: [`kq::grid`](crate::kq::grid)'s rule, read from this module's side array.
pub fn grid(kind: Kq, x: &Act, wexp: i32) -> i32 {
    let wexp = wexp.clamp(-25, 5);
    let blocks = x.scale.len().max(1);
    let l = kind.l_base() - (usize::BITS - (blocks - 1).leading_zeros()) as i32;
    match x.scale.chunks_exact(SUBS).map(scale_of).filter(|s| s.0 != 0).map(|s| s.1).max() {
        Some(ce_max) => l - ce_max - wexp,
        None => 0,
    }
}

/// `round_half_up(a · b · 2^s)` as NEON `SRSHL` computes it; `|a · b| < 2^62`.
#[inline(always)]
fn term(a: i32, b: i32, s: i32) -> i64 {
    let t = i64::from(a).wrapping_mul(i64::from(b));
    if s >= 0 {
        t.wrapping_shl(s.min(63) as u32)
    } else if s <= -64 {
        0
    } else {
        let n = (-s) as u32;
        t.wrapping_add(1i64 << (n - 1)) >> n
    }
}

fn rd16(b: &[u8], at: usize) -> i32 {
    match b.get(at..at + 2) {
        Some([lo, hi]) => i32::from(i16::from_le_bytes([*lo, *hi])),
        _ => 0,
    }
}

fn at(b: &[u8], i: usize) -> u8 {
    b.get(i).copied().unwrap_or(0)
}

/// One `Q4_K` record (608 bytes) against one super-block of inputs: the four rows' grid terms, added to `acc`.
fn block_q4(rec: &[u8], xq: &[i8], sb: &[(i32, i32)], k: i32, acc: &mut [i64; 4]) {
    let (cm, e) = scale_of(sb);
    let ek = eb(e - JMAX, k);
    for (r, a) in acc.iter_mut().enumerate() {
        let (mut s, mut m) = (0i32, 0i32);
        for pair in 0..4 {
            let q = 32 + 144 * pair;
            for sub in 0..2 {
                let (Some(row), Some(xb)) = (rec.get(q + 16 + 32 * r..q + 48 + 32 * r), xq.get(64 * pair + 32 * sub..64 * pair + 32 * sub + 32)) else { return };
                let dot: i32 = row.iter().zip(xb).map(|(&b, &v)| i32::from(if sub == 0 { b & 15 } else { b >> 4 }) * i32::from(v)).sum();
                let sh = up(sb, 2 * pair + sub);
                s = s.wrapping_add(i32::from(at(rec, q + 4 * sub + r)).wrapping_mul(dot).wrapping_shl(sh));
                m = m.wrapping_add(i32::from(at(rec, q + 8 + 4 * sub + r)).wrapping_mul(sb.get(2 * pair + sub).map_or(0, |v| v.0)).wrapping_shl(sh));
            }
        }
        let scale = term(s, rd16(rec, 2 * r).wrapping_mul(cm), rd16(rec, 8 + 2 * r) + ek);
        let min = term(m, rd16(rec, 16 + 2 * r).wrapping_mul(cm), rd16(rec, 24 + 2 * r) + ek);
        *a = a.wrapping_add(scale).wrapping_sub(min);
    }
}

/// One `Q6_K` record (848 bytes) against one super-block of inputs: one term per half.
fn block_q6(rec: &[u8], xq: &[i8], sb: &[(i32, i32)], k: i32, acc: &mut [i64; 4]) {
    let (cm, e) = scale_of(sb);
    let ek = eb(e - JMAX, k);
    for (r, a) in acc.iter_mut().enumerate() {
        for half in 0..2 {
            let mut s = 0i32;
            let q = 16 + 416 * half;
            let Some(row) = rec.get(q + 32 + 96 * r..q + 128 + 96 * r) else { return };
            for part in 0..4 {
                let mut pair = 0i32;
                for sub in 0..2 {
                    let Some(xb) = xq.get(128 * half + 32 * part + 16 * sub..128 * half + 32 * part + 16 * sub + 16) else { return };
                    let mut dot = 0i32;
                    for (i, &v) in xb.iter().enumerate() {
                        let nib = at(row, 32 * (part & 1) + 16 * sub + i);
                        let nib = if part < 2 { nib & 15 } else { nib >> 4 };
                        let top = (at(row, 64 + 16 * sub + i) >> (2 * part)) & 3;
                        dot += (i32::from(nib | (top << 4)) - 32) * i32::from(v);
                    }
                    pair = pair.wrapping_add(i32::from(at(rec, q + 8 * part + 4 * sub + r) as i8).wrapping_mul(dot));
                }
                s = s.wrapping_add(pair.wrapping_shl(up(sb, 4 * half + part)));
            }
            *a = a.wrapping_add(term(s, rd16(rec, 2 * r).wrapping_mul(cm), rd16(rec, 8 + 2 * r) + ek));
        }
    }
}

/// One group (four rows) by the scalar form: the definition of this product.
fn group_scalar(kind: Kq, grp: &[u8], x: &Act, k: i32) -> [i64; 4] {
    let mut acc = [0i64; 4];
    for (rec, (xq, sb)) in grp.chunks_exact(group_bytes(kind)).zip(x.q.chunks_exact(KB).zip(x.scale.chunks_exact(SUBS))) {
        match kind {
            Kq::Q4K => block_q4(rec, xq, sb, k, &mut acc),
            Kq::Q6K => block_q6(rec, xq, sb, k, &mut acc),
        }
    }
    acc.map(|a| finish(a, k))
}

/// Four packed rows (one group) by the scalar form, for differential tests.
pub fn group_reference(kind: Kq, grp: &[u8], x: &Act, wexp: i32, out: &mut [i64; 4]) -> bool {
    if !fits(kind, grp, 4, x) {
        return false;
    }
    *out = group_scalar(kind, grp, x, grid(kind, x, wexp));
    true
}

/// One group against `xs.len()` columns: NEON or AVX2 when there is one, else the scalar form.
fn groups(simd: Simd, kind: Kq, grp: &[u8], xs: &[Act], ks: &[i32; MAX_BATCH], out: &mut [[i64; 4]; MAX_BATCH]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if simd.is_neon() {
        // SAFETY: the callers pass one whole group of `cols / 256` records and columns that passed `fits`
        // with one common length, at most `MAX_BATCH` of them; the token carries the CPU promise.
        unsafe {
            match (kind, xs, out.first_mut()) {
                // One column, which is every answer token: the same terms without the batch's arrays.
                (Kq::Q4K, [x], Some(o)) if simd.lone() => of_set!(simd, group_q4k_lone(grp.as_ptr(), x, ks[0], simd.lookahead(), o)),
                (Kq::Q6K, [x], Some(o)) if simd.lone() => of_set!(simd, group_q6k_lone(grp.as_ptr(), x, ks[0], simd.lookahead(), o)),
                (Kq::Q4K, _, _) => of_set!(simd, group_q4k(grp.as_ptr(), xs, ks, simd.lookahead(), out)),
                (Kq::Q6K, _, _) => of_set!(simd, group_q6k(grp.as_ptr(), xs, ks, simd.lookahead(), out)),
            }
        };
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if simd.is_avx2() {
        // SAFETY: as above, with the token's promise of AVX2.
        unsafe {
            match kind {
                Kq::Q4K => avx2::group_q4k(grp.as_ptr(), xs, ks, out),
                Kq::Q6K => avx2::group_q6k(grp.as_ptr(), xs, ks, out),
            }
        };
        return;
    }
    let _ = simd;
    for ((x, &k), o) in xs.iter().zip(ks).zip(out.iter_mut()) {
        *o = group_scalar(kind, grp, x, k);
    }
}

/// A whole packed matrix against one column: `sink(row, value)` for each of the `rows` real rows.
pub fn matvec(simd: Simd, kind: Kq, w: &[u8], rows: usize, x: &Act, wexp: i32, mut sink: impl FnMut(usize, i64)) -> bool {
    matvec_multi(simd, kind, w, rows, core::slice::from_ref(x), wexp, |_, r, v| sink(r, v))
}

/// Several columns against one packed matrix: `sink(column, row, value)` for the real rows. Every column gets
/// the value a single-column call gives it. Returns false (calling nothing) if the lengths do not fit.
// Not inlined: its frame must not be added to the exact product's in a caller that can take either.
#[inline(never)]
pub fn matvec_multi(simd: Simd, kind: Kq, w: &[u8], rows: usize, xs: &[Act], wexp: i32, mut sink: impl FnMut(usize, usize, i64)) -> bool {
    let Some(x0) = xs.first() else { return false };
    let cols = x0.q.len();
    if xs.len() > MAX_BATCH || xs.iter().any(|x| x.q.len() != cols || !fits(kind, w, rows, x)) {
        return false;
    }
    let mut ks = [0i32; MAX_BATCH];
    for (k, x) in ks.iter_mut().zip(xs) {
        *k = grid(kind, x, wexp);
    }
    let mut o = [[0i64; 4]; MAX_BATCH];
    for (g, grp) in w.chunks_exact(cols / KB * group_bytes(kind)).enumerate() {
        groups(simd, kind, grp, xs, &ks, &mut o);
        for (j, oj) in o.iter().take(xs.len()).enumerate() {
            for (lane, &v) in oj.iter().enumerate() {
                if 4 * g + lane < rows {
                    sink(j, 4 * g + lane, v);
                }
            }
        }
    }
    true
}

/// Only the listed rows (ascending) of a packed matrix: `sink(row, value)`. Whole groups are computed, but only
/// groups that hold a listed row.
// Not inlined: its frame must not be added to the exact product's in a caller that can take either.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn matvec_rows(simd: Simd, kind: Kq, w: &[u8], rows: usize, x: &Act, wexp: i32, list: &[u32], mut sink: impl FnMut(usize, i64)) -> bool {
    let ordered = list.windows(2).all(|p| matches!(p, [a, b] if a < b)) && list.last().is_none_or(|&r| (r as usize) < rows);
    if !fits(kind, w, rows, x) || !ordered {
        return false;
    }
    let mut ks = [0i32; MAX_BATCH];
    if let Some(k) = ks.first_mut() {
        *k = grid(kind, x, wexp);
    }
    let gb = x.q.len() / KB * group_bytes(kind);
    let mut o = [[0i64; 4]; MAX_BATCH];
    let mut i = 0usize;
    while let Some(&r) = list.get(i) {
        let g = r as usize / 4;
        let Some(grp) = w.get(g * gb..(g + 1) * gb) else { return false };
        groups(simd, kind, grp, core::slice::from_ref(x), &ks, &mut o);
        while let Some(&r2) = list.get(i) {
            if r2 as usize / 4 != g {
                break;
            }
            sink(r2 as usize, o.first().and_then(|v| v.get(r2 as usize % 4)).copied().unwrap_or(0));
            i += 1;
        }
    }
    true
}

/// Record sizes this module's NEON code steps by; a change of [`kqp`](crate::kqp)'s layout must come here too.
const _: () = assert!(G4 == 608 && G6 == 848 && SUBS == 8);

/// With the dot-product instructions. The set for cores without them has loops of its own, in `kqf_plain.rs`.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use super::{eb, finish, Act, G4, G6, JMAX, KB, MAX_BATCH, SUBS};
    use core::arch::aarch64::*;
    use crate::dot::neon::{small, small2};

    /// Two 64-bit accumulators (rows 0-1 and 2-3) plus `sign · round(a · b · 2^sh)` per row; `|a · b| < 2^62`.
    #[inline(always)]
    unsafe fn add_terms(acc: &mut (int64x2_t, int64x2_t), a: int32x4_t, b: int32x4_t, sh: int32x4_t, sub: bool) {
        let t01 = vrshlq_s64(vmull_s32(vget_low_s32(a), vget_low_s32(b)), vmovl_s32(vget_low_s32(sh)));
        let t23 = vrshlq_s64(vmull_high_s32(a, b), vmovl_high_s32(sh));
        if sub {
            *acc = (vsubq_s64(acc.0, t01), vsubq_s64(acc.1, t23));
        } else {
            *acc = (vaddq_s64(acc.0, t01), vaddq_s64(acc.1, t23));
        }
    }

    #[inline(always)]
    unsafe fn store(acc: (int64x2_t, int64x2_t), k: i32, out: &mut [i64; 4]) {
        let a = [vgetq_lane_s64::<0>(acc.0), vgetq_lane_s64::<1>(acc.0), vgetq_lane_s64::<0>(acc.1), vgetq_lane_s64::<1>(acc.1)];
        *out = a.map(|v| finish(v, k));
    }

    #[inline(always)]
    unsafe fn u8x4(p: *const u8) -> int32x4_t {
        vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(vmovl_u8(vreinterpret_u8_u32(vdup_n_u32(p.cast::<u32>().read_unaligned()))))))
    }

    #[inline(always)]
    unsafe fn i8x4(p: *const u8) -> int32x4_t {
        vmovl_s16(vget_low_s16(vmovl_s8(vreinterpret_s8_u32(vdup_n_u32(p.cast::<u32>().read_unaligned())))))
    }

    /// Four rows' partial dot products (four lanes each) as one lane per row.
    #[inline(always)]
    unsafe fn per_row(d: [int32x4_t; 4]) -> int32x4_t {
        vpaddq_s32(vpaddq_s32(d[0], d[1]), vpaddq_s32(d[2], d[3]))
    }

    /// Sixteen u8 at `p` as four vectors of four i32 lanes.
    #[inline(always)]
    unsafe fn u8x16(p: *const u8) -> [int32x4_t; 4] {
        let v = vld1q_u8(p);
        let (a, b) = (vmovl_u8(vget_low_u8(v)), vmovl_high_u8(v));
        [vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(a))), vreinterpretq_s32_u32(vmovl_high_u16(a)), vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(b))), vreinterpretq_s32_u32(vmovl_high_u16(b))]
    }

    /// Sixteen i8 at `p` as four vectors of four i32 lanes.
    #[inline(always)]
    unsafe fn i8x16(p: *const u8) -> [int32x4_t; 4] {
        let v = vld1q_s8(p.cast());
        let (a, b) = (vmovl_s8(vget_low_s8(v)), vmovl_high_s8(v));
        [vmovl_s16(vget_low_s16(a)), vmovl_high_s16(a), vmovl_s16(vget_low_s16(b)), vmovl_high_s16(b)]
    }

    /// One `Q4_K` group against one column: what [`group_q4k`] gives for `xs = [x]`, term for term. A pass
    /// over one column is every answer token; the batch form keeps sixteen columns' accumulators and writes
    /// each pair's decoded weights to memory to read them back per column, which one column does not need.
    ///
    /// # Safety
    /// As [`group_q4k`] for the one column `x` with its grid `k`.
    #[target_feature(enable = "neon,dotprod")]
    pub unsafe fn group_q4k_lone(g: *const u8, x: &Act, k: i32, ahead: usize, out: &mut [i64; 4]) {
        let m4 = vdupq_n_u8(0x0f);
        let zero = vdupq_n_s32(0);
        let mut acc = (vdupq_n_s64(0), vdupq_n_s64(0));
        let (mut p, mut xp) = (g, x.q.as_ptr());
        for s in 0..x.q.len() / KB {
            let (md, ed) = (vmovl_s16(vld1_s16(p.cast())), vmovl_s16(vld1_s16(p.add(8).cast())));
            let (mm, em) = (vmovl_s16(vld1_s16(p.add(16).cast())), vmovl_s16(vld1_s16(p.add(24).cast())));
            let sb = x.scale.as_ptr().add(SUBS * s);
            let all_steps = (*sb.add(2)).1;
            // Σ sc · dot and Σ m · sum over the super-block, one lane per row.
            let (mut sa, mut ma) = (zero, zero);
            for pair in 0..4 {
                let q = p.add(32 + 144 * pair);
                if ahead != 0 {
                    crate::prefetch(q.wrapping_add(ahead), 3);
                }
                let xv = [vld1q_s8(xp), vld1q_s8(xp.add(16)), vld1q_s8(xp.add(32)), vld1q_s8(xp.add(48))];
                let (mut lo, mut hi) = ([zero; 4], [zero; 4]);
                for r in 0..4 {
                    let (v0, v1) = (vld1q_u8(q.add(16 + 32 * r)), vld1q_u8(q.add(32 + 32 * r)));
                    *lo.get_unchecked_mut(r) = small2(zero, vreinterpretq_s8_u8(vandq_u8(v0, m4)), xv[0], vreinterpretq_s8_u8(vandq_u8(v1, m4)), xv[1]);
                    *hi.get_unchecked_mut(r) = small2(zero, vreinterpretq_s8_u8(vshrq_n_u8::<4>(v0)), xv[2], vreinterpretq_s8_u8(vshrq_n_u8::<4>(v1)), xv[3]);
                }
                // sc[0], sc[1], m[0], m[1], each per row.
                let scm = u8x16(q);
                let sums = sb.add(2 * pair);
                let steps = all_steps >> (8 * pair);
                let (u0, u1) = ((JMAX - (steps & 15)).clamp(0, JMAX), (JMAX - ((steps >> 4) & 15)).clamp(0, JMAX));
                sa = vaddq_s32(sa, vaddq_s32(vshlq_s32(vmulq_s32(per_row(lo), scm[0]), vdupq_n_s32(u0)), vshlq_s32(vmulq_s32(per_row(hi), scm[1]), vdupq_n_s32(u1))));
                ma = vmlaq_n_s32(vmlaq_n_s32(ma, scm[2], (*sums).0.wrapping_shl(u0 as u32)), scm[3], (*sums.add(1)).0.wrapping_shl(u1 as u32));
                xp = xp.add(64);
            }
            let (cm, e) = ((*sb).1, (*sb.add(1)).1);
            let ek = vdupq_n_s32(eb(e - JMAX, k));
            add_terms(&mut acc, sa, vmulq_n_s32(md, cm), vaddq_s32(ed, ek), false);
            add_terms(&mut acc, ma, vmulq_n_s32(mm, cm), vaddq_s32(em, ek), true);
            p = p.add(G4);
        }
        store(acc, k, out);
    }

    /// One `Q6_K` group against one column: what [`group_q6k`] gives for `xs = [x]`, term for term. The six
    /// bits of a weight are joined by a shift-and-insert (the same value as the batch form's mask, shift and
    /// or), and nothing is written to memory between the decode and the dot products.
    ///
    /// # Safety
    /// As [`group_q6k`] for the one column `x` with its grid `k`.
    #[target_feature(enable = "neon,dotprod")]
    pub unsafe fn group_q6k_lone(g: *const u8, x: &Act, k: i32, ahead: usize, out: &mut [i64; 4]) {
        let m6 = vdupq_n_u8(0x3f);
        let off = vdupq_n_u8(32);
        let zero = vdupq_n_s32(0);
        // Bits 0-3 from `nib` (whatever its upper bits), bits 4-5 from `h`'s low two, minus 32.
        let join = |nib: uint8x16_t, h: uint8x16_t| vreinterpretq_s8_u8(vsubq_u8(vandq_u8(vsliq_n_u8::<4>(nib, h), m6), off));
        let mut acc = (vdupq_n_s64(0), vdupq_n_s64(0));
        let (mut p, mut xp) = (g, x.q.as_ptr());
        for s in 0..x.q.len() / KB {
            let (md, ed) = (vmovl_s16(vld1_s16(p.cast())), vmovl_s16(vld1_s16(p.add(8).cast())));
            let sb = x.scale.as_ptr().add(SUBS * s);
            let (cm, e) = ((*sb).1, (*sb.add(1)).1);
            let ek = vdupq_n_s32(eb(e - JMAX, k));
            for half in 0..2 {
                let q = p.add(16 + 416 * half);
                if ahead != 0 {
                    crate::prefetch(q.wrapping_add(ahead), 7);
                }
                let steps = (*sb.add(2)).1 >> (16 * half);
                let mut xv = [vdupq_n_s8(0); 8];
                for (i, v) in xv.iter_mut().enumerate() {
                    *v = vld1q_s8(xp.add(16 * i));
                }
                // d[part][sub][row]: the partial dot products of each group's two 16s, per row.
                let mut d = [[[zero; 4]; 2]; 4];
                for r in 0..4 {
                    let w = q.add(32 + 96 * r);
                    let (a0, a1, b0, b1) = (vld1q_u8(w), vld1q_u8(w.add(16)), vld1q_u8(w.add(32)), vld1q_u8(w.add(48)));
                    let (h0, h1) = (vld1q_u8(w.add(64)), vld1q_u8(w.add(80)));
                    let vals = [
                        [join(a0, h0), join(a1, h1)],
                        [join(b0, vshrq_n_u8::<2>(h0)), join(b1, vshrq_n_u8::<2>(h1))],
                        [join(vshrq_n_u8::<4>(a0), vshrq_n_u8::<4>(h0)), join(vshrq_n_u8::<4>(a1), vshrq_n_u8::<4>(h1))],
                        [join(vshrq_n_u8::<4>(b0), vshrq_n_u8::<6>(h0)), join(vshrq_n_u8::<4>(b1), vshrq_n_u8::<6>(h1))],
                    ];
                    for (part, v) in vals.into_iter().enumerate() {
                        for (sub, val) in v.into_iter().enumerate() {
                            *d.get_unchecked_mut(part).get_unchecked_mut(sub).get_unchecked_mut(r) = small(zero, val, *xv.get_unchecked(2 * part + sub));
                        }
                    }
                }
                // sc[part][sub], each per row.
                let (sca, scb) = (i8x16(q), i8x16(q.add(16)));
                let sc = [sca[0], sca[1], sca[2], sca[3], scb[0], scb[1], scb[2], scb[3]];
                // Σ over the half's four groups of 32, each shifted by its step: one lane per row.
                let mut a = zero;
                for (part, dp) in d.into_iter().enumerate() {
                    let pair = vmlaq_s32(vmulq_s32(per_row(dp[0]), *sc.get_unchecked(2 * part)), per_row(dp[1]), *sc.get_unchecked(2 * part + 1));
                    let u = (JMAX - ((steps >> (4 * part)) & 15)).clamp(0, JMAX);
                    a = vaddq_s32(a, vshlq_s32(pair, vdupq_n_s32(u)));
                }
                add_terms(&mut acc, a, vmulq_n_s32(md, cm), vaddq_s32(ed, ek), false);
                xp = xp.add(128);
            }
            p = p.add(G6);
        }
        store(acc, k, out);
    }

    /// One `Q4_K` group (four rows, `cols / 256` records of 608 bytes) against `xs.len()` columns.
    ///
    /// # Safety
    /// `1 <= xs.len() <= MAX_BATCH`; every `xs[j]` has the same `q.len()`, a multiple of 256, and
    /// `scale.len() == q.len() / 32`; `g` points at `q.len() / 256 * 608` readable bytes; the CPU has the
    /// features of this set with FP/SIMD enabled.
    #[target_feature(enable = "neon,dotprod")]
    pub unsafe fn group_q4k(g: *const u8, xs: &[Act], ks: &[i32; MAX_BATCH], ahead: usize, out: &mut [[i64; 4]; MAX_BATCH]) {
        let m4 = vdupq_n_u8(0x0f);
        let zero = vdupq_n_s32(0);
        let z8 = vdupq_n_s8(0);
        let n = xs.len();
        let cols = xs.get_unchecked(0).q.len();
        let mut acc = [(vdupq_n_s64(0), vdupq_n_s64(0)); MAX_BATCH];
        let mut p = g;
        for s in 0..cols / KB {
            let (md, ed) = (vmovl_s16(vld1_s16(p.cast())), vmovl_s16(vld1_s16(p.add(8).cast())));
            let (mm, em) = (vmovl_s16(vld1_s16(p.add(16).cast())), vmovl_s16(vld1_s16(p.add(24).cast())));
            // Per column: Σ sc · dot and Σ m · sum over the super-block, one lane per row.
            let (mut sa, mut ma) = ([zero; MAX_BATCH], [zero; MAX_BATCH]);
            for pair in 0..4 {
                let q = p.add(32 + 144 * pair);
                if ahead != 0 {
                    crate::prefetch(q.wrapping_add(ahead), 3);
                }
                let (mut wl, mut wh) = ([[z8; 2]; 4], [[z8; 2]; 4]);
                for r in 0..4 {
                    let (v0, v1) = (vld1q_u8(q.add(16 + 32 * r)), vld1q_u8(q.add(32 + 32 * r)));
                    *wl.get_unchecked_mut(r) = [vreinterpretq_s8_u8(vandq_u8(v0, m4)), vreinterpretq_s8_u8(vandq_u8(v1, m4))];
                    *wh.get_unchecked_mut(r) = [vreinterpretq_s8_u8(vshrq_n_u8::<4>(v0)), vreinterpretq_s8_u8(vshrq_n_u8::<4>(v1))];
                }
                let sc = [u8x4(q), u8x4(q.add(4))];
                let mn = [u8x4(q.add(8)), u8x4(q.add(12))];
                let off = s * KB + 64 * pair;
                for j in 0..n {
                    let x = xs.get_unchecked(j);
                    let xp = x.q.as_ptr().add(off);
                    let xv = [vld1q_s8(xp), vld1q_s8(xp.add(16)), vld1q_s8(xp.add(32)), vld1q_s8(xp.add(48))];
                    let (mut lo, mut hi) = ([zero; 4], [zero; 4]);
                    for r in 0..4 {
                        let (l, h) = (wl.get_unchecked(r), wh.get_unchecked(r));
                        *lo.get_unchecked_mut(r) = small2(zero, l[0], xv[0], l[1], xv[1]);
                        *hi.get_unchecked_mut(r) = small2(zero, h[0], xv[2], h[1], xv[3]);
                    }
                    let sums = x.scale.as_ptr().add(SUBS * s + 2 * pair);
                    let steps = (*x.scale.as_ptr().add(SUBS * s + 2)).1 >> (8 * pair);
                    let (u0, u1) = ((JMAX - (steps & 15)).clamp(0, JMAX), (JMAX - ((steps >> 4) & 15)).clamp(0, JMAX));
                    let a = sa.get_unchecked_mut(j);
                    *a = vaddq_s32(*a, vaddq_s32(vshlq_s32(vmulq_s32(per_row(lo), sc[0]), vdupq_n_s32(u0)), vshlq_s32(vmulq_s32(per_row(hi), sc[1]), vdupq_n_s32(u1))));
                    let b = ma.get_unchecked_mut(j);
                    *b = vmlaq_n_s32(vmlaq_n_s32(*b, mn[0], (*sums).0.wrapping_shl(u0 as u32)), mn[1], (*sums.add(1)).0.wrapping_shl(u1 as u32));
                }
            }
            for j in 0..n {
                let sb = xs.get_unchecked(j).scale.as_ptr().add(SUBS * s);
                let (cm, e) = ((*sb).1, (*sb.add(1)).1);
                let ek = vdupq_n_s32(eb(e - JMAX, *ks.get_unchecked(j)));
                let a = acc.get_unchecked_mut(j);
                add_terms(a, *sa.get_unchecked(j), vmulq_n_s32(md, cm), vaddq_s32(ed, ek), false);
                add_terms(a, *ma.get_unchecked(j), vmulq_n_s32(mm, cm), vaddq_s32(em, ek), true);
            }
            p = p.add(G4);
        }
        for j in 0..n {
            store(*acc.get_unchecked(j), *ks.get_unchecked(j), out.get_unchecked_mut(j));
        }
    }

    /// One `Q6_K` group (four rows, `cols / 256` records of 848 bytes) against `xs.len()` columns.
    ///
    /// # Safety
    /// As [`group_q4k`], with records of 848 bytes.
    #[target_feature(enable = "neon,dotprod")]
    pub unsafe fn group_q6k(g: *const u8, xs: &[Act], ks: &[i32; MAX_BATCH], ahead: usize, out: &mut [[i64; 4]; MAX_BATCH]) {
        let m4 = vdupq_n_u8(0x0f);
        let m2 = vdupq_n_u8(3);
        let off = vdupq_n_u8(32);
        let zero = vdupq_n_s32(0);
        let join = |nib: uint8x16_t, h: uint8x16_t| vreinterpretq_s8_u8(vsubq_u8(vorrq_u8(nib, vshlq_n_u8::<4>(vandq_u8(h, m2))), off));
        let n = xs.len();
        let cols = xs.get_unchecked(0).q.len();
        let mut acc = [(vdupq_n_s64(0), vdupq_n_s64(0)); MAX_BATCH];
        let mut p = g;
        for s in 0..cols / KB {
            let (md, ed) = (vmovl_s16(vld1_s16(p.cast())), vmovl_s16(vld1_s16(p.add(8).cast())));
            for half in 0..2 {
                let q = p.add(16 + 416 * half);
                if ahead != 0 {
                    crate::prefetch(q.wrapping_add(ahead), 7);
                }
                // vals[r][part][sub]: row r's two 16s of each of the half's four groups of 32.
                let mut vals = [[[vdupq_n_s8(0); 2]; 4]; 4];
                for r in 0..4 {
                    let w = q.add(32 + 96 * r);
                    let (a0, a1, b0, b1) = (vld1q_u8(w), vld1q_u8(w.add(16)), vld1q_u8(w.add(32)), vld1q_u8(w.add(48)));
                    let (h0, h1) = (vld1q_u8(w.add(64)), vld1q_u8(w.add(80)));
                    *vals.get_unchecked_mut(r) = [
                        [join(vandq_u8(a0, m4), h0), join(vandq_u8(a1, m4), h1)],
                        [join(vandq_u8(b0, m4), vshrq_n_u8::<2>(h0)), join(vandq_u8(b1, m4), vshrq_n_u8::<2>(h1))],
                        [join(vshrq_n_u8::<4>(a0), vshrq_n_u8::<4>(h0)), join(vshrq_n_u8::<4>(a1), vshrq_n_u8::<4>(h1))],
                        [join(vshrq_n_u8::<4>(b0), vshrq_n_u8::<6>(h0)), join(vshrq_n_u8::<4>(b1), vshrq_n_u8::<6>(h1))],
                    ];
                }
                let xoff = s * KB + 128 * half;
                for j in 0..n {
                    let xp = xs.get_unchecked(j).q.as_ptr().add(xoff);
                    let sb = xs.get_unchecked(j).scale.as_ptr().add(SUBS * s);
                    let (cm, e, steps) = ((*sb).1, (*sb.add(1)).1, (*sb.add(2)).1 >> (16 * half));
                    // Σ over the half's four groups of 32, each shifted by its step: one lane per row.
                    let mut a = zero;
                    for part in 0..4 {
                        let mut pair = zero;
                        for sub in 0..2 {
                            let xv = vld1q_s8(xp.add(32 * part + 16 * sub));
                            let mut d = [zero; 4];
                            for r in 0..4 {
                                *d.get_unchecked_mut(r) = small(zero, *vals.get_unchecked(r).get_unchecked(part).get_unchecked(sub), xv);
                            }
                            pair = vmlaq_s32(pair, per_row(d), i8x4(q.add(8 * part + 4 * sub)));
                        }
                        let u = (JMAX - ((steps >> (4 * part)) & 15)).clamp(0, JMAX);
                        a = vaddq_s32(a, vshlq_s32(pair, vdupq_n_s32(u)));
                    }
                    let ek = vdupq_n_s32(eb(e - JMAX, *ks.get_unchecked(j)));
                    add_terms(acc.get_unchecked_mut(j), a, vmulq_n_s32(md, cm), vaddq_s32(ed, ek), false);
                }
            }
            p = p.add(G6);
        }
        for j in 0..n {
            store(*acc.get_unchecked(j), *ks.get_unchecked(j), out.get_unchecked_mut(j));
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[path = "kqf_plain.rs"]
mod plain;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[path = "kqf_avx2.rs"]
#[allow(clippy::indexing_slicing)] // arrays of constant length, indices below constants
mod avx2;
