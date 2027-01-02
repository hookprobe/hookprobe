// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! High-precision fixed point for real pretrained models (Qwen3 and alike), integer only.
//!
//! Every hidden value is an `i64` with 16 fraction bits ("Q16"): range ±2^47, resolution 2^-16. Real
//! models have activation outliers in the thousands; Q16 holds them without clipping, which the 8-bit Q5
//! scheme of [`lm`](crate::lm) cannot. Norm gains and the attention scale arrive as IEEE binary32 bits
//! (as stored in GGUF) and are decoded with integer operations only. KV cache entries are `i16` with a
//! per-vector power-of-two shift (15 significant bits per vector; binary16 has 11).
//!
//! | Quantity | Type | Meaning |
//! |---|---|---|
//! | hidden values, residual, logits | `i64` | value × 2^16 |
//! | RoPE cos/sin | `i32` | value × 2^30 (table built on the build host) |
//! | exp, sigmoid, unnormalised probabilities | `i64` | value × 2^30 |
//! | KV cache | `i16` + `u8` shift | value × 2^16 = q · 2^shift |

pub const FRAC: u32 = 16;
pub const ONE: i64 = 1 << FRAC;
pub const ROT_FRAC: u32 = 30;
pub const EXP_FRAC: u32 = 30;

/// Round-half-away-from-zero division of an i128 by 2^s.
#[inline]
pub fn rsr(v: i128, s: u32) -> i128 {
    if s == 0 {
        return v;
    }
    let s = s.min(126);
    let half = 1i128 << (s - 1);
    if v >= 0 {
        (v + half) >> s
    } else {
        -((-v + half) >> s)
    }
}

/// v · 2^s, saturating at the i128 range.
#[inline]
pub fn shl_sat(v: i128, s: u32) -> i128 {
    if v == 0 {
        0
    } else if s >= v.unsigned_abs().leading_zeros().saturating_sub(1) {
        if v > 0 { i128::MAX } else { i128::MIN }
    } else {
        v << s
    }
}

#[inline]
fn sat(v: i128) -> i64 {
    v.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// binary32 bits → `(mantissa, shift)` with value = mantissa · 2^-shift (mantissa < 2^24 in magnitude).
/// Infinity and NaN decode to 0; admission refuses them ([`single_finite`]).
pub fn single_parts(bits: u32) -> (i64, i32) {
    let e = ((bits >> 23) & 0xff) as i32;
    let f = i64::from(bits & 0x7f_ffff);
    let (m, s) = match e {
        0 => (f, 149),
        255 => (0, 0),
        _ => (f | 0x80_0000, 150 - e),
    };
    (if bits & 0x8000_0000 != 0 { -m } else { m }, s)
}

pub fn single_finite(bits: u32) -> bool {
    (bits >> 23) & 0xff != 255
}

/// Read binary32 bits from a little-endian byte slice.
pub fn single_at(b: &[u8], i: usize) -> u32 {
    match b.get(4 * i..4 * i + 4) {
        Some([a, c, d, e]) => u32::from_le_bytes([*a, *c, *d, *e]),
        _ => 0,
    }
}

/// `x · g` where `g` is decoded binary32 parts; same unit as `x`, rounded.
#[inline]
pub fn mul_parts(x: i64, g: (i64, i32)) -> i64 {
    let v = i128::from(x) * i128::from(g.0);
    sat(if g.1 >= 0 { rsr(v, g.1 as u32) } else { shl_sat(v, (-g.1) as u32) })
}

/// Integer square root of a u128 (floor).
pub fn isqrt128(v: u128) -> u128 {
    if v < 2 {
        return v;
    }
    let mut x = 1u128 << (128 - v.leading_zeros()).div_ceil(2);
    loop {
        let y = (x + v / x) / 2;
        if y >= x {
            return x;
        }
        x = y;
    }
}

/// RMSNorm in place: `x ← x / sqrt(mean(x²) + eps) · g`. `gains` holds `x.len()` binary32 values
/// (little-endian bytes); `eps` is binary32 bits. Returns false (changing nothing) on a length mismatch.
pub fn rmsnorm(x: &mut [i64], gains: &[u8], eps: u32) -> bool {
    rmsnorm_as(x, gains, eps, false)
}

/// [`rmsnorm`] with every product in 128-bit arithmetic: the reference for differential tests.
pub fn rmsnorm_reference(x: &mut [i64], gains: &[u8], eps: u32) -> bool {
    rmsnorm_as(x, gains, eps, true)
}

#[inline]
fn rmsnorm_as(x: &mut [i64], gains: &[u8], eps: u32, wide: bool) -> bool {
    let n = x.len();
    if n == 0 || gains.len() != 4 * n {
        return false;
    }
    // Sum of squares in Q32 (saturating; |x| < 2^47 in practice, so it never saturates).
    let mut ss: u128 = 0;
    for &v in x.iter() {
        let a = u128::from(v.unsigned_abs());
        ss = ss.saturating_add(a * a);
    }
    // Mean + eps at the highest precision that fits, Q(32 + 2h), so the square root gives rms in Q(16 + h)
    // even for tiny vectors (where eps dominates and a Q32 eps would be truncated).
    let h = (ss.leading_zeros().saturating_sub(2) / 2).min(32);
    let (em, es) = single_parts(eps);
    let sh = 32 + 2 * h as i32 - es;
    let eps_s: u128 = if em <= 0 { 0 } else if sh >= 0 { (em as u128) << sh.min(100) as u32 } else { rsr(i128::from(em), (-sh) as u32) as u128 };
    let ms = ((ss << (2 * h)) / n as u128).saturating_add(eps_s);
    let rms = isqrt128(ms).max(1 << h);
    // inv = 2^(62+h) / rms ≤ 2^62; y = x · inv / 2^46 in Q16.
    let inv = (1u128 << (62 + h)) / rms;
    // `inv` is at most 2^62, so it is one 64-bit factor; the wide form is kept for a value that is not.
    let inv64 = if wide { None } else { i64::try_from(inv).ok() };
    for (i, v) in x.iter_mut().enumerate() {
        // The usual case in unsigned arithmetic, signs applied at the end: the same numbers as below.
        // `|v| < 2^30` and `inv ≤ 2^62` keep `|y| < 2^62`; the gain's mantissa is below 2^24, so `|y · gm|`
        // is below 2^86 and exact in 128 bits; the rounding shift is the reference's on a magnitude.
        if let Some(f) = inv64.filter(|_| v.unsigned_abs() < (1 << 30)) {
            let (gm, gs) = single_parts(single_at(gains, i));
            if (1..=126).contains(&(gs + 16)) {
                let my = ((u128::from(v.unsigned_abs()) * u128::from(f.unsigned_abs()) + (1 << 29)) >> 30) as u64;
                let r = (u128::from(my) * u128::from(gm.unsigned_abs()) + (1u128 << (gs + 15))) >> (gs + 16);
                let neg = (*v < 0) != (gm < 0);
                *v = match i64::try_from(r) {
                    Ok(r) if neg => -r,
                    Ok(r) => r,
                    Err(_) if neg => i64::MIN,
                    Err(_) => i64::MAX,
                };
                continue;
            }
        }
        // x / rms in Q32 (16 guard bits), then one rounding after the gain.
        let y = match inv64 {
            Some(f) => rsr(i128::from(*v) * i128::from(f), 30),
            None => rsr(i128::from(*v) * inv as i128, 30),
        };
        let (gm, gs) = single_parts(single_at(gains, i));
        // The gain is a 24-bit mantissa: when the product fits 64 bits (it does for every real vector) it is
        // one multiply; the saturating 128-bit product gives the same number when it does not.
        let p = match if wide { None } else { i64::try_from(y).ok().and_then(|y| y.checked_mul(gm)) } {
            Some(p) => i128::from(p),
            None => y.saturating_mul(i128::from(gm)),
        };
        *v = sat(if gs + 16 >= 0 { rsr(p, (gs + 16) as u32) } else { shl_sat(p, (-(gs + 16)) as u32) });
    }
    true
}

/// NEOX ("rotate half") RoPE on one head in place: pairs `(x[i], x[i + d/2])`, as Qwen2/Qwen3 use.
/// `table` holds `(cos, sin)` in Q30 for `i = 0..d/2` at this position.
pub fn rope_neox(x: &mut [i64], table: &[(i32, i32)]) -> bool {
    let h = x.len() / 2;
    if x.len() % 2 != 0 || table.len() != h {
        return false;
    }
    let (a, b) = x.split_at_mut(h);
    for ((p, q), &(c, s)) in a.iter_mut().zip(b.iter_mut()).zip(table) {
        let (x0, x1, c, s) = (i128::from(*p), i128::from(*q), i128::from(c), i128::from(s));
        *p = sat(rsr(x0 * c - x1 * s, ROT_FRAC));
        *q = sat(rsr(x0 * s + x1 * c, ROT_FRAC));
    }
    true
}

/// `2^(k/256)` in Q30 for k = 0..=256, computed at compile time with integers (repeated square roots).
pub const POW2_TABLE: [u32; 257] = pow2_table();

const fn isqrt_const(v: u128) -> u128 {
    if v < 2 {
        return v;
    }
    let mut x = 1u128 << (128 - v.leading_zeros()).div_ceil(2);
    loop {
        let y = (x + v / x) / 2;
        if y >= x {
            return x;
        }
        x = y;
    }
}

// Evaluated at compile time: an out-of-range index is a build error, not a panic.
#[allow(clippy::indexing_slicing)]
const fn pow2_table() -> [u32; 257] {
    // r = 2^(1/256) in Q62 by eight square roots of 2.
    let mut r: u128 = 2u128 << 62;
    let mut i = 0;
    while i < 8 {
        r = isqrt_const(r << 62);
        i += 1;
    }
    let mut t = [0u32; 257];
    let mut acc: u128 = 1u128 << 62;
    let mut k = 0;
    while k <= 256 {
        t[k] = ((acc + (1u128 << 31)) >> 32) as u32;
        acc = (acc * r + (1u128 << 61)) >> 62;
        k += 1;
    }
    t
}

/// log2(e) in Q40.
pub const LOG2E_Q40: i64 = 1_586_259_972_792;

/// `exp(x)` for `x ≤ 0` in Q16 → Q30: relative error < 2^-17 for results above 2^-12, absolute error
/// < 2^-29 below (table of 2^(k/256) + linear interpolation).
/// Positive inputs are treated as 0 (result 2^30).
pub fn exp_neg(x: i64) -> i64 {
    if x >= 0 {
        return 1 << EXP_FRAC;
    }
    exp_neg_abs(x.unsigned_abs().min(1 << 40)) as i64
}

/// `exp(-a)` for `a` in Q16, `0 < a ≤ 2^40`, in Q30: [`exp_neg`]'s arithmetic on the magnitude. Everything is
/// non-negative, so the rounding shifts need no sign and the whole of it is unsigned 64-bit work around one
/// 64 × 64 → 128-bit product.
#[inline]
fn exp_neg_abs(ax: u64) -> u64 {
    // y = a · log2(e) in Q24, below 2^50.
    let y = ((u128::from(ax) * LOG2E_Q40 as u128 + (1 << 31)) >> 32) as u64;
    let n = (y >> 24) as u32; // integer part
    if n >= 31 {
        return 0;
    }
    // 2^-y = 2^-n · 2^-frac = 2^-(n+1) · 2^(1-frac)
    let g = (1u64 << 24) - (y & 0xff_ffff); // 1 - frac in Q24, in (0, 2^24]
    let k = (g >> 16) as usize;
    let rem = g & 0xffff;
    let lo = u64::from(POW2_TABLE.get(k).copied().unwrap_or(0));
    let hi = POW2_TABLE.get(k + 1).map_or(1 << 31, |v| u64::from(*v));
    // 2^(1-frac) in Q30, in [2^30, 2^31]. The table rises, so `hi - lo` is not negative.
    let v = lo + ((hi.saturating_sub(lo) * rem + (1 << 15)) >> 16);
    (v + (1u64 << n)) >> (n + 1)
}

/// SiLU gate: `g ← g · sigmoid(g) · u` (SwiGLU), Q16 in and out.
///
/// The numbers are [`swiglu_reference`]'s, bit for bit. Values below 2^31 in magnitude (±32,768 in Q16, which
/// is every value a model produces) take a form without 128-bit sign handling and without a branch on the
/// data's sign; anything larger goes through the reference.
pub fn swiglu(g: &mut [i64], u: &[i64]) -> bool {
    if g.len() != u.len() {
        return false;
    }
    for (a, &b) in g.iter_mut().zip(u) {
        *a = if a.unsigned_abs() < (1 << 31) && b.unsigned_abs() < (1 << 31) { swiglu_small(*a, b) } else { swiglu_one(*a, b) };
    }
    true
}

/// [`swiglu`] by the defining arithmetic, one element after another. The reference the fast form is tested
/// against.
pub fn swiglu_reference(g: &mut [i64], u: &[i64]) -> bool {
    if g.len() != u.len() {
        return false;
    }
    for (a, &b) in g.iter_mut().zip(u) {
        *a = swiglu_one(*a, b);
    }
    true
}

#[inline]
fn swiglu_one(a: i64, b: i64) -> i64 {
    let one = 1i64 << EXP_FRAC;
    let e = exp_neg(-(a.unsigned_abs().min(i64::MAX as u64) as i64)); // e^-|a|
    // sigmoid(a) = 1/(1+e^-a) for a ≥ 0, e^a/(1+e^a) for a < 0; Q30.
    let sig = if a >= 0 { (one << EXP_FRAC) / (one + e) } else { ((e << EXP_FRAC) + (one + e) / 2) / (one + e) };
    // One rounding: a(Q16) · sig(Q30) · b(Q16) → Q16. |a · sig| ≤ 2^93; times |b| ≤ 2^63 it can leave 128 bits
    // (only for values no model produces: |a · b| above 2^96), and the result is then the saturated one.
    let Some(prod) = (i128::from(a) * i128::from(sig)).checked_mul(i128::from(b)) else {
        return if (a < 0) != (b < 0) { i64::MIN } else { i64::MAX };
    };
    sat(rsr(prod, EXP_FRAC + FRAC))
}

/// [`swiglu_one`] for `|a|, |b| < 2^31`, in unsigned 64-bit arithmetic with the signs applied at the end.
/// Step by step the same values: `e` is [`exp_neg`]'s (its product and rounding, on a non-negative number);
/// the two sigmoid quotients are of non-negative numbers below 2^61; `|a| · sig < 2^61`, times `|b|` below
/// 2^92, and round-half-away-from-zero is rounding of the magnitude. The result is below 2^47: no saturation.
#[inline]
fn swiglu_small(a: i64, b: i64) -> i64 {
    let (ax, bx) = (a.unsigned_abs(), b.unsigned_abs());
    let one = 1u64 << EXP_FRAC;
    // e^-|a| in Q30, as `exp_neg(-|a|)`.
    let e = if ax == 0 { one } else { exp_neg_abs(ax) };
    let den = one + e;
    let pos = (one << EXP_FRAC) / den;
    let neg = ((e << EXP_FRAC) + den / 2) / den;
    let sig = if a >= 0 { pos } else { neg };
    let mag = ((u128::from(ax * sig) * u128::from(bx) + (1u128 << (EXP_FRAC + FRAC - 1))) >> (EXP_FRAC + FRAC)) as i64;
    if (a < 0) != (b < 0) { -mag } else { mag }
}

/// Quantise one vector for the KV cache: `x ≈ q · 2^shift`, 15 significant bits.
pub fn kv_quant(x: &[i64], q: &mut [i16]) -> Option<u8> {
    if q.len() != x.len() {
        return None;
    }
    let amax = x.iter().map(|v| v.unsigned_abs()).max().unwrap_or(0);
    let bits = 64 - amax.leading_zeros();
    let s = bits.saturating_sub(15);
    for (o, &v) in q.iter_mut().zip(x) {
        *o = rsr(i128::from(v), s).clamp(-32767, 32767) as i16;
    }
    u8::try_from(s).ok()
}

/// Quantise the query to 31 significant bits: `x ≈ q · 2^shift`.
fn q_quant(x: &[i64], q: &mut [i32]) -> Option<u8> {
    if q.len() != x.len() {
        return None;
    }
    let amax = x.iter().map(|v| v.unsigned_abs()).max().unwrap_or(0);
    let s = (64 - amax.leading_zeros()).saturating_sub(31);
    for (o, &v) in q.iter_mut().zip(x) {
        *o = rsr(i128::from(v), s).clamp(-(i32::MAX as i128), i32::MAX as i128) as i32;
    }
    u8::try_from(s).ok()
}

/// Decode-time attention for one query head over `t` cached positions.
///
/// `q`: head_dim values (Q16). `k`, `v`: `t × head_dim` cached entries with per-position shifts `ks`, `vs`.
/// `scale`: binary32 bits of the score scale (1/sqrt(head_dim)). `qq`: scratch of head_dim (the query at 31
/// bits; `|q · k| < 2^46` per term, head_dim ≤ 4,096 keeps the dot product within i64); `w`: scratch
/// of length ≥ t. Output: head_dim values (Q16).
#[allow(clippy::too_many_arguments)]
pub fn attend(q: &[i64], k: &[i16], ks: &[u8], v: &[i16], vs: &[u8], t: usize, scale: u32, qq: &mut [i32], w: &mut [i64], out: &mut [i64]) -> bool {
    attend_with(crate::Simd::SCALAR, q, k, ks, v, vs, t, scale, qq, w, out)
}

/// [`attend`] with the kernel set `simd`. The NEON form does the two long loops (a query against every cached
/// K, the weighted sum of every cached V) with widening multiplies, four cached positions of V per pass over
/// the output. Integer arithmetic in another order: the numbers are [`attend`]'s, bit for bit.
#[allow(clippy::too_many_arguments)]
pub fn attend_with(simd: crate::Simd, q: &[i64], k: &[i16], ks: &[u8], v: &[i16], vs: &[u8], t: usize, scale: u32, qq: &mut [i32], w: &mut [i64], out: &mut [i64]) -> bool {
    let d = q.len();
    let Some(cells) = t.checked_mul(d) else { return false };
    if d == 0 || d > 4096 || t == 0 || k.len() < cells || v.len() < cells || ks.len() < t || vs.len() < t || qq.len() != d || w.len() < t || out.len() != d {
        return false;
    }
    // The experiment `attn15`: the query at 15 bits, for heads up to `NARROW_MAX` long.
    #[cfg(feature = "attn15")]
    let mut narrow = [0i16; NARROW_MAX];
    #[cfg(feature = "attn15")]
    let narrow_q: Option<(&[i16], u8)> = narrow.get_mut(..d).and_then(|n| q_quant15(q, n).map(|s| (&*n, s)));
    #[cfg(not(feature = "attn15"))]
    let narrow_q: Option<(&[i16], u8)> = None;
    let Some(qs) = (match narrow_q {
        Some((_, s)) => Some(s),
        None => q_quant(q, qq),
    }) else {
        return false;
    };
    let sc = single_parts(scale);
    let Some(w) = w.get_mut(..t) else { return false };
    // Scores in Q16: Σ qq·kq · 2^(qs + ks_j) is the dot product in Q32.
    let mut max = i64::MIN;
    // Two passes, the dot products and then the scores: the vector loop over the keys runs without the
    // scalar 128-bit steps of a score between its rows.
    for (s, kj) in w.iter_mut().zip(k.chunks_exact(d)) {
        *s = match narrow_q {
            Some((n, _)) => dot_narrow(simd, n, kj),
            None => dot_wide(simd, qq, kj),
        };
    }
    for (s, &kshift) in w.iter_mut().zip(ks) {
        *s = score(*s, qs, kshift, sc);
        max = max.max(*s);
    }
    // Unnormalised probabilities (Q30), each folded with its V shift relative to the largest shift.
    let vmax = vs.get(..t).and_then(|s| s.iter().copied().max()).unwrap_or(0);
    let sum = weights(w, max, vs, vmax);
    // out_c = Σ_j w_j · vq_jc · 2^vmax / sum      (|w| ≤ 2^30, |vq| < 2^15, t ≤ 2^17: fits i64)
    // The sums are built in `out`, one cached position after another: each V vector is read once, in the
    // order it lies in memory, and a position of weight 0 is not read at all. Integer sums do not depend on
    // the order, so the numbers are those of a column-by-column pass.
    out.fill(0);
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    let done = simd.is_neon() && {
        // SAFETY: `simd` is the caller's promise of NEON with FP/SIMD enabled; `v` holds `t` rows of `d`
        // (checked above) and `out` is `d` long.
        unsafe { neon::weighted_sum(w, v, d, out) }
    };
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let done = simd.is_avx2() && {
        // SAFETY: as above, with the token's promise of AVX2.
        unsafe { avx2::weighted_sum(w, v, d, out) }
    };
    #[cfg(not(any(all(target_arch = "aarch64", target_feature = "neon"), all(target_arch = "x86_64", target_feature = "sse2"))))]
    let done = false;
    if !done {
        // The vector form declines when a weight does not fit an `i32` (it never does: a weight is at most
        // 2^30) and has then changed nothing but `out`, which is cleared again here.
        out.fill(0);
        for (&wj, vj) in w.iter().zip(v.chunks_exact(d)) {
            if wj == 0 {
                continue;
            }
            match i32::try_from(wj) {
                Ok(w32) => {
                    for (o, &x) in out.iter_mut().zip(vj) {
                        *o += i64::from(w32) * i64::from(x);
                    }
                }
                Err(_) => {
                    for (o, &x) in out.iter_mut().zip(vj) {
                        *o += wj * i64::from(x);
                    }
                }
            }
        }
    }
    normalise(out, sum, vmax);
    true
}

/// One position's score in Q16 from its dot product: `Σ qq·kq · 2^(qs + ks_j)` is the dot product in Q32.
#[inline]
fn score(dot: i64, qs: u8, kshift: u8, sc: (i64, i32)) -> i64 {
    let sh = i32::from(qs) + i32::from(kshift) - FRAC as i32;
    let dq16 = if sh >= 0 { shl_sat(i128::from(dot), sh as u32) } else { rsr(i128::from(dot), (-sh) as u32) };
    mul_parts(sat(dq16), sc)
}

/// Scores in `w` become unnormalised probabilities (Q30), each folded with its V shift relative to the
/// largest shift `vmax`. Returns their sum before the folding.
fn weights(w: &mut [i64], max: i64, vs: &[u8], vmax: u8) -> i64 {
    let mut sum: i64 = 0;
    for (j, s) in w.iter_mut().enumerate() {
        let e = exp_neg(s.saturating_sub(max));
        sum += e;
        let drop = u32::from(vmax - vs.get(j).copied().unwrap_or(0));
        *s = if drop >= 63 { 0 } else { rsr(i128::from(e), drop) as i64 };
    }
    sum
}

/// `out_c = out_c · 2^vmax / sum`, rounded to nearest (half away from zero).
fn normalise(out: &mut [i64], sum: i64, vmax: u8) {
    for o in out.iter_mut() {
        let acc = *o;
        let num = shl_sat(i128::from(acc), u32::from(vmax));
        let den = i128::from(sum.max(1));
        *o = sat(if num >= 0 { (num + den / 2) / den } else { -((-num + den / 2) / den) });
    }
}

/// [`attend_with`] for two query heads that read the same cached keys and values (grouped-query attention:
/// two query heads per key head). Each output is what `attend_with` gives for its query, bit for bit: the
/// same sums of the same integer products. What differs is that every cached key and every cached value is
/// read once for both heads and not once per head, which halves what attention reads from memory.
///
/// `qq` and `w` are scratch for one head each (`qq[i]` of head_dim, `w[i]` of length ≥ t).
#[allow(clippy::too_many_arguments)]
pub fn attend_pair_with(simd: crate::Simd, q: [&[i64]; 2], k: &[i16], ks: &[u8], v: &[i16], vs: &[u8], t: usize, scale: u32, qq: [&mut [i32]; 2], w: [&mut [i64]; 2], out: [&mut [i64]; 2]) -> bool {
    let [qa, qb] = q;
    let [qqa, qqb] = qq;
    let [wa, wb] = w;
    let [oa, ob] = out;
    #[cfg(all(target_arch = "aarch64", target_feature = "neon", not(feature = "attn15")))]
    if simd.is_neon() {
        let d = qa.len();
        let Some(cells) = t.checked_mul(d) else { return false };
        let ok = d != 0 && d <= 4096 && t != 0 && qb.len() == d && k.len() >= cells && v.len() >= cells && ks.len() >= t && vs.len() >= t;
        if !(ok && qqa.len() == d && qqb.len() == d && wa.len() >= t && wb.len() >= t && oa.len() == d && ob.len() == d) {
            return false;
        }
        let (Some(qsa), Some(qsb)) = (q_quant(qa, qqa), q_quant(qb, qqb)) else { return false };
        let sc = single_parts(scale);
        let (Some(wa), Some(wb)) = (wa.get_mut(..t), wb.get_mut(..t)) else { return false };
        let (mut maxa, mut maxb) = (i64::MIN, i64::MIN);
        // Two passes, as in `attend_with`.
        for ((sa, sb), kj) in wa.iter_mut().zip(wb.iter_mut()).zip(k.chunks_exact(d)) {
            // SAFETY: `simd` is the caller's promise of NEON with FP/SIMD enabled; the three are `d` long.
            (*sa, *sb) = unsafe { neon::dot2(qqa, qqb, kj) };
        }
        for ((sa, sb), &kshift) in wa.iter_mut().zip(wb.iter_mut()).zip(ks) {
            *sa = score(*sa, qsa, kshift, sc);
            *sb = score(*sb, qsb, kshift, sc);
            maxa = maxa.max(*sa);
            maxb = maxb.max(*sb);
        }
        let vmax = vs.get(..t).and_then(|s| s.iter().copied().max()).unwrap_or(0);
        let (suma, sumb) = (weights(wa, maxa, vs, vmax), weights(wb, maxb, vs, vmax));
        oa.fill(0);
        ob.fill(0);
        // SAFETY: as above; `v` holds `t` rows of `d` (checked) and both outputs are `d` long.
        if unsafe { neon::weighted_sum2(wa, wb, v, d, oa, ob) } {
            normalise(oa, suma, vmax);
            normalise(ob, sumb, vmax);
            return true;
        }
        // A weight that does not fit an `i32` (it never does): each head by itself, from the start.
    }
    attend_with(simd, qa, k, ks, v, vs, t, scale, qqa, wa, oa) && attend_with(simd, qb, k, ks, v, vs, t, scale, qqb, wb, ob)
}

/// The longest head the `attn15` experiment covers (its query is on the stack).
#[cfg(feature = "attn15")]
const NARROW_MAX: usize = 256;

/// Quantise the query to 15 significant bits: `x ≈ q · 2^shift`.
#[cfg(feature = "attn15")]
fn q_quant15(x: &[i64], q: &mut [i16]) -> Option<u8> {
    if q.len() != x.len() {
        return None;
    }
    let amax = x.iter().map(|v| v.unsigned_abs()).max().unwrap_or(0);
    let s = (64 - amax.leading_zeros()).saturating_sub(15);
    for (o, &v) in q.iter_mut().zip(x) {
        *o = rsr(i128::from(v), s).clamp(-(i16::MAX as i128), i16::MAX as i128) as i16;
    }
    u8::try_from(s).ok()
}

/// `Σ a_i · b_i` of 16-bit values, exact in `i64`. The NEON form is the same sum in another order.
#[inline]
fn dot_narrow(simd: crate::Simd, a: &[i16], b: &[i16]) -> i64 {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if simd.is_neon() && a.len() == b.len() {
        // SAFETY: `simd` is the caller's promise of NEON with FP/SIMD enabled; the lengths are equal.
        return unsafe { neon::dot16(a, b) };
    }
    let _ = simd;
    a.iter().zip(b).map(|(&x, &y)| i64::from(x) * i64::from(y)).sum()
}

/// `Σ a_i · b_i` in `i64` (the caller's bound keeps it inside: `attend`).
#[inline]
fn dot_wide(simd: crate::Simd, a: &[i32], b: &[i16]) -> i64 {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if simd.is_neon() && a.len() == b.len() {
        // SAFETY: `simd` is the caller's promise of NEON with FP/SIMD enabled; the lengths are equal.
        return unsafe { neon::dot(a, b) };
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if simd.is_avx2() && a.len() == b.len() {
        // SAFETY: the token's promise of AVX2; the lengths are equal.
        return unsafe { avx2::dot(a, b) };
    }
    let _ = simd;
    a.iter().zip(b).map(|(&x, &y)| i64::from(x) * i64::from(i32::from(y))).sum()
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use core::arch::aarch64::*;

    /// `Σ a_i · b_i`, wrapping in `i64` (equal to the exact sum whenever that fits).
    ///
    /// # Safety
    /// `a.len() == b.len()`, and the CPU has NEON with FP/SIMD enabled.
    #[target_feature(enable = "neon")]
    pub unsafe fn dot(a: &[i32], b: &[i16]) -> i64 {
        let n = a.len();
        let (ap, bp) = (a.as_ptr(), b.as_ptr());
        let (mut s0, mut s1) = (vdupq_n_s64(0), vdupq_n_s64(0));
        let mut i = 0;
        // SAFETY (for the block): every read is at an index below `n`, inside both slices.
        unsafe {
            while i + 4 <= n {
                let x = vld1q_s32(ap.add(i));
                let y = vmovl_s16(vld1_s16(bp.add(i)));
                s0 = vmlal_s32(s0, vget_low_s32(x), vget_low_s32(y));
                s1 = vmlal_high_s32(s1, x, y);
                i += 4;
            }
            let mut sum = vaddvq_s64(vaddq_s64(s0, s1));
            while i < n {
                sum = sum.wrapping_add(i64::from(*ap.add(i)) * i64::from(*bp.add(i)));
                i += 1;
            }
            sum
        }
    }

    /// `(Σ a_i · k_i, Σ b_i · k_i)`, each wrapping in `i64` as [`dot`] does: the two sums of `dot(a, k)` and
    /// `dot(b, k)`, with `k` read and widened once.
    ///
    /// # Safety
    /// `a.len() == b.len() == k.len()`, and the CPU has NEON with FP/SIMD enabled.
    #[target_feature(enable = "neon")]
    pub unsafe fn dot2(a: &[i32], b: &[i32], k: &[i16]) -> (i64, i64) {
        let n = k.len();
        let (ap, bp, kp) = (a.as_ptr(), b.as_ptr(), k.as_ptr());
        let (mut a0, mut a1, mut b0, mut b1) = (vdupq_n_s64(0), vdupq_n_s64(0), vdupq_n_s64(0), vdupq_n_s64(0));
        let mut i = 0;
        // SAFETY (for the block): every read is at an index below `n`, inside all three slices.
        unsafe {
            while i + 4 <= n {
                let y = vmovl_s16(vld1_s16(kp.add(i)));
                let (x, z) = (vld1q_s32(ap.add(i)), vld1q_s32(bp.add(i)));
                a0 = vmlal_s32(a0, vget_low_s32(x), vget_low_s32(y));
                a1 = vmlal_high_s32(a1, x, y);
                b0 = vmlal_s32(b0, vget_low_s32(z), vget_low_s32(y));
                b1 = vmlal_high_s32(b1, z, y);
                i += 4;
            }
            let (mut sa, mut sb) = (vaddvq_s64(vaddq_s64(a0, a1)), vaddvq_s64(vaddq_s64(b0, b1)));
            while i < n {
                let y = i64::from(*kp.add(i));
                sa = sa.wrapping_add(i64::from(*ap.add(i)) * y);
                sb = sb.wrapping_add(i64::from(*bp.add(i)) * y);
                i += 1;
            }
            (sa, sb)
        }
    }

    /// [`weighted_sum`] for two weight vectors over the same rows: `oa_c += Σ_j wa_j · v_jc` and
    /// `ob_c += Σ_j wb_j · v_jc`, each row of `v` read once. A row is skipped when both its weights are 0; a
    /// weight of 0 beside a non-zero one adds 0. Returns false if a weight does not fit an `i32`; the outputs
    /// are then partly updated and the caller starts again.
    ///
    /// # Safety
    /// `wa.len() == wb.len()`, `v.len() >= wa.len() * d`, both outputs are `d` long, and the CPU has NEON with
    /// FP/SIMD enabled.
    #[target_feature(enable = "neon")]
    pub unsafe fn weighted_sum2(wa: &[i64], wb: &[i64], v: &[i16], d: usize, oa: &mut [i64], ob: &mut [i64]) -> bool {
        let mut ws = [[0i32; 4]; 2];
        let mut rows = [v.as_ptr(); 4];
        let mut n = 0usize;
        for (j, (&a, &b)) in wa.iter().zip(wb).enumerate() {
            if a == 0 && b == 0 {
                continue;
            }
            let (Ok(a32), Ok(b32)) = (i32::try_from(a), i32::try_from(b)) else { return false };
            // SAFETY: `n < 4` here, and row `j` lies inside `v`.
            unsafe {
                *ws.get_unchecked_mut(0).get_unchecked_mut(n) = a32;
                *ws.get_unchecked_mut(1).get_unchecked_mut(n) = b32;
                *rows.get_unchecked_mut(n) = v.as_ptr().add(j * d);
            }
            n += 1;
            if n == 4 {
                // SAFETY: four rows of `d` inside `v`; both outputs are `d` long.
                unsafe { add4x2(&ws, &rows, d, oa, ob) };
                n = 0;
            }
        }
        if n > 0 {
            // Unused slots keep weight 0 and a valid row: they add nothing.
            for slot in n..4 {
                // SAFETY: `slot < 4`.
                unsafe {
                    *ws.get_unchecked_mut(0).get_unchecked_mut(slot) = 0;
                    *ws.get_unchecked_mut(1).get_unchecked_mut(slot) = 0;
                    *rows.get_unchecked_mut(slot) = *rows.get_unchecked(0);
                }
            }
            // SAFETY: as above; slot 0 holds a row of this call because `n > 0`.
            unsafe { add4x2(&ws, &rows, d, oa, ob) };
        }
        true
    }

    /// # Safety
    /// Each of `rows` is readable for `d` values; both outputs are `d` long; NEON is available.
    #[target_feature(enable = "neon")]
    unsafe fn add4x2(ws: &[[i32; 4]; 2], rows: &[*const i16; 4], d: usize, oa: &mut [i64], ob: &mut [i64]) {
        let (pa, pb) = (oa.as_mut_ptr(), ob.as_mut_ptr());
        let [wa, wb] = *ws;
        let ka = wa.map(|w| vdup_n_s32(w));
        let kb = wb.map(|w| vdup_n_s32(w));
        let mut c = 0;
        // SAFETY (for the block): every index is below `d`.
        unsafe {
            while c + 4 <= d {
                let (mut alo, mut ahi) = (vld1q_s64(pa.add(c)), vld1q_s64(pa.add(c + 2)));
                let (mut blo, mut bhi) = (vld1q_s64(pb.add(c)), vld1q_s64(pb.add(c + 2)));
                for i in 0..4 {
                    let x = vmovl_s16(vld1_s16(rows.get_unchecked(i).add(c)));
                    let (xl, xh) = (vget_low_s32(x), vget_high_s32(x));
                    alo = vmlal_s32(alo, xl, *ka.get_unchecked(i));
                    ahi = vmlal_s32(ahi, xh, *ka.get_unchecked(i));
                    blo = vmlal_s32(blo, xl, *kb.get_unchecked(i));
                    bhi = vmlal_s32(bhi, xh, *kb.get_unchecked(i));
                }
                vst1q_s64(pa.add(c), alo);
                vst1q_s64(pa.add(c + 2), ahi);
                vst1q_s64(pb.add(c), blo);
                vst1q_s64(pb.add(c + 2), bhi);
                c += 4;
            }
            while c < d {
                let (mut a, mut b) = (*pa.add(c), *pb.add(c));
                for i in 0..4 {
                    let x = i64::from(*rows.get_unchecked(i).add(c));
                    a = a.wrapping_add(i64::from(*wa.get_unchecked(i)) * x);
                    b = b.wrapping_add(i64::from(*wb.get_unchecked(i)) * x);
                }
                *pa.add(c) = a;
                *pb.add(c) = b;
                c += 1;
            }
        }
    }

    /// `Σ a_i · b_i` of 16-bit values in `i64`. Two products are added in 32 bits before widening: with
    /// `|a| ≤ 2^15 - 1` (the quantised query is clamped to it) a product is below `2^30` in magnitude, so the
    /// pair fits.
    ///
    /// # Safety
    /// `a.len() == b.len()`, and the CPU has NEON with FP/SIMD enabled.
    #[target_feature(enable = "neon")]
    pub unsafe fn dot16(a: &[i16], b: &[i16]) -> i64 {
        let n = a.len();
        let (ap, bp) = (a.as_ptr(), b.as_ptr());
        let (mut s0, mut s1) = (vdupq_n_s64(0), vdupq_n_s64(0));
        let mut i = 0;
        // SAFETY (for the block): every read is at an index below `n`, inside both slices.
        unsafe {
            while i + 16 <= n {
                let (x0, y0) = (vld1q_s16(ap.add(i)), vld1q_s16(bp.add(i)));
                let (x1, y1) = (vld1q_s16(ap.add(i + 8)), vld1q_s16(bp.add(i + 8)));
                s0 = vpadalq_s32(s0, vaddq_s32(vmull_s16(vget_low_s16(x0), vget_low_s16(y0)), vmull_high_s16(x0, y0)));
                s1 = vpadalq_s32(s1, vaddq_s32(vmull_s16(vget_low_s16(x1), vget_low_s16(y1)), vmull_high_s16(x1, y1)));
                i += 16;
            }
            let mut sum = vaddvq_s64(vaddq_s64(s0, s1));
            while i < n {
                sum += i64::from(*ap.add(i)) * i64::from(*bp.add(i));
                i += 1;
            }
            sum
        }
    }

    /// `out_c += Σ_j w_j · v_jc` over the rows of `v` (each `d` long), skipping rows of weight 0. Returns false
    /// if a weight does not fit an `i32`; `out` is then partly updated and the caller starts again.
    ///
    /// # Safety
    /// `v.len() >= w.len() * d`, `out.len() == d`, and the CPU has NEON with FP/SIMD enabled.
    #[target_feature(enable = "neon")]
    pub unsafe fn weighted_sum(w: &[i64], v: &[i16], d: usize, out: &mut [i64]) -> bool {
        // Up to four rows of non-zero weight are gathered, then added in one pass over `out`.
        let mut ws = [0i32; 4];
        let mut rows = [v.as_ptr(); 4];
        let mut n = 0usize;
        for (j, &wj) in w.iter().enumerate() {
            if wj == 0 {
                continue;
            }
            let Ok(w32) = i32::try_from(wj) else { return false };
            // SAFETY: `n < 4` here, and row `j` lies inside `v`.
            unsafe {
                *ws.get_unchecked_mut(n) = w32;
                *rows.get_unchecked_mut(n) = v.as_ptr().add(j * d);
            }
            n += 1;
            if n == 4 {
                // SAFETY: four rows of `d` inside `v`; `out` is `d` long.
                unsafe { add4(&ws, &rows, d, out) };
                n = 0;
            }
        }
        if n > 0 {
            // Unused slots keep weight 0 and a valid row: they add nothing.
            for slot in n..4 {
                // SAFETY: `slot < 4`.
                unsafe {
                    *ws.get_unchecked_mut(slot) = 0;
                    *rows.get_unchecked_mut(slot) = *rows.get_unchecked(0);
                }
            }
            // SAFETY: as above; slot 0 holds a row of this call because `n > 0`.
            unsafe { add4(&ws, &rows, d, out) };
        }
        true
    }

    /// # Safety
    /// Each of `rows` is readable for `d` values; `out.len() == d`; NEON is available.
    #[target_feature(enable = "neon")]
    unsafe fn add4(ws: &[i32; 4], rows: &[*const i16; 4], d: usize, out: &mut [i64]) {
        let op = out.as_mut_ptr();
        let [w0, w1, w2, w3] = *ws;
        let [r0, r1, r2, r3] = *rows;
        let (k0, k1, k2, k3) = (vdup_n_s32(w0), vdup_n_s32(w1), vdup_n_s32(w2), vdup_n_s32(w3));
        let mut c = 0;
        // SAFETY (for the block): every index is below `d`.
        unsafe {
            while c + 4 <= d {
                let (mut lo, mut hi) = (vld1q_s64(op.add(c)), vld1q_s64(op.add(c + 2)));
                for (r, k) in [(r0, k0), (r1, k1), (r2, k2), (r3, k3)] {
                    let x = vmovl_s16(vld1_s16(r.add(c)));
                    lo = vmlal_s32(lo, vget_low_s32(x), k);
                    hi = vmlal_s32(hi, vget_high_s32(x), k);
                }
                vst1q_s64(op.add(c), lo);
                vst1q_s64(op.add(c + 2), hi);
                c += 4;
            }
            while c < d {
                let mut acc = *op.add(c);
                for (r, k) in [(r0, w0), (r1, w1), (r2, w2), (r3, w3)] {
                    acc = acc.wrapping_add(i64::from(k) * i64::from(*r.add(c)));
                }
                *op.add(c) = acc;
                c += 1;
            }
        }
    }
}

/// The two long loops of attention on x86-64.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod avx2 {
    use core::arch::x86_64::*;

    /// `Σ a_i · b_i`, wrapping in `i64` (equal to the exact sum whenever that fits).
    ///
    /// # Safety
    /// `a.len() == b.len()`, and the CPU has AVX2 with the 256-bit registers enabled.
    #[target_feature(enable = "avx2")]
    pub unsafe fn dot(a: &[i32], b: &[i16]) -> i64 {
        let (mut even, mut odd) = (_mm256_setzero_si256(), _mm256_setzero_si256());
        let (ac, bc) = (a.chunks_exact(8), b.chunks_exact(8));
        let rest: i64 = ac.remainder().iter().zip(bc.remainder()).fold(0, |s, (&x, &y)| s.wrapping_add(i64::from(x) * i64::from(y)));
        for (x, y) in ac.zip(bc) {
            // SAFETY: both pieces are eight values long.
            let (x, y) = unsafe { (_mm256_loadu_si256(x.as_ptr().cast()), _mm256_cvtepi16_epi32(_mm_loadu_si128(y.as_ptr().cast()))) };
            // VPMULDQ takes the lower half of each 64-bit lane: first the even places, then the odd ones moved down.
            even = _mm256_add_epi64(even, _mm256_mul_epi32(x, y));
            odd = _mm256_add_epi64(odd, _mm256_mul_epi32(_mm256_srli_epi64::<32>(x), _mm256_srli_epi64::<32>(y)));
        }
        let s = _mm256_add_epi64(even, odd);
        let s = _mm_add_epi64(_mm256_castsi256_si128(s), _mm256_extracti128_si256::<1>(s));
        rest.wrapping_add(_mm_extract_epi64::<0>(s)).wrapping_add(_mm_extract_epi64::<1>(s))
    }

    /// `out_c += Σ_j w_j · v_jc` over the rows of `v` (each `d` long), skipping rows of weight 0. Returns false if a
    /// weight does not fit an `i32`; `out` is then partly updated and the caller starts again.
    ///
    /// # Safety
    /// `v.len() >= w.len() * d`, `out.len() == d`, and the CPU has AVX2 with the 256-bit registers enabled.
    #[target_feature(enable = "avx2")]
    pub unsafe fn weighted_sum(w: &[i64], v: &[i16], d: usize, out: &mut [i64]) -> bool {
        // Up to four rows of non-zero weight are gathered, then added in one pass over `out`.
        let (mut ws, mut rows, mut n) = ([0i32; 4], [v.as_ptr(); 4], 0usize);
        for (j, &wj) in w.iter().enumerate() {
            if wj == 0 {
                continue;
            }
            let Ok(w32) = i32::try_from(wj) else { return false };
            // SAFETY: `n < 4` here, and row `j` lies inside `v`.
            unsafe {
                *ws.get_unchecked_mut(n) = w32;
                *rows.get_unchecked_mut(n) = v.as_ptr().add(j * d);
            }
            n += 1;
            if n == 4 {
                // SAFETY: four rows of `d` inside `v`; `out` is `d` long.
                unsafe { add4(&ws, &rows, d, out) };
                n = 0;
            }
        }
        if n > 0 {
            // Unused slots get weight 0; the row they name is still one of `v`, so they read what may be read.
            ws.iter_mut().skip(n).for_each(|w| *w = 0);
            // SAFETY: as above.
            unsafe { add4(&ws, &rows, d, out) };
        }
        true
    }

    /// # Safety
    /// Each of `rows` is readable for `d` values; `out.len() == d`; AVX2 is available.
    #[target_feature(enable = "avx2")]
    unsafe fn add4(ws: &[i32; 4], rows: &[*const i16; 4], d: usize, out: &mut [i64]) {
        let ks = ws.map(|w| _mm256_set1_epi64x(i64::from(w)));
        let op = out.as_mut_ptr();
        let mut c = 0;
        // SAFETY (for the block): every index is below `d`.
        unsafe {
            while c + 4 <= d {
                let mut o = _mm256_loadu_si256(op.add(c).cast());
                for (r, k) in rows.iter().zip(ks) {
                    o = _mm256_add_epi64(o, _mm256_mul_epi32(_mm256_cvtepi16_epi64(_mm_loadl_epi64(r.add(c).cast())), k));
                }
                _mm256_storeu_si256(op.add(c).cast(), o);
                c += 4;
            }
            while c < d {
                for (r, &w) in rows.iter().zip(ws) {
                    *op.add(c) = (*op.add(c)).wrapping_add(i64::from(w) * i64::from(*r.add(c)));
                }
                c += 1;
            }
        }
    }
}

/// Index of the first maximum.
pub fn argmax(x: &[i64]) -> Option<usize> {
    let mut best: Option<(usize, i64)> = None;
    for (i, &v) in x.iter().enumerate() {
        if best.is_none_or(|(_, b)| v > b) {
            best = Some((i, v));
        }
    }
    best.map(|b| b.0)
}
