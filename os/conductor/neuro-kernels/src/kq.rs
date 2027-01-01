// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The K-quant weights of llama.cpp's `Q4_K_M` files (`Q4_K` and `Q6_K`), integer only: the scalar reference.
//!
//! Neuro's doc 59 found that both models pass their gates at `Q4_K_M` (about 60% of the `Q8_0` bytes). Such a
//! file holds two tensor types, both in super-blocks of 256 weights, read here exactly as llama.cpp stores them:
//!
//! **`Q4_K`**, 144 bytes: binary16 `d`, binary16 `dmin`, 12 bytes holding eight 6-bit scales and eight 6-bit
//! minimums, then 128 bytes of 4-bit values. Eight sub-blocks of 32 weights; `w = d · sc · q − dmin · m` with
//! `q` in 0..=15.
//!
//! **`Q6_K`**, 210 bytes: 128 bytes of low nibbles, 64 bytes of high bit pairs, sixteen signed 8-bit scales,
//! then binary16 `d`. Sixteen sub-blocks of 16 weights; `w = d · sc · (q − 32)` with `q` in 0..=63.
//!
//! **Activations** are the ones [`q8`](crate::q8) uses ([`Act`]: per block of 32 columns, signed bytes and a
//! scale `cm · 2^ce`). A block of 32 activations is one `Q4_K` sub-block or two `Q6_K` sub-blocks, so nothing
//! about the activations changes with the weight format.
//!
//! **One output row** is a sum of exact integer terms on a per-call grid, as in `q8`:
//! - `Q4_K`, per block: `dot(q, x) · sc · md · cm · 2^(ce − sd)` minus `sum(x) · m · mm · cm · 2^(ce − sm)`,
//!   where `d = md · 2^-sd` and `dmin = mm · 2^-sm`. The second term needs only the block's sum of activations.
//! - `Q6_K`, per block: `(sc0 · dot0 + sc1 · dot1) · md · cm · 2^(ce − sd)`.
//!
//! Each term is below 2^49 (`Q4_K`) or 2^51 (`Q6_K`) before its shift, is placed on the grid with one rounding
//! (half up) and summed in an `i64`. The grid leaves room for every term of the row, so the sum cannot
//! overflow for any input whose `wexp` is the matrix's own ([`wexp`]).
//!
//! The `*_scalar` functions are the reference. Their reading of the two layouts is tested against llama.cpp's
//! own decoder (`gguf-py`) on generated blocks.
//!
//! **NEON** ([`row`], [`matvec`], [`matvec_multi`], [`matvec_rows`] with a NEON [`Simd`](crate::Simd)): the
//! dot products and the activation sums come from SDOT on the GGUF bytes as they are (nibbles split, bit pairs
//! joined in registers); the scales and the grid terms are the reference's own code. A dot product is an exact
//! integer either way, so every value is the reference's bit for bit. Rows go four at a time so that one read
//! of the activations serves four rows. No packed layout.

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
use crate::dot::of_set;
use crate::q8::{act_ok, eb, finish, half_parts, rshift_round_128, Act, MAX_BATCH, MAX_COLS, QK};
use crate::Simd;

/// Weights per super-block.
pub const KB: usize = 256;
/// Activation blocks (of [`QK`] columns) per super-block.
pub(crate) const SUBS: usize = KB / QK;
/// Bytes per super-block.
pub const Q4K_BYTES: usize = 144;
pub const Q6K_BYTES: usize = 210;

/// The two tensor types of a `Q4_K_M` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kq {
    Q4K,
    Q6K,
}

impl Kq {
    pub const fn block_bytes(self) -> usize {
        match self {
            Kq::Q4K => Q4K_BYTES,
            Kq::Q6K => Q6K_BYTES,
        }
    }

    /// Bytes of one row of `cols` columns (`cols` a multiple of 256).
    pub const fn row_bytes(self, cols: usize) -> usize {
        cols / KB * self.block_bytes()
    }

    /// Grid headroom: 62 bits, less the size of one term, less one bit where a block gives two terms.
    pub(crate) const fn l_base(self) -> i32 {
        match self {
            Kq::Q4K => 12,
            Kq::Q6K => 11,
        }
    }
}

/// One `Q4_K` super-block, split into its fields.
struct Q4<'a> {
    d: (i32, i32),
    dmin: (i32, i32),
    scales: &'a [u8; 12],
    qs: &'a [u8; 128],
}

impl<'a> Q4<'a> {
    fn new(b: &'a [u8]) -> Option<Self> {
        let (head, rest) = b.split_first_chunk::<4>()?;
        let (scales, rest) = rest.split_first_chunk::<12>()?;
        let qs: &[u8; 128] = rest.try_into().ok()?;
        let [d0, d1, m0, m1] = *head;
        Some(Self { d: half_parts(u16::from_le_bytes([d0, d1])), dmin: half_parts(u16::from_le_bytes([m0, m1])), scales, qs })
    }

    /// The 6-bit scale and minimum of sub-block `j` (0..8), as llama.cpp's `get_scale_min_k4`.
    fn scale_min(&self, j: usize) -> (i32, i32) {
        let s = self.scales;
        let at = |i: usize| s.get(i).copied().unwrap_or(0);
        let (sc, m) = if j < 4 { (at(j) & 63, at(j + 4) & 63) } else { ((at(j + 4) & 0x0f) | ((at(j - 4) >> 6) << 4), (at(j + 4) >> 4) | ((at(j) >> 6) << 4)) };
        (i32::from(sc), i32::from(m))
    }

    /// The 32 values (0..=15) of sub-block `j`: the low nibbles of one 32-byte run, then its high nibbles.
    fn values(&self, j: usize) -> impl Iterator<Item = i32> + '_ {
        let run = self.qs.get(32 * (j / 2)..32 * (j / 2) + 32).unwrap_or(&[]);
        let high = j % 2 == 1;
        run.iter().map(move |&b| i32::from(if high { b >> 4 } else { b & 0x0f }))
    }
}

/// One `Q6_K` super-block, split into its fields.
struct Q6<'a> {
    ql: &'a [u8; 128],
    qh: &'a [u8; 64],
    scales: &'a [u8; 16],
    d: (i32, i32),
}

impl<'a> Q6<'a> {
    fn new(b: &'a [u8]) -> Option<Self> {
        let (ql, rest) = b.split_first_chunk::<128>()?;
        let (qh, rest) = rest.split_first_chunk::<64>()?;
        let (scales, rest) = rest.split_first_chunk::<16>()?;
        let [d0, d1] = *<&[u8; 2]>::try_from(rest).ok()?;
        Some(Self { ql, qh, scales, d: half_parts(u16::from_le_bytes([d0, d1])) })
    }

    /// The two signed scales of the 32 weights of group `g` (0..8): its first and its second 16.
    fn scales(&self, g: usize) -> (i32, i32) {
        let at = |i: usize| i32::from(self.scales.get(i).copied().unwrap_or(0) as i8);
        (at(2 * g), at(2 * g + 1))
    }

    /// The 32 values (−32..=31) of group `g`, as llama.cpp's `dequantize_row_q6_K` lays them out: per half of
    /// the super-block, the low nibbles of two 32-byte runs and then their high nibbles, each joined with one
    /// bit pair of the half's 32 `qh` bytes.
    fn values(&self, g: usize) -> impl Iterator<Item = i32> + '_ {
        let (half, part) = (g / 4, g % 4);
        let lo = 64 * half + 32 * (part % 2);
        let ql = self.ql.get(lo..lo + 32).unwrap_or(&[]);
        let qh = self.qh.get(32 * half..32 * half + 32).unwrap_or(&[]);
        ql.iter().zip(qh).map(move |(&l, &h)| {
            let nib = if part >= 2 { l >> 4 } else { l & 0x0f };
            i32::from(nib | (((h >> (2 * part)) & 3) << 4)) - 32
        })
    }
}

/// Largest weight exponent of a matrix of type `kind` (the `−shift` of a non-zero binary16 scale); −25 if every
/// scale is 0. Computed once at admission and passed to every product.
pub fn wexp(kind: Kq, w: &[u8]) -> i32 {
    let up = |m: i32, (mant, s): (i32, i32)| if mant == 0 { m } else { m.max(-s) };
    w.chunks_exact(kind.block_bytes()).fold(-25, |m, b| match kind {
        Kq::Q4K => Q4::new(b).map_or(m, |q| up(up(m, q.d), q.dmin)),
        Kq::Q6K => Q6::new(b).map_or(m, |q| up(m, q.d)),
    })
}

/// True if every binary16 scale in `w` is finite. An admission-time check, as `q8::scales_finite`.
pub fn scales_finite(kind: Kq, w: &[u8]) -> bool {
    let finite = |lo: Option<&u8>, hi: Option<&u8>| matches!((lo, hi), (Some(lo), Some(hi)) if (u16::from_le_bytes([*lo, *hi]) >> 10) & 0x1f != 31);
    w.len() % kind.block_bytes() == 0
        && w.chunks_exact(kind.block_bytes()).all(|b| match kind {
            Kq::Q4K => finite(b.first(), b.get(1)) && finite(b.get(2), b.get(3)),
            Kq::Q6K => finite(b.get(208), b.get(209)),
        })
}

/// The grid exponent for one call: `q8::grid` with this format's headroom.
pub fn grid(kind: Kq, x: &Act, wexp: i32) -> i32 {
    let wexp = wexp.clamp(-25, 5);
    let blocks = x.scale.len().max(1);
    let l = kind.l_base() - (usize::BITS - (blocks - 1).leading_zeros()) as i32;
    match x.scale.iter().filter(|s| s.0 != 0).map(|s| s.1).max() {
        Some(ce_max) => l - ce_max - wexp,
        None => 0,
    }
}

/// One term on the grid: `round_half_up(p · cm · 2^s)`. `|p| < 2^35` and `0 ≤ cm < 2^16`, so the product is
/// exact; the wrapping forms never wrap for a matrix whose `wexp` is its own.
#[inline(always)]
fn term(p: i64, cm: i32, s: i32) -> i64 {
    let t = p.wrapping_mul(i64::from(cm));
    if s >= 0 {
        t.wrapping_shl(s.min(63) as u32)
    } else if s <= -64 {
        0
    } else {
        let n = (-s) as u32;
        t.wrapping_add(1i64 << (n - 1)) >> n
    }
}

/// The two grid terms of one `Q4_K` sub-block: the weights' part less the minimum's part.
#[inline(always)]
fn q4_terms(q: &Q4, j: usize, dot: i32, sum: i32, cm: i32, ek: i32) -> i64 {
    let (sc, m) = q.scale_min(j);
    // |dot| ≤ 60,960, sc ≤ 63, |md| ≤ 2,047: below 2^33. |sum| ≤ 4,064: below 2^29.
    let a = term(i64::from(dot) * i64::from(sc) * i64::from(q.d.0), cm, ek - q.d.1);
    let c = term(i64::from(sum) * i64::from(m) * i64::from(q.dmin.0), cm, ek - q.dmin.1);
    a.wrapping_sub(c)
}

/// The grid term of one `Q6_K` group of 32: its two halves' dot products under their own scales.
#[inline(always)]
fn q6_term(q: &Q6, g: usize, d0: i32, d1: i32, cm: i32, ek: i32) -> i64 {
    let (s0, s1) = q.scales(g);
    // |d0|, |d1| ≤ 65,024, |sc| ≤ 128: the sum is below 2^24; with |md| ≤ 2,047 below 2^35.
    term(i64::from(s0 * d0 + s1 * d1) * i64::from(q.d.0), cm, ek - q.d.1)
}

fn fits(kind: Kq, w: &[u8], x: &Act) -> bool {
    let n = x.q.len();
    act_ok(x) && n % KB == 0 && n <= MAX_COLS && w.len() == kind.row_bytes(n)
}

/// The grid terms of one super-block (`b`: its bytes; `xq`, `xs`: its 256 activations and 8 scales), summed.
pub(crate) fn block_k(kind: Kq, b: &[u8], xq: &[i8], xs: &[(i32, i32)], k: i32) -> i64 {
    let mut acc: i64 = 0;
    match kind {
        Kq::Q4K => {
            let Some(q) = Q4::new(b) else { return 0 };
            for (j, (xb, &(cm, e))) in xq.chunks_exact(QK).zip(xs).enumerate() {
                let dot: i32 = q.values(j).zip(xb).map(|(v, &a)| v * i32::from(a)).sum();
                let sum: i32 = xb.iter().map(|&a| i32::from(a)).sum();
                acc = acc.wrapping_add(q4_terms(&q, j, dot, sum, cm, eb(e, k)));
            }
        }
        Kq::Q6K => {
            let Some(q) = Q6::new(b) else { return 0 };
            for (g, (xb, &(cm, e))) in xq.chunks_exact(QK).zip(xs).enumerate() {
                let (mut d0, mut d1) = (0i32, 0i32);
                for (i, (v, &a)) in q.values(g).zip(xb).enumerate() {
                    if i < 16 {
                        d0 += v * i32::from(a);
                    } else {
                        d1 += v * i32::from(a);
                    }
                }
                acc = acc.wrapping_add(q6_term(&q, g, d0, d1, cm, eb(e, k)));
            }
        }
    }
    acc
}

fn row_k(kind: Kq, w: &[u8], x: &Act, k: i32) -> i64 {
    let supers = w.chunks_exact(kind.block_bytes()).zip(x.q.chunks_exact(KB).zip(x.scale.chunks_exact(SUBS)));
    finish(supers.fold(0i64, |acc, (b, (xq, xs))| acc.wrapping_add(block_k(kind, b, xq, xs, k))), k)
}

/// Reference: one row of type `kind` times quantised activations, in the activations' unit. `wexp` is the
/// matrix's ([`wexp`]). None if the lengths do not fit (`cols` a multiple of 256, one row of bytes).
pub fn row_scalar(kind: Kq, w: &[u8], x: &Act, wexp: i32) -> Option<i64> {
    fits(kind, w, x).then(|| row_k(kind, w, x, grid(kind, x, wexp)))
}

/// A whole matrix (`rows` consecutive rows): `sink(row, value)` for each row. Returns false (calling nothing)
/// if the lengths do not fit.
pub fn matvec_scalar(kind: Kq, w: &[u8], rows: usize, x: &Act, wexp: i32, mut sink: impl FnMut(usize, i64)) -> bool {
    let rb = kind.row_bytes(x.q.len());
    if rb == 0 || rows.checked_mul(rb) != Some(w.len()) || !fits(kind, w.get(..rb).unwrap_or(&[]), x) {
        return false;
    }
    let k = grid(kind, x, wexp);
    for (r, wr) in w.chunks_exact(rb).enumerate() {
        sink(r, row_k(kind, wr, x, k));
    }
    true
}

/// Only the rows in `list` (ascending, each below `rows`): `sink(row, value)`, each value equal to what
/// [`matvec_scalar`] gives for that row. Returns false (calling nothing) if the lengths or the list do not fit.
pub fn matvec_rows_scalar(kind: Kq, w: &[u8], rows: usize, x: &Act, wexp: i32, list: &[u32], mut sink: impl FnMut(usize, i64)) -> bool {
    let rb = kind.row_bytes(x.q.len());
    let ordered = list.windows(2).all(|p| matches!(p, [a, b] if a < b)) && list.last().is_none_or(|&r| (r as usize) < rows);
    if rb == 0 || rows.checked_mul(rb) != Some(w.len()) || !fits(kind, w.get(..rb).unwrap_or(&[]), x) || !ordered {
        return false;
    }
    let k = grid(kind, x, wexp);
    for &r in list {
        let r = r as usize;
        if let Some(wr) = w.get(r * rb..(r + 1) * rb) {
            sink(r, row_k(kind, wr, x, k));
        }
    }
    true
}

/// Up to four consecutive rows (`w` holds `out.len()` rows of `rb` bytes) on grid `k`.
fn rows_k(simd: Simd, kind: Kq, w: &[u8], rb: usize, x: &Act, k: i32, out: &mut [i64]) {
    if simd.is_neon() {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            // SAFETY: every caller checked `fits` for one row and that `w` holds `out.len()` rows of `rb`
            // bytes (asserted again below); the token carries the CPU promise.
            if w.len() == out.len() * rb {
                unsafe {
                    match kind {
                        Kq::Q4K => of_set!(simd, rows_q4k(w.as_ptr(), rb, x, k, out)),
                        Kq::Q6K => of_set!(simd, rows_q6k(w.as_ptr(), rb, x, k, out)),
                    }
                };
                return;
            }
        }
    }
    for (o, wr) in out.iter_mut().zip(w.chunks_exact(rb)) {
        *o = row_k(kind, wr, x, k);
    }
}

/// One row with the selected implementation. Same contract and bit-identical result as [`row_scalar`].
pub fn row(simd: Simd, kind: Kq, w: &[u8], x: &Act, wexp: i32) -> Option<i64> {
    if !fits(kind, w, x) {
        return None;
    }
    let mut o = [0i64; 1];
    rows_k(simd, kind, w, w.len(), x, grid(kind, x, wexp), &mut o);
    let [v] = o;
    Some(v)
}

/// A whole matrix with the selected implementation; bit-identical to [`matvec_scalar`].
pub fn matvec(simd: Simd, kind: Kq, w: &[u8], rows: usize, x: &Act, wexp: i32, mut sink: impl FnMut(usize, i64)) -> bool {
    matvec_multi(simd, kind, w, rows, core::slice::from_ref(x), wexp, |_, r, v| sink(r, v))
}

/// Several activation vectors against one matrix: `sink(column, row, value)`. Each column is bit-identical to
/// [`matvec_scalar`] on it. Rows go in groups of four and each group serves every column while it is in cache,
/// so the matrix is read once per call. Returns false (calling nothing) if the lengths do not fit.
pub fn matvec_multi(simd: Simd, kind: Kq, w: &[u8], rows: usize, xs: &[Act], wexp: i32, mut sink: impl FnMut(usize, usize, i64)) -> bool {
    let Some(x0) = xs.first() else { return false };
    let rb = kind.row_bytes(x0.q.len());
    if rb == 0 || xs.len() > MAX_BATCH || rows.checked_mul(rb) != Some(w.len()) || xs.iter().any(|x| x.q.len() != x0.q.len() || !fits(kind, w.get(..rb).unwrap_or(&[]), x)) {
        return false;
    }
    let mut ks = [0i32; MAX_BATCH];
    for (k, x) in ks.iter_mut().zip(xs) {
        *k = grid(kind, x, wexp);
    }
    let mut r = 0usize;
    for g in w.chunks(4 * rb) {
        let n = g.len() / rb;
        for (j, (x, &k)) in xs.iter().zip(&ks).enumerate() {
            let mut o = [0i64; 4];
            if let Some(o) = o.get_mut(..n) {
                rows_k(simd, kind, g, rb, x, k, o);
                for (l, v) in o.iter().enumerate() {
                    sink(j, r + l, *v);
                }
            }
        }
        r += n;
    }
    true
}

/// Only the rows in `list` (ascending) with the selected implementation; bit-identical to
/// [`matvec_rows_scalar`].
#[allow(clippy::too_many_arguments)]
pub fn matvec_rows(simd: Simd, kind: Kq, w: &[u8], rows: usize, x: &Act, wexp: i32, list: &[u32], mut sink: impl FnMut(usize, i64)) -> bool {
    let rb = kind.row_bytes(x.q.len());
    let ordered = list.windows(2).all(|p| matches!(p, [a, b] if a < b)) && list.last().is_none_or(|&r| (r as usize) < rows);
    if rb == 0 || rows.checked_mul(rb) != Some(w.len()) || !fits(kind, w.get(..rb).unwrap_or(&[]), x) || !ordered {
        return false;
    }
    let k = grid(kind, x, wexp);
    for &r in list {
        let r = r as usize;
        if let Some(wr) = w.get(r * rb..(r + 1) * rb) {
            let mut o = [0i64; 1];
            rows_k(simd, kind, wr, rb, x, k, &mut o);
            let [v] = o;
            sink(r, v);
        }
    }
    true
}

/// Dequantise one row into fixed point with `frac` fraction bits (the embedding lookup), each value rounded
/// once, half away from zero. Returns false (changing nothing) if the lengths do not fit or `frac > 40`.
pub fn dequant_row(kind: Kq, w: &[u8], frac: u32, out: &mut [i64]) -> bool {
    if out.len() % KB != 0 || w.len() != kind.row_bytes(out.len()) || frac > 40 {
        return false;
    }
    let place = |v: i128, e: i32| (if e >= 0 { v << e.min(100) } else { rshift_round_128(v, (-e).min(126) as u32) }) as i64;
    for (b, ob) in w.chunks_exact(kind.block_bytes()).zip(out.chunks_exact_mut(KB)) {
        match kind {
            Kq::Q4K => {
                let Some(q) = Q4::new(b) else { return false };
                // d · sc · q − dmin · m on the finer of the two binary exponents, exactly, then one rounding.
                let s = q.d.1.max(q.dmin.1);
                for (j, sub) in ob.chunks_exact_mut(QK).enumerate() {
                    let (sc, m) = q.scale_min(j);
                    let c = (i128::from(m) * i128::from(q.dmin.0)) << (s - q.dmin.1);
                    for (o, v) in sub.iter_mut().zip(q.values(j)) {
                        let a = (i128::from(v) * i128::from(sc) * i128::from(q.d.0)) << (s - q.d.1);
                        *o = place(a - c, frac as i32 - s);
                    }
                }
            }
            Kq::Q6K => {
                let Some(q) = Q6::new(b) else { return false };
                for (g, sub) in ob.chunks_exact_mut(QK).enumerate() {
                    let (s0, s1) = q.scales(g);
                    for (i, (o, v)) in sub.iter_mut().zip(q.values(g)).enumerate() {
                        let sc = if i < 16 { s0 } else { s1 };
                        *o = place(i128::from(v) * i128::from(sc) * i128::from(q.d.0), frac as i32 - q.d.1);
                    }
                }
            }
        }
    }
    true
}

/// The kernels, written once and built for each of the two instruction sets of [`crate::dot`].
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
macro_rules! kernels {
($set:ident, $features:tt) => {
mod $set {
    use super::*;
    use core::arch::aarch64::*;
    use crate::dot::$set::{small, small2};

    /// Sum of the four lanes of `sdot(a, x) + sdot(b, y)`.
    #[inline(always)]
    unsafe fn dot2(a: int8x16_t, x: int8x16_t, b: int8x16_t, y: int8x16_t) -> i32 {
        vaddvq_s32(small2(vdupq_n_s32(0), a, x, b, y))
    }

    /// `out.len()` (1..=4) `Q4_K` rows at `w`, `w + rb`, ...
    ///
    /// # Safety
    /// `w` points at `out.len() * rb` readable bytes, `rb == Q4K.row_bytes(x.q.len())`, `act_ok(x)` holds with
    /// `x.q.len()` a multiple of 256, and the CPU has the features of this set with FP/SIMD enabled.
    #[target_feature(enable = $features)]
    pub unsafe fn rows_q4k(w: *const u8, rb: usize, x: &Act, k: i32, out: &mut [i64]) {
        let n = out.len().min(4);
        let m4 = vdupq_n_u8(0x0f);
        let ones = vdupq_n_s8(1);
        let mut acc = [0i64; 4];
        let mut xp = x.q.as_ptr();
        for s in 0..x.q.len() / KB {
            // The rows' headers for this super-block, decoded once.
            let mut heads: [Option<Q4>; 4] = [None, None, None, None];
            for (r, h) in heads.iter_mut().enumerate().take(n) {
                *h = Q4::new(core::slice::from_raw_parts(w.add(r * rb + s * Q4K_BYTES), Q4K_BYTES));
            }
            // Each 32-byte run of values holds two sub-blocks: its low nibbles and its high nibbles.
            for run in 0..4 {
                let (x0, x1, x2, x3) = (vld1q_s8(xp), vld1q_s8(xp.add(16)), vld1q_s8(xp.add(32)), vld1q_s8(xp.add(48)));
                let (sum_lo, sum_hi) = (dot2(ones, x0, ones, x1), dot2(ones, x2, ones, x3));
                let (j, b) = (2 * run, SUBS * s + 2 * run);
                let ((cm0, e0), (cm1, e1)) = (*x.scale.get_unchecked(b), *x.scale.get_unchecked(b + 1));
                for (r, (a, q)) in acc.iter_mut().zip(&heads).enumerate().take(n) {
                    let p = w.add(r * rb + s * Q4K_BYTES);
                    let Some(q) = q else { continue };
                    let (v0, v1) = (vld1q_u8(p.add(16 + 32 * run)), vld1q_u8(p.add(32 + 32 * run)));
                    let lo = dot2(vreinterpretq_s8_u8(vandq_u8(v0, m4)), x0, vreinterpretq_s8_u8(vandq_u8(v1, m4)), x1);
                    let hi = dot2(vreinterpretq_s8_u8(vshrq_n_u8::<4>(v0)), x2, vreinterpretq_s8_u8(vshrq_n_u8::<4>(v1)), x3);
                    *a = a.wrapping_add(q4_terms(q, j, lo, sum_lo, cm0, eb(e0, k))).wrapping_add(q4_terms(q, j + 1, hi, sum_hi, cm1, eb(e1, k)));
                }
                xp = xp.add(2 * QK);
            }
        }
        for (o, a) in out.iter_mut().zip(acc) {
            *o = finish(a, k);
        }
    }

    /// `out.len()` (1..=4) `Q6_K` rows at `w`, `w + rb`, ...
    ///
    /// # Safety
    /// As [`rows_q4k`], with `rb == Q6K.row_bytes(x.q.len())`.
    #[target_feature(enable = $features)]
    pub unsafe fn rows_q6k(w: *const u8, rb: usize, x: &Act, k: i32, out: &mut [i64]) {
        let n = out.len().min(4);
        let m4 = vdupq_n_u8(0x0f);
        let m2 = vdupq_n_u8(3);
        let off = vdupq_n_u8(32);
        let mut acc = [0i64; 4];
        let mut xp = x.q.as_ptr();
        // A 6-bit value less 32, as a signed byte: low nibble, and two bits of `h` (already at bits 0..2).
        let join = |nib: uint8x16_t, h: uint8x16_t| vreinterpretq_s8_u8(vsubq_u8(vorrq_u8(nib, vshlq_n_u8::<4>(vandq_u8(h, m2))), off));
        for s in 0..x.q.len() / KB {
            // Each half of a super-block: 64 bytes of nibbles and 32 bytes of bit pairs give four groups of 32.
            let mut heads: [Option<Q6>; 4] = [None, None, None, None];
            for (r, h) in heads.iter_mut().enumerate().take(n) {
                *h = Q6::new(core::slice::from_raw_parts(w.add(r * rb + s * Q6K_BYTES), Q6K_BYTES));
            }
            for half in 0..2 {
                let mut xv = [vdupq_n_s8(0); 8];
                for (i, v) in xv.iter_mut().enumerate() {
                    *v = vld1q_s8(xp.add(16 * i));
                }
                for (r, (a, q)) in acc.iter_mut().zip(&heads).enumerate().take(n) {
                    let p = w.add(r * rb + s * Q6K_BYTES);
                    let Some(q) = q else { continue };
                    let ql = p.add(64 * half);
                    let qh = p.add(128 + 32 * half);
                    // Columns 0..16 and 16..32 of every group come from the first and second 16 bytes of a run.
                    let (a0, a1, b0, b1) = (vld1q_u8(ql), vld1q_u8(ql.add(16)), vld1q_u8(ql.add(32)), vld1q_u8(ql.add(48)));
                    let (h0, h1) = (vld1q_u8(qh), vld1q_u8(qh.add(16)));
                    let groups = [
                        (join(vandq_u8(a0, m4), h0), join(vandq_u8(a1, m4), h1)),
                        (join(vandq_u8(b0, m4), vshrq_n_u8::<2>(h0)), join(vandq_u8(b1, m4), vshrq_n_u8::<2>(h1))),
                        (join(vshrq_n_u8::<4>(a0), vshrq_n_u8::<4>(h0)), join(vshrq_n_u8::<4>(a1), vshrq_n_u8::<4>(h1))),
                        (join(vshrq_n_u8::<4>(b0), vshrq_n_u8::<6>(h0)), join(vshrq_n_u8::<4>(b1), vshrq_n_u8::<6>(h1))),
                    ];
                    for (part, (g0, g1)) in groups.into_iter().enumerate() {
                        let g = 4 * half + part;
                        let (cm, e) = *x.scale.get_unchecked(SUBS * s + g);
                        let zero = vdupq_n_s32(0);
                        let d0 = vaddvq_s32(small(zero, g0, *xv.get_unchecked(2 * part)));
                        let d1 = vaddvq_s32(small(zero, g1, *xv.get_unchecked(2 * part + 1)));
                        *a = a.wrapping_add(q6_term(q, g, d0, d1, cm, eb(e, k)));
                    }
                }
                xp = xp.add(4 * QK);
            }
        }
        for (o, a) in out.iter_mut().zip(acc) {
            *o = finish(a, k);
        }
    }
}
};
}
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
kernels!(neon, "neon,dotprod");
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
kernels!(plain, "neon");
