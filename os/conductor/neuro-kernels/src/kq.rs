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
//! This module is the reference: no SIMD form and no packed layout yet. Its reading of the two layouts is
//! tested against llama.cpp's own decoder (`gguf-py`) on generated blocks.

use crate::q8::{act_ok, eb, finish, half_parts, rshift_round_128, Act, MAX_COLS, QK};

/// Weights per super-block.
pub const KB: usize = 256;
/// Activation blocks (of [`QK`] columns) per super-block.
const SUBS: usize = KB / QK;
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
    const fn l_base(self) -> i32 {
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

fn fits(kind: Kq, w: &[u8], x: &Act) -> bool {
    let n = x.q.len();
    act_ok(x) && n % KB == 0 && n <= MAX_COLS && w.len() == kind.row_bytes(n)
}

fn row_k(kind: Kq, w: &[u8], x: &Act, k: i32) -> i64 {
    let mut acc: i64 = 0;
    let supers = w.chunks_exact(kind.block_bytes()).zip(x.q.chunks_exact(KB).zip(x.scale.chunks_exact(SUBS)));
    for (b, (xq, xs)) in supers {
        match kind {
            Kq::Q4K => {
                let Some(q) = Q4::new(b) else { continue };
                for (j, (xb, &(cm, e))) in xq.chunks_exact(QK).zip(xs).enumerate() {
                    let (sc, m) = q.scale_min(j);
                    let dot: i32 = q.values(j).zip(xb).map(|(v, &a)| v * i32::from(a)).sum();
                    let sum: i32 = xb.iter().map(|&a| i32::from(a)).sum();
                    let ek = eb(e, k);
                    // |dot| ≤ 60,960, sc ≤ 63, |md| ≤ 2,047: below 2^33. |sum| ≤ 4,064: below 2^29.
                    let a = term(i64::from(dot) * i64::from(sc) * i64::from(q.d.0), cm, ek - q.d.1);
                    let c = term(i64::from(sum) * i64::from(m) * i64::from(q.dmin.0), cm, ek - q.dmin.1);
                    acc = acc.wrapping_add(a).wrapping_sub(c);
                }
            }
            Kq::Q6K => {
                let Some(q) = Q6::new(b) else { continue };
                for (g, (xb, &(cm, e))) in xq.chunks_exact(QK).zip(xs).enumerate() {
                    let (s0, s1) = q.scales(g);
                    let (mut d0, mut d1) = (0i32, 0i32);
                    for (i, (v, &a)) in q.values(g).zip(xb).enumerate() {
                        if i < 16 {
                            d0 += v * i32::from(a);
                        } else {
                            d1 += v * i32::from(a);
                        }
                    }
                    // |d0|, |d1| ≤ 65,024, |sc| ≤ 128: the sum is below 2^24; with |md| ≤ 2,047 below 2^35.
                    let p = i64::from(s0 * d0 + s1 * d1) * i64::from(q.d.0);
                    acc = acc.wrapping_add(term(p, cm, eb(e, k) - q.d.1));
                }
            }
        }
    }
    finish(acc, k)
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
