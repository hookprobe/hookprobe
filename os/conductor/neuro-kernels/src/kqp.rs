// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The packed layout of `Q4_K` and `Q6_K` matrices: the same weights as [`kq`](crate::kq), the same numbers bit
//! for bit, laid out so that four rows share one read of the activations and the scale arithmetic is vector code.
//!
//! Rows go in groups of four (the last group padded with zero rows). A group is one record per super-block of
//! 256 columns, every field at a fixed offset, every record a multiple of 16 bytes:
//!
//! **`Q4_K`, 608 bytes** (GGUF: 576 for the same four blocks, +5.6%):
//! ```text
//!   0  i16 md[4]     8  i16 ed[4]      d    = md · 2^ed      (one per row)
//!  16  i16 mm[4]    24  i16 em[4]      dmin = mm · 2^em
//!  32  four pairs of sub-blocks, 144 bytes each:
//!        u8 sc[2][4]   the 6-bit scales of the pair's two sub-blocks, per row
//!        u8 m[2][4]    their 6-bit minimums
//!        4 × 32 bytes  each row's 64 values, as in GGUF (low nibbles: first sub-block, high: second)
//! ```
//! **`Q6_K`, 848 bytes** (GGUF: 840, +1%):
//! ```text
//!   0  i16 md[4]     8  i16 ed[4]      d = md · 2^ed
//!  16  two halves of 128 columns, 416 bytes each:
//!        i8 sc[4][2][4]   for each of the half's four groups of 32: the scales of its two 16s, per row
//!        4 × 96 bytes     each row's 64 bytes of nibbles and 32 bytes of bit pairs, as in GGUF
//! ```
//! Scales are stored decoded (`q8`'s canonical mantissa and exponent, −0 kept apart); values are not touched.
//! The packing is lossless: [`unpack_row`] returns the GGUF bytes exactly, so a packed model can be checked
//! against the GGUF file's hash.
//!
//! **Arithmetic.** A term of [`kq`](crate::kq) is a product of integers followed by one rounding shift. The
//! scalar form here unpacks a super-block and calls `kq`'s own code. The NEON form groups the same product as
//! `(dot · sc) · (md · cm)`: both factors fit 32 bits (below 2^22 and 2^27; `Q6_K`: 2^24 and 2^27; the minimum's
//! term: `(sum · cm) · (m · mm)`, 2^28 and 2^17), the 64-bit product is exact, and `SRSHL` is the reference's
//! rounding. So the packed layout, scalar or NEON, gives `kq::row_scalar`'s value for every row.

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
use crate::dot::of_set;
use crate::kq::{self, block_k, Kq, KB, Q4K_BYTES, Q6K_BYTES, SUBS};
use crate::q8::{act_ok, finish, half_pack, half_unpack, Act, MAX_BATCH, MAX_COLS};
use crate::Simd;

/// Bytes of one group record (four rows of one super-block).
pub const G4: usize = 608;
pub const G6: usize = 848;
const PAIR: usize = 144;
const HALF: usize = 416;

pub const fn group_bytes(kind: Kq) -> usize {
    match kind {
        Kq::Q4K => G4,
        Kq::Q6K => G6,
    }
}

/// Bytes of a packed matrix (rows padded to a multiple of four; `cols` a multiple of 256).
pub const fn packed_bytes(kind: Kq, rows: usize, cols: usize) -> usize {
    rows.div_ceil(4) * (cols / KB) * group_bytes(kind)
}

fn rd16(b: &[u8], i: usize) -> i16 {
    match b.get(i..i + 2) {
        Some([x, y]) => i16::from_le_bytes([*x, *y]),
        _ => 0,
    }
}

fn put(b: &mut [u8], at: usize, src: &[u8]) {
    if let Some(d) = b.get_mut(at..at + src.len()) {
        d.copy_from_slice(src);
    }
}

fn put_half(rec: &mut [u8], m_at: usize, e_at: usize, bits: u16) {
    let (m, e) = half_pack(bits);
    put(rec, m_at, &m.to_le_bytes());
    put(rec, e_at, &e.to_le_bytes());
}

/// Write GGUF super-block `b` (or zero weights for a padding row) into lane `lane` of record `rec`.
fn pack_block(kind: Kq, b: Option<&[u8]>, lane: usize, rec: &mut [u8]) {
    match kind {
        Kq::Q4K => {
            let zero = [0u8; Q4K_BYTES];
            let b = b.unwrap_or(&zero);
            let at = |i: usize| b.get(i).copied().unwrap_or(0);
            put_half(rec, 2 * lane, 8 + 2 * lane, u16::from_le_bytes([at(0), at(1)]));
            put_half(rec, 16 + 2 * lane, 24 + 2 * lane, u16::from_le_bytes([at(2), at(3)]));
            for j in 0..8 {
                // llama.cpp's get_scale_min_k4.
                let (sc, m) = if j < 4 { (at(4 + j) & 63, at(8 + j) & 63) } else { ((at(8 + j) & 0x0f) | ((at(j) >> 6) << 4), (at(8 + j) >> 4) | ((at(4 + j) >> 6) << 4)) };
                let base = 32 + PAIR * (j / 2);
                put(rec, base + 4 * (j % 2) + lane, &[sc]);
                put(rec, base + 8 + 4 * (j % 2) + lane, &[m]);
            }
            for pair in 0..4 {
                put(rec, 32 + PAIR * pair + 16 + 32 * lane, b.get(16 + 32 * pair..48 + 32 * pair).unwrap_or(&[]));
            }
        }
        Kq::Q6K => {
            let zero = [0u8; Q6K_BYTES];
            let b = b.unwrap_or(&zero);
            let at = |i: usize| b.get(i).copied().unwrap_or(0);
            put_half(rec, 2 * lane, 8 + 2 * lane, u16::from_le_bytes([at(208), at(209)]));
            for half in 0..2 {
                let base = 16 + HALF * half;
                for g in 0..4 {
                    for sub in 0..2 {
                        put(rec, base + 8 * g + 4 * sub + lane, &[at(192 + 8 * half + 2 * g + sub)]);
                    }
                }
                put(rec, base + 32 + 96 * lane, b.get(64 * half..64 * half + 64).unwrap_or(&[]));
                put(rec, base + 32 + 96 * lane + 64, b.get(128 + 32 * half..160 + 32 * half).unwrap_or(&[]));
            }
        }
    }
}

/// The GGUF super-block of lane `lane` of record `rec`, exactly. False if a scale is not canonical or a 6-bit
/// field is out of range (nothing [`pack`] writes).
fn unpack_block(kind: Kq, rec: &[u8], lane: usize, out: &mut [u8]) -> bool {
    let at = |i: usize| rec.get(i).copied().unwrap_or(0);
    let half_at = |m_at: usize, e_at: usize| half_unpack(rd16(rec, m_at), rd16(rec, e_at));
    match kind {
        Kq::Q4K => {
            let (Some(d), Some(dmin)) = (half_at(2 * lane, 8 + 2 * lane), half_at(16 + 2 * lane, 24 + 2 * lane)) else { return false };
            put(out, 0, &d.to_le_bytes());
            put(out, 2, &dmin.to_le_bytes());
            let (mut sc, mut m) = ([0u8; 8], [0u8; 8]);
            for j in 0..8 {
                let base = 32 + PAIR * (j / 2);
                let (s, n) = (at(base + 4 * (j % 2) + lane), at(base + 8 + 4 * (j % 2) + lane));
                if s > 63 || n > 63 {
                    return false;
                }
                if let (Some(a), Some(b)) = (sc.get_mut(j), m.get_mut(j)) {
                    (*a, *b) = (s, n);
                }
            }
            let (sc, m) = (|j: usize| sc.get(j).copied().unwrap_or(0), |j: usize| m.get(j).copied().unwrap_or(0));
            for j in 0..4 {
                put(out, 4 + j, &[sc(j) | ((sc(j + 4) >> 4) << 6)]);
                put(out, 8 + j, &[m(j) | ((m(j + 4) >> 4) << 6)]);
                put(out, 12 + j, &[(sc(j + 4) & 0x0f) | ((m(j + 4) & 0x0f) << 4)]);
            }
            for pair in 0..4 {
                let from = 32 + PAIR * pair + 16 + 32 * lane;
                put(out, 16 + 32 * pair, rec.get(from..from + 32).unwrap_or(&[]));
            }
        }
        Kq::Q6K => {
            let Some(d) = half_at(2 * lane, 8 + 2 * lane) else { return false };
            put(out, 208, &d.to_le_bytes());
            for half in 0..2 {
                let base = 16 + HALF * half;
                for g in 0..4 {
                    for sub in 0..2 {
                        put(out, 192 + 8 * half + 2 * g + sub, &[at(base + 8 * g + 4 * sub + lane)]);
                    }
                }
                let from = base + 32 + 96 * lane;
                put(out, 64 * half, rec.get(from..from + 64).unwrap_or(&[]));
                put(out, 128 + 32 * half, rec.get(from + 64..from + 96).unwrap_or(&[]));
            }
        }
    }
    true
}

fn shape_ok(kind: Kq, len: usize, rows: usize, cols: usize) -> bool {
    cols != 0 && cols % KB == 0 && cols <= MAX_COLS && rows.div_ceil(4).checked_mul(cols / KB * group_bytes(kind)) == Some(len)
}

/// Pack a GGUF-layout matrix (`rows × cols`) into `out` (`packed_bytes(kind, rows, cols)` long). Refuses (false,
/// `out` unspecified) wrong lengths and infinite or NaN scales.
pub fn pack(kind: Kq, gguf: &[u8], rows: usize, cols: usize, out: &mut [u8]) -> bool {
    let (bb, rb) = (kind.block_bytes(), kind.row_bytes(cols));
    if !shape_ok(kind, out.len(), rows, cols) || rows.checked_mul(rb) != Some(gguf.len()) || !kq::scales_finite(kind, gguf) {
        return false;
    }
    let nb = cols / KB;
    for (i, rec) in out.chunks_exact_mut(group_bytes(kind)).enumerate() {
        rec.fill(0);
        let (gi, s) = (i / nb, i % nb);
        for lane in 0..4 {
            let r = gi * 4 + lane;
            pack_block(kind, if r < rows { gguf.get(r * rb + s * bb..r * rb + (s + 1) * bb) } else { None }, lane, rec);
        }
    }
    true
}

/// Admission check for a packed matrix from storage: the right length, and every record one that [`pack`]
/// writes (canonical scales, 6-bit fields in range). After it the overflow proof of [`kq`](crate::kq) holds.
pub fn packed_valid(kind: Kq, w: &[u8], rows: usize, cols: usize) -> bool {
    let mut blk = [0u8; Q6K_BYTES];
    let Some(blk) = blk.get_mut(..kind.block_bytes()) else { return false };
    shape_ok(kind, w.len(), rows, cols) && w.chunks_exact(group_bytes(kind)).all(|rec| (0..4).all(|lane| unpack_block(kind, rec, lane, blk)))
}

/// Largest weight exponent of a packed matrix: [`kq::wexp`] of the matrix it was packed from.
pub fn wexp_packed(kind: Kq, w: &[u8]) -> i32 {
    let up = |m: i32, rec: &[u8], m_at: usize, e_at: usize| if rd16(rec, m_at) == 0 { m } else { m.max(i32::from(rd16(rec, e_at))) };
    w.chunks_exact(group_bytes(kind)).fold(-25, |m, rec| {
        (0..4).fold(m, |m, l| {
            let m = up(m, rec, 2 * l, 8 + 2 * l);
            if kind == Kq::Q4K { up(m, rec, 16 + 2 * l, 24 + 2 * l) } else { m }
        })
    })
}

/// Reconstruct GGUF row `r` (its exact bytes) from a packed matrix: the provenance check. False on wrong
/// lengths or a record [`pack`] cannot have written.
pub fn unpack_row(kind: Kq, w: &[u8], rows: usize, cols: usize, r: usize, out: &mut [u8]) -> bool {
    if r >= rows || !shape_ok(kind, w.len(), rows, cols) || out.len() != kind.row_bytes(cols) {
        return false;
    }
    let (nb, gb) = (cols / KB, group_bytes(kind));
    out.chunks_exact_mut(kind.block_bytes()).enumerate().all(|(s, ob)| w.get((r / 4 * nb + s) * gb..(r / 4 * nb + s + 1) * gb).is_some_and(|rec| unpack_block(kind, rec, r % 4, ob)))
}

/// Dequantise row `r` of a packed matrix (the embedding lookup): [`kq::dequant_row`] of the GGUF row.
pub fn dequant_row(kind: Kq, w: &[u8], rows: usize, r: usize, frac: u32, out: &mut [i64]) -> bool {
    let cols = out.len();
    if r >= rows || !shape_ok(kind, w.len(), rows, cols) || frac > 40 {
        return false;
    }
    let (nb, gb) = (cols / KB, group_bytes(kind));
    let mut blk = [0u8; Q6K_BYTES];
    let Some(blk) = blk.get_mut(..kind.block_bytes()) else { return false };
    out.chunks_exact_mut(KB).enumerate().all(|(s, ob)| w.get((r / 4 * nb + s) * gb..(r / 4 * nb + s + 1) * gb).is_some_and(|rec| unpack_block(kind, rec, r % 4, blk) && kq::dequant_row(kind, blk, frac, ob)))
}

/// One group (four rows) by the scalar form: each super-block unpacked, then `kq`'s own terms.
fn group_scalar(kind: Kq, grp: &[u8], x: &Act, k: i32) -> [i64; 4] {
    let mut acc = [0i64; 4];
    let mut blk = [0u8; Q6K_BYTES];
    if let Some(blk) = blk.get_mut(..kind.block_bytes()) {
        for (rec, (xq, xs)) in grp.chunks_exact(group_bytes(kind)).zip(x.q.chunks_exact(KB).zip(x.scale.chunks_exact(SUBS))) {
            for (lane, a) in acc.iter_mut().enumerate() {
                if unpack_block(kind, rec, lane, blk) {
                    *a = a.wrapping_add(block_k(kind, blk, xq, xs, k));
                }
            }
        }
    }
    acc.map(|a| finish(a, k))
}

/// The sums of a column's quantised activations, one per 16 of them: what the single-column kernels need of
/// the column beside its values. They depend on the column alone, so a product computes them once and every
/// group of four rows reads them (before, each group added them up again).
pub const SUMS: usize = SUMS_COLS / 16;
/// The widest column [`Sums`] holds: the widest matrix of the models the product loads (Qwen3-1.7B's
/// feed-forward width). A wider column runs the several-column kernels with one column, which add the sums
/// up per group as before: the same values, a little slower. The bound is what the sums cost on the worker
/// core's stack (768 bytes of its 12 KiB budget).
pub const SUMS_COLS: usize = 6144;

struct Sums {
    s: [i16; SUMS],
    ok: bool,
}

impl Sums {
    fn of(simd: Simd, x: &Act) -> Self {
        let mut me = Self { s: [0; SUMS], ok: false };
        if simd.is_neon() && simd.lone() && x.q.len() <= SUMS_COLS && x.q.len() % 16 == 0 {
            // At most 16 · 128 in magnitude: an i16 holds it.
            for (o, c) in me.s.iter_mut().zip(x.q.chunks_exact(16)) {
                *o = c.iter().map(|v| i16::from(*v)).sum();
            }
            me.ok = true;
        }
        me
    }
}

fn group(simd: Simd, kind: Kq, grp: &[u8], x: &Act, sums: &Sums, k: i32) -> [i64; 4] {
    if simd.is_neon() && sums.ok {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        if grp.len() == x.q.len() / KB * group_bytes(kind) {
            let mut o = [0i64; 4];
            // SAFETY: `grp` is one group of `cols / 256` records (checked here), the callers checked the
            // activations; `sums.ok` says `sums.s` holds `cols / 16` sums of this column; the token carries
            // the CPU promise.
            unsafe {
                match kind {
                    Kq::Q4K => of_set!(simd, group_q4k(grp.as_ptr(), x, sums.s.as_ptr(), k, simd.lookahead(), &mut o)),
                    Kq::Q6K => of_set!(simd, group_q6k(grp.as_ptr(), x, sums.s.as_ptr(), k, simd.lookahead(), &mut o)),
                }
            };
            return o;
        }
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if simd.is_neon() && grp.len() == x.q.len() / KB * group_bytes(kind) {
        return group_wide(simd, kind, grp, x, k);
    }
    group_scalar(kind, grp, x, k)
}

/// One group against one column wider than [`Sums`] holds, by the several-column kernels. Kept out of line:
/// its arrays are not on the stack of the usual path.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[cold]
#[inline(never)]
fn group_wide(simd: Simd, kind: Kq, grp: &[u8], x: &Act, k: i32) -> [i64; 4] {
    let (mut o, ks) = ([[0i64; 4]; MAX_BATCH], [k; MAX_BATCH]);
    // SAFETY: the caller checked that `grp` is one group of `cols / 256` records and that the token is the
    // NEON one; its callers checked the column.
    unsafe {
        match kind {
            Kq::Q4K => of_set!(simd, group_q4k_multi(grp.as_ptr(), core::slice::from_ref(x), &ks, simd.lookahead(), &mut o)),
            Kq::Q6K => of_set!(simd, group_q6k_multi(grp.as_ptr(), core::slice::from_ref(x), &ks, simd.lookahead(), &mut o)),
        }
    };
    o.first().copied().unwrap_or([0; 4])
}

fn fits(kind: Kq, w: &[u8], rows: usize, x: &Act) -> bool {
    act_ok(x) && shape_ok(kind, w.len(), rows, x.q.len())
}

/// Four packed rows (one group) by the scalar form, for differential tests.
pub fn group_reference(kind: Kq, grp: &[u8], x: &Act, wexp: i32, out: &mut [i64; 4]) -> bool {
    if !fits(kind, grp, 4, x) {
        return false;
    }
    *out = group_scalar(kind, grp, x, kq::grid(kind, x, wexp));
    true
}

/// A whole packed matrix: `sink(row, value)` for each of the `rows` real rows. Bit-identical to
/// [`kq::matvec_scalar`] on the GGUF layout it was packed from. Returns false (calling nothing) if the lengths
/// do not fit. Run [`packed_valid`] once at admission.
pub fn matvec(simd: Simd, kind: Kq, w: &[u8], rows: usize, x: &Act, wexp: i32, mut sink: impl FnMut(usize, i64)) -> bool {
    matvec_multi(simd, kind, w, rows, core::slice::from_ref(x), wexp, |_, r, v| sink(r, v))
}

/// Several activation vectors against one packed matrix: `sink(column, row, value)` for the real rows. Each
/// group of four rows serves every column while it is in cache.
pub fn matvec_multi(simd: Simd, kind: Kq, w: &[u8], rows: usize, xs: &[Act], wexp: i32, mut sink: impl FnMut(usize, usize, i64)) -> bool {
    let Some(x0) = xs.first() else { return false };
    let cols = x0.q.len();
    if xs.len() > MAX_BATCH || xs.iter().any(|x| x.q.len() != cols || !fits(kind, w, rows, x)) {
        return false;
    }
    let mut ks = [0i32; MAX_BATCH];
    for (k, x) in ks.iter_mut().zip(xs) {
        *k = kq::grid(kind, x, wexp);
    }
    // One column, or no NEON: the per-column form below. (With several columns and NEON it is never reached,
    // so the sums of the first column are all that is ever read.)
    let sums = if xs.len() == 1 { Sums::of(simd, x0) } else { Sums { s: [0; SUMS], ok: false } };
    for (g, grp) in w.chunks_exact(cols / KB * group_bytes(kind)).enumerate() {
        // A pass of several columns: the group's weights and scales are read and decoded once per pair of
        // sub-blocks (`Q6_K`: per half) and applied to every column. The same terms in the same order per
        // column as `group`.
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        if simd.is_neon() && xs.len() > 1 {
            let mut o = [[0i64; 4]; MAX_BATCH];
            // SAFETY: `chunks_exact` gives one whole group of `cols / 256` records; `fits` held for every
            // column above and all share `cols`; `xs.len() <= MAX_BATCH`; the token carries the CPU promise.
            unsafe {
                match kind {
                    Kq::Q4K => of_set!(simd, group_q4k_multi(grp.as_ptr(), xs, &ks, simd.lookahead(), &mut o)),
                    Kq::Q6K => of_set!(simd, group_q6k_multi(grp.as_ptr(), xs, &ks, simd.lookahead(), &mut o)),
                }
            };
            for (j, oj) in o.iter().take(xs.len()).enumerate() {
                for (lane, &v) in oj.iter().enumerate() {
                    if 4 * g + lane < rows {
                        sink(j, 4 * g + lane, v);
                    }
                }
            }
            continue;
        }
        for (j, (x, &k)) in xs.iter().zip(&ks).enumerate() {
            for (lane, v) in group(simd, kind, grp, x, &sums, k).into_iter().enumerate() {
                if 4 * g + lane < rows {
                    sink(j, 4 * g + lane, v);
                }
            }
        }
    }
    true
}

/// A packed matrix as two packed matrices, cut at a group of four rows near the middle: `(upper bytes, upper
/// rows, lower bytes, lower rows)`. Row `r` of the lower part is row `upper rows + r` of the whole. `None` if the
/// lengths do not fit or there is only one group.
pub fn split_rows(kind: Kq, w: &[u8], rows: usize, cols: usize) -> Option<(&[u8], usize, &[u8], usize)> {
    cut_rows(kind, w, rows, cols, rows.div_ceil(4) / 2)
}

/// A packed matrix cut after its first `groups` groups of four rows, as [`split_rows`] gives the parts.
/// `None` if the lengths do not fit, or `groups` is 0 or not below the number of groups.
pub fn cut_rows(kind: Kq, w: &[u8], rows: usize, cols: usize, groups: usize) -> Option<(&[u8], usize, &[u8], usize)> {
    if !shape_ok(kind, w.len(), rows, cols) || groups == 0 || groups >= rows.div_ceil(4) {
        return None;
    }
    let (a, b) = w.split_at_checked(groups * (cols / KB * group_bytes(kind)))?;
    Some((a, 4 * groups, b, rows - 4 * groups))
}

/// Only the listed rows (ascending) of a packed matrix: `sink(row, value)`. Whole groups are computed, but
/// only groups that hold a listed row (output-head pruning).
#[allow(clippy::too_many_arguments)]
pub fn matvec_rows(simd: Simd, kind: Kq, w: &[u8], rows: usize, x: &Act, wexp: i32, list: &[u32], mut sink: impl FnMut(usize, i64)) -> bool {
    let ordered = list.windows(2).all(|p| matches!(p, [a, b] if a < b)) && list.last().is_none_or(|&r| (r as usize) < rows);
    if !fits(kind, w, rows, x) || !ordered {
        return false;
    }
    let k = kq::grid(kind, x, wexp);
    let gb = x.q.len() / KB * group_bytes(kind);
    let sums = Sums::of(simd, x);
    let mut i = 0usize;
    while let Some(&r) = list.get(i) {
        let g = r as usize / 4;
        let Some(grp) = w.get(g * gb..(g + 1) * gb) else { return false };
        let o = group(simd, kind, grp, x, &sums, k);
        while let Some(&r2) = list.get(i) {
            if r2 as usize / 4 != g {
                break;
            }
            sink(r2 as usize, o.get(r2 as usize % 4).copied().unwrap_or(0));
            i += 1;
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
    use crate::q8::{eb, QK};
    use core::arch::aarch64::*;
    use crate::dot::$set::{small, small2};

    /// Two 64-bit accumulators (rows 0-1 and 2-3) plus `sign · round(a · b · 2^sh)` per row; `|a · b| < 2^62`.
    #[inline(always)]
    unsafe fn add_terms(acc: &mut (int64x2_t, int64x2_t), a: int32x4_t, b: int32x4_t, sh: int32x4_t, sub: bool) {
        // SRSHL: left shift for sh ≥ 0, rounding (half up) right shift for sh < 0, 0 for sh ≤ −64.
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

    /// As [`add_terms`] with the shift already in 64-bit lanes (rows 0-1 and 2-3).
    #[inline(always)]
    unsafe fn add_terms64(acc: &mut (int64x2_t, int64x2_t), a: int32x4_t, b: int32x4_t, sh: (int64x2_t, int64x2_t), sub: bool) {
        let t01 = vrshlq_s64(vmull_s32(vget_low_s32(a), vget_low_s32(b)), sh.0);
        let t23 = vrshlq_s64(vmull_high_s32(a, b), sh.1);
        if sub {
            *acc = (vsubq_s64(acc.0, t01), vsubq_s64(acc.1, t23));
        } else {
            *acc = (vaddq_s64(acc.0, t01), vaddq_s64(acc.1, t23));
        }
    }

    /// Four i16 at `p` as two pairs of i64 lanes.
    #[inline(always)]
    unsafe fn i16x4_64(p: *const u8) -> (int64x2_t, int64x2_t) {
        let v = vmovl_s16(vld1_s16(p.cast()));
        (vmovl_s32(vget_low_s32(v)), vmovl_high_s32(v))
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

    /// Four u8 at `p` as four i32 lanes.
    #[inline(always)]
    unsafe fn u8x4(p: *const u8) -> int32x4_t {
        vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(vmovl_u8(vreinterpret_u8_u32(vdup_n_u32(p.cast::<u32>().read_unaligned()))))))
    }

    /// Four i8 at `p` as four i32 lanes.
    #[inline(always)]
    unsafe fn i8x4(p: *const u8) -> int32x4_t {
        vmovl_s16(vget_low_s16(vmovl_s8(vreinterpret_s8_u32(vdup_n_u32(p.cast::<u32>().read_unaligned())))))
    }

    /// One row's lane sums of four partial dot products into one lane per row.
    #[inline(always)]
    unsafe fn per_row(d: [int32x4_t; 4]) -> int32x4_t {
        vpaddq_s32(vpaddq_s32(d[0], d[1]), vpaddq_s32(d[2], d[3]))
    }

    /// One `Q4_K` group: four rows, `x.q.len() / 256` records of 608 bytes.
    ///
    /// The terms are [`group_q4k_multi`]'s for one column, term for term. What differs is where the numbers
    /// come from: the column's sums are read from `sums` (they do not depend on the rows), a pair's sixteen
    /// scale and minimum bytes are widened from one load, and the shifts are kept in 64-bit lanes.
    ///
    /// # Safety
    /// `g` points at `x.q.len() / 256 * 608` readable bytes, `act_ok(x)` holds with `x.q.len()` a multiple of
    /// 256, `sums` points at `x.q.len() / 16` values, each the sum of the column's next 16 activations, and
    /// the CPU has the features of this set with FP/SIMD enabled.
    #[target_feature(enable = $features)]
    pub unsafe fn group_q4k(g: *const u8, x: &Act, sums: *const i16, k: i32, ahead: usize, out: &mut [i64; 4]) {
        let m4 = vdupq_n_u8(0x0f);
        let zero = vdupq_n_s32(0);
        let mut acc = (vdupq_n_s64(0), vdupq_n_s64(0));
        let (mut p, mut xp, mut sp) = (g, x.q.as_ptr(), sums);
        for s in 0..x.q.len() / KB {
            let (md, ed) = (vmovl_s16(vld1_s16(p.cast())), i16x4_64(p.add(8)));
            let (mm, em) = (vmovl_s16(vld1_s16(p.add(16).cast())), i16x4_64(p.add(24)));
            for pair in 0..4 {
                let q = p.add(32 + PAIR * pair);
                if ahead != 0 {
                    // A pair is 144 bytes; three lines from here cover it wherever it starts.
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
                for (sub, dots) in [per_row(lo), per_row(hi)].into_iter().enumerate() {
                    let (cm, e) = *x.scale.get_unchecked(SUBS * s + 2 * pair + sub);
                    let sum = i32::from(*sp.add(2 * sub)) + i32::from(*sp.add(2 * sub + 1));
                    let ek = vdupq_n_s64(i64::from(eb(e, k)));
                    // (dot · sc) · (md · cm), then the minimum's (sum · cm) · (m · mm).
                    add_terms64(&mut acc, vmulq_s32(dots, *scm.get_unchecked(sub)), vmulq_n_s32(md, cm), (vaddq_s64(ed.0, ek), vaddq_s64(ed.1, ek)), false);
                    add_terms64(&mut acc, vdupq_n_s32(sum.wrapping_mul(cm)), vmulq_s32(*scm.get_unchecked(2 + sub), mm), (vaddq_s64(em.0, ek), vaddq_s64(em.1, ek)), true);
                }
                xp = xp.add(2 * QK);
                sp = sp.add(4);
            }
            p = p.add(G4);
        }
        store(acc, k, out);
    }

    /// One `Q4_K` group against up to [`MAX_BATCH`] columns: `out[j]` is what [`group_q4k`] gives for `xs[j]`,
    /// term for term. The nibble split and the weight-side scale factors are done once per pair of sub-blocks.
    ///
    /// # Safety
    /// `1 <= xs.len() <= MAX_BATCH`, every `xs[j]` has the same `q.len()` (a multiple of 256) with `act_ok`,
    /// `ks` holds each column's grid, `g` points at `q.len() / 256 * 608` readable bytes, and the CPU has the
    /// features of this set with FP/SIMD enabled.
    #[target_feature(enable = $features)]
    pub unsafe fn group_q4k_multi(g: *const u8, xs: &[Act], ks: &[i32; MAX_BATCH], ahead: usize, out: &mut [[i64; 4]; MAX_BATCH]) {
        let m4 = vdupq_n_u8(0x0f);
        let ones = vdupq_n_s8(1);
        let zero = vdupq_n_s32(0);
        let n = xs.len();
        let cols = xs.get_unchecked(0).q.len();
        let mut acc = [(vdupq_n_s64(0), vdupq_n_s64(0)); MAX_BATCH];
        let mut p = g;
        for s in 0..cols / KB {
            let (md, ed) = (vmovl_s16(vld1_s16(p.cast())), vmovl_s16(vld1_s16(p.add(8).cast())));
            let (mm, em) = (vmovl_s16(vld1_s16(p.add(16).cast())), vmovl_s16(vld1_s16(p.add(24).cast())));
            for pair in 0..4 {
                let q = p.add(32 + PAIR * pair);
                if ahead != 0 {
                    crate::prefetch(q.wrapping_add(ahead), 3);
                }
                let z8 = vdupq_n_s8(0);
                let (mut wl, mut wh) = ([[z8; 2]; 4], [[z8; 2]; 4]);
                for r in 0..4 {
                    let (v0, v1) = (vld1q_u8(q.add(16 + 32 * r)), vld1q_u8(q.add(32 + 32 * r)));
                    *wl.get_unchecked_mut(r) = [vreinterpretq_s8_u8(vandq_u8(v0, m4)), vreinterpretq_s8_u8(vandq_u8(v1, m4))];
                    *wh.get_unchecked_mut(r) = [vreinterpretq_s8_u8(vshrq_n_u8::<4>(v0)), vreinterpretq_s8_u8(vshrq_n_u8::<4>(v1))];
                }
                let sc = [u8x4(q), u8x4(q.add(4))];
                let mn = [vmulq_s32(u8x4(q.add(8)), mm), vmulq_s32(u8x4(q.add(12)), mm)];
                let off = s * KB + 2 * QK * pair;
                for j in 0..n {
                    let x = xs.get_unchecked(j);
                    let k = *ks.get_unchecked(j);
                    let xp = x.q.as_ptr().add(off);
                    let xv = [vld1q_s8(xp), vld1q_s8(xp.add(16)), vld1q_s8(xp.add(32)), vld1q_s8(xp.add(48))];
                    let sums = [vaddvq_s32(small2(zero, ones, xv[0], ones, xv[1])), vaddvq_s32(small2(zero, ones, xv[2], ones, xv[3]))];
                    let (mut lo, mut hi) = ([zero; 4], [zero; 4]);
                    for r in 0..4 {
                        let (l, h) = (wl.get_unchecked(r), wh.get_unchecked(r));
                        *lo.get_unchecked_mut(r) = small2(zero, l[0], xv[0], l[1], xv[1]);
                        *hi.get_unchecked_mut(r) = small2(zero, h[0], xv[2], h[1], xv[3]);
                    }
                    let a = acc.get_unchecked_mut(j);
                    for (sub, dots) in [per_row(lo), per_row(hi)].into_iter().enumerate() {
                        let (cm, e) = *x.scale.get_unchecked(SUBS * s + 2 * pair + sub);
                        let ek = vdupq_n_s32(eb(e, k));
                        add_terms(a, vmulq_s32(dots, *sc.get_unchecked(sub)), vmulq_n_s32(md, cm), vaddq_s32(ed, ek), false);
                        add_terms(a, vdupq_n_s32(sums.get_unchecked(sub).wrapping_mul(cm)), *mn.get_unchecked(sub), vaddq_s32(em, ek), true);
                    }
                }
            }
            p = p.add(G4);
        }
        for j in 0..n {
            store(*acc.get_unchecked(j), *ks.get_unchecked(j), out.get_unchecked_mut(j));
        }
    }

    /// One `Q6_K` group: four rows, `x.q.len() / 256` records of 848 bytes.
    ///
    /// The value of [`group_q6k_multi`] for one column, by an exact identity. A weight is `u − 32` with `u`
    /// the stored six bits, so a 16's dot product is `dot(u, x) − 32 · sum(x)`: this takes the dot product
    /// with `u` (no subtraction per weight) and subtracts `32 · sum` per 16 from `sums`. Both are integers
    /// far inside 32 bits (`|dot(u, x)| ≤ 16 · 63 · 128`), so the difference is the same number. The six bits
    /// are joined by a shift-and-insert in place of mask, shift and or.
    ///
    /// # Safety
    /// As [`group_q4k`], with records of 848 bytes.
    #[target_feature(enable = $features)]
    pub unsafe fn group_q6k(g: *const u8, x: &Act, sums: *const i16, k: i32, ahead: usize, out: &mut [i64; 4]) {
        let m6 = vdupq_n_u8(0x3f);
        let zero = vdupq_n_s32(0);
        // Bits 0-3 from `nib` (whatever its upper bits), bits 4-5 from `h`'s low two: the stored six bits.
        let join = |nib: uint8x16_t, h: uint8x16_t| vreinterpretq_s8_u8(vandq_u8(vsliq_n_u8::<4>(nib, h), m6));
        let mut acc = (vdupq_n_s64(0), vdupq_n_s64(0));
        let (mut p, mut xp, mut sp) = (g, x.q.as_ptr(), sums);
        for s in 0..x.q.len() / KB {
            let (md, ed) = (vmovl_s16(vld1_s16(p.cast())), i16x4_64(p.add(8)));
            for half in 0..2 {
                let q = p.add(16 + HALF * half);
                if ahead != 0 {
                    // A half is 416 bytes: seven lines.
                    crate::prefetch(q.wrapping_add(ahead), 7);
                }
                let mut xv = [vdupq_n_s8(0); 8];
                for (i, v) in xv.iter_mut().enumerate() {
                    *v = vld1q_s8(xp.add(16 * i));
                }
                // d[part][sub][row]: the partial dot products of each group's two 16s with the stored bits.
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
                for (part, dp) in d.into_iter().enumerate() {
                    let (cm, e) = *x.scale.get_unchecked(SUBS * s + 4 * half + part);
                    let (o0, o1) = (vdupq_n_s32(32 * i32::from(*sp.add(2 * part))), vdupq_n_s32(32 * i32::from(*sp.add(2 * part + 1))));
                    // (sc0 · dot0 + sc1 · dot1) · (md · cm)
                    let a = vmlaq_s32(vmulq_s32(vsubq_s32(per_row(dp[0]), o0), *sc.get_unchecked(2 * part)), vsubq_s32(per_row(dp[1]), o1), *sc.get_unchecked(2 * part + 1));
                    let ek = vdupq_n_s64(i64::from(eb(e, k)));
                    add_terms64(&mut acc, a, vmulq_n_s32(md, cm), (vaddq_s64(ed.0, ek), vaddq_s64(ed.1, ek)), false);
                }
                xp = xp.add(4 * QK);
                sp = sp.add(8);
            }
            p = p.add(G6);
        }
        store(acc, k, out);
    }

    /// One `Q6_K` group against up to [`MAX_BATCH`] columns: `out[j]` is what [`group_q6k`] gives for `xs[j]`,
    /// term for term. The six-bit values and the scales are decoded once per half.
    ///
    /// # Safety
    /// As [`group_q4k_multi`], with records of 848 bytes.
    #[target_feature(enable = $features)]
    pub unsafe fn group_q6k_multi(g: *const u8, xs: &[Act], ks: &[i32; MAX_BATCH], ahead: usize, out: &mut [[i64; 4]; MAX_BATCH]) {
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
                let q = p.add(16 + HALF * half);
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
                let mut sc = [[zero; 2]; 4];
                for (part, v) in sc.iter_mut().enumerate() {
                    *v = [i8x4(q.add(8 * part)), i8x4(q.add(8 * part + 4))];
                }
                let xoff = s * KB + 4 * QK * half;
                for j in 0..n {
                    let x = xs.get_unchecked(j);
                    let k = *ks.get_unchecked(j);
                    let xp = x.q.as_ptr().add(xoff);
                    let mut xv = [vdupq_n_s8(0); 8];
                    for (i, v) in xv.iter_mut().enumerate() {
                        *v = vld1q_s8(xp.add(16 * i));
                    }
                    let mut d = [[[zero; 4]; 2]; 4];
                    for r in 0..4 {
                        for part in 0..4 {
                            for sub in 0..2 {
                                *d.get_unchecked_mut(part).get_unchecked_mut(sub).get_unchecked_mut(r) =
                                    small(zero, *vals.get_unchecked(r).get_unchecked(part).get_unchecked(sub), *xv.get_unchecked(2 * part + sub));
                            }
                        }
                    }
                    let a = acc.get_unchecked_mut(j);
                    for (part, dp) in d.into_iter().enumerate() {
                        let (cm, e) = *x.scale.get_unchecked(SUBS * s + 4 * half + part);
                        let t = vmlaq_s32(vmulq_s32(per_row(dp[0]), sc.get_unchecked(part)[0]), per_row(dp[1]), sc.get_unchecked(part)[1]);
                        add_terms(a, t, vmulq_n_s32(md, cm), vaddq_s32(ed, vdupq_n_s32(eb(e, k))), false);
                    }
                }
            }
            p = p.add(G6);
        }
        for j in 0..n {
            store(*acc.get_unchecked(j), *ks.get_unchecked(j), out.get_unchecked_mut(j));
        }
    }
}
};
}
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
kernels!(neon, "neon,dotprod");
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
kernels!(plain, "neon");
