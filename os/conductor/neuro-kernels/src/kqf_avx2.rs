// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The AVX2 kernels of [`kqf`](super), for x86-64 (Intel N100, cloud machines).
//!
//! `VPMADDUBSW` multiplies unsigned by signed bytes and adds neighbours in 16 bits, saturating; `VPMADDWD` then takes a
//! scale and adds neighbours in 32 bits. Neither can saturate or overflow here, whatever bytes stand in the matrix or the
//! input: `Q4_K`'s pairs are at most 2 · 15 · 128, and `Q6_K`'s, with the weights read as 0..=63, at most 2 · 63 · 128; the
//! 32 that was added to each of those weights is taken off again with the input's own pairs. The rest wraps in 32 bits as
//! the scalar form does, so the values are the scalar form's for every input.

use super::{eb, finish, term, Act, G4, G6, JMAX, KB, MAX_BATCH, SUBS};
use core::arch::x86_64::*;

/// How far the sums of a sub-block with the step in `steps`' low four bits are shifted left, as a shift count.
#[inline]
#[target_feature(enable = "avx2")]
fn up(steps: i32) -> __m128i {
    _mm_cvtsi32_si128((JMAX - (steps & 15)).max(0))
}

/// Each row's eight partial sums added up.
#[inline]
#[target_feature(enable = "avx2")]
fn rows(a: [__m256i; 4]) -> [i32; 4] {
    let h = _mm256_hadd_epi32(_mm256_hadd_epi32(a[0], a[1]), _mm256_hadd_epi32(a[2], a[3]));
    lanes(_mm_add_epi32(_mm256_castsi256_si128(h), _mm256_extracti128_si256::<1>(h)))
}

#[inline]
#[target_feature(enable = "avx2")]
fn lanes(v: __m128i) -> [i32; 4] {
    [_mm_extract_epi32::<0>(v), _mm_extract_epi32::<1>(v), _mm_extract_epi32::<2>(v), _mm_extract_epi32::<3>(v)]
}

/// Four 16-bit values of a record, one per row.
///
/// # Safety
/// Eight readable bytes at `p`.
#[inline]
unsafe fn head(p: *const u8) -> [i32; 4] {
    // SAFETY: the caller's promise; the read has no alignment.
    unsafe { p.cast::<[i16; 4]>().read_unaligned() }.map(i32::from)
}

/// One `Q4_K` group (four rows, `cols / 256` records of 608 bytes) against `xs.len()` columns.
///
/// # Safety
/// `1 <= xs.len() <= MAX_BATCH`; every `xs[j]` has the same `q.len()`, a multiple of 256, and `scale.len() == q.len() / 32`;
/// `g` points at `q.len() / 256 * 608` readable bytes; the CPU has AVX2 and the 256-bit registers are enabled.
#[target_feature(enable = "avx2")]
pub unsafe fn group_q4k(g: *const u8, xs: &[Act], ks: &[i32; MAX_BATCH], out: &mut [[i64; 4]; MAX_BATCH]) {
    let (m4, zero) = (_mm256_set1_epi8(15), _mm256_setzero_si256());
    let mut acc = [[0i64; 4]; MAX_BATCH];
    // SAFETY (for the block): the record offsets stay below 608 · records, the input's below `q.len()` and the side
    // array's below `q.len() / 32`, all three the caller's promise.
    unsafe {
        for s in 0..xs.get_unchecked(0).q.len() / KB {
            let p = g.add(s * G4);
            // The record once in the form that every column reads: per sub-block the four rows, their scales, their minima.
            let (mut w, mut sc, mut mn) = ([[zero; 4]; SUBS], [[zero; 4]; SUBS], [_mm_setzero_si128(); SUBS]);
            for pair in 0..4 {
                let q = p.add(32 + 144 * pair);
                for r in 0..4 {
                    let b = _mm256_loadu_si256(q.add(16 + 32 * r).cast());
                    w[2 * pair][r] = _mm256_and_si256(b, m4);
                    w[2 * pair + 1][r] = _mm256_and_si256(_mm256_srli_epi16::<4>(b), m4);
                    for sub in 0..2 {
                        sc[2 * pair + sub][r] = _mm256_set1_epi16(i16::from(*q.add(4 * sub + r)));
                    }
                }
                for sub in 0..2 {
                    mn[2 * pair + sub] = _mm_cvtepu8_epi32(_mm_cvtsi32_si128(q.add(8 + 4 * sub).cast::<i32>().read_unaligned()));
                }
            }
            let (md, ed, mm, em) = (head(p), head(p.add(8)), head(p.add(16)), head(p.add(24)));
            for ((x, &k), acc) in xs.iter().zip(ks).zip(acc.iter_mut()) {
                let (xp, sb) = (x.q.as_ptr().add(s * KB), x.scale.as_ptr().add(SUBS * s));
                let steps = (*sb.add(2)).1;
                let (mut a, mut m) = ([zero; 4], _mm_setzero_si128());
                for i in 0..SUBS {
                    let (xv, u) = (_mm256_loadu_si256(xp.add(32 * i).cast()), up(steps >> (4 * i)));
                    for r in 0..4 {
                        let d = _mm256_madd_epi16(_mm256_maddubs_epi16(w[i][r], xv), sc[i][r]);
                        a[r] = _mm256_add_epi32(a[r], _mm256_sll_epi32(d, u));
                    }
                    m = _mm_add_epi32(m, _mm_sll_epi32(_mm_mullo_epi32(mn[i], _mm_set1_epi32((*sb.add(i)).0)), u));
                }
                let (a, m, cm, ek) = (rows(a), lanes(m), (*sb).1, eb((*sb.add(1)).1 - JMAX, k));
                for r in 0..4 {
                    let t = term(a[r], md[r].wrapping_mul(cm), ed[r] + ek);
                    acc[r] = acc[r].wrapping_add(t).wrapping_sub(term(m[r], mm[r].wrapping_mul(cm), em[r] + ek));
                }
            }
        }
    }
    for ((o, acc), &k) in out.iter_mut().zip(acc).zip(ks).take(xs.len()) {
        *o = acc.map(|a| finish(a, k));
    }
}

/// One `Q6_K` group (four rows, `cols / 256` records of 848 bytes) against `xs.len()` columns.
///
/// # Safety
/// As [`group_q4k`], with records of 848 bytes.
#[target_feature(enable = "avx2")]
pub unsafe fn group_q6k(g: *const u8, xs: &[Act], ks: &[i32; MAX_BATCH], out: &mut [[i64; 4]; MAX_BATCH]) {
    let (m4, top, off, zero) = (_mm256_set1_epi8(15), _mm256_set1_epi8(0x30), _mm256_set1_epi8(32), _mm256_setzero_si256());
    let mut acc = [[0i64; 4]; MAX_BATCH];
    // SAFETY (for the block): as in `group_q4k`.
    unsafe {
        for s in 0..xs.get_unchecked(0).q.len() / KB {
            let p = g.add(s * G6);
            let (md, ed) = (head(p), head(p.add(8)));
            for half in 0..2 {
                let q = p.add(16 + 416 * half);
                // Per 32 columns the four rows' weights plus 32, and their two scales, one in each half of a register.
                let (mut w, mut sc) = ([[zero; 4]; 4], [[zero; 4]; 4]);
                for r in 0..4 {
                    let row = q.add(32 + 96 * r);
                    let [a, b, h] = [0, 32, 64].map(|i| _mm256_loadu_si256(row.add(i).cast()));
                    let join = |nib: __m256i, h: __m256i| _mm256_or_si256(_mm256_and_si256(nib, m4), _mm256_and_si256(h, top));
                    w[0][r] = join(a, _mm256_slli_epi16::<4>(h));
                    w[1][r] = join(b, _mm256_slli_epi16::<2>(h));
                    w[2][r] = join(_mm256_srli_epi16::<4>(a), h);
                    w[3][r] = join(_mm256_srli_epi16::<4>(b), _mm256_srli_epi16::<2>(h));
                    for part in 0..4 {
                        let of = |sub: usize| _mm_set1_epi16(i16::from(*q.add(8 * part + 4 * sub + r) as i8));
                        sc[part][r] = _mm256_set_m128i(of(1), of(0));
                    }
                }
                for ((x, &k), acc) in xs.iter().zip(ks).zip(acc.iter_mut()) {
                    let (xp, sb) = (x.q.as_ptr().add(s * KB + 128 * half), x.scale.as_ptr().add(SUBS * s));
                    let steps = (*sb.add(2)).1 >> (16 * half);
                    let mut a = [zero; 4];
                    for i in 0..4 {
                        let (xv, u) = (_mm256_loadu_si256(xp.add(32 * i).cast()), up(steps >> (4 * i)));
                        let extra = _mm256_maddubs_epi16(off, xv);
                        for r in 0..4 {
                            let d = _mm256_sub_epi16(_mm256_maddubs_epi16(w[i][r], xv), extra);
                            a[r] = _mm256_add_epi32(a[r], _mm256_sll_epi32(_mm256_madd_epi16(d, sc[i][r]), u));
                        }
                    }
                    let (a, cm, ek) = (rows(a), (*sb).1, eb((*sb.add(1)).1 - JMAX, k));
                    for r in 0..4 {
                        acc[r] = acc[r].wrapping_add(term(a[r], md[r].wrapping_mul(cm), ed[r] + ek));
                    }
                }
            }
        }
    }
    for ((o, acc), &k) in out.iter_mut().zip(acc).zip(ks).take(xs.len()) {
        *o = acc.map(|a| finish(a, k));
    }
}
