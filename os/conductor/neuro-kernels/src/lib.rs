// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Tensor kernels for neuro-engine.
//!
//! # Q4 GEMV, 4-row interleaved layout
//!
//! Weights are signed 4-bit values in −8..=7, two per byte: the LOW nibble is the even column, the HIGH
//! nibble the odd column. Rows are processed four at a time and stored interleaved, so that one pass over
//! the input serves four rows and the weight stream is read strictly forward (Neuro docs 02 §3 and 03 §4:
//! "layout is part of the model, not the runtime"):
//!
//! ```text
//! group (4 rows) = chunk 0 | chunk 1 | …        chunk (32 columns) = row0[16 B] row1[16 B] row2[16 B] row3[16 B]
//! ```
//!
//! Columns are padded to a multiple of 32 and rows to a multiple of 4 by the packer (zero weights).
//! Accumulation is int32 across the whole row with one integer rescale per row afterwards: no per-block
//! float scale (the "hidden tax" of doc 02 §3), so the inner loop is loads, nibble split and SDOT only.
#![no_std]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::chunks_exact_to_as_chunks, clippy::manual_is_multiple_of)]

mod dot;
pub mod hp;
pub mod kq;
pub mod kqf;
pub mod kqp;
pub mod lm;
pub mod pair;
pub mod q8;

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
use dot::of_set;

/// View int8 activations as the bytes the GEMV kernels read (same size and alignment; sound).
pub fn i8_bytes(x: &[i8]) -> &[u8] {
    // SAFETY: i8 and u8 have identical size and alignment and every bit pattern is valid for both.
    unsafe { core::slice::from_raw_parts(x.as_ptr().cast::<u8>(), x.len()) }
}

/// Columns per chunk and bytes per row per chunk.
pub const CHUNK_COLS: usize = 32;
pub const CHUNK_ROW_BYTES: usize = 16;
pub const GROUP_ROWS: usize = 4;

/// Bytes of packed weights for one 4-row group over `cols` columns (`cols` a multiple of 32).
pub const fn group_bytes(cols: usize) -> usize {
    cols / CHUNK_COLS * GROUP_ROWS * CHUNK_ROW_BYTES
}

/// Which implementation may run. `Scalar` is always available and is the reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Simd(Kind, u16, bool);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Scalar,
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    Neon,
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    NeonDot,
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Avx2,
}

impl Simd {
    pub const SCALAR: Simd = Simd(Kind::Scalar, 0, false);

    /// NEON + DotProd. Exists only in hard-float AArch64 builds (`aarch64-unknown-none`); the softfloat
    /// build used by every heqk server today has no SIMD path at all.
    ///
    /// # Safety
    /// The caller promises that this CPU implements AdvSIMD and DotProd (`ID_AA64ISAR0_EL1.DP`), and that
    /// FP/SIMD is enabled for the current context for as long as the token is used (on heqk: the server
    /// holds the KR-1 `FpSimd` grant).
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    pub const unsafe fn neon_dot() -> Simd {
        Simd(Kind::NeonDot, 0, false)
    }

    /// NEON without DotProd: for the cores that do not have it (Cortex-A72, A53). Slower than [`Simd::neon_dot`]
    /// on a core that has it, and the same values.
    ///
    /// # Safety
    /// The caller promises that this CPU implements AdvSIMD and that FP/SIMD is enabled for the current context for
    /// as long as the token is used.
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    pub const unsafe fn neon() -> Simd {
        Simd(Kind::Neon, 0, false)
    }

    /// AVX2, on x86-64. It covers the cheaper matrix product (`kqf`) and the long loops of attention (`hp`), where a
    /// job's time goes; every other kernel runs its scalar form under this token. Exists only in builds that have the
    /// vector registers at all: a soft-float build, as `x86_64-unknown-none` is, has the scalar set alone.
    ///
    /// # Safety
    /// The caller promises that this CPU implements AVX2 (`CPUID.7.0:EBX[5]`) and that the 256-bit registers are
    /// enabled (`CR4.OSXSAVE`, `XCR0[2:1]`) and kept for the current context for as long as the token is used.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    pub const unsafe fn avx2() -> Simd {
        Simd(Kind::Avx2, 0, false)
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    pub(crate) fn is_avx2(self) -> bool {
        self.0 == Kind::Avx2
    }

    /// Whether the token stands for the set with DotProd.
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    pub(crate) fn has_dot(self) -> bool {
        self.0 == Kind::NeonDot
    }

    /// The same kernels, asking the cache for the weights `bytes` ahead of where a packed matrix is being
    /// read (0: no such hint, the default). A hint changes no value: it is `PRFM`, which reads nothing into
    /// a register and cannot fault, so it may point past the end of the matrix. It exists because a pass
    /// over one column has so much arithmetic per cache line that the lines the core's window can ask for
    /// early are few; whether it pays is for the device to show. Rounded down to whole cache lines.
    pub const fn ahead(self, bytes: u16) -> Simd {
        Simd(self.0, bytes & !63, self.2)
    }

    /// The same kernels, but a pass over one column uses the several-column kernels with one column, as before
    /// the single-column kernels existed (`kqp` and `kqf`). Both give the same values; this exists so that one
    /// device image can time the two on the same job. The model chooses by itself (`neuro-lm`'s `product`: a
    /// column split between cores takes the several-column kernels, a column alone on one core the single-column
    /// ones, the pruned head always the several-column ones); this forces the several-column kernels everywhere.
    pub const fn batch_only(self) -> Simd {
        Simd(self.0, self.1, true)
    }

    /// Whether the single-column kernels may be used.
    pub const fn lone(self) -> bool {
        !self.2
    }

    /// The distance of [`Simd::ahead`], in bytes.
    pub const fn lookahead(self) -> usize {
        self.1 as usize
    }

    /// True for either NEON path (always false in builds without NEON).
    pub fn is_neon(self) -> bool {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        return self.0 != Kind::Scalar;
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        return false;
    }

    pub fn name(self) -> &'static str {
        match self.0 {
            Kind::Scalar => "scalar",
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Kind::Neon => "neon",
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Kind::NeonDot => "neon+dotprod",
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Kind::Avx2 => "avx2",
        }
    }
}

#[inline]
fn nib(v: u8) -> i32 {
    // two's-complement 4-bit: 0..7 → 0..7, 8..15 → −8..−1
    (i32::from(v & 0x0f) ^ 8) - 8
}

/// Reference implementation. `acc[r] += Σ_c w[r][c] · x[c]` for the four rows of one group.
/// `x` holds int8 activations as bytes (the engine's arena is bytes).
/// Returns false (and changes nothing) if the lengths do not fit the layout.
pub fn gemv_q4_group_scalar(w: &[u8], x: &[u8], acc: &mut [i32; 4]) -> bool {
    if x.len() % CHUNK_COLS != 0 || w.len() != group_bytes(x.len()) {
        return false;
    }
    for (wc, xc) in w.chunks_exact(GROUP_ROWS * CHUNK_ROW_BYTES).zip(x.chunks_exact(CHUNK_COLS)) {
        for (a, row) in acc.iter_mut().zip(wc.chunks_exact(CHUNK_ROW_BYTES)) {
            let mut s: i32 = 0;
            for (b, xp) in row.iter().zip(xc.chunks_exact(2)) {
                if let [x0, x1] = *xp {
                    // |term| ≤ 8·128; a chunk sums to ≤ 32,768: no overflow inside a chunk.
                    s += nib(*b) * i32::from(x0 as i8) + nib(*b >> 4) * i32::from(x1 as i8);
                }
            }
            // The caller (engine admission) bounds the whole-row accumulator within i32.
            *a = a.wrapping_add(s);
        }
    }
    true
}

/// One 4-row group with the selected implementation. Same contract as the scalar reference.
pub fn gemv_q4_group(simd: Simd, w: &[u8], x: &[u8], acc: &mut [i32; 4]) -> bool {
    match simd.0 {
        Kind::Scalar => gemv_q4_group_scalar(w, x, acc),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Kind::Avx2 => gemv_q4_group_scalar(w, x, acc),
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        Kind::Neon | Kind::NeonDot => {
            if x.len() % CHUNK_COLS != 0 || w.len() != group_bytes(x.len()) {
                return false;
            }
            // SAFETY: lengths checked just above; the `Simd` token carries the CPU-feature promise.
            unsafe { of_set!(simd, gemv_q4_group(w, x, acc)) };
            true
        }
    }
}

/// The kernels, written once and built for each of the two instruction sets of [`crate::dot`].
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
macro_rules! kernels {
($set:ident, $features:tt) => {
mod $set {
    use core::arch::aarch64::*;
    use crate::dot::$set::small;

    /// # Safety
    /// `x.len()` is a multiple of 32, `w.len() == x.len() / 32 * 64`, and the CPU has the features of this set with
    /// FP/SIMD enabled.
    #[target_feature(enable = $features)]
    pub unsafe fn gemv_q4_group(w: &[u8], x: &[u8], acc: &mut [i32; 4]) {
        let chunks = x.len() / 32;
        let (mut wp, mut xp) = (w.as_ptr(), x.as_ptr());
        let m4 = vdupq_n_u8(0x0f);
        let eight = vdupq_n_u8(8);
        let mut a = [vdupq_n_s32(0); 4];
        for _ in 0..chunks {
            // De-interleave the 32 activations once; reuse for the four rows.
            let x0 = vreinterpretq_s8_u8(vld1q_u8(xp));
            let x1 = vreinterpretq_s8_u8(vld1q_u8(xp.add(16)));
            let xe = vuzp1q_s8(x0, x1); // even columns
            let xo = vuzp2q_s8(x0, x1); // odd columns
            for (r, ar) in a.iter_mut().enumerate() {
                let v = vld1q_u8(wp.add(16 * r));
                // nibble → signed: (n ^ 8) − 8
                let lo = vreinterpretq_s8_u8(vsubq_u8(veorq_u8(vandq_u8(v, m4), eight), eight));
                let hi = vreinterpretq_s8_u8(vsubq_u8(veorq_u8(vshrq_n_u8::<4>(v), eight), eight));
                *ar = small(*ar, lo, xe);
                *ar = small(*ar, hi, xo);
            }
            wp = wp.add(64);
            xp = xp.add(32);
        }
        for (o, v) in acc.iter_mut().zip(a) {
            *o = o.wrapping_add(vaddvq_s32(v));
        }
    }
}
};
}
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
kernels!(neon, "neon,dotprod");
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
kernels!(plain, "neon");

/// Pack one group: `rows[r][c]` are weights in −8..=7 for four rows over `cols` columns (multiple of 32).
/// Build-side helper; returns false if a length or a value is out of range.
pub fn pack_group(rows: [&[i8]; 4], out: &mut [u8]) -> bool {
    let cols = rows[0].len();
    if cols % CHUNK_COLS != 0 || rows.iter().any(|r| r.len() != cols) || out.len() != group_bytes(cols) {
        return false;
    }
    if rows.iter().any(|r| r.iter().any(|v| !(-8..=7).contains(v))) {
        return false;
    }
    for (c, chunk) in out.chunks_exact_mut(GROUP_ROWS * CHUNK_ROW_BYTES).enumerate() {
        for (r, dst) in chunk.chunks_exact_mut(CHUNK_ROW_BYTES).enumerate() {
            let src = rows.get(r).and_then(|row| row.get(c * CHUNK_COLS..(c + 1) * CHUNK_COLS));
            let Some(src) = src else { return false };
            for (d, p) in dst.iter_mut().zip(src.chunks_exact(2)) {
                if let [lo, hi] = *p {
                    *d = (lo as u8 & 0x0f) | ((hi as u8 & 0x0f) << 4);
                }
            }
        }
    }
    true
}

/// Hint that the `lines` cache lines from `p` on will be read soon. No value depends on it.
///
/// # Safety
/// None beyond running on AArch64: `PRFM` does not fault on any address.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline(always)]
pub(crate) unsafe fn prefetch(p: *const u8, lines: usize) {
    for i in 0..lines {
        // SAFETY: a hint; it reads no register but the address, writes none and changes no flag.
        unsafe { core::arch::asm!("prfm pldl1keep, [{0}]", in(reg) p.wrapping_add(64 * i), options(nostack, preserves_flags, readonly)) };
    }
}

/// The CPU's free-running counter (`CNTVCT_EL0`), for the bench feature `prof`; its rate is [`tick_hz`].
/// Without the feature, and on other architectures, 0: nothing is read and no time is measured.
pub fn ticks() -> u64 {
    #[cfg(all(feature = "prof", target_arch = "aarch64"))]
    {
        let v: u64;
        // SAFETY: reads one system register that EL0 and EL1 may read on the platforms this runs on (the
        // build host's OS and heqk both leave the virtual counter readable); writes nothing but `v`.
        unsafe { core::arch::asm!("mrs {0}, cntvct_el0", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }
    #[cfg(not(all(feature = "prof", target_arch = "aarch64")))]
    0
}

/// Ticks per second of [`ticks`] (`CNTFRQ_EL0`); 0 where `ticks` is 0.
pub fn tick_hz() -> u64 {
    #[cfg(all(feature = "prof", target_arch = "aarch64"))]
    {
        let v: u64;
        // SAFETY: as `ticks`.
        unsafe { core::arch::asm!("mrs {0}, cntfrq_el0", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }
    #[cfg(not(all(feature = "prof", target_arch = "aarch64")))]
    0
}
