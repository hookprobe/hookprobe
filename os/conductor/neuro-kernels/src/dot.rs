// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The one thing the two NEON sets differ in: how products of bytes are added up.
//!
//! Cortex-A76 has the dot-product instruction (`SDOT`, `FEAT_DotProd`). Cortex-A72 and A53 do not; there the same sum
//! takes widening multiplies and pairwise adds. Everything else in the matrix kernels is plain AArch64 NEON, so each
//! kernel is written once (`kernels!` in its file) and built twice, and both give the scalar reference's value bit for bit.
//! The cheaper product is the exception: its loops for cores without `SDOT` are written by themselves (`kqf_plain.rs`).
//!
//! **What the callers may rely on** is the sum of the four lanes, not which lane a product went to: the sets place them
//! differently. Every kernel adds the four lanes of a row together before it uses them.

/// Call a kernel of the set that the token stands for.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
macro_rules! of_set {
    ($simd:expr, $f:ident($($a:expr),* $(,)?)) => {
        if $simd.has_dot() { neon::$f($($a),*) } else { plain::$f($($a),*) }
    };
}
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub(crate) use of_set;

/// With `SDOT`.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub(crate) mod neon {
    use core::arch::aarch64::*;

    /// `acc` plus the sixteen products `a · x`, any signed bytes.
    #[inline]
    #[target_feature(enable = "neon,dotprod")]
    pub unsafe fn any(acc: int32x4_t, a: int8x16_t, x: int8x16_t) -> int32x4_t {
        vdotq_s32(acc, a, x)
    }

    /// As [`any`], for `a` in −63..=63.
    #[inline]
    #[target_feature(enable = "neon,dotprod")]
    pub unsafe fn small(acc: int32x4_t, a: int8x16_t, x: int8x16_t) -> int32x4_t {
        vdotq_s32(acc, a, x)
    }

    /// `acc` plus the 32 products `a0 · x0` and `a1 · x1`, for `a0` and `a1` in −63..=63.
    #[inline]
    #[target_feature(enable = "neon,dotprod")]
    pub unsafe fn small2(acc: int32x4_t, a0: int8x16_t, x0: int8x16_t, a1: int8x16_t, x1: int8x16_t) -> int32x4_t {
        vdotq_s32(vdotq_s32(acc, a0, x0), a1, x1)
    }
}

/// Without it: products in 16 bits, added in pairs into 32.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub(crate) mod plain {
    use core::arch::aarch64::*;

    /// As [`super::neon::any`]. One product fits 16 bits (at most 2^14); two might not (`−128 · −128` twice is 2^15),
    /// so each half goes into 32 bits by itself.
    #[inline]
    #[target_feature(enable = "neon")]
    pub unsafe fn any(acc: int32x4_t, a: int8x16_t, x: int8x16_t) -> int32x4_t {
        vpadalq_s16(vpadalq_s16(acc, vmull_s8(vget_low_s8(a), vget_low_s8(x))), vmull_high_s8(a, x))
    }

    /// As [`super::neon::small`]. Two products in one 16-bit lane: at most 2 · 63 · 128 = 16,128.
    #[inline]
    #[target_feature(enable = "neon")]
    pub unsafe fn small(acc: int32x4_t, a: int8x16_t, x: int8x16_t) -> int32x4_t {
        vpadalq_s16(acc, vmlal_high_s8(vmull_s8(vget_low_s8(a), vget_low_s8(x)), a, x))
    }

    /// As [`super::neon::small2`]. Four products in one 16-bit lane: at most 4 · 63 · 128 = 32,256, below 2^15.
    #[inline]
    #[target_feature(enable = "neon")]
    pub unsafe fn small2(acc: int32x4_t, a0: int8x16_t, x0: int8x16_t, a1: int8x16_t, x1: int8x16_t) -> int32x4_t {
        let t = vmlal_high_s8(vmull_s8(vget_low_s8(a0), vget_low_s8(x0)), a0, x0);
        vpadalq_s16(acc, vmlal_high_s8(vmlal_s8(t, vget_low_s8(a1), vget_low_s8(x1)), a1, x1))
    }
}

#[cfg(all(test, target_arch = "aarch64", target_feature = "neon"))]
mod tests {
    use core::arch::aarch64::*;

    /// A mix-up gives the right numbers on a core that has both, and an undefined instruction on one that does not.
    #[test]
    fn each_token_takes_its_own_set() {
        // SAFETY: the tokens are read, not run.
        let (plain, dot) = unsafe { (crate::Simd::neon(), crate::Simd::neon_dot()) };
        assert_eq!([plain.has_dot(), plain.ahead(512).batch_only().has_dot(), dot.has_dot(), dot.ahead(512).batch_only().has_dot()], [false, false, true, true]);
        mod neon {
            pub fn which() -> &'static str {
                "with"
            }
        }
        mod plain {
            pub fn which() -> &'static str {
                "without"
            }
        }
        assert_eq!([of_set!(plain, which()), of_set!(dot, which())], ["without", "with"]);
    }

    /// The bounds the comments state, at their ends and around them, against the plain sum.
    #[test]
    fn the_sums_are_exact_up_to_the_ends_of_the_range() {
        let ends = [-128i8, -127, -64, -1, 0, 1, 63, 127];
        for a in ends {
            for x in ends {
                for b in [-63i8, 0, 32, 63] {
                    let n = i32::from(a) * i32::from(x);
                    // SAFETY: the host has NEON.
                    unsafe {
                        let (va, vx, vb) = (vdupq_n_s8(a), vdupq_n_s8(x), vdupq_n_s8(b));
                        let acc = vdupq_n_s32(7);
                        assert_eq!(vaddvq_s32(super::plain::any(acc, va, vx)), 28 + 16 * n, "{a} {x}");
                        if a.unsigned_abs() <= 63 {
                            assert_eq!(vaddvq_s32(super::plain::small(acc, va, vx)), 28 + 16 * n, "{a} {x}");
                            let m = i32::from(b) * i32::from(x);
                            assert_eq!(vaddvq_s32(super::plain::small2(acc, va, vx, vb, vx)), 28 + 16 * (n + m), "{a} {b} {x}");
                        }
                    }
                }
            }
        }
    }
}
