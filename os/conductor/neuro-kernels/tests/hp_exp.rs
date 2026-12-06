// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `hp::exp_neg` against its defining arithmetic (signed, 128-bit rounding), which the unsigned form replaced:
//! the same bits for every input.
use neuro_kernels::hp::{exp_neg, rsr, EXP_FRAC, LOG2E_Q40, POW2_TABLE};

/// `exp_neg` as it was defined before the unsigned form.
fn defining(x: i64) -> i64 {
    if x >= 0 {
        return 1 << EXP_FRAC;
    }
    let y = rsr(i128::from(x.unsigned_abs().min(1 << 40)) * i128::from(LOG2E_Q40), 32);
    let n = (y >> 24) as u32;
    if n >= 31 {
        return 0;
    }
    let frac = (y & 0xff_ffff) as u32;
    let g = (1u32 << 24) - frac;
    let k = (g >> 16) as usize;
    let rem = i64::from(g & 0xffff);
    let lo = i64::from(POW2_TABLE.get(k).copied().unwrap_or(0));
    let hi = i64::from(POW2_TABLE.get(k + 1).copied().unwrap_or(1 << 31));
    let v = lo + (((hi - lo) * rem + (1 << 15)) >> 16);
    (v + (1i64 << n)) >> (n + 1)
}

#[test]
fn exp_neg_is_its_defining_arithmetic_bit_for_bit() {
    // The table rises (the unsigned form relies on it) and ends at or below 2.
    assert!(POW2_TABLE.windows(2).all(|w| w[0] <= w[1]) && u64::from(POW2_TABLE[256]) <= 1 << 31);
    // Every input down to −24 in steps of 5/65536, which covers every table cell and every integer part that
    // gives a non-zero result; then the points around each power-of-two boundary, and the far ends.
    for x in (-(24i64 << 16)..=0).step_by(5) {
        assert_eq!(exp_neg(x), defining(x), "x {x}");
    }
    for n in 0..=40i64 {
        let at = -((n << 16) * 45_426 / 65_536); // n · ln 2 in Q16, roughly: where the integer part changes
        for x in at - 300..=at + 300 {
            assert_eq!(exp_neg(x), defining(x), "x {x}");
        }
    }
    for x in [1, 0, -1, -2, -(1 << 20), -(1 << 30), -(1 << 40), -(1 << 40) - 1, -(1 << 50), i64::MIN + 1, i64::MIN, i64::MAX] {
        assert_eq!(exp_neg(x), defining(x), "x {x}");
    }
}
