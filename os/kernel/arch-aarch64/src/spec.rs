// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Spectre-v1 value barriers (PS-30). A bounds check is a branch, and a mispredicted branch runs the refused path
//! speculatively. These helpers turn the check into a DATA dependency, CMP + CSEL, followed by CSDB. Later
//! instructions then cannot speculate on a value the comparison would have refused. (The pattern is the Arm
//! "Cache Speculation Side-channels" guidance for CSDB; ours, not transcribed from any GPL source.)

/// `p` if `a >= b` (unsigned), else `alt`.
#[inline(always)]
pub fn sel_ge(p: u64, a: u64, b: u64, alt: u64) -> u64 {
    let r: u64;
    // SAFETY: register-only compare/select plus a speculation barrier; no memory access.
    unsafe {
        core::arch::asm!(
            "cmp {a}, {b}",
            "csel {r}, {p}, {alt}, hs",
            "csdb",
            a = in(reg) a, b = in(reg) b, p = in(reg) p, alt = in(reg) alt, r = lateout(reg) r,
            options(nomem, nostack),
        )
    };
    r
}
