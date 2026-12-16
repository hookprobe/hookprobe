// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! BCM2712 hardware random number generator for HBoot: per-boot entropy for the attestation nonce and the attestation
//! seed. Bench feature `cleanroom-drivers`; same public contract as `rng.rs`.
//!
//! # Sources
//!
//! Written from permissively licensed references and the device tree only (same as `arch_aarch64::rng200_clean`):
//!
//! - **Register facts:** FreeBSD `bcm2835_rng.c` (BSD-2-Clause, the `bcm2711-rng200` configuration) and OpenBSD
//!   `bcm2711_rng.c` (ISC):
//!   - `CTRL` is at `0x00`, with RBGEN in bits 12:0 (bit 0 enables).
//!   - `FIFO_DATA` is at `0x20`.
//!   - `FIFO_COUNT` is at `0x24`, with bits 7:0 the number of words ready.
//! - **Address:** device tree `rng@7d208000`, CPU-phys `0x10_7D20_8000`, inside HBoot's EL2 identity map (GB 65,
//!   Device-nGnRnE).
//!
//! # Policy: boot robustness first (unchanged from `rng.rs`)
//!
//! - Every hardware wait is bounded. After one restart, a stalled FIFO is latched dead and never waited on again
//!   this boot, so a wedged or absent generator costs at most two bounded waits.
//! - The physical counter `CNTPCT_EL0` is always folded in. Each output word is the generator word XOR a SplitMix64
//!   mix of the counter and the word index, so output is never all-zero. A dead generator degrades to
//!   counter-derived bytes instead of stopping the boot.
//! - Health: the NIST SP 800-90B §4.4.1 repetition count test (the same as `hal::rct`, copied below because HBoot
//!   does not link `hal`). Words after a failure are still mixed in, but are not counted as genuine.
//! - [`fill`] returns the number of genuine 32-bit generator words obtained, so the console shows whether the
//!   silicon RNG is live.

use core::ptr::{read_volatile, write_volatile};

const BASE: usize = 0x10_7D20_8000;
const CTRL: usize = 0x00;
const FIFO_DATA: usize = 0x20;
const FIFO_COUNT: usize = 0x24;

const RBGEN_FIELD: u32 = 0x1FFF;
const RBGEN_ON: u32 = 0x1;
const COUNT_WORDS: u32 = 0xFF;

/// Reads of `FIFO_COUNT` before an empty FIFO counts as a stall.
const POLLS: u32 = 1_000_000;
/// NIST SP 800-90B §4.4.1 cutoff, identical to `hal::rct::CUTOFF`.
const RCT_CUTOFF: u32 = 4;

fn rd(off: usize) -> u32 {
    #[cfg(feature = "rngfault")]
    if let Some(v) = fault::rd(off) {
        return v;
    }
    // SAFETY: BASE+off is the rng200 register block, Device memory in HBoot's EL2 identity map (module doc).
    unsafe { read_volatile((BASE + off) as *const u32) }
}

fn wr(off: usize, v: u32) {
    #[cfg(feature = "rngfault")]
    fault::wr(off, v);
    // SAFETY: as `rd`.
    unsafe { write_volatile((BASE + off) as *mut u32, v) }
}

fn cntpct() -> u64 {
    let v: u64;
    // SAFETY: reading the physical counter has no side effects.
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack)) };
    v
}

/// SplitMix64 finaliser (public domain, S. Vigna): spreads a counter value over all 64 bits.
fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn rct_step(prev: u32, run: u32, word: u32) -> Option<u32> {
    let run = if run > 0 && word == prev { run + 1 } else { 1 };
    if run >= RCT_CUTOFF {
        None
    } else {
        Some(run)
    }
}

/// Bounded wait for one word: `true` when one is ready, `false` on a stall or when the bus reads as all-ones.
fn wait_word() -> bool {
    for _ in 0..POLLS {
        let c = rd(FIFO_COUNT);
        if c == u32::MAX {
            return false;
        }
        if c & COUNT_WORDS > 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Fill `dest` with hardware entropy, folding the physical counter in
/// unconditionally (defense-in-depth). Returns the count of genuine TRNG words
/// obtained — a bring-up readout of whether the silicon RNG is live.
pub fn fill(dest: &mut [u8]) -> u32 {
    wr(CTRL, (rd(CTRL) & !RBGEN_FIELD) | RBGEN_ON);
    let mut alive = true;
    let mut restarted = false;
    let mut healthy = true;
    let (mut prev, mut run) = (0u32, 0u32);
    let mut live = 0u32;
    for (i, chunk) in dest.chunks_mut(4).enumerate() {
        let mut hw = 0u32;
        if alive {
            let mut ok = wait_word();
            if !ok && !restarted {
                restarted = true;
                wr(CTRL, rd(CTRL) & !RBGEN_FIELD);
                wr(CTRL, (rd(CTRL) & !RBGEN_FIELD) | RBGEN_ON);
                ok = wait_word();
            }
            if ok {
                hw = rd(FIFO_DATA);
                if healthy {
                    match rct_step(prev, run, hw) {
                        Some(r) => {
                            run = r;
                            prev = hw;
                            live += 1;
                        }
                        None => healthy = false,
                    }
                }
            } else {
                alive = false;
            }
        }
        let w = hw ^ (mix(cntpct() ^ ((i as u64) << 48)) as u32);
        chunk.copy_from_slice(&w.to_le_bytes()[..chunk.len()]);
    }
    live
}

/// A fresh 32-byte attestation nonce for this boot, plus the count of genuine
/// TRNG words that backed it (8 = fully hardware-random).
pub fn hw_nonce() -> ([u8; 32], u32) {
    #[cfg(feature = "rngfault")]
    fault::selftest();
    let mut n = [0u8; 32];
    let live = fill(&mut n);
    (n, live)
}

/// BENCH ONLY (`HBOOT_FEATURES=cleanroom-drivers,rngfault`, never in a shipped HBoot): fault injection at the register
/// boundary. [`selftest`] runs [`fill`] under each fault and prints `[P-hb-rng-fault]` rows, then leaves the bus
/// DEAD, so the real boot nonce of this boot is taken with no generator at all: the boot must go on (counter-derived
/// nonce, `hw-trng words=0`) and reach the kernel.
#[cfg(feature = "rngfault")]
mod fault {
    use super::{cntpct, fill, CTRL, FIFO_COUNT, FIFO_DATA, RBGEN_FIELD};
    use crate::{puthex, puts};

    const NONE: u8 = 0;
    const STALL_ONCE: u8 = 1;
    const STALL: u8 = 2;
    const STUCK: u8 = 3;
    const DEAD: u8 = 4;
    // HBoot runs on one core with no concurrency here: a plain static is enough.
    static mut MODE: u8 = NONE;

    fn mode() -> u8 {
        // SAFETY: single core, no interrupts (module doc).
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(MODE)) }
    }
    fn set(m: u8) {
        // SAFETY: as `mode`.
        unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(MODE), m) }
    }

    pub(super) fn rd(off: usize) -> Option<u32> {
        match (mode(), off) {
            (STALL_ONCE | STALL, FIFO_COUNT) => Some(0),
            (STUCK, FIFO_DATA) => Some(0x5A5A_5A5A),
            (DEAD, _) => Some(u32::MAX),
            _ => None,
        }
    }

    pub(super) fn wr(off: usize, v: u32) {
        if off == CTRL && v & RBGEN_FIELD == 0 && mode() == STALL_ONCE {
            set(NONE);
        }
    }

    fn freq() -> u64 {
        let f: u64;
        // SAFETY: reading the counter frequency has no side effects.
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
        f.max(1)
    }

    /// One row: fill 32 bytes under `m`; print the genuine words, the time, and whether the bytes are all-zero or
    /// equal to the previous row's.
    fn row(name: &str, m: u8, prev: &mut [u8; 32]) {
        set(m);
        let mut b = [0u8; 32];
        let t0 = cntpct();
        let live = fill(&mut b);
        let us = (cntpct() - t0) * 1_000_000 / freq();
        let zero = b.iter().all(|&x| x == 0);
        let same = b == *prev;
        *prev = b;
        puts(" [P-hb-rng-fault] ");
        puts(name);
        puts(" live=");
        puthex(live as u64);
        puts(" us=");
        puthex(us);
        puts(if zero { " ALL-ZERO" } else { " nonzero" });
        puts(if same { " SAME-AS-PREV\n" } else { " fresh\n" });
    }

    pub(super) fn selftest() {
        let mut prev = [0u8; 32];
        row("clean", NONE, &mut prev);
        row("stall-once", STALL_ONCE, &mut prev);
        row("stall", STALL, &mut prev);
        row("stuck", STUCK, &mut prev);
        row("dead-bus", DEAD, &mut prev);
        puts(" [P-hb-rng-fault] expect: clean 8, stall-once 8, stall 0 (two bounded waits), stuck 3, dead-bus 0; all nonzero and fresh\n");
        puts(" [P-hb-rng-fault] this boot's real nonce is taken with the bus DEAD: the boot must go on\n");
        set(DEAD);
    }
}
