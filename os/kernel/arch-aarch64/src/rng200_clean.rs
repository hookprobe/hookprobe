// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! BCM2712 hardware random number generator: the STRICT, fail-closed leaf behind the kernel's production entropy
//! source (`kernel::entropy::HwTrng`). Bench feature `cleanroom-drivers`; same public contract as `rng200.rs`.
//!
//! # Sources
//!
//! Written from permissively licensed references and the device tree only.
//!
//! - **Register facts:** FreeBSD `sys/arm/broadcom/bcm2835/bcm2835_rng.c` (BSD-2-Clause, its `bcm2838` / `bcm2711-rng200`
//!   configuration) and OpenBSD `sys/dev/fdt/bcm2711_rng.c` (ISC). Only these facts are taken, no code:
//!   - `CTRL` is at `0x00`. Its RBGEN field is bits 12:0, and bit 0 enables the generator.
//!   - `FIFO_DATA` is at `0x20`. Each read returns one 32-bit word.
//!   - `FIFO_COUNT` is at `0x24`. Bits 7:0 are the number of words ready.
//!   - This variant needs no warm-up write and has no interrupt mask.
//! - **Address:** device-tree node `rng@7d208000` (`brcm,bcm2711-rng200`). The bus-to-CPU window adds
//!   `0x10_0000_0000`, giving CPU-phys `0x10_7D20_8000`. `mmu_cm5`'s identity map covers it as Device-nGnRnE (GB 65).
//!
//! # Health
//!
//! The block's own status and health bits are not used, because no permissively licensed source documents them.
//! Health is checked in software from public specifications instead:
//!
//! - **Repetition count test** (NIST SP 800-90B §4.4.1) over 32-bit samples. `hal::rct::CUTOFF` (4) identical
//!   consecutive words latch a failure (cutoff derivation in `hal::rct`).
//! - **Absent or dead bus:** a `FIFO_COUNT` read of all-ones is treated as no device.
//! - **Stall:** an empty FIFO for [`POLLS`] reads restarts the generator once, as FreeBSD does on repeated
//!   underruns. A second stall latches the failure.
//!
//! A latched failure makes every later read `None` until reboot: a device with a dead or broken generator must
//! refuse to run, not run weak.
//!
//! # Policy (unchanged from `rng200.rs`)
//!
//! - Every read is `Option`.
//! - `CNTPCT_EL0` is never mixed in, never consulted and never a substitute.
//! - Every hardware wait is bounded.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

const BASE: usize = 0x10_7D20_8000;
const CTRL: usize = 0x00;
const FIFO_DATA: usize = 0x20;
const FIFO_COUNT: usize = 0x24;

const RBGEN_FIELD: u32 = 0x1FFF;
const RBGEN_ON: u32 = 0x1;
const COUNT_WORDS: u32 = 0xFF;

/// Reads of `FIFO_COUNT` before an empty FIFO counts as a stall.
pub const POLLS: u32 = 1_000_000;
/// Bound on waiting for another core to finish a read.
const LOCK_SPINS: u32 = 1_000_000;

const OFF: u8 = 0;
const ON: u8 = 1;
const FAILED: u8 = 2;

static STATE: AtomicU8 = AtomicU8::new(OFF);
static BUSY: AtomicBool = AtomicBool::new(false);
static LAST: AtomicU32 = AtomicU32::new(0);
static RUN: AtomicU32 = AtomicU32::new(0);

fn rd(off: usize) -> u32 {
    // SAFETY: BASE+off is the rng200 register block, Device memory identity-mapped on cm5 (module doc).
    unsafe { read_volatile((BASE + off) as *const u32) }
}

fn wr(off: usize, v: u32) {
    // SAFETY: as `rd`.
    unsafe { write_volatile((BASE + off) as *mut u32, v) }
}

fn enable() {
    wr(CTRL, (rd(CTRL) & !RBGEN_FIELD) | RBGEN_ON);
}

fn disable() {
    wr(CTRL, rd(CTRL) & !RBGEN_FIELD);
}

/// Words ready, or `None` when the bus reads as all-ones (no device answering).
fn ready() -> Option<u32> {
    let c = rd(FIFO_COUNT);
    if c == u32::MAX {
        None
    } else {
        Some(c & COUNT_WORDS)
    }
}

/// Wait (bounded) for at least one word. `Some(false)` = stalled, `None` = no device.
fn wait_word() -> Option<bool> {
    for _ in 0..POLLS {
        if ready()? > 0 {
            return Some(true);
        }
        core::hint::spin_loop();
    }
    Some(false)
}

/// One health-tested 32-bit word. Caller holds `BUSY`.
fn word_locked() -> Option<u32> {
    match STATE.load(Ordering::Acquire) {
        FAILED => return None,
        OFF => {
            enable();
            STATE.store(ON, Ordering::Release);
        }
        _ => {}
    }
    let got = match wait_word() {
        Some(true) => true,
        Some(false) => {
            disable();
            enable();
            wait_word() == Some(true)
        }
        None => false,
    };
    if !got {
        STATE.store(FAILED, Ordering::Release);
        return None;
    }
    let w = rd(FIFO_DATA);
    match hal::rct::step(LAST.load(Ordering::Relaxed), RUN.load(Ordering::Relaxed), w) {
        Some(run) => {
            LAST.store(w, Ordering::Relaxed);
            RUN.store(run, Ordering::Relaxed);
            Some(w)
        }
        None => {
            STATE.store(FAILED, Ordering::Release);
            None
        }
    }
}

fn word() -> Option<u32> {
    let mut spins = 0u32;
    while BUSY.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        spins += 1;
        if spins >= LOCK_SPINS {
            return None;
        }
        core::hint::spin_loop();
    }
    let w = word_locked();
    BUSY.store(false, Ordering::Release);
    w
}

/// The production entropy read: one 64-bit word of genuine hardware randomness,
/// or `None` if the TRNG is absent, wedged, or failed its health test.
///
/// Both halves must come from the FIFO; a partial read is discarded rather than
/// padded, so a half-dead FIFO cannot smuggle a predictable 32 bits into a key.
pub fn next_word_strict() -> Option<u64> {
    let lo = word()?;
    let hi = word()?;
    Some(u64::from(lo) | (u64::from(hi) << 32))
}
