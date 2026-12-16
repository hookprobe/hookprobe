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
    #[cfg(feature = "rngfault")]
    if let Some(v) = fault::rd(off) {
        return v;
    }
    // SAFETY: BASE+off is the rng200 register block, Device memory identity-mapped on cm5 (module doc).
    unsafe { read_volatile((BASE + off) as *const u32) }
}

fn wr(off: usize, v: u32) {
    #[cfg(feature = "rngfault")]
    fault::wr(off, v);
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

/// BENCH ONLY (kernel feature `rngfault`, forbidden in shipping): fault injection at the register boundary, and the
/// `[P-rng-fault]` boot gate that drives the strict leaf through each failure. The faults replace what the driver
/// reads; the real block is still read and written underneath.
#[cfg(feature = "rngfault")]
pub mod fault {
    use super::{BUSY, CTRL, FIFO_COUNT, FIFO_DATA, LAST, OFF, ON, FAILED, RBGEN_FIELD, RUN, STATE};
    use core::sync::atomic::{AtomicU8, Ordering};

    /// No fault.
    pub const NONE: u8 = 0;
    /// The FIFO reads empty until the generator is restarted (one disable write clears it).
    pub const STALL_ONCE: u8 = 1;
    /// The FIFO reads empty for good.
    pub const STALL: u8 = 2;
    /// Every data word is the same value.
    pub const STUCK: u8 = 3;
    /// The bus reads all-ones (no device answering).
    pub const DEAD: u8 = 4;
    const STUCK_WORD: u32 = 0x5A5A_5A5A;

    static MODE: AtomicU8 = AtomicU8::new(NONE);

    pub(super) fn rd(off: usize) -> Option<u32> {
        match (MODE.load(Ordering::Relaxed), off) {
            (STALL_ONCE | STALL, FIFO_COUNT) => Some(0),
            (STUCK, FIFO_DATA) => Some(STUCK_WORD),
            (DEAD, _) => Some(u32::MAX),
            _ => None,
        }
    }

    pub(super) fn wr(off: usize, v: u32) {
        if off == CTRL && v & RBGEN_FIELD == 0 && MODE.load(Ordering::Relaxed) == STALL_ONCE {
            MODE.store(NONE, Ordering::Relaxed);
        }
    }

    fn ticks() -> (u64, u64) {
        let (c, f): (u64, u64);
        // SAFETY: reading the counter and its frequency has no side effects.
        unsafe {
            core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) c, options(nostack));
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack));
        }
        (c, f.max(1))
    }

    fn us_since(t0: u64) -> u64 {
        let (c, f) = ticks();
        (c - t0) * 1_000_000 / f
    }

    fn reset(mode: u8) {
        MODE.store(mode, Ordering::Relaxed);
        LAST.store(0, Ordering::Relaxed);
        RUN.store(0, Ordering::Relaxed);
        STATE.store(OFF, Ordering::Release);
    }

    /// One gate step: what the reads returned and how long they took.
    #[derive(Clone, Copy, Default)]
    pub struct Step {
        pub ok: bool,
        pub us: u64,
        pub detail: u32,
    }

    /// Run the gate. Must run before any other consumer of the leaf (single core, early boot): while a fault is
    /// injected the leaf returns `None` or, under `STUCK`, a predictable word. Returns the steps in order:
    /// stall-once (recovers through the restart), stall (latches, the second read does not wait), stuck (the
    /// repetition count test latches within 4 words), dead bus (refused at once), clean (4 distinct words).
    /// If the leaf was already failed before the gate, nothing is injected and `None` is returned: a real
    /// failure is never cleared by a test.
    pub fn gate() -> Option<[Step; 5]> {
        if STATE.load(Ordering::Acquire) == FAILED || BUSY.load(Ordering::Acquire) {
            return None;
        }
        let mut out = [Step::default(); 5];
        // 1. stall once: the restart recovers it.
        reset(STALL_ONCE);
        let (t0, _) = ticks();
        let w = super::next_word_strict();
        out[0] = Step { ok: w.is_some() && STATE.load(Ordering::Acquire) == ON, us: us_since(t0), detail: 0 };
        // 2. stall for good: latched; the second read must not wait again.
        reset(STALL);
        let (t0, _) = ticks();
        let a = super::next_word_strict();
        let first = us_since(t0);
        let (t1, _) = ticks();
        let b = super::next_word_strict();
        let second = us_since(t1);
        out[1] = Step { ok: a.is_none() && b.is_none() && STATE.load(Ordering::Acquire) == FAILED && second < 1_000, us: first, detail: second as u32 };
        // 3. stuck words: the repetition count test latches; count the 64-bit reads that got through first.
        reset(STUCK);
        let (t0, _) = ticks();
        let mut through = 0u32;
        while through < 8 && super::next_word_strict().is_some() {
            through += 1;
        }
        out[2] = Step { ok: through <= 1 && STATE.load(Ordering::Acquire) == FAILED, us: us_since(t0), detail: through };
        // 4. dead bus: refused at once.
        reset(DEAD);
        let (t0, _) = ticks();
        let d = super::next_word_strict();
        out[3] = Step { ok: d.is_none() && STATE.load(Ordering::Acquire) == FAILED, us: us_since(t0), detail: 0 };
        // 5. clean again: the real generator, four distinct words.
        reset(NONE);
        let (t0, _) = ticks();
        let mut w = [0u64; 4];
        let mut got = 0u32;
        for x in w.iter_mut() {
            if let Some(v) = super::next_word_strict() {
                *x = v;
                got += 1;
            }
        }
        let distinct = (0..4).all(|i| (i + 1..4).all(|j| w[i] != w[j]));
        out[4] = Step { ok: got == 4 && distinct && STATE.load(Ordering::Acquire) == ON, us: us_since(t0), detail: got };
        Some(out)
    }
}
