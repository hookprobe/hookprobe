// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0061 M3/D3 (gap PS-27), BENCH feature `framefree` (never shipped; `tools/ci/shipping_guard.py` forbids it):
//! ONE frame allocator with free for both MMU backends — the CM5 runtime pool (`mmu_cm5`, 0x3000_0000..0x3800_0000,
//! 32,768 frames) and the QEMU pool (`mmu`, the image end .. RAM_END) — over `hal::framemap`'s bitmap.
//!
//! Without `framefree`, QEMU keeps its LIFO free list and CM5 its bump allocator, byte-identical.
//!
//! The rules this layer adds to the pure map:
//! * **zero on alloc AND scrub on free** (4 KiB of zeros, then `dsb ish`);
//! * **context**: core 0 only and never in IRQ context — `handle_irq` marks the IRQ context (`irq_enter`, cleared on
//!   every way out of the handler); a free there, or on another core, is refused and counted. An alloc there is
//!   counted (`irq_allocs`) but served, so an audit miss shows up as a number rather than a broken boot;
//! * **use-after-unmap**: a free walks the live EL0 address spaces' tables — the kernel root plus every root
//!   `new_addr_space` registered (only their PRIVATE L1 entries; the shared ones are the kernel's) — and refuses and
//!   counts the free of a frame still reachable as a page table or as an EL0-accessible leaf. Caller contract: free
//!   only after every mapping is gone and its TLBI (`vae1is` / `aside1is` + `dsb ish`) completed;
//! * **pinned** frames (a DMA owner's): `reserve_region` (QEMU: virtio rings, packet pools, cap Untypeds, the JIT
//!   pool) pins what it hands out; `pin` / `unpin` for any other owner.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use hal::framemap::{FrameMap, Refuse, Stats, FRAME};

/// Capacity in 64-bit words: CM5 = 32,768 frames (the 128 MiB pool, 4 KiB per bitmap); QEMU = 131,072 frames (the
/// 512 MiB the QEMU map covers).
#[cfg(feature = "cm5")]
pub const WORDS: usize = 512;
#[cfg(not(feature = "cm5"))]
pub const WORDS: usize = 2048;

struct Cell(UnsafeCell<FrameMap<WORDS>>);
// SAFETY: core 0 only, never in IRQ context (checked below), so there is never a concurrent access.
unsafe impl Sync for Cell {}
static FM: Cell = Cell(UnsafeCell::new(FrameMap::new()));
static READY: AtomicBool = AtomicBool::new(false);
static BOOT_MPIDR: AtomicU64 = AtomicU64::new(u64::MAX);

#[allow(clippy::mut_from_ref)]
fn fm() -> &'static mut FrameMap<WORDS> {
    // SAFETY: see `Cell` — one core, no IRQ-context caller, no reentrancy (no callback re-enters the map).
    unsafe { &mut *FM.0.get() }
}

// --- context ---------------------------------------------------------------------------------------------------

static IN_IRQ: AtomicBool = AtomicBool::new(false);
static IRQ_ALLOCS: AtomicU64 = AtomicU64::new(0);
static DAIF_I_MASKED: AtomicU64 = AtomicU64::new(0);

/// `handle_irq` holds this for its whole body; `irq_leave` covers the ways out that never return (the excursion
/// watchdog's `resume_kernel`).
pub struct IrqGuard;
impl Drop for IrqGuard {
    fn drop(&mut self) {
        IN_IRQ.store(false, Ordering::Relaxed);
    }
}
pub fn irq_enter() -> IrqGuard {
    IN_IRQ.store(true, Ordering::Relaxed);
    IrqGuard
}
pub fn irq_leave() {
    IN_IRQ.store(false, Ordering::Relaxed);
}

fn mpidr() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, mpidr_el1", out(reg) v, options(nomem, nostack)) };
    v & 0xFF_00FF_FFFF
}

fn daif_i() -> bool {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, daif", out(reg) v, options(nomem, nostack)) };
    v & (1 << 7) != 0
}

/// True when this call may touch the map: core 0 (the core that initialised it) and not inside `handle_irq`.
/// DAIF.I alone is NOT the test: every boot self-test runs with IRQs masked (they are unmasked at the end of
/// `kmain`), so it is only counted (`daif_i_masked`).
fn context_ok() -> bool {
    if daif_i() {
        DAIF_I_MASKED.fetch_add(1, Ordering::Relaxed);
    }
    !IN_IRQ.load(Ordering::Relaxed) && mpidr() == BOOT_MPIDR.load(Ordering::Relaxed)
}

// --- the pool --------------------------------------------------------------------------------------------------

/// The pool `[base, base + nframes * 4 KiB)`; called once by the backend (QEMU `Mmu::init`, CM5 on first use).
pub fn init(base: usize, nframes: usize) {
    fm().init(base, nframes);
    BOOT_MPIDR.store(mpidr(), Ordering::Relaxed);
    READY.store(true, Ordering::Release);
}

pub fn ready() -> bool {
    READY.load(Ordering::Acquire)
}

fn zero(pa: usize, bytes: usize) {
    let p = pa as *mut u64;
    for i in 0..bytes / 8 {
        unsafe { core::ptr::write_volatile(p.add(i), 0) };
    }
    unsafe { core::arch::asm!("dsb ish", options(nostack)) };
}

/// One zeroed frame, or 0 when the pool is exhausted (or not initialised).
pub fn alloc() -> usize {
    if !ready() {
        return 0;
    }
    if !context_ok() {
        IRQ_ALLOCS.fetch_add(1, Ordering::Relaxed);
    }
    match fm().alloc() {
        Some(pa) => {
            zero(pa, FRAME);
            pa
        }
        None => 0,
    }
}

/// `bytes` (rounded up to frames) contiguous, zeroed, PINNED frames from the bump watermark, or 0.
pub fn reserve(bytes: usize) -> usize {
    if !ready() {
        return 0;
    }
    let n = bytes.div_ceil(FRAME);
    match fm().alloc_contig(n, true) {
        Some(pa) => {
            zero(pa, n * FRAME);
            pa
        }
        None => 0,
    }
}

/// Free one frame: context, pool / alignment / double / pinned checks, the use-after-unmap walk from `kernel_l1`
/// and the registered roots, then the scrub. Every refusal is counted.
pub fn free(pa: usize, kernel_l1: usize) -> Result<(), Refuse> {
    if !ready() {
        return Err(Refuse::OutOfPool);
    }
    if !context_ok() {
        fm().refuse_context();
        return Err(Refuse::Context);
    }
    fm().free_with(pa, |f| still_mapped(f, kernel_l1), |f| zero(f, FRAME))
}

pub fn pin(pa: usize) -> Result<(), Refuse> {
    fm().pin(pa)
}
pub fn unpin(pa: usize) -> Result<(), Refuse> {
    fm().unpin(pa)
}
pub fn is_allocated(pa: usize) -> bool {
    fm().is_allocated(pa)
}
pub fn watermark_pa() -> usize {
    fm().watermark_pa()
}
pub fn stats() -> Stats {
    fm().stats()
}
/// (in use, pinned) recounted from the bitmaps: the gate's cross-check of `stats`.
pub fn recount() -> (u64, u64) {
    fm().recount()
}
/// (allocations served in IRQ context, map operations with DAIF.I set, roots the registry could not hold).
pub fn context_counts() -> (u64, u64, u64) {
    (IRQ_ALLOCS.load(Ordering::Relaxed), DAIF_I_MASKED.load(Ordering::Relaxed), ROOTS_LOST.load(Ordering::Relaxed))
}

// --- the live address spaces (the walker's roots) ----------------------------------------------------------------

const ROOTS: usize = 256;
static ROOT_TAB: [AtomicUsize; ROOTS] = [const { AtomicUsize::new(0) }; ROOTS];
static ROOTS_LOST: AtomicU64 = AtomicU64::new(0);

/// `new_addr_space` registers each L1 root it hands out.
pub fn note_root(l1: usize) {
    if l1 == 0 {
        return;
    }
    for r in ROOT_TAB.iter() {
        if r.load(Ordering::Relaxed) == 0 {
            r.store(l1, Ordering::Relaxed);
            return;
        }
    }
    ROOTS_LOST.fetch_add(1, Ordering::Relaxed);
}

/// An address space's teardown removes its root BEFORE its tables are freed.
pub fn forget_root(l1: usize) {
    for r in ROOT_TAB.iter() {
        if r.load(Ordering::Relaxed) == l1 {
            r.store(0, Ordering::Relaxed);
        }
    }
}

/// The number of registered roots.
pub fn roots() -> usize {
    ROOT_TAB.iter().filter(|r| r.load(Ordering::Relaxed) != 0).count()
}

const OA: u64 = 0x0000_FFFF_FFFF_F000;
/// Table entries the walker has read (all frees): the walk's size, reported by `[P-frame-free]`.
static WALKED: AtomicU64 = AtomicU64::new(0);
pub fn walked() -> u64 {
    WALKED.load(Ordering::Relaxed)
}
const AP_EL0: u64 = 1 << 6;

/// Does the table at `t` (level 1..=3), or anything below it, reference `frame` — as a table, or as an EL0-accessible
/// leaf? `skip`: an L1 whose entries equal to it are not walked (the kernel's, already walked).
fn refs(t: usize, level: u32, frame: u64, skip: Option<usize>) -> bool {
    let p = t as *const u64;
    WALKED.fetch_add(512, Ordering::Relaxed);
    for i in 0..512 {
        let e = unsafe { core::ptr::read_volatile(p.add(i)) };
        if e & 1 == 0 {
            continue;
        }
        if let Some(k) = skip {
            if e == unsafe { core::ptr::read_volatile((k as *const u64).add(i)) } {
                continue;
            }
        }
        let oa = e & OA;
        if level < 3 && e & 3 == 3 {
            if oa == frame || refs(oa as usize, level + 1, frame, None) {
                return true;
            }
        } else if (level == 3 && e & 3 == 3) || (level < 3 && e & 3 == 1) {
            if e & AP_EL0 == 0 {
                continue;
            }
            let size: u64 = match level {
                1 => 1 << 30,
                2 => 1 << 21,
                _ => 1 << 12,
            };
            let base = oa & !(size - 1);
            if frame >= base && frame < base + size {
                return true;
            }
        }
    }
    false
}

/// True when `frame` is still reachable from the kernel's root or a registered address space (as a root, a table or
/// an EL0-accessible leaf).
pub fn still_mapped(frame: usize, kernel_l1: usize) -> bool {
    let f = frame as u64;
    if refs(kernel_l1, 1, f, None) {
        return true;
    }
    for r in ROOT_TAB.iter() {
        let l1 = r.load(Ordering::Relaxed);
        if l1 == 0 {
            continue;
        }
        if l1 == frame || refs(l1, 1, f, Some(kernel_l1)) {
            return true;
        }
    }
    false
}

/// `[P-frame-free]` timing helpers: the counter and its frequency.
pub fn cntpct() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack)) };
    v
}
pub fn cntfrq() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack)) };
    v
}
