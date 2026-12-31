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
//!   every way out of the handler); an alloc, reserve, free, pin or unpin there, or on another core, is refused and
//!   counted;
//! * **preemption**: kernel threads on core 0 are preempted by the timer IRQ, so every access to the map runs in an
//!   IRQ-masked critical section (`masked`: DAIF saved, `daifset #2`, DAIF restored). A free's walk, its scrub and
//!   the bit clear all happen inside one section; an alloc takes its frame inside one and zeroes it after (the frame
//!   is already the caller's);
//! * **use-after-unmap**: a free walks the live EL0 address spaces' tables — the kernel root plus every root
//!   `new_addr_space` registered (only their PRIVATE L1 entries; the shared ones are the kernel's) — and refuses and
//!   counts the free of a frame still reachable as a page table or as an EL0-accessible leaf. Fails closed: a full
//!   registry makes `new_addr_space` fail, and a root it could not register makes every later free refused. Caller
//!   contract: free only after every mapping is gone and its TLBI (`vae1is` / `aside1is` + `dsb ish`) completed;
//! * **pinned** frames (a DMA owner's): `reserve_region` (QEMU: virtio rings, packet pools, cap Untypeds, the JIT
//!   pool) and CM5's `reserve_dma` pin what they hand out; `pin` / `unpin` for any other owner;
//! * **address-space teardown** (`free_addr_space`, both backends): refused while ANY thread's saved TTBR0 names the
//!   root (`set_root_busy` installs the scheduler's check; unset = refused, fail closed).

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use hal::framemap::{FrameMap, Refuse, Stats, FRAME};

/// Capacity in 64-bit words: CM5 = 32,768 frames (the 128 MiB pool, 4 KiB per bitmap); QEMU = 131,072 frames (the
/// 512 MiB the QEMU map covers).
#[cfg(feature = "cm5")]
pub const WORDS: usize = 512;
#[cfg(not(feature = "cm5"))]
pub const WORDS: usize = 2048;

struct Cell(UnsafeCell<FrameMap<WORDS>>);
// SAFETY: core 0 only (checked), never in IRQ context (checked), and every access runs IRQ-masked (`with`), so no
// two accesses ever overlap — not even a preempted thread's and its preempter's.
unsafe impl Sync for Cell {}
static FM: Cell = Cell(UnsafeCell::new(FrameMap::new()));
static READY: AtomicBool = AtomicBool::new(false);
static BOOT_MPIDR: AtomicU64 = AtomicU64::new(u64::MAX);

/// Run `f` with IRQs masked on this core (DAIF saved and restored, so it nests).
pub fn masked<R>(f: impl FnOnce() -> R) -> R {
    let daif: u64;
    unsafe {
        core::arch::asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack));
        core::arch::asm!("msr daifset, #2", options(nostack));
    }
    let r = f();
    unsafe { core::arch::asm!("msr daif, {}", in(reg) daif, options(nostack)) };
    r
}

/// The map, inside an IRQ-masked critical section (the only way to reach it).
fn with<R>(f: impl FnOnce(&mut FrameMap<WORDS>) -> R) -> R {
    // SAFETY: see `Cell` — IRQs masked for the whole closure, one core, and no closure re-enters `with`.
    masked(|| f(unsafe { &mut *FM.0.get() }))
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
pub fn context_ok() -> bool {
    if daif_i() {
        DAIF_I_MASKED.fetch_add(1, Ordering::Relaxed);
    }
    !IN_IRQ.load(Ordering::Relaxed) && mpidr() == BOOT_MPIDR.load(Ordering::Relaxed)
}

// --- the pool --------------------------------------------------------------------------------------------------

/// The pool `[base, base + nframes * 4 KiB)`; called once by the backend (QEMU `Mmu::init`, CM5 on first use).
pub fn init(base: usize, nframes: usize) {
    with(|m| m.init(base, nframes));
    BOOT_MPIDR.store(mpidr(), Ordering::Relaxed);
    READY.store(true, Ordering::Release);
}

pub fn ready() -> bool {
    READY.load(Ordering::Acquire)
}

fn zero(pa: usize, bytes: usize) {
    crate::zero::zero(pa, bytes); // ADR 0067 E5 (DC ZVA; ends with dsb ish)
}

/// Refuse (and count) a call from IRQ context or another core.
fn refused_context() -> bool {
    if context_ok() {
        return false;
    }
    with(|m| m.refuse_context());
    true
}

/// One zeroed frame, or 0 when the pool is exhausted, not initialised, or the call is from IRQ context / another
/// core (refused and counted).
pub fn alloc() -> usize {
    if !ready() {
        return 0;
    }
    if refused_context() {
        IRQ_ALLOCS.fetch_add(1, Ordering::Relaxed);
        return 0;
    }
    // taken inside the section; zeroed after it (the frame is already this caller's)
    match with(|m| m.alloc()) {
        Some(pa) => {
            zero(pa, FRAME);
            pa
        }
        None => 0,
    }
}

/// `bytes` (rounded up to frames) contiguous, zeroed, PINNED frames from the bump watermark, or 0 (also for 0
/// bytes — not counted as exhaustion — and from IRQ context / another core, refused and counted).
pub fn reserve(bytes: usize) -> usize {
    if !ready() || bytes == 0 {
        return 0;
    }
    if refused_context() {
        IRQ_ALLOCS.fetch_add(1, Ordering::Relaxed);
        return 0;
    }
    let n = bytes.div_ceil(FRAME);
    match with(|m| m.alloc_contig(n, true)) {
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
    if refused_context() {
        return Err(Refuse::Context);
    }
    // ONE masked section: the registry check, the pool checks, the walk, the scrub and the bit clear — no thread can
    // map the frame or take it in between.
    with(|m| {
        if ROOTS_LOST.load(Ordering::Relaxed) != 0 {
            m.refuse_unwalked();
            return Err(Refuse::Unwalked);
        }
        m.free_with(pa, |f| still_mapped(f, kernel_l1), |f| zero(f, FRAME))
    })
}

/// Frames one walk checks together.
const BATCH: usize = 32;

/// Free many frames, with one walk of the tables for each `BATCH` of them instead of one for each frame. The checks are
/// those of `free`, and a batch is one masked section as there. How many went back; the others are kept and counted.
pub fn free_many(frames: &[usize], kernel_l1: usize) -> usize {
    if !ready() || refused_context() {
        return 0;
    }
    let mut done = 0;
    for part in frames.chunks(BATCH) {
        done += with(|m| {
            if ROOTS_LOST.load(Ordering::Relaxed) != 0 {
                part.iter().for_each(|_| m.refuse_unwalked());
                return 0;
            }
            let mut mapped = 0u32;
            reached(kernel_l1, &mut |lo, hi| {
                for (k, f) in part.iter().enumerate() {
                    mapped |= ((lo..hi).contains(&(*f as u64)) as u32) << k;
                }
                false
            });
            part.iter().enumerate().filter(|(k, f)| m.free_with(**f, |_| mapped >> k & 1 != 0, |f| zero(f, FRAME)).is_ok()).count()
        });
    }
    done
}

/// Pin an allocated frame (a DMA owner's). Refused from IRQ context / another core.
pub fn pin(pa: usize) -> Result<(), Refuse> {
    if refused_context() {
        return Err(Refuse::Context);
    }
    with(|m| m.pin(pa))
}
/// Release a pin (the device can no longer reach the frame). Refused from IRQ context / another core.
pub fn unpin(pa: usize) -> Result<(), Refuse> {
    if refused_context() {
        return Err(Refuse::Context);
    }
    with(|m| m.unpin(pa))
}
pub fn is_allocated(pa: usize) -> bool {
    with(|m| m.is_allocated(pa))
}
pub fn is_pinned(pa: usize) -> bool {
    with(|m| m.is_pinned(pa))
}
pub fn watermark_pa() -> usize {
    with(|m| m.watermark_pa())
}
pub fn stats() -> Stats {
    with(|m| m.stats())
}
/// (in use, pinned) recounted from the bitmaps: the gate's cross-check of `stats`.
pub fn recount() -> (u64, u64) {
    with(|m| m.recount())
}
/// (allocations refused in IRQ context / off core 0, map operations with DAIF.I set, roots the registry could not
/// hold).
pub fn context_counts() -> (u64, u64, u64) {
    (IRQ_ALLOCS.load(Ordering::Relaxed), DAIF_I_MASKED.load(Ordering::Relaxed), ROOTS_LOST.load(Ordering::Relaxed))
}

// --- the live address spaces (the walker's roots) ----------------------------------------------------------------

const ROOTS: usize = 256;
static ROOT_TAB: [AtomicUsize; ROOTS] = [const { AtomicUsize::new(0) }; ROOTS];
/// The ASID each root was registered with (same slot as `ROOT_TAB`; 0 = none). Written only together with its
/// `ROOT_TAB` slot, inside one masked section (G60).
static ROOT_ASID: [AtomicU16; ROOTS] = [const { AtomicU16::new(0) }; ROOTS];
static ROOTS_LOST: AtomicU64 = AtomicU64::new(0);

/// `new_addr_space` asks first: no space is created while the registry is full (fail closed).
pub fn roots_full() -> bool {
    masked(|| ROOT_TAB.iter().all(|r| r.load(Ordering::Relaxed) != 0))
}

/// `new_addr_space` registers each L1 root it hands out. False when the registry is full: the space must not be
/// handed out, and (the root may still be reachable through a TTBR0) every later free is refused (`ROOTS_LOST`).
pub fn note_root(l1: usize) -> bool {
    if l1 == 0 {
        return false;
    }
    masked(|| {
        for r in ROOT_TAB.iter() {
            if r.load(Ordering::Relaxed) == 0 {
                r.store(l1, Ordering::Relaxed);
                return true;
            }
        }
        ROOTS_LOST.fetch_add(1, Ordering::Relaxed); // (a G60 space registers through `try_note_root`)
        false
    })
}

/// An address space's teardown removes its root BEFORE its tables are freed.
pub fn forget_root(l1: usize) {
    masked(|| {
        for (r, a) in ROOT_TAB.iter().zip(ROOT_ASID.iter()) {
            if r.load(Ordering::Relaxed) == l1 {
                r.store(0, Ordering::Relaxed);
                a.store(0, Ordering::Relaxed);
            }
        }
    })
}

/// The scheduler's "does any thread's saved TTBR0 name this root?" (installed by the kernel).
static ROOT_BUSY: AtomicUsize = AtomicUsize::new(0);
pub fn set_root_busy(f: fn(usize) -> bool) {
    ROOT_BUSY.store(f as usize, Ordering::Release);
}
/// True when a thread may still enter `root` — or when no check is installed (fail closed).
pub fn root_busy(root: usize) -> bool {
    let f = ROOT_BUSY.load(Ordering::Acquire);
    if f == 0 {
        return true;
    }
    // SAFETY: only `set_root_busy` stores here, always a `fn(usize) -> bool`.
    let f: fn(usize) -> bool = unsafe { core::mem::transmute::<usize, fn(usize) -> bool>(f) };
    f(root)
}

/// Is this the table root of a living address space?
pub fn is_root(l1: usize) -> bool {
    l1 != 0 && ROOT_TAB.iter().any(|r| r.load(Ordering::Relaxed) == l1)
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

/// Tell `seen` each range of physical memory that the table at `t` (level 1..=3) and all below it reach: a table, or an
/// EL0-accessible leaf. It stops when `seen` answers true. `skip`: an L1 whose entries equal to it are not walked (the
/// kernel's, already walked).
fn refs(t: usize, level: u32, skip: Option<usize>, seen: &mut dyn FnMut(u64, u64) -> bool) -> bool {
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
            if seen(oa, oa + FRAME as u64) || refs(oa as usize, level + 1, None, seen) {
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
            if seen(base, base + size) {
                return true;
            }
        }
    }
    false
}

/// `refs` over the kernel's root and every registered address space, whose roots are told too.
fn reached(kernel_l1: usize, seen: &mut dyn FnMut(u64, u64) -> bool) -> bool {
    if refs(kernel_l1, 1, None, seen) {
        return true;
    }
    for r in ROOT_TAB.iter() {
        let l1 = r.load(Ordering::Relaxed);
        if l1 != 0 && (seen(l1 as u64, (l1 + FRAME) as u64) || refs(l1, 1, Some(kernel_l1), seen)) {
            return true;
        }
    }
    false
}

/// True when `frame` is still reachable from the kernel's root or a registered address space (as a root, a table or
/// an EL0-accessible leaf).
pub fn still_mapped(frame: usize, kernel_l1: usize) -> bool {
    reached(kernel_l1, &mut |lo, hi| (lo..hi).contains(&(frame as u64)))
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

/// `[P-frame-free]` only: the lost-root count, optionally overwritten (the gate sets it to show the fail-closed free
/// refusal, then restores the value it read).
pub fn test_roots_lost(set: Option<u64>) -> u64 {
    let v = ROOTS_LOST.load(Ordering::Relaxed);
    if let Some(n) = set {
        ROOTS_LOST.store(n, Ordering::Relaxed);
    }
    v
}

/// The I bit of DAIF (the gate checks `masked` sets it and restores it).
pub fn irqs_masked() -> bool {
    daif_i()
}

// --- ASID reclaim (gap G60) ----------------------------------------------------------------------------------------
//
// `new_addr_space` (both backends) takes its ASID here; `free_addr_space` gives it back through `asid_flush_release`,
// the ONLY way a bit is ever cleared: `dsb ishst; tlbi aside1is; dsb ish; isb`, THEN the clear, all in one IRQ-masked
// section. So an ASID is free only after every TLB / walk-cache entry tagged with it is gone, and it is free only
// once its root has left the registry with no thread slot naming it (`free_addr_space` refuses otherwise and keeps
// the ASID). Policy: the monotonic counter (as without `framefree`) until it passes the top, then the LOWEST free
// ASID; none free = 0 (the caller fails closed with (0,0)). ASID 0 is the kernel's (global entries) and never handed
// out. The width is what the hardware AND TCR_EL1.AS give (16-bit on both backends, 8-bit clamp otherwise).

const ASIDS: usize = 1 << 16;

struct AsidMap {
    bits: [u64; ASIDS / 64],
    next: u32,
    wrapped: bool,
    low: usize, // every word below it is full (the lowest-free scan starts here)
}

struct AsidCell(UnsafeCell<AsidMap>);
// SAFETY: as `Cell`: only touched inside `masked` on the boot core (`asid_alloc` refuses any other context).
unsafe impl Sync for AsidCell {}
static ASID_MAP: AsidCell = AsidCell(UnsafeCell::new(AsidMap { bits: [0; ASIDS / 64], next: 1, wrapped: false, low: 0 }));
static ASID_LIMIT: AtomicU64 = AtomicU64::new(u64::MAX); // `[P-asid-reclaim]` only lowers it
static ASID_HANDED: AtomicU64 = AtomicU64::new(0);
static ASID_REUSED: AtomicU64 = AtomicU64::new(0);
static ASID_TLBIS: AtomicU64 = AtomicU64::new(0);
static ASID_EXHAUSTED: AtomicU64 = AtomicU64::new(0);
static ASID_BAD_RELEASE: AtomicU64 = AtomicU64::new(0);
static TEARDOWN_MISMATCH: AtomicU64 = AtomicU64::new(0);
static ASID_SKIP_TLBI: AtomicBool = AtomicBool::new(false); // `[P-asid-reclaim]` negative control only

fn with_asids<R>(f: impl FnOnce(&mut AsidMap) -> R) -> R {
    // SAFETY: see `AsidCell` — IRQs masked for the whole closure, one core, no closure re-enters.
    masked(|| f(unsafe { &mut *ASID_MAP.0.get() }))
}

/// The highest ASID the MMU tags with: 65,535 when ID_AA64MMFR0_EL1.ASIDBits says 16 AND TCR_EL1.AS is set, else
/// 255.
pub fn asid_hw_max() -> u32 {
    let (mmfr0, tcr): (u64, u64);
    unsafe {
        core::arch::asm!("mrs {}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack));
        core::arch::asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack));
    }
    if (mmfr0 >> 4) & 0xF == 0b0010 && tcr & (1 << 36) != 0 {
        0xFFFF
    } else {
        0xFF
    }
}

/// The ceiling in force: the hardware's, or the gate's lower test ceiling.
pub fn asid_max() -> u32 {
    (ASID_LIMIT.load(Ordering::Relaxed).min(asid_hw_max() as u64)) as u32
}

fn bit(m: &AsidMap, a: u32) -> bool {
    m.bits[a as usize / 64] & (1 << (a % 64)) != 0
}

/// A fresh ASID for a new address space, or 0: exhausted (every ASID up to the ceiling live or awaiting its
/// teardown), or called from IRQ context / another core.
pub fn asid_alloc() -> u16 {
    if !context_ok() {
        return 0;
    }
    let top = asid_max();
    with_asids(|m| {
        if !m.wrapped {
            while m.next <= top {
                let a = m.next;
                m.next += 1;
                if !bit(m, a) {
                    m.bits[a as usize / 64] |= 1 << (a % 64);
                    ASID_HANDED.fetch_add(1, Ordering::Relaxed);
                    return a as u16;
                }
            }
            m.wrapped = true;
        }
        for w in m.low..=(top as usize / 64) {
            let free = !m.bits[w] & if w == 0 { !1u64 } else { !0 }; // ASID 0 is the kernel's
            if free == 0 {
                continue;
            }
            let a = (w * 64) as u32 + free.trailing_zeros();
            if a > top {
                break;
            }
            m.low = w;
            m.bits[a as usize / 64] |= 1 << (a % 64);
            ASID_HANDED.fetch_add(1, Ordering::Relaxed);
            ASID_REUSED.fetch_add(1, Ordering::Relaxed);
            return a as u16;
        }
        ASID_EXHAUSTED.fetch_add(1, Ordering::Relaxed);
        0
    })
}

/// Invalidate every TLB / walk-cache entry tagged `asid` on all cores of the inner-shareable domain, wait for it,
/// and only THEN make the ASID allocatable again. The single release path (teardown, or a creation that failed after
/// taking its ASID). Refused (nothing changed, counted when it is a bad release): ASID 0, IRQ context / another
/// core, or an ASID that is not handed out (a double or stale release must never free a live space's ASID).
pub fn asid_flush_release(asid: u16) -> bool {
    if asid == 0 || !context_ok() {
        return false;
    }
    with_asids(|m| {
        if !bit(m, asid as u32) {
            ASID_BAD_RELEASE.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if !ASID_SKIP_TLBI.load(Ordering::Relaxed) {
            unsafe {
                core::arch::asm!("dsb ishst", options(nostack));
                core::arch::asm!("tlbi aside1is, {}", in(reg) (asid as u64) << 48, options(nostack));
                core::arch::asm!("dsb ish", options(nostack));
                core::arch::asm!("isb", options(nostack));
            }
            ASID_TLBIS.fetch_add(1, Ordering::Relaxed);
        }
        m.bits[asid as usize / 64] &= !(1 << (asid % 64));
        m.low = m.low.min(asid as usize / 64);
        true
    })
}

/// Register a new space's root WITH its ASID: the full check and the insert in one masked section. False when the
/// registry is full; the root was never published, so nothing is lost (no `ROOTS_LOST`) and the caller frees it.
pub fn try_note_root(l1: usize, asid: u16) -> bool {
    if l1 == 0 || asid == 0 {
        return false;
    }
    masked(|| {
        for (r, a) in ROOT_TAB.iter().zip(ROOT_ASID.iter()) {
            if r.load(Ordering::Relaxed) == 0 {
                r.store(l1, Ordering::Relaxed);
                a.store(asid, Ordering::Relaxed);
                return true;
            }
        }
        false
    })
}

/// The teardown's first step: remove `l1` from the registry ONLY if it was registered with exactly `asid`. False
/// (nothing changed, counted) for an unknown root or another ASID: a double, stale or mismatched teardown.
pub fn take_root(l1: usize, asid: u16) -> bool {
    masked(|| {
        for (r, a) in ROOT_TAB.iter().zip(ROOT_ASID.iter()) {
            if l1 != 0 && r.load(Ordering::Relaxed) == l1 && a.load(Ordering::Relaxed) == asid {
                r.store(0, Ordering::Relaxed);
                a.store(0, Ordering::Relaxed);
                return true;
            }
        }
        TEARDOWN_MISMATCH.fetch_add(1, Ordering::Relaxed);
        false
    })
}

/// How many registered roots carry `asid` (the independent record the gate checks a fresh ASID against).
pub fn asid_roots(asid: u16) -> usize {
    masked(|| {
        ROOT_TAB
            .iter()
            .zip(ROOT_ASID.iter())
            .filter(|(r, a)| r.load(Ordering::Relaxed) != 0 && a.load(Ordering::Relaxed) == asid)
            .count()
    })
}

/// The ASIDs of every registered root, into `out` (at most `out.len()`); returns how many.
pub fn root_asids(out: &mut [u16]) -> usize {
    masked(|| {
        let mut n = 0;
        for (r, a) in ROOT_TAB.iter().zip(ROOT_ASID.iter()) {
            if r.load(Ordering::Relaxed) != 0 && n < out.len() {
                out[n] = a.load(Ordering::Relaxed);
                n += 1;
            }
        }
        n
    })
}

/// A new address space's root + ASID, registered together or not at all: false = `asid` 0, or the walker's
/// registry is full (the ASID is released again, through the TLBI path). The caller frees its tables on false.
pub fn register_space(l1: usize, asid: u16) -> bool {
    if asid == 0 {
        return false;
    }
    if try_note_root(l1, asid) {
        return true;
    }
    asid_flush_release(asid);
    false
}

/// Is `asid` handed out (a live space, or one whose teardown was refused)?
pub fn asid_live(asid: u16) -> bool {
    with_asids(|m| bit(m, asid as u32))
}

/// ASIDs free under the ceiling in force.
pub fn asid_free() -> u32 {
    let top = asid_max();
    with_asids(|m| (1..=top).filter(|&a| !bit(m, a)).count() as u32)
}

/// (handed out, of them reused after the wrap, `tlbi aside1is` releases, exhaustions).
pub fn asid_stats() -> (u64, u64, u64, u64) {
    (
        ASID_HANDED.load(Ordering::Relaxed),
        ASID_REUSED.load(Ordering::Relaxed),
        ASID_TLBIS.load(Ordering::Relaxed),
        ASID_EXHAUSTED.load(Ordering::Relaxed),
    )
}

/// (refused releases of an ASID not handed out, teardowns refused for an unknown root / another ASID).
pub fn asid_refusals() -> (u64, u64) {
    (ASID_BAD_RELEASE.load(Ordering::Relaxed), TEARDOWN_MISMATCH.load(Ordering::Relaxed))
}

/// `[P-asid-reclaim]` only: lower the ASID ceiling (`None` = back to the hardware's), returning the one in force.
pub fn test_asid_limit(set: Option<u32>) -> u32 {
    let v = asid_max();
    ASID_LIMIT.store(set.map_or(u64::MAX, |n| n as u64), Ordering::Relaxed);
    v
}

/// `[P-asid-reclaim]` only: the allocator's policy state (counter, wrapped), optionally restored, so the boot goes
/// back to the monotonic counter after the gate.
pub fn test_asid_state(set: Option<(u32, bool)>) -> (u32, bool) {
    with_asids(|m| {
        let v = (m.next, m.wrapped);
        if let Some((next, wrapped)) = set {
            m.next = next;
            m.wrapped = wrapped;
            m.low = 0;
        }
        v
    })
}

/// `[P-asid-reclaim]` negative control only: release WITHOUT the `tlbi aside1is` (shows the stale-TLB leg detects a
/// missing invalidation). Never set outside that one leg.
pub fn test_asid_skip_tlbi(on: bool) {
    ASID_SKIP_TLBI.store(on, Ordering::Relaxed);
}
