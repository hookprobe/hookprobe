// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Minimal kernel heap: a bump allocator over a static region. No reclaim —
//! adequate for P1 (a few long-lived allocations). A real allocator arrives
//! with the physical frame allocator + MMU at P1b/P2. Zero external deps.
//!
//! One exception, opt-in: [`job_scope`]. A Conductor job step (the join, KR-11) allocates its buffers per job; on
//! the bump heap a device could run only so many jobs per boot. Inside a job scope, core 0's allocations come from a
//! separate JOB ARENA, and the arena starts again from its first byte whenever nothing in it is live. Outside a scope,
//! and on every other core, nothing changes: the bump heap, no reclaim. An allocation in the arena that outlives the
//! job (kept by its caller) only keeps the arena from starting again; when the arena is full, the bump heap serves.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const HEAP_SIZE: usize = 1 << 20; // 1 MiB

#[repr(align(16))]
struct Region(UnsafeCell<[u8; HEAP_SIZE]>);
unsafe impl Sync for Region {}

static REGION: Region = Region(UnsafeCell::new([0; HEAP_SIZE]));

pub struct Bump {
    off: AtomicUsize,
}

/// The job arena's size: one job's buffers (the call, its frames, the answer, the owner object) several times over.
const ARENA_SIZE: usize = 256 << 10;

static ARENA: ArenaRegion = ArenaRegion(UnsafeCell::new([0; ARENA_SIZE]));

#[repr(align(16))]
struct ArenaRegion(UnsafeCell<[u8; ARENA_SIZE]>);
unsafe impl Sync for ArenaRegion {}

/// The arena's next free offset, its live allocations, the most it has held, and how often it started again.
static ARENA_OFF: AtomicUsize = AtomicUsize::new(0);
static ARENA_LIVE: AtomicUsize = AtomicUsize::new(0);
static ARENA_HIGH: AtomicUsize = AtomicUsize::new(0);
static ARENA_RESETS: AtomicUsize = AtomicUsize::new(0);
/// The core inside a job scope: its MPIDR affinity bits with bit 63 set; 0 = no scope.
static SCOPE: AtomicU64 = AtomicU64::new(0);

fn this_core() -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let m: u64;
        // SAFETY: reading MPIDR_EL1 has no side effects.
        unsafe { core::arch::asm!("mrs {}, mpidr_el1", out(reg) m, options(nomem, nostack, preserves_flags)) };
        (m & 0xff_00ff_ffff) | 1 << 63
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        1 << 63
    }
}

fn arena_base() -> usize {
    ARENA.0.get() as *mut u8 as usize
}

/// Bump within the arena; None = it does not fit (the caller falls back to the heap).
fn arena_alloc(layout: Layout) -> Option<*mut u8> {
    let base = arena_base();
    let mut cur = ARENA_OFF.load(Ordering::Relaxed);
    loop {
        let start = base.checked_add(cur)?.checked_add(layout.align() - 1)? & !(layout.align() - 1);
        let new_off = (start - base).checked_add(layout.size())?;
        if new_off > ARENA_SIZE {
            return None;
        }
        // live is raised before the offset moves: a concurrent last free cannot reset under this allocation
        ARENA_LIVE.fetch_add(1, Ordering::SeqCst);
        match ARENA_OFF.compare_exchange_weak(cur, new_off, Ordering::SeqCst, Ordering::Relaxed) {
            Ok(_) => {
                ARENA_HIGH.fetch_max(new_off, Ordering::Relaxed);
                return Some(start as *mut u8);
            }
            Err(actual) => {
                ARENA_LIVE.fetch_sub(1, Ordering::SeqCst);
                cur = actual;
            }
        }
    }
}

/// Run `f` with core 0's allocations in the job arena (see the module comment). Nested scopes are one scope.
#[cfg(any(all(feature = "kr3", feature = "netsvc"), all(feature = "visitors", feature = "mcserve")))]
pub fn job_scope<R>(f: impl FnOnce() -> R) -> R {
    let me = this_core();
    let outer = SCOPE.swap(me, Ordering::SeqCst);
    let r = f();
    SCOPE.store(outer, Ordering::SeqCst);
    r
}

/// The job arena: (bytes in use now, live allocations, the most it has held, times it started again).
#[cfg(all(feature = "kr3", feature = "netsvc"))]
pub fn arena_stats() -> (usize, usize, usize, usize) {
    (ARENA_OFF.load(Ordering::Relaxed), ARENA_LIVE.load(Ordering::Relaxed), ARENA_HIGH.load(Ordering::Relaxed), ARENA_RESETS.load(Ordering::Relaxed))
}

#[global_allocator]
static ALLOCATOR: Bump = Bump {
    off: AtomicUsize::new(0),
};

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let scope = SCOPE.load(Ordering::Relaxed);
        if scope != 0 && scope == this_core() {
            if let Some(p) = arena_alloc(layout) {
                return p;
            }
        }
        let base = REGION.0.get() as *mut u8 as usize;
        let mut cur = self.off.load(Ordering::Relaxed);
        loop {
            // Checked arithmetic: an overflow must return null (GlobalAlloc
            // contract), never wrap past the exhaustion check into an OOB ptr.
            let align = layout.align();
            let start = match base.checked_add(cur).and_then(|x| x.checked_add(align - 1)) {
                Some(v) => v & !(align - 1),
                None => return null_mut(),
            };
            let new_off = match (start - base).checked_add(layout.size()) {
                Some(v) => v,
                None => return null_mut(),
            };
            if new_off > HEAP_SIZE {
                return null_mut();
            }
            match self.off.compare_exchange_weak(
                cur,
                new_off,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => return start as *mut u8,
                Err(actual) => cur = actual,
            }
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        // the heap: no reclaim. The arena: when its last live allocation goes, it starts again from its first byte
        let (p, base) = (ptr as usize, arena_base());
        if p >= base && p < base + ARENA_SIZE && ARENA_LIVE.fetch_sub(1, Ordering::SeqCst) == 1 {
            let cur = ARENA_OFF.load(Ordering::SeqCst);
            // only if no allocation came in meanwhile (it would have raised live first)
            if ARENA_LIVE.load(Ordering::SeqCst) == 0 && ARENA_OFF.compare_exchange(cur, 0, Ordering::SeqCst, Ordering::Relaxed).is_ok() {
                ARENA_RESETS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Bytes still available (the heap never frees: callers that could exhaust it check first).
pub fn remaining() -> usize {
    HEAP_SIZE.saturating_sub(used())
}

/// The heap's size in bytes (ADR 0061 M9).
pub const fn capacity() -> usize {
    HEAP_SIZE
}

/// Bytes handed out so far (for diagnostics).
pub fn used() -> usize {
    ALLOCATOR.off.load(Ordering::Relaxed)
}

/// What the last jobs left in their arena is wiped, if none of it is in use.
#[cfg(all(feature = "visitors", feature = "mcserve"))]
pub fn wipe_arena() {
    if ARENA_LIVE.load(Ordering::SeqCst) == 0 {
        // SAFETY: inside the arena, and nothing lives there; only core 0 takes from it
        unsafe { core::ptr::write_bytes(arena_base() as *mut u8, 0, ARENA_HIGH.load(Ordering::Relaxed).min(ARENA_SIZE)) };
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}
