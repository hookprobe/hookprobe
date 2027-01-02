// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The boot core's stack: painted at boot, then watched.
//!
//! Found 2026-12-10: a release QEMU build put `kmain` (127 KiB) and `http::mc_selftest` (430 KiB) on the 512 KiB boot
//! stack. Nothing sat under the stack, so the overflow wrote a JSON scratch buffer over the last statics of `.bss`
//! (`framefree::ROOT_TAB`) and the kernel faulted much later, in the page-table walker. A stack that can overflow
//! unseen is the gap; this module closes it for every target:
//! - `paint()` first thing in `kmain`: everything below the live frames holds a paint word;
//! - `used()`: the high-water mark (the lowest word no longer painted);
//! - `canary_ok()`: the lowest `CANARY` bytes still painted. Once it is false the stack has reached `.bss`.
//! - `guard()`: 2 MiB under the stack that no table maps (linker scripts, `mmu`, `mmu_cm5`). A frame that grows into it
//!   faults at once; the fatal vectors then run on their own stack (`vectors.s`), so the crash record is written.
//! - `fatal()`: that stack, 32 KiB in the middle of the gap. If the crash report itself grows too far, it faults too and the
//!   device restarts (`exception.rs`), and nothing else is written over.
//! Core 0 only (workers have their own stacks, `smp::stack_paint`).

const PAINT: u64 = 0x5AFE_57AC_C0DE_A5A5;
/// The lowest bytes of the stack: never legitimately reached.
pub const CANARY: usize = 256;
/// Left unpainted under the caller's stack pointer (its red zone and the frames `paint` itself needs).
const KEEP: usize = 512;

extern "C" {
    static __stack_bottom: u8;
    static __stack_top: u8;
    static __guard_bottom: u8;
    static __fatal_stack_top: u8;
}

/// The stack of the crash report: [start, end), the only mapped part of the gap.
pub fn fatal() -> (usize, usize) {
    let top = core::ptr::addr_of!(__fatal_stack_top) as usize;
    (top - FATAL, top)
}
const FATAL: usize = 32 * 1024;

#[repr(C, align(4096))]
struct Table([u64; 512]);
static mut GAP: Table = Table([0; 512]);

/// The address of the table for the gap's 2 MiB: only the stack of the crash report is in it. `page` = how this map writes a
/// page of ordinary memory. For the map builders, before the MMU is on.
pub(crate) fn gap_table(page: impl Fn(usize) -> u64) -> u64 {
    let t = core::ptr::addr_of_mut!(GAP) as *mut u64;
    let (base, (lo, hi)) = (guard().0, fatal());
    for i in 0..512 {
        let at = base + i * 4096;
        // SAFETY: core 0 while it builds its map; nobody else writes this table.
        unsafe { core::ptr::write_volatile(t.add(i), if (lo..hi).contains(&at) { page(at) } else { 0 }) };
    }
    t as u64
}

/// The gap under the stack: [start, end), not mapped but for [`fatal`]. Its size is one 2 MiB block, larger than any frame seen.
pub fn guard() -> (usize, usize) {
    (core::ptr::addr_of!(__guard_bottom) as usize, core::ptr::addr_of!(__stack_bottom) as usize)
}

/// True if `addr` lies in the guard: the fault it caused was a stack that grew too far.
pub fn in_guard(addr: u64) -> bool {
    let (lo, hi) = guard();
    (lo as u64..hi as u64).contains(&addr)
}

/// True if this core's stack pointer is inside the boot stack.
pub fn on_it() -> bool {
    let sp: usize;
    unsafe { core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack)) };
    let (b, t) = bounds();
    sp > b && sp <= t
}

/// QEMU gate only: use up the boot stack on purpose. Never returns: the guard ends it.
#[cfg(not(feature = "cm5"))]
#[allow(unconditional_recursion)]
#[inline(never)]
pub fn overflow(n: u64) -> u64 {
    let mut frame = [n; 512];
    core::hint::black_box(&mut frame);
    overflow(n + 1) + core::hint::black_box(frame[(n % 512) as usize])
}

fn bounds() -> (usize, usize) {
    (core::ptr::addr_of!(__stack_bottom) as usize, core::ptr::addr_of!(__stack_top) as usize)
}

/// The stack's size in bytes.
pub fn size() -> usize {
    let (b, t) = bounds();
    t - b
}

/// Paint the stack below the caller's frames. Call once, first thing in `kmain`, on the boot core.
#[inline(never)]
pub fn paint() {
    let (bottom, top) = bounds();
    let sp: usize;
    unsafe { core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack)) };
    if sp <= bottom + KEEP || sp > top {
        return; // not on the boot stack: leave it
    }
    let end = (sp - KEEP) & !7;
    let mut p = bottom;
    while p < end {
        // SAFETY: [bottom, sp - KEEP) is the unused part of this core's own stack.
        unsafe { core::ptr::write_volatile(p as *mut u64, PAINT) };
        p += 8;
    }
}

/// Bytes of the stack used at its deepest since `paint` (a lower bound only if a frame stored the paint word itself).
pub fn used() -> usize {
    let (bottom, top) = bounds();
    let mut p = bottom;
    while p < top && unsafe { core::ptr::read_volatile(p as *const u64) } == PAINT {
        p += 8;
    }
    top - p
}

/// False once anything has written into the lowest `CANARY` bytes: the stack overflowed (or came within 256 B).
pub fn canary_ok() -> bool {
    let (bottom, _) = bounds();
    (0..CANARY / 8).all(|i| unsafe { core::ptr::read_volatile((bottom + i * 8) as *const u64) } == PAINT)
}
