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
//! Core 0 only (workers have their own stacks, `smp::stack_paint`).

const PAINT: u64 = 0x5AFE_57AC_C0DE_A5A5;
/// The lowest bytes of the stack: never legitimately reached.
pub const CANARY: usize = 256;
/// Left unpainted under the caller's stack pointer (its red zone and the frames `paint` itself needs).
const KEEP: usize = 512;

extern "C" {
    static __stack_bottom: u8;
    static __stack_top: u8;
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
