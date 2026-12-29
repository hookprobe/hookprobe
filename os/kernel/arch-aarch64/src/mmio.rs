// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One plain load or store per device register access.
//!
//! `read_volatile` / `write_volatile` say that an access happens, not with which instruction. The compiler may fold
//! the address update into it (`ldr w8, [x28, #8]!`) or join two accesses into a pair. A hypervisor that emulates the
//! device then gets no description of the access from the hardware (ESR_EL2.ISV = 0, Arm ARM D24.2.40) and KVM answers
//! with a synchronous external abort. Seen on an OCI A1 machine in the boot program's PCI scan, 2026-12-28; QEMU's own
//! emulator accepts such instructions, so the QEMU gates cannot show it.
//!
//! For DEVICE registers only. Queues and buffers in ordinary memory stay with `read_volatile` / `write_volatile`.
use core::arch::asm;

macro_rules! access {
    ($rd:ident, $wr:ident, $t:ty, $v:ty, $ld:literal, $st:literal) => {
        /// # Safety
        /// `a` is a mapped device register of this width, aligned to it.
        #[inline(always)]
        #[allow(dead_code)]
        pub unsafe fn $rd(a: usize) -> $t {
            let v: $v;
            unsafe { asm!($ld, out(reg) v, in(reg) a, options(nostack, preserves_flags)) };
            v as $t
        }
        /// # Safety
        /// As for the read.
        #[inline(always)]
        #[allow(dead_code)]
        pub unsafe fn $wr(a: usize, v: $t) {
            unsafe { asm!($st, in(reg) v as $v, in(reg) a, options(nostack, preserves_flags)) };
        }
    };
}
access!(r8, w8, u8, u32, "ldrb {0:w}, [{1}]", "strb {0:w}, [{1}]");
access!(r16, w16, u16, u32, "ldrh {0:w}, [{1}]", "strh {0:w}, [{1}]");
access!(r32, w32, u32, u32, "ldr {0:w}, [{1}]", "str {0:w}, [{1}]");
access!(r64, w64, u64, u64, "ldr {0:x}, [{1}]", "str {0:x}, [{1}]");
