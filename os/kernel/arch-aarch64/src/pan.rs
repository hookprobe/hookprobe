// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! PAN (privileged access never, Armv8.1): while it is on, the kernel cannot read or write memory that EL0 may access.
//!
//! The kernel reaches a server's memory through the physical frames of its own map, which EL0 cannot access, and system
//! calls carry numbers and no pointers. So nothing in the product needs such an access, and one that happens is a fault
//! of ours or an attack: it ends in the fatal path. A second layer under the servers' own address spaces.
//!
//! `on()` sets PSTATE.PAN on this core and clears SCTLR_EL1.SPAN, so that every exception entry sets it again. A core
//! without the feature is left alone and says so (`state`); it is never reported as on.

/// The processor has PAN (ID_AA64MMFR1_EL1.PAN, bits 23:20).
pub fn available() -> bool {
    let r: u64;
    unsafe { core::arch::asm!("mrs {}, id_aa64mmfr1_el1", out(reg) r, options(nomem, nostack)) };
    (r >> 20) & 0xF != 0
}

/// Turn it on for this core, if it has it.
pub fn on() {
    if !available() {
        return;
    }
    unsafe {
        core::arch::asm!(
            "mrs {t}, sctlr_el1",
            "bic {t}, {t}, #(1 << 23)", // SPAN = 0: an exception entry sets PAN
            "msr sctlr_el1, {t}",
            ".inst 0xd500419f",         // msr pan, #1
            "isb",
            t = out(reg) _,
            options(nostack)
        );
    }
}

/// The SPSR bit a new EL1 thread starts with.
pub fn spsr() -> u64 {
    if available() { 1 << 22 } else { 0 }
}

/// What this core has right now, read back: None = not available, Some(true) = PSTATE.PAN is set and SPAN is clear.
pub fn state() -> Option<bool> {
    if !available() {
        return None;
    }
    let (p, s): (u64, u64);
    unsafe {
        core::arch::asm!(".inst 0xd5384260", out("x0") p, options(nomem, nostack)); // mrs x0, pan
        core::arch::asm!("mrs {}, sctlr_el1", out(reg) s, options(nomem, nostack));
    }
    Some(p >> 22 & 1 == 1 && s >> 23 & 1 == 0)
}

/// Would a kernel read of `va` be allowed right now, PAN included (AT S1E1RP, Armv8.2)? None where the instruction
/// does not exist. Asks the MMU; reads nothing.
pub fn kernel_may_read(va: usize) -> Option<bool> {
    let r: u64;
    unsafe { core::arch::asm!("mrs {}, id_aa64mmfr1_el1", out(reg) r, options(nomem, nostack)) };
    if (r >> 20) & 0xF < 2 {
        return None;
    }
    let par: u64;
    unsafe { core::arch::asm!("sys #0, c7, c9, #0, {v}", "isb", "mrs {p}, par_el1", v = in(reg) va, p = out(reg) par, options(nostack)) };
    Some(par & 1 == 0)
}

/// Read `va` with the rights EL0 has there (LDTR): what a program would read, PAN or not. For the kernel's self-tests.
///
/// # Safety
/// `va` is aligned to 8 bytes and mapped for EL0 in the current address space; anything else is a fault.
pub unsafe fn read_as_user(va: usize) -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("ldtr {}, [{}]", out(reg) v, in(reg) va, options(nostack, readonly)) };
    v
}
