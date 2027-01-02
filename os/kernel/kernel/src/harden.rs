// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What protects this kernel from its own mistakes, read back from the running machine and printed at each start.
//! A protection the processor does not have is reported as "not available", never as on.

macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

#[cfg(any(feature = "smp", feature = "smp-gates"))]
/// Core 0, once, after the worker cores are up (or were not started). `serving`: bit i = worker i runs.
#[optimize(size)]
pub fn report(serving: u32) {
    use arch_aarch64::{bootstack, pan, smp};
    // 1. Guards under the stacks. Core 0: every page of the guard is absent from the live table; workers: the same in
    //    the tables each of them runs on.
    let (lo, hi) = bootstack::guard();
    // the stack of the crash report lies in the middle of that gap: mapped, with nothing below it and nothing above
    let (flo, fhi) = bootstack::fatal();
    let boot = hi - lo == 2 << 20 && lo < flo && fhi < hi && (lo..hi).step_by(4096).all(|va| (leaf(va) & 1 == 1) == (flo..fhi).contains(&va)) && leaf(hi) & 1 == 1 && bootstack::on_it();
    let up = || (1..smp::MAX_CORES).filter(|i| serving >> i & 1 != 0);
    let (workers, with) = (up().count(), up().filter(|&i| smp::worker_guard_ok(i)).count());
    kprint!(
        " [P-harden-guard] {} — unmapped guard under the boot stack {:#x}..{:#x} (this core's stack pointer above it: {}); and under the one of the crash report {:#x}; under {} of {} worker stacks. Without one: the stacks of the scheduler's test threads (only tests at the start use them)\n",
        if boot && with == workers { "PASS" } else { "FAIL" }, lo, hi, bootstack::on_it(), flo, with, workers
    );
    // 2. PAN: read back on each core. That the MMU then refuses a page EL0 may read is asked where such a page is mapped
    //    ([P7c-ASID], [P-cm5-cap]).
    let midr: u64;
    unsafe { core::arch::asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack)) };
    let a76 = midr >> 4 & 0xFFF == 0xD0B; // the CM5: this processor has PAN, so "not available" would be a fault of this code
    let lent = cfg!(any(feature = "lend", feature = "wifi-lend")); // a lent core reads its task's pages by design
    let shut = up().filter(|&i| smp::worker_pan(i)).count();
    let (state, word) = (pan::state(), match pan::state() {
        None => "not available on this processor",
        Some(true) => "on",
        Some(false) => "OFF",
    });
    let ok = match state {
        None => !a76,
        Some(on) => on && (lent || shut == workers),
    };
    kprint!(" [P-harden-pan] {} — the kernel cannot touch memory EL0 may access: {}; on {} of {} worker cores\n", if ok { "PASS" } else { "FAIL" }, word, shut, workers);
    // 3. What the processor offers and what this build has. For information: nothing here is claimed.
    let (pfr1, isar1): (u64, u64);
    unsafe {
        core::arch::asm!("mrs {}, id_aa64pfr1_el1", out(reg) pfr1, options(nomem, nostack));
        core::arch::asm!("mrs {}, id_aa64isar1_el1", out(reg) isar1, options(nomem, nostack));
    }
    let has = |b: bool| if b { "in the processor, not used" } else { "not available" };
    kprint!(
        " harden: overflow checks in the kernel {}; branch targets (BTI) {}; signed pointers (PAC) {}; random addresses: none\n",
        if cfg!(overflow_checks) { "on" } else { "off" }, has(pfr1 & 0xF != 0), has(isar1 >> 4 & 0xFF != 0 || isar1 >> 24 & 0xFF != 0)
    );
}

#[cfg(any(feature = "smp", feature = "smp-gates"))]
/// The descriptor of `va` in the table this core runs on (0 = not mapped).
fn leaf(va: usize) -> u64 {
    #[cfg(feature = "cm5")]
    return arch_aarch64::mmu_cm5::page_desc(va);
    #[cfg(not(feature = "cm5"))]
    return arch_aarch64::Mmu.page_desc(va);
}

/// QEMU gate only: with the argument `stack-overflow` this boot uses up its stack on purpose and must end in the crash
/// report of the guard. Any other boot returns at once.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
pub fn overflow_if_asked() {
    if arch_aarch64::semihosting::asked(b"stack-overflow") {
        kprint!(" harden: using up the boot stack on purpose\n");
        kprint!(" harden: the guard did not stop it ({})\n", arch_aarch64::bootstack::overflow(1));
        arch_aarch64::semihosting::exit(3);
    }
}
