// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Runtime watchdog (production phase 3a): after the trial boot is confirmed (`hvc #1` disarms
//! HBoot's trial watchdog), the AP main loop keeps the BCM2712 PM watchdog armed through HBoot's
//! `hvc #3` gate. A loop that stops returning (a driver spin, a deadlock, a livelocked parser)
//! stops petting, and the SoC resets into the committed slot instead of sitting dead in a closet.
//!
//! Only armed when HBoot advertises `BOOT_FLAG_RT_WDOG` (an older HBoot treats any unknown
//! immediate as a reboot request). The pet is rate-limited to once a second; the hardware maximum
//! is ~16 s, so the longest blocking step anywhere in the loop must stay well below that — the
//! worst gap seen between pets is tracked and reported in the heartbeat (`[WDOG]`).
//!
//! Fail-open for customers: a watchdog reset reboots into the same committed slot (the device is
//! back forwarding in ~60 s); it never touches enforcement state.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

/// Seconds the PM watchdog is re-armed for on each pet (hardware max ~16).
pub const PET_SECS: u64 = 16;

static ARMED: AtomicBool = AtomicBool::new(false);
/// HBoot serves hvc #3 (read from the handoff by `start`).
static CAPABLE: AtomicBool = AtomicBool::new(false);
/// The trial boot was confirmed (`hvc #1`). Petting before that would keep the TRIAL watchdog
/// alive forever and defeat the A/B rollback, so nothing arms until this is set.
static CONFIRMED: AtomicBool = AtomicBool::new(false);
static PREV_WDOG_RESET: AtomicBool = AtomicBool::new(false);
static LAST_HVC: AtomicU64 = AtomicU64::new(0);
static LAST_CALL: AtomicU64 = AtomicU64::new(0);
static MAX_GAP: AtomicU64 = AtomicU64::new(0);
static PETS: AtomicU64 = AtomicU64::new(0);

/// Pure decision: arm only with an EL2 gate that advertises the pet hypercall.
pub fn should_arm(magic_ok: bool, el2_gate: u64, boot_flags: u64) -> bool {
    magic_ok && el2_gate != 0 && boot_flags & boot_abi::BOOT_FLAG_RT_WDOG != 0
}

/// PM_RSTS HADWRF (bit 5): the last reset was a watchdog full reset.
#[cfg(feature = "hboot")]
const RSTS_HADWRF: u64 = 1 << 5;
/// The bootloader's PM_RSTS copy from the firmware device tree: bit 32 set = found, low 32 bits = the value.
#[cfg(feature = "hboot")]
static FW_RSTS: AtomicU64 = AtomicU64::new(0);

/// PS-36: read the PM_RSTS value the Raspberry Pi bootloader saw (`/chosen/bootloader/rsts` on the CM5 bench board,
/// metal 2026-12-03; `pm_rsts` also accepted) from the
/// firmware device tree, once at boot while the DTB is still intact, and print what was found. HBoot reads the
/// register itself, but on CM5 it is already 0 when HBoot runs.
#[cfg(feature = "hboot")]
pub fn note_fw_rsts(dtb_pa: u64) {
    const MAPPED_END: u64 = 4 << 30; // the kernel's Normal identity map (mmu_cm5)
    let found = (|| {
        if dtb_pa == 0 || !dtb_pa.is_multiple_of(8) || dtb_pa.saturating_add(40) > MAPPED_END {
            return None;
        }
        // SAFETY: inside the identity map, read-only, bounded by the header's total size and the map end.
        let hdr = unsafe { core::slice::from_raw_parts(dtb_pa as *const u8, 8) };
        let total = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
        let len = total.min(boot_abi::fdt::MAX_BLOB as u64).min(MAPPED_END - dtb_pa).max(40) as usize;
        let blob = unsafe { core::slice::from_raw_parts(dtb_pa as *const u8, len) };
        let path: [&[u8]; 2] = [b"chosen", b"bootloader"];
        ["rsts", "pm_rsts"].into_iter().find_map(|n| boot_abi::fdt::find_u32(blob, &path, n.as_bytes()).map(|v| (n, v)))
    })();
    match found {
        Some((n, v)) => {
            FW_RSTS.store(1 << 32 | v as u64, Relaxed);
            arch_aarch64::_print(format_args!(" [WDOG] firmware reset status: /chosen/bootloader/{} = {:#x} (watchdog reset HADWRF={})\n",
                n, v, v as u64 & RSTS_HADWRF != 0));
        }
        None => arch_aarch64::_print(format_args!(" [WDOG] firmware reset status: no /chosen/bootloader pm_rsts / rsts in the device tree (dtb {:#x})\n", dtb_pa)),
    }
}

/// Read the HBoot handoff once (after the trial confirm). Returns whether the watchdog is armed.
#[cfg(feature = "hboot")]
pub fn start(now: u64) -> bool {
    use boot_abi::{BootInfo, BOOTINFO_ADDR, BOOTINFO_MAGIC, BOOT_FLAG_WDOG_RESET};
    let bi = unsafe { &*(BOOTINFO_ADDR as *const BootInfo) };
    let ok = bi.magic == BOOTINFO_MAGIC;
    // PS-36: on CM5 PM_RSTS reads 0 by the time HBoot runs (metal 2026-12-03, right after a real watchdog reset), so
    // HBoot's flag alone misses it; the bootloader's copy in the device tree (`note_fw_rsts`) fills the gap.
    // HADWRF is also set after every PLANNED reset (OTA trial, owner reboot: they go through the PM watchdog too;
    // metal 2026-12-03 read rsts = 0x20 after an OTA reboot), so it counts as a watchdog-type reset only when the
    // previous boot wrote no planned reason.
    let fw_wdog = FW_RSTS.load(Relaxed) & (1 << 32 | RSTS_HADWRF) == (1 << 32 | RSTS_HADWRF) && last_planned().is_none();
    PREV_WDOG_RESET.store(ok && (bi.boot_flags & BOOT_FLAG_WDOG_RESET != 0 || fw_wdog), Relaxed);
    CAPABLE.store(should_arm(ok, bi.el2_gate, bi.boot_flags), Relaxed);
    LAST_CALL.store(now, Relaxed);
    try_arm(now);
    CAPABLE.load(Relaxed)
}

/// Called by `boot_confirm` right after `hvc #1`.
pub fn note_confirmed() {
    CONFIRMED.store(true, Relaxed);
}

fn try_arm(now: u64) {
    if !ARMED.load(Relaxed) && CAPABLE.load(Relaxed) && CONFIRMED.load(Relaxed) {
        ARMED.store(true, Relaxed);
        #[cfg(feature = "hboot")]
        hvc_pet();
        LAST_HVC.store(now, Relaxed);
    }
}

/// Without HBoot (QEMU, firmware-direct) there is no EL2 gate: never armed.
#[cfg(not(feature = "hboot"))]
pub fn start(now: u64) -> bool {
    LAST_CALL.store(now, Relaxed);
    false
}

#[cfg(feature = "hboot")]
fn hvc_pet() {
    // SAFETY: hvc #3 is served by HBoot's EL2 gate (BOOT_FLAG_RT_WDOG checked by the caller);
    // it re-arms the PM watchdog and returns, clobbering only caller-saved registers.
    unsafe {
        core::arch::asm!("hvc #3", inout("x0") PET_SECS => _, clobber_abi("C"));
    }
    PETS.fetch_add(1, Relaxed);
}

/// Called every main-loop iteration (and inside known long steps). Tracks the worst gap between
/// calls; issues the hypercall at most once per second.
#[inline]
pub fn pet(now: u64, freq: u64) {
    // long steps pet too, and nobody else writes out the console ring while they hold the loop
    #[cfg(feature = "conring")]
    arch_aarch64::console_defer::drain(32);
    let last = LAST_CALL.swap(now, Relaxed);
    let gap = now.wrapping_sub(last);
    if last != 0 && gap > MAX_GAP.load(Relaxed) {
        MAX_GAP.store(gap, Relaxed);
    }
    if !ARMED.load(Relaxed) {
        try_arm(now); // arms on the first call after the trial confirm
        return;
    }
    if now.wrapping_sub(LAST_HVC.load(Relaxed)) >= freq {
        #[cfg(feature = "hboot")]
        hvc_pet();
        LAST_HVC.store(now, Relaxed);
    }
}

/// Finding F-07 (`rstbackoff`): can the boot-time restart wait pet the PM watchdog? Only after the boot confirm
/// (`hvc #1`: before it, pets would keep HBoot's boot watchdog alive) and only with an HBoot that serves `hvc #3`.
#[cfg(feature = "hboot")]
pub fn boot_wait_can_pet() -> bool {
    use boot_abi::{BootInfo, BOOTINFO_ADDR, BOOTINFO_MAGIC};
    let bi = unsafe { &*(BOOTINFO_ADDR as *const BootInfo) };
    CONFIRMED.load(Relaxed) && should_arm(bi.magic == BOOTINFO_MAGIC, bi.el2_gate, bi.boot_flags)
}

/// F-07: one pet from the restart wait (the caller checked [`boot_wait_can_pet`]): the PM watchdog is armed for
/// [`PET_SECS`], so a wait loop that stops resets the unit.
#[cfg(feature = "hboot")]
pub fn boot_wait_pet() {
    hvc_pet();
}

/// F-07: the restart wait is over: disarm the PM watchdog again (`hvc #1`, as the boot confirm left it), because
/// nothing pets it between here and [`start`] in the AP loop.
#[cfg(feature = "hboot")]
pub fn boot_wait_end() {
    // SAFETY: hvc #1 is served by HBoot's EL2 gate (checked by `boot_wait_can_pet`); it clears the watchdog's reset
    // configuration and returns with EL1's registers restored, exactly as in `boot_confirm`.
    unsafe { core::arch::asm!("hvc #1") };
}

/// The previous reset was a watchdog-type reset (a hang the runtime watchdog recovered from, a kernel
/// panic / fatal exception — both reboot through the EL2 gate — or a trial boot that never confirmed).
pub fn prev_reset_was_watchdog() -> bool {
    PREV_WDOG_RESET.load(Relaxed)
}

static mut CRASH: arch_aarch64::crashrec::Crash =
    arch_aarch64::crashrec::Crash { kind: 0, esr: 0, elr: 0, far: 0, len: 0, msg: [0; arch_aarch64::crashrec::MSG] };
static CRASH_SET: AtomicBool = AtomicBool::new(false);

/// Phase 3 crash record: take what the previous boot's panic / fatal-fault path left (once, early at boot)
/// and print it. Returns whether there was one.
pub fn take_crash_at_boot() -> bool {
    #[cfg(feature = "cm5")]
    {
        let m = arch_aarch64::crashrec::take_canaries();
        let p = arch_aarch64::crashrec::PROBES;
        arch_aarch64::_print(format_args!(
            " [CRASH-PROBE] DRAM canaries from the last crash still present: {:#x}={} {:#x}={} {:#x}={} (all false after a power-on = normal)\n",
            p[0], m & 1 != 0, p[1], m & 2 != 0, p[2], m & 4 != 0));
    }
    // H3a: the planned-reset reason the previous boot wrote (owner reboot, OTA trial / revert, config revert, factory reset)
    if let Some(code) = arch_aarch64::crashrec::take_planned() {
        PLANNED.store(code, Relaxed);
        arch_aarch64::_print(format_args!(" [BOOT] the previous boot ended in a planned reset (code {})\n", code));
    }
    match arch_aarch64::crashrec::take() {
        Some(c) => {
            arch_aarch64::_print(format_args!(
                " [CRASH] the previous boot ended in a {}: {} (esr={:#x} elr={:#x} far={:#x}) — recovered by a reset\n",
                c.kind_name(), c.text(), c.esr, c.elr, c.far));
            unsafe { *core::ptr::addr_of_mut!(CRASH) = c };
            CRASH_SET.store(true, Relaxed);
            true
        }
        None => false,
    }
}

static PLANNED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The previous boot's planned-reset reason (`hal::superv::PLANNED_*`), if it wrote one.
pub fn last_planned() -> Option<u32> {
    match PLANNED.load(Relaxed) {
        0 => None,
        c => Some(c),
    }
}

/// The previous boot's crash record, if it ended in a panic or a kernel fault.
pub fn last_crash() -> Option<&'static arch_aarch64::crashrec::Crash> {
    CRASH_SET.load(Relaxed).then(|| unsafe { &*core::ptr::addr_of!(CRASH) })
}

/// A self-heal reset is allowed unless the previous boot ended in one that came within 15 minutes of its boot
/// (backoff: a fault that recurs at once stays up and reported instead of becoming a reboot loop).
pub fn self_heal_allowed() -> bool {
    self_heal_allowed_after(last_crash())
}

/// Pure decision behind [`self_heal_allowed`].
pub fn self_heal_allowed_after(prev: Option<&arch_aarch64::crashrec::Crash>) -> bool {
    !matches!(prev, Some(c) if c.kind == 3 && c.far < 15 * 60)
}

/// (armed, hypercall pets, worst gap between loop calls in ms, previous reset was a watchdog reset)
pub fn stats(freq: u64) -> (bool, u64, u64, bool) {
    let f = freq.max(1);
    (ARMED.load(Relaxed), PETS.load(Relaxed), MAX_GAP.load(Relaxed) * 1000 / f, PREV_WDOG_RESET.load(Relaxed))
}

/// `[P-rtwdog]`: the arm decision and the gap accounting (no hypercall in QEMU).
pub fn selftest() -> bool {
    let f = boot_abi::BOOT_FLAG_RT_WDOG;
    let decide = should_arm(true, 1, f | boot_abi::BOOT_FLAG_TRIAL_WDOG)
        && !should_arm(true, 1, boot_abi::BOOT_FLAG_TRIAL_WDOG) // older HBoot: never hvc #3
        && !should_arm(true, 0, f) // no EL2 gate
        && !should_arm(false, 1, f); // no handoff
    // Gap accounting while disarmed: 3 calls 100 / 400 / 450 ticks at freq 1000 -> worst 300 ms.
    ARMED.store(false, Relaxed);
    LAST_CALL.store(0, Relaxed);
    MAX_GAP.store(0, Relaxed);
    pet(100, 1000);
    pet(400, 1000);
    pet(450, 1000);
    let (armed, _, gap_ms, _) = stats(1000);
    // Never armed before the trial confirm, even with a capable HBoot.
    CAPABLE.store(true, Relaxed);
    let was = CONFIRMED.swap(false, Relaxed);
    try_arm(500);
    let early = ARMED.load(Relaxed);
    CAPABLE.store(false, Relaxed);
    CONFIRMED.store(was, Relaxed);
    let ok = decide && !armed && gap_ms == 300 && !early;
    MAX_GAP.store(0, Relaxed);
    LAST_CALL.store(0, Relaxed);
    ok
}

/// Step 0 (F-d): the watchdog pet for long blocking steps inside other crates (installed as
/// `arch_aarch64::uplink::LONG_STEP_PET`). Reads the generic timer itself; `pet` rate-limits the hypercall.
pub fn long_step_pet() {
    let (now, freq): (u64, u64);
    unsafe {
        core::arch::asm!("mrs {}, cntpct_el0", out(reg) now, options(nomem, nostack));
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
    }
    pet(now, freq.max(1));
}
