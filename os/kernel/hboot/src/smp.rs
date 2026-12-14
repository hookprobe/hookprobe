// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0060 S0b — HBoot starts the secondary cores (`hvc #4`), so every core runs under the SAME stage-2 as core 0.
//!
//! Starting a core straight from the EL1 kernel (PSCI CPU_ON to EL3) would bring it up at EL2 OUTSIDE HBoot: no
//! stage-2, no HBoot vectors — the SEC-2 carve-out (the hidden HBoot region and the VC-mailbox page) would simply
//! not apply on that core. So the kernel asks HBoot (`hvc #4`: x0 = target MPIDR, x1 = EL1 entry PA, x2 = context
//! PA), HBoot checks the request (`boot_abi::smp::validate_cpu_on`, against the firmware DTB parsed once at boot),
//! records it in a slot inside its own hidden region, and issues PSCI CPU_ON to EL3 with ITS trampoline as the
//! entry. The trampoline (`hboot_secondary_entry`, boot.s) runs at EL2 with the MMU off, installs HBoot's vectors,
//! a per-core EL2 stack and the boot core's VTCR/VTTBR/CPTR, enables stage-2 and erets to the kernel's entry at EL1
//! with the context in x0, and the VTTBR_EL2 / HCR_EL2 it read back in x1 / x2 (evidence for the kernel's gate).
//!
//! On the secondaries HBoot never runs Rust: the EL2 gate paths they can reach are asm only, and boot.s refuses
//! the Rust-calling hvcs (#2 mailbox, #3 watchdog, #4 CPU_ON) from any core but the boot core.

use boot_abi::fdt;
use boot_abi::smp::{validate_cpu_on, CpuOnRefusal, Topology};

/// How many secondaries HBoot holds a slot for (CM5: 3; RK3588: 7).
pub const SLOTS: usize = 7;
/// Per-secondary EL2 stack: only the asm gate uses it (48 B per nested trap).
const STACK: usize = 4096;
/// HBoot's region (stage-2 hides it from EL1) — `stage2::HOLE_LO..HOLE_HI`.
const HOLE: (u64, u64) = (crate::stage2::HOLE_LO, crate::stage2::HOLE_HI);
/// What HBoot's EL2 identity map covers (mmu.rs: GB0..3 Normal).
const MAPPED_END: u64 = 4 << 30;
const MAX_RAM: usize = 8;

/// Shared with boot.s `hboot_secondary_entry` — the layout is ABI (offsets in the asm).
#[repr(C, align(64))]
pub struct HbootSmp {
    /// 0: the boot core's VTCR_EL2.
    vtcr: u64,
    /// 8: the boot core's VTTBR_EL2 (the one stage-2 table).
    vttbr: u64,
    /// 16: the boot core's CPTR_EL2 (FP/SIMD trap state, as TF-A left it on core 0).
    cptr: u64,
    /// 24: padding.
    _pad: u64,
    /// 32: `SLOTS` x { entry, ctx, sp, used } (32 B each).
    slots: [Slot; SLOTS],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Slot {
    entry: u64,
    ctx: u64,
    sp: u64,
    used: u64,
}

#[no_mangle]
pub static mut HBOOT_SMP: HbootSmp =
    HbootSmp { vtcr: 0, vttbr: 0, cptr: 0, _pad: 0, slots: [Slot { entry: 0, ctx: 0, sp: 0, used: 0 }; SLOTS] };

// Page-aligned: secondaries push non-cacheably (EL2 MMU off), so no stack line may share a cache line with a
// static the boot core writes cacheably (its eviction would overwrite a secondary's saved registers).
#[repr(C, align(4096))]
struct Stacks([[u8; STACK]; SLOTS]);
static mut STACKS: Stacks = Stacks([[0; STACK]; SLOTS]);

// boot.s `hboot_secondary_entry` hard-codes these: keep them in lockstep.
const _: () = {
    assert!(SLOTS == 7);
    assert!(core::mem::offset_of!(HbootSmp, vtcr) == 0);
    assert!(core::mem::offset_of!(HbootSmp, vttbr) == 8);
    assert!(core::mem::offset_of!(HbootSmp, cptr) == 16);
    assert!(core::mem::offset_of!(HbootSmp, slots) == 32);
    assert!(core::mem::size_of::<Slot>() == 32);
    assert!(core::mem::offset_of!(Slot, entry) == 0);
    assert!(core::mem::offset_of!(Slot, ctx) == 8);
    assert!(core::mem::offset_of!(Slot, sp) == 16);
    assert!(core::mem::offset_of!(Slot, used) == 24);
};

/// What `init` took from the firmware DTB: the CPU list, RAM, and whether PSCI is reachable by SMC from EL2.
struct Topo {
    cpus: [u64; fdt::MAX_CPUS],
    ncpus: usize,
    ram: [(u64, u64); MAX_RAM],
    nram: usize,
    smc: bool,
}
static mut TOPO: Topo =
    Topo { cpus: [0; fdt::MAX_CPUS], ncpus: 0, ram: [(0, 0); MAX_RAM], nram: 0, smc: false };

/// Refusals HBoot adds to `CpuOnRefusal` (same `-(100 + code)` encoding to EL1).
const NOT_BOOT_CORE: u64 = 10;
const ALREADY_STARTED: u64 = 11;
const NO_TOPOLOGY: u64 = 12;
const NO_SMC_CONDUIT: u64 = 13;

fn refuse(code: u64) -> u64 {
    (-(100 + code as i64)) as u64
}

/// Parse the firmware DTB once (bounded, as t0inv does). Without a usable tree `hvc #4` refuses everything: SMP
/// stays off, the single-core system is unaffected. Returns how many CPUs the tree lists (0 = SMP off).
pub fn init(dtb_pa: u64) -> usize {
    if dtb_pa == 0 || !dtb_pa.is_multiple_of(8) || dtb_pa.saturating_add(40) > MAPPED_END {
        return 0;
    }
    let hdr = unsafe { core::slice::from_raw_parts(dtb_pa as *const u8, 40) };
    let total = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
    let len = total.min(fdt::MAX_BLOB as u64).min(MAPPED_END - dtb_pa) as usize;
    let blob = unsafe { core::slice::from_raw_parts(dtb_pa as *const u8, len.max(40)) };
    let Ok(inv) = fdt::parse(blob) else { return 0 };
    if inv.truncated {
        return 0; // an incomplete CPU or RAM list is not a basis for starting cores
    }
    // SAFETY: single-threaded boot, before any secondary exists.
    let t = unsafe { &mut *core::ptr::addr_of_mut!(TOPO) };
    t.ncpus = 0;
    for c in inv.cpus[..inv.ncpus].iter().filter(|c| c.enabled && c.method == fdt::EnableMethod::Psci) {
        t.cpus[t.ncpus] = c.mpidr;
        t.ncpus += 1;
    }
    t.nram = 0;
    for r in inv.mem[..inv.nmem].iter().take(MAX_RAM) {
        t.ram[t.nram] = (r.base, r.size);
        t.nram += 1;
    }
    t.smc = inv.psci.present && inv.psci.v02_plus && inv.psci.method == fdt::Conduit::Smc;
    t.ncpus
}

/// Called by `stage2::enable` once the tables are programmed: the values every secondary must use.
pub fn record_stage2(vtcr: u64, vttbr: u64) {
    let cptr: u64;
    unsafe { core::arch::asm!("mrs {}, cptr_el2", out(reg) cptr, options(nomem, nostack)) };
    // SAFETY: boot core, before launch; no secondary exists yet.
    let s = unsafe { &mut *core::ptr::addr_of_mut!(HBOOT_SMP) };
    s.vtcr = vtcr;
    s.vttbr = vttbr;
    s.cptr = cptr;
}

extern "C" {
    fn hboot_secondary_entry();
}

/// `hvc #4` from EL1 (boot.s `hvc_cpu_on`; boot.s already refused it on a secondary). x0 = target MPIDR, x1 = EL1
/// entry PA, x2 = context PA. Returns 0 (started), a PSCI error (negative, from EL3), or `-(100 + refusal)`.
#[no_mangle]
pub extern "C" fn hboot_hvc_cpu_on(target: u64, entry: u64, ctx: u64) -> u64 {
    let me: u64;
    unsafe { core::arch::asm!("mrs {}, mpidr_el1", out(reg) me, options(nomem, nostack)) };
    if boot_abi::smp::affinity(me) != 0 {
        return refuse(NOT_BOOT_CORE); // belt and braces: boot.s refuses this before calling
    }
    // SAFETY: TOPO is written once by `init` on the boot core before launch and only read afterwards.
    let t = unsafe { &*core::ptr::addr_of!(TOPO) };
    if t.ncpus == 0 {
        return refuse(NO_TOPOLOGY);
    }
    if !t.smc {
        return refuse(NO_SMC_CONDUIT);
    }
    let slot = match validate_cpu_on(target, entry, ctx, &Topology { cpus: &t.cpus[..t.ncpus], boot: me, ram: &t.ram[..t.nram], hole: HOLE, slots: SLOTS }) {
        Ok(s) => s,
        Err(r) => return refuse(r as CpuOnRefusal as u64),
    };
    // SAFETY: only the boot core runs this (checked above); a slot is written once, before its core exists.
    let s = unsafe { &mut *core::ptr::addr_of_mut!(HBOOT_SMP) };
    if s.vttbr == 0 {
        return refuse(NO_TOPOLOGY); // stage-2 not programmed: never start a core without it
    }
    if s.slots[slot].used != 0 {
        return refuse(ALREADY_STARTED); // no CPU_OFF yet, so a slot is never reused (no race with its trampoline)
    }
    // EL3 gets the firmware tree's own MPIDR for that slot, never EL1's raw value (its MT/U/RES bits).
    let canonical = t.cpus[..t.ncpus]
        .iter()
        .copied()
        .filter(|&c| boot_abi::smp::affinity(c) != boot_abi::smp::affinity(me))
        .nth(slot)
        .unwrap_or(target);
    let stacks = core::ptr::addr_of!(STACKS) as u64;
    s.slots[slot] = Slot { entry, ctx, sp: stacks + ((slot + 1) * STACK) as u64, used: 1 };
    // The trampoline reads the block and pushes on its stack with the MMU (and so the D-cache) off: clean both to
    // the point of coherency so it sees these values and no dirty line of ours can later overwrite its stack.
    crate::mmu::clean_dcache_range(core::ptr::addr_of!(HBOOT_SMP) as usize, core::mem::size_of::<HbootSmp>());
    crate::mmu::clean_dcache_range(stacks as usize + slot * STACK, STACK);

    let mut x0: u64 = 0xC400_0003; // PSCI CPU_ON (SMC64)
    unsafe {
        core::arch::asm!(
            "smc #0",
            inout("x0") x0,
            inout("x1") canonical => _,
            inout("x2") hboot_secondary_entry as *const () as u64 => _,
            inout("x3") slot as u64 => _,
            clobber_abi("C"),
            options(nostack),
        );
    }
    if x0 != 0 {
        // EL3 refused (e.g. ALREADY_ON): free the slot again; nothing runs from it.
        s.slots[slot].used = 0;
        crate::mmu::clean_dcache_range(core::ptr::addr_of!(HBOOT_SMP) as usize, core::mem::size_of::<HbootSmp>());
    }
    x0
}
