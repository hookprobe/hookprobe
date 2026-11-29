// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0060 S0b: the pure checks HBoot applies to a kernel's request to start a secondary core (`hvc #4`).
//!
//! HBoot starts every secondary through its own EL2 trampoline, so the core gets HBoot's EL2 vectors, its own EL2
//! stack and the SAME stage-2 tables as core 0 before it can run anything at EL1 (ADR 0060 D2: starting cores from
//! the kernel would skip the SEC-2 carve-out on them). What the kernel asks for is checked here first:
//! - the target is a CPU the firmware tree lists, and not the boot core;
//! - the EL1 entry and the context pointer lie in RAM and outside HBoot's region (which stage-2 hides from EL1);
//! - both are 4-byte / 8-byte aligned.
//! Pure, host-tested; HBoot calls it before it issues PSCI CPU_ON.

/// Why a CPU_ON request was refused (returned to EL1 as `-(code)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CpuOnRefusal {
    /// The target MPIDR is not in the firmware's CPU list.
    UnknownCpu = 1,
    /// The target is the boot core.
    BootCore = 2,
    /// The entry is misaligned, outside RAM, or inside HBoot's region.
    BadEntry = 3,
    /// The context pointer is misaligned, outside RAM, or inside HBoot's region.
    BadContext = 4,
    /// More CPUs than HBoot keeps slots for.
    NoSlot = 5,
}

/// The affinity bits that name a core: MPIDR[39:32] and [23:0].
pub const fn affinity(mpidr: u64) -> u64 {
    mpidr & 0xff_00ff_ffff
}

/// Is `[a, a + len)` inside one of `ram` and outside `[hole_lo, hole_hi)`?
fn placed(a: u64, len: u64, ram: &[(u64, u64)], hole: (u64, u64)) -> bool {
    let Some(end) = a.checked_add(len) else { return false };
    let in_ram = ram.iter().any(|&(base, size)| a >= base && base.checked_add(size).is_some_and(|e| end <= e));
    let in_hole = a < hole.1 && end > hole.0;
    in_ram && !in_hole
}

/// What a CPU_ON request is checked against.
pub struct Topology<'a> {
    /// The firmware tree's MPIDRs, in order.
    pub cpus: &'a [u64],
    /// The boot core's MPIDR.
    pub boot: u64,
    /// RAM as (base, size) ranges.
    pub ram: &'a [(u64, u64)],
    /// HBoot's region `[lo, hi)`.
    pub hole: (u64, u64),
    /// How many secondaries HBoot can hold.
    pub slots: usize,
}

/// Check a CPU_ON request. Returns the slot index (the target's position in `cpus`, counting only non-boot cores).
pub fn validate_cpu_on(target: u64, entry: u64, ctx: u64, topo: &Topology) -> Result<usize, CpuOnRefusal> {
    let Topology { cpus, boot, ram, hole, slots } = *topo;
    let t = affinity(target);
    if t == affinity(boot) {
        return Err(CpuOnRefusal::BootCore);
    }
    let Some(slot) = cpus.iter().filter(|&&c| affinity(c) != affinity(boot)).position(|&c| affinity(c) == t) else {
        return Err(CpuOnRefusal::UnknownCpu);
    };
    if slot >= slots {
        return Err(CpuOnRefusal::NoSlot);
    }
    if !entry.is_multiple_of(4) || !placed(entry, 4, ram, hole) {
        return Err(CpuOnRefusal::BadEntry);
    }
    if !ctx.is_multiple_of(8) || !placed(ctx, 64, ram, hole) {
        return Err(CpuOnRefusal::BadContext);
    }
    Ok(slot)
}

#[cfg(test)]
mod tests {
    use super::*;

    // CM5-shaped: four cores at Aff1 0..3, RAM 0..0x3f80_0000 and 0x4000_0000..+3 GiB, HBoot at [0x20_0000, 0x80_0000).
    const CPUS: [u64; 4] = [0x8100_0000, 0x8100_0100, 0x8100_0200, 0x8100_0300];
    const RAM: [(u64, u64); 2] = [(0, 0x3f80_0000), (0x4000_0000, 0xc000_0000)];
    const HOLE: (u64, u64) = (0x20_0000, 0x80_0000);
    const BOOT: u64 = 0x8100_0000;

    fn v(target: u64, entry: u64, ctx: u64) -> Result<usize, CpuOnRefusal> {
        validate_cpu_on(target, entry, ctx, &Topology { cpus: &CPUS, boot: BOOT, ram: &RAM, hole: HOLE, slots: 3 })
    }

    #[test]
    fn accepts_each_secondary_in_order() {
        assert_eq!(v(0x100, 0x100_0000, 0x200_0000), Ok(0));
        assert_eq!(v(0x8100_0200, 0x100_0000, 0x200_0000), Ok(1), "MT/U bits do not change the core");
        assert_eq!(v(0x300, 0x100_0000, 0x200_0000), Ok(2));
    }

    #[test]
    fn refuses_what_it_must() {
        assert_eq!(v(0x000, 0x100_0000, 0x200_0000), Err(CpuOnRefusal::BootCore));
        assert_eq!(v(0x400, 0x100_0000, 0x200_0000), Err(CpuOnRefusal::UnknownCpu));
        assert_eq!(v(0x100, 0x30_0000, 0x200_0000), Err(CpuOnRefusal::BadEntry), "entry inside HBoot's region");
        assert_eq!(v(0x100, 0x100_0002, 0x200_0000), Err(CpuOnRefusal::BadEntry), "misaligned entry");
        assert_eq!(v(0x100, 0x3f80_0000, 0x200_0000), Err(CpuOnRefusal::BadEntry), "entry in the RAM gap");
        assert_eq!(v(0x100, 0x100_0000, 0x7f_fff8), Err(CpuOnRefusal::BadContext), "context straddles the region end");
        assert_eq!(v(0x100, 0x100_0000, 0x200_0004), Err(CpuOnRefusal::BadContext), "misaligned context");
        assert_eq!(v(0x100, 0x100_0000, u64::MAX - 7), Err(CpuOnRefusal::BadContext), "overflow");
        let two = Topology { cpus: &CPUS, boot: BOOT, ram: &RAM, hole: HOLE, slots: 2 };
        assert_eq!(validate_cpu_on(0x300, 0x100_0000, 0x200_0000, &two), Err(CpuOnRefusal::NoSlot));
    }
}
