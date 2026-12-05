// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! M2.4: the BCM2712 on-die temperature sensor, read from EL1.
//!
//! The firmware mailbox is not a route for the kernel here: the tag needs an HBoot allow-list entry, and a changed
//! boot loader cannot be delivered by OTA. The sensor's status word is readable directly.
//!
//! # Addressing
//!
//! Device tree `avs-monitor@7d542000` under `soc@107c000000`: CPU-phys `0x10_7D54_2000`, Device memory inside the
//! SoC range `mmu_cm5` already identity-maps. The temperature status word is at `+0x200` (the same offset Linux's
//! `bcm2711_thermal` driver reads; register fact only, no code taken). Read-only: this module never writes the block.
//! Conversion and validity are `hal::thermal` (host-tested).

const AVS_BASE: usize = 0x10_7D54_2000;
const AVS_TEMP_STATUS: usize = 0x200;

/// The raw status word.
pub fn raw() -> u32 {
    // SAFETY: a 32-bit read of a read-only status register in Device memory mapped by `mmu_cm5`; no side effect.
    unsafe { core::ptr::read_volatile((AVS_BASE + AVS_TEMP_STATUS) as *const u32) }
}

/// SoC temperature in millidegrees C; `None` when the sensor has no valid measurement.
pub fn millic() -> Option<i32> {
    hal::thermal::avs_millic(raw())
}
