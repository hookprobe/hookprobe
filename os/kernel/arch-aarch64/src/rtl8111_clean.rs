// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! RTL8111H on BCM2712 PCIe RC1: the outbound window and the station address, bench feature `cleanroom-drivers`.
//! Same contracts as the functions they replace in `rtl8111.rs`.
//!
//! # Sources (register facts only, no code)
//!
//! - **Outbound window:** FreeBSD `sys/arm/broadcom/bcm2835/bcm2838_pci.c` (ISC), whose register map is window 0:
//!   - `BUS_WINDOW_LOW` `0x400c` and `BUS_WINDOW_HIGH` `0x4010` hold the PCIe bus address.
//!   - `CPU_WINDOW_LOW` `0x4070` holds the CPU base in MB in bits 15:4 and the CPU limit in MB in bits 31:20.
//!   - `CPU_WINDOW_START_HIGH` `0x4080` and `CPU_WINDOW_END_HIGH` `0x4084` hold address bits 39:32 of base and limit.
//!
//!   FreeBSD describes the BCM2711; BCM2712 RC1 is assumed to share window 0 until a metal batch confirms it (the
//!   vendor-ID and MAC reads through the window prove it).
//! - **Station address:** FreeBSD `if_re.c` / `if_rlreg.h` register facts.
//!   - `IDR0` (`0x00`) and `IDR4` (`0x04`) take 32-bit little-endian writes.
//!   - They are writable only while `EECMD` (`0x50`) is in config-write mode (`0xC0`); writing `0x00` locks them.
//!
//! # Not carried over
//!
//! The SERDES PLL/SSC readout over the RC's MDIO port is a bring-up diagnostic, and no permissive source documents
//! it, so this build does not read it. [`serdes_pll_at`] reports "not locked, no SSC", and the P9 probe prints that
//! the readout is not available.

use super::{m8, rc_w, wm32, wm8};

const BUS_WINDOW_LOW: usize = 0x400c;
const BUS_WINDOW_HIGH: usize = 0x4010;
const CPU_WINDOW_LOW: usize = 0x4070;
const CPU_WINDOW_START_HIGH: usize = 0x4080;
const CPU_WINDOW_END_HIGH: usize = 0x4084;

/// Program RC1 outbound window `win`: CPU `[cpu_addr, cpu_addr+size)` → PCIe bus `pcie_addr`. Only window 0 is
/// documented by the reference, so any other window, or an empty one, is left unprogrammed. The only caller asks for
/// window 0.
pub(super) fn set_outbound_win(win: usize, cpu_addr: u64, pcie_addr: u64, size: u64) {
    if win != 0 || size == 0 {
        return;
    }
    let last = cpu_addr + size - 1;
    rc_w(BUS_WINDOW_LOW, pcie_addr as u32);
    rc_w(BUS_WINDOW_HIGH, (pcie_addr >> 32) as u32);
    rc_w(CPU_WINDOW_LOW, ((cpu_addr >> 16) as u32 & 0xfff0) | (last as u32 & 0xfff0_0000));
    rc_w(CPU_WINDOW_START_HIGH, (cpu_addr >> 32) as u32 & 0xff);
    rc_w(CPU_WINDOW_END_HIGH, (last >> 32) as u32 & 0xff);
}

/// SERDES PLL/SSC status: not read in this build (module doc). Always `(false, false)`.
pub(super) fn serdes_pll_at(_base: usize) -> (bool, bool) {
    (false, false)
}

const EECMD: usize = 0x50;
const EECMD_WRITECFG: u8 = 0xC0;
const EECMD_OFF: u8 = 0x00;
const IDR0: usize = 0x00;
const IDR4: usize = 0x04;

/// Program the station address into IDR0..5 and return the read-back value.
pub fn set_mac(mac: &[u8; 6]) -> [u8; 6] {
    // SAFETY: BAR2 MMIO of the enumerated RTL8111H, mapped and reached through the outbound window.
    unsafe {
        wm8(EECMD, EECMD_WRITECFG);
        wm32(IDR0, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]));
        wm32(IDR4, u32::from_le_bytes([mac[4], mac[5], 0, 0]));
        wm8(EECMD, EECMD_OFF);
    }
    mac_addr()
}

/// The station address currently in IDR0..5.
pub fn mac_addr() -> [u8; 6] {
    // SAFETY: as `set_mac`; byte reads of IDR0..5.
    core::array::from_fn(|i| unsafe { m8(IDR0 + i) })
}
