// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the kernel's NVMe driver asks of `crate::pci`, for two machines: QEMU `virt` (a plain configuration space) and the
//! RK3576 (a DesignWare root port whose one window is pointed at a device first). Facts: `heqk-nanopi-m5-hw-datapack`, "PCIe".
//!
//! **On the M5 nothing here brings the link up.** U-Boot has done it (`pci enum; nvme scan`), and the drive's registers stay where
//! U-Boot put them. A link that is down or an address that was not given is refused.
use crate::{r32, w32};

static mut M5: bool = false;
/// Say which machine this is. Once, before anything else.
pub fn machine(m5: bool) {
    unsafe { M5 = m5 };
}

const ECAM: usize = 0x40_1000_0000;
/// RK3576, PCIe controller 0: its registers, its own client registers, and the window for configuration accesses.
const DBI: usize = 0x2200_0000;
const CLIENT: usize = 0x2a20_0000;
const WINDOW: usize = 0x2000_0000;
/// Translation 1, which U-Boot uses for the same (0 is the one for the drive's registers).
const ATU: usize = DBI + 0x30_0000 + 0x200;

#[derive(Clone, Copy)]
pub struct Bdf {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}
/// The drive is the one device behind the root port.
const DRIVE: Bdf = Bdf { bus: 1, dev: 0, func: 0 };

pub struct Ecam(usize);
impl Ecam {
    pub fn open() -> Option<Ecam> {
        if !unsafe { M5 } {
            return Some(Ecam(ECAM));
        }
        if r32(CLIENT + 0x300) >> 16 & 3 != 3 {
            crate::say!("the PCIe link is down: `pci enum; nvme scan` in U-Boot first");
            return None;
        }
        w32(ATU + 4, 0);
        w32(ATU, 4); // a configuration access to the bus right behind the port
        w32(ATU + 8, WINDOW as u32);
        w32(ATU + 0xc, 0);
        w32(ATU + 0x10, WINDOW as u32 + 0xf_ffff);
        w32(ATU + 0x14, u32::from(DRIVE.bus) << 24 | u32::from(DRIVE.dev) << 19 | u32::from(DRIVE.func) << 16);
        w32(ATU + 0x18, 0);
        w32(ATU + 4, 1 << 31);
        if !(0..100_000).any(|_| r32(ATU + 4) >> 31 == 1) {
            crate::say!("the configuration window was not taken");
            return None;
        }
        let e = Ecam(WINDOW);
        // the driver would otherwise choose an address itself, and it knows only QEMU's
        if e.bar(DRIVE, 0).is_none() {
            crate::say!("U-Boot gave the drive no address: `nvme scan` first");
            return None;
        }
        Some(e)
    }
    fn at(&self, b: Bdf, off: usize) -> usize {
        let b = if unsafe { M5 } { 0 } else { (b.bus as usize) << 20 | (b.dev as usize) << 15 | (b.func as usize) << 12 };
        self.0 + b + (off & 0xffc)
    }
    pub fn r32(&self, b: Bdf, off: usize) -> u32 {
        r32(self.at(b, off))
    }
    pub fn w32(&self, b: Bdf, off: usize, v: u32) {
        w32(self.at(b, off), v)
    }
    pub fn command(&self, b: Bdf) -> u16 {
        self.r32(b, 4) as u16
    }
    /// The upper half of the word is the status, where a 1 clears: zeros leave it as it is.
    pub fn set_command(&self, b: Bdf, v: u16) {
        self.w32(b, 4, v.into());
    }
    pub fn find_class(&self, class: u32) -> Option<Bdf> {
        let is = |b: &Bdf| self.r32(*b, 0) as u16 != 0xffff && self.r32(*b, 8) >> 8 == class;
        if unsafe { M5 } {
            return Some(DRIVE).filter(is);
        }
        (0..32).map(|dev| Bdf { bus: 0, dev, func: 0 }).find(is)
    }
    pub fn bar(&self, b: Bdf, n: u8) -> Option<u64> {
        let lo = self.r32(b, 0x10 + usize::from(n) * 4);
        let hi = if lo >> 1 & 3 == 2 { self.r32(b, 0x14 + usize::from(n) * 4) } else { 0 };
        let at = u64::from(hi) << 32 | u64::from(lo & !0xf);
        (lo & 1 == 0 && at != 0).then_some(at)
    }
}
