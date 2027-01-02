// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Installed programs (ADR 0095) on a cloud machine (ADR 0097 A1): their packages and what they keep lie on its data disk, so a new
//! system disk takes nothing away. What is done with them is in `appsapi` and `applive`, as on a CM5; here is only the disk.
//!
//! Both stores write sector by sector. Over this disk every command is a journey through the network, so `hal::gather` makes large pieces of them.
//! What a program keeps is closed with a key from the machine's root secret. Without that secret a program that keeps something does not start.

use crate::clouddisk::{self, Place};
use hal::gather::Gather;
use hal::pagestore::Medium;
use hal::{appdata, appstore, BlockErr};

macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

/// For the two stores this is one disk: the packages at its beginning, and what the programs keep from here on.
const KEPT: u64 = 1 << 20;
const _: () = assert!(appstore::SECTORS < KEPT);

struct Disk {
    packages: Place,
    kept: Place,
}
impl Disk {
    /// The place and the block in it. What reaches over its end is refused there.
    fn at(&self, lba: u64) -> Result<(&Place, u32), BlockErr> {
        let (place, block) = if lba < KEPT { (&self.packages, lba) } else { (&self.kept, lba - KEPT) };
        u32::try_from(block).map(|b| (place, b)).map_err(|_| BlockErr::OutOfRange)
    }
}
impl Medium for Disk {
    fn read(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
        let (place, block) = self.at(lba)?;
        if place.get(block, out) { Ok(()) } else { Err(BlockErr::Io) }
    }
    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockErr> {
        let (place, block) = self.at(lba)?;
        if place.put(block, data) { Ok(()) } else { Err(BlockErr::Io) }
    }
    fn flush(&mut self) -> Result<(), BlockErr> {
        if clouddisk::programs_flush() { Ok(()) } else { Err(BlockErr::Io) }
    }
}

/// Start what the owner installed, once in a start, when the data disk and the random numbers are there.
pub fn bring_up() {
    const ROOM: usize = hal::workload::MAX_PACKAGE;
    const PIECE: usize = 64 * 1024;
    static mut DEV: Option<Gather<'static, Disk>> = None;
    static mut BUF: [u8; PIECE] = [0; PIECE];
    static mut ROOMS: [[u8; ROOM]; appstore::PLACES] = [[0; ROOM]; appstore::PLACES];
    static mut DESK: [u8; ROOM] = [0; ROOM];
    let t = crate::clock::ticks();
    let Some((packages, kept)) = clouddisk::programs() else {
        kprint!(" [APPS] no data disk, or no place for programs on it: no installed programs\n");
        return;
    };
    let vault = clouddisk::root_secret().map(|mut root| {
        let of_programs = boot_abi::kdf::hkdf_expand32(&boot_abi::kdf::hkdf_extract(b"HQ-app-data-v1", &root), b"root");
        hal::wpaauth::wipe(&mut root);
        crate::appsdata::Vault { start: KEPT, root: of_programs, random: crate::mcserve::rand16 }
    });
    // SAFETY: once, at the start, core 0; nothing else names these four
    let (dev, buf, rooms, desk) = unsafe { (&mut *core::ptr::addr_of_mut!(DEV), &mut *core::ptr::addr_of_mut!(BUF), &mut *core::ptr::addr_of_mut!(ROOMS), &mut *core::ptr::addr_of_mut!(DESK)) };
    let Some(disk) = Gather::new(Disk { packages, kept }, KEPT + appdata::SECTORS, buf) else { return };
    let r = crate::appsapi::install(dev.insert(disk), 0, rooms.each_mut().map(|r| &mut r[..]), desk, |_| &[], vault);
    let (installed, running) = crate::appsapi::count();
    kprint!(" [APPS] programs on the data disk: {} installed, {} running{}{}, {} ms\n", installed, running, if r.is_err() { " (their table does not read)" } else { "" },
        if vault.is_none() { " (no secret: nothing can be kept)" } else { "" }, crate::clock::ticks().wrapping_sub(t) / (crate::clock::freq() / 1000).max(1));
}

/// Look after one program. `unix_s`: the time, once a time server has said it; a program that is called by the clock is told it.
pub fn beat(now_ms: u64, unix_s: Option<u64>) {
    if let Some(s) = unix_s.and_then(|s| u32::try_from(s).ok()) {
        crate::ioc::set_now_unix(s);
    }
    crate::appsapi::beat(now_ms);
}
