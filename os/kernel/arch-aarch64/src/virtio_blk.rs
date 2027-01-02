// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! M3.1 — minimal virtio-blk (virtio-mmio, modern/v2) block device behind
//! `hal::BlockDev`. This is the QEMU **write path with cross-restart persistence**
//! (a file-backed `-drive`) that replaces the volatile `RamDisk` for the M3
//! persistence proof — the real `brcm,bcm2712-sdhci` eMMC driver (`emmc.rs`,
//! `cfg(cm5)`) is the metal slot-in behind this SAME trait (Gate R). Requires QEMU:
//!   -drive file=<img>,format=raw,if=none,id=hd0 -device virtio-blk-device,drive=hd0
//!
//! Poll-mode, single request virtqueue (queue 0), one 512-B transfer per call —
//! deliberately tiny (the FS/OTA logic lives above `BlockDev`, not here). The
//! `len`/`id`/`status` the DEVICE writes back are UNTRUSTED and bounds-checked
//! before use, exactly as the virtio-net driver treats a hostile NIC.

use crate::mmu;
use core::ptr::{read_volatile, write_volatile};
use hal::{BlockDev, BlockErr};

const MMIO_BASE: usize = 0x0a00_0000;
const MMIO_STRIDE: usize = 0x200;
const MMIO_COUNT: usize = if cfg!(feature = "m5") { 0 } else { 32 };

// virtio-mmio registers (same layout as the net driver).
const MAGIC: usize = 0x000;
const DEVICE_ID: usize = 0x008;
const DEV_FEAT: usize = 0x010;
const DEV_FEAT_SEL: usize = 0x014;
const DRV_FEAT: usize = 0x020;
const DRV_FEAT_SEL: usize = 0x024;
const QUEUE_SEL: usize = 0x030;
const QUEUE_NUM: usize = 0x038;
const QUEUE_READY: usize = 0x044;
const QUEUE_NOTIFY: usize = 0x050;
const STATUS: usize = 0x070;
const Q_DESC_LO: usize = 0x080;
const Q_DESC_HI: usize = 0x084;
const Q_DRV_LO: usize = 0x090;
const Q_DRV_HI: usize = 0x094;
const Q_DEV_LO: usize = 0x0a0;
const Q_DEV_HI: usize = 0x0a4;
const CONFIG: usize = 0x100;

const S_ACK: u32 = 1;
const S_DRIVER: u32 = 2;
const S_DRIVER_OK: u32 = 4;
const S_FEAT_OK: u32 = 8;

const VIRTIO_ID_BLOCK: u32 = 2;
const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const VIRTIO_BLK_T_IN: u32 = 0; // read (device -> memory)
const VIRTIO_BLK_T_OUT: u32 = 1; // write (memory -> device)
const VIRTIO_BLK_S_OK: u8 = 0;
/// Flush the device's write cache: no data, the status says whether everything written before is durable.
#[cfg(feature = "storvol")]
const VIRTIO_BLK_T_FLUSH: u32 = 4;
/// VIRTIO_BLK_F_FLUSH: the device has a write cache and takes the flush command.
#[cfg(feature = "storvol")]
const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9;

const QSZ: usize = 8;

unsafe fn r(base: usize, off: usize) -> u32 {
    crate::mmio::r32(base + off)
}
unsafe fn w(base: usize, off: usize, v: u32) {
    crate::mmio::w32(base + off, v);
}
fn barrier() {
    unsafe { core::arch::asm!("dsb sy") };
}

/// The virtio-blk transports, in slot order.
fn blk_slots() -> impl Iterator<Item = (usize, usize)> {
    (0..MMIO_COUNT).map(|i| (i, MMIO_BASE + i * MMIO_STRIDE)).filter(|&(_, base)| unsafe {
        r(base, MAGIC) == 0x7472_6976 && r(base, DEVICE_ID) == VIRTIO_ID_BLOCK
    })
}

/// ADR 0061: the only physical range `read_into_pa` may DMA into (the model region), set by core 0. Empty = none.
static DMA_LO: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static DMA_HI: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Largest single `read_into_pa` request.
pub const MAX_DMA: u32 = 256 * 1024;

/// Allow `read_into_pa` to write `[lo, hi)` (physical). Core 0, for the model region only.
pub fn allow_dma_window(lo: u64, hi: u64) {
    use core::sync::atomic::Ordering::Release;
    DMA_LO.store(lo, Release);
    DMA_HI.store(hi, Release);
}

/// ADR 0061: a disk whose LBA 0 starts with this is a MODEL disk (a signed-model container), never a data disk:
/// `open()` skips it, `open_model()` finds it. Slots are probed once (bring-up reserves ring memory for good).
pub const MODEL_MAGIC: &[u8; 8] = b"HQMODEL1";
static SCANNED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static MODEL_SLOTS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The first block device whose "is a model disk" answer is `want`, probing each slot at most once.
fn open_kind(want: bool) -> Option<VirtioBlk> {
    use core::sync::atomic::Ordering::Relaxed;
    for (i, base) in blk_slots() {
        let bit = 1u32 << i;
        if SCANNED.load(Relaxed) & bit != 0 && (MODEL_SLOTS.load(Relaxed) & bit != 0) != want {
            continue;
        }
        let dev = VirtioBlk::bring_up(base)?;
        if SCANNED.load(Relaxed) & bit == 0 {
            let mut s = [0u8; 512];
            let is_model = dev.read_block(0, &mut s).is_ok() && &s[..8] == MODEL_MAGIC;
            if is_model {
                MODEL_SLOTS.fetch_or(bit, Relaxed);
            }
            SCANNED.fetch_or(bit, Relaxed);
            if is_model != want {
                continue;
            }
        }
        return Some(dev);
    }
    None
}

/// A brought-up virtio-blk device. Read always; write behind `p15-write`, and —
/// as the trait's independent gate 2 — the write path refuses LBA 0 (the MBR)
/// unconditionally, so a store-layer bug can never overwrite the partition table.
pub struct VirtioBlk {
    base: usize,
    sectors: u64,
    desc: usize,
    avail: usize,
    used: usize,
    hdr: usize,
    data: usize,
    status: usize,
    // Cells: the trait's read takes `&self` and still advances them, so the compiler must not assume they stand still.
    avail_idx: core::cell::Cell<u16>,
    used_seen: core::cell::Cell<u16>,
    /// The device offered the flush command and the driver took it.
    #[cfg(feature = "storvol")]
    flush: bool,
}

/// The used index says that everything published so far (`avail`) is done. Requests go one at a time, so nothing else
/// is an answer to the request being waited for.
fn completed(used: u16, avail: u16) -> bool {
    used == avail
}

impl VirtioBlk {
    /// Discover + bring up the first virtio-blk DATA device (a model disk, ADR 0061, is skipped). Returns None if QEMU
    /// attached no `-drive`/`virtio-blk-device` (so a diskless boot skips cleanly).
    pub fn open() -> Option<VirtioBlk> {
        open_kind(false)
    }

    /// ADR 0061: read `len` bytes (a multiple of 512, at most [`MAX_DMA`]) from `lba` by DMA straight into physical
    /// `pa`, with no CPU copy. Refused unless `[pa, pa+len)` lies inside the window core 0 allowed
    /// ([`allow_dma_window`]: the model region), so the device can never be pointed at kernel memory through this.
    /// On QEMU DMA is cache-coherent; a metal driver must invalidate the range for the CPU afterwards.
    pub fn read_into_pa(&self, lba: u64, pa: u64, len: u32) -> Result<(), BlockErr> {
        use core::sync::atomic::Ordering::Acquire;
        let (lo, hi) = (DMA_LO.load(Acquire), DMA_HI.load(Acquire));
        let n = u64::from(len / 512);
        let end = pa.checked_add(u64::from(len));
        if len == 0 || !len.is_multiple_of(512) || len > MAX_DMA || lo == hi || pa < lo || end.is_none_or(|e| e > hi) {
            return Err(BlockErr::OutOfRange);
        }
        if lba.checked_add(n).is_none_or(|e| e > self.sectors) {
            return Err(BlockErr::OutOfRange);
        }
        let me = self as *const VirtioBlk as *mut VirtioBlk;
        unsafe {
            match (*me).submit_buf(VIRTIO_BLK_T_IN, lba, true, pa, len) {
                Some(VIRTIO_BLK_S_OK) => Ok(()),
                _ => Err(BlockErr::Io),
            }
        }
    }

    /// ADR 0061: the first model disk (LBA 0 starts with [`MODEL_MAGIC`]), read-only by use.
    pub fn open_model() -> Option<VirtioBlk> {
        open_kind(true)
    }

    fn bring_up(base: usize) -> Option<VirtioBlk> {
        unsafe {
            // Reset -> ACKNOWLEDGE -> DRIVER.
            w(base, STATUS, 0);
            w(base, STATUS, S_ACK);
            w(base, STATUS, S_ACK | S_DRIVER);

            // Negotiate ONLY VERSION_1 (feat bit 32) — required for v2 mmio; we
            // need no blk-specific features for single-sector PIO-style transfers.
            w(base, DEV_FEAT_SEL, 1);
            let dh = r(base, DEV_FEAT);
            // `storvol`: also take VIRTIO_BLK_F_FLUSH if the device offers it. Without the feature the low word
            // stays 0, as before.
            #[cfg(feature = "storvol")]
            let low = {
                w(base, DEV_FEAT_SEL, 0);
                r(base, DEV_FEAT) & VIRTIO_BLK_F_FLUSH
            };
            #[cfg(not(feature = "storvol"))]
            let low = 0u32;
            w(base, DRV_FEAT_SEL, 0);
            w(base, DRV_FEAT, low);
            w(base, DRV_FEAT_SEL, 1);
            w(base, DRV_FEAT, dh & 1); // bit 32 = VERSION_1
            w(base, STATUS, S_ACK | S_DRIVER | S_FEAT_OK);
            if r(base, STATUS) & S_FEAT_OK == 0 {
                return None; // device rejected our feature set
            }

            // Capacity (config offset 0) is a u64 in 512-byte sectors.
            let cap_lo = crate::mmio::r32(base + CONFIG) as u64;
            let cap_hi = crate::mmio::r32(base + CONFIG + 4) as u64;
            let sectors = (cap_hi << 32) | cap_lo;

            // Split-virtqueue structures + the (reused) request buffers.
            let desc = mmu::reserve_region(4096);
            let avail = mmu::reserve_region(4096);
            let used = mmu::reserve_region(4096);
            let hdr = mmu::reserve_region(512);
            let data = mmu::reserve_region(512);
            let status = mmu::reserve_region(512);
            if desc == 0 || avail == 0 || used == 0 || hdr == 0 || data == 0 || status == 0 {
                return None; // OOM
            }

            w(base, QUEUE_SEL, 0);
            w(base, QUEUE_NUM, QSZ as u32);
            w(base, Q_DESC_LO, desc as u32);
            w(base, Q_DESC_HI, (desc >> 32) as u32);
            w(base, Q_DRV_LO, avail as u32);
            w(base, Q_DRV_HI, (avail >> 32) as u32);
            w(base, Q_DEV_LO, used as u32);
            w(base, Q_DEV_HI, (used >> 32) as u32);
            w(base, QUEUE_READY, 1);
            w(base, STATUS, S_ACK | S_DRIVER | S_FEAT_OK | S_DRIVER_OK);

            Some(VirtioBlk {
                base,
                sectors,
                desc,
                avail,
                used,
                hdr,
                data,
                status,
                avail_idx: core::cell::Cell::new(0),
                used_seen: core::cell::Cell::new(0),
                #[cfg(feature = "storvol")]
                flush: low != 0,
            })
        }
    }

    /// No request is outstanding: the last one completed, or it timed out and its late completion has since arrived
    /// (taken here, never as the answer to another request). While one is outstanding the device may still read or
    /// write the shared header, data and status buffers, so nothing may touch them.
    fn idle(&self) -> bool {
        if self.used_seen.get() == self.avail_idx.get() {
            return true;
        }
        barrier();
        let uidx = unsafe { read_volatile((self.used + 2) as *const u16) };
        if completed(uidx, self.avail_idx.get()) {
            self.used_seen.set(uidx);
        }
        self.used_seen.get() == self.avail_idx.get()
    }

    /// Submit one 3-descriptor blk request (header RO, data, status WO) and poll
    /// the used ring for completion. Returns the device status byte.
    unsafe fn submit(&mut self, req_type: u32, lba: u64, data_dev_writable: bool) -> Option<u8> {
        let data = self.data;
        self.submit_buf(req_type, lba, data_dev_writable, data as u64, 512)
    }

    /// `submit` with the data descriptor pointing at `addr` (physical), `len` bytes.
    unsafe fn submit_buf(&mut self, req_type: u32, lba: u64, data_dev_writable: bool, addr: u64, len: u32) -> Option<u8> {
        if !self.idle() {
            return None; // an earlier request timed out and is still with the device
        }
        // Header: type u32, reserved u32, sector u64 (all little-endian).
        write_volatile(self.hdr as *mut u32, req_type);
        write_volatile((self.hdr + 4) as *mut u32, 0);
        write_volatile((self.hdr + 8) as *mut u64, lba);
        write_volatile(self.status as *mut u8, 0xff); // poison; device writes OK/ERR

        // desc0 = header (device-readable), chained to desc1.
        write_volatile(self.desc as *mut u64, self.hdr as u64);
        write_volatile((self.desc + 8) as *mut u32, 16);
        write_volatile((self.desc + 12) as *mut u16, VIRTQ_DESC_F_NEXT);
        // A request without data (a flush, `len` 0) chains the header straight to the status byte.
        write_volatile((self.desc + 14) as *mut u16, if len == 0 { 2 } else { 1 });
        // desc1 = 512-byte data; device-writable for a READ, readable for a WRITE.
        let d1_flags = VIRTQ_DESC_F_NEXT
            | if data_dev_writable {
                VIRTQ_DESC_F_WRITE
            } else {
                0
            };
        write_volatile((self.desc + 16) as *mut u64, addr);
        write_volatile((self.desc + 24) as *mut u32, len);
        write_volatile((self.desc + 28) as *mut u16, d1_flags);
        write_volatile((self.desc + 30) as *mut u16, 2);
        // desc2 = status byte (device-writable), end of chain.
        write_volatile((self.desc + 32) as *mut u64, self.status as u64);
        write_volatile((self.desc + 40) as *mut u32, 1);
        write_volatile((self.desc + 44) as *mut u16, VIRTQ_DESC_F_WRITE);
        write_volatile((self.desc + 46) as *mut u16, 0);

        // Publish the head descriptor (index 0) into the avail ring, bump idx.
        let slot = (self.avail_idx.get() as usize) % QSZ;
        write_volatile((self.avail + 4 + slot * 2) as *mut u16, 0u16);
        self.avail_idx.set(self.avail_idx.get().wrapping_add(1));
        write_volatile((self.avail + 2) as *mut u16, self.avail_idx.get());
        barrier();
        w(self.base, QUEUE_NOTIFY, 0);

        // Poll the used ring for the completion of THIS request.
        let mut spins: u64 = 0;
        loop {
            barrier();
            let uidx = read_volatile((self.used + 2) as *const u16);
            if completed(uidx, self.avail_idx.get()) {
                self.used_seen.set(uidx);
                // The device-written `id` is untrusted — bound it before use.
                let ue = self.used + 4 + ((uidx.wrapping_sub(1) as usize) % QSZ) * 8;
                let id = read_volatile(ue as *const u32) as usize;
                if id >= QSZ {
                    return None;
                }
                return Some(read_volatile(self.status as *const u8));
            }
            spins += 1;
            if spins > 30_000_000 {
                return None; // timeout
            }
        }
    }
}

/// Storage step 3 (bench feature `storvol`, QEMU): what the storage volume needs beyond the read path.
#[cfg(feature = "storvol")]
impl VirtioBlk {
    /// The device takes the flush command. A device that does not is not a storage volume (ADR 0082): a commit
    /// could never be confirmed.
    pub fn can_flush(&self) -> bool {
        self.flush
    }

    /// Returns only when the device has confirmed that everything written before is durable.
    pub fn flush(&mut self) -> Result<(), BlockErr> {
        if !self.flush {
            return Err(BlockErr::WriteRefused);
        }
        match unsafe { self.submit_buf(VIRTIO_BLK_T_FLUSH, 0, false, 0, 0) } {
            Some(VIRTIO_BLK_S_OK) => Ok(()),
            _ => Err(BlockErr::Io),
        }
    }

    /// Write one sector. LBA 0 (the label) is refused here too, whatever the caller's own range check says.
    pub fn write_sector(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        if lba == 0 {
            return Err(BlockErr::WriteRefused);
        }
        if lba >= self.sectors {
            return Err(BlockErr::OutOfRange);
        }
        if !self.idle() {
            return Err(BlockErr::Io); // the device may still read the data buffer of a request that timed out
        }
        unsafe {
            for (i, b) in buf.iter().enumerate() {
                write_volatile((self.data + i) as *mut u8, *b);
            }
            match self.submit(VIRTIO_BLK_T_OUT, lba, false) {
                Some(VIRTIO_BLK_S_OK) => Ok(()),
                _ => Err(BlockErr::Io),
            }
        }
    }
}

impl BlockDev for VirtioBlk {
    /// A device that was not asked for flushes writes through (virtio 1.2, 5.2.6.2).
    #[cfg(feature = "storvol")]
    fn flush(&mut self) -> Result<(), BlockErr> {
        if self.flush { VirtioBlk::flush(self) } else { Ok(()) }
    }
    /// QEMU parity for the OTA flow: the same on-disk derivation as the eMMC driver. (virtio-blk
    /// itself only refuses LBA 0 — the brick-safety enforcement is the eMMC driver's Gate 1.)
    fn admit_inactive_slot(&mut self) -> Option<(u64, u64, u32)> {
        let r = hal::abslot::inactive_slot_run(|l, b| self.read_block(l, b).is_ok())?;
        Some((r.lo, r.hi, r.size))
    }
    fn block_count(&self) -> u64 {
        self.sectors
    }

    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        if lba >= self.sectors {
            return Err(BlockErr::OutOfRange);
        }
        // `submit` mutates ring bookkeeping; the trait read is &self, so take a
        // short-lived mutable view of the fixed fields (single-threaded boot path).
        let me = self as *const VirtioBlk as *mut VirtioBlk;
        unsafe {
            match (*me).submit(VIRTIO_BLK_T_IN, lba, true) {
                Some(VIRTIO_BLK_S_OK) => {
                    for (i, b) in buf.iter_mut().enumerate() {
                        *b = read_volatile(((*me).data + i) as *const u8);
                    }
                    Ok(())
                }
                _ => Err(BlockErr::Io),
            }
        }
    }

    /// Write behind `p15-write` only. Gate 2 (independent of the store-layer
    /// allowlist): LBA 0 is refused unconditionally so the MBR / partition table
    /// can never be overwritten by a store-layer bug. The eMMC arm-window is the
    /// metal analogue of this refusal.
    #[cfg(feature = "p15-write")]
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        if lba == 0 {
            return Err(BlockErr::WriteRefused); // gate 2: never the MBR
        }
        if lba >= self.sectors {
            return Err(BlockErr::OutOfRange);
        }
        if !self.idle() {
            return Err(BlockErr::Io); // the device may still read the data buffer of a request that timed out
        }
        unsafe {
            for (i, b) in buf.iter().enumerate() {
                write_volatile((self.data + i) as *mut u8, *b);
            }
            match self.submit(VIRTIO_BLK_T_OUT, lba, false) {
                Some(VIRTIO_BLK_S_OK) => Ok(()),
                _ => Err(BlockErr::Io),
            }
        }
    }
}

/// KR-3 H2 (kernel bench feature `kr3`, its QEMU path): the first DATA disk (never a model disk) whose LBA 0
/// satisfies `pick` — the Conductor's sealed counter opens the disk that carries the DataVolume partition, not just
/// whichever data disk is first (the two-boot gate attaches a scratch disk for the other disk self-tests too).
/// Slots follow `open_kind`'s rule: a slot known to hold a model disk is never brought up again.
#[cfg(any(feature = "p15-write", feature = "storvol"))]
pub fn open_data_where(pick: impl Fn(&[u8; 512]) -> bool) -> Option<VirtioBlk> {
    use core::sync::atomic::Ordering::Relaxed;
    for (i, base) in blk_slots() {
        let bit = 1u32 << i;
        if SCANNED.load(Relaxed) & bit != 0 && MODEL_SLOTS.load(Relaxed) & bit != 0 {
            continue;
        }
        let Some(dev) = VirtioBlk::bring_up(base) else { continue };
        let mut s = [0u8; 512];
        let read = dev.read_block(0, &mut s).is_ok();
        if SCANNED.load(Relaxed) & bit == 0 {
            if read && &s[..8] == MODEL_MAGIC {
                MODEL_SLOTS.fetch_or(bit, Relaxed);
            }
            SCANNED.fetch_or(bit, Relaxed);
        }
        if read && &s[..8] != MODEL_MAGIC && pick(&s) {
            return Some(dev);
        }
    }
    None
}
