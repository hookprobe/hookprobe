// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! NVMe over PCIe (feature `nvme`) — ADR 0061 P2: the model disk as an NVMe namespace, read by DMA straight into the
//! model region, bounded like `virtio_blk::read_into_pa`.
//!
//! Minimal and polled by design: one controller, namespace 1, one admin queue pair and one I/O queue pair, one
//! command in flight, no interrupts (the kernel is single-core; the read is a boot-time stream). Written from the
//! NVM Express Base Specification 2.0 (register map §3.1, admin Identify / Create I/O CQ / Create I/O SQ, the NVM
//! Read command, PRP lists). Everything the device returns (CAP, Identify data, completion entries) is checked
//! before use: a bad value refuses, never indexes out of bounds.
//!
//! PCI: the function is found by class code 01:08:02. When no firmware assigned BAR0 (QEMU `virt` direct kernel
//! boot), the driver sizes it and places it in QEMU virt's 32-bit PCIe MMIO window; on metal the root-complex driver
//! (P4) does that.
//!
//! Cache maintenance (P4 preparation): the A76's DMA from PCIe is not coherent with its data cache, so the driver
//! cleans each submission entry and PRP list to the point of coherency before the doorbell, invalidates a completion
//! entry before each read of it, cleans+invalidates a DMA target before the transfer (no dirty line may later be
//! evicted over the device's data) and invalidates it after. The model region is reached through the VA alias the
//! caller gives with the window (`allow_dma_window_mapped`); without one, the target is not maintained (QEMU's DMA
//! is coherent). The same instructions run under QEMU, so the gates exercise them.

use crate::mmu::Mmu;
use crate::pci::{Bdf, Ecam};
use core::cell::Cell;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU64, Ordering};

/// The largest single read: 64 pages through one PRP list page.
pub const MAX_DMA: u32 = 256 * 1024;
const PAGE: u64 = 4096;
const CLASS_NVME: u32 = 0x01_08_02;
/// QEMU virt's 32-bit PCIe MMIO window, used only for a BAR0 nobody assigned.
const BAR_WINDOW: (u64, u64) = (0x1000_0000, 0x3EFF_0000);
const AQ_DEPTH: u16 = 16;
const IOQ_DEPTH: u16 = 16;
const NSID: u32 = 1;

// Controller registers (§3.1).
const CC: usize = 0x14;
const CSTS: usize = 0x1C;
const AQA: usize = 0x24;
const ASQ: usize = 0x28;
const ACQ: usize = 0x30;
const DOORBELLS: usize = 0x1000;

/// Why a request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvmeErr {
    /// Target outside the window core 0 allowed, misaligned, too long or not whole sectors.
    Refused,
    /// The controller did not answer in time.
    Timeout,
    /// A completion with a non-zero status (status field).
    Status(u16),
    /// A completion for another command id.
    WrongCid,
}

#[repr(C, align(4096))]
struct Page([u8; 4096]);
static mut ADMIN_SQ: Page = Page([0; 4096]);
static mut ADMIN_CQ: Page = Page([0; 4096]);
static mut IO_SQ: Page = Page([0; 4096]);
static mut IO_CQ: Page = Page([0; 4096]);
static mut PRP_LIST: Page = Page([0; 4096]);
/// Identify data and single-sector reads land here (the driver's own page, not the model window).
static mut BOUNCE: Page = Page([0; 4096]);

static DMA_LO: AtomicU64 = AtomicU64::new(0);
static DMA_HI: AtomicU64 = AtomicU64::new(0);
/// The VA at which core 0 maps `DMA_LO` (0 = not mapped: no maintenance of the target).
static DMA_VA: AtomicU64 = AtomicU64::new(0);

/// Allow `read_into_pa` to write `[lo, hi)` (physical). Core 0, for the model region only; `(0, 0)` closes it.
pub fn allow_dma_window(lo: u64, hi: u64) {
    allow_dma_window_mapped(lo, hi, 0);
}

/// As [`allow_dma_window`], with the VA where core 0 maps `lo` (contiguously up to `hi`), so the driver keeps the
/// data cache coherent with the device's writes there.
pub fn allow_dma_window_mapped(lo: u64, hi: u64, va: u64) {
    DMA_LO.store(lo, Ordering::Release);
    DMA_HI.store(hi, Ordering::Release);
    DMA_VA.store(va, Ordering::Release);
}

const LINE: u64 = 64; // A76 (and the minimum CTR_EL0.DminLine QEMU reports for cortex-a72)

/// Clean+invalidate `[va, va+len)` to the point of coherency.
fn civac(va: u64, len: u64) {
    let mut a = va & !(LINE - 1);
    while a < va + len {
        unsafe { core::arch::asm!("dc civac, {}", in(reg) a, options(nostack)) };
        a += LINE;
    }
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
}

/// Invalidate `[va, va+len)` (whole lines only: callers pass sector- or entry-aligned ranges).
fn ivac(va: u64, len: u64) {
    let mut a = va & !(LINE - 1);
    while a < va + len {
        unsafe { core::arch::asm!("dc ivac, {}", in(reg) a, options(nostack)) };
        a += LINE;
    }
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
}

/// The VA of a DMA target for cache maintenance: the driver's own pages are identity-mapped; the model window
/// through its alias; `None` when it is not mapped.
fn target_va(at: u64, len: u64) -> Option<u64> {
    let (lo, hi, va) = (DMA_LO.load(Ordering::Acquire), DMA_HI.load(Ordering::Acquire), DMA_VA.load(Ordering::Acquire));
    let own = pa(core::ptr::addr_of!(BOUNCE));
    if at == own && len <= PAGE {
        return Some(at);
    }
    (va != 0 && at >= lo && at + len <= hi).then(|| va + (at - lo))
}

fn pa<T>(p: *const T) -> u64 {
    p as u64 // the kernel's RAM is identity-mapped
}

struct Queue {
    sq: u64,
    cq: u64,
    depth: u16,
    qid: usize,
    tail: Cell<u16>,
    head: Cell<u16>,
    phase: Cell<bool>,
}

pub struct Nvme {
    regs: usize,
    dstrd: usize,
    timeout: u64,
    admin: Queue,
    io: Queue,
    cid: Cell<u16>,
    /// Namespace 1 size in 512-byte sectors.
    sectors: u64,
    /// The largest transfer per command (min of `MAX_DMA` and the controller's MDTS).
    max_xfer: u32,
    pub bdf: Bdf,
}

fn now() -> u64 {
    let c: u64;
    unsafe { core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) c, options(nomem, nostack)) };
    c
}

impl Nvme {
    fn r32(&self, off: usize) -> u32 {
        unsafe { read_volatile((self.regs + off) as *const u32) }
    }
    fn w32(&self, off: usize, v: u32) {
        unsafe { write_volatile((self.regs + off) as *mut u32, v) }
    }
    fn w64(&self, off: usize, v: u64) {
        self.w32(off, v as u32);
        self.w32(off + 4, (v >> 32) as u32);
    }
    fn wait_ready(&self, ready: bool) -> bool {
        let t0 = now();
        while (self.r32(CSTS) & 1 == 1) != ready {
            if self.r32(CSTS) & 2 != 0 || now().wrapping_sub(t0) > self.timeout {
                return false; // CFS (fatal) or timeout
            }
            core::hint::spin_loop();
        }
        true
    }

    /// Find the NVMe controller, bring it up and identify namespace 1 (512-byte sectors only). `None` if there is no
    /// controller or anything it reports is unusable.
    pub fn open_model() -> Option<Nvme> {
        let ecam = Ecam::open()?;
        let bdf = ecam.find_class(CLASS_NVME)?;
        let bar = match ecam.bar(bdf, 0) {
            Some(b) => b,
            None => assign_bar0(&ecam, bdf)?,
        };
        ecam.set_command(bdf, ecam.command(bdf) | 0b110); // memory decode + bus master
        let regs = Mmu.map_mmio(bar as usize)?;
        let freq: u64 = {
            let f: u64;
            unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
            f
        };
        let cap = unsafe { read_volatile(regs as *const u64) }; // CAP (offset 0)
        let mqes = (cap & 0xffff) as u16; // max queue entries - 1
        let dstrd = 4usize << ((cap >> 32) & 0xf);
        let to = ((cap >> 24) & 0xff).max(1); // CAP.TO in 500 ms units
        let mpsmin = (cap >> 48) & 0xf;
        let css_nvm = (cap >> 37) & 1;
        if mqes < IOQ_DEPTH - 1 || mpsmin != 0 || css_nvm != 1 {
            return None; // needs 4 KiB pages, the NVM command set and queues of IOQ_DEPTH
        }
        let q = |sq: u64, cq: u64, depth: u16, qid: usize| Queue {
            sq,
            cq,
            depth,
            qid,
            tail: Cell::new(0),
            head: Cell::new(0),
            phase: Cell::new(true),
        };
        let mut n = Nvme {
            regs,
            dstrd,
            timeout: freq.saturating_mul(to) / 2,
            admin: q(pa(core::ptr::addr_of!(ADMIN_SQ)), pa(core::ptr::addr_of!(ADMIN_CQ)), AQ_DEPTH, 0),
            io: q(pa(core::ptr::addr_of!(IO_SQ)), pa(core::ptr::addr_of!(IO_CQ)), IOQ_DEPTH, 1),
            cid: Cell::new(0),
            sectors: 0,
            max_xfer: MAX_DMA,
            bdf,
        };
        // Queues start zeroed (phase 0 entries) so a stale entry never looks new.
        for p in [core::ptr::addr_of_mut!(ADMIN_CQ), core::ptr::addr_of_mut!(IO_CQ)] {
            unsafe { core::ptr::write_bytes(p as *mut u8, 0, 4096) };
            civac(p as u64, PAGE);
        }
        // Reset, program the admin queues, enable.
        n.w32(CC, 0);
        if !n.wait_ready(false) {
            return None;
        }
        n.w32(AQA, (u32::from(AQ_DEPTH - 1) << 16) | u32::from(AQ_DEPTH - 1));
        n.w64(ASQ, n.admin.sq);
        n.w64(ACQ, n.admin.cq);
        n.w32(CC, (4 << 20) | (6 << 16) | 1); // IOCQES 16 B, IOSQES 64 B, MPS 4 KiB, NVM, EN
        if !n.wait_ready(true) {
            return None;
        }
        let bounce = pa(core::ptr::addr_of!(BOUNCE));
        civac(bounce, PAGE);
        // Identify controller (CNS 1): MDTS at byte 77 (in units of 2^(12 + MPSMIN), 0 = no limit).
        n.admin_cmd([0x06, 0, 0, 0, 0, 0, bounce as u32, (bounce >> 32) as u32, 0, 0, 1, 0, 0, 0, 0, 0]).ok()?;
        ivac(bounce, PAGE);
        let mdts = unsafe { &*core::ptr::addr_of!(BOUNCE) }.0[77];
        if mdts != 0 && mdts < 20 {
            n.max_xfer = MAX_DMA.min(4096u32 << mdts);
        }
        // Identify namespace 1 (CNS 0): NSZE (bytes 0..8), FLBAS (26), LBAF[i] (128 + 4i, LBADS in byte 2).
        civac(bounce, PAGE);
        n.admin_cmd([0x06, NSID, 0, 0, 0, 0, bounce as u32, (bounce >> 32) as u32, 0, 0, 0, 0, 0, 0, 0, 0]).ok()?;
        ivac(bounce, PAGE);
        let id = &unsafe { &*core::ptr::addr_of!(BOUNCE) }.0;
        let nsze = u64::from_le_bytes(id[0..8].try_into().ok()?);
        let lbaf = (id[26] & 0xf) as usize;
        let lbads = id[128 + 4 * lbaf + 2];
        if nsze == 0 || lbads != 9 {
            return None; // 512-byte sectors only (the container format's unit)
        }
        n.sectors = nsze;
        // Create the I/O completion queue (opcode 0x05) then the submission queue (0x01), both physically contiguous.
        let qsz = u32::from(IOQ_DEPTH - 1) << 16;
        let cq = n.io.cq;
        n.admin_cmd([0x05, 0, 0, 0, 0, 0, cq as u32, (cq >> 32) as u32, 0, 0, qsz | 1, 1, 0, 0, 0, 0]).ok()?;
        let sq = n.io.sq;
        n.admin_cmd([0x01, 0, 0, 0, 0, 0, sq as u32, (sq >> 32) as u32, 0, 0, qsz | 1, (1 << 16) | 1, 0, 0, 0, 0])
            .ok()?;
        Some(n)
    }

    /// Namespace 1 size in 512-byte sectors.
    pub fn sectors(&self) -> u64 {
        self.sectors
    }

    /// The largest single `read_into_pa` (bytes).
    pub fn max_xfer(&self) -> u32 {
        self.max_xfer
    }

    fn admin_cmd(&self, c: [u32; 16]) -> Result<u32, NvmeErr> {
        self.submit(&self.admin, c)
    }

    /// Post one command and poll for its completion. Returns completion dword 0.
    fn submit(&self, q: &Queue, mut c: [u32; 16]) -> Result<u32, NvmeErr> {
        let cid = self.cid.get().wrapping_add(1);
        self.cid.set(cid);
        c[0] = (c[0] & 0xffff) | (u32::from(cid) << 16);
        let tail = q.tail.get();
        let slot = (q.sq + u64::from(tail) * 64) as *mut u32;
        for (i, w) in c.iter().enumerate() {
            unsafe { write_volatile(slot.add(i), *w) };
        }
        civac(slot as u64, 64); // the device reads the entry from memory
        let tail = (tail + 1) % q.depth;
        q.tail.set(tail);
        unsafe { core::arch::asm!("dsb sy", options(nostack)) };
        self.w32(DOORBELLS + (2 * q.qid) * self.dstrd, u32::from(tail));
        let head = q.head.get();
        let entry = (q.cq + u64::from(head) * 16) as *const u32;
        let t0 = now();
        let dw3 = loop {
            ivac(entry as u64, 16); // the device wrote it to memory
            let dw3 = unsafe { read_volatile(entry.add(3)) };
            if (dw3 >> 16) & 1 == u32::from(q.phase.get()) {
                break dw3;
            }
            if now().wrapping_sub(t0) > self.timeout {
                return Err(NvmeErr::Timeout);
            }
            core::hint::spin_loop();
        };
        unsafe { core::arch::asm!("dmb ld", options(nostack)) };
        let dw0 = unsafe { read_volatile(entry) };
        let head = (head + 1) % q.depth;
        if head == 0 {
            q.phase.set(!q.phase.get());
        }
        q.head.set(head);
        self.w32(DOORBELLS + (2 * q.qid + 1) * self.dstrd, u32::from(head));
        let status = ((dw3 >> 17) & 0x7fff) as u16;
        if status != 0 {
            return Err(NvmeErr::Status(status));
        }
        if dw3 as u16 != cid {
            return Err(NvmeErr::WrongCid);
        }
        Ok(dw0)
    }

    /// NVM Read of `len` bytes at sector `lba` into physical `dst` with the PRP entries the transfer needs: PRP1 = `dst`
    /// (any dword-aligned offset into its page), then one entry per following page boundary (PRP2 itself, or a list).
    fn read(&self, lba: u64, dst: u64, len: u32) -> Result<(), NvmeErr> {
        let first = PAGE - dst % PAGE; // bytes PRP1 covers
        let rest = u64::from(len).saturating_sub(first);
        let more = rest.div_ceil(PAGE); // page entries after PRP1
        let base = dst - dst % PAGE;
        let prp2 = match more {
            0 => 0,
            1 => base + PAGE,
            _ => {
                let list = unsafe { &mut *core::ptr::addr_of_mut!(PRP_LIST) };
                for k in 0..more as usize {
                    let e = (base + (k as u64 + 1) * PAGE).to_le_bytes();
                    list.0[k * 8..(k + 1) * 8].copy_from_slice(&e);
                }
                civac(pa(core::ptr::addr_of!(PRP_LIST)), more * 8);
                pa(core::ptr::addr_of!(PRP_LIST))
            }
        };
        let tva = target_va(dst, u64::from(len));
        if let Some(v) = tva {
            civac(v, u64::from(len)); // no dirty line of ours may be evicted over the device's data
        }
        let nlb = len / 512 - 1;
        let done = self.submit(
            &self.io,
            [0x02, NSID, 0, 0, 0, 0, dst as u32, (dst >> 32) as u32, prp2 as u32, (prp2 >> 32) as u32, lba as u32, (lba >> 32) as u32, nlb, 0, 0, 0],
        )
        .map(|_| ());
        if let Some(v) = tva {
            ivac(v, u64::from(len)); // drop anything fetched speculatively during the transfer
        }
        done
    }

    /// DMA `len` bytes (whole sectors, at most `max_xfer`) from sector `lba` straight to physical `pa` (sector-aligned),
    /// which must lie inside the window core 0 allowed (`allow_dma_window`). Refused otherwise: the driver never writes
    /// anywhere else.
    pub fn read_into_pa(&self, lba: u64, pa: u64, len: u32) -> Result<(), NvmeErr> {
        let (lo, hi) = (DMA_LO.load(Ordering::Acquire), DMA_HI.load(Ordering::Acquire));
        let n = u64::from(len / 512);
        let ok = len > 0
            && len % 512 == 0
            && len <= self.max_xfer
            && pa % 512 == 0
            && lba.checked_add(n).is_some_and(|e| e <= self.sectors)
            && pa >= lo
            && pa.checked_add(u64::from(len)).is_some_and(|e| e <= hi);
        if !ok {
            return Err(NvmeErr::Refused);
        }
        self.read(lba, pa, len)
    }

    /// Read one sector into `buf` through the driver's own bounce page (outside the model window).
    pub fn read_sector(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), NvmeErr> {
        if lba >= self.sectors {
            return Err(NvmeErr::Refused);
        }
        self.read(lba, pa(core::ptr::addr_of!(BOUNCE)), 512)?;
        let page = unsafe { &*core::ptr::addr_of!(BOUNCE) };
        buf.copy_from_slice(&page.0[..512]);
        Ok(())
    }
}

/// What the controller's SMART / health log says (NVM Express Base 2.0, log page 02h), as far as storage uses it.
#[cfg(feature = "storvol")]
#[derive(Clone, Copy, Debug, Default)]
pub struct Health {
    /// Critical warning bits (0 = none).
    pub warning: u8,
    /// Composite temperature in kelvin.
    pub kelvin: u16,
    /// Percentage of the rated endurance used (may exceed 100).
    pub used_pct: u8,
    pub unsafe_shutdowns: u64,
    pub media_errors: u64,
}

/// Storage step 4 (bench feature `storvol`, QEMU): what a storage volume needs beyond the model read path: block
/// writes, the flush, the medium's own verdict on a failed read, the health log and a clean shutdown. One command
/// in flight, polled, through the driver's own bounce page: a gate, not a product path.
#[cfg(feature = "storvol")]
impl Nvme {
    /// The controller, brought up as for the model disk (the bring-up does not depend on what the namespace holds).
    pub fn open() -> Option<Nvme> {
        Self::open_model()
    }

    /// True if a failed command's status is the medium's own (status code type 2h, media and data integrity
    /// errors: unrecovered read error, write fault, ...). Anything else may pass.
    pub fn is_media_error(e: NvmeErr) -> bool {
        matches!(e, NvmeErr::Status(s) if (s >> 8) & 7 == 2)
    }

    /// Identify Controller byte 525 bit 0: a volatile write cache is present (a flush is then what makes a write
    /// durable). `None` if the controller does not answer.
    pub fn volatile_cache(&self) -> Option<bool> {
        let bounce = pa(core::ptr::addr_of!(BOUNCE));
        civac(bounce, PAGE);
        self.admin_cmd([0x06, 0, 0, 0, 0, 0, bounce as u32, (bounce >> 32) as u32, 0, 0, 1, 0, 0, 0, 0, 0]).ok()?;
        ivac(bounce, PAGE);
        Some(unsafe { &*core::ptr::addr_of!(BOUNCE) }.0[525] & 1 == 1)
    }

    /// Read the eight sectors from `lba` (one 4096-byte block).
    pub fn read_4k(&self, lba: u64, out: &mut [u8; 4096]) -> Result<(), NvmeErr> {
        if lba.checked_add(8).is_none_or(|e| e > self.sectors) {
            return Err(NvmeErr::Refused);
        }
        self.read(lba, pa(core::ptr::addr_of!(BOUNCE)), 4096)?;
        out.copy_from_slice(&unsafe { &*core::ptr::addr_of!(BOUNCE) }.0);
        Ok(())
    }

    /// Write the eight sectors from `lba`. The first 4096 bytes of the namespace (the label) are refused here too,
    /// whatever the caller's own range check says.
    pub fn write_4k(&self, lba: u64, data: &[u8; 4096]) -> Result<(), NvmeErr> {
        if lba < 8 || lba.checked_add(8).is_none_or(|e| e > self.sectors) {
            return Err(NvmeErr::Refused);
        }
        let bounce = pa(core::ptr::addr_of!(BOUNCE));
        unsafe { &mut *core::ptr::addr_of_mut!(BOUNCE) }.0.copy_from_slice(data);
        civac(bounce, PAGE); // the device reads the data from memory
        self.submit(&self.io, [0x01, NSID, 0, 0, 0, 0, bounce as u32, (bounce >> 32) as u32, 0, 0, lba as u32, (lba >> 32) as u32, 7, 0, 0, 0]).map(|_| ())
    }

    /// NVM Flush: returns when the controller has confirmed that everything written before is on the medium.
    pub fn flush(&self) -> Result<(), NvmeErr> {
        self.submit(&self.io, [0x00, NSID, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).map(|_| ())
    }

    /// The SMART / health log (Get Log Page, log 02h, the controller's own: NSID FFFFFFFFh).
    pub fn health(&self) -> Option<Health> {
        let bounce = pa(core::ptr::addr_of!(BOUNCE));
        civac(bounce, PAGE);
        let numd = 512 / 4 - 1;
        self.admin_cmd([0x02, 0xffff_ffff, 0, 0, 0, 0, bounce as u32, (bounce >> 32) as u32, 0, 0, (numd << 16) | 0x02, 0, 0, 0, 0, 0]).ok()?;
        ivac(bounce, PAGE);
        let l = &unsafe { &*core::ptr::addr_of!(BOUNCE) }.0;
        let u64_at = |o: usize| l.get(o..o + 8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes);
        Some(Health { warning: l[0], kelvin: u16::from_le_bytes([l[1], l[2]]), used_pct: l[5], unsafe_shutdowns: u64_at(144)?, media_errors: u64_at(160)? })
    }

    /// A normal shutdown (CC.SHN = 01b), waited for (CSTS.SHST = 10b): the controller has put its own state away.
    /// No command may follow.
    pub fn shutdown(&self) -> bool {
        self.w32(CC, (self.r32(CC) & !(3 << 14)) | (1 << 14));
        let t0 = now();
        while (self.r32(CSTS) >> 2) & 3 != 2 {
            if now().wrapping_sub(t0) > self.timeout {
                return false;
            }
            core::hint::spin_loop();
        }
        true
    }
}

/// Size BAR0 (64-bit memory) and place it at the start of QEMU virt's 32-bit window. Only for a BAR nobody assigned.
fn assign_bar0(ecam: &Ecam, b: Bdf) -> Option<u64> {
    let lo = ecam.r32(b, 0x10);
    if lo & 1 != 0 || (lo >> 1) & 3 != 2 {
        return None; // NVMe BAR0 is a 64-bit memory BAR
    }
    ecam.set_command(b, ecam.command(b) & !0b110); // decode off while sizing
    ecam.w32(b, 0x10, 0xffff_ffff);
    ecam.w32(b, 0x14, 0xffff_ffff);
    let mask = (u64::from(ecam.r32(b, 0x14)) << 32) | u64::from(ecam.r32(b, 0x10) & !0xf);
    let size = (!mask).wrapping_add(1);
    if size == 0 || !size.is_power_of_two() || BAR_WINDOW.0.checked_add(size).is_none_or(|e| e > BAR_WINDOW.1) {
        return None;
    }
    let base = BAR_WINDOW.0; // aligned to any power-of-two size up to the window
    ecam.w32(b, 0x10, base as u32);
    ecam.w32(b, 0x14, (base >> 32) as u32);
    ecam.bar(b, 0).filter(|&p| p == base)
}
