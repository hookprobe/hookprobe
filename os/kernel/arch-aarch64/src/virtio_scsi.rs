// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! virtio-scsi over PCI (feature `vscsi`): the disk of a cloud machine (Oracle A1). Source: virtio 1.x specification, SCSI
//! host device. What is said to the disk and how its answers are judged is `hal::scsi`, tested on the build host; here is
//! only the queue.
//!
//! One request queue, one request at a time, polled, no interrupts. All memory the device gets is the driver's own, and data
//! is copied, so the device can never be pointed at anything else. **A request that is not answered in time ends the
//! device:** it is reset, so that it writes nothing late, and every later request is refused.

use crate::mmu;
use crate::virtio_transport::Transport;
use core::cell::Cell;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, Ordering};
use hal::scsi::{Bus, Data, Disk, Unit, MAX_DATA, REQ, RESP};
use hal::{BlockDev, BlockErr};

const VIRTIO_ID_SCSI: u32 = 8;
/// Queue 0 is for control and 1 for events; neither is used.
const REQUESTS: u16 = 2;
const QSZ: u16 = 8;

const S_ACK: u8 = 1;
const S_DRIVER: u8 = 2;
const S_DRIVER_OK: u8 = 4;
const S_FEAT_OK: u8 = 8;
const F_NEXT: u16 = 1;
const F_WRITE: u16 = 2;

/// A volume behind a network can take a while; after this it is not coming back.
const TIMEOUT_S: u64 = 20;

fn ticks() -> (u64, u64) {
    let (now, hz): (u64, u64);
    unsafe {
        core::arch::asm!("isb", "mrs {}, cntpct_el0", "mrs {}, cntfrq_el0", out(reg) now, out(reg) hz, options(nostack));
    }
    (now, hz.max(1))
}
fn barrier() {
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
}

/// The request queue.
pub struct Ring {
    t: Transport,
    desc: usize,
    avail: usize,
    used: usize,
    /// The request at 0, the answer at `ANSWER`.
    head: usize,
    data: usize,
    sent: Cell<u16>,
    dead: Cell<bool>,
}
const ANSWER: usize = 512;

/// Reset, and wait until the device says that it is done: from then on it touches no memory.
fn reset(t: &Transport) -> bool {
    t.set_status(0);
    let (from, hz) = ticks();
    while t.status() != 0 {
        if ticks().0.wrapping_sub(from) > hz {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

impl Bus for Ring {
    fn run(&self, request: &[u8; REQ], data: Data<'_>) -> Option<[u8; RESP]> {
        let n = data.len();
        if self.dead.get() || n > MAX_DATA {
            return None;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(request.as_ptr(), self.head as *mut u8, REQ);
            core::ptr::write_bytes((self.head + ANSWER) as *mut u8, 0xff, RESP); // an answer nobody wrote is not a yes
            if let Data::Out(b) = &data {
                core::ptr::copy_nonoverlapping(b.as_ptr(), self.data as *mut u8, n);
            }
            // request, data for the disk, answer, data from the disk
            let (ask, tell) = ((self.head, REQ, 0), (self.head + ANSWER, RESP, F_WRITE));
            let (chain, len) = match data {
                Data::Out(_) if n > 0 => ([ask, (self.data, n, 0), tell], 3),
                Data::In(_) if n > 0 => ([ask, tell, (self.data, n, F_WRITE)], 3),
                _ => ([ask, tell, tell], 2),
            };
            for (i, (at, bytes, flags)) in chain.iter().take(len).enumerate() {
                let d = self.desc + i * 16;
                let next = if i + 1 < len { F_NEXT } else { 0 };
                write_volatile(d as *mut u64, *at as u64);
                write_volatile((d + 8) as *mut u32, *bytes as u32);
                write_volatile((d + 12) as *mut u16, flags | next);
                write_volatile((d + 14) as *mut u16, i as u16 + 1);
            }
            let slot = usize::from(self.sent.get() % QSZ);
            write_volatile((self.avail + 4 + slot * 2) as *mut u16, 0);
            barrier(); // the device may look without being told, so the entry comes before its number
            let sent = self.sent.get().wrapping_add(1);
            self.sent.set(sent);
            write_volatile((self.avail + 2) as *mut u16, sent);
            barrier();
            self.t.notify(REQUESTS);

            let (from, hz) = ticks();
            loop {
                let done = read_volatile((self.used + 2) as *const u16);
                if done == sent {
                    break;
                }
                // any other number than the one before, or no answer in time: the device is not to be trusted any more
                if done != sent.wrapping_sub(1) || ticks().0.wrapping_sub(from) > hz.saturating_mul(TIMEOUT_S) {
                    self.dead.set(true);
                    reset(&self.t);
                    return None;
                }
                core::hint::spin_loop();
            }
            barrier(); // what the device wrote is read after its number
            if read_volatile((self.used + 4 + slot * 8) as *const u32) != 0 {
                self.dead.set(true);
                reset(&self.t);
                return None;
            }
            let mut answer = [0u8; RESP];
            core::ptr::copy_nonoverlapping((self.head + ANSWER) as *const u8, answer.as_mut_ptr(), RESP);
            if let Data::In(b) = data {
                core::ptr::copy_nonoverlapping(self.data as *const u8, b.as_mut_ptr(), n);
            }
            Some(answer)
        }
    }

    fn pause(&self, ms: u32) {
        let (from, hz) = ticks();
        while ticks().0.wrapping_sub(from) < hz.saturating_mul(u64::from(ms)) / 1000 {
            core::hint::spin_loop();
        }
    }
}

/// The controller, once it is up: its ring, the highest target, the most bytes of one command.
struct Controller(core::cell::OnceCell<(Ring, u16, usize)>);
// SAFETY: the ring has `Cell`s. Only core 0 uses the disks of a cloud machine, in the order of its own calls, and one request is
// answered or given up before the next one begins; no interrupt and no other core comes here.
unsafe impl Sync for Controller {}
static CONTROLLER: Controller = Controller(core::cell::OnceCell::new());

/// One of the machine's disks. The controller is brought up once: doing it again would reset the device under the first disk.
pub struct VirtioScsi {
    disk: Disk<&'static Ring>,
    /// From [`VirtioScsi::another`], so not the disk that the machine was started from.
    other: bool,
}
static OPENED: AtomicBool = AtomicBool::new(false);
/// A second disk is held. Each handle has a window of its own and its own word on lost writes, so there is one for each disk.
static OTHER: AtomicBool = AtomicBool::new(false);

impl Drop for VirtioScsi {
    fn drop(&mut self) {
        if self.other {
            OTHER.store(false, Ordering::Release);
        }
    }
}

impl VirtioScsi {
    /// Bring the controller up and take the first disk that `pick` accepts. Once for each start.
    pub fn open(pick: impl FnMut(&Disk<&'static Ring>) -> bool) -> Result<VirtioScsi, &'static str> {
        if OPENED.swap(true, Ordering::AcqRel) {
            return Err("opened before");
        }
        let t = Transport::find_pci(VIRTIO_ID_SCSI).ok_or("no virtio-scsi controller")?;
        if !reset(&t) {
            return Err("the controller does not reset");
        }
        t.set_status(S_ACK);
        t.set_status(S_ACK | S_DRIVER);
        if t.dev_features(1) & 1 == 0 {
            return Err("not a virtio 1 device");
        }
        t.set_drv_features(0, 0);
        t.set_drv_features(1, 1); // VERSION_1 and nothing else
        t.set_status(S_ACK | S_DRIVER | S_FEAT_OK);
        if t.status() & S_FEAT_OK == 0 {
            return Err("the controller wants more than virtio 1");
        }
        let byte = |at: usize| u32::from(t.config_u8(at));
        let sectors = byte(8) | byte(9) << 8 | byte(10) << 16 | byte(11) << 24;
        let targets = byte(30) | byte(31) << 8;
        let step = (sectors as usize).min(MAX_DATA / 512) * 512;

        let [desc, avail, used, head] = [(); 4].map(|_| mmu::reserve_region(4096));
        let data = mmu::reserve_region(MAX_DATA);
        if [desc, avail, used, head, data].contains(&0) {
            return Err("no memory");
        }
        if !t.setup_queue(REQUESTS, QSZ, desc, avail, used) {
            return Err("no request queue");
        }
        t.set_status(S_ACK | S_DRIVER | S_FEAT_OK | S_DRIVER_OK);
        let ring = Ring { t, desc, avail, used, head, data, sent: Cell::new(0), dead: Cell::new(false) };
        let (ring, targets, step) = CONTROLLER.0.get_or_init(|| (ring, targets as u16, step));
        Disk::find(ring, *targets, *step, pick).map(|disk| VirtioScsi { disk, other: false })
    }

    /// Another disk at the same controller, never this one, and one at a time. It may be asked again: a disk can come late.
    /// Not for a loop: a disk that does not answer costs [`TIMEOUT_S`] and ends the controller, for this disk too.
    pub fn another(&self, mut pick: impl FnMut(&Disk<&'static Ring>) -> bool) -> Result<VirtioScsi, &'static str> {
        let (ring, targets, step) = CONTROLLER.0.get().ok_or("no controller")?;
        if OTHER.swap(true, Ordering::AcqRel) {
            return Err("the second disk is in use");
        }
        let found = Disk::find(ring, *targets, *step, |d| d.unit() != self.unit() && pick(d));
        if found.is_err() {
            OTHER.store(false, Ordering::Release);
        }
        found.map(|disk| VirtioScsi { disk, other: true })
    }

    pub fn unit(&self) -> Unit {
        self.disk.unit()
    }
    pub fn write_cache(&self) -> Option<bool> {
        self.disk.write_cache()
    }
    pub fn refused(&self) -> Option<hal::scsi::Refused> {
        self.disk.refused()
    }

    /// Open one partition for writing (`hal::scsi`: never the boot partition). Without `p15-write` or `vscsi-write` nothing can be written.
    #[cfg(any(feature = "p15-write", feature = "vscsi-write"))]
    pub fn open_writes(&mut self, part: &hal::gpt::Part) -> bool {
        self.disk.open_writes(part)
    }
    #[cfg(any(feature = "p15-write", feature = "vscsi-write"))]
    pub fn close_writes(&mut self) {
        self.disk.close_writes()
    }
    #[cfg(any(feature = "p15-write", feature = "vscsi-write"))]
    pub fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockErr> {
        self.disk.write(lba, data)
    }
    /// The table of a data disk on an empty one (`hal::scsi`). Never on the disk that the machine was started from.
    #[cfg(any(feature = "p15-write", feature = "vscsi-write"))]
    pub fn lay_out(&mut self, seed: [u8; 16]) -> Result<(), &'static str> {
        if !self.other {
            return Err("it is the system disk");
        }
        self.disk.lay_out(seed)
    }
    /// Everything written is on the disk for good (`hal::scsi`).
    #[cfg(any(feature = "p15-write", feature = "vscsi-write"))]
    pub fn flush(&mut self) -> Result<(), BlockErr> {
        self.disk.flush()
    }
}

impl BlockDev for VirtioScsi {
    fn block_count(&self) -> u64 {
        self.disk.block_count()
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        self.disk.read_block(lba, buf)
    }
    fn read_blocks(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
        self.disk.read_blocks(lba, out)
    }
    #[cfg(feature = "p15-write")]
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        self.disk.write(lba, buf)
    }
    fn flush(&mut self) -> Result<(), BlockErr> {
        self.disk.flush()
    }
}
