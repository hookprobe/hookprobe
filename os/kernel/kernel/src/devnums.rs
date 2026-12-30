// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! KR-15 (bench feature `devnum`): the lasting number of each device of the home. The table and its rules are `hal::devnum`;
//! this module keeps it on the data partition and tells it which devices are there.
//!
//! - **Two sealed copies** (`datavol::DEV_NUMBERS`), written in turn. A power cut during a save leaves the other one, which is
//!   the last that anybody relied on.
//! - **A copy that does not open** may be a save cut off, or the newest one damaged later. Nobody can tell, so all numbers it
//!   may have allowed are left out. When no copy opens, the table goes on at a number that the clock gives.
//! - **Only devices with a DHCP lease** are known here: one with an address set by hand has no number yet.
//! - An event of a device without a number carries 0, and that is no reason to hold it back.

use crate::mcstate::McState;
use hal::devnum::{DevNum, SAVED};
use hal::BlockDev;
macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

const HDR: usize = crate::seal::SEAL_HDR_LEN;
/// Blocks of one copy.
const COPY: u64 = (HDR + SAVED).div_ceil(512) as u64;
/// From one copy to the next: a torn write may hurt its neighbours.
const APART: u64 = crate::datavol::DEV_NUMBERS.1 / 2;
const _: () = assert!(COPY <= APART);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opened {
    /// Nothing was ever saved here.
    New,
    Kept,
    /// One copy does not open.
    OneGone,
    /// No copy opens, and there was one. Waits for the clock.
    Lost,
}

struct Kept {
    table: DevNum,
    dev: Option<&'static mut dyn BlockDev>,
    lo: u64,
    key: [u8; 32],
    /// Of the newest save; it lies in copy `gen % 2`.
    gen: u64,
    /// `None`: not read yet.
    opened: Option<Opened>,
    /// Uptime in ms of the next try, and the wait after a failure.
    next: u64,
    wait: u64,
    buf: [u8; (COPY * 512) as usize],
}
static mut KEPT: Kept = Kept { table: DevNum::new(), dev: None, lo: 0, key: [0; 32], gen: 0, opened: None, next: 0, wait: 0, buf: [0; (COPY * 512) as usize] };
const MINUTE: u64 = 60_000;

fn kept() -> &'static mut Kept {
    // SAFETY: Mission Control and the boot run on one core, one after the other; no reference outlives a call.
    unsafe { &mut *core::ptr::addr_of_mut!(KEPT) }
}

/// The lasting number of a device, 0 = unknown.
#[allow(dead_code)] // the event queue comes next
pub fn number(mac: &[u8; 6]) -> u32 {
    kept().table.number(mac)
}

impl Kept {
    /// One copy into `buf`. `None`: a block could not be read. `Some(None)`: it does not open; `true`: there was something.
    fn copy(&mut self, which: u64) -> Option<Result<u64, bool>> {
        let d = self.dev.as_deref_mut()?;
        for (i, b) in self.buf.as_chunks_mut::<512>().0.iter_mut().enumerate() {
            d.read_block(self.lo + which * APART + i as u64, b).ok()?;
        }
        let was = self.buf[..8] == crate::seal::SEAL_MAGIC[..];
        Some(match crate::seal::unseal_in_place(&self.key, &crate::seal::cfg_policy(0), &mut self.buf) {
            Ok((SAVED, gen)) if gen % 2 == which => Ok(gen),
            _ => Err(was),
        })
    }

    /// `false`: a block could not be read; nothing was decided, and no number is given.
    fn open(&mut self) -> bool {
        let (Some(a), Some(b)) = (self.copy(0), self.copy(1)) else { return false };
        let newest = match (a, b) {
            (Ok(a), Ok(b)) => Some(a.max(b)),
            (Ok(g), _) | (_, Ok(g)) => Some(g),
            _ => None,
        };
        let mut good = false;
        if let Some(g) = newest {
            match self.copy(g % 2) {
                None => return false,
                Some(r) => {
                    if let (Ok(_), Some(t)) = (r, self.buf[HDR..].first_chunk()) {
                        good = self.table.read(t);
                    }
                    self.gen = g;
                }
            }
        }
        let gone = a == Err(true) || b == Err(true);
        self.opened = Some(match (good, gone) {
            (true, false) => Opened::Kept,
            (true, true) => {
                self.table.skip();
                Opened::OneGone
            }
            (false, false) if newest.is_none() => Opened::New,
            _ => Opened::Lost,
        });
        true
    }

    fn save(&mut self) -> bool {
        let Some(t) = self.buf[HDR..].first_chunk_mut() else { return false };
        let limit = self.table.write(t);
        let gen = self.gen + 1;
        let done = crate::seal::seal_in_place(&self.key, &crate::seal::cfg_policy(0), &mut self.buf, SAVED, gen).is_ok()
            && self.dev.as_deref_mut().is_some_and(|d| {
                let at = self.lo + gen % 2 * APART;
                let (mut back, blocks) = ([0u8; 512], self.buf.as_chunks::<512>().0);
                blocks.iter().enumerate().all(|(i, b)| d.write_block(at + i as u64, b).is_ok())
                    && blocks.iter().enumerate().all(|(i, b)| d.read_block(at + i as u64, &mut back).is_ok() && back == *b)
            });
        if done {
            self.gen = gen;
            self.table.saved(limit);
        } else {
            // the same copy is written again: the other one is what anybody relied on
            self.table.failed();
        }
        done
    }

    /// What is due at this moment; `hour` = the clock, 0 = not known.
    fn work(&mut self, now_ms: u64, hour: u32) {
        if self.dev.is_none() || now_ms < self.next {
            return;
        }
        let before = self.opened;
        let ok = (self.opened.is_some() || self.open()) && {
            if self.opened == Some(Opened::Lost) && hour != 0 {
                self.table.lost(hour);
                self.opened = Some(Opened::Kept);
            }
            self.opened == Some(Opened::Lost) || !self.table.to_save() || self.save()
        };
        if self.opened != before {
            kprint!(" [DEVNUM] lasting device numbers: {:?}\n", self.opened);
        }
        if ok != (self.wait == 0) {
            kprint!(" [DEVNUM] {}\n", if ok { "saved again" } else { "NOT saved: new devices get no number once those allowed are used up" });
        }
        self.wait = if ok { 0 } else { (self.wait * 2).clamp(5_000, 10 * MINUTE) };
        self.next = now_ms + if ok { MINUTE } else { self.wait };
    }
}

/// At boot, on its own eMMC handle that may write `datavol::DEV_NUMBERS` only. No device key or no data partition: every device
/// is 0.
#[cfg(feature = "appersist")]
pub fn install() {
    static mut EMMC: Option<arch_aarch64::emmc::Emmc> = None;
    let from = crate::clock::ticks();
    let placed = (|| {
        let srk = crate::seal_srk()?;
        let mut d = arch_aarch64::emmc::Emmc::probe().ok()?;
        let mut mbr = [0u8; 512];
        d.read_block(0, &mut mbr).ok()?;
        let dv = crate::datavol::DataVol::from_mbr(&mbr)?;
        let ((lo, hi), (blo, bhi)) = (dv.dev_numbers(), dv.bounds());
        d.set_data_volume(blo, bhi);
        if d.arm_write_window(lo, hi) != (lo, hi) {
            return None;
        }
        // SAFETY: called once, at boot.
        place(unsafe { (*core::ptr::addr_of_mut!(EMMC)).insert(d) }, lo, &srk);
        Some(())
    })();
    kept().work(0, 0);
    let ms = crate::clock::ticks().wrapping_sub(from) * 1000 / crate::clock::freq().max(1);
    kprint!(" [DEVNUM] {} ({} ms)\n", if placed.is_some() { "ready" } else { "not kept: no device key or no data partition" }, ms);
}
fn place(dev: &'static mut dyn BlockDev, lo: u64, srk: &[u8; 32]) {
    let prk = boot_abi::kdf::hkdf_extract(b"HQ-devnum-v1", srk);
    let k = kept();
    (k.table, k.dev, k.lo, k.key) = (DevNum::new(), Some(dev), lo, boot_abi::kdf::hkdf_expand32(&prk, b"devnum"));
    (k.gen, k.opened, k.next, k.wait) = (0, None, 0, 0);
}

/// From the serving loop. Once a minute: who is there, and a save if something changed.
#[cfg_attr(not(feature = "mcserve"), allow(dead_code))]
pub fn tick(st: &McState, now_ms: u64) {
    let k = kept();
    if k.dev.is_none() || now_ms < k.next {
        return;
    }
    // before the clock is known this is a few hours after 1970
    let hour = u32::try_from(st.epoch_at_ms(now_ms) / 3_600_000).ok().filter(|h| *h > 400_000).unwrap_or(0);
    if matches!(k.opened, Some(o) if o != Opened::Lost) {
        st.for_each_device(&mut |mac, seen, named| {
            k.table.here(mac, if hour == 0 { 0 } else { seen });
            k.table.named(mac, named);
        });
    }
    k.work(now_ms, hour);
}

/// `[P-devnum]`: on a disk in memory, with the power cut at every block of a save.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    const N: usize = (APART + COPY) as usize;
    static mut MEM: [[u8; 512]; N] = [[0; 512]; N];
    /// Blocks that still reach the disk; reading fails when `BLIND`.
    static mut LEFT: u32 = u32::MAX;
    static mut BLIND: bool = false;
    struct Mem;
    impl BlockDev for Mem {
        fn block_count(&self) -> u64 {
            N as u64
        }
        fn read_block(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
            if unsafe { BLIND } {
                return Err(hal::BlockErr::Io);
            }
            *out = *unsafe { &*core::ptr::addr_of!(MEM) }.get(lba as usize).ok_or(hal::BlockErr::OutOfRange)?;
            Ok(())
        }
        fn write_block(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), hal::BlockErr> {
            if unsafe { LEFT } == 0 {
                return Err(hal::BlockErr::Io);
            }
            unsafe { LEFT -= 1 }
            *unsafe { &mut *core::ptr::addr_of_mut!(MEM) }.get_mut(lba as usize).ok_or(hal::BlockErr::OutOfRange)? = *data;
            Ok(())
        }
    }
    static mut DISK: Mem = Mem;
    let mem = || unsafe { &mut *core::ptr::addr_of_mut!(MEM) };
    let allow = |n: u32| unsafe { LEFT = n };
    let start = |srk: u8| {
        place(unsafe { &mut *core::ptr::addr_of_mut!(DISK) }, 0, &[srk; 32]);
        kept().work(0, 0);
        kept().opened
    };
    let mac = |n: u32| [2, 1, 0, 0, (n >> 8) as u8, n as u8];
    let here = |n: u32, h: u32| kept().table.here(&mac(n), h);
    const H: u32 = 500_000;
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-devnum] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };

    let ok = start(7) == Some(Opened::New) && (here(1, H), here(2, H), here(1, H)) == (1, 2, 1);
    kept().work(MINUTE, H);
    row("a new device: the first numbers", ok && kept().wait == 0);
    let ok = start(7) == Some(Opened::Kept) && number(&mac(2)) == 2 && kept().table.device(1) == Some(mac(1));
    row("after a restart each device has its number", ok);
    let plain = mem().iter().any(|b| b.windows(6).any(|w| w == mac(1)));
    row("no hardware address can be read on the disk", !plain);

    // the power goes at every block of a save, then the device starts again
    let (mut most, mut twice, mut wrong) = (0, 0, 0);
    for cut in 0..=COPY as u32 {
        for k in 0..3 {
            let n = here(100 + cut * 4 + k, H + cut);
            twice += (n != 0 && n <= most) as u32;
            most = most.max(n);
        }
        allow(cut);
        kept().work(kept().next, H);
        allow(u32::MAX);
        let o = start(7);
        wrong += !(matches!(o, Some(Opened::Kept | Opened::OneGone)) && number(&mac(1)) == 1 && number(&mac(2)) == 2) as u32;
    }
    row("the power cut at every block of a save: nobody is lost, no number twice", twice == 0 && wrong == 0 && most > 40);

    // the newest copy is damaged after numbers of it were given
    kept().work(kept().next, H);
    let given = here(900, H + 50);
    kept().table.here(&mac(901), H + 50);
    let at = (kept().gen % 2 * APART) as usize;
    mem()[at + 3][9] ^= 1;
    let ok = start(7) == Some(Opened::OneGone) && here(902, H + 51) > given + 1 && given != 0;
    row("the newest copy damaged: the other one, behind all numbers it may have allowed", ok);
    kept().work(kept().next, H);
    let most = here(903, H + 51);
    for c in [0, APART as usize] {
        mem()[c + 2][1] ^= 1;
    }
    let ok = start(7) == Some(Opened::Lost) && here(904, H + 52) == 0;
    kept().work(kept().next, 0);
    let ok = ok && kept().opened == Some(Opened::Lost) && here(904, 0) == 0;
    kept().work(kept().next, H + 52);
    let n = here(904, H + 52);
    kept().work(kept().next, H + 52);
    row("both damaged: no number before the clock is known, then one above all others", ok && n > most && n == (H + 52) * 1024);
    unsafe { BLIND = true }
    let ok = start(7).is_none() && here(905, H) == 0 && kept().wait > 0;
    unsafe { BLIND = false }
    kept().work(kept().next, H);
    row("the disk does not answer at the start: nothing decided, tried again", ok && kept().opened == Some(Opened::Kept) && number(&mac(904)) == n);
    let ok = start(8) == Some(Opened::Lost) && number(&mac(904)) == 0;
    row("the disk in another device: nothing opens", ok);
    let known = start(7) == Some(Opened::Kept) && kept().table.erase(&mac(904)) == n;
    kept().work(kept().next, H);
    kept().work(kept().next, H);
    let gone = known && start(7) == Some(Opened::Kept) && number(&mac(904)) == 0;
    mem()[(kept().gen % 2 * APART) as usize + 3][9] ^= 1;
    row("an erased device is gone from both copies after two saves", gone && start(7) == Some(Opened::OneGone) && number(&mac(904)) == 0);
    mem().fill([0; 512]);
    let ok = start(7) == Some(Opened::New) && here(1, H) == 1;
    row("after a factory reset it starts at 1", ok);
    let k = kept();
    (k.table, k.dev, k.key, k.opened) = (DevNum::new(), None, [0; 32], None);
    kprint!(" [P-devnum] {} — KR-15: a number for each device that outlives a restart; two sealed copies of {} blocks\n", if good { "PASS" } else { "FAIL" }, COPY);
    good
}
