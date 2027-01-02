// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The two disks of a cloud machine (Oracle A1, virtio-scsi), each opened once.
//!
//! **The system disk** holds what is in an image and nothing else, and is never written. What Mission Control reads from the boot
//! partition of a CM5 (`OWNER.TXT`, `MCTLS.CRT`) it reads here from the EFI partition. It is the disk that `efiboot` says it
//! started from, never the first one in some order.
//!
//! **The data disk** (ADR 0097 A1) holds what only this machine has, so that a new image takes nothing away. It is known by its
//! partition types alone. heqk makes its table once, on an empty disk, when the owner says so at the serial console.
//!
//! **The root secret** (ADR 0097) has a partition of its own there. Everything about the two copies is in the crate
//! `heqk-rootsecret`; here are only the sectors and the random numbers.
//!
//! **At most one partition is open for writing,** and only while something is written there ([`Writing`]). In between none is.
//!
//! The system disk is on purpose not what `VirtioBlk::open()` gives: the self-tests behind `p15-write` write from sector 8192
//! on, which is inside the boot partition here.

use arch_aarch64::virtio_scsi::VirtioScsi;
use hal::{gpt, scsi, BlockDev};
use heqk_rootsecret as rootsecret;

enum Slot {
    New,
    Open(VirtioScsi),
    None(&'static str),
}
/// Core 0 only, as the other device slots of the boot path.
static mut SLOT: Slot = Slot::New;

/// `efiboot` writes behind the mark which partition it started this kernel from; zero: it does not know.
#[repr(C, align(16))]
struct StartedBy([u8; 16], [u8; 16]);
#[link_section = ".data"]
static mut STARTED_BY: StartedBy = StartedBy(*b"HEQK-STARTED-BY:", [0; 16]);

fn started_by() -> [u8; 16] {
    // SAFETY: written before this kernel ran; volatile, so that nobody takes the zeros of the source for the answer
    unsafe { core::ptr::read_volatile(&raw const STARTED_BY).1 }
}

fn slot() -> &'static mut Slot {
    let s = unsafe { &mut *core::ptr::addr_of_mut!(SLOT) };
    if let Slot::New = s {
        // the disk with the EFI partition that this kernel was started from: another one of the same layout may be there. If
        // the loader could not tell, the first with a sound table and an EFI partition; units come in rising order
        let id = started_by();
        *s = match VirtioScsi::open(|d| matches!(gpt::find(d, &gpt::ESP), Ok(Some(p)) if id == [0; 16] || *p.id() == id)) {
            Ok(d) => Slot::Open(d),
            Err(why) => Slot::None(why),
        };
    }
    s
}

#[cfg_attr(not(feature = "mcserve"), allow(dead_code))]
pub fn disk() -> Option<&'static VirtioScsi> {
    match slot() {
        Slot::Open(d) => Some(d),
        _ => None,
    }
}

/// Where the boot partition begins: `mbr` for a disk of the old kind, the EFI partition for a GPT one.
pub fn boot_start<D: BlockDev>(dev: &D, mbr: u64) -> u64 {
    gpt::find(dev, &gpt::ESP).ok().flatten().map_or(mbr, |p| p.first())
}

/// Core 0 only.
static mut DATA: Slot = Slot::New;
/// Why there is no data disk, when an empty one may become it.
const NO_DATA_DISK: &str = "no data disk";
const DAMAGED: &str = "a disk is there that may be the data disk of this machine, and its table is damaged. DO NOT REPLACE IT: the key of this machine can still be on it. Nothing is used and nothing was changed";
/// How long a data disk may come later than the system disk. Waited for only when there is no second disk at all.
const LATE_MS: u64 = 10_000;

fn holds_data<D: BlockDev>(d: &D) -> bool {
    [gpt::SECRET, gpt::PROGRAMS, gpt::RECORDS].iter().any(|k| matches!(gpt::find(d, k), Ok(Some(_))))
}

/// How many disks there are beside the system disk, and how many of them hold data. One that does not answer is an error, and so is
/// one with a damaged table: it could be the one.
fn beside_system(system: &VirtioScsi) -> Result<(u32, u32), &'static str> {
    let (mut others, mut data, mut damaged) = (0, 0, false);
    match system.another(|d| {
        others += 1;
        data += u32::from(holds_data(d));
        damaged |= gpt::damaged(d);
        false
    }) {
        Err(scsi::NO_DISK | scsi::NOT_THE_ONE) if damaged => Err(DAMAGED),
        Err(scsi::NO_DISK | scsi::NOT_THE_ONE) => Ok((others, data)),
        Err(why) => Err(why),
        Ok(_) => Err("not possible"),
    }
}

/// The data disk. It is looked for once in a start: a disk that does not answer costs 20 s and ends the controller.
fn data() -> &'static mut Slot {
    let s = unsafe { &mut *core::ptr::addr_of_mut!(DATA) };
    if let Slot::New = s {
        *s = match find_data() {
            Ok(d) => {
                let u = d.unit();
                kprint!(" [DISK] the data disk of this machine: {}:{}, {} MiB\n", u.target, u.lun, d.block_count() / gpt::MIB);
                Slot::Open(d)
            }
            Err(why) => {
                kprint!(" [DISK] {}\n", why);
                Slot::None(why)
            }
        };
    }
    s
}

fn find_data() -> Result<VirtioScsi, &'static str> {
    let Slot::Open(system) = slot() else { return Err("this machine has no usable system disk") };
    let mut seen = beside_system(system)?;
    if seen.0 == 0 && !holds_data(system) {
        kprint!(" [DISK] no second disk yet: looking for {} s\n", LATE_MS / 1000);
        let (tick, from) = (crate::clock::freq() / 1000, crate::clock::ticks());
        let mut next = 500;
        while seen.0 == 0 && next <= LATE_MS {
            if crate::clock::ticks() - from >= next * tick {
                next += 500;
                seen = beside_system(system)?;
            }
            core::hint::spin_loop();
        }
    }
    match (holds_data(system), seen.1) {
        (true, 0) => Err("the system disk has places for data, so it was made by an older mkdisk.sh: put the disk of a new image in its place"),
        (true, _) => Err("places for data on the system disk and on a second one: nothing is used. Put the disk of a new image in the place of the system disk"),
        (false, 0) => Err(NO_DATA_DISK),
        (false, 1) => system.another(|d| holds_data(d)),
        (false, _) => Err("more than one data disk: nothing is used. Leave only the one that belongs to this machine"),
    }
}

/// Whether the data disk was found. Asks nothing of the disks, so that the web server may ask.
pub fn has_data() -> bool {
    matches!(unsafe { &*core::ptr::addr_of!(DATA) }, Slot::Open(_))
}

/// The one disk that may become the data disk: the only one beside the system disk, and empty.
#[cfg(feature = "mctls")]
fn empty_one() -> Result<VirtioScsi, &'static str> {
    if !matches!(data(), Slot::None(NO_DATA_DISK)) {
        return Err("this machine has a data disk, or the disks are not in order: see [DISK] above");
    }
    let Slot::Open(system) = slot() else { return Err("this machine has no usable system disk") };
    match beside_system(system)? {
        (1, 0) => {}
        (0, _) => return Err("attach one empty disk with sectors of 512 bytes and start the machine again"),
        (_, 0) => return Err("there is more than one other disk: leave only the one that is to be the data disk"),
        _ => return Err("there is a data disk now: start the machine again"),
    }
    let d = system.another(|_| true)?;
    gpt::unused(&d).map(|_| d).map_err(|why| {
        kprint!(" [DISK] the other disk cannot become the data disk: {}. Attach a new one\n", why);
        "nothing was changed"
    })
}

/// At the start of a machine without a data disk: what the owner can do.
#[cfg(feature = "mctls")]
pub fn offer() {
    if !matches!(data(), Slot::None(NO_DATA_DISK)) {
        return;
    }
    match empty_one() {
        Ok(d) => {
            let (u, mib) = (d.unit(), d.block_count() / gpt::MIB);
            kprint!(" [DISK] an empty disk is there: {}:{}, {} MiB. As its data disk it gives this machine a NEW IDENTITY. If this machine had one before,\n", u.target, u.lun, mib);
            kprint!(" [DISK] stop: then this is the wrong disk. To go on, type here:  new identity {}\n", mib);
        }
        Err(why) => kprint!(" [DISK] {}\n", why),
    }
}

/// On the owner's word, with the size of the disk in it. Then the machine starts again and finds its data disk.
#[cfg(feature = "mctls")]
pub fn new_identity(size: &str) {
    let mut d = match empty_one() {
        Ok(d) => d,
        Err(why) => {
            kprint!("\n [DISK] no: {}\n", why);
            return;
        }
    };
    let mib = d.block_count() / gpt::MIB;
    if size.strip_suffix("MiB").unwrap_or(size).trim().parse() != Ok(mib) {
        kprint!("\n [DISK] no: this is not the size of the empty disk. Nothing was changed. The line for it is:  new identity {}\n", mib);
        return;
    }
    // the numbers of the table are public. The root secret draws its own at the next start
    let mut number = [0; rootsecret::SECRET];
    let mut seed = [0; 16];
    if !random(&mut number) {
        kprint!("\n [DISK] no: the hypervisor gives no random numbers. Nothing was changed\n");
        return;
    }
    seed.copy_from_slice(&number[..16]);
    match d.lay_out(seed) {
        Ok(()) => {
            kprint!("\n [DISK] the data disk is ready. The machine starts again now\n");
            arch_aarch64::smccc::system_reset();
        }
        Err(why) => kprint!("\n [DISK] the disk did not become the data disk: {}. Start the machine again and look what it says\n", why),
    }
}

enum Root {
    New,
    Here([u8; rootsecret::SECRET]),
    None,
}
/// Core 0 only.
static mut ROOT: Root = Root::New;

/// One partition of the data disk, open for writing for as long as this lives.
pub struct Writing<'a> {
    d: &'a mut VirtioScsi,
    first: u64,
}
impl<'a> Writing<'a> {
    fn open(d: &'a mut VirtioScsi, part: &gpt::Part) -> Option<Self> {
        d.open_writes(part).then_some(Writing { d, first: part.first() })
    }
}
impl Drop for Writing<'_> {
    fn drop(&mut self) {
        self.d.close_writes();
    }
}
impl rootsecret::Disk for Writing<'_> {
    fn read(&mut self, at: u64, block: &mut [u8; rootsecret::BLOCK]) -> bool {
        self.d.read_blocks(self.first + at / 512, block).is_ok()
    }
    fn write(&mut self, at: u64, block: &[u8; rootsecret::BLOCK]) -> bool {
        self.d.write(self.first + at / 512, block).is_ok()
    }
    fn flush(&mut self) -> bool {
        self.d.flush().is_ok()
    }
}

/// 32 bytes of the hypervisor's own random numbers, or `false`; never a clock or a counter.
#[cfg(not(feature = "vmgate"))]
pub fn random(out: &mut [u8; rootsecret::SECRET]) -> bool {
    out.chunks_exact_mut(8).all(|c| arch_aarch64::vm_word_strict().map(|w| c.copy_from_slice(&w.to_le_bytes())).is_some())
}
/// The gates' builds only: QEMU's model has no such source. The time of the start is enough to tell two draws apart. The first question of
/// each start gets no answer: the gate sees that the machine waits then.
#[cfg(feature = "vmgate")]
pub fn random(out: &mut [u8; rootsecret::SECRET]) -> bool {
    static ASKED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !ASKED.swap(true, core::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    let t: u64;
    // SAFETY: reads the counter
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) t, options(nomem, nostack)) };
    out.copy_from_slice(&boot_abi::sha256::digest(&t.to_le_bytes()));
    true
}

/// The random numbers of this start, before anything listens. They become the key of the numbers that stand for an address (`srckey`): with
/// the one in the source, somebody could look for an address that gets another one's number. And the seed of the network stack (returned): the
/// first numbers of its connections, its ports, the question for the time. Without them this machine does not start to serve: it asks again
/// every second and says so. A clock instead would be a number that everybody can guess.
pub fn start_numbers() -> u64 {
    let (known, mut r, mut tries) = (crate::srckey::fnv(b"a"), [0u8; rootsecret::SECRET], 0u32);
    let seed = loop {
        if let (true, [a, b, c, ..]) = (random(&mut r), r.as_chunks::<8>().0) {
            crate::srckey::set_key(u64::from_le_bytes(*a), u64::from_le_bytes(*b));
            let seed = u64::from_le_bytes(*c);
            if crate::srckey::fnv(b"a") != known && seed != 0 {
                break seed;
            }
        }
        if tries % 60 == 0 {
            kprint!(" [P-start-numbers] waiting — this machine has no random numbers yet: nothing is served until it has; asking again every second\n");
        }
        tries += 1;
        let t = crate::clock::ticks();
        while crate::clock::ticks().wrapping_sub(t) < crate::clock::freq() {
            core::hint::spin_loop();
        }
    };
    hal::wpaauth::wipe(&mut r);
    kprint!(" [P-start-numbers] PASS — the first numbers of this machine's connections and the numbers of addresses come from its random source (asked {} times), not from the clock or the source code\n", tries + 1);
    seed
}

/// The root secret of this machine, a software key (ADR 0097 D3); `None`: no HTTPS, and the console says why. Drawn at the
/// very first call on a new data disk, read once in a start.
pub fn root_secret() -> Option<[u8; rootsecret::SECRET]> {
    let r = unsafe { &mut *core::ptr::addr_of_mut!(ROOT) };
    if let Root::New = r {
        *r = open_root().map_or(Root::None, Root::Here);
    }
    match r {
        Root::Here(s) => Some(*s),
        _ => None,
    }
}

fn open_root() -> Option<[u8; rootsecret::SECRET]> {
    use rootsecret::{How, Stop};
    let d = match data() {
        Slot::Open(d) => d,
        Slot::None(why) => {
            kprint!(" [ROOT] no secret, so no HTTPS: {}\n", why);
            return None;
        }
        Slot::New => return None,
    };
    let part = match gpt::find(d, &gpt::SECRET) {
        Ok(Some(p)) if p.last() - p.first() + 1 >= 2 * (rootsecret::BLOCK / 512) as u64 => p,
        Ok(_) => {
            kprint!(" [ROOT] no secret: the data disk has no place for it\n");
            return None;
        }
        Err(why) => {
            kprint!(" [ROOT] no secret: {}\n", why);
            return None;
        }
    };
    let Some(mut place) = Writing::open(d, &part) else {
        kprint!(" [ROOT] no secret: its partition cannot be written\n");
        return None;
    };
    static mut BLOCK: [u8; rootsecret::BLOCK] = [0; rootsecret::BLOCK];
    let block = unsafe { &mut *core::ptr::addr_of_mut!(BLOCK) };
    let mut secret = [0; rootsecret::SECRET];
    match rootsecret::open(&mut place, random, block, &mut secret) {
        Ok(how) => {
            kprint!(" [ROOT] {}\n", match how {
                How::Found => "the secret of this machine is there, both copies good",
                How::Drawn => "a new secret was drawn: this machine has a new identity, and it needs a new certificate",
                How::Repaired => "one copy of the secret was damaged and is good again",
                How::OneCopy => "WARNING only one copy of the secret is good, and the other cannot be written: replace this disk",
            });
            Some(secret)
        }
        Err(why) => {
            kprint!(" [ROOT] no secret, so no HTTPS: {}\n", match why {
                Stop::Damaged => "both copies are damaged. Nothing was drawn: a new secret is a new identity. The owner empties the partition for that",
                Stop::Different => "the two copies hold different secrets. Nothing was changed",
                Stop::Newer => "it was written by a newer version. Nothing was changed",
                Stop::Unreadable => "the disk does not read",
                Stop::NotWritten => "the disk does not take it",
                Stop::NoRandom => "the hypervisor gives no random numbers",
            });
            None
        }
    }
}

/// The place of the certificate, if there is a secret: it stands in the same partition (ADR 0097 D5).
#[cfg(feature = "mctls")]
fn beside() -> Option<Writing<'static>> {
    root_secret()?;
    match data() {
        Slot::Open(d) => gpt::find(d, &gpt::SECRET).ok().flatten().and_then(|part| Writing::open(d, &part)),
        _ => None,
    }
}

/// The certificate that was kept last in `places`: Mission Control's or the website's.
#[cfg(feature = "mctls")]
pub fn certificate(places: [u64; 2], out: &mut [u8]) -> Option<&[u8]> {
    let mut block = [0; rootsecret::BLOCK];
    let c = rootsecret::certificate::load(&mut beside()?, places, &mut block)?;
    let to = out.get_mut(..c.len())?;
    to.copy_from_slice(c);
    Some(to)
}

/// Keeps it in the place of the last one. `false`: the last one is still there.
#[cfg(feature = "mctls")]
pub fn keep_certificate(places: [u64; 2], certificate: &[u8]) -> bool {
    beside().is_some_and(|mut p| rootsecret::certificate::store(&mut p, places, certificate, &mut [0; rootsecret::BLOCK]))
}

/// `[P-root]` (feature `scsigate`): the secret over several starts. The name is made from the secret and tells nothing of it.
#[cfg(feature = "scsigate")]
fn root_gate() -> bool {
    let Some(s) = root_secret() else {
        kprint!(" [P-root] NONE\n");
        return true;
    };
    let id = boot_abi::kdf::hkdf_expand32(&s, b"HEQK-ROOT-gate-name");
    kprint!(" [P-root] name {:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}\n", id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]);
    true
}

/// What the disk says of its write cache.
fn cache(d: &VirtioScsi) -> &'static str {
    match d.write_cache() {
        Some(true) => "on",
        Some(false) => "off",
        None => "not told",
    }
}

/// `[P-scsi]`: the disk is there, its boot partition is readable, and a long read gives what single ones give.
pub fn selftest() -> bool {
    let _ok = rows();
    let _ = data(); // said early in the log, before the network
    // a `scsigate` build has no other task, and its rows say how it went. A rented machine is switched off here: the
    // self-tests that follow are for the QEMU board, and their failure would start it again and again
    #[cfg(feature = "scsigate")]
    arch_aarch64::smccc::system_off();
    #[cfg(not(feature = "scsigate"))]
    _ok
}

fn rows() -> bool {
    let d = match slot() {
        Slot::Open(d) => d,
        Slot::None(why) => {
            kprint!(" [P-scsi] FAIL no usable disk: {}\n", why);
            return false;
        }
        Slot::New => return false,
    };
    let first = boot_start(d, 0);
    let fat = crate::fat::parse(d, first).is_some();
    let (mut long, mut one) = ([0u8; 8 * 512], [0u8; 512]);
    let mut same = d.read_blocks(first, &mut long).is_ok();
    for (i, part) in long.chunks_exact(512).enumerate() {
        same &= d.read_block(first + i as u64, &mut one).is_ok() && part == one;
    }
    let past = d.read_block(d.block_count(), &mut one).is_err();
    let ok = fat && same && past;
    let u = d.unit();
    kprint!(" [P-scsi] {} disk {}:{}, {} MiB, boot partition at sector {} (FAT32 {}), long read = single reads {}, past the end refused {}, write cache {}\n",
        if ok { "PASS" } else { "FAIL" }, u.target, u.lun, d.block_count() / 2048, first, fat, same, past, cache(d));
    #[cfg(feature = "scsigate")]
    return write_gate(d, data()) & ok & root_gate() & crate::sitepages::gate() & pages_gate(data());
    #[cfg(not(feature = "scsigate"))]
    ok
}

/// `[P-scsi-write]` (feature `scsigate`, QEMU gate only): what one start writes and flushes, the next one finds. Only in a
/// partition of a type that nothing but the gate's own data disk has, and never on the system disk.
#[cfg(feature = "scsigate")]
fn write_gate(system: &mut VirtioScsi, data: &mut Slot) -> bool {
    const KIND: [u8; 16] = *b"HEQK-SCSI-GATE-1";
    const N: usize = 64 * 1024;
    static mut BUF: [u8; N] = [0; N];
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(BUF) };
    let mut s = [0u8; 512];
    // the system disk: its one partition cannot be opened, it cannot be laid out, and no write is taken
    let Ok(Some(esp)) = gpt::find(system, &gpt::ESP) else { return false };
    let mut bad = system.open_writes(&esp) as u32 + system.lay_out([1; 16]).is_ok() as u32;
    for l in [0, 1, esp.first(), esp.last(), system.block_count() - 1] {
        bad += system.write(l, &s).is_ok() as u32;
    }
    kprint!(" [P-scsi-write] system disk: writes refused {}\n", bad == 0);
    let Slot::Open(d) = data else {
        kprint!(" [P-scsi-write] SKIP no data disk\n");
        return bad == 0;
    };
    let Ok(Some(p)) = gpt::find(d, &KIND) else {
        kprint!(" [P-scsi-write] SKIP no gate partition\n");
        return bad == 0;
    };
    // closed before it is opened, and a disk in use is not laid out again
    bad += d.write(p.first(), &s).is_ok() as u32;
    bad += d.lay_out([1; 16]).is_ok() as u32;
    bad += !d.open_writes(&p) as u32;
    for l in [0, 1, gpt::MIB, p.first() - 1, p.last() + 1] {
        bad += d.write(l, &s).is_ok() as u32;
    }
    bad += d.write(p.last(), &buf[..1024]).is_ok() as u32;
    let refused = bad == 0;
    // sector 0 of the partition counts the starts, 1 MiB behind it carries a pattern of that start
    let pattern = |n: u32, at: u64, i: usize| (n.wrapping_mul(31) ^ (at as u32 * N as u32 + i as u32).wrapping_mul(0x9e37_79b1) >> 13) as u8;
    let check = |d: &VirtioScsi, buf: &mut [u8; N], n: u32| {
        (0..16u64).all(|at| d.read_blocks(p.first() + 1 + at * (N as u64 / 512), buf).is_ok() && buf.iter().enumerate().all(|(i, b)| *b == pattern(n, at, i)))
    };
    let mut ok = d.read_block(p.first(), &mut s).is_ok();
    let before = if s[..16] == KIND { u32::from_le_bytes([s[16], s[17], s[18], s[19]]) } else { 0 };
    let kept = before == 0 || check(d, buf, before);
    let n = before + 1;
    for at in 0..16u64 {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = pattern(n, at, i);
        }
        ok &= d.write(p.first() + 1 + at * (N as u64 / 512), buf).is_ok();
    }
    ok &= d.flush().is_ok();
    s[..16].copy_from_slice(&KIND);
    s[16..20].copy_from_slice(&n.to_le_bytes());
    ok &= d.write(p.first(), &s).is_ok() && d.flush().is_ok();
    ok &= check(d, buf, n) && kept && refused;
    kprint!(" [P-scsi-write] {} start {}: what start {} wrote is there {}, writes outside refused {}, 1 MiB written, flushed and read back\n",
        if ok { "PASS" } else { "FAIL" }, n, before, kept, refused);
    if let Some(r) = d.refused().filter(|_| !ok) {
        kprint!(" [P-scsi-write] last command refused: {:#04x}, response {}, status {}, sense {:x}/{:02x}/{:02x}, write cache {}\n", r.command, r.response, r.status, r.sense.0, r.sense.1, r.sense.2, cache(d));
    }
    ok
}

/// The pages, in the partition for programs (`hal::pagestore`). Reading needs no open partition.
#[cfg(feature = "visitors")]
pub mod pages {
    use super::{VirtioScsi, Writing};
    use hal::{pagestore::Medium, BlockDev, BlockErr};

    pub struct Reading<'a>(pub &'a VirtioScsi);
    impl Medium for Reading<'_> {
        fn read(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
            self.0.read_blocks(lba, out)
        }
        fn write(&mut self, _: u64, _: &[u8]) -> Result<(), BlockErr> {
            Err(BlockErr::WriteRefused)
        }
        fn flush(&mut self) -> Result<(), BlockErr> {
            Err(BlockErr::WriteRefused)
        }
    }
    impl Medium for Writing<'_> {
        fn read(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
            self.d.read_blocks(lba, out)
        }
        fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockErr> {
            self.d.write(lba, data)
        }
        fn flush(&mut self) -> Result<(), BlockErr> {
            self.d.flush()
        }
    }
}

/// Where the packages of the website lie on the data disk, and its store. Looked for once.
#[cfg(feature = "visitors")]
fn website_place() -> Option<(&'static mut VirtioScsi, &'static gpt::Part, &'static mut hal::pagestore::Store)> {
    use hal::pagestore::{place, Store};
    static mut PLACE: Option<Option<(gpt::Part, Store)>> = None;
    let Slot::Open(d) = data() else { return None };
    // SAFETY: core 0 only, as `data`
    let at = unsafe { &mut *core::ptr::addr_of_mut!(PLACE) }.get_or_insert_with(|| {
        let part = gpt::find(d, &gpt::PROGRAMS).ok().flatten().filter(|p| p.last() - p.first() + 1 >= place::END)?;
        let first = part.first();
        Some((part, Store::new(first + place::PAGES)))
    });
    let (part, store) = at.as_mut()?;
    Some((d, part, store))
}

#[cfg(feature = "visitors")]
#[cfg_attr(not(feature = "mcserve"), allow(dead_code))]
pub fn website() -> Option<(&'static mut hal::pagestore::Store, pages::Reading<'static>)> {
    website_place().map(|(d, _, store)| (store, pages::Reading(d)))
}

/// The same, with the partition open for writing until this is dropped. Nothing may read through [`website`] in the meantime.
#[cfg(feature = "visitors")]
#[cfg_attr(not(feature = "mcserve"), allow(dead_code))]
pub fn website_writing() -> Option<(&'static mut hal::pagestore::Store, Writing<'static>)> {
    website_place().and_then(|(d, part, store)| Some((store, Writing::open(d, part)?)))
}

/// A part of the partition for programs, for one thing that is kept there: 512-byte blocks, counted from its beginning.
#[cfg(all(feature = "visitors", feature = "mcserve"))]
pub struct Place {
    from: u64,
    blocks: u32,
}
#[cfg(all(feature = "visitors", feature = "mcserve"))]
impl Place {
    fn at(&self, block: u32, bytes: usize) -> Option<u64> {
        (bytes % 512 == 0 && block as usize + bytes / 512 <= self.blocks as usize).then_some(self.from + block as u64)
    }
    pub fn get(&self, block: u32, out: &mut [u8]) -> bool {
        let Some(at) = self.at(block, out.len()) else { return false };
        website_place().is_some_and(|(d, part, _)| d.read_blocks(part.first() + at, out).is_ok())
    }
    pub fn put(&self, block: u32, data: &[u8]) -> bool {
        let Some(at) = self.at(block, data.len()) else { return false };
        website_place().and_then(|(d, part, _)| Writing::open(d, part)).is_some_and(|w| w.d.write(w.first + at, data).is_ok())
    }
}
/// Everything written in the partition for programs is there for good.
#[cfg(all(feature = "visitors", feature = "mcserve"))]
pub fn programs_flush() -> bool {
    website_place().and_then(|(d, part, _)| Writing::open(d, part)).is_some_and(|w| w.d.flush().is_ok())
}
#[cfg(all(feature = "visitors", feature = "mcserve"))]
impl inbox::Store for Place {
    fn blocks(&self) -> u32 {
        self.blocks
    }
    fn read(&mut self, block: u32, out: &mut [u8]) -> bool {
        self.get(block, out)
    }
    fn write(&mut self, block: u32, data: &[u8]) -> bool {
        self.put(block, data)
    }
    fn flush(&mut self) -> bool {
        programs_flush()
    }
}

/// The places of the messages: the first `keys` blocks for the key pair, and what is behind them.
#[cfg(all(feature = "visitors", feature = "mcserve"))]
pub fn messages(keys: u32) -> Option<(Place, Place)> {
    use hal::pagestore::place::{MESSAGES, MESSAGES_ROOM};
    website_place()?;
    let rest = u32::try_from(MESSAGES_ROOM).ok()?.checked_sub(keys)?;
    Some((Place { from: MESSAGES, blocks: keys }, Place { from: MESSAGES + keys as u64, blocks: rest }))
}

/// The place of the notes (`hal::idnotes`), and of what the owner entered for the database of accounts.
#[cfg(all(feature = "accounts", feature = "mcserve"))]
pub fn notes() -> Option<Place> {
    use hal::pagestore::place::{NOTES, NOTES_END};
    website_place().filter(|(_, part, _)| part.last() - part.first() + 1 >= NOTES_END)?;
    Some(Place { from: NOTES, blocks: u32::try_from(hal::idnotes::SECTORS).ok()? })
}

/// The places of the installed programs: their packages, and what they keep.
#[cfg(all(feature = "visitors", feature = "mcserve", feature = "apps"))]
pub fn programs() -> Option<(Place, Place)> {
    use hal::pagestore::place::{KEPT, KEPT_END, PROGRAMS};
    website_place().filter(|(_, part, _)| part.last() - part.first() + 1 >= KEPT_END)?;
    Some((Place { from: PROGRAMS, blocks: u32::try_from(hal::appstore::SECTORS).ok()? }, Place { from: KEPT, blocks: u32::try_from(hal::appdata::SECTORS).ok()? }))
}

/// `[P-pages]` (feature `scsigate`, QEMU gate only): each start finds the package of the one before, and brings in the next while
/// that one is read. The bytes say which version they are, in place of a signature. One that is damaged gives way to the one before it.
#[cfg(feature = "scsigate")]
fn pages_gate(data: &mut Slot) -> bool {
    use hal::pagestore::{place, Checked, Medium, Refusal, Store};
    const LEN: usize = 3 * 1024 * 1024 + 77;
    const N: usize = 64 * 1024;
    static mut BUF: [u8; N] = [0; N];
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(BUF) };
    let Slot::Open(d) = data else {
        kprint!(" [P-pages] SKIP no data disk\n");
        return true;
    };
    let Ok(Some(part)) = gpt::find(d, &gpt::PROGRAMS) else {
        kprint!(" [P-pages] SKIP no partition for programs\n");
        return true;
    };
    if part.last() - part.first() + 1 < place::END {
        kprint!(" [P-pages] SKIP the partition for programs is small\n");
        return true;
    }
    let byte = |version: u64, at: usize| ((at as u32).wrapping_mul(0x9e37_79b1) >> 11) as u8 ^ version as u8;
    fn whole(m: &impl Medium, mut c: hal::pagestore::Check, buf: &mut [u8]) -> Result<Checked, Refusal> {
        loop {
            if let Some(c) = c.step(m, buf)? {
                return Ok(c);
            }
        }
    }
    let mut go = || -> Result<(u64, u32, bool), Refusal> {
        let (mut s, mut back, mut good) = (Store::new(part.first() + place::PAGES), 0, true);
        // what a start finds
        while let Some(c) = s.check(&s.table(&pages::Reading(d))?) {
            match whole(&pages::Reading(d), c, buf) {
                Ok(c) => {
                    s.serve(&pages::Reading(d), c)?;
                    break;
                }
                Err(Refusal::Damaged) => {
                    back += 1;
                    s.failed(&mut Writing::open(d, &part).ok_or(Refusal::Disk)?)?;
                }
                Err(why) => return Err(why),
            }
        }
        let held = s.hold();
        let found = held.as_ref().map_or(0, |h| h.package().version);
        let version = found + 1;
        // the next one comes, in pieces that are no whole sectors
        let mut w = Writing::open(d, &part).ok_or(Refusal::Disk)?;
        let mut i = s.begin(&mut w, version, LEN as u64)?;
        for at in (0..LEN).step_by(N - 3) {
            let n = (LEN - at).min(N - 3);
            for (k, b) in buf[..n].iter_mut().enumerate() {
                *b = byte(version, at + k);
            }
            i.write(&mut w, &buf[..n])?;
        }
        let check = i.finish(&mut w)?;
        let c = whole(&w, check, buf)?;
        let c = s.name(&mut w, c)?;
        s.serve(&w, c)?;
        // no second one while somebody reads from its half
        good &= held.is_none() || s.begin(&mut w, version + 1, 1).err() == Some(Refusal::Busy);
        drop(w);
        good &= d.write(part.first() + place::PAGES, &[0; 512]).is_err();
        let new = s.hold().ok_or(Refusal::Nothing)?;
        for h in held.iter().chain([&new]) {
            let (v, mut at) = (h.package().version, 0);
            loop {
                let piece = h.read(&pages::Reading(d), at as u64, buf)?;
                if piece.is_empty() {
                    break;
                }
                good &= piece.iter().enumerate().all(|(k, b)| *b == byte(v, at + k));
                at += piece.len();
            }
            good &= at == LEN;
        }
        Ok((found, back, good))
    };
    let (ticks, from) = (crate::clock::freq() / 1000, crate::clock::ticks());
    let done = go();
    let ms = (crate::clock::ticks() - from) / ticks.max(1);
    match done {
        Ok((found, back, good)) => {
            kprint!(" [P-pages] {} found version {} after {} damaged; version {} is in and both read back, the disk closed afterwards, {} ms\n", if good { "PASS" } else { "FAIL" }, found, back, found + 1, ms);
            good
        }
        Err(why) => {
            kprint!(" [P-pages] FAIL {:?}\n", why);
            false
        }
    }
}
