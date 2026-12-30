// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The disk of a cloud machine (Oracle A1, virtio-scsi): opened once. What Mission Control reads from the boot partition of a
//! CM5 (`OWNER.TXT`, `MCTLS.CRT`) it reads here from the machine's EFI partition, which is never written.
//!
//! **The root secret** (ADR 0097) has a partition of its own, and that is the only one opened for writing. Everything about
//! the two copies is in the crate `heqk-rootsecret`; here are only the sectors and the random numbers.
//!
//! This disk is on purpose not what `VirtioBlk::open()` gives: the self-tests behind `p15-write` write from sector 8192 on,
//! which is inside the boot partition here.

use arch_aarch64::virtio_scsi::VirtioScsi;
use hal::{gpt, BlockDev};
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

/// The type of the root secret's partition; tools/oci-a1/mkdisk.sh makes it.
const ROOT_KIND: [u8; 16] = *b"HEQK-ROOT-SECRET";

enum Root {
    New,
    Here([u8; rootsecret::SECRET]),
    None,
}
/// Core 0 only.
static mut ROOT: Root = Root::New;
/// Where its partition begins, once it is open for writing.
static mut ROOT_FIRST: u64 = 0;

struct Place<'a> {
    d: &'a mut VirtioScsi,
    first: u64,
}
impl rootsecret::Disk for Place<'_> {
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
fn random(out: &mut [u8; rootsecret::SECRET]) -> bool {
    out.chunks_exact_mut(8).all(|c| arch_aarch64::vm_word_strict().map(|w| c.copy_from_slice(&w.to_le_bytes())).is_some())
}
/// The gates' builds only: QEMU's model has no such source. The time of the start is enough to tell two draws apart.
#[cfg(feature = "vmgate")]
fn random(out: &mut [u8; rootsecret::SECRET]) -> bool {
    let t: u64;
    // SAFETY: reads the counter
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) t, options(nomem, nostack)) };
    out.copy_from_slice(&boot_abi::sha256::digest(&t.to_le_bytes()));
    true
}

/// The root secret of this machine, a software key (ADR 0097 D3); `None`: no HTTPS, and the console says why. Drawn at the
/// very first call on a new disk, read once in a start.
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
    let Slot::Open(d) = slot() else {
        kprint!(" [ROOT] no secret: this machine has no usable disk\n");
        return None;
    };
    let part = match gpt::find(d, &ROOT_KIND) {
        Ok(Some(p)) if p.last() - p.first() + 1 >= 2 * (rootsecret::BLOCK / 512) as u64 => p,
        Ok(_) => {
            kprint!(" [ROOT] no secret: the disk has no partition for it (made by an older mkdisk.sh)\n");
            return None;
        }
        Err(why) => {
            kprint!(" [ROOT] no secret: {}\n", why);
            return None;
        }
    };
    unsafe { ROOT_FIRST = part.first() };
    if !d.open_writes(&part) {
        kprint!(" [ROOT] no secret: its partition cannot be written\n");
        return None;
    }
    static mut BLOCK: [u8; rootsecret::BLOCK] = [0; rootsecret::BLOCK];
    let block = unsafe { &mut *core::ptr::addr_of_mut!(BLOCK) };
    let mut secret = [0; rootsecret::SECRET];
    match rootsecret::open(&mut Place { d, first: part.first() }, random, block, &mut secret) {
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
fn beside() -> Option<Place<'static>> {
    root_secret()?;
    match slot() {
        Slot::Open(d) => Some(Place { d, first: unsafe { ROOT_FIRST } }),
        _ => None,
    }
}

/// The certificate that was kept last.
#[cfg(feature = "mctls")]
pub fn certificate(out: &mut [u8]) -> Option<&[u8]> {
    let mut block = [0; rootsecret::BLOCK];
    let c = rootsecret::certificate::load(&mut beside()?, &mut block)?;
    let to = out.get_mut(..c.len())?;
    to.copy_from_slice(c);
    Some(to)
}

/// Keeps it in the place of the last one. `false`: the last one is still there.
#[cfg(feature = "mctls")]
pub fn keep_certificate(certificate: &[u8]) -> bool {
    beside().is_some_and(|mut p| rootsecret::certificate::store(&mut p, certificate, &mut [0; rootsecret::BLOCK]))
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
    return write_gate(d) & ok & root_gate();
    #[cfg(not(feature = "scsigate"))]
    ok
}

/// `[P-scsi-write]` (feature `scsigate`, QEMU gate only): what one start writes and flushes, the next one finds. Only in a
/// partition of a type that nothing but the gate's own disk has.
#[cfg(feature = "scsigate")]
fn write_gate(d: &mut VirtioScsi) -> bool {
    const KIND: [u8; 16] = *b"HEQK-SCSI-GATE-1";
    const N: usize = 64 * 1024;
    static mut BUF: [u8; N] = [0; N];
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(BUF) };
    let Ok(Some(p)) = gpt::find(d, &KIND) else {
        kprint!(" [P-scsi-write] SKIP no gate partition\n");
        return true;
    };
    let Ok(Some(esp)) = gpt::find(d, &gpt::ESP) else { return false };
    let mut s = [0u8; 512];
    let mut bad = 0u32;
    // closed before it is opened; the boot partition cannot be opened
    bad += d.write(p.first(), &s).is_ok() as u32;
    bad += d.open_writes(&esp) as u32;
    bad += !d.open_writes(&p) as u32;
    for l in [0, 1, esp.first(), p.first() - 1, p.last() + 1] {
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
