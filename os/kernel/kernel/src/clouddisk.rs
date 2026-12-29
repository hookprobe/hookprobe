// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The disk of a cloud machine (Oracle A1, virtio-scsi): opened once, read only. What Mission Control reads from the boot
//! partition of a CM5 (`OWNER.TXT`, `MCTLS.CRT`) it reads here from the machine's EFI partition.
//!
//! **Not decided here:** where the root secret, the records and the website live. The driver can write one opened partition
//! (`p15-write`), and nothing in a cloud image does. This disk is on purpose not what `VirtioBlk::open()` gives: the
//! self-tests behind `p15-write` write from sector 8192 on, which is inside the boot partition here.

use arch_aarch64::virtio_scsi::VirtioScsi;
use hal::{gpt, BlockDev};

enum Slot {
    New,
    Open(VirtioScsi),
    None(&'static str),
}
/// Core 0 only, as the other device slots of the boot path.
static mut SLOT: Slot = Slot::New;

fn slot() -> &'static mut Slot {
    let s = unsafe { &mut *core::ptr::addr_of_mut!(SLOT) };
    if let Slot::New = s {
        // the first disk with a sound table and an EFI partition; units come in rising order, the boot volume first
        *s = match VirtioScsi::open(|d| matches!(gpt::find(d, &gpt::ESP), Ok(Some(_)))) {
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
    return ok & write_gate(d);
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
