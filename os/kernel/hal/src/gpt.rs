// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The partition tables of a cloud machine's disks (GPT). Source: UEFI specification, chapter 5.
//!
//! Everything here comes from the disk and is checked before use: both checksums, the place of the table, and that a
//! partition lies in the range the table itself calls usable and on the disk. The first copy only: a table that does not
//! check out is an error and nothing is repaired. A [`Part`] can only come from a table that was checked, so whoever
//! holds one holds a range that is really a partition.
//!
//! [`Layout`] is the one table that heqk makes itself (ADR 0097 A1): once, on an empty data disk, on the owner's word. Here is
//! only what stands in its sectors and which disk counts as empty; who writes them is `scsi::Disk::lay_out`.

use crate::BlockDev;

/// Type of the EFI system partition, in the byte order of the disk.
pub const ESP: [u8; 16] = [0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b];

/// What only a data disk has. No image contains one of these types, so a disk with one holds what a machine has to keep.
pub const SECRET: [u8; 16] = *b"HEQK-ROOT-SECRET";
pub const PROGRAMS: [u8; 16] = *b"HEQK-PROGRAMS--1";
pub const RECORDS: [u8; 16] = *b"HEQK-RECORDS---1";

/// What [`find`] says when nothing stands where a table begins.
pub const NO_TABLE: &str = "no GPT";
/// The first bytes of the root secret's place once it is in use (crate `heqk-rootsecret`).
const IN_USE: &[u8; 8] = b"HEQKROOT";

/// The most entries read; 128 is what every tool writes.
const ENTRIES: u32 = 128;
const ENTRY: usize = 128;

/// One partition, both ends included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    kind: [u8; 16],
    id: [u8; 16],
    first: u64,
    last: u64,
}

impl Part {
    pub fn kind(&self) -> &[u8; 16] {
        &self.kind
    }
    /// Its own number, which no other partition has except one in a copy of this disk.
    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }
    pub fn first(&self) -> u64 {
        self.first
    }
    pub fn last(&self) -> u64 {
        self.last
    }
}

/// CRC-32 (IEEE), without a table: the partition table is 16 KiB, read once.
struct Crc(u32);
impl Crc {
    fn add(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u32::from(b);
            for _ in 0..8 {
                self.0 = (self.0 >> 1) ^ (0xedb8_8320 & (self.0 & 1).wrapping_neg());
            }
        }
    }
}

fn u32_at(s: &[u8; 512], at: usize) -> u32 {
    s.get(at..at + 4).and_then(|b| b.try_into().ok()).map_or(0, u32::from_le_bytes)
}
fn u64_at(s: &[u8], at: usize) -> u64 {
    s.get(at..at + 8).and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes)
}

/// The first partition of type `kind`. `Ok(None)`: a sound table without one. `Err`: no table, or one that does not check out.
pub fn find<D: BlockDev>(dev: &D, kind: &[u8; 16]) -> Result<Option<Part>, &'static str> {
    let mut s = [0u8; 512];
    dev.read_block(1, &mut s).map_err(|_| "the table cannot be read")?;
    if &s[..8] != b"EFI PART" || u32_at(&s, 8) != 0x0001_0000 {
        return Err(NO_TABLE);
    }
    let (size, sum) = (u32_at(&s, 12) as usize, u32_at(&s, 16));
    if !(92..=512).contains(&size) {
        return Err("the header has a wrong size");
    }
    s[16..20].fill(0);
    let mut c = Crc(!0);
    c.add(&s[..size]);
    if !c.0 != sum {
        return Err("the header's checksum is wrong");
    }
    let (first, last, table) = (u64_at(&s, 40), u64_at(&s, 48), u64_at(&s, 72));
    let (count, entry, table_sum) = (u32_at(&s, 80), u32_at(&s, 84), u32_at(&s, 88));
    if count == 0 || count > ENTRIES || entry as usize != ENTRY {
        return Err("a table of a size that is not read here");
    }
    let sectors = (u64::from(count) * ENTRY as u64).div_ceil(512);
    // header, then table, then the usable range, all on the disk
    if u64_at(&s, 24) != 1 || table < 2 || table.checked_add(sectors).is_none_or(|e| e > first) || first > last || last >= dev.block_count() {
        return Err("the header's ranges make no sense");
    }
    let (mut c, mut left, mut found) = (Crc(!0), count as usize * ENTRY, None);
    for i in 0..sectors {
        dev.read_block(table + i, &mut s).map_err(|_| "the table cannot be read")?;
        let used = &s[..left.min(512)];
        c.add(used);
        left -= used.len();
        for e in used.chunks_exact(ENTRY) {
            if found.is_none() && e[..16] == kind[..] {
                let mut id = [0; 16];
                id.copy_from_slice(&e[16..32]);
                found = Some(Part { kind: *kind, id, first: u64_at(e, 32), last: u64_at(e, 40) });
            }
        }
    }
    if !c.0 != table_sum {
        return Err("the table's checksum is wrong");
    }
    match found {
        Some(p) if p.first < first || p.last > last || p.first > p.last => Err("a partition outside the usable range"),
        p => Ok(p),
    }
}

/// Sectors of a MiB.
pub const MIB: u64 = 2048;
pub(crate) const PROGRAMS_MIB: u64 = 2048;
const RECORDS_MIB: u64 = 8192;
/// The smallest disk that is laid out: the table, the secret, programs, records, and room for the second table.
pub const SMALLEST_MIB: u64 = 1 + 1 + PROGRAMS_MIB + RECORDS_MIB + 1;

/// The table of a data disk: the root secret (1 MiB), programs (2 GiB), records (the rest). All of its numbers come from the
/// size and from one random number, the seed, which stands on the disk for everybody to read: **no secret may be made from it.**
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    sectors: u64,
    seed: [u8; 16],
}

impl Layout {
    /// `None`: the disk is too small.
    pub fn new(sectors: u64, mut seed: [u8; 16]) -> Option<Self> {
        // the form of a random GUID (version 4), so that no other tool takes offence
        seed[7] = (seed[7] & 0x0f) | 0x40;
        seed[8] = (seed[8] & 0x3f) | 0x80;
        (sectors / MIB >= SMALLEST_MIB).then_some(Layout { sectors, seed })
    }

    /// The sectors of the second table, in the order they are written. It comes first and is flushed: from then on the
    /// beginning of the disk can be made again from it.
    pub fn backup(&self) -> [u64; 2] {
        [self.sectors - 33, self.sectors - 1]
    }
    /// And of the first table. Its header is the last of all, because with it the disk counts as laid out.
    pub fn primary(&self) -> [u64; 3] {
        [0, 2, 1]
    }

    fn parts(&self) -> [([u8; 16], &'static str, u64, u64); 3] {
        let programs = 2 * MIB;
        let records = programs + PROGRAMS_MIB * MIB;
        [
            (SECRET, "heqk root secret", MIB, programs - 1),
            (PROGRAMS, "heqk programs", programs, records - 1),
            (RECORDS, "heqk records", records, (self.sectors / MIB - 1) * MIB - 1),
        ]
    }

    /// What belongs in this sector; zero in every one that is not in [`Self::backup`] or [`Self::primary`].
    pub fn sector(&self, lba: u64) -> [u8; 512] {
        let end = self.sectors - 1;
        match lba {
            0 => self.protective(),
            1 => self.header(1, end, 2),
            2 => self.entries(),
            _ if lba == end - 32 => self.entries(),
            _ if lba == end => self.header(end, 1, end - 32),
            _ => [0; 512],
        }
    }

    /// Sector 0 for tools that know only the old kind of table: one partition over the whole disk, of a type they leave alone.
    fn protective(&self) -> [u8; 512] {
        let mut s = [0; 512];
        s[446..458].copy_from_slice(&[0, 0, 2, 0, 0xee, 0xff, 0xff, 0xff, 1, 0, 0, 0]);
        s[458..462].copy_from_slice(&u32::try_from(self.sectors - 1).unwrap_or(u32::MAX).to_le_bytes());
        s[510..].copy_from_slice(&[0x55, 0xaa]);
        s
    }

    fn entries(&self) -> [u8; 512] {
        let mut s = [0; 512];
        for ((e, (kind, name, first, last)), n) in s.chunks_exact_mut(ENTRY).zip(self.parts()).zip(1u8..) {
            e[..16].copy_from_slice(&kind);
            e[16..32].copy_from_slice(&self.seed);
            e[31] ^= n; // the number of the disk itself is the seed
            e[32..40].copy_from_slice(&first.to_le_bytes());
            e[40..48].copy_from_slice(&last.to_le_bytes());
            for (to, letter) in e[56..].chunks_exact_mut(2).zip(name.bytes()) {
                to[0] = letter; // UTF-16
            }
        }
        s
    }

    fn header(&self, here: u64, other: u64, table: u64) -> [u8; 512] {
        let mut sum = Crc(!0);
        sum.add(&self.entries());
        (1..ENTRIES as usize * ENTRY / 512).for_each(|_| sum.add(&[0; 512]));
        let mut s = [0; 512];
        s[..8].copy_from_slice(b"EFI PART");
        for (at, v) in [(8, 0x0001_0000), (12, 92), (80, ENTRIES), (84, ENTRY as u32), (88, !sum.0)] {
            s[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        for (at, v) in [(24, here), (32, other), (40, 34), (48, self.sectors - 34), (72, table)] {
            s[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        s[56..72].copy_from_slice(&self.seed);
        let mut sum = Crc(!0);
        sum.add(&s[..92]);
        s[16..20].copy_from_slice(&(!sum.0).to_le_bytes());
        s
    }
}

/// Whether nobody uses this disk, so that it may be laid out. `Ok(Some(seed))`: a layout was begun and the power went; it is
/// finished with the seed that stands there.
///
/// Looked at are the first MiB, the place of the secret behind it, and the last MiB. Each sector there has to be all zero, or
/// exactly what the layout with this size and this seed writes. So a cut between any two writes is known again, and a
/// disk of somebody else, or one whose secret is still there, is not taken. A sector that does not read is not empty.
pub fn unused<D: BlockDev>(dev: &D) -> Result<Option<[u8; 16]>, &'static str> {
    const UNREADABLE: &str = "it does not read";
    let n = dev.block_count();
    if n / MIB < SMALLEST_MIB {
        return Err("it is too small");
    }
    let mut s = [0u8; 512];
    let mut seed = None;
    // where the seed stands in the two sectors that are written first
    for (lba, at, flip) in [(n - 33, 16, 1), (n - 1, 56, 0)] {
        dev.read_block(lba, &mut s).map_err(|_| UNREADABLE)?;
        if seed.is_none() && s != [0; 512] {
            let mut b = [0; 16];
            b.copy_from_slice(&s[at..at + 16]);
            b[15] ^= flip;
            seed = Some(b);
        }
    }
    let begun = seed.and_then(|s| Layout::new(n, s));
    let mut room = [0u8; 8 * 512];
    for lba in (0..2 * MIB).step_by(8).chain((n - MIB..n).step_by(8)) {
        dev.read_blocks(lba, &mut room).map_err(|_| UNREADABLE)?;
        for (b, at) in room.chunks_exact(512).zip(lba..) {
            if b.iter().any(|x| *x != 0) && begun.is_none_or(|l| l.sector(at)[..] != *b) {
                return Err("it is not empty");
            }
        }
    }
    Ok(seed)
}

/// Whether this may be a data disk whose first table is damaged. Nobody may take it for an empty or a foreign disk: the secret can
/// still be there, and with it the identity of the machine. It is one if
/// - a table stands there and does not check out, or does not read, or
/// - there is none, but the second table has one of our types, or the secret stands in its place.
///
/// Not if it is empty, or was begun and never used ([`unused`]).
pub fn damaged<D: BlockDev>(dev: &D) -> bool {
    let Err(why) = find(dev, &SECRET) else { return false };
    if unused(dev).is_ok() {
        return false;
    }
    let mut s = [0u8; 512];
    let n = dev.block_count();
    let ours = |s: &[u8; 512]| s.chunks_exact(ENTRY).any(|e| [SECRET, PROGRAMS, RECORDS].iter().any(|k| e[..16] == k[..]));
    why != NO_TABLE
        || (n > 33 && dev.read_block(n - 33, &mut s).map_or(true, |()| ours(&s)))
        || (n > MIB && dev.read_block(MIB, &mut s).map_or(true, |()| s.starts_with(IN_USE)))
}

#[cfg(test)]
#[path = "gpt_layout_tests.rs"]
mod layout_tests;

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;
    use super::*;
    use crate::BlockErr;
    use std::vec::Vec;

    pub(crate) struct Mem(pub Vec<u8>);
    impl BlockDev for Mem {
        fn block_count(&self) -> u64 {
            self.0.len() as u64 / 512
        }
        fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
            let at = lba as usize * 512;
            buf.copy_from_slice(self.0.get(at..at + 512).ok_or(BlockErr::OutOfRange)?);
            Ok(())
        }
    }
    fn crc(b: &[u8]) -> u32 {
        let mut c = Crc(!0);
        c.add(b);
        !c.0
    }
    /// Checksums again, after a change.
    pub(crate) fn seal(d: &mut [u8]) {
        let field = |d: &[u8], at: usize| u32::from_le_bytes(d[512 + at..516 + at].try_into().unwrap()) as usize;
        let table = field(d, 80).saturating_mul(128).min(d.len() - 1024);
        let t = crc(&d[1024..1024 + table]);
        d[512 + 88..512 + 92].copy_from_slice(&t.to_le_bytes());
        d[512 + 16..512 + 20].fill(0);
        let h = crc(&d[512..512 + field(d, 12).min(512)]);
        d[512 + 16..512 + 20].copy_from_slice(&h.to_le_bytes());
    }
    pub(crate) fn disk(sectors: u64, parts: &[([u8; 16], u64, u64)]) -> Vec<u8> {
        let mut d = std::vec![0u8; sectors as usize * 512];
        d[512..520].copy_from_slice(b"EFI PART");
        for (at, v) in [(8, 0x0001_0000u32), (12, 92), (80, 128), (84, 128)] {
            d[512 + at..516 + at].copy_from_slice(&v.to_le_bytes());
        }
        for (at, v) in [(24, 1u64), (32, sectors - 1), (40, 34), (48, sectors - 34), (72, 2)] {
            d[512 + at..520 + at].copy_from_slice(&v.to_le_bytes());
        }
        for (i, (k, a, b)) in parts.iter().enumerate() {
            let e = 1024 + i * 128;
            d[e..e + 16].copy_from_slice(k);
            d[e + 16..e + 32].fill(i as u8 + 0xa0);
            d[e + 32..e + 40].copy_from_slice(&a.to_le_bytes());
            d[e + 40..e + 48].copy_from_slice(&b.to_le_bytes());
        }
        seal(&mut d);
        d
    }

    #[test]
    fn finds_the_partition_and_refuses_every_damage() {
        assert_eq!(crc(b"123456789"), 0xcbf4_3926);
        let good = disk(200, &[([7; 16], 40, 49), (ESP, 50, 99), (ESP, 100, 120)]);
        let p = find(&Mem(good.clone()), &ESP).unwrap().unwrap();
        assert_eq!((p.first(), p.last(), p.kind(), p.id()), (50, 99, &ESP, &[0xa1; 16]));
        assert_eq!(find(&Mem(good.clone()), &[9; 16]), Ok(None));
        for at in (512..512 + 92).chain((1024..1024 + 128 * 128).step_by(61)) {
            let mut d = good.clone();
            d[at] ^= 1;
            assert!(find(&Mem(d), &ESP).is_err(), "byte {at}");
        }
        assert!(find(&Mem(good[..1024].to_vec()), &ESP).is_err());
        assert!(find(&Mem(Vec::new()), &ESP).is_err());
    }

    #[test]
    fn a_table_with_good_checksums_can_still_be_wrong() {
        for (a, b) in [(33, 99), (50, 167), (60, 59), (0, u64::MAX)] {
            assert!(find(&Mem(disk(200, &[(ESP, a, b)])), &ESP).is_err(), "{a}..{b}");
        }
        assert!(find(&Mem(disk(200, &[(ESP, 34, 166)])), &ESP).unwrap().is_some());
        // header fields: own place, usable range, table's place, number and size of the entries, header size
        for (at, v) in [(24, 2u64), (40, 33), (40, 167), (48, 200), (48, u64::MAX), (72, 1), (72, 3), (72, u64::MAX)] {
            let mut d = disk(200, &[(ESP, 50, 99)]);
            d[512 + at..520 + at].copy_from_slice(&v.to_le_bytes());
            seal(&mut d);
            assert!(find(&Mem(d), &ESP).is_err(), "{at} = {v}");
        }
        for (at, v) in [(80, 0u32), (80, 129), (80, u32::MAX), (84, 256), (84, 0), (12, 91), (12, 513), (12, u32::MAX), (8, 2)] {
            let mut d = disk(200, &[(ESP, 50, 99)]);
            d[512 + at..516 + at].copy_from_slice(&v.to_le_bytes());
            d[552] = 45; // room for a longer table before the usable range
            seal(&mut d);
            assert!(find(&Mem(d), &ESP).is_err(), "{at} = {v}");
        }
        // a header longer than 92 bytes is allowed, and is summed whole
        let mut d = disk(200, &[(ESP, 50, 99)]);
        d[524..528].copy_from_slice(&512u32.to_le_bytes());
        seal(&mut d);
        assert!(find(&Mem(d), &ESP).unwrap().is_some());
    }
}
