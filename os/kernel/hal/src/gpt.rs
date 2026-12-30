// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The partition table of a cloud machine's disk (GPT), read only. Source: UEFI specification, chapter 5.
//!
//! Everything here comes from the disk and is checked before use: both checksums, the place of the table, and that a
//! partition lies in the range the table itself calls usable and on the disk. The first copy only: a table that does not
//! check out is an error and nothing is repaired. A [`Part`] can only come from a table that was checked, so whoever
//! holds one holds a range that is really a partition.

use crate::BlockDev;

/// Type of the EFI system partition, in the byte order of the disk.
pub const ESP: [u8; 16] = [0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b];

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
        return Err("no GPT");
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
