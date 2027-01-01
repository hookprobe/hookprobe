// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The table that heqk makes itself (ADR 0097 A1). That another tool reads it too is checked by tools/oci-a1/cert-gate.sh.
extern crate std;
use super::*;
use crate::BlockErr;
use std::collections::BTreeMap;
use std::vec::Vec;

const SEED: [u8; 16] = [0xab; 16];
const SMALL: u64 = SMALLEST_MIB * MIB;

/// A large disk with few sectors that are not zero, and one that does not read.
#[derive(Clone)]
struct Sparse(u64, BTreeMap<u64, [u8; 512]>, Option<u64>);
impl BlockDev for Sparse {
    fn block_count(&self) -> u64 {
        self.0
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        if lba >= self.0 || Some(lba) == self.2 {
            return Err(BlockErr::Io);
        }
        *buf = self.1.get(&lba).copied().unwrap_or([0; 512]);
        Ok(())
    }
}
fn empty(n: u64) -> Sparse {
    Sparse(n, BTreeMap::new(), None)
}
fn all(l: &Layout) -> Vec<u64> {
    l.backup().into_iter().chain(l.primary()).collect()
}
fn laid(n: u64) -> Sparse {
    let l = Layout::new(n, SEED).unwrap();
    Sparse(n, all(&l).into_iter().map(|at| (at, l.sector(at))).collect(), None)
}

#[test]
fn our_own_reader_finds_the_three_partitions() {
    for n in [SMALL, SMALL + 1, SMALL + MIB - 1, 51200 * MIB, 51200 * MIB + 77, u64::from(u32::MAX) + 5, 64 << 31] {
        let d = laid(n);
        let p = [SECRET, PROGRAMS, RECORDS].map(|k| find(&d, &k).unwrap().unwrap());
        assert_eq!((p[0].first(), p[0].last(), p[1].first()), (MIB, 2 * MIB - 1, 2 * MIB));
        assert_eq!((p[1].last() + 1 - p[1].first(), p[2].first()), (2048 * MIB, p[1].last() + 1));
        assert!(p[2].last() + 1 - p[2].first() >= 8192 * MIB && p[2].last() < n - MIB && n - p[2].last() <= 2 * MIB, "{n}");
        assert!(p.iter().all(|p| p.first() % MIB == 0 && (p.last() + 1) % MIB == 0));
        assert!(p[0].id() != p[1].id() && p[1].id() != p[2].id() && p[0].id() != p[2].id());
        assert_eq!(find(&d, &ESP), Ok(None), "nothing to start from");
        // the second table says the same, from its own place: put where the first one stands, it is refused only for that
        let h = d.1[&(n - 1)];
        assert_eq!((u64_at(&h, 24), u64_at(&h, 32), u64_at(&h, 72)), (n - 1, 1, n - 33));
        assert_eq!((&h[56..72], &h[88..92]), (&d.1[&1][56..72], &d.1[&1][88..92]));
        let mut c = h;
        c[16..20].fill(0);
        let mut sum = Crc(!0);
        sum.add(&c[..92]);
        assert_eq!(h[16..20], (!sum.0).to_le_bytes());
    }
    assert_eq!(laid(SMALL).1.len(), 5);
    assert_eq!(laid(SMALL).1[&0][458..462], (SMALL as u32 - 1).to_le_bytes());
    assert_eq!(laid(64 << 31).1[&0][458..462], [0xff; 4]);
}

#[test]
fn a_disk_that_is_too_small_gets_none() {
    for n in [0, 1, 33, 2048, SMALL - 1] {
        assert!(Layout::new(n, SEED).is_none() && unused(&empty(n)).is_err(), "{n}");
    }
}

/// Every set of the sectors may have reached the disk, as long as the second table is whole before the first one is begun.
#[test]
fn a_cut_at_any_point_is_known_again() {
    let (l, d) = (Layout::new(SMALL, SEED).unwrap(), laid(SMALL));
    assert_eq!(unused(&empty(SMALL)), Ok(None));
    for (whole, part) in [(&[][..], &l.backup()[..]), (&l.backup()[..], &l.primary()[..])] {
        for set in 0..1u32 << part.len() {
            let mut cut = empty(SMALL);
            for at in whole.iter().chain(part.iter().enumerate().filter(|(i, _)| set >> i & 1 == 1).map(|(_, at)| at)) {
                cut.1.insert(*at, d.1[at]);
            }
            if cut.1.is_empty() {
                continue;
            }
            let seed = unused(&cut).unwrap().expect("a seed");
            assert_eq!(Layout::new(SMALL, seed), Some(l), "{whole:?} {part:?} {set:b}");
        }
    }
}

#[test]
fn nothing_else_counts_as_empty() {
    let d = laid(SMALL);
    // one byte anywhere at the beginning, in the place of the secret, or at the end: on an empty disk and on a begun one
    for at in [0, 1, 2, 3, 33, 34, 2047, 2048, 2056, 4095, SMALL - 2048, SMALL - 34, SMALL - 33, SMALL - 32, SMALL - 2, SMALL - 1] {
        for (mut d, byte) in [(empty(SMALL), 0), (empty(SMALL), 511), (d.clone(), 40), (d.clone(), 511)] {
            d.1.entry(at).or_insert([0; 512])[byte] ^= 1;
            assert_eq!(unused(&d), Err("it is not empty"), "sector {at}, byte {byte}");
            d.2 = Some(at);
            assert_eq!(unused(&d), Err("it does not read"), "sector {at}");
        }
    }
    // a sector of which only a part was written
    let mut torn = empty(SMALL);
    let mut s = d.1[&(SMALL - 33)];
    s[256..].fill(0);
    torn.1.insert(SMALL - 33, s);
    assert!(unused(&torn).is_err());
    // tables of two layouts, and the table of a disk with another size
    let other = Layout::new(SMALL, [0x11; 16]).unwrap();
    let mut two = d.clone();
    two.1.insert(SMALL - 1, other.sector(SMALL - 1));
    assert!(unused(&two).is_err());
    let mut moved = empty(SMALL + MIB);
    moved.1.insert(SMALL + MIB - 33, d.1[&(SMALL - 33)]);
    moved.1.insert(SMALL + MIB - 1, d.1[&(SMALL - 1)]);
    assert!(unused(&moved).is_err());
    // what is behind the place of the secret is not read: the last sector before it is, the first one after it is not
    let mut far = empty(SMALL);
    far.1.insert(4096, [1; 512]);
    assert_eq!(unused(&far), Ok(None));
}

/// A disk in use whose table is gone in some way is never called empty, and never called a stranger.
#[test]
fn a_damaged_data_disk_is_known() {
    let mut used = laid(SMALL);
    assert!(!damaged(&used), "a sound one");
    used.1.insert(MIB, {
        let mut s = [0; 512];
        s[..8].copy_from_slice(b"HEQKROOT");
        s[20] = 7;
        s
    });
    assert!(!damaged(&used), "a sound one in use");
    let without = |gone: &[u64]| {
        let mut d = used.clone();
        d.1.retain(|at, _| !gone.contains(at));
        d
    };
    // the header of the first table: zero, or one bit
    let mut bit = used.clone();
    bit.1.get_mut(&1).unwrap()[60] ^= 1;
    for d in [without(&[1]), bit, without(&[2]), without(&[0, 1, 2]), without(&[1, SMALL - 1]), without(&[0, 1, 2, SMALL - 33, SMALL - 1])] {
        assert!(damaged(&d) && unused(&d).is_err());
    }
    // the second table alone speaks for it, also when the secret's place is another
    let mut moved = without(&[1]);
    moved.1.insert(MIB, [1; 512]);
    assert!(damaged(&moved));
    // and a disk that does not read there
    for at in [1, SMALL - 33, MIB] {
        let mut d = without(&[1]);
        d.2 = Some(at);
        assert!(damaged(&d), "sector {at} does not read");
    }
    // empty, begun and not used, and somebody else's: none of ours
    assert!(!damaged(&empty(SMALL)) && !damaged(&empty(34)) && !damaged(&empty(MIB)));
    let l = Layout::new(SMALL, SEED).unwrap();
    let only = |which: &[u64]| Sparse(SMALL, which.iter().map(|at| (*at, l.sector(*at))).collect(), None);
    for n in 1..5 {
        assert!(!damaged(&only(&all(&l)[..n])), "{n}");
    }
    // the disk may write the sectors of one table in any order: the header without what it speaks of
    let early = only(&[SMALL - 33, SMALL - 1, 1]);
    assert!(!damaged(&early) && unused(&early).is_ok());
    let mut foreign = empty(SMALL);
    foreign.1.insert(2, [0x53; 512]);
    assert!(!damaged(&foreign) && unused(&foreign).is_err());
}
