// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a program keeps: every write may be the last one before the power goes, and nobody reads another's block.
extern crate std;
use super::*;
use boot_abi::kdf::hmac_sha256_2;
use std::collections::BTreeMap;
use std::vec::Vec;

const AT: u64 = 40;
const A: [u8; 16] = *b"app-a\0\0\0\0\0\0\0\0\0\0\0";
const B: [u8; 16] = *b"app-b\0\0\0\0\0\0\0\0\0\0\0";

/// A disk whose power goes with write number `left`: that sector has neither content.
#[derive(Clone, Default)]
struct Disk {
    s: BTreeMap<u64, [u8; 512]>,
    left: Option<usize>,
    writes: usize,
    /// Every write, and `None` for a flush.
    log: Vec<Option<(u64, [u8; 512])>>,
}
impl Disk {
    /// What a disk with a write cache can have kept when the power goes at any moment after `first`: everything before the last
    /// flush, and any part of what came after it.
    fn after_a_cut(&self, first: &Disk) -> Vec<Disk> {
        let mut all = Vec::new();
        for end in 0..=self.log.len() {
            let safe = self.log[..end].iter().rposition(|e| e.is_none()).map_or(0, |k| k + 1);
            let open = end - safe;
            for pick in 0..5 {
                let mut d = Disk { s: first.s.clone(), ..Disk::default() };
                for (k, e) in self.log[..end].iter().enumerate() {
                    let n = k.wrapping_sub(safe);
                    let kept = k < safe || [false, n + 1 == open, n + 1 != open, n % 2 == 0, n % 2 == 1][pick];
                    if let (Some((l, b)), true) = (e, kept) {
                        d.s.insert(*l, *b);
                    }
                }
                all.push(d);
            }
        }
        all
    }
}
impl BlockDev for Disk {
    fn block_count(&self) -> u64 {
        AT + SECTORS
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        assert!((AT..AT + SECTORS).contains(&lba));
        *buf = self.s.get(&lba).copied().unwrap_or([0; 512]);
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        assert!((AT..AT + SECTORS).contains(&lba));
        let mut b = *buf;
        match &mut self.left {
            Some(0) => return Err(BlockErr::WriteRefused),
            Some(n) => {
                *n -= 1;
                if *n == 0 {
                    b[200..].fill(0xEE);
                }
            }
            None => {}
        }
        self.s.insert(lba, b);
        self.writes += 1;
        self.log.push(Some((lba, b)));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockErr> {
        self.log.push(None);
        Ok(())
    }
}

/// Not a real cipher: enough to see that key, name and every byte count.
struct Toy([u8; 32]);
impl Toy {
    fn mix(&self, nonce: &[u8], data: &mut [u8]) {
        for (k, part) in data.chunks_mut(32).enumerate() {
            let s = hmac_sha256_2(&self.0, nonce, &(k as u32).to_le_bytes());
            part.iter_mut().zip(s).for_each(|(b, s)| *b ^= s);
        }
    }
}
impl Seal for Toy {
    fn seal(&self, named: &[u8], page: &mut [u8; PAGE]) -> bool {
        let m = hmac_sha256_2(&self.0, named, &page[..DATA]);
        page[DATA..DATA + 32].copy_from_slice(&m);
        self.mix(&m, &mut page[..DATA]);
        true
    }
    fn open(&self, named: &[u8], page: &mut [u8; PAGE]) -> bool {
        let mut m = [0; 32];
        m.copy_from_slice(&page[DATA..DATA + 32]);
        self.mix(&m, &mut page[..DATA]);
        hmac_sha256_2(&self.0, named, &page[..DATA]) == m
    }
}

fn block(x: u8) -> [u8; PAGE] {
    let mut p = [0; PAGE];
    p[..DATA].iter_mut().enumerate().for_each(|(i, b)| *b = x ^ (i / 7) as u8);
    p
}
fn put(p: &Place, d: &mut Disk, key: &Toy, n: u32, x: u8) -> Result<(), BlockErr> {
    p.write(d, key, n, &mut block(x), &mut [0; PAGE])
}
fn get(p: &Place, d: &Disk, key: &Toy, n: u32) -> (Got, Vec<u8>) {
    let mut b = [0xAA; PAGE];
    let g = p.read(d, key, n, &mut b).unwrap();
    if g != Got::Data {
        assert_eq!(b, [0; PAGE], "nothing of it is left in the buffer");
    }
    (g, b[..DATA].to_vec())
}
fn is(p: &Place, d: &Disk, key: &Toy, n: u32, x: u8) -> bool {
    get(p, d, key, n) == (Got::Data, block(x)[..DATA].to_vec())
}

#[test]
fn a_block_comes_back_and_its_neighbours_stay_empty() {
    let (mut d, key) = (Disk::default(), Toy([1; 32]));
    let p = Place::new(AT, 0, &[9; 32], 12);
    assert_eq!(p.blocks(), 3);
    assert_eq!(get(&p, &d, &key, 1).0, Got::Empty);
    for x in 0..5 {
        put(&p, &mut d, &key, 1, x).unwrap();
        assert!(is(&p, &d, &key, 1, x));
    }
    assert_eq!((get(&p, &d, &key, 0).0, get(&p, &d, &key, 2).0), (Got::Empty, Got::Empty));
    // outside its right: no reading, no writing, not one sector
    let n = d.writes;
    for b in [3, 4096, u32::MAX] {
        assert_eq!(put(&p, &mut d, &key, b, 0), Err(BlockErr::OutOfRange));
        assert_eq!(p.read(&d, &key, b, &mut [0; PAGE]), Err(BlockErr::OutOfRange));
    }
    assert_eq!(d.writes, n);
    // nothing of the data stands on the disk in clear
    assert!(d.s.values().all(|s| !block(4)[..DATA].windows(16).any(|w| s.windows(16).any(|x| x == w))));
}

#[test]
fn the_rights_give_so_many_blocks() {
    assert_eq!([1, 4, 5, 64, 16 * 1024, 1 << 30].map(blocks), [1, 1, 2, 16, BLOCKS, BLOCKS]);
    // the last block of the last place ends with the area
    let p = Place::new(AT, 3, &[0; 32], 16 * 1024);
    assert_eq!(p.sector(BLOCKS - 1, 1).unwrap() + 8, AT + SECTORS);
    assert_eq!(Place::new(AT, 1, &[0; 32], 4).at, AT + AREA);
}

#[test]
fn a_power_cut_leaves_the_old_block_or_the_new_one() {
    let key = Toy([1; 32]);
    let p = Place::new(AT, 0, &[9; 32], 64);
    for before in 0..3u8 {
        let mut d = Disk::default();
        (1..=before).for_each(|x| put(&p, &mut d, &key, 5, x).unwrap());
        let mut last = 0;
        for left in 1.. {
            let mut c = Disk { left: Some(left), ..d.clone() };
            let done = put(&p, &mut c, &key, 5, 77);
            c.left = None;
            let old = if before == 0 { get(&p, &c, &key, 5).0 == Got::Empty } else { is(&p, &c, &key, 5, before) };
            assert!(old || is(&p, &c, &key, 5, 77), "{before} blocks before, cut at write {left}");
            // and it goes on from there
            put(&p, &mut c, &key, 5, 88).unwrap();
            assert!(is(&p, &c, &key, 5, 88));
            if done.is_ok() {
                assert!(is(&p, &c, &key, 5, 88) && left > 7);
                last = left;
                break;
            }
        }
        // the write after the last one needed: all of them were tried
        assert_eq!(last, 9 + (before == 2) as usize, "{before}");
    }
}

#[test]
fn a_disk_that_loses_what_it_kept_for_itself_has_the_old_block_or_the_new_one() {
    let key = Toy([1; 32]);
    let p = Place::new(AT, 0, &[9; 32], 64);
    for before in 0..3u8 {
        let mut first = Disk::default();
        (1..=before).for_each(|x| put(&p, &mut first, &key, 5, x).unwrap());
        let mut whole = Disk { log: Vec::new(), ..first.clone() };
        put(&p, &mut whole, &key, 5, 77).unwrap();
        let all = whole.after_a_cut(&first);
        for (k, d) in all.iter().enumerate() {
            let old = if before == 0 { get(&p, d, &key, 5).0 == Got::Empty } else { is(&p, d, &key, 5, before) };
            assert!(old || is(&p, d, &key, 5, 77), "{before} blocks before, state {k}");
        }
        assert!(is(&p, &all[all.len() - 5], &key, 5, 77), "{before}: what was called written is there");
    }
}

#[test]
fn every_changed_sector_is_noticed() {
    let key = Toy([1; 32]);
    let p = Place::new(AT, 0, &[9; 32], 64);
    let mut d = Disk::default();
    (1..=3).for_each(|x| put(&p, &mut d, &key, 0, x).unwrap());
    // version 3 is in copy 0, version 2 in copy 1
    for k in 0..8 {
        let mut c = d.clone();
        c.s.get_mut(&(p.sector(0, 0).unwrap() + k)).unwrap()[9] ^= 1;
        assert_eq!(get(&p, &c, &key, 0).0, Got::Damaged, "never the state before without a word, sector {k}");
        put(&p, &mut c, &key, 0, 9).unwrap();
        assert!(is(&p, &c, &key, 0, 9));
        let mut c = d.clone();
        c.s.get_mut(&(p.sector(0, 1).unwrap() + k)).unwrap()[9] ^= 1;
        assert!(is(&p, &c, &key, 0, 3), "the copy that does not count, sector {k}");
        // both
        c.s.get_mut(&(p.sector(0, 0).unwrap() + k)).unwrap()[9] ^= 1;
        assert_eq!(get(&p, &c, &key, 0).0, Got::Damaged);
        put(&p, &mut c, &key, 0, 9).unwrap();
        assert!(is(&p, &c, &key, 0, 9), "a write repairs it");
    }
}

#[test]
fn a_block_is_worth_nothing_in_another_place() {
    let (key, other) = (Toy([1; 32]), Toy([2; 32]));
    let p = Place::new(AT, 0, &[9; 32], 64);
    let mut d = Disk::default();
    put(&p, &mut d, &key, 0, 1).unwrap();
    // moved to another number, and the other program's key
    let mut c = d.clone();
    for k in 0..8 {
        let s = c.s[&(p.sector(0, 0).unwrap() + k)];
        c.s.insert(p.sector(1, 0).unwrap() + k, s);
    }
    assert_eq!(get(&p, &c, &key, 1).0, Got::Damaged);
    assert_eq!(get(&p, &d, &other, 0).0, Got::Damaged);
    // a program that comes later: the same place and other random bytes. It finds nothing, and can write.
    let q = Place::new(AT, 0, &[8; 32], 64);
    assert_eq!(get(&q, &d, &other, 0).0, Got::Empty);
    put(&q, &mut d, &other, 0, 5).unwrap();
    assert!(is(&q, &d, &other, 0, 5));
}

#[test]
fn gone_is_gone_and_a_new_start_has_new_random_bytes() {
    let mut d = Disk::default();
    assert_eq!((random(&d, AT, 1, &A), erase(&mut d, AT, 1), d.writes), (Ok(None), Ok(false), 0));
    begin(&mut d, AT, 1, &A, &[3; 32]).unwrap();
    assert_eq!((random(&d, AT, 1, &A), random(&d, AT, 1, &B), random(&d, AT, 0, &A)), (Ok(Some([3; 32])), Ok(None), Ok(None)));
    // one copy is enough
    for k in 0..2 {
        let mut c = d.clone();
        c.s.get_mut(&(AT + AREA + k)).unwrap()[30] ^= 1;
        assert_eq!(random(&c, AT, 1, &A), Ok(Some([3; 32])));
        c.s.get_mut(&(AT + AREA + 1 - k)).unwrap()[60] ^= 1;
        assert_eq!(random(&c, AT, 1, &A), Ok(None));
    }
    assert_eq!((erase(&mut d, AT, 1), random(&d, AT, 1, &A)), (Ok(true), Ok(None)));
    // a cut while the next program begins: its own bytes or none, never the other's
    begin(&mut d, AT, 1, &A, &[3; 32]).unwrap();
    for left in 1..3 {
        let mut c = Disk { left: Some(left), ..d.clone() };
        let _ = begin(&mut c, AT, 1, &B, &[4; 32]);
        c.left = None;
        assert!(matches!(random(&c, AT, 1, &B), Ok(None | Some([4, ..]))));
    }
}
