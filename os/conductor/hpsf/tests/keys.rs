// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The raw block table as a store of things with pages uses it: the next key, and a whole range gone at once.
use hpsf::sim::Ram;
use hpsf::{ledger, map, object, quota, tree::Change, Block, Fs, FsError, Space, BLOCK};
use std::collections::BTreeMap;

const DISK: usize = 4_096;
const END: u64 = (1 << object::TABLE_SHIFT) - quota::RESERVED;

/// 3,000 changes beside a plain table, with and without changes held, and with and without the ledger and the map.
#[test]
fn the_next_key_and_a_range() {
    for (held, follows) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut disk = Ram::new(DISK);
        Fs::format(&mut disk).unwrap();
        let (mut bits, mut node) = (vec![0u64; Space::words(DISK as u64)], [0u8; BLOCK]);
        let (mut events, mut dead, mut scratch) = (vec![ledger::Event::default(); 4_096], vec![ledger::Dead::default(); 4_096], [[0u8; BLOCK]; 3]);
        let (mut leaves, mut bufs) = (vec![0u64; map::words(DISK as u64)], vec![[0u8; BLOCK]; map::buffers(DISK as u64)]);
        let mut changes = [Change::default(); 64];
        let mut fs = Fs::mount(disk, &mut bits, &mut node).unwrap();
        if held {
            fs.keep_changes(&mut changes);
        }
        if follows {
            fs.keep_ledger(&mut events, &mut dead, &mut scratch);
            fs.keep_map(&mut leaves, &mut bufs).unwrap();
        }
        let mut plain = BTreeMap::<u64, u8>::new();
        let mut r = 11_u64;
        let mut below = |n: u64| {
            r = r.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (r >> 33) % n
        };
        // things of 32,768 keys, the last ones just below the end
        let at = |thing: u64, page: u64| if thing < 6 { thing * 32_768 + page } else { END - 64 + page };
        let (mut out, mut gone): (Block, usize) = ([0; BLOCK], 0);
        for i in 0..3_000_u32 {
            if fs.space().free() < 1_000 {
                // a block is free when no root of the ring names it any more
                (0..8).for_each(|_| {
                    fs.put(0, &[9; BLOCK]).unwrap();
                    fs.commit().unwrap();
                });
                plain.insert(0, 9);
                fs.reclaim().unwrap();
            }
            match below(12) {
                0..=6 => {
                    let (k, x) = (at(below(7), below(64)), i as u8);
                    fs.put(k, &[x; BLOCK]).unwrap();
                    plain.insert(k, x);
                }
                7 => {
                    let lo = at(below(7), below(64));
                    let hi = if below(2) == 0 { (lo + below(70)).min(END) } else { END - below(64) };
                    fs.delete_keys(lo, hi).unwrap();
                    let n = plain.len();
                    plain.retain(|k, _| *k < lo || *k >= hi);
                    gone += n - plain.len();
                }
                8 => fs.commit().unwrap(),
                _ => {
                    let from = at(below(7), below(64));
                    assert_eq!(fs.next_key(from).unwrap(), plain.range(from..).next().map(|(k, _)| *k));
                }
            }
        }
        assert!(gone > 500, "{gone}");
        let walk = |fs: &mut Fs<'_, Ram>, out: &mut Block| {
            let (mut from, mut all) = (0, BTreeMap::new());
            while let Some(k) = fs.next_key(from).unwrap() {
                assert!(fs.get(k, out).unwrap() && out.iter().all(|b| *b == out[0]));
                all.insert(k, out[0]);
                from = k + 1;
            }
            all
        };
        assert_eq!(walk(&mut fs, &mut out), plain);
        // the ends
        assert_eq!((fs.next_key(END), fs.next_key(u64::MAX)), (Ok(None), Ok(None)));
        assert_eq!((fs.delete_keys(0, END + 1), fs.delete_keys(0, u64::MAX)), (Err(FsError::Key), Err(FsError::Key)));
        assert_eq!((fs.delete_keys(9, 9), fs.delete_keys(9, 3)), (Ok(()), Ok(())));
        // objects, snapshots and the engine's own keys are never seen and never go
        let hash = fs.stage_chunk(1, 0, &[5; BLOCK]).unwrap();
        fs.commit_object(3, 1, &[hash], b"m").unwrap();
        assert_eq!(walk(&mut fs, &mut out), plain);
        fs.delete_keys(0, END).unwrap();
        assert!(fs.object(3).unwrap().is_some() && fs.next_key(0) == Ok(None));
        fs.delete_object(3).unwrap();
        fs.commit().unwrap();
        // everything went: after the volume took its blocks back, what is left does not grow with what was there
        for _ in 0..8 {
            fs.put(1, &[1; BLOCK]).unwrap();
            fs.commit().unwrap();
        }
        fs.reclaim().unwrap();
        assert!(fs.space().free() > DISK as u64 - 200, "held {held}, follows {follows}: {} free", fs.space().free());
    }
}

/// What was not committed is not there after a start: a range that went comes back.
#[test]
fn a_range_goes_with_its_commit() {
    for held in [false, true] {
        let mut disk = Ram::new(DISK);
        Fs::format(&mut disk).unwrap();
        for commit in [false, true] {
            let (mut bits, mut node, mut changes) = (vec![0u64; Space::words(DISK as u64)], [0u8; BLOCK], [Change::default(); 64]);
            let mut fs = Fs::mount(disk.clone(), &mut bits, &mut node).unwrap();
            if held {
                fs.keep_changes(&mut changes);
            }
            (0..300).for_each(|k| fs.put(k * 3, &[1; BLOCK]).unwrap());
            fs.commit().unwrap();
            fs.delete_keys(10, 800).unwrap();
            assert_eq!(fs.next_key(10), Ok(Some(801)));
            if commit {
                fs.commit().unwrap();
            }
            let after = fs.into_dev();
            let (mut bits, mut node) = (vec![0u64; Space::words(DISK as u64)], [0u8; BLOCK]);
            let mut fs = Fs::mount(after, &mut bits, &mut node).unwrap();
            assert_eq!(fs.next_key(10), Ok(Some(if commit { 801 } else { 12 })));
        }
    }
}
