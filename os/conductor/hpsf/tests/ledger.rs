// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The allocation ledger against the full walk (`docs/storage/allocation-at-scale.md`, option 1).
//!
//! The oracle: after every reclaim, a fresh mount of the same device (a full walk of every root in the ring) is
//! the truth. The ledger's map must keep every block the walk keeps (never free what a root names), and once the
//! ring has moved past everything that died, keep nothing more.
use hpsf::ledger::{Dead, Event};
use hpsf::object::INLINE_CHUNKS;
use hpsf::sim::Ram;
use hpsf::{BlockDev, Fs, Space, BLOCK};

const DISK: usize = 8192;
const CB: usize = 2;

/// A small deterministic generator (the same run every time).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn block(fill: u64) -> [u8; BLOCK] {
    let mut b = [0u8; BLOCK];
    for (i, x) in b.iter_mut().enumerate() {
        *x = (fill as u8).wrapping_mul(31).wrapping_add((i % 251) as u8);
    }
    b
}

fn chunk(fill: u64) -> Vec<u8> {
    (0..CB * BLOCK).map(|i| (fill as u8).wrapping_mul(17).wrapping_add((i % 241) as u8)).collect()
}

/// What a full walk of the device's ring keeps, per block.
fn walked(dev: &Ram) -> Vec<bool> {
    let mut bitmap = vec![0u64; Space::words(dev.blocks())];
    let mut node = [0u8; BLOCK];
    let fs = Fs::mount(dev.clone(), &mut bitmap, &mut node).expect("mounts");
    (0..dev.blocks()).map(|b| fs.space().used(b)).collect()
}

/// Compare the store's map with a full walk: (blocks the walk keeps that the store would hand out, blocks the
/// store keeps that the walk frees).
fn compare(fs: &mut Fs<'_, Ram>) -> (u64, u64) {
    let truth = walked(fs.dev_mut());
    let (mut unsafe_, mut leaked) = (0, 0);
    for (b, keep) in truth.iter().enumerate() {
        let kept = fs.space().used(b as u64);
        if *keep && !kept {
            unsafe_ += 1;
        }
        if kept && !*keep {
            leaked += 1;
        }
    }
    (unsafe_, leaked)
}

fn upload(fs: &mut Fs<'_, Ram>, id: u64, transfer: u32, fills: &[u64]) {
    let hashes: Vec<[u8; 32]> = fills.iter().enumerate().map(|(i, f)| fs.stage_chunk(transfer, i as u16, &chunk(*f)).unwrap()).collect();
    fs.commit_object(id, transfer, &hashes, b"manifest").unwrap();
}

/// One random change: raw blocks, objects small and large, deletes, abandoned transfers.
fn change(fs: &mut Fs<'_, Ram>, rng: &mut Rng, transfer: &mut u32) {
    match rng.below(10) {
        0..=2 => fs.put(rng.below(64), &block(rng.next())).unwrap(),
        3 => fs.delete(rng.below(64)).unwrap(),
        4..=5 => {
            *transfer += 1;
            let n = 1 + rng.below(4) as usize;
            let fills: Vec<u64> = (0..n).map(|_| rng.next()).collect();
            upload(fs, rng.below(16), *transfer, &fills);
        }
        6 => {
            // Large enough for extent lists.
            *transfer += 1;
            let n = INLINE_CHUNKS + 1 + rng.below(40) as usize;
            let fills: Vec<u64> = (0..n).map(|_| rng.next()).collect();
            upload(fs, 100 + rng.below(4), *transfer, &fills);
        }
        7 => {
            let _ = fs.delete_object(rng.below(16));
        }
        8 => {
            *transfer += 1;
            for i in 0..1 + rng.below(3) as u16 {
                fs.stage_chunk(*transfer, i, &chunk(rng.next())).unwrap();
            }
            fs.abandon_transfer(*transfer, 3).unwrap();
        }
        _ => {
            let _ = fs.delete_object(100 + rng.below(4));
        }
    }
}

#[test]
fn the_ledger_never_frees_what_a_root_names_and_frees_all_the_walk_does_once_the_ring_moves_on() {
    let mut dev = Ram::new(DISK);
    Fs::format(&mut dev).unwrap();
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut events = vec![Event::default(); 4096];
    let mut dead = vec![Dead::default(); 4096];
    let mut scratch = [[0u8; BLOCK]; 3];
    let mut fs = Fs::mount(dev, &mut bitmap, &mut node).unwrap();
    fs.keep_ledger(&mut events, &mut dead, &mut scratch);
    let (mut rng, mut transfer) = (Rng(0x9e37_79b9_7f4a_7c15), 0u32);
    let (mut reclaims, mut incremental, mut max_leak) = (0, 0, 0);
    for round in 0..400 {
        for _ in 0..1 + rng.below(4) {
            change(&mut fs, &mut rng, &mut transfer);
        }
        fs.commit().unwrap();
        if round % 2 == 0 {
            let on = fs.space().ledger_valid();
            fs.reclaim().unwrap();
            reclaims += 1;
            incremental += usize::from(on && fs.space().ledger_valid());
            let (unsafe_, leaked) = compare(&mut fs);
            max_leak = max_leak.max(leaked);
            assert_eq!(unsafe_, 0, "round {round}: the store would hand out blocks a root names");
        }
    }
    // Let the ring move past every death: commits that change one raw key, each followed by a reclaim.
    for i in 0..12 {
        fs.put(1000 + i, &block(i)).unwrap();
        fs.commit().unwrap();
        fs.reclaim().unwrap();
    }
    let (unsafe_, leaked) = compare(&mut fs);
    assert_eq!(unsafe_, 0);
    assert_eq!(leaked, 0, "once the ring moved on the ledger frees all the walk does");
    assert!(fs.space().ledger_valid());
    println!("ledger oracle: {incremental} of {reclaims} reclaims freed without walking; at most {max_leak} blocks kept that a walk frees");
    assert!(incremental * 10 >= reclaims * 9, "reclaims freed without walking: {incremental} of {reclaims}");
}

#[test]
fn a_snapshot_turns_the_ledger_off_until_none_is_left() {
    let mut dev = Ram::new(DISK);
    Fs::format(&mut dev).unwrap();
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut events = vec![Event::default(); 1024];
    let mut dead = vec![Dead::default(); 1024];
    let mut scratch = [[0u8; BLOCK]; 3];
    let mut fs = Fs::mount(dev, &mut bitmap, &mut node).unwrap();
    fs.keep_ledger(&mut events, &mut dead, &mut scratch);
    upload(&mut fs, 1, 1, &[1, 2]);
    fs.reclaim().unwrap();
    assert!(fs.space().ledger_valid());
    fs.create_snapshot(0, 0, b"s").unwrap();
    assert!(!fs.space().ledger_valid());
    fs.delete_object(1).unwrap();
    fs.reclaim().unwrap();
    assert!(!fs.space().ledger_valid(), "a walk that meets a snapshot leaves it off");
    assert_eq!(compare(&mut fs).0, 0);
    fs.delete_snapshot(0, 0).unwrap();
    fs.reclaim().unwrap();
    // The ring still holds the snapshot's roots: off until a walk finds none.
    for i in 0..10 {
        fs.put(i, &block(i)).unwrap();
        fs.commit().unwrap();
        fs.reclaim().unwrap();
        assert_eq!(compare(&mut fs).0, 0);
    }
    assert!(fs.space().ledger_valid());
    for i in 0..12 {
        fs.put(i, &block(i + 50)).unwrap();
        fs.commit().unwrap();
        fs.reclaim().unwrap();
    }
    assert_eq!(compare(&mut fs), (0, 0));
}

#[test]
fn a_small_ledger_runs_out_and_falls_back_to_the_walk() {
    let mut dev = Ram::new(DISK);
    Fs::format(&mut dev).unwrap();
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut events = vec![Event::default(); 16];
    let mut dead = vec![Dead::default(); 8];
    let mut scratch = [[0u8; BLOCK]; 3];
    let mut fs = Fs::mount(dev, &mut bitmap, &mut node).unwrap();
    fs.keep_ledger(&mut events, &mut dead, &mut scratch);
    let (mut rng, mut transfer) = (Rng(7), 0u32);
    for _ in 0..60 {
        change(&mut fs, &mut rng, &mut transfer);
        fs.commit().unwrap();
        fs.reclaim().unwrap();
        assert_eq!(compare(&mut fs).0, 0);
    }
}
