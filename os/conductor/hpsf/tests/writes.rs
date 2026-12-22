// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the engine writes to the device, counted; and changes held ([`Fs::keep_changes`]) against changes written
//! one path each.
//!
//! A change to the tree writes its path: six nodes in two copies, twelve blocks. On the CM5's eMMC a block write
//! takes about 4 ms (HomePods' `[P-stor-lat]`, 2026-12-21), so a one-block put took 52 ms, and 1 MiB uploaded in
//! 64 kB chunks wrote 783 blocks for its 256 of data. With changes held, the changes under one bottom node of the
//! tree share one path.
use hpsf::object::{hash, STAGE_STEP};
use hpsf::sim::{Event, Ram, Recorder};
use hpsf::tree::Change;
use hpsf::{BlockDev, Fs, FsError, Space, BLOCK};

const DISK: usize = 16384;
const T: u32 = 7;

fn writes(r: &Recorder) -> usize {
    r.events.iter().filter(|e| matches!(e, Event::Write(..))).count()
}

fn formatted(blocks: usize) -> Ram {
    let mut d = Ram::new(blocks);
    Fs::format(&mut d).unwrap();
    d
}

/// The writes of: 48 one-block puts under one node, their commit, 1 MiB staged as 16 chunks of 64 kB, the object's
/// commit, and the commit of that.
fn counted(hold: bool) -> [usize; 5] {
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut changes = [Change::default(); 64];
    let mut fs = Fs::mount(Recorder::new(formatted(DISK)), &mut bitmap, &mut node).unwrap();
    if hold {
        fs.keep_changes(&mut changes);
    }
    let mut out = [0usize; 5];
    let mut at = 0;
    let mut step = |fs: &mut Fs<'_, Recorder>, i: usize| {
        let w = writes(fs.dev_mut());
        out[i] = w - at;
        at = w;
    };
    for k in 0..48u64 {
        fs.put(k, &[k as u8; BLOCK]).unwrap();
    }
    step(&mut fs, 0);
    fs.commit().unwrap();
    step(&mut fs, 1);
    let mut hashes = vec![];
    for i in 0..16u16 {
        let data = vec![i as u8 + 1; STAGE_STEP * BLOCK];
        let mut up = fs.stage_begin(T, i, STAGE_STEP as u32).unwrap();
        hashes.push(fs.stage_part(&mut up, &data).unwrap().unwrap());
        assert_eq!(hashes[usize::from(i)], hash(&data));
    }
    step(&mut fs, 2);
    fs.commit_object(1, T, &hashes, b"manifest").unwrap();
    step(&mut fs, 3);
    fs.commit().unwrap();
    step(&mut fs, 4);
    // What was written is what is read.
    let mut b = [0u8; BLOCK];
    for k in 0..48u64 {
        assert!(fs.get(k, &mut b).unwrap());
        assert_eq!(b, [k as u8; BLOCK]);
    }
    let mut chunk = vec![0u8; STAGE_STEP * BLOCK];
    for i in 0..16usize {
        assert_eq!(fs.read_chunk(1, i, &mut chunk).unwrap(), STAGE_STEP * BLOCK);
        assert_eq!(chunk, vec![i as u8 + 1; STAGE_STEP * BLOCK]);
    }
    out
}

#[test]
fn changes_under_one_node_share_one_path() {
    let (each, held) = (counted(false), counted(true));
    println!("a path for every change: {each:?} = {}; held: {held:?} = {}", each.iter().sum::<usize>(), held.iter().sum::<usize>());
    if !cfg!(feature = "hold") {
        // A put is its block and a path; a commit is the root.
        assert_eq!((each[0], each[1]), (48 * 13, 1));
        assert_eq!(each[2] + each[3] + each[4], 783, "1 MiB in 64 kB chunks");
    }
    // 48 puts held 32 at a time: their blocks and two paths, the second in the commit.
    assert_eq!((held[0], held[1]), (48 + 12, 12 + 1));
    // 1 MiB: its 256 blocks, two records for each chunk in two copies (64), and the paths: about half of before.
    let upload = held[2] + held[3] + held[4];
    assert!(upload <= 400, "{upload} writes for 256 blocks of data");
}

struct Rng(u64);
impl Rng {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

/// Keys under four bottom nodes, two of them far apart.
fn key(r: &mut Rng) -> u64 {
    [0, 128, 1 << 20, (1 << 39) | 256][r.next(4) as usize] + r.next(40)
}

#[test]
fn held_changes_read_as_changes_written() {
    for seed in 1..=20u64 {
        let mut r = Rng(seed);
        let (mut bits_a, mut bits_b) = (vec![0u64; Space::words(4096)], vec![0u64; Space::words(4096)]);
        let (mut node_a, mut node_b) = ([0u8; BLOCK], [0u8; BLOCK]);
        let mut changes = [Change::default(); 16];
        let mut a = Fs::mount(formatted(4096), &mut bits_a, &mut node_a).unwrap();
        let mut b = Fs::mount(Recorder::new(formatted(4096)), &mut bits_b, &mut node_b).unwrap();
        b.keep_changes(&mut changes);
        let (mut x, mut y) = ([0u8; BLOCK], [0u8; BLOCK]);
        for step in 0..600 {
            let before = writes(b.dev_mut());
            match r.next(20) {
                0..=9 => {
                    let (k, fill) = (key(&mut r), r.next(250) as u8 + 1);
                    assert_eq!(a.put(k, &[fill; BLOCK]), b.put(k, &[fill; BLOCK]));
                    // Never more than the block and one path, as before.
                    assert!(writes(b.dev_mut()) - before <= 13, "seed {seed} step {step}");
                }
                10..=12 => {
                    let k = key(&mut r);
                    assert_eq!(a.delete(k), b.delete(k));
                    assert!(writes(b.dev_mut()) - before <= 12, "seed {seed} step {step}");
                }
                13..=16 => {
                    let k = key(&mut r);
                    assert_eq!(a.get(k, &mut x), b.get(k, &mut y), "seed {seed} step {step}");
                    assert_eq!(x, y);
                    assert_eq!(writes(b.dev_mut()), before, "a get writes nothing");
                }
                17 => {
                    let (id, data) = (r.next(6), vec![r.next(250) as u8; 3 * BLOCK]);
                    let (ha, hb) = (a.stage_chunk(T, 0, &data).unwrap(), b.stage_chunk(T, 0, &data).unwrap());
                    assert_eq!(ha, hb);
                    assert_eq!(a.commit_object(id, T, &[ha], b"m"), b.commit_object(id, T, &[hb], b"m"));
                }
                18 => {
                    let (mut la, mut lb) = (vec![], vec![]);
                    a.list_objects(&mut |id| la.push(id)).unwrap();
                    b.list_objects(&mut |id| lb.push(id)).unwrap();
                    assert_eq!(la, lb, "seed {seed} step {step}");
                }
                _ => {
                    assert_eq!(a.commit(), b.commit());
                    if r.next(3) == 0 {
                        assert_eq!(a.reclaim(), b.reclaim());
                    }
                }
            }
        }
        assert_eq!(a.commit(), b.commit());
        assert_eq!(a.generation(), b.generation());
        // Opened again, without anything held, the two volumes hold the same.
        let (da, db) = (a.into_dev(), b.into_dev());
        let (mut bits_a, mut bits_b) = (vec![0u64; Space::words(4096)], vec![0u64; Space::words(4096)]);
        let mut a = Fs::mount(da, &mut bits_a, &mut node_a).unwrap();
        let mut b = Fs::mount(db, &mut bits_b, &mut node_b).unwrap();
        for base in [0u64, 128, 1 << 20, (1 << 39) | 256] {
            for k in base..base + 40 {
                assert_eq!(a.get(k, &mut x), b.get(k, &mut y));
                assert_eq!(x, y, "seed {seed} key {k}");
            }
        }
        for id in 0..6 {
            assert_eq!(a.object(id).unwrap().map(|o| (o.generation, o.merkle_root)), b.object(id).unwrap().map(|o| (o.generation, o.merkle_root)));
        }
        assert_eq!(a.space().count(), b.space().count(), "seed {seed}: the same blocks in use after a mount");
    }
}

#[test]
fn a_full_volume_says_so_at_the_change_and_still_commits() {
    const SMALL: usize = 200;
    let mut bitmap = vec![0u64; Space::words(SMALL as u64)];
    let mut node = [0u8; BLOCK];
    let mut changes = [Change::default(); 16];
    let mut fs = Fs::mount(formatted(SMALL), &mut bitmap, &mut node).unwrap();
    fs.keep_changes(&mut changes);
    let mut stored = 0u64;
    let full = loop {
        match fs.put(stored, &[stored as u8 + 1; BLOCK]) {
            Ok(()) => stored += 1,
            Err(e) => break e,
        }
        assert!(stored < SMALL as u64);
    };
    assert_eq!(full, FsError::Full);
    // Without a reclaim: a path for every change stores 13 or so.
    assert!(stored > 50, "{stored} blocks stored on a volume of {SMALL}");
    // What was accepted is committed without asking for a block more.
    fs.commit().unwrap();
    let mut b = [0u8; BLOCK];
    for k in 0..stored {
        assert!(fs.get(k, &mut b).unwrap());
        assert_eq!(b, [k as u8 + 1; BLOCK]);
    }
    // Room is made the usual way: a reclaim frees the paths no root names any more, then deletes free blocks.
    fs.reclaim().unwrap();
    for k in 0..stored / 2 {
        fs.delete(k).unwrap();
    }
    fs.commit().unwrap();
    for _ in 0..8 {
        fs.put(1 << 30, &[9; BLOCK]).unwrap();
        fs.commit().unwrap();
        fs.reclaim().unwrap();
    }
    fs.put(5, &[77; BLOCK]).unwrap();
    fs.commit().unwrap();
    let d = fs.into_dev();
    let mut bitmap = vec![0u64; Space::words(SMALL as u64)];
    let mut fs = Fs::mount(d, &mut bitmap, &mut node).unwrap();
    assert!(fs.get(5, &mut b).unwrap());
    assert_eq!(b, [77; BLOCK]);
    assert!(fs.get(stored - 1, &mut b).unwrap());
    assert_eq!(fs.dev_mut().blocks(), SMALL as u64);
}
