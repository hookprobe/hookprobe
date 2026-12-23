// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the engine writes to the device, counted; and changes held ([`Fs::keep_changes`]) against changes written
//! one path each.
//!
//! A change to the tree writes its path: six nodes in two copies, twelve blocks. On the CM5's eMMC a block write
//! takes about 4 ms (HomePods' `[P-stor-lat]`, 2026-12-21), so a one-block put took 52 ms, and 1 MiB uploaded in
//! 64 kB chunks wrote 549 blocks for its 256 of data. With changes held, the changes under one bottom node of the
//! tree share one path.
//!
//! Chunks are staged the way the command core stages them (`hsp-core`): a chunk of up to [`STAGE_STEP`] blocks in
//! one call, a larger one begun and then filled in steps.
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
        hashes.push(stage(&mut fs, i, &data));
        assert_eq!(hashes[usize::from(i)], hash(&data));
    }
    step(&mut fs, 2);
    while fs.commit_object_step(1, T, &hashes, b"manifest").unwrap().is_none() {}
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

/// Stage `data` as chunk `index` the way the command core does.
fn stage<D: BlockDev>(fs: &mut Fs<'_, D>, index: u16, data: &[u8]) -> [u8; 32] {
    if data.len() <= STAGE_STEP * BLOCK {
        return fs.stage_chunk(T, index, data).unwrap();
    }
    let mut up = fs.stage_begin(T, index, (data.len() / BLOCK) as u32).unwrap();
    let mut h = None;
    for part in data.chunks(STAGE_STEP * BLOCK) {
        h = fs.stage_part(&mut up, part).unwrap();
    }
    h.unwrap()
}

/// 16 MiB uploaded as chunks of `chunk` blocks and committed: the writes of the chunks, of the object's commit, and
/// of the commit.
fn upload(hold: bool, chunk: usize) -> [usize; 3] {
    const DATA: usize = 4096;
    let mut bitmap = vec![0u64; Space::words(2 * DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut changes = [Change::default(); 64];
    let mut fs = Fs::mount(Recorder::new(formatted(2 * DISK)), &mut bitmap, &mut node).unwrap();
    if hold {
        fs.keep_changes(&mut changes);
    }
    let hashes: Vec<[u8; 32]> = (0..DATA / chunk).map(|i| stage(&mut fs, i as u16, &vec![(i % 250) as u8 + 1; chunk * BLOCK])).collect();
    let staged = writes(fs.dev_mut());
    while fs.commit_object_step(1, T, &hashes, b"manifest").unwrap().is_none() {}
    let object = writes(fs.dev_mut());
    fs.commit().unwrap();
    [staged, object - staged, writes(fs.dev_mut()) - object]
}

/// What 16 MiB costs at each chunk size (128 blocks, 512 kB, is the size of HomePods' real-link rows of
/// 2026-12-23), and what is left: with small chunks the object's commit writes more than
/// three blocks for every chunk (a path for the staged entries it takes and one for its build block, each step of
/// eight chunks).
#[test]
fn an_upload_by_chunk_size() {
    for (chunk, before, held) in [(16, 8591, 4979), (64, 6123, 4455), (128, 5115, 4275), (1024, 4239, 4131)] {
        let (a, b) = (upload(false, chunk), upload(true, chunk));
        println!("16 MiB in chunks of {chunk} blocks: a path for every change {a:?}, held {b:?}");
        if !cfg!(feature = "hold") {
            assert_eq!(a.iter().sum::<usize>(), before, "chunks of {chunk} blocks");
        }
        assert_eq!(b.iter().sum::<usize>(), held, "chunks of {chunk} blocks, changes held");
    }
}

#[test]
fn changes_under_one_node_share_one_path() {
    let (each, held) = (counted(false), counted(true));
    println!("a path for every change: {each:?} = {}; held: {held:?} = {}", each.iter().sum::<usize>(), held.iter().sum::<usize>());
    if !cfg!(feature = "hold") {
        // A put is its block and a path; a commit is the root.
        assert_eq!((each[0], each[1]), (48 * 13, 1));
        assert_eq!(each[2] + each[3] + each[4], 549, "1 MiB in 64 kB chunks");
    }
    // 48 puts held 32 at a time: their blocks and two paths, the second in the commit.
    assert_eq!((held[0], held[1]), (48 + 12, 12 + 1));
    // 1 MiB: its 256 blocks, a record for each chunk in two copies (32), and the paths.
    let upload = held[2] + held[3] + held[4];
    assert_eq!(upload, 315, "writes for 256 blocks of data");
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

/// The fill of HomePods' `[P-stor-lat]`: 1,500 one-block puts with keys in order, a commit after every 48. The
/// memory holds 32 changes, so each batch of 48 writes a path when it is full and one at its commit, and a batch
/// that crosses into the next bottom node must not write a third: when the memory is full, the node the keys
/// have left goes, not the one in use. (With "the node with the most changes" four of the 31 commits wrote two
/// paths, 48 blocks more over the fill: seen on the CM5's eMMC, 2,336 writes against 2,288, 2026-12-23.)
#[test]
fn keys_in_order_write_two_paths_a_batch_across_tree_nodes() {
    const SMALL: usize = 4096;
    let mut bitmap = vec![0u64; Space::words(SMALL as u64)];
    let mut node = [0u8; BLOCK];
    let mut changes = [Change::default(); 64];
    let mut fs = Fs::mount(Recorder::new(formatted(SMALL)), &mut bitmap, &mut node).unwrap();
    fs.keep_changes(&mut changes);
    let mut commits = vec![];
    for k in 0..1500u64 {
        fs.put(k, &[(k as u8) | 1; BLOCK]).unwrap();
        if k % 48 == 47 {
            let w = writes(fs.dev_mut());
            fs.commit().unwrap();
            commits.push(writes(fs.dev_mut()) - w);
        }
    }
    fs.commit().unwrap();
    // Every commit: one path and the root.
    assert_eq!(commits, vec![13; 31]);
    // 1,500 blocks of data, 31 paths written when the memory was full, 32 commits.
    assert_eq!(writes(fs.dev_mut()), 1500 + 31 * 12 + 32 * 13);
    let mut b = [0u8; BLOCK];
    for k in 0..1500u64 {
        assert!(fs.get(k, &mut b).unwrap());
        assert_eq!(b, [(k as u8) | 1; BLOCK]);
    }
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
