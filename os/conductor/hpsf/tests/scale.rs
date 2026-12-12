// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the allocation state costs as a volume grows (spec section 12, "the allocation state at scale").
//!
//! Mount and reclaim rebuild the map of blocks in use by walking every tree the ring's roots name. This measures
//! that walk: blocks read and time, against the number of objects and chunks, on a device that says it holds
//! 2 TiB. Only metadata takes memory here (chunk contents are shared), so the figures are the walk's, not the data's.
use hpsf::{Block, BlockDev, Fs, IoError, Space, BLOCK};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Instant;

/// 2 TiB of 4 KiB blocks.
const TIB2: u64 = 1 << 29;
const T: u32 = 5;

/// A sparse disk: blocks never written read as zeros; equal contents share memory. It counts reads and writes.
struct Sparse {
    blocks: u64,
    map: HashMap<u64, Rc<Block>>,
    interned: HashMap<[u8; 32], Rc<Block>>,
    reads: u64,
    writes: u64,
}

impl Sparse {
    fn new(blocks: u64) -> Self {
        Self { blocks, map: HashMap::new(), interned: HashMap::new(), reads: 0, writes: 0 }
    }
}

impl BlockDev for Sparse {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError> {
        if n >= self.blocks {
            return Err(IoError::Range);
        }
        self.reads += 1;
        *out = self.map.get(&n).map_or([0u8; BLOCK], |b| **b);
        Ok(())
    }
    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError> {
        if n >= self.blocks {
            return Err(IoError::Range);
        }
        self.writes += 1;
        let key = hpsf::object::hash(data);
        let b = self.interned.entry(key).or_insert_with(|| Rc::new(*data)).clone();
        self.map.insert(n, b);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// One chunk's contents: the same for every chunk, so the disk holds it once.
fn chunk(blocks: usize) -> Vec<u8> {
    (0..blocks * BLOCK).map(|i| (i % 251) as u8).collect()
}

/// A volume with `objects` objects of `chunks` chunks each (every chunk `blocks` blocks), committed and reclaimed
/// as clients would go. Then: (blocks read, ms) for a mount, and for a reclaim after one more object.
fn measure(objects: usize, chunks: usize, blocks: usize) -> (u64, u128, u64, u128, usize) {
    let mut d = Sparse::new(TIB2);
    Fs::format(&mut d).unwrap();
    let data = chunk(blocks);
    let mut bitmap = vec![0u64; Space::words(TIB2)];
    let mut node = [0u8; BLOCK];
    {
        let mut fs = Fs::mount(&mut d, &mut bitmap, &mut node).unwrap();
        for id in 0..objects as u64 {
            let hashes: Vec<_> = (0..chunks).map(|i| fs.stage_chunk(T, i as u16, &data).unwrap()).collect();
            fs.commit_object(id + 1, T, &hashes, b"manifest").unwrap();
            if id % 256 == 255 {
                fs.commit().unwrap();
                fs.reclaim().unwrap();
            }
        }
        fs.commit().unwrap();
        fs.reclaim().unwrap();
    }
    let metadata = d.interned.len();
    // A mount: the walk of every tree the ring names.
    d.reads = 0;
    let t = Instant::now();
    let mut fs = Fs::mount(&mut d, &mut bitmap, &mut node).unwrap();
    let mount_ms = t.elapsed().as_millis();
    let mount_reads = fs_reads(&mut fs);
    // A reclaim after one small change: the same walk again.
    fs.put(1, &[7u8; BLOCK]).unwrap();
    fs.commit().unwrap();
    let r0 = fs_reads(&mut fs);
    let t = Instant::now();
    fs.reclaim().unwrap();
    let reclaim_ms = t.elapsed().as_millis();
    let reclaim_reads = fs_reads(&mut fs) - r0;
    (mount_reads, mount_ms, reclaim_reads, reclaim_ms, metadata)
}

fn fs_reads(fs: &mut Fs<'_, &mut Sparse>) -> u64 {
    fs.dev_mut().reads
}

#[test]
#[ignore = "measurement: the walk mount and reclaim do, against the volume's size"]
fn measure_the_walk_against_the_number_of_objects_and_chunks() {
    println!("2 TiB device; bitmap {} MiB", Space::words(TIB2) * 8 >> 20);
    println!("{:>8} {:>7} {:>6} | {:>10} {:>8} | {:>10} {:>9} | {:>8}", "objects", "chunks", "blocks", "mount rd", "mount ms", "reclaim rd", "recl ms", "meta blk");
    for (objects, chunks, blocks) in [(1_000, 1, 1), (4_000, 1, 1), (16_000, 1, 1), (64_000, 1, 1), (16, 1_000, 1), (64, 1_000, 1), (16, 4_000, 1)] {
        let (mr, mm, rr, rm, meta) = measure(objects, chunks, blocks);
        println!("{objects:>8} {chunks:>7} {blocks:>6} | {mr:>10} {mm:>8} | {rr:>10} {rm:>9} | {meta:>8}");
    }
}

/// Rounds of what a photo library does between two reclaims: one new object, one deleted, a commit, a reclaim. On
/// a volume of `objects` objects, with the ledger or without: (blocks read per round, median and largest; rounds
/// whose reclaim walked).
fn rounds(objects: usize, ledger: bool, snapshot: bool) -> (u64, u64, usize) {
    let mut d = Sparse::new(TIB2);
    Fs::format(&mut d).unwrap();
    let data = chunk(1);
    let mut bitmap = vec![0u64; Space::words(TIB2)];
    let mut node = [0u8; BLOCK];
    let mut events = vec![hpsf::ledger::Event::default(); 4096];
    let mut dead = vec![hpsf::ledger::Dead::default(); 4096];
    let mut scratch = [[0u8; BLOCK]; 3];
    let mut fs = Fs::mount(&mut d, &mut bitmap, &mut node).unwrap();
    let upload = |fs: &mut Fs<'_, &mut Sparse>, id: u64| {
        let h = fs.stage_chunk(T, 0, &data).unwrap();
        fs.commit_object(id, T, &[h], b"manifest").unwrap();
    };
    for id in 0..objects as u64 {
        upload(&mut fs, id + 1);
        if id % 256 == 255 {
            fs.commit().unwrap();
            fs.reclaim().unwrap();
        }
    }
    fs.commit().unwrap();
    if snapshot {
        fs.create_snapshot(0, 0, b"daily").unwrap();
    }
    if ledger {
        fs.keep_ledger(&mut events, &mut dead, &mut scratch);
    }
    // The walk that turns the ledger on (and the one a store without a ledger would do anyway).
    fs.reclaim().unwrap();
    let (mut per, mut walks) = (vec![], 0);
    for r in 0..24u64 {
        let r0 = fs.dev_mut().reads;
        upload(&mut fs, objects as u64 + 1 + r);
        fs.delete_object(1 + r).unwrap();
        fs.commit().unwrap();
        let before = fs.dev_mut().reads;
        fs.reclaim().unwrap();
        // A reclaim that read more than a few hundred blocks walked.
        walks += usize::from(fs.dev_mut().reads - before > 1_000);
        per.push(fs.dev_mut().reads - r0);
    }
    per.sort_unstable();
    (per[per.len() / 2], per[per.len() - 1], walks)
}

#[test]
#[ignore = "measurement: what a reclaim costs with the allocation ledger, against the walk"]
fn measure_the_ledger_against_the_walk() {
    println!("{:>8} | {:>12} {:>10} {:>6} | {:>12} {:>10} {:>6}", "objects", "walk median", "largest", "walks", "ledger median", "largest", "walks");
    for objects in [1_000, 16_000, 64_000] {
        let (wm, wl, ww) = rounds(objects, false, false);
        let (lm, ll, lw) = rounds(objects, true, false);
        println!("{objects:>8} | {wm:>12} {wl:>10} {ww:>6} | {lm:>12} {ll:>10} {lw:>6}");
    }
}

/// A volume of `objects` one-chunk objects built as clients would (with the ledger, and the map if `map`), then
/// 24 rounds of one upload, one delete, a commit and a reclaim: (the device, writes per round, median).
fn library(objects: usize, map: bool) -> (Sparse, u64) {
    let mut d = Sparse::new(TIB2);
    Fs::format(&mut d).unwrap();
    let data = chunk(1);
    let mut bitmap = vec![0u64; Space::words(TIB2)];
    let mut node = [0u8; BLOCK];
    let mut events = vec![hpsf::ledger::Event::default(); 4096];
    let mut dead = vec![hpsf::ledger::Dead::default(); 4096];
    let mut scratch = [[0u8; BLOCK]; 3];
    let mut leaves = vec![0u64; hpsf::map::words(TIB2)];
    let mut bufs = vec![[0u8; BLOCK]; hpsf::map::buffers(TIB2)];
    let mut fs = Fs::mount(&mut d, &mut bitmap, &mut node).unwrap();
    fs.keep_ledger(&mut events, &mut dead, &mut scratch);
    if map {
        fs.keep_map(&mut leaves, &mut bufs).unwrap();
    }
    let upload = |fs: &mut Fs<'_, &mut Sparse>, id: u64| {
        let h = fs.stage_chunk(T, 0, &data).unwrap();
        fs.commit_object(id, T, &[h], b"manifest").unwrap();
    };
    for id in 0..objects as u64 {
        upload(&mut fs, id + 1);
        if id % 256 == 255 {
            fs.commit().unwrap();
            fs.reclaim().unwrap();
        }
    }
    fs.commit().unwrap();
    fs.reclaim().unwrap();
    let mut per = vec![];
    for r in 0..24u64 {
        let w0 = fs.dev_mut().writes;
        upload(&mut fs, objects as u64 + 1 + r);
        fs.delete_object(1 + r).unwrap();
        fs.commit().unwrap();
        fs.reclaim().unwrap();
        per.push(fs.dev_mut().writes - w0);
    }
    drop(fs);
    per.sort_unstable();
    (d, per[per.len() / 2])
}

#[test]
#[ignore = "measurement: what a mount reads with the allocation map, against the walk; what the map adds to a commit"]
fn measure_the_map_against_the_walk() {
    println!("{:>8} | {:>11} {:>8} | {:>10} {:>7} | {:>13} {:>13}", "objects", "walk reads", "walk ms", "map reads", "map ms", "writes/round", "with the map");
    for objects in [1_000, 16_000, 64_000] {
        let (_, plain) = library(objects, false);
        let (mut d, with_map) = library(objects, true);
        let mut bitmap = vec![0u64; Space::words(TIB2)];
        let mut node = [0u8; BLOCK];
        d.reads = 0;
        let t = Instant::now();
        let fs = Fs::mount_recover(&mut d, &mut bitmap, &mut node).unwrap().0;
        let walk_ms = t.elapsed().as_millis();
        drop(fs);
        let walk_reads = d.reads;
        d.reads = 0;
        let t = Instant::now();
        let fs = Fs::mount(&mut d, &mut bitmap, &mut node).unwrap();
        let map_ms = t.elapsed().as_millis();
        assert!(fs.mounted_from_map());
        drop(fs);
        let map_reads = d.reads;
        println!("{objects:>8} | {walk_reads:>11} {walk_ms:>8} | {map_reads:>10} {map_ms:>7} | {plain:>13} {with_map:>13}");
    }
}

#[test]
#[ignore = "measurement: what one snapshot costs a reclaim with the allocation ledger"]
fn measure_the_ledger_with_a_snapshot() {
    println!("{:>8} | {:>14} {:>6} | {:>16} {:>6}", "objects", "ledger median", "walks", "+1 snapshot med.", "walks");
    for objects in [1_000, 16_000, 64_000] {
        let (lm, _, lw) = rounds(objects, true, false);
        let (sm, _, sw) = rounds(objects, true, true);
        println!("{objects:>8} | {lm:>14} {lw:>6} | {sm:>16} {sw:>6}");
    }
}
