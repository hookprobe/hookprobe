// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Scrub: every block the ring's roots name is checked; a damaged copy of what is stored twice is repaired from the
//! good one; what is stored once and damaged is reported lost. Directly, and through the event loop's small cache.
use hpsf::object::hash;
use hpsf::sansio::{CacheDev, Entry, Request, Slot};
use hpsf::scrub::ScrubReport;
use hpsf::sim::Ram;
use hpsf::{BlockDev, Fs, FsError, IoError, Space, BLOCK};

const DISK: usize = 4096;
const T: u32 = 1;

fn chunk(fill: u8, blocks: usize) -> Vec<u8> {
    (0..blocks * BLOCK).map(|i| fill.wrapping_mul(29).wrapping_add((i % 239) as u8)).collect()
}

/// A store with raw blocks, two objects (one of 40 blocks), a snapshot, and history in the ring.
fn store() -> Ram {
    let mut d = Ram::new(DISK);
    Fs::format(&mut d).unwrap();
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(&mut d, &mut bitmap, &mut node).unwrap();
    for k in 0..60u64 {
        fs.put(k << 20, &[k as u8 + 1; BLOCK]).unwrap();
    }
    let h0 = fs.stage_chunk(T, 0, &chunk(1, 2)).unwrap();
    fs.commit_object(1, T, &[h0], b"small").unwrap();
    let h1 = fs.stage_chunk(T, 0, &chunk(2, 40)).unwrap();
    let h2 = fs.stage_chunk(T, 1, &chunk(3, 3)).unwrap();
    fs.commit_object(2, T, &[h1, h2], b"large").unwrap();
    fs.commit().unwrap();
    fs.create_snapshot(0, 100, b"before").unwrap();
    fs.commit().unwrap();
    for k in 0..10u64 {
        fs.put(k << 20, &[0xEE; BLOCK]).unwrap();
    }
    fs.commit().unwrap();
    d
}

fn scrub_direct(d: &mut Ram) -> ScrubReport {
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut seen = vec![0u64; Space::words(DISK as u64)];
    let mut fs = Fs::mount(&mut *d, &mut bitmap, &mut node).unwrap();
    fs.scrub(&mut seen).unwrap()
}

/// The block numbers whose contents equal `b` (to find a node's two copies or a data block on the disk).
fn find(d: &Ram, pred: impl Fn(&[u8; BLOCK]) -> bool) -> Vec<usize> {
    d.blocks.iter().enumerate().filter(|(_, b)| pred(b)).map(|(i, _)| i).collect()
}

/// The blocks some root in the ring names (what a mount marks in use): the only blocks a scrub reads. Old copies
/// that no root names any more are free space, whatever they hold.
fn live(d: &mut Ram) -> Vec<bool> {
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let fs = Fs::mount(&mut *d, &mut bitmap, &mut node).unwrap();
    (0..DISK as u64).map(|n| fs.space().used(n) && n >= 8).collect()
}

/// A live block stored twice (a tree node or a record): not a raw data block (those are one byte repeated, and
/// equal data blocks are separate blocks each stored once), and equal to another live block.
fn twin_of(d: &Ram, live: &[bool], i: usize) -> Option<usize> {
    let b = &d.blocks[i];
    if !live[i] || b.iter().all(|&x| x == b[0]) {
        return None;
    }
    (8..DISK).find(|&j| j != i && live[j] && d.blocks[j] == *b)
}

/// The lower block of every pair stored twice.
fn pairs(d: &mut Ram) -> (Vec<usize>, Vec<bool>) {
    let l = live(d);
    ((8..DISK).filter(|&i| twin_of(d, &l, i).is_some_and(|j| j > i)).collect(), l)
}

fn flip(d: &mut Ram, n: usize) {
    d.blocks[n][100] ^= 0x40;
}

#[test]
fn a_clean_store_is_all_good() {
    let mut d = store();
    let before = d.blocks.clone();
    let in_use = live(&mut d).iter().filter(|&&l| l).count() as u64;
    let r = scrub_direct(&mut d);
    assert_eq!((r.repaired, r.lost, r.first_lost), (0, 0, None));
    assert_eq!(r.checked, in_use, "every block in use, and nothing else, was checked once");
    assert!(d.blocks == before, "a clean scrub writes nothing");
}

#[test]
fn damaged_copies_are_repaired_and_single_blocks_are_reported() {
    let mut d = store();
    let clean = d.blocks.clone();
    // Tree nodes and records are stored twice: find blocks that have an identical twin and are not zero.
    // One copy of every fourth pair (the lower block of the pair, so never both copies).
    let (pairs, _) = pairs(&mut d);
    assert!(pairs.len() > 20, "{} blocks stored twice", pairs.len());
    let damaged: Vec<usize> = pairs.iter().copied().step_by(4).collect();
    for &i in &damaged {
        flip(&mut d, i);
    }
    // One raw data block (stored once) and one block of the large chunk.
    let data = find(&d, |b| b.iter().all(|&x| x == 30))[0];
    flip(&mut d, data);
    let big = chunk(2, 40);
    let chunk_block = find(&d, |b| b[..] == big[BLOCK * 7..BLOCK * 8])[0];
    flip(&mut d, chunk_block);

    let r = scrub_direct(&mut d);
    assert_eq!(r.repaired, damaged.len() as u64, "{r:?}");
    assert_eq!(r.lost, 2, "the data block and the chunk: {r:?}");
    for &i in &damaged {
        assert!(d.blocks[i] == clean[i], "block {i} repaired byte for byte");
    }
    assert_eq!(d.blocks[data], { let mut b = clean[data]; b[100] ^= 0x40; b }, "a single copy is not rewritten");
    // A second scrub finds nothing more to repair, and the same losses.
    let r2 = scrub_direct(&mut d);
    assert_eq!((r2.repaired, r2.lost, r2.first_lost), (0, 2, r.first_lost));
    // The store still opens, and the good object reads.
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(&mut d, &mut bitmap, &mut node).unwrap();
    let mut b = vec![0u8; 2 * BLOCK];
    fs.read_chunk(1, 0, &mut b).unwrap();
    assert_eq!(hash(&b), hash(&chunk(1, 2)));
    let mut big_out = vec![0u8; 40 * BLOCK];
    assert_eq!(fs.read_chunk(2, 0, &mut big_out), Err(FsError::Corrupt), "the damaged chunk is refused, as the scrub said");
}

#[test]
fn a_node_with_both_copies_damaged_is_lost_and_the_scrub_goes_on() {
    let mut d = store();
    // Both copies of one node or record: the middle pair, so neither a root's top node nor the last record.
    let (pairs, l) = pairs(&mut d);
    let a = pairs[pairs.len() / 2];
    let b = twin_of(&d, &l, a).unwrap();
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut seen = vec![0u64; Space::words(DISK as u64)];
    // Opened while whole, damaged while open (as a disk fails under a running store).
    let mut fs = Fs::mount(&mut d, &mut bitmap, &mut node).unwrap();
    flip(fs.dev_mut(), a);
    flip(fs.dev_mut(), b);
    let r = fs.scrub(&mut seen).unwrap();
    assert!(r.lost >= 1 && r.first_lost.is_some(), "{r:?}");
    assert!(r.checked > 100, "the rest was checked: {r:?}");
}

#[test]
fn no_reclaim_while_a_scrub_is_under_way() {
    let mut d = store();
    let mut slots = vec![Slot::default(); 32];
    let mut queue = vec![Entry::default(); 64];
    let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut seen = vec![0u64; Space::words(DISK as u64)];
    let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
    drive(&mut fs, &mut d, |_| Ok(()));
    // One step of the scrub: the cold cache stops it.
    assert_eq!(fs.run(|fs| fs.scrub(&mut seen)), Err(FsError::Io(IoError::Pending)));
    assert!(fs.scrub_running());
    assert_eq!(fs.run(|fs| fs.reclaim()), Err(FsError::Busy));
    // Other operations go on between its steps.
    drive(&mut fs, &mut d, |fs| fs.put(7, &[7; BLOCK]));
    let r = drive(&mut fs, &mut d, |fs| fs.scrub(&mut seen));
    assert_eq!((r.repaired, r.lost), (0, 0));
    assert!(!fs.scrub_running());
    drive(&mut fs, &mut d, |fs| fs.reclaim());
}

fn serve<B: BlockDev>(cache: &mut CacheDev<'_>, disk: &mut B) {
    while let Some(r) = cache.next_request() {
        match r {
            Request::Write(n, d) => {
                let d = *d;
                disk.write(n, &d).unwrap()
            }
            Request::Flush(_) => disk.flush().unwrap(),
        }
        cache.done();
    }
    let missing: Vec<u64> = cache.missing().to_vec();
    for n in missing {
        let mut b = [0u8; BLOCK];
        disk.read(n, &mut b).unwrap();
        cache.fill(n, &b);
    }
}

fn drive<'c, B: BlockDev, R>(fs: &mut Fs<'_, &mut CacheDev<'c>>, disk: &mut B, mut op: impl FnMut(&mut Fs<'_, &mut CacheDev<'c>>) -> Result<R, FsError>) -> R {
    for _ in 0..100_000 {
        match fs.run(&mut op) {
            Err(FsError::Io(IoError::Pending)) => serve(fs.dev_mut(), disk),
            Ok(r) => {
                serve(fs.dev_mut(), disk);
                return r;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    panic!("never completed")
}

#[test]
fn through_a_small_cache_the_scrub_finds_and_repairs_the_same() {
    let mut a = store();
    // The same damage as above, made reproducibly: one copy of every third twin pair, a data block, a chunk block.
    let (pairs, _) = pairs(&mut a);
    for &i in pairs.iter().step_by(3) {
        flip(&mut a, i);
    }
    let data = find(&a, |b| b.iter().all(|&x| x == 30))[0];
    flip(&mut a, data);
    let big = chunk(2, 40);
    let cb = find(&a, |b| b[..] == big[BLOCK * 20..BLOCK * 21])[0];
    flip(&mut a, cb);
    let mut b = a.clone();

    let direct = scrub_direct(&mut a);
    let mut slots = vec![Slot::default(); 32];
    let mut queue = vec![Entry::default(); 64];
    let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut seen = vec![0u64; Space::words(DISK as u64)];
    let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
    let r = drive(&mut fs, &mut b, |fs| fs.scrub(&mut seen));
    let misses = fs.dev_mut().misses;
    drop(fs);
    assert_eq!(r, direct, "the same report");
    assert!(a.blocks == b.blocks, "the same disk afterwards, block for block");
    assert!(direct.repaired > 5 && direct.lost == 2, "{direct:?}");
    // The 40-block chunk does not fit in the 32-block cache: it was hashed across several runs.
    assert!(misses > 300, "{misses}");
    println!("scrub: {direct:?}; through 32 cache blocks, {misses} blocks read on a miss, same report and same disk");
}

/// A drive whose reads of `sector` fail with `answer`, `times` times (then succeed; `usize::MAX`: always).
struct Flaky {
    ram: Ram,
    sector: u64,
    answer: IoError,
    times: usize,
}

impl BlockDev for Flaky {
    fn blocks(&self) -> u64 {
        self.ram.blocks()
    }
    fn read(&mut self, n: u64, out: &mut [u8; BLOCK]) -> Result<(), IoError> {
        if n == self.sector && self.times > 0 {
            self.times = self.times.saturating_sub(1);
            return Err(self.answer);
        }
        self.ram.read(n, out)
    }
    fn write(&mut self, n: u64, data: &[u8; BLOCK]) -> Result<(), IoError> {
        self.ram.write(n, data)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// A clean store, and one block of its 40-block chunk.
fn store_and_chunk_block() -> (Ram, u64) {
    let d = store();
    let big = chunk(2, 40);
    let cb = find(&d, |b| b[..] == big[BLOCK * 20..BLOCK * 21])[0] as u64;
    (d, cb)
}

#[test]
fn a_block_the_device_does_not_answer_for_is_not_lost_and_the_scrub_carries_on() {
    let (mut clean, cb) = store_and_chunk_block();
    let want = scrub_direct(&mut clean);
    assert_eq!(want.lost, 0);
    // No answer twice: the scrub stops twice with the error, keeps its progress, and ends with the clean report.
    let mut d = Flaky { ram: clean.clone(), sector: cb, answer: IoError::Unavailable, times: 2 };
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut seen = vec![0u64; Space::words(DISK as u64)];
    let mut fs = Fs::mount(&mut d, &mut bitmap, &mut node).unwrap();
    assert_eq!(fs.scrub(&mut seen), Err(FsError::Io(IoError::Unavailable)));
    assert!(fs.scrub_running());
    assert_eq!(fs.scrub(&mut seen), Err(FsError::Io(IoError::Unavailable)));
    assert_eq!(fs.scrub(&mut seen), Ok(want));
    // The device says the block cannot be read: that is damage, counted once.
    let mut d = Flaky { ram: clean, sector: cb, answer: IoError::Device, times: usize::MAX };
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut seen = vec![0u64; Space::words(DISK as u64)];
    let mut fs = Fs::mount(&mut d, &mut bitmap, &mut node).unwrap();
    let r = fs.scrub(&mut seen).unwrap();
    assert_eq!((r.lost, r.first_lost), (1, Some(cb - 20)), "the chunk is lost, named by its first block");
}

/// [`serve`], with the device's failures passed to the cache ([`CacheDev::fail`]).
fn serve_failing<B: BlockDev>(cache: &mut CacheDev<'_>, disk: &mut B) {
    while let Some(r) = cache.next_request() {
        match r {
            Request::Write(n, d) => {
                let d = *d;
                disk.write(n, &d).unwrap()
            }
            Request::Flush(_) => disk.flush().unwrap(),
        }
        cache.done();
    }
    let missing: Vec<u64> = cache.missing().to_vec();
    for n in missing {
        let mut b = [0u8; BLOCK];
        match disk.read(n, &mut b) {
            Ok(()) => cache.fill(n, &b),
            Err(e) => cache.fail(n, e),
        }
    }
}

/// Run `op` through the event loop to its end: its result, or the first error other than `Pending`.
fn drive_failing<'c, B: BlockDev, R>(fs: &mut Fs<'_, &mut CacheDev<'c>>, disk: &mut B, mut op: impl FnMut(&mut Fs<'_, &mut CacheDev<'c>>) -> Result<R, FsError>) -> Result<R, FsError> {
    for _ in 0..100_000 {
        match fs.run(&mut op) {
            Err(FsError::Io(IoError::Pending)) => serve_failing(fs.dev_mut(), disk),
            r => {
                serve_failing(fs.dev_mut(), disk);
                return r;
            }
        }
    }
    panic!("never completed")
}

#[test]
fn through_the_event_loop_a_block_the_device_fails_is_damage_or_a_retry_as_it_answered() {
    let (mut clean, cb) = store_and_chunk_block();
    let want = scrub_direct(&mut clean);
    for (answer, times) in [(IoError::Unavailable, 1), (IoError::Unavailable, 3), (IoError::Device, usize::MAX)] {
        let mut d = Flaky { ram: clean.clone(), sector: cb, answer, times };
        let mut slots = vec![Slot::default(); 32];
        let mut queue = vec![Entry::default(); 64];
        let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut seen = vec![0u64; Space::words(DISK as u64)];
        let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
        let mut stops = 0;
        let r = loop {
            match drive_failing(&mut fs, &mut d, |fs| fs.scrub(&mut seen)) {
                Err(FsError::Io(IoError::Unavailable)) => stops += 1,
                r => break r.unwrap(),
            }
            assert!(stops < 10);
        };
        if answer == IoError::Unavailable {
            // Each failed read stopped the scrub once; run again, it read the block anew and lost nothing.
            assert_eq!((r, stops), (want, times), "{answer:?} x{times}");
        } else {
            assert_eq!((r.lost, r.first_lost, stops), (1, Some(cb - 20), 0));
        }
    }
}
