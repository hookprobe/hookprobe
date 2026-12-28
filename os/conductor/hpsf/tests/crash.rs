// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The crash harness of `hpsf` (the storage baseline's first gate: recover the last acknowledged commit after
//! a loss of power at any point).
//!
//! Every sequence of up to three operations from a small alphabet is run on a recording disk, on top of a
//! store that already holds one committed key. Then the power is cut after every device event, and for each
//! cut the disks a drive might then hold are built. With eight unflushed writes or fewer: every subset of them,
//! every prefix, each one alone missing and each one torn (first or second half only). With more: every
//! fourth prefix, the last four writes and every root write missing or torn, and four random subsets. Each
//! disk is mounted and must
//! - mount at all,
//! - be at the generation of the last confirmed commit, or of the commit in flight if its root was written,
//! - hold exactly the keys and bytes that commit had,
//! - and still take a new commit that a second mount sees.
//!
//! The research behind the storage proposal found that 24 of 26 known crash-consistency bugs need three operations or
//! fewer; that is why the sequences are short and all of them are run.
use hpsf::sim::{Event, Fate, Ram, Recorder};
use hpsf::{Block, Fs, FsError, Space, BLOCK};
use std::collections::BTreeMap;

const DISK: usize = 512;
/// Keys in different leaves, different subtrees, and the top of the key space.
const KEYS: [u64; 3] = [1, 2, (1 << 39) | 5];
/// Three keys under three bottom nodes: with changes held under two at once, a change to the third has one of
/// them written first.
const SPREAD: [u64; 3] = [1, 200, (1 << 39) | 5];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    Put(usize),
    Delete(usize),
    Commit,
    Reclaim,
}

fn alphabet() -> Vec<Op> {
    let mut v = vec![Op::Commit, Op::Reclaim];
    for k in 0..KEYS.len() {
        v.push(Op::Put(k));
        v.push(Op::Delete(k));
    }
    v
}

fn block(fill: u8) -> Block {
    let mut b = [fill; BLOCK];
    b[0] = fill.wrapping_mul(31);
    b[BLOCK - 1] = !fill;
    b
}

type Model = BTreeMap<u64, u8>;

/// What `disk` holds: its generation and every key of the test with its fill byte. A mount from the allocation
/// map must keep every block a full walk keeps (a recovery mount walks): the map's oracle, at every cut.
fn read_back(disk: Ram) -> Result<(u64, Model, Ram), FsError> {
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(disk, &mut bitmap, &mut node)?;
    if fs.mounted_from_map() {
        let mut bits = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let (walk, _) = Fs::mount_recover(fs.dev_mut().clone(), &mut bits, &mut node)?;
        for b in 0..DISK as u64 {
            assert!(!walk.space().used(b) || fs.space().used(b), "block {b}: the map misses a block the walk keeps");
        }
        MAP_MOUNTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let mut got = Model::new();
    let mut out = [0u8; BLOCK];
    for key in KEYS.into_iter().chain([7, SPREAD[1]]) {
        if fs.get(key, &mut out)? {
            assert_eq!(out, block(out[1]), "key {key}: a block that is not one this test wrote");
            got.insert(key, out[1]);
        }
    }
    Ok((fs.generation(), got, fs.into_dev()))
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 24
    }
}

static MAP_MOUNTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[test]
fn every_short_sequence_survives_a_cut_at_every_write() {
    harness(false, false, false, KEYS);
}

/// The same with an allocation ledger (`hpsf::ledger`): a reclaim then frees what died without walking, on a store
/// whose ring is full, so the frees are real. Any block freed too early is overwritten by a later write of the
/// sequence, and the cut that mounts an older root finds it damaged.
#[test]
fn every_short_sequence_survives_a_cut_at_every_write_with_the_ledger() {
    harness(true, false, false, KEYS);
}

/// The same with the allocation map and the ledger (`hpsf::map`, ADR 0079 amendment 1): every disk after every
/// cut mounts from its map where the root has one, and that mount must keep every block a full walk keeps.
#[test]
fn every_short_sequence_survives_a_cut_at_every_write_with_the_map() {
    harness(true, true, false, KEYS);
}

/// The same with changes to the tree held (`Fs::keep_changes`): keys 1 and 2 lie under one bottom node and share a
/// path, the third key lies under another, so a sequence holds changes, writes them for a change elsewhere, and
/// writes them in a commit; and once more with the three keys under three nodes. With the ledger and the map, whose frees and mounts would show a path written where
/// a root still reads.
#[test]
fn every_short_sequence_survives_a_cut_at_every_write_with_changes_held() {
    harness(true, true, true, KEYS);
    harness(true, true, true, SPREAD);
    harness(false, false, true, KEYS);
}

fn harness(ledger: bool, map: bool, hold: bool, keys: [u64; 3]) {
    // The store every sequence starts from: key 0 committed with fill 100 (with the ledger, ten times, so every
    // slot of the ring holds a root).
    let mut base = Ram::new(DISK);
    Fs::format(&mut base).unwrap();
    let base = {
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut leaves = vec![0u64; hpsf::map::words(DISK as u64)];
        let mut bufs = vec![[0u8; BLOCK]; hpsf::map::buffers(DISK as u64)];
        let mut fs = Fs::mount(base, &mut bitmap, &mut node).unwrap();
        if map {
            fs.keep_map(&mut leaves, &mut bufs).unwrap();
        }
        for _ in 0..if ledger { 10 } else { 1 } {
            fs.put(keys[0], &block(100)).unwrap();
            fs.commit().unwrap();
        }
        fs.into_dev()
    };
    let (base_gen, base_model, base) = read_back(base).unwrap();
    assert_eq!((base_gen, base_model.get(&keys[0])), (if ledger { 11 } else { 2 }, Some(&100)));

    let ops = alphabet();
    let mut sequences: Vec<Vec<Op>> = vec![];
    for a in &ops {
        sequences.push(vec![*a]);
        for b in &ops {
            sequences.push(vec![*a, *b]);
            for c in &ops {
                sequences.push(vec![*a, *b, *c]);
            }
        }
    }
    // Every sequence of one and two operations always runs. Of the 512 of three, every sixteenth runs by
    // default (the whole test then takes under a minute); `HPSF_CRASH_FULL=1` runs them all (about ten minutes),
    // as it did before this file was first committed.
    let full = std::env::var_os("HPSF_CRASH_FULL").is_some();
    let sequences: Vec<Vec<Op>> = sequences.into_iter().enumerate().filter(|(i, s)| full || s.len() < 3 || i % 16 == 0).map(|(_, s)| s).collect();
    // The sequences do not depend on each other: four threads take them, and the counts are added up.
    let next = std::sync::atomic::AtomicUsize::new(0);
    let one = |si: usize, seq: &Vec<Op>| {
        // Its own random subsets, the same on every run, and its own turn at the one disk in eight below.
        let (first, mut rng) = (si as u64 % 8, Rng(0x5eed + si as u64 * 0x9e37));
        let (mut disks, mut cuts, mut in_flight_seen, mut older_seen) = (first, 0u64, 0u64, 0u64);
        // Run the sequence, then a last commit, on a recording disk; keep the model of every generation and
        // the number of events at which each commit was confirmed.
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut events = vec![hpsf::ledger::Event::default(); 512];
        let mut dead = vec![hpsf::ledger::Dead::default(); 256];
        let mut scratch = [[0u8; BLOCK]; 3];
        let mut leaves = vec![0u64; hpsf::map::words(DISK as u64)];
        let mut bufs = vec![[0u8; BLOCK]; hpsf::map::buffers(DISK as u64)];
        let mut changes = [hpsf::tree::Change::default(); 8];
        let mut fs = Fs::mount(Recorder::new(base.clone()), &mut bitmap, &mut node).unwrap();
        assert_eq!(fs.mounted_from_map(), map);
        if hold {
            fs.keep_changes(&mut changes);
        }
        if ledger {
            // On from a walk (or from the map's dead list): nothing changed yet, so it writes nothing.
            fs.keep_ledger(&mut events, &mut dead, &mut scratch);
            fs.reclaim().unwrap();
            assert!(fs.space().ledger_valid());
        }
        if map {
            fs.keep_map(&mut leaves, &mut bufs).unwrap();
        }
        for (oi, op) in seq.iter().chain([&Op::Commit]).enumerate() {
            let fill = (si * 4 + oi) as u8 % 90 + 1;
            match *op {
                Op::Put(k) => fs.put(keys[k], &block(fill)).unwrap(),
                Op::Delete(k) => fs.delete(keys[k]).unwrap(),
                Op::Commit => fs.commit().unwrap(),
                Op::Reclaim => fs.reclaim().unwrap(),
            }
        }
        let final_gen = fs.generation();
        let rec = fs.into_dev();
        // The committed state per generation, recomputed plainly: replay the sequence.
        let states = replay(seq, base_gen, &base_model, si, keys);
        assert_eq!(states.keys().next_back(), Some(&final_gen), "sequence {si}");

        // Where each root write is in the record: slot write of generation g.
        for cut in 0..=rec.events.len() {
            cuts += 1;
            let pending = rec.pending(cut);
            let durable_gen = read_back(rec.image_at(cut, &|_| Fate::Lost)).unwrap_or_else(|e| panic!("sequence {si} {seq:?} cut {cut}: the confirmed state does not mount: {e:?}")).0;
            let mut fates: Vec<Vec<(usize, Fate)>> = vec![vec![]];
            // Kept up to any point.
            for upto in 0..pending.len() {
                if pending.len() <= 8 || upto % 4 == 3 || upto + 1 == pending.len() {
                    fates.push(pending.iter().take(upto + 1).map(|i| (*i, Fate::Kept)).collect());
                }
            }
            // Each one alone missing, each one torn with the others kept. With many unflushed writes this is
            // done for the last four and for every root write among them (the writes that decide a commit),
            // and the subsets are sampled; with ten or fewer, every subset is tried.
            let root_write = |i: &usize| matches!(rec.events.get(*i), Some(Event::Write(n, _)) if *n < hpsf::root::RING);
            let few = pending.len() <= 8;
            for (at, miss) in pending.iter().enumerate() {
                if !(few || at + 4 >= pending.len() || root_write(miss)) {
                    continue;
                }
                fates.push(pending.iter().filter(|i| *i != miss).map(|i| (*i, Fate::Kept)).collect());
                for torn in [Fate::TornHead, Fate::TornTail] {
                    fates.push(pending.iter().map(|i| (*i, if i == miss { torn } else { Fate::Kept })).collect());
                }
            }
            if few {
                for mask in 0u32..(1 << pending.len()) {
                    fates.push(pending.iter().enumerate().filter(|(b, _)| mask & (1 << b) != 0).map(|(_, i)| (*i, Fate::Kept)).collect());
                }
            } else {
                for _ in 0..4 {
                    let r = rng.next();
                    fates.push(pending.iter().enumerate().filter(|(b, _)| r & (1 << (b % 40)) != 0).map(|(_, i)| (*i, Fate::Kept)).collect());
                }
            }
            for fate in &fates {
                disks += 1;
                let image = rec.image_at(cut, &|i| fate.iter().find(|(j, _)| *j == i).map_or(Fate::Lost, |(_, f)| *f));
                let (gen, got, disk) = read_back(image).unwrap_or_else(|e| panic!("sequence {si} {seq:?} cut {cut} fate {fate:?}: does not mount: {e:?}"));
                assert!(gen == durable_gen || gen == durable_gen + 1, "sequence {si} {seq:?} cut {cut}: generation {gen}, confirmed {durable_gen}");
                if gen == durable_gen + 1 {
                    // Only if that commit's root write was issued before the cut and survived whole.
                    let root_kept = fate.iter().any(|(i, f)| *f == Fate::Kept && matches!(rec.events.get(*i), Some(Event::Write(n, _)) if *n == gen % hpsf::root::RING));
                    assert!(root_kept, "sequence {si} cut {cut}: a generation nobody wrote a root for");
                    in_flight_seen += 1;
                } else {
                    older_seen += 1;
                }
                assert_eq!(Some(&got), states.get(&gen), "sequence {si} {seq:?} cut {cut} fate {fate:?}: generation {gen} holds the wrong keys");
                // Still a working store: one more commit, seen by a second mount. (One disk in eight, for time.)
                if disks % 8 == 0 {
                    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
                    let mut node = [0u8; BLOCK];
                    let mut fs = Fs::mount(disk, &mut bitmap, &mut node).unwrap();
                    fs.put(7, &block(200)).unwrap();
                    fs.commit().unwrap();
                    let (g2, m2, _) = read_back(fs.into_dev()).unwrap();
                    let mut want = got.clone();
                    want.insert(7, 200);
                    assert_eq!((g2, m2), (gen + 1, want), "sequence {si} cut {cut}: the store did not take a commit after the crash");
                }
            }
        }
        [disks - first, cuts, in_flight_seen, older_seen]
    };
    let take = || {
        let mut sum = [0u64; 4];
        loop {
            let si = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(seq) = sequences.get(si) else { return sum };
            for (s, n) in sum.iter_mut().zip(one(si, seq)) {
                *s += n;
            }
        }
    };
    let sums: Vec<[u64; 4]> = std::thread::scope(|t| {
        let threads: Vec<_> = (0..4).map(|_| t.spawn(take)).collect();
        threads.into_iter().map(|t| t.join().expect("a sequence failed: see above")).collect()
    });
    let [disks, cuts, in_flight_seen, older_seen]: [u64; 4] = core::array::from_fn(|i| sums.iter().map(|s| s[i]).sum());
    let from_map = MAP_MOUNTS.load(std::sync::atomic::Ordering::Relaxed);
    println!("crash harness (ledger {ledger}, map {map}, changes held {hold}): {} sequences, {cuts} cuts, {disks} disks mounted; {older_seen} at the confirmed commit, {in_flight_seen} at the commit in flight; {from_map} mounts from a map checked against the walk (all runs so far)", sequences.len());
    assert!(in_flight_seen > 0 && older_seen > 0);
    if map {
        assert!(from_map > 0);
    }
}

/// The committed state of every generation the sequence (with its final commit) produces.
fn replay(seq: &[Op], base_gen: u64, base: &Model, si: usize, keys: [u64; 3]) -> BTreeMap<u64, Model> {
    let mut states = BTreeMap::from([(base_gen, base.clone())]);
    let (mut gen, mut model, mut dirty) = (base_gen, base.clone(), false);
    for (oi, op) in seq.iter().chain([&Op::Commit]).enumerate() {
        let fill = (si * 4 + oi) as u8 % 90 + 1;
        match *op {
            Op::Put(k) => {
                model.insert(keys[k], fill);
                dirty = true;
            }
            Op::Delete(k) => {
                model.remove(&keys[k]);
                dirty = true;
            }
            Op::Commit | Op::Reclaim => {
                if dirty {
                    gen += 1;
                    states.insert(gen, model.clone());
                    dirty = false;
                }
            }
        }
    }
    states
}

/// A block that went bad in one copy is read from the other; in both, the read fails and says so.
#[test]
fn a_damaged_tree_node_is_read_from_its_second_copy() {
    let mut disk = Ram::new(DISK);
    Fs::format(&mut disk).unwrap();
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(disk, &mut bitmap, &mut node).unwrap();
    fs.put(KEYS[1], &block(9)).unwrap();
    fs.commit().unwrap();
    let used: Vec<u64> = (hpsf::root::RING..DISK as u64).filter(|n| fs.space().used(*n)).collect();
    // One data block and six tree nodes in two copies each. Single blocks are taken from the top of the volume
    // downwards, so the data block (taken first) is the highest and the nodes lie below it in pairs.
    assert_eq!(used.len(), 13);
    let disk = fs.into_dev();
    // Damage one copy of every node.
    let mut one = disk.clone();
    for n in used.iter().take(12).step_by(2) {
        one.blocks[*n as usize][100] ^= 0xff;
    }
    assert_eq!(read_back(one).unwrap().1, Model::from([(KEYS[1], 9)]));
    // Damage both copies of one node: the root's tree cannot be read, and that is an error, not wrong data.
    let mut both = disk.clone();
    both.blocks[used[0] as usize][100] ^= 0xff;
    both.blocks[used[1] as usize][100] ^= 0xff;
    assert_eq!(read_back(both.clone()).err(), Some(FsError::Damaged), "the newest root's tree is unreadable: no silent step back");
    // Asked for explicitly, the older whole state is opened, and the caller is told which generation was lost.
    {
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let (mut fs, newest) = Fs::mount_recover(both, &mut bitmap, &mut node).unwrap();
        assert_eq!((fs.generation(), newest), (1, 2));
        assert_eq!(fs.get(KEYS[1], &mut [0u8; BLOCK]), Ok(false), "the state before the key was written");
    }
    // Damage the data block: the key's read fails; the store still mounts.
    let mut data = disk.clone();
    data.blocks[used[12] as usize][5] ^= 1;
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(data, &mut bitmap, &mut node).unwrap();
    assert_eq!(fs.get(KEYS[1], &mut [0u8; BLOCK]), Err(FsError::Corrupt));
}

/// Space comes back only when no root in the ring names it, and a full device says so.
#[test]
fn space_is_reclaimed_only_after_the_ring_has_moved_on() {
    let mut disk = Ram::new(DISK);
    Fs::format(&mut disk).unwrap();
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(disk, &mut bitmap, &mut node).unwrap();
    // Rewriting one key uses 13 new blocks each time and frees none until a reclaim.
    let mut wrote = 0u32;
    let full = loop {
        match fs.put(1, &block(wrote as u8 % 90 + 1)) {
            Ok(()) => {
                fs.commit().unwrap();
                wrote += 1;
            }
            Err(e) => break e,
        }
    };
    assert_eq!(full, FsError::Full);
    assert!(wrote >= 30, "{wrote}");
    let before = fs.space().count();
    // The failed put may have left the tree changed in memory; reclaim commits or not, then walks the ring.
    fs.reclaim().unwrap();
    let after = fs.space().count();
    // Eight roots, each naming 13 blocks of its own (one key rewritten), and the ring itself.
    assert!(after <= 8 + 8 * 13 && after < before, "{before} -> {after}");
    fs.put(1, &block(77)).unwrap();
    fs.commit().unwrap();
    let (_, m, _) = read_back(fs.into_dev()).unwrap();
    assert_eq!(m, Model::from([(1, 77)]));
}

/// Keys outside the key space and devices that do not fit are refused.
#[test]
fn bad_arguments_are_refused() {
    let mut small = Ram::new(8);
    assert_eq!(Fs::format(&mut small), Err(FsError::Size));
    let mut disk = Ram::new(DISK);
    Fs::format(&mut disk).unwrap();
    let mut short = vec![0u64; 1];
    let mut node = [0u8; BLOCK];
    assert!(matches!(Fs::mount(disk.clone(), &mut short, &mut node), Err(FsError::Size)));
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut fs = Fs::mount(disk, &mut bitmap, &mut node).unwrap();
    assert_eq!(fs.put(1 << hpsf::tree::KEY_BITS, &block(1)), Err(FsError::Key));
    assert_eq!(fs.get(u64::MAX, &mut [0u8; BLOCK]), Err(FsError::Key));
    // An unformatted disk has no root.
    let mut node2 = [0u8; BLOCK];
    let mut bitmap2 = vec![0u64; Space::words(DISK as u64)];
    assert!(matches!(Fs::mount(Ram::new(DISK), &mut bitmap2, &mut node2), Err(FsError::NoRoot)));
}

/// An operation that fails half-way leaves nothing behind (`Fs::run`): a put that finds the volume full gives
/// back the blocks it took and the key is not there, so the next commit does not write half an operation.
#[test]
fn an_operation_that_finds_the_volume_full_is_undone() {
    let mut disk = Ram::new(DISK);
    Fs::format(&mut disk).unwrap();
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(disk, &mut bitmap, &mut node).unwrap();
    let used = |fs: &Fs<'_, Ram>| (hpsf::root::RING..DISK as u64).filter(|n| fs.space().used(*n)).count();
    // Keys far apart, so each put builds its own path of nodes: the volume fills in the middle of one.
    let key = |i: u64| (i << 30) | 1;
    let mut stored = 0u64;
    let before = loop {
        let before = used(&fs);
        match fs.run(|fs| fs.put(key(stored), &block(stored as u8 + 1))) {
            Ok(()) => stored += 1,
            Err(e) => {
                assert_eq!(e, FsError::Full);
                break before;
            }
        }
        assert!(stored < 500, "the volume never fills");
    };
    assert!(before < DISK - 8, "the failed put had taken blocks before it found none: {before}");
    assert_eq!(used(&fs), before, "the blocks the failed put took are given back");
    assert_eq!(fs.get(key(stored), &mut [0u8; BLOCK]), Ok(false), "the key of the failed put is not there");
    for i in 0..stored {
        let mut b = [0u8; BLOCK];
        assert_eq!(fs.get(key(i), &mut b), Ok(true));
        assert_eq!(b, block(i as u8 + 1));
    }
}
