// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The allocation map against the full walk (ADR 0079 amendment 1, `docs/storage/persistent-allocation-map.md`).
//!
//! The oracle: a recovery mount of the same device walks every tree in the ring, and that is the truth. A mount
//! from the map must keep every block the walk keeps (never hand out what a root names), at every mount; and once
//! the ring has moved on and the leaves a walk left behind are refreshed, it keeps nothing more.
use hpsf::ledger::{Dead, Event};
use hpsf::object::INLINE_CHUNKS;
use hpsf::{map, Block, BlockDev, Fs, IoError, Space, BLOCK};
use std::collections::HashMap;

/// Enough blocks for a map of two node levels: more than 128 leaves of 32,768 blocks.
const DISK: u64 = 129 * map::LEAF_BLOCKS + 1000;
const CB: usize = 2;

/// A sparse disk: blocks never written read as zeros. It counts reads.
#[derive(Clone)]
struct Sparse {
    blocks: u64,
    map: HashMap<u64, Box<Block>>,
    reads: u64,
}

impl Sparse {
    fn new(blocks: u64) -> Self {
        Self { blocks, map: HashMap::new(), reads: 0 }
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
        self.map.insert(n, Box::new(*data));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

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

/// What a full walk of the device's ring keeps, per block (a recovery mount always walks).
fn walked(dev: &Sparse) -> Vec<u64> {
    let mut bitmap = vec![0u64; Space::words(dev.blocks())];
    let mut node = [0u8; BLOCK];
    let (fs, _) = Fs::mount_recover(dev.clone(), &mut bitmap, &mut node).expect("walks");
    (0..dev.blocks()).filter(|b| fs.space().used(*b)).collect()
}

/// (blocks the walk keeps that the store would hand out, blocks the store keeps that the walk frees).
fn compare<D: BlockDev>(fs: &Fs<'_, D>, dev: &Sparse) -> (u64, u64) {
    let truth = walked(dev);
    let unsafe_ = truth.iter().filter(|b| !fs.space().used(**b)).count() as u64;
    let kept = fs.space().count();
    (unsafe_, kept - (truth.len() as u64 - unsafe_))
}

fn upload<D: BlockDev>(fs: &mut Fs<'_, D>, id: u64, transfer: u32, fills: &[u64]) {
    let hashes: Vec<[u8; 32]> = fills.iter().enumerate().map(|(i, f)| fs.stage_chunk(transfer, i as u16, &chunk(*f)).unwrap()).collect();
    fs.commit_object(id, transfer, &hashes, b"manifest").unwrap();
}

/// One random change. Now and then the allocator jumps elsewhere on the disk, so blocks spread over many leaves
/// and over both levels of map nodes.
fn change<D: BlockDev>(fs: &mut Fs<'_, D>, rng: &mut Rng, transfer: &mut u32) {
    if rng.below(8) == 0 {
        fs.seek_alloc(8 + rng.below(DISK - 8));
    }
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

#[derive(Default)]
struct Stats {
    mounts: usize,
    from_map: usize,
    resumed: usize,
    max_leak: u64,
    mount_reads: Vec<u64>,
}

/// Mount `dev`, check the mount against the walk, then run `rounds` rounds with a ledger and a map; give the
/// device back.
fn session(dev: Sparse, rounds: usize, rng: &mut Rng, transfer: &mut u32, st: &mut Stats) -> Sparse {
    let mut bitmap = vec![0u64; Space::words(DISK)];
    let mut node = [0u8; BLOCK];
    let mut events = vec![Event::default(); 4096];
    let mut dead = vec![Dead::default(); 4096];
    let mut scratch = [[0u8; BLOCK]; 3];
    let mut leaves = vec![0u64; map::words(DISK)];
    let mut bufs = vec![[0u8; BLOCK]; map::buffers(DISK)];
    let before = dev.reads;
    let mut fs = Fs::mount(dev, &mut bitmap, &mut node).expect("mounts");
    st.mounts += 1;
    st.mount_reads.push(fs.dev_mut().reads - before);
    st.from_map += usize::from(fs.mounted_from_map());
    let (unsafe_, leaked) = check(&mut fs);
    assert_eq!(unsafe_, 0, "mount {}: the map misses blocks a root names", st.mounts);
    st.max_leak = st.max_leak.max(leaked);
    fs.keep_ledger(&mut events, &mut dead, &mut scratch);
    fs.keep_map(&mut leaves, &mut bufs).unwrap();
    st.resumed += usize::from(fs.space().ledger_valid());
    for round in 0..rounds {
        for _ in 0..1 + rng.below(4) {
            change(&mut fs, rng, transfer);
        }
        fs.commit().unwrap();
        if round % 2 == 0 {
            fs.reclaim().unwrap();
            let (unsafe_, _) = check(&mut fs);
            assert_eq!(unsafe_, 0, "mount {} round {round}: the store would hand out blocks a root names", st.mounts);
        }
    }
    fs.into_dev()
}

fn check(fs: &mut Fs<'_, Sparse>) -> (u64, u64) {
    let dev = fs.dev_mut().clone();
    compare(fs, &dev)
}

#[test]
fn every_mount_from_the_map_keeps_every_block_a_walk_keeps() {
    let mut dev = Sparse::new(DISK);
    Fs::format(&mut dev).unwrap();
    assert_eq!(map::height(DISK), 2);
    let (mut rng, mut transfer, mut st) = (Rng(0x2545_f491_4f6c_dd1d), 0u32, Stats::default());
    for _ in 0..24 {
        dev = session(dev, 12, &mut rng, &mut transfer, &mut st);
    }
    // The first mount walks (a new volume has no map); every later one reads the map, and the ledger carries on
    // from its dead list.
    assert_eq!(st.from_map, st.mounts - 1, "mounts from the map");
    assert_eq!(st.resumed, st.mounts - 1, "ledgers resumed from the dead list");
    // Let the ring move past every death and the sweep refresh every leaf: then the map holds exactly what a walk
    // finds.
    let mut bitmap = vec![0u64; Space::words(DISK)];
    let mut node = [0u8; BLOCK];
    let mut events = vec![Event::default(); 4096];
    let mut dead = vec![Dead::default(); 4096];
    let mut scratch = [[0u8; BLOCK]; 3];
    let mut leaves = vec![0u64; map::words(DISK)];
    let mut bufs = vec![[0u8; BLOCK]; map::buffers(DISK)];
    let mut fs = Fs::mount(dev, &mut bitmap, &mut node).unwrap();
    fs.keep_ledger(&mut events, &mut dead, &mut scratch);
    fs.keep_map(&mut leaves, &mut bufs).unwrap();
    for i in 0..(map::leaves(DISK) / map::SWEEP + 12) {
        fs.put(1000 + i % 8, &block(i)).unwrap();
        fs.commit().unwrap();
        fs.reclaim().unwrap();
    }
    let (unsafe_, leaked) = check(&mut fs);
    assert_eq!((unsafe_, leaked), (0, 0), "after the ring moved on, the store keeps exactly what the walk keeps");
    let dev = fs.into_dev();
    let mut bitmap2 = vec![0u64; Space::words(DISK)];
    let mut node2 = [0u8; BLOCK];
    let mut events2 = vec![Event::default(); 4096];
    let mut dead2 = vec![Dead::default(); 4096];
    let mut scratch2 = [[0u8; BLOCK]; 3];
    let mut fs = Fs::mount(dev, &mut bitmap2, &mut node2).unwrap();
    assert!(fs.mounted_from_map());
    let (unsafe_, leaked) = check(&mut fs);
    assert_eq!(unsafe_, 0);
    // What the mount keeps beyond the walk is what the dead list says waits: the first reclaim frees it, without
    // walking.
    fs.keep_ledger(&mut events2, &mut dead2, &mut scratch2);
    let before = fs.dev_mut().reads;
    fs.reclaim().unwrap();
    let reclaim_reads = fs.dev_mut().reads - before;
    assert!(fs.space().ledger_valid());
    assert_eq!(check(&mut fs), (0, 0), "after one reclaim the mount keeps exactly what the walk keeps");
    assert!(reclaim_reads < 50, "that reclaim read the dead list, not the trees: {reclaim_reads} reads");
    println!(
        "map oracle: {} mounts, {} from the map, {} ledgers resumed; at most {} blocks kept that a walk frees; mount reads {:?}; after the sweep a mount keeps {leaked} more, freed by one reclaim of {reclaim_reads} reads",
        st.mounts, st.from_map, st.resumed, st.max_leak, st.mount_reads
    );
}

#[test]
fn a_damaged_map_makes_the_mount_walk_and_a_recovery_mount_always_walks() {
    let mut dev = Sparse::new(DISK);
    Fs::format(&mut dev).unwrap();
    let (mut rng, mut transfer, mut st) = (Rng(7), 0u32, Stats::default());
    dev = session(dev, 10, &mut rng, &mut transfer, &mut st);
    // The newest root's map top, both copies, made unreadable.
    let mut root = [0u8; BLOCK];
    let newest = (0..8u64)
        .filter_map(|n| {
            dev.read(n, &mut root).unwrap();
            hpsf::root::Root::decode(&root)
        })
        .max_by_key(|r| r.generation)
        .unwrap();
    assert!(!newest.map.is_none());
    let mut damaged = dev.clone();
    for n in [newest.map.a, newest.map.b] {
        damaged.write(n, &[0xa5; BLOCK]).unwrap();
    }
    {
        let mut bitmap = vec![0u64; Space::words(DISK)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::mount(damaged, &mut bitmap, &mut node).expect("a damaged map is not a damaged volume");
        assert!(!fs.mounted_from_map());
        assert_eq!(fs.generation(), newest.generation);
        let (unsafe_, leaked) = check(&mut fs);
        assert_eq!((unsafe_, leaked), (0, 0), "the walk is the truth");
    }
    let mut bitmap = vec![0u64; Space::words(DISK)];
    let mut node = [0u8; BLOCK];
    let (mut fs, _) = Fs::mount_recover(dev, &mut bitmap, &mut node).unwrap();
    assert!(!fs.mounted_from_map());
    let (unsafe_, leaked) = check(&mut fs);
    assert_eq!((unsafe_, leaked), (0, 0));
}

/// A map whose sums are all right but which misses a block a tree names (an engine fault, made here by hand):
/// the mount trusts it, and scrub finds the block, marks it in use and says so.
#[test]
fn scrub_finds_a_block_the_map_lost_and_keeps_it() {
    use hpsf::root::Root;
    use hpsf::sim::Ram;
    use hpsf::{sum_in, Ptr, META};
    const SMALL: usize = 2048;
    let mut dev = Ram::new(SMALL);
    Fs::format(&mut dev).unwrap();
    let dev = {
        let mut bitmap = vec![0u64; Space::words(SMALL as u64)];
        let mut node = [0u8; BLOCK];
        let mut events = vec![Event::default(); 512];
        let mut dead = vec![Dead::default(); 512];
        let mut scratch = [[0u8; BLOCK]; 3];
        let mut leaves = vec![0u64; map::words(SMALL as u64)];
        let mut bufs = vec![[0u8; BLOCK]; map::buffers(SMALL as u64)];
        let mut fs = Fs::mount(dev, &mut bitmap, &mut node).unwrap();
        fs.keep_ledger(&mut events, &mut dead, &mut scratch);
        fs.keep_map(&mut leaves, &mut bufs).unwrap();
        for i in 0..12u64 {
            fs.put(i % 4, &block(i)).unwrap();
            fs.commit().unwrap();
            fs.reclaim().unwrap();
        }
        fs.into_dev()
    };
    // A healthy volume: scrub checks the map's blocks and finds nothing missing.
    {
        let mut bitmap = vec![0u64; Space::words(SMALL as u64)];
        let mut node = [0u8; BLOCK];
        let mut seen = vec![0u64; Space::words(SMALL as u64)];
        let mut fs = Fs::mount(dev.clone(), &mut bitmap, &mut node).unwrap();
        assert!(fs.mounted_from_map());
        let r = fs.scrub(&mut seen).unwrap();
        assert_eq!((r.lost, r.map_damaged, r.map_missing), (0, 0, 0), "{r:?}");
    }
    // Clear the bit of key 0's data block in the newest map, and make every sum above it agree.
    let mut dev = dev;
    let mut b = [0u8; BLOCK];
    let mut newest: Option<Root> = None;
    for n in 0..8u64 {
        dev.read(n, &mut b).unwrap();
        if let Some(r) = Root::decode(&b) {
            if newest.is_none_or(|x| r.generation > x.generation) {
                newest = Some(r);
            }
        }
    }
    let mut root = newest.unwrap();
    let victim = {
        let mut bitmap = vec![0u64; Space::words(SMALL as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::mount(dev.clone(), &mut bitmap, &mut node).unwrap();
        let mut out = [0u8; BLOCK];
        assert!(fs.get(0, &mut out).unwrap());
        // The data block is the one whose contents are key 0's: find it on the disk.
        (8..SMALL as u64).find(|n| fs.dev_mut().blocks[*n as usize] == out && fs.space().used(*n)).unwrap()
    };
    assert_eq!(map::height(SMALL as u64), 1);
    let top = root.map;
    let mut node = dev.blocks[top.a as usize];
    let leaf_ptr = Ptr::get(&node[..Ptr::BYTES]);
    let mut leaf = dev.blocks[leaf_ptr.a as usize];
    leaf[(victim / 8) as usize] &= !(1 << (victim % 8));
    let leaf_ptr = Ptr { sum: sum_in(META, &leaf), ..leaf_ptr };
    dev.blocks[leaf_ptr.a as usize] = leaf;
    dev.blocks[leaf_ptr.b as usize] = leaf;
    leaf_ptr.put(&mut node[..Ptr::BYTES]);
    root.map = Ptr { sum: sum_in(META, &node), ..top };
    dev.blocks[top.a as usize] = node;
    dev.blocks[top.b as usize] = node;
    root.encode(&mut b, None);
    dev.blocks[Root::slot(root.generation) as usize] = b;
    // The mount trusts the map; scrub finds the block and keeps it from the allocator.
    let mut bitmap = vec![0u64; Space::words(SMALL as u64)];
    let mut node = [0u8; BLOCK];
    let mut seen = vec![0u64; Space::words(SMALL as u64)];
    let mut fs = Fs::mount(dev, &mut bitmap, &mut node).unwrap();
    assert!(fs.mounted_from_map());
    assert!(!fs.space().used(victim), "the map as damaged on purpose");
    let r = fs.scrub(&mut seen).unwrap();
    assert_eq!((r.map_missing, r.first_missing, r.lost), (1, Some(victim), 0), "{r:?}");
    assert!(fs.space().used(victim), "scrub marked it in use");
}
