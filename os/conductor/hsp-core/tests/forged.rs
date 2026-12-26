// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A disk someone else wrote to, with every sum right.
//!
//! The engine's sums are SHA-256 with no key (ADR 0081 suite 1): they find a block a medium damaged, and they
//! do not stop a person who holds the disk from writing blocks whose sums fit. A node takes disks that were
//! out of its sight (a USB disk, a disk put back after a repair), so what it does with such a disk is part of
//! its attack surface. This test makes such disks and gives each to the engine and the command core:
//!
//! 1. A volume is filled through the command core: objects in two namespaces, a second generation, a delete, a
//!    snapshot, with the allocation map and the ledger kept on disk.
//! 2. Every pointer on it is found without knowing any layout: 32 bytes anywhere in a metadata block that name
//!    a block whose sum they hold.
//! 3. A metadata block or a root is changed (bytes, a word, a pointer sent somewhere else, a whole block from
//!    elsewhere), and every sum above it is made right again, up to the roots' own.
//! 4. The disk is mounted both ways and used: lists, reads, a verify, the status, snapshots, an upload, a
//!    delete, a restore, the scheduled work, a reclaim.
//!
//! What must hold: **no panic** (the workspace's tests abort on one), **no endless work** (the disk counts its
//! reads and a run that passes the bound fails), and **every answer is a message in the profile**. What the
//! answers say is not checked: a forged disk may hold anything, and the owner's files are sealed above this
//! layer (`hsp_client::seal`), which is where a changed file is found.
//!
//! The changes come from a fixed seed, so a failure repeats. `HSP_FORGED_RUNS` sets how many disks (default
//! 400); `HSP_FORGED_SEED` another seed; `HSP_FORGED_SAY=1` prints each run's number before it starts.
use hpsf::root::{Root, RING};
use hpsf::sim::Ram;
use hpsf::{sum_in, Block, BlockDev, Fs, IoError, Ptr, BLOCK, ROOT};
use hsp_core::{msg, Authority, Core, Rights, Schedule, Volume};
use hsp_wire::{Item, Limits, Reader, Writer};
use std::collections::{BTreeMap, BTreeSet};

const DISK: usize = 2048;
/// Reads one run may make. A whole run on the volume as it was written makes a few thousand.
const READS: u64 = 2_000_000;

struct Who(u64, bool);

impl Authority for Who {
    fn device(&self) -> u64 {
        self.0
    }
    fn rights(&self, _namespace: u8, _capability: Option<&[u8]>) -> Rights {
        Rights { read: true, write: true, delete: true, status: true }
    }
    fn volume(&self, _capability: Option<&[u8]>) -> Volume {
        Volume { snapshot: true, owner: self.1 }
    }
}

#[derive(Clone)]
enum V {
    U(u64),
    B(Vec<u8>),
    Hashes(Vec<[u8; 32]>),
}

fn req(kind: u64, request: u64, ns: u64, fields: &[(u64, V)]) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    let mut w = Writer::new(&mut buf);
    w.map(5);
    for (k, v) in [(0, 1), (1, kind), (2, request), (3, ns)] {
        w.uint(k);
        w.uint(v);
    }
    w.uint(5);
    w.map(fields.len() as u64);
    for (k, v) in fields {
        w.uint(*k);
        match v {
            V::U(x) => w.uint(*x),
            V::B(b) => w.bytes(b),
            V::Hashes(hs) => {
                w.array(hs.len() as u64);
                for h in hs {
                    w.bytes(h);
                }
            }
        }
    }
    w.finish().unwrap().to_vec()
}

/// An answer's error code and the two fields an upload needs, if they are there. Panics if the bytes are not a
/// message in the profile: that is one of the three things the test is for.
fn parse(out: &[u8]) -> (u64, Option<u64>, Option<Vec<u8>>) {
    fn skip(r: &mut Reader<'_>) {
        match r.next_item().expect("an item") {
            Item::Array(n) => (0..n).for_each(|_| skip(r)),
            Item::Map(n) => (0..2 * n).for_each(|_| skip(r)),
            _ => {}
        }
    }
    let mut r = Reader::new(out, &Limits::CONTROL).expect("an answer in the profile");
    let Some(Item::Map(n)) = r.next_item() else { panic!("an answer that is not a map") };
    let (mut error, mut transfer, mut token) = (0, None, None);
    for _ in 0..n {
        let Some(Item::Uint(k)) = r.next_item() else { panic!("a key that is not a number") };
        match k {
            5 => {
                let Some(Item::Map(m)) = r.next_item() else { panic!("a payload that is not a map") };
                for _ in 0..m {
                    let Some(Item::Uint(f)) = r.next_item() else { panic!("a field that is not a number") };
                    match (f, r.next_item().expect("a value")) {
                        (0, Item::Uint(v)) => transfer = Some(v),
                        (1, Item::Bytes(b)) => token = Some(b.to_vec()),
                        (_, Item::Array(a)) => (0..a).for_each(|_| skip(&mut r)),
                        (_, Item::Map(a)) => (0..2 * a).for_each(|_| skip(&mut r)),
                        _ => {}
                    }
                }
            }
            7 => {
                let Some(Item::Map(m)) = r.next_item() else { panic!("an error that is not a map") };
                for _ in 0..m {
                    let (Some(Item::Uint(f)), Some(Item::Uint(v))) = (r.next_item(), r.next_item()) else { panic!("an error field") };
                    if f == 0 {
                        error = v;
                    }
                }
            }
            _ => skip(&mut r),
        }
    }
    (error, transfer, token)
}

/// A disk that counts what is read from it.
struct Counted {
    ram: Ram,
    reads: u64,
}

impl BlockDev for Counted {
    fn blocks(&self) -> u64 {
        self.ram.blocks()
    }
    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError> {
        self.reads += 1;
        assert!(self.reads <= READS, "more than {READS} reads in one run: work that does not end");
        self.ram.read(n, out)
    }
    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError> {
        self.ram.write(n, data)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

fn chunk(blocks: usize, seed: u8) -> Vec<u8> {
    (0..blocks * BLOCK).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn sha(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

/// The memory a store and a core need, for one run.
struct Room {
    bitmap: Vec<u64>,
    node: Box<Block>,
    hashes: Vec<[u8; 32]>,
    events: Vec<hpsf::ledger::Event>,
    dead: Vec<hpsf::ledger::Dead>,
    scratch: Box<[Block; 3]>,
    leaves: Vec<u64>,
    bufs: Vec<Block>,
}

impl Room {
    fn new() -> Room {
        let n = DISK as u64;
        Room {
            bitmap: vec![0; hpsf::Space::words(n)],
            node: Box::new([0; BLOCK]),
            hashes: vec![[0; 32]; 64],
            events: vec![hpsf::ledger::Event::default(); 2048],
            dead: vec![hpsf::ledger::Dead::default(); 1024],
            scratch: Box::new([[0; BLOCK]; 3]),
            leaves: vec![0; hpsf::map::words(n)],
            bufs: vec![[0; BLOCK]; hpsf::map::buffers(n)],
        }
    }
}

/// One command, answered. A direct engine never waits; the answer must be a message.
fn call<D: BlockDev>(core: &mut Core<'_>, fs: &mut Fs<'_, D>, who: &Who, now: u64, m: &[u8], data: &[u8]) -> (u64, Option<u64>, Option<Vec<u8>>) {
    let (mut out, mut data_out) = (vec![0u8; 65_536], vec![0u8; 1 << 20]);
    core.set_wall_clock(Some(now));
    match core.handle(fs, who, now, m, data, &mut out, &mut data_out) {
        Ok(r) => {
            assert!(r.len <= out.len() && r.data <= data_out.len());
            parse(&out[..r.len])
        }
        Err(_) => (u64::MAX, None, None),
    }
}

#[allow(clippy::too_many_arguments)]
fn upload<D: BlockDev>(core: &mut Core<'_>, fs: &mut Fs<'_, D>, who: &Who, ns: u64, id: u64, base: u64, chunks: &[Vec<u8>], manifest: &[u8]) -> u64 {
    let (e, t, token) = call(core, fs, who, 0, &req(msg::BEGIN_PUT, 1, ns, &[(0, V::U(id)), (1, V::U(chunks.len() as u64)), (2, V::U(base))]), &[]);
    let (Some(t), Some(token)) = (t, token) else { return e.max(1) };
    for (i, c) in chunks.iter().enumerate() {
        let (e, ..) = call(core, fs, who, 0, &req(msg::PUT_CHUNK, 2, ns, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(i as u64))]), c);
        if e != 0 {
            return e;
        }
    }
    let hashes: Vec<[u8; 32]> = chunks.iter().map(|c| sha(c)).collect();
    call(core, fs, who, 0, &req(msg::COMMIT_OBJECT, 3, ns, &[(0, V::U(t)), (1, V::B(token)), (2, V::Hashes(hashes)), (3, V::B(manifest.to_vec())), (4, V::U(id)), (5, V::U(base))]), &[]).0
}

/// The volume the forgeries start from.
fn written() -> Ram {
    let mut d = Ram::new(DISK);
    Fs::format(&mut d).unwrap();
    let mut room = Room::new();
    let mut fs = Fs::mount(d, &mut room.bitmap, &mut room.node).unwrap();
    fs.forget_transfers().unwrap();
    fs.keep_ledger(&mut room.events, &mut room.dead, &mut room.scratch);
    fs.keep_map(&mut room.leaves, &mut room.bufs).unwrap();
    let mut core = Core::new([7; 32], &mut room.hashes);
    let me = Who(1, true);
    for id in 1..=6u64 {
        let chunks: Vec<Vec<u8>> = (0..id % 3 + 1).map(|c| chunk(1 + (c as usize % 2), (id * 8 + c) as u8)).collect();
        assert_eq!(upload(&mut core, &mut fs, &me, 1, id, 0, &chunks, format!("manifest {id}").as_bytes()), 0);
    }
    assert_eq!(upload(&mut core, &mut fs, &me, 2, 5, 0, &[chunk(2, 50)], b"the other namespace"), 0);
    assert_eq!(call(&mut core, &mut fs, &me, 100, &req(msg::CREATE_SNAPSHOT, 4, 1, &[(0, V::U(3)), (1, V::U(0)), (2, V::B(b"kept".to_vec()))]), &[]).0, 0);
    assert_eq!(upload(&mut core, &mut fs, &me, 1, 2, 1, &[chunk(1, 99)], b"manifest 2, again"), 0);
    assert_eq!(call(&mut core, &mut fs, &me, 0, &req(msg::DELETE_OBJECT, 5, 1, &[(0, V::U(4)), (1, V::U(1))]), &[]).0, 0);
    assert_eq!(upload(&mut core, &mut fs, &me, 1, 9, 0, &[chunk(1, 9)], b"manifest 9"), 0);
    fs.into_dev()
}

/// Everything a node does with a disk it was given. Returns the reads it made (0: not mounted) and a number
/// that stands for every answer's code in order.
fn use_it(ram: Ram, recover: bool) -> (u64, u64) {
    let mut room = Room::new();
    let dev = Counted { ram, reads: 0 };
    let opened = if recover { Fs::mount_recover(dev, &mut room.bitmap, &mut room.node).map(|f| f.0) } else { Fs::mount(dev, &mut room.bitmap, &mut room.node) };
    let Ok(mut fs) = opened else { return (0, 0) };
    let _ = fs.forget_transfers();
    fs.keep_ledger(&mut room.events, &mut room.dead, &mut room.scratch);
    let _ = fs.keep_map(&mut room.leaves, &mut room.bufs);
    let mut core = Core::new([7; 32], &mut room.hashes);
    let (me, owner) = (Who(1, false), Who(9, true));
    let (mut request, mut said) = (100, 0u64);
    let mut ask = |core: &mut Core<'_>, fs: &mut Fs<'_, Counted>, who: &Who, now: u64, kind: u64, ns: u64, fields: &[(u64, V)]| {
        request += 1;
        let code = call(core, fs, who, now, &req(kind, request, ns, fields), &[]).0;
        said = said.wrapping_mul(0x100_0000_01b3).wrapping_add(code + 1);
    };
    for ns in [1u64, 2] {
        ask(&mut core, &mut fs, &me, 0, msg::LIST_OBJECTS, ns, &[]);
        ask(&mut core, &mut fs, &me, 0, msg::LIST_OBJECTS, ns, &[(0, V::U(3)), (1, V::U(2))]);
        for id in [1u64, 2, 3, 4, 5, 6, 9, 77] {
            ask(&mut core, &mut fs, &me, 0, msg::GET_OBJECT, ns, &[(0, V::U(id))]);
            for c in 0..4 {
                ask(&mut core, &mut fs, &me, 0, msg::GET_OBJECT, ns, &[(0, V::U(id)), (1, V::U(c))]);
            }
            ask(&mut core, &mut fs, &me, 0, msg::VERIFY_OBJECT, ns, &[(0, V::U(id))]);
        }
    }
    ask(&mut core, &mut fs, &me, 0, msg::GET_STORAGE_STATUS, 1, &[]);
    ask(&mut core, &mut fs, &me, 0, msg::LIST_SNAPSHOTS, 1, &[]);
    // Writes: a new object, a next generation at whatever base, a delete, a snapshot, the scheduled work.
    upload(&mut core, &mut fs, &me, 1, 20, 0, &[chunk(2, 20), chunk(1, 21)], b"stored on the forged disk");
    for base in 0..3 {
        upload(&mut core, &mut fs, &me, 1, 1, base, &[chunk(1, 30 + base as u8)], b"over the first");
    }
    for base in 0..3 {
        ask(&mut core, &mut fs, &me, 0, msg::DELETE_OBJECT, 1, &[(0, V::U(3)), (1, V::U(base))]);
    }
    ask(&mut core, &mut fs, &me, 200, msg::CREATE_SNAPSHOT, 1, &[(0, V::U(5)), (1, V::U(0)), (2, V::B(b"new".to_vec()))]);
    core.set_schedule(Some(Schedule { every: 3600, keep: 2, lock: 0 }));
    for now in [3600u64, 7200, 10_800, 100_000] {
        core.set_wall_clock(Some(now));
        let _ = core.tick(&mut fs, now);
    }
    let _ = fs.reclaim();
    ask(&mut core, &mut fs, &me, 200_000, msg::DELETE_SNAPSHOT, 1, &[(0, V::U(5))]);
    ask(&mut core, &mut fs, &owner, 200_000, msg::RESTORE_SNAPSHOT, 1, &[(0, V::U(3))]);
    for ns in [1u64, 2] {
        ask(&mut core, &mut fs, &me, 0, msg::LIST_OBJECTS, ns, &[]);
        for id in [1u64, 2, 4, 20] {
            ask(&mut core, &mut fs, &me, 0, msg::GET_OBJECT, ns, &[(0, V::U(id)), (1, V::U(0))]);
        }
    }
    let _ = fs.reclaim();
    let _ = fs.commit();
    (fs.into_dev().reads, said)
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// The pointers of a volume, found by their sums alone.
struct Map {
    /// For each root slot that holds a root, and each metadata block: the offsets of its pointers.
    ptrs: BTreeMap<u64, Vec<usize>>,
    /// A metadata block's second copy.
    twin: BTreeMap<u64, u64>,
    roots: Vec<u64>,
}

fn pointers_in(disk: &Ram, block: &Block) -> Vec<usize> {
    let n = disk.blocks.len() as u64;
    let mut found = vec![];
    let mut at = 0;
    while at + Ptr::BYTES <= BLOCK {
        let p = Ptr::get(&block[at..at + Ptr::BYTES]);
        if p.a >= RING && p.a < n && p.b < n && p.matches(&disk.blocks[p.a as usize]) {
            found.push(at);
            at += Ptr::BYTES;
        } else {
            at += 1;
        }
    }
    found
}

fn survey(disk: &Ram) -> Map {
    let mut map = Map { ptrs: BTreeMap::new(), twin: BTreeMap::new(), roots: vec![] };
    let mut todo = vec![];
    for slot in 0..RING {
        if Root::decode(&disk.blocks[slot as usize]).is_some() {
            map.roots.push(slot);
            todo.push(slot);
        }
    }
    while let Some(n) = todo.pop() {
        if map.ptrs.contains_key(&n) {
            continue;
        }
        let block = disk.blocks[n as usize];
        let offsets = pointers_in(disk, &block);
        for at in &offsets {
            let p = Ptr::get(&block[*at..*at + Ptr::BYTES]);
            // Stored twice: metadata, which may hold pointers of its own.
            if p.b != 0 {
                map.twin.insert(p.a, p.b);
                todo.push(p.a);
            }
        }
        map.ptrs.insert(n, offsets);
    }
    map
}

/// Change the disk in one way, in a metadata block or a root.
fn change(disk: &mut Ram, map: &Map, r: &mut Rng) {
    let all: Vec<u64> = map.ptrs.keys().copied().collect();
    let n = all[r.below(all.len())];
    let words = [0u64, 1, 2, RING, DISK as u64 - 1, DISK as u64, DISK as u64 + 1, u64::MAX, u64::MAX / 2, 1 << 32, n];
    let mut block = disk.blocks[n as usize];
    match r.below(6) {
        // A few bytes.
        0 => {
            for _ in 0..1 + r.below(8) {
                block[r.below(BLOCK)] = r.next() as u8;
            }
        }
        // A word that matters to someone: a count, a length, a block number.
        1 => {
            let at = r.below(BLOCK / 8) * 8;
            let w = if r.below(4) == 0 { r.next() % 4096 } else { words[r.below(words.len())] };
            block[at..at + 8].copy_from_slice(&w.to_le_bytes());
        }
        // A pointer sent to another block of the volume: metadata of another kind, data, a root, itself.
        2 | 3 if !map.ptrs[&n].is_empty() => {
            let at = map.ptrs[&n][r.below(map.ptrs[&n].len())];
            let mut p = Ptr::get(&block[at..at + Ptr::BYTES]);
            let to = match r.below(4) {
                0 => n,
                1 => r.below(DISK) as u64,
                _ => all[r.below(all.len())],
            };
            p.a = to;
            p.b = match r.below(3) {
                0 => 0,
                1 => to,
                _ => map.twin.get(&to).copied().unwrap_or(p.b),
            };
            p.put(&mut block[at..at + Ptr::BYTES]);
        }
        // Another metadata block's bytes, whole.
        4 => block = disk.blocks[all[r.below(all.len())] as usize],
        // Its pointers in another order.
        _ => {
            let offsets = &map.ptrs[&n];
            if offsets.len() >= 2 {
                let (i, j) = (offsets[r.below(offsets.len())], offsets[r.below(offsets.len())]);
                let (mut a, mut b) = ([0u8; Ptr::BYTES], [0u8; Ptr::BYTES]);
                a.copy_from_slice(&block[i..i + Ptr::BYTES]);
                b.copy_from_slice(&block[j..j + Ptr::BYTES]);
                block[i..i + Ptr::BYTES].copy_from_slice(&b);
                block[j..j + Ptr::BYTES].copy_from_slice(&a);
            } else {
                block[r.below(BLOCK)] ^= 1 << r.below(8);
            }
        }
    }
    disk.blocks[n as usize] = block;
}

/// Make every sum right again: each pointer takes the sum of the block it now names, children before parents,
/// both copies of a block alike, and each root its own sum last.
fn resum(disk: &mut Ram, map: &Map) {
    fn fix(disk: &mut Ram, map: &Map, n: u64, depth: u32, done: &mut BTreeSet<u64>) {
        if !done.insert(n) || depth > 16 {
            return;
        }
        let Some(offsets) = map.ptrs.get(&n) else { return };
        for at in offsets {
            let p = Ptr::get(&disk.blocks[n as usize][*at..*at + Ptr::BYTES]);
            if p.a == 0 || p.a >= disk.blocks.len() as u64 {
                continue;
            }
            if p.b != 0 {
                fix(disk, map, p.a, depth + 1, done);
            }
            let child = disk.blocks[p.a as usize];
            if p.b != 0 && p.b < disk.blocks.len() as u64 && p.b >= RING && p.b != n {
                disk.blocks[p.b as usize] = child;
            }
            let sum = sum_in(p.domain(), &child);
            disk.blocks[n as usize][*at + 16..*at + Ptr::BYTES].copy_from_slice(&sum);
        }
        if let Some(twin) = map.twin.get(&n) {
            disk.blocks[*twin as usize] = disk.blocks[n as usize];
        }
    }
    let mut done = BTreeSet::new();
    for slot in &map.roots {
        fix(disk, map, *slot, 0, &mut done);
        let block = &mut disk.blocks[*slot as usize];
        let sum = sum_in(ROOT, &block[..BLOCK - 16]);
        block[BLOCK - 16..].copy_from_slice(&sum);
    }
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

#[test]
fn a_disk_forged_with_every_sum_right_is_mounted_and_used_without_a_panic_or_endless_work() {
    let clean = written();
    let map = survey(&clean);
    // The survey found the volume: its roots, and metadata under them.
    assert!(map.roots.len() >= 2 && map.ptrs.len() > 20, "{} roots, {} blocks with pointers", map.roots.len(), map.ptrs.len());
    // Making the sums right changes nothing on a disk nobody changed, and that disk is used whole.
    let mut same = clean.clone();
    resum(&mut same, &map);
    assert!(same.blocks == clean.blocks, "the sums of an unchanged disk are the ones it has");
    let (usual, said) = use_it(clean.clone(), false);
    assert!(usual > 100 && usual < READS / 20, "{usual} reads on the volume as written");
    assert_eq!(use_it(clean.clone(), true).1, said, "the same answers from either mount of the volume as written");

    let (runs, say) = (number("HSP_FORGED_RUNS", 400), number("HSP_FORGED_SAY", 0) == 1);
    let mut r = Rng(number("HSP_FORGED_SEED", 0x9e37_79b9_7f4a_7c15) | 1);
    let (mut mounted, mut most, mut other) = (0u64, 0u64, 0u64);
    for run in 0..runs {
        if say {
            eprintln!("run {run}");
        }
        let mut disk = clean.clone();
        for _ in 0..1 + r.below(3) {
            change(&mut disk, &map, &mut r);
        }
        resum(&mut disk, &map);
        for recover in [false, true] {
            let (reads, answers) = use_it(disk.clone(), recover);
            mounted += u64::from(reads > 0);
            other += u64::from(reads > 0 && answers != said);
            most = most.max(reads);
        }
    }
    // The forgeries are not all turned away at the door, and they are not all without effect: most mount, and
    // a good part of those answer otherwise than the volume as written, so what was forged was read and used.
    assert!(mounted * 2 > runs, "{mounted} of {} mounts of forged disks succeeded: the changes do not reach past the mount", 2 * runs);
    assert!(other * 10 > mounted, "{other} of {mounted} mounted forgeries answered otherwise than the volume as written: the changes are not read");
    eprintln!("{runs} forged disks: {mounted} of {} mounts taken, {other} of them answering otherwise than the volume as written; at most {most} reads in a run ({usual} on the volume as written)", 2 * runs);
}
