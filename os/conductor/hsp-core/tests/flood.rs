// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One paired device that asks for as much work as it can, against the others: what a command may cost the
//! node in disk reads, whoever sends it and however often (validation plan, "Abuse and resource limits").
//!
//! The disk counts its reads. The volume is the one a home has: many small objects, the node's own locked
//! snapshot, the allocation map and the ledger.
use hpsf::sim::{Event, Ram};
use hpsf::{Block, BlockDev, Fs, IoError, BLOCK};
use hsp_core::{code, msg, Authority, Core, Rights, Schedule, Volume, FULL_WALKS, FULL_WALK_EVERY, PER_DEVICE, RECOUNT_EVERY, RECOUNT_FLOOR, WORTH_A_WALK};
use hsp_wire::{Limits, Reader};

#[path = "../../testkit/cbor.rs"]
mod cbor;
use cbor::Val;

const DISK: usize = 16_384;
/// Small objects of the family.
const FILES: u64 = 3_000;
/// Objects of the device that floods, from this number on: one for each round.
const SMALL: u64 = 100_000;
const ROUNDS: u64 = 400;
/// Reads that only a walk makes on this volume.
const WALK: u64 = 1_000;
const DAY: u64 = 86_400;

struct Who(u64);
impl Authority for Who {
    fn device(&self) -> u64 {
        self.0
    }
    fn rights(&self, _: u8, _: Option<&[u8]>) -> Rights {
        Rights { read: true, write: true, delete: true, status: true }
    }
    fn volume(&self, _: Option<&[u8]>) -> Volume {
        Volume { snapshot: true, owner: self.0 == 9 }
    }
}

/// The disk, the blocks read from it, and (if asked for) everything written since then.
struct Counted(Ram, u64, Option<Vec<Event>>);
impl BlockDev for Counted {
    fn blocks(&self) -> u64 {
        self.0.blocks()
    }
    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError> {
        self.1 += 1;
        self.0.read(n, out)
    }
    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError> {
        if let Some(l) = self.2.as_mut() {
            l.push(Event::Write(n, Box::new(*data)));
        }
        self.0.write(n, data)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        if let Some(l) = self.2.as_mut() {
            l.push(Event::Flush);
        }
        Ok(())
    }
}

fn leak<T: Clone>(v: T, n: usize) -> &'static mut [T] {
    Box::leak(vec![v; n].into_boxed_slice())
}

struct Node {
    fs: Fs<'static, Counted>,
    core: Core<'static>,
    now: u64,
    request: u64,
}

impl Node {
    fn new() -> Node {
        Node::with(true)
    }

    fn with(map: bool) -> Node {
        Node::sized(DISK, map)
    }

    fn sized(blocks: usize, map: bool) -> Node {
        let mut d = Counted(Ram::new(blocks), 0, None);
        Fs::format(&mut d).unwrap();
        Node::on(d.0, map)
    }

    fn on(ram: Ram, map: bool) -> Node {
        let n = ram.blocks.len() as u64;
        let mut fs = Fs::mount(Counted(ram, 0, None), leak(0u64, hpsf::Space::words(n)), Box::leak(Box::new([0u8; BLOCK]))).unwrap();
        fs.keep_use(Box::leak(Box::new(hpsf::quota::Usage::new())));
        if map {
            fs.keep_ledger(leak(Default::default(), 4096), leak(Default::default(), 4096), Box::leak(Box::new([[0u8; BLOCK]; 3])));
            fs.keep_map(leak(0u64, hpsf::map::words(n)), leak([0u8; BLOCK], hpsf::map::buffers(n))).unwrap();
        }
        fs.forget_transfers().unwrap();
        Node { fs, core: Core::new([7; 32], leak([0u8; 32], 64)), now: 20_000 * DAY, request: 0 }
    }

    /// One command: its error, its answer's fields and the blocks it had the node read.
    fn call(&mut self, who: u64, kind: u64, ns: u64, fields: Vec<(u64, Val)>, data: &[u8]) -> (u64, Vec<(Val, Val)>, u64) {
        self.request += 1;
        let m = |v: Vec<(u64, Val)>| Val::M(v.into_iter().map(|(k, v)| (Val::U(k), v)).collect());
        let bytes = m(vec![(0, Val::U(1)), (1, Val::U(kind)), (2, Val::U(self.request)), (3, Val::U(ns)), (5, m(fields))]).bytes();
        let (mut out, mut data_out) = (vec![0u8; 65_536], vec![0u8; 4 << 20]);
        let before = self.fs.dev_mut().1;
        self.core.set_wall_clock(Some(self.now));
        let r = self.core.handle(&mut self.fs, &Who(who), self.now, &bytes, data, &mut out, &mut data_out).expect("a direct engine never waits");
        assert!(Reader::new(&out[..r.len], &Limits::CONTROL).is_ok());
        let Some(Val::M(a)) = Val::read(&out[..r.len]) else { panic!("an answer that is not a map") };
        let field = |k: u64| a.iter().find(|(f, _)| *f == Val::U(k)).map(|(_, v)| v.clone());
        let error = match field(7) {
            Some(Val::M(e)) => e.iter().find(|(f, _)| *f == Val::U(0)).map_or(u64::MAX, |(_, v)| if let Val::U(v) = v { *v } else { u64::MAX }),
            _ => 0,
        };
        let payload = if let Some(Val::M(p)) = field(5) { p } else { vec![] };
        (error, payload, self.fs.dev_mut().1 - before)
    }

    /// Store one object of `blocks` in one chunk: the error, and the most blocks one of its commands read.
    fn put(&mut self, who: u64, ns: u64, id: u64, base: u64, blocks: usize) -> (u64, u64) {
        let data: Vec<u8> = (0..blocks * BLOCK).map(|i| (i as u64 ^ id) as u8).collect();
        let (e, p, a) = self.call(who, msg::BEGIN_PUT, ns, vec![(0, Val::U(id)), (1, Val::U(1)), (2, Val::U(base))], &[]);
        if e != 0 {
            return (e, a);
        }
        let (t, k) = (p[0].1.clone(), p[1].1.clone());
        let (e, _, b) = self.call(who, msg::PUT_CHUNK, ns, vec![(0, t.clone()), (1, k.clone()), (2, Val::U(0))], &data);
        let (e, c) = if e == 0 {
            let hash: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&data).into();
            let (e, _, c) = self.call(who, msg::COMMIT_OBJECT, ns, vec![(0, t.clone()), (1, k.clone()), (2, Val::A(vec![Val::B(hash.to_vec())])), (3, Val::B(b"m".to_vec())), (4, Val::U(id)), (5, Val::U(base))], &[]);
            (e, c)
        } else {
            (e, 0)
        };
        if e != 0 {
            let (_, _, d) = self.call(who, msg::ABORT_TRANSFER, ns, vec![(0, t), (1, k)], &[]);
            return (e, a.max(b).max(c).max(d));
        }
        (0, a.max(b).max(c))
    }
}

fn status(n: &mut Node) -> (u64, u64) {
    let (_, p, _) = n.call(1, msg::GET_STORAGE_STATUS, 1, vec![], &[]);
    let at = |k: u64| p.iter().find(|(f, _)| *f == Val::U(k)).and_then(|(_, v)| v.uint()).unwrap();
    (at(2), at(4))
}

/// Fill the volume with objects of `blocks` until one is refused: how many fitted.
fn fill(n: &mut Node, who: u64, ns: u64, from: u64, blocks: usize) -> u64 {
    for i in 0..DISK as u64 {
        if !n.fs.space().ledger_valid() {
            // Then every reclaim walks: the clock goes on, so the limit on walks is not what stops the fill.
            n.now += FULL_WALK_EVERY;
        }
        let (e, _) = n.put(who, ns, from + i, 0, blocks);
        if e != 0 {
            assert_eq!(e, code::FULL);
            return i;
        }
    }
    panic!("the volume never fills")
}

/// Small files leave more old metadata behind than data. A volume filled with them takes nearly what it takes
/// without the allocation map, and it can be emptied again without a restart.
#[test]
fn a_volume_filled_with_small_files_can_be_emptied_again() {
    std::thread::scope(|t| {
        for (blocks, map) in [1usize, 2, 4, 16].into_iter().flat_map(|b| [(b, false), (b, true)]) {
            t.spawn(move || {
                let mut n = Node::with(map);
                let stored = fill(&mut n, 1, 1, 1, blocks);
                let (used, live) = status(&mut n);
                println!("map {map}, {blocks} blocks: {stored} stored, {used} used, {live} live");
                assert!(live > DISK as u64 * 3 / 4, "map {map}, objects of {blocks}: full with {live} live blocks of {DISK}");
                // Full to the last block a chunk may take: small objects take what is left beside large ones.
                for small in [8, 2, 1] {
                    fill(&mut n, 1, 1, 100_000 * small as u64, small);
                }
                for id in 1..=stored.min(100) {
                    let (e, _, _) = n.call(1, msg::DELETE_OBJECT, 1, vec![(0, Val::U(id)), (1, Val::U(1))], &[]);
                    assert_eq!(e, 0, "map {map}, objects of {blocks}: delete {id} on a full volume");
                }
                assert_eq!(n.put(1, 1, 50_000, 0, blocks).0, 0, "map {map}, objects of {blocks}: the space is there again");
            });
        }
    });
}

/// A home's volume: many small files and some of the device that will flood, the node's locked snapshot of
/// them, and then full. Also the most one ordinary command read before.
fn full_with_a_snapshot(filler: u64) -> (Node, u64) {
    let mut n = Node::new();
    let mut usual = 0;
    for id in 1..=FILES {
        let (e, reads) = n.put(1, 1, id, 0, 1);
        assert_eq!(e, 0, "object {id}");
        if id > FILES / 2 {
            usual = usual.max(reads);
        }
    }
    for id in 0..ROUNDS {
        assert_eq!(n.put(filler, 2, SMALL + id, 0, 1).0, 0);
    }
    n.core.set_schedule(Some(Schedule::DEFAULT));
    n.core.set_wall_clock(Some(n.now));
    n.core.tick(&mut n.fs, n.now).unwrap();
    for blocks in [512, 64, 8, 1] {
        fill(&mut n, filler, 2, 1000 * blocks as u64, blocks);
    }
    n.now += FULL_WALKS * FULL_WALK_EVERY;
    (n, usual)
}

/// With the node's snapshot on the volume every reclaim walks every tree. A device that deletes something of its
/// own and sends an upload that does not fit, once a second, gets few of them.
#[test]
fn a_device_on_a_full_volume_cannot_keep_the_node_walking() {
    let (mut n, usual) = full_with_a_snapshot(3);
    let (mut walks, mut other, mut of_deletes) = (0u64, 0, vec![]);
    for round in 0..ROUNDS {
        let (gone, _, d) = n.call(3, msg::DELETE_OBJECT, 2, vec![(0, Val::U(SMALL + round)), (1, Val::U(1))], &[]);
        assert_eq!(gone, 0);
        let (e, reads) = n.put(3, 2, 900_000 + round, 0, 1024);
        assert_eq!(e, code::FULL);
        if d >= WALK {
            of_deletes.push(round);
        }
        if reads >= WALK {
            walks += 1;
        } else {
            other = other.max(reads);
        }
        n.now += 1;
    }
    // Deletes are never held up: they write into the reserve, and walk once it is used up.
    let apart = of_deletes.windows(2).map(|w| w[1] - w[0]).min().unwrap_or(ROUNDS);
    println!("deletes that walked: {of_deletes:?}");
    assert!(apart >= 10, "a delete walked {apart} deletes after the last that did");
    println!("{walks} refusals that walked in {ROUNDS} s; the others read at most {other} blocks, an ordinary command {usual}");
    // The allowance, what comes back in that time, and one for each 1/32 of the volume in blocks it wrote.
    let bound = FULL_WALKS + ROUNDS / FULL_WALK_EVERY + 1 + ROUNDS * 20 / (DISK as u64 / WORTH_A_WALK);
    assert!((1..=bound).contains(&walks), "{walks} walks, {bound} at most");
    assert!(other <= 64, "a refusal read {other} blocks");
    // The others are not in the way of it: the family's files are read and deleted as before.
    for id in 1..=20 {
        assert_eq!(n.call(1, msg::GET_OBJECT, 1, vec![(0, Val::U(id))], &[]).0, 0);
        assert_eq!(n.call(1, msg::DELETE_OBJECT, 1, vec![(0, Val::U(id)), (1, Val::U(1))], &[]).0, 0);
    }
}

/// Unfinished uploads are a device's own: one that opens all it may takes nothing from the others.
#[test]
fn a_device_with_every_upload_open_leaves_the_others_theirs() {
    let mut n = Node::new();
    for flooder in 10..13 {
        for i in 0..200u64 {
            let (e, _, _) = n.call(flooder, msg::BEGIN_PUT, 2, vec![(0, Val::U(i)), (1, Val::U(1)), (2, Val::U(0))], &[]);
            assert_eq!(e, if i < PER_DEVICE as u64 { 0 } else { code::TOO_MANY }, "device {flooder}, upload {i}");
        }
    }
    for id in 1..=20 {
        assert_eq!(n.put(1, 1, id, 0, 4).0, 0, "object {id} of a device that behaves");
    }
}

/// Removing snapshots shortens the wait for the next counting walk to its floor and no further, however many are
/// removed (until 2026-12-28 each removal took the difference off again).
#[test]
fn removing_many_snapshots_does_not_pass_the_floor() {
    let mut n = Node::new();
    let owner = 9;
    assert_eq!(n.put(1, 1, 1, 0, 8).0, 0);
    for s in 0..4 {
        assert_eq!(n.call(1, msg::CREATE_SNAPSHOT, 1, vec![(0, Val::U(s)), (1, Val::U(0)), (2, Val::B(b"s".to_vec()))], &[]).0, 0);
    }
    assert_eq!(n.call(owner, msg::SET_QUOTA, 1, vec![(0, Val::U(12))], &[]).0, 0);
    assert_eq!(n.put(1, 1, 2, 0, 8).0, code::QUOTA);
    assert_eq!(n.core.recount_wait(), n.now + RECOUNT_EVERY);
    for s in 0..4 {
        assert_eq!(n.call(1, msg::DELETE_SNAPSHOT, 1, vec![(0, Val::U(s))], &[]).0, 0);
        assert_eq!(n.core.recount_wait(), n.now + RECOUNT_FLOOR, "after {} removals", s + 1);
    }
}

/// The power cut while a full volume is emptied, some deletes walking with no room for a commit: whatever of the
/// writes after the last flush reached the disk, it opens, and every file not deleted is there and whole.
#[test]
fn a_power_cut_while_a_full_volume_is_emptied_loses_nothing() {
    const SMALL_DISK: usize = 2_048;
    const KEPT: std::ops::RangeInclusive<u64> = 1..=10;
    const GONE: std::ops::RangeInclusive<u64> = 11..=70;
    let mut n = Node::sized(SMALL_DISK, true);
    for id in KEPT.chain(GONE) {
        assert_eq!(n.put(1, 1, id, 0, 1).0, 0);
    }
    assert_eq!(n.call(1, msg::CREATE_SNAPSHOT, 1, vec![(0, Val::U(1)), (1, Val::U(0)), (2, Val::B(b"s".to_vec()))], &[]).0, 0);
    for blocks in [128, 8, 1] {
        fill(&mut n, 1, 2, 1000 * blocks as u64, blocks);
    }
    let base = n.fs.dev_mut().0.clone();
    n.fs.dev_mut().2 = Some(vec![]);
    // How many events were on the disk when each delete was answered.
    let mut answered = vec![];
    for id in GONE {
        assert_eq!(n.call(1, msg::DELETE_OBJECT, 1, vec![(0, Val::U(id)), (1, Val::U(1))], &[]).0, 0, "delete {id}");
        answered.push(n.fs.dev_mut().2.as_ref().unwrap().len());
    }
    let events = n.fs.dev_mut().2.take().unwrap();
    let (mut durable, mut flushed, mut rng, mut disks) = (base, 0, 0x5eed_u64, 0);
    for (cut, e) in events.iter().enumerate() {
        // The disk before event `cut`: all up to the last flush, and any of the writes after it.
        if matches!(e, Event::Flush) || cut % 7 == 0 {
            let mut image = durable.clone();
            for w in &events[flushed..cut] {
                rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                if let (Event::Write(at, b), true) = (w, rng >> 63 == 1) {
                    image.write(*at, b).unwrap();
                }
            }
            let mut m = Node::on(image, disks % 2 == 0);
            for id in KEPT {
                assert_eq!(m.call(1, msg::VERIFY_OBJECT, 1, vec![(0, Val::U(id))], &[]).0, 0, "cut {cut}: file {id}");
            }
            assert_eq!(m.call(1, msg::VERIFY_OBJECT, 2, vec![(0, Val::U(128_000))], &[]).0, 0, "cut {cut}");
            for (id, _) in GONE.zip(&answered).filter(|(_, at)| **at <= flushed) {
                assert_ne!(m.call(1, msg::GET_OBJECT, 1, vec![(0, Val::U(id))], &[]).0, 0, "cut {cut}: a delete that was answered");
            }
            disks += 1;
        }
        if matches!(e, Event::Flush) {
            for w in &events[flushed..cut] {
                if let Event::Write(at, b) = w {
                    durable.write(*at, b).unwrap();
                }
            }
            flushed = cut + 1;
        }
    }
    println!("{disks} disks from {} events", events.len());
    assert!(disks > 100);
}
