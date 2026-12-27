// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Replication under the event loop (spec section 10): a pass, and a repair, in bounded steps, one volume each.
use hpsf::object::STAGE_STEP;
use hpsf::replica::{replicate, Pass, ReplicaReport, Side};
use std::collections::BTreeSet;
use hpsf::sansio::{CacheDev, Entry, Request, Slot};
use hpsf::sim::Ram;
use hpsf::{BlockDev, Fs, FsError, IoError, Space, BLOCK};

const DISK: usize = 16384;
const P: [u8; 16] = [1; 16];
const S: [u8; 16] = [2; 16];
const T: u32 = 4;

fn data(fill: u8, blocks: usize) -> Vec<u8> {
    (0..blocks * BLOCK).map(|i| fill.wrapping_mul(29) ^ ((i / BLOCK) as u8).wrapping_mul(3) ^ ((i % 241) as u8)).collect()
}

fn volume(id: [u8; 16], primary: Option<[u8; 16]>) -> Ram {
    let mut d = Ram::new(DISK);
    Fs::format_volume(&mut d, id, primary).unwrap();
    d
}

fn mount<D: BlockDev, R>(dev: D, f: impl FnOnce(&mut Fs<'_, D>) -> R) -> (R, D) {
    let mut bitmap = vec![0u64; Space::words(dev.blocks())];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(dev, &mut bitmap, &mut node).expect("mounts");
    let r = f(&mut fs);
    (r, fs.into_dev())
}

fn upload<D: BlockDev>(fs: &mut Fs<'_, D>, id: u64, chunks: &[(u8, usize)]) {
    let hashes: Vec<_> = chunks.iter().enumerate().map(|(i, (f, b))| fs.stage_chunk(T, i as u16, &data(*f, *b)).unwrap()).collect();
    fs.commit_object(id, T, &hashes, b"manifest").unwrap();
    fs.commit().unwrap();
}

/// A primary with small objects, one 4 MiB chunk, and a snapshot holding an older version: chunks to copy.
fn primary() -> (Ram, u64) {
    let (_, p) = mount(volume(P, None), |fs| {
        let small: Vec<(u8, usize)> = (0..40).map(|i| (i as u8, 4)).collect();
        upload(fs, 1, &small);
        upload(fs, 2, &[(200, 1024), (201, 3)]);
        fs.create_snapshot(0, 0, b"label").unwrap();
        // A new version of object 1: the snapshot's version must be copied too.
        upload(fs, 1, &[(77, 5), (78, 6)]);
    });
    (p, 40 + 2 + 2)
}

fn serve(cache: &mut CacheDev<'_>, disk: &mut Ram) {
    while let Some(r) = cache.next_request() {
        if let Request::Write(n, d) = r {
            let d = *d;
            disk.write(n, &d).unwrap();
        }
        cache.done();
    }
    let missing: Vec<u64> = cache.missing().iter().copied().filter(|m| *m != u64::MAX).collect();
    for n in missing {
        let mut b = [0u8; BLOCK];
        disk.read(n, &mut b).unwrap();
        cache.fill(n, &b);
    }
}

thread_local! {
    /// Whether the two caches take read-ahead hints, and the event-loop rounds run (source, destination).
    static AHEAD: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    static ROUNDS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

type Op<'a> = &'a mut dyn FnMut(&mut Fs<'_, &mut CacheDev<'_>>) -> Result<(), FsError>;

/// Run one operation until it completes; `None` if it never can (its reads or writes do not fit).
fn op(fs: &mut Fs<'_, &mut CacheDev<'_>>, disk: &mut Ram, f: Op<'_>) -> Option<()> {
    for _ in 0..100_000 {
        ROUNDS.with(|r| r.set(r.get() + 1));
        match fs.run(&mut *f) {
            Ok(()) => {
                serve(fs.dev_mut(), disk);
                return Some(());
            }
            Err(FsError::Io(IoError::Pending)) if fs.dev_mut().missing().iter().all(|m| *m == u64::MAX) => return None,
            Err(FsError::Io(IoError::Pending)) => serve(fs.dev_mut(), disk),
            Err(FsError::Io(IoError::Device)) => return None,
            Err(e) => panic!("{e:?}"),
        }
    }
    None
}

/// Run a pass (copy and publish) through two event loops of `slots` cache blocks and `queue` requests each. With `busy`, the
/// primary takes a client's commit and a reclaim every few steps. The disks afterwards, the copier's counts, or
/// `None` if a step never completes.
fn copy_by_steps(slots: usize, queue: usize, busy: bool) -> Option<(Ram, Ram, ReplicaReport)> {
    by_steps(slots, queue, busy, primary().0, volume(S, Some(P)), Pass::replicate())
}

/// Run the pass `c` from `pd` to `sd` through two event loops of `slots` cache blocks and `queue` requests each.
fn by_steps(slots: usize, queue: usize, busy: bool, mut pd: Ram, mut sd: Ram, mut c: Pass) -> Option<(Ram, Ram, ReplicaReport)> {
    let (mut psl, mut ssl) = (vec![Slot::default(); slots], vec![Slot::default(); slots]);
    let (mut pq, mut sq) = (vec![Entry::default(); queue], vec![Entry::default(); queue]);
    let mut pc = CacheDev::new(DISK as u64, &mut psl, &mut pq);
    let mut sc = CacheDev::new(DISK as u64, &mut ssl, &mut sq);
    pc.set_read_ahead(AHEAD.with(|a| a.get()));
    sc.set_read_ahead(AHEAD.with(|a| a.get()));
    let (mut pbm, mut sbm) = (vec![0u64; Space::words(DISK as u64)], vec![0u64; Space::words(DISK as u64)]);
    let (mut pn, mut sn) = ([0u8; BLOCK], [0u8; BLOCK]);
    let mut pfs = Fs::attach(&mut pc, &mut pbm, &mut pn).unwrap();
    let mut sfs = Fs::attach(&mut sc, &mut sbm, &mut sn).unwrap();
    let mut buf = vec![0u8; STAGE_STEP * BLOCK];
    let mut steps = 0u64;
    while let Some(side) = c.side() {
        match side {
            Side::Source => op(&mut pfs, &mut pd, &mut |f| c.step_source(f, &mut buf))?,
            Side::Dest => op(&mut sfs, &mut sd, &mut |f| c.step_dest(f, &mut buf))?,
        }
        steps += 1;
        if busy && steps % 7 == 0 {
            // A client deletes what is being copied, then writes enough to reuse the space it freed; the primary
            // commits and reclaims. Only the pin keeps the copy's source from being overwritten.
            if steps == 7 {
                op(&mut pfs, &mut pd, &mut |f| f.delete_object(1).and_then(|_| f.commit()))?;
                op(&mut pfs, &mut pd, &mut |f| f.delete_object(2).and_then(|_| f.commit()))?;
                op(&mut pfs, &mut pd, &mut |f| f.delete_snapshot(0, 0).and_then(|_| f.commit()))?;
            }
            // One write per operation: a write rewrites its tree path, stored twice.
            for j in 0..4 {
                let k = (steps * 4 + j) % 4096;
                op(&mut pfs, &mut pd, &mut |f| f.put(k, &[k as u8; BLOCK]).and_then(|_| f.commit()))?;
            }
            op(&mut pfs, &mut pd, &mut |f| f.reclaim())?;
        }
    }
    let counts = c.report();
    c.release(&mut pfs);
    drop((pfs, sfs));
    Some((pd, sd, counts))
}

#[test]
fn a_pass_copies_and_publishes_through_the_event_loop_with_the_k11_budget() {
    let (p, s, r) = copy_by_steps(32, 32, false).expect("a step did not fit 32 cache blocks and 32 requests");
    let (_, total) = primary();
    assert_eq!((r.chunks, r.resumed, r.copied, r.snapshots, r.removed), (total, 0, 2, 1, 0));
    // The secondary holds the replica: a synchronous pass after it finds nothing to copy or publish, and its
    // read-back (every record of both volumes, every snapshot tree) passes.
    let mut bm = (vec![0u64; Space::words(DISK as u64)], vec![0u64; Space::words(DISK as u64)]);
    let (mut na, mut nb) = ([0u8; BLOCK], [0u8; BLOCK]);
    let mut fp = Fs::mount(p, &mut bm.0, &mut na).unwrap();
    let mut fs = Fs::mount(s, &mut bm.1, &mut nb).unwrap();
    assert_eq!(fs.identity().mirrors, fp.generation());
    let mut buf = vec![0u8; STAGE_STEP * BLOCK];
    let r = replicate(&mut fp, &mut fs, &mut buf).unwrap();
    assert_eq!((r.chunks, r.resumed, r.copied, r.snapshots, r.objects), (0, 0, 0, 0, 2));
    let mut out = vec![0u8; 1024 * BLOCK];
    assert_eq!(fs.read_chunk(2, 0, &mut out).unwrap(), 1024 * BLOCK);
    assert_eq!(out, data(200, 1024));
    // Nothing is left staged.
    assert_eq!(fs.staged(0, 0).unwrap(), None);
}

/// A replica, synchronously made, with damage: a flipped bit in the middle of object 2's 4 MiB chunk and in one of
/// object 1's small chunks.
fn damaged_replica() -> (Ram, Ram) {
    let pd = primary().0;
    let mut bm = (vec![0u64; Space::words(DISK as u64)], vec![0u64; Space::words(DISK as u64)]);
    let (mut na, mut nb) = ([0u8; BLOCK], [0u8; BLOCK]);
    let mut fp = Fs::mount(pd, &mut bm.0, &mut na).unwrap();
    let mut fs = Fs::mount(volume(S, Some(P)), &mut bm.1, &mut nb).unwrap();
    replicate(&mut fp, &mut fs, &mut vec![0u8; STAGE_STEP * BLOCK]).unwrap();
    let (pd, mut sd) = (fp.into_dev(), fs.into_dev());
    let marks: BTreeSet<Vec<u8>> = [data(200, 1024)[500 * BLOCK..501 * BLOCK].to_vec(), data(78, 6)[..BLOCK].to_vec()].into();
    let mut hit = 0;
    for b in sd.blocks.iter_mut() {
        if marks.contains(&b[..]) {
            b[9] ^= 0x10;
            hit += 1;
        }
    }
    assert!(hit >= 2);
    (pd, sd)
}

#[test]
fn a_repair_through_the_event_loop_copies_again_what_the_secondary_lost_with_the_k11_budget() {
    let (pd, sd) = damaged_replica();
    let (_, s, r) = by_steps(32, 32, false, pd, sd, Pass::repair()).expect("a step did not fit 32 cache blocks and 32 requests");
    assert_eq!((r.repaired, r.unrepaired, r.copied), (2, 0, 2));
    let mut bm = vec![0u64; Space::words(DISK as u64)];
    let mut n = [0u8; BLOCK];
    let mut fs = Fs::mount(s, &mut bm, &mut n).unwrap();
    let mut out = vec![0u8; 1024 * BLOCK];
    assert_eq!(fs.read_chunk(2, 0, &mut out).unwrap(), 1024 * BLOCK);
    assert_eq!(out, data(200, 1024));
    assert_eq!(fs.read_chunk(1, 1, &mut out).unwrap(), 6 * BLOCK);
    assert_eq!(out[..6 * BLOCK], data(78, 6)[..]);
}

#[test]
#[ignore = "measurement: the smallest queue, then cache, a repair completes with"]
fn measure_the_cache_a_repair_needs() {
    let run = |sl: usize, q: usize| {
        let (pd, sd) = damaged_replica();
        by_steps(sl, q, false, pd, sd, Pass::repair()).is_some()
    };
    let q = [16, 20, 24, 28, 32, 48, 64].into_iter().find(|q| run(4096, *q));
    let s = q.and_then(|q| [8, 12, 16, 20, 24, 32].into_iter().find(|s| run(*s, q)));
    eprintln!("a repair: queue {q:?}, then cache {s:?}");
}

/// What a volume holds: every object's info and manifest length, and every snapshot's info.
fn held(d: Ram) -> (Vec<String>, Ram) {
    mount(d, |fs| {
        let mut out = vec![];
        let mut from = 0;
        while let Some(id) = fs.next_object(from).unwrap() {
            from = id + 1;
            out.push(format!("{:?}", fs.object(id).unwrap()));
        }
        for n in 0..64 {
            if let Some(i) = fs.snapshot(n).unwrap() {
                out.push(format!("{i:?}"));
            }
        }
        out.push(format!("mirrors {}", fs.identity().mirrors));
        out
    })
}

#[test]
fn a_primary_that_deletes_and_reuses_what_is_being_copied_does_not_reach_the_pass() {
    let (_, quiet, _) = copy_by_steps(32, 32, false).unwrap();
    let (_, busy, r) = copy_by_steps(32, 32, true).expect("the pass completes while the primary changes");
    let (_, total) = primary();
    assert_eq!((r.chunks, r.copied, r.snapshots), (total, 2, 1));
    // The replica is the commit the pass started from, whatever the primary did meanwhile.
    let (a, _) = held(quiet);
    let (b, _) = held(busy);
    assert_eq!(a.len(), 4);
    assert_eq!(a, b);
}

#[test]
#[ignore = "measurement: the smallest queue, then cache, a pass completes with"]
fn measure_the_cache_a_pass_needs() {
    let q = [16, 20, 24, 28, 32, 48, 64].into_iter().find(|q| copy_by_steps(4096, *q, false).is_some());
    let s = q.and_then(|q| [8, 12, 16, 20, 24, 32].into_iter().find(|s| copy_by_steps(*s, q, false).is_some()));
    eprintln!("a pass: queue {q:?}, then cache {s:?}");
}

/// Rounds of the two event loops for a pass and for a repair, without and with read-ahead: the same volumes result.
#[test]
fn a_pass_and_a_repair_read_ahead_and_leave_the_same_volumes() {
    let mut results = vec![];
    for ahead in [false, true] {
        AHEAD.with(|a| a.set(ahead));
        ROUNDS.with(|r| r.set(0));
        let (p, s, r) = copy_by_steps(32, 32, false).unwrap();
        let pass = ROUNDS.with(|r| r.replace(0));
        let (pd, sd) = damaged_replica();
        let (p2, s2, r2) = by_steps(32, 32, false, pd, sd, Pass::repair()).unwrap();
        let repair = ROUNDS.with(|r| r.replace(0));
        results.push((pass, repair, (p.blocks, s.blocks, r, p2.blocks, s2.blocks, r2)));
    }
    AHEAD.with(|a| a.set(true));
    let (off, on) = (&results[0], &results[1]);
    println!("event-loop rounds without / with read-ahead: a pass {} / {}, a repair {} / {}", off.0, on.0, off.1, on.1);
    assert!(off.2 == on.2, "the same blocks on both volumes and the same reports");
    assert!(on.0 * 2 < off.0 && on.1 * 3 < off.1, "fewer rounds: a pass {} against {}, a repair {} against {}", on.0, off.0, on.1, off.1);
}

/// A primary with every snapshot it can have, each of another tree: before each one an object is added and the
/// one before it removed.
fn full_of_snapshots() -> Ram {
    let (_, p) = mount(volume(P, None), |fs| {
        upload(fs, 100, &[(100, 2)]);
        for n in 0..64u64 {
            upload(fs, 101 + n, &[(n as u8, 2)]);
            fs.delete_object(100 + n).unwrap();
            // Every second one locked: the lock goes with the snapshot.
            fs.create_snapshot(n, if n % 2 == 0 { 1_000 + n } else { 0 }, b"label").unwrap();
            fs.commit().unwrap();
        }
    });
    p
}

/// What a volume holds, by its objects and every snapshot: to compare two volumes.
fn all_of(d: Ram) -> (Vec<String>, Ram) {
    mount(d, |fs| {
        let mut out = vec![];
        for id in 90..400u64 {
            if let Some(o) = fs.object(id).unwrap() {
                out.push(format!("object {id}: generation {} chunks {}", o.generation, o.chunks));
            }
        }
        for n in 0..64u64 {
            if let Some(s) = fs.snapshot(n).unwrap() {
                out.push(format!("snapshot {n}: generation {} locked until {}", s.generation, s.lock_until));
            }
        }
        out
    })
}

#[test]
fn a_volume_full_of_snapshots_is_replicated_and_restored_through_the_event_loop_with_the_k11_budget() {
    // The first pass: all 64 snapshots built on the secondary.
    let (p, s, r) = by_steps(32, 32, false, full_of_snapshots(), volume(S, Some(P)), Pass::replicate()).expect("a step of the first pass did not fit");
    assert_eq!((r.snapshots, r.snapshots_removed, r.objects), (64, 0, 1), "{r:?}");
    let ((), p) = mount(p, |fs| {
        // A month of the schedule and of use: the ten oldest of the node's snapshots go and ten are taken, an
        // old snapshot is restored, and objects come and go.
        for n in 32..42u64 {
            fs.delete_snapshot(n, u64::MAX).unwrap();
            fs.commit().unwrap();
        }
        fs.restore_snapshot(20).unwrap();
        fs.commit().unwrap();
        for n in 32..42u64 {
            upload(fs, 300 + n, &[(n as u8, 3)]);
            fs.create_snapshot(n, 5_000 + n, b"newer").unwrap();
            fs.commit().unwrap();
        }
    });
    let (p, s, r) = by_steps(32, 32, false, p, s, Pass::replicate()).expect("a step of the second pass did not fit");
    assert_eq!(r.snapshots, 10, "only the ten that changed are built again: {r:?}");
    let (primary, p) = all_of(p);
    let (secondary, s) = all_of(s);
    assert_eq!(primary, secondary);
    assert_eq!(primary.iter().filter(|l| l.starts_with("snapshot")).count(), 64);

    // The primary is lost: a replacement gets everything back, snapshots and locks too.
    drop(p);
    let (_, back, r) = by_steps(32, 32, false, s, volume(P, None), Pass::restore()).expect("a step of the recovery did not fit");
    assert_eq!(r.snapshots, 64, "{r:?}");
    let (restored, back) = all_of(back);
    assert_eq!(restored, primary);
    // A locked snapshot is still locked on the restored primary.
    mount(back, |fs| assert_eq!(fs.delete_snapshot(34, 4_000), Err(FsError::Locked)));
}
