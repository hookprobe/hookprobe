// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The engine on a cache with a request queue (`hpsf::sansio`), served by a small event loop as the kernel will
//! serve it. The point: the device sees **exactly** the writes and flushes, in the same order, that the engine
//! makes on a plain device. Then every result of the crash harness holds for this form too.
use hpsf::object::hash;
use hpsf::sansio::{CacheDev, Entry, Request, Slot};
use hpsf::sim::{Event, Ram, Recorder};
use hpsf::{BlockDev, Fs, FsError, IoError, Space, BLOCK};

const DISK: usize = 1024;
const ID: u64 = 7;
const T: u32 = 1;

fn chunk(fill: u8) -> Vec<u8> {
    (0..2 * BLOCK).map(|i| fill.wrapping_mul(31).wrapping_add((i % 251) as u8)).collect()
}

/// What the kernel's event loop does between two runs of an operation: carry out the queued requests in order,
/// then read the blocks the operation found missing.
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
    let missing: Vec<u64> = cache.missing().iter().copied().filter(|m| *m != u64::MAX).collect();
    for n in missing {
        let mut b = [0u8; BLOCK];
        disk.read(n, &mut b).unwrap();
        cache.fill(n, &b);
    }
}

/// Run `op` until it completes, serving the cache in between.
fn drive<'c, B: BlockDev, R>(fs: &mut Fs<'_, &mut CacheDev<'c>>, disk: &mut B, mut op: impl FnMut(&mut Fs<'_, &mut CacheDev<'c>>) -> Result<R, FsError>) -> R {
    for _ in 0..10_000 {
        match fs.run(&mut op) {
            Err(FsError::Io(IoError::Pending)) => serve(fs.dev_mut(), disk),
            Ok(r) => {
                serve(fs.dev_mut(), disk);
                return r;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    panic!("the operation never completed: the cache is too small for it")
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Put(u64, u8),
    Delete(u64),
    Stage(u16, u8),
    CommitObject(u8),
    DeleteObject,
    Snapshot(u64),
    Restore,
    Commit,
    Reclaim,
}

fn apply<D: BlockDev>(fs: &mut Fs<'_, D>, op: Op) -> Result<(), FsError> {
    match op {
        Op::Put(k, f) => fs.put(k, &[f; BLOCK]),
        Op::Delete(k) => fs.delete(k),
        Op::Stage(i, f) => fs.stage_chunk(T, i, &chunk(f)).map(|_| ()),
        // Run one step at a time by `commit_steps`, as the event loop must.
        Op::CommitObject(_) => Ok(()),
        Op::DeleteObject => fs.delete_object(ID),
        Op::Snapshot(n) => match fs.create_snapshot(n, 100, b"label") {
            Ok(_) | Err(FsError::Exists) => Ok(()),
            Err(e) => Err(e),
        },
        Op::Restore => match fs.restore_snapshot(0) {
            Ok(()) | Err(FsError::Missing) => Ok(()),
            Err(e) => Err(e),
        },
        Op::Commit => fs.commit(),
        Op::Reclaim => fs.reclaim(),
    }
}

/// The hashes of chunks `0..n` of the transfer, if all are staged: what an object commit is asked with.
fn staged_hashes<D: BlockDev>(fs: &mut Fs<'_, D>, n: u8) -> Result<Option<Vec<[u8; 32]>>, FsError> {
    let mut hashes = vec![];
    for i in 0..n {
        match fs.staged(T, u16::from(i))? {
            Some(h) => hashes.push(h),
            None => return Ok(None),
        }
    }
    Ok(Some(hashes))
}

/// Run one op of a script with `$run!(fs, closure)`, which runs one operation (directly, or by the event loop
/// until it completes). An object commit is several operations: the hashes, then one per step of the commit.
macro_rules! run_script_op {
    ($fs:ident, $op:expr, $run:ident) => {
        match $op {
            Op::CommitObject(n) => {
                if let Some(h) = $run!($fs, |fs| staged_hashes(fs, n)) {
                    while $run!($fs, |fs| fs.commit_object_step(ID, T, &h, b"manifest")).is_none() {}
                }
            }
            op => {
                $run!($fs, |fs| apply(fs, op));
            }
        }
    };
}

macro_rules! direct {
    ($fs:ident, $f:expr) => {
        call(&mut $fs, $f)
    };
}

fn call<D: BlockDev, R>(fs: &mut Fs<'_, D>, mut f: impl FnMut(&mut Fs<'_, D>) -> Result<R, FsError>) -> R {
    f(fs).unwrap()
}

fn script(seed: u64) -> Vec<Op> {
    let mut s = seed | 1;
    let mut rnd = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    (0..30)
        .map(|i| match rnd() % 9 {
            0 => Op::Put(rnd() % 50, (i % 200) as u8 + 1),
            1 => Op::Delete(rnd() % 50),
            2 => Op::Stage((rnd() % 3) as u16, (i % 200) as u8 + 1),
            3 => Op::CommitObject(1 + (rnd() % 3) as u8),
            4 => Op::DeleteObject,
            5 => Op::Snapshot(rnd() % 3),
            6 => Op::Restore,
            7 => Op::Commit,
            _ => Op::Reclaim,
        })
        .chain([Op::Commit])
        .collect()
}

fn base() -> Ram {
    let mut d = Ram::new(DISK);
    Fs::format(&mut d).unwrap();
    d
}

/// The cache of the main test: small enough that no tree fits (`HPSF_SLOTS` to try others).
fn slots_n() -> usize {
    std::env::var("HPSF_SLOTS").ok().and_then(|v| v.parse().ok()).unwrap_or(SLOTS)
}
const SLOTS: usize = 32;

#[test]
fn the_device_sees_exactly_the_writes_and_flushes_of_the_direct_engine() {
    let mut total_retries = 0u64;
    for seed in 1..=40u64 {
        let ops = script(seed * 7919);
        // Directly on a recording disk.
        let direct = {
            let mut bitmap = vec![0u64; Space::words(DISK as u64)];
            let mut node = [0u8; BLOCK];
            let mut fs = Fs::mount(Recorder::new(base()), &mut bitmap, &mut node).unwrap();
            for op in &ops {
                run_script_op!(fs, *op, direct);
            }
            (fs.generation(), fs.into_dev())
        };
        // Through a small cold cache and a queue, served by the event loop, onto the same kind of disk. The store
        // is attached, not mounted: its opening survey runs in the first operation's runs, as every reclaim's does,
        // and both resume where they stopped, so the cache need not hold the trees.
        let mut disk = Recorder::new(base());
        let mut slots = vec![Slot::default(); slots_n()];
        let mut queue = vec![Entry::default(); 64];
        let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
        assert_eq!(fs.generation(), 0, "nothing read yet");
        macro_rules! via_loop {
            ($fs2:ident, $f:expr) => {
                drive(&mut $fs2, &mut disk, $f)
            };
        }
        for op in &ops {
            run_script_op!(fs, *op, via_loop);
        }
        let generation = fs.generation();
        drop(fs);
        total_retries += cache.retries;
        assert_eq!(generation, direct.0, "seed {seed}");
        assert_eq!(cache.durable(), generation, "seed {seed}: every commit was confirmed by the device");
        let (a, b) = (&direct.1.events, &disk.events);
        assert_eq!(a.len(), b.len(), "seed {seed}: number of device events");
        for (i, (x, y)) in a.iter().zip(b).enumerate() {
            let same = match (x, y) {
                (Event::Write(n, d), Event::Write(m, e)) => n == m && d[..] == e[..],
                (Event::Flush, Event::Flush) => true,
                _ => false,
            };
            assert!(same, "seed {seed}: event {i} differs");
        }
    }
    println!("sans-IO: 40 scripts of 31 operations through {} cache blocks, the device's events identical to the direct engine's; {total_retries} runs stopped for a block and run again", slots_n());
    assert!(total_retries > 100, "the cache was small enough to force many misses");
}

#[test]
fn a_commit_is_durable_only_when_the_device_confirms_its_flush() {
    let mut disk = base();
    let mut slots = vec![Slot::default(); 64];
    let mut queue = vec![Entry::default(); 64];
    let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
    drive(&mut fs, &mut disk, |fs| fs.put(3, &[9; BLOCK]));
    // The commit returns, but nothing is served yet: the device has confirmed nothing.
    fs.run(|fs| fs.commit()).unwrap();
    assert_eq!(fs.generation(), 2);
    let c = fs.dev_mut();
    assert_eq!(c.durable(), 0);
    // The queue: the tree's writes, a flush, the root, the flush that confirms generation 2, in that order.
    let mut kinds = vec![];
    while let Some(r) = c.next_request() {
        kinds.push(match r {
            Request::Write(n, _) => if n < hpsf::root::RING { "root" } else { "write" },
            Request::Flush(None) => "flush",
            Request::Flush(Some(_)) => "flush-commit",
        });
        if matches!(r, Request::Flush(Some(2))) {
            c.done();
            assert_eq!(c.durable(), 2, "durable exactly when that flush is done");
            continue;
        }
        c.done();
        assert_eq!(c.durable(), 0);
    }
    let first_flush = kinds.iter().position(|k| *k == "flush").unwrap();
    assert!(kinds[..first_flush].iter().all(|k| *k == "write") && kinds[first_flush..] == ["flush", "root", "flush-commit"], "{kinds:?}");
}

#[test]
fn an_undone_operation_leaves_no_trace() {
    let mut disk = base();
    // Fill the store so that later operations miss in a cold cache.
    {
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::mount(&mut disk, &mut bitmap, &mut node).unwrap();
        for k in 0..20 {
            fs.put(k * 1000, &[k as u8; BLOCK]).unwrap();
        }
        let h = fs.stage_chunk(T, 0, &chunk(5)).unwrap();
        fs.commit_object(ID, T, &[h], b"m").unwrap();
        fs.commit().unwrap();
    }
    let mut slots = vec![Slot::default(); 256];
    let mut queue = vec![Entry::default(); 64];
    let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
    // The opening survey reads the trees but no chunk data: the chunk below is a miss.
    drive(&mut fs, &mut disk, |_| Ok(()));
    let (gen, used) = (fs.generation(), fs.space().count());
    let r = fs.run(|fs| {
        fs.put(5, &[1; BLOCK])?; // takes blocks
        let mut b = vec![0u8; 2 * BLOCK];
        fs.read_chunk(ID, 0, &mut b)?; // the chunk's data is not in the cache: a miss after blocks were taken
        Ok(())
    });
    assert_eq!(r, Err(FsError::Io(IoError::Pending)));
    assert_eq!((fs.generation(), fs.space().count()), (gen, used), "the blocks it took are given back");
    assert!(fs.dev_mut().next_request().is_none(), "the writes it queued are forgotten");
    assert!(!fs.dev_mut().missing().is_empty());
    // Served, the same operation completes.
    drive(&mut fs, &mut disk, |fs| {
        fs.put(5, &[1; BLOCK])?;
        let mut b = vec![0u8; 2 * BLOCK];
        fs.read_chunk(ID, 0, &mut b)?;
        assert_eq!(hash(&b), hash(&chunk(5)));
        Ok(())
    });
}

/// A store whose trees are far larger than the cache: the opening survey and a reclaim still complete through 32
/// blocks of cache, and find exactly the space map that a direct mount finds.
#[test]
fn a_small_cache_surveys_trees_many_times_its_size() {
    const BIG: usize = 8192;
    let mut disk = Ram::new(BIG);
    Fs::format(&mut disk).unwrap();
    let mut key = 0u64;
    {
        let mut bitmap = vec![0u64; Space::words(BIG as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::mount(&mut disk, &mut bitmap, &mut node).unwrap();
        // Keys far apart, so that each has a path of its own: many tree nodes.
        for round in 0..3u64 {
            for k in 0..120u64 {
                key = (k << 28) | (k * 977 + round) % (1 << 20);
                fs.put(key, &[(k + round) as u8; BLOCK]).unwrap();
            }
            fs.create_snapshot(round, 100, b"s").unwrap();
            fs.commit().unwrap();
        }
    }
    // The direct engine's view, the reference.
    let mut direct = vec![0u64; Space::words(BIG as u64)];
    let mut node = [0u8; BLOCK];
    let (gen, used) = {
        let fs = Fs::mount(&mut disk, &mut direct, &mut node).unwrap();
        (fs.generation(), fs.space().count())
    };
    assert!(used > 2000, "{used} blocks in use: the trees are far larger than the cache");
    let mut slots = vec![Slot::default(); SLOTS];
    let mut queue = vec![Entry::default(); 64];
    let mut cache = CacheDev::new(BIG as u64, &mut slots, &mut queue);
    let mut bitmap = vec![0u64; Space::words(BIG as u64)];
    let mut node2 = [0u8; BLOCK];
    let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node2).unwrap();
    // The opening survey, then a change, a commit and a reclaim (a second full survey).
    drive(&mut fs, &mut disk, |_| Ok(()));
    assert_eq!((fs.generation(), fs.space().count()), (gen, used));
    let mut b = [0u8; BLOCK];
    assert!(drive(&mut fs, &mut disk, |fs| fs.get(key, &mut b)));
    drive(&mut fs, &mut disk, |fs| fs.put(5, &[1; BLOCK]));
    drive(&mut fs, &mut disk, |fs| fs.reclaim());
    let gen2 = fs.generation();
    let used2 = fs.space().count();
    let survey: Vec<bool> = (0..BIG as u64).map(|n| fs.space().used(n)).collect();
    let misses = fs.dev_mut().misses;
    drop(fs);
    // A direct mount of the same disk finds the same map, block for block.
    let mut again = vec![0u64; Space::words(BIG as u64)];
    let fs = Fs::mount(&mut disk, &mut again, &mut node).unwrap();
    assert_eq!(fs.generation(), gen2);
    assert_eq!(fs.space().count(), used2);
    assert!((0..BIG as u64).all(|n| fs.space().used(n) == survey[n as usize]), "the same blocks in use");
    assert!(misses > 1000, "{misses}: the trees went through the cache, not around it");
    println!("sans-IO survey: {used} blocks in use, surveyed twice through {SLOTS} cache blocks; {misses} blocks read on a miss");
}

/// The scripts above without snapshots (a snapshot turns the ledger off), and with more reclaims.
fn script_for_ledger(seed: u64) -> Vec<Op> {
    script(seed)
        .into_iter()
        .enumerate()
        .map(|(i, op)| match op {
            Op::Snapshot(_) | Op::Restore => Op::Put(i as u64 % 50, 7),
            Op::Commit if i % 2 == 0 => Op::Reclaim,
            op => op,
        })
        .collect()
}

#[test]
fn with_an_allocation_ledger_the_device_still_sees_exactly_the_writes_of_the_direct_engine() {
    use hpsf::ledger::{Dead, Event as LEvent};
    let (mut total_retries, mut on_at_end) = (0u64, 0);
    for seed in 1..=40u64 {
        let ops = script_for_ledger(seed * 7919);
        let direct = {
            let mut events = vec![LEvent::default(); 2048];
            let mut dead = vec![Dead::default(); 1024];
            let mut scratch = [[0u8; BLOCK]; 3];
            let mut bitmap = vec![0u64; Space::words(DISK as u64)];
            let mut node = [0u8; BLOCK];
            let mut fs = Fs::mount(Recorder::new(base()), &mut bitmap, &mut node).unwrap();
            fs.keep_ledger(&mut events, &mut dead, &mut scratch);
            for op in &ops {
                run_script_op!(fs, *op, direct);
            }
            (fs.generation(), fs.space().ledger_valid(), fs.into_dev())
        };
        let mut disk = Recorder::new(base());
        let mut slots = vec![Slot::default(); slots_n()];
        let mut queue = vec![Entry::default(); 64];
        let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
        let mut events = vec![LEvent::default(); 2048];
        let mut dead = vec![Dead::default(); 1024];
        let mut scratch = [[0u8; BLOCK]; 3];
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
        // The opening survey first, as a mount does it, then the ledger: the same state as the direct store.
        drive(&mut fs, &mut disk, |_| Ok(()));
        fs.keep_ledger(&mut events, &mut dead, &mut scratch);
        macro_rules! via_loop {
            ($fs2:ident, $f:expr) => {
                drive(&mut $fs2, &mut disk, $f)
            };
        }
        for op in &ops {
            run_script_op!(fs, *op, via_loop);
        }
        let (generation, on) = (fs.generation(), fs.space().ledger_valid());
        drop(fs);
        total_retries += cache.retries;
        on_at_end += usize::from(on);
        assert_eq!((generation, on), (direct.0, direct.1), "seed {seed}");
        let (a, b) = (&direct.2.events, &disk.events);
        assert_eq!(a.len(), b.len(), "seed {seed}: number of device events");
        for (i, (x, y)) in a.iter().zip(b).enumerate() {
            let same = match (x, y) {
                (Event::Write(n, d), Event::Write(m, e)) => n == m && d[..] == e[..],
                (Event::Flush, Event::Flush) => true,
                _ => false,
            };
            assert!(same, "seed {seed}: event {i} differs");
        }
    }
    println!("ledger through the event loop: {on_at_end} of 40 scripts ended with the ledger on; {total_retries} runs stopped and run again");
    assert!(total_retries > 100);
    assert!(on_at_end >= 30, "the ledger stays on through undone runs: {on_at_end} of 40");
}

/// A store whose roots carry an allocation map and a dead list (`hpsf::map`): mounting it reads the map.
fn base_with_map() -> Ram {
    use hpsf::ledger::{Dead, Event as LEvent};
    let mut events = vec![LEvent::default(); 2048];
    let mut dead = vec![Dead::default(); 1024];
    let mut scratch = [[0u8; BLOCK]; 3];
    let mut leaves = vec![0u64; hpsf::map::words(DISK as u64)];
    let mut bufs = vec![[0u8; BLOCK]; hpsf::map::buffers(DISK as u64)];
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(base(), &mut bitmap, &mut node).unwrap();
    fs.keep_ledger(&mut events, &mut dead, &mut scratch);
    fs.keep_map(&mut leaves, &mut bufs).unwrap();
    for i in 0..10u64 {
        fs.put(900 + i % 3, &[i as u8; BLOCK]).unwrap();
        fs.commit().unwrap();
        fs.reclaim().unwrap();
    }
    fs.into_dev()
}

#[test]
fn with_the_allocation_map_the_device_still_sees_exactly_the_writes_of_the_direct_engine() {
    use hpsf::ledger::{Dead, Event as LEvent};
    let (mut total_retries, mut on_at_end) = (0u64, 0);
    for seed in 1..=40u64 {
        let ops = script_for_ledger(seed * 7919);
        let direct = {
            let mut events = vec![LEvent::default(); 2048];
            let mut dead = vec![Dead::default(); 1024];
            let mut scratch = [[0u8; BLOCK]; 3];
            let mut leaves = vec![0u64; hpsf::map::words(DISK as u64)];
            let mut bufs = vec![[0u8; BLOCK]; hpsf::map::buffers(DISK as u64)];
            let mut bitmap = vec![0u64; Space::words(DISK as u64)];
            let mut node = [0u8; BLOCK];
            let mut fs = Fs::mount(Recorder::new(base_with_map()), &mut bitmap, &mut node).unwrap();
            assert!(fs.mounted_from_map());
            fs.keep_ledger(&mut events, &mut dead, &mut scratch);
            fs.keep_map(&mut leaves, &mut bufs).unwrap();
            assert!(fs.space().ledger_valid(), "the ledger resumed from the dead list");
            let mut trace = vec![];
            for op in &ops {
                run_script_op!(fs, *op, direct);
                trace.push((fs.generation(), fs.space().ledger_valid(), fs.space().ledger_waiting()));
            }
            (fs.generation(), fs.space().ledger_valid(), fs.into_dev(), trace)
        };
        let mut disk = Recorder::new(base_with_map());
        let mut slots = vec![Slot::default(); slots_n()];
        let mut queue = vec![Entry::default(); 64];
        let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
        let mut events = vec![LEvent::default(); 2048];
        let mut dead = vec![Dead::default(); 1024];
        let mut scratch = [[0u8; BLOCK]; 3];
        let mut leaves = vec![0u64; hpsf::map::words(DISK as u64)];
        let mut bufs = vec![[0u8; BLOCK]; hpsf::map::buffers(DISK as u64)];
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
        drive(&mut fs, &mut disk, |_| Ok(()));
        assert!(fs.mounted_from_map());
        fs.keep_ledger(&mut events, &mut dead, &mut scratch);
        fs.keep_map(&mut leaves, &mut bufs).unwrap();
        assert!(fs.space().ledger_valid(), "the ledger resumed from the dead list");
        macro_rules! via_loop {
            ($fs2:ident, $f:expr) => {
                drive(&mut $fs2, &mut disk, $f)
            };
        }
        let mut trace = vec![];
        for op in &ops {
            run_script_op!(fs, *op, via_loop);
            trace.push((fs.generation(), fs.space().ledger_valid(), fs.space().ledger_waiting()));
        }
        for (k, (x, y)) in direct.3.iter().zip(&trace).enumerate() {
            assert_eq!(x, y, "seed {seed}: after op {k} {:?}", ops[k]);
        }
        let (generation, on) = (fs.generation(), fs.space().ledger_valid());
        drop(fs);
        total_retries += cache.retries;
        on_at_end += usize::from(on);
        assert_eq!((generation, on), (direct.0, direct.1), "seed {seed}");
        let (a, b) = (&direct.2.events, &disk.events);
        for (i, (x, y)) in a.iter().zip(b).enumerate() {
            let same = match (x, y) {
                (Event::Write(n, d), Event::Write(m, e)) => n == m && d[..] == e[..],
                (Event::Flush, Event::Flush) => true,
                _ => false,
            };
            if !same {
                let show = |e: &Event| match e {
                    Event::Write(n, _) => format!("W{n}"),
                    Event::Flush => "F".into(),
                };
                let ctx = |v: &Vec<Event>| v.iter().skip(i.saturating_sub(6)).take(12).map(show).collect::<Vec<_>>().join(" ");
                panic!("seed {seed}: event {i} differs\n direct {}\n loop   {}\n ops {:?}", ctx(a), ctx(b), ops);
            }
        }
        assert_eq!(a.len(), b.len(), "seed {seed}: number of device events");
    }
    println!("map through the event loop: {on_at_end} of 40 scripts ended with the ledger on; {total_retries} runs stopped and run again");
    assert!(total_retries > 100);
    assert!(on_at_end >= 30, "the ledger stays on through undone runs: {on_at_end} of 40");
}

/// The event loop's other way to serve the cache: up to 32 queued requests handed to the device at once
/// (`CacheDev::request`, HomePods' ask on #1815), then each marked done, in order.
fn serve_batched<B: BlockDev>(cache: &mut CacheDev<'_>, disk: &mut B) {
    while cache.waiting() > 0 {
        let n = cache.waiting().min(32);
        for i in 0..n {
            match cache.request(i).unwrap() {
                Request::Write(b, d) => {
                    let d = *d;
                    disk.write(b, &d).unwrap()
                }
                Request::Flush(_) => disk.flush().unwrap(),
            }
        }
        assert!(cache.request(cache.waiting()).is_none());
        for _ in 0..n {
            cache.done();
        }
    }
    let missing: Vec<u64> = cache.missing().iter().copied().filter(|m| *m != u64::MAX).collect();
    for n in missing {
        let mut b = [0u8; BLOCK];
        disk.read(n, &mut b).unwrap();
        cache.fill(n, &b);
    }
}

/// [`drive`], serving the cache in batches.
fn drive_batched<'c, B: BlockDev, R>(fs: &mut Fs<'_, &mut CacheDev<'c>>, disk: &mut B, mut op: impl FnMut(&mut Fs<'_, &mut CacheDev<'c>>) -> Result<R, FsError>) -> R {
    for _ in 0..10_000 {
        match fs.run(&mut op) {
            Err(FsError::Io(IoError::Pending)) => serve_batched(fs.dev_mut(), disk),
            Ok(r) => {
                serve_batched(fs.dev_mut(), disk);
                return r;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    panic!("the operation never completed")
}

/// Served in batches of up to 32, the device sees exactly what it sees one request at a time.
#[test]
fn queued_requests_served_in_batches_give_the_device_the_same_events() {
    for seed in 1..=10u64 {
        let ops = script(seed * 104_729);
        let mut runs = vec![];
        for batched in [false, true] {
            let mut disk = Recorder::new(base());
            let mut slots = vec![Slot::default(); slots_n()];
            let mut queue = vec![Entry::default(); 64];
            let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
            let mut bitmap = vec![0u64; Space::words(DISK as u64)];
            let mut node = [0u8; BLOCK];
            let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
            macro_rules! one {
                ($fs2:ident, $f:expr) => {
                    drive(&mut $fs2, &mut disk, $f)
                };
            }
            macro_rules! many {
                ($fs2:ident, $f:expr) => {
                    drive_batched(&mut $fs2, &mut disk, $f)
                };
            }
            if batched {
                drive_batched(&mut fs, &mut disk, |_| Ok(()));
                for op in &ops {
                    run_script_op!(fs, *op, many);
                }
            } else {
                drive(&mut fs, &mut disk, |_| Ok(()));
                for op in &ops {
                    run_script_op!(fs, *op, one);
                }
            }
            drop(fs);
            runs.push(disk.events);
        }
        let (one, many) = (&runs[0], &runs[1]);
        assert_eq!(one.len(), many.len(), "seed {seed}");
        for (i, (x, y)) in one.iter().zip(many).enumerate() {
            let same = match (x, y) {
                (Event::Write(n, d), Event::Write(m, e)) => n == m && d[..] == e[..],
                (Event::Flush, Event::Flush) => true,
                _ => false,
            };
            assert!(same, "seed {seed}: event {i} differs");
        }
    }
}

/// Event-loop rounds (one per `Pending`, plus the run that completes) for `op`, serving the cache between.
fn rounds<'c, B: BlockDev, R>(fs: &mut Fs<'_, &mut CacheDev<'c>>, disk: &mut B, mut op: impl FnMut(&mut Fs<'_, &mut CacheDev<'c>>) -> Result<R, FsError>) -> (R, u64) {
    let mut n = 0;
    loop {
        n += 1;
        match fs.run(&mut op) {
            Err(FsError::Io(IoError::Pending)) => serve(fs.dev_mut(), disk),
            Ok(r) => {
                serve(fs.dev_mut(), disk);
                return (r, n);
            }
            Err(e) => panic!("{e:?}"),
        }
    }
}

/// Hints let the event loop bring independent blocks in one round: the records a walk reads one per object, and
/// the blocks of a chunk read in steps. Same answers, same writes; fewer rounds.
#[test]
fn read_ahead_brings_independent_blocks_in_one_round() {
    const SIZE: usize = 16_384;
    let mut base = Ram::new(SIZE);
    Fs::format(&mut base).unwrap();
    let big: Vec<u8> = (0..1024 * BLOCK).map(|i| (i % 253) as u8).collect();
    {
        let mut bitmap = vec![0u64; Space::words(SIZE as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::mount(&mut base, &mut bitmap, &mut node).unwrap();
        for id in 1..=1500u64 {
            let h = fs.stage_chunk(T, 0, &[id as u8; BLOCK]).unwrap();
            fs.commit_object(id, T, &[h], b"m").unwrap();
            if id % 100 == 0 {
                fs.commit().unwrap();
                fs.reclaim().unwrap();
            }
        }
        let h = fs.stage_chunk(T, 0, &big).unwrap();
        fs.commit_object(9999, T, &[h], b"big").unwrap();
        fs.commit().unwrap();
    }
    let mut results = vec![];
    for ahead in [false, true] {
        let mut disk = Recorder::new(base.clone());
        let mut slots = vec![Slot::default(); 32];
        let mut queue = vec![Entry::default(); 64];
        let mut cache = CacheDev::new(SIZE as u64, &mut slots, &mut queue);
        cache.set_read_ahead(ahead);
        let mut bitmap = vec![0u64; Space::words(SIZE as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
        // The mount's walk (format v2 without a map kept: every tree, one record per object).
        let (_, mount) = rounds(&mut fs, &mut disk, |_| Ok(()));
        // A 4 MiB chunk read in steps of 16 blocks, as the HSP core reads it.
        let x = rounds(&mut fs, &mut disk, |fs| fs.chunk(9999, 0)).0;
        let mut data = vec![0u8; 1024 * BLOCK];
        let mut read = 0;
        for at in (0..1024u32).step_by(16) {
            let dst = &mut data[at as usize * BLOCK..(at as usize + 16) * BLOCK];
            read += rounds(&mut fs, &mut disk, |fs| fs.read_chunk_blocks(&x, at, dst)).1;
        }
        assert!(data == big);
        // A reclaim that walks, after one delete.
        rounds(&mut fs, &mut disk, |fs| fs.delete_object(7));
        rounds(&mut fs, &mut disk, |fs| fs.commit());
        let (_, reclaim) = rounds(&mut fs, &mut disk, |fs| fs.reclaim());
        let used = fs.space().count();
        drop(fs);
        results.push((mount, read, reclaim, used, disk.events.len()));
    }
    let (off, on) = (results[0], results[1]);
    println!("event-loop rounds without / with read-ahead: walk mount {} / {}, 4 MiB chunk read {} / {}, walking reclaim {} / {}", off.0, on.0, off.1, on.1, off.2, on.2);
    assert_eq!((off.3, off.4), (on.3, on.4), "the same space in use and the same device writes");
    // A step that needs its blocks takes two rounds: the one that asks for all 16, and the one that completes.
    assert_eq!(on.1, 2 * 64, "every block of a step in one round");
    assert!(on.0 * 5 < off.0 && on.2 * 5 < off.2, "the walk takes far fewer rounds");
}

/// A scrub reads both copies of every metadata block and every block of every chunk. With hints the event loop
/// brings a chunk's blocks 16 at a time and a record's two copies together. The same report, the same writes.
#[test]
fn a_scrub_reads_ahead_and_reports_the_same() {
    const SIZE: usize = 16_384;
    let mut base = Ram::new(SIZE);
    Fs::format(&mut base).unwrap();
    let big: Vec<u8> = (0..1024 * BLOCK).map(|i| (i % 251) as u8).collect();
    let at = {
        let mut bitmap = vec![0u64; Space::words(SIZE as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::mount(&mut base, &mut bitmap, &mut node).unwrap();
        for id in 1..=600u64 {
            let h = fs.stage_chunk(T, 0, &[id as u8; BLOCK]).unwrap();
            fs.commit_object(id, T, &[h], b"m").unwrap();
            if id % 100 == 0 {
                fs.commit().unwrap();
                fs.reclaim().unwrap();
            }
        }
        for id in 0..3u64 {
            let h = fs.stage_chunk(T, 0, &big).unwrap();
            fs.commit_object(9000 + id, T, &[h], b"big").unwrap();
        }
        fs.commit().unwrap();
        fs.reclaim().unwrap();
        fs.chunk(9001, 0).unwrap().start + 500
    };
    // One block of a big chunk is damaged: a loss, to compare as well.
    let mut bad = [0u8; BLOCK];
    base.read(at, &mut bad).unwrap();
    bad[7] ^= 1;
    base.write(at, &bad).unwrap();
    let mut results = vec![];
    for ahead in [false, true] {
        let mut disk = Recorder::new(base.clone());
        let mut slots = vec![Slot::default(); 32];
        let mut queue = vec![Entry::default(); 64];
        let mut cache = CacheDev::new(SIZE as u64, &mut slots, &mut queue);
        cache.set_read_ahead(ahead);
        let mut bitmap = vec![0u64; Space::words(SIZE as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
        rounds(&mut fs, &mut disk, |_| Ok(()));
        let before = disk.events.len();
        let mut seen = vec![0u64; Space::words(SIZE as u64)];
        let (report, n) = rounds(&mut fs, &mut disk, |fs| fs.scrub(&mut seen));
        drop(fs);
        results.push((n, report, disk.events.len() - before, seen));
    }
    let (off, on) = (&results[0], &results[1]);
    println!("event-loop rounds for a scrub without / with read-ahead: {} / {} ({} blocks checked)", off.0, on.0, on.1.checked);
    assert_eq!(off.1, on.1, "the same report");
    assert_eq!(on.1.lost, 1, "the damaged chunk is found: {:?}", on.1);
    assert_eq!((off.2, &off.3), (on.2, &on.3), "the same device writes and the same blocks seen");
    assert!(on.0 * 8 < off.0, "far fewer rounds: {} against {}", on.0, off.0);
}

/// A tree node whose first copy the device does not answer for, while its second copy is read: an operation that
/// reads the node twice (a change reads its path, then each node again to copy it) takes the second copy both
/// times and completes. Before 2026-12-22 the cache answered "no answer" once: the second read of the node was told
/// to wait for the first copy, the event loop asked the device again, and the operation never completed.
#[test]
fn a_copy_the_device_does_not_answer_for_does_not_stop_an_operation_that_reads_it_twice() {
    // A volume with one key committed.
    let mut disk = {
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::mount(base(), &mut bitmap, &mut node).unwrap();
        fs.put(1, &[3; BLOCK]).unwrap();
        fs.commit().unwrap();
        fs.into_dev()
    };
    // The top node of the tree: both copies' block numbers, from the newest root in the ring.
    let top = {
        let mut b = [0u8; BLOCK];
        (0..hpsf::root::RING).filter_map(|n| disk.read(n, &mut b).ok().and_then(|()| hpsf::root::Root::decode(&b))).max_by_key(|r| r.generation).unwrap().tree
    };
    assert!(top.a != 0 && top.b != 0);
    let (mut slots, mut queue) = (vec![Slot::default(); 32], vec![Entry::default(); 64]);
    let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
    drive(&mut fs, &mut disk, |fs| fs.get(1, &mut [0u8; BLOCK]).map(|_| ()));
    fs.dev_mut().forget();
    let mut rounds = 0;
    let done = loop {
        rounds += 1;
        assert!(rounds < 100, "the operation is asked to wait for the same block without end");
        match fs.run(|fs| fs.put(1, &[9; BLOCK])) {
            Ok(()) => break true,
            Err(FsError::Io(IoError::Pending)) => {}
            Err(e) => panic!("{e:?}"),
        }
        let cache = fs.dev_mut();
        while let Some(r) = cache.next_request() {
            if let Request::Write(n, d) = r {
                let d = *d;
                disk.write(n, &d).unwrap();
            }
            cache.done();
        }
        let missing: Vec<u64> = cache.missing().to_vec();
        for n in missing {
            if n == top.a {
                cache.fail(n, IoError::Unavailable);
            } else {
                let mut b = [0u8; BLOCK];
                disk.read(n, &mut b).unwrap();
                cache.fill(n, &b);
            }
        }
    };
    assert!(done);
    let mut out = [0u8; BLOCK];
    assert!(drive_reads(&mut fs, &mut disk, top.a, &mut out));
    assert_eq!(out, [9; BLOCK]);
}

/// Read key 1, with the event loop still not answering for block `away`.
fn drive_reads(fs: &mut Fs<'_, &mut CacheDev<'_>>, disk: &mut Ram, away: u64, out: &mut [u8; BLOCK]) -> bool {
    for _ in 0..100 {
        match fs.run(|fs| fs.get(1, out)) {
            Ok(found) => return found,
            Err(FsError::Io(IoError::Pending)) => {}
            Err(e) => panic!("{e:?}"),
        }
        let cache = fs.dev_mut();
        while let Some(r) = cache.next_request() {
            if let Request::Write(n, d) = r {
                let d = *d;
                disk.write(n, &d).unwrap();
            }
            cache.done();
        }
        let missing: Vec<u64> = cache.missing().to_vec();
        for n in missing {
            if n == away {
                cache.fail(n, IoError::Unavailable);
            } else {
                let mut b = [0u8; BLOCK];
                disk.read(n, &mut b).unwrap();
                cache.fill(n, &b);
            }
        }
    }
    false
}
