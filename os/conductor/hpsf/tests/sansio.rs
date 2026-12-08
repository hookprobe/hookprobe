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

/// Mount through the cache: attempts with throw-away memory until the cache holds what the survey reads.
fn warm<B: BlockDev>(cache: &mut CacheDev<'_>, disk: &mut B) {
    for _ in 0..10_000 {
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        match Fs::mount(&mut *cache, &mut bitmap, &mut node) {
            Ok(_) => return,
            Err(FsError::Io(IoError::Pending)) => serve(cache, disk),
            Err(e) => panic!("{e:?}"),
        }
    }
    panic!("never mounted");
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
        Op::CommitObject(n) => {
            let mut hashes = vec![];
            for i in 0..n {
                match fs.staged(T, u16::from(i))? {
                    Some(h) => hashes.push(h),
                    None => return Ok(()),
                }
            }
            if hashes.is_empty() {
                return Ok(());
            }
            fs.commit_object(ID, T, &hashes, b"manifest").map(|_| ())
        }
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
                apply(&mut fs, *op).unwrap();
            }
            (fs.generation(), fs.into_dev())
        };
        // Through a cold cache of 96 blocks and a queue, served by the event loop, onto the same kind of disk. 96 is
        // about the smallest that holds what one reclaim reads (the trees of the live root and every snapshot); with
        // 48 a reclaim cannot complete, which is the documented limit of this form.
        let mut disk = Recorder::new(base());
        let mut slots = vec![Slot::default(); 96];
        let mut queue = vec![Entry::default(); 64];
        let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
        warm(&mut cache, &mut disk);
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::mount(&mut cache, &mut bitmap, &mut node).expect("the cache is warm");
        for op in &ops {
            drive(&mut fs, &mut disk, |fs| apply(fs, *op));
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
    println!("sans-IO: 40 scripts of 31 operations, the device's events identical to the direct engine's; {total_retries} operations undone and run again");
    assert!(total_retries > 100, "the cache was small enough to force many misses");
}

#[test]
fn a_commit_is_durable_only_when_the_device_confirms_its_flush() {
    let mut disk = base();
    let mut slots = vec![Slot::default(); 64];
    let mut queue = vec![Entry::default(); 64];
    let mut cache = CacheDev::new(DISK as u64, &mut slots, &mut queue);
    warm(&mut cache, &mut disk);
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(&mut cache, &mut bitmap, &mut node).unwrap();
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
    warm(&mut cache, &mut disk);
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(&mut cache, &mut bitmap, &mut node).unwrap();
    // Evict by touching many other blocks? The cache holds the survey's reads; force misses by a fresh object read.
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
