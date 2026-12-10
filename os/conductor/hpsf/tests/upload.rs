// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Chunks uploaded in steps (spec section 11a): a 4 MiB chunk under the event loop's budget.
use hpsf::object::{hash, STAGE_STEP};
use hpsf::sansio::{CacheDev, Entry, Request, Slot};
use hpsf::sim::{Fate, Ram, Recorder};
use hpsf::{BlockDev, Fs, FsError, IoError, Space, BLOCK};

const DISK: usize = 16384;
const T: u32 = 5;
/// A 4 MiB chunk.
const BIG: usize = 1024;

/// `blocks` blocks of test data for chunk `i` (stands for ciphertext).
fn data(i: usize, blocks: usize) -> Vec<u8> {
    (0..blocks * BLOCK).map(|b| (i as u8).wrapping_mul(31) ^ ((b / BLOCK) as u8).wrapping_mul(7) ^ ((b % 251) as u8)).collect()
}

fn with_fs<D: BlockDev, R>(dev: D, f: impl FnOnce(&mut Fs<'_, D>) -> R) -> (R, D) {
    let mut bitmap = vec![0u64; Space::words(dev.blocks())];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(dev, &mut bitmap, &mut node).expect("mounts");
    let r = f(&mut fs);
    (r, fs.into_dev())
}

fn formatted() -> Ram {
    let mut d = Ram::new(DISK);
    Fs::format(&mut d).unwrap();
    d
}

/// Upload `d` as chunk `index` in steps of [`STAGE_STEP`] blocks: its hash.
fn stage_in_steps<D: BlockDev>(fs: &mut Fs<'_, D>, index: u16, d: &[u8]) -> Result<[u8; 32], FsError> {
    let mut up = fs.stage_begin(T, index, (d.len() / BLOCK) as u32)?;
    let mut last = None;
    for part in d.chunks(STAGE_STEP * BLOCK) {
        assert!(last.is_none(), "only the last part answers");
        last = fs.stage_part(&mut up, part)?;
    }
    Ok(last.expect("the last part answers the hash"))
}

#[test]
fn a_chunk_staged_in_steps_is_the_chunk_staged_at_once() {
    let (_, _) = with_fs(formatted(), |fs| {
        for (i, blocks) in [1, STAGE_STEP - 1, STAGE_STEP, STAGE_STEP + 1, 100, BIG].into_iter().enumerate() {
            let d = data(i, blocks);
            let h = stage_in_steps(fs, i as u16, &d).unwrap();
            assert_eq!(h, hash(&d), "{blocks} blocks");
            assert_eq!(fs.staged(T, i as u16).unwrap(), Some(h));
        }
        let hashes: Vec<_> = (0..6).map(|i| fs.staged(T, i).unwrap().unwrap()).collect();
        fs.commit_object(1, T, &hashes, b"manifest").unwrap();
        fs.commit().unwrap();
        let mut buf = vec![0u8; BIG * BLOCK];
        for (i, blocks) in [1, STAGE_STEP - 1, STAGE_STEP, STAGE_STEP + 1, 100, BIG].into_iter().enumerate() {
            assert_eq!(fs.read_chunk(1, i, &mut buf).unwrap(), blocks * BLOCK);
            assert_eq!(&buf[..blocks * BLOCK], &data(i, blocks)[..]);
        }
    });
}

#[test]
fn an_upload_under_way_is_not_staged_and_keeps_its_blocks() {
    let mut seen = vec![0u64; Space::words(DISK as u64)];
    let d = data(0, BIG);
    let (_, disk) = with_fs(formatted(), |fs| {
        let mut up = fs.stage_begin(T, 0, BIG as u32).unwrap();
        assert_eq!(fs.stage_part(&mut up, &d[..STAGE_STEP * BLOCK]).unwrap(), None);
        assert_eq!(up.progress(), (STAGE_STEP as u32, BIG as u32));
        // Not a chunk yet: not reported, not committable.
        assert_eq!(fs.staged(T, 0).unwrap(), None);
        assert_eq!(fs.commit_object(1, T, &[hash(&d)], b"m"), Err(FsError::Missing));
        // Its reserved blocks are named in the tree: a reclaim keeps them, so other writes do not land there.
        fs.commit().unwrap();
        fs.reclaim().unwrap();
        for k in 0..200u64 {
            fs.put(k, &[k as u8; BLOCK]).unwrap();
        }
        fs.commit().unwrap();
        fs.reclaim().unwrap();
        // A scrub accounts for them and loses nothing (there is no hash to check yet).
        let r = fs.scrub(&mut seen).unwrap();
        assert_eq!(r.lost, 0);
        for part in d[STAGE_STEP * BLOCK..].chunks(STAGE_STEP * BLOCK) {
            fs.stage_part(&mut up, part).unwrap();
        }
        assert_eq!(fs.staged(T, 0).unwrap(), Some(hash(&d)));
        let mut buf = vec![0u8; BIG * BLOCK];
        fs.commit_object(1, T, &[hash(&d)], b"m").unwrap();
        fs.commit().unwrap();
        assert_eq!(fs.read_chunk(1, 0, &mut buf).unwrap(), BIG * BLOCK);
        assert_eq!(buf, d);
    });
    // An upload begun again starts over; the blocks the first one had reserved are freed.
    let (_, _) = with_fs(disk, |fs| {
        let before = fs.space().count();
        let mut up = fs.stage_begin(T, 1, BIG as u32).unwrap();
        fs.stage_part(&mut up, &d[..BLOCK]).unwrap();
        fs.commit().unwrap();
        let _ = up;
        let up2 = fs.stage_begin(T, 1, BIG as u32).unwrap();
        fs.commit().unwrap();
        for _ in 0..8 {
            fs.put(0, &[1; BLOCK]).unwrap();
            fs.commit().unwrap();
        }
        fs.reclaim().unwrap();
        // One reservation is held, not two (the rest is tree copies the ring of roots still names).
        let held = fs.space().count() - before;
        assert!(held >= BIG as u64 && held < BIG as u64 + BIG as u64 / 2, "the first reservation was freed: {held} blocks held");
        let _ = up2;
    });
}

#[test]
fn a_handle_that_outlived_its_upload_writes_nothing() {
    with_fs(formatted(), |fs| {
        let d = data(3, 40);
        let mut old = fs.stage_begin(T, 7, 40).unwrap();
        fs.stage_part(&mut old, &d[..BLOCK]).unwrap();
        // Begun again: the first handle no longer names what the tree does.
        let mut new = fs.stage_begin(T, 7, 40).unwrap();
        assert_eq!(fs.stage_part(&mut old, &d[BLOCK..2 * BLOCK]), Err(FsError::Mismatch));
        assert_eq!(old.progress(), (1, 40), "a refused step changes nothing");
        // Abandoned: gone.
        fs.abandon_transfer(T, 8).unwrap();
        assert_eq!(fs.stage_part(&mut new, &d[..BLOCK]), Err(FsError::Missing));
        // Finished: a further part is refused.
        let mut up = fs.stage_begin(T, 7, 1).unwrap();
        assert_eq!(fs.stage_part(&mut up, &d[..BLOCK]).unwrap(), Some(hash(&d[..BLOCK])));
        assert_eq!(fs.stage_part(&mut up, &d[..BLOCK]), Err(FsError::TooLarge));
        // Bounds.
        assert_eq!(fs.stage_begin(T, 8, 0).err(), Some(FsError::TooLarge));
        assert_eq!(fs.stage_begin(T, 8, 1025).err(), Some(FsError::TooLarge));
        assert_eq!(fs.stage_begin(T, u16::MAX, 1).err(), Some(FsError::Key));
        let mut up = fs.stage_begin(T, 8, 40).unwrap();
        assert_eq!(fs.stage_part(&mut up, &data(0, STAGE_STEP + 1)), Err(FsError::TooLarge));
        assert_eq!(fs.stage_part(&mut up, &d[..BLOCK - 1]), Err(FsError::TooLarge));
    });
}

#[test]
fn a_loss_of_power_during_a_stepped_upload_leaves_each_chunk_absent_or_whole() {
    let (chunks, blocks) = (2, 100);
    let (_, rec) = with_fs(Recorder::new(formatted()), |fs| {
        let mut hashes = vec![];
        for i in 0..chunks {
            let d = data(i, blocks);
            let mut up = fs.stage_begin(T, i as u16, blocks as u32).unwrap();
            for (k, part) in d.chunks(STAGE_STEP * BLOCK).enumerate() {
                if let Some(h) = fs.stage_part(&mut up, part).unwrap() {
                    hashes.push(h);
                }
                // Commits land while the upload is under way, as other clients' work makes them.
                if k % 3 == 1 {
                    fs.commit().unwrap();
                }
            }
            fs.commit().unwrap();
        }
        fs.commit_object(1, T, &hashes, b"manifest").unwrap();
        fs.commit().unwrap();
    });
    let mut seen = vec![0u64; Space::words(DISK as u64)];
    let (mut staged, mut objects) = (0, 0);
    for cut in 0..=rec.events.len() {
        for fate in [Fate::Lost, Fate::Kept] {
            with_fs(rec.image_at(cut, &|_| fate), |fs| {
                let mut buf = vec![0u8; blocks * BLOCK];
                if fs.object(1).unwrap().is_some() {
                    for i in 0..chunks {
                        assert_eq!(fs.read_chunk(1, i, &mut buf).unwrap(), blocks * BLOCK);
                        assert_eq!(buf, data(i, blocks));
                    }
                    objects += 1;
                }
                for i in 0..chunks {
                    // A chunk is staged whole, with its own hash, or not at all.
                    if let Some(h) = fs.staged(T, i as u16).unwrap() {
                        assert_eq!(h, hash(&data(i, blocks)), "cut {cut}");
                        staged += 1;
                    }
                }
                assert_eq!(fs.scrub(&mut seen).unwrap().lost, 0, "cut {cut}");
                // An upload cut short starts over and completes; the volume still takes a commit.
                let d = data(0, blocks);
                assert_eq!(stage_in_steps(fs, 0, &d).unwrap(), hash(&d));
                fs.commit().unwrap();
            });
        }
    }
    assert!(staged > 0 && objects > 0);
}

mod event_loop {
    use super::*;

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

    /// Upload `chunks` chunks of `blocks` blocks each, one step per operation, through a cache of `slots` blocks and a
    /// queue of `queue` requests, then commit them as object 1: the disk, or `None` if an operation never completes.
    pub fn upload_by_steps(chunks: usize, blocks: usize, slots: usize, queue: usize) -> Option<Ram> {
        let mut disk = formatted();
        let mut sl = vec![Slot::default(); slots];
        let mut q = vec![Entry::default(); queue];
        let mut cache = CacheDev::new(DISK as u64, &mut sl, &mut q);
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
        let op = |fs: &mut Fs<'_, &mut CacheDev<'_>>, disk: &mut Ram, f: &mut dyn FnMut(&mut Fs<'_, &mut CacheDev<'_>>) -> Result<bool, FsError>| -> Option<bool> {
            for _ in 0..100_000 {
                match fs.run(&mut *f) {
                    Ok(done) => {
                        serve(fs.dev_mut(), disk);
                        return Some(done);
                    }
                    Err(FsError::Io(IoError::Pending)) if fs.dev_mut().missing().iter().all(|m| *m == u64::MAX) => return None,
                    Err(FsError::Io(IoError::Pending)) => serve(fs.dev_mut(), disk),
                    Err(FsError::Io(IoError::Device)) => return None,
                    Err(e) => panic!("{e:?}"),
                }
            }
            None
        };
        let mut hashes = vec![];
        for i in 0..chunks {
            let d = data(i, blocks);
            let mut up = None;
            op(&mut fs, &mut disk, &mut |f| {
                up = Some(f.stage_begin(T, i as u16, blocks as u32)?);
                Ok(true)
            })?;
            let mut up = up?;
            for part in d.chunks(STAGE_STEP * BLOCK) {
                let mut h = None;
                op(&mut fs, &mut disk, &mut |f| {
                    h = f.stage_part(&mut up, part)?;
                    Ok(true)
                })?;
                if let Some(h) = h {
                    hashes.push(h);
                }
            }
            op(&mut fs, &mut disk, &mut |f| f.commit().map(|_| true))?;
        }
        assert_eq!(hashes.len(), chunks);
        while !op(&mut fs, &mut disk, &mut |f| Ok(f.commit_object_step(1, T, &hashes, b"manifest")?.is_some()))? {}
        op(&mut fs, &mut disk, &mut |f| f.commit().map(|_| true))?;
        Some(disk)
    }
}

#[test]
fn four_mib_chunks_upload_through_the_event_loop_with_the_k11_budget() {
    let (chunks, blocks) = (3, BIG);
    let disk = event_loop::upload_by_steps(chunks, blocks, 20, 32).expect("a step did not fit 20 cache blocks and 32 requests");
    with_fs(disk, |fs| {
        let mut buf = vec![0u8; blocks * BLOCK];
        for i in 0..chunks {
            assert_eq!(fs.read_chunk(1, i, &mut buf).unwrap(), blocks * BLOCK);
            assert_eq!(buf, data(i, blocks), "chunk {i}");
        }
    });
}

#[test]
#[ignore = "measurement: the smallest queue, then cache, a stepped upload completes with"]
fn measure_the_cache_an_upload_needs() {
    for blocks in [1, STAGE_STEP, BIG] {
        let q = [16, 20, 24, 28, 32, 48, 64].into_iter().find(|q| event_loop::upload_by_steps(2, blocks, 4096, *q).is_some());
        let s = q.and_then(|q| [8, 12, 16, 20, 24, 32].into_iter().find(|s| event_loop::upload_by_steps(2, blocks, *s, q).is_some()));
        eprintln!("chunks of {blocks} blocks: queue {q:?}, then cache {s:?}");
    }
}
