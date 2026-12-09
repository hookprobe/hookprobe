// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Objects of more than 62 chunks: records with extent lists (spec section 5a).
use hpsf::object::{hash, merkle_root, Merkle, INLINE_CHUNKS, LIST_EXTENTS, MAX_CHUNKS};
use hpsf::replica::{replicate, restore};
use hpsf::sim::{Fate, Ram, Recorder};
use hpsf::{BlockDev, Fs, FsError, Space, BLOCK};

const DISK: usize = 16384;
const T: u32 = 3;

/// Chunk `i` of a test object: one block whose bytes depend on `i` and `salt` (stands for ciphertext).
fn chunk(i: usize, salt: u8) -> Vec<u8> {
    (0..BLOCK).map(|b| (i as u8).wrapping_mul(7) ^ ((i >> 8) as u8).wrapping_mul(13) ^ salt ^ ((b % 253) as u8)).collect()
}

fn with_fs<D: BlockDev, R>(dev: D, f: impl FnOnce(&mut Fs<'_, D>) -> R) -> (R, D) {
    let mut bitmap = vec![0u64; Space::words(dev.blocks())];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(dev, &mut bitmap, &mut node).expect("mounts");
    let r = f(&mut fs);
    (r, fs.into_dev())
}

fn volume(id: [u8; 16], primary: Option<[u8; 16]>) -> Ram {
    let mut d = Ram::new(DISK);
    Fs::format_volume(&mut d, id, primary).unwrap();
    d
}

fn upload<D: BlockDev>(fs: &mut Fs<'_, D>, id: u64, n: usize, salt: u8) -> Result<u64, FsError> {
    let mut hashes = vec![];
    for i in 0..n {
        hashes.push(fs.stage_chunk(T, i as u16, &chunk(i, salt))?);
        // As an upload does: staged chunks become durable as it goes, and what staging rewrote can be reclaimed.
        if i % 50 == 49 {
            fs.commit()?;
            fs.reclaim()?;
        }
    }
    fs.commit_object(id, T, &hashes, b"manifest")
}

/// Every chunk of `id` reads back as written, and the record's Merkle root is RFC 9162's over their hashes.
fn check<D: BlockDev>(fs: &mut Fs<'_, D>, id: u64, n: usize, salt: u8) {
    let info = fs.object(id).unwrap().expect("the object exists");
    assert_eq!(info.chunks, n);
    let hashes: Vec<_> = (0..n).map(|i| hash(&chunk(i, salt))).collect();
    assert_eq!(info.merkle_root, merkle_root(&hashes));
    let mut buf = vec![0u8; BLOCK];
    for i in 0..n {
        assert_eq!(fs.read_chunk(id, i, &mut buf).unwrap(), BLOCK);
        assert_eq!(buf, chunk(i, salt), "chunk {i} of {n}");
    }
    assert_eq!(fs.read_chunk(id, n, &mut buf), Err(FsError::Missing));
}

#[test]
fn the_streaming_merkle_root_is_rfc_9162s() {
    let hashes: Vec<[u8; 32]> = (0..300u32).map(|i| hash(&i.to_le_bytes())).collect();
    for n in 0..=hashes.len() {
        let mut m = Merkle::new();
        hashes.iter().take(n).for_each(|h| m.push(h));
        assert_eq!(m.root(), merkle_root(&hashes[..n]), "{n} leaves");
    }
}

#[test]
fn objects_of_every_size_round_trip_across_the_format_boundaries() {
    assert_eq!((INLINE_CHUNKS, LIST_EXTENTS, MAX_CHUNKS), (62, 85, 7990));
    let sizes = [1, INLINE_CHUNKS, INLINE_CHUNKS + 1, LIST_EXTENTS, LIST_EXTENTS + 1, 2 * LIST_EXTENTS, 2 * LIST_EXTENTS + 1];
    let mut d = Ram::new(DISK);
    Fs::format(&mut d).unwrap();
    let (_, d) = with_fs(d, |fs| {
        for (k, n) in sizes.iter().enumerate() {
            assert_eq!(upload(fs, k as u64, *n, k as u8), Ok(1));
            fs.commit().unwrap();
        }
        // A new generation of a large object, smaller: the record changes form.
        assert_eq!(upload(fs, 6, 10, 99), Ok(2));
        fs.commit().unwrap();
        // Too many chunks is refused before anything is read.
        let h = [0u8; 32];
        assert_eq!(fs.commit_object(9, T, &vec![h; MAX_CHUNKS + 1], b""), Err(FsError::TooLarge));
    });
    // After a remount (its survey walks the lists), every object is whole.
    with_fs(d, |fs| {
        for (k, n) in sizes.iter().enumerate().take(6) {
            check(fs, k as u64, *n, k as u8);
        }
        check(fs, 6, 10, 99);
    });
}

#[test]
fn reclaim_keeps_what_a_large_object_names_and_frees_it_after_its_delete() {
    let mut d = Ram::new(DISK);
    Fs::format(&mut d).unwrap();
    with_fs(d, |fs| {
        fs.reclaim().unwrap();
        let empty = fs.space().count();
        upload(fs, 1, 300, 1).unwrap();
        fs.commit().unwrap();
        // Churn far beyond the ring: every block the object names must survive every reclaim.
        for r in 0..40u64 {
            fs.put(r % 5, &[r as u8; BLOCK]).unwrap();
            fs.commit().unwrap();
            fs.reclaim().unwrap();
        }
        check(fs, 1, 300, 1);
        // 300 chunks, 4 lists stored twice, the record twice, at least.
        assert!(fs.space().count() >= empty + 300 + 8 + 2);
        let before = fs.space().count();
        fs.delete_object(1).unwrap();
        // The same churn as before, so the ring holds the same kind of roots, none naming the object.
        for r in 0..10u64 {
            fs.put(r % 5, &[r as u8; BLOCK]).unwrap();
            fs.commit().unwrap();
        }
        fs.reclaim().unwrap();
        let after = fs.space().count();
        assert!(after + 300 + 8 + 2 <= before, "the object's blocks are free again: {after} in use, {before} before");
    });
}

/// The blocks holding a copy of extent list `j` of an object written with `salt`: the list's first extent is
/// chunk `j * LIST_EXTENTS`, whose hash sits at bytes 16..48.
fn list_copies(d: &Ram, j: usize, salt: u8) -> Vec<usize> {
    let h = hash(&chunk(j * LIST_EXTENTS, salt));
    d.blocks.iter().enumerate().filter(|(_, b)| b[16..48] == h && b[..8] != [0; 8]).map(|(n, _)| n).collect()
}

/// The block holding chunk `i` (salt `salt`).
fn chunk_block(d: &Ram, i: usize, salt: u8) -> usize {
    let c = chunk(i, salt);
    d.blocks.iter().position(|b| b[..] == c[..]).expect("the chunk is on the disk")
}

#[test]
fn scrub_repairs_extent_lists_and_reports_a_lost_chunk_of_a_large_object() {
    let mut d = Ram::new(DISK);
    Fs::format(&mut d).unwrap();
    let (_, mut d) = with_fs(d, |fs| {
        upload(fs, 1, 200, 5).unwrap();
        fs.commit().unwrap();
    });
    // One copy of each of the three lists damaged, and one chunk in the last list.
    for j in 0..3 {
        let copies = list_copies(&d, j, 5);
        assert_eq!(copies.len(), 2, "list {j} is stored twice");
        d.blocks[copies[j % 2]][100] ^= 0xff;
    }
    let lost = chunk_block(&d, 190, 5);
    d.blocks[lost][7] ^= 1;
    let (r, d) = with_fs(d, |fs| {
        let mut seen = vec![0u64; Space::words(DISK as u64)];
        fs.scrub(&mut seen).unwrap()
    });
    assert_eq!((r.repaired, r.lost, r.first_lost), (3, 1, Some(lost as u64)));
    for j in 0..3 {
        let copies = list_copies(&d, j, 5);
        assert_eq!(d.blocks[copies[0]], d.blocks[copies[1]], "list {j} repaired");
    }
    // A second scrub repairs nothing more and still reports the chunk.
    let (r2, _) = with_fs(d, |fs| {
        let mut seen = vec![0u64; Space::words(DISK as u64)];
        fs.scrub(&mut seen).unwrap()
    });
    assert_eq!((r2.repaired, r2.lost, r2.checked), (0, 1, r.checked));
}

#[test]
fn a_large_object_and_its_older_version_replicate_and_restore() {
    const P: [u8; 16] = [1; 16];
    const S: [u8; 16] = [2; 16];
    let (_, p) = with_fs(volume(P, None), |fs| {
        upload(fs, 1, 150, 1).unwrap();
        fs.create_snapshot(0, 0, b"").unwrap();
        upload(fs, 1, 100, 2).unwrap();
        fs.commit().unwrap();
    });
    let mut buf = vec![0u8; BLOCK];
    let mut bm = (vec![0u64; Space::words(DISK as u64)], vec![0u64; Space::words(DISK as u64)]);
    let (mut na, mut nb) = ([0u8; BLOCK], [0u8; BLOCK]);
    let mut fp = Fs::mount(p, &mut bm.0, &mut na).unwrap();
    let mut fsec = Fs::mount(volume(S, Some(P)), &mut bm.1, &mut nb).unwrap();
    let r = replicate(&mut fp, &mut fsec, &mut buf).unwrap();
    assert_eq!((r.chunks, r.snapshots), (250, 1));
    let s = fsec.into_dev();
    drop(fp);
    // The primary is lost; a replacement is rebuilt from the secondary, history included.
    let mut bm2 = (vec![0u64; Space::words(DISK as u64)], vec![0u64; Space::words(DISK as u64)]);
    let (mut nc, mut nd) = ([0u8; BLOCK], [0u8; BLOCK]);
    let mut fsec = Fs::mount(s, &mut bm2.0, &mut nc).unwrap();
    let mut fnew = Fs::mount(volume(P, None), &mut bm2.1, &mut nd).unwrap();
    restore(&mut fsec, &mut fnew, &mut buf).unwrap();
    check(&mut fnew, 1, 100, 2);
    fnew.restore_snapshot(0).unwrap();
    check(&mut fnew, 1, 150, 1);
}

#[test]
fn a_loss_of_power_while_a_large_object_commits_leaves_it_absent_or_whole() {
    let mut d = Ram::new(DISK);
    Fs::format(&mut d).unwrap();
    let (_, rec) = with_fs(Recorder::new(d), |fs| {
        upload(fs, 1, 120, 9).unwrap();
        fs.commit().unwrap();
    });
    let (mut absent, mut whole) = (0, 0);
    for cut in 0..=rec.events.len() {
        for fate in [Fate::Lost, Fate::Kept] {
            let image = rec.image_at(cut, &|_| fate);
            with_fs(image, |fs| {
                if fs.object(1).unwrap().is_some() {
                    check(fs, 1, 120, 9);
                    whole += 1;
                } else {
                    absent += 1;
                }
                // The volume still takes a commit.
                fs.put(1, &[1; BLOCK]).unwrap();
                fs.commit().unwrap();
            });
        }
    }
    assert!(absent > 0 && whole > 0);
}

mod event_loop {
    use super::*;
    use hpsf::sansio::{CacheDev, Entry, Request, Slot};
    use hpsf::IoError;

    fn serve(cache: &mut CacheDev<'_>, disk: &mut Ram) {
        while let Some(r) = cache.next_request() {
            match r {
                Request::Write(n, d) => {
                    let d = *d;
                    disk.write(n, &d).unwrap()
                }
                Request::Flush(_) => {}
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

    /// Commit an object of `n` staged chunks through a cache of `slots` blocks: whether it completes.
    pub fn commit_completes(n: usize, slots: usize, queue: usize) -> bool {
        let mut disk = Ram::new(DISK);
        Fs::format(&mut disk).unwrap();
        let mut hashes = vec![];
        let (_, mut disk) = with_fs(disk, |fs| {
            for i in 0..n {
                hashes.push(fs.stage_chunk(T, i as u16, &chunk(i, 4)).unwrap());
                if i % 50 == 49 {
                    fs.commit().unwrap();
                    fs.reclaim().unwrap();
                }
            }
            fs.commit().unwrap();
        });
        let mut sl = vec![Slot::default(); slots];
        let mut q = vec![Entry::default(); queue];
        let mut cache = CacheDev::new(DISK as u64, &mut sl, &mut q);
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut fs = Fs::attach(&mut cache, &mut bitmap, &mut node).unwrap();
        for _ in 0..2_000 {
            match fs.run(|f| {
                f.commit_object(1, T, &hashes, b"m")?;
                f.commit()
            }) {
                Ok(()) => return true,
                Err(FsError::Io(IoError::Pending)) => serve(fs.dev_mut(), &mut disk),
                Err(e) => panic!("{e:?}"),
            }
        }
        false
    }
}

#[test]
#[ignore = "measurement: the cache an object commit needs under the event loop"]
fn measure_the_cache_a_commit_needs() {
    for n in [1, 4, 10, 62, 63, 200] {
        let q = [16, 32, 64, 128, 256, 512, 1024, 4096].into_iter().find(|q| event_loop::commit_completes(n, 4096, *q));
        let s = q.and_then(|q| [32, 64, 128, 256, 512, 1024, 2048, 4096].into_iter().find(|s| event_loop::commit_completes(n, *s, q)));
        eprintln!("{n} chunks: queue {q:?}, then cache {s:?}");
    }
}
