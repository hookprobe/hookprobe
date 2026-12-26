// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The object layer of HPSF: staged chunks, object generations, snapshots with locks, and its crash harness.
use hpsf::object::{hash, merkle_root, MAX_CHUNKS};
use hpsf::sim::{Event, Fate, Ram, Recorder};
use hpsf::{BlockDev, Fs, FsError, Space, BLOCK};
use std::collections::BTreeMap;

const DISK: usize = 1024;
/// Blocks per chunk in these tests (a real chunk is up to 1,024).
const CB: usize = 2;
const ID: u64 = 7;
const TRANSFER: u32 = 1;

/// A chunk as a client would send it: `CB` blocks whose bytes depend on `fill` (stands for ciphertext).
fn chunk(fill: u8) -> Vec<u8> {
    (0..CB * BLOCK).map(|i| fill.wrapping_mul(31).wrapping_add((i % 251) as u8)).collect()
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

fn upload<D: BlockDev>(fs: &mut Fs<'_, D>, id: u64, fills: &[u8], manifest: &[u8]) -> Result<u64, FsError> {
    let mut hashes = vec![];
    for (i, f) in fills.iter().enumerate() {
        hashes.push(fs.stage_chunk(TRANSFER, i as u16, &chunk(*f))?);
    }
    fs.commit_object(id, TRANSFER, &hashes, manifest)
}

fn chunks_of<D: BlockDev>(fs: &mut Fs<'_, D>, id: u64) -> Option<(u64, Vec<u8>)> {
    let info = fs.object(id).unwrap()?;
    let mut fills = vec![];
    let mut buf = vec![0u8; CB * BLOCK];
    for i in 0..info.chunks {
        assert_eq!(fs.read_chunk(id, i, &mut buf).unwrap(), CB * BLOCK);
        let f = (0..=255u8).find(|f| chunk(*f) == buf).expect("a chunk this test wrote");
        fills.push(f);
    }
    Some((info.generation, fills))
}

#[test]
fn an_object_round_trips_and_a_new_upload_is_its_next_generation() {
    let (_, d) = with_fs(formatted(), |fs| {
        assert_eq!(upload(fs, ID, &[1, 2, 3], b"encrypted manifest v1").unwrap(), 1);
        fs.commit().unwrap();
        assert_eq!(upload(fs, ID, &[4], b"v2").unwrap(), 2);
        fs.commit().unwrap();
    });
    let (_, _) = with_fs(d, |fs| {
        let info = fs.object(ID).unwrap().unwrap();
        assert_eq!((info.id, info.generation, info.chunks, info.manifest_len), (ID, 2, 1, 2));
        assert_eq!(info.merkle_root, merkle_root(&[hash(&chunk(4))]));
        let mut m = [0u8; 64];
        let n = fs.read_manifest(ID, &mut m).unwrap();
        assert_eq!(&m[..n], b"v2");
        assert_eq!(chunks_of(fs, ID), Some((2, vec![4])));
        // Nothing of the upload is left staged.
        assert_eq!(fs.staged(TRANSFER, 0).unwrap(), None);
        let mut ids = vec![];
        fs.list_objects(&mut |id| ids.push(id)).unwrap();
        assert_eq!(ids, vec![ID]);
    });
}

#[test]
fn a_commit_needs_every_chunk_staged_with_the_declared_hash() {
    with_fs(formatted(), |fs| {
        let h0 = fs.stage_chunk(TRANSFER, 0, &chunk(1)).unwrap();
        // A missing chunk, and a chunk whose hash is not the declared one: nothing changes.
        assert_eq!(fs.commit_object(ID, TRANSFER, &[h0, h0], b"m"), Err(FsError::Missing));
        assert_eq!(fs.commit_object(ID, TRANSFER, &[hash(&chunk(2))], b"m"), Err(FsError::Mismatch));
        assert_eq!(fs.object(ID).unwrap(), None);
        assert_eq!(fs.staged(TRANSFER, 0).unwrap(), Some(h0), "the staged chunk is still there to resume");
        // Too much, refused before anything is written.
        assert_eq!(fs.commit_object(ID, TRANSFER, &vec![h0; MAX_CHUNKS + 1], b"m"), Err(FsError::TooLarge));
        assert_eq!(fs.commit_object(ID, TRANSFER, &[h0], &[0u8; 1025]), Err(FsError::TooLarge));
        assert_eq!(fs.stage_chunk(TRANSFER, 1, &[0u8; 100]), Err(FsError::TooLarge));
        assert_eq!(fs.commit_object(1 << 40, TRANSFER, &[h0], b"m"), Err(FsError::Key));
        // The upload is abandoned: the staged chunk is gone.
        fs.abandon_transfer(TRANSFER, 1).unwrap();
        assert_eq!(fs.staged(TRANSFER, 0).unwrap(), None);
    });
}

#[test]
fn a_staged_upload_survives_a_restart_of_the_node_once_committed() {
    let (h, d) = with_fs(formatted(), |fs| {
        let h = fs.stage_chunk(TRANSFER, 0, &chunk(9)).unwrap();
        fs.commit().unwrap();
        h
    });
    with_fs(d, |fs| {
        assert_eq!(fs.staged(TRANSFER, 0).unwrap(), Some(h), "the client resumes from chunk 1");
        assert_eq!(fs.staged(TRANSFER, 1).unwrap(), None);
        let h1 = fs.stage_chunk(TRANSFER, 1, &chunk(10)).unwrap();
        assert_eq!(fs.commit_object(ID, TRANSFER, &[h, h1], b"m").unwrap(), 1);
        fs.commit().unwrap();
        assert_eq!(chunks_of(fs, ID), Some((1, vec![9, 10])));
    });
}

#[test]
fn a_damaged_chunk_is_refused_on_read() {
    let ((), mut d) = with_fs(formatted(), |fs| {
        upload(fs, ID, &[5], b"m").unwrap();
        fs.commit().unwrap();
    });
    // Find the chunk's first block by its contents and flip one bit.
    let want = chunk(5);
    let n = d.blocks.iter().position(|b| b[..] == want[..BLOCK]).unwrap();
    d.blocks[n][77] ^= 1;
    with_fs(d, |fs| {
        let mut buf = vec![0u8; CB * BLOCK];
        assert_eq!(fs.read_chunk(ID, 0, &mut buf), Err(FsError::Corrupt));
    });
}

#[test]
fn a_locked_snapshot_keeps_history_from_a_client_that_deletes_everything() {
    let ((), d) = with_fs(formatted(), |fs| {
        upload(fs, ID, &[1, 2], b"before").unwrap();
        assert_eq!(fs.create_snapshot(0, 100, b"label").unwrap(), 2, "the snapshot names the commit that holds the object");
        // A ransomware client: a new generation of every object, then deletes it, then tries to remove history.
        upload(fs, ID, &[66], b"encrypted by an attacker").unwrap();
        fs.commit().unwrap();
        fs.delete_object(ID).unwrap();
        fs.commit().unwrap();
        assert_eq!(fs.delete_snapshot(0, 50), Err(FsError::Locked));
        assert_eq!(fs.create_snapshot(0, 0, b""), Err(FsError::Exists));
        // Space is reclaimed: nothing the snapshot names may be reused.
        fs.reclaim().unwrap();
        for f in 0..40u8 {
            upload(fs, 100 + u64::from(f), &[f + 100], b"x").unwrap();
            fs.commit().unwrap();
            fs.reclaim().unwrap();
        }
    });
    let ((), _) = with_fs(d, |fs| {
        assert_eq!(fs.object(ID).unwrap(), None);
        let s = fs.snapshot(0).unwrap().unwrap();
        assert_eq!((s.generation, s.lock_until, s.label_len), (2, 100, 5));
        fs.restore_snapshot(0).unwrap();
        fs.commit().unwrap();
        assert_eq!(chunks_of(fs, ID), Some((1, vec![1, 2])), "the version before the attack, byte for byte");
        let mut m = [0u8; 16];
        let n = fs.read_manifest(ID, &mut m).unwrap();
        assert_eq!(&m[..n], b"before");
        // Restoring kept the snapshot itself; after the lock it can be deleted, and the owner path ignores it.
        assert!(fs.snapshot(0).unwrap().is_some());
        fs.delete_snapshot(0, 100).unwrap();
        assert_eq!(fs.snapshot(0).unwrap(), None);
        assert_eq!(fs.delete_snapshot_owner(0), Err(FsError::Missing));
    });
}

/// What the volume holds once the ring has turned and a reclaim has run.
fn settled<D: BlockDev>(fs: &mut Fs<'_, D>) -> u64 {
    for i in 0..12u8 {
        fs.put(5, &[i; BLOCK]).unwrap();
        fs.commit().unwrap();
    }
    fs.reclaim().unwrap();
    fs.space().count()
}

/// A snapshot that is removed gives its blocks back although a later snapshot lives. Before 2026-12-26 it did
/// not: a snapshot's tree named the snapshots that existed when it was taken, so each held the one before it,
/// and under a daily schedule nothing deleted was ever free again (here: 574 blocks held where 137 are).
#[test]
fn a_removed_snapshot_frees_its_blocks_while_a_later_one_lives() {
    with_fs(formatted(), |fs| {
        let empty = settled(fs);
        for id in 0..40u64 {
            upload(fs, 100 + id, &[id as u8, 200], b"m").unwrap();
            fs.commit().unwrap();
            fs.reclaim().unwrap();
        }
        let full = settled(fs);
        assert!(full >= empty + 40 * (2 * CB as u64 + 2), "40 objects of two chunks and a record: {empty} -> {full}");
        // A chunk staged and never committed, when the first snapshot is taken.
        fs.stage_chunk(9, 0, &chunk(77)).unwrap();
        fs.create_snapshot(0, 0, b"").unwrap();
        fs.abandon_transfer(9, 1).unwrap();
        for id in 0..40u64 {
            fs.delete_object(100 + id).unwrap();
        }
        fs.commit().unwrap();
        assert!(settled(fs) >= full, "the snapshot holds every object");
        fs.create_snapshot(1, 0, b"").unwrap();
        fs.delete_snapshot(0, 0).unwrap();
        fs.commit().unwrap();
        let after = settled(fs);
        assert!(after <= empty + 40, "the first snapshot is gone and so are its objects and the staged chunk: {after}, empty {empty}");
        // The later snapshot is whole and is what it was: no object.
        fs.restore_snapshot(1).unwrap();
        fs.commit().unwrap();
        assert_eq!(fs.next_object(0).unwrap(), None);
        assert!(fs.snapshot(1).unwrap().is_some() && fs.snapshot(0).unwrap().is_none());
    });
}

#[test]
fn snapshots_are_kept_through_a_restore_of_an_older_one() {
    with_fs(formatted(), |fs| {
        upload(fs, ID, &[1], b"a").unwrap();
        fs.create_snapshot(0, 0, b"").unwrap();
        upload(fs, ID, &[2], b"b").unwrap();
        fs.create_snapshot(1, 0, b"").unwrap();
        fs.restore_snapshot(0).unwrap();
        fs.commit().unwrap();
        assert_eq!(chunks_of(fs, ID), Some((1, vec![1])));
        assert!(fs.snapshot(1).unwrap().is_some(), "the newer snapshot is still there after restoring the older");
        fs.restore_snapshot(1).unwrap();
        assert_eq!(chunks_of(fs, ID), Some((2, vec![2])));
        assert_eq!(fs.restore_snapshot(5), Err(FsError::Missing));
    });
}

// ------------------------------------------------------------------ crash harness over object operations

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    Stage(u16),
    CommitObject,
    DeleteObject,
    Snapshot,
    Restore,
    Commit,
    Reclaim,
}

const OPS: [Op; 7] = [Op::Stage(0), Op::Stage(1), Op::CommitObject, Op::DeleteObject, Op::Snapshot, Op::Restore, Op::Commit];

#[derive(Clone, Debug, PartialEq, Default)]
struct Model {
    object: Option<(u64, Vec<u8>)>,
    staged: [Option<u8>; 2],
    /// Snapshot number and the generation it names.
    snaps: Vec<(u64, u64)>,
}

/// Run `seq` (and a final commit) on `fs` and on the model; returns the model's committed state per generation.
fn run<D: BlockDev>(fs: Option<&mut Fs<'_, D>>, seq: &[Op], start: (u64, Model), salt: usize) -> BTreeMap<u64, Model> {
    let mut fs = fs;
    let (mut gen, mut m) = start;
    let mut states = BTreeMap::from([(gen, m.clone())]);
    let mut dirty = false;
    let commit = |gen: &mut u64, m: &Model, dirty: &mut bool, states: &mut BTreeMap<u64, Model>| {
        if *dirty {
            *gen += 1;
            states.insert(*gen, m.clone());
            *dirty = false;
        }
    };
    for (oi, op) in seq.iter().chain([&Op::Commit]).enumerate() {
        let fill = ((salt * 7 + oi * 3) % 90 + 1) as u8;
        match *op {
            Op::Stage(i) => {
                if let Some(fs) = fs.as_deref_mut() {
                    fs.stage_chunk(TRANSFER, i, &chunk(fill)).unwrap();
                }
                m.staged[i as usize] = Some(fill);
                dirty = true;
            }
            Op::CommitObject => {
                let n = m.staged.iter().take_while(|s| s.is_some()).count();
                if n == 0 {
                    continue;
                }
                let fills: Vec<u8> = m.staged.iter().take(n).map(|s| s.unwrap()).collect();
                let g = m.object.as_ref().map_or(1, |(g, _)| g + 1);
                if let Some(fs) = fs.as_deref_mut() {
                    let hashes: Vec<_> = fills.iter().map(|f| hash(&chunk(*f))).collect();
                    assert_eq!(fs.commit_object(ID, TRANSFER, &hashes, b"m").unwrap(), g);
                }
                m.object = Some((g, fills));
                for s in m.staged.iter_mut().take(n) {
                    *s = None;
                }
                dirty = true;
            }
            Op::DeleteObject => {
                if let Some(fs) = fs.as_deref_mut() {
                    fs.delete_object(ID).unwrap();
                }
                m.object = None;
                dirty = true;
            }
            Op::Snapshot => {
                let n = m.snaps.len() as u64;
                commit(&mut gen, &m, &mut dirty, &mut states);
                if let Some(fs) = fs.as_deref_mut() {
                    assert_eq!(fs.create_snapshot(n, 100, b"s").unwrap(), gen);
                }
                m.snaps.push((n, gen));
                dirty = true;
                commit(&mut gen, &m, &mut dirty, &mut states);
            }
            Op::Restore => {
                let Some(&(_, g)) = m.snaps.first() else { continue };
                if let Some(fs) = fs.as_deref_mut() {
                    fs.restore_snapshot(0).unwrap();
                }
                let old = states.get(&g).expect("the snapshot's generation").clone();
                m.object = old.object;
                // A snapshot holds no staged chunk: none is left after a restore.
                m.staged = [None; 2];
                dirty = true;
            }
            Op::Commit | Op::Reclaim => {
                if let Some(fs) = fs.as_deref_mut() {
                    if *op == Op::Commit {
                        fs.commit().unwrap()
                    } else {
                        fs.reclaim().unwrap()
                    }
                }
                commit(&mut gen, &m, &mut dirty, &mut states);
            }
        }
        if let Some(fs) = fs.as_deref() {
            assert_eq!(fs.generation(), gen, "{seq:?} op {oi}");
        }
    }
    states
}

fn read_model(disk: Ram) -> Result<(u64, Model, Ram), FsError> {
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(disk, &mut bitmap, &mut node)?;
    let mut m = Model { object: chunks_of(&mut fs, ID), ..Default::default() };
    for i in 0..2u16 {
        if let Some(h) = fs.staged(TRANSFER, i)? {
            m.staged[i as usize] = Some((0..=255u8).find(|f| hash(&chunk(*f)) == h).expect("a chunk this test staged"));
        }
    }
    for n in 0..4 {
        if let Some(s) = fs.snapshot(n)? {
            assert_eq!(s.lock_until, 100);
            m.snaps.push((n, s.generation));
        }
    }
    Ok((fs.generation(), m, fs.into_dev()))
}

#[test]
fn every_short_object_sequence_survives_a_cut_at_every_write() {
    // The state every sequence starts from: object 7 at generation 1 with one chunk, committed.
    let base = {
        let (_, d) = with_fs(formatted(), |fs| {
            upload(fs, ID, &[100], b"m").unwrap();
            fs.commit().unwrap();
        });
        d
    };
    let (base_gen, base_model, base) = read_model(base).unwrap();
    assert_eq!((base_gen, &base_model.object), (2, &Some((1, vec![100]))));

    let mut seqs: Vec<Vec<Op>> = vec![];
    for a in OPS {
        seqs.push(vec![a]);
        for b in OPS {
            seqs.push(vec![a, b]);
            for c in OPS {
                seqs.push(vec![a, b, c]);
            }
        }
    }
    // Every sequence of one and two operations; of the 343 of three, every eighth by default (under a minute);
    // all of them with HPSF_CRASH_FULL=1.
    let full = std::env::var_os("HPSF_CRASH_FULL").is_some();
    let seqs: Vec<Vec<Op>> = seqs.into_iter().enumerate().filter(|(i, s)| full || s.len() < 3 || i % 8 == 0).map(|(_, s)| s).collect();
    // A reclaim at the end of some sequences, so that reuse of freed space is exercised too.
    let seqs: Vec<Vec<Op>> = seqs.into_iter().enumerate().map(|(i, mut s)| {
        if i % 3 == 0 {
            s.push(Op::Reclaim);
        }
        s
    }).collect();

    let (mut disks, mut cuts, mut in_flight) = (0u64, 0u64, 0u64);
    for (si, seq) in seqs.iter().enumerate() {
        let states = run::<Ram>(None, seq, (base_gen, base_model.clone()), si);
        let rec = {
            let mut bitmap = vec![0u64; Space::words(DISK as u64)];
            let mut node = [0u8; BLOCK];
            let mut fs = Fs::mount(Recorder::new(base.clone()), &mut bitmap, &mut node).unwrap();
            let got = run(Some(&mut fs), seq, (base_gen, base_model.clone()), si);
            assert_eq!(got, states);
            fs.into_dev()
        };
        for cut in 0..=rec.events.len() {
            cuts += 1;
            let pending = rec.pending(cut);
            let durable = read_model(rec.image_at(cut, &|_| Fate::Lost)).unwrap_or_else(|e| panic!("{seq:?} cut {cut}: the confirmed state does not mount: {e:?}")).0;
            let root_write = |i: &usize| matches!(rec.events.get(*i), Some(Event::Write(n, _)) if *n < hpsf::root::RING);
            let mut fates: Vec<Vec<(usize, Fate)>> = vec![vec![]];
            let few = pending.len() <= 8;
            for (at, w) in pending.iter().enumerate() {
                if few || at + 3 >= pending.len() || root_write(w) {
                    fates.push(pending.iter().filter(|i| *i != w).map(|i| (*i, Fate::Kept)).collect());
                    fates.push(pending.iter().map(|i| (*i, if i == w { Fate::TornHead } else { Fate::Kept })).collect());
                }
            }
            fates.push(pending.iter().map(|i| (*i, Fate::Kept)).collect());
            if few {
                for mask in 0u32..(1 << pending.len()) {
                    fates.push(pending.iter().enumerate().filter(|(b, _)| mask & (1 << b) != 0).map(|(_, i)| (*i, Fate::Kept)).collect());
                }
            }
            for fate in &fates {
                disks += 1;
                let image = rec.image_at(cut, &|i| fate.iter().find(|(j, _)| *j == i).map_or(Fate::Lost, |(_, f)| *f));
                let (gen, got, _) = read_model(image).unwrap_or_else(|e| panic!("{seq:?} cut {cut} fate {fate:?}: does not mount: {e:?}"));
                assert!(gen == durable || gen == durable + 1, "{seq:?} cut {cut}: generation {gen}, confirmed {durable}");
                in_flight += u64::from(gen == durable + 1);
                assert_eq!(Some(&got), states.get(&gen), "{seq:?} cut {cut} fate {fate:?}: generation {gen} holds the wrong state");
            }
        }
    }
    println!("object crash harness: {} sequences, {cuts} cuts, {disks} disks mounted, {in_flight} at the commit in flight", seqs.len());
    assert!(in_flight > 0);
}
