// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The blocks each namespace holds (ADR 0079 amendment 2): counted with the tree, carried by the root, held by
//! snapshots, brought down by the walk.
use hpsf::quota::{Usage, Used};
use hpsf::sim::Ram;
use hpsf::{sum_in, Block, BlockDev, Fs, FsError, Space, BLOCK, ROOT};

const DISK: usize = 4096;
/// Blocks per chunk in these tests.
const CB: usize = 2;

fn chunk(fill: u8) -> Vec<u8> {
    (0..CB * BLOCK).map(|i| fill.wrapping_mul(31).wrapping_add((i % 251) as u8)).collect()
}

/// Object `n` of namespace `ns`, as the protocol layer makes ids.
fn oid(ns: u8, n: u32) -> u64 {
    (u64::from(ns) << 32) | u64::from(n)
}

/// What an object of `chunks` chunks is charged: its chunks and its record, stored twice.
fn charge(chunks: u64) -> u64 {
    chunks * CB as u64 + 2
}

fn with_fs<R>(dev: Ram, counted: bool, f: impl FnOnce(&mut Fs<'_, Ram>) -> R) -> (R, Ram) {
    let mut bitmap = vec![0u64; Space::words(dev.blocks())];
    let mut node = [0u8; BLOCK];
    let mut usage = Box::new(Usage::new());
    let mut fs = Fs::mount(dev, &mut bitmap, &mut node).expect("mounts");
    if counted {
        fs.keep_use(&mut usage);
    }
    let r = f(&mut fs);
    (r, fs.into_dev())
}

fn formatted() -> Ram {
    let mut d = Ram::new(DISK);
    Fs::format(&mut d).unwrap();
    d
}

fn upload(fs: &mut Fs<'_, Ram>, id: u64, fills: &[u8]) -> Result<u64, FsError> {
    let mut hashes = vec![];
    for (i, f) in fills.iter().enumerate() {
        hashes.push(fs.stage_chunk(1, i as u16, &chunk(*f))?);
    }
    fs.commit_object(id, 1, &hashes, b"m")
}

fn used(fs: &mut Fs<'_, Ram>, ns: u8) -> (u64, u64) {
    let Used { live, held } = fs.used(ns).unwrap().expect("counted");
    (live, held)
}

/// A walk finds what the store counted: live the same (no fault), held no higher than the store had it.
fn walk_agrees(fs: &mut Fs<'_, Ram>, namespaces: &[u8]) {
    fs.commit().unwrap();
    let before: Vec<_> = namespaces.iter().map(|n| used(fs, *n)).collect();
    let faults = fs.count_faults();
    assert!(fs.recount().unwrap());
    fs.commit().unwrap();
    assert_eq!(fs.count_faults(), faults, "the walk counted the live blocks the store had");
    for (n, b) in namespaces.iter().zip(before) {
        let a = used(fs, *n);
        assert_eq!(a.0, b.0, "namespace {n}: live");
        assert!(a.1 <= b.1, "namespace {n}: held was {} and the walk found {}", b.1, a.1);
    }
}

#[test]
fn what_a_namespace_holds_follows_its_objects_and_is_there_after_a_restart() {
    let ((), d) = with_fs(formatted(), true, |fs| {
        assert!(fs.counted());
        assert_eq!(used(fs, 1), (0, 0));
        upload(fs, oid(1, 7), &[1, 2, 3]).unwrap();
        upload(fs, oid(1, 8), &[4]).unwrap();
        upload(fs, oid(2, 7), &[5, 6]).unwrap();
        // An object with no chunk still costs its record.
        upload(fs, oid(255, 1), &[]).unwrap();
        assert_eq!((used(fs, 1), used(fs, 2), used(fs, 255), used(fs, 3)), ((charge(3) + charge(1), 0), (charge(2), 0), (2, 0), (0, 0)));
        fs.commit().unwrap();
        // A new version replaces the old one's blocks; a removal takes them off. No snapshot: nothing is held.
        upload(fs, oid(1, 7), &[9]).unwrap();
        fs.delete_object(oid(2, 7)).unwrap();
        assert_eq!((used(fs, 1), used(fs, 2)), ((2 * charge(1), 0), (0, 0)));
        // Not committed: gone with the store.
    });
    let ((), d) = with_fs(d, true, |fs| {
        assert_eq!((used(fs, 1), used(fs, 2), used(fs, 255)), ((charge(3) + charge(1), 0), (charge(2), 0), (2, 0)));
        walk_agrees(fs, &[1, 2, 255]);
        fs.delete_object(oid(1, 8)).unwrap();
        fs.commit().unwrap();
    });
    with_fs(d, true, |fs| {
        assert_eq!(used(fs, 1), (charge(3), 0));
        walk_agrees(fs, &[1, 2, 255]);
    });
}

#[test]
fn what_a_snapshot_keeps_of_a_namespace_is_held_until_the_snapshot_is_gone_and_a_walk_has_run() {
    with_fs(formatted(), true, |fs| {
        upload(fs, oid(1, 1), &[1, 2]).unwrap();
        upload(fs, oid(1, 2), &[3]).unwrap();
        upload(fs, oid(2, 1), &[4]).unwrap();
        fs.create_snapshot(0, 0, b"").unwrap();
        // Made after the snapshot and removed: no snapshot names it, nothing is held.
        upload(fs, oid(1, 3), &[5, 6, 7]).unwrap();
        fs.commit().unwrap();
        fs.delete_object(oid(1, 3)).unwrap();
        assert_eq!(used(fs, 1), (charge(2) + charge(1), 0));
        // Replaced, and removed: the snapshot names both old records.
        upload(fs, oid(1, 1), &[8]).unwrap();
        fs.delete_object(oid(1, 2)).unwrap();
        assert_eq!(used(fs, 1), (charge(1), charge(2) + charge(1)));
        // The new version is not in the snapshot: replacing it again holds nothing more.
        upload(fs, oid(1, 1), &[9]).unwrap();
        assert_eq!(used(fs, 1), (charge(1), charge(2) + charge(1)));
        assert_eq!(used(fs, 2), (charge(1), 0));
        walk_agrees(fs, &[1, 2]);
        assert_eq!(used(fs, 1), (charge(1), charge(2) + charge(1)), "the walk counts the same held blocks");
        // A second snapshot; then the first goes. What only the first held is free after the walk, not before.
        fs.create_snapshot(1, 0, b"").unwrap();
        fs.delete_object(oid(2, 1)).unwrap();
        assert_eq!(used(fs, 2), (0, charge(1)));
        fs.delete_snapshot(0, 0).unwrap();
        fs.commit().unwrap();
        assert_eq!(used(fs, 1), (charge(1), charge(2) + charge(1)), "too high until a walk, never too low");
        assert!(fs.recount().unwrap());
        assert_eq!((used(fs, 1), used(fs, 2)), ((charge(1), 0), (0, charge(1))));
        // With the newest snapshot gone, the one left decides: none here, so nothing more is held.
        fs.delete_snapshot(1, 0).unwrap();
        fs.delete_object(oid(1, 1)).unwrap();
        assert_eq!(used(fs, 1), (0, 0));
        assert!(fs.recount().unwrap());
        assert_eq!((used(fs, 1), used(fs, 2), fs.count_faults()), ((0, 0), (0, 0), 0));
    });
}

#[test]
fn a_restore_brings_back_the_snapshots_live_count_and_holds_what_it_replaced() {
    let ((), d) = with_fs(formatted(), true, |fs| {
        upload(fs, oid(1, 1), &[1, 2]).unwrap();
        fs.set_limit(1, 500).unwrap();
        fs.create_snapshot(0, 0, b"").unwrap();
        upload(fs, oid(1, 1), &[3]).unwrap();
        upload(fs, oid(1, 2), &[4, 5, 6]).unwrap();
        upload(fs, oid(2, 1), &[7]).unwrap();
        // A limit set after the snapshot is the volume's, not the tree's: the restore keeps it.
        fs.set_limit(2, 900).unwrap();
        fs.commit().unwrap();
        assert_eq!((used(fs, 1), used(fs, 2)), ((charge(1) + charge(3), charge(2)), (charge(1), 0)));
        fs.restore_snapshot(0).unwrap();
        fs.commit().unwrap();
        // Live is the snapshot's; everything that was live counts as held until a walk says what is.
        assert_eq!((used(fs, 1), used(fs, 2)), ((charge(2), charge(2) + charge(1) + charge(3)), (0, charge(1))));
        assert_eq!((fs.limit(1).unwrap(), fs.limit(2).unwrap(), fs.limit(3).unwrap()), (500, 900, 0));
        // Made after the restore and removed: no snapshot names it, nothing more is held.
        upload(fs, oid(1, 9), &[8]).unwrap();
        fs.commit().unwrap();
        fs.delete_object(oid(1, 9)).unwrap();
        assert_eq!(used(fs, 1), (charge(2), charge(2) + charge(1) + charge(3)));
        fs.commit().unwrap();
    });
    with_fs(d, true, |fs| {
        assert_eq!(used(fs, 1).0, charge(2));
        // A later snapshot, of a tree where the restored object was replaced: it does not name the old record.
        upload(fs, oid(1, 1), &[9, 9, 9]).unwrap();
        fs.create_snapshot(1, 0, b"").unwrap();
        fs.restore_snapshot(0).unwrap();
        fs.commit().unwrap();
        assert!(fs.recount().unwrap());
        fs.commit().unwrap();
        // Snapshot 0 names what is live again, snapshot 1 the version of three chunks. No fault: live was right.
        assert_eq!((used(fs, 1), used(fs, 2), fs.count_faults()), ((charge(2), charge(3)), (0, 0), 0));
        // The newest snapshot does not name the restored record and the one restored from does: it is held.
        fs.delete_object(oid(1, 1)).unwrap();
        assert_eq!(used(fs, 1), (0, charge(3) + charge(2)), "a snapshot from before the restore is asked too");
    });
}

#[test]
fn a_store_without_the_memory_leaves_the_volume_not_counted_and_a_walk_counts_it_again() {
    let ((), d) = with_fs(formatted(), false, |fs| {
        assert!(!fs.counted());
        assert_eq!(fs.used(1).unwrap(), None);
        upload(fs, oid(1, 1), &[1, 2]).unwrap();
        fs.create_snapshot(0, 0, b"").unwrap();
        upload(fs, oid(1, 1), &[3]).unwrap();
        fs.commit().unwrap();
        assert_eq!(fs.recount(), Ok(false), "no memory to count in");
    });
    let ((), d) = with_fs(d, true, |fs| {
        assert!(!fs.counted(), "the store before wrote without counting");
        assert_eq!(fs.used(1).unwrap(), None);
        // Nothing is counted while it is not: no number is invented.
        upload(fs, oid(2, 1), &[4]).unwrap();
        fs.commit().unwrap();
        assert_eq!(fs.used(2).unwrap(), None);
        assert!(fs.recount().unwrap());
        assert!(fs.counted());
        assert_eq!((used(fs, 1), used(fs, 2), fs.count_faults()), ((charge(1), charge(2)), (charge(1), 0), 0));
        // Counted from here: the snapshot from before decides as any other.
        fs.delete_object(oid(1, 1)).unwrap();
        assert_eq!(used(fs, 1), (0, charge(2)));
        fs.commit().unwrap();
        // A snapshot from before the count carries no number: restoring it is counted anew by a walk.
        fs.restore_snapshot(0).unwrap();
        fs.commit().unwrap();
        assert!(!fs.counted());
        assert!(fs.recount().unwrap());
        assert_eq!(used(fs, 1), (charge(2), 0));
        // What a walk counted is the volume's with the next commit.
        fs.commit().unwrap();
    });
    with_fs(d, true, |fs| {
        assert_eq!(used(fs, 1), (charge(2), 0));
        walk_agrees(fs, &[1, 2]);
    });
}

#[test]
fn a_version_2_volume_mounts_not_counted_and_becomes_version_3() {
    let mut dev = formatted();
    // Generation 1's root as version 2 wrote it: its magic, nothing after the sweep, the sum of the root domain.
    let mut b: Block = [0u8; BLOCK];
    dev.read(1, &mut b).unwrap();
    assert_eq!(b[7], 3);
    b[7] = 2;
    b[171..BLOCK - 16].fill(0);
    let s = sum_in(ROOT, &b[..BLOCK - 16]);
    b[BLOCK - 16..].copy_from_slice(&s);
    dev.write(1, &b).unwrap();
    let ((), mut dev) = with_fs(dev, true, |fs| {
        assert!(!fs.counted());
        upload(fs, oid(1, 1), &[1]).unwrap();
        fs.commit().unwrap();
        assert!(!fs.counted());
        assert!(fs.recount().unwrap());
        assert_eq!(used(fs, 1), (charge(1), 0));
        fs.commit().unwrap();
    });
    // Every root written since is version 3.
    let mut newest = (0u64, 0u8);
    for slot in 0..8 {
        dev.read(slot, &mut b).unwrap();
        if let Some(r) = hpsf::root::Root::decode(&b) {
            newest = newest.max((r.generation, b[7]));
        }
    }
    assert_eq!(newest.1, 3);
    with_fs(dev, true, |fs| assert_eq!(used(fs, 1), (charge(1), 0)));
}

#[test]
fn the_keys_of_the_engine_are_not_a_callers_and_a_limit_is_kept() {
    let ((), d) = with_fs(formatted(), true, |fs| {
        let top = (1u64 << 40) - 1;
        let mut b = [0u8; BLOCK];
        for k in [top, top - 15] {
            assert_eq!((fs.put(k, &[1; BLOCK]), fs.get(k, &mut b), fs.delete(k)), (Err(FsError::Key), Err(FsError::Key), Err(FsError::Key)));
        }
        fs.put(top - 16, &[1; BLOCK]).unwrap();
        assert_eq!(fs.set_limit(0, 1), Err(FsError::Key));
        assert_eq!(fs.limit(9).unwrap(), 0);
        fs.set_limit(9, u64::MAX).unwrap();
        fs.set_limit(255, 77).unwrap();
        fs.commit().unwrap();
        fs.set_limit(9, 0).unwrap();
    });
    with_fs(d, true, |fs| assert_eq!((fs.limit(9).unwrap(), fs.limit(255).unwrap(), fs.limit(1).unwrap()), (u64::MAX, 77, 0)));
}

fn rnd(seed: &mut u64, m: u64) -> u64 {
    *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    (*seed >> 33) % m
}

/// Random uploads, removals, snapshots, restores and restarts over three namespaces, against a model of what
/// is live. After every restart the store's live numbers are the model's as of the last commit; a walk finds no
/// fault and never more held than the store had.
#[test]
fn random_histories_keep_the_count_right_through_restarts() {
    let runs: u64 = std::env::var("HPSF_QUOTA_RUNS").ok().and_then(|v| v.parse().ok()).unwrap_or(60);
    for run in 0..runs {
        let mut seed = 0x51ED_u64 + run;
        let mut dev = formatted();
        // The model: for each object its chunk count; as of the last commit, and as of each snapshot.
        let mut committed = std::collections::BTreeMap::<u64, u64>::new();
        let mut snaps = std::collections::BTreeMap::<u64, std::collections::BTreeMap<u64, u64>>::new();
        let mut committed_snaps = snaps.clone();
        for _session in 0..6 {
            let ((), d) = with_fs(dev, true, |fs| {
                let live_of = |m: &std::collections::BTreeMap<u64, u64>, ns: u8| -> u64 { m.iter().filter(|(k, _)| (*k >> 32) as u8 == ns).map(|(_, c)| charge(*c)).sum() };
                for ns in 1..=3u8 {
                    assert_eq!(used(fs, ns).0, live_of(&committed, ns), "run {run}: namespace {ns} after a restart");
                }
                let mut now = committed.clone();
                // A snapshot removed and not committed is there again after the restart.
                snaps = committed_snaps.clone();
                for _ in 0..rnd(&mut seed, 14) {
                    let id = oid(1 + rnd(&mut seed, 3) as u8, rnd(&mut seed, 5) as u32);
                    match rnd(&mut seed, 10) {
                        0..=3 => {
                            let n = rnd(&mut seed, 4);
                            let fills: Vec<u8> = (0..n).map(|_| rnd(&mut seed, 250) as u8).collect();
                            upload(fs, id, &fills).unwrap();
                            now.insert(id, n);
                        }
                        4 | 5 => {
                            fs.delete_object(id).unwrap();
                            now.remove(&id);
                        }
                        6 => {
                            let n = rnd(&mut seed, 3);
                            if fs.snapshot(n).unwrap().is_none() {
                                fs.create_snapshot(n, 0, b"").unwrap();
                                snaps.insert(n, now.clone());
                                (committed, committed_snaps) = (now.clone(), snaps.clone());
                            }
                        }
                        7 => {
                            let n = rnd(&mut seed, 3);
                            if snaps.remove(&n).is_some() {
                                fs.delete_snapshot(n, 0).unwrap();
                            }
                        }
                        8 => {
                            if let Some((n, m)) = snaps.iter().nth(rnd(&mut seed, 3) as usize) {
                                fs.restore_snapshot(*n).unwrap();
                                now = m.clone();
                            }
                        }
                        _ => {
                            fs.commit().unwrap();
                            fs.reclaim().unwrap();
                            (committed, committed_snaps) = (now.clone(), snaps.clone());
                        }
                    }
                    for ns in 1..=3u8 {
                        assert_eq!(used(fs, ns).0, live_of(&now, ns), "run {run}: namespace {ns}");
                    }
                }
                if rnd(&mut seed, 3) > 0 {
                    walk_agrees(fs, &[1, 2, 3]);
                    (committed, committed_snaps) = (now.clone(), snaps.clone());
                    // What the walk leaves held is what the snapshots name beyond the live objects.
                    for ns in 1..=3u8 {
                        // The model does not tell two versions of an object apart, so the bound is loose: at most
                        // every object of the namespace in every snapshot, each its own blocks.
                        let most: u64 = snaps.values().flat_map(|m| m.iter()).filter(|(k, _)| (*k >> 32) as u8 == ns).map(|(_, c)| charge(*c)).sum();
                        assert!(used(fs, ns).1 <= most, "run {run}: namespace {ns} holds {} and its snapshots name at most {most}", used(fs, ns).1);
                    }
                    if snaps.is_empty() {
                        for ns in 1..=3u8 {
                            assert_eq!(used(fs, ns).1, 0, "run {run}: no snapshot, nothing held");
                        }
                    }
                }
                assert_eq!(fs.count_faults(), 0, "run {run}");
            });
            dev = d;
        }
    }
}

/// The owner's snapshot schedule is the volume's: kept across a restart, and not taken back by a restore.
#[test]
fn the_schedule_is_kept_and_a_restore_does_not_bring_an_older_one_back() {
    use hpsf::quota::Stored;
    let first = Stored { every: 86_400, keep: 14, lock: 14 * 86_400, at: 1_800_000_000, by: 7, changes: 1 };
    let second = Stored { every: 21_600, keep: 31, lock: 7 * 86_400 + 21_600, at: 1_800_000_500, by: 7, changes: 2 };
    let ((), d) = with_fs(formatted(), true, |fs| {
        assert_eq!(fs.schedule().unwrap(), None);
        fs.set_schedule(&first).unwrap();
        fs.commit().unwrap();
        fs.create_snapshot(3, 0, b"then").unwrap();
        fs.commit().unwrap();
        fs.set_schedule(&second).unwrap();
        fs.set_limit(1, 500).unwrap();
        fs.commit().unwrap();
        // A change not committed is gone with the restart.
        fs.set_schedule(&Stored::default()).unwrap();
    });
    let ((), d) = with_fs(d, true, |fs| {
        assert_eq!(fs.schedule().unwrap(), Some(second));
        fs.restore_snapshot(3).unwrap();
        fs.commit().unwrap();
        assert_eq!((fs.schedule().unwrap(), fs.limit(1).unwrap()), (Some(second), 500));
    });
    with_fs(d, true, |fs| assert_eq!(fs.schedule().unwrap(), Some(second)));
}
