// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The secondary volume (spec section 10): replication, read-back, and a loss of power at every event of a pass.
use hpsf::replica::{repair, replicate, restore, ReplicaReport, COMMIT_EVERY, REPAIR_MAX};
use hpsf::sim::{Event, Fate, Ram, Recorder};
use hpsf::{BlockDev, Fs, FsError, IoError, Space, BLOCK};
use std::collections::BTreeMap;

const DISK: usize = 2048;
const P: [u8; 16] = [1; 16];
const S: [u8; 16] = [2; 16];
const TRANSFER: u32 = 9;

/// Object id → (generation, manifest, chunks).
type Model = BTreeMap<u64, (u64, Vec<u8>, Vec<Vec<u8>>)>;

fn chunk(fill: u8, blocks: usize) -> Vec<u8> {
    (0..blocks * BLOCK).map(|i| fill.wrapping_mul(29).wrapping_add((i % 241) as u8)).collect()
}

fn volume(id: [u8; 16], primary: Option<[u8; 16]>) -> Ram {
    let mut d = Ram::new(DISK);
    Fs::format_volume(&mut d, id, primary).unwrap();
    d
}

struct Mem {
    bitmap: Vec<u64>,
    node: [u8; BLOCK],
}

impl Mem {
    fn new() -> Self {
        Self { bitmap: vec![0; Space::words(DISK as u64)], node: [0; BLOCK] }
    }
}

fn with_fs<D: BlockDev, R>(dev: D, f: impl FnOnce(&mut Fs<'_, D>) -> R) -> (R, D) {
    let mut m = Mem::new();
    let mut fs = Fs::mount(dev, &mut m.bitmap, &mut m.node).expect("mounts");
    let r = f(&mut fs);
    (r, fs.into_dev())
}

/// Restore the replacement primary `p` from `s`: the report, and both devices back.
fn back<A: BlockDev, B: BlockDev>(s: A, p: B) -> (Result<ReplicaReport, FsError>, A, B) {
    let (mut ms, mut mp) = (Mem::new(), Mem::new());
    let mut fs = Fs::mount(s, &mut ms.bitmap, &mut ms.node).expect("secondary mounts");
    let mut fp = Fs::mount(p, &mut mp.bitmap, &mut mp.node).expect("primary mounts");
    let mut buf = vec![0u8; 4 * BLOCK];
    let r = restore(&mut fs, &mut fp, &mut buf);
    (r, fs.into_dev(), fp.into_dev())
}

/// Replicate `p` to `s`: the report, and both devices back.
fn rep<A: BlockDev, B: BlockDev>(p: A, s: B) -> (Result<ReplicaReport, FsError>, A, B) {
    let (mut mp, mut ms) = (Mem::new(), Mem::new());
    let mut fp = Fs::mount(p, &mut mp.bitmap, &mut mp.node).expect("primary mounts");
    let mut fs = Fs::mount(s, &mut ms.bitmap, &mut ms.node).expect("secondary mounts");
    let mut buf = vec![0u8; 4 * BLOCK];
    let r = replicate(&mut fp, &mut fs, &mut buf);
    (r, fp.into_dev(), fs.into_dev())
}

fn upload<D: BlockDev>(fs: &mut Fs<'_, D>, id: u64, fills: &[u8], blocks: usize, manifest: &[u8]) -> u64 {
    let hashes: Vec<_> = fills.iter().enumerate().map(|(i, f)| fs.stage_chunk(TRANSFER, i as u16, &chunk(*f, blocks)).unwrap()).collect();
    fs.commit_object(id, TRANSFER, &hashes, manifest).unwrap()
}

fn model<D: BlockDev>(fs: &mut Fs<'_, D>) -> Model {
    let mut m = Model::new();
    let (mut from, mut buf, mut man) = (0, vec![0u8; 4 * BLOCK], [0u8; 1024]);
    while let Some(id) = fs.next_object(from).unwrap() {
        from = id + 1;
        let info = fs.object(id).unwrap().unwrap();
        let n = fs.read_manifest(id, &mut man).unwrap();
        let chunks = (0..info.chunks)
            .map(|i| {
                let n = fs.read_chunk(id, i, &mut buf).unwrap();
                buf[..n].to_vec()
            })
            .collect();
        m.insert(id, (info.generation, man[..n].to_vec(), chunks));
    }
    m
}

/// Everything a volume holds: its current objects, and for each snapshot its number, generation, lock and objects.
type Full = (Model, Vec<(u64, u64, u64, Model)>);

/// The volume's [`Full`] contents (each snapshot read by restoring it in memory, never committed), and `mirrors`.
fn model_of<D: BlockDev>(dev: D) -> (Full, u64, D) {
    let ((m, mirrors), d) = with_fs(dev, |fs| {
        let cur = model(fs);
        let mut snaps = vec![];
        for n in 0..hpsf::object::MAX_SNAPSHOTS {
            if let Some(i) = fs.snapshot(n).unwrap() {
                fs.restore_snapshot(n).unwrap();
                snaps.push((n, i.generation, i.lock_until, model(fs)));
            }
        }
        ((cur, snaps), fs.identity().mirrors)
    });
    (m, mirrors, d)
}

/// A primary with three objects (one of two generations), and its secondary, never replicated.
fn pair() -> (Ram, Ram) {
    let (_, p) = with_fs(volume(P, None), |fs| {
        upload(fs, 10, &[1, 2], 1, b"m10");
        fs.commit().unwrap();
        upload(fs, 10, &[3, 4, 5], 2, b"m10 v2");
        upload(fs, 20, &[6], 1, b"m20");
        upload(fs, 30, &[7, 8], 4, b"m30");
        fs.commit().unwrap();
    });
    (p, volume(S, Some(P)))
}

#[test]
fn a_secondary_holds_the_primarys_last_commit_and_follows_its_changes() {
    let (p, s) = pair();
    let (r, p, s) = rep(p, s);
    let r = r.unwrap();
    assert_eq!((r.objects, r.copied, r.chunks, r.resumed, r.removed), (3, 3, 6, 0, 0));
    let (want, _, p) = model_of(p);
    let (got, mirrors, s) = model_of(s);
    assert_eq!(got, want);
    assert_eq!(got.0[&10].0, 2, "the primary's generation is kept");
    assert_eq!(mirrors, r.generation);

    // Nothing changed: nothing is copied, and the secondary still mirrors the same generation.
    let (r2, p, s) = rep(p, s);
    assert_eq!(r2.unwrap(), ReplicaReport { copied: 0, chunks: 0, ..r });

    // A new generation of 10, 20 deleted, 40 new, and an upload not yet committed: the commit is what counts.
    let (_, p) = with_fs(p, |fs| {
        upload(fs, 10, &[9], 1, b"m10 v3");
        fs.delete_object(20).unwrap();
        upload(fs, 40, &[11, 12], 1, b"m40");
        fs.commit().unwrap();
        upload(fs, 50, &[13], 1, b"not committed");
    });
    let (r3, p, s) = rep(p, s);
    let r3 = r3.unwrap();
    assert_eq!((r3.objects, r3.copied, r3.chunks, r3.removed), (3, 2, 3, 1));
    let (got, mirrors, _) = model_of(s);
    let (want, _, _) = model_of(p);
    assert_eq!(got, want);
    assert!(!got.0.contains_key(&50) && !got.0.contains_key(&20));
    assert_eq!((got.0[&10].0, mirrors), (3, r3.generation));
}

#[test]
fn snapshots_follow_and_cost_only_the_versions_the_secondary_lacks() {
    let (p, s) = pair();
    let (_, p) = with_fs(p, |fs| {
        fs.create_snapshot(0, 0, b"first").unwrap();
        upload(fs, 10, &[9], 1, b"m10 v3");
        fs.delete_object(20).unwrap();
        fs.commit().unwrap();
        fs.create_snapshot(3, 7, b"second, locked").unwrap();
        upload(fs, 40, &[41, 42], 1, b"m40");
        fs.commit().unwrap();
    });
    let (r, p, s) = rep(p, s);
    let r = r.unwrap();
    // Current: 10 (1 chunk), 30 (2), 40 (2). Snapshot 0 adds 10's second version (3) and 20 (1); snapshot 3
    // holds nothing the current objects or snapshot 0 do not.
    assert_eq!((r.objects, r.copied, r.chunks, r.snapshots), (3, 3, 9, 2));
    let (got, _, s) = model_of(s);
    let (want, _, p) = model_of(p);
    assert_eq!(got, want);
    assert_eq!(got.1.iter().map(|x| (x.0, x.2)).collect::<Vec<_>>(), vec![(0, 0), (3, 7)]);
    // Nothing changed: nothing is copied or built.
    let (r2, p, s) = rep(p, s);
    let r2 = r2.unwrap();
    assert_eq!((r2.copied, r2.chunks, r2.snapshots, r2.snapshots_removed), (0, 0, 0, 0));
    // Snapshot 0 removed on the primary goes on the secondary too; snapshot 3 stays as it is.
    let (_, p) = with_fs(p, |fs| {
        fs.delete_snapshot(0, 1).unwrap();
        fs.commit().unwrap();
    });
    let (r3, p, s) = rep(p, s);
    let r3 = r3.unwrap();
    assert_eq!((r3.snapshots, r3.snapshots_removed, r3.chunks), (0, 1, 0));
    assert_eq!(model_of(s).0, model_of(p).0);
}

#[test]
fn a_generation_number_used_twice_is_still_copied() {
    // Restoring a snapshot takes object 10 back to generation 1; the next upload is generation 2 again, with
    // other contents. The secondary compares the record, not only its number.
    let (p, s) = pair();
    let (_, p) = with_fs(p, |fs| {
        upload(fs, 10, &[1], 1, b"g1");
        fs.create_snapshot(0, 0, b"").unwrap();
    });
    let (r, p, s) = rep(p, s);
    r.unwrap();
    let (_, p) = with_fs(p, |fs| {
        upload(fs, 10, &[2], 1, b"g?");
        fs.commit().unwrap();
        fs.restore_snapshot(0).unwrap();
        fs.commit().unwrap();
        assert_eq!(upload(fs, 10, &[3, 4], 1, b"another g"), 4);
        fs.commit().unwrap();
    });
    let (r, p, s) = rep(p, s);
    assert_eq!(r.unwrap().copied, 1);
    assert_eq!(model_of(s).0, model_of(p).0);
}

#[test]
fn volumes_that_do_not_belong_together_are_refused() {
    let (p, _) = pair();
    // A secondary of another primary.
    let (r, p, _) = rep(p, volume(S, Some([3; 16])));
    assert_eq!(r, Err(FsError::Foreign));
    // A test volume has no identity, and a primary is not a secondary.
    let mut t = Ram::new(DISK);
    Fs::format(&mut t).unwrap();
    assert_eq!(rep(t, volume(S, Some([0x55; 16]))).0, Err(FsError::Foreign));
    assert_eq!(rep(p.clone(), volume(S, None)).0, Err(FsError::Foreign));
    // An identity that is no identity.
    let mut d = Ram::new(DISK);
    assert_eq!(Fs::format_volume(&mut d, [0; 16], None), Err(FsError::Foreign));
    assert_eq!(Fs::format_volume(&mut d, P, Some(P)), Err(FsError::Foreign));
    // The primary was formatted again (same identity, generation 1): the replica is newer, and is kept.
    let (r, _, s) = rep(p, volume(S, Some(P)));
    r.unwrap();
    let before = model_of(s.clone()).0;
    let (r, _, s) = rep(volume(P, None), s);
    assert_eq!(r, Err(FsError::Stale));
    assert_eq!(model_of(s).0, before);
}

/// A drive that confirms every write and keeps none whose contents are in `drop`: here, the blocks of the new
/// chunks, while every metadata write lands.
struct Liar {
    ram: Ram,
    drop: Vec<Vec<u8>>,
    dropped: usize,
}

impl BlockDev for Liar {
    fn blocks(&self) -> u64 {
        self.ram.blocks()
    }
    fn read(&mut self, n: u64, out: &mut [u8; BLOCK]) -> Result<(), IoError> {
        self.ram.read(n, out)
    }
    fn write(&mut self, n: u64, data: &[u8; BLOCK]) -> Result<(), IoError> {
        if self.drop.iter().any(|d| d[..] == data[..]) {
            self.dropped += 1;
            return Ok(());
        }
        self.ram.write(n, data)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

#[test]
fn a_drive_that_drops_chunk_writes_is_caught_by_the_read_back() {
    let (p, s) = pair();
    let (r, p, s) = rep(p, s);
    let g = r.unwrap().generation;
    let before = model_of(s.clone()).0;
    let (_, p) = with_fs(p, |fs| {
        upload(fs, 60, &[21, 22, 23], 2, b"m60");
        fs.commit().unwrap();
    });
    let drop = [21u8, 22, 23].iter().flat_map(|f| chunk(*f, 2).chunks(BLOCK).map(<[u8]>::to_vec).collect::<Vec<_>>()).collect();
    let (r, _, liar) = rep(p.clone(), Liar { ram: s, drop, dropped: 0 });
    assert_eq!(r, Err(FsError::Corrupt));
    assert_eq!(liar.dropped, 6);
    // The staging commit landed; the publishing one never ran. The secondary holds the previous replica and
    // still says so.
    let (got, mirrors, s) = model_of(liar.ram);
    assert_eq!((got, mirrors), (before, g));
    // On an honest drive the next pass copies the chunks again (their staged copies fail their hash) and ends.
    let (r, p, s) = rep(p, s);
    assert_eq!(r.unwrap().chunks, 3);
    assert_eq!(model_of(s).0, model_of(p).0);
}

/// A drive that acknowledges, and drops, every write of a block that holds `mark`.
struct Mute {
    ram: Ram,
    mark: &'static [u8],
    dropped: usize,
}

impl BlockDev for Mute {
    fn blocks(&self) -> u64 {
        self.ram.blocks()
    }
    fn read(&mut self, n: u64, out: &mut [u8; BLOCK]) -> Result<(), IoError> {
        self.ram.read(n, out)
    }
    fn write(&mut self, n: u64, data: &[u8; BLOCK]) -> Result<(), IoError> {
        if data.windows(self.mark.len()).any(|w| w == self.mark) {
            self.dropped += 1;
            return Ok(());
        }
        self.ram.write(n, data)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

#[test]
fn a_drive_that_drops_the_published_record_is_caught_by_the_record_read_back() {
    const MARK: &[u8] = b"manifest of object 60, the one the drive loses";
    let (p, s) = pair();
    let (_, p, s) = rep(p, s);
    let (_, p) = with_fs(p, |fs| {
        upload(fs, 60, &[21], 1, MARK);
        fs.commit().unwrap();
    });
    // The chunk lands and reads back; the record holding the manifest never reaches the medium, so the
    // publishing commit names a block that does not hold it.
    let (r, p, mute) = rep(p, Mute { ram: s, mark: MARK, dropped: 0 });
    assert!(mute.dropped > 0);
    assert_eq!(r, Err(FsError::Corrupt));
    // The secondary's newest commit names a block it never received: it does not mount as if nothing happened
    // (the owner is told), and the explicit recovery opens the replica before it.
    let mut m = Mem::new();
    assert_eq!(Fs::mount(mute.ram.clone(), &mut m.bitmap, &mut m.node).err(), Some(FsError::Damaged));
    let (mut fs, newest) = Fs::mount_recover(mute.ram, &mut m.bitmap, &mut m.node).unwrap();
    assert!(fs.generation() < newest);
    // Asked for explicitly, a pass onto that recovered replica repairs it: its publish is the newest commit.
    let mut mp = Mem::new();
    let mut fp = Fs::mount(p, &mut mp.bitmap, &mut mp.node).unwrap();
    let r = replicate(&mut fp, &mut fs, &mut vec![0u8; 4 * BLOCK]);
    assert!(r.is_ok(), "{r:?}");
    let (p, s) = (fp.into_dev(), fs.into_dev());
    assert_eq!(model_of(s).0, model_of(p).0);
}

/// [`repair`] `p` to `s`, as [`rep`] does a pass.
fn fix<A: BlockDev, B: BlockDev>(p: A, s: B) -> (Result<ReplicaReport, FsError>, A, B) {
    let (mut mp, mut ms) = (Mem::new(), Mem::new());
    let mut fp = Fs::mount(p, &mut mp.bitmap, &mut mp.node).expect("primary mounts");
    let mut fs = Fs::mount(s, &mut ms.bitmap, &mut ms.node).expect("secondary mounts");
    let r = repair(&mut fp, &mut fs, &mut vec![0u8; 4 * BLOCK]);
    (r, fp.into_dev(), fs.into_dev())
}

/// The blocks of `disk` that hold block `k` of `chunk(fill, blocks)` (a freed older copy may hold it too).
fn holding(disk: &Ram, fill: u8, blocks: usize, k: usize) -> Vec<usize> {
    let c = chunk(fill, blocks);
    let want = &c[k * BLOCK..(k + 1) * BLOCK];
    disk.blocks.iter().enumerate().filter(|(_, b)| b[..] == want[..]).map(|(i, _)| i).collect()
}

/// Whether every current object of `disk` reads back whole.
fn reads_whole<D: BlockDev>(disk: D) -> (bool, D) {
    with_fs(disk, |fs| {
        let (mut from, mut buf) = (0, vec![0u8; 4 * BLOCK]);
        while let Some(id) = fs.next_object(from).unwrap() {
            from = id + 1;
            for i in 0..fs.object(id).unwrap().unwrap().chunks {
                if fs.read_chunk(id, i, &mut buf).is_err() {
                    return false;
                }
            }
        }
        true
    })
}

/// A drive that fails every read of the blocks in `bad` with `answer`: [`IoError::Device`] as a drive with
/// unreadable sectors does, [`IoError::Unavailable`] as one that does not answer.
struct Sectors {
    ram: Ram,
    bad: Vec<u64>,
    answer: IoError,
}

impl BlockDev for Sectors {
    fn blocks(&self) -> u64 {
        self.ram.blocks()
    }
    fn read(&mut self, n: u64, out: &mut [u8; BLOCK]) -> Result<(), IoError> {
        if self.bad.contains(&n) {
            return Err(self.answer);
        }
        self.ram.read(n, out)
    }
    fn write(&mut self, n: u64, data: &[u8; BLOCK]) -> Result<(), IoError> {
        self.ram.write(n, data)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

#[test]
fn a_chunk_the_secondary_lost_is_copied_again_by_a_repair() {
    let (p, s) = pair();
    let (_, p, mut s) = rep(p, s);
    // Bit rot in object 20's only chunk on the secondary.
    for b in holding(&s, 6, 1, 0) {
        s.blocks[b][7] ^= 0x40;
    }
    assert!(!reads_whole(s.clone()).0);
    // A plain pass trusts the record the secondary holds: it copies nothing and the loss stays.
    let (r, p, s) = rep(p, s);
    assert_eq!((r.unwrap().copied, false), (0, reads_whole(s.clone()).0));
    // A repair reads back what the secondary holds, and copies object 20 again: one chunk.
    let (r, p, s) = fix(p, s);
    let r = r.unwrap();
    assert_eq!((r.repaired, r.unrepaired, r.copied, r.chunks), (1, 0, 1, 1));
    let (whole, s) = reads_whole(s);
    assert!(whole);
    let (want, _, p) = model_of(p);
    let (got, mirrors, s) = model_of(s);
    assert_eq!((got, mirrors), (want, r.generation));
    // The replica is whole: another repair finds nothing.
    let (r, _, _) = fix(p, s);
    assert_eq!((r.unwrap().repaired, 0), (0, 0));
}

#[test]
fn a_sector_the_secondary_cannot_read_is_repaired_not_an_error() {
    let (p, s) = pair();
    let (_, p, s) = rep(p, s);
    // Object 30's second chunk (4 blocks): its third block becomes unreadable.
    let bad: Vec<u64> = holding(&s, 8, 4, 2).into_iter().map(|b| b as u64).collect();
    assert!(!bad.is_empty());
    let s = Sectors { ram: s, bad, answer: IoError::Device };
    let (r, p, s) = fix(p, s);
    let r = r.unwrap();
    assert_eq!((r.repaired, r.copied, r.chunks), (1, 1, 2), "the whole object is copied again: both its chunks");
    let (whole, s) = reads_whole(s);
    assert!(whole, "the record now names fresh blocks");
    let (want, _, _) = model_of(p);
    assert_eq!(model_of(s).0 .0, want.0);
}

#[test]
fn a_repair_takes_a_bounded_number_of_objects_and_the_next_one_the_rest() {
    let extra = REPAIR_MAX as u8 + 2;
    let (_, p) = with_fs(volume(P, None), |fs| {
        for k in 0..extra {
            upload(fs, 100 + u64::from(k), &[100 + k], 1, b"m");
        }
        fs.commit().unwrap();
    });
    let (_, p, mut s) = rep(p, volume(S, Some(P)));
    for k in 0..extra {
        for b in holding(&s, 100 + k, 1, 0) {
            s.blocks[b][0] ^= 1;
        }
    }
    let (r, p, s) = fix(p, s);
    let r = r.unwrap();
    assert_eq!((r.repaired, r.unrepaired), (REPAIR_MAX as u64, 2));
    assert!(!reads_whole(s.clone()).0);
    let (r, p, s) = fix(p, s);
    let r = r.unwrap();
    assert_eq!((r.repaired, r.unrepaired), (2, 0));
    let (whole, s) = reads_whole(s);
    assert!(whole);
    assert_eq!(model_of(s).0, model_of(p).0);
}

#[test]
fn a_secondary_that_does_not_answer_fails_the_repair_and_nothing_is_copied() {
    let (p, s) = pair();
    let (_, p, s) = rep(p, s);
    let (before, s) = records(s);
    let bad: Vec<u64> = holding(&s, 8, 4, 2).into_iter().map(|b| b as u64).collect();
    let s = Sectors { ram: s, bad, answer: IoError::Unavailable };
    // No answer is not damage: the repair stops with the error and the secondary keeps its replica.
    let (r, p, s) = fix(p, s);
    assert_eq!(r, Err(FsError::Io(IoError::Unavailable)));
    let (after, s) = records(s);
    assert_eq!(after, before);
    // Once the drive answers again, the repair finds nothing to copy.
    let (r, _, _) = fix(p, s.ram);
    let r = r.unwrap();
    assert_eq!((r.repaired, r.copied, r.chunks), (0, 0, 0));
}

/// Every current object's id, generation and manifest, and `mirrors`: what a volume says, its chunks unread.
fn records<D: BlockDev>(disk: D) -> ((Vec<(u64, u64, Vec<u8>)>, u64), D) {
    with_fs(disk, |fs| {
        let (mut from, mut out, mut man) = (0, vec![], [0u8; 1024]);
        while let Some(id) = fs.next_object(from).unwrap() {
            from = id + 1;
            let g = fs.object(id).unwrap().unwrap().generation;
            let n = fs.read_manifest(id, &mut man).unwrap();
            out.push((id, g, man[..n].to_vec()));
        }
        (out, fs.identity().mirrors)
    })
}

#[test]
fn a_loss_of_power_during_a_repair_leaves_the_damaged_replica_or_the_repaired_one() {
    let (p, s) = pair();
    let (_, p, mut s) = rep(p, s);
    for (fill, blocks, k) in [(6, 1, 0), (7, 4, 3)] {
        for b in holding(&s, fill, blocks, k) {
            s.blocks[b][1] ^= 2;
        }
    }
    let (said, s) = records(s);
    let (r, p, rec) = fix(p, Recorder::new(s));
    assert_eq!(r.unwrap().repaired, 2);
    let events = rec.events.len();
    let (mut damaged, mut whole, mut images, mut seed) = (0, 0, 0, 11u64);
    for cut in 0..=events {
        let pending = rec.pending(cut);
        let mut fates: Vec<Vec<(usize, Fate)>> = vec![vec![], pending.iter().map(|i| (*i, Fate::Kept)).collect()];
        for _ in 0..2 {
            fates.push(pending.iter().filter(|_| lcg(&mut seed) % 2 == 0).map(|i| (*i, Fate::Kept)).collect());
        }
        for fate in &fates {
            let image = rec.image_at(cut, &|i| fate.iter().find(|(j, _)| *j == i).map_or(Fate::Lost, |(_, f)| *f));
            // Mounted (no step back), the same records and `mirrors`: only the chunks behind two of them differ.
            let (now, image) = records(image);
            assert_eq!(now, said, "cut {cut}");
            let (ok, image) = reads_whole(image);
            if ok {
                whole += 1;
            } else {
                damaged += 1;
            }
            images += 1;
            if images % 4 == 0 || cut == events {
                let (r, _, image) = fix(p.clone(), image);
                r.unwrap_or_else(|e| panic!("cut {cut}: the repair does not resume: {e:?}"));
                assert!(reads_whole(image).0, "cut {cut}");
            }
        }
    }
    assert!(damaged > 0 && whole > 0);
    eprintln!("repair: {events} events, {images} images: {damaged} damaged, {whole} repaired");
}

/// Simple deterministic randomness for the sampled subsets.
fn lcg(x: &mut u64) -> u64 {
    *x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *x >> 33
}

#[test]
fn a_loss_of_power_during_a_pass_leaves_one_replica_or_the_other_and_the_pass_resumes() {
    let (p, s) = pair();
    let (r, p, s) = rep(p, s);
    let g1 = r.unwrap().generation;
    let (old, _, s) = model_of(s);
    // More chunks than one batch, so the copy step commits more than once; a removal; and a snapshot of the old
    // state to build, whose old versions are copied too.
    let (_, p) = with_fs(p, |fs| {
        fs.create_snapshot(1, 0, b"before").unwrap();
        upload(fs, 70, &(30..40).collect::<Vec<u8>>(), 1, b"m70");
        upload(fs, 80, &(40..52).collect::<Vec<u8>>(), 1, b"m80");
        upload(fs, 10, &[60], 1, b"m10 v3");
        fs.delete_object(30).unwrap();
        fs.commit().unwrap();
    });
    assert!(22 > COMMIT_EVERY);
    let (new, _, p) = model_of(p);
    let (r, p, rec) = rep(p, Recorder::new(s));
    let g2 = r.unwrap().generation;
    let events = rec.events.len();
    let (mut seen_old, mut seen_new, mut resumed, mut images, mut passes, mut seed) = (0, 0, 0u64, 0, 0, 7u64);
    for cut in 0..=events {
        let pending = rec.pending(cut);
        let mut fates: Vec<Vec<(usize, Fate)>> = vec![vec![], pending.iter().map(|i| (*i, Fate::Kept)).collect()];
        // The root writes torn or missing; then sampled subsets of the rest.
        for w in pending.iter().filter(|i| matches!(rec.events.get(**i), Some(Event::Write(n, _)) if *n < hpsf::root::RING)) {
            fates.push(pending.iter().filter(|i| *i != w).map(|i| (*i, Fate::Kept)).collect());
            fates.push(pending.iter().map(|i| (*i, if i == w { Fate::TornTail } else { Fate::Kept })).collect());
        }
        for _ in 0..3 {
            fates.push(pending.iter().filter(|_| lcg(&mut seed) % 2 == 0).map(|i| (*i, Fate::Kept)).collect());
        }
        for fate in &fates {
            let image = rec.image_at(cut, &|i| fate.iter().find(|(j, _)| *j == i).map_or(Fate::Lost, |(_, f)| *f));
            let (got, mirrors, image) = model_of(image);
            if got == old && mirrors == g1 {
                seen_old += 1;
            } else if got == new && mirrors == g2 {
                seen_new += 1;
            } else {
                panic!("cut {cut}: the secondary holds neither replica (mirrors {mirrors})");
            }
            images += 1;
            // Every image takes the pass again, and ends at the new replica.
            if images % 5 == 0 || cut == events {
                passes += 1;
                let (r, _, image) = rep(p.clone(), image);
                resumed += r.unwrap_or_else(|e| panic!("cut {cut}: the pass does not resume: {e:?}")).resumed;
                let (got, mirrors, _) = model_of(image);
                assert_eq!((got == new, mirrors), (true, g2), "cut {cut}");
            }
        }
    }
    assert!(seen_old > 0 && seen_new > 0);
    assert!(resumed > 0, "no image resumed a staged chunk");
    eprintln!("{events} events, {images} images: {seen_old} old, {seen_new} new; {passes} further passes, {resumed} chunks resumed");
}

/// A primary with a locked snapshot and a newer version of object 10, replicated to its secondary, then a few
/// commits more that the secondary never saw.
fn replicated_then_lost() -> (Full, u64, Ram) {
    let (p, s) = pair();
    let (_, p) = with_fs(p, |fs| {
        fs.create_snapshot(0, 100, b"locked label").unwrap();
        upload(fs, 10, &[99], 1, b"m10 v3");
        fs.commit().unwrap();
    });
    let (r, p, s) = rep(p, s);
    let g = r.unwrap().generation;
    let (want, _, _) = model_of(p.clone());
    let (_, _p) = with_fs(p, |fs| {
        upload(fs, 90, &[70], 1, b"never replicated");
        fs.commit().unwrap();
    });
    (want, g, s)
}

#[test]
fn a_replacement_primary_is_rebuilt_from_the_secondary_and_replicates_again() {
    let (want, mirrors, s) = replicated_then_lost();
    // The lost primary's object 90 was never replicated: the replacement gets the replica, no more.
    let (r, s, p) = back(s, volume(P, None));
    let r = r.unwrap();
    // Object 10's snapshot version (3 chunks) is copied besides the current objects (4 chunks); 20 and 30 are the
    // same in the snapshot and are not copied twice.
    assert_eq!((r.objects, r.copied, r.chunks, r.removed, r.snapshots), (3, 3, 7, 0, 1));
    assert!(r.generation >= mirrors);
    let (got, _, p) = model_of(p);
    assert_eq!(got, want);
    assert_eq!(got.1.len(), 1);
    // The lock came back with the snapshot.
    let (_, p) = with_fs(p, |fs| assert_eq!(fs.delete_snapshot(0, 50), Err(FsError::Locked)));
    // Restored once is restored: a second restore is refused, and nothing changes.
    let (r2, s, p) = back(s, p);
    assert_eq!(r2, Err(FsError::Exists));
    // The pair works again: a new upload on the restored primary reaches the secondary.
    let (_, p) = with_fs(p, |fs| {
        upload(fs, 91, &[71, 72], 1, b"after the restore");
        fs.commit().unwrap();
    });
    let (r3, p, s) = rep(p, s);
    assert_eq!(r3.unwrap().copied, 1);
    assert_eq!(model_of(s).0, model_of(p).0);
}

#[test]
fn a_restore_is_refused_where_it_does_not_belong() {
    let (_, _, s) = replicated_then_lost();
    // A replacement formatted with another identity, or as a secondary; and a primary as the source.
    assert_eq!(back(s.clone(), volume([4; 16], None)).0, Err(FsError::Foreign));
    assert_eq!(back(s.clone(), volume([4; 16], Some(P))).0, Err(FsError::Foreign));
    assert_eq!(back(volume(P, None), volume(P, None)).0, Err(FsError::Foreign));
    // A secondary that never received a replica.
    assert_eq!(back(volume(S, Some(P)), volume(P, None)).0, Err(FsError::Missing));
    // A primary that holds anything: an object, or only a snapshot.
    let (_, busy) = with_fs(volume(P, None), |fs| {
        upload(fs, 5, &[1], 1, b"x");
        fs.commit().unwrap();
    });
    assert_eq!(back(s.clone(), busy).0, Err(FsError::Exists));
    let (_, snap) = with_fs(volume(P, None), |fs| {
        fs.create_snapshot(3, 0, b"").unwrap();
    });
    assert_eq!(back(s, snap).0, Err(FsError::Exists));
}

#[test]
fn a_loss_of_power_during_a_restore_leaves_nothing_or_everything_and_it_resumes() {
    let (want, _, s) = replicated_then_lost();
    let (r, s, rec) = back(s, Recorder::new(volume(P, None)));
    r.unwrap();
    let events = rec.events.len();
    let (mut empty, mut whole, mut seed) = (0, 0, 11u64);
    for cut in 0..=events {
        let pending = rec.pending(cut);
        let mut fates: Vec<Vec<(usize, Fate)>> = vec![vec![], pending.iter().map(|i| (*i, Fate::Kept)).collect()];
        fates.push(pending.iter().filter(|_| lcg(&mut seed) % 2 == 0).map(|i| (*i, Fate::Kept)).collect());
        for fate in &fates {
            let image = rec.image_at(cut, &|i| fate.iter().find(|(j, _)| *j == i).map_or(Fate::Lost, |(_, f)| *f));
            let (got, _, image) = model_of(image);
            if got.0.is_empty() && got.1.is_empty() {
                empty += 1;
                // Not restored yet: the restore runs again from here and ends with every object.
                if cut % 4 == 0 {
                    let (r, _, image) = back(s.clone(), image);
                    r.unwrap_or_else(|e| panic!("cut {cut}: the restore does not resume: {e:?}"));
                    assert_eq!(model_of(image).0, want, "cut {cut}");
                }
            } else {
                assert_eq!(got, want, "cut {cut}: a primary with some objects of the replica");
                whole += 1;
            }
        }
    }
    assert!(empty > 0 && whole > 0);
    eprintln!("restore: {events} events: {empty} disks empty, {whole} whole");
}
