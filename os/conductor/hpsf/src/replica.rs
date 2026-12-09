// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The secondary volume (spec section 10, ADR 0077): replication from the primary, and read-back.
//!
//! **Two volumes, two identities.** The secondary is a whole HPSF volume of its own, formatted with its own
//! identity and the primary's ([`Fs::format_volume`]); it is never a block range of the primary. Every root of
//! the secondary says which primary generation it mirrors ([`Identity::mirrors`]). [`replicate`] refuses a pair
//! that does not belong together ([`FsError::Foreign`]) and a secondary that mirrors a newer generation than the
//! primary holds ([`FsError::Stale`]): it never steps a replica back.
//!
//! **One pass, three steps.** [`replicate`] copies the primary's last commit (never its uncommitted changes):
//! 1. *Copy.* Every object whose record differs on the secondary (generation, Merkle root, chunk count or
//!    manifest) has its chunks copied into the secondary's staging table, read from the primary with their
//!    hashes checked. The secondary commits every [`COMMIT_EVERY`] chunks. Staged chunks are invisible as
//!    objects, so each of these commits leaves the secondary holding exactly its previous replica; and a pass
//!    cut short (a pulled stick, a loss of power) resumes where it stopped, since a chunk already staged with
//!    the right hash is not copied again.
//! 2. *Publish.* One transaction on the secondary: each copied object's record with the primary's generation,
//!    the objects the primary no longer has removed, the staging table emptied, and the primary generation it
//!    now mirrors; one commit. A loss of power leaves the previous replica or this one, whole.
//! 3. *Read back.* Every chunk the pass staged was read again from the secondary after the commit that made it
//!    durable, and must hash to its value (a chunk an interrupted pass staged is read back when it is found);
//!    after the publishing commit every record is read again and must match the primary's, and the secondary
//!    must hold no other object. Only then does [`replicate`] answer `Ok`. **A replica
//!    counts only after this**: the root's `mirrors` says what was published, not that it was verified.
//!
//! **Reconnection** (ADR 0077: "verified and brought up to date before it counts"): a [`Fs::scrub`] of the
//! secondary checks every block it holds against its sum, then [`replicate`] brings it up to date and reads back
//! what it copied.
//!
//! **Recovery.** [`restore`] is the same pass the other way round, from the secondary to a replacement primary
//! that carries the lost primary's identity and holds nothing yet.
//!
//! **Snapshots** go with the objects, so a restored primary keeps its history and its locks. A snapshot is
//! (re)built on the secondary when its record there differs (generation, lock, label) or is missing; one the
//! primary no longer has is removed. Its tree is built as a difference from the secondary's copy of the snapshot
//! numbered just below it (or from the current objects, for the lowest), so it costs what changed, not the whole
//! table. Its records are taken from the secondary where an identical one exists (the current objects, or that
//! previous snapshot), and only the other versions are copied; their chunks are staged and read back like any.
//! New snapshot trees, their records and the current objects are all published by the same single commit, and
//! each snapshot built is read back object by object after it.
//!
//! Not in this slice: re-copying a chunk a scrub of the secondary reports lost; chunks shared between versions
//! of an object are copied once per version; the sans-IO form (this runs against two devices that answer at once).
use crate::object::{ObjectInfo, SnapshotInfo, LABEL_MAX, MANIFEST_MAX, MAX_SNAPSHOTS};
use crate::root::Identity;
use crate::{BlockDev, Fs, FsError, Ptr};

/// Chunks the copy step stages on the secondary between two of its commits: what a pass cut short loses at most.
pub const COMMIT_EVERY: u64 = 16;

/// What a pass did ([`replicate`] or [`restore`]). Returned only after the read-back.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplicaReport {
    /// [`replicate`]: the primary generation the secondary now mirrors, published and read back. [`restore`]: the
    /// restored primary's generation.
    pub generation: u64,
    /// Objects in the replica.
    pub objects: u64,
    /// Objects this pass copied (new, or with a new generation).
    pub copied: u64,
    /// Chunks this pass wrote to the secondary.
    pub chunks: u64,
    /// Chunks an earlier, interrupted pass had staged already, with the right hash.
    pub resumed: u64,
    /// Objects removed from the secondary because the primary no longer has them.
    pub removed: u64,
    /// Snapshots built (or rebuilt) this pass.
    pub snapshots: u64,
    /// Snapshots removed because the primary no longer has them.
    pub snapshots_removed: u64,
}

/// One object as a record has it: what the other volume must hold. The chunk hashes are not kept (an object may
/// have thousands): the Merkle root in [`ObjectInfo`] commits to every one of them, and they are read one at a
/// time where they are needed.
struct Want {
    info: ObjectInfo,
    manifest: [u8; MANIFEST_MAX],
}

impl Want {
    fn read<D: BlockDev>(fs: &mut Fs<'_, D>, id: u64) -> Result<Option<Self>, FsError> {
        let Some(info) = fs.object(id)? else {
            return Ok(None);
        };
        let mut w = Want { info, manifest: [0; MANIFEST_MAX] };
        fs.read_manifest(id, &mut w.manifest)?;
        Ok(Some(w))
    }

    /// The record of `id` in the tree `top`.
    fn read_in<D: BlockDev>(fs: &mut Fs<'_, D>, top: Ptr, id: u64) -> Result<Option<Self>, FsError> {
        fs.with_tree(top, |f| Want::read(f, id))
    }

    fn manifest(&self) -> &[u8] {
        self.manifest.get(..self.info.manifest_len).unwrap_or(&[])
    }

    fn same(&self, other: &Option<Want>) -> bool {
        other.as_ref().is_some_and(|h| h.info == self.info && h.manifest() == self.manifest())
    }

    /// Whether the store's working tree holds exactly this record under the object's id.
    fn held_by<D: BlockDev>(&self, fs: &mut Fs<'_, D>) -> Result<bool, FsError> {
        Ok(self.same(&Want::read(fs, self.info.id)?))
    }
}

/// A snapshot record and the tree it names.
struct Snap {
    info: SnapshotInfo,
    label: [u8; LABEL_MAX],
    top: Ptr,
}

impl Snap {
    fn read<D: BlockDev>(fs: &mut Fs<'_, D>, n: u64) -> Result<Option<Self>, FsError> {
        let Some(info) = fs.snapshot(n)? else {
            return Ok(None);
        };
        let mut s = Snap { info, label: [0; LABEL_MAX], top: Ptr::NONE };
        fs.snapshot_label(n, &mut s.label)?;
        s.top = fs.snapshot_top(n)?.ok_or(FsError::Corrupt)?;
        Ok(Some(s))
    }

    fn label(&self) -> &[u8] {
        self.label.get(..self.info.label_len).unwrap_or(&[])
    }

    /// The same record (the trees are on different volumes and are compared object by object, elsewhere).
    fn same(&self, other: &Option<Snap>) -> bool {
        other.as_ref().is_some_and(|o| o.info == self.info && o.label() == self.label())
    }
}

/// Which snapshots the source has, and which the destination must (re)build: decided once per pass, so that
/// the copy and publish steps agree.
#[derive(Clone, Copy)]
struct Plan {
    have: u64,
    build: u64,
}

impl Plan {
    fn new<A: BlockDev, B: BlockDev>(p: &mut Fs<'_, A>, s: &mut Fs<'_, B>) -> Result<Self, FsError> {
        let mut plan = Plan { have: 0, build: 0 };
        for n in 0..MAX_SNAPSHOTS {
            if let Some(ps) = Snap::read(p, n)? {
                plan.have |= 1 << n;
                if !ps.same(&Snap::read(s, n)?) {
                    plan.build |= 1 << n;
                }
            }
        }
        Ok(plan)
    }

    /// The source's snapshot numbered just below `n`.
    fn prev(&self, n: u64) -> Option<u64> {
        let below = self.have & ((1u64 << n) - 1);
        (below != 0).then(|| 63 - u64::from(below.leading_zeros()))
    }

    fn builds(&self) -> impl Iterator<Item = u64> {
        let b = self.build;
        (0..MAX_SNAPSHOTS).filter(move |n| b & (1 << n) != 0)
    }
}

/// Bring `secondary` up to the primary's last commit, publish it there and read it back. `buf` holds one chunk
/// (up to [`crate::object::MAX_CHUNK_BLOCKS`] blocks). On any error the secondary keeps its last commit: the
/// previous replica, with whatever chunks the copy step had committed to staging.
pub fn replicate<A: BlockDev, B: BlockDev>(primary: &mut Fs<'_, A>, secondary: &mut Fs<'_, B>, buf: &mut [u8]) -> Result<ReplicaReport, FsError> {
    let (p, s) = (primary.identity(), secondary.identity());
    if p.volume == [0; 16] || p.is_secondary() || s.primary != p.volume || s.volume == p.volume {
        return Err(FsError::Foreign);
    }
    if s.mirrors > primary.generation() {
        return Err(FsError::Stale);
    }
    // The primary's last commit, not the changes since: put its working tree aside for the pass (reads only).
    let (tree, dirty) = (primary.tree, primary.dirty);
    primary.tree = primary.committed.tree;
    let r = pass(primary, secondary, buf, Dir::Out);
    (primary.tree, primary.dirty) = (tree, dirty);
    if r.is_err() {
        secondary.discard();
    }
    r
}

/// Which way a pass goes.
#[derive(Clone, Copy)]
enum Dir {
    /// Primary to secondary: the secondary's root records the primary generation it now mirrors.
    Out,
    /// Secondary to a replacement primary: the primary's generation becomes at least the one the replica
    /// mirrors, so the next [`replicate`] to the same secondary is not refused as [`FsError::Stale`].
    Back { floor: u64 },
}

/// Rebuild a primary from its secondary (ADR 0077: the recovery source is the last verified replica): its
/// objects and its snapshots, locks included. `primary` is a replacement drive, formatted with the lost
/// primary's identity (`Fs::format_volume(dev, old_id, None)`) and holding nothing yet: no objects, no
/// snapshots ([`FsError::Exists`] otherwise). The pass is the same as [`replicate`]'s, the other way round:
/// copy with read-back, publish in one commit, read back. Cut short, it resumes; the primary shows nothing until
/// the publishing commit, and then all of it.
///
/// What the primary committed after the last pass is not on the secondary and is lost. The primary's generation
/// becomes at least `mirrors`. Clients must not use the primary until this returns `Ok`: the publishing commit
/// empties the staging table.
pub fn restore<A: BlockDev, B: BlockDev>(secondary: &mut Fs<'_, A>, primary: &mut Fs<'_, B>, buf: &mut [u8]) -> Result<ReplicaReport, FsError> {
    let (s, p) = (secondary.identity(), primary.identity());
    if !s.is_secondary() || p.is_secondary() || p.volume != s.primary {
        return Err(FsError::Foreign);
    }
    if s.mirrors == 0 {
        return Err(FsError::Missing);
    }
    if primary.next_object(0)?.is_some() {
        return Err(FsError::Exists);
    }
    for n in 0..MAX_SNAPSHOTS {
        if primary.snapshot(n)?.is_some() {
            return Err(FsError::Exists);
        }
    }
    let (tree, dirty) = (secondary.tree, secondary.dirty);
    secondary.tree = secondary.committed.tree;
    let r = pass(secondary, primary, buf, Dir::Back { floor: s.mirrors });
    (secondary.tree, secondary.dirty) = (tree, dirty);
    if r.is_err() {
        primary.discard();
    }
    r
}

/// The copy step's state: the next transfer, the batch awaiting its commit, the counts.
struct Copier {
    t: u32,
    batch: Batch,
}

impl Copier {
    /// Stage every chunk of `want` (read from `p`'s working tree, which must hold it) on `s` under the next
    /// transfer, reading back each batch after its commit.
    fn copy<A: BlockDev, B: BlockDev>(&mut self, p: &mut Fs<'_, A>, s: &mut Fs<'_, B>, want: &Want, buf: &mut [u8], report: &mut ReplicaReport) -> Result<(), FsError> {
        let (t, id) = (self.t, want.info.id);
        if t >> 24 != 0 {
            return Err(FsError::TooLarge);
        }
        for i in 0..want.info.chunks {
            let h = &p.chunk_hash(id, i)?;
            let i = i as u16;
            if s.staged(t, i)? == Some(*h) {
                // Staged by a pass cut short, perhaps before its read-back: read it back now. One that fails it (a
                // drive that lost the write) is copied again, or the secondary could never catch up.
                match s.read_staged(t, i, buf) {
                    Ok(_) => {
                        report.resumed += 1;
                        continue;
                    }
                    Err(FsError::Corrupt) => {}
                    Err(e) => return Err(e),
                }
            }
            let n = p.read_chunk(id, usize::from(i), buf)?;
            let data = buf.get(..n).ok_or(FsError::Size)?;
            let got = match s.stage_chunk(t, i, data) {
                Err(FsError::Full) => {
                    self.batch.land(s, buf)?;
                    s.reclaim()?;
                    let n = p.read_chunk(id, usize::from(i), buf)?;
                    s.stage_chunk(t, i, buf.get(..n).ok_or(FsError::Size)?)?
                }
                r => r?,
            };
            if got != *h {
                return Err(FsError::Corrupt);
            }
            report.chunks += 1;
            self.batch.push(t, i);
            if self.batch.n == self.batch.at.len() {
                self.batch.land(s, buf)?;
            }
        }
        self.t += 1;
        Ok(())
    }
}

fn pass<A: BlockDev, B: BlockDev>(p: &mut Fs<'_, A>, s: &mut Fs<'_, B>, buf: &mut [u8], dir: Dir) -> Result<ReplicaReport, FsError> {
    let mut report = ReplicaReport::default();
    s.commit()?;
    let plan = Plan::new(p, s)?;
    let cur = p.tree;

    // 1. Copy. Transfer `t` is the t-th object version of this pass that must be copied: the current objects in
    // id order, then each snapshot to build, in number order. The publish step walks the same order.
    let mut c = Copier { t: 0, batch: Batch { at: [(0, 0); COMMIT_EVERY as usize], n: 0 } };
    let mut from = 0u64;
    while let Some(id) = p.next_object(from)? {
        from = id + 1;
        let want = Want::read(p, id)?.ok_or(FsError::Corrupt)?;
        if want.held_by(s)? {
            continue;
        }
        c.copy(p, s, &want, buf, &mut report)?;
    }
    for n in plan.builds() {
        let top = p.snapshot_top(n)?.ok_or(FsError::Corrupt)?;
        let prev = match plan.prev(n) {
            Some(m) => Some(p.snapshot_top(m)?.ok_or(FsError::Corrupt)?),
            None => None,
        };
        let mut from = 0u64;
        p.tree = top;
        let r: Result<(), FsError> = (|| {
            while let Some(id) = p.next_object(from)? {
                from = id + 1;
                let want = Want::read(p, id)?.ok_or(FsError::Corrupt)?;
                if want.same(&Want::read_in(p, cur, id)?) {
                    continue;
                }
                if let Some(pt) = prev {
                    if want.same(&Want::read_in(p, pt, id)?) {
                        continue;
                    }
                }
                c.copy(p, s, &want, buf, &mut report)?;
            }
            Ok(())
        })();
        p.tree = cur;
        r?;
    }
    c.batch.land(s, buf)?;

    // 2. Publish, as one transaction. Out of space: free what older roots held, and try once more.
    report.copied = match publish(p, s, &mut report, dir, plan) {
        Err(FsError::Full) => {
            s.discard();
            s.reclaim()?;
            (report.removed, report.snapshots, report.snapshots_removed) = (0, 0, 0);
            publish(p, s, &mut report, dir, plan)?
        }
        r => r?,
    };

    // 3. Read back every record after the commit that published it: the current objects, every snapshot record,
    // and every object of each snapshot built. (Their chunks were read back in step 1.)
    let (mut from, mut objects) = (0u64, 0u64);
    while let Some(id) = p.next_object(from)? {
        from = id + 1;
        objects += 1;
        if !Want::read(p, id)?.ok_or(FsError::Corrupt)?.held_by(s)? {
            return Err(FsError::Corrupt);
        }
    }
    let st = s.tree;
    if !same_objects(s, st, p, cur)? {
        return Err(FsError::Corrupt);
    }
    for n in 0..MAX_SNAPSHOTS {
        let ps = Snap::read(p, n)?;
        let ss = Snap::read(s, n)?;
        match (&ps, &ss) {
            (None, None) => {}
            (Some(x), _) if x.same(&ss) => {}
            _ => return Err(FsError::Corrupt),
        }
        if let (Some(x), Some(y)) = (ps, ss) {
            if plan.build & (1 << n) != 0 && !(same_objects(p, x.top, s, y.top)? && same_objects(s, y.top, p, x.top)?) {
                return Err(FsError::Corrupt);
            }
        }
    }
    report.objects = objects;
    report.generation = match dir {
        Dir::Out => p.generation(),
        Dir::Back { .. } => s.generation(),
    };
    Ok(report)
}

/// Whether every object of the tree `a` on `x` is held, identically, by the tree `b` on `y`.
fn same_objects<X: BlockDev, Y: BlockDev>(x: &mut Fs<'_, X>, a: Ptr, y: &mut Fs<'_, Y>, b: Ptr) -> Result<bool, FsError> {
    let mut from = 0u64;
    while let Some(id) = x.with_tree(a, |f| f.next_object(from))? {
        from = id + 1;
        let want = Want::read_in(x, a, id)?.ok_or(FsError::Corrupt)?;
        if !want.same(&Want::read_in(y, b, id)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Chunks staged since the secondary's last commit.
struct Batch {
    at: [(u32, u16); COMMIT_EVERY as usize],
    n: usize,
}

impl Batch {
    fn push(&mut self, t: u32, i: u16) {
        if let Some(slot) = self.at.get_mut(self.n) {
            *slot = (t, i);
            self.n += 1;
        }
    }

    /// Commit the secondary, then read every chunk of the batch back from it.
    fn land<B: BlockDev>(&mut self, s: &mut Fs<'_, B>, buf: &mut [u8]) -> Result<(), FsError> {
        s.commit()?;
        for &(t, i) in self.at.iter().take(self.n) {
            s.read_staged(t, i, buf)?;
        }
        self.n = 0;
        Ok(())
    }
}

/// Step 2: the current records, the removals, the snapshots, the empty staging table and the new `mirrors` (or
/// generation floor), in one commit. Returns the current objects it wrote.
fn publish<A: BlockDev, B: BlockDev>(p: &mut Fs<'_, A>, s: &mut Fs<'_, B>, report: &mut ReplicaReport, dir: Dir, plan: Plan) -> Result<u64, FsError> {
    // The chunks the copy step staged, as its last commit holds them.
    let staged = s.committed.tree;
    let cur = p.tree;
    let (mut t, mut from, mut copied) = (0u32, 0u64, 0u64);
    while let Some(id) = p.next_object(from)? {
        from = id + 1;
        let want = Want::read(p, id)?.ok_or(FsError::Corrupt)?;
        if want.held_by(s)? {
            continue;
        }
        let r = s.replica_record(staged, id, t, want.info.chunks, &mut |i| p.chunk_hash(id, i), want.manifest(), want.info.generation)?;
        s.set_object_ptr(id, r)?;
        copied += 1;
        t += 1;
    }
    let mut from = 0u64;
    while let Some(id) = s.next_object(from)? {
        from = id + 1;
        if p.object(id)?.is_none() {
            s.set_object_ptr(id, Ptr::NONE)?;
            report.removed += 1;
        }
    }
    s.clear_staged()?;
    for n in 0..MAX_SNAPSHOTS {
        if plan.have & (1 << n) == 0 && s.snapshot(n)?.is_some() {
            s.drop_snapshot(n)?;
            report.snapshots_removed += 1;
        }
    }
    // The working tree now holds exactly the current objects of the source, and only its snapshots.
    for n in plan.builds() {
        let ps = Snap::read(p, n)?.ok_or(FsError::Corrupt)?;
        let w = s.tree;
        let (base, strip) = match plan.prev(n) {
            Some(m) => (s.snapshot_top(m)?.ok_or(FsError::Corrupt)?, false),
            None => (w, true),
        };
        let top = s.with_tree(base, |s| {
            if strip {
                for m in 0..MAX_SNAPSHOTS {
                    if s.snapshot(m)?.is_some() {
                        s.drop_snapshot(m)?;
                    }
                }
            }
            let mut from = 0u64;
            while let Some(id) = s.next_object(from)? {
                from = id + 1;
                if Want::read_in(p, ps.top, id)?.is_none() {
                    s.set_object_ptr(id, Ptr::NONE)?;
                }
            }
            let mut from = 0u64;
            while let Some(id) = p.with_tree(ps.top, |f| f.next_object(from))? {
                from = id + 1;
                let want = Want::read_in(p, ps.top, id)?.ok_or(FsError::Corrupt)?;
                if want.held_by(s)? {
                    continue;
                }
                let r = if want.same(&Want::read_in(p, cur, id)?) {
                    s.with_tree(w, |f| f.object_ptr(id))?
                } else {
                    let r = s.replica_record(staged, id, t, want.info.chunks, &mut |i| p.with_tree(ps.top, |f| f.chunk_hash(id, i)), want.manifest(), want.info.generation)?;
                    t += 1;
                    r
                };
                s.set_object_ptr(id, r)?;
            }
            Ok(s.tree)
        })?;
        s.put_snapshot(n, ps.info.generation, ps.info.lock_until, ps.label(), top)?;
        report.snapshots += 1;
    }
    match dir {
        Dir::Out => s.id = Identity { mirrors: p.generation(), ..s.committed.id },
        Dir::Back { floor } => s.floor = floor,
    }
    s.dirty = true;
    s.commit()?;
    Ok(copied)
}

impl<'m, D: BlockDev> Fs<'m, D> {
    /// Drop every change since the last commit.
    pub(crate) fn discard(&mut self) {
        (self.tree, self.dirty, self.id, self.floor) = (self.committed.tree, false, self.committed.id, 0);
        // The blocks they took stay marked until a survey: let the next reclaim run one.
        self.space.fresh = false;
    }
}
