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
//! **Under the event loop**, the copy step runs as [`Copier`]: bounded steps, each on one volume, the source's
//! commit pinned while it runs. [`replicate`] and [`restore`] drive the same steps.
//!
//! Not in this slice: the publish and read-back steps under the event loop (each is one operation on volumes that
//! answer at once); re-copying a chunk a scrub of the secondary reports lost; chunks shared between versions of an
//! object are copied once per version.
use crate::object::{Extent, ObjectInfo, SnapshotInfo, Upload, LABEL_MAX, MANIFEST_MAX, MAX_SNAPSHOTS, STAGE_STEP};
use crate::root::Identity;
use crate::{BlockDev, Fs, FsError, Ptr, BLOCK};
use sha2::{Digest, Sha256};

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
#[derive(Clone)]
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
#[derive(Clone)]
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
#[derive(Clone, Copy, Default)]
struct Plan {
    have: u64,
    build: u64,
}

impl Plan {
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

fn pass<A: BlockDev, B: BlockDev>(p: &mut Fs<'_, A>, s: &mut Fs<'_, B>, buf: &mut [u8], dir: Dir) -> Result<ReplicaReport, FsError> {
    // 1. Copy, in steps (the same steps the event loop runs, [`Copier`]).
    let mut c = Copier::new();
    let r: Result<(), FsError> = (|| {
        while let Some(side) = c.side() {
            match side {
                Side::Source => c.step_source(p, buf)?,
                Side::Dest => c.step_dest(s, buf)?,
            }
        }
        Ok(())
    })();
    let (plan, mut report) = c.finish(p);
    r?;
    let cur = p.tree;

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

/// The part of the caller's buffer one step moves: its whole blocks, at most [`STAGE_STEP`].
fn step_buf(buf: &mut [u8]) -> Result<&mut [u8], FsError> {
    let n = (buf.len() / BLOCK).min(STAGE_STEP);
    if n == 0 {
        return Err(FsError::Size);
    }
    buf.get_mut(..n * BLOCK).ok_or(FsError::Size)
}

/// Which volume the next step of a [`Copier`] runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The volume copied from: the primary for [`replicate`], the secondary for [`restore`]. Its steps only read.
    Source,
    /// The volume copied to.
    Dest,
}

/// Where a [`Copier`] stands: what its next step does.
#[derive(Clone, Debug, PartialEq, Eq)]
enum At {
    /// Source: take its last commit as the copy's source, and pin it.
    Start,
    /// Dest: commit, and drop the cache, so what is read back comes from the medium.
    Begin,
    /// Source: snapshot `n`'s record (`n` = [`MAX_SNAPSHOTS`]: planning is done).
    PlanRead(u64),
    /// Dest: whether its snapshot `n` is the same; if not, it is to be built.
    PlanCmp(u64),
    /// Source: the next object of the list being copied, and whether it must be copied.
    Next,
    /// Dest: whether it holds the current object already.
    Held,
    /// Source: chunk `i`'s extent.
    Extent(usize),
    /// Dest: whether chunk `i` is staged already, by a pass cut short, with the right hash.
    Check(usize),
    /// Dest: read the chunk found staged back from the medium, a step at a time.
    Resume(usize),
    /// Dest: begin the upload of chunk `i`.
    Stage(usize),
    /// Source: the next blocks of chunk `i`, into the buffer.
    Read(usize),
    /// Dest: write the `n` blocks the buffer holds.
    Write(usize, usize),
    /// Dest: commit the batch, then drop the cache.
    Land,
    /// Dest: read batch entry `k` back from the medium, a step at a time.
    Verify(usize),
    /// Dest: out of space: reclaim, then begin chunk `i` again.
    Reclaim(usize),
    Done,
}

/// Which object list the copy is in: the current objects, or snapshot `n`'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum List {
    Current,
    Snap(u64),
}

/// The copy step of a pass, as bounded steps for the kernel's event loop (`docs/storage/kernel-interface-requirements.md`,
/// section 4): each step runs on one volume ([`Copier::side`]), inside that volume's [`Fs::run`], and touches at
/// most [`STAGE_STEP`] chunk blocks. Data moves between the volumes in the caller's buffer (whole blocks, up to
/// [`STAGE_STEP`] of them used): a source step reads into it, the next destination step writes from it.
///
/// A step changes the copier only when it completes, so a step that [`Fs::run`] undid is run again unchanged.
/// [`replicate`] and [`restore`] drive the same steps on volumes that answer at once.
///
/// What it does is the copy step described in the module documentation: every object version the destination
/// lacks has its chunks staged there under transfers numbered in a fixed order, committed every
/// [`COMMIT_EVERY`] chunks and then read back from the medium; a chunk an earlier pass staged with the right hash
/// is read back instead of copied, and copied again if that fails. The source's last commit at the first step is
/// pinned (a reclaim keeps it) until [`Copier::release`], so the source may take commits between steps.
#[derive(Clone)]
pub struct Copier {
    at: At,
    /// The state after the batch lands.
    after: At,
    /// The source's last commit as of [`Copier::new`]: its current objects.
    cur: Ptr,
    list: List,
    /// The tree whose objects are being copied, and (for a snapshot) the source's snapshot just below it.
    src: Ptr,
    prev: Ptr,
    from: u64,
    want: Option<Want>,
    snap: Option<Snap>,
    plan: Plan,
    t: u32,
    x: Extent,
    up: Option<Upload>,
    /// Blocks read or written of the chunk in hand, and its hash so far (a read-back).
    done: u32,
    h: Sha256,
    reclaimed: bool,
    batch: [(u32, u16); COMMIT_EVERY as usize],
    batched: usize,
    report: ReplicaReport,
}

impl Default for Copier {
    fn default() -> Self {
        Self::new()
    }
}

impl Copier {
    /// A copy of the source's last commit as its first step finds it ([`Fs::reclaim`] keeps that commit's tree from
    /// then until [`Copier::release`]).
    pub fn new() -> Self {
        Self {
            at: At::Start,
            after: At::Done,
            cur: Ptr::NONE,
            list: List::Current,
            src: Ptr::NONE,
            prev: Ptr::NONE,
            from: 0,
            want: None,
            snap: None,
            plan: Plan::default(),
            t: 0,
            x: Extent::default(),
            up: None,
            done: 0,
            h: Sha256::new(),
            reclaimed: false,
            batch: [(0, 0); COMMIT_EVERY as usize],
            batched: 0,
            report: ReplicaReport::default(),
        }
    }

    /// The volume the next step runs on; `None` when the copy is done.
    pub fn side(&self) -> Option<Side> {
        match self.at {
            At::Done => None,
            At::Start | At::PlanRead(_) | At::Next | At::Extent(_) | At::Read(_) => Some(Side::Source),
            _ => Some(Side::Dest),
        }
    }

    /// Chunks copied, and chunks found staged and read back, so far.
    pub fn progress(&self) -> (u64, u64) {
        (self.report.chunks, self.report.resumed)
    }

    /// Unpin the source (done, or given up): the plan and the counts.
    fn finish<A: BlockDev>(self, source: &mut Fs<'_, A>) -> (Plan, ReplicaReport) {
        source.pinned = Ptr::NONE;
        (self.plan, self.report)
    }

    /// Give the copy up (or end it): unpin the source. Chunks it committed stay staged on the destination, and the
    /// next pass finds them.
    pub fn release<A: BlockDev>(self, source: &mut Fs<'_, A>) {
        self.finish(source);
    }

    /// One step on the source.
    pub fn step_source<A: BlockDev>(&mut self, p: &mut Fs<'_, A>, buf: &mut [u8]) -> Result<(), FsError> {
        let mut c = self.clone();
        c.source(p, buf)?;
        *self = c;
        Ok(())
    }

    /// One step on the destination.
    pub fn step_dest<B: BlockDev>(&mut self, s: &mut Fs<'_, B>, buf: &mut [u8]) -> Result<(), FsError> {
        let mut c = self.clone();
        c.dest(s, buf)?;
        *self = c;
        Ok(())
    }

    fn want(&self) -> Result<&Want, FsError> {
        self.want.as_ref().ok_or(FsError::Corrupt)
    }

    /// The object in hand is to be copied, under the next transfer.
    fn start_object(&mut self) -> Result<(), FsError> {
        if self.t >> 24 != 0 {
            return Err(FsError::TooLarge);
        }
        self.at = if self.want()?.info.chunks == 0 { self.end_object() } else { At::Extent(0) };
        Ok(())
    }

    fn end_object(&mut self) -> At {
        self.t += 1;
        At::Next
    }

    /// Chunk `i` is on the destination: the next chunk, or the next object; landing the batch first if it is full.
    fn end_chunk(&mut self, i: usize) -> Result<(), FsError> {
        let next = if i + 1 < self.want()?.info.chunks { At::Extent(i + 1) } else { self.end_object() };
        if self.batched == self.batch.len() {
            self.after = next;
            self.at = At::Land;
        } else {
            self.at = next;
        }
        Ok(())
    }

    fn key(&self, i: usize) -> Result<(u32, u16), FsError> {
        Ok((self.t, u16::try_from(i).map_err(|_| FsError::TooLarge)?))
    }

    fn source<A: BlockDev>(&mut self, p: &mut Fs<'_, A>, buf: &mut [u8]) -> Result<(), FsError> {
        match self.at.clone() {
            At::Start => {
                (self.cur, self.src) = (p.committed.tree, p.committed.tree);
                p.pinned = self.cur;
                self.at = At::Begin;
            }
            At::PlanRead(n) if n >= MAX_SNAPSHOTS => self.at = At::Next,
            At::PlanRead(n) => match p.with_tree(self.cur, |f| Snap::read(f, n))? {
                Some(snap) => {
                    self.plan.have |= 1 << n;
                    self.snap = Some(snap);
                    self.at = At::PlanCmp(n);
                }
                None => self.at = At::PlanRead(n + 1),
            },
            At::Next => {
                let (src, from) = (self.src, self.from);
                match p.with_tree(src, |f| f.next_object(from))? {
                    Some(id) => {
                        self.from = id + 1;
                        let want = Want::read_in(p, src, id)?.ok_or(FsError::Corrupt)?;
                        match self.list {
                            List::Current => {
                                self.want = Some(want);
                                self.at = At::Held;
                            }
                            // A version the current objects or the snapshot below have is taken from there.
                            List::Snap(_) => {
                                let shared = want.same(&Want::read_in(p, self.cur, id)?) || (!self.prev.is_none() && want.same(&Want::read_in(p, self.prev, id)?));
                                if !shared {
                                    self.want = Some(want);
                                    self.start_object()?;
                                }
                            }
                        }
                    }
                    // This list is done: the next snapshot to build, or the end.
                    None => {
                        let after = match self.list {
                            List::Current => 0,
                            List::Snap(n) => n + 1,
                        };
                        match self.plan.builds().find(|n| *n >= after) {
                            Some(n) => {
                                let cur = self.cur;
                                self.src = p.with_tree(cur, |f| f.snapshot_top(n))?.ok_or(FsError::Corrupt)?;
                                self.prev = match self.plan.prev(n) {
                                    Some(m) => p.with_tree(cur, |f| f.snapshot_top(m))?.ok_or(FsError::Corrupt)?,
                                    None => Ptr::NONE,
                                };
                                (self.list, self.from) = (List::Snap(n), 0);
                            }
                            None => {
                                self.after = At::Done;
                                self.at = At::Land;
                            }
                        }
                    }
                }
            }
            At::Extent(i) => {
                let id = self.want()?.info.id;
                self.x = p.with_tree(self.src, |f| f.extent_of(id, i))?;
                self.at = At::Check(i);
            }
            At::Read(i) => {
                let id = self.want()?.info.id;
                let (src, done) = (self.src, self.done);
                let out = step_buf(buf)?;
                let (n, _) = p.with_tree(src, |f| f.chunk_part(id, i, done, out))?;
                self.at = At::Write(i, n);
            }
            _ => return Err(FsError::Busy),
        }
        Ok(())
    }

    fn dest<B: BlockDev>(&mut self, s: &mut Fs<'_, B>, buf: &mut [u8]) -> Result<(), FsError> {
        let buf = step_buf(buf)?;
        match self.at.clone() {
            At::Begin => {
                s.commit()?;
                s.dev.forget();
                self.at = At::PlanRead(0);
            }
            At::PlanCmp(n) => {
                let theirs = Snap::read(s, n)?;
                if !self.snap.take().is_some_and(|x| x.same(&theirs)) {
                    self.plan.build |= 1 << n;
                }
                self.at = At::PlanRead(n + 1);
            }
            At::Held => {
                if self.want()?.held_by(s)? {
                    self.at = At::Next;
                } else {
                    self.start_object()?;
                }
            }
            At::Check(i) => {
                let (t, k) = self.key(i)?;
                (self.done, self.h) = (0, Sha256::new());
                self.at = if s.staged(t, k)? == Some(self.x.hash) { At::Resume(i) } else { At::Stage(i) };
            }
            At::Resume(i) => {
                let (t, k) = self.key(i)?;
                let (n, x) = s.staged_part(t, k, self.done, buf)?;
                self.h.update(buf.get(..n * BLOCK).ok_or(FsError::Size)?);
                self.done += n as u32;
                if self.done >= x.blocks || n == 0 {
                    if <[u8; 32]>::from(core::mem::take(&mut self.h).finalize()) == self.x.hash {
                        self.report.resumed += 1;
                        self.end_chunk(i)?;
                    } else {
                        // The drive lost what an earlier pass wrote: copy it again, or it could never catch up.
                        self.at = At::Stage(i);
                    }
                }
            }
            At::Stage(i) => {
                let (t, k) = self.key(i)?;
                match s.stage_begin(t, k, self.x.blocks) {
                    Ok(up) => {
                        (self.up, self.done, self.reclaimed) = (Some(up), 0, false);
                        self.at = At::Read(i);
                    }
                    // Out of space: land the batch, free what older roots held, and try once more.
                    Err(FsError::Full) if !self.reclaimed => {
                        self.after = At::Reclaim(i);
                        self.at = At::Land;
                    }
                    Err(e) => return Err(e),
                }
            }
            At::Write(i, n) => {
                let up = self.up.as_mut().ok_or(FsError::Corrupt)?;
                match s.stage_part(up, buf.get(..n * BLOCK).ok_or(FsError::Size)?)? {
                    None => {
                        self.done += n as u32;
                        self.at = At::Read(i);
                    }
                    Some(h) => {
                        if h != self.x.hash {
                            return Err(FsError::Corrupt);
                        }
                        self.up = None;
                        self.report.chunks += 1;
                        let key = self.key(i)?;
                        if let Some(b) = self.batch.get_mut(self.batched) {
                            *b = key;
                            self.batched += 1;
                        }
                        self.end_chunk(i)?;
                    }
                }
            }
            At::Land => {
                s.commit()?;
                s.dev.forget();
                (self.done, self.h) = (0, Sha256::new());
                self.at = At::Verify(0);
            }
            At::Verify(k) if k >= self.batched => {
                self.batched = 0;
                self.at = core::mem::replace(&mut self.after, At::Done);
            }
            At::Verify(k) => {
                let (t, i) = self.batch.get(k).copied().ok_or(FsError::Corrupt)?;
                let (n, x) = s.staged_part(t, i, self.done, buf)?;
                self.h.update(buf.get(..n * BLOCK).ok_or(FsError::Size)?);
                self.done += n as u32;
                if self.done >= x.blocks || n == 0 {
                    if <[u8; 32]>::from(core::mem::take(&mut self.h).finalize()) != x.hash {
                        return Err(FsError::Corrupt);
                    }
                    self.done = 0;
                    self.at = At::Verify(k + 1);
                }
            }
            At::Reclaim(i) => {
                s.reclaim()?;
                self.reclaimed = true;
                self.at = At::Stage(i);
            }
            _ => return Err(FsError::Busy),
        }
        Ok(())
    }
}
