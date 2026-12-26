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
//! **Under the event loop**, a whole pass (copy, publish, read-back) runs as a [`Pass`]: bounded steps, each on one
//! volume, the source's commit pinned while it runs. [`replicate`] and [`restore`] drive the same steps.
//!
//! **Repair** ([`repair`]): a pass that also reads back what the secondary holds, and copies again an object whose
//! chunk it lost. Not in this slice: repairing an older version that only a snapshot holds on the secondary; chunks
//! shared between versions of an object are copied once per version.
use crate::object::{Extent, ObjectInfo, SnapshotInfo, Upload, COMMIT_STEP, LABEL_MAX, MANIFEST_MAX, MAX_SNAPSHOTS, STAGE_STEP};
use crate::root::Identity;
use crate::{BlockDev, Fs, FsError, IoError, Ptr, BLOCK};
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
    /// [`repair`]: objects the secondary held with a chunk that failed its hash or could not be read, copied again
    /// from the primary (counted in `copied` too).
    pub repaired: u64,
    /// [`repair`]: damaged objects found beyond the [`REPAIR_MAX`] one pass repairs; the next repair takes them.
    pub unrepaired: u64,
}

/// Damaged objects one [`repair`] pass copies again (the publish must know them, so the pass keeps their ids).
pub const REPAIR_MAX: usize = 16;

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
    replicate_with(primary, secondary, buf, false)
}

fn replicate_with<A: BlockDev, B: BlockDev>(primary: &mut Fs<'_, A>, secondary: &mut Fs<'_, B>, buf: &mut [u8], verify: bool) -> Result<ReplicaReport, FsError> {
    let (p, s) = (primary.identity(), secondary.identity());
    if p.volume == [0; 16] || p.is_secondary() || s.primary != p.volume || s.volume == p.volume {
        return Err(FsError::Foreign);
    }
    if s.mirrors > primary.generation() {
        return Err(FsError::Stale);
    }
    // The primary's last commit, not the changes since: put its working tree aside for the pass (reads only).
    let (tree, dirty) = (primary.tree()?, primary.dirty);
    primary.set_tree(primary.committed.tree);
    let r = pass(primary, secondary, buf, Dir::Out, verify);
    primary.set_tree(tree);
    primary.dirty = dirty;
    if r.is_err() {
        secondary.discard();
    }
    r
}

/// [`replicate`], and also read back, on the secondary, every chunk of the objects it holds already: an object
/// with a chunk that fails its hash or that the drive cannot read is copied again from the primary and published
/// like a changed one, on fresh blocks (a reclaim frees the damaged ones once no root names them). Run it when a
/// scrub of the secondary reports a loss (section 6): a plain pass trusts what the secondary holds and would
/// never repair it. At most [`REPAIR_MAX`] objects per pass; `unrepaired` counts the rest. Damage to an older
/// version that only a snapshot holds on the secondary is not repaired.
pub fn repair<A: BlockDev, B: BlockDev>(primary: &mut Fs<'_, A>, secondary: &mut Fs<'_, B>, buf: &mut [u8]) -> Result<ReplicaReport, FsError> {
    replicate_with(primary, secondary, buf, true)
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
    let (tree, dirty) = (secondary.tree()?, secondary.dirty);
    secondary.set_tree(secondary.committed.tree);
    let r = pass(secondary, primary, buf, Dir::Back { floor: s.mirrors }, false);
    secondary.set_tree(tree);
    secondary.dirty = dirty;
    if r.is_err() {
        primary.discard();
    }
    r
}

fn pass<A: BlockDev, B: BlockDev>(p: &mut Fs<'_, A>, s: &mut Fs<'_, B>, buf: &mut [u8], dir: Dir, verify: bool) -> Result<ReplicaReport, FsError> {
    // Copy, publish and read back, in steps (the same steps the event loop runs, [`Pass`]).
    let mut c = Pass::new(dir);
    c.verify = verify;
    let r: Result<(), FsError> = (|| {
        while let Some(side) = c.side() {
            match side {
                Side::Source => c.step_source(p, buf)?,
                Side::Dest => c.step_dest(s, buf)?,
            }
        }
        Ok(())
    })();
    let (_, report) = c.finish(p);
    r?;
    Ok(report)
}

impl<'m, D: BlockDev> Fs<'m, D> {
    /// Drop every change since the last commit.
    pub(crate) fn discard(&mut self) {
        self.set_tree(self.committed.tree);
        (self.dirty, self.id, self.floor) = (false, self.committed.id, 0);
        if let Some(l) = self.space.ledger.as_mut() {
            l.drop_transaction();
        }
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

/// Which volume the next step of a [`Pass`] runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The volume copied from: the primary for [`replicate`], the secondary for [`restore`]. Its steps only read.
    Source,
    /// The volume copied to.
    Dest,
}

/// Where a [`Pass`] stands: what its next step does.
#[derive(Clone, Debug, PartialEq, Eq)]
enum At {
    // The copy step.
    /// Source: take its last commit as the pass's source, and pin it.
    Start,
    /// Dest: check the pair, commit, and drop the cache, so what is read back comes from the medium.
    Begin,
    /// Source: snapshot `n`'s record (`n` = [`MAX_SNAPSHOTS`]: planning is done).
    PlanRead(u64),
    /// Dest: whether its snapshot `n` is the same; if not, it is to be built.
    PlanCmp(u64),
    /// Source: the next object of the list being copied, and whether it must be copied.
    Next,
    /// Dest: whether it holds the current object already.
    Held,
    /// Dest (a repair): its own chunk `i` of the object it holds, read back and hashed, up to 16 blocks a step.
    Own(usize),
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
    // The publish step: one transaction on the destination, committed by its last step.
    /// Source: the next current object, and its record.
    PubNext,
    /// Dest: whether it holds that record already; if not, build it.
    PubHeld,
    /// Source: the declared hashes of the next chunks the record build takes.
    Hashes,
    /// Dest: one step of the record build; the record goes into the current objects or the snapshot being built.
    Build,
    /// Dest: the next object the destination holds, to remove it if the source has none.
    RmNext,
    /// Source: whether it has that object.
    RmCheck,
    /// Dest: remove it.
    Rm,
    /// Dest: remove snapshot `n` if the source has none (`n` = [`MAX_SNAPSHOTS`]: on to the builds).
    DropSnap(u64),
    /// Source: the record of the next snapshot to build, after snapshot `n - 1` (or the first, for 0).
    SnSrc(u64),
    /// Dest: the base of snapshot `n`'s tree: its copy of the snapshot below, or the current objects.
    SnBase(u64),
    /// Dest: the next object of the tree being built, to remove it if the source's snapshot has none.
    SnRmNext,
    /// Source: whether the source's snapshot has that object.
    SnRmCheck,
    /// Dest: remove it from the tree being built.
    SnRm,
    /// Source: the next object of the source's snapshot.
    SnAddNext,
    /// Dest: put it into the tree being built: held already, the current record, or a record built now.
    SnAdd,
    /// Dest: record snapshot `n` with the tree built.
    SnPut(u64),
    /// Dest: empty the staging table, record what the replica mirrors, and commit.
    Publish,
    /// Dest: out of space while publishing: reclaim, then publish again from the start.
    PubReclaim,
    // The read-back of the records, after the publishing commit (their chunks were read back by the copy).
    /// Source: the next current object, and its record.
    RbNext,
    /// Dest: it must hold that record.
    RbHeld,
    /// Dest: the next object it holds, and its record.
    RbDestNext,
    /// Source: it must hold that record.
    RbDestCheck,
    /// Source: snapshot `n`'s record (`n` = [`MAX_SNAPSHOTS`]: the read-back is done).
    RbSnap(u64),
    /// Dest: its snapshot `n` must be the same, or both absent.
    RbSnapCmp(u64),
    /// Source: the next object of its snapshot `n` (built this pass), and its record.
    RbSrcObj(u64),
    /// Dest: its copy of snapshot `n` must hold that record.
    RbSrcHeld(u64),
    /// Dest: the next object of its copy of snapshot `n`, and its record.
    RbDstObj(u64),
    /// Source: its snapshot `n` must hold that record.
    RbDstHeld(u64),
    Done,
}

/// Which object list the copy is in: the current objects, or snapshot `n`'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum List {
    Current,
    Snap(u64),
}

/// A replication pass ([`replicate`]) or a recovery ([`restore`]) as bounded steps for the kernel's event loop
/// (`docs/storage/kernel-interface-requirements.md`, section 4): each step runs on one volume ([`Pass::side`]),
/// inside that volume's [`Fs::run`], and touches at most [`STAGE_STEP`] chunk blocks or [`COMMIT_STEP`] chunk
/// hashes. Data moves between the volumes in the caller's buffer (whole blocks, up to [`STAGE_STEP`] of them used)
/// and in the pass itself (a record, a snapshot record, up to [`COMMIT_STEP`] hashes: about 3 KiB in all).
///
/// A step changes the pass only when it completes, so a step that [`Fs::run`] undid is run again unchanged.
/// [`replicate`] and [`restore`] drive the same steps on volumes that answer at once.
///
/// - **Copy** (the module documentation's step 1): every object version the destination lacks has its chunks
///   staged there under transfers numbered in a fixed order, committed every [`COMMIT_EVERY`] chunks and then read
///   back from the medium; a chunk an earlier pass staged with the right hash is read back instead of copied, and
///   copied again if that fails.
/// - **Publish** (step 2): records are built from the staged chunks a few at a time ([`COMMIT_STEP`] hashes from
///   the source per step), objects the source lacks are removed, snapshot trees are built object by object, and
///   nothing is committed until the last step: the destination shows the previous replica or this one, whole.
///   Out of space, the destination drops the transaction, reclaims, and publishes again once.
/// - **Read-back** (step 3): after the publishing commit, from the medium, one object per pair of steps: every
///   source record must be on the destination and every destination record on the source; then the snapshot
///   records, and each snapshot built this pass object by object, both ways.
///
/// The source's last commit at the first step is pinned (a reclaim keeps it) until [`Pass::release`], so the source
/// may take commits between steps.
#[derive(Clone)]
pub struct Pass {
    dir: Dir,
    at: At,
    /// The state after the batch lands.
    after: At,
    /// The source's last commit as of the first step: its current objects, and its generation.
    cur: Ptr,
    generation: u64,
    list: List,
    /// The tree whose objects are being copied or published, and (for a snapshot) the source's snapshot just below.
    src: Ptr,
    prev: Ptr,
    from: u64,
    want: Option<Want>,
    snap: Option<Snap>,
    plan: Plan,
    t: u32,
    x: Extent,
    up: Option<Upload>,
    /// Blocks read or written of the chunk in hand, and its hash so far (a read-back); or chunks a record build took.
    done: u32,
    h: Sha256,
    reclaimed: bool,
    batch: [(u32, u16); COMMIT_EVERY as usize],
    batched: usize,
    /// Publish: the hashes the next build step takes, the object a removal is about, the tree being built.
    window: [[u8; 32]; COMMIT_STEP],
    windowed: usize,
    id: u64,
    flag: bool,
    tree: Ptr,
    report: ReplicaReport,
    /// A repair: the objects held are read back too, and the damaged ones (`fix`) are copied again.
    verify: bool,
    fix: [u64; REPAIR_MAX],
    nfix: usize,
}

impl Pass {
    /// A replication pass, from a primary (the source) to its secondary.
    pub fn replicate() -> Self {
        Self::new(Dir::Out)
    }

    /// A [`repair`]: a replication pass that also reads back what the secondary holds and copies again what is damaged.
    pub fn repair() -> Self {
        Self { verify: true, ..Self::new(Dir::Out) }
    }

    /// A recovery, from a secondary (the source) to a replacement primary that holds nothing yet.
    pub fn restore() -> Self {
        Self::new(Dir::Back { floor: 0 })
    }

    fn new(dir: Dir) -> Self {
        Self {
            dir,
            at: At::Start,
            after: At::Done,
            cur: Ptr::NONE,
            generation: 0,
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
            window: [[0; 32]; COMMIT_STEP],
            windowed: 0,
            id: 0,
            flag: false,
            tree: Ptr::NONE,
            report: ReplicaReport::default(),
            verify: false,
            fix: [0; REPAIR_MAX],
            nfix: 0,
        }
    }

    /// The volume the next step runs on; `None` when the pass is done.
    pub fn side(&self) -> Option<Side> {
        match self.at {
            At::Done => None,
            At::Start | At::PlanRead(_) | At::Next | At::Extent(_) | At::Read(_) | At::PubNext | At::Hashes | At::RmCheck | At::SnSrc(_) | At::SnRmCheck | At::SnAddNext | At::RbNext | At::RbDestCheck | At::RbSnap(_) | At::RbSrcObj(_) | At::RbDstHeld(_) => Some(Side::Source),
            _ => Some(Side::Dest),
        }
    }

    /// What the pass has done so far (complete once [`Pass::side`] is `None`, except the counts the read-back adds).
    pub fn report(&self) -> ReplicaReport {
        self.report
    }

    /// Unpin the source (done, or given up): the plan and the counts.
    fn finish<A: BlockDev>(self, source: &mut Fs<'_, A>) -> (Plan, ReplicaReport) {
        source.pinned = Ptr::NONE;
        (self.plan, self.report)
    }

    /// End the pass, or give it up: unpin the source. A pass given up before its last step leaves the destination at
    /// its last commit: the previous replica, with the chunks the copy committed staged for the next pass.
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

    /// One step on the destination. On an error the destination should drop its uncommitted changes (a publish under
    /// way): [`replicate`] and [`restore`] do.
    pub fn step_dest<B: BlockDev>(&mut self, s: &mut Fs<'_, B>, buf: &mut [u8]) -> Result<(), FsError> {
        // What replication writes is not counted by namespace ([`crate::quota`]): the destination is not counted
        // from its next commit, and a walk counts a restored primary anew.
        s.count.c = crate::root::Counts::default();
        let mut c = self.clone();
        match c.dest(s, buf) {
            // Out of space while publishing: drop the transaction, reclaim, and publish again, once.
            Err(FsError::Full) if c.publishing() && !self.reclaimed => {
                s.discard();
                let mut c = self.clone();
                c.at = At::PubReclaim;
                *self = c;
                Ok(())
            }
            Err(e) => Err(e),
            Ok(()) => {
                *self = c;
                Ok(())
            }
        }
    }

    fn publishing(&self) -> bool {
        !matches!(
            self.at,
            At::Start | At::Begin | At::PlanRead(_) | At::PlanCmp(_) | At::Next | At::Held | At::Own(_) | At::Extent(_) | At::Check(_) | At::Resume(_) | At::Stage(_) | At::Read(_) | At::Write(..) | At::Land | At::Verify(_) | At::Reclaim(_) | At::Done
                | At::RbNext | At::RbHeld | At::RbDestNext | At::RbDestCheck | At::RbSnap(_) | At::RbSnapCmp(_) | At::RbSrcObj(_) | At::RbSrcHeld(_) | At::RbDstObj(_) | At::RbDstHeld(_)
        )
    }

    /// Whether the publish must build object `id` although the destination holds its record: a repair copied it.
    fn fixing(&self, id: u64) -> bool {
        self.fix.iter().take(self.nfix).any(|f| *f == id)
    }

    /// The destination's copy of the object in hand is damaged: copy it again, or count it for the next repair.
    fn damaged(&mut self) -> Result<(), FsError> {
        let id = self.want()?.info.id;
        match self.fix.get_mut(self.nfix) {
            Some(f) => {
                *f = id;
                self.nfix += 1;
                self.report.repaired += 1;
                self.start_object()
            }
            None => {
                self.report.unrepaired += 1;
                self.at = At::Next;
                Ok(())
            }
        }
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

    /// The object in hand needs its record built on the destination, under the next transfer.
    fn start_build(&mut self) {
        (self.done, self.windowed) = (0, 0);
        self.at = At::Hashes;
    }

    /// Publish from the start: the current objects first.
    fn start_publish(&mut self) {
        (self.list, self.src, self.prev, self.from, self.t) = (List::Current, self.cur, Ptr::NONE, 0, 0);
        let r = &mut self.report;
        (r.copied, r.removed, r.snapshots, r.snapshots_removed) = (0, 0, 0, 0);
        self.at = At::PubNext;
    }

    fn source<A: BlockDev>(&mut self, p: &mut Fs<'_, A>, buf: &mut [u8]) -> Result<(), FsError> {
        match self.at.clone() {
            At::Start => {
                (self.cur, self.src, self.generation) = (p.committed.tree, p.committed.tree, p.committed.generation);
                if let Dir::Back { .. } = self.dir {
                    self.dir = Dir::Back { floor: p.committed.id.mirrors };
                }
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
                                self.after = At::PubNext;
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
            At::PubNext => {
                let (cur, from) = (self.cur, self.from);
                match p.with_tree(cur, |f| f.next_object(from))? {
                    Some(id) => {
                        self.from = id + 1;
                        self.want = Some(Want::read_in(p, cur, id)?.ok_or(FsError::Corrupt)?);
                        self.at = At::PubHeld;
                    }
                    None => {
                        self.from = 0;
                        self.at = At::RmNext;
                    }
                }
            }
            At::Hashes => {
                let (id, n) = (self.want()?.info.id, self.want()?.info.chunks);
                let (src, first) = (self.src, self.done as usize);
                let k = COMMIT_STEP.min(n - first.min(n));
                let mut window = self.window;
                p.with_tree(src, |f| {
                    for (j, w) in window.iter_mut().enumerate().take(k) {
                        *w = f.chunk_hash(id, first + j)?;
                    }
                    Ok(())
                })?;
                (self.window, self.windowed) = (window, k);
                self.at = At::Build;
            }
            At::RmCheck => {
                let (cur, id) = (self.cur, self.id);
                self.flag = p.with_tree(cur, |f| f.object(id))?.is_none();
                self.at = if self.flag { At::Rm } else { At::RmNext };
            }
            At::SnSrc(after) => match self.plan.builds().find(|n| *n >= after) {
                Some(n) => {
                    let cur = self.cur;
                    let snap = p.with_tree(cur, |f| Snap::read(f, n))?.ok_or(FsError::Corrupt)?;
                    (self.src, self.list) = (snap.top, List::Snap(n));
                    self.snap = Some(snap);
                    self.at = At::SnBase(n);
                }
                None => self.at = At::Publish,
            },
            At::SnRmCheck => {
                let (src, id) = (self.src, self.id);
                self.flag = Want::read_in(p, src, id)?.is_none();
                self.at = if self.flag { At::SnRm } else { At::SnRmNext };
            }
            At::SnAddNext => {
                let (src, from) = (self.src, self.from);
                match p.with_tree(src, |f| f.next_object(from))? {
                    Some(id) => {
                        self.from = id + 1;
                        let want = Want::read_in(p, src, id)?.ok_or(FsError::Corrupt)?;
                        // The current record serves if it is the same version.
                        self.flag = want.same(&Want::read_in(p, self.cur, id)?);
                        self.want = Some(want);
                        self.at = At::SnAdd;
                    }
                    None => match self.list {
                        List::Snap(n) => self.at = At::SnPut(n),
                        List::Current => return Err(FsError::Corrupt),
                    },
                }
            }
            At::RbNext => {
                let (cur, from) = (self.cur, self.from);
                match p.with_tree(cur, |f| f.next_object(from))? {
                    Some(id) => {
                        self.from = id + 1;
                        self.want = Some(Want::read_in(p, cur, id)?.ok_or(FsError::Corrupt)?);
                        self.report.objects += 1;
                        self.at = At::RbHeld;
                    }
                    None => {
                        self.from = 0;
                        self.at = At::RbDestNext;
                    }
                }
            }
            At::RbDestCheck => {
                let (cur, w) = (self.cur, self.want.clone().ok_or(FsError::Corrupt)?);
                if !w.same(&Want::read_in(p, cur, w.info.id)?) {
                    return Err(FsError::Corrupt);
                }
                self.at = At::RbDestNext;
            }
            At::RbSnap(n) if n >= MAX_SNAPSHOTS => return Err(FsError::Busy),
            At::RbSnap(n) => {
                let cur = self.cur;
                self.snap = p.with_tree(cur, |f| Snap::read(f, n))?;
                self.at = At::RbSnapCmp(n);
            }
            At::RbSrcObj(n) => {
                let (src, from) = (self.src, self.from);
                match p.with_tree(src, |f| f.next_object(from))? {
                    Some(id) => {
                        self.from = id + 1;
                        self.want = Some(Want::read_in(p, src, id)?.ok_or(FsError::Corrupt)?);
                        self.at = At::RbSrcHeld(n);
                    }
                    None => {
                        self.from = 0;
                        self.at = At::RbDstObj(n);
                    }
                }
            }
            At::RbDstHeld(n) => {
                let (src, w) = (self.src, self.want.clone().ok_or(FsError::Corrupt)?);
                if !w.same(&Want::read_in(p, src, w.info.id)?) {
                    return Err(FsError::Corrupt);
                }
                self.at = At::RbDstObj(n);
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
                if !self.want()?.held_by(s)? {
                    self.start_object()?;
                } else if self.verify && self.want()?.info.chunks > 0 {
                    (self.done, self.h) = (0, Sha256::new());
                    self.at = At::Own(0);
                } else {
                    self.at = At::Next;
                }
            }
            At::Own(i) => {
                let id = self.want()?.info.id;
                let x = s.extent_of(id, i)?;
                let out = step_buf(buf)?;
                let n = (out.len() / BLOCK).min(x.blocks.saturating_sub(self.done) as usize);
                // As in a scrub, a block the drive cannot read is damage, not an error.
                let mut readable = true;
                for k in 0..n.min(crate::sansio::READ_AHEAD) as u64 {
                    s.dev.want(x.start + u64::from(self.done) + k);
                }
                for (k, b) in out.as_chunks_mut::<BLOCK>().0.iter_mut().take(n).enumerate() {
                    match s.dev.read(x.start + u64::from(self.done) + k as u64, b) {
                        Ok(()) => {}
                        Err(e @ (IoError::Pending | IoError::Unavailable)) => return Err(FsError::Io(e)),
                        Err(_) => {
                            readable = false;
                            break;
                        }
                    }
                }
                if readable {
                    self.h.update(out.get(..n * BLOCK).ok_or(FsError::Size)?);
                    self.done += n as u32;
                }
                if !readable || self.done >= x.blocks || n == 0 {
                    let good = readable && <[u8; 32]>::from(core::mem::take(&mut self.h).finalize()) == x.hash;
                    self.done = 0;
                    if !good {
                        self.damaged()?;
                    } else if i + 1 < self.want()?.info.chunks {
                        self.at = At::Own(i + 1);
                    } else {
                        self.at = At::Next;
                    }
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
                if self.at == At::PubNext {
                    self.reclaimed = false;
                    self.start_publish();
                }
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
            At::PubHeld => {
                if self.want()?.held_by(s)? && !self.fixing(self.want()?.info.id) {
                    self.at = At::PubNext;
                } else {
                    self.start_build();
                }
            }
            At::Build => {
                let w = self.want.clone().ok_or(FsError::Corrupt)?;
                let (first, n) = (self.done as usize, w.info.chunks);
                let window = self.window.get(..self.windowed).ok_or(FsError::Corrupt)?;
                match s.build_step(w.info.id, self.t, n, first, window, w.manifest(), Some(w.info.generation))? {
                    None => {
                        self.done = (first + COMMIT_STEP).min(n) as u32;
                        self.at = At::Hashes;
                    }
                    Some((r, _)) => {
                        self.t += 1;
                        match self.list {
                            List::Current => {
                                s.set_object_ptr(w.info.id, r)?;
                                self.report.copied += 1;
                                self.at = At::PubNext;
                            }
                            List::Snap(_) => {
                                self.tree = s.with_tree(self.tree, |f| f.set_object_ptr(w.info.id, r).and_then(|_| f.tree()))?;
                                self.at = At::SnAddNext;
                            }
                        }
                    }
                }
            }
            At::RmNext => match s.next_object(self.from)? {
                Some(id) => {
                    (self.id, self.from) = (id, id + 1);
                    self.at = At::RmCheck;
                }
                None => self.at = At::DropSnap(0),
            },
            At::Rm => {
                s.set_object_ptr(self.id, Ptr::NONE)?;
                self.report.removed += 1;
                self.at = At::RmNext;
            }
            At::DropSnap(n) if n >= MAX_SNAPSHOTS => self.at = At::SnSrc(0),
            At::DropSnap(n) => {
                if self.plan.have & (1 << n) == 0 && s.snapshot(n)?.is_some() {
                    s.drop_snapshot(n)?;
                    self.report.snapshots_removed += 1;
                }
                self.at = At::DropSnap(n + 1);
            }
            At::SnBase(n) => {
                // The copy of the snapshot just below, or the current objects without the snapshots and the staging
                // table (which the published tree does not have).
                self.tree = match self.plan.prev(n) {
                    Some(m) => s.snapshot_top(m)?.ok_or(FsError::Corrupt)?,
                    None => {
                        let w = s.tree()?;
                        s.with_tree(w, |f| {
                            f.clear_table(crate::object::SNAPSHOTS)?;
                            f.clear_table(crate::object::STAGED)?;
                            f.tree()
                        })?
                    }
                };
                self.from = 0;
                self.at = At::SnRmNext;
            }
            At::SnRmNext => {
                let (tree, from) = (self.tree, self.from);
                match s.with_tree(tree, |f| f.next_object(from))? {
                    Some(id) => {
                        (self.id, self.from) = (id, id + 1);
                        self.at = At::SnRmCheck;
                    }
                    None => {
                        self.from = 0;
                        self.at = At::SnAddNext;
                    }
                }
            }
            At::SnRm => {
                let id = self.id;
                self.tree = s.with_tree(self.tree, |f| f.set_object_ptr(id, Ptr::NONE).and_then(|_| f.tree()))?;
                self.at = At::SnRmNext;
            }
            At::SnAdd => {
                let w = self.want.clone().ok_or(FsError::Corrupt)?;
                let id = w.info.id;
                if s.with_tree(self.tree, |f| w.held_by(f))? {
                    self.at = At::SnAddNext;
                } else if self.flag {
                    let r = s.object_ptr(id)?;
                    self.tree = s.with_tree(self.tree, |f| f.set_object_ptr(id, r).and_then(|_| f.tree()))?;
                    self.at = At::SnAddNext;
                } else {
                    self.start_build();
                }
            }
            At::SnPut(n) => {
                let snap = self.snap.clone().ok_or(FsError::Corrupt)?;
                s.put_snapshot(n, snap.info.generation, snap.info.lock_until, snap.label(), self.tree)?;
                self.report.snapshots += 1;
                self.at = At::SnSrc(n + 1);
            }
            At::Publish => {
                s.clear_staged()?;
                match self.dir {
                    Dir::Out => s.id = Identity { mirrors: self.generation, ..s.committed.id },
                    Dir::Back { floor } => s.floor = floor,
                }
                s.dirty = true;
                s.commit()?;
                // What is read back next comes from the medium.
                s.dev.forget();
                self.report.generation = match self.dir {
                    Dir::Out => self.generation,
                    Dir::Back { .. } => s.committed.generation,
                };
                (self.from, self.report.objects) = (0, 0);
                self.at = At::RbNext;
            }
            At::PubReclaim => {
                s.reclaim()?;
                self.reclaimed = true;
                self.start_publish();
            }
            At::RbHeld => {
                if !self.want()?.held_by(s)? {
                    return Err(FsError::Corrupt);
                }
                self.at = At::RbNext;
            }
            At::RbDestNext => match s.next_object(self.from)? {
                Some(id) => {
                    self.from = id + 1;
                    let t = s.tree()?;
                    self.want = Some(Want::read_in(s, t, id)?.ok_or(FsError::Corrupt)?);
                    self.at = At::RbDestCheck;
                }
                None => self.at = At::RbSnap(0),
            },
            At::RbSnapCmp(n) => {
                let theirs = Snap::read(s, n)?;
                let ours = self.snap.take();
                match (&ours, &theirs) {
                    (None, None) => {}
                    (Some(x), _) if x.same(&theirs) => {}
                    _ => return Err(FsError::Corrupt),
                }
                // A snapshot built this pass is compared object by object, both ways.
                self.at = match (ours, theirs) {
                    (Some(x), Some(y)) if self.plan.build & (1 << n) != 0 => {
                        (self.src, self.tree, self.from) = (x.top, y.top, 0);
                        At::RbSrcObj(n)
                    }
                    _ if n + 1 >= MAX_SNAPSHOTS => At::Done,
                    _ => At::RbSnap(n + 1),
                };
            }
            At::RbSrcHeld(n) => {
                let w = self.want.clone().ok_or(FsError::Corrupt)?;
                if !s.with_tree(self.tree, |f| w.held_by(f))? {
                    return Err(FsError::Corrupt);
                }
                self.at = At::RbSrcObj(n);
            }
            At::RbDstObj(n) => {
                let (tree, from) = (self.tree, self.from);
                match s.with_tree(tree, |f| f.next_object(from))? {
                    Some(id) => {
                        self.from = id + 1;
                        self.want = Some(Want::read_in(s, tree, id)?.ok_or(FsError::Corrupt)?);
                        self.at = At::RbDstHeld(n);
                    }
                    None => self.at = if n + 1 >= MAX_SNAPSHOTS { At::Done } else { At::RbSnap(n + 1) },
                }
            }
            _ => return Err(FsError::Busy),
        }
        Ok(())
    }
}
