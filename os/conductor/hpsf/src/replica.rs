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
//! Not in this slice: snapshots (the secondary holds the primary's current objects, not its history); re-copying a chunk a scrub of the secondary reports lost; the sans-IO form
//! (this runs against two devices that answer at once).
use crate::object::{ObjectInfo, MANIFEST_MAX, MAX_CHUNKS};
use crate::root::Identity;
use crate::{BlockDev, Fs, FsError};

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
}

/// One object as the primary's record has it: what the secondary must hold.
struct Want {
    info: ObjectInfo,
    hashes: [[u8; 32]; MAX_CHUNKS],
    manifest: [u8; MANIFEST_MAX],
}

impl Want {
    fn read<D: BlockDev>(fs: &mut Fs<'_, D>, id: u64) -> Result<Option<Self>, FsError> {
        let Some(info) = fs.object(id)? else {
            return Ok(None);
        };
        let mut w = Want { info, hashes: [[0; 32]; MAX_CHUNKS], manifest: [0; MANIFEST_MAX] };
        fs.object_hashes(id, &mut w.hashes)?;
        fs.read_manifest(id, &mut w.manifest)?;
        Ok(Some(w))
    }

    fn hashes(&self) -> &[[u8; 32]] {
        self.hashes.get(..self.info.chunks).unwrap_or(&[])
    }

    fn manifest(&self) -> &[u8] {
        self.manifest.get(..self.info.manifest_len).unwrap_or(&[])
    }

    /// Whether the store holds exactly this record under the object's id.
    fn held_by<D: BlockDev>(&self, fs: &mut Fs<'_, D>) -> Result<bool, FsError> {
        let Some(have) = Want::read(fs, self.info.id)? else {
            return Ok(false);
        };
        Ok(have.info == self.info && have.hashes() == self.hashes() && have.manifest() == self.manifest())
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

/// Rebuild a primary from its secondary (ADR 0077: the recovery source is the last verified replica). `primary`
/// is a replacement drive, formatted with the lost primary's identity (`Fs::format_volume(dev, old_id, None)`)
/// and holding nothing yet: no objects, no snapshots ([`FsError::Exists`] otherwise). The pass is the same as
/// [`replicate`]'s, the other way round: copy with read-back, publish in one commit, read back. Cut short, it
/// resumes; the primary shows no object until the publishing commit, and then all of them.
///
/// The replica holds the primary's objects as of [`Identity::mirrors`], not its snapshots (they are not
/// replicated yet), so a restored primary has no history. Its generation becomes at least `mirrors`. Clients
/// must not use the primary until this returns `Ok`: the publishing commit empties the staging table.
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
    for n in 0..crate::object::MAX_SNAPSHOTS {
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
    let mut report = ReplicaReport::default();
    s.commit()?;

    // 1. Copy. Transfer `t` is the t-th object of this pass that differs, in id order: the same in every step.
    // Each chunk is read back from the secondary after the commit that made it durable.
    let mut batch = Batch { at: [(0, 0); COMMIT_EVERY as usize], n: 0 };
    let (mut t, mut from) = (0u32, 0u64);
    while let Some(id) = p.next_object(from)? {
        from = id + 1;
        let want = Want::read(p, id)?.ok_or(FsError::Corrupt)?;
        if want.held_by(s)? {
            continue;
        }
        if t >> 24 != 0 {
            return Err(FsError::TooLarge);
        }
        for (i, h) in want.hashes().iter().enumerate() {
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
                    batch.land(s, buf)?;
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
            batch.push(t, i);
            if batch.n == batch.at.len() {
                batch.land(s, buf)?;
            }
        }
        t += 1;
    }
    batch.land(s, buf)?;

    // 2. Publish, as one transaction. Out of space: free what older roots held, and try once more.
    report.copied = match publish(p, s, &mut report, dir) {
        Err(FsError::Full) => {
            s.discard();
            s.reclaim()?;
            report.removed = 0;
            publish(p, s, &mut report, dir)?
        }
        r => r?,
    };

    // 3. Read back every record after the commit that published it: the secondary holds exactly the primary's
    // objects. (Their chunks were read back in step 1; the records name the extents step 1 staged.)
    let (mut from, mut objects) = (0u64, 0u64);
    while let Some(id) = p.next_object(from)? {
        from = id + 1;
        objects += 1;
        if !Want::read(p, id)?.ok_or(FsError::Corrupt)?.held_by(s)? {
            return Err(FsError::Corrupt);
        }
    }
    let mut from = 0u64;
    while let Some(id) = s.next_object(from)? {
        from = id + 1;
        if p.object(id)?.is_none() {
            return Err(FsError::Corrupt);
        }
    }
    report.objects = objects;
    report.generation = match dir {
        Dir::Out => p.generation(),
        Dir::Back { .. } => s.generation(),
    };
    Ok(report)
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

/// Step 2: the records, the removals, the empty staging table and the new `mirrors`, in one commit. Returns the
/// objects it wrote.
fn publish<A: BlockDev, B: BlockDev>(p: &mut Fs<'_, A>, s: &mut Fs<'_, B>, report: &mut ReplicaReport, dir: Dir) -> Result<u64, FsError> {
    let (mut t, mut from, mut copied) = (0u32, 0u64, 0u64);
    while let Some(id) = p.next_object(from)? {
        from = id + 1;
        let want = Want::read(p, id)?.ok_or(FsError::Corrupt)?;
        if want.held_by(s)? {
            continue;
        }
        s.commit_record(id, t, want.hashes(), want.manifest(), Some(want.info.generation))?;
        copied += 1;
        t += 1;
    }
    let mut from = 0u64;
    while let Some(id) = s.next_object(from)? {
        from = id + 1;
        if p.object(id)?.is_none() {
            s.delete_object(id)?;
            report.removed += 1;
        }
    }
    s.clear_staged()?;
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
