// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The blocks each namespace holds, and its limit (ADR 0079 amendment 2, `docs/storage/namespace-quota.md`).
//!
//! An object's id is 40 bits and its top eight are its namespace (1 to 255), which is how the protocol layer
//! makes ids. For each namespace the volume keeps two numbers:
//!
//! - **live**: the blocks of its objects in the current tree. An object is charged its chunks, its record and
//!   its extent lists, as the walk marks them.
//! - **held**: the blocks of objects that left the current tree while a snapshot still named them.
//!
//! Counting only what is live is not a bound: a client writes its limit, waits for a locked snapshot, deletes,
//! and writes again. So the node refuses by the sum.
//!
//! **Where they are.** In memory the caller gives ([`Fs::keep_use`]), and in every root the store writes
//! ([`crate::root`]). They change with the tree and are published by the same root write, so a loss of power
//! leaves both or neither, and a commit writes not one block more for them. A snapshot's record carries the live
//! numbers of the tree it names, for a restore.
//!
//! **Held grows exactly.** A record is never rewritten, so an object that leaves the tree is held by a snapshot
//! if and only if a snapshot's tree names the same record. An object that is in the tree and in an older snapshot
//! was in the tree all the time between, so the newest snapshot names it too: one lookup. After a restore that
//! reasoning does not hold (the current tree is an old one), so every snapshot is asked, until no snapshot from
//! before the restore is left. A restore itself counts all that was live as held, which is too high until the
//! next walk.
//!
//! **Held shrinks by the walk.** The walk a reclaim does on a volume with snapshots counts what each namespace
//! holds in the current tree and in every snapshot ([`Fs::recount`] asks for one). It then sets held to the
//! difference. Between walks held is right or too high, never too low. The walk also compares live with what it
//! counted, and a difference is an engine fault ([`Fs::count_faults`]): the walk's number is taken.
//!
//! **A volume that is not counted.** A version 2 volume, a secondary, a volume a store wrote to without the
//! memory for the numbers, a volume replication wrote. Nothing is refused on it; a walk makes it counted (not a
//! secondary).
//!
//! **Limits** are one record in the raw block table, under a key no caller may use ([`RESERVED`]). 0: none.
//! The owner's snapshot schedule ([`Stored`]) is a second such record; the engine only keeps it.
use crate::object::{self, OBJECTS, TABLE_SHIFT};
use crate::root::{Counts, Root};
use crate::{read_checked, tree, write_meta, BlockDev, Fs, FsError, Ptr, BLOCK};

/// The top keys of the raw block table are the engine's: [`Fs::put`], [`Fs::get`] and [`Fs::delete`] refuse them.
pub const RESERVED: u64 = 16;
/// The record of limits.
const LIMITS: u64 = (1 << TABLE_SHIFT) - 1;
const LIM: &[u8; 8] = b"HPSFLIM1";
/// The record of the owner's snapshot schedule.
const SCHEDULE: u64 = (1 << TABLE_SHIFT) - 2;
const SCH: &[u8; 8] = b"HPSFSCH1";

/// The owner's snapshot schedule as the volume keeps it ([`Fs::schedule`]). The engine stores it and does
/// nothing with it: the snapshots are the protocol layer's to take.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    /// A snapshot every `every` seconds, `keep` kept, each locked for `lock` seconds.
    pub every: u64,
    pub keep: u64,
    pub lock: u64,
    /// When it was set (wall-clock seconds), by which device, and how many times it has been set.
    pub at: u64,
    pub by: u64,
    pub changes: u64,
}
/// Where a snapshot record keeps the live numbers of its tree: six bytes for each namespace from 1, after the
/// label's room.
pub(crate) const SNAP_LIVE_AT: usize = 68 + object::LABEL_MAX;
const _: () = assert!(SNAP_LIVE_AT + 6 * 255 <= BLOCK);

/// The memory for the numbers: about 12 KiB, the caller's ([`Fs::keep_use`]). Not on a stack.
pub struct Usage {
    pub(crate) live: [u64; 256],
    pub(crate) held: [u64; 256],
    /// What a walk has counted so far: in the current tree, and in it and every snapshot.
    pub(crate) walk_live: [u64; 256],
    pub(crate) walk_all: [u64; 256],
    /// The numbers as the running operation found them ([`Fs::run`] puts them back if it is undone).
    saved_live: [u64; 256],
    saved_held: [u64; 256],
    /// What a look at every snapshot has learnt, so that an operation run again after a wait does not read it
    /// all again: with many snapshots the reads of one look are more blocks than an event loop's cache holds,
    /// and the operation would never end. Each snapshot's generation (`u64::MAX`: there is none) where the bit
    /// of `snap_known` is set; the bits of `snap_touched` are the snapshots the running operation changed.
    snap_gen: [u64; object::MAX_SNAPSHOTS as usize],
    snap_known: u64,
    snap_touched: u64,
    /// The record last asked for in every snapshot, and the number from which they are still to be asked: the
    /// ones below it do not name it. A snapshot's tree never changes, so this holds until a snapshot does.
    asked: (u64, Ptr, u64),
}

impl Usage {
    pub const fn new() -> Self {
        Self { live: [0; 256], held: [0; 256], walk_live: [0; 256], walk_all: [0; 256], saved_live: [0; 256], saved_held: [0; 256], snap_gen: [0; object::MAX_SNAPSHOTS as usize], snap_known: 0, snap_touched: 0, asked: (0, Ptr::NONE, 0) }
    }

    pub(crate) fn save(&mut self) {
        (self.saved_live, self.saved_held) = (self.live, self.held);
        self.snap_touched = 0;
    }

    pub(crate) fn put_back(&mut self) {
        (self.live, self.held) = (self.saved_live, self.saved_held);
        // What was learnt of a snapshot the undone operation changed is of a state that is gone. The rest was
        // read from snapshots it did not touch, and holds.
        self.snap_known &= !self.snap_touched;
        if self.snap_touched != 0 {
            self.asked = (0, Ptr::NONE, 0);
        }
    }

    /// Snapshot `number` changes (`None`: any may): nothing learnt of it holds.
    fn snap_changed(&mut self, number: Option<u64>) {
        let bits = number.map_or(u64::MAX, |n| 1u64.checked_shl(n as u32).unwrap_or(0));
        self.snap_known &= !bits;
        self.snap_touched |= bits;
        self.asked = (0, Ptr::NONE, 0);
    }
}

impl Default for Usage {
    fn default() -> Self {
        Self::new()
    }
}

/// What a namespace holds, in blocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Used {
    pub live: u64,
    pub held: u64,
}

/// What the store knows of the count beside the numbers: the working state, as the next commit writes it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Count {
    pub(crate) c: Counts,
    /// The numbers in memory are the committed root's, with the changes since.
    pub(crate) loaded: bool,
    /// The tree in use is not the working tree ([`Fs::with_tree`]): changes to it are not counted.
    pub(crate) foreign: bool,
}

/// The namespace of an object key.
pub(crate) fn namespace(key: u64) -> usize {
    ((key >> 32) & 0xff) as usize
}

/// A change to the count that a change to the tree will make, worked out before it: every read is done.
pub(crate) struct Plan {
    ns: usize,
    old: u64,
    new: u64,
    held: bool,
}

fn six(b: &[u8], at: usize) -> u64 {
    let mut w = [0u8; 8];
    for (o, x) in w.iter_mut().zip(b.iter().skip(at).take(6)) {
        *o = *x;
    }
    u64::from_le_bytes(w)
}

impl<'m, D: BlockDev> Fs<'m, D> {
    /// Count each namespace's blocks in `usage` from now on. Without it the store counts nothing, and the first
    /// change it makes to a counted volume leaves the volume not counted.
    pub fn keep_use(&mut self, usage: &'m mut Usage) {
        // The memory may have served another volume: nothing learnt of its snapshots holds here.
        usage.snap_changed(None);
        self.space.usage = Some(usage);
        self.count.loaded = false;
    }

    /// Whether the volume's blocks are counted by namespace.
    pub fn counted(&self) -> bool {
        self.count.c.on && self.space.usage.is_some()
    }

    /// Times a walk counted another number of live blocks for a namespace than the store had: an engine fault.
    pub fn count_faults(&self) -> u64 {
        self.count_faults
    }

    /// The volume is not counted from here on (until a walk).
    pub(crate) fn uncount(&mut self) {
        if self.count.c.on {
            (self.count.c, self.dirty, self.count_fresh) = (Counts::default(), true, false);
        }
    }

    /// Bring the committed root's numbers into memory, once. `false`: the volume is not counted.
    pub(crate) fn load_use(&mut self) -> Result<bool, FsError> {
        if !self.count.c.on {
            return Ok(false);
        }
        let Some(u) = self.space.usage.as_deref_mut() else {
            self.uncount();
            return Ok(false);
        };
        if self.count.loaded {
            return Ok(true);
        }
        if !self.committed.counts.on {
            // Counted since the last commit (a walk): the numbers are in memory only.
            return Ok(true);
        }
        self.dev.read(Root::slot(self.committed.generation), &mut self.scratch)?;
        if Root::decode(&self.scratch).map(|r| r.generation) != Some(self.committed.generation) {
            return Err(FsError::Corrupt);
        }
        Root::numbers(&self.scratch, &mut u.live, &mut u.held);
        self.count.loaded = true;
        Ok(true)
    }

    /// What namespace `ns` holds; `None` on a volume that is not counted.
    pub fn used(&mut self, ns: u8) -> Result<Option<Used>, FsError> {
        if !self.load_use()? {
            return Ok(None);
        }
        let u = self.space.usage.as_deref();
        let at = |a: &[u64; 256]| a.get(usize::from(ns)).copied().unwrap_or(0);
        Ok(u.map(|u| Used { live: at(&u.live), held: at(&u.held) }))
    }

    /// The limit of namespace `ns` in blocks; 0: none.
    pub fn limit(&mut self, ns: u8) -> Result<u64, FsError> {
        let p = self.find(LIMITS)?;
        if p.is_none() {
            return Ok(0);
        }
        read_checked(&mut self.dev, p, &mut self.scratch)?;
        if self.scratch.get(..8) != Some(&LIM[..]) {
            return Err(FsError::Corrupt);
        }
        let at = 16 + 8 * usize::from(ns);
        Ok(self.scratch.get(at..at + 8).and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes))
    }

    /// Set the limit of namespace `ns` (1 to 255) to `blocks`; 0 removes it. Part of the next commit. A limit
    /// below what the namespace holds stands: it refuses what comes next and removes nothing.
    pub fn set_limit(&mut self, ns: u8, blocks: u64) -> Result<(), FsError> {
        if ns == 0 {
            return Err(FsError::Key);
        }
        let p = self.find(LIMITS)?;
        if p.is_none() {
            self.scratch.fill(0);
            self.scratch.get_mut(..8).ok_or(FsError::Corrupt)?.copy_from_slice(LIM);
        } else {
            read_checked(&mut self.dev, p, &mut self.scratch)?;
            if self.scratch.get(..8) != Some(&LIM[..]) {
                return Err(FsError::Corrupt);
            }
        }
        let at = 16 + 8 * usize::from(ns);
        self.scratch.get_mut(at..at + 8).ok_or(FsError::Corrupt)?.copy_from_slice(&blocks.to_le_bytes());
        let p = write_meta(&mut self.dev, &mut self.space, &self.scratch)?;
        self.set(LIMITS, p)
    }

    /// The owner's snapshot schedule; `None`: none was ever set, and the caller's default holds.
    pub fn schedule(&mut self) -> Result<Option<Stored>, FsError> {
        let p = self.find(SCHEDULE)?;
        if p.is_none() {
            return Ok(None);
        }
        read_checked(&mut self.dev, p, &mut self.scratch)?;
        if self.scratch.get(..8) != Some(&SCH[..]) {
            return Err(FsError::Corrupt);
        }
        let b = &self.scratch;
        let at = |i: usize| b.get(8 + 8 * i..16 + 8 * i).and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes);
        Ok(Some(Stored { every: at(0), keep: at(1), lock: at(2), at: at(3), by: at(4), changes: at(5) }))
    }

    /// Keep `s` as the owner's snapshot schedule. Part of the next commit. The values are the caller's to check.
    pub fn set_schedule(&mut self, s: &Stored) -> Result<(), FsError> {
        self.scratch.fill(0);
        self.scratch.get_mut(..8).ok_or(FsError::Corrupt)?.copy_from_slice(SCH);
        for (i, v) in [s.every, s.keep, s.lock, s.at, s.by, s.changes].into_iter().enumerate() {
            self.scratch.get_mut(8 + 8 * i..16 + 8 * i).ok_or(FsError::Corrupt)?.copy_from_slice(&v.to_le_bytes());
        }
        let p = write_meta(&mut self.dev, &mut self.space, &self.scratch)?;
        self.set(SCHEDULE, p)
    }

    /// The pointer to the schedule's record, and its place: a restore carries it over, as it does the limits.
    pub(crate) fn schedule_ptr(&mut self) -> Result<(u64, Ptr), FsError> {
        Ok((SCHEDULE, self.find(SCHEDULE)?))
    }

    /// The pointer to the record of limits, and its place: a restore carries it over.
    pub(crate) fn limits_ptr(&mut self) -> Result<(u64, Ptr), FsError> {
        Ok((LIMITS, self.find(LIMITS)?))
    }

    /// The blocks the record `p` and what it names take, as the walk marks them.
    pub(crate) fn charge(&mut self, p: Ptr) -> Result<u64, FsError> {
        if p.is_none() {
            return Ok(0);
        }
        read_checked(&mut self.dev, p, &mut self.scratch)?;
        let mut n = 1 + u64::from(p.b != 0);
        match object::listed(&self.scratch) {
            Some(chunks) => {
                for j in 0..object::lists(chunks) {
                    let l = object::list_ptr(&self.scratch, j);
                    read_checked(&mut self.dev, l, self.node)?;
                    for k in 0..object::list_len(chunks, j) {
                        n += u64::from(object::list_extent(self.node, k)?.blocks);
                    }
                    n += 1 + u64::from(l.b != 0);
                }
            }
            None => object::each_extent(&self.scratch, &mut |x| n += u64::from(x.blocks))?,
        }
        Ok(n)
    }

    /// Whether a snapshot names the record `old` under `key`, which is about to leave the working tree.
    /// The snapshot table changes at `number` (`None`: the whole tree is another): see [`Usage`].
    pub(crate) fn snapshots_changed(&mut self, number: Option<u64>) {
        if let Some(u) = self.space.usage.as_deref_mut() {
            u.snap_changed(number);
        }
    }

    /// The generation of snapshot `number`, `None` if there is none: remembered once read ([`Usage`]).
    fn snapshot_generation(&mut self, number: u64) -> Result<Option<u64>, FsError> {
        let bit = 1u64.checked_shl(number as u32).unwrap_or(0);
        if let Some(u) = self.space.usage.as_deref() {
            if u.snap_known & bit != 0 {
                let g = u.snap_gen.get(number as usize).copied().unwrap_or(u64::MAX);
                return Ok((g != u64::MAX).then_some(g));
            }
        }
        let g = self.snapshot(number)?.map(|s| s.generation);
        if let Some(u) = self.space.usage.as_deref_mut() {
            if let Some(slot) = u.snap_gen.get_mut(number as usize) {
                *slot = g.unwrap_or(u64::MAX);
                u.snap_known |= bit;
            }
        }
        Ok(g)
    }

    fn snapshot_holds(&mut self, key: u64, old: Ptr) -> Result<bool, FsError> {
        if self.newest_stale {
            self.count.c.newest = self.newest_snapshot(None)?;
            self.newest_stale = false;
        }
        let Some(number) = self.count.c.newest.checked_sub(1) else {
            return Ok(false);
        };
        // The newest snapshot is not there: nothing is known, so it is held.
        let Some(top) = self.snapshot_top(u64::from(number))? else {
            return Ok(true);
        };
        if tree::lookup(&mut self.dev, self.node, top, key)? == old {
            return Ok(true);
        }
        if self.count.c.restored_at == 0 {
            // An object that is in the tree and in an older snapshot was in the tree all the time between, so the
            // newest snapshot names it too: no other need be asked.
            return Ok(false);
        }
        // Not after a restore: the tree is an old one, and a snapshot from before the restore may name what the
        // newest does not. Every snapshot is asked, until none from before the restore is left.
        // Asked one at a time, and the place kept across a wait: all of them together are more blocks than an
        // event loop's cache holds.
        let from = match self.space.usage.as_deref() {
            Some(u) if (u.asked.0, u.asked.1) == (key, old) => u.asked.2,
            _ => 0,
        };
        for n in (from..object::MAX_SNAPSHOTS).filter(|n| *n != u64::from(number)) {
            if let Some(top) = self.snapshot_top(n)? {
                if tree::lookup(&mut self.dev, self.node, top, key)? == old {
                    return Ok(true);
                }
            }
            if let Some(u) = self.space.usage.as_deref_mut() {
                u.asked = (key, old, n + 1);
            }
        }
        Ok(false)
    }

    /// A snapshot is removed: a walk may find less held than before.
    pub(crate) fn count_stale(&mut self) {
        self.count_fresh = false;
    }

    /// After a snapshot was removed: if none from before the last restore is left, the newest decides alone again.
    pub(crate) fn restore_mark(&mut self, but: u64) -> Result<u64, FsError> {
        let at = self.count.c.restored_at;
        if at == 0 {
            return Ok(0);
        }
        for n in (0..object::MAX_SNAPSHOTS).filter(|n| *n != but) {
            if self.snapshot_generation(n)?.is_some_and(|g| g <= at) {
                return Ok(at);
            }
        }
        Ok(0)
    }

    /// What setting `key` to `p` will do to the count: every read it takes, and nothing changed. `None`: nothing
    /// (not an object of the working tree, or a volume that is not counted).
    pub(crate) fn count_plan(&mut self, key: u64, p: Ptr) -> Result<Option<Plan>, FsError> {
        if !self.count.c.on || self.count.foreign || key >> TABLE_SHIFT != OBJECTS {
            return Ok(None);
        }
        if !self.load_use()? {
            return Ok(None);
        }
        let old = self.find(key)?;
        if old == p {
            return Ok(None);
        }
        let (was, new) = (self.charge(old)?, self.charge(p)?);
        let held = was > 0 && self.snapshot_holds(key, old)?;
        Ok(Some(Plan { ns: namespace(key), old: was, new, held }))
    }

    /// Make the change `plan` foresaw: the tree has changed.
    pub(crate) fn count_apply(&mut self, plan: Plan) {
        self.count_fresh = false;
        let Some(u) = self.space.usage.as_deref_mut() else { return };
        if let Some(l) = u.live.get_mut(plan.ns) {
            *l = l.saturating_sub(plan.old).saturating_add(plan.new);
        }
        if let (true, Some(h)) = (plan.held, u.held.get_mut(plan.ns)) {
            *h = h.saturating_add(plan.old);
        }
    }

    /// The newest snapshot of the working tree other than `but`: its number plus one, 0 for none.
    pub(crate) fn newest_snapshot(&mut self, but: Option<u64>) -> Result<u8, FsError> {
        let mut best = (0u64, 0u8);
        for n in (0..object::MAX_SNAPSHOTS).filter(|n| Some(*n) != but) {
            if let Some(g) = self.snapshot_generation(n)? {
                if g >= best.0 {
                    best = (g, n as u8 + 1);
                }
            }
        }
        Ok(best.1)
    }

    /// Write the live numbers into the snapshot record being made in `self.scratch`.
    pub(crate) fn snapshot_numbers(&mut self) {
        let (Some(u), true) = (self.space.usage.as_deref(), self.count.c.on && self.count.loaded) else { return };
        for (n, v) in u.live.iter().enumerate().skip(1) {
            let at = SNAP_LIVE_AT + 6 * (n - 1);
            if let Some(d) = self.scratch.get_mut(at..at + 6) {
                d.copy_from_slice(v.to_le_bytes().get(..6).unwrap_or(&[0; 6]));
            }
        }
    }

    /// Before a restore, with the snapshot's record in `self.scratch`: its live numbers, set aside (in the
    /// walk's memory: no walk runs during an operation).
    pub(crate) fn snapshot_live(&mut self) {
        if let Some(u) = self.space.usage.as_deref_mut() {
            for (n, v) in u.walk_live.iter_mut().enumerate().skip(1) {
                *v = six(&self.scratch, SNAP_LIVE_AT + 6 * (n - 1));
            }
        }
    }

    /// The tree has become that of the snapshot [`Fs::snapshot_live`] read, of generation `generation`: what was
    /// live is held, and what the snapshot counted is live.
    pub(crate) fn count_restored(&mut self, generation: u64) {
        if !self.count.c.on {
            return;
        }
        let (Some(u), true) = (self.space.usage.as_deref_mut(), self.count.loaded && generation >= self.count.c.since) else {
            // A snapshot from before the count, or no numbers in memory: a walk counts anew.
            self.uncount();
            return;
        };
        for n in 1..256usize {
            if let (Some(l), Some(h)) = (u.live.get_mut(n), u.held.get_mut(n)) {
                *h = h.saturating_add(*l);
                *l = u.walk_live.get(n).copied().unwrap_or(0);
            }
        }
        (self.count.c.restored_at, self.count_fresh) = (self.committed.generation, false);
    }

    /// A walk that counted has ended: held is what it found beyond what is live, and live is checked.
    pub(crate) fn count_walked(&mut self) {
        let secondary = self.id.is_secondary();
        let Some(u) = self.space.usage.as_deref_mut() else { return };
        if secondary {
            return;
        }
        let mut changed = true;
        if self.count.c.on && self.count.loaded {
            if u.live != u.walk_live {
                self.count_faults += 1;
            }
            changed = u.live != u.walk_live || u.held.iter().zip(u.walk_all).zip(u.walk_live).any(|((h, all), live)| *h != all.saturating_sub(live));
        } else {
            // What happened before the count is not known: a restore is assumed, while a snapshot from then is left.
            self.count.c = Counts { on: true, newest: 0, since: self.committed.generation + 1, restored_at: self.committed.generation };
            self.count.loaded = true;
            self.newest_stale = true;
        }
        u.live = u.walk_live;
        for ((h, all), live) in u.held.iter_mut().zip(u.walk_all).zip(u.walk_live) {
            *h = all.saturating_sub(live);
        }
        // Numbers the walk found as they were need no commit: a commit moves the ring, and a reclaim that had to
        // commit them would walk again for the root that left it.
        self.dirty |= changed;
        self.count_fresh = true;
    }

    /// Walk every tree and count what each namespace holds, as a reclaim on a volume with snapshots does: held
    /// comes down to what the snapshots really hold, and a volume that was not counted is counted from here.
    /// `false`: the store has no memory for the numbers ([`Fs::keep_use`]), or this is a secondary.
    ///
    /// It commits what was not, before the walk. What the walk counted is the volume's with the next commit.
    pub fn recount(&mut self) -> Result<bool, FsError> {
        if self.scrubbing.is_some() {
            return Err(FsError::Busy);
        }
        if self.space.usage.is_none() || self.id.is_secondary() {
            return Ok(false);
        }
        if self.count_fresh && self.count.c.on {
            // Nothing changed since the last walk counted.
            return Ok(true);
        }
        self.walk_counting()?;
        Ok(true)
    }
}
