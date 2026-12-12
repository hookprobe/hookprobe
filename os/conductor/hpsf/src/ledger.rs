// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The allocation ledger: what each transaction stopped naming, so a reclaim frees it without walking the trees
//! (`docs/storage/allocation-at-scale.md`, option 1).
//!
//! A full reclaim rebuilds the map of blocks in use by walking every tree the ring names: about one block read
//! per object, every time. The ledger instead watches the tree change. Every block run that a change links into
//! the working tree, unlinks from it, or takes from the allocator is an event:
//! - a tree node rewritten on a key's path (the old node is unlinked, the new one linked);
//! - a value set or removed under a key, with everything that value names, as the full walk sees it
//!   ([`names`]): the record's own two blocks, its extents and its extent lists;
//! - a whole subtree a range removal drops;
//! - a run the allocator hands out.
//!
//! At a commit the events of the transaction are settled. A run's count starts at 0 if the transaction took it,
//! and at 1 otherwise, since the last commit named it. Each link adds one, and each unlink takes one away. A run
//! that ends at 0 is dead:
//! - **one the transaction took** was never named by any root, and is free at the next reclaim;
//! - **one the last commit named** is free once every root older than this commit has left the ring.
//!
//! Anything else turns the ledger off until the next full walk:
//! - a count that ends above 1 (something names a run twice, as a snapshot's tree does) or below 0;
//! - a full buffer (after folding), a value with more extent lists than [`MAX_LISTS`], a range removal that would
//!   read more than [`MAX_DROP_READS`];
//! - a snapshot anywhere on the volume, a change to a tree other than the working one, a restore;
//! - a transaction dropped, or a change that failed half way.
//!
//! A replication pin does not turn it off but makes the reclaim walk (the pinned tree may be older than the ring).
//! The full walk is always correct; the ledger only makes it rarer.
//!
//! Two rules keep a block from being freed twice:
//! - After a walk, a dead run stays on the list only if the walk kept all its blocks: a run the walk freed may be
//!   taken again before the list would free it.
//! - An operation that gave blocks back and is then undone ([`crate::Fs::run`]) cannot take them back exactly, so the
//!   map is rebuilt by a walk.
use crate::object::{self, LIST_EXTENTS};
use crate::tree::{self, BITS, FANOUT};
use crate::{read_checked, Block, BlockDev, FsError, IoError, Ptr};

/// One event for the ledger's buffer ([`crate::Fs::keep_ledger`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Event {
    start: u64,
    len: u32,
    /// +1 linked, -1 unlinked, 0 taken from the allocator.
    kind: i8,
    /// The operation that noted it ([`crate::Fs::run`]), so an undo keeps exactly the events from before it.
    op: u16,
}

/// A dead run waiting for the ring: free once no root older than `gen` is left (0: free now).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dead {
    start: u64,
    len: u32,
    gen: u64,
}

/// Extent lists one value may name and still be read for the ledger in one operation; above it, the ledger is
/// turned off rather than make the operation read more than the event loop's cache holds.
const MAX_LISTS: usize = 8;
/// Blocks a range removal may read to name what it drops, likewise.
const MAX_DROP_READS: u32 = 16;

pub(crate) struct Ledger<'m> {
    events: &'m mut [Event],
    /// Events `..base` are settled already (dropped at the next [`Ledger::begin_op`]); `base..sealed` belong to
    /// commit `sealed_gen` and are not settled yet; `sealed..n` belong to the transaction under way. Settling
    /// moves nothing, so an operation that settled can still be undone by putting the counters back.
    base: usize,
    sealed: usize,
    n: usize,
    sealed_gen: u64,
    dead: &'m mut [Dead],
    nd: usize,
    /// Two blocks for [`names`], and one for walking a subtree a range removal drops.
    scratch: &'m mut [Block; 3],
    /// Every event since the walk at `from` is here: off after anything the ledger does not follow.
    valid: bool,
    from: u64,
    /// The ledger has seen every death the ring still holds. Until then, blocks that died up to the transaction
    /// after `from` are found by one more walk once every root up to `from` has left the ring.
    caught_up: bool,
    /// Reads the running range removal spent on naming what it drops.
    drop_reads: u32,
    /// The running operation gave blocks back: an undo cannot take them again exactly.
    released: bool,
    /// An operation is running ([`crate::Fs::run`]): settled events stay where they are until it ends.
    in_op: bool,
    /// Where the running operation started, to undo it.
    at_op: (usize, usize, usize, u64, usize, bool, bool),
    /// The running operation's tag on the events it notes.
    op: u16,
    /// The running operation settled events from before it with its own (a commit settles before its last
    /// writes, which may still be undone), so they no longer sit where they were.
    mixed: bool,
}

impl<'m> Ledger<'m> {
    pub(crate) fn new(events: &'m mut [Event], dead: &'m mut [Dead], scratch: &'m mut [Block; 3]) -> Self {
        Self { events, base: 0, sealed: 0, n: 0, sealed_gen: 0, dead, nd: 0, scratch, valid: false, from: 0, caught_up: false, drop_reads: 0, released: false, in_op: false, at_op: (0, 0, 0, 0, 0, false, false), op: 0, mixed: false }
    }

    pub(crate) fn valid(&self) -> bool {
        self.valid
    }

    /// Something the ledger does not follow changed what the trees name: the next reclaim walks.
    pub(crate) fn off(&mut self) {
        (self.valid, self.caught_up) = (false, false);
    }

    pub(crate) fn push(&mut self, start: u64, len: u64, kind: i8) {
        self.room(1);
        push_raw(self.events, &mut self.n, &mut self.valid, start, len, kind, self.op);
    }

    /// Make room for `k` more events if the buffer is short of it, by folding the transaction's own events.
    fn room(&mut self, k: usize) {
        if self.valid && self.events.len().saturating_sub(self.n) < k {
            self.fold();
        }
    }

    /// Sum the events of the transaction under way per run: a link and an unlink of one run cancel out. Nothing is
    /// judged dead here: a run unlinked may be linked again before the commit (a staged chunk becoming an object's),
    /// so a run taken and unlinked keeps its one "taken" event and the commit settles it. Only the running operation's own events are
    /// folded (an undo puts the counters back to where it started, and the events before stay as they were).
    fn fold(&mut self) {
        let from = if self.in_op { self.sealed.max(self.at_op.2) } else { self.sealed };
        let to = self.n;
        if let Some(ev) = self.events.get_mut(from..to) {
            ev.sort_unstable_by_key(|e| (e.start, e.len));
        }
        let (mut i, mut w) = (from, from);
        while i < to {
            let first = self.events.get(i).copied().unwrap_or_default();
            let (mut taken, mut delta, mut j) = (false, 0i64, i);
            while let Some(e) = self.events.get(j).filter(|e| j < to && e.start == first.start && e.len == first.len) {
                taken |= e.kind == 0;
                delta += i64::from(e.kind);
                j += 1;
            }
            i = j;
            let mut out = |kind: i8| {
                if let Some(e) = self.events.get_mut(w) {
                    *e = Event { kind, ..first };
                }
                w += 1;
            };
            if taken {
                out(0);
            }
            // At most a few links or unlinks are left per run: anything else is already wrong, and settling says so.
            for _ in 0..delta.unsigned_abs().min(2) {
                out(if delta > 0 { 1 } else { -1 });
            }
        }
        self.n = w;
    }

    /// The pointer's own blocks (one or two copies).
    pub(crate) fn push_ptr(&mut self, p: Ptr, kind: i8) {
        if p.is_none() {
            return;
        }
        self.push(p.a, 1, kind);
        if p.b != 0 {
            self.push(p.b, 1, kind);
        }
    }

    /// Link (`kind` +1) or unlink (-1) the value `e` under `key`, with everything it names ([`names`]).
    pub(crate) fn follow<D: BlockDev>(&mut self, dev: &mut D, key: u64, e: Ptr, kind: i8) -> Result<(), FsError> {
        if !self.valid || e.is_none() {
            return Ok(());
        }
        self.room(2 + MAX_LISTS * (LIST_EXTENTS + 2));
        let Self { events, n, valid, scratch, .. } = self;
        let [rec, list, _] = &mut **scratch;
        let op = self.op;
        let r = names(dev, rec, list, key, e, &mut |s, l| push_raw(events, n, valid, s, l, kind, op));
        match r {
            Err(FsError::Io(IoError::Pending)) => Err(FsError::Io(IoError::Pending)),
            Err(_) => {
                self.off();
                Ok(())
            }
            Ok(()) => Ok(()),
        }
    }

    /// A range removal starts: its reads are counted from here.
    pub(crate) fn start_drop(&mut self) {
        self.drop_reads = 0;
    }

    /// Unlink the whole subtree `p` (a node at `level`, keys under `prefix`): every node and everything every value
    /// names. At most [`MAX_DROP_READS`] reads per range removal; beyond, the ledger is turned off.
    pub(crate) fn drop_subtree<D: BlockDev>(&mut self, dev: &mut D, p: Ptr, level: u32, prefix: u64) -> Result<(), FsError> {
        if !self.valid || p.is_none() {
            return Ok(());
        }
        self.push_ptr(p, -1);
        if !self.spend(1) {
            return Ok(());
        }
        // The walk's node is the third scratch block, read again after each child (which uses it too).
        if !self.read_node(dev, p)? {
            return Ok(());
        }
        for i in 0..FANOUT {
            let c = tree::entry(&self.scratch[2], i);
            if c.is_none() {
                continue;
            }
            let k = (prefix << BITS) | i as u64;
            if level > 0 {
                self.drop_subtree(dev, c, level - 1, k)?;
                if !self.spend(1) || !self.read_node(dev, p)? {
                    return Ok(());
                }
            } else {
                if !self.spend(1 + MAX_LISTS as u32) {
                    return Ok(());
                }
                self.follow(dev, k, c, -1)?;
            }
            if !self.valid {
                return Ok(());
            }
        }
        Ok(())
    }

    fn spend(&mut self, reads: u32) -> bool {
        self.drop_reads += reads;
        if self.drop_reads > MAX_DROP_READS {
            self.off();
        }
        self.valid
    }

    /// Read node `p` into the third scratch block: false (and the ledger off) if it cannot be read.
    fn read_node<D: BlockDev>(&mut self, dev: &mut D, p: Ptr) -> Result<bool, FsError> {
        match tree::reread(dev, p, &mut self.scratch[2]) {
            Ok(()) => Ok(true),
            Err(FsError::Io(IoError::Pending)) => Err(FsError::Io(IoError::Pending)),
            Err(_) => {
                self.off();
                Ok(false)
            }
        }
    }

    /// An operation starts ([`crate::Fs::run`]): what is settled is dropped, and where it starts is kept.
    pub(crate) fn begin_op(&mut self) {
        self.compact();
        (self.released, self.in_op, self.mixed) = (false, true, false);
        self.op = self.op.wrapping_add(1);
        if self.op == 0 {
            // The tag wrapped: no event left may carry the new one.
            for e in self.events.iter_mut().take(self.n) {
                e.op = 0;
            }
            self.op = 1;
        }
        self.at_op = (self.base, self.sealed, self.n, self.sealed_gen, self.nd, self.valid, self.caught_up);
    }

    /// Undo the running operation. False if it gave blocks back, which an undo cannot take again: the space map
    /// is then rebuilt by a walk.
    pub(crate) fn abort_op(&mut self) -> bool {
        if core::mem::take(&mut self.mixed) {
            // Put the events from before the operation back in front of its own: they are the ones kept.
            let (from, op) = (self.at_op.0, self.op);
            let mut w = from;
            for r in from..self.n.max(self.at_op.2) {
                if let Some(e) = self.events.get(r).copied().filter(|e| e.op != op) {
                    if let Some(slot) = self.events.get_mut(w) {
                        *slot = e;
                    }
                    w += 1;
                }
            }
            if w != self.at_op.2 {
                (self.base, self.sealed, self.n, self.sealed_gen, self.nd) = (self.at_op.0, self.at_op.1, self.at_op.2, self.at_op.3, self.at_op.4);
                self.in_op = false;
                self.off();
                return false;
            }
        }
        (self.base, self.sealed, self.n, self.sealed_gen, self.nd, self.valid, self.caught_up) = self.at_op;
        self.in_op = false;
        if core::mem::take(&mut self.released) {
            self.off();
            return false;
        }
        true
    }

    pub(crate) fn end_op(&mut self) {
        self.in_op = false;
    }

    /// Drop the settled events (only between operations: an undo puts the counters back, not the events).
    fn compact(&mut self) {
        let b = self.base;
        self.events.copy_within(b..self.n, 0);
        (self.n, self.sealed, self.base) = (self.n - b, self.sealed - b, 0);
    }

    /// The working tree became commit `gen`: its events are settled at the next reclaim.
    pub(crate) fn seal(&mut self, gen: u64) {
        self.settle();
        (self.sealed, self.sealed_gen) = (self.n, gen);
    }

    /// The transaction was dropped: what it took is not known to be free or used until a walk.
    pub(crate) fn drop_transaction(&mut self) {
        self.n = self.sealed;
        self.off();
    }

    /// Count the sealed commit's events and note what died.
    pub(crate) fn settle(&mut self) {
        let (b, k, gen) = (self.base, self.sealed, self.sealed_gen);
        if k == b {
            return;
        }
        if self.valid {
            if self.in_op && b < self.at_op.2 && k > self.at_op.2 {
                self.mixed = true;
            }
            if let Some(ev) = self.events.get_mut(b..k) {
                ev.sort_unstable_by_key(|e| (e.start, e.len));
            }
            let mut i = b;
            while i < k {
                let first = self.events.get(i).copied().unwrap_or_default();
                let (mut taken, mut delta, mut j) = (false, 0i64, i);
                while let Some(e) = self.events.get(j).filter(|e| j < k && e.start == first.start && e.len == first.len) {
                    taken |= e.kind == 0;
                    delta += i64::from(e.kind);
                    j += 1;
                }
                match i64::from(!taken) + delta {
                    // Taken and dropped by the same commit: no root ever named it.
                    0 if taken => self.note(first.start, first.len, 0),
                    0 => self.note(first.start, first.len, gen),
                    1 => {}
                    _ => self.off(),
                }
                i = j;
            }
        }
        self.base = k;
        if !self.in_op {
            self.compact();
        }
    }

    fn note(&mut self, start: u64, len: u32, gen: u64) {
        match self.dead.get_mut(self.nd) {
            Some(d) => {
                *d = Dead { start, len, gen };
                self.nd += 1;
            }
            None => self.off(),
        }
    }

    /// May a reclaim free the dead runs instead of walking? Not while a tree outside the ring is pinned, and not
    /// when a walk would now find what the ledger missed before it was on.
    pub(crate) fn usable(&self, ring_min: u64, pinned: bool) -> bool {
        self.valid && !pinned && (self.caught_up || ring_min <= self.from)
    }

    /// The dead runs whose roots have all left the ring (every root left is at least `ring_min`): taken off the
    /// list, each given to `free`.
    pub(crate) fn release(&mut self, ring_min: u64, free: &mut dyn FnMut(u64, u64)) {
        self.settle();
        let mut kept = 0;
        for i in 0..self.nd {
            let d = self.dead.get(i).copied().unwrap_or_default();
            if d.gen <= ring_min {
                free(d.start, u64::from(d.len));
                self.released = true;
            } else {
                if let Some(slot) = self.dead.get_mut(kept) {
                    *slot = d;
                }
                kept += 1;
            }
        }
        self.nd = kept;
    }

    /// A walk rebuilt the map at commit `gen`, with every root left at least `ring_min`. A run it left free (in
    /// part or whole) is free already and leaves the list, so it is never freed twice, after it was taken again;
    /// `used(start, len)` says whether the walk kept the whole run. `shared`: the walk met a snapshot, whose trees
    /// the ledger does not follow; `pinned`: it kept a tree outside the ring.
    pub(crate) fn after_walk(&mut self, gen: u64, ring_min: u64, shared: bool, pinned: bool, used: &dyn Fn(u64, u64) -> bool) {
        self.settle();
        let was = self.valid;
        let mut kept = 0;
        for i in 0..self.nd {
            let d = self.dead.get(i).copied().unwrap_or_default();
            if d.gen > ring_min && used(d.start, u64::from(d.len)) {
                if let Some(slot) = self.dead.get_mut(kept) {
                    *slot = d;
                }
                kept += 1;
            }
        }
        self.nd = kept;
        if shared {
            self.off();
            return;
        }
        if !was {
            // On from here: what died before is found by one more walk once the ring has moved past it.
            (self.valid, self.from, self.caught_up) = (true, gen, false);
            self.base = self.n;
            self.sealed = self.n;
            return;
        }
        // A walk while a tree was pinned kept what that tree names, and dropped it from the list.
        self.caught_up = !pinned && (self.caught_up || ring_min > self.from);
    }

    /// Dead runs waiting for the ring.
    pub fn waiting(&self) -> usize {
        self.nd
    }

    /// On from commit `gen`, missing nothing: the store was mounted from a map whose dead list was whole
    /// ([`crate::map`]), and that list is added by [`Ledger::add_dead`].
    pub(crate) fn resume(&mut self, gen: u64) {
        (self.valid, self.from, self.caught_up) = (true, gen, true);
        (self.base, self.sealed) = (self.n, self.n);
    }

    /// A run that waits for the ring, known without an event (a dead list read back, or a block of one replaced).
    pub(crate) fn add_dead(&mut self, start: u64, len: u32, gen: u64) {
        if self.valid {
            self.note(start, len, gen);
        }
    }

    /// Dead run `i`, as (start, length, generation).
    pub(crate) fn dead_at(&self, i: usize) -> Option<(u64, u32, u64)> {
        self.dead.get(i).filter(|_| i < self.nd).map(|d| (d.start, d.len, d.gen))
    }
}

#[allow(clippy::too_many_arguments)]
fn push_raw(events: &mut [Event], n: &mut usize, valid: &mut bool, start: u64, len: u64, kind: i8, op: u16) {
    if !*valid || len == 0 {
        return;
    }
    match (events.get_mut(*n), u32::try_from(len)) {
        (Some(e), Ok(len)) => {
            *e = Event { start, len, kind, op };
            *n += 1;
        }
        _ => {
            *valid = false
        }
    }
}

/// Everything the value `e` under `key` names, as the full walk marks it: `f(start, blocks)` for each run. The
/// value's own blocks; for a record or a staged chunk, its extents and extent lists. `Err(Busy)` for a value the
/// ledger does not follow (a snapshot, whose tree is shared) or one that names more extent lists than
/// [`MAX_LISTS`]; the caller then turns the ledger off.
pub(crate) fn names<D: BlockDev>(dev: &mut D, rec: &mut Block, list: &mut Block, key: u64, e: Ptr, f: &mut dyn FnMut(u64, u64)) -> Result<(), FsError> {
    if e.is_none() {
        return Ok(());
    }
    f(e.a, 1);
    if e.b != 0 {
        f(e.b, 1);
    }
    match key >> object::TABLE_SHIFT {
        object::OBJECTS | object::STAGED => {
            read_checked(dev, e, rec)?;
            match object::listed(rec) {
                Some(n) => {
                    if object::lists(n) > MAX_LISTS {
                        return Err(FsError::Busy);
                    }
                    for j in 0..object::lists(n) {
                        let l = object::list_ptr(rec, j);
                        read_checked(dev, l, list)?;
                        for k in 0..object::list_len(n, j).min(LIST_EXTENTS) {
                            let x = object::list_extent(list, k)?;
                            f(x.start, u64::from(x.blocks));
                        }
                        f(l.a, 1);
                        if l.b != 0 {
                            f(l.b, 1);
                        }
                    }
                }
                None => object::each_extent(rec, &mut |x| f(x.start, u64::from(x.blocks)))?,
            }
            Ok(())
        }
        object::SNAPSHOTS => Err(FsError::Busy),
        _ => Ok(()),
    }
}
