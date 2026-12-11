// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HPSF (HookProbe Persistent Storage Format), first slice: a crash-safe keyed block store.
//!
//! **What it is.** A map from a 42-bit key to one 4 KiB block, kept on a block device so that after a loss of
//! power at any moment the device holds exactly the state of some commit: the last one that completed, or the
//! one in flight. The commit machinery the format is built on; the object layer on top of it is
//! [`object`] (staged chunks, object generations, snapshots with locks).
//!
//! **How it stays consistent** (the rules of the storage baseline: copy-on-write, transactional root updates,
//! checksummed records, no in-place change of committed metadata, no acknowledgement before durability):
//! - *Nothing live is overwritten.* A changed block is written to a free block, and so is every tree node on
//!   the way up to the root ([`tree`]).
//! - *One commit point.* A commit is one write of a root block into the next slot of a ring ([`root`]), after
//!   everything it names has been flushed. A torn root fails its checksum and the previous root is used.
//! - *Checksums in the parent's pointer.* A block is verified against a sum stored in the block that names it,
//!   so a block that was never written, written elsewhere, or went bad is detected ([`Ptr`]).
//! - *Metadata twice.* Every tree node is written to two blocks; a read that fails its sum takes the other.
//! - *No silent step back.* A torn root is not a commit and the one before it is opened. A whole root whose
//!   tree cannot be read is damage: [`Fs::mount`] refuses it, and only [`Fs::mount_recover`] opens an older
//!   state, saying so.
//! - *A ring of recent roots, and no early reuse.* [`root::RING`] roots stay valid, and a block is not reused
//!   while any of them may still name it: space is only reclaimed by walking the ring ([`Fs::reclaim`], and at
//!   mount). A drive that loses its last writes therefore still holds a whole, older state.
//!
//! **No alloc.** The caller gives the in-use bitmap and one block of scratch; the tree keeps no node in memory.
//!
//! **Tested how.** `tests/crash.rs` runs every sequence of up to three operations from a small alphabet, cuts
//! the power after every device event, and for each cut builds the disks a drive might hold: the unflushed
//! writes kept up to any point, each one alone missing, each one torn, and random subsets (every subset when
//! there are few). Each is mounted and must hold exactly the state of a commit, the last confirmed one or the
//! one in flight, and must still take a new commit. It is a test, not a proof: the subsets are sampled.
#![cfg_attr(not(any(test, feature = "sim")), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod ledger;
pub mod object;
pub mod replica;
pub mod root;
pub mod sansio;
pub mod scrub;
#[cfg(any(test, feature = "sim"))]
pub mod sim;
pub mod tree;

use root::{Identity, Root, RING};
use sha2::{Digest, Sha256};

/// Bytes of a block.
pub const BLOCK: usize = 4096;
/// One block.
pub type Block = [u8; BLOCK];

/// What a block device may answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    /// The block number is beyond the device.
    Range,
    /// The device failed the request: for a read, it says the block cannot be read. A scrub and a repair count
    /// that block as damaged ([`scrub`], [`replica::repair`]), so a driver answers it only when the medium is at
    /// fault, never for a condition that may pass.
    Device,
    /// The device did not answer: a timeout, errors on the bus after the driver's own retries, or a removed device.
    /// Nothing is known about the block, so it is not damage: the operation fails, and run again later (a scrub
    /// keeps its progress) it reads the block anew.
    Unavailable,
    /// Not done yet: the block is not in the cache, or the write queue is full ([`sansio`]). The operation was
    /// undone; run it again once the event loop has read what it needs or written what is queued.
    Pending,
}

/// A block device as the engine needs it. A write may stay in the device's cache until [`BlockDev::flush`]
/// returns; a flush that returns `Ok` promises that everything written before it survives a loss of power.
pub trait BlockDev {
    fn blocks(&self) -> u64;
    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError>;
    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError>;
    fn flush(&mut self) -> Result<(), IoError>;
    /// The flush that makes commit `generation` durable. A device that completes flushes later than it is asked
    /// ([`sansio::CacheDev`]) records which commit the flush confirms; the default is a plain flush.
    fn flush_commit(&mut self, generation: u64) -> Result<(), IoError> {
        let _ = generation;
        self.flush()
    }
    /// Where the device's queue of requests stands, before an operation ([`Fs::run`]). Default: nothing queued.
    fn checkpoint(&mut self) -> usize {
        0
    }
    /// Forget every request queued since `checkpoint`: the operation that made them was undone.
    fn rollback(&mut self, checkpoint: usize) {
        let _ = checkpoint;
    }
    /// Drop every cached copy of a block, so the next reads come from the medium: what a read-back needs to
    /// check (a write still queued is answered by the queue). Default: nothing cached.
    fn forget(&mut self) {}
}

impl<T: BlockDev + ?Sized> BlockDev for &mut T {
    fn blocks(&self) -> u64 {
        (**self).blocks()
    }
    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError> {
        (**self).read(n, out)
    }
    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError> {
        (**self).write(n, data)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        (**self).flush()
    }
    fn flush_commit(&mut self, generation: u64) -> Result<(), IoError> {
        (**self).flush_commit(generation)
    }
    fn checkpoint(&mut self) -> usize {
        (**self).checkpoint()
    }
    fn rollback(&mut self, checkpoint: usize) {
        (**self).rollback(checkpoint)
    }
    fn forget(&mut self) {
        (**self).forget()
    }
}

/// Why an operation did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsError {
    Io(IoError),
    /// No root in the ring is whole: not a formatted device, or every root is damaged.
    NoRoot,
    /// A block does not match the sum its parent holds for it, in every copy.
    Corrupt,
    /// The newest root on the device is whole, but something it names cannot be read. An older state may
    /// still be whole: [`Fs::mount`] does not fall back to it silently, [`Fs::mount_recover`] does when asked.
    Damaged,
    /// No free block (after [`Fs::reclaim`], the device is full).
    Full,
    /// The key is outside the key space ([`tree::KEY_BITS`]).
    Key,
    /// The device is too small, or the bitmap the caller gave does not cover it.
    Size,
    /// A staged chunk, an object or a snapshot that the operation names does not exist.
    Missing,
    /// A staged chunk's hash is not the one the caller expects.
    Mismatch,
    /// A snapshot is locked until a later time.
    Locked,
    /// Larger than the format allows (a chunk, a manifest, a label, an object's chunk count).
    TooLarge,
    /// A snapshot of that number exists.
    Exists,
    /// Not while a scrub is under way ([`Fs::scrub`]): a reclaim would free blocks it has yet to read.
    Busy,
    /// The two volumes do not belong together: the secondary names another primary, or a volume has no
    /// identity, or an identity given to format is not one.
    Foreign,
    /// The secondary mirrors a newer generation than the primary holds: replicating would step it back.
    Stale,
}

impl From<IoError> for FsError {
    fn from(e: IoError) -> Self {
        FsError::Io(e)
    }
}

/// The first 16 bytes of SHA-256: what a parent stores about a block.
pub fn sum(block: &[u8]) -> [u8; 16] {
    let d = Sha256::digest(block);
    let mut s = [0u8; 16];
    for (o, b) in s.iter_mut().zip(d.iter()) {
        *o = *b;
    }
    s
}

/// A pointer to a block: where it is (a second copy in `b`, or 0 for none) and what it must hash to. All zero
/// is "nothing here"; block 0 is a root slot and is never pointed at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ptr {
    pub a: u64,
    pub b: u64,
    pub sum: [u8; 16],
}

impl Ptr {
    pub const NONE: Ptr = Ptr { a: 0, b: 0, sum: [0; 16] };
    pub const BYTES: usize = 32;

    pub fn is_none(&self) -> bool {
        self.a == 0
    }

    pub fn put(&self, out: &mut [u8]) {
        for (o, b) in out.iter_mut().zip(self.a.to_le_bytes().iter().chain(self.b.to_le_bytes().iter()).chain(self.sum.iter())) {
            *o = *b;
        }
    }

    pub fn get(b: &[u8]) -> Ptr {
        let word = |at: usize| {
            let mut w = [0u8; 8];
            for (o, x) in w.iter_mut().zip(b.iter().skip(at)) {
                *o = *x;
            }
            u64::from_le_bytes(w)
        };
        let mut sum = [0u8; 16];
        for (o, x) in sum.iter_mut().zip(b.iter().skip(16)) {
            *o = *x;
        }
        Ptr { a: word(0), b: word(8), sum }
    }
}

/// Which blocks may not be written: one bit per block of the device, in memory the caller gives.
pub struct Space<'m> {
    bits: &'m mut [u64],
    blocks: u64,
    /// Where the next search starts.
    next: u64,
    /// While an operation runs ([`Fs::run`]): the runs of blocks it took, to give back if it is undone.
    undo: [(u64, u64); UNDO],
    undo_len: usize,
    logging: bool,
    /// The undo log overflowed: the operation cannot be undone exactly.
    undo_lost: bool,
    /// The bitmap was rebuilt (cleared) during the operation.
    cleared: bool,
    next_at_start: u64,
    fresh_at_start: bool,
    /// The map is exactly what a survey of the current ring found, and nothing was taken since: a reclaim now
    /// would find nothing more.
    fresh: bool,
    /// What each transaction stopped naming, if the caller gave memory for it ([`Fs::keep_ledger`]).
    ledger: Option<ledger::Ledger<'m>>,
    /// The survey under way met a snapshot.
    saw_snapshot: bool,
}

/// Runs of blocks one operation may take and still be undone.
const UNDO: usize = 256;

impl<'m> Space<'m> {
    /// Words of bitmap a device of `blocks` blocks needs.
    pub fn words(blocks: u64) -> usize {
        usize::try_from(blocks.div_ceil(64)).unwrap_or(usize::MAX)
    }

    fn new(bits: &'m mut [u64], blocks: u64) -> Option<Self> {
        (bits.len() >= Self::words(blocks) && blocks > RING).then_some(Self { bits, blocks, next: RING, undo: [(0, 0); UNDO], undo_len: 0, logging: false, undo_lost: false, cleared: false, next_at_start: RING, fresh_at_start: false, fresh: false, ledger: None, saw_snapshot: false })
    }

    fn clear(&mut self) {
        self.cleared = true;
        self.fresh = false;
        self.saw_snapshot = false;
        self.bits.fill(0);
        // The ring is never handed out.
        for n in 0..RING {
            self.mark(n);
        }
        self.next = RING;
    }

    pub(crate) fn mark(&mut self, n: u64) {
        if n < self.blocks {
            if let Some(w) = usize::try_from(n / 64).ok().and_then(|i| self.bits.get_mut(i)) {
                *w |= 1 << (n % 64);
            }
        }
    }

    pub fn used(&self, n: u64) -> bool {
        n >= self.blocks || usize::try_from(n / 64).ok().and_then(|i| self.bits.get(i)).is_none_or(|w| w & (1 << (n % 64)) != 0)
    }

    /// `n` free blocks in a row, marked used: the first of them.
    pub(crate) fn take_run(&mut self, n: u64) -> Option<u64> {
        if n == 0 || n > self.blocks - RING {
            return None;
        }
        // From where the last search ended to the end, then from the start of the data area.
        for (from, to) in [(self.next, self.blocks), (RING, self.next.min(self.blocks))] {
            let mut run = 0u64;
            for b in from..to {
                if self.used(b) {
                    run = 0;
                    continue;
                }
                run += 1;
                if run == n {
                    let first = b + 1 - n;
                    for x in first..=b {
                        self.mark(x);
                    }
                    self.fresh = false;
                    self.log(first, n);
                    self.note(first, n, 0);
                    self.next = b + 1;
                    return Some(first);
                }
            }
        }
        None
    }

    /// A free block, marked used.
    fn take(&mut self) -> Option<u64> {
        for step in 0..self.blocks {
            let n = RING + (self.next - RING + step) % (self.blocks - RING);
            if !self.used(n) {
                self.mark(n);
                self.fresh = false;
                self.log(n, 1);
                self.note(n, 1, 0);
                self.next = n + 1;
                return Some(n);
            }
        }
        None
    }

    /// Tell the ledger (if any) that a run was taken (`kind` 0), linked (+1) or unlinked (-1).
    pub(crate) fn note(&mut self, start: u64, len: u64, kind: i8) {
        if let Some(l) = self.ledger.as_mut() {
            l.push(start, len, kind);
        }
    }

    pub(crate) fn note_ptr(&mut self, p: Ptr, kind: i8) {
        if let Some(l) = self.ledger.as_mut() {
            l.push_ptr(p, kind);
        }
    }

    /// Tell the ledger that the value `e` under `key` was linked or unlinked, with all it names.
    pub(crate) fn follow<D: BlockDev>(&mut self, dev: &mut D, key: u64, e: Ptr, kind: i8) -> Result<(), FsError> {
        match self.ledger.as_mut() {
            Some(l) => l.follow(dev, key, e, kind),
            None => Ok(()),
        }
    }

    pub(crate) fn drop_subtree<D: BlockDev>(&mut self, dev: &mut D, p: Ptr, level: u32, prefix: u64) -> Result<(), FsError> {
        match self.ledger.as_mut() {
            Some(l) => l.drop_subtree(dev, p, level, prefix),
            None => Ok(()),
        }
    }

    /// The ledger is on and following changes.
    pub(crate) fn ledger_on(&self) -> bool {
        self.ledger.as_ref().is_some_and(ledger::Ledger::valid)
    }

    pub(crate) fn ledger_off(&mut self) {
        if let Some(l) = self.ledger.as_mut() {
            l.off();
        }
    }

    /// Dead runs the ledger holds until the ring moves on (0 without a ledger).
    pub fn ledger_waiting(&self) -> usize {
        self.ledger.as_ref().map_or(0, ledger::Ledger::waiting)
    }

    /// Whether the ledger is on (a reclaim may then free without walking).
    pub fn ledger_valid(&self) -> bool {
        self.ledger_on()
    }

    fn unmark(&mut self, n: u64) {
        if n >= RING && n < self.blocks {
            if let Some(w) = usize::try_from(n / 64).ok().and_then(|i| self.bits.get_mut(i)) {
                *w &= !(1 << (n % 64));
            }
        }
    }

    /// Record a run taken during an operation (merged with the last run when it continues it).
    fn log(&mut self, first: u64, n: u64) {
        if !self.logging {
            return;
        }
        if let Some(last) = self.undo_len.checked_sub(1).and_then(|i| self.undo.get_mut(i)) {
            if last.0 + last.1 == first {
                last.1 += n;
                return;
            }
        }
        match self.undo.get_mut(self.undo_len) {
            Some(slot) => {
                *slot = (first, n);
                self.undo_len += 1;
            }
            None => self.undo_lost = true,
        }
    }

    fn begin_op(&mut self) {
        if let Some(l) = self.ledger.as_mut() {
            l.begin_op();
        }
        (self.logging, self.undo_len, self.undo_lost, self.cleared, self.next_at_start, self.fresh_at_start) = (true, 0, false, false, self.next, self.fresh);
    }

    /// Give back what the operation took. False if that cannot be done exactly (the bitmap must be rebuilt).
    fn abort_op(&mut self) -> bool {
        self.logging = false;
        let exact = self.ledger.as_mut().is_none_or(ledger::Ledger::abort_op);
        if self.undo_lost || self.cleared || !exact {
            return false;
        }
        for i in 0..self.undo_len {
            let (first, n) = self.undo.get(i).copied().unwrap_or((0, 0));
            for b in first..first + n {
                self.unmark(b);
            }
        }
        self.next = self.next_at_start;
        self.fresh = self.fresh_at_start;
        true
    }

    fn end_op(&mut self) {
        self.logging = false;
        if let Some(l) = self.ledger.as_mut() {
            l.end_op();
        }
    }

    /// Blocks in use (the ring included).
    pub fn count(&self) -> u64 {
        self.bits.iter().map(|w| u64::from(w.count_ones())).sum()
    }
}

/// What a survey is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Goal {
    /// Opening a store: the newest whole root becomes the last commit. `strict`: it must also be the newest root
    /// the ring has (no silent step back, [`Fs::mount`]).
    Mount { strict: bool },
    /// Rebuilding the space map of an open store (a reclaim, or after an undo that could not be exact): the survey
    /// must find the store's own last commit, and the working tree is kept too.
    Check,
}

/// A survey in progress: read the ring, then mark every whole root's tree. It only reads, and what it has marked
/// stays marked, so when it needs a block the device does not have yet it stops there ([`IoError::Pending`]) and
/// carries on later from the same place. [`mark_tree`] does not walk a subtree it finished before, so the cache
/// need hold only the path being walked, not every tree.
#[derive(Clone, Copy, Debug)]
struct Survey {
    goal: Goal,
    started: bool,
    /// Ring slots read so far, and what each held.
    ring: usize,
    roots: [Option<Root>; RING as usize],
    /// Trees walked so far, and whether each was whole.
    tree: usize,
    whole: [bool; RING as usize],
}

impl Survey {
    const fn new(goal: Goal) -> Self {
        Self { goal, started: false, ring: 0, roots: [None; RING as usize], tree: 0, whole: [false; RING as usize] }
    }

    /// Carry the survey on as far as the device allows. Done: the newest whole root, and the newest root's
    /// generation (whole or not).
    fn step<D: BlockDev>(&mut self, dev: &mut D, space: &mut Space<'_>, node: &mut Block, working: Ptr, pinned: Ptr) -> Result<(Root, u64), FsError> {
        if !self.started {
            space.clear();
            self.started = true;
        }
        while let Some(slot) = self.roots.get_mut(self.ring) {
            let n = self.ring as u64;
            dev.read(n, node)?;
            *slot = Root::decode(node).filter(|r| r.blocks == dev.blocks() && Root::slot(r.generation) == n);
            self.ring += 1;
        }
        let mut scratch = [0u8; BLOCK];
        while let Some(r) = self.roots.get(self.tree).copied() {
            if let Some(r) = r {
                // A root counts only if its whole tree can be read: its blocks are then kept from reuse.
                // A block the device does not have yet is not damage: the survey waits for it.
                // A block that did not answer is not damage either: the survey fails and starts again at the next
                // run, rather than open an older root.
                let whole = match mark_tree(dev, node, &mut scratch, space, r.tree, tree::LEVELS - 1, 0) {
                    Err(FsError::Io(e @ (IoError::Pending | IoError::Unavailable))) => return Err(FsError::Io(e)),
                    r => r.is_ok(),
                };
                if let Some(w) = self.whole.get_mut(self.tree) {
                    *w = whole;
                }
            }
            self.tree += 1;
        }
        if self.goal == Goal::Check {
            // Blocks of the working tree that no commit names yet.
            mark_tree(dev, node, &mut scratch, space, working, tree::LEVELS - 1, 0)?;
            // A tree a replication pass is still reading, which may have left the ring.
            mark_tree(dev, node, &mut scratch, space, pinned, tree::LEVELS - 1, 0)?;
        }
        let newest = self.roots.iter().flatten().map(|r| r.generation).max().ok_or(FsError::NoRoot)?;
        let best = self.roots.iter().zip(self.whole).filter(|(_, w)| *w).filter_map(|(r, _)| *r).max_by_key(|r| r.generation).ok_or(FsError::NoRoot)?;
        Ok((best, newest))
    }
}

/// A mounted store.
pub struct Fs<'m, D: BlockDev> {
    pub(crate) dev: D,
    pub(crate) space: Space<'m>,
    /// One block of scratch for tree nodes.
    pub(crate) node: &'m mut Block,
    /// A second block of scratch, for records read while a tree node is in `node`.
    pub(crate) scratch: Block,
    /// The root as of the last commit, and the tree as changed since.
    pub(crate) committed: Root,
    /// The bitmap may name blocks no root names, or miss some: rebuild it before the next operation.
    needs_survey: bool,
    /// A survey under way: nothing else runs until it is done.
    survey: Option<Survey>,
    /// The newest root's generation as the opening survey found it.
    newest: u64,
    /// A scrub under way ([`Fs::scrub`]).
    pub(crate) scrubbing: Option<scrub::Scrub>,
    /// The running operation stopped in a step that keeps its progress (a scrub): [`Fs::run`] does not undo it.
    pub(crate) keep: bool,
    pub(crate) tree: Ptr,
    pub(crate) dirty: bool,
    /// The identity the next commit writes: the last commit's, unless replication advanced what it mirrors.
    pub(crate) id: Identity,
    /// The least generation the next commit takes (0: none). A restore raises it ([`replica::restore`]).
    pub(crate) floor: u64,
    /// A tree a stepped replication pass is reading ([`replica::Pass`]): kept by a reclaim like a root in the
    /// ring, so commits made between its steps cannot free it. `Ptr::NONE`: none.
    pub(crate) pinned: Ptr,
    /// The generation each slot of the ring holds, as far as this store knows (the last walk, and commits since).
    ring: [Option<u64>; RING as usize],
}

impl<'m, D: BlockDev> Fs<'m, D> {
    /// Write an empty store onto `dev`. Everything on it is lost.
    ///
    /// A test volume: its identity is all zero. A product volume is made by [`Fs::format_volume`].
    pub fn format(dev: &mut D) -> Result<(), FsError> {
        Self::format_id(dev, Identity::default())
    }

    /// Write an empty volume named `volume` (16 random bytes, never all zero) onto `dev`; a secondary names the
    /// `primary` it will hold a replica of. Everything on `dev` is lost.
    pub fn format_volume(dev: &mut D, volume: [u8; 16], primary: Option<[u8; 16]>) -> Result<(), FsError> {
        if volume == [0; 16] || primary == Some([0; 16]) || primary == Some(volume) {
            return Err(FsError::Foreign);
        }
        Self::format_id(dev, Identity { volume, primary: primary.unwrap_or([0; 16]), mirrors: 0 })
    }

    fn format_id(dev: &mut D, id: Identity) -> Result<(), FsError> {
        let blocks = dev.blocks();
        if blocks <= RING + 2 {
            return Err(FsError::Size);
        }
        let zero = [0u8; BLOCK];
        for n in 0..RING {
            dev.write(n, &zero)?;
        }
        dev.flush()?;
        let mut b = [0u8; BLOCK];
        Root { generation: 1, tree: Ptr::NONE, blocks, id }.encode(&mut b);
        dev.write(Root::slot(1), &b)?;
        dev.flush()?;
        Ok(())
    }

    /// Open the state of the last commit on `dev`. `bitmap` must hold [`Space::words`] words for the device.
    ///
    /// A root that was torn by a loss of power is not a commit, and the one before it is opened: that is the
    /// normal case after a crash. But if the newest *whole* root names something that cannot be read (damage,
    /// or a drive that lost what it had confirmed), this fails with [`FsError::Damaged`]: an owner is never
    /// moved back to an older state without being told. [`Fs::mount_recover`] is the explicit way back.
    pub fn mount(dev: D, bitmap: &'m mut [u64], node: &'m mut Block) -> Result<Self, FsError> {
        let (fs, newest) = Self::mount_recover(dev, bitmap, node)?;
        if fs.committed.generation == newest {
            Ok(fs)
        } else {
            Err(FsError::Damaged)
        }
    }

    /// Open the newest state on `dev` that is whole, and say which generation the newest root claimed. The two
    /// differ when the newest root's tree is damaged; the caller then decides what to tell the owner.
    pub fn mount_recover(dev: D, bitmap: &'m mut [u64], node: &'m mut Block) -> Result<(Self, u64), FsError> {
        let mut fs = Self::open(dev, bitmap, node, false)?;
        fs.step_survey()?;
        let newest = fs.newest;
        Ok((fs, newest))
    }

    /// Open a store for an event loop: nothing is read yet. The survey that [`Fs::mount`] does at once is done
    /// here by the first runs ([`Fs::run`]), which answer [`IoError::Pending`] until the device has given every
    /// block it needs; it keeps its progress between runs, so a cache much smaller than the trees will do. Until
    /// it is done the store has no generation (0). The same rule as [`Fs::mount`]: a damaged newest root is
    /// [`FsError::Damaged`], from every run.
    pub fn attach(dev: D, bitmap: &'m mut [u64], node: &'m mut Block) -> Result<Self, FsError> {
        Self::open(dev, bitmap, node, true)
    }

    fn open(dev: D, bitmap: &'m mut [u64], node: &'m mut Block, strict: bool) -> Result<Self, FsError> {
        let blocks = dev.blocks();
        let space = Space::new(bitmap, blocks).ok_or(FsError::Size)?;
        let none = Root { generation: 0, tree: Ptr::NONE, blocks, id: Identity::default() };
        Ok(Self { dev, space, node, scratch: [0u8; BLOCK], committed: none, needs_survey: false, survey: Some(Survey::new(Goal::Mount { strict })), newest: 0, scrubbing: None, keep: false, tree: Ptr::NONE, dirty: false, id: Identity::default(), floor: 0, pinned: Ptr::NONE, ring: [None; RING as usize] })
    }

    /// Carry the survey under way (if any) on as far as the device allows, and apply its result when it is done.
    /// A survey that ends in an error starts again from nothing at the next run, and ends the same way.
    fn step_survey(&mut self) -> Result<(), FsError> {
        let Some(mut sv) = self.survey else {
            return Ok(());
        };
        match sv.step(&mut self.dev, &mut self.space, self.node, self.tree, self.pinned) {
            Err(FsError::Io(IoError::Pending)) => {
                self.survey = Some(sv);
                Err(FsError::Io(IoError::Pending))
            }
            Err(e) => {
                self.survey = Some(Survey::new(sv.goal));
                Err(e)
            }
            Ok((best, newest)) => {
                let ok = match sv.goal {
                    Goal::Mount { strict } => {
                        (self.committed, self.tree, self.newest, self.id) = (best, best.tree, newest, best.id);
                        !strict || best.generation == newest
                    }
                    // The state this store is at must still be readable from the device.
                    Goal::Check => best.generation == self.committed.generation && best.tree == self.committed.tree,
                };
                if !ok {
                    self.survey = Some(Survey::new(sv.goal));
                    return Err(FsError::Damaged);
                }
                self.survey = None;
                self.space.fresh = true;
                for (r, slot) in sv.roots.iter().zip(self.ring.iter_mut()) {
                    *slot = r.map(|r| r.generation);
                }
                let (ring_min, pinned, shared) = (self.ring_min(), !self.pinned.is_none(), self.space.saw_snapshot);
                if let Some(mut l) = self.space.ledger.take() {
                    let space = &self.space;
                    l.after_walk(self.committed.generation, ring_min, shared, pinned, &|start, n| (start..start.saturating_add(n)).all(|b| space.used(b)));
                    self.space.ledger = Some(l);
                }
                // A scrub under way read the ring before this survey: the roots it holds may have left the ring and
                // their blocks may be free now. It starts again.
                if self.scrubbing.is_some() {
                    self.scrubbing = Some(scrub::Scrub::new());
                }
                Ok(())
            }
        }
    }

    /// Run `op` as one undoable step: either it completes, or (if it needed a block the device does not have yet,
    /// [`IoError::Pending`]) everything it changed in memory is undone and the device forgets the requests it
    /// queued, and the caller runs it again after the device has what it asked for. This is the engine's side of
    /// the kernel's event loop (`docs/storage/kernel-interface-requirements.md`, section 4): the engine never
    /// waits for the device.
    ///
    /// An operation is undone exactly: the tree, the last commit, the blocks it took and the requests it queued.
    /// If it rebuilt the space map before it was undone (an overflowed undo log), the map is rebuilt first thing on
    /// the next run. A reclaim is the exception that is not undone: its commit stands and its survey resumes.
    pub fn run<R>(&mut self, mut op: impl FnMut(&mut Self) -> Result<R, FsError>) -> Result<R, FsError> {
        if self.needs_survey {
            self.survey = Some(Survey::new(Goal::Check));
            self.needs_survey = false;
        }
        // A survey under way comes first; it only reads, so a run that stops in it has nothing to undo.
        self.step_survey()?;
        let (tree, dirty, committed, id) = (self.tree, self.dirty, self.committed, self.id);
        let cp = self.dev.checkpoint();
        self.space.begin_op();
        self.keep = false;
        match op(self) {
            // The operation stopped in a survey it started (a reclaim, after its commit): what it did before is
            // kept and the survey carries on at the next run; run again, the operation finds it under way.
            Err(FsError::Io(IoError::Pending)) if self.survey.is_some() || core::mem::take(&mut self.keep) => {
                self.space.end_op();
                Err(FsError::Io(IoError::Pending))
            }
            Err(FsError::Io(IoError::Pending)) => {
                (self.tree, self.dirty, self.committed, self.id) = (tree, dirty, committed, id);
                self.dev.rollback(cp);
                if !self.space.abort_op() {
                    self.needs_survey = true;
                }
                Err(FsError::Io(IoError::Pending))
            }
            other => {
                self.space.end_op();
                other
            }
        }
    }

    /// The device, for the event loop that serves it between operations.
    pub fn dev_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    /// The generation of the last commit.
    pub fn generation(&self) -> u64 {
        self.committed.generation
    }

    /// The volume's identity as of the last commit.
    pub fn identity(&self) -> Identity {
        self.committed.id
    }

    /// The block stored under `key`, if any.
    pub fn get(&mut self, key: u64, out: &mut Block) -> Result<bool, FsError> {
        raw_key(key)?;
        let p = tree::lookup(&mut self.dev, self.node, self.tree, key)?;
        if p.is_none() {
            return Ok(false);
        }
        read_checked(&mut self.dev, p, out)?;
        Ok(true)
    }

    /// Store `data` under `key` (a key of the raw block table: below 2^40). It is part of the next commit, not
    /// of the device's state before it.
    pub fn put(&mut self, key: u64, data: &Block) -> Result<(), FsError> {
        raw_key(key)?;
        let n = self.space.take().ok_or(FsError::Full)?;
        self.dev.write(n, data)?;
        let p = Ptr { a: n, b: 0, sum: sum(data) };
        self.set(key, p)
    }

    /// Remove `key`. Its block stays untouched on the device until no root in the ring names it.
    pub fn delete(&mut self, key: u64) -> Result<(), FsError> {
        raw_key(key)?;
        self.set(key, Ptr::NONE)
    }

    pub(crate) fn set(&mut self, key: u64, p: Ptr) -> Result<(), FsError> {
        let r = self.set_inner(key, p);
        if r.is_err() {
            // Half a change: the ledger may hold events the tree does not. (An undone run puts it back.)
            self.space.ledger_off();
        }
        r
    }

    fn set_inner(&mut self, key: u64, p: Ptr) -> Result<(), FsError> {
        if self.space.ledger_on() {
            // The value replaced, and the new one, with everything each names.
            let old = tree::lookup(&mut self.dev, self.node, self.tree, key)?;
            self.space.follow(&mut self.dev, key, old, -1)?;
            self.space.follow(&mut self.dev, key, p, 1)?;
        }
        self.tree = tree::update(&mut self.dev, self.node, &mut self.space, self.tree, key, p)?;
        self.dirty = true;
        Ok(())
    }

    /// Make everything since the last commit the device's state: flush what the new root names, write the
    /// root into the next slot of the ring, flush again. If power is lost before the second flush returns,
    /// the device holds either this commit or the one before it.
    pub fn commit(&mut self) -> Result<(), FsError> {
        if !self.dirty {
            return Ok(());
        }
        self.dev.flush()?;
        let next = Root { generation: (self.committed.generation + 1).max(self.floor), tree: self.tree, blocks: self.committed.blocks, id: self.id };
        next.encode(self.node);
        self.dev.write(Root::slot(next.generation), self.node)?;
        self.dev.flush_commit(next.generation)?;
        self.committed = next;
        self.dirty = false;
        self.floor = 0;
        if let Some(r) = usize::try_from(Root::slot(next.generation)).ok().and_then(|i| self.ring.get_mut(i)) {
            *r = Some(next.generation);
        }
        if let Some(l) = self.space.ledger.as_mut() {
            l.seal(next.generation);
        }
        // A root left the ring: a reclaim may now find more.
        self.space.fresh = false;
        Ok(())
    }

    /// Find the blocks no root in the ring names any more and make them free. Only after a commit: changes not
    /// yet committed would be lost from the bitmap.
    pub fn reclaim(&mut self) -> Result<(), FsError> {
        if self.scrubbing.is_some() {
            return Err(FsError::Busy);
        }
        if self.dirty {
            self.commit()?;
        }
        if self.survey.is_none() {
            if self.release_dead() {
                return Ok(());
            }
            if self.space.fresh {
                // Nothing changed since the last survey: it would find the same.
                return Ok(());
            }
            self.survey = Some(Survey::new(Goal::Check));
        }
        // Damaged if the state this store is at can no longer be read from the device.
        self.step_survey()
    }

    pub fn space(&self) -> &Space<'m> {
        &self.space
    }

    /// Keep an allocation ledger in the memory given: what each transaction stops naming
    /// ([`ledger`], `docs/storage/allocation-at-scale.md`), so a reclaim frees it without walking every tree.
    /// `events` holds what one commit (or a few, between reclaims) links and unlinks; `dead` what waits for the
    /// ring; `scratch` three blocks for reading what values name. Too little of either only means more walks.
    /// It is on from the next walk (the first reclaim after this walks).
    pub fn keep_ledger(&mut self, events: &'m mut [ledger::Event], dead: &'m mut [ledger::Dead], scratch: &'m mut [Block; 3]) {
        self.space.ledger = Some(ledger::Ledger::new(events, dead, scratch));
        self.space.fresh = false;
    }

    /// The oldest generation a root in the ring still has.
    fn ring_min(&self) -> u64 {
        self.ring.iter().flatten().copied().min().unwrap_or(0)
    }

    /// Free what the ledger holds dead and the ring no longer names, if the ledger may stand in for a walk.
    fn release_dead(&mut self) -> bool {
        let (ring_min, pinned) = (self.ring_min(), !self.pinned.is_none());
        let Some(mut l) = self.space.ledger.take() else {
            return false;
        };
        let ok = l.usable(ring_min, pinned);
        if ok {
            l.release(ring_min, &mut |start, n| {
                for b in start..start.saturating_add(n) {
                    self.space.unmark(b);
                }
            });
        }
        self.space.ledger = Some(l);
        ok
    }

    /// Give the device back (for a test that then cuts its power).
    pub fn into_dev(self) -> D {
        self.dev
    }
}

/// The raw block table is keys below 2^40; the other tables are the object layer's ([`object`]).
fn raw_key(key: u64) -> Result<(), FsError> {
    if key >> object::TABLE_SHIFT == 0 {
        Ok(())
    } else {
        Err(FsError::Key)
    }
}

/// Mark everything the tree under `p` names, and what its records name: tree nodes (both copies), data blocks,
/// the extents of object records and staged chunks, and the whole tree of every snapshot. A node already marked
/// was walked in full before (blocks are never rewritten), so it is not walked again: shared subtrees and nested
/// snapshots cost one walk. A node is marked only after its subtree has been walked without error, so a subtree
/// that failed once is walked, and fails, again.
#[allow(clippy::too_many_arguments)]
pub(crate) fn mark_tree<D: BlockDev>(dev: &mut D, node: &mut Block, scratch: &mut Block, space: &mut Space<'_>, p: Ptr, level: u32, prefix: u64) -> Result<(), FsError> {
    if p.is_none() || space.used(p.a) {
        return Ok(());
    }
    read_checked(dev, p, node)?;
    for i in 0..tree::FANOUT {
        let e = tree::entry(node, i);
        if e.is_none() {
            continue;
        }
        let k = (prefix << tree::BITS) | i as u64;
        if level > 0 {
            mark_tree(dev, node, scratch, space, e, level - 1, k)?;
            tree::reread(dev, p, node)?;
            continue;
        }
        if !space.used(e.a) {
            match k >> object::TABLE_SHIFT {
                object::OBJECTS | object::STAGED => {
                    read_checked(dev, e, scratch)?;
                    let mut mark = |x: object::Extent| {
                        for b in x.start..x.start.saturating_add(u64::from(x.blocks)) {
                            space.mark(b);
                        }
                    };
                    match object::listed(scratch) {
                        // A large object: its extent lists (read into `node`, which is read again after).
                        Some(n) => {
                            for j in 0..object::lists(n) {
                                let l = object::list_ptr(scratch, j);
                                read_checked(dev, l, node)?;
                                for k in 0..object::list_len(n, j) {
                                    mark(object::list_extent(node, k)?);
                                }
                                mark(object::Extent { start: l.a, blocks: 1, hash: [0; 32] });
                                if l.b != 0 {
                                    mark(object::Extent { start: l.b, blocks: 1, hash: [0; 32] });
                                }
                            }
                            tree::reread(dev, p, node)?;
                        }
                        None => object::each_extent(scratch, &mut mark)?,
                    }
                }
                object::SNAPSHOTS => {
                    space.saw_snapshot = true;
                    read_checked(dev, e, scratch)?;
                    let top = object::snapshot_tree(scratch)?;
                    mark_tree(dev, node, scratch, space, top, tree::LEVELS - 1, 0)?;
                    tree::reread(dev, p, node)?;
                }
                _ => {}
            }
        }
        space.mark(e.a);
        if e.b != 0 {
            space.mark(e.b);
        }
    }
    space.mark(p.a);
    if p.b != 0 {
        space.mark(p.b);
    }
    Ok(())
}

/// Write `b` to two free blocks: the pointer to it.
pub(crate) fn write_meta<D: BlockDev>(dev: &mut D, space: &mut Space<'_>, b: &Block) -> Result<Ptr, FsError> {
    let (a, c) = (space.take().ok_or(FsError::Full)?, space.take().ok_or(FsError::Full)?);
    dev.write(a, b)?;
    dev.write(c, b)?;
    Ok(Ptr { a, b: c, sum: sum(b) })
}

/// Read the block `p` names into `out`, from whichever copy matches its sum.
///
/// [`FsError::Corrupt`] only when every copy is known bad: the medium says it cannot be read
/// ([`IoError::Device`]), or it reads with the wrong sum. If neither copy is good and one did not answer
/// ([`IoError::Unavailable`]), the answer is that: the block may read when asked again, so it is not damage
/// (spec section 6). Not read yet ([`IoError::Pending`]) is not corrupt either: the operation waits for it
/// ([`Fs::run`]).
pub(crate) fn read_checked<D: BlockDev>(dev: &mut D, p: Ptr, out: &mut Block) -> Result<(), FsError> {
    let mut unanswered = false;
    for n in [p.a, p.b] {
        if n == 0 {
            continue;
        }
        match dev.read(n, out) {
            Ok(()) if sum(out) == p.sum => return Ok(()),
            Err(IoError::Pending) => return Err(FsError::Io(IoError::Pending)),
            Err(IoError::Unavailable) => unanswered = true,
            _ => {}
        }
    }
    Err(if unanswered { FsError::Io(IoError::Unavailable) } else { FsError::Corrupt })
}
