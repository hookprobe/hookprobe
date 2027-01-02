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
pub mod map;
pub mod object;
pub mod quota;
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
    /// The running operation will read block `n` soon, and nothing it reads first decides that: a device that
    /// fetches blocks for an event loop may fetch it with the block the operation stops at, so one round brings
    /// both ([`sansio::CacheDev`]). A hint only: it reads nothing and changes nothing. Default: nothing.
    fn want(&mut self, n: u64) {
        let _ = n;
    }
    /// Copy block `n` into `out` if the device has it at hand, with no device read: whether it did. For looking
    /// ahead only where it costs nothing ([`sansio::CacheDev`] answers from its cache). Default: never.
    fn peek(&mut self, n: u64, out: &mut Block) -> bool {
        let _ = (n, out);
        false
    }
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
    fn want(&mut self, n: u64) {
        (**self).want(n)
    }
    fn peek(&mut self, n: u64, out: &mut Block) -> bool {
        (**self).peek(n, out)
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

/// The domain of a data block's sum: a raw block a client stored (ADR 0081 suite 1: SHA-256 with leaf and node
/// hashing separated as in RFC 9162; data is the leaf).
pub const DATA: u8 = 0x00;
/// The domain of a metadata block's sum: tree nodes, records, extent lists, map blocks (RFC 9162's node).
pub const META: u8 = 0x01;
/// The domain of a root's own sum.
pub const ROOT: u8 = 0x02;

/// The first 16 bytes of SHA-256 over the domain byte and the block: what a parent stores about a block. A data
/// block can never pass for metadata with the same sum, nor the other way.
pub fn sum_in(domain: u8, block: &[u8]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update([domain]);
    h.update(block);
    let d = h.finalize();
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

    /// The domain of the sum this pointer holds. Metadata is always stored twice and data once (spec principle 4),
    /// so the copies say which: a pointer with a second copy names metadata.
    pub fn domain(&self) -> u8 {
        if self.b != 0 {
            META
        } else {
            DATA
        }
    }

    /// Whether `block` is what this pointer names.
    pub fn matches(&self, block: &[u8]) -> bool {
        sum_in(self.domain(), block) == self.sum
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
    /// Blocks not in use, kept with the bitmap.
    free: u64,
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
    /// No block above this one is free: where the search for one block starts, going down. Metadata is taken from
    /// the top of the volume and chunks from the bottom ([`Space::take`]).
    top: u64,
    top_at_start: u64,
    fresh_at_start: bool,
    /// The map is exactly what a survey of the current ring found, and nothing was taken since: a reclaim now
    /// would find nothing more.
    fresh: bool,
    /// What each transaction stopped naming, if the caller gave memory for it ([`Fs::keep_ledger`]).
    ledger: Option<ledger::Ledger<'m>>,
    /// The survey under way met a snapshot.
    saw_snapshot: bool,
    /// One bit per map leaf whose blocks changed since the map was last written ([`map`]); empty when no map is
    /// kept.
    dirty: &'m mut [u64],
    /// Leaves the running operation wrote: dirty again if it is undone.
    written: &'m mut [u64],
    /// A survey is marking: what it marks does not make leaves dirty (a walk only frees what the map holds).
    quiet: bool,
    /// Something was taken or freed since the store was opened.
    touched: bool,
    /// The numbers of each namespace's blocks, if the caller gave memory for them ([`Fs::keep_use`]).
    pub(crate) usage: Option<&'m mut quota::Usage>,
    /// The survey under way counts: 0 not here, 1 in the current tree, 2 in a snapshot's ([`quota`]).
    counting: u8,
    /// The survey under way is to count (the current tree first).
    count_want: bool,
}

/// Runs of blocks one operation may take and still be undone.
const UNDO: usize = 256;

impl<'m> Space<'m> {
    /// Words of bitmap a device of `blocks` blocks needs.
    pub fn words(blocks: u64) -> usize {
        usize::try_from(blocks.div_ceil(64)).unwrap_or(usize::MAX)
    }

    fn new(bits: &'m mut [u64], blocks: u64) -> Option<Self> {
        (bits.len() >= Self::words(blocks) && blocks > RING).then(|| Self { free: Self::count_free(bits, blocks), bits, blocks, next: RING, top: blocks - 1, top_at_start: blocks - 1, undo: [(0, 0); UNDO], undo_len: 0, logging: false, undo_lost: false, cleared: false, next_at_start: RING, fresh_at_start: false, fresh: false, ledger: None, saw_snapshot: false, dirty: Default::default(), written: Default::default(), quiet: false, touched: false, usage: None, counting: 0, count_want: false })
    }

    fn clear(&mut self) {
        self.cleared = true;
        self.fresh = false;
        self.saw_snapshot = false;
        self.bits.fill(0);
        self.free = self.blocks;
        // The ring is never handed out.
        for n in 0..RING {
            self.mark(n);
        }
        self.next = RING;
        self.top = self.blocks - 1;
    }

    pub(crate) fn mark(&mut self, n: u64) {
        if n < self.blocks {
            if let Some(w) = usize::try_from(n / 64).ok().and_then(|i| self.bits.get_mut(i)) {
                self.free = self.free.saturating_sub(u64::from(*w & (1 << (n % 64)) == 0));
                *w |= 1 << (n % 64);
            }
            self.changed(n);
        }
    }

    /// Block `n` changed: its map leaf must be written again, unless a survey is marking.
    fn changed(&mut self, n: u64) {
        if self.quiet {
            return;
        }
        self.touched = true;
        let leaf = n / map::LEAF_BLOCKS;
        if let Some(w) = usize::try_from(leaf / 64).ok().and_then(|i| self.dirty.get_mut(i)) {
            *w |= 1 << (leaf % 64);
        }
    }

    pub(crate) fn blocks(&self) -> u64 {
        self.blocks
    }

    /// Whether a leaf in `lo..hi` is dirty.
    pub(crate) fn dirty_in(&self, lo: u64, hi: u64) -> bool {
        let mut i = lo;
        while i < hi {
            let w = usize::try_from(i / 64).ok().and_then(|k| self.dirty.get(k)).copied().unwrap_or(0);
            if i.is_multiple_of(64) && i + 64 <= hi {
                if w != 0 {
                    return true;
                }
                i += 64;
                continue;
            }
            if w & (1 << (i % 64)) != 0 {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Leaf `i` is being written: not dirty, and dirty again if the operation is undone.
    pub(crate) fn clean_leaf(&mut self, i: u64) {
        let (k, bit) = (usize::try_from(i / 64).unwrap_or(usize::MAX), 1u64 << (i % 64));
        if let Some(w) = self.dirty.get_mut(k) {
            *w &= !bit;
        }
        if let Some(w) = self.written.get_mut(k) {
            *w |= bit;
        }
    }

    /// The bits of leaf `i` into `out`: false if every block it covers is free.
    pub(crate) fn leaf_image(&self, i: u64, out: &mut Block) -> bool {
        let from = usize::try_from(i).unwrap_or(usize::MAX).saturating_mul(map::LEAF_WORDS);
        let mut any = false;
        for (k, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let w = self.bits.get(from.saturating_add(k)).copied().unwrap_or(0);
            any |= w != 0;
            *chunk = w.to_le_bytes();
        }
        any
    }

    /// Add the bits of leaf `i` from `b` (a mount from the map).
    pub(crate) fn or_leaf(&mut self, i: u64, b: &Block) {
        let from = usize::try_from(i).unwrap_or(usize::MAX).saturating_mul(map::LEAF_WORDS);
        let words = Self::words(self.blocks);
        for (k, chunk) in b.as_chunks::<8>().0.iter().enumerate() {
            let at = from.saturating_add(k);
            if at >= words {
                break;
            }
            if let Some(w) = self.bits.get_mut(at) {
                // Bits past the end of the device stay clear.
                let past = if at + 1 == words && !self.blocks.is_multiple_of(64) { !((1u64 << (self.blocks % 64)) - 1) } else { 0 };
                let new = u64::from_le_bytes(*chunk) & !*w & !past;
                self.free = self.free.saturating_sub(u64::from(new.count_ones()));
                *w |= new;
            }
        }
    }

    fn count_free(bits: &[u64], blocks: u64) -> u64 {
        blocks.saturating_sub(bits.iter().take(Self::words(blocks)).map(|w| u64::from(w.count_ones())).sum())
    }

    /// Blocks not in use.
    pub fn free(&self) -> u64 {
        self.free
    }

    /// Blocks a chunk does not take ([`Space::take_run`]): 1/64 of a small volume, 8 MiB from 512 MiB on, 1/1024
    /// from 8 GiB on (2 GiB of 2 TiB). Deletes and commits write new blocks before any are given back, so a
    /// volume filled to the last block could not even be emptied (seen 2026-12-28: every delete answered `Full`
    /// until a restart). With snapshots only a walk gives those blocks back, so this is also how many deletes a
    /// full volume takes from one walk to the next.
    pub fn reserve(blocks: u64) -> u64 {
        (blocks / 64).min(2048).max(blocks / 1024)
    }

    /// The leaves an undone operation wrote are dirty again.
    fn map_abort(&mut self) {
        for (d, w) in self.dirty.iter_mut().zip(self.written.iter_mut()) {
            *d |= core::mem::take(w);
        }
    }

    pub fn used(&self, n: u64) -> bool {
        n >= self.blocks || usize::try_from(n / 64).ok().and_then(|i| self.bits.get(i)).is_none_or(|w| w & (1 << (n % 64)) != 0)
    }

    /// `n` free blocks in a row, marked used: the first of them.
    pub(crate) fn take_run(&mut self, n: u64) -> Option<u64> {
        if self.free < n.saturating_add(Self::reserve(self.blocks)) {
            return None;
        }
        self.take_run_as(n, false)
    }

    /// Two free blocks in a row from where chunks are taken, for the two copies of one metadata block
    /// ([`write_kept`]): the first of them. The ledger is told of two blocks, not of a run of two, since that is
    /// how it is told of them again when the pointer is linked and unlinked.
    pub(crate) fn take_pair(&mut self) -> Option<u64> {
        self.take_run_as(2, true)
    }

    fn take_run_as(&mut self, n: u64, singly: bool) -> Option<u64> {
        if n == 0 || n > self.blocks - RING {
            return None;
        }
        // From where the last search ended to the end, then from the start of the data area.
        let first = self.find_run(n, self.next, self.blocks).or_else(|| self.find_run(n, RING, self.next.min(self.blocks)))?;
        for x in first..first + n {
            self.mark(x);
        }
        self.fresh = false;
        self.log(first, n);
        if singly {
            for x in first..first + n {
                self.note(x, 1, 0);
            }
        } else {
            self.note(first, n, 0);
        }
        self.next = first + n;
        Some(first)
    }

    /// The first run of `n` free blocks that lies within `from..to`.
    ///
    /// It goes by words of the bitmap where it can: a word wholly in use is stepped over, and so is a wholly free
    /// one while the run is still more than a word short. On a nearly full volume that is what the search meets,
    /// and block by block a 2 TiB volume (537 million blocks) took seconds for one chunk.
    fn find_run(&self, n: u64, from: u64, to: u64) -> Option<u64> {
        let (mut run, mut b) = (0u64, from);
        while b < to {
            if b % 64 == 0 && b + 64 <= to {
                match usize::try_from(b / 64).ok().and_then(|i| self.bits.get(i)) {
                    Some(&u64::MAX) => {
                        (run, b) = (0, b + 64);
                        continue;
                    }
                    Some(0) if run + 64 < n => {
                        (run, b) = (run + 64, b + 64);
                        continue;
                    }
                    _ => {}
                }
            }
            run = if self.used(b) { 0 } else { run + 1 };
            if run == n {
                return Some(b + 1 - n);
            }
            b += 1;
        }
        None
    }

    /// A free block, marked used. Single blocks are metadata (tree nodes, records, map leaves), rewritten at every
    /// commit; chunks are runs ([`Space::take_run`]). Metadata is taken from the top of the volume downwards and
    /// chunks from the bottom upwards, so the holes metadata leaves behind do not cut the space chunks need into
    /// pieces too small for a chunk. (Sharing one search position, a volume of 64-block chunks answered `Full` at
    /// half its size: no free run was longer than 52 blocks.)
    fn take(&mut self) -> Option<u64> {
        // The highest free block: none is free above `top` (a block freed above it raises it, [`Space::unmark`]).
        let mut n = self.top.min(self.blocks - 1);
        while n >= RING {
            // A whole word in use: skip it.
            if n % 64 == 63 && n >= RING + 64 && usize::try_from(n / 64).ok().and_then(|i| self.bits.get(i)).is_some_and(|w| *w == u64::MAX) {
                n -= 64;
                continue;
            }
            if !self.used(n) {
                self.mark(n);
                self.fresh = false;
                self.log(n, 1);
                self.note(n, 1, 0);
                self.top = n.saturating_sub(1).max(RING);
                return Some(n);
            }
            n -= 1;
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

    /// Dead run `i` of the ledger's list.
    pub(crate) fn dead_at(&self, i: usize) -> Option<(u64, u32, u64)> {
        self.ledger.as_ref().and_then(|l| l.dead_at(i))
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
                self.free += u64::from(*w & (1 << (n % 64)) != 0);
                *w &= !(1 << (n % 64));
            }
            self.top = self.top.max(n);
            self.changed(n);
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
        self.top_at_start = self.top;
        self.written.fill(0);
    }

    /// Give back what the operation took. False if that cannot be done exactly (the bitmap must be rebuilt).
    fn abort_op(&mut self) -> bool {
        self.logging = false;
        self.map_abort();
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
        self.top = self.top_at_start;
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
        self.blocks.saturating_sub(self.free)
    }
}

/// What a survey is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Goal {
    /// Opening a store: the newest whole root becomes the last commit. `strict`: it must also be the newest root
    /// the ring has (no silent step back, [`Fs::mount`]). `map`: the newest root's allocation map may stand in for
    /// the walk ([`map`]); not on a recovery mount.
    Mount { strict: bool, map: bool },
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
    /// The next map leaf to read, on a mount from the map.
    map_next: u64,
    /// The map could not be read: the survey walks.
    no_map: bool,
    /// Done from the map, without a walk.
    from_map: bool,
}

impl Survey {
    const fn new(goal: Goal) -> Self {
        Self { goal, started: false, ring: 0, roots: [None; RING as usize], tree: 0, whole: [false; RING as usize], map_next: 0, no_map: false, from_map: false }
    }

    /// Carry the survey on as far as the device allows. Done: the newest whole root, and the newest root's
    /// generation (whole or not).
    #[allow(clippy::too_many_arguments)]
    fn step<D: BlockDev>(&mut self, dev: &mut D, space: &mut Space<'_>, node: &mut Block, working: Ptr, held: &[tree::Change], path: &[u64], pinned: Ptr) -> Result<(Root, u64), FsError> {
        if !self.started {
            space.clear();
            if let Some(u) = space.usage.as_deref_mut() {
                (u.walk_live, u.walk_all) = ([0; 256], [0; 256]);
            }
            self.started = true;
        }
        while let Some(slot) = self.roots.get_mut(self.ring) {
            let n = self.ring as u64;
            dev.read(n, node)?;
            *slot = Root::decode(node).filter(|r| r.blocks == dev.blocks() && Root::slot(r.generation) == n);
            self.ring += 1;
        }
        let mut scratch = [0u8; BLOCK];
        if let (Goal::Mount { map: true, .. }, false) = (self.goal, self.no_map) {
            let newest = self.roots.iter().flatten().max_by_key(|r| r.generation).copied();
            if let Some(r) = newest.filter(|r| !r.map.is_none()) {
                let height = map::height(dev.blocks());
                match map::load(dev, node, &mut scratch, space, r.map, height, 0, &mut self.map_next) {
                    Ok(()) => {
                        // The dead list's own blocks.
                        mark_dead(dev, node, space, r.dead)?;
                        self.from_map = true;
                        return Ok((r, r.generation));
                    }
                    Err(FsError::Io(e @ (IoError::Pending | IoError::Unavailable))) => return Err(FsError::Io(e)),
                    // No good copy of a map block: the map is derived state, so the mount walks.
                    Err(_) => {
                        self.no_map = true;
                        space.clear();
                    }
                }
            }
        }
        if space.count_want {
            // The current tree first, counting: what it names is live, what only its snapshots name is held. A
            // block it shares with another root of the ring is then marked already when that root is walked, and
            // what only another root of the ring names is not counted. Walked before, it is one read.
            space.counting = 1;
            let r = mark_tree(dev, node, &mut scratch, space, working, tree::LEVELS - 1, 0);
            space.counting = 0;
            r?;
        }
        let height = map::height(dev.blocks());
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
                // The root's allocation map and dead list are its blocks too.
                map::mark(dev, node, space, r.map, height)?;
                mark_dead(dev, node, space, r.dead)?;
            }
            self.tree += 1;
        }
        if self.goal == Goal::Check {
            // Blocks of the working tree that no commit names yet.
            mark_tree(dev, node, &mut scratch, space, working, tree::LEVELS - 1, 0)?;
            // Changes held outside the working tree, and the blocks taken for their path.
            for c in held.iter().filter(|c| !c.value.is_none()) {
                mark_value(dev, node, &mut scratch, space, c.key, c.value)?;
            }
            for n in path {
                space.mark(*n);
            }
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
    /// The working tree, without the changes held ([`Fs::keep_changes`]). Read it through [`Fs::tree`].
    work: Ptr,
    /// Changes the working tree does not hold yet, if the caller gave memory for them ([`Fs::keep_changes`]): the
    /// first half of the memory. They lie under at most [`GROUPS`] bottom nodes of the tree. The second half is
    /// what [`Fs::run`] puts back if the operation is undone.
    held: Held<'m>,
    nheld: usize,
    /// The bottom nodes the held changes lie under (a key without its lowest [`tree::BITS`] bits), and how many.
    groups: [u64; GROUPS],
    ngroups: usize,
    /// For each of them, the blocks its path will be written to, taken when its first change was held: a volume
    /// that is full says so when a change is made, never when it is written.
    paths: [[u64; tree::PATH_BLOCKS]; GROUPS],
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
    /// The allocation map this store writes in every commit, if the caller gave memory for it ([`Fs::keep_map`]).
    map: Option<MapKeep<'m>>,
    /// The store was opened from its map, and its root's dead list was whole.
    map_mounted: bool,
    mount_dead_whole: bool,
    /// A dead list still to read into the ledger ([`Ptr::NONE`]: none).
    dead_load: Ptr,
    /// The next reclaim walks: the store was opened from a map that may keep blocks a walk freed.
    walk_wanted: bool,
    /// The count of each namespace's blocks, as the next commit writes it ([`quota`]).
    pub(crate) count: quota::Count,
    count_faults: u64,
    /// The newest snapshot is not known (the count began at a walk): found when it is needed.
    newest_stale: bool,
    /// A walk has counted and nothing it counted has changed since: another would find the same.
    count_fresh: bool,
}

/// Bottom nodes of the tree whose changes are held at once. Two, because an object's commit in steps changes two
/// in turn, the staged entries it takes and its build block: holding one, every step wrote both paths (911 writes
/// for 256 chunks, 2026-12-22).
const GROUPS: usize = 2;

/// Where held changes are kept.
enum Held<'m> {
    /// Memory the caller gave ([`Fs::keep_changes`]); empty: changes are not held.
    Given(&'m mut [tree::Change]),
    /// For this crate's tests (feature `hold`): every store holds changes, so every test runs with them held.
    #[cfg(feature = "hold")]
    Own([tree::Change; 32]),
}

impl Held<'_> {
    fn start() -> Self {
        #[cfg(feature = "hold")]
        return Held::Own([tree::Change::default(); 32]);
        #[cfg(not(feature = "hold"))]
        Held::Given(Default::default())
    }

    fn all(&self) -> &[tree::Change] {
        match self {
            Held::Given(m) => m,
            #[cfg(feature = "hold")]
            Held::Own(m) => m,
        }
    }

    fn all_mut(&mut self) -> &mut [tree::Change] {
        match self {
            Held::Given(m) => m,
            #[cfg(feature = "hold")]
            Held::Own(m) => m,
        }
    }
}

/// What [`Fs::keep_map`] keeps.
struct MapKeep<'m> {
    bufs: &'m mut [Block],
    /// The next commit writes every leaf (the map is built from nothing).
    all: bool,
    /// The next leaf to refresh after a walk (past the last leaf: none).
    sweep: u64,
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
        // A new volume is counted from its first root: nothing is on it. Not a secondary, which replication writes.
        let counts = root::Counts { on: !id.is_secondary(), newest: 0, since: 1, restored_at: 0 };
        Root { generation: 1, tree: Ptr::NONE, blocks, id, map: Ptr::NONE, dead: Ptr::NONE, dead_whole: false, sweep: u64::MAX, counts }.encode(&mut b, None);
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
    ///
    /// The newest root's allocation map stands in for walking every tree, when it has one and it reads
    /// ([`map`]); otherwise every tree in the ring is walked.
    pub fn mount(dev: D, bitmap: &'m mut [u64], node: &'m mut Block) -> Result<Self, FsError> {
        let mut fs = Self::open(dev, bitmap, node, false, true)?;
        fs.step_survey()?;
        if fs.committed.generation == fs.newest {
            Ok(fs)
        } else {
            Err(FsError::Damaged)
        }
    }

    /// Open the newest state on `dev` that is whole, and say which generation the newest root claimed. The two
    /// differ when the newest root's tree is damaged; the caller then decides what to tell the owner.
    ///
    /// It always walks every tree: an older root's map does not know what newer roots took, and the newer trees
    /// are kept as evidence.
    pub fn mount_recover(dev: D, bitmap: &'m mut [u64], node: &'m mut Block) -> Result<(Self, u64), FsError> {
        let mut fs = Self::open(dev, bitmap, node, false, false)?;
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
        Self::open(dev, bitmap, node, true, true)
    }

    fn open(dev: D, bitmap: &'m mut [u64], node: &'m mut Block, strict: bool, map: bool) -> Result<Self, FsError> {
        let blocks = dev.blocks();
        let space = Space::new(bitmap, blocks).ok_or(FsError::Size)?;
        let none = Root { generation: 0, tree: Ptr::NONE, blocks, id: Identity::default(), map: Ptr::NONE, dead: Ptr::NONE, dead_whole: false, sweep: u64::MAX, counts: root::Counts::default() };
        let goal = Goal::Mount { strict, map };
        Ok(Self { dev, space, node, scratch: [0u8; BLOCK], committed: none, needs_survey: false, survey: Some(Survey::new(goal)), newest: 0, scrubbing: None, keep: false, work: Ptr::NONE, held: Held::start(), nheld: 0, groups: [0; GROUPS], ngroups: 0, paths: [[0; tree::PATH_BLOCKS]; GROUPS], dirty: false, id: Identity::default(), floor: 0, pinned: Ptr::NONE, ring: [None; RING as usize], map: None, map_mounted: false, mount_dead_whole: false, dead_load: Ptr::NONE, walk_wanted: false, count: quota::Count::default(), count_faults: 0, newest_stale: false, count_fresh: false })
    }

    /// Carry the survey under way (if any) on as far as the device allows, and apply its result when it is done.
    /// A survey that ends in an error starts again from nothing at the next run, and ends the same way.
    fn step_survey(&mut self) -> Result<(), FsError> {
        let Some(mut sv) = self.survey else {
            return Ok(());
        };
        // A walk of a store with nothing uncommitted counts each namespace's blocks, if there is memory for it.
        // The numbers it is checked against are brought in before it starts.
        let count = sv.goal == Goal::Check && self.space.usage.is_some() && !self.dirty && self.nheld == 0 && !self.id.is_secondary();
        if count && !sv.started {
            self.load_use()?;
        }
        self.space.count_want = count;
        self.space.quiet = true;
        let held = self.held.all().get(..self.nheld).unwrap_or(&[]);
        let path = self.paths.as_flattened().get(..self.ngroups * tree::PATH_BLOCKS).unwrap_or(&[]);
        let r = sv.step(&mut self.dev, &mut self.space, self.node, self.work, held, path, self.pinned);
        self.space.quiet = false;
        match r {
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
                    Goal::Mount { strict, .. } => {
                        (self.committed, self.work, self.nheld, self.ngroups, self.newest, self.id) = (best, best.tree, 0, 0, newest, best.id);
                        self.snapshots_changed(None);
                        (self.count, self.newest_stale, self.count_fresh) = (quota::Count { c: best.counts, loaded: false, foreign: false }, false, false);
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
                for (r, slot) in sv.roots.iter().zip(self.ring.iter_mut()) {
                    *slot = r.map(|r| r.generation);
                }
                if let Goal::Mount { .. } = sv.goal {
                    (self.map_mounted, self.space.touched) = (sv.from_map, false);
                    self.mount_dead_whole = sv.from_map && best.dead_whole;
                    self.dead_load = if self.mount_dead_whole { best.dead } else { Ptr::NONE };
                    // A map kept from before the mount finished saw every change since: only a walk's map is
                    // built from nothing.
                    if let Some(k) = self.map.as_mut() {
                        k.all = !sv.from_map;
                    }
                }
                if sv.from_map {
                    // Dead runs wait in the dead list: a reclaim may free them.
                    self.space.fresh = false;
                    // Leaves a walk left behind still hold blocks it freed: the next reclaim walks to free them.
                    self.walk_wanted = best.sweep < map::leaves(best.blocks);
                    let gen = self.committed.generation;
                    if let Some(l) = self.space.ledger.as_mut() {
                        if self.mount_dead_whole {
                            l.resume(gen);
                        }
                    }
                } else {
                    self.space.fresh = true;
                    let (ring_min, pinned, shared) = (self.ring_min(), !self.pinned.is_none(), self.space.saw_snapshot);
                    if let Some(mut l) = self.space.ledger.take() {
                        let space = &self.space;
                        l.after_walk(self.committed.generation, ring_min, shared, pinned, &|start, n| (start..start.saturating_add(n)).all(|b| space.used(b)));
                        self.space.ledger = Some(l);
                    }
                    self.walk_wanted = false;
                    // The walk freed blocks without rewriting the leaves that hold them: refresh every leaf, a few
                    // per commit.
                    if let Some(k) = self.map.as_mut() {
                        k.sweep = 0;
                    }
                }
                if count {
                    self.count_walked();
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

    /// Run `op` as one undoable step: either it completes, or everything it changed in memory is undone and the
    /// device forgets the requests it queued. If it stopped because it needed a block the device does not have yet
    /// ([`IoError::Pending`]), the caller runs it again after the device has what it asked for.
    ///
    /// Any other failure is undone the same way (2026-12-13). Before, only `Pending` was: an operation that found
    /// the volume full half-way left its half in memory, and the next commit wrote it. Seen in `hsp-core`: an
    /// object's commit that ran out of space had already taken its staged chunks, and tried again after a reclaim
    /// it found none. The one failure that is kept is one after a commit inside the operation: what is on the
    /// device stands. This is the engine's side of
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
        let (tree, dirty, committed, id, dead_load) = (self.work, self.dirty, self.committed, self.id, self.dead_load);
        // The changes held, as they are now: the second half of their memory.
        let (nheld, groups, ngroups, paths) = (self.nheld, self.groups, self.ngroups, self.paths);
        let half = self.held.all().len() / 2;
        self.held.all_mut().copy_within(..nheld.min(half), half);
        let (count, newest_stale, count_fresh) = (self.count, self.newest_stale, self.count_fresh);
        if let Some(u) = self.space.usage.as_deref_mut() {
            u.save();
        }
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
            Err(e) if e == FsError::Io(IoError::Pending) || (self.committed.generation == committed.generation && self.survey.is_none()) => {
                (self.work, self.dirty, self.committed, self.id, self.dead_load) = (tree, dirty, committed, id, dead_load);
                (self.nheld, self.groups, self.ngroups, self.paths) = (nheld, groups, ngroups, paths);
                self.held.all_mut().copy_within(half..half + nheld.min(half), 0);
                (self.count, self.newest_stale, self.count_fresh) = (count, newest_stale, count_fresh);
                if let Some(u) = self.space.usage.as_deref_mut() {
                    u.put_back();
                }
                self.dev.rollback(cp);
                if !self.space.abort_op() {
                    self.needs_survey = true;
                }
                Err(e)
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
        let p = self.find(key)?;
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
        let p = Ptr { a: n, b: 0, sum: sum_in(DATA, data) };
        self.set(key, p)
    }

    /// Remove `key`. Its block stays untouched on the device until no root in the ring names it.
    pub fn delete(&mut self, key: u64) -> Result<(), FsError> {
        raw_key(key)?;
        self.set(key, Ptr::NONE)
    }

    /// The first key of the raw block table at or after `from` that has a block, if any: a cursor that costs one path and needs
    /// nothing kept between calls. Changes that are not committed yet are seen.
    pub fn next_key(&mut self, from: u64) -> Result<Option<u64>, FsError> {
        if raw_key(from).is_err() {
            return Ok(None);
        }
        let top = self.tree()?;
        Ok(tree::first(&mut self.dev, self.node, top, from, RAW_END)?.map(|(k, _)| k))
    }

    /// Remove every key in `lo..hi` of the raw block table. What is written does not grow with their number: the nodes at the two
    /// ends of the range. Their blocks stay untouched on the device, as with [`Fs::delete`].
    pub fn delete_keys(&mut self, lo: u64, hi: u64) -> Result<(), FsError> {
        if hi > RAW_END {
            return Err(FsError::Key);
        }
        if lo >= hi {
            return Ok(());
        }
        self.clear(lo, hi)
    }

    pub(crate) fn set(&mut self, key: u64, p: Ptr) -> Result<(), FsError> {
        // What the change does to the namespace's count is worked out first (it reads), and made once the tree
        // has changed (it cannot fail): the two never differ.
        let plan = self.count_plan(key, p)?;
        if key >> object::TABLE_SHIFT == object::SNAPSHOTS {
            self.snapshots_changed(Some(key & ((1 << object::TABLE_SHIFT) - 1)));
        }
        let r = self.set_inner(key, p);
        match (&r, plan) {
            (Ok(()), Some(plan)) => self.count_apply(plan),
            // Half a change: the ledger may hold events the tree does not. (An undone run puts it back.)
            (Err(_), _) => self.space.ledger_off(),
            _ => {}
        }
        r
    }

    /// Several changes at once, in the order of their keys, to keys the count does not follow (snapshots, the
    /// engine's own records): the changes under one bottom node are written as one path. One [`Fs::set`] for
    /// each would write a path for each, twelve blocks, and an operation that changes many keys would write
    /// more blocks than an event loop's queue takes.
    pub(crate) fn set_group(&mut self, changes: &[tree::Change]) -> Result<(), FsError> {
        // Held changes are grouped already, and the ledger follows each change by itself.
        if self.holds() || self.space.ledger_on() {
            for c in changes {
                self.set(c.key, c.value)?;
            }
            return Ok(());
        }
        let mut rest = changes;
        while let Some(first) = rest.first() {
            let n = rest.iter().take_while(|c| c.key >> tree::BITS == first.key >> tree::BITS).count();
            let (group, after) = rest.split_at(n);
            for c in group.iter().filter(|c| c.key >> object::TABLE_SHIFT == object::SNAPSHOTS) {
                self.snapshots_changed(Some(c.key & ((1 << object::TABLE_SHIFT) - 1)));
            }
            self.work = tree::update_group(&mut self.dev, self.node, &mut self.space, self.work, group, None)?;
            self.dirty = true;
            rest = after;
        }
        Ok(())
    }

    fn set_inner(&mut self, key: u64, p: Ptr) -> Result<(), FsError> {
        if self.space.ledger_on() {
            // The value replaced, and the new one, with everything each names.
            let old = self.find(key)?;
            self.space.follow(&mut self.dev, key, old, -1)?;
            self.space.follow(&mut self.dev, key, p, 1)?;
        }
        let room = self.held.all().len() / 2;
        if room == 0 {
            self.work = tree::update(&mut self.dev, self.node, &mut self.space, self.work, key, p)?;
            self.dirty = true;
            return Ok(());
        }
        tree::key_ok(key)?;
        if let Some(c) = self.held.all_mut().iter_mut().take(self.nheld).find(|c| c.key == key) {
            c.value = p;
            self.dirty = true;
            return Ok(());
        }
        // No room, or a bottom node more than are held at once: one node's changes are written first, so a change
        // never writes more than one path, as before changes were held. With no room it is the node with the most
        // changes; otherwise the one changed longest ago (the first: a node changed again moves to the end).
        let group = key >> tree::BITS;
        let at = |fs: &Self| fs.groups.iter().take(fs.ngroups).position(|g| *g == group);
        if self.nheld == room {
            let count = |g: u64| self.held.all().iter().take(self.nheld).filter(|c| c.key >> tree::BITS == g).count();
            let most = (0..self.ngroups).max_by_key(|i| self.groups.get(*i).map_or(0, |g| count(*g))).unwrap_or(0);
            // A node other than the one this change is under may have seen its last change (keys written in
            // order leave a node behind): if it holds a quarter of the room, it goes, and the node in use stays.
            let other = (0..self.ngroups).find(|i| self.groups.get(*i).is_some_and(|g| *g != group && count(*g) >= room / 4));
            self.settle_group(other.unwrap_or(most))?;
        } else if self.ngroups == GROUPS && at(self).is_none() {
            self.settle_group(0)?;
        }
        if let Some(i) = at(self) {
            self.groups.get_mut(i..self.ngroups).unwrap_or_default().rotate_left(1);
            self.paths.get_mut(i..self.ngroups).unwrap_or_default().rotate_left(1);
        }
        let known = |fs: &Self| at(fs).is_some();
        if !known(self) {
            // The path's blocks are taken now, in the order a write of it takes them.
            let mut path = [0u64; tree::PATH_BLOCKS];
            for b in path.iter_mut() {
                *b = self.space.take().ok_or(FsError::Full)?;
            }
            if let (Some(g), Some(t)) = (self.groups.get_mut(self.ngroups), self.paths.get_mut(self.ngroups)) {
                (*g, *t) = (group, path);
                self.ngroups += 1;
            }
        }
        if let Some(c) = self.held.all_mut().get_mut(self.nheld) {
            *c = tree::Change { key, value: p };
            self.nheld += 1;
        }
        self.dirty = true;
        Ok(())
    }

    /// Hold changes to the working tree and write them a bottom node at a time ([`tree::update_group`]), not a
    /// path for every change: a path is six nodes in two copies, twelve blocks, and on a device that writes a
    /// block in milliseconds that is what a change costs (the CM5's eMMC, 2026-12-21: 52 ms for a one-block put).
    /// With `changes` (two entries for each change held at once; at most [`tree::FANOUT`] are), changes to keys
    /// under the same bottom node share one path, and changes under two nodes are held at once. They are written when
    /// a change under a third node comes, when the memory is full, before the tree is read as a whole, and in every commit. Nothing on the device differs
    /// in form, and no operation writes more blocks than it did before, except one that only read: that one may
    /// write the paths held (twelve blocks each).
    pub fn keep_changes(&mut self, changes: &'m mut [tree::Change]) {
        let n = changes.len().min(2 * tree::FANOUT) & !1;
        if self.nheld == 0 {
            self.held = Held::Given(changes.get_mut(..n).unwrap_or_default());
        }
    }

    /// Whether changes are held ([`Fs::keep_changes`]).
    pub(crate) fn holds(&self) -> bool {
        self.held.all().len() >= 2
    }

    /// The value under `key` in the working tree, held changes included.
    pub(crate) fn find(&mut self, key: u64) -> Result<Ptr, FsError> {
        if let Some(c) = self.held.all().iter().take(self.nheld).find(|c| c.key == key) {
            return Ok(c.value);
        }
        tree::lookup(&mut self.dev, self.node, self.work, key)
    }

    /// Write the held changes into the working tree, a bottom node at a time. Each node's changes leave the memory
    /// as its path is written, so a write that fails leaves the others held as they were.
    fn settle(&mut self) -> Result<(), FsError> {
        while self.ngroups > 0 {
            self.settle_group(0)?;
        }
        Ok(())
    }

    /// Write the changes held under bottom node `i` of those held ([`Fs::groups`]): one path.
    fn settle_group(&mut self, i: usize) -> Result<(), FsError> {
        let (Some(&group), Some(&path)) = (self.groups.get(i), self.paths.get(i)) else {
            return Ok(());
        };
        let n = self.nheld;
        let all = self.held.all_mut().get_mut(..n).unwrap_or_default();
        // This node's changes first (no key is held twice, so their order does not matter).
        all.sort_unstable_by_key(|c| c.key >> tree::BITS != group);
        let k = all.iter().take_while(|c| c.key >> tree::BITS == group).count();
        let changes = self.held.all().get(..k).unwrap_or(&[]);
        if k > 0 {
            self.work = tree::update_group(&mut self.dev, self.node, &mut self.space, self.work, changes, Some(&path)).inspect_err(|_| self.space.ledger_off())?;
        }
        self.held.all_mut().copy_within(k..n, 0);
        self.nheld = n - k;
        self.groups.copy_within(i + 1.., i);
        self.paths.copy_within(i + 1.., i);
        self.ngroups -= 1;
        Ok(())
    }

    /// The working tree, with every change made.
    pub(crate) fn tree(&mut self) -> Result<Ptr, FsError> {
        self.settle()?;
        Ok(self.work)
    }

    /// Make `top` the working tree. Changes held for the tree it replaces are dropped with it; the blocks taken
    /// for their path wait for a walk.
    pub(crate) fn set_tree(&mut self, top: Ptr) {
        if self.nheld > 0 {
            (self.nheld, self.ngroups) = (0, 0);
            self.space.ledger_off();
        }
        self.snapshots_changed(None);
        self.work = top;
    }

    /// Make everything since the last commit the device's state: flush what the new root names, write the
    /// root into the next slot of the ring, flush again. If power is lost before the second flush returns,
    /// the device holds either this commit or the one before it.
    ///
    /// With a map kept ([`Fs::keep_map`]), the commit also writes the map's changed leaves and the ledger's dead
    /// list, before the first flush, so the same root publishes them.
    pub fn commit(&mut self) -> Result<(), FsError> {
        if !self.dirty {
            return Ok(());
        }
        let r = self.commit_inner();
        if r.is_err() && !self.space.logging {
            // Not under [`Fs::run`], which undoes the whole operation: what this commit wrote is not published,
            // so the leaves it wrote are dirty again, and the ledger cannot know what the next commit holds.
            self.space.map_abort();
            self.space.ledger_off();
        }
        r
    }

    fn commit_inner(&mut self) -> Result<(), FsError> {
        // The numbers this root carries are in memory, or the volume is not counted from here.
        self.load_use()?;
        self.settle()?;
        self.load_dead()?;
        let generation = (self.committed.generation + 1).max(self.floor);
        if !self.space.logging {
            self.space.written.fill(0);
        }
        let mut map_top = Ptr::NONE;
        if let Some(k) = self.map.as_mut() {
            let leaves = map::leaves(self.committed.blocks);
            let sweep = if k.sweep < leaves { (k.sweep, k.sweep.saturating_add(map::SWEEP)) } else { (0, 0) };
            let plan = map::Plan { all: k.all, sweep, leaves };
            let height = map::height(self.committed.blocks);
            let old = if k.all { Ptr::NONE } else { self.committed.map };
            map_top = map::update(&mut self.dev, &mut self.space, k.bufs, &plan, height, old, 0)?;
        }
        // What this commit stops naming is known now, so the dead list it publishes holds it.
        if let Some(l) = self.space.ledger.as_mut() {
            l.seal(generation);
            l.settle();
        }
        let (mut dead, mut dead_whole) = (Ptr::NONE, false);
        if self.map.is_some() && self.space.ledger_on() {
            // The last dead list is named only by the roots before this one: its blocks die with this commit. Its
            // node is read whole before any is noted, so a read that must wait notes nothing.
            let space = &mut self.space;
            match map::dead_blocks(&mut self.dev, self.node, self.committed.dead, &mut |p| {
                for n in [p.a, p.b] {
                    if n != 0 {
                        if let Some(l) = space.ledger.as_mut() {
                            l.add_dead(n, 1, generation);
                        }
                    }
                }
            }) {
                Ok(()) => {}
                Err(FsError::Io(e @ (IoError::Pending | IoError::Unavailable))) => return Err(FsError::Io(e)),
                // Unreadable: its blocks wait for a walk.
                Err(_) => self.space.ledger_off(),
            }
            let n = self.space.ledger_waiting();
            if self.space.ledger_on() && n <= map::DEAD_MAX {
                if n > 0 {
                    dead = map::write_dead(&mut self.dev, &mut self.space, self.node, &mut self.scratch, n)?;
                }
                dead_whole = true;
            }
        }
        self.dev.flush()?;
        let leaves = map::leaves(self.committed.blocks);
        let sweep = match self.map.as_ref() {
            Some(k) if k.sweep < leaves => k.sweep.saturating_add(map::SWEEP),
            _ => u64::MAX,
        };
        let next = Root { generation, tree: self.work, blocks: self.committed.blocks, id: self.id, map: map_top, dead, dead_whole, sweep, counts: self.count.c };
        next.encode(self.node, self.space.usage.as_deref().map(|u| (&u.live, &u.held)));
        self.dev.write(Root::slot(next.generation), self.node)?;
        self.dev.flush_commit(next.generation)?;
        self.committed = next;
        self.dirty = false;
        self.floor = 0;
        if let Some(r) = usize::try_from(Root::slot(next.generation)).ok().and_then(|i| self.ring.get_mut(i)) {
            *r = Some(next.generation);
        }
        if let Some(k) = self.map.as_mut() {
            k.all = false;
            k.sweep = sweep;
        }
        if !self.space.logging {
            self.space.written.fill(0);
        }
        // A root left the ring: a reclaim may now find more.
        self.space.fresh = false;
        Ok(())
    }

    /// Read the dead list the store was mounted with into the ledger, once there is one that follows changes.
    fn load_dead(&mut self) -> Result<(), FsError> {
        if self.dead_load.is_none() || !self.space.ledger_on() {
            return Ok(());
        }
        let r = self.read_dead();
        match r {
            Ok(()) => {}
            Err(FsError::Io(e @ (IoError::Pending | IoError::Unavailable))) => return Err(FsError::Io(e)),
            Err(_) => self.space.ledger_off(),
        }
        self.dead_load = Ptr::NONE;
        Ok(())
    }

    /// The dead list's node goes into `node`, each block of runs into `scratch`.
    fn read_dead(&mut self) -> Result<(), FsError> {
        read_checked(&mut self.dev, self.dead_load, self.node)?;
        let gen = self.committed.generation;
        for c in 0..tree::FANOUT {
            let e = tree::entry(self.node, c);
            if e.is_none() {
                continue;
            }
            read_checked(&mut self.dev, e, &mut self.scratch)?;
            if let Some(l) = self.space.ledger.as_mut() {
                // A run cannot have died after the root that lists it.
                let mut add = |start: u64, len: u32, g: u64| l.add_dead(start, len, g.min(gen));
                map::decode_dead(&self.scratch, &mut add)?;
            }
        }
        Ok(())
    }

    /// Find the blocks no root in the ring names any more and make them free. Only after a commit: changes not
    /// yet committed would be lost from the bitmap.
    pub fn reclaim(&mut self) -> Result<(), FsError> {
        if self.scrubbing.is_some() {
            return Err(FsError::Busy);
        }
        if self.dirty {
            // Only what a walk just counted is uncommitted: the reclaim is that walk, and it is done. What it
            // counted goes with the next commit (lost before that, the numbers on the volume are as they were:
            // right, or held too high). Without this, a reclaim run again after its walk (the event loop)
            // committed the count, walked for the root that left the ring, counted, and so on without end (seen
            // in hsp-core's quota test, 2026-12-26).
            if self.count_fresh && self.space.fresh && self.survey.is_none() {
                return Ok(());
            }
            self.commit()?;
        }
        if self.survey.is_none() {
            self.load_dead()?;
            if !self.walk_wanted && self.release_dead() {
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

    /// Free what the ledger holds dead and no root names any more, without a commit and without a walk: a volume
    /// too full to commit gets room by it. Whether the ledger stood in for a walk; if not, nothing was freed and
    /// [`Fs::reclaim`] will walk.
    pub fn release(&mut self) -> Result<bool, FsError> {
        if self.scrubbing.is_some() || self.survey.is_some() {
            return Ok(false);
        }
        self.load_dead()?;
        Ok(!self.walk_wanted && self.release_dead())
    }

    /// Walk every tree as [`Fs::reclaim`] does, but with no commit before it: for a volume with no room left for
    /// one. What is not committed yet is kept (the walk marks the working tree and the changes held for it).
    pub fn walk_uncommitted(&mut self) -> Result<(), FsError> {
        if self.scrubbing.is_some() {
            return Err(FsError::Busy);
        }
        if self.survey.is_none() {
            if self.space.fresh {
                return Ok(());
            }
            self.survey = Some(Survey::new(Goal::Check));
        }
        self.step_survey()
    }

    /// Commit, then walk every tree whatever the ledger knows, counting ([`Fs::recount`]).
    pub(crate) fn walk_counting(&mut self) -> Result<(), FsError> {
        if self.dirty {
            self.commit()?;
        }
        if self.survey.is_none() {
            self.survey = Some(Survey::new(Goal::Check));
        }
        self.step_survey()
    }

    pub fn space(&self) -> &Space<'m> {
        &self.space
    }

    /// Whether the store was opened from its allocation map, without walking the trees ([`map`]).
    pub fn mounted_from_map(&self) -> bool {
        self.map_mounted
    }

    /// Start the allocator's next search at block `n` (tests: to spread a volume's blocks over many map leaves).
    #[doc(hidden)]
    pub fn seek_alloc(&mut self, n: u64) {
        if n >= RING && n < self.space.blocks {
            self.space.next = n;
        }
    }

    /// Keep an allocation ledger in the memory given: what each transaction stops naming
    /// ([`ledger`], `docs/storage/allocation-at-scale.md`), so a reclaim frees it without walking every tree.
    /// `events` holds what one commit (or a few, between reclaims) links and unlinks; `dead` what waits for the
    /// ring; `scratch` three blocks for reading what values name. Too little of either only means more walks.
    /// It is on from the next walk (the first reclaim after this walks).
    pub fn keep_ledger(&mut self, events: &'m mut [ledger::Event], dead: &'m mut [ledger::Dead], scratch: &'m mut [Block; 3]) {
        let mut l = ledger::Ledger::new(events, dead, scratch);
        if self.map_mounted && self.mount_dead_whole && !self.space.touched && self.survey.is_none() {
            // Opened from a map whose dead list was whole: nothing died that the ledger does not know of.
            l.resume(self.committed.generation);
        } else {
            self.dead_load = Ptr::NONE;
        }
        self.space.ledger = Some(l);
        self.space.fresh = false;
    }

    /// Write the allocation map in every commit ([`map`]), so a mount reads it instead of walking every tree.
    /// `leaves` holds [`map::words`] words for this volume and `bufs` [`map::buffers`] blocks; [`FsError::Size`]
    /// if either is short. Give a ledger too ([`Fs::keep_ledger`]): without one, the dead list is not kept, a
    /// mount from the map keeps what waited until a walk, and every reclaim walks.
    ///
    /// The first commit after this writes the whole map, unless the store was opened from its map and nothing has
    /// changed since: then only what changes is written.
    pub fn keep_map(&mut self, leaves: &'m mut [u64], bufs: &'m mut [Block]) -> Result<(), FsError> {
        let blocks = self.dev.blocks();
        let half = map::words(blocks) / 2;
        if leaves.len() < 2 * half || bufs.len() < map::buffers(blocks) {
            return Err(FsError::Size);
        }
        let (dirty, written) = leaves.split_at_mut(half);
        dirty.fill(0);
        written.fill(0);
        self.space.dirty = dirty;
        self.space.written = written;
        let all = !(self.map_mounted && !self.space.touched && self.survey.is_none());
        if all && !self.committed.map.is_none() {
            // The old map's blocks are not followed: the ledger cannot free them, and a walk will.
            self.space.ledger_off();
        }
        self.map = Some(MapKeep { bufs, all, sweep: u64::MAX });
        Ok(())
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

/// Where the keys of the raw block table end: the engine keeps the last ones for itself.
const RAW_END: u64 = (1 << object::TABLE_SHIFT) - quota::RESERVED;

/// The raw block table is keys below 2^40; the other tables are the object layer's ([`object`]).
fn raw_key(key: u64) -> Result<(), FsError> {
    if key < RAW_END {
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
    let r = mark_subtree(dev, node, scratch, space, p, level, prefix);
    // The walk stops for a block the device does not have, and is carried on from the top of the tree: hint the
    // path down to here, so the round that brings the block brings the path again if the cache let it go.
    if r == Err(FsError::Io(IoError::Pending)) {
        dev.want(p.a);
    }
    r
}

fn mark_subtree<D: BlockDev>(dev: &mut D, node: &mut Block, scratch: &mut Block, space: &mut Space<'_>, p: Ptr, level: u32, prefix: u64) -> Result<(), FsError> {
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
        if !space.used(e.a) && matches!(k >> object::TABLE_SHIFT, object::OBJECTS | object::STAGED) {
            want_records(dev, node, space, prefix, i);
        }
        if mark_value(dev, node, scratch, space, k, e)? {
            tree::reread(dev, p, node)?;
        }
    }
    space.mark(p.a);
    if p.b != 0 {
        space.mark(p.b);
    }
    Ok(())
}

/// Mark the value `e` under key `k` and what it names: a data block, the extents of an object record or staged
/// chunk, the whole tree of a snapshot. Whether `node` was used for it (the caller's node is then read again).
fn mark_value<D: BlockDev>(dev: &mut D, node: &mut Block, scratch: &mut Block, space: &mut Space<'_>, k: u64, e: Ptr) -> Result<bool, FsError> {
    let mut used = false;
    {
        if !space.used(e.a) {
            match k >> object::TABLE_SHIFT {
                object::OBJECTS | object::STAGED => {
                    read_checked(dev, e, scratch)?;
                    // What the record takes, for the count of its namespace: added when all of it is marked.
                    let mut taken = 1 + u64::from(e.b != 0);
                    let mut mark = |x: object::Extent| {
                        taken += u64::from(x.blocks);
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
                            used = true;
                        }
                        None => object::each_extent(scratch, &mut mark)?,
                    }
                    if let (true, Some(u)) = (k >> object::TABLE_SHIFT == object::OBJECTS, space.usage.as_deref_mut()) {
                        let ns = quota::namespace(k);
                        if let (1, Some(l)) = (space.counting, u.walk_live.get_mut(ns)) {
                            *l += taken;
                        }
                        if let (1 | 2, Some(a)) = (space.counting, u.walk_all.get_mut(ns)) {
                            *a += taken;
                        }
                    }
                }
                object::SNAPSHOTS => {
                    space.saw_snapshot = true;
                    read_checked(dev, e, scratch)?;
                    let top = object::snapshot_tree(scratch)?;
                    // What a snapshot of the current tree names beyond it is held.
                    let was = space.counting;
                    space.counting = if was == 1 { 2 } else { was };
                    let r = mark_tree(dev, node, scratch, space, top, tree::LEVELS - 1, 0);
                    space.counting = was;
                    r?;
                    used = true;
                }
                _ => {}
            }
        }
        space.mark(e.a);
        if e.b != 0 {
            space.mark(e.b);
        }
    }
    Ok(used)
}

/// Records a walk reads one per entry, none depending on another: hint the next ones under the bottom node `node`
/// (keys `prefix`), from entry `from`, so an event loop brings several in one round. Fewer than the device takes,
/// by the height of the tree: room for the path, hinted when the walk stops ([`mark_tree`]).
fn want_records<D: BlockDev>(dev: &mut D, node: &Block, space: &Space<'_>, prefix: u64, from: usize) {
    let mut hinted = 0;
    for j in from..tree::FANOUT {
        let e = tree::entry(node, j);
        let k = (prefix << tree::BITS) | j as u64;
        if e.is_none() || space.used(e.a) || !matches!(k >> object::TABLE_SHIFT, object::OBJECTS | object::STAGED) {
            continue;
        }
        dev.want(e.a);
        hinted += 1;
        if hinted == sansio::READ_AHEAD - tree::LEVELS as usize {
            return;
        }
    }
}

/// Mark the blocks of the dead list `p`. One with no good copy of its node is left (its blocks are free to a
/// walk; the list is read only by a mount from the map, which then turns the ledger off).
fn mark_dead<D: BlockDev>(dev: &mut D, node: &mut Block, space: &mut Space<'_>, p: Ptr) -> Result<(), FsError> {
    match map::dead_blocks(dev, node, p, &mut |q| {
        space.mark(q.a);
        space.mark(q.b);
    }) {
        Err(FsError::Io(e @ (IoError::Pending | IoError::Unavailable))) => Err(FsError::Io(e)),
        _ => Ok(()),
    }
}

/// Write `b` to two free blocks: the pointer to it.
pub(crate) fn write_meta<D: BlockDev>(dev: &mut D, space: &mut Space<'_>, b: &Block) -> Result<Ptr, FsError> {
    let (a, c) = (space.take().ok_or(FsError::Full)?, space.take().ok_or(FsError::Full)?);
    dev.write(a, b)?;
    dev.write(c, b)?;
    Ok(Ptr { a, b: c, sum: sum_in(META, b) })
}

/// Write `b` twice as [`write_meta`] does, for a block that lives as long as an object's chunks (its record, its
/// lists of chunks): the two copies are taken where chunks are, from the bottom of the volume upwards, so they lie
/// beside the chunks they name and are freed with them.
///
/// Taken where tree nodes are, such a block stayed behind among the nodes that died at the next change, one live
/// pair every so many dead blocks, and after a reclaim no free run there was longer than the distance between two
/// of them. With changes held ([`Fs::keep_changes`]) fewer nodes die between two records, and a volume of 8,192
/// blocks filled with 64-block objects held 69 of them where it had held 89 (2026-12-22).
pub(crate) fn write_kept<D: BlockDev>(dev: &mut D, space: &mut Space<'_>, b: &Block) -> Result<Ptr, FsError> {
    let Some(a) = space.take_pair() else {
        // No two free blocks in a row: any two.
        return write_meta(dev, space, b);
    };
    dev.write(a, b)?;
    dev.write(a + 1, b)?;
    Ok(Ptr { a, b: a + 1, sum: sum_in(META, b) })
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
            Ok(()) if p.matches(out) => return Ok(()),
            Err(IoError::Pending) => return Err(FsError::Io(IoError::Pending)),
            Err(IoError::Unavailable) => unanswered = true,
            _ => {}
        }
    }
    Err(if unanswered { FsError::Io(IoError::Unavailable) } else { FsError::Corrupt })
}

#[cfg(test)]
mod space_tests {
    use super::*;

    /// The search as it was, block by block: the reference.
    fn slow(s: &Space<'_>, n: u64, from: u64, to: u64) -> Option<u64> {
        let mut run = 0u64;
        for b in from..to {
            run = if s.used(b) { 0 } else { run + 1 };
            if run == n {
                return Some(b + 1 - n);
            }
        }
        None
    }

    fn rnd(seed: &mut u64, m: u64) -> u64 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (*seed >> 33) % m
    }

    /// The search by words finds exactly the run the search by blocks finds: random maps of long and short runs,
    /// every run length that matters around a word, ranges that start and end inside words.
    #[test]
    fn the_run_search_by_words_finds_what_the_search_by_blocks_finds() {
        const BLOCKS: u64 = 5000;
        let mut seed = 7u64;
        let mut compared = 0u32;
        for map in 0..300 {
            let mut bits = vec![0u64; Space::words(BLOCKS)];
            let mut s = Space::new(&mut bits, BLOCKS).unwrap();
            // Runs of used and free blocks; the lengths lean long in some maps and short in others.
            let scale = [3, 40, 200, 700][map % 4];
            let (mut b, mut used) = (RING, map % 2 == 0);
            while b < BLOCKS {
                let len = 1 + rnd(&mut seed, scale);
                if used {
                    for x in b..(b + len).min(BLOCKS) {
                        s.mark(x);
                    }
                }
                (b, used) = (b + len, !used);
            }
            for n in [1, 2, 63, 64, 65, 127, 128, 129, 200, 600] {
                for _ in 0..8 {
                    let from = RING + rnd(&mut seed, BLOCKS - RING);
                    let to = from + rnd(&mut seed, BLOCKS - from + 1);
                    assert_eq!(s.find_run(n, from, to), slow(&s, n, from, to), "map {map}, n {n}, {from}..{to}");
                    compared += 1;
                }
                assert_eq!(s.find_run(n, RING, BLOCKS), slow(&s, n, RING, BLOCKS), "map {map}, n {n}, whole");
            }
        }
        assert_eq!(compared, 24_000);
    }

    /// A measurement: one 4 MiB chunk on a 2 TiB volume that is full but for one place at its far end.
    /// `cargo test --release --lib measure_the_run_search -- --ignored --nocapture`
    #[test]
    #[ignore = "a measurement"]
    fn measure_the_run_search_on_a_full_2_tib_volume() {
        const BLOCKS: u64 = 2 << 28;
        let mut bits = vec![u64::MAX; Space::words(BLOCKS)];
        let mut s = Space::new(&mut bits, BLOCKS).unwrap();
        s.quiet = true;
        let hole = BLOCKS - 5000;
        for x in hole..hole + 1024 {
            s.unmark(x);
        }
        let t = std::time::Instant::now();
        let by_words = s.find_run(1024, RING, BLOCKS);
        let words = t.elapsed();
        let t = std::time::Instant::now();
        let by_blocks = slow(&s, 1024, RING, BLOCKS);
        let blocks = t.elapsed();
        assert_eq!((by_words, by_blocks), (Some(hole), Some(hole)));
        println!("one 1,024-block run on a full 2 TiB volume: by blocks {blocks:?}, by words {words:?}");
    }
}
