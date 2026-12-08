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

pub mod object;
pub mod root;
#[cfg(any(test, feature = "sim"))]
pub mod sim;
pub mod tree;

use root::{Root, RING};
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
    /// The device failed the request.
    Device,
}

/// A block device as the engine needs it. A write may stay in the device's cache until [`BlockDev::flush`]
/// returns; a flush that returns `Ok` promises that everything written before it survives a loss of power.
pub trait BlockDev {
    fn blocks(&self) -> u64;
    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError>;
    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError>;
    fn flush(&mut self) -> Result<(), IoError>;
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
}

impl<'m> Space<'m> {
    /// Words of bitmap a device of `blocks` blocks needs.
    pub fn words(blocks: u64) -> usize {
        usize::try_from(blocks.div_ceil(64)).unwrap_or(usize::MAX)
    }

    fn new(bits: &'m mut [u64], blocks: u64) -> Option<Self> {
        (bits.len() >= Self::words(blocks) && blocks > RING).then_some(Self { bits, blocks, next: RING })
    }

    fn clear(&mut self) {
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
                self.next = n + 1;
                return Some(n);
            }
        }
        None
    }

    /// Blocks in use (the ring included).
    pub fn count(&self) -> u64 {
        self.bits.iter().map(|w| u64::from(w.count_ones())).sum()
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
    pub(crate) tree: Ptr,
    pub(crate) dirty: bool,
}

impl<'m, D: BlockDev> Fs<'m, D> {
    /// Write an empty store onto `dev`. Everything on it is lost.
    pub fn format(dev: &mut D) -> Result<(), FsError> {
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
        Root { generation: 1, tree: Ptr::NONE, blocks }.encode(&mut b);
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
    pub fn mount_recover(mut dev: D, bitmap: &'m mut [u64], node: &'m mut Block) -> Result<(Self, u64), FsError> {
        let blocks = dev.blocks();
        let mut space = Space::new(bitmap, blocks).ok_or(FsError::Size)?;
        let (committed, newest) = Self::survey(&mut dev, &mut space, node)?;
        Ok((Self { dev, space, node, scratch: [0u8; BLOCK], committed, tree: committed.tree, dirty: false }, newest))
    }

    /// Read the ring, mark every block a whole root names, and give the newest root whose tree is whole,
    /// with the generation of the newest root block (whole tree or not).
    fn survey(dev: &mut D, space: &mut Space<'_>, node: &mut Block) -> Result<(Root, u64), FsError> {
        space.clear();
        let mut scratch = [0u8; BLOCK];
        let mut roots = [None; RING as usize];
        for (n, slot) in (0..RING).zip(roots.iter_mut()) {
            dev.read(n, node)?;
            *slot = Root::decode(node).filter(|r| r.blocks == dev.blocks() && Root::slot(r.generation) == n);
        }
        let newest = roots.iter().flatten().map(|r| r.generation).max().ok_or(FsError::NoRoot)?;
        let mut best: Option<Root> = None;
        for r in roots.iter().flatten() {
            // A root counts only if its whole tree can be read: its blocks are then kept from reuse.
            if mark_tree(dev, node, &mut scratch, space, r.tree, tree::LEVELS - 1, 0).is_ok() && best.is_none_or(|b| r.generation > b.generation) {
                best = Some(*r);
            }
        }
        best.map(|b| (b, newest)).ok_or(FsError::NoRoot)
    }

    /// The generation of the last commit.
    pub fn generation(&self) -> u64 {
        self.committed.generation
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
        let next = Root { generation: self.committed.generation + 1, tree: self.tree, blocks: self.committed.blocks };
        next.encode(self.node);
        self.dev.write(Root::slot(next.generation), self.node)?;
        self.dev.flush()?;
        self.committed = next;
        self.dirty = false;
        Ok(())
    }

    /// Find the blocks no root in the ring names any more and make them free. Only after a commit: changes not
    /// yet committed would be lost from the bitmap.
    pub fn reclaim(&mut self) -> Result<(), FsError> {
        if self.dirty {
            self.commit()?;
        }
        let (r, _) = Self::survey(&mut self.dev, &mut self.space, self.node)?;
        if r.generation == self.committed.generation {
            Ok(())
        } else {
            // The state this store is at can no longer be read from the device.
            Err(FsError::Damaged)
        }
    }

    pub fn space(&self) -> &Space<'m> {
        &self.space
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
                    object::each_extent(scratch, &mut |x| {
                        for b in x.start..x.start.saturating_add(u64::from(x.blocks)) {
                            space.mark(b);
                        }
                    })?;
                }
                object::SNAPSHOTS => {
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
pub(crate) fn read_checked<D: BlockDev>(dev: &mut D, p: Ptr, out: &mut Block) -> Result<(), FsError> {
    for n in [p.a, p.b] {
        if n != 0 && dev.read(n, out).is_ok() && sum(out) == p.sum {
            return Ok(());
        }
    }
    Err(FsError::Corrupt)
}
