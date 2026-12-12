// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The allocation map on disk (ADR 0079 amendment 1; `docs/storage/persistent-allocation-map.md`).
//!
//! **What it is.** The in-memory bitmap ([`crate::Space`]), written in every commit as a copy-on-write tree that
//! the root names: leaves of [`LEAF_BLOCKS`] bits, nodes of [`FANOUT`] pointers, every block stored twice and
//! checked against its parent's sum. A leaf whose blocks are all free is not stored. Beside it, the ledger's dead
//! list ([`crate::ledger`]): runs that wait for older roots to leave the ring.
//!
//! **Why a mount may trust it.** A map is published by the same root write as the tree, so no root names a map
//! that was not whole when its root was. The map at a commit holds every bit the bitmap held when its leaves were
//! built: every block any root in the ring names, every block a snapshot names, every dead run not yet released.
//! The map's own blocks may be missing from its leaves (writing a leaf takes blocks, and those wait for the next
//! commit's leaves); a mount marks them as it reads them.
//!
//! **What stays a superset, and only that.** A walk frees blocks without rewriting the leaves that name them:
//! the map then holds more than is in use, which is safe, and the leaves are refreshed a few per commit after a
//! walk ([`SWEEP`]). Nothing is ever missing from a map that the trees name: every test checks exactly that
//! against a full walk, at every mount.
//!
//! **When it is not used.** A recovery mount walks (an older root's map does not know what newer roots took); so
//! does a mount whose map has no good copy of a block: the map is derived state, and a damaged map only makes the
//! mount slower.
use crate::{read_checked, tree, write_meta, Block, BlockDev, FsError, IoError, Ptr, Space, BLOCK};

/// Blocks one leaf covers: one bit each.
pub const LEAF_BLOCKS: u64 = BLOCK as u64 * 8;
/// Words of bitmap in a leaf.
pub(crate) const LEAF_WORDS: usize = BLOCK / 8;
/// Pointers in a node.
pub const FANOUT: u64 = tree::FANOUT as u64;
/// Leaves refreshed per commit after a walk freed blocks without rewriting the leaves that name them.
pub const SWEEP: u64 = 8;
/// Dead runs one dead-list block holds: a count, then (start, length, generation) of 8, 4 and 8 bytes.
pub const DEAD_PER_BLOCK: usize = (BLOCK - 8) / 20;

/// Leaves of the map of a volume of `blocks` blocks.
pub fn leaves(blocks: u64) -> u64 {
    blocks.div_ceil(LEAF_BLOCKS)
}

/// Levels of nodes above the leaves (at least one: the top is always a node).
pub fn height(blocks: u64) -> u32 {
    let (l, mut h, mut span) = (leaves(blocks), 1u32, FANOUT);
    while span < l {
        h += 1;
        span = span.saturating_mul(FANOUT);
    }
    h
}

/// Words of memory [`crate::Fs::keep_map`] needs for a volume of `blocks` blocks: two bits per leaf.
pub fn words(blocks: u64) -> usize {
    2 * usize::try_from(leaves(blocks).div_ceil(64)).unwrap_or(usize::MAX / 4)
}

/// Blocks of scratch [`crate::Fs::keep_map`] needs: one per level, and one for a leaf.
pub fn buffers(blocks: u64) -> usize {
    height(blocks) as usize + 1
}

/// Leaves under a node at `level` (a leaf is level 0).
fn span(level: u32) -> u64 {
    FANOUT.saturating_pow(level)
}

/// Which leaves a commit writes.
pub(crate) struct Plan {
    /// Every leaf (a map built from nothing).
    pub all: bool,
    /// Leaves refreshed after a walk, whatever they hold.
    pub sweep: (u64, u64),
    pub leaves: u64,
}

impl Plan {
    fn any(&self, space: &Space<'_>, lo: u64, hi: u64) -> bool {
        let hi = hi.min(self.leaves);
        lo < hi && (self.all || (self.sweep.0 < hi && lo < self.sweep.1) || space.dirty_in(lo, hi))
    }
}

/// Write the leaves the plan names, and the nodes above them: the new top. Called within a commit, before the
/// flush that comes before the root.
pub(crate) fn update<D: BlockDev>(dev: &mut D, space: &mut Space<'_>, bufs: &mut [Block], plan: &Plan, level: u32, old: Ptr, first: u64) -> Result<Ptr, FsError> {
    if !plan.any(space, first, first.saturating_add(span(level))) {
        return Ok(old);
    }
    let Some((buf, lower)) = bufs.split_last_mut() else {
        return Err(FsError::Size);
    };
    let new = if level == 0 {
        space.clean_leaf(first);
        if space.leaf_image(first, buf) {
            write_meta(dev, space, buf)?
        } else {
            Ptr::NONE
        }
    } else {
        if old.is_none() || plan.all {
            buf.fill(0);
        } else {
            read_checked(dev, old, buf)?;
        }
        let child = span(level - 1);
        let mut any = false;
        for c in 0..FANOUT {
            let cf = first.saturating_add(c.saturating_mul(child));
            if cf >= plan.leaves {
                break;
            }
            let at = usize::try_from(c).unwrap_or(0) * Ptr::BYTES;
            let e = tree::entry(buf, c as usize);
            let ne = update(dev, space, lower, plan, level - 1, e, cf)?;
            if let Some(slot) = buf.get_mut(at..at + Ptr::BYTES) {
                ne.put(slot);
            }
            any |= !ne.is_none();
        }
        if any {
            write_meta(dev, space, buf)?
        } else {
            Ptr::NONE
        }
    };
    if !plan.all {
        space.note_ptr(old, -1);
    }
    space.note_ptr(new, 1);
    Ok(new)
}

/// Read the map under `p` (at `level`, covering leaves from `first`) into the bitmap, from leaf `*next` on, and
/// mark the map's own blocks. It keeps its place in `*next`, so a mount that waits for the device carries on
/// where it stopped. `node` holds nodes, `leaf` leaves.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load<D: BlockDev>(dev: &mut D, node: &mut Block, leaf: &mut Block, space: &mut Space<'_>, p: Ptr, level: u32, first: u64, next: &mut u64) -> Result<(), FsError> {
    let end = first.saturating_add(span(level));
    if end <= *next {
        return Ok(());
    }
    if !p.is_none() {
        if level == 0 {
            read_checked(dev, p, leaf)?;
            space.or_leaf(first, leaf);
        } else {
            read_checked(dev, p, node)?;
            let child = span(level - 1);
            for c in 0..FANOUT {
                let cf = first.saturating_add(c.saturating_mul(child));
                if cf.saturating_add(child) <= *next {
                    continue;
                }
                if cf >= leaves(space.blocks()) {
                    break;
                }
                let e = tree::entry(node, c as usize);
                load(dev, node, leaf, space, e, level - 1, cf, next)?;
                if level > 1 {
                    tree::reread(dev, p, node)?;
                }
            }
        }
        space.mark(p.a);
        space.mark(p.b);
    }
    *next = (*next).max(end);
    Ok(())
}

/// Mark the blocks of the map under `p` (a walk keeps every map a root in the ring names). Only nodes are read;
/// a leaf's blocks are marked from its parent's pointer. A node already marked was marked whole before. A node
/// with no good copy is left: the map is derived state, and a mount that meets it walks.
pub(crate) fn mark<D: BlockDev>(dev: &mut D, node: &mut Block, space: &mut Space<'_>, p: Ptr, level: u32) -> Result<(), FsError> {
    if p.is_none() || space.used(p.a) {
        return Ok(());
    }
    if level > 0 {
        match read_checked(dev, p, node) {
            Ok(()) => {}
            Err(FsError::Io(e @ (IoError::Pending | IoError::Unavailable))) => return Err(FsError::Io(e)),
            Err(_) => return Ok(()),
        }
        for c in 0..tree::FANOUT {
            let e = tree::entry(node, c);
            if e.is_none() {
                continue;
            }
            if level == 1 {
                space.mark(e.a);
                space.mark(e.b);
            } else {
                mark(dev, node, space, e, level - 1)?;
                tree::reread(dev, p, node)?;
            }
        }
    }
    space.mark(p.a);
    space.mark(p.b);
    Ok(())
}

/// Dead runs a dead list holds: a node of [`FANOUT`] blocks of [`DEAD_PER_BLOCK`] each.
pub const DEAD_MAX: usize = DEAD_PER_BLOCK * tree::FANOUT;

/// Write the dead runs `at(i)` gives for `i` in `0..n` as a dead list: a node naming blocks of runs, every block
/// stored twice. Each block is linked in the ledger (taken in this commit, named by its root).
pub(crate) fn write_dead<D: BlockDev>(dev: &mut D, space: &mut Space<'_>, top: &mut Block, entries: &mut Block, n: usize) -> Result<Ptr, FsError> {
    top.fill(0);
    for c in 0..n.div_ceil(DEAD_PER_BLOCK) {
        let from = c * DEAD_PER_BLOCK;
        let k = DEAD_PER_BLOCK.min(n - from);
        entries.fill(0);
        for (o, b) in entries.iter_mut().zip((k as u64).to_le_bytes()) {
            *o = b;
        }
        for i in 0..k {
            let (start, len, gen) = space.dead_at(from + i).unwrap_or((0, 0, 0));
            let at = 8 + i * 20;
            if let Some(slot) = entries.get_mut(at..at + 20) {
                for (o, b) in slot.iter_mut().zip(start.to_le_bytes().iter().chain(len.to_le_bytes().iter()).chain(gen.to_le_bytes().iter())) {
                    *o = *b;
                }
            }
        }
        let p = write_meta(dev, space, entries)?;
        space.note_ptr(p, 1);
        if let Some(slot) = top.get_mut(c * Ptr::BYTES..(c + 1) * Ptr::BYTES) {
            p.put(slot);
        }
    }
    let p = write_meta(dev, space, top)?;
    space.note_ptr(p, 1);
    Ok(p)
}

/// Each block of the dead list `p` (its node first), as a pointer given to `f`; the node is left in `top`.
pub(crate) fn dead_blocks<D: BlockDev>(dev: &mut D, top: &mut Block, p: Ptr, f: &mut dyn FnMut(Ptr)) -> Result<(), FsError> {
    if p.is_none() {
        return Ok(());
    }
    read_checked(dev, p, top)?;
    f(p);
    for c in 0..tree::FANOUT {
        let e = tree::entry(top, c);
        if !e.is_none() {
            f(e);
        }
    }
    Ok(())
}

/// The dead runs in one block of a dead list, each given to `f`.
pub(crate) fn decode_dead(b: &Block, f: &mut dyn FnMut(u64, u32, u64)) -> Result<(), FsError> {
    let word = |at: usize| -> Option<u64> { Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?)) };
    let n = usize::try_from(word(0).ok_or(FsError::Corrupt)?).unwrap_or(usize::MAX);
    if n > DEAD_PER_BLOCK {
        return Err(FsError::Corrupt);
    }
    for i in 0..n {
        let at = 8 + i * 20;
        let start = word(at).ok_or(FsError::Corrupt)?;
        let len = u32::from_le_bytes(b.get(at + 8..at + 12).ok_or(FsError::Corrupt)?.try_into().map_err(|_| FsError::Corrupt)?);
        let gen = word(at + 12).ok_or(FsError::Corrupt)?;
        f(start, len, gen);
    }
    Ok(())
}
