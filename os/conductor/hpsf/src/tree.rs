// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The key tree: a radix tree of [`LEVELS`] levels, [`FANOUT`] pointers to a node, changed only by copying.
//!
//! A node is one block of [`FANOUT`] pointers. The lowest level points at data blocks, the others at nodes.
//! An update never writes a node in place: it writes a changed copy of every node on the key's path to free
//! blocks, twice each, bottom up, and returns the pointer to the new top. The old path stays on the device,
//! which is what lets an older root in the ring remain whole.
//!
//! No node is kept in memory: every step reads the one scratch block again, verified against its parent.
use crate::{read_checked, sum_in, META, Block, BlockDev, FsError, Ptr, Space, BLOCK};

/// Pointers in a node.
pub const FANOUT: usize = BLOCK / Ptr::BYTES;
pub(crate) const BITS: u32 = FANOUT.trailing_zeros();
/// Levels of the tree. The top node is at level `LEVELS - 1`, the nodes that point at data at level 0.
pub const LEVELS: u32 = 6;
/// Bits of a key.
pub const KEY_BITS: u32 = BITS * LEVELS;

const _: () = assert!(FANOUT.is_power_of_two() && FANOUT * Ptr::BYTES == BLOCK);

fn index(key: u64, level: u32) -> usize {
    ((key >> (BITS * level)) as usize) & (FANOUT - 1)
}

pub(crate) fn entry(node: &Block, i: usize) -> Ptr {
    Ptr::get(node.get(i * Ptr::BYTES..(i + 1) * Ptr::BYTES).unwrap_or(&[]))
}

pub(crate) fn key_ok(key: u64) -> Result<(), FsError> {
    if key >> KEY_BITS == 0 {
        Ok(())
    } else {
        Err(FsError::Key)
    }
}

/// The pointer stored under `key` in the tree `top` ([`Ptr::NONE`] if there is none).
pub fn lookup<D: BlockDev>(dev: &mut D, node: &mut Block, top: Ptr, key: u64) -> Result<Ptr, FsError> {
    key_ok(key)?;
    let mut p = top;
    for level in (0..LEVELS).rev() {
        if p.is_none() {
            return Ok(Ptr::NONE);
        }
        read_checked(dev, p, node)?;
        p = entry(node, index(key, level));
    }
    Ok(p)
}

/// One change to the tree that is not in it yet: `value` under `key` ([`Ptr::NONE`] removes the key).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub(crate) key: u64,
    pub(crate) value: Ptr,
}

impl Default for Change {
    fn default() -> Self {
        Self { key: 0, value: Ptr::NONE }
    }
}

/// Blocks one path of the tree takes: two copies of a node at every level.
pub const PATH_BLOCKS: usize = 2 * LEVELS as usize;

/// The tree `top` with `value` stored under `key` (a `value` of [`Ptr::NONE`] removes the key): the pointer to
/// its new top. Every node on the path is written anew, in two copies; nothing that `top` names is touched.
pub fn update<D: BlockDev>(dev: &mut D, node: &mut Block, space: &mut Space<'_>, top: Ptr, key: u64, value: Ptr) -> Result<Ptr, FsError> {
    update_group(dev, node, space, top, &[Change { key, value }], None)
}

/// The tree `top` with every change of `changes` made: the pointer to its new top. The keys must all lie under one
/// bottom node (the same `key >> BITS`), so one path is written, as for one key. `blocks`: where the path goes,
/// bottom node first, if the caller took the blocks before; otherwise they are taken here.
pub(crate) fn update_group<D: BlockDev>(dev: &mut D, node: &mut Block, space: &mut Space<'_>, top: Ptr, changes: &[Change], blocks: Option<&[u64; PATH_BLOCKS]>) -> Result<Ptr, FsError> {
    let key = changes.first().ok_or(FsError::Key)?.key;
    for c in changes {
        key_ok(c.key)?;
        if c.key >> BITS != key >> BITS {
            return Err(FsError::Key);
        }
    }
    // The nodes on the key's path today, top first ([`Ptr::NONE`] below the point where the path ends).
    let mut path = [Ptr::NONE; LEVELS as usize];
    let mut p = top;
    for level in (0..LEVELS).rev() {
        if let Some(slot) = path.get_mut(level as usize) {
            *slot = p;
        }
        if p.is_none() {
            break;
        }
        read_checked(dev, p, node)?;
        p = entry(node, index(key, level));
    }
    // Bottom up: each node with its entries replaced, in two new blocks.
    let mut child = Ptr::NONE;
    for level in 0..LEVELS {
        let old = path.get(level as usize).copied().unwrap_or(Ptr::NONE);
        space.note_ptr(old, -1);
        if old.is_none() {
            node.fill(0);
        } else {
            read_checked(dev, old, node)?;
        }
        if level == 0 {
            for c in changes {
                let i = index(c.key, 0);
                if let Some(e) = node.get_mut(i * Ptr::BYTES..(i + 1) * Ptr::BYTES) {
                    c.value.put(e);
                }
            }
        } else {
            let i = index(key, level);
            if let Some(e) = node.get_mut(i * Ptr::BYTES..(i + 1) * Ptr::BYTES) {
                child.put(e);
            }
        }
        // A node left without an entry is not written: its parent names nothing there (and is dropped in turn if
        // that was its last entry), as a range removal does. Written, the empty nodes of every key range that was
        // filled and emptied stayed in the tree for good: four blocks for each transfer ever made, since a
        // transfer's keys have a bottom node and the node above it to themselves (found 2026-12-22).
        if node.iter().all(|x| *x == 0) {
            child = Ptr::NONE;
            continue;
        }
        let (a, b) = match blocks {
            Some(t) => (t.get(2 * level as usize).copied().ok_or(FsError::Full)?, t.get(2 * level as usize + 1).copied().ok_or(FsError::Full)?),
            None => (space.take().ok_or(FsError::Full)?, space.take().ok_or(FsError::Full)?),
        };
        dev.write(a, node)?;
        dev.write(b, node)?;
        child = Ptr { a, b, sum: sum_in(META, node) };
        space.note_ptr(child, 1);
    }
    Ok(child)
}

/// The tree `top` without any key in `lo..hi`: the pointer to its new top ([`Ptr::NONE`] if nothing is left). Each
/// node that changes is written once, in two copies, however many keys go; a node left empty is dropped. So the
/// writes are bounded by the two edges of the range (at most two paths), not by the number of keys.
pub fn clear_range<D: BlockDev>(dev: &mut D, node: &mut Block, space: &mut Space<'_>, top: Ptr, lo: u64, hi: u64) -> Result<Ptr, FsError> {
    key_ok(lo)?;
    if lo >= hi {
        return Ok(top);
    }
    clear_level(dev, node, space, top, LEVELS - 1, 0, lo, hi)
}

/// The keys under entry `i` of a node at `level` whose own prefix is `prefix`: `first..end`.
fn span(prefix: u64, level: u32, i: usize) -> (u64, u64) {
    let k = (prefix << BITS) | i as u64;
    (k << (BITS * level), (k + 1) << (BITS * level))
}

#[allow(clippy::too_many_arguments)]
fn clear_level<D: BlockDev>(dev: &mut D, node: &mut Block, space: &mut Space<'_>, p: Ptr, level: u32, prefix: u64, lo: u64, hi: u64) -> Result<Ptr, FsError> {
    if p.is_none() {
        return Ok(p);
    }
    read_checked(dev, p, node)?;
    // The children the range covers whole go; at most two (its edges) are covered in part and change below.
    let mut edges = [(usize::MAX, Ptr::NONE, Ptr::NONE); 2];
    let mut changed = false;
    for i in 0..FANOUT {
        let (first, end) = span(prefix, level, i);
        let c = entry(node, i);
        if end <= lo || first >= hi || c.is_none() {
            continue;
        }
        if first >= lo && end <= hi {
            changed = true;
            // A whole child goes: everything under it is unlinked.
            let k = (prefix << BITS) | i as u64;
            if level > 0 {
                space.drop_subtree(dev, c, level - 1, k)?;
            } else {
                space.follow(dev, k, c, -1)?;
            }
        } else if let Some(e) = edges.iter_mut().find(|e| e.0 == usize::MAX) {
            *e = (i, c, c);
        }
    }
    for e in edges.iter_mut().filter(|e| e.0 != usize::MAX) {
        e.2 = clear_level(dev, node, space, e.1, level - 1, (prefix << BITS) | e.0 as u64, lo, hi)?;
        changed |= e.2 != e.1;
    }
    if !changed {
        return Ok(p);
    }
    reread(dev, p, node)?;
    let mut left = false;
    for i in 0..FANOUT {
        let (first, end) = span(prefix, level, i);
        let mut c = entry(node, i);
        if end > lo && first < hi {
            c = edges.iter().find(|e| e.0 == i).map_or(Ptr::NONE, |e| e.2);
            if let Some(d) = node.get_mut(i * Ptr::BYTES..(i + 1) * Ptr::BYTES) {
                c.put(d);
            }
        }
        left |= !c.is_none();
    }
    space.note_ptr(p, -1);
    if !left {
        return Ok(Ptr::NONE);
    }
    let (a, b) = (space.take().ok_or(FsError::Full)?, space.take().ok_or(FsError::Full)?);
    dev.write(a, node)?;
    dev.write(b, node)?;
    let n = Ptr { a, b, sum: sum_in(META, node) };
    space.note_ptr(n, 1);
    Ok(n)
}

/// Call `visit(key, value)` for every key in `lo..hi` that the tree `top` holds, in key order. `visit` must not
/// use `node` (it is the walk's scratch).
pub fn for_each<D: BlockDev>(dev: &mut D, node: &mut Block, top: Ptr, lo: u64, hi: u64, visit: &mut dyn FnMut(u64, Ptr)) -> Result<(), FsError> {
    each_level(dev, node, top, LEVELS - 1, 0, lo, hi, visit)
}

/// The first key in `lo..hi` that the tree `top` holds, with its value: a cursor over a table that costs one
/// path, however large the table, and needs nothing kept between calls.
pub fn first<D: BlockDev>(dev: &mut D, node: &mut Block, top: Ptr, lo: u64, hi: u64) -> Result<Option<(u64, Ptr)>, FsError> {
    first_level(dev, node, top, LEVELS - 1, 0, lo, hi)
}

fn first_level<D: BlockDev>(dev: &mut D, node: &mut Block, p: Ptr, level: u32, prefix: u64, lo: u64, hi: u64) -> Result<Option<(u64, Ptr)>, FsError> {
    if p.is_none() {
        return Ok(None);
    }
    read_checked(dev, p, node)?;
    for i in 0..FANOUT {
        let k = (prefix << BITS) | i as u64;
        let (first, last) = (k << (BITS * level), ((k + 1) << (BITS * level)) - 1);
        if last < lo {
            continue;
        }
        if first >= hi {
            return Ok(None);
        }
        let e = entry(node, i);
        if e.is_none() {
            continue;
        }
        if level == 0 {
            return Ok(Some((k, e)));
        }
        if let Some(found) = first_level(dev, node, e, level - 1, k, lo, hi)? {
            return Ok(Some(found));
        }
        reread(dev, p, node)?;
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn each_level<D: BlockDev>(dev: &mut D, node: &mut Block, p: Ptr, level: u32, prefix: u64, lo: u64, hi: u64, visit: &mut dyn FnMut(u64, Ptr)) -> Result<(), FsError> {
    if p.is_none() {
        return Ok(());
    }
    read_checked(dev, p, node)?;
    for i in 0..FANOUT {
        let k = (prefix << BITS) | i as u64;
        // The keys under this entry: `k << (BITS * level)` up to the next entry's.
        let (first, last) = (k << (BITS * level), ((k + 1) << (BITS * level)) - 1);
        if last < lo || first >= hi {
            continue;
        }
        let e = entry(node, i);
        if e.is_none() {
            continue;
        }
        if level == 0 {
            visit(k, e);
        } else {
            each_level(dev, node, e, level - 1, k, lo, hi, visit)?;
            reread(dev, p, node)?;
        }
    }
    Ok(())
}

/// Read `p` into `node` again after a recursion used it: the first copy if it still matches, otherwise as any
/// read.
pub(crate) fn reread<D: BlockDev>(dev: &mut D, p: Ptr, node: &mut Block) -> Result<(), FsError> {
    match dev.read(p.a, node) {
        Ok(()) if p.matches(node) => {}
        Err(crate::IoError::Pending) => return Err(FsError::Io(crate::IoError::Pending)),
        _ => read_checked(dev, p, node)?,
    }
    Ok(())
}
