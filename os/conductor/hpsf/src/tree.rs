// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The key tree: a radix tree of [`LEVELS`] levels, [`FANOUT`] pointers to a node, changed only by copying.
//!
//! A node is one block of [`FANOUT`] pointers. The lowest level points at data blocks, the others at nodes.
//! An update never writes a node in place: it writes a changed copy of every node on the key's path to free
//! blocks, twice each, bottom up, and returns the pointer to the new top. The old path stays on the device,
//! which is what lets an older root in the ring remain whole.
//!
//! No node is kept in memory: every step reads the one scratch block again, verified against its parent.
use crate::{read_checked, sum, Block, BlockDev, FsError, Ptr, Space, BLOCK};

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

fn key_ok(key: u64) -> Result<(), FsError> {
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

/// The tree `top` with `value` stored under `key` (a `value` of [`Ptr::NONE`] removes the key): the pointer to
/// its new top. Every node on the path is written anew, in two copies; nothing that `top` names is touched.
pub fn update<D: BlockDev>(dev: &mut D, node: &mut Block, space: &mut Space<'_>, top: Ptr, key: u64, value: Ptr) -> Result<Ptr, FsError> {
    key_ok(key)?;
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
    // Bottom up: each node with its one entry replaced, in two new blocks.
    let mut child = value;
    for level in 0..LEVELS {
        let old = path.get(level as usize).copied().unwrap_or(Ptr::NONE);
        if old.is_none() {
            node.fill(0);
        } else {
            read_checked(dev, old, node)?;
        }
        let i = index(key, level);
        if let Some(e) = node.get_mut(i * Ptr::BYTES..(i + 1) * Ptr::BYTES) {
            child.put(e);
        }
        let (a, b) = (space.take().ok_or(FsError::Full)?, space.take().ok_or(FsError::Full)?);
        dev.write(a, node)?;
        dev.write(b, node)?;
        child = Ptr { a, b, sum: sum(node) };
    }
    Ok(child)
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
        Ok(()) if sum(node) == p.sum => {}
        Err(crate::IoError::Pending) => return Err(FsError::Io(crate::IoError::Pending)),
        _ => read_checked(dev, p, node)?,
    }
    Ok(())
}
