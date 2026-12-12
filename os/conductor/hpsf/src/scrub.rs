// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Scrub (`docs/storage/hpsf-v1-spec.md`, section 6): read every block the ring's roots name and check it against
//! the sum or hash its parent holds for it. What is stored twice (tree nodes, object and snapshot records) is
//! repaired from its good copy; what is stored once (a raw data block, a chunk) is reported lost.
//!
//! A repair writes the bytes the parent's sum names back into the damaged copy, in place. That changes no state:
//! the block holds what every root that names it already says it holds, and a loss of power during the write
//! leaves that copy damaged and the other whole, as before.
//!
//! A scrub is long, so it runs in steps like a survey: it keeps what it has checked (in a bitmap the caller gives,
//! [`Fs::scrub`]) and, under an event loop, carries on where it stopped when a block is missing, even in the middle
//! of a chunk. Other operations may run between its steps; a reclaim may not ([`FsError::Busy`]), because it would
//! free blocks the scrub has yet to read.
use crate::object::{self, Extent};
use crate::root::{Root, RING};
use crate::{tree, Block, BlockDev, Fs, FsError, IoError, Ptr, Space, BLOCK};
use sha2::{Digest, Sha256};

/// What a scrub found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScrubReport {
    /// Blocks found good, or made good by a repair (each copy of a block stored twice counts). A block is counted
    /// once, when the scrub is done with it, however many times the event loop made it start over.
    pub checked: u64,
    /// Damaged copies rewritten from their good copy.
    pub repaired: u64,
    /// Things whose contents are lost: a damaged data block or chunk, or a record or tree node with no good copy
    /// (what it named is not checked).
    pub lost: u64,
    /// The first block of the first thing lost, to report.
    pub first_lost: Option<u64>,
    /// Blocks of an allocation map or dead list with no good copy ([`crate::map`]). Nothing is lost: both are
    /// derived state, and a mount that meets one walks instead.
    pub map_damaged: u64,
    /// Blocks a root's tree names that the store's map held free: an engine fault, never a disk fault. Each is
    /// marked in use at once, so it is not handed out; the next commit writes the corrected map. The owner is told.
    pub map_missing: u64,
    /// The first such block, to report.
    pub first_missing: Option<u64>,
}

/// A scrub in progress.
#[derive(Clone)]
pub(crate) struct Scrub {
    started: bool,
    ring: usize,
    roots: [Option<Root>; RING as usize],
    tree: usize,
    report: ScrubReport,
    /// A chunk partly read when the device made the scrub wait: its first block, the blocks hashed, the hash so far.
    partial: Option<(u64, u32, Sha256)>,
}

impl Scrub {
    pub(crate) fn new() -> Self {
        Self { started: false, ring: 0, roots: [None; RING as usize], tree: 0, report: ScrubReport::default(), partial: None }
    }
}

fn is_seen(seen: &[u64], n: u64) -> bool {
    usize::try_from(n / 64).ok().and_then(|i| seen.get(i)).is_none_or(|w| w & (1 << (n % 64)) != 0)
}

fn see(seen: &mut [u64], n: u64) {
    if let Some(w) = usize::try_from(n / 64).ok().and_then(|i| seen.get_mut(i)) {
        *w |= 1 << (n % 64);
    }
}

fn lost(r: &mut ScrubReport, n: u64) {
    r.lost += 1;
    r.first_lost.get_or_insert(n);
}

/// Read a copy; `Ok(true)` if it matches. A copy the device cannot read is a damaged copy, not an error.
fn copy_ok<D: BlockDev>(dev: &mut D, n: u64, p: &Ptr, out: &mut Block) -> Result<bool, FsError> {
    match dev.read(n, out) {
        Ok(()) => Ok(p.matches(out)),
        Err(e @ (IoError::Pending | IoError::Unavailable)) => Err(FsError::Io(e)),
        Err(_) => Ok(false),
    }
}

/// Check every copy of the block `p` names, repair a damaged copy from a good one, and leave a good copy in
/// `out`. The number of copies now good, to count when the block is done; `None` if no copy is good (counted lost).
fn check<D: BlockDev>(dev: &mut D, p: Ptr, out: &mut Block, r: &mut ScrubReport) -> Result<Option<u64>, FsError> {
    let ok_a = copy_ok(dev, p.a, &p, out)?;
    if p.b == 0 {
        if !ok_a {
            lost(r, p.a);
            return Ok(None);
        }
        return Ok(Some(1));
    }
    let mut other = [0u8; BLOCK];
    let ok_b = copy_ok(dev, p.b, &p, &mut other)?;
    match (ok_a, ok_b) {
        (true, true) => {}
        (true, false) => {
            dev.write(p.b, out)?;
            r.repaired += 1;
        }
        (false, true) => {
            dev.write(p.a, &other)?;
            *out = other;
            r.repaired += 1;
        }
        (false, false) => {
            lost(r, p.a);
            return Ok(None);
        }
    }
    Ok(Some(2))
}

/// Hash a chunk's blocks, resuming a chunk the device interrupted.
fn check_chunk<D: BlockDev>(dev: &mut D, x: Extent, buf: &mut Block, seen: &mut [u64], s: &mut Scrub) -> Result<(), FsError> {
    if is_seen(seen, x.start) {
        return Ok(());
    }
    let (mut done, mut h) = match s.partial.take() {
        Some((start, done, h)) if start == x.start => (done, h),
        _ => (0, Sha256::new()),
    };
    let mut readable = true;
    while done < x.blocks {
        match dev.read(x.start + u64::from(done), buf) {
            Ok(()) => h.update(&buf[..]),
            Err(e @ (IoError::Pending | IoError::Unavailable)) => {
                s.partial = Some((x.start, done, h));
                return Err(FsError::Io(e));
            }
            Err(_) => {
                readable = false;
                break;
            }
        }
        done += 1;
    }
    let good = readable && <[u8; 32]>::from(h.finalize()) == x.hash;
    if good {
        s.report.checked += u64::from(x.blocks);
    } else {
        lost(&mut s.report, x.start);
    }
    for b in x.start..x.start + u64::from(x.blocks) {
        see(seen, b);
    }
    Ok(())
}

/// Walk the tree under `p` as [`crate::mark_tree`] does: a node is marked seen only when its whole subtree has been
/// checked, so a walk stopped by the device resumes without checking anything twice.
#[allow(clippy::too_many_arguments)]
fn walk<D: BlockDev>(dev: &mut D, node: &mut Block, scratch: &mut Block, seen: &mut [u64], s: &mut Scrub, p: Ptr, level: u32, prefix: u64) -> Result<(), FsError> {
    if p.is_none() || is_seen(seen, p.a) {
        return Ok(());
    }
    let good = check(dev, p, node, &mut s.report)?;
    if good.is_some() {
        for i in 0..tree::FANOUT {
            let e = tree::entry(node, i);
            if e.is_none() {
                continue;
            }
            let k = (prefix << tree::BITS) | i as u64;
            if level > 0 {
                walk(dev, node, scratch, seen, s, e, level - 1, k)?;
                tree::reread(dev, p, node)?;
                continue;
            }
            if is_seen(seen, e.a) {
                continue;
            }
            let g = check(dev, e, scratch, &mut s.report)?;
            match k >> object::TABLE_SHIFT {
                object::OBJECTS | object::STAGED => {
                    if g.is_some() {
                        // Chunks are read through `node`, which is read again after.
                        match object::listed(scratch) {
                            Some(n) => {
                                for j in 0..object::lists(n) {
                                    let l = object::list_ptr(scratch, j);
                                    if is_seen(seen, l.a) {
                                        continue;
                                    }
                                    let lg = check(dev, l, node, &mut s.report)?;
                                    if lg.is_some() {
                                        for k in 0..object::list_len(n, j) {
                                            match object::list_extent(node, k) {
                                                Ok(x) => {
                                                    check_chunk(dev, x, node, seen, s)?;
                                                    crate::read_checked(dev, l, node)?;
                                                }
                                                Err(_) => {
                                                    lost(&mut s.report, l.a);
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    s.report.checked += lg.unwrap_or(0);
                                    see(seen, l.a);
                                    if l.b != 0 {
                                        see(seen, l.b);
                                    }
                                }
                            }
                            None => match (object::partial(scratch), object::inline_extents(scratch)) {
                                // An upload under way has no hash to check yet: its blocks are only accounted for.
                                (Some(x), _) => {
                                    for b in x.start..x.start + u64::from(x.blocks) {
                                        see(seen, b);
                                    }
                                }
                                (None, Ok(n)) => {
                                    for k in 0..n {
                                        check_chunk(dev, object::inline_extent(scratch, k), node, seen, s)?;
                                    }
                                }
                                (None, Err(_)) => lost(&mut s.report, e.a),
                            },
                        }
                        tree::reread(dev, p, node)?;
                    }
                }
                object::SNAPSHOTS => {
                    if g.is_some() {
                        match object::snapshot_tree(scratch) {
                            Ok(top) => {
                                walk(dev, node, scratch, seen, s, top, tree::LEVELS - 1, 0)?;
                                tree::reread(dev, p, node)?;
                            }
                            Err(_) => lost(&mut s.report, e.a),
                        }
                    }
                }
                _ => {}
            }
            s.report.checked += g.unwrap_or(0);
            see(seen, e.a);
            if e.b != 0 {
                see(seen, e.b);
            }
        }
    }
    s.report.checked += good.unwrap_or(0);
    see(seen, p.a);
    if p.b != 0 {
        see(seen, p.b);
    }
    Ok(())
}

/// Check the allocation map under `p` (a node at `level`) and the leaves it names, as [`walk`] checks a tree:
/// copies repaired, blocks seen. A block with no good copy is counted in `map_damaged`, not as lost data.
#[allow(clippy::too_many_arguments)]
fn walk_map<D: BlockDev>(dev: &mut D, node: &mut Block, scratch: &mut Block, seen: &mut [u64], s: &mut Scrub, p: Ptr, level: u32) -> Result<(), FsError> {
    if p.is_none() || is_seen(seen, p.a) {
        return Ok(());
    }
    let good = check_derived(dev, p, node, s)?;
    if good.is_some() && level > 0 {
        for i in 0..tree::FANOUT {
            let e = tree::entry(node, i);
            if e.is_none() || is_seen(seen, e.a) {
                continue;
            }
            if level == 1 {
                let g = check_derived(dev, e, scratch, s)?;
                s.report.checked += g.unwrap_or(0);
                see(seen, e.a);
                see(seen, e.b);
            } else {
                walk_map(dev, node, scratch, seen, s, e, level - 1)?;
                tree::reread(dev, p, node)?;
            }
        }
    }
    s.report.checked += good.unwrap_or(0);
    see(seen, p.a);
    see(seen, p.b);
    Ok(())
}

/// [`check`] for a block of derived state: one with no good copy is counted as damaged map, not as lost data.
fn check_derived<D: BlockDev>(dev: &mut D, p: Ptr, out: &mut Block, s: &mut Scrub) -> Result<Option<u64>, FsError> {
    let (lost_before, first_before) = (s.report.lost, s.report.first_lost);
    let g = check(dev, p, out, &mut s.report)?;
    if g.is_none() {
        (s.report.lost, s.report.first_lost) = (lost_before, first_before);
        s.report.map_damaged += 1;
    }
    Ok(g)
}

/// Check a dead list: its node, then each block it names.
fn walk_dead<D: BlockDev>(dev: &mut D, node: &mut Block, scratch: &mut Block, seen: &mut [u64], s: &mut Scrub, p: Ptr) -> Result<(), FsError> {
    walk_map(dev, node, scratch, seen, s, p, 1)
}

impl<D: BlockDev> Fs<'_, D> {
    /// Check every block the ring's roots name, repair what is stored twice, report what is lost. `seen` is the
    /// scrub's own map ([`Space::words`] words), and the same one must be given until the scrub ends.
    ///
    /// On a synchronous device this runs to the end. Under an event loop ([`Fs::run`]) it may answer
    /// [`IoError::Pending`]; nothing it did is undone, and run again (with the same `seen`) it carries on. The same
    /// holds for [`IoError::Unavailable`]: a block the device did not answer for is read again, not counted lost.
    pub fn scrub(&mut self, seen: &mut [u64]) -> Result<ScrubReport, FsError> {
        if seen.len() < Space::words(self.dev.blocks()) {
            return Err(FsError::Size);
        }
        let mut s = self.scrubbing.take().unwrap_or_else(Scrub::new);
        if !s.started {
            seen.fill(0);
            s.started = true;
        }
        match self.scrub_steps(seen, &mut s) {
            Err(FsError::Io(IoError::Pending)) => {
                self.scrubbing = Some(s);
                self.keep = true;
                Err(FsError::Io(IoError::Pending))
            }
            // The device did not answer: nothing is known about the block, so the scrub stops where it is, and
            // carries on from there when it is run again.
            Err(FsError::Io(IoError::Unavailable)) => {
                self.scrubbing = Some(s);
                Err(FsError::Io(IoError::Unavailable))
            }
            Err(e) => Err(e),
            Ok(()) => Ok(s.report),
        }
    }

    /// Whether a scrub is under way.
    pub fn scrub_running(&self) -> bool {
        self.scrubbing.is_some()
    }

    fn scrub_steps(&mut self, seen: &mut [u64], s: &mut Scrub) -> Result<(), FsError> {
        while let Some(slot) = s.roots.get_mut(s.ring) {
            let n = s.ring as u64;
            self.dev.read(n, self.node)?;
            *slot = Root::decode(self.node).filter(|r| r.blocks == self.dev.blocks() && Root::slot(r.generation) == n);
            s.ring += 1;
        }
        let mut scratch = [0u8; BLOCK];
        while let Some(r) = s.roots.get(s.tree).copied() {
            if let Some(r) = r {
                walk(&mut self.dev, self.node, &mut scratch, seen, s, r.tree, tree::LEVELS - 1, 0)?;
                walk_map(&mut self.dev, self.node, &mut scratch, seen, s, r.map, crate::map::height(r.blocks))?;
                walk_dead(&mut self.dev, self.node, &mut scratch, seen, s, r.dead)?;
            }
            s.tree += 1;
        }
        if s.report.repaired > 0 {
            self.dev.flush()?;
        }
        // Everything the ring names must be in use in the store's map: no reclaim ran while the scrub did
        // ([`FsError::Busy`]), so a block seen and free is one the map lost.
        for (i, w) in seen.iter().enumerate() {
            let mut bits = *w;
            while bits != 0 {
                let b = (i as u64) * 64 + u64::from(bits.trailing_zeros());
                bits &= bits - 1;
                if b < self.space.blocks() && !self.space.used(b) {
                    self.space.mark(b);
                    s.report.map_missing += 1;
                    s.report.first_missing.get_or_insert(b);
                }
            }
        }
        Ok(())
    }
}
