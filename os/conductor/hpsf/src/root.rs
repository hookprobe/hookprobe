// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The root block and the ring it lives in.
//!
//! The first [`RING`] blocks of the device are root slots. A commit writes generation `g` into slot
//! `g mod RING`, so the ring always holds the last `RING` roots. A slot counts only if its magic, its place
//! and its checksum are right: a root torn by a loss of power is simply not there.
use crate::{sum_in, Block, Ptr, BLOCK, ROOT};

/// Root slots, and so the number of recent states that stay whole on the device.
pub const RING: u64 = 8;
/// Format version 2 (ADR 0079 amendment 1, ADR 0081): domain-separated sums and the allocation map. A version 1
/// root is not a root to this engine: version 1 volumes were test volumes only.
const MAGIC: &[u8; 8] = b"HPSF\0\0\0\x02";
/// The suite of algorithms the volume's sums use (ADR 0081): 1 is SHA-256, domain-separated as RFC 9162.
pub const SUITE: u16 = 1;
/// The sum of everything before it sits in the block's last 16 bytes.
const SUM_AT: usize = BLOCK - 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Root {
    pub generation: u64,
    /// The top of the key tree ([`Ptr::NONE`] for an empty store).
    pub tree: Ptr,
    /// Blocks of the device this store was formatted for.
    pub blocks: u64,
    /// Who this volume is, and what it mirrors. Every root carries it unchanged except where replication
    /// advances [`Identity::mirrors`].
    pub id: Identity,
    /// The top of the allocation map as of this commit ([`crate::map`]); [`Ptr::NONE`]: this root has no map,
    /// and a mount walks every tree.
    pub map: Ptr,
    /// The dead list as of this commit: runs no newer root names, waiting for older roots to leave the ring
    /// ([`crate::ledger`]). [`Ptr::NONE`] with `dead_whole`: none wait.
    pub dead: Ptr,
    /// The dead list holds every run that waits. If not (no ledger, or it was off), a mount from the map still
    /// stands, and the next reclaim walks.
    pub dead_whole: bool,
    /// The first map leaf not yet refreshed since a walk freed blocks without rewriting the leaves that held them
    /// ([`crate::map::SWEEP`]); past the last leaf: none. A mount from a map with leaves left may keep blocks
    /// that are free, so its next reclaim walks.
    pub sweep: u64,
}

/// A volume's identity (ADR 0077: the secondary is its own volume, never a block range of the primary).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    /// This volume, chosen at random when it is formatted. All zero only for a test volume ([`crate::Fs::format`]).
    pub volume: [u8; 16],
    /// For a secondary: the primary it holds a replica of. All zero for a primary.
    pub primary: [u8; 16],
    /// For a secondary: the primary's generation whose objects the last replication published here (0: none
    /// yet). Published is not verified: a replica counts only after it is read back ([`crate::replica`]).
    pub mirrors: u64,
}

impl Identity {
    /// A secondary is a volume that names a primary.
    pub fn is_secondary(&self) -> bool {
        self.primary != [0; 16]
    }
}

impl Root {
    /// The slot generation `g` is written to.
    pub fn slot(generation: u64) -> u64 {
        generation % RING
    }

    pub fn encode(&self, out: &mut Block) {
        out.fill(0);
        let mut at = 0usize;
        let mut put = |bytes: &[u8]| {
            for (o, b) in out.iter_mut().skip(at).zip(bytes) {
                *o = *b;
            }
            at += bytes.len();
        };
        put(MAGIC);
        put(&self.generation.to_le_bytes());
        put(&self.blocks.to_le_bytes());
        let mut p = [0u8; Ptr::BYTES];
        self.tree.put(&mut p);
        put(&p);
        put(&self.id.volume);
        put(&self.id.primary);
        put(&self.id.mirrors.to_le_bytes());
        put(&SUITE.to_le_bytes());
        self.map.put(&mut p);
        put(&p);
        self.dead.put(&mut p);
        put(&p);
        put(&[u8::from(self.dead_whole)]);
        put(&self.sweep.to_le_bytes());
        let s = sum_in(ROOT, out.get(..SUM_AT).unwrap_or(&[]));
        for (o, b) in out.iter_mut().skip(SUM_AT).zip(s) {
            *o = b;
        }
    }

    /// The root in `b`, if `b` is a whole root block.
    pub fn decode(b: &Block) -> Option<Root> {
        let (body, tail) = b.split_at_checked(SUM_AT)?;
        if body.get(..8)? != MAGIC || tail != sum_in(ROOT, body) {
            return None;
        }
        let word = |at: usize| -> Option<u64> { Some(u64::from_le_bytes(body.get(at..at + 8)?.try_into().ok()?)) };
        let at = 24 + Ptr::BYTES;
        let id16 = |at: usize| -> Option<[u8; 16]> { body.get(at..at + 16)?.try_into().ok() };
        let id = Identity { volume: id16(at)?, primary: id16(at + 16)?, mirrors: word(at + 32)? };
        let at = at + 40;
        let suite = u16::from_le_bytes(body.get(at..at + 2)?.try_into().ok()?);
        if suite != SUITE {
            return None;
        }
        let at = at + 2;
        let map = Ptr::get(body.get(at..at + Ptr::BYTES)?);
        let dead = Ptr::get(body.get(at + Ptr::BYTES..at + 2 * Ptr::BYTES)?);
        let dead_whole = *body.get(at + 2 * Ptr::BYTES)? == 1;
        let sweep = word(at + 2 * Ptr::BYTES + 1)?;
        let tree = Ptr::get(body.get(24..24 + Ptr::BYTES)?);
        let root = Root { generation: word(8)?, blocks: word(16)?, tree, id, map, dead, dead_whole, sweep };
        (root.generation != 0).then_some(root)
    }
}
