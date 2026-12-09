// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The root block and the ring it lives in.
//!
//! The first [`RING`] blocks of the device are root slots. A commit writes generation `g` into slot
//! `g mod RING`, so the ring always holds the last `RING` roots. A slot counts only if its magic, its place
//! and its checksum are right: a root torn by a loss of power is simply not there.
use crate::{sum, Block, Ptr, BLOCK};

/// Root slots, and so the number of recent states that stay whole on the device.
pub const RING: u64 = 8;
const MAGIC: &[u8; 8] = b"HPSF\0\0\0\x01";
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
        let s = sum(out.get(..SUM_AT).unwrap_or(&[]));
        for (o, b) in out.iter_mut().skip(SUM_AT).zip(s) {
            *o = b;
        }
    }

    /// The root in `b`, if `b` is a whole root block.
    pub fn decode(b: &Block) -> Option<Root> {
        let (body, tail) = b.split_at_checked(SUM_AT)?;
        if body.get(..8)? != MAGIC || tail != sum(body) {
            return None;
        }
        let word = |at: usize| -> Option<u64> { Some(u64::from_le_bytes(body.get(at..at + 8)?.try_into().ok()?)) };
        let at = 24 + Ptr::BYTES;
        let id16 = |at: usize| -> Option<[u8; 16]> { body.get(at..at + 16)?.try_into().ok() };
        let id = Identity { volume: id16(at)?, primary: id16(at + 16)?, mirrors: word(at + 32)? };
        let root = Root { generation: word(8)?, blocks: word(16)?, tree: Ptr::get(body.get(24..at)?), id };
        (root.generation != 0).then_some(root)
    }
}
