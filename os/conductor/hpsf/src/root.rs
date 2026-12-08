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
        let root = Root { generation: word(8)?, blocks: word(16)?, tree: Ptr::get(body.get(24..24 + Ptr::BYTES)?) };
        (root.generation != 0).then_some(root)
    }
}
