// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a device remembers of one node between sessions: the newest root generation it saw and the generation
//! of every object it holds, in a form the shell can keep in a file.
//!
//! The checks of [`crate::Newest`], [`crate::Download::at_least`], [`crate::not_older`] and [`crate::Audit`]
//! are only as good as what the client still knows when it starts again. A client that starts from nothing
//! notices nothing. [`Index`] is that knowledge: it is filled as the client works, written out with
//! [`Index::store`] and read back with [`Index::open`].
//!
//! - One index is one namespace of one node. [`Index::open`] refuses the bytes of another.
//! - The caller gives the room for the entries; nothing is allocated. An entry is 12 bytes in the file.
//! - **The hash at the end finds a file cut short or damaged, not one put back.** Whoever can write the
//!   device's files can put an older index back, and the client then accepts what that older index accepts.
//!   The shell keeps the file where the device keeps its key, and out of what it restores from a backup
//!   without asking.
//! - **The shell writes a new file and renames it over the old one.** A file written in place and cut short by
//!   a crash is refused ([`Error::Damaged`]), and a device with no index is at its first contact again.
//! - Written when the newest root or an entry changed, before the shell shows the change as done.
//!
//! The format, version 1, numbers big-endian: `"HSPI"`, version u8, namespace u8, two bytes 0, the node's
//! identity (32 bytes), the newest root generation u64, the count u32, then for each object its number u32 and
//! its generation u64 in the order of the numbers, then the SHA-256 of everything before.
use crate::{Finding, Newest};
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 4] = b"HSPI";
const FORMAT: u8 = 1;
const HEAD: usize = 4 + 1 + 1 + 2 + 32 + 8 + 4;
const ENTRY: usize = 12;
const HASH: usize = 32;

/// The bytes an index of `objects` entries takes when stored.
pub const fn stored_len(objects: usize) -> usize {
    HEAD + objects * ENTRY + HASH
}

/// Why an index could not be read, written or changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not an index of this format, or its entries are not in order. Nothing of it is used.
    Format,
    /// Cut short or changed since it was written. Nothing of it is used.
    Damaged,
    /// A whole index, of another node or another namespace.
    Other,
    /// More objects than the caller's room holds: `needed` entries.
    Room { needed: usize },
    /// The generation is lower than the one held for this object, or 0. Nothing changed.
    Lower { known: u64, given: u64 },
    /// The root generation is lower than one seen before ([`crate::Error::Rollback`]).
    Rollback { seen: u64, answered: u64 },
}

/// One namespace of one node as this device last knew it.
pub struct Index<'r> {
    node: [u8; 32],
    namespace: u8,
    newest: Newest,
    room: &'r mut [(u32, u64)],
    len: usize,
}

impl<'r> Index<'r> {
    /// A first contact: nothing seen, nothing held.
    pub fn new(node: [u8; 32], namespace: u8, room: &'r mut [(u32, u64)]) -> Self {
        Self { node, namespace, newest: Newest::default(), room, len: 0 }
    }

    /// What [`Index::store`] wrote, for this node and namespace.
    pub fn open(stored: &[u8], node: [u8; 32], namespace: u8, room: &'r mut [(u32, u64)]) -> Result<Self, Error> {
        if stored.len() < 5 || &stored[..4] != MAGIC || stored[4] != FORMAT {
            return Err(Error::Format);
        }
        if stored.len() < stored_len(0) {
            return Err(Error::Damaged);
        }
        let (body, hash) = stored.split_at(stored.len() - HASH);
        if Sha256::digest(body).as_slice() != hash {
            return Err(Error::Damaged);
        }
        let be32 = |at: usize| u32::from_be_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
        let be64 = |at: usize| ((be32(at) as u64) << 32) | be32(at + 4) as u64;
        let count = be32(HEAD - 4) as usize;
        if body[6..8] != [0, 0] || body.len() != HEAD + count * ENTRY {
            return Err(Error::Format);
        }
        if body[8..40] != node || body[5] != namespace {
            return Err(Error::Other);
        }
        if count > room.len() {
            return Err(Error::Room { needed: count });
        }
        let mut last = None;
        for (i, slot) in room.iter_mut().take(count).enumerate() {
            let at = HEAD + i * ENTRY;
            let (object, generation) = (be32(at), be64(at + 4));
            if generation == 0 || last.is_some_and(|l| object <= l) {
                return Err(Error::Format);
            }
            (*slot, last) = ((object, generation), Some(object));
        }
        Ok(Self { node, namespace, newest: Newest::from(be64(40)), room, len: count })
    }

    /// The index as bytes for the shell's file: how many were written. [`stored_len`] of [`Index::len`] is the
    /// room needed.
    pub fn store(&self, out: &mut [u8]) -> Result<usize, Error> {
        let n = stored_len(self.len);
        let Some(out) = out.get_mut(..n) else { return Err(Error::Room { needed: n }) };
        out[..4].copy_from_slice(MAGIC);
        (out[4], out[5], out[6], out[7]) = (FORMAT, self.namespace, 0, 0);
        out[8..40].copy_from_slice(&self.node);
        out[40..48].copy_from_slice(&self.newest.get().to_be_bytes());
        out[48..52].copy_from_slice(&(self.len as u32).to_be_bytes());
        for (i, (object, generation)) in self.known().iter().enumerate() {
            let at = HEAD + i * ENTRY;
            out[at..at + 4].copy_from_slice(&object.to_be_bytes());
            out[at + 4..at + 12].copy_from_slice(&generation.to_be_bytes());
        }
        let hash = Sha256::digest(&out[..n - HASH]);
        out[n - HASH..].copy_from_slice(&hash);
        Ok(n)
    }

    /// How many objects it holds.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The newest root generation seen from this node (0: none).
    pub fn newest(&self) -> u64 {
        self.newest.get()
    }

    /// A root generation the node answered ([`Newest::see`]). Lower than one seen before: nothing of that answer
    /// is to be used, and nothing here changed.
    pub fn see(&mut self, root_generation: u64) -> Result<(), Error> {
        self.newest.see(root_generation).map_err(|_| Error::Rollback { seen: self.newest.get(), answered: root_generation })
    }

    /// Every object held with its generation, in the order of the numbers: what [`crate::Audit::new`] takes.
    pub fn known(&self) -> &[(u32, u64)] {
        &self.room[..self.len]
    }

    /// The generation held for an object, or 0: what [`crate::Download::at_least`] takes, and the `base` of the
    /// upload that replaces it.
    pub fn floor(&self, object: u32) -> u64 {
        self.find(object).map_or(0, |i| self.room[i].1)
    }

    /// The object is now at this generation: after this device's own commit, or for an object another device
    /// stored or replaced ([`Finding::New`], [`Finding::Newer`]). A lower generation than the one held is
    /// refused; an object deleted and stored again is [`Index::forget`] first, on the owner's word.
    pub fn hold(&mut self, object: u32, generation: u64) -> Result<(), Error> {
        match self.find(object) {
            Ok(i) if generation < self.room[i].1 || generation == 0 => Err(Error::Lower { known: self.room[i].1, given: generation }),
            Ok(i) => {
                self.room[i].1 = generation;
                Ok(())
            }
            Err(_) if generation == 0 => Err(Error::Lower { known: 0, given: 0 }),
            Err(_) if self.len == self.room.len() => Err(Error::Room { needed: self.len + 1 }),
            Err(i) => {
                self.room.copy_within(i..self.len, i + 1);
                self.room[i] = (object, generation);
                self.len += 1;
                Ok(())
            }
        }
    }

    /// The object is no longer held: after this device's own delete, or when the owner accepted that it is gone
    /// or was stored anew ([`Finding::Gone`], [`Finding::Stale`]). The generation it was held at.
    pub fn forget(&mut self, object: u32) -> Option<u64> {
        let i = self.find(object).ok()?;
        let generation = self.room[i].1;
        self.room.copy_within(i + 1..self.len, i);
        self.len -= 1;
        Some(generation)
    }

    /// Take a finding of an audit into the index. `New` and `Newer` are another device's work and need no
    /// question. **`Stale` and `Gone` are given here only after the owner was asked:** the index then holds
    /// what the node lists, and the floor that refused it is gone.
    pub fn accept(&mut self, finding: Finding) -> Result<(), Error> {
        match finding {
            Finding::New { object, generation } => self.hold(object, generation),
            Finding::Newer { object, answered, .. } => self.hold(object, answered),
            Finding::Stale { object, answered, .. } => {
                self.forget(object);
                self.hold(object, answered)
            }
            Finding::Gone { object, .. } => {
                self.forget(object);
                Ok(())
            }
        }
    }

    fn find(&self, object: u32) -> Result<usize, usize> {
        self.known().binary_search_by_key(&object, |e| e.0)
    }
}
