// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! [`Stored`] as bytes, in two copies, so that a write cut short is not read as a whole
//! one.
//!
//! The rules of this crate ask that what is stored "be written whole or not at all".
//! No store does that by itself: power can go while a write is under way. Here the
//! state is kept twice. Each copy carries a number that goes up by one with every
//! write, and a checksum. A write goes only to the copy that does not hold the newest
//! state, so the newest state stays untouched until its successor is whole.
//!
//! This module holds no storage and does no input or output. It turns a state into the
//! bytes of a copy ([`encode`]), says what two copies hold ([`load`]), and says which
//! copy to write next and with what ([`next`]).
//!
//! # A copy
//!
//! [`COPY_LEN`] bytes, numbers little-endian:
//!
//! | Bytes | |
//! |---|---|
//! | 0–3 | the write's number: 1 to 2³² − 2 |
//! | 4 | the layout: 2 |
//! | 5 | the kept slot |
//! | 6 | 0 no trial, 1 a trial in slot 0, 2 a trial in slot 1, 3 no trial and the slot that is not kept holds nothing proven |
//! | 7 | the trial's starts left |
//! | 8–11 | the floor |
//! | 12–15 | the version counter the trial was offered with |
//! | 16–19 | the write's number again |
//! | 20–23 | CRC-32 of bytes 0 to 19 |
//!
//! A state has one form. A copy is whole only when it is, byte for byte, what
//! [`encode`] gives for the number and state read from it. So the numbers 0 and
//! 2³² − 1 are never whole, and neither is a store of all zeros or one that was erased
//! to all ones.
//!
//! # What is promised, and on what
//!
//! **If** a write changes no byte outside the copy it is aimed at, and the bytes of a
//! copy are written from the first to the last, over a whole copy or over bytes all
//! erased to zeros or all to ones, **then** after a write cut at any byte [`load`]
//! gives the state before the write or the state being written, and nothing else. In
//! those cases a cut copy is whole only if it is byte for byte the old copy or the new
//! one: the number stands at both ends, and the two must agree. (Zeros and ones are the
//! two numbers no write has. Over bytes erased to another value the write whose number
//! is that byte four times would find its number standing at the end before it got
//! there, and only the checksum would be left.)
//!
//! For anything else in a cut copy (a cut over an earlier cut, an erase that stopped
//! half way, bytes that decayed) only the checksum stands in the way: random bytes pass
//! it about once in 2³² times.
//!
//! # What is not
//!
//! - **The checksum is against accidents.** Whoever can write the store can write any
//!   state with a right checksum, a lower floor included. The floor still has to be
//!   kept where a running image cannot write.
//! - **One copy lost can take the state back one write**, until both copies hold the
//!   same state ([`Loaded::settled`]). A caller that writes a state twice, each time to
//!   the copy [`next`] names, can then lose either copy and keep the state. Between the
//!   two writes, losing the newer copy brings the older state back, and with it a lower
//!   floor if the write was the keeping of an image.
//! - **A store that changes between two reads, or a write that reports success and did
//!   not happen**, is not covered. A caller reads back what it wrote before it acts on
//!   it.
//! - **Wear.** Every write is a write to the store. The number ends at 2³² − 2 and
//!   [`next`] then refuses.

use crate::{Stored, Trial};

/// The bytes of one copy.
pub const COPY_LEN: usize = 24;

/// The bytes the checksum covers.
const BODY: usize = 20;
/// Layout 1 had no mark for an unproven slot. No store was ever written with it.
const LAYOUT: u8 = 2;

/// CRC-32 as zlib computes it: reflected, polynomial `EDB88320`, started and finished
/// with all ones. Bit by bit, with no table: it runs over 20 bytes.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= *byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// The bytes of a copy holding `stored` as write number `seq`. `None` for the numbers
/// 0 and 2³² − 1, and for a state that is not [`Stored::readable`].
pub fn encode(seq: u32, stored: &Stored) -> Option<[u8; COPY_LEN]> {
    if seq == 0 || seq == u32::MAX || !stored.readable() {
        return None;
    }
    let mut out = [0u8; COPY_LEN];
    out[0..4].copy_from_slice(&seq.to_le_bytes());
    out[4] = LAYOUT;
    out[5] = stored.active;
    out[6] = if stored.unproven { 3 } else { 0 };
    if let Some(trial) = stored.trial {
        out[6] = 1 + trial.slot;
        out[7] = trial.starts_left;
        out[12..16].copy_from_slice(&trial.offered.to_le_bytes());
    }
    out[8..12].copy_from_slice(&stored.floor.to_le_bytes());
    out[16..20].copy_from_slice(&seq.to_le_bytes());
    let sum = crc32(&out[..BODY]);
    out[BODY..].copy_from_slice(&sum.to_le_bytes());
    Some(out)
}

/// The write's number and the state in a copy, if the copy is whole.
pub fn decode(bytes: &[u8]) -> Option<(u32, Stored)> {
    let bytes: &[u8; COPY_LEN] = bytes.try_into().ok()?;
    let word = |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let trial = matches!(bytes[6], 1 | 2).then(|| Trial { slot: bytes[6] - 1, starts_left: bytes[7], offered: word(12) });
    let (seq, stored) = (word(0), Stored { active: bytes[5], floor: word(8), trial, unproven: bytes[6] != 0 });
    // Whole only as the one form this state has. This one comparison is every check:
    // the layout, a slot that exists, zeros where there is no trial, the number at
    // both ends, the checksum.
    (encode(seq, &stored)? == *bytes).then_some((seq, stored))
}

/// The newest state the two copies hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loaded {
    pub stored: Stored,
    /// The number of the write that put it there.
    pub seq: u32,
    /// The copy it was read from: 0 or 1.
    pub copy: u8,
    /// The other copy is whole too and holds the same state.
    pub settled: bool,
}

/// What two copies hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// Neither copy is whole. A unit that finds this starts its recovery image.
    Nothing,
    /// Both are whole, and this code did not write both: their numbers are not
    /// neighbours, or the newer one has the lower floor. Nothing is taken from either.
    Contradiction,
    Loaded(Loaded),
}

/// Read both copies. A slice of another length than [`COPY_LEN`] is a copy that is not
/// whole.
pub fn load(copies: [&[u8]; 2]) -> Read {
    let found = |stored, seq, copy, settled| Read::Loaded(Loaded { stored, seq, copy, settled });
    match (decode(copies[0]), decode(copies[1])) {
        (None, None) => Read::Nothing,
        (Some((seq, stored)), None) => found(stored, seq, 0, false),
        (None, Some((seq, stored))) => found(stored, seq, 1, false),
        (Some(first), Some(second)) => {
            let (copy, newer, older) = if first.0 > second.0 { (0, first, second) } else { (1, second, first) };
            if newer.0 - older.0 != 1 || newer.1.floor < older.1.floor {
                return Read::Contradiction;
            }
            found(newer.1, newer.0, copy, newer.1 == older.1)
        }
    }
}

/// One write: these bytes to this copy, and to no other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Write {
    pub copy: u8,
    pub bytes: [u8; COPY_LEN],
}

/// Why [`next`] names no write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The state is not [`Stored::readable`].
    NotReadable,
    /// The store holds a [`Read::Contradiction`]. Both copies have to be erased first,
    /// and that is not a running image's to do.
    Contradiction,
    /// The state has a lower floor than the one the store holds.
    FloorWouldFall,
    /// The store has been written 2³² − 2 times.
    Spent,
}

/// The write that stores `stored` after what was read: to the copy that does not hold
/// the newest state, or to copy 0 of a store that holds nothing.
///
/// Storing the state the store already holds is allowed and is how a state is settled;
/// a caller that finds its state there and [`Loaded::settled`] need not write.
pub fn next(read: &Read, stored: &Stored) -> Result<Write, Refusal> {
    if !stored.readable() {
        return Err(Refusal::NotReadable);
    }
    let (copy, seq) = match read {
        Read::Nothing => (0, Some(1)),
        Read::Contradiction => return Err(Refusal::Contradiction),
        Read::Loaded(held) if stored.floor < held.stored.floor => return Err(Refusal::FloorWouldFall),
        Read::Loaded(held) => ((held.copy == 0) as u8, held.seq.checked_add(1)),
    };
    let bytes = seq.and_then(|seq| encode(seq, stored)).ok_or(Refusal::Spent)?;
    Ok(Write { copy, bytes })
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
