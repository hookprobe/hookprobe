// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0095 D2, right `Store`: what an installed program keeps. Pure over a block device, so every write can be the last one
//! before the power goes in a test.
//!
//! A program has numbered blocks of [`DATA`] bytes, as many as its right says. It never sees where they lie, and cannot name
//! another program's: the kernel puts the place and the key itself.
//!
//! | Sectors of a place | What |
//! |---|---|
//! | 0, 1 | whose data this is: the name and 32 random bytes, twice |
//! | [`HEAD`] + (2 × block + copy) × 8 | the block, twice in turn: 4,032 bytes of data and a tail of 64 |
//!
//! **The old state or the new one.** A write goes to the copy that does not count, its tail last. After a power cut the block
//! has what it had, or what was written.
//!
//! **Sealed.** The key comes from the device's own secret, the program's name and the random bytes ([`Seal`]). Number and
//! version of a block are sealed with it, so blocks cannot change places. Whoever writes to the disk can bring back an
//! older state of a block or destroy it, and read nothing.
//!
//! **Gone is gone.** Taking a program away erases the random bytes: no key opens its blocks again. A new installation starts
//! with none.

use crate::{BlockDev, BlockErr};
use boot_abi::sha256;

/// Bytes of a block that belong to the program.
pub const DATA: usize = 4032;
pub const PAGE: usize = 4096;
/// Most blocks of one program: 16 MiB.
pub const BLOCKS: u32 = 4096;
/// Sectors before the first block of a place.
pub const HEAD: u64 = 16;
/// Sectors of one place.
pub const AREA: u64 = HEAD + BLOCKS as u64 * 2 * 8;
/// Sectors for all.
pub const SECTORS: u64 = AREA * crate::appstore::PLACES as u64;

const MAGIC: &[u8; 8] = b"HQADAT1\0";
// the tail: 24 bytes nonce, 16 bytes tag, version, whose
const VERSION: usize = DATA + 40;
const WHOSE: usize = DATA + 48;
const TAIL: usize = PAGE - 512;

/// How many blocks a right of so many KiB gives.
pub const fn blocks(store_kib: u32) -> u32 {
    let n = store_kib.div_ceil(4);
    if n > BLOCKS { BLOCKS } else { n }
}

/// Seals a block with this program's key. `named` is sealed too, and has to be the same to open it. The first 40 bytes of
/// the tail are the seal's.
pub trait Seal {
    fn seal(&self, named: &[u8], page: &mut [u8; PAGE]) -> bool;
    fn open(&self, named: &[u8], page: &mut [u8; PAGE]) -> bool;
}

/// One program's place. `id` names its random bytes in the tails, so that blocks of a program that is gone count as empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    at: u64,
    id: [u8; 8],
    blocks: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Got {
    /// The block is in the buffer.
    Data,
    /// Never written. The buffer is empty.
    Empty,
    /// It was written and does not open any more. The buffer is empty.
    Damaged,
}

fn head(name: &[u8; 16], random: &[u8; 32]) -> [u8; 512] {
    let mut s = [0; 512];
    s[..8].copy_from_slice(MAGIC);
    s[8..24].copy_from_slice(name);
    s[24..56].copy_from_slice(random);
    let h = sha256::digest(&s[..56]);
    s[56..88].copy_from_slice(&h);
    s
}

const fn area(start: u64, place: usize) -> u64 {
    start + place as u64 * AREA
}

/// The random bytes of this program's data, if it has any. `start` is the first sector for all.
pub fn random<D: BlockDev + ?Sized>(dev: &D, start: u64, place: usize, name: &[u8; 16]) -> Result<Option<[u8; 32]>, BlockErr> {
    for copy in 0..2 {
        let mut s = [0; 512];
        dev.read_block(area(start, place) + copy, &mut s)?;
        let mut r = [0; 32];
        r.copy_from_slice(&s[24..56]);
        if s == head(name, &r) {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// Begin the data of this program. What was in this place before is gone with it.
pub fn begin<D: BlockDev + ?Sized>(dev: &mut D, start: u64, place: usize, name: &[u8; 16], random: &[u8; 32]) -> Result<(), BlockErr> {
    let s = head(name, random);
    for copy in 0..2 {
        dev.write_block(area(start, place) + copy, &s)?;
    }
    dev.flush()?;
    if self::random(dev, start, place, name)? == Some(*random) { Ok(()) } else { Err(BlockErr::Io) }
}

/// Nobody's data any more. Writes only if there is something. Whether there was.
pub fn erase<D: BlockDev + ?Sized>(dev: &mut D, start: u64, place: usize) -> Result<bool, BlockErr> {
    let mut any = false;
    for copy in 0..2 {
        let mut s = [0; 512];
        dev.read_block(area(start, place) + copy, &mut s)?;
        if s != [0; 512] {
            dev.write_block(area(start, place) + copy, &[0; 512])?;
            any = true;
        }
    }
    dev.flush()?;
    Ok(any)
}

/// What of one copy can be said without opening it.
#[derive(Clone, Copy)]
struct Tail {
    ours: bool,
    version: u64,
}

impl Place {
    /// `store_kib` is the program's right.
    pub fn new(start: u64, place: usize, random: &[u8; 32], store_kib: u32) -> Place {
        let mut id = [0; 8];
        id.copy_from_slice(&sha256::digest(random)[..8]);
        Place { at: area(start, place), id, blocks: blocks(store_kib) }
    }
    pub fn blocks(&self) -> u32 {
        self.blocks
    }
    fn sector(&self, block: u32, copy: u64) -> Option<u64> {
        (block < self.blocks).then_some(self.at + HEAD + (2 * block as u64 + copy) * 8)
    }
    fn named(&self, block: u32, version: u64) -> [u8; 20] {
        let mut n = [0; 20];
        n[..8].copy_from_slice(&self.id);
        n[8..12].copy_from_slice(&block.to_le_bytes());
        n[12..].copy_from_slice(&version.to_le_bytes());
        n
    }
    fn tail(&self, page: &[u8; PAGE]) -> Tail {
        let mut v = [0; 8];
        v.copy_from_slice(&page[VERSION..WHOSE]);
        Tail { ours: page[WHOSE..WHOSE + 8] == self.id, version: u64::from_le_bytes(v) }
    }

    /// Read copy `copy` into `page` and open it. The tail as it stands there, and whether the page is good.
    fn copy<D: BlockDev + ?Sized>(&self, dev: &D, key: &impl Seal, block: u32, copy: u64, page: &mut [u8; PAGE]) -> Result<(Tail, bool), BlockErr> {
        dev.read_blocks(self.sector(block, copy).ok_or(BlockErr::OutOfRange)?, page)?;
        let t = self.tail(page);
        Ok((t, t.ours && key.open(&self.named(block, t.version), page)))
    }

    /// Both copies: the tails, and which are good. `page` has the newest good one at the end, if there is one.
    fn both<D: BlockDev + ?Sized>(&self, dev: &D, key: &impl Seal, block: u32, page: &mut [u8; PAGE]) -> Result<([(Tail, bool); 2], Option<u64>), BlockErr> {
        let a = self.copy(dev, key, block, 0, page)?;
        let b = self.copy(dev, key, block, 1, page)?;
        let newest = match (a.1, b.1) {
            (true, true) if a.0.version > b.0.version => Some(0),
            (true, false) => Some(0),
            (_, true) => Some(1),
            (false, false) => None,
        };
        if newest == Some(0) && !self.copy(dev, key, block, 0, page)?.1 {
            return Err(BlockErr::Io); // it was good a moment ago
        }
        Ok(([a, b], newest))
    }

    /// Read one block. The data is `page[..DATA]`.
    pub fn read<D: BlockDev + ?Sized>(&self, dev: &D, key: &impl Seal, block: u32, page: &mut [u8; PAGE]) -> Result<Got, BlockErr> {
        let (copies, newest) = self.both(dev, key, block, page)?;
        let good = newest.map_or(0, |n| copies[n as usize].0.version);
        // The tail is written last. So a copy with our tail was whole once, and one newer than the good one was what the
        // program wrote last: it must not quietly get the state before.
        let lost = copies.iter().any(|(t, ok)| t.ours && !ok && t.version >= good);
        match newest {
            Some(_) if !lost => Ok(Got::Data),
            _ => {
                page.fill(0);
                Ok(if lost { Got::Damaged } else { Got::Empty })
            }
        }
    }

    /// Write one block: `page[..DATA]`. Read back before this says that it is done. `page` is used up.
    pub fn write<D: BlockDev + ?Sized>(&self, dev: &mut D, key: &impl Seal, block: u32, page: &mut [u8; PAGE], room: &mut [u8; PAGE]) -> Result<(), BlockErr> {
        let (copies, newest) = self.both(dev, key, block, room)?;
        let version = newest.map_or(0, |n| copies[n as usize].0.version).checked_add(1).ok_or(BlockErr::OutOfRange)?;
        let to = newest.map_or(0, |n| 1 - n);
        page[DATA..].fill(0);
        page[VERSION..WHOSE].copy_from_slice(&version.to_le_bytes());
        page[WHOSE..WHOSE + 8].copy_from_slice(&self.id);
        if !key.seal(&self.named(block, version), page) {
            return Err(BlockErr::Io);
        }
        let at = self.sector(block, to).ok_or(BlockErr::OutOfRange)?;
        // An old tail of ours must not stand behind new data: it goes first, and the new one comes last.
        if copies[to as usize].0.ours {
            dev.write_block(at + 7, &[0; 512])?;
            dev.flush()?;
        }
        let (sectors, _) = page.as_chunks::<512>();
        for (k, s) in sectors.iter().enumerate() {
            if k == 7 {
                dev.flush()?;
            }
            dev.write_block(at + k as u64, s)?;
        }
        // Two damaged copies: the other one would go on saying that something is lost.
        if newest.is_none() && copies[1].0.ours {
            dev.write_block(self.sector(block, 1).ok_or(BlockErr::OutOfRange)? + 7, &[0; 512])?;
        }
        dev.flush()?;
        if self.copy(dev, key, block, to, room)?.1 { Ok(()) } else { Err(BlockErr::Io) }
    }
}

const _: () = assert!(WHOSE + 8 <= PAGE && TAIL < DATA && VERSION > TAIL);
const _: () = assert!(app_rights::Kind::Store.limits().1 == BLOCKS * 4);
#[cfg(test)]
#[path = "appdata_tests.rs"]
mod tests;
