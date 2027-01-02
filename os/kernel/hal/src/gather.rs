// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A disk that is asked for single sectors and would rather have large pieces (ADR 0097 A1, for [`crate::appstore`] and
//! [`crate::appdata`] on a cloud machine). Over its disk every command is a journey through the network, whatever its size: a package
//! of 1 MiB is 2,048 journeys sector by sector, and 16 in pieces of 64 KiB.
//!
//! Sectors written one behind the other are held until the piece is full, another place is written, or [`BlockDev::flush`]. They
//! reach the disk in the order they came. What is held is read back from here. So to its user this is a disk with a write cache, as [`BlockDev::flush`] describes one.
//!
//! **An error belongs to everything since the last flush that was good.** The write that is refused may be an earlier one than the one that
//! hears of it. Both stores give up at the first error, and name what they wrote only after a flush.

use crate::pagestore::Medium;
use crate::{BlockDev, BlockErr};

pub struct Gather<'a, M> {
    disk: M,
    sectors: u64,
    piece: &'a mut [u8],
    /// The first sector that is held, and how many bytes.
    at: u64,
    held: usize,
}

impl<'a, M: Medium> Gather<'a, M> {
    /// `piece`: room for the largest one, in whole sectors. `None`: no room for one sector.
    pub fn new(disk: M, sectors: u64, piece: &'a mut [u8]) -> Option<Self> {
        let whole = piece.len() / 512 * 512;
        let piece = piece.get_mut(..whole).filter(|p| !p.is_empty())?;
        Some(Gather { disk, sectors, piece, at: 0, held: 0 })
    }

    fn pass_on(&mut self) -> Result<(), BlockErr> {
        match core::mem::take(&mut self.held) {
            0 => Ok(()),
            n => self.disk.write(self.at, &self.piece[..n]),
        }
    }
}

impl<M: Medium> BlockDev for Gather<'_, M> {
    fn block_count(&self) -> u64 {
        self.sectors
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        self.read_blocks(lba, buf)
    }
    fn read_blocks(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
        let n = out.len() as u64 / 512;
        if !out.len().is_multiple_of(512) || lba.checked_add(n).is_none_or(|end| end > self.sectors) {
            return Err(BlockErr::OutOfRange);
        }
        if out.is_empty() {
            return Ok(());
        }
        self.disk.read(lba, out)?;
        for (k, held) in (self.at..).zip(self.piece[..self.held].chunks_exact(512)) {
            if (lba..lba + n).contains(&k) {
                out[(k - lba) as usize * 512..][..512].copy_from_slice(held);
            }
        }
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        if lba >= self.sectors {
            return Err(BlockErr::OutOfRange);
        }
        if self.held == self.piece.len() || self.held > 0 && lba != self.at + self.held as u64 / 512 {
            self.pass_on()?;
        }
        if self.held == 0 {
            self.at = lba;
        }
        self.piece[self.held..][..512].copy_from_slice(buf);
        self.held += 512;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockErr> {
        self.pass_on()?;
        self.disk.flush()
    }
}

#[cfg(test)]
#[path = "gather_tests.rs"]
mod tests;
