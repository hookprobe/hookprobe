// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A disk in memory that can lose power (host only): the crash harness's device.
//!
//! [`Recorder`] behaves as a disk and writes down every write and flush. From that record,
//! [`Recorder::image_at`] builds what a real drive may hold if the power went after the first `cut` events:
//! every write before the last completed flush, and of the writes after it whichever the caller says survived,
//! whole or torn. [`Ram`] is the plain disk such an image is mounted from.
use crate::{Block, BlockDev, IoError, BLOCK};

/// A plain disk in memory.
#[derive(Clone)]
pub struct Ram {
    pub blocks: Vec<Block>,
}

impl Ram {
    pub fn new(blocks: usize) -> Self {
        Self { blocks: vec![[0u8; BLOCK]; blocks] }
    }
}

impl BlockDev for Ram {
    fn blocks(&self) -> u64 {
        self.blocks.len() as u64
    }
    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError> {
        *out = *self.blocks.get(n as usize).ok_or(IoError::Range)?;
        Ok(())
    }
    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError> {
        *self.blocks.get_mut(n as usize).ok_or(IoError::Range)? = *data;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// What a device was asked to do.
#[derive(Clone)]
pub enum Event {
    Write(u64, Box<Block>),
    Flush,
}

/// What became of one unflushed write when the power went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// It never reached the medium.
    Lost,
    /// It is on the medium, whole.
    Kept,
    /// Only its first half is on the medium; the second half is what was there before.
    TornHead,
    /// Only its second half is.
    TornTail,
}

/// A disk that records what it is asked to do.
pub struct Recorder {
    /// The disk before the first recorded event.
    base: Ram,
    now: Ram,
    pub events: Vec<Event>,
}

impl Recorder {
    /// Start recording on top of `base`.
    pub fn new(base: Ram) -> Self {
        Self { now: base.clone(), base, events: vec![] }
    }

    /// Index of the last flush among the first `cut` events (everything before it is on the medium).
    pub fn durable(&self, cut: usize) -> usize {
        self.events.iter().take(cut).rposition(|e| matches!(e, Event::Flush)).map_or(0, |i| i + 1)
    }

    /// The writes among the first `cut` events that no flush had confirmed: their indices in `events`.
    pub fn pending(&self, cut: usize) -> Vec<usize> {
        (self.durable(cut)..cut.min(self.events.len())).filter(|i| matches!(self.events.get(*i), Some(Event::Write(..)))).collect()
    }

    /// The disk a drive may hold if the power went after the first `cut` events, with `fate(i)` deciding each
    /// unflushed write `i` (an index into `events`). The surviving writes are applied in their order.
    pub fn image_at(&self, cut: usize, fate: &dyn Fn(usize) -> Fate) -> Ram {
        let mut disk = self.base.clone();
        let durable = self.durable(cut);
        for (i, e) in self.events.iter().enumerate().take(cut) {
            let Event::Write(n, data) = e else { continue };
            let how = if i < durable { Fate::Kept } else { fate(i) };
            let Some(slot) = disk.blocks.get_mut(*n as usize) else { continue };
            let half = BLOCK / 2;
            match how {
                Fate::Lost => {}
                Fate::Kept => *slot = **data,
                Fate::TornHead => slot[..half].copy_from_slice(&data[..half]),
                Fate::TornTail => slot[half..].copy_from_slice(&data[half..]),
            }
        }
        disk
    }
}

impl BlockDev for Recorder {
    fn blocks(&self) -> u64 {
        self.now.blocks()
    }
    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError> {
        self.now.read(n, out)
    }
    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError> {
        self.now.write(n, data)?;
        self.events.push(Event::Write(n, Box::new(*data)));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.events.push(Event::Flush);
        Ok(())
    }
}
