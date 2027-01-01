// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The disk of a cloud machine behind virtio-scsi (Oracle A1): which commands are sent and what the answers mean.
//! Sources: virtio 1.x (SCSI host device), SCSI primary and block commands (SPC-4, SBC-3). No memory, no registers: the arch
//! crate brings a [`Bus`] that carries one command, and the tests bring one that lies.
//!
//! **Writing is refused everywhere** until [`Disk::open_writes`] opens one partition, and that is never the boot
//! partition. The one exception is [`Disk::lay_out`], which writes the five sectors of a table on a disk it has found empty. **[`Disk::flush`] says yes only for writes the disk still has:** a disk that was reset after a write may
//! have forgotten it, so the next flush fails instead of confirming a loss. A disk that says it has no write cache is not
//! told to empty one: Oracle's disk refuses that command (2026-12-29).

use crate::gpt::{self, Part};
use crate::{BlockDev, BlockErr};
use core::cell::Cell;

/// Bytes of a request's head and of an answer's head, with the sizes a device has after a reset (32 command, 96 sense).
pub const REQ: usize = 51;
pub const RESP: usize = 108;
pub const CDB: usize = 32;
/// The most data of one command.
pub const MAX_DATA: usize = 64 * 1024;

/// Tries of one command that the disk asks to repeat, and the pause between them: 5 s together.
const TRIES: u32 = 500;
const PAUSE_MS: u32 = 10;
/// Disks looked at, and the units one target may list.
const DISKS: usize = 8;
const UNITS: usize = 32;

/// Address of a disk: target and logical unit, as virtio-scsi writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit {
    pub target: u8,
    pub lun: u16,
}
impl Unit {
    fn bytes(self) -> [u8; 8] {
        let [hi, lo] = self.lun.to_be_bytes();
        [1, self.target, 0x40 | (hi & 0x3f), lo, 0, 0, 0, 0]
    }
}

pub enum Data<'a> {
    None,
    In(&'a mut [u8]),
    Out(&'a [u8]),
}
impl Data<'_> {
    pub fn len(&self) -> usize {
        match self {
            Data::None => 0,
            Data::In(b) => b.len(),
            Data::Out(b) => b.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Carries one command at a time. `None` means that the device is gone for good: it did not answer in time, and the bus has
/// stopped it, because it could still write into the memory it was given.
pub trait Bus {
    fn run(&self, request: &[u8; REQ], data: Data<'_>) -> Option<[u8; RESP]>;
    fn pause(&self, ms: u32);
}

/// Two disks at one controller, one after the other.
impl<B: Bus + ?Sized> Bus for &B {
    fn run(&self, request: &[u8; REQ], data: Data<'_>) -> Option<[u8; RESP]> {
        (**self).run(request, data)
    }
    fn pause(&self, ms: u32) {
        (**self).pause(ms);
    }
}

/// What [`Disk::find`] says when every disk answered and none was taken. Every other word of it means that not all were seen.
pub const NO_DISK: &str = "no disk with 512-byte sectors";
pub const NOT_THE_ONE: &str = "disks, but none is the one";

/// The head of a request. `id` tells requests apart; the queue holds one at a time.
fn request(unit: Unit, id: u64, cdb: &[u8]) -> [u8; REQ] {
    let mut r = [0u8; REQ];
    r[..8].copy_from_slice(&unit.bytes());
    r[8..16].copy_from_slice(&id.to_le_bytes());
    // 16 simple task, 17 priority, 18 reference number: all 0
    for (to, from) in r[19..].iter_mut().zip(cdb) {
        *to = *from;
    }
    r
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    /// Done, with so many bytes left over.
    Done(u32),
    Again,
    /// As `Again`, and what was written and not flushed may be lost.
    AgainAfterReset,
    Absent,
    ReadOnly,
    /// An earlier command failed, so a write that was answered with yes did not reach the disk.
    Earlier,
    /// The disk does not know this command.
    Unknown,
    Failed,
}

/// The last command that the disk refused, for the log: response, status, sense key and the two codes behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    pub command: u8,
    pub response: u8,
    pub status: u8,
    pub sense: (u8, u8, u8),
}

/// Key and codes, and whether they belong to an earlier command. Only bytes that the device says it wrote are read.
fn sense(r: &[u8; RESP]) -> Option<((u8, u8, u8), bool)> {
    let n = u32::from_le_bytes([r[0], r[1], r[2], r[3]]) as usize;
    let b = |i: usize| if i < n { r[12 + i] } else { 0 };
    let code = b(0) & 0x7f;
    match code {
        0x70 | 0x71 => Some(((b(2) & 15, b(12), b(13)), code == 0x71)),
        0x72 | 0x73 => Some(((b(1) & 15, b(2), b(3)), code == 0x73)),
        _ => None,
    }
}

fn judge(r: &[u8; RESP]) -> Said {
    let resid = u32::from_le_bytes([r[4], r[5], r[6], r[7]]);
    match (r[11], r[10]) {
        (0, 0) => Said::Done(resid),
        (0, 2) => {
            let codes = match sense(r) {
                Some((_, true)) => return Said::Earlier,
                Some((codes, false)) => codes,
                None => return Said::Failed,
            };
            match codes {
                (1, ..) => Said::Done(resid),
                (2, 4, 1) => Said::Again, // becoming ready
                (6, 0x29, _) => Said::AgainAfterReset,
                (6, ..) | (0xb, ..) => Said::Again,
                (5, ..) => Said::Unknown,
                (7, ..) => Said::ReadOnly,
                _ => Said::Failed,
            }
        }
        (0, 0x08 | 0x28) | (5, _) => Said::Again, // busy, queue full
        (4, _) => Said::AgainAfterReset,
        (3, _) => Said::Absent,
        _ => Said::Failed,
    }
}

/// One disk with sectors of 512 bytes.
pub struct Disk<B: Bus> {
    bus: B,
    unit: Unit,
    sectors: u64,
    /// Bytes of one command.
    step: usize,
    id: Cell<u64>,
    /// First and last sector that may be written.
    window: Option<(u64, u64)>,
    /// Written since the last good flush; and: such writes may be lost.
    dirty: Cell<bool>,
    lost: Cell<bool>,
    refused: Cell<Option<Refused>>,
}

impl<B: Bus> Disk<B> {
    /// The first disk that `pick` takes, targets and units in rising order. `targets` is the highest target number, `step`
    /// the most bytes that the controller takes in one command. The error says what was seen.
    pub fn find(bus: B, targets: u16, step: usize, mut pick: impl FnMut(&Self) -> bool) -> Result<Self, &'static str> {
        let step = step.min(MAX_DATA) & !511;
        if step == 0 {
            return Err("the controller takes less than a sector");
        }
        let mut d = Disk { bus, unit: Unit { target: 0, lun: 0 }, sectors: 0, step, id: Cell::new(0), window: None, dirty: Cell::new(false), lost: Cell::new(false), refused: Cell::new(None) };
        let mut seen = 0;
        for target in 0..=targets.min(255) as u8 {
            let mut luns = [0u16; UNITS];
            let Some(n) = d.units(target, &mut luns)? else { continue };
            for &lun in luns.iter().take(n) {
                d.unit = Unit { target, lun };
                let Some(sectors) = d.size()? else { continue };
                d.sectors = sectors;
                if pick(&d) {
                    return Ok(d);
                }
                seen += 1;
                if seen == DISKS {
                    return Err("too many disks, none is the one");
                }
            }
        }
        Err(if seen == 0 { NO_DISK } else { NOT_THE_ONE })
    }

    pub fn unit(&self) -> Unit {
        self.unit
    }

    pub fn refused(&self) -> Option<Refused> {
        self.refused.get()
    }

    /// Whether the disk keeps writes in a cache that a power cut empties, as it says itself. `None`: it does not say.
    pub fn write_cache(&self) -> Option<bool> {
        // the caching page (8) without block descriptors, in the short form and then in the long one
        let mut b = [0u8; 36];
        let (got, head, blocks) = match self.ask(self.unit, &[0x1a, 8, 8, 0, 36, 0], &mut b) {
            Ok(got) => (got.min(usize::from(b[0]) + 1), 4, usize::from(b[3])),
            Err(Said::Unknown) => {
                b = [0; 36];
                let got = self.ask(self.unit, &[0x5a, 8, 8, 0, 0, 0, 0, 0, 36, 0], &mut b).ok()?;
                (got.min(usize::from(u16::from_be_bytes([b[0], b[1]])) + 2), 8, usize::from(u16::from_be_bytes([b[6], b[7]])))
            }
            _ => return None,
        };
        match b.get(..got)?.get(head + blocks..)? {
            [code, len, flags, ..] if code & 0x7f == 8 && *len > 0 => Some(flags & 4 != 0),
            _ => None,
        }
    }

    /// Send `cdb` to the unit until it is done. The bytes left over are the answer.
    fn send(&self, unit: Unit, cdb: &[u8], data: &mut Data<'_>) -> Result<u32, Said> {
        for t in 0..TRIES {
            self.id.set(self.id.get().wrapping_add(1));
            let one = match data {
                Data::None => Data::None,
                Data::In(b) => Data::In(b),
                Data::Out(b) => Data::Out(b),
            };
            let answer = self.bus.run(&request(unit, self.id.get(), cdb), one).ok_or(Said::Failed)?;
            let said = judge(&answer);
            if !matches!(said, Said::Done(_)) {
                self.refused.set(Some(Refused { command: cdb[0], response: answer[11], status: answer[10], sense: sense(&answer).map_or((0, 0, 0), |s| s.0) }));
            }
            match said {
                Said::Done(left) => return Ok(left),
                Said::Again | Said::AgainAfterReset => {
                    if said == Said::AgainAfterReset && self.dirty.get() {
                        self.lost.set(true);
                    }
                    if t > 0 {
                        self.bus.pause(PAUSE_MS);
                    }
                }
                Said::Earlier => {
                    self.lost.set(true);
                    return Err(Said::Failed);
                }
                other => return Err(other),
            }
        }
        Err(Said::Failed)
    }

    /// Send a command that answers with data; how many bytes came.
    fn ask(&self, unit: Unit, cdb: &[u8], out: &mut [u8]) -> Result<usize, Said> {
        let n = out.len();
        let left = self.send(unit, cdb, &mut Data::In(out))?;
        Ok(n.saturating_sub(left as usize))
    }

    /// The units of a target. `None`: nobody there. Unit 0 answers for the others, whether or not it is a disk.
    fn units(&self, target: u8, out: &mut [u16; UNITS]) -> Result<Option<usize>, &'static str> {
        let mut b = [0u8; 8 + 8 * UNITS];
        let mut cdb = [0u8; 12];
        cdb[0] = 0xa0;
        cdb[6..10].copy_from_slice(&(b.len() as u32).to_be_bytes());
        let got = match self.ask(Unit { target, lun: 0 }, &cdb, &mut b) {
            Ok(got) if got >= 8 => got,
            Err(Said::Absent) => return Ok(None),
            Err(Said::Failed) => return Err("the controller does not answer"),
            // it cannot list them: unit 0 is all that is asked for
            _ => return Ok(Some(1)),
        };
        let said = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
        let mut n = 0;
        for e in b[8..got].chunks_exact(8).take(said / 8) {
            // one level, in the simple (0) or the flat (1) form; anything else is not a disk of this kind of machine
            let lun = match (e[0] >> 6, e[0] & 0x3f) {
                (0, 0) => u16::from(e[1]),
                (1, hi) => u16::from_be_bytes([hi, e[1]]),
                _ => continue,
            };
            if let Some(to) = out.get_mut(n).filter(|_| e[2..] == [0; 6]) {
                *to = lun;
                n += 1;
            }
        }
        out[..n].sort_unstable();
        Ok(Some(n))
    }

    /// Sectors of the unit, if it is a disk that can be used here.
    fn size(&self) -> Result<Option<u64>, &'static str> {
        const GONE: &str = "a disk does not answer";
        let mut b = [0u8; 36];
        match self.ask(self.unit, &[0x12, 0, 0, 0, 36, 0], &mut b) {
            Ok(got) if got >= 1 && b[0] == 0 => {} // a connected unit (bits 5 to 7) that is a disk (0)
            Err(Said::Failed) => return Err(GONE),
            _ => return Ok(None),
        }
        let mut b = [0u8; 32];
        let mut cdb = [0u8; 16];
        (cdb[0], cdb[1], cdb[13]) = (0x9e, 0x10, 32);
        let (last, block) = match self.ask(self.unit, &cdb, &mut b) {
            Ok(got) if got >= 12 => (u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]), u32::from_be_bytes([b[8], b[9], b[10], b[11]])),
            Err(Said::Unknown) => {
                let mut b = [0u8; 8];
                match self.ask(self.unit, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], &mut b) {
                    Ok(8) if b[..4] != [0xff; 4] => (u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])), u32::from_be_bytes([b[4], b[5], b[6], b[7]])),
                    Err(Said::Failed) => return Err(GONE),
                    _ => return Ok(None),
                }
            }
            Err(Said::Failed) => return Err(GONE),
            _ => return Ok(None),
        };
        Ok(last.checked_add(1).filter(|_| block == 512))
    }

    /// READ or WRITE, in the short form where the address fits.
    fn rw(&self, write: bool, lba: u64, data: &mut Data<'_>) -> Result<(), BlockErr> {
        let n = (data.len() / 512) as u32;
        let mut cdb = [0u8; 16];
        let long = match (u32::try_from(lba), u16::try_from(n)) {
            (Ok(l), Ok(n)) => {
                cdb[0] = if write { 0x2a } else { 0x28 };
                cdb[2..6].copy_from_slice(&l.to_be_bytes());
                cdb[7..9].copy_from_slice(&n.to_be_bytes());
                false
            }
            _ => {
                cdb[0] = if write { 0x8a } else { 0x88 };
                cdb[2..10].copy_from_slice(&lba.to_be_bytes());
                cdb[10..14].copy_from_slice(&n.to_be_bytes());
                true
            }
        };
        match self.send(self.unit, &cdb[..if long { 16 } else { 10 }], data) {
            Ok(0) => Ok(()),
            Err(Said::ReadOnly) => Err(BlockErr::WriteRefused),
            _ => Err(BlockErr::Io), // bytes left over too: a part is not the whole
        }
    }

    fn inside(&self, lba: u64, bytes: usize) -> Result<u64, BlockErr> {
        let n = (bytes / 512) as u64;
        if n == 0 || !bytes.is_multiple_of(512) || lba.checked_add(n).is_none_or(|e| e > self.sectors) {
            return Err(BlockErr::OutOfRange);
        }
        Ok(lba + n - 1)
    }

    /// Open one partition of this disk for writing, in place of any other. Refused for the boot partition. That a partition
    /// lies behind the table is checked where a [`Part`] comes from.
    pub fn open_writes(&mut self, part: &Part) -> bool {
        self.window = None;
        if part.kind() == &gpt::ESP || part.last() >= self.sectors {
            return false;
        }
        self.window = Some((part.first(), part.last()));
        true
    }

    /// No partition is open any more. What was written still needs a [`Disk::flush`].
    pub fn close_writes(&mut self) {
        self.window = None;
    }

    /// Give an empty disk the table of a data disk (ADR 0097 A1). It looks for itself whether the disk is empty; one where the
    /// power went in the middle is finished with the seed that stands there, not with this one. No partition is open afterwards.
    pub fn lay_out(&mut self, seed: [u8; 16]) -> Result<(), &'static str> {
        self.window = None;
        let seed = gpt::unused(self)?.unwrap_or(seed);
        let l = gpt::Layout::new(self.sectors, seed).ok_or("it is too small")?;
        // the second table stands on the disk for good before the first one is begun
        for table in [&l.backup()[..], &l.primary()] {
            let written = table.iter().all(|&at| {
                self.window = Some((at, at));
                self.write(at, &l.sector(at)).is_ok()
            });
            self.window = None;
            if self.flush().is_err() || !written {
                return Err("it does not take the table");
            }
        }
        let mut s = [0; 512];
        let good = [&l.backup()[..], &l.primary()].into_iter().flatten().all(|&at| self.read_block(at, &mut s).is_ok() && s == l.sector(at));
        match gpt::find(self, &gpt::SECRET) {
            Ok(Some(_)) if good => Ok(()),
            _ => Err("the table reads back different"),
        }
    }

    /// Write whole sectors inside the open partition. They are safe only after a [`Disk::flush`].
    pub fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockErr> {
        let last = self.inside(lba, data.len())?;
        if self.window.is_none_or(|(lo, hi)| lba < lo || last > hi) {
            return Err(BlockErr::WriteRefused);
        }
        if !self.dirty.get() {
            self.lost.set(false); // the flush before has told it
        }
        let mut at = lba;
        for part in data.chunks(self.step) {
            // before the command: one that fails may have written all the same
            self.dirty.set(true);
            self.rw(true, at, &mut Data::Out(part))?;
            at += (part.len() / 512) as u64;
        }
        Ok(())
    }

    /// Everything written before is on the disk for good. After an error nothing written since the last good flush counts as
    /// saved: write it again. Asking again without writing gives the same error.
    pub fn flush(&mut self) -> Result<(), BlockErr> {
        // asked each time: a reset may have changed it, and the question itself brings the news of a reset. Only a clear
        // "no cache" saves the command; a disk that says nothing has one
        let kept = self.write_cache() == Some(false) || self.send(self.unit, &[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], &mut Data::None).is_ok();
        let done = kept && !self.lost.get();
        self.lost.set(!done);
        self.dirty.set(false);
        if done { Ok(()) } else { Err(BlockErr::Io) }
    }
}

impl<B: Bus> BlockDev for Disk<B> {
    fn block_count(&self) -> u64 {
        self.sectors
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        self.read_blocks(lba, buf)
    }
    fn read_blocks(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
        self.inside(lba, out.len())?;
        let mut at = lba;
        for part in out.chunks_mut(self.step) {
            let n = (part.len() / 512) as u64;
            self.rw(false, at, &mut Data::In(part))?;
            at += n;
        }
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        self.write(lba, buf)
    }
    fn flush(&mut self) -> Result<(), BlockErr> {
        Disk::flush(self)
    }
}

#[cfg(test)]
#[path = "scsi_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "scsi_layout_tests.rs"]
mod layout_tests;
