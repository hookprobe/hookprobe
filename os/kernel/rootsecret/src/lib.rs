// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The root secret of a cloud machine without a vTPM: two copies on its own disk, drawn once (ADR 0097 D2).
//!
//! [`open`] is the only way to the secret. It draws one if the place was never used, repairs a damaged copy, and hands the
//! secret out only when it stands on the disk in a way that a power cut cannot take back. In every other case it hands out
//! nothing and says why. It never draws a new secret over one that may have been used.
//!
//! No device: the caller reads, writes and flushes two blocks. No heap, no unsafe code, no dependency.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod certificate;

/// One copy fills one block.
pub const BLOCK: usize = 4096;
/// Where the two copies begin, in bytes from the start of the partition.
pub const PLACES: [u64; 2] = [0, BLOCK as u64];
pub const SECRET: usize = 32;

const NAME: [u8; 8] = *b"HEQKROOT";
const VERSION: u32 = 1;
/// The name, the version, the secret, the checksum of all three. The rest of the block is zero.
const VERSION_AT: usize = 8;
const SECRET_AT: usize = 12;
const SUM_AT: usize = SECRET_AT + SECRET;
const END: usize = SUM_AT + 4;

/// The two blocks of the partition. `at` is one of [`PLACES`]. `false`: it did not work.
pub trait Disk {
    fn read(&mut self, at: u64, block: &mut [u8; BLOCK]) -> bool;
    fn write(&mut self, at: u64, block: &[u8; BLOCK]) -> bool;
    /// What was written before stands on the disk when this returns `true`, also after a power cut.
    fn flush(&mut self) -> bool;
}

/// How the secret was come by. Worth one line in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// Both copies are good.
    Found,
    /// The place had never been used, or the power went during its very first write. This is a new identity.
    Drawn,
    /// One copy was good, and the other is good again.
    Repaired,
    /// One copy is good, and the other cannot be repaired. The next damage takes the secret.
    OneCopy,
}

/// Why there is no secret, so no HTTPS. Nothing was drawn, or what was drawn has not been handed out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// Neither copy is good, and the place is not empty. Only the owner may empty it.
    Damaged,
    /// Both copies are good and hold different secrets.
    Different,
    /// A copy of a newer version. This one does not touch it.
    Newer,
    /// The disk did not read, and no good copy was found.
    Unreadable,
    /// The disk did not take a copy that has to stand there first.
    NotWritten,
    /// There are no random numbers.
    NoRandom,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Good,
    Empty,
    Bad,
    Newer,
    Unreadable,
}

/// CRC-32 as in Ethernet and zip.
fn crc32(b: &[u8]) -> u32 {
    !b.iter().fold(!0, |crc, x| (0..8).fold(crc ^ u32::from(*x), |c, _| (c >> 1) ^ (0xedb8_8320 & (c & 1).wrapping_neg())))
}

fn fill(block: &mut [u8; BLOCK], secret: &[u8; SECRET]) {
    block.fill(0);
    block[..VERSION_AT].copy_from_slice(&NAME);
    block[VERSION_AT..SECRET_AT].copy_from_slice(&VERSION.to_le_bytes());
    block[SECRET_AT..SUM_AT].copy_from_slice(secret);
    let sum = crc32(&block[..SUM_AT]);
    block[SUM_AT..END].copy_from_slice(&sum.to_le_bytes());
}

fn judge(block: &[u8; BLOCK]) -> State {
    if block.iter().all(|b| *b == 0) {
        return State::Empty;
    }
    let whole = block[..VERSION_AT] == NAME && block[SUM_AT..END] == crc32(&block[..SUM_AT]).to_le_bytes() && block[END..].iter().all(|b| *b == 0);
    match (whole, block[VERSION_AT..SECRET_AT] == VERSION.to_le_bytes()) {
        (true, true) => State::Good,
        (true, false) => State::Newer,
        _ => State::Bad,
    }
}

/// Reads one copy into `block` and, if it is good, its secret into `secret`.
fn read(disk: &mut impl Disk, at: u64, block: &mut [u8; BLOCK], secret: &mut [u8; SECRET]) -> State {
    if !disk.read(at, block) {
        return State::Unreadable;
    }
    let copy = judge(block);
    if copy == State::Good {
        secret.copy_from_slice(&block[SECRET_AT..SUM_AT]);
    }
    copy
}

/// Writes one copy, flushes, and reads it back.
fn write(disk: &mut impl Disk, at: u64, block: &mut [u8; BLOCK], secret: &[u8; SECRET]) -> bool {
    fill(block, secret);
    let mut back = [0; SECRET];
    let ok = disk.write(at, block) && disk.flush() && read(disk, at, block, &mut back) == State::Good && back == *secret;
    wipe(&mut back);
    ok
}

fn wipe(b: &mut [u8]) {
    b.fill(0);
    let _ = core::hint::black_box(b);
}

/// The secret of this machine, into `secret`. On a [`Stop`] `secret` is all zero.
///
/// `random` fills the 32 bytes from a source fit for keys, or says `false`. It is asked only when a secret is drawn.
/// `block` is room to work in, and is wiped before this returns.
pub fn open(disk: &mut impl Disk, random: impl FnOnce(&mut [u8; SECRET]) -> bool, block: &mut [u8; BLOCK], secret: &mut [u8; SECRET]) -> Result<How, Stop> {
    let mut other = [0; SECRET];
    let done = steps(disk, random, block, secret, &mut other);
    wipe(&mut other);
    wipe(block);
    if done.is_err() {
        wipe(secret);
    }
    done
}

fn steps(disk: &mut impl Disk, random: impl FnOnce(&mut [u8; SECRET]) -> bool, block: &mut [u8; BLOCK], secret: &mut [u8; SECRET], other: &mut [u8; SECRET]) -> Result<How, Stop> {
    let [one, two] = PLACES;
    let first = read(disk, one, block, secret);
    let second = read(disk, two, block, other);
    match (first, second) {
        (State::Newer, _) | (_, State::Newer) => Err(Stop::Newer),
        (State::Good, State::Good) if secret == other => Ok(How::Found),
        (State::Good, State::Good) => Err(Stop::Different),
        (State::Good, _) => match write(disk, two, block, secret) {
            true => Ok(How::Repaired),
            // The power went between the two copies, so this secret was never used, and it must not be used yet: if the first
            // copy were damaged later, an empty second one would say that a new secret may be drawn.
            false if second == State::Empty => Err(Stop::NotWritten),
            false => Ok(How::OneCopy),
        },
        (_, State::Good) => {
            secret.copy_from_slice(other);
            Ok(if write(disk, one, block, secret) { How::Repaired } else { How::OneCopy })
        }
        // The second copy is written last and before the first use. While it is empty, nothing was ever used.
        (State::Empty | State::Bad, State::Empty) => {
            secret.fill(0);
            if !random(secret) || secret.iter().all(|b| *b == secret[0]) {
                return Err(Stop::NoRandom);
            }
            match write(disk, one, block, secret) && write(disk, two, block, secret) {
                true => Ok(How::Drawn),
                false => Err(Stop::NotWritten),
            }
        }
        (State::Unreadable, _) | (_, State::Unreadable) => Err(Stop::Unreadable),
        _ => Err(Stop::Damaged),
    }
}

#[cfg(test)]
mod tests;
