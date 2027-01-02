// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Two places for one large package of data, such as the pages of a website (ADR 0097 A1): the one that is served, and the one
//! that a new package goes into. Pure over a [`Medium`], so every write can be the last one before the power goes in a test.
//!
//! | Sectors from the start | What |
//! |---|---|
//! | 0, 1 | the table, two copies in turn: the higher valid number counts, a torn write leaves the other |
//! | [`HEAD`] + half × [`HALF`] | one package as it was signed, [`MOST`] bytes at most |
//!
//! It works as [`crate::appstore`] does for programs: **one sector decides.** What is different here:
//! - **Nobody ever holds the whole package.** It is hashed while it comes, and again when it is read back ([`Check`]), in pieces. The caller
//!   does other work between two of them.
//! - **The disk may keep writes for itself** and lose them in any order. So the table names a package only after [`Medium::flush`], and
//!   after the package was read back.
//! - **Visitors read while a new package comes.** Each holds its half ([`Held`]), and nothing is written over a half that somebody holds.
//!
//! **The order.** At the start: [`Store::check`], [`Check::step`] until it gives a [`Checked`], *the caller checks the signature*, [`Store::serve`]. If the
//! package is [`Refusal::Damaged`]: [`Store::failed`], and once more with the package before it. **After any other
//! error, serve nothing and take nothing away:** a disk that did not read once says nothing about the package, and a whole one that is refused may be newer than this kernel. A new one: [`Store::begin`], [`Incoming::write`],
//! [`Incoming::finish`], [`Check::step`], *the signature*, [`Store::name`], [`Store::serve`]. Once visitors were served: [`Store::worked`].
//!
//! **The way back ends with [`Store::worked`]:** from then on nothing older goes in or comes back. Call it when the new pages have proved themselves.
//!
//! **Nothing here is trusted.** The hash in the table finds damage. It does not stop someone who writes to the disk; the signature does.

use crate::BlockErr;
use boot_abi::sha256;

const MIB: u64 = 2048;

/// What lies where in the partition for programs of a cloud machine, in sectors from its beginning.
pub mod place {
    use super::{MIB, SECTORS};
    /// The installed programs ([`crate::appstore`]), with room to grow.
    pub const PROGRAMS: u64 = 0;
    pub const PROGRAMS_ROOM: u64 = 64 * MIB;
    /// The pages.
    pub const PAGES: u64 = PROGRAMS + PROGRAMS_ROOM;
    /// Messages from a form on the website, and before them the key pair that closes them (crate `inbox`).
    pub const MESSAGES: u64 = PAGES + SECTORS;
    pub const MESSAGES_ROOM: u64 = 64 * MIB;
    /// Behind everything that a website needs.
    pub const END: u64 = MESSAGES + MESSAGES_ROOM;
    /// The notes of the customers ([`crate::idnotes`]), with room to grow. Only a machine with accounts needs them, so they have an end of their own.
    pub const NOTES: u64 = END;
    pub const NOTES_ROOM: u64 = 64 * MIB;
    pub const NOTES_END: u64 = NOTES + NOTES_ROOM;
    /// What the installed programs keep ([`crate::appdata`]), with room to grow. An end of its own again.
    pub const KEPT: u64 = NOTES_END;
    pub const KEPT_ROOM: u64 = 512 * MIB;
    pub const KEPT_END: u64 = KEPT + KEPT_ROOM;
    #[cfg(test)]
    const _: () = assert!(crate::idnotes::SECTORS <= NOTES_ROOM && NOTES_END <= crate::gpt::PROGRAMS_MIB * MIB);
    #[cfg(any(test, feature = "apps"))]
    const _: () = assert!(crate::appstore::SECTORS <= PROGRAMS_ROOM && crate::appdata::SECTORS <= KEPT_ROOM);
    #[cfg(any(test, feature = "scsi"))]
    const _: () = assert!(END <= crate::gpt::PROGRAMS_MIB * MIB && KEPT_END <= crate::gpt::PROGRAMS_MIB * MIB);
}

/// Sectors before the first half.
pub const HEAD: u64 = MIB;
/// Sectors of one half.
pub const HALF: u64 = 32 * MIB;
/// Bytes of one package at most.
pub const MOST: u64 = HALF * 512;
/// Sectors for everything.
pub const SECTORS: u64 = HEAD + 2 * HALF;

const MAGIC: &[u8; 8] = b"HQPAGE1\0";
const NONE: [u8; 32] = [0; 32];

/// The disk. Lengths are whole sectors.
pub trait Medium {
    fn read(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr>;
    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockErr>;
    /// Everything written before is there for good. An error: nothing since the last good flush counts.
    fn flush(&mut self) -> Result<(), BlockErr>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Disk,
    /// Empty, too large, or not as long as was said.
    Size,
    /// Older than a package that already worked here.
    Old,
    /// Somebody still reads from the half that would be written.
    Busy,
    /// What is on the disk is not what was written, or not what the table names.
    Damaged,
    /// Another package was begun since, or the table does not name this one.
    Changed,
    /// Nothing is served.
    Nothing,
}

impl From<BlockErr> for Refusal {
    fn from(_: BlockErr) -> Refusal {
        Refusal::Disk
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Package {
    pub version: u64,
    pub len: u64,
    /// SHA-256 of all its bytes.
    pub hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table {
    number: u64,
    /// The highest version that worked. An older one does not go in.
    pub floor: u64,
    /// The number of the table with which the package was begun that is on its way; zero: none is.
    turn: u64,
    /// The half that counts: 1 or 2, 0 for none.
    runs: u8,
    holds: [Option<Package>; 2],
}

impl Table {
    const EMPTY: Table = Table { number: 0, floor: 0, turn: 0, runs: 0, holds: [None; 2] };

    /// The package that counts.
    pub fn runs(&self) -> Option<&Package> {
        self.half(self.runs)
    }
    fn half(&self, half: u8) -> Option<&Package> {
        self.holds.get(usize::from(half).checked_sub(1)?)?.as_ref()
    }

    fn write(&self) -> [u8; 512] {
        let mut s = [0; 512];
        s[..8].copy_from_slice(MAGIC);
        for (at, v) in [(8, self.number), (16, self.floor), (24, self.turn), (32, self.runs.into())] {
            s[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        for (o, p) in s[40..].chunks_exact_mut(48).zip(&self.holds) {
            if let Some(p) = p {
                o[..8].copy_from_slice(&p.version.to_le_bytes());
                o[8..16].copy_from_slice(&p.len.to_le_bytes());
                o[16..].copy_from_slice(&p.hash);
            }
        }
        let h = sha256::digest(&s[..480]);
        s[480..].copy_from_slice(&h);
        s
    }

    /// One copy of the table, `None` when it is torn, damaged or not a table.
    fn read(s: &[u8; 512]) -> Option<Table> {
        let n = |at: usize| s[at..].first_chunk().map(|b| u64::from_le_bytes(*b));
        let mut t = Table { number: n(8)?, floor: n(16)?, turn: n(24)?, runs: u8::try_from(n(32)?).ok()?, ..Table::EMPTY };
        for (p, at) in t.holds.iter_mut().zip([40, 88]) {
            let found = Package { version: n(at)?, len: n(at + 8)?, hash: *s[at + 16..].first_chunk()? };
            *p = (found.hash != NONE).then_some(found);
        }
        let sizes = t.holds.iter().flatten().all(|p| (1..=MOST).contains(&p.len));
        // written again it has to be the same sector: so magic, hash and every byte that nobody uses are right
        (sizes && (t.runs == 0 || t.runs().is_some()) && t.number != u64::MAX && t.write() == *s).then_some(t)
    }
}

/// The two halves, and who reads from them. One for each place on the disk, for as long as the device runs.
pub struct Store {
    start: u64,
    serves: Option<(u8, Package)>,
    readers: [u32; 2],
}

impl Store {
    /// `start`: its first sector on the disk.
    pub const fn new(start: u64) -> Store {
        Store { start, serves: None, readers: [0; 2] }
    }

    fn at(&self, half: u8) -> u64 {
        self.start + HEAD + if half == 2 { HALF } else { 0 }
    }

    /// The table as it counts now. A disk that was never used has an empty one.
    ///
    /// A sector that cannot be READ is an error and not an empty table: nobody may write a new one over it.
    pub fn table<M: Medium + ?Sized>(&self, m: &M) -> Result<Table, Refusal> {
        let mut best = Table::EMPTY;
        let mut s = [0; 512];
        for k in 0..2 {
            m.read(self.start + k, &mut s)?;
            if let Some(t) = Table::read(&s).filter(|t| t.number >= best.number) {
                best = t;
            }
        }
        Ok(best)
    }

    fn commit<M: Medium + ?Sized>(&self, m: &mut M, t: &mut Table) -> Result<(), Refusal> {
        t.number += 1;
        let (s, at) = (t.write(), self.start + (t.number & 1));
        m.write(at, &s)?;
        m.flush()?;
        let mut back = [0; 512];
        m.read(at, &mut back)?;
        if back == s { Ok(()) } else { Err(Refusal::Damaged) }
    }

    fn busy(&self, half: u8) -> bool {
        self.serves.is_some_and(|(h, _)| h == half) || self.readers[usize::from(half == 2)] != 0
    }

    /// A new package is to come. It goes into the half that does not count; the table forgets what stood there first. One that
    /// was begun before and is not named yet is given up with this.
    pub fn begin<M: Medium + ?Sized>(&self, m: &mut M, version: u64, len: u64) -> Result<Incoming, Refusal> {
        if !(1..=MOST).contains(&len) {
            return Err(Refusal::Size);
        }
        let mut t = self.table(m)?;
        if version < t.floor {
            return Err(Refusal::Old);
        }
        let half = match t.runs {
            1 => 2,
            2 => 1,
            _ if self.busy(1) => 2,
            _ => 1,
        };
        if self.busy(half) {
            return Err(Refusal::Busy);
        }
        t.holds[usize::from(half == 2)] = None;
        t.turn = t.number + 1;
        self.commit(m, &mut t)?;
        Ok(Incoming { at: self.at(half), half, turn: t.turn, version, len, got: 0, hash: sha256::Hasher::new(), tail: [0; 512], broken: false })
    }

    /// The package that the table names, to be read from end to end.
    pub fn check(&self, t: &Table) -> Option<Check> {
        t.runs().map(|p| Check { at: self.at(t.runs), half: t.runs, turn: None, package: *p, done: 0, hash: sha256::Hasher::new() })
    }

    /// From now on, and after the next start, this package counts. **The caller has checked its signature, from the disk.**
    pub fn name<M: Medium + ?Sized>(&self, m: &mut M, c: Checked) -> Result<Checked, Refusal> {
        let Some(turn) = c.turn else { return Ok(c) };
        let mut t = self.table(m)?;
        if t.turn != turn {
            return Err(Refusal::Changed);
        }
        // a newer one may have worked while this one was on its way
        if c.package.version < t.floor {
            return Err(Refusal::Old);
        }
        t.holds[usize::from(c.half == 2)] = Some(c.package);
        (t.runs, t.turn) = (c.half, 0);
        self.commit(m, &mut t)?;
        Ok(Checked { turn: None, ..c })
    }

    /// New requests get this package. Those on their way keep the one they began with. **The caller has checked its signature.**
    pub fn serve<M: Medium + ?Sized>(&mut self, m: &M, c: Checked) -> Result<(), Refusal> {
        // it may have been checked some time ago: its half is safe only while the table names it
        let t = self.table(m)?;
        if c.turn.is_some() || t.runs != c.half || t.runs() != Some(&c.package) {
            return Err(Refusal::Changed);
        }
        self.serves = Some((c.half, c.package));
        Ok(())
    }

    /// New requests get nothing.
    pub fn stop(&mut self) {
        self.serves = None;
    }

    /// The package for one request. It has to come back with [`Self::release`]; one that is lost keeps its half closed for new
    /// packages until the next start.
    pub fn hold(&mut self) -> Option<Held> {
        let (half, package) = self.serves?;
        let n = &mut self.readers[usize::from(half == 2)];
        *n = n.checked_add(1)?;
        Some(Held { half, at: self.at(half), package })
    }

    pub fn release(&mut self, h: Held) {
        let n = &mut self.readers[usize::from(h.half == 2)];
        *n = n.saturating_sub(1);
    }

    /// The package that is served has done its work. From now on nothing older goes in. Writes only when that changes something.
    pub fn worked<M: Medium + ?Sized>(&self, m: &mut M) -> Result<(), Refusal> {
        let (half, package) = self.serves.ok_or(Refusal::Nothing)?;
        let mut t = self.table(m)?;
        if t.runs != half || t.runs() != Some(&package) {
            return Err(Refusal::Changed);
        }
        if package.version <= t.floor {
            return Ok(());
        }
        t.floor = package.version;
        self.commit(m, &mut t)
    }

    /// The package that the table names is damaged: it does not come back. True: the one before
    /// it is still here and counts again. It has to be checked in the same way.
    ///
    /// **Never for a disk that does not read** ([`Refusal::Disk`]): that may pass, and this takes the package away for good.
    pub fn failed<M: Medium + ?Sized>(&self, m: &mut M) -> Result<bool, Refusal> {
        let mut t = self.table(m)?;
        if t.runs == 0 {
            return Err(Refusal::Nothing);
        }
        let other = 3 - t.runs;
        t.holds[usize::from(t.runs == 2)] = None;
        t.runs = if t.half(other).is_some_and(|p| p.version >= t.floor) { other } else { 0 };
        self.commit(m, &mut t)?;
        Ok(t.runs != 0)
    }
}

/// A package on its way to the disk.
#[must_use]
pub struct Incoming {
    at: u64,
    half: u8,
    turn: u64,
    version: u64,
    len: u64,
    got: u64,
    hash: sha256::Hasher,
    /// The bytes behind the last whole sector.
    tail: [u8; 512],
    broken: bool,
}

impl Incoming {
    /// The next piece, of any length. Whole sectors are the fast way. After an error the package is lost.
    pub fn write<M: Medium + ?Sized>(&mut self, m: &mut M, piece: &[u8]) -> Result<(), Refusal> {
        if core::mem::replace(&mut self.broken, true) {
            return Err(Refusal::Disk);
        }
        if piece.len() as u64 > self.len - self.got {
            return Err(Refusal::Size);
        }
        self.hash.update(piece);
        let mut rest = piece;
        let have = (self.got % 512) as usize;
        if have != 0 {
            let (now, later) = rest.split_at(rest.len().min(512 - have));
            self.tail[have..have + now.len()].copy_from_slice(now);
            if have + now.len() == 512 {
                m.write(self.at + self.got / 512, &self.tail)?;
            }
            self.got += now.len() as u64;
            rest = later;
        }
        let (whole, end) = rest.split_at(rest.len() / 512 * 512);
        if !whole.is_empty() {
            m.write(self.at + self.got / 512, whole)?;
        }
        if !end.is_empty() {
            self.tail = [0; 512];
            self.tail[..end.len()].copy_from_slice(end);
        }
        self.got += rest.len() as u64;
        self.broken = false;
        Ok(())
    }

    /// All of it was written. It is on the disk for good now, and has to be read back.
    pub fn finish<M: Medium + ?Sized>(self, m: &mut M) -> Result<Check, Refusal> {
        if self.broken {
            return Err(Refusal::Disk);
        }
        if self.got != self.len {
            return Err(Refusal::Size);
        }
        if !self.got.is_multiple_of(512) {
            m.write(self.at + self.got / 512, &self.tail)?;
        }
        m.flush()?;
        let package = Package { version: self.version, len: self.len, hash: self.hash.finish() };
        Ok(Check { at: self.at, half: self.half, turn: Some(self.turn), package, done: 0, hash: sha256::Hasher::new() })
    }
}

/// Reads a package from end to end, and compares its hash.
#[must_use]
pub struct Check {
    at: u64,
    half: u8,
    turn: Option<u64>,
    package: Package,
    done: u64,
    hash: sha256::Hasher,
}

impl Check {
    /// The next piece, as large as `room` (512 bytes at least). `None`: there is more.
    pub fn step<M: Medium + ?Sized>(&mut self, m: &M, room: &mut [u8]) -> Result<Option<Checked>, Refusal> {
        let piece = bytes(m, self.at, self.package.len, self.done, room)?;
        self.hash.update(piece);
        self.done += piece.len() as u64;
        if self.done < self.package.len {
            return Ok(None);
        }
        if core::mem::replace(&mut self.hash, sha256::Hasher::new()).finish() != self.package.hash {
            return Err(Refusal::Damaged);
        }
        Ok(Some(Checked { at: self.at, half: self.half, turn: self.turn, package: self.package }))
    }
}

/// A package that lies on the disk as its hash says. Its signature is a matter of the caller.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Checked {
    at: u64,
    half: u8,
    /// `None`: the table names it.
    turn: Option<u64>,
    package: Package,
}

/// The package of one request.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Held {
    at: u64,
    half: u8,
    package: Package,
}

impl Checked {
    pub fn package(&self) -> &Package {
        &self.package
    }
    /// See [`Held::read`].
    pub fn read<'a, M: Medium + ?Sized>(&self, m: &M, from: u64, room: &'a mut [u8]) -> Result<&'a [u8], Refusal> {
        bytes(m, self.at, self.package.len, from, room)
    }
}

impl Held {
    pub fn package(&self) -> &Package {
        &self.package
    }
    /// The bytes of the package from `from` on, as many as `room` takes (512 bytes at least; up to 511 fewer than it is long). Empty at the end.
    ///
    /// They are not checked again. Who wants to find damage since the start compares a page with its sum.
    pub fn read<'a, M: Medium + ?Sized>(&self, m: &M, from: u64, room: &'a mut [u8]) -> Result<&'a [u8], Refusal> {
        bytes(m, self.at, self.package.len, from, room)
    }
}

/// Never a byte outside `len`, so what stands behind the package in its last sector is not given out.
fn bytes<'a, M: Medium + ?Sized>(m: &M, at: u64, len: u64, from: u64, room: &'a mut [u8]) -> Result<&'a [u8], Refusal> {
    let (skip, most) = ((from % 512) as usize, room.len() / 512 * 512);
    if most == 0 {
        return Err(Refusal::Size);
    }
    if from >= len {
        return Ok(&[]);
    }
    let n = (len - from).min((most - skip) as u64) as usize;
    let room = &mut room[..(skip + n).next_multiple_of(512)];
    m.read(at + from / 512, room)?;
    Ok(&room[skip..skip + n])
}

#[cfg(test)]
#[path = "pagestore_tests.rs"]
mod tests;
