// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0095 D4: which programs are installed, and which version of each runs. Pure over a block device, so every write
//! can be the last one before the power goes in a test.
//!
//! | Sectors from the start | What |
//! |---|---|
//! | 0, 1 | the table, two copies in turn: the higher valid number counts, a torn write leaves the other |
//! | [`HEAD`] + (2 × place + half) × [`SLOT`] | one package as it was signed, 1 MiB at most |
//!
//! **One sector decides.** A package goes into the half that does not run, is read back, and only then does the table name
//! it. After a power cut the device has the old state or the new one, never a half of each. A disk may keep writes for itself
//! and lose them in any order: so it is emptied before the table names a package, and after.
//!
//! **More rights wait for the owner.** [`put`] never lets a program run with rights the owner did not agree to; [`accept`]
//! does, and names the package the owner saw. Until then the old version goes on.
//!
//! **A kernel may meet the table of a newer one,** after a device went back to the system before. Byte 51 of a place has one
//! bit for each right that is a yes or a no. A place with a bit that this kernel does not know stays as it is: it is shown and
//! does not run, nothing but [`remove`] changes it, and the programs beside it go on.
//!
//! **One place for the largest answer.** A place has six numbers, and they are taken. A program has [`app_rights::Kind::Web`] or
//! [`app_rights::Kind::Service`] and never both (`app-rights`), so the two share the third number, and a bit of byte 51 says which it is.
//! What the owner agreed to holds one of the two as well: see [`either`].
//!
//! **Nothing here is trusted.** The caller checks both signatures of what [`put`] gets and of what [`load`] gives. The
//! table's hash finds damage. It does not stop someone who writes to the disk; at most such a person makes a package run
//! that HookProbe signed.

use crate::workload as wl;
use crate::{BlockDev, BlockErr};
use app_rights::Rights;
use boot_abi::sha256;

/// Installed programs at most.
pub const PLACES: usize = 4;
/// Sectors before the first package.
pub const HEAD: u64 = 64;
/// Sectors for one package.
pub const SLOT: u64 = (wl::MAX_PACKAGE / 512) as u64;
/// Sectors for everything.
pub const SECTORS: u64 = HEAD + 2 * PLACES as u64 * SLOT;

const MAGIC: &[u8; 8] = b"HQAPPS1\0";
const ENTRY: usize = 116;
const NONE: [u8; 32] = [0; 32];
/// Byte 51 of a place: the owner agreed to the connection ([`app_rights::Kind::Line`]).
const LINE: u8 = 1;
/// The owner agreed that it hands pages to the website ([`app_rights::Kind::Pages`]).
const PAGES: u8 = 2;
/// The third number of the place is the largest answer of [`app_rights::Kind::Service`], not of [`app_rights::Kind::Web`].
const SERVICE: u8 = 4;
/// Every other bit belongs to a newer kernel.
const KNOWN: u8 = LINE | PAGES | SERVICE;
const _: () = assert!(16 + PLACES * ENTRY + 32 <= 512);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Disk,
    /// What was written does not read back.
    Readback,
    Package(crate::apps::Refusal),
    /// Older than a version that already worked here.
    Old,
    /// All places are taken.
    Full,
    /// No program of this name, or nothing of it that could be meant.
    Unknown,
    /// The package on the disk is not the one the table names.
    Damaged,
    /// The owner agreed to something under a newer kernel that this one does not know.
    Newer,
}

impl From<BlockErr> for Refusal {
    fn from(_: BlockErr) -> Refusal {
        Refusal::Disk
    }
}

/// What the table knows about one program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// All zero: the place was never used.
    pub name: [u8; 16],
    /// What the owner agreed to.
    pub agreed: Rights,
    /// The highest number of a version that worked. An older one does not go in. Stays when the program goes.
    pub floor: u64,
    /// The half that runs: 1 or 2, 0 for none.
    pub runs: u8,
    /// The half that waits for the owner.
    pub waits: u8,
    /// Stopped after repeated faults, or by the owner.
    pub off: bool,
    /// It was the owner: then an update does not start it either.
    pub by_owner: bool,
    /// SHA-256 of the whole package in each half, zero for none.
    pub holds: [[u8; 32]; 2],
    /// What a newer kernel wrote and this one does not know. Kept as it is.
    newer: u8,
}

impl Entry {
    pub const FREE: Entry = Entry { name: [0; 16], agreed: Rights::NONE, floor: 0, runs: 0, waits: 0, off: false, by_owner: false, holds: [NONE; 2], newer: 0 };

    /// Is anything of this program here?
    pub fn installed(&self) -> bool {
        self.runs != 0 || self.waits != 0
    }
    fn hash(&self, half: u8) -> &[u8; 32] {
        if half == 0 { &NONE } else { &self.holds[half as usize - 1] }
    }
    fn valid(&self) -> bool {
        let named = |half: u8| half == 0 || (half <= 2 && *self.hash(half) != NONE);
        named(self.runs) && named(self.waits) && (self.runs == 0 || self.runs != self.waits) && (!self.installed() || self.name != [0; 16]) && (self.off || !self.by_owner)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table {
    pub number: u64,
    pub programs: [Entry; PLACES],
}

impl Table {
    pub const EMPTY: Table = Table { number: 0, programs: [Entry::FREE; PLACES] };

    fn write(&self) -> [u8; 512] {
        let mut s = [0; 512];
        s[..8].copy_from_slice(MAGIC);
        s[8..16].copy_from_slice(&self.number.to_le_bytes());
        for (e, o) in self.programs.iter().zip(s[16..].chunks_exact_mut(ENTRY)) {
            o[..16].copy_from_slice(&e.name);
            let r = &e.agreed;
            // the six places for amounts are taken: the largest answer is `Service`'s or `Web`'s, and the rest is a yes or a no
            let (answer, which) = if r.service_kib != 0 { (r.service_kib, SERVICE) } else { (r.web_kib, 0) };
            for (n, at) in [r.io_pages, r.front_kib, answer, r.store_kib, r.timer_s, r.memory_kib].into_iter().zip((16..40).step_by(4)) {
                o[at..at + 4].copy_from_slice(&n.to_le_bytes());
            }
            o[40..48].copy_from_slice(&e.floor.to_le_bytes());
            let yes = which | if r.line != 0 { LINE } else { 0 } | if r.pages != 0 { PAGES } else { 0 };
            o[48..52].copy_from_slice(&[e.runs, e.waits, e.off as u8 + e.by_owner as u8, yes | e.newer]);
            o[52..84].copy_from_slice(&e.holds[0]);
            o[84..116].copy_from_slice(&e.holds[1]);
        }
        let h = sha256::digest(&s[..480]);
        s[480..].copy_from_slice(&h);
        s
    }

    /// One copy of the table, `None` when it is torn, damaged or not a table.
    pub fn read(s: &[u8; 512]) -> Option<Table> {
        if &s[..8] != MAGIC || sha256::digest(&s[..480])[..] != s[480..] {
            return None;
        }
        let mut t = Table { number: u64::from_le_bytes(*s[8..].first_chunk()?), ..Table::EMPTY };
        for (e, o) in t.programs.iter_mut().zip(s[16..].chunks_exact(ENTRY)) {
            let n = |i: usize| o[16 + 4 * i..].first_chunk().map(|b| u32::from_le_bytes(*b));
            let (answer, serves) = (n(2)?, o[51] & SERVICE != 0);
            // "it is `Service`'s number" about no number: no kernel writes that
            if serves && answer == 0 {
                return None;
            }
            *e = Entry {
                name: *o.first_chunk()?,
                agreed: Rights {
                    io_pages: n(0)?,
                    front_kib: n(1)?,
                    web_kib: if serves { 0 } else { answer },
                    store_kib: n(3)?,
                    timer_s: n(4)?,
                    memory_kib: n(5)?,
                    line: (o[51] & LINE != 0).into(),
                    pages: (o[51] & PAGES != 0).into(),
                    service_kib: if serves { answer } else { 0 },
                },
                floor: u64::from_le_bytes(*o[40..].first_chunk()?),
                runs: o[48],
                waits: o[49],
                off: o[50] != 0,
                by_owner: o[50] == 2,
                holds: [*o[52..].first_chunk()?, *o[84..].first_chunk()?],
                newer: o[51] & !KNOWN,
            };
            if !e.valid() || o[50] > 2 {
                return None;
            }
        }
        Some(t)
    }

    fn place(&self, name: &[u8; 16]) -> Option<usize> {
        self.programs.iter().position(|e| e.name == *name && *name != [0; 16])
    }
    fn found(&self, name: &[u8; 16]) -> Result<usize, Refusal> {
        let i = self.installed(name)?;
        if self.programs[i].newer == 0 { Ok(i) } else { Err(Refusal::Newer) }
    }
    /// Also one that this kernel does not understand.
    fn installed(&self, name: &[u8; 16]) -> Result<usize, Refusal> {
        self.place(name).filter(|&i| self.programs[i].installed()).ok_or(Refusal::Unknown)
    }
}

/// The table as it counts now. A disk that was never used has an empty one.
///
/// A sector that cannot be READ is an error and not an empty table: the caller must not write a new one over it.
pub fn table<D: BlockDev + ?Sized>(dev: &D, start: u64) -> Result<Table, Refusal> {
    let mut best = Table::EMPTY;
    let mut s = [0; 512];
    for k in 0..2 {
        dev.read_block(start + k, &mut s)?;
        if let Some(t) = Table::read(&s).filter(|t| t.number >= best.number) {
            best = t;
        }
    }
    Ok(best)
}

fn commit<D: BlockDev + ?Sized>(dev: &mut D, start: u64, t: &mut Table) -> Result<(), Refusal> {
    t.number += 1;
    let (s, at) = (t.write(), start + (t.number & 1));
    dev.flush()?;
    dev.write_block(at, &s)?;
    dev.flush()?;
    let mut back = [0; 512];
    dev.read_block(at, &mut back)?;
    if back == s { Ok(()) } else { Err(Refusal::Readback) }
}

fn slot(start: u64, place: usize, half: u8) -> u64 {
    start + HEAD + (2 * place as u64 + half as u64 - 1) * SLOT
}

/// What the owner is shown of a package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    pub hash: [u8; 32],
    pub version: u32,
    pub rights: Rights,
}

/// The two packages of a place, the one that runs and the one that waits. Reads both from end to end. `None`: there is none,
/// or it is not the one the table names, and then it does not start either.
pub fn shown<D: BlockDev + ?Sized>(dev: &D, start: u64, t: &Table, place: usize) -> [Option<Shown>; 2] {
    let e = &t.programs[place];
    [e.runs, e.waits].map(|half| {
        let (m, rights) = (half != 0).then(|| package(dev, start, t, place, half).ok())??;
        Some(Shown { hash: *e.hash(half), version: m.version, rights })
    })
}

/// Number and rights of the package in a half.
fn look<D: BlockDev + ?Sized>(dev: &D, start: u64, t: &Table, place: usize, half: u8) -> Result<(u64, Rights), Refusal> {
    package(dev, start, t, place, half).map(|(m, rights)| (m.svn, rights))
}

/// The package in a half, once its bytes are the ones the table names.
fn package<D: BlockDev + ?Sized>(dev: &D, start: u64, t: &Table, place: usize, half: u8) -> Result<(wl::Manifest, Rights), Refusal> {
    let at = slot(start, place, half);
    let mut s = [0; 512];
    dev.read_block(at, &mut s)?;
    let (m, elf_len, area) = wl::parse_with_rights(&s).map_err(|_| Refusal::Damaged)?;
    let rights = app_rights::read(area).map_err(|_| Refusal::Damaged)?;
    let mut left = wl::package_len(elf_len);
    let mut h = sha256::Hasher::new();
    for k in 1.. {
        let n = left.min(512);
        h.update(&s[..n]);
        left -= n;
        if left == 0 {
            break;
        }
        dev.read_block(at + k, &mut s)?;
    }
    let e = &t.programs[place];
    if m.name == e.name && h.finish() == *e.hash(half) { Ok((m, rights)) } else { Err(Refusal::Damaged) }
}

/// What was agreed to before, and the rights of the package the owner now says yes to. For the clock the shorter time is
/// the larger right.
///
/// **`Web` and `Service` are never agreed to together:** the table has one place for the largest answer. When `new` has one
/// of the two, the other is no longer agreed to. So a version from before that had the other one does not come back by
/// itself when the new one fails: the program is off, and the owner is asked ([`failed`]).
fn either(before: &Rights, new: &Rights) -> Rights {
    let (a, b) = (before, new);
    let timer_s = if a.timer_s == 0 || b.timer_s == 0 { a.timer_s.max(b.timer_s) } else { a.timer_s.min(b.timer_s) };
    let (web_kib, service_kib) = match (b.web_kib, b.service_kib) {
        (0, 0) => (a.web_kib, a.service_kib),
        (web, 0) => (a.web_kib.max(web), 0),
        (_, service) => (0, a.service_kib.max(service)),
    };
    Rights {
        io_pages: a.io_pages.max(b.io_pages),
        front_kib: a.front_kib.max(b.front_kib),
        web_kib,
        store_kib: a.store_kib.max(b.store_kib),
        timer_s,
        memory_kib: a.memory_kib.max(b.memory_kib),
        line: a.line.max(b.line),
        pages: a.pages.max(b.pages),
        service_kib,
    }
}

/// What became of a package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Put {
    /// It is the version that runs from the next start of the program on.
    Runs,
    /// It is on the disk and waits for the owner. What ran before goes on.
    Waits,
}

/// Bring in a package whose two signatures the caller has checked. `most` is what this kernel gives one program.
pub fn put<D: BlockDev + ?Sized>(dev: &mut D, start: u64, package: &[u8], most: &Rights) -> Result<Put, Refusal> {
    let app = crate::apps::read(package, most).map_err(Refusal::Package)?;
    let (name, svn, hash) = (app.package.manifest.name, app.package.manifest.svn, sha256::digest(package));
    let mut t = table(dev, start)?;
    // its own place, one that was never used, or that of a program that is gone (whose floor goes with it)
    let i = t
        .place(&name)
        .or_else(|| t.programs.iter().position(|e| *e == Entry::FREE))
        .or_else(|| t.programs.iter().position(|e| !e.installed()))
        .ok_or(Refusal::Full)?;
    if t.programs[i].name != name {
        t.programs[i] = Entry { name, ..Entry::FREE };
    }
    let e = &mut t.programs[i];
    if e.newer != 0 {
        return Err(Refusal::Newer);
    }
    if svn < e.floor {
        return Err(Refusal::Old);
    }
    if e.runs != 0 && *e.hash(e.runs) == hash {
        return Ok(Put::Runs);
    }
    if e.waits != 0 && *e.hash(e.waits) == hash {
        return Ok(Put::Waits);
    }
    let half = if e.runs == 1 { 2 } else { 1 };
    // the table must not name this half while it is being written
    if e.holds[half as usize - 1] != NONE {
        e.waits = 0;
        e.holds[half as usize - 1] = NONE;
        commit(dev, start, &mut t)?;
    }
    let (at, mut s) = (slot(start, i, half), [0; 512]);
    for (k, c) in package.chunks(512).enumerate() {
        s = [0; 512];
        s[..c.len()].copy_from_slice(c);
        dev.write_block(at + k as u64, &s)?;
    }
    for (k, c) in package.chunks(512).enumerate() {
        dev.read_block(at + k as u64, &mut s)?;
        if s[..c.len()] != *c {
            return Err(Refusal::Readback);
        }
    }
    let e = &mut t.programs[i];
    e.holds[half as usize - 1] = hash;
    let runs = e.runs != 0 && !app.rights.more_than(&e.agreed);
    if runs {
        // faults stopped the version before it, not this one; what the owner switched off stays off
        (e.runs, e.off) = (half, e.by_owner);
    } else {
        e.waits = half;
    }
    commit(dev, start, &mut t)?;
    Ok(if runs { Put::Runs } else { Put::Waits })
}

/// The owner agrees to the rights of the waiting package. `hash` is the one the owner was shown: if another came in
/// since, this is refused.
pub fn accept<D: BlockDev + ?Sized>(dev: &mut D, start: u64, name: &[u8; 16], hash: &[u8; 32]) -> Result<(), Refusal> {
    let mut t = table(dev, start)?;
    let i = t.found(name)?;
    let e = &t.programs[i];
    if e.waits == 0 || e.hash(e.waits) != hash {
        return Err(Refusal::Unknown);
    }
    let (_, rights) = look(dev, start, &t, i, e.waits)?;
    let e = &mut t.programs[i];
    // the old version may have to come back, with what the owner agreed to for it
    e.agreed = either(&e.agreed, &rights);
    (e.runs, e.waits, e.off, e.by_owner) = (e.waits, 0, false, false);
    commit(dev, start, &mut t)
}

/// The version that runs has done its work once. From now on nothing older goes in, and what it does not use is no
/// longer agreed to. Writes only when that changes something.
pub fn worked<D: BlockDev + ?Sized>(dev: &mut D, start: u64, name: &[u8; 16]) -> Result<(), Refusal> {
    let mut t = table(dev, start)?;
    let i = t.found(name)?;
    let e = &t.programs[i];
    if e.runs == 0 {
        return Err(Refusal::Unknown);
    }
    let (svn, rights) = look(dev, start, &t, i, e.runs)?;
    let e = &mut t.programs[i];
    if (e.floor, e.agreed) == (e.floor.max(svn), rights) {
        return Ok(());
    }
    (e.floor, e.agreed) = (e.floor.max(svn), rights);
    commit(dev, start, &mut t)
}

/// A program failed again and again. If the version before it is still here and may run, that one runs again; else the
/// program is off. True: there is an older version to start.
pub fn failed<D: BlockDev + ?Sized>(dev: &mut D, start: u64, name: &[u8; 16]) -> Result<bool, Refusal> {
    let mut t = table(dev, start)?;
    let i = t.found(name)?;
    let e = &t.programs[i];
    if e.runs == 0 {
        return Err(Refusal::Unknown);
    }
    let other = 3 - e.runs;
    let back = e.waits == 0
        && *e.hash(other) != NONE
        && look(dev, start, &t, i, other).is_ok_and(|(svn, rights)| svn >= e.floor && !rights.more_than(&e.agreed));
    let e = &mut t.programs[i];
    if back {
        // the failed one must not come back when this one fails too
        e.holds[e.runs as usize - 1] = NONE;
        e.runs = other;
    } else {
        e.off = true;
    }
    commit(dev, start, &mut t)?;
    Ok(back)
}

/// The owner switches a program off or on.
pub fn switch<D: BlockDev + ?Sized>(dev: &mut D, start: u64, name: &[u8; 16], off: bool) -> Result<(), Refusal> {
    let mut t = table(dev, start)?;
    let i = t.found(name)?;
    let e = &mut t.programs[i];
    if (e.off, e.by_owner) == (off, off) {
        return Ok(());
    }
    (e.off, e.by_owner) = (off, off);
    commit(dev, start, &mut t)
}

/// Take a program away. Only the floor of its versions stays, until another program needs the place.
pub fn remove<D: BlockDev + ?Sized>(dev: &mut D, start: u64, name: &[u8; 16]) -> Result<(), Refusal> {
    let mut t = table(dev, start)?;
    let i = t.installed(name)?;
    t.programs[i] = Entry { name: *name, floor: t.programs[i].floor, ..Entry::FREE };
    commit(dev, start, &mut t)
}

/// Read the version that runs into `out`. The caller checks its signatures before it uses anything of it.
pub fn load<'a, D: BlockDev + ?Sized>(dev: &D, start: u64, name: &[u8; 16], out: &'a mut [u8]) -> Result<&'a [u8], Refusal> {
    let t = table(dev, start)?;
    let i = t.found(name)?;
    let e = &t.programs[i];
    if e.runs == 0 || e.off {
        return Err(Refusal::Unknown);
    }
    let (at, mut s) = (slot(start, i, e.runs), [0; 512]);
    dev.read_block(at, &mut s)?;
    let (_, elf_len, _) = wl::parse_with_rights(&s).map_err(|_| Refusal::Damaged)?;
    let out = out.get_mut(..wl::package_len(elf_len)).ok_or(Refusal::Damaged)?;
    for (k, c) in out.chunks_mut(512).enumerate() {
        dev.read_block(at + k as u64, &mut s)?;
        c.copy_from_slice(&s[..c.len()]);
    }
    if sha256::digest(out) == *e.hash(e.runs) { Ok(out) } else { Err(Refusal::Damaged) }
}

#[cfg(test)]
#[path = "appstore_tests.rs"]
mod tests;
