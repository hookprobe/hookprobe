// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The rights of a signed program, as they stand in its manifest (ADR 0095; ADR 0074 D1 for the package).
//!
//! **Where.** 136 bytes of the manifest that ADR 0074 keeps at zero (offset [`OFFSET`]). A kernel that does not know rights
//! refuses a package that has any, because a reserved byte is not zero.
//!
//! | Bytes | Meaning |
//! |---|---|
//! | 0 | format, 1. An area that is all zero means: no rights |
//! | 1 | how many rights, 1 to [`MOST`] |
//! | 2..8 | zero |
//! | 8 + 16 x n | one right: kind (1), zero (3), amount (4, little-endian), zero (8) |
//!
//! Rights stand in the order of their kind, each at most once, and what follows the last one is zero. So one set of rights
//! has exactly one form. **An unknown kind refuses the whole package:** a program never starts with less than it was made for
//! and never with something nobody checked.
//!
//! **Nine kinds, eight places.** One package holds at most [`MOST`] rights, and never [`Kind::Web`] and [`Kind::Service`]
//! together. [`write`] refuses a set that does not fit; it never leaves a right out.
//!
//! **What this does not do.** It does not check the signature, does not know which program it reads and gives nothing. The
//! kernel gives, and only what [`Rights`] holds.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// The place of the area inside the 256-byte manifest.
pub const OFFSET: usize = 72;
/// The area's bytes.
pub const LEN: usize = HEAD + MOST * ONE;
/// The most rights the area has room for. Format 1 knows nine kinds, so no package has them all.
pub const MOST: usize = 8;
const HEAD: usize = 8;
const ONE: usize = 16;

/// Why a package's rights are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A format nobody knows, or a number of rights that cannot be.
    Format,
    /// A byte that must be zero is not.
    Reserved,
    /// A kind nobody knows.
    Kind,
    /// A kind twice, or out of order.
    Order,
    /// An amount of zero, or one outside the kind's limits.
    Amount,
    /// A right that needs the program's own exchange memory, without it.
    NoIo,
    /// More rights than one package has places for.
    TooMany,
    /// Two rights that no package has together: [`Kind::Web`] and [`Kind::Service`].
    Both,
}

/// One kind of right. The numbers are part of the format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// Memory to exchange with the kernel, in pages of 4 KiB. Its own, and shared with no other program.
    Io = 1,
    /// Read the front of its own data package, up to so many KiB.
    Front = 2,
    /// Answer web requests of people who are signed in, up to so many KiB an answer.
    Web = 3,
    /// Keep data of its own, up to so many KiB.
    Store = 4,
    /// Be called by the clock, at the earliest every so many seconds.
    Timer = 5,
    /// Working memory beside the program, up to so many KiB: zero at each start, never executable, gone when it ends.
    Memory = 6,
    /// One connection to the outside, to the address that the owner enters and to no other. The kernel opens it; the program is not
    /// told the address (amendment A1).
    Line = 7,
    /// Hand pages to the machine's public website, only at the addresses that the signed website allows. A yes or a no: how
    /// much is the kernel's limit, the same for every program.
    Pages = 8,
    /// Serve the people who have an account on this machine, and receive what their devices report, up to so many KiB an
    /// answer. Never together with [`Kind::Web`].
    Service = 9,
}

impl Kind {
    pub const ALL: [Kind; 9] = [Kind::Io, Kind::Front, Kind::Web, Kind::Store, Kind::Timer, Kind::Memory, Kind::Line, Kind::Pages, Kind::Service];

    /// The smallest and the largest amount of this kind.
    pub const fn limits(self) -> (u32, u32) {
        match self {
            Kind::Io => (1, 16),
            Kind::Front => (1, 1024),
            Kind::Web => (1, 1024),
            Kind::Store => (1, 16 * 1024),
            Kind::Timer => (10, 86_400),
            Kind::Memory => (64, 2048),
            Kind::Line => (1, 1),
            Kind::Pages => (1, 1),
            Kind::Service => (1, 1024),
        }
    }
}

/// What a program may do. An amount of 0 means that it does not have the right.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rights {
    pub io_pages: u32,
    pub front_kib: u32,
    pub web_kib: u32,
    pub store_kib: u32,
    pub timer_s: u32,
    pub memory_kib: u32,
    pub line: u32,
    pub pages: u32,
    pub service_kib: u32,
}

impl Rights {
    /// No rights at all.
    pub const NONE: Rights = Rights { io_pages: 0, front_kib: 0, web_kib: 0, store_kib: 0, timer_s: 0, memory_kib: 0, line: 0, pages: 0, service_kib: 0 };

    pub const fn get(&self, k: Kind) -> u32 {
        match k {
            Kind::Io => self.io_pages,
            Kind::Front => self.front_kib,
            Kind::Web => self.web_kib,
            Kind::Store => self.store_kib,
            Kind::Timer => self.timer_s,
            Kind::Memory => self.memory_kib,
            Kind::Line => self.line,
            Kind::Pages => self.pages,
            Kind::Service => self.service_kib,
        }
    }

    fn set(&mut self, k: Kind, amount: u32) {
        *match k {
            Kind::Io => &mut self.io_pages,
            Kind::Front => &mut self.front_kib,
            Kind::Web => &mut self.web_kib,
            Kind::Store => &mut self.store_kib,
            Kind::Timer => &mut self.timer_s,
            Kind::Memory => &mut self.memory_kib,
            Kind::Line => &mut self.line,
            Kind::Pages => &mut self.pages,
            Kind::Service => &mut self.service_kib,
        } = amount;
    }

    fn check(&self) -> Result<(), Refusal> {
        for k in Kind::ALL {
            let (least, most) = k.limits();
            let amount = self.get(k);
            if amount != 0 && (amount < least || amount > most) {
                return Err(Refusal::Amount);
            }
        }
        if self.io_pages == 0 && *self != Rights::NONE {
            return Err(Refusal::NoIo);
        }
        if self.held().count() > MOST {
            return Err(Refusal::TooMany);
        }
        if self.web_kib != 0 && self.service_kib != 0 {
            return Err(Refusal::Both);
        }
        Ok(())
    }

    /// The kinds this has, in the order of the format.
    fn held(&self) -> impl Iterator<Item = Kind> + '_ {
        Kind::ALL.into_iter().filter(move |k| self.get(*k) != 0)
    }

    /// Does this give anything that `before` did not? Then the owner has to say yes again before an update runs. A shorter
    /// time between two calls of the clock is more, not less.
    pub fn more_than(&self, before: &Rights) -> bool {
        Kind::ALL.into_iter().any(|k| {
            let (now, then) = (self.get(k), before.get(k));
            match k {
                Kind::Timer => now != 0 && (then == 0 || now < then),
                _ => now > then,
            }
        })
    }
}

/// Read the area of a manifest.
pub fn read(area: &[u8; LEN]) -> Result<Rights, Refusal> {
    let mut rights = Rights::NONE;
    if area.iter().all(|b| *b == 0) {
        return Ok(rights);
    }
    let ([format, count, zero @ ..], table) = area.split_first_chunk::<HEAD>().ok_or(Refusal::Format)?;
    let count = usize::from(*count);
    if *format != 1 || count == 0 || count > MOST {
        return Err(Refusal::Format);
    }
    if zero.iter().any(|b| *b != 0) {
        return Err(Refusal::Reserved);
    }
    let mut last = 0;
    for (n, right) in table.as_chunks::<ONE>().0.iter().enumerate() {
        let [kind, z0, z1, z2, a0, a1, a2, a3, rest @ ..] = *right;
        if n >= count {
            if right.iter().any(|b| *b != 0) {
                return Err(Refusal::Reserved);
            }
            continue;
        }
        if [z0, z1, z2] != [0; 3] || rest != [0; 8] {
            return Err(Refusal::Reserved);
        }
        let k = Kind::ALL.into_iter().find(|k| *k as u8 == kind).ok_or(Refusal::Kind)?;
        if kind <= last {
            return Err(Refusal::Order);
        }
        last = kind;
        let amount = u32::from_le_bytes([a0, a1, a2, a3]);
        if amount == 0 {
            return Err(Refusal::Amount);
        }
        rights.set(k, amount);
    }
    rights.check()?;
    Ok(rights)
}

/// The signer's half: the area for a set of rights. It refuses what [`read`] would refuse.
pub fn write(rights: &Rights) -> Result<[u8; LEN], Refusal> {
    rights.check()?;
    let mut area = [0; LEN];
    let count = rights.held().count();
    if count == 0 {
        return Ok(area);
    }
    let ([format, n, ..], table) = area.split_first_chunk_mut::<HEAD>().ok_or(Refusal::Format)?;
    // `check` has seen that they fit: a right that found no place would be left out without a word
    (*format, *n) = (1, count as u8);
    for (k, to) in rights.held().zip(table.as_chunks_mut::<ONE>().0) {
        let [kind, _, _, _, a0, a1, a2, a3, ..] = to;
        *kind = k as u8;
        [*a0, *a1, *a2, *a3] = rights.get(k).to_le_bytes();
    }
    Ok(area)
}
