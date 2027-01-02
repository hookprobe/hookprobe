// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the numbers in events stand for: addresses and names, kept as long as the events that use them.
//!
//! An event has room for a number, not for an IPv6 address or a name. Who gives the numbers, and how many a device gets, is decided
//! outside (`neuro-core::placenum`). 0 stands for a place that nobody knows.
//!
//! **There is no table of its own on the disk.**
//! - A new place goes through the intake into the log, in the same save as its event or an earlier one ([`crate::intake::Intake::name`]).
//! - Each chapter has the places that its own events use, and those that came in its pages of the log, as a part of it ([`numbers`], [`write`]). So they go with the events: by age, for
//!   want of room, and when a person is taken out, for the chapter is then written anew with [`numbers`] of the events that are left.
//! - After a start the giver of numbers gets them back from the chapters ([`crate::catalogue::Names`]) and from the log ([`Join`]).
//!
//! **They are personal data like the events:** who went where. They have the same key, the same end and the same erasing.
//!
//! **As a part of a chapter,** in ascending order of the numbers, each with: the distance to the number before (from 0), one byte (what it is, and 128 when shared), the
//! device, the length of a name, the bytes. Distance and device are written in groups of seven bits, the lowest first.

use crate::intake::Kind;
use crate::log::Saved;

/// The longest name in DNS.
pub const LONGEST: usize = 253;
/// Bytes of a place in one [`Piece`].
pub const PIECE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum What {
    V4 = 1,
    V6 = 2,
    Name = 3,
}

impl What {
    pub(crate) fn from(b: u8) -> Option<What> {
        [What::V4, What::V6, What::Name].into_iter().find(|w| *w as u8 == b)
    }
    fn fits(self, len: usize) -> bool {
        match self {
            What::V4 => len == 4,
            What::V6 => len == 16,
            What::Name => (1..=LONGEST).contains(&len),
        }
    }
}

/// An address or a name, and its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Named<'a> {
    pub number: u32,
    pub what: What,
    /// The device that brought it, and whether another one used it too. Only the giver of numbers needs them.
    pub by: u32,
    pub shared: bool,
    pub bytes: &'a [u8],
}

impl<'a> Named<'a> {
    pub(crate) fn sound(&self) -> bool {
        self.number != 0 && self.what.fits(self.bytes.len())
    }
    /// How the log keeps it: one entry for an address, up to four for a name.
    pub(crate) fn pieces(self, tenant: u16) -> impl Iterator<Item = Piece> + use<'a> {
        self.bytes.chunks(PIECE).enumerate().map(move |(i, part)| {
            let mut bytes = [0; PIECE];
            bytes.iter_mut().zip(part).for_each(|(to, x)| *to = *x);
            Piece { tenant, number: self.number, what: self.what, by: self.by, shared: self.shared, at: (i * PIECE) as u8, len: self.bytes.len() as u8, bytes }
        })
    }
}

/// A part of a place in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub tenant: u16,
    pub number: u32,
    pub what: What,
    pub by: u32,
    pub shared: bool,
    /// Where these bytes begin, and how long the whole is.
    pub at: u8,
    pub len: u8,
    pub bytes: [u8; PIECE],
}

impl Piece {
    pub(crate) fn sound(&self) -> bool {
        let used = usize::from(self.len).saturating_sub(self.at.into());
        self.number != 0 && self.what.fits(self.len.into()) && usize::from(self.at) % PIECE == 0 && used > 0 && self.bytes.iter().skip(used).all(|b| *b == 0)
    }
}

/// Puts the pieces from the log together again. Give it each one, in the order of the log.
pub struct Join {
    last: Option<Piece>,
    bytes: [u8; 4 * PIECE],
}

impl Default for Join {
    fn default() -> Self {
        Join { last: None, bytes: [0; 4 * PIECE] }
    }
}

impl Join {
    /// The tenant and the whole place, with its last piece. One whose pages cannot all be read never comes.
    pub fn add(&mut self, p: &Piece) -> Option<(u16, Named<'_>)> {
        let at = usize::from(p.at);
        let head = |p: &Piece| (p.tenant, p.number, p.what, p.by, p.shared, p.len);
        let follows = at == 0 || self.last.is_some_and(|l| usize::from(l.at) + PIECE == at && head(&l) == head(p));
        self.last = follows.then_some(*p);
        if !follows {
            return None;
        }
        self.bytes.get_mut(at..at + PIECE)?.copy_from_slice(&p.bytes);
        let len = usize::from(p.len);
        if at + PIECE < len {
            return None;
        }
        Some((p.tenant, Named { number: p.number, what: p.what, by: p.by, shared: p.shared, bytes: self.bytes.get(..len)? }))
    }
}

/// The places in an event: of a connection the far end, of a name the name and the address it stood for (K-NIR, 2026-12-30).
pub fn places(s: &Saved) -> [u32; 2] {
    let [a, b, ..] = s.event.body;
    match s.event.kind {
        Kind::Flow => [a, 0],
        Kind::Name => [a, b],
        Kind::Detection | Kind::Action | Kind::SignIn | Kind::Question => [0; 2],
    }
}

/// The numbers for a chapter: those that its events use, and `came`, from [`crate::chapter::Sealer::page`]. Each once, in ascending order. `room` holds
/// two for each event and one for each that came, or this is `None`.
///
/// `but`: what the companion of this chapter uses, in ascending order. It has these itself, and they go with it.
pub fn numbers<'e, 'r>(events: impl Iterator<Item = &'e Saved>, came: &[u32], but: &[u32], room: &'r mut [u32]) -> Option<&'r [u32]> {
    let mut n = 0;
    for p in events.flat_map(places).chain(came.iter().copied().filter(|c| but.binary_search(c).is_err())).filter(|p| *p != 0) {
        *room.get_mut(n)? = p;
        n += 1;
    }
    let all = room.get_mut(..n)?;
    all.sort_unstable();
    let mut kept = 0;
    for i in 0..all.len() {
        let p = *all.get(i)?;
        if kept == 0 || all.get(kept - 1) != Some(&p) {
            *all.get_mut(kept)? = p;
            kept += 1;
        }
    }
    room.get(..kept)
}

/// Places as a part of a chapter into `out`: how many bytes. `None`: not in ascending order, not sound, or `out` is too small. A
/// number that nobody can name any more is left out by the caller.
pub fn write<'n>(places: impl Iterator<Item = Named<'n>>, out: &mut [u8]) -> Option<usize> {
    let (mut used, mut before) = (0, 0);
    for p in places {
        if !p.sound() || p.number <= before {
            return None;
        }
        let mut add = |part: &[u8]| -> Option<()> {
            out.get_mut(used..used + part.len())?.copy_from_slice(part);
            used += part.len();
            Some(())
        };
        let mut sevens = |mut v: u32, last: &[u8]| -> Option<()> {
            while v > 127 {
                add(&[v as u8 | 128])?;
                v >>= 7;
            }
            add(&[v as u8])?;
            add(last)
        };
        sevens(p.number - before, &[p.what as u8 | u8::from(p.shared) << 7])?;
        let len = [p.bytes.len() as u8];
        sevens(p.by, if p.what == What::Name { &len } else { &[] })?;
        add(p.bytes)?;
        before = p.number;
    }
    Some(used)
}

fn sevens(b: &mut &[u8]) -> Option<u32> {
    let mut v = 0_u32;
    for i in 0..5 {
        let (x, rest) = b.split_first()?;
        *b = rest;
        let low = u32::from(x & 127);
        // only as it is written: nothing above 32 bits, and no zero at the end
        if (i == 4 && low > 15) || (i > 0 && *x == 0) {
            return None;
        }
        v |= low << (7 * i);
        if *x < 128 {
            return Some(v);
        }
    }
    None
}

/// The places of a chapter's part. After one that cannot be read there are no more: `Err`, once.
pub fn read(mut b: &[u8]) -> impl Iterator<Item = Result<Named<'_>, ()>> + use<'_> {
    let mut before = 0_u32;
    core::iter::from_fn(move || {
        if b.is_empty() {
            return None;
        }
        let mut one = || {
            let number = before.checked_add(sevens(&mut b)?)?;
            let (kind, rest) = b.split_first()?;
            b = rest;
            let what = What::from(kind & 127)?;
            let by = sevens(&mut b)?;
            let len = match what {
                What::V4 => 4,
                What::V6 => 16,
                What::Name => {
                    let (len, rest) = b.split_first()?;
                    b = rest;
                    usize::from(*len)
                }
            };
            let (bytes, rest) = b.split_at_checked(len)?;
            b = rest;
            let p = Named { number, what, by, shared: kind & 128 != 0, bytes };
            (p.sound() && number > before).then_some(p)
        };
        let p = one().ok_or(());
        match p {
            Ok(p) => before = p.number,
            Err(()) => b = &[],
        }
        Some(p)
    })
}
