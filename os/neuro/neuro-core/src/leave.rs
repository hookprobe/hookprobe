// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The note of the devices that the owner erases (ADR 0089 A6.3): who asked and when, and who is taken out in the round that is under way. The rules and
//! the bytes only: no disk, no clock, no heap.
//!
//! The event store cannot forget a device at once: that takes a round of up to 14 days, and the power may fail in it. This note is what
//! remembers it, so it has to be on the disk before the owner is told that it is done.
//!
//! **How to change it.** Each change gives a new note and leaves the old one as it is. There are two places on the disk. Write the new note with [`Note::write`] into
//! the place that [`read`] named, make it last, then the same into the other one, make it last, and only then use it and tell the owner. **After a start, and after a write that
//! failed, [`read`] both again:** the first place to write is always the one that nobody needs. With a fixed order, two cuts one after the other could tear both. So a
//! torn page loses nothing. **When the two are not the same ([`Found::mend`]), write what [`read`] found once more, before anything else:** a cut may have left somebody who is
//! done in the other place. Then **no place on the disk has them any more.**
//!
//! **It is personal data,** if little: the number of a device and the time of its request. Seal it as the events are sealed.

use crate::splitmix64;

/// Devices that can wait or go at the same time. The graph knows 64 devices of one home.
pub const ROWS: usize = 120;
/// Bytes of the note on the disk.
pub const SIZE: usize = 2048;
const MAGIC: [u8; 8] = *b"HPLEAVE1";
const HEAD: usize = 32;
const ROW: usize = 16;
const CHECK: usize = SIZE - 8;
const _: () = assert!(HEAD + ROWS * ROW <= CHECK);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Row {
    tenant: u16,
    /// It goes in the round that is under way. Otherwise it waits for the next one.
    goes: bool,
    device: u32,
    /// Milliseconds since 1970, or 0 when nobody knew the time: then the request counts as late, not as new.
    at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    rows: [Row; ROWS],
    len: usize,
    /// Goes up with each change.
    turn: u64,
    began: Option<u64>,
    open: bool,
}

impl Default for Note {
    fn default() -> Self {
        Self::new()
    }
}

impl Note {
    /// Nobody asked yet.
    pub const fn new() -> Self {
        Note { rows: [Row { tenant: 0, goes: false, device: 0, at: 0 }; ROWS], len: 0, turn: 0, began: None, open: false }
    }
    fn rows(&self) -> &[Row] {
        &self.rows[..self.len]
    }
    /// Is the device out of view? From the moment the owner asked until it is out of everything.
    pub fn hidden(&self, tenant: u16, device: u32) -> bool {
        self.rows().iter().any(|r| (r.tenant, r.device) == (tenant, device))
    }
    /// Does it go in the round that is under way? The same answer from [`Note::begin`] to [`Note::done`], whoever asks in between.
    pub fn goes(&self, tenant: u16, device: u32) -> bool {
        self.rows().iter().any(|r| r.goes && (r.tenant, r.device) == (tenant, device))
    }
    /// All that are out of view: (tenant, device).
    pub fn all(&self) -> impl Iterator<Item = (u16, u32)> + '_ {
        self.rows().iter().map(|r| (r.tenant, r.device))
    }
    /// Since when the one waits who waits longest, those that go included. `None`: nobody.
    pub fn since(&self) -> Option<u64> {
        self.rows().iter().map(|r| r.at).min()
    }
    /// When the last round began, if somebody knew the time.
    pub fn began(&self) -> Option<u64> {
        self.began
    }
    /// A round is under way.
    pub fn open(&self) -> bool {
        self.open
    }

    fn next(&self) -> Note {
        Note { turn: self.turn + 1, ..self.clone() }
    }
    /// The owner erases a device. Its first request counts when they ask again. `None`: device 0 is nobody, or there is no room, and **nothing was promised.**
    pub fn ask(&self, tenant: u16, device: u32, now: Option<u64>) -> Option<Note> {
        let mut n = self.next();
        if device == 0 {
            return None;
        }
        if !self.hidden(tenant, device) {
            *n.rows.get_mut(self.len)? = Row { tenant, goes: false, device, at: now.unwrap_or(0) };
            n.len += 1;
        }
        Some(n)
    }
    /// A round begins: all who have asked by now go in it. One that is under way goes on as it is.
    pub fn begin(&self, now: Option<u64>) -> Note {
        let mut n = self.next();
        if !self.open {
            n.rows[..self.len].iter_mut().for_each(|r| r.goes = true);
            (n.began, n.open) = (now, true);
        }
        n
    }
    /// The round is done. Those who went are forgotten, here too; those who asked since then wait for the next one.
    pub fn done(&self) -> Note {
        let mut n = Note { turn: self.turn + 1, began: self.began, ..Note::new() };
        for r in self.rows().iter().filter(|r| !(self.open && r.goes)) {
            n.rows[n.len] = *r;
            n.len += 1;
        }
        n
    }

    pub fn write(&self) -> [u8; SIZE] {
        let mut b = [0; SIZE];
        b[..8].copy_from_slice(&MAGIC);
        b[8..16].copy_from_slice(&self.turn.to_le_bytes());
        b[16..24].copy_from_slice(&self.began.unwrap_or(0).to_le_bytes());
        b[24] = self.len as u8;
        b[25] = u8::from(self.open) | u8::from(self.began.is_some()) << 1;
        for (r, to) in self.rows().iter().zip(b[HEAD..].as_chunks_mut::<ROW>().0) {
            to[..2].copy_from_slice(&r.tenant.to_le_bytes());
            to[2] = r.goes.into();
            to[4..8].copy_from_slice(&r.device.to_le_bytes());
            to[8..].copy_from_slice(&r.at.to_le_bytes());
        }
        let check = check(&b);
        b[CHECK..].copy_from_slice(&check.to_le_bytes());
        b
    }
    fn parse(b: &[u8; SIZE]) -> Option<Note> {
        let len = usize::from(b[24]);
        if b[..8] != MAGIC || u64_at(b, CHECK) != check(b) || len > ROWS || b[25] > 3 {
            return None;
        }
        let mut n = Note { len, turn: u64_at(b, 8), began: (b[25] & 2 != 0).then_some(u64_at(b, 16)), open: b[25] & 1 != 0, ..Note::new() };
        for (r, from) in n.rows[..len].iter_mut().zip(b[HEAD..].as_chunks::<ROW>().0) {
            *r = Row { tenant: u16::from_le_bytes([from[0], from[1]]), goes: from[2] != 0, device: u32::from_le_bytes([from[4], from[5], from[6], from[7]]), at: u64_at(from, 8) };
        }
        Some(n)
    }
}

/// The two places cannot be read. **Somebody may have asked, and nobody knows who:** show no event of the store until the owner has said it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Damaged;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub note: Note,
    /// Which of the two places to write first at the next change.
    pub first: usize,
    /// The places are not the same: a change was cut off, or one is damaged. Write `note` into both.
    pub mend: bool,
}

/// The note on the disk. `None` for a place that was never written: when that is so for one of them, no change was ever
/// finished, so nobody was promised anything. Of two notes the later one counts: a change that was cut off may have happened, and nobody was told of it.
pub fn read(places: [Option<&[u8; SIZE]>; 2]) -> Result<Found, Damaged> {
    let mend = places[0] != places[1];
    let (note, first) = match places.map(|p| p.and_then(Note::parse)) {
        [Some(a), Some(b)] if b.turn > a.turn => (b, 0),
        [Some(a), _] => (a, 1),
        [None, Some(b)] => (b, 0),
        [None, None] if places.contains(&None) => (Note::new(), 0),
        [None, None] => return Err(Damaged),
    };
    Ok(Found { note, first, mend })
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    b[at..at + 8].iter().rev().fold(0, |v, x| v << 8 | u64::from(*x))
}
/// Finds every change within 8 bytes, and any other but one in 2^64. It is no seal: that is the store's.
fn check(b: &[u8; SIZE]) -> u64 {
    b[..CHECK].as_chunks::<8>().0.iter().fold(0, |h, w| splitmix64(h ^ u64_at(w, 0)))
}
