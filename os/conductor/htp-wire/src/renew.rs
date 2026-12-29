// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Renewed Shield lists (ADR 0093): the statement that witnesses sign, the record with which an owner admits a list
//! key, and the stream that carries both and the lists to a device ([`crate::stream::RENEWALS`]).
//!
//! Nothing here loads a list. A device loads a weekly pair only if all four points of the ADR hold: [`confirm`] finds
//! two witnesses, both files have the sums of the statement, the admitted list key signed them with this number, and
//! the number is higher than that of the active pair. This module gives the first and what the others compare with.
//!
//! No signature code is linked: the caller hands in its own Ed25519 check, which must refuse keys of small order. All
//! numbers are little-endian, all layouts are fixed, and what is read has exactly one encoding.
use core::ops::Range;

/// The number of a list: its day and a counter of that day, `2026122901` for the first list of 29 December 2026.
pub type Number = u32;

/// A day of the calendar, as a number: `20261229`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Day(u32);

impl Day {
    /// Only a day that exists, from 2000 on.
    pub fn new(yyyymmdd: u32) -> Option<Day> {
        let (y, m, d) = (yyyymmdd / 10_000, yyyymmdd / 100 % 100, yyyymmdd % 100);
        let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
        let last = match m {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        ((2000..=9999).contains(&y) && (1..=last).contains(&d)).then_some(Day(yyyymmdd))
    }

    /// The day of a list's number. A number whose day does not exist, or whose counter is 0, is nobody's.
    pub fn of(n: Number) -> Option<Day> {
        Day::new(n / 100).filter(|_| !n.is_multiple_of(100))
    }

    pub fn get(self) -> u32 {
        self.0
    }

    /// Days since 1 March of the year 0 (Gregorian): only for differences.
    fn count(self) -> i64 {
        let (y, m, d) = (i64::from(self.0 / 10_000), i64::from(self.0 / 100 % 100), i64::from(self.0 % 100));
        let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
        365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d
    }

    /// Whole days from `earlier` to this day; negative if `earlier` is later.
    pub fn since(self, earlier: Day) -> i64 {
        self.count() - earlier.count()
    }
}

/// How many witnesses there are, and how many must have signed one and the same statement.
pub const WITNESSES: usize = 3;
pub const QUORUM: u32 = 2;

const TAG: &[u8; 8] = b"HQRNWS1\0";
/// What a witness signs: tag, number, day, and the two sums.
pub const SIGNED: usize = 8 + 4 + 4 + 32 + 32;
const ENTRY: usize = 1 + 64;
/// The longest statement: three signatures.
pub const STATEMENT_MAX: usize = SIGNED + WITNESSES * ENTRY;

/// "List number N has these two sums, on this day." The same file for every device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement {
    pub number: Number,
    /// The day the witnesses signed: a new one every week, also when the list has not changed.
    pub day: Day,
    /// SHA-256 of `BLOCK.TXT` and of `ALLOW.TXT`.
    pub block: [u8; 32],
    pub allow: [u8; 32],
    /// The signature of witness 1, 2 and 3.
    pub signatures: [Option<[u8; 64]>; WITNESSES],
}

impl Statement {
    /// The bytes a witness signs, and the first bytes of the file.
    pub fn signed(&self) -> [u8; SIGNED] {
        let mut o = [0u8; SIGNED];
        o[..8].copy_from_slice(TAG);
        o[8..12].copy_from_slice(&self.number.to_le_bytes());
        o[12..16].copy_from_slice(&self.day.0.to_le_bytes());
        o[16..48].copy_from_slice(&self.block);
        o[48..].copy_from_slice(&self.allow);
        o
    }

    fn sound(&self) -> bool {
        // Nobody can have built a list before its day.
        Day::of(self.number).is_some_and(|d| self.day >= d) && self.signatures.iter().any(Option::is_some)
    }

    /// The signed bytes, then for each signature the witness's number (1 to 3, ascending) and 64 bytes.
    pub fn decode(b: &[u8]) -> Option<Statement> {
        let (body, mut rest) = b.split_at_checked(SIGNED)?;
        if !body.starts_with(TAG) || rest.len() > WITNESSES * ENTRY {
            return None;
        }
        let mut s = Statement { number: u32_at(body, 8)?, day: Day::new(u32_at(body, 12)?)?, block: [0; 32], allow: [0; 32], signatures: [None; WITNESSES] };
        s.block.copy_from_slice(&body[16..48]);
        s.allow.copy_from_slice(&body[48..]);
        let mut before = 0;
        while !rest.is_empty() {
            let (e, r) = rest.split_first_chunk::<ENTRY>()?;
            let (&who, sig) = e.split_first()?;
            if who <= before {
                return None;
            }
            *s.signatures.get_mut(usize::from(who) - 1)? = Some(sig.try_into().ok()?);
            (before, rest) = (who, r);
        }
        s.sound().then_some(s)
    }

    /// Write the file at `out`; the length written. `None` if this is no sound statement or `out` is too short.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if !self.sound() {
            return None;
        }
        out.get_mut(..SIGNED)?.copy_from_slice(&self.signed());
        let mut at = SIGNED;
        for (i, sig) in self.signatures.iter().enumerate() {
            let Some(sig) = sig else { continue };
            let e = out.get_mut(at..at + ENTRY)?;
            e[0] = i as u8 + 1;
            e[1..].copy_from_slice(sig);
            at += ENTRY;
        }
        Some(at)
    }
}

/// What the three witnesses say about one statement: a bit for each (bit 0 is witness 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Confirmation {
    /// Signed exactly this statement.
    pub signed: u8,
    /// A signature stands there that does not fit: to be recorded, and no reason to stop two that agree.
    pub wrong: u8,
}

impl Confirmation {
    pub fn holds(&self) -> bool {
        self.signed.count_ones() >= QUORUM
    }
}

/// Check a statement against the three witness keys of the device software. `verify(key, message, signature)` is the
/// caller's Ed25519 check. Two equal keys would let one witness count twice: then nobody has signed.
pub fn confirm(s: &Statement, keys: &[[u8; 32]; WITNESSES], mut verify: impl FnMut(&[u8; 32], &[u8], &[u8; 64]) -> bool) -> Confirmation {
    let mut c = Confirmation { signed: 0, wrong: 0 };
    if keys[0] == keys[1] || keys[0] == keys[2] || keys[1] == keys[2] {
        return c;
    }
    let message = s.signed();
    for (i, (sig, key)) in s.signatures.iter().zip(keys).enumerate() {
        match sig {
            Some(sig) if verify(key, &message, sig) => c.signed |= 1 << i,
            Some(_) => c.wrong |= 1 << i,
            None => {}
        }
    }
    c
}

const KEY_TAG: &[u8; 8] = b"HQRNWK1\0";
const KEY_SIGNED: usize = 8 + 8 + 32;
/// The length of the record of a list key.
pub const KEY_RECORD: usize = KEY_SIGNED + 64;

/// "This key may sign weekly lists for my devices", signed by the owner's configuration key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    /// Only goes up; never 0.
    pub generation: u64,
    /// `None` withdraws the key (32 zero bytes on the wire).
    pub key: Option<[u8; 32]>,
    pub signature: [u8; 64],
}

/// Why a record of a list key was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRefused {
    /// Its generation is not higher than the one the device holds.
    Old,
    /// The list key is a key the device already uses for something else.
    Reused,
    /// The owner's key did not sign it.
    Signature,
}

impl KeyRecord {
    /// The bytes the owner signs, and the first bytes of the record.
    pub fn signed(&self) -> [u8; KEY_SIGNED] {
        let mut o = [0u8; KEY_SIGNED];
        o[..8].copy_from_slice(KEY_TAG);
        o[8..16].copy_from_slice(&self.generation.to_le_bytes());
        o[16..].copy_from_slice(&self.key.unwrap_or([0; 32]));
        o
    }

    pub fn encode(&self) -> [u8; KEY_RECORD] {
        let mut o = [0u8; KEY_RECORD];
        o[..KEY_SIGNED].copy_from_slice(&self.signed());
        o[KEY_SIGNED..].copy_from_slice(&self.signature);
        o
    }

    pub fn decode(b: &[u8]) -> Option<KeyRecord> {
        let b: &[u8; KEY_RECORD] = b.try_into().ok()?;
        let key: [u8; 32] = b[16..48].try_into().ok()?;
        let generation = u64::from_le_bytes(b[8..16].try_into().ok()?);
        (b.starts_with(KEY_TAG) && generation != 0).then_some(KeyRecord {
            generation,
            key: (key != [0; 32]).then_some(key),
            signature: b[KEY_SIGNED..].try_into().ok()?,
        })
    }

    /// May this record replace the one of generation `held` (0: none yet)? `others` are the keys the device knows for
    /// other work: operator, witnesses. The owner's own key is always one of them.
    pub fn check(&self, held: u64, owner: &[u8; 32], others: &[[u8; 32]], mut verify: impl FnMut(&[u8; 32], &[u8], &[u8; 64]) -> bool) -> Result<(), KeyRefused> {
        if self.generation <= held {
            return Err(KeyRefused::Old);
        }
        if self.key.is_some_and(|k| k == *owner || others.contains(&k)) {
            return Err(KeyRefused::Reused);
        }
        if verify(owner, &self.signed(), &self.signature) { Ok(()) } else { Err(KeyRefused::Signature) }
    }
}

/// The files of a renewal, as they also stand on a stick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum File {
    Statement = 0,
    /// `BLOCK.SIG` and `ALLOW.SIG` by the admitted list key, in the layout of ADR 0056.
    BlockSig = 1,
    AllowSig = 2,
    Block = 3,
    Allow = 4,
}

impl File {
    fn read(b: u8) -> Option<File> {
        [File::Statement, File::BlockSig, File::AllowSig, File::Block, File::Allow].get(usize::from(b)).copied()
    }

    /// The most bytes this file may have.
    pub fn most(self) -> u32 {
        match self {
            File::Statement => STATEMENT_MAX as u32,
            File::BlockSig | File::AllowSig => 512,
            File::Block | File::Allow => 16 << 20,
        }
    }
}

/// Bytes of a file in one answer. Every part but the last is full, so `from` is always a multiple of this.
pub const PART: usize = 1024;
/// The longest message of the stream.
pub const MESSAGE_MAX: usize = 14 + PART;

/// A message of the stream. The device asks and the other side only answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    /// Device: the part of `file` that starts at `from`, for list `number`. `None` asks for the newest statement, and
    /// for nothing else: every other file belongs to a list the device already has the statement of.
    Ask { file: File, number: Option<Number>, from: u32 },
    /// Answer: that part, and how long the whole file is.
    Part { file: File, number: Number, from: u32, total: u32, bytes: &'a [u8] },
    /// Answer: this file of this list is not here (any more). The device starts again from the newest statement.
    Gone { file: File, number: Option<Number> },
}

fn number_ok(file: File, n: Option<Number>) -> bool {
    n.map_or(file == File::Statement, |n| Day::of(n).is_some())
}

impl<'a> Message<'a> {
    /// The answer to an ask for `from`, out of the whole file. `None` if there is nothing at that place.
    pub fn part(file: File, number: Number, from: u32, whole: &'a [u8]) -> Option<Message<'a>> {
        let rest = whole.get(from as usize..)?;
        let m = Message::Part { file, number, from, total: u32::try_from(whole.len()).ok()?, bytes: &rest[..rest.len().min(PART)] };
        m.sound().then_some(m)
    }

    fn sound(&self) -> bool {
        match *self {
            Message::Ask { file, number, from } => number_ok(file, number) && from < file.most() && (from as usize).is_multiple_of(PART),
            Message::Part { file, number, from, total, bytes } => {
                number_ok(file, Some(number))
                    && total <= file.most()
                    && from < total
                    && (from as usize).is_multiple_of(PART)
                    && bytes.len() == PART.min((total - from) as usize)
            }
            Message::Gone { file, number } => number_ok(file, number),
        }
    }

    /// `1 ‖ file ‖ number ‖ from`, `2 ‖ file ‖ number ‖ from ‖ total ‖ bytes`, or `3 ‖ file ‖ number`; number 0 is `None`.
    pub fn decode(b: &'a [u8]) -> Option<Message<'a>> {
        let (&kind, file) = (b.first()?, File::read(*b.get(1)?)?);
        let n = u32_at(b, 2)?;
        let number = (n != 0).then_some(n);
        let m = match (kind, b.len()) {
            (1, 10) => Message::Ask { file, number, from: u32_at(b, 6)? },
            (2, _) => Message::Part { file, number: n, from: u32_at(b, 6)?, total: u32_at(b, 10)?, bytes: b.get(14..)? },
            (3, 6) => Message::Gone { file, number },
            _ => return None,
        };
        m.sound().then_some(m)
    }

    /// Write this message at `out`; the length written. `None` if it breaks a rule of the stream or does not fit.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if !self.sound() {
            return None;
        }
        let (kind, file, number, numbers, bytes): (u8, File, u32, [Option<u32>; 2], &[u8]) = match *self {
            Message::Ask { file, number, from } => (1, file, number.unwrap_or(0), [Some(from), None], &[]),
            Message::Part { file, number, from, total, bytes } => (2, file, number, [Some(from), Some(total)], bytes),
            Message::Gone { file, number } => (3, file, number.unwrap_or(0), [None, None], &[]),
        };
        let mut at = 0;
        let mut put = |b: &[u8]| {
            out.get_mut(at..at + b.len())?.copy_from_slice(b);
            at += b.len();
            Some(())
        };
        put(&[kind, file as u8])?;
        put(&number.to_le_bytes())?;
        for n in numbers.into_iter().flatten() {
            put(&n.to_le_bytes())?;
        }
        put(bytes)?;
        Some(at)
    }
}

/// Fetching one file, part by part, on the device. It keeps no bytes: the caller stores each part where [`Fetch::take`]
/// says and asks again with [`Fetch::ask`] whenever an answer does not come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fetch {
    file: File,
    number: Option<Number>,
    at: u32,
    total: Option<u32>,
}

/// What an answer meant for a [`Fetch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Taken {
    /// The next bytes: store them at this place of the file.
    Store(Range<usize>),
    /// Not the part that was asked for (a repeat, or another file): ignore it.
    Ignore,
    /// The file is not there, or its length changed on the way: drop what was stored and start from the statement.
    Restart,
}

impl Fetch {
    /// The newest statement.
    pub fn newest() -> Fetch {
        Fetch { file: File::Statement, number: None, at: 0, total: None }
    }

    /// A file of list `number`, from its statement. `None` if this is no number.
    pub fn of(file: File, number: Number) -> Option<Fetch> {
        Day::of(number).map(|_| Fetch { file, number: Some(number), at: 0, total: None })
    }

    /// The list this file belongs to: for the newest statement, known with its first part. The statement in the file
    /// must name the same number.
    pub fn number(&self) -> Option<Number> {
        self.number
    }

    pub fn done(&self) -> bool {
        self.total == Some(self.at)
    }

    /// The question to send now; `None` when the file is complete.
    pub fn ask(&self) -> Option<Message<'static>> {
        (!self.done()).then_some(Message::Ask { file: self.file, number: self.number, from: self.at })
    }

    pub fn take(&mut self, m: &Message<'_>) -> Taken {
        match *m {
            Message::Part { file, number, from, total, bytes } if m.sound() && file == self.file && self.number.is_none_or(|n| n == number) => {
                if self.total.is_some_and(|t| t != total) {
                    return Taken::Restart;
                }
                if from != self.at {
                    return Taken::Ignore;
                }
                let start = from as usize;
                (self.number, self.total) = (Some(number), Some(total));
                self.at += bytes.len() as u32;
                Taken::Store(start..start + bytes.len())
            }
            Message::Gone { file, number } if file == self.file && number == self.number && !self.done() => Taken::Restart,
            _ => Taken::Ignore,
        }
    }
}

/// Days without a confirmed statement after which Mission Control says "not checked since" (ADR 0093, decision 5).
pub const FRESH_DAYS: i64 = 10;

/// What Mission Control shows about the weekly list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    UpToDate,
    /// A confirmed statement names this newer list. That needs no clock, so it is said first.
    Behind(Number),
    /// No confirmed statement since this day for more than ten days, or fetching is off.
    NotCheckedSince(Day),
    /// No weekly list was ever loaded.
    NeverRenewed,
    /// No time the device can rely on: only the day of the list itself is known, and no check is claimed.
    ListOf(Day),
}

/// `active` is the loaded weekly list, `confirmed` the number and day of the newest statement that [`confirm`] held for,
/// `today` the device's day in UTC if it has one, `fetching` whether renewal is on.
pub fn state(active: Option<Number>, confirmed: Option<(Number, Day)>, today: Option<Day>, fetching: bool) -> State {
    let Some((active, made)) = active.and_then(|n| Some((n, Day::of(n)?))) else { return State::NeverRenewed };
    match confirmed {
        Some((n, _)) if n > active => return State::Behind(n),
        _ => {}
    }
    // Only a statement about the active list says something about it.
    let checked = confirmed.filter(|(n, _)| *n == active).map(|(_, d)| d);
    let last = checked.unwrap_or(made);
    match today.map(|t| t.since(last)) {
        // A clock that stands before the last signature is wrong. One day is the edge of two time zones.
        None | Some(..=-2) => State::ListOf(made),
        Some(..=FRESH_DAYS) if fetching && checked.is_some() => State::UpToDate,
        Some(_) => State::NotCheckedSince(last),
    }
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..)?.first_chunk::<4>().map(|b| u32::from_le_bytes(*b))
}
