// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The one connection of an installed program to the outside (ADR 0095 A1): what the kernel and the program write to each
//! other about it, and when the kernel opens it, ends it and gives up a question. The kernel has the connection. The program
//! gets bytes and gives bytes; it is not told an address and cannot name one.
//!
//! **Kernel to program,** numbers little-endian:
//!
//! | Command | Input |
//! |---|---|
//! | [`CMD_LINE`](crate::appabi::CMD_LINE) | `what` u8, `now` u64 (seconds since 1970), and for [`OPENED`] 32 random bytes and the owner's setting, for [`CAME`] the bytes, for [`TOOK`] and [`CLOSED`] nothing |
//! | [`CMD_ASK`](crate::appabi::CMD_ASK) | `now` u64, the number of the question u64, the question |
//!
//! **Program to kernel,** to both commands, in one piece: flags u8, the other side's time u64 (0: not known), with
//! [`ANSWER`] the number u64, a length u16 and the answer, and then the bytes for the other side, or with [`OVER`] the reason in
//! words for the owner.
//!
//! The network has taken all bytes of an answer before the program is called again, with [`TOOK`] when nothing else is new.
//! What the program answers is not believed here either: a number that was not asked ends the connection.
use crate::iamabi::{R, W};

/// The connection is open. Everything from a connection before is over.
pub const OPENED: u8 = 1;
/// Bytes from the other side.
pub const CAME: u8 = 2;
/// The network has taken your bytes. Are there more?
pub const TOOK: u8 = 3;
/// The connection is gone. A question that was open is given up.
pub const CLOSED: u8 = 4;

/// The program gives this connection up. The rest is the reason.
pub const OVER: u8 = 1;
/// It takes a question now.
pub const READY: u8 = 2;
/// An answer to a question is in front of the bytes.
pub const ANSWER: u8 = 4;

/// The owner's setting for the program, without the address. The kernel does not read it.
pub const MAX_SETTING: usize = 2048;
pub const MAX_REASON: usize = 120;
/// What stands in front of an answer and of the bytes for the other side.
pub const SAID_HEAD: usize = 1 + 8 + 8 + 2;

/// How long the network has to open the connection.
pub const OPEN_MS: u64 = 10_000;
/// How long the program has until it is ready for a first question.
pub const READY_MS: u64 = 20_000;
/// How long somebody waits for an answer, also when there is no connection. Less than sign-in waits before it asks again.
pub const ASK_MS: u64 = 10_000;
/// The pause after a connection that failed. Twice as long each time, up to the longest.
pub const PAUSE_MS: u64 = 1_000;
pub const PAUSE_MAX_MS: u64 = 300_000;
/// A connection that held so long was none that failed.
pub const HELD_MS: u64 = 60_000;

/// What the program says, after the check.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Said<'a> {
    pub ready: bool,
    /// The time at the other side in seconds since 1970. It is as good as the program's check of who the other side is.
    pub time: Option<u64>,
    pub answer: Option<(u64, &'a [u8])>,
    /// For the other side.
    pub send: &'a [u8],
    /// It is over, and why: printable ASCII.
    pub over: Option<&'a str>,
}

impl<'a> Said<'a> {
    /// `None`: nobody writes that who keeps to the rules.
    pub fn read(b: &'a [u8]) -> Option<Said<'a>> {
        let mut r = R(b);
        let (flags, time) = (r.u8()?, r.u64()?);
        if flags & !(OVER | READY | ANSWER) != 0 || flags & (OVER | READY) == OVER | READY {
            return None;
        }
        let answer = if flags & ANSWER != 0 { Some((r.u64()?, r.var()?)) } else { None };
        let over = flags & OVER != 0;
        let why = core::str::from_utf8(r.0).ok().filter(|w| w.len() <= MAX_REASON && w.bytes().all(|c| matches!(c, b' '..=b'~')));
        Some(Said {
            ready: flags & READY != 0,
            time: (time != 0).then_some(time),
            answer,
            send: if over { &[] } else { r.0 },
            over: over.then_some(why.unwrap_or("no reason that can be shown")),
        })
    }

    /// The program's half. `None`: it does not fit.
    pub fn write(&self, out: &mut [u8]) -> Option<usize> {
        let flag = |on: bool, f: u8| if on { f } else { 0 };
        let mut w = W::new(out);
        w.u8(flag(self.over.is_some(), OVER) | flag(self.ready, READY) | flag(self.answer.is_some(), ANSWER)).u64(self.time.unwrap_or(0));
        if let Some((number, bytes)) = self.answer {
            w.u64(number).var(bytes);
        }
        w.raw(self.over.map_or(self.send, str::as_bytes));
        w.len()
    }
}

/// What the kernel tells the program.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Told<'a> {
    Opened { random: &'a [u8; 32], setting: &'a [u8] },
    Came(&'a [u8]),
    Took,
    Closed,
}

impl<'a> Told<'a> {
    pub fn write(&self, now: u64, out: &mut [u8]) -> Option<usize> {
        let mut w = W::new(out);
        match *self {
            Told::Opened { random, setting } => w.u8(OPENED).u64(now).raw(random).raw(setting),
            Told::Came(bytes) => w.u8(CAME).u64(now).raw(bytes),
            Told::Took => w.u8(TOOK).u64(now),
            Told::Closed => w.u8(CLOSED).u64(now),
        };
        w.len()
    }
    /// The program's half.
    pub fn read(b: &'a [u8]) -> Option<(u64, Told<'a>)> {
        let mut r = R(b);
        let (what, now) = (r.u8()?, r.u64()?);
        let told = match what {
            OPENED => Told::Opened { random: r.raw(32)?.try_into().ok()?, setting: r.0 },
            CAME if !r.0.is_empty() => Told::Came(r.0),
            TOOK if r.0.is_empty() => Told::Took,
            CLOSED if r.0.is_empty() => Told::Closed,
            _ => return None,
        };
        Some((now, told))
    }
}

/// The input of `CMD_ASK`.
pub fn question(now: u64, number: u64, bytes: &[u8], out: &mut [u8]) -> Option<usize> {
    W::new(out).u64(now).u64(number).raw(bytes).len()
}
/// The program's half: (now, number, question).
pub fn read_question(b: &[u8]) -> Option<(u64, u64, &[u8])> {
    let mut r = R(b);
    Some((r.u64()?, r.u64()?, r.0))
}

/// May the owner enter this address? `own`: the machine's. A private network is the usual place of a database. What answers
/// under the others is the machine itself, everybody at once, or the provider, who hands out a machine's secrets there.
pub fn may_reach(ip: [u8; 4], port: u16, own: &[[u8; 4]]) -> bool {
    let provider = ip == [168, 63, 129, 16] || ip == [100, 100, 100, 200] || ip[..3] == [192, 0, 0];
    port != 0 && !own.contains(&ip) && !provider && !matches!(ip, [0 | 127 | 224..=255, ..] | [169, 254, ..])
}

/// Why it does not open now.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NotYet {
    /// It is open, or on its way.
    Open,
    Pause,
    /// Without the time nobody can tell whether a certificate is still good.
    NoTime,
    NoRandom,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum At {
    Shut { from: u64 },
    Opening { until: u64 },
    /// `slow`: until when it has to be ready for a question; `None`: it is, or it has one.
    Up { since: u64, slow: Option<u64> },
}

struct Asked<const B: usize> {
    /// 0: free. They only go up, so the smallest one came first.
    number: u64,
    asker: u32,
    until: u64,
    len: usize,
    bytes: [u8; B],
}

/// One connection and the questions that wait for it: at most `Q`, of at most `B` bytes. All times: milliseconds since the start.
pub struct Line<const Q: usize, const B: usize> {
    at: At,
    pause: u64,
    asked: [Asked<B>; Q],
    last: u64,
    /// The question that the program has.
    with: u64,
}

impl<const Q: usize, const B: usize> Default for Line<Q, B> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const Q: usize, const B: usize> Line<Q, B> {
    pub const fn new() -> Self {
        Line { at: At::Shut { from: 0 }, pause: PAUSE_MS, asked: [const { Asked { number: 0, asker: 0, until: 0, len: 0, bytes: [0; B] } }; Q], last: 0, with: 0 }
    }

    /// Open it now? With `Ok` the caller begins, and has [`OPEN_MS`].
    pub fn open(&mut self, now: u64, time_known: bool, random_good: bool) -> Result<(), NotYet> {
        match self.at {
            At::Shut { from } if now < from => Err(NotYet::Pause),
            At::Shut { .. } if !time_known => Err(NotYet::NoTime),
            At::Shut { .. } if !random_good => Err(NotYet::NoRandom),
            At::Shut { .. } => {
                self.at = At::Opening { until: now.saturating_add(OPEN_MS) };
                Ok(())
            }
            _ => Err(NotYet::Open),
        }
    }

    /// The network has opened it. `false`: nobody waits for that any more, close it.
    pub fn opened(&mut self, now: u64) -> bool {
        let wanted = matches!(self.at, At::Opening { .. });
        if wanted {
            self.at = At::Up { since: now, slow: Some(now.saturating_add(READY_MS)) };
        }
        wanted
    }

    pub fn is_shut(&self) -> bool {
        matches!(self.at, At::Shut { .. })
    }
    pub fn is_up(&self) -> bool {
        matches!(self.at, At::Up { .. })
    }
    pub fn is_ready(&self) -> bool {
        matches!(self.at, At::Up { slow: None, .. })
    }

    /// It is gone, or has to go: the caller has closed it. Whoever waits for the question that the program has gets a "no":
    /// nobody knows whether it was done.
    pub fn shut(&mut self, now: u64) -> Option<u32> {
        if self.is_shut() {
            return None;
        }
        if matches!(self.at, At::Up { since, .. } if now.saturating_sub(since) >= HELD_MS) {
            self.pause = PAUSE_MS;
        }
        self.at = At::Shut { from: now.saturating_add(self.pause) };
        self.pause = self.pause.saturating_mul(2).min(PAUSE_MAX_MS);
        let with = core::mem::take(&mut self.with);
        self.done(with)
    }

    /// [`Self::shut`], and the next opening comes at once and with the shortest pause behind it: the owner has entered something else,
    /// so what failed before says nothing about it.
    pub fn anew(&mut self) -> Option<u32> {
        let asker = self.shut(0);
        (self.at, self.pause) = (At::Shut { from: 0 }, PAUSE_MS);
        asker
    }

    /// Has it taken too long to open, to be ready, or to answer? Then close it and say [`Self::shut`].
    pub fn too_slow(&self, now: u64) -> bool {
        match self.at {
            At::Shut { .. } => false,
            At::Opening { until } => now >= until,
            At::Up { slow, .. } => slow.or(self.find(self.with).map(|a| a.until)).is_some_and(|until| now >= until),
        }
    }

    /// Somebody wants to know something. `false`: too many wait, or the question is too long.
    pub fn ask(&mut self, now: u64, asker: u32, question: &[u8]) -> bool {
        let Some((free, to)) = self.asked.iter_mut().find(|a| a.number == 0).and_then(|a| {
            let to = a.bytes.get_mut(..question.len())?;
            Some(((&mut a.number, &mut a.asker, &mut a.until, &mut a.len), to))
        }) else {
            return false;
        };
        to.copy_from_slice(question);
        self.last = self.last.saturating_add(1);
        (*free.0, *free.1, *free.2, *free.3) = (self.last, asker, now.saturating_add(ASK_MS), question.len());
        true
    }

    /// The next question for the program, when it takes one: its number and its bytes.
    pub fn give(&mut self) -> Option<(u64, &[u8])> {
        if !self.is_ready() || self.with != 0 {
            return None;
        }
        let number = self.asked.iter().map(|a| a.number).filter(|n| *n != 0).min()?;
        self.with = number;
        self.find(number).and_then(|a| Some((number, a.bytes.get(..a.len)?)))
    }

    /// The program could not be called with it. It stays the next one.
    pub fn not_given(&mut self) {
        self.with = 0;
    }

    /// Somebody who has waited long enough gets a "no". Ask again until there is nobody. The question that the program has is
    /// not among them: with that one the connection ends ([`Self::too_slow`]).
    pub fn given_up(&mut self, now: u64) -> Option<u32> {
        let number = self.asked.iter().filter(|a| a.number != 0 && a.number != self.with && now >= a.until).map(|a| a.number).min()?;
        self.done(number)
    }

    /// What the program said: who gets the answer, if there is one, and whether the connection goes on. If not, it broke the
    /// rules or gives up: close the connection and say [`Self::shut`]. An answer that came with the giving up counts.
    pub fn heard(&mut self, now: u64, said: &Said) -> (Option<u32>, bool) {
        let At::Up { since, slow } = self.at else { return (None, false) };
        let asker = match said.answer {
            Some((number, _)) if number != 0 && number == self.with => {
                self.with = 0;
                self.pause = PAUSE_MS;
                self.done(number)
            }
            Some(_) => return (None, false),
            None => None,
        };
        // it cannot take another one while it has one
        if said.over.is_some() || said.ready && self.with != 0 {
            return (asker, false);
        }
        let slow = if said.ready || self.with != 0 { None } else { slow.or(Some(now.saturating_add(READY_MS))) };
        self.at = At::Up { since, slow };
        (asker, true)
    }

    fn find(&self, number: u64) -> Option<&Asked<B>> {
        self.asked.iter().find(|a| number != 0 && a.number == number)
    }
    fn done(&mut self, number: u64) -> Option<u32> {
        let a = self.asked.iter_mut().find(|a| number != 0 && a.number == number)?;
        a.number = 0;
        a.bytes.fill(0);
        Some(a.asker)
    }
}

#[cfg(test)]
#[path = "appline_tests.rs"]
mod tests;
