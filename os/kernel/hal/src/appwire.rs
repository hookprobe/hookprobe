// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What moves between the network, an installed program with the right `Line`, and whoever asks it something (ADR 0095 A1).
//! The kernel's half is [`Wire`]: it decides nothing about the connection itself ([`crate::appline::Line`] does) and trusts nothing that the
//! program says. The program's half is [`Side`]: it turns the two commands into calls of a library that speaks to the other side ([`Far`]).
//!
//! One [`Wire::beat`] calls the program at most once, so the network and everybody else go on between two calls.
use crate::appabi::{CMD_ASK, CMD_LINE};
use crate::appline::{question, read_question, Line, NotYet, Said, Told, ANSWER, ASK_MS, MAX_REASON, READY, SAID_HEAD};

/// The connection, as the kernel has it.
pub trait Net {
    /// Begin to open it, to the address that the owner has entered.
    fn open(&mut self) -> bool;
    fn is_open(&self) -> bool;
    /// It is over, and nothing more comes.
    fn is_gone(&self) -> bool;
    /// How many of these bytes it has taken.
    fn send(&mut self, bytes: &[u8]) -> usize;
    /// What has come, without taking it away.
    fn peek(&mut self, to: &mut [u8]) -> usize;
    fn take(&mut self, n: usize);
    /// At once.
    fn close(&mut self);
}

/// What became of a call of the program.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Called {
    /// So many bytes are in the buffer.
    Said(usize),
    /// It cannot be called now. The same again later.
    NotNow,
    /// It broke a rule or its budget, and has forgotten everything.
    Failed,
}
pub trait Program {
    fn call(&mut self, cmd: u32, input: &[u8], out: &mut [u8]) -> Called;
}

/// What a beat needs beside the two.
pub struct Now<'a> {
    /// Milliseconds since the start.
    pub ms: u64,
    /// Seconds since 1970, once that is known.
    pub clock: Option<u64>,
    /// Fresh for each beat. `None`: there are no good ones.
    pub random: Option<[u8; 32]>,
    /// The owner's setting, unsealed.
    pub setting: &'a [u8],
    /// For the input of the program, as large as it takes.
    pub room: &'a mut [u8],
}

/// One program's connection. `Q` questions of at most `B` bytes wait, and an answer of the program has at most `OUT` bytes.
pub struct Wire<const Q: usize, const B: usize, const OUT: usize> {
    pub line: Line<Q, B>,
    out: [u8; OUT],
    /// The part of `out` that the network has not taken yet.
    from: usize,
    to: usize,
    /// Since when it takes nothing.
    stuck: u64,
    /// It has to be told first that the connection is open.
    new: bool,
    /// The network has taken everything, and the program has not heard that.
    took: bool,
    /// The program knows of a connection that is gone.
    knows: bool,
    /// What the other side named as the time, and when that came.
    time: Option<(u64, u64)>,
    /// The last connection opened then: whatever it said was asked for after that.
    opened: u64,
    /// Nobody has taken [`Self::new_time`] yet.
    told: bool,
    why: [u8; MAX_REASON],
    why_n: usize,
}

impl<const Q: usize, const B: usize, const OUT: usize> Default for Wire<Q, B, OUT> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const Q: usize, const B: usize, const OUT: usize> Wire<Q, B, OUT> {
    pub const fn new() -> Self {
        Wire { line: Line::new(), out: [0; OUT], from: 0, to: 0, stuck: 0, new: false, took: false, knows: false, time: None, opened: 0, told: true, why: [0; MAX_REASON], why_n: 0 }
    }

    /// Why the last connection ended, for the owner.
    pub fn why(&self) -> &str {
        self.why.get(..self.why_n).and_then(|w| core::str::from_utf8(w).ok()).unwrap_or("")
    }
    fn because(&mut self, why: &str) {
        let n = why.len().min(MAX_REASON);
        self.why[..n].copy_from_slice(&why.as_bytes()[..n]);
        self.why_n = n;
    }

    /// The time that the other side named last, carried on to `ms`.
    pub fn time(&self, ms: u64) -> Option<u64> {
        self.time.map(|(time, at)| time.saturating_add(ms.saturating_sub(at) / 1000))
    }

    /// A time that the other side has just read, once: the time, when the connection opened, and when the answer came. It was read between the two.
    /// It is as good as the program's check of who the other side is.
    pub fn new_time(&mut self) -> Option<(u64, u64, u64)> {
        let (time, at) = self.time.filter(|_| !self.told)?;
        self.told = true;
        Some((time, self.opened, at))
    }

    fn end(&mut self, ms: u64, net: &mut impl Net, answer: &mut impl FnMut(u32, Option<&[u8]>), why: &str) {
        net.close();
        if let Some(asker) = self.line.shut(ms) {
            answer(asker, None);
        }
        self.clean(why);
    }

    fn clean(&mut self, why: &str) {
        self.because(why);
        // what stands there may be a page of somebody's record
        self.out.fill(0);
        (self.from, self.to, self.new, self.took) = (0, 0, false, false);
    }

    /// The program is taken away or switched off, or the owner has entered something else: everybody who waits hears "no".
    pub fn stop(&mut self, net: &mut impl Net, answer: &mut impl FnMut(u32, Option<&[u8]>)) {
        net.close();
        if let Some(asker) = self.line.anew() {
            answer(asker, None);
        }
        self.clean("switched off");
        while let Some(asker) = self.line.given_up(u64::MAX) {
            answer(asker, None);
        }
        (self.time, self.told) = (None, true);
    }

    /// Do the next thing. `answer` gets what somebody asked for, or `None`: there is no answer, and nobody knows whether it was done.
    pub fn beat(&mut self, now: Now, net: &mut impl Net, program: &mut impl Program, answer: &mut impl FnMut(u32, Option<&[u8]>)) {
        let ms = now.ms;
        while let Some(asker) = self.line.given_up(ms) {
            answer(asker, None);
        }
        if self.line.too_slow(ms) {
            self.end(ms, net, answer, "no answer in time");
        }
        if self.line.is_shut() {
            if self.knows {
                // so that it does not keep what belongs to the connection before; if it cannot be called now, the next one tells it
                let n = Told::Closed.write(now.clock.unwrap_or(0), now.room).unwrap_or(0);
                self.knows = program.call(CMD_LINE, &now.room[..n], &mut self.out) == Called::NotNow;
                return;
            }
            match self.line.open(ms, now.clock.is_some(), now.random.is_some()) {
                Ok(()) if !net.open() => self.end(ms, net, answer, "the network does not open it"),
                Err(NotYet::NoTime) => self.because("waits for the time"),
                Err(NotYet::NoRandom) => self.because("waits for random numbers"),
                _ => {}
            }
            return;
        }
        if !self.line.is_up() {
            if net.is_gone() {
                self.end(ms, net, answer, "nobody answers at the address");
            } else if net.is_open() {
                self.new = self.line.opened(ms);
                (self.opened, self.time, self.told) = (ms, None, true);
            }
            return;
        }
        let Some(clock) = now.clock else { return self.end(ms, net, answer, "the time is not known any more") };
        // first out with what it has said: it is not called before that
        if self.from < self.to {
            let n = net.send(&self.out[self.from..self.to]).min(self.to - self.from);
            self.from += n;
            if n > 0 {
                self.stuck = ms;
            }
            if self.from < self.to {
                if net.is_gone() {
                    self.end(ms, net, answer, "the other side has ended it");
                } else if ms.saturating_sub(self.stuck) >= ASK_MS {
                    self.end(ms, net, answer, "the other side takes nothing");
                }
                return;
            }
            self.took = true;
            // it may have been a password
            self.out[..self.to].fill(0);
        }
        let mut came = 0;
        let (cmd, n) = if self.new {
            let Some(random) = &now.random else { return self.end(ms, net, answer, "no random numbers") };
            (CMD_LINE, Told::Opened { random, setting: now.setting }.write(clock, now.room))
        } else {
            // the bytes go to where they have to stand, behind the head
            const AT: usize = 1 + 8;
            came = now.room.get_mut(AT..).map_or(0, |to| net.peek(to));
            if came > 0 {
                now.room[..AT].copy_from_slice(&head(clock));
                (CMD_LINE, Some(AT + came))
            } else if net.is_gone() {
                return self.end(ms, net, answer, "the other side has ended it");
            } else if self.took {
                (CMD_LINE, Told::Took.write(clock, now.room))
            } else if let Some((number, bytes)) = self.line.give() {
                (CMD_ASK, question(clock, number, bytes, now.room))
            } else {
                return;
            }
        };
        let Some(n) = n else { return self.end(ms, net, answer, "the setting or the question is too long for the program") };
        self.knows = true;
        let called = program.call(cmd, &now.room[..n], &mut self.out);
        // the setting holds a secret
        now.room[..n].fill(0);
        let len = match called {
            Called::NotNow => {
                if cmd == CMD_ASK {
                    self.line.not_given();
                }
                return;
            }
            Called::Said(n) => n,
            Called::Failed => {
                self.knows = false;
                0
            }
        };
        (self.new, self.took) = (false, false);
        net.take(came);
        let Some(said) = self.out.get(..len).and_then(Said::read) else {
            return self.end(ms, net, answer, "the connector failed");
        };
        let (asker, goes_on) = self.line.heard(ms, &said);
        if let Some(asker) = asker {
            answer(asker, said.answer.map(|a| a.1));
        }
        if !goes_on {
            let mut why = [0; MAX_REASON];
            let w = said.over.unwrap_or("the connector broke a rule").as_bytes();
            why[..w.len()].copy_from_slice(w);
            let n = w.len();
            return self.end(ms, net, answer, core::str::from_utf8(&why[..n]).unwrap_or(""));
        }
        // the program says it with every answer, and the other side was asked once: only another number is a new one
        if let Some(time) = said.time.filter(|t| self.time.map(|s| s.0) != Some(*t)) {
            (self.time, self.told) = (Some((time, ms)), false);
        }
        // the bytes for the other side are the last part of what it said; what stands before them may be somebody's record
        let from = len - said.send.len();
        self.out[..from].fill(0);
        (self.from, self.to, self.stuck) = (from, len, ms);
    }
}

fn head(clock: u64) -> [u8; 9] {
    let mut h = [crate::appline::CAME; 9];
    h[1..].copy_from_slice(&clock.to_le_bytes());
    h
}

/// A library in the program that speaks to the other side. Bytes in, bytes out.
pub trait Far: Sized {
    fn open(setting: &[u8], random: &[u8; 32], now: u64) -> Result<Self, &'static str>;
    fn received(&mut self, bytes: &[u8]) -> Result<(), &'static str>;
    fn to_send(&self) -> &[u8];
    /// The network takes so many of them.
    fn sent(&mut self, n: usize);
    /// A question can come now.
    fn ready(&self) -> bool;
    fn ask(&mut self, question: &[u8]) -> Result<(), &'static str>;
    /// The answer, once.
    fn reply(&mut self, out: &mut [u8]) -> Option<usize>;
    fn time(&self) -> Option<u64>;
}

/// The program's half.
pub struct Side<F> {
    far: Option<F>,
    /// The number of the question that is open.
    with: u64,
}

impl<F: Far> Default for Side<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: Far> Side<F> {
    pub const fn new() -> Self {
        Side { far: None, with: 0 }
    }

    /// `CMD_LINE` or `CMD_ASK`, and how many bytes of `out` are the answer. `None`: the input makes no sense.
    pub fn call(&mut self, cmd: u32, input: &[u8], out: &mut [u8]) -> Option<usize> {
        let done = match cmd {
            CMD_LINE => match Told::read(input)? {
                (now, Told::Opened { random, setting }) => {
                    (self.far, self.with) = (None, 0); // first away with the one before
                    F::open(setting, random, now).map(|far| self.far = Some(far))
                }
                (_, Told::Came(bytes)) => self.far.as_mut()?.received(bytes),
                (_, Told::Took) => Ok(()),
                (_, Told::Closed) => {
                    (self.far, self.with) = (None, 0);
                    Ok(())
                }
            },
            CMD_ASK => {
                let (_, number, question) = read_question(input)?;
                self.with = number;
                self.far.as_mut()?.ask(question)
            }
            _ => return None,
        };
        if let Err(why) = done {
            (self.far, self.with) = (None, 0);
            return Said { ready: false, time: None, answer: None, send: &[], over: Some(why) }.write(out);
        }
        let Some(far) = &mut self.far else { return Said { ready: false, time: None, answer: None, send: &[], over: None }.write(out) };
        // written in place: an answer can be long
        let (mut flags, mut at) = (0, 1 + 8);
        if self.with != 0 {
            if let Some(n) = far.reply(out.get_mut(SAID_HEAD..)?) {
                out.get_mut(9..17)?.copy_from_slice(&self.with.to_le_bytes());
                out.get_mut(17..19)?.copy_from_slice(&u16::try_from(n).ok()?.to_le_bytes());
                (self.with, flags, at) = (0, ANSWER, SAID_HEAD + n);
            }
        }
        if self.with == 0 && far.ready() {
            flags |= READY;
        }
        out.get_mut(1..9)?.copy_from_slice(&far.time().unwrap_or(0).to_le_bytes());
        *out.get_mut(0)? = flags;
        let room = out.get_mut(at..)?;
        let n = far.to_send().len().min(room.len());
        room[..n].copy_from_slice(&far.to_send()[..n]);
        far.sent(n);
        Some(at + n)
    }
}

#[cfg(test)]
#[path = "appwire_tests.rs"]
mod tests;
