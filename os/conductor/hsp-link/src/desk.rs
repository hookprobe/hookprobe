// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The sessions of a node that has one buffer for requests and answers, and whose turn it is.
//!
//! A request is put together in the caller's buffer of [`STREAM_MAX`] bytes, and its answer is sent from the
//! same one. [`Desk`] has a [`Server`] for every session and lends the buffer to one at a time:
//!
//! - **A turn** is one exchange: from a request's first part to the last acknowledgement of its answer. The time
//!   the command runs is not counted.
//! - **Waiting.** A session that asks while another has the buffer is noted, and nothing is sent to it. When the
//!   buffer is free the one that has waited longest is called with an acknowledgement that names no part: the
//!   device sends its request at once, in place of at its next timer. For [`CALL_MS`] nobody else gets the buffer.
//! - **A turn ends early** only while another waits: when it made no progress for [`STALL_MS`], after
//!   [`TURN_MS`], or when its device begins a newer exchange. Progress is a part or an acknowledgement that is
//!   new; a repeat is none, nor is a frame that does not read. A request cut that way waits again, behind the
//!   others, and starts from its first part. An answer cut that way is not sent again.
//! - **Rest.** A session whose turn was taken away for time or for no progress, or that left a request
//!   unfinished for a newer one, comes after every other for [`REST_MS`]: it gets the buffer only when nobody
//!   else had it for [`GAP_MS`], which is longer than the pause between two requests of a device at work.
//!   A session that ends takes its rest with it, so a device that connects anew has none: what bounds that is
//!   the caller's limit on handshakes.
//! - **While a command runs**, the parts of a newer exchange of the same session are dropped, and its device
//!   sends them again. So the buffer never has a new request in it when the old one's answer is written.
use crate::{write_ack, Error, Frame, Outgoing, Served, Server, Taken, STREAM_MAX};

/// A waiting session not heard for this long is forgotten. It is longer than the device's longest wait
/// ([`crate::RTO_MAX_MS`]).
pub const QUIET_MS: i64 = 5_000;
/// A turn without progress for this long ends if another session waits.
pub const STALL_MS: i64 = 2_000;
/// A turn ends after this long, without the time its command ran, if another session waits.
pub const TURN_MS: i64 = 10_000;
/// How long a session whose turn was taken away comes after the others.
pub const REST_MS: i64 = 10_000;
/// How long the buffer has to be free before a resting session gets it.
pub const GAP_MS: i64 = 250;
/// How long the buffer is kept for a session that was called.
pub const CALL_MS: i64 = 1_000;

const _: () = assert!(QUIET_MS > crate::RTO_MAX_MS && CALL_MS < STALL_MS && STALL_MS < TURN_MS && GAP_MS < STALL_MS);

#[derive(Clone, Copy, Debug)]
struct Turn {
    who: usize,
    since: i64,
    /// When it last made progress.
    moved: i64,
    /// Its command is with the caller, since then.
    running: Option<i64>,
    /// The session ended while its command ran.
    gone: bool,
}

/// One node's storage sessions, numbered `0..N` by the caller, around one buffer.
pub struct Desk<const N: usize> {
    servers: [Server; N],
    turn: Option<Turn>,
    /// Since when a session waits, and when it was last heard.
    waits: [Option<(i64, i64)>; N],
    /// Until when a session comes after the others.
    rests: [i64; N],
    /// When the last turn ended.
    free: i64,
    /// The session the buffer is kept for, until when, and whether its call still has to be sent.
    called: Option<(usize, i64, bool)>,
}

impl<const N: usize> Default for Desk<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Desk<N> {
    pub const fn new() -> Desk<N> {
        Desk { servers: [const { Server::new() }; N], turn: None, waits: [None; N], rests: [i64::MIN; N], free: i64::MIN, called: None }
    }

    /// The session whose exchange has the buffer.
    pub fn holder(&self) -> Option<usize> {
        self.turn.map(|t| t.who)
    }

    /// Sessions that wait for the buffer.
    pub fn waiting(&self) -> usize {
        self.waits.iter().flatten().count()
    }

    /// Session `who` is over, or its number now belongs to a new one. If its command is running the buffer stays
    /// taken until [`Desk::answer`] is called for it, which then refuses.
    pub fn ended(&mut self, who: usize) {
        let Some(s) = self.servers.get_mut(who) else { return };
        *s = Server::new();
        (self.waits[who], self.rests[who]) = (None, i64::MIN);
        self.called = self.called.filter(|c| c.0 != who);
        if let Some(t) = self.turn.as_mut().filter(|t| t.who == who) {
            if t.running.is_some() {
                t.gone = true;
            } else {
                self.turn = None;
            }
        }
    }

    /// A frame arrived in session `who`. [`Taken::whole`] is a request to run: it is in `buf` until
    /// [`Desk::answer`], which must be called for it. [`Error::Busy`]: the buffer is another's, or this
    /// session's own command still runs; nothing is sent and the device sends the part again.
    pub fn receive(&mut self, who: usize, now: i64, frame: &[u8], buf: &mut [u8], reply: &mut [u8]) -> Result<Taken, Error> {
        self.end_turn(now);
        let mine = self.turn.is_some_and(|t| t.who == who);
        let server = self.servers.get_mut(who).ok_or(Error::Unexpected)?;
        let before = progress(&server.state);
        let wants = match Frame::parse(frame)? {
            Frame::Part { answer: false, exchange, .. } => {
                exchange > server.exchange || (exchange == server.exchange && matches!(server.state, Served::Receiving(_)))
            }
            _ => false,
        };
        if !wants {
            // An acknowledgement, a repeat of a request that is whole, or nothing of use: no buffer is needed.
            let taken = server.receive(now, frame, &mut [], reply)?;
            let over = matches!(server.state, Served::Over(_));
            if mine {
                if over && self.turn.is_some_and(|t| t.running.is_none()) {
                    self.over(now);
                } else if let Some(t) = self.turn.as_mut().filter(|_| progress(&server.state) != before) {
                    t.moved = now;
                }
            }
            return Ok(taken);
        }
        if mine {
            if self.turn.is_some_and(|t| t.running.is_some()) {
                return Err(Error::Busy);
            }
            if !matches!(Frame::parse(frame), Ok(Frame::Part { exchange, .. }) if exchange == server.exchange) {
                // A newer exchange: the turn was for the one before it.
                if matches!(server.state, Served::Receiving(_)) {
                    self.rests[who] = now.saturating_add(REST_MS);
                }
                self.over(now);
            }
        }
        if self.turn.is_none_or(|t| t.who != who) {
            let next = self.next(now);
            if self.turn.is_some() || next.map_or(now < self.ready(who), |n| n != who) {
                // Noted with its exchange, so that it can be called by it.
                if let Ok(Frame::Part { exchange, .. }) = Frame::parse(frame) {
                    let server = &mut self.servers[who];
                    (server.exchange, server.state) = (exchange, Served::Receiving(Default::default()));
                }
                self.wait(who, now);
                return Err(Error::Busy);
            }
            self.turn = Some(Turn { who, since: now, moved: now, running: None, gone: false });
            (self.waits[who], self.called) = (None, None);
        }
        let taken = self.servers[who].receive(now, frame, buf, reply);
        let after = progress(&self.servers[who].state);
        if let (Ok(taken), Some(t)) = (&taken, &mut self.turn) {
            if after != before {
                t.moved = now;
            }
            if taken.whole.is_some() {
                t.running = Some(now);
            }
        }
        taken
    }

    /// The command of session `who` ran: its answer is in the buffer, `message` bytes and the bulk data after
    /// them, `total` in all. Refused when the session ended meanwhile, or the answer is too large; the turn is
    /// then over.
    pub fn answer(&mut self, who: usize, now: i64, message: usize, total: usize) -> Result<(), Error> {
        let Some(t) = self.turn.as_mut().filter(|t| t.who == who) else { return Err(Error::Unexpected) };
        let Some(from) = t.running.take() else { return Err(Error::Unexpected) };
        (t.since, t.moved) = (t.since.saturating_add(now.saturating_sub(from)), now);
        let r = if t.gone { Err(Error::Old) } else { self.servers[who].answer(message, total) };
        if r.is_err() {
            self.over(now);
        }
        r
    }

    /// The next frame to send now, and the session it goes to. Call until `None` after every [`Desk::receive`]
    /// and [`Desk::answer`], and when [`Desk::deadline`] has come.
    pub fn poll(&mut self, now: i64, buf: &[u8], out: &mut [u8]) -> Option<(usize, usize)> {
        self.end_turn(now);
        if let Some(t) = self.turn {
            if t.running.is_some() {
                return None;
            }
            match self.servers[t.who].poll(now, buf, out) {
                Ok(Some(n)) => return Some((t.who, n)),
                Ok(None) => return None,
                // The device stopped acknowledging: the exchange is over.
                Err(_) => self.over(now),
            }
        }
        let who = self.next(now)?;
        let call = self.called.as_mut().filter(|c| c.2)?;
        call.2 = false;
        write_ack(false, self.servers[who].exchange, 0, out).ok().map(|n| (who, n))
    }

    /// When to call [`Desk::poll`] again if nothing arrives.
    pub fn deadline(&self) -> Option<i64> {
        let Some(t) = self.turn else {
            // Somebody waits and was not called yet: at once, or when its rest lets it.
            let ready = (0..N).filter(|i| self.waits[*i].is_some()).map(|i| self.ready(i)).min();
            return self.called.map(|c| if c.2 { i64::MIN } else { c.1 }).or(ready);
        };
        if t.running.is_some() {
            return None;
        }
        let end = (self.waiting() > 0).then(|| t.moved.saturating_add(STALL_MS).min(t.since.saturating_add(TURN_MS)));
        [end, self.servers[t.who].deadline()].into_iter().flatten().min()
    }

    /// The turn is over.
    fn over(&mut self, now: i64) {
        (self.turn, self.free) = (None, now);
    }

    /// From when on session `who` may have a free buffer.
    fn ready(&self, who: usize) -> i64 {
        self.rests[who].min(self.free.saturating_add(GAP_MS))
    }

    fn wait(&mut self, who: usize, now: i64) {
        let since = self.waits[who].map_or(now, |w| w.0);
        self.waits[who] = Some((since, now));
    }

    /// Take the buffer back from a device that stands still, or that had its time, while others wait.
    fn end_turn(&mut self, now: i64) {
        let Some(t) = self.turn.filter(|t| t.running.is_none()) else { return };
        for w in &mut self.waits {
            *w = w.filter(|w| now < w.1.saturating_add(QUIET_MS));
        }
        let due = now >= t.moved.saturating_add(STALL_MS) || now >= t.since.saturating_add(TURN_MS);
        if !due || self.waiting() == 0 {
            return;
        }
        self.over(now);
        self.rests[t.who] = now.saturating_add(REST_MS);
        let state = &mut self.servers[t.who].state;
        match state {
            Served::Receiving(_) => {
                *state = Served::Receiving(Default::default());
                self.wait(t.who, now);
            }
            Served::Answering(held, _) => *state = Served::Over(*held),
            _ => {}
        }
    }

    /// With the buffer free: the session it is kept for. One that did not come when called is forgotten.
    fn next(&mut self, now: i64) -> Option<usize> {
        if self.turn.is_some() {
            return None;
        }
        if let Some((who, until, _)) = self.called {
            if now < until {
                return Some(who);
            }
            (self.called, self.waits[who]) = (None, None);
        }
        for w in &mut self.waits {
            *w = w.filter(|w| now < w.1.saturating_add(QUIET_MS));
        }
        let who = (0..N).filter(|i| self.waits[*i].is_some() && now >= self.ready(*i)).min_by_key(|i| (now < self.rests[*i], self.waits[*i].map(|w| w.0)))?;
        self.called = Some((who, now.saturating_add(CALL_MS), true));
        Some(who)
    }
}

/// Parts of the request held, and of the answer acknowledged.
fn progress(state: &Served) -> (u64, u64) {
    match state {
        Served::Idle => (0, 0),
        Served::Receiving(inc) => (inc.held, 0),
        Served::Running(held) | Served::Over(held) => (*held, 0),
        Served::Answering(held, out) => (*held, out.acked),
    }
}

// The buffer holds the largest answer the sender takes.
const _: () = assert!(STREAM_MAX == crate::PART * crate::PARTS);

impl Outgoing {
    /// The receiver holds nothing of this message and is ready for it: every part goes out again, now. Taken
    /// at most [`crate::TRIES`] times a message.
    pub(crate) fn again(&mut self) {
        if self.done() || self.started == i64::MIN || self.calls >= crate::TRIES {
            return;
        }
        self.calls += 1;
        // `held` makes the deadline the next millisecond, for a shell that only follows deadlines.
        (self.acked, self.sent, self.fast, self.tries, self.resent, self.held) = (0, 0, 0, 0, true, true);
    }
}
