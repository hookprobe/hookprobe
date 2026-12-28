// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A device's sessions with its node, kept for it: one object a shell calls, in place of the order of calls
//! that [`crate::connect`] and [`crate::remote`] leave to it.
//!
//! [`Device`] opens the first session, sends the handshake again when no answer comes, answers a busy node's
//! cookie, opens the next session an hour before the old one ends, and moves to it between two commands. A
//! shell gives it datagrams, the time and randomness, and sends what it writes:
//!
//! ```text
//! Device::new(identity, node's keys)
//! loop:
//!   device.send(now, entropy, request, out)     until None: datagrams to send now
//!   device.receive(now, datagram, answer, out)  for each datagram from the node
//!   device.deadline(now)                        when to call send again if nothing arrives
//! device.begin(message, total)                  a command, once connected() and not busy()
//! ```
//!
//! What it does not do: it owns no socket and no clock, and it does not pair ([`crate::pairing`]; the keys it
//! is given come from there). It keeps one command at a time, as [`Remote`] does.
//!
//! **A command is never moved between sessions.** The next session is opened beside the old one and taken
//! into use only when no command is under way. A command that the old session's end cuts off fails with
//! "handshake again" ([`htp_wire::Error::Exhausted`]); the next one runs on the new session, and an upload is
//! taken up again there (`hsp_client::Upload::resume`).
//!
//! **The old session is closed, not left.** When the first command on the new session has been answered, the
//! device sends the node a `CLOSE` inside the old session (specification section 6, reason 0) and drops it,
//! so the node's slot is free at once. It is a hint: nothing waits for it and nothing answers it, and an old
//! session that can no longer seal is dropped without one. A `CLOSE` from the node ends the session it came
//! in at once; the shell is handed the message ([`Event::Control`]) and reads why.
//!
//! **A device the owner has not confirmed yet** (a first session after pairing) is told `WAIT` by the node
//! (specification sections 6 and 8). [`Device::pending`] is then true and a command under way is over at
//! once, with no wait for a timeout; the shell is handed the message. The shell shows "confirm this device on
//! your HookProbe" and tries a small command every few seconds: the first answer ends the waiting. If the
//! owner declines, the node's `CLOSE` says revoked.
//!
//! **A node that restarted without a word** (it lost power) has none of its sessions and answers nothing sent in
//! one. A command that ends with a timeout is the sign: nothing was heard in the session for the whole wait. The
//! device then opens the next session beside this one, at once, and the next command runs on whichever answers:
//! the old session stays in use until the new one is open, so a link that was only down costs one handshake.
//!
//! **What follows a `CLOSE` from the node depends on its reason** (HomePods, #1815, 2026-12-20):
//! - *revoked* (1): the device stops for good. Every session is dropped, no handshake is sent, and
//!   [`Device::begin`] answers [`Error::Revoked`]. The node never accepts the key again, so a handshake could
//!   only show the device on the network. The shell says "pair this device again"; [`Device::retry`] is for
//!   the user who asks to try once more.
//! - *shutdown* (2): the node is restarting. The next handshake begins after [`QUIET_MS`].
//! - any other: the next handshake begins at once.
use crate::connect::{self, Channel, Hello, HELLO_DATAGRAM_MAX};
use crate::remote::{self, Event, Received, Remote, DATAGRAM_MAX};
use htp_noise::entropy::EntropySource;
use htp_wire::control::{reason, Message};
use crate::connect::Identity;
use htp_noise::ResponderPub;

/// The first wait for the node's answer to a handshake; it doubles each time the handshake is sent again.
pub const HELLO_WAIT_MS: i64 = 1_000;
/// How often one handshake is sent before it is given up: 1 + 2 + 4 + 8 + 16 s of waiting in all.
pub const HELLO_TRIES: u8 = 5;
/// After a handshake was given up or failed, the next one begins no sooner than this.
pub const QUIET_MS: i64 = 8_000;
/// What [`Device::send`] and [`Device::receive`] need in `out`.
pub const OUT_MAX: usize = if DATAGRAM_MAX > HELLO_DATAGRAM_MAX { DATAGRAM_MAX } else { HELLO_DATAGRAM_MAX };

/// What went wrong. After any of these the device goes on: it tries again by itself where it can.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No session is open: wait for [`Device::connected`].
    NotConnected,
    /// The node revoked this device ([`Device::revoked`]): pair it again.
    Revoked,
    /// The node did not answer a handshake in [`HELLO_TRIES`] sendings. Given once; the device begins another
    /// after [`QUIET_MS`]. A session that is still open goes on working until its end.
    NodeSilent,
    /// A handshake could not begin (no randomness), or the node's answer did not verify. As for
    /// [`Error::NodeSilent`], another begins after [`QUIET_MS`].
    Connect(connect::Error),
    /// The session's: a command that timed out or was cut off, a record that did not open.
    Session(remote::Error),
    /// A datagram that is of no session and no handshake of this device: dropped.
    NotOurs,
    /// `out` is shorter than [`OUT_MAX`].
    Space,
}

/// A handshake under way.
struct Opening {
    hello: Hello,
    /// Datagrams of the current sending still to hand out: the next one's number, or `None` when all went.
    next: Option<usize>,
    /// When the handshake is sent again if nothing came.
    again_at: i64,
    sent: u8,
}

/// One device's sessions with one node.
pub struct Device<'k> {
    identity: Identity<'k>,
    node: &'k ResponderPub,
    /// The session in use.
    current: Option<Remote<Channel>>,
    /// The next session, open and waiting for the command under way to end.
    ready: Option<Remote<Channel>>,
    /// The session before the one in use, kept until the node can be told it is closed.
    old: Option<Remote<Channel>>,
    /// A command was answered on the session in use: it works, and the old one can be closed.
    proven: bool,
    /// A record was taken since the last [`Device::send`]: there may be more to send now (an acknowledgement
    /// opens the window for a command's next parts), so [`Device::deadline`] says "now".
    heard: bool,
    /// The node said `WAIT` in the session in use and has answered no command since.
    pending: bool,
    /// A command timed out in the session in use and nothing was heard in it since: the node may have lost it.
    lost: bool,
    opening: Option<Opening>,
    /// No new handshake before this.
    quiet_until: i64,
    sessions: u32,
    /// The node said this device is revoked: nothing is sent until [`Device::retry`].
    revoked: bool,
}

impl<'k> Device<'k> {
    /// `identity`: the device's enrolled key, `&KeyPair` or [`Identity::P256`] with the hardware key (asked
    /// for one signature each time a session is opened). `node`: the node's static keys, from pairing.
    pub fn new(identity: impl Into<Identity<'k>>, node: &'k ResponderPub) -> Device<'k> {
        Device { identity: identity.into(), node, current: None, ready: None, old: None, proven: false, pending: false, heard: false, lost: false, opening: None, quiet_until: i64::MIN, sessions: 0, revoked: false }
    }

    /// Whether a session is open that still seals: a command can begin.
    pub fn connected(&self, now: i64) -> bool {
        self.ready.is_some() || self.current.as_ref().is_some_and(|c| !c.session().ended(now))
    }

    /// Whether a command is under way.
    pub fn busy(&self) -> bool {
        self.current.as_ref().is_some_and(Remote::busy)
    }

    /// Whether the node said it does not serve this device yet (`WAIT`: the owner has not confirmed it) and
    /// has answered no command since. A command begun now is ended by the node's next `WAIT`.
    pub fn pending(&self) -> bool {
        self.pending
    }

    /// Whether the node told this device, inside a session, that it is revoked. The device then sends nothing
    /// by itself: the user pairs it again (a new `Device` with the keys from that pairing).
    pub fn revoked(&self) -> bool {
        self.revoked
    }

    /// The user asks to try once more after [`Device::revoked`]: handshakes begin again. A node that still
    /// has the device revoked answers none of them ([`Error::NodeSilent`]).
    pub fn retry(&mut self) {
        self.revoked = false;
    }

    /// Sessions opened so far, the first included.
    pub fn sessions(&self) -> u32 {
        self.sessions
    }

    /// The session in use, to read its path or its exchanges.
    pub fn session(&self) -> Option<&Remote<Channel>> {
        self.current.as_ref()
    }

    /// Begin a command, as [`Remote::begin`]. It runs on the newest open session.
    pub fn begin(&mut self, message: usize, total: usize) -> Result<(), Error> {
        self.take_ready();
        if self.revoked {
            return Err(Error::Revoked);
        }
        self.current.as_mut().ok_or(Error::NotConnected)?.begin(message, total).map_err(Error::Session)
    }

    /// Give the command under way up, as [`Remote::abandon`].
    pub fn abandon(&mut self) {
        if let Some(c) = &mut self.current {
            c.abandon();
        }
        self.take_ready();
    }

    /// The path changed (another network): the session's window and wait start again. Sessions stay.
    pub fn path_changed(&mut self) {
        for s in [&mut self.current, &mut self.ready, &mut self.old].into_iter().flatten() {
            s.path_changed();
        }
    }

    /// Move to the next session if it is open and no command is under way on the old one.
    fn take_ready(&mut self) {
        if self.ready.is_some() && !self.busy() {
            // The old session is kept until the new one has answered a command; then the node is told
            // ([`Device::send`]). One that was itself still waiting to be closed is dropped here, keys wiped.
            self.old = self.current.take();
            (self.current, self.proven, self.pending, self.lost) = (self.ready.take(), false, false, false);
        }
    }

    /// Whether a handshake should begin now: there is no session that will go on, and none is being opened.
    fn wants_session(&self, now: i64) -> bool {
        !self.revoked && self.opening.is_none() && self.ready.is_none() && now >= self.quiet_until && (self.lost || self.current.as_ref().is_none_or(|c| c.session().renew_due(now)))
    }

    fn open(&mut self, now: i64, entropy: &mut dyn EntropySource) -> Result<(), Error> {
        let mut index = [0u8; 4];
        let fail = |this: &mut Self, e| {
            this.quiet_until = now.saturating_add(QUIET_MS);
            Err(Error::Connect(e))
        };
        if let Err(e) = entropy.fill(&mut index) {
            return fail(self, connect::Error::Entropy(e));
        }
        // Not 0, and not the index of the session in use: the node tells the two apart by it.
        let mut index = u32::from_le_bytes(index);
        let taken = self.current.as_ref().map(|c| c.session().indices().0);
        while index == 0 || Some(index) == taken {
            index = index.wrapping_add(0x9e37_79b9);
        }
        match Hello::new(self.identity, self.node, entropy, index, &[]) {
            Ok(hello) => {
                self.opening = Some(Opening { hello, next: Some(0), again_at: now.saturating_add(HELLO_WAIT_MS), sent: 1 });
                Ok(())
            }
            Err(e) => fail(self, e),
        }
    }

    /// The next datagram to send now, written to `out` (at least [`OUT_MAX`] bytes); `None` when there is
    /// none. Call until `None` at the start, after [`Device::begin`], after every [`Device::receive`] and when
    /// [`Device::deadline`] has come. `request` is the command under way (empty when there is none).
    ///
    /// An error is given once and the device goes on: call again.
    pub fn send(&mut self, now: i64, entropy: &mut dyn EntropySource, request: &[u8], out: &mut [u8]) -> Result<Option<usize>, Error> {
        if out.len() < OUT_MAX {
            return Err(Error::Space);
        }
        self.heard = false;
        self.take_ready();
        if self.wants_session(now) {
            self.open(now, entropy)?;
        }
        // The handshake first: it is small, and a command waiting on a session that is ending needs it.
        if let Some(o) = &mut self.opening {
            if o.next.is_none() {
                if o.hello.resend(now, |_| true) {
                    // A cookie reply: msg1 again with the cookie, not counted as a sending without an answer.
                    o.next = Some(0);
                } else if now >= o.again_at {
                    if o.sent >= HELLO_TRIES {
                        (self.opening, self.quiet_until) = (None, now.saturating_add(QUIET_MS));
                        return Err(Error::NodeSilent);
                    }
                    o.hello.again();
                    o.again_at = now.saturating_add(HELLO_WAIT_MS << o.sent);
                    (o.next, o.sent) = (Some(0), o.sent + 1);
                }
            }
            if let Some(at) = o.next {
                let (mut i, mut len) = (0, None);
                o.hello.datagrams(|d| {
                    if i == at {
                        if let Some(to) = out.get_mut(..d.len()) {
                            to.copy_from_slice(d);
                            len = Some(d.len());
                        }
                    }
                    i += 1;
                    i <= at
                });
                o.next = len.map(|_| at + 1);
                if len.is_some() {
                    return Ok(len);
                }
            }
        }
        if let Some(old) = &mut self.old {
            if old.session().ended(now) {
                self.old = None;
            } else if self.proven {
                // A hint to the node: if it cannot be sealed, the session is dropped all the same.
                let closed = old.close(now, reason::NORMAL, out);
                self.old = None;
                if let Ok(n) = closed {
                    return Ok(Some(n));
                }
            }
        }
        match &mut self.current {
            // A session past its end seals nothing: only a command under way is told so, once.
            Some(c) if c.session().ended(now) && !c.busy() => Ok(None),
            Some(c) => {
                let sent = c.send(now, request, out);
                if sent == Err(remote::Error::Record(htp_wire::Error::Exhausted)) {
                    // The session ended under the command: the command is over, and is told so once.
                    c.abandon();
                }
                self.lost |= sent == Err(remote::Error::Link(crate::Error::Timeout));
                sent.map_err(Error::Session)
            }
            None => Ok(None),
        }
    }

    /// Take a datagram from the node. As [`Remote::receive`]: `answer` is where the command's answer is put
    /// together, `out` (at least [`OUT_MAX`] bytes) takes a datagram to send back now.
    ///
    /// An error means the datagram was dropped, except [`Error::Connect`] with a handshake that did not
    /// verify: that handshake is over and another begins after [`QUIET_MS`].
    pub fn receive<'a>(&mut self, now: i64, d: &'a mut [u8], answer: &mut [u8], out: &mut [u8]) -> Result<Received<'a>, Error> {
        if out.len() < OUT_MAX {
            return Err(Error::Space);
        }
        match d.first() {
            Some(2 | 3) => {
                let o = self.opening.as_mut().ok_or(Error::NotOurs)?;
                match o.hello.receive(now, d, &mut []) {
                    Ok(None) => {}
                    Ok(Some((channel, _))) => {
                        (self.opening, self.sessions) = (None, self.sessions.saturating_add(1));
                        self.ready = Some(channel.storage());
                        self.take_ready();
                    }
                    Err(connect::Error::NotOurs) => return Err(Error::NotOurs),
                    Err(e) => {
                        (self.opening, self.quiet_until) = (None, now.saturating_add(QUIET_MS));
                        return Err(Error::Connect(e));
                    }
                }
                Ok(Received { event: Event::None, reply_len: 0 })
            }
            Some(4) => {
                // By the index in the header: the session in use, or the next one (the node may speak on it
                // first, with a control message).
                let index = d.get(4..8).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes);
                let of = |s: &Option<Remote<Channel>>| s.as_ref().map(|s| s.session().indices().0) == index;
                let (session, current) = if of(&self.current) {
                    (&mut self.current, true)
                } else if of(&self.ready) {
                    (&mut self.ready, false)
                } else if of(&self.old) {
                    (&mut self.old, false)
                } else {
                    return Err(Error::NotOurs);
                };
                let r = session.as_mut().ok_or(Error::NotOurs)?.receive(now, d, answer, out).map_err(Error::Session)?;
                self.heard = true;
                self.lost &= !current;
                match r.event {
                    Event::Answer { .. } if current => (self.proven, self.pending) = (true, false),
                    // The node ended this session and has wiped its keys: it is over here too, with the command
                    // that was under way on it. The record verified, so only the node can have said so.
                    Event::Control(c) => match Message::decode(c) {
                        Ok(Message::Close(reason::REVOKED)) => {
                            // Every session and the handshake under way: the node accepts none of them.
                            (self.current, self.ready, self.old, self.opening) = (None, None, None, None);
                            (self.revoked, self.pending) = (true, false);
                        }
                        // Not served yet. The command under way will get no answer: it is over now, not after
                        // a timeout. The session stays.
                        Ok(Message::Wait(_)) if current => {
                            if let Some(s) = session {
                                s.abandon();
                            }
                            self.pending = true;
                        }
                        Ok(Message::Close(why)) => {
                            *session = None;
                            self.take_ready();
                            if why == reason::SHUTDOWN {
                                self.quiet_until = now.saturating_add(QUIET_MS);
                            }
                        }
                        _ => {}
                    },
                    _ => {}
                }
                Ok(r)
            }
            _ => Err(Error::NotOurs),
        }
    }

    /// When to call [`Device::send`] again if nothing arrives: the command's wait, a keepalive, the
    /// handshake's wait, or the time the next session is due. After a record was taken it is "now" until
    /// `send` has been called, so a shell that only follows this deadline still sends a command's next parts
    /// when their acknowledgement arrives, and not at the next keepalive.
    pub fn deadline(&self, now: i64) -> i64 {
        let mut at = i64::MAX;
        if self.revoked {
            return at;
        }
        if self.heard {
            return now;
        }
        if let Some(o) = &self.opening {
            at = at.min(if o.next.is_some() { now } else { o.hello.retry_at().map_or(o.again_at, |c| c.min(o.again_at)) });
        }
        if self.proven && self.old.is_some() {
            at = now;
        }
        match &self.current {
            Some(c) if !c.session().ended(now) || c.busy() => {
                at = at.min(c.deadline());
                if self.opening.is_none() && self.ready.is_none() {
                    let due = if self.lost || c.session().renew_due(now) { now } else { c.session().renew_at() };
                    at = at.min(due.max(self.quiet_until));
                }
            }
            _ if self.opening.is_none() && self.ready.is_none() => at = at.min(now.max(self.quiet_until)),
            _ => {}
        }
        at
    }
}
