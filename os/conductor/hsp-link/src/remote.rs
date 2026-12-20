// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The device's end of a storage session: HSP commands to one node, through the records of one HTP v2 session.
//!
//! [`Remote`] owns the session's two record keys (from the handshake, which is not here), numbers the exchanges,
//! keeps what the path showed from one command to the next, and reads and writes whole datagrams. The caller
//! owns the socket and the clock: it sends what [`Remote::send`] writes, gives what arrives to
//! [`Remote::receive`], and calls `send` again when [`Remote::deadline`] has come.
//!
//! One command at a time: [`Remote::begin`] with the request (its message, then its bulk data) in the caller's
//! buffer, then `send` and `receive` until [`Event::Answer`]. The answer is in the caller's answer buffer. The
//! node may ask for its answer's acknowledgement again after that; `receive` gives it until the next `begin`.
//!
//! A command the caller gives up on ([`Remote::abandon`], or [`Error::Link`] with a timeout) is sent again as
//! HSP defines, with the same request number, in a new `begin`: the node answers a repeated request from what
//! its disk holds.
//!
//! What else the session carries is handed on untouched: a control message ([`Event::Control`], for
//! `htp_wire::control`) and an IP packet of the tunnel ([`Event::Ip`]).
use crate::{Call, Path, FRAME_MAX};
use htp_wire::control::Message;
use htp_wire::{Inner, Session, BODY, KEEPALIVE_MS, OVERHEAD};

/// The record layer of one session, as [`Remote`] needs it. `htp_wire::Session` is one (from two raw keys);
/// [`crate::connect::Channel`] is the other (from the handshake, whose keys never leave their cipher states).
pub trait Records {
    /// Seal the `len` plaintext bytes at `d[BODY..BODY + len]` into a transport record for the peer; the
    /// datagram's length.
    fn seal(&mut self, now: i64, d: &mut [u8], len: usize) -> Result<usize, htp_wire::Error>;
    /// Open a transport record in place; the plaintext is `d[BODY..BODY + len]`.
    fn open(&mut self, now: i64, d: &mut [u8]) -> Result<usize, htp_wire::Error>;
    /// When this end last sent a record.
    fn last_tx_ms(&self) -> i64;
}

impl<A> Records for Session<A> {
    fn seal(&mut self, now: i64, d: &mut [u8], len: usize) -> Result<usize, htp_wire::Error> {
        Session::seal(self, now, d, len)
    }
    fn open(&mut self, now: i64, d: &mut [u8]) -> Result<usize, htp_wire::Error> {
        let n = self.rx.open(now, d)?;
        self.last_rx_ms = now;
        Ok(n)
    }
    fn last_tx_ms(&self) -> i64 {
        self.last_tx_ms
    }
}

/// The largest datagram [`Remote::send`] and [`Remote::receive`] write: a full part in a sealed record.
pub const DATAGRAM_MAX: usize = 1 + FRAME_MAX + OVERHEAD;

/// How long a command waits for the node once its request is whole there and nothing more comes: no part of
/// the answer, no acknowledgement. Then it is over with a timeout, as when the node stops acknowledging. The
/// node sends an answer's parts again by itself, so this much silence means the node is gone or restarted.
pub const ANSWER_WAIT_MS: i64 = 30_000;

/// Why a call was refused or a datagram dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The exchange layer's: a frame that is not one, of another exchange, or the node stopped acknowledging
    /// ([`crate::Error::Timeout`]: the command is over, begin it again).
    Link(crate::Error),
    /// The record did not open (forged, repeated, of another session), or could not be sealed (the keys are
    /// used up: handshake again).
    Record(htp_wire::Error),
    /// A command is under way: wait for its answer or [`Remote::abandon`] it.
    Busy,
    /// The output buffer is shorter than [`DATAGRAM_MAX`].
    Space,
}

/// What a datagram from the node gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// Nothing for the caller: an acknowledgement, a part of an answer not yet whole, a keepalive.
    None,
    /// The command's answer is whole in the caller's answer buffer: the message is its first `message` bytes
    /// and the bulk data the rest up to `total`. Given once a command.
    Answer { message: usize, total: usize },
    /// A control message of the session (`htp_wire::control::Message::decode`).
    Control(&'a [u8]),
    /// An IP packet of the tunnel.
    Ip(&'a [u8]),
}

/// What [`Remote::receive`] found: the event, and a datagram to send back now in the caller's `out` (0: none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received<'a> {
    pub event: Event<'a>,
    pub reply_len: usize,
}

/// One device's storage session with one node.
pub struct Remote<R: Records = Session<()>> {
    session: R,
    exchange: u32,
    path: Path,
    call: Option<Call>,
    /// The call's answer was given to the caller.
    answered: bool,
    /// Since when the command has had nothing to send and has heard nothing from the node.
    silent_since: Option<i64>,
}

impl<R: Records> Remote<R> {
    /// `session`: the session's record layer, from the handshake ([`crate::connect::Hello`]) or from two keys.
    pub fn new(session: R) -> Remote<R> {
        Remote { session, exchange: 0, path: Path::new(), call: None, answered: true, silent_since: None }
    }

    /// The session's record layer, to ask it what only it knows (a [`crate::connect::Channel`]: whether the
    /// next session is due).
    pub fn session(&self) -> &R {
        &self.session
    }

    /// What this end has learnt about the path to the node.
    pub fn path(&self) -> Path {
        self.path
    }

    /// The device is on another network now: what was learnt about the old path is dropped. (The session
    /// itself moves by its next record that verifies at the node; nothing else is needed for that.)
    pub fn path_changed(&mut self) {
        self.path = Path::new();
    }

    /// Exchanges begun in this session.
    pub fn exchanges(&self) -> u32 {
        self.exchange
    }

    /// Whether a command waits for its answer.
    pub fn busy(&self) -> bool {
        !self.answered
    }

    /// Begin a command: its message is the first `message` bytes of the caller's request buffer and its bulk
    /// data follows, `total` bytes in all. The buffer must not change until the answer came or the command was
    /// abandoned.
    pub fn begin(&mut self, message: usize, total: usize) -> Result<(), Error> {
        if self.busy() {
            return Err(Error::Busy);
        }
        let exchange = self.exchange.checked_add(1).ok_or(Error::Record(htp_wire::Error::Exhausted))?;
        self.call = Some(Call::new(exchange, message, total, self.path).map_err(Error::Link)?);
        (self.exchange, self.answered, self.silent_since) = (exchange, false, None);
        Ok(())
    }

    /// Give the command under way up. The next [`Remote::begin`] ends it at the node too.
    pub fn abandon(&mut self) {
        (self.call, self.answered) = (None, true);
    }

    fn seal(&mut self, now: i64, out: &mut [u8], frame_len: usize) -> Result<usize, Error> {
        *out.get_mut(BODY).ok_or(Error::Space)? = 3;
        self.session.seal(now, out, 1 + frame_len).map_err(Error::Record)
    }

    /// The next datagram to send to the node now, written to `out` (at least [`DATAGRAM_MAX`] bytes); `None`
    /// when there is none. Call until `None` after [`Remote::begin`], after every [`Remote::receive`] and when
    /// [`Remote::deadline`] has come. With nothing else to send for 25 s it writes a keepalive, which holds the
    /// path's NAT binding.
    ///
    /// [`Error::Link`] with a timeout: the node stopped acknowledging, or it held the request whole and then
    /// sent nothing for [`ANSWER_WAIT_MS`]; the command is over. Send it again with the same HSP request number.
    pub fn send(&mut self, now: i64, request: &[u8], out: &mut [u8]) -> Result<Option<usize>, Error> {
        if out.len() < DATAGRAM_MAX {
            return Err(Error::Space);
        }
        if let (Some(call), false) = (&mut self.call, self.answered) {
            let frame = out.get_mut(BODY + 1..BODY + 1 + FRAME_MAX).ok_or(Error::Space)?;
            match call.poll(now, request, frame) {
                Ok(Some(n)) => {
                    self.path = call.path();
                    return self.seal(now, out, n).map(Some);
                }
                // Nothing in flight: the request is whole at the node, and the answer is the node's to send.
                Ok(None) if call.deadline().is_none() => {
                    if now.saturating_sub(*self.silent_since.get_or_insert(now)) >= ANSWER_WAIT_MS {
                        self.abandon();
                        return Err(Error::Link(crate::Error::Timeout));
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    self.path = call.path();
                    self.abandon();
                    return Err(Error::Link(e));
                }
            }
        }
        if now - self.session.last_tx_ms() >= KEEPALIVE_MS {
            let len = Inner::Keepalive.write(out.get_mut(BODY..).ok_or(Error::Space)?).map_err(Error::Record)?;
            return self.session.seal(now, out, len).map(Some).map_err(Error::Record);
        }
        Ok(None)
    }

    /// Take a datagram from the node, opened in place in `d`. `answer` is where the command's answer is put
    /// together; `out` (at least [`DATAGRAM_MAX`] bytes) takes a datagram to send back now.
    ///
    /// An error means the datagram was dropped and nothing changed: a forged or repeated record, a frame of an
    /// exchange that is over. The caller carries on.
    pub fn receive<'a>(&mut self, now: i64, d: &'a mut [u8], answer: &mut [u8], out: &mut [u8]) -> Result<Received<'a>, Error> {
        if out.len() < DATAGRAM_MAX {
            return Err(Error::Space);
        }
        let len = self.session.open(now, d).map_err(Error::Record)?;
        let plain = d.get(BODY..BODY + len).ok_or(Error::Record(htp_wire::Error::Malformed))?;
        match Inner::parse(plain).map_err(Error::Record)? {
            Inner::Keepalive | Inner::Stream(..) => Ok(Received { event: Event::None, reply_len: 0 }),
            Inner::Control(c) => Ok(Received { event: Event::Control(c), reply_len: 0 }),
            Inner::Ip(p) => Ok(Received { event: Event::Ip(p), reply_len: 0 }),
            Inner::Storage(frame) => {
                let call = self.call.as_mut().ok_or(Error::Link(crate::Error::Unexpected))?;
                let reply = out.get_mut(BODY + 1..BODY + 1 + FRAME_MAX).ok_or(Error::Space)?;
                let t = call.receive(now, frame, answer, reply).map_err(Error::Link)?;
                (self.path, self.silent_since) = (call.path(), None);
                let reply_len = if t.reply_len > 0 { self.seal(now, out, t.reply_len)? } else { 0 };
                let event = match t.whole {
                    Some((message, total)) => {
                        self.answered = true;
                        Event::Answer { message, total }
                    }
                    None => Event::None,
                };
                Ok(Received { event, reply_len })
            }
        }
    }

    /// Tell the node that this session is over: a `CLOSE` control message (specification section 6) sealed in
    /// this session, written to `out` (at least [`DATAGRAM_MAX`] bytes); the datagram's length. `reason` is one
    /// of `htp_wire::control::reason`. The node answers nothing. Drop the session after: the node wipes its keys.
    pub fn close(&mut self, now: i64, reason: u64, out: &mut [u8]) -> Result<usize, Error> {
        if out.len() < DATAGRAM_MAX {
            return Err(Error::Space);
        }
        let mut msg = [0u8; 16];
        let n = Message::Close(reason).encode(&mut msg).map_err(|_| Error::Record(htp_wire::Error::Malformed))?;
        let body = msg.get(..n).ok_or(Error::Record(htp_wire::Error::Malformed))?;
        let len = Inner::Control(body).write(out.get_mut(BODY..).ok_or(Error::Space)?).map_err(Error::Record)?;
        self.session.seal(now, out, len).map_err(Error::Record)
    }

    /// When to call [`Remote::send`] again if nothing arrives (milliseconds, the caller's clock): the command's
    /// wait, or the next keepalive.
    pub fn deadline(&self) -> i64 {
        let keepalive = self.session.last_tx_ms().saturating_add(KEEPALIVE_MS);
        match (&self.call, self.answered) {
            (Some(call), false) => {
                let wait = call.deadline().or(self.silent_since.map(|t| t.saturating_add(ANSWER_WAIT_MS)));
                wait.map_or(keepalive, |d| d.min(keepalive))
            }
            _ => keepalive,
        }
    }
}
