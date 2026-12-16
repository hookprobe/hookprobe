// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One HSP command and its answer across an HTP v2 session (`docs/storage/hsp-v1-spec.md`, section 3a).
//!
//! An HSP command is a control message and its bulk data (a part of a chunk, up to 16 blocks today); its answer
//! is a message and bulk data too. Neither fits one record, and records can be lost, repeated or arrive out of
//! order. This crate moves one such pair, an *exchange*:
//!
//! ```text
//! device                                   node
//!   REQUEST parts  ───────────────────────▶   (message ‖ bulk data, cut in parts of 1,360 bytes)
//!   ◀─────────────────────── REQUEST_ACK      (which parts it holds, as bits)
//!                                              the node runs the command
//!   ◀──────────────────────── ANSWER parts    (message ‖ bulk data)
//!   ANSWER_ACK     ───────────────────────▶
//! ```
//!
//! A frame is the plaintext of one HTP v2 record after its type byte (`htp_wire::Inner::Storage`):
//!
//! ```text
//! part:  kind u8 ‖ exchange u32 LE ‖ index u8 ‖ count u8 ‖ message length u16 LE ‖ bytes
//! ack:   kind u8 ‖ exchange u32 LE ‖ parts held u64 LE (bit i: part i)
//! ```
//!
//! - **Parts.** Every part but the last is [`PART`] bytes; the last is 1 to [`PART`]. At most [`PARTS`] parts,
//!   so a message with its bulk data is at most [`STREAM_MAX`] bytes. The message is the first `message length`
//!   bytes of the whole.
//! - **Exchanges.** A session runs one at a time, numbered from 1 upward by the device. A part of a higher
//!   number ends the one before it; a lower one is dropped. HSP's own request number is inside the message and
//!   is not read here: a command the device gives up on is sent again as HSP defines, in a new exchange.
//! - **Loss.** The receiver acknowledges every part with the set it holds. The sender keeps at most [`BURST`]
//!   parts unacknowledged, and sends the unacknowledged ones again when nothing was acknowledged for the wait
//!   ([`RTO_MS`], doubled each time up to [`RTO_MAX_MS`]); after [`TRIES`] waits in a row it gives up
//!   ([`Error::Timeout`]).
//! - **Repeats.** A part already held is acknowledged and not written again. A request that is whole is
//!   acknowledged again and not run again.
//!
//! What it leaves to others: secrecy, authenticity and replay are the HTP v2 record's; who the device is and
//! what it may do are the session's (`hsp_core::Authority`); an answer is given to this crate only once the
//! commit it names is on the disk (`Reply::durable_after`), which is the service's duty.
//!
//! Limits: no congestion control beyond the fixed burst, and the wait is not measured from the path. The device
//! has no timer of its own while the node runs a command: how long it waits for an answer is the caller's.
#![no_std]
#![forbid(unsafe_code)]

/// Bytes of a part, except the last of a stream.
pub const PART: usize = 1360;
/// Most parts of a message with its bulk data.
pub const PARTS: usize = 64;
/// Most bytes of a message with its bulk data.
pub const STREAM_MAX: usize = PART * PARTS;
/// Bytes of a part's header.
pub const HEAD: usize = 9;
/// Bytes of an acknowledgement.
pub const ACK: usize = 13;
/// The largest frame. With the record's type byte it is 1,370 bytes, inside the tunnel's 1,380.
pub const FRAME_MAX: usize = HEAD + PART;
/// Most parts sent and not yet acknowledged.
pub const BURST: u32 = 16;
/// The first wait before unacknowledged parts are sent again, in milliseconds.
pub const RTO_MS: i64 = 250;
/// The longest wait.
pub const RTO_MAX_MS: i64 = 4_000;
/// Waits in a row without any acknowledgement before the sender gives up.
pub const TRIES: u8 = 8;

/// The four frames.
pub mod kind {
    pub const REQUEST: u8 = 1;
    pub const REQUEST_ACK: u8 = 2;
    pub const ANSWER: u8 = 3;
    pub const ANSWER_ACK: u8 = 4;
}

/// Why a frame was not taken, or a call refused. A frame that fails is dropped: nothing is sent for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a frame: too short, an unknown kind, a part count of 0 or above [`PARTS`], an index beyond the count,
    /// or a part of the wrong size.
    Malformed,
    /// A frame of an exchange that is over.
    Old,
    /// A well-formed frame that this side does not expect now: the other side's kind, an acknowledgement of
    /// nothing, or a part that disagrees with the parts before it.
    Unexpected,
    /// More than the caller's buffer holds, or more than [`STREAM_MAX`].
    TooLarge,
    /// The other side acknowledged nothing for [`TRIES`] waits in a row.
    Timeout,
}

/// A frame as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// A part of a request (`answer` false) or of an answer.
    Part { answer: bool, exchange: u32, index: u8, count: u8, message: u16, bytes: &'a [u8] },
    /// The parts the receiver holds.
    Ack { answer: bool, exchange: u32, held: u64 },
}

impl<'a> Frame<'a> {
    /// Read a frame. Every length is checked here; nothing after this indexes by a field unchecked.
    pub fn parse(d: &'a [u8]) -> Result<Frame<'a>, Error> {
        let (&k, rest) = d.split_first().ok_or(Error::Malformed)?;
        let (e, rest) = rest.split_first_chunk::<4>().ok_or(Error::Malformed)?;
        let exchange = u32::from_le_bytes(*e);
        if exchange == 0 {
            return Err(Error::Malformed);
        }
        match k {
            kind::REQUEST | kind::ANSWER => {
                let (&[index, count, m0, m1], bytes) = rest.split_first_chunk::<4>().ok_or(Error::Malformed)?;
                let last = index.checked_add(1) == Some(count);
                let size_ok = if last { (1..=PART).contains(&bytes.len()) } else { bytes.len() == PART };
                if count == 0 || usize::from(count) > PARTS || index >= count || !size_ok {
                    return Err(Error::Malformed);
                }
                Ok(Frame::Part { answer: k == kind::ANSWER, exchange, index, count, message: u16::from_le_bytes([m0, m1]), bytes })
            }
            kind::REQUEST_ACK | kind::ANSWER_ACK => {
                let held: &[u8; 8] = rest.try_into().map_err(|_| Error::Malformed)?;
                Ok(Frame::Ack { answer: k == kind::ANSWER_ACK, exchange, held: u64::from_le_bytes(*held) })
            }
            _ => Err(Error::Malformed),
        }
    }
}

fn write_ack(answer: bool, exchange: u32, held: u64, out: &mut [u8]) -> Result<usize, Error> {
    let o = out.get_mut(..ACK).ok_or(Error::TooLarge)?;
    let (head, bits) = o.split_at_mut(5);
    head[0] = if answer { kind::ANSWER_ACK } else { kind::REQUEST_ACK };
    head[1..].copy_from_slice(&exchange.to_le_bytes());
    bits.copy_from_slice(&held.to_le_bytes());
    Ok(ACK)
}

/// The bits of parts `0..count`.
fn all(count: u8) -> u64 {
    if usize::from(count) >= 64 {
        u64::MAX
    } else {
        (1u64 << count) - 1
    }
}

/// One side sending a message with its bulk data.
#[derive(Clone, Copy, Debug)]
struct Outgoing {
    exchange: u32,
    total: usize,
    message: u16,
    count: u8,
    acked: u64,
    /// Sent since the last wait ran out; includes `acked`.
    sent: u64,
    rto: i64,
    deadline: i64,
    tries: u8,
}

impl Outgoing {
    fn new(exchange: u32, message: usize, total: usize) -> Result<Outgoing, Error> {
        if total == 0 || total > STREAM_MAX || message > total {
            return Err(Error::TooLarge);
        }
        let message = u16::try_from(message).map_err(|_| Error::TooLarge)?;
        let count = u8::try_from(total.div_ceil(PART)).map_err(|_| Error::TooLarge)?;
        Ok(Outgoing { exchange, total, message, count, acked: 0, sent: 0, rto: RTO_MS, deadline: 0, tries: 0 })
    }

    fn done(&self) -> bool {
        self.acked == all(self.count)
    }

    fn in_flight(&self) -> u32 {
        (self.sent & !self.acked).count_ones()
    }

    fn deadline(&self) -> Option<i64> {
        (self.in_flight() > 0).then_some(self.deadline)
    }

    fn ack(&mut self, held: u64, now: i64) {
        let new = held & all(self.count) & !self.acked;
        if new != 0 {
            self.acked |= new;
            self.sent |= new;
            (self.tries, self.rto, self.deadline) = (0, RTO_MS, now.saturating_add(RTO_MS));
        }
    }

    /// The next frame to send now, if any: the lowest part neither acknowledged nor sent in this wait.
    fn next(&mut self, now: i64, answer: bool, stream: &[u8], out: &mut [u8]) -> Result<Option<usize>, Error> {
        if self.done() {
            return Ok(None);
        }
        if self.in_flight() > 0 && now >= self.deadline {
            if self.tries >= TRIES {
                return Err(Error::Timeout);
            }
            self.tries += 1;
            self.sent = self.acked;
            self.rto = self.rto.saturating_mul(2).min(RTO_MAX_MS);
        }
        let waiting = !self.sent & all(self.count);
        if waiting == 0 || self.in_flight() >= BURST {
            return Ok(None);
        }
        let index = waiting.trailing_zeros();
        let from = index as usize * PART;
        let bytes = stream.get(..self.total).and_then(|s| s.get(from..(from + PART).min(self.total))).ok_or(Error::TooLarge)?;
        let o = out.get_mut(..HEAD + bytes.len()).ok_or(Error::TooLarge)?;
        let (head, body) = o.split_at_mut(HEAD);
        let (i, m) = (u8::try_from(index).map_err(|_| Error::TooLarge)?, self.message.to_le_bytes());
        head[0] = if answer { kind::ANSWER } else { kind::REQUEST };
        head[1..5].copy_from_slice(&self.exchange.to_le_bytes());
        head[5..].copy_from_slice(&[i, self.count, m[0], m[1]]);
        body.copy_from_slice(bytes);
        self.sent |= 1 << index;
        self.deadline = now.saturating_add(self.rto);
        Ok(Some(HEAD + bytes.len()))
    }
}

/// One side receiving a message with its bulk data.
#[derive(Clone, Copy, Debug, Default)]
struct Incoming {
    /// 0: no part yet.
    count: u8,
    message: u16,
    held: u64,
    last: usize,
}

impl Incoming {
    fn take(&mut self, index: u8, count: u8, message: u16, bytes: &[u8], buf: &mut [u8]) -> Result<(), Error> {
        if self.count == 0 {
            (self.count, self.message) = (count, message);
        } else if (count, message) != (self.count, self.message) {
            return Err(Error::Unexpected);
        }
        let bit = 1u64 << index;
        if self.held & bit != 0 {
            return Ok(());
        }
        let from = usize::from(index) * PART;
        buf.get_mut(from..from + bytes.len()).ok_or(Error::TooLarge)?.copy_from_slice(bytes);
        if index + 1 == count {
            self.last = bytes.len();
        }
        self.held |= bit;
        Ok(())
    }

    /// The message's length and the whole length, once every part is held.
    fn whole(&self) -> Option<Result<(usize, usize), Error>> {
        (self.count > 0 && self.held == all(self.count)).then(|| {
            let total = (usize::from(self.count) - 1) * PART + self.last;
            if usize::from(self.message) > total {
                Err(Error::Malformed)
            } else {
                Ok((usize::from(self.message), total))
            }
        })
    }
}

/// What a received frame gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taken {
    /// A frame to send back now is in the caller's `reply[..reply_len]` (0: none).
    pub reply_len: usize,
    /// The other side's message with its bulk data is whole in the caller's buffer: the message is its first
    /// `.0` bytes and the bulk data the rest up to `.1`. Given once.
    pub whole: Option<(usize, usize)>,
}

#[derive(Clone, Copy, Debug)]
enum Served {
    Idle,
    Receiving(Incoming),
    /// The request is with the caller; its parts, for acknowledging repeats.
    Running(u64),
    Answering(u64, Outgoing),
    /// Answered and acknowledged, or given up.
    Over(u64),
}

/// The node's end of one session's exchanges.
#[derive(Clone, Copy, Debug)]
pub struct Server {
    exchange: u32,
    state: Served,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

impl Server {
    pub const fn new() -> Server {
        Server { exchange: 0, state: Served::Idle }
    }

    /// The exchange under way or last seen (0: none yet).
    pub fn exchange(&self) -> u32 {
        self.exchange
    }

    /// Take a frame from the device. `request` is where the request is put together: it must not change while
    /// one is being received, and holds the request from when [`Taken::whole`] is given until [`Server::answer`].
    ///
    /// A part of a higher exchange ends the one under way, whatever its state: the caller then drops the
    /// command it was running for the old one (its answer has nowhere to go).
    pub fn receive(&mut self, now: i64, frame: &[u8], request: &mut [u8], reply: &mut [u8]) -> Result<Taken, Error> {
        match Frame::parse(frame)? {
            Frame::Part { answer: false, exchange, index, count, message, bytes } => {
                if exchange < self.exchange {
                    return Err(Error::Old);
                }
                if exchange > self.exchange {
                    (self.exchange, self.state) = (exchange, Served::Receiving(Incoming::default()));
                }
                match &mut self.state {
                    Served::Receiving(inc) => {
                        inc.take(index, count, message, bytes, request)?;
                        let reply_len = write_ack(false, exchange, inc.held, reply)?;
                        let whole = inc.whole().transpose()?;
                        if whole.is_some() {
                            self.state = Served::Running(inc.held);
                        }
                        Ok(Taken { reply_len, whole })
                    }
                    Served::Running(held) | Served::Answering(held, _) | Served::Over(held) => {
                        Ok(Taken { reply_len: write_ack(false, exchange, *held, reply)?, whole: None })
                    }
                    Served::Idle => Err(Error::Unexpected),
                }
            }
            Frame::Ack { answer: true, exchange, held } => match &mut self.state {
                Served::Answering(parts, out) if exchange == self.exchange => {
                    out.ack(held, now);
                    if out.done() {
                        self.state = Served::Over(*parts);
                    }
                    Ok(Taken { reply_len: 0, whole: None })
                }
                _ if exchange < self.exchange => Err(Error::Old),
                _ => Err(Error::Unexpected),
            },
            _ => Err(Error::Unexpected),
        }
    }

    /// The command's answer is ready: its message is the first `message` bytes of the caller's answer buffer
    /// and the bulk data follows, `total` bytes in all. The buffer must not change until the next request is
    /// whole. Refused ([`Error::Unexpected`]) when no request is with the caller, as after a newer exchange
    /// began.
    pub fn answer(&mut self, message: usize, total: usize) -> Result<(), Error> {
        let Served::Running(held) = self.state else { return Err(Error::Unexpected) };
        self.state = Served::Answering(held, Outgoing::new(self.exchange, message, total)?);
        Ok(())
    }

    /// The next frame to send to the device now, written to `out`; `None` when there is none. Call until
    /// `None` after every [`Server::receive`], [`Server::answer`] and when [`Server::deadline`] has come.
    /// [`Error::Timeout`] once, when the device stopped acknowledging: the exchange is then over.
    pub fn poll(&mut self, now: i64, answer: &[u8], out: &mut [u8]) -> Result<Option<usize>, Error> {
        let Served::Answering(held, o) = &mut self.state else { return Ok(None) };
        let r = o.next(now, true, answer, out);
        if r.is_err() {
            self.state = Served::Over(*held);
        }
        r
    }

    /// When to call [`Server::poll`] again if nothing arrives (milliseconds, the caller's clock).
    pub fn deadline(&self) -> Option<i64> {
        match &self.state {
            Served::Answering(_, o) => o.deadline(),
            _ => None,
        }
    }
}

/// The device's end of one exchange.
#[derive(Clone, Copy, Debug)]
pub struct Call {
    out: Outgoing,
    inc: Incoming,
    given: bool,
}

impl Call {
    /// Begin exchange `exchange` (1 upward, higher than every one before it in this session): the request's
    /// message is the first `message` bytes of the caller's request buffer and its bulk data follows, `total`
    /// bytes in all.
    pub fn new(exchange: u32, message: usize, total: usize) -> Result<Call, Error> {
        if exchange == 0 {
            return Err(Error::Unexpected);
        }
        Ok(Call { out: Outgoing::new(exchange, message, total)?, inc: Incoming::default(), given: false })
    }

    /// The next frame to send to the node now; `None` when there is none. Call until `None` at the start, after
    /// every [`Call::receive`] and when [`Call::deadline`] has come. [`Error::Timeout`] when the node stopped
    /// acknowledging the request.
    pub fn poll(&mut self, now: i64, request: &[u8], out: &mut [u8]) -> Result<Option<usize>, Error> {
        self.out.next(now, false, request, out)
    }

    /// Take a frame from the node. `answer` is where the answer is put together.
    pub fn receive(&mut self, now: i64, frame: &[u8], answer: &mut [u8], reply: &mut [u8]) -> Result<Taken, Error> {
        let mine = self.out.exchange;
        match Frame::parse(frame)? {
            Frame::Ack { answer: false, exchange, held } if exchange == mine => {
                self.out.ack(held, now);
                Ok(Taken { reply_len: 0, whole: None })
            }
            Frame::Part { answer: true, exchange, index, count, message, bytes } if exchange == mine => {
                // The node answers only a request it holds whole.
                self.out.ack(u64::MAX, now);
                self.inc.take(index, count, message, bytes, answer)?;
                let reply_len = write_ack(true, mine, self.inc.held, reply)?;
                let whole = if self.given { None } else { self.inc.whole().transpose()? };
                self.given |= whole.is_some();
                Ok(Taken { reply_len, whole })
            }
            Frame::Ack { exchange, .. } | Frame::Part { exchange, .. } if exchange < mine => Err(Error::Old),
            _ => Err(Error::Unexpected),
        }
    }

    /// When to call [`Call::poll`] again if nothing arrives.
    pub fn deadline(&self) -> Option<i64> {
        self.out.deadline()
    }
}
