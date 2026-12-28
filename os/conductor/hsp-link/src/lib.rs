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
//! - **Loss.** The receiver acknowledges every part with the set it holds. The sender keeps at most a window of
//!   parts unacknowledged, and sends the unacknowledged ones again when nothing was acknowledged for the wait,
//!   which doubles each time up to [`RTO_MAX_MS`]; after [`TRIES`] waits in a row it gives up
//!   ([`Error::Timeout`]). A part that the receiver does not hold while it holds [`FAST`] parts sent after
//!   it is sent again at once, without the wait and without halving the window.
//! - **The path** ([`Path`]). Both the window and the wait follow what the session's path showed. The window
//!   starts at [`BURST`] parts, grows by [`GROW`] with every message that crossed without a wait running out
//!   and by one with every acknowledgement that brought news, up to all [`PARTS`]. It falls by one for a
//!   part seen to be lost, and halves when a wait runs out (never below [`WINDOW_MIN`]). On a path whose
//!   round trip is [`PACE_FROM_MS`] or more the window does not leave at once: in one millisecond no more
//!   parts go out than the window divided by the round trip, and the deadline says when the next may go.
//!   On such a path the window is also held to what the path delivers in one and a half round trips
//!   (`Path::limit`): the rate is taken from a whole message's acknowledgements, the highest seen, let down
//!   by a sixteenth with each message that needed no timer.
//!   The wait starts at [`RTO_MS`];
//!   once a first acknowledgement has been timed it is the smoothed time plus four times its variation (RFC
//!   6298), never under [`RTO_MIN_MS`]. A time is taken once a message, from its first part to its first
//!   acknowledgement, and never from a message that had a part sent again.
//! - **Turns.** A node with one buffer for all its sessions takes one exchange at a time ([`desk`]). When a waiting
//!   device's turn comes, the node sends an acknowledgement that names no part: "I hold nothing of this
//!   request, send it now".
//! - **Repeats.** A part already held is acknowledged and not written again. A request that is whole is
//!   acknowledged again and not run again.
//!
//! What it leaves to others: secrecy, authenticity and replay are the HTP v2 record's; who the device is and
//! what it may do are the session's (`hsp_core::Authority`); an answer is given to this crate only once the
//! commit it names is on the disk (`Reply::durable_after`), which is the service's duty.
//!
//! Limits: the window is a simple rule and not a studied congestion control. On a simulated link that is full
//! two devices share it evenly and 1 to 13 % of the datagrams fall out of the queue (`tests/shared.rs`). On
//! a simulated link that loses at random and has no queue, holding the window to the measured rate costs
//! time (`tests/wire.rs`, the mobile row). On one real link, a quiet 5 GHz Wi-Fi hop to the CM5, 1 MiB crossed with no part sent again (2026-12-22); it has
//! not run beside other traffic, nor on a mobile link. A node that stops for a second at a time is sent its window
//! again while it sleeps (`hsp-measure/tests/loopback.rs`). The device has no timer of its own while the node runs a command: how long it waits
//! for an answer is the caller's.
#![no_std]
#![forbid(unsafe_code)]

/// The device's end of a storage session over HTP v2 records. Behind the feature `remote`.
#[cfg(feature = "remote")]
pub mod remote;

/// The device opens the session: the HTP v2 handshake as the initiator. Behind the feature `connect`.
#[cfg(feature = "connect")]
pub mod connect;

/// A device's sessions with its node, kept for it: opening, sending again, renewing. Behind the feature `connect`.
#[cfg(feature = "connect")]
pub mod device;

/// Pairing from the device's side: QR code, the node's keys, the first handshake. Behind the feature `pairing`.
#[cfg(feature = "pairing")]
pub mod pairing;
#[cfg(feature = "suite2")]
pub mod suite2;

/// The node's sessions around one buffer, and whose turn it is.
pub mod desk;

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
/// Parts sent and not yet acknowledged, at most, on a path nothing is known about.
pub const BURST: u32 = 16;
/// A path whose round trip is at least this many milliseconds has its window spread over the round trip.
pub const PACE_FROM_MS: i64 = 16;
/// A message gives a rate when at least this many parts were acknowledged over at least this many
/// milliseconds after its first acknowledgement.
pub const RATE_PARTS: u32 = 8;
pub const RATE_MS: u32 = 8;
/// The smallest window, after losses. It is one more than [`FAST`]: with fewer parts on the way, a lost part
/// can never have [`FAST`] later parts held, and every loss waits for the timer and halves the window again.
pub const WINDOW_MIN: u32 = 4;
/// Parts the window grows by with each message that crossed without a wait running out.
pub const GROW: u32 = 8;
/// The wait before unacknowledged parts are sent again on a path nothing is known about, in milliseconds.
pub const RTO_MS: i64 = 250;
/// The shortest wait, however fast the path: the other end may be busy for a while before it acknowledges.
pub const RTO_MIN_MS: i64 = 100;
/// The longest wait.
pub const RTO_MAX_MS: i64 = 4_000;
/// Waits in a row without any acknowledgement before the sender gives up.
pub const TRIES: u8 = 8;
/// A part is taken as lost, and sent again without waiting, once the receiver holds this many parts that were
/// sent after it. Fewer could be parts that only overtook it on the path.
pub const FAST: u32 = 3;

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
    /// The node's buffer is in use ([`desk::Desk`]): the part is dropped and the device sends it again.
    Busy,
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

/// What one end has learnt about the session's path: how many parts to keep unacknowledged, and how long an
/// acknowledgement takes. It outlives an exchange; a [`Server`] keeps its own, a device passes it from one
/// [`Call`] to the next ([`Call::path`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Path {
    window: u32,
    /// Parts the path delivered in 1,024 ms, from the acknowledgements of whole messages; 0: none yet.
    rate: u32,
    /// Smoothed time to a first acknowledgement and its variation, in milliseconds; 0: none timed yet.
    srtt: i64,
    var: i64,
}

impl Default for Path {
    fn default() -> Self {
        Self::new()
    }
}

impl Path {
    pub const fn new() -> Path {
        Path { window: BURST, rate: 0, srtt: 0, var: 0 }
    }

    /// Parts kept unacknowledged at most.
    pub fn window(&self) -> u32 {
        self.window
    }

    /// The first wait of a message, in milliseconds.
    pub fn wait_ms(&self) -> i64 {
        if self.srtt == 0 {
            RTO_MS
        } else {
            self.srtt.saturating_add(self.var.saturating_mul(4)).clamp(RTO_MIN_MS, RTO_MAX_MS)
        }
    }

    /// The smoothed time to a first acknowledgement, once one was timed.
    pub fn round_trip_ms(&self) -> Option<i64> {
        (self.srtt > 0).then_some(self.srtt)
    }

    /// Parts that may leave in one millisecond: the window spread over the round trip, so that a queue on
    /// the way sees the parts at the pace their acknowledgements come back and not all at once. A path that
    /// answers within [`PACE_FROM_MS`] is a local network and is not paced.
    fn per_ms(&self) -> u32 {
        if self.srtt < PACE_FROM_MS {
            PARTS as u32
        } else {
            self.window.div_ceil(u32::try_from(self.srtt).unwrap_or(u32::MAX)).max(1)
        }
    }

    fn timed(&mut self, ms: i64) {
        let ms = ms.clamp(1, RTO_MAX_MS);
        if self.srtt == 0 {
            (self.srtt, self.var) = (ms, ms / 2);
        } else {
            self.var = (3 * self.var + (self.srtt - ms).abs()) / 4;
            self.srtt = (7 * self.srtt + ms) / 8;
        }
    }

    /// The most parts worth keeping on the way: what the path delivers in one and a half round trips. More
    /// than that only stands in a queue, and falls out of a short one. Unknown, or a local network: all.
    fn limit(&self) -> u32 {
        if self.rate == 0 || self.srtt < PACE_FROM_MS {
            return PARTS as u32;
        }
        let parts = u64::from(self.rate).saturating_mul(self.srtt.unsigned_abs()).saturating_mul(3) / 2 / 1024;
        (parts as u32).clamp(WINDOW_MIN, PARTS as u32)
    }

    /// A message crossed with no wait running out: `parts` were acknowledged in the `ms` after its first
    /// acknowledgement. The rate kept is the highest seen, let down by a sixteenth a message.
    fn rated(&mut self, parts: u32, ms: u32, clean: bool) {
        let sample = parts.saturating_mul(1024) / ms.max(1);
        // A message that waited for a timer was slower than the path: it may raise the rate, not lower it.
        self.rate = sample.max(if clean { self.rate - self.rate / 16 } else { self.rate });
        self.window = self.window.min(self.limit());
    }

    fn crossed(&mut self) {
        self.window = self.window.saturating_add(GROW).min(self.limit());
    }

    /// An acknowledgement brought news: one more part may be on the way. This is what opens the window again
    /// on a link where few messages cross without a wait running out.
    fn heard(&mut self) {
        self.window = self.window.saturating_add(1).min(self.limit().max(self.window));
    }

    /// A part was seen to be lost and is sent again at once: one part fewer may be on the way.
    fn missed(&mut self) {
        self.window = self.window.saturating_sub(1).max(WINDOW_MIN);
    }

    fn lost(&mut self) {
        self.window = (self.window / 2).max(WINDOW_MIN);
    }
}

/// The path's first wait as the sender keeps it. [`Path::wait_ms`] is within 100 to 4,000.
fn wait(path: &Path) -> u16 {
    u16::try_from(path.wait_ms()).unwrap_or(RTO_MAX_MS as u16)
}

/// One side sending a message with its bulk data.
#[derive(Clone, Copy, Debug)]
struct Outgoing {
    exchange: u32,
    /// At most [`STREAM_MAX`].
    total: u32,
    message: u16,
    count: u8,
    acked: u64,
    /// Sent since the last wait ran out; includes `acked`.
    sent: u64,
    /// Sent again early since the last wait ran out (see [`FAST`]): not a second time before a wait does.
    fast: u64,
    /// The current wait in milliseconds (at most [`RTO_MAX_MS`]).
    rto: u16,
    deadline: i64,
    tries: u8,
    /// When the first part went out; `i64::MIN` before that.
    started: i64,
    /// The millisecond the last part went out in, and how many went out in it (see [`Path::per_ms`]).
    pace_at: i64,
    paced: u8,
    /// A part is waiting only for the next millisecond.
    held: bool,
    /// Milliseconds from the first part to the first acknowledgement, and the parts it named.
    first_ms: u16,
    first_parts: u8,
    /// A wait ran out for this message.
    resent: bool,
    /// Times the receiver said that it holds nothing ([`Outgoing::again`]).
    calls: u8,
}

impl Outgoing {
    fn new(exchange: u32, message: usize, total: usize, path: &Path) -> Result<Outgoing, Error> {
        if total == 0 || total > STREAM_MAX || message > total {
            return Err(Error::TooLarge);
        }
        let message = u16::try_from(message).map_err(|_| Error::TooLarge)?;
        let count = u8::try_from(total.div_ceil(PART)).map_err(|_| Error::TooLarge)?;
        let total = u32::try_from(total).map_err(|_| Error::TooLarge)?;
        Ok(Outgoing { exchange, total, message, count, acked: 0, sent: 0, fast: 0, rto: wait(path), deadline: 0, tries: 0, started: i64::MIN, pace_at: 0, paced: 0, held: false, first_ms: 0, first_parts: 0, resent: false, calls: 0 })
    }

    fn done(&self) -> bool {
        self.acked == all(self.count)
    }

    fn in_flight(&self) -> u32 {
        (self.sent & !self.acked).count_ones()
    }

    fn deadline(&self) -> Option<i64> {
        let wait = (self.in_flight() > 0).then_some(self.deadline);
        if self.held {
            let next = self.pace_at.saturating_add(1);
            Some(wait.map_or(next, |w| w.min(next)))
        } else {
            wait
        }
    }

    fn ack(&mut self, held: u64, now: i64, path: &mut Path) {
        let new = held & all(self.count) & !self.acked;
        if new != 0 {
            if self.first_parts == 0 && !self.resent && self.started != i64::MIN {
                path.timed(now.saturating_sub(self.started));
            }
            self.acked |= new;
            let since = u16::try_from(now.saturating_sub(self.started).max(0)).unwrap_or(u16::MAX);
            if self.first_parts == 0 {
                (self.first_ms, self.first_parts) = (since, self.acked.count_ones() as u8);
            } else if self.done() {
                let (parts, ms) = (u32::from(self.count - self.first_parts), u32::from(since.saturating_sub(self.first_ms)));
                if parts >= RATE_PARTS && ms >= RATE_MS {
                    path.rated(parts, ms, !self.resent);
                }
            }
            self.sent |= new;
            (self.tries, self.rto) = (0, wait(path));
            self.deadline = now.saturating_add(i64::from(self.rto));
            // The acknowledgement names every part held. A part sent and not held, with [`FAST`] later parts
            // held, is lost: it goes out again with the next poll, in place of after the wait. The window is
            // left alone; only a wait that runs out halves it.
            let mut holes = self.sent & !self.acked & !self.fast;
            while holes != 0 {
                let i = holes.trailing_zeros();
                holes &= holes - 1;
                if self.acked.checked_shr(i + 1).unwrap_or(0).count_ones() >= FAST {
                    self.sent &= !(1 << i);
                    self.fast |= 1 << i;
                    path.missed();
                }
            }
            path.heard();
            if self.done() && !self.resent {
                path.crossed();
            }
        }
    }

    /// The next frame to send now, if any: the lowest part neither acknowledged nor sent in this wait.
    fn next(&mut self, now: i64, answer: bool, stream: &[u8], out: &mut [u8], path: &mut Path) -> Result<Option<usize>, Error> {
        if self.done() {
            return Ok(None);
        }
        if self.in_flight() > 0 && now >= self.deadline {
            if self.tries >= TRIES {
                return Err(Error::Timeout);
            }
            self.tries += 1;
            (self.sent, self.fast) = (self.acked, 0);
            self.rto = self.rto.saturating_mul(2).min(RTO_MAX_MS as u16);
            self.resent = true;
            path.lost();
        }
        let waiting = !self.sent & all(self.count);
        self.held = false;
        if waiting == 0 || self.in_flight() >= path.window {
            return Ok(None);
        }
        // The window does not leave at once: no more parts in one millisecond than the path carries in one.
        if self.pace_at != now {
            (self.pace_at, self.paced) = (now, 0);
        }
        if u32::from(self.paced) >= path.per_ms() {
            self.held = true;
            return Ok(None);
        }
        self.paced += 1;
        if self.started == i64::MIN {
            self.started = now;
        }
        let index = waiting.trailing_zeros();
        let from = index as usize * PART;
        let total = self.total as usize;
        let bytes = stream.get(..total).and_then(|s| s.get(from..(from + PART).min(total))).ok_or(Error::TooLarge)?;
        let o = out.get_mut(..HEAD + bytes.len()).ok_or(Error::TooLarge)?;
        let (head, body) = o.split_at_mut(HEAD);
        let (i, m) = (u8::try_from(index).map_err(|_| Error::TooLarge)?, self.message.to_le_bytes());
        head[0] = if answer { kind::ANSWER } else { kind::REQUEST };
        head[1..5].copy_from_slice(&self.exchange.to_le_bytes());
        head[5..].copy_from_slice(&[i, self.count, m[0], m[1]]);
        body.copy_from_slice(bytes);
        self.sent |= 1 << index;
        self.deadline = now.saturating_add(i64::from(self.rto));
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
    path: Path,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

impl Server {
    pub const fn new() -> Server {
        Server { exchange: 0, state: Served::Idle, path: Path::new() }
    }

    /// What this end has learnt about the path to the device.
    pub fn path(&self) -> Path {
        self.path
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
                    out.ack(held, now, &mut self.path);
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
        self.state = Served::Answering(held, Outgoing::new(self.exchange, message, total, &self.path)?);
        Ok(())
    }

    /// The next frame to send to the device now, written to `out`; `None` when there is none. Call until
    /// `None` after every [`Server::receive`], [`Server::answer`] and when [`Server::deadline`] has come.
    /// [`Error::Timeout`] once, when the device stopped acknowledging: the exchange is then over.
    pub fn poll(&mut self, now: i64, answer: &[u8], out: &mut [u8]) -> Result<Option<usize>, Error> {
        let Served::Answering(held, o) = &mut self.state else { return Ok(None) };
        let r = o.next(now, true, answer, out, &mut self.path);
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
    path: Path,
}

impl Call {
    /// Begin exchange `exchange` (1 upward, higher than every one before it in this session): the request's
    /// message is the first `message` bytes of the caller's request buffer and its bulk data follows, `total`
    /// bytes in all. `path` is what the session's calls before this one learnt ([`Call::path`]); [`Path::new`]
    /// for the first.
    pub fn new(exchange: u32, message: usize, total: usize, path: Path) -> Result<Call, Error> {
        if exchange == 0 {
            return Err(Error::Unexpected);
        }
        Ok(Call { out: Outgoing::new(exchange, message, total, &path)?, inc: Incoming::default(), given: false, path })
    }

    /// What is known about the path now, for the session's next call.
    pub fn path(&self) -> Path {
        self.path
    }

    /// The next frame to send to the node now; `None` when there is none. Call until `None` at the start, after
    /// every [`Call::receive`] and when [`Call::deadline`] has come. [`Error::Timeout`] when the node stopped
    /// acknowledging the request.
    pub fn poll(&mut self, now: i64, request: &[u8], out: &mut [u8]) -> Result<Option<usize>, Error> {
        self.out.next(now, false, request, out, &mut self.path)
    }

    /// Take a frame from the node. `answer` is where the answer is put together.
    pub fn receive(&mut self, now: i64, frame: &[u8], answer: &mut [u8], reply: &mut [u8]) -> Result<Taken, Error> {
        let mine = self.out.exchange;
        match Frame::parse(frame)? {
            Frame::Ack { answer: false, exchange, held } if exchange == mine => {
                if held == 0 {
                    // The node was busy, holds nothing of this request and is ready for it now.
                    self.out.again();
                } else {
                    self.out.ack(held, now, &mut self.path);
                }
                Ok(Taken { reply_len: 0, whole: None })
            }
            Frame::Part { answer: true, exchange, index, count, message, bytes } if exchange == mine => {
                // The node answers only a request it holds whole.
                self.out.ack(u64::MAX, now, &mut self.path);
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
