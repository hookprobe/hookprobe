// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The session layer of HTP v2 (`docs/design/htp-v2-spec.md`, sections 4 to 7; ADR 0083).
//!
//! A datagram is an 8-byte outer header, then for a transport record an explicit sequence, the ciphertext and its
//! tag:
//!
//! ```text
//! type u8 ‖ 0 u8 ‖ 0 u16 ‖ receiver index u32 LE ‖ seq u64 LE ‖ ciphertext ‖ tag(16)
//! nonce = 4 zero bytes ‖ LE64(seq)      associated data = the 8 header bytes
//! seq = key epoch (high 32 bits) ‖ record index in the epoch (low 32 bits)
//! ```
//!
//! What is the same as the kernel's built record layer (`securechannel.rs`, rows `[P19-edge]`, `[P-rekey]`):
//! - the sequence, the nonce and ChaCha20-Poly1305;
//! - the RFC 6479 window of 512 bits, moved only after the tag verifies;
//! - the one-way rekey `REKEY(k) = ENCRYPT(k, 2^64-1, "", 0^32)[0..32]`, and the receiver that follows up to 4
//!   epochs ahead, keeping the previous one 5 s.
//!
//! What is new (section 5 of the spec): the outer header and its receiver index, bound to every record as
//! associated data, so one port serves many sessions and a session is found by index, never by address. A record
//! that verifies from a new address moves the session there ([`Table::receive`]); one that does not moves nothing.
//!
//! The handshake is not here: a [`Session`] starts from the two keys the handshake's Split() gives. Sans-IO: the
//! caller sends and receives datagrams, picks the random indices, and says what time it is (milliseconds).
#![no_std]
#![forbid(unsafe_code)]

pub mod control;
/// Device signatures (ECDSA P-256). Behind the feature `device`, so a build that only needs records and sessions
/// does not link an ECDSA stack.
#[cfg(feature = "device")]
pub mod device;
/// Pairing. Behind the feature `pair`.
#[cfg(feature = "pair")]
pub mod pair;

/// Renewed Shield lists: statement, record of the list key, and the stream that carries them.
pub mod renew;

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};

/// The outer header.
pub const HEADER: usize = 8;
/// The explicit sequence of a transport record.
pub const SEQ: usize = 8;
/// The AEAD tag.
pub const TAG: usize = 16;
/// Bytes a transport record adds to its plaintext.
pub const OVERHEAD: usize = HEADER + SEQ + TAG;
/// Where a transport record's plaintext starts in its datagram.
pub const BODY: usize = HEADER + SEQ;
/// A receiver keeps the previous key epoch this long after the first record of the next one.
pub const GRACE_MS: i64 = 5_000;
/// A receiver follows at most this many epochs at once.
pub const MAX_SKIP: u32 = 4;
/// Send a keepalive after this long without sending anything (NAT bindings).
pub const KEEPALIVE_MS: i64 = 25_000;
const EPOCH_LIMIT: u32 = u32::MAX - 1;

/// What went wrong. None of these says more than "refused" to the peer: a datagram that fails is dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Too short, a reserved byte set, an unknown type, or a buffer too small.
    Malformed,
    /// No session has this receiver index.
    NoSession,
    /// The tag did not verify (forged, tampered, or under another key).
    Auth,
    /// Already received, or below the window.
    Replay,
    /// An epoch the receiver no longer keeps, or too far ahead.
    Stale,
    /// The sender has used every record index of its epoch and may not rekey: the owner handshakes again.
    Exhausted,
    /// The session table is full, or the index is 0 or already taken.
    Table,
}

/// The four datagram types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// Handshake initiation (msg1 fragments).
    Init = 1,
    /// Handshake response (msg2).
    Response = 2,
    /// The flood guard's cookie reply.
    Cookie = 3,
    /// A transport record.
    Transport = 4,
    /// Pairing: a device asks for the node's static keys ([`pair`]); index 0, padded to the answer's size.
    KeyRequest = 5,
    /// Pairing: the node's static keys, checked by the device against the hash in the QR code.
    KeyAnswer = 6,
}

/// The outer header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    /// The index the receiver chose for this session.
    pub index: u32,
}

impl Header {
    pub fn encode(self, out: &mut [u8; HEADER]) {
        *out = [0; HEADER];
        out[0] = self.kind as u8;
        out[4..8].copy_from_slice(&self.index.to_le_bytes());
    }

    /// The header of a datagram; the reserved bytes must be zero.
    pub fn decode(d: &[u8]) -> Result<Header, Error> {
        let h = d.get(..HEADER).ok_or(Error::Malformed)?;
        if h[1..4] != [0, 0, 0] {
            return Err(Error::Malformed);
        }
        let kind = match h[0] {
            1 => Kind::Init,
            2 => Kind::Response,
            3 => Kind::Cookie,
            4 => Kind::Transport,
            5 => Kind::KeyRequest,
            6 => Kind::KeyAnswer,
            _ => return Err(Error::Malformed),
        };
        Ok(Header { kind, index: u32::from_le_bytes([h[4], h[5], h[6], h[7]]) })
    }
}

fn nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_le_bytes());
    n
}

/// Noise section 11.3: `REKEY(k) = ENCRYPT(k, 2^64-1, "", 0^32)[0..32]`.
pub fn rekey(k: &[u8; 32]) -> [u8; 32] {
    let mut z = [0u8; 32];
    // A 32-byte buffer is always within the cipher's limits.
    let _ = ChaCha20Poly1305::new(Key::from_slice(k)).encrypt_in_place_detached(Nonce::from_slice(&nonce(u64::MAX)), &[], &mut z);
    z
}

/// When a sender moves to the next key epoch: whichever comes first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub max_records: u32,
    pub max_bytes: u64,
    pub max_ms: i64,
}

impl Policy {
    /// 2^20 records, 1 GiB of plaintext or one hour, as the kernel's `RekeyPolicy::DEFAULT`.
    pub const DEFAULT: Policy = Policy { max_records: 1 << 20, max_bytes: 1 << 30, max_ms: 3_600_000 };
}

/// The sending half of a session.
pub struct Sender {
    key: [u8; 32],
    epoch: u32,
    idx: u32,
    bytes: u64,
    epoch_ms: i64,
    policy: Policy,
    /// The peer follows epochs. Until then the sender stays in epoch 0 and stops at its last index.
    pub armed: bool,
}

impl Sender {
    pub fn new(key: [u8; 32], now_ms: i64, policy: Policy) -> Sender {
        Sender { key, epoch: 0, idx: 0, bytes: 0, epoch_ms: now_ms, policy, armed: true }
    }

    /// The current key epoch.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    fn next_seq(&mut self, now_ms: i64, len: usize) -> Result<u64, Error> {
        let due = self.idx >= self.policy.max_records || self.bytes >= self.policy.max_bytes || now_ms - self.epoch_ms >= self.policy.max_ms;
        if (due || self.idx == u32::MAX) && self.armed && self.epoch < EPOCH_LIMIT {
            self.key = rekey(&self.key);
            self.epoch += 1;
            self.idx = 0;
            self.bytes = 0;
            self.epoch_ms = now_ms;
        }
        if self.idx == u32::MAX {
            return Err(Error::Exhausted);
        }
        let seq = (u64::from(self.epoch) << 32) | u64::from(self.idx);
        self.idx += 1;
        self.bytes += len as u64;
        Ok(seq)
    }

    /// Seal the `len` plaintext bytes at `d[BODY..BODY + len]` into a transport record for the peer's `index`.
    /// The datagram is `d[..len + OVERHEAD]`, whose length is returned.
    pub fn seal(&mut self, now_ms: i64, index: u32, d: &mut [u8], len: usize) -> Result<usize, Error> {
        let total = len.checked_add(OVERHEAD).ok_or(Error::Malformed)?;
        let d = d.get_mut(..total).ok_or(Error::Malformed)?;
        let seq = self.next_seq(now_ms, len)?;
        let mut h = [0u8; HEADER];
        Header { kind: Kind::Transport, index }.encode(&mut h);
        d[..HEADER].copy_from_slice(&h);
        d[HEADER..BODY].copy_from_slice(&seq.to_le_bytes());
        let (body, tag) = d[BODY..].split_at_mut(len);
        let t = ChaCha20Poly1305::new(Key::from_slice(&self.key))
            .encrypt_in_place_detached(Nonce::from_slice(&nonce(seq)), &h, body)
            .map_err(|_| Error::Malformed)?;
        tag.copy_from_slice(&t);
        Ok(total)
    }
}

/// RFC 6479 anti-replay window: a redundant bitmap of 512 bits, 448 records of reordering.
#[derive(Clone, Copy, Debug, Default)]
pub struct Window {
    bits: [u64; 8],
    /// The highest counter accepted, plus one (0: none yet).
    last: u64,
}

impl Window {
    const WINDOW: u64 = 512 - 64;

    /// Whether `n` may be accepted (nothing changes).
    pub fn check(&self, n: u64) -> bool {
        let c = n + 1;
        if c > self.last {
            return true;
        }
        if c + Self::WINDOW <= self.last {
            return false;
        }
        self.bits[((c >> 6) & 7) as usize] & (1 << (c & 63)) == 0
    }

    /// Record `n` as received; call only after its tag verified.
    pub fn update(&mut self, n: u64) {
        let c = n + 1;
        if c > self.last {
            let from = (self.last >> 6) + 1;
            let to = c >> 6;
            if to >= from {
                let clear = (to - from + 1).min(8);
                for i in 0..clear {
                    self.bits[((from + i) & 7) as usize] = 0;
                }
            }
            self.last = c;
        }
        self.bits[((c >> 6) & 7) as usize] |= 1 << (c & 63);
    }
}

#[derive(Clone, Copy)]
struct Epoch {
    key: [u8; 32],
    n: u32,
    window: Window,
}

/// The receiving half of a session.
pub struct Receiver {
    cur: Epoch,
    prev: Option<(Epoch, i64)>,
}

fn open_with(key: &[u8; 32], seq: u64, h: &[u8], body: &mut [u8], tag: &[u8]) -> Result<(), Error> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt_in_place_detached(Nonce::from_slice(&nonce(seq)), h, body, Tag::from_slice(tag))
        .map_err(|_| Error::Auth)
}

impl Receiver {
    pub fn new(key: [u8; 32]) -> Receiver {
        Receiver { cur: Epoch { key, n: 0, window: Window::default() }, prev: None }
    }

    /// The current key epoch.
    pub fn epoch(&self) -> u32 {
        self.cur.n
    }

    /// Open the transport record `d` in place. The plaintext is `d[BODY..BODY + n]`; `n` is returned. A record that
    /// fails changes nothing: no window, no epoch.
    pub fn open(&mut self, now_ms: i64, d: &mut [u8]) -> Result<usize, Error> {
        if d.len() < OVERHEAD {
            return Err(Error::Malformed);
        }
        if Header::decode(d)?.kind != Kind::Transport {
            return Err(Error::Malformed);
        }
        let mut s = [0u8; 8];
        s.copy_from_slice(&d[HEADER..BODY]);
        let seq = u64::from_le_bytes(s);
        let (e, i) = ((seq >> 32) as u32, u64::from(seq as u32));
        let len = d.len() - OVERHEAD;
        let (h, rest) = d.split_at_mut(HEADER);
        let (body, tag) = rest[SEQ..].split_at_mut(len);
        if let Some((p, until)) = self.prev {
            if now_ms >= until {
                self.prev = None;
            } else if e == p.n {
                if !p.window.check(i) {
                    return Err(Error::Replay);
                }
                open_with(&p.key, seq, h, body, tag)?;
                if let Some((p, _)) = self.prev.as_mut() {
                    p.window.update(i);
                }
                return Ok(len);
            }
        }
        if e == self.cur.n {
            if !self.cur.window.check(i) {
                return Err(Error::Replay);
            }
            open_with(&self.cur.key, seq, h, body, tag)?;
            self.cur.window.update(i);
            return Ok(len);
        }
        if e > self.cur.n && e - self.cur.n <= MAX_SKIP && e <= EPOCH_LIMIT {
            let mut k = self.cur.key;
            for _ in 0..e - self.cur.n {
                k = rekey(&k);
            }
            open_with(&k, seq, h, body, tag)?;
            let mut window = Window::default();
            window.update(i);
            self.prev = Some((self.cur, now_ms + GRACE_MS));
            self.cur = Epoch { key: k, n: e, window };
            return Ok(len);
        }
        Err(Error::Stale)
    }
}

/// One session: the two keys from the handshake, the two indices, and the peer's address `A`.
pub struct Session<A> {
    /// The index this side chose; the peer puts it in every record it sends here.
    pub local: u32,
    /// The index the peer chose; this side puts it in every record it sends.
    pub remote: u32,
    pub tx: Sender,
    pub rx: Receiver,
    /// Where records go: the source of the last record that verified.
    pub addr: A,
    pub last_rx_ms: i64,
    pub last_tx_ms: i64,
}

impl<A> Session<A> {
    pub fn new(local: u32, remote: u32, send_key: [u8; 32], recv_key: [u8; 32], addr: A, now_ms: i64) -> Session<A> {
        Session { local, remote, tx: Sender::new(send_key, now_ms, Policy::DEFAULT), rx: Receiver::new(recv_key), addr, last_rx_ms: now_ms, last_tx_ms: now_ms }
    }

    /// Seal `len` plaintext bytes at `d[BODY..]` for the peer; the datagram's length.
    pub fn seal(&mut self, now_ms: i64, d: &mut [u8], len: usize) -> Result<usize, Error> {
        let n = self.tx.seal(now_ms, self.remote, d, len)?;
        self.last_tx_ms = now_ms;
        Ok(n)
    }

    /// Whether a keepalive is due (nothing sent for [`KEEPALIVE_MS`]).
    pub fn keepalive_due(&self, now_ms: i64) -> bool {
        now_ms - self.last_tx_ms >= KEEPALIVE_MS
    }
}

/// What [`Table::receive`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    /// The session's slot in the table.
    pub slot: usize,
    /// The plaintext is `d[BODY..BODY + len]`.
    pub len: usize,
    /// The record came from a new address, and the session moved there.
    pub roamed: bool,
}

/// Sessions on one port, found by receiver index. The memory is the caller's.
pub struct Table<'s, A> {
    slots: &'s mut [Option<Session<A>>],
}

impl<'s, A: Copy + PartialEq> Table<'s, A> {
    pub fn new(slots: &'s mut [Option<Session<A>>]) -> Self {
        Table { slots }
    }

    /// Add a session. Its local index must be non-zero and unused: the caller picks it at random, and picks again
    /// on [`Error::Table`].
    pub fn insert(&mut self, s: Session<A>) -> Result<usize, Error> {
        if s.local == 0 || self.find(s.local).is_some() {
            return Err(Error::Table);
        }
        let i = self.slots.iter().position(Option::is_none).ok_or(Error::Table)?;
        self.slots[i] = Some(s);
        Ok(i)
    }

    /// The slot of the session with this local index.
    pub fn find(&self, index: u32) -> Option<usize> {
        self.slots.iter().position(|s| s.as_ref().is_some_and(|s| s.local == index))
    }

    pub fn get_mut(&mut self, slot: usize) -> Option<&mut Session<A>> {
        self.slots.get_mut(slot).and_then(Option::as_mut)
    }

    /// End a session; its keys are dropped with it.
    pub fn remove(&mut self, slot: usize) {
        if let Some(s) = self.slots.get_mut(slot) {
            *s = None;
        }
    }

    /// Take a transport record from `from`: find its session by index, open it in place, and move the session to
    /// `from` if it verified there.
    pub fn receive(&mut self, now_ms: i64, from: A, d: &mut [u8]) -> Result<Received, Error> {
        let h = Header::decode(d)?;
        if h.kind != Kind::Transport {
            return Err(Error::Malformed);
        }
        let slot = self.find(h.index).ok_or(Error::NoSession)?;
        let s = self.slots[slot].as_mut().ok_or(Error::NoSession)?;
        let len = s.rx.open(now_ms, d)?;
        let roamed = s.addr != from;
        s.addr = from;
        s.last_rx_ms = now_ms;
        Ok(Received { slot, len, roamed })
    }
}

/// What a transport record carries (section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inner<'a> {
    /// Nothing: holds NAT bindings.
    Keepalive,
    /// One IPv4 or IPv6 packet, whose own length field agrees with its size.
    Ip(&'a [u8]),
    /// A control message in deterministic CBOR (read by the caller).
    Control(&'a [u8]),
    /// One frame of an HSP exchange (`hsp-link`): storage commands of the session's device, which this crate
    /// does not read. The session says who the device is; HSP's own rights apply to what it asks.
    Storage(&'a [u8]),
    /// A record of one of the node's own streams to its control plane ([`stream`]): the stream's number and its
    /// bytes, which this crate does not read. The number is inside the sealed record, so a record of one stream
    /// cannot be made into a record of another, and nobody on the path sees which stream it is.
    Stream(u8, &'a [u8]),
}

/// The node's streams to its control plane (spec section 6): the first byte of the record's plaintext, 0x10 to
/// 0x1f. Only a session with the control plane carries them; one from a user device that does is closed.
pub mod stream {
    /// The first and the last stream number.
    pub const FIRST: u8 = 0x10;
    pub const LAST: u8 = 0x1f;
    /// The export stream (the kernel's `exportwire`).
    pub const EXPORT: u8 = 0x10;
    /// A sealed evidence frame, and its acknowledgement (`evidence_export::wire`).
    pub const EVIDENCE_FRAME: u8 = 0x11;
    pub const EVIDENCE_ACK: u8 = 0x12;
    /// The G19 tunnel (`g19.rs`).
    pub const G19: u8 = 0x13;
    /// Kept for the storage service's datagrams (HSP), for when they move from their own port onto the channel.
    /// Nothing carries it yet (HomePods, #1815, 2026-12-13 21:02Z).
    pub const STORAGE: u8 = 0x14;
    /// The reach policy: the device's request after the handshake and the control plane's operator-signed answer
    /// (the kernel's `controlplane`). One number for both; the direction and the bytes they carry tell them apart.
    pub const REACH_POLICY: u8 = 0x15;
    /// Renewed Shield lists ([`crate::renew`], ADR 0093): the device asks, the other side only answers.
    pub const RENEWALS: u8 = 0x16;
}

impl<'a> Inner<'a> {
    pub fn parse(p: &'a [u8]) -> Result<Inner<'a>, Error> {
        let (&t, rest) = p.split_first().ok_or(Error::Malformed)?;
        match t {
            0 if rest.is_empty() => Ok(Inner::Keepalive),
            1 if ip_ok(rest) => Ok(Inner::Ip(rest)),
            2 if !rest.is_empty() => Ok(Inner::Control(rest)),
            3 if !rest.is_empty() => Ok(Inner::Storage(rest)),
            stream::FIRST..=stream::LAST => Ok(Inner::Stream(t, rest)),
            _ => Err(Error::Malformed),
        }
    }

    /// Write this at `out`; the length written.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let (t, b): (u8, &[u8]) = match self {
            Inner::Keepalive => (0, &[]),
            Inner::Ip(b) => (1, b),
            Inner::Control(b) => (2, b),
            Inner::Storage(b) => (3, b),
            Inner::Stream(n @ stream::FIRST..=stream::LAST, b) => (*n, b),
            Inner::Stream(..) => return Err(Error::Malformed),
        };
        let o = out.get_mut(..1 + b.len()).ok_or(Error::Malformed)?;
        o[0] = t;
        o[1..].copy_from_slice(b);
        Ok(1 + b.len())
    }
}

fn ip_ok(p: &[u8]) -> bool {
    match p.first().map(|b| b >> 4) {
        Some(4) => p.len() >= 20 && (p[0] & 15) >= 5 && usize::from(u16::from_be_bytes([p[2], p[3]])) == p.len() && usize::from(p[0] & 15) * 4 <= p.len(),
        Some(6) => p.len() >= 40 && 40 + usize::from(u16::from_be_bytes([p[4], p[5]])) == p.len(),
        _ => false,
    }
}
