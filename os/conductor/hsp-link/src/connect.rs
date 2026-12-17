// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The device opens a session with its node: the HTP v2 handshake as the initiator
//! (`docs/design/htp-v2-spec.md` sections 3 and 5), then [`Remote`] on the session it gives.
//!
//! **No cryptography is written here.** The handshake and the record layer are `htp-noise`, the kernel's own
//! crate (`Noise_HTP2hybrid_25519+MLKEM768_ChaChaPoly_SHA256`): both ends run one implementation. The framing
//! of the handshake's datagrams (types 1 and 2) is that crate's too, `htp_noise::htp_hs`, the same code the
//! kernel calls. This module is the order of calls, and the transport record (type 4) on the crate's record
//! layer with key epochs.
//!
//! ```text
//! Hello::new(identity, node's public keys, entropy, own index)
//!   hello.datagrams(..)            msg1 as type 1 datagrams; send them, and again if no answer comes
//!   hello.receive(datagram)        type 2 datagrams until msg2 is whole  ->  Channel
//! Remote::new(channel)             storage commands, as in `remote`
//! ```
//!
//! What the caller brings, because nothing here can: the device's Ed25519 identity (from the platform's key
//! store), the node's static public keys (from pairing), an entropy source that fails closed, and a random
//! non-zero index.
//!
//! A session lives 24 hours (specification section 4). [`Channel::renew_due`] says when to open the next one,
//! an hour before; after 24 hours the channel seals nothing more. The caller makes the new [`Hello`]: this
//! module has no timer and no socket.
//!
//! Not here: the cookie reply (type 3; its bytes are not specified yet), pairing ([`crate::pairing`]).
use crate::remote::{Records, Remote};
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{
    htp_hs, initiator_read_msg2, initiator_write_msg1, HsMsg, HsReasm, InitiatorPending, InitiatorRandomness, KeyPair, NoiseErr,
    RecordRx, RecordTx, RekeyPolicy, ResponderPub, Session, HS_DGRAM_MAX,
};
use htp_wire::{Header, Kind, BODY, HEADER, OVERHEAD};

/// The largest handshake datagram this end writes (type 1): outer header, fragment header, fragment.
pub const HELLO_DATAGRAM_MAX: usize = htp_hs::HEADER + HS_DGRAM_MAX;
/// A session's whole life (specification section 4): after it, this end sends nothing more on the session.
pub const SESSION_MS: i64 = 24 * 3_600_000;
/// When to open the next session: an hour before the end, so a command under way can finish on the old one.
pub const RENEW_MS: i64 = SESSION_MS - 3_600_000;
/// The largest plaintext of one record here: what [`Remote`] seals at most.
const PLAIN_MAX: usize = crate::remote::DATAGRAM_MAX - OVERHEAD;

/// Why a session was not opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No randomness: nothing was sent and nothing is kept.
    Entropy(EntropyError),
    /// The index is 0, or msg1 could not be built (the node's keys do not decode).
    Refused,
    /// A datagram that is not a response to this handshake: dropped, the handshake stands.
    NotOurs,
    /// msg2 did not verify: this is not the node whose keys the device holds, or the handshake was changed on
    /// the path. The handshake is over; begin a new [`Hello`]. There is no weaker mode to fall back to.
    Handshake(NoiseErr),
    /// The handshake is over (it gave its channel, or failed).
    Over,
}

/// A handshake under way, from the device's side.
pub struct Hello {
    index: u32,
    msg1: HsMsg,
    pending: Option<InitiatorPending>,
    reasm: HsReasm,
    /// The node's index, from the first response datagram; every later one must name the same.
    node: Option<u32>,
}

impl Hello {
    /// Begin: msg1 is built and kept, to be sent by [`Hello::datagrams`].
    ///
    /// - `identity`: the device's Ed25519 identity, the one the node enrolled.
    /// - `node`: the node's static keys, from pairing.
    /// - `index`: this end's receiver index for the session, random and not 0.
    /// - `payload`: bytes for the node inside msg1 (sealed to it); may be empty.
    pub fn new(identity: &KeyPair, node: &ResponderPub, entropy: &mut dyn EntropySource, index: u32, payload: &[u8]) -> Result<Hello, Error> {
        if index == 0 {
            return Err(Error::Refused);
        }
        let random = InitiatorRandomness::from_entropy(entropy).map_err(Error::Entropy)?;
        let (msg1, pending) = initiator_write_msg1(identity, node, &random, payload).ok_or(Error::Refused)?;
        Ok(Hello { index, msg1, pending: Some(pending), reasm: HsReasm::new(), node: None })
    }

    /// msg1 as its datagrams, in order, each given to `emit`; `false` from `emit` stops. Call it again to send
    /// msg1 again when no answer came: the bytes are the same, and the node answers a repeated msg1 or drops it.
    pub fn datagrams(&self, mut emit: impl FnMut(&[u8]) -> bool) -> bool {
        htp_hs::chunk(htp_hs::INIT, self.index, None, self.msg1.as_slice(), |d| emit(d))
    }

    /// Take a datagram. `Ok(None)`: a fragment of msg2, more to come. `Ok(Some(channel))`: the session is
    /// open; `payload` holds what the node sealed into msg2, its length returned beside the channel.
    ///
    /// [`Error::NotOurs`] changes nothing. [`Error::Handshake`] ends this handshake.
    pub fn receive(&mut self, now: i64, d: &[u8], payload: &mut [u8]) -> Result<Option<(Channel, usize)>, Error> {
        if self.pending.is_none() {
            return Err(Error::Over);
        }
        let Some((htp_hs::RESPONSE, index, Some(node), fragment)) = htp_hs::parse(d) else { return Err(Error::NotOurs) };
        if index != self.index {
            return Err(Error::NotOurs);
        }
        // The indices are not authenticated (specification section 5): a response naming another node index
        // than the first is dropped, so a forged datagram cannot move the session's address half-way.
        if node == 0 || self.node.is_some_and(|n| n != node) {
            return Err(Error::NotOurs);
        }
        match self.reasm.feed(fragment) {
            Ok(None) => {
                self.node = Some(node);
                Ok(None)
            }
            // Fragments that do not fit together: begin the reassembly again, the handshake stands (anyone
            // on the path can send such a datagram; it must not end a good handshake).
            Err(()) => {
                self.reasm.reset();
                self.node = None;
                Err(Error::NotOurs)
            }
            Ok(Some(_)) => {
                let pending = self.pending.take().ok_or(Error::Over)?;
                let (session, sealed) = initiator_read_msg2(pending, self.reasm.message()).map_err(Error::Handshake)?;
                let n = sealed.len().min(payload.len());
                if let (Some(to), Some(from)) = (payload.get_mut(..n), sealed.as_slice().get(..n)) {
                    to.copy_from_slice(from);
                }
                Ok(Some((Channel::new(session, self.index, node, now), n)))
            }
        }
    }

    /// The index this end chose.
    pub fn index(&self) -> u32 {
        self.index
    }
}

/// An open session's record layer: HTP v2 transport records (specification sections 4 to 6) on the two cipher
/// states the handshake gave. The keys stay inside `htp-noise`'s types; nothing here reads them.
pub struct Channel {
    tx: RecordTx,
    rx: RecordRx,
    local: u32,
    remote: u32,
    last_tx_ms: i64,
    opened_ms: i64,
    /// The handshake's transcript hash: the same at both ends of one handshake, and at no other.
    binding: [u8; 32],
}

impl Channel {
    fn new(session: Session, local: u32, remote: u32, now: i64) -> Channel {
        let rx = session.recv.into_record_rx();
        let binding = session.handshake_hash;
        let mut tx = RecordTx::new(session.send.clone(), now, RekeyPolicy::DEFAULT);
        // HTP v2 peers follow key epochs (specification section 4).
        tx.arm();
        let mut session = session;
        session.wipe();
        Channel { tx, rx, local, remote, last_tx_ms: now, opened_ms: now, binding }
    }

    /// This end's index and the node's.
    pub fn indices(&self) -> (u32, u32) {
        (self.local, self.remote)
    }

    /// The handshake's transcript hash, for binding something else to this session.
    pub fn binding(&self) -> &[u8; 32] {
        &self.binding
    }

    /// Whether the sender has used up its keys: handshake again.
    pub fn exhausted(&self) -> bool {
        self.tx.exhausted()
    }

    /// Whether it is time to open the next session: the keys are used up, or the session is [`RENEW_MS`] old.
    /// The old session goes on working until the new one is open, up to [`SESSION_MS`].
    pub fn renew_due(&self, now: i64) -> bool {
        self.exhausted() || self.age(now) >= RENEW_MS
    }

    /// Whether the session's life is over: nothing more is sealed on it.
    pub fn ended(&self, now: i64) -> bool {
        self.exhausted() || self.age(now) >= SESSION_MS
    }

    /// A clock that went back makes the session no younger than new.
    fn age(&self, now: i64) -> i64 {
        now.saturating_sub(self.opened_ms).max(0)
    }

    /// The device's end of a storage session on this channel.
    pub fn storage(self) -> Remote<Channel> {
        Remote::new(self)
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.tx.wipe();
        self.rx.wipe();
    }
}

fn refused(e: NoiseErr) -> htp_wire::Error {
    match e {
        NoiseErr::Replay => htp_wire::Error::Replay,
        NoiseErr::Stale => htp_wire::Error::Stale,
        NoiseErr::Truncated => htp_wire::Error::Malformed,
        _ => htp_wire::Error::Auth,
    }
}

impl Records for Channel {
    fn seal(&mut self, now: i64, d: &mut [u8], len: usize) -> Result<usize, htp_wire::Error> {
        if self.ended(now) {
            return Err(htp_wire::Error::Exhausted);
        }
        // `htp-noise` seals from one buffer into another, so the plaintext is moved aside first.
        let mut plain = [0u8; PLAIN_MAX];
        let (aside, from) = (plain.get_mut(..len).ok_or(htp_wire::Error::Malformed)?, d.get(BODY..BODY + len).ok_or(htp_wire::Error::Malformed)?);
        aside.copy_from_slice(from);
        let mut head = [0u8; HEADER];
        Header { kind: Kind::Transport, index: self.remote }.encode(&mut head);
        let (h, record) = d.split_at_mut_checked(HEADER).ok_or(htp_wire::Error::Malformed)?;
        let sealed = self.tx.seal(&head, aside, record, now);
        plain.fill(0);
        let n = sealed.ok_or(htp_wire::Error::Exhausted)?;
        h.copy_from_slice(&head);
        self.last_tx_ms = now;
        Ok(HEADER + n)
    }

    fn open(&mut self, now: i64, d: &mut [u8]) -> Result<usize, htp_wire::Error> {
        let head = Header::decode(d)?;
        if head.kind != Kind::Transport {
            return Err(htp_wire::Error::Malformed);
        }
        if head.index != self.local {
            return Err(htp_wire::Error::NoSession);
        }
        let mut plain = [0u8; PLAIN_MAX];
        let (h, record) = d.split_at_mut_checked(HEADER).ok_or(htp_wire::Error::Malformed)?;
        let n = self.rx.open(h, record, &mut plain, now).map_err(refused)?;
        let (to, from) = (record.get_mut(BODY - HEADER..BODY - HEADER + n).ok_or(htp_wire::Error::Malformed)?, plain.get(..n).ok_or(htp_wire::Error::Malformed)?);
        to.copy_from_slice(from);
        plain.fill(0);
        Ok(n)
    }

    fn last_tx_ms(&self) -> i64 {
        self.last_tx_ms
    }
}
