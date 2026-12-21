// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The node's side of HTP v2 for user devices (bench feature `htpwire`, QEMU only, never shipped): the
//! responder, the session table and the record layer, so a paired device's storage frames reach the storage
//! service with the device the handshake proved (`docs/design/htp-v2-spec.md` sections 3 to 7 and 11;
//! `docs/storage/kernel-interface-requirements.md` K7, ADR 0078 amendment 1).
//!
//! - **Handshake.** Type 1 datagrams pass the cookie guard first (`edge::Msg1DosGuard`, section 5): under load a
//!   sender that has not echoed a cookie is answered with one, and nothing is buffered or computed for it. msg1
//!   is reassembled per sender and index, read with the caller's enrolment predicate, and answered with msg2 as
//!   type 2 datagrams.
//! - **Sessions.** Each session has its own random index, a sender that rekeys from the first record (rekey is
//!   mandatory, section 4) and a receiver that follows key epochs. A device may hold two sessions at once (the
//!   renewal from 23 h); a third replaces its least recently heard one. A session ends on `CLOSE` sealed inside
//!   it, after `QUIET_MS` without a record, or at `LIFETIME_MS`. Its keys are wiped when it ends.
//! - **Records.** A record finds its session by index, never by address; the address of the last authenticated
//!   record is where answers go (roaming, section 7). The first plaintext byte says what it carries (section 6):
//!   `0x00` keepalive, `0x02` control, `0x03` a storage frame (handed out with the device), and a node stream
//!   (`0x10` to `0x1f`) from a user device closes the session. IP packets (`0x01`) are not served yet.
//!
//! - **Pairing (section 8).** While a window is open (`open_pairing`, from "Add a device"), a key request (type 5)
//!   is answered with the node's static keys (type 6), exactly as long as the request, and a handshake from a key
//!   not yet enrolled is admitted if msg1's payload is an `Enroll` for that same key with the window's code (once;
//!   five wrong codes close it). The new key is reported (`Event::Enrolling`), the user's to hold pending until the
//!   owner confirms. With no window, neither happens: no answer at all. `revoke` ends a device's sessions with a
//!   sealed `CLOSE` reason 1, so its app stops for good.
//!
//! Not in this step: suite 2 (P-256) in the handshake, IP packets, a live port.
#[cfg(feature = "htpwire")]
macro_rules! kprint {
    ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) };
}

use crate::edge::{cookie_input, Msg1Decision, Msg1DosGuard, COOKIE_LEN};
use htp_wire::pair::{Enroll, NodeKeys, Suite, Window, CODE_LEN};
use crate::securechannel::htp_hs::{self, Hs};
use crate::securechannel::{
    htp_rec, responder_read_msg1_suites, responder_read_msg1_with, responder_write_msg2, DeviceId, HsReasm, RecordRx, RecordTx, RekeyPolicy,
    ResponderRandomness, ResponderStatic,
};

/// Sessions the node holds at once.
pub const SLOTS: usize = 8;
/// Sessions one device may hold at once: the one in use and the next (renewal).
pub const PER_DEVICE: usize = 2;
/// Handshakes being reassembled at once.
const PENDING: usize = 2;
/// A session with no authenticated record for this long ends (the device sends a keepalive after 25 s idle).
pub const QUIET_MS: i64 = 90_000;
/// The longest a session lives: 24 hours and the hour the next one may overlap it.
pub const LIFETIME_MS: i64 = 25 * 3_600_000;
/// A handshake not complete within this is forgotten.
const PENDING_MS: i64 = 5_000;
/// The cookie key changes this often (section 5).
pub const COOKIE_ROTATE_MS: i64 = 120_000;

/// What a record's plaintext carries (section 6).
pub const KEEPALIVE: u8 = 0x00;
pub const IP: u8 = 0x01;
pub const CONTROL: u8 = 0x02;
pub const STORAGE: u8 = 0x03;

/// Pairing's key request and answer (outer types 5 and 6).
pub const KEY_REQUEST: u8 = 5;
/// `CLOSE` reasons the node sends (section 6): the device's key is revoked, the app stops for good.
pub const CLOSE_REVOKED: u64 = 1;

/// A UDP peer: an IPv4 or IPv6 address and a port.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Peer {
    pub addr: [u8; 16],
    pub len: u8,
    pub port: u16,
}

impl Peer {
    pub fn v4(a: [u8; 4], port: u16) -> Peer {
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&a);
        Peer { addr, len: 4, port }
    }
    fn ip(&self) -> &[u8] {
        &self.addr[..self.len as usize]
    }
}

/// A session, as the node's users see it: its slot and that slot's generation, so a reused slot is never
/// mistaken for the session that had it before.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionId {
    pub slot: u8,
    pub gen: u32,
}

/// What the node tells its user.
pub enum Event<'a> {
    Opened { id: SessionId, device: &'a [u8; 32] },
    Storage { id: SessionId, device: &'a [u8; 32], frame: &'a [u8] },
    Closed { id: SessionId, why: Why },
    /// A key not enrolled before opened session `id` with the pairing window's code (after `Opened`): the name it
    /// gave, for the owner to confirm, and its identity (suite + key) to keep (htppaired.rs, the owner journal).
    Enrolling { id: SessionId, device: &'a [u8; 32], who: DeviceId, name: &'a str },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    /// The device sent `CLOSE`.
    Close,
    Quiet,
    Lifetime,
    /// The device opened a third session; this one was its least recently heard.
    Replaced,
    /// A user device sent on a node stream.
    Stream,
    /// The node revoked the device's key (`revoke`): `CLOSE` reason 1 was sent in the session.
    Revoked,
}

/// Fresh values the node needs: the responder's per-session randomness, session indices, cookie keys. On metal
/// all three come from the hardware generator; the self-test uses fixed seeds.
pub trait Fresh {
    fn responder(&mut self) -> Option<ResponderRandomness>;
    fn index(&mut self) -> u32;
    fn cookie_key(&mut self) -> [u8; 32];
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub opened: u32,
    pub refused: u32,
    pub cookies: u32,
    pub records: u32,
    pub dropped: u32,
    pub frames: u32,
    pub ip_unserved: u32,
    pub closed: u32,
    /// Pairing: key answers sent, keys enrolled with the code, handshakes of a new key refused (no or a wrong
    /// `Enroll`, a wrong code, a closed window).
    pub key_answers: u32,
    pub enrolled: u32,
    pub pair_refused: u32,
}

struct Slot {
    gen: u32,
    own: u32,
    peer_index: u32,
    device: [u8; 32],
    tx: RecordTx,
    rx: RecordRx,
    peer: Peer,
    opened_ms: i64,
    last_ms: i64,
    heard: bool,
}

struct Pending {
    peer: Peer,
    index: u32,
    /// msg1 with device signature suites (outer type 7), read with `responder_read_msg1_suites`.
    suites: bool,
    since_ms: i64,
    reasm: HsReasm,
}

pub struct Node {
    slots: [Option<Slot>; SLOTS],
    pending: [Option<Pending>; PENDING],
    guard: Msg1DosGuard,
    rotated_ms: i64,
    gens: u32,
    /// The pairing window and the keys it hands out (section 8).
    pairing: Option<(Window, NodeKeys)>,
    pub stats: Stats,
}

fn sec(now_ms: i64) -> u64 {
    (now_ms.max(0) / 1000) as u64
}

impl Node {
    /// `burst` handshakes are taken without a cookie, `per_sec` more each second; past that a cookie is needed.
    pub fn new(fresh: &mut dyn Fresh, burst: u32, per_sec: u32, now_ms: i64) -> Node {
        Node {
            slots: Default::default(),
            pending: Default::default(),
            guard: Msg1DosGuard::new(fresh.cookie_key(), burst, per_sec),
            rotated_ms: now_ms,
            gens: 0,
            pairing: None,
            stats: Stats::default(),
        }
    }

    /// Open a pairing window ("Add a device"): `code` is the invite's fresh random code, `keys` the node's static
    /// public keys as the invite hashes them. A window already open is replaced.
    pub fn open_pairing(&mut self, code: [u8; CODE_LEN], keys: &NodeKeys, now_ms: i64) {
        self.pairing = Some((Window::open(code, now_ms), *keys));
    }

    /// Close the pairing window now.
    pub fn close_pairing(&mut self) {
        self.pairing = None;
    }

    /// A pairing window is open (not used, not expired, not closed by wrong codes).
    pub fn pairing_open(&self, now_ms: i64) -> bool {
        self.pairing.as_ref().is_some_and(|(w, _)| w.is_open(now_ms))
    }

    /// Revoke a device: each of its sessions gets `CLOSE` reason 1, sealed in it, and ends. The sessions ended.
    pub fn revoke(&mut self, now_ms: i64, device: &[u8; 32], send: &mut dyn FnMut(&Peer, &[u8]), ev: &mut dyn FnMut(Event)) -> u32 {
        let mut msg = [0u8; 16];
        let Ok(m) = htp_wire::control::Message::Close(CLOSE_REVOKED).encode(&mut msg) else { return 0 };
        let mut n = 0;
        while let Some(i) = self.find(|s| s.device == *device) {
            let s = self.slots[i].as_mut().unwrap();
            let mut out = [0u8; htp_rec::BODY_MAX + htp_rec::OVERHEAD];
            if let Some(k) = htp_rec::seal_tx(&mut s.tx, s.peer_index, CONTROL, &msg[..m], &mut out, now_ms) {
                send(&s.peer, &out[..k]);
            }
            self.end(i, Why::Revoked, ev);
            n += 1;
        }
        n
    }

    /// Live sessions.
    pub fn sessions(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Handshakes being reassembled.
    pub fn pending(&self) -> usize {
        self.pending.iter().flatten().count()
    }

    /// The address answers for this session go to, while it lives.
    pub fn peer_of(&self, id: SessionId) -> Option<Peer> {
        self.live(id).map(|i| self.slots[i].as_ref().unwrap().peer)
    }

    fn live(&self, id: SessionId) -> Option<usize> {
        let i = id.slot as usize;
        self.slots.get(i)?.as_ref().filter(|s| s.gen == id.gen).map(|_| i)
    }

    fn end(&mut self, i: usize, why: Why, ev: &mut dyn FnMut(Event)) {
        if let Some(mut s) = self.slots[i].take() {
            s.tx.wipe();
            s.rx.wipe();
            self.stats.closed += 1;
            ev(Event::Closed { id: SessionId { slot: i as u8, gen: s.gen }, why });
        }
    }

    /// Time passes: the cookie key rotates, stale handshakes are forgotten, quiet and old sessions end.
    pub fn tick(&mut self, now_ms: i64, fresh: &mut dyn Fresh, ev: &mut dyn FnMut(Event)) {
        if now_ms - self.rotated_ms >= COOKIE_ROTATE_MS {
            self.guard.rotate(fresh.cookie_key());
            self.rotated_ms = now_ms;
        }
        for p in self.pending.iter_mut() {
            if p.as_ref().is_some_and(|p| now_ms - p.since_ms > PENDING_MS) {
                *p = None;
            }
        }
        for i in 0..SLOTS {
            let why = match &self.slots[i] {
                Some(s) if now_ms - s.opened_ms >= LIFETIME_MS => Why::Lifetime,
                Some(s) if now_ms - s.last_ms >= QUIET_MS => Why::Quiet,
                _ => continue,
            };
            self.end(i, why, ev);
        }
    }

    /// A datagram arrived on the node's port from `from`. Answers go out through `send`.
    pub fn datagram(
        &mut self,
        now_ms: i64,
        from: Peer,
        d: &[u8],
        keys: &ResponderStatic,
        enrolled: &dyn Fn(&[u8; 32]) -> bool,
        fresh: &mut dyn Fresh,
        send: &mut dyn FnMut(&Peer, &[u8]),
        ev: &mut dyn FnMut(Event),
    ) {
        match d.first() {
            Some(&htp_hs::INIT) | Some(&htp_hs::INIT_SUITES) => self.hello(now_ms, from, d, keys, enrolled, fresh, send, ev),
            Some(&KEY_REQUEST) => {
                // only while a window is open, and never more bytes than came in (`Window::answer` checks both)
                let mut out = [0u8; htp_wire::pair::KEY_DATAGRAM];
                match self.pairing.as_ref().map(|(w, k)| w.answer(now_ms, d, k, &mut out)) {
                    Some(Ok(n)) => {
                        send(&from, &out[..n]);
                        self.stats.key_answers += 1;
                    }
                    _ => self.stats.dropped += 1,
                }
            }
            Some(&htp_rec::TRANSPORT) => self.record(now_ms, from, d, ev),
            _ => self.stats.dropped += 1,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn hello(
        &mut self,
        now_ms: i64,
        from: Peer,
        d: &[u8],
        keys: &ResponderStatic,
        enrolled: &dyn Fn(&[u8; 32]) -> bool,
        fresh: &mut dyn Fresh,
        send: &mut dyn FnMut(&Peer, &[u8]),
        ev: &mut dyn FnMut(Event),
    ) {
        let (index, cookie, chunk, suites) = match htp_hs::parse_any(d) {
            Some(Hs::Init { index, cookie, chunk }) => (index, cookie, chunk, false),
            Some(Hs::InitSuites { index, cookie, chunk }) => (index, cookie, chunk, true),
            _ => {
                self.stats.dropped += 1;
                return;
            }
        };
        let at = self
            .pending
            .iter()
            .position(|p| p.as_ref().is_some_and(|p| p.peer == from && p.index == index && p.suites == suites));
        let at = match at {
            // An admitted handshake's later datagrams need nothing more.
            Some(i) => i,
            None => {
                let Some((input, n)) = cookie_input(from.ip(), from.port, index) else {
                    self.stats.dropped += 1;
                    return;
                };
                if let Msg1Decision::SendCookie(c) = self.guard.admit(&input[..n], cookie.as_ref(), sec(now_ms)) {
                    let reply: [u8; htp_hs::HEADER + COOKIE_LEN] = htp_hs::cookie_reply(index, &c);
                    send(&from, &reply);
                    self.stats.cookies += 1;
                    return;
                }
                let free = self.pending.iter().position(|p| p.is_none()).or_else(|| {
                    // Full: the oldest handshake gives way.
                    (0..PENDING).min_by_key(|&i| self.pending[i].as_ref().map_or(i64::MIN, |p| p.since_ms))
                });
                let i = free.unwrap_or(0);
                self.pending[i] = Some(Pending { peer: from, index, suites, since_ms: now_ms, reasm: HsReasm::new() });
                i
            }
        };
        let p = self.pending[at].as_mut().unwrap();
        match p.reasm.feed(chunk) {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(()) => {
                self.pending[at] = None;
                self.stats.dropped += 1;
                return;
            }
        }
        let p = self.pending[at].take().unwrap();
        // While a pairing window is open, a key not enrolled may handshake; its payload decides below.
        let window = self.pairing_open(now_ms);
        // Suites (type 7): the device is known by `DeviceId::handle()`, its key for suite 1, SHA-256(2 ‖ key) for
        // suite 2 (P-256); everything after the handshake keys on those 32 bytes.
        let read = if p.suites {
            responder_read_msg1_suites(keys, |d: &DeviceId| enrolled(&d.handle()) || window, p.reasm.message())
                .map(|(pend, id)| (pend, Some(id)))
        } else {
            responder_read_msg1_with(keys, |k: &[u8; 32]| enrolled(k) || window, p.reasm.message()).map(|pend| (pend, None))
        };
        let Ok((pend, id)) = read else {
            self.stats.refused += 1;
            return;
        };
        let device = *pend.initiator_identity();
        // A new key: msg1's payload must enroll this very key, in the handshake's suite, with the window's code.
        let mut name = [0u8; htp_wire::pair::NAME_MAX];
        let mut name_len = None;
        if !enrolled(&device) {
            let ok = match Enroll::decode(pend.payload1.as_slice()) {
                Ok(e)
                    if match &id {
                        None => e.suite == Suite::Ed25519 && e.key == device.as_slice(),
                        Some(id) => e.suite as u8 == id.suite() as u8 && e.key == id.key(),
                    } =>
                {
                    let redeemed = self.pairing.as_mut().is_some_and(|(w, _)| w.redeem(now_ms, e.code).is_ok());
                    if redeemed {
                        name[..e.name.len()].copy_from_slice(e.name.as_bytes());
                        name_len = Some(e.name.len());
                    }
                    redeemed
                }
                _ => false,
            };
            if !ok {
                self.stats.pair_refused += 1;
                self.stats.refused += 1;
                return;
            }
        }
        let (Some(rnd), own) = (fresh.responder(), self.fresh_index(fresh)) else {
            self.stats.refused += 1;
            return;
        };
        let Some((msg2, mut session)) = responder_write_msg2(pend, &rnd, b"") else {
            self.stats.refused += 1;
            return;
        };
        // The device's msg1 sent again (its answer was lost) replaces the session it had started.
        if let Some(i) = self.find(|s| s.peer == from && s.peer_index == index && !s.heard) {
            self.slots[i] = None;
        }
        // A third session of one device replaces its least recently heard one; a full table, the quietest.
        let mine = self.slots.iter().flatten().filter(|s| s.device == device).count();
        let free = if mine >= PER_DEVICE {
            let i = self.oldest(|s| s.device == device).unwrap();
            self.end(i, Why::Replaced, ev);
            Some(i)
        } else {
            self.slots.iter().position(|s| s.is_none())
        };
        let Some(i) = free.or_else(|| {
            let i = self.oldest(|s| now_ms - s.last_ms >= QUIET_MS / 3)?;
            self.end(i, Why::Quiet, ev);
            Some(i)
        }) else {
            session.wipe();
            self.stats.refused += 1;
            return;
        };
        // Rekey is mandatory on HTP v2: an armed sender from the first record, a receiver that follows epochs.
        let mut tx = RecordTx::new(session.send.clone(), now_ms, RekeyPolicy::DEFAULT);
        tx.arm();
        let rx = session.recv.into_record_rx();
        session.wipe();
        self.gens = self.gens.wrapping_add(1);
        let gen = self.gens;
        self.slots[i] = Some(Slot {
            gen,
            own,
            peer_index: index,
            device,
            tx,
            rx,
            peer: from,
            opened_ms: now_ms,
            last_ms: now_ms,
            heard: false,
        });
        self.stats.opened += 1;
        let _ = htp_hs::chunk(htp_hs::RESPONSE, index, Some(own), msg2.as_slice(), |dg| {
            send(&from, dg);
            true
        });
        ev(Event::Opened { id: SessionId { slot: i as u8, gen }, device: &device });
        if let Some(n) = name_len {
            self.stats.enrolled += 1;
            // `Enroll::decode` took only UTF-8 text
            let name = core::str::from_utf8(&name[..n]).unwrap_or("");
            let who = id.unwrap_or_else(|| DeviceId::ed25519(&device));
            ev(Event::Enrolling { id: SessionId { slot: i as u8, gen }, device: &device, who, name });
        }
    }

    fn find(&self, f: impl Fn(&Slot) -> bool) -> Option<usize> {
        self.slots.iter().position(|s| s.as_ref().is_some_and(&f))
    }

    fn oldest(&self, f: impl Fn(&Slot) -> bool) -> Option<usize> {
        (0..SLOTS)
            .filter(|&i| self.slots[i].as_ref().is_some_and(&f))
            .min_by_key(|&i| self.slots[i].as_ref().unwrap().last_ms)
    }

    /// A new session index: random, never 0, never one in use.
    fn fresh_index(&self, fresh: &mut dyn Fresh) -> u32 {
        loop {
            let v = fresh.index();
            if v != 0 && self.find(|s| s.own == v).is_none() {
                return v;
            }
        }
    }

    fn record(&mut self, now_ms: i64, from: Peer, d: &[u8], ev: &mut dyn FnMut(Event)) {
        let Some(own) = d.get(4..8).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])) else {
            self.stats.dropped += 1;
            return;
        };
        let Some(i) = self.find(|s| s.own == own) else {
            self.stats.dropped += 1;
            return;
        };
        let mut plain = [0u8; htp_rec::BODY_MAX];
        let s = self.slots[i].as_mut().unwrap();
        let Ok((kind, n)) = htp_rec::open_rx(&mut s.rx, own, d, &mut plain, now_ms) else {
            self.stats.dropped += 1;
            return;
        };
        // Authenticated: the session is alive, and answers go where it is now.
        s.last_ms = now_ms;
        s.heard = true;
        s.peer = from;
        self.stats.records += 1;
        let (id, device) = (SessionId { slot: i as u8, gen: s.gen }, s.device);
        match kind {
            KEEPALIVE => {}
            STORAGE if n > 0 => {
                self.stats.frames += 1;
                ev(Event::Storage { id, device: &device, frame: &plain[..n] });
            }
            CONTROL => {
                if let Ok(htp_wire::control::Message::Close(_)) = htp_wire::control::Message::decode(&plain[..n]) {
                    self.end(i, Why::Close, ev);
                }
            }
            IP => self.stats.ip_unserved += 1,
            0x10..=0x1f => self.end(i, Why::Stream, ev),
            _ => self.stats.dropped += 1,
        }
    }

    /// Send one control message (section 6, already encoded) in session `id`. False if the session has ended.
    pub fn send_control(&mut self, now_ms: i64, id: SessionId, msg: &[u8], send: &mut dyn FnMut(&Peer, &[u8])) -> bool {
        let Some(i) = self.live(id) else { return false };
        let s = self.slots[i].as_mut().unwrap();
        let mut out = [0u8; htp_rec::BODY_MAX + htp_rec::OVERHEAD];
        let Some(n) = htp_rec::seal_tx(&mut s.tx, s.peer_index, CONTROL, msg, &mut out, now_ms) else { return false };
        send(&s.peer, &out[..n]);
        true
    }

    /// Send one storage frame to the device of session `id`. False if the session has ended.
    pub fn send_storage(&mut self, now_ms: i64, id: SessionId, frame: &[u8], send: &mut dyn FnMut(&Peer, &[u8])) -> bool {
        let Some(i) = self.live(id) else { return false };
        let s = self.slots[i].as_mut().unwrap();
        let mut out = [0u8; htp_rec::BODY_MAX + htp_rec::OVERHEAD];
        let Some(n) = htp_rec::seal_tx(&mut s.tx, s.peer_index, STORAGE, frame, &mut out, now_ms) else { return false };
        send(&s.peer, &out[..n]);
        true
    }
}

// ===========================================================================
// [P-htp-node]: the node's session table against an in-kernel device, on the crate's own functions.
// ===========================================================================

#[cfg(feature = "htpwire")]
pub fn selftest() -> bool {
    use crate::securechannel::{
        initiator_read_msg2, initiator_write_msg1, test_vectors, InitiatorRandomness, RecordTx, RekeyPolicy,
    };
    use boot_abi::sha256;

    struct Seeds(u32);
    impl Fresh for Seeds {
        fn responder(&mut self) -> Option<ResponderRandomness> {
            self.0 += 1;
            let a = sha256::digest(&[b'r', b'x', self.0 as u8]);
            let b = sha256::digest(&[b'r', b'm', self.0 as u8]);
            Some(ResponderRandomness::from_test_seeds(a, b))
        }
        fn index(&mut self) -> u32 {
            self.0 += 1;
            0x00c0_ff00 + self.0
        }
        fn cookie_key(&mut self) -> [u8; 32] {
            self.0 += 1;
            sha256::digest(&[b'c', self.0 as u8])
        }
    }

    // What the node said: datagrams out (to whom), and its events.
    struct Wire {
        out: [([u8; 1600], usize, Peer); 8],
        n: usize,
    }
    impl Wire {
        fn new() -> Wire {
            Wire { out: [([0; 1600], 0, Peer::v4([0; 4], 0)); 8], n: 0 }
        }
        fn push(&mut self, to: &Peer, d: &[u8]) {
            if self.n < self.out.len() && d.len() <= 1600 {
                self.out[self.n].0[..d.len()].copy_from_slice(d);
                self.out[self.n].1 = d.len();
                self.out[self.n].2 = *to;
                self.n += 1;
            }
        }
    }
    #[derive(Default)]
    struct Seen {
        opened: u32,
        frames: u32,
        last_id: Option<SessionId>,
        last_frame: [u8; 32],
        last_len: usize,
        identity_ok: bool,
        closed: [Option<Why>; 8],
        nclosed: usize,
    }

    let tv = test_vectors();
    let dev_pk: [u8; 32] = *tv.dev.pk;
    let keys = &tv.resp;
    let enrolled = |k: &[u8; 32]| *k == dev_pk;
    let nobody = |_: &[u8; 32]| false;
    let mut fresh = Seeds(0);
    // Two handshakes without a cookie, then a cookie is needed (no refill).
    let mut node = Node::new(&mut fresh, 2, 0, 1_000);
    let home = Peer::v4([192, 0, 2, 10], 40_000);
    let away = Peer::v4([198, 51, 100, 7], 51_000);
    let mut seen = Seen::default();

    // The device: one handshake from `from` with initiator index `idx`, echoing `cookie` if given. Returns the
    // device's (send, receive, the node's index) on success, and whether a cookie reply came back instead.
    struct Dev {
        tx: RecordTx,
        rx: crate::securechannel::RecordRx,
        node_index: u32,
        own: u32,
    }
    let handshake = |node: &mut Node,
                         seen: &mut Seen,
                         fresh: &mut Seeds,
                         who: &dyn Fn(&[u8; 32]) -> bool,
                         from: Peer,
                         idx: u32,
                         seed: u8,
                         cookie: Option<[u8; COOKIE_LEN]>,
                         now: i64|
     -> (Option<Dev>, Option<[u8; COOKIE_LEN]>) {
        let irand = InitiatorRandomness::from_test_seeds([seed; 32], [seed ^ 1; 32], [seed ^ 2; 32], [seed ^ 3; 32]);
        let Some((msg1, ipend)) = initiator_write_msg1(&tv.dev, &keys.public(), &irand, b"") else { return (None, None) };
        let mut wire = Wire::new();
        let mut on = |d: &[u8]| {
            node.datagram(now, from, d, keys, who, fresh, &mut |to, b| wire.push(to, b), &mut |e| match e {
                Event::Opened { id, device } => {
                    seen.opened += 1;
                    seen.identity_ok = *device == dev_pk && (id.slot as usize) < SLOTS && id.gen > 0;
                }
                Event::Closed { id, why } => {
                    seen.identity_ok &= (id.slot as usize) < SLOTS;
                    if seen.nclosed < 8 {
                        seen.closed[seen.nclosed] = Some(why);
                        seen.nclosed += 1;
                    }
                }
                Event::Storage { .. } | Event::Enrolling { .. } => {}
            });
            true
        };
        let _ = match cookie {
            Some(c) => htp_hs::chunk_cookie(idx, &c, msg1.as_slice(), &mut on),
            None => htp_hs::chunk(htp_hs::INIT, idx, None, msg1.as_slice(), &mut on),
        };
        let mut re = HsReasm::new();
        let mut node_index = 0;
        let mut got = None;
        for k in 0..wire.n {
            let (d, n, to) = (&wire.out[k].0, wire.out[k].1, wire.out[k].2);
            if to != from {
                return (None, None);
            }
            match htp_hs::parse_any(&d[..n]) {
                Some(Hs::Cookie { index, cookie }) if index == idx => return (None, Some(cookie)),
                Some(Hs::Response { index, responder, chunk }) if index == idx => {
                    node_index = responder;
                    if let Ok(Some(_)) = re.feed(chunk) {
                        got = Some(());
                    }
                }
                _ => return (None, None),
            }
        }
        if got.is_none() {
            return (None, None);
        }
        let Ok((session, _)) = initiator_read_msg2(ipend, re.message()) else { return (None, None) };
        let mut tx = RecordTx::new(session.send.clone(), now, RekeyPolicy { max_records: 4, ..RekeyPolicy::DEFAULT });
        tx.arm();
        (Some(Dev { tx, rx: session.recv.into_record_rx(), node_index, own: idx }), None)
    };

    // One record from the device; what the node said and did.
    let record = |node: &mut Node, seen: &mut Seen, fresh: &mut Seeds, dev: &mut Dev, from: Peer, kind: u8, body: &[u8], now: i64| -> Wire {
        let mut d = [0u8; 256];
        let n = htp_rec::seal_tx(&mut dev.tx, dev.node_index, kind, body, &mut d, now).unwrap_or(0);
        let mut wire = Wire::new();
        let mut store: Option<(SessionId, [u8; 32], usize)> = None;
        node.datagram(now, from, &d[..n], keys, &enrolled, fresh, &mut |to, b| wire.push(to, b), &mut |e| match e {
            Event::Storage { id, device, frame } => {
                seen.frames += 1;
                seen.identity_ok &= *device == dev_pk;
                let mut f = [0u8; 32];
                let l = frame.len().min(32);
                f[..l].copy_from_slice(&frame[..l]);
                store = Some((id, f, l));
            }
            Event::Closed { why, .. } => {
                if seen.nclosed < 8 {
                    seen.closed[seen.nclosed] = Some(why);
                    seen.nclosed += 1;
                }
            }
            Event::Opened { .. } | Event::Enrolling { .. } => {}
        });
        // The storage service's stand-in answers every frame with the frame reversed, on the session it came from.
        if let Some((id, f, l)) = store {
            seen.last_id = Some(id);
            seen.last_frame = f;
            seen.last_len = l;
            let mut back = f;
            back[..l].reverse();
            node.send_storage(now, id, &back[..l], &mut |to, b| wire.push(to, b));
        }
        wire
    };
    // The device opens what the node sent.
    let open = |dev: &mut Dev, wire: &Wire, k: usize, now: i64| -> Option<([u8; 32], usize, Peer)> {
        let (d, n, to) = (&wire.out[k].0, wire.out[k].1, wire.out[k].2);
        let mut p = [0u8; 256];
        let (kind, m) = htp_rec::open_rx(&mut dev.rx, dev.own, &d[..n], &mut p, now).ok()?;
        let mut f = [0u8; 32];
        f[..m.min(32)].copy_from_slice(&p[..m.min(32)]);
        (kind == STORAGE).then_some((f, m, to))
    };

    // (1) A opens without a cookie; a storage frame reaches the service with the device's key, the answer comes
    //     back sealed on A; ten frames across key epochs (the device rekeys every 4 records) all arrive.
    let (a, _) = handshake(&mut node, &mut seen, &mut fresh, &enrolled, home, 0x0a0a_0001, 0x31, None, 1_000);
    let Some(mut a) = a else {
        kprint!(" [P-htp-node] FAIL — the first handshake did not complete\n");
        return false;
    };
    let w = record(&mut node, &mut seen, &mut fresh, &mut a, home, STORAGE, b"hello", 1_100);
    let first = w.n == 1 && open(&mut a, &w, 0, 1_100).is_some_and(|(f, m, to)| &f[..m] == b"olleh" && to == home);
    let mut epochs = true;
    for k in 0..10u8 {
        let w = record(&mut node, &mut seen, &mut fresh, &mut a, home, STORAGE, &[b'e', k], 1_200 + k as i64);
        epochs &= w.n == 1 && open(&mut a, &w, 0, 1_200 + k as i64).is_some_and(|(f, m, _)| m == 2 && f[0] == k);
    }
    let one = seen.opened == 1 && seen.identity_ok && first && epochs && seen.frames == 11;

    // (2) B: the same device's second session (renewal); both carry frames. B roams: an authenticated record from a
    //     new address moves where B's answers go, and A is untouched.
    let (b, _) = handshake(&mut node, &mut seen, &mut fresh, &enrolled, home, 0x0a0a_0002, 0x41, None, 2_000);
    let Some(mut b) = b else {
        kprint!(" [P-htp-node] FAIL — the second handshake did not complete\n");
        return false;
    };
    let wa = record(&mut node, &mut seen, &mut fresh, &mut a, home, STORAGE, b"ab", 2_100);
    let wb = record(&mut node, &mut seen, &mut fresh, &mut b, away, STORAGE, b"cd", 2_200);
    let two = node.sessions() == 2
        && b.node_index != a.node_index
        && wa.n == 1
        && wb.n == 1
        && open(&mut b, &wb, 0, 2_200).is_some_and(|(f, m, to)| &f[..m] == b"dc" && to == away)
        && seen.last_id.is_some_and(|id| node.peer_of(id) == Some(away));

    // (3) Under load (the burst is spent): a third handshake gets a 24-byte cookie reply and nothing is kept; the
    //     retry with the cookie opens C (each of msg1's datagrams is answered: 24 B each, less than it), which replaces A (the device's least recently heard); A's records drop.
    let (pend0, cookies0) = (node.pending(), node.stats.cookies);
    let (none, ck) = handshake(&mut node, &mut seen, &mut fresh, &enrolled, home, 0x0a0a_0003, 0x51, None, 3_000);
    let cookie_first = none.is_none() && ck.is_some() && node.pending() == pend0 && node.stats.cookies > cookies0;
    let (c, _) = handshake(&mut node, &mut seen, &mut fresh, &enrolled, home, 0x0a0a_0003, 0x51, ck, 3_100);
    let Some(mut c) = c else {
        kprint!(" [P-htp-node] FAIL — the handshake with the cookie did not complete\n");
        return false;
    };
    let dropped0 = node.stats.dropped;
    let wa = record(&mut node, &mut seen, &mut fresh, &mut a, home, STORAGE, b"late", 3_200);
    let three = cookie_first
        && node.sessions() == 2
        && seen.closed[0] == Some(Why::Replaced)
        && wa.n == 0
        && node.stats.dropped == dropped0 + 1;

    // (4) CLOSE sealed inside B ends B (keys wiped, slot free); B's next record is dropped.
    let mut cbor = [0u8; 16];
    let cn = htp_wire::control::Message::Close(0).encode(&mut cbor).unwrap_or(0);
    let _ = record(&mut node, &mut seen, &mut fresh, &mut b, away, CONTROL, &cbor[..cn], 4_000);
    let dropped1 = node.stats.dropped;
    let wb = record(&mut node, &mut seen, &mut fresh, &mut b, away, STORAGE, b"x", 4_100);
    let four = cn > 0 && seen.closed[1] == Some(Why::Close) && node.sessions() == 1 && wb.n == 0 && node.stats.dropped == dropped1 + 1;

    // (5) A user device that sends on a node stream (0x13, the G19 tunnel) is closed.
    let _ = record(&mut node, &mut seen, &mut fresh, &mut c, home, 0x13, b"tunnel", 5_000);
    let five = seen.closed[2] == Some(Why::Stream) && node.sessions() == 0;

    // (6) An identity that is not enrolled gets no answer (after the cookie, still under load).
    let refused0 = node.stats.refused;
    let (_, ck) = handshake(&mut node, &mut seen, &mut fresh, &nobody, home, 0x0a0a_0006, 0x61, None, 6_000);
    let (d6, _) = handshake(&mut node, &mut seen, &mut fresh, &nobody, home, 0x0a0a_0006, 0x61, ck, 6_100);
    let six = ck.is_some() && d6.is_none() && node.stats.refused == refused0 + 1 && node.sessions() == 0;

    // (7) A session with no record for QUIET_MS ends; a cookie from before two key rotations is refused.
    let (_, ck) = handshake(&mut node, &mut seen, &mut fresh, &enrolled, home, 0x0a0a_0007, 0x71, None, 7_000);
    let (d7, _) = handshake(&mut node, &mut seen, &mut fresh, &enrolled, home, 0x0a0a_0007, 0x71, ck, 7_100);
    let opened7 = d7.is_some() && node.sessions() == 1;
    let mut evs = |e: Event| {
        if let Event::Closed { why, .. } = e {
            if seen.nclosed < 8 {
                seen.closed[seen.nclosed] = Some(why);
                seen.nclosed += 1;
            }
        }
    };
    node.tick(7_100 + QUIET_MS, &mut fresh, &mut evs);
    node.tick(7_100 + QUIET_MS + COOKIE_ROTATE_MS, &mut fresh, &mut evs);
    node.tick(7_100 + QUIET_MS + 2 * COOKIE_ROTATE_MS, &mut fresh, &mut evs);
    let quiet = seen.closed[3] == Some(Why::Quiet) && node.sessions() == 0;
    let old = node.stats.cookies;
    let (d8, ck8) = handshake(&mut node, &mut seen, &mut fresh, &enrolled, home, 0x0a0a_0007, 0x71, ck, 7_200 + QUIET_MS + 2 * COOKIE_ROTATE_MS);
    let seven = opened7 && quiet && d8.is_none() && ck8.is_some() && node.stats.cookies > old;

    // (8) A lost fragment of msg2 (Conductor #2667): the device sends msg1 again and keeps nothing of the first
    // msg2. The node answers with a new msg2 under a new node index; the session opens on it, and the first,
    // never heard, is gone (one session for the device, and a record on the new index is taken).
    let mut node8 = Node::new(&mut fresh, 8, 2, 100_000);
    let irand = InitiatorRandomness::from_test_seeds([0x81; 32], [0x82; 32], [0x83; 32], [0x84; 32]);
    let eight = match initiator_write_msg1(&tv.dev, &keys.public(), &irand, b"") {
        Some((msg1, ipend)) => {
            let idx = 0x0a0a_0008;
            let mut send_msg1 = |node: &mut Node, now: i64| {
                let mut wire = Wire::new();
                let _ = htp_hs::chunk(htp_hs::INIT, idx, None, msg1.as_slice(), &mut |d: &[u8]| {
                    node.datagram(now, home, d, keys, &enrolled, &mut fresh, &mut |to, b| wire.push(to, b), &mut |_| {});
                    true
                });
                wire
            };
            let first = send_msg1(&mut node8, 100_100);
            let index_of = |w: &Wire| (0..w.n).find_map(|k| match htp_hs::parse_any(&w.out[k].0[..w.out[k].1]) {
                Some(Hs::Response { responder, .. }) => Some(responder),
                _ => None,
            });
            // the first msg2 loses its first fragment: the device never completes it
            let lost_one = first.n >= 1 && index_of(&first).is_some();
            let again = send_msg1(&mut node8, 101_100);
            let mut re = HsReasm::new();
            let mut done = false;
            for k in 0..again.n {
                if let Some(Hs::Response { index, chunk, .. }) = htp_hs::parse_any(&again.out[k].0[..again.out[k].1]) {
                    done |= index == idx && matches!(re.feed(chunk), Ok(Some(_)));
                }
            }
            let (i1, i2) = (index_of(&first), index_of(&again));
            match (done, initiator_read_msg2(ipend, re.message())) {
                (true, Ok((session, _))) if lost_one && i1 != i2 && node8.sessions() == 1 => {
                    let mut tx = RecordTx::new(session.send.clone(), 101_200, RekeyPolicy::DEFAULT);
                    tx.arm();
                    let mut d = [0u8; 256];
                    let n = htp_rec::seal_tx(&mut tx, i2.unwrap_or(0), KEEPALIVE, b"", &mut d, 101_200).unwrap_or(0);
                    let r0 = node8.stats.records;
                    node8.datagram(101_200, home, &d[..n], keys, &enrolled, &mut fresh, &mut |_, _| {}, &mut |_| {});
                    node8.stats.records == r0 + 1
                }
                _ => false,
            }
        }
        None => false,
    };

    // (9) Suite 2, a P-256 phone (type 7, ADR 0083 amendment 1): with no window its key gets no answer; with the
    // window open, an `Enroll` for another phone's key is refused, and one for its own 33-byte key opens a session
    // reported under `DeviceId::handle()`; enrolled by that handle, it opens again without a code and a record is
    // taken; the built suite-1 handshake (type 1) still opens on the same node.
    let phone = crate::securechannel::TestP256Device::new(b"HTP2-node-row9-phone");
    let other = crate::securechannel::TestP256Device::new(b"HTP2-node-row9-other");
    let pid = phone.id();
    let ph = pid.handle();
    let npub = keys.public();
    let mut wkeys = NodeKeys { x25519: npub.x_pk(), mlkem_ek: [0; htp_wire::pair::MLKEM_EK_LEN] };
    wkeys.mlkem_ek.copy_from_slice(npub.k_ek_bytes());
    let mut node9 = Node::new(&mut fresh, 8, 2, 200_000);
    let hello9 = |node: &mut Node,
                  fresh: &mut Seeds,
                  who: &dyn Fn(&[u8; 32]) -> bool,
                  idx: u32,
                  seed: u8,
                  payload: &[u8],
                  now: i64,
                  enrolling: &mut Option<([u8; 32], DeviceId)>|
     -> Option<(RecordTx, u32)> {
        let irand = InitiatorRandomness::from_test_seeds([seed; 32], [seed ^ 1; 32], [seed ^ 2; 32], [seed ^ 3; 32]);
        let m = crate::securechannel::initiator_begin_msg1(&pid, &npub, &irand)?;
        let sig = phone.sign(m.to_sign());
        let (msg1, ipend) = m.finish(&sig, payload)?;
        let mut wire = Wire::new();
        let mut opened_as = None;
        let _ = htp_hs::chunk_suites(idx, None, msg1.as_slice(), |d: &[u8]| {
            node.datagram(now, home, d, keys, who, fresh, &mut |to, b| wire.push(to, b), &mut |e| match e {
                Event::Opened { device, .. } => opened_as = Some(*device),
                Event::Enrolling { device, who, .. } => *enrolling = Some((*device, who)),
                _ => {}
            });
            true
        });
        let mut re = HsReasm::new();
        let mut node_index = None;
        for k in 0..wire.n {
            if let Some(Hs::Response { index, responder, chunk }) = htp_hs::parse_any(&wire.out[k].0[..wire.out[k].1]) {
                if index == idx && matches!(re.feed(chunk), Ok(Some(_))) {
                    node_index = Some(responder);
                }
            }
        }
        let (session, _) = initiator_read_msg2(ipend, re.message()).ok()?;
        if opened_as != Some(ph) {
            return None;
        }
        let mut tx = RecordTx::new(session.send.clone(), now, RekeyPolicy::DEFAULT);
        tx.arm();
        Some((tx, node_index?))
    };
    let code9 = [0x9c; CODE_LEN];
    let enroll = |key: &[u8], out: &mut [u8]| Enroll { code: &code9, suite: Suite::P256, key, name: "phone" }.encode(out).unwrap_or(0);
    let (mut own_pl, mut other_pl) = ([0u8; 128], [0u8; 128]);
    let own_n = enroll(pid.key(), &mut own_pl);
    let other_n = enroll(other.id().key(), &mut other_pl);
    let mut enr = None;
    let no_window = hello9(&mut node9, &mut fresh, &nobody, 0x0a0a_0901, 0x91, &own_pl[..own_n], 200_100, &mut enr).is_none()
        && node9.sessions() == 0;
    node9.open_pairing(code9, &wkeys, 200_200);
    let pr0 = node9.stats.pair_refused;
    let wrong_key = hello9(&mut node9, &mut fresh, &nobody, 0x0a0a_0902, 0x92, &other_pl[..other_n], 200_300, &mut enr).is_none()
        && node9.stats.pair_refused == pr0 + 1;
    let first = hello9(&mut node9, &mut fresh, &nobody, 0x0a0a_0903, 0x93, &own_pl[..own_n], 200_400, &mut enr);
    let paired = first.is_some()
        && enr == Some((ph, pid))
        && node9.stats.enrolled == 1;
    // The same type-7 msg1 again (its msg2 lost: the device resends it unchanged, Conductor #2712). The key is held
    // pending by then (htpstor's store), so it is known: a new msg2 under a new node index, no second enrollment.
    let pending = |k: &[u8; 32]| *k == ph;
    let repeat = hello9(&mut node9, &mut fresh, &pending, 0x0a0a_0903, 0x93, &own_pl[..own_n], 200_420, &mut enr);
    let resent = matches!((&first, &repeat), (Some((_, a)), Some((_, b))) if a != b) && node9.stats.enrolled == 1;
    // The pairing is kept (htppaired.rs): its record goes to the owner journal; a reboot forgets the RAM table;
    // replay brings it back, and the node's `enrolled` is the replayed table.
    let kept = {
        let mut disk = crate::ownerjournal::MemDisk::new();
        let srk = [0x99u8; 32];
        let wrote = crate::htppaired::set_record(&pid, "phone")
            .is_some_and(|r| crate::ownerjournal::Journal::new(0, 8, &srk).append(&mut disk, r).is_ok())
            && crate::htppaired::known(&ph);
        crate::htppaired::journal_reset();
        let forgot = !crate::htppaired::known(&ph);
        let rp = crate::ownerjournal::Journal::new(0, 8, &srk).replay(&disk);
        wrote && forgot && rp.records == 1 && !rp.damaged && crate::htppaired::get(&ph).is_some_and(|p| p.id == pid && p.name() == "phone")
    };
    let by_handle = |k: &[u8; 32]| crate::htppaired::known(k);
    let r0 = node9.stats.records;
    let again = match hello9(&mut node9, &mut fresh, &by_handle, 0x0a0a_0904, 0x94, b"", 200_500, &mut enr) {
        Some((mut tx, ni)) => {
            let mut d = [0u8; 256];
            let n = htp_rec::seal_tx(&mut tx, ni, KEEPALIVE, b"", &mut d, 200_600).unwrap_or(0);
            node9.datagram(200_600, home, &d[..n], keys, &by_handle, &mut fresh, &mut |_, _| {}, &mut |_| {});
            node9.stats.records == r0 + 1
        }
        None => false,
    };
    let (v1, _) = handshake(&mut node9, &mut seen, &mut fresh, &enrolled, away, 0x0a0a_0905, 0x95, None, 200_700);
    crate::htppaired::journal_reset();
    let nine = no_window && wrong_key && paired && resent && kept && again && v1.is_some();

    // (10) The paired devices in the owner journal (htppaired.rs): rename, replay, revoke, compaction, bad records, bound.
    let (ten, ten_epoch) = crate::ownerjournal::paired_selftest();
    // (11) The node's static keys (htpkeys.rs, operator 2026-12-21: random, sealed under the SRK, new on reset/rotation).
    let (eleven, eleven_epoch) = crate::ownerjournal::node_keys_selftest();

    let all = one && two && three && four && five && six && seven && eight && nine && ten && eleven;
    let y = |b: bool| if b { "ok" } else { "FAIL" };
    kprint!(
        " [P-htp-node] {} — the node's HTP v2 session table for user devices (bench, htpwire): (1) handshake -> storage frame with the proved key -> answer sealed on its session, 10 frames across device key epochs={} (2) the same device's second session beside the first, roaming moves its answers={} (3) under load a 24 B cookie reply and nothing kept, the retry opens; a third session replaces the least recently heard={} (4) CLOSE inside a session ends it, its next record drops={} (5) a node stream from a user device closes it={} (6) an unenrolled key gets no answer={} (7) quiet timeout; a cookie two rotations old is refused={} (8) a msg2 fragment lost, msg1 sent again: a new msg2 under a new node index opens the session, the first one gone={} (9) suite 2 (P-256, type 7): no window no answer, another key's Enroll refused, its own enrolls under the handle, the same type-7 msg1 sent again gets a new msg2 under a new node index (no second enrollment), kept in the owner journal, a reboot forgets it, replay brings it back, and it opens by the replayed table without a code and a record is taken, suite 1 beside it={} (10) paired devices in the owner journal: rename (latest wins), replay by handle, revoke, carried through compaction (epoch {}), a key not of its suite skipped, the 17th refused={} (11) the node's static keys: a dead entropy source gives none and writes nothing; made once and kept; the reboot gives the same keys and makes none; another SRK or a changed bit does not open them; a rotation gives new keys the replay keeps; carried through compaction (epoch {}); after a factory wipe the next start makes new ones={} | opened={} refused={} cookies={} records={} dropped={} frames={}\n",
        if all { "PASS" } else { "FAIL" },
        y(one), y(two), y(three), y(four), y(five), y(six), y(seven), y(eight), y(nine), ten_epoch, y(ten), eleven_epoch, y(eleven),
        node.stats.opened, node.stats.refused, node.stats.cookies, node.stats.records, node.stats.dropped, node.stats.frames
    );
    all
}
