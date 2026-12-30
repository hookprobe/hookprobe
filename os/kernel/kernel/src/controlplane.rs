// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! M4.5 control-plane INITIATOR — the on-device half of the full PQ-hybrid Noise handshake,
//! carried over a SMOLTCP-FREE, hand-framed UDP transport that rides the sensor's SINGLE GEM
//! drain (RX tee) + single `gem::tx_frame` path (the Linux-`macb` single-ring-owner discipline,
//! metal-proven 2026-09-08). There is NO persistent smoltcp socket: `InitiatorPending`/`Session`
//! own every field by value, so the handshake state lives in plain struct fields with zero
//! no_std self-referential-lifetime hazard.
//!
//! Flow (os-architect design 2026-09-08): `tick` (from the heartbeat) starts the handshake when
//! the link is up — `initiator_write_msg1` → the ~2480 B msg1 is chunked (`hs_chunk`) into
//! BROADCAST UDP datagrams (dst ff.. / 255.255.255.255:7654 — avoids ARP; the responder replies
//! unicast to our MAC, caught by `is_for_heqk`), pre-built into an egress buffer that is the
//! RETRANSMIT source (re-emitting the SAME bytes — rebuilding msg1 would orphan the ephemerals).
//! `poll_egress` hands one datagram per call to the drain loop's TX. `ingress` (teed from the
//! drain) reassembles the msg2 datagrams (`HsReasm`) and completes with `initiator_read_msg2` →
//! a live `Session`. Bounded attempts → `Failed` (air-gap: no responder ⇒ sensor unaffected).
#![cfg(feature = "securechannel")]

use crate::netsvc::{build_hs_datagram, is_for_heqk, udp_payload_for_port};
use crate::securechannel::{
    hs_chunk, initiator_try_msg2, initiator_write_msg1, HsReasm, InitiatorPending,
    InitiatorRandomness, ResponderPub, Session, HS_MAX_CHUNKS,
};
use ed25519_compact::KeyPair;

/// The control-plane UDP port (device ⟷ MSSP).
pub const HS_PORT: u16 = 7654;
/// Max on-wire datagram = eth(14)+ip(20)+udp(8)+[chunk-hdr(4)+chunk(≤1024)], plus HTP v2's header in the bench build.
const DGRAM_CAP: usize = 14 + 20 + 8 + 4 + 1024 + HTP_EXTRA;
#[cfg(feature = "htpframe")]
const HTP_EXTRA: usize = crate::securechannel::htp_hs::EXTRA;
#[cfg(not(feature = "htpframe"))]
const HTP_EXTRA: usize = 0;
/// Retransmit interval + attempt cap (bounded — the air-gap invariant as code). The interval doubles per attempt
/// (0.5 / 1 / 2 / 4 s, 7.5 s budget): a fixed 500 ms re-sent msg1 before a slow path's msg2 could arrive, and a PoP
/// that answers every copy with a NEW session leaves the device on the first, already-replaced sid (S1 F-S1-1).
const RETX_MS: i64 = 500;
const MAX_ATTEMPTS: u8 = 4;
/// At most this many msg2 candidates are opened a second (about 1 % of a core).
const TRIES_PER_S: u8 = 32;

/// How long to wait for msg2 after sending msg1 for the `attempts`-th time (1-based).
fn retx_after(attempts: u8) -> i64 {
    RETX_MS << (attempts.saturating_sub(1).min(5) as u32)
}
/// A transport session lives at most this long, then the device re-handshakes with FRESH ephemerals
/// (X25519 + ML-KEM from the TRNG) — post-compromise healing + forward secrecy for long uptimes (BOI
/// review Q1 M2: a key used to live until reboot). Counter-based too: well before the 2^64 nonce wall.
pub const SESSION_MAX_MS: i64 = 24 * 3600 * 1000;
pub const SESSION_MAX_RECORDS: u64 = 1 << 32;
/// A failed handshake (no responder in budget) is retried with capped exponential backoff — it used to
/// stay Failed until reboot, so an MSSP outage at boot left the device air-gapped for its whole uptime.
const RETRY_BASE_MS: i64 = 30_000;
const RETRY_MAX_MS: i64 = 3_600_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CpState {
    Idle,
    SentMsg1,
    Established,
    Failed,
}

/// The on-device control-plane handshake initiator. All fields owned by value (no borrows).
pub struct ControlPlane {
    state: CpState,
    pending: Option<InitiatorPending>,
    reasm: HsReasm,
    session: Option<Session>,
    resp_pub: ResponderPub,
    dev_kp: KeyPair,
    our_mac: [u8; 6],
    our_ip: [u8; 4],
    device_fp: [u8; 32],
    // Precomputed msg1 datagrams — the RETRANSMIT buffer (never rebuilt while pending).
    egress: [[u8; DGRAM_CAP]; HS_MAX_CHUNKS],
    egress_len: [u16; HS_MAX_CHUNKS],
    egress_n: u8,
    egress_cursor: u8,
    attempts: u8,
    last_tx_ms: i64,
    /// for-heqk UDP:7654 frames ingested (heartbeat diagnostic).
    pub seen: u32,
    /// Answers opened in this second: (second, count) — `TRIES_PER_S`.
    tries: (i64, u8),
    /// This attempt got at least one answer that was not the responder's.
    forged: bool,
    /// The tenant the MSSP assigned in msg2's payload (LE u64) — authenticated by the handshake,
    /// so the device never hard-codes it. `None` until Established (or if msg2 carried none).
    tenant: Option<u64>,
    /// The responder's L2/L3 address, learned from the msg2 datagrams — exports go UNICAST to
    /// it rather than broadcast across the LAN.
    peer_mac: [u8; 6],
    peer_ip: [u8; 4],
    established_at_ms: i64,
    next_try_ms: i64,
    fails: u32,
    /// completed sessions retired by the lifetime / record-count rekey
    pub rekeys: u32,
    /// ADR 0069 (G19): the durable msg1 counter source. Some = msg1's payload is `fp ‖ ctr` (LE u64), the counter
    /// persisted before the msg1 is built; None (MSSP enrollment, QEMU) = the payload is `fp` alone.
    msg1_ctr: Option<fn() -> Option<u64>>,
    /// the counter in the msg1 now in flight (0 = none / the old payload)
    pub last_ctr: u64,
    /// HTP v2 (ADR 0083), BENCH: the handshake's datagrams go under the outer header (`securechannel::htp_hs`).
    /// Off unless `set_htp(true)`: the built channel's framing is the default in every build.
    #[cfg(feature = "htpframe")]
    htp: bool,
    /// our index of the handshake in flight or the session (never 0), and the responder's once msg2 came
    #[cfg(feature = "htpframe")]
    htp_own: u32,
    #[cfg(feature = "htpframe")]
    htp_peer: Option<u32>,
}

impl ControlPlane {
    pub fn new(resp_pub: ResponderPub, dev_kp: KeyPair, our_mac: [u8; 6], our_ip: [u8; 4]) -> Self {
        let device_fp = boot_abi::sha256::digest(&dev_kp.pk[..]);
        ControlPlane {
            state: CpState::Idle,
            pending: None,
            reasm: HsReasm::new(),
            session: None,
            resp_pub,
            dev_kp,
            our_mac,
            our_ip,
            device_fp,
            egress: [[0u8; DGRAM_CAP]; HS_MAX_CHUNKS],
            egress_len: [0u16; HS_MAX_CHUNKS],
            egress_n: 0,
            egress_cursor: 0,
            attempts: 0,
            last_tx_ms: 0,
            seen: 0,
            tries: (0, 0),
            forged: false,
            tenant: None,
            peer_mac: [0xff; 6],
            peer_ip: [255, 255, 255, 255],
            established_at_ms: 0,
            next_try_ms: 0,
            fails: 0,
            rekeys: 0,
            msg1_ctr: None,
            last_ctr: 0,
            #[cfg(feature = "htpframe")]
            htp: false,
            #[cfg(feature = "htpframe")]
            htp_own: 0,
            #[cfg(feature = "htpframe")]
            htp_peer: None,
        }
    }

    /// ADR 0069: carry a durable, strictly increasing counter in every new msg1 (`fp ‖ ctr`). `next` persists the
    /// counter before returning it; None = not durable, and no msg1 is sent this attempt.
    pub fn set_msg1_counter(&mut self, next: fn() -> Option<u64>) {
        self.msg1_ctr = Some(next);
    }

    /// G19: send the handshake UNICAST to `ip` through the next hop `mac` (the WAN gateway) instead of a LAN
    /// broadcast. Takes effect at the next msg1.
    pub fn set_unicast(&mut self, mac: [u8; 6], ip: [u8; 4]) {
        self.peer_mac = mac;
        self.peer_ip = ip;
    }

    /// G19: hand the established transport session to the tunnel (the control plane keeps no copy).
    /// BENCH (ADR 0083): from the next handshake on, its datagrams go under HTP v2's outer header.
    #[cfg(feature = "htpframe")]
    pub fn set_htp(&mut self, on: bool) {
        self.htp = on;
    }
    /// (our index, the responder's) of the established session, when it was made under HTP v2's header.
    #[cfg(feature = "htpframe")]
    pub fn htp_indices(&self) -> Option<(u32, u32)> {
        (self.htp && self.state == CpState::Established).then_some(()).and(self.htp_peer).map(|p| (self.htp_own, p))
    }
    pub fn take_session(&mut self) -> Option<Session> {
        self.session.take()
    }

    /// G19: start over — a fresh handshake (fresh ephemerals) at the next tick (re-handshake on silence / 24 h).
    pub fn restart(&mut self, now_ms: i64) {
        if let Some(mut s) = self.session.take() {
            s.wipe();
        }
        self.pending = None;
        self.state = CpState::Idle;
        self.next_try_ms = now_ms;
    }

    /// The MSSP-assigned tenant (from the authenticated msg2 payload), once Established.
    pub fn tenant(&self) -> Option<u64> {
        self.tenant
    }

    /// The responder's (MAC, IPv4), learned from msg2 — the unicast export destination.
    pub fn peer(&self) -> ([u8; 6], [u8; 4]) {
        (self.peer_mac, self.peer_ip)
    }

    /// The provisioned MSSP's X25519 static public key (recorded in the device's `Enrollment`).
    pub fn resp_x_pk(&self) -> [u8; 32] {
        self.resp_pub.x_pk()
    }

    /// Our own (MAC, IPv4) on the control-plane link.
    pub fn local(&self) -> ([u8; 6], [u8; 4]) {
        (self.our_mac, self.our_ip)
    }

    pub fn state(&self) -> CpState {
        self.state
    }
    pub fn established(&self) -> bool {
        self.state == CpState::Established
    }
    /// Mutable access to the completed transport (for the reach-policy fetch).
    pub fn session_mut(&mut self) -> Option<&mut Session> {
        self.session.as_mut()
    }

    /// This device's fingerprint (`sha256(dev.pk)`) — the C14 binding the reach policy is signed
    /// for. The segmentation-arming path builds an `Enrollment` around it.
    pub fn device_fp(&self) -> [u8; 32] {
        self.device_fp
    }

    /// Is this frame for the control plane (for-heqk AND UDP:7654)?
    pub fn wants(&self, frame: &[u8]) -> bool {
        is_for_heqk(frame, self.our_mac, self.our_ip) && udp_payload_for_port(frame, HS_PORT).is_some()
    }

    /// Build msg1 + pre-chunk it into the egress datagram buffer, and move to SentMsg1. The drawn
    /// ephemerals survive inside `self.pending` across the msg1→msg2 gap (owned, no lifetime).
    fn start(&mut self, rnd: &InitiatorRandomness) -> bool {
        let mut payload = [0u8; 40];
        payload[..32].copy_from_slice(&self.device_fp);
        let plen = match self.msg1_ctr {
            Some(next) => match next() {
                Some(c) => {
                    payload[32..].copy_from_slice(&c.to_le_bytes());
                    self.last_ctr = c;
                    40
                }
                None => return false, // not durable: send nothing (the caller backs off)
            },
            None => 32,
        };
        let (msg1, ipend) = match initiator_write_msg1(&self.dev_kp, &self.resp_pub, rnd, &payload[..plen]) {
            Some(x) => x,
            None => return false,
        };
        let (mac, ip) = (self.our_mac, self.our_ip);
        // broadcast on the local segment (MSSP enrollment), or unicast via a next hop (G19 super-PoP: set_unicast)
        let (dst_mac, dst_ip) = (self.peer_mac, self.peer_ip);
        self.egress_n = 0;
        #[cfg(feature = "htpframe")]
        {
            // a fresh index for every handshake, from the msg1 itself (its ephemerals are fresh); never 0
            let h = boot_abi::sha256::digest(msg1.as_slice());
            self.htp_own = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) | 1;
            self.htp_peer = None;
        }
        #[cfg(feature = "htpframe")]
        let (htp, own) = (self.htp, self.htp_own);
        #[cfg(not(feature = "htpframe"))]
        let htp = false;
        let chunks = |emit: &mut dyn FnMut(&[u8]) -> bool| {
            #[cfg(feature = "htpframe")]
            if htp {
                return crate::securechannel::htp_hs::chunk(crate::securechannel::htp_hs::INIT, own, None, msg1.as_slice(), emit);
            }
            let _ = htp;
            hs_chunk(msg1.as_slice(), emit)
        };
        let ok = chunks(&mut |framed| {
            let i = self.egress_n as usize;
            if i >= HS_MAX_CHUNKS {
                return false;
            }
            let n = build_hs_datagram(mac, ip, dst_mac, dst_ip, HS_PORT, framed, &mut self.egress[i]);
            self.egress_len[i] = n as u16;
            self.egress_n += 1;
            true
        });
        if !ok {
            return false;
        }
        self.pending = Some(ipend);
        self.reasm.reset();
        self.egress_cursor = 0;
        self.state = CpState::SentMsg1;
        true
    }

    /// Every failure path: Failed + capped exponential backoff (30 s, 60 s, ... 1 h) before the next attempt.
    fn fail(&mut self, now_ms: i64) {
        self.pending = None;
        self.state = CpState::Failed;
        // an attempt that ended under forged answers says nothing about the responder: the wait stays at 2 min or less, so
        // the device is back soon after such an attack ends
        self.fails = if self.forged { self.fails.saturating_add(1).min(3) } else { self.fails.saturating_add(1) };
        self.forged = false;
        let back = RETRY_BASE_MS.saturating_mul(1i64 << (self.fails.min(8) - 1)).min(RETRY_MAX_MS);
        self.next_try_ms = now_ms + back;
    }

    /// Heartbeat driver: start a handshake when the link is up (fresh ephemerals from `fresh` — called ONLY
    /// when a new msg1 is built, never for a retransmit); bounded retransmit of msg1; retry a failed
    /// handshake with backoff; retire an Established session after SESSION_MAX_MS / SESSION_MAX_RECORDS.
    pub fn tick(&mut self, now_ms: i64, link_up: bool, fresh: &mut dyn FnMut() -> Option<InitiatorRandomness>) {
        match self.state {
            CpState::Idle => {
                if link_up && now_ms >= self.next_try_ms {
                    match fresh() {
                        Some(rnd) if self.start(&rnd) => {
                            self.attempts = 1;
                            self.last_tx_ms = now_ms;
                        }
                        _ => self.next_try_ms = now_ms + RETRY_BASE_MS, // no entropy / build failed: try later
                    }
                }
            }
            CpState::Failed => {
                if now_ms >= self.next_try_ms {
                    self.pending = None;
                    self.state = CpState::Idle;
                }
            }
            CpState::Established => {
                let used = self.session.as_ref().map_or(0, |s| s.send.counter().max(s.recv.counter()));
                if now_ms - self.established_at_ms >= SESSION_MAX_MS || used >= SESSION_MAX_RECORDS {
                    if let Some(mut s) = self.session.take() {
                        s.wipe();
                    }
                    self.rekeys += 1;
                    self.state = CpState::Idle;
                    self.next_try_ms = now_ms;
                }
            }
            CpState::SentMsg1 => {
                if now_ms - self.last_tx_ms >= retx_after(self.attempts) {
                    if self.attempts >= MAX_ATTEMPTS {
                        // no responder in budget (air-gap: the sensor is unaffected) — back off, then retry
                        self.fail(now_ms);
                    } else {
                        // Retransmit the SAME datagrams (never rebuild msg1 — that orphans pending).
                        self.egress_cursor = 0;
                        self.attempts += 1;
                        self.last_tx_ms = now_ms;
                    }
                }
            }
            _ => {}
        }
    }

    /// Return the next un-sent msg1 datagram (the drain loop TXes it via gem::tx_frame).
    pub fn poll_egress(&mut self) -> Option<([u8; DGRAM_CAP], usize)> {
        if self.state != CpState::SentMsg1 || self.egress_cursor >= self.egress_n {
            return None;
        }
        let i = self.egress_cursor as usize;
        self.egress_cursor += 1;
        Some((self.egress[i], self.egress_len[i] as usize))
    }

    /// Feed one teed frame. On a complete msg2 → `initiator_read_msg2` → Established (live Session).
    pub fn ingress(&mut self, frame: &[u8], now_ms: i64) {
        if self.state != CpState::SentMsg1 {
            return;
        }
        let payload = match udp_payload_for_port(frame, HS_PORT) {
            Some(p) => p,
            None => return,
        };
        self.seen += 1;
        #[cfg(feature = "htpframe")]
        let payload = if self.htp {
            // only a response for OUR index; every fragment must name the same responder index
            match crate::securechannel::htp_hs::parse(payload) {
                Some((crate::securechannel::htp_hs::RESPONSE, index, Some(resp), framed)) if index == self.htp_own => {
                    // fragments of one msg2 name one responder index; another index starts another msg2
                    if self.htp_peer.is_some_and(|p| p != resp) {
                        self.reasm.reset();
                    }
                    self.htp_peer = Some(resp);
                    framed
                }
                _ => return,
            }
        } else {
            payload
        };
        // a datagram that does not fit the message being assembled may be the genuine one after a forged one: it starts
        // a message of its own
        let mut fed = self.reasm.feed(payload);
        if fed.is_err() {
            self.reasm.reset();
            fed = self.reasm.feed(payload);
        }
        match fed {
            Ok(Some(_len)) => {
                // opening an answer costs an X25519 and an ML-KEM operation, and anyone can send one
                if self.tries.0 != now_ms / 1000 {
                    self.tries = (now_ms / 1000, 0);
                }
                if self.tries.1 >= TRIES_PER_S {
                    self.reasm.reset();
                    return;
                }
                self.tries.1 += 1;
                let Some(ipend) = self.pending.as_ref() else {
                    self.fail(now_ms);
                    return;
                };
                match initiator_try_msg2(ipend, self.reasm.message()) {
                    Ok((session, p2)) => {
                        self.pending = None;
                        let p2 = p2.as_slice();
                        if p2.len() == 8 {
                            let mut t = [0u8; 8];
                            t.copy_from_slice(p2);
                            self.tenant = Some(u64::from_le_bytes(t));
                        }
                        if frame.len() >= 30 {
                            self.peer_mac.copy_from_slice(&frame[6..12]);
                            self.peer_ip.copy_from_slice(&frame[26..30]);
                        }
                        if let Some(mut old) = self.session.replace(session) {
                            old.wipe();
                        }
                        self.state = CpState::Established;
                        self.established_at_ms = now_ms;
                        self.fails = 0;
                    }
                    // Not the responder's answer (anyone can send these datagrams): drop it and keep waiting for the
                    // genuine one. The retransmit budget still ends the attempt and backs off.
                    Err(_) => {
                        self.forged = true;
                        self.reasm.reset();
                    }
                }
            }
            Ok(None) => {} // more datagrams expected
            Err(()) => self.reasm.reset(), // malformed framing — drop + wait for a clean msg2
        }
    }
}

/// ONE-SHOT: dump the DEV-provisioning MSSP public blob (x_pk ‖ k_ek = 1216 B) as hex, so it can
/// be baked into the device image (`include_bytes!`) byte-identically to what the kernel's ml-kem
/// emits. The host MSSP-sim regenerates the private half from the SAME seeds. Dev/test only.
#[cfg(feature = "securechannel-selftest")]
#[allow(dead_code)]
pub fn dump_provisioned_blob() {
    use boot_abi::sha256;
    let resp = crate::securechannel::ResponderStatic::from_seeds(
        &sha256::digest(b"HEQK-DEV-PROV-mssp-x25519"),
        &sha256::digest(b"HEQK-DEV-PROV-mssp-mlkem-d"),
        &sha256::digest(b"HEQK-DEV-PROV-mssp-mlkem-z"),
    );
    let p = resp.public();
    arch_aarch64::_print(format_args!("[PROVBLOB-BEGIN]"));
    for b in p.x_pk().iter() {
        arch_aarch64::_print(format_args!("{:02x}", b));
    }
    for b in p.k_ek_bytes().iter() {
        arch_aarch64::_print(format_args!("{:02x}", b));
    }
    arch_aarch64::_print(format_args!("[PROVBLOB-END]\n"));
}

/// The [P19-controlplane] QEMU gate: drive the `ControlPlane` INITIATOR through a FULL PQ-hybrid
/// handshake against an IN-KERNEL responder over the exact hand-framed UDP + chunk transport it
/// runs on metal (msg1 chunked into datagrams → responder reassembles + answers msg2 → datagrams
/// → `ingress` reassembles → live Session). Asserts the crossed transport keys match + the state
/// machine reaches Established. Deterministic (test vectors); no smoltcp, no hardware.
#[cfg(feature = "securechannel-selftest")]
pub fn cp_selftest() {
    use crate::securechannel::{responder_read_msg1, responder_write_msg2};
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }
    let yn = |b: bool| if b { "PASS" } else { "FAIL" };

    let tv = crate::securechannel::test_vectors();
    let resp_pub = tv.resp.public();
    let dev_pk = tv.dev.pk; // needed by the responder to authenticate the device
    let cp_mac = [0x02u8, 0, 0, 0, 0, 0x02];
    let resp_mac = [0x02u8, 0, 0, 0, 0, 0x03];
    let mut cp = ControlPlane::new(resp_pub, tv.dev, cp_mac, [10, 200, 0, 2]);

    // (1) start → msg1 chunked into egress datagrams. (`fresh` hands out the test randomness once.)
    let mut first = Some(tv.irand);
    cp.tick(0, true, &mut || first.take());
    let started = cp.state() == CpState::SentMsg1;

    // (2) drain cp's msg1 datagrams → the responder reassembles the ~2480 B msg1.
    let mut r_reasm = HsReasm::new();
    let mut msg1_dgrams = 0u32;
    let mut msg1_complete = false;
    while let Some((dg, n)) = cp.poll_egress() {
        msg1_dgrams += 1;
        if let Some(framed) = udp_payload_for_port(&dg[..n], HS_PORT) {
            if let Ok(Some(_)) = r_reasm.feed(framed) {
                msg1_complete = true;
            }
        }
    }

    // (2b) datagrams anyone can send (an empty one, a whole msg2 of zeros) leave the pending handshake in place:
    //      still waiting, no backoff, and the genuine msg2 below completes it.
    let mut forged = |framed: &[u8]| {
        let mut dg = [0u8; DGRAM_CAP];
        let n = build_hs_datagram(resp_mac, [10, 200, 0, 1], cp_mac, [10, 200, 0, 2], HS_PORT, framed, &mut dg);
        cp.ingress(&dg[..n], 1);
        true
    };
    forged(&[0; 4]);
    hs_chunk(&[0u8; 1200], &mut forged);
    let forged_ignored = cp.state() == CpState::SentMsg1 && cp.pending.is_some() && cp.fails == 0;

    // (3) responder authenticates the device + writes msg2.
    let msg2_ok = if msg1_complete {
        match responder_read_msg1(&tv.resp, &dev_pk, r_reasm.message()) {
            Ok(rpend) => match responder_write_msg2(rpend, &tv.rrand, &0x5445_4E41u64.to_le_bytes()) {
                Some((msg2, rsession)) => {
                    // (4) chunk msg2 into UNICAST-to-cp datagrams → cp.ingress reassembles.
                    hs_chunk(msg2.as_slice(), |framed| {
                        let mut dg = [0u8; DGRAM_CAP];
                        let n = build_hs_datagram(resp_mac, [10, 200, 0, 1], cp_mac, [10, 200, 0, 2], HS_PORT, framed, &mut dg);
                        cp.ingress(&dg[..n], 1);
                        true
                    });
                    // (5) Established + crossed keys match the responder's.
                    let established = cp.established();
                    let keys = match cp.session_mut() {
                        Some(s) => {
                            s.send.key_for_test() == rsession.recv.key_for_test()
                                && s.recv.key_for_test() == rsession.send.key_for_test()
                        }
                        None => false,
                    };
                    // (6) the MSSP-assigned tenant (msg2 payload) + the responder's address were
                    //     learned from the authenticated handshake (unicast export destination).
                    let learned = cp.tenant() == Some(0x5445_4E41) && cp.peer() == (resp_mac, [10, 200, 0, 1]);
                    (established, keys && learned)
                }
                None => (false, false),
            },
            Err(_) => (false, false),
        }
    } else {
        (false, false)
    };

    // (7) REKEY: the session is retired at SESSION_MAX_MS (key wiped) and a SECOND handshake runs with FRESH
    //     ephemerals, giving different transport keys. (8) BACKOFF: an unanswered handshake fails, waits,
    //     and is retried — it used to stay Failed until reboot.
    let k1 = cp.session_mut().map(|s| s.send.key_for_test());
    let t_day = SESSION_MAX_MS + 1;
    cp.tick(t_day, true, &mut || None); // retire: Established -> Idle (no new msg1 in this tick)
    let retired = cp.state() == CpState::Idle && cp.session_mut().is_none() && cp.rekeys == 1;
    let irand2 = crate::securechannel::InitiatorRandomness::from_test_seeds(
        boot_abi::sha256::digest(b"HEQK-rekey-eph-x25519"),
        boot_abi::sha256::digest(b"HEQK-rekey-eph-mlkem-d"),
        boot_abi::sha256::digest(b"HEQK-rekey-eph-mlkem-z"),
        boot_abi::sha256::digest(b"HEQK-rekey-encaps-es-m"),
    );
    let mut second = Some(irand2);
    cp.tick(t_day, true, &mut || second.take());
    let mut r2 = HsReasm::new();
    let mut m1 = false;
    while let Some((dg, n)) = cp.poll_egress() {
        if let Some(framed) = udp_payload_for_port(&dg[..n], HS_PORT) {
            if let Ok(Some(_)) = r2.feed(framed) {
                m1 = true;
            }
        }
    }
    let mut rekeyed = false;
    if m1 {
        if let Ok(rpend) = responder_read_msg1(&tv.resp, &dev_pk, r2.message()) {
            if let Some((msg2, rs)) = responder_write_msg2(rpend, &tv.rrand, &0x5445_4E41u64.to_le_bytes()) {
                hs_chunk(msg2.as_slice(), |framed| {
                    let mut dg = [0u8; DGRAM_CAP];
                    let n = build_hs_datagram(resp_mac, [10, 200, 0, 1], cp_mac, [10, 200, 0, 2], HS_PORT, framed, &mut dg);
                    cp.ingress(&dg[..n], t_day + 10);
                    true
                });
                rekeyed = cp.established()
                    && cp.session_mut().map_or(false, |s| Some(s.send.key_for_test()) != k1 && s.send.key_for_test() == rs.recv.key_for_test());
            }
        }
    }
    // backoff: a third handshake nobody answers -> Failed after MAX_ATTEMPTS, no retry before 30 s, retry after
    let t3 = t_day + 2 * SESSION_MAX_MS;
    cp.tick(t3, true, &mut || None); // retire session 2
    let mut third = Some(crate::securechannel::InitiatorRandomness::from_test_seeds(
        boot_abi::sha256::digest(b"HEQK-b-x"), boot_abi::sha256::digest(b"HEQK-b-d"),
        boot_abi::sha256::digest(b"HEQK-b-z"), boot_abi::sha256::digest(b"HEQK-b-m"),
    ));
    cp.tick(t3, true, &mut || third.take());
    let mut t = t3;
    // the retransmit interval backs off: still waiting just before 0.5 s + 1 s, i.e. no third copy yet
    t += RETX_MS;
    cp.tick(t, true, &mut || None); // 2nd copy at 0.5 s
    cp.tick(t + 2 * RETX_MS - 1, true, &mut || None);
    let backs_off = cp.state() == CpState::SentMsg1 && cp.attempts == 2;
    for a in 2..=MAX_ATTEMPTS {
        t += retx_after(a);
        cp.tick(t, true, &mut || None);
    }
    let failed = backs_off && cp.state() == CpState::Failed;
    cp.tick(t + 1_000, true, &mut || None);
    let held = cp.state() == CpState::Failed; // still backing off
    cp.tick(t + RETRY_BASE_MS + 1, true, &mut || None);
    let retried = cp.state() == CpState::Idle; // ready to try again (a fresh draw on the next tick)
    let lifecycle = retired && rekeyed && failed && held && retried;

    // (9) ADR 0069: with a counter source the msg1 payload is `fp ‖ ctr` (authenticated inside msg1); a source that
    //     cannot make the counter durable sends NO msg1.
    fn ctr7() -> Option<u64> {
        Some(7)
    }
    fn ctr_none() -> Option<u64> {
        None
    }
    let tv2 = crate::securechannel::test_vectors();
    let (pk2, fp2) = (tv2.dev.pk, boot_abi::sha256::digest(&tv2.dev.pk[..]));
    let mut cc = ControlPlane::new(tv2.resp.public(), tv2.dev, cp_mac, [10, 200, 0, 2]);
    cc.set_msg1_counter(ctr7);
    let mut r4 = Some(tv2.irand);
    cc.tick(0, true, &mut || r4.take());
    let mut re4 = HsReasm::new();
    let mut whole = false;
    while let Some((dg, n)) = cc.poll_egress() {
        if let Some(framed) = udp_payload_for_port(&dg[..n], HS_PORT) {
            whole |= matches!(re4.feed(framed), Ok(Some(_)));
        }
    }
    let mut want = [0u8; 40];
    want[..32].copy_from_slice(&fp2);
    want[32..].copy_from_slice(&7u64.to_le_bytes());
    let carried = whole
        && cc.last_ctr == 7
        && responder_read_msg1(&tv2.resp, &pk2, re4.message()).map_or(false, |p| p.payload1.as_slice() == &want[..]);
    let tv3 = crate::securechannel::test_vectors();
    let mut cn = ControlPlane::new(tv3.resp.public(), tv3.dev, cp_mac, [10, 200, 0, 2]);
    cn.set_msg1_counter(ctr_none);
    let mut r5 = Some(tv3.irand);
    cn.tick(0, true, &mut || r5.take());
    let withheld = cn.state() == CpState::Idle && cn.poll_egress().is_none();
    let counter = carried && withheld;

    let pass = started && forged_ignored && msg1_complete && msg2_ok.0 && msg2_ok.1 && lifecycle && counter;
    kprint!(" [P19-controlplane] {} — smoltcp-FREE hand-framed Noise handshake over the single-drain transport: msg1-chunked({} dgrams)+started={} responder-reassembled-msg1={} Established={} crossed-keys-match+tenant/peer-learned={} | session lifecycle: retired at 24 h with key wiped={} re-handshake with FRESH ephemerals -> new keys={} unanswered handshake fails={} backs off={} retries={} | ADR 0069 msg1 counter: fp||ctr carried={} not durable -> no msg1={} | forged datagrams ignored={}\n",
        yn(pass), msg1_dgrams, yn(started), yn(msg1_complete), yn(msg2_ok.0), yn(msg2_ok.1), yn(retired), yn(rekeyed), yn(failed), yn(held), yn(retried), yn(carried), yn(withheld), yn(forged_ignored));
}

/// `[P-htp-hs]` — BENCH (feature `htpwire`, ADR 0083 step 2a): the control plane's handshake with its datagrams
/// under HTP v2's outer header, against an in-kernel responder, and the first transport records of the session
/// in HTP v2's format with the stream named by the first sealed byte. The handshake's own bytes do not change.
#[cfg(feature = "htpwire")]
pub fn cp_htp_selftest() -> bool {
    use crate::securechannel::htp_hs;
    use crate::securechannel::{responder_read_msg1, responder_write_msg2};
    use htp_wire::{stream, Inner, Session as HtpSession, BODY};
    let tv = crate::securechannel::test_vectors();
    let dev_pk = tv.dev.pk;
    let (cp_mac, resp_mac) = ([0x02u8, 0, 0, 0, 0, 0x02], [0x02u8, 0, 0, 0, 0, 0x03]);
    const RESP_INDEX: u32 = 0x5e55_1007;
    let mut cp = ControlPlane::new(tv.resp.public(), tv.dev, cp_mac, [10, 200, 0, 2]);
    // ---- off by default: the built framing, byte for byte (no header) ----
    let mut first = Some(crate::securechannel::test_vectors().irand);
    cp.tick(0, true, &mut || first.take());
    let legacy_default = match cp.poll_egress() {
        Some((dg, n)) => udp_payload_for_port(&dg[..n], HS_PORT).is_some_and(|p| htp_hs::parse(p).is_none() && HsReasm::new().feed(p).is_ok()),
        None => false,
    };
    // ---- on: msg1 under type 1 and our index ----
    let mut cp = ControlPlane::new(tv.resp.public(), crate::securechannel::test_vectors().dev, cp_mac, [10, 200, 0, 2]);
    cp.set_htp(true);
    let mut first = Some(tv.irand);
    cp.tick(0, true, &mut || first.take());
    let own = cp.htp_own;
    let mut r_reasm = HsReasm::new();
    let (mut dgrams, mut headed, mut complete) = (0u32, true, false);
    while let Some((dg, n)) = cp.poll_egress() {
        dgrams += 1;
        match udp_payload_for_port(&dg[..n], HS_PORT).and_then(htp_hs::parse) {
            Some((htp_hs::INIT, index, None, framed)) if index == own && own != 0 => complete |= matches!(r_reasm.feed(framed), Ok(Some(_))),
            _ => headed = false,
        }
    }
    let msg1 = cp.state() == CpState::SentMsg1 && dgrams >= 2 && headed && complete && cp.htp_indices().is_none();
    // ---- the responder answers under type 2; what is not for this handshake is ignored ----
    let Ok(rpend) = responder_read_msg1(&tv.resp, &dev_pk, r_reasm.message()) else { return false };
    let Some((msg2, rsession)) = responder_write_msg2(rpend, &tv.rrand, &0x5445_4E41u64.to_le_bytes()) else { return false };
    let mut deliver = |cp: &mut ControlPlane, kind: u8, index: u32, resp: Option<u32>, legacy: bool| {
        let mut send = |framed: &[u8]| {
            let mut dg = [0u8; DGRAM_CAP];
            let n = build_hs_datagram(resp_mac, [10, 200, 0, 1], cp_mac, [10, 200, 0, 2], HS_PORT, framed, &mut dg);
            cp.ingress(&dg[..n], 1);
            true
        };
        if legacy {
            hs_chunk(msg2.as_slice(), &mut send)
        } else {
            htp_hs::chunk(kind, index, resp, msg2.as_slice(), &mut send)
        }
    };
    // the built framing (no header), another device's index, and an initiation echoed back: none completes
    let _ = deliver(&mut cp, 0, 0, None, true);
    let no_legacy = cp.state() == CpState::SentMsg1;
    let _ = deliver(&mut cp, htp_hs::RESPONSE, own ^ 0x100, Some(RESP_INDEX), false);
    let not_ours = cp.state() == CpState::SentMsg1;
    let _ = deliver(&mut cp, htp_hs::INIT, own, None, false);
    let not_init = cp.state() == CpState::SentMsg1;
    // the real answer
    let sent = deliver(&mut cp, htp_hs::RESPONSE, own, Some(RESP_INDEX), false);
    let keys = cp.session_mut().is_some_and(|s| s.send.key_for_test() == rsession.recv.key_for_test() && s.recv.key_for_test() == rsession.send.key_for_test());
    let established = sent && cp.established() && keys && cp.htp_indices() == Some((own, RESP_INDEX)) && cp.tenant() == Some(0x5445_4E41) && cp.peer() == (resp_mac, [10, 200, 0, 1]);
    // ---- the session's records in HTP v2's format: the peer's index in the header, the stream in the first sealed byte ----
    let Some((dk_send, dk_recv)) = cp.session_mut().map(|s| (s.send.key_for_test(), s.recv.key_for_test())) else { return false };
    type Addr = ([u8; 4], u16);
    let (dev_addr, pop_addr): (Addr, Addr) = (([10, 200, 0, 2], HS_PORT), ([10, 200, 0, 1], HS_PORT));
    let mut dev = HtpSession::new(own, RESP_INDEX, dk_send, dk_recv, pop_addr, 0);
    let mut pop = HtpSession::new(RESP_INDEX, own, rsession.send.key_for_test(), rsession.recv.key_for_test(), dev_addr, 0);
    let mut roundtrip = |from: &mut HtpSession<Addr>, to: &mut HtpSession<Addr>, number: u8, body: &[u8]| -> bool {
        let mut d = [0u8; 128];
        let Ok(len) = Inner::Stream(number, body).write(&mut d[BODY..]) else { return false };
        let Ok(n) = from.seal(10, &mut d, len) else { return false };
        // on the wire: type 4, the RECEIVER's index
        let wire = d[0] == 4 && d[1..4] == [0; 3] && d[4..8] == to.local.to_le_bytes();
        let Ok(got) = to.rx.open(10, &mut d[..n]) else { return false };
        wire && matches!(Inner::parse(&d[BODY..BODY + got]), Ok(Inner::Stream(s, b)) if s == number && b == body)
    };
    let export = roundtrip(&mut dev, &mut pop, stream::EXPORT, b"export frame bytes");
    let evidence = roundtrip(&mut dev, &mut pop, stream::EVIDENCE_FRAME, b"sealed evidence frame");
    let ack = roundtrip(&mut pop, &mut dev, stream::EVIDENCE_ACK, b"ack 7");
    // a record whose first sealed byte is changed in flight does not open: the stream is under the tag
    let mut d = [0u8; 64];
    let len = Inner::Stream(stream::EXPORT, b"x").write(&mut d[BODY..]).unwrap_or(0);
    let n = dev.seal(11, &mut d, len).unwrap_or(0);
    d[BODY] ^= stream::EXPORT ^ stream::EVIDENCE_FRAME;
    let stream_sealed = n > 0 && pop.rx.open(11, &mut d[..n]).is_err();
    let pass = legacy_default && msg1 && no_legacy && not_ours && not_init && established && export && evidence && ack && stream_sealed;
    arch_aarch64::_print(format_args!(
        " [P-htp-hs] {} — control-plane handshake under HTP v2's outer header (BENCH, opt-in at run time; TEST keys; in-kernel responder): off by default, the built framing unchanged={} | on: msg1 in {} datagrams, each type 1 with our index {:#010x}={} | a response in the built framing is ignored={} | one for another index is ignored={} | an initiation echoed back is ignored={} | the type-2 response completes: keys cross, tenant and address learned, both indices known={} | records of the session in HTP v2 format, the stream in the first sealed byte: export={} evidence={} ack back={} | a changed stream byte fails the tag={}\n",
        if pass { "PASS" } else { "FAIL" }, legacy_default, dgrams, own, msg1, no_legacy, not_ours, not_init, established, export, evidence, ack, stream_sealed
    ));
    pass
}
