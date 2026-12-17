// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! M4.2a — PQC secure-channel crypto PRIMITIVES + Known-Answer Tests (KATs).
//!
//! This module adds the four cryptographic building blocks a hybrid post-quantum
//! secure channel needs, and GATES each with a deterministic KAT. It is
//! **FRAMING-AGNOSTIC on purpose**: the ADR-0002 rustls-hybrid path and the
//! ADR-0004 Noise path need the *identical* KEX + AEAD, so they are brought in
//! ONCE here. The handshake state machine + the rustls-vs-Noise framing decision
//! + the crypto review are **M4.2b**, NOT this phase (docs/design/heqk-control-plane.md
//! §2.3). Nothing here opens a socket or drives smoltcp — these are pure primitives.
//!
//! What lands (all `no_std`, behind the `securechannel` feature, OFF by default so
//! the base kernel TCB pulls in none of it):
//!   1. **ML-KEM-768 (FIPS 203)** — RustCrypto `ml-kem`, the PQ key-encapsulation leg.
//!   2. **X25519 (RFC 7748)** — `x25519-dalek`, the classical ECDH leg.
//!   3. **ChaCha20-Poly1305 (RFC 8439)** — `chacha20poly1305`, the record AEAD
//!      (no AES-NI dependence — correct for a softfloat edge target).
//!   4. **Hybrid KEX combiner** — HKDF-combines the ML-KEM shared secret WITH the
//!      X25519 shared secret into ONE hybrid secret, reusing the EXISTING
//!      `boot_abi::kdf` (the same HKDF the P15 seal layer trusts). This is the
//!      pattern both rustls-hybrid (X25519MLKEM768) and Noise-PQ use.
//!
//! ENTROPY / HONESTY (Track-C, matches the M3.3 VEK entropy note):
//!   * Every KAT here is **DETERMINISTIC** — fixed seeds / fixed scalars / fixed
//!     key+nonce, **no RNG**. That is what makes them QEMU/host-reproducible.
//!   * REAL keygen on a live device draws its `(d, z, m)` / ephemeral scalars from
//!     the **hardware TRNG**, which is **metal (Gate R)** — not exercised here.
//!     In QEMU we use a TEST SEED. A shared secret is only as strong as that
//!     entropy; the deterministic KAT proves the *math*, the TRNG proves the
//!     *secrecy*, and the two are validated in different gates on purpose.

//!
//! 2026-12-17: the protocol moved to the shared crate `htp-noise` (os/kernel/htp-noise), one implementation for the
//! kernel and the Conductor (#1815). This module re-exports it and keeps the kernel-only parts: the HTP v2 framing
//! (`htp_hs`, `htp_rec`), the `[P-htp-rec]` cross-check against `htp-wire`, and the self-tests' console.
#![cfg(feature = "securechannel")]

pub use htp_noise::*;

/// Local console print (the `kprint!` macro lives in main.rs and isn't exported;
/// every module reaches the early console through the same arch seam).
#[allow(unused_macros)] // used by the htpwire cross-test only
macro_rules! kprint {
    ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) };
}

/// `[P19-pqc-kat]` on the kernel console.
pub fn securechannel_selftest() -> bool {
    htp_noise::set_console(arch_aarch64::_print);
    htp_noise::securechannel_selftest()
}

/// `[P19-noise]` on the kernel console.
#[cfg(feature = "securechannel-selftest")]
pub fn noise_selftest() -> bool {
    htp_noise::set_console(arch_aarch64::_print);
    htp_noise::noise_selftest()
}

/// `[P-rekey]` on the kernel console.
#[cfg(feature = "securechannel-selftest")]
pub fn rekey_selftest() -> bool {
    htp_noise::set_console(arch_aarch64::_print);
    htp_noise::rekey_selftest()
}

/// HTP v2 (ADR 0083), bench only: the handshake's datagrams under the 8-byte outer header.
/// ```text
/// type 1:  header (index = the initiator's own) ‖ total_len u16 LE ‖ offset u16 LE ‖ fragment of msg1
/// type 2:  header (index = the initiator's)     ‖ responder's index u32 LE ‖ total_len ‖ offset ‖ fragment of msg2
/// ```
/// The header is `type ‖ 0 0 0 ‖ index u32 LE`. The indices are not authenticated by the handshake: a changed
/// one only makes the session fail.
#[cfg(feature = "htpframe")]
pub mod htp_hs {
    use super::{hs_chunk, HS_DGRAM_MAX};
    pub const HEADER: usize = 8;
    pub const INIT: u8 = 1;
    pub const RESPONSE: u8 = 2;
    /// The most a handshake datagram grows by: the header, and the responder's index in a response.
    pub const EXTRA: usize = HEADER + 4;

    /// `msg` as handshake datagrams of `kind` for `index`; `resp` is the responder's own index (type 2 only).
    pub fn chunk(kind: u8, index: u32, resp: Option<u32>, msg: &[u8], mut emit: impl FnMut(&[u8]) -> bool) -> bool {
        if (kind == RESPONSE) != resp.is_some() || (kind != INIT && kind != RESPONSE) {
            return false;
        }
        hs_chunk(msg, |framed| {
            let mut d = [0u8; EXTRA + HS_DGRAM_MAX];
            d[0] = kind;
            d[4..8].copy_from_slice(&index.to_le_bytes());
            let mut n = HEADER;
            if let Some(r) = resp {
                d[8..12].copy_from_slice(&r.to_le_bytes());
                n += 4;
            }
            let Some(dst) = d.get_mut(n..n + framed.len()) else { return false };
            dst.copy_from_slice(framed);
            emit(&d[..n + framed.len()])
        })
    }

    /// A handshake datagram: (type, the header's index, the responder's index in a response, the chunk for
    /// `HsReasm::feed`). None: not a handshake datagram of this format (another type, non-zero reserved bytes, short).
    pub fn parse(d: &[u8]) -> Option<(u8, u32, Option<u32>, &[u8])> {
        let (h, rest) = d.split_first_chunk::<HEADER>()?;
        if h[1..4] != [0; 3] {
            return None;
        }
        let index = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        match h[0] {
            INIT => Some((INIT, index, None, rest)),
            RESPONSE => {
                let (r, rest) = rest.split_first_chunk::<4>()?;
                Some((RESPONSE, index, Some(u32::from_le_bytes(*r)), rest))
            }
            _ => None,
        }
    }
}

/// HTP v2 (ADR 0083), bench only: a transport record of the session, from the built record layer.
/// ```text
/// header (type 4 ‖ 0 0 0 ‖ the RECEIVER's index u32 LE) ‖ LE64 seq ‖ ct ‖ tag
/// ```
/// The header is the associated data; the first sealed byte names the stream, the rest is the stream's own bytes
/// as they are today. `[P-htp-rec]` shows this is byte for byte what `htp-wire` writes.
#[cfg(feature = "htpframe")]
pub mod htp_rec {
    use super::{AntiReplayRx, CipherState, NoiseErr, AEAD_TAG_LEN, RECORD_SEQ_LEN};
    pub const HEADER: usize = 8;
    pub const TRANSPORT: u8 = 4;
    /// What a record adds to the stream's bytes: header, sequence, stream byte, tag.
    pub const OVERHEAD: usize = HEADER + RECORD_SEQ_LEN + 1 + AEAD_TAG_LEN;
    /// The most stream bytes in one record.
    pub const BODY_MAX: usize = 1400;
    /// The streams (`htp_wire::stream`; `[P-htp-export]` checks the numbers against the crate).
    pub const EXPORT: u8 = 0x10;
    pub const EVIDENCE_FRAME: u8 = 0x11;
    pub const EVIDENCE_ACK: u8 = 0x12;
    pub const G19: u8 = 0x13;
    pub const STORAGE: u8 = 0x14;
    /// The operator-signed reach policy, both directions (Conductor #2415).
    pub const REACH_POLICY: u8 = 0x15;

    /// Seal `body` of `stream` for the peer whose index is `index`. The datagram's length.
    pub fn seal(send: &mut CipherState, index: u32, stream: u8, body: &[u8], out: &mut [u8]) -> Option<usize> {
        if body.len() > BODY_MAX {
            return None;
        }
        let mut h = [0u8; HEADER];
        h[0] = TRANSPORT;
        h[4..8].copy_from_slice(&index.to_le_bytes());
        let mut pt = [0u8; 1 + BODY_MAX];
        pt[0] = stream;
        pt[1..1 + body.len()].copy_from_slice(body);
        let (head, rest) = out.split_at_mut_checked(HEADER)?;
        let n = send.seal_record(&h, &pt[..1 + body.len()], rest)?;
        head.copy_from_slice(&h);
        Some(HEADER + n)
    }

    /// Open a transport record addressed to our index `own`: the stream and the length of its bytes in `out`.
    /// Not a transport record, or not for `own`: `Truncated`, and the window is untouched.
    pub fn open(rx: &mut AntiReplayRx, own: u32, d: &[u8], out: &mut [u8]) -> Result<(u8, usize), NoiseErr> {
        let Some((h, rec)) = d.split_first_chunk::<HEADER>() else { return Err(NoiseErr::Truncated) };
        if h[0] != TRANSPORT || h[1..4] != [0; 3] || h[4..8] != own.to_le_bytes() {
            return Err(NoiseErr::Truncated);
        }
        let mut pt = [0u8; 1 + BODY_MAX];
        let n = rx.open_record(h, rec, &mut pt)?;
        // an empty plaintext names no stream
        let (Some(stream), Some(body)) = (pt[..n].first(), pt.get(1..n)) else { return Err(NoiseErr::Truncated) };
        out.get_mut(..body.len()).ok_or(NoiseErr::Truncated)?.copy_from_slice(body);
        Ok((*stream, body.len()))
    }
}

/// `[P-htp-rec]` — HTP v2's session layer (`os/conductor/htp-wire`, ADR 0083) beside the kernel's record layer,
/// bench only (operator 2026-12-13). Both start from the two keys of the kernel's own handshake. The claim under
/// test is the spec's: an HTP v2 transport record is the 8-byte outer header followed by the kernel's record,
/// sealed with that header as associated data. If that holds byte for byte, moving the control channel changes
/// the framing and the lookup, not the cryptography.
#[cfg(feature = "htpwire")]
pub fn htp_selftest() -> bool {
    use htp_wire::{Error, Header, Inner, Kind, Policy, Receiver, Sender, Session as HtpSession, Table, BODY, HEADER, OVERHEAD};
    let tv = test_vectors();
    let Some((i, r)) = run_handshake(&tv) else { return false };
    let (pol_k, pol_h) = (RekeyPolicy { max_records: 3, max_bytes: 1 << 30, max_ms: 60_000 }, Policy { max_records: 3, max_bytes: 1 << 30, max_ms: 60_000 });
    const DEV: u32 = 0x1d0c_0de5; // the index the device chose
    const POP: u32 = 0x00c0_ffee; // the index the responder chose
    let hdr = |index: u32| {
        let mut h = [0u8; HEADER];
        Header { kind: Kind::Transport, index }.encode(&mut h);
        h
    };
    // ---- 1. byte identity, device -> responder, across two rekeys (7 records, 3 per epoch) ----
    let mut ktx = RecordTx::new(i.send.clone(), 0, pol_k);
    ktx.arm();
    let mut htx = Sender::new(i.send.k, 0, pol_h);
    let mut krx = r.recv.into_record_rx();
    let mut hrx = Receiver::new(r.recv.k);
    let (mut same, mut cross) = (true, true);
    for n in 0..7u8 {
        let pt = [n, 0xA5, n ^ 0x5A, 7, 7, 7];
        let h = hdr(POP);
        let mut k = [0u8; 64];
        k[..HEADER].copy_from_slice(&h);
        let kn = ktx.seal(&h, &pt, &mut k[HEADER..], n as i64).unwrap_or(0);
        let mut d = [0u8; 64];
        d[BODY..BODY + pt.len()].copy_from_slice(&pt);
        let hn = htx.seal(n as i64, POP, &mut d, pt.len()).unwrap_or(0);
        same &= kn != 0 && hn == HEADER + kn && hn == pt.len() + OVERHEAD && k[..hn] == d[..hn];
        // each layer opens what the other sealed
        let mut o = [0u8; 64];
        cross &= krx.open(&h, &d[HEADER..hn], &mut o, n as i64) == Ok(pt.len()) && o[..pt.len()] == pt;
        let mut kd = k;
        cross &= hrx.open(n as i64, &mut kd[..hn]) == Ok(pt.len()) && kd[BODY..BODY + pt.len()] == pt;
    }
    let epochs = ktx.epoch() == 2 && htx.epoch() == 2 && krx.epoch() == 2 && hrx.epoch() == 2;
    // ---- 2. the header is bound: another index, another type, a reserved byte; and a replay ----
    let mut d = [0u8; 64];
    d[BODY..BODY + 4].copy_from_slice(b"bind");
    let n = htx.seal(8, POP, &mut d, 4).unwrap_or(0);
    let mut refuse = |m: &dyn Fn(&mut [u8; 64])| {
        let mut x = d;
        m(&mut x);
        let h: [u8; HEADER] = [x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]];
        let mut o = [0u8; 64];
        // the kernel's layer with the changed header as associated data, and the crate's own receiver
        krx.open(&h, &x[HEADER..n], &mut o, 8).is_err() && hrx.open(8, &mut x[..n]).is_err()
    };
    let bound = refuse(&|x| x[4] ^= 1) && refuse(&|x| x[0] = Kind::Response as u8) && refuse(&|x| x[2] = 1) && refuse(&|x| x[n - 1] ^= 0x80);
    let mut once = d;
    let mut twice = d;
    let replay = hrx.open(8, &mut once[..n]) == Ok(4) && hrx.open(8, &mut twice[..n]) == Err(Error::Replay);
    // ---- 3. one port, sessions found by index; a verified record from a new address moves the session ----
    // (addresses are (ip, port); the responder holds the device's session and one other)
    type Addr = ([u8; 4], u16);
    let (home, away, attacker): (Addr, Addr, Addr) = (([10, 99, 0, 7], 40_000), ([198, 51, 100, 9], 51_000), ([203, 0, 113, 66], 6_666));
    let mut slots: [Option<HtpSession<Addr>>; 4] = [None, None, None, None];
    let mut table = Table::new(&mut slots);
    let other = table.insert(HtpSession::new(0x0bad_cafe, 1, [9; 32], [8; 32], attacker, 0));
    let slot = table.insert(HtpSession::new(POP, DEV, r.send.k, r.recv.k, home, 0));
    let taken = table.insert(HtpSession::new(POP, 2, [1; 32], [2; 32], attacker, 0)) == Err(Error::Table);
    // the device side, a fresh pair on the same keys as a device would hold them (sequence restarts with the table's)
    let mut dev = HtpSession::new(DEV, POP, i.send.k, i.recv.k, home, 0);
    let mut send = |dev: &mut HtpSession<Addr>, inner: Inner<'_>, t: i64| -> ([u8; 96], usize) {
        let mut d = [0u8; 96];
        let len = inner.write(&mut d[BODY..]).unwrap_or(0);
        let n = dev.seal(t, &mut d, len).unwrap_or(0);
        (d, n)
    };
    let (mut d1, n1) = send(&mut dev, Inner::Control(&[0xa0]), 100);
    let got1 = table.receive(100, home, &mut d1[..n1]);
    let found = other.is_ok() && slot.is_ok() && matches!(got1, Ok(rcv) if Some(rcv.slot) == slot.ok() && !rcv.roamed && matches!(Inner::parse(&d1[BODY..BODY + rcv.len]), Ok(Inner::Control(c)) if c == [0xa0]));
    // a forged record from elsewhere (a bit flipped) moves nothing; a replay from elsewhere moves nothing
    let (d2, n2) = send(&mut dev, Inner::Keepalive, 200);
    let mut forged = d2;
    forged[n2 - 1] ^= 1;
    let f = table.receive(200, attacker, &mut forged[..n2]).is_err();
    let stays = |table: &mut Table<'_, Addr>| slot.ok().and_then(|s| table.get_mut(s)).map(|s| s.addr);
    let unmoved = f && stays(&mut table) == Some(home);
    // the real record, now from the new address: accepted, and the session lives there
    let mut real = d2;
    let got2 = table.receive(200, away, &mut real[..n2]);
    let roamed = matches!(got2, Ok(rcv) if rcv.roamed && matches!(Inner::parse(&real[BODY..BODY + rcv.len]), Ok(Inner::Keepalive))) && stays(&mut table) == Some(away);
    // the same wire bytes again from the attacker: a replay, the session stays where it is
    let mut rep = d2;
    let replay_moves_nothing = table.receive(201, attacker, &mut rep[..n2]) == Err(Error::Replay) && stays(&mut table) == Some(away);
    // an index nobody holds
    let mut nobody = d2;
    nobody[4..8].copy_from_slice(&0x7777_7777u32.to_le_bytes());
    let unknown = table.receive(202, home, &mut nobody[..n2]) == Err(Error::NoSession);
    // ---- 4. the published vectors (docs/design/htp-v2-vectors.md, checked there against RFC 8439), written by the
    //         KERNEL's record layer under the header: key 01..20, index 0x0d0c0b0a, three records per epoch ----
    const VKEY: [u8; 32] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32];
    const VECTORS: [(&str, &str); 4] = [
        ("00", "040000000a0b0c0d00000000000000006391ae819388c4b71703ecac7d2eaef42b"),
        ("014500001c00000000401100000afa00020afa00010000000000000000", "040000000a0b0c0d0100000000000000619040650f84c908343062da5fc56a5111eb480c00c7429ec0d7b71e7a024a9ae38f7b145249bc608938bf1a4b"),
        ("02a200030103", "040000000a0b0c0d02000000000000006ac4913b3f40a2ab4adcb0cc87d06a16dcf636b4c7dc"),
        ("00", "040000000a0b0c0d0000000001000000c047af5720dea91a8be7e5e4fc35b367a4"),
    ];
    let unhex = |s: &str, out: &mut [u8; 96]| -> usize {
        let b = s.as_bytes();
        let v = |c: u8| if c.is_ascii_digit() { c - b'0' } else { c - b'a' + 10 };
        for (o, p) in out.iter_mut().zip(b.chunks_exact(2)) {
            *o = (v(p[0]) << 4) | v(p[1]);
        }
        b.len() / 2
    };
    let mut vtx = RecordTx::new(CipherState { k: VKEY, n: 0 }, 0, pol_k);
    vtx.arm();
    let mut vrx = Receiver::new(VKEY);
    let mut vectors = true;
    for (pt_hex, dgram_hex) in VECTORS {
        let (mut pt, mut want) = ([0u8; 96], [0u8; 96]);
        let (pn, wn) = (unhex(pt_hex, &mut pt), unhex(dgram_hex, &mut want));
        let h = hdr(0x0d0c_0b0a);
        let mut got = [0u8; 96];
        got[..HEADER].copy_from_slice(&h);
        let n = vtx.seal(&h, &pt[..pn], &mut got[HEADER..], 0).unwrap_or(0);
        vectors &= HEADER + n == wn && got[..wn] == want[..wn];
        // and the crate's receiver reads the published bytes back to the published plaintext
        vectors &= vrx.open(0, &mut want[..wn]) == Ok(pn) && want[BODY..BODY + pn] == pt[..pn] && Inner::parse(&want[BODY..BODY + pn]).is_ok();
    }
    let pass = same && cross && vectors && epochs && bound && replay && taken && found && unmoved && roamed && replay_moves_nothing && unknown;
    kprint!(
        " [P-htp-rec] {} — HTP v2 session layer (htp-wire) beside the kernel record layer, keys of the kernel handshake (TEST keys): an HTP v2 record is the 8-byte header then the kernel's record sealed with that header as associated data, byte for byte over 7 records={} | the kernel's record layer writes the four published vectors exactly={} | each layer opens what the other sealed={} | both follow two rekeys (epoch 2)={} | a changed index, type, reserved byte or tag is refused by both={} | a replay is refused={} | one port: a taken index is refused, a session is found by its index={} {} | a forged record from another address moves nothing={} | the real record from a new address moves the session={} | its replay from a third address moves nothing={} | an unknown index has no session={}\n",
        if pass { "PASS" } else { "FAIL" }, same, vectors, cross, epochs, bound, replay, taken, found, unmoved, roamed, replay_moves_nothing, unknown
    );
    pass
}
