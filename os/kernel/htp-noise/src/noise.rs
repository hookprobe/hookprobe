// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The protocol (moved unchanged from the kernel's `securechannel.rs`, 2026-12-17; see the crate docs).

/// The self-tests' console print (`crate::set_console`).
#[allow(unused_macros)]
macro_rules! kprint {
    ($($t:tt)*) => { crate::console(format_args!($($t)*)) };
}


use boot_abi::kdf;
use boot_abi::sha256;
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};
use ml_kem::array::Array;
use ml_kem::{Decapsulate, KeyExport, MlKem768, B32};

/// FIPS 203 ML-KEM.KeyGen_internal(d, z) — ml-kem 0.3 takes the 64-byte seed d || z (same keys as 0.2's
/// generate_deterministic(d, z)).
fn mlkem_keygen(d: &[u8; 32], z: &[u8; 32]) -> (MlDk, MlEk) {
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(d);
    seed[32..].copy_from_slice(z);
    let dk = MlDk::from_seed(Array(seed));
    seed.fill(0);
    let ek = dk.encapsulation_key().clone();
    (dk, ek)
}
use x25519_dalek::{x25519, PublicKey, StaticSecret};

// --- M4.2b (Noise handshake) additional imports ---
use boot_abi::kdf::{hmac_sha256, hmac_sha256_2};
use ed25519_compact::{KeyPair, PublicKey as EdPub, Signature as EdSig};


// ---------------------------------------------------------------------------
// M4.3 #7 — fixed, heap-free wire buffers (auditor tracked condition #2).
//
// The M4.2b handshake originally returned `alloc::Vec` records. On heqk's bump
// allocator (`heap.rs`) there is NO reclaim, so every per-record `Vec` LEAKS a
// slice of a 1 MiB arena — a slow-motion OOM under any real record rate. These
// fixed-capacity stack buffers replace every handshake/transport `Vec`: the
// ChaCha20-Poly1305 core is already detached/in-place, so nothing here needs the
// heap. `Buf<N>` is a tiny bounded push-buffer; the transport hot path uses
// caller-provided `&mut [u8]` (`encrypt_into`/`decrypt_into`) so record size is
// not even capped by a fixed return type. No `alloc` symbol remains in this
// module — the base kernel (no `securechannel`) already linked none.
// ---------------------------------------------------------------------------

/// A bounded, heap-free byte buffer. `push` fails closed (returns false) rather
/// than truncating or panicking if the content would exceed `N`.
pub struct Buf<const N: usize> {
    b: [u8; N],
    n: usize,
}

impl<const N: usize> Buf<N> {
    #[inline]
    pub const fn new() -> Self {
        Buf { b: [0u8; N], n: 0 }
    }
    /// Append `s`; returns false (and appends nothing) if it would overflow.
    #[inline]
    #[must_use]
    fn push(&mut self, s: &[u8]) -> bool {
        let end = match self.n.checked_add(s.len()) {
            Some(e) if e <= N => e,
            _ => return false,
        };
        self.b[self.n..end].copy_from_slice(s);
        self.n = end;
        true
    }
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.b[..self.n]
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.n
    }
}

/// Largest single handshake message on the wire. msg1 =
/// e_x(32) + e_k_ek(1184) + es-ct(1088) + id(32+16) + sig(64+16) + payload+16;
/// 4096 leaves comfortable headroom for the enrollment payload.
pub const HS_MSG_MAX: usize = 4096;
/// Largest handshake AEAD RECORD plaintext (device id 32, transcript sig 64, and
/// small enrollment request/response payloads). 1024 is ample; a larger payload
/// is refused rather than heap-allocated.
pub const HS_REC_MAX: usize = 1024;

/// A handshake message buffer.
pub type HsMsg = Buf<HS_MSG_MAX>;
/// A handshake AEAD-record buffer (encrypt/decrypt-and-hash plaintext/ciphertext).
pub type HsRec = Buf<HS_REC_MAX>;

// ===========================================================================
// Noise-over-UDP DATAGRAM FRAMING (M4.5). A PQ-hybrid handshake message (msg1 ≈ 2480 B — the
// ML-KEM-768 encaps key 1184 B + ciphertext 1088 B dominate) EXCEEDS one UDP datagram at the
// 1514 MTU, so a message is split into ≤`HS_CHUNK`-byte datagrams, each prefixed
// [total_len:u16 LE][offset:u16 LE]. Heap-free. The reassembler is FAIL-CLOSED: every offset/len
// is bounds-checked against HS_MSG_MAX so a malicious peer can neither drive an OOB write nor
// grow unbounded state (a reassembly-DoS surface the os-architect flagged). This framing sits
// BELOW Noise — Noise's AEAD still authenticates the reassembled bytes end-to-end.
// ===========================================================================

/// Max application bytes per handshake datagram (UDP payload = this + `HS_FRAME_HDR` ≤ MTU).
pub const HS_CHUNK: usize = 1024;
/// The per-datagram framing header: [total_len:u16 LE][offset:u16 LE].
pub const HS_FRAME_HDR: usize = 4;
/// Max datagrams a single handshake message occupies.
pub const HS_MAX_CHUNKS: usize = (HS_MSG_MAX + HS_CHUNK - 1) / HS_CHUNK;
/// Max on-wire datagram (header + one chunk).
pub const HS_DGRAM_MAX: usize = HS_FRAME_HDR + HS_CHUNK;

/// Split `msg` (≤ `HS_MSG_MAX`) into framed datagrams IN ORDER, invoking `emit(datagram)` for
/// each. Returns false if `msg` is too large or any `emit` returns false. Heap-free (one
/// stack datagram buffer reused). A zero-length message emits one empty (total=0) datagram,
/// which the reassembler refuses: no handshake message is empty.

pub fn hs_chunk(msg: &[u8], mut emit: impl FnMut(&[u8]) -> bool) -> bool {
    if msg.len() > HS_MSG_MAX {
        return false;
    }
    let total = msg.len() as u16;
    let mut d = [0u8; HS_DGRAM_MAX];
    let mut off = 0usize;
    if msg.is_empty() {
        d[0..4].copy_from_slice(&[0, 0, 0, 0]);
        return emit(&d[..HS_FRAME_HDR]);
    }
    while off < msg.len() {
        let n = core::cmp::min(HS_CHUNK, msg.len() - off);
        d[0..2].copy_from_slice(&total.to_le_bytes());
        d[2..4].copy_from_slice(&(off as u16).to_le_bytes());
        d[HS_FRAME_HDR..HS_FRAME_HDR + n].copy_from_slice(&msg[off..off + n]);
        if !emit(&d[..HS_FRAME_HDR + n]) {
            return false;
        }
        off += n;
    }
    true
}

/// Fail-closed reassembler for chunked handshake datagrams. Bounded, heap-free.
pub struct HsReasm {
    buf: [u8; HS_MSG_MAX],
    total: usize,
    got: usize,
    have: [bool; HS_MAX_CHUNKS],
    started: bool,
}

impl Default for HsReasm {
    fn default() -> Self {
        Self::new()
    }
}

impl HsReasm {
    pub fn new() -> Self {
        HsReasm { buf: [0u8; HS_MSG_MAX], total: 0, got: 0, have: [false; HS_MAX_CHUNKS], started: false }
    }

    /// Feed one datagram. `Ok(Some(len))` = message complete (see `message()`); `Ok(None)` = more
    /// expected; `Err(())` = MALFORMED (fail-closed — the caller aborts / drops the peer). Every
    /// field is bounds-checked; a chunk that is not the final one MUST be exactly `HS_CHUNK` (so
    /// offsets can never desync), and `total_len` must agree across every datagram of a message.
    pub fn feed(&mut self, d: &[u8]) -> Result<Option<usize>, ()> {
        if d.len() < HS_FRAME_HDR {
            return Err(());
        }
        let total = u16::from_le_bytes([d[0], d[1]]) as usize;
        let off = u16::from_le_bytes([d[2], d[3]]) as usize;
        let chunk = &d[HS_FRAME_HDR..];
        if total == 0
            || total > HS_MSG_MAX
            || off > total
            || off % HS_CHUNK != 0
            || chunk.len() > HS_CHUNK
            || off + chunk.len() > total
        {
            return Err(());
        }
        let is_final = off + chunk.len() == total;
        if !is_final && chunk.len() != HS_CHUNK {
            return Err(()); // a non-final chunk must fill a full HS_CHUNK slot
        }
        if self.started {
            if self.total != total {
                return Err(()); // total must agree across the message's datagrams
            }
        } else {
            self.total = total;
            self.started = true;
            self.got = 0;
            self.have = [false; HS_MAX_CHUNKS];
        }
        let idx = off / HS_CHUNK;
        if idx >= HS_MAX_CHUNKS {
            return Err(());
        }
        if !self.have[idx] {
            self.buf[off..off + chunk.len()].copy_from_slice(chunk);
            self.have[idx] = true;
            self.got += chunk.len();
        }
        if self.got >= self.total {
            let nchunks = if self.total == 0 { 0 } else { (self.total + HS_CHUNK - 1) / HS_CHUNK };
            for i in 0..nchunks {
                if !self.have[i] {
                    return Ok(None);
                }
            }
            return Ok(Some(self.total));
        }
        Ok(None)
    }

    /// The reassembled message (valid only after `feed` returned `Ok(Some(len))`).
    pub fn message(&self) -> &[u8] {
        &self.buf[..self.total]
    }

    /// Reset for the next message (reuse the buffer, no realloc).
    pub fn reset(&mut self) {
        self.started = false;
        self.got = 0;
        self.total = 0;
        self.have = [false; HS_MAX_CHUNKS];
    }
}

/// Volatile-scrub a 32-byte secret (raw ML-KEM / X25519 shared secret) once it
/// has been folded into the chaining key — defense-in-depth in the spirit of
/// auditor condition #3 (full `zeroize`-crate adoption on the dalek types is the
/// deferred metal item; this at least does not leave the raw `ss`/`dh` on the
/// stack after use).
#[inline]
fn scrub32(b: &mut [u8; 32]) {
    for x in b.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

// ===========================================================================
// 1. ML-KEM-768 (FIPS 203) — the post-quantum KEX leg.
// ===========================================================================

/// A ML-KEM-768 encaps/decaps round-trip, run DETERMINISTICALLY from fixed seeds
/// so it is a reproducible Known-Answer Test with no RNG.
///
///   keygen_deterministic(d, z) -> (dk, ek)
///   encaps_deterministic(ek, m) -> (ct, ss_sender)   [what "Alice" sends + holds]
///   decaps(dk, ct)              ->  ss_receiver        [what "Bob" recovers]
///
/// Returns the two shared secrets. FIPS 203 guarantees `ss_sender == ss_receiver`;
/// the caller asserts that (functional KAT) AND pins `ss_sender` to a fixed value
/// (regression/determinism lock — see `MLKEM768_KAT_SS`).
fn mlkem768_roundtrip(d: &[u8; 32], z: &[u8; 32], m: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let m: B32 = Array(*m);

    let (dk, ek) = mlkem_keygen(d, z);
    // Sender: encapsulate a shared secret to `ek`, deterministically from `m`.
    let (ct, ss_sender) = ek.encapsulate_deterministic(&m);
    // Receiver: decapsulate with the matching decapsulation key.
    let ss_receiver = dk.decapsulate(&ct);

    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(ss_sender.as_slice());
    b.copy_from_slice(ss_receiver.as_slice());
    (a, b)
}

/// The three 32-byte seeds for the ML-KEM-768 KAT. Fixed, distinct, domain-labelled
/// (bytes derived from a label hash so they are not all-zero degenerate inputs).
fn mlkem_kat_seeds() -> ([u8; 32], [u8; 32], [u8; 32]) {
    let d = sha256::digest(b"HEQK-M4.2a-MLKEM768-KAT-d");
    let z = sha256::digest(b"HEQK-M4.2a-MLKEM768-KAT-z");
    let m = sha256::digest(b"HEQK-M4.2a-MLKEM768-KAT-m");
    (d, z, m)
}

/// Pinned expected ML-KEM-768 shared secret for `mlkem_kat_seeds()`.
///
/// PROVENANCE (honest): this is a DETERMINISTIC self-consistent vector — the seeds
/// are fixed above and this is the shared secret the RustCrypto `ml-kem` 0.2.3
/// implementation (itself validated upstream against NIST ACVP) produces for them.
/// It is a determinism/regression LOCK, not a transcribed NIST .rsp line: any change
/// to the crate, the seeds, or the math changes this value and fails the gate. It is
/// cross-checkable against any FIPS-203 reference by feeding the same (d, z, m).
const MLKEM768_KAT_SS: [u8; 32] = [
    0xec, 0x16, 0x1c, 0xc8, 0xe0, 0x3e, 0x8e, 0x6d, 0xea, 0xef, 0x91, 0x69, 0x7b, 0x00, 0xb8, 0x6e,
    0xa1, 0x22, 0x14, 0x31, 0x19, 0x66, 0xf1, 0x7f, 0x00, 0x51, 0x93, 0x98, 0xf8, 0x26, 0x32, 0xe3,
];

// ===========================================================================
// 2. X25519 (RFC 7748) — the classical KEX leg.
// ===========================================================================

/// RFC 7748 §5.2 X25519 Known-Answer Test (the single-computation vector).
/// input scalar and u-coordinate -> expected output. This exercises the bare
/// `x25519()` function (which clamps the scalar exactly as the RFC vector expects).
const X25519_RFC7748_SCALAR: [u8; 32] = [
    0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d, 0x3b, 0x16, 0x15, 0x4b, 0x82, 0x46, 0x5e, 0xdd,
    0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc, 0x5a, 0x18, 0x50, 0x6a, 0x22, 0x44, 0xba, 0x44, 0x9a, 0xc4,
];
const X25519_RFC7748_U: [u8; 32] = [
    0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb, 0x35, 0x94, 0xc1, 0xa4, 0x24, 0xb1, 0x5f, 0x7c,
    0x72, 0x66, 0x24, 0xec, 0x26, 0xb3, 0x35, 0x3b, 0x10, 0xa9, 0x03, 0xa6, 0xd0, 0xab, 0x1c, 0x4c,
];
const X25519_RFC7748_OUT: [u8; 32] = [
    0xc3, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90, 0x8e, 0x94, 0xea, 0x4d, 0xf2, 0x8d, 0x08, 0x4f,
    0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c, 0x71, 0xf7, 0x54, 0xb4, 0x07, 0x55, 0x77, 0xa2, 0x85, 0x52,
];

// ===========================================================================
// 3. ChaCha20-Poly1305 (RFC 8439) — the record-protection AEAD.
// ===========================================================================

/// RFC 8439 §2.8.2 AEAD Known-Answer Test.
const CHACHA_KEY: [u8; 32] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
];
const CHACHA_NONCE: [u8; 12] = [
    0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
];
const CHACHA_AAD: [u8; 12] = [
    0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
];
const CHACHA_PLAINTEXT: &[u8] =
    b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
const CHACHA_CIPHERTEXT: [u8; 114] = [
    0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
    0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
    0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
    0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
    0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
    0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
    0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
    0x61, 0x16,
];
const CHACHA_TAG: [u8; 16] = [
    0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
];

/// RFC 8439 KAT: seal the vector plaintext, check ct+tag byte-for-byte, then open
/// it back and check the plaintext round-trips (and that a flipped tag is rejected).
/// Uses the detached in-place AEAD API — no heap, matching the kernel's no-alloc
/// crypto discipline. Returns true on full match.
fn chacha20poly1305_kat() -> bool {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&CHACHA_KEY));
    let nonce = Nonce::from_slice(&CHACHA_NONCE);

    // ---- encrypt ----
    let mut buf = [0u8; 114];
    buf.copy_from_slice(CHACHA_PLAINTEXT);
    let tag = match cipher.encrypt_in_place_detached(nonce, &CHACHA_AAD, &mut buf) {
        Ok(t) => t,
        Err(_) => return false,
    };
    if !kdf::ct_eq(&buf, &CHACHA_CIPHERTEXT) {
        return false;
    }
    if !kdf::ct_eq(tag.as_slice(), &CHACHA_TAG) {
        return false;
    }

    // ---- decrypt (authenticated) round-trip ----
    let good_tag = Tag::from_slice(&CHACHA_TAG);
    if cipher
        .decrypt_in_place_detached(nonce, &CHACHA_AAD, &mut buf, good_tag)
        .is_err()
    {
        return false;
    }
    if !kdf::ct_eq(&buf, CHACHA_PLAINTEXT) {
        return false;
    }

    // ---- negative: a corrupted tag MUST fail-closed (no plaintext trust) ----
    let mut bad = [0u8; 114];
    bad.copy_from_slice(&CHACHA_CIPHERTEXT);
    let mut bad_tag_bytes = CHACHA_TAG;
    bad_tag_bytes[0] ^= 0x01;
    let bad_tag = Tag::from_slice(&bad_tag_bytes);
    if cipher
        .decrypt_in_place_detached(nonce, &CHACHA_AAD, &mut bad, bad_tag)
        .is_ok()
    {
        return false; // a forged tag was accepted — AEAD is broken
    }
    true
}

// ===========================================================================
// 4. Hybrid KEX combiner — ML-KEM-768 ss  (+)  X25519 ss  ->  one hybrid secret.
// ===========================================================================

/// Domain-separated HKDF combine of the two shared secrets into ONE 32-byte hybrid
/// secret, reusing the EXISTING `boot_abi::kdf` HKDF (the P15 seal layer's HKDF).
///
///   hybrid = HKDF-Expand( HKDF-Extract(salt, ML-KEM-ss || X25519-ss), info )
///
/// Concatenation order (PQ leg first, then classical) is fixed for both parties, so
/// the derivation is consistent by construction. This is the shape rustls-hybrid
/// (X25519MLKEM768) and Noise-PQ both use; the only thing M4.2b changes is which
/// bytes get bound as `info`/transcript, not this combine.
pub fn hybrid_combine(mlkem_ss: &[u8; 32], x25519_ss: &[u8; 32]) -> [u8; 32] {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(mlkem_ss);
    ikm[32..].copy_from_slice(x25519_ss);
    let prk = kdf::hkdf_extract(b"HEQK-HYBRID-KEX-v1", &ikm);
    // Scrub the concatenated raw secrets promptly (defense-in-depth).
    for b in ikm.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    kdf::hkdf_expand32(&prk, b"hybrid-secret")
}

/// Two-party consistency proof: Alice and Bob must derive the SAME hybrid secret.
///
/// DETERMINISTIC (no RNG): both the ML-KEM seeds and both X25519 static scalars are
/// fixed. On metal these come from the TRNG (Gate R); here they are test seeds.
///
///   ML-KEM leg — Alice = the encapsulator (holds ss_sender), Bob = the decapsulator
///                (recovers the identical ss); both use the ONE ML-KEM shared secret.
///   X25519 leg — Alice(a)·B == Bob(b)·A == g^{ab}; standard ECDH agreement.
///
/// Returns true iff `combine(mlkem_ss, dh_ab)` computed on Alice's side equals the
/// same computed on Bob's side.
fn hybrid_agreement_kat() -> bool {
    // ---- ML-KEM leg (shared secret is identical on both ends by FIPS 203) ----
    let (d, z, m) = mlkem_kat_seeds();
    let (ss_sender, ss_receiver) = mlkem768_roundtrip(&d, &z, &m);
    if !kdf::ct_eq(&ss_sender, &ss_receiver) {
        return false;
    }

    // ---- X25519 leg (two fixed static secrets -> agreeing DH) ----
    let alice_sk_bytes = sha256::digest(b"HEQK-M4.2a-X25519-alice-static");
    let bob_sk_bytes = sha256::digest(b"HEQK-M4.2a-X25519-bob-static");
    let alice_sk = StaticSecret::from(alice_sk_bytes);
    let bob_sk = StaticSecret::from(bob_sk_bytes);
    let alice_pk = PublicKey::from(&alice_sk);
    let bob_pk = PublicKey::from(&bob_sk);
    let dh_alice = alice_sk.diffie_hellman(&bob_pk).to_bytes(); // a·B
    let dh_bob = bob_sk.diffie_hellman(&alice_pk).to_bytes(); // b·A
    if !kdf::ct_eq(&dh_alice, &dh_bob) {
        return false;
    }

    // ---- combine on each side; the whole point is these MUST match ----
    let hybrid_alice = hybrid_combine(&ss_sender, &dh_alice);
    let hybrid_bob = hybrid_combine(&ss_receiver, &dh_bob);
    kdf::ct_eq(&hybrid_alice, &hybrid_bob)
}

// ===========================================================================
// The [P19-pqc-kat] gate — all four primitives, all DETERMINISTIC.
// ===========================================================================

/// Run every M4.2a KAT and print a per-primitive line. Returns true iff ALL pass.
/// Everything here is deterministic (seeded/fixed) so the result is reproducible in
/// QEMU with no entropy source — the real TRNG-fed keygen is metal (Gate R).
pub fn securechannel_selftest() -> bool {
    let mut all = true;

    // 1. ML-KEM-768: round-trip equality + pinned KAT shared secret.
    let (d, z, m) = mlkem_kat_seeds();
    let (ss_a, ss_b) = mlkem768_roundtrip(&d, &z, &m);
    let mlkem_rt = kdf::ct_eq(&ss_a, &ss_b);
    let mlkem_kat = kdf::ct_eq(&ss_a, &MLKEM768_KAT_SS);
    kprint!(
        "   [1] ML-KEM-768 (FIPS 203): encaps/decaps round-trip {} · pinned-KAT ss {}\n",
        if mlkem_rt { "OK" } else { "MISMATCH" },
        if mlkem_kat { "OK" } else { "MISMATCH" }
    );
    all &= mlkem_rt && mlkem_kat;
    // FIPS 203 §7.2: an honest encapsulation key passes, one with a coefficient = q (3329) is refused.
    let (_, ek) = mlkem_keygen(&d, &z);
    let honest = ek.to_bytes();
    let mut bad = [0u8; 1184];
    bad.copy_from_slice(honest.as_slice());
    bad[0] = 0x01;
    bad[1] = (bad[1] & 0xf0) | 0x0d;
    let ek_check = ek_from_bytes(honest.as_slice()).is_some() && ek_from_bytes(&bad).is_none();
    kprint!("   [1b] ML-KEM-768 encapsulation-key check (FIPS 203 §7.2): honest accepted, unreduced refused {}\n", if ek_check { "OK" } else { "FAIL" });
    all &= ek_check;

    // 2. X25519: RFC 7748 §5.2 single-computation vector.
    let x_out = x25519(X25519_RFC7748_SCALAR, X25519_RFC7748_U);
    let x_ok = kdf::ct_eq(&x_out, &X25519_RFC7748_OUT);
    kprint!(
        "   [2] X25519 (RFC 7748 §5.2): known-answer vector {}\n",
        if x_ok { "OK" } else { "MISMATCH" }
    );
    all &= x_ok;

    // 3. ChaCha20-Poly1305: RFC 8439 §2.8.2 vector + auth round-trip + forgery reject.
    let c_ok = chacha20poly1305_kat();
    kprint!(
        "   [3] ChaCha20-Poly1305 (RFC 8439 §2.8.2): AEAD vector + forgery-reject {}\n",
        if c_ok { "OK" } else { "FAIL" }
    );
    all &= c_ok;

    // 4. Hybrid combiner: Alice and Bob derive the SAME hybrid secret.
    let h_ok = hybrid_agreement_kat();
    kprint!(
        "   [4] Hybrid combiner (HKDF: ML-KEM ss + X25519 ss): Alice==Bob {}\n",
        if h_ok { "OK" } else { "MISMATCH" }
    );
    all &= h_ok;

    all
}

// ###########################################################################
// #  M4.2b — the PQ-HYBRID secure-channel HANDSHAKE (Noise, ADR 0004 HTP-v2) #
// ###########################################################################
//
// FRAMING DECISION (Director): Noise, NOT rustls TLS 1.3. The channel is between
// two of OUR endpoints (device <-> control-plane), so there is no TLS-server
// interop requirement; Noise is far smaller and more auditable for no_std, and
// ADR 0004 already chose it ("Noise-style authenticated DH, e.g. an IK/XX
// equivalent ... hybrid X25519 + ML-KEM-768 ... mutual PUF-anchored Ed25519").
//
// ---------------------------------------------------------------------------
// STANDARD constructions this implements (NO bespoke crypto invented):
//   * Noise Protocol Framework, revision 34 (Trevor Perrin) — the SymmetricState
//     (MixHash / MixKey / EncryptAndHash / Split) and CipherState machinery are
//     implemented EXACTLY per spec §5 (SymmetricState), §4.3 (the Noise HKDF), and
//     §12.3 (the ChaChaPoly nonce = 4 zero bytes || LE64(n)).
//   * KEM-in-Noise follows "Post-Quantum Noise" (Angel/Dowling/Hülsing/Rösler,
//     IACR ePrint 2022/539) — a KEM `encapsulate` replaces a DH, its ciphertext is
//     put on the wire and MixHash'd, and its shared secret is MixKey'd.
//   * Hybrid (classical+PQ) KEX follows the hybrid-KEM Noise approach (Kampanakis
//     et al., "Practical Hybrid PQ Key Exchange for Noise"): each key-agreement
//     step contributes BOTH an X25519 DH AND an ML-KEM-768 encapsulation; the two
//     shared secrets are folded together with `hybrid_combine` (the M4.2a KAT'd
//     HKDF combiner) before the single MixKey — so the chaining key is safe if
//     EITHER primitive holds.
//   * Device authentication is a transcript SIGNATURE (the Noise "Signatures"
//     extension shape): the device signs the handshake hash `h` with its
//     PUF-anchored Ed25519 identity (the same key model as `attest_svc.rs`), and
//     the responder verifies against the enrolled device public key. Ed25519 is a
//     signature, not a DH, so it cannot be a Noise `ss`/`se` token; signing `h`
//     is the standard way to bind a signature identity to a Noise transcript.
//     (ADR 0002/0004's ML-DSA-65 co-signature is the roadmap PQ auth leg — the
//     kernel has Ed25519 + SLH-DSA today, not ML-DSA; flagged for M4.2b review.)
//
// PATTERN IMPLEMENTED  (`Noise_HTP2hybrid_25519+MLKEM768_ChaChaPoly_SHA256`,
// an IK-analog: the Initiator is the DEVICE, the Responder is the control plane
// whose static keys the device Knows from enrollment):
//
//     <- s                         (pre-message: responder static X25519 + ML-KEM ek)
//     ...
//     -> e, es, s, sig             (msg1: device ephemerals; hybrid es to resp static;
//                                    device Ed25519 identity + transcript signature)
//     <- e, ee                     (msg2: responder ephemeral; hybrid ee for FS)
//
// where every `es`/`ee` is the HYBRID pair {X25519 DH, ML-KEM-768 encapsulation}
// combined via `hybrid_combine`. `es` uses the responder STATIC key (authenticates
// the responder — only the enrolled responder can derive it); `ee` uses BOTH
// parties' EPHEMERAL keys (forward secrecy). Split() yields two independent
// CipherStates: {initiator->responder} and {responder->initiator}.
//
// SECURITY PROPERTIES (proved by the [P19-noise] KATs below, loopback in QEMU):
//   * Mutual auth  — responder proven by `es` (wrong/unenrolled responder static
//     key => the device's transport key diverges => msg2 AEAD fails => ABORT);
//     device proven by the Ed25519 transcript signature over `h` (unenrolled or
//     forged device => responder ABORTS at msg1).
//   * Forward secrecy — the transport key depends on `ee`, keyed by fresh per-
//     session ephemerals; two sessions with identical statics but different
//     ephemerals derive DIFFERENT transport keys.
//   * Hybrid — each MixKey folds ML-KEM ss AND X25519 ss; the key changes if
//     either leg changes (`hybrid_either_leg_binds`), so it is secure if either
//     primitive holds.
//   * Nonce discipline — Noise CipherState: a 64-bit counter per key, RESET to 0
//     by every MixKey (fresh key) and strictly incremented per AEAD op; send and
//     recv are SEPARATE CipherStates with independent counters. No (key, nonce)
//     pair is ever reused.
//   * Replay/tamper — a replayed transport record hits the receiver at the wrong
//     counter => AEAD fails => rejected; any tampered handshake/transport byte =>
//     AEAD auth fails => ABORT.
//
// HONESTY (Track-C): this is LOOPBACK-proven in QEMU (both parties in-process),
// with DETERMINISTIC SEEDED ephemerals so the KAT is reproducible. The real
// hardware-TRNG ephemerals + the software-PUF-regenerated device identity + the
// responder PKI are METAL (Gate R). Carrying this over the M4.1 smoltcp stack as
// a real network transport (incl. an anti-replay WINDOW for reordering) is M4.3.
// Do NOT read anything below as network- or metal-proven.

/// ML-KEM-768 wire sizes (FIPS 203): encapsulation key, ciphertext (shared secret
/// is 32). Fixed so the parser can slice the wire deterministically.
const MLKEM_EK_LEN: usize = 1184;
const MLKEM_CT_LEN: usize = 1088;
const X_PUB_LEN: usize = 32;
const ED_PUB_LEN: usize = 32;
const ED_SIG_LEN: usize = 64;
pub const AEAD_TAG_LEN: usize = 16;

/// Noise protocol name -> the initial `h`/`ck`. `IK`-analog, hybrid suite.
const PROTOCOL_NAME: &[u8] = b"Noise_HTP2hybrid_25519+MLKEM768_ChaChaPoly_SHA256";
/// Prologue: domain-separation context both peers MUST agree on (enrollment/tenant
/// binding would live here on metal; fixed + non-empty for the KAT).
const PROLOGUE: &[u8] = b"HTP2-hybrid-v1";

type MlEk = ml_kem::ml_kem_768::EncapsulationKey;
type MlDk = ml_kem::ml_kem_768::DecapsulationKey;

/// Handshake abort reasons — distinct so a test asserts the EXACT failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseErr {
    /// A wire message was shorter than the pattern requires.
    Truncated,
    /// A public key / ciphertext failed to decode.
    BadKeyMaterial,
    /// An AEAD tag failed — tampered bytes, or a diverged key (e.g. wrong
    /// responder static key). Fail-closed: no plaintext is trusted.
    AeadAuth,
    /// The device's Ed25519 identity is not the enrolled one.
    UnenrolledIdentity,
    /// The device's Ed25519 transcript signature did not verify.
    BadSignature,
    /// M4.4 #9 — a record authenticated but its sequence number was an exact replay
    /// or fell below the RFC 6479 anti-replay window (a genuine-but-stale record).
    Replay,
    /// W4 rekey — a record from a key epoch this receiver no longer holds (rolled back, retired after the grace
    /// window) or too far ahead. Refused without decrypting anything.
    Stale,
}

// ---------------------------------------------------------------------------
// Noise CipherState — one direction, one key, one strictly-monotonic counter.
// ---------------------------------------------------------------------------

/// A transport CipherState (Noise §5.1): AEAD under `k` with a per-message nonce
/// derived from the counter `n`. Encrypt and decrypt each ADVANCE `n`; the counter
/// is NEVER rewound, so no (k, nonce) pair repeats.
#[derive(Clone)]
pub struct CipherState {
    k: [u8; 32],
    n: u64,
}

/// Key access for the kernel's `[P-htp-rec]` cross-check only: it hands the same session keys to
/// `htp-wire` to show both write the same bytes. `test-seeds` only, so no device image can read a key out.
#[cfg(feature = "test-seeds")]
impl CipherState {
    pub fn test_key(&self) -> [u8; 32] {
        self.k
    }
    /// A cipher on a fixed key at counter 0 (the `[P-htp-rec]` vectors).
    pub fn from_test_key(k: [u8; 32]) -> CipherState {
        CipherState { k, n: 0 }
    }
}

impl CipherState {
    /// Volatile-zero the key and exhaust the counter (the state can never encrypt again).
    pub fn wipe(&mut self) {
        for b in self.k.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        self.n = u64::MAX;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Noise §12.3 nonce for ChaChaPoly: 4 zero bytes followed by the 64-bit
    /// counter in little-endian. (This exact layout is load-bearing — a different
    /// encoding silently breaks interop AND the nonce-uniqueness argument.)
    fn nonce_bytes(n: u64) -> [u8; 12] {
        let mut nb = [0u8; 12];
        nb[4..].copy_from_slice(&n.to_le_bytes());
        nb
    }

    /// AEAD-encrypt `pt` (associated data `ad`) IN PLACE into `out`, writing
    /// `ciphertext || tag` and returning its length. Heap-free (auditor #2): the
    /// caller owns `out` (a stack/embedded buffer), so no per-record arena leak.
    /// Advances the counter. Fails closed (returns `None`) if `out` cannot hold
    /// `pt.len() + AEAD_TAG_LEN`. The counter is NOT advanced on a capacity miss.
    pub fn encrypt_into(&mut self, ad: &[u8], pt: &[u8], out: &mut [u8]) -> Option<usize> {
        let total = pt.len().checked_add(AEAD_TAG_LEN)?;
        if out.len() < total {
            return None;
        }
        out[..pt.len()].copy_from_slice(pt);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.k));
        let nb = Self::nonce_bytes(self.n);
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nb), ad, &mut out[..pt.len()])
            .expect("chacha20poly1305 encrypt is infallible for valid key/nonce");
        out[pt.len()..total].copy_from_slice(tag.as_slice());
        self.n = self.n.wrapping_add(1);
        Some(total)
    }

    /// AEAD-decrypt `ciphertext || tag` (associated data `ad`) IN PLACE into
    /// `out`, returning the plaintext length. `out` must hold at least
    /// `ct_tag.len() - AEAD_TAG_LEN` bytes. Advances the counter ONLY on success.
    /// A wrong counter (replay), tampered bytes, or a diverged key all surface as
    /// `AeadAuth` with no plaintext revealed (`out` is left with undecrypted
    /// bytes, never trusted). Heap-free.
    pub fn decrypt_into(&mut self, ad: &[u8], ct_tag: &[u8], out: &mut [u8]) -> Result<usize, NoiseErr> {
        if ct_tag.len() < AEAD_TAG_LEN {
            return Err(NoiseErr::Truncated);
        }
        let (ct, tag) = ct_tag.split_at(ct_tag.len() - AEAD_TAG_LEN);
        if out.len() < ct.len() {
            return Err(NoiseErr::Truncated);
        }
        out[..ct.len()].copy_from_slice(ct);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.k));
        let nb = Self::nonce_bytes(self.n);
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nb),
                ad,
                &mut out[..ct.len()],
                Tag::from_slice(tag),
            )
            .map_err(|_| NoiseErr::AeadAuth)?;
        self.n = self.n.wrapping_add(1);
        Ok(ct.len())
    }

    /// Accessor so the [P19-noise]/[P19-enroll] gates can assert send.k ==
    /// peer.recv.k. The transport key NEVER leaves the CipherState in production;
    /// feature-gated behind `securechannel-selftest` (auditor #4) so it cannot be
    /// called from the metal profile.
    #[cfg(feature = "test-seeds")]
    pub fn key_for_test(&self) -> [u8; 32] {
        self.k
    }

    /// M4.4 — the current nonce counter (the sequence number the NEXT record this
    /// CipherState encrypts will use). This is NOT secret — it is exactly what
    /// travels on the wire as a record's sequence — so a network sender can label
    /// each record with its `seq` for the anti-replay RECEIVER below. Distinct from
    /// `key_for_test` (which exposes the key and stays selftest-gated).
    #[inline]
    pub fn counter(&self) -> u64 {
        self.n
    }

    /// M4.4 #9 — build an anti-replay RECEIVER from this cipher's key, for a real
    /// (reordering) network transport. Does NOT expose the key: `AntiReplayRx` keeps
    /// `k` private and only ever uses it for AEAD-open. Use this in place of the
    /// strict in-order `decrypt_into` when records can arrive out of order.
    #[inline]
    pub fn into_anti_replay(&self) -> AntiReplayRx {
        AntiReplayRx {
            k: self.k,
            win: ReplayWindow::new(),
        }
    }

    /// Seal one self-describing DATAGRAM record: `LE64(seq) ‖ ciphertext ‖ tag`, where `seq`
    /// is this cipher's counter (the AEAD nonce, so a tampered seq fails the tag). The
    /// receiver opens it with `AntiReplayRx::open_record`, so a lost/reordered datagram never
    /// desyncs later ones — unlike the implicit-counter `encrypt_into`/`decrypt_into` pair,
    /// where one dropped UDP record breaks every record after it. Same counter space as
    /// `encrypt_into` (never a nonce reuse); callers MUST domain-separate with `ad`.
    pub fn seal_record(&mut self, ad: &[u8], pt: &[u8], out: &mut [u8]) -> Option<usize> {
        if out.len() < RECORD_SEQ_LEN || self.n == u64::MAX {
            return None; // no room, or counter exhausted (rekey) — never wrap a nonce
        }
        let seq = self.n;
        let (hdr, body) = out.split_at_mut(RECORD_SEQ_LEN);
        let n = self.encrypt_into(ad, pt, body)?;
        hdr.copy_from_slice(&seq.to_le_bytes());
        Some(RECORD_SEQ_LEN + n)
    }
}


/// Length of the explicit sequence prefix on a datagram record (`seal_record`).
pub const RECORD_SEQ_LEN: usize = 8;

// ---------------------------------------------------------------------------
// M4.4 #9 — anti-replay sliding window (RFC 6479 + RFC 4303 §3.4.3).
//
// The in-order `CipherState::decrypt_into` above rejects a replay only IMPLICITLY:
// its counter has advanced, so a replayed record decrypts at the wrong nonce and
// the AEAD tag fails. That is correct ONLY for a strictly in-order transport. A
// REAL network reorders records, so the receiver must (a) ACCEPT an in-window
// out-of-order record and (b) still REJECT an exact replay and a below-window
// record. RFC 6479 ("IPsec Anti-Replay Algorithm without Bit Shifting") gives a
// redundant sliding bitmap that needs no per-packet shifting — the same
// construction WireGuard uses. ORDER (RFC 4303 §3.4.3, LOAD-BEARING): the window is
// advanced ONLY AFTER the AEAD integrity check on that sequence SUCCEEDS, so a
// forged record can never push the window forward and shadow a genuine one.
// ---------------------------------------------------------------------------

/// Redundant-bitmap replay window (RFC 6479). `BITS_TOTAL` is the whole bitmap; the
/// usable reorder window is `BITS_TOTAL - BITS_PER_WORD` (the top word is the RFC's
/// redundant word that absorbs the no-shift trick). Power-of-two word count so the
/// ring index is a mask, never a modulo.
pub struct ReplayWindow {
    bitmap: [u64; ReplayWindow::WORDS],
    last: u64, // highest INTERNAL (1-based) counter accepted; 0 = none yet
}

impl ReplayWindow {
    const BITS_PER_WORD: u64 = 64;
    const WORD_SHIFT: u64 = 6; // log2(64)
    const BITS_TOTAL: u64 = 512; // -> 8 words (power of two)
    const WORDS: usize = (Self::BITS_TOTAL / Self::BITS_PER_WORD) as usize; // 8
    const WINDOW: u64 = Self::BITS_TOTAL - Self::BITS_PER_WORD; // 448 reorder depth
    const WORD_MASK: u64 = (Self::WORDS as u64) - 1; // 7
    const BIT_MASK: u64 = Self::BITS_PER_WORD - 1; // 63

    pub const fn new() -> Self {
        ReplayWindow {
            bitmap: [0u64; Self::WORDS],
            last: 0,
        }
    }

    /// Validate + record sequence `seq` (a record's 64-bit nonce counter). Returns
    /// true iff `seq` is FRESH (strictly in-order OR an in-window reorder not seen
    /// before); false for an exact REPLAY or a BELOW-WINDOW sequence. Mirrors RFC
    /// 6479 / WireGuard `counter_validate`: the external `seq` is shifted +1 so that
    /// `seq == 0` (the first Noise record's nonce) maps to internal counter 1 and is
    /// accepted against the initial `last == 0`. CALL ONLY AFTER the AEAD tag verified.
    pub fn validate(&mut self, seq: u64) -> bool {
        let cur = match seq.checked_add(1) {
            Some(c) => c, // internal 1-based counter
            None => return false, // 2^64-1 records — refuse the wrap
        };
        if cur > self.last {
            // New high-water mark. Clear the bitmap words we skip over (bounded by
            // WORDS — a big jump wipes the whole window, never over-runs it).
            let idx = cur >> Self::WORD_SHIFT;
            let prev = self.last >> Self::WORD_SHIFT;
            let span = core::cmp::min(idx - prev, Self::WORDS as u64);
            let mut i = 1u64;
            while i <= span {
                self.bitmap[((prev + i) & Self::WORD_MASK) as usize] = 0;
                i += 1;
            }
            self.last = cur;
            let w = (idx & Self::WORD_MASK) as usize;
            self.bitmap[w] |= 1u64 << (cur & Self::BIT_MASK);
            true
        } else {
            // seq <= last: an in-window reorder, or a below-window/replay.
            if self.last - cur >= Self::WINDOW {
                return false; // below the window -> stale -> refuse
            }
            let w = ((cur >> Self::WORD_SHIFT) & Self::WORD_MASK) as usize;
            let bit = 1u64 << (cur & Self::BIT_MASK);
            if self.bitmap[w] & bit != 0 {
                return false; // this exact sequence was already accepted -> replay
            }
            self.bitmap[w] |= bit;
            true // in-window reorder, first time seen -> accept
        }
    }
}

/// A transport RECEIVER with an RFC 6479 anti-replay window. Unlike `CipherState`
/// (strict in-order), it consumes the record's sequence number FROM THE WIRE, so it
/// tolerates reordering while still rejecting replays + below-window records. It
/// shares the exact AEAD construction with `CipherState` (Noise §12.3 nonce = 4 zero
/// bytes || LE64(seq)); the window is the only addition. `k` is private and never
/// leaves the receiver.
pub struct AntiReplayRx {
    k: [u8; 32],
    win: ReplayWindow,
}

impl AntiReplayRx {
    /// AEAD-decrypt `ct_tag` at sequence `seq` (associated data `ad`) into `out`,
    /// then admit it through the anti-replay window. Returns the plaintext length.
    /// Fail-closed:
    ///   * a tampered / wrong-key record -> `AeadAuth`, and the window is LEFT
    ///     UNTOUCHED (a forgery can never advance the window or burn a slot);
    ///   * a record that authenticates but is a below-window or exact replay ->
    ///     `Replay`.
    pub fn open(
        &mut self,
        seq: u64,
        ad: &[u8],
        ct_tag: &[u8],
        out: &mut [u8],
    ) -> Result<usize, NoiseErr> {
        let n = aead_open(&self.k, seq, ad, ct_tag, out)?;
        // AEAD verified -> ONLY NOW consult + advance the window (RFC 4303 §3.4.3).
        if !self.win.validate(seq) {
            return Err(NoiseErr::Replay);
        }
        Ok(n)
    }

    /// Open a `CipherState::seal_record` datagram (`LE64(seq) ‖ ct ‖ tag`) through the window.
    pub fn open_record(&mut self, ad: &[u8], rec: &[u8], out: &mut [u8]) -> Result<usize, NoiseErr> {
        if rec.len() < RECORD_SEQ_LEN + AEAD_TAG_LEN {
            return Err(NoiseErr::Truncated);
        }
        let mut sb = [0u8; RECORD_SEQ_LEN];
        sb.copy_from_slice(&rec[..RECORD_SEQ_LEN]);
        self.open(u64::from_le_bytes(sb), ad, &rec[RECORD_SEQ_LEN..], out)
    }
}

/// AEAD-open `ct ‖ tag` under `k` at the Noise §12.3 nonce for `seq` into `out` (nothing trusted on failure).
fn aead_open(k: &[u8; 32], seq: u64, ad: &[u8], ct_tag: &[u8], out: &mut [u8]) -> Result<usize, NoiseErr> {
    if ct_tag.len() < AEAD_TAG_LEN {
        return Err(NoiseErr::Truncated);
    }
    let (ct, tag) = ct_tag.split_at(ct_tag.len() - AEAD_TAG_LEN);
    if out.len() < ct.len() {
        return Err(NoiseErr::Truncated);
    }
    out[..ct.len()].copy_from_slice(ct);
    ChaCha20Poly1305::new(Key::from_slice(k))
        .decrypt_in_place_detached(Nonce::from_slice(&CipherState::nonce_bytes(seq)), ad, &mut out[..ct.len()], Tag::from_slice(tag))
        .map_err(|_| NoiseErr::AeadAuth)?;
    Ok(ct.len())
}

// ---------------------------------------------------------------------------
// W4 (task #55) — in-session REKEY on the datagram record layer (Noise rev-34 §11.3 `Rekey()`), EL1.
//
// The wire format does not change: a record is still `LE64 seq ‖ ct ‖ tag` with the AEAD nonce = seq. The high 32
// bits of `seq` are the KEY EPOCH, the low 32 bits the record index inside it. Epoch e+1's key is
// `REKEY(k_e) = ENCRYPT(k_e, 2^64-1, "", 0^32)[0..32]` — one-way, so a key captured later never decrypts earlier
// traffic, and both ends derive it without a message. Epoch 0 with its index < 2^32 is byte-identical to the
// legacy `seal_record`, so a peer that never rekeys interoperates unchanged.
//   * sender (`RecordTx`): moves to the next epoch at a threshold (records / bytes / time, `RekeyPolicy`) — only
//     once ARMED (the peer said it follows); the old key is overwritten in place. Unarmed, it stops at 2^32
//     records instead of wrapping into a value the peer would read as the next epoch (the owner re-handshakes).
//   * receiver (`RecordRx`): the epoch comes from the authenticated nonce. The current epoch and (for a short
//     grace window) the previous one each keep their own RFC 6479 window; a record for a later epoch (at most
//     `REKEY_MAX_SKIP` ahead) is tried under the derived key and ADVANCES the receiver only if its tag verifies
//     (a forgery can never move the epoch); anything older than the kept epochs — a rollback, or a record of a
//     retired key — is refused as `Stale` without decrypting. Keys are never logged; epochs and sequence
//     numbers are not secret (they are on the wire).
// ---------------------------------------------------------------------------

/// When a sender moves to the next key epoch: whichever comes first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RekeyPolicy {
    pub max_records: u32,
    pub max_bytes: u64,
    pub max_ms: i64,
}

impl RekeyPolicy {
    /// 2^20 records, 1 GiB of plaintext or one hour (the session itself is re-handshaken every 24 h).
    pub const DEFAULT: RekeyPolicy = RekeyPolicy { max_records: 1 << 20, max_bytes: 1 << 30, max_ms: 3_600_000 };
}

/// A receiver keeps the previous epoch this long after the first record of the new one (in-flight reordering).
pub const REKEY_GRACE_MS: i64 = 5_000;
/// A receiver follows at most this many epochs at once (every record of the skipped epochs was lost).
pub const REKEY_MAX_SKIP: u32 = 4;
const EPOCH_LIMIT: u32 = u32::MAX - 1; // seq stays below 2^64-1, the nonce REKEY itself uses

/// Noise §11.3: `REKEY(k) = ENCRYPT(k, maxnonce, zerolen, zeros)[0..32]` (the tag is discarded).
fn rekey_key(k: &[u8; 32]) -> [u8; 32] {
    let mut z = [0u8; 32];
    let _ = ChaCha20Poly1305::new(Key::from_slice(k)).encrypt_in_place_detached(
        Nonce::from_slice(&CipherState::nonce_bytes(u64::MAX)),
        &[],
        &mut z,
    );
    z
}

/// The SENDING half of a rekeying datagram channel.
pub struct RecordTx {
    cs: CipherState,
    epoch: u32,
    idx: u32,
    bytes: u64,
    epoch_ms: i64,
    pol: RekeyPolicy,
    armed: bool,
}

impl RecordTx {
    /// Take over a transport CipherState (its counter continues as epoch 0's index).
    pub fn new(cs: CipherState, now_ms: i64, pol: RekeyPolicy) -> RecordTx {
        let idx = u32::try_from(cs.n).unwrap_or(u32::MAX);
        RecordTx { cs, epoch: 0, idx, bytes: 0, epoch_ms: now_ms, pol, armed: false }
    }
    /// The peer follows epochs (its capability arrived over the authenticated channel).
    pub fn arm(&mut self) {
        self.armed = true;
    }
    pub fn armed(&self) -> bool {
        self.armed
    }
    pub fn epoch(&self) -> u32 {
        self.epoch
    }
    /// The sequence number the next record carries.
    pub fn next_seq(&self) -> u64 {
        ((self.epoch as u64) << 32) | self.idx as u64
    }
    /// Unarmed and out of indices: nothing more can be sent on this session (re-handshake).
    pub fn exhausted(&self) -> bool {
        self.idx == u32::MAX && (!self.armed || self.epoch >= EPOCH_LIMIT)
    }
    fn due(&self, now_ms: i64) -> bool {
        self.idx >= self.pol.max_records || self.bytes >= self.pol.max_bytes || now_ms - self.epoch_ms >= self.pol.max_ms
    }
    /// Move to the next epoch now: derive the next key over the old one (overwritten), restart the index.
    pub fn rekey(&mut self, now_ms: i64) -> bool {
        if self.epoch >= EPOCH_LIMIT {
            return false;
        }
        let mut nk = rekey_key(&self.cs.k);
        scrub32(&mut self.cs.k);
        self.cs.k = nk;
        scrub32(&mut nk);
        self.epoch += 1;
        self.idx = 0;
        self.bytes = 0;
        self.epoch_ms = now_ms;
        true
    }
    /// Seal one datagram record (`LE64 seq ‖ ct ‖ tag`), rekeying first when a threshold is reached and armed.
    pub fn seal(&mut self, ad: &[u8], pt: &[u8], out: &mut [u8], now_ms: i64) -> Option<usize> {
        if self.armed && (self.due(now_ms) || self.idx == u32::MAX) {
            self.rekey(now_ms);
        }
        if self.idx == u32::MAX {
            return None; // never wrap into the next epoch's sequence space
        }
        self.cs.n = self.next_seq();
        let n = self.cs.seal_record(ad, pt, out)?;
        self.idx += 1;
        self.bytes = self.bytes.saturating_add(pt.len() as u64);
        Some(n)
    }
    pub fn wipe(&mut self) {
        self.cs.wipe();
        self.idx = u32::MAX;
        self.armed = false;
    }
}

struct RxEpoch {
    k: [u8; 32],
    win: ReplayWindow,
    epoch: u32,
}

/// The RECEIVING half: per-epoch anti-replay windows, authenticated epoch advance, old-key retirement.
pub struct RecordRx {
    cur: RxEpoch,
    prev: Option<RxEpoch>,
    prev_until_ms: i64,
}

impl CipherState {
    /// The rekey-aware receiver over this cipher's key (epoch 0).
    pub fn into_record_rx(&self) -> RecordRx {
        RecordRx { cur: RxEpoch { k: self.k, win: ReplayWindow::new(), epoch: 0 }, prev: None, prev_until_ms: 0 }
    }
}

impl RecordRx {
    pub fn epoch(&self) -> u32 {
        self.cur.epoch
    }
    /// The previous epoch's key is still held (inside its grace window).
    #[cfg(feature = "test-seeds")]
    pub fn holds_prev(&self) -> bool {
        self.prev.is_some()
    }
    /// Retire (wipe) the previous epoch's key once its grace window has passed.
    pub fn tick(&mut self, now_ms: i64) {
        if self.prev.is_some() && now_ms >= self.prev_until_ms {
            self.retire_prev();
        }
    }
    fn retire_prev(&mut self) {
        if let Some(mut p) = self.prev.take() {
            scrub32(&mut p.k);
        }
    }
    /// Open one record: Ok(plaintext length). `AeadAuth` (forged / wrong key: nothing changes), `Replay`
    /// (authenticated but already seen or below the window), `Stale` (an epoch no longer held, or too far ahead).
    pub fn open(&mut self, ad: &[u8], rec: &[u8], out: &mut [u8], now_ms: i64) -> Result<usize, NoiseErr> {
        if rec.len() < RECORD_SEQ_LEN + AEAD_TAG_LEN {
            return Err(NoiseErr::Truncated);
        }
        self.tick(now_ms);
        let seq = u64::from_le_bytes(rec[..RECORD_SEQ_LEN].try_into().unwrap_or([0; 8]));
        let (e, i) = ((seq >> 32) as u32, seq & 0xffff_ffff);
        let body = &rec[RECORD_SEQ_LEN..];
        let slot = if e == self.cur.epoch {
            Some(&mut self.cur)
        } else {
            self.prev.as_mut().filter(|p| p.epoch == e)
        };
        if let Some(ep) = slot {
            let n = aead_open(&ep.k, seq, ad, body, out)?;
            return if ep.win.validate(i) { Ok(n) } else { Err(NoiseErr::Replay) };
        }
        if e <= self.cur.epoch || e - self.cur.epoch > REKEY_MAX_SKIP || e > EPOCH_LIMIT {
            return Err(NoiseErr::Stale); // rolled back / retired / implausibly far ahead
        }
        let mut k = self.cur.k;
        for _ in 0..e - self.cur.epoch {
            let nk = rekey_key(&k);
            scrub32(&mut k);
            k = nk;
        }
        let n = match aead_open(&k, seq, ad, body, out) {
            Ok(n) => n,
            Err(x) => {
                scrub32(&mut k);
                return Err(x); // a forged "next epoch" record never advances the receiver
            }
        };
        let mut win = ReplayWindow::new();
        win.validate(i);
        self.retire_prev();
        let old = core::mem::replace(&mut self.cur, RxEpoch { k, win, epoch: e });
        self.prev = Some(old);
        self.prev_until_ms = now_ms + REKEY_GRACE_MS;
        Ok(n)
    }
    pub fn wipe(&mut self) {
        self.retire_prev();
        scrub32(&mut self.cur.k);
    }
}

// ---------------------------------------------------------------------------
// Noise SymmetricState — the transcript hash `h`, chaining key `ck`, and the
// handshake-phase AEAD key. Implemented exactly per Noise rev-34 §5.2.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
    /// Handshake AEAD key, `None` until the first MixKey (Noise "empty key").
    k: Option<[u8; 32]>,
    n: u64,
}

/// The Noise one-way KDF (rev-34 §4.3) over HMAC-SHA256, reusing boot_abi HMAC:
///   temp = HMAC(ck, ikm)              [= HKDF-Extract]
///   o1   = HMAC(temp, 0x01)
///   o2   = HMAC(temp, o1 || 0x02)
/// Returns (o1, o2); Noise uses o1 as the new chaining key and o2 as the key.
fn noise_hkdf2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac_sha256(ck, ikm);
    let o1 = hmac_sha256(&temp, &[0x01]);
    let o2 = hmac_sha256_2(&temp, &o1, &[0x02]);
    (o1, o2)
}

impl SymmetricState {
    /// InitializeSymmetric(protocol_name): `h` = name (padded to 32 if it fits,
    /// else its SHA-256); `ck` = `h`; no key yet.
    fn new(protocol_name: &[u8]) -> Self {
        let mut h = [0u8; 32];
        if protocol_name.len() <= 32 {
            h[..protocol_name.len()].copy_from_slice(protocol_name);
        } else {
            h = sha256::digest(protocol_name);
        }
        SymmetricState {
            ck: h,
            h,
            k: None,
            n: 0,
        }
    }

    /// MixHash(data): `h = SHA-256(h || data)`.
    fn mix_hash(&mut self, data: &[u8]) {
        let mut hh = boot_abi::sha256::Hasher::new();
        hh.update(&self.h);
        hh.update(data);
        self.h = hh.finish();
    }

    /// MixKey(ikm): fold a new shared secret into `ck`, derive a fresh handshake
    /// key, and RESET the nonce counter to 0 (the nonce-safety invariant).
    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, temp_k) = noise_hkdf2(&self.ck, ikm);
        self.ck = ck;
        self.k = Some(temp_k);
        self.n = 0;
    }

    /// EncryptAndHash(pt): AEAD-seal under (k, n) with `h` as associated data (so
    /// the whole transcript authenticates the ciphertext), then MixHash the
    /// ciphertext. With no key set, returns the plaintext (Noise semantics).
    /// Heap-free: the record is built in a fixed `HsRec` (auditor #2). Returns
    /// `None` if the record would exceed `HS_REC_MAX` (fail-closed, never truncate).
    fn encrypt_and_hash(&mut self, pt: &[u8]) -> Option<HsRec> {
        let mut rec = HsRec::new();
        match self.k {
            Some(k) => {
                if !rec.push(pt) {
                    return None;
                }
                let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
                let nb = CipherState::nonce_bytes(self.n);
                let ptlen = rec.n;
                let tag = cipher
                    .encrypt_in_place_detached(Nonce::from_slice(&nb), &self.h, &mut rec.b[..ptlen])
                    .expect("handshake AEAD encrypt infallible");
                if !rec.push(tag.as_slice()) {
                    return None;
                }
                self.n = self.n.wrapping_add(1);
            }
            None => {
                if !rec.push(pt) {
                    return None;
                }
            }
        }
        self.mix_hash(rec.as_slice());
        Some(rec)
    }

    /// DecryptAndHash(ct): the inverse. MixHash uses the CIPHERTEXT (as on the
    /// sender), so `h` stays in lock-step even though it is authenticated per-op.
    /// Heap-free: plaintext is recovered in place in a fixed `HsRec`.
    fn decrypt_and_hash(&mut self, ct: &[u8]) -> Result<HsRec, NoiseErr> {
        let mut out = HsRec::new();
        match self.k {
            Some(k) => {
                if ct.len() < AEAD_TAG_LEN {
                    return Err(NoiseErr::Truncated);
                }
                let (body, tag) = ct.split_at(ct.len() - AEAD_TAG_LEN);
                if !out.push(body) {
                    return Err(NoiseErr::Truncated);
                }
                let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
                let nb = CipherState::nonce_bytes(self.n);
                let blen = out.n;
                cipher
                    .decrypt_in_place_detached(
                        Nonce::from_slice(&nb),
                        &self.h,
                        &mut out.b[..blen],
                        Tag::from_slice(tag),
                    )
                    .map_err(|_| NoiseErr::AeadAuth)?;
                self.n = self.n.wrapping_add(1);
            }
            None => {
                if !out.push(ct) {
                    return Err(NoiseErr::Truncated);
                }
            }
        }
        self.mix_hash(ct);
        Ok(out)
    }

    /// Split(): derive the two transport CipherStates (Noise §5.2). First is
    /// initiator->responder, second responder->initiator.
    fn split(&self) -> (CipherState, CipherState) {
        let (t1, t2) = noise_hkdf2(&self.ck, &[]);
        (
            CipherState { k: t1, n: 0 },
            CipherState { k: t2, n: 0 },
        )
    }
}

// ---------------------------------------------------------------------------
// Long-term / static key material.
// ---------------------------------------------------------------------------

/// The control plane's static identity, held by the responder. From enrollment the
/// device knows the PUBLIC halves (`ResponderPub`). Authenticating `es` against
/// these is what proves the responder is the enrolled one.
///
/// M4.4 #3 (defense-in-depth): the ONLY constructor (`from_seeds`) is now gated
/// behind `securechannel-selftest`, so on the metal profile a `ResponderStatic`
/// CANNOT be built — the device is always the INITIATOR and never holds a responder
/// static. The type + the responder read/write functions still compile (they are the
/// loopback test's control-plane peer, and the shape a future off-device control
/// plane would use), but the seeded-static path is out of the device binary.
#[cfg_attr(not(any(feature = "test-seeds", feature = "seeded-responder")), allow(dead_code))]
pub struct ResponderStatic {
    x_sk: StaticSecret,
    x_pk: [u8; 32],
    k_dk: MlDk,
    k_ek_bytes: [u8; MLKEM_EK_LEN],
}

/// What the device holds about the responder (the enrolled public static key).
#[derive(Clone)]
pub struct ResponderPub {
    x_pk: [u8; 32],
    k_ek_bytes: [u8; MLKEM_EK_LEN], // ML-KEM-768 encapsulation key (1184 bytes)
}

impl ResponderPub {
    /// The responder's static X25519 public key (bound into an `Enrollment`).
    #[inline]
    pub fn x_pk(&self) -> [u8; 32] {
        self.x_pk
    }

    /// The responder's ML-KEM-768 encapsulation key bytes (public material — 1184 B). Used to
    /// serialize/inspect the provisioning blob.
    #[inline]
    pub fn k_ek_bytes(&self) -> &[u8] {
        &self.k_ek_bytes
    }

    /// Construct a `ResponderPub` from PROVISIONED public bytes — the metal path: a device holds
    /// the MSSP's PUBLIC key (X25519 32 B + ML-KEM-768 encaps key 1184 B), NEVER the private
    /// seeds (`from_seeds` is selftest-only, compiled out of cm5). Validates the ML-KEM encaps
    /// key encoding (rejects a malformed provisioning blob) so a bad blob fails at construction,
    /// not mid-handshake. `k_ek` must be exactly `MLKEM_EK_LEN` bytes.
    pub fn from_provisioned(x_pk: [u8; 32], k_ek: &[u8]) -> Option<ResponderPub> {
        if k_ek.len() != MLKEM_EK_LEN {
            return None;
        }
        ek_from_bytes(k_ek)?; // validate the ML-KEM encaps-key encoding (fail fast)
        let mut k_ek_bytes = [0u8; MLKEM_EK_LEN];
        k_ek_bytes.copy_from_slice(k_ek);
        Some(ResponderPub { x_pk, k_ek_bytes })
    }
}

impl ResponderStatic {
    /// Derive the responder static keypair deterministically from seeds (TRNG on
    /// metal, Gate R). `x_seed` -> X25519 static; `(d,z)` -> ML-KEM static.
    /// These are the MSSP's long-term PROVISIONED keys (the device knows the public
    /// halves from enrollment bootstrap), NOT per-session entropy.
    ///
    /// M4.4 #3: SELFTEST-ONLY. A metal device is always the initiator and never
    /// constructs a responder static, so this seeded path is compiled OUT of the
    /// device binary (a `compile_error!` already refuses `securechannel-selftest`
    /// together with `cm5`, so it can never reach metal).
    /// Also built by `securechannel-host-responder` (G19 super-PoP / responder-sim on a HOST: the operator's
    /// responder derives its long-term static from its own key file); refused with `cm5` / `cloud` like selftest.
    #[cfg(any(feature = "test-seeds", feature = "seeded-responder", feature = "node-static"))]
    pub fn from_seeds(x_seed: &[u8; 32], d: &[u8; 32], z: &[u8; 32]) -> Self {
        let x_sk = StaticSecret::from(*x_seed);
        let x_pk = PublicKey::from(&x_sk).to_bytes();
        let (k_dk, k_ek) = mlkem_keygen(d, z);
        let mut k_ek_bytes = [0u8; MLKEM_EK_LEN];
        k_ek_bytes.copy_from_slice(k_ek.to_bytes().as_slice());
        ResponderStatic {
            x_sk,
            x_pk,
            k_dk,
            k_ek_bytes,
        }
    }
    pub fn public(&self) -> ResponderPub {
        ResponderPub {
            x_pk: self.x_pk,
            k_ek_bytes: self.k_ek_bytes,
        }
    }
}

/// Per-session ephemeral randomness for the INITIATOR (device).
///
/// M4.3 #6: the fields are PRIVATE and the ONLY production constructor is
/// `from_entropy`, which draws from a fail-closed `EntropySource`. There is no
/// public seeded constructor outside `securechannel-selftest`, so on the metal
/// profile the ONLY way to obtain this is fresh hardware-TRNG output — a seeded
/// path is not just unused, it does not compile (see `entropy.rs`).
pub struct InitiatorRandomness {
    e_x_seed: [u8; 32], // ephemeral X25519
    e_k_d: [u8; 32],    // ephemeral ML-KEM keygen d
    e_k_z: [u8; 32],    // ephemeral ML-KEM keygen z
    m_es: [u8; 32],     // encaps randomness for the es step (to responder static)
}

impl InitiatorRandomness {
    /// PRODUCTION path: draw all four per-session ephemerals from the entropy
    /// source. On metal `e` is `MetalEntropy<HwTrng>`, which FAILS CLOSED if the
    /// TRNG is unavailable — so a session either uses fresh HW entropy or is not
    /// created at all. Never seeded on metal.
    pub fn from_entropy(
        e: &mut dyn crate::entropy::EntropySource,
    ) -> Result<Self, crate::entropy::EntropyError> {
        Ok(InitiatorRandomness {
            e_x_seed: e.fill_32()?,
            e_k_d: e.fill_32()?,
            e_k_z: e.fill_32()?,
            m_es: e.fill_32()?,
        })
    }

    /// SELFTEST-ONLY deterministic constructor (fixed seeds → reproducible KAT).
    /// Compiled out of the metal profile.
    #[cfg(feature = "test-seeds")]
    pub fn from_test_seeds(
        e_x_seed: [u8; 32],
        e_k_d: [u8; 32],
        e_k_z: [u8; 32],
        m_es: [u8; 32],
    ) -> Self {
        InitiatorRandomness { e_x_seed, e_k_d, e_k_z, m_es }
    }
}

/// Per-session ephemeral randomness for the RESPONDER. Same #6 discipline.
pub struct ResponderRandomness {
    re_x_seed: [u8; 32], // ephemeral X25519
    m_ee: [u8; 32],      // encaps randomness for the ee step (to device ephemeral)
}

impl ResponderRandomness {
    /// PRODUCTION path: fail-closed TRNG-sourced ephemerals.
    pub fn from_entropy(
        e: &mut dyn crate::entropy::EntropySource,
    ) -> Result<Self, crate::entropy::EntropyError> {
        Ok(ResponderRandomness {
            re_x_seed: e.fill_32()?,
            m_ee: e.fill_32()?,
        })
    }

    /// SELFTEST-ONLY deterministic constructor. Compiled out of the metal profile.
    #[cfg(feature = "test-seeds")]
    pub fn from_test_seeds(re_x_seed: [u8; 32], m_ee: [u8; 32]) -> Self {
        ResponderRandomness { re_x_seed, m_ee }
    }
}

/// Carried by the initiator between msg1 and msg2 (its private ephemerals + the
/// running symmetric state). Ephemeral secrets here are the forward-secrecy roots.
pub struct InitiatorPending {
    ss: SymmetricState,
    e_x_sk: StaticSecret,
    e_k_dk: MlDk,
}

/// The completed handshake for one party: its two transport CipherStates plus the
/// final transcript hash (channel-binding value).
pub struct Session {
    pub send: CipherState,
    pub recv: CipherState,
    pub handshake_hash: [u8; 32],
}

impl Session {
    /// Overwrite both transport keys (and the handshake hash) before the session is discarded — the
    /// rekey path (controlplane: 24 h re-handshake) must not leave an old key in memory.
    pub fn wipe(&mut self) {
        self.send.wipe();
        self.recv.wipe();
        for b in self.handshake_hash.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

// ---------------------------------------------------------------------------
// ml-kem wire (de)serialization helpers.
// ---------------------------------------------------------------------------

/// FIPS 203 §7.2 encapsulation-key input check (kept explicit: ml-kem 0.2.3 did not do it; 0.3 validates in
/// `EncapsulationKey::new` too — belt and braces, and the ACVP-checked rule stays ours): every
/// 12-bit coefficient of the 1152-byte t-part must be < q. Same rule as tlsprov's `mlkem_ek_ok`; both checked
/// against NIST's ACVP encapsulationKeyCheck vectors (os/build/kem-diff `acvp`).
fn ek_modulus_ok(b: &[u8]) -> bool {
    b.len() == 1184
        && b[..1152].chunks_exact(3).all(|c| {
            let a = c[0] as u16 | ((c[1] as u16 & 0x0f) << 8);
            let d = (c[1] as u16 >> 4) | ((c[2] as u16) << 4);
            a < 3329 && d < 3329
        })
}

fn ek_from_bytes(b: &[u8]) -> Option<MlEk> {
    if !ek_modulus_ok(b) {
        return None; // a peer key with an unreduced coefficient: refuse before any encapsulation
    }
    let enc = ml_kem::Key::<MlEk>::try_from(b).ok()?;
    MlEk::new(&enc).ok()
}
fn ct_from_bytes(b: &[u8]) -> Option<ml_kem::Ciphertext<MlKem768>> {
    ml_kem::Ciphertext::<MlKem768>::try_from(b).ok()
}

// ---------------------------------------------------------------------------
// Message 1 — initiator (device) -> responder:  e, es, s, sig
// ---------------------------------------------------------------------------

/// Build msg1 and return the wire bytes + the initiator's pending state.
/// `dev` is the device's PUF-anchored Ed25519 identity keypair.
pub fn initiator_write_msg1(
    dev: &KeyPair,
    resp_pub: &ResponderPub,
    rnd: &InitiatorRandomness,
    payload1: &[u8],
) -> Option<(HsMsg, InitiatorPending)> {
    let mut ss = SymmetricState::new(PROTOCOL_NAME);
    ss.mix_hash(PROLOGUE);
    // pre-message: the responder static keys the device knows from enrollment.
    ss.mix_hash(&resp_pub.x_pk);
    ss.mix_hash(&resp_pub.k_ek_bytes);

    let mut msg = HsMsg::new();

    // token e (hybrid ephemeral): X25519 pub + ML-KEM ephemeral ek, both cleartext.
    let e_x_sk = StaticSecret::from(rnd.e_x_seed);
    let e_x_pub = PublicKey::from(&e_x_sk).to_bytes();
    let (e_k_dk, e_k_ek) = mlkem_keygen(&rnd.e_k_d, &rnd.e_k_z);
    let mut e_k_ek_bytes = [0u8; MLKEM_EK_LEN];
    e_k_ek_bytes.copy_from_slice(e_k_ek.to_bytes().as_slice());
    ss.mix_hash(&e_x_pub);
    ss.mix_hash(&e_k_ek_bytes);
    if !msg.push(&e_x_pub) || !msg.push(&e_k_ek_bytes) {
        return None;
    }

    // token es (hybrid, to responder STATIC -> authenticates the responder):
    //   X25519(e, RS_x)  AND  ML-KEM.Encaps(RS_k).
    let rs_x = PublicKey::from(resp_pub.x_pk);
    let dh_es = e_x_sk.diffie_hellman(&rs_x).to_bytes();
    let rs_ek = ek_from_bytes(&resp_pub.k_ek_bytes)?;
    let (ct_es, ss_es) = rs_ek.encapsulate_deterministic(&Array(rnd.m_es));
    let mut ss_es_b = [0u8; 32];
    ss_es_b.copy_from_slice(ss_es.as_slice());
    ss.mix_hash(ct_es.as_slice());
    if !msg.push(ct_es.as_slice()) {
        return None;
    }
    ss.mix_key(&hybrid_combine(&ss_es_b, &dh_es));
    // Scrub the raw es shared secret once folded (defense-in-depth, auditor #3 spirit).
    scrub32(&mut ss_es_b);

    // token s: the device's Ed25519 identity, AEAD-encrypted under the es key.
    let mut id_pub = [0u8; 32];
    id_pub.copy_from_slice(&dev.pk[..]); // PublicKey derefs to [u8; 32]
    let c_id = ss.encrypt_and_hash(&id_pub)?;
    if !msg.push(c_id.as_slice()) {
        return None;
    }

    // token sig: Ed25519 signature over the CURRENT transcript hash `h` (device
    // authentication, bound to this responder + these ephemerals), then encrypted.
    let sig = dev.sk.sign(&ss.h, None);
    let c_sig = ss.encrypt_and_hash(&sig[..])?;
    if !msg.push(c_sig.as_slice()) {
        return None;
    }

    // optional handshake payload (also authenticated + encrypted).
    let c_pl = ss.encrypt_and_hash(payload1)?;
    if !msg.push(c_pl.as_slice()) {
        return None;
    }

    Some((
        msg,
        InitiatorPending {
            ss,
            e_x_sk,
            e_k_dk,
        },
    ))
}

/// The responder's view after reading msg1: the running state, the device
/// ephemerals it needs for msg2, and the decrypted msg1 payload.
pub struct ResponderPending {
    ss: SymmetricState,
    e_x_pub: [u8; 32],
    e_k_ek: MlEk,
    id: [u8; 32],
    pub payload1: HsRec,
}

impl ResponderPending {
    /// The initiator's Ed25519 identity, as msg1 carried it and its signature proved. A payload that names a key
    /// (pairing's `Enroll`) must name this one (Conductor 2026-12-17).
    pub fn initiator_identity(&self) -> &[u8; 32] {
        &self.id
    }
}

/// Parse msg1, authenticate the device, and derive the shared es key. Aborts
/// (fail-closed) on truncation, bad key material, AEAD failure (tamper OR wrong
/// responder static key), an unenrolled identity, or a bad signature.
pub fn responder_read_msg1(
    resp: &ResponderStatic,
    enrolled_device: &EdPub,
    msg: &[u8],
) -> Result<ResponderPending, NoiseErr> {
    responder_read_msg1_with(resp, |pk: &[u8; 32]| kdf::ct_eq(&pk[..], &enrolled_device[..]), msg)
}

/// As `responder_read_msg1`, with the enrollment decision supplied by the caller (G19 super-PoP: an allowlist of
/// device identities, looked up once from the decrypted identity — no trial decapsulation per allowlisted key).
/// `is_enrolled` must compare in constant time where that matters. Same fail-closed behaviour.
pub fn responder_read_msg1_with(
    resp: &ResponderStatic,
    is_enrolled: impl Fn(&[u8; 32]) -> bool,
    msg: &[u8],
) -> Result<ResponderPending, NoiseErr> {
    let mut ss = SymmetricState::new(PROTOCOL_NAME);
    ss.mix_hash(PROLOGUE);
    ss.mix_hash(&resp.x_pk);
    ss.mix_hash(&resp.k_ek_bytes);

    let mut off = 0usize;
    let take = |off: &mut usize, n: usize| -> Result<&[u8], NoiseErr> {
        if *off + n > msg.len() {
            return Err(NoiseErr::Truncated);
        }
        let s = &msg[*off..*off + n];
        *off += n;
        Ok(s)
    };

    // token e.
    let e_x_pub_s = take(&mut off, X_PUB_LEN)?;
    let mut e_x_pub = [0u8; 32];
    e_x_pub.copy_from_slice(e_x_pub_s);
    let e_k_ek_s = take(&mut off, MLKEM_EK_LEN)?;
    ss.mix_hash(&e_x_pub);
    ss.mix_hash(e_k_ek_s);
    let e_k_ek = ek_from_bytes(e_k_ek_s).ok_or(NoiseErr::BadKeyMaterial)?;

    // token es: responder decapsulates / DHs with its STATIC private keys.
    let ct_es_s = take(&mut off, MLKEM_CT_LEN)?;
    let dh_es = resp
        .x_sk
        .diffie_hellman(&PublicKey::from(e_x_pub))
        .to_bytes();
    let ct_es = ct_from_bytes(ct_es_s).ok_or(NoiseErr::BadKeyMaterial)?;
    let ss_es = resp.k_dk.decapsulate(&ct_es);
    let mut ss_es_b = [0u8; 32];
    ss_es_b.copy_from_slice(ss_es.as_slice());
    ss.mix_hash(ct_es_s);
    ss.mix_key(&hybrid_combine(&ss_es_b, &dh_es));
    scrub32(&mut ss_es_b);

    // token s: decrypt the device identity (AEAD failure here == tamper OR a wrong
    // responder static key, both of which diverge the es key -> ABORT).
    let c_id = take(&mut off, ED_PUB_LEN + AEAD_TAG_LEN)?;
    let id_pub_rec = ss.decrypt_and_hash(c_id)?;
    let id_pub_bytes = id_pub_rec.as_slice();
    // Enrollment gate: the identity MUST be an enrolled device (the caller's predicate).
    let id32: &[u8; 32] = id_pub_bytes.try_into().map_err(|_| NoiseErr::BadKeyMaterial)?;
    if !is_enrolled(id32) {
        return Err(NoiseErr::UnenrolledIdentity);
    }
    let device_pub = EdPub::from_slice(id_pub_bytes).map_err(|_| NoiseErr::BadKeyMaterial)?;

    // token sig: `h` here equals the value the device signed (both sides have just
    // MixHash'd c_id and nothing since). Capture it BEFORE decrypting the sig record.
    let signed_h = ss.h;
    let c_sig = take(&mut off, ED_SIG_LEN + AEAD_TAG_LEN)?;
    let sig_rec = ss.decrypt_and_hash(c_sig)?;
    let sig = EdSig::from_slice(sig_rec.as_slice()).map_err(|_| NoiseErr::BadSignature)?;
    device_pub
        .verify(signed_h, &sig)
        .map_err(|_| NoiseErr::BadSignature)?;

    // optional payload (rest of the message).
    let c_pl = &msg[off..];
    let payload1 = ss.decrypt_and_hash(c_pl)?;

    Ok(ResponderPending {
        ss,
        e_x_pub,
        e_k_ek,
        id: *id32,
        payload1,
    })
}

// ---------------------------------------------------------------------------
// Message 2 — responder -> initiator:  e, ee   (+ Split)
// ---------------------------------------------------------------------------

/// Build msg2, mix the forward-secret `ee` step, and Split into the responder's
/// transport session (send = responder->initiator, recv = initiator->responder).
pub fn responder_write_msg2(
    mut pend: ResponderPending,
    rnd: &ResponderRandomness,
    payload2: &[u8],
) -> Option<(HsMsg, Session)> {
    let mut msg = HsMsg::new();

    // token e (responder ephemeral X25519).
    let re_x_sk = StaticSecret::from(rnd.re_x_seed);
    let re_x_pub = PublicKey::from(&re_x_sk).to_bytes();
    pend.ss.mix_hash(&re_x_pub);
    if !msg.push(&re_x_pub) {
        return None;
    }

    // token ee (hybrid, EPHEMERAL-EPHEMERAL -> forward secrecy):
    //   X25519(re, e_x)  AND  ML-KEM.Encaps(e_k_ek).
    let dh_ee = re_x_sk
        .diffie_hellman(&PublicKey::from(pend.e_x_pub))
        .to_bytes();
    let (ct_ee, ss_ee) = pend.e_k_ek.encapsulate_deterministic(&Array(rnd.m_ee));
    let mut ss_ee_b = [0u8; 32];
    ss_ee_b.copy_from_slice(ss_ee.as_slice());
    pend.ss.mix_hash(ct_ee.as_slice());
    if !msg.push(ct_ee.as_slice()) {
        return None;
    }
    pend.ss.mix_key(&hybrid_combine(&ss_ee_b, &dh_ee));
    scrub32(&mut ss_ee_b);

    // key-confirmation payload (an AEAD tag the initiator verifies -> responder
    // authenticated to the initiator).
    let c_pl = pend.ss.encrypt_and_hash(payload2)?;
    if !msg.push(c_pl.as_slice()) {
        return None;
    }

    let (cs_i2r, cs_r2i) = pend.ss.split();
    Some((
        msg,
        Session {
            send: cs_r2i, // responder sends on the responder->initiator cipher
            recv: cs_i2r,
            handshake_hash: pend.ss.h,
        },
    ))
}

/// Parse msg2, mix `ee`, verify the responder's key-confirmation tag, and Split
/// into the initiator's transport session (send = initiator->responder).
pub fn initiator_read_msg2(
    pend: InitiatorPending,
    msg: &[u8],
) -> Result<(Session, HsRec), NoiseErr> {
    initiator_try_msg2(&pend, msg)
}

/// `initiator_read_msg2` without giving up `pend`: msg2 is unauthenticated until it decrypts, so a caller that may be
/// handed forged ones keeps the pending handshake for the genuine answer. A failed try leaves `pend` as it was.
pub fn initiator_try_msg2(
    pend: &InitiatorPending,
    msg: &[u8],
) -> Result<(Session, HsRec), NoiseErr> {
    let mut ss = pend.ss.clone();
    let mut off = 0usize;
    if X_PUB_LEN + MLKEM_CT_LEN > msg.len() {
        return Err(NoiseErr::Truncated);
    }
    let mut re_x_pub = [0u8; 32];
    re_x_pub.copy_from_slice(&msg[off..off + X_PUB_LEN]);
    off += X_PUB_LEN;
    ss.mix_hash(&re_x_pub);

    let ct_ee_s = &msg[off..off + MLKEM_CT_LEN];
    off += MLKEM_CT_LEN;
    let dh_ee = pend
        .e_x_sk
        .diffie_hellman(&PublicKey::from(re_x_pub))
        .to_bytes();
    let ct_ee = ct_from_bytes(ct_ee_s).ok_or(NoiseErr::BadKeyMaterial)?;
    let ss_ee = pend.e_k_dk.decapsulate(&ct_ee);
    let mut ss_ee_b = [0u8; 32];
    ss_ee_b.copy_from_slice(ss_ee.as_slice());
    ss.mix_hash(ct_ee_s);
    ss.mix_key(&hybrid_combine(&ss_ee_b, &dh_ee));
    scrub32(&mut ss_ee_b);

    // key confirmation: this decrypt fails if the responder derived a different ck
    // (e.g. the device used a WRONG responder static key) -> responder NOT authentic.
    let payload2 = ss.decrypt_and_hash(&msg[off..])?;

    let (cs_i2r, cs_r2i) = ss.split();
    Ok((
        Session {
            send: cs_i2r, // initiator sends on the initiator->responder cipher
            recv: cs_r2i,
            handshake_hash: ss.h,
        },
        payload2,
    ))
}

// ===========================================================================
// The [P19-noise] gate — full handshake + the six required property proofs.
// All DETERMINISTIC (seeded ephemerals); real TRNG/PUF/PKI = metal (Gate R).
//
// The ENTIRE test harness below is behind `securechannel-selftest`: it uses the
// deterministic seed constructors + `key_for_test`, both of which are compiled
// OUT of the metal profile (auditor #4/#6). The production handshake functions
// above carry NO test coupling.
// ===========================================================================

/// Deterministic test seeds, all distinct + domain-labelled (never all-zero).
#[cfg(feature = "test-seeds")]
pub struct TestVectors {
    pub dev: KeyPair,
    pub resp: ResponderStatic,
    pub irand: InitiatorRandomness,
    pub rrand: ResponderRandomness,
}

#[cfg(feature = "test-seeds")]
pub fn test_vectors() -> TestVectors {
    let dev = KeyPair::from_seed(ed25519_compact::Seed::new(sha256::digest(
        b"HEQK-M4.2b-device-PUF-identity",
    )));
    let resp = ResponderStatic::from_seeds(
        &sha256::digest(b"HEQK-M4.2b-resp-static-x25519"),
        &sha256::digest(b"HEQK-M4.2b-resp-static-mlkem-d"),
        &sha256::digest(b"HEQK-M4.2b-resp-static-mlkem-z"),
    );
    let irand = InitiatorRandomness::from_test_seeds(
        sha256::digest(b"HEQK-M4.2b-init-eph-x25519"),
        sha256::digest(b"HEQK-M4.2b-init-eph-mlkem-d"),
        sha256::digest(b"HEQK-M4.2b-init-eph-mlkem-z"),
        sha256::digest(b"HEQK-M4.2b-init-encaps-es-m"),
    );
    let rrand = ResponderRandomness::from_test_seeds(
        sha256::digest(b"HEQK-M4.2b-resp-eph-x25519"),
        sha256::digest(b"HEQK-M4.2b-resp-encaps-ee-m"),
    );
    TestVectors {
        dev,
        resp,
        irand,
        rrand,
    }
}

/// Drive a full initiator<->responder handshake. Returns both sessions on success.
#[cfg(feature = "test-seeds")]
pub fn run_handshake(tv: &TestVectors) -> Option<(Session, Session)> {
    let (msg1, ipend) =
        initiator_write_msg1(&tv.dev, &tv.resp.public(), &tv.irand, b"hello-from-device")?;
    let rpend = responder_read_msg1(&tv.resp, &tv.dev.pk, msg1.as_slice()).ok()?;
    // The device's msg1 payload was delivered + authenticated to the responder.
    if rpend.payload1.as_slice() != b"hello-from-device" {
        return None;
    }
    let (msg2, rsession) = responder_write_msg2(rpend, &tv.rrand, b"welcome")?;
    let (isession, _p2) = initiator_read_msg2(ipend, msg2.as_slice()).ok()?;
    Some((isession, rsession))
}

/// Prove the hybrid combiner binds BOTH legs: changing either the ML-KEM ss or the
/// X25519 ss changes the derived key. So the transport key is secure if EITHER
/// primitive holds (an attacker who breaks only one still lacks the other's input).
#[cfg(feature = "test-seeds")]
fn hybrid_either_leg_binds() -> bool {
    let a = sha256::digest(b"mlkem-ss");
    let b = sha256::digest(b"x25519-ss");
    let z = [0u8; 32];
    let full = hybrid_combine(&a, &b);
    let no_pq = hybrid_combine(&z, &b); // ML-KEM leg missing
    let no_ec = hybrid_combine(&a, &z); // X25519 leg missing
    let neither = hybrid_combine(&z, &z);
    !kdf::ct_eq(&full, &no_pq)
        && !kdf::ct_eq(&full, &no_ec)
        && !kdf::ct_eq(&full, &neither)
        && !kdf::ct_eq(&no_pq, &no_ec)
}

/// The [P19-noise] self-test: full handshake + all six required properties.
#[cfg(feature = "test-seeds")]
pub fn noise_selftest() -> bool {
    let tv = test_vectors();
    let mut all = true;

    // (A) Full handshake -> MATCHING transport keys, correctly crossed.
    let (mut isess, mut rsess) = match run_handshake(&tv) {
        Some(s) => s,
        None => {
            kprint!("   [A] handshake FAILED to complete\n");
            return false;
        }
    };
    let keys_match = kdf::ct_eq(&isess.send.key_for_test(), &rsess.recv.key_for_test())
        && kdf::ct_eq(&isess.recv.key_for_test(), &rsess.send.key_for_test());
    // send != recv within a party (separate directions, independent keys).
    let dirs_separate = !kdf::ct_eq(&isess.send.key_for_test(), &isess.recv.key_for_test());
    let hh_match = kdf::ct_eq(&isess.handshake_hash, &rsess.handshake_hash);
    kprint!(
        "   [A] handshake completes · i.send==r.recv & i.recv==r.send {} · send!=recv {} · transcript-hash agree {}\n",
        if keys_match { "OK" } else { "MISMATCH" },
        if dirs_separate { "OK" } else { "SHARED!" },
        if hh_match { "OK" } else { "MISMATCH" }
    );
    all &= keys_match && dirs_separate && hh_match;

    // (B) A transport record round-trips (confidentiality + integrity) and a
    //     REPLAY of it is REJECTED (nonce counter has advanced).
    let plaintext = b"evidence-record-42";
    let mut recbuf = [0u8; 64];
    let rlen = isess.send.encrypt_into(b"", plaintext, &mut recbuf).unwrap_or(0);
    let mut ptbuf = [0u8; 64];
    let got = rsess.recv.decrypt_into(b"", &recbuf[..rlen], &mut ptbuf);
    let rt_ok = matches!(&got, Ok(n) if kdf::ct_eq(&ptbuf[..*n], plaintext));
    // Replay the SAME record: receiver is now at n=1, so it must reject.
    let mut ptbuf2 = [0u8; 64];
    let replay = rsess.recv.decrypt_into(b"", &recbuf[..rlen], &mut ptbuf2);
    let replay_rejected = replay == Err(NoiseErr::AeadAuth);
    kprint!(
        "   [B] transport record round-trip {} · replayed record rejected {}\n",
        if rt_ok { "OK" } else { "FAIL" },
        if replay_rejected { "OK" } else { "ACCEPTED!" }
    );
    all &= rt_ok && replay_rejected;

    // (C) A TAMPERED handshake msg1 -> responder ABORTS (AEAD auth fails).
    let (msg1, _ip) =
        initiator_write_msg1(&tv.dev, &tv.resp.public(), &tv.irand, b"x").unwrap();
    let mut msg1b = [0u8; HS_MSG_MAX];
    let m1len = msg1.len();
    msg1b[..m1len].copy_from_slice(msg1.as_slice());
    msg1b[m1len - 1] ^= 0x01; // flip a byte in the (encrypted) tail
    let tamper_abort = responder_read_msg1(&tv.resp, &tv.dev.pk, &msg1b[..m1len]).is_err();
    kprint!(
        "   [C] tampered handshake message -> abort {}\n",
        if tamper_abort { "OK" } else { "ACCEPTED!" }
    );
    all &= tamper_abort;

    // (D) WRONG responder static key -> handshake ABORTS. The device is given an
    //     unenrolled responder public key; the real responder decaps with its real
    //     key -> the es key diverges -> msg1's identity record fails to decrypt.
    let wrong_resp = ResponderStatic::from_seeds(
        &sha256::digest(b"WRONG-resp-x25519"),
        &sha256::digest(b"WRONG-resp-mlkem-d"),
        &sha256::digest(b"WRONG-resp-mlkem-z"),
    );
    let (msg1_w, _ipw) =
        initiator_write_msg1(&tv.dev, &wrong_resp.public(), &tv.irand, b"x").unwrap();
    // real responder tries to read a msg1 built for a DIFFERENT static key.
    let wrongkey_abort = responder_read_msg1(&tv.resp, &tv.dev.pk, msg1_w.as_slice()).is_err();
    kprint!(
        "   [D] wrong responder static key -> abort {}\n",
        if wrongkey_abort { "OK" } else { "ACCEPTED!" }
    );
    all &= wrongkey_abort;

    // (E) UNENROLLED / forged device identity -> responder ABORTS. A different
    //     device identity signs a valid handshake, but it is not the enrolled key.
    let rogue = KeyPair::from_seed(ed25519_compact::Seed::new(sha256::digest(b"ROGUE-device")));
    let (msg1_r, _ipr) =
        initiator_write_msg1(&rogue, &tv.resp.public(), &tv.irand, b"x").unwrap();
    let unenrolled_abort = matches!(
        responder_read_msg1(&tv.resp, &tv.dev.pk, msg1_r.as_slice()),
        Err(NoiseErr::UnenrolledIdentity)
    );
    kprint!(
        "   [E] unenrolled device identity -> abort {}\n",
        if unenrolled_abort { "OK" } else { "ACCEPTED!" }
    );
    all &= unenrolled_abort;

    // (F) Hybrid: the combiner binds BOTH the ML-KEM and X25519 legs (secure if
    //     either holds), and forward secrecy: fresh ephemerals -> different keys.
    let hybrid_ok = hybrid_either_leg_binds();
    let mut tv2 = test_vectors();
    // Different per-session ephemerals (same statics) -> forward secrecy.
    tv2.irand = InitiatorRandomness::from_test_seeds(
        sha256::digest(b"HEQK-M4.2b-DIFFERENT-init-eph-x"),
        sha256::digest(b"HEQK-M4.2b-DIFFERENT-init-eph-d"),
        sha256::digest(b"HEQK-M4.2b-DIFFERENT-init-eph-z"),
        sha256::digest(b"HEQK-M4.2b-init-encaps-es-m"),
    );
    tv2.rrand = ResponderRandomness::from_test_seeds(
        sha256::digest(b"HEQK-M4.2b-DIFFERENT-resp-eph-x"),
        sha256::digest(b"HEQK-M4.2b-resp-encaps-ee-m"),
    );
    let fs_ok = match (run_handshake(&tv), run_handshake(&tv2)) {
        (Some((s1, _)), Some((s2, _))) => {
            !kdf::ct_eq(&s1.send.key_for_test(), &s2.send.key_for_test())
        }
        _ => false,
    };
    kprint!(
        "   [F] hybrid combiner binds both legs {} · forward-secrecy (fresh ephemerals -> new key) {}\n",
        if hybrid_ok { "OK" } else { "FAIL" },
        if fs_ok { "OK" } else { "FAIL" }
    );
    all &= hybrid_ok && fs_ok;

    all
}

/// `[P-rekey]` (W4) — the rekeying record layer over a real handshake's transport keys (in-process loopback).
#[cfg(feature = "test-seeds")]
pub fn rekey_selftest() -> bool {
    let tv = test_vectors();
    let Some((i, r)) = run_handshake(&tv) else { return false };
    let pol = RekeyPolicy { max_records: 4, max_bytes: 1 << 30, max_ms: 60_000 };
    let ad = b"W4-rekey";
    let mut tx = RecordTx::new(i.send.clone(), 0, pol);
    let mut rx = r.recv.into_record_rx();
    let mut out = [0u8; 64];
    let seal = |tx: &mut RecordTx, pt: &[u8], t: i64| -> ([u8; 64], usize) {
        let mut b = [0u8; 64];
        let n = tx.seal(ad, pt, &mut b, t).unwrap_or(0);
        (b, n)
    };
    // (1) unarmed: epoch 0 is byte-identical to the legacy seal_record (an old peer opens it); no rekey past
    //     the record threshold until the peer's capability arms it
    let (r0, n0) = seal(&mut tx, b"r0", 0);
    let mut lb = [0u8; 64];
    let ln = i.send.clone().seal_record(ad, b"r0", &mut lb).unwrap_or(1);
    let mut legacy = r.recv.into_anti_replay();
    let compat = n0 == ln && r0[..n0] == lb[..ln] && legacy.open_record(ad, &r0[..n0], &mut out).is_ok();
    let mut unarmed = rx.open(ad, &r0[..n0], &mut out, 0).is_ok();
    for _ in 0..5 {
        let (b, n) = seal(&mut tx, b"rN", 1);
        unarmed &= rx.open(ad, &b[..n], &mut out, 1).is_ok();
    }
    unarmed &= tx.epoch() == 0 && rx.epoch() == 0;
    // (2) armed: 4 records per epoch. Epoch 1: deliver two, hold two (in flight).
    tx.arm();
    let e1: [([u8; 64], usize); 4] = core::array::from_fn(|_| seal(&mut tx, b"epoch-1", 10));
    let mut cont = tx.epoch() == 1 && rx.open(ad, &e1[0].0[..e1[0].1], &mut out, 10).is_ok() && rx.open(ad, &e1[1].0[..e1[1].1], &mut out, 11).is_ok() && rx.epoch() == 1;
    let old_key_dead = legacy.open_record(ad, &e1[0].0[..e1[0].1], &mut out) == Err(NoiseErr::AeadAuth);
    let (e2a, n2a) = seal(&mut tx, b"epoch-2", 100);
    cont &= tx.epoch() == 2 && rx.open(ad, &e2a[..n2a], &mut out, 100).is_ok() && rx.epoch() == 2 && rx.holds_prev();
    // (3) a reordered epoch-1 record inside the grace window is accepted once; replays refused; rollback refused
    let reorder = rx.open(ad, &e1[3].0[..e1[3].1], &mut out, 200).is_ok();
    let replays = rx.open(ad, &e1[3].0[..e1[3].1], &mut out, 201) == Err(NoiseErr::Replay)
        && rx.open(ad, &e2a[..n2a], &mut out, 202) == Err(NoiseErr::Replay);
    let rollback = rx.open(ad, &r0[..n0], &mut out, 203) == Err(NoiseErr::Stale);
    // (4) forgery: a genuine record re-labelled as the next epoch, and a flipped tag, fail closed; the receiver
    //     does not move and the genuine record still opens afterwards
    let mut fake = e2a;
    fake[4] = 3; // seq high word: epoch 3
    let (e2b, n2b) = seal(&mut tx, b"epoch-2b", 300);
    let mut flip = e2b;
    flip[n2b - 1] ^= 1;
    let forgery = rx.open(ad, &fake[..n2a], &mut out, 300) == Err(NoiseErr::AeadAuth)
        && rx.open(ad, &flip[..n2b], &mut out, 301) == Err(NoiseErr::AeadAuth)
        && rx.epoch() == 2
        && rx.open(ad, &e2b[..n2b], &mut out, 302).is_ok();
    // (5) old-key retirement: after the grace window the epoch-1 key is wiped; its last held record is stale
    let retired = rx.open(ad, &e1[2].0[..e1[2].1], &mut out, 100 + REKEY_GRACE_MS + 1) == Err(NoiseErr::Stale) && !rx.holds_prev();
    // (6) the time threshold (2 records into epoch 2, one hour later) and the byte threshold (other direction)
    let (e3, n3) = seal(&mut tx, b"epoch-3", 100 + pol.max_ms);
    let by_time = tx.epoch() == 3 && rx.open(ad, &e3[..n3], &mut out, 100 + pol.max_ms).is_ok() && rx.epoch() == 3;
    let mut tx2 = RecordTx::new(r.send.clone(), 0, RekeyPolicy { max_records: 1 << 20, max_bytes: 100, max_ms: 1 << 40 });
    tx2.arm();
    let mut rx2 = i.recv.into_record_rx();
    let mut by_bytes = true;
    for k in 0..3 {
        let (b, n) = seal(&mut tx2, &[0x5a; 40], k);
        by_bytes &= rx2.open(ad, &b[..n], &mut out, k).is_ok();
    }
    by_bytes &= tx2.epoch() == 0;
    let (b, n) = seal(&mut tx2, &[0x5a; 40], 3);
    by_bytes &= tx2.epoch() == 1 && rx2.open(ad, &b[..n], &mut out, 3).is_ok() && rx2.epoch() == 1;
    // (7) lost epochs: the receiver follows 3 silent rekeys, refuses a jump past REKEY_MAX_SKIP
    for _ in 0..3 {
        tx.rekey(500);
    }
    let (s6, n6) = seal(&mut tx, b"epoch-6", 500);
    let mut skip = rx.open(ad, &s6[..n6], &mut out, 500).is_ok() && rx.epoch() == 6;
    for _ in 0..REKEY_MAX_SKIP + 1 {
        tx.rekey(600);
    }
    let (s11, n11) = seal(&mut tx, b"epoch-11", 600);
    skip &= rx.open(ad, &s11[..n11], &mut out, 600) == Err(NoiseErr::Stale) && rx.epoch() == 6;
    // (8) an unarmed sender stops at 2^32 records (never wraps into the next epoch's sequence space); armed it rekeys;
    //     a wiped sender seals nothing
    let mut cs = i.send.clone();
    cs.n = 0xffff_fffe;
    let mut ux = RecordTx::new(cs.clone(), 0, pol);
    let mut ax = RecordTx::new(cs, 0, pol);
    ax.arm();
    let mut b = [0u8; 64];
    let mut wall = ux.seal(ad, b"x", &mut b, 0).is_some() && ux.seal(ad, b"x", &mut b, 0).is_none() && ux.exhausted();
    wall &= ax.seal(ad, b"x", &mut b, 0).is_some() && ax.seal(ad, b"x", &mut b, 0).is_some() && ax.epoch() == 1 && !ax.exhausted();
    ax.wipe();
    wall &= ax.seal(ad, b"x", &mut b, 0).is_none();
    let pass = compat && unarmed && cont && old_key_dead && reorder && replays && rollback && forgery && retired && by_time && by_bytes && skip && wall;
    kprint!(" [P-rekey] {} — Noise in-session rekey (§11.3) on the datagram record layer, EL1, wire unchanged: epoch 0 byte-identical to the legacy record={} unarmed sender never rekeys={} armed: records continue across epochs={} the old key cannot open the new epoch={} a reordered previous-epoch record inside the {} ms grace accepted={} replays refused={} epoch rollback refused (Stale)={} forged next-epoch / flipped tag fail closed, receiver unmoved={} previous key retired after the grace window={} time threshold={} byte threshold={} follows {} silent rekeys, refuses more={} unarmed sender stops at 2^32 / armed rekeys / wiped seals nothing={} | tx epoch={} next seq={:#x} rx epoch={}\n",
        if pass { "PASS" } else { "FAIL" }, compat, unarmed, cont, old_key_dead, REKEY_GRACE_MS, reorder, replays, rollback, forgery, retired, by_time, by_bytes, 3, skip, wall, tx.epoch(), tx.next_seq(), rx.epoch());
    pass
}

/// HTP v2 (ADR 0083): the handshake's datagrams under the 8-byte outer header.
/// ```text
/// type 1:  header (index = the initiator's own) ‖ total_len u16 LE ‖ offset u16 LE ‖ fragment of msg1
/// type 2:  header (index = the initiator's)     ‖ responder's index u32 LE ‖ total_len ‖ offset ‖ fragment of msg2
/// ```
/// The header is `type ‖ 0 0 0 ‖ index u32 LE`. The indices are not authenticated by the handshake: a changed
/// one only makes the session fail.
pub mod htp_hs {
    use super::{hs_chunk, HS_DGRAM_MAX};
    pub const HEADER: usize = 8;
    pub const INIT: u8 = 1;
    pub const RESPONSE: u8 = 2;
    /// Cookie reply (section 5): header (index = the initiator's, from the type 1 it answers) ‖ cookie.
    pub const COOKIE: u8 = 3;
    /// The cookie's length: the first 16 bytes of HMAC-SHA256 (the responder's `edge::Msg1DosGuard`).
    pub const COOKIE_LEN: usize = 16;
    /// A type 1 datagram whose reserved byte 1 is this carries the cookie after the header.
    pub const FLAG_COOKIE: u8 = 1;
    /// Outer type 7: msg1 of the handshake with device signature suites (`PROTOCOL_NAME_SUITES`), framed as type 1
    /// (cookie flag included). A node without suites drops it as an unknown type.
    #[cfg(feature = "suite2")]
    pub const INIT_SUITES: u8 = 7;
    /// The most a handshake datagram grows by: the header, and the responder's index in a response or the cookie.
    pub const EXTRA: usize = HEADER + COOKIE_LEN;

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

    /// A cookie reply for the initiator whose index is `index` (24 bytes, smaller than any msg1 datagram).
    pub fn cookie_reply(index: u32, cookie: &[u8; COOKIE_LEN]) -> [u8; HEADER + COOKIE_LEN] {
        let mut d = [0u8; HEADER + COOKIE_LEN];
        d[0] = COOKIE;
        d[4..8].copy_from_slice(&index.to_le_bytes());
        d[HEADER..].copy_from_slice(cookie);
        d
    }

    /// `msg` as type 1 datagrams that each carry `cookie` (the retry after a cookie reply).
    pub fn chunk_cookie(index: u32, cookie: &[u8; COOKIE_LEN], msg: &[u8], mut emit: impl FnMut(&[u8]) -> bool) -> bool {
        hs_chunk(msg, |framed| {
            let mut d = [0u8; EXTRA + HS_DGRAM_MAX];
            d[0] = INIT;
            d[1] = FLAG_COOKIE;
            d[4..8].copy_from_slice(&index.to_le_bytes());
            d[HEADER..HEADER + COOKIE_LEN].copy_from_slice(cookie);
            let n = HEADER + COOKIE_LEN;
            let Some(dst) = d.get_mut(n..n + framed.len()) else { return false };
            dst.copy_from_slice(framed);
            emit(&d[..n + framed.len()])
        })
    }

    /// msg1 with suites as type 7 datagrams for `index`, each echoing `cookie` if one is given (the retry after a
    /// cookie reply). The layout is type 1's.
    #[cfg(feature = "suite2")]
    pub fn chunk_suites(index: u32, cookie: Option<&[u8; COOKIE_LEN]>, msg: &[u8], mut emit: impl FnMut(&[u8]) -> bool) -> bool {
        hs_chunk(msg, |framed| {
            let mut d = [0u8; EXTRA + HS_DGRAM_MAX];
            d[0] = INIT_SUITES;
            d[4..8].copy_from_slice(&index.to_le_bytes());
            let mut n = HEADER;
            if let Some(c) = cookie {
                d[1] = FLAG_COOKIE;
                d[HEADER..HEADER + COOKIE_LEN].copy_from_slice(c);
                n += COOKIE_LEN;
            }
            let Some(dst) = d.get_mut(n..n + framed.len()) else { return false };
            dst.copy_from_slice(framed);
            emit(&d[..n + framed.len()])
        })
    }

    /// Every handshake datagram, cookies included.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Hs<'a> {
        /// Type 1: the initiator's index, the echoed cookie (if any), the chunk for `HsReasm::feed`.
        Init { index: u32, cookie: Option<[u8; COOKIE_LEN]>, chunk: &'a [u8] },
        /// Type 7: as `Init`, for the handshake with device signature suites.
        #[cfg(feature = "suite2")]
        InitSuites { index: u32, cookie: Option<[u8; COOKIE_LEN]>, chunk: &'a [u8] },
        /// Type 2: the initiator's index, the responder's index, the chunk.
        Response { index: u32, responder: u32, chunk: &'a [u8] },
        /// Type 3: the initiator's index and the cookie to echo.
        Cookie { index: u32, cookie: [u8; COOKIE_LEN] },
    }

    /// Like `parse`, and also reads cookie replies and type 1 datagrams that echo a cookie. None: not a handshake
    /// datagram of this format (another type, a reserved byte that is not allowed, short, a cookie reply of the
    /// wrong length).
    pub fn parse_any(d: &[u8]) -> Option<Hs<'_>> {
        let (h, rest) = d.split_first_chunk::<HEADER>()?;
        if h[2..4] != [0; 2] {
            return None;
        }
        let index = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        match (h[0], h[1]) {
            (INIT, 0) => Some(Hs::Init { index, cookie: None, chunk: rest }),
            (INIT, FLAG_COOKIE) => {
                let (c, chunk) = rest.split_first_chunk::<COOKIE_LEN>()?;
                Some(Hs::Init { index, cookie: Some(*c), chunk })
            }
            (RESPONSE, 0) => {
                let (r, chunk) = rest.split_first_chunk::<4>()?;
                Some(Hs::Response { index, responder: u32::from_le_bytes(*r), chunk })
            }
            #[cfg(feature = "suite2")]
            (INIT_SUITES, 0) => Some(Hs::InitSuites { index, cookie: None, chunk: rest }),
            #[cfg(feature = "suite2")]
            (INIT_SUITES, FLAG_COOKIE) => {
                let (c, chunk) = rest.split_first_chunk::<COOKIE_LEN>()?;
                Some(Hs::InitSuites { index, cookie: Some(*c), chunk })
            }
            (COOKIE, 0) if rest.len() == COOKIE_LEN => Some(Hs::Cookie { index, cookie: rest.try_into().ok()? }),
            _ => None,
        }
    }
}

/// HTP v2 (ADR 0083): a transport record of the session, from the built record layer.
/// ```text
/// header (type 4 ‖ 0 0 0 ‖ the RECEIVER's index u32 LE) ‖ LE64 seq ‖ ct ‖ tag
/// ```
/// The header is the associated data; the first sealed byte names the stream, the rest is the stream's own bytes
/// as they are today. `[P-htp-rec]` shows this is byte for byte what `htp-wire` writes.
pub mod htp_rec {
    use super::{AntiReplayRx, CipherState, NoiseErr, RecordRx, RecordTx, AEAD_TAG_LEN, RECORD_SEQ_LEN};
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

    /// Seal `body` of `stream` for the peer whose index is `index`, under one fixed key. The datagram's length.
    pub fn seal(send: &mut CipherState, index: u32, stream: u8, body: &[u8], out: &mut [u8]) -> Option<usize> {
        frame(index, stream, body, out, |h, pt, rest| send.seal_record(h, pt, rest))
    }

    /// `seal` over the rekey-aware sender (Conductor 2026-12-17): the session's transport records. An ARMED
    /// `RecordTx` changes key by itself at the section 4 thresholds (2^20 records, 1 GiB, one hour); the record's
    /// sequence carries the epoch, so `open_rx` follows it.
    pub fn seal_tx(tx: &mut RecordTx, index: u32, stream: u8, body: &[u8], out: &mut [u8], now_ms: i64) -> Option<usize> {
        frame(index, stream, body, out, |h, pt, rest| tx.seal(h, pt, rest, now_ms))
    }

    /// Open a transport record addressed to our index `own`, under one fixed key: the stream and the length of its
    /// bytes in `out`. Not a transport record, or not for `own`: `Truncated`, and the window is untouched.
    pub fn open(rx: &mut AntiReplayRx, own: u32, d: &[u8], out: &mut [u8]) -> Result<(u8, usize), NoiseErr> {
        unframe(own, d, out, |h, rec, pt| rx.open_record(h, rec, pt))
    }

    /// `open` over the rekey-aware receiver: follows the sender's key epochs (`Stale` for an epoch no longer held).
    pub fn open_rx(rx: &mut RecordRx, own: u32, d: &[u8], out: &mut [u8], now_ms: i64) -> Result<(u8, usize), NoiseErr> {
        unframe(own, d, out, |h, rec, pt| rx.open(h, rec, pt, now_ms))
    }

    fn frame(
        index: u32,
        stream: u8,
        body: &[u8],
        out: &mut [u8],
        seal: impl FnOnce(&[u8], &[u8], &mut [u8]) -> Option<usize>,
    ) -> Option<usize> {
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
        let n = seal(&h, &pt[..1 + body.len()], rest)?;
        head.copy_from_slice(&h);
        Some(HEADER + n)
    }

    fn unframe(
        own: u32,
        d: &[u8],
        out: &mut [u8],
        open: impl FnOnce(&[u8], &[u8], &mut [u8]) -> Result<usize, NoiseErr>,
    ) -> Result<(u8, usize), NoiseErr> {
        let Some((h, rec)) = d.split_first_chunk::<HEADER>() else { return Err(NoiseErr::Truncated) };
        if h[0] != TRANSPORT || h[1..4] != [0; 3] || h[4..8] != own.to_le_bytes() {
            return Err(NoiseErr::Truncated);
        }
        let mut pt = [0u8; 1 + BODY_MAX];
        let n = open(h, rec, &mut pt)?;
        // an empty plaintext names no stream
        let (Some(stream), Some(body)) = (pt[..n].first(), pt.get(1..n)) else { return Err(NoiseErr::Truncated) };
        out.get_mut(..body.len()).ok_or(NoiseErr::Truncated)?.copy_from_slice(body);
        Ok((*stream, body.len()))
    }
}

/// `htp_hs` and `htp_rec` against each other (#1815, Conductor 2026-12-17 item 1): the handshake datagrams the chunker
/// writes are what `parse` reads and `HsReasm` reassembles, and a record `htp_rec::seal` writes is what `open` reads,
/// for the addressed index only, once.
#[cfg(feature = "test-seeds")]
pub fn htp_framing_selftest() -> bool {
    let mut msg = [0u8; 1500];
    for (i, b) in msg.iter_mut().enumerate() {
        *b = (i * 7 + 3) as u8;
    }
    let mut hs_ok = true;
    for (kind, resp) in [(htp_hs::INIT, None), (htp_hs::RESPONSE, Some(0x0102_0304u32))] {
        let mut re = HsReasm::new();
        let (mut done, mut bad, mut n) = (0usize, false, 0usize);
        let sent = htp_hs::chunk(kind, 0xA1B2_C3D4, resp, &msg, |d| {
            n += 1;
            match htp_hs::parse(d) {
                Some((k, idx, r, c)) if k == kind && idx == 0xA1B2_C3D4 && r == resp => match re.feed(c) {
                    Ok(Some(len)) => done = len,
                    Ok(None) => {}
                    Err(()) => bad = true,
                },
                _ => bad = true,
            }
            true
        });
        hs_ok &= sent && !bad && n > 1 && done == msg.len() && re.message() == &msg[..];
    }
    // a response needs the responder's index, an init must not carry one, other types are refused
    // the cookie path: reply -> parse_any, then the retry carries the cookie in every datagram and reassembles
    let ck = [0x5Au8; htp_hs::COOKIE_LEN];
    let cr = htp_hs::cookie_reply(0xA1B2_C3D4, &ck);
    hs_ok &= cr.len() == 24 && htp_hs::parse_any(&cr) == Some(htp_hs::Hs::Cookie { index: 0xA1B2_C3D4, cookie: ck });
    hs_ok &= htp_hs::parse(&cr).is_none() && htp_hs::parse_any(&cr[..23]).is_none();
    let mut re = HsReasm::new();
    let (mut done, mut bad) = (0usize, false);
    hs_ok &= htp_hs::chunk_cookie(0xA1B2_C3D4, &ck, &msg, |d| {
        match htp_hs::parse_any(d) {
            Some(htp_hs::Hs::Init { index: 0xA1B2_C3D4, cookie: Some(c), chunk }) if c == ck => match re.feed(chunk) {
                Ok(Some(len)) => done = len,
                Ok(None) => {}
                Err(()) => bad = true,
            },
            _ => bad = true,
        }
        // the older reader refuses a cookie-bearing datagram rather than misread it
        bad |= htp_hs::parse(d).is_some();
        true
    });
    hs_ok &= !bad && done == msg.len() && re.message() == &msg[..];
    hs_ok &= !htp_hs::chunk(htp_hs::INIT, 1, Some(2), &msg, |_| true)
        && !htp_hs::chunk(htp_hs::RESPONSE, 1, None, &msg, |_| true)
        && !htp_hs::chunk(3, 1, None, &msg, |_| true)
        && htp_hs::parse(&[1, 0, 0, 1, 0, 0, 0, 0, 0]).is_none();

    let tv = test_vectors();
    let Some((mut i, r)) = run_handshake(&tv) else { return false };
    let mut rx = r.recv.into_anti_replay();
    let body = b"storage stream bytes";
    let mut d = [0u8; 1500];
    let mut out = [0u8; 1500];
    let n = htp_rec::seal(&mut i.send, 9, htp_rec::STORAGE, body, &mut d).unwrap_or(0);
    let wrong = htp_rec::open(&mut rx, 10, &d[..n], &mut out) == Err(NoiseErr::Truncated);
    let right = htp_rec::open(&mut rx, 9, &d[..n], &mut out) == Ok((htp_rec::STORAGE, body.len())) && &out[..body.len()] == body;
    let replay = htp_rec::open(&mut rx, 9, &d[..n], &mut out).is_err();
    let big = htp_rec::seal(&mut i.send, 9, htp_rec::STORAGE, &[0u8; htp_rec::BODY_MAX + 1], &mut d).is_none();
    // the session form across key epochs: an armed sender at max_records = 4 changes key twice in 10 records,
    // and the rekey-aware receiver opens every one (the fixed-key form cannot after the first change)
    let tv2 = test_vectors();
    let Some((i2, r2)) = run_handshake(&tv2) else { return false };
    let pol = RekeyPolicy { max_records: 4, max_bytes: 1 << 30, max_ms: 60_000 };
    let mut tx = RecordTx::new(i2.send.clone(), 0, pol);
    tx.arm();
    let mut rrx = r2.recv.into_record_rx();
    let mut fixed = r2.recv.into_anti_replay();
    let (mut all, mut fixed_failed) = (true, false);
    for k in 0..10u8 {
        let m = htp_rec::seal_tx(&mut tx, 9, htp_rec::STORAGE, &[k; 33], &mut d, 10 + k as i64).unwrap_or(0);
        all &= htp_rec::open_rx(&mut rrx, 9, &d[..m], &mut out, 10 + k as i64) == Ok((htp_rec::STORAGE, 33)) && out[..33] == [k; 33];
        fixed_failed |= htp_rec::open(&mut fixed, 9, &d[..m], &mut out).is_err();
    }
    let epochs_ok = all && tx.epoch() >= 2 && rrx.epoch() == tx.epoch() && fixed_failed;
    let rec_ok = n == htp_rec::OVERHEAD + body.len() && wrong && right && replay && big && epochs_ok;
    crate::console(format_args!(
        "  [P-htp-framing] handshake datagrams chunk -> parse -> reassemble (init + response + cookie reply and echo; malformed refused)={} | transport record seal -> open (other index refused, replay refused, oversize refused; across 2 key epochs with seal_tx -> open_rx)={}\n",
        hs_ok, rec_ok
    ));
    hs_ok && rec_ok
}

/// Device signature suites in msg1 (suite 2 = ECDSA P-256 in hardware), its own protocol name.
#[cfg(feature = "suite2")]
#[path = "suites.rs"]
mod suites;
#[cfg(feature = "suite2")]
pub use suites::*;

#[cfg(all(test, feature = "test-seeds"))]
mod pending_tests {
    use super::*;

    #[test]
    fn an_empty_datagram_is_refused() {
        assert_eq!(HsReasm::new().feed(&[0; 4]), Err(()));
    }

    #[test]
    fn a_forged_msg2_leaves_the_pending_handshake_usable() {
        let tv = test_vectors();
        let (msg1, pending) = initiator_write_msg1(&tv.dev, &tv.resp.public(), &tv.irand, b"dev").unwrap();
        let resp = responder_read_msg1(&tv.resp, &tv.dev.pk, msg1.as_slice()).unwrap();
        let (msg2, _) = responder_write_msg2(resp, &tv.rrand, b"tenant").unwrap();
        assert!(initiator_try_msg2(&pending, &[0; 1200]).is_err());
        assert!(initiator_try_msg2(&pending, &[7; 8]).is_err());
        let (_, payload) = initiator_try_msg2(&pending, msg2.as_slice()).unwrap();
        assert_eq!(payload.as_slice(), b"tenant");
    }
}
