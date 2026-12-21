// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Device signature suites in msg1 (HTP v2 spec sections 2 and 8, ADR 0083 amendment 1), under their own
//! protocol name so that today's suite-1-only handshake (`PROTOCOL_NAME`) keeps working unchanged.
//!
//! What changes against the built handshake, and nothing else:
//! - The protocol name is `PROTOCOL_NAME_SUITES`.
//! - msg1's `s` token is `suite u8 ‖ key[33]`, inside the same AEAD:
//!   - suite 1, Ed25519: the 32-byte key, then one zero byte;
//!   - suite 2, ECDSA P-256: the SEC 1 compressed key, 33 bytes (`02`/`03` ‖ x). The uncompressed form is
//!     refused, so one key has one encoding (one entry in a node's enrollment).
//!   The suite is in the transcript through `s`, so a downgrade fails.
//! - The signature token is 64 bytes, over `h` (the transcript hash after `s`):
//!   - suite 1: Ed25519 over the 32 bytes of `h`;
//!   - suite 2: ECDSA P-256 with SHA-256 as its own hash over the 32 bytes of `h` (what a hardware key store
//!     does when asked to sign `h`; not a hash of a hash), as `r ‖ s` with low S. A high S is refused.
//! - Its handshake datagrams are outer type 7 (`htp_hs::INIT_SUITES`), so a node without suites drops them
//!   instead of failing a handshake. msg2 is unchanged (type 2).
//!
//! The initiator takes the signature from outside in two steps (a phone's key never leaves its hardware):
//! `initiator_begin_msg1` gives the bytes to sign, `Msg1ToSign::finish` takes the signature and completes msg1.
//! msg2 is read with the unchanged `initiator_read_msg2` / written with `responder_write_msg2`.
//!
//! Feature `suite2` (adds `p256`). Not in any device image yet: the node side comes after the crate's shape is
//! agreed (#1815).

use super::*;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature as P256Sig, VerifyingKey as P256Key};

/// The protocol name of the handshake with signature suites (msg1's `s` token carries the suite).
pub const PROTOCOL_NAME_SUITES: &[u8] = b"Noise_HTP2suites_25519+MLKEM768_ChaChaPoly_SHA256";
/// The longest device public key: P-256 compressed.
pub const DEVICE_KEY_MAX: usize = 33;
/// The plaintext of msg1's `s` token: suite ‖ key, padded to `DEVICE_KEY_MAX`.
const ID_TOKEN_LEN: usize = 1 + DEVICE_KEY_MAX;
/// The signature token's plaintext, both suites.
pub const DEVICE_SIG_LEN: usize = 64;

/// A device signature suite (the numbers are the enrollment payload's, spec section 8).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// Ed25519 (nodes).
    Ed25519 = 1,
    /// ECDSA P-256 with SHA-256, the key in a hardware key store (user devices).
    P256 = 2,
}

impl Suite {
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Suite::Ed25519),
            2 => Some(Suite::P256),
            _ => None,
        }
    }
}

/// A device's identity: its suite and its public key, in the one encoding the handshake accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceId {
    suite: Suite,
    key: [u8; DEVICE_KEY_MAX],
}

impl DeviceId {
    /// A suite 1 identity.
    pub fn ed25519(pk: &[u8; 32]) -> Self {
        let mut key = [0u8; DEVICE_KEY_MAX];
        key[..32].copy_from_slice(pk);
        DeviceId { suite: Suite::Ed25519, key }
    }

    /// A suite 2 identity: exactly 33 bytes, SEC 1 compressed, a point on the curve. None otherwise (the
    /// 65-byte uncompressed form included).
    pub fn p256(compressed: &[u8]) -> Option<Self> {
        let key: [u8; DEVICE_KEY_MAX] = compressed.try_into().ok()?;
        if key[0] != 0x02 && key[0] != 0x03 {
            return None;
        }
        P256Key::from_sec1_bytes(&key).ok()?;
        Some(DeviceId { suite: Suite::P256, key })
    }

    /// From a suite number and a key as the enrollment payload carries them.
    pub fn new(suite: Suite, key: &[u8]) -> Option<Self> {
        match suite {
            Suite::Ed25519 => {
                let pk: &[u8; 32] = key.try_into().ok()?;
                EdPub::from_slice(pk).ok()?;
                Some(Self::ed25519(pk))
            }
            Suite::P256 => Self::p256(key),
        }
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The public key: 32 bytes (suite 1) or 33 (suite 2).
    pub fn key(&self) -> &[u8] {
        match self.suite {
            Suite::Ed25519 => &self.key[..32],
            Suite::P256 => &self.key[..],
        }
    }

    /// A 32-byte handle for tables keyed by `[u8; 32]`: the key itself for suite 1, SHA-256(2 ‖ key) for
    /// suite 2. `ResponderPending::initiator_identity` returns it for a handshake read here.
    pub fn handle(&self) -> [u8; 32] {
        match self.suite {
            Suite::Ed25519 => {
                let mut h = [0u8; 32];
                h.copy_from_slice(&self.key[..32]);
                h
            }
            Suite::P256 => {
                let mut b = [0u8; 1 + DEVICE_KEY_MAX];
                b[0] = Suite::P256 as u8;
                b[1..].copy_from_slice(&self.key);
                sha256::digest(&b)
            }
        }
    }

    fn token(&self) -> [u8; ID_TOKEN_LEN] {
        let mut t = [0u8; ID_TOKEN_LEN];
        t[0] = self.suite as u8;
        t[1..].copy_from_slice(&self.key);
        t
    }

    /// The `s` token's plaintext, strictly: a known suite, suite 1's pad byte zero, suite 2 a valid point.
    fn from_token(t: &[u8]) -> Option<Self> {
        if t.len() != ID_TOKEN_LEN {
            return None;
        }
        match Suite::from_u8(t[0])? {
            Suite::Ed25519 if t[ID_TOKEN_LEN - 1] == 0 => Self::new(Suite::Ed25519, &t[1..33]),
            Suite::Ed25519 => None,
            Suite::P256 => Self::p256(&t[1..]),
        }
    }

    /// Does `sig` sign `h` under this identity? Suite 2: `r ‖ s`, low S only, ECDSA P-256 / SHA-256 over `h`.
    pub fn verify(&self, h: &[u8; 32], sig: &[u8; DEVICE_SIG_LEN]) -> bool {
        match self.suite {
            Suite::Ed25519 => {
                let (Ok(pk), Ok(s)) = (EdPub::from_slice(&self.key[..32]), EdSig::from_slice(sig)) else {
                    return false;
                };
                pk.verify(h, &s).is_ok()
            }
            Suite::P256 => {
                let (Ok(pk), Ok(s)) = (P256Key::from_sec1_bytes(&self.key), P256Sig::from_slice(sig)) else {
                    return false;
                };
                s.normalize_s() == s && pk.verify(h, &s).is_ok()
            }
        }
    }
}

/// msg1 up to its signature: what the initiator holds while the signature is made outside (50 to 100 ms on a
/// phone). Dropping it abandons the handshake.
pub struct Msg1ToSign {
    ss: SymmetricState,
    msg: HsMsg,
    e_x_sk: StaticSecret,
    e_k_dk: MlDk,
    id: DeviceId,
}

/// Step 1 of msg1 with suites: the tokens `e`, `es`, `s`. The bytes to sign are `to_sign()`.
pub fn initiator_begin_msg1(id: &DeviceId, resp_pub: &ResponderPub, rnd: &InitiatorRandomness) -> Option<Msg1ToSign> {
    let mut ss = SymmetricState::new(PROTOCOL_NAME_SUITES);
    ss.mix_hash(PROLOGUE);
    ss.mix_hash(&resp_pub.x_pk);
    ss.mix_hash(&resp_pub.k_ek_bytes);
    let mut msg = HsMsg::new();

    // e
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

    // es
    let dh_es = e_x_sk.diffie_hellman(&PublicKey::from(resp_pub.x_pk)).to_bytes();
    let rs_ek = ek_from_bytes(&resp_pub.k_ek_bytes)?;
    let (ct_es, ss_es) = rs_ek.encapsulate_deterministic(&Array(rnd.m_es));
    let mut ss_es_b = [0u8; 32];
    ss_es_b.copy_from_slice(ss_es.as_slice());
    ss.mix_hash(ct_es.as_slice());
    if !msg.push(ct_es.as_slice()) {
        return None;
    }
    ss.mix_key(&hybrid_combine(&ss_es_b, &dh_es));
    scrub32(&mut ss_es_b);

    // s: suite ‖ key
    let c_id = ss.encrypt_and_hash(&id.token())?;
    if !msg.push(c_id.as_slice()) {
        return None;
    }
    Some(Msg1ToSign { ss, msg, e_x_sk, e_k_dk, id: *id })
}

impl Msg1ToSign {
    /// The 32 bytes the device's key signs: `h` after `s`. Suite 2: have the hardware sign these bytes with
    /// ECDSA P-256 / SHA-256 (it hashes them itself), then convert its DER to `r ‖ s` with low S.
    pub fn to_sign(&self) -> &[u8; 32] {
        &self.ss.h
    }

    /// Step 2: the signature, then the payload. None if `sig` does not verify under the identity given to
    /// `initiator_begin_msg1` (a wrong key, or a high S), so a conversion fault shows here and not as a silent
    /// node.
    pub fn finish(mut self, sig: &[u8; DEVICE_SIG_LEN], payload1: &[u8]) -> Option<(HsMsg, InitiatorPending)> {
        if !self.id.verify(&self.ss.h, sig) {
            return None;
        }
        let c_sig = self.ss.encrypt_and_hash(sig)?;
        if !self.msg.push(c_sig.as_slice()) {
            return None;
        }
        let c_pl = self.ss.encrypt_and_hash(payload1)?;
        if !self.msg.push(c_pl.as_slice()) {
            return None;
        }
        Some((self.msg, InitiatorPending { ss: self.ss, e_x_sk: self.e_x_sk, e_k_dk: self.e_k_dk }))
    }
}

/// msg1 with suites for an Ed25519 key held in memory (nodes): both steps in one.
pub fn initiator_write_msg1_ed25519(
    dev: &KeyPair,
    resp_pub: &ResponderPub,
    rnd: &InitiatorRandomness,
    payload1: &[u8],
) -> Option<(HsMsg, InitiatorPending)> {
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&dev.pk[..]);
    let m = initiator_begin_msg1(&DeviceId::ed25519(&pk), resp_pub, rnd)?;
    let mut sig = [0u8; DEVICE_SIG_LEN];
    sig.copy_from_slice(&dev.sk.sign(m.to_sign(), None)[..]);
    m.finish(&sig, payload1)
}

/// Read msg1 with suites: as `responder_read_msg1_with`, the enrollment decision taking the device's suite and
/// key. Returns the pending handshake and the identity; `initiator_identity()` on it is `DeviceId::handle`.
pub fn responder_read_msg1_suites(
    resp: &ResponderStatic,
    is_enrolled: impl Fn(&DeviceId) -> bool,
    msg: &[u8],
) -> Result<(ResponderPending, DeviceId), NoiseErr> {
    let mut ss = SymmetricState::new(PROTOCOL_NAME_SUITES);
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

    // e
    let mut e_x_pub = [0u8; 32];
    e_x_pub.copy_from_slice(take(&mut off, X_PUB_LEN)?);
    let e_k_ek_s = take(&mut off, MLKEM_EK_LEN)?;
    ss.mix_hash(&e_x_pub);
    ss.mix_hash(e_k_ek_s);
    let e_k_ek = ek_from_bytes(e_k_ek_s).ok_or(NoiseErr::BadKeyMaterial)?;

    // es
    let ct_es_s = take(&mut off, MLKEM_CT_LEN)?;
    let dh_es = resp.x_sk.diffie_hellman(&PublicKey::from(e_x_pub)).to_bytes();
    let ct_es = ct_from_bytes(ct_es_s).ok_or(NoiseErr::BadKeyMaterial)?;
    let ss_es = resp.k_dk.decapsulate(&ct_es);
    let mut ss_es_b = [0u8; 32];
    ss_es_b.copy_from_slice(ss_es.as_slice());
    ss.mix_hash(ct_es_s);
    ss.mix_key(&hybrid_combine(&ss_es_b, &dh_es));
    scrub32(&mut ss_es_b);

    // s
    let id_rec = ss.decrypt_and_hash(take(&mut off, ID_TOKEN_LEN + AEAD_TAG_LEN)?)?;
    let id = DeviceId::from_token(id_rec.as_slice()).ok_or(NoiseErr::BadKeyMaterial)?;
    if !is_enrolled(&id) {
        return Err(NoiseErr::UnenrolledIdentity);
    }

    // sig, over `h` as it stands after `s`
    let signed_h = ss.h;
    let sig_rec = ss.decrypt_and_hash(take(&mut off, DEVICE_SIG_LEN + AEAD_TAG_LEN)?)?;
    let sig: &[u8; DEVICE_SIG_LEN] = sig_rec.as_slice().try_into().map_err(|_| NoiseErr::BadSignature)?;
    if !id.verify(&signed_h, sig) {
        return Err(NoiseErr::BadSignature);
    }

    let payload1 = ss.decrypt_and_hash(&msg[off..])?;
    Ok((ResponderPending { ss, e_x_pub, e_k_ek, id: id.handle(), payload1 }, id))
}

// ---------------------------------------------------------------------------
// The self-test (host `cargo test`; the kernel does not build `suite2` yet)
// ---------------------------------------------------------------------------

/// A P-256 device for self-tests elsewhere (the kernel's node rows): a fixed key from `label`, signing as the
/// hardware does (ECDSA P-256 / SHA-256 over the 32 bytes, RFC 6979, low S). Never in a device image.
#[cfg(feature = "test-seeds")]
pub struct TestP256Device(p256::ecdsa::SigningKey);

#[cfg(feature = "test-seeds")]
impl TestP256Device {
    pub fn new(label: &[u8]) -> Self {
        TestP256Device(p256::ecdsa::SigningKey::from_bytes(&sha256::digest(label).into()).expect("test scalar"))
    }
    pub fn id(&self) -> DeviceId {
        p256_test_id(&self.0)
    }
    pub fn sign(&self, h: &[u8; 32]) -> [u8; DEVICE_SIG_LEN] {
        p256_sign(&self.0, h)
    }
}

#[cfg(feature = "test-seeds")]
fn p256_test_key() -> p256::ecdsa::SigningKey {
    // A fixed scalar (SHA-256 of a label is below the order with overwhelming probability; checked by from_bytes).
    let d = sha256::digest(b"HTP2-suite2-test-device-p256");
    p256::ecdsa::SigningKey::from_bytes(&d.into()).expect("test scalar")
}

#[cfg(feature = "test-seeds")]
fn p256_test_id(sk: &p256::ecdsa::SigningKey) -> DeviceId {
    let pt = sk.verifying_key().to_sec1_point(true);
    DeviceId::p256(pt.as_bytes()).expect("compressed point")
}

/// Sign `h` as the hardware would: ECDSA P-256 / SHA-256 over the 32 bytes, RFC 6979, low S.
#[cfg(feature = "test-seeds")]
fn p256_sign(sk: &p256::ecdsa::SigningKey, h: &[u8; 32]) -> [u8; DEVICE_SIG_LEN] {
    use p256::ecdsa::signature::Signer;
    let s: P256Sig = sk.sign(h);
    let s = s.normalize_s();
    let mut out = [0u8; DEVICE_SIG_LEN];
    out.copy_from_slice(&s.to_bytes());
    out
}

/// The same signature with S replaced by n − S (valid ECDSA, refused here).
#[cfg(feature = "test-seeds")]
fn high_s(sig: &[u8; DEVICE_SIG_LEN]) -> [u8; DEVICE_SIG_LEN] {
    let s = P256Sig::from_slice(sig).expect("sig");
    let (r, sv) = s.split_scalars();
    let neg = -*sv.as_ref();
    let hs = P256Sig::from_scalars(r.to_bytes(), neg.to_bytes()).expect("n - s");
    let mut out = [0u8; DEVICE_SIG_LEN];
    out.copy_from_slice(&hs.to_bytes());
    out
}

#[cfg(feature = "test-seeds")]
struct Hex<'a>(&'a [u8]);
#[cfg(feature = "test-seeds")]
impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{:02x}", b))
    }
}

/// One full handshake with suites; the device's signature made by `sign` (outside the crate, as on a phone).
#[cfg(feature = "test-seeds")]
fn suites_handshake(
    tv: &TestVectors,
    id: &DeviceId,
    sign: impl Fn(&[u8; 32]) -> [u8; DEVICE_SIG_LEN],
    enrolled: &DeviceId,
) -> Option<(Session, Session, [u8; 32])> {
    let m = initiator_begin_msg1(id, &tv.resp.public(), &tv.irand)?;
    let sig = sign(m.to_sign());
    let (msg1, ip) = m.finish(&sig, b"hello-from-device")?;
    let msg1_sha = sha256::digest(msg1.as_slice());
    let (rp, got) = responder_read_msg1_suites(&tv.resp, |d| d == enrolled, msg1.as_slice()).ok()?;
    if got != *id || rp.payload1.as_slice() != b"hello-from-device" || rp.initiator_identity() != &id.handle() {
        return None;
    }
    let (msg2, rs) = responder_write_msg2(rp, &tv.rrand, b"welcome")?;
    let (is, p2) = initiator_read_msg2(ip, msg2.as_slice()).ok()?;
    if p2.as_slice() != b"welcome" {
        return None;
    }
    Some((is, rs, msg1_sha))
}

/// `[P-htp-suites]`: suites 1 and 2 complete with crossed keys; a high S, a wrong key, an unenrolled key, the
/// other protocol's reader, the 65-byte key form and a tampered suite are each refused.
#[cfg(feature = "test-seeds")]
pub fn suites_selftest() -> bool {
    let tv = test_vectors();
    let sk = p256_test_key();
    let p2 = p256_test_id(&sk);
    let mut pk1 = [0u8; 32];
    pk1.copy_from_slice(&tv.dev.pk[..]);
    let p1 = DeviceId::ed25519(&pk1);
    let ed_sign = |h: &[u8; 32]| {
        let mut s = [0u8; DEVICE_SIG_LEN];
        s.copy_from_slice(&tv.dev.sk.sign(h, None)[..]);
        s
    };
    let crossed = |s: &Option<(Session, Session, [u8; 32])>| match s {
        Some((i, r, _)) => {
            kdf::ct_eq(&i.send.key_for_test(), &r.recv.key_for_test())
                && kdf::ct_eq(&i.recv.key_for_test(), &r.send.key_for_test())
                && kdf::ct_eq(&i.handshake_hash, &r.handshake_hash)
        }
        None => false,
    };

    // (1) suite 1 and suite 2 complete.
    let s1 = suites_handshake(&tv, &p1, ed_sign, &p1);
    let s2 = suites_handshake(&tv, &p2, |h| p256_sign(&sk, h), &p2);
    let ok1 = crossed(&s1);
    let ok2 = crossed(&s2);
    // the one-step Ed25519 writer equals the two steps
    let one_step = match (initiator_write_msg1_ed25519(&tv.dev, &tv.resp.public(), &tv.irand, b"hello-from-device"), &s1) {
        (Some((m, _)), Some((_, _, sha))) => sha256::digest(m.as_slice()) == *sha,
        _ => false,
    };

    // (2) a high S: finish refuses it; a responder fed one by a forged finish refuses it too.
    let m = initiator_begin_msg1(&p2, &tv.resp.public(), &tv.irand).expect("begin");
    let good = p256_sign(&sk, m.to_sign());
    let bad = high_s(&good);
    let ecdsa_valid_high = {
        let k = P256Key::from_sec1_bytes(p2.key()).expect("key");
        let s = P256Sig::from_slice(&bad).expect("sig");
        k.verify(m.to_sign(), &s).is_ok() && s.normalize_s() != s
    };
    let finish_refuses_high = m.finish(&bad, b"x").is_none();
    let resp_refuses_high = {
        // bypass finish: build the same msg1 by hand with the high-S signature
        let mut m = initiator_begin_msg1(&p2, &tv.resp.public(), &tv.irand).expect("begin");
        let bad = high_s(&p256_sign(&sk, m.to_sign()));
        let c_sig = m.ss.encrypt_and_hash(&bad).expect("sig");
        let c_pl = m.ss.encrypt_and_hash(b"x").expect("pl");
        let pushed = m.msg.push(c_sig.as_slice()) && m.msg.push(c_pl.as_slice());
        pushed && matches!(responder_read_msg1_suites(&tv.resp, |_| true, m.msg.as_slice()), Err(NoiseErr::BadSignature))
    };

    // (3) a signature by another P-256 key; (4) a key not enrolled.
    let other = p256::ecdsa::SigningKey::from_bytes(&sha256::digest(b"HTP2-suite2-other").into()).expect("k");
    let wrong_key_refused = {
        let m = initiator_begin_msg1(&p2, &tv.resp.public(), &tv.irand).expect("begin");
        m.finish(&p256_sign(&other, &[0u8; 32]), b"x").is_none()
    };
    let unenrolled_refused = {
        let m = initiator_begin_msg1(&p2, &tv.resp.public(), &tv.irand).expect("begin");
        let sig = p256_sign(&sk, m.to_sign());
        let (msg1, _) = m.finish(&sig, b"x").expect("finish");
        matches!(responder_read_msg1_suites(&tv.resp, |d| *d == p1, msg1.as_slice()), Err(NoiseErr::UnenrolledIdentity))
    };

    // (5) no cross-reading: the suites msg1 fails the built reader and the built msg1 fails the suites reader.
    let cross_refused = {
        let m = initiator_begin_msg1(&p1, &tv.resp.public(), &tv.irand).expect("begin");
        let sig = ed_sign(m.to_sign());
        let (msg1s, _) = m.finish(&sig, b"x").expect("finish");
        let (msg1v1, _) = initiator_write_msg1(&tv.dev, &tv.resp.public(), &tv.irand, b"x").expect("v1");
        responder_read_msg1(&tv.resp, &tv.dev.pk, msg1s.as_slice()).is_err()
            && responder_read_msg1_suites(&tv.resp, |_| true, msg1v1.as_slice()).is_err()
    };

    // (6) the 65-byte form and a bad prefix are not identities; (7) a suite byte changed under the AEAD fails.
    let unc = sk.verifying_key().to_sec1_point(false);
    let forms_refused = DeviceId::p256(unc.as_bytes()).is_none()
        && DeviceId::p256(&[0x04; 33]).is_none()
        && DeviceId::new(Suite::P256, &p1.key()[..32]).is_none()
        && Suite::from_u8(3).is_none();
    let suite_flip_refused = {
        // the token decrypts (same keys) but names suite 2 over an Ed25519 key: the parse refuses it
        let mut t = p1.token();
        t[0] = Suite::P256 as u8;
        DeviceId::from_token(&t).is_none() && {
            let mut t = p1.token();
            t[ID_TOKEN_LEN - 1] = 1; // suite 1's pad byte must be zero
            DeviceId::from_token(&t).is_none()
        }
    };

    // (8) type 7 framing: chunk -> parse -> reassemble, without and with a cookie; types 1 and 7 kept apart.
    let framing = {
        let m = initiator_begin_msg1(&p2, &tv.resp.public(), &tv.irand).expect("begin");
        let sig = p256_sign(&sk, m.to_sign());
        let (msg1, _) = m.finish(&sig, b"x").expect("finish");
        let ck = [0x5Au8; htp_hs::COOKIE_LEN];
        let mut ok = true;
        for cookie in [None, Some(&ck)] {
            let mut re = HsReasm::new();
            let (mut done, mut n) = (0usize, 0usize);
            let sent = htp_hs::chunk_suites(0x0102_0304, cookie, msg1.as_slice(), |d| {
                n += 1;
                match htp_hs::parse_any(d) {
                    Some(htp_hs::Hs::InitSuites { index: 0x0102_0304, cookie: c, chunk }) if c.as_ref() == cookie => {
                        match re.feed(chunk) {
                            Ok(Some(len)) => done = len,
                            Ok(None) => {}
                            Err(()) => ok = false,
                        }
                    }
                    _ => ok = false,
                }
                htp_hs::parse(d).is_none() // the built parser does not take type 7 for type 1
            });
            ok &= sent && n >= 2 && done == msg1.len() && re.message() == msg1.as_slice();
        }
        ok
    };

    let sha2 = s2.as_ref().map(|s| s.2).unwrap_or([0; 32]);
    let hh2 = s2.as_ref().map(|s| s.0.handshake_hash).unwrap_or([0; 32]);
    let pass = ok1 && ok2 && one_step && ecdsa_valid_high && finish_refuses_high && resp_refuses_high
        && wrong_key_refused && unenrolled_refused && cross_refused && forms_refused && suite_flip_refused && framing;
    crate::console(format_args!(
        " [P-htp-suites] {} — msg1 with device signature suites ({}): suite 1 completes, keys crossed={} suite 2 (P-256, signed outside in two steps) completes={} one-step Ed25519 writer = two steps={} | a high S (valid ECDSA {}) refused by finish={} by the responder={} | another key's signature refused={} an unenrolled key refused={} | neither protocol reads the other's msg1={} 65-byte form / bad prefix / suite 3 refused={} suite/pad bytes checked={} | type 7 datagrams chunk, parse and reassemble, cookie or not={} | vector (test seeds, payload \"hello-from-device\"): suite 2 key {} msg1 sha256 {} handshake hash {}\n",
        if pass { "PASS" } else { "FAIL" },
        core::str::from_utf8(PROTOCOL_NAME_SUITES).unwrap_or("?"),
        ok1, ok2, one_step, ecdsa_valid_high, finish_refuses_high, resp_refuses_high, wrong_key_refused,
        unenrolled_refused, cross_refused, forms_refused, suite_flip_refused, framing,
        Hex(p2.key()), Hex(&sha2), Hex(&hh2)
    ));
    pass
}
