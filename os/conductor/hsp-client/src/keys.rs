// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! How a device comes to hold a namespace key, and how the others know it may: `docs/storage/key-management.md`,
//! sections 3 to 5 and 9, with suite 1 of ADR 0081.
//!
//! **A draft. No cryptographic review has looked at it, and the formats are not frozen.** No primitive is made
//! here: X25519 is `x25519-dalek`, Ed25519 is `ed25519-compact`, HKDF, SHA-256 and ChaCha20-Poly1305 are the
//! RustCrypto crates. HPKE is composed from them as RFC 9180 writes it (base mode, one message a context) and
//! checked against the RFC's vectors.
//!
//! Four records, each of a fixed length, each beginning with four letters, the suite and the format:
//!
//! - **A roster entry** ([`Entry`], `HPSR`): one link of the chain of who is enrolled. It adds a device, revokes
//!   one, or names the recovery key. Each is signed by a member the chain already holds, and names the hash of
//!   the entry before it. The first is signed by the device it adds and names the node it was paired with.
//!   [`Roster::take`] checks one entry; the node stores the chain and cannot write a link.
//! - **An envelope** ([`envelope`], `HPSE`): one epoch's namespace key for one member, by HPKE to that member's
//!   X25519 key, signed by the member who made it. HPKE's base mode says nothing of the sender, and the node
//!   knows every public key: without the signature a node could hand a device a key of its own choosing.
//! - **A link** ([`link`], `HPSL`): the namespace key of the epoch before, sealed under this epoch's. A device
//!   given the newest key reads everything older; no object is written again when a device is revoked.
//! - **A checkpoint** ([`checkpoint`], `HPSC`): a member's signature on a root generation it saw, so that a
//!   device that was away can tell what the others had seen.
//!
//! The recovery key is 256 random bits the owner keeps off line. It gives a signing key and an X25519 key
//! ([`Keys::recovery`]) that the roster names like a member: it is sent every epoch's key, and it can sign a
//! new device in when no device is left.
//!
//! **What this does not do, and the caller must:**
//! - keep the roster's length and head between sessions ([`Roster::head`]) and refuse a chain that does not
//!   pass through it. A node, or a revoked device with the node's help, can show a chain cut short before a
//!   revocation; only a device that saw the longer chain can tell.
//! - A device on first contact has nothing to compare with. It learns the chain from the node and can check
//!   only that it is whole, bound to the node it paired with, and names itself.
//! - Every member may add and revoke. There is no owner apart from the members in this draft.
//! - Compare [`fingerprint`]s in full when a device is added. They are 80 bits because nothing here commits
//!   the two sides before they compare: a six-digit code could be matched by trying keys.
//! - Revoking takes nothing back that the device already read (`key-management.md`, section 4).

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag};
use ed25519_compact::{KeyPair, PublicKey, Seed, Signature};
use hkdf::{Hkdf, HkdfExtract};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as KexPublic, StaticSecret};
use zeroize::Zeroize;

use crate::seal::{Key, FORMAT, SUITE, TAG};

/// What went wrong. Like [`crate::seal::Error`], a refusal does not say which part was wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a record of this kind, suite and format, or not of its length.
    Unknown,
    /// The signature is not the named signer's, or the signer is not a member.
    Signer,
    /// The entry does not follow the chain: its number, the hash of the one before, the node or the namespace.
    Chain,
    /// The entry asks for what the chain does not allow: adding a member that is there, revoking one that is
    /// not, revoking the last device, or more members than [`MEMBERS`].
    Rule,
    /// It does not open: not made for this key, or changed since.
    Open,
}

// ---------------------------------------------------------------------------------------------------------
// HPKE, RFC 9180: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305; base mode; one message.

/// HPKE's own functions, public for the vectors' sake. Use [`envelope`].
pub mod hpke {
    use super::*;

    const KEM: [u8; 5] = *b"KEM\x00\x20";
    const SUITE_ID: [u8; 10] = *b"HPKE\x00\x20\x00\x01\x00\x03";

    fn extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Hkdf<Sha256> {
        let mut e = HkdfExtract::<Sha256>::new(Some(salt));
        for part in [b"HPKE-v1".as_slice(), suite, label, ikm] {
            e.input_ikm(part);
        }
        e.finalize().1
    }

    fn extract_bytes(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
        let mut e = HkdfExtract::<Sha256>::new(Some(salt));
        for part in [b"HPKE-v1".as_slice(), suite, label, ikm] {
            e.input_ikm(part);
        }
        e.finalize().0.into()
    }

    fn expand(prk: &Hkdf<Sha256>, suite: &[u8], label: &[u8], info: &[&[u8]], out: &mut [u8]) {
        let len = (out.len() as u16).to_be_bytes();
        let mut parts: [&[u8]; 8] = [&len, b"HPKE-v1", suite, label, &[], &[], &[], &[]];
        for (to, from) in parts[4..].iter_mut().zip(info) {
            *to = from;
        }
        // The lengths asked for here (32 and 12) are far under HKDF's limit, so this cannot fail.
        let _ = prk.expand_multi_info(&parts, out);
    }

    /// The shared secret of the KEM from a Diffie-Hellman result and both public keys (`enc`, then the
    /// recipient's). `None`: the result was all zero, a public key of small order.
    fn shared(dh: &x25519_dalek::SharedSecret, enc: &[u8; 32], recipient: &[u8; 32]) -> Option<[u8; 32]> {
        if !dh.was_contributory() {
            return None;
        }
        let prk = extract(&KEM, &[], b"eae_prk", dh.as_bytes());
        let mut out = [0u8; 32];
        expand(&prk, &KEM, b"shared_secret", &[enc, recipient], &mut out);
        Some(out)
    }

    /// Encap with the ephemeral secret `ephemeral` (32 fresh random bytes, used once): `enc` and the shared
    /// secret.
    pub fn encap(ephemeral: &[u8; 32], recipient: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
        let secret = StaticSecret::from(*ephemeral);
        let enc = KexPublic::from(&secret).to_bytes();
        let dh = secret.diffie_hellman(&KexPublic::from(*recipient));
        Some((enc, shared(&dh, &enc, recipient)?))
    }

    /// Decap with the recipient's secret.
    pub fn decap(secret: &StaticSecret, enc: &[u8; 32]) -> Option<[u8; 32]> {
        let recipient = KexPublic::from(secret).to_bytes();
        shared(&secret.diffie_hellman(&KexPublic::from(*enc)), enc, &recipient)
    }

    /// The key schedule in base mode: the AEAD key and the base nonce, which is the nonce of the first (here
    /// the only) message.
    pub fn schedule(shared_secret: &[u8; 32], info: &[u8]) -> ([u8; 32], [u8; 12]) {
        let psk_id_hash = extract_bytes(&SUITE_ID, &[], b"psk_id_hash", &[]);
        let info_hash = extract_bytes(&SUITE_ID, &[], b"info_hash", info);
        let context: [&[u8]; 3] = [&[0u8], &psk_id_hash, &info_hash];
        let secret = extract(&SUITE_ID, shared_secret, b"secret", &[]);
        let (mut key, mut nonce) = ([0u8; 32], [0u8; 12]);
        expand(&secret, &SUITE_ID, b"key", &context, &mut key);
        expand(&secret, &SUITE_ID, b"base_nonce", &context, &mut nonce);
        (key, nonce)
    }

    /// Seal `text` in place for `recipient`: returns `enc` and the tag.
    pub fn seal(ephemeral: &[u8; 32], recipient: &[u8; 32], info: &[u8], aad: &[u8], text: &mut [u8]) -> Option<([u8; 32], [u8; TAG])> {
        let (enc, mut shared_secret) = encap(ephemeral, recipient)?;
        let (mut key, nonce) = schedule(&shared_secret, info);
        let tag = ChaCha20Poly1305::new((&key).into()).encrypt_in_place_detached(Nonce::from_slice(&nonce), aad, text).ok()?;
        key.zeroize();
        shared_secret.zeroize();
        Some((enc, tag.into()))
    }

    /// Open `text` in place. On `None` nothing of `text` is to be used.
    pub fn open(secret: &StaticSecret, enc: &[u8; 32], info: &[u8], aad: &[u8], text: &mut [u8], tag: &[u8; TAG]) -> Option<()> {
        let mut shared_secret = decap(secret, enc)?;
        let (mut key, nonce) = schedule(&shared_secret, info);
        let done = ChaCha20Poly1305::new((&key).into()).decrypt_in_place_detached(Nonce::from_slice(&nonce), aad, text, Tag::from_slice(tag));
        key.zeroize();
        shared_secret.zeroize();
        done.ok()
    }
}

// ---------------------------------------------------------------------------------------------------------
// A member's keys.

/// The two public keys a member is known by: its signing key and the key namespace keys are wrapped to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Public {
    pub sign: [u8; 32],
    pub kex: [u8; 32],
}

/// A member's secret keys, wiped when dropped (the crates that hold them see to it).
pub struct Keys {
    sign: KeyPair,
    kex: StaticSecret,
}

fn derive(secret: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // 32 bytes are under HKDF's limit, so this cannot fail.
    let _ = Hkdf::<Sha256>::new(None, secret).expand(label, &mut out);
    out
}

impl Keys {
    /// A device's keys from 32 secret random bytes it drew once and keeps (two keys are derived from them).
    pub fn device(secret: &[u8; 32]) -> Self {
        Self::from(secret, b"hookprobe storage device sign v1", b"hookprobe storage device kex v1")
    }

    /// The keys the owner's recovery key gives.
    pub fn recovery(secret: &[u8; 32]) -> Self {
        Self::from(secret, b"hookprobe storage recovery sign v1", b"hookprobe storage recovery kex v1")
    }

    fn from(secret: &[u8; 32], sign: &[u8], kex: &[u8]) -> Self {
        let (mut s, mut k) = (derive(secret, sign), derive(secret, kex));
        let keys = Self { sign: KeyPair::from_seed(Seed::new(s)), kex: StaticSecret::from(k) };
        s.zeroize();
        k.zeroize();
        keys
    }

    pub fn public(&self) -> Public {
        Public { sign: *self.sign.pk, kex: KexPublic::from(&self.kex).to_bytes() }
    }

    fn sign(&self, message: &[u8]) -> [u8; 64] {
        *self.sign.sk.sign(message, None)
    }
}

fn signed(signer: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (PublicKey::from_slice(signer), Signature::from_slice(signature)) else { return false };
    key.verify(message, &signature).is_ok()
}

/// What two people compare when a device is added: 80 bits of a hash of both public keys, as 16 letters and
/// digits (RFC 4648 base32) in four groups.
pub fn fingerprint(public: &Public) -> [u8; 19] {
    let mut h = Sha256::new();
    h.update(b"hookprobe storage fingerprint v1");
    h.update(public.sign);
    h.update(public.kex);
    let hash: [u8; 32] = h.finalize().into();
    let mut letters = [0u8; 16];
    base32(&hash[..10], &mut letters);
    let mut out = [b'-'; 19];
    for (i, group) in letters.chunks(4).enumerate() {
        out[i * 5..i * 5 + 4].copy_from_slice(group);
    }
    out
}

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding: `out` takes `ceil(bytes * 8 / 5)` letters.
fn base32(bytes: &[u8], out: &mut [u8]) {
    for (i, o) in out.iter_mut().enumerate() {
        let (bit, mut v) = (i * 5, 0u8);
        for b in bit..bit + 5 {
            v = v << 1 | bytes.get(b / 8).map_or(0, |x| x >> (7 - b % 8) & 1);
        }
        *o = ALPHABET[usize::from(v)];
    }
}

/// The recovery key as the owner writes it down: 55 letters and digits in 11 groups of five. The last 16 bits
/// are a check, so a slip of the pen is found when it is typed back.
pub const RECOVERY_TEXT: usize = 65;

pub fn recovery_text(secret: &[u8; 32]) -> [u8; RECOVERY_TEXT] {
    let mut bytes = [0u8; 34];
    bytes[..32].copy_from_slice(secret);
    bytes[32..].copy_from_slice(&recovery_check(secret));
    let mut letters = [0u8; 55];
    base32(&bytes, &mut letters);
    bytes.zeroize();
    let mut out = [b'-'; RECOVERY_TEXT];
    for (i, group) in letters.chunks(5).enumerate() {
        out[i * 6..i * 6 + 5].copy_from_slice(group);
    }
    letters.zeroize();
    out
}

fn recovery_check(secret: &[u8; 32]) -> [u8; 2] {
    let mut h = Sha256::new();
    h.update(b"hookprobe storage recovery check v1");
    h.update(secret);
    let hash: [u8; 32] = h.finalize().into();
    [hash[0], hash[1]]
}

/// The recovery key from what the owner typed: upper or lower case; hyphens and spaces are passed over.
/// `None`: not 55 letters and digits of the alphabet, or the check does not hold.
pub fn recovery_from_text(text: &[u8]) -> Option<[u8; 32]> {
    let (mut bytes, mut n) = ([0u8; 35], 0usize);
    for &c in text {
        if c == b'-' || c == b' ' {
            continue;
        }
        let v = ALPHABET.iter().position(|a| *a == c.to_ascii_uppercase())?;
        if n == 55 {
            return None;
        }
        for b in 0..5 {
            let bit = n * 5 + b;
            bytes[bit / 8] |= ((v >> (4 - b) & 1) as u8) << (7 - bit % 8);
        }
        n += 1;
    }
    let secret: [u8; 32] = bytes[..32].try_into().ok()?;
    // 55 letters are 275 bits: the three after the check are zero in what `recovery_text` writes.
    let good = n == 55 && bytes[32..34] == recovery_check(&secret) && bytes[34] == 0;
    bytes.zeroize();
    good.then_some(secret)
}

// ---------------------------------------------------------------------------------------------------------
// The roster.

/// Members a roster holds at once, the recovery key among them.
pub const MEMBERS: usize = 16;
/// A roster entry's length.
pub const ENTRY: usize = 172 + 64;

/// What an entry does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A device joins.
    Add = 0,
    /// A member leaves: a device, or the recovery key.
    Revoke = 1,
    /// The recovery key is named; the one named before, if any, is a member no longer.
    Recovery = 2,
}

/// One entry, as bytes: `HPSR`, suite, format, kind, namespace, number (4), node (32), hash of the entry before
/// (32), the subject's signing key (32), its X25519 key (32), the signer (32); then the signature of all that.
pub struct Entry;

impl Entry {
    /// Write entry number `roster.len()` for `roster`: `signer` does `kind` to `subject`. Nothing is checked
    /// here; [`Roster::take`] says whether the chain accepts it.
    pub fn sign(roster: &Roster, kind: Kind, subject: &Public, signer: &Keys) -> [u8; ENTRY] {
        let mut e = [0u8; ENTRY];
        e[..4].copy_from_slice(b"HPSR");
        (e[4], e[5], e[6], e[7]) = (SUITE, FORMAT, kind as u8, roster.namespace);
        e[8..12].copy_from_slice(&roster.len.to_be_bytes());
        e[12..44].copy_from_slice(&roster.node);
        e[44..76].copy_from_slice(&roster.head);
        e[76..108].copy_from_slice(&subject.sign);
        e[108..140].copy_from_slice(&subject.kex);
        e[140..172].copy_from_slice(&signer.public().sign);
        let signature = signer.sign(&e[..172]);
        e[172..].copy_from_slice(&signature);
        e
    }

    /// What an entry of a chain that was taken says, and of whom. Nothing is checked here.
    pub fn subject(entry: &[u8; ENTRY]) -> Option<(Kind, Public)> {
        let kind = [Kind::Add, Kind::Revoke, Kind::Recovery].into_iter().find(|k| *k as u8 == entry[6])?;
        Some((kind, Public { sign: core::array::from_fn(|i| entry[76 + i]), kex: core::array::from_fn(|i| entry[108 + i]) }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Member {
    public: Public,
    recovery: bool,
}

/// The chain of entries, as far as it has been taken: who is a member now.
#[derive(Clone)]
pub struct Roster {
    node: [u8; 32],
    namespace: u8,
    len: u32,
    head: [u8; 32],
    members: [Option<Member>; MEMBERS],
    /// Entries that took a member's place away.
    left: u32,
}

impl Roster {
    /// An empty roster for `namespace` of the node whose identity key has the fingerprint `node` (what the
    /// pairing code showed).
    pub fn new(node: [u8; 32], namespace: u8) -> Self {
        Self { node, namespace, len: 0, head: [0; 32], members: [None; MEMBERS], left: 0 }
    }

    /// The number of entries taken and the hash of the last (zero for none). A device keeps both between
    /// sessions; a chain that does not pass through them has been cut or replaced ([`Roster::passes`]).
    pub fn head(&self) -> (u32, [u8; 32]) {
        (self.len, self.head)
    }

    /// The epoch this chain asks for, at least: the first, and one for every entry that took a member's place
    /// away. A device whose newest key is of an earlier epoch looks at a revocation that was not finished, or
    /// at a node that holds the new key back: it seals nothing, since who left has the key it holds.
    pub fn epochs(&self) -> u32 {
        self.left.saturating_add(1)
    }

    /// Whether this chain, taken as far as `known.0` entries, has the head a device remembered. Call it after
    /// each [`Roster::take`] until it has been true once; a chain that ends before it is true is refused.
    pub fn passes(&self, known: &(u32, [u8; 32])) -> bool {
        self.head() == *known
    }

    /// Whether `sign` is a device or the recovery key of this roster now.
    pub fn member(&self, sign: &[u8; 32]) -> bool {
        self.find(sign).is_some()
    }

    /// The members now: each one's keys, and whether it is the recovery key.
    pub fn members(&self) -> impl Iterator<Item = (Public, bool)> + '_ {
        self.members.iter().flatten().map(|m| (m.public, m.recovery))
    }

    fn find(&self, sign: &[u8; 32]) -> Option<usize> {
        self.members.iter().position(|m| m.is_some_and(|m| m.public.sign == *sign))
    }

    /// Take the next entry. On an error the roster is as it was.
    pub fn take(&mut self, entry: &[u8]) -> Result<(), Error> {
        let e: &[u8; ENTRY] = entry.try_into().map_err(|_| Error::Unknown)?;
        if &e[..4] != b"HPSR" || e[4] != SUITE || e[5] != FORMAT {
            return Err(Error::Unknown);
        }
        let kind = match e[6] {
            0 => Kind::Add,
            1 => Kind::Revoke,
            2 => Kind::Recovery,
            _ => return Err(Error::Unknown),
        };
        if e[7] != self.namespace || e[8..12] != self.len.to_be_bytes() || e[12..44] != self.node || e[44..76] != self.head {
            return Err(Error::Chain);
        }
        let field = |at: usize| -> [u8; 32] { core::array::from_fn(|i| e[at + i]) };
        let (subject, signer) = (Public { sign: field(76), kex: field(108) }, field(140));
        // The first entry is signed by the device it adds. Every other by a member.
        let first = self.len == 0;
        if first && (kind != Kind::Add || signer != subject.sign) {
            return Err(Error::Rule);
        }
        if !first && !self.member(&signer) {
            return Err(Error::Signer);
        }
        if !signed(&signer, &e[..172], &e[172..]) {
            return Err(Error::Signer);
        }
        let mut members = self.members;
        match kind {
            Kind::Add | Kind::Recovery => {
                // One key is one member, in either place: a device's key is not also the recovery key.
                if members.iter().flatten().any(|m| m.public.sign == subject.sign || m.public.kex == subject.kex) {
                    return Err(Error::Rule);
                }
                if kind == Kind::Recovery {
                    for m in &mut members {
                        if m.is_some_and(|m| m.recovery) {
                            *m = None;
                        }
                    }
                }
                let free = members.iter_mut().find(|m| m.is_none()).ok_or(Error::Rule)?;
                *free = Some(Member { public: subject, recovery: kind == Kind::Recovery });
            }
            Kind::Revoke => {
                let at = self.find(&subject.sign).ok_or(Error::Rule)?;
                members[at] = None;
                // A roster with no device left could be written by nobody but the recovery key; one with
                // nothing left, by nobody.
                if !members.iter().flatten().any(|m| !m.recovery) {
                    return Err(Error::Rule);
                }
            }
        }
        // The first recovery key is named by the entry after the first device's, and replaces nobody.
        self.left += u32::from(kind == Kind::Revoke || (kind == Kind::Recovery && self.len > 1));
        self.members = members;
        self.head = Sha256::digest(e).into();
        self.len += 1;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------
// Envelopes, links, checkpoints.

/// An envelope's length.
pub const ENVELOPE: usize = 160 + 64;
const ENVELOPE_INFO: &[u8] = b"hookprobe storage namespace key v1";

/// One epoch's namespace key for one member.
pub mod envelope {
    use super::*;

    /// Wrap `key`, the namespace key of `epoch`, to `to`. `ephemeral` is 32 fresh random bytes, used for this
    /// envelope alone. `None`: `to` is not a member of `roster`, the sender is not, or `to`'s key is not a
    /// usable X25519 key.
    ///
    /// As bytes: `HPSE`, suite, format, namespace, 0, epoch (4), the roster's length when it was made (4),
    /// the recipient's X25519 key (32), the signer (32), HPKE's `enc` (32), the key sealed (32) and its tag
    /// (16); then the signature of all that.
    pub fn seal(roster: &Roster, from: &Keys, to: &Public, epoch: u32, key: &Key, ephemeral: &[u8; 32]) -> Option<[u8; ENVELOPE]> {
        let signer = from.public().sign;
        if !roster.member(&signer) || !roster.members().any(|(m, _)| m == *to) {
            return None;
        }
        let mut e = [0u8; ENVELOPE];
        e[..4].copy_from_slice(b"HPSE");
        (e[4], e[5], e[6]) = (SUITE, FORMAT, roster.namespace);
        e[8..12].copy_from_slice(&epoch.to_be_bytes());
        e[12..16].copy_from_slice(&roster.len.to_be_bytes());
        e[16..48].copy_from_slice(&to.kex);
        e[48..80].copy_from_slice(&signer);
        let (head, rest) = e.split_at_mut(80);
        rest[32..64].copy_from_slice(key.bytes());
        let (enc, tag) = hpke::seal(ephemeral, &to.kex, ENVELOPE_INFO, head, &mut rest[32..64])?;
        rest[..32].copy_from_slice(&enc);
        rest[64..80].copy_from_slice(&tag);
        let signature = from.sign(&e[..160]);
        e[160..].copy_from_slice(&signature);
        Some(e)
    }

    /// The epoch an envelope is of and the X25519 key it is for, without opening it: to find one's own.
    pub fn of(envelope: &[u8]) -> Option<(u32, [u8; 32])> {
        let e: &[u8; ENVELOPE] = envelope.try_into().ok()?;
        (&e[..4] == b"HPSE" && e[4] == SUITE && e[5] == FORMAT).then(|| (u32::from_be_bytes([e[8], e[9], e[10], e[11]]), core::array::from_fn(|i| e[16 + i])))
    }

    /// Open an envelope made for `me`: the epoch and its namespace key. Its signer must be a member of
    /// `roster` now: an envelope from a device since revoked is refused, and its key with it.
    pub fn open(roster: &Roster, me: &Keys, envelope: &[u8]) -> Result<(u32, Key), Error> {
        let e: &[u8; ENVELOPE] = envelope.try_into().map_err(|_| Error::Unknown)?;
        let (epoch, to) = of(e).ok_or(Error::Unknown)?;
        if e[6] != roster.namespace || e[7] != 0 || to != me.public().kex {
            return Err(Error::Open);
        }
        let signer: [u8; 32] = core::array::from_fn(|i| e[48 + i]);
        if !roster.member(&signer) || !signed(&signer, &e[..160], &e[160..]) {
            return Err(Error::Signer);
        }
        let (enc, tag): ([u8; 32], [u8; TAG]) = (core::array::from_fn(|i| e[80 + i]), core::array::from_fn(|i| e[144 + i]));
        let mut key: [u8; 32] = core::array::from_fn(|i| e[112 + i]);
        hpke::open(&me.kex, &enc, ENVELOPE_INFO, &e[..80], &mut key, &tag).ok_or(Error::Open)?;
        let out = Key::new(key);
        key.zeroize();
        Ok((epoch, out))
    }
}

/// A link's length.
pub const LINK: usize = 12 + 32 + TAG;

/// The namespace key of the epoch before, readable with this epoch's.
pub mod link {
    use super::*;

    fn cipher(newer: &Key, head: &[u8]) -> ChaCha20Poly1305 {
        // One key for one link: derived from the newer key for this namespace and epoch, used once, so the
        // nonce is fixed.
        let mut k = [0u8; 32];
        let _ = Hkdf::<Sha256>::new(None, newer.bytes()).expand_multi_info(&[b"hookprobe storage epoch link v1", head], &mut k);
        let c = ChaCha20Poly1305::new((&k).into());
        k.zeroize();
        c
    }

    /// Seal `older`, the key of epoch `epoch`, under `newer`, the key of `epoch + 1`.
    ///
    /// As bytes: `HPSL`, suite, format, namespace, 0, the older epoch (4), the key sealed (32), its tag (16).
    pub fn seal(namespace: u8, epoch: u32, older: &Key, newer: &Key) -> [u8; LINK] {
        let mut l = [0u8; LINK];
        l[..4].copy_from_slice(b"HPSL");
        (l[4], l[5], l[6]) = (SUITE, FORMAT, namespace);
        l[8..12].copy_from_slice(&epoch.to_be_bytes());
        let (head, rest) = l.split_at_mut(12);
        rest[..32].copy_from_slice(older.bytes());
        // Sealing 32 bytes cannot fail.
        if let Ok(tag) = cipher(newer, head).encrypt_in_place_detached(&Nonce::default(), head, &mut rest[..32]) {
            rest[32..].copy_from_slice(&tag);
        }
        l
    }

    /// The key of epoch `epoch` from a link and the key of `epoch + 1`.
    pub fn open(namespace: u8, epoch: u32, link: &[u8], newer: &Key) -> Result<Key, Error> {
        let l: &[u8; LINK] = link.try_into().map_err(|_| Error::Unknown)?;
        if &l[..4] != b"HPSL" || l[4] != SUITE || l[5] != FORMAT {
            return Err(Error::Unknown);
        }
        if l[6] != namespace || l[7] != 0 || l[8..12] != epoch.to_be_bytes() {
            return Err(Error::Open);
        }
        let mut key: [u8; 32] = core::array::from_fn(|i| l[12 + i]);
        cipher(newer, &l[..12]).decrypt_in_place_detached(&Nonce::default(), &l[..12], &mut key, Tag::from_slice(&l[44..])).map_err(|_| Error::Open)?;
        let out = Key::new(key);
        key.zeroize();
        Ok(out)
    }
}

/// A checkpoint's length.
pub const CHECKPOINT: usize = 88 + 64;

/// What a member saw of the namespace, signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The newest root generation the signer had seen from the node.
    pub root_generation: u64,
    /// The epoch whose key the signer held.
    pub epoch: u32,
    /// The roster's length when it signed.
    pub roster: u32,
    pub signer: [u8; 32],
}

pub mod checkpoint {
    use super::*;

    /// Sign what `signer` saw.
    ///
    /// As bytes: `HPSC`, suite, format, namespace, 0, epoch (4), the roster's length (4), the node (32), the
    /// root generation (8), the signer (32); then the signature of all that.
    pub fn sign(roster: &Roster, signer: &Keys, epoch: u32, root_generation: u64) -> [u8; CHECKPOINT] {
        let mut c = [0u8; CHECKPOINT];
        c[..4].copy_from_slice(b"HPSC");
        (c[4], c[5], c[6]) = (SUITE, FORMAT, roster.namespace);
        c[8..12].copy_from_slice(&epoch.to_be_bytes());
        c[12..16].copy_from_slice(&roster.len.to_be_bytes());
        c[16..48].copy_from_slice(&roster.node);
        c[48..56].copy_from_slice(&root_generation.to_be_bytes());
        c[56..88].copy_from_slice(&signer.public().sign);
        let signature = signer.sign(&c[..88]);
        c[88..].copy_from_slice(&signature);
        c
    }

    /// Read a checkpoint a member of `roster` signed for its node and namespace. One by a device since
    /// revoked is refused.
    pub fn read(roster: &Roster, checkpoint: &[u8]) -> Result<Checkpoint, Error> {
        let c: &[u8; CHECKPOINT] = checkpoint.try_into().map_err(|_| Error::Unknown)?;
        if &c[..4] != b"HPSC" || c[4] != SUITE || c[5] != FORMAT {
            return Err(Error::Unknown);
        }
        if c[6] != roster.namespace || c[7] != 0 || c[16..48] != roster.node {
            return Err(Error::Chain);
        }
        let signer: [u8; 32] = core::array::from_fn(|i| c[56 + i]);
        if !roster.member(&signer) || !signed(&signer, &c[..88], &c[88..]) {
            return Err(Error::Signer);
        }
        let n4 = |at: usize| u32::from_be_bytes(core::array::from_fn(|i| c[at + i]));
        Ok(Checkpoint { root_generation: u64::from_be_bytes(core::array::from_fn(|i| c[48 + i])), epoch: n4(8), roster: n4(12), signer })
    }
}

/// A device's own statement of the number its node knows it by, in bytes.
pub const BINDING: usize = 80 + 64;

/// A device says which number its node knows it by, so that a member who revokes it can have the node end
/// its access in the same step (`docs/storage/revoked-device-access.md`). The device signs it with the key
/// the roster names. **It is the device's own claim:** the node does not vouch for it, and a device can
/// name a number that is not its own.
pub mod binding {
    use super::*;

    /// As bytes: `HPSB`, suite, format, namespace, 0, the node (32), the number (8), the signer (32); then
    /// the signature of all that.
    pub fn sign(node: &[u8; 32], namespace: u8, signer: &Keys, number: u64) -> [u8; BINDING] {
        let mut b = [0u8; BINDING];
        b[..4].copy_from_slice(b"HPSB");
        (b[4], b[5], b[6]) = (SUITE, FORMAT, namespace);
        b[8..40].copy_from_slice(node);
        b[40..48].copy_from_slice(&number.to_be_bytes());
        b[48..80].copy_from_slice(&signer.public().sign);
        let signature = signer.sign(&b[..80]);
        b[80..].copy_from_slice(&signature);
        b
    }

    /// Read a binding for this node and namespace: the signing key that made it and the number it names.
    /// Whether that key is on the roster is the caller's to ask.
    pub fn read(node: &[u8; 32], namespace: u8, binding: &[u8]) -> Result<([u8; 32], u64), Error> {
        let b: &[u8; BINDING] = binding.try_into().map_err(|_| Error::Unknown)?;
        if &b[..4] != b"HPSB" || b[4] != SUITE || b[5] != FORMAT {
            return Err(Error::Unknown);
        }
        if b[6] != namespace || b[7] != 0 || b[8..40] != node[..] {
            return Err(Error::Chain);
        }
        let signer: [u8; 32] = core::array::from_fn(|i| b[48 + i]);
        if !signed(&signer, &b[..80], &b[80..]) {
            return Err(Error::Signer);
        }
        Ok((signer, u64::from_be_bytes(core::array::from_fn(|i| b[40 + i]))))
    }
}

/// A recovery record's length.
pub const ANCHOR: usize = 108 + 64;

/// The recovery key says where the roster stood when the key was made, so that a device signed in later by
/// the recovery key alone can tell the owner's roster from one a node made up around the key's public half
/// (`docs/storage/recovery-key-binds-roster.md`). It is the one thing a recovery key signs besides the entry
/// that adds a device: its secret is on no device once it has been shown, so a record cannot be made again.
///
/// **What it does not say:** anything that happened after that point. A node that serves the roster as it
/// was then, and hides what came after, passes.
pub mod anchor {
    use super::*;

    /// Sign where `roster` stands now. `recovery` is the key the roster's newest entry has just named.
    ///
    /// As bytes: `HPSA`, suite, format, namespace, 0, the node (32), the roster's length (4), the hash of its
    /// last entry (32), the signer (32); then the signature of all that.
    pub fn sign(roster: &Roster, recovery: &Keys) -> [u8; ANCHOR] {
        let mut a = [0u8; ANCHOR];
        a[..4].copy_from_slice(b"HPSA");
        (a[4], a[5], a[6]) = (SUITE, FORMAT, roster.namespace);
        a[8..40].copy_from_slice(&roster.node);
        a[40..44].copy_from_slice(&roster.len.to_be_bytes());
        a[44..76].copy_from_slice(&roster.head);
        a[76..108].copy_from_slice(&recovery.public().sign);
        let signature = recovery.sign(&a[..108]);
        a[108..].copy_from_slice(&signature);
        a
    }

    /// Read a record for this node and namespace that `recovery` signed: the roster's length and head it
    /// names, for [`Roster::passes`]. One signed by another key is `Error::Signer`, whoever that key is.
    pub fn read(node: &[u8; 32], namespace: u8, recovery: &[u8; 32], anchor: &[u8]) -> Result<(u32, [u8; 32]), Error> {
        let a: &[u8; ANCHOR] = anchor.try_into().map_err(|_| Error::Unknown)?;
        if &a[..4] != b"HPSA" || a[4] != SUITE || a[5] != FORMAT {
            return Err(Error::Unknown);
        }
        if a[6] != namespace || a[7] != 0 || a[8..40] != node[..] {
            return Err(Error::Chain);
        }
        let len = u32::from_be_bytes(core::array::from_fn(|i| a[40 + i]));
        // An empty roster names no recovery key, so no record is about one.
        if a[76..108] != recovery[..] || len == 0 || !signed(recovery, &a[..108], &a[108..]) {
            return Err(Error::Signer);
        }
        Ok((len, core::array::from_fn(|i| a[44 + i])))
    }
}
