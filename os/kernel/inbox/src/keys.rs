// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The key pair of the messages: the machine closes each message with the public half, and only the owner's key gets at the private one.
//!
//! - **Each message is closed on its own**, with ChaCha20-Poly1305. What closes it comes fresh from X-Wing (draft-connolly-cfrg-xwing-kem-10: X25519
//!   and ML-KEM-768 together), and the message's number goes into it. So two messages cannot be exchanged, and an old copy of the disk cannot be read later with
//!   a quantum computer alone.
//! - **The public half is under a MAC** whose key comes from the machine's root secret. It is read from the disk and checked before each use: who
//!   can write to the disk cannot put a public half of their own there and read what comes in from then on.
//! - **The private half is closed** under the stretched owner key and the root secret together. A stolen disk without the root secret gives
//!   nothing to guess against.
//! - **Two copies, and a change of the owner key in three steps**: [`Keeper::change`] writes the copy for the new key over the one that is not in
//!   use, the caller writes its own record of the owner key, and [`Keeper::settle`] makes both copies the same. A power cut at any point leaves a
//!   copy for the key that the caller's record names.
//!
//! Who loses the owner key loses the messages. That is meant so.
//!
//! **What a change does not do:** it keeps the pair. Who knows the old owner key and has an old copy of the disk with the root secret can still read
//! what comes in later. An owner whose key somebody else knows makes a new pair, with [`Keeper::begin`].
//!
//! The caller calls [`Keeper::mend`] at the start, checks the owner key with its own record first, and runs one of these jobs at a time.

use crate::{Message, Seal, Store, BLOCK};
use alloc::{boxed::Box, vec, vec::Vec};
use boot_abi::kdf::{ct_eq, hkdf_expand32, hkdf_extract, hmac_sha256};
use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, ChaCha20Poly1305};
use ml_kem::{array::Array, ml_kem_768, Decapsulate, KeyExport};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const EK: usize = 1184;
const PUBLIC: usize = EK + 32;
const CT: usize = 1088;
const TAG: usize = 16;
const _: () = assert!(CT + 32 + TAG == crate::SEALING);

/// Blocks that the two copies take. They lie in the first and the second 8 KiB, so that a torn write hurts one.
pub const KEY_BLOCKS: u32 = 32;
const COPY: usize = BLOCK * 4;

const MAGIC: [u8; 8] = *b"HQFKEY1\0";
/// Magic, generation, rounds, salt.
const FRONT: usize = 8 + 4 + 4 + 16;
const WRAPPED: usize = 32 + TAG;
const _: () = assert!(FRONT + WRAPPED + PUBLIC + 32 <= COPY);

/// How the owner key is stretched for the messages. A salt of its own: what the sign-in computes is of no use here, and the other way round.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Lock {
    pub salt: [u8; 16],
    pub rounds: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// There is no key pair yet, or its very first copy was cut off. No message can have come in.
    None,
    Ready,
    /// Neither copy is whole, or none was made by this machine. No message may be taken.
    Damaged,
    /// The disk did not answer. Nothing is known.
    Unread,
}

struct Copy {
    generation: u32,
    lock: Lock,
    wrapped: [u8; WRAPPED],
    public: Box<[u8; PUBLIC]>,
}

enum Look {
    Empty,
    Damaged,
    Unread,
    Good(Copy),
}

/// The private half, for as long as the owner reads messages. Gone from the memory with the last of it.
pub struct Opened {
    seed: Zeroizing<[u8; 32]>,
    at: u32,
}

pub struct Keeper<S> {
    store: S,
    root: Zeroizing<[u8; 32]>,
}

impl<S: Store> Keeper<S> {
    /// `store`: [`KEY_BLOCKS`] blocks. `root`: derived from the root secret with a label for the messages only.
    pub fn new(store: S, root: [u8; 32]) -> Option<Self> {
        (store.blocks() >= KEY_BLOCKS).then(|| Self { store, root: Zeroizing::new(root) })
    }

    pub fn state(&mut self) -> State {
        use Look::*;
        match [self.look(0), self.look(1)] {
            [Good(_), _] | [_, Good(_)] => State::Ready,
            [Unread, _] | [_, Unread] => State::Unread,
            [Empty, _] | [_, Empty] => State::None,
            [Damaged, Damaged] => State::Damaged,
        }
    }

    /// Writes the one good copy over the other, if that one is empty or damaged. Call it at the start: no owner is needed for it, and if the good copy
    /// broke later, there would seem to be no pair, and no message could be opened any more. `false`: it should have been written, and was not.
    pub fn mend(&mut self) -> bool {
        let at = match [self.look(0), self.look(1)] {
            [Look::Good(_), Look::Empty | Look::Damaged] => 0,
            [Look::Empty | Look::Damaged, Look::Good(_)] => 1,
            _ => return true,
        };
        let good = self.read(at).filter(|raw| parse(&self.root, raw).is_some());
        good.is_some_and(|good| 1u32.checked_sub(at).is_some_and(|other| self.write(other, &good)))
    }

    /// Wipes both copies. From then on nobody opens a message that came in until now, also if the messages are still there.
    pub fn erase(&mut self) -> bool {
        let none = [0; COPY];
        let first = self.write(0, &none);
        self.write(1, &none) && first
    }

    /// The salt is on the disk already, in a copy that is whole or not. What is closed under the same key twice can be told apart.
    fn known(&mut self, lock: &Lock) -> bool {
        (0..2).any(|at| self.read(at).is_none_or(|raw| raw.get(16..32) == Some(&lock.salt[..])))
    }

    /// How the owner key has to be stretched to open the messages: one way, or two if a change was cut off.
    pub fn locks(&mut self) -> Vec<Lock> {
        let mut locks: Vec<Lock> = self.newest().into_iter().map(|(_, c)| c.lock).collect();
        locks.dedup();
        locks
    }

    /// Makes a key pair. What is there is lost with every message that it closed: the caller asks the owner first unless the state is
    /// [`State::None`]. `lock`: with a new random salt; one that is on the disk already is refused. `seed`: random, and never used for anything else.
    /// `above`: [`crate::Inbox::newest_key`]. The new pair comes after it, also when no whole copy says which one was the last.
    /// `None`: it did not work, and yet the new pair may count already; [`Keeper::generation`] says so.
    pub fn begin(&mut self, stretched: &[u8; 32], lock: Lock, seed: [u8; 32], above: u32) -> Option<Opened> {
        let seed = Zeroizing::new(seed);
        let looks = [self.look(0), self.look(1)];
        if looks.iter().any(|l| matches!(l, Look::Unread)) || self.known(&lock) {
            return None;
        }
        let last = looks.iter().filter_map(|l| if let Look::Good(c) = l { Some(c.generation) } else { None }).max().unwrap_or(0).max(above);
        let copy = self.copy(last.checked_add(1)?, stretched, lock, &seed)?;
        let opened = Opened { seed, at: 0 };
        (self.write(0, &copy) && self.write(1, &copy)).then_some(opened)
    }

    /// Which pair this is: each new one has a higher number. `None`: there is no whole copy of one.
    pub fn generation(&mut self) -> Option<u32> {
        self.newest().first().map(|(_, c)| c.generation)
    }

    /// The private half. `None`: the wrong owner key, or `lock` is none of [`Keeper::locks`].
    pub fn open(&mut self, stretched: &[u8; 32], lock: Lock) -> Option<Opened> {
        self.newest().into_iter().filter(|(_, c)| c.lock == lock).find_map(|(at, c)| {
            let mut key = self.wrapping(stretched, &lock);
            let seed = ChaCha20Poly1305::new(&key.into()).decrypt(&[0; 12].into(), Payload { msg: &c.wrapped, aad: &front(c.generation, &lock, &c.public) });
            key.zeroize();
            let seed = Zeroizing::new(seed.ok()?);
            let seed = Zeroizing::new(<[u8; 32]>::try_from(seed.as_slice()).ok()?);
            (Pair::new(&seed).public() == *c.public).then_some(Opened { seed, at })
        })
    }

    /// A copy for a new owner key, beside the one that `opened` came from. `lock`: as in [`Keeper::begin`]. Then the caller writes its record of
    /// the owner key and calls [`Keeper::settle`] with what comes back; if that record could not be written, with the old `opened`.
    pub fn change(&mut self, opened: &Opened, stretched: &[u8; 32], lock: Lock) -> Option<Opened> {
        if self.known(&lock) {
            return None;
        }
        let Look::Good(now) = self.look(opened.at) else { return None };
        let at = 1u32.checked_sub(opened.at)?;
        let copy = self.copy(now.generation, stretched, lock, &opened.seed)?;
        self.write(at, &copy).then(|| Opened { seed: opened.seed.clone(), at })
    }

    /// Makes both copies the one that `opened` came from. Call it after every opening too: it repairs what a power cut or the disk has damaged.
    /// `false`: there is only one good copy, or an old one is still there. Messages can be read all the same.
    pub fn settle(&mut self, opened: &Opened) -> bool {
        let Some(other) = 1u32.checked_sub(opened.at) else { return false };
        let (Some(good), there) = (self.read(opened.at), self.read(other)) else { return false };
        parse(&self.root, &good).is_some() && (there.as_ref() == Some(&good) || self.write(other, &good))
    }

    /// Closes messages from now on. `None`: no whole public half of this machine is there, and no message may be taken. `random`: fills 64 bytes,
    /// new ones each time.
    pub fn closing<R: FnMut(&mut [u8; 64]) -> bool>(&mut self, random: R) -> Option<Closing<R>> {
        let (_, copy) = self.newest().into_iter().next()?;
        Some(Closing { public: copy.public, generation: copy.generation, random })
    }

    fn copy(&self, generation: u32, stretched: &[u8; 32], lock: Lock, seed: &[u8; 32]) -> Option<Vec<u8>> {
        let public = Pair::new(seed).public();
        let front = front(generation, &lock, &public);
        let mut key = self.wrapping(stretched, &lock);
        let wrapped = ChaCha20Poly1305::new(&key.into()).encrypt(&[0; 12].into(), Payload { msg: seed, aad: &front }).ok();
        key.zeroize();
        let mut out = [front.get(..FRONT)?, &wrapped?, &public].concat();
        out.extend(hmac_sha256(&hkdf_expand32(&self.root, b"public half"), &out));
        out.resize(COPY, 0);
        Some(out)
    }

    /// Never the same twice, because each salt is used for one copy. So the nonce may be zero.
    fn wrapping(&self, stretched: &[u8; 32], lock: &Lock) -> [u8; 32] {
        let mut both = hkdf_extract(&hkdf_expand32(&self.root, b"private half"), stretched);
        let key = hkdf_expand32(&both, &lock.salt);
        both.zeroize();
        key
    }

    /// The good copies of the newest key pair.
    fn newest(&mut self) -> Vec<(u32, Copy)> {
        let mut all: Vec<(u32, Copy)> = (0..2).filter_map(|at| if let Look::Good(c) = self.look(at) { Some((at, c)) } else { None }).collect();
        let newest = all.iter().map(|(_, c)| c.generation).max();
        all.retain(|(_, c)| Some(c.generation) == newest);
        all
    }

    fn look(&mut self, at: u32) -> Look {
        match self.read(at) {
            None => Look::Unread,
            Some(raw) if raw.iter().all(|b| *b == 0) => Look::Empty,
            Some(raw) => parse(&self.root, &raw).map_or(Look::Damaged, Look::Good),
        }
    }

    fn read(&mut self, at: u32) -> Option<Vec<u8>> {
        let mut out = vec![0; COPY];
        self.store.read(at.checked_mul(KEY_BLOCKS / 2)?, &mut out).then_some(out)
    }

    /// Durable, and read again to see that it is there.
    fn write(&mut self, at: u32, copy: &[u8]) -> bool {
        let done = at.checked_mul(KEY_BLOCKS / 2).is_some_and(|block| self.store.write(block, copy)) && self.store.flush();
        done && self.read(at).is_some_and(|there| there == copy)
    }
}

/// What the private half is bound to: everything else in its copy.
fn front(generation: u32, lock: &Lock, public: &[u8; PUBLIC]) -> Vec<u8> {
    [&MAGIC[..], &generation.to_le_bytes(), &lock.rounds.to_le_bytes(), &lock.salt, public].concat()
}

fn parse(root: &[u8; 32], raw: &[u8]) -> Option<Copy> {
    let (body, rest) = raw.split_at_checked(FRONT + WRAPPED + PUBLIC)?;
    if !ct_eq(&hmac_sha256(&hkdf_expand32(root, b"public half"), body), rest.get(..32)?) {
        return None;
    }
    let (magic, body) = body.split_first_chunk::<8>()?;
    let (generation, body) = body.split_first_chunk::<4>()?;
    let (rounds, body) = body.split_first_chunk::<4>()?;
    let (salt, body) = body.split_first_chunk::<16>()?;
    let (wrapped, public) = body.split_first_chunk::<WRAPPED>()?;
    let public: Box<[u8]> = public.into();
    let lock = Lock { salt: *salt, rounds: u32::from_le_bytes(*rounds) };
    (*magic == MAGIC).then_some(Copy { generation: u32::from_le_bytes(*generation), lock, wrapped: *wrapped, public: public.try_into().ok()? })
}

/// See [`Keeper::closing`].
pub struct Closing<R> {
    public: Box<[u8; PUBLIC]>,
    generation: u32,
    random: R,
}

impl<R: FnMut(&mut [u8; 64]) -> bool> Seal for Closing<R> {
    fn seal(&mut self, id: u64, message: &[u8]) -> Option<Vec<u8>> {
        let mut random = Zeroizing::new([0; 64]);
        if !(self.random)(&mut random) {
            return None;
        }
        let (ct, shared) = encapsulate(&self.public, &random)?;
        let closed = cipher(&shared, id).encrypt(&[0; 12].into(), message).ok()?;
        Some([ct, closed].concat())
    }
    fn generation(&self) -> u32 {
        self.generation
    }
}

impl Opened {
    /// `None`: another key pair closed it, it is another message, or it was changed.
    pub fn message(&self, id: u64, sealed: &[u8]) -> Option<Message> {
        let (ct, closed) = sealed.split_at_checked(CT + 32)?;
        let shared = Pair::new(&self.seed).decapsulate(ct)?;
        let text = Zeroizing::new(cipher(&shared, id).decrypt(&[0; 12].into(), closed).ok()?);
        Message::read(&text)
    }
}

/// A key for this one message: the nonce may be zero.
fn cipher(shared: &[u8; 32], id: u64) -> ChaCha20Poly1305 {
    let mut key = hkdf_expand32(shared, &[&b"HEQK form message 1"[..], &id.to_le_bytes()].concat());
    let cipher = ChaCha20Poly1305::new(&key.into());
    key.zeroize();
    cipher
}

/// Both private halves of X-Wing, from its seed.
struct Pair {
    dk: ml_kem_768::DecapsulationKey,
    x: StaticSecret,
}

impl Pair {
    fn new(seed: &[u8; 32]) -> Self {
        let (mut ml, mut x) = (Zeroizing::new([0; 64]), Zeroizing::new([0; 32]));
        let mut hash = Shake256::default();
        hash.update(seed);
        let mut reader = hash.finalize_xof();
        reader.read(&mut *ml);
        reader.read(&mut *x);
        Self { dk: ml_kem_768::DecapsulationKey::from_seed(Array(*ml)), x: StaticSecret::from(*x) }
    }

    fn public(&self) -> [u8; PUBLIC] {
        let mut out = [0; PUBLIC];
        let halves = [self.dk.encapsulation_key().to_bytes().as_slice(), PublicKey::from(&self.x).as_bytes()].concat();
        out.iter_mut().zip(halves).for_each(|(to, from)| *to = from);
        out
    }

    fn decapsulate(&self, ct: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let (ct_m, ct_x) = ct.split_at_checked(CT)?;
        let ct_x: [u8; 32] = ct_x.try_into().ok()?;
        let ss_m = self.dk.decapsulate(&ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(ct_m).ok()?);
        let ss_x = self.x.diffie_hellman(&PublicKey::from(ct_x));
        Some(combine(ss_m.as_slice(), ss_x.as_bytes(), &ct_x, PublicKey::from(&self.x).as_bytes()))
    }
}

fn encapsulate(public: &[u8; PUBLIC], random: &[u8; 64]) -> Option<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let (ek, pk_x) = public.split_at_checked(EK)?;
    let pk_x: [u8; 32] = pk_x.try_into().ok()?;
    let (m, x) = (random.first_chunk::<32>()?, random.last_chunk::<32>()?);
    let ek = ml_kem_768::EncapsulationKey::new(&ml_kem::Key::<ml_kem_768::EncapsulationKey>::try_from(ek).ok()?).ok()?;
    let (ct_m, ss_m) = ek.encapsulate_deterministic(&Array(*m));
    let x = StaticSecret::from(*x);
    let ct_x = PublicKey::from(&x);
    let ss_x = x.diffie_hellman(&PublicKey::from(pk_x));
    let mut ct = vec![];
    ct.extend_from_slice(ct_m.as_slice());
    ct.extend_from_slice(ct_x.as_bytes());
    Some((ct, combine(ss_m.as_slice(), ss_x.as_bytes(), ct_x.as_bytes(), &pk_x)))
}

fn combine(ss_m: &[u8], ss_x: &[u8; 32], ct_x: &[u8; 32], pk_x: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hash = Sha3_256::new();
    for part in [ss_m, ss_x, ct_x, pk_x, br"\.//^\"] {
        Digest::update(&mut hash, part);
    }
    Zeroizing::new(hash.finalize().into())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }

    /// The three examples of the standard's draft. Of the public key and the ciphertext, their SHA-256.
    #[test]
    fn the_examples_of_the_draft() {
        for (seed, random, public, ct, shared) in EXAMPLES {
            let pair = Pair::new(&hex(seed));
            assert_eq!(boot_abi::sha256::digest(&pair.public()), hex(public));
            let (sent, one) = encapsulate(&pair.public(), &hex(random)).unwrap();
            assert_eq!((boot_abi::sha256::digest(&sent), *one), (hex(ct), hex(shared)));
            assert_eq!(pair.decapsulate(&sent).unwrap(), one);
        }
    }

    const EXAMPLES: [(&str, &str, &str, &str, &str); 3] = [
        (
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
            "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb",
            "17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33",
            "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
        ),
        (
            "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
            "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
            "c42ba5f8430d7d2c83739338203819f090e8303ce9c8b02107c272bfa5376916",
            "1661ea86d608a1924ba30840cb0a65f13ae051e3aec9cf0f064efc0bc92f2154",
            "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
        ),
        (
            "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
            "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
            "6b080d6b84f095342092fa7a22423e58bd681397ad0ef00eac92bd254db4fa95",
            "d3ca5578500344b5896cffc4fd740c9311946b82951df155e6fd86a7966b43c6",
            "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
        ),
    ];
}
