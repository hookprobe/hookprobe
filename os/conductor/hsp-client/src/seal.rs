// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Encrypting an object on the client: `docs/storage/key-management.md`, section 2, with suite 1 of ADR 0081
//! (HKDF-SHA-256, ChaCha20-Poly1305).
//!
//! **A draft. No cryptographic review has looked at it, and the format is not frozen.** No primitive is made
//! here: the cipher and the key derivation are the RustCrypto crates'.
//!
//! - **Object key:** 256 random bits, one for each generation of an object. The caller draws it.
//! - **Every key is used for one encryption.** A chunk's key, the manifest's key and the key that wraps the
//!   object key are each derived for one purpose and one place, so the nonce is fixed (zero).
//! - **What a key is bound to:** the suite and format, the namespace, the object, its generation, and for a chunk
//!   its index. A chunk moved to another index, object or generation does not open.
//! - **A sealed chunk is a whole number of blocks** (the node stores whole blocks): length, data and padding are
//!   encrypted together, and the tag is the last 16 bytes. The node sees the chunk's size in blocks, not in
//!   bytes.
//! - **The stored manifest** names the suite, the format and the namespace key's epoch in the clear, then the
//!   wrapped object key, then the sealed manifest. The sealed manifest begins with the number of chunks, so an
//!   object cut short is seen.
//!
//! Not here: the Merkle root over the plaintext chunks (section 2, step 5; the manifest's content is the
//! caller's), how a device gets a namespace key (HPKE, section 3), epochs' rotation, recovery.

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

use crate::BLOCK;

/// The suite: ADR 0081's suite 1.
pub const SUITE: u8 = 1;
/// The format of what this module writes. A draft: it changes without notice until the review.
pub const FORMAT: u8 = 1;
/// The AEAD's tag.
pub const TAG: usize = 16;
/// The bytes a sealed chunk spends besides the data: its length and the tag.
pub const CHUNK_OVERHEAD: usize = 4 + TAG;
/// The most data one sealed chunk of the largest size (1,024 blocks) holds.
pub const CHUNK_MAX: usize = crate::MAX_CHUNK_BLOCKS as usize * BLOCK - CHUNK_OVERHEAD;
/// A wrapped object key: the salt, the key encrypted, the tag.
pub const WRAPPED: usize = 32 + 32 + TAG;
/// The clear head of a stored manifest: suite, format, epoch.
pub const HEAD: usize = 2 + 4;
/// The bytes a stored manifest spends besides the caller's: head, wrapped key, chunk count, tag.
pub const MANIFEST_OVERHEAD: usize = HEAD + WRAPPED + 2 + TAG;

/// What went wrong. Opening tells nothing more than "it does not open": which part was wrong is not said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The output buffer is too small, or the input longer than its place allows.
    Size,
    /// It does not open: not sealed with this key for this place, or changed since.
    Open,
    /// The stored manifest names a suite or format this code does not know.
    Unknown,
}

/// A 256-bit secret key, wiped when dropped.
#[derive(Clone)]
pub struct Key([u8; 32]);

impl Key {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The place an object key is used: one generation of one object in one namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub namespace: u8,
    pub object: u32,
    pub generation: u64,
}

/// What a derived key is for.
#[derive(Clone, Copy)]
enum Use {
    Chunk(u16),
    Manifest,
}

/// The `info` of a derivation: a label, the suite and format, the place, then what the key is for. Fixed length,
/// so no two uses give the same bytes.
fn info(label: u8, place: &Place, index: u16) -> [u8; 40] {
    let mut i = [0u8; 40];
    i[..21].copy_from_slice(b"HookProbe Storage E2E");
    i[21] = SUITE;
    i[22] = FORMAT;
    i[23] = label;
    i[24] = place.namespace;
    i[25..29].copy_from_slice(&place.object.to_be_bytes());
    i[29..37].copy_from_slice(&place.generation.to_be_bytes());
    i[37..39].copy_from_slice(&index.to_be_bytes());
    i
}

/// A derived key. A failure of the derivation is an error, never a key of zeros (32 bytes is within HKDF's limit,
/// so none is expected).
fn derive(salt: Option<&[u8]>, secret: &Key, info: &[u8; 40]) -> Result<Key, Error> {
    let mut k = Key([0; 32]);
    Hkdf::<Sha256>::new(salt, &secret.0).expand(info, &mut k.0).map_err(|_| Error::Size)?;
    Ok(k)
}

fn cipher(object_key: &Key, place: &Place, what: Use) -> Result<ChaCha20Poly1305, Error> {
    let i = match what {
        Use::Chunk(index) => info(1, place, index),
        Use::Manifest => info(2, place, 0),
    };
    Ok(ChaCha20Poly1305::new((&derive(None, object_key, &i)?.0).into()))
}

/// The fixed nonce: every key here encrypts once.
fn nonce() -> Nonce {
    Nonce::default()
}

/// The length of the sealed form of a chunk of `len` bytes: the next whole number of blocks.
pub fn sealed_len(len: usize) -> usize {
    (len + CHUNK_OVERHEAD).div_ceil(BLOCK) * BLOCK
}

/// Seal chunk `index` of the object at `place`: `data` (at most [`CHUNK_MAX`] bytes) into the start of `out`.
/// Returns the sealed length, [`sealed_len`] of the data's.
pub fn seal_chunk(object_key: &Key, place: &Place, index: u16, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    if data.len() > CHUNK_MAX {
        return Err(Error::Size);
    }
    let n = sealed_len(data.len());
    let out = out.get_mut(..n).ok_or(Error::Size)?;
    let (body, tag) = out.split_at_mut(n - TAG);
    let (len, rest) = body.split_at_mut(4);
    len.copy_from_slice(&(data.len() as u32).to_le_bytes());
    let (d, pad) = rest.split_at_mut(data.len());
    d.copy_from_slice(data);
    pad.fill(0);
    let t = cipher(object_key, place, Use::Chunk(index))?.encrypt_in_place_detached(&nonce(), &[], body).map_err(|_| Error::Size)?;
    tag.copy_from_slice(&t);
    Ok(n)
}

/// Open chunk `index` of the object at `place`, in place. Returns its data, inside `sealed`. On an error
/// `sealed` is unchanged and nothing of it is to be used.
pub fn open_chunk<'a>(object_key: &Key, place: &Place, index: u16, sealed: &'a mut [u8]) -> Result<&'a [u8], Error> {
    if sealed.len() < BLOCK || !sealed.len().is_multiple_of(BLOCK) {
        return Err(Error::Open);
    }
    let (body, tag) = sealed.split_at_mut(sealed.len() - TAG);
    cipher(object_key, place, Use::Chunk(index))?.decrypt_in_place_detached(&nonce(), &[], body, Tag::from_slice(tag)).map_err(|_| Error::Open)?;
    let (len, rest) = body.split_at(4);
    let len = u32::from_le_bytes(len.try_into().map_err(|_| Error::Open)?) as usize;
    // A length the sealer would not have written: the last block must be needed.
    if len > rest.len() || rest.len() - len >= BLOCK {
        return Err(Error::Open);
    }
    rest.get(..len).ok_or(Error::Open)
}

/// The key that wraps an object key: from the namespace key, a fresh salt and the place. The salt makes the key
/// new even when the same generation is uploaded again with another object key.
fn wrapper(namespace_key: &Key, salt: &[u8; 32], place: &Place) -> Result<ChaCha20Poly1305, Error> {
    Ok(ChaCha20Poly1305::new((&derive(Some(salt), namespace_key, &info(3, place, 0))?.0).into()))
}

/// What wraps an object key: the namespace key of `epoch`, and `salt`, 32 fresh random bytes never used before.
pub struct Wrap<'a> {
    pub namespace_key: &'a Key,
    pub epoch: u32,
    pub salt: &'a [u8; 32],
}

/// Build the stored manifest of the object at `place` into the start of `out`; returns its length
/// (`manifest.len()` + [`MANIFEST_OVERHEAD`]). `wrap` wraps `object_key`; `chunks` and `manifest` (the caller's
/// own bytes) are sealed under the object key.
pub fn seal_manifest(wrap: &Wrap<'_>, object_key: &Key, place: &Place, chunks: u16, manifest: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let (namespace_key, epoch, salt) = (wrap.namespace_key, wrap.epoch, wrap.salt);
    let n = manifest.len() + MANIFEST_OVERHEAD;
    let out = out.get_mut(..n).ok_or(Error::Size)?;
    let (head, rest) = out.split_at_mut(HEAD);
    head[0] = SUITE;
    head[1] = FORMAT;
    head[2..].copy_from_slice(&epoch.to_be_bytes());
    let (wrapped, sealed) = rest.split_at_mut(WRAPPED);
    // The wrapped key. The clear head is authenticated with it, so the epoch cannot be changed unseen.
    let (s, kt) = wrapped.split_at_mut(32);
    s.copy_from_slice(salt);
    let (k, t) = kt.split_at_mut(32);
    k.copy_from_slice(&object_key.0);
    let tag = wrapper(namespace_key, salt, place)?.encrypt_in_place_detached(&nonce(), head, k).map_err(|_| Error::Size)?;
    t.copy_from_slice(&tag);
    // The manifest: the number of chunks, then the caller's bytes.
    let (body, t) = sealed.split_at_mut(2 + manifest.len());
    body[..2].copy_from_slice(&chunks.to_be_bytes());
    body[2..].copy_from_slice(manifest);
    let tag = cipher(object_key, place, Use::Manifest)?.encrypt_in_place_detached(&nonce(), &[], body).map_err(|_| Error::Size)?;
    t.copy_from_slice(&tag);
    Ok(n)
}

/// The epoch a stored manifest names (in the clear; it is checked when the manifest is opened), to find the
/// namespace key. [`Error::Unknown`] for a suite or format this code does not know.
pub fn epoch_of(stored: &[u8]) -> Result<u32, Error> {
    let head = stored.get(..HEAD).ok_or(Error::Open)?;
    if head[0] != SUITE || head[1] != FORMAT {
        return Err(Error::Unknown);
    }
    Ok(u32::from_be_bytes([head[2], head[3], head[4], head[5]]))
}

/// Open a stored manifest in place with the namespace key of its epoch. Returns the object key, the number of
/// chunks and the caller's bytes (inside `stored`).
pub fn open_manifest<'a>(namespace_key: &Key, place: &Place, stored: &'a mut [u8]) -> Result<(Key, u16, &'a [u8]), Error> {
    epoch_of(stored)?;
    if stored.len() < MANIFEST_OVERHEAD {
        return Err(Error::Open);
    }
    let (head, rest) = stored.split_at_mut(HEAD);
    let (wrapped, sealed) = rest.split_at_mut(WRAPPED);
    let (salt, kt) = wrapped.split_at(32);
    let salt: [u8; 32] = salt.try_into().map_err(|_| Error::Open)?;
    let mut key = Key([0; 32]);
    key.0.copy_from_slice(&kt[..32]);
    wrapper(namespace_key, &salt, place)?.decrypt_in_place_detached(&nonce(), head, &mut key.0, Tag::from_slice(&kt[32..])).map_err(|_| Error::Open)?;
    let (body, tag) = sealed.split_at_mut(sealed.len() - TAG);
    cipher(&key, place, Use::Manifest)?.decrypt_in_place_detached(&nonce(), &[], body, Tag::from_slice(tag)).map_err(|_| Error::Open)?;
    let (chunks, manifest) = body.split_at(2);
    Ok((key, u16::from_be_bytes([chunks[0], chunks[1]]), manifest))
}
