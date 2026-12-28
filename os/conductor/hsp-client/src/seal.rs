// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Encrypting an object on the client: `docs/storage/key-management.md`, section 2, with suite 1 of ADR 0081
//! (HKDF-SHA-256, ChaCha20-Poly1305).
//!
//! **A draft. No cryptographic review has looked at it, and the format is not frozen.** No primitive is made
//! here: the cipher and the key derivation are the RustCrypto crates'.
//!
//! - **Object key:** 256 random bits, drawn by the caller for **one content**: one attempt to store one
//!   generation of an object, from bytes that do not change while it lasts.
//! - **Every key is used for one encryption.** A chunk's key, the manifest's key and the key that wraps the
//!   object key are each derived for one purpose and one place, so the nonce is fixed (zero).
//! - **What the caller must keep to, because nothing here can check it:** an object key never seals two
//!   different texts. An upload that failed and is tried again gets a new object key, unless the file is known
//!   to be the same bytes. An upload taken up again ([`crate::Upload::resume`]) keeps its key, so it is taken
//!   up only if the file has not changed; otherwise it is begun anew with a new key. **The same hash does not
//!   show that:** a file changed while it went up, and changed back, has it again, and the node was sent some
//!   of the other text. The shell also compares when the file was last changed. With one key and the
//!   fixed nonce, two texts of one chunk give the node their difference. (For the review: a nonce drawn for
//!   each chunk, or a key bound to the content, would take this duty off the caller.)
//! - **What a key is bound to:** the suite and format, the namespace, the object, its generation, and for a chunk
//!   its index. A chunk moved to another index, object or generation does not open.
//! - **A sealed chunk is a whole number of blocks** (the node stores whole blocks): length, data and padding are
//!   encrypted together, and the tag is the last 16 bytes. The node sees the chunk's size in blocks, not in
//!   bytes.
//! - **The stored manifest** names the suite, the format and the namespace key's epoch in the clear, then the
//!   wrapped object key, then the sealed manifest. The sealed manifest begins with the number of chunks and the
//!   Merkle root over the plaintext chunks ([`Tree`]), so an object cut short is seen, and the file as a whole
//!   has one hash that only the key's holders can read.
//!
//! Not here: how a device gets a namespace key (HPKE, section 3), epochs' rotation, recovery.

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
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
/// What a sealed manifest says of the object before the caller's bytes: the chunk count and the Merkle root.
const CONTENT: usize = 2 + 32;
/// The bytes a stored manifest spends besides the caller's: head, wrapped key, chunk count, root, tag.
pub const MANIFEST_OVERHEAD: usize = HEAD + WRAPPED + CONTENT + TAG;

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

    #[cfg(feature = "keys")]
    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key's bytes, for a caller that must keep the key itself (a device's key store, a state file).
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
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
/// nothing of `sealed` is to be used: it is unchanged if it did not open, and wiped if it opened and its length
/// is one the sealer would not have written.
pub fn open_chunk<'a>(object_key: &Key, place: &Place, index: u16, sealed: &'a mut [u8]) -> Result<&'a [u8], Error> {
    if sealed.len() < BLOCK || !sealed.len().is_multiple_of(BLOCK) {
        return Err(Error::Open);
    }
    let (body, tag) = sealed.split_at_mut(sealed.len() - TAG);
    cipher(object_key, place, Use::Chunk(index))?.decrypt_in_place_detached(&nonce(), &[], body, Tag::from_slice(tag)).map_err(|_| Error::Open)?;
    let len = body.get(..4).and_then(|l| l.try_into().ok()).map_or(usize::MAX, |l| u32::from_le_bytes(l) as usize);
    // A length the sealer would not have written: the last block must be needed. The clear text is not left
    // in the caller's buffer.
    if len > body.len() - 4 || body.len() - 4 - len >= BLOCK {
        body.zeroize();
        return Err(Error::Open);
    }
    body.get(4..4 + len).ok_or(Error::Open)
}

/// The key that wraps an object key: from the namespace key, a fresh salt and the place. The salt makes the key
/// new even when the same generation is uploaded again with another object key.
fn wrapper(namespace_key: &Key, salt: &[u8; 32], place: &Place) -> Result<ChaCha20Poly1305, Error> {
    Ok(ChaCha20Poly1305::new((&derive(Some(salt), namespace_key, &info(3, place, 0))?.0).into()))
}

/// The Merkle tree over an object's plaintext chunks, as RFC 9162 section 2.1.1 defines it: a leaf is
/// SHA-256(0x00 || chunk), a node SHA-256(0x01 || left || right), and no chunks give SHA-256 of nothing. Built
/// chunk by chunk in order; it keeps at most one hash a level.
#[derive(Clone)]
pub struct Tree {
    /// The roots of the whole subtrees so far, largest first, each with its number of leaves.
    stack: [([u8; 32], u32); 17],
    n: usize,
    /// Chunks ended.
    count: u32,
    leaf: Option<Sha256>,
}

impl Default for Tree {
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    pub fn new() -> Self {
        Self { stack: [([0; 32], 0); 17], n: 0, count: 0, leaf: None }
    }

    /// More bytes of the chunk under way (a chunk may come in pieces).
    pub fn update(&mut self, data: &[u8]) {
        self.leaf.get_or_insert_with(|| Sha256::new_with_prefix([0u8])).update(data);
    }

    /// The chunk under way is whole (also for a chunk of no bytes). At most 65,536 chunks: more are an error.
    pub fn end_chunk(&mut self) -> Result<(), Error> {
        if self.count > u32::from(u16::MAX) {
            return Err(Error::Size);
        }
        self.count += 1;
        let leaf = self.leaf.take().unwrap_or_else(|| Sha256::new_with_prefix([0u8]));
        let mut top = (leaf.finalize().into(), 1u32);
        // Two whole subtrees of one size become one of twice the size.
        while let Some(under) = self.n.checked_sub(1).and_then(|i| self.stack.get(i)).filter(|u| u.1 == top.1) {
            top = (node(&under.0, &top.0), top.1 * 2);
            self.n -= 1;
        }
        *self.stack.get_mut(self.n).ok_or(Error::Size)? = top;
        self.n += 1;
        Ok(())
    }

    /// One whole chunk.
    pub fn chunk(&mut self, data: &[u8]) -> Result<(), Error> {
        self.update(data);
        self.end_chunk()
    }

    /// The root over the chunks ended so far.
    pub fn root(&self) -> [u8; 32] {
        let mut whole = self.stack.get(..self.n).unwrap_or(&[]).iter().rev();
        let Some(first) = whole.next() else { return Sha256::digest([]).into() };
        whole.fold(first.0, |right, left| node(&left.0, &right))
    }
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new_with_prefix([1u8]).chain_update(left).chain_update(right).finalize().into()
}

/// What a sealed manifest says of its object: the number of chunks and the Merkle root over them in the clear
/// ([`Tree`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Content {
    pub chunks: u16,
    pub root: [u8; 32],
}

/// What wraps an object key: the namespace key of `epoch`, and `salt`, 32 fresh random bytes never used before.
pub struct Wrap<'a> {
    pub namespace_key: &'a Key,
    pub epoch: u32,
    pub salt: &'a [u8; 32],
}

/// Build the stored manifest of the object at `place` into the start of `out`; returns its length
/// (`manifest.len()` + [`MANIFEST_OVERHEAD`]). `wrap` wraps `object_key`; `content` and `manifest` (the caller's
/// own bytes) are sealed under the object key.
pub fn seal_manifest(wrap: &Wrap<'_>, object_key: &Key, place: &Place, content: &Content, manifest: &[u8], out: &mut [u8]) -> Result<usize, Error> {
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
    // The manifest: the number of chunks, the root, then the caller's bytes.
    let (body, t) = sealed.split_at_mut(CONTENT + manifest.len());
    body[..2].copy_from_slice(&content.chunks.to_be_bytes());
    body[2..CONTENT].copy_from_slice(&content.root);
    body[CONTENT..].copy_from_slice(manifest);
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

/// Open a stored manifest in place with the namespace key of its epoch. Returns the object key, what the
/// manifest says of the object, and the caller's bytes (inside `stored`).
///
/// The caller checks the content against what it reads: as many chunks, and the [`Tree`] over them gives the root.
/// [`Opening`] does all of it.
pub fn open_manifest<'a>(namespace_key: &Key, place: &Place, stored: &'a mut [u8]) -> Result<(Key, Content, &'a [u8]), Error> {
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
    let (content, manifest) = body.split_at(CONTENT);
    let (chunks, root) = content.split_at(2);
    let content = Content { chunks: u16::from_be_bytes([chunks[0], chunks[1]]), root: root.try_into().map_err(|_| Error::Open)? };
    Ok((key, content, manifest))
}

/// Where a file's plaintext chunks come from, for [`Sealing`].
pub trait Plain {
    /// The length of chunk `index` in bytes, at most [`CHUNK_MAX`].
    fn len(&self, index: u16) -> usize;
    /// Read chunk `index` whole into `out` (`out.len()` is its length).
    fn read(&mut self, index: u16, out: &mut [u8]);
}

/// A [`crate::Source`] that seals a file's chunks as an upload asks for them, one chunk in memory at a time, and
/// builds the [`Tree`] over the plaintext on the way.
///
/// - `buf` holds one sealed chunk: [`sealed_len`] of the largest chunk (4 MiB for a chunk of [`CHUNK_MAX`]).
///   The plaintext is read into the same buffer and sealed in place.
/// - Give it to [`crate::Upload`] as the source. When the upload is at its commit, [`Sealing::content`] gives the
///   chunk count and root for [`seal_manifest`].
/// - **If anything went wrong here, [`Sealing::content`] is an error and there is no manifest to commit with.**
///   The bytes it gave the upload meanwhile are zeros, never plaintext.
pub struct Sealing<'a, P: Plain> {
    plain: P,
    key: &'a Key,
    place: Place,
    chunks: u16,
    buf: &'a mut [u8],
    /// The chunk in `buf`, and its sealed length.
    have: Option<(u16, usize)>,
    tree: Tree,
    /// Chunks in the tree: the next one it takes.
    leaves: u16,
    failed: bool,
}

impl<'a, P: Plain> Sealing<'a, P> {
    /// Seal the `chunks` chunks of `plain` for the object at `place` under `object_key`.
    pub fn new(plain: P, object_key: &'a Key, place: Place, chunks: u16, buf: &'a mut [u8]) -> Self {
        Self { plain, key: object_key, place, chunks, buf, have: None, tree: Tree::new(), leaves: 0, failed: false }
    }

    /// Chunk `index` sealed in `buf`. The tree takes each chunk once, in order: an upload reads them so.
    fn load(&mut self, index: u16) -> Result<usize, Error> {
        if let Some((i, n)) = self.have {
            if i == index {
                return Ok(n);
            }
        }
        self.have = None;
        let len = self.plain.len(index);
        if len > CHUNK_MAX || index >= self.chunks {
            return Err(Error::Size);
        }
        let n = sealed_len(len);
        let buf = self.buf.get_mut(..n).ok_or(Error::Size)?;
        let (body, tag) = buf.split_at_mut(n - TAG);
        let (head, rest) = body.split_at_mut(4);
        head.copy_from_slice(&(len as u32).to_le_bytes());
        let (data, pad) = rest.split_at_mut(len);
        self.plain.read(index, data);
        pad.fill(0);
        if index == self.leaves {
            self.tree.chunk(data)?;
            self.leaves += 1;
        } else if index > self.leaves {
            // A chunk ahead of the tree: the root would miss the ones between.
            return Err(Error::Size);
        }
        let t = cipher(self.key, &self.place, Use::Chunk(index))?.encrypt_in_place_detached(&nonce(), &[], body).map_err(|_| Error::Size)?;
        tag.copy_from_slice(&t);
        self.have = Some((index, n));
        Ok(n)
    }

    /// What the manifest says of the object, once every chunk has been read: the chunk count and the root.
    /// An error if a chunk is still unread or anything failed; then there is nothing to commit.
    pub fn content(&self) -> Result<Content, Error> {
        if self.failed || self.leaves != self.chunks {
            return Err(Error::Size);
        }
        Ok(Content { chunks: self.chunks, root: self.tree.root() })
    }
}

impl<P: Plain> crate::Source for Sealing<'_, P> {
    fn blocks(&self, index: u16) -> u32 {
        // A length that has no place gives 0 blocks, which the upload refuses.
        let len = self.plain.len(index);
        if len > CHUNK_MAX {
            return 0;
        }
        (sealed_len(len) / BLOCK) as u32
    }

    fn read(&mut self, index: u16, at: u32, out: &mut [u8]) {
        let from = at as usize * BLOCK;
        match self.load(index).ok().and_then(|n| self.buf.get(from..(from + out.len()).min(n))) {
            Some(part) if part.len() == out.len() => out.copy_from_slice(part),
            _ => {
                self.failed = true;
                out.fill(0);
            }
        }
    }
}

/// Opening an object as it comes down: the manifest first, then every chunk in order, then the check that the
/// object is whole.
///
/// - A chunk's bytes are the owner's as soon as [`Opening::chunk`] returns them: each chunk is authenticated on
///   its own and bound to its place. They may be used at once.
/// - **Only [`Opening::finish`] says the object is whole:** as many chunks as the manifest names, and the root it
///   names. A node that leaves out the last chunks is seen there and nowhere earlier, so a file is not complete
///   (not to be shown as such, not to replace an older copy) before `finish` has returned `Ok`.
pub struct Opening {
    key: Key,
    place: Place,
    content: Content,
    tree: Tree,
    next: u16,
}

impl Opening {
    /// Open the stored manifest of the object at `place` with the namespace key of its epoch ([`epoch_of`]).
    /// Returns the opening and the caller's own manifest bytes (inside `stored`).
    pub fn new<'a>(namespace_key: &Key, place: &Place, stored: &'a mut [u8]) -> Result<(Self, &'a [u8]), Error> {
        let (key, content, manifest) = open_manifest(namespace_key, place, stored)?;
        Ok((Self { key, place: *place, content, tree: Tree::new(), next: 0 }, manifest))
    }

    /// The number of chunks the manifest names.
    pub fn chunks(&self) -> u16 {
        self.content.chunks
    }

    /// Open the next chunk in place: `index` must be the one after the last opened. Returns its data. On an
    /// error nothing of `sealed` is to be used, and the same chunk may be tried again (read again from the node).
    pub fn chunk<'a>(&mut self, index: u16, sealed: &'a mut [u8]) -> Result<&'a [u8], Error> {
        if index != self.next || index >= self.content.chunks {
            return Err(Error::Open);
        }
        let data = open_chunk(&self.key, &self.place, index, sealed)?;
        self.tree.chunk(data)?;
        self.next += 1;
        Ok(data)
    }

    /// Open one chunk in place, any chunk, apart from the order: for reading a part of an object
    /// ([`crate::Download::until`]). Returns its data.
    ///
    /// - The data is the owner's and is chunk `index` of this generation of this object: a chunk's key is
    ///   bound to all of that, so another chunk, or this one from another version, does not open here.
    /// - It says nothing of the other chunks. Whether the object is whole is known only from
    ///   [`Opening::chunk`] over every chunk and [`Opening::finish`]; this does not count towards that.
    pub fn part<'a>(&self, index: u16, sealed: &'a mut [u8]) -> Result<&'a [u8], Error> {
        if index >= self.content.chunks {
            return Err(Error::Open);
        }
        open_chunk(&self.key, &self.place, index, sealed)
    }

    /// A chunk the caller already has in the clear, from a download that stopped ([`crate::Download::resume`]):
    /// `data` is what [`Opening::chunk`] returned for it then. In order, like the others. Nothing is checked
    /// here; [`Opening::finish`] fails if any held chunk is not what the object holds.
    pub fn held(&mut self, index: u16, data: &[u8]) -> Result<(), Error> {
        if index != self.next || index >= self.content.chunks {
            return Err(Error::Open);
        }
        self.tree.chunk(data)?;
        self.next += 1;
        Ok(())
    }

    /// The object is whole: every chunk the manifest names was opened, and their root is the manifest's.
    pub fn finish(self) -> Result<(), Error> {
        if self.next == self.content.chunks && self.tree.root() == self.content.root {
            Ok(())
        } else {
            Err(Error::Open)
        }
    }
}
