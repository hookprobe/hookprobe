// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The object layer of HPSF (second slice): staged chunks, immutable object generations, snapshots with locks.
//!
//! **Tables.** The key space of the tree is cut into four tables by its top two bits ([`TABLE_SHIFT`]):
//!
//! | Table | Key | Value |
//! |---|---|---|
//! | [`BLOCKS`] | any 40-bit key | one raw block (the first slice's store) |
//! | [`OBJECTS`] | the object id (40 bits) | an object record, stored twice |
//! | [`SNAPSHOTS`] | the snapshot number | a snapshot record naming a whole tree, stored twice |
//! | [`STAGED`] | transfer (24 bits) and chunk index (16 bits) | a chunk descriptor, stored twice |
//!
//! **Chunks are extents.** A chunk is a run of contiguous blocks written once, named by its first block, its
//! length and the SHA-256 of its contents ([`Extent`]). The node stores what the client sent (ciphertext) and
//! checks it against the hash the client declared; it never sees plaintext (ADR 0076).
//!
//! **An upload is staged, then committed.** [`Fs::stage_chunk`] writes a chunk and records it under the
//! transfer's key; it is invisible as an object. [`Fs::commit_object`] checks every staged chunk against the
//! hash the client declares for it, writes the object record (a new generation if the id exists), removes the
//! staged entries, all in the working tree: the next commit makes it the device's state. A staged chunk that
//! was committed (by any commit) survives a restart of the node, so an upload can resume after one.
//!
//! **Snapshots** name a committed tree. Their blocks stay untouched while the snapshot exists, because the
//! survey walks every snapshot's tree ([`crate::mark_tree`]). A snapshot may carry a lock: until then
//! [`Fs::delete_snapshot`] refuses. Removing a locked snapshot early is [`Fs::delete_snapshot_owner`], which the
//! protocol layer may call only after it has verified the owner's recovery-key signature and the delay of the
//! threat model's E3; the engine cannot check a signature and does not pretend to.
//!
//! **Object ids** are 40 bits, chosen at random by the client: a collision is a different object with the same
//! id, which the protocol layer detects ([`Fs::object`]) before it stages, and answers by asking for another id.
//!
//! Limits of this slice: at most [`MAX_CHUNKS`] chunks per object (the record holds them inline); a manifest of
//! at most [`MANIFEST_MAX`] bytes; at most [`MAX_SNAPSHOTS`] snapshots. Larger objects need an extent tree, the
//! next slice.
use crate::{read_checked, tree, write_meta, Block, BlockDev, Fs, FsError, Ptr, BLOCK};
use sha2::{Digest, Sha256};

/// The tables, by the top two bits of a key.
pub const TABLE_SHIFT: u32 = 40;
pub const BLOCKS: u64 = 0;
pub const OBJECTS: u64 = 1;
pub const SNAPSHOTS: u64 = 2;
pub const STAGED: u64 = 3;
const LOW: u64 = (1 << TABLE_SHIFT) - 1;

/// The largest chunk: 4 MiB.
pub const MAX_CHUNK_BLOCKS: u32 = 1024;
/// The largest encrypted manifest an object record holds.
pub const MANIFEST_MAX: usize = 1024;
const REC_HEAD: usize = 64;
const EXT_BYTES: usize = 48;
/// Chunks an object record holds.
pub const MAX_CHUNKS: usize = (BLOCK - REC_HEAD - MANIFEST_MAX) / EXT_BYTES;
/// Snapshot numbers are `0..MAX_SNAPSHOTS`.
pub const MAX_SNAPSHOTS: u64 = 64;
/// The largest snapshot label (encrypted by the client).
pub const LABEL_MAX: usize = 512;

const REC: &[u8; 8] = b"HPSFREC1";
const STG: &[u8; 8] = b"HPSFSTG1";
const SNP: &[u8; 8] = b"HPSFSNP1";

fn key(table: u64, low: u64) -> u64 {
    (table << TABLE_SHIFT) | (low & LOW)
}

fn staged_key(transfer: u32, index: u16) -> u64 {
    key(STAGED, (u64::from(transfer) << 16) | u64::from(index))
}

fn rd64(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).and_then(|s| s.try_into().ok()).map_or(0, u64::from_le_bytes)
}

fn rd32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).and_then(|s| s.try_into().ok()).map_or(0, u32::from_le_bytes)
}

fn put(b: &mut [u8], at: usize, src: &[u8]) {
    if let Some(d) = b.get_mut(at..at + src.len()) {
        d.copy_from_slice(src);
    }
}

/// SHA-256 of `data`.
pub fn hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// The Merkle tree hash of RFC 9162 (section 2.1.1) over the chunk hashes: a leaf is `SHA-256(0x00 || h)`, a
/// node `SHA-256(0x01 || left || right)`, the split at the largest power of two below the count; no chunks is
/// the hash of nothing.
pub fn merkle_root(hashes: &[[u8; 32]]) -> [u8; 32] {
    match hashes {
        [] => hash(&[]),
        [h] => Sha256::new().chain_update([0u8]).chain_update(h).finalize().into(),
        _ => {
            let k = 1usize << (usize::BITS - 1 - (hashes.len() - 1).leading_zeros());
            let (l, r) = hashes.split_at(k);
            Sha256::new().chain_update([1u8]).chain_update(merkle_root(l)).chain_update(merkle_root(r)).finalize().into()
        }
    }
}

/// A chunk on the device: its first block, its length in blocks, the SHA-256 of its contents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Extent {
    pub start: u64,
    pub blocks: u32,
    pub hash: [u8; 32],
}

impl Extent {
    fn put(&self, b: &mut [u8], at: usize) {
        put(b, at, &self.start.to_le_bytes());
        put(b, at + 8, &self.blocks.to_le_bytes());
        put(b, at + 16, &self.hash);
    }

    fn get(b: &[u8], at: usize) -> Extent {
        let mut hash = [0u8; 32];
        if let Some(s) = b.get(at + 16..at + 48) {
            hash.copy_from_slice(s);
        }
        Extent { start: rd64(b, at), blocks: rd32(b, at + 8), hash }
    }

    fn ok(&self) -> bool {
        self.blocks != 0 && self.blocks <= MAX_CHUNK_BLOCKS && self.start != 0
    }
}

/// What an object record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectInfo {
    pub id: u64,
    pub generation: u64,
    pub chunks: usize,
    pub merkle_root: [u8; 32],
    pub manifest_len: usize,
}

/// What a snapshot record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub number: u64,
    /// The generation of the commit the snapshot names.
    pub generation: u64,
    pub lock_until: u64,
    pub label_len: usize,
}

/// Call `f` for every extent the record or chunk descriptor in `b` names. Fails on a block that is neither.
pub(crate) fn each_extent(b: &Block, f: &mut dyn FnMut(Extent)) -> Result<(), FsError> {
    match b.get(..8) {
        Some(m) if m == STG => {
            let x = Extent::get(b, 8);
            if !x.ok() {
                return Err(FsError::Corrupt);
            }
            f(x);
        }
        Some(m) if m == REC => {
            let n = rd32(b, 24) as usize;
            if n > MAX_CHUNKS {
                return Err(FsError::Corrupt);
            }
            for i in 0..n {
                let x = Extent::get(b, REC_HEAD + MANIFEST_MAX + i * EXT_BYTES);
                if !x.ok() {
                    return Err(FsError::Corrupt);
                }
                f(x);
            }
        }
        _ => return Err(FsError::Corrupt),
    }
    Ok(())
}

/// The tree a snapshot record in `b` names.
pub(crate) fn snapshot_tree(b: &Block) -> Result<Ptr, FsError> {
    if b.get(..8) != Some(&SNP[..]) {
        return Err(FsError::Corrupt);
    }
    Ok(Ptr::get(b.get(32..64).unwrap_or(&[])))
}

fn record_info(b: &Block) -> Result<ObjectInfo, FsError> {
    if b.get(..8) != Some(&REC[..]) {
        return Err(FsError::Corrupt);
    }
    let mut merkle_root = [0u8; 32];
    merkle_root.copy_from_slice(b.get(32..64).unwrap_or(&[0; 32]));
    let (chunks, manifest_len) = (rd32(b, 24) as usize, rd32(b, 28) as usize);
    if chunks > MAX_CHUNKS || manifest_len > MANIFEST_MAX {
        return Err(FsError::Corrupt);
    }
    Ok(ObjectInfo { id: rd64(b, 8), generation: rd64(b, 16), chunks, merkle_root, manifest_len })
}

impl<'m, D: BlockDev> Fs<'m, D> {
    /// Read the record or descriptor the tree holds under `k` into `self.scratch`; `false` if there is none.
    fn load(&mut self, k: u64) -> Result<bool, FsError> {
        let p = tree::lookup(&mut self.dev, self.node, self.tree, k)?;
        if p.is_none() {
            return Ok(false);
        }
        read_checked(&mut self.dev, p, &mut self.scratch)?;
        Ok(true)
    }

    /// Write one chunk of an upload: `data` (a whole number of blocks, at most [`MAX_CHUNK_BLOCKS`]) is
    /// written to free blocks and recorded as chunk `index` of `transfer`. It becomes durable with the next
    /// commit and visible only as part of an object ([`Fs::commit_object`]). Returns its SHA-256.
    pub fn stage_chunk(&mut self, transfer: u32, index: u16, data: &[u8]) -> Result<[u8; 32], FsError> {
        if transfer >> 24 != 0 {
            return Err(FsError::Key);
        }
        let n = data.len() / BLOCK;
        if data.is_empty() || data.len() % BLOCK != 0 || n > MAX_CHUNK_BLOCKS as usize {
            return Err(FsError::TooLarge);
        }
        let start = self.space.take_run(n as u64).ok_or(FsError::Full)?;
        for (i, b) in data.chunks_exact(BLOCK).enumerate() {
            let b: &Block = b.try_into().map_err(|_| FsError::Size)?;
            self.dev.write(start + i as u64, b)?;
        }
        let x = Extent { start, blocks: n as u32, hash: hash(data) };
        self.scratch.fill(0);
        put(&mut self.scratch, 0, STG);
        x.put(&mut self.scratch, 8);
        let p = write_meta(&mut self.dev, &mut self.space, &self.scratch)?;
        self.set(staged_key(transfer, index), p)?;
        Ok(x.hash)
    }

    /// The hash of chunk `index` of `transfer`, if it is staged: what an upload that resumes asks for.
    pub fn staged(&mut self, transfer: u32, index: u16) -> Result<Option<[u8; 32]>, FsError> {
        if !self.load(staged_key(transfer, index))? {
            return Ok(None);
        }
        let mut h = None;
        each_extent(&self.scratch, &mut |x| h = Some(x.hash))?;
        Ok(h)
    }

    /// Read staged chunk `index` of `transfer` into `out` and check it against its hash: the hash.
    pub(crate) fn read_staged(&mut self, transfer: u32, index: u16, out: &mut [u8]) -> Result<[u8; 32], FsError> {
        if !self.load(staged_key(transfer, index))? {
            return Err(FsError::Missing);
        }
        let mut x = Extent::default();
        each_extent(&self.scratch, &mut |e| x = e)?;
        self.read_extent(x, out)?;
        Ok(x.hash)
    }

    fn read_extent(&mut self, x: Extent, out: &mut [u8]) -> Result<usize, FsError> {
        let len = x.blocks as usize * BLOCK;
        let dst = out.get_mut(..len).ok_or(FsError::Size)?;
        for (i, b) in dst.chunks_exact_mut(BLOCK).enumerate() {
            let b: &mut Block = b.try_into().map_err(|_| FsError::Size)?;
            self.dev.read(x.start + i as u64, b)?;
        }
        if hash(dst) != x.hash {
            return Err(FsError::Corrupt);
        }
        Ok(len)
    }

    /// The chunk hashes of object `id`'s record, into `out`: how many.
    pub(crate) fn object_hashes(&mut self, id: u64, out: &mut [[u8; 32]; MAX_CHUNKS]) -> Result<usize, FsError> {
        let info = self.object(id)?.ok_or(FsError::Missing)?;
        for (i, o) in out.iter_mut().take(info.chunks).enumerate() {
            *o = Extent::get(&self.scratch, REC_HEAD + MANIFEST_MAX + i * EXT_BYTES).hash;
        }
        Ok(info.chunks)
    }

    /// Forget the first `count` staged chunks of an abandoned transfer. Their blocks are freed once no root
    /// in the ring names them.
    pub fn abandon_transfer(&mut self, transfer: u32, count: u16) -> Result<(), FsError> {
        for i in 0..count {
            self.set(staged_key(transfer, i), Ptr::NONE)?;
        }
        Ok(())
    }

    /// Make chunks `0..hashes.len()` of `transfer` the object `id`, with its encrypted `manifest`. Each staged
    /// chunk must be there and hash to the value the client declares for it, or nothing changes. If `id` exists,
    /// this is its next generation. Returns the generation; the next commit makes it durable.
    pub fn commit_object(&mut self, id: u64, transfer: u32, hashes: &[[u8; 32]], manifest: &[u8]) -> Result<u64, FsError> {
        let (p, generation) = self.build_record(id, transfer, hashes, manifest, None)?;
        self.set(key(OBJECTS, id), p)?;
        for i in 0..hashes.len() {
            self.set(staged_key(transfer, i as u16), Ptr::NONE)?;
        }
        Ok(generation)
    }

    /// Write object `id`'s record from chunks `0..hashes.len()` of `transfer` as staged in this tree, with
    /// `generation` (or the next one for `id`): the pointer to it and the generation. The tree does not change.
    fn build_record(&mut self, id: u64, transfer: u32, hashes: &[[u8; 32]], manifest: &[u8], generation: Option<u64>) -> Result<(Ptr, u64), FsError> {
        if id >> TABLE_SHIFT != 0 || transfer >> 24 != 0 {
            return Err(FsError::Key);
        }
        if hashes.len() > MAX_CHUNKS || manifest.len() > MANIFEST_MAX || hashes.len() > usize::from(u16::MAX) {
            return Err(FsError::TooLarge);
        }
        let mut ext = [Extent::default(); MAX_CHUNKS];
        for (i, (want, slot)) in hashes.iter().zip(ext.iter_mut()).enumerate() {
            if !self.load(staged_key(transfer, i as u16))? {
                return Err(FsError::Missing);
            }
            each_extent(&self.scratch, &mut |x| *slot = x)?;
            if slot.hash != *want {
                return Err(FsError::Mismatch);
            }
        }
        let generation = match generation {
            Some(g) => g,
            None if self.load(key(OBJECTS, id))? => record_info(&self.scratch)?.generation + 1,
            None => 1,
        };
        let b = &mut self.scratch;
        b.fill(0);
        put(b, 0, REC);
        put(b, 8, &id.to_le_bytes());
        put(b, 16, &generation.to_le_bytes());
        put(b, 24, &(hashes.len() as u32).to_le_bytes());
        put(b, 28, &(manifest.len() as u32).to_le_bytes());
        put(b, 32, &merkle_root(hashes));
        put(b, REC_HEAD, manifest);
        for (i, x) in ext.iter().take(hashes.len()).enumerate() {
            x.put(b, REC_HEAD + MANIFEST_MAX + i * EXT_BYTES);
        }
        Ok((write_meta(&mut self.dev, &mut self.space, &self.scratch)?, generation))
    }

    /// Replication's record: as [`Fs::commit_object`] writes it, with the primary's `generation`, from chunks
    /// staged in the tree `staged` (a committed tree). Returns the pointer; no tree changes ([`crate::replica`]).
    pub(crate) fn replica_record(&mut self, staged: Ptr, id: u64, transfer: u32, hashes: &[[u8; 32]], manifest: &[u8], generation: u64) -> Result<Ptr, FsError> {
        self.with_tree(staged, |fs| fs.build_record(id, transfer, hashes, manifest, Some(generation))).map(|(p, _)| p)
    }

    /// Run `f` with the tree `top` in place of the working tree, then put the working tree back (and whatever
    /// `f` made of `top` is returned beside its result).
    pub(crate) fn with_tree<R>(&mut self, top: Ptr, f: impl FnOnce(&mut Self) -> Result<R, FsError>) -> Result<R, FsError> {
        let (tree, dirty) = (self.tree, self.dirty);
        self.tree = top;
        let r = f(self);
        (self.tree, self.dirty) = (tree, dirty);
        r
    }

    /// The pointer object `id`'s record has in this tree.
    pub(crate) fn object_ptr(&mut self, id: u64) -> Result<Ptr, FsError> {
        tree::lookup(&mut self.dev, self.node, self.tree, key(OBJECTS, id))
    }

    /// Set object `id`'s record pointer in this tree ([`Ptr::NONE`] removes it).
    pub(crate) fn set_object_ptr(&mut self, id: u64, p: Ptr) -> Result<(), FsError> {
        self.set(key(OBJECTS, id), p)
    }

    /// The tree snapshot `number` names, if it exists.
    pub(crate) fn snapshot_top(&mut self, number: u64) -> Result<Option<Ptr>, FsError> {
        if !self.load(key(SNAPSHOTS, number))? {
            return Ok(None);
        }
        snapshot_tree(&self.scratch).map(Some)
    }

    /// Copy snapshot `number`'s encrypted label into `out`: its length.
    pub(crate) fn snapshot_label(&mut self, number: u64, out: &mut [u8; LABEL_MAX]) -> Result<usize, FsError> {
        let info = self.snapshot(number)?.ok_or(FsError::Missing)?;
        let src = self.scratch.get(68..68 + info.label_len).ok_or(FsError::Corrupt)?;
        out.get_mut(..src.len()).ok_or(FsError::Corrupt)?.copy_from_slice(src);
        Ok(src.len())
    }

    /// Record snapshot `number` of the tree `top` (generation `generation`), in this tree.
    pub(crate) fn put_snapshot(&mut self, number: u64, generation: u64, lock_until: u64, label: &[u8], top: Ptr) -> Result<(), FsError> {
        if number >= MAX_SNAPSHOTS {
            return Err(FsError::Key);
        }
        if label.len() > LABEL_MAX {
            return Err(FsError::TooLarge);
        }
        let b = &mut self.scratch;
        b.fill(0);
        put(b, 0, SNP);
        put(b, 8, &number.to_le_bytes());
        put(b, 16, &generation.to_le_bytes());
        put(b, 24, &lock_until.to_le_bytes());
        let mut t = [0u8; Ptr::BYTES];
        top.put(&mut t);
        put(b, 32, &t);
        put(b, 64, &(label.len() as u32).to_le_bytes());
        put(b, 68, label);
        let p = write_meta(&mut self.dev, &mut self.space, &self.scratch)?;
        self.set(key(SNAPSHOTS, number), p)
    }

    /// Remove snapshot `number` from this tree, lock or none: replication mirrors a removal the primary made.
    pub(crate) fn drop_snapshot(&mut self, number: u64) -> Result<(), FsError> {
        self.set(key(SNAPSHOTS, number), Ptr::NONE)
    }

    /// The record of object `id`, if it exists in the current tree.
    pub fn object(&mut self, id: u64) -> Result<Option<ObjectInfo>, FsError> {
        if id >> TABLE_SHIFT != 0 {
            return Err(FsError::Key);
        }
        if !self.load(key(OBJECTS, id))? {
            return Ok(None);
        }
        record_info(&self.scratch).map(Some)
    }

    /// Copy object `id`'s encrypted manifest into `out`: its length.
    pub fn read_manifest(&mut self, id: u64, out: &mut [u8]) -> Result<usize, FsError> {
        let info = self.object(id)?.ok_or(FsError::Missing)?;
        let src = self.scratch.get(REC_HEAD..REC_HEAD + info.manifest_len).ok_or(FsError::Corrupt)?;
        out.get_mut(..src.len()).ok_or(FsError::Size)?.copy_from_slice(src);
        Ok(src.len())
    }

    /// Read chunk `index` of object `id` into `out` and check it against its hash: its length in bytes. A chunk
    /// that does not hash to the record's value is an error; nothing of it is to be trusted.
    pub fn read_chunk(&mut self, id: u64, index: usize, out: &mut [u8]) -> Result<usize, FsError> {
        let info = self.object(id)?.ok_or(FsError::Missing)?;
        if index >= info.chunks {
            return Err(FsError::Missing);
        }
        let x = Extent::get(&self.scratch, REC_HEAD + MANIFEST_MAX + index * EXT_BYTES);
        self.read_extent(x, out)
    }

    /// Remove object `id` from the current tree. Every snapshot that holds it keeps it.
    pub fn delete_object(&mut self, id: u64) -> Result<(), FsError> {
        if id >> TABLE_SHIFT != 0 {
            return Err(FsError::Key);
        }
        self.set(key(OBJECTS, id), Ptr::NONE)
    }

    /// Every object id in the current tree, in order.
    pub fn list_objects(&mut self, visit: &mut dyn FnMut(u64)) -> Result<(), FsError> {
        tree::for_each(&mut self.dev, self.node, self.tree, key(OBJECTS, 0), key(OBJECTS + 1, 0), &mut |k, _| visit(k & LOW))
    }

    /// The first object id at or after `from`, if any: a cursor that needs nothing kept between calls.
    pub fn next_object(&mut self, from: u64) -> Result<Option<u64>, FsError> {
        if from >> TABLE_SHIFT != 0 {
            return Ok(None);
        }
        Ok(tree::first(&mut self.dev, self.node, self.tree, key(OBJECTS, from), key(OBJECTS + 1, 0))?.map(|(k, _)| k & LOW))
    }

    /// Forget every staged chunk, of every transfer.
    pub(crate) fn clear_staged(&mut self) -> Result<(), FsError> {
        while let Some((k, _)) = tree::first(&mut self.dev, self.node, self.tree, key(STAGED, 0), key(STAGED + 1, 0))? {
            self.set(k, Ptr::NONE)?;
        }
        Ok(())
    }

    /// Commit, then record snapshot `number` of that commit with an encrypted `label` and a lock until
    /// `lock_until` (in the caller's time unit; 0 for none), and commit again. Returns the generation the
    /// snapshot names.
    pub fn create_snapshot(&mut self, number: u64, lock_until: u64, label: &[u8]) -> Result<u64, FsError> {
        if number >= MAX_SNAPSHOTS {
            return Err(FsError::Key);
        }
        if label.len() > LABEL_MAX {
            return Err(FsError::TooLarge);
        }
        if self.load(key(SNAPSHOTS, number))? {
            return Err(FsError::Exists);
        }
        self.commit()?;
        let generation = self.committed.generation;
        let top = self.tree;
        self.put_snapshot(number, generation, lock_until, label, top)?;
        self.commit()?;
        Ok(generation)
    }

    /// The record of snapshot `number`, if it exists.
    pub fn snapshot(&mut self, number: u64) -> Result<Option<SnapshotInfo>, FsError> {
        if number >= MAX_SNAPSHOTS {
            return Err(FsError::Key);
        }
        if !self.load(key(SNAPSHOTS, number))? {
            return Ok(None);
        }
        snapshot_tree(&self.scratch)?;
        let b = &self.scratch;
        Ok(Some(SnapshotInfo { number: rd64(b, 8), generation: rd64(b, 16), lock_until: rd64(b, 24), label_len: rd32(b, 64) as usize }))
    }

    /// Make the objects and staged chunks of snapshot `number` the current state; the set of snapshots does
    /// not change. Part of the next commit.
    pub fn restore_snapshot(&mut self, number: u64) -> Result<(), FsError> {
        if number >= MAX_SNAPSHOTS {
            return Err(FsError::Key);
        }
        if !self.load(key(SNAPSHOTS, number))? {
            return Err(FsError::Missing);
        }
        let old = snapshot_tree(&self.scratch)?;
        // The current snapshot table, carried over into the restored tree unchanged; and which of its entries
        // differ there. Everything is read before the working tree changes, so a read error changes nothing.
        let mut snaps = [Ptr::NONE; MAX_SNAPSHOTS as usize];
        let mut differs = [false; MAX_SNAPSHOTS as usize];
        for ((n, s), d) in (0..MAX_SNAPSHOTS).zip(snaps.iter_mut()).zip(differs.iter_mut()) {
            *s = tree::lookup(&mut self.dev, self.node, self.tree, key(SNAPSHOTS, n))?;
            *d = tree::lookup(&mut self.dev, self.node, old, key(SNAPSHOTS, n))? != *s;
        }
        self.tree = old;
        for ((n, s), d) in (0..MAX_SNAPSHOTS).zip(snaps).zip(differs) {
            if d {
                self.set(key(SNAPSHOTS, n), s)?;
            }
        }
        self.dirty = true;
        Ok(())
    }

    /// Remove snapshot `number`, unless it is locked at `now`.
    pub fn delete_snapshot(&mut self, number: u64, now: u64) -> Result<(), FsError> {
        let info = self.snapshot(number)?.ok_or(FsError::Missing)?;
        if now < info.lock_until {
            return Err(FsError::Locked);
        }
        self.set(key(SNAPSHOTS, number), Ptr::NONE)
    }

    /// Remove snapshot `number` whatever its lock. **Only for the protocol layer, after it has verified a
    /// request signed with the owner's recovery key and waited out the notice period** (threat model, E3).
    pub fn delete_snapshot_owner(&mut self, number: u64) -> Result<(), FsError> {
        if self.snapshot(number)?.is_none() {
            return Err(FsError::Missing);
        }
        self.set(key(SNAPSHOTS, number), Ptr::NONE)
    }
}
