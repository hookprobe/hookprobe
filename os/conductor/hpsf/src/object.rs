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
//! transfer's key; it is invisible as an object. Under the event loop a chunk is
//! uploaded in steps instead ([`Fs::stage_begin`], [`Fs::stage_part`], at most [`STAGE_STEP`] blocks a step). [`Fs::commit_object`] checks every staged chunk against the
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
//! **Large objects.** A record holds up to [`INLINE_CHUNKS`] extents itself. A larger object's record (`HPSFREC2`)
//! names up to [`MAX_LISTS`] extent lists instead: metadata blocks of [`LIST_EXTENTS`] extents each, stored twice
//! like every record. So an object has at most [`MAX_CHUNKS`] chunks (about 31 GiB at 4 MiB a chunk). A record is
//! built in one pass in fixed memory, its Merkle root accumulated as it goes ([`Merkle`]).
//!
//! Limits of this slice: at most [`MAX_CHUNKS`] chunks per object; a manifest of
//! at most [`MANIFEST_MAX`] bytes; at most [`MAX_SNAPSHOTS`] snapshots. Larger objects need a deeper extent tree, the
//! next slice.
use crate::{read_checked, tree, write_kept, write_meta, Block, BlockDev, Fs, FsError, Ptr, BLOCK};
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
/// Chunks a record holds itself.
pub const INLINE_CHUNKS: usize = (BLOCK - REC_HEAD - MANIFEST_MAX) / EXT_BYTES;
/// Extents in one extent list block.
pub const LIST_EXTENTS: usize = BLOCK / EXT_BYTES;
/// Extent lists a large object's record names.
pub const MAX_LISTS: usize = (BLOCK - REC_HEAD - MANIFEST_MAX) / Ptr::BYTES;
/// Chunks an object may have.
pub const MAX_CHUNKS: usize = MAX_LISTS * LIST_EXTENTS;
/// Where a large record's list pointers start.
const LISTS_AT: usize = REC_HEAD + MANIFEST_MAX;
/// Snapshot numbers are `0..MAX_SNAPSHOTS`.
pub const MAX_SNAPSHOTS: u64 = 64;
/// The largest snapshot label (encrypted by the client).
pub const LABEL_MAX: usize = 512;

const REC: &[u8; 8] = b"HPSFREC1";
const REC2: &[u8; 8] = b"HPSFREC2";
const STG: &[u8; 8] = b"HPSFSTG1";
const SNP: &[u8; 8] = b"HPSFSNP1";
const BLD: &[u8; 8] = b"HPSFBLD1";
/// A chunk being uploaded in steps ([`Fs::stage_begin`]): its extent, reserved, with no hash yet.
const STP: &[u8; 8] = b"HPSFSTP1";

/// Blocks [`Fs::stage_part`] writes at most in one step: what bounds one step of an upload under the event loop.
pub const STAGE_STEP: usize = 16;

/// The chunk index under which a transfer keeps its commit in progress ([`Fs::commit_object_step`]); never a
/// chunk's index.
pub const BUILD_INDEX: u16 = u16::MAX;
/// Chunks one step of a commit takes. With it one step writes at most about 40 blocks and reads about 25, so it
/// completes with the cache and queue of K11 (`docs/storage/kernel-interface-requirements.md`).
pub const COMMIT_STEP: usize = 8;
/// A build block: magic, object id (8), chunk count (16), Merkle entries (20), chunks done (24, where a large
/// record has its chunk count), the Merkle stack (from 32), the extent lists from [`LISTS_AT`] as in a large record.
const BLD_MERKLE: usize = 32;
const MERKLE_SAVED: usize = 16;
const _: () = assert!(BLD_MERKLE + MERKLE_SAVED * 36 <= LISTS_AT && LISTS_AT + MAX_LISTS * Ptr::BYTES <= BLOCK);
const _: () = assert!(MAX_CHUNKS < (1 << MERKLE_SAVED) && MAX_CHUNKS < BUILD_INDEX as usize);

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

/// The RFC 9162 Merkle root of [`merkle_root`], computed one hash at a time in fixed memory: a stack of the
/// roots of complete subtrees (at most one per height), folded right to left at the end.
pub struct Merkle {
    stack: [([u8; 32], u32); 64],
    n: usize,
}

impl Default for Merkle {
    fn default() -> Self {
        Self::new()
    }
}

impl Merkle {
    pub fn new() -> Self {
        Self { stack: [([0; 32], 0); 64], n: 0 }
    }

    fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        Sha256::new().chain_update([1u8]).chain_update(l).chain_update(r).finalize().into()
    }

    pub fn push(&mut self, h: &[u8; 32]) {
        let mut cur: ([u8; 32], u32) = (Sha256::new().chain_update([0u8]).chain_update(h).finalize().into(), 0);
        while let Some(top) = self.n.checked_sub(1).and_then(|i| self.stack.get(i)) {
            if top.1 != cur.1 {
                break;
            }
            cur = (Self::node(&top.0, &cur.0), cur.1 + 1);
            self.n -= 1;
        }
        if let Some(slot) = self.stack.get_mut(self.n) {
            *slot = cur;
            self.n += 1;
        }
    }

    /// Keep the stack in a build block.
    fn save(&self, b: &mut Block) -> Result<(), FsError> {
        if self.n > MERKLE_SAVED {
            return Err(FsError::TooLarge);
        }
        put(b, 20, &(self.n as u32).to_le_bytes());
        for (i, (h, level)) in self.stack.iter().take(self.n).enumerate() {
            put(b, BLD_MERKLE + i * 36, h);
            put(b, BLD_MERKLE + i * 36 + 32, &level.to_le_bytes());
        }
        Ok(())
    }

    /// The stack a build block keeps.
    fn load(b: &Block) -> Result<Self, FsError> {
        let mut m = Self::new();
        m.n = rd32(b, 20) as usize;
        if m.n > MERKLE_SAVED {
            return Err(FsError::Corrupt);
        }
        for (i, slot) in m.stack.iter_mut().take(m.n).enumerate() {
            slot.0.copy_from_slice(b.get(BLD_MERKLE + i * 36..BLD_MERKLE + i * 36 + 32).ok_or(FsError::Corrupt)?);
            slot.1 = rd32(b, BLD_MERKLE + i * 36 + 32);
        }
        Ok(m)
    }

    pub fn root(&self) -> [u8; 32] {
        let mut it = self.stack.iter().take(self.n).rev();
        let Some(first) = it.next() else {
            return hash(&[]);
        };
        it.fold(first.0, |acc, l| Self::node(&l.0, &acc))
    }
}

/// A record's head and manifest.
fn record_head(rec: &mut Block, big: bool, id: u64, generation: u64, n: usize, manifest: &[u8], merkle_root: &[u8; 32]) {
    put(rec, 0, if big { REC2 } else { REC });
    put(rec, 8, &id.to_le_bytes());
    put(rec, 16, &generation.to_le_bytes());
    put(rec, 24, &(n as u32).to_le_bytes());
    put(rec, 28, &(manifest.len() as u32).to_le_bytes());
    put(rec, 32, merkle_root);
    put(rec, REC_HEAD, manifest);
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
        Some(m) if m == STG || m == STP => {
            let x = Extent::get(b, 8);
            if !x.ok() {
                return Err(FsError::Corrupt);
            }
            f(x);
        }
        Some(m) if m == REC => {
            let n = rd32(b, 24) as usize;
            if n > INLINE_CHUNKS {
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

/// How many extents the staged-chunk descriptor or small record in `b` holds itself ([`inline_extent`]).
pub(crate) fn inline_extents(b: &Block) -> Result<usize, FsError> {
    let mut n = 0usize;
    each_extent(b, &mut |_| n += 1)?;
    Ok(n)
}

/// Extent `k` of the staged-chunk descriptor or small record in `b`.
pub(crate) fn inline_extent(b: &Block, k: usize) -> Extent {
    if b.get(..8) == Some(&STG[..]) || b.get(..8) == Some(&STP[..]) {
        Extent::get(b, 8)
    } else {
        Extent::get(b, REC_HEAD + MANIFEST_MAX + k * EXT_BYTES)
    }
}

/// The extent of a chunk upload under way ([`Fs::stage_begin`]) whose descriptor is in `b`: reserved, partly
/// written, no hash yet. `None` for any other block.
pub(crate) fn partial(b: &Block) -> Option<Extent> {
    (b.get(..8) == Some(&STP[..])).then(|| Extent::get(b, 8)).filter(Extent::ok)
}

/// The chunk a staged-chunk descriptor in `b` names, once whole: `None` while it is being uploaded.
fn staged_extent(b: &Block) -> Result<Option<Extent>, FsError> {
    match b.get(..8) {
        Some(m) if m == STP => Ok(None),
        Some(m) if m == STG => {
            let mut x = Extent::default();
            each_extent(b, &mut |e| x = e)?;
            Ok(Some(x))
        }
        _ => Err(FsError::Corrupt),
    }
}

/// A chunk upload under way, from [`Fs::stage_begin`]: what the protocol layer keeps for it between steps (about
/// 130 bytes, no device state). It names the extent reserved for the chunk; each step checks that the tree still
/// does, so a handle that outlived its upload (abandoned, begun again) writes nothing.
#[derive(Clone)]
pub struct Upload {
    transfer: u32,
    index: u16,
    start: u64,
    blocks: u32,
    done: u32,
    h: Sha256,
}

impl Upload {
    /// Blocks written so far, and the chunk's length in blocks.
    pub fn progress(&self) -> (u32, u32) {
        (self.done, self.blocks)
    }

    /// The transfer and the chunk this upload is for.
    pub fn of(&self) -> (u32, u16) {
        (self.transfer, self.index)
    }
}

/// A large object's record in `b`: its chunk count (its extents are in lists, [`list_ptr`]). `None` for any other
/// block.
pub(crate) fn big_record(b: &Block) -> Option<usize> {
    (b.get(..8) == Some(&REC2[..])).then(|| rd32(b, 24) as usize).filter(|n| *n > INLINE_CHUNKS && *n <= MAX_CHUNKS)
}

/// A block whose extents are in lists ([`list_ptr`]): a large record, or a commit in progress (its chunks so
/// far). The chunk count, or `None` for any other block.
pub(crate) fn listed(b: &Block) -> Option<usize> {
    if b.get(..8) == Some(&BLD[..]) {
        return Some(rd32(b, 24) as usize).filter(|n| *n <= MAX_CHUNKS);
    }
    big_record(b)
}

/// Extent lists a large object of `chunks` chunks has.
pub(crate) fn lists(chunks: usize) -> usize {
    chunks.div_ceil(LIST_EXTENTS)
}

/// The pointer to extent list `j` of the large record in `b`.
pub(crate) fn list_ptr(b: &Block, j: usize) -> Ptr {
    Ptr::get(b.get(LISTS_AT + j * Ptr::BYTES..LISTS_AT + (j + 1) * Ptr::BYTES).unwrap_or(&[]))
}

/// Extent `k` of an extent list block.
pub(crate) fn list_extent(list: &Block, k: usize) -> Result<Extent, FsError> {
    let x = Extent::get(list, k * EXT_BYTES);
    if x.ok() {
        Ok(x)
    } else {
        Err(FsError::Corrupt)
    }
}

/// Extents of list `j` of an object of `chunks` chunks.
pub(crate) fn list_len(chunks: usize, j: usize) -> usize {
    chunks.saturating_sub(j * LIST_EXTENTS).min(LIST_EXTENTS)
}

/// The tree a snapshot record in `b` names.
pub(crate) fn snapshot_tree(b: &Block) -> Result<Ptr, FsError> {
    if b.get(..8) != Some(&SNP[..]) {
        return Err(FsError::Corrupt);
    }
    Ok(Ptr::get(b.get(32..64).unwrap_or(&[])))
}

fn record_info(b: &Block) -> Result<ObjectInfo, FsError> {
    let max = match b.get(..8) {
        Some(m) if m == REC => INLINE_CHUNKS,
        Some(m) if m == REC2 => MAX_CHUNKS,
        _ => return Err(FsError::Corrupt),
    };
    let mut merkle_root = [0u8; 32];
    merkle_root.copy_from_slice(b.get(32..64).unwrap_or(&[0; 32]));
    let (chunks, manifest_len) = (rd32(b, 24) as usize, rd32(b, 28) as usize);
    if chunks > max || manifest_len > MANIFEST_MAX || (max == MAX_CHUNKS && chunks <= INLINE_CHUNKS) {
        return Err(FsError::Corrupt);
    }
    Ok(ObjectInfo { id: rd64(b, 8), generation: rd64(b, 16), chunks, merkle_root, manifest_len })
}

impl<'m, D: BlockDev> Fs<'m, D> {
    /// Read the record or descriptor the tree holds under `k` into `self.scratch`; `false` if there is none.
    fn load(&mut self, k: u64) -> Result<bool, FsError> {
        let p = self.find(k)?;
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
        if transfer >> 24 != 0 || index == BUILD_INDEX {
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

    /// Begin uploading chunk `index` of `transfer` in steps, for the event loop, where [`Fs::stage_chunk`] of a
    /// large chunk does not fit one operation: `blocks` (at most [`MAX_CHUNK_BLOCKS`]) contiguous free blocks are
    /// reserved and named under the chunk's key, so a reclaim keeps them, and [`Fs::stage_part`] fills them. Until the
    /// last part the chunk is not staged ([`Fs::staged`] answers `None`). An upload begun again, or one that a
    /// restart cut short, starts over: the hash so far lives only in the [`Upload`].
    pub fn stage_begin(&mut self, transfer: u32, index: u16, blocks: u32) -> Result<Upload, FsError> {
        if transfer >> 24 != 0 || index == BUILD_INDEX {
            return Err(FsError::Key);
        }
        if blocks == 0 || blocks > MAX_CHUNK_BLOCKS {
            return Err(FsError::TooLarge);
        }
        let start = self.space.take_run(u64::from(blocks)).ok_or(FsError::Full)?;
        self.scratch.fill(0);
        put(&mut self.scratch, 0, STP);
        Extent { start, blocks, hash: [0; 32] }.put(&mut self.scratch, 8);
        let p = write_meta(&mut self.dev, &mut self.space, &self.scratch)?;
        self.set(staged_key(transfer, index), p)?;
        Ok(Upload { transfer, index, start, blocks, done: 0, h: Sha256::new() })
    }

    /// One step of an upload: write `data` (a whole number of blocks, at most [`STAGE_STEP`]) after what is written
    /// already. A step that is not the last changes no metadata. The last part (the one that fills the chunk) records
    /// the chunk as staged, as [`Fs::stage_chunk`] does, and answers its SHA-256; until then `None`. `up` changes only
    /// when the step completes, so a step undone by [`Fs::run`] is run again with the same `up` and `data`.
    /// [`FsError::Mismatch`] if the tree no longer names this upload's extent under its key.
    pub fn stage_part(&mut self, up: &mut Upload, data: &[u8]) -> Result<Option<[u8; 32]>, FsError> {
        let n = data.len() / BLOCK;
        if data.is_empty() || data.len() % BLOCK != 0 || n > STAGE_STEP || up.done as usize + n > up.blocks as usize {
            return Err(FsError::TooLarge);
        }
        let k = staged_key(up.transfer, up.index);
        if !self.load(k)? {
            return Err(FsError::Missing);
        }
        match partial(&self.scratch) {
            Some(x) if x.start == up.start && x.blocks == up.blocks => {}
            _ => return Err(FsError::Mismatch),
        }
        for (i, b) in data.chunks_exact(BLOCK).enumerate() {
            let b: &Block = b.try_into().map_err(|_| FsError::Size)?;
            self.dev.write(up.start + u64::from(up.done) + i as u64, b)?;
        }
        let mut h = up.h.clone();
        h.update(data);
        let done = up.done + n as u32;
        if done < up.blocks {
            (up.h, up.done) = (h, done);
            return Ok(None);
        }
        let x = Extent { start: up.start, blocks: up.blocks, hash: h.finalize().into() };
        self.scratch.fill(0);
        put(&mut self.scratch, 0, STG);
        x.put(&mut self.scratch, 8);
        let p = write_meta(&mut self.dev, &mut self.space, &self.scratch)?;
        self.set(k, p)?;
        up.done = done;
        Ok(Some(x.hash))
    }

    /// The blocks chunk `index` of `transfer` holds, staged or reserved by an upload under way ([`Fs::stage_begin`]);
    /// 0 if there is none. What a caller that counts staged space asks before it stages the chunk again.
    pub fn staged_len(&mut self, transfer: u32, index: u16) -> Result<u32, FsError> {
        if !self.load(staged_key(transfer, index))? {
            return Ok(0);
        }
        match partial(&self.scratch) {
            Some(x) => Ok(x.blocks),
            None => Ok(staged_extent(&self.scratch)?.map_or(0, |x| x.blocks)),
        }
    }

    /// The hash of chunk `index` of `transfer`, if it is staged: what an upload that resumes asks for.
    pub fn staged(&mut self, transfer: u32, index: u16) -> Result<Option<[u8; 32]>, FsError> {
        if !self.load(staged_key(transfer, index))? {
            return Ok(None);
        }
        Ok(staged_extent(&self.scratch)?.map(|x| x.hash))
    }

    /// Read blocks `first..` of the extent `x` into `out`, as many as it holds up to the extent's end, unchecked
    /// (the caller hashes them): how many.
    fn read_part(&mut self, x: Extent, first: u32, out: &mut [u8]) -> Result<usize, FsError> {
        let n = (out.len() / BLOCK).min(x.blocks.saturating_sub(first) as usize);
        // The blocks are independent: hinted together, an event loop brings them in one round.
        for k in 0..n.min(crate::sansio::READ_AHEAD) as u64 {
            self.dev.want(x.start + u64::from(first) + k);
        }
        for (k, b) in out.chunks_exact_mut(BLOCK).take(n).enumerate() {
            let b: &mut Block = b.try_into().map_err(|_| FsError::Size)?;
            self.dev.read(x.start + u64::from(first) + k as u64, b)?;
        }
        Ok(n)
    }

    /// Blocks `first..` of chunk `index` of object `id`, unchecked, into `out`: how many, and the chunk's extent.
    pub(crate) fn chunk_part(&mut self, id: u64, index: usize, first: u32, out: &mut [u8]) -> Result<(usize, Extent), FsError> {
        let x = self.extent_of(id, index)?;
        Ok((self.read_part(x, first, out)?, x))
    }

    /// Blocks `first..` of staged chunk `index` of `transfer`, unchecked, into `out`: how many, and its extent.
    pub(crate) fn staged_part(&mut self, transfer: u32, index: u16, first: u32, out: &mut [u8]) -> Result<(usize, Extent), FsError> {
        if !self.load(staged_key(transfer, index))? {
            return Err(FsError::Missing);
        }
        let x = staged_extent(&self.scratch)?.ok_or(FsError::Missing)?;
        Ok((self.read_part(x, first, out)?, x))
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

    /// The extent of chunk `index` of object `id`.
    pub(crate) fn extent_of(&mut self, id: u64, index: usize) -> Result<Extent, FsError> {
        let info = self.object(id)?.ok_or(FsError::Missing)?;
        if index >= info.chunks {
            return Err(FsError::Missing);
        }
        if big_record(&self.scratch).is_none() {
            return Ok(Extent::get(&self.scratch, REC_HEAD + MANIFEST_MAX + index * EXT_BYTES));
        }
        let mut list = [0u8; BLOCK];
        read_checked(&mut self.dev, list_ptr(&self.scratch, index / LIST_EXTENTS), &mut list)?;
        list_extent(&list, index % LIST_EXTENTS)
    }

    /// The hash the record of object `id` holds for chunk `index`.
    pub(crate) fn chunk_hash(&mut self, id: u64, index: usize) -> Result<[u8; 32], FsError> {
        Ok(self.extent_of(id, index)?.hash)
    }

    /// Forget the first `count` staged chunks of an abandoned transfer. Their blocks are freed once no root
    /// in the ring names them.
    /// A commit in progress for the transfer is dropped too.
    pub fn abandon_transfer(&mut self, transfer: u32, count: u16) -> Result<(), FsError> {
        if transfer >> 24 != 0 {
            return Err(FsError::Key);
        }
        self.clear(staged_key(transfer, 0), staged_key(transfer, 0) + u64::from(count))?;
        self.set(staged_key(transfer, BUILD_INDEX), Ptr::NONE)
    }

    /// Remove every key of `table` from the working tree (one range removal: bounded, whatever it held).
    pub(crate) fn clear_table(&mut self, table: u64) -> Result<(), FsError> {
        self.clear(key(table, 0), key(table + 1, 0))
    }

    /// Remove every key in `lo..hi` from the working tree.
    pub(crate) fn clear(&mut self, lo: u64, hi: u64) -> Result<(), FsError> {
        if self.holds() && hi.saturating_sub(lo) <= COMMIT_STEP as u64 {
            // A few keys, with changes held: each is a change like any other, held with the rest. (A range
            // removal reads the tree as a whole, so everything held would be written first: a path for every
            // step of an object's commit.)
            for k in lo..hi {
                if !self.find(k)?.is_none() {
                    self.set(k, Ptr::NONE)?;
                }
            }
            return Ok(());
        }
        let now = self.tree()?;
        if !self.count.foreign && lo < key(OBJECTS + 1, 0) && hi > key(OBJECTS, 0) {
            // Objects removed as a range are not counted one by one: a walk counts anew.
            self.uncount();
        }
        if let Some(l) = self.space.ledger.as_mut() {
            l.start_drop();
        }
        let top = tree::clear_range(&mut self.dev, self.node, &mut self.space, now, lo, hi).inspect_err(|_| self.space.ledger_off())?;
        if top != now {
            self.set_tree(top);
            self.dirty = true;
        }
        Ok(())
    }

    /// Make chunks `0..hashes.len()` of `transfer` the object `id`, with its encrypted `manifest`. Each staged
    /// chunk must be there and hash to the value the client declares for it, or nothing changes. If `id` exists,
    /// this is its next generation. Returns the generation; the next commit makes it durable.
    ///
    /// It runs [`Fs::commit_object_step`] to the end; if a step fails, the working tree is put back as it was.
    pub fn commit_object(&mut self, id: u64, transfer: u32, hashes: &[[u8; 32]], manifest: &[u8]) -> Result<u64, FsError> {
        let (tree, dirty) = (self.tree()?, self.dirty);
        loop {
            match self.commit_object_step(id, transfer, hashes, manifest) {
                Ok(Some(generation)) => return Ok(generation),
                Ok(None) => {}
                Err(e) => {
                    self.set_tree(tree);
                    self.dirty = dirty;
                    return Err(e);
                }
            }
        }
    }

    /// One bounded step of [`Fs::commit_object`], for the event loop, where one operation must fit the cache and
    /// the request queue: `Ok(None)` until the object is made, then its generation. Each step checks up to
    /// [`COMMIT_STEP`] staged chunks against `hashes`, moves them into the extent lists of a build block kept under
    /// the transfer ([`BUILD_INDEX`]) and removes their staged entries; the last step writes the record. Call it with
    /// the same arguments until it answers. A build that was committed survives a restart and goes on from where
    /// it was; chunks it took are no longer reported by [`Fs::staged`]. A different `id` or chunk count while a
    /// build is under way is [`FsError::Mismatch`] ([`Fs::abandon_transfer`] drops the build).
    pub fn commit_object_step(&mut self, id: u64, transfer: u32, hashes: &[[u8; 32]], manifest: &[u8]) -> Result<Option<u64>, FsError> {
        match self.build_step(id, transfer, hashes.len(), 0, hashes, manifest, None)? {
            Some((p, generation)) => {
                self.set(key(OBJECTS, id), p)?;
                Ok(Some(generation))
            }
            None => Ok(None),
        }
    }

    /// One step of building object `id`'s record from staged chunks `0..n` of `transfer` (see
    /// [`Fs::commit_object_step`]), without setting the object: `Some((record, generation))` when it is written.
    /// `window` holds the declared hashes of chunks `first..first + window.len()`, which must cover the chunks this
    /// step takes (up to [`COMMIT_STEP`] from where the build stands). `generation`: the record's, or `None` for
    /// the next of `id` in this tree.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_step(&mut self, id: u64, transfer: u32, n: usize, first: usize, window: &[[u8; 32]], manifest: &[u8], generation: Option<u64>) -> Result<Option<(Ptr, u64)>, FsError> {
        if id >> TABLE_SHIFT != 0 || transfer >> 24 != 0 {
            return Err(FsError::Key);
        }
        if n > MAX_CHUNKS || manifest.len() > MANIFEST_MAX {
            return Err(FsError::TooLarge);
        }
        let bk = staged_key(transfer, BUILD_INDEX);
        let mut b = [0u8; BLOCK];
        let existed = self.load(bk)?;
        let (done, mut merkle) = if existed {
            b = self.scratch;
            let done = listed(&b).ok_or(FsError::Corrupt)?;
            if b.get(..8) != Some(&BLD[..]) || done > rd32(&b, 16) as usize {
                return Err(FsError::Corrupt);
            }
            if rd64(&b, 8) != id || rd32(&b, 16) as usize != n {
                return Err(FsError::Mismatch);
            }
            (done, Merkle::load(&b)?)
        } else {
            put(&mut b, 0, BLD);
            put(&mut b, 8, &id.to_le_bytes());
            put(&mut b, 16, &(n as u32).to_le_bytes());
            (0, Merkle::new())
        };
        if done == n {
            let r = self.finish_build(id, n, &b, &merkle, manifest, generation)?;
            if existed {
                self.set(bk, Ptr::NONE)?;
            }
            return Ok(Some(r));
        }
        let end = (done + COMMIT_STEP).min(n);
        let mut list = [0u8; BLOCK];
        if done % LIST_EXTENTS != 0 {
            read_checked(&mut self.dev, list_ptr(&b, done / LIST_EXTENTS), &mut list)?;
        }
        for i in done..end {
            if !self.load(staged_key(transfer, i as u16))? {
                return Err(FsError::Missing);
            }
            let x = staged_extent(&self.scratch)?.ok_or(FsError::Missing)?;
            if Some(&x.hash) != i.checked_sub(first).and_then(|k| window.get(k)) {
                return Err(FsError::Mismatch);
            }
            merkle.push(&x.hash);
            let k = i % LIST_EXTENTS;
            x.put(&mut list, k * EXT_BYTES);
            if k == LIST_EXTENTS - 1 || i == end - 1 {
                let p = write_kept(&mut self.dev, &mut self.space, &list)?;
                let j = i / LIST_EXTENTS;
                if let Some(d) = b.get_mut(LISTS_AT + j * Ptr::BYTES..LISTS_AT + (j + 1) * Ptr::BYTES) {
                    p.put(d);
                }
                list.fill(0);
            }
        }
        put(&mut b, 24, &(end as u32).to_le_bytes());
        merkle.save(&mut b)?;
        self.clear(staged_key(transfer, done as u16), staged_key(transfer, 0) + end as u64)?;
        let p = write_meta(&mut self.dev, &mut self.space, &b)?;
        self.set(bk, p)?;
        Ok(None)
    }

    /// The last step of a build: the record from the build block `b` (chunks `0..n` all taken), with `generation`
    /// (or the next of `id` in this tree). Returns the record and its generation; the caller sets it.
    #[inline(never)]
    fn finish_build(&mut self, id: u64, n: usize, b: &Block, merkle: &Merkle, manifest: &[u8], generation: Option<u64>) -> Result<(Ptr, u64), FsError> {
        let big = n > INLINE_CHUNKS;
        let mut rec = [0u8; BLOCK];
        if big {
            let lists_end = LISTS_AT + lists(n) * Ptr::BYTES;
            put(&mut rec, LISTS_AT, b.get(LISTS_AT..lists_end).ok_or(FsError::Corrupt)?);
        } else if n > 0 {
            // Read into the engine's scratch block, not a block of its own on the stack (the stack is the
            // kernel service's, and small): nothing else is in it here, and the load below reads it anew.
            read_checked(&mut self.dev, list_ptr(b, 0), &mut self.scratch)?;
            put(&mut rec, REC_HEAD + MANIFEST_MAX, self.scratch.get(..n * EXT_BYTES).ok_or(FsError::Corrupt)?);
        }
        let generation = match generation {
            Some(g) => g,
            None if self.load(key(OBJECTS, id))? => record_info(&self.scratch)?.generation + 1,
            None => 1,
        };
        record_head(&mut rec, big, id, generation, n, manifest, &merkle.root());
        let p = write_kept(&mut self.dev, &mut self.space, &rec)?;
        Ok((p, generation))
    }

    /// Run `f` with the tree `top` in place of the working tree, then put the working tree back (and whatever
    /// `f` made of `top` is returned beside its result).
    pub(crate) fn with_tree<R>(&mut self, top: Ptr, f: impl FnOnce(&mut Self) -> Result<R, FsError>) -> Result<R, FsError> {
        let (tree, dirty) = (self.tree()?, self.dirty);
        self.set_tree(top);
        // What is done to another tree is not counted for the working one.
        let foreign = core::mem::replace(&mut self.count.foreign, true);
        let r = f(self);
        self.count.foreign = foreign;
        if self.nheld > 0 || self.tree() != Ok(top) {
            // A change to a tree other than the working one: the ledger does not follow it.
            self.space.ledger_off();
        }
        self.set_tree(tree);
        self.dirty = dirty;
        r
    }

    /// The pointer object `id`'s record has in this tree.
    pub(crate) fn object_ptr(&mut self, id: u64) -> Result<Ptr, FsError> {
        self.find(key(OBJECTS, id))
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
    pub fn snapshot_label(&mut self, number: u64, out: &mut [u8; LABEL_MAX]) -> Result<usize, FsError> {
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
        self.snapshot_numbers();
        let p = write_meta(&mut self.dev, &mut self.space, &self.scratch)?;
        self.set(key(SNAPSHOTS, number), p)?;
        // The newest snapshot, for the count: the one whose tree says whether an object that leaves is held.
        if self.count.c.on && !self.count.foreign {
            self.count.c.newest = number as u8 + 1;
        }
        Ok(())
    }

    /// Remove snapshot `number`'s record, and say which snapshot is the newest after it.
    fn unset_snapshot(&mut self, number: u64) -> Result<(), FsError> {
        // Counted, and no memory for the numbers was given: it is not counted from here on, as for any change
        // (`load_use`). Looking for the next newest snapshot without that memory would read every snapshot
        // again after each wait.
        if self.count.c.on && !self.counted() {
            self.uncount();
        }
        let newest = match self.count.c.on && u64::from(self.count.c.newest) == number + 1 {
            true => Some(self.newest_snapshot(Some(number))?),
            false => None,
        };
        let restored_at = self.restore_mark(number)?;
        self.set(key(SNAPSHOTS, number), Ptr::NONE)?;
        if let Some(n) = newest {
            self.count.c.newest = n;
        }
        self.count.c.restored_at = restored_at;
        self.count_stale();
        Ok(())
    }

    /// Remove snapshot `number` from this tree, lock or none: replication mirrors a removal the primary made.
    pub(crate) fn drop_snapshot(&mut self, number: u64) -> Result<(), FsError> {
        self.unset_snapshot(number)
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
        let x = self.extent_of(id, index)?;
        self.read_extent(x, out)
    }

    /// Where chunk `index` of object `id` lies and the hash it must have: for a reader that reads it in steps
    /// ([`Fs::read_chunk_blocks`]), as the event loop must for a chunk larger than its cache.
    pub fn chunk(&mut self, id: u64, index: usize) -> Result<Extent, FsError> {
        self.extent_of(id, index)
    }

    /// Read blocks `first..first + out.len() / BLOCK` of the chunk `x` ([`Fs::chunk`]) into `out`: at most
    /// [`STAGE_STEP`] blocks, inside the chunk. Nothing is checked here: the caller hashes the whole chunk and
    /// compares it with `x.hash` before it trusts any of it (the blocks may have been freed and reused since `x`
    /// was read, if the object was removed and space reclaimed in between).
    pub fn read_chunk_blocks(&mut self, x: &Extent, first: u32, out: &mut [u8]) -> Result<(), FsError> {
        let n = out.len() / BLOCK;
        if !x.ok() || out.is_empty() || out.len() % BLOCK != 0 || n > STAGE_STEP || first as usize + n > x.blocks as usize {
            return Err(FsError::Size);
        }
        // The blocks are independent: hinted together, an event loop brings them in one round.
        for i in 0..n as u64 {
            self.dev.want(x.start + u64::from(first) + i);
        }
        for (i, b) in out.chunks_exact_mut(BLOCK).enumerate() {
            let b: &mut Block = b.try_into().map_err(|_| FsError::Size)?;
            self.dev.read(x.start + u64::from(first) + i as u64, b)?;
        }
        Ok(())
    }

    /// Forget every staged chunk of every transfer, and every commit in progress: what a node does when it starts,
    /// since it keeps no transfer across a restart. The blocks are freed once no root in the ring names them.
    pub fn forget_transfers(&mut self) -> Result<(), FsError> {
        self.clear_staged()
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
        let top = self.tree()?;
        tree::for_each(&mut self.dev, self.node, top, key(OBJECTS, 0), key(OBJECTS + 1, 0), &mut |k, _| visit(k & LOW))
    }

    /// The first object id at or after `from`, if any: a cursor that needs nothing kept between calls.
    pub fn next_object(&mut self, from: u64) -> Result<Option<u64>, FsError> {
        if from >> TABLE_SHIFT != 0 {
            return Ok(None);
        }
        let top = self.tree()?;
        Ok(tree::first(&mut self.dev, self.node, top, key(OBJECTS, from), key(OBJECTS + 1, 0))?.map(|(k, _)| k & LOW))
    }

    /// Forget every staged chunk, of every transfer.
    pub(crate) fn clear_staged(&mut self) -> Result<(), FsError> {
        self.clear(key(STAGED, 0), key(STAGED + 1, 0))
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
        let top = self.tree()?;
        // The snapshot names the objects only: the tree without its tables of snapshots and of staged chunks.
        // With them, every snapshot named the one before it, so the blocks of a snapshot that was removed stayed
        // taken for as long as any later snapshot lived; under a daily schedule, for ever (found 2026-12-26).
        // And a chunk staged when the snapshot was taken stayed for the length of its lock, an upload nobody
        // committed. A restore carries the current table of snapshots over and a node keeps no upload across
        // one, so nothing read either from a snapshot's tree.
        let top = self.with_tree(top, |f| {
            f.clear_table(SNAPSHOTS)?;
            f.clear_table(STAGED)?;
            f.tree()
        })?;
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

    /// Read from snapshot `number` as it was taken: `f` sees the snapshot's objects where the current ones are
    /// ([`Fs::object`], [`Fs::read_manifest`], [`Fs::chunk`], [`Fs::next_object`]), and the current state is
    /// back when this returns, whatever `f` answered. [`FsError::Missing`] if there is no such snapshot.
    ///
    /// **`f` must only read.** Nothing it reads is changed by this, and changes held for the working tree are
    /// out of sight while it runs. A chunk's blocks ([`Fs::read_chunk_blocks`]) need no snapshot: they stay
    /// where they are for as long as the snapshot exists.
    pub fn read_snapshot<R>(&mut self, number: u64, f: impl FnOnce(&mut Self) -> Result<R, FsError>) -> Result<R, FsError> {
        if number >= MAX_SNAPSHOTS {
            return Err(FsError::Key);
        }
        let top = self.snapshot_top(number)?.ok_or(FsError::Missing)?;
        let (work, nheld, ngroups, dirty) = (self.work, self.nheld, self.ngroups, self.dirty);
        (self.work, self.nheld, self.ngroups) = (top, 0, 0);
        let r = f(self);
        // A writer would have moved the tree: its result is not given out, and nothing of it is kept.
        let read_only = self.work == top && self.nheld == 0;
        (self.work, self.nheld, self.ngroups, self.dirty) = (work, nheld, ngroups, dirty);
        if read_only { r } else { Err(FsError::Key) }
    }

    /// Make the objects of snapshot `number` the current state; the set of snapshots does not change, and no
    /// staged chunk is left (a snapshot holds none). Part of the next commit.
    pub fn restore_snapshot(&mut self, number: u64) -> Result<(), FsError> {
        if number >= MAX_SNAPSHOTS {
            return Err(FsError::Key);
        }
        if !self.load(key(SNAPSHOTS, number))? {
            return Err(FsError::Missing);
        }
        let old = snapshot_tree(&self.scratch)?;
        // For the count: the snapshot's generation and the live numbers its record carries, and the limits, which
        // are the volume's and not a tree's.
        let generation = rd64(&self.scratch, 16);
        if self.load_use()? {
            self.load(key(SNAPSHOTS, number))?;
            self.snapshot_live();
        }
        let (limits_at, limits) = self.limits_ptr()?;
        let (schedule_at, schedule) = self.schedule_ptr()?;
        // The current snapshot table, carried over into the restored tree unchanged; and which of its entries
        // differ there. Everything is read before the working tree changes, so a read error changes nothing.
        let now = self.tree()?;
        let mut snaps = [tree::Change::default(); MAX_SNAPSHOTS as usize];
        let mut differ = 0;
        for n in 0..MAX_SNAPSHOTS {
            let s = tree::lookup(&mut self.dev, self.node, now, key(SNAPSHOTS, n))?;
            if tree::lookup(&mut self.dev, self.node, old, key(SNAPSHOTS, n))? != s {
                if let Some(c) = snaps.get_mut(differ) {
                    *c = tree::Change { key: key(SNAPSHOTS, n), value: s };
                    differ += 1;
                }
            }
        }
        self.set_tree(old);
        self.space.ledger_off();
        // Written as one path, not one for every snapshot that differs: with the node's thirty snapshots that
        // was hundreds of blocks in one operation, more than an event loop's queue takes, and it never ended.
        self.set_group(snaps.get(..differ).unwrap_or(&[]))?;
        // The limits and the schedule are the volume's too: a restore does not bring older ones back.
        let mut own = [tree::Change::default(); 2];
        let mut n = 0;
        for (at, p) in [(schedule_at, schedule), (limits_at, limits)] {
            if self.find(at)? != p {
                if let Some(c) = own.get_mut(n) {
                    *c = tree::Change { key: at, value: p };
                    n += 1;
                }
            }
        }
        self.set_group(own.get(..n).unwrap_or(&[]))?;
        self.count_restored(generation);
        self.dirty = true;
        Ok(())
    }

    /// Remove snapshot `number`, unless it is locked at `now`.
    pub fn delete_snapshot(&mut self, number: u64, now: u64) -> Result<(), FsError> {
        let info = self.snapshot(number)?.ok_or(FsError::Missing)?;
        if now < info.lock_until {
            return Err(FsError::Locked);
        }
        self.unset_snapshot(number)
    }

    /// Remove snapshot `number` whatever its lock. **Only for the protocol layer, after it has verified a
    /// request signed with the owner's recovery key and waited out the notice period** (threat model, E3).
    pub fn delete_snapshot_owner(&mut self, number: u64) -> Result<(), FsError> {
        if self.snapshot(number)?.is_none() {
            return Err(FsError::Missing);
        }
        self.unset_snapshot(number)
    }
}
