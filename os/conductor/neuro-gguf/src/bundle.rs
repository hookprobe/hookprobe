// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A language-model bundle: everything the device needs to run the model, in one signed payload.
//!
//! A GGUF file alone is not enough on a device with no float and no build tools: the tokenizer needs its
//! Unicode and merge tables, and the decoder needs the RoPE rotation table, which is computed with
//! trigonometry. Both are made on the build host. The bundle carries them beside the model, under the same
//! signature, so the device derives nothing.
//!
//! ```text
//! "HLMB" | version u16 = 1 | n u16 | 0 u64                       16 bytes
//! n × { kind u32 | 0 u32 | offset u64 | len u64 }                24 bytes each
//! sections, in table order, each starting on a 64-byte boundary; zero padding between; nothing after
//! ```
//! Version 1 has exactly four sections, in this order: [`GGUF`], [`TOKENIZER`], [`ROPE`], and the packed
//! matrices as [`PACKED`] or [`PACKED_K`]. A `PACKED` section
//! may be empty: then the weights are the GGUF file's own. When it is not, the GGUF section is the model's
//! metadata and norm vectors only, and the matrices are in the packed section, which is the layout the fast
//! kernels read (`neuro_kernels::q8`): the device has neither the time nor the memory to pack 1.9 GB at load.
//! A model with `Q4_K` or `Q6_K` matrices (a `Q4_K_M` file) stores them as [`PACKED_K`] instead: the same
//! matrices in the same order, after a table that says which type each one is, because the file that is left
//! no longer lists them.
//!
//! Offsets are from the
//! start of the bundle. A 64-byte boundary keeps GGUF's own 32-byte tensor alignment and puts every section on
//! a cache line. Everything is little-endian. Any other shape is refused.
//!
//! The tables are covered by the signature, not re-derived: the device cannot compute a cosine. What admission
//! does check is that they fit the model (`crate::hnx::admit`): the RoPE table has exactly the rows the
//! context and head size need, and the tokenizer tables parse and have the model's vocabulary size.

/// The model: a GGUF file, as it is.
pub const GGUF: u32 = 1;
/// The tokenizer blob `neuro_lm::tok::Tokenizer` reads.
pub const TOKENIZER: u32 = 2;
/// RoPE `(cos, sin)` pairs, two `i32` each, `positions × head_dim / 2` of them, position-major.
pub const ROPE: u32 = 3;
/// The model's matrices in the packed layout, in the order of `crate::qwen3::packed_shapes`, each starting on
/// a 64-byte boundary of the section. Empty when the GGUF section carries the matrices.
pub const PACKED: u32 = 4;
/// The packed matrices of a model that has `Q4_K` or `Q6_K` ones, with their types:
///
/// ```text
/// n u32 | 0 u32 | n × type u8 | zero padding to a 64-byte boundary
/// the n matrices, in the order of `crate::qwen3::packed_shapes`, each starting on a 64-byte boundary
/// ```
/// A type is the GGUF tensor type of the matrix: 8 (`Q8_0`, layout of `neuro_kernels::q8`), 12 (`Q4_K`) or
/// 14 (`Q6_K`, both in the layout of `neuro_kernels::kqp`). At least one must be a K-quant: a model whose
/// matrices are all `Q8_0` has one stored form, [`PACKED`]. Never empty.
pub const PACKED_K: u32 = 5;
/// The matrix types a [`PACKED_K`] section may name.
pub const KIND_Q8_0: u8 = 8;
pub const KIND_Q4_K: u8 = 12;
pub const KIND_Q6_K: u8 = 14;
/// Bytes before the kinds in a [`PACKED_K`] section.
pub const KINDS_HEAD: usize = 8;

pub const MAGIC: [u8; 4] = *b"HLMB";
pub const VERSION: u16 = 1;
pub const SECTIONS: usize = 4;
pub const ALIGN: usize = 64;
const HEAD: usize = 16;
const ENTRY: usize = 24;
/// Bytes before the first section, padded to the alignment.
pub const PREAMBLE: usize = (HEAD + SECTIONS * ENTRY).div_ceil(ALIGN) * ALIGN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleError {
    Length,
    Magic,
    Version,
    /// Not exactly the three sections, in order, aligned, padded with zeros, with nothing after.
    Layout,
}

#[derive(Clone, Copy, Debug)]
pub struct Bundle<'a> {
    pub gguf: &'a [u8],
    pub tokenizer: &'a [u8],
    rope: &'a [u8],
    /// The packed matrices, or empty.
    pub packed: &'a [u8],
    /// The type of each packed matrix ([`PACKED_K`]); empty when every one is `Q8_0` ([`PACKED`]).
    pub kinds: &'a [u8],
    /// Bytes of the whole fourth section: the matrices, and the type table if there is one.
    packed_section: usize,
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// Where the three sections go for these lengths, and the bundle's total length.
pub fn layout(lens: [usize; SECTIONS]) -> Option<([usize; SECTIONS], usize)> {
    let mut offs = [0usize; SECTIONS];
    let mut at = PREAMBLE;
    for (o, len) in offs.iter_mut().zip(lens) {
        *o = at;
        at = at.checked_add(len)?.checked_next_multiple_of(ALIGN)?;
    }
    // Nothing after the last section: the total is its end, not the next boundary.
    let last = SECTIONS.checked_sub(1)?;
    let total = offs.get(last)?.checked_add(*lens.get(last)?)?;
    Some((offs, total))
}

/// Bytes of the type table of a [`PACKED_K`] section with `n` matrices, padding included.
pub fn kinds_len(n: usize) -> Option<usize> {
    KINDS_HEAD.checked_add(n)?.checked_next_multiple_of(ALIGN)
}

/// Build side: the type table of a [`PACKED_K`] section, padding included. `None` if a type is not one of the
/// three, or none is a K-quant.
pub fn write_kinds(kinds: &[u8], out: &mut [u8]) -> Option<()> {
    if !kinds_ok(kinds) {
        return None;
    }
    let out = out.get_mut(..kinds_len(kinds.len())?)?;
    out.fill(0);
    out.get_mut(..4)?.copy_from_slice(&u32::try_from(kinds.len()).ok()?.to_le_bytes());
    out.get_mut(KINDS_HEAD..KINDS_HEAD.checked_add(kinds.len())?)?.copy_from_slice(kinds);
    Some(())
}

fn kinds_ok(kinds: &[u8]) -> bool {
    kinds.iter().all(|k| matches!(*k, KIND_Q8_0 | KIND_Q4_K | KIND_Q6_K)) && kinds.iter().any(|k| *k != KIND_Q8_0)
}

/// Build side: write the preamble for sections of these lengths into `out` (at least [`PREAMBLE`] bytes), the
/// fourth being [`PACKED`].
pub fn write_preamble(lens: [usize; SECTIONS], out: &mut [u8]) -> Option<()> {
    write_preamble_as(lens, PACKED, out)
}

/// [`write_preamble`] with the kind of the fourth section given: [`PACKED`] or [`PACKED_K`].
pub fn write_preamble_as(lens: [usize; SECTIONS], fourth: u32, out: &mut [u8]) -> Option<()> {
    if fourth != PACKED && fourth != PACKED_K {
        return None;
    }
    let (offs, _) = layout(lens)?;
    let out = out.get_mut(..PREAMBLE)?;
    out.fill(0);
    out.get_mut(..4)?.copy_from_slice(&MAGIC);
    out.get_mut(4..6)?.copy_from_slice(&VERSION.to_le_bytes());
    out.get_mut(6..8)?.copy_from_slice(&u16::try_from(SECTIONS).ok()?.to_le_bytes());
    for (i, kind) in [GGUF, TOKENIZER, ROPE, fourth].into_iter().enumerate() {
        let at = HEAD.checked_add(i.checked_mul(ENTRY)?)?;
        out.get_mut(at..at.checked_add(4)?)?.copy_from_slice(&kind.to_le_bytes());
        out.get_mut(at.checked_add(8)?..at.checked_add(16)?)?.copy_from_slice(&u64::try_from(*offs.get(i)?).ok()?.to_le_bytes());
        out.get_mut(at.checked_add(16)?..at.checked_add(24)?)?.copy_from_slice(&u64::try_from(*lens.get(i)?).ok()?.to_le_bytes());
    }
    Some(())
}

impl<'a> Bundle<'a> {
    pub fn open(b: &'a [u8]) -> Result<Self, BundleError> {
        let head = b.get(..PREAMBLE).ok_or(BundleError::Length)?;
        if head.get(..4) != Some(&MAGIC[..]) {
            return Err(BundleError::Magic);
        }
        if head.get(4..6) != Some(&VERSION.to_le_bytes()[..]) {
            return Err(BundleError::Version);
        }
        let l = BundleError::Layout;
        if head.get(6..8) != Some(&[4, 0][..]) {
            return Err(l);
        }
        let mut lens = [0usize; SECTIONS];
        // The fourth section is the packed matrices in one of its two forms.
        let fourth = u32_at(head, HEAD.saturating_add(3usize.saturating_mul(ENTRY))).filter(|k| *k == PACKED || *k == PACKED_K).ok_or(l)?;
        for (i, kind) in [GGUF, TOKENIZER, ROPE, fourth].into_iter().enumerate() {
            let at = HEAD.saturating_add(i.saturating_mul(ENTRY));
            if u32_at(head, at) != Some(kind) {
                return Err(l);
            }
            let len = u64_at(head, at.saturating_add(16)).and_then(|v| usize::try_from(v).ok()).ok_or(l)?;
            *lens.get_mut(i).ok_or(l)? = len;
        }
        // The preamble must be the one these lengths give: canonical offsets, zero in every other field.
        let (offs, total) = layout(lens).ok_or(l)?;
        let mut want = [0u8; PREAMBLE];
        write_preamble_as(lens, fourth, &mut want).ok_or(l)?;
        if head != want || b.len() != total {
            return Err(l);
        }
        let sec = |i: usize| -> Result<&'a [u8], BundleError> {
            let (o, n) = (*offs.get(i).ok_or(l)?, *lens.get(i).ok_or(l)?);
            b.get(o..o.saturating_add(n)).ok_or(l)
        };
        // Padding between sections is zero, so no byte of the payload is unaccounted for.
        for i in 0..SECTIONS.saturating_sub(1) {
            let end = offs.get(i).ok_or(l)?.saturating_add(*lens.get(i).ok_or(l)?);
            let next = *offs.get(i.saturating_add(1)).ok_or(l)?;
            if b.get(end..next).ok_or(l)?.iter().any(|x| *x != 0) {
                return Err(l);
            }
        }
        let rope = sec(2)?;
        if !rope.len().is_multiple_of(8) {
            return Err(l);
        }
        let section = sec(3)?;
        let (kinds, packed) = if fourth == PACKED_K {
            // The type table: its count, the types, zero in every other byte; then the matrices.
            let n = u32_at(section, 0).and_then(|n| usize::try_from(n).ok()).ok_or(l)?;
            let table = section.get(..kinds_len(n).ok_or(l)?).ok_or(l)?;
            let kinds = table.get(KINDS_HEAD..KINDS_HEAD.saturating_add(n)).ok_or(l)?;
            let zero = |r: &[u8]| r.iter().all(|x| *x == 0);
            if !kinds_ok(kinds) || !zero(table.get(4..KINDS_HEAD).ok_or(l)?) || !zero(table.get(KINDS_HEAD.saturating_add(n)..).ok_or(l)?) {
                return Err(l);
            }
            (kinds, section.get(table.len()..).ok_or(l)?)
        } else {
            (&[][..], section)
        };
        Ok(Self { gguf: sec(0)?, tokenizer: sec(1)?, rope, packed, kinds, packed_section: section.len() })
    }

    /// Bytes of the fourth section as stored: the packed matrices and, for [`PACKED_K`], their type table.
    pub fn packed_section_len(&self) -> usize {
        self.packed_section
    }

    /// `(cos, sin)` pairs in the RoPE table.
    pub fn rope_pairs(&self) -> usize {
        self.rope.len() / 8
    }

    /// Copy the RoPE table into the server's arena (admission counts it there). `out` must be exactly
    /// [`Bundle::rope_pairs`] long.
    pub fn rope_into(&self, out: &mut [(i32, i32)]) -> Option<()> {
        if out.len() != self.rope_pairs() {
            return None;
        }
        for (o, c) in out.iter_mut().zip(self.rope.as_chunks::<8>().0) {
            let [c0, c1, c2, c3, s0, s1, s2, s3] = *c;
            *o = (i32::from_le_bytes([c0, c1, c2, c3]), i32::from_le_bytes([s0, s1, s2, s3]));
        }
        Some(())
    }
}
