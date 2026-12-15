// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Qwen3 decoder (the architecture of Neuro's explainer ftFg = Qwen3-1.7B fine-tune), integer only.
//!
//! Weights are borrowed in their GGUF form: matrices as `Q8_0` blocks ([`neuro_kernels::q8`]) or, for a
//! `Q4_K_M` file, as `Q4_K` and `Q6_K` super-blocks ([`neuro_kernels::kq`]); norm gains
//! as binary32 bits. Hidden values are Q16 `i64` ([`neuro_kernels::hp`]). Per layer:
//!
//! ```text
//! x = RMSNorm(h) ; q,k,v = Wq x, Wk x, Wv x
//! q_h = RoPE_neox(RMSNorm_q(q_h)) ; k_g = RoPE_neox(RMSNorm_k(k_g))      (per-head QK-norm, Qwen3)
//! h += Wo · Attention(q, K, V)                                              (grouped-query, causal)
//! h += Wdown · (SiLU(Wgate RMSNorm(h)) ⊙ Wup RMSNorm(h))
//! ```
//! then the final RMSNorm and the output head (the token embedding when tied, as in Qwen3-1.7B).
//! No biases (Qwen3 has none). Every matrix input is quantised per block of 32 just before its GEMV,
//! as llama.cpp's CPU path does for `Q8_0`.

use crate::{Dims, LmError};
use neuro_kernels::hp;
use neuro_kernels::kq::{self, Kq};
use neuro_kernels::kqf;
use neuro_kernels::kqp;
use neuro_kernels::pair::Mate;
use neuro_kernels::q8::{self, Act};
use neuro_kernels::Simd;

/// A weight matrix, `rows × cols`. `Q8_0`: row-major blocks exactly as in GGUF, or the packed layout
/// (`neuro_kernels::q8::pack`, lossless, aligned, faster); both compute the same numbers bit for bit.
/// `Q4_K` / `Q6_K` (`kq` is set): row-major super-blocks exactly as in GGUF, or their packed layout
/// (`neuro_kernels::kqp`, lossless, faster), `cols` a multiple of 256; again the same numbers bit for bit.
#[derive(Clone, Copy, Debug)]
pub struct Mat<'a> {
    pub rows: usize,
    pub cols: usize,
    pub w: &'a [u8],
    pub packed: bool,
    /// Largest weight exponent (`q8::wexp_gguf` / `q8::wexp_packed` / `kq::wexp` / `kqp::wexp_packed`);
    /// `check()` verifies it.
    pub wexp: i32,
    /// `None`: `Q8_0`. Otherwise the K-quant type of `w`.
    pub kq: Option<Kq>,
}

impl<'a> Mat<'a> {
    /// No matrix: a placeholder for memory that is filled before use. `check()` refuses it.
    pub const EMPTY: Mat<'static> = Mat { rows: 0, cols: 0, w: &[], packed: false, wexp: 0, kq: None };

    /// A GGUF-layout matrix (computes `wexp` with one pass over the scales).
    pub fn gguf(rows: usize, cols: usize, w: &'a [u8]) -> Self {
        Mat { rows, cols, w, packed: false, wexp: q8::wexp_gguf(w), kq: None }
    }

    /// A matrix already in the packed layout (computes `wexp` with one pass over the records). `check()`
    /// validates the layout.
    pub fn packed(rows: usize, cols: usize, w: &'a [u8]) -> Self {
        Mat { rows, cols, w, packed: true, wexp: q8::wexp_packed(w), kq: None }
    }

    /// A `Q4_K` or `Q6_K` matrix in its GGUF layout (computes `wexp` with one pass over the scales).
    pub fn kquant(kind: Kq, rows: usize, cols: usize, w: &'a [u8]) -> Self {
        Mat { rows, cols, w, packed: false, wexp: kq::wexp(kind, w), kq: Some(kind) }
    }

    /// A `Q4_K` or `Q6_K` matrix already in the packed layout of `neuro_kernels::kqp`. `check()` validates it.
    pub fn kquant_packed(kind: Kq, rows: usize, cols: usize, w: &'a [u8]) -> Self {
        Mat { rows, cols, w, packed: true, wexp: kqp::wexp_packed(kind, w), kq: Some(kind) }
    }

    /// Bytes [`Mat::pack_into`] needs for this matrix.
    pub fn packed_bytes(&self) -> usize {
        match self.kq {
            Some(kind) => kqp::packed_bytes(kind, self.rows, self.cols),
            None => q8::packed_bytes(self.rows, self.cols),
        }
    }

    fn ok(&self, rows: usize, cols: usize) -> bool {
        let shape = self.rows == rows && self.cols == cols && cols % q8::QK == 0 && cols <= q8::MAX_COLS;
        if let Some(kind) = self.kq {
            if self.packed {
                shape && kqp::packed_valid(kind, self.w, rows, cols) && self.wexp == kqp::wexp_packed(kind, self.w)
            } else {
                shape && cols % kq::KB == 0 && rows.checked_mul(kind.row_bytes(cols)) == Some(self.w.len()) && kq::scales_finite(kind, self.w) && self.wexp == kq::wexp(kind, self.w)
            }
        } else if self.packed {
            shape && q8::packed_valid(self.w, rows, cols) && self.wexp == q8::wexp_packed(self.w)
        } else {
            shape && rows.checked_mul(q8::row_bytes(cols)) == Some(self.w.len()) && q8::scales_finite(self.w) && self.wexp == q8::wexp_gguf(self.w)
        }
    }

    /// Pack this GGUF-layout matrix into `out` ([`Mat::packed_bytes`] bytes): the load-time step.
    pub fn pack_into<'b>(&self, out: &'b mut [u8]) -> Option<Mat<'b>> {
        let packed = !self.packed
            && match self.kq {
                Some(kind) => kqp::pack(kind, self.w, self.rows, self.cols, out),
                None => q8::pack(self.w, self.rows, self.cols, out),
            };
        packed.then_some(Mat { rows: self.rows, cols: self.cols, w: out, packed: true, wexp: self.wexp, kq: self.kq })
    }

    /// Row `r` as Q16 values (the embedding lookup). False if the row or the lengths do not fit.
    fn lookup(&self, r: usize, out: &mut [i64]) -> bool {
        if let (Some(kind), true) = (self.kq, self.packed) {
            kqp::dequant_row(kind, self.w, self.rows, r, hp::FRAC, out)
        } else if let Some(kind) = self.kq {
            let rb = kind.row_bytes(self.cols);
            self.w.get(r * rb..(r + 1) * rb).is_some_and(|row| kq::dequant_row(kind, row, hp::FRAC, out))
        } else if self.packed {
            q8::packed_dequant_row(self.w, self.rows, r, hp::FRAC, out)
        } else {
            let rb = q8::row_bytes(self.cols);
            self.w.get(r * rb..(r + 1) * rb).is_some_and(|row| q8::dequant_row(row, hp::FRAC, out))
        }
    }

    /// This matrix against each of `xs`: `sink(column, row, value)`.
    fn apply(&self, simd: Simd, coarse: bool, xs: &[Act], sink: impl FnMut(usize, usize, i64)) -> bool {
        if coarse {
            // The cheaper product exists for the packed K-quant layout only; its inputs are no other kernel's.
            return match self.kq {
                Some(kind) if self.packed => kqf::matvec_multi(simd, kind, self.w, self.rows, xs, self.wexp, sink),
                _ => false,
            };
        }
        match self.kq {
            Some(kind) if self.packed => kqp::matvec_multi(simd, kind, self.w, self.rows, xs, self.wexp, sink),
            Some(kind) => kq::matvec_multi(simd, kind, self.w, self.rows, xs, self.wexp, sink),
            None if self.packed => q8::matvec_packed_multi(simd, self.w, self.rows, xs, self.wexp, sink),
            None => q8::matvec_multi(simd, self.w, self.rows, xs, self.wexp, sink),
        }
    }

    /// This matrix as up to `want` parts by rows (at most [`MAX_PARTS`]), one after the other, of about the
    /// same size: the parts and how many there are. One part (the matrix itself) where its layout cannot be
    /// cut (only the packed `Q4_K` / `Q6_K` layout, the device's, can) or it is too small to be worth it.
    fn parts(&self, want: usize) -> ([Mat<'a>; MAX_PARTS], usize) {
        let mut out = [*self; MAX_PARTS];
        let Some(kind) = self.kq.filter(|_| self.packed && self.rows >= SPLIT_MIN_ROWS) else { return (out, 1) };
        let (mut rest, mut n) = (*self, 0usize);
        for (left, slot) in (1..=want.clamp(1, MAX_PARTS)).rev().zip(out.iter_mut()) {
            // `left` parts are still to be made of `rest`: this one gets its share of the groups.
            let cut = if left > 1 { kqp::cut_rows(kind, rest.w, rest.rows, rest.cols, rest.rows.div_ceil(4) / left) } else { None };
            n += 1;
            match cut {
                Some((wa, ra, wb, rb)) => {
                    *slot = Mat { rows: ra, w: wa, ..rest };
                    rest = Mat { rows: rb, w: wb, ..rest };
                }
                None => {
                    *slot = rest;
                    break;
                }
            }
        }
        (out, n)
    }

    /// Only the rows in `list` (ascending) against `x`: `sink(row, value)`.
    fn apply_rows(&self, simd: Simd, coarse: bool, x: &Act, list: &[u32], sink: impl FnMut(usize, i64)) -> bool {
        if coarse {
            return match self.kq {
                Some(kind) if self.packed => kqf::matvec_rows(simd, kind, self.w, self.rows, x, self.wexp, list, sink),
                _ => false,
            };
        }
        match self.kq {
            Some(kind) if self.packed => kqp::matvec_rows(simd, kind, self.w, self.rows, x, self.wexp, list, sink),
            Some(kind) => kq::matvec_rows(simd, kind, self.w, self.rows, x, self.wexp, list, sink),
            None if self.packed => q8::matvec_packed_rows(simd, self.w, self.rows, x, self.wexp, list, sink),
            None => q8::matvec_rows(simd, self.w, self.rows, x, self.wexp, list, sink),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Layer<'a> {
    pub attn_norm: &'a [u8],
    pub wq: Mat<'a>,
    pub wk: Mat<'a>,
    pub wv: Mat<'a>,
    pub wo: Mat<'a>,
    /// head_dim gains, shared by every query head / every key head.
    pub q_norm: &'a [u8],
    pub k_norm: &'a [u8],
    pub ffn_norm: &'a [u8],
    pub w_gate: Mat<'a>,
    pub w_up: Mat<'a>,
    pub w_down: Mat<'a>,
}

impl Layer<'_> {
    /// No layer: a placeholder for the caller's layer table before the binder fills it.
    pub const EMPTY: Layer<'static> =
        Layer { attn_norm: &[], wq: Mat::EMPTY, wk: Mat::EMPTY, wv: Mat::EMPTY, wo: Mat::EMPTY, q_norm: &[], k_norm: &[], ffn_norm: &[], w_gate: Mat::EMPTY, w_up: Mat::EMPTY, w_down: Mat::EMPTY };
}

#[derive(Clone, Copy, Debug)]
pub struct Model<'a> {
    pub dims: Dims,
    /// vocab × d_model.
    pub embed: Mat<'a>,
    pub layers: &'a [Layer<'a>],
    pub final_norm: &'a [u8],
    /// `None`: tied to the embedding.
    pub head: Option<Mat<'a>>,
    /// max_ctx × head_dim/2 `(cos, sin)` in Q30 (built on the build host from rope θ).
    pub rope: &'a [(i32, i32)],
    /// RMSNorm epsilon, binary32 bits.
    pub eps: u32,
    /// Attention score scale (1/sqrt(head_dim)), binary32 bits.
    pub kq_scale: u32,
    /// A second core for the matrix products (`neuro_kernels::pair`), if the job has one. The numbers do not
    /// depend on it: each product is cut by rows, and a row's value does not depend on who computes it.
    pub mate: Option<&'a Mate>,
    /// Use the cheaper product (`neuro_kernels::kqf`: a scale per 256 inputs, a step per 32, one rounding per 256 columns)
    /// instead of the exact one. Deterministic, and a different model output: every answer changes, so it has
    /// golden files of its own. Only for a model whose matrices are all packed `Q4_K` / `Q6_K`; any other
    /// matrix makes a pass fail with `LmError::Shape`.
    pub coarse: bool,
}

/// Longest context the attention arithmetic is proven for (no i64 overflow).
pub const MAX_CTX: usize = 1 << 17;

/// The KV cache: values and per-vector shifts.
pub struct Kv<'a> {
    pub vals: &'a mut [i16],
    pub shifts: &'a mut [u8],
}

impl Dims {
    /// `(i16 values, u8 shifts)` the KV cache needs.
    pub fn kv_len(&self) -> (usize, usize) {
        let v = self.n_layers * self.n_kv_heads * 2 * self.max_ctx;
        (v * self.head_dim, v)
    }
}

/// Tokens one [`Model::forward`] call may process (prefill chunks, speculative verification).
pub const MAX_BATCH: usize = q8::MAX_BATCH;

/// Scratch for one forward pass of up to `batch` tokens, carved from caller-supplied memory (no
/// allocation). Per-token vectors are stored column after column.
pub struct Work<'a> {
    batch: usize,
    res: &'a mut [i64],
    xn: &'a mut [i64],
    q: &'a mut [i64],
    k: &'a mut [i64],
    v: &'a mut [i64],
    att: &'a mut [i64],
    gate: &'a mut [i64],
    up: &'a mut [i64],
    w: &'a mut [i64],
    /// `batch × vocab` logits (Q16), column after column; rows a pruned head did not compute hold `i64::MIN`.
    pub logits: &'a mut [i64],
    xq: &'a mut [i8],
    xs: &'a mut [(i32, i32)],
    qq: &'a mut [i32],
    /// Stage timing of the passes run with this scratch (the bench feature `prof`; empty without it).
    pub prof: crate::prof::Prof,
}

fn carve<'a, T>(buf: &mut &'a mut [T], n: usize) -> Option<&'a mut [T]> {
    let b = core::mem::take(buf);
    if b.len() < n {
        return None;
    }
    let (a, rest) = b.split_at_mut(n);
    *buf = rest;
    Some(a)
}

impl<'a> Work<'a> {
    fn widest(d: &Dims) -> usize {
        d.d_model.max(d.n_heads * d.head_dim).max(d.ffn)
    }
    /// `(i64, i8, scale pairs, i32)` lengths [`Work::new`] needs for these dimensions and batch size.
    pub fn lens(d: &Dims, batch: usize) -> (usize, usize, usize, usize) {
        let (qd, kvd) = (d.n_heads * d.head_dim, d.n_kv_heads * d.head_dim);
        let per = 2 * d.d_model + 2 * qd + 2 * kvd + 2 * d.ffn + d.vocab;
        (batch * per + d.max_ctx, batch * Self::widest(d), batch * Self::widest(d) / q8::QK, d.head_dim)
    }
    pub fn new(d: &Dims, batch: usize, mut a: &'a mut [i64], mut b: &'a mut [i8], mut c: &'a mut [(i32, i32)], mut e: &'a mut [i32]) -> Option<Self> {
        if batch == 0 || batch > MAX_BATCH {
            return None;
        }
        let (qd, kvd) = (d.n_heads * d.head_dim, d.n_kv_heads * d.head_dim);
        let wide = Self::widest(d);
        Some(Self {
            batch,
            res: carve(&mut a, batch * d.d_model)?,
            xn: carve(&mut a, batch * d.d_model)?,
            q: carve(&mut a, batch * qd)?,
            att: carve(&mut a, batch * qd)?,
            k: carve(&mut a, batch * kvd)?,
            v: carve(&mut a, batch * kvd)?,
            gate: carve(&mut a, batch * d.ffn)?,
            up: carve(&mut a, batch * d.ffn)?,
            w: carve(&mut a, d.max_ctx)?,
            logits: carve(&mut a, batch * d.vocab)?,
            xq: carve(&mut b, batch * wide)?,
            xs: carve(&mut c, batch * wide / q8::QK)?,
            qq: carve(&mut e, d.head_dim)?,
            prof: crate::prof::Prof::default(),
        })
    }
    pub fn batch(&self) -> usize {
        self.batch
    }
    /// Logits of column `j` of the last forward pass.
    pub fn logits_of(&self, j: usize, vocab: usize) -> &[i64] {
        self.logits.get(j * vocab..(j + 1) * vocab).unwrap_or(&[])
    }
}

/// Which output-head rows a forward pass computes.
#[derive(Clone, Copy, Debug)]
pub enum Head<'b> {
    /// None (prefill chunks whose logits nobody reads).
    Skip,
    /// Every row, for every column.
    All,
    /// Every row, last column only (the end of a prefill).
    Last,
    /// Only these rows (ascending), for a single-column pass: grammar-pruned head.
    Rows(&'b [u32]),
    /// One choice per column of the pass: a batched pass whose columns each read only the rows their own
    /// grammar state allows (a verified draft pass). A column's numbers are those of [`Head::Rows`] or
    /// [`Head::All`] for that column alone.
    Cols(&'b [Col<'b>]),
}

/// One column's output head in a [`Head::Cols`] pass.
#[derive(Clone, Copy, Debug)]
pub enum Col<'b> {
    /// Every row.
    All,
    /// Only these rows (ascending); the column's other logits read `i64::MIN`.
    Rows(&'b [u32]),
}

fn gains_ok(g: &[u8], n: usize) -> bool {
    g.len() == 4 * n && (0..n).all(|i| hp::single_finite(hp::single_at(g, i)))
}

/// How a piece of work of `units` equal units is shared out: the number of parts (one per core serving, at
/// most [`MAX_PARTS`] and at most `units`) and where the second and third part start.
fn bounds(mate: Option<&Mate>, lone: bool, units: usize) -> (usize, usize, usize) {
    let np = mate.map_or(1, |m| 1 + m.helpers_for(lone)).min(units).clamp(1, MAX_PARTS);
    let b1 = units / np;
    (np, b1, if np == 3 { b1 + (units - b1) / 2 } else { units })
}

/// Run `f` on each part: on this core and, with a mate, on the helpers that take one. True if every part
/// gave true. Each part must be work whose result does not depend on which core does it.
fn fan<P: Send>(mate: Option<&Mate>, parts: [Option<P>; MAX_PARTS], f: impl Fn(P) -> bool + Sync) -> bool {
    let [a, mut b, mut c] = parts;
    let (mut ka, mut kb, mut kc) = (true, true, true);
    let first = |ka: &mut bool| {
        if let Some(p) = a {
            *ka = f(p);
        }
    };
    match (mate, b.is_some(), c.is_some()) {
        (Some(m), true, true) => m.join3(
            || first(&mut ka),
            || {
                if let Some(p) = b.take() {
                    kb = f(p);
                }
            },
            || {
                if let Some(p) = c.take() {
                    kc = f(p);
                }
            },
        ),
        (Some(m), true, false) => m.join(
            || first(&mut ka),
            || {
                if let Some(p) = b.take() {
                    kb = f(p);
                }
            },
        ),
        _ => {
            first(&mut ka);
            for p in [b, c].into_iter().flatten() {
                kb &= f(p);
            }
        }
    }
    ka && kb && kc
}

/// Quantise columns `0..n` of `x` (each `cols` long) into the activation buffers: block by block of 32, so the
/// columns (or, for one column, runs of blocks) may be shared between cores.
fn quantize_cols(mate: Option<&Mate>, coarse: bool, x: &[i64], cols: usize, n: usize, xq: &mut [i8], xs: &mut [(i32, i32)]) -> Result<(), LmError> {
    let per = cols / q8::QK;
    let (x, q, s) = (x.get(..n * cols).ok_or(LmError::Work)?, xq.get_mut(..n * cols).ok_or(LmError::Work)?, xs.get_mut(..n * per).ok_or(LmError::Work)?);
    if cols == 0 || cols % q8::QK != 0 {
        return Err(LmError::Shape);
    }
    // Units: columns, or the blocks of the one column.
    // The cheaper product's inputs are quantised per 256, so one column is shared in runs of 256.
    let ub = if coarse { kq::KB } else { q8::QK };
    if cols % ub != 0 {
        return Err(LmError::Shape);
    }
    let (units, unit) = if n > 1 { (n, cols) } else { (cols / ub, ub) };
    let (np, b1, b2) = bounds(mate, n == 1, units);
    let (x0, xr) = x.split_at_checked(b1 * unit).ok_or(LmError::Work)?;
    let (x1, x2) = xr.split_at_checked((b2 - b1) * unit).ok_or(LmError::Work)?;
    let (q0, qr) = q.split_at_mut_checked(b1 * unit).ok_or(LmError::Work)?;
    let (q1, q2) = qr.split_at_mut_checked((b2 - b1) * unit).ok_or(LmError::Work)?;
    let (s0, sr) = s.split_at_mut_checked(b1 * unit / q8::QK).ok_or(LmError::Work)?;
    let (s1, s2) = sr.split_at_mut_checked((b2 - b1) * unit / q8::QK).ok_or(LmError::Work)?;
    let parts = [Some((x0, q0, s0)), (np > 1).then_some((x1, q1, s1)), (np > 2).then_some((x2, q2, s2))];
    let ok = fan(mate.filter(|_| np > 1), parts, |(x, q, s): (&[i64], &mut [i8], &mut [(i32, i32)])| {
        // A part is whole columns, or a run of blocks of one column: either way `quantize` takes it column-sized or smaller.
        x.chunks(cols).zip(q.chunks_mut(cols)).zip(s.chunks_mut(per)).all(|((a, b), c)| if coarse { kqf::quantize(a, b, c) } else { q8::quantize(a, b, c) })
    });
    if ok {
        Ok(())
    } else {
        Err(LmError::Shape)
    }
}

/// The quantised columns `0..n` as the kernels read them.
fn acts_of<'q>(xq: &'q [i8], xs: &'q [(i32, i32)], cols: usize, n: usize) -> Result<[Act<'q>; MAX_BATCH], LmError> {
    let mut list = [Act { q: &[], scale: &[] }; MAX_BATCH];
    if n > MAX_BATCH || cols < q8::QK || xq.len() < n * cols || xs.len() < n * cols / q8::QK {
        return Err(LmError::Work);
    }
    for (d, (q, s)) in list.iter_mut().zip(xq.chunks_exact(cols).zip(xs.chunks_exact(cols / q8::QK))).take(n) {
        *d = Act { q, scale: s };
    }
    Ok(list)
}

/// Matrices with fewer rows are not cut for other cores.
const SPLIT_MIN_ROWS: usize = 256;

/// Most parts a piece of work is cut into: the lead and `neuro_kernels::pair::MAX_HELPERS` helpers.
const MAX_PARTS: usize = 3;

/// Largest head dimension whose attention is shared with a second core (its quantised query is on the stack).
const SPLIT_HEAD_DIM: usize = 128;

/// What a product does with a value: store it, or add it to what is there (the residual stream).
#[derive(Clone, Copy)]
enum Put {
    Set,
    Add,
}

impl Put {
    fn put(self, o: &mut i64, v: i64) {
        *o = match self {
            Put::Set => v,
            Put::Add => o.saturating_add(v),
        };
    }
}

/// `m` against `n` columns of `x`; value `(column j, row r)` goes to `out[j * stride + r]` as `put` says.
/// Every column is bit-identical to a single-column pass; the matrix streams from memory once. With a `mate`,
/// parts of the rows may be computed on other cores: the same values in the same places.
#[allow(clippy::too_many_arguments)]
fn gemm(simd: Simd, coarse: bool, mate: Option<&Mate>, m: &Mat, x: &[i64], n: usize, xq: &mut [i8], xs: &mut [(i32, i32)], out: &mut [i64], stride: usize, put: Put) -> Result<(), LmError> {
    quantize_cols(mate, coarse, x, m.cols, n, xq, xs)?;
    product(simd, coarse, mate, m, xq, xs, n, out, stride, put)
}

/// `m` against `n` columns that are already quantised in `xq` and `xs` ([`quantize_cols`], each `m.cols`
/// long): several matrices that read the same input share one quantisation. Otherwise as [`gemm`].
#[allow(clippy::too_many_arguments)]
fn product(simd: Simd, coarse: bool, mate: Option<&Mate>, m: &Mat, xq: &[i8], xs: &[(i32, i32)], n: usize, out: &mut [i64], stride: usize, put: Put) -> Result<(), LmError> {
    let acts = acts_of(xq, xs, m.cols, n)?;
    let xs_ref = acts.get(..n).ok_or(LmError::Work)?;
    // With helpers serving, the rows are cut into one part per core. Each column's rows become disjoint
    // pieces, one per part, so every part writes where the whole product would.
    let (parts, np) = match mate {
        Some(mate) if mate.helpers_for(n == 1) > 0 && m.rows <= stride && stride != 0 && out.len() >= n * stride => m.parts(1 + mate.helpers_for(n == 1)),
        _ => ([*m; MAX_PARTS], 1),
    };
    // Which kernels a single column takes: split between cores, the several-column kernels; alone on one
    // core, the single-column ones (CM5, 2026-12-08, HomePods' `[P-model-prof]` rows: on three cores the
    // several-column kernels are 7.4 % faster per answer token, on one core 14 % slower). Same values either way.
    let simd = if np > 1 { simd.batch_only() } else { simd };
    if let (Some(mate), true) = (mate, np > 1) {
        let mut outs: [[&mut [i64]; MAX_BATCH]; MAX_PARTS] = core::array::from_fn(|_| core::array::from_fn(|_| Default::default()));
        for (j, col) in out.chunks_exact_mut(stride).take(n).enumerate() {
            let mut rest = col.get_mut(..m.rows).ok_or(LmError::Work)?;
            for (part, o) in parts.iter().take(np).zip(outs.iter_mut()) {
                let (a, b) = core::mem::take(&mut rest).split_at_mut_checked(part.rows).ok_or(LmError::Work)?;
                *o.get_mut(j).ok_or(LmError::Work)? = a;
                rest = b;
            }
        }
        fn sink<'s, 'o>(part: &'s mut [&'o mut [i64]; MAX_BATCH], put: Put) -> impl FnMut(usize, usize, i64) + use<'s, 'o> {
            move |j, r, v| {
                if let Some(o) = part.get_mut(j).and_then(|c| c.get_mut(r)) {
                    put.put(o, v);
                }
            }
        }
        let [o0, o1, o2] = &mut outs;
        let [p0, p1, p2] = &parts;
        let (mut k0, mut k1, mut k2) = (false, false, true);
        if np == 2 {
            mate.join(|| k0 = p0.apply(simd, coarse, xs_ref, sink(o0, put)), || k1 = p1.apply(simd, coarse, xs_ref, sink(o1, put)));
        } else {
            mate.join3(|| k0 = p0.apply(simd, coarse, xs_ref, sink(o0, put)), || k1 = p1.apply(simd, coarse, xs_ref, sink(o1, put)), || k2 = p2.apply(simd, coarse, xs_ref, sink(o2, put)));
        }
        return if k0 && k1 && k2 { Ok(()) } else { Err(LmError::Shape) };
    }
    let whole = |j: usize, r: usize, v: i64| {
        if let Some(o) = out.get_mut(j * stride + r) {
            put.put(o, v);
        }
    };
    if m.apply(simd, coarse, xs_ref, whole) {
        Ok(())
    } else {
        Err(LmError::Shape)
    }
}

/// RMSNorm of each column of `x` (`d` long), the columns shared between the cores serving. One column stays
/// on this core: its norm is one sum over the whole vector.
fn norm_cols(mate: Option<&Mate>, x: &mut [i64], d: usize, gain: &[u8], eps: u32) -> Result<(), LmError> {
    if d == 0 || x.len() % d != 0 {
        return Err(LmError::Work);
    }
    let (np, b1, b2) = bounds(mate, x.len() / d == 1, x.len() / d);
    let (x0, xr) = x.split_at_mut_checked(b1 * d).ok_or(LmError::Work)?;
    let (x1, x2) = xr.split_at_mut_checked((b2 - b1) * d).ok_or(LmError::Work)?;
    let parts = [Some(x0), (np > 1).then_some(x1), (np > 2).then_some(x2)];
    fan(mate.filter(|_| np > 1), parts, |p: &mut [i64]| {
        for c in p.chunks_exact_mut(d) {
            hp::rmsnorm(c, gain, eps);
        }
        true
    });
    Ok(())
}

impl Model<'_> {
    /// Check every shape, and that no scale or gain is infinite or NaN. O(model size); run once at
    /// admission. After it, [`Model::step`] cannot fail on shapes.
    pub fn check(&self) -> Result<(), LmError> {
        let d = &self.dims;
        let (dm, hd, qd, kvd) = (d.d_model, d.head_dim, d.n_heads * d.head_dim, d.n_kv_heads * d.head_dim);
        let dims_ok = d.vocab > 0
            && d.n_layers > 0
            && d.n_heads > 0
            && d.n_kv_heads > 0
            && d.n_heads % d.n_kv_heads == 0
            && hd > 0
            && hd % 2 == 0
            && dm % 32 == 0
            && qd % 32 == 0
            && d.ffn % 32 == 0
            && d.max_ctx > 0
            && d.max_ctx <= MAX_CTX;
        if !dims_ok {
            return Err(LmError::Shape);
        }
        let mat = |m: &Mat, r, c| m.ok(r, c);
        let layer = |l: &Layer| {
            gains_ok(l.attn_norm, dm)
                && gains_ok(l.ffn_norm, dm)
                && gains_ok(l.q_norm, hd)
                && gains_ok(l.k_norm, hd)
                && mat(&l.wq, qd, dm)
                && mat(&l.wk, kvd, dm)
                && mat(&l.wv, kvd, dm)
                && mat(&l.wo, dm, qd)
                && mat(&l.w_gate, d.ffn, dm)
                && mat(&l.w_up, d.ffn, dm)
                && mat(&l.w_down, dm, d.ffn)
        };
        let ok = self.layers.len() == d.n_layers
            && self.layers.iter().all(layer)
            && mat(&self.embed, d.vocab, dm)
            && self.head.as_ref().is_none_or(|h| mat(h, d.vocab, dm))
            && gains_ok(self.final_norm, dm)
            && self.rope.len() == d.max_ctx * hd / 2
            && hp::single_finite(self.eps)
            && hp::single_finite(self.kq_scale);
        if ok {
            Ok(())
        } else {
            Err(LmError::Shape)
        }
    }

    /// Run `tokens` at positions `pos..pos + tokens.len()`: update the KV cache and compute the head rows
    /// `head` asks for into `work.logits`. Each column computes exactly what a one-token pass at its position
    /// computes (same integer operations); the batch only shares the reads of the weights.
    pub fn forward(&self, simd: Simd, tokens: &[usize], pos: usize, kv: &mut Kv, work: &mut Work, head: Head) -> Result<(), LmError> {
        let dm = &self.dims;
        let (d, hd, nh, nkv, ctx) = (dm.d_model, dm.head_dim, dm.n_heads, dm.n_kv_heads, dm.max_ctx);
        let (qd, kvd, ffn) = (nh * hd, nkv * hd, dm.ffn);
        let n = tokens.len();
        let (kv_vals, kv_shifts) = dm.kv_len();
        if n == 0 || n > work.batch || kv.vals.len() != kv_vals || kv.shifts.len() != kv_shifts || work.res.len() != work.batch * d || work.logits.len() != work.batch * dm.vocab || work.w.len() < ctx {
            return Err(LmError::Work);
        }
        if matches!(head, Head::Rows(_)) && n != 1 {
            return Err(LmError::Work);
        }
        if matches!(head, Head::Cols(c) if c.len() != n) {
            return Err(LmError::Work);
        }
        if tokens.iter().any(|&t| t >= dm.vocab) {
            return Err(LmError::Token);
        }
        if pos.checked_add(n).is_none_or(|e| e > ctx) {
            return Err(LmError::Context);
        }
        let Work { res, xn, q, k, v, att, gate, up, w, logits, xq, xs, qq, prof, .. } = work;
        // Stage timing for the bench feature `prof`; without it these calls add nothing.
        let mut lap = crate::prof::Lap::start(prof, n);
        use crate::prof::Stage;
        for (j, &t) in tokens.iter().enumerate() {
            let col = res.get_mut(j * d..(j + 1) * d).ok_or(LmError::Work)?;
            if !self.embed.lookup(t, col) {
                return Err(LmError::Shape);
            }
        }
        lap.to(prof, Stage::Embed);
        // Per layer: [kv head][K, V][position] vectors of head_dim.
        let per_layer = nkv * 2 * ctx;
        let group = nh / nkv;
        for (li, l) in self.layers.iter().enumerate() {
            // A helper core reported gone may have left a piece of the last block unfinished: stop here.
            if self.mate.is_some_and(Mate::lost) {
                return Err(LmError::Work);
            }
            let (rs, xs_n) = (res.get(..n * d).ok_or(LmError::Work)?, xn.get_mut(..n * d).ok_or(LmError::Work)?);
            xs_n.copy_from_slice(rs);
            norm_cols(self.mate, xs_n, d, l.attn_norm, self.eps)?;
            lap.to(prof, Stage::Norm);
            {
                // Wq, Wk and Wv read the same input: it is quantised once.
                quantize_cols(self.mate, self.coarse, xn, d, n, xq, xs)?;
                lap.to(prof, Stage::Quantize);
                product(simd, self.coarse, self.mate, &l.wq, xq, xs, n, q, qd, Put::Set)?;
                product(simd, self.coarse, self.mate, &l.wk, xq, xs, n, k, kvd, Put::Set)?;
                product(simd, self.coarse, self.mate, &l.wv, xq, xs, n, v, kvd, Put::Set)?;
                lap.to(prof, Stage::AttnIn);
            }
            // Norms, rotary position, cache writes: every column at its own position first, so that
            // column j then attends over exactly what a one-token pass at pos + j would see.
            for j in 0..n {
                let p = pos + j;
                let rope = self.rope.get(p * hd / 2..(p + 1) * hd / 2).ok_or(LmError::Shape)?;
                for qh in q.get_mut(j * qd..(j + 1) * qd).ok_or(LmError::Work)?.chunks_exact_mut(hd) {
                    hp::rmsnorm(qh, l.q_norm, self.eps);
                    hp::rope_neox(qh, rope);
                }
                for g in 0..nkv {
                    let kh = k.get_mut(j * kvd + g * hd..j * kvd + (g + 1) * hd).ok_or(LmError::Shape)?;
                    hp::rmsnorm(kh, l.k_norm, self.eps);
                    hp::rope_neox(kh, rope);
                    for (which, src) in [(0usize, &*kh), (1, v.get(j * kvd + g * hd..j * kvd + (g + 1) * hd).ok_or(LmError::Shape)?)] {
                        let vec = li * per_layer + (g * 2 + which) * ctx + p;
                        let dst = kv.vals.get_mut(vec * hd..(vec + 1) * hd).ok_or(LmError::Shape)?;
                        let s = hp::kv_quant(src, dst).ok_or(LmError::Shape)?;
                        *kv.shifts.get_mut(vec).ok_or(LmError::Shape)? = s;
                    }
                }
            }
            // Attention, head by head. Each head of each column reads the cache and writes its own `head_dim`
            // values, so the work may be shared between two cores: half of the columns each (a prompt pass),
            // or half of the heads each (one column). The mate has scratch of its own: `up` is free until the
            // feed-forward block, and the quantised query is on the stack.
            let (kv_vals, kv_shifts): (&[i16], &[u8]) = (kv.vals, kv.shifts);
            let kvec0 = li * per_layer;
            // Columns `j0..j1`, heads `h0..h1` of each, into `out` (those values, column after column).
            // With grouped queries of two heads per key head and a second scratch (`pair`: a quantised query
            // and weights for the second head), the two heads of a key head are served by one pass over its
            // cached keys and values (`hp::attend_pair_with`: the same bits, half the reads). A head whose
            // partner is in another part, or any head without the second scratch, is served alone.
            let heads = |j0: usize, j1: usize, h0: usize, h1: usize, out: &mut [i64], qq: &mut [i32], w: &mut [i64], mut pair: Option<(&mut [i32], &mut [i64])>| -> Result<(), LmError> {
                for (j, col) in (j0..j1).zip(out.chunks_exact_mut((h1 - h0) * hd)) {
                    let p = pos + j;
                    let query = |h: usize| q.get(j * qd + h * hd..j * qd + (h + 1) * hd).ok_or(LmError::Shape);
                    let mut h = h0;
                    let mut rest = col;
                    while h < h1 {
                        let kvec = kvec0 + (h / group) * 2 * ctx;
                        let vvec = kvec + ctx;
                        let keys = kv_vals.get(kvec * hd..(kvec + p + 1) * hd).ok_or(LmError::Shape)?;
                        let kshifts = kv_shifts.get(kvec..=kvec + p).ok_or(LmError::Shape)?;
                        let vals = kv_vals.get(vvec * hd..(vvec + p + 1) * hd).ok_or(LmError::Shape)?;
                        let vshifts = kv_shifts.get(vvec..=vvec + p).ok_or(LmError::Shape)?;
                        let together = group == 2 && h % 2 == 0 && h + 1 < h1;
                        if let (true, Some((qq2, w2))) = (together, pair.as_mut()) {
                            let (o, tail) = core::mem::take(&mut rest).split_at_mut_checked(2 * hd).ok_or(LmError::Work)?;
                            let (oa, ob) = o.split_at_mut(hd);
                            if !hp::attend_pair_with(simd, [query(h)?, query(h + 1)?], keys, kshifts, vals, vshifts, p + 1, self.kq_scale, [&mut *qq, &mut **qq2], [&mut *w, &mut **w2], [oa, ob]) {
                                return Err(LmError::Shape);
                            }
                            rest = tail;
                            h += 2;
                        } else {
                            let (o, tail) = core::mem::take(&mut rest).split_at_mut_checked(hd).ok_or(LmError::Work)?;
                            if !hp::attend_with(simd, query(h)?, keys, kshifts, vals, vshifts, p + 1, self.kq_scale, qq, w, o) {
                                return Err(LmError::Shape);
                            }
                            rest = tail;
                            h += 1;
                        }
                    }
                }
                Ok(())
            };
            let all = att.get_mut(..n * qd).ok_or(LmError::Work)?;
            // What is shared out: columns (a prompt pass) or, for one column, heads. One part per core
            // serving, each with scratch of its own: the helpers use `up` and `gate`, which are free until
            // the feed-forward block, and a quantised query on the stack of whichever core runs the part.
            let (units, unit) = if n > 1 { (n, qd) } else { (nh, hd) };
            let scratch = hd <= SPLIT_HEAD_DIM && up.len() >= ctx && gate.len() >= ctx;
            // Attention is arithmetic over a cache a core's own caches mostly hold, not a read of the weights:
            // every core serving takes a part, also for one column, as for SwiGLU below. (The cap on
            // single-column work is for the matrix products; until 2026-12-15 it held an answer token's
            // attention to two cores as well.)
            // One column's heads are cut at a key head's boundary, so that no pair of query heads is split
            // and each cached key and value is still read once for both: `cut` is what a part is counted in.
            let cut = if n == 1 { group.max(1) } else { 1 };
            let wholes = units / cut;
            let np = self.mate.filter(|_| scratch).map_or(1, |m| 1 + m.helpers_for(false)).min(wholes).clamp(1, MAX_PARTS);
            let b1 = wholes / np * cut;
            let b2 = if np == 3 { b1 + (wholes - wholes / np) / 2 * cut } else { units };
            // Units `u0..u1` as columns and heads.
            let span = |u0: usize, u1: usize| if n > 1 { (u0, u1, 0, nh) } else { (0, 1, u0, u1) };
            match self.mate.filter(|_| np > 1) {
                Some(mate) => {
                    let (first, rest) = all.split_at_mut_checked(b1 * unit).ok_or(LmError::Work)?;
                    let (second, third) = rest.split_at_mut_checked((b2 - b1) * unit).ok_or(LmError::Work)?;
                    let (mut ra, mut rb, mut rc) = (Ok(()), Ok(()), Ok(()));
                    let ((a0, a1, a2, a3), (c0, c1, c2, c3), (e0, e1, e2, e3)) = (span(0, b1), span(b1, b2), span(b2, units));
                    // A helper's part, with its quantised queries in the frame of the core that runs it, and
                    // its scratch cut in two when it is long enough for the weights of two heads.
                    let part = |j0: usize, j1: usize, h0: usize, h1: usize, out: &mut [i64], w: &mut [i64]| -> Result<(), LmError> {
                        let mut own = [0i32; 2 * SPLIT_HEAD_DIM];
                        let (own, own2) = own.split_at_mut(SPLIT_HEAD_DIM);
                        let own = own.get_mut(..hd).ok_or(LmError::Work)?;
                        match w.split_at_mut_checked(ctx).filter(|(_, b)| b.len() >= ctx) {
                            Some((w1, w2)) => heads(j0, j1, h0, h1, out, own, w1, Some((own2.get_mut(..hd).ok_or(LmError::Work)?, w2))),
                            None => heads(j0, j1, h0, h1, out, own, w, None),
                        }
                    };
                    // The lead's second scratch, as below.
                    let mut own2 = [0i32; SPLIT_HEAD_DIM];
                    let second_scratch = own2.get_mut(..hd).zip(xn.get_mut(..ctx));
                    if np == 2 {
                        mate.join(|| ra = heads(a0, a1, a2, a3, first, qq, w, second_scratch), || rb = part(c0, c1, c2, c3, second, up));
                    } else {
                        mate.join3(|| ra = heads(a0, a1, a2, a3, first, qq, w, second_scratch), || rb = part(c0, c1, c2, c3, second, up), || rc = part(e0, e1, e2, e3, third, gate));
                    }
                    ra.and(rb).and(rc)?;
                }
                None => {
                    // The second head's scratch: its quantised query on the stack (a head no longer than
                    // `SPLIT_HEAD_DIM`), its weights in `xn`, which is free until the next norm.
                    let mut own2 = [0i32; SPLIT_HEAD_DIM];
                    let second_scratch = own2.get_mut(..hd).zip(xn.get_mut(..ctx));
                    heads(0, n, 0, nh, all, qq, w, second_scratch)?
                }
            }
            lap.to(prof, Stage::Attend);
            gemm(simd, self.coarse, self.mate, &l.wo, att, n, xq, xs, res, d, Put::Add)?;
            lap.to(prof, Stage::AttnOut);
            let (rs, xs_n) = (res.get(..n * d).ok_or(LmError::Work)?, xn.get_mut(..n * d).ok_or(LmError::Work)?);
            xs_n.copy_from_slice(rs);
            norm_cols(self.mate, xs_n, d, l.ffn_norm, self.eps)?;
            lap.to(prof, Stage::Norm);
            {
                // Wgate and Wup read the same input: it is quantised once.
                quantize_cols(self.mate, self.coarse, xn, d, n, xq, xs)?;
                lap.to(prof, Stage::Quantize);
                product(simd, self.coarse, self.mate, &l.w_gate, xq, xs, n, gate, ffn, Put::Set)?;
                product(simd, self.coarse, self.mate, &l.w_up, xq, xs, n, up, ffn, Put::Set)?;
                lap.to(prof, Stage::FfnIn);
            }
            {
                // SwiGLU is element by element: columns, or runs of the one column, go to the cores serving.
                let (g, u) = (gate.get_mut(..n * ffn).ok_or(LmError::Work)?, up.get(..n * ffn).ok_or(LmError::Work)?);
                let (units, unit) = if n > 1 { (n, ffn) } else { (ffn, 1) };
                // Arithmetic on what is already in the cache of each core: every core serving pays here, also for
                // one column, so the cap on single-column work does not apply.
                let (np, b1, b2) = bounds(self.mate, false, units);
                let (g0, gr) = g.split_at_mut_checked(b1 * unit).ok_or(LmError::Work)?;
                let (g1, g2) = gr.split_at_mut_checked((b2 - b1) * unit).ok_or(LmError::Work)?;
                let (u0, ur) = u.split_at_checked(b1 * unit).ok_or(LmError::Work)?;
                let (u1, u2) = ur.split_at_checked((b2 - b1) * unit).ok_or(LmError::Work)?;
                let parts = [Some((g0, u0)), (np > 1).then_some((g1, u1)), (np > 2).then_some((g2, u2))];
                if !fan(self.mate.filter(|_| np > 1), parts, |(g, u): (&mut [i64], &[i64])| hp::swiglu(g, u)) {
                    return Err(LmError::Shape);
                }
            }
            lap.to(prof, Stage::Swiglu);
            gemm(simd, self.coarse, self.mate, &l.w_down, gate, n, xq, xs, res, d, Put::Add)?;
            lap.to(prof, Stage::FfnOut);
        }
        let hm = self.head.as_ref().unwrap_or(&self.embed);
        let vocab = dm.vocab;
        // Final norm only for the columns the head reads.
        let first = match head {
            Head::Skip => return Ok(()),
            Head::Last => n - 1,
            _ => 0,
        };
        let m = n - first;
        let (rs, xs_n) = (res.get(first * d..n * d).ok_or(LmError::Work)?, xn.get_mut(..m * d).ok_or(LmError::Work)?);
        xs_n.copy_from_slice(rs);
        norm_cols(self.mate, xs_n, d, self.final_norm, self.eps)?;
        lap.to(prof, Stage::Norm);
        // The head takes the several-column kernels on one core as on three, pruned or whole (CM5 2026-12-08: 20.4
        // against 24.9 ms on one core, 10.7 against 12.5 on three). A free-text token is `Head::All`, a product of
        // one column: without this it took the single-column kernels on one core (CM5 2026-12-09, HomePods' H-1
        // row: the head stayed at 24.8 ms).
        match head {
            Head::Rows(list) => {
                let lg = logits.get_mut(..vocab).ok_or(LmError::Work)?;
                lg.fill(i64::MIN);
                quantize_cols(self.mate, self.coarse, xn, d, 1, xq, xs)?;
                let acts = acts_of(xq, xs, d, 1)?;
                let a = *acts.first().ok_or(LmError::Work)?;
                let sink = |r: usize, val: i64| {
                    if let Some(o) = lg.get_mut(r) {
                        *o = val;
                    }
                };
                if !hm.apply_rows(simd.batch_only(), self.coarse, &a, list, sink) {
                    return Err(LmError::Shape);
                }
            }
            Head::Cols(cols) => {
                // The pruned columns first, from one quantisation of all of them; a full column then goes
                // through the batched product alone, which quantises its input again.
                quantize_cols(self.mate, self.coarse, xn, d, n, xq, xs)?;
                {
                    let acts = acts_of(xq, xs, d, n)?;
                    for (j, (c, a)) in cols.iter().zip(acts.iter()).enumerate() {
                        let Col::Rows(list) = c else { continue };
                        let lg = logits.get_mut(j * vocab..(j + 1) * vocab).ok_or(LmError::Work)?;
                        lg.fill(i64::MIN);
                        let sink = |r: usize, val: i64| {
                            if let Some(o) = lg.get_mut(r) {
                                *o = val;
                            }
                        };
                        if !hm.apply_rows(simd.batch_only(), self.coarse, a, list, sink) {
                            return Err(LmError::Shape);
                        }
                    }
                }
                for (j, c) in cols.iter().enumerate() {
                    if matches!(c, Col::All) {
                        let x = xn.get(j * d..(j + 1) * d).ok_or(LmError::Work)?;
                        let out = logits.get_mut(j * vocab..(j + 1) * vocab).ok_or(LmError::Work)?;
                        gemm(simd.batch_only(), self.coarse, self.mate, hm, x, 1, xq, xs, out, vocab, Put::Set)?;
                    }
                }
            }
            _ => {
                // Head::All writes column j at j; Head::Last writes its single column at n - 1.
                let base = first * vocab;
                let out = logits.get_mut(base..base + m * vocab).ok_or(LmError::Work)?;
                gemm(simd.batch_only(), self.coarse, self.mate, hm, xn, m, xq, xs, out, vocab, Put::Set)?;
            }
        }
        lap.to(prof, Stage::Head);
        Ok(())
    }

    /// One decode step: feed `token` at `pos`, update the cache, return the greedy next token. Logits
    /// (Q16) are left in `work.logits` (column 0).
    pub fn step(&self, simd: Simd, token: usize, pos: usize, kv: &mut Kv, work: &mut Work) -> Result<usize, LmError> {
        self.forward(simd, &[token], pos, kv, work, Head::All)?;
        hp::argmax(work.logits_of(0, self.dims.vocab)).ok_or(LmError::Shape)
    }

    /// Feed a prompt in batches (weights read once per batch); returns the greedy next token after it.
    pub fn prefill(&self, simd: Simd, prompt: &[u32], kv: &mut Kv, work: &mut Work) -> Result<usize, LmError> {
        let b = work.batch;
        let mut toks = [0usize; MAX_BATCH];
        let mut pos = 0usize;
        for chunk in prompt.chunks(b) {
            for (d, &t) in toks.iter_mut().zip(chunk) {
                *d = t as usize;
            }
            let last = pos + chunk.len() == prompt.len();
            self.forward(simd, toks.get(..chunk.len()).ok_or(LmError::Work)?, pos, kv, work, if last { Head::Last } else { Head::Skip })?;
            pos += chunk.len();
        }
        let n = prompt.len().checked_sub(1).ok_or(LmError::Token)? % b;
        hp::argmax(work.logits_of(n, self.dims.vocab)).ok_or(LmError::Shape)
    }

    /// Greedy generation: feed `prompt`, then generate until `stop`, a full context or `out` is full.
    /// Returns the number of generated tokens written to `out`.
    pub fn generate(&self, simd: Simd, prompt: &[u32], stop: &[u32], kv: &mut Kv, work: &mut Work, out: &mut [u32]) -> Result<usize, LmError> {
        self.check()?;
        if prompt.is_empty() {
            return Ok(0);
        }
        let mut next = self.prefill(simd, prompt, kv, work)?;
        let mut pos = prompt.len();
        let mut n = 0;
        while n < out.len() {
            let tok = u32::try_from(next).map_err(|_| LmError::Token)?;
            if let Some(slot) = out.get_mut(n) {
                *slot = tok;
            }
            n += 1;
            if stop.contains(&tok) || pos >= self.dims.max_ctx {
                break;
            }
            next = self.step(simd, next, pos, kv, work)?;
            pos += 1;
        }
        Ok(n)
    }
}
