// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The engine job as one call over raw regions (ADR 0060 stage S2b).
//!
//! A worker core's engine image has no writable data of its own (S1b unmaps `.data`/`.bss`, S2a's link map
//! refuses them), so everything the engine reads or writes comes in through the call:
//!
//! | Region | Access | What it is |
//! |---|---|---|
//! | model | read | the bundle payload core 0 verified and admitted (model, tokenizer tables, RoPE pairs, packed matrices) |
//! | arena | read, write | all of the engine's memory; [`arena_need`] says how much before anything starts |
//! | window | read | holds the prompt at `a`, length `b` |
//! | result | write | a 16-byte header of counters, then the answer |
//! | progress, cancel | write / read | one word each, shared with core 0 |
//!
//! [`reserve`] bounds the model region and the arena from the signed header alone, before the payload is read.
//!
//! [`run`] is the safe form over slices. [`engine_infer`] is the same over pointers, C ABI, integers and
//! pointers only, for the image's entry stub. The only `unsafe` in the Conductor's engine path is here: turning
//! the caller's pointers into slices, and giving the arena's bytes their types.
//!
//! Each call opens the model again from the regions. With [`run`] and [`engine_infer`] it also starts from an
//! empty cache, so a call depends on nothing but its arguments: the same regions and prompt give the same bytes
//! on any core.
//!
//! [`run_kept`] and [`engine_infer_kept`] give the same bytes and feed less: the cache one job leaves in the
//! arena serves the next job as far as the two prompts start with the same tokens (the system prompt and the
//! framing, for the explainer). The state that outlives the call is the arena itself and one 32-byte block the
//! caller owns, [`Kept`]. The engine image still has no writable data.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use conductor_p0::core_job::{self, status, Link};
use conductor_p0::{P0Executor, MAX_ANSWER_TOKENS};
use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicU32};
use neuro_gguf::hnx::reopen_bundle;
use neuro_gguf::p0::{self, Mem, Session};
use neuro_kernels::pair::Mate;
use neuro_kernels::Simd;
use neuro_lm::qwen3::Layer;

pub use conductor_p0::core_job::{op, refused_with, CANCELLED, HEADER};

/// With the bench feature `prof`: the last this many bytes of a job's result region hold the stage timing of
/// the job's forward passes, as `neuro_lm::prof::Prof::write` lays it out (little-endian `u64`s: for passes
/// of one column and then for passes of several, the pass count and ten stage tick counts; then the clock's
/// ticks per second). The names of the stages are `neuro_lm::prof::NAMES`. The answer has that much less room.
/// Without the feature the result region is the answer's alone and nothing is timed.
pub const PROF_BYTES: usize = neuro_lm::prof::BYTES;

/// Refusals of this layer, in the same status space as the engine's (`status::REFUSED | code`).
pub mod code {
    /// The model region is not an admitted bundle for this context.
    pub const MODEL: u16 = 0x0301;
    /// The arena is smaller than [`super::arena_need`] says.
    pub const ARENA: u16 = 0x0302;
    /// The kernel set asked for is not one this build has (`path` in [`super::InferArgs`]).
    pub const KERNELS: u16 = 0x0303;
    /// The limits are out of range.
    pub const LIMITS: u16 = 0x0304;
    /// A null pointer where a region is required.
    pub const NULL: u16 = 0x0305;
    /// A helper core was reported gone during the job ([`super::engine_helper_lost`]). There is no answer and
    /// the kept cache is empty; the same job may be run again.
    pub const HELPER: u16 = 0x0306;
    // 0x0310 is taken: `conductor_core::frame::error::DEADLINE`, the node's "cut at the deadline".
}

/// Kernel sets, numbered as `heqk_worker::job::path`.
pub mod path {
    pub const SCALAR: u32 = 0;
    /// NEON without the dot-product extension, for cores that do not have it (Cortex-A72, A53). The same answers.
    pub const NEON: u32 = 1;
    /// NEON with the dot-product extension. The caller has checked that the core has it.
    pub const SDOT: u32 = 2;
    /// AVX2, on x86-64 (`neuro_kernels::Simd::avx2`). The caller has checked that the core has it and that the 256-bit
    /// registers are enabled: [`for_x86`]. The same answers.
    pub const AVX2: u32 = 3;

    /// The fastest kernel set a core can run, from its own `ID_AA64PFR0_EL1` and `ID_AA64ISAR0_EL1`. The choice follows
    /// what the core says it has, never which board it is on. The answers do not depend on it. [`SCALAR`] for a build
    /// of this crate that has no NEON kernels, whatever the core says.
    pub const fn for_core(pfr0: u64, isar0: u64) -> u32 {
        let (simd, dot) = ((pfr0 >> 20) & 0xF, (isar0 >> 44) & 0xF);
        if !cfg!(all(target_arch = "aarch64", target_feature = "neon")) || simd == 0xF {
            SCALAR
        } else if dot == 0 {
            NEON
        } else {
            SDOT
        }
    }

    /// [`for_core`] for an x86-64 core: from `CPUID.1:ECX`, `CPUID.7.0:EBX` and the core's `XCR0`. `XCR0` can be read only
    /// where `CPUID.1:ECX[27]` is set; give 0 otherwise. AVX2 counts only with both register halves enabled there.
    pub const fn for_x86(leaf1_ecx: u32, leaf7_ebx: u32, xcr0: u64) -> u32 {
        let (osxsave, avx, avx2) = (leaf1_ecx >> 27 & 1, leaf1_ecx >> 28 & 1, leaf7_ebx >> 5 & 1);
        if cfg!(all(target_arch = "x86_64", target_feature = "sse2")) && osxsave & avx & avx2 == 1 && xcr0 & 6 == 6 {
            AVX2
        } else {
            SCALAR
        }
    }

    /// A flag, added to a kernel set: the cheaper matrix product (`neuro_kernels::kqf`), whose answers are
    /// not the exact product's. **Which product a model runs under is the model's, not the caller's:** the
    /// executive sets this flag exactly when the model's signed header carries
    /// `neuro_hnx::feature::PRODUCT_KQF`, and [`super::product_path`] is how. (A bench that times both
    /// products on one file sets it by hand.)
    pub const COARSE: u32 = 0x100;
    /// A flag, added to a kernel set: a pass over a single column, which is every answer token, is cut into
    /// at most two parts, however many helpers serve. The answers do not depend on it, so it is the caller's
    /// to set: on the CM5 an answer token on three cores costs 152 ms without it and 131 to 136 ms with it.
    pub const LONE2: u32 = 0x200;
    /// Three bits, added to a NEON kernel set: ask the cache for a packed matrix's weights this far ahead of
    /// where they are being read (`neuro_kernels::Simd::ahead`). 0: no hint. The answers do not depend on
    /// it, so it is the caller's to set.
    ///
    /// Measured on the CM5 (HomePods, 2026-12-08, the explainer's reference job, cheaper product, every
    /// answer golden): a prompt pass 711 ms with no hint, 699 at 256 bytes, 677 at 512, 668 at 1,024 on three
    /// cores (998, 985, 955, 942 on two); an answer token 129 to 131 ms in every row. So the hint helps the
    /// prompt (6 % at 1,024 and still falling) and not the answer. 2,048 and 4,096 were added after that
    /// run and are not measured.
    pub const AHEAD_MASK: u32 = 0x1C00;
    pub const AHEAD_256: u32 = 0x400;
    pub const AHEAD_512: u32 = 0x800;
    pub const AHEAD_1024: u32 = 0xC00;
    pub const AHEAD_2048: u32 = 0x1000;
    pub const AHEAD_4096: u32 = 0x1400;

    /// A flag, added to a NEON kernel set: a pass over one column uses the several-column kernels with one
    /// column (`neuro_kernels::Simd::batch_only`). The answers do not depend on it. A bench flag. Without
    /// it the model already picks per pass from the CM5's rows of 2026-12-08: batch kernels when a column is
    /// split between cores and for the pruned head, single-column kernels for a column alone on one core.
    pub const BATCH1: u32 = 0x2000;

    /// The distance in bytes that a path's [`AHEAD_MASK`] bits ask for.
    pub const fn ahead_bytes(path: u32) -> u16 {
        match path & AHEAD_MASK {
            AHEAD_256 => 256,
            AHEAD_512 => 512,
            AHEAD_1024 => 1024,
            AHEAD_2048 => 2048,
            AHEAD_4096 => 4096,
            // The two values above 4,096 are not distances: no hint, and no refusal (a hint is never needed).
            _ => 0,
        }
    }
}

/// The feature bits of a signed header that say something about the matrix product, which this engine can
/// serve: what an executive adds to the features it offers a model at load
/// (`neuro_hnx::Platform::features`), next to the turn's bit ([`turn_feature`]). An engine build from before
/// the cheaper product has no such constant and offers nothing, so it refuses a model that carries the bit.
pub const PRODUCT_FEATURES: u32 = neuro_gguf::hnx::feature::PRODUCT_KQF;

/// The flags to add to a job's kernel set for a model whose signed header has `required_features`:
/// [`path::COARSE`] if the model was made for the cheaper product, nothing otherwise. The executive that
/// loaded the model calls this with the header it verified; the engine sees only the payload and cannot.
pub const fn product_path(required_features: u32) -> u32 {
    if required_features & neuro_gguf::hnx::feature::PRODUCT_KQF != 0 {
        path::COARSE
    } else {
        0
    }
}

/// Whether this build has the feature `coarse-bench`. Since 2026-12-06 the flags of [`path`] are understood
/// in every build, so this says nothing about them any more; it is kept for a bench line that prints it.
pub const COARSE_BENCH: bool = cfg!(feature = "coarse-bench");

/// The role bit (`neuro_hnx::feature::TURN_EXPLAIN` / `TURN_INVESTIGATE`) a model must be loaded under to serve
/// the worker op `job_op`; 0 for an op that is not an engine job. The executive that loads a model for an op
/// offers this bit as its platform feature, so the loader refuses a model signed for the other turn.
pub const fn turn_feature(job_op: u32) -> u32 {
    match job_op {
        op::ENGINE_INFER => neuro_gguf::hnx::feature::TURN_EXPLAIN,
        op::ENGINE_INVESTIGATE => neuro_gguf::hnx::feature::TURN_INVESTIGATE,
        _ => 0,
    }
}

/// Prompt tokens fed per pass.
pub const BATCH: usize = 16;
/// Scratch for normalising a prompt: code points and bytes.
const CPS: usize = 1 << 16;
const BUF: usize = 1 << 16;
/// Bound on the allowed-token list of one answer step.
const LIST: usize = 8192;
/// The largest answer bound a caller may ask for, in tokens.
pub const MAX_ANSWER_LIMIT: u32 = 4096;
/// Bytes the arena may lose to alignment: one gap per carved slice.
const SLACK: usize = 16 * 16;

/// What the caller fixes for a session of a model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Limits {
    /// The context the bundle was admitted at.
    pub max_ctx: u32,
    /// Bound on the answer in tokens; 0 is Neuro's bound, `conductor_p0::MAX_ANSWER_TOKENS` (320).
    pub max_answer: u32,
}

impl Limits {
    fn answer(self) -> Option<usize> {
        match self.max_answer {
            0 => Some(MAX_ANSWER_TOKENS),
            n if n <= MAX_ANSWER_LIMIT => usize::try_from(n).ok(),
            _ => None,
        }
    }
}

const fn refused(c: u16) -> u32 {
    status::REFUSED | c as u32
}

/// Bytes of arena a job on this model needs. Integer arithmetic only, so core 0 can call it before it grants the
/// region. `Err` is a status ([`code::MODEL`], [`code::LIMITS`]).
pub fn arena_need(model: &[u8], limits: Limits) -> Result<u64, u32> {
    let answer = limits.answer().ok_or(refused(code::LIMITS))?;
    let ctx = usize::try_from(limits.max_ctx).map_err(|_| refused(code::LIMITS))?;
    let ad = reopen_bundle(model, ctx).map_err(|_| refused(code::MODEL))?;
    let fixed = (CPS + LIST + answer).saturating_mul(4).saturating_add(BUF).saturating_add(SLACK);
    u64::try_from(p0::sizes(&ad.hparams, BATCH).bytes().saturating_add(fixed)).map_err(|_| refused(code::LIMITS))
}

/// The largest layer table [`reserve`] allows for. A model with more blocks still runs if the arena it is given
/// covers [`arena_need`]; only the early bound does not hold for it.
pub const RESERVED_LAYERS: usize = 128;
/// Memory is granted in pages of this size.
pub const PAGE: u64 = 4096;

/// What the signed header says about a language model's memory (`neuro_hnx::Manifest`, the four fields that
/// count here). Admission has checked nothing yet when it reads these; `neuro_gguf::hnx::admit` later proves
/// they were true, or refuses the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Declared {
    pub payload_bytes: u64,
    pub arena_bytes: u32,
    pub state_bytes_per_session: u32,
    pub max_context: u32,
}

/// Memory to set aside for one model on a worker core, in whole pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reserve {
    /// The read-only model region: the payload.
    pub model: u64,
    /// The read-write arena: not less than [`arena_need`] will ask once the payload is loaded.
    pub arena: u64,
}

impl Reserve {
    pub fn total(self) -> u64 {
        self.model.saturating_add(self.arena)
    }

    /// Two models loaded side by side and run one at a time on the same core: both model regions, one arena.
    pub fn sharing_arena(self, other: Reserve) -> Reserve {
        Reserve { model: self.model.saturating_add(other.model), arena: self.arena.max(other.arena) }
    }
}

const fn pages(n: u64) -> u64 {
    n.saturating_add(PAGE - 1) / PAGE * PAGE
}

/// What to set aside for a model, from its header alone: before a byte of the payload is read from storage,
/// so a device without the memory refuses at once and reserves nothing (ADR 0061 D4). Integer arithmetic only.
///
/// For a model of at most [`RESERVED_LAYERS`] blocks whose manifest admission accepts, `arena` is not less than
/// [`arena_need`] of the loaded payload under the same `limits`. The caller still asks [`arena_need`] after the
/// load and refuses the model if it is more: the header is a promise until admission has checked it.
/// `Err` is a status ([`code::LIMITS`]: the limits are out of range or are not the context the header declares).
pub fn reserve(declared: Declared, limits: Limits) -> Result<Reserve, u32> {
    let answer = limits.answer().ok_or(refused(code::LIMITS))?;
    if limits.max_ctx == 0 || limits.max_ctx != declared.max_context || declared.payload_bytes == 0 {
        return Err(refused(code::LIMITS));
    }
    // The session (`p0::Sizes::bytes`): the manifest's arena is the pass scratch and the RoPE table, its state
    // the KV cache; the token lists (`ids`, `prev`) are two words per position; then the layer table.
    const { assert!(BATCH <= neuro_lm::qwen3::MAX_BATCH) };
    let tokens = u64::from(declared.max_context).saturating_mul(8);
    let layers = (RESERVED_LAYERS as u64).saturating_mul(size_of::<Layer>() as u64);
    let fixed = (CPS + LIST + answer).saturating_mul(4).saturating_add(BUF).saturating_add(SLACK) as u64;
    let arena = u64::from(declared.arena_bytes).saturating_add(u64::from(declared.state_bytes_per_session)).saturating_add(tokens).saturating_add(layers).saturating_add(fixed);
    Ok(Reserve { model: pages(declared.payload_bytes), arena: pages(arena) })
}

/// Types every bit pattern is a valid value of, with no padding: bytes may be read as them.
///
/// # Safety
/// The implementor is such a type.
unsafe trait Plain: Copy {}
// SAFETY: integers, and a pair of the same integer (size 8, align 4, no padding).
unsafe impl Plain for u8 {}
unsafe impl Plain for i8 {}
unsafe impl Plain for i16 {}
unsafe impl Plain for i32 {}
unsafe impl Plain for u32 {}
unsafe impl Plain for i64 {}
unsafe impl Plain for (i32, i32) {}

/// Hands out the arena front to back, each piece once.
struct Carver<'a> {
    rest: &'a mut [u8],
}

impl<'a> Carver<'a> {
    /// The next `n * size` bytes at alignment `align`, removed from the arena.
    fn bytes(&mut self, n: usize, size: usize, align: usize) -> Option<&'a mut [u8]> {
        let rest = core::mem::take(&mut self.rest);
        let pad = rest.as_ptr().align_offset(align);
        let len = n.checked_mul(size)?;
        let (piece, tail) = rest.get_mut(pad..)?.split_at_mut_checked(len)?;
        self.rest = tail;
        Some(piece)
    }

    fn take<T: Plain>(&mut self, n: usize) -> Option<&'a mut [T]> {
        let piece = self.bytes(n, size_of::<T>(), align_of::<T>())?;
        // SAFETY: `piece` is `n * size_of::<T>()` bytes, aligned for `T`, borrowed exclusively for `'a` and no
        // longer reachable through the carver; any bytes are a valid `T` (`Plain`).
        Some(unsafe { core::slice::from_raw_parts_mut(piece.as_mut_ptr().cast::<T>(), n) })
    }

    /// The layer table, every entry set to the empty layer (a `Layer` holds references, so its bytes are
    /// written before they are read).
    fn layers(&mut self, n: usize) -> Option<&'a mut [Layer<'a>]> {
        let piece = self.bytes(n, size_of::<Layer>(), align_of::<Layer>())?;
        let at = piece.as_mut_ptr().cast::<Layer<'a>>();
        for i in 0..n {
            // SAFETY: `at.add(i)` is inside `piece` (`n` entries), aligned, and written before any read.
            unsafe { at.add(i).write(Layer::EMPTY) };
        }
        // SAFETY: `n` initialised entries, exclusively borrowed for `'a`.
        Some(unsafe { core::slice::from_raw_parts_mut(at, n) })
    }
}

/// What one job left in the arena for the next: 32 bytes the caller owns, next to the arena it describes.
///
/// All zero is "nothing kept", and that is what the caller writes whenever it loads a model, grants or moves
/// the arena, or lets anything else write to it. The engine reads the block at the start of a job, clears it
/// while the job runs (a core that faults in a job leaves nothing kept) and writes it again at the end.
///
/// The engine compares the block with the call (context, arena address, model length, and a mark of the
/// model: its address and bytes sampled across it) and starts from an empty cache when they differ. So a second
/// model that takes over the same arena, even one of the same length, starts from an empty cache. The mark is
/// a sample, not a digest: it cannot see that every byte of the arena or the model is the one it left, and
/// that stays the caller's promise. A block that claims a cache the arena does not hold gives a wrong answer,
/// not a fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Kept {
    tag: u32,
    /// Leading tokens whose positions the cache holds.
    tokens: u32,
    max_ctx: u32,
    /// [`model_mark`] of the model the cache was computed with; never 0 in a block this build wrote.
    model_mark: u32,
    arena: u64,
    model_len: u64,
}

impl Kept {
    /// Nothing kept: the next job feeds its whole prompt.
    pub const EMPTY: Kept = Kept { tag: 0, tokens: 0, max_ctx: 0, model_mark: 0, arena: 0, model_len: 0 };
    /// Marks a block this build wrote. It changes with the arena's layout ([`BATCH`] is part of it).
    const TAG: u32 = 0x314B_5148;

    /// Tokens the next job may find already in the cache.
    pub fn tokens(&self) -> u32 {
        if self.tag == Self::TAG {
            self.tokens
        } else {
            0
        }
    }

    fn of(tokens: usize, max_ctx: u32, arena: u64, model_len: u64, model_mark: u32) -> Kept {
        Kept { tag: Self::TAG, tokens: u32::try_from(tokens).unwrap_or(0), max_ctx, model_mark, arena, model_len }
    }

    /// The tokens to take up, if this block describes this call.
    fn matching(&self, max_ctx: u32, arena: u64, model_len: u64, model_mark: u32) -> usize {
        let same = self.tag == Self::TAG && self.model_mark == model_mark && self.max_ctx == max_ctx && self.arena == arena && self.model_len == model_len;
        if same {
            usize::try_from(self.tokens).unwrap_or(0)
        } else {
            0
        }
    }
}

/// Which model a kept cache belongs to, in 32 bits: where the model region is, how long it is, and eight bytes
/// at each of 256 places spread evenly over it (FNV-1a). Two fine-tunes of one base model have the same length
/// and layout and differ in every matrix, so the samples tell them apart; the address tells apart two models
/// that are both resident. Never 0.
fn model_mark(model: &[u8]) -> u32 {
    const PLACES: usize = 256;
    let mut h: u32 = 0x811C_9DC5;
    let mut eat = |bytes: &[u8]| {
        for b in bytes {
            h = (h ^ u32::from(*b)).wrapping_mul(0x0100_0193);
        }
    };
    eat(&(model.as_ptr() as usize as u64).to_le_bytes());
    eat(&(model.len() as u64).to_le_bytes());
    let step = (model.len() / PLACES).max(1);
    for chunk in model.chunks(step).take(PLACES) {
        eat(chunk.get(chunk.len().saturating_sub(8)..).unwrap_or(chunk));
    }
    h | 1
}

/// [`model_mark`] as a kept cache carries it, for the matrix product the job runs under: the two products'
/// marks differ, and neither is 0 (the low bit stays set).
const fn product_mark(mark: u32, coarse: bool) -> u32 {
    if coarse {
        mark ^ 0x8000_0000
    } else {
        mark
    }
}

/// One engine job, over slices.
pub struct Job<'a, 'l> {
    /// The admitted bundle's payload.
    pub model: &'a [u8],
    /// The engine's memory for this call; at least [`arena_need`] bytes. Its contents on entry do not matter.
    pub arena: &'a mut [u8],
    pub limits: Limits,
    pub simd: Simd,
    /// `op`, `a`, `b` of the executive's job.
    pub op: u32,
    pub a: u64,
    pub b: u64,
    pub link: Link<'l>,
    pub result: &'l mut [u8],
}

/// Run one job. Returns `(status, value)` for the executive's `Done`: on `OK`, `value` is the answer's length
/// after the 16-byte header in `result`.
pub fn run(job: Job<'_, '_>) -> (u32, u64) {
    run_on(job, None, None, false, 0)
}

/// [`run`], taking up the cache the last job left in `job.arena` and leaving this job's for the next. The
/// answer is the one [`run`] gives; the fourth counter of the result header says how many prompt tokens were
/// not fed again. See [`Kept`] for what the caller promises.
pub fn run_kept(job: Job<'_, '_>, kept: &mut Kept) -> (u32, u64) {
    run_on(job, Some(kept), None, false, 0)
}

/// [`run_kept`] with a second core for the matrix products: while this job runs, another core may call
/// [`help`] on the same `mate`. The answer and the counters are those of [`run_kept`]; a helper that never
/// comes, or leaves, changes only the time.
pub fn run_kept_with<'a>(job: Job<'a, '_>, kept: &mut Kept, mate: &'a Mate) -> (u32, u64) {
    run_on(job, Some(kept), Some(mate), false, 0)
}

/// [`run`], [`run_kept`] or [`run_kept_with`] by what is given, under the exact matrix product or, with
/// `coarse`, the cheaper one (what [`path::COARSE`] asks of [`engine_infer`]); `lone_parts` is
/// [`Mate::set_lone_parts`] for the job (0: no cap). A cache kept under one product is not taken up under the
/// other. A model that is not in the packed `Q4_K` / `Q6_K` layout has no cheaper product: the job then ends
/// as the engine's own refusal.
pub fn run_bench<'a>(job: Job<'a, '_>, kept: Option<&mut Kept>, mate: Option<&'a Mate>, coarse: bool, lone_parts: u32) -> (u32, u64) {
    run_on(job, kept, mate, coarse, lone_parts)
}

/// The second core's side of [`run_kept_with`]: take matrix halves from `mate` until `stop` is set. Uses no
/// arena, no model handle and no result window of its own: it reads the model and the lead's activations and
/// writes into the lead's working memory, through references the lead hands over for one product at a time.
/// So this core must see the model region and the lead's arena at the lead's addresses, and have FP/SIMD
/// enabled as the lead has.
pub fn help(mate: &Mate, stop: &AtomicBool) {
    mate.serve(|| stop.load(core::sync::atomic::Ordering::Acquire));
}

fn run_on<'a>(job: Job<'a, '_>, kept: Option<&mut Kept>, mate: Option<&'a Mate>, coarse: bool, lone_parts: u32) -> (u32, u64) {
    let Job { model, arena, limits, simd, op: job_op, a, b, link, result } = job;
    if !matches!(job_op, op::ENGINE_INFER | op::ENGINE_INVESTIGATE) {
        return (status::UNKNOWN_OP, 0);
    }
    let (Some(answer), Ok(ctx)) = (limits.answer(), usize::try_from(limits.max_ctx)) else {
        return (refused(code::LIMITS), 0);
    };
    let Ok(ad) = reopen_bundle(model, ctx) else {
        return (refused(code::MODEL), 0);
    };
    let z = p0::sizes(&ad.hparams, BATCH);
    // What a kept cache is tied to. The address counts: the pieces are aligned from where the arena starts.
    // The product counts too: a cache computed under one is not the other's (the mark stays odd, so never 0).
    let key = (limits.max_ctx, arena.as_ptr() as usize as u64, model.len() as u64, product_mark(model_mark(model), coarse));
    let mut c = Carver { rest: arena };
    let mut carve = || {
        Some((
            Mem {
                layers: c.layers(z.layers)?,
                rope: c.take(z.rope)?,
                kv_vals: c.take(z.kv_vals)?,
                kv_shifts: c.take(z.kv_shifts)?,
                work_i64: c.take(z.work_i64)?,
                work_i8: c.take(z.work_i8)?,
                work_pairs: c.take(z.work_pairs)?,
                work_i32: c.take(z.work_i32)?,
                ids: c.take(z.ids)?,
                prev: c.take(z.prev)?,
                list: c.take(LIST)?,
                out: c.take(answer)?,
            },
            c.take::<u32>(CPS)?,
            c.take::<u8>(BUF)?,
        ))
    };
    let Some((mem, cps, buf)) = carve() else {
        return (refused(code::ARENA), 0);
    };
    let Ok(mut session) = Session::open(&ad, simd, BATCH, mem) else {
        return (refused(code::MODEL), 0);
    };
    session.set_coarse(coarse);
    // No clock on a compute core: the times in a result are core 0's to measure.
    let mut engine = P0Executor::new(session, [0; 32], cps, buf, || 0).with_max_answer(answer).with_mate(mate);
    if let Some(m) = mate {
        m.begin();
        m.set_lone_parts(lone_parts);
    }
    // A helper core reported gone may have left a piece unfinished: whatever the job says, it has no answer.
    let lost = || mate.is_some_and(Mate::lost);
    // The bench feature `prof`: the tail of the result region is kept for the stage timing table.
    #[cfg(feature = "prof")]
    let (result, prof_out) = match result.len().checked_sub(PROF_BYTES).filter(|n| *n >= HEADER) {
        Some(n) => {
            let (r, t) = result.split_at_mut(n);
            (r, Some(t))
        }
        None => (result, None),
    };
    let Some(kept) = kept else {
        let done = core_job::run(&mut engine, job_op, a, b, link, result);
        #[cfg(feature = "prof")]
        if let Some(t) = prof_out {
            engine.prof().write(t);
        }
        return if lost() { (refused(code::HELPER), 0) } else { done };
    };
    engine.resume(kept.matching(key.0, key.1, key.2, key.3));
    // Nothing is kept while the job writes the cache.
    *kept = Kept::EMPTY;
    let done = core_job::run(&mut engine, job_op, a, b, link, result);
    #[cfg(feature = "prof")]
    if let Some(t) = prof_out {
        engine.prof().write(t);
    }
    if lost() {
        // The cache may hold a half-written block: nothing of it is kept.
        return (refused(code::HELPER), 0);
    }
    *kept = Kept::of(engine.suspend(), key.0, key.1, key.2, key.3);
    done
}

/// The arguments of [`engine_infer`]: regions as pointer and length, the job, and where the value goes.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct InferArgs {
    pub model: *const u8,
    pub model_len: u64,
    pub arena: *mut u8,
    pub arena_len: u64,
    pub window: *const u8,
    pub window_len: u64,
    pub result: *mut u8,
    pub result_len: u64,
    /// Answer tokens so far, written after every pass.
    pub progress: *const AtomicU32,
    /// One byte, 0 or 1: set to 1 by core 0 to stop the job. Read after every pass.
    pub cancel: *const AtomicBool,
    /// Receives the job's value (the answer's length on `OK`, else 0).
    pub value: *mut u64,
    pub a: u64,
    pub b: u64,
    pub limits: Limits,
    /// The executive's job op.
    pub op: u32,
    /// The kernel set ([`path`]).
    pub path: u32,
}

/// [`run`] for an engine image's entry stub. Returns the status.
///
/// # Safety
/// - `args` points to a readable `InferArgs`.
/// - `model` and `window` are readable for their lengths; `arena` and `result` are writable for theirs; no two of
///   the four regions overlap, and nothing else reads or writes `arena` or `result` during the call.
/// - `progress`, `cancel` and `value` point to live words; `cancel` holds 0 or 1.
/// - With `path::NEON` or `path::SDOT`, the calling core has FP/SIMD enabled; with `path::SDOT` also the dot-product
///   extension. With `path::AVX2` it has AVX2, and its 256-bit registers are enabled.
pub unsafe extern "C" fn engine_infer(args: *const InferArgs) -> u32 {
    if args.is_null() {
        return refused(code::NULL);
    }
    // SAFETY: the caller's first promise.
    let g = unsafe { *args };
    if g.model.is_null() || g.arena.is_null() || g.window.is_null() || g.result.is_null() || g.progress.is_null() || g.cancel.is_null() || g.value.is_null() {
        return refused(code::NULL);
    }
    // SAFETY: the caller's promises, passed on.
    let (st, value) = unsafe { over_pointers(&g, None, None) };
    // SAFETY: `value` points to a live word. It is written on every path, so the caller never reads a stale one.
    unsafe { g.value.write(value) };
    st
}

/// [`run_kept`] for an engine image's entry stub: [`engine_infer`] with the cache kept between calls.
///
/// # Safety
/// As [`engine_infer`], and:
/// - `kept` points to a live, writable [`Kept`] that nothing else reads or writes during the call;
/// - the block is all zero, or it is as the last call with this `arena` left it, and since that call nothing
///   has written to `arena`, and `model` holds the same bytes.
pub unsafe extern "C" fn engine_infer_kept(args: *const InferArgs, kept: *mut Kept) -> u32 {
    if args.is_null() || kept.is_null() {
        return refused(code::NULL);
    }
    // SAFETY: the caller's first promise.
    let g = unsafe { *args };
    if g.model.is_null() || g.arena.is_null() || g.window.is_null() || g.result.is_null() || g.progress.is_null() || g.cancel.is_null() || g.value.is_null() {
        return refused(code::NULL);
    }
    // SAFETY: the caller's promises, passed on; `kept` is live and exclusively ours for the call.
    let (st, value) = unsafe { over_pointers(&g, Some(&mut *kept), None) };
    // SAFETY: as in `engine_infer`.
    unsafe { g.value.write(value) };
    st
}

/// [`engine_infer_kept`] with a second core: [`run_kept_with`] for an engine image's entry stub. While it runs,
/// another worker core may call [`engine_help`] with the same `mate`.
///
/// # Safety
/// As [`engine_infer_kept`], and:
/// - `mate` points to a live [`Mate`] that stays live for the whole call and that no other job leads;
/// - any core that calls [`engine_help`] on it sees the model region and this call's `arena` at the same
///   addresses as this core, with FP/SIMD enabled as `path` promises for this one.
pub unsafe extern "C" fn engine_infer_kept_mate(args: *const InferArgs, kept: *mut Kept, mate: *const Mate) -> u32 {
    if args.is_null() || kept.is_null() || mate.is_null() {
        return refused(code::NULL);
    }
    // SAFETY: `args` is non-null and, by the caller's promise, points to a live `InferArgs`.
    let g = unsafe { *args };
    if g.model.is_null() || g.arena.is_null() || g.window.is_null() || g.result.is_null() || g.progress.is_null() || g.cancel.is_null() || g.value.is_null() {
        return refused(code::NULL);
    }
    // SAFETY: the caller's promises, passed on; `kept` and `mate` are non-null and live.
    let (st, value) = unsafe { over_pointers(&g, Some(&mut *kept), Some(&*mate)) };
    // SAFETY: `value` points to a live word. It is written on every path, so the caller never reads a stale one.
    unsafe { g.value.write(value) };
    st
}

/// The helper core's entry: [`help`] until `*stop` is set. Returns [`status::OK`].
///
/// # Safety
/// `mate` and `stop` point to a live [`Mate`] and a live flag for the whole call; this core meets what
/// [`engine_infer_kept_mate`] asks of a helper (same addresses for the model region and the lead's arena,
/// FP/SIMD enabled).
pub unsafe extern "C" fn engine_help(mate: *const Mate, stop: *const AtomicBool) -> u32 {
    if mate.is_null() || stop.is_null() {
        return refused(code::NULL);
    }
    // SAFETY: both are non-null and, by the caller's promise, live for the call.
    unsafe { help(&*mate, &*stop) };
    status::OK
}

/// Core 0's word for a helper core that is gone ([`Mate::mark_lost`]): the lead of the job these slots serve
/// stops waiting for a piece that core took, and its job ends as `REFUSED | code::HELPER` with an empty kept
/// cache. Writing a non-zero `u32` at offset 24 of the slots is the same. Returns [`status::OK`].
///
/// # Safety
/// `mate` points to a live [`Mate`]. From this call until the lead's job has returned, no core runs a piece
/// of that job: the core that is gone does not resume the piece it held, and every other helper has returned
/// from [`engine_help`] (set its stop flag and wait for it first; it finishes the piece it has).
pub unsafe extern "C" fn engine_helper_lost(mate: *const Mate) -> u32 {
    if mate.is_null() {
        return refused(code::NULL);
    }
    // SAFETY: non-null and live by the caller's promise, which is also `mark_lost`'s.
    unsafe { (*mate).mark_lost() };
    status::OK
}

/// The kernels a path without its flags names; `None` for one this build does not have (a softfloat AArch64 build, which
/// is what heqk's servers are, has the scalar ones only).
///
/// # Safety
/// The calling core has FP/SIMD enabled for every path but `SCALAR`, the dot-product extension for `SDOT`, and AVX2 with its
/// registers enabled for `AVX2`.
unsafe fn kernel_set(path: u32) -> Option<Simd> {
    match path {
        path::SCALAR => Some(Simd::SCALAR),
        // SAFETY: the caller's promise.
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        path::NEON => Some(unsafe { Simd::neon() }),
        // SAFETY: the caller's promise.
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        path::SDOT => Some(unsafe { Simd::neon_dot() }),
        // SAFETY: the caller's promise.
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        path::AVX2 => Some(unsafe { Simd::avx2() }),
        _ => None,
    }
}

/// # Safety
/// As [`engine_infer`], with no null pointer in `g`.
unsafe fn over_pointers(g: &InferArgs, kept: Option<&mut Kept>, mate: Option<&Mate>) -> (u32, u64) {
    let len = |n: u64| usize::try_from(n).ok();
    let (Some(model_len), Some(arena_len), Some(window_len), Some(result_len)) = (len(g.model_len), len(g.arena_len), len(g.window_len), len(g.result_len)) else {
        return (refused(code::LIMITS), 0);
    };
    // The flags are taken off; what is left must be a kernel set.
    let flags = g.path & (path::COARSE | path::LONE2 | path::AHEAD_MASK | path::BATCH1);
    let (coarse, lone_parts) = (flags & path::COARSE != 0, if flags & path::LONE2 != 0 { 2 } else { 0 });
    // SAFETY: the caller's last promise.
    let Some(simd) = (unsafe { kernel_set(g.path & !flags) }) else { return (refused(code::KERNELS), 0) };
    let mut simd = simd.ahead(path::ahead_bytes(g.path));
    if g.path & path::BATCH1 != 0 {
        simd = simd.batch_only();
    }
    // SAFETY: the caller's promises about the regions and the words.
    unsafe {
        run_on(
            Job {
            model: core::slice::from_raw_parts(g.model, model_len),
            arena: core::slice::from_raw_parts_mut(g.arena, arena_len),
            limits: g.limits,
            simd,
            op: g.op,
            a: g.a,
            b: g.b,
            link: Link { window: core::slice::from_raw_parts(g.window, window_len), progress: &*g.progress, cancel: &*g.cancel },
            result: core::slice::from_raw_parts_mut(g.result, result_len),
            },
            kept,
            mate,
            coarse,
            lone_parts,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ID registers of the cores on the boards we know, as their manuals give them (CM5: read on the device, ADR 0072).
    #[test]
    fn a_core_gets_the_set_its_registers_name() {
        let on = |set: u32| if cfg!(all(target_arch = "aarch64", target_feature = "neon")) { set } else { path::SCALAR };
        assert_eq!(path::for_core(0x1100_0000_1011_1112, 0x0000_1000_1021_1120), on(path::SDOT), "Cortex-A76");
        assert_eq!(path::for_core(0x2222, 0x0001_1120), on(path::NEON), "Cortex-A72 and A53");
        // And the number brings the set it names: a mix-up gives the right answers here and an undefined instruction there.
        // SAFETY: the sets are named, not run.
        let name = |p: u32| unsafe { kernel_set(p) }.map(|s| s.name());
        let has = cfg!(all(target_arch = "aarch64", target_feature = "neon"));
        let x86 = cfg!(all(target_arch = "x86_64", target_feature = "sse2"));
        assert_eq!([0, 1, 2, 3].map(name), [Some("scalar"), has.then_some("neon"), has.then_some("neon+dotprod"), x86.then_some("avx2")]);
        assert_eq!(name(4), None);
        assert_eq!(path::for_core(0x00FF_2222, 0x0000_1000_0001_1120), path::SCALAR, "a core without FP/SIMD");
        // Advanced SIMD and floating point are two fields, side by side: it is the first that counts.
        assert_eq!([path::for_core(0x00F0_2222, 0), path::for_core(0x000F_2222, 0)], [path::SCALAR, on(path::NEON)]);
    }

    /// An x86-64 core gets AVX2 only if it has it and the registers are switched on.
    #[test]
    fn an_x86_core_gets_avx2_only_with_its_registers_on() {
        let on = if cfg!(all(target_arch = "x86_64", target_feature = "sse2")) { path::AVX2 } else { path::SCALAR };
        let (leaf1, leaf7) = (1 << 27 | 1 << 28, 1 << 5);
        assert_eq!([path::for_x86(leaf1, leaf7, 7), path::for_x86(u32::MAX, u32::MAX, u64::MAX)], [on; 2]);
        for (a, b, c) in [(1 << 27, leaf7, 7), (1 << 28, leaf7, 7), (leaf1, !leaf7, 7), (leaf1, leaf7, 3), (leaf1, leaf7, 5), (leaf1, leaf7, 0), (0, 0, 0)] {
            assert_eq!(path::for_x86(a, b, c), path::SCALAR, "{a:#x} {b:#x} {c}");
        }
    }

    /// A cache kept under one product is not taken up under the other, and is under its own.
    #[test]
    fn a_kept_cache_belongs_to_one_product() {
        let mark = model_mark(&[7u8; 100]);
        for (made, read) in [(false, true), (true, false)] {
            let kept = Kept::of(900, 4096, 0x1000, 100, product_mark(mark, made));
            assert_eq!(kept.matching(4096, 0x1000, 100, product_mark(mark, read)), 0);
            assert_eq!(kept.matching(4096, 0x1000, 100, product_mark(mark, made)), 900);
            assert_ne!(product_mark(mark, made), 0);
        }
    }

    /// The two flags are taken off the kernel set and the job goes on (here to the next refusal: these regions
    /// hold no model); any other bit is an unknown kernel set. The flag for the cheaper product is what a
    /// header with the product bit asks for, and only that.
    #[test]
    fn the_flags_of_a_kernel_set() {
        use neuro_gguf::hnx::feature;
        assert_eq!(product_path(feature::PRODUCT_KQF | feature::TURN_EXPLAIN), path::COARSE);
        assert_eq!(product_path(feature::ALL & !feature::PRODUCT_KQF), 0);
        assert_eq!(PRODUCT_FEATURES & feature::ALL, feature::PRODUCT_KQF);
        let (model, window) = ([0u8; 64], [0u8; 8]);
        let (mut arena, mut result) = ([0u8; 64], [0u8; 64]);
        let (progress, cancel) = (AtomicU32::new(0), AtomicBool::new(false));
        let mut value = u64::MAX;
        let args = InferArgs {
            model: model.as_ptr(),
            model_len: 64,
            arena: arena.as_mut_ptr(),
            arena_len: 64,
            window: window.as_ptr(),
            window_len: 8,
            result: result.as_mut_ptr(),
            result_len: 64,
            progress: &progress,
            cancel: &cancel,
            value: &mut value,
            a: 0,
            b: 8,
            limits: Limits { max_ctx: 2048, max_answer: 0 },
            op: op::ENGINE_INFER,
            path: path::SCALAR | path::COARSE,
        };
        // SAFETY: every region is live for its length, the words are live, and the scalar kernels need no SIMD.
        let st = unsafe { engine_infer(&args) };
        assert_eq!(value, 0);
        assert_eq!(st, refused(code::MODEL));
        // A flag that is not this one is refused in every build.
        let other = InferArgs { path: path::SCALAR | 0x4000, ..args };
        // The second bench flag is as the first.
        let lone = InferArgs { path: path::SCALAR | path::LONE2, ..args };
        // SAFETY: as above.
        assert_eq!(unsafe { engine_infer(&lone) }, refused(code::MODEL));
        // The cache hint's two bits are flags too (the scalar kernels ignore them).
        assert_eq!([0, path::AHEAD_256, path::AHEAD_512, path::AHEAD_1024, path::AHEAD_2048, path::AHEAD_4096, 0x1800, 0x1C00].map(path::ahead_bytes), [0, 256, 512, 1024, 2048, 4096, 0, 0]);
        // The first three keep the numbers the CM5 bench of 2026-12-08 used.
        assert_eq!((path::AHEAD_256, path::AHEAD_512, path::AHEAD_1024), (0x400, 0x800, 0xC00));
        assert_eq!(path::ahead_bytes(path::SDOT | path::COARSE | path::LONE2), 0);
        let batch = InferArgs { path: path::SCALAR | path::BATCH1, ..args };
        // SAFETY: as above.
        assert_eq!(unsafe { engine_infer(&batch) }, refused(code::MODEL));
        let hint = InferArgs { path: path::SCALAR | path::AHEAD_512, ..args };
        // SAFETY: as above.
        assert_eq!(unsafe { engine_infer(&hint) }, refused(code::MODEL));
        // SAFETY: as above.
        assert_eq!(unsafe { engine_infer(&other) }, refused(code::KERNELS));
    }
}
