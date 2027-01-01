// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0060 S2 — the worker engine image: hard-float, NEON, run only on a worker core that enabled FP/SIMD for
//! itself, mapped executable only in that core's private tables. No writable statics (the link map asserts it):
//! everything mutable lives in the memory the worker passes in ([`EngineEnv`]): the arena (model copy, session,
//! executor state) and per-call scratch. One entry point, C ABI, integers and pointers only ([`EngineEntry`]).
//!
//! Ops:
//! - GEMV_I8 (S2a): int8 GEMV via NEON SMULL/SADALP or SDOT, bit-identical to the scalar reference.
//! - ENGINE_LOAD (S2b/S2c): verify the signed HNX model against the key core 0 trusts, accept and admit its bundle
//!   into the start of the worker's arena, and check the Conductor's `arena_need` for the rest.
//! - ENGINE_INFER (S2c): the Conductor's own C-ABI entry, `conductor_engine_entry::engine_infer` (#1666), over the
//!   admitted model, the rest of the arena, the window, the result and the progress/cancel words. Stateless per
//!   call: the same regions and prompt give the same bytes on any core.
//! - ENGINE_HELP (KR-5, kernel bench `enginepair`): the helper core's side of a paired job,
//!   `conductor_engine_entry::engine_help` on the pair's mate word until the worker's cancel flag is set. A lead whose
//!   environment carries a mate word calls `engine_infer_kept_mate` instead of `engine_infer_kept`: the same answer
//!   bytes, counters and kept cache, with the lower half of every matrix product on the helper when it takes it.
#![no_std]
#![no_main]

use conductor_engine_entry::{arena_need, engine_help, engine_infer_kept, engine_infer_kept_mate, turn_feature, InferArgs, Kept, Limits};
use core::arch::aarch64::*;
use core::sync::atomic::{AtomicBool, AtomicU32};
use heqk_worker::job::{op, path, status, EngineEntry, EngineEnv, EngineLoad, GemvParams, GEMV_MAX_COLS, GEMV_MAX_ROWS};
use neuro_gguf::hnx::admit;
use neuro_hnx::{feature, scheme, target, Loader, Platform, Refusal};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // Contained by the worker's vectors (FAULT + ESR recorded, core parked).
    unsafe { core::arch::asm!("brk #0x7e", options(nomem, nostack)) };
    loop {}
}

// Type check: the entry matches the ABI the worker executive calls.
const _: EngineEntry = engine_entry;

/// ENGINE_LOAD refusals (high half), with the step in the low bits.
pub const LOAD_REFUSED: u32 = 0x0002_0000;
/// HNX signing tag of the gate's test model (QEMU only; a release model carries its own policy).
const TAG: &[u8] = b"test/hnx";
/// The context the gate's model is admitted at (`tools/build/worker-engine-model`).
const MAX_CTX: u32 = 4096; // the investigation prompt (system prompt + five tools) needs > 2048
const MODEL_MAGIC: u64 = 0x4845_514B_4D44_4C32; // "HEQKMDL2"
/// Header at the arena's start: magic, model length, kernel set, answer bound. The model follows, page-aligned;
/// the engine's own memory follows the model.
const HDR: usize = 4096;
/// Where the Conductor's `Kept` block lives in the header (#1673): the cache a job leaves in the arena serves the
/// next job as far as the prompts share leading tokens. Only the engine writes this worker's arena, and the model
/// bytes change only through ENGINE_LOAD (which zeroes the block), as `engine_infer_kept` requires.
const KEPT_AT: usize = 64;
/// Where an IN-PLACE model lives (its address in the published region); 0 = the copy after the header.
const MODEL_AT: usize = 24;
/// The model's signed `model_id` (16 bytes), from the header this core verified at the load.
const ID_AT: usize = 32;
/// KR-6 (two resident models, one arena): the header page holds one record per model slot, with the layout above
/// (magic, length, kernel set, answer bound, in-place address, model id). Slot 0 is at the page's start; slot 1
/// follows the `Kept` block. Slot 1 is always in place (a second copy would not leave room for the engine).
const SLOT_AT: [usize; 2] = [0, 128];
/// The role the slot's signed header states (`neuro_hnx::feature::TURN_EXPLAIN` / `TURN_INVESTIGATE`, 0 = none), u32.
const ROLE_AT: usize = 48;
const _: () = assert!(KEPT_AT + core::mem::size_of::<Kept>() <= SLOT_AT[1] && ID_AT + 16 <= ROLE_AT && ROLE_AT + 4 <= KEPT_AT && SLOT_AT[1] + ROLE_AT + 4 <= HDR);

/// # Safety
/// Called only by the worker executive on a core with FP/SIMD enabled; every address in `env` lies in a region
/// core 0 mapped for this worker, and the executive checked the job's own ranges against its window.
#[no_mangle]
#[link_section = ".text.engine_entry"]
pub unsafe extern "C" fn engine_entry(opc: u32, a: u64, b: u64, env: *const EngineEnv, value: *mut u64) -> u32 {
    let env = unsafe { &*env };
    // KR-10 point 6: core 0's LONE2 flag on an inference op becomes the engine's `path::LONE2` (the executive lets
    // the flag through on those ops only).
    let lone = if opc & op::LONE2 != 0 { conductor_engine_entry::path::LONE2 } else { 0 };
    // #2139: the cache-hint bits sit 8 above the engine's (op 0x000C_0000 -> path 0xC00).
    let lone = lone | ((opc & op::AHEAD_MASK) >> 8 & conductor_engine_entry::path::AHEAD_MASK);
    // bench `coarse-bench`: FRESH empties the kept cache first (all zero is "nothing kept"), so the job feeds its
    // whole prompt. Only on an inference op, whose arena holds the header page.
    #[cfg(feature = "coarse-bench")]
    if opc & op::FRESH != 0 && matches!(opc & !op::INFER_FLAGS, op::ENGINE_INFER | op::ENGINE_INFER_COARSE | op::ENGINE_INVESTIGATE) && env.arena_len as usize >= HDR {
        // SAFETY: the arena core 0 mapped for this worker is at least the header page long (checked); the Kept block
        // lies inside it (the const assert at KEPT_AT), and no job of this worker is running (this is its job).
        unsafe { core::ptr::write_bytes((env.arena as usize as *mut u8).add(KEPT_AT), 0, core::mem::size_of::<Kept>()) };
    }
    let (st, v) = match opc & !op::INFER_FLAGS {
        op::GEMV_I8 => (unsafe { gemv(a, env) }, 0),
        op::ENGINE_LOAD => unsafe { load(a, env) },
        op::ENGINE_INFER => unsafe { infer(op::ENGINE_INFER, a, b, env, lone) },
        #[cfg(feature = "coarse-bench")]
        op::ENGINE_INFER_COARSE => unsafe { infer(op::ENGINE_INFER, a, b, env, conductor_engine_entry::path::COARSE | lone) },
        op::ENGINE_INVESTIGATE => unsafe { infer(op::ENGINE_INVESTIGATE, a, b, env, lone) },
        // SAFETY: the executive passes ENGINE_HELP only on the pair's helper, whose tables map the lead's stack and
        // arena at the lead's addresses and the mate page (the kernel's `smp::pair_workers`); `cancel` is this
        // worker's own flag, which core 0 sets after the lead's Done.
        op::ENGINE_HELP if env.mate != 0 => (unsafe { engine_help(env.mate as usize as *const _, env.cancel as usize as *const AtomicBool) }, 0),
        _ => (status::UNKNOWN_OP, 0),
    };
    unsafe { *value = v };
    st
}

// ------------------------------------------------------------------------------------------------ S2b/S2c: engine

/// The trust policy for the gate's model: the key core 0 handed over, this build's target (QEMU, or the A76 with the
/// `cm5` feature), HookProbe weights (HRL); and the turn this load is for (the signed role bit it offers, see [`load`]).
struct Trust([u8; 32], u32);
impl Platform for Trust {
    fn target(&self) -> u8 {
        if cfg!(feature = "cm5") {
            target::CM5_A76
        } else {
            target::QEMU_VIRT
        }
    }
    fn features(&self) -> u32 {
        self.1
    }
    fn engine_abi(&self) -> u16 {
        1
    }
    fn verify(&self, s: u8, digest: &[u8; 32], sig: &[u8]) -> bool {
        s == scheme::ED25519 && sig.try_into().is_ok_and(|sig: &[u8; 64]| conductor_core::crypto::verify(&self.0, TAG, digest, sig))
    }
    fn licence_allowed(&self, spdx: &[u8]) -> bool {
        // ADR 0086: HookProbe weights are LicenseRef-HookProbe-HRL-1.0.
        spdx == b"LicenseRef-HookProbe-HRL-1.0"
    }
    fn min_svn(&self, _: &[u8; 16]) -> u32 {
        1
    }
}

/// The bundle's segment size from its signed header, if its geometry is sound for a payload of `len` bytes: a power of
/// two in [4 KiB, 2 MiB] and exactly the segments the payload needs (the kernel's `hal::modelplan::segments` rules;
/// this detached image does not link hal).
fn segment_size(h: &neuro_hnx::Header, len: usize) -> Option<usize> {
    let seg = h.segment_size();
    let n = usize::try_from(h.n_segments).ok()?;
    let sound = seg.is_power_of_two() && (4096..=2 << 20).contains(&seg) && len != 0 && u64::try_from(len).ok() == Some(h.manifest.payload_bytes);
    (sound && n <= neuro_hnx::MAX_SEGMENTS && n == len.div_ceil(seg)).then_some(seg)
}

fn page_up(n: usize) -> usize {
    (n + 4095) & !4095
}

/// ENGINE_LOAD: verify the signed model, accept its bundle into the arena (after the header) and admit it; check the
/// Conductor's `arena_need` for what is left. A refused load leaves the header's magic at 0.
unsafe fn load(params: u64, env: &EngineEnv) -> (u32, u64) {
    let p: EngineLoad = unsafe { core::ptr::read_volatile(params as usize as *const EngineLoad) };
    let arena = unsafe { core::slice::from_raw_parts_mut(env.arena as usize as *mut u8, env.arena_len as usize) };
    if arena.len() < HDR {
        return (LOAD_REFUSED | 1, 0);
    }
    // KR-6: the slot this model takes. Slot 0 is the base: loading it drops slot 1 too (the engine's memory may
    // move). Slot 1 needs slot 0 loaded, and is in place only.
    let slot = p.slot as usize;
    if slot >= SLOT_AT.len() || (slot == 1 && p.in_place == 0) {
        return (LOAD_REFUSED | 10, 0);
    }
    let at = SLOT_AT[slot];
    // Magic 0 (no model) and an all-zero Kept block (nothing cached) until this load succeeds.
    arena[at..at + 8].fill(0);
    if slot == 0 {
        arena[SLOT_AT[1]..SLOT_AT[1] + 8].fill(0);
    }
    arena[KEPT_AT..KEPT_AT + core::mem::size_of::<Kept>()].fill(0);
    // Where the engine's own memory starts: after slot 0's copy, or after the header page when slot 0 is in place.
    let engine_at = if slot == 1 {
        let word = |o: usize| u64::from_le_bytes(arena[o..o + 8].try_into().unwrap_or([0; 8]));
        if word(0) != MODEL_MAGIC {
            return (LOAD_REFUSED | 11, 0);
        }
        if word(MODEL_AT) != 0 { HDR } else { page_up(HDR + word(8) as usize) }
    } else {
        HDR
    };
    // KR-17: 0 asks for the scalar kernels, 1 for the fastest this core has. The core itself is asked, here and in every load.
    let kernels = match p.simd {
        0 => path::SCALAR,
        1 => own_path(),
        _ => return (status::UNSUPPORTED, 0),
    };
    // The model's bytes are read-only for this worker: in the signed kernel image, or in the published model region.
    let prefix: &[u8] = unsafe { core::slice::from_raw_parts(p.prefix as usize as *const u8, p.prefix_len as usize) };
    let bundle: &[u8] = unsafe { core::slice::from_raw_parts(p.bundle as usize as *const u8, p.bundle_len as usize) };
    // The signed role (Conductor, `neuro_hnx::feature::TURN_*`): a slot is loaded for one turn and offers that turn's
    // bit only. Slot 0 is ENGINE_INFER's (the explainer), slot 1 ENGINE_INVESTIGATE's. A model whose signed header
    // requires the other turn is refused here by the loader (`Refusal::Features`), whatever volume it came from and
    // whatever id core 0 named. A model that states no role loads in either slot, bound by its id alone, as before.
    // KR-10: next to the turn's bit this engine offers the matrix products it can serve (`PRODUCT_FEATURES`). A model
    // whose signed header asks for the cheaper product loads here, and is refused by an image from before KR-10.
    let trust = Trust(p.pk, turn_feature(if slot == 1 { op::ENGINE_INVESTIGATE } else { op::ENGINE_INFER }) | conductor_engine_entry::PRODUCT_FEATURES);
    let mut l = match Loader::open(prefix, &trust) {
        Ok(l) => l,
        Err(Refusal::Features) => return (LOAD_REFUSED | 12, 0),
        Err(_) => return (LOAD_REFUSED | 2, 0),
    };
    let role = l.header().manifest.required_features & feature::TURNS;
    // KR-10: the product is the verified header's and nothing else's; it is kept with the slot's kernel set, so every
    // job of this model (either turn) runs under it. A header without the bit gives 0: the exact product, as before.
    let product = conductor_engine_entry::product_path(l.header().manifest.required_features);
    // KR-6: the model core 0 named for this slot is the one whose signed header this is (`expect_id`: all zero =
    // not named, as before two models). The op -> slot binding rests on this check.
    let id = l.header().model_id;
    if p.model[..16] != [0u8; 16] && p.model[..16] != id {
        return (LOAD_REFUSED | 9, 0);
    }
    let limits = Limits { max_ctx: MAX_CTX, max_answer: p.max_answer };
    if p.in_place != 0 {
        // IN PLACE: core 0 verified every segment before publishing the region (read-only here); the engine re-opens
        // the payload's structure itself (`arena_need`). Nothing is copied; the arena after the header page is all
        // the engine's. The header's segment geometry must still be sound for the region's bundle (model phase 2).
        if segment_size(l.header(), bundle.len()).is_none() {
            return (LOAD_REFUSED | 8, 0);
        }
        let Ok(need) = arena_need(bundle, limits) else { return (LOAD_REFUSED | 6, 0) };
        if engine_at as u64 + need > env.arena_len {
            return (LOAD_REFUSED | 7, need);
        }
        let head = &mut arena[at..at + ROLE_AT + 4];
        head[8..16].copy_from_slice(&(bundle.len() as u64).to_le_bytes());
        head[16..20].copy_from_slice(&(kernels | product).to_le_bytes());
        head[20..24].copy_from_slice(&p.max_answer.to_le_bytes());
        head[MODEL_AT..MODEL_AT + 8].copy_from_slice(&p.bundle.to_le_bytes());
        head[ID_AT..ID_AT + 16].copy_from_slice(&id);
        head[ROLE_AT..ROLE_AT + 4].copy_from_slice(&role.to_le_bytes());
        head[..8].copy_from_slice(&MODEL_MAGIC.to_le_bytes());
        return (status::OK, need);
    }
    let model_end = HDR + bundle.len();
    if model_end > arena.len() {
        return (LOAD_REFUSED | 3, 0);
    }
    // Model phase 2 (PR #1838): the segment size is the signed header's (64 KiB for the gate model, 2 MiB from
    // `hnx-lm pack`). `Loader::open` already refused a size outside [4 KiB, 2 MiB] or a count that does not match the
    // payload; checked again here so a bad header can never divide by zero or run off the region.
    let Some(seg) = segment_size(l.header(), bundle.len()) else { return (LOAD_REFUSED | 8, 0) };
    let (head, rest) = arena.split_at_mut(HDR);
    let region = &mut rest[..bundle.len()];
    for i in 0..bundle.len().div_ceil(seg) {
        let (s, e) = (i * seg, ((i + 1) * seg).min(bundle.len()));
        region[s..e].copy_from_slice(&bundle[s..e]);
        if l.accept_in_place(i as u32, region).is_err() {
            return (LOAD_REFUSED | 4, 0);
        }
    }
    if admit(&l, region).is_err() {
        return (LOAD_REFUSED | 5, 0);
    }
    let Ok(need) = arena_need(region, limits) else { return (LOAD_REFUSED | 6, 0) };
    let engine_at = page_up(model_end);
    if engine_at as u64 + need > env.arena_len {
        return (LOAD_REFUSED | 7, need);
    }
    head[8..16].copy_from_slice(&(bundle.len() as u64).to_le_bytes());
    head[16..20].copy_from_slice(&(kernels | product).to_le_bytes());
    head[20..24].copy_from_slice(&p.max_answer.to_le_bytes());
    head[MODEL_AT..MODEL_AT + 8].fill(0); // 0 = the model follows the header (a copy)
    head[ID_AT..ID_AT + 16].copy_from_slice(&id);
    head[ROLE_AT..ROLE_AT + 4].copy_from_slice(&role.to_le_bytes());
    head[..8].copy_from_slice(&MODEL_MAGIC.to_le_bytes());
    (status::OK, need)
}

/// ENGINE_INFER / ENGINE_INVESTIGATE: the Conductor's C entry over the admitted model and the rest of the arena; the
/// op names the turn (`InferArgs::op`).
/// `product` is 0, `path::LONE2` (core 0's flag), or with it the bench build's `path::COARSE` (added to the
/// slot's kernel set, which already holds the product the model's signed header names).
unsafe fn infer(job_op: u32, a: u64, b: u64, env: &EngineEnv, product: u32) -> (u32, u64) {
    let arena = env.arena as usize as *mut u8;
    if (env.arena_len as usize) < HDR {
        return (status::UNSUPPORTED, 0);
    }
    let head = unsafe { core::slice::from_raw_parts(arena, HDR) };
    let word = |at: usize| u64::from_le_bytes(head[at..at + 8].try_into().unwrap_or([0; 8]));
    if word(0) != MODEL_MAGIC {
        return (status::UNSUPPORTED, 0); // no model loaded (or the load was refused)
    }
    // The engine's memory starts after slot 0's copy, or after the header page when slot 0 is in place.
    let engine_at = if word(MODEL_AT) != 0 { HDR } else { page_up(HDR + word(8) as usize) };
    // KR-6: the op picks the model. With a second model loaded, ENGINE_INVESTIGATE runs on slot 1 and ENGINE_INFER
    // on slot 0, each the model whose signed id core 0 named for that slot at the load. With one model (slot 1
    // empty) both ops run on it, as before.
    let at = if job_op == op::ENGINE_INVESTIGATE && word(SLOT_AT[1]) == MODEL_MAGIC { SLOT_AT[1] } else { SLOT_AT[0] };
    // The signed role holds at the job too: with one model, ENGINE_INVESTIGATE falls back to slot 0 only when that
    // model states no role. A model signed for the explainer's turn never answers an investigation (and the reverse).
    let role = u32::from_le_bytes(head[at + ROLE_AT..at + ROLE_AT + 4].try_into().unwrap_or([0; 4]));
    if role != 0 && role != turn_feature(job_op) {
        return (status::UNSUPPORTED, 0);
    }
    let model_len = word(at + 8) as usize;
    let kernels = u32::from_le_bytes(head[at + 16..at + 20].try_into().unwrap_or([0; 4]));
    let max_answer = u32::from_le_bytes(head[at + 20..at + 24].try_into().unwrap_or([0; 4]));
    // In place: the model is the published region's (read-only).
    let in_place = word(at + MODEL_AT);
    let model = if in_place != 0 { in_place as usize as *const u8 } else { (unsafe { arena.add(HDR) }) as *const u8 };
    let mut value = 0u64;
    let args = InferArgs {
        model,
        model_len: model_len as u64,
        arena: unsafe { arena.add(engine_at) },
        arena_len: env.arena_len - engine_at as u64,
        window: env.window as usize as *const u8,
        window_len: env.window_len,
        result: env.result as usize as *mut u8,
        result_len: env.result_len,
        progress: env.progress as usize as *const AtomicU32,
        cancel: env.cancel as usize as *const AtomicBool,
        value: &mut value,
        a,
        b,
        limits: Limits { max_ctx: MAX_CTX, max_answer },
        op: job_op,
        path: kernels | product,
    };
    // SAFETY: model, arena (after the model), window and result are distinct regions mapped for this worker;
    // progress/cancel are the worker's words; with SDOT this core has DotProd and FP/SIMD on (checked at load). The
    // Kept block is in the header page (not in the arena the engine carves), zeroed by every ENGINE_LOAD, and nothing
    // but this entry writes the arena between calls.
    let kept = unsafe { arena.add(KEPT_AT) } as *mut Kept;
    // KR-5: a paired lead posts half of every product on the mate word (the helper may or may not take it).
    let st = if env.mate != 0 {
        // SAFETY: as above; the mate word is the pair's page (all zero = `Mate::new()`), mapped for the pair only,
        // and this core is its only lead (the kernel sets `pair_lead` on one worker).
        unsafe { engine_infer_kept_mate(&args, kept, env.mate as usize as *const _) }
    } else {
        unsafe { engine_infer_kept(&args, kept) }
    };
    (st, value)
}

// ------------------------------------------------------------------------------------------------ S2a: GEMV

/// GEMV_I8: `params` (checked by the executive) and W/x in the window; y goes to the call's scratch.
unsafe fn gemv(params: u64, env: &EngineEnv) -> u32 {
    let p = unsafe { &*(params as usize as *const GemvParams) };
    let (rows, cols) = (p.rows as usize, p.cols as usize);
    if p.rows == 0 || p.rows > GEMV_MAX_ROWS || rows > env.scratch_len as usize || p.cols == 0 || p.cols > GEMV_MAX_COLS || cols % 16 != 0 {
        return status::BAD_PARAMS;
    }
    let w = unsafe { core::slice::from_raw_parts(p.w as usize as *const i8, rows * cols) };
    let x = unsafe { core::slice::from_raw_parts(p.x as usize as *const i8, cols) };
    let y = unsafe { core::slice::from_raw_parts_mut(env.scratch as usize as *mut i32, rows) };
    match p.path {
        path::NEON => {
            for (r, o) in y.iter_mut().enumerate() {
                *o = unsafe { dot_neon(&w[r * cols..(r + 1) * cols], x) };
            }
            status::OK
        }
        path::SDOT => {
            if !has_dotprod() {
                return status::UNSUPPORTED;
            }
            for (r, o) in y.iter_mut().enumerate() {
                *o = unsafe { dot_sdot(&w[r * cols..(r + 1) * cols], x) };
            }
            status::OK
        }
        _ => status::UNSUPPORTED,
    }
}

/// KR-17: the fastest kernels of the engine that THIS core can run, from its own ID registers. On a chip with two kinds of
/// cores each worker asks for itself. The answers are the same on every path.
fn own_path() -> u32 {
    let (pfr0, isar0): (u64, u64);
    // SAFETY: two reads of ID registers.
    unsafe { core::arch::asm!("mrs {}, id_aa64pfr0_el1", "mrs {}, id_aa64isar0_el1", out(reg) pfr0, out(reg) isar0, options(nomem, nostack)) };
    conductor_engine_entry::path::for_core(pfr0, isar0)
}

/// ID_AA64ISAR0_EL1.DP (bits 47:44) >= 1.
fn has_dotprod() -> bool {
    let isar0: u64;
    unsafe { core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack)) };
    (isar0 >> 44) & 0xF >= 1
}

/// 16 lanes at a time: SMULL/SMULL2 to i16 (|a*b| <= 16384 fits), SADALP into i32 lanes, ADDV at the end.
#[inline(never)]
unsafe fn dot_neon(w: &[i8], x: &[i8]) -> i32 {
    unsafe {
        let mut acc = vdupq_n_s32(0);
        for (a, b) in w.chunks_exact(16).zip(x.chunks_exact(16)) {
            let va = vld1q_s8(a.as_ptr());
            let vb = vld1q_s8(b.as_ptr());
            acc = vpadalq_s16(acc, vmull_s8(vget_low_s8(va), vget_low_s8(vb)));
            acc = vpadalq_s16(acc, vmull_high_s8(va, vb));
        }
        vaddvq_s32(acc)
    }
}

/// SDOT v2.4s, v0.16b, v1.16b, emitted as its encoding so the assembler needs no `dotprod` feature; the caller
/// checked ID_AA64ISAR0_EL1.DP first. Registers are pinned to match the encoding.
#[inline(never)]
unsafe fn dot_sdot(w: &[i8], x: &[i8]) -> i32 {
    unsafe {
        let mut acc = vdupq_n_s32(0);
        for (a, b) in w.chunks_exact(16).zip(x.chunks_exact(16)) {
            let va = vld1q_s8(a.as_ptr());
            let vb = vld1q_s8(b.as_ptr());
            core::arch::asm!(
                ".inst 0x4e819402", // sdot v2.4s, v0.16b, v1.16b
                in("v0") va,
                in("v1") vb,
                inout("v2") acc,
                options(pure, nomem, nostack),
            );
        }
        vaddvq_s32(acc)
    }
}
