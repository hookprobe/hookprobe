// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The job vocabulary core 0 may send a worker (S1). Small and closed on purpose: the compute
//! engine (S2) is added as a new op, never as a function pointer from the kernel (a worker must not
//! execute kernel code).

/// One request from core 0.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: u32,
    pub op: u32,
    pub a: u64,
    pub b: u64,
}

/// One result to core 0.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Done {
    pub id: u32,
    pub status: u32,
    pub value: u64,
}

pub mod op {
    /// value = a ^ b.
    pub const ECHO: u32 = 1;
    /// value = wrapping sum of `b` u64 words at address `a` (must lie in the granted window).
    pub const SUM64: u32 = 2;
    /// value = FNV-1a 64 over `b` bytes at address `a` (must lie in the granted window).
    pub const FNV64: u32 = 3;
    /// Deliberate `brk`: the worker's own vectors must contain it (fault-containment gate).
    pub const FAULT: u32 = 0xDEAD;
    /// `mmu-probe` feature only: value = the u64 at address `a`, with NO window check (MMU-boundary proof).
    pub const PROBE_READ: u32 = 0xBAD0;
    /// `mmu-probe` feature only: write `b` to address `a`, with NO window check (MMU-boundary proof).
    pub const PROBE_WRITE: u32 = 0xBAD1;
    /// S1c: a bounded busy job. `a` = iterations of a small integer loop, `b` = budget in counter ticks. value =
    /// the loop's checksum when it finishes in budget; status DEADLINE (value = iterations done) when it does not.
    pub const SPIN: u32 = 4;
    /// `membw` feature only (bench): value = wrapping sum of `b` u64 words at address `a`, with NO window check.
    /// The worker's private page tables decide what it can read (a fault parks the core). `[P-model-membw]`.
    pub const SUM64_BENCH: u32 = 0xBAD2;
    /// S2: y = W·x over int8 (i32 accumulate). `a` = address of a [`GemvParams`](super::GemvParams) block in the
    /// granted window; W and x must lie in the window too. value = [`hash_i32`](super::hash_i32) of y.
    pub const GEMV_I8: u32 = 0x10;
    /// S2b: answer the prompt at `[a, a + b)` of the window with the loaded model (the Conductor's
    /// `conductor_p0::core_job` ENGINE_INFER, same number). value = the answer's length; the answer is in the
    /// worker's result region after a 16-byte header of counters.
    pub const ENGINE_INFER: u32 = 0x0100;
    /// S2b: verify, admit and open the model described by the [`EngineLoad`](super::EngineLoad) block at `a`
    /// (in the window). Kept in the worker's arena for the following ENGINE_INFER jobs.
    pub const ENGINE_LOAD: u32 = 0x0101;
    /// The investigation turn (`conductor_p0::core_job` ENGINE_INVESTIGATE, same number): the same engine call as
    /// ENGINE_INFER with the investigation's prompt in the window; the answer is free text or one tool call (at most
    /// 300 tokens). Reading, authorising and running a tool call stay with the harness on core 0.
    pub const ENGINE_INVESTIGATE: u32 = 0x0102;
    /// `coarse-bench` feature only (bench, conductor note 2026-12-05 21:13): ENGINE_INFER under the engine's cheaper
    /// matrix product (`conductor_engine_entry::path::COARSE`). Same arguments and result as ENGINE_INFER.
    pub const ENGINE_INFER_COARSE: u32 = 0x0181;
    /// KR-10 point 6 (conductor #2022, #2025): a FLAG core 0 may add to ENGINE_INFER / ENGINE_INVESTIGATE (and the
    /// bench's ENGINE_INFER_COARSE): the engine cuts a single-column pass (every answer token) into two parts at
    /// most (`conductor_engine_entry::path::LONE2`). It changes the job's time, never its answer; core 0 sets it when
    /// two helpers serve the job (CM5 2026-12-06: 152 -> 136 ms per answer token on three cores).
    pub const LONE2: u32 = 0x0001_0000;
    /// Conductor #2139 / #2154: three FLAG bits core 0 may add to the same ops as [`LONE2`]: the cache hint of the
    /// engine's packed kernels (`conductor_engine_entry::path::AHEAD_MASK`, at this flag shifted right by 8:
    /// 0x4_0000 = 256 B ahead, 0x8_0000 = 512 B, 0xC_0000 = 1024 B, 0x10_0000 = 2048 B, 0x14_0000 = 4096 B; the
    /// other two values ask for no hint). It changes the job's time, never its answer.
    pub const AHEAD_MASK: u32 = 0x001C_0000;
    /// The hint core 0 sets on every inference job it issues (the Conductor, 2026-12-08 07:18Z: yes to 1,024 B;
    /// CM5: the prompt pass 6 % faster on three cores, the answer token unchanged).
    pub const AHEAD_DEFAULT: u32 = 0x000C_0000;
    /// `coarse-bench` feature only (bench rows): a FLAG on the same ops: the engine empties the kept cache before the
    /// job, so the job feeds its whole prompt (a row that times the prompt pass needs it: the model's own product
    /// decides the kept cache's product, so alternating the ops does not).
    #[cfg(feature = "coarse-bench")]
    pub const FRESH: u32 = 0x0040_0000;
    /// The bits of an inference op that are flags, not the op: [`LONE2`] and [`AHEAD_MASK`] (and the bench's FRESH).
    #[cfg(not(feature = "coarse-bench"))]
    pub const INFER_FLAGS: u32 = LONE2 | AHEAD_MASK;
    #[cfg(feature = "coarse-bench")]
    pub const INFER_FLAGS: u32 = LONE2 | AHEAD_MASK | FRESH;
    /// KR-5 (bench `enginepair`): the HELPER side of one engine job on two worker cores. The helper runs the
    /// Conductor's `engine_help` on the pair's mate word until core 0 sets this worker's cancel flag (after the
    /// lead's Done); the lead's ENGINE_INFER / ENGINE_INVESTIGATE then hands it the lower half of every matrix
    /// product. `a`, `b` unused. UNSUPPORTED on a worker that is not the pair's helper. value = 0.
    pub const ENGINE_HELP: u32 = 0x0103;
    /// P1(a) memory-ordering suite: run the worker's side of `a >> 16` rounds of litmus test `a & 0xff`
    /// ([`super::litmus`]), with barriers when `a & 0x100`, on the area at `b` (in this worker's own read-write
    /// memory: a worker has no writable statics). value = rounds completed.
    pub const LITMUS: u32 = 0x20;
    /// M3.5b: leave the executive for the EL0 task core 0 mapped in this worker's tables. `a` = entry (inside the
    /// task's executable pages), `b` = stack top (inside its writable pages). There is no result: the core runs the
    /// task at EL0 with interrupts masked until the task takes any exception (a fault, or `svc` to stop), which
    /// parks the core like every worker fault. A refused request is answered (OUT_OF_WINDOW / UNSUPPORTED).
    pub const EL0_ENTER: u32 = 0x30;
}

/// P1(a): litmus tests between core 0 and a worker core (ARM ARM, "Litmus tests"). The shared words live in the
/// worker's own read-write area, one per cache line; plain (volatile) accesses so the hardware may reorder them,
/// with `dmb` only in the barriered variants.
pub mod litmus {
    /// Store buffering: each side stores its own word then loads the other's. Forbidden with `dmb ish` between:
    /// both loads see 0.
    pub const SB: u32 = 1;
    /// Message passing: the worker stores data then a flag; core 0 sees the flag then loads the data. Forbidden with
    /// `dmb ishst` (worker) and `dmb ishld` (core 0): the flag seen with stale data.
    pub const MP: u32 = 2;
    pub const WITH_BARRIERS: u32 = 0x100;

    /// The shared lines (64 bytes each).
    #[repr(C, align(64))]
    pub struct Line(pub core::cell::UnsafeCell<u64>, [u8; 56]);
    impl Line {
        pub const fn new() -> Self {
            Line(core::cell::UnsafeCell::new(0), [0; 56])
        }
        pub fn ptr(&self) -> *mut u64 {
            self.0.get()
        }
    }
    impl Default for Line {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Round protocol: core 0 publishes `go = k`; the worker waits for it, runs its side, writes `r` and `done = k`.
    #[repr(C, align(64))]
    #[derive(Default)]
    pub struct Area {
        pub x: Line,
        pub y: Line,
        pub data: Line,
        pub flag: Line,
        pub go: Line,
        pub done: Line,
        pub r: Line,
    }
    unsafe impl Sync for Area {}

    impl Area {
        pub const fn new() -> Self {
            Area { x: Line::new(), y: Line::new(), data: Line::new(), flag: Line::new(), go: Line::new(), done: Line::new(), r: Line::new() }
        }
    }
}

/// How a GEMV_I8 job is computed. Every path must give byte-identical y (integer arithmetic, wrapping).
pub mod path {
    /// In the worker executive itself (softfloat build, scalar code): the reference on a worker.
    pub const SCALAR: u32 = 0;
    /// In the hard-float worker engine, NEON SMULL/SADALP.
    pub const NEON: u32 = 1;
    /// In the hard-float worker engine, SDOT (only where ID_AA64ISAR0_EL1.DP >= 1).
    pub const SDOT: u32 = 2;
}

/// Largest GEMV the S2a probe accepts (rows of y live on the worker's stack).
pub const GEMV_MAX_ROWS: u32 = 256;
pub const GEMV_MAX_COLS: u32 = 4096;

/// Parameters of a GEMV_I8 job, placed by core 0 in the granted window. Shared by the worker executive and the
/// hard-float engine image (both compile this crate), so the layout cannot drift.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GemvParams {
    /// Address of W: `rows * cols` int8, row-major.
    pub w: u64,
    /// Address of x: `cols` int8.
    pub x: u64,
    pub rows: u32,
    /// A multiple of 16.
    pub cols: u32,
    pub path: u32,
    pub _pad: u32,
}

/// What the worker executive hands the engine image for one job: addresses and lengths only (C layout), all
/// inside regions core 0 mapped for THIS worker. The engine keeps its state in `arena`; `scratch` is per call.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EngineEnv {
    /// The read-only window (prompts, parameter blocks).
    pub window: u64,
    pub window_len: u64,
    /// This worker's read-write arena (the engine's model copy, session and state).
    pub arena: u64,
    pub arena_len: u64,
    /// This worker's result region (ENGINE_INFER writes header + answer here).
    pub result: u64,
    pub result_len: u64,
    /// Per-call scratch (GEMV_I8: y, as i32).
    pub scratch: u64,
    pub scratch_len: u64,
    /// `*const AtomicU32`: answer tokens so far, written by the engine after every pass.
    pub progress: u64,
    /// `*const AtomicBool`: set by core 0 to stop the job in flight; read after every pass.
    pub cancel: u64,
    /// KR-5: the pair's mate word (a `neuro_kernels::pair::Mate`, all zero = empty) when this worker leads
    /// (ENGINE_INFER / ENGINE_INVESTIGATE) or helps (ENGINE_HELP) a paired job; 0 = not paired, one core's job.
    pub mate: u64,
}

/// ENGINE_LOAD parameters (in the window). The model's bytes are in the signed kernel image (read-only for the
/// worker); the key is the one core 0 trusts for it (the kernel is the trust root).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EngineLoad {
    pub prefix: u64,
    pub prefix_len: u64,
    pub bundle: u64,
    pub bundle_len: u64,
    pub pk: [u8; 32],
    pub model: [u8; 32],
    /// 0 = scalar kernels; 1 = the fastest the worker's own core has (NEON with or without DotProd).
    pub simd: u32,
    pub max_answer: u32,
    /// 0 = copy the bundle into the worker's arena and verify it there (a model in the kernel image);
    /// 1 = IN PLACE: `bundle` lies in the published model region, which core 0 verified (HNX signature + every
    /// Merkle segment) before publishing and every worker maps read-only. The worker checks the prefix signature
    /// and re-opens the payload's structure (`neuro_gguf::hnx::reopen_bundle`, inside `arena_need`), copies
    /// nothing, and uses its arena only for the engine's own memory (P4, a model larger than an arena).
    pub in_place: u32,
    /// KR-6 (two resident models, one arena): the model slot. 0 = the first model (ENGINE_INFER, and
    /// ENGINE_INVESTIGATE while slot 1 is empty); 1 = the second model (ENGINE_INVESTIGATE), in place only and
    /// after slot 0. A load into slot 0 empties slot 1. When the first 16 bytes of `model` are not all zero, the
    /// load is refused unless they equal the signed header's `model_id`.
    pub slot: u32,
}

/// The engine image's entry point (C ABI, integers and pointers only, so a softfloat caller and a hard-float
/// callee agree). Returns a [`status`] code (or the engine's own refusal codes); `*value` gets the job's value.
pub type EngineEntry = unsafe extern "C" fn(op: u32, a: u64, b: u64, env: *const EngineEnv, value: *mut u64) -> u32;

/// Reference GEMV: y[r] = sum over c of W[r][c] * x[c], wrapping i32.
pub fn gemv_i8_scalar(w: &[i8], x: &[i8], rows: usize, cols: usize, y: &mut [i32]) -> bool {
    if w.len() < rows * cols || x.len() < cols || y.len() < rows {
        return false;
    }
    for (r, out) in y.iter_mut().take(rows).enumerate() {
        let row = &w[r * cols..(r + 1) * cols];
        *out = row.iter().zip(x).fold(0i32, |acc, (&a, &b)| acc.wrapping_add(i32::from(a) * i32::from(b)));
    }
    true
}

/// FNV-1a 64 over y as little-endian i32 bytes: the value a GEMV job returns, compared bit for bit.
pub fn hash_i32(y: &[i32]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for v in y {
        for b in v.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h
}

pub mod status {
    pub const OK: u32 = 0;
    pub const UNKNOWN_OP: u32 = 1;
    /// Address range outside the window core 0 granted, misaligned, or overflowing.
    pub const OUT_OF_WINDOW: u32 = 2;
    /// The requested path needs something this core or image lacks (e.g. SDOT without DotProd, or no engine).
    pub const UNSUPPORTED: u32 = 3;
    /// Parameters out of range (rows, cols, alignment).
    pub const BAD_PARAMS: u32 = 4;
    /// The job ran out of its time budget and stopped (S1c).
    pub const DEADLINE: u32 = 5;
}

/// `[addr, addr + len)` lies inside `[base, base + size)` without overflow, and `addr` is aligned.
pub fn in_window(addr: u64, len: u64, align: u64, base: u64, size: u64) -> bool {
    let Some(end) = addr.checked_add(len) else { return false };
    let Some(wend) = base.checked_add(size) else { return false };
    align != 0 && addr % align == 0 && addr >= base && end <= wend
}

pub fn fnv64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub fn sum64(words: &[u64]) -> u64 {
    words.iter().fold(0u64, |s, &w| s.wrapping_add(w))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_bounds() {
        assert!(in_window(0x1000, 16, 8, 0x1000, 0x100));
        assert!(in_window(0x10f0, 16, 8, 0x1000, 0x100));
        assert!(!in_window(0x10f8, 16, 8, 0x1000, 0x100), "past the end");
        assert!(!in_window(0x0ff8, 16, 8, 0x1000, 0x100), "before the start");
        assert!(!in_window(0x1004, 8, 8, 0x1000, 0x100), "misaligned");
        assert!(!in_window(u64::MAX - 4, 16, 1, 0, u64::MAX), "overflow");
        assert!(!in_window(0x1000, 8, 0, 0x1000, 0x100), "zero alignment");
    }

    #[test]
    fn gemv_reference() {
        let w: [i8; 32] = core::array::from_fn(|i| (i as i8).wrapping_mul(37).wrapping_sub(64));
        let x: [i8; 16] = core::array::from_fn(|i| 127i8.wrapping_sub((i as i8).wrapping_mul(15)));
        let mut y = [0i32; 2];
        assert!(gemv_i8_scalar(&w, &x, 2, 16, &mut y));
        let want0: i32 = (0..16).map(|c| i32::from(w[c]) * i32::from(x[c])).sum();
        let want1: i32 = (0..16).map(|c| i32::from(w[16 + c]) * i32::from(x[c])).sum();
        assert_eq!(y, [want0, want1]);
        assert!(!gemv_i8_scalar(&w, &x, 3, 16, &mut [0; 3]), "W too short");
        assert_ne!(hash_i32(&[1, 2]), hash_i32(&[2, 1]));
        assert_eq!(core::mem::size_of::<GemvParams>(), 32);
    }

    #[test]
    fn fnv_known_answer() {
        assert_eq!(fnv64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv64(b"a"), 0xaf63_dc4c_8601_ec8c);
    }
}
