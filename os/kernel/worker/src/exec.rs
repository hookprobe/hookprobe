// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The worker loop: wait for the doorbell, drain the job ring, execute, publish results.

use crate::job::{self, op, status, Done, Job};
use crate::ring::{Consumer, Producer};
use core::sync::atomic::{AtomicU64, AtomicU8};

/// Everything a worker gets from core 0. Built by core 0 before start; afterwards core 0 only
/// reads the atomics. The ring ends are unique (see `Ring::split`).
pub struct Ctx {
    pub jobs: Consumer<Job>,
    pub done: Producer<Done>,
    /// Read-only data window: SUM64/FNV64 addresses must lie inside it.
    pub window_base: u64,
    pub window_len: u64,
    pub gicd: usize,
    pub gicc: usize,
    pub sgi: u32,
    /// Published by the worker: its GIC CPU-interface mask (0 until the doorbell is up).
    pub cpu_mask: AtomicU8,
    /// Jobs completed (diagnostics).
    pub served: AtomicU64,
    /// S2: entry of the hard-float engine image mapped in this worker's tables (0 = none).
    pub engine: usize,
    /// Published by the worker: CPACR_EL1 after it enabled FP/SIMD for itself, and ID_AA64ISAR0_EL1.
    pub cpacr: AtomicU64,
    pub isar0: AtomicU64,
    /// S1c: this core's timer period in counter ticks (0 = no timer). Set by core 0 before start.
    pub tick_period: u64,
    /// Published by the worker: timer expiries handled while idle (a heartbeat), and the counter value at the
    /// last one. A worker that stops ticking while idle is dead or wedged.
    pub ticks: AtomicU64,
    pub last_tick: AtomicU64,
    /// Published by the worker: the counter value when the current job started, 0 when idle. A busy worker does not
    /// tick (IRQs stay masked during a job), so core 0 tells "long job" from "dead" with this.
    pub busy_since: AtomicU64,
    /// S2b: this worker's arena and result region (read-write, mapped only for this worker), set by core 0.
    pub arena: u64,
    pub arena_len: u64,
    pub result: u64,
    pub result_len: u64,
    /// S2b: written by the engine after every pass / set by core 0 to stop the job in flight.
    pub progress: core::sync::atomic::AtomicU32,
    pub cancel: core::sync::atomic::AtomicBool,
    /// P1(a): this worker's litmus area (`job::litmus::Area`, in its own read-write memory), 0 = none.
    pub litmus: u64,
    /// KR-5 (bench `enginepair`): the pair's mate word if this worker LEADS paired engine jobs, else 0.
    pub pair_lead: u64,
    /// KR-5: the same word if this worker is the pair's HELPER (ENGINE_HELP), else 0. Never both on one worker.
    pub pair_help: u64,
    /// M3.5b: the EL0 task core 0 mapped for this worker: its executable pages and its writable pages, as runs of
    /// adjacent addresses, [lo, hi) each ((0, 0) = unused; all unused = no task). EL0_ENTER refuses an entry or a
    /// stack outside them.
    pub el0_text: [(u64, u64); EL0_RUNS],
    pub el0_data: [(u64, u64); EL0_RUNS],
    /// M3.5e (`lend`): the hosted EL0 task's registers while the worker has the core.
    #[cfg(feature = "lend")]
    pub lend_frame: El0Frame,
    /// M3.5e: an EL0 task is hosted (set by EL0_ENTER).
    #[cfg(feature = "lend")]
    pub lend_live: bool,
    /// M3.5e: counter ticks between two looks at the task while a job runs (1 ms).
    #[cfg(feature = "lend")]
    pub lend_period: u64,
    /// M3.5e: times a running job was interrupted for the task (diagnostics).
    #[cfg(feature = "lend")]
    pub lend_ticks: AtomicU64,
    /// M3.5e: times the task ran (diagnostics).
    #[cfg(feature = "lend")]
    pub lend_passes: AtomicU64,
}

/// M3.5e (`lend`): an EL0 task's registers. The assembly in `arch-aarch64/src/smp.rs` uses the offsets: x0..x30 at
/// 0..=240, ELR at 248, SPSR at 256, SP_EL0 at 264.
#[cfg(feature = "lend")]
#[repr(C)]
pub struct El0Frame {
    pub x: [u64; 31],
    pub elr: u64,
    pub spsr: u64,
    pub sp: u64,
}
#[cfg(feature = "lend")]
impl El0Frame {
    pub const fn new() -> Self {
        El0Frame { x: [0; 31], elr: 0, spsr: 0, sp: 0 }
    }
}

/// M3.5e (`lend`): let the hosted task run until it waits. Of this core's interrupts only the stop can reach it.
///
/// # Safety
/// On the worker core, IRQs masked, `ctx` this core's context with a live task.
#[cfg(all(feature = "lend", target_arch = "aarch64"))]
unsafe fn el0_pass(ctx: *mut Ctx) {
    unsafe {
        let (gicd, sgi) = ((*ctx).gicd, (*ctx).sgi);
        crate::gic::only_stop_keep(gicd);
        crate::__smp_worker_el0_run(core::ptr::addr_of_mut!((*ctx).lend_frame));
        crate::gic::after_el0(gicd, sgi, crate::timer::INTID);
        (*ctx).lend_passes.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// M3.5e (`lend`): an interrupt taken while a job runs on a core that hosts an EL0 task (the 1 ms timer, or core 0's
/// doorbell when it has work for the task). The job waits on its own stack; the task runs until it waits again.
/// A stop ends the core like any fault. Called from the IRQ entry of the lend vector table with the caller-saved
/// registers saved; this code and the task use no FP/SIMD register (the task's access traps), so a job's stay intact.
///
/// # Safety
/// Only from that vector entry.
#[cfg(all(feature = "lend", target_arch = "aarch64"))]
pub unsafe extern "C" fn lend_tick() {
    unsafe {
        let block: usize;
        core::arch::asm!("mrs {}, tpidr_el1", out(reg) block, options(nomem, nostack));
        // BootBlock.worker (offset 104): this core's context.
        let ctx = core::ptr::read_volatile((block + 104) as *const u64) as usize as *mut Ctx;
        let gicc = (*ctx).gicc;
        let iar = crate::gic::ack(gicc);
        let id = iar & 0x3FF;
        if id >= 1020 {
            return;
        }
        if id == crate::timer::INTID {
            core::arch::asm!("msr cntp_ctl_el0, xzr", "isb", options(nomem, nostack));
        }
        crate::gic::eoi(gicc, iar);
        if id == crate::gic::SGI_STOP {
            core::arch::asm!("brk #0x35e", options(nomem, nostack)); // parks through the fault entry
        }
        (*ctx).lend_ticks.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        el0_pass(ctx);
        crate::timer::arm((*ctx).lend_period);
    }
}

/// M3.5e (`lend`): this core's settings for a hosted task, as `enter_el0` makes them: `wfe` / `wfi` allowed at EL0,
/// the counters readable, and the event stream ending a `wfe` (the worker's own, here) every 4096 counter ticks.
#[cfg(all(feature = "lend", target_arch = "aarch64"))]
unsafe fn lend_setup() {
    unsafe {
        core::arch::asm!(
            "msr cntp_ctl_el0, xzr",
            "mrs {t}, sctlr_el1",
            "orr {t}, {t}, #(1 << 16)",
            "orr {t}, {t}, #(1 << 18)",
            "msr sctlr_el1, {t}",
            "mov {t}, #0xc7",
            "msr cntkctl_el1, {t}",
            "isb",
            t = out(reg) _,
            options(nostack),
        )
    }
}

/// Runs of adjacent pages per kind a worker checks an EL0_ENTER request against.
pub const EL0_RUNS: usize = 8;

/// M3.5b: whether an EL0_ENTER request names an entry inside one run of the task's code and a stack top inside (or
/// at the end of) one run of its writable pages.
pub fn el0_request_ok(entry: u64, sp: u64, text: &[(u64, u64)], data: &[(u64, u64)]) -> bool {
    entry % 4 == 0 && sp % 16 == 0 && text.iter().any(|r| r.1 > r.0 && entry >= r.0 && entry < r.1) && data.iter().any(|r| r.1 > r.0 && sp > r.0 && sp <= r.1)
}

/// M3.5b: drop to EL0. Every general register is cleared (no EL1 value reaches the task). SPSR = EL0t with D, A
/// and F masked and IRQs open: the task has no interrupt handler, so the one interrupt left enabled, core 0's stop
/// SGI (`gic::only_stop`), ends it like any exception (M3.5c: core 0's way to stop a task that overran). This core's timer is
/// switched off: an expiry would end the task the same way. The two register changes stay after the task ends: a recovered worker's executive
/// does not depend on either. Never returns: the next entry to EL1 on this core is the fault stub.
///
/// # Safety
/// `entry` and `sp` passed [`el0_request_ok`] against mappings core 0 built for this worker.
#[cfg(target_arch = "aarch64")]
unsafe fn enter_el0(entry: u64, sp: u64) -> ! {
    unsafe {
        core::arch::asm!(
            "msr cntp_ctl_el0, xzr",
            // This core only: the task may wait with wfe / wfi (SCTLR_EL1.nTWE, nTWI) and read the counters
            // (CNTKCTL_EL1.EL0PCTEN, EL0VCTEN); the event stream (EVNTEN, counter bit 12: every 4096 ticks, 76 us
            // at 54 MHz) ends a wfe, so a task with no interrupt path can still poll on a period.
            "mrs x2, sctlr_el1",
            "orr x2, x2, #(1 << 18)",
            "orr x2, x2, #(1 << 16)",
            "msr sctlr_el1, x2",
            "mov x2, #0xc7",
            "msr cntkctl_el1, x2",
            "isb",
            "msr elr_el1, x0",
            "msr sp_el0, x1",
            "mov x2, #0x340",
            "msr spsr_el1, x2",
            "mov x0, xzr", "mov x1, xzr", "mov x2, xzr", "mov x3, xzr", "mov x4, xzr", "mov x5, xzr", "mov x6, xzr",
            "mov x7, xzr", "mov x8, xzr", "mov x9, xzr", "mov x10, xzr", "mov x11, xzr", "mov x12, xzr", "mov x13, xzr",
            "mov x14, xzr", "mov x15, xzr", "mov x16, xzr", "mov x17, xzr", "mov x18, xzr", "mov x19, xzr", "mov x20, xzr",
            "mov x21, xzr", "mov x22, xzr", "mov x23, xzr", "mov x24, xzr", "mov x25, xzr", "mov x26, xzr", "mov x27, xzr",
            "mov x28, xzr", "mov x29, xzr", "mov x30, xzr",
            "eret",
            in("x0") entry, in("x1") sp,
            options(noreturn),
        )
    }
}

/// Execute one job. Pure except for the deliberate fault and the reads inside the granted window.
/// `engine` is the entry of the hard-float engine image (0 = none); it is only called on a worker core that has
/// enabled FP/SIMD for itself.
pub fn execute(j: &Job, window_base: u64, window_len: u64, engine: usize, clock: fn() -> u64, env: &job::EngineEnv) -> Done {
    let (st, value) = match j.op {
        op::ECHO => (status::OK, j.a ^ j.b),
        // Reached only when `run` refused the request (or on a host): never entered.
        op::EL0_ENTER => (status::OUT_OF_WINDOW, 0),
        op::SUM64 => {
            let Some(bytes) = j.b.checked_mul(8) else { return done(j, status::OUT_OF_WINDOW, 0) };
            if !job::in_window(j.a, bytes, 8, window_base, window_len) {
                return done(j, status::OUT_OF_WINDOW, 0);
            }
            // SAFETY: inside the read-only window core 0 granted, aligned, bounds-checked above.
            let s = unsafe { core::slice::from_raw_parts(j.a as usize as *const u64, j.b as usize) };
            (status::OK, job::sum64(s))
        }
        op::FNV64 => {
            if !job::in_window(j.a, j.b, 1, window_base, window_len) {
                return done(j, status::OUT_OF_WINDOW, 0);
            }
            // SAFETY: as above.
            let s = unsafe { core::slice::from_raw_parts(j.a as usize as *const u8, j.b as usize) };
            (status::OK, job::fnv64(s))
        }
        op::FAULT => {
            #[cfg(target_arch = "aarch64")]
            // SAFETY: a deliberate exception; the worker vectors park this core.
            unsafe {
                core::arch::asm!("brk #0x77", options(nomem, nostack))
            };
            (status::UNKNOWN_OP, 0)
        }
        #[cfg(all(feature = "membw", target_arch = "aarch64"))]
        op::SUM64_BENCH => {
            if j.a & 7 != 0 || j.b > (1 << 27) {
                return done(j, status::OUT_OF_WINDOW, 0);
            }
            // SAFETY: deliberately not window-checked (bench); the worker's page tables decide, a fault parks
            // this core. Aligned and bounded above.
            let s = unsafe { core::slice::from_raw_parts(j.a as usize as *const u64, j.b as usize) };
            (status::OK, job::sum64(s))
        }
        #[cfg(all(feature = "mmu-probe", target_arch = "aarch64"))]
        op::PROBE_READ => {
            // SAFETY: deliberately unchecked; the worker's page tables decide (a fault parks this core).
            (status::OK, unsafe { core::ptr::read_volatile(j.a as usize as *const u64) })
        }
        #[cfg(all(feature = "mmu-probe", target_arch = "aarch64"))]
        op::PROBE_WRITE => {
            // SAFETY: as above.
            unsafe { core::ptr::write_volatile(j.a as usize as *mut u64, j.b) };
            (status::OK, 0)
        }
        op::GEMV_I8 => gemv(j, window_base, window_len, engine, env),
        op::ENGINE_LOAD => {
            if !job::in_window(j.a, core::mem::size_of::<job::EngineLoad>() as u64, 8, window_base, window_len) {
                return done(j, status::OUT_OF_WINDOW, 0);
            }
            call_engine(engine, op::ENGINE_LOAD, j.a, 0, env)
        }
        // The prompt's range is an offset/length INSIDE the window; the engine bounds it (core_job::run).
        // KR-10: with or without the LONE2 flag (the engine entry reads it from the op).
        op::ENGINE_INFER | op::ENGINE_INVESTIGATE => call_engine(engine, j.op, j.a, j.b, env),
        x if x == op::ENGINE_INFER | op::LONE2 || x == op::ENGINE_INVESTIGATE | op::LONE2 => call_engine(engine, j.op, j.a, j.b, env),
        #[cfg(feature = "coarse-bench")]
        x if x & !op::LONE2 == op::ENGINE_INFER_COARSE => call_engine(engine, j.op, j.a, j.b, env),
        // KR-5: only the pair's helper, which core 0 mapped the lead's memory for (the mate word is set on no other).
        op::ENGINE_HELP if env.mate != 0 => call_engine(engine, op::ENGINE_HELP, 0, 0, env),
        op::ENGINE_HELP => (status::UNSUPPORTED, 0),
        op::SPIN => spin(j.a, j.b, clock),
        #[cfg(target_arch = "aarch64")]
        // a = test | rounds << 16, b = the litmus area core 0 placed in this worker's own read-write memory.
        op::LITMUS => litmus_worker(j.b as usize, (j.a & 0xffff) as u32, j.a >> 16),
        _ => (status::UNKNOWN_OP, 0),
    };
    done(j, st, value)
}

/// GEMV_I8: the parameter block, W and x must all lie in the read-only window; y lives on this core's stack.
fn gemv(j: &Job, window_base: u64, window_len: u64, engine: usize, env: &job::EngineEnv) -> (u32, u64) {
    let psz = core::mem::size_of::<job::GemvParams>() as u64;
    if !job::in_window(j.a, psz, 8, window_base, window_len) {
        return (status::OUT_OF_WINDOW, 0);
    }
    // SAFETY: inside the window, aligned, bounds-checked above.
    let p = unsafe { core::ptr::read_volatile(j.a as usize as *const job::GemvParams) };
    if p.rows == 0 || p.rows > job::GEMV_MAX_ROWS || p.cols == 0 || p.cols > job::GEMV_MAX_COLS || p.cols % 16 != 0 {
        return (status::BAD_PARAMS, 0);
    }
    let (rows, cols) = (p.rows as usize, p.cols as usize);
    let wlen = (rows * cols) as u64; // <= 256 * 4096: no overflow
    if !job::in_window(p.w, wlen, 1, window_base, window_len) || !job::in_window(p.x, cols as u64, 1, window_base, window_len) {
        return (status::OUT_OF_WINDOW, 0);
    }
    let mut y = [0i32; job::GEMV_MAX_ROWS as usize];
    let st = if p.path == job::path::SCALAR {
        // SAFETY: both ranges inside the window (checked above).
        let (w, x) = unsafe {
            (
                core::slice::from_raw_parts(p.w as usize as *const i8, rows * cols),
                core::slice::from_raw_parts(p.x as usize as *const i8, cols),
            )
        };
        job::gemv_i8_scalar(w, x, rows, cols, &mut y);
        status::OK
    } else {
        // The engine computes y into this call's scratch (the parameter block, W and x were checked above).
        let e = job::EngineEnv { scratch: y.as_mut_ptr() as u64, scratch_len: y.len() as u64, ..*env };
        call_engine(engine, op::GEMV_I8, j.a, 0, &e).0
    };
    if st != status::OK {
        return (st, 0);
    }
    (status::OK, job::hash_i32(&y[..rows]))
}

/// Call the hard-float engine image (S2a/S2b). UNSUPPORTED when this worker has none.
fn call_engine(engine: usize, opc: u32, a: u64, b: u64, env: &job::EngineEnv) -> (u32, u64) {
    if engine == 0 {
        return (status::UNSUPPORTED, 0);
    }
    // SAFETY: `engine` is the entry core 0 mapped executable in this worker's private tables; FP/SIMD is enabled
    // on this core (`run`); every address in `env` lies in a region core 0 mapped for this worker.
    let f: job::EngineEntry = unsafe { core::mem::transmute::<usize, job::EngineEntry>(engine) };
    let mut value = 0u64;
    let st = unsafe { f(opc, a, b, env, &mut value) };
    (st, value)
}

/// P1(a): the worker's side of `rounds` litmus rounds. Waits for core 0's `go = k`, runs its half, then writes the
/// observed value and `done = k`. A round that never starts within the budget ends the job (core 0 died or gave up).
#[cfg(target_arch = "aarch64")]
fn litmus_worker(area: usize, test: u32, rounds: u64) -> (u32, u64) {
    use crate::job::litmus::{Area, MP, SB, WITH_BARRIERS};
    use core::ptr::{read_volatile, write_volatile};
    if area == 0 {
        return (status::UNSUPPORTED, 0);
    }
    // SAFETY: core 0 placed the Area in this worker's own read-write memory and only touches it by the protocol.
    let a = unsafe { &*(area as *const Area) };
    let bar = test & WITH_BARRIERS != 0;
    for k in 1..=rounds {
        let mut spins = 0u64;
        // SAFETY: plain volatile accesses to the shared lines (the point of the test).
        unsafe {
            while read_volatile(a.go.ptr()) != k {
                spins += 1;
                if spins > 200_000_000 {
                    return (status::DEADLINE, k - 1);
                }
                core::hint::spin_loop();
            }
            core::arch::asm!("dmb ish", options(nostack)); // round start: see core 0's reset of x/y/flag
            let r = match test & 0xff {
                SB => {
                    write_volatile(a.y.ptr(), 1);
                    if bar {
                        core::arch::asm!("dmb ish", options(nostack));
                    }
                    read_volatile(a.x.ptr())
                }
                MP => {
                    write_volatile(a.data.ptr(), k);
                    if bar {
                        core::arch::asm!("dmb ishst", options(nostack));
                    }
                    write_volatile(a.flag.ptr(), k);
                    0
                }
                _ => return (status::UNKNOWN_OP, k - 1),
            };
            write_volatile(a.r.ptr(), r);
            core::arch::asm!("dmb ish", options(nostack)); // r before done
            write_volatile(a.done.ptr(), k);
        }
    }
    (status::OK, rounds)
}

/// SPIN: `iters` rounds of an integer mix, checking the clock every 1024 rounds against `budget` ticks.
fn spin(iters: u64, budget: u64, clock: fn() -> u64) -> (u32, u64) {
    let start = clock();
    let mut h: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut i = 0u64;
    while i < iters {
        h = (h ^ i).wrapping_mul(0x0000_0100_0000_01b3).rotate_left(17);
        i += 1;
        if i % 1024 == 0 && clock().wrapping_sub(start) > budget {
            return (status::DEADLINE, i);
        }
    }
    (status::OK, h)
}

fn done(j: &Job, status: u32, value: u64) -> Done {
    Done { id: j.id, status, value }
}

/// The worker main loop. Never returns.
///
/// # Safety
/// Called once, on a worker core, with the context core 0 built for it.
#[cfg(target_arch = "aarch64")]
pub unsafe fn run(ctx: &mut Ctx) -> ! {
    use core::sync::atomic::Ordering;
    // SAFETY: bases from core 0's boot context; this core only.
    let mask = unsafe { crate::gic::enable_doorbell(ctx.gicd, ctx.gicc, ctx.sgi) };
    // S2: enable FP/SIMD for THIS core only (CPACR_EL1.FPEN = 0b11). Core 0 is untouched and stays softfloat;
    // the worker's own Rust never uses the V registers, only the engine image does.
    let (cpacr, isar0): (u64, u64);
    // SAFETY: EL1 system registers of this core.
    unsafe {
        core::arch::asm!(
            "mrs {c}, cpacr_el1",
            "orr {c}, {c}, #(3 << 20)",
            "msr cpacr_el1, {c}",
            "isb",
            "mrs {i}, id_aa64isar0_el1",
            c = out(reg) cpacr, i = out(reg) isar0,
            options(nostack),
        )
    };
    ctx.cpacr.store(cpacr, Ordering::Relaxed);
    ctx.isar0.store(isar0, Ordering::Relaxed);
    // S1c: this core's own timer, a heartbeat while idle.
    if ctx.tick_period != 0 {
        // SAFETY: GICD base from core 0; banked PPI of this core.
        unsafe { crate::gic::enable_ppi(ctx.gicd, crate::timer::INTID) };
        crate::timer::arm(ctx.tick_period);
    }
    // Model phase 2 (review of #1861): a GB3 grant is not .bss and may hold a previous boot's data (DRAM survives a
    // warm reset). Clear the engine's header page (model magic + Kept block) before reporting ready, so "no model
    // loaded" holds until a load. The rest of the arena is written by `load` before the engine reads it. A full scrub
    // (474 MiB) is too slow under TCG for the doorbell deadline; it is a CM5 follow-up (dc zva on core 0).
    const HDR_PAGE: u64 = 4096;
    if ctx.arena != 0 && ctx.arena_len >= HDR_PAGE {
        // SAFETY: core 0 mapped [arena, arena+len) read-write for this worker only; no job runs yet.
        unsafe { core::ptr::write_bytes(ctx.arena as *mut u8, 0, HDR_PAGE as usize) };
    }
    ctx.cpu_mask.store(mask, Ordering::Release);
    loop {
        // M3.5e: the hosted task first, until it waits. Under load it never waits, and no job starts.
        #[cfg(feature = "lend")]
        if ctx.lend_live {
            // SAFETY: this core's context, IRQs masked.
            unsafe { el0_pass(ctx) };
        }
        while let Some(j) = ctx.jobs.pop() {
            ctx.busy_since.store(crate::timer::now().max(1), Ordering::Release);
            #[cfg(feature = "lend")]
            if j.op == op::EL0_ENTER && !ctx.lend_live && el0_request_ok(j.a, j.b, &ctx.el0_text, &ctx.el0_data) {
                ctx.lend_frame = El0Frame::new();
                (ctx.lend_frame.elr, ctx.lend_frame.sp, ctx.lend_frame.spsr) = (j.a, j.b, 0x340);
                // SAFETY: this core's system registers and banked GIC bytes; a stop left from an earlier task is
                // cleared here, once.
                unsafe {
                    crate::gic::only_stop(ctx.gicd);
                    lend_setup();
                }
                ctx.lend_live = true;
                break; // to the task; busy_since stays set (core 0 reads "busy")
            }
            #[cfg(not(feature = "lend"))]
            if j.op == op::EL0_ENTER && el0_request_ok(j.a, j.b, &ctx.el0_text, &ctx.el0_data) {
                // SAFETY: checked against the task core 0 mapped; busy_since stays set (core 0 reads "busy"). Only the
                // stop interrupt can reach the task.
                unsafe {
                    crate::gic::only_stop(ctx.gicd);
                    enter_el0(j.a, j.b)
                }
            }
            let env = job::EngineEnv {
                window: ctx.window_base,
                window_len: ctx.window_len,
                arena: ctx.arena,
                arena_len: ctx.arena_len,
                result: ctx.result,
                result_len: ctx.result_len,
                scratch: 0,
                scratch_len: 0,
                progress: &ctx.progress as *const _ as u64,
                cancel: &ctx.cancel as *const _ as u64,
                mate: if j.op == op::ENGINE_HELP { ctx.pair_help } else { ctx.pair_lead },
            };
            // M3.5e: while a job runs on a core that hosts a task, the timer and the doorbell interrupt it (`lend_tick`).
            #[cfg(feature = "lend")]
            if ctx.lend_live {
                crate::timer::arm(ctx.lend_period);
                // SAFETY: this core; the lend vector table takes the IRQ.
                unsafe { core::arch::asm!("msr daifclr, #2", options(nomem, nostack)) };
            }
            #[cfg(feature = "pcsample")] let pcs = j.op == op::ENGINE_INFER && unsafe { crate::heqk_pcs_begin() }; let d = execute(&j, ctx.window_base, ctx.window_len, ctx.engine, crate::timer::now, &env); #[cfg(feature = "pcsample")] if pcs { unsafe { crate::heqk_pcs_end() } }
            #[cfg(feature = "lend")]
            if ctx.lend_live {
                // SAFETY: this core; the job is over.
                unsafe { core::arch::asm!("msr daifset, #2", "msr cntp_ctl_el0, xzr", "isb", options(nomem, nostack)) };
            }
            #[cfg(feature = "lend")]
            ctx.busy_since.store(if ctx.lend_live { crate::timer::now().max(1) } else { 0 }, Ordering::Release);
            #[cfg(not(feature = "lend"))]
            ctx.busy_since.store(0, Ordering::Release);
            while !ctx.done.push(d) {
                core::hint::spin_loop(); // core 0 drains results; the ring is sized for a burst
            }
            ctx.served.fetch_add(1, Ordering::Relaxed);
            // SAFETY: plain event signal for a core 0 waiting in wfe.
            unsafe { core::arch::asm!("sev", options(nomem, nostack)) };
        }
        // M3.5e: with a task hosted, wait as the task would have (an event, or the event stream) and go round.
        #[cfg(feature = "lend")]
        if ctx.lend_live {
            // The first `wfe` only takes the event the exception return from the task left (metal 2026-12-06: with
            // one `wfe` the core went round 3.2 million times a second); the second waits. An event core 0 sent in
            // between is taken with it: the event stream bounds that wait at 4096 counter ticks (76 us at 54 MHz).
            // SAFETY: plain waits.
            unsafe { core::arch::asm!("wfe", "wfe", options(nomem, nostack)) };
            continue;
        }
        // SAFETY: after enable_doorbell on this core. A doorbell rung while we were draining is
        // still pending, so this returns at once: no lost wake-up.
        let (period, ticks, last) = (ctx.tick_period, &ctx.ticks, &ctx.last_tick);
        unsafe {
            crate::gic::wait(ctx.gicc, |id| {
                if id == crate::timer::INTID && period != 0 {
                    // Re-arm before EOI (the timer is level-sensitive), then publish the heartbeat.
                    crate::timer::arm(period);
                    last.store(crate::timer::now(), Ordering::Relaxed);
                    ticks.fetch_add(1, Ordering::Release);
                }
            })
        };
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn an_el0_request_must_name_the_tasks_own_pages() {
        let (text, data) = (&[(0x1000u64, 0x3000u64), (0, 0)][..], &[(0x3000u64, 0x5000u64), (0x9000, 0xa000)][..]);
        assert!(el0_request_ok(0x1000, 0x5000, text, data));
        assert!(el0_request_ok(0x2ffc, 0x3010, text, data));
        assert!(el0_request_ok(0x1000, 0xa000, text, data), "a second run of writable pages");
        assert!(!el0_request_ok(0x1000, 0x8000, text, data), "between two runs");
        assert!(!el0_request_ok(0x3000, 0x5000, text, data), "entry past the code");
        assert!(!el0_request_ok(0x0ffc, 0x5000, text, data), "entry before the code");
        assert!(!el0_request_ok(0x1002, 0x5000, text, data), "entry not on an instruction");
        assert!(!el0_request_ok(0x1000, 0x3000, text, data), "stack top at the bottom of the data");
        assert!(!el0_request_ok(0x1000, 0x5010, text, data), "stack top past the data");
        assert!(!el0_request_ok(0x1000, 0x4ff8, text, data), "stack not 16-byte aligned");
        assert!(!el0_request_ok(0x1000, 0x5000, &[(0, 0)], data), "no task");
        assert!(!el0_request_ok(0x0, 0x5000, &[(0, 0)], data), "an unused run is not address 0");
        assert!(!el0_request_ok(0x1000, 0x5000, text, &[(0, 0)]), "no writable page");
        // a host (and a worker that refused) answers the job, never enters
        let d = execute(&Job { id: 9, op: op::EL0_ENTER, a: 0x1000, b: 0x5000 }, 0, 0, 0, fake_clock, &job::EngineEnv::default());
        assert_eq!((d.id, d.status), (9, status::OUT_OF_WINDOW));
    }

    static CLOCK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    /// Advances by 1 on every read: a budget of N ticks lets about N*1024 rounds run.
    fn fake_clock() -> u64 {
        CLOCK.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    #[test]
    fn spin_stops_at_its_budget() {
        let done = execute(&Job { id: 1, op: op::SPIN, a: 1 << 40, b: 10 }, 0, 0, 0, fake_clock, &job::EngineEnv::default());
        assert_eq!(done.status, status::DEADLINE);
        assert!(done.value >= 10 * 1024 && done.value <= 13 * 1024, "{}", done.value);
        let small = execute(&Job { id: 2, op: op::SPIN, a: 100, b: 10 }, 0, 0, 0, fake_clock, &job::EngineEnv::default());
        assert_eq!(small.status, status::OK);
    }

    #[test]
    fn execute_checks_the_window() {
        static DATA: [u64; 4] = [1, 2, 3, u64::MAX];
        let base = DATA.as_ptr() as u64;
        let ok = execute(&Job { id: 7, op: op::SUM64, a: base, b: 4 }, base, 32, 0, fake_clock, &job::EngineEnv::default());
        assert_eq!(ok, Done { id: 7, status: status::OK, value: 5 }); // wraps
        let out = execute(&Job { id: 8, op: op::SUM64, a: base, b: 5 }, base, 32, 0, fake_clock, &job::EngineEnv::default());
        assert_eq!(out.status, status::OUT_OF_WINDOW);
        let huge = execute(&Job { id: 9, op: op::SUM64, a: base, b: u64::MAX }, base, 32, 0, fake_clock, &job::EngineEnv::default());
        assert_eq!(huge.status, status::OUT_OF_WINDOW);
        assert_eq!(execute(&Job { id: 1, op: op::ECHO, a: 5, b: 3 }, 0, 0, 0, fake_clock, &job::EngineEnv::default()).value, 6);
        assert_eq!(execute(&Job { id: 2, op: 42, a: 0, b: 0 }, 0, 0, 0, fake_clock, &job::EngineEnv::default()).status, status::UNKNOWN_OP);
    }

    #[test]
    fn engine_help_needs_the_pair() {
        // KR-5: a worker that is not the pair's helper has no mate word: refused, the engine is never called.
        let d = execute(&Job { id: 5, op: op::ENGINE_HELP, a: 0, b: 0 }, 0, 0, 0, fake_clock, &job::EngineEnv::default());
        assert_eq!(d.status, status::UNSUPPORTED);
        // A helper without an engine image: unsupported too.
        let env = job::EngineEnv { mate: 0x1000, ..job::EngineEnv::default() };
        assert_eq!(execute(&Job { id: 6, op: op::ENGINE_HELP, a: 0, b: 0 }, 0, 0, 0, fake_clock, &env).status, status::UNSUPPORTED);
    }

    #[test]
    fn gemv_in_the_window() {
        #[repr(C, align(8))]
        struct Win([u8; 4096]);
        let mut win = Win([0; 4096]);
        let base = win.0.as_ptr() as u64;
        for (i, b) in win.0.iter_mut().enumerate().skip(64) {
            *b = (i as u8).wrapping_mul(29) ^ 0x5a;
        }
        let (rows, cols) = (8u32, 32u32);
        let p = job::GemvParams { w: base + 64, x: base + 64 + 256, rows, cols, path: job::path::SCALAR, _pad: 0 };
        unsafe { core::ptr::write(win.0.as_mut_ptr() as *mut job::GemvParams, p) };
        let d = execute(&Job { id: 1, op: op::GEMV_I8, a: base, b: 0 }, base, 4096, 0, fake_clock, &job::EngineEnv::default());
        let w: &[i8] = unsafe { core::slice::from_raw_parts((base + 64) as *const i8, 256) };
        let x: &[i8] = unsafe { core::slice::from_raw_parts((base + 320) as *const i8, 32) };
        let mut y = [0i32; 8];
        job::gemv_i8_scalar(w, x, 8, 32, &mut y);
        assert_eq!(d, Done { id: 1, status: status::OK, value: job::hash_i32(&y) });
        // NEON without an engine image: unsupported, never computed elsewhere.
        unsafe { (*(win.0.as_mut_ptr() as *mut job::GemvParams)).path = job::path::NEON };
        assert_eq!(execute(&Job { id: 2, op: op::GEMV_I8, a: base, b: 0 }, base, 4096, 0, fake_clock, &job::EngineEnv::default()).status, status::UNSUPPORTED);
        // W running past the window.
        unsafe { (*(win.0.as_mut_ptr() as *mut job::GemvParams)).rows = 200 };
        assert_eq!(execute(&Job { id: 3, op: op::GEMV_I8, a: base, b: 0 }, base, 4096, 0, fake_clock, &job::EngineEnv::default()).status, status::OUT_OF_WINDOW);
        // cols not a multiple of 16.
        unsafe { (*(win.0.as_mut_ptr() as *mut job::GemvParams)).cols = 30 };
        assert_eq!(execute(&Job { id: 4, op: op::GEMV_I8, a: base, b: 0 }, base, 4096, 0, fake_clock, &job::EngineEnv::default()).status, status::BAD_PARAMS);
    }
}
