// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0060 amendment (2026-11-26) stage S0a: secondary-core start on tiers WITHOUT HBoot
//! (QEMU `virt` with no EL2, OCI A1 EL1 guest). Core 0 starts each secondary with PSCI
//! `CPU_ON` over HVC; the secondary enters [`secondary_entry`] at EL1 with its MMU off,
//! takes core 0's stage-1 translation regime (MAIR/TCR/TTBR0/SCTLR, read on core 0 at start
//! time), installs its own fault vectors, publishes `ALIVE` and parks in `wfe`.
//!
//! **Worker cores never execute kernel code.** Nothing here touches a kernel `static mut`;
//! the only shared state is one [`BootBlock`] per core, written by core 0 before start and
//! afterwards only by its own core (single writer per field group). This keeps the
//! single-core contract of `ARCHITECTURE.md` true for the kernel, which still runs only on
//! core 0 (ADR 0060 amendment W1).
//!
//! NOT the CM5 path: there HBoot starts cores over SMC and installs stage-2 first
//! (stage S0b, `[P-smp-stage2]`). The kernel refuses `smpboot` together with `cm5`.
//!
//! S1b: every worker runs on its own private stage-1 tables (`build_worker_tables`), built by
//! core 0 before start and never changed, so core 0's core-local TLB maintenance (`tlbi vmalle1`)
//! cannot leave a worker with stale translations, and kernel .data/.bss is unmapped for workers.

use core::sync::atomic::{AtomicU64, Ordering};

/// Status values in [`BootBlock::status`].
pub const ST_OFF: u64 = 0;
/// Started over PSCI, not yet in Rust.
pub const ST_STARTED: u64 = 1;
/// In Rust at EL1, MMU on, parked in `wfe`.
pub const ST_ALIVE: u64 = 2;
/// Took an exception; `esr` holds ESR_EL1; the core is parked with interrupts masked.
pub const ST_FAULT: u64 = 3;

/// Maximum cores this stage handles (QEMU gate uses 4; CM5 has 4).
pub const MAX_CORES: usize = 8;
const STACK_SIZE: usize = 64 * 1024; // S2b: the engine's load path (verify + admit) runs here too

/// Per-core start block. Read by the secondary with its MMU and caches OFF, so core 0
/// cleans it to the point of coherency before `CPU_ON`. Field offsets are used by the
/// assembly below: keep the layout in sync.
#[repr(C, align(64))]
pub struct BootBlock {
    pub stack_top: u64, // 0
    pub mair: u64,      // 8
    pub tcr: u64,       // 16
    pub ttbr0: u64,     // 24
    pub sctlr: u64,     // 32
    pub vbar: u64,      // 40
    /// Core 0 -> worker: a value the worker must transform (proves it ran Rust with MMU on).
    pub challenge: u64, // 48
    /// Core 0 -> worker: 1 = execute `brk` after coming alive (fault-containment proof).
    pub fault_test: u64, // 56
    // ---- written by the worker only ----
    pub status: AtomicU64,   // 64
    pub mpidr: AtomicU64,    // 72
    pub response: AtomicU64, // 80
    pub esr: AtomicU64,      // 88
    pub el: AtomicU64,       // 96
    /// Core 0 -> worker: `*mut heqk_worker::exec::Ctx`, or 0 to park after start (S0a only).
    pub worker: u64, // 104
    /// Written by the fault stub: FAR_EL1 of the faulting access.
    pub far: AtomicU64, // 112
    /// S0b: the VTTBR_EL2 HBoot's trampoline read back on this core and passed in x1 (0 = no HBoot, e.g. QEMU).
    pub s2_vttbr: AtomicU64, // 120
    /// S0b: the HCR_EL2 it read back, passed in x2 (bit 0 VM = stage-2 on).
    pub s2_hcr: AtomicU64, // 128
    /// M1.1 (BCM2712 plan): core 0 -> a FAULTED worker: `*mut heqk_worker::exec::Ctx` to restart into, 0 = stay
    /// parked. The fault stub waits on it, then re-enters the executive on a fresh stack (`restart_worker`).
    pub restart: AtomicU64, // 136
    /// M3.5e (`wifi-lend`): the worker's stack pointer inside `__smp_worker_el0_run` while its EL0 task runs, else 0.
    /// Worker only (assembly).
    pub lend_sp: u64, // 144
    /// Written by the worker at its start: 1 = PAN is on there (`pan::state`), read back.
    pub pan: AtomicU64, // 152
}

const ZERO_BLOCK: BootBlock = BootBlock {
    stack_top: 0,
    mair: 0,
    tcr: 0,
    ttbr0: 0,
    sctlr: 0,
    vbar: 0,
    challenge: 0,
    fault_test: 0,
    status: AtomicU64::new(ST_OFF),
    mpidr: AtomicU64::new(0),
    response: AtomicU64::new(0),
    esr: AtomicU64::new(0),
    el: AtomicU64::new(0),
    worker: 0,
    far: AtomicU64::new(0),
    s2_vttbr: AtomicU64::new(0),
    s2_hcr: AtomicU64::new(0),
    restart: AtomicU64::new(0),
    lend_sp: 0,
    pan: AtomicU64::new(0),
};

/// Under each worker stack: pages of its area that its own tables leave out. A stack that grows too far faults there (the
/// worker's fault stub pushes nothing), instead of running into the job rings and the saved context.
const STACK_GUARD: usize = 16 * 1024;
#[repr(C, align(4096))]
struct Guard([u8; STACK_GUARD]);

/// Everything one worker core may write, in one page-aligned, page-multiple area (S1b): its boot
/// block (first, so TPIDR_EL1 points at both), its two rings, its executive context and its stack.
/// The worker's private tables map exactly this area read-write and no other kernel data.
#[repr(C, align(4096))]
struct CoreShared {
    block: BootBlock,
    jobs: Ring<Job>,
    done: Ring<Done>,
    ctx: core::mem::MaybeUninit<Ctx>,
    /// P1(a): the litmus lines core 0 and this worker share (inside the worker's own read-write area).
    litmus: heqk_worker::job::litmus::Area,
    guard: Guard, stack: [u8; STACK_SIZE], #[cfg(feature = "pcsample")] pcs: pcs::Pcs,
}

static mut CORES: [CoreShared; MAX_CORES] = [const {
    CoreShared {
        block: ZERO_BLOCK,
        jobs: Ring::new(),
        done: Ring::new(),
        ctx: core::mem::MaybeUninit::uninit(),
        litmus: heqk_worker::job::litmus::Area::new(),
        guard: Guard([0; STACK_GUARD]), stack: [0; STACK_SIZE], #[cfg(feature = "pcsample")] pcs: pcs::Pcs::new(),
    }
}; MAX_CORES];

/// The response a worker must publish for `challenge`.
pub const fn expected_response(challenge: u64, mpidr: u64) -> u64 {
    challenge.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ mpidr
}

core::arch::global_asm!(
    r#"
.section .text
.balign 4096
.global __smp_worker_vectors
__smp_worker_vectors:
    .rept 16
    .balign 0x80
    b       __smp_worker_fault
    .endr

// Any exception on a worker core: record ESR_EL1 and FAULT in its own block (TPIDR_EL1),
// then park with everything masked. Never returns, never touches kernel state.
.global __smp_worker_fault
__smp_worker_fault:
    msr     daifset, #0xf
    mrs     x0, tpidr_el1
    cbz     x0, 2f
    mrs     x1, esr_el1
    str     x1, [x0, #88]
    mrs     x1, far_el1
    str     x1, [x0, #112]
    add     x2, x0, #64
    mov     x1, #3
    stlr    x1, [x2]
    dsb     ish
    sev
    // M1.1: wait for core 0's restart word (block + 136), then re-enter the executive on a fresh stack.
    add     x3, x0, #136
1:  wfe
    ldar    x1, [x3]
    cbz     x1, 1b
    ldr     x2, [x0, #0]
    mov     sp, x2
    bl      __smp_worker_restart_rust
2:  wfe
    b       2b

// PSCI CPU_ON entry: EL1, MMU off, x0 = &BootBlock (identity-mapped PA == VA).
.global __smp_secondary_entry
__smp_secondary_entry:
    msr     daifset, #0xf
    mrs     x9, CurrentEL           // research/m5-shaped-qemu: the firmware starts a core at EL2
    cmp     x9, #8
    b.ne    9f
    mrs     x9, mpidr_el1          // what EL1 will read as its own MPIDR and MIDR: unknown after a real reset
    msr     vmpidr_el2, x9
    mrs     x9, midr_el1
    msr     vpidr_el2, x9
    mov     x9, #3                 // the physical timer and counter without a trap
    msr     cnthctl_el2, x9
    msr     cntvoff_el2, xzr
    mov     x9, #0x33ff            // no trap of FP/SIMD
    msr     cptr_el2, x9
    msr     hstr_el2, xzr
    movz    x9, #0x0800            // SCTLR_EL1 as after a clean start: MMU and caches off
    movk    x9, #0x30d0, lsl #16
    msr     sctlr_el1, x9
    mov     x9, #(1 << 31)
    msr     hcr_el2, x9
    mov     x9, #0x3c5
    msr     spsr_el2, x9
    adr     x9, 9f
    msr     elr_el2, x9
    isb
    eret
9:
    mov     x19, x1                 // S0b: HBoot's stage-2 readbacks; stored by Rust once the MMU is on
    mov     x20, x2
    msr     tpidr_el1, x0
    ldr     x1, [x0, #0]
    mov     sp, x1
    ldr     x1, [x0, #40]
    msr     vbar_el1, x1
    ldr     x1, [x0, #8]
    msr     mair_el1, x1
    ldr     x1, [x0, #16]
    msr     tcr_el1, x1
    ldr     x1, [x0, #24]
    msr     ttbr0_el1, x1
    dsb     ish
    isb
    tlbi    vmalle1
    dsb     ish
    isb
    ldr     x1, [x0, #32]
    msr     sctlr_el1, x1
    isb
    mov     x1, x19
    mov     x2, x20
    bl      __smp_secondary_rust
3:  wfe
    b       3b
"#
);

extern "C" {
    fn __smp_secondary_entry();
    static __smp_worker_vectors: u8;
}

/// First Rust on a worker core. MMU and caches are on; the block is reached through
/// TPIDR_EL1. Only this core's own block is written.
#[no_mangle]
extern "C" fn __smp_secondary_rust(block: *mut BootBlock, s2_vttbr: u64, s2_hcr: u64) -> ! {
    let b = unsafe { &*block };
    #[cfg(not(any(feature = "lend", feature = "wifi-lend")))]
    crate::pan::on(); // a lent core reads its task's pages at EL1 by design; every other worker never does
    b.pan.store((crate::pan::state() == Some(true)) as u64, Ordering::Relaxed);
    b.s2_vttbr.store(s2_vttbr, Ordering::Relaxed);
    b.s2_hcr.store(s2_hcr, Ordering::Relaxed);
    let mpidr: u64;
    let el: u64;
    unsafe {
        core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
        core::arch::asm!("mrs {}, CurrentEL", out(reg) el, options(nomem, nostack));
    }
    let mpidr = mpidr & 0xff_00ff_ffff;
    b.mpidr.store(mpidr, Ordering::Relaxed);
    b.el.store((el >> 2) & 3, Ordering::Relaxed);
    b.response.store(expected_response(b.challenge, mpidr), Ordering::Relaxed);
    b.status.store(ST_ALIVE, Ordering::Release);
    unsafe { core::arch::asm!("dsb ish", "sev", options(nomem, nostack)) };
    if b.fault_test == 1 {
        // Deliberate fault: the worker vectors must contain it (status -> FAULT, ESR EC 0x3c).
        unsafe { core::arch::asm!("brk #0x5a", options(nomem, nostack)) };
    }
    if b.worker != 0 {
        // S1: hand the core to the worker executive (heqk-worker, no kernel code reachable).
        // SAFETY: core 0 built this context for this core only and never touches it again except
        // through its atomics.
        unsafe { heqk_worker::exec::run(&mut *(b.worker as usize as *mut heqk_worker::exec::Ctx)) }
    }
    loop {
        unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
    }
}

/// M1.1: a faulted worker re-enters here (fault stub, fresh stack, everything masked) once core 0 has written its
/// restart word: the context becomes its worker, the word is cleared, ALIVE is published and the executive runs.
#[no_mangle]
extern "C" fn __smp_worker_restart_rust(block: *mut BootBlock) -> ! {
    let b = unsafe { &mut *block };
    let ctx = b.restart.load(Ordering::Acquire);
    b.worker = ctx;
    b.esr.store(0, Ordering::Relaxed);
    b.far.store(0, Ordering::Relaxed);
    b.restart.store(0, Ordering::Relaxed);
    b.lend_sp = 0;
    b.status.store(ST_ALIVE, Ordering::Release);
    unsafe { core::arch::asm!("dsb ish", "sev", options(nomem, nostack)) };
    // SAFETY: core 0 built this context for this core only (`restart_worker`).
    unsafe { heqk_worker::exec::run(&mut *(ctx as usize as *mut heqk_worker::exec::Ctx)) }
}

/// M1.1: restart a FAULTED worker `idx` into the worker executive with `port`'s context (core 0). The worker keeps its
/// own tables (built at start); it reports ALIVE within 1 s or the call fails (and the port is handed back).
pub fn restart_worker(idx: usize, port: Port) -> Result<Port, Port> {
    if idx == 0 || idx >= MAX_CORES || block(idx).status.load(Ordering::Acquire) != ST_FAULT {
        return Err(port);
    }
    if kick(idx, port.ctx) { Ok(port) } else { Err(port) }
}

/// Hand a parked (FAULT) worker its restart context and wait up to 1 s for ALIVE. On a timeout the word is withdrawn.
fn kick(idx: usize, ctx: *mut Ctx) -> bool {
    let b = block(idx);
    b.restart.store(ctx as u64, Ordering::Release);
    unsafe { core::arch::asm!("dsb ish", "sev", options(nomem, nostack)) };
    let (freq, t0): (u64, u64);
    unsafe {
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
        core::arch::asm!("mrs {}, cntpct_el0", out(reg) t0, options(nomem, nostack));
    }
    loop {
        if b.status.load(Ordering::Acquire) == ST_ALIVE {
            return true;
        }
        let now: u64;
        unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) now, options(nomem, nostack)) };
        if now.wrapping_sub(t0) > freq {
            b.restart.store(0, Ordering::Release);
            return false;
        }
        core::hint::spin_loop();
    }
}

/// Why `recover_worker` refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverRefusal {
    /// The worker is not parked in its fault stub (alive, off, or never started).
    NotFaulted,
    /// The worker did not report ALIVE within 1 s of its restart word.
    Timeout,
}

/// M1.3 (BCM2712 plan): bring a FAULTED engine worker back into service in place (core 0). Results the worker
/// published before its fault are dropped and counted (`Ok(n)`; the caller polls first if it wants them); jobs
/// still queued behind the faulting one are dropped (the caller resubmits). Both rings are taken back with
/// all four endpoints (the structural SPSC proof, `Ring::reclaim`), the context is rebuilt (heartbeat, progress
/// and cancel words start from zero; the executive clears the arena header, so a model must be loaded again), and
/// the worker re-enters the executive on its own private tables and a fresh stack.
pub fn recover_worker(port: &mut Port) -> Result<u32, RecoverRefusal> {
    let idx = port.idx;
    if block(idx).status.load(Ordering::Acquire) != ST_FAULT {
        return Err(RecoverRefusal::NotFaulted);
    }
    let mut drained = 0u32;
    while port.done.pop().is_some() {
        drained += 1;
    }
    // SAFETY: FAULT was published with release after the worker's last ring access, and the fault stub touches
    // nothing until its restart word: its context (and the two endpoints in it) is dead. Core 0 owns `port`. The
    // endpoints are moved out with ptr::read and every one is written back below before `port` is used again
    // (reclaim of a ring's own endpoints cannot refuse; on the impossible refusal the duplicates are forgotten).
    unsafe {
        let old = core::ptr::read(port.ctx);
        let (jobs, done) = (&*core::ptr::addr_of!(CORES[idx].jobs), &*core::ptr::addr_of!(CORES[idx].done));
        let ((jp, jc), (dp, dc)) = match (
            jobs.reclaim(core::ptr::read(&port.jobs), old.jobs),
            done.reclaim(old.done, core::ptr::read(&port.done)),
        ) {
            (Ok(j), Ok(d)) => (j, d),
            (j, d) => {
                core::mem::forget((j, d));
                return Err(RecoverRefusal::NotFaulted);
            }
        };
        core::ptr::write(&mut port.jobs, jp);
        core::ptr::write(&mut port.done, dc);
        port.ctx = Port::build_ctx(idx, jc, dp);
    }
    if kick(idx, port.ctx) { Ok(drained) } else { Err(RecoverRefusal::Timeout) }
}

/// S0b: set once by the kernel from the BootInfo when HBoot's EL2 gate is present (`el2_gate`). Then a core is
/// started through HBoot (`hvc #4`), never by PSCI from EL1: there `hvc #0` is HBoot's REBOOT request, and a core
/// started behind HBoot's back would run without stage-2.
static HBOOT_GATE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Record whether HBoot's EL2 gate is present (core 0, before the first `start_core`).
pub fn set_hboot_gate(on: bool) {
    HBOOT_GATE.store(on, Ordering::Relaxed);
}

/// Whether cores are started through HBoot.
pub fn hboot_gate() -> bool {
    HBOOT_GATE.load(Ordering::Relaxed)
}

/// `hvc #4`: ask HBoot to start the core `mpidr` at physical `entry` with `ctx` in x0 (hboot/src/smp.rs). Returns 0,
/// a PSCI error from EL3, or `-(100 + refusal)` (boot_abi::smp::CpuOnRefusal, HBoot's own codes 10..13).
fn hboot_cpu_on(mpidr: u64, entry: u64, ctx: u64) -> i64 {
    let mut x0 = mpidr;
    unsafe {
        core::arch::asm!(
            "hvc #4",
            inout("x0") x0,
            in("x1") entry,
            in("x2") ctx,
            clobber_abi("C"),
        );
    }
    x0 as i64
}

/// PSCI CPU_ON (SMC64 id 0xC400_0003) over HVC: start the core with affinity `mpidr` at physical
/// `entry` with `ctx` in its x0. Returns 0 SUCCESS, -2 INVALID_PARAMETERS (no such core),
/// -4 ALREADY_ON, -5 ON_PENDING, -9 INVALID_ADDRESS. A PSCI function id, so safe on a conduit
/// without SMCCC 1.1 (see `smccc.rs`). The conduit is HVC on QEMU `virt` and OCI A1.
/// research/m5-shaped-qemu: the exception level the boot stub was entered at (boot.s). Started at EL2, nobody is left
/// there to answer an HVC: the firmware is at EL3 and is called with SMC (TF-A on the RK3576, QEMU `virtualization=on`).
#[no_mangle]
pub static mut ENTRY_EL: u64 = 0;
/// research/m5-shaped-qemu: x0 at the entry, the device tree by the `booti` rules (boot.s). 0 = none was given.
#[no_mangle]
pub static mut BOOT_FDT: u64 = 0;
pub fn boot_fdt() -> usize {
    unsafe { core::ptr::addr_of!(BOOT_FDT).read_volatile() as usize }
}
pub fn firmware_by_smc() -> bool {
    unsafe { core::ptr::addr_of!(ENTRY_EL).read_volatile() == 2 }
}
fn psci_cpu_on(mpidr: u64, entry: u64, ctx: u64) -> i64 {
    let mut x0: u64 = 0xC400_0003;
    unsafe {
        if firmware_by_smc() {
            core::arch::asm!("smc #0", inout("x0") x0, inout("x1") mpidr => _, inout("x2") entry => _, inout("x3") ctx => _, clobber_abi("C"), options(nostack));
        } else {
            core::arch::asm!("hvc #0", inout("x0") x0, inout("x1") mpidr => _, inout("x2") entry => _, inout("x3") ctx => _, clobber_abi("C"), options(nostack));
        }
    }
    x0 as i64
}

/// Clean `[addr, addr+len)` to the point of coherency (the worker reads it with caches off).
fn clean_to_poc(addr: usize, len: usize) {
    let line: usize = 64;
    let mut a = addr & !(line - 1);
    while a < addr + len {
        unsafe { core::arch::asm!("dc cvac, {}", in(reg) a, options(nostack)) };
        a += line;
    }
    unsafe { core::arch::asm!("dsb ish", options(nostack)) };
}

/// Outcome of starting one core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartResult {
    /// PSCI accepted and the worker published ALIVE (or FAULT, for the fault test).
    Up,
    /// PSCI returned this negative error (e.g. -2 INVALID_PARAMETERS: no such core).
    Refused(i64),
    /// PSCI accepted, but the worker never published within the timeout.
    Timeout,
}

/// Start the core with affinity `mpidr` as worker `idx` (1..MAX_CORES). Must be called on
/// core 0 while it runs on the kernel's own translation table (before any EL0 task swaps
/// TTBR0), because the worker copies core 0's live MAIR/TCR/TTBR0/SCTLR.
///
/// # Safety
/// Core 0 only; `idx` must not be started twice.
pub unsafe fn start_core(idx: usize, mpidr: u64, challenge: u64, fault_test: bool, worker: Option<Port>) -> (StartResult, Option<Port>) {
    assert!(idx > 0 && idx < MAX_CORES);
    let b = &mut *core::ptr::addr_of_mut!(CORES[idx].block);
    let stack = core::ptr::addr_of_mut!(CORES[idx].stack) as usize;
    let (mair, tcr, sctlr): (u64, u64, u64);
    core::arch::asm!("mrs {}, mair_el1", out(reg) mair, options(nomem, nostack));
    core::arch::asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack));
    core::arch::asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack));
    // S1b: the worker runs on its own tables, never core 0's (see `build_worker_tables`).
    let Some(ttbr0) = build_worker_tables(idx) else { return (StartResult::Refused(-100), None) };
    b.stack_top = (stack + STACK_SIZE) as u64;
    b.mair = mair;
    b.tcr = tcr;
    b.ttbr0 = ttbr0;
    // KR-4: alignment checking OFF on every worker, explicitly (core 0's value is copied, and nothing else sets A):
    // the engine is built without strict-align and makes unaligned NEON loads, legal on Normal memory with A clear
    b.sctlr = sctlr & !SCTLR_A | if cfg!(any(feature = "lend", feature = "wifi-lend")) { 1 << 23 } else { 0 }; // SPAN: no PAN there, also not after an exception
    b.vbar = core::ptr::addr_of!(__smp_worker_vectors) as u64; #[cfg(feature = "pcsample")] { b.vbar = pcs::vectors(); } #[cfg(feature = "lend")] { b.vbar = lend::vectors(); }
    b.challenge = challenge;
    b.fault_test = fault_test as u64;
    b.worker = worker.as_ref().map_or(0, |p| p.ctx as u64);
    WORKERS_STARTED.store(true, Ordering::Release);
    b.status.store(ST_STARTED, Ordering::Relaxed);
    b.mpidr.store(0, Ordering::Relaxed);
    b.response.store(0, Ordering::Relaxed);
    b.esr.store(0, Ordering::Relaxed);
    b.far.store(0, Ordering::Relaxed);
    b.s2_vttbr.store(0, Ordering::Relaxed);
    b.s2_hcr.store(0, Ordering::Relaxed);
    b.pan.store(0, Ordering::Relaxed);
    clean_to_poc(b as *const BootBlock as usize, core::mem::size_of::<BootBlock>());

    let entry = __smp_secondary_entry as *const () as usize as u64;
    let ctx = b as *const BootBlock as u64;
    // On CM5 a core is started only through HBoot: without its gate, refuse rather than issue `hvc #0`.
    if cfg!(feature = "cm5") && !hboot_gate() {
        b.status.store(ST_OFF, Ordering::Relaxed);
        return (StartResult::Refused(-120), None);
    }
    let rc = if hboot_gate() { hboot_cpu_on(mpidr, entry, ctx) } else { psci_cpu_on(mpidr, entry, ctx) };
    if rc != 0 {
        b.status.store(ST_OFF, Ordering::Relaxed);
        return (StartResult::Refused(rc), None);
    }
    // Bounded wait: 2 s of the generic counter (TCG can be slow to schedule a new vCPU).
    let (freq, t0): (u64, u64);
    core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
    core::arch::asm!("mrs {}, cntpct_el0", out(reg) t0, options(nomem, nostack));
    loop {
        let s = b.status.load(Ordering::Acquire);
        if s == ST_ALIVE || s == ST_FAULT {
            if fault_test && s == ST_ALIVE {
                // The fault comes right after ALIVE; keep waiting for it.
            } else {
                return (StartResult::Up, worker);
            }
        }
        let now: u64;
        core::arch::asm!("mrs {}, cntpct_el0", out(reg) now, options(nomem, nostack));
        if now.wrapping_sub(t0) > freq.saturating_mul(2) {
            return (StartResult::Timeout, None);
        }
        core::hint::spin_loop();
    }
}

/// Read-only view of worker `idx`'s block (core 0 side).
pub fn block(idx: usize) -> &'static BootBlock {
    unsafe { &*core::ptr::addr_of!(CORES[idx].block) }
}

// ------------------------------------------------------------------------------------------------
// S1b: private stage-1 tables per worker core. Built by core 0 from a pool the workers cannot
// reach (the pool is not mapped in any worker table), never changed after start, so a worker needs
// no TLB maintenance and core 0's core-local `tlbi` cannot leave it stale. Identity mapping, the
// granule and VA size of core 0's TCR (4 KiB, 39-bit, walk from L1); MAIR attr0 Device, attr1 Normal.
//
//   kernel .text            read-only, executable at EL1   (the worker's code lives in the image)
//   kernel .rodata          read-only, never executable    (constants the compiled code reads)
//   CORES[idx]              read-write, never executable   (this core's block, rings, context, stack)
//   WINDOW                  read-only, never executable    (core 0's shared data)
//   GICD, GICC (one page each)  Device read-write          (the doorbell)
//   everything else         unmapped: kernel .data/.bss, other cores' areas, the table pool, MMIO

const PAGE: usize = 4096;
const DESC: u64 = 0b11; // table (L1/L2) or page (L3)
const AF: u64 = 1 << 10;
const SH_IS: u64 = 0b11 << 8;
const AP_RO: u64 = 0b10 << 6;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;
const ATTR_DEVICE: u64 = 0 << 2;
const ATTR_NORMAL: u64 = 1 << 2;
const ADDR: u64 = 0x0000_FFFF_FFFF_F000;

const TEXT: u64 = ATTR_NORMAL | SH_IS | AF | AP_RO | UXN;
const RODATA: u64 = ATTR_NORMAL | SH_IS | AF | AP_RO | PXN | UXN;
const RW_DATA: u64 = ATTR_NORMAL | SH_IS | AF | PXN | UXN;
const DEVICE: u64 = ATTR_DEVICE | AF | PXN | UXN;

#[repr(C, align(4096))]
struct Table([u64; 512]);
const POOL: usize = 256; // research/m5-shaped-qemu: 96 were used up by the sixth core
static mut TABLES: [Table; POOL] = [const { Table([0; 512]) }; POOL];
static TABLES_NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_end: u8;
    static __bss_end: u8;
}

fn alloc_table() -> Option<*mut u64> {
    let i = TABLES_NEXT.fetch_add(1, Ordering::Relaxed);
    if i >= POOL {
        return None;
    }
    // Fresh from .bss and never reused, so already zero (all entries invalid).
    Some(unsafe { core::ptr::addr_of_mut!(TABLES[i]) } as *mut u64)
}

unsafe fn next_level(t: *mut u64, i: usize) -> Option<*mut u64> {
    let e = unsafe { core::ptr::read_volatile(t.add(i)) };
    if e & DESC == DESC {
        return Some((e & ADDR) as usize as *mut u64);
    }
    if e & 0b11 == 0b01 {
        // A block descriptor (model, window or granted arena) already covers this range: refuse, never replace it.
        return None;
    }
    let n = alloc_table()?;
    unsafe { core::ptr::write_volatile(t.add(i), n as u64 | DESC) };
    Some(n)
}

unsafe fn map_range(l1: *mut u64, start: usize, end: usize, attrs: u64) -> bool {
    let mut va = start & !(PAGE - 1);
    while va < end {
        let Some(l2) = (unsafe { next_level(l1, (va >> 30) & 511) }) else { return false };
        let Some(l3) = (unsafe { next_level(l2, (va >> 21) & 511) }) else { return false };
        unsafe { core::ptr::write_volatile(l3.add((va >> 12) & 511), (va as u64 & ADDR) | attrs | DESC) };
        va += PAGE;
    }
    true
}

/// Map `[va, va+len)` to `[pa, ...)` (page-aligned) with `attrs`.
unsafe fn map_to(l1: *mut u64, va: usize, pa: usize, len: usize, attrs: u64) -> bool {
    let mut off = 0;
    while off < len {
        let v = va + off;
        let Some(l2) = (unsafe { next_level(l1, (v >> 30) & 511) }) else { return false };
        let Some(l3) = (unsafe { next_level(l2, (v >> 21) & 511) }) else { return false };
        unsafe { core::ptr::write_volatile(l3.add((v >> 12) & 511), ((pa + off) as u64 & ADDR) | attrs | DESC) };
        off += PAGE;
    }
    true
}

// ------------------------------------------------------------------------------------------------
// S2: the worker engine image. Core 0 copies its read-only segments here once, before any worker starts; each
// worker maps them at their link VAs (ENGINE_VA..) in its private tables. Core 0's own tables never map that VA,
// so core 0 cannot execute the engine, and the engine has no writable segment (refused here, and asserted by its
// link map), so one copy serves every worker.

/// S2b: per-worker memory for the engine (model copy, session, executor state) and its answers. Only the first
/// ARENA_CORES cores get one (the QEMU gate uses cores 2 and 3).
const ARENA_CORES: usize = 4;
/// 8 MiB with `arena-kq` (the QEMU gate build): the K-quant gate model of `[P-model-product]` is 256 wide and needs
/// 5.5 MiB for the engine.
pub const ARENA_BYTES: usize = if cfg!(feature = "smp-noengine") {
    4096
} else if cfg!(feature = "arena-kq") {
    8 * 1024 * 1024
} else {
    4 * 1024 * 1024
};
pub const RESULT_BYTES: usize = 64 * 1024;
#[repr(C, align(4096))]
struct Arena {
    mem: [u8; ARENA_BYTES],
    result: [u8; RESULT_BYTES],
}
static mut ARENAS: [Arena; ARENA_CORES] = [const { Arena { mem: [0; ARENA_BYTES], result: [0; RESULT_BYTES] } }; ARENA_CORES];

/// P4 model phase 2 (PR #1838, item 2): a worker's arena for a real model, in GB3 instead of its 4 MiB .bss arena,
/// granted by core 0 before the workers start (their tables are fixed then). (pa, len), 2 MiB-aligned; len 0 = no
/// grant, and the worker keeps its .bss arena (the gate model's). The result region stays in .bss either way.
static GRANT_PA: [AtomicU64; ARENA_CORES] = [const { AtomicU64::new(0) }; ARENA_CORES];
static GRANT_LEN: [AtomicU64; ARENA_CORES] = [const { AtomicU64::new(0) }; ARENA_CORES];

/// Why a worker arena grant was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantRefusal {
    /// A worker has started: worker tables are fixed.
    Started,
    /// Not a worker with an arena slot (1..ARENA_CORES), or already granted.
    Worker,
    /// Zero, unaligned (2 MiB) or overflowing.
    Range,
    /// Overlaps another grant, the model window or the published model region.
    Overlap,
}

/// Grant worker `idx` the arena `[pa, pa+len)` (RAM core 0 checked against the device tree, 2 MiB-aligned), mapped
/// read-write with L2 blocks in that worker's tables only. Core 0 only, before the first `start_core`, once per
/// worker.
pub fn grant_worker_arena(idx: usize, pa: u64, len: u64) -> Result<(), GrantRefusal> {
    let blk = BLOCK_2M as u64;
    if WORKERS_STARTED.load(Ordering::Acquire) {
        return Err(GrantRefusal::Started);
    }
    if idx == 0 || idx >= ARENA_CORES || GRANT_LEN[idx].load(Ordering::Acquire) != 0 {
        return Err(GrantRefusal::Worker);
    }
    if pa == 0 || len == 0 || pa % blk != 0 || len % blk != 0 {
        return Err(GrantRefusal::Range);
    }
    let Some(end) = pa.checked_add(len) else { return Err(GrantRefusal::Range) };
    let overlaps = |b: u64, l: u64| l != 0 && pa < b.saturating_add(l) && b < end;
    // The kernel image (.text through .bss: the worker's code, CORES, WINDOW, ARENAS, the TABLES pool) and the
    // engine VA range are mapped in every worker's tables; a grant over them is refused (review of #1861).
    // SAFETY: only the addresses of the linker symbols are taken.
    let (k0, k1) = unsafe { (core::ptr::addr_of!(__text_start) as u64, core::ptr::addr_of!(__bss_end) as u64) };
    if overlaps_grant(pa, len)
        || model_window().is_some_and(|(b, l)| overlaps(b, l))
        || model_region().is_some_and(|(b, l)| overlaps(b, l))
        || model_window2().is_some_and(|(b, l)| overlaps(b, l))
        || overlaps(ENGINE_VA as u64, ENGINE_MAX as u64)
        || overlaps(k0, k1 - k0)
        || overlaps(GICD as u64, PAGE as u64)
        || overlaps(GICC as u64, PAGE as u64)
    {
        return Err(GrantRefusal::Overlap);
    }
    GRANT_PA[idx].store(pa, Ordering::Relaxed);
    GRANT_LEN[idx].store(len, Ordering::Release);
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// M3.5b: an EL0 task on a worker core. Core 0 grants a worker the task's pages before the workers start; they are
// mapped in that worker's tables only, with EL0 permissions, at the task's own virtual addresses. Everything else in
// a worker's tables is EL1-only, so the task reaches its own pages and nothing more. The worker enters it with the
// EL0_ENTER job; any exception the task takes parks the core (`el0_exit`), and core 0 brings it back with
// `recover_worker`.

/// What a page of an EL0 task is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum El0Kind {
    /// Read-only, executable at EL0 (never at EL1).
    Text,
    /// Read-only data.
    Rodata,
    /// Read-write data (never executable).
    Data,
    /// Read-write device registers.
    Device,
}
const AP_EL0_RW: u64 = 0b01 << 6;
const AP_EL0_RO: u64 = 0b11 << 6;
/// Enough for a resident server page by page (its frames are not contiguous): image, stack, control page, device,
/// two rings.
const EL0_SEG_MAX: usize = 256;
#[derive(Clone, Copy)]
struct El0Seg {
    idx: usize,
    va: usize,
    pa: usize,
    len: usize,
    kind: El0Kind,
}
static mut EL0_SEGS: [El0Seg; EL0_SEG_MAX] = [El0Seg { idx: 0, va: 0, pa: 0, len: 0, kind: El0Kind::Rodata }; EL0_SEG_MAX];
static EL0_NSEGS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn el0_segs() -> &'static [El0Seg] {
    // SAFETY: written by core 0 only, each entry before the count that publishes it (`grant_el0`).
    unsafe { &(&(*core::ptr::addr_of!(EL0_SEGS)))[..EL0_NSEGS.load(Ordering::Acquire)] }
}

/// Grant worker `idx` one run of an EL0 task's pages: `[va, va+len)` mapped to `[pa, ..)` as `kind`, in that
/// worker's tables only. Core 0 only, before THAT worker is started (its tables are built at its start and never
/// changed; other workers may already run: no grant of theirs can be made any more, so nothing of theirs can come
/// to overlap this one). The virtual range must be free in a worker's map (clear of the kernel image, the engine,
/// the GIC, every arena and model window, and earlier EL0 grants).
pub fn grant_el0(idx: usize, va: u64, pa: u64, len: u64, kind: El0Kind) -> Result<(), GrantRefusal> {
    let n = EL0_NSEGS.load(Ordering::Acquire);
    if idx == 0 || idx >= MAX_CORES || n >= EL0_SEG_MAX {
        return Err(GrantRefusal::Worker);
    }
    if block(idx).status.load(Ordering::Acquire) != ST_OFF {
        return Err(GrantRefusal::Started);
    }
    let pg = PAGE as u64;
    let (Some(end), Some(_)) = (va.checked_add(len), pa.checked_add(len)) else { return Err(GrantRefusal::Range) };
    if len == 0 || va % pg != 0 || pa % pg != 0 || len % pg != 0 || va == 0 || end > 1 << 39 {
        return Err(GrantRefusal::Range);
    }
    let overlaps = |b: u64, l: u64| l != 0 && va < b.saturating_add(l) && b < end;
    // SAFETY: only the addresses of the linker symbols are taken.
    let (k0, k1) = unsafe { (core::ptr::addr_of!(__text_start) as u64, core::ptr::addr_of!(__bss_end) as u64) };
    if overlaps_grant(va, len)
        || model_window().is_some_and(|(b, l)| overlaps(b, l))
        || model_region().is_some_and(|(b, l)| overlaps(b, l))
        || model_window2().is_some_and(|(b, l)| overlaps(b, l))
        || overlaps(ENGINE_VA as u64, ENGINE_MAX as u64)
        || overlaps(k0, k1 - k0)
        || overlaps(GICD as u64, PAGE as u64)
        || overlaps(GICC as u64, PAGE as u64)
    {
        return Err(GrantRefusal::Overlap);
    }
    // SAFETY: core 0 only; no running worker reads the list (a worker's tables and context are built from it on
    // core 0); the entry is written before the count publishes it.
    unsafe { (*core::ptr::addr_of_mut!(EL0_SEGS))[n] = El0Seg { idx, va: va as usize, pa: pa as usize, len: len as usize, kind } };
    EL0_NSEGS.store(n + 1, Ordering::Release);
    // The worker checks an entry and a stack against at most EL0_RUNS runs of each kind: a grant that would need
    // more is taken back.
    if el0_runs(idx, kind).is_none() {
        EL0_NSEGS.store(n, Ordering::Release);
        return Err(GrantRefusal::Range);
    }
    Ok(())
}

use heqk_worker::exec::EL0_RUNS;
/// Worker `idx`'s pages of `kind` as runs of adjacent addresses, `[lo, hi)` each (unused entries are (0, 0)). `None`
/// when they do not fit EL0_RUNS runs.
fn el0_runs(idx: usize, kind: El0Kind) -> Option<[(u64, u64); EL0_RUNS]> {
    let mut runs = [(0u64, 0u64); EL0_RUNS];
    let mut n = 0usize;
    for s in el0_segs().iter().filter(|s| s.idx == idx && s.kind == kind) {
        let (a, b) = (s.va as u64, (s.va + s.len) as u64);
        if let Some(r) = runs[..n].iter_mut().find(|r| r.1 == a || r.0 == b) {
            *r = if r.1 == a { (r.0, b) } else { (a, r.1) };
        } else if n < EL0_RUNS {
            runs[n] = (a, b);
            n += 1;
        } else {
            return None;
        }
        // two runs the new pages joined become one
        let mut i = 0;
        while i < n {
            if let Some(j) = (0..n).find(|&j| j != i && runs[j].0 == runs[i].1) {
                runs[i].1 = runs[j].1;
                runs[j] = runs[n - 1];
                runs[n - 1] = (0, 0);
                n -= 1;
                i = 0;
            } else {
                i += 1;
            }
        }
    }
    Some(runs)
}

/// Whether `[pa, pa+len)` overlaps any worker's granted arena (LEN read with Acquire before its PA) or the virtual
/// range of an EL0 task (a worker's map is identity for everything but those).
fn overlaps_grant(pa: u64, len: u64) -> bool {
    let end = pa.saturating_add(len);
    if el0_segs().iter().any(|s| pa < (s.va + s.len) as u64 && (s.va as u64) < end) {
        return true;
    }
    (0..ARENA_CORES).any(|k| {
        let l = GRANT_LEN[k].load(Ordering::Acquire);
        let b = GRANT_PA[k].load(Ordering::Relaxed);
        l != 0 && pa < b.saturating_add(l) && b < end
    })
}

/// Worker `idx`'s arena (pa, len): its GB3 grant if it has one, else its .bss arena; (0, 0) for a core without one.
pub fn worker_arena(idx: usize) -> (u64, u64) {
    if idx >= ARENA_CORES {
        return (0, 0);
    }
    let len = GRANT_LEN[idx].load(Ordering::Acquire);
    if len != 0 {
        (GRANT_PA[idx].load(Ordering::Relaxed), len)
    } else {
        // SAFETY: only the address is taken (no reference to the static is made).
        (unsafe { core::ptr::addr_of!(ARENAS[idx].mem) } as u64, ARENA_BYTES as u64)
    }
}

/// The arena a model may count on whichever granted worker runs it: the smallest grant, or the .bss arena when none
/// was granted. Models admitted against this cap are dispatched only to granted workers (a worker without a grant,
/// e.g. core 1, keeps its .bss arena and refuses a larger model with LOAD_REFUSED|7, never runs it).
pub fn worker_arena_cap() -> u64 {
    (0..ARENA_CORES).map(|k| GRANT_LEN[k].load(Ordering::Acquire)).filter(|&l| l != 0).min().unwrap_or(ARENA_BYTES as u64)
}

/// KR-5 (bench `enginepair`): one engine job on two worker cores. The LEAD runs ENGINE_INFER as before and posts
/// the lower half of every matrix product on the pair's mate word; the HELPER runs ENGINE_HELP (`engine_help`) on the
/// same word. The Conductor's entry needs the helper to see the lead's memory AT THE LEAD'S ADDRESSES: the posted
/// task and the closure it names live on the lead's stack (in the lead's `CoreShared`), the outputs and quantised
/// activations in the lead's arena; the model window and the engine image are mapped for every worker already. So the
/// helper's tables also map, read-write, the lead's `CoreShared` and the lead's arena, and both map the mate page.
/// This gives up the separation between those two workers (ADR 0060 S1b keeps each worker's writable memory its own):
/// a fault on either is a fault of the pair, and core 0 ends the job by its deadline and resets BOTH. Bench only
/// (`shipping_guard`) until that reset exists outside the bench path.
/// M1.2 (conductor #1965): up to TWO helpers (`add_helper`), each mapped exactly like the first; the Conductor cuts
/// every product and attention step into one part per core serving, so a helper that never starts costs nothing.
#[cfg(feature = "enginepair")]
static PAIR_LEAD: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "enginepair")]
static PAIR_HELP: AtomicU64 = AtomicU64::new(0);
/// M1.2 (BCM2712 plan, conductor #1965): a second helper of the same lead (0 = none). The Conductor's `Mate` has two
/// slots and counts the helpers serving; helpers have no index, so the kernel only maps and starts them.
#[cfg(feature = "enginepair")]
static PAIR_HELP2: AtomicU64 = AtomicU64::new(0);
/// The mate word's page: zero = `Mate::new()` (a null slot, nothing helped). Mapped read-write for the pair only.
#[cfg(feature = "enginepair")]
#[repr(C, align(4096))]
struct MatePage([u64; 512]);
#[cfg(feature = "enginepair")]
static mut MATE_PAGE: MatePage = MatePage([0; 512]);

/// Why a pairing was refused.
#[cfg(feature = "enginepair")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairRefusal {
    /// A worker has started: worker tables are fixed.
    Started,
    /// Not two distinct workers with arena slots (1..ARENA_CORES), or a pair is already set.
    Workers,
}

/// KR-5: make `helper` the helper of `lead`'s engine jobs. Core 0 only, before the first `start_core` (after the
/// arena grants, so the helper maps the lead's granted arena), once.
#[cfg(feature = "enginepair")]
pub fn pair_workers(lead: usize, helper: usize) -> Result<(), PairRefusal> {
    if WORKERS_STARTED.load(Ordering::Acquire) {
        return Err(PairRefusal::Started);
    }
    if lead == helper || lead == 0 || helper == 0 || lead >= ARENA_CORES || helper >= ARENA_CORES || PAIR_LEAD.load(Ordering::Acquire) != 0 {
        return Err(PairRefusal::Workers);
    }
    PAIR_HELP.store(helper as u64, Ordering::Relaxed);
    PAIR_LEAD.store(lead as u64, Ordering::Release);
    Ok(())
}

/// M1.2: add a second helper to the lead's engine jobs (core 0, before the first `start_core`, after `pair_workers`,
/// once). A helper needs no arena slot of its own: it maps the lead's.
#[cfg(feature = "enginepair")]
pub fn add_helper(helper: usize) -> Result<(), PairRefusal> {
    if WORKERS_STARTED.load(Ordering::Acquire) {
        return Err(PairRefusal::Started);
    }
    let Some((lead, first)) = pair() else { return Err(PairRefusal::Workers) };
    if helper == 0 || helper >= MAX_CORES || helper == lead || helper == first || PAIR_HELP2.load(Ordering::Acquire) != 0 {
        return Err(PairRefusal::Workers);
    }
    PAIR_HELP2.store(helper as u64, Ordering::Release);
    Ok(())
}

/// M1.2: the lead's helpers, first then second (0 = none).
#[cfg(feature = "enginepair")]
pub fn helpers() -> [usize; 2] {
    match pair() {
        Some((_, h)) => [h, PAIR_HELP2.load(Ordering::Acquire) as usize],
        None => [0, 0],
    }
}

#[cfg(feature = "enginepair")]
fn is_helper(idx: usize) -> bool {
    idx != 0 && helpers().contains(&idx)
}

/// M1.2: how many helpers are inside `engine_help` now: `Mate`'s word at offset 12 (conductor #1965). Diagnostics.
#[cfg(feature = "enginepair")]
pub fn pair_serving() -> u32 {
    // SAFETY: an aligned u32 inside the mate page; a plain observation.
    unsafe { core::ptr::read_volatile((core::ptr::addr_of!(MATE_PAGE) as *const u8).add(12) as *const u32) }
}

/// M1.2: zero the `Mate` (32 bytes = `Mate::new()`). Core 0, between jobs only: no pair member is inside the engine.
/// After a helper was reset inside `engine_help` its serving count would stay one too high (conductor #1965).
#[cfg(feature = "enginepair")]
pub fn mate_reset() {
    let m = core::ptr::addr_of_mut!(MATE_PAGE) as *mut u64;
    for k in 0..4 {
        // SAFETY: the first 32 bytes of the mate page, core 0 the only writer while no job runs.
        unsafe { core::ptr::write_volatile(m.add(k), 0) };
    }
    unsafe { core::arch::asm!("dsb ish", options(nomem, nostack)) };
}

/// Conductor #2021: tell the lead that a helper core is gone inside a piece (`Mate`'s `u32` at offset 24, the same
/// as `engine_helper_lost`). The lead gives the piece up and its job returns `REFUSED | HELPER` with an empty kept
/// cache; the lead clears the word itself at its next job. Core 0 only, and ONLY when (the Conductor's condition)
/// no core runs a piece of that job from now until the lead's job has returned: the lost core is parked in its
/// fault stub, and every other helper has returned from ENGINE_HELP (stop it and collect its Done first).
#[cfg(feature = "enginepair")]
pub fn pair_lost() {
    // SAFETY: an aligned u32 inside the mate page; the engine reads it atomically.
    unsafe { core::ptr::write_volatile((core::ptr::addr_of_mut!(MATE_PAGE) as *mut u8).add(24) as *mut u32, 1) };
    unsafe { core::arch::asm!("dsb ish", options(nomem, nostack)) };
}

/// Whether worker `idx` is parked in its fault stub.
pub fn worker_faulted(idx: usize) -> bool {
    idx != 0 && idx < MAX_CORES && block(idx).status.load(Ordering::Acquire) == ST_FAULT
}

/// Bench `helplost` (`[P-model-lost]`): take the lead's granted arena out of helper `idx`'s tables (`cut`), or put
/// it back. With the arena gone the helper takes a translation fault inside the piece it is running and parks:
/// the one way core 0 can make a helper die in the middle of a piece. This breaks, for the bench row only, the
/// rule that worker tables never change after start; the broadcast invalidate reaches the helper because every
/// core runs under VMID 0 (HBoot stage 2). False: not a helper, or the lead has no granted arena.
#[cfg(feature = "helplost")]
pub fn bench_cut_helper(idx: usize, cut: bool) -> bool {
    let Some((lead, _)) = pair() else { return false };
    if !is_helper(idx) {
        return false;
    }
    let (pa, len) = (GRANT_PA[lead].load(Ordering::Relaxed) as usize, GRANT_LEN[lead].load(Ordering::Acquire) as usize);
    let l1 = (block(idx).ttbr0 & ADDR) as usize as *mut u64;
    if len == 0 || l1.is_null() {
        return false;
    }
    let mut off = 0;
    while off < len {
        let v = pa + off;
        // SAFETY: core 0 built these tables (`build_worker_tables`); the L2 slots of the granted arena hold blocks
        // written by `map_blocks`, and only those slots are touched.
        unsafe {
            let e1 = core::ptr::read_volatile(l1.add((v >> 30) & 511));
            if e1 & DESC != DESC {
                return false;
            }
            let slot = ((e1 & ADDR) as usize as *mut u64).add((v >> 21) & 511);
            core::ptr::write_volatile(slot, if cut { 0 } else { (v as u64 & ADDR) | RW_BLOCK | 0b01 });
        }
        off += BLOCK_2M;
    }
    unsafe { core::arch::asm!("dsb ishst", "tlbi vmalle1is", "dsb ish", "isb", options(nomem, nostack)) };
    true
}

/// The pair (lead, helper), if one was set.
#[cfg(feature = "enginepair")]
pub fn pair() -> Option<(usize, usize)> {
    let l = PAIR_LEAD.load(Ordering::Acquire) as usize;
    (l != 0).then(|| (l, PAIR_HELP.load(Ordering::Relaxed) as usize))
}

/// Paint for the stack high-water probe (bench `prof`).
const STACK_PAINT: u8 = 0xA5;

/// Bench (`prof`): fill worker `idx`'s stack with a paint, all but its top `keep` bytes (the parked executive's own
/// frames live there). Core 0 only, while the worker waits for a job.
///
/// # Safety
/// The worker must be parked with less than `keep` bytes of stack in use.
pub unsafe fn stack_paint(idx: usize, keep: usize) {
    if idx == 0 || idx >= MAX_CORES || keep >= STACK_SIZE {
        return;
    }
    let s = core::ptr::addr_of_mut!(CORES[idx].stack) as *mut u8;
    core::ptr::write_bytes(s, STACK_PAINT, STACK_SIZE - keep);
    core::arch::asm!("dsb ish", options(nostack));
}

/// Bench (`prof`): the deepest stack use on worker `idx` since `stack_paint`: bytes from the top down to the lowest
/// byte no longer holding the paint (a lower bound: a frame that happened to store the paint byte is not seen).
pub fn stack_used(idx: usize) -> usize {
    if idx == 0 || idx >= MAX_CORES {
        return 0;
    }
    let s = unsafe { core::ptr::addr_of!(CORES[idx].stack) as *const u8 };
    let mut i = 0;
    while i < STACK_SIZE && unsafe { core::ptr::read_volatile(s.add(i)) } == STACK_PAINT {
        i += 1;
    }
    STACK_SIZE - i
}

/// Size of each worker's stack.
pub const WORKER_STACK: usize = STACK_SIZE;

/// KR-5: the halves the helper has run since boot: `Mate`'s second word (offset 8, a `u32`; `neuro_kernels::pair::Mate`
/// is `repr(C)` and promises this layout, conductor #1939). Read-only diagnostics for `[P-model-pair]`.
#[cfg(feature = "enginepair")]
pub fn pair_helped() -> u32 {
    // SAFETY: an aligned u32 inside the mate page; the workers write it atomically, this is a plain observation.
    unsafe { core::ptr::read_volatile((core::ptr::addr_of!(MATE_PAGE) as *const u8).add(8) as *const u32) }
}

/// The mate word's address if worker `idx` leads (first) or helps (second) the pair.
fn pair_mate(idx: usize) -> (u64, u64) {
    #[cfg(feature = "enginepair")]
    if let Some((l, _)) = pair() {
        let m = core::ptr::addr_of!(MATE_PAGE) as u64;
        return (if idx == l { m } else { 0 }, if is_helper(idx) { m } else { 0 });
    }
    let _ = idx;
    (0, 0)
}

/// The helper's extra mappings (KR-5): the mate page, the lead's `CoreShared` (its stack) and the lead's arena.
#[cfg(feature = "enginepair")]
unsafe fn map_pair(l1: *mut u64, idx: usize) -> bool {
    let Some((lead, _)) = pair() else { return true };
    if idx != lead && !is_helper(idx) {
        return true;
    }
    let mate = core::ptr::addr_of!(MATE_PAGE) as usize;
    if !unsafe { map_range(l1, mate, mate + PAGE, RW_DATA) } {
        return false;
    }
    if !is_helper(idx) {
        return true;
    }
    let shared = unsafe { core::ptr::addr_of!(CORES[lead]) } as usize;
    if !unsafe { map_range(l1, shared, shared + core::mem::size_of::<CoreShared>(), RW_DATA) } {
        return false;
    }
    let grant = GRANT_LEN[lead].load(Ordering::Acquire) as usize;
    unsafe {
        if grant != 0 {
            map_blocks(l1, GRANT_PA[lead].load(Ordering::Relaxed) as usize, grant, RW_BLOCK)
        } else {
            let ar = core::ptr::addr_of!(ARENAS[lead].mem) as usize;
            map_range(l1, ar, ar + ARENA_BYTES, RW_DATA)
        }
    }
}

/// Link VA of the engine image (see `os/kernel/worker-engine/link.ld`).
pub const ENGINE_VA: usize = 0xB000_0000;
pub const ENGINE_MAX: usize = if cfg!(feature = "smp-noengine") { 4096 } else { 2 * 1024 * 1024 };
const ENGINE_MAX_SEGS: usize = 8;

#[repr(C, align(4096))]
struct EngineImage([u8; ENGINE_MAX]);
static mut ENGINE_IMG: EngineImage = EngineImage([0; ENGINE_MAX]);
static mut ENGINE_SEGS: [(usize, usize, bool); ENGINE_MAX_SEGS] = [(0, 0, false); ENGINE_MAX_SEGS];
static ENGINE_NSEGS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static ENGINE_ENTRY: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// One loadable segment of the engine image, as core 0's ELF parser validated it.
pub struct EngineSeg<'a> {
    pub vaddr: usize,
    pub bytes: &'a [u8],
    pub memsz: usize,
    pub exec: bool,
    pub write: bool,
}

/// Load the engine image once (core 0, before starting workers). Refuses a writable segment, a segment outside
/// `[ENGINE_VA, ENGINE_VA + ENGINE_MAX)`, unaligned VAs, and an entry point outside an executable segment.
/// Returns the number of bytes loaded.
///
/// # Safety
/// Core 0 only, before any worker is started.
pub unsafe fn engine_load(segs: &[EngineSeg<'_>], entry: usize) -> Result<usize, &'static str> {
    if ENGINE_NSEGS.load(Ordering::Acquire) != 0 {
        return Err("engine already loaded");
    }
    if segs.is_empty() || segs.len() > ENGINE_MAX_SEGS {
        return Err("bad segment count");
    }
    let mut entry_ok = false;
    let mut total = 0;
    for s in segs {
        if s.write {
            return Err("writable segment (the engine must have no mutable state)");
        }
        let end = s.vaddr.checked_add(s.memsz).ok_or("segment overflows")?;
        if s.vaddr % PAGE != 0 || s.vaddr < ENGINE_VA || end > ENGINE_VA + ENGINE_MAX || s.bytes.len() > s.memsz {
            return Err("segment outside the engine window");
        }
        if s.exec && entry >= s.vaddr && entry < end {
            entry_ok = true;
        }
    }
    if !entry_ok {
        return Err("entry not in an executable segment");
    }
    let img = unsafe { &mut (*core::ptr::addr_of_mut!(ENGINE_IMG)).0 };
    let table = unsafe { &mut *core::ptr::addr_of_mut!(ENGINE_SEGS) };
    for (k, s) in segs.iter().enumerate() {
        let off = s.vaddr - ENGINE_VA;
        img[off..off + s.bytes.len()].copy_from_slice(s.bytes);
        img[off + s.bytes.len()..off + s.memsz].fill(0);
        let len = (s.memsz + PAGE - 1) & !(PAGE - 1);
        table[k] = (s.vaddr, len, s.exec);
        total += s.memsz;
        // Make the copied code visible to other cores' instruction fetch: clean to PoU, invalidate the I-cache
        // (inner-shareable broadcast), then barriers.
        let base = img.as_ptr() as usize + off;
        let mut a = base & !63;
        while a < base + s.memsz {
            unsafe { core::arch::asm!("dc cvau, {}", in(reg) a, options(nostack)) };
            a += 64;
        }
        unsafe { core::arch::asm!("dsb ish", options(nostack)) };
        let mut a = base & !63;
        while a < base + s.memsz {
            unsafe { core::arch::asm!("ic ivau, {}", in(reg) a, options(nostack)) };
            a += 64;
        }
        unsafe { core::arch::asm!("dsb ish", "isb", options(nostack)) };
    }
    ENGINE_ENTRY.store(entry, Ordering::Relaxed);
    ENGINE_NSEGS.store(segs.len(), Ordering::Release);
    Ok(total)
}

/// Block descriptor attributes for the read-only model region (L2 blocks: bits[1:0] = 0b01).
const RODATA_BLOCK: u64 = ATTR_NORMAL | SH_IS | AF | AP_RO | PXN | UXN;
/// Block descriptor attributes for a worker's granted arena: Normal, read-write, never executable.
const RW_BLOCK: u64 = ATTR_NORMAL | SH_IS | AF | PXN | UXN;
const BLOCK_2M: usize = 2 * 1024 * 1024;

/// Map `[pa, pa+len)` identity with 2 MiB L2 block descriptors (`pa` 2 MiB-aligned).
unsafe fn map_blocks(l1: *mut u64, pa: usize, len: usize, attrs: u64) -> bool {
    if pa % BLOCK_2M != 0 {
        return false;
    }
    let mut off = 0;
    while off < len {
        let v = pa + off;
        let Some(l2) = (unsafe { next_level(l1, (v >> 30) & 511) }) else { return false };
        let slot = unsafe { l2.add((v >> 21) & 511) };
        if unsafe { core::ptr::read_volatile(slot) } != 0 {
            // Already mapped (another block or an L3 table): two mappings of one range are refused, never merged.
            return false;
        }
        unsafe { core::ptr::write_volatile(slot, (v as u64 & ADDR) | attrs | 0b01) };
        off += BLOCK_2M;
    }
    true
}

static MODEL_PA: AtomicU64 = AtomicU64::new(0);
static MODEL_LEN: AtomicU64 = AtomicU64::new(0);
/// P4 (design note C3): a model WINDOW reserved before any worker starts, mapped read-only in every worker's tables
/// from the start, so a model loaded AFTER the boot commits can still be published to running workers.
static WINDOW_PA: AtomicU64 = AtomicU64::new(0);
static WINDOW_LEN: AtomicU64 = AtomicU64::new(0);
/// Set once the first worker has been started (its tables are fixed from then on).
static WORKERS_STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// P4: reserve the model window `[pa, pa+len)` (2 MiB-aligned) that every worker maps READ-ONLY (Normal,
/// inner-shareable, write-back: the same attributes as core 0's mapping of that RAM) from its start. Core 0 only,
/// before the first `start_core`; refused afterwards. Workers touch it only through an ENGINE_LOAD core 0 issues
/// after `set_model_region` published a verified model inside it.
pub fn reserve_model_window(pa: u64, len: u64) -> bool {
    // Once only: a later caller can never move the window (architect review of #1804).
    if WORKERS_STARTED.load(Ordering::Acquire) || WINDOW_LEN.load(Ordering::Acquire) != 0 || pa == 0 || len == 0 || pa % BLOCK_2M as u64 != 0 {
        return false;
    }
    let len = (len + BLOCK_2M as u64 - 1) & !(BLOCK_2M as u64 - 1);
    if overlaps_grant(pa, len) {
        return false;
    }
    WINDOW_PA.store(pa, Ordering::Relaxed);
    WINDOW_LEN.store(len, Ordering::Release);
    true
}

/// The reserved model window (pa, len), if any.
pub fn model_window() -> Option<(u64, u64)> {
    let len = WINDOW_LEN.load(Ordering::Acquire);
    (len != 0).then(|| (WINDOW_PA.load(Ordering::Relaxed), len))
}

/// ADR 0061 M1: register (publish) the model region (physical, 2 MiB-aligned) that worker cores map read-only. The
/// length is rounded up to whole 2 MiB blocks. Before any worker starts, any region; after (P4), only a region
/// inside the reserved window, which every worker already maps.
pub fn set_model_region(pa: u64, len: u64) -> bool {
    if pa == 0 || len == 0 || pa % BLOCK_2M as u64 != 0 {
        return false;
    }
    let len = (len + BLOCK_2M as u64 - 1) & !(BLOCK_2M as u64 - 1);
    if WORKERS_STARTED.load(Ordering::Acquire) {
        let Some((wpa, wlen)) = model_window() else { return false };
        if pa < wpa || pa.checked_add(len).is_none_or(|e| e > wpa + wlen) {
            return false;
        }
    }
    // A model region over a worker's read-write arena would be mapped twice (review of #1861): refused.
    if overlaps_grant(pa, len) {
        return false;
    }
    MODEL_PA.store(pa, Ordering::Relaxed);
    MODEL_LEN.store(len, Ordering::Release);
    true
}

/// Unpublish the model region (the next admission's first step): workers get no new ENGINE_LOAD from it until a
/// verified model is published again.
pub fn clear_model_region() {
    MODEL_LEN.store(0, Ordering::Release);
}

/// The registered model region (pa, len), if any.
pub fn model_region() -> Option<(u64, u64)> {
    let len = MODEL_LEN.load(Ordering::Acquire);
    (len != 0).then(|| (MODEL_PA.load(Ordering::Relaxed), len))
}

/// KR-6 (two resident models, one arena): the SECOND model window and the region published in it. Same rules as the
/// first: reserved before any worker starts, mapped read-only in every worker's tables from its start (so a pair's
/// helpers see both models at the lead's addresses), published only after core 0 verified the model in it.
static WINDOW2_PA: AtomicU64 = AtomicU64::new(0);
static WINDOW2_LEN: AtomicU64 = AtomicU64::new(0);
static MODEL2_PA: AtomicU64 = AtomicU64::new(0);
static MODEL2_LEN: AtomicU64 = AtomicU64::new(0);

/// KR-6: reserve the second model window `[pa, pa+len)` (2 MiB-aligned). Core 0 only, once, after the first window
/// and before the first `start_core`. Refused when it overlaps the first window, a worker's arena, the kernel image
/// or the engine image's VA range (the workers' maps are identity maps).
pub fn reserve_model_window2(pa: u64, len: u64) -> bool {
    let blk = BLOCK_2M as u64;
    if WORKERS_STARTED.load(Ordering::Acquire) || WINDOW2_LEN.load(Ordering::Acquire) != 0 || pa == 0 || len == 0 || pa % blk != 0 {
        return false;
    }
    let Some((w1, l1)) = model_window() else { return false };
    let len = (len + blk - 1) & !(blk - 1);
    let Some(end) = pa.checked_add(len) else { return false };
    let overlaps = |b: u64, l: u64| l != 0 && pa < b.saturating_add(l) && b < end;
    // SAFETY: only the addresses of the linker symbols are taken.
    let (k0, k1) = unsafe { (core::ptr::addr_of!(__text_start) as u64, core::ptr::addr_of!(__bss_end) as u64) };
    if overlaps(w1, l1) || overlaps_grant(pa, len) || overlaps(ENGINE_VA as u64, ENGINE_MAX as u64) || overlaps(k0, k1 - k0) || overlaps(GICD as u64, PAGE as u64) || overlaps(GICC as u64, PAGE as u64) {
        return false;
    }
    WINDOW2_PA.store(pa, Ordering::Relaxed);
    WINDOW2_LEN.store(len, Ordering::Release);
    true
}

/// KR-6: the second model window (pa, len), if reserved.
pub fn model_window2() -> Option<(u64, u64)> {
    let len = WINDOW2_LEN.load(Ordering::Acquire);
    (len != 0).then(|| (WINDOW2_PA.load(Ordering::Relaxed), len))
}

/// KR-6: publish the second model's region; only inside the second window.
pub fn set_model_region2(pa: u64, len: u64) -> bool {
    let blk = BLOCK_2M as u64;
    if pa == 0 || len == 0 || pa % blk != 0 {
        return false;
    }
    let len = (len + blk - 1) & !(blk - 1);
    let Some((wpa, wlen)) = model_window2() else { return false };
    if pa < wpa || pa.checked_add(len).is_none_or(|e| e > wpa + wlen) {
        return false;
    }
    MODEL2_PA.store(pa, Ordering::Relaxed);
    MODEL2_LEN.store(len, Ordering::Release);
    true
}

/// KR-6: unpublish the second model's region.
pub fn clear_model_region2() {
    MODEL2_LEN.store(0, Ordering::Release);
}

/// KR-6: the second model's published region (pa, len), if any.
pub fn model_region2() -> Option<(u64, u64)> {
    let len = MODEL2_LEN.load(Ordering::Acquire);
    (len != 0).then(|| (MODEL2_PA.load(Ordering::Relaxed), len))
}

/// Build worker `idx`'s private tables; returns its TTBR0 value (ASID 0).
fn build_worker_tables(idx: usize) -> Option<u64> {
    let l1 = alloc_table()?;
    unsafe {
        let text = (core::ptr::addr_of!(__text_start) as usize, core::ptr::addr_of!(__text_end) as usize);
        let rodata_end = core::ptr::addr_of!(__rodata_end) as usize;
        let area = core::ptr::addr_of!(CORES[idx]) as usize;
        let window = core::ptr::addr_of!(WINDOW) as usize;
        // S2: the engine image's segments, at their link VAs, only in worker tables.
        for k in 0..ENGINE_NSEGS.load(Ordering::Acquire) {
            let (va, len, exec) = (*core::ptr::addr_of!(ENGINE_SEGS))[k];
            let pa = core::ptr::addr_of!(ENGINE_IMG) as usize + (va - ENGINE_VA);
            if !map_to(l1, va, pa, len, if exec { TEXT } else { RODATA }) {
                return None;
            }
        }
        // ADR 0061 M1: the model region in RAM above the kernel's map, read-only, 2 MiB blocks (a 1.8 GB model in
        // 4 KiB pages would need ~900 L3 tables), identity like the rest of a worker's map.
        // P4: a reserved window takes the place of the region (the model is published into it later).
        let (mpa, mlen) = match model_window() {
            Some((p, l)) => (p as usize, l as usize),
            None => (MODEL_PA.load(Ordering::Acquire) as usize, MODEL_LEN.load(Ordering::Acquire) as usize),
        };
        if mlen != 0 && !map_blocks(l1, mpa, mlen, RODATA_BLOCK) {
            return None;
        }
        // KR-6: the second model window, read-only like the first.
        if let Some((p2, l2)) = model_window2() {
            if !map_blocks(l1, p2 as usize, l2 as usize, RODATA_BLOCK) {
                return None;
            }
        }
        // S2b: this worker's own arena + result region, read-write, mapped for no other core's tables.
        // Model phase 2: a GB3 grant takes the place of the .bss arena (2 MiB blocks); the result region stays.
        if idx < ARENA_CORES {
            let grant = GRANT_LEN[idx].load(Ordering::Acquire) as usize;
            let ok = if grant != 0 {
                let res = core::ptr::addr_of!(ARENAS[idx].result) as usize;
                map_blocks(l1, GRANT_PA[idx].load(Ordering::Relaxed) as usize, grant, RW_BLOCK) && map_range(l1, res, res + RESULT_BYTES, RW_DATA)
            } else {
                let ar = core::ptr::addr_of!(ARENAS[idx]) as usize;
                map_range(l1, ar, ar + core::mem::size_of::<Arena>(), RW_DATA)
            };
            if !ok {
                return None;
            }
        }
        #[cfg(feature = "enginepair")]
        if !map_pair(l1, idx) {
            return None;
        }
        // M3.5b: this worker's EL0 task, at its own addresses, with EL0 permissions. PXN on every page: EL1 never
        // executes task memory.
        for s in el0_segs().iter().filter(|s| s.idx == idx) {
            let attrs = match s.kind {
                El0Kind::Text => ATTR_NORMAL | SH_IS | AF | AP_EL0_RO | PXN,
                El0Kind::Rodata => ATTR_NORMAL | SH_IS | AF | AP_EL0_RO | PXN | UXN,
                El0Kind::Data => ATTR_NORMAL | SH_IS | AF | AP_EL0_RW | PXN | UXN,
                El0Kind::Device => ATTR_DEVICE | AF | AP_EL0_RW | PXN | UXN,
            };
            if !map_to(l1, s.va, s.pa, s.len, attrs) {
                return None;
            }
        }
        let ok = map_range(l1, text.0, text.1, TEXT)
            && map_range(l1, text.1, rodata_end, RODATA)
            && map_range(l1, area, area + core::mem::offset_of!(CoreShared, guard), RW_DATA) // all but the guard under the stack
            && map_range(l1, area + core::mem::offset_of!(CoreShared, stack), area + core::mem::size_of::<CoreShared>(), RW_DATA)
            && map_range(l1, window, window + core::mem::size_of::<Window>(), RODATA)
            && map_range(l1, GICD, GICD + PAGE, DEVICE)
            && map_range(l1, GICC, GICC + PAGE, DEVICE);
        if !ok {
            return None;
        }
        core::arch::asm!("dsb ish", options(nostack)); // tables visible to the walker before CPU_ON
    }
    Some(l1 as u64)
}

/// True if worker `idx`'s own tables leave out every page of the guard under its stack and hold the stack above it.
/// Read from the tables the core runs on (its TTBR0 as handed over), page by page.
pub fn worker_guard_ok(idx: usize) -> bool {
    if idx == 0 || idx >= MAX_CORES || block(idx).ttbr0 == 0 {
        return false;
    }
    let leaf = |va: usize| {
        let mut t = (block(idx).ttbr0 & ADDR) as *const u64;
        for shift in [30, 21] {
            let e = unsafe { core::ptr::read_volatile(t.add((va >> shift) & 511)) };
            if e & DESC != DESC {
                return e & 1 != 0;
            }
            t = (e & ADDR) as *const u64;
        }
        unsafe { core::ptr::read_volatile(t.add((va >> 12) & 511)) & 1 != 0 }
    };
    let area = unsafe { core::ptr::addr_of!(CORES[idx]) } as usize;
    let (g, s) = (area + core::mem::offset_of!(CoreShared, guard), area + core::mem::offset_of!(CoreShared, stack));
    s == g + STACK_GUARD && (g..s).step_by(PAGE).all(|va| !leaf(va)) && (s..s + STACK_SIZE).step_by(PAGE).all(leaf)
}

/// Worker `idx` reported PAN on when it started.
pub fn worker_pan(idx: usize) -> bool {
    idx > 0 && idx < MAX_CORES && block(idx).pan.load(Ordering::Relaxed) == 1
}

/// Tables used so far (diagnostics for the gate).
pub fn tables_used() -> usize {
    TABLES_NEXT.load(Ordering::Relaxed).min(POOL)
}

// ------------------------------------------------------------------------------------------------
// S1: core 0's side of the worker executive.

/// The worker crate, for core 0's checks (job vocabulary, reference functions).
pub use heqk_worker as worker;
use heqk_worker::exec::Ctx;
use heqk_worker::job::{Done, Job};
use heqk_worker::ring::{Consumer, Producer, Ring};

/// The SGI used as the worker doorbell.
pub const SGI_DOORBELL: u32 = 1;
/// QEMU `virt` GICv2 bases (`smpboot` is refused with `cm5`; CM5 gets its own in S0b/S1 metal).
#[cfg(not(any(feature = "cm5", feature = "m5")))]
const GICD: usize = 0x0800_0000; // QEMU virt
#[cfg(feature = "m5")]
const GICD: usize = 0x2a70_1000; // RK3576 GIC-400
#[cfg(not(any(feature = "cm5", feature = "m5")))]
const GICC: usize = 0x0801_0000;
#[cfg(feature = "m5")]
const GICC: usize = 0x2a70_2000; // RK3576 GIC-400
#[cfg(feature = "cm5")]
const GICD: usize = 0x10_7FFF_9000; // BCM2712 GIC-400 (GICv2, same layout; see gic.rs)
#[cfg(feature = "cm5")]
const GICC: usize = 0x10_7FFF_A000;
/// S1c: worker timer rate = counter frequency / this (1 kHz heartbeat).
const TICK_PERIOD_DIV: Option<u64> = Some(1000);
/// Words in the shared read-only data window.
pub const WINDOW_WORDS: usize = 8192;


/// Data core 0 shares with every worker, read-only for them (mapped read-only in their private
/// tables, S1b). Core 0 writes it before submitting the jobs that reference it; the ring's release store
/// publishes those writes.
#[repr(C, align(4096))]
pub struct Window(pub [u64; WINDOW_WORDS]);
pub static mut WINDOW: Window = Window([0; WINDOW_WORDS]);

/// Core 0's handle on one worker: the producer end of its job ring, the consumer end of its result
/// ring, and read access to the worker's published atomics.
pub struct Port {
    pub idx: usize,
    jobs: Producer<Job>,
    done: Consumer<Done>,
    ctx: *mut Ctx,
}

impl Port {
    /// Build worker `idx`'s context and core 0's port. Once per index (the ring split refuses a second).
    pub fn prepare(idx: usize) -> Option<Port> {
        if idx == 0 || idx >= MAX_CORES {
            return None;
        }
        // SAFETY: the rings are only ever reached through the endpoints split hands out once.
        let (jobs, done) = unsafe { (&*core::ptr::addr_of!(CORES[idx].jobs), &*core::ptr::addr_of!(CORES[idx].done)) };
        let (jp, jc) = jobs.split()?;
        let (dp, dc) = done.split()?;
        let ctx = Self::build_ctx(idx, jc, dp);
        Some(Port { idx, jobs: jp, done: dc, ctx })
    }

    /// Write worker `idx`'s context (core 0; the worker is not running: before its start, or parked in its fault
    /// stub for M1.3 recovery) and return it.
    fn build_ctx(idx: usize, jc: Consumer<Job>, dp: Producer<Done>) -> *mut Ctx {
        let base = core::ptr::addr_of!(WINDOW) as u64;
        let arena = worker_arena(idx);
        // SAFETY: the worker does not run while its context is written (see above); core 0 is the only writer.
        let ctx = unsafe {
            let slot = &mut *core::ptr::addr_of_mut!(CORES[idx].ctx);
            slot.write(Ctx {
                jobs: jc,
                done: dp,
                window_base: base,
                window_len: (WINDOW_WORDS * 8) as u64,
                gicd: GICD,
                gicc: GICC,
                sgi: SGI_DOORBELL,
                cpu_mask: core::sync::atomic::AtomicU8::new(0),
                served: AtomicU64::new(0),
                engine: ENGINE_ENTRY.load(Ordering::Relaxed),
                cpacr: AtomicU64::new(0),
                isar0: AtomicU64::new(0),
                tick_period: TICK_PERIOD_DIV.map_or(0, |d| heqk_worker::timer::freq() / d),
                ticks: AtomicU64::new(0),
                last_tick: AtomicU64::new(0),
                busy_since: AtomicU64::new(0),
                arena: arena.0,
                arena_len: arena.1,
                result: if idx < ARENA_CORES { core::ptr::addr_of!(ARENAS[idx].result) as u64 } else { 0 },
                result_len: if idx < ARENA_CORES { RESULT_BYTES as u64 } else { 0 },
                progress: core::sync::atomic::AtomicU32::new(0),
                cancel: core::sync::atomic::AtomicBool::new(false),
                litmus: core::ptr::addr_of!(CORES[idx].litmus) as u64,
                pair_lead: pair_mate(idx).0,
                pair_help: pair_mate(idx).1,
                el0_text: el0_runs(idx, El0Kind::Text).unwrap_or([(0, 0); EL0_RUNS]),
                el0_data: el0_runs(idx, El0Kind::Data).unwrap_or([(0, 0); EL0_RUNS]),
                #[cfg(feature = "lend")]
                lend_frame: heqk_worker::exec::El0Frame::new(),
                #[cfg(feature = "lend")]
                lend_live: false,
                #[cfg(feature = "lend")]
                lend_period: (lend::freq() / 1000).max(1),
                #[cfg(feature = "lend")]
                lend_ticks: AtomicU64::new(0),
                #[cfg(feature = "lend")]
                lend_passes: AtomicU64::new(0),
            }) as *mut Ctx
        };
        ctx
    }

    pub fn submit(&mut self, j: Job) -> bool {
        self.jobs.push(j)
    }

    /// Ring the worker's doorbell (after submitting). False until the worker published its mask.
    pub fn doorbell(&self) -> bool {
        let m = self.cpu_mask();
        if m == 0 {
            return false;
        }
        // SAFETY: the GICv2 distributor (QEMU virt or CM5 GIC-400), device-mapped by core 0's tables.
        unsafe { heqk_worker::gic::send_sgi(GICD, m, SGI_DOORBELL) };
        true
    }

    pub fn poll(&mut self) -> Option<Done> {
        self.done.pop()
    }

    pub fn cpu_mask(&self) -> u8 {
        // SAFETY: only the atomic field is read; the worker owns the rest of the context.
        unsafe { (*core::ptr::addr_of!((*self.ctx).cpu_mask)).load(Ordering::Acquire) }
    }

    /// The worker's CPACR_EL1 (after it enabled FP/SIMD for itself) and ID_AA64ISAR0_EL1.
    pub fn cpacr_isar0(&self) -> (u64, u64) {
        // SAFETY: only atomic fields are read.
        unsafe {
            (
                (*core::ptr::addr_of!((*self.ctx).cpacr)).load(Ordering::Relaxed),
                (*core::ptr::addr_of!((*self.ctx).isar0)).load(Ordering::Relaxed),
            )
        }
    }

    /// S1c heartbeat: (timer ticks handled while idle, counter at the last one, counter when the current job
    /// started or 0 when idle).
    pub fn heartbeat(&self) -> (u64, u64, u64) {
        // SAFETY: only atomic fields are read.
        unsafe {
            (
                (*core::ptr::addr_of!((*self.ctx).ticks)).load(Ordering::Acquire),
                (*core::ptr::addr_of!((*self.ctx).last_tick)).load(Ordering::Relaxed),
                (*core::ptr::addr_of!((*self.ctx).busy_since)).load(Ordering::Acquire),
            )
        }
    }

    /// S2b: the engine's answer-token counter for the job in flight.
    pub fn progress(&self) -> u32 {
        // SAFETY: only the atomic field is read.
        unsafe { (*core::ptr::addr_of!((*self.ctx).progress)).load(Ordering::Acquire) }
    }

    /// S2b: ask the engine to stop the job in flight (read after every pass over the weights).
    pub fn set_cancel(&self, on: bool) {
        // SAFETY: only the atomic field is written.
        unsafe { (*core::ptr::addr_of!((*self.ctx).cancel)).store(on, Ordering::Release) }
    }

    /// S2b: this worker's result region (read by core 0 after the job's Done; the ring's acquire orders it).
    pub fn result(&self) -> Option<&'static mut [u8]> {
        if self.idx >= ARENA_CORES {
            return None;
        }
        // SAFETY: core 0 reads/clears it only between jobs.
        Some(unsafe { core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(ARENAS[self.idx].result) as *mut u8, RESULT_BYTES) })
    }

    /// P1(a): the litmus lines this worker shares with core 0.
    pub fn litmus_area(&self) -> &'static heqk_worker::job::litmus::Area {
        // SAFETY: a static per-core area; accessed only by the litmus protocol.
        unsafe { &*core::ptr::addr_of!(CORES[self.idx].litmus) }
    }

    /// M3.5b: how this worker's EL0 task ended, once the core is parked: (ESR_EL1, FAR_EL1). `None` while it runs
    /// (or while the worker serves jobs). An `svc` from the task is ESR class 0x15 with its immediate in the low
    /// 16 bits; anything else is a fault the task took.
    pub fn el0_exit(&self) -> Option<(u64, u64)> {
        let b = block(self.idx);
        (b.status.load(Ordering::Acquire) == ST_FAULT).then(|| (b.esr.load(Ordering::Relaxed), b.far.load(Ordering::Relaxed)))
    }

    /// M3.5c: stop this worker's EL0 task from outside (a task that overran its budget). The task runs with IRQs
    /// open and has no handler: the stop SGI (not the job doorbell) takes it to the worker's fault stub, which
    /// parks the core like any exception. True once the core is parked (within 100 ms); the ESR / FAR of `el0_exit`
    /// are then stale. The SGI stays pending and is acknowledged by the executive after `recover_worker`; sent to a
    /// worker that is not in a task it is one spurious wake-up.
    pub fn el0_stop(&self) -> bool {
        let m = self.cpu_mask();
        if m == 0 {
            return false;
        }
        // SAFETY: the GICv2 distributor, device-mapped by core 0's tables.
        unsafe { heqk_worker::gic::send_sgi(GICD, m, heqk_worker::gic::SGI_STOP) };
        let (freq, t0): (u64, u64);
        unsafe {
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
            core::arch::asm!("mrs {}, cntpct_el0", out(reg) t0, options(nomem, nostack));
        }
        loop {
            if block(self.idx).status.load(Ordering::Acquire) == ST_FAULT {
                return true;
            }
            let now: u64;
            unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) now, options(nomem, nostack)) };
            if now.wrapping_sub(t0) > freq / 10 {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    pub fn served(&self) -> u64 {
        // SAFETY: as above.
        unsafe { (*core::ptr::addr_of!((*self.ctx).served)).load(Ordering::Relaxed) }
    }

    /// M3.5e (`wifi-lend`): (times a job was interrupted for the hosted task, times the task ran).
    #[cfg(feature = "lend")]
    pub fn lend_stats(&self) -> (u64, u64) {
        // SAFETY: atomics in the worker's context; core 0 only reads them.
        unsafe { ((*core::ptr::addr_of!((*self.ctx).lend_ticks)).load(Ordering::Relaxed), (*core::ptr::addr_of!((*self.ctx).lend_passes)).load(Ordering::Relaxed)) }
    }
}

/// M3.5e (bench `wifi-lend`, QEMU gate `smplend-gate`): a worker that hosts an EL0 task (the Wi-Fi bus server) runs jobs while the task waits.
/// - **Vectors:** a third table, used only in `lend` builds. Two entries differ from `__smp_worker_vectors`:
///   a synchronous exception from EL0 that is the task's wait (`svc #0x4c`) gives the core back to the worker
///   (`__smp_worker_lend_sync`), and an IRQ taken at EL1 goes to `heqk_worker::exec::lend_tick`. Everything else parks
///   the core as before. The shipping table is untouched.
/// - **The task waits:** the kernel sets `STREAM_YIELD` in the stream mode and the server waits with that `svc`
///   where it would `wfe`. Its registers go to the frame in the worker's context and `__smp_worker_el0_run` returns.
/// - **A job runs:** IRQs are open only then. Every millisecond, or at once on a doorbell, the job is interrupted on
///   its own stack and the task runs until it waits again. FP/SIMD traps at EL0 (CPACR_EL1.FPEN = 01) while the task
///   runs, so a job's vector registers need no saving.
#[cfg(feature = "lend")]
pub mod lend {
    core::arch::global_asm!(
        r#"
.section .text
.balign 2048
.global __smp_worker_vectors_lend
__smp_worker_vectors_lend:
    .rept 5
    .balign 0x80
    b       __smp_worker_fault
    .endr
    .balign 0x80
    b       __smp_worker_lend_irq       // current EL, SPx, IRQ
    .rept 2
    .balign 0x80
    b       __smp_worker_fault
    .endr
    .balign 0x80
    b       __smp_worker_lend_sync      // lower EL (AArch64), synchronous
    .rept 7
    .balign 0x80
    b       __smp_worker_fault
    .endr

// extern "C" fn(frame: *mut El0Frame). Returns when the task waits (svc #0x4c).
.global __smp_worker_el0_run
__smp_worker_el0_run:
    sub     sp, sp, #112
    stp     x19, x20, [sp, #0]
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    stp     x29, x30, [sp, #80]
    str     x0, [sp, #96]
    mrs     x1, tpidr_el1
    mov     x2, sp
    str     x2, [x1, #144]
    mrs     x2, cpacr_el1
    bic     x2, x2, #(3 << 20)
    orr     x2, x2, #(1 << 20)
    msr     cpacr_el1, x2
    ldp     x1, x2, [x0, #248]
    msr     elr_el1, x1
    msr     spsr_el1, x2
    ldr     x1, [x0, #264]
    msr     sp_el0, x1
    isb
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x0, #32]
    ldp     x6, x7, [x0, #48]
    ldp     x8, x9, [x0, #64]
    ldp     x10, x11, [x0, #80]
    ldp     x12, x13, [x0, #96]
    ldp     x14, x15, [x0, #112]
    ldp     x16, x17, [x0, #128]
    ldp     x18, x19, [x0, #144]
    ldp     x20, x21, [x0, #160]
    ldp     x22, x23, [x0, #176]
    ldp     x24, x25, [x0, #192]
    ldp     x26, x27, [x0, #208]
    ldp     x28, x29, [x0, #224]
    ldr     x30, [x0, #240]
    ldp     x0, x1, [x0, #0]
    eret

// Synchronous exception from the task. `svc #0x4c` (hal::wifisrvabi::STREAM_YIELD_SVC) while the worker is inside
// __smp_worker_el0_run: save the task's registers (it resumes after the svc) and return to the worker.
// Anything else parks the core.
__smp_worker_lend_sync:
    stp     x0, x1, [sp, #-16]!
    mrs     x0, esr_el1
    lsr     x1, x0, #26
    cmp     x1, #0x15
    b.ne    9f
    and     x0, x0, #0xffff
    cmp     x0, #0x4c
    b.ne    9f
    mrs     x1, tpidr_el1
    ldr     x1, [x1, #144]
    cbz     x1, 9f
    ldr     x1, [x1, #96]
    stp     x2, x3, [x1, #16]
    stp     x4, x5, [x1, #32]
    stp     x6, x7, [x1, #48]
    stp     x8, x9, [x1, #64]
    stp     x10, x11, [x1, #80]
    stp     x12, x13, [x1, #96]
    stp     x14, x15, [x1, #112]
    stp     x16, x17, [x1, #128]
    stp     x18, x19, [x1, #144]
    stp     x20, x21, [x1, #160]
    stp     x22, x23, [x1, #176]
    stp     x24, x25, [x1, #192]
    stp     x26, x27, [x1, #208]
    stp     x28, x29, [x1, #224]
    str     x30, [x1, #240]
    ldp     x2, x3, [sp], #16
    stp     x2, x3, [x1, #0]
    mrs     x2, elr_el1
    mrs     x3, spsr_el1
    stp     x2, x3, [x1, #248]
    mrs     x2, sp_el0
    str     x2, [x1, #264]
    mrs     x2, cpacr_el1
    orr     x2, x2, #(3 << 20)
    msr     cpacr_el1, x2
    isb
    mrs     x1, tpidr_el1
    str     xzr, [x1, #144]
    ldp     x19, x20, [sp, #0]
    ldp     x21, x22, [sp, #16]
    ldp     x23, x24, [sp, #32]
    ldp     x25, x26, [sp, #48]
    ldp     x27, x28, [sp, #64]
    ldp     x29, x30, [sp, #80]
    add     sp, sp, #112
    ret
9:  add     sp, sp, #16
    b       __smp_worker_fault

// IRQ while a job runs at EL1 on a core that hosts a task: save the caller-saved registers and the return state
// (the task's run in between overwrites ELR_EL1 and SPSR_EL1), let lend_tick run the task, resume the job.
__smp_worker_lend_irq:
    sub     sp, sp, #192
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x29, [sp, #144]
    mrs     x0, elr_el1
    mrs     x1, spsr_el1
    stp     x30, x0, [sp, #160]
    str     x1, [sp, #176]
    bl      {tick}
    ldr     x1, [sp, #176]
    ldp     x30, x0, [sp, #160]
    msr     spsr_el1, x1
    msr     elr_el1, x0
    ldp     x18, x29, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8, x9, [sp, #64]
    ldp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp, #0]
    add     sp, sp, #192
    eret
"#,
        tick = sym heqk_worker::exec::lend_tick,
    );

    extern "C" {
        static __smp_worker_vectors_lend: u8;
    }
    pub fn vectors() -> u64 {
        // SAFETY: only the address of the linker symbol is taken.
        unsafe { core::ptr::addr_of!(__smp_worker_vectors_lend) as u64 }
    }
    pub fn freq() -> u64 {
        let f: u64;
        // SAFETY: reading the counter frequency has no side effect.
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
        f
    }
}

/// BENCH ONLY (`pcsample`, conductor #1901): where does a worker spend an ENGINE_INFER? The worker samples its own PC.
/// - **Vectors:** a second vector table, used only in `pcsample` builds. Its IRQ entries (current EL, SP0 and SPx) go
///   to the sampler; every other entry parks the core exactly as `__smp_worker_vectors` does. The shipping table is
///   untouched.
/// - **Window:** only around ENGINE_INFER, and only when core 0 armed it. The worker raises its timer PPI above the
///   doorbell, masks the doorbell with PMR (it stays pending for the idle loop), runs its own EL1 physical timer at
///   the sampling period, and unmasks IRQs.
/// - **Each tick:** ELR_EL1 goes into a 64-byte-bucket histogram of the engine image, one per phase (core 0 flips the
///   phase at the first answer token).
/// - **Afterwards:** IRQs masked, priorities and PMR restored; the heartbeat re-arms in the idle loop.
#[cfg(feature = "pcsample")]
pub mod pcs {
    use super::{CoreShared, CORES, GICC, GICD};
    use core::ptr::{read_volatile, write_volatile};
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

    pub const SHIFT: u32 = 6;
    /// 8192 x 64 B = 512 KiB of engine image per phase.
    pub const NB: usize = 8192;
    const PPI: usize = 30;

    #[repr(C)]
    pub struct Pcs {
        pub armed: AtomicU32,
        pub phase: AtomicU32,
        pub base: AtomicU64,
        pub len: AtomicU64,
        pub period: AtomicU64,
        pub total: [AtomicU64; 2],
        pub outside: [AtomicU64; 2],
        /// The last PC outside the engine image, per phase (a hint for hookprobes when `outside` is large).
        pub last_out: [AtomicU64; 2],
        pub hist: [[AtomicU32; NB]; 2],
    }
    impl Pcs {
        pub const fn new() -> Self {
            Pcs {
                armed: AtomicU32::new(0),
                phase: AtomicU32::new(0),
                base: AtomicU64::new(0),
                len: AtomicU64::new(0),
                period: AtomicU64::new(0),
                total: [AtomicU64::new(0), AtomicU64::new(0)],
                outside: [AtomicU64::new(0), AtomicU64::new(0)],
                last_out: [AtomicU64::new(0), AtomicU64::new(0)],
                hist: [[const { AtomicU32::new(0) }; NB], [const { AtomicU32::new(0) }; NB]],
            }
        }
    }

    core::arch::global_asm!(
        r#"
.section .text
.balign 2048
.global __smp_worker_vectors_pcs
__smp_worker_vectors_pcs:
    .balign 0x80
    b       __smp_worker_fault
    .balign 0x80
    b       __smp_worker_pcs_irq
    .rept 3
    .balign 0x80
    b       __smp_worker_fault
    .endr
    .balign 0x80
    b       __smp_worker_pcs_irq
    .rept 10
    .balign 0x80
    b       __smp_worker_fault
    .endr

// IRQ on a worker while it samples: save the caller-saved registers (the handler is softfloat Rust: no FP/SIMD
// register is touched), hand ELR_EL1 to the sampler, restore, return to the interrupted engine code.
__smp_worker_pcs_irq:
    sub     sp, sp, #192
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x29, [sp, #144]
    mrs     x0, elr_el1
    mrs     x1, spsr_el1
    stp     x30, x0, [sp, #160]
    str     x1, [sp, #176]
    bl      {tick}
    ldr     x1, [sp, #176]
    ldp     x30, x0, [sp, #160]
    msr     spsr_el1, x1
    msr     elr_el1, x0
    ldp     x18, x29, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8, x9, [sp, #64]
    ldp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp, #0]
    add     sp, sp, #192
    eret
"#,
        tick = sym tick,
    );

    extern "C" {
        static __smp_worker_vectors_pcs: u8;
    }
    pub fn vectors() -> u64 {
        unsafe { core::ptr::addr_of!(__smp_worker_vectors_pcs) as u64 }
    }

    /// This worker's sampler: TPIDR_EL1 holds its BootBlock, the first-declared field of its CoreShared.
    fn mine() -> &'static Pcs {
        let b: usize;
        unsafe { core::arch::asm!("mrs {}, tpidr_el1", out(reg) b, options(nomem, nostack)) };
        let off = core::mem::offset_of!(CoreShared, block);
        unsafe { &(*((b - off) as *const CoreShared)).pcs }
    }

    fn arm_timer(ticks: u64) {
        unsafe { core::arch::asm!("msr cntp_tval_el0, {t}", "msr cntp_ctl_el0, {c}", "isb", t = in(reg) ticks, c = in(reg) 1u64, options(nomem, nostack)) };
    }

    extern "C" fn tick(elr: u64) {
        let p = mine();
        let iar = unsafe { read_volatile((GICC + 0x0C) as *const u32) };
        let id = iar & 0x3FF;
        if id as usize == PPI {
            let ph = (p.phase.load(Relaxed) as usize).min(1);
            let off = elr.wrapping_sub(p.base.load(Relaxed));
            if off < p.len.load(Relaxed) && ((off >> SHIFT) as usize) < NB {
                p.hist[ph][(off >> SHIFT) as usize].fetch_add(1, Relaxed);
            } else {
                p.outside[ph].fetch_add(1, Relaxed);
                p.last_out[ph].store(elr, Relaxed);
            }
            p.total[ph].fetch_add(1, Relaxed);
            arm_timer(p.period.load(Relaxed));
        }
        if id < 1020 {
            unsafe { write_volatile((GICC + 0x10) as *mut u32, iar) };
        }
    }

    /// The worker's side, before ENGINE_INFER: false = not armed (nothing changed).
    #[no_mangle]
    pub extern "C" fn heqk_pcs_begin() -> bool {
        let p = mine();
        if p.armed.load(Relaxed) == 0 || p.period.load(Relaxed) == 0 {
            return false;
        }
        unsafe {
            write_volatile((GICD + 0x400 + PPI) as *mut u8, 0x80); // timer above the doorbell (0xA0)
            write_volatile((GICC + 0x04) as *mut u32, 0xA0); // PMR: only priorities < 0xA0 are signalled
            core::arch::asm!("dsb sy", "isb", options(nostack));
        }
        arm_timer(p.period.load(Relaxed));
        unsafe { core::arch::asm!("msr daifclr, #2", "isb", options(nomem, nostack)) };
        true
    }

    /// The worker's side, after ENGINE_INFER.
    #[no_mangle]
    pub extern "C" fn heqk_pcs_end() {
        unsafe {
            core::arch::asm!("msr daifset, #2", "isb", options(nomem, nostack));
            write_volatile((GICC + 0x04) as *mut u32, 0xF0);
            write_volatile((GICD + 0x400 + PPI) as *mut u8, 0xA0);
            core::arch::asm!("dsb sy", "isb", options(nostack));
        }
        mine().armed.store(0, Relaxed);
    }

    impl super::Port {
        fn pcs(&self) -> &'static Pcs {
            unsafe { &(*core::ptr::addr_of!(CORES[self.idx])).pcs }
        }
        /// Core 0: arm sampling of the next ENGINE_INFER on this worker at `hz`, over the engine image.
        pub fn pcs_arm(&self, hz: u64) {
            let p = self.pcs();
            for h in p.hist.iter() {
                for c in h.iter() {
                    c.store(0, Relaxed);
                }
            }
            for k in 0..2 {
                p.total[k].store(0, Relaxed);
                p.outside[k].store(0, Relaxed);
                p.last_out[k].store(0, Relaxed);
            }
            let (lo, hi) = super::engine_extent();
            p.base.store(lo as u64, Relaxed);
            p.len.store((hi - lo) as u64, Relaxed);
            p.period.store(heqk_worker::timer::freq() / hz.max(1), Relaxed);
            p.phase.store(0, Relaxed);
            p.armed.store(1, core::sync::atomic::Ordering::Release);
        }
        pub fn pcs_phase(&self, ph: u32) {
            self.pcs().phase.store(ph, Relaxed);
        }
        /// (base, totals, outside, last outside PC, the histogram) after the job.
        pub fn pcs_read(&self) -> (u64, [u64; 2], [u64; 2], [u64; 2], &'static [[AtomicU32; NB]; 2]) {
            let p = self.pcs();
            let t = [p.total[0].load(Relaxed), p.total[1].load(Relaxed)];
            let o = [p.outside[0].load(Relaxed), p.outside[1].load(Relaxed)];
            let l = [p.last_out[0].load(Relaxed), p.last_out[1].load(Relaxed)];
            (p.base.load(Relaxed), t, o, l, &p.hist)
        }
    }
}

/// BENCH (`pcsample`): the engine image's [lowest VA, highest end) over its mapped segments.
#[cfg(feature = "pcsample")]
fn engine_extent() -> (usize, usize) {
    let n = ENGINE_NSEGS.load(Ordering::Acquire);
    let segs = unsafe { &*core::ptr::addr_of!(ENGINE_SEGS) };
    let lo = segs[..n].iter().map(|s| s.0).min().unwrap_or(ENGINE_VA);
    let hi = segs[..n].iter().map(|s| s.0 + s.1).max().unwrap_or(ENGINE_VA);
    (lo, hi.max(lo))
}

/// SCTLR_EL1.A (bit 1): alignment fault checking. Cleared for worker cores (KR-4).
pub const SCTLR_A: u64 = 1 << 1;
