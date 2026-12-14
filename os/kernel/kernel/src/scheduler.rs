// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Priority preemptive scheduler — arch-neutral. A thread's context is an opaque
//! `sp: usize`; the arch builds/saves/restores the real frame. Accessed only from
//! IRQ context (single core, non-reentrant), so no locking is needed.
//!
//! Selection: highest-priority *alive* thread; round-robin among equal priority
//! (so equal-priority threads share fairly and none starves). Slot 0 is the
//! idle/boot thread (priority 0, always alive) — the floor when all workers exit.

use core::ptr::{addr_of, addr_of_mut};

// P12 raised this 8 -> 16: the QEMU path was EXACTLY full at 8 (idle + P4 pair +
// P1 H/M/L + the EL0 preempt-loop + the EL0 crash TCB), leaving no room for the two
// scheduled EL0 TCBs the blocking-WAIT proof needs. Every per-tid array below AND
// `main.rs`'s `CSPACE[MAX_THREADS]` grow with this constant.
pub const MAX_THREADS: usize = 40; // M5.4:+2 detect; M5.5:+2 wasip1; A2+:+2 wasip1-dnsrpz catalogue hosts (+servers); X2a step 2:+2 flow-event batch hosts (+servers)

static mut SP: [usize; MAX_THREADS] = [0; MAX_THREADS];
static mut PRIO: [u8; MAX_THREADS] = [0; MAX_THREADS];
static mut ALIVE: [bool; MAX_THREADS] = [false; MAX_THREADS];
static mut BLOCKED: [bool; MAX_THREADS] = [false; MAX_THREADS]; // waiting on IPC
// P7c step 3 — per-thread address space: raw TTBR0 value (page-table root | ASID
// << 48). 0 = the kernel/identity space (the arch switches to its own default).
static mut TTBR0: [u64; MAX_THREADS] = [0; MAX_THREADS];
static mut NUM: usize = 0;
static mut CUR: usize = 0;

/// Initialize with slot 0 = the idle/boot thread (priority 0, alive).
pub fn init() {
    unsafe {
        addr_of_mut!(ALIVE).cast::<bool>().add(0).write(true);
        addr_of_mut!(PRIO).cast::<u8>().add(0).write(0);
        addr_of_mut!(NUM).write(1);
        addr_of_mut!(CUR).write(0);
    }
}

/// Register a runnable thread by initial stack pointer + priority (kernel address
/// space). Before IRQs on. Returns `Some(tid)` (the slot), or `None` if full.
pub fn spawn(sp: usize, prio: u8) -> Option<usize> {
    spawn_as(sp, prio, 0)
}

/// Register a runnable thread that runs in a specific address space (raw TTBR0 =
/// root | ASID<<48; 0 = kernel space). Used for isolated EL0 driver servers.
/// CORE-8: returns `None` when the table is full instead of SILENTLY dropping the
/// thread. CORE-6: returns the assigned tid so the caller can arm a per-TCB restart
/// record (`set_restart`).
pub fn spawn_as(sp: usize, prio: u8, ttbr0: u64) -> Option<usize> {
    unsafe {
        let n = addr_of!(NUM).read();
        if n >= MAX_THREADS {
            return None;
        }
        addr_of_mut!(SP).cast::<usize>().add(n).write(sp);
        addr_of_mut!(PRIO).cast::<u8>().add(n).write(prio);
        addr_of_mut!(ALIVE).cast::<bool>().add(n).write(true);
        addr_of_mut!(TTBR0).cast::<u64>().add(n).write(ttbr0);
        addr_of_mut!(NUM).write(n + 1);
        Some(n)
    }
}

/// Number of scheduler slots handed out so far (`NUM`). Boot self-tests that borrow a
/// high spare slot (`MAX_THREADS-1`, …) as a scratch "victim" MUST first check this so
/// they never corrupt a LIVE thread's saved SP when the boot spawn count grows.
pub fn live_count() -> usize {
    unsafe { addr_of!(NUM).read() }
}

// CORE-6: per-TCB EL0 fault-restart records. Was a set of GLOBAL statics
// (EL0_RS_ENTRY/USP/KSTACK + one EL0_RESTARTS counter + EL0_SCHED_MODE), so with two
// scheduled EL0 TCBs a fault in one would restart it from the OTHER's entry/stack and
// share the restart budget. Keyed per slot, a fault restarts the FAULTING thread from
// ITS OWN params with ITS OWN budget.
#[derive(Clone, Copy)]
pub struct RestartRec {
    pub sched: bool,   // this TCB's faults restart/reschedule (vs cooperative longjmp)
    pub entry: usize,
    pub usp: usize,
    pub kstack: usize,
    pub used: u32,
}
const EMPTY_RESTART: RestartRec =
    RestartRec { sched: false, entry: 0, usp: 0, kstack: 0, used: 0 };
static mut RESTART: [RestartRec; MAX_THREADS] = [EMPTY_RESTART; MAX_THREADS];

/// Arm a scheduled EL0 TCB's fault-restart record (its faults now restart from these
/// params with a fresh budget, instead of the cooperative longjmp).
pub fn set_restart(tid: usize, entry: usize, usp: usize, kstack: usize) {
    if tid >= MAX_THREADS {
        return;
    }
    unsafe {
        addr_of_mut!(RESTART).cast::<RestartRec>().add(tid).write(RestartRec {
            sched: true,
            entry,
            usp,
            kstack,
            used: 0,
        });
    }
}
/// The restart record for `tid`, or `None` if it isn't a scheduled/armed TCB (in
/// which case a fault falls to the cooperative path).
pub fn restart_rec(tid: usize) -> Option<RestartRec> {
    if tid >= MAX_THREADS {
        return None;
    }
    let r = unsafe { addr_of!(RESTART).cast::<RestartRec>().add(tid).read() };
    if r.sched {
        Some(r)
    } else {
        None
    }
}
/// Increment and return `tid`'s restart count.
pub fn bump_restart(tid: usize) -> u32 {
    if tid >= MAX_THREADS {
        return u32::MAX;
    }
    unsafe {
        let p = addr_of_mut!(RESTART).cast::<RestartRec>().add(tid);
        let mut r = p.read();
        r.used += 1;
        p.write(r);
        r.used
    }
}
/// `tid`'s current restart count (for the P7c report), 0 if none.
pub fn restart_used(tid: usize) -> u32 {
    if tid >= MAX_THREADS {
        return 0;
    }
    unsafe { addr_of!(RESTART).cast::<RestartRec>().add(tid).read().used }
}
/// DISARM a TCB's restart record on kill: clear `sched` so a reused slot can't
/// inherit the scheduled-restart behavior, but KEEP `used` so the fault-restart
/// report can still read how many restarts happened before the kill. (A genuinely
/// reused EL0 slot gets a fresh record via `set_restart`, which resets `used`.)
pub fn clear_restart(tid: usize) {
    if tid >= MAX_THREADS {
        return;
    }
    unsafe {
        let p = addr_of_mut!(RESTART).cast::<RestartRec>().add(tid);
        let mut r = p.read();
        r.sched = false;
        p.write(r);
    }
}

/// Replace a thread's saved context pointer (used to RESTART a faulted EL0
/// driver: rebuild a fresh frame and point the thread at it). P7c step 4b.
/// CORE-8: bounds-check `tid` — a stray/attacker-influenced tid must never write
/// past the fixed-size SP table (latent OOB `static mut` write).
pub fn set_sp(tid: usize, sp: usize) {
    if tid >= MAX_THREADS {
        return;
    }
    unsafe { addr_of_mut!(SP).cast::<usize>().add(tid).write(sp) };
}

/// The TTBR0 (address space) of the currently-running thread (0 = kernel space).
pub fn current_ttbr0() -> u64 {
    unsafe {
        let cur = addr_of!(CUR).read();
        addr_of!(TTBR0).cast::<u64>().add(cur).read()
    }
}

/// Mark the current thread dead; it is never scheduled again.
pub fn exit_current() {
    unsafe {
        let cur = addr_of!(CUR).read();
        addr_of_mut!(ALIVE).cast::<bool>().add(cur).write(false);
    }
}

/// Kill every non-idle thread (slots 1..num) so only the idle/boot thread (slot
/// 0, always alive, priority 0) remains runnable. Used to tear a scheduler demo
/// down DETERMINISTICALLY: an always-runnable TCB (e.g. the P7c-4c EL0 loop
/// driver, which never exits on its own) would otherwise starve the idle thread
/// that runs the demo's wait loop, so the demo could never return. After this the
/// idle thread resumes on the next tick and the demo completes. P7c-4c.
pub fn stop_workers() {
    unsafe {
        let alive = addr_of_mut!(ALIVE).cast::<bool>();
        let num = addr_of!(NUM).read();
        for i in 1..num {
            alive.add(i).write(false);
        }
    }
}

/// The currently-running thread's id (scheduler slot).
pub fn current_tid() -> usize {
    unsafe { addr_of!(CUR).read() }
}

/// M2.3 — the RUNQUEUE DEPTH: how many registered threads are ALIVE and NOT blocked
/// (i.e. runnable) MINUS the one currently on-core — the classic scheduler proxy for
/// CPU pressure (runnable-but-waiting-for-CPU). heqk IS the scheduler, so this is a
/// real, cheap signal (no `/proc/pressure` to read). Under QEMU with no contention this
/// is ~0; it only rises to a meaningful pressure under real metal load (Gate R) — the
/// resource-shed L3 layer blends it with a synthetic injector so the LOGIC is
/// QEMU-provable while the REAL pressure is honestly metal-only.
pub fn runnable_depth() -> usize {
    unsafe {
        let alive = addr_of!(ALIVE).cast::<bool>();
        let blocked = addr_of!(BLOCKED).cast::<bool>();
        let num = addr_of!(NUM).read();
        let cur = addr_of!(CUR).read();
        let mut n = 0usize;
        for i in 0..num {
            if i != cur && alive.add(i).read() && !blocked.add(i).read() {
                n += 1;
            }
        }
        n
    }
}

/// Block the current thread (waiting on IPC); it won't be scheduled until unblocked.
pub fn block_current() {
    unsafe {
        let cur = addr_of!(CUR).read();
        addr_of_mut!(BLOCKED).cast::<bool>().add(cur).write(true);
    }
}

/// Wake a blocked thread. CORE-8: bounds-checked.
pub fn unblock(tid: usize) {
    if tid >= MAX_THREADS {
        return;
    }
    unsafe { addr_of_mut!(BLOCKED).cast::<bool>().add(tid).write(false) };
}

/// Block an ARBITRARY thread by tid (the general-tid analogue of `block_current`).
/// Bounds-checked. Used by the R1 IPC (c) self-test to park a victim TCB so the
/// revoke-sever path can PROVE it unblocks it (woken, not left hung).
#[cfg(not(feature = "cm5"))]
pub fn block_tid(tid: usize) {
    if tid >= MAX_THREADS {
        return;
    }
    unsafe { addr_of_mut!(BLOCKED).cast::<bool>().add(tid).write(true) };
}

/// P12 — deliver a WAIT syscall's return value into a BLOCKED thread's saved `x0`.
/// A thread that blocked inside `SYS_WAIT` parked its trap frame at `SP[tid]` (word 0
/// = its saved x0); writing there sets the value `x0` will hold when it is resumed —
/// this is how a `Signal` hands the badge (or `RC_REVOKED`) to the waiter with no new
/// assembly. Bounds-checked; a 0/absent frame pointer is a no-op. Callers run in the
/// exception epilogue with IRQs masked, so this is atomic against the timer.
pub fn deliver_wake(tid: usize, x0: u64) {
    if tid >= MAX_THREADS {
        return;
    }
    unsafe {
        let fp = addr_of!(SP).cast::<usize>().add(tid).read();
        if fp != 0 {
            core::ptr::write(fp as *mut u64, x0); // frame word 0 = x0 (see thread.rs)
        }
    }
}

/// Is `tid` currently blocked? CORE-8: bounds-checked (out-of-range => not blocked).
pub fn is_blocked(tid: usize) -> bool {
    if tid >= MAX_THREADS {
        return false;
    }
    unsafe { addr_of!(BLOCKED).cast::<bool>().add(tid).read() }
}

/// Timer-tick decision: save the interrupted context, pick the next thread
/// (highest priority alive; round-robin within a priority), return its context.
pub fn on_tick(current_sp: usize) -> usize {
    unsafe {
        let sp = addr_of_mut!(SP).cast::<usize>();
        let prio = addr_of!(PRIO).cast::<u8>();
        let alive = addr_of!(ALIVE).cast::<bool>();
        let blocked = addr_of!(BLOCKED).cast::<bool>();
        let num = addr_of!(NUM).read();
        let cur = addr_of!(CUR).read();
        sp.add(cur).write(current_sp);

        // Runnable = alive and not blocked. Highest priority among runnable.
        let runnable = |i: usize| alive.add(i).read() && !blocked.add(i).read();
        let mut maxp = 0u8;
        for i in 0..num {
            if runnable(i) {
                let p = prio.add(i).read();
                if p > maxp {
                    maxp = p;
                }
            }
        }
        // Round-robin among runnable threads at that priority (start after CUR).
        let mut next = cur;
        for k in 1..=num {
            let i = (cur + k) % num;
            if runnable(i) && prio.add(i).read() == maxp {
                next = i;
                break;
            }
        }
        // Fallback: if the chosen thread isn't actually runnable (e.g. `cur`
        // itself blocked/exited and nothing else was found), resume slot 0 —
        // the idle thread, which is always alive and never blocks. Prevents
        // ever returning the SP of a blocked/dead thread.
        if !runnable(next) {
            next = 0;
        }
        addr_of_mut!(CUR).write(next);
        sp.add(next).read()
    }
}

/// Count of live threads (including idle).
pub fn alive_workers() -> usize {
    unsafe {
        let alive = addr_of!(ALIVE).cast::<bool>();
        let num = addr_of!(NUM).read();
        (1..num).filter(|&i| alive.add(i).read()).count()
    }
}

/// ADR 0061 M3/D3 (bench `framefree`): does ANY thread slot's saved TTBR0 (alive or not: a dead slot can be restarted)
/// name the page-table root `root`? An address space is never torn down while one does.
#[cfg(feature = "framefree")]
pub fn root_in_use(root: usize) -> bool {
    unsafe {
        let t = addr_of!(TTBR0).cast::<u64>();
        (0..MAX_THREADS).any(|i| t.add(i).read() & 0x0000_FFFF_FFFF_F000 == root as u64)
    }
}

/// `[P-frame-free]` only: park `ttbr0` in the spare LAST slot (never handed out while `NUM < MAX_THREADS`, never
/// alive, never scheduled) so the gate can show a held root blocks the teardown. False when that slot is live.
#[cfg(feature = "framefree")]
pub fn test_hold_ttbr0(ttbr0: u64) -> bool {
    unsafe {
        if addr_of!(NUM).read() >= MAX_THREADS {
            return false;
        }
        addr_of_mut!(TTBR0).cast::<u64>().add(MAX_THREADS - 1).write(ttbr0);
    }
    true
}

/// Gap G60 (bench `framefree`): does ANY thread slot's saved TTBR0 carry the ASID `asid` (bits 63:48)? The
/// `[P-asid-reclaim]` gate checks a freshly handed-out ASID against it.
#[cfg(feature = "framefree")]
pub fn asid_in_use(asid: u16) -> bool {
    unsafe {
        let t = addr_of!(TTBR0).cast::<u64>();
        (0..MAX_THREADS).any(|i| {
            let v = t.add(i).read();
            v != 0 && (v >> 48) as u16 == asid
        })
    }
}
