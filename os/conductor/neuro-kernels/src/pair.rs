// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Two cores on one job: a slot through which the core that runs a job hands half of a piece of work to a
//! second core, and takes it back if the second core has not picked it up.
//!
//! The lead core calls [`Mate::join`] with two closures. It posts the second, runs the first itself, and then
//! either takes the second back (nobody started it) and runs it, or waits until the helper has finished it.
//! The helper core calls [`Mate::help`] in a loop. Either way both closures have run exactly once when `join`
//! returns, so a job computes the same thing with a helper, without one, and with one that comes and goes.
//!
//! No allocation, no lock, no kernel call: one atomic word. Waiting is a spin (`core::hint::spin_loop`); the
//! pieces of work this is for are whole matrix products.
//!
//! Limit: once the helper has started a piece, the lead waits for it without a bound. A helper core that dies
//! inside a piece leaves the lead waiting; core 0 ends such a job by its deadline, as it does a job that hangs
//! for any other reason.
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

/// The posted piece of work: the lead's second closure, its lifetime erased. Lives in the lead's `join` frame.
struct Task {
    f: *mut (dyn FnMut() + Send),
}

fn taken() -> *mut Task {
    core::ptr::without_provenance_mut(1)
}

fn done() -> *mut Task {
    core::ptr::without_provenance_mut(2)
}

/// The slot. One lead at a time; any number of helpers.
///
/// **Layout promise (the kernel relies on it, `os/kernel/arch-aarch64/src/smp.rs`, `MATE_PAGE`):** memory that is
/// all zero and aligned for a pointer is a valid, empty `Mate`, equal to [`Mate::new`]; a `Mate` is at most 16
/// bytes; the count of pieces helpers ran ([`Mate::helped`]) is the `u32` at offset 8, which the kernel reads for
/// its bench line (`smp::pair_helped`). `tests/pair.rs` holds all three.
#[repr(C)]
pub struct Mate {
    /// Null: empty. A `Task` address: posted. [`taken`]: a helper runs it. [`done`]: the helper finished it.
    slot: AtomicPtr<Task>,
    /// Pieces helpers have run, for tests and reports.
    helped: AtomicU32,
}

const _: () = assert!(core::mem::size_of::<Mate>() <= 16 && core::mem::align_of::<Mate>() <= 8);

impl core::fmt::Debug for Mate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mate").field("helped", &self.helped()).finish()
    }
}

impl Default for Mate {
    fn default() -> Self {
        Self::new()
    }
}

/// Settles the posted task when `join` leaves, also by a panic of the first closure in a hosted test: the
/// frame that owns the task must not end while a helper can still reach it.
struct Settle<'m> {
    mate: &'m Mate,
    task: *mut Task,
    /// The task was taken back; the lead still has to run it.
    mine: bool,
}

impl Settle<'_> {
    fn settle(&mut self) {
        if self.task.is_null() {
            return;
        }
        if self.mate.slot.compare_exchange(self.task, core::ptr::null_mut(), Ordering::AcqRel, Ordering::Acquire).is_ok() {
            self.mine = true;
        } else {
            while self.mate.slot.load(Ordering::Acquire) != done() {
                core::hint::spin_loop();
            }
            self.mate.slot.store(core::ptr::null_mut(), Ordering::Release);
        }
        self.task = core::ptr::null_mut();
    }
}

impl Drop for Settle<'_> {
    fn drop(&mut self) {
        self.settle();
    }
}

impl Mate {
    pub const fn new() -> Self {
        Self { slot: AtomicPtr::new(core::ptr::null_mut()), helped: AtomicU32::new(0) }
    }

    /// Pieces of work helpers have run since this slot was made.
    pub fn helped(&self) -> u32 {
        self.helped.load(Ordering::Relaxed)
    }

    /// Run `a` and `b`, each exactly once; `b` on a helper core if one takes it while `a` runs.
    pub fn join<A: FnOnce(), B: FnMut() + Send>(&self, a: A, mut b: B) {
        let short: *mut (dyn FnMut() + Send + '_) = &mut b;
        // SAFETY: only the lifetime bound of the trait object changes. The pointer is used by a helper only
        // between winning the slot and storing `done`, and `Settle` keeps this frame (and so `b` and what it
        // borrows) alive until then.
        let mut task = Task { f: unsafe { core::mem::transmute::<*mut (dyn FnMut() + Send + '_), *mut (dyn FnMut() + Send + 'static)>(short) } };
        let at: *mut Task = &mut task;
        // A slot in use (a second lead) is left alone: this call then runs both pieces itself.
        let posted = self.slot.compare_exchange(core::ptr::null_mut(), at, Ordering::AcqRel, Ordering::Acquire).is_ok();
        let mut settle = Settle { mate: self, task: if posted { at } else { core::ptr::null_mut() }, mine: !posted };
        a();
        settle.settle();
        if settle.mine {
            // SAFETY: the task was never posted or was taken back unstarted, so no helper holds the pointer;
            // it is the unique way to `b` while `short` is live.
            unsafe { (*task.f)() };
        }
    }

    /// Run the posted piece of work, if there is one. Returns whether one was run. For the helper core's loop.
    pub fn help(&self) -> bool {
        let at = self.slot.load(Ordering::Acquire);
        if at.is_null() || at == taken() || at == done() {
            return false;
        }
        if self.slot.compare_exchange(at, taken(), Ordering::AcqRel, Ordering::Acquire).is_err() {
            return false;
        }
        // SAFETY: winning the exchange makes this core the only user of the task at `at`, which the lead
        // wrote before posting and keeps alive until it reads `done` (see `Settle`). If the lead took an older
        // task at the same address back and posted a new one, `at` names the new one, which is what is read.
        unsafe { (*(*at).f)() };
        self.helped.fetch_add(1, Ordering::Relaxed);
        self.slot.store(done(), Ordering::Release);
        true
    }

    /// The helper core's loop: help until `stop` says so. `stop` is asked between pieces of work.
    pub fn serve(&self, mut stop: impl FnMut() -> bool) {
        while !stop() {
            if !self.help() {
                core::hint::spin_loop();
            }
        }
    }
}
