// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Several cores on one job: slots through which the core that runs a job hands pieces of work to helper
//! cores, and takes a piece back if no helper has picked it up.
//!
//! The lead core calls [`Mate::join`] (two closures) or [`Mate::join3`] (three). It posts all but the first,
//! runs the first itself, then takes back and runs every piece nobody started, and waits for the pieces a
//! helper did start. A helper core calls [`Mate::serve`] (or [`Mate::help`] in a loop of its own). Either way
//! every closure has run exactly once when the call returns, so a job computes the same thing with two
//! helpers, with one, with none, and with helpers that come and go.
//!
//! Helpers are alike: none has an index, and any of them takes any posted piece. [`Mate::helpers`] says how
//! many are serving now, so that the lead can cut its work into as many pieces as there are cores.
//!
//! No allocation, no lock, no kernel call: two atomic words and two counters. Waiting is a spin
//! (`core::hint::spin_loop`); the pieces of work this is for are whole matrix products.
//!
//! Once a helper has started a piece, the lead waits for it without a bound of its own. A helper core that
//! dies inside a piece would leave the lead waiting; whoever knows that the core is gone (core 0) says so with
//! [`Mate::mark_lost`], and the lead then gives the piece up: the call returns with that piece unfinished and
//! [`Mate::lost`] true, and the lead's caller must discard everything the job computed. Without that word,
//! core 0 ends such a job by its deadline, as it does a job that hangs for any other reason.
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

/// A posted piece of work: one of the lead's closures, its lifetime erased. Lives in the lead's frame.
struct Task {
    f: *mut (dyn FnMut() + Send),
}

fn taken() -> *mut Task {
    core::ptr::without_provenance_mut(1)
}

fn done() -> *mut Task {
    core::ptr::without_provenance_mut(2)
}

/// Helpers a lead can use at once (the slots).
pub const MAX_HELPERS: usize = 2;

/// The slots. One lead at a time; any number of helpers, of which [`MAX_HELPERS`] can work at once.
///
/// **Layout promise (the kernel relies on it, `os/kernel/arch-aarch64/src/smp.rs`, `MATE_PAGE`):** memory that is
/// all zero and aligned for a pointer is a valid, empty `Mate`, equal to [`Mate::new`]; a `Mate` is 32 bytes;
/// the count of pieces helpers ran ([`Mate::helped`]) is the `u32` at offset 8, which the kernel reads for its
/// bench line (`smp::pair_helped`); the count of helpers serving is the `u32` at offset 12; the word that says
/// a helper core is gone ([`Mate::mark_lost`]) is the `u32` at offset 24. `tests/pair.rs` holds all of it.
#[repr(C)]
pub struct Mate {
    /// Null: empty. A `Task` address: posted. [`taken`]: a helper runs it. [`done`]: the helper finished it.
    slot0: AtomicPtr<Task>,
    /// Pieces helpers have run, for tests and reports.
    helped: AtomicU32,
    /// Helpers inside [`Mate::serve`] now.
    serving: AtomicU32,
    /// The second slot, as the first.
    slot1: AtomicPtr<Task>,
    /// Not 0: a helper core is gone and will not finish a piece it took ([`Mate::mark_lost`]). The `u32` at
    /// offset 24.
    lost: AtomicU32,
    /// Not 0: the most parts (cores, the lead included) a piece of work on a single column is cut into
    /// ([`Mate::set_lone_parts`]). 0: as many as there are cores serving. The `u32` at offset 28.
    lone_parts: AtomicU32,
}

const _: () = assert!(core::mem::size_of::<Mate>() == 32 && core::mem::align_of::<Mate>() <= 8);

impl core::fmt::Debug for Mate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mate").field("helped", &self.helped()).field("helpers", &self.helpers()).finish()
    }
}

impl Default for Mate {
    fn default() -> Self {
        Self::new()
    }
}

/// One posted task and what became of it. Settles the task when the lead's call leaves, also by a panic of an
/// earlier closure in a hosted test: the frame that owns the task must not end while a helper can still reach it.
struct Posted<'m> {
    slot: &'m AtomicPtr<Task>,
    /// The slots' word for a helper core that is gone.
    lost: &'m AtomicU32,
    /// The task while it is in the slot (posted or taken by a helper); null once settled or if never posted.
    task: *mut Task,
}

impl Posted<'_> {
    /// Take the task back if no helper has started it. True: the lead must run it (also when it was never
    /// posted). False: a helper has it, or it is already settled.
    fn take_back(&mut self, never_posted: bool) -> bool {
        if never_posted {
            return true;
        }
        if self.task.is_null() {
            return false;
        }
        if self.slot.compare_exchange(self.task, core::ptr::null_mut(), Ordering::AcqRel, Ordering::Acquire).is_ok() {
            self.task = core::ptr::null_mut();
            return true;
        }
        false
    }

    /// Wait until the helper that took the task has finished it, and clear the slot. If the slots are marked
    /// lost while the task is still unfinished, give it up: by [`Mate::mark_lost`]'s promise no core runs it
    /// any more, so the frame that owns it may end.
    fn wait(&mut self) {
        if self.task.is_null() {
            return;
        }
        while self.slot.load(Ordering::Acquire) != done() {
            // The slot is read again after the word: a piece finished just before the mark counts as done.
            if self.lost.load(Ordering::Acquire) != 0 && self.slot.load(Ordering::Acquire) != done() {
                break;
            }
            core::hint::spin_loop();
        }
        self.slot.store(core::ptr::null_mut(), Ordering::Release);
        self.task = core::ptr::null_mut();
    }
}

impl Drop for Posted<'_> {
    fn drop(&mut self) {
        // Only reached with a task still in the slot when the lead unwinds: nobody may run it afterwards.
        if !self.take_back(false) {
            self.wait();
        }
    }
}

/// A closure as a task, its lifetime erased.
///
/// # Safety
/// The returned task must not be run after `f`'s borrow ends, and must not be run by two cores at once.
unsafe fn task_of<'f>(f: &'f mut (dyn FnMut() + Send + 'f)) -> Task {
    let short: *mut (dyn FnMut() + Send + 'f) = f;
    // SAFETY: only the lifetime bound of the trait object changes; the caller keeps the use inside the borrow.
    Task { f: unsafe { core::mem::transmute::<*mut (dyn FnMut() + Send + 'f), *mut (dyn FnMut() + Send + 'static)>(short) } }
}

impl Mate {
    pub const fn new() -> Self {
        Self { slot0: AtomicPtr::new(core::ptr::null_mut()), helped: AtomicU32::new(0), serving: AtomicU32::new(0), slot1: AtomicPtr::new(core::ptr::null_mut()), lost: AtomicU32::new(0), lone_parts: AtomicU32::new(0) }
    }

    /// Pieces of work helpers have run since these slots were made.
    pub fn helped(&self) -> u32 {
        self.helped.load(Ordering::Relaxed)
    }

    /// Helpers serving now, at most [`MAX_HELPERS`]. A hint for how to cut the work: a helper may arrive or
    /// leave right after it is read, which changes the time and nothing else.
    pub fn helpers(&self) -> usize {
        (self.serving.load(Ordering::Relaxed) as usize).min(MAX_HELPERS)
    }

    /// [`Mate::helpers`] for a piece of work the caller is about to cut: for work on a single column (`lone`)
    /// at most what [`Mate::set_lone_parts`] allows. Where a pass over one column is bound by reading the
    /// weights and not by arithmetic, a third core costs more than it gives; a pass over many columns is not.
    pub fn helpers_for(&self, lone: bool) -> usize {
        let all = self.helpers();
        match self.lone_parts.load(Ordering::Relaxed) as usize {
            cap if lone && cap != 0 => all.min(cap - 1),
            _ => all,
        }
    }

    /// The lead, before a job: cut work on a single column into at most `parts` parts (1: the lead alone),
    /// or with 0 into as many as there are cores serving. It changes the time and nothing else.
    pub fn set_lone_parts(&self, parts: u32) {
        self.lone_parts.store(parts, Ordering::Relaxed);
    }

    /// Whether a helper core was reported gone ([`Mate::mark_lost`]) since the last [`Mate::begin`]. If so, a
    /// piece may have been given up unfinished: what the lead computed since then is not to be used.
    pub fn lost(&self) -> bool {
        self.lost.load(Ordering::Acquire) != 0
    }

    /// The lead, before a job: forget an earlier [`Mate::mark_lost`]. Call it only while no piece is posted.
    pub fn begin(&self) {
        self.lost.store(0, Ordering::Release);
    }

    /// Say that a helper core is gone: a lead waiting for a piece a helper took stops waiting for it, and
    /// [`Mate::lost`] is true until the lead's next [`Mate::begin`]. For the core that supervises the others
    /// (core 0); writing a non-zero `u32` at offset 24 is the same.
    ///
    /// # Safety
    /// From this call until the lead's current call into these slots has returned, no core runs a piece taken
    /// from them: the helper that is gone never resumes the piece it held, and every other helper has left
    /// [`Mate::serve`] (a helper that is still inside finishes its piece first; stop it and wait for
    /// [`Mate::helpers`] to drop before marking). A piece that ran after the mark would write through
    /// references whose owner may be gone.
    pub unsafe fn mark_lost(&self) {
        self.lost.store(1, Ordering::Release);
    }

    /// Post `task` in `slot`. If the slot is in use (a second lead), the task is not posted and the caller
    /// runs it itself: the bool says so.
    fn post<'m>(&'m self, slot: &'m AtomicPtr<Task>, task: *mut Task) -> (Posted<'m>, bool) {
        let posted = slot.compare_exchange(core::ptr::null_mut(), task, Ordering::AcqRel, Ordering::Acquire).is_ok();
        (Posted { slot, lost: &self.lost, task: if posted { task } else { core::ptr::null_mut() } }, !posted)
    }

    /// Run `a` and `b`, each exactly once; `b` on a helper core if one takes it while `a` runs.
    pub fn join<A: FnOnce(), B: FnMut() + Send>(&self, a: A, mut b: B) {
        // SAFETY: the task is run by a helper only between winning the slot and storing `done`, or by this
        // core after taking it back; `Posted` keeps this frame (and so `b`) alive until one of the two.
        let mut tb = unsafe { task_of(&mut b) };
        let (mut pb, never_b) = self.post(&self.slot0, &mut tb);
        a();
        if pb.take_back(never_b) {
            // SAFETY: never posted or taken back unstarted: no helper holds the pointer, and it is the only
            // way to `b` while the task lives.
            unsafe { (*tb.f)() };
        }
        pb.wait();
    }

    /// Run `a`, `b` and `c`, each exactly once; `b` and `c` on helper cores if helpers take them meanwhile.
    pub fn join3<A: FnOnce(), B: FnMut() + Send, C: FnMut() + Send>(&self, a: A, mut b: B, mut c: C) {
        // SAFETY: as in `join`, for each of the two tasks.
        let (mut tb, mut tc) = unsafe { (task_of(&mut b), task_of(&mut c)) };
        let (mut pb, never_b) = self.post(&self.slot0, &mut tb);
        let (mut pc, never_c) = self.post(&self.slot1, &mut tc);
        a();
        // The piece taken back first is run first; a helper may still take the other one meanwhile.
        if pc.take_back(never_c) {
            // SAFETY: as in `join`.
            unsafe { (*tc.f)() };
        }
        if pb.take_back(never_b) {
            // SAFETY: as in `join`.
            unsafe { (*tb.f)() };
        }
        pc.wait();
        pb.wait();
    }

    fn help_slot(&self, slot: &AtomicPtr<Task>) -> bool {
        let at = slot.load(Ordering::Acquire);
        if at.is_null() || at == taken() || at == done() {
            return false;
        }
        if slot.compare_exchange(at, taken(), Ordering::AcqRel, Ordering::Acquire).is_err() {
            return false;
        }
        // SAFETY: winning the exchange makes this core the only user of the task at `at`, which the lead
        // wrote before posting and keeps alive until it reads `done` (see `Posted`). If the lead took an older
        // task at the same address back and posted a new one, `at` names the new one, which is what is read.
        unsafe { (*(*at).f)() };
        self.helped.fetch_add(1, Ordering::Relaxed);
        slot.store(done(), Ordering::Release);
        true
    }

    /// Run one posted piece of work, if there is one. Returns whether one was run. For a helper core's loop.
    pub fn help(&self) -> bool {
        self.help_slot(&self.slot0) || self.help_slot(&self.slot1)
    }

    /// A helper core's loop: help until `stop` says so. `stop` is asked between pieces of work. While inside,
    /// this helper counts in [`Mate::helpers`].
    pub fn serve(&self, mut stop: impl FnMut() -> bool) {
        struct Serving<'m>(&'m AtomicU32);
        impl Drop for Serving<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        self.serving.fetch_add(1, Ordering::AcqRel);
        let _serving = Serving(&self.serving);
        while !stop() {
            if !self.help() {
                core::hint::spin_loop();
            }
        }
    }
}
