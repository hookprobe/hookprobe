// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `Slot<T>`: an `Option<T>` for large statics whose empty state is all zero bytes.
//!
//! `static mut X: Option<Big> = None` is stored in the image when `None` is not the all-zero pattern (the usual case:
//! the tag or the niche is non-zero), so every such static costs its full size in `.data`. A `Slot` is empty when
//! zeroed, so the static lives in `.bss` and costs nothing in the image (the AP image has a hard size limit).

use core::mem::MaybeUninit;

#[allow(dead_code)]
pub struct Slot<T> {
    set: bool,
    v: MaybeUninit<T>,
}

// Which of these a build uses depends on its features (the statics are feature-gated).
#[allow(dead_code)]
impl<T> Slot<T> {
    pub const fn empty() -> Self {
        Slot { set: false, v: MaybeUninit::zeroed() }
    }
    pub fn is_some(&self) -> bool {
        self.set
    }
    pub fn as_ref(&self) -> Option<&T> {
        // SAFETY: `set` is true only after `put` wrote a value, and `clear` drops it before resetting the flag.
        if self.set { Some(unsafe { self.v.assume_init_ref() }) } else { None }
    }
    pub fn as_mut(&mut self) -> Option<&mut T> {
        // SAFETY: as in `as_ref`.
        if self.set { Some(unsafe { self.v.assume_init_mut() }) } else { None }
    }
    /// `= Some(v)`: the old value, if any, is dropped first.
    pub fn put(&mut self, v: T) {
        self.clear();
        self.v.write(v);
        self.set = true;
    }
    /// `= None`.
    pub fn clear(&mut self) {
        if self.set {
            self.set = false;
            // SAFETY: the flag was true, so the value is initialised; it is dropped exactly once.
            unsafe { self.v.assume_init_drop() };
        }
    }
}

/// How a `Late<T>` gets its first value.
#[allow(dead_code)]
pub trait LateInit {
    fn late() -> Self;
}

/// A large static with a non-zero initial value, built at first use instead of being stored in the image. It
/// dereferences to `T`, so the code that used the plain static does not change. Core 0 only, like the statics it
/// replaces.
#[allow(dead_code)]
pub struct Late<T> {
    set: core::cell::UnsafeCell<bool>,
    v: core::cell::UnsafeCell<MaybeUninit<T>>,
}

#[allow(dead_code)]
impl<T: LateInit> Late<T> {
    pub const fn new() -> Self {
        Late { set: core::cell::UnsafeCell::new(false), v: core::cell::UnsafeCell::new(MaybeUninit::zeroed()) }
    }
    #[inline(always)]
    fn ptr(&self) -> *mut T {
        // SAFETY: one core, no reentry before the first use completes (the first use is in boot, before the loops).
        unsafe {
            if !*self.set.get() {
                self.fill();
            }
        }
        self.v.get().cast()
    }
    #[cold]
    #[inline(never)]
    unsafe fn fill(&self) {
        self.v.get().cast::<T>().write(T::late());
        *self.set.get() = true;
    }
}
impl<T: LateInit> core::ops::Deref for Late<T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &T {
        // SAFETY: `ptr` has initialised the value.
        unsafe { &*self.ptr() }
    }
}
impl<T: LateInit> core::ops::DerefMut for Late<T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as in `deref`; `&mut self` gives exclusive access.
        unsafe { &mut *self.ptr() }
    }
}
impl LateInit for hal::policy::Policy {
    #[inline(never)]
    #[optimize(size)] fn late() -> Self {
        hal::policy::Policy::new()
    }
}
impl LateInit for arch_aarch64::ip6lan::V6Lan {
    #[inline(never)]
    fn late() -> Self {
        arch_aarch64::ip6lan::V6Lan::new()
    }
}
