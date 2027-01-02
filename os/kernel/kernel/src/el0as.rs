// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0065 S0 — every resident EL0 server in its OWN address space.
//!
//! Finding (2026-11-15): the resident servers (el0-wifi, el0-hsh, el0-lansvc, el0-tlshost) were all mapped into the
//! ONE global EL0 page table, so each could read the others' pages — e.g. el0-lansvc (which parses hostile station
//! frames) could read el0-wifi's WPA keys or el0-tlshost's TLS session keys. Each server now gets a private
//! address space: its own L1 root (the kernel's mappings copied, global) with private user tables, tagged with its
//! own ASID; TTBR0 is switched to it for the length of each excursion and back to the kernel's after. The kernel
//! keeps reaching a server's memory through the physical frames (identity map), never through its EL0 VAs.
//!
//! `[P-el0-as]` checks the result with the MMU itself (`AT S1E0R`): every server's probe VA translates in its own
//! address space only — not in the kernel's, not in any other server's.

// The isolation check and the device grant are used by the Mission Control builds (mctls: el0-wifi, el0-tlshost,
// el0-hsh); the netsvc-only build has just el0-lansvc.
#![cfg_attr(not(feature = "mctls"), allow(dead_code))]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Map {
    /// EL0 read-only + executable (W^X), never EL1-executable.
    Code,
    /// EL0 read-write, non-executable.
    Data,
    /// EL0 read-only, non-executable.
    DataRo,
    /// A device-MMIO grant: Device-nGnRE, EL0 reads only, non-executable. Its writes are `SYS_DEV_WRITE` / `SYS_DEV_FILL`.
    Dev,
}

/// One server's private address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct El0As {
    pub root: usize,
    pub asid: u16,
}

impl El0As {
    /// A fresh address space (None when the frame pool is exhausted).
    pub fn new() -> Option<Self> {
        #[cfg(feature = "cm5")]
        let (root, asid) = arch_aarch64::mmu_cm5::new_addr_space();
        #[cfg(not(feature = "cm5"))]
        let (root, asid) = arch_aarch64::Mmu.new_addr_space();
        (root != 0).then_some(El0As { root, asid })
    }

    /// Map one page into THIS address space only (fail-closed: false when refused).
    pub fn map(&self, va: usize, pa: usize, k: Map) -> bool {
        #[cfg(feature = "cm5")]
        {
            use arch_aarch64::mmu_cm5 as m;
            match k {
                Map::Code => m::map_user_code_in(self.root, va, pa),
                Map::Data => m::map_user_data_in(self.root, va, pa),
                Map::DataRo => m::map_user_data_ro_in(self.root, va, pa),
                Map::Dev => m::map_user_device_ro_in(self.root, va, pa),
            }
        }
        #[cfg(not(feature = "cm5"))]
        {
            let m = arch_aarch64::Mmu;
            match k {
                Map::Code => m.map_user_code_in(self.root, va, pa),
                Map::Data => m.map_user_data_in(self.root, va, pa),
                Map::DataRo => m.map_user_data_ro_in(self.root, va, pa),
                Map::Dev => m.map_user_device_ro_in(self.root, va, pa),
            }
        }
    }

    pub fn ttbr0(&self) -> u64 {
        self.root as u64 | (self.asid as u64) << 48
    }
}

fn kernel_ttbr0() -> u64 {
    #[cfg(feature = "cm5")]
    {
        arch_aarch64::mmu_cm5::kernel_ttbr0()
    }
    #[cfg(not(feature = "cm5"))]
    {
        arch_aarch64::Mmu.kernel_ttbr0()
    }
}

fn set_ttbr0(v: u64) {
    #[cfg(feature = "cm5")]
    arch_aarch64::mmu_cm5::set_ttbr0_raw(v);
    #[cfg(not(feature = "cm5"))]
    arch_aarch64::Mmu.set_ttbr0_raw(v);
}

/// One bounded excursion into a server, run in that server's address space; the kernel's is restored after
/// (whatever the outcome: exit, fault or timeout all return here).
pub fn excursion(a: &El0As, entry: usize, sp: usize, budget_us: u64) -> crate::Excursion {
    set_ttbr0(a.ttbr0());
    let r = crate::excursion_bounded(entry, sp, budget_us);
    set_ttbr0(kernel_ttbr0());
    r
}

/// ADR 0072: the one FP/SIMD grantee's excursion, in its address space (`crate::excursion_fp`: registers restored,
/// FPEN open for the excursion only, saved and trapping again after, whatever the outcome).
#[cfg(feature = "fpgrant")]
pub fn excursion_fp(a: &El0As, entry: usize, sp: usize, budget_us: u64) -> crate::Excursion {
    set_ttbr0(a.ttbr0());
    let r = crate::excursion_fp(entry, sp, budget_us);
    set_ttbr0(kernel_ttbr0());
    r
}

// ---- [P-el0-as]: the isolation, checked with the MMU ----
const REG_MAX: usize = if cfg!(feature = "visitors") { 24 } else { 12 };
static mut REG: [Option<(&'static str, usize, El0As)>; REG_MAX] = [None; REG_MAX];

/// Record a loaded server (its name, a VA it has mapped, its address space) for the isolation check.
pub fn register(name: &'static str, probe_va: usize, a: El0As) {
    let reg = unsafe { &mut *core::ptr::addr_of_mut!(REG) }; #[cfg(feature = "kr3")] reg_seen();
    if let Some(slot) = reg.iter_mut().find(|s| s.is_none()) {
        *slot = Some((name, probe_va, a)); #[cfg(feature = "visitors")] return;
    } #[cfg(feature = "visitors")] arch_aarch64::_print(format_args!(" [P-el0-as] FAIL: no row for {}, so its isolation is not checked ({} is the most)\n", name, REG_MAX));
}

/// The physical page `va` translates to for an EL0 read under `ttbr0` (`AT S1E0R` → PAR_EL1), None when it does
/// not translate. The caller's TTBR0 is restored.
fn el0_pa(ttbr0: u64, va: usize) -> Option<u64> {
    let par: u64;
    unsafe {
        let old: u64;
        core::arch::asm!("mrs {}, ttbr0_el1", out(reg) old, options(nomem, nostack));
        core::arch::asm!("msr ttbr0_el1, {}", "isb", in(reg) ttbr0, options(nostack));
        core::arch::asm!("at s1e0r, {}", "isb", "mrs {}, par_el1", in(reg) va, out(reg) par, options(nostack));
        core::arch::asm!("msr ttbr0_el1, {}", "isb", in(reg) old, options(nostack));
    }
    (par & 1 == 0).then_some(par & 0x0000_FFFF_FFFF_F000)
}

/// The memory that the running excursion may read at `va` (its address space is in TTBR0 now). None = it may not, or a device is there:
/// the kernel does not read a device's registers for a program.
pub fn el0_reads(va: usize) -> Option<usize> {
    let par: u64;
    unsafe { core::arch::asm!("at s1e0r, {}", "isb", "mrs {}, par_el1", in(reg) va, out(reg) par, options(nostack)) };
    (par & 1 == 0 && par >> 60 != 0).then_some((par & 0x0000_FFFF_FFFF_F000) as usize | va & 0xFFF)
}

impl El0As {
    /// Whether the program in this address space could write at `va` itself.
    pub fn writes(&self, va: usize) -> bool {
        let par: u64;
        set_ttbr0(self.ttbr0());
        unsafe { core::arch::asm!("at s1e0w, {}", "isb", "mrs {}, par_el1", in(reg) va, out(reg) par, options(nostack)) };
        set_ttbr0(kernel_ttbr0());
        par & 1 == 0
    }
}

/// `[P-el0-as]`: each registered server's probe VA is readable in its own address space, and in no other (not
/// the kernel's, not another server's). Prints the result; returns pass.
pub fn report() -> bool {
    let reg = unsafe { &*core::ptr::addr_of!(REG) };
    let k = kernel_ttbr0();
    let mut n = 0;
    let mut own = true;
    let mut kernel_sees = 0;
    let mut cross = 0;
    // A leak = another address space reaching the SAME physical page. Several el0-wifi incarnations (the QEMU
    // selftests) share a VA window, each over its own frames: the same VA in another space is not a leak.
    for (name, va, a) in reg.iter().flatten() {
        n += 1;
        let Some(pa) = el0_pa(a.ttbr0(), *va) else {
            own = false;
            arch_aarch64::_print(format_args!("   [P-el0-as] {} is not mapped in its own address space\n", name));
            continue;
        };
        if el0_pa(k, *va).is_some() {
            kernel_sees += 1;
            arch_aarch64::_print(format_args!("   [P-el0-as] {} is mapped in the kernel's (global) EL0 table\n", name));
        }
        for (other, _, b) in reg.iter().flatten() {
            if b != a && el0_pa(b.ttbr0(), *va) == Some(pa) {
                cross += 1;
                arch_aarch64::_print(format_args!("   [P-el0-as] {} can read {}'s page {:#x}\n", other, name, pa));
            }
        }
    }
    let pass = n >= 2 && own && kernel_sees == 0 && cross == 0;
    arch_aarch64::_print(format_args!(
        " [P-el0-as] {} — ADR 0065 S0: {} resident EL0 servers each in their own address space (ASID): own page mapped={} in the kernel's EL0 table={} another server reaching the same page={}\n",
        if pass { "PASS" } else { "FAIL" }, n, own, kernel_sees, cross
    ));
    pass
}

/// ADR 0061 M3/D3 (bench `framefree`): is `root` a registered resident server's address space (its next excursion
/// would enter it)?
#[cfg(feature = "framefree")]
pub fn registered(root: usize) -> bool {
    let reg = unsafe { &*core::ptr::addr_of!(REG) };
    reg.iter().flatten().any(|(_, _, a)| a.root == root)
}

/// KR-3 (3), bench `kr3` (`[P-cond-sign]`): may any EL0 address space read a page of the kernel range `[lo, hi)`?
/// `AT S1E0R` on every page, under the kernel's own TTBR0 (its global table) and each registered server's, IRQs masked
/// (DAIF saved / restored) so the TTBR0 switch is never preempted. Positive controls: `AT S1E1R` on every page under
/// the same TTBR0 (the range IS mapped there, so an EL0 miss is a permission fact, not an unmapped VA), and every
/// registered server's own probe page translates for EL0 in its own space. `overflow`: `register` was asked for more
/// servers than the table holds (one the check could not name) — the gate fails closed on it. VA-level only: a walk
/// of every PA alias of the range, and the same check on metal, are pre-G46.
#[cfg(feature = "kr3")]
pub struct Reach {
    pub spaces: usize,
    pub el0_readable: usize,
    pub el1_mapped_all: bool,
    pub own_probe_live: bool,
    pub registered: usize,
    pub overflow: bool,
}
#[cfg(feature = "kr3")]
pub fn el0_reach(lo: usize, hi: usize) -> Reach {
    let daif: u64;
    unsafe {
        core::arch::asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack));
        core::arch::asm!("msr daifset, #2", options(nostack));
    }
    let reg = unsafe { &*core::ptr::addr_of!(REG) };
    let mut spaces = 1usize;
    let mut readable = 0usize;
    let mut el1_all = true;
    let mut live = true;
    let mut check = |ttbr0: u64| {
        let mut p = lo & !0xFFF;
        while p < hi {
            if el0_pa(ttbr0, p).is_some() {
                readable += 1;
            }
            el1_all &= el1_pa(ttbr0, p).is_some();
            p += 0x1000;
        }
    };
    check(kernel_ttbr0());
    for (_, va, a) in reg.iter().flatten() {
        spaces += 1;
        check(a.ttbr0());
        live &= el0_pa(a.ttbr0(), *va).is_some();
    }
    unsafe { core::arch::asm!("msr daif, {}", in(reg) daif, options(nostack)) };
    let seen = REG_SEEN.load(core::sync::atomic::Ordering::Relaxed);
    Reach { spaces, el0_readable: readable, el1_mapped_all: el1_all, own_probe_live: live && spaces >= 2, registered: seen, overflow: seen > REG_MAX }
}

/// The `AT S1E1R` twin of `el0_pa` (positive control: the kernel itself translates `va` under `ttbr0`).
#[cfg(feature = "kr3")]
fn el1_pa(ttbr0: u64, va: usize) -> Option<u64> {
    let par: u64;
    unsafe {
        let old: u64;
        core::arch::asm!("mrs {}, ttbr0_el1", out(reg) old, options(nomem, nostack));
        core::arch::asm!("msr ttbr0_el1, {}", "isb", in(reg) ttbr0, options(nostack));
        core::arch::asm!("at s1e1r, {}", "isb", "mrs {}, par_el1", in(reg) va, out(reg) par, options(nostack));
        core::arch::asm!("msr ttbr0_el1, {}", "isb", in(reg) old, options(nostack));
    }
    (par & 1 == 0).then_some(par & 0x0000_FFFF_FFFF_F000)
}

/// How many servers ever asked to be registered (more than `REG_MAX`: the check cannot name them all).
#[cfg(feature = "kr3")]
static REG_SEEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "kr3")]
fn reg_seen() {
    REG_SEEN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

#[cfg(feature = "programs")]
impl El0As {
    /// Take the address space down (ADR 0061 D3): its own tables and its ASID are free again. The pages mapped in it are
    /// the caller's to free after this. False: it is in use, nothing has changed.
    pub fn end(&self) -> bool {
        #[cfg(feature = "cm5")]
        return arch_aarch64::mmu_cm5::free_addr_space(self.root, self.asid);
        #[cfg(not(feature = "cm5"))]
        arch_aarch64::Mmu.free_addr_space(self.root, self.asid)
    }
}

/// Run `f` with `a` as the current address space (gate `[P-app-memory]`).
#[cfg(all(feature = "apps", not(feature = "cm5")))]
pub fn inside<R>(a: &El0As, f: impl FnOnce() -> R) -> R {
    set_ttbr0(a.ttbr0());
    let r = f();
    set_ttbr0(kernel_ttbr0());
    r
}
