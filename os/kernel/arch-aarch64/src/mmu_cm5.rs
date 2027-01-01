// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P7a — stage-1 MMU on real BCM2712 silicon (identity map, 40-bit PA space).
//!
//! The CM5 addresses peripherals above 32 bits: the RP1 window (incl. the
//! console UART) is at 0x1C_0000_0000 and the SoC blocks at 0x10_xx_xxxx_xxxx.
//! So the boot map must cover a 39-bit VA space (512 GiB) with 1 GiB L1 blocks:
//!   GB 0..3     Normal cacheable  — kernel @0x1000000, stack, BootInfo, RAM
//!   GB 4..511   Device-nGnRnE     — SoC (GB 64/65) + RP1 (GB 112) peripherals
//! The map is identity (VA==PA), so enabling translation is seamless and the
//! console keeps working. One extra block (GB `ALIAS_GB`) aliases physical GB0
//! as Normal memory, READ-ONLY and never executable, giving a VA!=PA read-back that
//! proves the walk is live. A second one (GB `NC_ALIAS_GB`) holds only the NICs' DMA
//! pages. Neither is a writable path to kernel code or constants.

use core::ptr::addr_of_mut;

#[path = "cm5map.rs"]
pub mod cm5map;

const VALID: u64 = 1 << 0;
const BLOCK: u64 = 0b01; // L1/L2 block descriptor (bits[1:0] = 01)
const TABLE: u64 = 0b11; // L1/L2 table pointer (VALID | bit1)
const PAGE: u64 = 0b11; // L3 page descriptor (VALID | bit1)
const AF: u64 = 1 << 10; // access flag (fault if 0)
const SH_IS: u64 = 0b11 << 8; // inner shareable (normal memory)
const AP_RW_EL1: u64 = 0b00 << 6; // EL1 read/write
const AP_RW_EL0: u64 = 0b01 << 6; // EL0+EL1 read/write
const AP_RO_EL1: u64 = 0b10 << 6; // EL1 read-only (+ executable when !PXN)
const AP_RO_EL0: u64 = 0b11 << 6; // EL0+EL1 read-only (+ EL0-executable when !UXN)
const PXN: u64 = 1 << 53; // privileged execute-never
const UXN: u64 = 1 << 54; // unprivileged execute-never
const NG: u64 = 1 << 11; // non-global — the entry is tagged by the current ASID
const ATTR_DEVICE: u64 = 0 << 2; // MAIR index 0 = Device-nGnRnE
const ATTR_NORMAL: u64 = 1 << 2; // MAIR index 1 = Normal WB cacheable
const ATTR_NC: u64 = 2 << 2; // MAIR index 2 = Normal Non-Cacheable

const GB: u64 = 1 << 30;
const M2: u64 = 2 << 20; // 2 MiB (L2 block size)
const NORMAL_GBS: u64 = 4; // GB 0..3 = RAM
/// Unused VA (GB 256 = 256 GiB) aliased onto physical GB0 for the VA!=PA proof: read-only, never executable at any EL.
pub const ALIAS_GB: u64 = 256;
pub const ALIAS_VA: usize = (ALIAS_GB * GB) as usize;
/// GB 257 maps the NICs' DMA statics (`gem` / `rtl8111` `dma_regions`), and nothing else of
/// physical GB0, as Normal **Non-Cacheable** at `NC_ALIAS_VA + pa` — a coherent-DMA
/// window for the descriptor rings (matching Linux's dma_alloc_coherent). An access
/// through it to any other physical page faults.
/// Descriptor bytes are accessed ONLY through this alias so the CPU never caches
/// them; the GEM's status writeback is then always visible (no clean-clobber).
pub const NC_ALIAS_GB: u64 = 257;
pub const NC_ALIAS_VA: usize = (NC_ALIAS_GB * GB) as usize;

#[repr(align(4096))]
struct Table([u64; 512]);
static mut L1: Table = Table([0; 512]);
/// C2b (bench): GB1..GB3 (the model windows' GBs; KR-6's second window reaches into GB3) as L2 tables of 2 MiB blocks
/// with the same attributes the 1 GiB blocks had, so a published window can be made read-only for core 0 too.
#[cfg(feature = "c2b")]
static mut L2_MODEL: [Table; 3] = [const { Table([0; 512]) }; 3];
/// The address the C2b gate's single probe store may fault on (0 = no probe armed). Read by `sync_cur_c2b`.
#[cfg(feature = "c2b")]
#[no_mangle]
pub static mut MODEL_RO_PROBE_FAR: u64 = 0;
#[cfg(feature = "c2b")]
extern "C" {
    fn __model_ro_probe(addr: u64, val: u64) -> u64;
}
/// C2b: the GBs that are split (the model window must lie inside them).
#[cfg(feature = "c2b")]
const MODEL_GBS: core::ops::Range<u64> = 1..4;

/// C2b: make `[pa, pa + len)` (2 MiB-aligned, inside GB1..3) read-only (`ro`) or read-write again for core 0, then
/// invalidate those VAs on every core (TLBI VAAE1IS) and synchronise. A permission-only change of a valid block needs
/// no break-before-make. The caller issues it after its last write (publish) or after unpublishing (re-admission).
#[cfg(feature = "c2b")]
pub fn set_model_ro(pa: u64, len: u64, ro: bool) -> bool {
    let end = match pa.checked_add(len) {
        Some(e) => e,
        None => return false,
    };
    if pa % M2 != 0 || len == 0 || len % M2 != 0 || pa < MODEL_GBS.start * GB || end > MODEL_GBS.end * GB {
        return false;
    }
    unsafe { core::arch::asm!("dsb ish", options(nostack)) }; // every prior write to the window is complete
    let mut va = pa;
    while va < end {
        let gb = (va / GB - MODEL_GBS.start) as usize;
        let l2 = unsafe { addr_of_mut!(L2_MODEL[gb].0) } as *mut u64;
        let i2 = ((va >> 21) & 0x1FF) as usize;
        let desc = normal_rw_block(va) | if ro { AP_RO_EL1 } else { AP_RW_EL1 };
        unsafe { core::ptr::write_volatile(l2.add(i2), desc) };
        va += M2;
    }
    unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
    let mut va = pa;
    while va < end {
        unsafe { core::arch::asm!("tlbi vaae1is, {}", in(reg) va >> 12, options(nostack)) };
        va += M2;
    }
    unsafe { core::arch::asm!("dsb ish", "isb", options(nostack)) };
    true
}

/// C2b gate: one core-0 store of `val` to `addr` with the scoped fixup armed for exactly that address. Returns true if
/// the store faulted (permission) and was skipped; false if it was performed.
#[cfg(feature = "c2b")]
pub fn model_ro_probe(addr: u64, val: u64) -> bool {
    unsafe {
        core::ptr::write_volatile(addr_of_mut!(MODEL_RO_PROBE_FAR), addr);
        core::arch::asm!("dsb ish", "isb", options(nostack));
        let r = __model_ro_probe(addr, val);
        core::ptr::write_volatile(addr_of_mut!(MODEL_RO_PROBE_FAR), 0);
        core::arch::asm!("dsb ish", "isb", options(nostack));
        r == 1
    }
}
// P7b W^X: GB0 is split into an L2 table of 2 MiB RW+PXN blocks, except the
// blocks the kernel's .text occupies, which use L3 tables (per-page: .text RO+X,
// rest RW+PXN).
static mut L2_GB0: Table = Table([0; 512]);
// P-wx multi-block W^X (mirrors mmu.rs::build_wx_ram_range on the QEMU backend):
// the kernel's `.text` may span MORE than one 2 MiB block — real RP1/RTL/CYW43
// drivers + a bigger detection catalogue + a wasmi Wasm host all push it past
// 2 MiB. Each 2 MiB block overlapping [__text_start,__text_end) gets its OWN L3
// table from this pool so every code page is RO+X; a single L3 table could only
// cover the FIRST 2 MiB, spilling later code into a PXN block -> instruction
// abort at first fetch (the metal ceiling this fix removes). 8 tables = up to
// 16 MiB of .text (generous headroom; 32 KiB of static BSS).
const KERN_L3_POOL: usize = 8;
static mut L3_KERN: [Table; KERN_L3_POOL] = [const { Table([0; 512]) }; KERN_L3_POOL];

// The Non-Cacheable DMA window (GB257): one L3 per 2 MiB block a DMA region touches. At most NC_REGIONS regions, each
// of at most 2 MiB (checked where they are declared), so each touches at most two blocks and the pool cannot run out.
const NC_REGIONS: usize = 6;
const NC_L3_POOL: usize = 2 * NC_REGIONS;
static mut L2_NC: Table = Table([0; 512]);
static mut L3_NC: [Table; NC_L3_POOL] = [const { Table([0; 512]) }; NC_L3_POOL];

// P7c step 3b — EL0 user window at GB5 (0x1_4000_0000), an unused-on-CM5 GB. Its
// first 2 MiB block is L3-mapped so an isolated EL0 driver gets code/stack/device
// pages there. L2_USER[0] -> L3_USER; the driver's pages fill L3_USER slots.
pub const USER_GB: u64 = 5;
pub const USER_VA_BASE: usize = (USER_GB * GB) as usize; // 0x1_4000_0000
static mut L2_USER: Table = Table([0; 512]);
static mut L3_USER: Table = Table([0; 512]);
/// The window's SECOND 2 MiB block (ADR 0050 D4 step 2: a third EL0 server — `el0-lansvc` — next to the Wasm and TLS
/// hosts, which fill the first block). Global (single-AS) grants only; per-ASID spaces keep the 2 MiB window.
static mut L3_USER2: Table = Table([0; 512]);
/// Size of the global EL0 grant window (two L3-mapped 2 MiB blocks).
pub const USER_WINDOW: usize = 2 * M2 as usize;
/// Size of each private (per-server) address space's window: the global window's two blocks, plus (bench `httplens`
/// only) a third, private block for el0-httplens (the two shared blocks are full). The global window never grows.
#[cfg(not(any(feature = "httplens", feature = "storwin", feature = "graphwin")))]
pub const AS_WINDOW: usize = USER_WINDOW;
#[cfg(all(feature = "httplens", not(feature = "storwin"), not(feature = "graphwin")))]
pub const AS_WINDOW: usize = 3 * M2 as usize;
/// Bench `storwin` (the storage service on the CM5): a fourth private block, 0x1_4060_0000, for el0-stor. The third
/// block is mapped only with `httplens`; without it its L2 entry stays empty and no page can be granted there.
#[cfg(all(feature = "storwin", not(feature = "graphwin")))]
pub const AS_WINDOW: usize = 4 * M2 as usize; /* bench `graphwin` (ADR 0089 D4): a fifth private block, 0x1_4080_0000, for el0-graph */ #[cfg(feature = "graphwin")] pub const AS_WINDOW: usize = 5 * M2 as usize;

// P8 — JIT code window at GB6 (0x1_8000_0000), an unused-on-CM5 GB. Its first
// 2 MiB block is L3-mapped so the BPF JIT can install EL1 RO+X code pages on
// metal — so the detection datapath runs NATIVE code, not just the interpreter.
pub const JITCODE_GB: u64 = 6;
pub const JITCODE_VA_BASE: usize = (JITCODE_GB * GB) as usize; // 0x1_8000_0000
static mut L2_JIT: Table = Table([0; 512]);
static mut L3_JIT: Table = Table([0; 512]);

// B-9 close (JIT half): a dedicated, L3-mapped 2 MiB block in GB0 for JIT code
// FRAMES. Because it's per-page (not a 2 MiB block), each JIT page's writable
// identity alias can be SEALED read-only after the code is emitted — so no
// writable alias of executable code survives (full W^X). 896 MiB, its own block.
const JITPOOL_BASE: u64 = 0x3800_0000;
const JITPOOL_BLK: usize = (JITPOOL_BASE / M2) as usize; // GB0 2 MiB block index (448)
static mut L3_JITPOOL: Table = Table([0; 512]);
// EL0 driver code + stack live in these Normal-RAM frames (also visible via the
// GB0 identity map as RW+PXN — same cacheable type, so no attribute mismatch).
#[repr(align(4096))]
struct Page([u8; 4096]);
static mut EL0_CODE: Page = Page([0; 4096]);
static mut EL0_STACK: Page = Page([0; 4096]);

/// Physical address of the EL0 driver code frame (kernel copies the stub here).
pub fn el0_code_pa() -> usize {
    addr_of_mut!(EL0_CODE) as usize
}
/// Physical address of the EL0 driver stack frame.
pub fn el0_stack_pa() -> usize {
    addr_of_mut!(EL0_STACK) as usize
}

#[inline]
fn user_page(pa: u64, ap: u64, attr: u64, xn: u64) -> u64 {
    pa | AF | SH_IS | ap | attr | PAGE | xn
}
/// L3 index of a VA within the GB5 user window's first 2 MiB block.
#[inline]
fn user_l3_idx(va: usize) -> usize {
    (va >> 12) & 0x1FF
}
/// Map an EL0 RO+X code page at `va` (in the GB5 user window) → phys `pa`.
pub fn map_user_code(va: usize, pa: usize) {
    write_user_l3(va, user_page(pa as u64, AP_RO_EL0, ATTR_NORMAL, PXN)); // EL0 exec, EL1 non-exec
}
/// Map an EL0 RW data/stack page. Returns whether the grant was installed (false
/// if `va` fell outside the GB5 user window — fail-closed, same as write_user_l3).
pub fn map_user_data(va: usize, pa: usize) -> bool {
    if !user_va_ok_global(va) {
        return false;
    }
    write_user_l3(va, user_page(pa as u64, AP_RW_EL0, ATTR_NORMAL, PXN | UXN));
    true
}
/// CORE-1 — map an EL0 READ-ONLY data page (AP read-only): the attribute a Frame
/// cap lacking the `W` right maps to. Returns false if `va` is out of the window.
pub fn map_user_data_ro(va: usize, pa: usize) -> bool {
    if !user_va_ok_global(va) {
        return false;
    }
    write_user_l3(va, user_page(pa as u64, AP_RO_EL0, ATTR_NORMAL, PXN | UXN));
    true
}
/// CORE-1 — invalidate the EL0 mapping at `va` in the single-AS GB5 user table (+
/// tlbi), the primitive `caps::revoke` uses to sever a Frame cap's authority.
/// write_user_l3(0) fail-closes on an out-of-window `va`. Returns true if in-window.
pub fn unmap_user(va: usize) -> bool {
    if !user_va_ok_global(va) {
        return false;
    }
    write_user_l3(va, 0); // invalid descriptor — EL0 access now faults
    true
}
/// CORE-1 — invalidate the EL0 mapping at `va` in a SPECIFIC address space's private
/// GB5 user table (the per-ASID revoke-unmap primitive). Mirrors `map_user_in`.
pub fn unmap_user_in(l1_root: usize, va: usize) -> bool {
    map_user_in(l1_root, va, 0)
}
/// Map an EL0 device-MMIO window (a driver's capability to touch one device).
pub fn map_user_device(va: usize, pa: usize) {
    write_user_l3(va, user_page(pa as u64, AP_RW_EL0, ATTR_DEVICE, PXN | UXN));
}
/// Map an EL0 Normal-Non-Cacheable window (a driver's coherent view of the DMA
/// descriptor ring — EL0 can't do cache maintenance, so NC keeps it coherent).
pub fn map_user_nc(va: usize, pa: usize) {
    write_user_l3(va, user_page(pa as u64, AP_RW_EL0, ATTR_NC, PXN | UXN));
}
/// AUDIT L-14: is `va` actually inside the GB5 EL0 grant window, and page-aligned?
///
/// `user_l3_idx` is `(va >> 12) & 0x1FF` with no range check, so passing any other
/// VA silently installs the mapping at an unrelated L3 slot — i.e. the grant appears
/// at a VA the caller never intended, while the intended VA stays unmapped. Every
/// current caller uses `USER_VA_BASE + n*0x1000`, so this is latent today; it stops
/// being latent the moment range-mappers are added.
#[inline]
fn user_va_ok(va: usize) -> bool {
    // ADR 0065 S0: a per-AS space covers the same two 2 MiB blocks as the global window (each block its own private
    // L3); metal 2026-11-15: el0-lansvc (0x1_4020_0000) and el0-wifi (0x1_4034_0000) sit in the second block, and a
    // first-block-only check refused their every page ("map image page refused").
    va >= USER_VA_BASE && va < USER_VA_BASE + AS_WINDOW && (va & 0xFFF) == 0
}
/// The global (single-AS) window: both 2 MiB blocks.
#[inline]
fn user_va_ok_global(va: usize) -> bool {
    va >= USER_VA_BASE && va < USER_VA_BASE + USER_WINDOW && (va & 0xFFF) == 0
}
fn write_user_l3(va: usize, desc: u64) {
    if !user_va_ok_global(va) {
        // Fail closed: refuse to install a grant at an aliased slot.
        return;
    }
    let l3 = if va - USER_VA_BASE < M2 as usize { addr_of_mut!(L3_USER) as *mut u64 } else { addr_of_mut!(L3_USER2) as *mut u64 };
    unsafe {
        core::ptr::write_volatile(l3.add(user_l3_idx(va)), desc);
        core::arch::asm!("dsb ish");
        core::arch::asm!("tlbi vaae1is, {}", in(reg) (va >> 12) as u64);
        core::arch::asm!("dsb ish");
        core::arch::asm!("isb");
    }
}

#[inline]
fn normal_ro_block(pa: u64) -> u64 {
    // The VA!=PA proof's alias: read-only and never executable, at EL1 and EL0.
    pa | AF | SH_IS | AP_RO_EL1 | ATTR_NORMAL | BLOCK | VALID | PXN | UXN
}
#[inline]
fn normal_rw_block(pa: u64) -> u64 {
    // Data RAM: Normal RW + non-executable (PXN|UXN) — W^X for everything but .text.
    pa | AF | SH_IS | AP_RW_EL1 | ATTR_NORMAL | BLOCK | VALID | PXN | UXN
}
#[inline]
fn data_page(pa: u64) -> u64 {
    // Data/stack: Normal RW + non-executable. L3 page.
    pa | AF | SH_IS | AP_RW_EL1 | ATTR_NORMAL | PAGE | PXN | UXN
}
#[inline]
fn device_block(pa: u64) -> u64 {
    // MMIO is never executable (PXN|UXN).
    pa | AF | AP_RW_EL1 | ATTR_DEVICE | BLOCK | VALID | PXN | UXN
}

/// Build the Non-Cacheable window (GB257): exactly the pages of the NICs' DMA statics. Runs before the MMU turns on.
fn build_nc_window() {
    let none = cm5map::Region { pa: 0, len: 0 };
    let mut regions = [none; NC_REGIONS];
    let (g, r) = (crate::gem::dma_regions(), crate::rtl8111::dma_regions());
    const _: () = assert!(crate::gem::DMA_REGIONS + crate::rtl8111::DMA_REGIONS <= NC_REGIONS);
    regions[..g.len()].copy_from_slice(&g);
    regions[g.len()..g.len() + r.len()].copy_from_slice(&r);
    let l2 = addr_of_mut!(L2_NC) as *mut u64;
    let mut used = 0;
    for reg in regions.iter().filter(|r| r.len != 0) {
        for b in (reg.pa / M2)..=((reg.pa + reg.len - 1) / M2) {
            unsafe {
                if b < 512 && core::ptr::read_volatile(l2.add(b as usize)) & VALID != 0 {
                    continue; // already filled for a neighbouring region
                }
                // fail closed like the .text pool: a NIC without its DMA mapping would fault later, in its driver
                if b >= 512 || used >= NC_L3_POOL {
                    loop {
                        core::arch::asm!("wfe")
                    }
                }
                let l3 = addr_of_mut!(L3_NC[used]) as *mut u64;
                used += 1;
                for p in 0..512u64 {
                    core::ptr::write_volatile(l3.add(p as usize), cm5map::nc_leaf(b * M2 + p * 0x1000, &regions));
                }
                core::ptr::write_volatile(l2.add(b as usize), (l3 as u64) | TABLE);
            }
        }
    }
    unsafe { core::ptr::write_volatile((addr_of_mut!(L1) as *mut u64).add(NC_ALIAS_GB as usize), (l2 as u64) | TABLE) };
}

/// P7b / P-wx — build GB0 as a W^X map: L2 of 2 MiB RW+PXN blocks, with EVERY
/// 2 MiB block the kernel `.text` and `.rodata` occupy expanded into its OWN L3 table
/// (per-page: `.text` RO+X, `.rodata` RO+NX, everything else in the block RW+NX). Writes L1[0].
/// Generalized from a single kernel block to the full `[__text_start,__text_end)`
/// span so `.text` growth past 2 MiB no longer spills code into a PXN block.
/// `__text_end` is `ALIGN(4096)` (and `__text_start` is 2 MiB-aligned at 0x200000)
/// in linker-cm5.ld, so the code/data split lands on a page boundary — W^X is
/// strict at PAGE granularity: no page is ever both writable and executable.
fn build_wx_gb0() {
    extern "C" {
        static __text_start: u8;
        static __text_end: u8;
        static __rodata_end: u8;
    }
    let ts = unsafe { core::ptr::addr_of!(__text_start) as u64 };
    let te = unsafe { core::ptr::addr_of!(__text_end) as u64 };
    let re = unsafe { core::ptr::addr_of!(__rodata_end) as u64 };
    let img = cm5map::Image { ts, te, re };
    let l2 = addr_of_mut!(L2_GB0) as *mut u64;
    let l3j = addr_of_mut!(L3_JITPOOL) as *mut u64;
    // GB0 base = 0. Which 2 MiB blocks does [ts,re) overlap? (re >= te > ts always.)
    let first_blk = (ts / M2) as usize;
    let last_blk = ((re - 1) / M2) as usize; // inclusive
    let n_text = last_blk - first_blk + 1;
    // Fail-closed: if `.text` + `.rodata` outgrow the L3 pool we must NOT under-map it (that
    // would silently drop code pages -> instruction abort). No console exists yet,
    // so spin so the failure is unmistakable (the board never boots) rather than
    // booting with a broken W^X map. Bump KERN_L3_POOL if this ever trips.
    if n_text > KERN_L3_POOL {
        loop {
            unsafe { core::arch::asm!("wfe") }
        }
    }
    unsafe {
        // One L3 table per text-spanning block: per-page RO+X code / RO+NX constants / RW+PXN data.
        for k in 0..n_text {
            let blk_base = (first_blk + k) as u64 * M2;
            let l3 = addr_of_mut!(L3_KERN[k]) as *mut u64;
            for p in 0..512u64 {
                let pa = blk_base + p * 0x1000;
                core::ptr::write_volatile(l3.add(p as usize), cm5map::image_leaf(pa, img));
            }
        }
        // L3 for the JIT-pool block: RW+PXN data pages (emit here, then seal RO).
        for p in 0..512u64 {
            core::ptr::write_volatile(l3j.add(p as usize), data_page(JITPOOL_BASE + p * 0x1000));
        }
        // L2: 2 MiB RW+PXN blocks, except the .text blocks + JIT-pool block -> L3.
        for b in 0..512u64 {
            let bi = b as usize;
            let desc = if bi >= first_blk && bi <= last_blk {
                (addr_of_mut!(L3_KERN[bi - first_blk]) as u64) | TABLE
            } else if bi == JITPOOL_BLK {
                (l3j as u64) | TABLE
            } else if b * M2 == crate::bootstack::guard().0 as u64 {
                // the gap under the boot stack: not mapped, on purpose, but for the stack of the crash report
                crate::bootstack::gap_table(|pa| data_page(pa as u64)) | TABLE
            } else {
                normal_rw_block(b * M2)
            };
            core::ptr::write_volatile(l2.add(bi), desc);
        }
        // Install GB0 = the L2 table.
        core::ptr::write_volatile(addr_of_mut!(L1) as *mut u64, (l2 as u64) | TABLE);
    }
}

/// Read back the effective descriptor for a VA (L2 block or L3 page) — W^X proof.
pub fn page_desc(va: usize) -> u64 {
    let i1 = (va >> 30) & 0x1FF;
    let i2 = (va >> 21) & 0x1FF;
    let i3 = (va >> 12) & 0x1FF;
    let l1 = addr_of_mut!(L1) as *const u64;
    let e1 = unsafe { core::ptr::read_volatile(l1.add(i1)) };
    if e1 & VALID == 0 {
        return 0;
    }
    if e1 & 0b10 == 0 {
        return e1; // 1 GiB block
    }
    let l2 = (e1 & 0xFFFF_FFFF_F000) as *const u64;
    let e2 = unsafe { core::ptr::read_volatile(l2.add(i2)) };
    if e2 & VALID == 0 || e2 & 0b10 == 0 {
        return e2; // invalid or 2 MiB block
    }
    let l3 = (e2 & 0xFFFF_FFFF_F000) as *const u64;
    unsafe { core::ptr::read_volatile(l3.add(i3)) }
}

/// Walk every table of the kernel's live map and return the first VA whose leaf some exception level may both write and
/// execute (`cm5map::leaf_wx`), or None. The aliases and the user / JIT windows are walked like everything else.
pub fn wx_audit() -> Option<usize> {
    for i1 in 0..512usize {
        let e1 = page_desc_at(addr_of_mut!(L1) as usize, i1);
        if e1 & 0b11 != TABLE {
            if cm5map::leaf_wx(e1) {
                return Some(i1 << 30);
            }
            continue;
        }
        for i2 in 0..512usize {
            let e2 = page_desc_at((e1 & 0xFFFF_FFFF_F000) as usize, i2);
            if e2 & 0b11 != TABLE {
                if cm5map::leaf_wx(e2) {
                    return Some(i1 << 30 | i2 << 21);
                }
                continue;
            }
            for i3 in 0..512usize {
                if cm5map::leaf_wx(page_desc_at((e2 & 0xFFFF_FFFF_F000) as usize, i3)) {
                    return Some(i1 << 30 | i2 << 21 | i3 << 12);
                }
            }
        }
    }
    None
}
fn page_desc_at(table: usize, i: usize) -> u64 {
    unsafe { core::ptr::read_volatile((table as *const u64).add(i)) }
}

/// Build the identity table, program MAIR/TCR/TTBR0, and enable the MMU +
/// caches. Returns with translation live and the (identity-mapped) console
/// still reachable.
pub fn enable_identity() {
    crate::timer::cntkctl_init(); // the earliest point every CM5 boot passes on core 0, before any EL0 code
    let l1 = addr_of_mut!(L1) as *mut u64;
    unsafe {
        // GB1..3 = Normal RW + non-exec (data RAM); GB4..511 = Device. GB0 is
        // built separately with W^X below (start the loop at 1).
        for i in 1..512u64 {
            let pa = i * GB;
            let desc = if i < NORMAL_GBS { normal_rw_block(pa) } else { device_block(pa) };
            core::ptr::write_volatile(l1.add(i as usize), desc);
        }
        // C2b (bench): GB1..3 through 2 MiB blocks with the same attributes (before the MMU turns on: no BBM).
        #[cfg(feature = "c2b")]
        for gb in MODEL_GBS {
            let l2 = addr_of_mut!(L2_MODEL[(gb - MODEL_GBS.start) as usize].0) as *mut u64;
            for i in 0..512u64 {
                core::ptr::write_volatile(l2.add(i as usize), normal_rw_block(gb * GB + i * M2));
            }
            core::ptr::write_volatile(l1.add(gb as usize), (l2 as u64) | TABLE);
        }
        // Alias GB256 -> physical GB0, read-only and execute-never at every EL (VA!=PA proof). WXN alone would not
        // do: it says nothing about EL0 executing a page only EL1 may write, and every address space copies this entry.
        core::ptr::write_volatile(l1.add(ALIAS_GB as usize), normal_ro_block(0));
        // GB5 = the EL0 user window: L1[5] -> L2_USER -> L3_USER (both empty now;
        // an EL0 driver's pages are filled into L3_USER at run time). Overwrites
        // the (unused) GB5 device block before the MMU turns on — no BBM needed.
        let l2u = addr_of_mut!(L2_USER) as *mut u64;
        let l3u = addr_of_mut!(L3_USER) as *mut u64;
        core::ptr::write_volatile(l2u.add(0), (l3u as u64) | TABLE);
        core::ptr::write_volatile(l2u.add(1), (addr_of_mut!(L3_USER2) as u64) | TABLE);
        core::ptr::write_volatile(l1.add(USER_GB as usize), (l2u as u64) | TABLE);
        // GB6 = the JIT code window: L1[6] -> L2_JIT -> L3_JIT (empty now; the JIT
        // fills L3_JIT slots at run time). Overwrites the unused GB6 device block.
        let l2j = addr_of_mut!(L2_JIT) as *mut u64;
        let l3j = addr_of_mut!(L3_JIT) as *mut u64;
        core::ptr::write_volatile(l2j.add(0), (l3j as u64) | TABLE);
        core::ptr::write_volatile(l1.add(JITCODE_GB as usize), (l2j as u64) | TABLE);
    }
    build_nc_window(); // GB257 = the NICs' DMA pages, Non-Cacheable, and nothing else
    build_wx_gb0(); // GB0 = W^X map (kernel .text RO+X, .rodata RO+NX, rest RW+NX); writes L1[0]

    // MAIR: attr0 = Device-nGnRnE (0x00), attr1 = Normal WB RW-alloc (0xFF),
    // attr2 = Normal Non-Cacheable (0x44).
    let mair: u64 = (0x44 << 16) | (0xFF << 8) | 0x00;

    // TCR_EL1: T0SZ=25 (39-bit VA), 4 KiB granule, inner-shareable WB walks,
    // TTBR1 disabled, IPS=40-bit PA.
    let t0sz: u64 = 25;
    let irgn0: u64 = 0b01 << 8; // WB WA
    let orgn0: u64 = 0b01 << 10; // WB WA
    let sh0: u64 = 0b11 << 12; // inner shareable
    let tg0: u64 = 0b00 << 14; // 4 KiB
    let epd1: u64 = 1 << 23; // no TTBR1 walks
    let ips: u64 = 0b010 << 32; // 40-bit physical address size
    // P7c-4c: AS=1 (16-bit ASIDs) so TTBR0[63:48] selects the address space and a
    // context switch between per-driver ASIDs needs NO TLB flush (non-global user
    // entries are ASID-tagged). Kernel/device blocks are global (nG=0) — shared.
    let asbit: u64 = 1 << 36;
    let tcr = t0sz | irgn0 | orgn0 | sh0 | tg0 | epd1 | ips | asbit;

    unsafe {
        core::arch::asm!(
            "msr mair_el1, {mair}",
            "msr tcr_el1,  {tcr}",
            "msr ttbr0_el1, {ttbr}",
            "dsb ish",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            // Turn on MMU (M), data cache (C), instruction cache (I).
            "mrs {tmp}, sctlr_el1",
            "orr {tmp}, {tmp}, #(1 << 0)",   // M
            "orr {tmp}, {tmp}, #(1 << 2)",   // C
            "orr {tmp}, {tmp}, #(1 << 12)",  // I
            "orr {tmp}, {tmp}, #(1 << 19)",  // WXN — writable => execute-never (W^X)
            "msr sctlr_el1, {tmp}",
            "isb",
            mair = in(reg) mair,
            tcr = in(reg) tcr,
            ttbr = in(reg) l1 as u64,
            tmp = out(reg) _,
        );
        // ADR 0072 rule 7: alignment checking off, explicitly (an FP grantee's NEON loads). HBoot leaves A = 0 (R0
        // read 0x30d00800); this makes it a property of the kernel, not of the boot path.
        #[cfg(feature = "fpgrant")]
        core::arch::asm!("mrs {t}, sctlr_el1", "bic {t}, {t}, #(1 << 1)", "msr sctlr_el1, {t}", "isb", t = out(reg) _, options(nostack));
    }
}

/// True if stage-1 translation (SCTLR_EL1.M) is enabled.
pub fn enabled() -> bool {
    let sctlr: u64;
    unsafe { core::arch::asm!("mrs {}, sctlr_el1", out(reg) sctlr) };
    sctlr & 1 != 0
}

// ===========================================================================
// P7c-4c — per-address-space MMU on CM5: a runtime frame allocator, cloned L1s
// with their OWN GB5 user tables, ASID assignment, and TTBR0 switching. This is
// the CM5 port of the QEMU `mmu.rs` mechanism (new_addr_space/map_user_*_in/
// switch_ttbr0), so an isolated EL0 driver can run as a *preemptible scheduled
// TCB in its own ASID* on metal (not the cooperative `enter_user` loop). The
// scheduler switches TTBR0 on each tick; ASID-tagged (nG) user entries make the
// switch flush-free. Kernel/device/alias blocks are shared (global) via the L1
// copy, so the driver AS sees the same console/RAM/peripheral map.
// ===========================================================================

use core::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

// Runtime frame pool: a high, unused window of GB0 RAM (Normal WB, mapped RW+PXN
// as data by the W^X L2). 768 MiB..896 MiB — well above the kernel image, its
// BSS/stack, the static packet/GEM pools, and the aliases. 4 KiB granularity.
const POOL_BASE: usize = 0x3000_0000; // 768 MiB
const POOL_END: usize = 0x3800_0000; // 896 MiB (128 MiB of tables/frames)
#[cfg_attr(feature = "framefree", allow(dead_code))] static FRAME_NEXT: AtomicUsize = AtomicUsize::new(POOL_BASE);

/// ADR 0061 M9: (bytes of the runtime frame pool in use, the pool's size). The pool is bump-only (no free), so in
/// use = the watermark.
#[cfg(not(feature = "framefree"))] pub fn frame_stats() -> (u64, u64) {
    let next = FRAME_NEXT.load(Ordering::Relaxed).min(POOL_END);
    ((next - POOL_BASE) as u64, (POOL_END - POOL_BASE) as u64)
}
#[cfg_attr(feature = "framefree", allow(dead_code))] static NEXT_ASID: AtomicU16 = AtomicU16::new(1); // ASID 0 = the kernel/global space

/// Allocate a zeroed 4 KiB physical frame from the CM5 runtime pool, or 0 if the
/// pool is exhausted. Frames are Normal-WB cacheable (fine for page tables — the
/// walker does cacheable walks — and for EL0 code/data mapped through user L3).
#[cfg(not(feature = "framefree"))] pub fn alloc_frame() -> usize {
    let f = FRAME_NEXT.fetch_add(0x1000, Ordering::Relaxed);
    if f + 0x1000 > POOL_END {
        return 0;
    }
    crate::zero::zero(f, 0x1000); // ADR 0067 E5 (DC ZVA; ends with dsb ish)
    f
}

#[inline]
fn user_page_ng(pa: u64, ap: u64, attr: u64, xn: u64) -> u64 {
    // Like `user_page`, but non-global (ASID-tagged) so a no-flush TTBR0 switch
    // between driver address spaces keeps their user entries apart in the TLB.
    pa | AF | SH_IS | ap | attr | PAGE | xn | NG
}

/// The kernel/global address space's TTBR0 value (kernel L1 root | ASID 0).
pub fn kernel_ttbr0() -> u64 {
    addr_of_mut!(L1) as u64
}

/// Write a raw TTBR0_EL1 value (root | ASID<<48) + isb. The scheduler calls this
/// on each context switch to enter the next thread's address space.
pub fn set_ttbr0_raw(ttbr0: u64) {
    unsafe {
        core::arch::asm!("msr ttbr0_el1, {}", in(reg) ttbr0);
        core::arch::asm!("isb");
    }
}

/// Switch the active address space: TTBR0_EL1 = root | (asid<<48), isb. No flush.
pub fn switch_ttbr0(l1_root: usize, asid: u16) {
    set_ttbr0_raw(l1_root as u64 | ((asid as u64) << 48));
}

/// Create a fresh address space: a new L1 that copies the kernel's 512 entries
/// (so kernel/device/alias/W^X mappings are shared, global) but installs its OWN
/// GB5 user tables (L2->L3) so its EL0 pages are private. Returns (l1_root_pa,
/// asid), or (0,0) on pool exhaustion.
pub fn new_addr_space() -> (usize, u16) { #[cfg(feature = "framefree")] if crate::framefree::roots_full() { return (0, 0); } // the walker must know every space
    let l1 = alloc_frame();
    if l1 == 0 {
        return (0, 0);
    }
    let src = addr_of_mut!(L1) as *const u64;
    let dst = l1 as *mut u64;
    unsafe {
        for i in 0..512 {
            core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i)));
        }
    }
    // Give this AS its own GB5 user window: a private L2 with one private L3 per 2 MiB block of the window.
    let l2u = alloc_frame();
    let l3u = alloc_frame();
    let l3u2 = alloc_frame();
    if l2u == 0 || l3u == 0 || l3u2 == 0 {
        #[cfg(feature = "framefree")] ff_free_partial(&[l1, l2u, l3u, l3u2]); return (0, 0);
    }
    const _: () = assert!(USER_WINDOW == 2 * M2 as usize);
    #[cfg(feature = "httplens")]
    let l3u3 = alloc_frame();
    #[cfg(feature = "httplens")]
    if l3u3 == 0 {
        #[cfg(feature = "framefree")] ff_free_partial(&[l1, l2u, l3u, l3u2]); return (0, 0);
    }
    #[cfg(feature = "storwin")]
    let l3u4 = alloc_frame();
    #[cfg(feature = "storwin")]
    if l3u4 == 0 {
        #[cfg(all(feature = "framefree", feature = "httplens"))] ff_free_partial(&[l1, l2u, l3u, l3u2, l3u3]);
        #[cfg(all(feature = "framefree", not(feature = "httplens")))] ff_free_partial(&[l1, l2u, l3u, l3u2]);
        return (0, 0);
    } #[cfg(feature = "graphwin")] let l3u5 = alloc_frame(); #[cfg(feature = "graphwin")] if l3u5 == 0 { #[cfg(feature = "framefree")] ff_free_partial(&[l1, l2u, l3u, l3u2]); return (0, 0); }
    unsafe {
        core::ptr::write_volatile((l2u as *mut u64).add(0), (l3u as u64) | TABLE);
        core::ptr::write_volatile((l2u as *mut u64).add(1), (l3u2 as u64) | TABLE);
        #[cfg(feature = "httplens")]
        core::ptr::write_volatile((l2u as *mut u64).add(2), (l3u3 as u64) | TABLE); // zeroed by alloc_frame
        #[cfg(feature = "storwin")]
        core::ptr::write_volatile((l2u as *mut u64).add(3), (l3u4 as u64) | TABLE); #[cfg(feature = "graphwin")] core::ptr::write_volatile((l2u as *mut u64).add(4), (l3u5 as u64) | TABLE); // zeroed by alloc_frame
        core::ptr::write_volatile(dst.add(USER_GB as usize), (l2u as u64) | TABLE);
        core::arch::asm!("dsb ish");
    }
    // CORE-10/A10: ASID 0 is the kernel/GLOBAL TLB tag. The old `fetch_add & 0xFFFF`
    // would, after 65535 address spaces, wrap the AtomicU16 counter back to 0 and hand
    // a user address space the kernel's global ASID — a catastrophic TLB-aliasing
    // collision. Refuse (fail closed) rather than issue 0. (Full reclamation of freed
    // ASIDs on TCB death is a later enhancement; today only a handful of address
    // spaces are ever created, so exhaustion means a leak to fix, not a normal state.)
    #[cfg(not(feature = "framefree"))] let asid = NEXT_ASID.fetch_add(1, Ordering::Relaxed); #[cfg(feature = "framefree")] let asid = match crate::framefree::asid_alloc() { 0 => { ff_drop_unregistered(l1); return (0, 0); } a => a }; // G60
    if asid == 0 {
        return (0, 0);
    }
    #[cfg(feature = "framefree")] if !crate::framefree::register_space(l1, asid) { ff_drop_unregistered(l1); return (0, 0); } (l1, asid)
}

/// Locate the private user L3 table covering `va` (in the window, checked by the callers) from an L1 root.
fn user_l3_of(l1_root: usize, va: usize) -> *mut u64 {
    let l1 = l1_root as *const u64;
    let e1 = unsafe { core::ptr::read_volatile(l1.add(USER_GB as usize)) };
    let l2 = (e1 & 0xFFFF_FFFF_F000) as *const u64;
    if l2.is_null() {
        return core::ptr::null_mut();
    }
    let e2 = unsafe { core::ptr::read_volatile(l2.add((va - USER_VA_BASE) / M2 as usize)) };
    (e2 & 0xFFFF_FFFF_F000) as *mut u64
}

/// Write an EL0 page into a specific address space's private user table (ASID-
/// tagged / non-global). `va` must be in the GB5 user window (either 2 MiB block).
fn map_user_in(l1_root: usize, va: usize, desc: u64) -> bool {
    if l1_root == 0 {
        return false;
    }
    // CORE-5/A9: apply the SAME GB5-window range check as write_user_l3 — the L-14
    // fix landed only on the single-AS path, leaving this per-ASID grant path able to
    // wrap an out-of-window VA (user_l3_idx = (va>>12)&0x1FF) to a wrong L3 slot,
    // silently granting a page at a VA the caller never intended.
    if !user_va_ok(va) {
        return false;
    }
    let l3 = user_l3_of(l1_root, va);
    if l3.is_null() {
        return false;
    }
    unsafe {
        core::ptr::write_volatile(l3.add(user_l3_idx(va)), desc);
        core::arch::asm!("dsb ish");
        // CORE-5: invalidate any stale TLB entry for this VA (was missing here).
        core::arch::asm!("tlbi vaae1is, {}", in(reg) (va >> 12) as u64);
        core::arch::asm!("dsb ish");
        core::arch::asm!("isb");
    }
    true
}

/// Map an EL0 RO+X code page into a specific address space (EL0 exec, EL1 non-exec).
pub fn map_user_code_in(l1_root: usize, va: usize, pa: usize) -> bool {
    map_user_in(l1_root, va, user_page_ng(pa as u64, AP_RO_EL0, ATTR_NORMAL, PXN))
}
/// Map an EL0 RW data/stack page into a specific address space.
pub fn map_user_data_in(l1_root: usize, va: usize, pa: usize) -> bool {
    map_user_in(l1_root, va, user_page_ng(pa as u64, AP_RW_EL0, ATTR_NORMAL, PXN | UXN))
}
/// Map an EL0 READ-ONLY data page into a specific address space (AP read-only + NX) — the
/// per-ASID counterpart of `map_user_data_ro`, the attribute a Frame cap lacking the `W`
/// right maps to in a per-TCB VSpace (CORE-2). Fail-closed on an out-of-window `va`.
pub fn map_user_data_ro_in(l1_root: usize, va: usize, pa: usize) -> bool {
    map_user_in(l1_root, va, user_page_ng(pa as u64, AP_RO_EL0, ATTR_NORMAL, PXN | UXN))
}
/// Read back the raw L3 leaf descriptor for `va` in a SPECIFIC address space's private user
/// table (the per-ASID counterpart of `page_desc`). Returns 0 for an out-of-window `va` or a
/// missing table. Lets a proof VERIFY the effective AP bits + present-bit of a per-AS grant.
pub fn page_desc_in(l1_root: usize, va: usize) -> u64 {
    if l1_root == 0 || !user_va_ok(va) {
        return 0;
    }
    let l3 = user_l3_of(l1_root, va);
    if l3.is_null() {
        return 0;
    }
    unsafe { core::ptr::read_volatile(l3.add(user_l3_idx(va))) }
}
/// Map an EL0 device-MMIO window into a specific address space (a driver's cap).
pub fn map_user_device_in(l1_root: usize, va: usize, pa: usize) -> bool {
    map_user_in(l1_root, va, user_page_ng(pa as u64, AP_RW_EL0, ATTR_DEVICE, PXN | UXN))
}
/// Map a device page that EL0 may read and not write (its writes go through the kernel, `SYS_DEV_WRITE`).
pub fn map_user_device_ro_in(l1_root: usize, va: usize, pa: usize) -> bool {
    map_user_in(l1_root, va, user_page_ng(pa as u64, AP_RO_EL0, ATTR_DEVICE, PXN | UXN))
}
/// Map an EL0 Normal-Non-Cacheable (coherent DMA-ring) window into a specific AS.
pub fn map_user_nc_in(l1_root: usize, va: usize, pa: usize) -> bool {
    map_user_in(l1_root, va, user_page_ng(pa as u64, AP_RW_EL0, ATTR_NC, PXN | UXN))
}

static JITPOOL_NEXT: AtomicUsize = AtomicUsize::new(JITPOOL_BASE as usize);

/// Allocate a zeroed JIT code FRAME from the sealed pool. Its GB0 identity page
/// starts RW+PXN so the JIT can emit into it; call `jit_seal` after emit to drop
/// the writable alias. Returns 0 if the pool (512 pages) is exhausted.
pub fn jit_alloc_frame() -> usize {
    let f = JITPOOL_NEXT.fetch_add(0x1000, Ordering::Relaxed);
    if f + 0x1000 > (JITPOOL_BASE + M2) as usize {
        return 0;
    }
    crate::zero::zero(f, 0x1000); // ADR 0067 E5 (DC ZVA; ends with dsb ish)
    f
}

/// SEAL a JIT code frame (B-9): flip its GB0 identity page from RW+PXN to RO+PXN.
/// After that no kernel mapping writes to it: the GB256 alias is read-only, the GB257
/// window holds only the NICs' DMA pages, and the GB6 exec mapping is RO+X. This is a
/// statement about CPU mappings; a device's DMA does not pass through these tables.
pub fn jit_seal(pa: usize) {
    let idx = (pa >> 12) & 0x1FF;
    let desc = pa as u64 | AF | SH_IS | AP_RO_EL1 | ATTR_NORMAL | PAGE | PXN | UXN;
    let l3 = addr_of_mut!(L3_JITPOOL) as *mut u64;
    unsafe {
        core::ptr::write_volatile(l3.add(idx), desc);
        core::arch::asm!("dsb ish");
        core::arch::asm!("tlbi vaae1is, {}", in(reg) (pa >> 12) as u64);
        core::arch::asm!("dsb ish");
        core::arch::asm!("isb");
    }
}

static JIT_VA_NEXT: AtomicUsize = AtomicUsize::new(JITCODE_VA_BASE);

/// P8 — map a freshly-written code frame as an EL1 **RO+X** page in the GB6 JIT
/// window and return its executable VA (or 0 if the window is full). The BPF JIT
/// writes the code through the frame's GB0 identity alias (RW), then calls this to
/// get a read-only + EL1-executable view: RO ⇒ not writable ⇒ WXN permits exec;
/// UXN keeps EL0 out; not-PXN ⇒ EL1 executes it. The caller seals the GB0 identity
/// page first (`jit_seal`), so no writable mapping of the code is left.
pub fn map_kernel_code_page(pa: usize) -> usize {
    let va = JIT_VA_NEXT.fetch_add(0x1000, Ordering::Relaxed);
    if va >= JITCODE_VA_BASE + M2 as usize {
        return 0; // 2 MiB window exhausted (512 code pages)
    }
    // EL1 read-only + EL1-executable (UXN, NOT PXN), Normal-WB cacheable.
    let desc = pa as u64 | AF | SH_IS | AP_RO_EL1 | ATTR_NORMAL | PAGE | UXN;
    let l3 = addr_of_mut!(L3_JIT) as *mut u64;
    unsafe {
        core::ptr::write_volatile(l3.add((va >> 12) & 0x1FF), desc);
        core::arch::asm!("dsb ish");
        core::arch::asm!("tlbi vaae1is, {}", in(reg) (va >> 12) as u64);
        core::arch::asm!("dsb ish");
        core::arch::asm!("isb");
    }
    va
}

// ===========================================================================
// ADR 0061 M3/D3 (gap PS-27), BENCH feature `framefree`: the runtime pool with a real free, over the shared
// `crate::framefree` (hal::framemap bitmap). Without the feature the bump allocator above is unchanged.
// ===========================================================================

#[cfg(feature = "framefree")]
fn ff_ready() {
    if !crate::framefree::ready() {
        crate::framefree::init(POOL_BASE, (POOL_END - POOL_BASE) / 0x1000);
    }
}

/// ADR 0061 M9 (framefree): (bytes of the runtime pool in use, the pool's size) — exact, from the bitmap.
#[cfg(feature = "framefree")]
pub fn frame_stats() -> (u64, u64) {
    ff_ready();
    let s = crate::framefree::stats();
    (s.in_use * 0x1000, s.nframes * 0x1000)
}

/// A zeroed 4 KiB frame from the runtime pool (a freed one first), or 0 when the pool is exhausted.
#[cfg(feature = "framefree")]
pub fn alloc_frame() -> usize {
    ff_ready();
    crate::framefree::alloc()
}

/// Return a frame to the pool (scrubbed). Refused and counted: outside the pool / unaligned / not allocated /
/// pinned / still mapped in a live address space / IRQ context or another core. Caller contract: every mapping of
/// the frame is gone and its TLBI completed.
#[cfg(feature = "framefree")]
pub fn free_frame(pa: usize) -> Result<(), hal::framemap::Refuse> {
    ff_ready();
    crate::framefree::free(pa, kernel_ttbr0() as usize)
}

/// `free_frame` for many frames at once (`framefree::free_many`): how many went back.
#[cfg(feature = "framefree")]
pub fn free_frames(frames: &[usize]) -> usize {
    ff_ready();
    crate::framefree::free_many(frames, kernel_ttbr0() as usize)
}

/// Tear an address space from `new_addr_space` down. Refused (nothing changed) for the kernel root, while it is the
/// live TTBR0, or while ANY thread's saved TTBR0 names it (`framefree::root_busy`, the scheduler's check; none
/// installed = refused). The whole teardown runs IRQ-masked (no switch onto it in between): the root leaves the
/// walker's registry, its ASID is invalidated (`tlbi aside1is` + `dsb ish`), then its private tables (the GB5 user L2
/// and its L3s) and the L1 return to the pool — the L1 always, whatever a table free returned. The EL0 frames it
/// mapped are the caller's to free after this. The ASID is reclaimed only after its `tlbi aside1is` completed
/// (`framefree::asid_flush_release`, gap G60).
#[cfg(feature = "framefree")]
pub fn free_addr_space(l1: usize, asid: u16) -> bool {
    if l1 == 0 || asid == 0 || l1 == kernel_ttbr0() as usize {
        return false;
    }
    if !crate::framefree::context_ok() {
        return false; // IRQ context / another core: nothing changed
    }
    crate::framefree::masked(|| {
        let cur: u64;
        unsafe { core::arch::asm!("mrs {}, ttbr0_el1", out(reg) cur) };
        if (cur & 0xFFFF_FFFF_F000) as usize == l1 || crate::framefree::root_busy(l1) {
            return false;
        }
        // G60: only a root registered with exactly this ASID (a double / stale / mismatched teardown changes
        // nothing); then tlbi aside1is + dsb ish + isb, THEN the ASID is free again
        if !crate::framefree::take_root(l1, asid) {
            return false;
        }
        if !crate::framefree::asid_flush_release(asid) {
            // cannot happen (registered => handed out, context checked above): keep every table, fail closed
            return false;
        }
        let k1 = unsafe { core::ptr::read_volatile((kernel_ttbr0() as *const u64).add(USER_GB as usize)) };
        let e1 = unsafe { core::ptr::read_volatile((l1 as *const u64).add(USER_GB as usize)) };
        let mut ok = true;
        // only a PRIVATE GB5 L2 (new_addr_space installs one; never the kernel's own)
        if e1 & 3 == 3 && e1 != k1 {
            let l2u = (e1 & 0xFFFF_FFFF_F000) as usize;
            for i in 0..(AS_WINDOW / M2 as usize) {
                let e2 = unsafe { core::ptr::read_volatile((l2u as *const u64).add(i)) };
                if e2 & 3 == 3 {
                    ok &= free_frame((e2 & 0xFFFF_FFFF_F000) as usize).is_ok();
                }
            }
            ok &= free_frame(l2u).is_ok();
        }
        // the L1 regardless: its root is already unregistered and its ASID invalidated
        free_frame(l1).is_ok() && ok
    })
}

/// DMA memory for a device owner (GEM / RTL rings, SDHCI ADMA, CYW43, BT, NVMe — anything a device or the IOMMU
/// fence lets reach RAM): `bytes` rounded up to frames, contiguous, zeroed, and PINNED, so a free of any of its
/// frames is refused and counted until the owner `unpin`s it. 0 = exhausted (or 0 bytes / wrong context).
#[cfg(feature = "framefree")]
pub fn reserve_dma(bytes: usize) -> usize {
    ff_ready();
    crate::framefree::reserve(bytes)
}

/// G60 (framefree): free a just-built address space that was never registered (no ASID, or a full registry): its
/// private GB5 tables, then the L1. Nothing can reach it (never returned, never in a TTBR0).
#[cfg(feature = "framefree")]
fn ff_drop_unregistered(l1: usize) {
    let e1 = unsafe { core::ptr::read_volatile((l1 as *const u64).add(USER_GB as usize)) };
    let k1 = unsafe { core::ptr::read_volatile((kernel_ttbr0() as *const u64).add(USER_GB as usize)) };
    if e1 & 3 == 3 && e1 != k1 {
        let l2u = (e1 & 0xFFFF_FFFF_F000) as usize;
        for i in 0..(AS_WINDOW / M2 as usize) {
            let e2 = unsafe { core::ptr::read_volatile((l2u as *const u64).add(i)) };
            if e2 & 3 == 3 {
                let _ = free_frame((e2 & 0xFFFF_FFFF_F000) as usize);
            }
        }
        let _ = free_frame(l2u);
    }
    let _ = free_frame(l1);
}

/// G60 (framefree): `new_addr_space` ran out of frames part-way: free what it took (never published, never mapped).
#[cfg(feature = "framefree")]
fn ff_free_partial(frames: &[usize]) {
    for &f in frames.iter().filter(|&&f| f != 0) {
        let _ = free_frame(f);
    }
}
