// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The pure half of the CM5 memory map: which stage-1 leaf a physical page gets, and which PCIe inbound window covers
//! a set of DMA regions. No registers, no statics, no `unsafe`: `mmu_cm5` writes the tables and `gem` / `rtl8111`
//! program the root complexes from these answers, and a host test checks the answers themselves.

// AArch64 stage-1 descriptor bits (VMSAv8-64, 4 KiB granule).
const VALID: u64 = 1 << 0;
const PAGE: u64 = 0b11; // L3 page descriptor
const ATTR_NORMAL: u64 = 1 << 2; // MAIR index 1 = Normal WB cacheable
const ATTR_NC: u64 = 2 << 2; // MAIR index 2 = Normal Non-Cacheable
const AP_RO: u64 = 1 << 7; // AP[2]: read-only (at every EL that may access it)
const SH_IS: u64 = 0b11 << 8;
const AF: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

/// A physical range `[pa, pa + len)`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Region {
    pub pa: u64,
    pub len: u64,
}

/// The kernel image's page boundaries (all 4 KiB-aligned by the linker script): code `[ts, te)`, constants `[te, re)`.
#[derive(Clone, Copy)]
pub struct Image {
    pub ts: u64,
    pub te: u64,
    pub re: u64,
}

/// The identity-map leaf (L3 page) for `pa` inside a block the kernel image's code or constants touch: code is
/// read-only + EL1-executable, constants are read-only + never executable, everything else is read-write + never
/// executable. No page is ever both writable and executable.
pub const fn image_leaf(pa: u64, img: Image) -> u64 {
    let base = pa | AF | SH_IS | ATTR_NORMAL | PAGE | UXN;
    if pa >= img.ts && pa < img.te {
        base | AP_RO
    } else if pa >= img.te && pa < img.re {
        base | AP_RO | PXN
    } else {
        base | PXN
    }
}

/// The Non-Cacheable window's leaf for physical page `pa`: read-write, never executable - but only for a page of one of
/// the DMA regions (each a page-aligned static whose tail page holds nothing else); 0 (no mapping) for everything else, so the window is never a second, writable
/// path to kernel code or constants.
pub fn nc_leaf(pa: u64, regions: &[Region]) -> u64 {
    if pa & 0xFFF == 0 && regions.iter().any(|r| r.len != 0 && pa >= r.pa && pa + 0x1000 <= r.pa + page_up(r.len)) {
        pa | AF | SH_IS | ATTR_NC | PAGE | PXN | UXN
    } else {
        0
    }
}
const fn page_up(len: u64) -> u64 {
    (len + 0xFFF) & !0xFFF
}

/// Can some exception level both write and execute through this leaf (WXN not considered)? A valid descriptor only.
pub const fn leaf_wx(desc: u64) -> bool {
    if desc & VALID == 0 || desc & AP_RO != 0 {
        return false;
    }
    // writable: at EL1 always, at EL0 too when AP[1] is set; both execute-never bits must then be on
    desc & PXN == 0 || desc & UXN == 0
}

/// A PCIe inbound window: bus `[DMA_BUS_BASE + base, + 2^log2)` reaches physical `[base, base + 2^log2)`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Inbound {
    pub base: u64,
    pub log2: u32,
}
/// The bus address of physical 0 (the board's dma-ranges).
pub const DMA_BUS_BASE: u64 = 0x10_0000_0000;
/// The whole 64 GiB: what the window was before, and the answer if the regions cannot be covered by less.
pub const INBOUND_ALL: Inbound = Inbound { base: 0, log2: 36 };

/// The smallest naturally aligned power-of-two window (at least 64 KiB) that covers every region. The bus address of
/// every covered byte is unchanged (`pa + DMA_BUS_BASE`), so no ring address changes with the window.
pub fn inbound_for(regions: &[Region]) -> Inbound {
    let (mut lo, mut hi) = (u64::MAX, 0u64);
    for r in regions.iter().filter(|r| r.len != 0) {
        let Some(end) = r.pa.checked_add(r.len) else { return INBOUND_ALL };
        lo = lo.min(r.pa);
        hi = hi.max(end);
    }
    if hi == 0 {
        return INBOUND_ALL;
    }
    let mut log2 = 16;
    while log2 < 36 {
        let base = lo & !((1u64 << log2) - 1);
        if hi <= base + (1u64 << log2) {
            return Inbound { base, log2 };
        }
        log2 += 1;
    }
    INBOUND_ALL
}

/// The four register values of a window: (RC_BAR1 low, RC_BAR1 high, UBUS remap low, UBUS remap high). The size code
/// for 64 KiB..64 GiB is `log2 - 15`; the remap's bit 0 is its access enable.
pub const fn inbound_regs(w: Inbound) -> (u32, u32, u32, u32) {
    let bus = DMA_BUS_BASE + w.base;
    ((bus as u32 & 0xFFFF_F000) | (w.log2 - 15), (bus >> 32) as u32, (w.base as u32 & 0xFFFF_F000) | 1, (w.base >> 32) as u32)
}

/// Do the values read back from the four registers say exactly the window `w`? Compared on the address and size fields
/// (BAR low [31:12] + [4:0], remap low [31:12] + bit 0) and the high words' address bits.
pub const fn inbound_matches(w: Inbound, got: (u32, u32, u32, u32)) -> bool {
    let want = inbound_regs(w);
    (got.0 ^ want.0) & 0xFFFF_F01F == 0 && got.1 == want.1 && (got.2 ^ want.2) & 0xFFFF_F001 == 0 && (got.3 ^ want.3) & 0xFF == 0
}
