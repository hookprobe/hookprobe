// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! RP1 GEM (Cadence MACB) Gigabit Ethernet — polled RX bring-up (CM5/BCM2712).
//!
//! In-kernel first-light driver: reach the MAC, bring the PHY out of reset, arm
//! an RX descriptor ring, and poll for one real frame — then the Packet Engine
//! gives it an IDS verdict. Register map + descriptor format confirmed vs the
//! Linux `macb` driver; addresses + DMA translation from THIS board's DTB. See
//! RP1_GEM_BRINGUP.md.
//!
//! DMA note (critical): the GEM is a bus master behind the RP1 PCIe endpoint, so
//! the addresses it DMAs to are RP1/PCIe *bus* addresses, not CPU-physical. The
//! board's dma-ranges make bus = cpu_phys + 0x10_0000_0000, which is >4 GB, so
//! 64-bit (16-byte) descriptors + GEM_ADDR64 are mandatory even for low RAM.
//! Caches are ON (P7a), and this DMA path is NOT cache-coherent, so we clean
//! descriptors/buffers before handing to HW and invalidate before reading.

use core::ptr::{read_volatile, write_volatile};

// --- RP1 block bases (bare-metal window, = CPU 0x1f.. with 0x1f->0x1c) --------
const GEM: usize = 0x1C00_100000; // ethernet@100000, 16 KiB
const ETH_CFG: usize = 0x1C00_104000; // RP1 GEM glue (link status, clkgen)
const RP1_CLK: usize = 0x1C00_018000; // RP1 clock controller
// RP1 GPIO banks are 0x4000 apart: IO_BANKn @ 0xd0000+n*0x4000, SYS_RIOn @
// 0xe0000+n*0x4000, PADS_BANKn @ 0xf0000+n*0x4000. ETH_RST_N = GPIO32 = bank1
// index 4. RIO has atomic aliases: +0x1000 XOR, +0x2000 SET, +0x3000 CLR.
// (window base 0x1C_0000_0000 + RP1 internal offset; note the 10-hex-digit form)
const RP1_IO_BANK1: usize = 0x1C_000D_4000;
const RP1_RIO1: usize = 0x1C_000E_4000;
const RP1_PADS1: usize = 0x1C_000F_4000;
const ETH_RST_IDX: usize = 4; // GPIO32 within bank1
const RIO_SET: usize = 0x2000; // atomic set-bits alias
const RIO_CLR: usize = 0x3000; // atomic clear-bits alias

// --- GEM register offsets (Cadence MACB / GEM) --------------------------------
const NCR: usize = 0x000; // Network Control
const NCFGR: usize = 0x004; // Network Config
const NSR: usize = 0x008; // Network Status
const DMACFG: usize = 0x010; // DMA Config (GEM)
const TSR: usize = 0x014; // Transmit Status
// TSR bits (Cadence GEM). ALL of these except TGO are write-1-to-clear, and the
// error ones HALT the transmitter until cleared — which is why they must be handled
// rather than defined and ignored (they were, until the 2026-08-20 metal run).
const TSR_UBR: u32 = 1 << 0; // Used Bit Read: HW read a descriptor with USED=1 -> TX STOPS
const TSR_COL: u32 = 1 << 1; // collision occurred
const TSR_RLE: u32 = 1 << 2; // retry limit exceeded -> TX STOPS
const TSR_TGO: u32 = 1 << 3; // transmit go (status, read-only — never W1C this)
const TSR_TFC: u32 = 1 << 4; // frame corruption / buffers exhausted mid-frame -> TX STOPS
const TSR_TXCOMP: u32 = 1 << 5; // transmit complete
const TSR_UND: u32 = 1 << 6; // transmit underrun -> TX STOPS
const TSR_HRESP: u32 = 1 << 7; // HRESP not OK -> TX STOPS
/// Every W1C bit (TGO excluded: it is read-only status, not a latch).
const TSR_W1C: u32 = TSR_UBR | TSR_COL | TSR_RLE | TSR_TFC | TSR_TXCOMP | TSR_UND | TSR_HRESP;
/// The subset that HALTS the transmitter — seeing any of these means TX will stay
/// dead for every subsequent frame until it is cleared AND the transmitter restarted.
const TSR_HALTING: u32 = TSR_UBR | TSR_RLE | TSR_TFC | TSR_UND | TSR_HRESP;

/// TX completion poll budget, in iterations.
///
/// WAS 500_000 (~50 ms). That is ~500x longer than any observed success and it was
/// throttling the whole sensor: the datapath is SYNCHRONOUS, so every frame's RX
/// processing waits on that frame's TX completion. Metal, 2026-08-21: a 2000-frame burst
/// gave seen=221 with tx_fail=88 — 40% of frames hit the FULL budget, i.e. ~4.4 s of a
/// 14 s window parked in TX timeouts. The RX ring then overflows (rsr=BNA|OVR) not because
/// it is too shallow but because the loop drains it at ~15 frames/s.
///
/// MEASURED completion: ~364-391 spins on a first kick, ~2460 with a 2000-spin retrigger
/// interval (i.e. ~400 spins after the retrigger). With RETRIGGER_SPINS=512 the worst
/// legitimate case is ~900. 8192 leaves ~9x margin over that while capping a genuinely
/// stuck transmit at ~0.8 ms instead of 50 ms — a ~60x reduction in the worst-case stall.
///
/// This does NOT make TX more reliable; it stops an unrecoverable frame from starving RX.
/// The architecturally correct fix is to stop blocking RX on TX completion at all
/// (asynchronous completion reaping), which is a contract change and its own piece of work.
const TX_POLL_BUDGET: u32 = 8192;

/// How often (in poll iterations) to re-issue a possibly-dropped TSTART.
///
/// Tuned against MEASURED latency, not guessed: boot 11 showed a first-kick success
/// completing in 364-391 spins and a dropped-kick frame completing at ~2460 — i.e. ~400
/// spins after the retrigger fired at 2000. So ~400 spins is the real transmission time,
/// and a 2000 interval made every dropped kick wait ~5x longer than necessary. 512 catches
/// a dropped TSTART almost immediately with comfortable margin over the observed ~400.
///
/// SHARED between tx_frame and tx_diag_burst ON PURPOSE: they were briefly allowed to
/// drift (production 512, diagnostic hardcoded 2000), which made the diagnostic report
/// spin counts for a configuration that was no longer shipping. A diagnostic that does
/// not mirror the code it measures produces wrong conclusions.
pub const RETRIGGER_SPINS: u32 = 512;

/// Round-robin TX slot cursor. Advancing per frame keeps the controller's prefetch
/// pointed at a descriptor OTHER than the one currently in flight.
static mut TX_SLOT: usize = 0;

/// Last TX status that accompanied a failure, latched for diagnostics (0 = none since
/// the last take). Lets the sensor report WHY a PASS frame was not forwarded instead of
/// reporting an anonymous timeout.
static mut LAST_TX_ERR: u32 = 0;

/// Read-and-clear the last TX error status (see `LAST_TX_ERR`).
pub fn tx_err_take() -> u32 {
    unsafe {
        let v = core::ptr::read_volatile(core::ptr::addr_of!(LAST_TX_ERR));
        core::ptr::write_volatile(core::ptr::addr_of_mut!(LAST_TX_ERR), 0);
        v
    }
}
const RBQP: usize = 0x018; // RX buffer queue base (low)
const TBQP: usize = 0x01c; // TX buffer queue base (low)
const RSR: usize = 0x020; // Receive Status
const AMP: usize = 0x054; // GEM AXI Max Pipeline: AR2R_MAX_PIPE[7:0], AW2W_MAX_PIPE[15:8], AW2B_FILL[16]
const ISR: usize = 0x024; // Interrupt Status (read-to-clear on macb)
const IER: usize = 0x028; // Interrupt Enable
const IDR: usize = 0x02c; // Interrupt Disable (mask all)
const INT_RCOMP: u32 = 1 << 1; // receive-complete interrupt
const TBQPH: usize = 0x4c8; // TX buffer queue base (high, 64-bit)
const RBQPH: usize = 0x4d4; // RX buffer queue base (high, 64-bit)

// NCR bits
const NCR_RE: u32 = 1 << 2; // receive enable
const NCR_TE: u32 = 1 << 3; // transmit enable
const NCR_MPE: u32 = 1 << 4; // MDIO enable
const NCR_TSTART: u32 = 1 << 9; // start transmission (kick the TX DMA)
// NCFGR bits
const NCFGR_FD: u32 = 1 << 1; // full duplex
const NCFGR_CAF: u32 = 1 << 4; // copy-all-frames (promiscuous)
const NCFGR_GBE: u32 = 1 << 10; // gigabit mode (DDR RX sampling) — REQUIRED for 1G RX
const NCFGR_MDC_DIV128: u32 = 6 << 18; // GEM_CLK: pclk/128 (~1.5 MHz MDC @200 MHz)
// Data Bus Width (NCFGR bits[22:21]): 0=32b, 1=64b, 2=128b. The RP1 GEM is a
// 128-bit AXI4 master — macb_init_hw() sets NCFGR |= macb_dbw() = DBW128. Leaving
// it 0 (32-bit) is a bus-width mismatch the narrow 16-byte descriptors tolerated
// but the wide extended (24-byte) descriptor DMA + status writeback does not.
const NCFGR_DBW128: u32 = 2 << 21;
// DMACFG bits
const DMACFG_ADDR64: u32 = 1 << 30;
// RP1's GEM_GXL is FULL store-and-forward ONLY (partial SF not implemented), which
// requires the packet-buffer memory-size fields to select the full addressable
// space — else HW receives the frame + sets USED but writes a ZERO ctrl/status
// word (no length). Both Linux macb_configure_dma() and U-Boot set these
// unconditionally. Omitting them is the RP1 GEM descriptor-length ("w1=0") bug.
const DMACFG_RXBMS: u32 = 3 << 8; // RX packet buffer: full configured size
const DMACFG_TXPBMS: u32 = 1 << 10; // TX packet buffer: full size
// RX/TX Buffer-Descriptor EXTENDED mode (DMACFG bit28/bit29). The RP1 GEM has PTP
// hardware-timestamping capability (HW_DMA_CAP_PTP), and — proven by booting the
// mainline `macb` driver on this exact silicon (DHCP lease obtained, rx_length_
// errors=0) — it only writes the RX status/length word (word1) when extended-BD
// mode is on AND the descriptors are the WIDE 6-word (24-byte) format: base
// {addr,ctrl} + 64b {addrh,resvd} + ptp {ts_1,ts_2}. Linux's macb_configure_dma()
// sets RXEXT|TXEXT whenever HW_DMA_CAP_PTP. Setting these bits with a 16-byte ring
// (our earlier attempt) corrupts the ring — the descriptor MUST be 6 words wide
// (see DESC_WORDS / RxRing below). THIS is the real w1=0 fix.
const DMACFG_RXEXT: u32 = 1 << 28;
const DMACFG_TXEXT: u32 = 1 << 29;
// RX descriptor word0 flags (in the low bits of the buffer address)
const RXD_USED: u32 = 1 << 0; // 0 = HW-owned; HW sets 1 after writing a frame
const RXD_WRAP: u32 = 1 << 1; // last descriptor
// RX descriptor word1 (ctrl/status) fields
const RXD_FRMLEN: u32 = 0x3fff; // GEM: 14-bit frame length (RP1 sets JUMBO caps)
// TX descriptor word1 (ctrl) bits
const TXD_USED: u32 = 1 << 31; // HW sets after transmit; SW clears to arm
const TXD_WRAP: u32 = 1 << 30; // last descriptor in the ring
const TXD_LAST: u32 = 1 << 15; // last buffer of the frame
// RSR bits
const RSR_BNA: u32 = 1 << 0; // buffer not available (DMA target unreachable)
const RSR_REC: u32 = 1 << 1; // frame received

/// The DMA bus-address offset: GEM bus address = CPU physical + this.
const DMA_BUS_OFFSET: u64 = 0x10_0000_0000;

/// Non-Cacheable alias base (mmu_cm5 GB257 → physical GB0). Descriptor rings live
/// physically in low RAM but are accessed ONLY through this NC window, so the CPU
/// never caches them and the GEM's status writeback (word1) is always coherent —
/// matching Linux's dma_alloc_coherent. `nc_desc(phys) = phys + NC_VA`.
const NC_VA: usize = crate::mmu_cm5::NC_ALIAS_VA;
#[inline]
fn nc_desc(phys: usize) -> *mut u32 {
    (phys + NC_VA) as *mut u32
}

/// BCM2712 PCIe RC2 (the RP1 x4 link) register base — a SoC block, directly
/// CPU-addressable (not through the RP1 window). We program its INBOUND window
/// so RP1/GEM DMA can reach system RAM (firmware only set the outbound window).
const PCIE_RC: usize = 0x10_0012_0000;

/// Program the brcmstb (BCM7712 path) inbound DMA window: map PCIe bus
/// 0x10_0000_0000 (64 GiB) → system RAM 0x0, via RC_BAR1 + UBUS_BAR1 remap +
/// SCB_ACCESS_EN. Confirmed vs Linux pcie-brcmstb.c. Returns the pre-write
/// (RC_BAR1_LO, UBUS_REMAP_LO) so we can see if firmware already set it.
pub fn pcie_inbound_window() -> (u32, u32) {
    let rd = |off: usize| unsafe { read_volatile((PCIE_RC + off) as *const u32) };
    let wr = |off: usize, v: u32| unsafe { write_volatile((PCIE_RC + off) as *mut u32, v) };
    let bar1_lo_before = rd(0x402c);
    let ubus_lo_before = rd(0x40ac);
    // SCB_ACCESS_EN (global inbound gate) — RMW.
    wr(0x4008, rd(0x4008) | 0x1000);
    // RC_BAR1: bus addr 0x10_0000_0000, size field 0x15 (2^36 = 64 GiB). HI first.
    wr(0x4030, 0x0000_0010);
    wr(0x402c, 0x0000_0015);
    // UBUS_BAR1 remap: system target 0x0 + ACCESS_EN(bit0). HI first, LO arms it.
    wr(0x40b0, 0x0000_0000);
    wr(0x40ac, 0x0000_0001);
    // Defensive: make a stray inbound error return data, not wedge the bridge.
    wr(0x40a4, rd(0x40a4) | (1 << 13) | (1 << 19));
    wr(0x4170, 0xffff_ffff);
    (bar1_lo_before, ubus_lo_before)
}

/// DRV-1 (mipdump): program a SECOND brcmstb inbound window (RC_BAR2) so the RP1's upstream
/// MSI write to the mip0 doorbell reaches it. The RP1 posts its MSI to PCIe 0xff_fffff000;
/// the dt dma-ranges map that 4 KB region to CPU 0x10_0013_0000 (mip0 MIP_INT_RAISE), but
/// heqk's pcie_inbound_window() only set up RC_BAR1 (the 64 GB RAM DMA window) — mip0 sits
/// just past its top, so the MSI went nowhere and mip_sL stayed 0. Registers (pcie-brcmstb.c
/// bcm7712, BAR index 2): RC_BAR2 LO=0x4034 HI=0x4038; UBUS_BAR2 REMAP LO=0x40b4 HI=0x40b8.
///   RC_BAR2_LO = lower32(pci_off) | size_code (4 KB => 0x1c in [4:0])
///   UBUS_BAR2_REMAP_LO = (lower32(cpu_addr) & ~0xfff) | ACCESS_EN(bit0)
/// Returns the pre-write RC_BAR2_LO so we can see if firmware already had it.
#[cfg(feature = "mipdump")]
pub fn pcie_inbound_mip_doorbell() -> u32 {
    let rd = |off: usize| unsafe { read_volatile((PCIE_RC + off) as *const u32) };
    let wr = |off: usize, v: u32| unsafe { write_volatile((PCIE_RC + off) as *mut u32, v) };
    // Use RC_BAR3 (inbound window index 3), NOT BAR2: the RP1 MSI is a POSTED write to bus
    // 0xff_fffff000 that the RC DROPS if this window isn't armed (that is why PBA reads 0 —
    // the EP posts + clears regardless). Per pcie2 dma-ranges (bcm2712.dtsi) the mip0 doorbell
    // is the 3rd entry, which the BCM7712 driver assigns to inbound window index 3 -> BAR3.
    // (BAR2 is firmware's RAM window — must not be clobbered.) Offsets: RC_BAR3 LO=0x403c
    // HI=0x4040; UBUS_BAR3 REMAP LO=0x40bc HI=0x40c0 (pcie-brcmstb.c set_inbound_win_registers;
    // ACCESS_EN=BIT0 in the UBUS remap is the actual forwarding gate).
    let before = rd(0x403c);
    unsafe { core::arch::asm!("dsb sy") };
    // RC_BAR3: PCIe 0xff_fffff000, 4 KB (size code 0x1c in LO[4:0]).
    wr(0x403c, 0xffff_f000 | 0x1c);
    wr(0x4040, 0x0000_00ff);
    // UBUS_BAR3 remap: CPU 0x10_0013_0000 + ACCESS_EN (BIT0).
    wr(0x40bc, 0x0013_0000 | 0x1);
    wr(0x40c0, 0x0000_0010);
    unsafe { core::arch::asm!("dsb sy") };
    crate::_print(format_args!(" [DRV1] inbound mip doorbell (BAR3): RC_BAR3_LO {:#010x}->{:#010x} HI={:#010x} UBUS_LO={:#010x} HI={:#010x} (PCIe 0xff_fffff000 -> CPU 0x10_0013_0000)\n",
        before, rd(0x403c), rd(0x4040), rd(0x40bc), rd(0x40c0)));
    before
}

/// RX ring depth.
///
/// Was 8 — far below what this controller needs: the ring length must be a power of two, and other
/// drivers for this MAC use at least 64 descriptors and 512 by default.
///
/// Measured consequence of 8 (2026-08-20, isolated DUT link): a deterministic 2000-frame
/// burst was seen as only 214 frames — ~89% lost. At 1 Gbps a 2000-frame burst arrives in
/// about a millisecond, so a ring of 8 overflows almost immediately while software is
/// still processing the first descriptor. This is burst ABSORPTION, distinct from
/// steady-state processing rate: a deeper ring lets the controller keep queueing while the
/// EL0 driver excursion + verdict + forward completes for earlier frames.
///
/// 64 = Linux's stated MINIMUM. Deliberately not larger yet: the EL0 RX driver is granted
/// exactly ONE 4 KiB Normal-NC page onto the descriptor ring (map_user_nc at
/// USER_VA_BASE+0x3000), and 64 x 24 B = 1536 B fits with room to spare, whereas 256 would
/// need 6144 B and a second page — a mapping change that should be its own step.
///
/// ⚠️ The depth is ALSO hardcoded in the EL0 scan stub (`gem_rx_stub`, syscall.s:
/// `cmp x2, #64`). Both must change together.
/// ⚠️ REVERTED TO 8 — DO NOT RAISE THIS WITHOUT READING THIS COMMENT.
///
/// The reference driver for this controller declares a MINIMUM of 64
/// (Linux drivers/net/ethernet/cadence/macb_main.c:58-59: DEFAULT_RX_RING_SIZE 512,
/// MIN_RX_RING_SIZE 64), so 8 is objectively too small and burst absorption is poor:
/// a deterministic 2000-frame burst on an isolated link is seen as ~214 frames.
///
/// BUT RAISING IT TO 64 MADE THINGS WORSE, MEASURED ON METAL (2026-08-20):
/// the same 2000-frame burst was seen as only **16** frames, and then RX STOPPED
/// ENTIRELY — `seen` froze at 16 while `empty` kept incrementing, i.e. the EL0 scan
/// stub reported no further frames. That is a FUNCTIONAL REGRESSION, not a slower path.
/// The EL0 stub's scan bound was raised in lockstep (syscall.s `cmp x2, #64`), so the
/// cause is something else — candidates NOT yet distinguished:
///   * descriptor recycle/index bookkeeping that only holds for a small ring;
///   * RXRING growing 16 KiB -> 128 KiB and crossing a DMA-reachability or IOMMU-fence
///     boundary (the P14 fence ceiling), or the buffer pool no longer being where the
///     controller can write it;
///   * cache maintenance over a much larger buffer pool (dc_civac over 128 KiB).
///
/// The next attempt MUST be instrumented first: the heartbeat now reports RSR, so
/// `rsr` bit0 BNA (buffers not available) vs bit2 OVR (overrun) vs clean will
/// distinguish "ring overflowed" from "controller could not write the buffers at all".
/// Do not raise NRX again until that reading exists.
/// RX ring depth. Currently BISECTING — see the measurement history below.
///
/// TARGET CONFIRMED BY HARDWARE (2026-08-20): after a deterministic 2000-frame burst on
/// the isolated DUT link the heartbeat reported **rsr=0x07 = BNA | REC | OVR** — the
/// controller ran out of descriptors (BNA, buffers-not-available) AND overran (OVR). Ring
/// exhaustion is therefore the real limit, measured rather than inferred. The reference
/// driver agrees: Linux drivers/net/ethernet/cadence/macb_main.c:58-59 declares
/// DEFAULT_RX_RING_SIZE 512 and MIN_RX_RING_SIZE 64, so 8 was always far too small.
///
/// MEASUREMENT HISTORY (2000-frame burst, isolated link, `seen` counted):
///     NRX=8   -> 214 seen, rsr=0x07 (BNA|OVR)   baseline, functional
///     NRX=64  -> 16 seen, then RX STOPPED DEAD   REGRESSION (`seen` froze, `empty` rose)
///     NRX=16  -> (this step)
///
/// The 64 regression was NOT a descriptor-handling bug: WRAP is set correctly on the last
/// descriptor, rx_init loops over NRX cleanly, and the EL0 scan bound was raised in
/// lockstep. Leading hypothesis is a LAYOUT collision — RXRING grows 16 KiB -> 128 KiB at
/// 64, shifting all of .bss, and this codebase has been bitten by exactly that before (the
/// M5.4 commit records a latent stack overflow "benign only by luck until M5.4's .bss
/// shifted the tripwire into the blast zone"), with hardcoded physical addresses also in
/// play (the 0x980000 cap-test base, EL0 code/stack pages).
///
/// 16 is the bisection step: RXRING grows only 16 KiB -> 32 KiB. If 16 works, the failure
/// is SIZE-dependent (layout) and the ceiling can be raised carefully toward 64. If 16
/// ALSO breaks, the failure is triggered by NRX != 8 itself and the bug is in code that
/// assumes the small ring.
///
/// ⚠️ The depth is ALSO hardcoded in the EL0 scan stub (`gem_rx_stub`, syscall.s
/// `cmp x2, #N`). Both must change together.
/// RX ring depth = 128.
///
/// MEASUREMENT HISTORY (2000-frame burst on the isolated DUT link, `seen` counted):
///     NRX=8                    -> 213, rsr=0x07 (BNA|OVR)
///     NRX=64, one stub patched -> 16, RX DEAD   (the two-stub bug, not the depth)
///     NRX=16, one stub patched -> 16, RX DEAD   (same bug — this is what disproved the
///                                                ".bss layout collision" theory)
///     NRX=16, BOTH stubs       -> 221, rsr=0x07  (+4% only)
///     NRX=16 + TX budget 8192  -> 221            (TX stalls were NOT the throttle)
///     NRX=128                  -> (this step)
///
/// WHAT THE NUMBERS ACTUALLY SAY: the generator pushes 2000 frames in ~50 ms; the sensor
/// drained ~220 of them in that window, i.e. a drain rate around 4400 frames/s. The other
/// ~1780 were dropped AT THE WIRE by hardware because the ring had nowhere to put them —
/// which is why 14 further seconds of idle never raised the count. Buffering IS the limit,
/// but 16 was never going to matter: at 4400/s drain and a 50 ms burst you need a ring of
/// order 1800 to absorb it. Linux's DEFAULT_RX_RING_SIZE of 512
/// (drivers/net/ethernet/cadence/macb_main.c:58) is the considered number.
///
/// 128 is the CEILING IMPOSED BY THE EL0 GRANT, not a tuning choice: the isolated EL0 RX
/// driver is given exactly ONE 4 KiB Normal-NC page onto the descriptor ring
/// (map_user_nc at USER_VA_BASE+0x3000), and 4096/24 = 170 descriptors fit. 128 is the
/// largest power of two under that. Going beyond needs a multi-page EL0 grant, which is a
/// mapping change and its own piece of work.
///
/// ⚠️ THERE ARE TWO EL0 RX SCAN STUBS (gem_rx_stub AND gem_ids_stub — the PROD sensor loop
/// uses the latter). BOTH hardcode this depth. Updating only one silently strands every
/// descriptor past the stale bound: the ring fills, they are never recycled, BNA fires and
/// RX DIES. That cost two metal cycles; see syscall.s.
#[cfg(not(feature = "gem-deep-rx"))]
const NRX: usize = 128;
/// The AP image (`gem-deep-rx`): the EL0 grant ceiling does not apply (no EL0 GEM driver runs there).
#[cfg(feature = "gem-deep-rx")]
const NRX: usize = 512;
const RXBUF: usize = 2048;
// Extended-BD descriptor = 6 u32 words / 24 bytes: {addr_lo, ctrl} + {addr_hi,
// resvd} (DMA64) + {ts_1, ts_2} (PTP). RXEXT/TXEXT in DMACFG make the GEM use this
// wide format; the ring stride MUST match or the status writeback lands off. word0
// = addr_lo(+USED/WRAP), word1 = ctrl/status(len,SOF,EOF), word2 = addr_hi.
const DESC_W: usize = 6;
const DESC_SZ: usize = DESC_W * 4; // 24 bytes

/// RX ring + buffers, page-aligned, in kernel RAM (identity-mapped: VA == PA).
#[repr(C, align(4096))]
struct RxRing {
    desc: [[u32; DESC_W]; NRX], // 24-byte extended DMA64+PTP descriptors
    buf: [[u8; RXBUF]; NRX],
}
static mut RXRING: RxRing = RxRing {
    desc: [[0; DESC_W]; NRX],
    buf: [[0; RXBUF]; NRX],
};

/// TX ring depth. MUST be >= 2 — a one-entry ring is architecturally invalid on this
/// controller, proven by instrumentation on 2026-08-20 (`[P8-txdiag]`):
///
///   seq ok  w1_armed    tsr_pre tsr_post  w1_final     spins
///     2 OK  0x4000803c  0x0021  0x0021    0xc000803c     481
///     3 --  0x4000803c  0x0021  0x0021    0x4000803c  200000
///
/// The software-visible state at TSTART is BYTE-IDENTICAL on the succeeding and failing
/// frames — same armed descriptor, same TSR, and TSTART never changes TSR on either. The
/// differing variable is therefore INTERNAL to the GEM. With one descriptor carrying
/// WRAP, the controller's prefetch of "the next descriptor" ALIASES the descriptor it
/// just completed, so it holds a cached copy reading USED=1, rejects that frame, re-reads,
/// and the FOLLOWING kick sees a valid copy — a one-deep prefetch over a self-wrapping
/// ring gives exactly one frame of lag, i.e. the phase-locked 50% loss that was measured.
///
/// With NTX >= 2 the prefetch targets a DIFFERENT descriptor and cannot alias the active
/// one. Note this is about ring GEOMETRY, not about pipelining depth: the TX path here is
/// still fully synchronous (arm one, kick, poll to completion).
#[cfg(not(feature = "gem-async-tx"))]
const NTX: usize = 2;
/// ADR 0067 E2 (bench `gem-async-tx`): 64 descriptors, so frames queue behind one another instead of each waiting
/// for its own completion (see `txa`).
#[cfg(feature = "gem-async-tx")]
const NTX: usize = 64;
const TXBUF: usize = 2048;

/// TX ring + buffer, page-aligned, in kernel RAM (identity-mapped: VA == PA).
#[repr(C, align(4096))]
struct TxRing {
    desc: [[u32; DESC_W]; NTX], // 24-byte extended DMA64+PTP descriptors
    buf: [[u8; TXBUF]; NTX],
}
static mut TXRING: TxRing = TxRing {
    desc: [[0; DESC_W]; NTX],
    buf: [[0; TXBUF]; NTX],
};

// ── TX size/alignment sweep (feature `txsweep`, host-RAM DMA discriminator) ──────────
// A dedicated 8 KiB TX buffer, 4 KiB-aligned so `bus & 0xfff == off` for any offset ≤ 0xfff:
// the on-wire correlation of a failure to a DMA-address boundary (esp. the 256-byte
// RP1-AXI/PCIe-MPS boundary) is exact. tx_frame reads the override per frame instead of its
// own TXRING.buf, so the sweep rides the PROVEN arm/kick/poll path — only the buffer moves.
#[cfg(feature = "txsweep")]
#[repr(C, align(4096))]
struct SweepBuf {
    b: [u8; 8192],
}
#[cfg(feature = "txsweep")]
static mut SWEEPBUF: SweepBuf = SweepBuf { b: [0; 8192] };
#[cfg(feature = "txsweep")]
static mut TX_BUF_OVERRIDE: Option<(usize, u64)> = None;

/// (NC-alias write VA base, GEM-DMA bus base) of the 4 KiB-aligned sweep buffer.
#[cfg(feature = "txsweep")]
pub fn sweep_base() -> (usize, u64) {
    let pa = unsafe { core::ptr::addr_of!(SWEEPBUF) as usize };
    (pa + NC_VA, pa as u64 + DMA_BUS_OFFSET)
}
/// Point the NEXT tx_frame at `(write_va, bus)` instead of its own TXRING buffer; `None` restores.
#[cfg(feature = "txsweep")]
pub fn set_tx_override(o: Option<(usize, u64)>) {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(TX_BUF_OVERRIDE), o) };
}
/// Live TX status register (for per-frame sweep logging).
#[cfg(feature = "txsweep")]
pub fn read_tsr() -> u32 {
    r(GEM, TSR)
}
/// Live DMA-config register (for the sweep header line).
#[cfg(feature = "txsweep")]
pub fn read_dmacfg() -> u32 {
    r(GEM, DMACFG)
}
/// Live NCFGR (to confirm the JFRAME bit before/after enable_jumbo).
#[cfg(feature = "txsweep")]
pub fn read_ncfgr() -> u32 {
    r(GEM, NCFGR)
}
/// Enable jumbo frames exactly as Linux macb does for the RP1 GEM
/// (raspberrypi_rp1_config: MACB_CAPS_JUMBO): set NCFGR.JFRAME (bit 3) and program the
/// Jumbo Max Length register (GEM_JML = 0x048) = 10240. Without JFRAME the MAC's max-frame
/// gate sits at the standard 1518-on-wire and silently drops a longer TX post-DMA (clean
/// descriptor, no error) — the exact symptom the size sweep isolates. RE/TE live in NCR, not
/// NCFGR, so this read-modify-write does not disturb RX/TX enable.
/// Also REQUIRED for 802.1Q / QinQ on the WAN (task #26): a full 1500-B payload with one tag is 1522 B
/// on the wire (1526 with an S-tag) — past the standard gate, dropped silently on TX and RX.
#[allow(dead_code)] // RUN-2 proved jumbo was NOT the txsweep cause (retrigger race was); used for VLAN.
/// VLAN / QinQ frames (task #26): open the max-frame gate just enough — JFRAME with JML = 1536 (a QinQ
/// frame is 1526 B + FCS = 1530). Peer review COR-P1: JML 10240 with 2048-B RX buffers would let a long
/// frame span descriptors, each fragment then parsed as a standalone frame.
pub fn enable_vlan_frames() {
    const JML: usize = 0x048;
    const JFRAME: u32 = 1 << 3;
    w(GEM, NCFGR, r(GEM, NCFGR) | JFRAME);
    w(GEM, JML, 1536);
    unsafe { core::arch::asm!("dsb sy") };
}

pub fn enable_jumbo() {
    const JML: usize = 0x048;
    const JFRAME: u32 = 1 << 3;
    w(GEM, NCFGR, r(GEM, NCFGR) | JFRAME);
    w(GEM, JML, 10240);
    unsafe { core::arch::asm!("dsb sy") };
}

#[inline]
fn r(base: usize, off: usize) -> u32 {
    unsafe { read_volatile((base + off) as *const u32) }
}
#[inline]
fn w(base: usize, off: usize, v: u32) {
    unsafe { write_volatile((base + off) as *mut u32, v) };
}
/// Invalidate (only) a range — use BEFORE reading device-DMA'd data so the CPU
/// fetches fresh from DRAM. NOT clean+invalidate: the "clean" would push the
/// CPU's stale copy back over the device's write.
#[inline]
fn dc_ivac(addr: usize, len: usize) {
    let mut a = addr & !63;
    let end = addr + len;
    while a < end {
        unsafe { core::arch::asm!("dc ivac, {}", in(reg) a) };
        a += 64;
    }
    unsafe { core::arch::asm!("dsb sy") };
}
/// Clean (only) a range — use AFTER writing descriptors so the device sees them.
#[inline]
fn dc_cvac(addr: usize, len: usize) {
    let mut a = addr & !63;
    let end = addr + len;
    while a < end {
        unsafe { core::arch::asm!("dc cvac, {}", in(reg) a) };
        a += 64;
    }
    unsafe { core::arch::asm!("dsb sy") };
}
/// Clean+Invalidate a range — used ONCE on the descriptor region before we switch
/// to Non-Cacheable-alias access, so no stale cacheable copy of those bytes
/// survives (avoids a mismatched-attributes hazard).
#[inline]
fn dc_civac(addr: usize, len: usize) {
    let mut a = addr & !63;
    let end = addr + len;
    while a < end {
        unsafe { core::arch::asm!("dc civac, {}", in(reg) a) };
        a += 64;
    }
    unsafe { core::arch::asm!("dsb sy") };
}

const MAN: usize = 0x034; // PHY maintenance (MDIO)
const NSR_IDLE: u32 = 1 << 2; // MDIO idle (transaction complete)

/// Read PHY register `reg` at MDIO address `phy` via the GEM MAN register.
/// Requires NCR.MPE set + a valid MDC divider (done in rx_init). Returns the
/// 16-bit value, or 0xFFFF if the bus never idles / PHY absent (held in reset).
pub fn phy_read(phy: u32, reg: u32) -> u16 {
    // MAN: SOF=01, op=10(read), phy, reg, TA=10.
    let cmd = (0b01 << 30) | (0b10 << 28) | ((phy & 0x1f) << 23) | ((reg & 0x1f) << 18) | (0b10 << 16);
    w(GEM, MAN, cmd);
    let mut spins = 0u32;
    while r(GEM, NSR) & NSR_IDLE == 0 {
        spins += 1;
        if spins > 1_000_000 {
            return 0xFFFF;
        }
    }
    (r(GEM, MAN) & 0xffff) as u16
}

/// Write a PHY register via MAN.
pub fn phy_write(phy: u32, reg: u32, val: u16) {
    let cmd = (0b01 << 30) | (0b01 << 28) | ((phy & 0x1f) << 23) | ((reg & 0x1f) << 18) | (0b10 << 16) | (val as u32);
    w(GEM, MAN, cmd);
    let mut s = 0u32;
    while r(GEM, NSR) & NSR_IDLE == 0 {
        s += 1;
        if s > 1_000_000 {
            return;
        }
    }
}

/// Kick auto-negotiation and read PHY link state. Returns (bmcr, bmsr, anlpar)
/// where BMSR bit2 = link up (read twice to clear the latch), ANLPAR = partner
/// abilities. Enables MPE first. `phy` = MDIO address.
pub fn phy_link(phy: u32) -> (u16, u16, u16) {
    w(GEM, NCFGR, NCFGR_MDC_DIV128);
    w(GEM, NCR, NCR_MPE);
    // BMCR reg0: enable + restart auto-negotiation (bit12 | bit9).
    phy_write(phy, 0, 1 << 12 | 1 << 9);
    // Give autoneg time.
    for _ in 0..800_000_000u32 {
        core::hint::spin_loop();
    }
    let bmcr = phy_read(phy, 0);
    let _ = phy_read(phy, 1); // first read clears the latched-low link bit
    let bmsr = phy_read(phy, 1);
    let anlpar = phy_read(phy, 5);
    (bmcr, bmsr, anlpar)
}

/// Configure the BCM54210 RGMII internal delays for "rgmii-id" (RX+TX delay in
/// the PHY). RX via AUXCTL (reg 0x18, shadow MISC 0x07, RGMII_SKEW_EN bit8); TX
/// via SHD (reg 0x1c, shadow 0x03 = CLK_CTL, GTXCLK_EN bit9). RMW-preserving,
/// exactly as Linux bcm54xx_config_clock_delay().
pub fn phy_rgmii_id(phy: u32) {
    // RX delay: read MISC shadow, OR in WREN|SKEW_EN, write back (bits[2:0]=0x07).
    phy_write(phy, 0x18, 0x7007); // select MISC shadow for read
    let misc = phy_read(phy, 0x18) as u32;
    phy_write(phy, 0x18, (0x07 | misc | 0x8000 | 0x0100) as u16);
    // TX delay: read CLK_CTL shadow 0x03, OR in GTXCLK_EN, write back.
    phy_write(phy, 0x1c, 0x03 << 10); // select shadow 3 for read (WRITE bit clear)
    let shd = (phy_read(phy, 0x1c) & 0x3ff) as u32;
    phy_write(phy, 0x1c, (0x8000 | (0x03 << 10) | ((shd | 0x0200) & 0x3ff)) as u16);
}

/// Configure the BCM54210PE LEDs to green=link/speed, amber=activity — matching phy1
/// (RTL8111H) and the schematic wiring of the Waveshare CM5-DUAL-ETH-MINI. Returns
/// (LED-Selector-1 shadow0x0D before, after, PHY-status reg1) for verification.
///
/// Schematic-verified: PHY LED1 output -> CM5 Ethernet_nLED3 -> GREEN; PHY LED3 output
/// -> Ethernet_nLED2 -> AMBER. broadcom.c LEDS1 (shadow 0x0D): LED1 source = bits[3:0],
/// LED3 source = bits[7:4]; sources: LINKSPD1=0x0, ACTIVITYLED=0x3. So green(LED1)=
/// LINKSPD1(0x0), amber(LED3)=ACTIVITYLED(0x3) => shadow 0x0D = 0x0030. Shadow write via
/// reg 0x1C: bit15=WRITE | (shadow<<10) | (data & 0x3FF).
pub fn phy0_led_config(phy: u32) -> (u16, u16, u16) {
    w(GEM, NCR, NCR_MPE);
    // read current LED Selector 1 (shadow 0x0D).
    phy_write(phy, 0x1c, 0x0d << 10);
    let before = phy_read(phy, 0x1c) & 0x3ff;
    // The green pin turned out NOT to be LED1: configuring only LED Selector 1 (shadow 0x0D =
    // LED1[3:0]+LED3[7:4]) never made green solid (LINKSPD1 dark at 1G, LINKSPD2 flicker, FDX
    // flicker) while eth1 (solid green) is fixed — so end0's green is LED0 or LED2, which live
    // in LED Selector 2 (shadow 0x0E = LED0[3:0]+LED2[7:4]) that we never touched (they sat at
    // their POR "xmas-tree" default). Drive ALL FOUR LED sources = FDXLED(0x4) across BOTH
    // selectors: solid on for any full-duplex link, so whichever output is the green pin lights
    // SOLID. (Sources per Linux bcm-phy-lib.h: LINKSPD1=0x0,LINKSPD2=0x1,XMIT=0x2,ACT=0x3,FDX=0x4.)
    phy_write(phy, 0x1c, 0x8000 | (0x0d << 10) | 0x044); // LED1=FDX, LED3=FDX
    phy_write(phy, 0x1c, 0x8000 | (0x0e << 10) | 0x044); // LED0=FDX, LED2=FDX (Selector 2)
    // read back Selector 1.
    phy_write(phy, 0x1c, 0x0d << 10);
    let after = phy_read(phy, 0x1c) & 0x3ff;
    (before, after, phy_read(phy, 1))
}

/// Read the RP1 eth_cfg STATUS: RGMII link (bit0), speed (bits2:1), duplex (bit3).
pub fn link_status() -> u32 {
    r(ETH_CFG, 0x04)
}

/// Read the PHY's OWN link bit (BMSR reg1 bit2) — the RELIABLE wire-link signal. NOTE: on this
/// CM5 the RP1 `link_status()` RGMII bit reads 0 even at a negotiated 1G, so it is the WRONG gate;
/// the PHY BMSR is authoritative. This is CHEAP + SAFE to call in the running datapath: it does
/// NOT restart auto-negotiation (unlike `phy_link`) and does NOT write NCR/NCFGR — writing
/// `NCR=NCR_MPE` would CLEAR the RE/TE datapath enables (management-port-only), stalling RX/TX.
/// MDC divider + MPE were set at boot (`rx_init`), so a bare MDIO read is valid here. Reads BMSR
/// twice (the first read clears the latched-low bit). `phy` = MDIO address (0 = GEM PHY).
pub fn phy_link_up(phy: u32) -> bool {
    let _ = phy_read(phy, 1); // clear the latched-low link bit
    phy_read(phy, 1) & 0x0004 != 0
}

/// Diagnostics: PHY ID at MDIO addr 0 and 1 (reg2/reg3), plus the ETH_RST_N pin
/// level (RIO_IN bit4 of bank1) so we can see if the reset GPIO actually drove.
/// Enables MPE + MDC first. Returns (id_at0, id_at1, rst_pin_level).
pub fn diagnose() -> (u32, u32, u32) {
    w(GEM, NCFGR, NCFGR_MDC_DIV128);
    w(GEM, NCR, NCR_MPE);
    let id0 = ((phy_read(0, 2) as u32) << 16) | phy_read(0, 3) as u32;
    let id1 = ((phy_read(1, 2) as u32) << 16) | phy_read(1, 3) as u32;
    // RIO_IN (0x08) bit ETH_RST_IDX = current level of the reset pin.
    let rin = unsafe { read_volatile((RP1_RIO1 + 0x08) as *const u32) };
    let rst_level = (rin >> ETH_RST_IDX) & 1;
    (id0, id1, rst_level)
}

/// Probe: confirm the GEM block is reachable and report link. Non-destructive.
/// Returns (ncfgr, dmacfg_or_id, eth_cfg_status).
pub fn probe() -> (u32, u32, u32) {
    (r(GEM, NCFGR), r(GEM, DMACFG), link_status())
}

/// Deassert the PHY reset (ETH_RST_N = RP1 GPIO32, active-low): funcsel the pad
/// to software GPIO (RIO), enable its output driver, drive low (assert), hold
/// ≥5 ms, then high (release). Correct bank-1 addresses.
fn phy_reset() {
    let bit: u32 = 1 << ETH_RST_IDX;
    unsafe {
        // Pad: clear OD (output-disable, bit7), set IE (input-enable, bit6).
        let pad = (RP1_PADS1 + 4 + 4 * ETH_RST_IDX) as *mut u32;
        let v = read_volatile(pad);
        write_volatile(pad, (v & !0x80) | 0x40);
        // Route the pad to software GPIO: IO_BANK1 GPIO32_CTRL funcsel = 5.
        let ctrl = (RP1_IO_BANK1 + 8 * ETH_RST_IDX + 4) as *mut u32;
        write_volatile(ctrl, (read_volatile(ctrl) & !0x1f) | 5);
        // Normal read-modify-write on RIO OUT(0x00)/OE(0x04) (not atomic alias).
        let out = RP1_RIO1 as *mut u32;
        let oe = (RP1_RIO1 + 0x04) as *mut u32;
        write_volatile(oe, read_volatile(oe) | bit); // output enable
        write_volatile(out, read_volatile(out) & !bit); // LOW = reset asserted
        for _ in 0..3_000_000u32 {
            core::hint::spin_loop();
        } // ≥5 ms
        write_volatile(out, read_volatile(out) | bit); // HIGH = reset released
        let _ = (RIO_SET, RIO_CLR);
    }
}

/// Dump the ETH_RST_N GPIO register state (CTRL, PAD, RIO OUT/OE/IN) so we can
/// see exactly what landed. Returns (ctrl, pad, rio_out, rio_oe, rio_in).
pub fn gpio_dump() -> (u32, u32, u32, u32, u32) {
    unsafe {
        (
            read_volatile((RP1_IO_BANK1 + 8 * ETH_RST_IDX + 4) as *const u32),
            read_volatile((RP1_PADS1 + 4 + 4 * ETH_RST_IDX) as *const u32),
            read_volatile(RP1_RIO1 as *const u32),
            read_volatile((RP1_RIO1 + 0x04) as *const u32),
            read_volatile((RP1_RIO1 + 0x08) as *const u32),
        )
    }
}

/// Wait up to ~`ms` for the RGMII link (eth_cfg.STATUS bit0). Returns the final
/// status word. Gives the PHY time to auto-negotiate after reset-release.
pub fn wait_link(ms: u32) -> u32 {
    let mut st = 0;
    for _ in 0..ms {
        st = link_status();
        if st & 1 != 0 {
            return st;
        }
        for _ in 0..400_000u32 {
            core::hint::spin_loop();
        } // ~1 ms
    }
    st
}

/// Enable the RP1 clk_eth (tx clock). pclk/hclk (clk_sys) is always-on.
fn enable_clocks() {
    // CLK_ETH_CTRL = 0x064; ENABLE = bit11. Leave DIV/SEL as firmware set them.
    let ctrl = RP1_CLK + 0x064;
    unsafe {
        let v = read_volatile(ctrl as *const u32) | (1 << 11);
        write_volatile(ctrl as *mut u32, v);
    }
}

/// Bring up polled RX end to end. Returns (ring, phy_auxstatus, eth_cfg_status).
/// Configures the PHY (reset, rgmii-id delays, autoneg), reads the negotiated
/// speed, sets the MAC to gigabit if needed, forces the RP1 speed override, and
/// arms the RX ring.
pub fn rx_init() -> (usize, u16, u32) {
    enable_clocks();
    // Open the PCIe inbound DMA window BEFORE the GEM starts DMAing.
    pcie_inbound_window();
    phy_reset();

    // Bring MDIO up (MPE + MDC), set the rgmii-id delays, then kick auto-neg.
    w(GEM, NCFGR, NCFGR_MDC_DIV128);
    w(GEM, NCR, NCR_MPE);
    phy_rgmii_id(0);
    phy_write(0, 0, (1 << 12) | (1 << 9)); // BMCR: autoneg enable + restart
    // Wait for link (PHY BMSR reg1 bit2) up to ~3 s.
    let mut auxstat = 0u16;
    for _ in 0..3000 {
        if phy_read(0, 1) & (1 << 2) != 0 {
            auxstat = phy_read(0, 0x19); // aux status: speed in bits[10:8]
            break;
        }
        for _ in 0..400_000u32 {
            core::hint::spin_loop();
        }
    }
    let speed_code = (auxstat >> 8) & 0x7; // 7=1000/full, 5=100/full, ...
    let is_gig = speed_code >= 6; // 110/111 = 1000
    // RP1 eth_cfg CLKGEN (0x14): force MAC-side speed (BCM54210 sends no RGMII
    // in-band status). SPEED_OVERRIDE_EN=bit3, SPEED_OVERRIDE[1:0]: 2=1G,1=100.
    let clkgen = r(ETH_CFG, 0x14);
    let spd_ovr = if is_gig { 2 } else { 1 };
    w(ETH_CFG, 0x14, (clkgen & !0x3) | (1 << 3) | spd_ovr);

    // Descriptor ring physical base (for RBQP); == addr_of!(RXRING.desc[0]).
    let ring = unsafe { core::ptr::addr_of!(RXRING.desc) as usize };
    // Drop any cacheable copy of the descriptor region, then build the ring ONLY
    // through the Non-Cacheable alias (coherent with the GEM — no clean-clobber of
    // the status word). Buffers stay cacheable (invalidated before reading).
    dc_civac(ring, NRX * DESC_SZ);
    for i in 0..NRX {
        let bufpa = unsafe { core::ptr::addr_of!(RXRING.buf[i]) as u64 };
        let bus = bufpa + DMA_BUS_OFFSET;
        let mut w0 = (bus as u32) & !0x3; // low addr; USED=0 (hw-owned)
        if i == NRX - 1 {
            w0 |= RXD_WRAP;
        }
        let dphys = unsafe { core::ptr::addr_of!(RXRING.desc[i]) as usize };
        let d = nc_desc(dphys); // Non-Cacheable alias pointer
        unsafe {
            write_volatile(d.add(0), w0);
            write_volatile(d.add(1), 0); // ctrl/status — GEM fills len/SOF/EOF on RX
            write_volatile(d.add(2), (bus >> 32) as u32); // addr high (= 0x10)
            write_volatile(d.add(3), 0); // resvd
            write_volatile(d.add(4), 0); // ts_1 (PTP)
            write_volatile(d.add(5), 0); // ts_2 (PTP)
        }
    }
    unsafe { core::arch::asm!("dsb sy") }; // ensure the ring is in DRAM before RE

    // AUDIT M-6: the RX *payload* buffers live in kernel .bss and are Normal-WB
    // cacheable. The boot stub zeroes .bss with caches on, so they can hold DIRTY
    // lines. This driver only ever INVALIDATES, and only at read time over the
    // copied range (dc_ivac in poll_rx). If a dirty line is evicted after the GEM
    // has DMA'd a frame into that address, the eviction writes stale bytes OVER the
    // received data — silent, timing-dependent frame corruption which the IDS then
    // fail-closes to DROP, i.e. packet loss that masquerades as a detection.
    // Clean+invalidate the whole pool once, before reception is enabled.
    let bufpool = unsafe { core::ptr::addr_of!(RXRING.buf) as usize };
    dc_civac(bufpool, NRX * RXBUF);

    // Quiesce, mask IRQs (polled), configure DMA64 + RX buffer size, ring base.
    w(GEM, NCR, 0);
    w(GEM, IDR, 0xffff_ffff);
    let _ = r(GEM, RSR);
    w(GEM, RSR, RSR_BNA | RSR_REC); // clear sticky status
    let rxbs = (RXBUF / 64) as u32; // RX buffer size in 64-byte units
    // ADDR64 + RX/TX extended-BD mode (6-word descriptors, required for the word1
    // status writeback on this PTP-capable GEM) + full-SF buffer sizing + INCR16
    // burst => 0x70200710. Matches the mainline macb config that works on metal.
    // NOTE (2026-09-09 metal): large-frame TX (>90B) does NOT reach the wire on this RP1
    // integration even though the descriptor completes CLEAN (USED, no TX-error bits
    // 27/28/29). INCR8 was tried and did NOT fix it — so the cause is NOT the AMBA read
    // burst; it is a TX-BUFFER DMA-READ DATA-INTEGRITY issue (the GEM egresses a corrupt/
    // bad-FCS frame the host NIC drops in HW). Tracked as the remaining GEM-TX gap; the
    // config here is restored to the mainline-matching INCR16.
    w(GEM, DMACFG,
        DMACFG_ADDR64 | DMACFG_RXEXT | DMACFG_TXEXT
            | DMACFG_RXBMS | DMACFG_TXPBMS | (rxbs << 16) | 0x10);
    // GEM AXI Max Pipeline (AMP, 0x054) — RP1-SPECIFIC, and my driver NEVER set it before. The
    // RP1 macb DT (`rp1.dtsi` rp1_eth) programs ar2r-max-pipe=8 / aw2w-max-pipe=8 / use-aw2b-fill,
    // via gem_init_axi()'s read-modify-write. AR2R_MAX_PIPE[7:0] is the AXI READ-to-read pipeline
    // depth — literally the TX read path (GEM reads the frame from host RAM over the RP1 PCIe EP).
    // RMW like Linux: preserve other bits, set the three RP1 fields. ⚠️ NOTE (metal 2026-09-09):
    // adding this did NOT fix the >90B TX blocker (large frames still don't reach the wire, clean
    // descriptor) — so the AXI read-pipeline depth is NOT the cause. Kept because it is the correct
    // RP1 config regardless; the remaining suspect is the RP1 PCIe-EP outbound read/completion path
    // (below the GEM registers, likely firmware-provisioned). Next: relocate TX buffer to RP1 SRAM.
    let amp = (r(GEM, AMP) & !0x0001_FFFF) | (0x08) | (0x08 << 8) | (1 << 16);
    w(GEM, AMP, amp);
    let ringbus = ring as u64 + DMA_BUS_OFFSET;
    w(GEM, RBQPH, (ringbus >> 32) as u32); // high FIRST
    w(GEM, RBQP, ringbus as u32);
    // MAC: promiscuous + broadcast, MDC divider, full-duplex, and GIGABIT mode
    // if the link negotiated 1G (required — 1000BASE-T RX is DDR-sampled).
    let mut ncfgr = NCFGR_CAF | NCFGR_MDC_DIV128 | NCFGR_FD | NCFGR_DBW128;
    if is_gig {
        ncfgr |= NCFGR_GBE;
    }
    w(GEM, NCFGR, ncfgr);
    w(GEM, NCR, NCR_RE | NCR_TE | NCR_MPE);
    (ring, auxstat, link_status())
}

/// Re-sync the MAC to the PHY's negotiated speed after a link change (Linux phylib does this on every
/// link-up). `rx_init` chose the speed once at boot: with no cable then, the PHY reported nothing, the MAC
/// stayed in 100M mode, and a cable plugged later at 1G received NOTHING (metal 2026-11-08: plug-after-boot
/// left the WAN and the management VLAN dead until a power-cycle). Returns Some(is_gig) when the link is up
/// (and whether anything changed), None when there is no link.
pub fn sync_speed() -> Option<(bool, bool)> {
    if !phy_link_up(0) {
        return None;
    }
    let auxstat = phy_read(0, 0x19);
    let is_gig = ((auxstat >> 8) & 0x7) >= 6;
    let clkgen = r(ETH_CFG, 0x14);
    let spd_ovr = if is_gig { 2 } else { 1 };
    let want_clk = (clkgen & !0x3) | (1 << 3) | spd_ovr;
    let ncfgr = r(GEM, NCFGR);
    let want_ncfgr = if is_gig { ncfgr | NCFGR_GBE } else { ncfgr & !NCFGR_GBE };
    let changed = want_clk != clkgen || want_ncfgr != ncfgr;
    if changed {
        w(ETH_CFG, 0x14, want_clk);
        w(GEM, NCFGR, want_ncfgr);
    }
    Some((is_gig, changed))
}

/// Poll the RX ring once. Returns Some((len, w0, w1, w2, w3)) with the raw
/// descriptor words for diagnosis, and fills `out` with the frame. None = none.
pub fn poll_rx(out: &mut [u8]) -> Option<(usize, u32, u32, u32, u32)> {
    // Rotating consumer index across calls.
    static mut IDX: usize = 0;
    #[cfg(feature = "gem-bna-test")]
    if bna_test::step(unsafe { &mut *core::ptr::addr_of_mut!(IDX) }) {
        return None; // the test holds the ring (BNA injection)
    }
    let i = unsafe { IDX % NRX };
    let dphys = unsafe { core::ptr::addr_of!(RXRING.desc[i]) as usize };
    let dptr = nc_desc(dphys); // Non-Cacheable alias — coherent with the GEM, no cache maintenance
    let w0 = unsafe { read_volatile(dptr.add(0)) };
    if w0 & RXD_USED == 0 {
        return None; // still HW-owned: no frame yet
    }
    // NC memory is coherent: the status word (word1: len/SOF/EOF) written by the GEM before it set USED is visible
    // once USED is - but only if word1 is READ after word0. Audit B1 (2026-12-09): two loads from Normal memory may be
    // satisfied out of order, so without a barrier word1 could be sampled before the USED word (a stale length).
    unsafe { core::arch::asm!("dmb oshld", options(nostack, preserves_flags)) };
    let ctrl = unsafe { read_volatile(dptr.add(1)) };
    let w2 = unsafe { read_volatile(dptr.add(2)) };
    let w3 = unsafe { read_volatile(dptr.add(3)) };
    let desc_len = (ctrl & RXD_FRMLEN) as usize;
    let bufpa = unsafe { core::ptr::addr_of!(RXRING.buf[i]) as usize };
    // Copy exactly the GEM-reported frame length. L-13/XC-16: when the descriptor
    // reports NO length (word1==0), do NOT fabricate a full-buffer frame — that fed
    // the IDS ~1600 bytes of mostly-stale buffer as if it were a real frame,
    // manufacturing a false detection. Copy nothing and report len=0; the slot is
    // still recycled below, and the caller treats len==0 as "no valid frame". The
    // authoritative IDS path uses rx_desc_status() (M-7), which also rejects len==0.
    let copy_n = desc_len.min(out.len()).min(RXBUF);
    dc_ivac(bufpa, copy_n); // buffers stay cacheable — invalidate before reading DMA'd data
    for k in 0..copy_n {
        out[k] = unsafe { read_volatile((bufpa + k) as *const u8) };
    }
    let len = copy_n;
    #[cfg(feature = "gem-bna-test")]
    bna_test::count();
    // Recycle: clear USED in word0 through the NC alias — the write goes straight
    // to DRAM (coherent), so there is no cache clean and no false-sharing clobber
    // of a neighbour's status. Leave word1 for the GEM to overwrite next RX.
    unsafe {
        let bus = bufpa as u64 + DMA_BUS_OFFSET;
        let mut nw0 = (bus as u32) & !0x3; // USED=0 (hw-owned)
        if i == NRX - 1 {
            nw0 |= RXD_WRAP;
        }
        write_volatile(dptr.add(0), nw0);
        core::arch::asm!("dsb sy"); // ensure the re-arm reaches DRAM before the GEM re-reads
        IDX = IDX.wrapping_add(1);
    }
    Some((len, w0, ctrl, w2, w3))
}

/// MVP plan B4 (BENCH only, feature `gem-bna-test`): does this GEM reset its RX queue pointer to the ring base when
/// NCR.RE is bounced? `rx_bna_recover` bounces RE after a drain; if the hardware restarts at descriptor 0 while the
/// software index is elsewhere, the poll would wait on the wrong slot. Triggered by one 1248-byte frame (a
/// `ping -s 1206` to the WAN address) under a ping flood:
/// 1. RX is held until the ring has been full for 1 s (3-15 s): BNA latches (`rsr`, used descriptors);
/// 2. 3 s of normal polling with no recovery: do frames keep coming once the ring is drained?
/// 3. with the software index away from 0 and caught up, RE is bounced and the ring is held 200 ms: which slot did
///    the hardware fill first, the software index or 0? A reset to 0 re-syncs the index (and says so).
#[cfg(feature = "gem-bna-test")]
mod bna_test {
    use super::*;
    static mut ST: u8 = 0;
    static mut T: u64 = 0;
    static mut FRAMES: u32 = 0;
    static mut R1: (u32, usize, usize) = (0, 0, 0);
    static mut IDXB: usize = 0;

    fn ms() -> u64 {
        let (c, f): (u64, u64);
        unsafe {
            core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) c, options(nomem, nostack));
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack));
        }
        c.saturating_mul(1000) / f.max(1)
    }
    fn desc0(i: usize) -> u32 {
        let d = nc_desc(unsafe { core::ptr::addr_of!(RXRING.desc[i]) as usize });
        unsafe { read_volatile(d.add(0)) }
    }
    fn desc1(i: usize) -> u32 {
        let d = nc_desc(unsafe { core::ptr::addr_of!(RXRING.desc[i]) as usize });
        unsafe { read_volatile(d.add(1)) }
    }
    fn used(i: usize) -> bool {
        desc0(i) & RXD_USED != 0
    }
    fn nused() -> usize {
        (0..NRX).filter(|&i| used(i)).count()
    }

    /// A frame was handed to the caller (phase 2 counts them).
    pub fn count() {
        unsafe {
            if ST == 2 {
                FRAMES += 1;
            }
        }
    }

    /// True = hold the ring (the poll returns no frame).
    pub fn step(idx: &mut usize) -> bool {
        let now = ms();
        let i = *idx % NRX;
        unsafe {
            match ST {
                0 => {
                    if used(i) && (desc1(i) & RXD_FRMLEN) as usize == 1248 {
                        ST = 1;
                        T = now;
                        crate::_print(format_args!(" [B4-BNA] trigger seen at slot {}: holding RX until the ring is full (3-15 s)\n", i));
                    }
                    false
                }
                1 => {
                    // hold until the ring is full and has stayed full 1 s (BNA latched), at least 3 s, at most 15 s
                    static mut FULL_AT: u64 = 0;
                    if FULL_AT == 0 && nused() == NRX {
                        FULL_AT = now;
                    }
                    if now < T + 15_000 && (now < T + 3000 || FULL_AT == 0 || now < FULL_AT + 1000) {
                        return true;
                    }
                    R1 = (r(GEM, RSR), nused(), i);
                    w(GEM, RSR, RSR_BNA | RSR_REC); // W1C: phase 2 sees only new conditions
                    ST = 2;
                    T = now;
                    FRAMES = 0;
                    false
                }
                2 => {
                    if now < T + 3000 {
                        return false;
                    }
                    ST = 3;
                    T = now;
                    let rsr2 = r(GEM, RSR);
                    crate::_print(format_args!(" [B4-BNA] held: rsr=0x{:x} used={}/{} at slot {} | then 3 s with no recovery: {} frames, rsr=0x{:x}\n",
                        R1.0, R1.1, NRX, R1.2, FRAMES, rsr2));
                    false
                }
                3 => {
                    // wait until the software index is away from 0 and caught up (the hardware waits at it)
                    if i == 0 || used(i) {
                        if now > T + 10_000 {
                            ST = 5;
                            crate::_print(format_args!(" [B4-BNA] INCONCLUSIVE: the ring never caught up away from slot 0 in 10 s\n"));
                        }
                        return false;
                    }
                    let ncr = r(GEM, NCR);
                    w(GEM, NCR, ncr & !NCR_RE);
                    core::arch::asm!("dsb sy");
                    w(GEM, NCR, ncr | NCR_RE);
                    IDXB = i;
                    T = now;
                    ST = 4;
                    true
                }
                4 => {
                    if now < T + 200 {
                        return true;
                    }
                    ST = 5;
                    let (at_idx, at_0, n) = (used(IDXB), used(0), nused());
                    // Decisive only when the two cases cannot overlap (review 2026-12-09): n frames from slot 0 must
                    // not reach slot IDXB, and n frames from IDXB must not wrap round to slot 0.
                    let decisive = n > 0 && n < IDXB && IDXB + n <= NRX;
                    let reset = decisive && !at_idx && at_0;
                    let kept = decisive && at_idx && !at_0;
                    if reset {
                        *idx = 0; // re-sync to where the hardware restarted
                    }
                    crate::_print(format_args!(" [B4-BNA] RE bounced with the index at slot {}: after 200 ms {} slots filled, slot {} filled={} slot 0 filled={} => {}\n",
                        IDXB, n, IDXB, at_idx, at_0,
                        if reset { "the hardware RESTARTED AT THE RING BASE (index re-synced to 0)" } else if kept { "the hardware KEPT ITS POINTER (no re-sync needed)" } else if n == 0 { "INCONCLUSIVE (no frame in 200 ms)" } else { "INCONCLUSIVE (the frame count lets both cases fill these slots; rerun with fewer frames or a later index)" }));
                    false
                }
                _ => false,
            }
        }
    }
}

/// RX "buffer not available" recovery. The 128-slot ring is armed in P8 and nobody drains
/// it through P9 + the whole WiFi bring-up, so on a live LAN it is full (RSR.BNA latched)
/// by the time the uplink polls it. Linux macb recovers RXUBR/BNA by bouncing NCR.RE; this
/// GEM revision's behaviour after a bare drain is unproven, so do the same: W1C the status
/// and bounce RE. Returns (bna_was_set, rsr_before). Call after draining the ring.
pub fn rx_bna_recover() -> (bool, u32) {
    let rsr = r(GEM, RSR);
    let bna = rsr & RSR_BNA != 0;
    if rsr & (RSR_BNA | RSR_REC) != 0 {
        w(GEM, RSR, rsr & (RSR_BNA | RSR_REC)); // W1C
    }
    if bna {
        let ncr = r(GEM, NCR);
        w(GEM, NCR, ncr & !NCR_RE);
        unsafe { core::arch::asm!("dsb sy") };
        w(GEM, NCR, ncr | NCR_RE);
    }
    (bna, rsr)
}

/// Arm the TX ring. NCR.TE is already enabled by rx_init; here we point the GEM
/// at our single-descriptor TX ring and mark it USED (idle, nothing to send) so
/// a stray TSTART can't transmit garbage. Call once after rx_init.
pub fn tx_init() {
    let dphys = unsafe { core::ptr::addr_of!(TXRING.desc) as usize }; // physical ring base (for TBQP)
    dc_civac(dphys, NTX * DESC_SZ); // drop cacheable copies; access via NC alias hereafter
    // Same for the TX BUFFERS: tx_frame writes each outgoing frame through the NON-CACHEABLE
    // alias (like the descriptors), so the GEM DMA-reads EXACTLY the bytes the CPU wrote — no
    // clean-to-PoC gap. Drop any cacheable copies ONCE here to avoid a mismatched-attributes
    // hazard (metal 2026-09-09: large-frame TX egressed corrupt/undelivered with the old
    // cacheable-write + dc_cvac path while ≤90B frames survived).
    let bphys = unsafe { core::ptr::addr_of!(TXRING.buf) as usize };
    dc_civac(bphys, NTX * TXBUF);
    // Arm EVERY descriptor as idle (USED=1 = software owns it, nothing to send), each
    // pointing at its OWN buffer, with WRAP on the LAST one only. WRAP marks the end of
    // the ring; putting it on any earlier descriptor truncates the ring to that length.
    for i in 0..NTX {
        let bus = unsafe { core::ptr::addr_of!(TXRING.buf[i]) as u64 } + DMA_BUS_OFFSET;
        let d = nc_desc(dphys + i * DESC_SZ);
        let wrap = if i == NTX - 1 { TXD_WRAP } else { 0 };
        unsafe {
            write_volatile(d.add(0), bus as u32);
            write_volatile(d.add(1), TXD_USED | wrap); // idle; WRAP only on the last slot
            write_volatile(d.add(2), (bus >> 32) as u32); // addr high (= 0x10)
            write_volatile(d.add(3), 0); // resvd
            write_volatile(d.add(4), 0); // ts_1 (PTP)
            write_volatile(d.add(5), 0); // ts_2 (PTP)
        }
    }
    unsafe {
        core::arch::asm!("dsb sy");
        core::ptr::write_volatile(core::ptr::addr_of_mut!(TX_SLOT), 0);
    }
    // 2026-12-10: the asynchronous transmitter's tail and in-flight count restart with the ring. `tx_init` runs
    // again at uplink bring-up, after frames were already sent; only the head went back to slot 0, so the tail
    // pointed at idle slots ahead of it from then on (see `txa::service`).
    #[cfg(feature = "gem-async-tx")]
    txa::ring_reset();
    let ringbus = dphys as u64 + DMA_BUS_OFFSET;
    w(GEM, TBQPH, (ringbus >> 32) as u32); // high FIRST
    w(GEM, TBQP, ringbus as u32);
}

/// Transmit one frame out end0 (synchronous: kick TSTART, poll TX completion).
/// Returns Some(tx_ctrl) — the completed descriptor status word (USED set) — or
/// None on timeout. This is the IPS enforcement primitive: the datapath calls it
/// ONLY for frames whose BPF verdict is PASS; a DROP frame is simply never sent,
/// so the verdict now acts on the wire instead of only being logged.
pub fn tx_frame(bytes: &[u8]) -> Option<u32> {
    #[cfg(feature = "gem-async-tx")]
    if txa::on() {
        return txa::send(bytes);
    }
    let n = bytes.len().min(TXBUF);
    // Advance the slot BEFORE arming so consecutive frames use different descriptors —
    // the whole point of NTX>=2 (see the NTX doc comment).
    let slot = unsafe {
        let sl = core::ptr::read_volatile(core::ptr::addr_of!(TX_SLOT));
        core::ptr::write_volatile(core::ptr::addr_of_mut!(TX_SLOT), (sl + 1) % NTX);
        sl
    };
    // Determine (a) the CPU virtual address to WRITE the frame bytes into and (b) the `bus`
    // address the GEM DMA READS from (descriptor word0/word2).
    //
    // ⚠️ DISCRIMINATOR EXPERIMENT (feature `txsram`, 2026-09-09): route the TX frame through RP1's
    // INTERNAL 64 KB shared SRAM instead of BCM2712 host RAM. The GEM (an RP1-internal AXI4 master)
    // reads the SRAM at its RP1-SYSTEM address 0xC0_4040_0000 (per rp1.dtsi `sram@...` + datasheet
    // §2.3.1 "40-bit internal masters use the System Addr Bases"), which decodes INSIDE the RP1
    // fabric and NEVER crosses the PCIe endpoint. The CPU fills it through the RP1 window at
    // 0x1C_0040_0000. Slot k at offset k*TXBUF (both < the 0xFF00 firmware-mailbox reservation).
    // If large frames egress under this ⇒ the GEM/MAC/PHY are fine and the fault is the
    // BCM2712↔RP1 PCIe read-completion path. If they still fail ⇒ the fault is inside GEM/RP1.
    //
    // Normal path: host RAM via the NC alias (bufpa + NC_VA) for the write, `bufpa + DMA_BUS_OFFSET`
    // (the PCIe bus base 0x10_00000000) for the GEM read.
    #[cfg(feature = "txsram")]
    let (write_va, bus) = (0x1C_0040_0000usize + slot * TXBUF, 0xC0_4040_0000u64 + (slot * TXBUF) as u64);
    #[cfg(not(feature = "txsram"))]
    let (write_va, bus) = {
        let bufpa = unsafe { core::ptr::addr_of!(TXRING.buf[slot]) as usize };
        (bufpa + NC_VA, bufpa as u64 + DMA_BUS_OFFSET)
    };
    // Sweep override (feature `txsweep`): if the caller has staged a (write_va, bus) via
    // set_tx_override, transmit from THAT buffer instead — the size/alignment discriminator.
    #[cfg(feature = "txsweep")]
    let (write_va, bus) =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(TX_BUF_OVERRIDE)) }.unwrap_or((write_va, bus));
    unsafe {
        let dst = write_va as *mut u8;
        for k in 0..n {
            core::ptr::write_volatile(dst.add(k), bytes[k]);
        }
        core::arch::asm!("dsb sy"); // frame bytes visible to the GEM before the descriptor is armed
    }
    let dphys = unsafe { core::ptr::addr_of!(TXRING.desc) as usize } + slot * DESC_SZ;
    let d = nc_desc(dphys); // NC alias — coherent, no descriptor cache maintenance
    let wrap = if slot == NTX - 1 { TXD_WRAP } else { 0 };
    unsafe {
        write_volatile(d.add(0), bus as u32); // word0 addr_lo
        write_volatile(d.add(2), (bus >> 32) as u32); // word2 addr_hi
        // Audit B2 (2026-12-09): the address words are visible before the ownership word. Normal Non-Cacheable stores
        // may be reordered; a GEM already walking the ring (async TX, a prefetch) could see USED=0 with a stale address.
        core::arch::asm!("dmb oshst", options(nostack, preserves_flags));
        // word1: length | LAST | (WRAP only on the last slot), USED=0 — hand the
        // descriptor to HW. The GEM auto-pads to the 60B minimum and appends the FCS.
        write_volatile(d.add(1), (n as u32 & RXD_FRMLEN) | TXD_LAST | wrap);
        core::arch::asm!("dsb sy"); // ensure the armed descriptor is in DRAM before TSTART
    }
    // Clear any status latched by the PREVIOUS frame before kicking. TSR error bits are
    // sticky and halting: leaving one set means this transmit — and every one after it —
    // silently never completes. The 2026-08-20 CM5 run showed ~7-9% of PASS frames
    // failing in CLUSTERS, which is the signature of a latched halt rather than a
    // per-frame probability: TX stops, a run of frames times out, something incidentally
    // restarts it, then a clean stretch (48 consecutive successes were observed).
    let pre = r(GEM, TSR);
    if pre & TSR_W1C != 0 {
        w(GEM, TSR, pre & TSR_W1C); // W1C — never write TSR_TGO (read-only status)
    }
    // RECOVER HERE — AFTER the descriptor is armed, BEFORE the kick. Ordering is the
    // whole point, and two metal runs proved it:
    //
    // With NTX=1 the GEM finishes a frame, advances into the (now idle, USED=1)
    // descriptor, latches UBR and HALTS. That happens after EVERY transmit — depth alone
    // would not change it, because tx_frame arms exactly ONE descriptor and waits, so the
    // controller always advances into an unarmed slot whatever the ring size.
    //
    // Restarting at the wrong moment does not help:
    //   * restart AFTER COMPLETION (34122ea) re-enabled TE while the descriptor still
    //     read USED=1, so the engine immediately re-latched UBR and halted again before
    //     the next frame — burst measured 100/200, last_tsr=0x08;
    //   * NO restart at all (93dcbfd) left the halt standing, so the next frame's TSTART
    //     hit a dead engine and only its TIMEOUT recovered — burst measured 100/200,
    //     last_tsr=0x01.
    // Same 50% alternation from opposite policies, one root cause.
    //
    // Here the descriptor is ALREADY armed (USED=0, real work present), so bringing TE
    // back up gives the controller something to find instead of an idle slot to re-halt
    // on. RE stays up throughout: a TX-side recovery must never interrupt RX, which is
    // the detection path.
    if pre & TSR_HALTING != 0 {
        w(GEM, NCR, NCR_RE | NCR_MPE);
        unsafe { core::arch::asm!("dsb sy") };
        w(GEM, NCR, NCR_RE | NCR_TE | NCR_MPE);
    }
    // KICK, THEN RETRIGGER WHILE POLLING.
    //
    // Hardware behaviour of this controller (also handled by the Linux macb driver): a TSTART write
    // made while the transmitter is still going (TSR.TGO set) may have no effect, so the start must
    // be issued again once the transmitter has stopped.
    //
    // A TSTART write CAN BE SILENTLY DROPPED by the hardware. Linux expects this: it
    // notes the condition via TSR.TGO (transmitter still going) and has the TCOMP/TXUBR
    // IRQ retrigger the queue (macb_main.c:2058), where macb_tx_restart() re-reads TBQP,
    // compares the controller's consumer position against the software head, and
    // RE-ISSUES TSTART if the controller has not caught up (macb_main.c:1834-1843).
    //
    // heqk kicked exactly once and then polled for ~50 ms. A dropped kick therefore
    // produced a frame that never started, a full-budget timeout, and a reported failure
    // — while the NEXT frame's kick (by then the engine has settled) succeeded. That is
    // the deterministic 50% alternation, and it is frame-sequential, which is why it
    // appeared identically at NTX=1 and NTX=2.
    //
    // This path has no interrupts, so the synchronous equivalent of Linux's IRQ
    // retrigger is to re-issue TSTART periodically while waiting.
    //
    // ⚠️ DO NOT convert these NCR writes to a read-modify-write (NCR |= TSTART) even
    // though that is what macb does. It was tried and it BROKE TRANSMISSION COMPLETELY:
    // the burst went 0 sent / 200 FAILED with TSR reading 0x0000 on every frame — no
    // TXCOMP, no UBR, no TGO, i.e. the transmitter was not running AT ALL. NCR readback
    // is not trustworthy on this integration (TSTART is self-clearing, and the readback
    // did not carry TE), so `readback | TSTART` left TE CLEAR and disabled the
    // transmitter. The explicit write below guarantees RE|TE|MPE are set every time.

    w(GEM, NCR, NCR_RE | NCR_TE | NCR_MPE | NCR_TSTART); // kick the TX DMA
    // Poll for completion: HW sets USED (bit31) in word1 when the frame is out.
    let mut spins = 0u32;
    loop {
        if spins != 0 && spins % RETRIGGER_SPINS == 0 {
            // The kick may have been dropped (see above). Re-issue it — BUT ONLY IF THE
            // TRANSMITTER IS IDLE (TSR.TGO clear). Linux macb (macb_main.c:2517) does the
            // same: it notes `if (TSR & TGO) tx_pending = 1;` and does NOT blindly re-issue
            // TSTART while the transmit-go bit is set, because re-kicking mid-transmit
            // disturbs an in-flight DMA.
            //
            // METAL 2026-09-09 (the txsweep run): full-size frames (>~1512 B) take LONGER
            // than RETRIGGER_SPINS=512 spins to complete, so the unconditional re-kick fired
            // DURING a legitimate transmit and produced a PERFECT pass/fail POSITIONAL
            // alternation at the boundary — 1512✓ 1514✗ 1515✓ 1516✗ … while 1520 and even
            // 1600 transmitted whenever the alternation landed on a "pass" slot. It was never
            // a length gate or a PCIe/alignment fault: it was this re-kick racing the tail of
            // a large frame. Gate the re-kick on TGO clear and a genuinely dropped TSTART
            // (TGO idle) still gets re-issued while an in-progress large frame is left alone.
            if r(GEM, TSR) & TSR_TGO == 0 {
                w(GEM, NCR, NCR_RE | NCR_TE | NCR_MPE | NCR_TSTART);
            }
        }
        let ctrl = unsafe { read_volatile(d.add(1)) };
        if ctrl & TXD_USED != 0 {
            // Completed. Clear the latched status so it cannot accumulate into the next
            // frame's `pre` read and be mistaken for a fresh error.
            let post = r(GEM, TSR);
            if post & TSR_W1C != 0 {
                w(GEM, TSR, post & TSR_W1C);
            }
            // UBR IS EXPECTED HERE, EVERY TIME, AND IS NOT AN ERROR. This ring has one
            // descriptor with TXD_WRAP, so the moment a frame goes out the GEM wraps back
            // to it, reads USED=1 and latches TSR.UBR. That happens on ANY ring depth the
            // instant the TX queue drains — Linux's macb driver treats TXUBR as routine
            // and simply clears it. Clearing the latch (above) is the whole job here.
            //
            // DO NOT RESTART THE TRANSMITTER ON THIS PATH. A previous revision bounced TE
            // here whenever a halting bit was latched, and the deterministic burst caught
            // what sparse live traffic hid: 200 back-to-back frames gave EXACTLY
            // 100 sent / 100 FAILED — 50.0%, an alternating pattern, not a rate. The
            // bounce broke the very NEXT transmit: frame N completes -> UBR -> bounce TE
            // -> frame N+1's TSTART lands on a just-toggled engine and times out (~50 ms,
            // clean TSR because we had already cleared it) -> the TIMEOUT path bounces TE
            // again -> frame N+2 succeeds -> repeat. Each "recovery" cost the next frame.
            //
            // It looked harmless on live traffic (boot 3: 3.5%, no UBR reported) only
            // because frames there are far enough apart for the engine to settle. The
            // timeout path below still restarts, which is correct: THERE we have positive
            // evidence of a genuine stall (no forward progress for the full poll budget),
            // rather than a routine queue-drain latch.
            return Some(ctrl);
        }
        spins += 1;
        if spins >= TX_POLL_BUDGET {
            // Timed out. Record WHY, then RECOVER: clear the latched status and bounce
            // the transmit enable so a halted TX engine does not take every subsequent
            // frame down with it. Without this the failure is self-perpetuating.
            let err = r(GEM, TSR);
            unsafe {
                core::ptr::write_volatile(
                    core::ptr::addr_of_mut!(LAST_TX_ERR),
                    if err == 0 { TSR_TGO } else { err }, // 0 => "timeout, TSR clean"
                );
            }
            // Ring-desync evidence (read-only): which slot we armed, where the controller's
            // queue pointer actually is, and both descriptors' status words at timeout.
            unsafe {
                let ring = core::ptr::addr_of!(TXRING.desc) as usize;
                // TBQP holds only the LOW 32 bits of the descriptor bus address.
                let qp = r(GEM, TBQP);
                let base = (ring as u64 + DMA_BUS_OFFSET) as u32;
                let off = qp.wrapping_sub(base) as usize;
                let hw_slot = if off < NTX * DESC_SZ { off / DESC_SZ } else { 0xff };
                let w1 = |k: usize| read_volatile(nc_desc(ring + k * DESC_SZ).add(1));
                let dg = &mut *core::ptr::addr_of_mut!(TX_FAIL_DIAG);
                dg[0] += 1;
                dg[1] = slot as u32;
                dg[2] = hw_slot as u32;
                dg[3] = w1(0);
                dg[4] = w1(1);
                dg[5] = n as u32;
                dg[6] = err;
                if hw_slot != slot {
                    dg[7] += 1; // controller parked on a DIFFERENT slot than the one armed
                }
            }
            // RECOVER = re-synchronise the ring with the hardware, as the reference does
            // (Linux macb_tx_error_task: halt TX, mark descriptors idle, rewrite TBQP/TBQPH to the
            // ring base, tx_head = tx_tail = 0, clear TSR, re-enable). heqk used to only bounce TE:
            // that resets the controller's queue pointer to slot 0 while TX_SLOT kept alternating,
            // so the next frame was armed in a slot the controller was not looking at. Metal
            // 2026-11-05: every timeout had the armed slot USED-clear and the other slot USED-set
            // with TSR=UBR (controller parked on the completed slot) — 1-7% of outbound frames.
            w(GEM, NCR, NCR_RE | NCR_MPE); // TE low (RE stays up: the detection path keeps receiving)
            unsafe {
                core::arch::asm!("dsb sy");
                let ring = core::ptr::addr_of!(TXRING.desc) as usize;
                for i in 0..NTX {
                    let d = nc_desc(ring + i * DESC_SZ);
                    let wrap = if i == NTX - 1 { TXD_WRAP } else { 0 };
                    write_volatile(d.add(1), TXD_USED | wrap);
                }
                core::arch::asm!("dsb sy");
                let rb = ring as u64 + DMA_BUS_OFFSET;
                w(GEM, TBQPH, (rb >> 32) as u32); // high first
                w(GEM, TBQP, rb as u32);
                core::ptr::write_volatile(core::ptr::addr_of_mut!(TX_SLOT), 0);
            }
            let st = r(GEM, TSR);
            if st & TSR_W1C != 0 {
                w(GEM, TSR, st & TSR_W1C);
            }
            w(GEM, NCR, NCR_RE | NCR_TE | NCR_MPE);
            return None;
        }
    }
}

/// Deterministic TX burst — send `n` minimal frames back-to-back and report
/// `(sent_ok, failed, last_tsr)`.
///
/// WHY: the tx_fail rate was previously only measurable against whatever happened to be
/// on the wire, and that link goes idle for 45 s at a stretch — every rate estimate off
/// it was drawn from a few dozen frames and moved wildly (20% -> 9% -> 2% -> 9% across
/// successive windows of the same boot). A fixed-size burst makes the measurement
/// independent of traffic, so a fix can actually be shown to work.
///
/// The frame is a minimal broadcast Ethernet frame with an unregistered EtherType, so it
/// is inert on the segment (no IP, no ARP semantics, nothing will answer it).
pub fn tx_burst_selftest(n: u32) -> (u32, u32, u32) {
    let mut frame = [0u8; 60];
    frame[0..6].copy_from_slice(&[0xff; 6]); // broadcast dst
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]); // locally-administered src
    frame[12] = 0x88; // EtherType 0x88b5 = IEEE 802.1 local experimental (inert)
    frame[13] = 0xb5;
    let (mut ok, mut bad) = (0u32, 0u32);
    for i in 0..n {
        frame[14] = (i & 0xff) as u8; // vary the payload so it is not a constant frame
        if tx_frame(&frame).is_some() {
            ok += 1;
        } else {
            bad += 1;
        }
    }
    (ok, bad, tx_err_take())
}

/// Phase-5 instrumentation: one TX attempt's full hardware state, captured at the
/// points that distinguish the competing failure hypotheses.
///
/// This exists because three "fixes" were applied to this path without ever observing
/// what the hardware actually did between frames. Every field is a raw register or
/// descriptor read — no interpretation.
#[derive(Clone, Copy)]
pub struct TxDiag {
    pub seq: u32,
    /// TSR as found on entry (i.e. whatever the PREVIOUS frame left behind).
    pub tsr_entry: u32,
    /// Descriptor word1 as found on entry, BEFORE we arm it. Tells us whether the
    /// previous frame's completion writeback (USED=1) is actually visible.
    pub w1_entry: u32,
    /// Descriptor word1 read back immediately after arming (expect USED=0).
    pub w1_armed: u32,
    /// TSR immediately before the TSTART write.
    pub tsr_prekick: u32,
    /// TSR immediately after the TSTART write — if the controller was halted and the
    /// kick was rejected, this is where it shows.
    pub tsr_postkick: u32,
    /// Descriptor word1 immediately after TSTART (before polling).
    pub w1_postkick: u32,
    /// Spins actually consumed (== budget on timeout).
    pub spins: u32,
    pub w1_final: u32,
    pub tsr_final: u32,
    pub ok: bool,
}

impl TxDiag {
    const fn zero() -> Self {
        TxDiag {
            seq: 0, tsr_entry: 0, w1_entry: 0, w1_armed: 0, tsr_prekick: 0,
            tsr_postkick: 0, w1_postkick: 0, spins: 0, w1_final: 0, tsr_final: 0,
            ok: false,
        }
    }
}

/// Instrumented TX burst. MIRRORS `tx_frame`'s exact sequence — if `tx_frame` changes,
/// change this with it — but snapshots hardware state at each transition instead of
/// only reporting the outcome. Deliberately performs NO recovery of any kind, so the
/// UNMODIFIED failure mechanism is what gets recorded.
///
/// `budget` is intentionally small (the production path uses 500k): a failing frame is
/// identified by "did not complete within a generous window", and a short budget keeps
/// the whole diagnostic bounded on a boot path.
pub fn tx_diag_burst(out: &mut [TxDiag], budget: u32) {
    let mut frame = [0u8; 60];
    frame[0..6].copy_from_slice(&[0xff; 6]);
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame[12] = 0x88;
    frame[13] = 0xb5;

    let ringbase = unsafe { core::ptr::addr_of!(TXRING.desc) as usize };

    for i in 0..out.len() {
        let mut rec = TxDiag::zero();
        rec.seq = i as u32;
        frame[14] = (i & 0xff) as u8;

        // MIRROR tx_frame's slot rotation — a diagnostic pinned to one descriptor would
        // measure a ring geometry the production path no longer uses.
        let slot = unsafe {
            let sl = core::ptr::read_volatile(core::ptr::addr_of!(TX_SLOT));
            core::ptr::write_volatile(core::ptr::addr_of_mut!(TX_SLOT), (sl + 1) % NTX);
            sl
        };
        let d = nc_desc(ringbase + slot * DESC_SZ);

        // -- state as the PREVIOUS use of THIS slot left it ----------------------
        rec.tsr_entry = r(GEM, TSR);
        rec.w1_entry = unsafe { read_volatile(d.add(1)) };

        // -- arm (identical to tx_frame) ----------------------------------------
        let bufpa = unsafe {
            let tr = &mut *core::ptr::addr_of_mut!(TXRING);
            tr.buf[slot][..60].copy_from_slice(&frame);
            tr.buf[slot].as_ptr() as usize
        };
        dc_cvac(bufpa, 60);
        let bus = bufpa as u64 + DMA_BUS_OFFSET;
        let wrap = if slot == NTX - 1 { TXD_WRAP } else { 0 };
        unsafe {
            write_volatile(d.add(0), bus as u32);
            write_volatile(d.add(2), (bus >> 32) as u32);
            write_volatile(d.add(1), (60u32 & RXD_FRMLEN) | TXD_LAST | wrap);
            core::arch::asm!("dsb sy");
        }
        rec.w1_armed = unsafe { read_volatile(d.add(1)) };

        // -- kick. NO TSR clear, NO restart: record the raw mechanism. ----------
        rec.tsr_prekick = r(GEM, TSR);
        // Mirror tx_frame: EXPLICIT kick (NOT read-modify-write — NCR readback is not
        // trustworthy here; see the warning in tx_frame).
        w(GEM, NCR, NCR_RE | NCR_TE | NCR_MPE | NCR_TSTART);
        rec.tsr_postkick = r(GEM, TSR);
        rec.w1_postkick = unsafe { read_volatile(d.add(1)) };

        // -- poll ---------------------------------------------------------------
        let mut spins = 0u32;
        loop {
            // Mirror tx_frame: retrigger a possibly-dropped TSTART while polling, but ONLY
            // when the transmitter is idle (TSR.TGO clear) — re-kicking mid-transmit of a
            // large frame is what caused the boundary alternation (see tx_frame).
            if spins != 0 && spins % RETRIGGER_SPINS == 0 && r(GEM, TSR) & TSR_TGO == 0 {
                w(GEM, NCR, NCR_RE | NCR_TE | NCR_MPE | NCR_TSTART);
            }
            let ctrl = unsafe { read_volatile(d.add(1)) };
            if ctrl & TXD_USED != 0 {
                rec.ok = true;
                break;
            }
            spins += 1;
            if spins >= budget {
                break;
            }
        }
        rec.spins = spins;
        rec.w1_final = unsafe { read_volatile(d.add(1)) };
        rec.tsr_final = r(GEM, TSR);
        out[i] = rec;
    }
}

/// Current Receive Status register (for diagnostics: BNA/REC/overrun).
pub fn rsr() -> u32 {
    r(GEM, RSR)
}

/// DRV-1: dump the RP1 MIP (MSI-X) config region read-only, then ENABLE the ETH
/// RX-complete source, mirroring Linux drivers/mfd/rp1.c EXACTLY (not a guess):
///   msix_cfg_regs = bar_start + RP1_PCIE_APBS_BASE (0x108000) -> heqk 0x1C_0010_8000
///   MSIX_CFG(x)   = 0x8 + 4*x ;  RP1_INT_ETH = 6 -> 0x20
///   REG_RW=0x000, REG_SET=0x800 (write-1-to-set), INTSTATL=0x108
///   a LEVEL-HIGH source (the eth node's type) enables with ENABLE(b0) | IACK_EN(b3)
///
/// The enable is a pure CONFIG write — it carries NO DMA target address, so unlike a
/// PCIe MSI-X *table* write it cannot scribble memory; worst case is that no interrupt
/// fires (the PCIe MSI-X table was not set up by firmware) and the path stays silent.
/// Dumps the region before + reads MSIX_CFG(6) and INTSTATL back after. Returns the
/// read-back MSIX_CFG(6).
#[cfg(feature = "mipdump")]
pub fn rx_msix_setup() -> u32 {
    const MIP: usize = 0x1C_0010_8000; // bar(0x1C_0000_0000) + APBS 0x108000
    const REG_RW: usize = 0x000;
    const REG_SET: usize = 0x800;
    const CFG6: usize = 0x8 + 4 * 6; // MSIX_CFG(RP1_INT_ETH=6) = 0x20
    const INTSTATL: usize = 0x108;
    const ENABLE: u32 = 1 << 0;
    const IACK_EN: u32 = 1 << 3;
    crate::_print(format_args!(" [DRV1] RP1 MIP MSIX_CFG region @ {:#x} (read-only first):\n", MIP));
    for row in 0..2 {
        let base = MIP + REG_RW + row * 0x20;
        let r = |o: usize| -> u32 { unsafe { read_volatile((base + o) as *const u32) } };
        crate::_print(format_args!("   {:#08x}: {:08x} {:08x} {:08x} {:08x}  {:08x} {:08x} {:08x} {:08x}\n",
            base, r(0x00), r(0x04), r(0x08), r(0x0c), r(0x10), r(0x14), r(0x18), r(0x1c)));
    }
    unsafe {
        let pre = read_volatile((MIP + REG_RW + CFG6) as *const u32);
        let stat_pre = read_volatile((MIP + INTSTATL) as *const u32);
        write_volatile((MIP + REG_SET + CFG6) as *mut u32, ENABLE | IACK_EN);
        core::arch::asm!("dsb sy");
        // Match the Linux reference: the PCIE_CFG block INTE (0x1ac "Interrupt Enable") reads
        // 0x5f on a working system; heqk never set it. Write it (REG_RW, absolute) in case it
        // gates the APBS interrupt forwarding.
        write_volatile((MIP + 0x1ac) as *mut u32, 0x5f);
        core::arch::asm!("dsb sy");
        let post = read_volatile((MIP + REG_RW + CFG6) as *const u32);
        crate::_print(format_args!(" [DRV1] MSIX_CFG(6) enable: pre={:#010x} -> post={:#010x} (want 0x9); INTE(0x1ac)={:#010x}; INTSTATL pre={:#010x}\n",
            pre, post, read_volatile((MIP + 0x1ac) as *const u32), stat_pre));
        // READ-ONLY: dump the brcmstb RC MSI controller (pcie-brcmstb.c) to disambiguate
        // the delivery model. If BAR_CONFIG_LO/HI + DATA_CONFIG are programmed, the RP1
        // uses the RC's CONSOLIDATED MSI demux (model a: one SoC IRQ + INTR2 status 0x4500),
        // NOT a dedicated per-source SPI 134 (model b, which heqk's handler assumes). All
        // reads of the RC block heqk already writes (PCIE_RC = 0x10_0012_0000). No writes.
        let rc = |off: usize| -> u32 { read_volatile((PCIE_RC + off) as *const u32) };
        crate::_print(format_args!(" [DRV1] RC MSI: BAR_CFG_LO(0x4044)={:#010x} HI(0x4048)={:#010x} DATA_CFG(0x404c)={:#010x} INTR2_STAT(0x4500)={:#010x}\n",
            rc(0x4044), rc(0x4048), rc(0x404c), rc(0x4500)));
        crate::_print(format_args!(" [DRV1] RC MSI: INTR2_MASK_STAT(0x450c)={:#010x} (model: nonzero BAR_CFG => RC-demux (a); zero => dedicated mip SPI (b))\n",
            rc(0x450c)));
        post
    }
}

/// DRV-1 ROOT-CAUSE FIX (metal 2026-09-08, from the RPi brcmstb driver): heqk's config
/// reads of the RP1 endpoint returned 0xffffffff because firmware set up the RC's OUTBOUND
/// MMIO windows (so GEM MMIO works — it routes by address) but never ENUMERATED the bus:
/// the RC bridge's secondary/subordinate bus-number registers are still 0/0, so a config
/// request to bus 1 is an Unsupported Request, surfaced as all-ones by the firmware-set
/// AXI_READ_ERROR_DATA=0xffffffff. Program the standard PCI-bridge registers in the RC's
/// OWN config space (root-bus access = PCIE_RC + reg directly, no EXT_CFG) so bus 1 falls
/// inside [secondary,subordinate]; then bus-1 config reads work. Idempotent. Returns the
/// RP1 endpoint VID/DID read back after enumeration (want 0x00011de4).
///   RC+0x04  command: |= MSE|BME (0x06)
///   RC+0x043c class:  [23:0]=0x060400 (present as PCI bridge)
///   RC+0x18/19/1a:    primary=0 / secondary=1 / subordinate=1  (one u32 write 0x00010100)
///   RC+0x4068 status: verify DL_ACTIVE(0x20)|PHYLINKUP(0x10)
#[cfg(feature = "mipdump")]
pub fn pcie_bridge_enumerate() -> u32 {
    const IDX: usize = PCIE_RC + 0x9000;
    const DATA: usize = PCIE_RC + 0x8000;
    const RP1_ECAM: u32 = 1 << 20; // bus 1, devfn 0
    unsafe {
        let status = read_volatile((PCIE_RC + 0x4068) as *const u32);
        // RC own config (root bus): direct at PCIE_RC + reg.
        let rc = |o: usize| -> u32 { read_volatile((PCIE_RC + o) as *const u32) };
        let rcw = |o: usize, v: u32| { write_volatile((PCIE_RC + o) as *mut u32, v) };
        // Present the RC as a PCI bridge so the class-based logic + bus regs apply.
        let cls = rc(0x43c);
        rcw(0x43c, (cls & 0xff00_0000) | 0x0060_0400);
        // primary=0, secondary=1, subordinate=1, latency=0  -> 0x00_01_01_00 at +0x18.
        rcw(0x18, 0x0001_0100);
        // MSE|BME on the RC.
        let cmd = rc(0x04);
        rcw(0x04, cmd | 0x06);
        core::arch::asm!("dsb sy");
        // Now a bus-1 config read should return the RP1 VID/DID (0x1de4:0x0001).
        write_volatile(IDX as *mut u32, RP1_ECAM);
        core::arch::asm!("dsb sy");
        let vid = read_volatile(DATA as *const u32);
        crate::_print(format_args!(" [DRV1] PCIe enumerate: RC status(0x4068)={:#010x} (DL_ACTIVE|PHYLINKUP want 0x30 bits) class {:#010x}->{:#010x} cmd {:#06x}->{:#06x}\n",
            status, cls, rc(0x43c), cmd, rc(0x04)));
        crate::_print(format_args!(" [DRV1] PCIe enumerate: RP1 bus1 VID/DID now={:#010x} (want 0x00011de4; still 0xffffffff => link not up or bus regs rejected)\n", vid));
        vid
    }
}

/// DRV-1 (metal 2026-09-08): the RP1 MSI-X table lives in BAR0 (PCIe 0x80410000, a 32-bit
/// non-prefetchable region), but reads of CPU 0x1f_80410000 returned 0xffffffff — there is
/// no RC OUTBOUND window mapping that CPU range to PCIe (firmware only set up the
/// prefetchable window for the BAR1 peripherals at CPU 0x1C). Program a FREE brcmstb RC
/// outbound window (pcie-brcmstb.c brcm_pcie_set_outbound_win) so BAR0 becomes MMIO-
/// reachable and the MSI-X table can be written. SAFE: scans all 4 windows and only uses
/// one whose BASE_LIMIT reads 0 (unused) — never clobbers firmware's live peripheral
/// window (which carries the GEM MMIO the whole sensor depends on). Registers (RC base):
///   WIN_LO(w)=0x400c+8w  WIN_HI(w)=0x4010+8w  BASE_LIMIT(w)=0x4070+4w  (base[15:4]MB,
///   limit[31:20]MB)  BASE_HI(w)=0x4080+8w[7:0]  LIMIT_HI(w)=0x4084+8w[7:0] (MB>>12).
/// Returns the window index used, or 0xff if none free.
#[cfg(feature = "mipdump")]
pub fn pcie_map_bar0_window() -> u8 {
    const IDX: usize = PCIE_RC + 0x9000;
    const DATA: usize = PCIE_RC + 0x8000;
    unsafe {
        // Read BAR0 (bus1 dev0 config 0x10) via the now-working EXT_CFG path.
        write_volatile(IDX as *mut u32, 1 << 20);
        core::arch::asm!("dsb sy");
        let bar0 = read_volatile((DATA + 0x10) as *const u32) & !0xf;
        let pcie_base = (bar0 & !0xf_ffff) as u64; // MB-align down
        // Map to a CPU alias disjoint from firmware's low windows: CPU = PCIe + 0x40_0000_0000
        // (256 GB, inside the mmu_cm5 GB4..511 identity map). Linear alias -> reader uses the
        // same offset. cpu_base MB-aligned to match pcie_base.
        const ALIAS: u64 = 0x40_0000_0000;
        let cpu_base = ALIAS + pcie_base;
        let size = 0x10_0000u64; // 1 MB covers the table
        crate::_print(format_args!(" [DRV1] outbound map: BAR0={:#010x} -> PCIe base {:#x} CPU base {:#x}\n", bar0, pcie_base, cpu_base));
        // Dump the 4 windows; a window is FREE when its limit < base (empty range — firmware
        // leaves unused windows as BASE_LIMIT=0x10 = base 1MB / limit 0), or all-zero.
        let mut win = 0xffu8;
        for w in 0..4u8 {
            let bl = read_volatile((PCIE_RC + 0x4070 + (w as usize) * 4) as *const u32);
            let lo = read_volatile((PCIE_RC + 0x400c + (w as usize) * 8) as *const u32);
            let bh = read_volatile((PCIE_RC + 0x4080 + (w as usize) * 8) as *const u32);
            let lh = read_volatile((PCIE_RC + 0x4084 + (w as usize) * 8) as *const u32);
            let base_f = (bl >> 4) & 0xfff;
            let lim_f = (bl >> 20) & 0xfff;
            let free = bl == 0 || lim_f < base_f;
            crate::_print(format_args!("   win{}: BASE_LIMIT={:#010x} WIN_LO={:#010x} BASE_HI={:#x} LIMIT_HI={:#x} {}\n",
                w, bl, lo, bh, lh, if free { "FREE" } else { "used" }));
            if free && win == 0xff { win = w; }
        }
        if win == 0xff {
            crate::_print(format_args!(" [DRV1] no free outbound window — cannot map BAR0\n"));
            return 0xff;
        }
        let cpu_mb = cpu_base / 0x10_0000;
        let lim_mb = (cpu_base + size - 1) / 0x10_0000;
        // WIN_LO/HI = pcie base.
        write_volatile((PCIE_RC + 0x400c + (win as usize) * 8) as *mut u32, pcie_base as u32);
        write_volatile((PCIE_RC + 0x4010 + (win as usize) * 8) as *mut u32, (pcie_base >> 32) as u32);
        // BASE_LIMIT: base in [15:4], limit in [31:20] (MB units, low 12 bits).
        let bl = (((cpu_mb as u32) << 4) & 0xfff0) | (((lim_mb as u32) << 20) & 0xfff0_0000);
        write_volatile((PCIE_RC + 0x4070 + (win as usize) * 4) as *mut u32, bl);
        // BASE_HI / LIMIT_HI: MB >> 12, low 8 bits.
        write_volatile((PCIE_RC + 0x4080 + (win as usize) * 8) as *mut u32, (cpu_mb >> 12) as u32 & 0xff);
        write_volatile((PCIE_RC + 0x4084 + (win as usize) * 8) as *mut u32, (lim_mb >> 12) as u32 & 0xff);
        core::arch::asm!("dsb sy");
        crate::_print(format_args!(" [DRV1] outbound win{} programmed: BASE_LIMIT={:#010x} BASE_HI={:#x} LIMIT_HI={:#x} (CPU {:#x}->PCIe {:#x}, 1MB)\n",
            win, bl, (cpu_mb >> 12) & 0xff, (lim_mb >> 12) & 0xff, cpu_base, pcie_base));
        win
    }
}

/// DRV-1 (the last piece): walk the RP1 endpoint's PCIe config space and PROGRAM its
/// standard PCI MSI-X TABLE entry for the ETH source so an RX-complete raises a real
/// interrupt. Devicetree ground truth (bcm2712.dtsi): `pcie2 msi-parent = <&mip0>`,
/// and `mip0 msi-ranges = <&gicv2 GIC_SPI 128 EDGE_RISING 64>` — so MIP vector v maps
/// to GIC SPI (128+v); vector 6 → SPI 134 → INTID 166 (heqk's existing constant). The
/// doorbell 0xf_ffff_fffc is mip0's PCIe-visible page. rp1.c shows MSIX_CFG is enable-
/// only; the addr/data live in a real PCI MSI-X table in an RP1 BAR.
///
/// Config access (pcie-brcmstb.c, bcm7712 offsets): write PCIE_ECAM_OFFSET(bus,devfn,0)
/// = (bus<<20)|(devfn<<12) to EXT_CFG_INDEX (RC+0x9000); the device's 4 KiB config
/// space is then a window at EXT_CFG_DATA (RC+0x8000)+(reg&0xfff). RP1 = bus 1, dev 0.
///
/// SAFETY: the whole RP1 BAR window (GB 112) and the RC config window (GB 64) are
/// inside the mmu_cm5 identity map (GB 4..511 Device-nGnRnE), so every access here is
/// mapped — no fault risk from any BAR offset. The programmed target 0xf_ffff_fffc is
/// MIP doorbell MMIO, not system RAM, so it cannot scribble memory (DRV-2 moot). Every
/// value is dumped and the table write is read-back-verified. Returns the read-back of
/// the programmed `data` dword (want 6), or 0 if no MSI-X capability was found.
#[cfg(feature = "mipdump")]
pub fn rx_msix_program() -> u32 {
    const IDX: usize = PCIE_RC + 0x9000; // EXT_CFG_INDEX (bcm7712)
    const DATA: usize = PCIE_RC + 0x8000; // EXT_CFG_DATA window base
    const RP1_ECAM: u32 = (1 << 20) | (0 << 12); // bus 1, devfn 0
    const ETH_VEC: usize = 6; // RP1_INT_ETH → MIP vector 6 → SPI 134 / INTID 166
    unsafe {
        write_volatile(IDX as *mut u32, RP1_ECAM);
        core::arch::asm!("dsb sy");
        let cr = |reg: usize| -> u32 { read_volatile((DATA + (reg & 0xfff)) as *const u32) };
        let cw = |reg: usize, v: u32| { write_volatile((DATA + (reg & 0xfff)) as *mut u32, v) };

        let id = cr(0x00);
        // Bus-Master-Enable + Memory-Space-Enable on the RP1 endpoint — without BME the
        // RP1 physically cannot issue the upstream MSI memory write.
        let cmd0 = cr(0x04);
        // Match the Linux reference EXACTLY: command = 0x0406 = MSE(b1)|BME(b2)|INTx-DISABLE
        // (b10). A DWC EP with MSI-X enabled but INTx NOT disabled stays on legacy INTx and
        // never emits MSI-X — heqk was setting only 0x06 (missing the INTx-disable bit).
        cw(0x04, cmd0 | 0x406);
        core::arch::asm!("dsb sy");
        let statuscmd = cr(0x04);
        crate::_print(format_args!(" [DRV1] RP1 cfg: VID/DID={:#010x} CMD {:#06x}->{:#06x} (want 0x0406 MSE|BME|INTxDIS)\n",
            id, cmd0 & 0xffff, statuscmd & 0xffff));

        // Walk the capability list: byte 0x34 → first cap ptr; each cap dword is
        // [id | next<<8 | cap-specific<<16]. MSI-X cap id = 0x11.
        let mut cap = (cr(0x34) & 0xfc) as usize;
        let mut msix = 0usize;
        let mut guard = 0;
        while cap != 0 && cap != 0xfc && guard < 48 {
            let w0 = cr(cap);
            let this_id = w0 & 0xff;
            let next = ((w0 >> 8) & 0xfc) as usize;
            crate::_print(format_args!("   cap@{:#04x} id={:#04x} next={:#04x}\n", cap, this_id, next));
            if this_id == 0x11 { msix = cap; break; }
            cap = next;
            guard += 1;
        }
        if msix == 0 {
            crate::_print(format_args!(" [DRV1] no MSI-X capability on RP1 — cannot program table\n"));
            return 0;
        }
        // MSI-X cap: +0 [id|next|msgctrl<<16], +4 table off/BIR, +8 pba off/BIR.
        let msgctrl = cr(msix) >> 16;
        let toffbir = cr(msix + 4);
        let bir = (toffbir & 0x7) as usize;
        let toff = (toffbir & !0x7) as usize;
        let tsize = (msgctrl & 0x7ff) + 1;
        crate::_print(format_args!(" [DRV1] MSI-X cap@{:#04x}: msgctrl={:#06x} (size={} en={} fmask={}) tbl BIR={} off={:#x}\n",
            msix, msgctrl & 0xffff, tsize, (msgctrl >> 15) & 1, (msgctrl >> 14) & 1, bir, toff));
        // Read BAR[bir] (a PCIe address); RP1's BAR is 64-bit prefetchable.
        let bar_lo = cr(0x10 + bir * 4);
        let bar_hi = cr(0x10 + bir * 4 + 4);
        // BAR type: bits[2:1]=10 => 64-bit (consumes the next BAR as the high dword);
        // otherwise 32-bit (RP1's BARs are all 32-bit non-prefetchable per the datasheet).
        let is64 = (bar_lo & 0x6) == 0x4;
        let bar_full = if is64 {
            (((bar_hi as u64) << 32) | ((bar_lo & !0xf) as u64)) as usize
        } else {
            (bar_lo & !0xf) as usize
        };
        crate::_print(format_args!(" [DRV1] BAR{}={:#010x} (is64={}) BAR{}_hi={:#010x} → PCIe {:#x}\n",
            bir, bar_lo, is64, bir + 1, bar_hi, bar_full));
        // The table is reached through the outbound window pcie_map_bar0_window() programmed:
        // a linear alias CPU = PCIe + 0x40_0000_0000 (256 GB, identity-mapped device space).
        // Must match the ALIAS in pcie_map_bar0_window exactly.
        let cpu_bar = bar_full + 0x40_0000_0000;
        let table_cpu = cpu_bar + toff;
        let ent = table_cpu + ETH_VEC * 16;
        crate::_print(format_args!(" [DRV1] table CPU={:#x} (bar→cpu {:#x} + off {:#x}); entry[{}] @ {:#x}\n",
            table_cpu, cpu_bar, toff, ETH_VEC, ent));
        // Guard: the table must land inside the identity-mapped device window (GB 4..511).
        if !(0x1_0000_0000..0x80_0000_0000).contains(&ent) {
            crate::_print(format_args!(" [DRV1] entry addr outside identity map — refusing to write\n"));
            return 0;
        }
        let er = |o: usize| -> u32 { read_volatile((ent + o) as *const u32) };
        crate::_print(format_args!(" [DRV1] MSI-X[{}] BEFORE: addr={:#010x}_{:08x} data={:#010x} vctrl={:#010x}\n",
            ETH_VEC, er(0x4), er(0x0), er(0x8), er(0xc)));
        // Program: mip0 doorbell 0xff_ffff_f000 (PCIe addr; dma-ranges -> CPU 0x10_0013_0000
        // = MIP_INT_RAISE), data = MIP vector 6 (mip_compose_msi_msg: msg.data = hwirq),
        // unmask (vctrl bit0=0). NOT the RC doorbell 0xf_ffff_fffc — that block is unused on
        // BCM2712 (pcie2 msi-parent = mip0).
        write_volatile((ent + 0x0) as *mut u32, 0xffff_f000); // addr_lo
        write_volatile((ent + 0x4) as *mut u32, 0x0000_00ff); // addr_hi -> 0xff_ffff_f000
        write_volatile((ent + 0x8) as *mut u32, ETH_VEC as u32); // data = vector 6
        write_volatile((ent + 0xc) as *mut u32, 0x0000_0000); // unmask
        core::arch::asm!("dsb sy");
        crate::_print(format_args!(" [DRV1] MSI-X[{}] AFTER:  addr={:#010x}_{:08x} data={:#010x} vctrl={:#010x}\n",
            ETH_VEC, er(0x4), er(0x0), er(0x8), er(0xc)));
        // Enable MSI-X globally + clear the function mask (msgctrl bit15=1, bit14=0).
        write_volatile(IDX as *mut u32, RP1_ECAM);
        core::arch::asm!("dsb sy");
        let mc_pre = cr(msix);
        let mc_new = (mc_pre & !(1u32 << (16 + 14))) | (1u32 << (16 + 15));
        cw(msix, mc_new);
        core::arch::asm!("dsb sy");
        let mc_post = cr(msix);
        crate::_print(format_args!(" [DRV1] MSI-X enable: msgctrl {:#010x} → {:#010x} (want b31 set, b30 clear)\n",
            mc_pre, mc_post));
        er(0x8)
    }
}

/// DRV-1 DECISIVE EXPERIMENT (mipdump): the RP1 endpoint's MSI-X table is unreadable
/// (config-space access via EXT_CFG returns 0xffffffff on metal), so we cannot see
/// which doorbell the ETH source targets. Both candidate MSI sinks are fully known
/// from the RPi Linux source, so unmask BOTH and let the hardware tell us which one
/// latches when RX frames flow — no guessing:
///   * mip0 (dt-canonical, irq-bcm2712-mip.c): base 0x10_0013_0000, doorbell PCIe
///     0xff_fffff000, data=vector, GIC SPI (v+128) edge. Unmask HOST = write 0 to
///     MASKL/H_HOST (0x40/0x50), ~0 to CFGL/H_HOST (0x20/0x30 = route to HOST).
///   * RC MSI (firmware-programmed, pcie-brcmstb.c): base 0x10_0012_0000+0x4500,
///     doorbell 0xf_ffff_fffc, data=0x6540|v, GIC SPI 234 level. Unmask = MASK_CLR
///     (0x4514); clear stale = CLR (0x4508).
/// Both register windows are inside the mmu_cm5 GB4..511 identity map (mapped, safe).
/// Read-mostly: no GIC routing here — this only reveals the sink+vector so the real
/// wiring afterwards is correct, not guessed.
#[cfg(feature = "mipdump")]
pub fn msi_sink_unmask() {
    const MIP: usize = 0x10_0013_0000; // mip0 reg[0] (CPU)
    const RC: usize = PCIE_RC + 0x4500; // brcmstb RC MSI INTR2 base
    unsafe {
        // mip0: route to HOST + unmask all 64 HOST vectors, and MASK the VPU copy so the
        // interrupt is delivered to the host GIC (irq-bcm2712-mip.c:189-194 init sequence).
        write_volatile((MIP + 0x20) as *mut u32, 0xffff_ffff); // CFGL_HOST
        write_volatile((MIP + 0x30) as *mut u32, 0xffff_ffff); // CFGH_HOST
        write_volatile((MIP + 0x40) as *mut u32, 0x0000_0000); // MASKL_HOST (0=unmasked)
        write_volatile((MIP + 0x50) as *mut u32, 0x0000_0000); // MASKH_HOST
        write_volatile((MIP + 0x60) as *mut u32, 0xffff_ffff); // MASKL_VPU (mask VPU)
        write_volatile((MIP + 0x70) as *mut u32, 0xffff_ffff); // MASKH_VPU
        // RC MSI: clear stale, then unmask all 32.
        write_volatile((RC + 0x8) as *mut u32, 0xffff_ffff); // MSI_INT_CLR
        write_volatile((RC + 0x14) as *mut u32, 0xffff_ffff); // MSI_INT_MASK_CLR
        core::arch::asm!("dsb sy");
    }
}

/// DRV-1 (mipdump): is a GIC SPI pending? Reads the GICD ISPENDR bit for `intid` (CM5
/// GIC-400 distributor @ 0x10_7FFF_9000, ISPENDR base 0x200). Ground truth for "did anything
/// raise this interrupt" independent of whether it was taken. Used to tell a working mip0->
/// GIC raise (pending set) from a dead one.
#[cfg(feature = "mipdump")]
pub fn gic_spi_pending(intid: u32) -> bool {
    const GICD: usize = 0x10_7FFF_9000;
    let reg = GICD + 0x200 + ((intid / 32) as usize) * 4;
    let v = unsafe { read_volatile(reg as *const u32) };
    (v >> (intid % 32)) & 1 == 1
}

/// DRV-1 (mipdump): read the RP1 MSI-X PBA (Pending Bit Array) bit for vector 6 — the
/// DEFINITIVE split of "EP generated the MSI but the send is blocked" (PBA bit SET) vs "EP
/// never generated it" (PBA CLEAR). Walks the cap (config access works post-enumerate) for
/// the PBA offset/BIR, translates via the same 0x40_0000_0000 outbound alias, reads the PBA
/// dword holding vector 6. Returns (pba_off/bir raw, the PBA dword, bit6 set?). If the PBA is
/// outside the mapped 1 MB BAR0 window it returns (raw, 0xffffffff, false).
#[cfg(feature = "mipdump")]
pub fn rx_msix_pba() -> (u32, u32, bool) {
    const IDX: usize = PCIE_RC + 0x9000;
    const DATA: usize = PCIE_RC + 0x8000;
    unsafe {
        write_volatile(IDX as *mut u32, 1 << 20);
        core::arch::asm!("dsb sy");
        let cr = |reg: usize| -> u32 { read_volatile((DATA + (reg & 0xfff)) as *const u32) };
        // find MSI-X cap (id 0x11)
        let mut cap = (cr(0x34) & 0xfc) as usize;
        let mut msix = 0usize;
        let mut g = 0;
        while cap != 0 && cap != 0xfc && g < 48 {
            let w0 = cr(cap);
            if w0 & 0xff == 0x11 { msix = cap; break; }
            cap = ((w0 >> 8) & 0xfc) as usize;
            g += 1;
        }
        if msix == 0 { return (0, 0xffff_ffff, false); }
        let pbabir = cr(msix + 8);
        let bir = (pbabir & 0x7) as usize;
        let poff = (pbabir & !0x7) as usize;
        let bar_lo = cr(0x10 + bir * 4) & !0xf;
        let pba_pcie = bar_lo as usize + poff;
        let pba_cpu = pba_pcie + 0x40_0000_0000; // same alias as pcie_map_bar0_window
        // vector 6 -> dword 6/32 = 0, bit 6. Guard to the mapped window.
        if !(0x40_0000_0000..0x41_0000_0000).contains(&pba_cpu) {
            return (pbabir, 0xffff_ffff, false);
        }
        let dw = read_volatile((pba_cpu) as *const u32);
        (pbabir, dw, (dw >> 6) & 1 == 1)
    }
}

/// DRV-1 (mipdump): clear a GIC SPI's pending bit (GICD ICPENDR, base 0x280) so the next
/// read of gic_spi_pending() reflects only fresh activity since this clear. Used to detect
/// PER-BEAT RP1 MSI emission rather than a latched once-ever bit.
#[cfg(feature = "mipdump")]
pub fn gic_spi_clear_pending(intid: u32) {
    const GICD: usize = 0x10_7FFF_9000;
    let reg = GICD + 0x280 + ((intid / 32) as usize) * 4;
    unsafe {
        write_volatile(reg as *mut u32, 1 << (intid % 32));
        core::arch::asm!("dsb sy");
    }
}

/// DRV-1 ISOLATION self-test (mipdump): inject the mip0 doorbell write from the CPU side
/// (write the vector to MIP_INT_RAISE at CPU 0x10_0013_0000+0x00) and read STATUSL_HOST
/// (0x80) back. This exercises mip0 INDEPENDENT of the RP1's MSI generation: if the
/// injected raise latches in STATUSL_HOST, the mip0 sink (and, with the GIC routed, SPI
/// 134) works and the remaining gap is purely the RP1 emitting/routing the MSI; if it does
/// NOT latch, mip0 itself needs more setup. Tries data=6 (the vector) then data=1<<6 (in
/// case RAISE is a bitmask). Returns (statusL before, after data=6, after data=1<<6).
#[cfg(feature = "mipdump")]
pub fn mip_selftest() -> (u32, u32, u32) {
    const MIP: usize = 0x10_0013_0000;
    unsafe {
        let before = read_volatile((MIP + 0x80) as *const u32);
        write_volatile((MIP + 0x00) as *mut u32, 6); // MIP_INT_RAISE = vector 6
        core::arch::asm!("dsb sy");
        let after_val = read_volatile((MIP + 0x80) as *const u32);
        write_volatile((MIP + 0x00) as *mut u32, 1 << 6); // try bitmask form
        core::arch::asm!("dsb sy");
        let after_bit = read_volatile((MIP + 0x80) as *const u32);
        (before, after_val, after_bit)
    }
}

/// DRV-1 (mipdump): pulse MSIX_CFG(6).TEST (bit1) — "ORed with interrupt source for test
/// purposes" (RP1 datasheet Table 89) — to FORCE the RP1 to emit an MSI-X message for source
/// 6, independent of the GEM. If this makes INTID-166 fire, the RP1 emit path + table + BME
/// are all good and the remaining gap is only the level-source trigger/auto-mask handling; if
/// it does NOT, the RP1 emit itself (table/cap/BME) is still wrong despite reading correct.
/// Sets TEST|ENABLE|IACK_EN then IACKs; caller clears TEST via rx_msix_test_clear().
#[cfg(feature = "mipdump")]
pub fn rx_msix_test_fire() {
    const MIP: usize = 0x1C_0010_8000;
    const REG_SET: usize = 0x800;
    const CFG6: usize = 0x8 + 4 * 6;
    unsafe {
        write_volatile((MIP + REG_SET + CFG6) as *mut u32, (1 << 1) | (1 << 0) | (1 << 3)); // TEST|ENABLE|IACK_EN
        core::arch::asm!("dsb sy");
        write_volatile((MIP + REG_SET + CFG6) as *mut u32, 1 << 2); // IACK
        core::arch::asm!("dsb sy");
    }
}

/// Clear the MSIX_CFG(6).TEST bit (via REG_CLR 0xc00) after rx_msix_test_fire().
#[cfg(feature = "mipdump")]
pub fn rx_msix_test_clear() {
    const MIP: usize = 0x1C_0010_8000;
    const REG_CLR: usize = 0xc00;
    const CFG6: usize = 0x8 + 4 * 6;
    unsafe {
        write_volatile((MIP + REG_CLR + CFG6) as *mut u32, 1 << 1); // clear TEST
        core::arch::asm!("dsb sy");
    }
}

/// DRV-1 DEFINITIVE emit test (mipdump): re-point the MSI-X table entry for vector 6 at an
/// arbitrary (addr_hi:addr_lo, data). Used to aim the RP1's MSI at a RAM location reachable
/// through RC_BAR1 (the inbound window the GEM RX DMA already proves works) so we can READ IT
/// BACK and know for certain whether the RP1 EMITS — ending the ambiguous PBA inference. The
/// table lives in BAR0 reached via the 0x40_0000_0000 outbound alias (pcie_map_bar0_window).
#[cfg(feature = "mipdump")]
pub fn rx_msix_retarget(addr_lo: u32, addr_hi: u32, data: u32) {
    const IDX: usize = PCIE_RC + 0x9000;
    const DATA: usize = PCIE_RC + 0x8000;
    unsafe {
        write_volatile(IDX as *mut u32, 1 << 20);
        core::arch::asm!("dsb sy");
        let cr = |reg: usize| -> u32 { read_volatile((DATA + (reg & 0xfff)) as *const u32) };
        let mut cap = (cr(0x34) & 0xfc) as usize;
        let mut msix = 0usize;
        let mut g = 0;
        while cap != 0 && cap != 0xfc && g < 48 {
            let w0 = cr(cap);
            if w0 & 0xff == 0x11 { msix = cap; break; }
            cap = ((w0 >> 8) & 0xfc) as usize;
            g += 1;
        }
        if msix == 0 { return; }
        let toffbir = cr(msix + 4);
        let toff = (toffbir & !0x7) as usize;
        let bir = (toffbir & 0x7) as usize;
        let bar = (cr(0x10 + bir * 4) & !0xf) as usize;
        let ent = bar + 0x40_0000_0000 + toff + 6 * 16;
        if !(0x40_0000_0000..0x41_0000_0000).contains(&ent) { return; }
        write_volatile((ent + 0x0) as *mut u32, addr_lo);
        write_volatile((ent + 0x4) as *mut u32, addr_hi);
        write_volatile((ent + 0x8) as *mut u32, data);
        write_volatile((ent + 0xc) as *mut u32, 0);
        core::arch::asm!("dsb sy");
    }
}

/// DRV-1 re-arm (mipdump): write MSIX_CFG(6).IACK (bit2) to clear the auto-mask the RP1
/// sets "when the interrupt was generated" (RP1 datasheet Table 89). A level source that
/// asserted early — before the MSI-X table was correctly programmed — fired one MSI to the
/// stale address and masked itself; nothing re-arms it because heqk takes no IRQ (poll
/// drain). This clears that mask so the still-asserted source (INTSTATL bit6) generates a
/// FRESH MSI to the now-correct table. Self-clearing bit; safe to call repeatedly.
#[cfg(feature = "mipdump")]
pub fn rx_msix_iack() {
    const MIP: usize = 0x1C_0010_8000; // RP1 PCIE_CFG (APBS 0x108000)
    const REG_SET: usize = 0x800;
    const CFG6: usize = 0x8 + 4 * 6; // MSIX_CFG_6 = 0x20
    const IACK: u32 = 1 << 2;
    unsafe {
        write_volatile((MIP + REG_SET + CFG6) as *mut u32, IACK);
        core::arch::asm!("dsb sy");
    }
}

/// DRV-1 experiment readout (mipdump): the two candidate sinks' pending-status
/// registers. Returns (mip_statusL, mip_statusH, rc_status). A nonzero value while
/// RX frames flow reveals which doorbell the RP1 ETH source actually targets and the
/// vector bit — the fact the metal MSI-X-table read could not give us.
#[cfg(feature = "mipdump")]
pub fn msi_sink_status() -> (u32, u32, u32) {
    const MIP: usize = 0x10_0013_0000;
    const RC: usize = PCIE_RC + 0x4500;
    unsafe {
        (
            read_volatile((MIP + 0x80) as *const u32), // STATUSL_HOST
            read_volatile((MIP + 0x90) as *const u32), // STATUSH_HOST
            read_volatile((RC + 0x0) as *const u32),   // MSI_INT_STATUS
        )
    }
}

/// DRV-1 DECISIVE SPLIT (mipdump): the RP1 PCIE_CFG block's RAW per-source interrupt
/// status (RP1 peripherals datasheet Table 90/91: INTSTATL 0x108 = sources [31:0],
/// INTSTATH 0x10c = [63:32]). PCIE_CFG base = RP1 0x108000 -> CPU 0x1C_0010_8000.
/// This is BEFORE the MSIX_CFG mask/generation, so it tells us whether the GEM (source
/// RP1_INT_ETH=6, i.e. INTSTATL bit 6) actually ASSERTS into the RP1 interrupt block at
/// all. Read under sustained RX it splits the two remaining hypotheses cleanly:
///   * bit6 SETS but no sink latches  => GEM->RP1 works; the ONLY gap is the unprogrammed
///     PCI MSI-X table (addr/data) — focus there (RC downstream cfg vs RP1 DBI).
///   * bit6 STAYS 0                    => the GEM never reaches the RP1 vector block — a
///     GEM/RP1-internal routing/enable gap, NOT the table.
/// Returns (INTSTATL, INTSTATH).
#[cfg(feature = "mipdump")]
pub fn rp1_intstat() -> (u32, u32) {
    const PCIE_CFG: usize = 0x1C_0010_8000;
    unsafe {
        (
            read_volatile((PCIE_CFG + 0x108) as *const u32),
            read_volatile((PCIE_CFG + 0x10c) as *const u32),
        )
    }
}

/// P8 (RP1 RX-IRQ) — unmask the GEM **receive-complete** interrupt so an RX frame
/// raises RP1 internal source 6 → MSI-X → mip0 → GIC SPI 134 / INTID 166 (instead
/// of pure polling). Pairs with `Gic::enable_spi(166)` + a `handle_irq` branch.
pub fn rx_irq_enable() {
    w(GEM, IER, INT_RCOMP);
}

/// Acknowledge a GEM RX interrupt: read ISR (read-to-clear) and clear the RSR
/// receive flag. Returns the ISR value. Call from the INTID-166 IRQ branch.
pub fn rx_irq_ack() -> u32 {
    let isr = r(GEM, ISR);
    w(GEM, RSR, RSR_REC); // W1C the received flag
    isr
}

/// Physical base of the RX descriptor ring (== RXRING, page-aligned). An EL0 RX
/// driver server is granted a Normal-NC window onto this page to poll descriptors
/// coherently (no cache ops, which EL0 can't do). P7c step 3b stage 2.
pub fn rxring_pa() -> usize {
    unsafe { core::ptr::addr_of!(RXRING.desc) as usize }
}
/// Number of RX descriptors and the descriptor stride (bytes), for an EL0 driver
/// that walks the ring.
pub const RX_NDESC: usize = NRX;
pub const RX_DESC_STRIDE: usize = DESC_SZ;

/// P7c step 3b stage 4 — read the frame in RX buffer `i` into `out` (invalidate
/// first; the buffer is cacheable). No recycle — the EL0 driver located the frame
/// at descriptor `i`; the kernel packet-engine reads it here to run the verdict.
pub fn peek_rx_frame(i: usize, out: &mut [u8]) -> usize {
    let i = i % NRX;
    let bufpa = unsafe { core::ptr::addr_of!(RXRING.buf[i]) as usize };
    let n = out.len().min(RXBUF);
    dc_ivac(bufpa, n);
    for k in 0..n {
        out[k] = unsafe { read_volatile((bufpa + k) as *const u8) };
    }
    n
}

/// AUDIT M-7 — hardware-reported frame length for RX descriptor `i`, read from the
/// GEM's OWN status writeback through the NC alias.
///
/// The kernel must NOT take the IDS input length from an EL0 driver's report: that
/// driver is precisely the component the P7c threat model assumes may be
/// compromised, and a hostile one can report a length that truncates a frame before
/// the offset a rule inspects, or point at a descriptor whose buffer still holds a
/// previous, benign frame — making the packet engine classify something other than
/// what arrived on the wire. That is IDS evasion by the isolated driver.
///
/// Returns None if the descriptor is not actually SW-owned (nothing was received)
/// or the length is implausible, so the caller fails closed.
pub fn rx_desc_status(i: usize) -> Option<usize> {
    let i = i % NRX;
    let dphys = unsafe { core::ptr::addr_of!(RXRING.desc[i]) as usize };
    let d = nc_desc(dphys);
    let w0 = unsafe { read_volatile(d.add(0)) };
    if w0 & RXD_USED == 0 {
        return None; // GEM still owns it — no frame here
    }
    unsafe { core::arch::asm!("dmb oshld", options(nostack, preserves_flags)) }; // audit B1: USED before the length
    let ctrl = unsafe { read_volatile(d.add(1)) };
    let len = (ctrl & RXD_FRMLEN) as usize;
    if (14..=RXBUF).contains(&len) {
        Some(len)
    } else {
        None
    }
}

/// Is RX descriptor `i` owned by SOFTWARE (USED set) — i.e. the GEM has delivered a
/// frame into it? Distinct from `rx_desc_status`, which also validates the length and
/// returns `None` for BOTH "not delivered" and "delivered but bad length". The batch
/// drainer needs to tell those apart: a delivered-but-bad descriptor must still be
/// CONSUMED and RECYCLED (and its cursor advanced), exactly as Linux macb advances
/// `rx_tail` on any RX_USED descriptor regardless of the frame's validity — otherwise a
/// single malformed frame stalls the whole ring at that slot.
#[inline]
pub fn rx_desc_used(i: usize) -> bool {
    let i = i % NRX;
    let dphys = unsafe { core::ptr::addr_of!(RXRING.desc[i]) as usize };
    let d = nc_desc(dphys);
    (unsafe { read_volatile(d.add(0)) } & RXD_USED) != 0
}

/// Re-arm RX descriptor `i` (clear USED, preserve WRAP) so the GEM refills it —
/// the kernel calls this after the EL0 driver's delivered frame is consumed, so
/// the continuous driver server sees fresh frames. P7c step 4d.
pub fn recycle_rx(i: usize) {
    let i = i % NRX;
    let dphys = unsafe { core::ptr::addr_of!(RXRING.desc[i]) as usize };
    let bufpa = unsafe { core::ptr::addr_of!(RXRING.buf[i]) as u64 };
    let d = nc_desc(dphys);
    let mut nw0 = ((bufpa + DMA_BUS_OFFSET) as u32) & !0x3;
    if i == NRX - 1 {
        nw0 |= RXD_WRAP;
    }
    unsafe {
        // ORDER IS PART OF THE CONTRACT for this controller's RX descriptors: clear the control word
        // (word1) first, make that write visible (barrier), and only then write the address word
        // (word0).
        //
        // Writing word0 is what CLEARS RX_USED and hands the descriptor back to the
        // controller — i.e. it is the ownership release, and everything the controller
        // may read must already be settled before it. This path previously wrote word0
        // ALONE, leaving word1 holding the PREVIOUS frame's status/length while the
        // descriptor was live again, with no barrier between the two. Clear word1 first,
        // publish it, then release ownership.
        write_volatile(d.add(1), 0); // ctrl/status — clear BEFORE releasing ownership
        core::arch::asm!("dsb sy"); // == dma_wmb(): word1 visible before word0 lands
        write_volatile(d.add(0), nw0); // clears RX_USED -> controller owns it again
        core::arch::asm!("dsb sy");
    }
}

/// Physical base of the TX descriptor ring (== TXRING). P7c step 3b stage 3.
pub fn txring_pa() -> usize {
    unsafe { core::ptr::addr_of!(TXRING.desc) as usize }
}
/// Byte offset of the TX data buffer within the TX ring window (desc + buf).
pub fn tx_buf_offset() -> usize {
    unsafe {
        core::ptr::addr_of!(TXRING.buf) as usize - core::ptr::addr_of!(TXRING.desc) as usize
    }
}

/// P7c step 3b stage 3 — the plan the kernel hands an EL0 TX driver: WHICH descriptor to
/// arm (byte offset inside the granted TX-ring window) and the exact word1 to arm it with.
#[derive(Clone, Copy)]
pub struct El0TxPlan {
    pub desc_off: u32,
    pub word1: u32,
}

/// P7c step 3b stage 3 — prepare a TX for an EL0 driver to launch, honouring the SAME ring
/// contract as `tx_frame` (the privileged half; the EL0 driver only arms + kicks + polls):
///
///  * the descriptor is the controller's NEXT slot (`TX_SLOT`), not a hard-coded desc[0].
///    Since 7c4e4a5 removed the per-frame TBQP resync, the GEM's queue pointer follows the
///    ring; arming desc[0] while the controller is parked on desc[1] (after an odd number of
///    earlier GEM transmits) means the kick services an idle descriptor and the frame never
///    goes — the P7c stage-3 FAIL on every metal boot since 2026-08-20 22:05 (word1 stuck at
///    0x40008040).
///  * WRAP only on the last slot (the old stub armed WRAP on desc[0], truncating the ring).
///  * the buffer is written through the NON-CACHEABLE alias, like `tx_frame` (tx_init dropped
///    the cacheable copies; a cacheable write here would be a mismatched-attribute hazard).
///  * latched TSR status from earlier frames is cleared before the kick (sticky + halting).
/// tx_frame timeout evidence: [0] timeouts, [1] slot armed, [2] slot the controller's TBQP points
/// at, [3]/[4] desc0/desc1 word1, [5] frame length, [6] TSR, [7] timeouts with hw slot != armed slot.
pub static mut TX_FAIL_DIAG: [u32; 8] = [0; 8];

pub fn tx_prep_el0(len: usize) -> El0TxPlan {
    #[cfg(feature = "gem-async-tx")]
    txa::drain(); // the EL0 path arms TX_SLOT synchronously: nothing of ours may be in flight
    let n = len.min(TXBUF);
    let slot = unsafe {
        let sl = core::ptr::read_volatile(core::ptr::addr_of!(TX_SLOT));
        core::ptr::write_volatile(core::ptr::addr_of_mut!(TX_SLOT), (sl + 1) % NTX);
        sl
    };
    let bufpa = unsafe { core::ptr::addr_of!(TXRING.buf[slot]) as usize };
    unsafe {
        let dst = (bufpa + NC_VA) as *mut u8;
        for k in 0..n {
            // broadcast dst MAC, then a marker payload — a benign, real-shaped frame
            core::ptr::write_volatile(dst.add(k), if k < 6 { 0xff } else { 0xaa });
        }
        core::arch::asm!("dsb sy");
    }
    let bus = bufpa as u64 + DMA_BUS_OFFSET;
    let dphys = unsafe { core::ptr::addr_of!(TXRING.desc) as usize } + slot * DESC_SZ;
    let d = nc_desc(dphys); // NC alias — coherent with the EL0 driver's NC window
    let wrap = if slot == NTX - 1 { TXD_WRAP } else { 0 };
    unsafe {
        write_volatile(d.add(0), bus as u32); // word0 addr_lo
        write_volatile(d.add(1), TXD_USED | wrap); // word1 IDLE (software-owned) until EL0 arms it
        write_volatile(d.add(2), (bus >> 32) as u32); // word2 addr_hi
        write_volatile(d.add(3), 0);
        write_volatile(d.add(4), 0);
        write_volatile(d.add(5), 0);
        core::arch::asm!("dsb sy");
    }
    let pre = r(GEM, TSR);
    if pre & TSR_W1C != 0 {
        w(GEM, TSR, pre & TSR_W1C); // W1C — never TGO
    }
    El0TxPlan { desc_off: (slot * DESC_SZ) as u32, word1: (n as u32 & RXD_FRMLEN) | TXD_LAST | wrap }
}

/// P7c stage 3 — kernel epilogue after the EL0 TX driver returns: clear the routine latched
/// status (UBR/TXCOMP) so it cannot leak into the next `tx_frame` as a phantom error, and
/// return the raw TSR for the self-test's report.
pub fn tx_finish_el0() -> u32 {
    let tsr = r(GEM, TSR);
    if tsr & TSR_W1C != 0 {
        w(GEM, TSR, tsr & TSR_W1C);
    }
    tsr
}

/// GEM hardware RX statistics (clear-on-read registers, accumulated here; read-only diagnostics).
/// [0]=frames rx [1]=256-511 [2]=512-1023 [3]=1024-1518 [4]=1519+ [5]=oversize [6]=FCS err
/// [7]=length err [8]=resource err (no RX buffer) [9]=overrun [10]=RSR (raw, last read)
pub fn rx_stats() -> [u32; 11] {
    static mut ACC: [u32; 10] = [0; 10];
    const REGS: [usize; 10] = [0x158, 0x174, 0x178, 0x17c, 0x180, 0x188, 0x190, 0x194, 0x1a0, 0x1a4];
    unsafe {
        let acc = &mut *core::ptr::addr_of_mut!(ACC);
        for (k, off) in REGS.iter().enumerate() {
            acc[k] = acc[k].wrapping_add(r(GEM, *off));
        }
        let mut out = [0u32; 11];
        out[..10].copy_from_slice(acc);
        out[10] = r(GEM, RSR);
        out
    }
}

/// ADR 0067 E2 (bench `gem-async-tx`): asynchronous GEM transmit. `send` arms the frame in the next slot, kicks the
/// transmitter only when it is idle (TSR.TGO clear) and returns without waiting. Completions are reaped in order
/// from `TX_TAIL` (descriptor USED set again by the GEM) at the next `send` and at the top of every WAN poll
/// (`service`), which also re-issues a kick that the controller dropped or that arrived after it stopped on the
/// unarmed slot (UBR). One slot always stays idle (USED=1), so the ring has a terminator and the GEM's queue pointer
/// parks on the next slot software arms. Back-pressure: with the ring full `send` waits (bounded, the synchronous
/// path's budget) for the oldest frame; a ring that makes no progress, or a halting TSR error, is resynchronised
/// as the synchronous timeout path does (TE low, every descriptor idle, TBQP at slot 0, TE high) and the frames
/// in flight are counted as dropped.
///
/// Bench measurement `[P-txasync]`: 150 s after the first WAN poll, one burst of inert 60-byte frames
/// (EtherType 0x88B5) synchronous, then the same burst asynchronous; CNTPCT ticks per frame for both, plus the
/// completion polls per frame (the work counter: <= 1 asynchronous).
#[cfg(feature = "gem-async-tx")]
pub mod txa {
    use super::*;

    static mut ON: bool = true;
    static mut TX_TAIL: usize = 0;
    static mut TX_INFL: usize = 0;
    /// frames, completion polls, full-ring waits, kicks, resyncs, frames dropped by a resync
    static mut ST: [u32; 6] = [0; 6];
    /// [kicks issued by `service` (the transmitter had stopped with frames queued), tail re-aligned to the head]
    static mut SVC: [u32; 2] = [0; 2];
    pub fn service_stats() -> [u32; 2] {
        unsafe { *core::ptr::addr_of!(SVC) }
    }
    fn svc(i: usize) {
        unsafe { (*core::ptr::addr_of_mut!(SVC))[i] = (*core::ptr::addr_of!(SVC))[i].wrapping_add(1) };
    }
    /// The ring was re-initialised (`tx_init`): head, tail and the in-flight count all start at slot 0.
    pub fn ring_reset() {
        set(0, 0, 0);
    }
    #[cfg(feature = "txasync-bench")]
    static mut BENCH_AT: u64 = 0;

    fn st(i: usize, d: u32) {
        unsafe { (*core::ptr::addr_of_mut!(ST))[i] = (*core::ptr::addr_of!(ST))[i].wrapping_add(d) };
    }
    pub fn stats() -> [u32; 6] {
        unsafe { *core::ptr::addr_of!(ST) }
    }
    pub fn on() -> bool {
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(ON)) }
    }
    #[cfg(feature = "txasync-bench")]
    fn set_on(v: bool) {
        unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(ON), v) };
    }
    fn head() -> usize {
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(TX_SLOT)) }
    }
    fn tail() -> usize {
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(TX_TAIL)) }
    }
    fn infl() -> usize {
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(TX_INFL)) }
    }
    fn set(h: usize, t: usize, n: usize) {
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!(TX_SLOT), h);
            core::ptr::write_volatile(core::ptr::addr_of_mut!(TX_TAIL), t);
            core::ptr::write_volatile(core::ptr::addr_of_mut!(TX_INFL), n);
        }
    }
    fn desc(i: usize) -> *mut u32 {
        nc_desc(unsafe { core::ptr::addr_of!(TXRING.desc) as usize } + i * DESC_SZ)
    }
    fn kick() {
        w(GEM, NCR, NCR_RE | NCR_TE | NCR_MPE | NCR_TSTART); // explicit write, never RMW (see tx_frame)
        st(3, 1);
    }

    /// Reap completed frames in order; returns how many.
    fn reap() -> usize {
        let (mut t, mut n) = (tail(), infl());
        let mut done = 0;
        while n > 0 {
            st(1, 1);
            if unsafe { read_volatile(desc(t).add(1)) } & TXD_USED == 0 {
                break;
            }
            t = (t + 1) % NTX;
            n -= 1;
            done += 1;
        }
        if done > 0 {
            set(head(), t, n);
            let ts = r(GEM, TSR);
            if ts & (TSR_UBR | TSR_TXCOMP) != 0 {
                w(GEM, TSR, ts & (TSR_UBR | TSR_TXCOMP)); // routine latches (queue drained / frame done)
            }
        }
        done
    }

    /// The synchronous timeout path's resynchronisation; the frames in flight are lost.
    fn resync(err: u32) {
        unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(LAST_TX_ERR), if err == 0 { TSR_TGO } else { err }) };
        st(4, 1);
        st(5, infl() as u32);
        w(GEM, NCR, NCR_RE | NCR_MPE); // TE low; RE stays up (the detection path keeps receiving)
        unsafe {
            core::arch::asm!("dsb sy");
            for i in 0..NTX {
                let wrap = if i == NTX - 1 { TXD_WRAP } else { 0 };
                write_volatile(desc(i).add(1), TXD_USED | wrap);
            }
            core::arch::asm!("dsb sy");
        }
        let rb = unsafe { core::ptr::addr_of!(TXRING.desc) as u64 } + DMA_BUS_OFFSET;
        w(GEM, TBQPH, (rb >> 32) as u32);
        w(GEM, TBQP, rb as u32);
        set(0, 0, 0);
        let ts = r(GEM, TSR);
        if ts & TSR_W1C != 0 {
            w(GEM, TSR, ts & TSR_W1C);
        }
        w(GEM, NCR, NCR_RE | NCR_TE | NCR_MPE);
    }

    /// A halting error other than the routine UBR latched since the last look: resynchronise.
    fn check_errors() {
        let ts = r(GEM, TSR);
        if ts & (TSR_HALTING & !TSR_UBR) != 0 {
            resync(ts);
        }
    }

    /// Wait (bounded) until `cond` holds, re-kicking an idle transmitter; false = no progress (resynchronised).
    fn wait_for(cond: fn() -> bool) -> bool {
        let mut spins = 0u32;
        loop {
            reap();
            if cond() {
                return true;
            }
            if spins.is_multiple_of(RETRIGGER_SPINS) && infl() > 0 && r(GEM, TSR) & TSR_TGO == 0 {
                kick();
            }
            spins += 1;
            if spins >= TX_POLL_BUDGET {
                resync(r(GEM, TSR));
                return false;
            }
            core::hint::spin_loop();
        }
    }

    pub fn send(bytes: &[u8]) -> Option<u32> {
        let n = bytes.len().min(TXBUF);
        st(0, 1);
        // Reap in batches: only once half the ring is in flight (each look at an unfinished descriptor is a wasted
        // poll; metal 2026-12-04 run 1 reaped on every send: 2.00 polls per frame).
        if infl() >= NTX / 2 {
            reap();
        }
        if infl() >= NTX - 1 {
            st(2, 1);
            if !wait_for(|| infl() < NTX - 1) {
                return None;
            }
        }
        let slot = head();
        let bufpa = unsafe { core::ptr::addr_of!(TXRING.buf[slot]) as usize };
        let (write_va, bus) = (bufpa + NC_VA, bufpa as u64 + DMA_BUS_OFFSET);
        unsafe {
            let dst = write_va as *mut u8;
            for (k, &b) in bytes[..n].iter().enumerate() {
                core::ptr::write_volatile(dst.add(k), b);
            }
            core::arch::asm!("dsb sy"); // frame bytes visible before the descriptor is armed
            let d = desc(slot);
            let wrap = if slot == NTX - 1 { TXD_WRAP } else { 0 };
            write_volatile(d.add(0), bus as u32);
            write_volatile(d.add(2), (bus >> 32) as u32);
            core::arch::asm!("dmb oshst", options(nostack, preserves_flags)); // audit B2: address before ownership
            write_volatile(d.add(1), (n as u32 & RXD_FRMLEN) | TXD_LAST | wrap); // USED=0: hand it to the GEM
            core::arch::asm!("dsb sy");
        }
        set((slot + 1) % NTX, tail(), infl() + 1);
        // ONE TSR read per frame (an RP1 register: a PCIe round trip), after arming: a halting error since the last
        // look resynchronises (this frame included, counted as dropped); otherwise kick an idle transmitter.
        let ts = r(GEM, TSR);
        if ts & (TSR_HALTING & !TSR_UBR) != 0 {
            resync(ts);
            return None;
        }
        if ts & TSR_TGO == 0 {
            kick();
        }
        Some(TXD_LAST | n as u32) // queued (the synchronous path returns the completed status word)
    }

    /// Top of every WAN poll: reap, re-kick an idle transmitter with frames pending, resynchronise on errors.
    pub fn service() {
        #[cfg(feature = "txasync-bench")]
        bench_tick();
        if infl() == 0 {
            // Nothing in flight means tail == head. Found 2026-12-10 on metal: `tx_init` (run again at uplink
            // bring-up) put the head back to slot 0 and left the tail where it was. `reap` then read idle slots
            // ahead of the head, counted every new frame complete at once, and this pass never saw a frame pending:
            // a frame armed just as the GEM stopped on the previous one (TGO still set at `send`'s one TSR read, so
            // no kick) stayed in the ring until the next send, seconds later (the last frame of a burst from a
            // Wi-Fi client; half of all fragmented UDP echoes lost to a 2 s timeout). Re-align and count it.
            if tail() != head() {
                set(head(), head(), 0);
                svc(1);
            }
            return;
        }
        check_errors();
        reap();
        if infl() > 0 && r(GEM, TSR) & TSR_TGO == 0 {
            kick();
            svc(0);
        }
    }

    /// Every frame of ours completed (or resynchronised away).
    pub fn drain() {
        if infl() > 0 {
            let _ = wait_for(|| infl() == 0);
        }
    }

    #[cfg(feature = "txasync-bench")]
    fn cnt() -> (u64, u64) {
        let (c, f): (u64, u64);
        unsafe {
            core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) c, options(nomem, nostack));
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack));
        }
        (c, f)
    }

    #[cfg(feature = "txasync-bench")]
    fn burst(n: u32) -> (u32, u64) {
        let mut frame = [0u8; 60];
        frame[0..6].copy_from_slice(&[0xff; 6]);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
        frame[12] = 0x88;
        frame[13] = 0xb5;
        let mut ok = 0;
        let (t0, _) = cnt();
        for i in 0..n {
            frame[14] = i as u8;
            if tx_frame(&frame).is_some() {
                ok += 1;
            }
        }
        drain();
        (ok, cnt().0 - t0)
    }

    #[cfg(feature = "txasync-bench")]
    /// `[P-txasync]`: one synchronous and one asynchronous burst of the same inert frames, 150 s into the WAN loop.
    fn bench_tick() {
        let (now, f) = cnt();
        let at = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(BENCH_AT)) };
        if at == u64::MAX {
            return;
        }
        if at == 0 {
            unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(BENCH_AT), now + 150 * f) };
            return;
        }
        if now < at {
            return;
        }
        unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(BENCH_AT), u64::MAX) };
        const N: u32 = 2000;
        drain();
        set_on(false);
        let (ok_s, t_s) = burst(N);
        set(head(), head(), 0); // the synchronous path advanced (or reset) TX_SLOT; nothing of ours in flight
        set_on(true);
        let s0 = stats();
        let (ok_a, t_a) = burst(N);
        let s1 = stats();
        let ns = |t: u64| t * 1_000_000_000 / f.max(1) / N as u64;
        let polls_x100 = (s1[1] - s0[1]) as u64 * 100 / N as u64;
        let (nss, nsa) = (ns(t_s), ns(t_a));
        let gain = (nsa * 100).checked_div(nss).map_or(0, |r| 100 - r as i64);
        let pass = ok_s == N && ok_a == N && s1[4] == s0[4] && polls_x100 <= 100 + 10 && nsa * 10 <= nss * 7;
        crate::_print(format_args!(
            " [P-txasync] {} — ADR 0067 E2: {} inert 60 B frames per burst; synchronous {} ns/frame ({} sent), asynchronous {} ns/frame ({} sent): {}% less; completion polls per frame {}.{:02} (target <= 1.10: one per frame + one per batch reap), full-ring waits {}, kicks {}, resyncs {} (dropped {}); target >= 30% less\n",
            if pass { "PASS" } else { "MEASURED" }, N, nss, ok_s, nsa, ok_a, gain, polls_x100 / 100, polls_x100 % 100,
            s1[2] - s0[2], s1[3] - s0[3], s1[4] - s0[4], s1[5] - s0[5]));
    }
}
