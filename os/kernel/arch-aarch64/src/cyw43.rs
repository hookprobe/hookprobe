// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P10 Stage A — CYW43455 WiFi (SDIO) bring-up to the chip-ID proof-point.
//!
//! The WiFi radio is an Infineon/Cypress CYW43455 (Broadcom silicon, Linux
//! `brcmfmac`) on a **BCM2712 SDHCI** host — CPU-phys `0x10_0110_0000`, a standard
//! SD Host Controller v3 (`brcm,bcm2712-sdhci`), GIC SPI 274 — NOT the RP1. This
//! module brings the SDIO link up far enough to read the chip common-core ID at
//! `SI_ENUM_BASE` and confirm `0x4345` (BCM4345/6 = CYW43455). That is Stage A of
//! `P9_P10_BRINGUP.md`; firmware/NVRAM upload (B) and the regulatory `country`
//! iovar (C, the regdomain backlog target) build on this.
//!
//! Scope + honesty: structured off-metal from the SD-spec + brcmfmac/Pico-W
//! `cyw43-driver` sequence. SDHCI init timing (DDR50, clock divisors, WL_ON assert
//! order) and the `cfg` quirk block need on-metal iteration — this compiles under
//! `cfg(cm5)` and is wired behind `[P10-A]`, to be flash-validated like `rtl8111`.

pub use crate::apparse::{parse_dhcp_reply, DhcpResult};
use crate::apparse::{eapol_match, parse_ap_event, parse_client_dhcp, KeyWait};
use core::ptr::{read_volatile, write_volatile};

// --- BCM2712 SDHCI host controller (SD Host Controller v3 register map) --------
const SDHCI: usize = 0x10_0110_0000;

const ARG2: usize = 0x00;
const BLK_SIZE_CNT: usize = 0x04; // [15:0]=block size, [31:16]=block count
const ARG1: usize = 0x08;
const CMD_XFER: usize = 0x0C; // [15:0]=transfer mode, [31:16]=command
const RESP0: usize = 0x10; // 0x10..0x1c = 128-bit response
const BUF_DATA: usize = 0x20; // PIO data port
const PRESENT_STATE: usize = 0x24;
const HOST_CTRL1: usize = 0x28; // [7:0] host control, [15:8] power, ...
const CLOCK_CTRL: usize = 0x2C; // [15:0] clock control, [23:16] timeout, [24+] reset
const INT_STATUS: usize = 0x30;
const INT_ENABLE: usize = 0x34;
const SIG_ENABLE: usize = 0x38;
const HOST_CTRL2: usize = 0x3E; // [15:0] — UHS mode, 1.8V signalling

// PRESENT_STATE bits.
const CMD_INHIBIT: u32 = 1 << 0;
const DAT_INHIBIT: u32 = 1 << 1;
const PS_BUF_RD_EN: u32 = 1 << 11; // Buffer Read Enable — FIFO holds valid data
// CLOCK_CTRL bits.
const INT_CLK_EN: u16 = 1 << 0;
const INT_CLK_STABLE: u16 = 1 << 1;
const SD_CLK_EN: u16 = 1 << 2;
const RST_ALL: u8 = 1 << 0; // in SW-reset byte @0x2F
const RST_CMD: u8 = 1 << 1;
const RST_DAT: u8 = 1 << 2;
// INT_STATUS bits.
const INT_CMD_DONE: u32 = 1 << 0;
const INT_XFER_DONE: u32 = 1 << 1;
const INT_BUF_WR_RDY: u32 = 1 << 4;
const INT_BUF_RD_RDY: u32 = 1 << 5;
const INT_CARD: u32 = 1 << 8; // SDIO Card Interrupt (in-band) — we poll instead
const PS_BUF_WR_EN: u32 = 1 << 10; // Buffer Write Enable — FIFO can accept data
const INT_ERR: u32 = 1 << 15;
// CMD flags (in the high half of CMD_XFER).
const RESP_48: u16 = 0b10; // response type 48-bit
const RESP_48_BUSY: u16 = 0b11;
const RESP_136: u16 = 0b01;
const CMD_CRC_CHK: u16 = 1 << 3;
const CMD_IDX_CHK: u16 = 1 << 4;
const CMD_DATA: u16 = 1 << 5;
// Transfer-mode bits (low half of CMD_XFER).
const XM_READ: u16 = 1 << 4;
const XM_BLKCNT_EN: u16 = 1 << 1;
const XM_MULTI: u16 = 1 << 5;
// SDIO func-1 block size (brcmfmac SDIO_FUNC1_BLOCKSIZE) + its FBR registers.
const F1_BLOCK_SIZE: u32 = 64;
const FBR_F1_BLKSIZE_LO: u32 = 0x110;
const FBR_F1_BLKSIZE_HI: u32 = 0x111;

#[inline]
fn r8(o: usize) -> u8 {
    // step 4e-3b: during a firmware reload with el0-wifi loaded, host-controller access runs in the server too
    if let Some((_, v)) = el0_reg(hal::wifisrvabi::REG_HOST_R, 1, o as u32, 0) {
        return v as u8;
    }
    unsafe { read_volatile((SDHCI + o) as *const u8) }
}
#[inline]
fn w8(o: usize, v: u8) {
    if el0_reg(hal::wifisrvabi::REG_HOST_W, 1, o as u32, v as u32).is_some() {
        return;
    }
    unsafe { write_volatile((SDHCI + o) as *mut u8, v) };
}
#[inline]
fn r16(o: usize) -> u16 {
    // step 4e-3b: during a firmware reload with el0-wifi loaded, host-controller access runs in the server too
    if let Some((_, v)) = el0_reg(hal::wifisrvabi::REG_HOST_R, 2, o as u32, 0) {
        return v as u16;
    }
    unsafe { read_volatile((SDHCI + o) as *const u16) }
}
#[inline]
fn w16(o: usize, v: u16) {
    if el0_reg(hal::wifisrvabi::REG_HOST_W, 2, o as u32, v as u32).is_some() {
        return;
    }
    unsafe { write_volatile((SDHCI + o) as *mut u16, v) };
}
#[inline]
fn r32(o: usize) -> u32 {
    // step 4e-3b: during a firmware reload with el0-wifi loaded, host-controller access runs in the server too
    if let Some((_, v)) = el0_reg(hal::wifisrvabi::REG_HOST_R, 4, o as u32, 0) {
        return v as u32;
    }
    unsafe { read_volatile((SDHCI + o) as *const u32) }
}
#[inline]
fn w32(o: usize, v: u32) {
    if el0_reg(hal::wifisrvabi::REG_HOST_W, 4, o as u32, v as u32).is_some() {
        return;
    }
    unsafe { write_volatile((SDHCI + o) as *mut u32, v) };
}

/// Set once the kernel has armed the generic-timer EVENT STREAM (CNTKCTL_EL1.EVNTEN):
/// from then on every `delay()` spin parks the core in `wfe` between ~19 µs event-stream
/// wakeups instead of burning the A76 at 100 % (the thermal fix 23164ad gave the prod
/// loop; the WiFi bring-up + AP loops spend most of their life in `delay(1_000)`).
/// A bare `wfe` with IRQs masked and NO event stream could sleep until an external SEV,
/// so the flag gates it.
static mut EVENT_STREAM_ON: bool = false;
pub fn set_event_stream_armed() {
    unsafe { EVENT_STREAM_ON = true };
}

fn delay(us: u64) {
    crate::bringup::point();
    let (freq, start): (u64, u64);
    unsafe {
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
        core::arch::asm!("mrs {}, cntpct_el0", out(reg) start, options(nomem, nostack));
    }
    let ticks = freq.saturating_mul(us) / 1_000_000;
    let park = unsafe { EVENT_STREAM_ON };
    loop {
        let now: u64;
        unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) now, options(nomem, nostack)) };
        if now.wrapping_sub(start) >= ticks {
            break;
        }
        if park {
            unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
        }
    }
}

// --- SDIO command layer -------------------------------------------------------
// ADR 0065 step 4b-1: the primitives are `hal::sdio::Bus` (the code el0-wifi runs too); these are the kernel's
// wrappers over its own SDHCI mapping. The bus honours wifiheal's radio-off flag, and its diagnostics are copied
// back into the statics the driver prints.
struct KMmio;
impl hal::sdio::Mmio for KMmio {
    fn r8(&self, o: usize) -> u8 {
        r8(o)
    }
    fn r16(&self, o: usize) -> u16 {
        r16(o)
    }
    fn r32(&self, o: usize) -> u32 {
        r32(o)
    }
    fn w8(&self, o: usize, v: u8) {
        w8(o, v)
    }
    fn w16(&self, o: usize, v: u16) {
        w16(o, v)
    }
    fn w32(&self, o: usize, v: u32) {
        w32(o, v)
    }
}
static mut BUS: hal::sdio::Bus<KMmio> = hal::sdio::Bus::new(KMmio);
#[cfg_attr(feature = "wifi-core", track_caller)]
fn bus() -> &'static mut hal::sdio::Bus<KMmio> {
    // M3.5d: el0-wifi may be working this controller from another core: it stops and says so first
    #[cfg(feature = "wifi-core")]
    if let Some(h) = unsafe { *core::ptr::addr_of!(EL0_STREAM) } {
        if (h.on)() {
            // which driver line still works the bus itself while the stream serves (the status block prints it)
            let line = core::panic::Location::caller().line();
            let t = unsafe { &mut *core::ptr::addr_of_mut!(BUS_DIRECT) };
            match t.iter_mut().find(|e| e.0 == line || e.0 == 0) {
                Some(e) => *e = (line, e.1.wrapping_add(1)),
                None => t[7].1 = t[7].1.wrapping_add(1),
            }
        }
        (h.hold)();
    }
    let b = unsafe { &mut *core::ptr::addr_of_mut!(BUS) };
    b.off = unsafe { RADIO_OFF };
    b
}
fn sync_diag() {
    let b = unsafe { &*core::ptr::addr_of!(BUS) };
    unsafe {
        SDIO_DIAG = b.sdio_diag;
        CMD53_DIAG = b.cmd53_diag;
    }
}

/// SDIO command indices (SD spec + SDIO).
const CMD3_SEND_RCA: u16 = 3;
const CMD5_IO_OP_COND: u16 = 5;
const CMD7_SELECT: u16 = 7;
const CMD52_IO_RW_DIRECT: u16 = 52;
const CMD53_IO_RW_EXTENDED: u16 = 53;

/// Diagnostic: (PRESENT_STATE, INT_STATUS) captured at the last command failure —
/// distinguishes a card that never responds (timeout, INT_STATUS ~0) from a host
/// that rejected the response (INT_ERR bits set).
static mut SDIO_DIAG: (u32, u32) = (0, 0);
/// ADR 0065 step 4a: the SDHCI identity registers as the kernel reads them (`hal::wifisrvabi::PROBE_REGS`), to compare
/// with what el0-wifi reads through its device grant.
pub fn sdhci_ident() -> [u32; 6] {
    let mut v = [0u32; 6];
    for (i, off) in hal::wifisrvabi::PROBE_REGS.iter().enumerate() {
        v[i] = r32(*off);
    }
    v
}

pub fn sdio_diag() -> (u32, u32) {
    unsafe { SDIO_DIAG }
}

/// Issue an SDHCI command; return the 32-bit RESP0 (or None on error/timeout).
/// `crc_idx` = check the response CRC + command index (true for R1/R5/R6/R1b;
/// FALSE for R3/R4 — e.g. CMD5's R4 has no CRC or index, so checking it errors).
fn cmd(idx: u16, arg: u32, resp_kind: u16, crc_idx: bool, data: bool) -> Option<u32> {
    // step 4e-3a: a reload's card enumeration (CMD5 / CMD3 / CMD7) runs in el0-wifi when it is loaded
    if let Some((ok, r)) = el0_reg(hal::wifisrvabi::REG_CMD, crc_idx as u32 | (data as u32) << 1, arg, idx as u32 | (resp_kind as u32) << 16) {
        return ok.then_some(r);
    }
    let b = bus();
    let r = b.cmd(idx, arg, resp_kind, crc_idx, data);
    if r.is_none() {
        sync_diag();
    }
    r
}

/// ADR 0065 step 4e-2: while a firmware reload runs with el0-wifi loaded, its register operations (CMD52, 32-bit
/// backplane access, the F1 window) go through the server; the kernel keeps only the sequencing. Set and cleared by
/// [`fw_reload`]; never on the data path. (register ops in el0-wifi, ops this reload did in-kernel)
static mut RELOAD_REGS_EL0: bool = false;
pub static mut RELOAD_REG_OPS: (u64, u64) = (0, 0);
/// Step 4e-4: the first-boot bring-up's in-kernel RETRY (the bring-up through el0-wifi failed): no bus operation may
/// route to the server while it runs — the download's writes included.
static mut EL0_BYPASS: bool = false;
/// Step 4e-4: the bus server's two bring-up entry points (download slice write, register operation), installed
/// before the first-boot bring-up — WITHOUT the full hook table, which arrives with the WPA server (`EL0_KEYER`).
#[allow(clippy::type_complexity)]
pub static mut EL0_BUS: Option<(fn(u32, &[u8]) -> Option<bool>, fn(u8, u8, u32, u32) -> Option<(bool, u32)>)> = None;
fn bus_hooks() -> Option<(fn(u32, &[u8]) -> Option<bool>, fn(u8, u8, u32, u32) -> Option<(bool, u32)>)> {
    if unsafe { EL0_BYPASS } {
        return None;
    }
    el0().map(|h| (h.bp_write, h.bp_reg)).or(unsafe { *core::ptr::addr_of!(EL0_BUS) })
}
/// Step 4e-4: route the FIRST-BOOT bring-up (chip probe + firmware upload) through el0-wifi, as a reload is
/// (`on` = the server is loaded); counters reset when turned on. `kernel_only` = the in-kernel retry.
pub fn bringup_regs_el0(on: bool, kernel_only: bool) {
    unsafe {
        if on {
            RELOAD_REG_OPS = (0, 0);
        }
        RELOAD_REGS_EL0 = on && (el0().is_some() || (*core::ptr::addr_of!(EL0_BUS)).is_some());
        EL0_BYPASS = kernel_only;
    }
}
/// R1 (code review 2026-11-18): set while the kernel recovers the SDIO host after a bus-server fault — that recovery
/// must run in EL1. During a reload every SDHCI access (`KMmio` -> `r8..w32`) routes to el0-wifi, so without this the
/// recovery would call back into the very server that just faulted, before it is reset (re-entrant; a second fault
/// would recurse without bound).
static mut RECOVERING: bool = false;
fn el0_reg(op: u8, fnum: u32, addr: u32, val: u32) -> Option<(bool, u32)> {
    if !unsafe { RELOAD_REGS_EL0 } || unsafe { RECOVERING } {
        return None;
    }
    let r = bus_hooks().and_then(|h| (h.1)(op, fnum as u8, addr, val));
    unsafe {
        if r.is_some() {
            RELOAD_REG_OPS.0 += 1;
        } else {
            RELOAD_REG_OPS.1 += 1;
        }
    }
    r
}

/// CMD52 (IO_RW_DIRECT): single-byte register access on SDIO function `fnum`.
/// `write`=true writes `val`; returns the read/echoed byte.
#[cfg_attr(feature = "wifi-core", track_caller)]
fn cmd52(write: bool, fnum: u32, addr: u32, val: u8) -> Option<u8> {
    use hal::wifisrvabi::{REG_CMD52_R, REG_CMD52_W};
    if let Some((ok, v)) = el0_reg(if write { REG_CMD52_W } else { REG_CMD52_R }, fnum, addr, val as u32) {
        return ok.then_some(v as u8);
    }
    let r = bus().cmd52(write, fnum, addr, val);
    if r.is_none() {
        sync_diag();
    }
    r
}

/// CMD53 (IO_RW_EXTENDED) block/byte read into `out` from function `fnum` at
/// `addr` (byte mode, incrementing). PIO via the buffer data port.
#[cfg_attr(feature = "wifi-core", track_caller)]
fn cmd53_read(fnum: u32, addr: u32, out: &mut [u8]) -> bool {
    let ok = bus().cmd53_read(fnum, addr, out);
    if !ok {
        sync_diag();
    }
    ok
}

// --- Backplane (SI) access via F1 -------------------------------------------
// F1 holds a 15-bit window into the SoC backplane; the top address bits are set
// via SBADDRLOW/MID/HIGH so CMD53 on F1 reaches an arbitrary backplane address.
const SB_ADDR_LOW: u32 = 0x1000A;
const SB_ADDR_MID: u32 = 0x1000B;
const SB_ADDR_HIGH: u32 = 0x1000C;
const SI_ENUM_BASE: u32 = 0x1800_0000; // chipcommon core — chip-ID at +0x00

#[cfg_attr(feature = "wifi-core", track_caller)]
fn set_backplane_window(addr: u32) -> bool {
    if let Some((ok, _)) = el0_reg(hal::wifisrvabi::REG_WINDOW, 1, addr, 0) {
        return ok;
    }
    let ok = bus().set_backplane_window(addr);
    if !ok {
        sync_diag();
    }
    ok
}

/// BCM2712 SDHCI `cfg` quirk-block init (@ base+0x400) — the piece the plan flagged.
/// Mirrors sdhci_brcmstb_cfginit_2712. The critical one for WiFi: FORCE CARD
/// PRESENCE — the CYW43455 is non-removable with no card-detect pin, so without the
/// SDCD_N test override the controller sees "no card" and never issues commands
/// (→ CMD5 timeout). Also select SD (not MMC) mode + tell it the base-clock MHz.
fn sdhci_cfg_init() {
    const CFG: usize = 0x10_0110_0400;
    unsafe {
        // SDIO_CFG_CTRL (0x00): force presence — SDCD_N_TEST_EN(bit31)=1, LEV(bit30)=0.
        let ctrl = read_volatile(CFG as *const u32);
        write_volatile(CFG as *mut u32, (ctrl & !(1u32 << 30)) | (1u32 << 31));
        // SDIO_CFG_SD_PIN_SEL (0x44): SD mode = BIT(1).
        let sel = read_volatile((CFG + 0x44) as *const u32);
        write_volatile((CFG + 0x44) as *mut u32, (sel & !0x3) | 0x2);
        // SDIO_CFG_CQ_CAPABILITY (0x4c): (3<<12) | base_clk_mhz (clk_emmc2 = 100 MHz).
        write_volatile((CFG + 0x4c) as *mut u32, (3 << 12) | 100);
        core::arch::asm!("dsb sy");
    }
}

// --- SDHCI host init ----------------------------------------------------------
fn host_reset() {
    w8(0x2F, RST_ALL); // SW reset all
    let mut spin = 0u32;
    while r8(0x2F) & RST_ALL != 0 && spin < 1_000_000 {
        spin += 1;
    }
    // CRITICAL (found via Linux oracle: 0x34 reads 0x03ff010b when WiFi is up):
    // the SDHCI only LATCHES a bit into INT_STATUS (0x30) if the matching bit in
    // the Normal/Error Interrupt STATUS-ENABLE register (0x34) is set. SW-reset
    // clears 0x34, so without this every command completes on the bus but
    // INT_STATUS stays 0x00000000 forever — cmd() then spins out and reports a
    // false "timeout" (the P10 "stalled step 1, INT=0" symptom). Enable ALL
    // status bits (we need CMD_DONE, XFER_DONE, BUF_RD_RDY for PIO, and every
    // error bit). We POLL, so leave the Signal-Enable (0x38) at 0 — no IRQ line.
    // EXCEPT the SDIO Card Interrupt (bit 8, 0x100): HEQK polls the backplane
    // (SDIO-core intstatus) for frames and never uses the SDHCI in-band SDIO IRQ.
    // Once the WiFi firmware boots it asserts that in-band interrupt (mailbox
    // DEVREADY/FWREADY); in 1-bit mode a latched, unserviced card interrupt wedges
    // the command engine (Command Inhibit stuck → the P10-C first F2 write fails,
    // fail_stage=1, INT=0x100, PRESENT bit0=1). Masking it out of INT_ENABLE stops
    // the controller from ever latching/acting on it.
    w32(INT_ENABLE, 0xFFFF_FFFF & !INT_CARD); // all status bits except Card Interrupt
    w32(SIG_ENABLE, 0x0000_0000);
    // Data Timeout Control (0x2E) — set the counter to max (0xE = 2^27 clocks). SW
    // reset clears it to 0 (the SHORTEST timeout); a large data transfer then trips
    // DATA TIMEOUT (INT err 0x0010) before it completes — the 4-bit CMD53 write
    // symptom. Linux sets a non-zero timeout here too.
    w8(0x2E, 0x0E);
}

/// Set the SD clock to `divisor` (SDCLK = base / (2*divisor)); enable it.
fn set_clock(divisor: u16) {
    w16(CLOCK_CTRL, 0); // stop
    let d = divisor & 0xFF;
    let dhi = (divisor >> 8) & 0x3;
    let mut v = INT_CLK_EN | (d << 8) | (dhi << 6);
    w16(CLOCK_CTRL, v);
    let mut spin = 0u32;
    while r16(CLOCK_CTRL) & INT_CLK_STABLE == 0 && spin < 1_000_000 {
        spin += 1;
    }
    v |= SD_CLK_EN;
    w16(CLOCK_CTRL, v);
}

/// P10 Stage A: bring the SDIO link up and read the CYW43455 chip-ID.
/// Returns the 16-bit chip-ID (expect 0x4345), or None on failure.
///
/// NOTE: WL_ON (the radio's power/reset GPIO, `wl_on_reg`) must be asserted and
/// `clk_emmc2` set via the VC mailbox BEFORE this runs — those live in the caller
/// (kernel) which owns the mailbox; here we assume the rail/clock are up.
/// P10 pre-req — power + clock the CYW43455 so the SDIO link can come up. After a
/// bare-metal boot (no WiFi DT overlay) both are OFF, so CMD5 gets no response
/// (SDIO step 1). WL_ON = `gio` GPIO 28 (active-high; the SDIO2 `vmmc-supply`
/// regulator, 150 ms startup); `clk_emmc2` (id 12) is the SDIO2 base clock the
/// SDHCI divides down. `gio` (brcmstb-gpio) @ CPU 0x10_7d50_8500: bank0 DATA=+0x04,
/// IODIR=+0x08 (0=output). Returns the clk_emmc2 rate read back (0 = clock off).
/// Mux the WL_ON + SDIO2 pins to their functions via the BCM2712 pinctrl
/// (@0x10_7d50_4100). CM5 = D0 stepping (bcm2712-ds.dtsi). fsel 0 = GPIO, fsel
/// 1..8 = the pin's alt1..alt8. WL_ON gpio28 → "gpio" (fsel 0, so the gio GPIO
/// write actually drives the pin); SDIO2 gpio30-35 → "sd2" (fsel 1). Offsets/shifts
/// derived from the D0 pin_regs (GPIO_REGS mr,mb → reg mr*4-ish, shift mb*4) +
/// pin_funcs tables in pinctrl-bcm2712.c. Read-modify-write to spare neighbor pins.
fn pinmux_wifi() {
    const PINCTRL: usize = 0x10_7D50_4100;
    // (reg offset, shift, fsel)
    let sets: [(usize, u32, u32); 7] = [
        (0x08, 16, 0), // gpio28 WL_ON     -> gpio
        (0x08, 24, 1), // gpio30 SDIO2_CLK -> sd2
        (0x08, 28, 1), // gpio31 SDIO2_CMD -> sd2
        (0x0c, 0, 1),  // gpio32 SDIO2_D0  -> sd2
        (0x0c, 4, 1),  // gpio33 SDIO2_D1  -> sd2
        (0x0c, 8, 1),  // gpio34 SDIO2_D2  -> sd2
        (0x0c, 12, 1), // gpio35 SDIO2_D3  -> sd2
    ];
    for (off, shift, fsel) in sets {
        unsafe {
            let p = (PINCTRL + off) as *mut u32;
            write_volatile(p, (read_volatile(p) & !(0xF << shift)) | (fsel << shift));
        }
    }
    unsafe { core::arch::asm!("dsb sy") };
}

pub fn radio_power_on() -> u32 {
    // Powering the radio on ends "radio off": without this, the in-kernel redo of a failed first bring-up (which
    // power-cycles the radio through `radio_off`) had every SDIO command refused and could never succeed.
    unsafe { RADIO_OFF = false };
    // Mux the pins FIRST — WL_ON's GPIO write and the SDHCI's SDIO2 signals only
    // reach the physical pads once their function-select is set.
    pinmux_wifi();
    const GIO: usize = 0x10_7D50_8500;
    unsafe {
        let iodir = (GIO + 0x08) as *mut u32;
        write_volatile(iodir, read_volatile(iodir) & !(1u32 << 28)); // WL_ON = output
        let data = (GIO + 0x04) as *mut u32;
        // RESET PULSE: drive WL_ON LOW first. Just holding it high never resets a chip
        // that was already powered from a prior boot — the BCM43455 PLL stays wedged so
        // HT_AVAIL never sets (CHIPCLKCSR 0x52, HT bit 0x80 clear) and F2 never comes
        // ready. Pulse low → settle → high for a clean power-on every boot.
        write_volatile(data, read_volatile(data) & !(1u32 << 28)); // WL_ON LOW (reset)
        core::arch::asm!("dsb sy");
        delay(20_000); // hold in reset
        write_volatile(data, read_volatile(data) | (1u32 << 28)); // WL_ON HIGH (radio on)
        core::arch::asm!("dsb sy");
    }
    // Ensure clk_emmc2 is running (the SDHCI clock-control divides it further).
    let _ = crate::mailbox::set_clock_rate(crate::mailbox::CLK_EMMC2, 100_000_000);
    delay(150_000); // wl_on_reg startup-delay-us
    crate::mailbox::get_clock_rate(crate::mailbox::CLK_EMMC2).unwrap_or(0)
}

/// P10 diagnosis dump: confirm each stage's register actually took.
/// [0]=gio bank0 DATA (WL_ON = bit28 should be 1), [1]=pinctrl mux 0x08 (gpio28
/// nibble@16 should be 0, gpio30/31 @24/28 should be 1), [2]=pinctrl mux 0x0c
/// (gpio32-35 @0/4/8/12 should be 1), [3]=SDHCI CAPS (base clock MHz in [13:8]),
/// [4]=SDHCI CLOCK_CTRL (SD_CLK_EN bit2 + INT_CLK_STABLE bit1 should be set),
/// [5]=SDHCI HOST_CTRL1/power (power-on bit8, 3.3V).
pub fn p10_regdump() -> [u32; 6] {
    unsafe {
        [
            read_volatile(0x10_7D50_8504 as *const u32), // gio DATA
            read_volatile(0x10_7D50_4108 as *const u32), // pinctrl mux 0x08
            read_volatile(0x10_7D50_410C as *const u32), // pinctrl mux 0x0c
            r32(0x40),                                    // SDHCI CAPABILITIES
            r32(CLOCK_CTRL),                              // clock control
            r32(HOST_CTRL1),                              // host ctrl + power
        ]
    }
}

/// Last SDIO bring-up step reached (diagnostic): 1=host init, 2=CMD5 OCR,
/// 3=CMD5 ready, 4=CMD3/7 select, 5=F1 enabled, 6=chip-ID read. On a SILENT probe
/// this localizes where the SDIO link stalls (clock/WL_ON vs a later step).
static mut SDIO_STEP: u8 = 0;
pub fn sdio_last_step() -> u8 {
    unsafe { SDIO_STEP }
}

pub fn chip_id_probe() -> Option<u16> {
    unsafe { SDIO_STEP = 1 };
    host_reset();
    sdhci_cfg_init(); // force card presence (non-removable) + SD mode — BEFORE CMD5
    // Bus power @ 3.3V (power control byte @0x29: bit0=on, [3:1]=voltage 0b111).
    w8(0x29, (0b111 << 1) | 1);
    delay(2_000);
    set_clock(0x80); // slow init clock (~400 kHz-ish; tuned on metal)
    delay(2_000);
    // NOTE: the CM5 WiFi SDIO2 bus runs at 3.3V I/O for init — the Linux oracle
    // showed HOST_CTRL2 = 0x0000 (no 1.8V signalling) with WiFi fully up, so we
    // leave HOST_CTRL2 alone here. (A UHS voltage switch, if ever needed, is a
    // CMD11 sequence done AFTER the card answers — not a blind bit-set before it.)

    // CMD5 arg=0 → OCR; then CMD5 arg=OCR until ready (bit31).
    let ocr = cmd(CMD5_IO_OP_COND, 0, RESP_48, false, false)?;
    unsafe { SDIO_STEP = 2 };
    let mut ready = false;
    for _ in 0..50 {
        if let Some(r) = cmd(CMD5_IO_OP_COND, ocr & 0x00FF_FFFF, RESP_48, false, false) {
            if r & (1 << 31) != 0 {
                ready = true;
                break;
            }
        }
        delay(2_000);
    }
    if !ready {
        return None;
    }
    unsafe { SDIO_STEP = 3 };
    // CMD3 → RCA (upper 16 bits of R6); CMD7 select.
    let rca = cmd(CMD3_SEND_RCA, 0, RESP_48, true, false)? >> 16;
    cmd(CMD7_SELECT, rca << 16, RESP_48_BUSY, true, false)?;
    unsafe { SDIO_STEP = 4 };
    // Bus WIDTH: stay 1-bit (D0 only) for now. 4-bit (card CCCR 0x07=0x02 + host
    // HOST_CTRL1 bit1) made CMD53 writes TIME OUT — the D1..D3 DAT lines don't
    // deliver data (pinmux/carrier routing to confirm). 1-bit uses only D0, which
    // is the same line CMD/CMD52 use and works. Keep card + host both at 1-bit
    // (card defaults to 1-bit at reset; leave CCCR 0x07 = 0x00, host bit1 = 0).
    cmd52(true, 0, 0x07, 0x00)?;
    // Enable F1 (I/O-enable 0x02 bit1), wait ready (I/O-ready 0x03 bit1).
    cmd52(true, 0, 0x02, 0x02)?;
    for _ in 0..50 {
        if cmd52(false, 0, 0x03, 0)? & 0x02 != 0 {
            break;
        }
        delay(1_000);
    }
    unsafe { SDIO_STEP = 5 };
    // Request the ALP clock on the backplane BEFORE any chipcommon read. Without it
    // the SI backplane is UNCLOCKED and F1 reads return noise — the observed
    // raw=0xff966a53/reread=0x00000000 (unstable) chip-ID garbage. Mirrors brcmfmac
    // brcmf_sdio_htclk/ALP path: write CHIPCLKCSR ALP_AVAIL_REQ, poll ALP_AVAIL.
    let _ = cmd52(true, 1, CHIPCLKCSR, SBSDIO_ALP_AVAIL_REQ);
    for _ in 0..200 {
        if let Some(v) = cmd52(false, 1, CHIPCLKCSR, 0) {
            if v & SBSDIO_ALP_AVAIL != 0 {
                break;
            }
        }
        delay(1_000);
    }
    // Point the F1 backplane window at chipcommon.
    let win_ok = set_backplane_window(SI_ENUM_BASE);
    // Read chipcommon[0..4] (the chip-ID reg) via 4 CMD52 BYTE reads — the proven
    // path (steps 1-4 use cmd52 fine). CMD53's data phase returns deterministic
    // garbage (0xff966a53); byte reads at the window offset (no 4-byte flag)
    // sidestep that and, per brcmfmac, are valid for register-sized backplane reads.
    let base = SI_ENUM_BASE & 0x7FFF;
    let mut id = [0u8; 4];
    for i in 0..4u32 {
        id[i as usize] = cmd52(false, 1, base + i, 0).unwrap_or(0xEE);
    }
    // Keep the CMD53 read as a side-by-side diagnostic (was it a CMD53 bug?).
    let mut c53 = [0u8; 4];
    let _ = cmd53_read(1, base | 0x8000, &mut c53);
    unsafe { CHIPID_DIAG = (u32::from_le_bytes(id), u32::from_le_bytes(c53), win_ok) };
    unsafe { SDIO_STEP = 6 };
    Some(u16::from_le_bytes([id[0], id[1]]))
}

static mut CHIPID_DIAG: (u32, u32, bool) = (0, 0, false);
/// (chipcommon[0..4] via CMD52 byte reads, same via CMD53, backplane-window ACK).
pub fn chipid_diag() -> (u32, u32, bool) {
    unsafe { CHIPID_DIAG }
}

static mut BUSWIDTH_DIAG: (u32, u32) = (0, 0); // (CCCR 0x07 readback, host_ctrl1)
/// Switch the SDIO bus to 4-bit — the fix for the DAT1 in-band-interrupt wedge that
/// takes down the whole device (incl F0) the instant F2 is enabled in 1-bit mode.
/// Order (mmc_sdio_init_card): set the CARD to 4-bit FIRST (CCCR 0x07 RMW |= 0x02, while
/// the host is still 1-bit), THEN flip the host Data-Transfer-Width (HOST_CTRL1 bit1).
/// Verifies the card accepted it (CCCR reads back 4-bit); reverts to 1-bit if not.
/// Returns true if 4-bit is active.
fn set_bus_width_4bit() -> bool {
    let cccr = cmd52(false, 0, 0x07, 0).unwrap_or(0);
    // card -> 4-bit (clear width bits[1:0], set 0x02; do NOT touch CD_DISABLE bit7).
    let _ = cmd52(true, 0, 0x07, (cccr & !0x03) | 0x02);
    // host -> 4-bit.
    w8(HOST_CTRL1, r8(HOST_CTRL1) | 0x02);
    let rb = cmd52(false, 0, 0x07, 0).unwrap_or(0);
    unsafe { BUSWIDTH_DIAG = (rb as u32, r8(HOST_CTRL1) as u32) };
    if rb & 0x03 == 0x02 {
        true
    } else {
        // revert to 1-bit (both card + host) — keep the proven 1-bit path.
        let _ = cmd52(true, 0, 0x07, cccr & !0x03);
        w8(HOST_CTRL1, r8(HOST_CTRL1) & !0x02);
        false
    }
}
/// (CCCR 0x07 readback — 0x02 = card in 4-bit; SDHCI HOST_CTRL1 — bit1 = host 4-bit).
pub fn buswidth_diag() -> (u32, u32) {
    unsafe { BUSWIDTH_DIAG }
}

// ============================================================================
// P10 Stage B — firmware / NVRAM / CLM upload + ARMCR4 start (F2 ready)
// P10 Stage C — BCDC control + clmload + country iovar (the regdomain target)
//
// The control-layer ENCODERS below (NVRAM strip, BCDC/iovar framing, CLM chunking,
// country struct) are pure logic and correct off-metal. The SDIO/backplane TIMING
// (ALP/HT clock, ARMCR4 halt/clear order, F2-ready, SDPCM credits) is structured
// from brcmfmac + OpenBSD bwfm and iterates on metal.
//
// REGDOMAIN — three metal-proven facts (2026-07-23, cross-checked vs a live CM5
// Linux, brcmfmac source, OpenWRT, FreeBSD net80211):
//   1. The CYW43455 FIRMWARE is the regulatory authority — it enforces per-country
//      channels/power from its CLM blob. No host stack (Linux cfg80211 or FreeBSD
//      net80211) can override it; both are advisory over a FullMAC radio.
//   2. FIRMWARE VERSION MATTERS: 7.45.234 (2021) SILENTLY IGNORES the country set —
//      the radio stays world/99, ch12/13 + full ETSI 5 GHz stay blocked (the "stuck
//      at country 99" symptom). Firmware >= 7.45.265 honors it. stage-wifi-firmware.sh
//      REQUIRES >= 7.45.265 and bakes ccode=RO into the NVRAM (verbatim loader → the
//      firmware's power-on domain, deterministic; no `iw reg set` negotiation needed).
//   3. set_regdomain() below is the runtime belt-and-braces (clmload → country iovar).
//      With ccode already in NVRAM it is a confirming no-op; kept for a live re-set.
// ALL-CHANNEL SENSING (HookProbe "the OS is the sensor"): the country iovar governs
// AP/TX legality only. The DETECTION plane monitors ALL channels via RX/monitor +
// channel-hop — the firmware permits passive receive on every channel under any
// regd — so wide spectrum visibility does NOT require (nor imply) illegal TX.
// ============================================================================

/// The CYW43455 vendor files (firmware, board NVRAM, regulatory blob).
///
/// Default build: linked into the image (as before). With the `fwfiles` feature (ADR 0067 D11, build-plan
/// item L0.1) nothing of them is in the image: the kernel reads them from the boot partition, checks them
/// against SHA-256 pins (`kernel::fwfiles`) and installs them here before the first bring-up. Until then
/// the three slices are empty and bring-up reports the chip unavailable.
#[cfg(not(feature = "fwfiles"))]
mod fwsrc {
    /// Gap H (2026-12-09): the firmware is one LZ4 block in the image (build.rs `pack_firmware`, round-trip checked at
    /// build time), ~121 KB smaller than raw. Unpacked at EVERY call (a bring-up: rare), like the EL0 images
    /// (`kernel::packed`), so a bring-up always uploads what the boot signature covers, never a RAM copy that stayed
    /// around. A block that does not unpack (a build fault) gives an empty firmware: bring-up reports the chip
    /// unavailable, as with `fwfiles` before its files are installed.
    mod len {
        include!(concat!(env!("OUT_DIR"), "/cyw43455-sdio.bin.len.rs"));
    }
    static FW_PACKED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cyw43455-sdio.bin.lz4"));
    static mut FW_BUF: [u8; len::LEN] = [0; len::LEN];
    static NVRAM_TXT: &[u8] = include_bytes!("../../firmware/brcm/cyw43455-sdio-cm5.nvram.txt");
    static CLM_BLOB: &[u8] = include_bytes!("../../firmware/brcm/cyw43455-sdio.clm_blob");
    static mut FW_OK: bool = false;
    /// The firmware: unpacked on first use after `refresh` (only `fw_bin` calls this).
    pub fn fw() -> &'static [u8] {
        // SAFETY: core 0 only (bring-up and the radio paths run there). The buffer is written only here, and only
        // when no unpacked copy is current, i.e. right after `refresh`, which runs at the start of an upload before
        // any firmware slice is taken.
        unsafe {
            if !FW_OK {
                FW_OK = hal::lz4::decompress(FW_PACKED, &mut *core::ptr::addr_of_mut!(FW_BUF)) == Some(len::LEN);
            }
            if FW_OK { &*core::ptr::addr_of!(FW_BUF) } else { &[] }
        }
    }
    /// The next `fw` unpacks again from the signed image (each firmware upload starts here: an upload never uses a
    /// RAM copy left over from an earlier one).
    pub fn refresh() {
        unsafe { FW_OK = false };
    }
    /// Board NVRAM and CLM blob (stored raw: small).
    pub fn small() -> (&'static [u8], &'static [u8]) {
        (NVRAM_TXT, CLM_BLOB)
    }
    /// Present without unpacking it.
    pub fn fw_present() -> bool {
        len::LEN >= 4 && !FW_PACKED.is_empty()
    }
}
#[cfg(feature = "fwfiles")]
mod fwsrc {
    static mut SET: (&[u8], &[u8], &[u8]) = (&[], &[], &[]);
    pub fn fw() -> &'static [u8] {
        unsafe { SET.0 }
    }
    pub fn small() -> (&'static [u8], &'static [u8]) {
        unsafe { (SET.1, SET.2) }
    }
    pub fn fw_present() -> bool {
        fw().len() >= 4
    }
    pub fn refresh() {}
    /// Install verified files (called once at boot, before any bring-up, by `kernel::fwfiles::load`).
    pub fn install(fw: &'static [u8], nvram: &'static [u8], clm: &'static [u8]) {
        unsafe { SET = (fw, nvram, clm) };
    }
}
/// The firmware image (empty until installed, with `fwfiles`).
pub fn fw_bin() -> &'static [u8] {
    fwsrc::fw()
}
/// The board NVRAM text.
pub fn nvram_txt() -> &'static [u8] {
    fwsrc::small().0
}
/// The regulatory (CLM) blob.
pub fn clm_blob() -> &'static [u8] {
    fwsrc::small().1
}
/// Are the vendor files available to bring the chip up?
pub fn firmware_present() -> bool {
    fwsrc::fw_present() && !fwsrc::small().0.is_empty()
}
/// Hand verified vendor files to the driver (`fwfiles` builds only).
#[cfg(feature = "fwfiles")]
pub fn install_firmware(fw: &'static [u8], nvram: &'static [u8], clm: &'static [u8]) {
    fwsrc::install(fw, nvram, clm);
}

// BCM4345/6 (CYW43455) ARMCR4 geometry + F1 chip-backplane control regs.
// CRITICAL (metal + brcmfmac brcmf_chip_tcm_rambase): the 4345 firmware loads at
// 0x198000 (the CR4 TCM base), NOT 0. Only the 4-byte reset VECTOR goes to addr 0.
const RAM_BASE: u32 = 0x0019_8000; // CR4 TCM base — full firmware image loads here
const RAM_SIZE: u32 = 0x0009_8000; // 608 KiB
const RESET_VEC_ADDR: u32 = 0x0000_0000; // fw[0..4] (reset vector) → backplane addr 0
const CHIPCLKCSR: u32 = 0x1000E; // F1 clock-control (backplane)
const SBSDIO_ALP_AVAIL_REQ: u8 = 0x08;
const SBSDIO_HT_AVAIL_REQ: u8 = 0x10;
const SBSDIO_ALP_AVAIL: u8 = 0x40;
const SBSDIO_HT_AVAIL: u8 = 0x80;
const SBSDIO_FORCE_HT: u8 = 0x02; // FORCE (latch) HT, not just request — F2 needs it
// KSO (Keep-Sdio-On). On the 43455 SDIO core (rev >= 12) the backplane is GATED until
// KSO is set: ALP-clocked F1 register reads still work, but the PMU never services an
// HT request (CHIPCLKCSR stuck at 0x5a, HT_AVAIL never asserts). brcmf_sdio_kso_init
// sets this in probe_attach, BEFORE firmware download. This is the bare-metal omission
// that was blocking HT (source-verified against brcmfmac/sdio.c).
const SBSDIO_SLEEPCSR: u32 = 0x1001F; // F1 SLEEPCSR
const SBSDIO_KSO_EN: u8 = 0x01; // SLEEPCSR bit0 = keep SDIO on
// 43455 F2 data-path watermark (brcmf_sdio_bus_init, CY_43455_* constants).
const SBSDIO_WATERMARK: u32 = 0x10008;
const SBSDIO_DEVICE_CTL: u32 = 0x10009;
const SBSDIO_DEVCTL_F2WM_ENAB: u8 = 0x10;
const SBSDIO_FUNC1_MESBUSYCTRL: u32 = 0x1001D;
const CY_43455_F2_WATERMARK: u8 = 0x60;
const CY_43455_MESBUSYCTRL: u8 = 0xD0; // MES_WATERMARK(0x50) | MESBUSYCTRL_ENAB(0x80)
// SDIO-dev core sdpcmd_regs offsets (from the SDIO_DEV core regbase).
const SD_REG_TOSBMAILBOX: u32 = 0x40; // host -> firmware mailbox (SMB_INT_ACK etc.)
const SD_REG_TOSBMAILBOXDATA: u32 = 0x48;
const SD_REG_TOHOSTMAILBOXDATA: u32 = 0x4C; // firmware -> host mailbox data (DEVREADY/FWREADY)
const SD_REG_HOSTINTMASK: u32 = 0x24;
const SMB_INT_ACK: u32 = 0x02; // ack the firmware's software mailbox interrupt
const SDPCM_VERSION_MB: u32 = 4 << 16; // SDPCM_PROT_VERSION(4) << SMB_DATA_VERSION_SHIFT(16)
const HOSTINTMASK: u32 = 0x2000_00F0; // I_HMB_SW_MASK(0xF0) | I_CHIPACTIVE(1<<29)
// SDIO func-2 (WLAN data) block size = 512 (FBR 0x210/0x211).
const FBR_F2_BLKSIZE_LO: u32 = 0x210;
const FBR_F2_BLKSIZE_HI: u32 = 0x211;
// F1 backplane SBADDR window registers (byte, F1).
const SBADDR_LOW: u32 = 0x1000A;
const SBADDR_MID: u32 = 0x1000B;
const SBADDR_HIGH: u32 = 0x1000C;
// Backplane core part numbers (DMP/AMBA) we look up in the EROM.
const CORE_ARM_CR4: u32 = 0x83E;
const CORE_80211: u32 = 0x812; // D11
const CORE_SDIO_DEV: u32 = 0x829;
// AI (aidmp) core-wrapper registers — offsets from a core's WRAPBASE.
const AI_IOCTL: u32 = 0x0408;
const AI_RESET_CTL: u32 = 0x0800;
const AI_IOCTL_CLK: u32 = 0x0001;
const AI_IOCTL_FGC: u32 = 0x0002;
const AI_RESET_CTL_RESET: u32 = 0x0001;
const ARMCR4_IOCTL_CPUHALT: u32 = 0x0020;
const D11_IOCTL_PHYCLOCKEN: u32 = 0x0004;
const D11_IOCTL_PHYRESET: u32 = 0x0008;
// EROM descriptor decode (brcmf_chip_dmp_erom_scan).
const DMP_DESC_MSK: u32 = 0xF;
const DMP_DESC_COMPONENT: u32 = 0x1;
const DMP_DESC_MASTER_PORT: u32 = 0x3;
const DMP_DESC_ADDRESS: u32 = 0x5;
const DMP_DESC_ADDRSIZE_GT32: u32 = 0x8;
const DMP_DESC_EOT: u32 = 0xF;
const DMP_COMP_PARTNUM_S: u32 = 8;
const DMP_COMP_PARTNUM: u32 = 0x000F_FF00;
const DMP_SLAVE_ADDR_BASE: u32 = 0xFFFF_F000;
const DMP_SLAVE_TYPE: u32 = 0x0000_00C0;
const DMP_SLAVE_TYPE_S: u32 = 6;
const DMP_SLAVE_SIZE_TYPE: u32 = 0x0000_0030;
const DMP_SLAVE_SIZE_TYPE_S: u32 = 4;
const DMP_SLAVE_SIZE_DESC: u32 = 0x3;
// CCCR: I/O-enable 0x02, I/O-ready 0x03. F2 = bit2.
const SDIO_FUNC_ENABLE: u32 = 0x02;
const SDIO_FUNC_READY: u32 = 0x03;
const SDIO_F2: u8 = 0x04;

/// Process the NVRAM text into the firmware's download format: strip comments +
/// whitespace, keep `key=value\0` pairs, pad to 4 bytes, then append the trailer
/// word `(len/4) | (~(len/4) << 16)`. Mirrors brcmfmac `brcmf_process_nvram`.
/// Returns the byte length written into `out`.
pub fn nvram_strip(src: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        // Skip leading whitespace on a line.
        while i < src.len() && (src[i] == b' ' || src[i] == b'\t' || src[i] == b'\r' || src[i] == b'\n') {
            i += 1;
        }
        if i >= src.len() {
            break;
        }
        if src[i] == b'#' {
            // comment — skip to EOL
            while i < src.len() && src[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // copy "key=value" until EOL, dropping trailing spaces; emit a NUL.
        let start = n;
        while i < src.len() && src[i] != b'\n' && src[i] != b'\r' {
            if n < out.len() {
                out[n] = src[i];
                n += 1;
            }
            i += 1;
        }
        // trim trailing spaces of this entry
        while n > start && (out[n - 1] == b' ' || out[n - 1] == b'\t') {
            n -= 1;
        }
        if n > start && n < out.len() {
            out[n] = 0;
            n += 1;
        } else {
            n = start; // blank line — drop
        }
    }
    // pad to 4-byte boundary
    while n % 4 != 0 && n < out.len() {
        out[n] = 0;
        n += 1;
    }
    // trailer word = (tokens & 0xffff) | ((~tokens & 0xffff) << 16), tokens = n/4.
    // Mask both halves (brcmf_process_nvram) — correct even if the NVRAM grows past
    // 256 KiB (the unmasked form would corrupt the high half).
    let tokens = (n / 4) as u32;
    let trailer = (tokens & 0xffff) | ((!tokens & 0xffff) << 16);
    if n + 4 <= out.len() {
        out[n..n + 4].copy_from_slice(&trailer.to_le_bytes());
        n += 4;
    }
    n
}

/// Build the `country` iovar payload: `brcmf_fil_country_le`
/// `{ char country_abbrev[4]; __le32 rev; char ccode[4]; }` (12 B). `iso` is the
/// 2-letter code; `rev` is the CLM/NVRAM regulatory revision (NOT always 0 — see
/// the FreeBSD/OpenBSD cross-check: map the (ccode,rev) pair for correct limits).
pub fn country_payload(iso: &[u8; 2], rev: i32, out: &mut [u8; 12]) {
    *out = [0; 12];
    out[0] = iso[0];
    out[1] = iso[1];
    out[4..8].copy_from_slice(&rev.to_le_bytes());
    out[8] = iso[0];
    out[9] = iso[1];
}

/// Build a `"<name>\0<data>"` iovar buffer (brcmfmac iovar wire form). Returns len.
/// The firmware interface the next control commands / data frames address (0 = the primary BSS).
static mut CUR_IF: u8 = 0;
/// Run `f` addressed to firmware interface `ifidx` (the guest BSS), then back to the primary.
pub fn with_if<R>(ifidx: u8, f: impl FnOnce() -> R) -> R {
    let prev = unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(CUR_IF), ifidx) };
    let r = f();
    unsafe { CUR_IF = prev };
    r
}
/// The interface index of the last data frame / event `ap_poll` returned (0 = primary BSS).
static mut RX_IF: u8 = 0;
pub fn last_rx_if() -> u8 {
    unsafe { RX_IF }
}

/// BENCH: try to create BSS index 1 (brcmfmac's request_ap_if: "bsscfg:ssid" {idx, len, ssid}), then bring it up
/// with the `bss` iovar, logging each firmware status and any WLC_E_IF (54) event — evidence for the guest SSID.
#[cfg(feature = "guestprobe")]
fn guest_probe() {
    let mut ss = [0u8; 36];
    let name = b"HookProbe-Guest-Probe";
    ss[..4].copy_from_slice(&(name.len() as u32).to_le_bytes());
    ss[4..4 + name.len()].copy_from_slice(name);
    let (c_ok, c_st) = bsscfg_set(b"ssid", 1, &ss);
    // the WLC_E_IF event (brcmf_if_event: ifidx, action, flags, bsscfgidx, role) if the firmware made an interface
    let mut rx = [0u8; 2048];
    let mut ifev: Option<(u8, u8, u8, u8)> = None;
    for _ in 0..40 {
        let Some((ch, _h, doff)) = read_sdpcm_frame(&mut rx) else { continue };
        if ch != 1 {
            continue;
        }
        if let Some((et, _st, _)) = parse_ap_event(&rx, doff) {
            if et == 54 {
                let ev = doff + 4 + (rx[doff + 3] as usize) * 4;
                ifev = Some((rx[ev + 72], rx[ev + 73], rx[ev + 75], rx[ev + 76]));
                break;
            }
        }
    }
    let (w_ok, w_st) = bsscfg_set(b"wsec", 1, &(AES_ENABLED | 0x40).to_le_bytes());
    let (a_ok, a_st) = bsscfg_set(b"wpa_auth", 1, &WPA2_AUTH_PSK.to_le_bytes());
    let mut be = [0u8; 8];
    be[..4].copy_from_slice(&1u32.to_le_bytes());
    be[4..].copy_from_slice(&1u32.to_le_bytes());
    let mut ib = [0u8; 32];
    let n = iovar_buf(b"bss", &be, &mut ib);
    let (b_ok, b_st) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &ib[..n], &mut []);
    // newer brcmfmac order on the NEW interface: op MANUAL_AP_BSSCFG_CREATE (3), then enable (1)
    let gif = ifev.map_or(1, |e| e.0);
    let (op3, en) = with_if(gif, || {
        let mut b2 = [0u8; 8];
        b2[..4].copy_from_slice(&1u32.to_le_bytes());
        b2[4..].copy_from_slice(&3u32.to_le_bytes());
        let mut ib2 = [0u8; 32];
        let n2 = iovar_buf(b"bss", &b2, &mut ib2);
        let r3 = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &ib2[..n2], &mut []);
        b2[4..].copy_from_slice(&1u32.to_le_bytes());
        let n2 = iovar_buf(b"bss", &b2, &mut ib2);
        let r1 = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &ib2[..n2], &mut []);
        (r3, r1)
    });
    crate::_print(format_args!(" [GUEST-PROBE] on interface {}: bss op 3 (manual AP bsscfg create) ok={} bcme {} | bss enable ok={} bcme {}\n",
        gif, op3.0, op3.1 as i32, en.0, en.1 as i32));
    crate::_print(format_args!(" [GUEST-PROBE] create bsscfg 1: ok={} bcme {} | WLC_E_IF (ifidx, action, bsscfgidx, role) = {:?} | bsscfg:wsec ok={} bcme {} | bsscfg:wpa_auth ok={} bcme {} | bss up ok={} bcme {}\n",
        c_ok, c_st, ifev, w_ok, w_st, a_ok, a_st, b_ok, b_st as i32));
    // tear it down again (bench probe only — the guest BSS stays off)
    be[4..].copy_from_slice(&0u32.to_le_bytes());
    let n = iovar_buf(b"bss", &be, &mut ib);
    let _ = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &ib[..n], &mut []);
}

/// brcmf_fil_bsscfg_data_set for a non-primary BSS: "bsscfg:<name>\0" ‖ le32 bsscfgidx ‖ data.
fn bsscfg_buf(name: &[u8], idx: u32, data: &[u8], out: &mut [u8]) -> usize {
    let mut tmp = [0u8; 160];
    let n = data.len().min(tmp.len() - 4);
    tmp[..4].copy_from_slice(&idx.to_le_bytes());
    tmp[4..4 + n].copy_from_slice(&data[..n]);
    let mut nm = [0u8; 40];
    let p = b"bsscfg:";
    nm[..p.len()].copy_from_slice(p);
    let l = name.len().min(nm.len() - p.len());
    nm[p.len()..p.len() + l].copy_from_slice(&name[..l]);
    iovar_buf(&nm[..p.len() + l], &tmp[..4 + n], out)
}
fn bsscfg_set(name: &[u8], idx: u32, data: &[u8]) -> (bool, i32) {
    let mut b = [0u8; 224];
    let n = bsscfg_buf(name, idx, data, &mut b);
    let (ok, st) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &b[..n], &mut []);
    (ok, st as i32)
}

pub fn iovar_buf(name: &[u8], data: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0;
    for &b in name {
        if n < out.len() {
            out[n] = b;
            n += 1;
        }
    }
    if n < out.len() {
        out[n] = 0;
        n += 1;
    }
    for &b in data {
        if n < out.len() {
            out[n] = b;
            n += 1;
        }
    }
    n
}

/// `clmload` chunk header — `struct brcmf_dload_data_le` (OpenBSD `bwfm_dload_data`
/// is byte-identical): `{ u16 flag; u16 type; u32 len; u32 crc; data[] }`.
/// `flag = HANDLER_VER(1<<12) | BEGIN(1<<1) on first | END(1<<2) on last`; `type=CLM(2)`.
pub const DL_HANDLER_VER: u16 = 1 << 12;
pub const DL_BEGIN: u16 = 1 << 1;
pub const DL_END: u16 = 1 << 2;
pub const DL_TYPE_CLM: u16 = 2;
pub const DL_CHUNK: usize = 1400;

/// Fill `out` with one clmload dload chunk header + `chunk` bytes; returns total len.
pub fn clm_chunk(flag: u16, chunk: &[u8], out: &mut [u8]) -> usize {
    // AUDIT L-11: `out.len() - 12` underflows on a usize for a short buffer, so
    // `min` then returns chunk.len() and the copy_from_slice below panics ->
    // panic=abort -> hang on metal. This is pub, so guard it at the door.
    if out.len() < 12 {
        return 0;
    }
    let len = chunk.len() as u32;
    out[0..2].copy_from_slice(&(flag | DL_HANDLER_VER).to_le_bytes());
    out[2..4].copy_from_slice(&DL_TYPE_CLM.to_le_bytes());
    out[4..8].copy_from_slice(&len.to_le_bytes());
    out[8..12].copy_from_slice(&0u32.to_le_bytes()); // crc unused
    let n = chunk.len().min(out.len() - 12);
    out[12..12 + n].copy_from_slice(&chunk[..n]);
    12 + n
}

// --- SDIO CMD53 write (byte mode) + backplane windowed write ------------------
#[cfg_attr(feature = "wifi-core", track_caller)]
fn cmd53_write(fnum: u32, addr: u32, data: &[u8]) -> bool {
    let ok = bus().cmd53_write(fnum, addr, data);
    if !ok {
        sync_diag();
    }
    ok
}

static mut CMD53_DIAG: (u8, u32, u32) = (0, 0, 0);
/// (fail stage 1=cmd 2=err-wait-wr 3=buf-wr-rdy-timeout 4=err-xfer 5=xfer-timeout,
/// INT_STATUS, PRESENT_STATE) from the last cmd53_write failure.
pub fn cmd53_diag() -> (u8, u32, u32) {
    unsafe { CMD53_DIAG }
}

/// Set the SDIO function-1 block size (FBR 0x110/0x111 = F1_BLOCK_SIZE) via CMD52.
/// brcmfmac does this BEFORE any block-mode CMD53; without it the card's F1 data
/// engine is framed to a 0-length block → every data transfer DATA-TIMEOUTs.
fn set_func_block_size() {
    let _ = cmd52(true, 0, FBR_F1_BLKSIZE_LO, (F1_BLOCK_SIZE & 0xFF) as u8);
    let _ = cmd52(true, 0, FBR_F1_BLKSIZE_HI, ((F1_BLOCK_SIZE >> 8) & 0xFF) as u8);
}

/// BLOCK-mode CMD53 write: `nblocks` blocks of F1_BLOCK_SIZE (64) B (data.len() ==
/// nblocks*64). This is how brcmfmac uploads firmware. PIO: wait BUF_WR_RDY before
/// EACH block, push 64 B, then wait Transfer-Complete once at the end.
fn cmd53_write_blocks(fnum: u32, addr: u32, data: &[u8], nblocks: u32) -> bool {
    let ok = bus().cmd53_write_blocks(fnum, addr, data, nblocks, F1_BLOCK_SIZE as usize);
    if !ok {
        sync_diag();
    }
    ok
}

/// Write `data` to backplane address `addr` in ≤32 KiB windows (F1). Uses BLOCK-mode
/// CMD53 (64-B blocks, ≤256 per burst) for the bulk, byte-mode for a <64-B tail.
fn backplane_write(mut addr: u32, data: &[u8]) -> bool {
    // ADR 0065 step 4e: with el0-wifi loaded (a heal reload, a live re-bring-up), the download's bus writes run in the
    // server, slice by slice; with no server (first boot, before it loads) they run here
    if let Some(h) = bus_hooks().filter(|_| !unsafe { RECOVERING }) {
        let mut off = 0usize;
        while off < data.len() {
            let n = (data.len() - off).min(hal::wifisrvabi::BP_WRITE_MAX);
            match (h.0)(addr + off as u32, &data[off..off + n]) {
                Some(true) => off += n,
                Some(false) => return false,
                None => break, // the server went into backoff: finish in-kernel from here
            }
        }
        if off == data.len() {
            return true;
        }
        addr += off as u32;
        return backplane_write_kernel(addr, &data[off..]);
    }
    backplane_write_kernel(addr, data)
}

fn backplane_write_kernel(mut addr: u32, data: &[u8]) -> bool {
    let mut off = 0usize;
    while off < data.len() {
        let win_off = (addr & 0x7FFF) as usize;
        if off == 0 || win_off == 0 {
            set_backplane_window(addr);
        }
        let space = 0x8000 - win_off; // to the 32 KiB window edge
        let avail = (data.len() - off).min(space);
        let fbs = F1_BLOCK_SIZE as usize;
        if avail >= fbs {
            // SINGLE 64-B block per CMD53 — sidesteps the multi-block PIO FIFO flow
            // (the card holds DAT_INHIBIT busy and doesn't re-assert BUF_WR_RDY for
            // block 2). Slower (watchdog is disarmed by now) but isolates the issue.
            let nblocks = (avail / fbs).min(1);
            let bytes = nblocks * fbs;
            if !cmd53_write_blocks(1, (win_off as u32) | 0x8000, &data[off..off + bytes], nblocks as u32) {
                return false;
            }
            off += bytes;
            addr += bytes as u32;
        } else {
            // <64-B tail (end of image / window): byte-mode.
            if !cmd53_write(1, (win_off as u32) | 0x8000, &data[off..off + avail]) {
                return false;
            }
            off += avail;
            addr += avail as u32;
        }
    }
    true
}

// --- 32-bit backplane register access via the F1 window -------------------------
// Uses CMD52 BYTE access (offset 0..3, no 4-byte flag) — the proven path that read
// the chip-ID in Stage A. CMD53 data-phase register reads returned failure here
// (0xFFFFFFFF), so we do NOT rely on it for the EROM walk / AI reset registers.
#[cfg_attr(feature = "wifi-core", track_caller)]
fn bp_r32(addr: u32) -> u32 {
    if let Some((_, v)) = el0_reg(hal::wifisrvabi::REG_BP_R32, 1, addr, 0) {
        return v;
    }
    bus().bp_r32(addr)
}
#[cfg_attr(feature = "wifi-core", track_caller)]
fn bp_w32(addr: u32, val: u32) -> bool {
    if let Some((ok, _)) = el0_reg(hal::wifisrvabi::REG_BP_W32, 1, addr, val) {
        return ok;
    }
    let ok = bus().bp_w32(addr, val);
    if !ok {
        sync_diag();
    }
    ok
}

// --- EROM walk: find a core's (regbase, wrapbase) by DMP part number -------------
// Mirrors brcmf_chip_dmp_erom_scan + _get_regaddr. The EROM lists each component
// (CIA/CIB) then its address descriptors; we take the first SLAVE address as regbase
// and the first WRAPPER (slave- or master-wrap) address as wrapbase.
static mut EROM_DIAG: (u32, u32, u32) = (0, 0, 0); // (eromptr, cr4_base, cr4_wrap)
#[inline]
fn erom_rd(a: &mut u32) -> u32 {
    let v = bp_r32(*a);
    *a += 4;
    v
}
/// Extract (regbase, wrapbase) for the component whose descriptors start at `*a`
/// (just past CIA+CIB). Faithful to brcmf_chip_dmp_get_regaddr: the first descriptor
/// sets the wrapper type (master-port → MWRAP; a non-slave address → MWRAP else SWRAP),
/// then we scan address descriptors for the first SLAVE (regbase) and first matching
/// WRAP (wrapbase), skipping GT32 upper words and size-descriptor words.
fn erom_get_regaddr(a: &mut u32) -> (u32, u32) {
    let (mut regbase, mut wrapbase) = (0u32, 0u32);
    let first = erom_rd(a);
    let fd = first & DMP_DESC_MSK;
    let wraptype: u32 = if fd == DMP_DESC_MASTER_PORT {
        3 // MWRAP
    } else if fd == DMP_DESC_ADDRESS {
        if (first & DMP_SLAVE_TYPE) >> DMP_SLAVE_TYPE_S != 0 { 3 } else { 2 }
    } else {
        *a -= 4; // not a valid component body
        return (0, 0);
    };
    let mut guard = 0u32;
    loop {
        guard += 1;
        if guard > 64 {
            break;
        }
        // find the next ADDRESS or COMPONENT/EOT descriptor
        //
        // AUDIT H-1: this scan MUST be bounded. bp_r32 returns 0x0000_0000 when the
        // backplane is unclocked/asleep (the documented deep-sleep state, see the
        // KSO/DEVON note in read_sdpcm_frame) — and desc==0 matches none of the three
        // exit conditions, so an unbounded loop here spins forever issuing 7 SDIO
        // commands per iteration. It is reachable from read_sdpcm_frame/bcdc_dcmd,
        // i.e. on the live WiFi RX path. (0xFFFF_FFFF escapes via EOT; 0 does not.)
        let mut val;
        let mut desc;
        let mut scan = 0u32;
        loop {
            val = erom_rd(a);
            desc = val & DMP_DESC_MSK;
            if desc == DMP_DESC_ADDRESS || desc == DMP_DESC_COMPONENT || desc == DMP_DESC_EOT {
                break;
            }
            scan += 1;
            if scan > 32 {
                return (0, 0); // brcmf_chip_dmp_get_regaddr never scans further
            }
        }
        if desc != DMP_DESC_ADDRESS {
            *a -= 4; // leave the COMPONENT/EOT for the outer scan
            break;
        }
        if val & DMP_DESC_ADDRSIZE_GT32 != 0 {
            let _ = erom_rd(a); // 64-bit address: skip high word
        }
        if (val & DMP_SLAVE_SIZE_TYPE) >> DMP_SLAVE_SIZE_TYPE_S == DMP_SLAVE_SIZE_DESC {
            let sz = erom_rd(a);
            if sz & DMP_DESC_ADDRSIZE_GT32 != 0 {
                let _ = erom_rd(a);
            }
        }
        let stype = (val & DMP_SLAVE_TYPE) >> DMP_SLAVE_TYPE_S;
        if regbase == 0 && stype == 0 {
            regbase = val & DMP_SLAVE_ADDR_BASE;
        }
        if wrapbase == 0 && stype == wraptype {
            wrapbase = val & DMP_SLAVE_ADDR_BASE;
        }
        if regbase != 0 && wrapbase != 0 {
            break;
        }
    }
    (regbase, wrapbase)
}
fn erom_find_core(partnum: u32) -> Option<(u32, u32)> {
    let eromptr = bp_r32(SI_ENUM_BASE + 0xFC);
    if partnum == CORE_ARM_CR4 {
        unsafe { EROM_DIAG.0 = eromptr };
    }
    // AUDIT H-1: bail immediately on an implausible EROM pointer rather than
    // walking nonexistent backplane space. 0 = backplane asleep, !0 = bus dead.
    if eromptr == 0 || eromptr == 0xFFFF_FFFF || eromptr & 3 != 0 {
        return None;
    }
    let mut a = eromptr;
    let mut guard = 0u32;
    while guard < 1024 {
        guard += 1;
        let cia = erom_rd(&mut a);
        if (cia & DMP_DESC_MSK) == DMP_DESC_EOT {
            break;
        }
        if (cia & DMP_DESC_MSK) != DMP_DESC_COMPONENT {
            continue; // skip stray non-component words
        }
        let pn = (cia & DMP_COMP_PARTNUM) >> DMP_COMP_PARTNUM_S;
        let _cib = erom_rd(&mut a); // CIB
        let (regbase, wrapbase) = erom_get_regaddr(&mut a);
        if pn == partnum {
            if partnum == CORE_ARM_CR4 {
                unsafe { EROM_DIAG.1 = regbase; EROM_DIAG.2 = wrapbase };
            }
            return Some((regbase, wrapbase));
        }
    }
    None
}
/// (eromptr, discovered CR4 regbase, CR4 wrapbase) — for the [P10-B] diag.
pub fn erom_diag() -> (u32, u32, u32) {
    unsafe { EROM_DIAG }
}
static mut CR4_HALT_DIAG: (u32, u32) = (0, 0);
/// (CR4 IOCTL, CR4 RESET_CTL) read back after the halt — CPUHALT(0x20) should be set,
/// RESET_CTL should be 0. Tells us if the CR4 is really halted (TCM writable).
pub fn cr4_halt_diag() -> (u32, u32) {
    unsafe { CR4_HALT_DIAG }
}
/// Raw EROM dump (first `out.len()` 32-bit words) — for decoding the descriptor
/// stream by hand if the walk still misses the CR4.
pub fn erom_dump(out: &mut [u32]) {
    let mut a = bp_r32(SI_ENUM_BASE + 0xFC);
    for w in out.iter_mut() {
        *w = erom_rd(&mut a);
    }
}

// --- AI (aidmp) core reset/enable (brcmf_chip_ai_coredisable / _resetcore) -------
fn ai_coredisable(wrapbase: u32, prereset: u32, reset: u32) {
    if bp_r32(wrapbase + AI_RESET_CTL) & AI_RESET_CTL_RESET == 0 {
        bp_w32(wrapbase + AI_IOCTL, prereset | AI_IOCTL_FGC | AI_IOCTL_CLK);
        let _ = bp_r32(wrapbase + AI_IOCTL); // posted-write flush
        bp_w32(wrapbase + AI_RESET_CTL, AI_RESET_CTL_RESET);
        delay(20);
        let mut g = 0;
        while bp_r32(wrapbase + AI_RESET_CTL) & AI_RESET_CTL_RESET == 0 && g < 300 {
            g += 1;
        }
    }
    bp_w32(wrapbase + AI_IOCTL, reset | AI_IOCTL_FGC | AI_IOCTL_CLK);
    let _ = bp_r32(wrapbase + AI_IOCTL);
}
fn ai_resetcore(wrapbase: u32, prereset: u32, reset: u32, postreset: u32) {
    ai_coredisable(wrapbase, prereset, reset);
    let mut count = 0;
    while bp_r32(wrapbase + AI_RESET_CTL) & AI_RESET_CTL_RESET != 0 {
        bp_w32(wrapbase + AI_RESET_CTL, 0); // out of reset
        count += 1;
        if count > 50 {
            break;
        }
        delay(60);
    }
    bp_w32(wrapbase + AI_IOCTL, postreset | AI_IOCTL_CLK); // note: no FGC
    let _ = bp_r32(wrapbase + AI_IOCTL);
}

/// CR4 "passive" — halt the CR4 CPU (TCM writable) + reset the D11 core. Returns
/// the CR4 (regbase, wrapbase) on success, or None if the EROM lookup failed.
fn cr4_set_passive() -> Option<(u32, u32)> {
    let (cr4b, cr4w) = erom_find_core(CORE_ARM_CR4)?;
    if cr4w == 0 {
        return None;
    }
    // disable_arm(CR4): keep only the CPUHALT bit, resetcore with CPUHALT held.
    let keep = bp_r32(cr4w + AI_IOCTL) & ARMCR4_IOCTL_CPUHALT;
    ai_resetcore(cr4w, keep, ARMCR4_IOCTL_CPUHALT, ARMCR4_IOCTL_CPUHALT);
    // DIAG: read back the halt state. Expect IOCTL & CPUHALT(0x20) set, RESET_CTL=0
    // (out of backplane reset, CPU halted). If not, the TCM at 0x198000 isn't
    // writable and the F1 firmware write stalls (no XFER_COMPLETE) — the step-3 wall.
    unsafe {
        CR4_HALT_DIAG = (bp_r32(cr4w + AI_IOCTL), bp_r32(cr4w + AI_RESET_CTL));
    }
    // Reset the D11 (802.11) core.
    if let Some((_, d11w)) = erom_find_core(CORE_80211) {
        if d11w != 0 {
            ai_resetcore(
                d11w,
                D11_IOCTL_PHYRESET | D11_IOCTL_PHYCLOCKEN,
                D11_IOCTL_PHYCLOCKEN,
                D11_IOCTL_PHYCLOCKEN,
            );
        }
    }
    Some((cr4b, cr4w))
}

// ARM CR4 core registers (from CR4 REGBASE 0x18002000) for TCM bank-size computation.
const ARMCR4_CAP: u32 = 0x04; // bank counts: TCBANB[3:0]=A banks, TCBBNB[7:4]=B banks
const ARMCR4_BANKIDX: u32 = 0x40; // select bank to inspect
const ARMCR4_BANKINFO: u32 = 0x44; // BSZ[5:0]: bank size = 8192*(BSZ+1)

/// Compute the real CR4 TCM size by summing bank sizes — brcmf_chip_tcm_ramsize.
/// HEQK hardcoded RAM_SIZE=0x98000; the hardware value drives correct NVRAM placement
/// (firmware reads NVRAM from the TOP of its real RAM) and the firmware-alive check.
fn cr4_ramsize(cr4b: u32) -> u32 {
    let cap = bp_r32(cr4b + ARMCR4_CAP);
    let totb = (cap & 0xf) + ((cap & 0xf0) >> 4); // A banks + B banks
    let mut ramsize = 0u32;
    let mut idx = 0u32;
    while idx < totb && idx < 32 {
        bp_w32(cr4b + ARMCR4_BANKIDX, idx);
        let bxinfo = bp_r32(cr4b + ARMCR4_BANKINFO);
        // bank size = ((BSZ & 0x7f) + 1) * blksize; blksize = 8192, or 1024 if BLK_1K.
        let blksize = if bxinfo & 0x200 != 0 { 1024 } else { 8192 };
        ramsize += ((bxinfo & 0x7f) + 1) * blksize;
        idx += 1;
    }
    ramsize
}

/// CR4 "activate" — write the reset vector to backplane addr 0 and release the CR4
/// (postreset IOCTL=0 clears CPUHALT → CPU boots from the vector).
fn cr4_activate(cr4w: u32, rstvec: u32) {
    // Clear the SDIO core's intstatus (brcmf_sdio_buscore_activate).
    if let Some((sdb, _)) = erom_find_core(CORE_SDIO_DEV) {
        if sdb != 0 {
            let _ = bp_w32(sdb + 0x20, 0xFFFF_FFFF); // sdpcmd intstatus
        }
    }
    let _ = bp_w32(RESET_VEC_ADDR, rstvec);
    unsafe { core::arch::asm!("dsb sy") };
    ai_resetcore(cr4w, ARMCR4_IOCTL_CPUHALT, 0, 0);
}

/// The regulatory-domain channel list the firmware reports (`chanspecs`, after the country is
/// set): the ONLY chanspecs the AP may use. (list, count)
static mut ALLOWED_CS: ([u16; 256], usize) = ([0; 256], 0);
static mut CHANSPECS_STATUS: (bool, u32) = (false, 0);
/// (ok, BCDC status) of the `chanspecs` GET.
pub fn chanspecs_status() -> (bool, u32) {
    unsafe { CHANSPECS_STATUS }
}
pub fn allowed_chanspecs() -> &'static [u16] {
    unsafe {
        let a = &*core::ptr::addr_of!(ALLOWED_CS);
        &a.0[..a.1]
    }
}

/// The CONFIGURED chanspec (`chanspec` iovar): what was last SET. Not proof of the operating channel — metal ARI M9
/// 2026-12-02 (gap G63): it read 44/20 while our BSS beaconed on channel 36. Kept for the diagnostics.
pub fn configured_chanspec() -> Option<u16> {
    let mut out = [0u8; 8];
    let mut req = [0u8; 32];
    let n = iovar_buf(b"chanspec", &[], &mut req);
    let (ok, _) = bcdc_dcmd(WLC_GET_VAR, 0, &req[..n], &mut out);
    if ok { Some(u16::from_le_bytes([out[0], out[1]])) } else { None }
}

/// Our own BSS's OPERATING chanspec: `WLC_GET_BSS_INFO` (u32 buffer length, then brcmf_bss_info_le) with the chanspec
/// at bss_info + 72 — the same offset the escan parse reads on metal. None when the firmware gives no plausible BSS
/// info (no reply, a short struct, or a chanspec without a bandwidth field); the caller then falls back.
pub fn bss_chanspec() -> Option<u16> {
    let mut req = [0u8; 4];
    req.copy_from_slice(&1024u32.to_le_bytes());
    let mut rep = [0u8; 1024];
    if !bcdc_dcmd(WLC_GET_BSS_INFO, 0, &req, &mut rep).0 {
        return None;
    }
    hal::ari::bss_info_chanspec(&rep) // the pure, host-tested parse (hal Q27): refuses a short / partial reply
}

/// Set once the operating-channel source has been reported unavailable (once per boot).
static BSS_CS_NOTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Set once a `bss_info` read has given an operating chanspec this boot.
static BSS_CS_EVER: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Readbacks that fell back to the configured chanspec (no proof), this boot.
static BSS_CS_FALLBACKS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The channel readback with its SOURCE (G63): the OPERATING chanspec of our BSS when the firmware reports it, else
/// the configured one, tagged so no check mistakes it for proof. Every fallback is counted; the first is said.
pub fn chanspec_readback() -> Option<(u16, hal::ari::ReadSrc)> {
    use core::sync::atomic::Ordering::Relaxed;
    if let Some(cs) = bss_chanspec() {
        BSS_CS_EVER.store(true, Relaxed);
        return Some((cs, hal::ari::ReadSrc::Operating));
    }
    BSS_CS_FALLBACKS.fetch_add(1, Relaxed);
    if !BSS_CS_NOTED.swap(true, Relaxed) {
        crate::_print(format_args!("   [ARI] operating channel unavailable (bss_info), verify uses the configured chanspec — as NO proof (G63)\n"));
    }
    configured_chanspec().map(|cs| (cs, hal::ari::ReadSrc::Configured))
}

/// The OPERATING chanspec, or None when the firmware gives no proof (what every verify and the DFS watch use).
pub fn operating_chanspec() -> Option<u16> {
    hal::ari::verify_readback(chanspec_readback())
}

/// Any readback, operating or configured — for display only (boot line, bench replies), never for a verify.
pub fn current_chanspec() -> Option<u16> {
    chanspec_readback().map(|(cs, _)| cs)
}

/// An operating chanspec has been read at least once this boot (ARI halts without one: it never moves blind).
pub fn operating_ever() -> bool {
    BSS_CS_EVER.load(core::sync::atomic::Ordering::Relaxed)
}

/// Readbacks that fell back to the configured chanspec this boot.
pub fn readback_fallbacks() -> u32 {
    BSS_CS_FALLBACKS.load(core::sync::atomic::Ordering::Relaxed)
}

/// The firmware DFS state machine: word 0 of the `dfs_status` iovar (wl_dfs_status: state, duration ms, cleared
/// chanspec). 0 idle (non-DFS channel), 1 pre-ISM CAC, 2 in-service monitoring, 3 channel switch, 4 post-ISM CAC,
/// 5 / 6 out-of-channel CAC. Read-only GET (bench-verified on 7.45.265 and 7.45.314, 2026-11-14: state 1 for the
/// ~60 s CAC on ch52/80, then 2 with the cleared chanspec). None = the firmware did not answer.
pub fn dfs_cac_state() -> Option<u32> {
    let mut out = [0u8; 16];
    let mut req = [0u8; 32];
    let n = iovar_buf(b"dfs_status", &[], &mut req);
    let (ok, _) = bcdc_dcmd(WLC_GET_VAR, 0, &req[..n], &mut out);
    if ok { Some(u32::from_le_bytes([out[0], out[1], out[2], out[3]])) } else { None }
}

/// 802.11h spectrum management as the firmware has it (`WLC_GET_SPECT_MANAGMENT`, 245; 0 off, 1 loose 11h, 2 strict 11h, 3
/// strict + 11d). heqk never sets it (no `WLC_SET_SPECT_MANAGMENT` / `spect` iovar), so this is the firmware default —
/// read for the Infineon case (2026-11-23: "keep spect 1 for a DFS AP"). Read-only GET. None = no answer.
static mut RADAR_ON: bool = false;
/// The firmware confirmed radar detection (WLC_GET_RADAR == 1 after the AP start set it). The DFS channel choice
/// must not use a DFS channel without it (Infineon 2026-11-25: radar = 0 runs a CAC but detects nothing).
pub fn radar_on() -> bool {
    unsafe { RADAR_ON }
}

pub fn spect_mode() -> Option<u32> {
    // 245 (wlioctl_defs.h: SET 244 / GET 245). 107 is WLC_GET_MONITOR — #1554 read that by mistake.
    const WLC_GET_SPECT_MANAGMENT: u32 = 245;
    let mut out = [0u8; 4];
    let (ok, _) = bcdc_dcmd(WLC_GET_SPECT_MANAGMENT, 0, &[0u8; 4], &mut out);
    if ok { Some(u32::from_le_bytes(out)) } else { None }
}

/// SDIO bus speed: (CCCR SPEED 0x13 as read, host HOST_CTRL1 after, operating SDCLK MHz).
static mut SDIO_SPEED_DIAG: (u8, u8, u32) = (0, 0, 0);
pub fn sdio_speed_diag() -> (u8, u8, u32) {
    unsafe { SDIO_SPEED_DIAG }
}

/// Switch the SDIO bus to High-Speed and the fastest clock that VERIFIES — Linux
/// `mmc_sdio_switch_hs` / `sdio_enable_hs`: read CCCR SPEED (0x13); if the card supports High
/// Speed (SHS, bit0) set EHS (bit1, bus-speed-select bits cleared), then the host timing
/// (SDHCI HOST_CTRL1 HISPD, bit2), then the clock. The Linux oracle on this CM5 showed
/// HOST_CTRL2 = 0 with Wi-Fi up (3.3 V SDR, no UHS) — i.e. High-Speed SDR; heqk had stayed in
/// default-speed timing at 12.5 MHz (25 MHz failed CRC *in default speed*, as expected above
/// 25 MHz without HS timing): a 50 Mbit/s raw ceiling, the ~22 Mbps AP limit.
/// Each candidate clock (50, then 25 MHz) must pass 64 F1 CMD53 reads over all 4 DAT lines
/// matching the chip-ID word read over CMD52; otherwise fall back to today's proven 12.5 MHz
/// default-speed setting. Returns the operating SDCLK in MHz.
fn sdio_high_speed() -> u32 {
    const SDIO_CCCR_SPEED: u32 = 0x13;
    const SHS: u8 = 1 << 0;
    const EHS: u8 = 1 << 1;
    const BSS_MASK: u8 = 0x0e;
    const HISPD: u8 = 1 << 2;
    let spd = cmd52(false, 0, SDIO_CCCR_SPEED, 0).unwrap_or(0);
    unsafe { SDIO_SPEED_DIAG.0 = spd };
    let fallback = || {
        let _ = cmd52(true, 0, SDIO_CCCR_SPEED, spd & !EHS);
        w8(HOST_CTRL1, r8(HOST_CTRL1) & !HISPD);
        set_clock(4); // 100 MHz / (2*4) = 12.5 MHz default speed — the proven setting
        unsafe { SDIO_SPEED_DIAG.1 = r8(HOST_CTRL1) };
        12
    };
    if spd & SHS == 0 {
        return fallback();
    }
    let _ = cmd52(true, 0, SDIO_CCCR_SPEED, (spd & !BSS_MASK) | EHS);
    w8(HOST_CTRL1, r8(HOST_CTRL1) | HISPD);
    unsafe { SDIO_SPEED_DIAG.1 = r8(HOST_CTRL1) };
    let want = bp_r32(SI_ENUM_BASE); // chip-ID word over CMD52 (command line only)
    for (div, mhz) in [(1u16, 50u32), (2, 25)] {
        set_clock(div); // SDCLK = 100 MHz / (2*div)
        delay(1_000);
        if sdio_verify_data_lines(want) {
            return mhz;
        }
    }
    fallback()
}

/// 64 x F1 CMD53 byte-mode reads of chipcommon (64 B each): every transfer must succeed (no CRC
/// / timeout) and return the chip-ID word read over CMD52.
fn sdio_verify_data_lines(want: u32) -> bool {
    if !set_backplane_window(SI_ENUM_BASE) {
        return false;
    }
    let mut b = [0u8; 64];
    for _ in 0..64 {
        if !cmd53_read(1, (SI_ENUM_BASE & 0x7FFF) | 0x8000, &mut b) {
            return false;
        }
        if u32::from_le_bytes([b[0], b[1], b[2], b[3]]) != want {
            return false;
        }
    }
    true
}

/// P10 Stage B — download firmware + NVRAM, start the ARMCR4 core, enable F2.
/// Returns true once F2 reports ready (firmware alive). Structured from brcmfmac
/// `brcmf_sdio_download_firmware` + OpenBSD `bwfm_sdio` — timing iterates on metal.
pub fn firmware_upload(nvram_scratch: &mut [u8]) -> bool {
    unsafe { FW_STEP = 1 };
    fwsrc::refresh(); // gap H: unpack the firmware afresh from the signed image for this upload
    // 0. RAISE THE SDIO CLOCK before the bulk transfer. Enumeration ran at the ~400
    //    kHz init clock; pushing ~600 KB of firmware at that speed takes long enough
    //    to trip the boot watchdog before F2 comes up (no [P10-B], board reboots).
    //    clk_emmc2 = 100 MHz base; divisor 4 → 12.5 MHz. 25 MHz gave a DATA CRC
    //    ERROR (INT err 0x0020) — marginal signal integrity in default-speed mode on
    //    the CM5 SDIO2 traces; 12.5 MHz is conservative but still ~30x the init clock
    //    (600 KB in ~0.5 s), well under the watchdog. Tune up with high-speed mode later.
    let mhz = sdio_high_speed();
    unsafe { SDIO_SPEED_DIAG.2 = mhz };
    delay(1_000);
    // 1. ALP: request + wait.
    let _ = cmd52(true, 1, CHIPCLKCSR, SBSDIO_ALP_AVAIL_REQ);
    for _ in 0..50 {
        if cmd52(false, 1, CHIPCLKCSR, 0).map(|v| v & SBSDIO_ALP_AVAIL).unwrap_or(0) != 0 {
            break;
        }
        delay(1_000);
    }
    // 1b. ENABLE KSO — the actual root cause of the stuck HT. On the 43455 SDIO core
    //     (rev >= 12) the backplane is gated until KSO (SLEEPCSR bit0) is set: ALP-clocked
    //     register reads still work (so we saw a live 0x5a), but the PMU never services
    //     the backplane HT request, so HT_AVAIL never asserts no matter how we request it.
    //     brcmf_sdio_kso_init sets this in probe_attach, before firmware download.
    kso_enable();
    // 2. HALT the CR4, THEN acquire HT, THEN download — brcmf order: HT is requested and
    //    confirmed BEFORE firmware write and BEFORE CR4 release (HT is produced by the PMU
    //    from OTP defaults, independent of firmware). fwverify proved the ALP download is
    //    byte-perfect, so TCM corruption was never the issue — the missing KSO was.
    set_func_block_size();
    let (cr4b, cr4w) = match cr4_set_passive() {
        Some(v) => v,
        None => return false,
    };
    // Compute the REAL TCM size from the CR4 bank registers — HEQK's hardcoded 0x98000
    // may be wrong; the firmware reads NVRAM from the top of its actual RAM.
    // AUDIT M-5: cr4_ramsize is derived entirely from device reads, and bp_r32
    // returns 0xFFFF_FFFF when a backplane read fails. That yields 30 banks x 128 x
    // 8192 ~= 31 MB instead of the real 0xC8000, which would place the NVRAM blob
    // ~31 MB past the TCM (firmware then finds no trailer and silently never
    // readies F2) and walk ~960 windows of nonexistent backplane space -- presenting
    // as a mysterious timeout rather than a failed register read. Gate it to a
    // plausible band for BCM4345/6 and fall back to the known-good constant.
    let ramsize = cr4_ramsize(cr4b);
    let ramsize = if (0x4_0000..=0x20_0000).contains(&ramsize) {
        ramsize
    } else {
        RAM_SIZE
    };
    unsafe { RAM_SIZE_DIAG = ramsize };
    // 3. Request HT the CLEAN brcmf_sdio_htclk way: write CHIPCLKCSR = HT_AVAIL_REQ (0x10)
    //    ALONE (NOT OR'd with FORCE_HT — forcing HT during initial bring-up is what sr_init
    //    does post-firmware, and doing it early can leave the PLL never latching HT_AVAIL).
    //    Then poll for HT_AVAIL (0x80). Want clk = 0xC0 (HT_AVAIL | ALP_AVAIL).
    let _ = cmd52(true, 1, CHIPCLKCSR, SBSDIO_HT_AVAIL_REQ);
    let mut clk = 0u8;
    for _ in 0..300 {
        clk = cmd52(false, 1, CHIPCLKCSR, 0).unwrap_or(0);
        if clk & SBSDIO_HT_AVAIL != 0 {
            break;
        }
        delay(1_000);
    }
    unsafe { HT_DIAG = clk as u32 };
    unsafe { FW_STEP = 2 };
    // 3b. ISOLATION TEST — if the clean HT request produced NO PMU transition
    //     (res_pending stayed 0, HT_AVAIL never set), force the HT-chain resources
    //     directly through the PMU resource masks. This separates the two remaining
    //     causes definitively:
    //       - HT_AVAIL comes up now  => the PLL/LPO works; the bug is the request path
    //         (SDIO-core clock request not reaching the PMU).
    //       - HT_AVAIL still down     => the PLL/LPO physically can't produce HT under
    //         these conditions (LPO/sequencer/PLL-lock problem).
    //     max_res_mask is the ceiling, so widen it FIRST, then min_res_mask pulls the
    //     resource up; pulse PMU_CTL.PLL_UPD to kick the sequencer. Diagnostic only.
    if clk & SBSDIO_HT_AVAIL == 0 {
        let cc = SI_ENUM_BASE;
        let ht_bits = HT_RES_BITS;
        let maxr = bp_r32(cc + CC_MAX_RES_MASK);
        let minr = bp_r32(cc + CC_MIN_RES_MASK);
        bp_w32(cc + CC_MAX_RES_MASK, maxr | ht_bits);
        bp_w32(cc + CC_MIN_RES_MASK, minr | ht_bits);
        bp_w32(cc + CC_PMUCONTROL, bp_r32(cc + CC_PMUCONTROL) | PMU_CTL_PLL_UPD);
        let mut fclk = 0u8;
        let mut fres = 0u32;
        for _ in 0..300 {
            fclk = cmd52(false, 1, CHIPCLKCSR, 0).unwrap_or(0);
            fres = bp_r32(cc + CC_RES_STATE);
            if fclk & SBSDIO_HT_AVAIL != 0 {
                break;
            }
            delay(1_000);
        }
        unsafe {
            HT_FORCE_DIAG = (
                fclk as u32,                    // CHIPCLKCSR after forcing (want 0x80 bit)
                fres,                           // res_state (want HT bits 28/29 up)
                bp_r32(cc + CC_RES_PENDING),   // res_pending
                bp_r32(cc + CC_PMUSTATUS),     // pmustatus (PST_HTAVAIL 0x04)
            );
        }
    }
    // #4 register dump: PMU + ChipCommon after HALT + HT, before download.
    unsafe { PMU_DUMP[0] = pmu_dump() };
    unsafe { FW_STEP = 3 };
    // 4. Firmware → TCM 0x198000, then #1 BYTE-FOR-BYTE READ-BACK VERIFY (sampled).
    if !firmware_present() {
        return false; // no vendor files installed (fwfiles): the chip stays down, Wi-Fi unavailable
    }
    if !backplane_write(RAM_BASE, fw_bin()) {
        return false;
    }
    // The read-back decides: a chip whose memory does not hold the firmware we signed is never started. Read twice
    // before refusing, so one bad bus read does not cost the radio; the caller retries the whole bring-up.
    let mut v = backplane_verify(RAM_BASE, fw_bin());
    if v.0 != 0 {
        v = backplane_verify(RAM_BASE, fw_bin());
    }
    unsafe { FW_VERIFY = v };
    if v.0 != 0 {
        crate::_print(format_args!(
            "   [P10-B fwverify] FAIL: {} words differ after the download, first at {:#010x}: the radio is not started\n",
            v.0, v.1
        ));
        return false;
    }
    #[cfg(all(feature = "wifi-pmkid-noexpire", not(feature = "wifi-pmkid-fix")))]
    unsafe {
        PMKID_PATCH = pmkid_noexpire_patch();
    }
    #[cfg(feature = "wifi-pmkid-fix")]
    unsafe {
        PMKID_PATCH = pmkid_walk_fix();
    }
    unsafe { FW_STEP = 4 };
    // 5. NVRAM at the TOP OF THE *REAL* RAM (RAM_BASE + hardware ramsize - nlen). The
    //    closed CR4 firmware scans backward from the physical RAM top (0x198000+0xC8000
    //    = 0x260000) for the NVRAM magic trailer. HEQK's old hardcoded 0x98000 put the
    //    blob at ~0x230000 — the firmware found no trailer at 0x260000, silently aborted
    //    init (no MAC/RF params), and F2 never readied. Use the computed hardware size.
    let ram_top = if ramsize >= RAM_SIZE { ramsize } else { RAM_SIZE };
    let nlen = nvram_strip(nvram_txt(), nvram_scratch);
    let nvram_addr = RAM_BASE + ram_top - (nlen as u32);
    unsafe { NVRAM_ADDR_DIAG = nvram_addr };
    if !backplane_write(nvram_addr, &nvram_scratch[..nlen]) {
        return false;
    }
    unsafe { FW_STEP = 5 };
    // 6. CR4 ACTIVATE — reset vector (fw[0..4]) → addr 0, clear CPUHALT → CPU boots.
    let rstvec = u32::from_le_bytes([fw_bin()[0], fw_bin()[1], fw_bin()[2], fw_bin()[3]]);
    cr4_activate(cr4w, rstvec);
    unsafe { FW_STEP = 6 };
    // #4 register dump: PMU + ChipCommon AFTER CR4 release.
    unsafe { PMU_DUMP[1] = pmu_dump() };
    // CPU-ALIVE CHECK — once the firmware boots it consumes the NVRAM and writes the
    // SDPCM-shared-structure pointer to the last RAM word (RAM_BASE+ramsize-4). If that
    // word becomes a valid RAM pointer, the CR4 is EXECUTING; if it stays the NVRAM
    // trailer token / unchanged, the firmware never ran. Poll it during the F2 wait.
    let shared_ptr_addr = RAM_BASE + ram_top - 4;
    let mut shared = 0u32;
    for _ in 0..50 {
        shared = bp_r32(shared_ptr_addr);
        // valid = points inside RAM and isn't the NVRAM trailer we just wrote.
        if shared >= RAM_BASE && shared < RAM_BASE + ram_top {
            break;
        }
        delay(2_000);
    }
    unsafe { ALIVE_DIAG = (shared_ptr_addr, shared) };
    // 7. F2 block size 512 + SDPCM version, then enable F2.
    let _ = cmd52(true, 0, FBR_F2_BLKSIZE_LO, 0x00); // 512 & 0xff
    let _ = cmd52(true, 0, FBR_F2_BLKSIZE_HI, 0x02); // 512 >> 8
    if let Some((sdb, _)) = erom_find_core(CORE_SDIO_DEV) {
        let _ = bp_w32(sdb + SD_REG_TOSBMAILBOXDATA, SDPCM_VERSION_MB);
    }
    unsafe { FW_STEP = 7 };
    // DIAG: did the CR4 actually RESUME (CPUHALT cleared → IOCTL ~0x01), and is HT up?
    unsafe {
        F2_DIAG = (
            bp_r32(cr4w + AI_IOCTL),
            cmd52(false, 1, CHIPCLKCSR, 0).unwrap_or(0) as u32,
            0,
        );
    }
    // 6b. SWITCH TO 4-BIT before enabling F2. In 1-bit the firmware's in-band SDIO
    //     interrupt (DAT1, level-triggered low) wedges the whole SDIO front-end the
    //     instant F2 comes ready — every command incl F0/CCCR times out. 4-bit confines
    //     the interrupt to the defined interrupt period and the controller handles it.
    //     The firmware download above already completed in the proven 1-bit path, so
    //     this can't regress the firmware-alive result; falls back to 1-bit if rejected.
    let _ = set_bus_width_4bit();
    // 7. Enable F2, poll ready — F2 ready = firmware alive. READ-MODIFY-WRITE the CCCR
    //    IOE register: a blind write of SDIO_F2 (0x04) would CLEAR F1's enable bit (0x02),
    //    disabling function 1 so all F1 register/backplane access (CHIPCLKCSR, SLEEPCSR,
    //    the SDPCM control path) then times out. Preserve F1: IOE = existing | F2 = 0x06.
    let ioe = cmd52(false, 0, SDIO_FUNC_ENABLE, 0).unwrap_or(0);
    let _ = cmd52(true, 0, SDIO_FUNC_ENABLE, ioe | (SDIO_F2 as u8));
    for _ in 0..2000 {
        let ior = cmd52(false, 0, SDIO_FUNC_READY, 0).unwrap_or(0);
        unsafe { F2_DIAG.2 = ior as u32 };
        if ior & SDIO_F2 != 0 {
            // BASELINE probe the INSTANT F2 reads ready, before ANY post-ready write.
            // Read F0/CCCR (always-on domain) FIRST so an F1 access can't wedge the bus
            // ahead of it — this cleanly separates "backplane asleep" (F0 ok, F1 dead)
            // from "whole device dead" (F0 dead too).
            // [CCCR-rev(F0), F2-IOR(F0), CHIPCLKCSR(F1), chip_id(F1 backplane)].
            unsafe {
                READY_STATE = [
                    cmd52(false, 0, 0x00, 0).unwrap_or(0xEE) as u32, // F0 CCCR/SDIO revision
                    cmd52(false, 0, SDIO_FUNC_READY, 0).unwrap_or(0xEE) as u32, // F0 IOR (F2 ready)
                    cmd52(false, 1, CHIPCLKCSR, 0).unwrap_or(0xEE) as u32, // F1 clock
                    bp_r32(SI_ENUM_BASE) & 0xffff, // F1 backplane chip-id
                ];
            }
            // F2 up. brcmf_sdio_bus_init tail: HOSTINTMASK, then the 43455-SPECIFIC
            // watermark set (source-verified) — WITHOUT these the F2 data path / SDPCM
            // interrupts don't propagate reliably, which stalls the Stage-C control txn.
            if let Some((sdb, _)) = erom_find_core(CORE_SDIO_DEV) {
                let _ = bp_w32(sdb + SD_REG_HOSTINTMASK, HOSTINTMASK);
            }
            let _ = cmd52(true, 1, SBSDIO_WATERMARK, CY_43455_F2_WATERMARK); // 0x10008 = 0x60
            let dc = cmd52(false, 1, SBSDIO_DEVICE_CTL, 0).unwrap_or(0);
            let _ = cmd52(true, 1, SBSDIO_DEVICE_CTL, dc | SBSDIO_DEVCTL_F2WM_ENAB); // 0x10009 |= 0x10
            let _ = cmd52(true, 1, SBSDIO_FUNC1_MESBUSYCTRL, CY_43455_MESBUSYCTRL); // 0x1001D = 0xD0
            unsafe { FW_STEP = 8 };
            // STAGE C, IMMEDIATELY — no printing between here and the first SDPCM command.
            // The 43455 RTOS drops the backplane into SR sleep after ~100-150ms of an idle
            // SDIO bus; the chip is STILL AWAKE + HT still up right now (F2 just readied),
            // so fire the control round-trip NOW, before main.rs emits any diagnostics.
            // (ChatGPT + Gemini converge: the 200ms diag gap was letting the firmware sleep.)
            let mut ver = [0u8; 128];
            let ok = bcdc_ver_probe(&mut ver);
            unsafe {
                VER_OK = ok;
                VER_BUF = ver;
                VER_LEN = ver.iter().position(|&c| c == 0).unwrap_or(ver.len());
            }
            return true;
        }
        delay(2_000);
    }
    false
}

static mut READY_STATE: [u32; 4] = [0; 4];
/// Chip state captured the instant F2 reads ready (before any post-ready write):
/// [chip_id(0x4345=alive), SLEEPCSR(0x03=awake), CHIPCLKCSR, CCCR-rev]. If this is alive
/// but the later control-time probe is dead (0xffff), a post-ready op reset/slept it.
pub fn ready_state() -> [u32; 4] {
    unsafe { READY_STATE }
}
static mut VER_OK: bool = false;
static mut VER_BUF: [u8; 128] = [0; 128];
static mut VER_LEN: usize = 0;
/// P10-C control round-trip result captured at F2-ready (no idle window): (ok, version bytes).
pub fn ver_result() -> (bool, [u8; 128], usize) {
    unsafe { (VER_OK, VER_BUF, VER_LEN) }
}

/// Wi-Fi degraded (audit A7, wifiheal): set by [`radio_off`]; `cmd` then fails every SDIO command at once.
static mut RADIO_OFF: bool = false;

/// Degrade (wifiheal terminal state): stop issuing SDIO commands and hold the chip in reset (WL_ON low). The wired
/// LAN, the WAN and Mission Control never depend on the radio. Not undone in this boot.
pub fn radio_off() {
    unsafe { RADIO_OFF = true };
    const GIO: usize = 0x10_7D50_8500;
    unsafe {
        let data = (GIO + 0x04) as *mut u32;
        write_volatile(data, read_volatile(data) & !(1u32 << 28)); // WL_ON LOW
        core::arch::asm!("dsb sy");
    }
}

/// FNV-1a over the embedded firmware image: which firmware a diagnostic record is about (no secret in it).
pub fn fw_hash() -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in fw_bin() {
        h = (h ^ b as u32).wrapping_mul(0x0100_0193);
    }
    h
}

/// The last firmware reload's phases, ms: radio power-on, chip probe (enumeration + clocks + chip ID), firmware upload
/// (incl. the core reset and the wait for the firmware's ready). Diagnostic (the 4e-3a reload-time investigation).
pub static mut RELOAD_PHASE_MS: [u64; 3] = [0; 3];
fn ms_now() -> u64 {
    let (v, f): (u64, u64);
    unsafe {
        core::arch::asm!("mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack));
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack));
    }
    v / (f / 1000).max(1)
}

/// Firmware RELOAD (audit A7 self-heal, the step after a BSS bounce or on a firmware halt): forget every host-side
/// SDPCM / AP state the old firmware owned, pulse WL_ON, re-enumerate SDIO, download the SAME image through
/// [`firmware_upload`] — which re-applies the REL-08 correction (`wifi-pmkid-fix`) exactly as at boot, from the same
/// call site — then the preinit + WLC_UP part of the boot bring-up (no channel scan). The caller re-runs `ap_start` +
/// `ap_install_gtk` on its current chanspec. Blocking for ~1-2 s (pets the runtime watchdog between steps).
/// Returns 0 = ready, else the step that failed (1 chip probe, 2 download / F2, 3 control path, 4 WLC_UP).
pub fn fw_reload(nvram_scratch: &mut [u8]) -> u8 { #[cfg(feature = "wlstat")] WL_RELOADS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let pet = || {
        if let Some(f) = unsafe { crate::uplink::LONG_STEP_PET } {
            f();
        }
    };
    unsafe {
        TX_SEQ = 255; // brcmf init: tx_seq 255, tx_max 0 => one boot credit
        TX_MAX = 0;
        FC_MASK = 0;
        AP_DRAIN = false;
        REG_DONE = false;
        CON_LAST = 0;
        VER_OK = false;
        #[cfg(feature = "wifi-vec-rx")]
        rxv_reset();
        let g = &mut *core::ptr::addr_of_mut!(GLOM);
        g.n = 0;
        g.next = 0;
    }
    #[cfg(feature = "wpa3")]
    unsafe {
        (*core::ptr::addr_of_mut!(SAE_TAB)).forget_all(); // host state only: the old firmware is gone
        #[cfg(feature = "wpa3")]
        if let Some(h) = el0() {
            let _ = (h.sae_forget)(&[0; 6], 0, 2);
        }
        (*core::ptr::addr_of_mut!(WPA3)).igtk_set = false;
    }
    let defer_on = unsafe { (*core::ptr::addr_of!(DEFER)).on };
    set_defer(defer_on); // empties the parked-frame ring, keeps the mode
    pet();
    unsafe {
        CTL_SLOW = (0, 0, [0; 16], 0);
        CTL_SLOW_ON = true;
    }
    let r = fw_reload_steps(nvram_scratch, &pet);
    unsafe { CTL_SLOW_ON = false };
    r
}

fn fw_reload_steps(nvram_scratch: &mut [u8], pet: &dyn Fn()) -> u8 {
    let t0 = ms_now();
    let _ = radio_power_on();
    let t1 = ms_now();
    // step 4e-2: from here to the end of the download, register operations run in el0-wifi when it is loaded
    unsafe {
        RELOAD_REG_OPS = (0, 0);
        RELOAD_REGS_EL0 = el0().is_some();
    }
    let probed = chip_id_probe() == Some(0x4345);
    let t2 = ms_now();
    pet();
    let uploaded = probed && firmware_upload(nvram_scratch);
    unsafe { RELOAD_REGS_EL0 = false };
    unsafe { RELOAD_PHASE_MS = [t1 - t0, t2 - t1, ms_now() - t2] };
    if !probed {
        return 1;
    }
    if !uploaded {
        return 2;
    }
    pet();
    if !unsafe { VER_OK } {
        return 3;
    }
    let (_, _, up, _) = preinit_up();
    pet();
    if up { 0 } else { 4 }
}

static mut F2_DIAG: (u32, u32, u32) = (0, 0, 0);
/// (CR4 IOCTL after activate — expect CPUHALT(0x20) CLEARED; CHIPCLKCSR — expect
/// HT_AVAIL(0x80); last F2 IOR read) — diagnoses why F2 didn't come ready.
pub fn f2_diag() -> (u32, u32, u32) {
    unsafe { F2_DIAG }
}

// --- PMU / ChipCommon register dump + firmware read-back verify -----------------
// ChipCommon PMU register offsets (from SI_ENUM_BASE = 0x18000000). Standard across
// Broadcom chips; the #3 PMU audit will confirm the 4345 resource masks.
const CC_CHIPSTATUS: u32 = 0x2c;
const CC_PMUCONTROL: u32 = 0x600;
const CC_PMUCAPABILITIES: u32 = 0x604;
const CC_PMUSTATUS: u32 = 0x608;
const CC_RES_STATE: u32 = 0x60c;
const CC_RES_PENDING: u32 = 0x610; // resources mid-transition — HT_START(28)/HT_AVAIL(29)
const CC_MIN_RES_MASK: u32 = 0x618;
const CC_MAX_RES_MASK: u32 = 0x61c;
// RES4345 HT chain: HT_START=28, HT_AVAIL=29. Forcing these into the resource masks
// isolates PLL/LPO hardware health from the SDIO-core request path.
const HT_RES_BITS: u32 = (1 << 28) | (1 << 29);
const PMU_CTL_PLL_UPD: u32 = 0x400; // pmucontrol PLL_UPD — kick the PMU sequencer

static mut HT_FORCE_DIAG: (u32, u32, u32, u32) = (0, 0, 0, 0);
/// (CHIPCLKCSR, res_state, res_pending, pmustatus) after forcing HT via the resource
/// masks. HT_AVAIL(clk 0x80) up => PLL works, request-path bug; still down => PLL/LPO.
pub fn ht_force_diag() -> (u32, u32, u32, u32) {
    unsafe { HT_FORCE_DIAG }
}

static mut RAM_SIZE_DIAG: u32 = 0;
static mut NVRAM_ADDR_DIAG: u32 = 0;
static mut ALIVE_DIAG: (u32, u32) = (0, 0);
/// Hardware-computed CR4 TCM size (expect 0xc8000 for BCM4345, vs the old 0x98000).
pub fn ramsize_diag() -> u32 {
    unsafe { RAM_SIZE_DIAG }
}
/// Address the NVRAM blob was written to (expect ~0x260000-nlen, not ~0x230000-nlen).
pub fn nvram_addr_diag() -> u32 {
    unsafe { NVRAM_ADDR_DIAG }
}
/// (shared_ptr_addr, value) — firmware-alive: value in [RAM_BASE, RAM_BASE+ramsize)
/// means the CR4 booted and wrote its SDPCM-shared pointer; else firmware never ran.
pub fn alive_diag() -> (u32, u32) {
    unsafe { ALIVE_DIAG }
}

static mut KSO_DIAG: (u32, u32) = (0, 0); // (SLEEPCSR before, after KSO enable)
/// Enable KSO (Keep-Sdio-On) — ungates the backplane so the PMU services HT requests.
/// Read SLEEPCSR, set bit0 if clear, write back, read back for diagnosis.
fn kso_enable() {
    let before = cmd52(false, 1, SBSDIO_SLEEPCSR, 0).unwrap_or(0xEE);
    if before & SBSDIO_KSO_EN == 0 {
        let _ = cmd52(true, 1, SBSDIO_SLEEPCSR, before | SBSDIO_KSO_EN);
    }
    // brcmf retries the readback (device may be transitioning); a few polls suffice here.
    let mut after = before;
    for _ in 0..10 {
        after = cmd52(false, 1, SBSDIO_SLEEPCSR, 0).unwrap_or(0xEE);
        if after & SBSDIO_KSO_EN != 0 {
            break;
        }
        delay(1_000);
    }
    unsafe { KSO_DIAG = (before as u32, after as u32) };
}
/// TX-credit stall evidence: the bus clock/sleep state brcmfmac re-requests before EVERY bus access
/// (brcmf_sdio_clkctl / brcmf_sdio_bus_sleep in the DPC) and heqk only set once at bring-up. If the
/// chip dropped HT, F2 reads come back all-zero (heqk sees "dry") while F1 register reads still
/// work — exactly a frozen credit with intstatus=0. Returns
/// [CHIPCLKCSR, SLEEPCSR, CCCR IORDY(0x03)] — no F2 access (a half-read frame wedges the stream).
pub fn bus_clock_state() -> [u32; 3] {
    [
        cmd52(false, 1, CHIPCLKCSR, 0).map(|v| v as u32).unwrap_or(0xEE),
        cmd52(false, 1, SBSDIO_SLEEPCSR, 0).map(|v| v as u32).unwrap_or(0xEE),
        cmd52(false, 0, 0x03, 0).map(|v| v as u32).unwrap_or(0xEE),
    ]
}
/// Re-assert KSO + HT (the brcmfmac wake path). Returns CHIPCLKCSR afterwards.
pub fn bus_wake() -> u32 {
    kso_enable();
    ensure_ht_avail() as u32
}

/// (SLEEPCSR before, after) — after should have KSO_EN(0x01) set.
pub fn kso_diag() -> (u32, u32) {
    unsafe { KSO_DIAG }
}

/// Dump the key PMU/ChipCommon registers (+ CHIPCLKCSR) so we can compare HEQK's
/// clock/PMU state against a known-good sequence at each phase.
fn pmu_dump() -> [u32; 8] {
    let cc = SI_ENUM_BASE;
    [
        cmd52(false, 1, CHIPCLKCSR, 0).unwrap_or(0xEE) as u32, // [0] F1 CHIPCLKCSR
        bp_r32(cc + CC_CHIPSTATUS),                             // [1] chipstatus
        bp_r32(cc + CC_PMUCONTROL),                            // [2] pmucontrol
        bp_r32(cc + CC_PMUCAPABILITIES),                       // [3] pmucap (rev in [7:0])
        bp_r32(cc + CC_PMUSTATUS),                             // [4] pmustatus
        bp_r32(cc + CC_RES_STATE),                             // [5] res_state (UP resources)
        bp_r32(cc + CC_RES_PENDING),                           // [6] res_pending (mid-transition)
        bp_r32(cc + CC_MAX_RES_MASK),                          // [7] max_res_mask
    ]
}

/// Read back TCM after a firmware write and compare byte-for-byte (sampled ~48 words
/// across the image). Returns (mismatches, first_bad_addr, expected, got). All-zero =
/// perfect. Non-zero mismatches with the CR4 halted = the backplane write is corrupting.
fn backplane_verify(addr: u32, data: &[u8]) -> (u32, u32, u32, u32) {
    let words = data.len() / 4;
    if words == 0 {
        return (0, 0, 0, 0);
    }
    let step = (words / 48).max(1);
    let mut mism = 0u32;
    let mut first = (0u32, 0u32, 0u32);
    let mut i = 0usize;
    while i < words {
        let off = i * 4;
        let expected = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        let got = bp_r32(addr + off as u32);
        if got != expected {
            if mism == 0 {
                first = (addr + off as u32, expected, got);
            }
            mism += 1;
        }
        i += step;
    }
    (mism, first.0, first.1, first.2)
}

static mut HT_DIAG: u32 = 0;
static mut FW_VERIFY: (u32, u32, u32, u32) = (0, 0, 0, 0);
static mut PMU_DUMP: [[u32; 8]; 2] = [[0; 8]; 2];
/// CHIPCLKCSR after the early HT wait (want 0xC0 = HT_AVAIL|ALP_AVAIL; 0x52 = HT stuck).
pub fn ht_diag() -> u32 {
    unsafe { HT_DIAG }
}
/// (mismatches, first_bad_addr, expected, got) from the TCM read-back verify.
pub fn fw_verify() -> (u32, u32, u32, u32) {
    unsafe { FW_VERIFY }
}
/// PMU/ChipCommon dump at phase `i` (0 = after halt+HT before download, 1 = after CR4 release).
pub fn pmu_dump_get(i: usize) -> [u32; 8] {
    unsafe { PMU_DUMP[i & 1] }
}

static mut FW_STEP: u8 = 0;
/// Stage B progress: 1=clk 2=ALP (next: CR4 passive) 3=CR4 halted+D11 reset
/// 4=firmware written 5=NVRAM written 6=CR4 activated (vector+release) 7=HT/F2-req
/// 8=F2 ready (firmware alive). A stop at 2 = EROM CR4 lookup failed (see erom_diag).
pub fn fw_last_step() -> u8 {
    unsafe { FW_STEP }
}

/// P10 Stage C — the regdomain fix. clmload the CLM blob (chunked BEGIN/END), then
/// set the `country` iovar `{abbrev, rev, ccode}` and read it back. Requires F2 up
/// (Stage B) and the BCDC/SDPCM control channel (structured; SDPCM seq iterates on
/// metal). Returns Some(true) if the readback ISO != "00"/"99".
///
/// Per the FreeBSD/OpenBSD cross-check: clmload BEFORE the country set; map the
/// (ccode,rev) pair for correct channel/power (rev 0 = crude fallback).
static mut REG_DONE: bool = false;
/// Establish the WiFi regulatory domain ONCE (idempotent): clmload the CLM tables (the
/// firmware .bin has no embedded CLM, so a bare `country` SET returns BADARG) then SET the
/// `country` iovar. This is THE gate that enables the band for scanning on the honors-
/// country 7.45.265 firmware. Must run while the interface is DOWN, before WLC_UP.
fn wifi_regulatory(iso: &[u8; 2], rev: i32) {
    if unsafe { REG_DONE } {
        return;
    }
    let (clm_ok, clm_status) = clmload_small();
    let mut cp = [0u8; 12];
    country_payload(iso, rev, &mut cp);
    let mut iobc = [0u8; 48];
    let nc = iovar_buf(b"country", &cp, &mut iobc);
    let (cty_ok, cty_status) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &iobc[..nc], &mut []);
    unsafe {
        REG_DIAG = (clm_ok, clm_status, cty_ok, cty_status, 0);
        REG_DONE = true;
    }
}

/// GET `chanspecs` (all) into ALLOWED_CS — what `allowed_chanspecs()` returns and every channel choice is gated by.
/// brcmf_fil_iovar_data_get sends the name FOLLOWED BY the (zeroed) buffer: the firmware reads an input chanspec from
/// it (0 = all); the bare name is refused (count 0). 1536-B reply = brcmfmac BRCMF_DCMD_MEDLEN (256 B made the firmware
/// refuse the full list, metal 2026-11-05). Returns the count the firmware reported (0 = refused; the list is then empty).
fn refresh_allowed_chanspecs() -> u32 {
    let mut chbuf = [0u8; 1536];
    let mut chreq = [0u8; 32];
    let ncr = iovar_buf(b"chanspecs", &[0u8; 4], &mut chreq);
    let (cs_ok, cs_st) = bcdc_dcmd(WLC_GET_VAR, 0, &chreq[..ncr], &mut chbuf);
    unsafe { CHANSPECS_STATUS = (cs_ok, cs_st) };
    let chan_count = if cs_ok { u32::from_le_bytes([chbuf[0], chbuf[1], chbuf[2], chbuf[3]]) } else { 0 };
    unsafe {
        let a = &mut *core::ptr::addr_of_mut!(ALLOWED_CS);
        let n = (chan_count as usize).min(a.0.len()).min((chbuf.len() - 4) / 4);
        for k in 0..n {
            let o = 4 + 4 * k;
            a.0[k] = u16::from_le_bytes([chbuf[o], chbuf[o + 1]]);
        }
        a.1 = n;
    }
    chan_count
}

/// The country the radio runs with: the image default until `set_country_down` succeeds; re-applied by every
/// bring-up (a self-heal firmware reload included).
static mut COUNTRY_IN_FORCE: [u8; 2] = *b"RO";
pub fn country_in_force() -> [u8; 2] {
    unsafe { COUNTRY_IN_FORCE }
}

/// ADR 0073 G50: apply the country from the operator-signed configuration (resolved by `hal::ari::resolve_country`) in
/// place of the boot default. Sequence (CM5 metal 2026-11-29, ARI audit check H: DE/GB/US set + read back exact, the
/// chanspecs list follows the CLM — US 84, DE/GB 66): WLC_DOWN; SET `country` {iso, rev 0, iso} (not the boot-only
/// REG_DONE path); GET `country` and compare the ccode; GET `chanspecs` to refresh ALLOWED_CS. The radio is LEFT DOWN:
/// the AP bring-up that follows does its own UP. Some((ccode read back, chanspecs count)); None = the SET was refused or
/// the read-back ccode is not `iso` — the caller keeps the country in force and logs it. Call before the AP channel
/// choice, at most once per boot.
pub fn set_country_down(iso: &[u8; 2]) -> Option<([u8; 2], usize)> {
    let _ = wlc_set_int(WLC_DOWN, 0);
    let mut cp = [0u8; 12];
    country_payload(iso, 0, &mut cp);
    let mut req = [0u8; 48];
    let n = iovar_buf(b"country", &cp, &mut req);
    let (ok, st) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &req[..n], &mut []);
    let mut rb = [0u8; 12];
    let got = bcdc_iovar_get(b"country", &mut rb);
    let ccode = [rb[8], rb[9]];
    let count = refresh_allowed_chanspecs();
    crate::_print(format_args!(" [COUNTRY] set {} while down: SET ok={} status {} | read back ok={} ccode {} rev {} | chanspecs {}\n",
        core::str::from_utf8(iso).unwrap_or("??"), ok, st as i32, got, core::str::from_utf8(&ccode).unwrap_or("??"),
        i32::from_le_bytes([rb[4], rb[5], rb[6], rb[7]]), count));
    if !ok || !got || ccode != *iso {
        // fail closed: put the country in force back (the firmware may hold a half-applied state) and its list
        let keep = country_in_force();
        country_payload(&keep, 0, &mut cp);
        let n = iovar_buf(b"country", &cp, &mut req);
        let (rok, _) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &req[..n], &mut []);
        let c = refresh_allowed_chanspecs();
        crate::_print(format_args!(" [COUNTRY] refused — kept {} (restore SET ok={}, chanspecs {})\n",
            core::str::from_utf8(&keep).unwrap_or("??"), rok, c));
        return None;
    }
    unsafe {
        REGDOM_DIAG.ccode = ccode;
        REGDOM_DIAG.abbrev = [rb[0], rb[1]];
        COUNTRY_IN_FORCE = ccode;
    }
    Some((ccode, count as usize))
}

pub fn set_regdomain(iso: &[u8; 2], rev: i32) -> Option<bool> {
    // Establish the regulatory domain (clmload + country), then read it back to confirm.
    wifi_regulatory(iso, rev);
    // read back the 12-byte country struct {abbrev[4], rev[4], ccode[4]}; ISO is in ccode.
    let mut rb = [0u8; 12];
    let get_ok = bcdc_iovar_get(b"country", &mut rb);
    let ccode = [rb[8], rb[9]];
    let (_, _, set_ok, set_status, _) = unsafe { REG_DIAG };
    unsafe {
        REGDOM_DIAG = RegdomDiag {
            set_ok,
            set_status,
            get_ok,
            abbrev: [rb[0], rb[1]],
            ccode,
        };
    }
    if !get_ok {
        return None;
    }
    // A real ISO in ccode (not "00"/"99"/empty) = the firmware has a valid regdomain.
    Some(!(ccode[0] == b'0' && ccode[1] == b'0') && ccode[0] != 0 && ccode[0] != b'9')
}

#[derive(Clone, Copy)]
pub struct RegdomDiag {
    pub set_ok: bool,
    pub set_status: u32,
    pub get_ok: bool,
    pub abbrev: [u8; 2],
    pub ccode: [u8; 2],
}
static mut REGDOM_DIAG: RegdomDiag = RegdomDiag {
    set_ok: false,
    set_status: 0,
    get_ok: false,
    abbrev: [0; 2],
    ccode: [0; 2],
};
/// SET/GET status + the country abbrev and ccode fields of the readback.
pub fn regdom_diag() -> RegdomDiag {
    unsafe { REGDOM_DIAG }
}

// ============================================================================
// P10-D — WiFi data path: escan (enumerate nearby APs). Source-verified against
// brcmfmac cfg80211.c / fwil_types.h / fweh.h. The control channel (BCDC dcmd)
// carries the commands; the results arrive as WLC_E_ESCAN_RESULT EVENT frames on
// SDPCM channel 1 (BDC-framed, big-endian event header).
// ============================================================================
const WLC_UP: u32 = 2;
const WLC_SET_INFRA: u32 = 20;
const WLC_GET_BSSID: u32 = 23; // -4 NOTUP when down; other code when up = clean up-check
const WLC_SET_PM: u32 = 86;
const WLC_SET_SCAN_CHANNEL_TIME: u32 = 185;
const WLC_SET_SCAN_UNASSOC_TIME: u32 = 187;
const WLC_SET_FAKEFRAG: u32 = 219;
const WLC_GET_PHY_NOISE: u32 = 135; // brcmf's "is the radio really up" probe (-4 if not)
const WLC_E_ESCAN_RESULT: u32 = 69;

#[derive(Clone, Copy)]
pub struct ApInfo {
    pub bssid: [u8; 6],
    pub ssid: [u8; 32],
    pub ssid_len: u8,
    pub channel: u8,
    pub rssi: i16,
    /// Raw d11ac chanspec (center channel + bandwidth + band) — what channel selection needs.
    pub chanspec: u16,
}
impl ApInfo {
    pub const fn new() -> Self {
        ApInfo { bssid: [0; 6], ssid: [0; 32], ssid_len: 0, channel: 0, rssi: 0, chanspec: 0 }
    }
}

static mut UP_CHECK_DIAG: (bool, bool, u32) = (false, false, 0);
/// (WLC_UP ok, GET_BSSID ok, GET_BSSID status). up_status != -4(0xfffffffc) => MAC domain up.
pub fn up_check_diag() -> (bool, bool, u32) {
    unsafe { UP_CHECK_DIAG }
}
static mut PHY_NOISE_DIAG: u32 = 0;
/// GET_PHY_NOISE status — the RADIO-up probe. -4(0xfffffffc) => radio not powered (scan NOTUP).
pub fn phy_noise_diag() -> u32 {
    unsafe { PHY_NOISE_DIAG }
}
static mut REG_DIAG: (bool, u32, bool, u32, u32) = (false, 0, false, 0, 0);
/// (clmload ok, clmload status, country SET ok, country status, chanspecs count).
/// chanspecs count > 0 after country => the band is enabled and escan can run.
pub fn reg_diag() -> (bool, u32, bool, u32, u32) {
    unsafe { REG_DIAG }
}
static mut MAC_DIAG: ([u8; 6], [u8; 6], bool) = ([0; 6], [0; 6], false);
/// Per-device Wi-Fi MAC set by the kernel before the radio comes up (locally administered, unicast).
/// None = keep the OTP / NVRAM / fallback behaviour.
pub static mut DEVICE_MAC: Option<[u8; 6]> = None;
/// (OTP cur_etheraddr readback, MAC actually in use, OTP was valid). If OTP invalid, a
/// locally-administered MAC is set so the primary bsscfg can enable (else escan NOTUPs).
pub fn mac_diag() -> ([u8; 6], [u8; 6], bool) {
    unsafe { MAC_DIAG }
}
static mut SCAN_VER_DIAG: (bool, u32) = (false, 0);
/// (scan_ver GET ok, reported version OR status if failed).
pub fn scan_ver_diag() -> (bool, u32) {
    unsafe { SCAN_VER_DIAG }
}
static mut ESCAN_STATUS_V1V2: (u32, u32) = (0, 0);
/// (v1 escan BCDC status, v2 escan BCDC status). err = -(idx): -14=BUFTOOSHORT -37=VERSION.
pub fn escan_status_v1v2() -> (u32, u32) {
    unsafe { ESCAN_STATUS_V1V2 }
}
static mut SCAN_DIAG: [u32; 8] = [0; 8]; // [ev,infra,up,escan_ok,frames,aps,escan_status,ver_used]
/// [event_msgs ok, SET_INFRA ok, WLC_UP ok, escan ok, frames, APs, escan status, params-ver used].
pub fn scan_diag() -> [u32; 8] {
    unsafe { SCAN_DIAG }
}

/// Build a v1 (72-byte) or v2 (80-byte) escan params payload into `out`; returns length.
/// v2 (brcmf_scan_params_v2_le) prepends {version le16, length le16} inside the scan
/// params and widens scan_type to le32 — newer firmware (incl 7.45.265) wants v2.
/// clmload the CLM regulatory blob in SMALL (<=384-byte data) chunks so every F2 frame
/// stays <=512 bytes (byte-mode CMD53) — avoids the multi-block PIO issue. BEGIN on the
/// first chunk, END on the last. Returns (all chunks ok, last BCDC status).
fn clmload_small() -> (bool, u32) {
    const CS: usize = 384;
    let total = clm_blob().len();
    if total == 0 {
        return (true, 0);
    }
    let mut off = 0usize;
    let mut ok = true;
    let mut last_status = 0u32;
    let mut buf = [0u8; CS + 32];
    let mut iob = [0u8; CS + 48];
    while off < total {
        let n = (total - off).min(CS);
        let mut flag = 0u16;
        if off == 0 {
            flag |= DL_BEGIN;
        }
        if off + n >= total {
            flag |= DL_END;
        }
        let clen = clm_chunk(flag, &clm_blob()[off..off + n], &mut buf);
        let ilen = iovar_buf(b"clmload", &buf[..clen], &mut iob);
        let (o, st) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &iob[..ilen], &mut []);
        if !o {
            ok = false;
            last_status = st;
        }
        off += n;
    }
    (ok, last_status)
}

fn build_escan_params(out: &mut [u8], v2: bool) -> usize {
    for b in out.iter_mut() {
        *b = 0;
    }
    if !v2 {
        // escan_params_le v1: version(4)=1, action(2)=1, sync_id(2), scan_params_le(64).
        out[0..4].copy_from_slice(&1u32.to_le_bytes());
        out[4..6].copy_from_slice(&1u16.to_le_bytes());
        out[6..8].copy_from_slice(&0x1234u16.to_le_bytes());
        // scan_params_le @8: ssid(36) bssid@44(6) bss_type@50 scan_type@51 nprobes@52..
        out[44..50].copy_from_slice(&[0xff; 6]);
        out[50] = 2; // bss_type ANY
        out[51] = 0; // scan_type ACTIVE (send broadcast probe requests — finds more APs)
        // Explicit dwell times: the firmware defaults (-1) combined with our 40ms
        // SCAN_CHANNEL_TIME are too short to hear beacons (~100ms apart), so weak APs were
        // missed (HEQK saw 3, the Pi saw 13). nprobes=2, active 120ms, passive 390ms.
        out[52..56].copy_from_slice(&2u32.to_le_bytes()); // nprobes
        out[56..60].copy_from_slice(&120u32.to_le_bytes()); // active_time (ms)
        out[60..64].copy_from_slice(&390u32.to_le_bytes()); // passive_time (ms)
        out[64..68].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // home_time = default
        // channel_num @68 = 0.
        72
    } else {
        // escan_params_v2_le: WRAPPER version(4)=2 (BRCMF_ESCAN_REQ_VERSION_V2 — the fix;
        // the firmware validates this outer field first and rejects 1 with BCME_VERSION),
        // action(2)=1, sync_id(2), then scan_params_v2_le.
        out[0..4].copy_from_slice(&2u32.to_le_bytes());
        out[4..6].copy_from_slice(&1u16.to_le_bytes());
        out[6..8].copy_from_slice(&0x1234u16.to_le_bytes());
        // scan_params_v2_le @8: version(2)=2, length(2)=72, ssid(36), bssid(6),
        //   bss_type(1), pad(1), scan_type(4), nprobes(4), active(4), passive(4),
        //   home(4), channel_num(4).
        let s = 8usize;
        out[s..s + 2].copy_from_slice(&2u16.to_le_bytes()); // params version 2
        out[s + 2..s + 4].copy_from_slice(&72u16.to_le_bytes()); // params length
        // ssid_le @ s+4 (36 zero). bssid @ s+40.
        out[s + 40..s + 46].copy_from_slice(&[0xff; 6]);
        out[s + 46] = 2; // bss_type ANY
        out[s + 47] = 0; // pad
        out[s + 48..s + 52].copy_from_slice(&0u32.to_le_bytes()); // scan_type active (le32)
        out[s + 52..s + 56].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // nprobes
        out[s + 56..s + 60].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // active_time
        out[s + 60..s + 64].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // passive_time
        out[s + 64..s + 68].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // home_time
        // channel_num @ s+68 = 0.
        80
    }
}

fn wlc_set_int(cmd: u32, val: u32) -> bool {
    bcdc_dcmd(cmd, BCDC_SET, &val.to_le_bytes(), &mut []).0
}

/// Is a frame waiting on F2? The firmware raises `I_HMB_FRAME_IND` (I_HMB_SW2) in the SDIO
/// core's host-mailbox INTSTATUS when it has queued a frame for the host (brcmfmac gates
/// `readframes` on exactly this bit; the metal P10-C diag shows `intstat=0x00800040` with a
/// frame ready). A handful of CMD52s (~100 µs) — the cheap "data available" check that lets
/// a serve loop poll WiFi without paying `read_sdpcm_frame`'s ~1.5 s dry cost. Read-only:
/// the bit is W1C'd by the read that follows.
pub fn sdpcm_frame_pending() -> bool {
    // M3.5d: with the stream serving, the frames are in the RX ring (a read is a look at memory) and the status
    // register is the server's to read
    #[cfg(feature = "wifi-core")]
    if stream_on() {
        return true;
    }
    let sdb = sdio_core_base();
    bp_r32(sdb + SD_REG_INTSTATUS) & I_HMB_FRAME_IND != 0
}

/// ADR 0065 claims: after the EL0 bus server faulted or overran its budget, recover the controller ONCE if the fault left
/// a transfer in flight (`hal::sdio::Bus::recover_abandoned`). (recovered, not-cleared) counts for the beat.
pub static mut BUS_RECOVER: (u32, u32) = (0, 0);
pub fn bus_recover_after_el0_fault() -> u8 {
    // R1: always in EL1 — never through the server that just faulted
    unsafe { RECOVERING = true };
    let r = bus().recover_abandoned();
    unsafe { RECOVERING = false };
    unsafe {
        match r {
            1 => BUS_RECOVER.0 += 1,
            2 => BUS_RECOVER.1 += 1,
            _ => {}
        }
    }
    r
}

#[path = "dmaquiet.rs"]
mod dmaquiet;
static mut DMA_LAST: Option<dmaquiet::DmaState> = None;
/// The SDHCI DMA registers as they are now, read by EL1 itself (never routed to the server, reload or not).
fn dma_state() -> dmaquiet::DmaState {
    let rd = |off: usize| unsafe { read_volatile((SDHCI + off) as *const u32) };
    dmaquiet::DmaState { xfer_mode: rd(CMD_XFER), host_ctrl: rd(HOST_CTRL1), adma_lo: rd(0x58), adma_hi: rd(0x5C) }
}
/// Around a call of the EL0 bus server: `after` = false notes the state if none is noted yet, true compares with the
/// noted one. False = the controller's DMA was turned on since; its DMA fields are cleared again here, and the caller
/// treats the call as a fault.
pub fn el0_dma_check(after: bool) -> bool {
    let was = unsafe { *core::ptr::addr_of!(DMA_LAST) };
    if !after && was.is_some() {
        return true;
    }
    let now = dma_state();
    let ok = was.is_none_or(|w| !dmaquiet::dma_turned_on(w, now));
    if ok {
        unsafe { DMA_LAST = Some(now) };
    }
    ok
}
/// Turn the controller's DMA off again after `el0_dma_check` said no (once the server is off its core and the
/// controller recovered). The next command writes its own transfer mode, which never has the DMA bit.
pub fn el0_dma_off() {
    unsafe {
        write_volatile((SDHCI + 0x58) as *mut u32, 0);
        write_volatile((SDHCI + 0x5C) as *mut u32, 0);
        let hc = read_volatile((SDHCI + HOST_CTRL1) as *const u8);
        write_volatile((SDHCI + HOST_CTRL1) as *mut u8, hc & !0x18);
        write_volatile((SDHCI + CMD_XFER) as *mut u16, 0);
        core::arch::asm!("dsb sy");
        DMA_LAST = None;
    }
}

/// Terminate the F2 frame currently being read — a port of brcmf_sdio_rxfail
/// (sdio.c, abort=true, rtx=false): CMD52 abort of F2 through F0 (`brcmf_sdiod_abort`: CCCR
/// ABORT 0x06 <- function number), then SBSDIO_FUNC1_FRAMECTRL (0x1000D) <- SFC_RF_TERM (bit 0),
/// then wait until the device's remaining-frame byte count RFRAMEBCHI/LO (0x1001C/0x1001B) is
/// zero (bounded, like brcmfmac's 0xffff retries). The superframe (glom) reader's only; the single-frame reader
/// terminates through `hal::sdio::Bus::read_frame`.
#[cfg(feature = "wifi-bigrx")]
fn sdio_rxfail() {
    sdio_rxfail_ex(true);
}

/// brcmf_sdio_rxfail(bus, abort, false): `abort` = also abort the in-flight F2 transfer (read errors);
/// false = only terminate the frame (a corrupt header tag, nothing in flight).
#[cfg(feature = "wifi-bigrx")]
fn sdio_rxfail_ex(abort: bool) {
    unsafe { AP_DIAG[6] += 1 };
    if !bus().rxfail(abort) {
        unsafe { AP_DIAG[7] += 1 };
    }
}

/// Read ONE SDPCM frame off F2 (poll intstatus, 64-B first read + remainder), advancing
/// tx_max from the SW window byte. Returns (channel, hw_len, doffset), or None if dry
/// after ~1.5 s (1500 × 1 ms polls) — the bring-up default where a reply is expected.
fn read_sdpcm_frame(rx: &mut [u8]) -> Option<(u8, u16, usize)> {
    read_sdpcm_frame_dry(rx, 1500)
}

/// `read_sdpcm_frame` with a caller-chosen dry budget (`max_dry` × ~1 ms). After a
/// `sdpcm_frame_pending()` hit, or to drain the frames the firmware queued behind one
/// indication (brcmf `readframes` reads until an all-zero tag), a budget of a few ms is
/// enough and a dry pass costs milliseconds, not seconds.
/// RX glom (superframe) state: the firmware coalesces host-bound frames under load (metal
/// 2026-11-04: channel-3 frames of 2.4-5 KB during a 22-Mbps speed test) — brcmfmac unpacks them in
/// brcmf_sdio_rxglom; heqk discarded them whole. Sub-frames are handed out one per call below.
// 48 KB: metal 2026-11-05 saw superframes of 16,896 / 19,360 / 23,040 B. At 16 KB, 166 of them were
// terminated whole in one session (each losing dozens of the station's frames, mostly TCP ACKs).
// brcmfmac has no such cap. 2x the largest seen; GlomSub offsets are u16, so stay well under 64 KB.
const GLOM_BUF_SZ: usize = 48 * 1024;
struct GlomState {
    buf: [u8; GLOM_BUF_SZ],
    subs: [hal::GlomSub; hal::GLOM_MAX_SUBS],
    n: usize,
    next: usize,
}
static mut GLOM: GlomState = GlomState {
    buf: [0; GLOM_BUF_SZ],
    subs: [hal::GlomSub { start: 0, len: 0, chan: 0, doff: 0 }; hal::GLOM_MAX_SUBS],
    n: 0,
    next: 0,
};

/// Hand out the next queued superframe sub-frame into `rx` (normal frame layout), or None.
fn glom_next(rx: &mut [u8]) -> Option<(u8, u16, usize)> {
    let g = unsafe { &mut *core::ptr::addr_of_mut!(GLOM) };
    while g.next < g.n {
        let sb = g.subs[g.next];
        g.next += 1;
        let (st, ln) = (sb.start as usize, sb.len as usize);
        if ln > rx.len() {
            unsafe { AP_DIAG[15] += 1 };
            continue; // sub-frame bigger than this caller's buffer: drop that one, keep the rest
        }
        rx[..ln].copy_from_slice(&g.buf[st..st + ln]);
        unsafe { AP_DIAG[14] += 1 };
        return Some((sb.chan, sb.len, sb.doff as usize));
    }
    None
}

/// TX credit from an SDPCM software header word 1 (window byte), with the brcmf clamp.
/// The firmware's per-precedence flow-control mask (SDPCM sw-header w1 byte 0), from the last
/// frame read. brcmfmac never dequeues a DATA frame of a precedence whose bit is set
/// (brcmf_sdio_sendfromq: tx_prec_map = ~bus->flowcontrol).
static mut FC_MASK: u8 = 0;
/// (last RX SDPCM seq, RX seq gaps, max window-ahead-of-tx_seq ever advertised, seen-any)
static mut RX_DIAG: (u32, u32, u32, u32) = (0, 0, 0, 0);
pub fn rx_diag() -> (u32, u32, u32) {
    unsafe { (RX_DIAG.0, RX_DIAG.1, RX_DIAG.2) }
}
pub fn fc_mask() -> u8 {
    unsafe { FC_MASK }
}

// ── Firmware shared memory: console log + trap/assert (brcmfmac brcmf_sdio_readshared /
//    brcmf_sdio_readconsole / brcmf_sdio_checkdied) — diagnostics for the TX-credit stall. ──

/// Read chip RAM over the F1 backplane: CMD53 chunks <= 64 B that never cross a 32-KB window.
fn ram_read(addr: u32, out: &mut [u8]) -> bool {
    let mut off = 0usize;
    while off < out.len() {
        let a = addr + off as u32;
        let left_in_win = 0x8000 - (a & 0x7FFF) as usize;
        let n = (out.len() - off).min(64).min(left_in_win);
        if !set_backplane_window(a) || !cmd53_read(1, (a & 0x7FFF) | 0x8000, &mut out[off..off + n]) {
            return false;
        }
        off += n;
    }
    true
}

/// sdpcm_shared (flags, trap_addr, assert_exp_addr, assert_file_addr, assert_line, console_addr).
#[derive(Clone, Copy, Default)]
pub struct FwShared {
    pub addr: u32,
    pub flags: u32,
    pub trap_addr: u32,
    pub assert_file_addr: u32,
    pub assert_line: u32,
    pub console_addr: u32,
}
pub const SDPCM_SHARED_ASSERT: u32 = 0x0200;
pub const SDPCM_SHARED_TRAP: u32 = 0x0400;

/// Locate + read sdpcm_shared: its address is the LAST word of chip RAM (CR4: rambase != 0, so
/// no save/restore adjustment), validated as brcmf_sdio_valid_shared_address does.
pub fn fw_shared() -> Option<FwShared> {
    let rs = unsafe { RAM_SIZE_DIAG };
    let rs = if rs == 0 { RAM_SIZE } else { rs };
    let mut w = [0u8; 4];
    if !ram_read(RAM_BASE + rs - 4, &mut w) {
        return None;
    }
    let addr = u32::from_le_bytes(w);
    if addr == 0 || ((!addr >> 16) & 0xffff) == (addr & 0xffff) {
        return None;
    }
    let mut b = [0u8; 24];
    if !ram_read(addr, &mut b) {
        return None;
    }
    let le = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    Some(FwShared { addr, flags: le(0), trap_addr: le(4), assert_file_addr: le(12), assert_line: le(16), console_addr: le(20) })
}

static mut CON_LAST: u32 = 0;
static mut CON_BUF: [u8; 4096] = [0; 4096];

/// Print new firmware console lines ([FWCON] ...) since the last call, at most `max_lines`.
/// Returns (lines printed, console buf size, console idx) or None.
pub fn fw_console_dump(sh: &FwShared, max_lines: u32) -> Option<(u32, u32, u32)> {
    if sh.console_addr == 0 {
        return None;
    }
    let mut l = [0u8; 12]; // rte_console.log_le at +8: buf, buf_size, idx
    if !ram_read(sh.console_addr + 8, &mut l) {
        return None;
    }
    let le = |o: usize| u32::from_le_bytes([l[o], l[o + 1], l[o + 2], l[o + 3]]);
    let (buf, size, idx) = (le(0), le(4), le(8));
    if size == 0 || size as usize > 4096 || idx >= size {
        return Some((0, size, idx)); // idx == size would never be reached by `last` (< size): refuse, never spin
    }
    let cb = unsafe { &mut (&mut *core::ptr::addr_of_mut!(CON_BUF))[..size as usize] };
    if !ram_read(buf, cb) {
        return None;
    }
    let mut last = unsafe { CON_LAST } % size;
    let mut lines = 0;
    let mut line = [0u8; 160];
    let mut n = 0usize;
    let mut steps = 0u32;
    while last != idx && lines < max_lines && steps < size {
        steps += 1; // at most one pass over the ring, whatever the firmware wrote
        let ch = cb[last as usize];
        last = (last + 1) % size;
        if ch == b'\n' || n == line.len() {
            let mut m = n;
            if m > 0 && line[m - 1] == b'\r' {
                m -= 1;
            }
            if m > 0 {
                crate::_print(format_args!("   [FWCON] {}\n", core::str::from_utf8(&line[..m]).unwrap_or("<non-utf8>")));
                lines += 1;
            }
            n = 0;
        } else if (0x20..0x7f).contains(&ch) || ch == b'\r' {
            line[n] = ch;
            n += 1;
        }
    }
    unsafe { CON_LAST = last };
    Some((lines, size, idx))
}

/// If the firmware trapped or asserted, print the trap frame / assert location (checkdied).
pub fn fw_trap_dump(sh: &FwShared) {
    if sh.flags & SDPCM_SHARED_TRAP != 0 && sh.trap_addr != 0 {
        let mut t = [0u8; 80];
        if ram_read(sh.trap_addr, &mut t) {
            let r = |i: usize| u32::from_le_bytes([t[4 * i], t[4 * i + 1], t[4 * i + 2], t[4 * i + 3]]);
            crate::_print(format_args!("   [FWTRAP] type={:#x} epc={:#010x} cpsr={:#x} spsr={:#x} r0={:#x} r1={:#x} r2={:#x} r3={:#x} sp={:#010x} lr={:#010x} pc={:#010x}\n",
                r(0), r(1), r(2), r(3), r(4), r(5), r(6), r(7), r(17), r(18), r(19)));
            #[cfg(feature = "fwcon-fast")]
            {
                // BENCH: the rest of the register file (r4..r12 = words 8..16) and 32 stack words from sp
                crate::_print(format_args!("   [FWTRAP] r4={:#x} r5={:#x} r6={:#x} r7={:#x} r8={:#x} r9={:#x} r10={:#x} r11={:#x} r12={:#x}\n",
                    r(8), r(9), r(10), r(11), r(12), r(13), r(14), r(15), r(16)));
                let mut st = [0u8; 128];
                if ram_read(r(17), &mut st) {
                    for row in 0..8 {
                        let w = |i: usize| u32::from_le_bytes([st[4 * i], st[4 * i + 1], st[4 * i + 2], st[4 * i + 3]]);
                        let b = row * 4;
                        crate::_print(format_args!("   [FWSTACK] sp+{:#04x} {:08x} {:08x} {:08x} {:08x}\n", b * 4, w(b), w(b + 1), w(b + 2), w(b + 3)));
                    }
                }
            }
        }
    }
    if sh.flags & SDPCM_SHARED_ASSERT != 0 {
        let mut f = [0u8; 48];
        let ok = sh.assert_file_addr != 0 && ram_read(sh.assert_file_addr, &mut f);
        let end = f.iter().position(|&c| c == 0).unwrap_or(f.len());
        crate::_print(format_args!("   [FWASSERT] line {} file {}\n", sh.assert_line,
            if ok { core::str::from_utf8(&f[..end]).unwrap_or("?") } else { "?" }));
    }
}

/// The firmware trap registers (type, epc, lr, pc) when sdpcm_shared reports a TRAP — for the sealed crash record
/// (soak 2026-11-11: TRAP 4 data abort, dfar 0x19, pc 0x1c827a, lr 0x19a30d, FWID 01-b677b91b).
pub fn fw_trap_regs() -> Option<[u32; 4]> {
    let sh = fw_shared()?;
    if sh.flags & SDPCM_SHARED_TRAP == 0 || sh.trap_addr == 0 {
        return None;
    }
    let mut t = [0u8; 80];
    if !ram_read(sh.trap_addr, &mut t) {
        return None;
    }
    let r = |i: usize| u32::from_le_bytes([t[4 * i], t[4 * i + 1], t[4 * i + 2], t[4 * i + 3]]);
    Some([r(0), r(1), r(18), r(19)])
}
/// Firmware halts the host mailbox has reported (HMB_DATA_FWHALT) since boot.
pub fn fw_halts() -> u32 {
    unsafe { HOSTMAIL_DIAG[4] }
}

/// REL-08: the 7.45.265 PMKID-cache insert sets each entry's lifetime with `mov.w r3, #0xe10` at 0x1c8e26; the
/// 10-s expiry walk (0x1c823c) frees an expiring entry but relinks only the list HEAD, so an entry behind the head
/// that expires first leaves a dangling pointer (TRAP 4, pc 0x1c827a, soak h 10.2). Patched in chip RAM after the
/// download to `mov.w r3, #0x7f000000` (centuries; NOT -1, which the walk treats as a fatal `b .`): entries leave only
/// through the 16-entry cap, whose head removal is correct. Applied only to the exact image (version string and the
/// original instruction bytes), read back after the write. Some(true) = patched, Some(false) = write/readback failed,
/// None = a different firmware (left untouched).
#[cfg(any(feature = "wifi-pmkid-noexpire", feature = "wifi-pmkid-fix"))]
pub static mut PMKID_PATCH: Option<bool> = None;

/// REL-08 the correction: the expiry walk at 0x1c823c rewritten to unlink before freeing (head: head = next; middle /
/// tail: prev->next = next; consecutive expiries keep prev), timer re-arm kept (list empty -> free the timer). Exactly
/// the original 120 bytes; the timer callback pointer (0x1c8e84 -> 0x1c823d) is the only reference into the range.
/// Source + assembly: tools/firmware/rel08/pmkid_walk.s. Same guards as the lifetime patch.
#[cfg(feature = "wifi-pmkid-fix")]
fn pmkid_walk_fix() -> Option<bool> {
    const AT: u32 = 0x001c_823c;
    const WALK_ORIG: [u8; 120] = [0x70, 0xb5, 0x03, 0x68, 0x05, 0x46, 0xd0, 0xf8, 0x38, 0x44, 0xd5, 0xf8, 0x30, 0x14, 0x98, 0x68, 0x56, 0xf6, 0xec, 0xfc, 0x15, 0xe0, 0xe6, 0x69, 0x83, 0xb9, 0xd5, 0xf8, 0x38, 0x34, 0x21, 0x46, 0x9c, 0x42, 0x2b, 0x68, 0x08, 0xbf, 0xc5, 0xf8, 0x38, 0x64, 0x58, 0x68, 0xff, 0xf7, 0x58, 0xff, 0x95, 0xf8, 0x34, 0x34, 0x01, 0x3b, 0x85, 0xf8, 0x34, 0x34, 0x01, 0xe0, 0x01, 0x3b, 0xa3, 0x61, 0x34, 0x46, 0x1c, 0xb1, 0xa3, 0x69, 0x5a, 0x1c, 0xe5, 0xd1, 0x14, 0xe0, 0x2b, 0x68, 0xd5, 0xf8, 0x38, 0x24, 0xd5, 0xf8, 0x30, 0x14, 0x98, 0x68, 0x32, 0xb9, 0x56, 0xf6, 0x41, 0xfd, 0xc5, 0xf8, 0x30, 0x44, 0x85, 0xf8, 0x34, 0x44, 0x70, 0xbd, 0x42, 0xf2, 0x10, 0x72, 0x23, 0x46, 0xbd, 0xe8, 0x70, 0x40, 0x56, 0xf6, 0x81, 0xbc, 0xfe, 0xe7];
    const WALK_FIXED: [u8; 120] = [0xf0, 0xb5, 0x03, 0x68, 0x05, 0x46, 0xd0, 0xf8, 0x38, 0x44, 0xd5, 0xf8, 0x30, 0x14, 0x98, 0x68, 0x00, 0x27, 0x56, 0xf6, 0xeb, 0xfc, 0x15, 0xe0, 0xe6, 0x69, 0x7b, 0xb9, 0x17, 0xb9, 0xc5, 0xf8, 0x38, 0x64, 0x00, 0xe0, 0xfe, 0x61, 0x2b, 0x68, 0x21, 0x46, 0x58, 0x68, 0xff, 0xf7, 0x58, 0xff, 0x95, 0xf8, 0x34, 0x34, 0x01, 0x3b, 0x85, 0xf8, 0x34, 0x34, 0x02, 0xe0, 0x01, 0x3b, 0xa3, 0x61, 0x27, 0x46, 0x34, 0x46, 0x1c, 0xb1, 0xa3, 0x69, 0x5a, 0x1c, 0xe5, 0xd1, 0xfe, 0xe7, 0x2b, 0x68, 0xd5, 0xf8, 0x38, 0x24, 0xd5, 0xf8, 0x30, 0x14, 0x98, 0x68, 0x32, 0xb9, 0x56, 0xf6, 0x40, 0xfd, 0xc5, 0xf8, 0x30, 0x44, 0x85, 0xf8, 0x34, 0x44, 0xf0, 0xbd, 0x42, 0xf2, 0x10, 0x72, 0x23, 0x46, 0xbd, 0xe8, 0xf0, 0x40, 0x56, 0xf6, 0x80, 0xbc];
    const VER: &[u8] = b"Version: 7.45.265 (28bca26 CY) CRC: 68bafb8c";
    let off = (AT - RAM_BASE) as usize;
    if fw_bin().len() < off + 120 || fw_bin()[off..off + 120] != WALK_ORIG || !fw_bin().windows(VER.len()).any(|w| w == VER) {
        return None;
    }
    if !backplane_write(AT, &WALK_FIXED) {
        return Some(false);
    }
    let mut r = [0u8; 120];
    Some(ram_read(AT, &mut r) && r == WALK_FIXED)
}
#[cfg(feature = "wifi-pmkid-noexpire")]
fn pmkid_noexpire_patch() -> Option<bool> {
    const AT: u32 = 0x001c_8e24; // word-aligned start; the instruction is at +2
    const ORIG: [u8; 4] = [0x4f, 0xf4, 0x61, 0x63]; // mov.w r3, #0xe10
    const NEW: [u8; 4] = [0x4f, 0xf0, 0xfe, 0x43]; // mov.w r3, #0x7f000000
    const VER: &[u8] = b"Version: 7.45.265 (28bca26 CY) CRC: 68bafb8c";
    let off = (AT - RAM_BASE) as usize;
    if fw_bin().len() < off + 8 || fw_bin()[off + 2..off + 6] != ORIG || !fw_bin().windows(VER.len()).any(|w| w == VER) {
        return None;
    }
    let mut w = [0u8; 8];
    w.copy_from_slice(&fw_bin()[off..off + 8]);
    w[2..6].copy_from_slice(&NEW);
    if !backplane_write(AT, &w) {
        return Some(false);
    }
    let mut r = [0u8; 8];
    Some(ram_read(AT, &mut r) && r == w)
}
/// The patch outcome for the boot log / health (None also when the feature is off).
pub fn pmkid_patch() -> Option<bool> {
    #[cfg(any(feature = "wifi-pmkid-noexpire", feature = "wifi-pmkid-fix"))]
    return unsafe { PMKID_PATCH };
    #[cfg(not(any(feature = "wifi-pmkid-noexpire", feature = "wifi-pmkid-fix")))]
    None
}

/// WLC_GET_PKTCNTS (137): the firmware's own packet counters (rx_good, rx_bad, tx_good, tx_bad,
/// rx_ocast_good) — read twice across a stall to tell "not transmitting" from "transmitting but
/// not returning credit". Raw u32s, no layout assumptions beyond five little-endian words.
pub fn fw_pktcnts() -> Option<[u32; 5]> {
    const WLC_GET_PKTCNTS: u32 = 137;
    let mut b = [0u8; 20];
    let (ok, _) = bcdc_dcmd(WLC_GET_PKTCNTS, 0, &[], &mut b);
    if !ok {
        return None;
    }
    let mut o = [0u32; 5];
    for k in 0..5 {
        o[k] = u32::from_le_bytes([b[4 * k], b[4 * k + 1], b[4 * k + 2], b[4 * k + 3]]);
    }
    Some(o)
}

/// "sta_info" for one station, RAW (decoded later against brcmf_sta_info_le — not guessed here).
pub fn fw_sta_info_raw(sta: &[u8; 6], out: &mut [u8; 256]) -> bool {
    let mut req = [0u8; 48];
    let n = iovar_buf(b"sta_info", sta, &mut req);
    bcdc_dcmd(WLC_GET_VAR, 0, &req[..n], out).0
}

/// Decoded "sta_info" (brcmf_sta_info_le, fwil_types.h — NOT packed, natural alignment):
/// ver@0 len@2 flags@8 idle@12 ea@16 in@44 tx_pkts@52 tx_failures@56 rx_ucast@60 tx_rate@68
/// rx_rate@72 tx_pkts_retry_exhausted@164. Flags: ASSOC 0x10, AUTHO 0x20, PS 0x100 (STA in power
/// save from the AP's viewpoint), AMPDU_CAP 0x8000. ver/len are returned so the layout is checked
/// on metal, not assumed.
#[derive(Clone, Copy, Default, Debug)]
pub struct StaInfo {
    pub ver: u16,
    pub len: u16,
    pub flags: u32,
    pub idle: u32,
    pub in_secs: u32,
    pub tx_pkts: u32,
    pub tx_failures: u32,
    pub rx_ucast: u32,
    pub tx_rate: u32,
    pub rx_rate: u32,
    pub retry_exhausted: u32,
}
pub fn fw_sta_info(sta: &[u8; 6]) -> Option<StaInfo> {
    let mut b = [0u8; 256];
    if !fw_sta_info_raw(sta, &mut b) {
        return None;
    }
    let u32at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let ver = u16::from_le_bytes([b[0], b[1]]);
    let len = u16::from_le_bytes([b[2], b[3]]);
    Some(StaInfo {
        ver,
        len,
        flags: u32at(8),
        idle: u32at(12),
        in_secs: u32at(44),
        tx_pkts: if ver >= 3 { u32at(52) } else { 0 },
        tx_failures: if ver >= 3 { u32at(56) } else { 0 },
        rx_ucast: if ver >= 3 { u32at(60) } else { 0 },
        tx_rate: if ver >= 3 { u32at(68) } else { 0 },
        rx_rate: if ver >= 3 { u32at(72) } else { 0 },
        retry_exhausted: if ver >= 4 && len as usize >= 168 { u32at(164) } else { 0 },
    })
}

/// ARI D5 `link_quality` for one station: the version-4 `sta_info` reply decoded by `hal::stainfo` (rate, fallback
/// rate, RSSI, retries, failures; offsets verbatim from bcmdhd `wlioctl.h`, checked on CM5 metal 2026-11-29). None = no
/// reply, or a reply that is not version 4 / shorter than 200 bytes (never a guess).
pub fn sta_link(sta: &[u8; 6]) -> Option<hal::stainfo::StaLink> {
    let mut b = [0u8; 256];
    if !fw_sta_info_raw(sta, &mut b) {
        return None;
    }
    hal::stainfo::decode(&b)
}

/// Raise a pure host->dongle interrupt (tosbmailbox SMB_DEV_INT, sdio.c: "Miscellaneous
/// Interrupt") — no frame, no credit. Stall experiment A: does a bare dongle wake-up restart the
/// firmware's TX to the station, or does it take a real control frame (experiment B)?
#[allow(dead_code)] // metal 2026-11-05: a bare DEV_INT does NOT restart the stalled TX (0/2) — kept for the record
pub fn poke_dev_int() {
    const SMB_DEV_INT: u32 = 1 << 3;
    let _ = bp_w32(sdio_core_base() + SD_REG_TOSBMAILBOX, SMB_DEV_INT);
}

/// AP data-path PROFILER (metal question 2026-11-05: Wi-Fi TX tops out ~40 Mbps where Linux did ~150
/// on this chip — where does the loop's wall time go?). Per slot: [count, total ticks, max ticks].
/// Slots: 0 data TX (sdpcm_data_tx), 1 RX frame read (got a frame), 2 RX dry pass (no frame),
/// 3 glom superframe read, 4 ap_poll total, 5 WAN drain, 6 WFE idle, 7 whole loop iteration.
pub static mut PROF: [[u64; 3]; 8] = [[0; 3]; 8];
#[inline(always)]
pub fn ticks() -> u64 {
    let c: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) c, options(nomem, nostack)) };
    c
}
#[inline(always)]
pub fn prof_add(slot: usize, t0: u64) {
    let d = ticks().wrapping_sub(t0);
    unsafe {
        let p = &mut *core::ptr::addr_of_mut!(PROF);
        p[slot][0] += 1;
        p[slot][1] += d;
        if d > p[slot][2] {
            p[slot][2] = d;
        }
    }
}

/// SDIO core interrupt status (for the stall snapshot).
pub fn sdio_intstatus() -> u32 {
    bp_r32(sdio_core_base() + SD_REG_INTSTATUS)
}

fn apply_window(w1r: u32) {
    unsafe { FC_MASK = (w1r & 0xff) as u8; PROBE_UNANSWERED = false };
    let mut new_max = ((w1r >> 8) & 0xff) as u8;
    unsafe {
        // case-3 discriminator: the highest window the firmware ever advertised, relative to tx_seq
        let ahead = new_max.wrapping_sub(TX_SEQ);
        if ahead < 0x80 && ahead as u32 > RX_DIAG.2 {
            RX_DIAG.2 = ahead as u32;
        }
    }
    unsafe { AP_DIAG[3] = w1r };
    if new_max.wrapping_sub(unsafe { TX_SEQ }) > 0x40 {
        new_max = unsafe { TX_SEQ }.wrapping_add(2);
    }
    unsafe { TX_MAX = new_max };
}

/// One SDPCM frame for the caller: a queued superframe sub-frame if any, else the next frame off
/// F2. A glom DESCRIPTOR triggers the superframe read (brcmf_sdio_rxglom) and returns its first
/// sub-frame; a channel-3 frame that is not a descriptor is dropped (brcmfmac: "superframe w/o
/// descriptor" -> rxfail).
fn read_sdpcm_frame_dry(rx: &mut [u8], max_dry: u32) -> Option<(u8, u16, usize)> {
    if let Some(r) = glom_next(rx) {
        return Some(r);
    }
    let (ch, len, doff) = read_sdpcm_frame_raw(rx, max_dry)?;
    if ch != hal::SDPCM_GLOM_CHANNEL {
        return Some((ch, len, doff));
    }
    if rx[5] & 0x80 == 0 {
        unsafe { AP_DIAG[15] += 1 };
        return None; // superframe without a descriptor (raw already terminated an over-long one)
    }
    glom_read(rx, len as usize);
    glom_next(rx)
}

/// Descriptor in `rx[..dlen]` -> read + validate the superframe into GLOM (queue its sub-frames).
fn glom_read(rx: &[u8], dlen: usize) {
    let t0 = ticks();
    glom_read_inner(rx, dlen);
    prof_add(3, t0);
}
fn glom_read_inner(rx: &[u8], dlen: usize) {
    #[cfg(feature = "wifi-bigrx")]
    {
        let mut subl = [0u16; hal::GLOM_MAX_SUBS];
        let desc = &rx[hal::SDPCM_HDRLEN..dlen.min(rx.len())];
        let Some((n, total)) = hal::glom_plan(desc, 512, &mut subl) else {
            unsafe { AP_DIAG[15] += 1 };
            return; // brcmfmac ignores a bad descriptor
        };
        let g = unsafe { &mut *core::ptr::addr_of_mut!(GLOM) };
        g.n = 0;
        g.next = 0;
        if total > GLOM_BUF_SZ || !cmd53_read_blocks512(2, F2_SDPCM_ADDR, &mut g.buf[..total], (total / 512) as u32) {
            unsafe { AP_DIAG[15] += 1 };
            sdio_rxfail();
            return;
        }
        apply_window(u32::from_le_bytes([g.buf[8], g.buf[9], g.buf[10], g.buf[11]]));
        match hal::glom_split(&g.buf[..total], &subl[..n], &mut g.subs) {
            Some(k) => {
                g.n = k;
                unsafe { AP_DIAG[13] += 1 };
            }
            None => {
                unsafe { AP_DIAG[15] += 1 };
                sdio_rxfail();
            }
        }
    }
    #[cfg(not(feature = "wifi-bigrx"))]
    {
        let _ = (rx, dlen);
        unsafe { AP_DIAG[15] += 1 }; // no block-mode RX in this build: superframes unsupported
    }
}

fn read_sdpcm_frame_raw(rx: &mut [u8], max_dry: u32) -> Option<(u8, u16, usize)> {
    let t0 = ticks();
    let r = read_sdpcm_frame_raw_inner(rx, max_dry);
    prof_add(if r.is_some() { 1 } else { 2 }, t0);
    r
}
/// One frame read through el0-wifi with a dry budget of `max_dry` ms: el0-wifi polls once per call (it never waits:
/// EL0 has no counter on the CM5), the kernel delays 1 ms between dry polls — the in-kernel loop's count (max_dry + 1
/// polls). None = the server could not serve a call.
fn el0_rx_chunked(h: El0Keyer, sdb: u32, max_dry: u32, skip: bool, block: bool, rx: &mut [u8]) -> Option<(hal::sdio::RxRead, u32)> {
    let mut waited = 0u32;
    let mut skip = skip;
    loop {
        let r = (h.rx_read)(sdb, 0, skip, block, rx)?;
        if r.0 != hal::sdio::RxRead::Dry || waited >= max_dry {
            return Some(r);
        }
        waited += 1;
        skip = false;
        delay(1_000);
    }
}

/// ADR 0067 E1 (feature `wifi-vec`): frames left to pop from the last vectored read; a mailbox interrupt that ended it
/// (handled once those frames are consumed, as the single-frame order has it); skip the next intstatus poll.
#[cfg(feature = "wifi-vec-rx")]
static mut RXV_LEFT: usize = 0;
#[cfg(feature = "wifi-vec-rx")]
static mut RXV_HOSTINT: bool = false;
#[cfg(feature = "wifi-vec-rx")]
static mut RXV_SKIP: bool = false;
/// Frames per vectored read asked of el0-wifi (<= `hal::wifisrvabi::VEC_MAX`; sized so a full batch stays well inside
/// the server's per-excursion budget).
#[cfg(feature = "wifi-vec-rx")]
const RXV_BATCH: u8 = 8;
/// Frames the kernel refused after popping them (a header that does not parse or does not match the ring's length).
#[cfg(feature = "wifi-vec-rx")]
pub static mut RXV_REFUSED: u32 = 0;
#[cfg(feature = "wifi-vec-rx")]
fn rxv_reset() {
    unsafe {
        RXV_LEFT = 0;
        RXV_HOSTINT = false;
        RXV_SKIP = false;
    }
}
/// The next frame through the vectored read. Some(result) = served (Some(frame) or None = nothing to read now, exactly
/// what the single-frame path returns); None = the server cannot serve a vectored read: use the single-frame path.
#[cfg(feature = "wifi-vec-rx")]
fn rxv_next(h: El0Keyer, sdb: u32, max_dry: u32, block: bool, rx: &mut [u8]) -> Option<Option<(u8, u16, usize)>> {
    use hal::wifisrvabi::VecStop;
    let mut waited = 0u32;
    loop {
        if unsafe { RXV_LEFT } > 0 {
            unsafe { RXV_LEFT -= 1 };
            let Some(n) = (h.rx_vec_pop)(rx) else {
                unsafe {
                    RXV_LEFT = 0; // the ring holds fewer than it said: resync on the next read
                    RXV_REFUSED += 1;
                }
                continue;
            };
            let tail = n.min(rx.len());
            for b in rx[tail..].iter_mut() {
                *b = 0; // never a previous frame's bytes behind this one (audit M-3 / L-15)
            }
            // the kernel's own check of every frame the server delivered (the fuzzed header parser; the length the
            // header claims must be the length the ring holds)
            match hal::sdpcm_hdr(&rx[..hal::sdio::FIRSTREAD.min(rx.len())]) {
                Ok(Some(hdr)) if n >= hal::sdio::FIRSTREAD && (hdr.len as usize).max(hal::sdio::FIRSTREAD) == n => {
                    unsafe {
                        if RX_DIAG.3 != 0 && hdr.seq != (RX_DIAG.0 as u8).wrapping_add(1) {
                            RX_DIAG.1 += 1;
                        }
                        RX_DIAG.0 = hdr.seq as u32;
                        RX_DIAG.3 = 1;
                    }
                    apply_window(hdr.w1);
                    return Some(Some((hdr.chan, hdr.len, hdr.doff)));
                }
                _ => {
                    unsafe {
                        RXV_REFUSED += 1;
                        AP_DIAG[15] += 1;
                    }
                    continue;
                }
            }
        }
        if unsafe { RXV_HOSTINT } {
            unsafe {
                RXV_HOSTINT = false;
                RXV_SKIP = true;
            }
            hostmail(sdb);
        }
        let skip = unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(RXV_SKIP), false) };
        let (take, stop, drained, blk) = (h.rx_readv)(sdb, skip, block, RXV_BATCH)?;
        unsafe { RXV_LEFT = take };
        let fail = |drained: bool| unsafe {
            AP_DIAG[6] += 1;
            if !drained {
                AP_DIAG[7] += 1;
            }
        };
        let mut ended_bad = false;
        match VecStop::from_u8(stop) {
            Some(VecStop::HostInt) => unsafe { RXV_HOSTINT = true },
            Some(VecStop::BadFrame) => {
                unsafe { AP_DIAG[15] += 1 };
                fail(drained);
                ended_bad = true;
            }
            Some(VecStop::BusError) => {
                unsafe {
                    if cfg!(feature = "wifi-bigrx") {
                        AP_DIAG[12] = blk;
                    }
                }
                fail(drained);
                ended_bad = true;
            }
            _ => {}
        }
        if take == 0 {
            if unsafe { RXV_HOSTINT } {
                continue; // the mailbox first, then read on (as the single-frame loop)
            }
            if ended_bad || waited >= max_dry {
                return Some(None);
            }
            waited += 1;
            delay(1_000);
        }
    }
}

/// The shortest gap between two SDIO-core intstatus reads on the RX poll path (E1b step 2), in counter ticks of
/// the 54 MHz CM5 / 62.5 MHz QEMU generic timer (computed from CNTFRQ at use).
const INT_POLL_MIN_US: u64 = 2_000;
static mut INT_POLL_LAST: u64 = 0;
/// RX polls that skipped the intstatus read (E1b; the heartbeat prints it).
pub static mut INT_POLL_SKIPPED: u64 = 0;
fn intstatus_due() -> bool {
    let now = ticks();
    let frq: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq) };
    let gap = INT_POLL_MIN_US * (frq / 1_000_000).max(1);
    if now.wrapping_sub(unsafe { INT_POLL_LAST }) >= gap {
        unsafe { INT_POLL_LAST = now };
        true
    } else {
        unsafe { INT_POLL_SKIPPED += 1 };
        false
    }
}

fn read_sdpcm_frame_raw_inner(rx: &mut [u8], max_dry: u32) -> Option<(u8, u16, usize)> {
    // ADR 0065 step 4b-2: the bus traffic of reading one frame is `hal::sdio::Bus::read_frame` (host-tested; the
    // code el0-wifi runs). It keeps every rule this function had: the header checked by the fuzzed `hal::sdpcm_hdr`
    // (a corrupt tag / data offset is terminated in the device, COR-L6); the remainder read as ONE transfer, block
    // mode in the `wifi-bigrx` build (metal 2026-10-09: split reads stalled the SDPCM stream); a frame not read whole
    // terminated, never left half-read (metal 2026-11-04); the unread tail zeroed and the length clamped to the bytes
    // read (audit M-3 / L-15). The mailbox interrupt comes back as `HostInt` (the kernel's mailbox handler uses the
    // same bus), then the read resumes without re-polling the status it just cleared.
    // Step 4b-2b: a short-budget read (the AP loop's, `max_dry` <= RX_EL0_MAX_DRY) runs in el0-wifi over its SDHCI
    // grant; the bring-up waits (up to 1.5 s) stay here, inside the 20 ms excursion budget. When the server is
    // absent, in backoff, faulted or answers something the kernel's re-check refuses, the read is done in-kernel
    // (D5) — after a fault or a refusal, first terminating any frame the server left half-read.
    let sdb = sdio_core_base();
    let block = cfg!(feature = "wifi-bigrx");
    // Step 4d: a longer wait (the control path's 800 ms) also reads through el0-wifi: one poll per call, the kernel
    // delays between them.
    let el0h = if !unsafe { RADIO_OFF } { el0() } else { None };
    // ADR 0067 E1: the vectored read serves it when it can (up to RXV_BATCH frames per EL0 round trip)
    #[cfg(feature = "wifi-vec-rx")]
    if let Some(h) = el0h {
        if let Some(r) = rxv_next(h, sdb, max_dry, block, rx) {
            sync_diag();
            return r;
        }
        rxv_reset(); // the server could not: nothing of a batch is left; the single-frame path below serves
    }
    // ADR 0067 E1b step 2: the SDIO-core intstatus (7 CMD52: the backplane window + 4 byte reads) only finds mailbox
    // events — frames are found by the F2 read itself. Metal (am28B, 97 Mbps download): ~9 000 dry polls a second,
    // each paying that intstatus read for nothing. Read it when at least INT_POLL_MIN_US passed since the last read
    // (and always after a mailbox interrupt, below): idle polls (~260 ms apart) are unchanged; under load the mailbox
    // is still seen within 2 ms.
    let mut skip = !intstatus_due();
    let mut el0_blk = None;
    let r = loop {
        let r = match el0h.map(|h| el0_rx_chunked(h, sdb, max_dry, skip, block, rx)) {
            Some(Some((r, blk))) => {
                el0_blk = Some(blk);
                r
            }
            // The server could not serve it (absent, backoff, fault, refused reply): read in-kernel. No terminate
            // here — metal k4d: a precautionary rxfail after a fault with no frame in flight killed good frames
            // (rx_terminated=22, control replies lost); a frame really left half-read shows up as a bad header on
            // this read and is terminated by that path.
            Some(None) => bus().read_frame(sdb, rx, max_dry, skip, block, None, &mut || delay(1_000)),
            None => bus().read_frame(sdb, rx, max_dry, skip, block, None, &mut || delay(1_000)),
        };
        if r != hal::sdio::RxRead::HostInt {
            break r;
        }
        hostmail(sdb);
        skip = true;
    };
    sync_diag(); // the per-command failure diagnostics, as the per-call wrappers kept them
    let rxfail_diag = |drained: bool| unsafe {
        AP_DIAG[6] += 1;
        if !drained {
            AP_DIAG[7] += 1;
        }
    };
    match r {
        hal::sdio::RxRead::Dry | hal::sdio::RxRead::HostInt => None,
        hal::sdio::RxRead::BadHdr { drained } => {
            unsafe { AP_DIAG[15] += 1 };
            rxfail_diag(drained);
            None
        }
        hal::sdio::RxRead::Short { why, hw_len, chan, drained } => {
            unsafe {
                if why == 9 && cfg!(feature = "wifi-bigrx") {
                    AP_DIAG[12] = el0_blk.unwrap_or(bus().blk_diag);
                }
                AP_DIAG[why as usize] += 1;
                AP_DIAG[11] = (hw_len as u32) | ((chan as u32) << 16);
            }
            rxfail_diag(drained);
            None
        }
        hal::sdio::RxRead::Frame { hdr, len, block } => {
            unsafe {
                if block {
                    AP_DIAG[2] += 1;
                }
                if RX_DIAG.3 != 0 && hdr.seq != (RX_DIAG.0 as u8).wrapping_add(1) {
                    RX_DIAG.1 += 1; // firmware RX sequence gap (a frame we never read)
                }
                RX_DIAG.0 = hdr.seq as u32;
                RX_DIAG.3 = 1;
            }
            apply_window(hdr.w1);
            Some((hdr.chan, len, hdr.doff))
        }
    }
}

/// P10-D: enable events, bring the STA interface UP, start an escan, and collect the APs
/// the firmware reports via WLC_E_ESCAN_RESULT (channel-1) events. Returns the AP count.
pub fn wifi_scan(aps: &mut [ApInfo]) -> usize {
    let (sv_ok, ev_ok, up_ok, infra_ok) = preinit_up();
    scan_after_up(aps, sv_ok, ev_ok, up_ok, infra_ok)
}

/// Preinit + bring-up (the firmware's MAC, regulatory, event mask, WLC_UP, chanspec list) — the part of
/// [`wifi_scan`] a firmware reload re-runs without the channel scan. Returns (scan_ver ok, event_msgs ok, up, infra).
fn preinit_up() -> (bool, bool, bool, bool) {
    // 0. Query the firmware's supported scan-params version (informs v1 vs v2). Capture
    //    the GET status: -23 (BCME_UNSUPPORTED) => firmware is v1; success => v2.
    let mut sv = [0u8; 8];
    let mut req = [0u8; 32];
    let rn = iovar_buf(b"scan_ver", &[], &mut req);
    let (sv_ok, sv_status) = bcdc_dcmd(WLC_GET_VAR, 0, &req[..rn], &mut sv);
    let scan_ver = if sv_ok { u32::from_le_bytes([sv[0], sv[1], sv[2], sv[3]]) } else { sv_status };
    unsafe { SCAN_VER_DIAG = (sv_ok, scan_ver) };
    // === PREINIT (mirror brcmf_c_preinit_dcmds, common.c) ===
    // P1. Establish the MAC — the ROOT of the escan NOTUP. GET the OTP cur_etheraddr; if
    //     it's invalid (all-zero, or multicast = odd first octet), the primary bsscfg can
    //     never enable (it needs a valid unicast source address), and escan returns NOTUP
    //     even though the radio is up. HEQK's NVRAM has no macaddr and the CM5 WiFi OTP MAC
    //     is unprogrammed -> zero. FIX (brcmf does the same via eth_random_addr): SET a
    //     valid locally-administered unicast MAC (02:..) while DOWN, before WLC_UP.
    let mut otp_mac = [0u8; 6];
    let _ = bcdc_iovar_get(b"cur_etheraddr", &mut otp_mac);
    let mac_valid = (otp_mac[0] & 1) == 0 && otp_mac.iter().any(|&b| b != 0);
    let mut mac = otp_mac;
    // A per-device MAC from the kernel (derived from the device secret) always wins: the NVRAM carries only a
    // generic placeholder (the same on every unit) and the OTP MAC is unprogrammed on the CM5.
    if let Some(dm) = unsafe { DEVICE_MAC } {
        mac = dm;
        let mut iobmac = [0u8; 32];
        let nmac = iovar_buf(b"cur_etheraddr", &mac, &mut iobmac);
        if !bcdc_iovar_set(&iobmac[..nmac]) {
            let _ = bcdc_iovar_set(&iobmac[..nmac]); // one retry (a discarded reply, not a refusal)
        }
    } else if !mac_valid {
        // Fixed LAA unicast MAC (02 = locally administered, bit0 clear = unicast). Stable
        // across boots so the device keeps one identity; derived tail keeps it distinctive.
        mac = [0x02, 0x43, 0x45, 0x48, 0x51, 0x4b]; // 02:43:45:48:51:4b ("CEHQK")
        let mut iobmac = [0u8; 32];
        let nmac = iovar_buf(b"cur_etheraddr", &mac, &mut iobmac);
        let _ = bcdc_iovar_set(&iobmac[..nmac]);
    }
    unsafe { MAC_DIAG = (otp_mac, mac, mac_valid) };
    // P1.5. REGULATORY — THE escan-NOTUP gate (clmload + country), done once while DOWN. The country in force: RO at
    // first boot, the signed one after `set_country_down` (so a firmware reload re-applies it, never the default).
    wifi_regulatory(&country_in_force(), 0);
    // P2. event_msgs: GET the firmware's current mask, OR IN the escan-result + set-ssid
    //     bits (preserving BRCMF_E_IF etc. the fw already enabled), then SET it back.
    let mut mask = [0u8; 16];
    let _ = bcdc_iovar_get(b"event_msgs", &mut mask);
    mask[0] |= 0x01; // WLC_E_SET_SSID (0)
    mask[69 / 8] |= 1 << (69 % 8); // WLC_E_ESCAN_RESULT (69) -> mask[8] |= 0x20
    let mut iob = [0u8; 64];
    let n = iovar_buf(b"event_msgs", &mask, &mut iob);
    let ev_ok = bcdc_iovar_set(&iob[..n]);
    // P2b. txbf=1 — transmit beamforming ON, exactly as brcmf_c_preinit_dcmds does on this chip while
    //      DOWN (Linux driver-load trace 2026-11-05: "name=txbf, len=4  01 00 00 00"). heqk never set it.
    let _ = iovar_set_u32(b"txbf", 1);
    // P3. scan dwell tuning — longer than brcmf's 40ms default so we actually hear beacons
    //     (~100ms apart) from weaker APs; 40ms only caught the strongest few.
    let _ = wlc_set_int(WLC_SET_SCAN_CHANNEL_TIME, 120);
    let _ = wlc_set_int(WLC_SET_SCAN_UNASSOC_TIME, 120);

    // === BRING-UP (mirror brcmf_config_dongle, cfg80211.c:7968) — EXACT ORDER ===
    // B1. WLC_UP FIRST (value 1 via cmd_int_set — not an empty payload as HEQK had it).
    let up_ok = wlc_set_int(WLC_UP, 1);
    // B2. PM off (keep radio awake), roam off.
    let _ = wlc_set_int(WLC_SET_PM, 0);
    let mut iobr = [0u8; 32];
    let nr = iovar_buf(b"roam_off", &1u32.to_le_bytes(), &mut iobr);
    let _ = bcdc_iovar_set(&iobr[..nr]);
    // B3. THEN infra=1 (AFTER up, per brcmf — doing it before up left the radio not-up).
    let infra_ok = wlc_set_int(WLC_SET_INFRA, 1);
    // B4. fakefrag (optional).
    let _ = wlc_set_int(WLC_SET_FAKEFRAG, 1);
    // B5. mpc=0 — CRITICAL: preinit set mpc=1, which lets the firmware POWER DOWN THE RADIO
    //     when idle. Then the always-on MAC domain still answers ioctls (GET_BSSID) but the
    //     scan engine (needs the radio clocked) returns NOTUP. mpc=0 keeps the radio up.
    let mut iobm = [0u8; 32];
    let nm = iovar_buf(b"mpc", &0u32.to_le_bytes(), &mut iobm);
    let _ = bcdc_iovar_set(&iobm[..nm]);
    delay(80_000); // let the radio power up

    // === VERIFY the RADIO is really up === GET_BSSID(23) answers from the always-on domain
    // even when the radio is down, so it's not sufficient. GET_PHY_NOISE(135) is brcmf's
    // real radio-up probe: -4 => radio NOT powered (scan will NOTUP); a value => radio UP.
    // Re-assert HT first — the firmware may have let it drop, un-clocking the radio.
    ensure_ht_avail();
    let mut bssid = [0u8; 6];
    let (bssid_ok, up_status) = bcdc_dcmd(WLC_GET_BSSID, 0, &[], &mut bssid);
    let mut noise = [0u8; 4];
    let (_pn_ok, pn_status) = bcdc_dcmd(WLC_GET_PHY_NOISE, 0, &[], &mut noise);
    // GET chanspecs (now, AFTER bring-up) — brcmf_chanspec_list { count le32; list[] }.
    // count > 0 proves the band is enabled (the regulatory fix worked). Big buffer so the
    // firmware can return the list; we only read the count at offset 0.
    // 1536-B reply buffer = brcmfmac BRCMF_DCMD_MEDLEN (brcmf_construct_chaninfo): with 256 B the
    // firmware refused the full regdomain list and heqk read count 0 (metal 2026-11-05).
    let chan_count = refresh_allowed_chanspecs();
    unsafe {
        UP_CHECK_DIAG = (up_ok, bssid_ok, up_status);
        PHY_NOISE_DIAG = pn_status;
        REG_DIAG.4 = chan_count;
    }
    (sv_ok, ev_ok, up_ok, infra_ok)
}

/// The longest a scan at start may take. A cut in software, not a watchdog: too short a value costs a shorter list.
const SCAN_LIMIT_S: u64 = 60;

fn scan_after_up(aps: &mut [ApInfo], sv_ok: bool, ev_ok: bool, up_ok: bool, infra_ok: bool) -> usize {
    // 4. escan. scan_ver=-23(UNSUPPORTED) => firmware is v1. The v1 escan initially returns
    //    BCME_NOTUP(-4) because the STA finishes coming up asynchronously after WLC_UP's ACK,
    //    so RETRY until it's accepted (status 0) or a non-NOTUP error. (If the fw ever reports
    //    scan_ver supported, use v2 instead.)
    let use_v2 = sv_ok; // scan_ver present => v2 firmware
    let mut p = [0u8; 80];
    let mut iob3 = [0u8; 112];
    let plen = build_escan_params(&mut p, use_v2);
    let n3 = iovar_buf(b"escan", &p[..plen], &mut iob3);
    let ver_used = if use_v2 { 2u32 } else { 1u32 };
    let mut scan_ok = false;
    let mut scan_status = 0u32;
    for _ in 0..20 {
        let (ok, st) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &iob3[..n3], &mut []);
        scan_ok = ok;
        scan_status = st;
        if ok || st != 0xffff_fffc {
            break; // accepted, or a non-NOTUP error (stop retrying)
        }
        delay(60_000); // ~interface still coming up — wait and retry
    }
    unsafe { ESCAN_STATUS_V1V2 = (scan_status, ver_used) };
    // 5. read WLC_E_ESCAN_RESULT event frames (channel 1), parse each BSS. The scan spans
    //    several seconds across all channels, so tolerate inter-channel gaps (dry reads)
    //    rather than stopping at the first — else we only catch the first channel's APs.
    let mut rx = [0u8; DL_CHUNK + 64];
    let mut naps = 0usize;
    let mut frames = 0u32;
    // A passive all-channel scan takes several seconds with ~100-500ms per-channel dwell,
    // so the inter-channel gaps are long. Terminate on the ESCAN SUCCESS event (below); the
    // dry-read tolerance is generous so gaps between channels don't cut the scan short.
    // The dry-read tolerance counts reads and not time: a radio that took the scan and then says nothing would hold the
    // start for about ten minutes. So the whole scan also has a time limit; what was heard until then is used.
    let mut dry = 0u32;
    let (t0, limit) = (now_secs(), SCAN_LIMIT_S);
    for _ in 0..12000 {
        if now_secs().saturating_sub(t0) >= limit {
            crate::_print(format_args!(" [WIFI] the scan did not end within {} s: {} networks heard, going on\n", limit, naps));
            break;
        }
        let (channel, hw_len, doffset) = match read_sdpcm_frame(&mut rx) {
            Some(v) => {
                dry = 0;
                v
            }
            None => {
                dry += 1;
                if dry > 400 {
                    break; // sustained silence (well past any inter-channel gap) — done
                }
                continue;
            }
        };
        frames += 1;
        if channel != 1 {
            continue; // want the EVENT channel
        }
        // event frame: after SDPCM(doffset) -> BDC hdr(4) + bdc_doff*4 pad + brcmf_event(72).
        let bdc = doffset;
        if bdc + 4 > rx.len() {
            continue;
        }
        let bdc_doff = rx[bdc + 3] as usize;
        let ev = bdc + 4 + bdc_doff * 4; // start of brcmf_event
        if ev + 72 > (hw_len as usize) || ev + 72 > rx.len() {
            continue;
        }
        // event_type @ ev+28 (BE32), status @ ev+32 (BE32).
        let event_type = u32::from_be_bytes([rx[ev + 28], rx[ev + 29], rx[ev + 30], rx[ev + 31]]);
        let status = u32::from_be_bytes([rx[ev + 32], rx[ev + 33], rx[ev + 34], rx[ev + 35]]);
        if event_type != WLC_E_ESCAN_RESULT {
            continue;
        }
        if status == 0 {
            break; // SUCCESS = scan complete
        }
        #[cfg(feature = "ridtap")]
        crate::ridtap::escan(&rx, ev, status, hw_len as usize);
        if status != 8 {
            continue; // want PARTIAL (8) = one BSS follows
        }
        // escan_result @ ev+72; bss_info @ er+12.
        let bi = ev + 72 + 12;
        // AUDIT M-3: bound by the RECEIVED length, not by the buffer length —
        // rx is reused across poll iterations, so rx.len() would admit stale bytes
        // from a previous frame into BSSID/SSID/RSSI. hw_len is already clamped to
        // bytes actually transferred by read_sdpcm_frame.
        if bi + 80 > (hw_len as usize) || bi + 80 > rx.len() {
            continue;
        }
        let mut bssid = [0u8; 6];
        bssid.copy_from_slice(&rx[bi + 8..bi + 14]);
        // DE-DUP: the firmware can report the same BSS on multiple channels/events.
        if aps[..naps].iter().any(|a| a.bssid == bssid) {
            continue;
        }
        if naps < aps.len() {
            let mut ap = ApInfo::new();
            ap.bssid = bssid;
            let slen = rx[bi + 18].min(32);
            ap.ssid_len = slen;
            ap.ssid[..slen as usize].copy_from_slice(&rx[bi + 19..bi + 19 + slen as usize]);
            let chanspec = u16::from_le_bytes([rx[bi + 72], rx[bi + 73]]);
            ap.channel = (chanspec & 0xff) as u8;
            ap.chanspec = chanspec;
            ap.rssi = i16::from_le_bytes([rx[bi + 78], rx[bi + 79]]);
            aps[naps] = ap;
            naps += 1;
        }
    }
    unsafe {
        SCAN_DIAG = [
            ev_ok as u32, infra_ok as u32, up_ok as u32, scan_ok as u32,
            frames, naps as u32, scan_status, ver_used,
        ];
    }
    naps
}

// ===========================================================================
// P10-E — STA-mode WPA2-PSK ASSOCIATION (firmware-offloaded supplicant).
//
// CYW43455 is a FullMAC part: the firmware runs PBKDF2 + the 802.11 association
// + the WPA2 4-way handshake + CCMP in-chip, so heqk needs NO WPA crypto. We
// only drive the standard wl-tool SET sequence through the proven `bcdc_dcmd`
// control path, then collect the async WLC_E_* events off SDPCM channel 1 with
// the same `read_sdpcm_frame` + brcmf_event parse the scan uses. Success = a
// WLC_E_LINK event with the LINK flag set (link up ⇒ keys installed).
// ===========================================================================

// WLC ioctl ids used by association (WLC_UP/WLC_SET_INFRA already defined above).
const WLC_DOWN: u32 = 3;
const WLC_SET_AUTH: u32 = 22; // 0 = Open System (WPA2-PSK does the security in the 4-way HS)
const WLC_SET_SSID: u32 = 26; // join: payload = wlc_ssid_t
const WLC_DISASSOC: u32 = 52;
const WLC_SET_WSEC: u32 = 134; // wsec bitmask
const WLC_SET_WPA_AUTH: u32 = 165;
const WLC_SET_WSEC_PMK: u32 = 268; // payload = wsec_pmk_t
const WLC_SET_PM_: u32 = 86; // power-mgmt (0 = CAM/awake through the handshake)
const WLC_SET_CHANNEL: u32 = 30; // legacy channel set (u32 channel number) — for AP mode
const WLC_SET_AP: u32 = 118; // 1 = this bsscfg is an AP
const WLC_SCB_AUTHORIZE: u32 = 121; // open a station's 802.1X port after the host 4-way (payload=ea)
const WLC_GET_AP: u32 = 117;

// AP-mode client-indication events (host = the WPA2 authenticator).
const WLC_E_AUTH_IND: u32 = 4;
const WLC_E_ASSOC_IND: u32 = 8;
const WLC_E_REASSOC_IND: u32 = 10;
/// G64 (Infineon case 13): the firmware finished its OWN channel switch (a radar hit on a DFS channel; the firmware
/// picks the new channel and runs the CSA itself). The host follows it, never restarts on top of it.
const WLC_E_CSA_COMPLETE_IND: u32 = 80;
/// Event-80 arrivals since boot (diagnostics; `[P11-DFS]` lines carry them).
static CSA_EVENTS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// G64: firmware CSA-complete events (event 80) seen since boot.
pub fn csa_events() -> u32 {
    CSA_EVENTS.load(core::sync::atomic::Ordering::Relaxed)
}

const AES_ENABLED: u32 = 0x0004; // wsec bit: CCMP/AES
const WLC_SET_BCNPRD: u32 = 76;
const WLC_SET_DTIMPRD: u32 = 78;

/// Set a u32 iovar (brcmf_fil_iovar_int_set).
fn iovar_set_u32(name: &[u8], v: u32) -> bool {
    iovar_set_u32_st(name, v).0
}
/// (accepted, BCDC status: a negative BCME code when refused)
fn iovar_set_u32_st(name: &[u8], v: u32) -> (bool, i32) {
    let mut b = [0u8; 48];
    let n = iovar_buf(name, &v.to_le_bytes(), &mut b);
    let (ok, st) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &b[..n], &mut []);
    (ok, st as i32)
}

/// The per-BSS security SETs (brcmf_configure_wpaie order: wsec, mfp, wpa_auth), each result + BCME code recorded.
fn ap_set_sec(out: &mut ApResult, wsec: u32, mfp: u32, wpa_auth: u32) {
    (out.wsec_ok, out.sec_bcme[0]) = iovar_set_u32_st(b"wsec", wsec);
    (out.mfp_ok, out.sec_bcme[1]) = iovar_set_u32_st(b"mfp", mfp);
    (out.wpa_auth_ok, out.sec_bcme[2]) = iovar_set_u32_st(b"wpa_auth", wpa_auth);
}
const WPA2_AUTH_PSK: u32 = 0x0080; // wpa_auth: WPA2-PSK
const WSEC_PASSPHRASE: u16 = 0x0001; // wsec_pmk flag: `key` holds an ASCII passphrase (fw PBKDF2s)

// Association event ids (BE32 event_type in the brcmf_event header, ev+28).
const WLC_E_SET_SSID: u32 = 0;
const WLC_E_AUTH: u32 = 3;
const WLC_E_DEAUTH: u32 = 5;
const WLC_E_DEAUTH_IND: u32 = 6;
const WLC_E_ASSOC: u32 = 7;
const WLC_E_DISASSOC: u32 = 11;
const WLC_E_DISASSOC_IND: u32 = 12;
const WLC_E_LINK: u32 = 16;
const WLC_E_PSK_SUP: u32 = 46;
const WLC_EVENT_MSG_LINK: u16 = 0x01; // brcmf_event_msg.flags: link is UP
const WLC_SUP_KEYED: u32 = 6; // WLC_E_PSK_SUP status: 4-way handshake complete

/// The outcome + diagnostic trail of one association attempt. The trail is the
/// heart of the "validate + fix on metal" loop: every WLC_E_* the firmware emits
/// during the join is recorded (type, status, flags) so a failing handshake shows
/// exactly which stage it reached.
pub struct JoinResult {
    pub steps_ok: u16, // bit0 event_msgs,1 infra,2 auth,3 wsec,4 wpa_auth,5 sup_wpa,6 pmk,7 up
    pub pmk_status: u32, // bcdc status of WLC_SET_WSEC_PMK (0xfffffffc = NOTUP)
    pub sup_wpa_status: u32, // bcdc status of the bsscfg:sup_wpa SET
    pub set_ssid_ok: bool,
    pub set_ssid_status: u32,
    pub link_up: bool,
    pub psk_keyed: bool,
    pub deauth_seen: bool, // a WLC_E_DEAUTH/DISASSOC after link — keying failed / kicked
    pub events_seen: u32,
    pub last_event: u32,
    pub last_status: u32,
    pub trail: [(u32, u32, u16); 24],
    pub trail_len: usize,
    // WiFi DATA-path proof captured DURING association: the AP starts the WPA2 4-way
    // handshake by sending EAPOL-Key M1 (ethertype 0x888E) over SDPCM channel 2. Catching
    // it proves the data path AND gives the supplicant its first input (ANonce).
    pub data_frames: u32, // any channel-2 (data) frame seen during the join
    pub eapol_seen: bool, // an EAPOL (0x888E) frame arrived
    pub eapol_len: usize, // bytes captured of the first EAPOL frame
    pub eapol: [u8; 128], // first EAPOL frame head (EAPOL hdr + key descriptor + ANonce…)
    pub wpaie_set_ok: bool, // the RSN IE was pinned via the "wpaie" iovar
    pub wpaie_get: [u8; 40], // the RSN IE read back from the firmware (for match diagnosis)
    pub wpaie_get_len: usize,
}

impl JoinResult {
    pub fn new() -> Self {
        JoinResult {
            steps_ok: 0,
            pmk_status: 0,
            sup_wpa_status: 0,
            set_ssid_ok: false,
            set_ssid_status: 0,
            link_up: false,
            psk_keyed: false,
            deauth_seen: false,
            events_seen: 0,
            last_event: 0xffff_ffff,
            last_status: 0,
            trail: [(0, 0, 0); 24],
            trail_len: 0,
            data_frames: 0,
            eapol_seen: false,
            eapol_len: 0,
            eapol: [0; 128],
            wpaie_set_ok: false,
            wpaie_get: [0; 40],
            wpaie_get_len: 0,
        }
    }
}

/// Dump the firmware's "cap" capability string (space-separated tokens). brcmfmac reads
/// this to detect features — crucially "sup"/"fwsup"/"idsup" (in-firmware WPA supplicant)
/// and "sae". Its presence tells us whether the CHIP runs the 4-way handshake (set the PMK)
/// or the HOST must (drive EAPOL). Returns the byte length written to `out`.
pub fn fw_cap(out: &mut [u8]) -> usize {
    let _ = wake_chip();
    let _ = ensure_ht_avail();
    for b in out.iter_mut() {
        *b = 0;
    }
    if bcdc_iovar_get(b"cap", out) {
        // length = up to the first NUL
        out.iter().position(|&c| c == 0).unwrap_or(out.len())
    } else {
        0
    }
}

// ===========================================================================
// P11 — AP MODE (heqk as the WiFi authenticator). Increment M-AP0: drive the
// FullMAC firmware into AP mode and start beaconing. The firmware makes beacons,
// probe-responses, and 802.11 auth/assoc-responses itself; the host only sets
// AP config here (and later runs the WPA2 authenticator + per-station keys).
// cap string starts "ap sta ..." so the blob supports AP.
// ===========================================================================

pub struct ApResult {
    pub cap_has_ap: bool,   // "ap" token present in the firmware cap string
    pub down_ok: bool,
    pub apsta_ok: bool,     // "apsta"=0 (pure AP) accepted
    pub set_ap_ok: bool,    // WLC_SET_AP=1 accepted
    pub infra_ok: bool,
    pub chan_ok: bool,      // channel set (chanspec, or the 20-MHz fallback)
    pub chanspec_ok: bool,  // the "chanspec" iovar (channel + WIDTH) accepted
    pub chan_fallback20: bool, // chanspec refused -> legacy WLC_SET_CHANNEL (20 MHz) used
    pub wsec_ok: bool,
    pub wpa_auth_ok: bool,
    pub mfp_ok: bool,
    /// BCDC status (negative BCME code) of the last wsec / mfp / wpa_auth SET; 0 = accepted
    pub sec_bcme: [i32; 3],
    /// the "bss" disable before the per-BSS security was accepted (a live bounce: WLC_UP re-enables the old BSS)
    pub bss_down_ok: bool,
    /// the security SETs were refused once and repeated with the radio DOWN
    pub sec_retry: bool,
    pub up_ok: bool,
    pub ssid_ok: bool,      // WLC_SET_SSID (starts the BSS beaconing)
    pub get_ap: u32,        // WLC_GET_AP readback (1 = AP mode active)
    pub get_ap_ok: bool,
    pub bssid: [u8; 6],     // our AP BSSID (= heqk MAC): the scan's established MAC, never zero
    pub mac_set_ok: bool,   // the cur_etheraddr re-assert while DOWN was accepted
    pub ev_ok: bool,        // the event_msgs SET (ASSOC/DEAUTH indications) was accepted
    pub bssid_verified: bool, // WLC_GET_BSSID after UP+SSID == bssid (fw may read 0: informative)
    pub bssid_readback: [u8; 6],
    pub gtk_set: bool,      // the group key was installed once at AP start (ap_install_gtk)
    /// Parity G10: "ap_isolate"=1 accepted — the firmware no longer bridges station-to-station frames
    /// itself (they would bypass heqk's IDS + device policy). Metal confirms whether it is honoured.
    pub isolate_ok: bool,
}

impl ApResult {
    pub fn new() -> Self {
        ApResult {
            cap_has_ap: false, down_ok: false, apsta_ok: false, set_ap_ok: false, infra_ok: false,
            chan_ok: false, chanspec_ok: false, chan_fallback20: false, wsec_ok: false, wpa_auth_ok: false, mfp_ok: false, sec_bcme: [0; 3], bss_down_ok: false, sec_retry: false, up_ok: false, ssid_ok: false,
            get_ap: 0, get_ap_ok: false, bssid: [0; 6], mac_set_ok: false, ev_ok: false,
            bssid_verified: false, bssid_readback: [0; 6], gtk_set: false, isolate_ok: false,
        }
    }
    /// The BSS is up AND the two things a client join silently depends on are in place:
    /// a non-zero BSSID we source frames from, and the assoc/deauth event indications.
    /// ... and the firmware took the BSS security the host keys for (a refused wpa_auth / mfp leaves the radio in the
    /// previous mode while the host authenticator runs the new one: metal 2026-11-12, live WPA2 <-> WPA3 change).
    pub fn serve_ready(&self) -> bool {
        self.get_ap == 1 && self.ssid_ok && self.bssid != [0u8; 6] && self.ev_ok && self.sec_ok()
    }
    /// wsec + wpa_auth accepted (+ mfp on WPA3 builds, where the mode needs it).
    pub fn sec_ok(&self) -> bool {
        self.wsec_ok && self.wpa_auth_ok && (self.mfp_ok || !cfg!(feature = "wpa3"))
    }
}

/// The fail-closed AP identity when neither the scan's established MAC nor the live GET
/// yields one (the same LAA the STA path sets when the OTP MAC is unprogrammed).
const AP_FALLBACK_LAA: [u8; 6] = [0x02, 0x43, 0x45, 0x48, 0x51, 0x4b];

/// d11ac chanspec for the AP. 2.4 GHz (ch <= 14): 20 MHz. 5 GHz UNII-1 (36/40/44/48):
/// 80 MHz around centre 42 with the control sideband encoding the primary's position
/// (LL/LU/UL/UU = ch 36/40/44/48) — the CYW43455 is 1x1 802.11ac and holds VHT80 there
/// (hostapd on the same silicon: ch40/[HT40-]/seg0-42). Other 5 GHz channels fall back
/// to 20 MHz (DFS channels do not work on this firmware/CLM).
/// Encoding: chan | BW (0x1000=20, 0x1800=40, 0x2000=80) | sideband<<8 | band
/// (0x0000=2G, 0xc000=5G).
pub fn ap_chanspec(channel: u32) -> u16 {
    if channel <= 14 {
        return (channel as u16 & 0xff) | 0x1000;
    }
    if (36..=48).contains(&channel) && channel % 4 == 0 {
        let sb: u16 = ((channel - 36) / 4) as u16; // 36→0 LL, 40→1 LU, 44→2 UL, 48→3 UU
        return 42 | 0x2000 | (sb << 8) | 0xc000;
    }
    (channel as u16 & 0xff) | 0x1000 | 0xc000
}

/// The PRIMARY (control) channel and the width (MHz) of a d11ac chanspec (inverse of `ap_chanspec`): for
/// 40 / 80 MHz the chanspec carries the CENTRE channel and the control sideband.
pub fn chanspec_primary(cs: u16) -> (u8, u16) {
    let centre = (cs & 0xff) as u8;
    let sb = ((cs >> 8) & 0x7) as u8;
    match cs & 0x3800 {
        0x2000 => (centre.wrapping_sub(6).wrapping_add(4 * (sb & 3)), 80),
        0x1800 => (centre.wrapping_sub(2).wrapping_add(4 * (sb & 1)), 40),
        _ => (centre, 20),
    }
}

/// M-AP0: put the firmware into AP mode on `channel` with `ssid`, then start beaconing.
/// `open` = no security (M-AP0/M-AP1); WPA2 authenticator (M-AP2) pins the RSN IE + keys.
/// A valid unicast MAC must already be set (a prior scan/`wifi_scan` establishes cur_etheraddr).
#[cfg(feature = "wpa3probe")]
static mut PROBE_PSK: ([u8; 64], u8) = ([0; 64], 0);
/// WPA3 probe: the passphrase handed to the firmware's in-firmware SAE (`sae_password`).
#[cfg(feature = "wpa3probe")]
pub fn probe_set_psk(p: &[u8]) {
    let n = p.len().min(64);
    let st = unsafe { &mut *core::ptr::addr_of_mut!(PROBE_PSK) };
    st.0[..n].copy_from_slice(&p[..n]);
    st.1 = n as u8;
}
#[cfg(feature = "wpa3probe")]
static mut PROBE_EVENTS: u32 = 0;

/// WIFI.TXT `max_clients`: the associated-station cap applied at the next `ap_start` (0 = the firmware's default).
static mut AP_MAXASSOC: u32 = 0;
/// The firmware's own `maxassoc`, read before the first cap is set (0 = never read).
static mut AP_MAXASSOC_FW: u32 = 0;
pub fn ap_set_max_clients(n: u32) {
    unsafe { AP_MAXASSOC = n };
}

/// Dry wait for `ap_start`'s backlog drain: 1.5 s on a boot's first bring-up, then
/// `AP_DRAIN_DRY_MS_LATER` for every later bring-up (heal reload, live apply).
static mut AP_DRAIN_DRY_MS: u32 = 1500;
const AP_DRAIN_DRY_MS_LATER: u32 = 100;

pub fn ap_start(ssid: &[u8], channel: u32, chanspec: u16, open: bool, out: &mut ApResult) {
    let (to0, ot0, k0, ks0, e0) = unsafe { (CTL_TIMEOUTS, CTL_OTHER, CTL_KICKS, CTL_KICK_SAVED, CTL_EARLY) };
    unsafe { CTL_SLOWEST = (0, 0, [0; 16]) };
    ap_start_inner(ssid, channel, chanspec, open, out);
    let n = unsafe { CTL_TIMEOUTS }.wrapping_sub(to0);
    let (sl, sc, sn) = unsafe { CTL_SLOWEST };
    fn name(b: &[u8; 16]) -> &str {
        core::str::from_utf8(b).unwrap_or("?").trim_end_matches('\0')
    }
    let tl = unsafe { CTL_TO_LAST };
    crate::_print(format_args!(" [AP-START] slowest control reply {} ms (cmd {} \"{}\"); no reply within the budget: {}; other control frames seen: {}; no-reply kicks: {} (reply came after it: {}); reads that ended early: {}\n",
        sl, sc, name(&sn), n, unsafe { CTL_OTHER }.wrapping_sub(ot0), unsafe { CTL_KICKS }.wrapping_sub(k0), unsafe { CTL_KICK_SAVED }.wrapping_sub(ks0), unsafe { CTL_EARLY }.wrapping_sub(e0)));
    if n > 0 {
        let (er, vl, df, gr, gc) = unsafe { CTL_OTHER_LAST };
        let (pid, pc, pn, pok) = unsafe { CTL_PREV_AT_OTHER };
        crate::_print(format_args!("   [AP-START] last request with no reply: cmd {} \"{}\" | last other control frame: expected id {} frame len {} data offset {} carried id {} cmd {} | the request before: id {} cmd {} \"{}\" {}\n",
            tl.0, name(&tl.1), er, vl, df, gr, gc, pid, pc, name(&pn), ["got NO reply", "got its reply", "its write FAILED"][pok.min(2) as usize]));
    }
}

fn ap_start_inner(ssid: &[u8], channel: u32, chanspec: u16, open: bool, out: &mut ApResult) {
    let _ = wake_chip();
    drain_firmware_mailbox();
    let _ = ensure_ht_avail();

    // Does the blob advertise AP at all?
    let mut cap = [0u8; 512];
    let cl = fw_cap(&mut cap);
    out.cap_has_ap = has_token(&cap[..cl], b"ap");
    // Phase 6 planning evidence (WPA3-SAE / PMF): the firmware's full feature string, once per AP bring-up.
    crate::_print(format_args!(" [WIFI-CAP] sae={} sae_ext={} mfp={} fwsup={} idsup={} | {}\n",
        has_token(&cap[..cl], b"sae"), has_token(&cap[..cl], b"sae_ext"), has_token(&cap[..cl], b"mfp"),
        has_token(&cap[..cl], b"fwsup"), has_token(&cap[..cl], b"idsup"),
        core::str::from_utf8(&cap[..cl.min(480)]).unwrap_or("?")));

    // The AP MAC = the src of every AP-served frame (M1, ARP reply, DHCP OFFER/ACK).
    // Take it from the scan phase's ESTABLISHED MAC (`MAC_DIAG.1`: the OTP MAC, or the
    // LAA fallback it SET) — NOT a fresh cur_etheraddr GET. Metal 2026-09-11: the scan
    // read OTP=<board MAC> fine, yet this GET a few seconds later returned ZERO
    // → bssid 00:00:00:00:00:00 → the AP served zero-sourced frames and the phone
    // could never key/lease. That intermittent GET is the "AP sometimes doesn't
    // work on a boot" flake (gap #2). The live GET is only a fallback.
    // Drain any ch1/ch2 backlog the chip queued while the host was busy elsewhere (the
    // multi-second wired-uplink phase runs between the scan and this): bcdc_dcmd hunts its
    // control reply through at most 40 frames / 0.8 s and otherwise returns (false, untouched
    // reply) — which is how the MAC GET came back zero. One dry read costs ~1.5 s, so stop
    // at the first dry read.
    // Only the FIRST bring-up of a boot pays the full 1.5 s dry wait: that is the case the
    // backlog comes from (the multi-second uplink phase). A heal reload or live apply arrives
    // on a fresh or continuously drained mailbox, where 1.5 s of silence was pure outage
    // (metal 2026-11-17: 1536 of a 1952 ms reload bring-up). 100 ms of silence still proves
    // the queue is empty; the MAC readback below keeps its own fallback.
    {
        let mut rx = [0u8; 2048];
        let dry = unsafe { AP_DRAIN_DRY_MS };
        for _ in 0..16 {
            if read_sdpcm_frame_dry(&mut rx, dry).is_none() {
                break;
            }
        }
        unsafe { AP_DRAIN_DRY_MS = AP_DRAIN_DRY_MS_LATER };
    }
    let (_otp, established, _valid) = unsafe { MAC_DIAG };
    if established != [0u8; 6] {
        out.bssid = established;
    } else {
        let _ = bcdc_iovar_get(b"cur_etheraddr", &mut out.bssid);
    }
    if out.bssid == [0u8; 6] || out.bssid[0] & 1 != 0 {
        out.bssid = AP_FALLBACK_LAA; // fail-closed: never serve zero/multicast-sourced frames
    }

    // Configure while DOWN.
    out.down_ok = wlc_set_int(WLC_DOWN, 0);
    // 802.11h + radar detection (Infineon IFX-261111-2369681, Kevin 2026-11-25): "you must explicitly set radar 1 for
    // a DFS AP ... you can set spect = 1 and radar = 1 always". The firmware runs a CAC with radar = 0 but does NOT
    // detect radar then. Set both on every AP start (5 GHz or not — harmless on 2.4 GHz per Infineon) and read back;
    // `radar_on()` is the fail-safe the DFS channel choice checks before it may use a DFS channel.
    // wlioctl: SET_SPECT_MANAGMENT 244 / GET 245, SET_RADAR 243 / GET 242 (never 107/108 = MONITOR, 37/38 = RADIO).
    {
        const WLC_GET_RADAR: u32 = 242;
        const WLC_SET_RADAR: u32 = 243;
        const WLC_SET_SPECT_MANAGMENT: u32 = 244;
        let sp_ok = wlc_set_int(WLC_SET_SPECT_MANAGMENT, 1);
        let rd_ok = wlc_set_int(WLC_SET_RADAR, 1);
        let mut o = [0u8; 4];
        let rd = if bcdc_dcmd(WLC_GET_RADAR, 0, &[0u8; 4], &mut o).0 { u32::from_le_bytes(o) } else { u32::MAX };
        unsafe { RADAR_ON = rd == 1 };
        crate::_print(format_args!(" [P11-AP] 802.11h spect=1 set ok={} read back {:?}; radar=1 set ok={} read back {} — radar detection {}\n",
            sp_ok, spect_mode(), rd_ok, if rd == u32::MAX { -1 } else { rd as i64 }, if rd == 1 { "ON" } else { "NOT confirmed: no DFS channel will be used" }));
    }
    #[cfg(feature = "guestprobe")]
    {
        let mut mb = [0u8; 4];
        let get = bcdc_iovar_get(b"mbss", &mut mb);
        let mut ib = [0u8; 32];
        let n = iovar_buf(b"mbss", &1u32.to_le_bytes(), &mut ib);
        let (ok, st) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &ib[..n], &mut []);
        crate::_print(format_args!(" [GUEST-PROBE] mbss get={} value={} | set 1: ok={} bcme {}\n", get, u32::from_le_bytes(mb), ok, st as i32));
    }

    // Assert the MAC while down so the fw's BSSID == the MAC we source every AP frame from
    // (the PTK is derived over the AA; a mismatch makes every M2 MIC fail). Recorded.
    {
        let mut mb = [0u8; 32];
        let nmb = iovar_buf(b"cur_etheraddr", &out.bssid, &mut mb);
        out.mac_set_ok = bcdc_iovar_set(&mb[..nmb]);
        if !out.mac_set_ok {
            out.mac_set_ok = bcdc_iovar_set(&mb[..nmb]); // one retry (a discarded reply, not a refusal)
        }
    }

    // Enable the AP client-indication events so the authenticator (M-AP2) sees joins. A
    // failed GET would leave the mask zero and a failed SET leaves ASSOC_IND unarmed
    // (silent "no joins") — so the SET result is recorded and gates serve_ready().
    let mut mask = [0u8; 16];
    let _ = bcdc_iovar_get(b"event_msgs", &mut mask);
    for e in [WLC_E_AUTH_IND, WLC_E_ASSOC_IND, WLC_E_REASSOC_IND, WLC_E_DISASSOC_IND, WLC_E_DEAUTH_IND, WLC_E_CSA_COMPLETE_IND] {
        mask[(e / 8) as usize] |= 1 << (e % 8);
    }
    // WPA3: the firmware's OWN deauth / disassoc of a station too (e.g. reason 6 to an association it did not see
    // authenticated) — only the SAE watch logs them (`sae_watch_event`); everything else treats them as Other
    #[cfg(feature = "wpa3")]
    for e in [WLC_E_DEAUTH, WLC_E_DISASSOC] {
        mask[(e / 8) as usize] |= 1 << (e % 8);
    }
    let mut iob = [0u8; 64];
    let nm = iovar_buf(b"event_msgs", &mask, &mut iob);
    out.ev_ok = bcdc_iovar_set(&iob[..nm]);
    if !out.ev_ok {
        out.ev_ok = bcdc_iovar_set(&iob[..nm]);
    }

    // ── EXACTLY the Linux brcmfmac AP bring-up for this chip + firmware (traced on this CM5,
    //    2026-11-05, ~/heqk-metal-logs/20261105-linux-v8-brcmfmac-AP-fil-trace.txt):
    //    mpc 0, arp_ol/arpoe/ndoe 0, BCNPRD 100, DTIMPRD 2, [DOWN], apsta 0, SET_INFRA 1, SET_AP 1,
    //    chanspec, UP, then per-BSS wme_bss_disable 0, auth 0, wsec 0x44, mfp 0, wpa_auth 0x80,
    //    SET_SSID, closednet 0. No wpaie (the firmware builds the RSN IE from wsec/wpa_auth; heqk's
    //    wpaie was refused "BCME -7 Not STA"), no PM (Linux sets neither in AP mode).
    let _ = iovar_set_u32(b"mpc", 0); // radio always on (no minimum-power-consumption sleep)
    let _ = iovar_set_u32(b"arp_ol", 0); // ARP offload off in AP mode (brcmf_configure_arp_nd_offload)
    let _ = iovar_set_u32(b"arpoe", 0);
    let _ = iovar_set_u32(b"ndoe", 0); // IPv6 ND offload off
    let _ = wlc_set_int(WLC_SET_BCNPRD, 100);
    let _ = wlc_set_int(WLC_SET_DTIMPRD, 2);
    out.apsta_ok = iovar_set_u32(b"apsta", 0);
    out.infra_ok = wlc_set_int(WLC_SET_INFRA, 1);
    out.set_ap_ok = wlc_set_int(WLC_SET_AP, 1);

    // Channel + WIDTH via the "chanspec" iovar as a 4-BYTE integer (brcmf_fil_iovar_int_set).
    // (heqk once sent the u16: refused -> silent 20-MHz WLC_SET_CHANNEL fallback; metal 2026-11-05.)
    let mut csb = [0u8; 32];
    let ncs = iovar_buf(b"chanspec", &(chanspec as u32).to_le_bytes(), &mut csb);
    out.chanspec_ok = bcdc_iovar_set(&csb[..ncs]);
    out.chan_ok = out.chanspec_ok;
    if !out.chan_ok {
        // Last resort: the legacy channel ioctl (20 MHz only) — flagged, never silent.
        out.chan_fallback20 = wlc_set_int(WLC_SET_CHANNEL, channel);
        out.chan_ok = out.chan_fallback20;
    }

    // Bring the radio up, THEN configure the BSS security (Linux order).
    out.up_ok = wlc_set_int(WLC_UP, 1);
    delay(80_000);
    let _ = ensure_ht_avail();
    // Per-BSS security. For bsscfg index 0 brcmfmac's brcmf_fil_bsscfg_* issue plain iovars.
    // wsec = AES | SES_OW_ENABLED (0x40), as brcmf_configure_wpaie sets it for an AP.
    const SES_OW_ENABLED: u32 = 0x0040;
    #[cfg(not(feature = "wpa3probe"))]
    let (wsec, wpa_auth) = if open { (0, 0) } else { (AES_ENABLED | SES_OW_ENABLED, WPA2_AUTH_PSK) };
    // WPA3 probe: SAE-only AKM (WPA3_AUTH_SAE_PSK, brcmfmac's value) — the beacon then advertises AKM 8 + MFPR.
    #[cfg(feature = "wpa3probe")]
    let (wsec, wpa_auth) = (AES_ENABLED | SES_OW_ENABLED, 0x0004_0000u32);
    #[cfg(feature = "wpa3")]
    let wpa_auth = if open { wpa_auth } else { wpa3_fw_params().0 };
    #[cfg(feature = "wpa3")]
    {
        w3().chan = channel;
    }
    #[cfg(all(not(feature = "wpa3probe"), not(feature = "wpa3")))]
    let mfp = 0;
    #[cfg(feature = "wpa3")]
    let mfp = if open { 0 } else { wpa3_fw_params().1 };
    #[cfg(feature = "wpa3probe")]
    let mfp = 2; // MFP required (WPA3)
    // A live bounce (WLC_DOWN ... WLC_UP) brings the PREVIOUS BSS back up with the radio, and the firmware then
    // refuses a wpa_auth / mfp change (metal 2026-11-12: WPA2 <-> WPA3 transition, set=false). Disable the BSS first
    // (brcmf_bss_enable_le {bsscfgidx 0, enable 0}, brcmfmac's stop_ap); SET_SSID below starts it again. At boot
    // there is no BSS yet and this is a no-op.
    {
        let mut bb = [0u8; 32];
        let mut be = [0u8; 8];
        be[0..4].copy_from_slice(&0u32.to_le_bytes());
        let n = iovar_buf(b"bss", &be, &mut bb);
        out.bss_down_ok = bcdc_iovar_set(&bb[..n]);
    }
    let _ = iovar_set_u32(b"wme_bss_disable", 0); // WMM ON (QoS — required for HT/VHT aggregation)
    let _ = iovar_set_u32(b"auth", 0); // Open System 802.11 auth; PSK is the host 4-way
    ap_set_sec(out, wsec, mfp, wpa_auth);
    if !out.sec_ok() {
        // still refused: the brcmfmac boot order sets these after UP, the firmware also takes them with the radio
        // DOWN — repeat there once, then up again. A refusal that survives this keeps serve_ready() false.
        out.sec_retry = true;
        let _ = wlc_set_int(WLC_DOWN, 0);
        ap_set_sec(out, wsec, mfp, wpa_auth);
        out.up_ok = wlc_set_int(WLC_UP, 1);
        delay(80_000);
        let _ = ensure_ht_avail();
    }
    if out.sec_bcme != [0; 3] || out.sec_retry {
        crate::_print(format_args!(" [WIFI] AP security SET: wsec {:#x} ok={} bcme {} | mfp {} ok={} bcme {} | wpa_auth {:#x} ok={} bcme {} | bss down ok={} retried with the radio down={} -> {}\n",
            wsec, out.wsec_ok, out.sec_bcme[0], mfp, out.mfp_ok, out.sec_bcme[1], wpa_auth, out.wpa_auth_ok, out.sec_bcme[2],
            out.bss_down_ok, out.sec_retry, if out.sec_ok() { "in force" } else { "REFUSED: the BSS is not serve-ready" }));
    }
    #[cfg(feature = "wpa3probe")]
    let mfp_ok = out.mfp_ok;
    #[cfg(feature = "wpa3probe")]
    {
        // in-firmware SAE (brcmf_wsec_sae_pwd_le: key_len u16 + key[128])
        let psk = unsafe { &*core::ptr::addr_of!(PROBE_PSK) };
        let mut pw = [0u8; 130];
        let pl = (psk.1 as usize).min(128);
        pw[..2].copy_from_slice(&(pl as u16).to_le_bytes());
        pw[2..2 + pl].copy_from_slice(&psk.0[..pl]);
        let mut ib = [0u8; 160];
        let n = iovar_buf(b"sae_password", &pw, &mut ib);
        let sae_pw_ok = bcdc_iovar_set(&ib[..n]);
        // every event, incl. > 127 (event_msgs_ext: ver 1, command SET_MASK 1, len, maxgetsize, mask)
        let mut em = [0u8; 4 + 32];
        em[0] = 1;
        em[1] = 1;
        em[2] = 32;
        for b in em[4..].iter_mut() {
            *b = 0xff;
        }
        let n = iovar_buf(b"event_msgs_ext", &em, &mut ib);
        let ext_ok = bcdc_iovar_set(&ib[..n]);
        let mut all = [0xffu8; 16];
        all[0] &= !(1 << 0); // keep WLC_E_SET_SSID noise out (still logged via ext if any)
        let n = iovar_buf(b"event_msgs", &all, &mut ib);
        let msgs_ok = bcdc_iovar_set(&ib[..n]);
        let mut rb = [0u8; 4];
        let wa_rb = bcdc_iovar_get(b"wpa_auth", &mut rb).then(|| u32::from_le_bytes(rb));
        crate::_print(format_args!(" [WPA3-PROBE] wpa_auth=SAE(0x40000) set={} readback={:?} | mfp=2 set={} | sae_password (in-firmware SAE) set={} | event_msgs_ext all={} event_msgs all={}\n",
            out.wpa_auth_ok, wa_rb, mfp_ok, sae_pw_ok, ext_ok, msgs_ok));
    }

    #[cfg(feature = "wpa3")]
    if !open && w3().mode != SEC_WPA2 {
        let ev3 = wpa3_events();
        wpa3_igtk_install();
        let s3 = w3();
        crate::_print(format_args!(" [WPA3] AP security {} — wpa_auth {:#x} set={} mfp {} set={} | events 188/189/190 armed={} | IGTK installed={} (algo {})\n",
            if s3.mode == SEC_WPA3 { "WPA3-SAE (PMF required)" } else { "WPA3 transition (WPA2-PSK + SAE, PMF capable)" },
            wpa3_fw_params().0, out.wpa_auth_ok, wpa3_fw_params().1, out.mfp_ok, ev3, s3.igtk_set, s3.igtk_algo));
        // REL-08: the PMKID-cache expiry hazard exists only when SAE stations are keyed (WPA3 modes); say what this
        // boot does about it (the in-RAM lifetime patch, or nothing: the FWHALT self-heal is then the only guard)
        crate::_print(format_args!(" [WPA3] PMKID-cache expiry (CYW43455 7.45.265 use-after-free, REL-08): {}\n", match pmkid_patch() {
            Some(true) if cfg!(feature = "wifi-pmkid-fix") => "expiry walk CORRECTED in chip RAM (unlink before free, timer kept; the file is unmodified)",
            Some(true) => "lifetime patched in chip RAM (entries never expire; the file is unmodified)",
            Some(false) => "PATCH FAILED (write / read-back) — the FWHALT self-heal is the guard",
            None => "not patched (feature off or another firmware) — the FWHALT self-heal is the guard",
        }));
    }
    let mut sb = [0u8; 36];
    let slen = ssid.len().min(32);
    sb[0..4].copy_from_slice(&(slen as u32).to_le_bytes());
    sb[4..4 + slen].copy_from_slice(&ssid[..slen]);
    let (sok, _st) = bcdc_dcmd(WLC_SET_SSID, BCDC_SET, &sb[..4 + slen], &mut []);
    out.ssid_ok = sok;
    let _ = iovar_set_u32(b"closednet", 0); // broadcast the SSID (Linux sets it after SET_SSID)
    // Parity G10 (V1 hostapd ap_isolate=1): stations talk to each other only THROUGH heqk (IDS + device
    // policy), never via an in-firmware bridge. Recorded so the boot log says whether the fw took it.
    out.isolate_ok = iovar_set_u32(b"ap_isolate", 1);
    #[cfg(feature = "guestprobe")]
    guest_probe();
    // client cap (WIFI.TXT max_clients): set, then read back what the firmware actually runs
    let want = unsafe { AP_MAXASSOC };
    if want == 0 && unsafe { AP_MAXASSOC_FW } > 0 {
        // a live re-start without a cap (sealed-config step 10): back to the firmware's own default
        let _ = iovar_set_u32(b"maxassoc", unsafe { AP_MAXASSOC_FW });
    }
    if want > 0 {
        if unsafe { AP_MAXASSOC_FW } == 0 {
            let mut fb = [0u8; 4];
            if bcdc_iovar_get(b"maxassoc", &mut fb) {
                unsafe { AP_MAXASSOC_FW = u32::from_le_bytes(fb) };
            }
        }
        let set = iovar_set_u32(b"maxassoc", want);
        let mut mb = [0u8; 4];
        let rb = if bcdc_iovar_get(b"maxassoc", &mut mb) { u32::from_le_bytes(mb) } else { 0 };
        crate::_print(format_args!(" [WIFI] client cap: maxassoc {} set={} read back {}\n", want, set, rb));
    }
    delay(50_000);
    // every bring-up (boot, live bounce, self-heal) starts with no beacon IEs: a previous mode's never key this one
    #[cfg(feature = "wpa3")]
    {
        let s = w3();
        s.bcn_ie_len = 0;
        s.bcn_join_retry = false;
        s.m3_src_logged = false;
        s.mfp_rb = 0xff;
    }
    #[cfg(feature = "wpa3")]
    if !open && w3().mode != SEC_WPA2 {
        let mut mb = [0u8; 4];
        w3().mfp_rb = if bcdc_iovar_get(b"mfp", &mut mb) { u32::from_le_bytes(mb) } else { 0xff };
        crate::_print(format_args!(" [WPA3] mfp read back after bring-up: {}\n", w3().mfp_rb));
        // bounded: a few reads over ~100 ms once the BSS is up (never the AP loop)
        let mut why = BcnRead::NoReply;
        for k in 0..3 {
            if k > 0 {
                delay(50_000);
            }
            why = wpa3_read_beacon_ies();
            if why != BcnRead::NoReply {
                break; // an answer that cannot be used is the same 50 ms later (39 of 40 starts on a CM5)
            }
        }
        if why != BcnRead::Ok {
            let mut r = [0u8; 40];
            let n = wpa3_rsne(&mut r);
            crate::_print(format_args!(" [WPA3] beacon IEs not readable ({}): M3 RSNE built from the installed mode ({} B):", why.name(), n));
            print_hex(&r[..n]);
            crate::_print(format_args!("\n"));
        }
    }

    // Read back AP state + our BSSID for the verdict.
    let mut apb = [0u8; 4];
    let (mut gok, _gs) = bcdc_dcmd(WLC_GET_AP, 0, &[], &mut apb);
    if !gok {
        gok = bcdc_dcmd(WLC_GET_AP, 0, &[], &mut apb).0; // asked once more: without a reply this start counts as failed
    }
    out.get_ap_ok = gok;
    out.get_ap = u32::from_le_bytes(apb);
    // Verify the fw's BSSID against the MAC we source from (informative: this firmware's
    // post-up address GETs have returned 0; a MISMATCH is the actionable signal).
    let mut bb = [0u8; 6];
    let (bok, _bs) = bcdc_dcmd(WLC_GET_BSSID, 0, &[], &mut bb);
    out.bssid_readback = bb;
    out.bssid_verified = bok && bb == out.bssid;
}

// ================================================================================================================
// WPA3-SAE on the AP (Phase 6, feature `wpa3`). Batch 37 proved this firmware takes `wpa_auth=SAE` + `mfp` but
// refuses in-firmware SAE and forwards each station's SAE Authentication frame to the host as event 188
// (EXT_AUTH_FRAME_RX). So heqk answers SAE itself (crate `sae`: P-256 hunting-and-pecking, Annex J.10 vectors),
// sends its Authentication frames back through the `mgmt_frame` iovar (brcmfmac's external-auth TX path), and runs
// the 4-way with the SAE PMK (AKM 8: KDF-SHA256 PTK, AES-128-CMAC MIC, key-descriptor version 0) plus the IGTK KDE
// for PMF. Security modes: 0 = WPA2-PSK (unchanged path), 1 = WPA3-SAE only (MFP required), 2 = WPA3 transition
// (PSK + SAE, MFP capable).
// ================================================================================================================

#[cfg(feature = "wpa3")]
pub const SEC_WPA2: u8 = 0;
#[cfg(feature = "wpa3")]
pub const SEC_WPA3: u8 = 1;
#[cfg(feature = "wpa3")]
pub const SEC_WPA3_TRANSITION: u8 = 2;
#[cfg(feature = "wpa3")]
const WPA3_AUTH_SAE_PSK: u32 = 0x0004_0000;
#[cfg(feature = "wpa3")]
const WLC_E_EXT_AUTH_FRAME_RX: u32 = 188;
#[cfg(feature = "wpa3")]
const WLC_E_MGMT_FRAME_TXSTATUS: u32 = 189;
#[cfg(feature = "wpa3")]
const WLC_E_MGMT_FRAME_OFF_CHAN_COMPLETE: u32 = 190;
#[cfg(feature = "wpa3")]
const CRYPTO_ALGO_BIP: u32 = 12;

#[cfg(feature = "wpa3")]
struct Wpa3 {
    mode: u8,
    pw: [u8; 64],
    pw_len: u8,
    igtk: [u8; 16],
    igtk_set: bool,
    igtk_algo: u32,
    pkt_id: u32,
    tx_ok: u32,
    tx_fail: u32,
    txs_ack: u32,
    txs_noack: u32,
    accepted: u32,
    dropped: u32,
    chan: u32,
    ssid: [u8; 32],
    ssid_len: u8,
    auth_status_ok: u32,
    auth_status_fail: u32,
    /// The firmware's own beacon RSNE ‖ RSNXE (read back with WLC_GET_BSS_INFO) — M3 repeats exactly these.
    bcn_ie: [u8; 64],
    bcn_ie_len: u8,
    /// `mfp` as the firmware reports it after bring-up (0 off, 1 capable, 2 required) — the beacon's MFPC/MFPR.
    mfp_rb: u32,
    /// the one join-time beacon-IE read of this bring-up was made
    bcn_join_retry: bool,
    /// the M3 RSNE source of this bring-up was logged
    m3_src_logged: bool,
}
#[cfg(feature = "wpa3")]
static mut WPA3: Wpa3 = Wpa3 { mode: 0, pw: [0; 64], pw_len: 0, igtk: [0; 16], igtk_set: false, igtk_algo: 0, pkt_id: 0x4851_0000, tx_ok: 0, tx_fail: 0, txs_ack: 0, txs_noack: 0, accepted: 0, dropped: 0, chan: 0, ssid: [0; 32], ssid_len: 0, auth_status_ok: 0, auth_status_fail: 0, bcn_ie: [0; 64], bcn_ie_len: 0, mfp_rb: 0xff, bcn_join_retry: false, m3_src_logged: false };
#[cfg(feature = "wpa3")]
static mut SAE_TAB: sae::SaeAp = sae::SaeAp::new();
/// PMKSAs of stations that completed SAE (PMKSA caching on reconnect); cleared only when the credentials change.
#[cfg(feature = "wpa3")]
static mut PMKSA: sae::PmksaCache = sae::PmksaCache::new();
/// The last (Re)Association Request's RSN choice (station, parsed RSNE) — read by `ap_keying`.
#[cfg(feature = "wpa3")]
static mut ASSOC_RSN: ([u8; 6], Option<hal::rsnassoc::AssocRsn>) = ([0; 6], None);
/// The [WPA3] SAE / auth_status / tx-status trace, rate-limited PER STATION (the first 8 lines of a station per 30 s,
/// then its count) — a global cap of 64 lines per boot hid every later SAE exchange (metal MB9, 2026-11-12).
#[cfg(feature = "wpa3")]
static mut SAE_LOG: hal::rsnassoc::RejectLog = hal::rsnassoc::RejectLog::with_burst(8);
/// Some(lines of `sta` not logged since its last one) = log this [WPA3] line now.
#[cfg(feature = "wpa3")]
fn sae_log(sta: &[u8; 6]) -> Option<u32> {
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    let ms = ticks() / (f / 1000).max(1);
    unsafe { (*core::ptr::addr_of_mut!(SAE_LOG)).note(sta, ms) }.map(|n| n - 1)
}
/// H2E password element base (PT) for (SSID, passphrase), computed once at `ap_set_security`.
#[cfg(feature = "wpa3")]
static mut SAE_PT: Option<sae::PT> = None;

#[cfg(feature = "wpa3")]
fn w3() -> &'static mut Wpa3 {
    unsafe { &mut *core::ptr::addr_of_mut!(WPA3) }
}

/// Choose the AP security before `ap_start`. SAE needs the passphrase itself (not a 64-hex PMK): without one the
/// AP stays WPA2 (returns the mode actually used).
#[cfg(feature = "wpa3")]
pub fn ap_set_security(mode: u8, ssid: &[u8], passphrase: &[u8]) -> u8 {
    let p = ap_security_prepare(mode, ssid, passphrase).unwrap_or(SecPrep { mode: sec_mode(mode, passphrase), pt: None });
    ap_security_install(p, ssid, passphrase)
}

/// A security mode prepared WITHOUT touching the radio or the running AP state (sealed-config step 10: everything
/// that can fail is derived before the live BSS bounce).
#[cfg(feature = "wpa3")]
pub struct SecPrep {
    mode: u8,
    pt: Option<sae::PT>,
}
#[cfg(feature = "wpa3")]
impl SecPrep {
    pub fn mode(&self) -> u8 {
        self.mode
    }
}
#[cfg(feature = "wpa3")]
fn sec_mode(mode: u8, passphrase: &[u8]) -> u8 {
    if mode <= SEC_WPA3_TRANSITION && (8..=63).contains(&passphrase.len()) { mode } else { SEC_WPA2 }
}
/// The mode that will run and (WPA3 modes) the H2E password element. None = the SAE element cannot be derived.
#[cfg(feature = "wpa3")]
pub fn ap_security_prepare(mode: u8, ssid: &[u8], passphrase: &[u8]) -> Option<SecPrep> {
    let mode = sec_mode(mode, passphrase);
    // S3d: an `el0_keys` kernel derives no PT (el0-wpa derives its own at setup, `ap_sae_el0_sync`)
    let pt = if mode != SEC_WPA2 && !cfg!(el0_keys) { Some(sae::derive_pt(ssid, passphrase, None)?) } else { None };
    Some(SecPrep { mode, pt })
}
/// Install a prepared mode (before `ap_start`); returns the mode actually used.
#[cfg(feature = "wpa3")]
pub fn ap_security_install(p: SecPrep, ssid: &[u8], passphrase: &[u8]) -> u8 {
    let s = w3();
    // a PMKSA derived from another passphrase / SSID must never key again; the same credentials keep it (a bounce)
    let changed = s.pw[..s.pw_len as usize] != *passphrase || s.ssid[..s.ssid_len as usize] != *ssid;
    if changed {
        unsafe { (*core::ptr::addr_of_mut!(PMKSA)).clear() };
        unsafe { (*core::ptr::addr_of_mut!(PMKID_KNOWN)).clear(); RETURNING = hal::rsnassoc::Returning::none() };
    }
    s.mode = p.mode;
    for b in s.pw.iter_mut() {
        unsafe { write_volatile(b, 0) }; // no tail of a longer previous passphrase
    }
    let n = passphrase.len().min(64);
    s.pw[..n].copy_from_slice(&passphrase[..n]);
    s.pw_len = n as u8;
    s.ssid = [0; 32];
    let sl = ssid.len().min(32);
    s.ssid[..sl].copy_from_slice(&ssid[..sl]);
    s.ssid_len = sl as u8;
    unsafe { *core::ptr::addr_of_mut!(SAE_PT) = p.pt };
    let _ = ap_sae_el0_sync(changed); // ADR 0065 step 3c: the SAE responder in el0-wifi gets the same credentials
    w3().mode
}

/// `ap_security_install` for a LIVE change of the running BSS (sealed-config step 10, before its `ap_start`): also
/// arms the stale-view guard when the offered AKMs change, so a station re-joining from its scan of the previous BSS
/// is sent to rescan once instead of failing the 4-way at M3.
#[cfg(feature = "wpa3")]
pub fn ap_security_install_live(p: SecPrep, ssid: &[u8], passphrase: &[u8]) -> u8 {
    let prev = offers_of(w3().mode);
    let m = ap_security_install(p, ssid, passphrase);
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    let ms = ticks() / (f / 1000).max(1);
    unsafe { (*core::ptr::addr_of_mut!(STALE)).arm(prev, offers_of(m), ms) };
    m
}

#[cfg(feature = "wpa3")]
pub fn ap_security() -> u8 {
    w3().mode
}

/// (accepted SAE exchanges, dropped SAE frames, mgmt_frame TX ok/fail, TX-status ack/noack, IGTK installed, auth_status ok/fail)
#[cfg(feature = "wpa3")]
pub fn wpa3_diag() -> (u32, u32, u32, u32, u32, u32, bool, u32, u32) {
    let s = w3();
    (s.accepted, s.dropped, s.tx_ok, s.tx_fail, s.txs_ack, s.txs_noack, s.igtk_set, s.auth_status_ok, s.auth_status_fail)
}

/// The (wsec-independent) firmware security for the chosen mode: (wpa_auth, mfp).
#[cfg(feature = "wpa3")]
fn wpa3_fw_params() -> (u32, u32) {
    match w3().mode {
        SEC_WPA3 => (WPA3_AUTH_SAE_PSK, 2),
        SEC_WPA3_TRANSITION => (WPA3_AUTH_SAE_PSK | WPA2_AUTH_PSK, 1),
        _ => (WPA2_AUTH_PSK, 0),
    }
}

/// Arm events 188 (SAE frame to the host), 189/190 (mgmt_frame TX status) with `event_msgs_ext` SET_BIT
/// (ver 1, command 1 = OR these bits in, len 32) — the classic 128-bit `event_msgs` cannot reach them.
#[cfg(feature = "wpa3")]
fn wpa3_events() -> bool {
    let mut em = [0u8; 4 + 32];
    em[0] = 1;
    em[1] = 1;
    em[2] = 32;
    for e in [WLC_E_EXT_AUTH_FRAME_RX, WLC_E_MGMT_FRAME_TXSTATUS, WLC_E_MGMT_FRAME_OFF_CHAN_COMPLETE] {
        em[4 + (e / 8) as usize] |= 1 << (e % 8);
    }
    let mut ib = [0u8; 64];
    let n = iovar_buf(b"event_msgs_ext", &em, &mut ib);
    bcdc_iovar_set(&ib[..n])
}

/// The IGTK (BIP-CMAC-128, key id 4) for PMF: random per AP start, installed in the firmware; the 4-way hands it
/// to every PMF station in the IGTK KDE. brcmfmac-style index-4 key; algo BIP first, AES_CCM as the fallback.
#[cfg(feature = "wpa3")]
fn wpa3_igtk_install() {
    // S3b: with el0-wpa loaded the IGTK is its own, installed by ap_group_keys_el0 (ap_install_gtk follows ap_start)
    if el0().is_some() || cfg!(el0_keys) {
        return;
    }
    let s = w3();
    for k in 0..2 {
        match crate::rng200::next_word_strict() {
            Some(w) => s.igtk[k * 8..k * 8 + 8].copy_from_slice(&w.to_le_bytes()),
            None => return,
        }
    }
    for algo in [CRYPTO_ALGO_BIP, CRYPTO_ALGO_AES_CCM] {
        let mut k = [0u8; 164];
        k[0..4].copy_from_slice(&4u32.to_le_bytes());
        k[4..8].copy_from_slice(&16u32.to_le_bytes());
        k[8..24].copy_from_slice(&s.igtk);
        k[112..116].copy_from_slice(&algo.to_le_bytes());
        if bcdc_dcmd(WLC_SET_KEY, BCDC_SET, &k, &mut []).0 {
            s.igtk_set = true;
            s.igtk_algo = algo;
            return;
        }
    }
}

/// Send one 802.11 Authentication frame body to `da` through the firmware (`mgmt_frame`, brcmf_mf_params_le:
/// version, dwell_time, len, frame_control, channel, da, bssid, [pad], packet_id, body).
#[cfg(feature = "wpa3")]
fn mgmt_auth_tx(ap: &[u8; 6], da: &[u8; 6], body: &[u8]) -> bool {
    let s = w3();
    let mut p = [0u8; 32 + 128];
    let n = body.len().min(128);
    p[4..8].copy_from_slice(&0u32.to_le_bytes()); // dwell: on-channel (AP)
    p[8..10].copy_from_slice(&(n as u16).to_le_bytes());
    p[10..12].copy_from_slice(&0x00b0u16.to_le_bytes()); // Authentication
    p[12..14].copy_from_slice(&(s.chan as u16).to_le_bytes());
    p[14..20].copy_from_slice(da);
    p[20..26].copy_from_slice(ap);
    s.pkt_id = s.pkt_id.wrapping_add(1);
    p[28..32].copy_from_slice(&s.pkt_id.to_le_bytes());
    p[32..32 + n].copy_from_slice(&body[..n]);
    let mut ib = [0u8; 200];
    let m = iovar_buf(b"mgmt_frame", &p[..32 + n], &mut ib);
    let ok = bcdc_iovar_set(&ib[..m]);
    if ok { s.tx_ok += 1 } else { s.tx_fail += 1 }
    ok
}

/// What one `auth_status` hand-over did: the variant taken (None = all refused), each variant's BCDC status (0 = not
/// tried, 1 = no control reply / not sent, else the BCME code), the `pmkid_info` status before it and the list size.
#[cfg(feature = "wpa3")]
#[derive(Clone, Copy)]
struct AuthSt {
    took: Option<u8>,
    codes: [i32; 4],
    pk: i32,
    pk_n: u8,
}

/// Tell the firmware the host finished (or failed) SAE for `sta` — brcmfmac's external-auth completion
/// (`auth_status`, brcmf_auth_req_status_le: flags = 802.11 status, peer, ssid_len, ssid[32], pmkid[16]). Without
/// it the firmware still treats the station as unauthenticated (metal batch 39: reason 6 / assoc status 16).
/// Prints nothing: it runs BEFORE our confirm goes out (`ap_sae_rx`), and a serial line here delayed it.
#[cfg(feature = "wpa3")]
fn wpa3_auth_status(sta: &[u8; 6], status: u16, pmkid: &[u8; 16]) -> AuthSt {
    let _wait = KeyingWait::new();
    // PMKSA first (brcmfmac's ext-auth order): this station's entry added to the firmware's list, the others kept
    unsafe { (*core::ptr::addr_of_mut!(FW_PMKSA)).put(sta, pmkid) };
    if status == 0 {
        unsafe { (*core::ptr::addr_of_mut!(RETURNING)).drop(sta) }; // it logs in anew
        unsafe { (*core::ptr::addr_of_mut!(PMKID_KNOWN)).put(sta, pmkid) };
    }
    let pk = fw_pmksa_set();
    auth_status_say(sta, status, pmkid, pk)
}
/// The `auth_status` part alone.
#[cfg(feature = "wpa3")]
fn auth_status_say(sta: &[u8; 6], status: u16, pmkid: &[u8; 16], pk: i32) -> AuthSt {
    let s = w3();
    // variants until the firmware takes one: flags = 802.11 status (upstream brcmfmac) or WL_EXTAUTH_SUCCESS 4
    // (bcmdhd); with and without the SSID. The one this firmware took last time is tried first.
    let success = status == 0;
    let mut r = AuthSt { took: None, codes: [0; 4], pk, pk_n: unsafe { (*core::ptr::addr_of!(FW_PMKSA)).len() } as u8 };
    let vars = [(status, true), (if success { 4 } else { 3 }, true), (status, false), (if success { 4 } else { 3 }, false)];
    let known = unsafe { AUTH_VARIANT };
    for k in hal::rsnassoc::auth_status_order(if known < 4 { Some(known as usize) } else { None }) {
        let (flags, with_ssid) = &vars[k];
        let mut a = [0u8; 60];
        a[0..2].copy_from_slice(&flags.to_le_bytes());
        a[2..8].copy_from_slice(sta);
        if *with_ssid {
            a[8..12].copy_from_slice(&(s.ssid_len as u32).to_le_bytes());
            a[12..12 + s.ssid_len as usize].copy_from_slice(&s.ssid[..s.ssid_len as usize]);
        }
        a[44..60].copy_from_slice(pmkid);
        let mut ib = [0u8; 96];
        let n = iovar_buf(b"auth_status", &a, &mut ib);
        let (ok, st) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &ib[..n], &mut []);
        r.codes[k] = if ok || st != 0 { st as i32 } else { 1 };
        if ok {
            r.took = Some(k as u8);
            unsafe { AUTH_VARIANT = k as u8 };
            break;
        }
    }
    if r.took.is_some() { s.auth_status_ok += 1 } else { s.auth_status_fail += 1 }
    r
}

/// The SAE completion under watch until the station associates (or `hal::rsnassoc::SAE_WATCH_MS` pass): one line
/// either way, with when the firmware was told (`auth_status`) and when our confirm went out, relative to the
/// station's confirm reaching the host — the metal diagnostic for "SAE Accepted, association status 16" (MB13).
#[cfg(feature = "wpa3")]
struct SaeWatch {
    sta: [u8; 6],
    armed: bool,
    /// ticks when the station's confirm was handed to `ap_sae_rx`
    t0: u64,
    /// µs from t0: auth_status done, our confirm sent
    ast_us: u32,
    tx_us: u32,
    ast: AuthSt,
    /// other firmware events of the station logged in the window (bounded)
    evs: u8,
}
#[cfg(feature = "wpa3")]
static mut WATCH: SaeWatch = SaeWatch { sta: [0; 6], armed: false, t0: 0, ast_us: 0, tx_us: 0, ast: AuthSt { took: None, codes: [0; 4], pk: 0, pk_n: 0 }, evs: 0 };
/// ticks of the last firmware console dump by the watch (at most one per 10 s)
#[cfg(feature = "wpa3")]
static mut WATCH_CON: u64 = 0;

#[cfg(feature = "wpa3")]
fn us_since(t0: u64) -> u64 {
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    ticks().wrapping_sub(t0).saturating_mul(1_000_000) / f.max(1)
}

#[cfg(feature = "wpa3")]
fn watch_head(w: &SaeWatch) {
    let m = w.sta;
    crate::_print(format_args!(" [WPA3] SAE->assoc {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}: ", m[0], m[1], m[2], m[3], m[4], m[5]));
}

/// A firmware AP event (`ap_poll`): the watched station's association ends the watch with its timing; its other
/// events in the window (auth / deauth / disassoc, an association with a failure status) are logged as they come.
#[cfg(feature = "wpa3")]
fn sae_watch_event(et: u32, st: u32, reason: u32, sta: &[u8; 6]) {
    let w = unsafe { &mut *core::ptr::addr_of_mut!(WATCH) };
    if !w.armed || w.sta != *sta {
        return;
    }
    let ms = us_since(w.t0) / 1000;
    if (et == WLC_E_ASSOC_IND || et == WLC_E_REASSOC_IND) && st == 0 {
        w.armed = false;
        watch_head(w);
        crate::_print(format_args!("associated {} ms after its confirm reached the host (auth_status done +{} us, variant {:?}; our confirm sent +{} us)\n",
            ms, w.ast_us, w.ast.took, w.tx_us));
    } else if w.evs < 6 {
        w.evs += 1;
        watch_head(w);
        crate::_print(format_args!("firmware event {} status {} reason {} at +{} ms\n", et, st, reason, ms));
    }
}

/// Called every AP-loop pass (cheap when nothing is watched): a watched SAE completion with no association after
/// `SAE_WATCH_MS` logs its timing, the auth_status detail and the firmware console (at most one dump per 10 s).
#[cfg(feature = "wpa3")]
pub fn ap_sae_watch_tick() {
    let w = unsafe { &mut *core::ptr::addr_of_mut!(WATCH) };
    if !w.armed || us_since(w.t0) < hal::rsnassoc::SAE_WATCH_MS * 1000 {
        return;
    }
    w.armed = false;
    watch_head(w);
    crate::_print(format_args!("NO association within {} ms of its confirm (auth_status done +{} us: pmkid_info bcme {} list {}, variants bcme {:?} -> {:?}; our confirm sent +{} us)\n",
        hal::rsnassoc::SAE_WATCH_MS, w.ast_us, w.ast.pk, w.ast.pk_n, w.ast.codes, w.ast.took, w.tx_us));
    if unsafe { WATCH_CON } == 0 || us_since(unsafe { WATCH_CON }) > 10_000_000 {
        unsafe { WATCH_CON = ticks() };
        if let Some(sh) = fw_shared() {
            let _ = fw_console_dump(&sh, 24);
        }
    }
}

/// Event 188: one SAE Authentication frame from a station. `ev` = the event message start (as `parse_ap_event`).
/// Runs the responder and transmits its answer. Returns the responder's verdict for the log.
#[cfg(feature = "wpa3")]
pub fn ap_sae_rx(rx: &[u8], ev: usize, ap: &[u8; 6], now_ms: u64) -> sae::Event {
    let t0 = ticks();
    let s = w3();
    if s.mode == SEC_WPA2 {
        return sae::Event::Dropped("not in SAE mode");
    }
    // fixed-offset event / 802.11 header reads; the body is trimmed to the event's own length (apparse)
    let (sta, b0, b1) = match crate::apparse::sae_auth_body(rx, ev, ap) {
        Ok(x) => x,
        Err(why) => return sae::Event::Dropped(why),
    };
    let body = &rx[b0..b1];
    let mut out: [Option<sae::Out>; 2] = [None, None];
    let mut rnd = || {
        let mut r = [0u8; 32];
        for k in 0..4 {
            r[k * 8..k * 8 + 8].copy_from_slice(&crate::rng200::next_word_strict()?.to_le_bytes());
        }
        Some(r)
    };
    // ADR 0065 step 3c: el0-wifi runs the exchange with every SAE secret; the kernel passes the body + fresh TRNG bytes
    // and gets back only the frames to send and the PUBLIC PMKID. In-kernel below when the server cannot answer (D5).
    if let Some(h) = el0() {
        // D-c: el0-wpa draws the SAE randomness from its own DRBG (seeded by the kernel TRNG); no random bytes cross here
        let r = (h.sae_rx)(ap, &sta, now_ms, body);
        if let Some(r) = r {
            let e = match r.ev {
                1 => sae::Event::Dropped("dropped by el0-wifi"),
                2 => sae::Event::Committed,
                3 => sae::Event::Accepted,
                4 => sae::Event::Refused(r.status),
                _ => sae::Event::None,
            };
            let mut ast = None;
            if e == sae::Event::Accepted {
                ast = Some(wpa3_auth_status(&sta, 0, &r.pmkid)); // the firmware first, then our confirm (MB13)
            }
            let mut sent = 0;
            for k in 0..r.n {
                if mgmt_auth_tx(ap, &sta, &r.frames[k][..r.lens[k]]) {
                    sent += 1;
                }
            }
            let s = w3();
            match e {
                sae::Event::Accepted => s.accepted += 1,
                sae::Event::Dropped(_) => s.dropped += 1,
                _ => {}
            }
            if let Some(a) = ast {
                let tx_us = us_since(t0) as u32;
                let w = unsafe { &mut *core::ptr::addr_of_mut!(WATCH) };
                *w = SaeWatch { sta, armed: true, t0, ast_us: tx_us, tx_us, ast: a, evs: 0 };
            }
            if sae_log(&sta).is_some() {
                crate::_print(format_args!(" [WPA3] SAE {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} via el0-wifi -> {:?}, {} frame(s) sent\n",
                    sta[0], sta[1], sta[2], sta[3], sta[4], sta[5], e, sent));
            }
            return e;
        }
        // the server could not answer (fault / backoff): this attempt is handled in-kernel below
    }
    // S3d: no in-kernel SAE responder in an `el0_keys` build — the attempt is dropped; the station retries SAE
    #[cfg(el0_keys)]
    {
        let _ = (t0, &mut rnd, &mut out, body);
        s.dropped += 1;
        sae::Event::Dropped("el0-wpa unavailable (no in-kernel SAE)")
    }
    #[cfg(not(el0_keys))]
    {
        let pw_len = s.pw_len as usize;
        let mut pw = s.pw;
        // ADR 0050 D4 step 5c: the station's Commit / Confirm is walked in el0-lansvc (public bytes only); the state
        // machine and every secret stay here. An EL0 fault rejects this attempt and forgets the station's SAE state.
        let e = unsafe {
            crate::wanparse::sae_respond(&mut *core::ptr::addr_of_mut!(SAE_TAB), now_ms, ap, &sta, (*core::ptr::addr_of!(SAE_PT)).as_ref(), &pw[..pw_len], body, &mut rnd, &mut out)
        };
        for b in pw.iter_mut() {
            unsafe { write_volatile(b, 0) }; // the stack copy of the passphrase
        }
        // Accepted: the firmware is told (pmkid_info + auth_status) BEFORE our confirm goes out. The station associates
        // within milliseconds of verifying our confirm, and the FullMAC firmware answers that association itself: told
        // after the confirm, it raced the station's association and dropped it as unauthenticated (metal MB13: ~15
        // "auth_status -> firmware OK" per round with no association reaching the host, station status 16).
        let mut ast = None;
        let mut ast_us = 0;
        if e == sae::Event::Accepted {
            let tab = unsafe { &mut *core::ptr::addr_of_mut!(SAE_TAB) };
            unsafe { (*core::ptr::addr_of_mut!(PMKSA)).add_accepted(tab, &sta, now_ms) }; // a later PMKSA-caching reconnect
            let pk = tab.pmkid_for(&sta, now_ms).unwrap_or([0; 16]);
            ast = Some(wpa3_auth_status(&sta, 0, &pk));
            ast_us = us_since(t0) as u32;
        }
        let mut sent = 0;
        for o in out.iter().flatten() {
            if mgmt_auth_tx(ap, &sta, &o.body[..o.len]) {
                sent += 1;
            }
        }
        let tx_us = us_since(t0) as u32;
        if let Some(a) = ast {
            let w = unsafe { &mut *core::ptr::addr_of_mut!(WATCH) };
            *w = SaeWatch { sta, armed: true, t0, ast_us, tx_us, ast: a, evs: 0 };
        }
        let s = w3();
        match e {
            sae::Event::Accepted => s.accepted += 1,
            sae::Event::Dropped(_) => s.dropped += 1,
            _ => {}
        }
        if let Some(skipped) = sae_log(&sta) {
            let seq = if body.len() >= 4 { u16::from_le_bytes([body[2], body[3]]) } else { 0 };
            let st = if body.len() >= 6 { u16::from_le_bytes([body[4], body[5]]) } else { 0 };
            let grp = if seq == 1 && body.len() >= 8 { u16::from_le_bytes([body[6], body[7]]) } else { 0 };
            crate::_print(format_args!(" [WPA3] SAE {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} seq {} status {} group {} ({} B) -> {:?}, {} frame(s) sent +{} us (mgmt_frame ok {} fail {}) [{} line(s) of this station not logged]",
                sta[0], sta[1], sta[2], sta[3], sta[4], sta[5], seq, st, grp, body.len(), e, sent, tx_us, s.tx_ok, s.tx_fail, skipped));
            match ast {
                Some(a) => crate::_print(format_args!(" | auth_status {} +{} us before our confirm: pmkid_info bcme {} (firmware PMKSA list {}) | variants (802.11 status+ssid, EXTAUTH+ssid, status, EXTAUTH) bcme {:?} (0 = not tried, 1 = no reply) -> {:?}\n",
                    if a.took.is_some() { "-> firmware OK" } else { "REFUSED by the firmware" }, ast_us, a.pk, a.pk_n, a.codes, a.took)),
                None => crate::_print(format_args!("\n")),
            }
        }
        e
    }
}

/// Events 189/190: the firmware's verdict on a `mgmt_frame` (packet id echo + status) — the on-metal check that the
/// parameter layout is the one the firmware reads.
#[cfg(feature = "wpa3")]
fn wpa3_txstatus(rx: &[u8], ev: usize, et: u32, st: u32) {
    let s = w3();
    let d = ev + 72;
    let id = if d + 4 <= rx.len() { u32::from_le_bytes([rx[d], rx[d + 1], rx[d + 2], rx[d + 3]]) } else { 0 };
    if st == 0 { s.txs_ack += 1 } else { s.txs_noack += 1 }
    if sae_log(&[0xff; 6]).is_some() {
        crate::_print(format_args!(" [WPA3] mgmt_frame tx-status event {} status {} packet_id {:#x} (last sent {:#x}{})\n",
            et, st, id, s.pkt_id, if id == s.pkt_id { ", layout OK" } else { "" }));
    }
}

/// The PMK of a station that just completed SAE (AKM 8), if any.
#[cfg(feature = "wpa3")]
pub fn ap_sae_pmk(sta: &[u8; 6], now_ms: u64) -> Option<[u8; 32]> {
    unsafe { (*core::ptr::addr_of_mut!(SAE_TAB)).pmk_for(sta, now_ms) }
}

/// How the 4-way for a just-associated station is keyed (IEEE 802.11-2020 12.6.10.3): from the AKM / PMKID in its
/// association request RSNE (`hal::rsnassoc::decide`). `how.reason()` is Some: the caller deauthenticates (`ap_deauth`).
#[cfg(feature = "wpa3")]
pub struct ApKeying {
    pub how: hal::rsnassoc::Keying,
    pub pmk: [u8; 32],
    pub akm8: bool,
    pub pmkid: Option<[u8; 16]>,
    /// (station AKM suite, PMKIDs listed) for the log; akm 0 = no readable RSNE
    pub akm: u32,
    pub n_pmkid: u16,
    /// the SAE state held / last held for the station (sae::SD_* code, age ms) — why a fresh-SAE lookup missed
    pub sae: (u8, u64),
}

/// OFFER_* bits of a security mode.
#[cfg(feature = "wpa3")]
fn offers_of(mode: u8) -> u8 {
    match mode {
        SEC_WPA2 => hal::rsnassoc::OFFER_PSK,
        SEC_WPA3 => hal::rsnassoc::OFFER_SAE,
        _ => hal::rsnassoc::OFFER_PSK | hal::rsnassoc::OFFER_SAE,
    }
}

/// The live-security-change guard (`hal::rsnassoc::StaleGuard`), armed by `ap_security_install_live`.
#[cfg(feature = "wpa3")]
static mut STALE: hal::rsnassoc::StaleGuard = hal::rsnassoc::StaleGuard::new();

#[cfg(feature = "wpa3")]
pub fn ap_keying(sta: &[u8; 6], now_ms: u64, psk: &[u8; 32]) -> ApKeying {
    use hal::rsnassoc::Keying as K;
    let a = unsafe { &*core::ptr::addr_of!(ASSOC_RSN) };
    let rsn = if a.0 == *sta { a.1.as_ref() } else { None };
    // the AKMs the BSS offers right now: a station with a stale scan (a live security change) is refused with reason 20
    let offers = offers_of(w3().mode);
    unsafe { EL0_SAE_SRC = None };
    // ADR 0065 step 3d: the decision runs in el0-wifi, next to the SAE / PMKSA tables; no PMK comes back
    if let Some((mut how, fresh, diag)) = el0().and_then(|h| (h.sae_keying)(sta, now_ms, offers, rsn)) {
        if how.reason().is_none() {
            if let Some(r) = rsn {
                if unsafe { (*core::ptr::addr_of_mut!(STALE)).check(sta, r.akm, now_ms) } {
                    how = K::StaleView;
                }
            }
        }
        let src = match how {
            K::SaeCached(i) => rsn.map(|r| (2u8, r.pmkid[i % hal::rsnassoc::PMKIDS])),
            K::SaeFresh => Some((1u8, [0u8; 16])),
            K::Legacy if fresh => Some((1u8, [0u8; 16])),
            _ => None,
        };
        if let Some((k, p)) = src {
            unsafe { EL0_SAE_SRC = Some((*sta, k, p)) };
        }
        return ApKeying {
            how,
            akm8: src.is_some(),
            // the SAE PMK stays in el0-wifi; the PSK path keeps the passphrase PMK as before
            pmk: if src.is_some() || how.reason().is_some() { [0; 32] } else { *psk },
            pmkid: src.and_then(|(k, p)| (k == 2).then_some(p)),
            akm: rsn.map_or(0, |r| r.akm),
            n_pmkid: rsn.map_or(0, |r| r.n_pmkid),
            sae: diag,
        };
    }
    // S3d: el0-wpa down in an `el0_keys` build: no SAE PMK or PMKSA exists in the kernel — an SAE station is refused
    // (reason 49, it redoes SAE) and a PSK station gets no handshake (`ap_key_start`: fails closed)
    #[cfg(el0_keys)]
    {
        let _ = psk;
        let how = hal::rsnassoc::decide(rsn, offers, None, &mut |_| false);
        ApKeying { how, akm8: false, pmk: [0; 32], pmkid: None, akm: rsn.map_or(0, |r| r.akm), n_pmkid: rsn.map_or(0, |r| r.n_pmkid), sae: (0, 0) }
    }
    #[cfg(not(el0_keys))]
    {
        let fresh = ap_sae_pmk(sta, now_ms);
        let cache = unsafe { &mut *core::ptr::addr_of_mut!(PMKSA) };
        let mut hit = None;
        let fresh_id = unsafe { (*core::ptr::addr_of_mut!(SAE_TAB)).pmkid_for(sta, now_ms) };
        let mut how = hal::rsnassoc::decide(rsn, offers, fresh_id.as_ref(), &mut |p| {
            hit = cache.get(sta, p, now_ms);
            hit.is_some()
        });
        // ... and one whose AKM the PREVIOUS BSS also offered, first join within the window: refused once (reason 2) so it
        // rescans instead of dropping our M3 against its copy of the old beacon (metal MB11)
        if how.reason().is_none() {
            if let Some(r) = rsn {
                if unsafe { (*core::ptr::addr_of_mut!(STALE)).check(sta, r.akm, now_ms) } {
                    how = K::StaleView;
                }
            }
        }
        let (sae_pmk, pmkid) = match how {
            K::SaeCached(i) => (hit, rsn.map(|r| r.pmkid[i % hal::rsnassoc::PMKIDS])),
            K::SaeFresh | K::Legacy => (fresh, None),
            _ => (None, None),
        };
        ApKeying {
            how,
            akm8: sae_pmk.is_some(),
            pmk: sae_pmk.unwrap_or(if how.reason().is_some() { [0; 32] } else { *psk }),
            pmkid,
            akm: rsn.map_or(0, |r| r.akm),
            n_pmkid: rsn.map_or(0, |r| r.n_pmkid),
            sae: unsafe { (*core::ptr::addr_of_mut!(SAE_TAB)).diag(sta, now_ms) },
        }
    }
}

/// Drop a station's cached PMKSA (its PMKSA-caching 4-way did not verify).
#[cfg(feature = "wpa3")]
pub fn ap_pmksa_drop(sta: &[u8; 6]) {
    if let Some(h) = el0() {
        (h.pmksa_remove)(sta, false);
    }
    wpa3_drop_pmksa(sta); // el0-wpa no longer holds it: neither may the firmware (the keep experiment's removal path)
    unsafe { (*core::ptr::addr_of_mut!(PMKID_KNOWN)).remove(sta) };
    unsafe { (*core::ptr::addr_of_mut!(RETURNING)).drop(sta) };
    unsafe { (*core::ptr::addr_of_mut!(PMKSA)).remove(sta) }
}

/// How `ap_deauth` went: `via` = the ioctl the firmware accepted (201 / 143 / 122, 0 = none); `bcme` = the BCDC
/// status of the 201 attempt (a negative BCME code; 0 with via 0 = no control reply); `gone` = the firmware has no
/// SCB for the station (BCME_NOTFOUND / BCME_NOTASSOCIATED: it already dropped it), nothing left to do.
#[derive(Clone, Copy)]
pub struct Deauth {
    pub via: u32,
    pub bcme: i32,
    pub gone: bool,
}

/// Deauthenticate a station. First WLC_SCB_DEAUTHENTICATE_FOR_REASON (201, brcmf_scb_val_le {reason, ea} —
/// brcmfmac's AP del_station). The FullMAC firmware answers the association itself, so the host cannot send a status
/// in the response; a deauthentication with the reason right after it is the equivalent. If 201 is refused with
/// anything but "no such SCB": WLC_SCB_DEAUTHENTICATE (143, ea only — `wl deauthenticate` without a reason), then
/// WLC_SCB_DEAUTHORIZE (122, ea — `wl deauthorize`: the station's port stays shut, its 4-way never starts).
pub fn ap_deauth(sta: &[u8; 6], reason: u16) -> Deauth {
    // 12 bytes (hal::rsnassoc::scb_val): the 10-byte form was refused BCME_BUFTOOSHORT on every call (metal MB13)
    let (ok, st) = bcdc_dcmd(201, BCDC_SET, &hal::rsnassoc::scb_val(reason, sta), &mut []);
    let bcme = st as i32;
    let mut d = Deauth { via: 0, bcme, gone: !ok && (bcme == -30 || bcme == -17) };
    if ok {
        d.via = 201;
    } else if !d.gone {
        for c in [143u32, 122] {
            if bcdc_dcmd(c, BCDC_SET, sta, &mut []).0 {
                d.via = c;
                break;
            }
        }
    }
    d
}

/// A station left: forget its SAE state and drop ITS firmware PMKSA (only its own: `pmkid_info` is replaced whole,
/// and wiping the list on every leave erased other stations' — and, with a late leave, the station's own new — PMKSA;
/// metal MB11 house check: status 16 on 87 associations after SAE + auth_status OK). A leave within
/// `hal::rsnassoc::LEAVE_GRACE_MS` of the station's SAE Accepted belongs to its earlier attempt and changes nothing.
/// Returns false when the leave was ignored for that reason.
#[cfg(feature = "wpa3")]
pub fn ap_sae_forget(sta: &[u8; 6], now_ms: u64) -> bool {
    if let Some(b) = el0().and_then(|h| (h.sae_forget)(sta, now_ms, 0)) {
        unsafe { (*core::ptr::addr_of_mut!(SAE_TAB)).forget_at(sta, now_ms) }; // the in-kernel copy, if it ever served
        if b {
            wpa3_drop_left(sta);
        }
        return b;
    }
    let tab = unsafe { &mut *core::ptr::addr_of_mut!(SAE_TAB) };
    let (st, age) = tab.diag(sta, now_ms);
    if hal::rsnassoc::leave_predates_sae(st == sae::SD_ACCEPTED, age) {
        return false;
    }
    tab.forget_at(sta, now_ms);
    wpa3_drop_left(sta);
    true
}

/// Forget EVERY station's SAE state and the firmware's PMKSA (the live BSS bounce, sealed-config step 10).
#[cfg(feature = "wpa3")]
pub fn ap_sae_forget_all() {
    if let Some(h) = el0() {
        let _ = (h.sae_forget)(&[0; 6], 0, 2);
    }
    unsafe { (*core::ptr::addr_of_mut!(SAE_TAB)).forget_all() }
    unsafe { (*core::ptr::addr_of_mut!(FW_PMKSA)).clear() };
    let _ = fw_pmksa_set();
}

/// The firmware's PMKSA list, mirrored (hal::rsnassoc::FwPmksa): `pmkid_info` is always set from it, whole.
#[cfg(feature = "wpa3")]
static mut FW_PMKSA: hal::rsnassoc::FwPmksa = hal::rsnassoc::FwPmksa::new();
/// The last PMKID of each station that completed SAE, kept after it keyed or left (`ap_pmksa_restore`).
#[cfg(feature = "wpa3")]
static mut PMKID_KNOWN: hal::rsnassoc::FwPmksa = hal::rsnassoc::FwPmksa::new();
/// When `ap_pmksa_restore` last ran (`ms_now`; 0 = never).
#[cfg(feature = "wpa3")]
static mut PMKID_RESTORED_MS: u64 = 0;
/// `sta` left: its PMKSA leaves the firmware, except right after a reload (`hal::rsnassoc::RELOAD_LEAVE_MS`). It still goes
/// when the station has keyed, and when its saved key does not verify.
#[cfg(feature = "wpa3")]
fn wpa3_drop_left(sta: &[u8; 6]) {
    if !hal::rsnassoc::leave_predates_reload(unsafe { PMKID_RESTORED_MS }, ms_now()) {
        wpa3_drop_pmksa(sta);
    }
}
/// The `auth_status` variant this firmware accepted (0xff = none yet).
#[cfg(feature = "wpa3")]
static mut AUTH_VARIANT: u8 = 0xff;

/// Set `pmkid_info` from the mirror; the BCDC status (0 = taken).
#[cfg(feature = "wpa3")]
fn fw_pmksa_set() -> i32 {
    let mut pl = [0u8; 4 + 22 * hal::rsnassoc::FwPmksa::MAX];
    let n = unsafe { (*core::ptr::addr_of!(FW_PMKSA)).encode(&mut pl) };
    let mut pb = [0u8; 32 + 4 + 22 * hal::rsnassoc::FwPmksa::MAX];
    let m = iovar_buf(b"pmkid_info", &pl[..n], &mut pb);
    let (ok, st) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &pb[..m], &mut []);
    if ok { 0 } else if st == 0 { -1000 } else { st as i32 }
}

/// The firmware's PMKSA list emptied (a full wipe: every PMKSA el0-wpa held is gone). Metal 2026-11-16 (task 111): this
/// firmware does NOT reject an association whose PMKID it does not hold (no status 53, list kept in sync or not), so
/// keeping per-station entries after keying bought nothing; a stale PMKID is refused by the AP after association.
#[cfg(feature = "wpa3")]
fn fw_pmksa_clear() -> i32 {
    unsafe { (*core::ptr::addr_of_mut!(FW_PMKSA)).clear() };
    unsafe { (*core::ptr::addr_of_mut!(PMKID_KNOWN)).clear(); RETURNING = hal::rsnassoc::Returning::none() };
    fw_pmksa_set()
}
/// Is this station's saved login still good? Asked of the holder of the key, with the question its return would ask. No
/// answer (el0-wpa down or in its restart pause) = no.
#[cfg(feature = "wpa3")]
fn ap_login_held(sta: &[u8; 6], pmkid: &[u8; 16], now_ms: u64) -> bool {
    let r = hal::rsnassoc::AssocRsn::saved_login(pmkid);
    if let Some(h) = el0() {
        return (h.sae_keying)(sta, now_ms, hal::rsnassoc::OFFER_SAE, Some(&r)).is_some_and(|(how, ..)| how.holds_login());
    }
    #[cfg(not(el0_keys))]
    return unsafe { (*core::ptr::addr_of_mut!(PMKSA)).get(sta, pmkid, now_ms) }.is_some();
    #[cfg(el0_keys)]
    false
}
/// The stations of before a reload that the new firmware is still to be told about.
#[cfg(feature = "wpa3")]
static mut RETURNING: hal::rsnassoc::Returning = hal::rsnassoc::Returning::none();
/// After a firmware RELOAD: name the saved logins that el0-wpa still holds to the new firmware. A station that returns with
/// one is refused all the same (status 16, 10 of 10 reloads, 3.2 s each) until the firmware is told that it is
/// authenticated: `ap_returning` does that, at the station's first sign.
/// This admits nobody: the key stays in el0-wpa, which decides the 4-way; without it the port stays shut. A login that
/// expired, was revoked or went with a wipe is forgotten here. Each entry leaves the firmware when its station has keyed.
/// (entries, status of `pmkid_info`)
#[cfg(feature = "wpa3")]
pub fn ap_pmksa_restore() -> (usize, i32) {
    let now = ms_now();
    unsafe { (*core::ptr::addr_of_mut!(PMKID_KNOWN)).retain(&mut |sta, pmkid| ap_login_held(sta, pmkid, now)) };
    let known = unsafe { &*core::ptr::addr_of!(PMKID_KNOWN) };
    let at = ms_now().max(1);
    unsafe {
        core::ptr::copy_nonoverlapping(core::ptr::addr_of!(PMKID_KNOWN), core::ptr::addr_of_mut!(FW_PMKSA), 1);
        PMKID_RESTORED_MS = at;
        RETURNING = hal::rsnassoc::Returning::after_reload(known, at);
    }
    (known.len(), fw_pmksa_set())
}
/// An event of `sta` after a reload: its first sign of coming back tells the firmware that it is authenticated. A station
/// that is not back after that is told to log in again, by us: the firmware no longer does it.
#[cfg(feature = "wpa3")]
fn ap_returning(sta: &[u8; 6], et: u32, status: u32, reason: u32) {
    use hal::rsnassoc::{Do, Sign};
    let sign = match et {
        WLC_E_AUTH_IND => Sign::Login,
        WLC_E_DEAUTH => Sign::SentAway(reason),
        WLC_E_ASSOC_IND | WLC_E_REASSOC_IND if status == 0 => return unsafe { (*core::ptr::addr_of_mut!(RETURNING)).drop(sta) },
        _ => return,
    };
    let now = ms_now();
    let Some(what) = (unsafe { (*core::ptr::addr_of_mut!(RETURNING)).sign(sta, sign, now) }) else { return };
    let after = now.saturating_sub(unsafe { PMKID_RESTORED_MS });
    let t0 = ticks();
    let ms = |t0| ticks_to_ms(ticks().wrapping_sub(t0));
    match what {
        Do::Tell(id) => {
            let a = auth_status_say(sta, 0, &id, 0);
            crate::_print(format_args!(" [WIFI-HEAL] {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} told to the new firmware as authenticated at its first sign {:?}, {} ms after the reload: taken={} in {} ms\n",
                sta[0], sta[1], sta[2], sta[3], sta[4], sta[5], sign, after, a.took.is_some(), ms(t0)));
        }
        Do::SendAway => {
            let d = ap_deauth(sta, 6);
            crate::_print(format_args!(" [WIFI-HEAL] {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} still not back {} ms after the reload: told to log in again, via={} bcme={} gone={} in {} ms\n",
                sta[0], sta[1], sta[2], sta[3], sta[4], sta[5], after, d.via, d.bcme, d.gone, ms(t0)));
        }
    }
}
/// The same for signs that a control request read and parked: the station logs in again within milliseconds of a
/// reason 6, and the firmware refuses a saved login it was not told about. Waiting for the serve loop to get to the
/// parked frames cost one such return 20 s (metal 2027-01-01). Nothing is taken out: the serve loop still gets them all.
#[cfg(feature = "wpa3")]
pub fn ap_returning_parked() {
    if !unsafe { (*core::ptr::addr_of!(RETURNING)).waiting() } {
        return;
    }
    let mut found = [(0u32, 0u32, [0u8; 6]); hal::rsnassoc::FwPmksa::MAX];
    let mut n = 0;
    unsafe { &*core::ptr::addr_of!(DEFER) }.each(|rx, ch, doff| {
        if ch != 1 || n == found.len() {
            return;
        }
        let Some((et, _, sta)) = parse_ap_event(rx, doff) else { return };
        let ev = doff + 4 + (*rx.get(doff + 3).unwrap_or(&0) as usize) * 4;
        let rs = rx.get(ev + 36..ev + 40).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
        // only what tells at once: the reason 7 ones are counted when the serve loop handles them
        if (et == WLC_E_AUTH_IND || (et == WLC_E_DEAUTH && rs == 6)) && !found[..n].iter().any(|f| f.2 == sta) {
            found[n] = (et, rs, sta);
            n += 1;
        }
    });
    for (et, rs, sta) in &found[..n] {
        ap_returning(sta, *et, 0, *rs); // a station that was told about already is left alone
    }
}
/// Drop `sta`'s PMKSA from the firmware (the others stay). Done when its SAE 4-way keyed (hypothesis from metal
/// batches 45/46: a station that did SAE and returns with plain WPA2-PSK is refused at association, status 38, while
/// the firmware still holds a PMKSA for its MAC) and when it leaves.
#[cfg(feature = "wpa3")]
fn wpa3_drop_pmksa(sta: &[u8; 6]) {
    if unsafe { (*core::ptr::addr_of_mut!(FW_PMKSA)).remove(sta) } {
        let st = fw_pmksa_set();
        if sae_log(sta).is_some() {
            crate::_print(format_args!(" [WPA3] {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} PMKSA dropped from the firmware: list now {} entr(ies), pmkid_info bcme {}\n",
                sta[0], sta[1], sta[2], sta[3], sta[4], sta[5], unsafe { (*core::ptr::addr_of!(FW_PMKSA)).len() }, st));
        }
    }
}

const WLC_GET_BSS_INFO: u32 = 136;

/// Why a beacon-IE read-back failed (logged once per bring-up).
#[cfg(feature = "wpa3")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum BcnRead {
    Ok,
    /// WLC_GET_BSS_INFO refused / no control reply
    NoReply,
    /// ie_offset / ie_length outside the reply
    BadIes,
    /// no RSNE among the IEs
    NoRsne,
    /// an RSNE without SAE (a WPA2 BSS's — never ours in a WPA3 mode)
    NotSae,
}
#[cfg(feature = "wpa3")]
impl BcnRead {
    fn name(self) -> &'static str {
        match self {
            BcnRead::Ok => "ok",
            BcnRead::NoReply => "no reply",
            BcnRead::BadIes => "bad IE span",
            BcnRead::NoRsne => "no RSNE",
            BcnRead::NotSae => "RSNE without SAE",
        }
    }
}

#[cfg(feature = "wpa3")]
#[inline(never)]
fn print_hex(b: &[u8]) {
    for x in b {
        crate::_print(format_args!(" {:02x}", x));
    }
}

/// Read our own BSS's beacon IEs back from the firmware (WLC_GET_BSS_INFO: u32 buffer length, then
/// brcmf_bss_info_le with ie_offset @116 / ie_length @120) and keep the RSNE (0x30) followed by the RSNXE (0xf4).
/// Metal batch 45: this firmware does not return our own beacon IEs in AP mode (every MB9-MB11 bring-up, boot and
/// live, fell back) — kept because a firmware that does is then copied byte for byte, and the first success logs the
/// built RSNE next to it.
#[cfg(feature = "wpa3")]
#[inline(never)]
fn wpa3_read_beacon_ies() -> BcnRead {
    let mut req = [0u8; 4];
    req.copy_from_slice(&1024u32.to_le_bytes());
    let mut rep = [0u8; 1024];
    if !bcdc_dcmd(WLC_GET_BSS_INFO, 0, &req, &mut rep).0 {
        return BcnRead::NoReply;
    }
    let bi = &rep[4..];
    let ie_off = u16::from_le_bytes([bi[116], bi[117]]) as usize;
    let ie_len = u32::from_le_bytes([bi[120], bi[121], bi[122], bi[123]]) as usize;
    if ie_off < 124 || ie_off.saturating_add(ie_len) > bi.len() {
        return BcnRead::BadIes;
    }
    let ies = &bi[ie_off..ie_off + ie_len];
    let (mut rsne, mut rsnxe): (&[u8], &[u8]) = (&[], &[]);
    let mut i = 0;
    while i + 2 <= ies.len() {
        let l = ies[i + 1] as usize;
        if i + 2 + l > ies.len() {
            break;
        }
        match ies[i] {
            0x30 => rsne = &ies[i..i + 2 + l],
            0xf4 => rsnxe = &ies[i..i + 2 + l],
            _ => {}
        }
        i += 2 + l;
    }
    if rsne.is_empty() || rsne.len() + rsnxe.len() > 64 {
        return BcnRead::NoRsne;
    }
    // only an RSNE that offers SAE (00-0f-ac:8) is ours in a WPA3 mode
    if !rsne.windows(4).any(|w| w == [0x00, 0x0f, 0xac, 0x08]) {
        return BcnRead::NotSae;
    }
    let s = w3();
    s.bcn_ie[..rsne.len()].copy_from_slice(rsne);
    s.bcn_ie[rsne.len()..rsne.len() + rsnxe.len()].copy_from_slice(rsnxe);
    s.bcn_ie_len = (rsne.len() + rsnxe.len()) as u8;
    let mut r = [0u8; 40];
    let n = wpa3_rsne(&mut r);
    let same = r[..n] == s.bcn_ie[..s.bcn_ie_len as usize];
    crate::_print(format_args!(" [WPA3] beacon RSNE/RSNXE read back from the firmware ({} B, the built RSNE {}):", s.bcn_ie_len, if same { "matches" } else { "DIFFERS" }));
    print_hex(&s.bcn_ie[..s.bcn_ie_len as usize]);
    if !same {
        crate::_print(format_args!(" | built:"));
        print_hex(&r[..n]);
    }
    crate::_print(format_args!("\n"));
    BcnRead::Ok
}

/// The RSNE ‖ RSNXE the firmware beacons for the mode just installed (`hal::rsnassoc::wpa3_beacon_rsne`: the metal
/// captures), MFPC/MFPR from the firmware's `mfp` read back after this bring-up (unknown -> the configured mode).
/// M3 must equal the beacon byte for byte (wpa_supplicant compares them raw). Open: a 2.4 GHz boot once beaconed caps
/// `0c 00` (batch 45, before the `mfp` read-back existed) — the read-back is the authority until metal shows a 2.4 GHz
/// bring-up with mfp 1 and caps `0c 00`.
#[cfg(feature = "wpa3")]
#[inline(never)]
fn wpa3_rsne(out: &mut [u8; 40]) -> usize {
    let mode = w3().mode;
    let mfp = match w3().mfp_rb { 0xff => if mode == SEC_WPA3_TRANSITION { 1 } else { 2 }, v => v };
    hal::rsnassoc::wpa3_beacon_rsne(mode == SEC_WPA3_TRANSITION, mfp, out)
}

/// IGTK KDE (00-0F-AC:9): KeyID 4 ‖ IPN 0 ‖ IGTK.
#[cfg(feature = "wpa3")]
fn igtk_kde(out: &mut [u8]) -> usize {
    let s = w3();
    out[0] = 0xdd;
    out[1] = 4 + 2 + 6 + 16;
    out[2..6].copy_from_slice(&[0x00, 0x0f, 0xac, 0x09]);
    out[6..8].copy_from_slice(&4u16.to_le_bytes());
    for b in &mut out[8..14] {
        *b = 0;
    }
    out[14..30].copy_from_slice(&s.igtk);
    30
}

/// Install the GROUP key ONCE for the BSS (after `ap_start`): index `keyid`, ea = zero,
/// flagged PRIMARY = the fw's default TX key for index-selected (group) traffic —
/// brcmfmac `brcmf_cfg80211_add_key` sets BRCMF_PRIMARY_KEY on the group key and leaves
/// the per-ea pairwise key's flags 0. Installing it per station (the old shape) reset the
/// group PN on every join, and flagging the PTK primary instead left the fw without a
/// default group TX key — the likely reason AP-originated broadcast never decrypted.
/// S3b: the AP's group keys from el0-wpa: it generates the GTK (and the IGTK in a WPA3 mode) from TRNG entropy, the
/// bus server installs them from the key-transfer page, the page is zeroed — the kernel never holds them (its own
/// AP_GTK / IGTK are zeroed). Every M3 carries el0-wpa's keys. False when el0-wpa is absent or an install failed.
pub fn ap_group_keys_el0() -> bool {
    ap_group_keys(false, || true).is_some_and(|r| r.0)
}

/// (the group key is in the radio, and the management group key too where there is one). `again`: the keys made last once
/// more. `ready` runs between making and installing. None: no keys were made, or it was not ready; nothing is installed.
fn ap_group_keys(again: bool, ready: impl FnOnce() -> bool) -> Option<(bool, bool)> {
    let h = el0()?;
    #[cfg(feature = "wpa3")]
    let want_igtk = w3().mode != SEC_WPA2;
    #[cfg(not(feature = "wpa3"))]
    let want_igtk = false;
    let made = (h.group_new)(want_igtk, again);
    if !made {
        return None;
    }
    if !ready() {
        (h.keyx_done)();
        return None;
    }
    let made_ms = join_now_ms();
    use hal::wpasrvabi::keyx;
    let gtk_ok = (0..3).any(|_| set_key_keyx(keyx::SLOT_GTK, &[0; 6], 1));
    #[allow(unused_mut)]
    let mut both = gtk_ok;
    #[cfg(feature = "wpa3")]
    if want_igtk {
        let s = w3();
        s.igtk_set = false;
        let kinds = [(keyx::SLOT_IGTK, CRYPTO_ALGO_BIP), (keyx::SLOT_IGTK_CCM, CRYPTO_ALGO_AES_CCM)];
        for (slot, algo) in kinds.into_iter().cycle().take(4) {
            if set_key_keyx(slot, &[0; 6], 4) {
                s.igtk_set = true;
                s.igtk_algo = algo;
                break;
            }
        }
        hal::wpaauth::wipe(&mut s.igtk); // the KDE comes from el0-wpa now
        // Without the second key, broadcast management frames would still go out with the old. (A radio that never took one
        // serves without it, as before.)
        unsafe { IGTK_TAKEN |= s.igtk_set };
        both &= s.igtk_set || !unsafe { IGTK_TAKEN };
    }
    (h.keyx_done)();
    unsafe { AP_GTK = ([0; 16], 1) };
    unsafe {
        if both {
            (GROUP_MADE_MS, GROUP_OWED) = (Some(if again { GROUP_OWED.unwrap_or(made_ms) } else { made_ms }), None);
        } else if !again {
            GROUP_OWED = Some(made_ms);
        }
    }
    Some((gtk_ok, both))
}

/// The radio took a management group key at least once since the start.
#[cfg(feature = "wpa3")]
static mut IGTK_TAKEN: bool = false;
/// When the group keys in use were made (ms on the loop's clock); None: none by el0-wpa yet.
static mut GROUP_MADE_MS: Option<u64> = None;
pub fn group_made_ms() -> Option<u64> {
    unsafe { GROUP_MADE_MS }
}
/// Keys that were made then, and that stations may have been given since, are not (all) in the radio.
static mut GROUP_OWED: Option<u64> = None;

/// New group keys for everybody: made, then every station is disconnected (a broadcast), because none of them knows the
/// new keys, and then installed. In this order the disconnect still goes out with the management key the stations have: with
/// the new one, a station with protected management frames would drop it and stay, deaf to broadcasts. True only when all of
/// it worked. A failure to make them changes nothing for the stations. When only the install failed, the next call installs
/// the SAME keys and disconnects nobody: whoever joined in between was given them. `newer_than`: when a device was removed
/// last; keys from before that are not used again.
pub fn ap_group_renew(newer_than: u64) -> bool {
    if unsafe { WIPE_RESYNC.is_some() } {
        return false; // the server is being set up again: that makes new keys itself
    }
    if unsafe { GROUP_OWED }.is_some_and(|t| t > newer_than) {
        let r = ap_group_keys(true, || true);
        if r.is_none() {
            unsafe { GROUP_OWED = None }; // the server has them no more: from the beginning, at the next call
        }
        return r.is_some_and(|r| r.1);
    }
    ap_group_keys(false, || {
        let d = ap_deauth(&[0xff; 6], hal::rsnassoc::REASON_PREV_AUTH_NOT_VALID);
        d.via != 0 || d.gone
    }).is_some_and(|r| r.1)
}

pub fn ap_install_gtk(gtk: &[u8; 16], keyid: u8) -> bool {
    // S3b: with el0-wpa loaded the group keys are its own (this kernel-made GTK is not used)
    if el0().is_some() {
        return ap_group_keys_el0();
    }
    // S3d: an `el0_keys` kernel never installs a group key of its own (callers pass zeros): none until el0-wpa loads
    #[cfg(el0_keys)]
    {
        let _ = (gtk, keyid);
        false
    }
    #[cfg(not(el0_keys))]
    {
        unsafe { AP_GTK = (*gtk, keyid) }; // G-E: M3 carries the group key installed here
        // Metal 2026-09-11: the first SET right after WLC_UP+SET_SSID missed its reply (the
        // dcmd reply hunt through the post-UP event burst), the second succeeded — retry.
        for _ in 0..3 {
            if wlc_set_key(keyid as u32, gtk, &[0u8; 6], true) {
                return true;
            }
            delay(20_000);
        }
        false
    }
}

/// Take the BSS down (stop beaconing). Used when the AP cannot become serve-ready: a
/// BSS that advertises WPA2 but can never key a client must not keep beaconing.
pub fn ap_stop() -> bool { #[cfg(feature = "wlstat")] WL_STOPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    // G63 (metal 2026-12-02, experiment 5): a bare WLC_DOWN left the BSS configured, and the next WLC_UP brought it
    // back (see `ap_start_inner`). A restart onto a new chanspec within ~20 s of a station (re)joining then came back
    // on the OLD channel, while bss_info, the chanspec iovar and WLC_GET_CHANNEL all named the new one (the Pi saw the
    // old channel; reproduced 4/4, with no station 0/1). Tear the BSS down first, as the AP stop sequence of the
    // firmware interface does: the BSS off (bss_enable {bsscfg 0, enable 0}), an empty SSID, the radio down, not an AP
    // — so the next `ap_start` builds a new BSS on the configured chanspec. Each step is harmless with no BSS up (boot).
    let mut bb = [0u8; 32];
    let n = iovar_buf(b"bss", &[0u8; 8], &mut bb);
    let _ = bcdc_iovar_set(&bb[..n]);
    let _ = bcdc_dcmd(WLC_SET_SSID, BCDC_SET, &[0u8; 4], &mut []);
    let down = wlc_set_int(WLC_DOWN, 0);
    let _ = wlc_set_int(WLC_SET_AP, 0);
    down
}

// --- AP-side DHCP server + ARP responder (M-AP-DHCP): give an associated client a real
// lease so it leaves 169.254 and shows "connected". Inverts the STA DHCP client; same
// channel-2 encrypted data path (fw does CCMP once WPA2 keys are set; open for now).

/// Inside-side DHCP server state: the pure lease table in `dhcpd` (expiry, reclaim, RELEASE, identity).
pub use crate::dhcpd::{ApDhcp, LEASES as AP_LEASES};

/// Monotonic seconds (cntpct / cntfrq) — the DHCP lease clock.
pub fn now_secs() -> u64 {
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    ticks() / f.max(1)
}

/// Build an ARP reply: "`our_ip` is at `our_mac`", unicast to the requester.
fn build_arp_reply(buf: &mut [u8], our_mac: &[u8; 6], our_ip: &[u8; 4], req_mac: &[u8; 6], req_ip: &[u8; 4]) -> usize {
    for b in buf[..60].iter_mut() { *b = 0; }
    buf[0..6].copy_from_slice(req_mac);
    buf[6..12].copy_from_slice(our_mac);
    buf[12] = 0x08; buf[13] = 0x06;
    buf[14] = 0x00; buf[15] = 0x01; buf[16] = 0x08; buf[17] = 0x00;
    buf[18] = 6; buf[19] = 4; buf[20] = 0x00; buf[21] = 0x02; // op = reply
    buf[22..28].copy_from_slice(our_mac);
    buf[28..32].copy_from_slice(our_ip);
    buf[32..38].copy_from_slice(req_mac);
    buf[38..42].copy_from_slice(req_ip);
    60
}

/// Build a DHCP OFFER (mt=2) or ACK (mt=5) from server `our_ip` offering `offer_ip` to
/// `client_mac`. Broadcast at L2/L3 (the client has no IP yet). Returns the frame length.
fn build_dhcp_server(buf: &mut [u8], our_mac: &[u8; 6], client_mac: &[u8; 6], our_ip: &[u8; 4], offer_ip: &[u8; 4], dns: &[u8; 4], xid: &[u8; 4], mt: u8) -> usize {
    for b in buf[..360].iter_mut() { *b = 0; }
    let d = 42;
    buf[d] = 2; buf[d + 1] = 1; buf[d + 2] = 6; buf[d + 3] = 0; // op=BOOTREPLY
    buf[d + 4..d + 8].copy_from_slice(xid);
    buf[d + 10] = 0x80; // broadcast flag (reply goes to L2/L3 broadcast)
    let nak = mt == 6;
    if !nak {
        buf[d + 16..d + 20].copy_from_slice(offer_ip); // yiaddr
        buf[d + 20..d + 24].copy_from_slice(our_ip);   // siaddr
    }
    buf[d + 28..d + 34].copy_from_slice(client_mac); // chaddr
    buf[d + 236..d + 240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]); // magic
    let mut o = d + 240;
    buf[o] = 53; buf[o + 1] = 1; buf[o + 2] = mt; o += 3;
    if !nak {
        // (a NAK carries only the message type + server id, RFC 2131 §4.3.2)
        buf[o] = 1; buf[o + 1] = 4; buf[o + 2] = 255; buf[o + 3] = 255; buf[o + 4] = 255; buf[o + 5] = 0; o += 6; // mask /24
        buf[o] = 3; buf[o + 1] = 4; buf[o + 2..o + 6].copy_from_slice(our_ip); o += 6;   // router = us
        buf[o] = 6; buf[o + 1] = 4; buf[o + 2..o + 6].copy_from_slice(dns); o += 6; // DNS = the AP itself (Shield, ADR 0052)
        buf[o] = 51; buf[o + 1] = 4; buf[o + 2..o + 6].copy_from_slice(&(crate::dhcpd::LEASE_SECS as u32).to_be_bytes()); o += 6; // lease time
        buf[o] = 15; buf[o + 1] = 9; buf[o + 2..o + 11].copy_from_slice(b"home.arpa"); o += 11; // domain name (RFC 8375)
    }
    buf[o] = 54; buf[o + 1] = 4; buf[o + 2..o + 6].copy_from_slice(our_ip); o += 6;   // server id
    buf[o] = 255; o += 1;
    let mut total = o;
    if total < 42 + 300 { total = 42 + 300; }
    let udplen = (8 + (total - 42)) as u16;
    buf[34..36].copy_from_slice(&67u16.to_be_bytes());
    buf[36..38].copy_from_slice(&68u16.to_be_bytes());
    buf[38..40].copy_from_slice(&udplen.to_be_bytes());
    // L2-UNICAST to the client MAC (NOT ff:ff:..) so the fw encrypts the reply with the
    // per-station PTK — the proven path. A broadcast-dst reply would be GTK-encrypted, and
    // the metal evidence (OFFERs sent 'O' but no REQUEST 'K') shows the client can't decrypt
    // the AP's GTK-broadcast. L3 stays 255.255.255.255 so the pre-IP DHCP client accepts it.
    let bcast = [255u8, 255, 255, 255];
    fill_eth_ip(buf, our_mac, client_mac, our_ip, &bcast, 17, udplen as usize);
    let mut c = inet_csum(&buf[34..total], pseudo_sum(our_ip, &bcast, 17, udplen));
    if c == 0 { c = 0xffff; }
    buf[40..42].copy_from_slice(&c.to_be_bytes());
    total
}


/// M-AP-DHCP: serve one client's DORA + answer its ARP for the gateway, over the AP data path.
/// `our_mac` = the AP MAC (captured in `ap_start`); `our_ip`/`offer_ip` on a /24. Bounded.
pub fn ap_dhcp_serve(our_mac: &[u8; 6], our_ip: &[u8; 4], offer_ip: &[u8; 4], budget: u32, out: &mut ApDhcp) {
    let mut rx = [0u8; 2048];
    let mut pkt = [0u8; 400];
    let mut i = 0u32;
    let mut ack_deadline = 0u32; // once the lease ACK is sent, linger only briefly then return
    while i < budget {
        i += 1;
        // After leasing, return promptly: the persistent AP loop must get back to
        // ap_wait_assoc so a client's DISCONNECT+RECONNECT (a fresh WLC_E_ASSOC_IND on
        // channel 1) is caught — lingering here reads+discards that ch1 event and the
        // reconnect's 4-way is then never run (looks like a wrong password). ~15 reads
        // after the ACK still answer the client's gateway ARP.
        if ack_deadline != 0 && i >= ack_deadline { break; }
        if i % 16 == 0 { let _ = ensure_ht_avail(); }
        let (channel, _h, doff) = match read_sdpcm_frame(&mut rx) { Some(t) => t, None => continue };
        if channel != 2 { continue; }
        let bdc_doff = rx[doff + 3] as usize;
        let eth = doff + 4 + bdc_doff * 4;
        if eth + 14 > rx.len() { continue; }
        let et = u16::from_be_bytes([rx[eth + 12], rx[eth + 13]]);
        if et == 0x0806 {
            // ARP request for our gateway IP? (op=1, target-IP == our_ip)
            if eth + 42 <= rx.len() && rx[eth + 20] == 0x00 && rx[eth + 21] == 0x01 && &rx[eth + 38..eth + 42] == &our_ip[..] {
                let mut rmac = [0u8; 6];
                rmac.copy_from_slice(&rx[eth + 22..eth + 28]);
                let mut rip = [0u8; 4];
                rip.copy_from_slice(&rx[eth + 28..eth + 32]);
                let n = build_arp_reply(&mut pkt, our_mac, our_ip, &rmac, &rip);
                if sdpcm_data_tx(&pkt[..n]) { out.arp_replies += 1; dbg_putc(b'r'); }
            }
            continue;
        }
        if et != 0x0800 { continue; }
        let mut cmac = [0u8; 6];
        let mut xid = [0u8; 4];
        let mut req_ip = [0u8; 4];
        match parse_client_dhcp(&rx[eth..], &mut cmac, &mut xid, &mut req_ip) {
            1 => {
                out.discovers += 1;
                let n = build_dhcp_server(&mut pkt, our_mac, &cmac, our_ip, offer_ip, &[8u8, 8, 8, 8], &xid, 2); // OFFER
                if sdpcm_data_tx(&pkt[..n]) { out.offers_tx += 1; dbg_putc(b'O'); }
            }
            3 => {
                out.requests += 1;
                out.client_mac = cmac;
                let n = build_dhcp_server(&mut pkt, our_mac, &cmac, our_ip, offer_ip, &[8u8, 8, 8, 8], &xid, 5); // ACK
                if sdpcm_data_tx(&pkt[..n]) {
                    out.acks_tx += 1;
                    out.leased_ip = *offer_ip;
                    dbg_putc(b'K');
                    if ack_deadline == 0 { ack_deadline = i + 15; } // linger briefly, then return to the assoc-wait
                }
            }
            _ => {}
        }
    }
}

// ===========================================================================
// P11 M-AP2 — heqk as the WPA2 AUTHENTICATOR. The mirror of the STA supplicant
// (wpa_handshake): the AP sends M1(ANonce)/M3(GTK) and receives M2/M4. The FullMAC
// firmware makes beacons/auth/assoc; heqk runs the 4-way + installs per-station keys.
// Crypto proven host-side (P-wifi-crypto): wpa_ptk/wpa_mic_sha1/aes_wrap/wpa_gtk_kde.
// ===========================================================================

/// Per-handshake counters (ADR 0065 step 3a: the pure keyer's type).
pub type ApAuth = hal::wpakeyer::Auth;






/// Watch SDPCM channel-1 events for a client 802.11 association (`WLC_E_ASSOC_IND`) and return
/// the station MAC (brcmf_event_msg_be.addr @ ev+48). Bounded; None if none in the window.
pub fn ap_wait_assoc(budget: u32) -> Option<[u8; 6]> {
    let mut rx = [0u8; 2048];
    let mut i = 0u32;
    while i < budget {
        i += 1;
        if i % 16 == 0 {
            let _ = ensure_ht_avail();
        }
        let (channel, _h, doff) = match read_sdpcm_frame(&mut rx) { Some(t) => t, None => continue };
        if channel != 1 {
            continue;
        }
        let (et, status, sta) = match parse_ap_event(&rx, doff) { Some(t) => t, None => continue };
        // brcmfmac reports a new station only for a SUCCESS status (brcmf_notify_connect_
        // status_ap): a failed association also raises ASSOC_IND, and keying a station
        // that isn't there is a wasted handshake window.
        if (et == WLC_E_ASSOC_IND || et == WLC_E_REASSOC_IND) && status == 0 {
            dbg_putc(b'C');
            return Some(sta);
        } else if et == WLC_E_AUTH_IND {
            dbg_putc(b'H');
        }
    }
    None
}





/// Did the station's M2 RSNE (key data) advertise MFP-capable? ADR 0050 D4 step 5a: the walk runs in EL0.
#[cfg(not(el0_keys))]
fn m2_mfpc(m2: &[u8], body_off: usize) -> bool {
    crate::wanparse::m2_mfpc(m2, body_off)
}

// ===========================================================================
// The NON-BLOCKING authenticator (G-E, #1200), now the pure `hal::wpakeyer` state machine (ADR 0065 step 3a): this is
// only the driver glue — the TRNG ANonce, the M3 key data this BSS sends (RSNE / GTK / IGTK), the frame I/O, and the
// pairwise-key install + authorize. The same state machine runs in `el0-wifi` from step 3b; the M2 / M4 crypto here
// goes through the EL0 LAN-services server (ADR 0050 D4 step 5b), unchanged.
// ===========================================================================

pub const KEY_RESEND_MS: u64 = hal::wpakeyer::RESEND_MS;
pub const KEY_MAX_SENDS: u32 = hal::wpakeyer::MAX_SENDS;

/// A finished or abandoned handshake: the loop logs `auth` and acts on it.
#[derive(Clone, Copy)]
pub struct KeyDone {
    pub sta: [u8; 6],
    pub akm8: bool,
    /// The handshake used a cached PMKSA (PMKID in M1).
    pub cached: bool,
    pub auth: ApAuth,
}

/// What one received frame was to the authenticator.
pub enum KeyRx {
    NotOurs,
    /// A keying station's EAPOL-Key frame, handled (or a MIC-failed one, ignored like hostapd).
    Consumed,
    Done(KeyDone),
}

/// The in-kernel authenticator (ADR 0065 D5 fallback). Not compiled in an `el0_keys` build (S3d): there every
/// handshake runs in el0-wpa and, while it is down, new stations are not keyed (fails closed; keyed ones keep working).
#[cfg(not(el0_keys))]
static mut KEYER: hal::wpakeyer::Keyer = hal::wpakeyer::Keyer::new();

/// ADR 0065 step 3b: the authenticator in el0-wifi (set by the kernel when the server loads). Every call answers
/// None when the server is absent, faulted or in its restart backoff: the in-kernel `KEYER` then serves (D5).
#[derive(Clone, Copy)]
pub struct El0Keyer {
    pub start: fn(&hal::wpakeyer::Start, u64, &mut [u8]) -> Option<hal::wpakeyer::Out>,
    pub expect: fn(&[u8; 6]) -> Option<Option<(bool, u64)>>,
    pub eapol: fn(&[u8; 6], &[u8], u64, &mut [u8]) -> Option<hal::wpakeyer::Out>,
    pub tick: fn(u64, &mut [u8]) -> Option<hal::wpakeyer::Out>,
    pub abort: fn(&[u8; 6]),
    // steps 3c / 3d: the SAE responder + PMKSA cache (the SAE PMK never enters the kernel)
    pub sae_setup: fn(u8, bool, &[u8], &[u8]) -> bool,
    pub sae_rx: fn(&[u8; 6], &[u8; 6], u64, &[u8]) -> Option<hal::wifisrvabi::saemsg::SaeRx>,
    pub sae_keying: fn(&[u8; 6], u64, u8, Option<&hal::rsnassoc::AssocRsn>) -> Option<(hal::rsnassoc::Keying, bool, (u8, u64))>,
    pub key_start_sae: fn(&hal::wpakeyer::Start, u64, u8, &[u8; 16], &mut [u8]) -> Option<hal::wpakeyer::Out>,
    pub sae_forget: fn(&[u8; 6], u64, u8) -> Option<bool>,
    pub pmksa_remove: fn(&[u8; 6], bool),
    // step 4b-2b: one SDPCM frame read by el0-wifi over its SDHCI grant (None = read in-kernel)
    pub rx_read: fn(u32, u32, bool, bool, &mut [u8]) -> Option<(hal::sdio::RxRead, u32)>,
    // ADR 0067 E1: up to N frames read by el0-wifi into the RX ring in one call -> (frames to pop, stop code, drained,
    // blk_diag); then one pop per frame (None = no vectored read: use `rx_read`)
    pub rx_readv: fn(u32, bool, bool, u8) -> Option<(usize, u8, bool, u32)>,
    pub rx_vec_pop: fn(&mut [u8]) -> Option<usize>,
    // step 4c: one data frame built + written by el0-wifi with the kernel's sequence (None = write in-kernel)
    pub tx_data: fn(u8, u8, bool, &[u8]) -> Option<hal::sdio::TxWrite>,
    // ADR 0067 E1: queue a data frame with its sequence; then ONE call writes the queued frames -> (sent, a write failed)
    pub tx_vec_push: fn(u8, u8, bool, &[u8]) -> bool,
    pub tx_datav: fn(u8) -> Option<(usize, bool)>,
    // step 4d: one control request built + written by el0-wifi (None = write in-kernel)
    #[allow(clippy::type_complexity)]
    pub tx_ctl: fn(u8, u8, u32, u32, u16, usize, &[u8]) -> Option<bool>,
    // step 4g S2: el0-wpa was full-wiped (every secret gone): deauthenticate every station, re-provision the passphrase
    pub wpa_wiped: fn() -> bool,
    // step 4g S3c: install key-transfer slot (slot, station, key index) as WLC_SET_KEY via the bus server; zero the page
    pub key_install: fn(u8, u8, u16, u8, &[u8; 6], u32) -> Option<u32>,
    pub keyx_done: fn(),
    // step 4g S3b: new group keys in el0-wpa, from its DRBG (D-c; records in the key-transfer page)
    pub group_new: fn(bool, bool) -> bool,
    // step 4e: one slice of the firmware / NVRAM download written by el0-wifi (None = no server: write in-kernel)
    pub bp_write: fn(u32, &[u8]) -> Option<bool>,
    // step 4e-2: one register operation of a firmware reload run by el0-wifi (None = do it in-kernel)
    pub bp_reg: fn(u8, u8, u32, u32) -> Option<(bool, u32)>,
}

/// The SAE source the last `ap_keying` chose for a station whose PMK lives in el0-wifi: (sta, 1 fresh | 2 cached,
/// pmkid). `ap_key_start` hands it to the server instead of a PMK.
#[cfg(feature = "wpa3")]
static mut EL0_SAE_SRC: Option<([u8; 6], u8, [u8; 16])> = None;

/// When each station's current join began at the AP: its first authentication frame (open auth = firmware event 4,
/// or an SAE commit = event 188), cleared when it leaves (events 5/6/11/12) or is reported keyed. Lets the AP report
/// a reconnect's duration from its own clock, independent of the client's driver (metal 2026-11-17: the bench's USB
/// client loses its first SAE commit after a scan and retries 2 s later, which client-side timing counts).
static mut JOIN_T0: [([u8; 6], u64, bool); 16] = [([0; 6], 0, false); 16];

fn join_now_ms() -> u64 {
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    ticks() / (f / 1000).max(1)
}

fn note_auth_event(et: u32, sta: &[u8; 6]) {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(JOIN_T0) };
    match et {
        4 | 188 => {
            if t.iter().any(|e| e.0 == *sta && e.1 != 0) {
                return; // already timing this join (an SAE confirm, or a retried auth frame)
            }
            let now = join_now_ms().max(1);
            let slot = t.iter().position(|e| e.1 == 0).unwrap_or_else(|| (0..t.len()).min_by_key(|&i| t[i].1).unwrap_or(0));
            t[slot] = (*sta, now, et == 188);
        }
        5 | 6 | 11 | 12 => {
            for e in t.iter_mut().filter(|e| e.0 == *sta) {
                e.1 = 0;
            }
        }
        _ => {}
    }
}

/// A station just keyed: (ms since its first authentication frame, whether that was SAE), and stop timing it.
pub fn take_join_ms(sta: &[u8; 6]) -> Option<(u64, bool)> {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(JOIN_T0) };
    let e = t.iter_mut().find(|e| e.0 == *sta && e.1 != 0)?;
    let r = (join_now_ms().saturating_sub(e.1), e.2);
    e.1 = 0;
    Some(r)
}

/// Counter ticks -> milliseconds.
#[cfg(feature = "wpa3")]
fn ticks_to_ms(t: u64) -> u64 {
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    t / (f / 1000).max(1)
}
/// Push the installed security (mode, SSID, passphrase) to el0-wifi: called when the server loads, and by every
/// security install. `clear` = the credentials changed (drop its PMKSA cache).
#[cfg(feature = "wpa3")]
pub fn ap_sae_el0_sync(clear: bool) -> bool {
    let Some(h) = el0() else { return false };
    let st = w3();
    let mode = if st.mode == SEC_WPA2 { 0 } else { 1 };
    let t0 = ticks();
    let ok = (h.sae_setup)(mode, clear, &st.ssid[..st.ssid_len as usize], &st.pw[..st.pw_len as usize]);
    // S3a: the setup derives the H2E PT and the PBKDF2 PSK in el0-wpa — its cost on metal (el0-wpa's budget: 250 ms)
    crate::_print(format_args!(" [EL0-WPA] setup (mode {}, PT + WPA2 PMK derived in el0-wpa) ok={} in {} ms\n", mode, ok, ticks_to_ms(ticks().wrapping_sub(t0))));
    ok
}
pub static mut EL0_KEYER: Option<El0Keyer> = None;
/// M3.5d (bench feature `wifi-core`): el0-wifi runs as a stream on a core of its own. `settle(wait)` -> (frames to
/// rewind the SDPCM sequence by, terminate a write in the device); `hold` before a bus access of the driver's own;
/// `on` = the stream is serving now.
#[cfg(feature = "wifi-core")]
#[derive(Clone, Copy)]
pub struct El0Stream {
    pub settle: fn(bool) -> (u8, bool),
    pub hold: fn(),
    pub on: fn() -> bool,
    /// Free slots in the TX ring (the stream writes it out at the bus's pace).
    pub room: fn() -> usize,
}
#[cfg(feature = "wifi-core")]
pub static mut EL0_STREAM: Option<El0Stream> = None;
/// (driver line, direct bus accesses from it while the stream was serving); the last entry also counts the overflow.
#[cfg(feature = "wifi-core")]
pub static mut BUS_DIRECT: [(u32, u32); 8] = [(0, 0); 8];
/// Make the sequence true before it is read: frames the stream accepted and did not send are taken back (and a write
/// that may have been cut off is terminated in the device). `wait`: let it finish what is queued first.
#[cfg(feature = "wifi-core")]
fn tx_settle(wait: bool) {
    let Some(h) = (unsafe { *core::ptr::addr_of!(EL0_STREAM) }) else { return };
    let (rewind, terminate) = (h.settle)(wait);
    unsafe { TX_SEQ = TX_SEQ.wrapping_sub(rewind) };
    if terminate {
        let _ = bus().txfail();
        sync_diag();
        unsafe { AP_DIAG[4] += 1 };
    }
}
/// Frames the stream's TX ring can take now (no stream: no limit). A full ring is "wait", as an exhausted credit
/// window is: the frame stays queued in the kernel. (Metal 2026-12-05: counted as a failed write, a full ring made
/// the AP loop drop the head frame - 2,034 drops in a run, 94 Mbps against 103.)
#[cfg(feature = "wifi-core")]
fn stream_room() -> usize {
    match unsafe { *core::ptr::addr_of!(EL0_STREAM) } {
        Some(h) if (h.on)() => (h.room)(),
        _ => usize::MAX,
    }
}
#[cfg(feature = "wifi-core")]
fn stream_on() -> bool {
    !unsafe { RADIO_OFF } && unsafe { *core::ptr::addr_of!(EL0_STREAM) }.is_some_and(|h| (h.on)())
}
/// The SDIO core's backplane base (the stream's read parameter).
#[cfg(feature = "wifi-core")]
pub fn sdio_core() -> u32 {
    sdio_core_base()
}
/// Handshakes the driver started in EL0 and has not seen finish (so the loop does not cross into EL0 to tick an idle
/// authenticator: metal k3b made ~30 k idle EL0 calls / s before this). Cleared when the server stops answering.
static mut EL0_PENDING: u32 = 0;
/// When the EL0 authenticator was last ticked (resends are due at 1 s; a 100 ms tick is plenty).
static mut EL0_TICK_MS: u64 = 0;
fn el0_pending_add(d: i32) {
    unsafe { EL0_PENDING = (EL0_PENDING as i64 + d as i64).clamp(0, 64) as u32 };
}

fn el0() -> Option<El0Keyer> {
    unsafe { *core::ptr::addr_of!(EL0_KEYER) }
}

/// Set by the bridge when a data-frame write in el0-wifi faulted / timed out: the write may have been cut off.
pub static mut EL0_TX_LOST: bool = false;

/// Who is keying `sta`: (in EL0?, (Secure, replay)).
fn key_expect(sta: &[u8; 6]) -> Option<(bool, (bool, u64))> {
    if let Some(Some(e)) = el0().and_then(|h| (h.expect)(sta)) {
        return Some((true, e));
    }
    #[cfg(not(el0_keys))]
    return keyer().expect(sta).map(|e| (false, e));
    #[cfg(el0_keys)]
    None
}

#[cfg(not(el0_keys))]
fn keyer() -> &'static mut hal::wpakeyer::Keyer {
    unsafe { &mut *core::ptr::addr_of_mut!(KEYER) }
}

/// The M2 / M4 crypto through the EL0 LAN-services server (in-kernel when it is absent, D5).
#[cfg(not(el0_keys))]
struct DriverCrypto;
#[cfg(not(el0_keys))]
impl hal::wpakeyer::KeyCrypto for DriverCrypto {
    fn m2(&mut self, pmk: &[u8; 32], aa: &[u8; 6], spa: &[u8; 6], anonce: &[u8; 32], akm8: bool, m2: &[u8]) -> Option<[u8; 48]> {
        crate::wanparse::sta_m2(pmk, aa, spa, anonce, akm8, m2)
    }
    fn m4(&mut self, kck: &[u8; 16], akm8: bool, m4: &[u8]) -> bool {
        crate::wanparse::sta_m4(kck, akm8, m4)
    }
    fn m2_mfpc(&mut self, m2: &[u8], body_off: usize) -> bool {
        m2_mfpc(m2, body_off)
    }
}

/// Stations with a handshake in progress in the in-kernel copy (the loop's health line).
pub fn ap_key_pending() -> usize {
    #[cfg(not(el0_keys))]
    return keyer().pending();
    #[cfg(el0_keys)]
    0
}

/// What M3 carries for this BSS: the RSNE (‖ RSNXE) it beacons, the GTK installed at AP start, and in the WPA3 modes
/// the IGTK KDE (added only for a station that negotiates PMF).
fn key_data() -> hal::wpakeyer::KeyData {
    let mut rsne = [0u8; 40];
    #[allow(unused_mut)]
    let mut rl = RSN_IE_PSK_CCMP.len();
    rsne[..rl].copy_from_slice(&RSN_IE_PSK_CCMP);
    #[allow(unused_mut)]
    let mut igtk = None;
    #[cfg(feature = "wpa3")]
    if w3().mode != SEC_WPA2 {
        if w3().bcn_ie_len == 0 && !w3().bcn_join_retry {
            w3().bcn_join_retry = true; // once per bring-up, never a control round-trip before every M3
            let _ = wpa3_read_beacon_ies();
        }
        let s3 = w3();
        if s3.bcn_ie_len > 0 {
            // exactly what the firmware beacons (RSNE ‖ RSNXE)
            rl = (s3.bcn_ie_len as usize).min(40);
            rsne[..rl].copy_from_slice(&s3.bcn_ie[..rl]);
        } else {
            // batch 43: wpa_supplicant deauths with reason 17 unless M3 also repeats the RSNXE `f4 01 20`
            let mut r = [0u8; 40];
            rl = wpa3_rsne(&mut r).min(40);
            rsne[..rl].copy_from_slice(&r[..rl]);
        }
        if !s3.m3_src_logged {
            s3.m3_src_logged = true;
            crate::_print(format_args!(" [WPA3] M3 RSNE source: {} ({} B)\n",
                if s3.bcn_ie_len > 0 { "beacon read back" } else { "built" }, rl));
        }
        let mut k = [0u8; 30];
        let _ = igtk_kde(&mut k);
        igtk = Some(k);
    }
    let (gtk, gtk_keyid) = unsafe { *core::ptr::addr_of!(AP_GTK) };
    hal::wpakeyer::KeyData { rsne, rsne_len: rl, gtk, gtk_keyid, igtk_kde: igtk }
}

/// Start (or restart, on a re-association) the 4-way for `sta`: fresh ANonce, the station's old pairwise key removed,
/// M1 sent. Returns false when the TRNG failed (fail-closed: nothing sent).
pub fn ap_key_start(ap_mac: &[u8; 6], sta: &[u8; 6], pmk: &[u8; 32], akm8: bool, pmkid: Option<&[u8; 16]>, now_ms: u64) -> bool {
    let mut anonce = [0u8; 32];
    for k in 0..4 {
        match crate::rng200::next_word_strict() {
            Some(w) => anonce[k * 8..k * 8 + 8].copy_from_slice(&w.to_le_bytes()),
            None => return false,
        }
    }
    // A station that re-associates while the fw still holds its PREVIOUS pairwise key would get our unicast M1
    // encrypted under the old PTK and drop it; hostapd removes the STA key on (re)assoc (WLC_SET_KEY, len 0).
    let _ = wlc_set_key(0, &[], sta, false);
    // S3d: in an `el0_keys` build the kernel has no PMK to give (callers pass zeros; never copied in)
    #[cfg(el0_keys)]
    let pmk = {
        let _ = pmk;
        &[0u8; 32]
    };
    let mut st = hal::wpakeyer::Start { sta: *sta, aa: *ap_mac, pmk: *pmk, akm8, pmkid: pmkid.copied(), anonce, kd: key_data() };
    let mut out = [0u8; hal::wpakeyer::FRAME_MAX];
    // the EL0 authenticator first (ADR 0065 step 3b); the in-kernel copy when it cannot answer
    #[cfg(not(el0_keys))]
    keyer().abort(sta);
    // a station keyed from an SAE PMK that lives in el0-wifi (step 3d): the server supplies the PMK itself
    #[cfg(feature = "wpa3")]
    let via_sae = unsafe { (*core::ptr::addr_of_mut!(EL0_SAE_SRC)).take() }.filter(|x| x.0 == *sta && akm8);
    #[cfg(not(feature = "wpa3"))]
    let via_sae: Option<([u8; 6], u8, [u8; 16])> = None;
    // ADR 0065 step 4g S3a: a WPA2-PSK station is keyed from el0-wpa's OWN PMK (source 3; it derived it from the
    // passphrase at setup): the kernel's PMK never crosses. The kernel copy below stays the D5 fallback until S3d.
    #[cfg(feature = "wpa3")]
    let src = via_sae.map(|(_, k, p)| (k, p)).or(if akm8 { None } else { Some((3u8, [0u8; 16])) });
    #[cfg(not(feature = "wpa3"))]
    let src = via_sae.map(|(_, k, p)| (k, p));
    let el0r = match src {
        Some((k, p)) => {
            let mut st0 = st;
            st0.pmk = [0; 32];
            el0().and_then(|h| (h.key_start_sae)(&st0, now_ms, k, &p, &mut out))
        }
        #[cfg(not(el0_keys))]
        None => el0().and_then(|h| (h.start)(&st, now_ms, &mut out)),
        // S3d: an SAE station with no SAE source in el0-wpa has no PMK anywhere: nothing to key it from
        #[cfg(el0_keys)]
        None => Some(hal::wpakeyer::Out::None),
    };
    let r = match el0r {
        Some(r) => {
            if matches!(r, hal::wpakeyer::Out::Send(_)) {
                el0_pending_add(1);
            } else if let hal::wpakeyer::Out::Failed(_) = r {
                crate::_print(format_args!(" [EL0-WIFI] {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}: no SAE PMK in el0-wifi for this keying (expired?) — not started; the station redoes SAE\n",
                    sta[0], sta[1], sta[2], sta[3], sta[4], sta[5]));
            }
            r
        }
        // the PMK is in el0-wifi and it cannot answer: no handshake (never a zero PMK); the station times out, redoes SAE
        None if via_sae.is_some() => hal::wpakeyer::Out::None,
        #[cfg(not(el0_keys))]
        None => keyer().start(st, now_ms, &mut out),
        // S3d: el0-wpa is down (fault backoff / not loaded): this station is not keyed — it times out and re-joins
        // (fail-closed, design D-b). Stations already keyed keep their keys in the chip.
        #[cfg(el0_keys)]
        None => {
            crate::_print(format_args!(" [EL0-WPA] {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}: el0-wpa unavailable — not keyed (no in-kernel fallback); it re-joins\n",
                sta[0], sta[1], sta[2], sta[3], sta[4], sta[5]));
            hal::wpakeyer::Out::None
        }
    };
    if let hal::wpakeyer::Out::Send(n) = r {
        let _ = sdpcm_data_tx(&out[..n]);
    }
    hal::wpaauth::wipe(&mut out);
    hal::wpaauth::wipe(&mut st.pmk);
    hal::wpaauth::wipe(&mut st.kd.gtk);
    dbg_putc(b'1');
    true
}

/// The station left: forget its handshake.
pub fn ap_key_abort(sta: &[u8; 6]) {
    if let Some(h) = el0() {
        if let Some(Some(_)) = (h.expect)(sta) {
            el0_pending_add(-1);
        }
        (h.abort)(sta);
    }
    #[cfg(not(el0_keys))]
    keyer().abort(sta);
}

/// Cheap pre-filter (no EL0 call): an EAPOL frame (ethertype 0x888E) whose source is a keying station.
fn key_candidate(rx: &[u8], ch: u8, doff: usize) -> Option<[u8; 6]> {
    if ch != 2 || doff + 4 > rx.len() {
        return None;
    }
    let eth = doff + 4 + (rx[doff + 3] as usize) * 4;
    let h = rx.get(eth..eth + 14)?;
    if h[12..14] != [0x88, 0x8e] {
        return None;
    }
    let mut sta = [0u8; 6];
    sta.copy_from_slice(&h[6..12]);
    key_expect(&sta).map(|_| sta)
}

/// Install a keyed station's pairwise key and authorize it; the handshake's report.
fn key_install(d: hal::wpakeyer::Done, mut tk: [u8; 16]) -> KeyDone {
    let mut auth = d.auth;
    // flags 0 as brcmfmac's pairwise add_key (the PRIMARY flag belongs to the group key, installed at AP start).
    // The firmware's reply to this SET is sometimes missed (metal: 23 handshakes `ptk_set=false authorized=true`):
    // retry like the group-key install (a repeated SET of the same key is idempotent).
    // S3c: a zero TK = el0-wpa keyed it and left the key in the key-transfer page: the bus server installs it from there
    // (the kernel never holds it), then the page is zeroed. A real TK = the in-kernel fallback keyed it (D5, until S3d).
    let _wait = KeyingWait::new(); // also covers the firmware PMKSA-list update below (metal S4: an 819 ms wait there)
    if tk == [0u8; 16] && el0().is_some() {
        auth.ptk_set = (0..3).any(|_| set_key_keyx(hal::wpasrvabi::keyx::SLOT_TK, &d.sta, 0));
        if let Some(h) = el0() {
            (h.keyx_done)();
        }
    } else {
        // S3d: an `el0_keys` kernel never installs a key it holds (there is none: a TK here would be a server bug)
        #[cfg(not(el0_keys))]
        {
            auth.ptk_set = (0..3).any(|_| wlc_set_key(0, &tk, &d.sta, false));
        }
        #[cfg(el0_keys)]
        {
            auth.ptk_set = false;
        }
    }
    hal::wpaauth::wipe(&mut tk);
    dbg_putc(b'P');
    // AUTHORIZE: with a HOST authenticator the firmware keeps the station's 802.1X port blocked until told. The
    // "authorize" iovar is tried only if the ioctl is refused (each dcmd can discard queued data frames).
    let (mut ok, mut st) = bcdc_dcmd(WLC_SCB_AUTHORIZE, BCDC_SET, &d.sta, &mut []);
    // R7 (metal 2026-11-22): a request that never reached the firmware (no credit / the write failed) is SENT AGAIN —
    // the authorize iovar fallback alone did not authorize the station on this firmware (the drop-authorize proof:
    // iovar tried, not authorized, the join's authorization lost)
    if !ok && unsafe { DCMD_NOT_SENT } {
        (ok, st) = bcdc_dcmd(WLC_SCB_AUTHORIZE, BCDC_SET, &d.sta, &mut []);
        unsafe {
            AUTH_RESEND.0 += 1;
            if ok {
                AUTH_RESEND.1 += 1;
            }
        }
    }
    auth.authorized = ok;
    // the iovar when the firmware REFUSED the ioctl (a BCDC error status) or never got it (R7: no credit / the write
    // failed); a reply that did not come in time (status 0, sent) is a late reply to a request the firmware applies —
    // a second wait would only lengthen the loop gap
    if !ok && (st != 0 || unsafe { DCMD_NOT_SENT }) {
        let mut ab = [0u8; 32];
        let na = iovar_buf(b"authorize", &d.sta, &mut ab);
        let (iok, ist) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &ab[..na], &mut []);
        auth.authorized = iok;
        unsafe {
            AUTH_IOVAR.0 += 1;
            if iok {
                AUTH_IOVAR.1 += 1;
            }
            AUTH_IOVAR.2 = ist;
        }
    }
    dbg_putc(b'A');
    #[cfg(feature = "wpa3")]
    if d.akm8 {
        wpa3_drop_pmksa(&d.sta); // keyed: the association no longer needs this station's PMKSA
    }
    KeyDone { sta: d.sta, akm8: d.akm8, cached: d.cached, auth }
}

/// One SDPCM frame from `ap_poll`: a keying station's M2 / M4 advances its handshake.
pub fn ap_key_rx(rx: &[u8], ch: u8, doff: usize) -> KeyRx {
    let Some(sta) = key_candidate(rx, ch, doff) else { return KeyRx::NotOurs };
    let Some((in_el0, (secure, replay))) = key_expect(&sta) else { return KeyRx::NotOurs };
    let mut buf = [0u8; 512];
    let n = match eapol_match(rx, ch, doff, &sta, secure, replay, Some(&mut buf)) {
        Some(KeyWait::Got(n)) => n,
        _ => return KeyRx::NotOurs, // not the EAPOL-Key we wait for (the loop sees the frame as data, as before)
    };
    let mut out = [0u8; hal::wpakeyer::FRAME_MAX];
    let now = KEY_NOW_MS.load(core::sync::atomic::Ordering::Relaxed);
    let r = if in_el0 {
        // a fault forgets the server's handshakes: this station's 4-way times out and it re-associates
        match el0().and_then(|h| (h.eapol)(&sta, &buf[..n], now, &mut out)) {
            Some(r) => {
                if matches!(r, hal::wpakeyer::Out::Keyed { .. } | hal::wpakeyer::Out::Failed(_)) {
                    el0_pending_add(-1);
                }
                r
            }
            None => {
                unsafe { EL0_PENDING = 0 };
                hal::wpakeyer::Out::None
            }
        }
    } else {
        #[cfg(not(el0_keys))]
        {
            keyer().on_eapol(&sta, &buf[..n], now, &mut DriverCrypto, &mut out)
        }
        #[cfg(el0_keys)]
        hal::wpakeyer::Out::None
    };
    hal::wpaauth::wipe(&mut buf);
    let res = match r {
        hal::wpakeyer::Out::Send(k) => {
            dbg_putc(if secure { b'4' } else { b'3' });
            let _ = sdpcm_data_tx(&out[..k]);
            KeyRx::Consumed
        }
        hal::wpakeyer::Out::Keyed { done, tk } => KeyRx::Done(key_install(done, tk)),
        hal::wpakeyer::Out::Failed(d) => KeyRx::Done(KeyDone { sta: d.sta, akm8: d.akm8, cached: d.cached, auth: d.auth }),
        hal::wpakeyer::Out::None => KeyRx::Consumed,
    };
    hal::wpaauth::wipe(&mut out);
    res
}

/// The loop's clock for the keyer (set by `ap_key_tick`; M3's send time is stamped from it).
static KEY_NOW_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Once per loop iteration: retransmit an unanswered M1 / M3 after KEY_RESEND_MS (replay+1 each send, as hostapd);
/// after KEY_MAX_SENDS unanswered sends the handshake is abandoned and returned.
pub fn ap_key_tick(now_ms: u64) -> Option<KeyDone> {
    KEY_NOW_MS.store(now_ms, core::sync::atomic::Ordering::Relaxed);
    // ADR 0065 step 4g S2: the security server was full-wiped — its handshakes, SAE state and PMKSA cache are gone.
    // Safe re-authentication: every station is deauthenticated (broadcast) and the passphrase re-provisioned.
    if el0().is_some_and(|h| (h.wpa_wiped)()) {
        let d = ap_deauth(&[0xff; 6], hal::rsnassoc::REASON_INVALID_PMKID);
        unsafe {
            EL0_PENDING = 0;
            WIPE_RESYNC = Some(now_ms);
            WIPE_TRY_MS = 0;
        }
        // every PMKSA is gone: the firmware's list too (a stale PMKID must never match there)
        #[cfg(feature = "wpa3")]
        let _ = fw_pmksa_clear();
        crate::_print(format_args!(" [EL0-WPA] security server full-wiped: every station deauthenticated (via {} status {} gone={}); re-provisioning the passphrase and new group keys once el0-wpa is back — stations re-authenticate in full\n", d.via, d.bcme, d.gone));
    }
    // S4 metal: the re-provisioning after a wipe is RETRIED until it lands (the server is in its restart backoff right
    // after the fault: one attempt there left el0-wpa with no passphrase and no station could ever key again)
    if let Some(t0) = unsafe { WIPE_RESYNC } {
        if el0().is_some() && now_ms.wrapping_sub(unsafe { WIPE_TRY_MS }) >= 200 {
            unsafe { WIPE_TRY_MS = now_ms };
            #[cfg(feature = "wpa3")]
            let synced = ap_sae_el0_sync(true);
            #[cfg(not(feature = "wpa3"))]
            let synced = true;
            if synced {
                let g = ap_group_keys_el0(); // new group keys too: the old ones died with the wiped server
                if g {
                    unsafe { WIPE_RESYNC = None };
                    #[cfg(feature = "wpa3")]
                    let igtk = if w3().mode == SEC_WPA2 { "no IGTK (WPA2)" } else if w3().igtk_set { "IGTK installed" } else { "IGTK FAILED" };
                    #[cfg(not(feature = "wpa3"))]
                    let igtk = "no IGTK (WPA2)";
                    crate::_print(format_args!(" [EL0-WPA] re-provisioned after the full wipe: passphrase re-provisioned=true, new group keys installed=true, {} ({} ms after the wipe)\n", igtk, now_ms.wrapping_sub(t0)));
                }
            }
        }
    }
    let mut out = [0u8; hal::wpakeyer::FRAME_MAX];
    // the EL0 authenticator is ticked only while it has handshakes, and at most every 100 ms
    let due = unsafe { EL0_PENDING > 0 && now_ms.wrapping_sub(EL0_TICK_MS) >= 100 };
    let el0r = if due {
        unsafe { EL0_TICK_MS = now_ms };
        match el0().and_then(|h| (h.tick)(now_ms, &mut out)) {
            Some(r) => Some(r),
            None => {
                unsafe { EL0_PENDING = 0 };
                None
            }
        }
    } else {
        None
    };
    if matches!(el0r, Some(hal::wpakeyer::Out::Failed(_))) {
        el0_pending_add(-1);
    }
    let r = match el0r {
        #[cfg(not(el0_keys))]
        Some(hal::wpakeyer::Out::None) | None => keyer().tick(now_ms, &mut out),
        #[cfg(el0_keys)]
        Some(hal::wpakeyer::Out::None) | None => hal::wpakeyer::Out::None,
        Some(r) => r,
    };
    let res = match r {
        hal::wpakeyer::Out::Send(n) => {
            let _ = sdpcm_data_tx(&out[..n]);
            None
        }
        hal::wpakeyer::Out::Failed(d) => Some(KeyDone { sta: d.sta, akm8: d.akm8, cached: d.cached, auth: d.auth }),
        _ => None,
    };
    hal::wpaauth::wipe(&mut out);
    res
}

/// S4: a full wipe whose re-provisioning (passphrase + new group keys) has not landed yet: Some(when it happened).
static mut WIPE_RESYNC: Option<u64> = None;
static mut WIPE_TRY_MS: u64 = 0;

/// The group key M3 carries (set when the AP installs it at start).
static mut AP_GTK: ([u8; 16], u8) = ([0; 16], 1);

/// One WiFi poll for the AP serve loop: what arrived, if anything. Costs ~100 µs when
/// nothing is pending (the `I_HMB_FRAME_IND` peek) instead of a 1.5 s dry read.
pub enum ApEvent {
    Idle,
    /// A station (re)associated successfully — run the authenticator for it.
    Assoc([u8; 6]),
    /// A station left (DEAUTH/DISASSOC indication).
    Leave([u8; 6]),
    /// A channel-2 data frame from a station: (ethernet offset, length) inside `rx`.
    Data(usize, usize),
    /// Some other frame (an event we don't act on) — counted, ignored.
    Other,
    /// WPA3: a station's SAE Authentication frame (event 188); the value is the event-message offset in `rx`
    /// for `ap_sae_rx`.
    Sae(usize),
    /// G-E: a station's 4-way finished (keyed, or its M2 / M4 could not continue) on this frame.
    Keyed(KeyDone),
    /// G-E: a keying station's EAPOL-Key frame, consumed by the authenticator.
    Eapol,
    /// G64: the firmware completed its own channel switch (event 80); the value is the event status.
    Csa(u32),
}

/// Keep the 43455's backplane HT clock alive while the serve loop idles (the chip drops HT
/// after ~150 ms of a silent bus; the old read loops did this every 16 reads).
pub fn ap_keepalive() {
    let _ = ensure_ht_avail();
}

/// Transmit one ethernet frame to a station over the AP data path (fw encrypts with the
/// per-station PTK when the L2 dst is that station's MAC — the proven path).
pub fn ap_tx(eth: &[u8]) -> bool {
    sdpcm_data_tx(eth)
}

/// ADR 0067 E1 (feature `wifi-vec`): frames queued for the vectored write in progress.
#[cfg(feature = "wifi-vec")]
static mut TXV_QUEUED: u8 = 0;
/// The most data frames one vectored write carries (<= `hal::wifisrvabi::VEC_MAX`).
#[cfg(feature = "wifi-vec")]
const TXV_BATCH: u8 = 8;
/// How many data frames a vectored write could take right now: the firmware's credit window (less the control
/// reserve), capped at the batch size; 0 = use the single-frame path (no server, no credit, flow control on).
#[cfg(feature = "wifi-vec")]
pub fn txv_room() -> usize {
    if unsafe { RADIO_OFF } || el0().is_none() || unsafe { FC_MASK } != 0 {
        return 0;
    }
    #[cfg(feature = "wifi-core")]
    tx_settle(false);
    let d = credit_avail();
    if (d & 0x80) != 0 || d <= TXCTL_CREDITS {
        return 0;
    }
    #[cfg(feature = "wifi-core")]
    return ((d - TXCTL_CREDITS) as usize).min(TXV_BATCH as usize).min(stream_room());
    #[cfg(not(feature = "wifi-core"))]
    ((d - TXCTL_CREDITS) as usize).min(TXV_BATCH as usize)
}
/// Queue one frame for the vectored write (its sequence = the next after the frames already queued).
#[cfg(feature = "wifi-vec")]
pub fn txv_push(eth: &[u8]) -> bool {
    let Some(h) = el0() else { return false };
    let q = unsafe { TXV_QUEUED };
    if q >= TXV_BATCH {
        return false;
    }
    let seq = unsafe { TX_SEQ }.wrapping_add(q);
    let ok = (h.tx_vec_push)(seq, unsafe { CUR_IF } & 0x0f, cfg!(feature = "wifi-bigtx"), eth);
    if ok {
        unsafe { TXV_QUEUED = q + 1 };
    }
    ok
}
/// Write the queued frames in ONE call into el0-wifi. Returns how many were sent, in order from the first queued; the
/// sequence advances by exactly that (as the single-frame path: only on Sent). The caller keeps every frame that was
/// not sent and sends it again.
#[cfg(feature = "wifi-vec")]
pub fn txv_commit() -> usize {
    let q = unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(TXV_QUEUED), 0) };
    if q == 0 {
        return 0;
    }
    let t0 = ticks();
    let r = el0().and_then(|h| (h.tx_datav)(q));
    prof_add(0, t0);
    let (sent, failed) = r.unwrap_or((0, false));
    if failed {
        // a write that failed or was cut short by a fault is terminated in the device (brcmfmac's TX-error path)
        let _ = bus().txfail();
        sync_diag();
        unsafe { AP_DIAG[4] += 1 };
    }
    unsafe { TX_SEQ = TX_SEQ.wrapping_add(sent.min(q as usize) as u8) };
    sent.min(q as usize)
}

/// Is there SDPCM TX credit right now? Credits (the firmware's tx window) are refreshed
/// ONLY by reading frames — metal 2026-10-09: a burst of WAN replies un-NATed between two
/// WiFi reads exhausted the window and every `ap_tx` failed (`wifi_tx_fail` 5→20, the
/// phone never got its SYN-ACKs). The serve loop queues deliveries while this is false and
/// flushes after the next read (brcmfmac does the same: packets wait for a credit update).
pub fn tx_credit_ok() -> bool {
    data_ok() && unsafe { FC_MASK } == 0
}

/// brcmfmac reserves TXCTL_CREDITS (2) for control frames (sdio.c data_ok). heqk reserves them
/// ALWAYS (simpler than "only while a control frame is pending", and heqk's control path is
/// synchronous): data never takes the last 2 credits, so a control request — the stall snapshot's
/// pktcnts / sta_info — can still reach the firmware when data has exhausted the window.
const TXCTL_CREDITS: u8 = 2;
fn data_ok() -> bool {
    #[cfg(feature = "wifi-core")]
    {
        tx_settle(false);
        if stream_room() == 0 {
            return false;
        }
    }
    let d = credit_avail();
    (d & 0x80) == 0 && d > TXCTL_CREDITS
}

/// Set after a successful read: the firmware raises I_HMB_FRAME_IND for the FIRST queued
/// frame and the read W1Cs it — the rest of the queue does NOT re-raise it (brcmfmac's
/// `readframes` drains until an empty tag for this reason). Metal 2026-09-11: a
/// peek-gated one-frame-per-poll pump froze after the first lease (wifi_frames stuck at
/// 36, no DEAUTH/ASSOC ever seen again) — the reconnect regression. So once a frame is
/// read, keep reading unconditionally until a dry pass.
static mut AP_DRAIN: bool = false;

// ---- Deferred station frames (peer review 2026-11-06 COR-M4) ----
// A control request issued while the AP serves (the TX-stall kick, the channel readback) reads frames
// until its reply arrives; the station DATA (ch 2) and EVENT (ch 1) frames it reads on the way — incl.
// whole superframes' sub-frames — used to be DISCARDED (lost uplink TCP ACKs, even a missed assoc /
// deauth event). While the serve loop runs they are parked here and ap_poll delivers them first, in
// order. Off during bring-up, so a stale scan event can never surface later.
const DEFER_N: usize = 64; // metal 2026-11-07: 16 overflowed 48x under a speed test (a control request reads many frames)
static mut DEFER: hal::defer::DeferRing<DEFER_N, 2048> = hal::defer::DeferRing::new();
/// [parked, delivered, dropped because the ring was full]
pub fn defer_diag() -> [u32; 3] {
    unsafe { (*core::ptr::addr_of!(DEFER)).diag }
}

/// Enable parking of station frames read by control requests (the AP serve loop turns it on).
pub fn set_defer(on: bool) {
    unsafe { (*core::ptr::addr_of_mut!(DEFER)).set(on) }
}

fn defer_push(rx: &[u8], ch: u8, len: u16, doff: usize) {
    unsafe { (*core::ptr::addr_of_mut!(DEFER)).push(rx, ch, len, doff) }
}

fn defer_pop(rx: &mut [u8]) -> Option<(u8, u16, usize)> {
    unsafe { (*core::ptr::addr_of_mut!(DEFER)).pop(rx) }
}

/// `force` = read unconditionally (a cheap ~2 ms dry pass) — the liveness net the caller
/// applies every ~250 ms so a lost or never-raised indication can stall the pump for at
/// most that long.
pub fn ap_poll(rx: &mut [u8], force: bool) -> ApEvent {
    // Frames a control request parked on the way to its reply come first, in order (COR-M4).
    let (ch, hw_len, doff) = if let Some(t) = defer_pop(rx) {
        t
    } else {
    let draining = unsafe { AP_DRAIN };
    if !(force || draining || sdpcm_frame_pending()) {
        return ApEvent::Idle;
    }
    // NON-BLOCKING read (max_dry 0): one header read, no sleep. The profiler (metal 2026-11-05, img
    // 31e5466) showed the AP loop ~80% asleep in this call's 1-ms dry-poll delays (rx_dry ~2 ms each,
    // rx_frame ~0.8 ms avg) while TX took 40 us/frame with credit available — capping the AP at ~3,000
    // frames/s (~36 Mbps). brcmfmac's dpc never sleeps in the read path; the pump loop re-polls.
    match read_sdpcm_frame_dry(rx, 0) {
        Some(t) => {
            unsafe { AP_DRAIN = true };
            t
        }
        None => {
            unsafe { AP_DRAIN = false };
            return ApEvent::Idle;
        }
    }
    };
    if ch == 1 {
        #[cfg(feature = "wpa3probe")]
        {
            // every event: type, status, reason, auth_type, datalen, addr + the first 40 data bytes (an SAE commit
            // handed to the host shows up here as an auth frame / EXT_AUTH event)
            let ev = doff + 4 + (*rx.get(doff + 3).unwrap_or(&0) as usize) * 4;
            let n = unsafe { PROBE_EVENTS };
            if n < 400 && ev + 72 <= rx.len() {
                unsafe { PROBE_EVENTS += 1 };
                let rd = |o: usize| u32::from_be_bytes([rx[ev + o], rx[ev + o + 1], rx[ev + o + 2], rx[ev + o + 3]]);
                let (et, st, rs, at, dl) = (rd(28), rd(32), rd(36), rd(40), rd(44));
                if et != WLC_E_ESCAN_RESULT {
                    crate::_print(format_args!(" [WPA3-PROBE] ev#{} type={} status={} reason={} auth_type={} datalen={} addr={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} data=",
                        n, et, st, rs, at, dl, rx[ev + 48], rx[ev + 49], rx[ev + 50], rx[ev + 51], rx[ev + 52], rx[ev + 53]));
                    let d0 = ev + 72;
                    for i in 0..(dl as usize).min(40) {
                        if let Some(b) = rx.get(d0 + i) {
                            crate::_print(format_args!("{:02x}", b));
                        }
                    }
                    crate::_print(format_args!("\n"));
                }
            }
        }
        {
            let ev = doff + 4 + (*rx.get(doff + 3).unwrap_or(&0) as usize) * 4;
            unsafe { RX_IF = *rx.get(ev + 70).unwrap_or(&0) & 0x0f };
        }
        {
            // ARI: escan results while a non-blocking scan runs (counted and kept; never a station event)
            let ev = doff + 4 + (*rx.get(doff + 3).unwrap_or(&0) as usize) * 4;
            if ev + 36 <= (hw_len as usize).min(rx.len()) {
                let rd = |o: usize| u32::from_be_bytes([rx[ev + o], rx[ev + o + 1], rx[ev + o + 2], rx[ev + o + 3]]);
                if rd(28) == WLC_E_ESCAN_RESULT {
                    escan_event(rx, ev, rd(32), hw_len as usize);
                    return ApEvent::Other;
                }
            }
        }
        if let Some((et, st, sta)) = parse_ap_event(rx, doff) {
            if et == WLC_E_CSA_COMPLETE_IND {
                CSA_EVENTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                return ApEvent::Csa(st);
            }
            note_auth_event(et, &sta);
            #[cfg(feature = "wpa3")]
            {
                let ev = doff + 4 + (*rx.get(doff + 3).unwrap_or(&0) as usize) * 4;
                if et == WLC_E_EXT_AUTH_FRAME_RX {
                    return ApEvent::Sae(ev);
                }
                if et == WLC_E_MGMT_FRAME_TXSTATUS || et == WLC_E_MGMT_FRAME_OFF_CHAN_COMPLETE {
                    wpa3_txstatus(rx, ev, et, st);
                    return ApEvent::Other;
                }
                let rs = rx.get(ev + 36..ev + 40).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                ap_returning(&sta, et, st, rs);
                sae_watch_event(et, st, rs, &sta);
            }
            if (et == WLC_E_ASSOC_IND || et == WLC_E_REASSOC_IND) && st == 0 {
                dbg_putc(b'C');
                // WPA3: the event data = the (Re)Association Request's elements (brcmfmac `assoc_req_ies`); its RSNE
                // says which AKM / PMKSA the station chose (ap_keying)
                #[cfg(feature = "wpa3")]
                unsafe {
                    let ev = doff + 4 + (*rx.get(doff + 3).unwrap_or(&0) as usize) * 4;
                    let dl = u32::from_be_bytes([rx[ev + 44], rx[ev + 45], rx[ev + 46], rx[ev + 47]]) as usize;
                    let end = (ev + 72).saturating_add(dl).min(hw_len as usize).min(rx.len());
                    *core::ptr::addr_of_mut!(ASSOC_RSN) = (sta, rx.get(ev + 72..end).and_then(hal::rsnassoc::assoc_rsn));
                }
                return ApEvent::Assoc(sta);
            }
            // pre-soak finding 3: the firmware's OWN deauth / disassoc (it aged the station out, or it carried out a
            // host request) also ends the station — not only the *_IND forms. After the SAE watch has seen it; a
            // failed deauth (status != 0) leaves the station in place.
            if et == WLC_E_DEAUTH_IND || et == WLC_E_DISASSOC_IND || ((et == WLC_E_DEAUTH || et == WLC_E_DISASSOC) && st == 0) {
                #[cfg(feature = "wlstat")] wl_note_leave(rx, doff, et); return ApEvent::Leave(sta);
            }
        }
        return ApEvent::Other;
    }
    if ch != 2 {
        return ApEvent::Other;
    }
    let eth = doff + 4 + (*rx.get(doff + 3).unwrap_or(&0) as usize) * 4;
    let total = (hw_len as usize).min(rx.len());
    if eth + 14 > total {
        return ApEvent::Other;
    }
    unsafe { RX_IF = *rx.get(doff + 2).unwrap_or(&0) & 0x0f };
    // G-E: a keying station's EAPOL-Key frame goes to the authenticator (pre-filtered by ethertype + source)
    match ap_key_rx(&rx[..total], ch, doff) {
        KeyRx::NotOurs => {}
        KeyRx::Consumed => return ApEvent::Eapol,
        KeyRx::Done(d) => return ApEvent::Keyed(d),
    }
    ApEvent::Data(eth, total - eth)
}

/// Serve ONE client data frame: answer an ARP for our gateway IP; serve DHCP DISCOVER →
/// OFFER / REQUEST → ACK (or NAK when the client asks for another address). Returns the
/// action byte ('r' ARP reply, 'O' OFFER, 'K' ACK, 'N' NAK) or 0 when the frame is not ours
/// to answer (M-NAT1 forwards those).
pub fn ap_handle_data(eth: &[u8], our_mac: &[u8; 6], our_ip: &[u8; 4], pool_base: &[u8; 4], dns: &[u8; 4], out: &mut ApDhcp) -> u8 {
    let mut pkt = [0u8; 400];
    let (act, n) = ap_handle_data_into(eth, our_mac, our_ip, pool_base, dns, out, &mut pkt);
    if n == 0 {
        return act;
    }
    if sdpcm_data_tx(&pkt[..n]) {
        match act {
            b'r' => out.arp_replies += 1,
            b'O' => out.offers_tx += 1,
            b'K' => out.acks_tx += 1,
            b'N' => out.naks_tx += 1,
            _ => {}
        }
        dbg_putc(act);
        act
    } else {
        0
    }
}

/// Link-agnostic core of `ap_handle_data`: decides + BUILDS the reply into `reply` and
/// returns (action, reply_len) without transmitting — so the eth1 LAN port serves the same
/// DHCP/ARP from the same lease table over `rtl8111::tx_frame`. reply_len 0 = nothing to
/// send; the caller bumps the counters on a successful TX. Addresses come from the MAC-bound
/// pool (`pool_base`+0..AP_LEASES); a REQUEST for another address is NAKed (RFC 2131 §4.3.2).
pub fn ap_handle_data_into(eth: &[u8], our_mac: &[u8; 6], our_ip: &[u8; 4], pool_base: &[u8; 4], dns: &[u8; 4], out: &mut ApDhcp, reply: &mut [u8]) -> (u8, usize) {
    if eth.len() < 14 || reply.len() < 400 {
        return (0, 0);
    }
    let et = u16::from_be_bytes([eth[12], eth[13]]);
    if et == 0x0806 {
        // ARP request for our gateway IP? (op=1, target-IP == our_ip)
        if eth.len() >= 42 && eth[20] == 0x00 && eth[21] == 0x01 && &eth[38..42] == &our_ip[..] {
            let mut rmac = [0u8; 6];
            rmac.copy_from_slice(&eth[22..28]);
            let mut rip = [0u8; 4];
            rip.copy_from_slice(&eth[28..32]);
            let n = build_arp_reply(reply, our_mac, our_ip, &rmac, &rip);
            return (b'r', n);
        }
        return (0, 0);
    }
    if et != 0x0800 {
        return (0, 0);
    }
    out.now = now_secs();
    // ADR 0050 D4 step 2b: parsed once, in the EL0 LAN-services server when it is loaded
    let req = crate::dhcpd::parse_request(eth);
    let (cmac, xid, req_ip) = (req.cmac, req.xid, req.req_ip);
    if !crate::dhcpd::chaddr_ok(eth, &req, out) {
        return (0, 0); // audit A1: a station speaking for another MAC - dropped, counted, never answered
    }
    match req.mt {
        7 => {
            out.release(&cmac); // DHCPRELEASE: the address is free at once
            (0, 0)
        }
        1 => {
            out.discovers += 1;
            let ip = match out.alloc_asked(&cmac, pool_base, &req_ip) {
                Some(ip) => ip,
                None => return (b'F', 0), // pool exhausted: stay silent (client retries)
            };
            let n = build_dhcp_server(reply, our_mac, &cmac, our_ip, &ip, dns, &xid, 2); // OFFER
            (b'O', n)
        }
        3 => {
            out.requests += 1;
            let ip = match out.alloc_asked(&cmac, pool_base, &req_ip) {
                Some(ip) => ip,
                None => return (b'F', 0),
            };
            // INIT-REBOOT / RENEW for an address that is not this client's binding → NAK, so
            // it DISCOVERs at once instead of sitting on a foreign lease for its timeout.
            if req_ip != [0; 4] && req_ip != ip {
                let n = build_dhcp_server(reply, our_mac, &cmac, our_ip, &ip, dns, &xid, 6); // NAK
                return (b'N', n);
            }
            out.client_mac = cmac;
            out.leased_ip = ip;
            out.commit(&cmac);
            out.note_identity(&cmac, &req.id);
            let n = build_dhcp_server(reply, our_mac, &cmac, our_ip, &ip, dns, &xid, 5); // ACK
            (b'K', n)
        }
        _ => (0, 0),
    }
}

/// True if the space-separated token list `hay` contains exactly `tok`.
fn has_token(hay: &[u8], tok: &[u8]) -> bool {
    let mut i = 0;
    while i < hay.len() {
        while i < hay.len() && hay[i] == b' ' { i += 1; }
        let start = i;
        while i < hay.len() && hay[i] != b' ' && hay[i] != 0 { i += 1; }
        if &hay[start..i] == tok { return true; }
        if i < hay.len() && hay[i] == 0 { break; }
    }
    false
}

/// Associate to a WPA2-PSK AP. `ssid` (<=32 B) + `passphrase` (8..63 B). Fills
/// `out` with the step-acks + the full event trail. Reuses the scan's wake/HT
/// preamble and the NOTUP-retry idiom (the STA finishes coming up asynchronously).
pub fn wifi_join(
    ssid: &[u8],
    passphrase: &[u8],
    open: bool,
    pmk: Option<&[u8; 32]>,
    out: &mut JoinResult,
    hs: &mut Wpa4Way,
) {
    // Wake + backplane clock (the 43455 SR-sleeps on a quiet bus; the multi-second
    // handshake needs HT held up — we also re-ensure it inside the event loop).
    let _ = wake_chip();
    drain_firmware_mailbox();
    let _ = ensure_ht_avail();

    // Down to (re)configure the security suite cleanly.
    let _ = wlc_set_int(WLC_DOWN, 0);

    // Enable the association events on top of whatever the firmware already has.
    let mut mask = [0u8; 16];
    let _ = bcdc_iovar_get(b"event_msgs", &mut mask);
    for e in [
        WLC_E_SET_SSID, WLC_E_AUTH, WLC_E_DEAUTH, WLC_E_DEAUTH_IND, WLC_E_ASSOC,
        WLC_E_DISASSOC, WLC_E_DISASSOC_IND, WLC_E_LINK, WLC_E_PSK_SUP,
    ] {
        mask[(e / 8) as usize] |= 1 << (e % 8);
    }
    let mut iob = [0u8; 64];
    let nm = iovar_buf(b"event_msgs", &mask, &mut iob);
    if bcdc_iovar_set(&iob[..nm]) { out.steps_ok |= 1 << 0; }

    // Infrastructure (managed) mode + Open 802.11 auth (WPA2-PSK secures via the HS).
    if wlc_set_int(WLC_SET_INFRA, 1) { out.steps_ok |= 1 << 1; }
    if wlc_set_int(WLC_SET_AUTH, 0) { out.steps_ok |= 1 << 2; }
    // OPEN: wsec=0 + wpa_auth=0 (no encryption, no handshake). WPA2: CCMP + WPA2-PSK.
    let (wsec_val, wpa_auth_val) = if open { (0, 0) } else { (AES_ENABLED, WPA2_AUTH_PSK) };
    if wlc_set_int(WLC_SET_WSEC, wsec_val) { out.steps_ok |= 1 << 3; }
    if wlc_set_int(WLC_SET_WPA_AUTH, wpa_auth_val) { out.steps_ok |= 1 << 4; }
    // Pin the assoc-request RSN IE via "wpaie" BEFORE WLC_UP/join (brcmf sets it during the
    // down-config), so the firmware puts EXACTLY RSN_IE_PSK_CCMP in the (re)assoc request and
    // M2's key-data IE byte-matches it. hostapd's "WPA IE from (Re)AssocReq did not match with
    // msg 2/4" deauth proved the firmware's own generated IE differs from M2's — pinning both
    // to the same bytes removes the mismatch. Read it back for diagnosis.
    if !open {
        let mut ib = [0u8; 48];
        let n = iovar_buf(b"wpaie", &RSN_IE_PSK_CCMP, &mut ib);
        out.wpaie_set_ok = bcdc_iovar_set(&ib[..n]);
        let mut rb = [0u8; 40];
        if bcdc_iovar_get(b"wpaie", &mut rb) {
            out.wpaie_get = rb;
            out.wpaie_get_len = rb.iter().rposition(|&b| b != 0).map(|p| p + 1).unwrap_or(0);
        }
    }
    // Power-save OFF (stay awake through the handshake), then bring the STA up.
    let _ = wlc_set_int(WLC_SET_PM_, 0);
    if wlc_set_int(WLC_UP, 1) { out.steps_ok |= 1 << 7; }
    delay(80_000);
    let _ = ensure_ht_avail();

    // --- credentials, set AFTER WLC_UP (they NOTUP'd on the down interface) ---
    // (No sup_wpa: this firmware reports that iovar UNSUPPORTED(-23), and the Infineon
    // WHD bare-metal driver for this exact chip doesn't use it — the fw supplicant is
    // implicit once wsec/wpa_auth/pmk are set.)
    //
    // WPA2 only: install the PMK. (Open networks skip all keying.)
    if !open {
    // Set the RAW 32-byte PMK (flags=0) in brcmfmac's EXACT wire format:
    // struct brcmf_wsec_pmk_le { u16 key_len; u16 flags; u8 key[BRCMF_WSEC_MAX_PSK_LEN=32] }
    // = 36 B. This firmware rejects a passphrase (WSEC_PASSPHRASE → BADARG) AND a 68-B
    // struct (BADARG — length ≠ sizeof), so we send the 36-B struct with the on-device
    // PBKDF2-HMAC-SHA1 PMK (KAT-verified) and let the firmware idsup run the 4-way HS.
    {
        let pmk_key = crate::wpa::wpa_pmk(passphrase, ssid);
        let mut pmk = [0u8; 4 + 32]; // 36 B — brcmf_wsec_pmk_le
        pmk[0..2].copy_from_slice(&32u16.to_le_bytes()); // key_len = 32 (raw PMK)
        pmk[2..4].copy_from_slice(&0u16.to_le_bytes()); // flags = 0 (not a passphrase)
        pmk[4..4 + 32].copy_from_slice(&pmk_key);
        let (ok, st) = bcdc_dcmd(WLC_SET_WSEC_PMK, BCDC_SET, &pmk, &mut []);
        out.pmk_status = st;
        if ok {
            out.steps_ok |= 1 << 6;
        } else {
            // Fallback: some firmwares moved the PMK to the "wsec_pmk" IOVAR (WLC_SET_VAR).
            // sup_wpa_status is repurposed to carry this attempt's status.
            let mut ib = [0u8; 64];
            let n = iovar_buf(b"wsec_pmk", &pmk, &mut ib);
            let (iok, ist) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &ib[..n], &mut []);
            out.sup_wpa_status = ist;
            if iok {
                out.steps_ok |= 1 << 6;
            }
        }
    }
    } // end if !open
    // Give the firmware a moment to absorb the passphrase (WHD delays here before join).
    delay(20_000);

    // Join: WLC_SET_SSID with wlc_ssid_t { u32 SSID_len; u8 SSID[32] }. The STA
    // comes up asynchronously after WLC_UP, so retry while the firmware says NOTUP(-4).
    let slen = ssid.len().min(32);
    let mut sb = [0u8; 4 + 32];
    sb[0..4].copy_from_slice(&(slen as u32).to_le_bytes());
    sb[4..4 + slen].copy_from_slice(&ssid[..slen]);
    for _ in 0..20 {
        let (ok, st) = bcdc_dcmd(WLC_SET_SSID, BCDC_SET, &sb[..4 + slen], &mut []);
        out.set_ssid_ok = ok;
        out.set_ssid_status = st;
        if ok || st != 0xffff_fffc { break; }
        delay(60_000);
    }

    // Collect events. read_sdpcm_frame is the same primitive the scan uses; channel 1 =
    // event. We do NOT stop on link-up — for WPA2 the 4-way handshake (WLC_E_PSK_SUP
    // keyed) and any post-assoc deauth (keying failure / kick) can follow it — so once
    // link comes up we keep reading a grace window to see the TRUE outcome. Success =
    // PSK_SUP keyed with link up and no deauth. Keep HT alive across the handshake.
    let mut rx = [0u8; 2048];
    let mut i = 0u32;
    let mut grace = 0u32; // reads remaining after link-up before we call it
    while i < 8000 {
        i += 1;
        if i % 256 == 0 { let _ = ensure_ht_avail(); }
        let (channel, _hw, doff) = match read_sdpcm_frame(&mut rx) {
            Some(t) => t,
            None => {
                if out.link_up {
                    grace += 1;
                    if grace > 1200 { break; } // ~link is up and quiet ⇒ stable
                }
                continue;
            }
        };
        // Channel 2 = DATA. During a WPA2 join the AP's EAPOL-Key M1 arrives here — capture
        // it (proves the data path + is the supplicant's first input). BDC hdr then ethernet.
        if channel == 2 {
            let bdc_doff = rx[doff + 3] as usize;
            let eth = doff + 4 + bdc_doff * 4;
            if eth + 21 <= rx.len() {
                out.data_frames += 1;
                let etype = u16::from_be_bytes([rx[eth + 12], rx[eth + 13]]);
                if etype == 0x888E {
                    // EAPOL-Key: key info is body+1 = eth+18+1.
                    let ki = u16::from_be_bytes([rx[eth + 19], rx[eth + 20]]);
                    if !out.eapol_seen {
                        out.eapol_seen = true;
                        let n = (rx.len() - eth).min(out.eapol.len());
                        out.eapol[..n].copy_from_slice(&rx[eth..eth + n]);
                        out.eapol_len = n;
                    }
                    // M1 = Key-ACK set, MIC clear. Respond with M2 IMMEDIATELY — the AP
                    // deauths within ~1-2 s if it gets no M2, so the handshake must run
                    // inline in the live session, not after wifi_join returns.
                    if ki & 0x0080 != 0 && ki & 0x0100 == 0 && !hs.m2_tx_ok {
                        if let Some(p) = pmk {
                            let flen = (rx.len() - eth).min(256);
                            let mut m1 = [0u8; 256];
                            m1[..flen].copy_from_slice(&rx[eth..eth + flen]);
                            wpa_handshake(&m1, flen, p, hs);
                            break; // wpa_handshake sent M2 and read on for M3
                        }
                    }
                }
            }
            continue;
        }
        if channel != 1 { continue; }
        let bdc_doff = rx[doff + 3] as usize;
        let ev = doff + 4 + bdc_doff * 4;
        if ev + 36 > rx.len() { continue; }
        let flags = u16::from_be_bytes([rx[ev + 26], rx[ev + 27]]);
        let etype = u32::from_be_bytes([rx[ev + 28], rx[ev + 29], rx[ev + 30], rx[ev + 31]]);
        let status = u32::from_be_bytes([rx[ev + 32], rx[ev + 33], rx[ev + 34], rx[ev + 35]]);
        out.events_seen += 1;
        out.last_event = etype;
        out.last_status = status;
        if out.trail_len < out.trail.len() {
            out.trail[out.trail_len] = (etype, status, flags);
            out.trail_len += 1;
        }
        match etype {
            WLC_E_PSK_SUP if status == WLC_SUP_KEYED => {
                out.psk_keyed = true;
                if out.link_up { break; } // keyed + linked ⇒ fully associated, done
            }
            WLC_E_LINK => {
                out.link_up = (flags & WLC_EVENT_MSG_LINK) != 0;
                if !out.link_up {
                    // link went DOWN after being up ⇒ kicked
                    if i > 100 { out.deauth_seen = true; break; }
                } else if out.psk_keyed {
                    break; // keyed already + link up ⇒ done
                }
            }
            WLC_E_DEAUTH | WLC_E_DEAUTH_IND | WLC_E_DISASSOC | WLC_E_DISASSOC_IND => {
                out.deauth_seen = true;
                break; // AP kicked us — keying failed or credentials rejected
            }
            _ => {}
        }
    }
}

/// What the WiFi data-path RX probe observed on SDPCM channel 2 after association.
pub struct DataProbe {
    pub frames: u32,     // channel-2 (data) frames seen
    pub l2_known: u32,   // frames with a recognizable ethertype (ARP/IPv4/IPv6)
    pub last_etype: u16, // ethertype of the last data frame
    pub sample: [u8; 32], // first data frame: eth dst[6] src[6] etype[2] + payload head
    pub sample_len: usize,
}

impl DataProbe {
    pub fn new() -> Self {
        DataProbe { frames: 0, l2_known: 0, last_etype: 0, sample: [0; 32], sample_len: 0 }
    }
}

/// After association, prove the WiFi DATA path: read SDPCM channel-2 (data) frames off F2
/// for a bounded window and parse their ethernet headers. Any network has background
/// broadcast/multicast (ARP, DHCP, mDNS, IPv6 RA), so on a live AP this should see frames —
/// proving heqk RECEIVES real 802.11 data through the firmware over SDIO. Channel-2 payload
/// layout mirrors events: a 4-B BDC header (data_offset in byte 3, in 4-B units) then the
/// ethernet frame.
pub fn wifi_data_probe(out: &mut DataProbe) {
    let mut rx = [0u8; 2048];
    let mut i = 0u32;
    // Short passive glance only: on a quiet subnet every read_sdpcm_frame is DRY (~1.5s each),
    // so a big window here would grind for ~hours BEFORE DHCP runs. DHCP's OFFER RX is the real
    // decrypted-data proof; this is just an opportunistic pre-DHCP peek at any background bcast.
    while i < 30 {
        i += 1;
        if i % 256 == 0 {
            let _ = ensure_ht_avail();
        }
        let (channel, _hw, doff) = match read_sdpcm_frame(&mut rx) {
            Some(t) => t,
            None => continue,
        };
        if channel != 2 {
            continue;
        }
        let bdc_doff = rx[doff + 3] as usize;
        let eth = doff + 4 + bdc_doff * 4;
        if eth + 14 > rx.len() {
            continue;
        }
        out.frames += 1;
        let etype = u16::from_be_bytes([rx[eth + 12], rx[eth + 13]]);
        out.last_etype = etype;
        if etype == 0x0806 || etype == 0x0800 || etype == 0x86dd {
            out.l2_known += 1;
        }
        if out.sample_len == 0 {
            let n = (rx.len() - eth).min(32);
            out.sample[..n].copy_from_slice(&rx[eth..eth + n]);
            out.sample_len = n;
        }
        if out.frames >= 64 {
            break; // enough evidence the RX data path is live
        }
    }
}

// ===========================================================================
// P10-E DHCP-over-WiFi — the last step to a usable STA link. Once PTK+GTK are
// installed the firmware encrypts/decrypts CCMP transparently, so DHCP is just
// plaintext ethernet/IPv4/UDP frames handed to sdpcm_data_tx (fw encrypts with
// the PTK) and read back off channel 2 (fw decrypts). We run a minimal DORA:
// DISCOVER -> OFFER -> REQUEST -> ACK, then heqk has an IP lease.
// ===========================================================================



/// One's-complement internet checksum over `data`, folded, with a running `init` (used to
/// seed the UDP pseudo-header sum). Returns the value to store in the checksum field.
pub(crate) fn inet_csum(data: &[u8], init: u32) -> u16 {
    hal::inet_csum(data, init)
}

/// Build a DHCP DISCOVER (mt=1) or REQUEST (mt=3) as a complete ethernet/IPv4/UDP/BOOTP frame
/// into `buf`; returns the frame length. `req_ip`/`server` are the option-50/54 values used
/// only for the REQUEST. Broadcast (bcast flag) so the reply reaches us before we have an IP.
pub(crate) fn build_dhcp(buf: &mut [u8], mac: &[u8; 6], xid: &[u8; 4], mt: u8, req_ip: &[u8; 4], server: &[u8; 4]) -> usize {
    for b in buf.iter_mut() { *b = 0; }
    // Ethernet
    buf[0..6].copy_from_slice(&[0xff; 6]); // dst broadcast
    buf[6..12].copy_from_slice(mac);       // src STA
    buf[12] = 0x08; buf[13] = 0x00;        // IPv4
    // BOOTP/DHCP starts at 42 (14 eth + 20 ip + 8 udp)
    let d = 42;
    buf[d] = 1; buf[d + 1] = 1; buf[d + 2] = 6; buf[d + 3] = 0; // op=BOOTREQUEST htype=eth hlen=6 hops=0
    buf[d + 4..d + 8].copy_from_slice(xid);
    buf[d + 10] = 0x80; // flags: broadcast (0x8000)
    buf[d + 28..d + 34].copy_from_slice(mac); // chaddr
    buf[d + 236..d + 240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]); // magic cookie
    let mut o = d + 240;
    buf[o] = 53; buf[o + 1] = 1; buf[o + 2] = mt; o += 3;                       // msg type
    buf[o] = 55; buf[o + 1] = 4; buf[o + 2] = 1; buf[o + 3] = 3;                // param req list:
    buf[o + 4] = 6; buf[o + 5] = 51; o += 6;                                    //  mask,router,dns,lease
    buf[o] = 61; buf[o + 1] = 7; buf[o + 2] = 1; buf[o + 3..o + 9].copy_from_slice(mac); o += 9; // client id
    if mt == 3 {
        buf[o] = 50; buf[o + 1] = 4; buf[o + 2..o + 6].copy_from_slice(req_ip); o += 6;   // requested IP
        buf[o] = 54; buf[o + 1] = 4; buf[o + 2..o + 6].copy_from_slice(server); o += 6;   // server id
    }
    buf[o] = 255; o += 1; // end
    // Pad the BOOTP message to the 300-byte minimum some servers enforce.
    let mut total = o;
    if total < 42 + 300 { total = 42 + 300; }
    let dhcp_len = total - 42;
    // IPv4 header
    buf[14] = 0x45; buf[15] = 0x00;
    let iplen = (20 + 8 + dhcp_len) as u16;
    buf[16..18].copy_from_slice(&iplen.to_be_bytes());
    buf[22] = 64; buf[23] = 17; // TTL, proto=UDP
    // src 0.0.0.0 (already 0), dst 255.255.255.255
    buf[30..34].copy_from_slice(&[0xff; 4]);
    let ipc = inet_csum(&buf[14..34], 0);
    buf[24..26].copy_from_slice(&ipc.to_be_bytes());
    // UDP header
    buf[34..36].copy_from_slice(&68u16.to_be_bytes());
    buf[36..38].copy_from_slice(&67u16.to_be_bytes());
    let udplen = (8 + dhcp_len) as u16;
    buf[38..40].copy_from_slice(&udplen.to_be_bytes());
    // UDP checksum with IPv4 pseudo-header (src+dst+zero+proto+udplen).
    let mut pseudo = 0u32;
    pseudo += u16::from_be_bytes([buf[26], buf[27]]) as u32; // src hi/lo
    pseudo += u16::from_be_bytes([buf[28], buf[29]]) as u32;
    pseudo += u16::from_be_bytes([buf[30], buf[31]]) as u32; // dst
    pseudo += u16::from_be_bytes([buf[32], buf[33]]) as u32;
    pseudo += 17u32; // proto
    pseudo += udplen as u32;
    let mut udpc = inet_csum(&buf[34..total], pseudo);
    if udpc == 0 { udpc = 0xffff; }
    buf[40..42].copy_from_slice(&udpc.to_be_bytes());
    total
}


/// Run DHCP DORA over the WiFi data path. Requires PTK/GTK already installed (fw does CCMP).
pub fn wifi_dhcp(out: &mut DhcpResult) {
    // The STA MAC actually in use (OTP or the LAA fallback) — src of every DHCP frame.
    let _ = bcdc_iovar_get(b"cur_etheraddr", &mut out.mac);
    let mac = out.mac;
    // A per-boot xid from the cycle counter so retries/reboots don't collide.
    let ctr: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) ctr, options(nomem, nostack)) };
    let xid = (ctr as u32).to_be_bytes();
    let mut pkt = [0u8; 400];
    let none = [0u8; 4];

    let mut rx = [0u8; 2048];
    // --- DISCOVER, then watch channel 2 for the OFFER. Each read_sdpcm_frame is ~1.5s when
    // dry, so the window is small; DHCP is lossy (UDP) so retransmit the DISCOVER periodically.
    let n = build_dhcp(&mut pkt, &out.mac, &xid, 1, &none, &none);
    out.discover_tx = sdpcm_data_tx(&pkt[..n]);
    dbg_putc(b'D'); // DISCOVER sent
    let mut i = 0u32;
    while i < 120 {
        i += 1;
        if i % 40 == 0 { let _ = sdpcm_data_tx(&pkt[..n]); dbg_putc(b'd'); } // retransmit
        let (channel, _hw, doff) = match read_sdpcm_frame(&mut rx) { Some(t) => t, None => continue };
        if channel != 2 { continue; }
        let bdc_doff = rx[doff + 3] as usize;
        let eth = doff + 4 + bdc_doff * 4;
        if eth + 14 > rx.len() { continue; }
        out.frames_seen += 1;
        if crate::wanparse::dhcp_reply(&rx[eth..], &xid, &mac, out) == 2 {
            out.offer_rx = true;
            dbg_putc(b'o'); // OFFER received
            break;
        }
    }
    if !out.offer_rx { return; }

    // --- REQUEST the offered IP from the offering server, watch for the ACK.
    let yi = out.yiaddr;
    let sv = out.server;
    let n = build_dhcp(&mut pkt, &out.mac, &xid, 3, &yi, &sv);
    out.request_tx = sdpcm_data_tx(&pkt[..n]);
    dbg_putc(b'R'); // REQUEST sent
    let mut i = 0u32;
    while i < 120 {
        i += 1;
        if i % 40 == 0 { let _ = sdpcm_data_tx(&pkt[..n]); dbg_putc(b'r'); } // retransmit
        let (channel, _hw, doff) = match read_sdpcm_frame(&mut rx) { Some(t) => t, None => continue };
        if channel != 2 { continue; }
        let bdc_doff = rx[doff + 3] as usize;
        let eth = doff + 4 + bdc_doff * 4;
        if eth + 14 > rx.len() { continue; }
        out.frames_seen += 1;
        if crate::wanparse::dhcp_reply(&rx[eth..], &xid, &mac, out) == 5 {
            out.ack_rx = true;
            dbg_putc(b'a'); // ACK received
            break;
        }
    }
}

// ===========================================================================
// P10-E TRAFFIC VALIDATION — prove heqk can actually USE the link: resolve the
// gateway (ARP), ICMP-echo the gateway (L3 on-link), then ICMP-echo an internet
// host through the AP's NAT (data from the internet round-trips back). Same
// encrypted WiFi data path (sdpcm_data_tx / ch2 RX); fw does CCMP transparently.
// ===========================================================================

pub struct PingResult {
    pub sta_ip: [u8; 4],
    pub gw_ip: [u8; 4],
    pub gw_mac: [u8; 6],
    pub arp_tx: bool,
    pub arp_reply: bool,
    pub gw_ping_tx: bool,
    pub gw_ping_reply: bool,
    pub gw_ttl: u8,
    pub inet_ip: [u8; 4], // the internet target (e.g. 8.8.8.8)
    pub inet_ping_tx: bool,
    pub inet_ping_reply: bool,
    pub inet_ttl: u8, // TTL of the internet reply (proves it traversed routers/NAT)
    pub icmp_replies: u32,
}

impl PingResult {
    pub fn new() -> Self {
        PingResult {
            sta_ip: [0; 4], gw_ip: [0; 4], gw_mac: [0; 6],
            arp_tx: false, arp_reply: false, gw_ping_tx: false, gw_ping_reply: false, gw_ttl: 0,
            inet_ip: [0; 4], inet_ping_tx: false, inet_ping_reply: false, inet_ttl: 0, icmp_replies: 0,
        }
    }
}

/// Build an ARP request ("who has `tpa`, tell `spa`/`mac`") into `buf`; returns the length
/// (42, padded to the 60-byte ethernet minimum).
pub(crate) fn build_arp(buf: &mut [u8], mac: &[u8; 6], spa: &[u8; 4], tpa: &[u8; 4]) -> usize {
    for b in buf[..60].iter_mut() { *b = 0; }
    buf[0..6].copy_from_slice(&[0xff; 6]);
    buf[6..12].copy_from_slice(mac);
    buf[12] = 0x08; buf[13] = 0x06;                 // ARP
    buf[14] = 0x00; buf[15] = 0x01;                 // htype ethernet
    buf[16] = 0x08; buf[17] = 0x00;                 // ptype IPv4
    buf[18] = 6; buf[19] = 4;                       // hlen, plen
    buf[20] = 0x00; buf[21] = 0x01;                 // op = request
    buf[22..28].copy_from_slice(mac);               // sender HW
    buf[28..32].copy_from_slice(spa);               // sender IP
    // target HW = 0 (unknown)
    buf[38..42].copy_from_slice(tpa);               // target IP
    60
}

/// Build an ICMP echo request to `dip` (routed via `dst_mac`) into `buf`; returns the length.
pub(crate) fn build_icmp_echo(buf: &mut [u8], mac: &[u8; 6], dst_mac: &[u8; 6], sip: &[u8; 4], dip: &[u8; 4], id: u16, seq: u16) -> usize {
    for b in buf[..74].iter_mut() { *b = 0; }
    // Ethernet
    buf[0..6].copy_from_slice(dst_mac);
    buf[6..12].copy_from_slice(mac);
    buf[12] = 0x08; buf[13] = 0x00;
    // IPv4 (20B): 20 + 8 ICMP hdr + 32 payload = 60 total
    let payload = 32usize;
    buf[14] = 0x45; buf[15] = 0x00;
    let iplen = (20 + 8 + payload) as u16;
    buf[16..18].copy_from_slice(&iplen.to_be_bytes());
    buf[22] = 64; buf[23] = 1; // TTL, proto=ICMP
    buf[26..30].copy_from_slice(sip);
    buf[30..34].copy_from_slice(dip);
    let ipc = inet_csum(&buf[14..34], 0);
    buf[24..26].copy_from_slice(&ipc.to_be_bytes());
    // ICMP (8B hdr + 32 payload)
    buf[34] = 8; buf[35] = 0; // echo request
    buf[38..40].copy_from_slice(&id.to_be_bytes());
    buf[40..42].copy_from_slice(&seq.to_be_bytes());
    for k in 0..payload { buf[42 + k] = b"heqk-icmp-payload-0123456789ABCD"[k]; }
    let icc = inet_csum(&buf[34..34 + 8 + payload], 0);
    buf[36..38].copy_from_slice(&icc.to_be_bytes());
    14 + 20 + 8 + payload
}

/// Parse a received ethernet frame; if it's an ARP reply from `want_ip`, copy the sender MAC
/// into `mac_out` and return 1; if it's an ICMP echo reply (type 0) with our `id`, fill `ttl`
/// + `src` and return 2; else 0.
pub(crate) fn parse_ping_reply(eth: &[u8], want_arp_ip: &[u8; 4], id: u16, mac_out: &mut [u8; 6], ttl: &mut u8, src: &mut [u8; 4]) -> u8 {
    if eth.len() < 42 { return 0; }
    let et = u16::from_be_bytes([eth[12], eth[13]]);
    if et == 0x0806 {
        // ARP reply, sender IP == the gateway we asked about
        if eth[20] == 0x00 && eth[21] == 0x02 && &eth[28..32] == &want_arp_ip[..] {
            mac_out.copy_from_slice(&eth[22..28]);
            return 1;
        }
        return 0;
    }
    if et == 0x0800 {
        let ihl = ((eth[14] & 0x0f) as usize) * 4;
        if eth[23] != 1 { return 0; } // ICMP
        let l4 = 14 + ihl;
        if l4 + 8 > eth.len() { return 0; }
        if eth[l4] != 0 { return 0; } // echo reply
        let rid = u16::from_be_bytes([eth[l4 + 4], eth[l4 + 5]]);
        if rid != id { return 0; }
        *ttl = eth[22];
        src.copy_from_slice(&eth[26..30]);
        return 2;
    }
    0
}

/// Poll channel 2 for up to `budget` reads looking for an ARP reply (mode 1) or an ICMP echo
/// reply (mode 2). Returns true on the first match. `retx` (frame,len) is retransmitted every
/// 40 reads (ARP/ICMP are lossy).
fn ping_wait(mode: u8, want_ip: &[u8; 4], id: u16, out: &mut PingResult, retx: &[u8], budget: u32) -> bool {
    let mut rx = [0u8; 2048];
    let mut i = 0u32;
    while i < budget {
        i += 1;
        if i % 40 == 0 { let _ = sdpcm_data_tx(retx); }
        let (channel, _hw, doff) = match read_sdpcm_frame(&mut rx) { Some(t) => t, None => continue };
        if channel != 2 { continue; }
        let bdc_doff = rx[doff + 3] as usize;
        let eth = doff + 4 + bdc_doff * 4;
        if eth + 14 > rx.len() { continue; }
        let mut mac = [0u8; 6];
        let mut ttl = 0u8;
        let mut src = [0u8; 4];
        let r = parse_ping_reply(&rx[eth..], want_ip, id, &mut mac, &mut ttl, &mut src);
        if mode == 1 && r == 1 {
            out.gw_mac = mac;
            return true;
        }
        if mode == 2 && r == 2 && &src[..] == &want_ip[..] {
            out.icmp_replies += 1;
            out.inet_ttl = ttl; // caller distinguishes gw vs inet by which call
            return true;
        }
    }
    false
}

/// Traffic validation: ARP the gateway, ICMP-echo the gateway, then ICMP-echo `inet_ip`
/// through the AP's NAT. Requires an active lease (PTK/GTK installed, fw does CCMP).
pub fn wifi_ping(sta_ip: &[u8; 4], gw_ip: &[u8; 4], inet_ip: &[u8; 4], out: &mut PingResult) {
    out.sta_ip = *sta_ip;
    out.gw_ip = *gw_ip;
    out.inet_ip = *inet_ip;
    let mut mac = [0u8; 6];
    let _ = bcdc_iovar_get(b"cur_etheraddr", &mut mac);
    let mut pkt = [0u8; 128];

    // 1. ARP the gateway.
    let n = build_arp(&mut pkt, &mac, sta_ip, gw_ip);
    out.arp_tx = sdpcm_data_tx(&pkt[..n]);
    dbg_putc(b'A');
    let arp_frame = { let mut f = [0u8; 60]; f.copy_from_slice(&pkt[..60]); f };
    if ping_wait(1, gw_ip, 0, out, &arp_frame, 120) {
        out.arp_reply = true;
        dbg_putc(b'm');
    } else {
        return; // no gateway MAC ⇒ can't route
    }
    let gw_mac = out.gw_mac;
    let id: u16 = 0x4845; // "HE"

    // 2. ICMP echo the gateway (on-link L3).
    let n = build_icmp_echo(&mut pkt, &mac, &gw_mac, sta_ip, gw_ip, id, 1);
    out.gw_ping_tx = sdpcm_data_tx(&pkt[..n]);
    dbg_putc(b'w');
    let mut echo = [0u8; 74];
    echo.copy_from_slice(&pkt[..74]);
    if ping_wait(2, gw_ip, id, out, &echo, 120) {
        out.gw_ping_reply = true;
        out.gw_ttl = out.inet_ttl; // ping_wait stored the reply TTL here
        out.inet_ttl = 0;
        dbg_putc(b'W');
    }

    // 3. ICMP echo an internet host THROUGH NAT — proves data from the internet.
    let n = build_icmp_echo(&mut pkt, &mac, &gw_mac, sta_ip, inet_ip, id, 2);
    out.inet_ping_tx = sdpcm_data_tx(&pkt[..n]);
    dbg_putc(b'i');
    let mut echo2 = [0u8; 74];
    echo2.copy_from_slice(&pkt[..74]);
    if ping_wait(2, inet_ip, id, out, &echo2, 160) {
        out.inet_ping_reply = true;
        dbg_putc(b'I');
    }
}

// ===========================================================================
// P10-E L4 VALIDATION — routed UDP (DNS) and stateful TCP (SYN->SYN/ACK) through
// the AP's NAT conntrack. ICMP already proved L3+NAT; this proves the transport
// layer: a real DNS A-record resolve and a TCP 3-way-handshake half-open.
// ===========================================================================

pub struct L4Result {
    pub gw_mac: [u8; 6],
    pub dns_server: [u8; 4],
    pub dns_tx: bool,
    pub dns_reply: bool,
    pub dns_answer_ip: [u8; 4], // first A record in the response
    pub tcp_target: [u8; 4],
    pub tcp_port: u16,
    pub tcp_syn_tx: bool,
    pub tcp_synack: bool,
}

impl L4Result {
    pub fn new() -> Self {
        L4Result {
            gw_mac: [0; 6], dns_server: [0; 4], dns_tx: false, dns_reply: false, dns_answer_ip: [0; 4],
            tcp_target: [0; 4], tcp_port: 0, tcp_syn_tx: false, tcp_synack: false,
        }
    }
}

/// Fill the ethernet + IPv4 header for an L4 datagram of proto `proto` with `l4len` bytes of L4
/// payload; returns the offset where the L4 header begins (34). Computes the IPv4 checksum.
fn fill_eth_ip(buf: &mut [u8], mac: &[u8; 6], dst_mac: &[u8; 6], sip: &[u8; 4], dip: &[u8; 4], proto: u8, l4len: usize) -> usize {
    buf[0..6].copy_from_slice(dst_mac);
    buf[6..12].copy_from_slice(mac);
    buf[12] = 0x08; buf[13] = 0x00;
    buf[14] = 0x45; buf[15] = 0x00;
    let iplen = (20 + l4len) as u16;
    buf[16..18].copy_from_slice(&iplen.to_be_bytes());
    buf[22] = 64; buf[23] = proto;
    buf[24] = 0; buf[25] = 0;
    buf[26..30].copy_from_slice(sip);
    buf[30..34].copy_from_slice(dip);
    let ipc = inet_csum(&buf[14..34], 0);
    buf[24..26].copy_from_slice(&ipc.to_be_bytes());
    34
}

/// Ones-complement sum of the IPv4 pseudo-header (src+dst+zero+proto+l4len) for TCP/UDP csum.
pub(crate) fn pseudo_sum(sip: &[u8; 4], dip: &[u8; 4], proto: u8, l4len: u16) -> u32 {
    hal::pseudo_sum(sip, dip, proto, l4len)
}

/// Build a DNS A-query for `dns.google` to `dns_ip`:53 over UDP. Returns the frame length.
fn build_dns_query(buf: &mut [u8], mac: &[u8; 6], dst_mac: &[u8; 6], sip: &[u8; 4], dns_ip: &[u8; 4], sport: u16, id: u16) -> usize {
    for b in buf[..80].iter_mut() { *b = 0; }
    // DNS payload at 42 (14 eth + 20 ip + 8 udp)
    let d = 42;
    buf[d..d + 2].copy_from_slice(&id.to_be_bytes());
    buf[d + 2] = 0x01; buf[d + 3] = 0x00; // flags: RD
    buf[d + 5] = 1;                        // qdcount = 1
    // qname: 3"dns" 6"google" 0
    let q = d + 12;
    buf[q] = 3; buf[q + 1..q + 4].copy_from_slice(b"dns");
    buf[q + 4] = 6; buf[q + 5..q + 11].copy_from_slice(b"google");
    buf[q + 11] = 0;
    let mut o = q + 12;
    buf[o] = 0x00; buf[o + 1] = 0x01; // qtype A
    buf[o + 2] = 0x00; buf[o + 3] = 0x01; // qclass IN
    o += 4;
    let dns_len = o - d;
    let udp = 34;
    buf[udp..udp + 2].copy_from_slice(&sport.to_be_bytes());
    buf[udp + 2..udp + 4].copy_from_slice(&53u16.to_be_bytes());
    let udplen = (8 + dns_len) as u16;
    buf[udp + 4..udp + 6].copy_from_slice(&udplen.to_be_bytes());
    fill_eth_ip(buf, mac, dst_mac, sip, dns_ip, 17, udplen as usize);
    let mut c = inet_csum(&buf[34..34 + udplen as usize], pseudo_sum(sip, dns_ip, 17, udplen));
    if c == 0 { c = 0xffff; }
    buf[udp + 6..udp + 8].copy_from_slice(&c.to_be_bytes());
    o
}

/// Parse a DNS response from :53 to `sport` matching `id`; extract the first A record into `ip`.
fn parse_dns_response(eth: &[u8], sport: u16, id: u16, ip: &mut [u8; 4]) -> bool {
    if eth.len() < 42 + 12 { return false; }
    if eth[12] != 0x08 || eth[13] != 0x00 || eth[23] != 17 { return false; }
    let ihl = ((eth[14] & 0x0f) as usize) * 4;
    let l4 = 14 + ihl;
    if l4 + 8 > eth.len() { return false; }
    if u16::from_be_bytes([eth[l4], eth[l4 + 1]]) != 53 { return false; }
    if u16::from_be_bytes([eth[l4 + 2], eth[l4 + 3]]) != sport { return false; }
    let d = l4 + 8;
    if d + 12 > eth.len() { return false; }
    if u16::from_be_bytes([eth[d], eth[d + 1]]) != id { return false; }
    let ancount = u16::from_be_bytes([eth[d + 6], eth[d + 7]]);
    if ancount == 0 { return false; }
    // Skip the question: qname labels until 0, then qtype(2)+qclass(2).
    let mut p = d + 12;
    while p < eth.len() && eth[p] != 0 { p += 1 + eth[p] as usize; }
    p += 1 + 4;
    // Walk answers.
    let mut a = 0;
    while a < ancount && p + 12 <= eth.len() {
        // name: compression pointer (0xc0) => 2 bytes, else labels until 0.
        if eth[p] & 0xc0 == 0xc0 { p += 2; } else { while p < eth.len() && eth[p] != 0 { p += 1 + eth[p] as usize; } p += 1; }
        if p + 10 > eth.len() { return false; }
        let atype = u16::from_be_bytes([eth[p], eth[p + 1]]);
        let rdlen = u16::from_be_bytes([eth[p + 8], eth[p + 9]]) as usize;
        p += 10;
        if p + rdlen > eth.len() { return false; }
        if atype == 1 && rdlen == 4 {
            ip.copy_from_slice(&eth[p..p + 4]);
            return true;
        }
        p += rdlen;
        a += 1;
    }
    false
}

/// Build a TCP SYN to `dip`:`dport`. Returns the frame length (14+20+20=54).
fn build_tcp_syn(buf: &mut [u8], mac: &[u8; 6], dst_mac: &[u8; 6], sip: &[u8; 4], dip: &[u8; 4], sport: u16, dport: u16, seq: u32) -> usize {
    for b in buf[..54].iter_mut() { *b = 0; }
    let t = 34;
    buf[t..t + 2].copy_from_slice(&sport.to_be_bytes());
    buf[t + 2..t + 4].copy_from_slice(&dport.to_be_bytes());
    buf[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
    buf[t + 12] = 0x50; // data offset = 5 (20B), no options
    buf[t + 13] = 0x02; // flags = SYN
    buf[t + 14..t + 16].copy_from_slice(&0xffffu16.to_be_bytes()); // window
    fill_eth_ip(buf, mac, dst_mac, sip, dip, 6, 20);
    let c = inet_csum(&buf[34..54], pseudo_sum(sip, dip, 6, 20));
    buf[t + 16..t + 18].copy_from_slice(&c.to_be_bytes());
    54
}

/// True if `eth` is a TCP SYN/ACK from `peer`:`peer_port` to our `sport`.
fn parse_tcp_synack(eth: &[u8], peer: &[u8; 4], peer_port: u16, sport: u16) -> bool {
    if eth.len() < 54 || eth[12] != 0x08 || eth[13] != 0x00 || eth[23] != 6 { return false; }
    if &eth[26..30] != &peer[..] { return false; }
    let ihl = ((eth[14] & 0x0f) as usize) * 4;
    let l4 = 14 + ihl;
    if l4 + 14 > eth.len() { return false; }
    if u16::from_be_bytes([eth[l4], eth[l4 + 1]]) != peer_port { return false; }
    if u16::from_be_bytes([eth[l4 + 2], eth[l4 + 3]]) != sport { return false; }
    eth[l4 + 13] & 0x12 == 0x12 // SYN+ACK
}

/// L4 validation: a DNS A-resolve of dns.google and a TCP SYN half-open, both to 8.8.8.8
/// through the AP NAT. Requires an active lease + the gateway MAC (from wifi_ping).
pub fn wifi_l4probe(sta_ip: &[u8; 4], gw_mac: &[u8; 6], out: &mut L4Result) {
    out.gw_mac = *gw_mac;
    out.dns_server = [8, 8, 8, 8];
    out.tcp_target = [8, 8, 8, 8];
    out.tcp_port = 53;
    let mut mac = [0u8; 6];
    let _ = bcdc_iovar_get(b"cur_etheraddr", &mut mac);
    let ctr: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) ctr, options(nomem, nostack)) };
    let sport = 0xC000 | (ctr as u16 & 0x0fff); // ephemeral port
    let mut pkt = [0u8; 128];
    let mut rx = [0u8; 2048];

    // 1. DNS A-query for dns.google.
    let id = 0x4845u16;
    let n = build_dns_query(&mut pkt, &mac, gw_mac, sta_ip, &out.dns_server, sport, id);
    out.dns_tx = sdpcm_data_tx(&pkt[..n]);
    dbg_putc(b'N');
    let mut i = 0u32;
    while i < 160 {
        i += 1;
        if i % 40 == 0 { let _ = sdpcm_data_tx(&pkt[..n]); }
        let (ch, _h, doff) = match read_sdpcm_frame(&mut rx) { Some(t) => t, None => continue };
        if ch != 2 { continue; }
        let eth = doff + 4 + (rx[doff + 3] as usize) * 4;
        if eth + 14 > rx.len() { continue; }
        if parse_dns_response(&rx[eth..], sport, id, &mut out.dns_answer_ip) {
            out.dns_reply = true;
            dbg_putc(b'n');
            break;
        }
    }

    // 2. TCP SYN to 8.8.8.8:53, expect SYN/ACK.
    let sport2 = sport ^ 0x0111;
    let seq = ctr as u32;
    let n = build_tcp_syn(&mut pkt, &mac, gw_mac, sta_ip, &out.tcp_target, sport2, out.tcp_port, seq);
    out.tcp_syn_tx = sdpcm_data_tx(&pkt[..n]);
    dbg_putc(b'T');
    let mut i = 0u32;
    while i < 160 {
        i += 1;
        if i % 40 == 0 { let _ = sdpcm_data_tx(&pkt[..n]); }
        let (ch, _h, doff) = match read_sdpcm_frame(&mut rx) { Some(t) => t, None => continue };
        if ch != 2 { continue; }
        let eth = doff + 4 + (rx[doff + 3] as usize) * 4;
        if eth + 14 > rx.len() { continue; }
        if parse_tcp_synack(&rx[eth..], &out.tcp_target, out.tcp_port, sport2) {
            out.tcp_synack = true;
            dbg_putc(b't');
            break;
        }
    }
}

// ===========================================================================
// P10-E WPA2 HOST SUPPLICANT (the firmware has no idsup — we run the 4-way HS).
// Increment S1: derive the PTK from the captured M1, build + send M2, watch for M3.
// ===========================================================================

/// Emit one debug char to the RP1 console UART (0x1C_0003_0000) — same UART kprint uses on
/// cm5 — so the supplicant's stage is visible inline even if wifi_join never returns. Bounded.
#[inline]
fn dbg_putc(b: u8) {
    const U: usize = 0x1C_0003_0000;
    unsafe {
        let mut spin = 0u32;
        while core::ptr::read_volatile((U + 0x18) as *const u32) & (1 << 5) != 0 {
            spin += 1;
            if spin > 200_000 {
                return;
            }
        }
        core::ptr::write_volatile(U as *mut u8, b);
    }
}

const WLC_SET_KEY: u32 = 45;
const CRYPTO_ALGO_AES_CCM: u32 = 4; // CCMP
const WSEC_PRIMARY_KEY: u32 = 0x0002;

/// Install a key in the firmware via WLC_SET_KEY (brcmf_wsec_key_le, 164 B). `index` = key
/// index (0 for the pairwise PTK, the GTK's key-id for the group key); `key` = the raw key
/// bytes (TK[16] or GTK[16]); `ea` = the peer MAC (the AP's BSSID for the pairwise key,
/// all-zero for the group key); `primary` sets WSEC_PRIMARY_KEY (pairwise). algo = CCMP.
/// Field offsets are the brcmf_wsec_key_le layout (index@0 len@4 data@8 algo@112 flags@116
/// ea@156). Returns true on a RESP_OK.
/// S3c: the key install `bcdc_dcmd` sends next through el0-wifi from the key-transfer page: (slot, station, index).
static mut KEYX_SEND: Option<(u8, [u8; 6], u32)> = None;
/// Install the key el0-wpa left in key-transfer `slot` for `ea` / `index`: WLC_SET_KEY built by the bus server from the
/// page (the kernel never holds the key), the reply matched here. The page is zeroed after the attempt.
fn set_key_keyx(slot: u8, ea: &[u8; 6], index: u32) -> bool {
    if el0().is_none() {
        return false;
    }
    unsafe { KEYX_SEND = Some((slot, *ea, index)) };
    let ok = bcdc_dcmd(WLC_SET_KEY, BCDC_SET, &[], &mut []).0;
    unsafe { KEYX_SEND = None };
    ok
}

fn wlc_set_key(index: u32, key: &[u8], ea: &[u8; 6], primary: bool) -> bool {
    let mut k = [0u8; 164];
    k[0..4].copy_from_slice(&index.to_le_bytes());
    let klen = key.len().min(32);
    k[4..8].copy_from_slice(&(klen as u32).to_le_bytes());
    k[8..8 + klen].copy_from_slice(&key[..klen]);
    k[112..116].copy_from_slice(&CRYPTO_ALGO_AES_CCM.to_le_bytes());
    let flags: u32 = if primary { WSEC_PRIMARY_KEY } else { 0 };
    k[116..120].copy_from_slice(&flags.to_le_bytes());
    k[156..162].copy_from_slice(ea);
    bcdc_dcmd(WLC_SET_KEY, BCDC_SET, &k, &mut []).0
}

/// Send one ethernet frame as an SDPCM DATA frame (channel 2) over F2. Mirrors the control
/// TX framing (bcdc_dcmd) but channel=2 with a 4-byte BDC data header instead of the BCDC
/// dcmd header. Rides the same SDPCM tx-credit + sequence as control.

fn sdpcm_data_tx(eth: &[u8]) -> bool {
    let t0 = ticks();
    let r = sdpcm_data_tx_inner(eth);
    prof_add(0, t0);
    r
}
fn sdpcm_data_tx_inner(eth: &[u8]) -> bool {
    if !data_ok() {
        unsafe { AP_DIAG[5] += 1 };
        return false;
    }
    // Firmware flow control (XOFF): hold data while ANY precedence bit is set. heqk sends all data
    // at one priority and brcmfmac's prio->prec map depends on the WMM config, so "any bit" is the
    // safe superset. Metal 2026-11-05: the firmware raised 0xff during a speed test, heqk kept
    // sending, and the TX window then never advanced again (credit stuck at 0, queue full).
    if unsafe { FC_MASK } != 0 {
        unsafe { AP_DIAG[16] += 1 };
        return false;
    }
    // M3.5d: with the stream serving, a single frame goes through the ring as a batch of one (a command would wait
    // for the stream's pass; the ring keeps the order with the batches around it)
    #[cfg(feature = "wifi-core")]
    if stream_on() && unsafe { TXV_QUEUED } == 0 {
        return txv_push(eth) && txv_commit() == 1;
    }
    let seq = unsafe { TX_SEQ };
    let ifidx = unsafe { CUR_IF } & 0x0f;
    let big = cfg!(feature = "wifi-bigtx");
    // ADR 0065 step 4c: the frame is built by `hal::sdio::data_frame` and written by `hal::sdio::Bus::write_frame`
    // (the code el0-wifi runs) — in el0-wifi when it is loaded, in-kernel otherwise (D5). The rules are unchanged:
    // - the buffer is sized for the BLOCK-PADDED maximum (1514 + 16 B = 1530, padded to 512-B blocks; metal
    //   2026-11-04: a short buffer refused every QUIC-sized reply and wedged the delivery queue);
    // - <= 512 B: one byte-mode CMD53; split byte-mode chunks desynced the firmware (metal 2026-10-09);
    // - `wifi-bigtx`: whole blocks then the tail at the advanced address (the Linux sequence on this CM5).
    // The credit accounting stays here: the sequence advances only on Sent. After an el0-wifi fault inside a write,
    // the write is terminated in the device (brcmfmac's TX-error path) and the frame counts as failed.
    let el0h = if !unsafe { RADIO_OFF } { el0() } else { None };
    let w = match el0h.and_then(|h| (h.tx_data)(seq, ifidx, big, eth)) {
        Some(w) => {
            if unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(EL0_TX_LOST), false) } {
                let _ = bus().txfail();
            }
            w
        }
        None => {
            let mut frame = [0u8; hal::sdio::DATA_TX_BUF];
            let total = hal::sdio::data_frame(seq, ifidx, eth, &mut frame);
            bus().write_frame(&frame, total, big)
        }
    };
    let ok = match w {
        hal::sdio::TxWrite::Sent { block } => {
            if block {
                unsafe { AP_DIAG[0] += 1 };
            }
            true
        }
        hal::sdio::TxWrite::TooBig => false, // refused (counted too_big by the caller)
        hal::sdio::TxWrite::Failed { block } => {
            sync_diag();
            unsafe { AP_DIAG[if block { 1 } else { 4 }] += 1 };
            false
        }
    };
    if ok {
        unsafe { TX_SEQ = TX_SEQ.wrapping_add(1) };
    }
    ok
}

/// BLOCK-mode CMD53 read of `nblocks` x 512-B blocks into `out` (out.len() >= nblocks*512):
/// wait BUF_RD_RDY before EACH block, W1C it, pull 128 words, then wait Transfer Complete.
#[cfg(feature = "wifi-bigrx")]
fn cmd53_read_blocks512(fnum: u32, addr: u32, out: &mut [u8], nblocks: u32) -> bool {
    let ok = bus().cmd53_read_blocks(fnum, addr, out, nblocks, 512);
    if !ok {
        sync_diag();
        unsafe { AP_DIAG[12] = bus().blk_diag };
    }
    ok
}

/// Outcome of the 4-way handshake attempt (S1 = up to M3).
pub struct Wpa4Way {
    pub have_m1: bool,
    pub kdv: u8,        // key-descriptor version from M1 key-info (2 = HMAC-SHA1/AES)
    pub snonce_ok: bool,
    pub m2_tx_ok: bool,
    pub m3_seen: bool,  // AP replied with another EAPOL after M2 ⇒ M2 (PTK+MIC) accepted
    pub m3_key_info: u16,
    pub m3_len: usize,
    pub deauth_after: bool,
    pub deauth_reason: u32, // 802.11 reason code (15 = 4-way HS timeout/MIC failure)
    pub post_m2_eapol: u32, // EAPOL frames seen after M2 (M1 retries or M3)
    /// M3 candidates REFUSED before any key install (bad MIC / ANonce changed / replay not newer).
    pub m3_rejected: u32,
    pub last_eapol_ki: u16, // key info of the last post-M2 EAPOL (retry vs M3 discriminator)
    pub m2_dump: [u8; 140], // the exact M2 ethernet frame we built (for offline verification)
    pub m2_len: usize,
    pub snonce: [u8; 32], // the SNonce we used (to recompute the MIC offline)
    pub m4_tx_ok: bool, // M4 (final handshake msg) was built + sent
    pub deauth_after_m4: bool, // a deauth arrived AFTER M4 (handshake rejected / port not held)
    pub ptk_set_ok: bool, // the pairwise TK was installed (WLC_SET_KEY)
    pub gtk_unwrapped: bool, // the GTK KDE was found + AES-unwrapped from M3
    pub gtk_keyid: u8,
    pub gtk_set_ok: bool, // the group key was installed (WLC_SET_KEY)
    pub gtk_unwrap_some: bool, // aes_unwrap returned Some (integrity passed) — vs None (KEK/blob wrong)
    pub m3_dump: [u8; 160], // the raw M3 ethernet EAPOL frame (for offline GTK-KDE analysis)
    pub m3_dump_len: usize,
}

impl Wpa4Way {
    pub fn new() -> Self {
        Wpa4Way {
            have_m1: false, kdv: 0, snonce_ok: false, m2_tx_ok: false, m3_seen: false,
            m3_key_info: 0, m3_len: 0, deauth_after: false, deauth_reason: 0,
            post_m2_eapol: 0, m3_rejected: 0, last_eapol_ki: 0,
            m2_dump: [0; 140], m2_len: 0, snonce: [0; 32],
            m4_tx_ok: false, deauth_after_m4: false,
            ptk_set_ok: false, gtk_unwrapped: false, gtk_keyid: 0, gtk_set_ok: false,
            gtk_unwrap_some: false, m3_dump: [0; 160], m3_dump_len: 0,
        }
    }
}

/// The RSN information element for WPA2-PSK / CCMP. MUST match what the firmware put in the
/// (re)association request or the AP rejects M2. group=CCMP, pairwise=CCMP, akm=PSK, no caps.
const RSN_IE_PSK_CCMP: [u8; 22] = [
    0x30, 0x14, 0x01, 0x00, // id, len=20, version 1
    0x00, 0x0f, 0xac, 0x04, // group cipher = CCMP
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, // pairwise count 1, CCMP
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, // akm count 1, PSK
    0x0c, 0x00, // RSN capabilities = 0x000c — MUST match the firmware's assoc-req IE
                // (16 PTKSA replay counters); 0x0000 -> AP rejects M2 as "WPA IE ... did
                // not match with msg 2/4". Confirmed via hostapd -dd of the STA's Assoc Req.
];

/// S1 of the host supplicant: parse M1, derive the PTK, build + send M2, and watch channel 2
/// for M3 (which proves M2's MIC — hence the PTK — was accepted) plus any deauth. `m1` is the
/// captured ethernet EAPOL frame (dst=STA, src=AP). Key install + M4 are S2.
pub fn wpa_handshake(m1: &[u8], m1_len: usize, pmk: &[u8; 32], out: &mut Wpa4Way) {
    let body = 18; // eth(14) + 802.1X hdr(4)
    if m1_len < body + 95 {
        return; // need a full EAPOL-Key body
    }
    out.have_m1 = true;
    let mut spa = [0u8; 6];
    spa.copy_from_slice(&m1[0..6]); // dst of M1 = us
    let mut aa = [0u8; 6];
    aa.copy_from_slice(&m1[6..12]); // src of M1 = AP
    let m1_ki = u16::from_be_bytes([m1[body + 1], m1[body + 2]]);
    out.kdv = (m1_ki & 0x0007) as u8;
    let x1ver = m1[14]; // 802.1X protocol version to echo
    let mut replay = [0u8; 8];
    replay.copy_from_slice(&m1[body + 5..body + 13]);
    let mut anonce = [0u8; 32];
    anonce.copy_from_slice(&m1[body + 13..body + 45]);

    // SNonce from the HW TRNG (fail-closed: no entropy ⇒ no handshake).
    let mut snonce = [0u8; 32];
    for k in 0..4 {
        match crate::rng200::next_word_strict() {
            Some(w) => snonce[k * 8..k * 8 + 8].copy_from_slice(&w.to_le_bytes()),
            None => return,
        }
    }
    out.snonce_ok = true;

    let ptk = crate::wpa::wpa_ptk(pmk, &aa, &spa, &anonce, &snonce);
    let mut kck = [0u8; 16];
    kck.copy_from_slice(&ptk[0..16]);

    // Build M2: EAPOL-Key, key info = M1 version | pairwise | MIC; key data = RSN IE.
    let kd = RSN_IE_PSK_CCMP.len(); // 22
    let mut m2 = [0u8; 14 + 4 + 95 + 22];
    m2[0..6].copy_from_slice(&aa); // dst = AP
    m2[6..12].copy_from_slice(&spa); // src = us
    m2[12] = 0x88;
    m2[13] = 0x8E; // EAPOL ethertype
    m2[14] = x1ver;
    m2[15] = 0x03; // EAPOL-Key
    let x1len = (95 + kd) as u16;
    m2[16..18].copy_from_slice(&x1len.to_be_bytes());
    m2[body] = 0x02; // descriptor type RSN
    let m2_ki = (m1_ki & 0x0007) | 0x0008 | 0x0100; // version | pairwise | MIC
    m2[body + 1..body + 3].copy_from_slice(&m2_ki.to_be_bytes());
    // key length @ +3 = 0; replay @ +5; nonce @ +13; iv/rsc/keyid zero; mic @ +77 zero.
    m2[body + 5..body + 13].copy_from_slice(&replay);
    m2[body + 13..body + 45].copy_from_slice(&snonce);
    m2[body + 93..body + 95].copy_from_slice(&(kd as u16).to_be_bytes());
    m2[body + 95..body + 95 + kd].copy_from_slice(&RSN_IE_PSK_CCMP);
    // MIC over the whole 802.1X frame (offset 14..end) with the MIC field zeroed.
    let mic = crate::wpa::wpa_mic_sha1(&kck, &m2[14..]);
    m2[body + 77..body + 93].copy_from_slice(&mic);

    // Snapshot the exact M2 + SNonce for offline verification on the console.
    let dl = m2.len().min(out.m2_dump.len());
    out.m2_dump[..dl].copy_from_slice(&m2[..dl]);
    out.m2_len = dl;
    out.snonce = snonce;

    out.m2_tx_ok = sdpcm_data_tx(&m2);

    // Watch for M3 (another EAPOL from the AP) or a deauth. BOUNDED so wifi_join always
    // returns promptly: M3 arrives within ~1 s of M2 (a few hundred reads); a hard cap of
    // 2500 dry reads bounds the no-M3 failure case, and after M4 we linger only a short
    // window (m4_deadline) to catch an immediate deauth. (Earlier the post-M3 loop ran to
    // 5000 with no break — up to ~1 min of dry polling that looked like a freeze.)
    let mut rx = [0u8; 2048];
    let mut i = 0u32;
    let mut m4_deadline: u32 = 0; // 0 = unset; once M4 is sent, break at this iteration
    dbg_putc(b'<'); // entering the M3 watch loop
    while i < 2500 {
        i += 1;
        if m4_deadline != 0 && i >= m4_deadline {
            break; // short post-M4 window elapsed with no deauth ⇒ handshake held
        }
        if i % 256 == 0 {
            let _ = ensure_ht_avail();
        }
        match read_sdpcm_frame(&mut rx) {
            Some((2, _h, doff)) => {
                let bdc_doff = rx[doff + 3] as usize;
                let eth = doff + 4 + bdc_doff * 4;
                if eth + body + 3 > rx.len() {
                    continue;
                }
                if u16::from_be_bytes([rx[eth + 12], rx[eth + 13]]) == 0x888E {
                    let ki = u16::from_be_bytes([rx[eth + body + 1], rx[eth + body + 2]]);
                    out.post_m2_eapol += 1;
                    out.last_eapol_ki = ki;
                    // M3 = Key-ACK (0x80) AND Key-MIC (0x100) set. An M1 RETRY has ACK but
                    // NOT MIC — don't mistake it for M3 (that was the earlier bug).
                    // 802.11 §12.7.6.4 / audit 2026-10-08: VERIFY M3 before M4 or any key install — its
                    // MIC under our KCK (constant-time compare), the SAME ANonce as M1, and a replay
                    // counter NEWER than M1's. Anything else is ignored (the AP retransmits); nothing
                    // from an unauthenticated M3 is ever installed.
                    let m3_ok = ki & 0x0080 != 0 && ki & 0x0100 != 0 && !out.m3_seen && {
                        let xlen = u16::from_be_bytes([rx[eth + 16], rx[eth + 17]]) as usize;
                        let e0 = eth + 14;
                        let e1 = e0 + 4 + xlen;
                        if xlen < 95 || e1 > rx.len() || e1 - e0 > 512 {
                            false
                        } else {
                            let mut ep = [0u8; 512];
                            let n = e1 - e0;
                            ep[..n].copy_from_slice(&rx[e0..e1]);
                            let mo = body - 14 + 77; // MIC offset inside the EAPOL frame
                            let mut got = [0u8; 16];
                            got.copy_from_slice(&ep[mo..mo + 16]);
                            ep[mo..mo + 16].fill(0);
                            let want = crate::wpa::wpa_mic_sha1(&kck, &ep[..n]);
                            let mut diff = 0u8;
                            for k in 0..16 {
                                diff |= got[k] ^ want[k];
                            }
                            let r3 = u64::from_be_bytes([rx[eth + body + 5], rx[eth + body + 6], rx[eth + body + 7], rx[eth + body + 8], rx[eth + body + 9], rx[eth + body + 10], rx[eth + body + 11], rx[eth + body + 12]]);
                            diff == 0 && rx[eth + body + 13..eth + body + 45] == anonce[..] && r3 > u64::from_be_bytes(replay)
                        }
                    };
                    if ki & 0x0080 != 0 && ki & 0x0100 != 0 && !out.m3_seen && !m3_ok {
                        out.m3_rejected += 1;
                    }
                    if m3_ok {
                        out.m3_seen = true;
                        out.m3_key_info = ki;
                        out.m3_len = (rx.len() - eth).min(0xffff);
                        // Capture the raw M3 ethernet EAPOL frame for offline GTK-KDE analysis.
                        let m3n = (rx.len() - eth).min(160);
                        out.m3_dump[..m3n].copy_from_slice(&rx[eth..eth + m3n]);
                        out.m3_dump_len = m3n;
                        // --- S2: send M4 to complete the handshake. Echo M3's replay counter;
                        // M4 = pairwise|MIC|secure, zero nonce, empty key data, MIC over KCK.
                        let mut m3_replay = [0u8; 8];
                        m3_replay.copy_from_slice(&rx[eth + body + 5..eth + body + 13]);
                        let mut m4 = [0u8; 14 + 4 + 95];
                        m4[0..6].copy_from_slice(&aa);
                        m4[6..12].copy_from_slice(&spa);
                        m4[12] = 0x88;
                        m4[13] = 0x8E;
                        m4[14] = x1ver;
                        m4[15] = 0x03;
                        m4[16..18].copy_from_slice(&95u16.to_be_bytes());
                        m4[body] = 0x02;
                        let m4_ki = (m1_ki & 0x0007) | 0x0008 | 0x0100 | 0x0200; // ver|pairwise|MIC|secure
                        m4[body + 1..body + 3].copy_from_slice(&m4_ki.to_be_bytes());
                        m4[body + 5..body + 13].copy_from_slice(&m3_replay);
                        let mic4 = crate::wpa::wpa_mic_sha1(&kck, &m4[14..]);
                        m4[body + 77..body + 93].copy_from_slice(&mic4);
                        dbg_putc(b'3'); // M3 seen, M4 built
                        out.m4_tx_ok = sdpcm_data_tx(&m4);
                        dbg_putc(b'4'); // M4 sent

                        // --- S2b: install the keys so the firmware can encrypt/decrypt data.
                        // PTK's TK (ptk[32..48]) = pairwise; GTK from M3's encrypted key data.
                        let mut tk = [0u8; 16];
                        tk.copy_from_slice(&ptk[32..48]);
                        dbg_putc(b'P'); // about to install PTK
                        out.ptk_set_ok = wlc_set_key(0, &tk, &aa, true);
                        dbg_putc(b'p'); // PTK install returned
                        // M3 key data: len @ body+93 (BE16), encrypted blob @ body+95, AES-key-
                        // wrapped under the KEK (ptk[16..32]). Unwrap → KDEs; find the GTK KDE
                        // (OUI 00-0f-ac, data type 01) → keyid + GTK, then install as group key.
                        let kd_len = u16::from_be_bytes([rx[eth + body + 93], rx[eth + body + 94]]) as usize;
                        let kd_start = eth + body + 95;
                        if kd_len >= 16 && kd_len % 8 == 0 && kd_start + kd_len <= rx.len() {
                            let mut kek = [0u8; 16];
                            kek.copy_from_slice(&ptk[16..32]);
                            let mut plain = [0u8; 128];
                            dbg_putc(b'u'); // about to AES-unwrap the GTK
                            let unw = crate::aes::aes_unwrap(&kek, &rx[kd_start..kd_start + kd_len], &mut plain);
                            dbg_putc(b'U'); // unwrap returned
                            if let Some(pl) = unw {
                                out.gtk_unwrap_some = true;
                                dbg_putc(b'S'); // unwrap integrity OK (Some)
                                // Walk 802.11 information elements generically: each is
                                // [id][len][data]. hostapd's M3 key data is RSNE(id 0x30) THEN
                                // the GTK KDE (id 0xdd, OUI 00-0f-ac, type 01) — so we must SKIP
                                // non-matching elements, not break on the first non-0xdd (the
                                // leading RSNE). Only the GTK KDE is acted on. 0-len ⇒ padding end.
                                let mut p = 0usize;
                                while p + 2 <= pl {
                                    let klen = plain[p + 1] as usize;
                                    if klen == 0 || p + 2 + klen > pl {
                                        break;
                                    }
                                    let is_gtk = plain[p] == 0xdd
                                        && klen >= 6
                                        && plain[p + 2] == 0x00
                                        && plain[p + 3] == 0x0f
                                        && plain[p + 4] == 0xac
                                        && plain[p + 5] == 0x01;
                                    if is_gtk {
                                        // GTK KDE body: [keyid(bits0-1)+tx][rsvd][GTK...]
                                        out.gtk_keyid = plain[p + 6] & 0x03;
                                        let gtk = &plain[p + 8..p + 2 + klen];
                                        out.gtk_unwrapped = true;
                                        dbg_putc(b'G'); // about to install GTK
                                        out.gtk_set_ok = wlc_set_key(out.gtk_keyid as u32, gtk, &[0u8; 6], false);
                                        dbg_putc(b'g'); // GTK install returned
                                        break;
                                    }
                                    p += 2 + klen;
                                }
                            } else {
                                dbg_putc(b'N'); // unwrap None — KEK or blob offset/len wrong
                            }
                        }
                        // Linger a short window to catch a deauth (rejected handshake/keys).
                        // Each post-M4 read is DRY (handshake done, no EAPOL) and burns the
                        // full read_sdpcm_frame dry-timeout (~1.5s), so keep the window small:
                        // 20 reads ≈ 30s worst-case, and a real deauth returns fast. (400 here
                        // made the loop take ~10 min — slow, not hung: the earlier false alarm.)
                        m4_deadline = i + 20;
                    }
                }
            }
            Some((1, _h, doff)) => {
                let bdc_doff = rx[doff + 3] as usize;
                let ev = doff + 4 + bdc_doff * 4;
                if ev + 40 <= rx.len() {
                    let et = u32::from_be_bytes([rx[ev + 28], rx[ev + 29], rx[ev + 30], rx[ev + 31]]);
                    if et == WLC_E_DEAUTH || et == WLC_E_DEAUTH_IND || et == WLC_E_DISASSOC || et == WLC_E_DISASSOC_IND {
                        out.deauth_after = true;
                        if out.m4_tx_ok { out.deauth_after_m4 = true; }
                        out.deauth_reason = u32::from_be_bytes([rx[ev + 36], rx[ev + 37], rx[ev + 38], rx[ev + 39]]);
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    dbg_putc(b'>'); // watch loop exited — wifi_join returning
}

// --- BCDC control over SDIO F2 (SDPCM) — source-verified wire format ----------
// dcmd header: struct brcmf_proto_bcdc_dcmd { u32 cmd; u32 len; u32 flags; u32 status; }
const WLC_GET_VERSION: u32 = 1;
const WLC_SET_VAR: u32 = 263;
const WLC_GET_VAR: u32 = 262;
const BCDC_SET: u32 = 0x02; // flags bit1 = SET (0 = GET)
const SDPCM_HDRLEN: usize = 12; // 4 HW tag + 8 SW header
const BCDC_HDRLEN: usize = 16;
const SDPCM_CONTROL_CHANNEL: u8 = 0;
const SD_REG_INTSTATUS: u32 = 0x20;
const I_HMB_FRAME_IND: u32 = 0x40; // I_HMB_SW2 — a frame is ready on F2
const BRCMF_FIRSTREAD: usize = 64;

// SDPCM tx-credit + sequence state (brcmf init: tx_seq=255, tx_max=0 => 1 boot credit).
static mut TX_SEQ: u8 = 255;
// AP data-path diagnostics (read-only counters; no behavior depends on them):
// [0]=big TX ok [1]=big TX fail [2]=big RX (block remainder) [3]=last RX SW-hdr w1 raw
// [4]=small TX fail (byte-mode CMD53 error) [5]=credit-gate refusals
// [6]=RX frames terminated (sdio_rxfail) [7]=terminations whose RFRAMEBC never reached 0
// [8]=terminated: frame longer than the RX buffer [9]=terminated: block-mode remainder read failed
// [10]=terminated: byte-mode remainder read failed [11]=last terminated frame: hw_len | channel<<16
// [12]=last failed block read: stage<<24 | INT_STATUS low 24 bits
// [13]=superframes read + validated [14]=glom sub-frames delivered [15]=glom drops (bad/no
// descriptor, read/validate failure, oversize sub-frame)
// [16]=data frames held by firmware flow control (XOFF)
pub static mut AP_DIAG: [u32; 17] = [0; 17];
/// (tx_seq, tx_max, AP_DIAG) — for the AP beat line.
pub fn ap_diag() -> (u8, u8, [u32; 17]) {
    unsafe { (TX_SEQ, TX_MAX, AP_DIAG) }
}
static mut TX_MAX: u8 = 0;
static mut BCDC_REQID: u32 = 0;
// P10-C diagnostics for the first control round-trip (GET "ver").
// [0]=tx_seq used [1]=tx_ok [2]=credit_avail [3]=intstatus [4]=rx_ok [5]=hw_len
// [6]=cksum_ok [7]=channel [8]=doffset [9]=reqid_match [10]=bcdc_status [11]=tx_max_after
static mut BCDC_DIAG: [u32; 12] = [0; 12];
pub fn bcdc_diag() -> [u32; 12] {
    unsafe { BCDC_DIAG }
}

/// Cached SDIO-core regbase. AUDIT M-4: this is called from read_sdpcm_frame AND
/// bcdc_dcmd, i.e. once per frame poll. An EROM walk costs ~30 descriptor reads x
/// 7 SDIO commands each (~210 commands); wifi_scan polls up to 12000 times, so the
/// uncached form burned on the order of 2.5M SDIO transactions per scan. The core
/// layout is fixed for the life of the chip, so walk it once.
static mut SDIO_CORE_BASE: u32 = 0;
fn sdio_core_base() -> u32 {
    unsafe {
        if SDIO_CORE_BASE == 0 {
            SDIO_CORE_BASE = erom_find_core(CORE_SDIO_DEV).map(|(b, _)| b).unwrap_or(0);
        }
        SDIO_CORE_BASE
    }
}

/// Force the HT-chain resources up via the PMU min/max_res_mask (the SDIO-core
/// CHIPCLKCSR request path doesn't propagate on bare-metal HEQK). Idempotent.
fn force_ht_resmask() {
    let cc = SI_ENUM_BASE;
    let maxr = bp_r32(cc + CC_MAX_RES_MASK);
    bp_w32(cc + CC_MAX_RES_MASK, maxr | HT_RES_BITS);
    let minr = bp_r32(cc + CC_MIN_RES_MASK);
    bp_w32(cc + CC_MIN_RES_MASK, minr | HT_RES_BITS);
    bp_w32(cc + CC_PMUCONTROL, bp_r32(cc + CC_PMUCONTROL) | PMU_CTL_PLL_UPD);
}

static mut WAKE_DIAG: (u32, u32) = (0, 0); // (SLEEPCSR before, after wake)
/// Wake the chip: assert KSO (Keep-SDIO-On) and poll for DEVON (device on). After the
/// firmware boots it can idle into deep sleep (clocks off, KSO/DEVON drop) if unserviced
/// — then F1/F2 access returns 0 and CMD53-to-F2 times out. brcmf re-asserts KSO and
/// waits for DEVON before each transaction on SR-capable parts (43455 is SR-capable).
fn wake_chip() -> u8 {
    let before = cmd52(false, 1, SBSDIO_SLEEPCSR, 0).unwrap_or(0);
    let _ = cmd52(true, 1, SBSDIO_SLEEPCSR, before | SBSDIO_KSO_EN);
    let mut after = before;
    for _ in 0..200 {
        after = cmd52(false, 1, SBSDIO_SLEEPCSR, 0).unwrap_or(0);
        // DEVON (0x02) set = device awake and backplane reachable.
        if after & 0x02 != 0 {
            break;
        }
        let _ = cmd52(true, 1, SBSDIO_SLEEPCSR, after | SBSDIO_KSO_EN);
        delay(1_000);
    }
    unsafe { WAKE_DIAG = (before as u32, after as u32) };
    after
}
/// (SLEEPCSR before, after) the KSO wake — after should have DEVON(0x02) + KSO(0x01) set.
pub fn wake_diag() -> (u32, u32) {
    unsafe { WAKE_DIAG }
}

static mut P10C_STATE: [u32; 4] = [0; 4]; // [chip_id, f2_ior, sleepcsr, chipclkcsr] at txn time
/// Snapshot the SDIO link state at the control-path entry so we can tell a sleeping/dead
/// link (all reads 0) from a live one that just needs HT. [chip_id via CMD52, F2 IOR,
/// SLEEPCSR, CHIPCLKCSR].
fn p10c_state_probe() {
    let mut id = 0u32;
    // chip ID low byte via ChipCommon window (bp_r32) — proves the backplane is reachable.
    id = bp_r32(SI_ENUM_BASE) & 0xffff;
    let f2 = cmd52(false, 0, SDIO_FUNC_READY, 0).unwrap_or(0) as u32;
    let sleep = cmd52(false, 1, SBSDIO_SLEEPCSR, 0).unwrap_or(0) as u32;
    let clk = cmd52(false, 1, CHIPCLKCSR, 0).unwrap_or(0) as u32;
    unsafe { P10C_STATE = [id, f2, sleep, clk] };
}
/// [chip_id(0x4345=link alive), F2 IOR(0x04=ready), SLEEPCSR(0x03=awake), CHIPCLKCSR] at txn entry.
pub fn p10c_state() -> [u32; 4] {
    unsafe { P10C_STATE }
}

static mut HT_ENSURE_DIAG: u32 = 0;
/// Ensure the HT backplane clock is AVAILABLE (CHIPCLKCSR HT_AVAIL 0x80 reads back)
/// before F2 SDPCM traffic — the F2/DMA engine lives on HT; without it CMD53-to-F2
/// command-times-out (F1 always-on access still works). After the firmware boots it
/// takes over the PMU and lets the forced HT resources drop, so re-establish here:
/// try FORCE_HT (the running firmware may honor the request), else re-force via the
/// resource mask. Returns the final CHIPCLKCSR.
fn ensure_ht_avail() -> u8 {
    let clk = cmd52(false, 1, CHIPCLKCSR, 0).unwrap_or(0);
    if clk & SBSDIO_HT_AVAIL == 0 {
        let _ = cmd52(true, 1, CHIPCLKCSR, clk | SBSDIO_FORCE_HT);
        let mut up = false;
        for _ in 0..200 {
            if cmd52(false, 1, CHIPCLKCSR, 0).unwrap_or(0) & SBSDIO_HT_AVAIL != 0 {
                up = true;
                break;
            }
            delay(1_000);
        }
        if !up {
            force_ht_resmask();
            for _ in 0..300 {
                if cmd52(false, 1, CHIPCLKCSR, 0).unwrap_or(0) & SBSDIO_HT_AVAIL != 0 {
                    break;
                }
                delay(1_000);
            }
        }
    }
    let final_clk = cmd52(false, 1, CHIPCLKCSR, 0).unwrap_or(0);
    unsafe { HT_ENSURE_DIAG = final_clk as u32 };
    final_clk
}
/// CHIPCLKCSR after ensure_ht_avail (want HT_AVAIL 0x80 set before the F2 control txn).
pub fn ht_ensure_diag() -> u32 {
    unsafe { HT_ENSURE_DIAG }
}
/// SDIO F2 SDPCM access address: ChipCommon-window offset 0 with the 4-byte-access
/// flag (SBSDIO_SB_ACCESS_2_4B_FLAG 0x8000), matching brcmf_sdiod_send_buf.
const F2_SDPCM_ADDR: u32 = 0x8000;

static mut MAILBOX_DIAG: (u32, u32) = (0, 0); // (intstatus seen, tohostmailboxdata)
/// I_HMB_SW3: the firmware posted a host mailbox message (brcmfmac I_HMB_HOST_INT).
const I_HMB_HOST_INT: u32 = 1 << 7;
const HMB_DATA_NAKHANDLED: u32 = 0x0001;
const HMB_DATA_FC: u32 = 0x0004;
const HMB_DATA_FWHALT: u32 = 0x0010;
/// Data-path host mailbox: [0] messages, [1] last tohostmailboxdata, [2] FC updates via mailbox,
/// [3] NAK-handled, [4] FW-halt.
pub static mut HOSTMAIL_DIAG: [u32; 5] = [0; 5];

/// brcmf_sdio_hostmail: read tohostmailboxdata and ACK it (SMB_INT_ACK) — every time the firmware
/// posts one, also mid-traffic. heqk used to W1C I_HMB_HOST_INT in the frame reader without reading
/// or acknowledging the mailbox. An out-of-band flow-control update (HMB_DATA_FC, data[31:24]) is
/// applied like the in-band mask.
fn hostmail(sdb: u32) {
    let d = bp_r32(sdb + SD_REG_TOHOSTMAILBOXDATA);
    let _ = bp_w32(sdb + SD_REG_TOSBMAILBOX, SMB_INT_ACK);
    unsafe {
        HOSTMAIL_DIAG[0] += 1;
        HOSTMAIL_DIAG[1] = d;
        if d & HMB_DATA_FC != 0 {
            HOSTMAIL_DIAG[2] += 1;
            FC_MASK = (d >> 24) as u8;
        }
        if d & HMB_DATA_NAKHANDLED != 0 {
            HOSTMAIL_DIAG[3] += 1;
        }
        if d & HMB_DATA_FWHALT != 0 {
            HOSTMAIL_DIAG[4] += 1;
        }
    }
}
/// Service the firmware's software mailbox interrupt (DEVREADY/FWREADY posted right
/// after boot): read tohostmailboxdata, ACK via SMB_INT_ACK, then W1C the SDIO-core
/// intstatus. This de-asserts the firmware's in-band SDIO interrupt so it stops
/// wedging the SDHCI command engine. Safe to call repeatedly.
fn drain_firmware_mailbox() {
    let sdb = sdio_core_base();
    if sdb == 0 {
        return;
    }
    let intstat = bp_r32(sdb + SD_REG_INTSTATUS);
    let mbdata = bp_r32(sdb + SD_REG_TOHOSTMAILBOXDATA);
    // ACK the firmware's software mailbox, then clear the handled intstatus bits.
    let _ = bp_w32(sdb + SD_REG_TOSBMAILBOX, SMB_INT_ACK);
    if intstat != 0 {
        let _ = bp_w32(sdb + SD_REG_INTSTATUS, intstat);
    }
    unsafe { MAILBOX_DIAG = (intstat, mbdata) };
}
/// (SDIO-core intstatus, tohostmailboxdata) seen when the firmware's mailbox was drained.
pub fn mailbox_diag() -> (u32, u32) {
    unsafe { MAILBOX_DIAG }
}
/// Control credits available (u8 modulo-256), per brcmf txctl_ok.
fn credit_avail() -> u8 {
    unsafe { TX_MAX.wrapping_sub(TX_SEQ) }
}
fn txctl_ok() -> bool {
    #[cfg(feature = "wifi-core")]
    tx_settle(true); // a control request's sequence must be final: the stream empties its ring first
    let d = credit_avail();
    d != 0 && (d & 0x80) == 0
}

fn bcdc_iovar_set(iovar: &[u8]) -> bool {
    bcdc_dcmd(WLC_SET_VAR, BCDC_SET, iovar, &mut []).0
}
fn bcdc_iovar_get(name: &[u8], out: &mut [u8]) -> bool {
    let mut req = [0u8; 64];
    let n = iovar_buf(name, &[], &mut req);
    bcdc_dcmd(WLC_GET_VAR, 0, &req[..n], out).0
}

/// One BCDC dcmd request/reply on the SDPCM control channel (0) over F2. Returns
/// (ok, bcdc_status). Builds HW tag + 8-B SW header + 16-B BCDC dcmd + payload, gates
/// on tx credit, sends via CMD53 F2, then polls the SDIO-core intstatus frame-ind bit,
/// does the 64-B first read + remainder, validates the header, advances tx_max from the
/// reply's SW window byte, and copies the reply body (after doffset+16) into `reply`.
/// R7 (code review 2026-11-18): the last `bcdc_dcmd` never reached the firmware (no TX credit, or the control write
/// failed) — as opposed to a request the firmware got but answered late. Both return (false, 0).
static mut DCMD_NOT_SENT: bool = false;
/// R7: (authorize-iovar fallbacks tried, of them authorized, the last one's BCDC status) — the ioctl was refused.
pub static mut AUTH_IOVAR: (u32, u32, u32) = (0, 0, 0);
/// R7: (authorize ioctls sent again because the first never reached the firmware, of them authorized).
pub static mut AUTH_RESEND: (u32, u32) = (0, 0);
/// BENCH (`wifi-inject`): the next WLC_SCB_AUTHORIZE ioctl is reported never sent (the R7 metal proof).
#[cfg(feature = "wifi-inject")]
pub static mut INJECT_DROP_AUTHORIZE: bool = false;
/// Gap-fix E5: while a firmware reload runs, the slowest control round trip it made — (ms, cmd, iovar name, requests).
/// The ~980 ms reloads (vs ~830) sit after the upload, in the version / pre-init control requests (#1294); this names
/// the one that waited.
pub static mut CTL_SLOW: (u64, u32, [u8; 16], u32) = (0, 0, [0; 16], 0);
static mut CTL_SLOW_ON: bool = false;
fn bcdc_dcmd(cmd: u32, flags: u32, payload: &[u8], reply: &mut [u8]) -> (bool, u32) {
    #[cfg(feature = "wpa3")]
    ap_returning_parked();
    if !unsafe { CTL_SLOW_ON } {
        #[cfg(all(feature = "wpa3", feature = "wifi-inject"))]
        if unsafe { (*core::ptr::addr_of!(RETURNING)).waiting() } {
            // BENCH: which request holds the loop while stations come back
            let (t0, after) = (ms_now(), ms_now().saturating_sub(unsafe { PMKID_RESTORED_MS }));
            let r = bcdc_dcmd_raw(cmd, flags, payload, reply);
            let (dt, name) = (ms_now().saturating_sub(t0), unsafe { CTL_CUR.1 });
            if dt >= 3 && after < 4_000 {
                let nl = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                crate::_print(format_args!(" [WIFI-HEAL] bench: request {} {} held the loop {} ms, {} ms after the reload\n", cmd, core::str::from_utf8(&name[..nl]).unwrap_or("?"), dt, after));
            }
            return r;
        }
        return bcdc_dcmd_raw(cmd, flags, payload, reply);
    }
    let t0 = ms_now();
    let r = bcdc_dcmd_raw(cmd, flags, payload, reply);
    let dt = ms_now().saturating_sub(t0);
    unsafe {
        let s = &mut *core::ptr::addr_of_mut!(CTL_SLOW);
        s.3 += 1;
        if dt >= s.0 {
            s.0 = dt;
            s.1 = cmd;
            s.2 = CTL_CUR.1;
        }
    }
    r
}
fn bcdc_dcmd_raw(cmd: u32, flags: u32, payload: &[u8], reply: &mut [u8]) -> (bool, u32) {
    unsafe { DCMD_NOT_SENT = false };
    #[cfg(feature = "wifi-inject")]
    if cmd == WLC_SCB_AUTHORIZE && unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(INJECT_DROP_AUTHORIZE), false) } {
        crate::_print(format_args!(" [WIFI-INJECT] drop-authorize: this authorize ioctl is reported never sent (R7)\n"));
        unsafe { DCMD_NOT_SENT = true };
        return (false, 0);
    }
    let reqid = unsafe {
        BCDC_REQID = BCDC_REQID.wrapping_add(1);
        BCDC_REQID
    };
    let want_diag = reqid == 1; // capture the first control round-trip (the ver probe)
    // which request this is (cmd + the iovar name): named if its reply never comes (task 117)
    unsafe {
        CTL_PREV = (CTL_CUR_ID, CTL_CUR.0, CTL_CUR.1, CTL_CUR_OK);
        CTL_CUR_ID = reqid as u32;
        CTL_CUR_OK = 0;
        CTL_CUR.0 = cmd;
        CTL_CUR.1 = [0; 16];
        if cmd == WLC_SET_VAR || cmd == WLC_GET_VAR {
            let m = payload.iter().take(16).position(|&b| b == 0).unwrap_or(payload.len().min(16));
            CTL_CUR.1[..m].copy_from_slice(&payload[..m]);
        }
    }
    // --- credit gate. The very first control frame rides the boot credit (tx_max-tx_seq
    //     = 1). Later frames need the firmware to advance tx_max via a reply's window byte.
    let cred = credit_avail();
    if !txctl_ok() {
        if want_diag {
            unsafe { BCDC_DIAG[2] = cred as u32; }
        }
        unsafe { DCMD_NOT_SENT = true; CTL_NOT_SENT = CTL_NOT_SENT.wrapping_add(1) };
        return (false, 0);
    }
    let seq = unsafe { TX_SEQ };
    // ADR 0065 step 4d: the request is built by `hal::bcdc::request` (the frame layout below, host-tested) and written
    // as ONE byte-mode CMD53 to F2 — by el0-wifi when it is loaded, in-kernel otherwise (D5). The BCDC `len` is, for
    // a GET, the OUTPUT buffer size the firmware may fill; for a SET, the payload length. The interface bits select
    // the guest BSS while `with_if` does (0 = primary, byte-identical otherwise).
    let ifidx = unsafe { CUR_IF } & 0xf;
    let rid = reqid as u16;
    let el0h = if !unsafe { RADIO_OFF } { el0() } else { None };
    // S3c: a key install armed by `set_key_keyx` — el0-wifi builds this request itself from the key-transfer page (the
    // kernel never holds the key); the reply below is matched as for any request
    if let Some((slot, ea, index)) = unsafe { (*core::ptr::addr_of_mut!(KEYX_SEND)).take() } {
        let ok = el0h.and_then(|h| (h.key_install)(seq, ifidx, rid, slot, &ea, index)) == Some(1);
        if ok {
            unsafe { TX_SEQ = TX_SEQ.wrapping_add(1) };
        } else {
            return (false, 0);
        }
        return bcdc_wait(rid, reply, want_diag);
    }
    let tx_ok = match el0h.and_then(|h| (h.tx_ctl)(seq, ifidx, cmd, flags, rid, reply.len(), payload)) {
        Some(ok) => {
            if unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(EL0_TX_LOST), false) } {
                let _ = bus().txfail();
            }
            ok
        }
        None => {
            let mut frame = [0u8; hal::bcdc::FRAME_MAX];
            let total = hal::bcdc::request(seq, cmd, flags, rid, ifidx, payload, reply.len(), &mut frame);
            cmd53_write(2, F2_SDPCM_ADDR, &frame[..(total + 3) & !3])
        }
    };
    if tx_ok {
        unsafe { TX_SEQ = TX_SEQ.wrapping_add(1) }; // seq wraps at 256
    }
    if want_diag {
        unsafe {
            BCDC_DIAG[0] = seq as u32;
            BCDC_DIAG[1] = tx_ok as u32;
            BCDC_DIAG[2] = cred as u32;
        }
    }
    if !tx_ok {
        unsafe {
            CTL_CUR_OK = 2;
            DCMD_NOT_SENT = true;
        }
        return (false, 0);
    }
    // --- RX DEMUX: the firmware interleaves channel-1 EVENT frames and channel-2 DATA
    //     frames with our channel-0 CONTROL reply. Read frames one at a time, advance
    //     tx_max from EACH frame's SW window byte (credits flow from all channels), and
    //     keep going until we get the control reply with our reqid (or run dry).
    // Every frame goes through read_sdpcm_frame_dry — the SAME reader the data path uses (whole-
    // frame reads, brcmfmac rxfail termination, RX glom). This loop used to carry its own
    // pre-2026-11-04 reader (remainder capped at 512 B, half-read frames left in the F2 FIFO, no
    // superframes): any control request issued while traffic flowed could re-create the wedge.
    // Data/event frames that arrive while we wait are skipped (as before). 2 KB buffer so a
    // full-MTU data frame is read whole, not terminated.
    bcdc_wait(rid, reply, want_diag)
}

/// The second half of a control request: read frames until the reply to `rid` (parking station frames for the serve
/// loop), its body copied into `reply`. Shared by `bcdc_dcmd` and the S3c key-transfer install.
/// How long `bcdc_wait` waits for a frame (ms). 800 by default; the station keying path (in the serve loop) uses
/// `KEYING_DRY_MS`: a reply the firmware sends late (metal S4: ~810 ms, once in ~40 joins) cost two 800-ms waits —
/// a 2.87 s loop gap — though the firmware applied the request anyway.
static mut DCMD_DRY_MS: u32 = 800;
const KEYING_DRY_MS: u32 = 250;
/// While alive, the per-station control requests of the serve loop (key install, authorize, the firmware PMKSA list,
/// auth_status) wait at most `KEYING_DRY_MS` per reply; BSS-level requests (bring-up, live apply) keep 800 ms.
struct KeyingWait(u32);
impl KeyingWait {
    fn new() -> Self {
        let prev = unsafe { DCMD_DRY_MS };
        unsafe { DCMD_DRY_MS = KEYING_DRY_MS };
        KeyingWait(prev)
    }
}
impl Drop for KeyingWait {
    fn drop(&mut self) {
        unsafe { DCMD_DRY_MS = self.0 };
    }
}

/// Control-reply hunts that ran out of their overall budget while other frames kept arriving.
pub static mut DCMD_DEADLINE_HITS: u32 = 0;

/// The no-reply kick (task 117): after this long with no frame at all, `bcdc_wait` writes one control frame.
#[cfg(not(feature = "ctl-kick-fast"))]
const CTL_KICK_MS: u64 = 150;
/// Bench (metal 2026-12-06, 1 h on main and on `idle-deep`): 38 kicks in the hour, 40 of 41 replies came right after
/// the kick, and each of those waits held core 0's AP loop for the full 150 ms (30-38 windows an hour with a loop
/// gap of ~145 ms). A reply the firmware does not hold comes within a few ms, so the kick goes out after 20 ms.
#[cfg(feature = "ctl-kick-fast")]
const CTL_KICK_MS: u64 = 20;
/// Kicks written; replies that came after a kick.
pub static mut CTL_KICKS: u32 = 0;
pub static mut CTL_KICK_SAVED: u32 = 0;
/// Reads that ended long before their time was up (a frame that had to be terminated, a broken superframe): not a silence.
pub static mut CTL_EARLY: u32 = 0;
/// BENCH (`wifi-inject`): the next "is it an access point?" (WLC_GET_AP) has such a read before its reply.
#[cfg(feature = "wifi-inject")]
pub static mut INJECT_EARLY: bool = false;
fn inject_early() -> bool {
    #[cfg(feature = "wifi-inject")]
    if unsafe { CTL_CUR.0 == WLC_GET_AP && core::mem::replace(&mut *core::ptr::addr_of_mut!(INJECT_EARLY), false) } {
        return true;
    }
    false
}

/// One harmless control frame (GET "ver", its own request id, never waited for): the firmware sometimes releases a
/// held reply only when the host writes another frame. Same write path and credit gate as `bcdc_dcmd`.
fn ctl_kick() -> bool {
    if !txctl_ok() {
        return false;
    }
    let rid = unsafe {
        BCDC_REQID = BCDC_REQID.wrapping_add(1);
        BCDC_REQID
    } as u16;
    let mut req = [0u8; 16];
    let n = iovar_buf(b"ver", &[], &mut req);
    let seq = unsafe { TX_SEQ };
    let ifidx = unsafe { CUR_IF } & 0xf;
    let el0h = if !unsafe { RADIO_OFF } { el0() } else { None };
    let ok = match el0h.and_then(|h| (h.tx_ctl)(seq, ifidx, WLC_GET_VAR, 0, rid, 32, &req[..n])) {
        Some(ok) => {
            if unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(EL0_TX_LOST), false) } {
                let _ = bus().txfail();
            }
            ok
        }
        None => {
            let mut frame = [0u8; hal::bcdc::FRAME_MAX];
            let total = hal::bcdc::request(seq, WLC_GET_VAR, 0, rid, ifidx, &req[..n], 32, &mut frame);
            cmd53_write(2, F2_SDPCM_ADDR, &frame[..(total + 3) & !3])
        }
    };
    if ok {
        unsafe { TX_SEQ = TX_SEQ.wrapping_add(1) };
    }
    ok
}

/// Credit probes written (feature `credit-probe`): fire-and-forget control frames while data waits on a shut window.
pub static mut CREDIT_PROBES: u32 = 0;
/// The SDPCM credit window is refreshed only from the header of a frame the host READS. Under one-way downstream
/// traffic (UDP to a station that sends nothing back) the firmware frees its buffers but has nothing to send, so the
/// window stays shut until some frame arrives — metal 2026-12-10: UDP internet -> station lost 40-60 % from 50 Mbit/s
/// offered, with a heal kick every 100 ms; the same stream with a 300 datagram/s trickle from the station lost 0.0 %
/// at 100 Mbit/s. One harmless control frame (the reserved control credit, never waited for) makes the firmware send
/// its reply, whose header carries the current window; the serve loop reads it like any other frame.
///
/// A probe is never waited for, so it is bounded (REL-06 runs of 2026-12-24/25, 12 stalls of 2 s or more): in every
/// one the window read 0 (`tx_max == tx_seq`). Data never takes the last two credits, so two control frames had
/// taken them and neither had been answered; from then on NO control request could be written (`bcdc_dcmd` returns
/// "not sent" at 0: the timeout counter did not move while the heal ladder's kick, `pktcnts` and `sta_info` failed),
/// so the one act known to end a stall, a control frame, could not happen. Whether the firmware would have
/// answered it is not known; this change makes sure it can be written:
/// - a probe never takes the LAST credit: that one stays for a request that is waited for (the heal kick);
/// - a second probe is not written until a frame has been read since the first (`apply_window` clears the mark).
pub static mut CREDIT_PROBE_HELD: u32 = 0;
static mut PROBE_UNANSWERED: bool = false;
#[cfg(feature = "credit-probe")]
pub fn credit_probe() -> bool {
    let d = credit_avail();
    if d < 2 || (d & 0x80) != 0 || unsafe { PROBE_UNANSWERED } {
        unsafe { CREDIT_PROBE_HELD = CREDIT_PROBE_HELD.wrapping_add(1) };
        return false;
    }
    let ok = ctl_kick();
    unsafe { PROBE_UNANSWERED = ok };
    if ok {
        unsafe { CREDIT_PROBES = CREDIT_PROBES.wrapping_add(1) };
    }
    ok
}

/// Control requests whose reply never came; the request being sent and the last one that timed out (cmd, iovar name).
pub static mut CTL_TIMEOUTS: u32 = 0;
/// Control frames for another request id seen while waiting: a late reply to a request that already timed out.
pub static mut CTL_OTHER: u32 = 0;
static mut CTL_OTHER_LAST: (u32, u32, u32, u32, u32) = (0, 0, 0, 0, 0);
/// The request in flight: its id and outcome (0 = no reply yet / 1 = its reply came / 2 = its write failed);
/// and the request before it (id, cmd, name, outcome) as it was when the next one started.
static mut CTL_CUR_ID: u32 = 0;
static mut CTL_CUR_OK: u8 = 0;
static mut CTL_PREV: (u32, u32, [u8; 16], u8) = (0, 0, [0; 16], 0);
static mut CTL_PREV_AT_OTHER: (u32, u32, [u8; 16], u8) = (0, 0, [0; 16], 0);
/// The slowest control reply since the last reset: (ms, cmd, iovar name).
static mut CTL_SLOWEST: (u32, u32, [u8; 16]) = (0, 0, [0; 16]);
static mut CTL_CUR: (u32, [u8; 16]) = (0, [0; 16]);
static mut CTL_TO_LAST: (u32, [u8; 16]) = (0, [0; 16]);

fn bcdc_wait(rid: u16, reply: &mut [u8], want_diag: bool) -> (bool, u32) {
    let mut rx = [0u8; 2048];
    let mut status = 0u32;
    let mut got_ctrl = false;
    let mut last_chan = 0xffu8;
    let mut last_len = 0u16;
    let mut last_doff = 0usize;
    let mut reqid_match = false;
    let mut last_cksum_ok = false;
    let mut any_rx = false;
    let intstat_seen = 0u32;
    // The WHOLE hunt is bounded by the dry budget, not each read: with station traffic flowing, every read returns some
    // other frame just before its own dry wait ends, and 40 reads at a 5 Hz ping took 8.1 s with the AP loop blocked
    // (CM5 soak 2026-11-17: a `pmkid_info` set whose reply never came, during a station's SAE join). Each read gets the
    // time left; with no traffic this is the single dry wait it always was.
    let budget = unsafe { DCMD_DRY_MS } as u64;
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    let t_start = ticks();
    // Task 117 (CM5 2026-11-17): the firmware sometimes holds a ready reply until the host writes another frame (the
    // reply to request N surfaced only during N+1's wait, even with a 2 s budget). After CTL_KICK_MS with nothing,
    // ONE harmless control frame is written (`ctl_kick`) and the wait goes on for our reply; the kick's own reply is
    // skipped like any stale one. Same remedy as the serve loop's TX-stall kick.
    let mut kicked = false;
    'frames: for _frame in 0..40 {
        let spent = ticks().wrapping_sub(t_start) / (f / 1000).max(1);
        if spent >= budget {
            unsafe { DCMD_DEADLINE_HITS = DCMD_DEADLINE_HITS.wrapping_add(1) };
            break 'frames;
        }
        let dry = if kicked || budget <= CTL_KICK_MS { budget - spent } else { CTL_KICK_MS.saturating_sub(spent).max(1) };
        let got = if inject_early() { None } else { read_sdpcm_frame_dry(&mut rx, dry as u32) };
        let Some((channel, hw_len, doffset)) = got else {
            let now = ticks().wrapping_sub(t_start) / (f / 1000).max(1);
            if !kicked && budget > CTL_KICK_MS && now >= CTL_KICK_MS && now < budget {
                kicked = true;
                if ctl_kick() {
                    unsafe { CTL_KICKS = CTL_KICKS.wrapping_add(1) };
                }
                continue 'frames;
            }
            // One bad frame does not end the wait for our reply. It did: the reply then came during the next request, and so
            // on, five in a row; the radio read as "not an access point" and the device restarted (metal 2027-01-01, 1 of 39).
            if now + 1 < budget {
                unsafe { CTL_EARLY = CTL_EARLY.wrapping_add(1) };
                delay(1_000);
                continue 'frames;
            }
            break 'frames; // dry
        };
        any_rx = true;
        last_cksum_ok = true;
        last_chan = channel;
        last_len = hw_len;
        last_doff = doffset;
        let valid = (hw_len as usize).min(rx.len());
        // Our reply = a control (channel 0) frame with a whole BCDC header and our request id (`hal::bcdc::reply`,
        // fuzzed: its input is the firmware's output). The id is compared on the 16 bits the frame carries.
        let r = hal::bcdc::reply(&rx, valid, channel, doffset, rid);
        if let hal::bcdc::Reply::OtherCtl = r {
            unsafe { CTL_OTHER = CTL_OTHER.wrapping_add(1) }; // a late reply to an earlier request (task 117)
            // what that frame really is: (expected id, frame length, data offset, the id and cmd it carries)
            let w = |o: usize| rx.get(doffset + o..doffset + o + 4).map_or(0xffff_ffff, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            unsafe {
                CTL_OTHER_LAST = (rid as u32, valid as u32, doffset as u32, w(8) >> 16, w(0));
                CTL_PREV_AT_OTHER = CTL_PREV;
            }
        }
        if let hal::bcdc::Reply::Ours { status: st, off, end } = r {
            unsafe { CTL_CUR_OK = 1 };
            if kicked {
                unsafe { CTL_KICK_SAVED = CTL_KICK_SAVED.wrapping_add(1) };
            }
            let lat = (ticks().wrapping_sub(t_start) / (f / 1000).max(1)) as u32;
            if lat > unsafe { CTL_SLOWEST.0 } {
                unsafe { CTL_SLOWEST = (lat, CTL_CUR.0, CTL_CUR.1) };
            }
            status = st;
            reqid_match = true;
            got_ctrl = true;
            if !reply.is_empty() && off < end {
                let m = reply.len().min(end - off);
                reply[..m].copy_from_slice(&rx[off..off + m]);
            }
            break 'frames;
        }
        // else: event/data frame or wrong reqid — park station frames for the serve loop (COR-M4),
        // then read the next.
        if channel != SDPCM_CONTROL_CHANNEL {
            defer_push(&rx[..valid], channel, valid as u16, doffset);
        }
    }
    if want_diag {
        unsafe {
            BCDC_DIAG[3] = intstat_seen;
            BCDC_DIAG[4] = any_rx as u32;
            BCDC_DIAG[5] = last_len as u32;
            BCDC_DIAG[6] = last_cksum_ok as u32;
            BCDC_DIAG[7] = last_chan as u32;
            BCDC_DIAG[8] = last_doff as u32;
            BCDC_DIAG[9] = reqid_match as u32;
            BCDC_DIAG[10] = status;
            BCDC_DIAG[11] = TX_MAX as u32;
        }
    }
    // success = got the control reply with our reqid and no BCDC error status.
    if !got_ctrl {
        unsafe {
            CTL_TIMEOUTS = CTL_TIMEOUTS.wrapping_add(1);
            CTL_TO_LAST = CTL_CUR;
        }
    }
    (got_ctrl && reqid_match && status == 0, status)
}

/// P10-C metal gate — the canonical control round-trip: GET "ver". If this returns a
/// non-empty version string with status 0, the entire SDPCM/BCDC path works and
/// clmload/country will follow. `out` receives the version string.
pub fn bcdc_ver_probe(out: &mut [u8]) -> bool {
    // 1. Wake the chip (assert KSO, wait DEVON) — the firmware may have idled it into
    //    deep sleep between F2-ready and now, dropping all clocks (CHIPCLKCSR read 0x00).
    wake_chip();
    // 2. Snapshot link state (chip-id/F2-IOR/SLEEPCSR/CHIPCLKCSR) to tell sleep from dead.
    p10c_state_probe();
    // 3. Service the firmware's boot-time mailbox interrupt so it stops asserting the
    //    in-band SDIO card interrupt (which otherwise wedges the command engine).
    drain_firmware_mailbox();
    // 4. The F2/SDPCM DMA engine lives on the HT backplane clock, which the firmware let
    //    drop after boot. Re-establish HT (HT_AVAIL must read back) or CMD53-to-F2 times out.
    ensure_ht_avail();
    bcdc_iovar_get(b"ver", out)
}

// ---- ARI: non-blocking passive escan while the AP serves (ADR 0073 G54, assumption A7) ----
// `escan_start` issues the scan and returns; `ap_poll` records the WLC_E_ESCAN_RESULT events it meets in its normal
// event path (data frames keep flowing); `escan_poll` reports progress and aborts at the deadline. CM5 metal
// 2026-11-29: a listed chanspec (ch52/20, 110 ms dwell) completed in 114 ms; an UNLISTED one (ch149 under RO) never
// completed within 4 s — so the start refuses any chanspec missing from the firmware's `chanspecs` list.

/// One BSS heard by the scan.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct ScanBss {
    pub bssid: [u8; 6],
    pub chanspec: u16,
    pub rssi: i16,
}
/// Most BSS kept per scan (later ones are counted, not stored).
pub const SCAN_BSS_MAX: usize = 32;

/// The scan's state as `escan_poll` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscanState {
    Idle,
    Running,
    /// Finished: the firmware's final event status (0 = success), BSS heard, ms from start.
    Done { status: u32, heard: u32, ms: u64 },
    /// Not finished by the deadline: an abort was sent; BSS heard so far, ms from start.
    TimedOut { heard: u32, ms: u64 },
}

/// Why `escan_start` refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscanRefused {
    Busy,
    NoChannels,
    NotListed(u16),
    Firmware(u32),
}

struct Escan {
    active: bool,
    start_ms: u64,
    deadline_ms: u64,
    heard: u32,
    final_status: Option<u32>,
    bss: [ScanBss; SCAN_BSS_MAX],
    n: usize,
    sync_id: u16,
}
static mut ESCAN: Escan = Escan { active: false, start_ms: 0, deadline_ms: 0, heard: 0, final_status: None,
    bss: [ScanBss { bssid: [0; 6], chanspec: 0, rssi: 0 }; SCAN_BSS_MAX], n: 0, sync_id: 0x5100 };

fn escan_params(chans: &[u16], dwell_ms: u32, action: u16, sync_id: u16, out: &mut [u8; 112]) -> usize {
    let v2 = scan_ver_diag().0;
    let base = build_escan_params(out, v2);
    out[4..6].copy_from_slice(&action.to_le_bytes());
    out[6..8].copy_from_slice(&sync_id.to_le_bytes());
    let nch = chans.len().min(8);
    let list_at = if !v2 {
        out[8 + 43] = 0x01; // WL_SCANFLAGS_PASSIVE (wl_scan_params.scan_type)
        out[8 + 52..8 + 56].copy_from_slice(&dwell_ms.to_le_bytes()); // passive_time
        out[8 + 60..8 + 64].copy_from_slice(&(nch as u32).to_le_bytes()); // channel_num: low half = channels
        8 + 64
    } else {
        out[8 + 48..8 + 52].copy_from_slice(&1u32.to_le_bytes());
        out[8 + 60..8 + 64].copy_from_slice(&dwell_ms.to_le_bytes());
        out[8 + 68..8 + 72].copy_from_slice(&(nch as u32).to_le_bytes());
        8 + 72
    };
    for (i, &c) in chans[..nch].iter().enumerate() {
        out[list_at + 2 * i..list_at + 2 * i + 2].copy_from_slice(&c.to_le_bytes());
    }
    base.max(list_at + 2 * nch)
}

/// Start a passive escan of `chans` (≤ 8; each must be in `allowed`, the firmware's `chanspecs` list) with
/// `dwell_ms` per channel. Returns at once. The deadline is 2 × dwell × channels + 200 ms.
pub fn escan_start(chans: &[u16], dwell_ms: u32, allowed: &[u16], now_ms: u64) -> Result<(), EscanRefused> {
    let e = unsafe { &mut *core::ptr::addr_of_mut!(ESCAN) };
    if e.active {
        return Err(EscanRefused::Busy);
    }
    if chans.is_empty() || chans.len() > 8 {
        return Err(EscanRefused::NoChannels);
    }
    if let Some(&c) = chans.iter().find(|c| !allowed.contains(c)) {
        return Err(EscanRefused::NotListed(c));
    }
    e.sync_id = e.sync_id.wrapping_add(1);
    let mut p = [0u8; 112];
    let n = escan_params(chans, dwell_ms, 1, e.sync_id, &mut p); // WL_SCAN_ACTION_START
    let mut req = [0u8; 136];
    let k = iovar_buf(b"escan", &p[..n], &mut req);
    let (ok, st) = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &req[..k], &mut []);
    if !ok {
        return Err(EscanRefused::Firmware(st));
    }
    e.active = true;
    e.start_ms = now_ms;
    e.deadline_ms = now_ms + 2 * dwell_ms as u64 * chans.len() as u64 + 200;
    e.heard = 0;
    e.n = 0;
    e.final_status = None;
    Ok(())
}

/// `ap_poll`'s hook: a WLC_E_ESCAN_RESULT event at `ev` (the brcmf_event offset) while a scan runs. Bounded by the
/// received length; status 8 = one BSS follows, any other status ends the scan.
fn escan_event(rx: &[u8], ev: usize, status: u32, hw_len: usize) {
    let e = unsafe { &mut *core::ptr::addr_of_mut!(ESCAN) };
    if !e.active {
        return;
    }
    if status != 8 {
        e.final_status = Some(status);
        return;
    }
    e.heard = e.heard.saturating_add(1);
    #[cfg(feature = "ridtap")]
    crate::ridtap::escan(rx, ev, status, hw_len);
    let bi = ev + 72 + 12; // escan_result, then bss_info (as the boot scan reads it)
    let lim = hw_len.min(rx.len()); #[cfg(feature = "wifi-diag")] escan_ie_note(rx, bi, lim);
    if e.n < SCAN_BSS_MAX && bi + 80 <= lim {
        let mut bssid = [0u8; 6];
        bssid.copy_from_slice(&rx[bi + 8..bi + 14]);
        e.bss[e.n] = ScanBss { bssid, chanspec: u16::from_le_bytes([rx[bi + 72], rx[bi + 73]]), rssi: i16::from_le_bytes([rx[bi + 78], rx[bi + 79]]) };
        e.n += 1;
    }
}

/// Progress, once per AP-loop iteration. A finished scan is reported once and the state returns to Idle; at the
/// deadline an abort (WL_SCAN_ACTION_ABORT 3) is sent and TimedOut reported.
pub fn escan_poll(now_ms: u64) -> EscanState {
    let e = unsafe { &mut *core::ptr::addr_of_mut!(ESCAN) };
    if !e.active {
        return EscanState::Idle;
    }
    let ms = now_ms.saturating_sub(e.start_ms);
    if let Some(status) = e.final_status {
        e.active = false;
        return EscanState::Done { status, heard: e.heard, ms };
    }
    if now_ms >= e.deadline_ms {
        let mut p = [0u8; 112];
        let n = escan_params(&[], 0, 3, e.sync_id, &mut p);
        let mut req = [0u8; 136];
        let k = iovar_buf(b"escan", &p[..n], &mut req);
        let _ = bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &req[..k], &mut []);
        e.active = false;
        return EscanState::TimedOut { heard: e.heard, ms };
    }
    EscanState::Running
}

/// The BSS stored by the last scan (at most SCAN_BSS_MAX).
pub fn escan_results() -> &'static [ScanBss] {
    let e = unsafe { &*core::ptr::addr_of!(ESCAN) };
    &e.bss[..e.n]
}

/// Channel switch announcement on the running AP (ARI `ap_csa`, ADR 0073 D7b): the `csa` iovar with
/// `wl_chan_switch_t {uint8 mode; uint8 count; chanspec_t chspec; uint8 reg; uint8 frame_type}` (bcmdhd wlioctl.h;
/// mode 0 = stations may keep transmitting, frame_type 0 = CSA_BROADCAST_ACTION_FRAME). Returns at once; the switch
/// happens after `count` beacons (CM5 metal 2026-11-29: readback reached the target in 506 ms for count 5). The caller
/// polls `current_chanspec()` from the loop (Exec::step), never busy-waits. Use only for a move the metal capability
/// allows (CYW43455 7.45.265 + Pi 4: same band/width/centre primary flip; never into DFS). (accepted, BCDC status).
pub fn ap_csa(cs: u16, count: u8) -> (bool, u32) {
    let c = cs.to_le_bytes();
    let mut req = [0u8; 32];
    let n = iovar_buf(b"csa", &[0, count, c[0], c[1], 0, 0], &mut req);
    bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &req[..n], &mut [])
}

/// BENCH ONLY (feature `wifi-diag`, never shipped; tools/ci/shipping_guard.py forbids it): the ARI capability audit
/// primitives. The kernel's `wifidiag` calls these from the AP loop only (never concurrently with the serve path); the
/// iovar names and ioctl numbers are allow-listed there. Struct layouts are from bcmdhd `wlioctl.h` ($Id 609280) /
/// `wlioctl_defs.h` ($Id 677667): `wl_scan_params` (channel_num low half = channels, high half = SSIDs),
/// WL_SCANFLAGS_PASSIVE 0x01, WL_SCAN_ACTION_START 1.
#[cfg(feature = "wifi-diag")]
pub mod diag {
    use super::*;

    /// Milliseconds since boot (the audit's timings).
    pub fn now_ms() -> u64 {
        ms_now()
    }

    /// GET iovar `name` with `param` appended; the reply into `out`. (ok, BCDC status).
    pub fn get_iovar(name: &[u8], param: &[u8], out: &mut [u8]) -> (bool, u32) {
        let mut req = [0u8; 96];
        let n = iovar_buf(name, param, &mut req);
        bcdc_dcmd(WLC_GET_VAR, 0, &req[..n], out)
    }

    /// SET iovar `name` = `data`. (ok, BCDC status).
    pub fn set_iovar(name: &[u8], data: &[u8]) -> (bool, u32) {
        let mut req = [0u8; 96];
        let n = iovar_buf(name, data, &mut req);
        bcdc_dcmd(WLC_SET_VAR, BCDC_SET, &req[..n], &mut [])
    }

    /// GET ioctl `cmd` (a 4-byte zero parameter, a u32 reply). (ok, status, value).
    pub fn ioctl_get_u32(cmd: u32) -> (bool, u32, u32) {
        let mut o = [0u8; 4];
        let (ok, st) = bcdc_dcmd(cmd, 0, &[0u8; 4], &mut o);
        (ok, st, u32::from_le_bytes(o))
    }

    /// SET ioctl `cmd` = `v` (le32). (ok, status).
    pub fn ioctl_set_u32(cmd: u32, v: u32) -> (bool, u32) {
        bcdc_dcmd(cmd, BCDC_SET, &v.to_le_bytes(), &mut [])
    }

    /// WLC_DOWN / WLC_UP.
    pub fn down() -> (bool, u32) {
        bcdc_dcmd(WLC_DOWN, BCDC_SET, &0u32.to_le_bytes(), &mut [])
    }
    pub fn up() -> (bool, u32) {
        bcdc_dcmd(WLC_UP, BCDC_SET, &0u32.to_le_bytes(), &mut [])
    }

    /// SET `country` {abbrev, rev, ccode} directly (the boot path's once-only guard is not touched). (ok, status).
    pub fn country_set(iso: &[u8; 2], rev: i32) -> (bool, u32) {
        let mut cp = [0u8; 12];
        country_payload(iso, rev, &mut cp);
        set_iovar(b"country", &cp)
    }

}

/// BENCH (`wifi-diag`), G63 probe: WLC_GET_CHANNEL (29, verbatim from wlioctl_defs.h: "#define WLC_GET_CHANNEL 29")
/// returns channel_info_t { hw_channel, target_channel, scan_channel } (three LE int32). bss_info lagged a quick
/// restart on metal (2026-12-02 G63 rerun: it named the previous BSS's channel while the Pi saw the new one), so this
/// reads the radio's own channel next to it.
#[cfg(feature = "wifi-diag")]
pub fn channel_info() -> Option<[u32; 3]> {
    const WLC_GET_CHANNEL: u32 = 29;
    let mut rep = [0u8; 12];
    if !bcdc_dcmd(WLC_GET_CHANNEL, 0, &[0u8; 12], &mut rep).0 {
        return None;
    }
    let w = |o: usize| u32::from_le_bytes([rep[o], rep[o + 1], rep[o + 2], rep[o + 3]]);
    Some([w(0), w(4), w(8)])
}


/// Bench (`wifi-diag`), doc 109 stage P0: do passive-scan partial results carry the beacon's elements? Counts only:
/// [results, results whose ie_offset/ie_length (bss_info +116 / +120) lie inside the received frame with a
/// well-formed element list, results with an RSNE (0x30), results on `own` chanspec's control channel, results with
/// our own BSSID]; and the chanspec our own BSSID was reported with (0 = not seen). Nothing of another network is kept.
#[cfg(feature = "wifi-diag")]
pub static mut ESCAN_IE: ([u32; 5], u16) = ([0; 5], 0);
#[cfg(feature = "wifi-diag")]
pub static mut ESCAN_IE_OWN: (u16, [u8; 6]) = (0, [0; 6]);
/// Start a count: `own_cs` = the AP's operating chanspec, `own` = its BSSID.
#[cfg(feature = "wifi-diag")]
pub fn escan_ie_reset(own_cs: u16, own: [u8; 6]) {
    unsafe {
        ESCAN_IE = ([0; 5], 0);
        ESCAN_IE_OWN = (own_cs, own);
    }
}
#[cfg(feature = "wifi-diag")]
fn escan_ie_note(rx: &[u8], bi: usize, lim: usize) {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(ESCAN_IE) };
    let (own_cs, own) = unsafe { ESCAN_IE_OWN };
    c.0[0] += 1;
    if bi + 124 > lim {
        return;
    }
    let le16 = |o: usize| u16::from_le_bytes([rx[o], rx[o + 1]]);
    let le32 = |o: usize| u32::from_le_bytes([rx[o], rx[o + 1], rx[o + 2], rx[o + 3]]) as usize;
    let cs = le16(bi + 72);
    // the control channel: bss_info.ctl_ch (+75) when the firmware fills it, else the chanspec's channel byte
    let ctl = if rx[bi + 75] != 0 { rx[bi + 75] } else { cs as u8 };
    if own_cs != 0 && ctl == chanspec_primary(own_cs).0 {
        c.0[3] += 1;
    }
    if rx[bi + 8..bi + 14] == own {
        c.0[4] += 1;
        c.1 = cs;
    }
    let (off, len) = (le32(bi + 116), le32(bi + 120));
    if off < 124 || len < 2 || len > 2048 || bi + off + len > lim {
        return;
    }
    let ies = &rx[bi + off..bi + off + len];
    let (mut i, mut rsne) = (0usize, false);
    while i + 2 <= ies.len() {
        let l = ies[i + 1] as usize;
        if i + 2 + l > ies.len() {
            return; // not a well-formed element list: not counted as "with elements"
        }
        rsne |= ies[i] == 0x30;
        i += 2 + l;
    }
    c.0[1] += 1;
    if rsne {
        c.0[2] += 1;
    }
}

/// Control requests that were not written because the window was at 0 (no credit even for a control frame).
pub static mut CTL_NOT_SENT: u32 = 0;
/// One integer firmware variable by name, for bench logs (`None` = the firmware refused it or did not answer).
pub fn fw_iovar_i32(name: &[u8]) -> Option<i32> {
    let mut b = [0u8; 4];
    if !bcdc_iovar_get(name, &mut b) {
        return None;
    }
    Some(i32::from_le_bytes(b))
}

// ---- bench `wlstat` (Neuro doc 120): what the kernel's Wi-Fi leave counter reads from the driver ----
#[cfg(feature = "wlstat")]
static WL_STOPS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "wlstat")]
static WL_RELOADS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "wlstat")]
static WL_LEAVE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The reason field of a leave event (the event message's word at +36, after type at +28 and status at +32).
#[cfg(feature = "wlstat")]
fn wl_note_leave(rx: &[u8], doff: usize, et: u32) {
    let ev = doff + 4 + (*rx.get(doff + 3).unwrap_or(&0) as usize) * 4;
    let reason = rx.get(ev + 36..ev + 40).map_or(u32::MAX, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    WL_LEAVE.store(((et as u64) << 32) | reason as u64, core::sync::atomic::Ordering::Relaxed);
}

/// (event number, reason code) of the last leave event; the reason is `u32::MAX` when the event was too short.
#[cfg(feature = "wlstat")]
pub fn wl_last_leave() -> (u32, u32) {
    let v = WL_LEAVE.load(core::sync::atomic::Ordering::Relaxed);
    ((v >> 32) as u32, v as u32)
}

/// (access point stops, firmware reloads) since boot.
#[cfg(feature = "wlstat")]
pub fn wl_restarts() -> (u32, u32) {
    (WL_STOPS.load(core::sync::atomic::Ordering::Relaxed), WL_RELOADS.load(core::sync::atomic::Ordering::Relaxed))
}
