// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P15 — eMMC block device (BCM2712 second SDHCI @ 0x10_00FF_F000), READ-ONLY.
//!
//! A `broken-cd`, 8-bit, 1.8 V-VCCQ `brcm,bcm2712-sdhci` sharing `clk-emmc2` with
//! the live WiFi host. That sharing is why this driver calls the mailbox
//! `get_clock_rate` ONLY — never `set_clock_rate` (which would retune the WiFi
//! host mid-flight). It derives the SDCLK divisor from the read-back rate.
//!
//! Scope of this pass (SEALED_STORAGE.md phase A): read-only bring-up + single
//! block reads. The write path is compiled out unless `p15-write`. The driver
//! contains NO code path that can emit CMD38/ERASE, CMD42/LOCK, or any RPMB /
//! boot-area partition switch — reaching those is one wrong EXT_CSD index away
//! from an unrecoverable brick, so they simply do not exist here. CMD6/SWITCH does
//! not exist either, except in the bench feature `emmchs`: there it can write
//! exactly two VOLATILE EXT_CSD bytes, BUS_WIDTH [183] and HS_TIMING [185], through
//! the closed enum `BusSwitch` (the index is not a parameter; a const check
//! fails the build if a variant names any other byte). Both bytes are cleared by
//! power-up, hardware reset and CMD0 (JEDEC JESD84-B51 §7.4, the `_P` volatile
//! attribute), and the driver puts them back to legacy before every planned reset.
//!
//! ADR 0070 flash stub only (feature `flashstub`, never in a device image): one more gate, `admit_full_medium`,
//! opens LBA 0..SEC_COUNT of the user area for one flashing session after the stub's positive verdict. Still CMD24
//! only; the no-CMD6/38/42, no-partition-switch property above holds in that build too.
//!
//! Honesty: structured off the SD/eMMC spec + the metal-proven SDHCI primitives
//! transcribed into `sdhci.rs`. Wired behind `cfg(cm5)`; flash-validated like the
//! other CM5 probes.

#![cfg(feature = "cm5")]

use crate::sdhci::{BlkErr, Host, Resp};
use hal::{BlockDev, BlockErr};

/// The eMMC controller base + cfg block (decoded from the CM5 DT `mmc@fff000`).
pub const EMMC_HOST: usize = 0x10_00FF_F000;
pub const EMMC_CFG: usize = 0x10_00FF_F400;

/// The ONLY sectors this driver may ever write (SEALED_STORAGE.md reserved
/// window): LBA 2016..2047, clear of the MBR and butting against — never
/// entering — the first partition (LBA 2048). Enforced independently of the
/// store-layer guard.
pub const RESERVED_LBA_LO: u64 = 2016;
pub const RESERVED_LBA_HI: u64 = 2048;

// eMMC command indices used (read-only set — deliberately excludes 6/38/42).
const CMD0_GO_IDLE: u16 = 0;
const CMD1_SEND_OP_COND: u16 = 1;
const CMD2_ALL_SEND_CID: u16 = 2;
const CMD3_SET_RCA: u16 = 3;
const CMD7_SELECT: u16 = 7;
const CMD8_SEND_EXT_CSD: u16 = 8; // eMMC: read the 512-byte EXT_CSD (data phase)
const CMD9_SEND_CSD: u16 = 9;
const CMD16_SET_BLOCKLEN: u16 = 16;
const CMD17_READ_SINGLE: u16 = 17;
const CMD18_READ_MULTIPLE: u16 = 18;
/// Bench `emmchs` only: CMD6 SWITCH (through `BusSwitch` alone) and CMD13 SEND_STATUS (its completion check).
#[cfg(feature = "emmchs")]
const CMD6_SWITCH: u16 = 6;
#[cfg(any(feature = "emmchs", feature = "storvol"))]
const CMD13_SEND_STATUS: u16 = 13;
/// EXT_CSD DEVICE_TYPE [196]: bit 1 = High Speed eMMC at 52 MHz (JESD84-B51 §7.4.44).
#[cfg(feature = "emmchs")]
const EXT_CSD_DEVICE_TYPE: usize = 196;
/// EXT_CSD BUS_WIDTH [183] (write-only, volatile) and HS_TIMING [185] (volatile).
#[cfg(feature = "emmchs")]
const EXT_CSD_BUS_WIDTH: usize = 183;
#[cfg(feature = "emmchs")]
const EXT_CSD_HS_TIMING: usize = 185;
/// HS52 data-phase ceiling (JESD84-B51 §10.6: High Speed interface timing, 0-52 MHz).
#[cfg(feature = "emmchs")]
const HS_CLK_HZ: u32 = 52_000_000;

/// Bench `emmchs`: the ONLY EXT_CSD writes this driver can emit. A closed enum: the byte index is fixed per variant,
/// never a parameter, so no caller can reach PARTITION_CONFIG, RPMB, boot, cache or any other byte.
#[cfg(feature = "emmchs")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BusSwitch {
    Width1,
    Width4,
    Width8,
    TimingLegacy,
    TimingHs,
}

#[cfg(feature = "emmchs")]
impl BusSwitch {
    const ALL: [BusSwitch; 5] = [BusSwitch::Width1, BusSwitch::Width4, BusSwitch::Width8, BusSwitch::TimingLegacy, BusSwitch::TimingHs];
    const fn index_value(self) -> (usize, u8) {
        match self {
            BusSwitch::Width1 => (EXT_CSD_BUS_WIDTH, 0),
            BusSwitch::Width4 => (EXT_CSD_BUS_WIDTH, 1),
            BusSwitch::Width8 => (EXT_CSD_BUS_WIDTH, 2), // 8-bit SDR (never a DDR value)
            BusSwitch::TimingLegacy => (EXT_CSD_HS_TIMING, 0),
            BusSwitch::TimingHs => (EXT_CSD_HS_TIMING, 1), // High Speed (never HS200 / HS400)
        }
    }
    /// CMD6 argument: Access = 0b11 (write byte) [25:24], Index [23:16], Value [15:8], Cmd Set 0 (JESD84-B51 §6.10.4).
    const fn arg(self) -> u32 {
        let (i, v) = self.index_value();
        (0b11 << 24) | ((i as u32) << 16) | ((v as u32) << 8)
    }
}

#[cfg(feature = "emmchs")]
const _: () = {
    let mut k = 0;
    while k < BusSwitch::ALL.len() {
        let (i, v) = BusSwitch::ALL[k].index_value();
        assert!((i == EXT_CSD_BUS_WIDTH && v <= 2) || (i == EXT_CSD_HS_TIMING && v <= 1), "emmchs: CMD6 may write only BUS_WIDTH 0..2 or HS_TIMING 0..1");
        k += 1;
    }
};

/// Bench `emmchs`: one SWITCH, then CMD13 until the device is back in Transfer state. False on a command error,
/// SWITCH_ERROR (card status bit 7) or no return to Transfer within ~250 ms.
#[cfg(feature = "emmchs")]
fn switch(host: &Host, s: BusSwitch) -> bool {
    if host.cmd(CMD6_SWITCH, s.arg(), Resp::R1b, false).is_err() {
        return false;
    }
    for _ in 0..250 {
        if let Ok(st) = host.cmd(CMD13_SEND_STATUS, RCA << 16, Resp::R1, false) {
            if st & (1 << 7) != 0 {
                return false; // SWITCH_ERROR
            }
            if (st >> 9) & 0xF == 4 {
                return true; // CURRENT_STATE = tran
            }
        }
        wait_ms(1);
    }
    false
}

/// Bench `emmchs`: true while the device runs a non-legacy bus mode (so a planned reset must put it back first).
#[cfg(feature = "emmchs")]
static BUS_FAST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Bench `emmchs`: put BUS_WIDTH and HS_TIMING back to legacy (1-bit, default timing) before a planned reset, so the
/// boot ROM / bootloader meet the device as after power-up even if it skipped CMD0. Called by `smccc::system_reset`.
/// A no-op unless a faster mode is live.
#[cfg(feature = "emmchs")]
pub fn bus_legacy() {
    if BUS_FAST.swap(false, core::sync::atomic::Ordering::SeqCst) {
        let host = Host::new(EMMC_HOST, EMMC_CFG);
        let _ = switch(&host, BusSwitch::Width1);
        let _ = switch(&host, BusSwitch::TimingLegacy);
        host.set_bus(1, false);
    }
}

/// `emmchs`: the verdict of this boot's bus ladder: 0 = not run, 1 = a faster mode verified, 2 = none did (legacy
/// kept, at an in-spec clock). Bench `emmchs-withhold` withholds the A/B confirm unless it is 1.
#[cfg(feature = "emmchs")]
static BUS_VERDICT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Bench `emmchs`: true when this boot's ladder verified a faster mode (false before it ran or when none held).
#[cfg(feature = "emmchs")]
pub fn bus_verified() -> bool {
    BUS_VERDICT.load(core::sync::atomic::Ordering::SeqCst) == 1
}

/// The rung this boot's first ladder verified, packed: bits [7:0] bus width, bit 8 HS52, bits [31:16] the divisor
/// (at the corrected base). 0 = none. Later probes of the same boot switch straight to it and check one 64 KiB CMD18
/// against the boot's legacy reference (`LADDER_REF`) instead of re-running the whole ladder (each runtime consumer
/// probes its own handle: evidence log, cfgd, ARI log, counters, ...).
#[cfg(feature = "emmchs")]
static RUNG: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Its SDCLK in Hz, for the handle's `sdclk_hz`.
#[cfg(feature = "emmchs")]
static RUNG_HZ: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// When no rung verified: the legacy divisor at the corrected base (default timing within 26 MHz), 0 = keep the
/// probe's own legacy divisor (the firmware base was right).
#[cfg(feature = "emmchs")]
static LEGACY_DIV: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Its SDCLK in Hz (on the corrected base).
#[cfg(feature = "emmchs")]
static LEGACY_HZ: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Sectors the ladder compares: LBA 0..REF_SECTORS, read one by one in legacy mode first (the reference).
#[cfg(feature = "emmchs")]
const REF_SECTORS: usize = 128;
/// Data-phase SDCLK ceiling: eMMC default-speed (backward-compatible) timing, 0–26 MHz, no CMD6 needed.
const DATA_CLK_HZ: u32 = 25_000_000;

/// Host RCA we assign the eMMC (any non-zero value; the host owns it on eMMC).
const RCA: u32 = 1;
/// CMD1 argument: sector (block) addressing + the standard voltage window.
/// bit30 = access mode SECTOR; 0x00FF8000 = OCR voltage window.
const OCR_SECTOR_MODE: u32 = 1 << 30;
const OCR_VOLT_WINDOW: u32 = 0x00FF_8000;
const OCR_BUSY: u32 = 1 << 31; // R3 bit31: 1 = power-up complete
const EXT_CSD_SEC_COUNT: usize = 212; // SEC_COUNT[215:212] LE, in 512-B sectors
/// CACHE_CTRL (EXT_CSD[33]): bit 0 = the volatile cache is ON. Off after power-up until a host enables
/// it with CMD6 — which this driver can never emit. Read and REPORTED, never changed: the A/B snapshot
/// store's write ordering (commit header last) is only crash-consistent with the cache off (peer
/// review COR-P2), and a flush would need CMD6.
const EXT_CSD_CACHE_CTRL: usize = 33;
/// Wear (JEDEC eMMC 5.0+): PRE_EOL_INFO (267: 1 normal, 2 warning >= 80% reserved blocks used, 3 urgent)
/// and DEVICE_LIFE_TIME_EST_TYP_A/B (268/269: 0x01 = 0-10% of rated life used … 0x0A = 90-100%,
/// 0x0B = exceeded; 0 = not reported). The device's own estimate — reported, never invented.
const EXT_CSD_PRE_EOL_INFO: usize = 267;
const EXT_CSD_LIFE_TIME_EST_A: usize = 268;
const EXT_CSD_LIFE_TIME_EST_B: usize = 269;

/// A brought-up eMMC block device. Read-only unless built with `p15-write`.
pub struct Emmc {
    host: Host,
    #[allow(dead_code)]
    rca: u32,
    sec_count: u64,
    sector_addr: bool,
    /// EXT_CSD CACHE_CTRL bit 0 at probe (true = the volatile cache is enabled).
    cache_on: bool,
    /// EXT_CSD wear at probe: (PRE_EOL_INFO, LIFE_TIME_EST_TYP_A, LIFE_TIME_EST_TYP_B).
    wear: (u8, u8, u8),
    /// Data-phase SDCLK (Hz) chosen at probe.
    sdclk_hz: u32,
    /// CMD18 multi-block reads verified at probe against single-block reads (else every read is single).
    multi_ok: bool,
    /// Bench `emmchs`: (bus width, HS52) in effect after probe.
    #[cfg(feature = "emmchs")]
    bus: (u8, bool),
    /// One-shot narrowing write window for the reserved KEYSTORE window (write build).
    #[cfg(feature = "p15-write")]
    win: Option<(u64, u64)>,
    /// M3 DataVolume: a SECOND registered writable region (evidence log store), set by
    /// `set_data_volume` from the on-disk layout. Gate-1 allows the keystore window OR
    /// this region — NEVER LBA 0 / the boot slot. `dv_win` is its independent one-shot
    /// narrowing window (per-region narrowing preserved).
    #[cfg(feature = "p15-write")]
    dv: Option<(u64, u64)>,
    #[cfg(feature = "p15-write")]
    dv_win: Option<(u64, u64)>,
    /// A/B commit (BuildPlan M3 / Gate R): up to two BootConfig sectors (config.txt, tryboot.txt)
    /// ADMITTED one-shot by `admit_boot_config` — see the Gate-1 content rule in `write_block_impl`.
    #[cfg(feature = "p15-write")]
    bootcfg: [Option<u64>; 2],
    /// OTA (production phase 1): the INACTIVE A/B slot file's cluster run, admitted by
    /// `admit_inactive_slot` from the card itself (`hal::abslot`). The only boot-partition range
    /// that ever takes a bulk write; revoked when a BootConfig sector is admitted.
    #[cfg(feature = "p15-write")]
    slot: Option<(u64, u64)>, #[cfg(feature = "modelup")] model: hal::modelsig::ModelGate,
    /// Bench storsvc on the CM5 (operator 2026-12-16): the storage volume's blocks, admitted by `admit_store` from this
    /// medium's MBR (type 0xDD) and label. Writable while admitted; never the label sector, never outside the entry.
    #[cfg(feature = "storvol")]
    stor: Option<(u64, u64)>,
    /// ADR 0070 flash stub ONLY: the whole user area (LBA 0..sec_count) admitted for one flashing session by
    /// `admit_full_medium`. The field and the gate do not exist in any other build.
    #[cfg(feature = "flashstub")]
    full: bool,
}

impl Emmc {
    /// Read-only bring-up. On success the card is selected, block length is 512,
    /// sector addressing is asserted, and `sec_count` is read from EXT_CSD. On
    /// failure returns `(step, err)` so the metal probe can localise the stall.
    /// `step`: 1=reset 2=CMD0 3=CMD1 4=CMD2 5=CMD3 6=CMD9 7=CMD7 8=CMD16
    /// 9=CMD8/EXT_CSD 10=sector-addr assert.
    pub fn probe() -> Result<Emmc, (u8, BlkErr)> {
        let host = Host::new(EMMC_HOST, EMMC_CFG);

        // dump-before-touch happens in the caller via `host.dump()`.
        // `broken-cd` quirk: force card presence — RMW ONLY the presence bits in
        // SDIO_CFG_CTRL (cfg+0x00): SDCD_N_TEST_EN(bit31)=1, LEV(bit30)=0. We touch
        // nothing else in the cfg block (this is eMMC, not the SDIO WiFi quirks).
        unsafe {
            let p = EMMC_CFG as *mut u32;
            let ctrl = core::ptr::read_volatile(p);
            core::ptr::write_volatile(p, (ctrl & !(1u32 << 30)) | (1u32 << 31));
            core::arch::asm!("dsb sy");
        }

        host.reset_all();
        // Bus power on (VDD 3.3 V; signalling stays legacy — HOST_CTRL2 untouched,
        // per the fixed-1.8 V-VCCQ board note).
        host.power_on(0b111);

        // 390 kHz init clock, divisor derived from the READ-BACK clk-emmc2 rate
        // (get_clock_rate ONLY — never set it, the WiFi host shares this clock).
        let base_hz = crate::mailbox::get_clock_rate(crate::mailbox::CLK_EMMC2)
            .filter(|&r| r != 0)
            .unwrap_or(host.caps_base_mhz().max(1) * 1_000_000);
        let mut divisor = (base_hz / (2 * 390_000)) as u16;
        if divisor == 0 {
            divisor = 0x80; // safe fallback (matches the proven WiFi init divisor)
        }
        host.set_clock(divisor);

        // CMD0: go idle.
        host.cmd(CMD0_GO_IDLE, 0, Resp::NoResp, false)
            .map_err(|e| (2u8, e))?;

        // CMD1: SEND_OP_COND — poll until power-up (bit31). R3: no CRC/index check.
        let mut ocr = 0u32;
        let mut ready = false;
        for _ in 0..100 {
            match host.cmd(
                CMD1_SEND_OP_COND,
                OCR_SECTOR_MODE | OCR_VOLT_WINDOW,
                Resp::R3,
                false,
            ) {
                Ok(r) => {
                    ocr = r;
                    if r & OCR_BUSY != 0 {
                        ready = true;
                        break;
                    }
                }
                Err(_) => {}
            }
            wait_ms(2);
        }
        if !ready {
            return Err((3, BlkErr::CmdTimeout));
        }
        // Access mode: bit30 of the (busy-complete) OCR = 1 → sector addressing.
        let sector_addr = ocr & OCR_SECTOR_MODE != 0;

        // CMD2: ALL_SEND_CID (R2 — 136-bit). We only need the ACK.
        host.cmd(CMD2_ALL_SEND_CID, 0, Resp::R2, false)
            .map_err(|e| (4u8, e))?;

        // CMD3: on eMMC the HOST assigns the RCA (arg = RCA<<16). R1.
        host.cmd(CMD3_SET_RCA, RCA << 16, Resp::R1, false)
            .map_err(|e| (5u8, e))?;

        // CMD9: SEND_CSD (R2). Informational for the read-only path.
        host.cmd(CMD9_SEND_CSD, RCA << 16, Resp::R2, false)
            .map_err(|e| (6u8, e))?;

        // CMD7: SELECT the card (R1b).
        host.cmd(CMD7_SELECT, RCA << 16, Resp::R1b, false)
            .map_err(|e| (7u8, e))?;

        // CMD16: set the block length to 512 (R1).
        host.cmd(CMD16_SET_BLOCKLEN, 512, Resp::R1, false)
            .map_err(|e| (8u8, e))?;

        // CMD8: SEND_EXT_CSD — a 512-byte data read; SEC_COUNT[215:212] is the
        // capacity in 512-B sectors (the >2 GB path; CSD C_SIZE is only for small).
        let mut ext = [0u8; 512];
        host.set_block(512, 1);
        host.set_xfer_read_single();
        host.cmd(CMD8_SEND_EXT_CSD, 0, Resp::R1, true)
            .map_err(|e| (9u8, e))?;
        host.pio_in(&mut ext, 512).map_err(|e| (9u8, e))?;
        let sec_count = u32::from_le_bytes([
            ext[EXT_CSD_SEC_COUNT],
            ext[EXT_CSD_SEC_COUNT + 1],
            ext[EXT_CSD_SEC_COUNT + 2],
            ext[EXT_CSD_SEC_COUNT + 3],
        ]) as u64;

        // Assert sector addressing — a byte-addressed fallback could MISADDRESS a
        // multi-GB card and is never acceptable for a write-capable device.
        if !sector_addr {
            return Err((10, BlkErr::CmdError));
        }

        // Data-phase clock (2026-11-09: every transfer ran at the 390 kHz identification clock — ~5 ms per
        // sector, ~30 s of every boot). eMMC default-speed timing allows up to 26 MHz with NO CMD6/SWITCH (HS
        // timing / bus width stay untouched — this driver still cannot emit CMD6); only this host's own SDCLK
        // divisor changes (the shared clk-emmc2 source is never set). Verified by re-reading EXT_CSD at the new
        // clock; any mismatch or error falls back to the identification clock.
        let mut fast = base_hz.div_ceil(2 * DATA_CLK_HZ);
        if fast == 0 {
            fast = 1;
        }
        let mut sdclk_hz = base_hz / (2 * divisor.max(1) as u32);
        #[cfg_attr(not(feature = "emmchs"), allow(unused_mut, unused_variables))]
        let mut cur_div = divisor;
        if (fast as u16) < divisor {
            host.set_clock(fast as u16);
            let mut ext2 = [0u8; 512];
            host.set_block(512, 1);
            host.set_xfer_read_single();
            let ok = host.cmd(CMD8_SEND_EXT_CSD, 0, Resp::R1, true).is_ok() && host.pio_in(&mut ext2, 512).is_ok() && ext2[..] == ext[..];
            if ok {
                sdclk_hz = base_hz / (2 * fast);
                cur_div = fast as u16;
            } else {
                host.set_clock(divisor);
            }
        }
        let cache_on = ext[EXT_CSD_CACHE_CTRL] & 1 != 0;
        let wear = (ext[EXT_CSD_PRE_EOL_INFO], ext[EXT_CSD_LIFE_TIME_EST_A], ext[EXT_CSD_LIFE_TIME_EST_B]);
        // Decision-record evidence (RPMB, 2026-11-10): READ-ONLY fields of the EXT_CSD already read above — the
        // RPMB partition size (RPMB_SIZE_MULT x 128 KiB; 0 = none), the reliable-write sector count and the
        // EXT_CSD revision. Nothing here switches partitions or programs anything. Printed once per boot.
        static RPMB_SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        if !RPMB_SEEN.swap(true, core::sync::atomic::Ordering::Relaxed) {
            crate::_print(format_args!(" [EMMC-RPMB] RPMB_SIZE_MULT={} (RPMB partition {} KiB) REL_WR_SEC_C={} EXT_CSD_REV={} — read-only probe, no RPMB access\n",
                ext[168], ext[168] as u32 * 128, ext[222], ext[192]));
        }
        let mut e = Emmc {
            host,
            rca: RCA,
            sec_count,
            sector_addr,
            cache_on,
            wear,
            sdclk_hz,
            multi_ok: false,
            #[cfg(feature = "emmchs")]
            bus: (1, false),
            #[cfg(feature = "p15-write")]
            win: None,
            #[cfg(feature = "p15-write")]
            dv: None,
            #[cfg(feature = "p15-write")]
            dv_win: None,
            #[cfg(feature = "p15-write")]
            bootcfg: [None, None],
            #[cfg(feature = "p15-write")]
            slot: None, #[cfg(feature = "modelup")] model: hal::modelsig::ModelGate::NONE,
            #[cfg(feature = "storvol")]
            stor: None,
            #[cfg(feature = "flashstub")]
            full: false,
        };
        e.multi_ok = e.multi_selfcheck();
        // Bench `emmchs`: the ladder, from the legacy mode that just verified (multi-block included).
        #[cfg(feature = "emmchs")]
        if e.multi_ok {
            let dt = ext[EXT_CSD_DEVICE_TYPE];
            e.bus_ladder(dt, base_hz, cur_div);
            e.multi_ok = e.multi_selfcheck();
        }
        Ok(e)
    }

    /// Bench `emmchs`: try the faster modes in order — 8-bit HS52, 8-bit default timing, 4-bit HS52, 4-bit default
    /// timing (8-bit only when CAPS bit 18 says the host has it; HS52 only when DEVICE_TYPE bit 1 says the device does)
    /// — and keep the first that VERIFIES: CMD13 in `tran` after each SWITCH, then LBA 0..128 read four times with CMD18
    /// and once sector by sector, every byte equal to the legacy-mode reference. Any failure puts both bytes and the
    /// host back to legacy and tries the next rung. One `[P-emmc-bus]` row per rung on the first probe of the boot.
    #[cfg(feature = "emmchs")]
    fn bus_ladder(&mut self, device_type: u8, base_hz: u32, legacy_div: u16) {
        use core::sync::atomic::Ordering::SeqCst;
        static mut REF: [u8; REF_SECTORS * 512] = [0; REF_SECTORS * 512];
        static mut GOT: [u8; REF_SECTORS * 512] = [0; REF_SECTORS * 512];
        static REPORTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        let (rf, got) = unsafe { (&mut *core::ptr::addr_of_mut!(REF), &mut *core::ptr::addr_of_mut!(GOT)) };
        // Later probes of this boot: the first probe's verdict decides (the full ladder runs once per boot).
        match BUS_VERDICT.load(SeqCst) {
            1 => {
                if self.rung_again(rf, got, legacy_div) {
                    return;
                }
                BUS_VERDICT.store(2, SeqCst);
                crate::_print(format_args!(" [P-emmc-bus] DEGRADED — the verified rung failed its 64 KiB check on a later probe: legacy 1-bit for the rest of this boot\n"));
                self.legacy_in_spec();
                return;
            }
            2 => {
                self.legacy_in_spec();
                return;
            }
            _ => {}
        }
        let report = !REPORTED.swap(true, SeqCst);
        let legacy_hz = self.sdclk_hz;
        // The reference: sector by sector in the legacy mode.
        for k in 0..REF_SECTORS {
            let mut sec = [0u8; 512];
            if self.read_block_impl(k as u64, &mut sec).is_err() {
                BUS_VERDICT.store(2, SeqCst);
                return;
            }
            rf[k * 512..(k + 1) * 512].copy_from_slice(&sec);
        }
        // The real SDCLK, bounded from below by a timed 64 KiB CMD18 in 1-bit (each byte = 8 clocks on DAT0, plus
        // CRC/gaps: the clock is at least bits / time). On 2026-12-03 the 1-bit "25 MHz" path moved 6047 KiB/s (main,
        // [P-model-emmc]) — over 1-bit 25 MHz's 3125 KB/s ceiling — so the firmware's clk_emmc2 figure is not this
        // host's base. When the bound exceeds the computed clock by > 5 %, the base is scaled up by the whole factor.
        let frq: u64;
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq, options(nomem, nostack)) };
        let now = || -> u64 { let c: u64; unsafe { core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) c, options(nomem, nostack)) }; c };
        let t0 = now();
        let timed = self.read_multi(0, got).is_ok() && got[..] == rf[..];
        let ticks = now().wrapping_sub(t0).max(1);
        let bound_hz = ((REF_SECTORS as u64 * 512 * 8) * frq / ticks) as u32;
        let factor = if timed && u64::from(bound_hz) * 100 > u64::from(legacy_hz) * 105 { bound_hz.div_ceil(legacy_hz.max(1)) } else { 1 };
        let base_eff = base_hz.saturating_mul(factor.max(1));
        if report {
            crate::_print(format_args!(" [P-emmc-clk] firmware clk_emmc2 {} Hz (SDHCI CAPS base {} MHz), divisor {} -> computed SDCLK {} Hz; a timed 1-bit CMD18 moved {} B in {} us -> SDCLK >= {} Hz; base taken as {} Hz (x{}){}\n",
                base_hz, self.host.caps_base_mhz(), legacy_div, legacy_hz, REF_SECTORS * 512, ticks * 1_000_000 / frq.max(1), bound_hz, base_eff, factor,
                if factor > 1 { ": the 'default speed' clock is above the 26 MHz default-timing limit" } else { "" }));
        }
        let has8 = self.host.caps() & (1 << 18) != 0;
        let has_hs = device_type & 0x02 != 0;
        let def_div = base_eff.div_ceil(2 * DATA_CLK_HZ).max(1) as u16;
        for (bits, hs) in [(8u8, true), (8, false), (4, true), (4, false), (1, true)] {
            if (bits == 8 && !has8) || (hs && !has_hs) {
                continue;
            }
            let div = if hs { base_eff.div_ceil(2 * HS_CLK_HZ).max(1) as u16 } else { def_div };
            let mut step = "SWITCH HS_TIMING";
            let mut ok = !hs || switch(&self.host, BusSwitch::TimingHs);
            if ok {
                BUS_FAST.store(true, SeqCst);
                self.host.set_bus(1, hs);
                self.host.set_clock(div);
                step = "SWITCH BUS_WIDTH";
                ok = bits == 1 || switch(&self.host, if bits == 8 { BusSwitch::Width8 } else { BusSwitch::Width4 });
            }
            if ok {
                self.host.set_bus(bits, hs);
                if !hs {
                    self.host.set_clock(div);
                }
                step = "CMD18 compare";
                for _ in 0..4 {
                    got.fill(0);
                    ok = ok && self.read_multi(0, got).is_ok() && got[..] == rf[..];
                }
                if ok {
                    step = "CMD17 compare";
                    let mut sec = [0u8; 512];
                    ok = (0..REF_SECTORS).all(|k| self.read_block_impl(k as u64, &mut sec).is_ok() && sec[..] == rf[k * 512..(k + 1) * 512]);
                }
            }
            let hz = base_eff / (2 * div.max(1) as u32);
            if report {
                crate::_print(format_args!(" [P-emmc-bus] rung {}-bit {} at SDCLK {} Hz: {}\n", bits, if hs { "HS52" } else { "default timing" }, hz,
                    if ok { "VERIFIED (4 x 64 KiB CMD18 + 128 x CMD17 equal to the legacy reference)" } else { step }));
            }
            if ok {
                self.bus = (bits, hs);
                self.sdclk_hz = hz;
                if self.timed_read(report) {
                    RUNG.store(bits as u32 | (hs as u32) << 8 | (div as u32) << 16, SeqCst);
                    RUNG_HZ.store(hz, SeqCst);
                    BUS_VERDICT.store(1, SeqCst);
                    return;
                }
                self.bus = (1, false);
            }
            // back to legacy on both sides before the next rung
            let _ = switch(&self.host, BusSwitch::Width1);
            let _ = switch(&self.host, BusSwitch::TimingLegacy);
            self.host.set_bus(1, false);
            self.host.set_clock(legacy_div);
            BUS_FAST.store(false, SeqCst);
        }
        self.sdclk_hz = legacy_hz;
        // Legacy at default timing within 26 MHz on the CORRECTED base (when the timed bound showed the firmware
        // figure low, the probe's own legacy clock is above the default-timing limit).
        if factor > 1 && def_div > legacy_div {
            LEGACY_DIV.store(def_div as u32, SeqCst);
            LEGACY_HZ.store(base_eff / (2 * def_div as u32), SeqCst);
        }
        BUS_VERDICT.store(2, SeqCst);
        self.legacy_in_spec();
        if report {
            crate::_print(format_args!(" [P-emmc-bus] FAIL — no faster mode verified; legacy 1-bit at {} Hz kept{}\n", self.sdclk_hz,
                if cfg!(feature = "emmchs-withhold") { " (bench: the kernel withholds the A/B confirm)" } else { "" }));
        }
    }

    /// A later probe of a boot whose first ladder verified a rung: switch to it and check one 64 KiB CMD18 against
    /// the boot's legacy reference. False = back to legacy on both sides.
    #[cfg(feature = "emmchs")]
    fn rung_again(&mut self, rf: &[u8], got: &mut [u8], legacy_div: u16) -> bool {
        use core::sync::atomic::Ordering::SeqCst;
        let r = RUNG.load(SeqCst);
        let (bits, hs, div) = ((r & 0xff) as u8, r & 0x100 != 0, (r >> 16) as u16);
        let mut ok = !hs || switch(&self.host, BusSwitch::TimingHs);
        if ok {
            BUS_FAST.store(true, SeqCst);
            self.host.set_bus(1, hs);
            self.host.set_clock(div);
            ok = bits == 1 || switch(&self.host, if bits == 8 { BusSwitch::Width8 } else { BusSwitch::Width4 });
        }
        if ok {
            self.host.set_bus(bits, hs);
            if !hs {
                self.host.set_clock(div);
            }
            got.fill(0);
            ok = self.read_multi(0, got).is_ok() && got[..] == rf[..];
        }
        if ok {
            self.bus = (bits, hs);
            self.sdclk_hz = RUNG_HZ.load(SeqCst);
            return true;
        }
        let _ = switch(&self.host, BusSwitch::Width1);
        let _ = switch(&self.host, BusSwitch::TimingLegacy);
        self.host.set_bus(1, false);
        self.host.set_clock(legacy_div);
        BUS_FAST.store(false, SeqCst);
        self.bus = (1, false);
        false
    }

    /// Legacy 1-bit at the in-spec divisor recorded by the first ladder (if it found the firmware base low).
    #[cfg(feature = "emmchs")]
    fn legacy_in_spec(&mut self) {
        use core::sync::atomic::Ordering::SeqCst;
        let d = LEGACY_DIV.load(SeqCst) as u16;
        if d != 0 {
            self.host.set_clock(d);
            self.sdclk_hz = LEGACY_HZ.load(SeqCst);
        }
    }

    /// The last check of a verified rung: a timed 1 MiB read (16 x 64 KiB CMD18 from LBA 0) must complete; prints
    /// `[P-emmc-bus] PASS` with the rate (or the FAIL) when `report`.
    #[cfg(feature = "emmchs")]
    fn timed_read(&self, report: bool) -> bool {
        static mut BUF: [u8; 65536] = [0; 65536];
        let buf = unsafe { &mut *core::ptr::addr_of_mut!(BUF) };
        let (frq, t0): (u64, u64);
        unsafe {
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq, options(nomem, nostack));
            core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) t0, options(nomem, nostack));
        }
        let full = (0..16u64).all(|k| self.read_multi(k * 128, buf).is_ok());
        let t1: u64;
        unsafe { core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) t1, options(nomem, nostack)) };
        let us = t1.wrapping_sub(t0).saturating_mul(1_000_000) / frq.max(1);
        if !report {
            return full;
        }
        if full {
            crate::_print(format_args!(" [P-emmc-bus] PASS — {}-bit {} at SDCLK {} Hz verified; 1 MiB CMD18 read in {} us = {} KiB/s\n",
                self.bus.0, if self.bus.1 { "HS52" } else { "default timing" }, self.sdclk_hz, us, (1024 * 1_000_000) / us.max(1)));
        } else {
            crate::_print(format_args!(" [P-emmc-bus] rung failed the 1 MiB timed read after {} us: back to legacy\n", us));
        }
        full
    }

    /// Snapshot of the controller registers before bring-up (dump-before-touch).
    pub fn dump_regs() -> [u32; 6] {
        Host::new(EMMC_HOST, EMMC_CFG).dump()
    }

    pub fn sec_count(&self) -> u64 {
        self.sec_count
    }
    /// EXT_CSD CACHE_CTRL at probe: true = the device's volatile write cache is enabled (write order /
    /// durability not guaranteed without a flush, which this driver cannot issue).
    pub fn cache_on(&self) -> bool {
        self.cache_on
    }
    /// The device's own wear estimate: (PRE_EOL_INFO, LIFE_TIME_EST_TYP_A, _TYP_B) — see the consts.
    pub fn wear(&self) -> (u8, u8, u8) {
        self.wear
    }
    /// The SDCLK the data phase runs at (Hz): ≤ 25 MHz default speed, or the 390 kHz init clock if the
    /// faster clock did not verify.
    pub fn sdclk_hz(&self) -> u32 {
        self.sdclk_hz
    }
    /// Multi-block reads in use (verified at probe).
    pub fn multi_read(&self) -> bool {
        self.multi_ok
    }

    /// Probe-time check: 8 sectors read with CMD18 must equal the same 8 read one by one (LBA 0..8: the MBR and
    /// the alignment gap — always present). Any error or difference keeps the single-block path.
    fn multi_selfcheck(&self) -> bool {
        let mut a = [0u8; 4096];
        if self.read_multi(0, &mut a).is_err() {
            return false;
        }
        let mut sec = [0u8; 512];
        for i in 0..8 {
            if self.read_block_impl(i as u64, &mut sec).is_err() || sec[..] != a[i * 512..(i + 1) * 512] {
                return false;
            }
        }
        true
    }

    fn read_multi(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
        let n = out.len() / 512;
        if n == 0 || out.len() % 512 != 0 || n > 0xFFFF || lba + n as u64 > self.sec_count {
            return Err(BlockErr::OutOfRange);
        }
        self.host.set_block(512, n as u16);
        self.host.set_xfer_read_multi();
        self.host.cmd(CMD18_READ_MULTIPLE, lba as u32, Resp::R1, true).map_err(|_| BlockErr::Io)?;
        self.host.pio_in_blocks(out).map_err(|_| BlockErr::Io)
    }

    pub fn sector_addressed(&self) -> bool {
        self.sector_addr
    }

    fn read_block_impl(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        if lba >= self.sec_count {
            return Err(BlockErr::OutOfRange);
        }
        // Sector-addressed cards take the LBA directly; byte-addressed would need
        // *512 (we asserted sector addressing at probe, so this is always the LBA).
        let arg = if self.sector_addr {
            lba as u32
        } else {
            (lba * 512) as u32
        };
        self.host.set_block(512, 1);
        self.host.set_xfer_read_single();
        self.host
            .cmd(CMD17_READ_SINGLE, arg, Resp::R1, true)
            .map_err(|_| BlockErr::Io)?;
        self.host.pio_in(buf, 512).map_err(|_| BlockErr::Io)
    }

    /// M3 — REGISTER the DataVolume region (the evidence log store), the SECOND writable
    /// region Gate-1 admits besides the reserved keystore window. The layout supplies it;
    /// it MUST NOT include LBA 0 or the boot slot (the caller asserts that). Registering it
    /// only ENABLES the allowlist entry — a write still needs `arm_write_window` (Gate 2).
    #[cfg(feature = "p15-write")]
    pub fn set_data_volume(&mut self, lo: u64, hi: u64) {
        if lo < hi {
            self.dv = Some((lo, hi));
        }
    }

    /// A/B commit — ADMIT one BootConfig sector (config.txt / tryboot.txt) for exactly ONE write.
    ///
    /// The driver validates independently of the store layer (which already classified the
    /// write as `RegionKind::BootConfig`): the sector must sit in p1's FAT32 DATA area as the
    /// driver itself reads it from the MBR + BPB (never LBA 0, the BPB, either FAT, or the root
    /// directory's first cluster), outside the reserved keystore window and the DataVolume, and it
    /// must CURRENTLY hold an uncommented `kernel=heqk8-[ab].img` line. Admission alone writes
    /// nothing; the write itself must also pass the content rule (`is_slot_letter_flip`).
    #[cfg(feature = "p15-write")]
    pub fn admit_boot_config(&mut self, lba: u64) -> bool {
        // A slot flip and a slot write never overlap: admitting config.txt / tryboot.txt for a
        // flip revokes any inactive-slot admission (the inactive slot is about to change).
        self.slot = None;
        let Some((dlo, dhi, rlo, rhi)) = self.p1_fat_data_area() else { return false };
        if lba < dlo || lba >= dhi || (lba >= rlo && lba < rhi) {
            return false;
        }
        if lba < RESERVED_LBA_HI || self.dv.map_or(false, |(a, b)| lba >= a && lba < b) {
            return false;
        }
        let mut cur = [0u8; 512];
        if self.read_block_impl(lba, &mut cur).is_err() || hal::slot_line_letter(&cur).is_none() {
            return false;
        }
        if self.bootcfg.iter().any(|e| *e == Some(lba)) {
            return true;
        }
        match self.bootcfg.iter_mut().find(|e| e.is_none()) {
            Some(e) => {
                *e = Some(lba);
                true
            }
            None => false,
        }
    }

    /// OTA — ADMIT the inactive A/B slot file for writing. The driver derives the run itself from
    /// the card (MBR -> p1 BPB -> root directory -> `config.txt`'s slot line -> the OTHER slot
    /// file's FAT chain, which must be one contiguous run) — the caller cannot name a range. It
    /// must also lie outside the reserved keystore window and the DataVolume. Returns the run
    /// (lo, hi, file size) or None (not the factory A/B layout -> no OS-image update).
    #[cfg(feature = "p15-write")]
    pub fn admit_inactive_slot(&mut self) -> Option<(u64, u64, u32)> {
        self.slot = None;
        let r = hal::abslot::inactive_slot_run(|lba, b| self.read_block_impl(lba, b).is_ok())?;
        let hits = |a: u64, b: u64| r.lo < b && a < r.hi;
        if r.lo < RESERVED_LBA_HI || hits(RESERVED_LBA_LO, RESERVED_LBA_HI) || self.dv.map_or(false, |(a, b)| hits(a, b)) {
            return None;
        }
        self.slot = Some((r.lo, r.hi));
        Some((r.lo, r.hi, r.size))
    }

    /// ADR 0070 flash stub ONLY — admit the WHOLE user area (LBA 0..SEC_COUNT) for writing, for one session. The
    /// stub calls this at WBEGIN, after `boot_abi::verify` + the SVN floor + the HBoot-prefix check returned a
    /// positive verdict, and revokes it when the session ends. Still CMD24 to the user area only: no CMD6 / CMD38 /
    /// CMD42, no partition switch, no RPMB. Compiled only with `flashstub`; every other build keeps Gate 1 as is.
    #[cfg(feature = "flashstub")]
    pub fn admit_full_medium(&mut self) -> u64 {
        self.clear_admissions();
        // 0 = refused (the caller then never revokes): never leave the gate open behind a refusal
        if self.sec_count == 0 {
            return 0;
        }
        self.full = true;
        self.sec_count
    }

    /// ADR 0070 flash stub ONLY — close the whole-medium window.
    #[cfg(feature = "flashstub")]
    pub fn revoke_full_medium(&mut self) {
        self.full = false;
        self.clear_admissions();
    }

    /// A flashing session starts and ends with no other write admission open: an earlier one-shot (a BootConfig
    /// sector, the inactive slot, a keystore or data-volume window) must not outlive the whole-medium window and still
    /// pass Gate 1/2 after `revoke_full_medium`. The registered DataVolume region goes too: a flash writes a new layout,
    /// so the old region no longer describes the card (it is registered again from the new layout at the next boot).
    /// (`flashstub` implies `p15-write`, so these fields always exist here.)
    #[cfg(feature = "flashstub")]
    fn clear_admissions(&mut self) {
        self.bootcfg = [None; 2];
        self.slot = None;
        self.win = None;
        self.dv_win = None;
        self.dv = None;
    }

    /// Drop the inactive-slot admission (after the image is written, or on any failure).
    #[cfg(feature = "p15-write")]
    pub fn revoke_inactive_slot(&mut self) {
        self.slot = None;
    }

    /// p1's FAT32 geometry as THIS driver reads it: (data_lo, p1_end, rootdir_lo, rootdir_hi).
    #[cfg(feature = "p15-write")]
    fn p1_fat_data_area(&self) -> Option<(u64, u64, u64, u64)> {
        let mut mbr = [0u8; 512];
        self.read_block_impl(0, &mut mbr).ok()?;
        if mbr[510] != 0x55 || mbr[511] != 0xAA {
            return None;
        }
        let e = &mbr[446..462];
        if !matches!(e[4], 0x0b | 0x0c) {
            return None; // p1 must be FAT32
        }
        let start = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as u64;
        let size = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as u64;
        if start == 0 || size == 0 {
            return None;
        }
        let mut bpb = [0u8; 512];
        self.read_block_impl(start, &mut bpb).ok()?;
        let le16 = |o: usize| u16::from_le_bytes([bpb[o], bpb[o + 1]]) as u64;
        let le32 = |o: usize| u32::from_le_bytes([bpb[o], bpb[o + 1], bpb[o + 2], bpb[o + 3]]) as u64;
        let spc = bpb[13] as u64;
        let (rsvd, nfats, fatsz, root) = (le16(14), bpb[16] as u64, le32(36), le32(44));
        if bpb[510] != 0x55 || bpb[511] != 0xAA || le16(11) != 512 || spc == 0 || rsvd == 0
            || nfats == 0 || fatsz == 0 || le16(22) != 0 || root < 2
        {
            return None;
        }
        let data = start + rsvd + nfats * fatsz;
        let rlo = data + (root - 2) * spc;
        Some((data, start + size, rlo, rlo + spc))
    }

    /// Arm the one-shot, NARROWING-ONLY write window (the driver's independent second gate).
    /// Routes to whichever REGION contains the request — the registered DataVolume (if set
    /// and the request fits) else the reserved keystore window — and narrows only WITHIN
    /// that region (each region has its own window, so a store-layer bug can never widen
    /// past its region, and Gate-1 still hard-bounds everything to keystore ∪ DataVolume,
    /// never LBA 0 / the boot slot). Returns the effective window.
    #[cfg(feature = "p15-write")]
    pub fn arm_write_window(&mut self, lo: u64, hi: u64) -> (u64, u64) {
        // DataVolume region takes the request iff it is fully contained in it.
        if let Some((dlo, dhi)) = self.dv {
            if lo >= dlo && hi <= dhi && lo < hi {
                let mut a = lo.max(dlo);
                let mut b = hi.min(dhi);
                if let Some((plo, phi)) = self.dv_win {
                    a = a.max(plo);
                    b = b.min(phi);
                }
                if a >= b {
                    a = dlo;
                    b = dlo; // empty: refuses everything in the DataVolume
                }
                self.dv_win = Some((a, b));
                return (a, b);
            }
        }
        // Otherwise the reserved keystore window (unchanged narrowing behavior).
        let mut lo = lo.max(RESERVED_LBA_LO);
        let mut hi = hi.min(RESERVED_LBA_HI);
        if let Some((plo, phi)) = self.win {
            lo = lo.max(plo);
            hi = hi.min(phi);
        }
        if lo >= hi {
            lo = RESERVED_LBA_LO;
            hi = RESERVED_LBA_LO; // empty window: refuses everything
        }
        self.win = Some((lo, hi));
        (lo, hi)
    }

    #[cfg(feature = "p15-write")]
    fn write_block_impl(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        // Gate 0 (ADR 0070 flash stub ONLY): the admitted whole-medium session window.
        #[cfg(feature = "flashstub")]
        if self.full {
            return self.cmd24(lba, buf);
        }
        // Gate 1 (A/B commit): an ADMITTED BootConfig sector, ONE write, and only if the new
        // sector differs from what is on the eMMC NOW in exactly the slot letter of its
        // `kernel=heqk8-?.img` line (a<->b). Nothing else on the boot partition is ever writable.
        if let Some(i) = self.bootcfg.iter().position(|e| *e == Some(lba)) {
            self.bootcfg[i] = None; // one-shot: consumed whether or not the rule passes
            let mut cur = [0u8; 512];
            self.read_block_impl(lba, &mut cur)?;
            if !hal::is_slot_letter_flip(&cur, buf) {
                return Err(BlockErr::WriteRefused);
            }
            return self.cmd24(lba, buf);
        }
        // Gate 1 (OTA): the admitted inactive A/B slot run — derived by the driver from the card,
        // never the slot config.txt names, never the FAT / directory / BPB / MBR.
        #[cfg(feature = "storvol")]
        if self.stor.is_some_and(|(lo, hi)| lba >= lo && lba < hi) {
            return self.cmd24(lba, buf);
        }
        #[cfg(feature = "modelup")] if self.model.allows(lba) { return self.cmd24(lba, buf); } if let Some((lo, hi)) = self.slot {
            if lba >= lo && lba < hi {
                return self.cmd24(lba, buf);
            }
        }
        // Gate 1 (independent of the store layer): the hard allowlist — the reserved
        // keystore window OR the registered DataVolume region. LBA 0 (MBR) and the boot
        // slot are NEVER in either, so they can never be written.
        let in_reserved = lba >= RESERVED_LBA_LO && lba < RESERVED_LBA_HI;
        let in_dv = self.dv.map_or(false, |(lo, hi)| lba >= lo && lba < hi);
        if !(in_reserved || in_dv) {
            return Err(BlockErr::WriteRefused);
        }
        // Gate 2: the armed one-shot window FOR THE MATCHING REGION.
        let armed = if in_dv { self.dv_win } else { self.win };
        match armed {
            Some((lo, hi)) if lba >= lo && lba < hi => {}
            _ => return Err(BlockErr::WriteRefused),
        }
        self.cmd24(lba, buf)
    }

    /// The raw CMD24 issue — reached ONLY after a Gate-1 + Gate-2 (or BootConfig rule) pass.
    #[cfg(feature = "p15-write")]
    fn cmd24(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        if lba >= self.sec_count {
            return Err(BlockErr::OutOfRange);
        }
        let arg = if self.sector_addr {
            lba as u32
        } else {
            (lba * 512) as u32
        };
        self.host.set_block(512, 1);
        self.host.set_xfer_write_single();
        // CMD24 WRITE_BLOCK — the sole write command; still no 6/38/42 anywhere.
        const CMD24_WRITE_SINGLE: u16 = 24;
        self.host
            .cmd(CMD24_WRITE_SINGLE, arg, Resp::R1, true)
            .map_err(|_| BlockErr::Io)?;
        self.host.pio_out(buf, 512).map_err(|_| BlockErr::Io)
    }
}

impl BlockDev for Emmc {
    /// This driver never switches the cache on, and cannot empty one.
    fn flush(&mut self) -> Result<(), BlockErr> {
        if self.cache_on { Err(BlockErr::Io) } else { Ok(()) }
    }
    fn block_count(&self) -> u64 {
        self.sec_count
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        self.read_block_impl(lba, buf)
    }
    fn read_blocks(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
        if self.multi_ok && out.len() > 512 && self.read_multi(lba, out).is_ok() {
            return Ok(());
        }
        // single-block path (also the fallback if a multi-block read errors)
        let mut sec = [0u8; 512];
        for (i, c) in out.chunks_exact_mut(512).enumerate() {
            self.read_block_impl(lba + i as u64, &mut sec)?;
            c.copy_from_slice(&sec);
        }
        Ok(())
    }
    #[cfg(feature = "p15-write")]
    fn admit_inactive_slot(&mut self) -> Option<(u64, u64, u32)> {
        Emmc::admit_inactive_slot(self)
    }
    #[cfg(feature = "p15-write")]
    fn revoke_inactive_slot(&mut self) {
        Emmc::revoke_inactive_slot(self)
    }
    #[cfg(feature = "p15-write")]
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        self.write_block_impl(lba, buf)
    }
}

pub fn wait_ms(ms: u64) {
    let f: u64;
    let start: u64;
    unsafe {
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack));
        core::arch::asm!("mrs {}, cntpct_el0", out(reg) start, options(nomem, nostack));
    }
    let ticks = f.saturating_mul(ms) / 1000;
    loop {
        let now: u64;
        unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) now, options(nomem, nostack)) };
        if now.wrapping_sub(start) >= ticks {
            break;
        }
    }
}


/// Bench storsvc on the CM5 (operator 2026-12-16): the storage volume's write region, one per handle (the storage
/// service probes its own). The partition and the label come from THIS medium, never from the caller: the MBR entry
/// of type 0xDD (`hal::storabi::find_store`, host-tested: after every fixed entry, over no other late volume, inside
/// the device) and its sector-0 label (`store_label`: the blocks inside the entry, never the label sector).
#[cfg(all(feature = "storvol", feature = "p15-write"))]
impl Emmc {
    /// Admit the storage volume: `(id, first absolute sector, blocks of 4096 B)`. Refused when the device's volatile
    /// write cache is on (a write could not be confirmed without a cache flush, which this driver never sends).
    pub fn admit_store(&mut self) -> Result<(u64, u64, u64), &'static str> {
        let mut mbr = [0u8; 512];
        self.read_block_impl(0, &mut mbr).map_err(|_| "the MBR cannot be read")?;
        let (lo, hi) = hal::storabi::find_store(&mbr, self.sec_count).map_err(|_| "no storage volume (MBR type 0xDD) this kernel may write")?;
        let mut s = [0u8; 512];
        self.read_block_impl(lo, &mut s).map_err(|_| "the storage volume's label cannot be read")?;
        let (id, first, blocks) = hal::storabi::store_label(&s, lo, hi).ok_or("no HQSTORV1 label, or it names sectors outside the partition")?;
        if self.cache_on {
            return Err("the device's write cache is on: a write could not be confirmed");
        }
        self.stor = Some((first, first + blocks * 8));
        Ok((id, first, blocks))
    }

    pub fn revoke_store(&mut self) {
        self.stor = None;
    }

    /// Every earlier write is on the medium. The cache is off (admission refuses otherwise) and each CMD24 returns only
    /// after Transfer Complete, which for a write follows the card's busy; CMD13 then finds the card in Transfer state
    /// with no error bit (address, write protect, ECC, CC, general) from an earlier command. ~250 ms at most.
    pub fn store_settled(&self) -> bool {
        const ERR: u32 = 0xFDF8_0000; // R1 bits 31..19 without CARD_IS_LOCKED (25, a state)
        for _ in 0..250 {
            match self.host.cmd(CMD13_SEND_STATUS, RCA << 16, Resp::R1, false) {
                Ok(st) if st & ERR != 0 => return false,
                Ok(st) if (st >> 9) & 0xF == 4 => return true,
                _ => {}
            }
            wait_ms(1);
        }
        false
    }
}

/// P4 phase 2 (bench `modelup`): the model-upload write gate, one per handle (the upload probes its own). p3 and the
/// active half come from THIS medium (its MBR and both HQMVOL1 manifest copies), never from the caller; the decision is
/// `hal::modelsig::ModelGate` (host-tested). Nothing is armed outside an in-flight model upload.
#[cfg(feature = "modelup")]
impl Emmc {
    /// Admit exactly one p3 half that is not the active one, after the 64 manifest sectors (else nothing is armed).
    pub fn admit_model_half(&mut self, lo: u64, hi: u64) -> Result<(), hal::modelsig::GateRefusal> {
        let mut g = self.model;
        let sc = self.sec_count;
        let r = g.admit_half(&mut |lba, b| self.read_block_impl(lba, b).is_ok(), sc, lo, hi);
        self.model = g;
        r
    }

    /// One-shot: the two manifest copies (p3 sectors 0 and 1), one write each. Activate only.
    pub fn admit_model_manifest(&mut self) -> Result<(), hal::modelsig::GateRefusal> {
        let mut g = self.model;
        let sc = self.sec_count;
        let r = g.admit_manifest(&mut |lba, b| self.read_block_impl(lba, b).is_ok(), sc);
        self.model = g;
        r
    }

    pub fn revoke_model(&mut self) {
        self.model.revoke();
    }

    pub fn model_armed(&self) -> bool {
        self.model.armed()
    }
}

/// Bench `emmc-wmulti` (the Conductor's reading of `[P-stor-lat]`, 2026-12-22: one 4 KiB block was eight CMD24
/// writes, each with its own busy): a run of sectors inside the admitted storage volume in ONE CMD25, one busy.
/// The gate is the storage volume's alone (`admit_store`): the whole run must lie inside it, and no other region
/// (slot, DataVolume, keystore, BootConfig, model) is reachable here. Never in a shipping image: there CMD24 stays
/// the only write command. Still no CMD6 / CMD23 / CMD38 / CMD42; the stop is the controller's auto-CMD12.
#[cfg(all(feature = "emmc-wmulti", feature = "storvol", feature = "p15-write"))]
impl Emmc {
    /// Write `data` (a whole number of 512-byte sectors, at most 128) at `lba`.
    pub fn write_store_run(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockErr> {
        const CMD25_WRITE_MULTIPLE: u16 = 25;
        let n = (data.len() / 512) as u64;
        if n == 0 || data.len() % 512 != 0 || n > 128 {
            return Err(BlockErr::OutOfRange);
        }
        match self.stor {
            Some((lo, hi)) if lba >= lo && lba.checked_add(n).is_some_and(|e| e <= hi && e <= self.sec_count) => {}
            _ => return Err(BlockErr::WriteRefused),
        }
        if !self.sector_addr {
            return Err(BlockErr::WriteRefused);
        }
        self.host.set_block(512, n as u16);
        self.host.set_xfer_write_multi();
        self.host.cmd(CMD25_WRITE_MULTIPLE, lba as u32, Resp::R1, true).map_err(|_| BlockErr::Io)?;
        self.host.pio_out_blocks(data).map_err(|_| BlockErr::Io)
    }
}
