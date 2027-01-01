// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0065 step 4b-1: the SDHCI / SDIO bus primitives of the CYW43455 driver, generic over register access.
//!
//! Lifted unchanged from `arch-aarch64::cyw43` (command issue with the inhibit-recovery reset, CMD52, CMD53
//! byte + block transfers by PIO, the F1 backplane window, 32-bit backplane access) so the SAME code runs in the
//! kernel driver (over its SDHCI mapping) and in `el0-wifi` (over its Device grant, steps 4b-4e). No statics: the
//! diagnostics the driver prints live in the `Bus` value.

/// Byte / halfword / word access to the SDHCI register page (offsets from its base).
pub trait Mmio {
    fn r8(&self, o: usize) -> u8;
    fn r16(&self, o: usize) -> u16;
    fn r32(&self, o: usize) -> u32;
    fn w8(&self, o: usize, v: u8);
    fn w16(&self, o: usize, v: u16);
    fn w32(&self, o: usize, v: u32);
    /// Start a command: the old status away, its argument, the command.
    fn start(&self, arg: u32, cmd: u16) {
        self.w32(INT_STATUS, 0xFFFF_FFFF);
        self.w32(ARG1, arg);
        self.w16(CMD_XFER + 2, cmd);
    }
    /// What the next data command moves.
    fn shape(&self, block: u16, count: u16, mode: u16) {
        self.w16(BLK_SIZE_CNT, block);
        self.w16(BLK_SIZE_CNT + 2, count);
        self.w16(CMD_XFER, mode);
    }
    /// Bytes into the data port, as little-endian words (the last one filled up with zeros).
    fn fill(&self, data: &[u8]) {
        for w in data.chunks(4) {
            let mut b = [0u8; 4];
            b[..w.len()].copy_from_slice(w);
            self.w32(BUF_DATA, u32::from_le_bytes(b));
        }
    }
}

/// What the Wi-Fi bus server may write to the controller: exactly what [`Bus`] writes. Commands, polled data and the
/// interrupt STATUS; never an address for the controller's own DMA, the DMA or auto-command bits of the transfer mode, the
/// clock, the power, or a reset of the whole controller. Those stay with the kernel.
pub fn el0_may_write(off: usize, width: usize, v: u64) -> bool {
    match (off, width) {
        (0x2F, 1) => v & !((RST_CMD | RST_DAT) as u64) == 0,
        // block size (its DMA boundary bits stay 0), block count
        (BLK_SIZE_CNT, 2) => v <= 0xFFF,
        (0x06, 2) => v <= 0xFFFF,
        (CMD_XFER, 2) => v & !((XM_READ | XM_BLKCNT_EN | XM_MULTI) as u64) == 0,
        (0x0E, 2) => v <= 0x3FFF,
        (ARG1 | BUF_DATA | INT_STATUS | INT_STATUS_EN, 4) => v <= u32::MAX as u64,
        _ => false,
    }
}

// --- SDHCI registers (SD Host Controller v3) ---
pub const BLK_SIZE_CNT: usize = 0x04;
pub const ARG1: usize = 0x08;
pub const CMD_XFER: usize = 0x0C;
pub const RESP0: usize = 0x10;
pub const BUF_DATA: usize = 0x20;
pub const PRESENT_STATE: usize = 0x24;
pub const INT_STATUS: usize = 0x30;
pub const CMD_INHIBIT: u32 = 1 << 0;
pub const DAT_INHIBIT: u32 = 1 << 1;
pub const RST_CMD: u8 = 1 << 1;
pub const RST_DAT: u8 = 1 << 2;
pub const INT_CMD_DONE: u32 = 1 << 0;
pub const INT_XFER_DONE: u32 = 1 << 1;
pub const INT_BUF_WR_RDY: u32 = 1 << 4;
pub const INT_BUF_RD_RDY: u32 = 1 << 5;
pub const INT_ERR: u32 = 1 << 15;
/// SDHCI Normal Interrupt Status bit 8: the card asserts its SDIO interrupt (DAT1). Not write-1-to-clear: it follows the
/// card's line while enabled in INT_STATUS_EN, and drops once the device's own interrupt status is cleared.
pub const INT_CARD: u32 = 1 << 8;
pub const INT_STATUS_EN: usize = 0x34;
/// PRESENT_STATE bit 21: the DAT1 line level (the SDIO interrupt line in 4-bit mode).
pub const PRESENT_DAT1: u32 = 1 << 21;
/// M3.2: a gated poll still reads the bus every this many polls (a missed or unsupported card interrupt costs latency,
/// never the RX path); a frame found that way is counted in `BusStats::missed`.
pub const CARDINT_FALLBACK: u32 = 64;
/// M3.2: this many card interrupts in a row that led to a dry F2 read (the line stuck asserted) turn the gate off for
/// this bus instance: every poll reads the bus again, as without the feature.
pub const CARDINT_SPURIOUS_MAX: u32 = 256;
pub const RESP_48: u16 = 0b10;
pub const CMD_CRC_CHK: u16 = 1 << 3;
pub const CMD_IDX_CHK: u16 = 1 << 4;
pub const CMD_DATA: u16 = 1 << 5;
pub const XM_READ: u16 = 1 << 4;
pub const XM_BLKCNT_EN: u16 = 1 << 1;
pub const XM_MULTI: u16 = 1 << 5;
pub const CMD52_IO_RW_DIRECT: u16 = 52;
pub const CMD53_IO_RW_EXTENDED: u16 = 53;
// F1 backplane window registers
pub const SB_ADDR_LOW: u32 = 0x1000A;
pub const SB_ADDR_MID: u32 = 0x1000B;
pub const SB_ADDR_HIGH: u32 = 0x1000C;

/// ADR 0067 E1b: what the bus did (counts only — EL0 has no timer on the CM5; the kernel times each call and divides).
/// `wait_spins` = INT_STATUS polls spent waiting for a command / data / transfer-done bit (a proxy for bus wait time);
/// `dry_reads` = F2 first reads that found no frame (a poll that cost a CMD53 for nothing).
/// M3.2: `gated` = polls answered from the host's CARD_INT bit with no bus transaction; `missed` = fallback polls that
/// found a frame while CARD_INT was clear (a card interrupt that did not reach the host).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct BusStats {
    pub cmd52: u32,
    pub cmd53_rd: u32,
    pub cmd53_wr: u32,
    pub blk_rd: u32,
    pub blk_wr: u32,
    pub bytes_rd: u64,
    pub bytes_wr: u64,
    pub wait_spins: u64,
    pub inhibit_spins: u64,
    pub frames: u32,
    pub dry_reads: u32,
    pub gated: u32,
    pub missed: u32,
    /// M3.2 diagnostics: polls that found CARD_INT set; and the gate's state: bit 0 arming tried, bit 1 gate on,
    /// bit 2 F2 not read dry since the last status clear, bits 8..16 the card's CCCR IEN after arming (0xEE = the
    /// read failed), bits 16..32 consecutive spurious interrupts.
    pub ints: u32,
    pub gate_state: u32,
    /// M3.2 diagnostics: the device's intstatus at the last interrupt that led to a dry F2 read; PRESENT_STATE
    /// (DAT[3:0] levels in bits 23:20) at the last REAL interrupt (`sp_host`) and at the last stale latch
    /// (`sp_present`); and the stale latches cleared (`sp_pending`, a running count).
    pub sp_intstat: u32,
    pub sp_host: u32,
    pub sp_present: u32,
    pub sp_pending: u32,
}

impl BusStats {
    /// Encoded size (the el0-wifi `CMD_BUS_STATS` reply).
    pub const LEN: usize = 96;
    pub fn encode(&self, o: &mut [u8; Self::LEN]) {
        o.fill(0);
        let w32 = [self.cmd52, self.cmd53_rd, self.cmd53_wr, self.blk_rd, self.blk_wr, self.frames, self.dry_reads];
        for (i, v) in w32.iter().enumerate() {
            o[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        for (i, v) in [self.bytes_rd, self.bytes_wr, self.wait_spins, self.inhibit_spins].iter().enumerate() {
            o[28 + i * 8..36 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        o[60..64].copy_from_slice(&self.gated.to_le_bytes());
        o[64..68].copy_from_slice(&self.missed.to_le_bytes());
        o[68..72].copy_from_slice(&self.ints.to_le_bytes());
        o[72..76].copy_from_slice(&self.gate_state.to_le_bytes());
        for (i, v) in [self.sp_intstat, self.sp_host, self.sp_present, self.sp_pending].iter().enumerate() {
            o[76 + i * 4..80 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::LEN {
            return None;
        }
        let u = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let q = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
        Some(BusStats { cmd52: u(0), cmd53_rd: u(4), cmd53_wr: u(8), blk_rd: u(12), blk_wr: u(16), frames: u(20), dry_reads: u(24),
            bytes_rd: q(28), bytes_wr: q(36), wait_spins: q(44), inhibit_spins: q(52), gated: u(60), missed: u(64), ints: u(68), gate_state: u(72), sp_intstat: u(76), sp_host: u(80), sp_present: u(84), sp_pending: u(88) })
    }
    /// `self - earlier`, saturating (a server restart resets the counters: the delta is then 0, never a wrap).
    pub fn since(&self, e: &Self) -> Self {
        BusStats {
            cmd52: self.cmd52.saturating_sub(e.cmd52), cmd53_rd: self.cmd53_rd.saturating_sub(e.cmd53_rd),
            cmd53_wr: self.cmd53_wr.saturating_sub(e.cmd53_wr), blk_rd: self.blk_rd.saturating_sub(e.blk_rd),
            blk_wr: self.blk_wr.saturating_sub(e.blk_wr), bytes_rd: self.bytes_rd.saturating_sub(e.bytes_rd),
            bytes_wr: self.bytes_wr.saturating_sub(e.bytes_wr), wait_spins: self.wait_spins.saturating_sub(e.wait_spins),
            inhibit_spins: self.inhibit_spins.saturating_sub(e.inhibit_spins), frames: self.frames.saturating_sub(e.frames),
            dry_reads: self.dry_reads.saturating_sub(e.dry_reads),
            gated: self.gated.saturating_sub(e.gated), missed: self.missed.saturating_sub(e.missed),
            ints: self.ints.saturating_sub(e.ints), gate_state: self.gate_state,
            sp_intstat: self.sp_intstat, sp_host: self.sp_host, sp_present: self.sp_present, sp_pending: self.sp_pending,
        }
    }
}

pub struct Bus<M: Mmio> {
    pub m: M,
    /// Wi-Fi degraded (wifiheal): every access fails at once, the bus is never touched.
    pub off: bool,
    /// (present state, int status) of the last failed command.
    pub sdio_diag: (u32, u32),
    /// (stage, int status, present state) of the last failed byte / F1-block write.
    pub cmd53_diag: (u8, u32, u32),
    /// (stage << 24 | int status) of the last failed 512-B block transfer.
    pub blk_diag: u32,
    /// Bench fault injection only (ADR 0065 S4, `wifi-inject`; el0-wifi `CMD_INJECT_CMD53_STALL`): the next CMD53
    /// read is issued and then never completes — the caller's excursion budget is the only way out. Never set by the
    /// kernel's own bus, and reset with the server's writable pages after its restart.
    pub stall_next_cmd53: bool,
    /// E1b: what the bus did since this instance started (counts only).
    pub stats: BusStats,
    /// M3.2: the caller asks for RX polls gated on the card interrupt (set per request by the server).
    pub cardint: bool,
    /// M3.2: the card interrupt is armed (host INT_STATUS_EN bit 8 + card CCCR IEN), and whether arming was tried.
    pub cardint_on: bool,
    pub cardint_tried: bool,
    /// M3.2: F2 has not been read dry since the device's interrupt status was last cleared (queued frames raise
    /// no new interrupt, so the reads go on until one is dry); the gated polls since the last bus read; and
    /// consecutive interrupts that found neither a status bit's frame nor a mailbox event.
    pub rx_more: bool,
    pub gate_run: u32,
    pub spurious: u32,
    /// The card's CCCR IEN as read back after arming (diagnostics).
    pub cardint_ien: u8,
    /// PRESENT_STATE shows the DAT lines (DAT1 read high once, at arming): its level is used as the interrupt line.
    pub dat1_level: bool,
}

impl<M: Mmio> Bus<M> {
    pub const fn new(m: M) -> Self {
        Bus { m, off: false, sdio_diag: (0, 0), cmd53_diag: (0, 0, 0), blk_diag: 0, stall_next_cmd53: false, stats: BusStats {
            cmd52: 0, cmd53_rd: 0, cmd53_wr: 0, blk_rd: 0, blk_wr: 0, bytes_rd: 0, bytes_wr: 0, wait_spins: 0, inhibit_spins: 0, frames: 0, dry_reads: 0, gated: 0, missed: 0, ints: 0, gate_state: 0, sp_intstat: 0, sp_host: 0, sp_present: 0, sp_pending: 0 },
            cardint: false, cardint_on: false, cardint_tried: false, rx_more: true, gate_run: 0, spurious: 0, cardint_ien: 0, dat1_level: false }
    }

    /// M3.2: arm the SDIO card interrupt for polling (never signalled: no IRQ is routed). Host: INT_STATUS_EN bit 8.
    /// Card: CCCR IEN (0x04) |= master | F1 | F2 (sdio_claim_irq). The device side (SD_REG_HOSTINTMASK) is set at bring-up.
    pub fn cardint_arm(&mut self) -> bool {
        const CCCR_IEN: u32 = 0x04;
        let Some(ien) = self.cmd52(false, 0, CCCR_IEN, 0) else { return false };
        if self.cmd52(true, 0, CCCR_IEN, ien | 0x07).is_none() {
            return false;
        }
        let en = self.m.r32(INT_STATUS_EN);
        self.m.w32(INT_STATUS_EN, en | INT_CARD);
        self.cardint_ien = self.cmd52(false, 0, CCCR_IEN, 0).unwrap_or(0xEE);
        true
    }

    /// M3.2: use the DAT1 level only on a controller that shows it: it must read high at least once while idle.
    fn dat1_probe(&mut self) {
        if !self.dat1_level && self.m.r32(PRESENT_STATE) & PRESENT_DAT1 != 0 {
            self.dat1_level = true;
        }
    }

    /// M3.2: is the card asserting its interrupt now? CM5 metal (2026-12-04): the host's CARD_INT bit stays latched
    /// after our own transfers (in 4-bit mode the interrupt shares DAT1 with data) while the device's intstatus, the
    /// card's INT_PENDING and the DAT lines all say "nothing". So a set bit is cleared (status enable off and on)
    /// and read again: a card that really asserts sets it again, a stale latch does not (`BusStats::sp_pending`
    /// counts those).
    fn card_int(&mut self) -> bool {
        let present = self.m.r32(PRESENT_STATE);
        // The line itself: the card holds DAT1 low while it asserts (no transfer is in flight between two commands
        // of this single-threaded bus). Metal: PRESENT_STATE 0x1d7_0000 at every real interrupt, 0x1f7_0000 at every
        // stale latch. It catches the interrupt the latch has not taken yet (diag 3: 3-4 misses a second without it).
        if self.dat1_level && present & PRESENT_DAT1 == 0 && present & (CMD_INHIBIT | DAT_INHIBIT) == 0 {
            self.stats.sp_host = present;
            return true;
        }
        if self.m.r32(INT_STATUS) & INT_CARD == 0 {
            return false;
        }
        let en = self.m.r32(INT_STATUS_EN);
        self.m.w32(INT_STATUS_EN, en & !INT_CARD);
        self.m.w32(INT_STATUS_EN, en | INT_CARD);
        if self.m.r32(INT_STATUS) & INT_CARD != 0 {
            self.stats.sp_host = present;
            true
        } else {
            self.stats.sp_present = present;
            self.stats.sp_pending += 1;
            false
        }
    }

    /// M3.2: publish the gate's state in the counters (`BusStats::gate_state`).
    fn gate_note(&mut self) {
        self.stats.gate_state = self.cardint_tried as u32 | (self.cardint_on as u32) << 1 | (self.rx_more as u32) << 2
            | (self.cardint_ien as u32) << 8 | self.spurious.min(0xFFFF) << 16;
    }

    /// Issue one command; Some(RESP0) when it completed without an error.
    pub fn cmd(&mut self, idx: u16, arg: u32, resp_kind: u16, crc_idx: bool, data: bool) -> Option<u32> {
        if self.off {
            return None;
        }
        let m = &self.m;
        let mut spin = 0u32;
        let inhibit = CMD_INHIBIT | if data { DAT_INHIBIT } else { 0 };
        while m.r32(PRESENT_STATE) & inhibit != 0 {
            spin += 1;
            self.stats.inhibit_spins += 1;
            if spin > 200_000 {
                // Inhibit stuck (the command engine wedged on an in-band card interrupt): soft-reset the CMD (+ DAT
                // for data commands) circuit, then proceed. Standard SDHCI error recovery.
                let mut rb = RST_CMD;
                if data {
                    rb |= RST_DAT;
                }
                m.w8(0x2F, rb);
                let mut rs = 0u32;
                while m.r8(0x2F) & rb != 0 && rs < 200_000 {
                    rs += 1;
                }
                break;
            }
        }
        let mut flags = resp_kind;
        if crc_idx && resp_kind != 0 {
            flags |= CMD_CRC_CHK | CMD_IDX_CHK;
        }
        if data {
            flags |= CMD_DATA;
        }
        m.start(arg, (idx << 8) | flags);
        let mut spin = 0u32;
        loop {
            let st = m.r32(INT_STATUS);
            if st & INT_ERR != 0 {
                self.sdio_diag = (m.r32(PRESENT_STATE), st);
                return None;
            }
            if st & INT_CMD_DONE != 0 {
                break;
            }
            spin += 1;
            self.stats.wait_spins += 1;
            if spin > 1_000_000 {
                self.sdio_diag = (m.r32(PRESENT_STATE), st);
                return None;
            }
        }
        Some(m.r32(RESP0))
    }

    /// CMD52 (IO_RW_DIRECT): one byte on function `fnum`; returns the read / echoed byte.
    pub fn cmd52(&mut self, write: bool, fnum: u32, addr: u32, val: u8) -> Option<u8> {
        self.stats.cmd52 += 1;
        let arg = ((write as u32) << 31) | ((fnum & 7) << 28) | ((write as u32) << 27) | ((addr & 0x1_FFFF) << 9) | (val as u32);
        self.cmd(CMD52_IO_RW_DIRECT, arg, RESP_48, true, false).map(|r| (r & 0xFF) as u8)
    }

    fn wait(&mut self, bit: u32, limit: u32) -> Result<(), u32> {
        let mut spin = 0u32;
        loop {
            let st = self.m.r32(INT_STATUS);
            if st & bit != 0 {
                return Ok(());
            }
            if st & INT_ERR != 0 {
                return Err(st);
            }
            spin += 1;
            self.stats.wait_spins += 1;
            if spin > limit {
                return Err(st);
            }
        }
    }

    /// CMD53 byte-mode read (<= 512 B). F2 (the WLAN FIFO) is read at a FIXED address, F1 incrementing (brcmfmac).
    pub fn cmd53_read(&mut self, fnum: u32, addr: u32, out: &mut [u8]) -> bool {
        let n = out.len().min(512);
        self.stats.cmd53_rd += 1;
        self.stats.bytes_rd += n as u64;
        self.m.shape(n as u16, 1, XM_READ | XM_BLKCNT_EN);
        let incr: u32 = if fnum == 2 { 0 } else { 1 };
        let arg = ((fnum & 7) << 28) | (incr << 26) | ((addr & 0x1_FFFF) << 9) | (n as u32 & 0x1FF);
        if self.cmd(CMD53_IO_RW_EXTENDED, arg, RESP_48, true, true).is_none() {
            return false;
        }
        if self.stall_next_cmd53 {
            // S4 injection: stuck inside this CMD53 — issued, its data never drained (the controller is left
            // mid-transfer for the restarted server to recover)
            loop {
                let _ = self.m.r32(PRESENT_STATE);
                core::hint::spin_loop();
            }
        }
        if self.wait(INT_BUF_RD_RDY, 1_000_000).is_err() {
            return false;
        }
        let mut i = 0;
        while i < n {
            let word = self.m.r32(BUF_DATA);
            for b in 0..4 {
                if i < n {
                    out[i] = ((word >> (b * 8)) & 0xFF) as u8;
                    i += 1;
                }
            }
        }
        self.wait(INT_XFER_DONE, 1_000_000).is_ok()
    }

    /// CMD53 byte-mode write (<= 512 B, incrementing).
    pub fn cmd53_write(&mut self, fnum: u32, addr: u32, data: &[u8]) -> bool {
        let n = data.len().min(512);
        self.stats.cmd53_wr += 1;
        self.stats.bytes_wr += n as u64;
        self.m.shape(n as u16, 1, XM_BLKCNT_EN);
        let arg = (1 << 31) | ((fnum & 7) << 28) | (1 << 26) | ((addr & 0x1_FFFF) << 9) | (n as u32 & 0x1FF);
        if self.cmd(CMD53_IO_RW_EXTENDED, arg, RESP_48, true, true).is_none() {
            self.cmd53_diag = (1, self.m.r32(INT_STATUS), self.m.r32(PRESENT_STATE));
            return false;
        }
        if let Err(st) = self.wait(INT_BUF_WR_RDY, 1_000_000) {
            self.cmd53_diag = (if st & INT_ERR != 0 { 2 } else { 3 }, st, self.m.r32(PRESENT_STATE));
            return false;
        }
        self.m.fill(&data[..n]);
        if let Err(st) = self.wait(INT_XFER_DONE, 2_000_000) {
            self.cmd53_diag = (if st & INT_ERR != 0 { 4 } else { 5 }, st, self.m.r32(PRESENT_STATE));
            return false;
        }
        true
    }

    /// CMD53 BLOCK-mode read of `nblocks` x `bs` bytes (F2: FIXED address, as Linux on this CM5).
    pub fn cmd53_read_blocks(&mut self, fnum: u32, addr: u32, out: &mut [u8], nblocks: u32, bs: usize) -> bool {
        let need = (nblocks as usize) * bs;
        if out.len() < need || nblocks == 0 || nblocks > 0x1ff || !bs.is_multiple_of(4) {
            return false;
        }
        self.stats.blk_rd += 1;
        self.stats.bytes_rd += need as u64;
        self.m.shape(bs as u16, nblocks as u16, XM_READ | XM_BLKCNT_EN | XM_MULTI);
        let incr: u32 = if fnum == 2 { 0 } else { 1 };
        let arg = ((fnum & 7) << 28) | (1 << 27) | (incr << 26) | ((addr & 0x1_FFFF) << 9) | (nblocks & 0x1FF);
        if self.cmd(CMD53_IO_RW_EXTENDED, arg, RESP_48, true, true).is_none() {
            self.blk_diag = (1 << 24) | (self.m.r32(INT_STATUS) & 0xff_ffff);
            return false;
        }
        let mut i = 0usize;
        for _ in 0..nblocks {
            if let Err(st) = self.wait(INT_BUF_RD_RDY, 1_000_000) {
                self.blk_diag = ((if st & INT_ERR != 0 { 2 } else { 3 }) << 24) | (st & 0xff_ffff);
                return false;
            }
            self.m.w32(INT_STATUS, INT_BUF_RD_RDY); // W1C so the next block waits fresh
            for _ in 0..(bs / 4) {
                out[i..i + 4].copy_from_slice(&self.m.r32(BUF_DATA).to_le_bytes());
                i += 4;
            }
        }
        if let Err(st) = self.wait(INT_XFER_DONE, 4_000_000) {
            self.blk_diag = ((if st & INT_ERR != 0 { 4 } else { 5 }) << 24) | (st & 0xff_ffff);
            return false;
        }
        true
    }

    /// CMD53 BLOCK-mode write of `nblocks` x `bs` bytes, incrementing.
    pub fn cmd53_write_blocks(&mut self, fnum: u32, addr: u32, data: &[u8], nblocks: u32, bs: usize) -> bool {
        let need = (nblocks as usize) * bs;
        if data.len() < need || nblocks == 0 || nblocks > 0x1ff || !bs.is_multiple_of(4) {
            return false;
        }
        self.stats.blk_wr += 1;
        self.stats.bytes_wr += need as u64;
        self.m.shape(bs as u16, nblocks as u16, XM_BLKCNT_EN | XM_MULTI);
        let arg = (1 << 31) | ((fnum & 7) << 28) | (1 << 27) | (1 << 26) | ((addr & 0x1_FFFF) << 9) | (nblocks & 0x1FF);
        if self.cmd(CMD53_IO_RW_EXTENDED, arg, RESP_48, true, true).is_none() {
            self.cmd53_diag = (1, self.m.r32(INT_STATUS), self.m.r32(PRESENT_STATE));
            return false;
        }
        let mut i = 0usize;
        for _ in 0..nblocks {
            if let Err(st) = self.wait(INT_BUF_WR_RDY, 1_000_000) {
                self.cmd53_diag = (if st & INT_ERR != 0 { 2 } else { 3 }, st, self.m.r32(PRESENT_STATE));
                return false;
            }
            self.m.w32(INT_STATUS, INT_BUF_WR_RDY); // W1C so the next block waits fresh
            self.m.fill(&data[i..i + bs]);
            i += bs;
        }
        if let Err(st) = self.wait(INT_XFER_DONE, 4_000_000) {
            self.cmd53_diag = (if st & INT_ERR != 0 { 4 } else { 5 }, st, self.m.r32(PRESENT_STATE));
            return false;
        }
        true
    }

    /// Point the F1 window at `addr` (bits [31:8]; the window is 0x8000-aligned, brcmfmac's masking).
    pub fn set_backplane_window(&mut self, addr: u32) -> bool {
        let a = self.cmd52(true, 1, SB_ADDR_LOW, ((addr >> 8) & 0xFF) as u8);
        let b = self.cmd52(true, 1, SB_ADDR_MID, ((addr >> 16) & 0xFF) as u8);
        let c = self.cmd52(true, 1, SB_ADDR_HIGH, ((addr >> 24) & 0xFF) as u8);
        a.is_some() && b.is_some() && c.is_some()
    }

    /// Write `data` to backplane address `addr` through the F1 window (firmware / NVRAM download): one 64-B block per
    /// CMD53 for the bulk (the multi-block PIO flow stalls on this card: DAT_INHIBIT held, no second BUF_WR_RDY), a
    /// byte-mode CMD53 for a tail under one block, the window pointed at the start and at every 32 KiB edge (until 2027-01-01
    /// before every block: 28,000 commands of an upload that lasted 518 ms). Shared by the kernel
    /// and `el0-wifi` (ADR 0065 step 4e: the download's bus writes run in the server when it is loaded).
    pub fn backplane_write(&mut self, mut addr: u32, data: &[u8], fbs: usize) -> bool {
        let mut off = 0usize;
        while off < data.len() {
            let win_off = (addr & 0x7FFF) as usize;
            if (off == 0 || win_off == 0) && !self.set_backplane_window(addr) {
                return false;
            }
            let avail = (data.len() - off).min(0x8000 - win_off);
            let n = if avail >= fbs { fbs } else { avail };
            let ok = if avail >= fbs {
                self.cmd53_write_blocks(1, (win_off as u32) | 0x8000, &data[off..off + n], 1, fbs)
            } else {
                self.cmd53_write(1, (win_off as u32) | 0x8000, &data[off..off + n])
            };
            if !ok {
                return false;
            }
            off += n;
            addr += n as u32;
        }
        true
    }

    /// A 32-bit backplane read (4 CMD52 bytes through the window; 0xFF per failed byte).
    pub fn bp_r32(&mut self, addr: u32) -> u32 {
        self.set_backplane_window(addr);
        let base = addr & 0x7FFF;
        let mut b = [0u8; 4];
        for (i, x) in b.iter_mut().enumerate() {
            *x = self.cmd52(false, 1, base + i as u32, 0).unwrap_or(0xFF);
        }
        u32::from_le_bytes(b)
    }

    /// A 32-bit ATOMIC backplane write (one CMD53, 4-byte access flag 0x8000: the AI wrapper control registers
    /// take only a single 32-bit access).
    pub fn bp_w32(&mut self, addr: u32, val: u32) -> bool {
        self.set_backplane_window(addr);
        self.cmd53_write(1, (addr & 0x7FFF) | 0x8000, &val.to_le_bytes())
    }
}

// ---- step 4b-2: reading one SDPCM frame off F2 (the RX path el0-wifi runs) ----
/// The first read of every frame: hardware tag + software header + the start of the payload (brcmfmac FIRSTREAD).
pub const FIRSTREAD: usize = 64;
/// The F2 (WLAN data) FIFO address.
pub const F2_ADDR: u32 = 0x8000;
/// The SDIO core's interrupt status (backplane offset from the core base) and its mailbox bit.
pub const SD_REG_INTSTATUS: u32 = 0x20;
pub const I_HMB_HOST_INT: u32 = 1 << 7;

/// What one `read_frame` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxRead {
    /// No frame waiting.
    Dry,
    /// The firmware raised its mailbox interrupt (the status is already cleared): handle the mailbox, then call
    /// again with `skip_int`. Only when no `hostmail` callback was given (el0-wifi asks the kernel).
    HostInt,
    /// A corrupt hardware tag / data offset (`crate::sdpcm_hdr`): the frame was terminated in the device.
    BadHdr { drained: bool },
    /// The remainder could not be read: 8 = longer than the buffer, 9 = a block read failed, 10 = a byte read
    /// failed. The frame was terminated (and the transfer aborted).
    Short { why: u8, hw_len: u16, chan: u8, drained: bool },
    /// A frame: its checked header, the valid length (clamped to the bytes really read), and whether the remainder
    /// was read in block mode.
    Frame { hdr: crate::SdpcmHdr, len: u16, block: bool },
}

impl<M: Mmio> Bus<M> {
    /// ADR 0065 claims (metal C1/C5): an EL0 bus server killed INSIDE a CMD53 leaves the controller mid-transfer —
    /// CMD/DAT inhibit set, a half-read F2 frame in the device. Every later command then spins on the inhibit past the
    /// restarted server's budget (a fault cascade). If, and only if, the controller still shows an inhibit: soft-reset
    /// the CMD and DAT lines, then abort F2 and terminate the half-read frame. Nothing in flight -> nothing done (a blind
    /// terminate drops a good frame: step 4d). 0 = nothing in flight, 1 = recovered, 2 = the reset did not clear.
    pub fn recover_abandoned(&mut self) -> u8 {
        if self.off || self.m.r32(PRESENT_STATE) & (CMD_INHIBIT | DAT_INHIBIT) == 0 {
            return 0;
        }
        self.m.w8(0x2F, RST_CMD | RST_DAT);
        let mut rs = 0u32;
        while self.m.r8(0x2F) & (RST_CMD | RST_DAT) != 0 && rs < 200_000 {
            rs += 1;
        }
        self.m.w32(INT_STATUS, 0xFFFF_FFFF);
        let cleared = self.m.r32(PRESENT_STATE) & (CMD_INHIBIT | DAT_INHIBIT) == 0;
        let _ = self.rxfail(true);
        if cleared { 1 } else { 2 }
    }

    /// brcmf_sdio_rxfail: terminate the current frame in the device (`abort` = also abort the F2 transfer, after a
    /// read error), then wait for its byte count to drain. Returns whether it drained.
    pub fn rxfail(&mut self, abort: bool) -> bool {
        const SDIO_CCCR_ABORT: u32 = 0x06;
        const SBSDIO_FUNC1_FRAMECTRL: u32 = 0x1000D;
        const SFC_RF_TERM: u8 = 1 << 0;
        const SBSDIO_FUNC1_RFRAMEBCLO: u32 = 0x1001B;
        const SBSDIO_FUNC1_RFRAMEBCHI: u32 = 0x1001C;
        if abort {
            let _ = self.cmd52(true, 0, SDIO_CCCR_ABORT, 2);
        }
        let _ = self.cmd52(true, 1, SBSDIO_FUNC1_FRAMECTRL, SFC_RF_TERM);
        for _ in 0..0xffffu32 {
            let hi = self.cmd52(false, 1, SBSDIO_FUNC1_RFRAMEBCHI, 0).unwrap_or(0xff);
            let lo = self.cmd52(false, 1, SBSDIO_FUNC1_RFRAMEBCLO, 0).unwrap_or(0xff);
            if hi == 0 && lo == 0 {
                return true;
            }
        }
        false
    }

    /// Read ONE frame off F2 into `rx`, exactly as the driver did inline: poll / clear the SDIO core's interrupt
    /// status (the mailbox interrupt goes to `hostmail`, or is returned as `HostInt`), the 64-B first read, the
    /// header check, the remainder in one transfer (block mode when `block_rx` and > 512 B; the firmware expects it
    /// whole), the unread tail zeroed (audit M-3 / L-15: never a previous frame's bytes). `max_dry` = dry polls,
    /// `delay_1ms` between them. `sdb` = the SDIO core's backplane base.
    #[allow(clippy::too_many_arguments)]
    pub fn read_frame(&mut self, sdb: u32, rx: &mut [u8], max_dry: u32, skip_int: bool, block_rx: bool,
        mut hostmail: Option<&mut dyn FnMut(&mut Self)>, delay_1ms: &mut dyn FnMut()) -> RxRead {
        let mut skip = skip_int;
        let mut waited = 0u32;
        // M3.2 (`cardint`): the device holds its SDIO interrupt while (intstatus & hostintmask) != 0, and the host's
        // CARD_INT bit follows it. Interrupt clear and F2 read dry since the last status clear: nothing is waiting,
        // the poll costs one MMIO read. Interrupt set: read + clear the status ONCE (mailbox as before), then every
        // poll reads F2 until one is dry (frames already queued raise no new interrupt).
        let (mut fallback, mut int_seen) = (false, false);
        if self.cardint && !self.off {
            if !self.cardint_tried {
                self.cardint_tried = true;
                self.cardint_on = self.cardint_arm();
            }
            if self.cardint_on {
                let quiet = if self.rx_more {
                    false
                } else {
                    self.dat1_probe();
                    !self.card_int()
                };
                if self.rx_more {
                    skip = true;
                } else if quiet {
                    self.gate_run += 1;
                    if self.gate_run < CARDINT_FALLBACK {
                        self.stats.gated += 1;
                        return RxRead::Dry;
                    }
                    (fallback, skip) = (true, false);
                } else {
                    self.stats.ints += 1;
                    (int_seen, skip) = (true, false);
                }
                self.gate_run = 0;
                self.rx_more = true;
            }
            self.gate_note();
        }
        let mut seen_intstat = 0u32;
        loop {
            if !skip {
                // M3.2: on the gated path the status read sits between the interrupt and the frame (the frame carries
                // the TX credits; metal: 11 commands here cost 7 % of the download). Point the window once, read the
                // word with one 4-byte CMD53 and clear it with one more: 5 commands. The default path is unchanged.
                let fast = (int_seen || fallback) && self.set_backplane_window(sdb + SD_REG_INTSTATUS);
                let at = ((sdb + SD_REG_INTSTATUS) & 0x7FFF) | 0x8000;
                let mut w = [0u8; 4];
                let intstat = if fast && self.cmd53_read(1, at, &mut w) { u32::from_le_bytes(w) } else { self.bp_r32(sdb + SD_REG_INTSTATUS) };
                seen_intstat = intstat;
                if intstat != 0 {
                    let _ = if fast { self.cmd53_write(1, at, &intstat.to_le_bytes()) } else { self.bp_w32(sdb + SD_REG_INTSTATUS, intstat) };
                    if intstat & I_HMB_HOST_INT != 0 {
                        match hostmail.as_mut() {
                            Some(h) => h(self),
                            None => return RxRead::HostInt,
                        }
                    }
                }
            }
            skip = false;
            let ok = self.cmd53_read(2, F2_ADDR, &mut rx[..FIRSTREAD]);
            let (l, c) = (u16::from_le_bytes([rx[0], rx[1]]), u16::from_le_bytes([rx[2], rx[3]]));
            if ok && (l != 0 || c != 0) {
                break;
            }
            self.stats.dry_reads += 1;
            waited += 1;
            if waited > max_dry {
                self.rx_more = false;
                if int_seen {
                    self.stats.sp_intstat = seen_intstat;
                    self.spurious += 1;
                    if self.spurious > CARDINT_SPURIOUS_MAX {
                        self.cardint_on = false;
                    }
                }
                return RxRead::Dry;
            }
            delay_1ms();
        }
        let hdr = match crate::sdpcm_hdr(&rx[..FIRSTREAD]) {
            Ok(Some(h)) => h,
            Ok(None) => {
                self.rx_more = false;
                return RxRead::Dry;
            }
            Err(_) => return RxRead::BadHdr { drained: self.rxfail(false) },
        };
        let hw_len = hdr.len;
        self.stats.frames += 1;
        if int_seen {
            self.spurious = 0;
        }
        if fallback {
            // A frame with the line clear: the interrupt did not reach the host. A full SDHCI reset by the kernel
            // clears INT_STATUS_EN, so enable the bit again; eight such misses with no real interrupt in between
            // (8 x 32 > CARDINT_SPURIOUS_MAX) turn the gate off.
            self.stats.missed += 1;
            let en = self.m.r32(INT_STATUS_EN);
            self.m.w32(INT_STATUS_EN, en | INT_CARD);
            self.spurious += 32;
            if self.spurious > CARDINT_SPURIOUS_MAX {
                self.cardint_on = false;
            }
        }
        let mut valid = FIRSTREAD;
        let mut block = false;
        if (hw_len as usize) > FIRSTREAD {
            let rest = ((hw_len as usize) - FIRSTREAD + 3) & !3;
            let end = (FIRSTREAD + rest).min(rx.len());
            let want = end - FIRSTREAD;
            let got = if block_rx && want > 512 {
                let nblk = want.div_ceil(512);
                let need = nblk * 512;
                if FIRSTREAD + need <= rx.len() && self.cmd53_read_blocks(2, F2_ADDR, &mut rx[FIRSTREAD..FIRSTREAD + need], nblk as u32, 512) {
                    block = true;
                    want
                } else {
                    0
                }
            } else {
                let n = if block_rx { want } else { want.min(512) };
                if self.cmd53_read(2, F2_ADDR, &mut rx[FIRSTREAD..FIRSTREAD + n]) { n } else { 0 }
            };
            for b in rx[FIRSTREAD + got..end].iter_mut() {
                *b = 0;
            }
            valid = FIRSTREAD + got;
            if got < want || FIRSTREAD + rest > rx.len() {
                let why = if FIRSTREAD + rest > rx.len() { 8 } else if want > 512 { 9 } else { 10 };
                return RxRead::Short { why, hw_len, chan: hdr.chan, drained: self.rxfail(true) };
            }
        }
        RxRead::Frame { hdr, len: hw_len.min(valid as u16), block }
    }
}

// ---- step 4c: writing one SDPCM data frame to F2 (the TX path el0-wifi runs) ----
/// The data frame buffer: a 1514-B ethernet frame + the 16-B SDPCM / BDC header, padded to whole 512-B blocks.
pub const DATA_TX_BUF: usize = 4 * 512;
const SDPCM_DATA_CHANNEL: u32 = 2;
const SDPCM_HDRLEN: usize = 12;

/// Build one SDPCM data frame (HW tag, SW header with `seq`, the BDC header for interface `ifidx`, the ethernet
/// frame). Returns the SDPCM length (header included); `out` is the whole buffer, its tail stays zero.
pub fn data_frame(seq: u8, ifidx: u8, eth: &[u8], out: &mut [u8; DATA_TX_BUF]) -> usize {
    out.fill(0);
    let w0: u32 = (seq as u32) | (SDPCM_DATA_CHANNEL << 8) | ((SDPCM_HDRLEN as u32) << 24);
    let bdc = SDPCM_HDRLEN;
    out[bdc] = 0x20; // BDC flags: proto ver 2 << 4
    out[bdc + 2] = ifidx & 0x0f; // flags2 = destination interface (0 = primary BSS)
    let body = bdc + 4;
    let n = eth.len().min(out.len() - body);
    out[body..body + n].copy_from_slice(&eth[..n]);
    let total = (body + n) as u16;
    out[0..2].copy_from_slice(&total.to_le_bytes());
    out[2..4].copy_from_slice(&(!total).to_le_bytes());
    out[4..8].copy_from_slice(&w0.to_le_bytes());
    total as usize
}

/// What one `write_frame` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxWrite {
    /// Sent: `block` = the frame went as whole 512-B blocks (+ a byte-mode tail).
    Sent { block: bool },
    /// Longer than one byte-mode CMD53 and block TX is off in this build (refused; the caller counts it).
    TooBig,
    /// A block-mode write failed (`block` = true) or a byte-mode write failed.
    Failed { block: bool },
}

impl<M: Mmio> Bus<M> {
    /// Write ONE SDPCM frame (`frame[..len]`, padded to 4 B) to F2 exactly as the driver did inline:
    /// - <= 512 B: one byte-mode CMD53 at 0x8000;
    /// - larger, `big_tx`: whole 512-B blocks in ONE block-mode CMD53 at 0x8000, then the 4-B-aligned tail as a
    ///   byte-mode CMD53 at the ADVANCED address 0x8000 + N*512 (the Linux sequence on this CM5; never a padding
    ///   block, never a chunk restarted at 0x8000 — both wedged or desynced the firmware on metal);
    /// - larger, no `big_tx`: refused (split byte-mode chunks desync the firmware's SDPCM stream).
    pub fn write_frame(&mut self, frame: &[u8], len: usize, big_tx: bool) -> TxWrite {
        let padded = (len + 3) & !3;
        if padded > frame.len() {
            return TxWrite::Failed { block: padded > 512 };
        }
        if padded <= 512 {
            return if self.cmd53_write(2, F2_ADDR, &frame[..padded]) { TxWrite::Sent { block: false } } else { TxWrite::Failed { block: false } };
        }
        if !big_tx {
            return TxWrite::TooBig;
        }
        let nblk = padded / 512;
        let rem = padded % 512;
        let mut ok = self.cmd53_write_blocks(2, F2_ADDR, &frame[..nblk * 512], nblk as u32, 512);
        if ok && rem > 0 {
            ok = self.cmd53_write(2, F2_ADDR + (nblk * 512) as u32, &frame[nblk * 512..padded]);
        }
        if ok { TxWrite::Sent { block: true } } else { TxWrite::Failed { block: true } }
    }

    /// brcmfmac's TX-error path (brcmf_sdio_txpkt -> abort F2, SFC_WF_TERM, wait for WFRAMEBC to drain): used after
    /// a write that may have been cut off part-way (el0-wifi faulted inside it). Returns whether it drained.
    pub fn txfail(&mut self) -> bool {
        const SDIO_CCCR_ABORT: u32 = 0x06;
        const SBSDIO_FUNC1_FRAMECTRL: u32 = 0x1000D;
        const SFC_WF_TERM: u8 = 1 << 1;
        const SBSDIO_FUNC1_WFRAMEBCLO: u32 = 0x10019;
        const SBSDIO_FUNC1_WFRAMEBCHI: u32 = 0x1001A;
        let _ = self.cmd52(true, 0, SDIO_CCCR_ABORT, 2);
        let _ = self.cmd52(true, 1, SBSDIO_FUNC1_FRAMECTRL, SFC_WF_TERM);
        for _ in 0..0xffu32 {
            let hi = self.cmd52(false, 1, SBSDIO_FUNC1_WFRAMEBCHI, 0).unwrap_or(0xff);
            let lo = self.cmd52(false, 1, SBSDIO_FUNC1_WFRAMEBCLO, 0).unwrap_or(0xff);
            if hi == 0 && lo == 0 {
                return true;
            }
        }
        false
    }
}


/// ADR 0067 E1 — the vectored read: up to `i.max` SDPCM frames off the bus, each pushed whole to the RX ring, in one
/// call. One poll per frame and never a wait (as the single-frame read in el0-wifi). The batch ends at its size, at a
/// dry device, at the mailbox interrupt (the kernel's to handle), at a frame that could not be read whole, or when the
/// ring is full — and says which. A frame taken off the bus and not delivered is `attempted - produced`.
pub fn read_frames<M: Mmio, R: crate::el0ring::RingMem + ?Sized>(bus: &mut Bus<M>, ring: &mut R, i: &crate::wifisrvabi::rxvmsg::In) -> crate::wifisrvabi::rxvmsg::Out {
    read_batch(bus, i, &mut |desc, f| match crate::el0ring::push(ring, f) {
        // a superframe descriptor ends the batch: the superframe itself is next on the bus, and it is the caller's
        // to read whole (reading on would take its first bytes for a frame header)
        true if desc => Sink::Last,
        true => Sink::Taken,
        false => Sink::Full,
    })
}
/// What the consumer of [`read_batch`] did with one frame.
enum Sink {
    Taken,
    /// Taken, and the batch ends here ([`VecStop::Glom`](crate::wifisrvabi::VecStop)).
    Last,
    /// No room: the frame is lost and the batch ends.
    Full,
}
/// The batch loop of [`read_frames`]: each frame read whole goes to `sink(is a superframe descriptor, bytes)`.
fn read_batch<M: Mmio>(bus: &mut Bus<M>, i: &crate::wifisrvabi::rxvmsg::In, sink: &mut dyn FnMut(bool, &[u8]) -> Sink) -> crate::wifisrvabi::rxvmsg::Out {
    use crate::wifisrvabi::{rxvmsg::Out, VecStop};
    let mut buf = [0u8; 2048];
    let cap = (i.cap as usize).clamp(FIRSTREAD, crate::el0ring::FRAME_MAX.min(buf.len()));
    let mut o = Out { produced: 0, attempted: 0, stop: VecStop::Limit, drained: false, blk_diag: 0 };
    let mut skip = i.skip_int;
    bus.cardint = i.cardint; // M3.2: the gate itself is in `read_frame` (both RX paths share it)
    while o.produced < i.max {
        let r = bus.read_frame(i.sdb, &mut buf[..cap], 0, skip, i.block_rx, None, &mut || {});
        skip = false;
        match r {
            RxRead::Dry => {
                o.stop = VecStop::Drained;
                break;
            }
            RxRead::HostInt => {
                o.stop = VecStop::HostInt;
                break;
            }
            RxRead::BadHdr { drained } => {
                o.attempted += 1;
                o.stop = VecStop::BadFrame;
                o.drained = drained;
                break;
            }
            RxRead::Short { drained, .. } => {
                o.attempted += 1;
                o.stop = VecStop::BusError;
                o.drained = drained;
                break;
            }
            RxRead::Frame { hdr, len, .. } => {
                o.attempted += 1;
                let n = (len as usize).max(FIRSTREAD).min(cap);
                let desc = i.block_rx && hdr.chan == crate::SDPCM_GLOM_CHANNEL && buf[5] & 0x80 != 0;
                match sink(desc, &buf[..n]) {
                    Sink::Taken => o.produced += 1,
                    Sink::Last => {
                        o.produced += 1;
                        o.stop = VecStop::Glom;
                        break;
                    }
                    Sink::Full => {
                        o.stop = VecStop::Ring;
                        break;
                    }
                }
            }
        }
    }
    o.blk_diag = bus.blk_diag;
    o
}

/// ADR 0067 E1 — the vectored write: pop up to `n` slots from the TX ring (`txvmsg::slot_encode`), build each SDPCM data
/// frame with the sequence the kernel assigned and write it to F2, in one call. The batch ends at its size, at an empty
/// ring, at a malformed slot or a frame this build cannot send, or at the first failed bus write — and says which.
/// `popped - sent` frames left the ring without reaching the device (at most one: the batch stops there).
pub fn write_frames<M: Mmio, R: crate::el0ring::RingMem + ?Sized>(bus: &mut Bus<M>, ring: &mut R, n: u8) -> crate::wifisrvabi::txvmsg::Out {
    use crate::wifisrvabi::{txvmsg, VecStop};
    let mut o = txvmsg::Out { popped: 0, sent: 0, stop: VecStop::Limit, status: 0 };
    let mut slot = [0u8; crate::el0ring::FRAME_MAX];
    let mut frame = [0u8; DATA_TX_BUF];
    while o.popped < n {
        let len = match crate::el0ring::pop(ring, &mut slot) {
            crate::el0ring::Pop::Frame(len) => len,
            crate::el0ring::Pop::Empty => {
                o.stop = VecStop::Drained;
                break;
            }
            crate::el0ring::Pop::Bad => {
                o.stop = VecStop::Ring;
                break;
            }
        };
        o.popped += 1;
        let Some((seq, ifidx, big, eth)) = txvmsg::slot_decode(&slot[..len]) else {
            o.stop = VecStop::BadFrame;
            break;
        };
        let total = data_frame(seq, ifidx, eth, &mut frame);
        match bus.write_frame(&frame, total, big) {
            TxWrite::Sent { block } => {
                o.sent += 1;
                o.status |= block as u32; // bit 0: a frame of this batch went in block mode
            }
            TxWrite::TooBig => {
                o.stop = VecStop::BadFrame;
                break;
            }
            TxWrite::Failed { block } => {
                o.stop = VecStop::BusError;
                o.status |= 2 | (block as u32) << 2; // bit 1: a write failed; bit 2: it was a block-mode write
                break;
            }
        }
    }
    o
}
/// M3.5d: what the stream keeps between passes (the server's own; zero at the start of an incarnation).
pub struct StreamBus {
    last_want: u32,
    t_want: u64,
    leased: bool,
    tx_halt: bool,
    dry: u32,
    next_poll: u64,
    t_int: u64,
    /// A superframe read and split, its sub-frames not all delivered yet (`glom_next..glom_n`).
    glom: [u8; STREAM_GLOM_BUF],
    subs: [crate::GlomSub; crate::GLOM_MAX_SUBS],
    glom_n: usize,
    glom_next: usize,
}
/// The largest superframe the stream reads (as the kernel's own buffer: metal saw up to 23 KB).
pub const STREAM_GLOM_BUF: usize = 48 * 1024;
impl StreamBus {
    pub const fn new() -> Self {
        StreamBus {
            last_want: 0, t_want: 0, leased: false, tx_halt: false, dry: 0, next_poll: 0, t_int: 0,
            glom: [0; STREAM_GLOM_BUF], subs: [crate::GlomSub { start: 0, len: 0, chan: 0, doff: 0 }; crate::GLOM_MAX_SUBS], glom_n: 0, glom_next: 0,
        }
    }
}
impl Default for StreamBus {
    fn default() -> Self {
        Self::new()
    }
}
/// One pass's parameters: the bus (as `rxvmsg::In`), the counter now, and three spans in counter ticks.
pub struct StreamIo {
    pub sdb: u32,
    pub block_rx: bool,
    pub cardint: bool,
    pub cap: u16,
    pub now: u64,
    /// How long after the kernel last asked the loop keeps working the bus.
    pub lease: u64,
    /// The gap between bus reads once [`STREAM_IDLE_AFTER`] reads in a row were dry.
    pub idle_gap: u64,
    /// The shortest gap between two intstatus reads (as the kernel's `INT_POLL_MIN_US`).
    pub int_gap: u64,
}
/// Dry reads in a row before the loop slows its polling to `idle_gap`.
pub const STREAM_IDLE_AFTER: u32 = 64;
/// What one pass moved: frames into the RX ring, frames out of the TX ring, of those written to the device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamMoved {
    pub rx: u32,
    pub popped: u32,
    pub sent: u32,
}

/// M3.5d - one pass of the stream on the SDIO bus (el0-wifi on a core of its own). The rules that keep two cores off
/// one controller and the SDPCM sequence true:
/// - a hold (`SX_HOLD` != 0) is acknowledged and nothing touches the bus;
/// - the bus is worked only while the kernel asked for frames within the lease;
/// - a read batch is never larger than the RX ring's free slots (no frame is read to be dropped);
/// - a superframe is read whole right behind its descriptor and its sub-frames are delivered as frames, as many as
///   the ring has room for per pass; nothing else is read until all of them are in the ring;
/// - after a failed or refused write nothing is sent: the TX ring is discarded until the kernel has rewound its
///   sequence (`SX_TXGO` == `SX_TXFAIL`); a failed bus write is terminated in the device first.
pub fn stream_pass<M: Mmio, R: crate::el0ring::RingMem + ?Sized>(bus: &mut Bus<M>, rx: &mut R, tx: &mut R, st: &mut StreamBus, io: &StreamIo) -> StreamMoved {
    use crate::el0ring as ring;
    use crate::wifisrvabi::{self as abi, rxvmsg, VecStop};
    let mut m = StreamMoved::default();
    let bump = |r: &mut R, off: usize, by: u32| {
        let v = r.load32(off).wrapping_add(by);
        r.store32(off, v);
    };
    // the discard is memory only: it runs under a hold and without a lease (the kernel waits for it)
    if st.tx_halt {
        if rx.load32(abi::SX_TXGO) == rx.load32(abi::SX_TXFAIL) {
            st.tx_halt = false;
        } else {
            let mut slot = [0u8; ring::FRAME_MAX];
            let mut n = 0u32;
            while n < ring::SLOTS as u32 && !matches!(ring::pop(tx, &mut slot), ring::Pop::Empty) {
                n += 1;
            }
            m.popped += n;
            bump(rx, abi::SX_TXDROP, n);
        }
    }
    let hold = rx.load32(abi::SX_HOLD);
    if hold != 0 {
        if rx.load32(abi::SX_HELD) != hold {
            rx.store32(abi::SX_HELD, hold);
        }
        return m;
    }
    let want = rx.load32(abi::SX_WANT);
    if want != st.last_want {
        (st.last_want, st.t_want, st.leased) = (want, io.now, true);
    }
    if !st.leased || io.now.wrapping_sub(st.t_want) > io.lease {
        st.leased = false;
        return m;
    }
    // sub-frames of a superframe already read come first, in order
    while st.glom_next < st.glom_n && ring::pending(rx) < ring::SLOTS {
        let sb = st.subs[st.glom_next];
        st.glom_next += 1;
        let (at, n) = (sb.start as usize, (sb.len as usize).max(FIRSTREAD));
        if at + n <= st.glom.len() && n <= ring::FRAME_MAX && ring::push(rx, &st.glom[at..at + n]) {
            m.rx += 1;
        } else {
            bump(rx, abi::SX_RXLOST, 1);
        }
    }
    let room = ring::SLOTS - ring::pending(rx).min(ring::SLOTS);
    if st.glom_next >= st.glom_n && room > 0 && io.now >= st.next_poll {
        let skip = io.now.wrapping_sub(st.t_int) < io.int_gap;
        if !skip {
            st.t_int = io.now;
        }
        let i = rxvmsg::In { sdb: io.sdb, skip_int: skip, block_rx: io.block_rx, max: (room as u8).min(abi::STREAM_BATCH), cap: io.cap, cardint: io.cardint };
        let mut desc = [0u8; ring::FRAME_MAX];
        let mut dlen = 0usize;
        let r = read_batch(bus, &i, &mut |is_desc, f| {
            if is_desc {
                dlen = f.len().min(desc.len());
                desc[..dlen].copy_from_slice(&f[..dlen]);
                return Sink::Last;
            }
            if ring::push(rx, f) { Sink::Taken } else { Sink::Full }
        });
        bump(rx, abi::SX_POLLS, 1);
        m.rx += r.produced as u32;
        let bad = |rx: &mut R, stop: u32, drained: bool| {
            let v = rx.load32(abi::SX_RXERR).wrapping_add(1);
            rx.store32(abi::SX_RXERR, v);
            rx.store32(abi::SX_RXWHY, stop << 24 | (r.attempted as u32) << 16 | (r.produced as u32) << 8 | drained as u32);
        };
        match r.stop {
            VecStop::HostInt => bump(rx, abi::SX_HOSTINT, 1),
            VecStop::BadFrame | VecStop::BusError => bad(rx, r.stop as u32, r.drained),
            VecStop::Glom => {
                // the descriptor is the server's (not a frame for the kernel): read the superframe it announces
                m.rx -= 1;
                let hw = u16::from_le_bytes([desc[0], desc[1]]) as usize;
                let mut subl = [0u16; crate::GLOM_MAX_SUBS];
                (st.glom_n, st.glom_next) = (0, 0);
                // brcmfmac ignores a descriptor it cannot plan; one it can is read whole or terminated
                if let Some((n, total)) = (hw >= crate::SDPCM_HDRLEN && hw <= dlen).then(|| crate::glom_plan(&desc[crate::SDPCM_HDRLEN..hw], 512, &mut subl)).flatten() {
                    if total <= st.glom.len() && bus.cmd53_read_blocks(2, F2_ADDR, &mut st.glom[..total], (total / 512) as u32, 512) {
                        match crate::glom_split(&st.glom[..total], &subl[..n], &mut st.subs) {
                            Some(k) => {
                                st.glom_n = k;
                                bump(rx, abi::SX_GLOMS, 1);
                            }
                            None => {
                                let d = bus.rxfail(true);
                                bad(rx, 0x81, d);
                            }
                        }
                    } else {
                        let d = bus.rxfail(true);
                        bad(rx, 0x80, d);
                    }
                } else {
                    bad(rx, 0x82, false);
                }
            }
            _ => {}
        }
        if r.attempted > r.produced {
            bump(rx, abi::SX_RXLOST, (r.attempted - r.produced) as u32);
        }
        if r.produced == 0 && r.stop == VecStop::Drained {
            st.dry = st.dry.saturating_add(1);
            st.next_poll = if st.dry > STREAM_IDLE_AFTER { io.now.wrapping_add(io.idle_gap) } else { 0 };
        } else {
            (st.dry, st.next_poll) = (0, 0);
        }
    }
    if !st.tx_halt {
        let t = write_frames(bus, tx, abi::STREAM_BATCH);
        m.popped += t.popped as u32;
        m.sent = t.sent as u32;
        if t.popped > t.sent {
            if t.stop == VecStop::BusError {
                let _ = bus.txfail();
            }
            st.tx_halt = true;
            bump(rx, abi::SX_TXFAIL, 1);
        }
        if t.popped > 0 {
            (st.dry, st.next_poll) = (0, 0); // traffic: replies follow, poll at full rate
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;
    extern crate std;
    use std::vec::Vec;

    /// A fake SDHCI: commands complete at once, RESP0 echoes CMD52's argument byte, the data port reads a counter
    /// and records writes; `fail` makes the next command raise INT_ERR.
    struct Fake {
        regs: RefCell<[u32; 64]>,
        writes: RefCell<Vec<(usize, u32)>>,
        data_out: RefCell<Vec<u32>>,
        ctr: RefCell<u32>,
        fail: RefCell<bool>,
        /// When non-empty, BUF_DATA reads come from here (a frame in the F2 FIFO).
        fifo: RefCell<std::collections::VecDeque<u32>>,
        /// The card's SDIO interrupt line (INT_STATUS bit 8).
        card: RefCell<bool>,
        /// A stale CARD_INT latch (as on the CM5): reads set until the status enable bit is written off.
        latch: RefCell<bool>,
    }
    impl Fake {
        fn new() -> Self {
            Fake { regs: RefCell::new([0; 64]), writes: RefCell::new(Vec::new()), data_out: RefCell::new(Vec::new()), ctr: RefCell::new(0), fail: RefCell::new(false), fifo: RefCell::new(Default::default()), card: RefCell::new(false), latch: RefCell::new(false) }
        }
    }
    impl Mmio for Fake {
        fn r8(&self, o: usize) -> u8 {
            (self.r32(o & !3) >> ((o & 3) * 8)) as u8
        }
        fn r16(&self, o: usize) -> u16 {
            (self.r32(o & !3) >> ((o & 3) * 8)) as u16
        }
        fn r32(&self, o: usize) -> u32 {
            match o {
                INT_STATUS => {
                    if *self.fail.borrow() { INT_ERR } else { INT_CMD_DONE | INT_XFER_DONE | INT_BUF_RD_RDY | INT_BUF_WR_RDY | if *self.card.borrow() || *self.latch.borrow() { INT_CARD } else { 0 } }
                }
                PRESENT_STATE => 0,
                RESP0 => self.regs.borrow()[ARG1 / 4] & 0xFF,
                // an F1 (backplane) CMD53 read is not the F2 frame FIFO: it reads 0 (no status bit set)
                BUF_DATA if (self.regs.borrow()[ARG1 / 4] >> 28) & 7 == 1 && self.regs.borrow()[ARG1 / 4] >> 31 == 0 => 0,
                BUF_DATA if !self.fifo.borrow().is_empty() => self.fifo.borrow_mut().pop_front().unwrap_or(0),
                BUF_DATA => {
                    let mut c = self.ctr.borrow_mut();
                    *c += 1;
                    *c
                }
                _ => self.regs.borrow()[o / 4],
            }
        }
        fn w8(&self, o: usize, v: u8) {
            self.writes.borrow_mut().push((o, v as u32));
        }
        fn w16(&self, o: usize, v: u16) {
            self.writes.borrow_mut().push((o, v as u32));
        }
        fn w32(&self, o: usize, v: u32) {
            if o == INT_STATUS_EN && v & INT_CARD == 0 {
                *self.latch.borrow_mut() = false;
            }
            if o == BUF_DATA {
                self.data_out.borrow_mut().push(v);
            } else if o == ARG1 {
                self.regs.borrow_mut()[o / 4] = v;
            }
            self.writes.borrow_mut().push((o, v));
        }
    }

    #[test]
    fn backplane_write_moves_every_byte_in_order_across_a_window_edge() {
        // 64 B before a 32 KiB window edge: one block there, then a block and a 10-B byte-mode tail past the edge
        let mut b = Bus::new(Fake::new());
        let data: Vec<u8> = (0..138u32).map(|i| (i * 7 + 3) as u8).collect();
        assert!(b.backplane_write(0x0001_7FC0, &data, 64));
        let out: Vec<u8> = b.m.data_out.borrow().iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(&out[..data.len()], &data[..]);
        // the window was pointed at the start and once more at the 32 KiB edge, not for every block
        let win: Vec<u32> = b.m.writes.borrow().iter().filter(|w| w.0 == ARG1 && (w.1 >> 28) & 7 == 1 && (w.1 >> 31) == 1 && ((w.1 >> 9) & 0x1FFFF) == SB_ADDR_MID).map(|w| w.1 & 0xFF).collect();
        assert_eq!(win.len(), 2);
        assert_eq!(*win.last().unwrap(), 0x01);
        // a failing bus stops the download
        let mut f = Bus::new(Fake::new());
        *f.m.fail.borrow_mut() = true;
        assert!(!f.backplane_write(0x0001_8000, &data, 64));
    }

    #[test]
    fn bus_stats_encode_round_trip_and_since() {
        let a = BusStats { cmd52: 1, cmd53_rd: 2, cmd53_wr: 3, blk_rd: 4, blk_wr: 5, bytes_rd: 6_000_000_000, bytes_wr: 7, wait_spins: 8, inhibit_spins: 9, frames: 10, dry_reads: 11, gated: 12, missed: 13, ints: 14, gate_state: 15, sp_intstat: 16, sp_host: 17, sp_present: 18, sp_pending: 19 };
        let mut b = [0u8; BusStats::LEN];
        a.encode(&mut b);
        assert_eq!(BusStats::decode(&b), Some(a));
        assert_eq!(BusStats::decode(&b[..BusStats::LEN - 1]), None);
        let z = BusStats::default();
        assert_eq!(a.since(&z), a);
        assert_eq!(z.since(&a), z); // a restart reset the counters: 0, never a wrap
    }

    #[test]
    fn cmd52_encodes_the_argument_and_returns_the_byte() {
        let mut b = Bus::new(Fake::new());
        assert_eq!(b.cmd52(true, 1, SB_ADDR_LOW, 0xAB), Some(0xAB));
        let arg = b.m.regs.borrow()[ARG1 / 4];
        assert_eq!(arg, (1 << 31) | (1 << 28) | (1 << 27) | (SB_ADDR_LOW << 9) | 0xAB);
        let cmdw = b.m.writes.borrow().iter().rev().find(|w| w.0 == CMD_XFER + 2).unwrap().1;
        assert_eq!(cmdw as u16, (CMD52_IO_RW_DIRECT << 8) | RESP_48 | CMD_CRC_CHK | CMD_IDX_CHK);
    }

    #[test]
    fn reads_and_writes_move_whole_words_in_order() {
        let mut b = Bus::new(Fake::new());
        let mut out = [0u8; 8];
        assert!(b.cmd53_read(2, 0x8000, &mut out));
        assert_eq!(out, [1, 0, 0, 0, 2, 0, 0, 0]);
        let mut blk = [0u8; 1024];
        assert!(b.cmd53_read_blocks(2, 0x8000, &mut blk, 2, 512));
        assert_eq!(&blk[..4], &3u32.to_le_bytes());
        assert!(b.cmd53_write(1, 0x8000, &[1, 2, 3, 4, 5]));
        assert_eq!(&b.m.data_out.borrow()[..], &[0x0403_0201, 0x05]);
        assert!(b.cmd53_write_blocks(2, 0x8000, &[7u8; 128], 2, 64));
        assert_eq!(b.m.data_out.borrow().len(), 2 + 32);
    }


    fn frame(len: u16, chan: u8, doff: u8, fill: u8) -> std::vec::Vec<u32> {
        let mut b = std::vec![fill; len as usize];
        b[0..2].copy_from_slice(&len.to_le_bytes());
        b[2..4].copy_from_slice(&(!len).to_le_bytes());
        b[4..8].copy_from_slice(&(3u32 | (chan as u32) << 8 | (doff as u32) << 24).to_le_bytes());
        b[8..12].copy_from_slice(&0x0000_2000u32.to_le_bytes());
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect()
    }

    #[test]
    fn read_frame_reads_header_then_remainder() {
        let mut b = Bus::new(Fake::new());
        *b.m.fifo.borrow_mut() = frame(300, 2, 14, 0xab).into();
        let mut rx = [0u8; 2048];
        match b.read_frame(0x1800_2000, &mut rx, 0, false, false, None, &mut || {}) {
            RxRead::Frame { hdr, len, block } => {
                assert_eq!((hdr.chan, hdr.doff, hdr.len, len, block), (2, 14, 300, 300, false));
                assert!(rx[64..300].iter().all(|&x| x == 0xab));
            }
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn read_frame_dry_and_bad_header() {
        let mut b = Bus::new(Fake::new());
        let mut rx = [0u8; 2048];
        *b.m.fifo.borrow_mut() = std::vec![0u32; 16].into();
        assert_eq!(b.read_frame(0, &mut rx, 0, false, false, None, &mut || {}), RxRead::Dry);
        let mut bad = frame(100, 2, 14, 1);
        bad[0] ^= 0x0001_0000; // break the check word
        *b.m.fifo.borrow_mut() = bad.into();
        assert!(matches!(b.read_frame(0, &mut rx, 0, false, false, None, &mut || {}), RxRead::BadHdr { .. }));
    }

    #[test]
    fn cardint_gate_follows_the_interrupt_discipline() {
        let mut b = Bus::new(Fake::new());
        b.cardint = true;
        let mut rx = [0u8; 2048];
        let mut poll = |b: &mut Bus<Fake>, skip: bool| b.read_frame(0x1800_2000, &mut rx, 0, skip, false, None, &mut || {});
        let dry = || -> std::collections::VecDeque<u32> { std::vec![0u32; 16].into() };
        // first poll: arms (CCCR IEN |= 7, host bit 8 enabled); nothing is known yet, so F2 is read: dry
        *b.m.fifo.borrow_mut() = dry();
        assert_eq!(poll(&mut b, true), RxRead::Dry);
        assert!(b.cardint_on && !b.rx_more);
        assert!(b.m.writes.borrow().iter().any(|w| w.0 == INT_STATUS_EN && w.1 & INT_CARD != 0));
        assert!(b.m.writes.borrow().iter().any(|w| w.0 == ARG1 && (w.1 >> 31) == 1 && ((w.1 >> 9) & 0x1FFFF) == 0x04 && w.1 & 7 == 7));
        // interrupt clear: 63 polls with no command at all (whatever the caller's skip flag says)
        let (c52, c53) = (b.stats.cmd52, b.stats.cmd53_rd);
        for k in 0..CARDINT_FALLBACK - 1 {
            assert_eq!(poll(&mut b, k % 2 == 0), RxRead::Dry);
        }
        assert_eq!((b.stats.cmd52, b.stats.cmd53_rd, b.stats.gated), (c52, c53, CARDINT_FALLBACK - 1));
        // the 64th reads the bus (status + F2) with the interrupt clear; a frame found there was a missed interrupt
        *b.m.fifo.borrow_mut() = frame(200, 2, 14, 5).into();
        assert!(matches!(poll(&mut b, true), RxRead::Frame { .. }));
        assert_eq!((b.stats.missed, b.rx_more), (1, true));
        assert!(b.stats.cmd52 > c52, "the fallback poll reads the status too");
        // after a frame the reads go on until one is dry, without another status read and without asking the line
        let c52 = b.stats.cmd52;
        *b.m.fifo.borrow_mut() = dry();
        assert_eq!(poll(&mut b, false), RxRead::Dry);
        assert_eq!((b.stats.cmd52, b.rx_more), (c52, false));
        // interrupt set: the status is read once (the caller's skip is overridden), then F2 until dry, then gated
        *b.m.card.borrow_mut() = true;
        let mut q: Vec<u32> = frame(300, 2, 14, 7);
        q.extend(frame(120, 2, 14, 8));
        q.extend(std::vec![0u32; 16]);
        *b.m.fifo.borrow_mut() = q.into();
        let c52 = b.stats.cmd52;
        assert!(matches!(poll(&mut b, true), RxRead::Frame { .. }));
        let after_first = b.stats.cmd52;
        assert!(after_first > c52);
        *b.m.card.borrow_mut() = false; // the status clear dropped the line; one frame is still queued
        assert!(matches!(poll(&mut b, false), RxRead::Frame { .. }));
        assert_eq!(poll(&mut b, false), RxRead::Dry);
        assert_eq!(b.stats.cmd52, after_first);
        let g = b.stats.gated;
        assert_eq!(poll(&mut b, false), RxRead::Dry);
        assert_eq!((b.stats.gated, b.stats.missed), (g + 1, 1));
        // CM5 metal: the host bit is left latched by our own transfers. A stale latch is cleared and the poll is
        // gated (no command); a card that really asserts survives the clear and is served.
        *b.m.latch.borrow_mut() = true;
        let (g, c53, stale) = (b.stats.gated, b.stats.cmd53_rd, b.stats.sp_pending);
        assert_eq!(poll(&mut b, true), RxRead::Dry);
        assert_eq!((b.stats.gated, b.stats.cmd53_rd, b.stats.sp_pending), (g + 1, c53, stale + 1));
        assert!(!*b.m.latch.borrow());
        *b.m.latch.borrow_mut() = true;
        *b.m.card.borrow_mut() = true;
        *b.m.fifo.borrow_mut() = frame(100, 2, 14, 3).into();
        assert!(matches!(poll(&mut b, true), RxRead::Frame { .. }));
        *b.m.card.borrow_mut() = false;
        *b.m.fifo.borrow_mut() = dry();
        assert_eq!(poll(&mut b, true), RxRead::Dry);
        // a line stuck asserted with nothing behind it turns the gate off: every poll reads F2 again
        *b.m.card.borrow_mut() = true;
        for _ in 0..=CARDINT_SPURIOUS_MAX {
            *b.m.fifo.borrow_mut() = dry();
            assert_eq!(poll(&mut b, true), RxRead::Dry);
        }
        assert!(!b.cardint_on);
        let (g, d) = (b.stats.gated, b.stats.dry_reads);
        *b.m.card.borrow_mut() = false;
        *b.m.fifo.borrow_mut() = dry();
        assert_eq!(poll(&mut b, true), RxRead::Dry);
        assert_eq!((b.stats.gated, b.stats.dry_reads), (g, d + 1));
        // without the request flag nothing changes: no arming, every poll reads the bus
        let mut c = Bus::new(Fake::new());
        *c.m.fifo.borrow_mut() = std::vec![0u32; 32].into();
        let _ = c.read_frame(0, &mut rx, 0, true, false, None, &mut || {});
        let _ = c.read_frame(0, &mut rx, 0, true, false, None, &mut || {});
        assert_eq!((c.stats.gated, c.stats.dry_reads, c.cardint_tried), (0, 2, false));
    }

    #[test]
    fn read_frames_moves_a_batch_into_the_ring_and_says_why_it_stopped() {
        use crate::el0ring as ring;
        use crate::wifisrvabi::{rxvmsg, VecStop};
        let mut mem = std::vec![0u8; ring::RING_BYTES];
        ring::reset(&mut mem[..]);
        let ask = |max: u8| rxvmsg::In { sdb: 0x1800_2000, skip_int: false, block_rx: false, max, cap: 2044, cardint: false };
        // three frames in the FIFO, then nothing: a batch of 8 delivers three and reports the device drained
        let mut b = Bus::new(Fake::new());
        let mut q: Vec<u32> = Vec::new();
        for (len, fill) in [(300u16, 0xa1u8), (400, 0xb2), (92, 0xc3)] {
            q.extend(frame(len, 2, 14, fill));
        }
        q.extend(std::vec![0u32; 16]);
        *b.m.fifo.borrow_mut() = q.into();
        let o = read_frames(&mut b, &mut mem[..], &ask(8));
        assert_eq!((o.produced, o.attempted, o.stop), (3, 3, VecStop::Drained));
        assert_eq!(ring::pending(&mem[..]), 3);
        let mut out = [0u8; 2048];
        assert_eq!(ring::pop(&mut mem[..], &mut out), ring::Pop::Frame(300));
        assert!(out[64..300].iter().all(|&x| x == 0xa1));
        assert_eq!(ring::pop(&mut mem[..], &mut out), ring::Pop::Frame(400));
        assert!(out[64..400].iter().all(|&x| x == 0xb2));
        assert_eq!(ring::pop(&mut mem[..], &mut out), ring::Pop::Frame(92));
        // the batch size is a hard limit: two of three, the third stays in the device
        let mut q: Vec<u32> = Vec::new();
        for fill in [1u8, 2, 3] {
            q.extend(frame(200, 2, 14, fill));
        }
        *b.m.fifo.borrow_mut() = q.into();
        let o = read_frames(&mut b, &mut mem[..], &ask(2));
        assert_eq!((o.produced, o.attempted, o.stop), (2, 2, VecStop::Limit));
        // a bad header ends the batch: the good frame before it is delivered, the bad one counted as attempted
        ring::reset(&mut mem[..]);
        let mut q: Vec<u32> = frame(120, 2, 14, 9);
        let mut bad = frame(100, 2, 14, 1);
        bad[0] ^= 0x0001_0000;
        q.extend(bad);
        *b.m.fifo.borrow_mut() = q.into();
        let o = read_frames(&mut b, &mut mem[..], &ask(8));
        assert_eq!((o.produced, o.attempted, o.stop), (1, 2, VecStop::BadFrame));
        // a full ring ends the batch and the frame that did not fit is counted lost (attempted - produced)
        ring::reset(&mut mem[..]);
        for _ in 0..ring::SLOTS - 1 {
            if !ring::push(&mut mem[..], &[0u8; 64]) {
                break;
            }
        }
        let room = ring::SLOTS - ring::pending(&mem[..]);
        let mut q: Vec<u32> = Vec::new();
        for fill in [1u8, 2, 3] {
            q.extend(frame(200, 2, 14, fill));
        }
        *b.m.fifo.borrow_mut() = q.into();
        let o = read_frames(&mut b, &mut mem[..], &ask(8));
        assert!(o.stop == VecStop::Ring && o.produced as usize == room && o.attempted == o.produced + 1, "{o:?} room {room}");
    }

    #[test]
    fn read_frame_too_long_for_the_buffer_is_short() {
        let mut b = Bus::new(Fake::new());
        *b.m.fifo.borrow_mut() = frame(1500, 2, 14, 7).into();
        let mut rx = [0u8; 600];
        assert!(matches!(b.read_frame(0, &mut rx, 0, false, false, None, &mut || {}), RxRead::Short { why: 8, .. }));
    }


    #[test]
    fn data_frame_layout() {
        let mut f = [0xffu8; DATA_TX_BUF];
        let eth = [0x11u8; 60];
        let n = data_frame(7, 1, &eth, &mut f);
        assert_eq!(n, 76);
        assert_eq!(u16::from_le_bytes([f[0], f[1]]), 76);
        assert_eq!(u16::from_le_bytes([f[2], f[3]]), !76u16);
        assert_eq!(u32::from_le_bytes([f[4], f[5], f[6], f[7]]), 7 | 2 << 8 | 12 << 24);
        assert_eq!((f[12], f[13], f[14], f[15]), (0x20, 0, 1, 0));
        assert!(f[16..76].iter().all(|&b| b == 0x11) && f[76..].iter().all(|&b| b == 0));
        // the receive side's checker accepts what the transmit side builds
        let h = crate::sdpcm_hdr(&f[..64]).unwrap().unwrap();
        assert_eq!((h.len, h.seq, h.chan, h.doff), (76, 7, 2, 12));
    }

    #[test]
    fn write_frame_small_big_and_refused() {
        let mut f = [0u8; DATA_TX_BUF];
        let n = data_frame(1, 0, &[0x22u8; 100], &mut f);
        let mut b = Bus::new(Fake::new());
        assert_eq!(b.write_frame(&f, n, false), TxWrite::Sent { block: false });
        assert_eq!(b.m.data_out.borrow().len() * 4, (n + 3) & !3, "one byte-mode CMD53 of the padded length");
        let n = data_frame(2, 0, &[0x33u8; 1514], &mut f);
        assert_eq!(n, 1530);
        assert_eq!(b.write_frame(&f, n, false), TxWrite::TooBig, "no block TX in this build: refused, not split");
        let mut b = Bus::new(Fake::new());
        assert_eq!(b.write_frame(&f, n, true), TxWrite::Sent { block: true });
        assert_eq!(b.m.data_out.borrow().len() * 4, 1532, "2 blocks + the 508-B tail, no padding block");
        let mut b = Bus::new(Fake::new());
        *b.m.fail.borrow_mut() = true;
        assert_eq!(b.write_frame(&f, 100, false), TxWrite::Failed { block: false });
    }

    #[test]
    fn write_frames_sends_a_batch_from_the_ring_in_order_and_stops_at_the_first_failure() {
        use crate::el0ring as ring;
        use crate::wifisrvabi::{txvmsg, VecStop};
        let mut mem = std::vec![0u8; ring::RING_BYTES];
        let fill = |mem: &mut [u8], seqs: &[u8]| {
            ring::reset(mem);
            for &q in seqs {
                let mut sl = [0u8; 2048];
                let n = txvmsg::slot_encode(q, 0, false, &[q; 100], &mut sl).unwrap();
                assert!(ring::push(mem, &sl[..n]));
            }
        };
        // three frames queued, a batch of 8: all three written, in order, with the kernel's sequence numbers
        fill(&mut mem[..], &[7, 8, 9]);
        let mut b = Bus::new(Fake::new());
        let o = write_frames(&mut b, &mut mem[..], 8);
        assert_eq!((o.popped, o.sent, o.stop), (3, 3, VecStop::Drained));
        let out: Vec<u8> = b.m.data_out.borrow().iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut one = [0u8; DATA_TX_BUF];
        let n1 = (data_frame(7, 0, &[7u8; 100], &mut one) + 3) & !3;
        assert_eq!(out.len(), 3 * n1);
        assert_eq!(&out[..n1], &one[..n1]);
        assert_eq!(out[n1 + 4], 8, "the second frame carries sequence 8");
        assert_eq!(out[2 * n1 + 4], 9);
        // the batch size is a hard limit: two written, one stays in the ring
        fill(&mut mem[..], &[1, 2, 3]);
        let o = write_frames(&mut Bus::new(Fake::new()), &mut mem[..], 2);
        assert_eq!((o.popped, o.sent, o.stop, ring::pending(&mem[..])), (2, 2, VecStop::Limit, 1));
        // a failing bus: the first write fails, the batch stops, the other frames stay queued
        fill(&mut mem[..], &[1, 2, 3]);
        let mut bad = Bus::new(Fake::new());
        *bad.m.fail.borrow_mut() = true;
        let o = write_frames(&mut bad, &mut mem[..], 8);
        assert_eq!((o.popped, o.sent, o.stop, ring::pending(&mem[..])), (1, 0, VecStop::BusError, 2));
        assert_eq!(o.status & 2, 2);
        // a malformed slot is not sent and ends the batch
        ring::reset(&mut mem[..]);
        assert!(ring::push(&mut mem[..], &[1, 0, 9, 0, 0xaa, 0xbb]));
        let o = write_frames(&mut Bus::new(Fake::new()), &mut mem[..], 8);
        assert_eq!((o.popped, o.sent, o.stop), (1, 0, VecStop::BadFrame));
    }

    #[test]
    fn stream_pass_keeps_the_hold_the_lease_the_ring_room_and_the_tx_sequence() {
        use crate::el0ring as ring;
        use crate::wifisrvabi::{self as abi, txvmsg};
        let (mut rx, mut tx) = (std::vec![0u8; ring::RING_BYTES], std::vec![0u8; ring::RING_BYTES]);
        ring::reset(&mut rx[..]);
        ring::reset(&mut tx[..]);
        let io = |now: u64| StreamIo { sdb: 0x1800_2000, block_rx: false, cardint: false, cap: 2044, now, lease: 100, idle_gap: 50, int_gap: 0 };
        let feed = |b: &mut Bus<Fake>, n: usize| {
            let mut q: Vec<u32> = Vec::new();
            for k in 0..n {
                q.extend(frame(200, 2, 14, k as u8 + 1));
            }
            q.extend(std::vec![0u32; 16]);
            *b.m.fifo.borrow_mut() = q.into();
        };
        let queue = |tx: &mut [u8], seqs: &[u8]| {
            for &q in seqs {
                let mut sl = [0u8; 2048];
                let n = txvmsg::slot_encode(q, 0, false, &[q; 100], &mut sl).unwrap();
                assert!(ring::push(tx, &sl[..n]));
            }
        };
        let w = |m: &[u8], off: usize| u32::from_le_bytes([m[off], m[off + 1], m[off + 2], m[off + 3]]);
        let set = |m: &mut [u8], off: usize, v: u32| m[off..off + 4].copy_from_slice(&v.to_le_bytes());
        let mut b = Bus::new(Fake::new());
        let mut st = StreamBus::new();
        // the kernel has asked for nothing yet: frames wait in the device and in the TX ring, the bus is not touched
        feed(&mut b, 3);
        queue(&mut tx[..], &[1]);
        assert_eq!(stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(10)), StreamMoved::default());
        assert_eq!((b.stats.cmd53_rd, b.stats.cmd53_wr, w(&rx, abi::SX_POLLS)), (0, 0, 0));
        // it asks: one pass moves both ways
        set(&mut rx[..], abi::SX_WANT, 1);
        assert_eq!(stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(20)), StreamMoved { rx: 3, popped: 1, sent: 1 });
        assert_eq!((ring::pending(&rx[..]), ring::pending(&tx[..])), (3, 0));
        // a hold: acknowledged, nothing moves, however fresh the lease
        feed(&mut b, 2);
        set(&mut rx[..], abi::SX_HOLD, 7);
        let rd = b.stats.cmd53_rd;
        assert_eq!(stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(30)), StreamMoved::default());
        assert_eq!((w(&rx, abi::SX_HELD), b.stats.cmd53_rd), (7, rd));
        set(&mut rx[..], abi::SX_HOLD, 0);
        assert_eq!(stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(40)).rx, 2);
        // the lease runs out when the kernel stops asking, and comes back when it asks again
        feed(&mut b, 1);
        assert_eq!(stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(200)), StreamMoved::default());
        set(&mut rx[..], abi::SX_WANT, 2);
        assert_eq!(stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(210)).rx, 1);
        // a read batch is never larger than the ring's free slots: nothing is read to be dropped
        let mut out = [0u8; 2048];
        while ring::pending(&rx[..]) > 0 {
            let _ = ring::pop(&mut rx[..], &mut out);
        }
        for _ in 0..ring::SLOTS - 2 {
            assert!(ring::push(&mut rx[..], &[0u8; 64]));
        }
        feed(&mut b, 5);
        assert_eq!(stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(220)).rx, 2);
        assert_eq!(stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(230)).rx, 0, "a full ring: no read");
        assert_eq!(w(&rx, abi::SX_RXLOST), 0);
        while ring::pending(&rx[..]) > 0 {
            let _ = ring::pop(&mut rx[..], &mut out);
        }
        assert_eq!(stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(240)).rx, 3, "the three that waited in the device");
        // a failed write: nothing behind it is sent; the ring is discarded until the kernel has rewound its sequence
        queue(&mut tx[..], &[5, 6, 7]);
        *b.m.fail.borrow_mut() = true;
        let m = stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(250));
        assert_eq!((m.popped, m.sent, w(&rx, abi::SX_TXFAIL)), (1, 0, 1));
        *b.m.fail.borrow_mut() = false;
        let wr = b.stats.cmd53_wr;
        let m = stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(260));
        assert_eq!((m.popped, m.sent, w(&rx, abi::SX_TXDROP), ring::pending(&tx[..]), b.stats.cmd53_wr), (2, 0, 2, 0, wr));
        queue(&mut tx[..], &[8]);
        assert_eq!(stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(270)).sent, 0, "still halted: discarded");
        set(&mut rx[..], abi::SX_TXGO, 1);
        queue(&mut tx[..], &[5]);
        let m = stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(280));
        assert_eq!((m.popped, m.sent), (1, 1));
        // idle: after STREAM_IDLE_AFTER dry reads in a row the bus is read once per idle gap
        *b.m.fifo.borrow_mut() = std::vec![0u32; 64 * 256].into(); // a dry device for every poll below
        let mut now = 300;
        for _ in 0..=STREAM_IDLE_AFTER {
            set(&mut rx[..], abi::SX_WANT, now as u32);
            let _ = stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(now));
            now += 1;
        }
        let polls = w(&rx, abi::SX_POLLS);
        for k in 0..40u64 {
            set(&mut rx[..], abi::SX_WANT, (now + k) as u32);
            let _ = stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(now + k));
        }
        assert_eq!(w(&rx, abi::SX_POLLS), polls, "inside the idle gap: no read");
        let _ = stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(now + 60));
        assert_eq!(w(&rx, abi::SX_POLLS), polls + 1);
    }

    #[test]
    fn stream_pass_reads_a_superframe_itself_and_delivers_its_sub_frames_in_order() {
        use crate::el0ring as ring;
        use crate::wifisrvabi as abi;
        let (mut rx, mut tx) = (std::vec![0u8; ring::RING_BYTES], std::vec![0u8; ring::RING_BYTES]);
        ring::reset(&mut rx[..]);
        ring::reset(&mut tx[..]);
        let io = |now: u64| StreamIo { sdb: 0x1800_2000, block_rx: true, cardint: false, cap: 2044, now, lease: 100, idle_gap: 50, int_gap: 0 };
        let bytes = |w: Vec<u32>| -> Vec<u8> { w.iter().flat_map(|x| x.to_le_bytes()).collect() };
        // a data frame, then a descriptor announcing two sub-frames (212 = superframe header 12 + sub-frame 200, 300),
        // then the superframe (one 512-B block), then one more data frame
        let mut q: Vec<u8> = bytes(frame(120, 2, 14, 0x11));
        let mut d = bytes(frame(16, 0x83, 12, 0));
        d[12..14].copy_from_slice(&212u16.to_le_bytes());
        d[14..16].copy_from_slice(&300u16.to_le_bytes());
        d.resize(FIRSTREAD, 0);
        q.extend(d);
        let mut sup = bytes(frame(512, 3, 12, 0));
        sup.truncate(12);
        sup.extend(bytes(frame(200, 2, 14, 0xa1)));
        sup.extend(bytes(frame(300, 2, 14, 0xb2)));
        assert_eq!(sup.len(), 512);
        q.extend(sup);
        q.extend(bytes(frame(90, 2, 14, 0x22)));
        q.extend(std::vec![0u8; 64 * 64]);
        let mut b = Bus::new(Fake::new());
        *b.m.fifo.borrow_mut() = q.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        let mut st = StreamBus::new();
        rx[abi::SX_WANT..abi::SX_WANT + 4].copy_from_slice(&1u32.to_le_bytes());
        let mut got: Vec<(usize, u8)> = Vec::new();
        let mut out = [0u8; 2048];
        for now in 1..6u64 {
            let _ = stream_pass(&mut b, &mut rx[..], &mut tx[..], &mut st, &io(now));
            while let ring::Pop::Frame(n) = ring::pop(&mut rx[..], &mut out) {
                got.push((n, out[20]));
            }
        }
        let w = |m: &[u8], off: usize| u32::from_le_bytes([m[off], m[off + 1], m[off + 2], m[off + 3]]);
        // the descriptor never reaches the kernel; the sub-frames come as frames, between the frames around them
        assert_eq!(got, std::vec![(120, 0x11), (200, 0xa1), (300, 0xb2), (90, 0x22)]);
        assert_eq!((w(&rx, abi::SX_GLOMS), w(&rx, abi::SX_RXERR), w(&rx, abi::SX_RXLOST)), (1, 0, 0));
    }

    #[test]
    fn failures_and_radio_off() {
        let mut b = Bus::new(Fake::new());
        *b.m.fail.borrow_mut() = true;
        assert_eq!(b.cmd52(false, 1, 0, 0), None);
        assert_eq!(b.sdio_diag.1, INT_ERR);
        assert!(!b.cmd53_write(1, 0, &[1]));
        assert_eq!(b.cmd53_diag.0, 1);
        *b.m.fail.borrow_mut() = false;
        b.off = true;
        assert_eq!(b.cmd52(false, 1, 0, 0), None, "radio off: the bus is never touched");
        assert!(!b.cmd53_read_blocks(2, 0, &mut [0u8; 8], 1, 512), "a short buffer is refused");
    }

    /// Everything that [`Bus`] writes is allowed, whatever it sends, and the way to memory is not.
    #[test]
    fn the_server_may_write_what_the_bus_writes() {
        struct Strict(Fake);
        impl Mmio for Strict {
            fn r8(&self, o: usize) -> u8 {
                self.0.r8(o)
            }
            fn r16(&self, o: usize) -> u16 {
                self.0.r16(o)
            }
            fn r32(&self, o: usize) -> u32 {
                self.0.r32(o)
            }
            fn w8(&self, o: usize, v: u8) {
                assert!(el0_may_write(o, 1, v as u64), "w8 {o:#x} {v:#x}");
                self.0.w8(o, v)
            }
            fn w16(&self, o: usize, v: u16) {
                assert!(el0_may_write(o, 2, v as u64), "w16 {o:#x} {v:#x}");
                self.0.w16(o, v)
            }
            fn w32(&self, o: usize, v: u32) {
                assert!(el0_may_write(o, 4, v as u64), "w32 {o:#x} {v:#x}");
                self.0.w32(o, v)
            }
        }
        let mut b = Bus::new(Strict(Fake::new()));
        b.cardint = true;
        let mut buf = [0u8; 2048];
        for f in 0..3 {
            let _ = (b.cmd52(true, f, 0x1_FFFF, 0xFF), b.cmd53_read(f, 0x1_FFFF, &mut buf[..511]), b.cmd53_write(f, 0x1_FFFF, &buf[..509]));
            let _ = (b.cmd53_read_blocks(f, 0, &mut buf, 4, 512), b.cmd53_write_blocks(f, 0, &buf, 32, 64));
        }
        let _ = (b.cmd(7, 0xFFFF_FFFF, RESP_48, true, false), b.recover_abandoned(), b.cardint_arm(), b.rxfail(true), b.txfail());
        let _ = (b.write_frame(&buf, 1600, true), b.read_frame(0x1800_2000, &mut buf, 1, false, true, None, &mut || {}));
        for (o, w, v) in [(0, 4, 0), (0x58, 4, 0), (0x5C, 4, 0), (0x0C, 2, 1), (0x0C, 2, 4), (0x0C, 4, 0), (0x04, 4, 0), (0x04, 2, 0x1000),
            (0x28, 1, 0), (0x29, 1, 0), (0x2C, 2, 0), (0x2C, 4, 0), (0x2F, 1, 1), (0x38, 4, 0), (0x3E, 2, 0), (0x08, 2, 0), (0x1008, 4, 0)] {
            assert!(!el0_may_write(o, w, v), "{o:#x} {w} {v:#x}");
        }
        // every place and width, with a value that is allowed nowhere it matters: only these nine can be written at all
        let open: Vec<(usize, usize)> = (0..0x2000).flat_map(|o| [1, 2, 4, 8].map(|w| (o, w))).filter(|&(o, w)| (0..=16).map(|b| (1u64 << b) >> 1).any(|v| el0_may_write(o, w, v))).collect();
        assert_eq!(open, [(0x04, 2), (0x06, 2), (0x08, 4), (0x0C, 2), (0x0E, 2), (0x20, 4), (0x2F, 1), (0x30, 4), (0x34, 4)]);
    }
}
