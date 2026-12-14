// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! RK3576 day-one hardware checks for m5probe (bench only). Each is a separate console key, never part of
//! the automatic report: touching a block whose clock or power domain is off can stall the bus, so every
//! check announces the block BEFORE the first access (a hang is then attributable from the console log),
//! every wait is bounded, and nothing here writes outside the block it reads.
//!
//! Register facts: RK3576 TRM V1.2 and the hardware-facts notes in
//! docs/design/heqk-nanopi-m5-hw-datapack-2026-11-26.md §6 (clean-room: facts, no copied code).
//! Marked *(verify on metal)* where the source was driver reading rather than the TRM.

use crate::{cntfrq, cntpct, r32, w32};

const OTP_NS: usize = 0x2a58_0000;
const TRNG: usize = 0x2a41_0000;
const GMAC: [usize; 2] = [0x2a22_0000, 0x2a23_0000];
const PCIE0_APB: usize = 0x2a20_0000;
const I2C1: usize = 0x2ac4_0000;
const RK806_ADDR: u32 = 0x23;

/// Poll `cond` until true or `ms` elapse. Returns whether it became true.
fn wait_until(ms: u64, mut cond: impl FnMut() -> bool) -> bool {
    let end = cntpct().wrapping_add(cntfrq().max(1) / 1000 * ms);
    while cntpct() < end {
        if cond() {
            return true;
        }
        core::hint::spin_loop();
    }
    cond()
}

// ---------------------------------------------------------------- OTP (non-secure controller)

/// One 32-bit OTP word through the non-secure controller's auto-read path.
/// AUTO_CTRL 0x04 = (word << 16) | (1 << 8) (one-word burst), AUTO_EN 0x08 = 1, INT_ST 0x84 bit 1 = read done
/// (write 1 to clear), DOUT0 0x20. *(verify on metal)*
fn otp_word(word: u32) -> Option<u32> {
    w32(OTP_NS + 0x04, (word << 16) | (1 << 8));
    w32(OTP_NS + 0x08, 1);
    let done = wait_until(10, || r32(OTP_NS + 0x84) & (1 << 1) != 0);
    w32(OTP_NS + 0x84, 1 << 1);
    done.then(|| r32(OTP_NS + 0x20))
}

/// Key `i`: chip id (16 bytes at byte 0x0A of the 0x100-byte non-secure window at 0x700) and CPU version
/// (byte 0x05, bits [5:3]). The id is what U-Boot derives the GMAC MACs from: compare with
/// m5-dayone-linux.sh's nvmem dump.
pub fn otp_identity() {
    say!("i: OTP (non-secure) @ {:#x}: reading words 0x1c1..0x1c6", OTP_NS);
    let mut buf = [0u8; 24];
    for (n, w) in (0x1c1u32..=0x1c6).enumerate() {
        match otp_word(w) {
            Some(v) => buf[n * 4..n * 4 + 4].copy_from_slice(&v.to_le_bytes()),
            None => {
                say!("i: OTP word {:#x} did not complete in 10 ms (OTP clock gated?)", w);
                return;
            }
        }
    }
    // word 0x1c1 starts at byte 0x704 of OTP = window offset 0x04.
    let byte = |off: usize| buf[off - 0x04];
    let ver = (byte(0x05) >> 3) & 0x7;
    let mut id = [0u8; 16];
    for (k, b) in id.iter_mut().enumerate() {
        *b = byte(0x0a + k);
    }
    say!("i: cpu-version={} chip-id={:02x?}", ver, id);
}

// ---------------------------------------------------------------- TRNG ("RKRNG", standalone)

/// Key `n`: 4 x 32 bytes from the TRNG and simple health statistics (ones ratio, adjacent-word repeats).
/// CTRL 0x10 = BIT(4)|BIT(20) (start, hiword mask), STATE 0x14 bit 4 = ready (write 1 to clear),
/// DATA0..7 at 0x50..0x6c. *(verify on metal)* heqk itself always conditions TRNG output and runs
/// repetition-count + adaptive-proportion tests; this only proves the block answers.
pub fn trng() {
    say!("n: TRNG @ {:#x}: 4 requests of 32 bytes", TRNG);
    let (mut ones, mut bits, mut repeats, mut prev) = (0u32, 0u32, 0u32, None::<u32>);
    for req in 0..4 {
        w32(TRNG + 0x10, (1 << 4) | (1 << 20));
        if !wait_until(10, || r32(TRNG + 0x14) & (1 << 4) != 0) {
            say!("n: request {} not ready in 10 ms (TRNG clock gated, or the register map differs)", req);
            return;
        }
        w32(TRNG + 0x14, 1 << 4);
        let mut words = [0u32; 8];
        for (k, w) in words.iter_mut().enumerate() {
            *w = r32(TRNG + 0x50 + 4 * k);
            ones += w.count_ones();
            bits += 32;
            if prev == Some(*w) {
                repeats += 1;
            }
            prev = Some(*w);
        }
        if req == 0 {
            say!("n: first 32 bytes {:08x?}", words);
        }
    }
    let all_same = repeats >= 31;
    say!("n: {} bits, ones {}.{}% (expect ~50%), adjacent repeats {} (expect 0){}", bits,
        ones * 100 / bits, (ones * 1000 / bits) % 10, repeats,
        if all_same { " — STUCK OUTPUT" } else { "" });
}

// ---------------------------------------------------------------- MDIO PHY ids (DWC Ethernet QoS)

/// Clause-22 read through the GMAC's MDIO master: MAC_MDIO_Address 0x200 (GB bit 0, GOC bits[3:2] = 3 read,
/// CR bits[11:8] = 5 → csr_clk/124, RDA bits[20:16], PA bits[25:21]), MAC_MDIO_Data 0x204 bits[15:0].
fn mdio_read(gmac: usize, pa: u32, reg: u32) -> Option<u16> {
    if !wait_until(10, || r32(gmac + 0x200) & 1 == 0) {
        return None;
    }
    w32(gmac + 0x200, (pa << 21) | (reg << 16) | (5 << 8) | (3 << 2) | 1);
    wait_until(10, || r32(gmac + 0x200) & 1 == 0).then(|| (r32(gmac + 0x204) & 0xffff) as u16)
}

/// Key `p`: MAC version and the PHY id registers (2, 3) of the PHY at MDIO address 1 behind each GMAC.
/// Expected: RTL8211F = 0x001c / 0xc916. GMAC0 is the port U-Boot's DHCP just used (clocked); GMAC1 may be
/// gated if U-Boot never touched it, hence the per-port announcement.
pub fn phy_ids() {
    for (n, &g) in GMAC.iter().enumerate() {
        say!("p: GMAC{} @ {:#x}: MAC_VERSION read", n, g);
        let ver = r32(g + 0x110);
        let id = (mdio_read(g, 1, 2), mdio_read(g, 1, 3));
        match id {
            (Some(hi), Some(lo)) => {
                let v = (hi as u32) << 16 | lo as u32;
                say!("p: GMAC{} MAC_VERSION={:#x} PHY@1 id={:#010x}{}", n, ver, v,
                    if v & 0xffff_fff0 == 0x001c_c910 { " (RTL8211F)" } else { "" });
            }
            _ => say!("p: GMAC{} MAC_VERSION={:#x} MDIO read timed out (PHY in reset or GMAC clock gated?)", n, ver),
        }
    }
}

// ---------------------------------------------------------------- PCIe0 link state

/// Key `c`: PCIe0 client registers: GENERAL_CON 0x0 (mode [7:4] 4 = RC, bit 2 LTSSM enable) and
/// LTSSM_STATUS 0x300 (state [5:0]; link up when bits [17:16] = 0b11). Only meaningful after U-Boot touched
/// PCIe (`pci enum` / `nvme scan`); with the PHP power domain off this access can stall.
pub fn pcie_state() {
    say!("c: PCIe0 client @ {:#x}: GENERAL_CON + LTSSM_STATUS (stalls if PD_PHP is off)", PCIE0_APB);
    let gc = r32(PCIE0_APB);
    let lt = r32(PCIE0_APB + 0x300);
    say!("c: GENERAL_CON={:#x} (mode {} ltssm_en {}) LTSSM_STATUS={:#x} state={:#x} link {}", gc, (gc >> 4) & 0xf,
        (gc >> 2) & 1, lt, lt & 0x3f, if (lt >> 16) & 3 == 3 { "UP" } else { "down" });
}

// ---------------------------------------------------------------- RK806 PMIC id over I2C1 (rk3x)

/// One register read from a 7-bit I2C device in rk3x "transmit register address, then receive" mode.
/// CON 0x00 (EN 0, MODE [2:1] = 1 TRX, START 3, STOP 4, LASTACK 5), MRXADDR 0x08 / MRXRADDR 0x0c (+ valid
/// bit 24), MRXCNT 0x14 (writing it starts the receive), IPD 0x1c (START 4, STOP 5, MBRF 3, NAK 6; write 1
/// to clear), RXDATA0 0x200. Clock divider: left as U-Boot set it for the PMIC. Only the register ADDRESS
/// is transmitted: no PMIC register is ever written.
fn i2c_read_reg(dev: u32, reg: u32) -> Result<u8, &'static str> {
    let b = I2C1;
    let stop = |b: usize| {
        w32(b + 0x1c, 0x7f);
        w32(b, 1 | (1 << 1) | (1 << 4));
        let _ = wait_until(5, || r32(b + 0x1c) & (1 << 5) != 0);
        w32(b + 0x1c, 0x7f);
        w32(b, 0);
    };
    w32(b + 0x1c, 0x7f);
    w32(b + 0x08, (dev << 1) | (1 << 24));
    w32(b + 0x0c, reg | (1 << 24));
    w32(b, 1 | (1 << 1) | (1 << 3) | (1 << 5));
    if !wait_until(5, || r32(b + 0x1c) & (1 << 4) != 0) {
        stop(b);
        return Err("no START");
    }
    w32(b + 0x1c, 1 << 4);
    w32(b, 1 | (1 << 1) | (1 << 5));
    w32(b + 0x14, 1);
    let ok = wait_until(5, || r32(b + 0x1c) & ((1 << 3) | (1 << 6)) != 0);
    let ipd = r32(b + 0x1c);
    let v = (r32(b + 0x200) & 0xff) as u8;
    stop(b);
    if !ok {
        Err("timeout")
    } else if ipd & (1 << 6) != 0 {
        Err("NAK")
    } else {
        Ok(v)
    }
}

/// Key `k`: RK806 CHIP_NAME (0x5A) and CHIP_VER (0x5B) at I2C1 address 0x23. U-Boot configured this bus for
/// its regulator setup, so it is clocked; the transaction is read-only.
pub fn pmic_id() {
    say!("k: I2C1 @ {:#x} -> RK806 @ {:#x}: CHIP_NAME/CHIP_VER (read-only)", I2C1, RK806_ADDR);
    match (i2c_read_reg(RK806_ADDR, 0x5a), i2c_read_reg(RK806_ADDR, 0x5b)) {
        (Ok(n), Ok(v)) => say!("k: RK806 CHIP_NAME={:#04x} CHIP_VER={:#04x}", n, v),
        (a, b) => say!("k: RK806 read failed: name {:?} ver {:?} (bus divider/mode differs from U-Boot's?)", a, b),
    }
}
