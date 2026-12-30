// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What comes in at the PL011 of a cloud machine (feature `uart-rx`, ADR 0097 D5). The firmware has set the port up, and it
//! stays as it is. Polled, no interrupt.

#[cfg(feature = "cm5")]
compile_error!("`uart-rx` is for cloud machines: a device takes no serial input (ADR 0059)");

const BASE: usize = 0x0900_0000;
const DR: usize = 0x00;
const FR: usize = 0x18;
/// The receive FIFO is empty. A port that is not there reads as all ones, which says the same.
const FR_RXFE: u32 = 1 << 4;
/// Framing, parity, break: this letter is not one.
const DR_BAD: u32 = 7 << 8;
/// The FIFO was full, and letters before this one were lost.
const DR_OVERRUN: u32 = 1 << 11;

pub struct Letter {
    pub byte: u8,
    /// Something before this letter did not arrive.
    pub lost: bool,
}

/// The next letter that is there; never waits.
pub fn get() -> Option<Letter> {
    // SAFETY: two registers of the port that the console writes to; reading DR takes one letter out of the FIFO
    let read = |r: usize| unsafe { crate::mmio::r32(BASE + r) };
    if read(FR) & FR_RXFE != 0 {
        return None;
    }
    let d = read(DR);
    Some(Letter { byte: if d & DR_BAD == 0 { d as u8 } else { 0 }, lost: d & (DR_OVERRUN | DR_BAD) != 0 })
}
