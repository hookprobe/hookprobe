// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Is an SD host controller still a PIO-only device? The Wi-Fi bus driver moves every byte through
//! the data port, and neither it nor the kernel ever turns the controller's own DMA on. The controller's registers are
//! granted to an EL0 server, so the kernel looks at the DMA state around that server's calls. Pure: registers in, a
//! verdict out. This notices DMA that was left configured; it does not prevent it (a server could set a transfer up
//! and clear the registers again within one call).

/// The four 32-bit registers that say how the controller would move data.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DmaState {
    /// 0x0C: transfer mode in the low half; bit 0 = DMA enable.
    pub xfer_mode: u32,
    /// 0x28: host control; bits 4:3 = DMA select (0 = SDMA, the reset value).
    pub host_ctrl: u32,
    /// 0x58 / 0x5C: the ADMA table address.
    pub adma_lo: u32,
    pub adma_hi: u32,
}

const DMA_ENABLE: u32 = 1 << 0;
const DMA_SELECT: u32 = 0b11 << 3;

/// Did any DMA field change to something other than off / zero between `was` and `now`? A field that goes to zero is a
/// controller reset, and a value that was already there before (left by firmware) is not the server's doing.
pub fn dma_turned_on(was: DmaState, now: DmaState) -> bool {
    let new = |w: u32, n: u32| n != 0 && n != w;
    new(was.xfer_mode & DMA_ENABLE, now.xfer_mode & DMA_ENABLE)
        || new(was.host_ctrl & DMA_SELECT, now.host_ctrl & DMA_SELECT)
        || new(was.adma_lo, now.adma_lo)
        || new(was.adma_hi, now.adma_hi)
}
