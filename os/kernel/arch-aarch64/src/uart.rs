// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
use core::fmt;

/// PL011 UART console.
///
/// QEMU `virt`: one PL011 at 0x0900_0000, pre-initialized — just write DR.
///
/// CM5 (BCM2712): TWO PL011s matter, and the choice is wiring, not preference:
///  - **RP1 UART0 @ 0x1C_0003_0000** — the 40-pin-header UART (GPIO14/15),
///    where the bench FTDI actually sits (it's Linux's ttyAMA0 console on this
///    exact board). It lives behind the RP1 southbridge: reachable bare-metal
///    only with `pciex4_reset=0` in config.txt (otherwise the firmware resets
///    the PCIe RC before kernel entry), and it needs RP1 pinmux (FUNCSEL=4 on
///    GPIO14/15) + pad setup + explicit PL011 init (clk_uart = 50 MHz).
///  - **uart10 @ 0x10_7D00_1000** — the on-SoC debug UART. Always enabled and
///    pre-programmed (115200) by the firmware, but physically reachable only
///    on the CM5 module itself (JST-SH pads / testpoints TP35/36) — no carrier
///    board routes it. Kept as a firmware-guaranteed fallback.
///    The CM5 build prints every byte to BOTH.
pub struct Pl011;

#[cfg(not(any(feature = "cm5", feature = "m5")))]
const UART0_BASE: usize = 0x0900_0000;
#[cfg(feature = "m5")]
const UART0_BASE: usize = 0x2ad4_0000; // RK3576 UART0, a DW-APB 16550; U-Boot has set it up
#[cfg(feature = "cm5")]
const UART0_BASE: usize = 0x1C_0003_0000; // RP1 UART0 — GPIO14/15 header (the FTDI)
#[cfg(feature = "cm5")]
const UART10_BASE: usize = 0x10_7D00_1000; // BCM2712 debug UART (module pads only)

// RP1 GPIO blocks (CPU view through the firmware-configured PCIe window).
#[cfg(feature = "cm5")]
const RP1_IO_BANK0: usize = 0x1C_000D_0000; // GPIOn CTRL at 8*n + 4
#[cfg(feature = "cm5")]
const RP1_PADS_BANK0: usize = 0x1C_000F_0000; // GPIOn pad at 4 + 4*n

// PL011 register offsets.
const R_DR: usize = 0x00;
const R_FR: usize = 0x18;
const R_IBRD: usize = 0x24;
const R_FBRD: usize = 0x28;
const R_LCR_H: usize = 0x2c;
const R_CR: usize = 0x30;
const R_ICR: usize = 0x44;

const FR_TXFF: u32 = 1 << 5; // transmit FIFO full
#[cfg(feature = "cm5")]
const FR_BUSY: u32 = 1 << 3; // UART busy transmitting

/// Does the port take a byte now?
#[cfg(not(feature = "m5"))]
#[inline]
unsafe fn room(base: usize) -> bool {
    crate::mmio::r32(base + R_FR) & FR_TXFF == 0
}
#[cfg(not(feature = "m5"))]
#[inline]
unsafe fn send(base: usize, byte: u8) {
    crate::mmio::w8(base + R_DR, byte);
}
// DW-APB: registers four bytes apart, 32-bit accesses only. LSR bit 5: the transmit holding register is empty.
#[cfg(feature = "m5")]
#[inline]
unsafe fn room(base: usize) -> bool {
    crate::mmio::r32(base + 0x14) & 1 << 5 != 0
}
#[cfg(feature = "m5")]
#[inline]
unsafe fn send(base: usize, byte: u8) {
    crate::mmio::w32(base, byte as u32);
}

#[inline]
fn put_base(base: usize, byte: u8) {
    unsafe {
        // Bounded spin: a dead UART reads FR as 0xFFFFFFFF forever — drop the
        // byte rather than hang the kernel.
        let mut spins = 0u32;
        while !room(base) {
            spins += 1;
            if spins > 100_000 {
                return;
            }
        }
        send(base, byte);
    }
}

impl Pl011 {
    #[inline]
    fn put(&self, byte: u8) {
        // Single console owner: the RP1 header UART only. (The uart10 mirror
        // was removed — SoC-side accesses outside the boot path are exactly
        // the kind of surprise the bring-up saga taught us to avoid.)
        put_base(UART0_BASE, byte);
    }

    /// CM5: NO-OP by design. The boot stub (boot_cm5.s) is the single owner
    /// of console bring-up — clk_uart from xosc, pinmux, PL011 115200 — with
    /// the barrier/read-back discipline the bring-up proved necessary
    /// (posted-PCIe-write races killed the console when programmed twice).
    /// Rust must never reprogram a working console.
    #[cfg(feature = "cm5")]
    pub fn init(&self) {}

    #[cfg(not(feature = "cm5"))]
    #[inline]
    pub fn init(&self) {}
}

impl hal::Console for Pl011 {
    fn putc(&self, byte: u8) {
        if defer::pending() != 0 {
            defer::flush(); // a direct byte stays in order behind deferred text
        }
        self.put(byte);
    }
}

// `core::fmt::Write` gives us `write!`/`writeln!` for formatted diagnostics.
impl fmt::Write for Pl011 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // Deferred (see `defer`): the text goes to the ring and the caller does not wait for the wire.
        if defer::take(s) {
            return Ok(());
        }
        for b in s.bytes() {
            if b == b'\n' {
                self.put(b'\r');
            }
            self.put(b);
        }
        Ok(())
    }
}

/// Deferred console output (ADR 0067 efficiency, multicore plan M2: core 0's longest stall).
///
/// The console is a 115200 baud UART: 11.5 bytes per millisecond. The AP loop's status block is about 5 KB every 5 s,
/// and written synchronously it held core 0 for about 450 ms each time (`loop max` in `[P11-AP3 prof]`): no packet
/// moved meanwhile. After [`begin`] the text goes into a ring instead, and the loop empties the ring with [`drain`],
/// which never waits: it writes only while the UART's FIFO has room. The AP loop calls [`begin`] once, before its first
/// round: a single line printed directly waits for everything that is in the ring (up to 539 ms after a status block,
/// metal 2027-01-01), so every line has to go the same way.
///
/// Order is kept and nothing is dropped: a full ring is written out on the spot, waiting for the wire. The paths that
/// end in a reset (panic, fatal exception, self-heal, every planned restart) call [`end`] and [`flush`] first. Only a
/// hang that the watchdog ends loses what the ring still held, about the last half second of text at most.
///
/// Core 0 only. Every ring access runs with IRQs masked, so a print from an interrupt handler cannot tear it.
pub mod defer {
    use super::{put_base, room, send, UART0_BASE};

    const N: usize = 16 * 1024;
    static mut RING: [u8; N] = [0; N];
    /// Bytes written into / taken out of the ring since boot (free-running; `head - tail` is what it holds).
    static mut HEAD: usize = 0;
    static mut TAIL: usize = 0;
    static mut ON: bool = false;
    /// Bytes that went through the ring, and the times a full ring had to be written out on the spot.
    static mut DEFERRED: u64 = 0;
    static mut FULL: u32 = 0;

    #[inline]
    fn masked<R>(f: impl FnOnce() -> R) -> R {
        let daif: u64;
        // SAFETY: saves PSTATE.DAIF, masks IRQs for the few instructions of `f`, restores it.
        unsafe {
            core::arch::asm!("mrs {}, daif", "msr daifset, #2", out(reg) daif, options(nomem, nostack));
        }
        let r = f();
        unsafe { core::arch::asm!("msr daif, {}", in(reg) daif, options(nomem, nostack)) };
        r
    }

    /// Console writes go to the ring from here on.
    pub fn begin() {
        masked(|| unsafe { ON = true });
    }

    /// Console writes are direct again (each first writes out what the ring still holds).
    pub fn end() {
        masked(|| unsafe { ON = false });
    }

    /// Bytes waiting in the ring.
    pub fn pending() -> usize {
        masked(|| unsafe { HEAD.wrapping_sub(TAIL) })
    }

    /// (bytes deferred since boot, times the ring was full).
    pub fn stats() -> (u64, u32) {
        masked(|| unsafe { (DEFERRED, FULL) })
    }

    /// Write out up to `max` waiting bytes, only while the UART takes them at once. Never waits. Returns the count.
    pub fn drain(max: usize) -> usize {
        masked(|| {
            let mut n = 0;
            // SAFETY: core 0, IRQs masked; the UART is the console's (mapped device memory).
            unsafe {
                while n < max && HEAD != TAIL && room(UART0_BASE) {
                    send(UART0_BASE, RING[TAIL % N]);
                    TAIL = TAIL.wrapping_add(1);
                    n += 1;
                }
            }
            n
        })
    }

    /// Write out everything waiting, waiting for the wire (bounded per byte, as every direct write is).
    pub fn flush() {
        loop {
            let b = masked(|| unsafe {
                if HEAD == TAIL {
                    return None;
                }
                let b = RING[TAIL % N];
                TAIL = TAIL.wrapping_add(1);
                Some(b)
            });
            match b {
                Some(b) => put_base(UART0_BASE, b),
                None => return,
            }
        }
    }

    /// The writer's hook: true when `s` was taken into the ring. When not deferring, what the ring holds is written
    /// out first so the caller's direct write stays in order.
    pub(super) fn take(s: &str) -> bool {
        if !masked(|| unsafe { ON }) {
            if pending() != 0 {
                flush();
            }
            return false;
        }
        for b in s.bytes() {
            let n = if b == b'\n' { 2 } else { 1 };
            if pending() + n > N {
                masked(|| unsafe { FULL += 1 });
                flush();
            }
            masked(|| unsafe {
                if b == b'\n' {
                    RING[HEAD % N] = b'\r';
                    HEAD = HEAD.wrapping_add(1);
                }
                RING[HEAD % N] = b;
                HEAD = HEAD.wrapping_add(1);
                DEFERRED += n as u64;
            });
        }
        true
    }
}
