// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Minimal ARM semihosting — lets bare-metal code terminate QEMU (test harness
//! + the P0 self-test). Requires QEMU's `-semihosting` flag. Not shipped on real
//!   hardware; a debug-build convenience only.

const SYS_EXIT: u64 = 0x18;
const ADP_STOPPED_APPLICATION_EXIT: u64 = 0x2_0026;

/// Terminate the guest, surfacing `code`.
///
/// Cloud tier (feature `smccc`): semihosting (`hlt #0xf000`) is an UNDEFINED instruction on
/// a real VM — the first exit or fault would re-fault in the fault handler. Instead print the
/// code (the QEMU-model harness reads it: tools/oci-a1/boot-heqk.sh) and use PSCI:
/// success -> SYSTEM_OFF, failure -> SYSTEM_RESET (fail closed into a visible reboot loop,
/// like the CM5 fault path; the QEMU model runs with -no-reboot so a reset ends the run).
#[cfg(feature = "smccc")]
pub fn exit(code: u32) -> ! {
    crate::_print(format_args!("\n[heqk-exit] code={}\n", code));
    if code == 0 {
        crate::smccc::system_off()
    } else {
        crate::smccc::system_reset()
    }
}

/// NanoPi M5: nobody takes a semihosting call there. Say the code and reset through the firmware.
#[cfg(feature = "m5")]
pub fn exit(code: u32) -> ! {
    crate::_print(format_args!("\n[heqk-exit] code={}\n", code));
    // SAFETY: PSCI SYSTEM_RESET; if it is refused, wait for good.
    unsafe {
        core::arch::asm!("msr daifset, #0xf", "smc #0", "1: wfe", "b 1b", in("x0") 0x8400_0009u64, options(noreturn, nostack));
    }
}

/// Terminate the QEMU `virt` guest, surfacing `code` as the process exit status.
#[cfg(not(any(feature = "smccc", feature = "m5")))]
pub fn exit(code: u32) -> ! {
    // A64 semihosting call: op in x0, parameter block pointer in x1.
    let block = [ADP_STOPPED_APPLICATION_EXIT, code as u64];
    unsafe {
        core::arch::asm!(
            "hlt #0xf000",
            in("x0") SYS_EXIT,
            in("x1") block.as_ptr(),
            options(noreturn, nostack),
        );
    }
}

/// QEMU only: true if the host started this boot with exactly `want` as its semihosting argument
/// (`-semihosting-config enable=on,arg=...`). Used by a gate for a boot that must end in a crash.
#[cfg(not(any(feature = "smccc", feature = "cm5")))]
pub fn asked(want: &[u8]) -> bool {
    if cfg!(feature = "m5") {
        return false; // no debugger there: the instruction would be an illegal one
    }
    let mut b = [0u8; 64];
    let block = [b.as_mut_ptr() as u64, b.len() as u64];
    let r: i64;
    unsafe { core::arch::asm!("hlt #0xf000", inout("x0") 0x15i64 => r, in("x1") block.as_ptr(), options(nostack)) }; // SYS_GET_CMDLINE
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    r == 0 && b[..n] == *want
}

/// Host file reads for QEMU bench replays (feature `httplens-replay`; never on hardware, where `hlt #0xf000` is
/// undefined). Paths are relative to QEMU's working directory.
#[cfg(not(feature = "smccc"))]
pub mod file {
    const SYS_OPEN: u64 = 0x01;
    const SYS_CLOSE: u64 = 0x02;
    const SYS_READ: u64 = 0x06;

    fn call(op: u64, block: &[u64]) -> i64 {
        let r: i64;
        unsafe {
            core::arch::asm!("hlt #0xf000", inout("x0") op as i64 => r, in("x1") block.as_ptr(), options(nostack));
        }
        r
    }

    /// Open `path` for binary reading; the handle, or None.
    pub fn open(path: &[u8]) -> Option<u64> {
        let mut z = [0u8; 256];
        if path.len() >= z.len() {
            return None;
        }
        z[..path.len()].copy_from_slice(path);
        let h = call(SYS_OPEN, &[z.as_ptr() as u64, 1 /* "rb" */, path.len() as u64]);
        (h >= 0).then_some(h as u64)
    }

    /// Read up to `buf.len()` bytes; how many were read (0 = end of file), or None on an error.
    pub fn read(h: u64, buf: &mut [u8]) -> Option<usize> {
        let left = call(SYS_READ, &[h, buf.as_mut_ptr() as u64, buf.len() as u64]);
        (0..=buf.len() as i64).contains(&left).then(|| buf.len() - left as usize)
    }

    pub fn close(h: u64) {
        let _ = call(SYS_CLOSE, &[h]);
    }
}
