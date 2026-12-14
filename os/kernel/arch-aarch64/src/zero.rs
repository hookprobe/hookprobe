// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0067 E5 — frame zeroing with `DC ZVA` (zero a whole cache-line-sized block per instruction; the block size
//! comes from `DCZID_EL0`), the word loop as the fallback. Every 4 KiB frame the allocators hand out (page tables,
//! EL0 server code and data, JIT frames) is zeroed here: 64 instructions per frame on a 64-byte block instead of 512
//! stores.
//!
//! `DC ZVA` is used only when it is safe: DCZID_EL0.DZP = 0 (not prohibited), the EL1 MMU is on (with it off every
//! data access is Device memory and `DC ZVA` takes an alignment fault), and the range is block aligned. The frames
//! zeroed here are Normal memory in every map that reaches them (identity RAM, Normal-WB on CM5 and QEMU).
//! Architecturally `DC ZVA` behaves as a store for ordering; a `dsb ish` after the run makes the zeroes visible to
//! the table walker and the other cores before the frame is used, as the word loops' callers did.

/// The `DC ZVA` block in bytes, or 0 when `DC ZVA` must not be used now.
#[inline]
pub fn zva_block() -> usize {
    let dczid: u64;
    let sctlr: u64;
    unsafe {
        core::arch::asm!("mrs {}, dczid_el0", out(reg) dczid, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack, preserves_flags));
    }
    if dczid & 0x10 != 0 || sctlr & 1 == 0 {
        return 0;
    }
    4usize << (dczid & 0xf)
}

/// Zero `[pa, pa + bytes)` (identity-mapped Normal memory; `bytes` a multiple of 8). Returns the loop iterations
/// it took (the E5 work counter): `bytes / block` on the `DC ZVA` path, `bytes / 8` on the word loop.
pub fn zero(pa: usize, bytes: usize) -> usize {
    let b = zva_block();
    let n = if (16..=2048).contains(&b) && pa.is_multiple_of(b) && bytes.is_multiple_of(b) {
        let mut a = pa;
        let end = pa + bytes;
        while a < end {
            unsafe { core::arch::asm!("dc zva, {}", in(reg) a, options(nostack, preserves_flags)) };
            a += b;
        }
        bytes / b
    } else {
        let p = pa as *mut u64;
        for i in 0..bytes / 8 {
            unsafe { core::ptr::write_volatile(p.add(i), 0) };
        }
        bytes / 8
    };
    unsafe { core::arch::asm!("dsb ish", options(nostack, preserves_flags)) };
    n
}

/// `[P-zero-zva]` (QEMU): a frame in the middle of three dirtied frames is zeroed and its neighbours are untouched,
/// the unaligned case takes the word loop, and the work counter for one 4 KiB frame is emitted.
pub fn selftest() -> bool {
    #[repr(C, align(4096))]
    struct Three([u8; 3 * 4096]);
    static mut BUF: Three = Three([0; 3 * 4096]);
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(BUF) };
    let base = buf.0.as_mut_ptr() as usize;
    let fill = |v: u8| {
        for i in 0..3 * 4096 {
            unsafe { core::ptr::write_volatile((base + i) as *mut u8, v) };
        }
    };
    let read = |i: usize| unsafe { core::ptr::read_volatile((base + i) as *const u8) };

    fill(0xAA);
    let block = zva_block();
    let iters = zero(base + 4096, 4096);
    let mid_zero = (4096..8192).all(|i| read(i) == 0);
    let guards = (0..4096).all(|i| read(i) == 0xAA) && (8192..3 * 4096).all(|i| read(i) == 0xAA);

    // Unaligned to the block (8 bytes in, 8 bytes short): the word loop, exact bounds.
    fill(0x55);
    let iters_u = zero(base + 4096 + 8, 4096 - 16);
    let un_ok = (4096 + 8..8192 - 8).all(|i| read(i) == 0)
        && read(4096 + 7) == 0x55
        && read(8192 - 8) == 0x55
        && iters_u == (4096 - 16) / 8;

    let zva_used = block != 0 && iters == 4096 / block;
    crate::perfctr::emit("frame_zero_iters_per_4k", iters as u64);
    let pass = mid_zero && guards && un_ok && zva_used;
    crate::_print(format_args!(
        " [P-zero-zva] {} — ADR 0067 E5: DC ZVA block={} B (DCZID_EL0), one 4 KiB frame zeroed in {} iterations (word loop: 512); frame zero={} neighbours untouched={} unaligned range took the word loop with exact bounds={}\n",
        if pass { "PASS" } else { "FAIL" }, block, iters, mid_zero, guards, un_ok));
    pass
}
