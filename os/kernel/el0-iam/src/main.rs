// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! el0-iam: the isolated sign-in server (ADR 0092 D1). One command an excursion, from the shared IO region.
//!
//! Everything it does is `heqk_idsrv` (safe code, tested on the host); this file is where the IO region is and how to
//! exit. The state of one customer lies in this server's `.bss` and stays from call to call. The kernel keeps a copy of
//! those pages after every call that ended well and puts it back after a crash, so a crash gives nobody fresh tries.
#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};
use hal::iamabi::*;
use heqk_idsrv::Srv;

#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;
#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
const IO: usize = BASE + IO_OFF;
const SYS_EXIT_USER: u64 = 6;

const _: () = assert!(core::mem::size_of::<Srv>() + 0x4_0000 <= IMAGE_MAX);

struct State(UnsafeCell<Srv>);
// SAFETY: one excursion at a time, single-threaded server.
unsafe impl Sync for State {}
static STATE: State = State(UnsafeCell::new(Srv::new()));

fn rd32(off: usize) -> u32 {
    unsafe { read_volatile((IO + off) as *const u32) }
}
fn wr32(off: usize, v: u32) {
    unsafe { write_volatile((IO + off) as *mut u32, v) }
}
fn exit(status: u32, out_len: usize) -> ! {
    wr32(H_STATUS, status);
    wr32(H_OUT_LEN, out_len as u32);
    unsafe { core::arch::asm!("svc #0", in("x8") SYS_EXIT_USER, options(noreturn)) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(ST_PANIC, 0)
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    if rd32(H_MAGIC) != MAGIC || rd32(H_ABI) != ABI {
        exit(ST_BAD_CMD, 0);
    }
    let n = (rd32(H_IN_LEN) as usize).min(IN_MAX);
    // SAFETY: IN and OUT are disjoint parts of the IO region the kernel maps for this server, and nothing else runs
    // during an excursion. STATE is only touched here.
    let (input, out, srv) = unsafe {
        (
            core::slice::from_raw_parts((IO + IN_OFF) as *const u8, n),
            core::slice::from_raw_parts_mut((IO + OUT_OFF) as *mut u8, OUT_MAX),
            &mut *STATE.0.get(),
        )
    };
    let cmd = rd32(H_CMD);
    if cmd == CMD_SELFTEST_FAULT {
        srv.wreck();
        panic!("requested fault");
    }
    let (status, len) = srv.run(cmd, input, out);
    exit(status, len)
}
