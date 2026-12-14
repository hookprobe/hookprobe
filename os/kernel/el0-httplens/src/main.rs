// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The bench EL0 HTTP lens server (kernel feature `httplens`, never shipped). Each bounded excursion analyses ONE
//! request payload from the shared IO region (`hal::httplensabi`) with Neuro's web rules v5 (`hal::httplens`) and
//! exits back to the kernel with `SYS_EXIT_USER`. Every byte it reads came from a client or a server on the network:
//! a parser or regex bug costs this server (the kernel resets it and counts the request as unanalysed), never the
//! kernel. The compiled patterns stay in .bss between calls (a reset restores the signed image and they are compiled
//! again on the next call); no request state survives a call. Allocation-free.
#![no_std]
#![no_main]

use core::ptr::{read_volatile, write_volatile};
use hal::httplens::{Lens, Scratch};
use hal::httplensabi::*;

#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;
#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
const IO: usize = BASE + IO_OFF;
const SYS_EXIT_USER: u64 = 6;

fn rd32(off: usize) -> u32 {
    unsafe { read_volatile((IO + off) as *const u32) }
}
fn wr32(off: usize, v: u32) {
    unsafe { write_volatile((IO + off) as *mut u32, v) }
}
fn io(off: usize, len: usize) -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut((IO + off) as *mut u8, len) }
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

/// The compiled v5 patterns, valid when `READY` (set on the first call; a reset clears .bss and both with it).
/// `MaybeUninit`, not `Option`: an `Option<Lens>` initialiser put ~50 KiB into .data (file bytes in every image).
static mut LENS: core::mem::MaybeUninit<Lens> = core::mem::MaybeUninit::uninit();
static mut READY: u8 = 0; // 0 = not tried, 1 = compiled, 2 = refused
static mut SC: Scratch = Scratch::new();

#[no_mangle]
pub extern "C" fn _start() -> ! {
    if rd32(H_MAGIC) != MAGIC {
        exit(ST_BAD_CMD, 0);
    }
    let n = (rd32(H_IN_LEN) as usize).min(IN_MAX);
    let mut msg = [0u8; IN_MAX];
    msg[..n].copy_from_slice(&io(IN_OFF, n)[..]);
    let pl = &msg[..n];
    let out = io(OUT_OFF, OUT_MAX);
    match rd32(H_CMD) {
        CMD_NOP_COPY => {
            out[..n].copy_from_slice(pl);
            exit(ST_OK, n)
        }
        CMD_REQUEST => {
            #[allow(static_mut_refs)]
            let (lens, sc) = unsafe {
                if READY == 0 {
                    READY = match Lens::new() {
                        Ok(l) => {
                            LENS.write(l);
                            1
                        }
                        Err(_) => 2,
                    };
                }
                if READY != 1 {
                    exit(ST_NONE, 0);
                }
                (LENS.assume_init_ref(), &mut SC)
            };
            if !hal::httplens::is_request(pl) {
                exit(ST_NONE, 0);
            }
            let r = analyse(lens, pl, sc);
            let mut rec = [0u8; REC_LEN];
            encode(&r, &mut rec);
            out[..REC_LEN].copy_from_slice(&rec);
            exit(ST_OK, REC_LEN)
        }
        _ => exit(ST_BAD_CMD, 0),
    }
}
