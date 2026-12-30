// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A public website's page server, isolated: it sees requests and the front of the package, writes the head of an answer and
//! says which bytes of the package follow. It has no other memory, no network and no system call but the end of its call.
//!
//! Everything it decides is in `heqk_site`, which is safe code with its own tests. Here is only the way in and out.
#![no_std]
#![no_main]

use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use hal::appabi::*;
use heqk_site::exchange::{Server, ANSWER_MAX, REQUEST_MAX};

#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;
const IO: usize = BASE + IO_AT;

/// The pages of exchange memory that the package must ask for.
const PAGES: usize = 5;
const _: () = match Io::new(PAGES) {
    Some(io) => assert!(io.in_max() >= REQUEST_MAX && io.out_max() >= ANSWER_MAX),
    None => panic!(),
};

/// Kept from one call to the next. A restart clears it, and the kernel then sends `CMD_START` first.
static mut SERVER: Server<'static> = Server::new();

fn r32(at: usize) -> usize {
    // SAFETY: the kernel maps the exchange memory at IO before every call, and `at` is one of the first eight numbers.
    unsafe { read_volatile((IO + at) as *const u32) as usize }
}
fn w32(at: usize, v: u32) {
    // SAFETY: as in `r32`.
    unsafe { write_volatile((IO + at) as *mut u32, v) }
}
fn leave() -> ! {
    // SAFETY: system call 6 ends the call and does not come back.
    unsafe { core::arch::asm!("svc #0", in("x8") 6u64, options(noreturn)) }
}
fn end(status: u32, out: usize) -> ! {
    w32(H_OUT, out as u32);
    w32(H_STATUS, status);
    leave()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    leave() // without a word: the kernel takes that as a failure and starts the program again
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(io) = Io::new(r32(H_SIZE) / 4096).filter(|io| r32(0) == MAGIC as usize && io.pages() >= PAGES) else { leave() };
    // SAFETY: there is one thread, and each call begins here, so this is the only reference to it.
    let server = unsafe { &mut *addr_of_mut!(SERVER) };
    match r32(H_CMD) as u32 {
        CMD_START => {
            // SAFETY: the kernel maps so many bytes there, read-only, as long as the program lives.
            let front = unsafe { core::slice::from_raw_parts((BASE + FRONT_AT) as *const u8, r32(H_FRONT).min(FRONT_MAX)) };
            if server.start(front) { end(ST_OK, 0) } else { leave() }
        }
        CMD_PAGE => {
            // SAFETY: input and output are the two halves of the exchange memory, which do not meet, and nothing writes to them during a call.
            let (input, out) = unsafe {
                (
                    core::slice::from_raw_parts((IO + HEAD) as *const u8, r32(H_IN).min(io.in_max())),
                    core::slice::from_raw_parts_mut((IO + io.out_at()) as *mut u8, io.out_max()),
                )
            };
            match server.page(input, out) {
                Some(n) => end(ST_OK, n),
                None => leave(),
            }
        }
        _ => end(ST_BAD_INPUT, 0),
    }
}
