// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Reads one form of a public website, isolated: the body of the form goes in, and what it says comes out (`inbox::Said`). It has no other
//! memory, no network and no system call but the end of its call. It is started for one form and ends after it, so nobody who takes it over
//! sees the message of somebody else.
//!
//! Everything it decides is in `inbox`, which is safe code with its own tests. The kernel checks what it says again (`Said::take`). Here is
//! only the way in and out.
#![no_std]
#![no_main]

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::{addr_of_mut, null_mut, read_volatile, write_volatile};
use hal::appabi::*;
use inbox::{Said, FORM, MOST};

#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;
const IO: usize = BASE + IO_AT;

/// The pages of exchange memory that the kernel must give.
const PAGES: usize = 13;
const _: () = match Io::new(PAGES) {
    Some(io) => assert!(io.in_max() >= FORM && io.out_max() > MOST),
    None => panic!(),
};

/// Memory that is only taken and never given back: there is one form, and then everything is gone. Twenty times the longest form.
struct Once;
const HEAP: usize = 512 * 1024;
static mut ROOM: [u8; HEAP] = [0; HEAP];
static mut TAKEN: usize = 0;

// SAFETY: there is one thread. Each piece lies behind the one before, aligned and inside ROOM, or is null.
unsafe impl GlobalAlloc for Once {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let room = addr_of_mut!(ROOM) as usize;
        let taken = unsafe { addr_of_mut!(TAKEN).read() };
        let at = (room + taken).next_multiple_of(l.align()) - room;
        match at.checked_add(l.size()).filter(|end| *end <= HEAP) {
            Some(end) => {
                unsafe { addr_of_mut!(TAKEN).write(end) };
                (room + at) as *mut u8
            }
            None => null_mut(),
        }
    }
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}
#[global_allocator]
static MEMORY: Once = Once;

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
    leave() // without a word: the kernel takes that as a failure
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(io) = Io::new(r32(H_SIZE) / 4096).filter(|io| r32(0) == MAGIC as usize && io.pages() >= PAGES) else { leave() };
    match r32(H_CMD) as u32 {
        CMD_START => end(ST_OK, 0),
        CMD_PAGE => {
            // SAFETY: input and output are the two halves of the exchange memory, which do not meet, and nothing writes to them during a call.
            let (input, out) = unsafe {
                (
                    core::slice::from_raw_parts((IO + HEAD) as *const u8, r32(H_IN).min(io.in_max())),
                    core::slice::from_raw_parts_mut((IO + io.out_at()) as *mut u8, io.out_max()),
                )
            };
            let said = Said::read(input).write();
            let Some(out) = out.get_mut(..said.len()) else { leave() };
            out.copy_from_slice(&said);
            end(ST_OK, said.len())
        }
        _ => end(ST_BAD_INPUT, 0),
    }
}
