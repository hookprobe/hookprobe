// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The test program of the host for installed programs (ADR 0095). The first byte of a request says what to do; most of it
//! is what a broken or hostile program would do. The answers show the kernel's side of `hal::appabi` at work.
#![no_std]
#![no_main]

use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use hal::appabi::*;

#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;
const IO: usize = BASE + IO_AT;

/// In .bss: a restart must forget them.
static mut COUNT: u32 = 0;
static mut KEPT: [u8; 8] = [0; 8];
/// In .data: a restart must bring back this value.
static mut FIRST: u32 = 0x5157_0001;
/// The answer in pieces that is under way: how many are left, and which one comes next.
static mut LEFT: u32 = 0;
static mut NEXT: u32 = 0;

fn r32(at: usize) -> u32 {
    unsafe { read_volatile((IO + at) as *const u32) }
}
fn w32(at: usize, v: u32) {
    unsafe { write_volatile((IO + at) as *mut u32, v) }
}
fn call(n: u64) {
    unsafe { core::arch::asm!("svc #0", in("x8") n, inout("x0") 1u64 => _, in("x1") 1u64) }
}
fn leave() -> ! {
    unsafe { core::arch::asm!("svc #0", in("x8") 6u64, options(noreturn)) }
}
fn end(status: u32, out: u32) -> ! {
    w32(H_STATUS, status);
    w32(H_OUT, out);
    leave()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // no word about it: the kernel sees ST_NONE
    leave()
}

/// One piece of an answer: a whole second half, filled with the number of the piece.
fn piece(io: Io) -> ! {
    unsafe {
        let n = NEXT;
        NEXT = n.wrapping_add(1);
        core::slice::from_raw_parts_mut((IO + io.out_at()) as *mut u8, io.out_max()).fill(n as u8);
        if LEFT != u32::MAX {
            LEFT -= 1;
        }
        end(if LEFT == 0 { ST_OK } else { ST_MORE }, io.out_max() as u32)
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(io) = Io::new(r32(H_SIZE) as usize / 4096).filter(|_| r32(0) == MAGIC) else { leave() };
    let input = unsafe { core::slice::from_raw_parts((IO + HEAD) as *const u8, (r32(H_IN) as usize).min(io.in_max())) };
    let out = |b: &[u8]| -> ! {
        unsafe { core::slice::from_raw_parts_mut((IO + io.out_at()) as *mut u8, b.len()) }.copy_from_slice(b);
        end(ST_OK, b.len() as u32)
    };
    match r32(H_CMD) {
        CMD_START => end(ST_OK, 0),
        CMD_MORE => piece(io),
        CMD_PAGE => {}
        _ => end(ST_BAD_INPUT, 0),
    }
    let Some((&what, rest)) = input.split_first() else { end(ST_BAD_INPUT, 0) };
    let mut eight = [0u8; 8];
    if rest.len() >= 8 {
        eight.copy_from_slice(&rest[..8]);
    }
    let n = u64::from_le_bytes(eight);
    unsafe {
        match what {
            // the honest ones
            b'E' => out(rest),
            b'C' => {
                *addr_of_mut!(COUNT) += 1;
                *addr_of_mut!(FIRST) += 1;
                let (a, b) = (COUNT.to_le_bytes(), FIRST.to_le_bytes());
                out(&[a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]])
            }
            b'S' => {
                KEPT = eight;
                out(&[])
            }
            b'G' => {
                let k = KEPT;
                out(&k)
            }
            b'F' => {
                let len = r32(H_FRONT) as usize;
                let sum = (0..len).fold(0u32, |s, i| s.wrapping_mul(31).wrapping_add(read_volatile((BASE + FRONT_AT + i) as *const u8) as u32));
                let (a, b) = ((len as u32).to_le_bytes(), sum.to_le_bytes());
                out(&[a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]])
            }
            b'P' => {
                (LEFT, NEXT) = (n as u32, 0);
                piece(io)
            }
            // the others
            b'r' => out(&[read_volatile(n as usize as *const u8)]),
            b'w' => {
                write_volatile(n as usize as *mut u8, 1);
                out(&[])
            }
            b'x' => {
                core::arch::asm!("br {}", in(reg) n, options(noreturn))
            }
            b'v' => {
                call(n);
                out(&[])
            }
            b'h' => loop {
                core::hint::spin_loop()
            },
            b'l' => end(ST_OK, n as u32),
            b's' => end(n as u32, 0),
            b'p' => panic!(),
            _ => end(ST_BAD_INPUT, 0),
        }
    }
}
