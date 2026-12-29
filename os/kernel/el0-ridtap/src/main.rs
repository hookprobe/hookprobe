// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The bench Remote ID reader (kernel feature `ridtap`, never shipped; backlog R0-1 and R0-3). Each bounded excursion
//! reads ONE event of a Bluetooth or Wi-Fi scan from the shared IO page (`hal::ridtap`) with `rid_ingest::Ingest` and
//! exits back to the kernel with `SYS_EXIT_USER`. Every byte it reads came from a radio: a parser bug costs this server
//! (the kernel resets it and counts the event as unread), never the kernel.
//!
//! The merged tracks (addresses, serial numbers, positions) stay in this server's .bss, expire there, and are gone at
//! a reset. What goes back is `hal::ridtap::Rec`: counts. Allocation-free.
#![no_std]
#![no_main]

use core::ptr::{read_volatile, write_volatile};
use hal::ridtap::*;
use rid_ingest::{escan, replay, Ingest, Track};

#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;
#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
const IO: usize = BASE + IO_OFF;
const SYS_EXIT_USER: u64 = 6;

/// How long a transmitter is remembered after its last frame.
const TTL_US: u64 = 30_000_000;
/// How far off a receive time may be: the drivers are polled, and a scan result comes after the beacon it is from.
/// Not measured; chosen wide.
const TIME_UNCERTAINTY_US: u32 = 1_000_000;
const SENSOR_ID: u32 = 1;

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

/// Valid when `READY` (set on the first call; a reset clears .bss and both with it).
static mut INGEST: core::mem::MaybeUninit<Ingest<TRACKS>> = core::mem::MaybeUninit::uninit();
static mut READY: bool = false;

fn ingest() -> &'static mut Ingest<TRACKS> {
    // SAFETY: one thread, one call at a time; `_start` takes this once per excursion.
    unsafe {
        let p = &mut *core::ptr::addr_of_mut!(INGEST);
        if !READY {
            p.write(Ingest::new(SENSOR_ID, TIME_UNCERTAINTY_US, TTL_US));
            READY = true;
        }
        p.assume_init_mut()
    }
}

fn carried(result: &[u8]) -> Carried {
    let Some(bss) = escan::bss_from_escan_result(result) else { return Carried::Refused };
    if rid_ingest::remote_id_from_bss(&bss).is_some() {
        return Carried::RemoteId;
    }
    elements(bss.ies)
}

fn read(ing: &mut Ingest<TRACKS>, source: Source, event: &[u8], t_us: u64, sink: impl FnMut(&Track)) -> usize {
    match source {
        Source::Hci => ing.on_hci_event(event, t_us, sink),
        Source::Escan => ing.on_escan_result(event, t_us, sink),
        Source::NanFrame => ing.on_nan_action_frame(event, t_us, sink),
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    if rd32(H_MAGIC) != MAGIC {
        exit(ST_BAD_CMD, 0);
    }
    let cmd = rd32(H_CMD);
    match cmd {
        CMD_EVENT | CMD_REPLAY => {}
        CMD_SPIN => loop {
            core::hint::spin_loop();
        },
        CMD_FAULT => {
            // this server's own code page, which it may not write
            unsafe { write_volatile(BASE as *mut u32, 0) };
            exit(ST_OK, 0)
        }
        _ => exit(ST_BAD_CMD, 0),
    }
    let Some(source) = Source::from_u32(rd32(H_SOURCE)) else { exit(ST_BAD_CMD, 0) };
    let n = (rd32(H_IN_LEN) as usize).min(EVENT_MAX);
    // SAFETY: the kernel does not run while this server does, so nothing writes the page under this slice.
    let event = unsafe { core::slice::from_raw_parts((IO + IN_OFF) as *const u8, n) };
    let t_us = rd32(H_TIME_LO) as u64 | (rd32(H_TIME_HI) as u64) << 32;

    let ing = ingest();
    ing.expire(t_us);
    let mut rec = Rec::default();
    let found = if cmd == CMD_REPLAY {
        let Some(step) = replay::STEPS.get(rd32(H_STEP) as usize) else { exit(ST_BAD_CMD, 0) };
        let (mut i, mut same) = (0usize, true);
        let found = read(ing, source, event, t_us, |t| {
            same &= step.expect.get(i).is_some_and(|e| replay::matches(t, e));
            i += 1;
        });
        rec.as_expected = same && i == step.expect.len() && found == i;
        found
    } else {
        read(ing, source, event, t_us, |_| {})
    };
    rec.frames = found.min(255) as u8;
    if source == Source::Escan {
        rec.carried = carried(event);
    }
    rec.tracked = ing.tracked() as u8;
    let e = ing.ext_stats();
    rec.ext = [e.joined, e.truncated, e.too_long, e.evicted, e.timed_out, e.forgotten];
    let b = rec.encode();
    for (i, v) in b.iter().enumerate() {
        unsafe { write_volatile((IO + OUT_OFF + i) as *mut u8, *v) };
    }
    exit(ST_OK, REC_LEN)
}
