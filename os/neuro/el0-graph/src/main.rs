// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! el0-graph: the evidence graph server (ADR 0089 D4) as an EL0 excursion server.
//!
//! Each excursion runs one command from the shared IO region and exits. Everything the server does is
//! `neuro_core::graphsrv` (safe code, tested on the host against the Python reference); this file is only
//! the shell: where the IO region is, and how to exit. The table of Amendment A2 (920,192 bytes) lives in
//! this server's `.bss` and persists across excursions.
//!
//! The server observes and remembers. It never decides enforcement (ADR 0023, C9) and holds no network,
//! storage or policy capability. Nothing in the reflex or the supervisor depends on it: a fault resets it
//! from its signed ELF and the graph is empty until traffic fills it again.
//!
//! With the feature `server` it is the graph of a server on the internet (Amendment A8, `neuro_core::srvgraph`, 24 KiB at
//! most) in the same window, under a magic of its own.
//!
//! The bases and the window are PROPOSED (`graphsrv`); HomePods assigns them.
#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};
use neuro_core::graphsrv::*;
#[cfg(not(feature = "server"))]
use neuro_core::graphtab::A2;
#[cfg(feature = "server")]
use neuro_core::srvgraph::{self, ServerGraph};

#[cfg(not(feature = "cm5"))]
const BASE: usize = 0xB600_0000;
#[cfg(feature = "cm5")]
const BASE: usize = 0x1_4080_0000;
const IO: usize = BASE + IO_OFF;
const SYS_EXIT_USER: u64 = 6;

#[cfg(not(feature = "server"))]
type Graph = Server<40960, 16384>;
#[cfg(feature = "server")]
type Graph = ServerGraph;
#[cfg(not(feature = "server"))]
const WHO: (u32, u16) = (MAGIC, ABI_MAJOR);
#[cfg(feature = "server")]
const WHO: (u32, u16) = (srvgraph::MAGIC, srvgraph::ABI_MAJOR);
const _: () = assert!(core::mem::size_of::<Graph>() + 0x8000 <= IMAGE_MAX);

struct State(UnsafeCell<Graph>);
// SAFETY: one excursion at a time, single-threaded server.
unsafe impl Sync for State {}
// All-zero bytes: `.bss`, nothing in the ELF the kernel embeds. `Server::run` initialises it on first use.
static STATE: State = State(UnsafeCell::new(Graph::zeroed()));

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
    if rd32(H_MAGIC) != WHO.0 {
        exit(ST_BAD_CMD, 0);
    }
    if rd32(H_ABI) >> 16 != WHO.1 as u32 {
        exit(ST_BAD_VERSION, 0);
    }
    let cmd = rd32(H_CMD);
    if cmd == CMD_SELFTEST_FAULT {
        panic!("requested fault");
    }
    let n = (rd32(H_IN_LEN) as usize).min(IN_MAX);
    // SAFETY: IN and OUT are disjoint parts of the IO region the kernel maps for this server, and nothing
    // else runs during an excursion. STATE is only touched here.
    let (inb, out, g) = unsafe {
        (
            core::slice::from_raw_parts((IO + IN_OFF) as *const u8, n),
            core::slice::from_raw_parts_mut((IO + OUT_OFF) as *mut u8, OUT_MAX),
            &mut *STATE.0.get(),
        )
    };
    #[cfg(not(feature = "server"))]
    let (status, len) = g.run(A2, cmd, inb, out);
    #[cfg(feature = "server")]
    let (status, len) = g.run(cmd, inb, out);
    exit(status, len)
}
