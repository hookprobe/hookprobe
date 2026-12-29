// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The storage service exerciser (kernel bench feature `storsvc`, never shipped). It is NOT the storage service:
//! it is a small EL0 program that drives every part of the storage call ABI (`hal::storabi`) on command, so the
//! kernel's side (the event loop, the datagram path, the block path, the checks, the reset) can be proven before
//! the real service exists. Commands arrive as datagrams; the first payload byte selects one:
//!
//! - `E`: echo the payload.
//! - `N`: answer the number of calls and of starts this instance has seen (state lives across calls).
//! - `W` lba:u64 count:u8: write `count` patterned blocks, flush, read them back, compare; answer `W` + status.
//! - `R` lba:u64 count:u8: read; answer `R` + status + the first 8 bytes read.
//! - `X` + a raw 24-byte request: submit it unchanged (a forged or malformed request); answer `X` + status.
//! - `T` ms:u32: ask for a deadline; answer `TICK` when the kernel calls for it.
//! - `S` ip:4 port:u16: send `HI` to that address (which may never have written to the service).
//! - `P`: panic. `L`: never return (the call budget).
//!
//! One block job runs at a time (`BUSY` otherwise). Allocation-free; all state is in .bss.
//!
//! Step 2: the lower-case commands run the real storage engine (`hpsf`) under the same loop: see `engine.rs`.
#![no_std]
#![no_main]

mod engine;
mod hsp;
mod link;

use core::ptr::{read_volatile, write_volatile};
use hal::storabi::*;

#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;
#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
const IO: usize = BASE + IO_OFF;
const SYS_EXIT_USER: u64 = 6;

fn rd32(off: usize) -> u32 {
    unsafe { read_volatile((IO + off) as *const u32) }
}
fn rd64(off: usize) -> u64 {
    unsafe { read_volatile((IO + off) as *const u64) }
}
fn wr32(off: usize, v: u32) {
    unsafe { write_volatile((IO + off) as *mut u32, v) }
}
fn wr64(off: usize, v: u64) {
    unsafe { write_volatile((IO + off) as *mut u64, v) }
}
pub fn io(off: usize, len: usize) -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut((IO + off) as *mut u8, len) }
}
fn exit(status: u32) -> ! {
    wr32(H_STATUS, status);
    unsafe { core::arch::asm!("svc #0", in("x8") SYS_EXIT_USER, options(noreturn)) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(ST_PANIC)
}

#[derive(Clone, Copy, PartialEq)]
enum Job {
    Idle,
    Writing,
    Flushing,
    Verifying,
    Reading,
    Raw,
}

struct State {
    calls: u32,
    starts: u32,
    job: Job,
    /// Who asked for the running job (the answer goes back there).
    who: Dgram,
    lba: u64,
    count: u8,
    next_id: u32,
    waiting: u32,
    deadline: u64,
    tick_to: Dgram,
    /// K9: seeds received since the start, and the XOR fold of the last (a real service feeds its DRBG instead).
    seeds: u32,
    seed_fold: u64,
}
static mut ST: State = State { calls: 0, starts: 0, job: Job::Idle, who: Z, lba: 0, count: 0, next_id: 1, waiting: 0, deadline: NO_DEADLINE, tick_to: Z, seeds: 0, seed_fold: 0 };
pub const Z: Dgram = Dgram { addr: [0; 16], port: 0, len: 0, iface: 0, v6: false };

/// What one call returns.
pub struct Out {
    ntx: usize,
    nreq: usize,
}
impl Out {
    pub fn send(&mut self, to: &Dgram, payload: &[u8]) {
        if self.ntx == TX_SLOTS || payload.len() > PKT_MAX {
            return;
        }
        let d = Dgram { len: payload.len() as u16, ..*to };
        d.encode(io(TX_DESC + self.ntx * DGRAM_LEN, DGRAM_LEN));
        io(tx_slot(self.ntx), payload.len()).copy_from_slice(payload);
        self.ntx += 1;
    }
    /// A datagram slot is still free in this call.
    pub fn room(&self) -> bool {
        self.ntx < TX_SLOTS
    }
    pub fn submit(&mut self, r: &BlkReq) {
        if self.nreq < REQ_MAX {
            r.encode(io(REQ + self.nreq * REQ_LEN, REQ_LEN));
            self.nreq += 1;
        }
    }
}

/// The kernel's clock of this call (milliseconds).
pub fn now_ms() -> u64 {
    rd64(H_NOW_MS)
}

fn pattern(lba: u64, buf: &mut [u8]) {
    for (i, w) in buf.chunks_exact_mut(8).enumerate() {
        w.copy_from_slice(&(lba ^ (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
    }
}

fn reply_status(out: &mut Out, who: &Dgram, tag: u8, status: u32, extra: &[u8]) {
    let mut m = [0u8; 16];
    m[0] = tag;
    m[1..5].copy_from_slice(&status.to_le_bytes());
    let n = extra.len().min(8);
    m[5..5 + n].copy_from_slice(&extra[..n]);
    out.send(who, &m[..5 + n]);
}

pub fn le64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_le_bytes(a)
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    if rd32(H_MAGIC) != MAGIC || rd32(H_VERSION) != ABI_VERSION {
        exit(ST_BAD_ABI);
    }
    #[allow(static_mut_refs)]
    let st = unsafe { &mut ST };
    let (events, now) = (rd32(H_EVENTS), rd64(H_NOW_MS));
    if events & EV_START != 0 {
        st.starts += 1;
    }
    st.calls += 1;
    if events & EV_SEED != 0 {
        st.seeds += 1;
        st.seed_fold = (0..SEED_LEN / 8).fold(0u64, |a, k| a.rotate_left(7).wrapping_add(rd64(H_SEED + 8 * k)));
        hsp::seed(io(H_SEED, SEED_LEN));
    }
    let mut want = 0u32;
    let mut out = Out { ntx: 0, nreq: 0 };

    // ---- completions: advance the running job ----
    let ndone = (rd32(H_N_DONE) as usize).min(REQ_MAX);
    for i in 0..ndone {
        let (id, status) = done_decode(io(DONE + i * DONE_LEN, DONE_LEN));
        if id & engine::ID_BIT != 0 {
            engine::done(id, status);
            continue;
        }
        if st.job == Job::Idle || id != st.waiting {
            continue;
        }
        let (who, lba, count) = (st.who, st.lba, st.count);
        if status != BLK_OK && st.job != Job::Raw && st.job != Job::Reading {
            st.job = Job::Idle;
            reply_status(&mut out, &who, b'W', status, &[]);
            continue;
        }
        let id = st.next_id;
        st.next_id += 1;
        match st.job {
            Job::Writing => {
                out.submit(&BlkReq { id, op: OP_FLUSH, buf: 0, count: 0, lba: 0 });
                st.job = Job::Flushing;
                st.waiting = id;
            }
            Job::Flushing => {
                // read back into other buffers than the ones written from
                out.submit(&BlkReq { id, op: OP_READ, buf: 16, count: count as u16, lba });
                st.job = Job::Verifying;
                st.waiting = id;
            }
            Job::Verifying => {
                let mut want = [0u8; BLOCK];
                let mut same = true;
                for k in 0..count as usize {
                    pattern(lba + k as u64, &mut want);
                    same &= io(blk_buf(16 + k), BLOCK) == &want[..];
                }
                st.job = Job::Idle;
                reply_status(&mut out, &who, b'W', if same { BLK_OK } else { 0xBAD }, &[]);
            }
            Job::Reading => {
                st.job = Job::Idle;
                let mut first = [0u8; 8];
                first.copy_from_slice(&io(blk_buf(16), 8)[..]);
                reply_status(&mut out, &who, b'R', status, &first);
            }
            Job::Raw => {
                st.job = Job::Idle;
                reply_status(&mut out, &who, b'X', status, &[]);
            }
            Job::Idle => {}
        }
    }

    // ---- the deadline ----
    if st.deadline != NO_DEADLINE && now >= st.deadline {
        st.deadline = NO_DEADLINE;
        let to = st.tick_to;
        out.send(&to, b"TICK");
    }

    // ---- datagrams: commands ----
    let nrx = (rd32(H_N_RX) as usize).min(RX_SLOTS);
    for i in 0..nrx {
        let Some(d) = Dgram::decode(io(RX_DESC + i * DGRAM_LEN, DGRAM_LEN)) else { continue };
        let mut msg = [0u8; PKT_MAX];
        let n = d.len as usize;
        msg[..n].copy_from_slice(&io(rx_slot(i), n)[..]);
        let pl = &msg[..n];
        let block_job = |st: &State, out: &mut Out| -> bool {
            if st.job != Job::Idle {
                out.send(&d, b"BUSY");
                return false;
            }
            true
        };
        if d.as_session().is_some() {
            // a storage frame of an HTP v2 session: HSP's link layer, never a bench command
            link::receive(&d, pl, now, &mut out);
            continue;
        }
        if engine::command(&d, pl, rd64(H_VOL_BLOCKS), &mut out) {
            continue;
        }
        match pl.first().copied() {
            Some(b'E') => out.send(&d, pl),
            Some(b'w') => {
                // the wall time the kernel gave with this call: status = its flags, one value = epoch ms
                reply_status(&mut out, &d, b'w', rd32(H_WALL_FLAGS), &rd64(H_WALL_MS).to_le_bytes());
            }
            Some(b'Z') => {
                // what it holds, in the engine's answer form: status = seeds received, one value = the fold
                let mut m = [b'Z'; 13];
                m[1..5].copy_from_slice(&st.seeds.to_le_bytes());
                m[5..13].copy_from_slice(&st.seed_fold.to_le_bytes());
                out.send(&d, &m);
            }
            Some(b'z') => {
                want |= WANT_SEED;
                out.send(&d, b"z-ASKED");
            }
            Some(b'N') => {
                let mut m = [b'N'; 9];
                m[1..5].copy_from_slice(&st.calls.to_le_bytes());
                m[5..9].copy_from_slice(&st.starts.to_le_bytes());
                out.send(&d, &m);
            }
            Some(b'W') if n >= 10 && block_job(st, &mut out) => {
                let (lba, count) = (le64(&pl[1..9]), pl[9].min(16));
                for k in 0..count as usize {
                    pattern(lba + k as u64, io(blk_buf(k), BLOCK));
                }
                let id = st.next_id;
                st.next_id += 1;
                out.submit(&BlkReq { id, op: OP_WRITE, buf: 0, count: count as u16, lba });
                (st.job, st.who, st.lba, st.count, st.waiting) = (Job::Writing, d, lba, count, id);
            }
            Some(b'R') if n >= 10 && block_job(st, &mut out) => {
                let (lba, count) = (le64(&pl[1..9]), pl[9].min(16));
                let id = st.next_id;
                st.next_id += 1;
                out.submit(&BlkReq { id, op: OP_READ, buf: 16, count: count as u16, lba });
                (st.job, st.who, st.lba, st.count, st.waiting) = (Job::Reading, d, lba, count, id);
            }
            Some(b'X') if n > REQ_LEN && block_job(st, &mut out) => {
                let mut r = BlkReq::decode(&pl[1..1 + REQ_LEN]);
                r.id = st.next_id;
                st.next_id += 1;
                out.submit(&r);
                (st.job, st.who, st.waiting) = (Job::Raw, d, r.id);
            }
            Some(b'T') if n >= 5 => {
                st.deadline = now + u32::from_le_bytes([pl[1], pl[2], pl[3], pl[4]]) as u64;
                st.tick_to = d;
            }
            Some(b'S') if n >= 7 => {
                let mut to = Z;
                to.addr[..4].copy_from_slice(&pl[1..5]);
                to.port = u16::from_le_bytes([pl[5], pl[6]]);
                to.iface = d.iface;
                out.send(&to, b"HI");
                out.send(&d, b"S-SENT");
            }
            Some(b'P') => panic!(),
            Some(b'L') => loop {
                core::hint::spin_loop();
            },
            _ => {}
        }
    }

    hsp::set_wall((rd32(H_WALL_FLAGS) & WALL_SYNCED != 0).then(|| rd64(H_WALL_MS) / 1000));
    engine::on_time(now);
    engine::pump(&mut out, now / 1000);
    link::pump(now, &mut out);

    if let Some(a) = hsp::mass_note(now / 1000, rd32(H_MASS_LEAST)) {
        wr32(H_NOTES, NOTE_MASS);
        wr64(H_MASS_DEVICE, a.device);
        wr32(H_MASS_REPLACED, a.replaced);
        wr32(H_MASS_DELETED, a.deleted);
        wr32(H_MASS_CREATED, a.created);
        wr32(H_MASS_OBJECTS, a.objects);
    }
    let (uploads, blocks) = hsp::staged();
    wr32(H_STAGED_UPLOADS, uploads as u32);
    wr64(H_STAGED_BLOCKS, blocks);
    wr32(H_WANT, want);
    wr32(H_N_TX, out.ntx as u32);
    wr32(H_N_REQ, out.nreq as u32);
    wr64(H_DEADLINE_MS, st.deadline.min(engine::deadline()).min(link::deadline()));
    exit(ST_OK)
}
