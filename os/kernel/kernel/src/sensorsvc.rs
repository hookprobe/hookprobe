// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! BENCH, QEMU only, never shipped (feature `sensorsvc`; backlog I-1 and I-2): datagrams of ONE simulated sensor unit, handed
//! from the Mission Control loop's NIC to the sensor-ingest service, which runs in EL0 in an address space of its own
//! (`el0-ridtap/src/sensor.rs`, a second instance of that program). The unit is a program on the build host
//! (`tools/build/htp-probe`, `sensor-sim`).
//!
//! ```text
//! NIC ─▶ IPS gate ─▶ on_frame ─▶ ring of SLOTS datagrams ─▶ poll: at most one a loop pass ─▶ EL0 ─▶ counts, handshake answer
//! ```
//!
//! What keeps the packet path free of it:
//! - `on_frame` copies a datagram into a fixed ring or drops and counts it. It never waits and calls nothing.
//! - `poll` makes one bounded call at most, and after a call of t microseconds none for `REST` times t: the service gets a
//!   fixed share of the loop whatever it is sent. After a call that did not come back there is none for `PAUSE_US`.
//! - a service that faults or hangs is stopped by the excursion's bound and started again from its signed image.
//!
//! The kernel reads no byte of a datagram past the UDP header, and keeps none once it is handed over. What is accepted
//! changes nothing in the kernel: it is counted. Receive-only: the only thing sent is the handshake's answer.

#[cfg(feature = "cm5")]
compile_error!("`sensorsvc` is a QEMU bench: its keys are TEST keys and its channel is not drawn from a hardware generator.");

use crate::ridtap::el0::{load, Server};
use hal::ridtap::{CMD_FAULT, CMD_SPIN, H_CMD, H_IN_LEN, H_MAGIC, H_OUT_LEN, H_STATUS, H_TIME_HI, H_TIME_LO, IN_OFF, MAGIC, OUT_OFF, ST_OK, ST_PANIC};
use hal::sensorsvc::*;
use hal::storabi::{udp4_in, udp4_out, Udp4Path};

const SLOTS: usize = 16;
/// One call in QEMU, a handshake included. Nothing was measured on a CM5.
const BUDGET_US: u64 = 100_000;
const REST: u64 = 3;
const PAUSE_US: u64 = 1_000_000;
const TICK_US: u64 = 500_000;
const REPORT_US: u64 = 1_000_000;

#[derive(Clone, Copy)]
struct From {
    ip: [u8; 4],
    port: u16,
    mac: [u8; 6],
}

#[derive(Clone, Copy)]
struct Slot {
    from: From,
    len: usize,
    data: [u8; DATAGRAM_MAX],
}

/// Counters of this side of the call.
#[derive(Clone, Copy)]
struct Seen {
    queued: u32,
    lost: u32,
    handed: u32,
    replies: u32,
    /// Calls that did not come back, or came back without an answer.
    stopped: u32,
    started: u32,
    longest_us: u32,
    busy_us: u64,
    /// Datagrams to `BACKGROUND_PORT` that passed the gate: other traffic, for the isolation test.
    background: u32,
}

struct St {
    ring: [Slot; SLOTS],
    head: usize,
    n: usize,
    server: Option<Server>,
    tried: bool,
    ready: bool,
    not_before: u64,
    called_at: u64,
    reported_at: u64,
    break_with: Option<u32>,
    seen: Seen,
    /// The service's counts in this life, and those of its earlier lives.
    now: Counts,
    before: Counts,
    ident: u16,
}

// SAFETY: core 0 only, the Mission Control loop.
static mut ST: St = St {
    ring: [Slot { from: From { ip: [0; 4], port: 0, mac: [0; 6] }, len: 0, data: [0; DATAGRAM_MAX] }; SLOTS],
    head: 0,
    n: 0,
    server: None,
    tried: false,
    ready: false,
    not_before: 0,
    called_at: 0,
    reported_at: 0,
    break_with: None,
    seen: Seen { queued: 0, lost: 0, handed: 0, replies: 0, stopped: 0, started: 0, longest_us: 0, busy_us: 0, background: 0 },
    now: Counts([0; COUNTS]),
    before: Counts([0; COUNTS]),
    ident: 0,
};

fn st() -> &'static mut St {
    unsafe { &mut *core::ptr::addr_of_mut!(ST) }
}

fn now_us() -> u64 {
    crate::clock::ticks().saturating_mul(1_000_000) / crate::clock::freq().max(1)
}

/// A frame that passed the IPS gate. True = it was for this bench (queued, or dropped and counted).
pub fn on_frame(frame: &[u8], our_ip: &[u8; 4]) -> bool {
    let s = st();
    if udp4_in(frame, our_ip, BACKGROUND_PORT).is_some() {
        s.seen.background += 1;
        return true;
    }
    if let Some((_, _, d)) = udp4_in(frame, our_ip, BREAK_PORT) {
        match d {
            b"fault" => s.break_with = Some(CMD_FAULT),
            b"hang" => s.break_with = Some(CMD_SPIN),
            _ => {}
        }
        return true;
    }
    let Some((ip, port, d)) = udp4_in(frame, our_ip, PORT) else { return false };
    if s.n == SLOTS || d.len() > DATAGRAM_MAX {
        s.seen.lost = s.seen.lost.saturating_add(1);
        return true;
    }
    let slot = &mut s.ring[(s.head + s.n) % SLOTS];
    slot.from = From { ip, port, mac: [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]] };
    slot.len = d.len();
    slot.data[..d.len()].copy_from_slice(d);
    s.n += 1;
    s.seen.queued = s.seen.queued.saturating_add(1);
    true
}

/// One call with `cmd` and `input`; each datagram of the answer goes to `reply`. False = no answer: the service was reset.
fn call(server: &mut Server, cmd: u32, input: &[u8], now: u64, mut reply: impl FnMut(&[u8])) -> Option<Counts> {
    let n = input.len().min(DATAGRAM_MAX);
    server.clear_io();
    for (at, v) in [(H_MAGIC, MAGIC), (H_CMD, cmd), (H_IN_LEN, n as u32), (H_STATUS, ST_PANIC), (H_TIME_LO, now as u32), (H_TIME_HI, (now >> 32) as u32)] {
        server.w32(at, v);
    }
    unsafe { core::ptr::copy_nonoverlapping(input.as_ptr(), (server.io + IN_OFF) as *mut u8, n) };
    let back = server.run(BUDGET_US) && server.r32(H_STATUS) == ST_OK && server.r32(H_OUT_LEN) as usize == COUNTS_LEN;
    let counts = back.then(|| {
        let mut page = [0u8; REPLY_MAX];
        unsafe { core::ptr::copy_nonoverlapping((server.io + REPLY_OFF) as *const u8, page.as_mut_ptr(), REPLY_MAX) };
        // lengths the service wrote: each is checked against what is left
        let mut rest = page.get(..server.r32(H_REPLY_LEN) as usize).unwrap_or(&[]);
        while let Some((len, more)) = rest.split_first_chunk::<2>() {
            let Some((d, after)) = more.split_at_checked(u16::from_le_bytes(*len) as usize) else { break };
            reply(d);
            rest = after;
        }
        let mut b = [0u8; COUNTS_LEN];
        unsafe { core::ptr::copy_nonoverlapping((server.io + OUT_OFF) as *const u8, b.as_mut_ptr(), COUNTS_LEN) };
        Counts::decode(&b)
    });
    server.clear_io();
    counts
}

/// The TEST setup, with a value of its own for each start. QEMU has no hardware generator: the counter's reading stands in.
fn setup(started: u32) -> Setup {
    let mut seed = [0u8; 12];
    seed[..8].copy_from_slice(&crate::clock::ticks().to_le_bytes());
    seed[8..].copy_from_slice(&started.to_le_bytes());
    Setup { fresh: boot_abi::sha256::digest(&seed), ..TEST_SETUP }
}

/// The service's turn, once a loop pass. `gate` = frames seen, passed and dropped by the packet path so far.
pub fn poll(our_mac: [u8; 6], our_ip: [u8; 4], gate: [u64; 3], tx: &mut dyn FnMut(&[u8]) -> bool) {
    let (s, now) = (st(), now_us());
    if !s.tried {
        s.tried = true;
        match load("el0-sensorsvc") {
            Ok(server) => s.server = Some(server),
            Err(why) => arch_aarch64::_print(format_args!(" [SENSOR] the EL0 service FAILED to load ({}): datagrams are dropped\n", why)),
        }
    }
    if now >= s.reported_at + REPORT_US {
        s.reported_at = now;
        report(gate);
    }
    let Some(server) = s.server.as_mut().filter(|_| now >= s.not_before) else { return };
    let waiting = s.n > 0;
    if s.ready && s.break_with.is_none() && !waiting && now < s.called_at + TICK_US {
        return;
    }
    let answer = if !s.ready {
        let a = call(server, CMD_SETUP, &setup(s.seen.started).encode(), now, |_| {});
        s.seen.started += a.is_some() as u32;
        s.ready = a.is_some();
        a
    } else if let Some(cmd) = s.break_with.take() {
        call(server, cmd, &[], now, |_| {})
    } else {
        let slot = &mut s.ring[s.head];
        let n = if waiting { slot.len } else { 0 };
        let (to, seen, ident) = (slot.from, &mut s.seen, &mut s.ident);
        let a = call(server, CMD_DATAGRAM, &slot.data[..n], now, |d| {
            let mut frame = [0u8; 1514];
            *ident = ident.wrapping_add(1);
            let path = Udp4Path { dst_mac: &to.mac, src_mac: &our_mac, src_ip: &our_ip, dst_ip: &to.ip, src_port: PORT, dst_port: to.port, ident: *ident };
            if udp4_out(&path, d, &mut frame).is_some_and(|n| tx(&frame[..n])) {
                seen.replies += 1;
            }
        });
        if waiting {
            slot.data[..n].fill(0);
            s.head = (s.head + 1) % SLOTS;
            s.n -= 1;
            s.seen.handed = s.seen.handed.saturating_add(1);
        }
        a
    };
    let took = now_us().saturating_sub(now);
    s.seen.longest_us = s.seen.longest_us.max(took.min(u32::MAX as u64) as u32);
    s.seen.busy_us += took;
    s.called_at = now;
    s.not_before = now + took + REST * took;
    match answer {
        Some(counts) => s.now = counts,
        None => {
            s.seen.stopped += 1;
            s.not_before = now + took + PAUSE_US;
            s.ready = false;
            server.reset();
            // what the last life counted is kept; its conditions are not: the new one knows nothing of the unit
            for i in (0..COUNTS).filter(|i| *i != CONDITIONS) {
                s.before.0[i] = if i == HAPPENED { s.before.0[i] | s.now.0[i] } else { s.before.0[i].saturating_add(s.now.0[i]) };
            }
            s.now = Counts::default();
        }
    }
}

/// Counts only. `tools/build/htp-probe/sensor-ingest-qemu.py` reads this line.
fn report(gate: [u64; 3]) {
    let s = st();
    let p = arch_aarch64::_print;
    p(format_args!(" [SENSOR] bench, counts only |"));
    for (i, name) in NAMES.iter().enumerate() {
        let v = if i == HAPPENED { s.before.0[i] | s.now.0[i] } else { s.before.0[i].saturating_add(s.now.0[i]) };
        p(format_args!(" {}={}", name, v));
    }
    let c = &s.seen;
    p(format_args!(
        " | queued={} lost={} waiting={} handed={} replies={} started={} stopped={} longest_us={} busy_us={} | background={} seen={} passed={} dropped={} up_us={}\n",
        c.queued, c.lost, s.n, c.handed, c.replies, c.started, c.stopped, c.longest_us, c.busy_us, c.background, gate[0], gate[1], gate[2], now_us()
    ));
}
