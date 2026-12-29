// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bench `ridtap` (backlog R0-1 and R0-3, never shipped): what the Bluetooth and Wi-Fi scans receive, handed to
//! `el0-ridtap`, which runs `os/rf/rid-ingest` in its own address space.
//!
//! - The drivers copy whole events into two bounded rings (`arch_aarch64::ridtap`, `hal::ridtap`); an event that does
//!   not fit is dropped whole and counted.
//! - `drain` (the AP loop) hands over at most ONE event a pass, in one bounded excursion. During the blocking Bluetooth
//!   boot scan the ring is emptied between two packets instead (`during_bt_scan`).
//! - A fault or timeout resets the server (its tracks are lost), counts the event as unread and pauses the hand-over
//!   for `PAUSE_US`. Forwarding never waits for the server.
//! - The kernel reads nothing in an event, and gets counts back. Nothing about a transmitter is printed or stored here.

use arch_aarch64::ridtap as tap;
use hal::ridtap::*;

/// After a fault: a sender that can crash the server must not be able to keep core 0 busy with it.
const PAUSE_US: u64 = 1_000_000;
/// The console line, at most this often and only when something was received.
const REPORT_US: u64 = 60_000_000;

#[derive(Clone, Copy, Default)]
struct Health {
    /// Events the server read, by source.
    bt: u32,
    wifi: u32,
    /// Remote ID frames found, by source.
    bt_frames: u32,
    wifi_frames: u32,
    /// Wi-Fi scan results by what they carried (`Carried` as index).
    carried: [u32; 6],
    /// Transmitters followed after the last event, and the fragment joiner's counters.
    tracked: u8,
    ext: [u32; 6],
    /// Events the server faulted on, timed out on, or was not there for.
    unread: u32,
    restarts: u32,
    /// The longest hand-over in microseconds.
    us_max: u32,
}

const H0: Health = Health { bt: 0, wifi: 0, bt_frames: 0, wifi_frames: 0, carried: [0; 6], tracked: 0, ext: [0; 6], unread: 0, restarts: 0, us_max: 0 };

struct St {
    h: Health,
    paused_until: u64,
    reported_at: u64,
    reported: u32,
    buf: [u8; EVENT_MAX],
}
// SAFETY: core 0 only — the boot path and the AP loop.
static mut ST: St = St { h: H0, paused_until: 0, reported_at: 0, reported: 0, buf: [0; EVENT_MAX] };

fn st() -> &'static mut St {
    unsafe { &mut *core::ptr::addr_of_mut!(ST) }
}

fn now_us() -> u64 {
    crate::clock::ticks().saturating_mul(1_000_000) / crate::clock::freq().max(1)
}

/// Hand over the oldest queued event with `cmd`; `None` = both rings are empty, `Some(None)` = the event was not read.
fn step(cmd: u32, replay_step: u32) -> Option<Option<Rec>> {
    let s = st();
    let (source, n, t_us) = tap::tap().pop(&mut s.buf)?;
    let t0 = now_us();
    let r = el0::read(cmd, source, &s.buf[..n], t_us, replay_step);
    let us = now_us().saturating_sub(t0);
    s.buf[..n].fill(0);
    let h = &mut s.h;
    h.us_max = h.us_max.max(us.min(u32::MAX as u64) as u32);
    match r {
        Some(rec) => {
            let (events, frames) = if source == Source::Hci { (&mut h.bt, &mut h.bt_frames) } else { (&mut h.wifi, &mut h.wifi_frames) };
            *events += 1;
            *frames += rec.frames as u32;
            if source == Source::Escan {
                h.carried[rec.carried as usize] += 1;
            }
            h.tracked = rec.tracked;
            h.ext = rec.ext;
        }
        None => h.unread += 1,
    }
    Some(r)
}

/// One event, unless a fault was less than `PAUSE_US` ago.
fn step_unless_paused() {
    let now = now_us();
    if now >= st().paused_until && step(CMD_EVENT, 0) == Some(None) {
        st().paused_until = now + PAUSE_US;
    }
}

/// The AP loop, once a pass: at most one event, and the console line when it is due.
#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub fn drain() {
    step_unless_paused();
    let now = now_us();
    let s = st();
    let seen = tap::tap().bt.queued.wrapping_add(tap::tap().wifi.queued);
    if now.saturating_sub(s.reported_at) >= REPORT_US && seen != s.reported {
        s.reported_at = now;
        s.reported = seen;
        report();
    }
}

/// Run the blocking Bluetooth scan with the ring emptied between two of its packets.
#[cfg(all(feature = "cm5", feature = "p10bt"))]
pub fn during_bt_scan(scan: impl FnOnce() -> usize) -> usize {
    tap::between(Some(step_unless_paused));
    let n = scan();
    tap::between(None);
    while tap::tap().bt.next_time().is_some() && now_us() >= st().paused_until {
        step_unless_paused();
    }
    report();
    n
}

/// Counts only.
fn report() {
    let (h, t) = (&st().h, tap::tap());
    arch_aarch64::_print(format_args!(
        " [RIDTAP] bench, counts only | Bluetooth: queued={} lost={} read={} Remote ID frames={} | Wi-Fi: queued={} lost={} read={} refused={} no elements={} no vendor element={} vendor element without Remote ID={} Remote ID={} | followed now={} joined={} given up={} | unread={} restarts={} | most bytes waiting {}/{} | longest hand-over {} us\n",
        t.bt.queued, t.bt.lost, h.bt, h.bt_frames, t.wifi.queued, t.wifi.lost, h.wifi, h.carried[Carried::Refused as usize], h.carried[Carried::NoElements as usize],
        h.carried[Carried::NoVendor as usize], h.carried[Carried::Vendor as usize], h.carried[Carried::RemoteId as usize], h.tracked, h.ext[0],
        h.ext[1..].iter().fold(0u32, |a, b| a.saturating_add(*b)), h.unread, h.restarts, t.bt.peak, t.wifi.peak, h.us_max));
}

mod el0 {
    use hal::ridtap::*;

    crate::packed::packed_elf!(fn ridtap_elf = "el0_ridtap.elf");

    #[cfg(feature = "cm5")]
    const BASE: usize = BASE_CM5;
    #[cfg(not(feature = "cm5"))]
    const BASE: usize = BASE_QEMU;
    const STACK_PAGES: usize = STACK_SIZE / 0x1000;
    const RW_MAX: usize = 8;
    /// One event; QEMU runs much slower than the CM5.
    #[cfg(feature = "cm5")]
    const BUDGET_US: u64 = 5_000;
    #[cfg(not(feature = "cm5"))]
    const BUDGET_US: u64 = 1_000_000;
    const _: () = assert!(IO_SIZE == 0x1000);

    struct Server {
        entry: usize,
        aspace: crate::el0as::El0As,
        io: usize,
        /// The writable pages: frame, offset in the ELF, bytes from it (the rest is zero).
        rw: [(usize, usize, usize); RW_MAX],
        nrw: usize,
    }
    static mut SRV: Option<Server> = None;
    static mut TRIED: bool = false;

    fn alloc() -> usize {
        #[cfg(feature = "cm5")]
        {
            arch_aarch64::mmu_cm5::alloc_frame()
        }
        #[cfg(not(feature = "cm5"))]
        {
            use hal::Mmu as _;
            arch_aarch64::Mmu.alloc_frame()
        }
    }

    fn server() -> Option<&'static mut Server> {
        unsafe {
            if !TRIED {
                TRIED = true;
                match load() {
                    Ok(s) => {
                        SRV = Some(s);
                        arch_aarch64::_print(format_args!(" [RIDTAP] EL0 Remote ID reader loaded at {:#x} (bench, counts only)\n", BASE));
                    }
                    Err(why) => arch_aarch64::_print(format_args!(" [RIDTAP] EL0 reader FAILED to load ({}): events are dropped\n", why)),
                }
            }
            (*core::ptr::addr_of_mut!(SRV)).as_mut()
        }
    }

    /// One frame of an image page: zeroed, then its bytes of the ELF.
    fn fill(f: usize, img: &[u8], off: usize, n: usize) {
        unsafe {
            core::ptr::write_bytes(f as *mut u8, 0, 0x1000);
            if let Some(src) = img.get(off..off + n) {
                core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n);
            }
        }
    }

    fn load() -> Result<Server, &'static str> {
        use crate::el0as::Map;
        let img = ridtap_elf();
        let parsed = crate::elf::parse(img).map_err(|_| "ELF parse")?;
        let aspace = crate::el0as::El0As::new().ok_or("no address space")?;
        let mut s = Server { entry: parsed.entry, aspace, io: 0, rw: [(0, 0, 0); RW_MAX], nrw: 0 };
        for g in parsed.segs[..parsed.nsegs].iter() {
            if g.vaddr < BASE || g.vaddr + g.memsz > BASE + IMAGE_MAX {
                return Err("segment outside the window");
            }
            for p in 0..(g.memsz + 0xFFF) >> 12 {
                let f = alloc();
                if f == 0 {
                    return Err("out of frames (image)");
                }
                let voff = p * 0x1000;
                let n = g.filesz.saturating_sub(voff).min(0x1000);
                fill(f, img, g.offset + voff, n);
                let kind = if g.executable() {
                    arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
                    Map::Code
                } else if g.writable() {
                    if s.nrw == RW_MAX {
                        return Err("too many RW pages");
                    }
                    s.rw[s.nrw] = (f, g.offset + voff, n);
                    s.nrw += 1;
                    Map::Data
                } else {
                    Map::DataRo
                };
                if !aspace.map(g.vaddr + voff, f, kind) {
                    return Err("map image page refused");
                }
            }
        }
        for p in 0..STACK_PAGES {
            let f = alloc();
            if f == 0 || !aspace.map(BASE + STACK_OFF + p * 0x1000, f, Map::Data) {
                return Err("map stack refused");
            }
        }
        s.io = alloc();
        if s.io == 0 || !aspace.map(BASE + IO_OFF, s.io, Map::Data) {
            return Err("map IO refused");
        }
        crate::el0as::register("el0-ridtap", s.entry, s.aspace);
        Ok(s)
    }

    impl Server {
        fn w32(&self, off: usize, v: u32) {
            unsafe { core::ptr::write_volatile((self.io + off) as *mut u32, v) };
        }
        fn r32(&self, off: usize) -> u32 {
            unsafe { core::ptr::read_volatile((self.io + off) as *const u32) }
        }
        fn clear_io(&self) {
            unsafe { core::ptr::write_bytes(self.io as *mut u8, 0, IO_SIZE) };
        }
        /// One call. `None` = fault, timeout or an answer that is not a record: the server is reset.
        fn call(&mut self, cmd: u32, source: Source, event: &[u8], t_us: u64, step: u32, budget_us: u64) -> Option<Rec> {
            let n = event.len().min(EVENT_MAX);
            self.clear_io();
            self.w32(H_MAGIC, MAGIC);
            self.w32(H_CMD, cmd);
            self.w32(H_IN_LEN, n as u32);
            self.w32(H_STATUS, ST_PANIC);
            self.w32(H_SOURCE, source as u32);
            self.w32(H_TIME_LO, t_us as u32);
            self.w32(H_TIME_HI, (t_us >> 32) as u32);
            self.w32(H_STEP, step);
            unsafe { core::ptr::copy_nonoverlapping(event.as_ptr(), (self.io + IN_OFF) as *mut u8, n) };
            let sp = BASE + STACK_OFF + STACK_SIZE;
            let how = crate::el0as::excursion(&self.aspace, self.entry, sp, budget_us);
            let mut rec = None;
            if how == crate::Excursion::Exited && self.r32(H_STATUS) == ST_OK && self.r32(H_OUT_LEN) as usize == REC_LEN {
                let mut b = [0u8; REC_LEN];
                unsafe { core::ptr::copy_nonoverlapping((self.io + OUT_OFF) as *const u8, b.as_mut_ptr(), REC_LEN) };
                rec = Rec::decode(&b);
            }
            self.clear_io();
            if rec.is_none() {
                super::st().h.restarts += 1;
                self.reset();
            }
            rec
        }
        /// Restore the writable pages from the signed image, in place (no frame is taken); the tracks go with them.
        fn reset(&mut self) {
            let img = ridtap_elf();
            for &(f, off, n) in &self.rw[..self.nrw] {
                fill(f, img, off, n);
            }
        }
    }

    pub fn read(cmd: u32, source: Source, event: &[u8], t_us: u64, step: u32) -> Option<Rec> {
        server()?.call(cmd, source, event, t_us, step, BUDGET_US)
    }

    /// Self-test: start over, uncounted.
    pub fn restart() {
        if let Some(s) = server() {
            s.reset();
        }
    }

    /// Self-test: a call that never returns, given `budget_us`.
    pub fn spin(budget_us: u64) -> bool {
        server().is_some_and(|s| s.call(CMD_SPIN, Source::Hci, &[], 0, 0, budget_us).is_none())
    }
}

// --- [P-ridtap] ------------------------------------------------------------------------------------------------

/// Put one replay step where its driver would: an HCI event in a packet buffer, a scan result behind the headers of its
/// event, each with bytes of an older frame after it. False = no driver delivers such an event.
fn inject(s: &rid_ingest::replay::Step) -> bool {
    use rid_ingest::replay::Source as S;
    const EV: usize = 24;
    let mut rx = [0xDDu8; 1464];
    let n = s.bytes.len();
    tap::test_time(Some(s.t_us));
    match s.source {
        S::Hci => {
            rx[..n].copy_from_slice(s.bytes);
            tap::hci(&rx[..n]);
        }
        S::Escan => {
            rx[EV + 72..EV + 72 + n].copy_from_slice(s.bytes);
            tap::escan(&rx, EV, 8, EV + 72 + n);
        }
        S::NanFrame => return false,
    }
    tap::test_time(None);
    true
}

/// The replay through rings and server, `skip` left out: how many steps gave exactly the tracks they must, how many
/// were handed over, and the last record.
fn replay(skip: Option<usize>) -> (usize, usize, Rec) {
    use rid_ingest::replay::STEPS;
    let (mut good, mut handed, mut last) = (0, 0, Rec::default());
    let mut waiting = [0usize; STEPS.len()];
    let mut n = 0;
    let mut take = |rec: Option<Rec>, i: usize| {
        handed += 1;
        if let Some(r) = rec {
            good += (r.as_expected && r.frames as usize == STEPS[i].expect.len()) as usize;
            last = r;
        }
    };
    for (i, s) in STEPS.iter().enumerate() {
        if Some(i) == skip {
            continue;
        }
        let before = tap::tap().bt.queued + tap::tap().wifi.queued;
        let delivered = inject(s);
        if delivered {
            // several events wait at once, so their order in the rings is what is tested
            if tap::tap().bt.queued + tap::tap().wifi.queued != before {
                waiting[n] = i;
                n += 1;
            }
            continue;
        }
        for &w in &waiting[..n] {
            take(step(CMD_REPLAY, w as u32).flatten(), w);
        }
        n = 0;
        take(el0::read(CMD_REPLAY, Source::NanFrame, s.bytes, s.t_us, i as u32), i);
    }
    for &w in &waiting[..n] {
        take(step(CMD_REPLAY, w as u32).flatten(), w);
    }
    (good, handed, last)
}

/// `[P-ridtap]` (bench `ridtap`): made-up events through the drivers' calls, the rings and EL0. The driver code in front
/// of those calls does not run on QEMU, and no byte here came from a radio.
pub fn selftest() -> bool {
    use rid_ingest::replay::{EXT_STATS, STEPS, TRACKED};
    // what a boot scan already queued is read first; the live counters are put back at the end
    while step(CMD_EVENT, 0).is_some() {}
    let live = (st().h, [(tap::tap().bt.queued, tap::tap().bt.lost, tap::tap().bt.peak), (tap::tap().wifi.queued, tap::tap().wifi.lost, tap::tap().wifi.peak)]);
    st().h = H0;

    // 1. the replay: every step but the one that is no LE Meta event (the drivers' call leaves it out) is handed over
    el0::restart();
    let (good, handed, last) = replay(None);
    let x = EXT_STATS;
    let replayed = handed == STEPS.len() - 1 && good == handed && last.tracked as usize == TRACKED && last.ext == [x.joined, x.truncated, x.too_long, x.evicted, x.timed_out, x.forgotten];
    let c = st().h.carried;
    // the three scan results: one with Remote ID, one readable without it, one that announces no access point
    let absent = c[Carried::RemoteId as usize] == 1 && c[Carried::NoVendor as usize] + c[Carried::Vendor as usize] == 1 && c[Carried::Refused as usize] == 1 && st().h.wifi == 3;

    // 2. one event missing (the first identifier) is noticed
    el0::restart();
    let (g2, h2, _) = replay(Some(0));
    let missing = h2 == handed - 1 && g2 < h2;

    // 3. overflow: whole events dropped and counted, Wi-Fi untouched, everything queued is read
    let (q0, l0, r0, w0) = (tap::tap().bt.queued, tap::tap().bt.lost, st().h.bt, tap::tap().wifi.lost);
    const FLOOD: u32 = 400;
    for _ in 0..FLOOD {
        inject(&STEPS[0]);
    }
    inject(&STEPS[8]);
    let wifi_waits = tap::tap().wifi.next_time().is_some();
    let (queued, lost) = (tap::tap().bt.queued - q0, tap::tap().bt.lost - l0);
    while step(CMD_EVENT, 0).is_some() {}
    let overflow = queued + lost == FLOOD && lost > 0 && st().h.bt - r0 == queued && wifi_waits && tap::tap().wifi.lost == w0;

    // 4. containment: a call that never returns, and one that touches memory it may not; the next event is read
    let k0 = st().h.restarts;
    let timeout = el0::spin(2_000) && st().h.restarts == k0 + 1;
    inject(&STEPS[0]);
    let fault = step(CMD_FAULT, 0) == Some(None) && st().h.restarts == k0 + 2 && st().h.unread == 1;
    inject(&STEPS[0]);
    let after = step(CMD_EVENT, 0).flatten().is_some_and(|r| r.frames == 1 && r.tracked == 1);

    // 5. the scan that blocks: the hook empties the ring from inside the drivers' call
    let b0 = st().h.bt;
    tap::between(Some(step_unless_paused));
    inject(&STEPS[2]);
    tap::between(None);
    let hook = st().h.bt == b0 + 1 && tap::tap().bt.next_time().is_none();

    // 6. the boot scan ends by time, however many packets still come
    tap::test_time(Some(5));
    let scan = tap::ScanTime::begin();
    tap::test_time(Some(5 + SCAN_US - 1));
    let early = scan.over();
    tap::test_time(Some(5 + SCAN_US));
    let limit = !early && scan.over();
    tap::test_time(None);

    // 7. no event byte stays in the kernel
    let clear = tap::tap().bt.is_clear() && tap::tap().wifi.is_clear() && st().buf.iter().all(|&b| b == 0);
    let us = st().h.us_max;

    el0::restart();
    st().h = live.0;
    let t = tap::tap();
    (t.bt.queued, t.bt.lost, t.bt.peak) = live.1[0];
    (t.wifi.queued, t.wifi.lost, t.wifi.peak) = live.1[1];

    let pass = replayed && absent && missing && overflow && timeout && fault && after && hook && limit && clear;
    arch_aarch64::_print(format_args!(
        " [P-ridtap] {} — bench: made-up scan events through the drivers' calls, the rings and el0-ridtap (rid-ingest): {}/{} replay steps gave exactly their tracks, {} transmitters followed={} | Wi-Fi results told apart: Remote ID / none / refused={} | a missing event is noticed ({}/{} steps right)={} | overflow: {} queued + {} lost of {}, Wi-Fi not pushed out={} | contained: timeout={} fault={}, the next event is read={} | the blocking scan's hook empties the ring={}, and it ends by time={} | no event bytes left in the kernel={} | longest hand-over {} us (QEMU says nothing about the CM5)\n",
        if pass { "PASS" } else { "FAIL" }, good, handed, last.tracked, replayed, absent, g2, h2, missing, queued, lost, FLOOD, overflow, timeout, fault, after, hook, limit, clear, us
    ));
    pass
}
