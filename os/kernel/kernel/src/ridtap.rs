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
//! - Counting by kind of address (R0-4) and the watch for our own network names (U-6) run in the server once `count_on` has
//!   given it a key and our own names and addresses. A pass that lost an event or met a fault is given up. **Only the
//!   self-test turns this on:** live scans do not repeat over the same channels, so their passes cannot be compared.
//! - The kernel reads nothing in an event, and gets counts back. Nothing about a transmitter is printed or stored here.

use arch_aarch64::ridtap as tap;
use hal::ridtap::*;

mod made_up;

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
    /// What the server counted since `count_on`.
    radio: Radio,
}

const R0: Radio = Radio { passes: [0; 2], given_up: [0; 2], baselines: [0; 2], changes: [0; 2], last: [0; 5], ours: 0, outside: 0, said_outside: 0, said_no_longer: 0, seen: [0; CLASSES] };
const H0: Health = Health { bt: 0, wifi: 0, bt_frames: 0, wifi_frames: 0, carried: [0; 6], tracked: 0, ext: [0; 6], unread: 0, restarts: 0, us_max: 0, radio: R0 };

struct St {
    h: Health,
    /// Given to the server again after each reset. In memory only: it holds the key.
    setup: Option<Setup>,
    /// The pass in progress lost an event to a fault: Bluetooth, Wi-Fi.
    broken: [bool; 2],
    paused_until: u64,
    reported_at: u64,
    reported: u32,
    buf: [u8; EVENT_MAX],
}
// SAFETY: core 0 only — the boot path and the AP loop.
static mut ST: St = St { h: H0, setup: None, broken: [false; 2], paused_until: 0, reported_at: 0, reported: 0, buf: [0; EVENT_MAX] };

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
    let wifi = source == Source::Escan;
    let end = pass_end(&s.buf[..n]);
    if end.is_some() && core::mem::take(&mut s.broken[wifi as usize]) {
        s.buf[0] = 0; // not whole
    }
    let t0 = now_us();
    let r = el0::read(if end.is_some() { CMD_PASS_END } else { cmd }, source, &s.buf[..n], t_us, replay_step);
    let us = now_us().saturating_sub(t0);
    s.buf[..n].fill(0);
    let h = &mut s.h;
    h.us_max = h.us_max.max(us.min(u32::MAX as u64) as u32);
    match r {
        Some(rec) if end.is_some() => h.radio = rec.radio,
        Some(rec) => {
            let (events, frames) = if source == Source::Hci { (&mut h.bt, &mut h.bt_frames) } else { (&mut h.wifi, &mut h.wifi_frames) };
            *events += 1;
            *frames += rec.frames as u32;
            if source == Source::Escan {
                h.carried[rec.carried as usize] += 1;
            }
            h.tracked = rec.tracked;
            h.ext = rec.ext;
            h.radio = rec.radio;
        }
        None => {
            h.unread += 1;
            // the server starts over: neither source's pass in progress can be compared, and it needs its setup again
            s.broken = [true; 2];
            count_again();
        }
    }
    Some(r)
}

/// Start the server's counting with this key and these networks of ours.
fn count_on(setup: Setup) -> bool {
    st().setup = Some(setup);
    st().broken = [false; 2]; // no pass is in progress
    count_again()
}

fn count_again() -> bool {
    st().setup.as_ref().is_some_and(|s| el0::read(CMD_SETUP, Source::Hci, &s.encode(), 0, 0).is_some())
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

pub(crate) mod el0 {
    use hal::ridtap::*;

    crate::packed::packed_elf!(fn ridtap_elf = "el0_ridtap.elf");

    #[cfg(feature = "cm5")]
    const BASE: usize = BASE_CM5;
    #[cfg(not(feature = "cm5"))]
    const BASE: usize = BASE_QEMU;
    const STACK_PAGES: usize = STACK_SIZE / 0x1000;
    const RW_MAX: usize = 16;
    /// One event; QEMU runs much slower than the CM5.
    #[cfg(feature = "cm5")]
    const BUDGET_US: u64 = 5_000;
    #[cfg(not(feature = "cm5"))]
    const BUDGET_US: u64 = 1_000_000;
    const _: () = assert!(IO_SIZE == 0x1000);

    pub(crate) struct Server {
        entry: usize,
        aspace: crate::el0as::El0As,
        pub(crate) io: usize,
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
                match load("el0-ridtap") {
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

    /// A new instance of the program: its own pages and address space.
    pub(crate) fn load(name: &'static str) -> Result<Server, &'static str> {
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
        crate::el0as::register(name, s.entry, s.aspace);
        Ok(s)
    }

    impl Server {
        pub(crate) fn w32(&self, off: usize, v: u32) {
            unsafe { core::ptr::write_volatile((self.io + off) as *mut u32, v) };
        }
        pub(crate) fn r32(&self, off: usize) -> u32 {
            unsafe { core::ptr::read_volatile((self.io + off) as *const u32) }
        }
        pub(crate) fn clear_io(&self) {
            unsafe { core::ptr::write_bytes(self.io as *mut u8, 0, IO_SIZE) };
        }
        /// Let the program run on the IO page as it stands. False = it did not come back by itself.
        pub(crate) fn run(&mut self, budget_us: u64) -> bool {
            let sp = BASE + STACK_OFF + STACK_SIZE;
            crate::el0as::excursion(&self.aspace, self.entry, sp, budget_us) == crate::Excursion::Exited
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
            let mut rec = None;
            if self.run(budget_us) && self.r32(H_STATUS) == ST_OK && self.r32(H_OUT_LEN) as usize == REC_LEN {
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
        pub(crate) fn reset(&mut self) {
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

/// A made-up Bluetooth advertisement without data, from the static random address number `n`.
fn advertise(n: u8) {
    let mut p = [0u8; 14];
    p[..6].copy_from_slice(&[0x3E, 12, 0x02, 1, 0x03, 0x01]);
    p[6..12].copy_from_slice(&[n, 0x51, 0x07, 0x33, 0x9A, 0xC6]);
    p[13] = 0xC4;
    tap::hci(&p);
}

/// A made-up scan result: a network of this name, on the made-up address number `n`, 2.4 GHz.
fn network(name: &[u8], n: u8) {
    const EV: usize = 24;
    const BI: usize = EV + 72 + 12;
    let mut rx = [0u8; BI + 124];
    rx[BI - 2] = 1; // one network follows
    rx[BI..BI + 4].copy_from_slice(&109u32.to_le_bytes());
    rx[BI + 4..BI + 8].copy_from_slice(&124u32.to_le_bytes());
    rx[BI + 8..BI + 14].copy_from_slice(&own_address(n));
    rx[BI + 18] = name.len() as u8;
    rx[BI + 19..BI + 19 + name.len()].copy_from_slice(name);
    rx[BI + 72..BI + 74].copy_from_slice(&0x1006u16.to_le_bytes());
    rx[BI + 116] = 124;
    tap::escan(&rx, EV, 8, rx.len());
}

fn own_address(n: u8) -> [u8; 6] {
    [0x02, 0x48, 0x50, 0x00, 0x00, n]
}

/// Hand over everything queued; the counts after it.
fn hand_over() -> Radio {
    while step(CMD_EVENT, 0).is_some() {}
    st().h.radio
}

/// R0-4 and U-6 with made-up scan passes: `[P-ridtap-env]`.
fn environment() -> bool {
    const OURS: &[u8] = b"HP-TEST-NET";
    // a made-up key under which the 18 senders below mark 18 places: two that share one count as one
    let Some(setup) = Setup::new((3, 2), &[OURS], &[own_address(1)]) else { return false };
    el0::restart();
    // before the setup nothing is counted
    advertise(1);
    tap::pass_end(true, true);
    let silent = hand_over() == R0;
    let on = count_on(setup);

    // --- R0-4, Bluetooth: senders `0..n`, `extra` others once; the counts after the pass
    let bt = |n: u8, extra: u8, whole: bool| {
        (0..n).chain(200..200 + extra).for_each(advertise);
        tap::pass_end(true, whole);
        hand_over()
    };
    let level = [bt(10, 0, true), bt(10, 0, true), bt(10, 0, true)];
    let first = level[1].baselines[0] == 0 && level[2].baselines[0] == 4 && level[2].changes[0] == 0 && level[2].seen[1] == 10;
    // one pass without anybody, passers-by, and a pass that did not finish: no change
    let quiet = [bt(0, 0, true), bt(10, 20, true), bt(10, 0, true), bt(0, 0, false), bt(10, 0, true)];
    let steady = quiet.iter().all(|r| r.changes[0] == 0) && quiet[4].given_up[0] == 1 && quiet[4].passes[0] == 7;
    // eight more that stay: said in the third pass, once
    let more = [bt(18, 0, true), bt(18, 0, true), bt(18, 0, true), bt(18, 0, true)];
    let came = more[1].changes[0] == 0 && more[2].changes[0] == 1 && more[2].last == [1, 10, 18, 8, 0] && more[3].changes[0] == 1;
    let less = [bt(10, 0, true), bt(10, 0, true), bt(10, 0, true)];
    let went = less[1].changes[0] == 1 && less[2].changes[0] == 2 && less[2].last == [1, 18, 10, 0, 8];
    // three passes that lost events in the ring: given up, although most senders are missing from them
    let l0 = tap::tap().bt.lost;
    let mut lossy = less[2];
    for _ in 0..3 {
        (0..=255u8).chain(0..=255).for_each(|_| advertise(0));
        lossy = {
            // room for the end itself, as when the ring is emptied while the scan goes on
            step(CMD_EVENT, 0);
            tap::pass_end(true, true);
            hand_over()
        };
    }
    let lost = tap::tap().bt.lost > l0 && lossy.changes[0] == 2 && lossy.given_up[0] == 4 && lossy.passes[0] == less[2].passes[0];

    // --- U-6, Wi-Fi: our network, a neighbour, and `outside` = our name on an address outside our own set
    let wifi = |outside: bool, whole: bool| {
        network(OURS, 1);
        network(b"HP-TEST-OTHER", 2);
        if outside {
            network(OURS, 3);
        }
        tap::pass_end(false, whole);
        hand_over()
    };
    let own = [wifi(false, true), wifi(false, true), wifi(false, true), wifi(false, true)];
    let own_only = own[3].said_outside == 0 && own[3].ours == 4 && own[3].outside == 0;
    let out = [wifi(true, true), wifi(true, true), wifi(false, false), wifi(true, true), wifi(true, true)];
    let held = out[2].said_outside == 0 && out[3].said_outside == 1 && out[4].said_outside == 1 && out[4].outside == 4 && out[4].given_up[1] == 1;
    let back = [wifi(false, true), wifi(false, true), wifi(false, true), wifi(false, true), wifi(false, true)];
    let stopped = back[2].said_no_longer == 0 && back[3].said_no_longer == 1 && back[4].said_no_longer == 1 && back[4].said_outside == 1;

    // --- a fault in the middle of a pass: the server is set up again, and the pass is given up
    advertise(1);
    advertise(2);
    let fault = step(CMD_FAULT, 0) == Some(None);
    tap::pass_end(true, true);
    let r = hand_over();
    let again = fault && r.given_up[0] == 1 && r.passes[0] == 0 && bt(10, 0, true).passes[0] == 1;

    st().setup = None;
    st().broken = [false; 2];
    let pass = silent && on && first && steady && came && went && lost && own_only && held && stopped && again;
    arch_aarch64::_print(format_args!(
        " [P-ridtap-env] {} — bench: made-up scan passes, counts only: nothing before the setup={} | R0-4: first level after three passes={}, an empty pass, passers-by and an unfinished pass change nothing={}, eight more said once in the third pass={}, their going too={}, passes that lost events are given up={} | U-6: our own network alone says nothing={}, our network name on an address outside our own set said once after three passes={}, and that it stopped after four={} | a fault inside a pass gives it up and the counting starts again={}\n",
        if pass { "PASS" } else { "FAIL" }, silent && on, first, steady, came, went, lost, own_only, held, stopped, again
    ));
    pass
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

    // 7. counting by kind (R0-4) and our own network name (U-6)
    let us = st().h.us_max;
    let env = environment();

    // 8. ships, aircraft and the navigation module (U-3, U-4, U-5)
    let recv = made_up::receivers();

    // 9. no event byte stays in the kernel
    let clear = tap::tap().bt.is_clear() && tap::tap().wifi.is_clear() && st().buf.iter().all(|&b| b == 0);
    let us = us.max(st().h.us_max);

    el0::restart();
    st().h = live.0;
    let t = tap::tap();
    (t.bt.queued, t.bt.lost, t.bt.peak) = live.1[0];
    (t.wifi.queued, t.wifi.lost, t.wifi.peak) = live.1[1];

    let pass = replayed && absent && missing && overflow && timeout && fault && after && hook && limit && env && recv && clear;
    arch_aarch64::_print(format_args!(
        " [P-ridtap] {} — bench: made-up scan events through the drivers' calls, the rings and el0-ridtap (rid-ingest): {}/{} replay steps gave exactly their tracks, {} transmitters followed={} | Wi-Fi results told apart: Remote ID / none / refused={} | a missing event is noticed ({}/{} steps right)={} | overflow: {} queued + {} lost of {}, Wi-Fi not pushed out={} | contained: timeout={} fault={}, the next event is read={} | the blocking scan's hook empties the ring={}, and it ends by time={} | R0-4 and U-6 ([P-ridtap-env])={} | U-3, U-4, U-5, A-2 and H-2 ([P-ridtap-recv])={} | no event bytes left in the kernel={} | longest hand-over {} us (QEMU says nothing about the CM5)\n",
        if pass { "PASS" } else { "FAIL" }, good, handed, last.tracked, replayed, absent, g2, h2, missing, queued, lost, FLOOD, overflow, timeout, fault, after, hook, limit, env, recv, clear, us
    ));
    pass
}
