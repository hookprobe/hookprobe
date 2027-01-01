// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The bench Remote ID reader (kernel feature `ridtap`, never shipped; backlog R0-1 and R0-3). Each bounded excursion
//! reads ONE event of a Bluetooth or Wi-Fi scan from the shared IO page (`hal::ridtap`) with `rid_ingest::Ingest` and
//! exits back to the kernel with `SYS_EXIT_USER`. Every byte it reads came from a radio: a parser bug costs this server
//! (the kernel resets it and counts the event as unread), never the kernel.
//!
//! After `CMD_SETUP` it also counts the addresses of each scan pass by kind (`radio_environment::Environment`, R0-4) and
//! watches for our own network names on an address outside our own set (`own_name::Watch`, U-6). Both keep marked places
//! under the key of the setup, and no address and no foreign name; those too are gone at a reset.
//!
//! `receivers` reads ship positions, aircraft positions, a navigation module (U-3, U-4, U-5), light aircraft (A-2) and our own clients (H-2). Nothing but the kernel's
//! self-test hands it anything.
//!
//! The same program is the sensor-ingest service of the bench `sensorsvc` (`sensor.rs`, backlog I-1): the kernel loads a second
//! instance for it, with its own pages and address space, and neither instance can see the other's.
//!
//! The merged tracks (addresses, serial numbers, positions) stay in this server's .bss, expire there, and are gone at
//! a reset. What goes back is `hal::ridtap::Rec`: counts. Allocation-free.
#![no_std]
#![no_main]

use core::ptr::{read_volatile, write_volatile};
use hal::ridtap::*;
use radio_environment::{own_name, Environment, Event, Key};
use rid_ingest::{escan, hci, replay, Ingest, Track};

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

mod receivers;
mod sensor;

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

const _: () = assert!(CLASSES == radio_environment::CLASSES);

/// One counter for each source, since a pass closes every kind of address its counter knows.
struct Counting {
    env: [Environment; 2],
    watch: own_name::Watch<OWN_NAMES, OWN_ADDRESSES>,
    /// When the pass in progress began: the time of its first event.
    since: [Option<u64>; 2],
    r: Radio,
}

/// Valid when `COUNTING`.
static mut RADIO: core::mem::MaybeUninit<Counting> = core::mem::MaybeUninit::uninit();
static mut COUNTING: bool = false;

fn counting() -> Option<&'static mut Counting> {
    // SAFETY: as `ingest`.
    unsafe { COUNTING.then(|| (*core::ptr::addr_of_mut!(RADIO)).assume_init_mut()) }
}

fn set_up(input: &[u8]) -> Option<()> {
    let s = Setup::decode(input)?;
    let key = || Key::new(s.key.0, s.key.1);
    let env = || Environment::new(Default::default(), key(), SENSOR_ID, TIME_UNCERTAINTY_US).ok();
    let mut names: [&[u8]; OWN_NAMES] = [&[]; OWN_NAMES];
    let mut n = 0;
    for (len, name) in s.names.iter().take_while(|x| x.0 > 0) {
        names[n] = &name[..*len as usize];
        n += 1;
    }
    let watch = own_name::Watch::new(Default::default(), key(), &names[..n], &s.addresses[..s.n_addresses as usize]).ok()?;
    let c = Counting { env: [env()?, env()?], watch, since: [None; 2], r: Radio::default() };
    // SAFETY: as `ingest`.
    unsafe {
        (*core::ptr::addr_of_mut!(RADIO)).write(c);
        COUNTING = true;
    }
    Some(())
}

impl Counting {
    /// One event of the pass in progress.
    fn note(&mut self, source: Source, event: &[u8], t_us: u64) {
        let i = (source == Source::Escan) as usize;
        self.since[i].get_or_insert(t_us);
        if source == Source::Hci {
            hci::le_reports(event).for_each(|r| self.env[0].on_advertising_report(&r));
        } else if let Some(bss) = escan::bss_from_escan_result(event) {
            self.env[1].on_bss(&bss);
            if let Some(name) = escan::name_from_escan_result(event) {
                self.watch.on_network(name, &bss.bssid, bss.chanspec);
            }
        }
    }

    fn end(&mut self, source: Source, whole: bool, t_us: u64) {
        let i = (source == Source::Escan) as usize;
        let start = self.since[i].take().unwrap_or(t_us);
        if whole {
            let r = &mut self.r;
            r.passes[i] = r.passes[i].saturating_add(1);
            let of_source = |class: usize| (class >= 4) == (i == 1); // the first four kinds are Bluetooth's
            self.env[i].close(start, t_us, |e| match e {
                Event::Baseline(b) if of_source(b.class.index()) => r.baselines[i] = r.baselines[i].saturating_add(1),
                Event::Change(c) => {
                    r.changes[i] = r.changes[i].saturating_add(1);
                    r.last = [c.class.index() as u16, c.before, c.now, c.appeared.unwrap_or(0), c.vanished.unwrap_or(0)];
                }
                Event::Census(c) => (0..CLASSES).filter(|k| of_source(*k)).for_each(|k| r.seen[k] = c.seen[k].addresses),
                Event::Baseline(_) => {}
            });
            if i == 1 {
                self.watch.close(|_| {}); // what it says is in its counts
            }
        } else {
            self.r.given_up[i] = self.r.given_up[i].saturating_add(1);
            self.env[i].discard();
            if i == 1 {
                self.watch.discard();
            }
        }
    }

    fn counts(&mut self) -> Radio {
        let (s, cut) = (self.watch.stats(), |v: u64| v.min(u16::MAX as u64) as u16);
        (self.r.ours, self.r.outside) = (cut(s.ours), cut(s.outside));
        (self.r.said_outside, self.r.said_no_longer) = (cut(s.said_outside as u64), cut(s.said_no_longer as u64));
        self.r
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
        Source::ShipLine | Source::AirFrame | Source::NavBytes | Source::LightPacket | Source::OwnClient => 0,
    }
}

/// Valid when `SENSOR_READY`. Only the instance the kernel loads for `sensorsvc` is ever asked to fill it.
static mut SENSOR: core::mem::MaybeUninit<sensor::Service> = core::mem::MaybeUninit::uninit();
static mut SENSOR_READY: bool = false;

/// The sensor-ingest service (`hal::sensorsvc`): its setup, or one datagram.
fn sensor_call(cmd: u32) -> ! {
    use hal::sensorsvc::{Setup, CMD_SETUP, COUNTS_LEN, DATAGRAM_MAX, H_REPLY_LEN, REPLY_MAX, REPLY_OFF};
    let t_us = rd32(H_TIME_LO) as u64 | (rd32(H_TIME_HI) as u64) << 32;
    let n = (rd32(H_IN_LEN) as usize).min(DATAGRAM_MAX);
    // SAFETY: as in `_start`: nothing else runs, and the input ends before the replies.
    let input = unsafe { core::slice::from_raw_parts((IO + IN_OFF) as *const u8, n) };
    // SAFETY: one thread, one call at a time.
    let service = unsafe { &mut *core::ptr::addr_of_mut!(SENSOR) };
    if cmd == CMD_SETUP {
        let Some(s) = Setup::decode(input).and_then(|s| sensor::Service::new(&s, t_us)) else { exit(ST_BAD_CMD, 0) };
        service.write(s);
        unsafe { SENSOR_READY = true };
    }
    if !unsafe { SENSOR_READY } {
        exit(ST_BAD_CMD, 0);
    }
    // SAFETY: written above, or by an earlier call; a reset clears both.
    let service = unsafe { service.assume_init_mut() };
    let mut at = 0;
    let write = |at: usize, b: &[u8]| b.iter().enumerate().for_each(|(i, v)| unsafe { write_volatile((IO + at + i) as *mut u8, *v) });
    if cmd != CMD_SETUP {
        service.on_datagram(input, t_us, |d| {
            let fits = at + 2 + d.len() <= REPLY_MAX;
            if fits {
                write(REPLY_OFF + at, &(d.len() as u16).to_le_bytes());
                write(REPLY_OFF + at + 2, d);
                at += 2 + d.len();
            }
            fits
        });
    }
    write(OUT_OFF, &service.counts().encode());
    wr32(H_REPLY_LEN, at as u32);
    exit(ST_OK, COUNTS_LEN)
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    if rd32(H_MAGIC) != MAGIC {
        exit(ST_BAD_CMD, 0);
    }
    let cmd = rd32(H_CMD);
    match cmd {
        CMD_EVENT | CMD_REPLAY | CMD_SETUP | CMD_PASS_END => {}
        CMD_SPIN => loop {
            core::hint::spin_loop();
        },
        CMD_FAULT => {
            // this server's own code page, which it may not write
            unsafe { write_volatile(BASE as *mut u32, 0) };
            exit(ST_OK, 0)
        }
        hal::sensorsvc::CMD_SETUP | hal::sensorsvc::CMD_DATAGRAM => sensor_call(cmd),
        _ => exit(ST_BAD_CMD, 0),
    }
    let Some(source) = Source::from_u32(rd32(H_SOURCE)) else { exit(ST_BAD_CMD, 0) };
    let n = (rd32(H_IN_LEN) as usize).min(EVENT_MAX);
    // SAFETY: the kernel does not run while this server does, so nothing writes the page under this slice.
    let event = unsafe { core::slice::from_raw_parts((IO + IN_OFF) as *const u8, n) };
    let t_us = rd32(H_TIME_LO) as u64 | (rd32(H_TIME_HI) as u64) << 32;

    if cmd == CMD_SETUP && set_up(event).is_none() {
        exit(ST_BAD_CMD, 0);
    }
    if cmd == CMD_PASS_END {
        let Some(whole) = pass_end(event) else { exit(ST_BAD_CMD, 0) };
        if let Some(c) = counting() {
            c.end(source, whole, t_us);
        }
    }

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
    } else if cmd == CMD_EVENT && matches!(source, Source::ShipLine | Source::AirFrame | Source::NavBytes | Source::LightPacket | Source::OwnClient) {
        receivers::on(source, event, t_us);
        0
    } else if cmd == CMD_EVENT {
        if let Some(c) = counting() {
            c.note(source, event, t_us);
        }
        read(ing, source, event, t_us, |_| {})
    } else {
        0
    };
    rec.frames = found.min(255) as u8;
    if source == Source::Escan && matches!(cmd, CMD_EVENT | CMD_REPLAY) {
        rec.carried = carried(event);
    }
    rec.tracked = ing.tracked() as u8;
    let e = ing.ext_stats();
    rec.ext = [e.joined, e.truncated, e.too_long, e.evicted, e.timed_out, e.forgotten];
    rec.radio = counting().map(|c| c.counts()).unwrap_or_default();
    rec.decoded = receivers::counts();
    let b = rec.encode();
    for (i, v) in b.iter().enumerate() {
        unsafe { write_volatile((IO + OUT_OFF + i) as *mut u8, *v) };
    }
    exit(ST_OK, REC_LEN)
}
