// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bench `ridtap` (backlog R0-1 and R0-3, never shipped): what the Bluetooth and Wi-Fi scans receive, on its way to
//! `el0-ridtap`, which runs `os/rf/rid-ingest`. Shared by the drivers' side (`arch_aarch64::ridtap`), the kernel's
//! side (`kernel/src/ridtap.rs`) and the server.
//!
//! - The slice rules: which bytes of a driver's buffer are one event. Lengths only; nothing from the air is read.
//! - The rings: whole events, in order, one ring for each source so that neither can push the other out. An event that
//!   does not fit is dropped whole and counted; a handed-over event is cleared from the ring.
//! - The call ABI. The server answers with COUNTS: no address, serial number, position or network name goes back.
//! - Scan passes (backlog R0-4 and U-6): a pass's end travels in the ring behind its events, and a pass that lost one is
//!   marked, so that it is given up and not read as senders having vanished.
//! - `elements`: the element walk the server uses to say whether a scan result carried a vendor element at all.

/// Where an event came from (the ABI's `H_SOURCE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Source {
    /// One HCI event, from the event code on.
    Hci = 1,
    /// One `brcmf_escan_result_le`.
    Escan = 2,
    /// One Wi-Fi management frame. No driver delivers these: only the self-test's replay uses it.
    NanFrame = 3,
    /// One line of text of a receiver for ship positions (backlog U-3). No driver: self-test only.
    ShipLine = 4,
    /// One 14-byte frame of a receiver at 1090 MHz (U-4). No driver: self-test only.
    AirFrame = 5,
    /// Bytes of a navigation module's serial line, cut anywhere (U-5). No driver: self-test only.
    NavBytes = 6,
    /// One packet of a receiver at 868 MHz, from its length on (use-case matrix A-2). No driver: self-test only.
    LightPacket = 7,
    /// One thing that happened to a client of our own access point: a `CLIENT_*` byte and its address (H-2). The Wi-Fi
    /// driver hands none over: self-test only.
    OwnClient = 8,
}

pub const CLIENT_JOINED: u8 = 1;
pub const CLIENT_LEFT: u8 = 2;
/// The node itself is about to send every client away (the address is not read).
pub const CLIENT_OWN_DOING: u8 = 3;
/// Only time has passed (the address is not read).
pub const CLIENT_TIME: u8 = 4;
pub const CLIENT_LEN: usize = 7;

impl Source {
    pub fn from_u32(v: u32) -> Option<Source> {
        match v {
            1 => Some(Source::Hci),
            2 => Some(Source::Escan),
            3 => Some(Source::NanFrame),
            4 => Some(Source::ShipLine),
            5 => Some(Source::AirFrame),
            6 => Some(Source::NavBytes),
            7 => Some(Source::LightPacket),
            8 => Some(Source::OwnClient),
            _ => None,
        }
    }
}

// ---- slice rules ----

/// HCI LE Meta event code.
pub const EV_LE_META: u8 = 0x3E;

/// The whole LE Meta event at the start of `buf` (the driver's packet, already cut to its received length), or `None`
/// for another event or one whose own length runs past what was received.
pub fn le_meta(buf: &[u8]) -> Option<&[u8]> {
    if buf.len() < 2 || buf[0] != EV_LE_META {
        return None;
    }
    buf.get(..2 + buf[1] as usize)
}

/// Bytes of `brcmf_event` before its data, and of `brcmf_escan_result_le` before its first BSS.
const EVENT_HDR: usize = 72;
const ESCAN_FIXED: usize = 12;
/// The event status of a partial scan result: one BSS follows.
const STATUS_PARTIAL: u32 = 8;

/// The scan result in a `WLC_E_ESCAN_RESULT` event at `ev` of the receive buffer `rx`, of which `received` bytes are
/// this frame's. `None` for the scan's end or when not even the fixed part arrived. Never past `received`: the buffer
/// holds an older frame's bytes behind it.
pub fn escan_partial(rx: &[u8], ev: usize, status: u32, received: usize) -> Option<&[u8]> {
    let at = ev.checked_add(EVENT_HDR)?;
    let end = received.min(rx.len());
    if status != STATUS_PARTIAL || at.checked_add(ESCAN_FIXED)? > end {
        return None;
    }
    Some(&rx[at..end])
}

// ---- rings ----

/// The largest event taken: the access point's receive buffer.
pub const EVENT_MAX: usize = 2048;

/// How long the Bluetooth boot scan may hold up the boot. Without a limit of its own it would run for as long as
/// somebody advertises, because every packet restarts its count of silent reads. Chosen, not measured.
pub const SCAN_US: u64 = 10_000_000;

/// The Bluetooth scan that began at `start` has used up its time.
pub fn scan_over(start: u64, now: u64) -> bool {
    now.saturating_sub(start) >= SCAN_US
}

/// Length (2 bytes) and receive time (8 bytes) in front of each event.
const REC_HDR: usize = 10;

/// A byte ring of whole events. One producer and one consumer on one core (ARCHITECTURE.md, concurrency invariant).
pub struct Ring<const N: usize> {
    buf: [u8; N],
    head: usize,
    used: usize,
    pub queued: u32,
    /// Events not taken because the ring had no room (or the event is larger than `EVENT_MAX`).
    pub lost: u32,
    /// Most bytes in use at once.
    pub peak: usize,
}

impl<const N: usize> Default for Ring<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Ring<N> {
    pub const fn new() -> Self {
        Ring { buf: [0; N], head: 0, used: 0, queued: 0, lost: 0, peak: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.used == 0
    }

    fn put(&mut self, b: &[u8]) {
        let at = (self.head + self.used) % N;
        let first = b.len().min(N - at);
        self.buf[at..at + first].copy_from_slice(&b[..first]);
        self.buf[..b.len() - first].copy_from_slice(&b[first..]);
        self.used += b.len();
    }

    fn look(&self, off: usize, out: &mut [u8]) {
        for (i, o) in out.iter_mut().enumerate() {
            *o = self.buf[(self.head + off + i) % N];
        }
    }

    /// Queue one event; false = dropped whole and counted.
    pub fn push(&mut self, event: &[u8], t_us: u64) -> bool {
        if event.len() > EVENT_MAX || self.used + REC_HDR + event.len() > N {
            self.lost = self.lost.saturating_add(1);
            return false;
        }
        self.put(&(event.len() as u16).to_le_bytes());
        self.put(&t_us.to_le_bytes());
        self.put(event);
        self.queued = self.queued.saturating_add(1);
        self.peak = self.peak.max(self.used);
        true
    }

    /// The receive time of the oldest event.
    pub fn next_time(&self) -> Option<u64> {
        if self.is_empty() {
            return None;
        }
        let mut t = [0u8; 8];
        self.look(2, &mut t);
        Some(u64::from_le_bytes(t))
    }

    /// Take the oldest event into `out`: its length and receive time. Its bytes are cleared from the ring.
    pub fn pop(&mut self, out: &mut [u8; EVENT_MAX]) -> Option<(usize, u64)> {
        let t = self.next_time()?;
        let mut l = [0u8; 2];
        self.look(0, &mut l);
        let n = (u16::from_le_bytes(l) as usize).min(EVENT_MAX);
        self.look(REC_HDR, &mut out[..n]);
        for i in 0..REC_HDR + n {
            self.buf[(self.head + i) % N] = 0;
        }
        self.head = (self.head + REC_HDR + n) % N;
        self.used -= REC_HDR + n;
        Some((n, t))
    }

    /// Whether no event byte is left anywhere in the ring.
    pub fn is_clear(&self) -> bool {
        self.used == 0 && self.buf.iter().all(|&b| b == 0)
    }
}

/// The end of a scan pass in a ring: one byte, 1 = every event of the pass was queued. No event is that short (an LE Meta
/// event has 2 bytes or more, a scan result 12).
pub fn pass_end(event: &[u8]) -> Option<bool> {
    match event {
        [whole] => Some(*whole == 1),
        _ => None,
    }
}

impl<const N: usize> Ring<N> {
    /// Queue the end of a pass. `lost_before`: `lost` at the end of the pass before; returns the value for the next. An
    /// end that does not fit counts as lost itself, so the pass it runs into is given up too.
    pub fn end_pass(&mut self, whole: bool, lost_before: u32, t_us: u64) -> u32 {
        let whole = whole && self.lost == lost_before;
        let lost = self.lost;
        self.push(&[whole as u8], t_us);
        lost
    }
}

pub const BT_RING: usize = 8 * 1024;
pub const WIFI_RING: usize = 16 * 1024;

/// Both rings.
pub struct Tap {
    pub bt: Ring<BT_RING>,
    pub wifi: Ring<WIFI_RING>,
}

impl Default for Tap {
    fn default() -> Self {
        Self::new()
    }
}

impl Tap {
    pub const fn new() -> Self {
        Tap { bt: Ring::new(), wifi: Ring::new() }
    }

    /// The oldest event of the two rings (Bluetooth first at the same time): source, length, receive time.
    pub fn pop(&mut self, out: &mut [u8; EVENT_MAX]) -> Option<(Source, usize, u64)> {
        let bt = match (self.bt.next_time(), self.wifi.next_time()) {
            (None, None) => return None,
            (Some(b), Some(w)) => b <= w,
            (b, None) => b.is_some(),
            (None, Some(_)) => false,
        };
        if bt {
            self.bt.pop(out).map(|(n, t)| (Source::Hci, n, t))
        } else {
            self.wifi.pop(out).map(|(n, t)| (Source::Escan, n, t))
        }
    }
}

// ---- the server's window and call ABI ----

pub const BASE_QEMU: usize = 0xBF00_0000;
/// The upper half of the third private 2 MiB block (`mmu_cm5::AS_WINDOW` with arch `httplens`, which `ridtap` turns
/// on). `el0-httplens` ends in the lower half.
pub const BASE_CM5: usize = 0x1_4050_0000;
/// Room for the sensor-ingest service too (`hal::sensorsvc`): its channel's cryptography is most of the image and the stack.
pub const IMAGE_MAX: usize = 0x6_0000;
pub const STACK_OFF: usize = IMAGE_MAX;
pub const STACK_SIZE: usize = 0x1_8000;
pub const IO_OFF: usize = STACK_OFF + STACK_SIZE;
pub const IO_SIZE: usize = 0x1000;
pub const WINDOW_END: usize = IO_OFF + IO_SIZE;
const _: () = assert!(BASE_CM5 + WINDOW_END <= 0x1_4060_0000, "el0-ridtap leaves the third 2 MiB block");
#[cfg(any(test, feature = "httplens"))]
const _: () = assert!(crate::httplensabi::BASE_CM5 + crate::httplensabi::WINDOW_END <= BASE_CM5, "el0-ridtap overlaps el0-httplens");

pub const H_MAGIC: usize = 0; // u32 "HQRT"
pub const H_CMD: usize = 4;
pub const H_IN_LEN: usize = 8;
pub const H_STATUS: usize = 12;
pub const H_OUT_LEN: usize = 16;
pub const H_SOURCE: usize = 20;
/// Receive time in microseconds, one monotonic clock for all sources (u64 in two halves).
pub const H_TIME_LO: usize = 24;
pub const H_TIME_HI: usize = 28;
/// `CMD_REPLAY`: which step of `rid_ingest::replay::STEPS` this event is.
pub const H_STEP: usize = 32;
pub const MAGIC: u32 = u32::from_le_bytes(*b"HQRT");

pub const IN_OFF: usize = 0x40;
pub const OUT_OFF: usize = 0xC00;
const _: () = assert!(IN_OFF + EVENT_MAX <= OUT_OFF && OUT_OFF + REC_LEN <= IO_SIZE);

/// Read one event.
pub const CMD_EVENT: u32 = 1;
/// Self-test: read one event and compare each track with the one the replay expects.
pub const CMD_REPLAY: u32 = 2;
/// Start counting (R0-4) and watching for our own names (U-6): the input is a `Setup`.
pub const CMD_SETUP: u32 = 5;
/// The scan pass of `H_SOURCE` is over; the input is what `pass_end` reads.
pub const CMD_PASS_END: u32 = 6;
/// Self-test: never return (the watchdog has to stop it).
pub const CMD_SPIN: u32 = 3;
/// Self-test: touch memory the server has no right to.
pub const CMD_FAULT: u32 = 4;

pub const ST_OK: u32 = 0;
pub const ST_BAD_CMD: u32 = 2;
pub const ST_PANIC: u32 = 0xFFFF_FFFF;

/// Transmitters the server follows at once.
pub const TRACKS: usize = 16;

/// What a Wi-Fi scan result carried.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Carried {
    /// Not a scan result (a Bluetooth event).
    #[default]
    NotAsked = 0,
    /// The record could not be read (an unknown version, or lengths past what was received).
    Refused = 1,
    /// Readable, without a well-formed element list.
    NoElements = 2,
    /// Elements, none of them vendor-specific.
    NoVendor = 3,
    /// A vendor-specific element, none with Remote ID.
    Vendor = 4,
    RemoteId = 5,
}

/// Room for our own network names and the addresses they are served from.
pub const OWN_NAMES: usize = 2;
pub const OWN_ADDRESSES: usize = 4;
const NAME_MAX: usize = 32;

/// What the server needs before it can count: the key its sets are kept under, and which networks are ours. The key has
/// to be drawn from the hardware generator at start and never stored. No `Debug`: it holds the key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Setup {
    pub key: (u64, u64),
    /// Length and bytes; a length of 0 ends the list.
    pub names: [(u8, [u8; NAME_MAX]); OWN_NAMES],
    pub addresses: [[u8; 6]; OWN_ADDRESSES],
    pub n_addresses: u8,
}

pub const SETUP_LEN: usize = 16 + OWN_NAMES * (1 + NAME_MAX) + 1 + OWN_ADDRESSES * 6;

impl Setup {
    /// `None` = a list or a name is too long, or there is no name.
    pub fn new(key: (u64, u64), names: &[&[u8]], addresses: &[[u8; 6]]) -> Option<Setup> {
        if names.is_empty() || names.len() > OWN_NAMES || addresses.len() > OWN_ADDRESSES {
            return None;
        }
        let mut s = Setup { key, names: [(0, [0; NAME_MAX]); OWN_NAMES], addresses: [[0; 6]; OWN_ADDRESSES], n_addresses: addresses.len() as u8 };
        for (to, name) in s.names.iter_mut().zip(names) {
            if name.is_empty() || name.len() > NAME_MAX {
                return None;
            }
            to.0 = name.len() as u8;
            to.1[..name.len()].copy_from_slice(name);
        }
        s.addresses[..addresses.len()].copy_from_slice(addresses);
        Some(s)
    }

    pub fn encode(&self) -> [u8; SETUP_LEN] {
        let mut b = [0u8; SETUP_LEN];
        b[..8].copy_from_slice(&self.key.0.to_le_bytes());
        b[8..16].copy_from_slice(&self.key.1.to_le_bytes());
        let mut at = 16;
        for (len, name) in &self.names {
            b[at] = *len;
            b[at + 1..at + 1 + NAME_MAX].copy_from_slice(name);
            at += 1 + NAME_MAX;
        }
        b[at] = self.n_addresses;
        for (i, a) in self.addresses.iter().enumerate() {
            b[at + 1 + 6 * i..at + 7 + 6 * i].copy_from_slice(a);
        }
        b
    }

    pub fn decode(b: &[u8]) -> Option<Setup> {
        if b.len() != SETUP_LEN {
            return None;
        }
        let half = |at: usize| b[at..at + 8].iter().rev().fold(0u64, |v, x| v << 8 | *x as u64);
        let mut s = Setup { key: (half(0), half(8)), names: [(0, [0; NAME_MAX]); OWN_NAMES], addresses: [[0; 6]; OWN_ADDRESSES], n_addresses: 0 };
        let mut at = 16;
        for name in s.names.iter_mut() {
            name.0 = b[at];
            name.1.copy_from_slice(&b[at + 1..at + 1 + NAME_MAX]);
            at += 1 + NAME_MAX;
        }
        s.n_addresses = b[at];
        for (i, a) in s.addresses.iter_mut().enumerate() {
            a.copy_from_slice(&b[at + 1 + 6 * i..at + 7 + 6 * i]);
        }
        (s.names[0].0 != 0 && s.names.iter().all(|n| n.0 as usize <= NAME_MAX) && s.n_addresses as usize <= OWN_ADDRESSES).then_some(s)
    }
}

/// Kinds of address the counter tells apart (`radio_environment::CLASSES`; the server checks that they agree).
pub const CLASSES: usize = 7;
const RADIO_WORDS: usize = 8 + 5 + 4 + CLASSES;

/// What the server has counted since `CMD_SETUP`. Counts by kind of address, never by sender; pairs are Bluetooth, Wi-Fi.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Radio {
    /// Passes compared, and passes given up because they were not whole.
    pub passes: [u16; 2],
    pub given_up: [u16; 2],
    /// First levels and changes said.
    pub baselines: [u16; 2],
    pub changes: [u16; 2],
    /// The last change: its kind, the count before and now, how many appeared and vanished.
    pub last: [u16; 5],
    /// Networks with one of our names, on one of our addresses and on an address outside our own set.
    pub ours: u16,
    pub outside: u16,
    /// Times "our network name on an address outside our own set" was said, and that it had stopped.
    pub said_outside: u16,
    pub said_no_longer: u16,
    /// The last pass: addresses seen, by kind.
    pub seen: [u16; CLASSES],
}

impl Radio {
    fn words(&self) -> [u16; RADIO_WORDS] {
        let mut w = [0u16; RADIO_WORDS];
        for (i, pair) in [self.passes, self.given_up, self.baselines, self.changes].iter().enumerate() {
            w[2 * i..2 * i + 2].copy_from_slice(pair);
        }
        w[8..13].copy_from_slice(&self.last);
        w[13..17].copy_from_slice(&[self.ours, self.outside, self.said_outside, self.said_no_longer]);
        w[17..].copy_from_slice(&self.seen);
        w
    }

    fn from_words(w: &[u16; RADIO_WORDS]) -> Radio {
        let pair = |i: usize| [w[2 * i], w[2 * i + 1]];
        let mut r = Radio { passes: pair(0), given_up: pair(1), baselines: pair(2), changes: pair(3), ours: w[13], outside: w[14], said_outside: w[15], said_no_longer: w[16], ..Radio::default() };
        r.last.copy_from_slice(&w[8..13]);
        r.seen.copy_from_slice(&w[17..]);
        r
    }
}

const DECODED_WORDS: usize = 4 + 4 + 6 + 5 + 8;

/// What the server read from the sources no driver has yet. Counts and states: no sender, no place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    /// Ships: position reports read, lines refused, senders followed, implausible tracks.
    pub ship: [u16; 4],
    /// Aircraft: frames read, frames refused, places made from a pair, implausible tracks.
    pub air: [u16; 4],
    /// Navigation module: messages read, frames refused, changes said; then what is said now, 0 = nothing yet:
    /// reception (1 usual, 2 gain and carrier fell, 3 gain fell and carrier rose, 4 other), fix and antenna (1 no, 2 yes).
    pub nav: [u16; 6],
    /// Light aircraft and drones at 868 MHz: packets read, packets refused, places followed, senders followed, implausible
    /// tracks.
    pub light: [u16; 5],
    /// Our own clients: joins, leaves, leaves of clients that were not connected, returns, "they keep dropping" said, its
    /// end said, whether it stands (0 or 1), windows set aside for what the node did itself.
    pub own: [u16; 8],
}

impl Decoded {
    fn words(&self) -> [u16; DECODED_WORDS] {
        let mut w = [0u16; DECODED_WORDS];
        w[..4].copy_from_slice(&self.ship);
        w[4..8].copy_from_slice(&self.air);
        w[8..14].copy_from_slice(&self.nav);
        w[14..19].copy_from_slice(&self.light);
        w[19..].copy_from_slice(&self.own);
        w
    }

    fn from_words(w: &[u16; DECODED_WORDS]) -> Decoded {
        let mut d = Decoded::default();
        d.ship.copy_from_slice(&w[..4]);
        d.air.copy_from_slice(&w[4..8]);
        d.nav.copy_from_slice(&w[8..14]);
        d.light.copy_from_slice(&w[14..19]);
        d.own.copy_from_slice(&w[19..]);
        d
    }
}

/// The server's answer to one event. Counts only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rec {
    /// Remote ID frames found in this event.
    pub frames: u8,
    pub carried: Carried,
    /// `CMD_REPLAY`: every track equalled the expected one, and there were as many.
    pub as_expected: bool,
    /// Transmitters followed after this event.
    pub tracked: u8,
    /// The fragment joiner since the server started: joined, truncated, too long, evicted, timed out, forgotten.
    pub ext: [u32; 6],
    /// All zero before `CMD_SETUP`.
    pub radio: Radio,
    pub decoded: Decoded,
}

const REC_RADIO: usize = 4 + 6 * 4;
const REC_DECODED: usize = REC_RADIO + 2 * RADIO_WORDS;
pub const REC_LEN: usize = REC_DECODED + 2 * DECODED_WORDS;

impl Rec {
    pub fn encode(&self) -> [u8; REC_LEN] {
        let mut b = [0u8; REC_LEN];
        b[0] = self.frames;
        b[1] = self.carried as u8;
        b[2] = self.as_expected as u8;
        b[3] = self.tracked;
        for (i, v) in self.ext.iter().enumerate() {
            b[4 + 4 * i..8 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        for (i, v) in self.radio.words().iter().enumerate() {
            b[REC_RADIO + 2 * i..REC_RADIO + 2 + 2 * i].copy_from_slice(&v.to_le_bytes());
        }
        for (i, v) in self.decoded.words().iter().enumerate() {
            b[REC_DECODED + 2 * i..REC_DECODED + 2 + 2 * i].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// The kernel's side; `None` = not a record this server can have written.
    pub fn decode(b: &[u8]) -> Option<Rec> {
        if b.len() != REC_LEN || b[2] > 1 || b[3] as usize > TRACKS {
            return None;
        }
        let carried = match b[1] {
            0 => Carried::NotAsked,
            1 => Carried::Refused,
            2 => Carried::NoElements,
            3 => Carried::NoVendor,
            4 => Carried::Vendor,
            5 => Carried::RemoteId,
            _ => return None,
        };
        let mut ext = [0u32; 6];
        for (i, v) in ext.iter_mut().enumerate() {
            *v = u32::from_le_bytes([b[4 + 4 * i], b[5 + 4 * i], b[6 + 4 * i], b[7 + 4 * i]]);
        }
        let mut w = [0u16; RADIO_WORDS];
        for (i, v) in w.iter_mut().enumerate() {
            *v = u16::from_le_bytes([b[REC_RADIO + 2 * i], b[REC_RADIO + 1 + 2 * i]]);
        }
        let radio = Radio::from_words(&w);
        if radio.last[0] as usize >= CLASSES {
            return None;
        }
        let mut w = [0u16; DECODED_WORDS];
        for (i, v) in w.iter_mut().enumerate() {
            *v = u16::from_le_bytes([b[REC_DECODED + 2 * i], b[REC_DECODED + 1 + 2 * i]]);
        }
        Some(Rec { frames: b[0], carried, as_expected: b[2] == 1, tracked: b[3], ext, radio, decoded: Decoded::from_words(&w) })
    }
}

/// Used by the server only: what an element list holds, as far as "is a vendor element there" goes. An empty list or
/// one whose lengths do not add up is `NoElements`.
pub fn elements(ies: &[u8]) -> Carried {
    let (mut i, mut vendor) = (0usize, false);
    while i < ies.len() {
        let Some(&len) = ies.get(i + 1) else { return Carried::NoElements };
        let next = i + 2 + len as usize;
        if next > ies.len() {
            return Carried::NoElements;
        }
        vendor |= ies[i] == 0xDD;
        i = next;
    }
    match (ies.is_empty(), vendor) {
        (true, _) => Carried::NoElements,
        (_, true) => Carried::Vendor,
        _ => Carried::NoVendor,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{vec, vec::Vec};

    #[test]
    fn only_a_whole_le_meta_event_is_taken() {
        // an advertising report (made up), with bytes of an older event behind it in the driver's buffer
        let mut buf = vec![0x3E, 5, 0x02, 1, 3, 1, 9];
        buf.extend_from_slice(&[0xAA; 20]);
        assert_eq!(le_meta(&buf), Some(&buf[..7]));
        assert_eq!(le_meta(&buf[..6]), None, "cut short");
        assert_eq!(le_meta(&[0x0E, 4, 1, 0x0C, 0x20, 0]), None, "Command Complete");
        assert_eq!(le_meta(&[0x3E]), None);
        assert_eq!(le_meta(&[0x3E, 0]), Some(&[0x3E, 0][..]));
        let mut longest = vec![0x3E, 255];
        longest.extend_from_slice(&[7; 255]);
        assert_eq!(le_meta(&longest).map(<[u8]>::len), Some(257));
    }

    #[test]
    fn a_scan_result_never_reaches_past_the_received_bytes() {
        let rx: Vec<u8> = (0..400).map(|i| i as u8).collect();
        assert_eq!(escan_partial(&rx, 20, 8, 200), Some(&rx[92..200]));
        assert_eq!(escan_partial(&rx, 20, 8, 5000), Some(&rx[92..400]));
        assert_eq!(escan_partial(&rx, 20, 0, 200), None, "the scan's end");
        assert_eq!(escan_partial(&rx, 20, 4, 200), None);
        assert_eq!(escan_partial(&rx, 20, 8, 103), None);
        assert_eq!(escan_partial(&rx, 20, 8, 104).map(<[u8]>::len), Some(12));
        assert_eq!(escan_partial(&rx, usize::MAX, 8, 200), None);
        assert_eq!(escan_partial(&rx, usize::MAX - 75, 8, 200), None);
    }

    #[test]
    fn events_come_out_whole_in_order_and_leave_nothing_behind() {
        let mut r: Ring<300> = Ring::new();
        let mut out = [0u8; EVENT_MAX];
        // sizes that move the wrap point through header and body
        for round in 0..500u32 {
            let a = vec![round as u8 | 1; (round % 97) as usize];
            let b = vec![0x55; (round % 31) as usize];
            assert!(r.push(&a, round as u64) && r.push(&b, u64::MAX - round as u64));
            assert_eq!(r.next_time(), Some(round as u64));
            assert_eq!(r.pop(&mut out), Some((a.len(), round as u64)));
            assert_eq!(&out[..a.len()], &a[..]);
            assert_eq!(r.pop(&mut out), Some((b.len(), u64::MAX - round as u64)));
            assert_eq!(&out[..b.len()], &b[..]);
            assert!(r.is_clear());
        }
        assert_eq!(r.pop(&mut out), None);
        assert_eq!((r.queued, r.lost), (1000, 0));
    }

    #[test]
    fn a_full_ring_drops_the_new_event_whole_and_counts_it() {
        let mut r: Ring<100> = Ring::new();
        let mut out = [0u8; EVENT_MAX];
        assert!(r.push(&[1; 40], 1)); // 50 bytes
        assert!(r.push(&[2; 40], 2)); // 100: exactly full
        assert!(!r.push(&[], 3));
        assert_eq!((r.queued, r.lost, r.peak), (2, 1, 100));
        assert_eq!(r.pop(&mut out), Some((40, 1)));
        assert!(!r.push(&[3; 41], 4), "one byte too many");
        assert!(r.push(&[4; 40], 5));
        assert_eq!(r.pop(&mut out), Some((40, 2)));
        assert_eq!(&out[..40], &[2; 40]);
        assert_eq!(r.pop(&mut out), Some((40, 5)));
        assert_eq!(&out[..40], &[4; 40]);
        assert!(r.is_clear());
        let mut big: Ring<8192> = Ring::new();
        assert!(big.push(&[1; EVENT_MAX], 1));
        assert!(!big.push(&[1; EVENT_MAX + 1], 1));
        assert_eq!(big.lost, 1);
    }

    #[test]
    fn a_flood_of_one_source_costs_the_other_nothing_and_time_orders_both() {
        let mut t = Tap::new();
        for i in 0..1000 {
            t.bt.push(&[7; 45], 10 + i);
        }
        assert!(t.bt.lost > 0);
        assert!(t.wifi.push(&[9; 600], 5) && t.wifi.push(&[8; 600], 11));
        assert_eq!(t.wifi.lost, 0);
        let mut out = [0u8; EVENT_MAX];
        assert_eq!(t.pop(&mut out), Some((Source::Escan, 600, 5)));
        assert_eq!(t.pop(&mut out), Some((Source::Hci, 45, 10)));
        assert_eq!(t.pop(&mut out), Some((Source::Hci, 45, 11)), "Bluetooth first at the same time");
        assert_eq!(t.pop(&mut out), Some((Source::Escan, 600, 11)));
        let mut n = 0;
        while t.pop(&mut out).is_some() {
            n += 1;
        }
        assert_eq!(n, t.bt.queued - 2);
        assert!(t.bt.is_clear() && t.wifi.is_clear());
    }

    #[test]
    fn a_record_survives_the_trip_and_a_wrong_one_is_refused() {
        let r = Rec { frames: 2, carried: Carried::RemoteId, as_expected: true, tracked: 16, ext: [1, 2, 3, 4, 5, u32::MAX], radio: Radio::default(), decoded: Decoded::default() };
        let b = r.encode();
        assert_eq!(Rec::decode(&b), Some(r));
        for (at, bad) in [(1, 6), (2, 2), (3, 17)] {
            let mut x = b;
            x[at] = bad;
            assert_eq!(Rec::decode(&x), None);
        }
        assert_eq!(Rec::decode(&b[..REC_LEN - 1]), None);
        for s in [Source::Hci, Source::Escan, Source::NanFrame] {
            assert_eq!(Source::from_u32(s as u32), Some(s));
        }
        assert_eq!(Source::from_u32(0), None);
    }

    #[test]
    fn the_absent_vendor_element_is_told_from_no_elements() {
        assert_eq!(elements(&[]), Carried::NoElements);
        assert_eq!(elements(&[0, 2, b'a', b'b', 1, 1, 0x82]), Carried::NoVendor);
        assert_eq!(elements(&[0, 0, 0xDD, 4, 1, 2, 3, 4]), Carried::Vendor);
        assert_eq!(elements(&[0xDD, 4, 1, 2, 3]), Carried::NoElements, "runs past the list");
        assert_eq!(elements(&[0, 0, 0xDD]), Carried::NoElements, "no length byte");
    }

    #[test]
    fn a_steady_trickle_of_packets_cannot_hold_the_scan_open() {
        // five packets a second never leave the 60 silent reads that would end the scan
        let start = 7_000_000;
        let packets = (0..4000u64).take_while(|i| !scan_over(start, start + i * 200_000)).count();
        assert_eq!(packets, 50);
        assert!(!scan_over(start, start + SCAN_US - 1) && scan_over(start, start + SCAN_US));
        assert!(!scan_over(start, 0), "a clock behind the start is no reason to stop");
    }

    #[test]
    fn a_pass_that_lost_an_event_is_marked_and_the_next_one_is_not() {
        let mut r: Ring<64> = Ring::new();
        let mut out = [0u8; EVENT_MAX];
        let mut take = |r: &mut Ring<64>| r.pop(&mut out).map(|(n, _)| pass_end(&out[..n]));
        assert!(r.push(&[0x3E, 0], 1));
        let lost = r.end_pass(true, 0, 2);
        assert_eq!((take(&mut r), take(&mut r), take(&mut r)), (Some(None), Some(Some(true)), None), "an event is no end");
        assert!(!r.push(&[0; 60], 3), "too large for this ring");
        let lost = r.end_pass(true, lost, 4);
        assert_eq!(take(&mut r), Some(Some(false)));
        let lost = r.end_pass(true, lost, 5);
        assert_eq!(take(&mut r), Some(Some(true)));
        // an end that finds no room: the pass it runs into is given up as well
        assert!(r.push(&[7; 50], 6));
        let lost = r.end_pass(true, lost, 7);
        assert_eq!((take(&mut r), take(&mut r)), (Some(None), None));
        let lost = r.end_pass(true, lost, 8);
        assert_eq!(take(&mut r), Some(Some(false)));
        r.end_pass(false, lost, 9);
        assert_eq!(take(&mut r), Some(Some(false)), "the driver said the scan did not finish");
    }

    #[test]
    fn a_setup_survives_the_trip_and_a_bad_one_is_refused() {
        let s = Setup::new((1, u64::MAX - 2), &[b"HP-TEST", &[b'x'; 32]], &[[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]]).unwrap();
        let b = s.encode();
        assert!(Setup::decode(&b) == Some(s));
        assert!(Setup::decode(&b[1..]).is_none());
        for (at, v) in [(16, 0), (16, 33), (16 + 33, 33), (16 + 66, OWN_ADDRESSES as u8 + 1)] {
            let mut bad = b;
            bad[at] = v;
            assert!(Setup::decode(&bad).is_none(), "byte {at} = {v}");
        }
        assert!(Setup::new((0, 0), &[], &[]).is_none() && Setup::new((0, 0), &[b""], &[]).is_none() && Setup::new((0, 0), &[&[0; 33]], &[]).is_none());
        assert!(Setup::new((0, 0), &[b"a", b"b", b"c"], &[]).is_none() && Setup::new((0, 0), &[b"a"], &[[0; 6]; OWN_ADDRESSES + 1]).is_none());
    }

    #[test]
    fn the_counts_survive_the_trip() {
        let mut w = [0u16; RADIO_WORDS];
        w.iter_mut().enumerate().for_each(|(i, v)| *v = 0x100 * i as u16 + 3);
        w[8] = 6;
        let mut d = [0u16; DECODED_WORDS];
        d.iter_mut().enumerate().for_each(|(i, v)| *v = 0xFFFF - 0x101 * i as u16);
        let rec = Rec { radio: Radio::from_words(&w), decoded: Decoded::from_words(&d), ..Rec::default() };
        assert_eq!((rec.radio.words(), rec.decoded.words()), (w, d));
        assert_eq!(Rec::decode(&rec.encode()), Some(rec));
        w[8] = CLASSES as u16;
        assert_eq!(Rec::decode(&Rec { radio: Radio::from_words(&w), ..Rec::default() }.encode()), None);
    }
}
