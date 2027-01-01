// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # radio-environment
//!
//! Counts what a Bluetooth scan and a Wi-Fi scan see, by kind and never by sender, and
//! says when that changes. Backlog item R0-4: "radio-environment change records (counts
//! by type, no addresses)". Receive-only: it is fed what the scans already report.
//!
//! ## What it keeps, and what it does not
//!
//! An address is used once, to work out one of [`POSITIONS`] places in a set, with a
//! keyed hash ([`siphash24`]) under a key the caller supplies. The address is then
//! dropped. What is held is, for each [`Class`], a few sets of marked places; what is
//! handed on ([`Census`], [`Baseline`], [`Change`]) holds counts by class and nothing
//! worked out from one address.
//!
//! - Without the key, a marked place says nothing about an address.
//! - A marked place fits one address in every 512, so the sets cannot be turned back
//!   into a list of senders, with or without the key.
//! - With the key **and** the sets, someone can still test one address they already
//!   have: an unmarked place shows it was not seen, and a marked one that it probably
//!   was (wrong as often as places are marked, so 1 time in 25 with 20 of 512). The
//!   sets are therefore to be treated as personal data for as long as they are held.
//!   They are held in memory only, across scan passes, because that is what comparing
//!   passes needs; nothing in this crate writes them out or hands them on.
//! - The key should be drawn at start from the hardware generator and never stored, as
//!   the kernel does for its source keys. Once it is gone the sets say nothing.
//!
//! ## How a change is found
//!
//! The caller feeds every report of a scan pass and then calls [`Environment::close`].
//! The last [`Config::settle_windows`] passes are kept per class.
//!
//! - **Classes whose addresses stay** (a public or static Bluetooth address, a Wi-Fi
//!   network): a sender has *appeared* once it was seen in every one of those passes,
//!   and has *vanished* once it was seen in none of them. A scan misses senders all the
//!   time; one missed pass, or one sender seen in passing, is neither. When the two
//!   together reach the threshold against the state last reported, one [`Change`] says
//!   so, and that state becomes the new reference. Small changes add up until they
//!   reach it, so nothing is lost; the same number of other senders is a change too.
//! - **Classes whose addresses rotate by design** (private Bluetooth addresses): who is
//!   there cannot be followed, so only the count is. It has changed when the lowest
//!   count of those passes is above the reference by the threshold, or the highest is
//!   below it.
//!
//! ## What a record means
//!
//! "The number of addresses of this kind seen here changed", nothing more. It is an
//! Observation in the terms of the evidence schema: it names no device, no person and
//! no cause, and never opens an alert on its own.
//!
//! - **Addresses, not devices.** One device that changes its address is counted once
//!   per address, and one transmitter can send under as many addresses as it likes.
//! - Counts are estimates. Two addresses can share a place. A count is the number of
//!   places marked, raised by the number that share one on average ([`estimate`]): the
//!   same up to 23, a few more above. What appeared and vanished is not raised, so
//!   those two are low when many senders are present. Rarely, passers-by that fall on
//!   the same place in every pass are taken for one sender that stayed. A class with
//!   every place marked is reported as `at_least`.
//! - A Wi-Fi network that changes channel inside its band is not seen as a change.
//! - The thresholds are starting values. No real scan has been used to choose them.
//! - **Called only by the self-test of the kernel's bench feature `ridtap`**, with made-up
//!   passes. No live scan is counted: no driver reports the end of a pass yet.
//!
//! Sources: the address type values and the two bits that tell the kinds of random
//! address apart are as in Zephyr's `include/zephyr/bluetooth/addr.h` (Apache-2.0, read
//! 2026-12-25); the band field of a chanspec is as heqk's own `hal::ari` reads it on
//! CM5. SipHash-2-4 is written here after the kernel's `srckey.rs` and checked against
//! the 64 vectors of its authors' reference (`vectors.h`). No code from outside this
//! repository is here.
//!
//! `no_std`, no heap, no floating point.

use rf_evidence::{PrivacyClass, Provenance, Stage};
use rid_ingest::{AdvReport, Bss};

pub mod own_clients;
pub mod own_name;

/// Places in one set. An address marks one of them.
pub const POSITIONS: usize = 512;
const WORDS: usize = POSITIONS / 64;
/// The most scan passes a change may be asked to hold for.
pub const MAX_SETTLE_WINDOWS: usize = 4;
/// The fewest: with one pass, every missed sender would be a change.
pub const MIN_SETTLE_WINDOWS: usize = 2;
/// Number of classes.
pub const CLASSES: usize = 7;

/// Bluetooth address type of a report: a public address.
pub const BT_ADDR_PUBLIC: u8 = 0x00;
/// A random address; its two top bits say which kind.
pub const BT_ADDR_RANDOM: u8 = 0x01;
/// A public address the controller resolved a private one to.
pub const BT_ADDR_PUBLIC_IDENTITY: u8 = 0x02;
/// A random static address the controller resolved a private one to.
pub const BT_ADDR_RANDOM_IDENTITY: u8 = 0x03;
/// The band field of a chanspec.
pub const CHANSPEC_BAND_MASK: u16 = 0xC000;
pub const CHANSPEC_BAND_2G4: u16 = 0x0000;
pub const CHANSPEC_BAND_5G: u16 = 0xC000;

/// What is counted apart. A kind of address or a band, never a maker, a name or a
/// person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Bluetooth, public address.
    BtPublic,
    /// Bluetooth, random static address: fixed at least until the device restarts.
    BtStatic,
    /// Bluetooth, resolvable private address: changed by the device at intervals.
    BtResolvable,
    /// Bluetooth, non-resolvable private address: may change at any time.
    BtNonResolvable,
    /// A Wi-Fi network on 2.4 GHz.
    Wifi2G4,
    /// A Wi-Fi network on 5 GHz.
    Wifi5G,
    /// A Wi-Fi network whose band field is neither.
    WifiOther,
}

impl Class {
    pub const ALL: [Class; CLASSES] = [
        Class::BtPublic,
        Class::BtStatic,
        Class::BtResolvable,
        Class::BtNonResolvable,
        Class::Wifi2G4,
        Class::Wifi5G,
        Class::WifiOther,
    ];

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn name(self) -> &'static str {
        match self {
            Class::BtPublic => "bluetooth, public address",
            Class::BtStatic => "bluetooth, static address",
            Class::BtResolvable => "bluetooth, resolvable private address",
            Class::BtNonResolvable => "bluetooth, non-resolvable private address",
            Class::Wifi2G4 => "wi-fi network, 2.4 GHz",
            Class::Wifi5G => "wi-fi network, 5 GHz",
            Class::WifiOther => "wi-fi network, other band",
        }
    }

    /// Addresses of this class change by design, so who is there cannot be followed
    /// from one pass to the next and only the count is.
    pub const fn addresses_rotate(self) -> bool {
        matches!(self, Class::BtResolvable | Class::BtNonResolvable)
    }

    /// The class of a Bluetooth advertiser, from its address type and address (wire
    /// order, least significant byte first). `None` for an address type that carries no
    /// address to count (an anonymous advertisement) or that is not defined, and for a
    /// random address of the reserved kind.
    pub const fn of_bluetooth(addr_type: u8, addr: &[u8; 6]) -> Option<Class> {
        match addr_type {
            BT_ADDR_PUBLIC | BT_ADDR_PUBLIC_IDENTITY => Some(Class::BtPublic),
            BT_ADDR_RANDOM | BT_ADDR_RANDOM_IDENTITY => match addr[5] & 0xC0 {
                0xC0 => Some(Class::BtStatic),
                0x40 => Some(Class::BtResolvable),
                0x00 => Some(Class::BtNonResolvable),
                _ => None,
            },
            _ => None,
        }
    }

    /// The class of a Wi-Fi network, from the chanspec its scan result carries.
    pub const fn of_wifi(chanspec: u16) -> Class {
        match chanspec & CHANSPEC_BAND_MASK {
            CHANSPEC_BAND_2G4 => Class::Wifi2G4,
            CHANSPEC_BAND_5G => Class::Wifi5G,
            _ => Class::WifiOther,
        }
    }
}

/// SipHash-2-4 of `bytes` under the key `(k0, k1)`: a keyed hash whose output cannot be
/// told from random without the key.
pub fn siphash24(k0: u64, k1: u64, bytes: &[u8]) -> u64 {
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut v = [k0 ^ 0x736f_6d65_7073_6575, k1 ^ 0x646f_7261_6e64_6f6d, k0 ^ 0x6c79_6765_6e65_7261, k1 ^ 0x7465_6462_7974_6573];
    let (blocks, rest) = bytes.as_chunks::<8>();
    for block in blocks {
        let m = u64::from_le_bytes(*block);
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let mut last = [0u8; 8];
    last[..rest.len()].copy_from_slice(rest);
    let m = u64::from_le_bytes(last) | ((bytes.len() as u64 & 0xFF) << 56);
    v[3] ^= m;
    round(&mut v);
    round(&mut v);
    v[0] ^= m;
    v[2] ^= 0xFF;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// The key the places are worked out under. It has no `Debug` and cannot be read back.
#[derive(Clone, Copy)]
pub struct Key {
    k0: u64,
    k1: u64,
}

impl Key {
    /// Draw both halves from the hardware generator at start. With a fixed key, anyone
    /// who knows it can work out the place of an address.
    pub const fn new(k0: u64, k1: u64) -> Self {
        Key { k0, k1 }
    }
}

/// With `n` addresses, `POSITIONS * (1 - (1 - 1/POSITIONS)^n)` places are marked on
/// average. Entry `p` is the smallest `n` for which that is within half a place of `p`.
const ESTIMATE: [u16; POSITIONS + 1] = {
    let mut table = [0u16; POSITIONS + 1];
    let (m, one) = (POSITIONS as u64, 1u64 << 32);
    let mut empty = one; // the share of places still empty after n addresses, in 1/2^32
    let (mut n, mut occupied) = (0u16, 0usize);
    while occupied <= POSITIONS {
        let twice_expected = 2 * m * (one - empty);
        let twice_wanted = (2 * occupied as u64).saturating_sub(1) * one;
        if twice_expected >= twice_wanted || n == u16::MAX {
            table[occupied] = n;
            occupied += 1;
        } else {
            empty -= empty / m;
            n += 1;
        }
    }
    table
};

/// The number of addresses that mark `places` places on average. Equal to `places` up to
/// 23, more above, and 3546 when every one of the [`POSITIONS`] is marked, where it is a
/// floor and not an estimate.
pub const fn estimate(places: usize) -> u16 {
    ESTIMATE[if places > POSITIONS { POSITIONS } else { places }]
}

/// A set of marked places.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Set([u64; WORDS]);

impl Set {
    const EMPTY: Set = Set([0; WORDS]);

    fn mark(&mut self, place: usize) {
        self.0[place / 64] |= 1 << (place % 64);
    }

    fn marked(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }

    fn combine(&self, other: &Set, f: impl Fn(u64, u64) -> u64) -> Set {
        let mut out = Set::EMPTY;
        for (o, (a, b)) in out.0.iter_mut().zip(self.0.iter().zip(other.0.iter())) {
            *o = f(*a, *b);
        }
        out
    }

    fn and(&self, other: &Set) -> Set {
        self.combine(other, |a, b| a & b)
    }

    fn or(&self, other: &Set) -> Set {
        self.combine(other, |a, b| a | b)
    }

    fn without(&self, other: &Set) -> Set {
        self.combine(other, |a, b| a & !b)
    }

    fn count(&self) -> Count {
        let marked = self.marked();
        Count { addresses: ESTIMATE[marked], at_least: marked == POSITIONS }
    }
}

/// How many addresses of one class were seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    /// An estimate: see [`estimate`].
    pub addresses: u16,
    /// Every place is marked, so there were this many or more and how many more cannot
    /// be told.
    pub at_least: bool,
}

/// Why [`Environment::new`] refused a configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// `settle_windows` is outside [`MIN_SETTLE_WINDOWS`]..=[`MAX_SETTLE_WINDOWS`].
    SettleWindows,
    /// `min_change` is zero, or `min_change_pct` is over 100.
    Threshold,
}

/// Starting values, not measured operating points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Scan passes a difference must hold for: a sender has appeared when seen in all
    /// of them and vanished when seen in none.
    pub settle_windows: u8,
    /// The fewest addresses that must have appeared and vanished together (or, for a
    /// class whose addresses rotate, the smallest move of the count) for a change.
    pub min_change: u16,
    /// The same as a share of the reference, in percent. The larger of the two applies.
    pub min_change_pct: u8,
}

impl Default for Config {
    fn default() -> Self {
        Config { settle_windows: 3, min_change: 5, min_change_pct: 25 }
    }
}

/// The first level of a class, once enough passes have been seen. Not a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Baseline {
    pub class: Class,
    pub count: Count,
    pub window_start_us: u64,
    pub provenance: Provenance,
}

/// The addresses of one class seen here have changed against the state last reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
    pub class: Class,
    /// Addresses in the state last reported (an estimate).
    pub before: u16,
    /// Addresses now (an estimate).
    pub now: u16,
    /// Every place is marked now, so `now` is a floor.
    pub at_least: bool,
    /// Seen in every one of the last passes and not in the state last reported. `None`
    /// for a class whose addresses rotate. A lower bound: an address that shares a place
    /// with one already there is not counted.
    pub appeared: Option<u16>,
    /// In the state last reported and seen in none of the last passes. `None` for a
    /// class whose addresses rotate. A lower bound, for the same reason.
    pub vanished: Option<u16>,
    /// Start of the pass at whose end this was found.
    pub window_start_us: u64,
    pub provenance: Provenance,
}

/// What one scan pass saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Census {
    pub window_start_us: u64,
    pub window_us: u64,
    /// Addresses seen in this pass, by [`Class::index`].
    pub seen: [Count; CLASSES],
    /// Reports fed in this pass, counted or not.
    pub reports: u32,
    /// Of those, the ones with no address of a known kind to count.
    pub uncounted: u32,
    pub provenance: Provenance,
}

macro_rules! an_observation {
    ($($t:ty),*) => {$(
        impl $t {
            /// An Observation in the terms of the evidence schema.
            pub const fn stage(&self) -> Stage {
                Stage::Observation
            }

            /// Counts by class and nothing worked out from one address.
            pub const fn privacy_class(&self) -> PrivacyClass {
                PrivacyClass::PublicBroadcast
            }

            /// A count never raises a threat alert on its own. Always `false`.
            pub const fn raises_threat_alert_alone(&self) -> bool {
                false
            }

            /// A count names no device and no person. Always `false`.
            pub const fn establishes_identity(&self) -> bool {
                false
            }
        }
    )*};
}
an_observation!(Baseline, Change, Census);

/// What [`Environment::close`] hands on. For one pass: a [`Baseline`] or a [`Change`]
/// per class that has one, in the order of [`Class::ALL`], and the [`Census`] last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Baseline(Baseline),
    Change(Change),
    Census(Census),
}

#[derive(Clone, Copy)]
struct Tracker {
    /// The pass in progress.
    now: Set,
    /// The last passes closed, as a ring.
    past: [Set; MAX_SETTLE_WINDOWS],
    next: u8,
    held: u8,
    /// The state last reported: who was there (for a class whose addresses stay) and
    /// how many.
    reference: Option<(Set, u16)>,
}

impl Tracker {
    const EMPTY: Tracker = Tracker { now: Set::EMPTY, past: [Set::EMPTY; MAX_SETTLE_WINDOWS], next: 0, held: 0, reference: None };
}

/// The place an address marks. The same address in another class marks another.
fn place_of(key: &Key, class: Class, address: &[u8; 6]) -> usize {
    let mut input = [0u8; 7];
    input[0] = class.index() as u8;
    input[1..].copy_from_slice(address);
    (siphash24(key.k0, key.k1, &input) % POSITIONS as u64) as usize
}

/// One sensor's count of its radio surroundings.
#[derive(Clone)]
pub struct Environment {
    cfg: Config,
    key: Key,
    sensor_id: u32,
    time_uncertainty_us: u32,
    classes: [Tracker; CLASSES],
    reports: u32,
    uncounted: u32,
    windows: u64,
}

impl Environment {
    /// `sensor_id` and `time_uncertainty_us` go into every record's provenance.
    pub fn new(cfg: Config, key: Key, sensor_id: u32, time_uncertainty_us: u32) -> Result<Self, ConfigError> {
        if !(MIN_SETTLE_WINDOWS..=MAX_SETTLE_WINDOWS).contains(&(cfg.settle_windows as usize)) {
            return Err(ConfigError::SettleWindows);
        }
        if cfg.min_change == 0 || cfg.min_change_pct > 100 {
            return Err(ConfigError::Threshold);
        }
        Ok(Environment { cfg, key, sensor_id, time_uncertainty_us, classes: [Tracker::EMPTY; CLASSES], reports: 0, uncounted: 0, windows: 0 })
    }

    /// Scan passes closed so far.
    pub fn windows(&self) -> u64 {
        self.windows
    }

    /// Count one sender of `class` in the pass in progress. `address` is read once, to
    /// work out its place, and is not kept. The same address again changes nothing.
    pub fn note(&mut self, class: Class, address: &[u8; 6]) {
        self.reports = self.reports.saturating_add(1);
        self.classes[class.index()].now.mark(place_of(&self.key, class, address));
    }

    /// One Bluetooth advertiser, as heqk's scan holds it: its address type and address.
    pub fn on_bluetooth(&mut self, addr_type: u8, addr: &[u8; 6]) {
        match Class::of_bluetooth(addr_type, addr) {
            Some(class) => self.note(class, addr),
            None => {
                self.reports = self.reports.saturating_add(1);
                self.uncounted = self.uncounted.saturating_add(1);
            }
        }
    }

    /// One advertising report. A fragment counts like a whole report: it has the
    /// advertiser's address.
    pub fn on_advertising_report(&mut self, report: &AdvReport<'_>) {
        self.on_bluetooth(report.addr_type, &report.addr);
    }

    /// One Wi-Fi network of a scan.
    pub fn on_wifi(&mut self, bssid: &[u8; 6], chanspec: u16) {
        self.note(Class::of_wifi(chanspec), bssid);
    }

    /// One scanned network, as `rid-ingest` reads it out of a scan result.
    pub fn on_bss(&mut self, bss: &Bss<'_>) {
        self.on_wifi(&bss.bssid, bss.chanspec);
    }

    /// Give up the pass in progress: nothing of it is counted and nothing is compared.
    /// For a pass that did not run to its end, or ran with the radio busy elsewhere;
    /// closing such a pass would read as everything having vanished.
    pub fn discard(&mut self) {
        for t in self.classes.iter_mut() {
            t.now = Set::EMPTY;
        }
        (self.reports, self.uncounted) = (0, 0);
    }

    /// End the scan pass that ran from `start_us` to `end_us` and compare. See
    /// [`Event`] for what `sink` is called with.
    pub fn close(&mut self, start_us: u64, end_us: u64, mut sink: impl FnMut(Event)) {
        let provenance = Provenance { sensor_id: self.sensor_id, rx_time_us: end_us, time_uncertainty_us: self.time_uncertainty_us };
        let k = self.cfg.settle_windows as usize;
        let mut seen = [Count { addresses: 0, at_least: false }; CLASSES];
        for class in Class::ALL {
            let t = &mut self.classes[class.index()];
            seen[class.index()] = t.now.count();
            t.past[t.next as usize] = t.now;
            t.next = (t.next + 1) % k as u8;
            t.held = core::cmp::min(t.held + 1, k as u8);
            t.now = Set::EMPTY;
            if (t.held as usize) < k {
                continue;
            }
            let past = &t.past[..k];
            let threshold = |reference: usize| core::cmp::max(self.cfg.min_change as usize, reference * self.cfg.min_change_pct as usize / 100);

            if class.addresses_rotate() {
                let counts = past.iter().map(|s| s.count().addresses);
                let (low, high) = counts.fold((u16::MAX, 0), |(lo, hi), c| (lo.min(c), hi.max(c)));
                let level = ((low as u32 + high as u32) / 2) as u16;
                match t.reference {
                    None => {
                        t.reference = Some((Set::EMPTY, level));
                        let count = Count { addresses: level, at_least: past.iter().any(|s| s.count().at_least) };
                        sink(Event::Baseline(Baseline { class, count, window_start_us: start_us, provenance }));
                    }
                    Some((_, before)) => {
                        let by = threshold(before as usize);
                        if low as usize >= before as usize + by || high as usize + by <= before as usize {
                            t.reference = Some((Set::EMPTY, level));
                            let at_least = past.iter().any(|s| s.count().at_least);
                            sink(Event::Change(Change { class, before, now: level, at_least, appeared: None, vanished: None, window_start_us: start_us, provenance }));
                        }
                    }
                }
                continue;
            }

            let in_all = past.iter().fold(past[0], |acc, s| acc.and(s));
            let in_any = past.iter().fold(Set::EMPTY, |acc, s| acc.or(s));
            match t.reference {
                None => {
                    let count = in_all.count();
                    t.reference = Some((in_all, count.addresses));
                    sink(Event::Baseline(Baseline { class, count, window_start_us: start_us, provenance }));
                }
                Some((was, before)) => {
                    let (appeared, vanished) = (in_all.without(&was).marked(), was.without(&in_any).marked());
                    if appeared + vanished >= threshold(was.marked()) {
                        // what is left of the state reported, and what has come to stay
                        let settled = was.and(&in_any).or(&in_all);
                        let Count { addresses: now, at_least } = settled.count();
                        t.reference = Some((settled, now));
                        sink(Event::Change(Change {
                            class,
                            before,
                            now,
                            at_least,
                            appeared: Some(appeared as u16),
                            vanished: Some(vanished as u16),
                            window_start_us: start_us,
                            provenance,
                        }));
                    }
                }
            }
        }
        sink(Event::Census(Census {
            window_start_us: start_us,
            window_us: end_us.saturating_sub(start_us),
            seen,
            reports: self.reports,
            uncounted: self.uncounted,
            provenance,
        }));
        (self.reports, self.uncounted) = (0, 0);
        self.windows += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Key = Key::new(0x0123_4567_89AB_CDEF, 0x0F1E_2D3C_4B5A_6978);

    fn env(cfg: Config) -> Environment {
        Environment::new(cfg, KEY, 7, 250).unwrap()
    }

    #[test]
    fn every_class_has_a_name_of_its_own() {
        let names: std::collections::BTreeSet<&str> = Class::ALL.iter().map(|c| c.name()).collect();
        assert_eq!(names.len(), CLASSES);
        assert!(Class::ALL.iter().all(|c| c.name().starts_with(if c.index() < 4 { "bluetooth, " } else { "wi-fi network, " })));
    }

    /// The `n`th made-up address of a class. The two top bits of the last byte are what
    /// tells the kinds of random address apart.
    fn address(class: Class, n: u32) -> (u8, [u8; 6]) {
        let b = n.to_le_bytes();
        let (addr_type, top) = match class {
            Class::BtPublic => (BT_ADDR_PUBLIC, 0x12),
            Class::BtStatic => (BT_ADDR_RANDOM, 0xC5),
            Class::BtResolvable => (BT_ADDR_RANDOM, 0x45),
            Class::BtNonResolvable => (BT_ADDR_RANDOM, 0x05),
            _ => (0, 0x02),
        };
        (addr_type, [b[0], b[1], b[2], b[3], 0xA0 | class.index() as u8, top])
    }

    /// The first `n` numbers from `from` on whose addresses all mark different places
    /// under `key`. Two addresses share a place more often than one would guess (one
    /// scene of twenty in three has such a pair), so a test that expects exact counts
    /// has to pick its addresses.
    fn apart(key: Key, class: Class, from: u32, n: usize) -> Vec<u32> {
        let (mut taken, mut out) = ([false; POSITIONS], Vec::new());
        for number in from..from + 1_000_000 {
            let place = place_of(&key, class, &address(class, number).1);
            if !taken[place] {
                taken[place] = true;
                out.push(number);
                if out.len() == n {
                    break;
                }
            }
        }
        assert_eq!(out.len(), n, "the addresses do not spread over the places");
        out
    }

    /// Senders below this are picked to mark different places under [`KEY`]; from here
    /// on they are taken as they come and may share one with any other.
    const PICKED: u32 = 300;

    fn see(e: &mut Environment, class: Class, n: u32) {
        static APART: std::sync::OnceLock<Vec<Vec<u32>>> = std::sync::OnceLock::new();
        let apart = APART.get_or_init(|| Class::ALL.iter().map(|c| apart(KEY, *c, 0, PICKED as usize)).collect());
        let number = if n < PICKED { apart[class.index()][n as usize] } else { 1_000_000 + n };
        let (addr_type, addr) = address(class, number);
        match class {
            Class::Wifi2G4 => e.on_wifi(&addr, 0x1006),
            Class::Wifi5G => e.on_wifi(&addr, 0xD024),
            Class::WifiOther => e.on_wifi(&addr, 0x4001),
            _ => e.on_bluetooth(addr_type, &addr),
        }
    }

    /// One pass that sees `seen`, and what it reports apart from the census.
    fn pass(e: &mut Environment, seen: &[(Class, core::ops::Range<u32>)]) -> (Vec<Event>, Census) {
        for (class, range) in seen {
            for n in range.clone() {
                see(e, *class, n);
            }
        }
        let start = e.windows() * 1_000_000;
        let (mut events, mut census) = (Vec::new(), None);
        e.close(start, start + 400_000, |ev| match ev {
            Event::Census(c) => census = Some(c),
            other => {
                assert!(census.is_none(), "the census is the last event of a pass");
                events.push(other)
            }
        });
        (events, census.expect("every pass ends with a census"))
    }

    fn changes(events: &[Event]) -> Vec<Change> {
        events.iter().filter_map(|e| if let Event::Change(c) = e { Some(*c) } else { None }).collect()
    }

    fn baselines(events: &[Event]) -> Vec<Baseline> {
        events.iter().filter_map(|e| if let Event::Baseline(b) = e { Some(*b) } else { None }).collect()
    }

    #[test]
    fn a_bluetooth_address_is_classed_by_its_type_and_its_two_top_bits() {
        let a = |top: u8| [1, 2, 3, 4, 5, top];
        assert_eq!(Class::of_bluetooth(BT_ADDR_PUBLIC, &a(0xFF)), Some(Class::BtPublic));
        assert_eq!(Class::of_bluetooth(BT_ADDR_PUBLIC_IDENTITY, &a(0x00)), Some(Class::BtPublic));
        for addr_type in [BT_ADDR_RANDOM, BT_ADDR_RANDOM_IDENTITY] {
            assert_eq!(Class::of_bluetooth(addr_type, &a(0xC0)), Some(Class::BtStatic));
            assert_eq!(Class::of_bluetooth(addr_type, &a(0xFF)), Some(Class::BtStatic));
            assert_eq!(Class::of_bluetooth(addr_type, &a(0x40)), Some(Class::BtResolvable));
            assert_eq!(Class::of_bluetooth(addr_type, &a(0x7F)), Some(Class::BtResolvable));
            assert_eq!(Class::of_bluetooth(addr_type, &a(0x00)), Some(Class::BtNonResolvable));
            assert_eq!(Class::of_bluetooth(addr_type, &a(0x3F)), Some(Class::BtNonResolvable));
            assert_eq!(Class::of_bluetooth(addr_type, &a(0x80)), None, "the reserved kind");
        }
        for addr_type in [0x04, 0x7F, 0xFE, 0xFF] {
            assert_eq!(Class::of_bluetooth(addr_type, &a(0xC0)), None);
        }
    }

    #[test]
    fn a_network_is_classed_by_the_band_field_of_its_chanspec() {
        assert_eq!(Class::of_wifi(0x1006), Class::Wifi2G4); // channel 6, 20 MHz
        assert_eq!(Class::of_wifi(0xD024), Class::Wifi5G); // channel 36, 20 MHz
        assert_eq!(Class::of_wifi(0xE02A), Class::Wifi5G); // an 80 MHz block
        assert_eq!(Class::of_wifi(0x4001), Class::WifiOther);
        assert_eq!(Class::of_wifi(0x8001), Class::WifiOther);
    }

    #[test]
    fn classes_are_numbered_in_the_order_they_are_listed() {
        for (i, class) in Class::ALL.iter().enumerate() {
            assert_eq!(class.index(), i);
            assert!(!class.name().is_empty());
        }
        let rotating: Vec<Class> = Class::ALL.into_iter().filter(|c| c.addresses_rotate()).collect();
        assert_eq!(rotating, [Class::BtResolvable, Class::BtNonResolvable]);
    }

    #[test]
    fn the_estimate_is_the_places_for_small_counts_and_rises_above_them() {
        assert_eq!(estimate(0), 0);
        for places in 1..=23 {
            assert_eq!(estimate(places), places as u16);
        }
        assert_eq!(estimate(24), 25);
        assert_eq!(estimate(40), 42);
        for places in 1..=POSITIONS {
            assert!(estimate(places) > estimate(places - 1), "strictly rising at {places}");
            assert!(estimate(places) as usize >= places);
        }
        // half the places are marked by 512 * ln 2 = 354.9 addresses
        assert_eq!(estimate(POSITIONS / 2), 354);
        assert_eq!(estimate(POSITIONS), 3546);
        assert_eq!(estimate(POSITIONS + 1), estimate(POSITIONS));
    }

    #[test]
    fn a_bad_configuration_is_refused() {
        let ok = Config::default();
        for settle_windows in [0, 1, 5, 255] {
            assert_eq!(Environment::new(Config { settle_windows, ..ok }, KEY, 0, 0).err(), Some(ConfigError::SettleWindows));
        }
        assert_eq!(Environment::new(Config { min_change: 0, ..ok }, KEY, 0, 0).err(), Some(ConfigError::Threshold));
        assert_eq!(Environment::new(Config { min_change_pct: 101, ..ok }, KEY, 0, 0).err(), Some(ConfigError::Threshold));
        for settle_windows in 2..=4 {
            assert!(Environment::new(Config { settle_windows, ..ok }, KEY, 0, 0).is_ok());
        }
    }

    #[test]
    fn a_pass_counts_addresses_once_each_by_class() {
        let mut e = env(Config::default());
        // every address three times over, as a scan reports them
        for _ in 0..3 {
            for (class, n) in [(Class::BtPublic, 4), (Class::BtStatic, 2), (Class::BtResolvable, 9), (Class::Wifi2G4, 6), (Class::Wifi5G, 3)] {
                for i in 0..n {
                    see(&mut e, class, i);
                }
            }
        }
        e.on_bluetooth(0xFF, &[0; 6]); // an anonymous advertisement
        e.on_bluetooth(BT_ADDR_RANDOM, &[0, 0, 0, 0, 0, 0x80]); // the reserved kind
        let (events, census) = pass(&mut e, &[]);
        assert!(events.is_empty(), "nothing is reported before enough passes were seen");
        let counts: Vec<u16> = census.seen.iter().map(|c| c.addresses).collect();
        assert_eq!(counts, [4, 2, 9, 0, 6, 3, 0]);
        assert!(census.seen.iter().all(|c| !c.at_least));
        assert_eq!((census.reports, census.uncounted), (3 * 24 + 2, 2));
        assert_eq!((census.window_start_us, census.window_us), (0, 400_000));
        assert_eq!(census.provenance, Provenance { sensor_id: 7, rx_time_us: 400_000, time_uncertainty_us: 250 });

        // the next pass starts empty
        let (_, census) = pass(&mut e, &[]);
        assert!(census.seen.iter().all(|c| c.addresses == 0));
        assert_eq!((census.reports, census.uncounted), (0, 0));
    }

    #[test]
    fn the_same_address_in_two_classes_is_counted_in_each() {
        let mut e = env(Config::default());
        let addr = [9, 8, 7, 6, 5, 0xC4];
        e.on_bluetooth(BT_ADDR_PUBLIC, &addr);
        e.on_bluetooth(BT_ADDR_RANDOM, &addr);
        e.on_wifi(&addr, 0x1001);
        let (_, census) = pass(&mut e, &[]);
        let counts: Vec<u16> = census.seen.iter().map(|c| c.addresses).collect();
        assert_eq!(counts, [1, 1, 0, 0, 1, 0, 0]);
    }

    #[test]
    fn the_first_level_is_a_baseline_and_not_a_change() {
        let mut e = env(Config::default());
        let scene = [(Class::BtPublic, 0..6), (Class::BtResolvable, 0..12), (Class::Wifi2G4, 0..8)];
        for _ in 0..2 {
            assert!(pass(&mut e, &scene).0.is_empty());
        }
        let (events, _) = pass(&mut e, &scene);
        assert!(changes(&events).is_empty());
        let b = baselines(&events);
        assert_eq!(b.len(), CLASSES, "one per class, also for a class with nothing in it");
        let classes: Vec<Class> = b.iter().map(|b| b.class).collect();
        assert_eq!(classes, Class::ALL, "in the order of the classes");
        let counts: Vec<u16> = b.iter().map(|b| b.count.addresses).collect();
        assert_eq!(counts, [6, 0, 12, 0, 8, 0, 0]);
        assert!(b.iter().all(|b| b.window_start_us == 2_000_000 && b.provenance.rx_time_us == 2_400_000));
        // and never again
        for _ in 0..10 {
            assert!(pass(&mut e, &scene).0.is_empty());
        }
    }

    #[test]
    fn a_sender_seen_only_now_and_then_is_not_part_of_the_baseline() {
        let mut e = env(Config::default());
        pass(&mut e, &[(Class::Wifi5G, 0..10)]);
        pass(&mut e, &[(Class::Wifi5G, 0..7)]);
        let (events, _) = pass(&mut e, &[(Class::Wifi5G, 0..9)]);
        let b = baselines(&events);
        assert_eq!(b[Class::Wifi5G.index()].count.addresses, 7, "the ones seen in every pass");
    }

    #[test]
    fn a_steady_scene_reports_nothing_however_long() {
        let mut e = env(Config::default());
        let scene = [(Class::BtPublic, 0..10), (Class::BtStatic, 0..4), (Class::BtResolvable, 0..30), (Class::Wifi2G4, 0..20), (Class::Wifi5G, 0..15)];
        for i in 0..500 {
            let (events, _) = pass(&mut e, &scene);
            assert!(changes(&events).is_empty(), "pass {i}");
        }
        assert_eq!(e.windows(), 500);
    }

    #[test]
    fn one_missed_pass_is_not_a_change() {
        let mut e = env(Config::default());
        let scene = [(Class::Wifi2G4, 0..20)];
        for _ in 0..3 {
            pass(&mut e, &scene);
        }
        // a pass that saw nothing at all, then two that saw half
        for seen in [0..0, 0..10, 10..20, 0..20, 0..20] {
            let (events, _) = pass(&mut e, &[(Class::Wifi2G4, seen)]);
            assert!(changes(&events).is_empty());
        }
    }

    #[test]
    fn senders_seen_in_passing_are_not_a_change() {
        let mut e = env(Config::default());
        for _ in 0..3 {
            pass(&mut e, &[(Class::BtPublic, 0..10)]);
        }
        // eight others in each pass, never the same ones twice
        for i in 0..40u32 {
            let others = PICKED + i * 8..PICKED + i * 8 + 8;
            let (events, census) = pass(&mut e, &[(Class::BtPublic, 0..10), (Class::BtPublic, others)]);
            assert!(changes(&events).is_empty(), "pass {i}");
            assert!((15..=18).contains(&census.seen[0].addresses), "the census still shows them: {}", census.seen[0].addresses);
        }
    }

    #[test]
    fn new_senders_that_stay_are_a_change_once_they_have_stayed() {
        let mut e = env(Config::default());
        for _ in 0..3 {
            pass(&mut e, &[(Class::Wifi2G4, 0..10)]);
        }
        // six more arrive: over the threshold of five
        for _ in 0..2 {
            assert!(pass(&mut e, &[(Class::Wifi2G4, 0..16)]).0.is_empty(), "not before the third pass");
        }
        let (events, _) = pass(&mut e, &[(Class::Wifi2G4, 0..16)]);
        let c = changes(&events);
        assert_eq!(c.len(), 1);
        assert_eq!(
            c[0],
            Change {
                class: Class::Wifi2G4,
                before: 10,
                now: 16,
                at_least: false,
                appeared: Some(6),
                vanished: Some(0),
                window_start_us: 5_000_000,
                provenance: Provenance { sensor_id: 7, rx_time_us: 5_400_000, time_uncertainty_us: 250 },
            }
        );
        // it is said once; sixteen is the reference now
        for _ in 0..20 {
            assert!(pass(&mut e, &[(Class::Wifi2G4, 0..16)]).0.is_empty());
        }
    }

    #[test]
    fn senders_that_stay_away_are_a_change_once_they_have_stayed_away() {
        let mut e = env(Config::default());
        for _ in 0..3 {
            pass(&mut e, &[(Class::BtStatic, 0..12)]);
        }
        for _ in 0..2 {
            assert!(pass(&mut e, &[(Class::BtStatic, 0..5)]).0.is_empty());
        }
        let (events, _) = pass(&mut e, &[(Class::BtStatic, 0..5)]);
        let c = changes(&events);
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].class, c[0].before, c[0].now, c[0].appeared, c[0].vanished), (Class::BtStatic, 12, 5, Some(0), Some(7)));
    }

    #[test]
    fn as_many_others_is_a_change_though_the_count_is_the_same() {
        let mut e = env(Config::default());
        for _ in 0..3 {
            pass(&mut e, &[(Class::Wifi5G, 0..10)]);
        }
        let mut found = Vec::new();
        for _ in 0..3 {
            found.extend(changes(&pass(&mut e, &[(Class::Wifi5G, 5..15)]).0));
        }
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].before, found[0].now, found[0].appeared, found[0].vanished), (10, 10, Some(5), Some(5)));
    }

    #[test]
    fn small_changes_add_up_until_they_reach_the_threshold() {
        let mut e = env(Config::default());
        for _ in 0..3 {
            pass(&mut e, &[(Class::Wifi2G4, 0..10)]);
        }
        // one more sender every ten passes: nothing until the fifth has stayed
        let mut found = Vec::new();
        for extra in 1..=5u32 {
            for _ in 0..10 {
                let (events, _) = pass(&mut e, &[(Class::Wifi2G4, 0..10 + extra)]);
                found.extend(changes(&events).into_iter().map(|c| (extra, c)));
            }
        }
        assert_eq!(found.len(), 1);
        let (extra, c) = found[0];
        assert_eq!(extra, 5);
        assert_eq!((c.before, c.now, c.appeared, c.vanished), (10, 15, Some(5), Some(0)));
    }

    #[test]
    fn the_threshold_is_a_share_of_the_reference_when_that_is_larger() {
        let mut e = env(Config::default());
        // sixteen senders are all seen apart; a quarter of sixteen is four, and five still applies
        for _ in 0..3 {
            pass(&mut e, &[(Class::Wifi2G4, 0..16)]);
        }
        for _ in 0..5 {
            assert!(pass(&mut e, &[(Class::Wifi2G4, 0..20)]).0.is_empty(), "four more is under five");
        }
        // forty: a quarter is ten
        let mut e = env(Config { min_change: 1, ..Config::default() });
        let (mut baseline, mut found) = (0, Vec::new());
        for _ in 0..3 {
            if let Some(b) = baselines(&pass(&mut e, &[(Class::BtPublic, 0..40)]).0).first() {
                baseline = b.count.addresses;
            }
        }
        assert!((38..=44).contains(&baseline), "{baseline}");
        for _ in 0..5 {
            found.extend(changes(&pass(&mut e, &[(Class::BtPublic, 0..46)]).0));
        }
        assert!(found.is_empty(), "six more is under a quarter of forty");
        for _ in 0..3 {
            found.extend(changes(&pass(&mut e, &[(Class::BtPublic, 0..60)]).0));
        }
        assert_eq!(found.len(), 1);
        assert!(found[0].appeared.unwrap() >= 10 && found[0].appeared.unwrap() <= 20, "{:?}", found[0]);
        assert_eq!(found[0].vanished, Some(0));
    }

    #[test]
    fn rotating_addresses_are_followed_by_count_only() {
        let mut e = env(Config::default());
        // twenty devices that all show a new address in every pass
        let mut next = PICKED;
        let mut fresh = |n: u32| {
            let r = next..next + n;
            next += n;
            r
        };
        let mut b = Vec::new();
        for _ in 0..3 {
            b.extend(baselines(&pass(&mut e, &[(Class::BtResolvable, fresh(20))]).0));
        }
        let level = b[Class::BtResolvable.index()].count.addresses;
        assert!((18..=21).contains(&level), "{level}");
        for i in 0..50 {
            let (events, _) = pass(&mut e, &[(Class::BtResolvable, fresh(20))]);
            assert!(changes(&events).is_empty(), "pass {i}: every address is new and the count is the same");
        }
        // thirty of them
        let mut found = Vec::new();
        for _ in 0..3 {
            found.extend(changes(&pass(&mut e, &[(Class::BtResolvable, fresh(30))]).0));
        }
        assert_eq!(found.len(), 1);
        let c = found[0];
        assert!((c.class, c.before, c.appeared, c.vanished) == (Class::BtResolvable, level, None, None) && (27..=32).contains(&c.now), "{c:?}");
        // and down again
        let mut found = Vec::new();
        for _ in 0..3 {
            found.extend(changes(&pass(&mut e, &[(Class::BtResolvable, fresh(8))]).0));
        }
        assert_eq!(found.len(), 1);
        assert!((7..=8).contains(&found[0].now) && found[0].appeared.is_none() && found[0].vanished.is_none(), "{:?}", found[0]);
    }

    #[test]
    fn a_rotating_count_that_goes_up_and_down_is_not_a_change() {
        let mut e = env(Config::default());
        let mut next = PICKED;
        for i in 0..60u32 {
            let n = [20, 27, 14, 22, 18, 26][i as usize % 6];
            let (events, _) = pass(&mut e, &[(Class::BtNonResolvable, next..next + n)]);
            next += n;
            assert!(changes(&events).is_empty(), "pass {i}");
        }
    }

    #[test]
    fn a_discarded_pass_counts_for_nothing() {
        let mut e = env(Config::default());
        let scene = [(Class::Wifi2G4, 0..12), (Class::BtPublic, 0..6)];
        for _ in 0..3 {
            pass(&mut e, &scene);
        }
        for _ in 0..10 {
            // a pass that was cut short after two networks
            see(&mut e, Class::Wifi2G4, 0);
            see(&mut e, Class::Wifi2G4, 1);
            e.on_bluetooth(0xFF, &[0; 6]);
            e.discard();
            let (events, census) = pass(&mut e, &scene);
            assert!(events.is_empty());
            assert_eq!((census.reports, census.uncounted), (18, 0), "the discarded reports are not carried over");
        }
        assert_eq!(e.windows(), 13);
    }

    #[test]
    fn a_class_with_every_place_marked_says_at_least() {
        let mut e = env(Config { settle_windows: 2, ..Config::default() });
        let crowd = [(Class::BtResolvable, PICKED..20_000u32), (Class::Wifi2G4, PICKED..20_000u32)];
        let (_, census) = pass(&mut e, &crowd);
        for class in [Class::BtResolvable, Class::Wifi2G4] {
            assert_eq!(census.seen[class.index()], Count { addresses: estimate(POSITIONS), at_least: true });
        }
        assert_eq!(census.seen[Class::BtPublic.index()], Count { addresses: 0, at_least: false });
        let (events, _) = pass(&mut e, &crowd);
        let b = baselines(&events);
        assert!(b[Class::BtResolvable.index()].count.at_least && b[Class::Wifi2G4.index()].count.at_least);
        // from a few to a crowd
        let mut e = env(Config { settle_windows: 2, ..Config::default() });
        for _ in 0..2 {
            pass(&mut e, &[(Class::Wifi2G4, 0..4)]);
        }
        pass(&mut e, &crowd[1..]);
        let c = changes(&pass(&mut e, &crowd[1..]).0);
        assert_eq!((c.len(), c[0].before, c[0].now, c[0].at_least), (1, 4, estimate(POSITIONS), true));
    }

    #[test]
    fn the_order_of_the_reports_in_a_pass_does_not_matter() {
        let run = |reverse: bool| {
            let mut e = env(Config::default());
            let mut out = Vec::new();
            for p in 0..12u32 {
                let mut reports: Vec<(Class, u32)> = Vec::new();
                for class in Class::ALL {
                    let n = 5 + (p / 4) * 6 + class.index() as u32;
                    reports.extend((0..n).map(|i| (class, i)));
                    reports.extend((0..3).map(|i| (class, PICKED + p * 3 + i)));
                }
                if reverse {
                    reports.reverse();
                }
                for (class, n) in reports {
                    see(&mut e, class, n);
                }
                e.close(p as u64 * 1_000_000, p as u64 * 1_000_000 + 300_000, |ev| out.push(ev));
            }
            out
        };
        let forward = run(false);
        assert!(forward == run(true));
        assert!(forward.iter().any(|e| matches!(e, Event::Change(_))), "the scene has changes in it");
    }

    #[test]
    fn what_is_handed_on_does_not_depend_on_the_key_or_on_which_addresses() {
        // each time, ten senders per class that mark different places under that key
        let run = |key: Key, from: u32| {
            let mut e = Environment::new(Config::default(), key, 7, 250).unwrap();
            let mut out = Vec::new();
            for p in 0..12u64 {
                let n = if p < 6 { 4 } else { 10 };
                for class in [Class::BtPublic, Class::Wifi5G] {
                    for number in &apart(key, class, from, 10)[..n] {
                        let (addr_type, addr) = address(class, *number);
                        if class == Class::BtPublic { e.on_bluetooth(addr_type, &addr) } else { e.on_wifi(&addr, 0xD024) }
                    }
                }
                e.close(p * 1_000_000, p * 1_000_000 + 300_000, |ev| out.push(ev));
            }
            out
        };
        let first = run(KEY, 0);
        assert_eq!(first.iter().filter(|e| matches!(e, Event::Change(c) if c.appeared == Some(6) && c.now == 10)).count(), 2);
        assert!(first == run(Key::new(1, 2), 0), "another key");
        assert!(first == run(KEY, 7_000), "other addresses");
        assert!(first == run(Key::new(0xFFFF_FFFF_FFFF_FFFF, 0), 123_456), "both");
    }

    #[test]
    fn a_record_is_an_observation_that_names_nothing_and_alerts_on_nothing() {
        let mut e = env(Config::default());
        let mut seen = (0, 0, 0);
        for p in 0..9 {
            let n = if p < 3 { 5 } else { 20 };
            let (events, census) = pass(&mut e, &[(Class::BtPublic, 0..n)]);
            assert!(census.stage() == Stage::Observation && census.privacy_class() == PrivacyClass::PublicBroadcast);
            assert!(!census.raises_threat_alert_alone() && !census.establishes_identity());
            seen.0 += 1;
            for ev in events {
                match ev {
                    Event::Baseline(b) => {
                        assert!(b.stage() == Stage::Observation && b.privacy_class() == PrivacyClass::PublicBroadcast);
                        assert!(!b.raises_threat_alert_alone() && !b.establishes_identity());
                        seen.1 += 1;
                    }
                    Event::Change(c) => {
                        assert!(c.stage() == Stage::Observation && c.privacy_class() == PrivacyClass::PublicBroadcast);
                        assert!(!c.raises_threat_alert_alone() && !c.establishes_identity());
                        seen.2 += 1;
                    }
                    Event::Census(_) => unreachable!(),
                }
            }
        }
        assert_eq!(seen, (9, CLASSES, 1));
    }

    #[test]
    fn the_whole_state_is_small_and_fixed() {
        // seven classes, each the pass in progress, four past and the reference
        assert!(core::mem::size_of::<Environment>() <= 7 * 6 * (POSITIONS / 8) + 256, "{}", core::mem::size_of::<Environment>());
        // what is handed on has no room for an address per sender
        assert!(core::mem::size_of::<Change>() <= 56, "{}", core::mem::size_of::<Change>());
        assert!(core::mem::size_of::<Baseline>() <= 40, "{}", core::mem::size_of::<Baseline>());
    }
}
