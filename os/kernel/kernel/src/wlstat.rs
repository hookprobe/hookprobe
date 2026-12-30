// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Wi-Fi leaves and connected time, counted (Neuro doc 120, operator go 2026-12-27). BENCH ONLY (feature `wlstat`).
//!
//! With one radio there is no second receiver to see a forced disconnection or a jammer. What the access point does
//! see is its own stations leaving: how many at once, with which reason code, how many stayed, how many came back,
//! and whether the access point had just restarted its own radio. This module counts that per day and prints it. It
//! raises no event and no alarm, decides nothing, and nothing reads it but the console line.
//!
//! * A **group** starts with a leave and takes in every other station that leaves within [`WINDOW_S`] of that first
//!   leave. It closes when [`WINDOW_S`] have passed since its last leave. The day keeps its largest group.
//! * **Stayed** = the stations connected just before the group's first leave, minus those that left in it.
//! * **Back** = a station that joins again within [`WINDOW_S`] of its own leave.
//! * **Radio restart**: every stop of the access point and every firmware reload, counted where they happen (the
//!   driver), plus the self-heal's bounce by name. A restart ends every station's connected time without a leave
//!   (the firmware sends none), and marks a group that began within [`WINDOW_S`] after it or was open during it.
//! * **Reason codes**: the reason field of the firmware's leave event with the event's number (5 deauth, 6 deauth
//!   indication, 11 disassoc, 12 disassoc indication), the [`REASON_N`] most frequent pairs of the day.
//! * **Connected time** per station per day, in seconds, from its association to its leave or to a radio restart.
//! * A **day** is 24 h of uptime; the unit has no clock of its own to say more. A line also comes every hour.
#![cfg_attr(not(feature = "cm5"), allow(dead_code))]

/// Stations remembered at once (the access point serves fewer).
pub const STA_N: usize = 16;
/// Distinct (event, reason) pairs kept per day.
pub const REASON_N: usize = 8;
pub const WINDOW_S: u64 = 60;
pub const DAY_S: u64 = 86_400;

/// Kinds of radio restart.
pub const R_STOP: usize = 0;
pub const R_RELOAD: usize = 1;
pub const R_BOUNCE: usize = 2;

#[derive(Clone, Copy)]
struct Dev {
    mac: [u8; 6],
    used: bool,
    /// connected since (seconds), None = not connected
    since: Option<u64>,
    /// connected seconds of this day
    secs: u64,
    left_at: Option<u64>,
    in_group: bool,
    last: u64,
}
const DEV0: Dev = Dev { mac: [0; 6], used: false, since: None, secs: 0, left_at: None, in_group: false, last: 0 };

/// One group of leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    /// different stations that left in it
    pub size: u8,
    /// stations connected just before its first leave
    pub before: u8,
    /// of its stations, back within the window of their own leave
    pub back: u8,
    /// the access point restarted its radio within the window before it, or while it was open
    pub restart: bool,
    first: u64,
    last: u64,
}
const GROUP0: Group = Group { size: 0, before: 0, back: 0, restart: false, first: 0, last: 0 };

impl Group {
    pub fn stayed(&self) -> u8 {
        self.before.saturating_sub(self.size)
    }
}

#[derive(Clone, Copy)]
pub struct Day {
    pub leaves: u32,
    pub back: u32,
    /// leaves within the window after a radio restart
    pub after_restart: u32,
    /// stations whose connected time a radio restart ended (no leave event)
    pub cut_by_restart: u32,
    pub restarts: [u32; 3],
    /// (event number, reason code, count)
    pub reasons: [(u32, u32, u32); REASON_N],
    pub reasons_other: u32,
    /// groups of three or more stations: without and with a radio restart
    pub groups3: [u32; 2],
    pub largest: Group,
    pub peak_connected: u8,
}
const DAY0: Day = Day { leaves: 0, back: 0, after_restart: 0, cut_by_restart: 0, restarts: [0; 3], reasons: [(0, 0, 0); REASON_N], reasons_other: 0, groups3: [0; 2], largest: GROUP0, peak_connected: 0 };

pub struct Stat {
    dev: [Dev; STA_N],
    pub day: Day,
    pub day_no: u64,
    open: Option<Group>,
    last_restart: Option<u64>,
    /// stations that could not be remembered (table full of connected ones)
    pub untracked: u32,
}

impl Stat {
    pub const fn new() -> Stat {
        Stat { dev: [DEV0; STA_N], day: DAY0, day_no: 0, open: None, last_restart: None, untracked: 0 }
    }

    pub fn connected(&self) -> u8 {
        self.dev.iter().filter(|d| d.used && d.since.is_some()).count() as u8
    }

    /// The slot of `mac`: its own, else a free one, else the one not connected for the longest.
    fn slot(&mut self, mac: &[u8; 6], now: u64) -> Option<usize> {
        if let Some(i) = self.dev.iter().position(|d| d.used && d.mac == *mac) {
            return Some(i);
        }
        let i = self.dev.iter().position(|d| !d.used).or_else(|| (0..STA_N).filter(|&i| self.dev[i].since.is_none() && !self.dev[i].in_group).min_by_key(|&i| self.dev[i].last));
        match i {
            Some(i) => {
                self.dev[i] = Dev { mac: *mac, used: true, last: now, ..DEV0 };
                Some(i)
            }
            None => {
                self.untracked += 1;
                None
            }
        }
    }

    fn restarted_lately(&self, now: u64) -> bool {
        self.last_restart.is_some_and(|t| now.saturating_sub(t) <= WINDOW_S)
    }

    pub fn join(&mut self, mac: &[u8; 6], now: u64) {
        self.tick(now);
        let Some(i) = self.slot(mac, now) else { return };
        let d = &mut self.dev[i];
        d.last = now;
        if let Some(t) = d.left_at.take() {
            if now.saturating_sub(t) <= WINDOW_S {
                self.day.back += 1;
                if d.in_group {
                    if let Some(g) = self.open.as_mut() {
                        g.back += 1;
                    }
                }
            }
        }
        if d.since.is_none() {
            d.since = Some(now);
        }
        self.day.peak_connected = self.day.peak_connected.max(self.connected());
    }

    /// A leave event of the firmware: its event number and reason code.
    pub fn leave(&mut self, mac: &[u8; 6], event: u32, reason: u32, now: u64) {
        self.tick(now);
        let before = self.connected();
        self.day.leaves += 1;
        self.day.after_restart += self.restarted_lately(now) as u32;
        match self.day.reasons.iter_mut().find(|r| r.2 == 0 || (r.0 == event && r.1 == reason)) {
            Some(r) => *r = (event, reason, r.2 + 1),
            None => self.day.reasons_other += 1,
        }
        let slot = self.slot(mac, now);
        if let Some(i) = slot {
            let d = &mut self.dev[i];
            if let Some(s) = d.since.take() {
                d.secs += now.saturating_sub(s);
            }
            (d.left_at, d.last) = (Some(now), now);
        }
        if self.open.is_some_and(|g| now.saturating_sub(g.first) > WINDOW_S) {
            self.close();
        }
        let restart = self.restarted_lately(now);
        let g = self.open.get_or_insert(Group { before, restart, first: now, ..GROUP0 });
        g.last = now;
        match slot {
            Some(i) if self.dev[i].in_group => {}
            Some(i) => {
                self.dev[i].in_group = true;
                g.size += 1;
            }
            None => g.size += 1,
        }
    }

    /// The access point restarted its radio (`kind`: `R_STOP`, `R_RELOAD`, `R_BOUNCE`).
    pub fn restart(&mut self, kind: usize, now: u64) {
        self.tick(now);
        self.day.restarts[kind.min(2)] += 1;
        self.last_restart = Some(now);
        for d in self.dev.iter_mut().filter(|d| d.used) {
            if let Some(s) = d.since.take() {
                d.secs += now.saturating_sub(s);
                self.day.cut_by_restart += 1;
            }
        }
        if let Some(g) = self.open.as_mut() {
            g.restart = true;
        }
    }

    fn close(&mut self) -> Option<Group> {
        let g = self.open.take()?;
        if g.size >= 3 {
            self.day.groups3[g.restart as usize] += 1;
        }
        if g.size > self.day.largest.size {
            self.day.largest = g;
        }
        for d in self.dev.iter_mut() {
            d.in_group = false;
        }
        Some(g)
    }

    /// Time passes: a group closes when the window has passed since its last leave. Returns the group it closed.
    pub fn tick(&mut self, now: u64) -> Option<Group> {
        if self.open.is_some_and(|g| now.saturating_sub(g.last) > WINDOW_S) {
            return self.close();
        }
        None
    }

    /// Connected seconds of station slot `i` this day, counted up to `now`.
    pub fn secs(&self, i: usize, now: u64) -> Option<([u8; 6], u64, bool)> {
        let d = self.dev.get(i).filter(|d| d.used)?;
        Some((d.mac, d.secs + d.since.map_or(0, |s| now.saturating_sub(s)), d.since.is_some()))
    }

    /// The day is over at `boundary`: connected time is cut there (a station still connected goes on in the new
    /// day), the day's counts start again. The open group stays open.
    pub fn new_day(&mut self, boundary: u64) {
        for d in self.dev.iter_mut().filter(|d| d.used) {
            d.secs = 0;
            if d.since.is_some() {
                d.since = Some(boundary);
            }
        }
        self.day = DAY0;
        self.day.peak_connected = self.connected();
        self.day_no = boundary / DAY_S;
    }

    pub fn report(&self, label: &str, now: u64) {
        let (d, g) = (&self.day, &self.day.largest);
        arch_aarch64::_print(format_args!(
            " [WLSTAT] day {} {} | leaves={} back within {} s={} | largest group: {} stations left, {} stayed, {} back, radio restart={} | groups of 3 or more: {} without a radio restart, {} with one | radio restarts: stop={} (of these, heal bounce={}) reload={} | leaves within {} s after a restart={} stations cut by a restart={} | most connected at once={} not remembered={}\n",
            self.day_no, label, d.leaves, WINDOW_S, d.back, g.size, g.stayed(), g.back, g.restart, d.groups3[0], d.groups3[1], d.restarts[R_STOP], d.restarts[R_BOUNCE], d.restarts[R_RELOAD], WINDOW_S, d.after_restart, d.cut_by_restart, d.peak_connected, self.untracked
        ));
        arch_aarch64::_print(format_args!(" [WLSTAT] reasons (event/reason x count):"));
        for r in d.reasons.iter().filter(|r| r.2 != 0) {
            arch_aarch64::_print(format_args!(" {}/{} x{}", r.0, r.1, r.2));
        }
        arch_aarch64::_print(format_args!(" other x{}\n [WLSTAT] connected minutes:", d.reasons_other));
        for i in 0..STA_N {
            if let Some((m, s, on)) = self.secs(i, now) {
                arch_aarch64::_print(format_args!(" {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}={}{}", m[0], m[1], m[2], m[3], m[4], m[5], s / 60, if on { "+" } else { "" }));
            }
        }
        arch_aarch64::_print(format_args!(" (+ = connected now)\n"));
    }
}

// ---- the access point loop's calls -------------------------------------------------------------------------------
// (the driver exists on the device only)
#[cfg(feature = "cm5")]
pub use on_device::*;
#[cfg(feature = "cm5")]
mod on_device {
    use super::*;

    static mut S: Stat = Stat::new();
    static mut SEEN: (u32, u32) = (0, 0);
    static mut HOUR: u64 = 0;
    /// The last leave printed, and how often the same one came again.
    static mut LAST: ([u8; 6], u32, u32) = ([0; 6], 0, 0);
    static mut MORE: u32 = 0;

    fn with(now: u64) -> &'static mut Stat {
        // SAFETY: the access point loop runs on one core.
        let s = unsafe { &mut *core::ptr::addr_of_mut!(S) };
        // the driver's own counts of access point stops and firmware reloads: any new one is a radio restart
        let (stops, reloads) = arch_aarch64::cyw43::wl_restarts();
        let seen = unsafe { SEEN };
        if reloads != seen.1 {
            s.restart(R_RELOAD, now);
        } else if stops != seen.0 {
            s.restart(R_STOP, now);
        }
        unsafe { SEEN = (stops, reloads) };
        if now / DAY_S != s.day_no {
            let boundary = (now / DAY_S) * DAY_S;
            s.report("ended", boundary);
            s.new_day(boundary);
        }
        s
    }

    pub fn join(mac: &[u8; 6], now: u64) {
        with(now).join(mac, now);
    }

    /// A station left: the event number and reason code are the ones the driver kept from this leave event.
    pub fn leave(mac: &[u8; 6], now: u64) {
        let (event, reason) = arch_aarch64::cyw43::wl_last_leave();
        with(now).leave(mac, event, reason, now);
        // One line for a run of equal events: a reloaded radio sends up to 200 of them for one station, and a line is 5 ms
        // on the wire, in which the loop answers nobody.
        // SAFETY: the access point loop runs on one core.
        let (last, more) = unsafe { (&mut *core::ptr::addr_of_mut!(LAST), &mut *core::ptr::addr_of_mut!(MORE)) };
        if *last == (*mac, event, reason) {
            *more = more.saturating_add(1);
            return;
        }
        let before = core::mem::take(more);
        *last = (*mac, event, reason);
        arch_aarch64::_print(format_args!("   [WLSTAT] leave {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} event {} reason {} (the one before: {} more times)\n", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], event, reason, before));
    }

    /// The self-heal bounced the BSS (also counted as a stop by the driver; this names it).
    pub fn bounce(now: u64) {
        let s = with(now);
        s.day.restarts[R_BOUNCE] += 1;
    }

    /// From the loop's status beat.
    pub fn tick(now: u64) {
        let s = with(now);
        if let Some(g) = s.tick(now).filter(|g| g.size >= 2) {
            arch_aarch64::_print(format_args!("   [WLSTAT] group closed: {} stations left within {} s, {} stayed, {} back, radio restart={}\n", g.size, WINDOW_S, g.stayed(), g.back, g.restart));
        }
        if now / 3600 != unsafe { HOUR } {
            unsafe { HOUR = now / 3600 };
            s.report("so far", now);
        }
    }
}

/// `[P-wlstat]`: the counting on a made-up clock.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    let m = |i: u8| [2u8, 0, 0, 0, 0, i];
    // ---- a group of three of five, one back, no restart ----
    let mut s = Stat::new();
    for i in 1..=5 {
        s.join(&m(i), 100);
    }
    s.leave(&m(1), 6, 3, 1000);
    s.leave(&m(2), 6, 3, 1010);
    s.leave(&m(3), 12, 8, 1050);
    s.leave(&m(1), 6, 3, 1055); // the same station again: not a fourth
    s.join(&m(2), 1060); // back 50 s after its leave
    let open = s.tick(1110).is_none(); // 55 s after the last leave: still open
    let g = s.tick(1116);
    let group = open && g == Some(Group { size: 3, before: 5, back: 1, restart: false, first: 1000, last: 1055 }) && g.is_some_and(|g| g.stayed() == 2)
        && s.day.leaves == 4 && s.day.back == 1 && s.day.groups3 == [1, 0] && s.day.largest.size == 3;
    let reasons = s.day.reasons[0] == (6, 3, 3) && s.day.reasons[1] == (12, 8, 1) && s.day.reasons_other == 0;
    // connected time: station 1 from 100 to 1000, station 2 from 100 to 1010 and again from 1060, station 4 all along
    let t = |s: &Stat, i: u8, now: u64| (0..STA_N).find_map(|k| s.secs(k, now).filter(|x| x.0 == m(i))).map(|x| x.1);
    let time = t(&s, 1, 2000) == Some(900) && t(&s, 2, 2000) == Some(910 + 940) && t(&s, 4, 2000) == Some(1900) && s.connected() == 3;
    // ---- a leave 61 s after a group's first leave starts a new group; two stations are not a "group of 3" ----
    s.leave(&m(4), 6, 3, 3000);
    s.leave(&m(5), 6, 3, 3061);
    let _ = s.tick(4000);
    let split = s.day.groups3 == [1, 0] && s.day.largest.size == 3 && s.day.leaves == 6;
    // ---- a radio restart: connected time ends without a leave, the group after it is marked ----
    let mut r = Stat::new();
    for i in 1..=4 {
        r.join(&m(i), 100);
    }
    r.restart(R_RELOAD, 500);
    let cut = r.connected() == 0 && r.day.cut_by_restart == 4 && r.day.restarts == [0, 1, 0] && r.day.leaves == 0 && t(&r, 1, 9000) == Some(400);
    for i in 1..=4 {
        r.join(&m(i), 520);
    }
    r.leave(&m(1), 5, 15, 530);
    r.leave(&m(2), 5, 15, 531);
    r.leave(&m(3), 5, 15, 532);
    let gr = r.tick(600);
    let marked = gr.is_some_and(|g| g.size == 3 && g.restart && g.stayed() == 1) && r.day.groups3 == [0, 1] && r.day.after_restart == 3 && r.day.back == 0;
    // a group long after the restart is not marked; a restart while a group is open marks it
    for i in 1..=3 {
        r.join(&m(i), 700);
    }
    r.leave(&m(1), 6, 3, 2000);
    r.leave(&m(2), 6, 3, 2001);
    r.leave(&m(3), 6, 3, 2002);
    let late = r.tick(2100).is_some_and(|g| !g.restart) && r.day.groups3 == [1, 1];
    r.leave(&m(4), 6, 3, 3000);
    r.restart(R_STOP, 3010);
    let during = r.tick(3100).is_some_and(|g| g.restart && g.size == 1);
    // ---- the day ends: counts start again, a connected station goes on, its time is cut at the boundary ----
    let mut d = Stat::new();
    d.join(&m(1), DAY_S - 600);
    d.leave(&m(2), 6, 3, DAY_S - 10);
    let before_end = t(&d, 1, DAY_S) == Some(600) && d.day.leaves == 1;
    d.new_day(DAY_S);
    let day = before_end && d.day.leaves == 0 && d.day_no == 1 && d.day.peak_connected == 1 && t(&d, 1, DAY_S + 30) == Some(30);
    // ---- bounds: more stations than slots, more reason pairs than kept ----
    let mut b = Stat::new();
    for i in 0..STA_N as u8 + 4 {
        b.join(&m(i + 1), 100);
    }
    for i in 0..REASON_N as u32 + 3 {
        b.leave(&m(1), 6, 100 + i, 200);
    }
    let bounds = b.untracked == 4 && b.connected() == STA_N as u8 - 1 && b.day.reasons_other == 3 && b.day.reasons.iter().all(|x| x.2 == 1);
    let pass = group && reasons && time && split && cut && marked && late && during && day && bounds;
    arch_aarch64::_print(format_args!(
        " [P-wlstat] {} — Wi-Fi leaves and connected time, counted (Neuro doc 120; bench, no event and no alarm): three of five stations leave within 60 s, one is back, a repeated leave is not a fourth: group 3 left, 2 stayed, 1 back={} reason codes by event and reason={} connected seconds per station={} | a leave 61 s after a group's first leave starts a new group={} | a radio restart ends connected time without a leave={} and marks the group after it={} a group long after it is not marked={} a restart while a group is open marks it={} | at the day's end counts start again and a connected station goes on={} | more stations than slots and more reason pairs than kept are counted, not lost={}\n",
        if pass { "PASS" } else { "FAIL" }, group, reasons, time, split, cut, marked, late, during, day, bounds
    ));
    pass
}
