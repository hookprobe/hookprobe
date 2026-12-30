// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bench feature `conn6` (operator go 2026-12-29): the limit for new IPv6 TCP connections, **report only**. For IPv4, more than
//! `ratelimit::DEFAULT_NEW_CONN_PPS` (400) in a second from one source are dropped (rule 114). IPv6 has no such limit. This
//! counts what it would do: rule 154 when a source goes over it, and for each source the most in one second, so that a limit
//! can be chosen from measured traffic.
//!
//! - **Nothing is dropped, and nothing here can drop:** the module returns no verdict.
//! - It has a table of its own, so it does not touch the IPv4 limit's.
//! - A device of the home is counted by its hardware address, whatever IPv6 addresses it uses; an internet source by its /64.

use crate::ratelimit::DEFAULT_NEW_CONN_PPS as LIMIT;
macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

const ROWS: usize = 64;
/// One event for a source in this time.
const AGAIN_S: u64 = 600;

#[derive(Clone, Copy)]
struct Row {
    key: u64,
    attr: u32,
    /// Start of the second being counted, in clock ticks.
    from: u64,
    now: u32,
    /// The most in one second.
    most: u32,
    /// What the IPv4 limit would have dropped.
    over: u64,
    /// When the last event was raised, in ticks; 0 = never.
    told: u64,
}
const FREE: Row = Row { key: 0, attr: 0, from: 0, now: 0, most: 0, over: 0, told: 0 };

pub struct Table {
    rows: [Row; ROWS],
    /// Sources that took the place of another one.
    replaced: u64,
}

impl Table {
    pub const fn new() -> Self {
        Table { rows: [FREE; ROWS], replaced: 0 }
    }
    /// A new connection from `key` at `t` (`hz` ticks a second). `true`: raise the event.
    fn syn(&mut self, key: u64, attr: u32, t: u64, hz: u64) -> bool {
        if key == 0 {
            return false;
        }
        let at = self.rows.iter().position(|r| r.key == key).unwrap_or_else(|| {
            // the one that was quiet for the longest time; a free row is the quietest
            let i = (0..ROWS).min_by_key(|i| (self.rows[*i].key != 0, self.rows[*i].from)).unwrap_or(0);
            self.replaced += (self.rows[i].key != 0) as u64;
            self.rows[i] = Row { key, from: t, ..FREE };
            i
        });
        let r = &mut self.rows[at];
        r.attr = attr;
        if t.wrapping_sub(r.from) >= hz {
            (r.from, r.now) = (t, 0);
        }
        r.now = r.now.saturating_add(1);
        r.most = r.most.max(r.now);
        if r.now as u64 <= LIMIT {
            return false;
        }
        r.over += 1;
        let tell = r.told == 0 || t.wrapping_sub(r.told) >= AGAIN_S * hz;
        if tell {
            r.told = t.max(1);
        }
        tell && attr != 0
    }
}

static mut TABLE: Table = Table::new();
fn table() -> &'static mut Table {
    // SAFETY: the packet path and the status line run on one core; no reference outlives a call.
    unsafe { &mut *core::ptr::addr_of_mut!(TABLE) }
}

/// A new IPv6 TCP connection was asked for. `attr` = what the event names (0: count only).
pub fn syn(key: u64, attr: u32) {
    if table().syn(key, attr, crate::clock::ticks(), crate::clock::freq().max(1)) {
        crate::rules::conn6_event(attr);
    }
}

/// For the status lines: the source with the most new connections in one second, and what the limit would have dropped.
pub fn status() {
    let t = table();
    let top = t.rows.iter().max_by_key(|r| r.most).copied().unwrap_or(FREE);
    let (n, over) = t.rows.iter().filter(|r| r.key != 0).fold((0, 0), |(n, o), r| (n + 1, o + r.over));
    kprint!("   [CONN6] new IPv6 connections, report only: sources={} most in one second={} (source {:08x}) over the limit of {}={} replaced={}\n", n, top.most, top.attr, LIMIT, over, t.replaced);
}

/// `[P-conn6]`: the counting on a clock of its own, then real frames through the live path: nothing is dropped.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    static mut T: Table = Table::new();
    // SAFETY: boot, core 0, this function only
    let t = unsafe { &mut *core::ptr::addr_of_mut!(T) };
    const HZ: u64 = 1_000;
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-conn6] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    // 100 a second for a minute, the burst of a page load every second
    let quiet = (0..6_000u64).all(|i| !t.syn(7, 1, 5_000 + i * 10, HZ));
    row("100 new connections a second for a minute: silent", quiet && t.rows[0].over == 0 && t.rows[0].most == 100);
    let told: u32 = (0..1_000u64).map(|i| t.syn(8, 2, 100_000 + i / 2, HZ) as u32).sum();
    let r = t.rows.iter().find(|r| r.key == 8).copied().unwrap_or(FREE);
    row("1,000 in half a second: one event, 600 of them over the limit", told == 1 && r.over == 600 && r.most == 1_000);
    let told: u32 = (0..1_200_000u64).step_by(2).map(|i| t.syn(8, 2, 101_000 + i, HZ) as u32).sum();
    row("500 a second for 20 minutes: again after 10 minutes, not each second", told == 2);
    row("a source that nobody can name is counted, without an event", !(0..500u64).any(|_| t.syn(9, 0, 3_000_000, HZ)) && t.rows.iter().any(|r| r.key == 9 && r.over == 100));
    for k in 0..200u64 {
        t.syn(1_000 + k, 3, 4_000_000 + k, HZ);
    }
    let told: u32 = (0..500u64).map(|_| t.syn(1_199, 3, 4_000_300, HZ) as u32).sum();
    row("more sources than places: the one that is busy now is counted", told == 1 && t.replaced > 100);

    // the live path: 500 SYNs from one device. Each verdict is what it is without this module
    let mut f = [0u8; 74];
    f[..14].copy_from_slice(&[2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0x6c, 6, 0x86, 0xdd]);
    (f[14], f[19], f[20], f[21]) = (0x60, 20, 6, 64);
    f[22..38].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6]);
    f[38..54].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
    (f[54], f[55], f[57], f[66], f[67]) = (0xc0, 1, 80, 0x50, 0x02);
    let key = crate::srckey::dev(&[2, 0, 0, 0, 0x6c, 6]);
    *table() = Table::new();
    let muted = crate::events::mute(true);
    let quiet = (0..500).all(|_| !crate::rules::flow_scan_observe6_at(&f, key, 5, 0x0a63_00f0));
    let count = || table().rows.iter().find(|r| r.key == key).map_or((0, 0), |r| (r.most, r.over));
    let n = count();
    f[67] = 0x10; // the third packet of a handshake, then an answer: no new connection
    crate::rules::flow_scan_observe6_at(&f, key, 5, 0);
    f[67] = 0x12;
    crate::rules::flow_scan_observe6_at(&f, key, 5, 0);
    let events = crate::events::mute(false).wrapping_sub(muted);
    // a very slow machine may need more than a second for the 500
    row("real frames reach it and raise rule 154 once; only the first packet of a connection counts", quiet && n.0 > 0 && count() == n && events == (n.1 > 0) as u32);
    *table() = Table::new();
    kprint!(" [P-conn6] {} — new IPv6 TCP connections of each source against the IPv4 limit of {} a second: rule 154, report only, nothing is dropped\n", if good { "PASS" } else { "FAIL" }, LIMIT);
    good
}
