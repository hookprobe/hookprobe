// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What one hostile device, or many made-up ones, can do to the evidence graph table at Amendment A2's
//! sizes (ADR 0089 A2.5 item 4: "not measured: spoofed source addresses, a flood of the answer memory, and a
//! device that pins others' nodes"). Each case loads 30 honest devices, runs an attack, and counts what the
//! honest devices lost. The figures are printed (`cargo test -- --nocapture`) and pinned, so a change to
//! the table's rules that moves one fails here. Synthetic traffic: it shows what the rules allow, not how
//! often it happens.
//!
//! What it shows (2026-12-24):
//! - Nothing an attacker does here removes an edge an honest device already holds.
//! - One scanner stops at its own quotas and costs the others nothing.
//! - 224 made-up devices fill the node table: a device that arrives afterwards stores nothing until the
//!   window frees nodes. The table has no defence; the feed must not give a device slot to an address that
//!   is not a real station.
//! - One device that says a new name on every connection takes every free name place (848 here; its quota
//!   is 1,024 of a cap of 2,048). New names from anyone are then refused; connections are still stored.
//! - A device stays charged for an address it created while another device keeps that address alive.
#![cfg(feature = "graphtab")]

use neuro_core::graphtab::*;
use std::sync::Mutex;

type A2Tab = GraphTab<40960, 16384>;
static T: Mutex<A2Tab> = Mutex::new(GraphTab::zeroed());

const HONEST: u8 = 30;
const NAMES: u64 = 40; // per honest device
const ADDRS: u64 = 150;

fn name(dev: u8, i: u64) -> u64 {
    0x4E00_0000_0000 + u64::from(dev) * 100_000 + i
}
fn addr(dev: u8, i: u64) -> u64 {
    0xAD00_0000_0000 + u64::from(dev) * 100_000 + i
}

/// 30 devices, each: 40 names asked, 150 addresses on TCP 443, 40 of them with the name that was asked.
/// 6,900 edges, 4,500 addresses, 1,200 names.
fn honest(t: &mut A2Tab, ts: u32) {
    for d in 0..HONEST {
        for i in 0..ADDRS {
            t.connected(d, addr(d, i), Proto::Tcp, 443, ts);
        }
        for i in 0..NAMES {
            t.asked(d, name(d, i), ts);
            t.answered(name(d, i), addr(d, i), d, ts);
        }
    }
}

/// (edges the honest devices hold, their `answered` edges, names and addresses charged to them)
fn kept(t: &A2Tab) -> (u32, u32, u32, u32) {
    let own = (0..HONEST).map(|d| u32::from(t.device_edges(d))).sum();
    let ans = t.edges().filter(|e| e.kind == Kind::Answered && (0x4E00_0000_0000..0x4E00_0000_0000 + 100_000 * u64::from(HONEST)).contains(&e.from)).count() as u32;
    let (a, n) = (0..HONEST).map(|d| t.device_nodes(d)).fold((0u32, 0u32), |s, x| (s.0 + u32::from(x.0), s.1 + u32::from(x.1)));
    (own, ans, n, a)
}

/// After the attack, a new honest device (index 31) arrives and does what the others did. What it gets.
fn newcomer(t: &mut A2Tab, ts: u32) -> (u16, u32) {
    let d = 31;
    for i in 0..ADDRS {
        t.connected(d, addr(d, i), Proto::Tcp, 443, ts);
    }
    for i in 0..NAMES {
        t.asked(d, name(d, i), ts);
        t.answered(name(d, i), addr(d, i), d, ts);
    }
    (t.device_edges(d), t.device_refused(d))
}

#[test]
fn what_hostile_devices_can_take() {
    let mut g = T.lock().unwrap();
    let t = &mut *g;
    let full = (6900 - 1200, 1200, 1200, 4500); // own edges without answered, answered, names, addresses

    // 0. the baseline
    t.init(A2);
    honest(t, 1000);
    assert_eq!(kept(t), full);
    assert_eq!(newcomer(t, 1001), (190, 0));
    println!("baseline: honest {:?}; a newcomer stores 190 edges, 0 refused", kept(t));

    // 1. one device scans: a million connections, each to a new address and port
    t.init(A2);
    honest(t, 1000);
    for i in 0..1_000_000u64 {
        t.connected(200, 0x5CA0_0000_0000 + i, Proto::Tcp, (i % 60_000) as u16 + 1, 2000 + (i / 1000) as u32);
    }
    let (k, c, nc) = (kept(t), t.c, newcomer(t, 4000));
    println!("1 scanner, 1,000,000 new connections: honest {k:?} of {full:?}; scanner holds {} edges, {:?} addresses; evictions {} (premature {}); newcomer {nc:?}", t.device_edges(200), t.device_nodes(200).0, c.evictions, c.premature);
    assert_eq!(k, full, "one device at its quotas takes nothing from the others");
    assert_eq!((t.device_edges(200), t.device_nodes(200).0), (A2.addr_quota, A2.addr_quota)); // one edge per address: the address quota binds first
    assert_eq!(nc, (190, 0));

    // 2. made-up sources: 224 device slots (32..=255), each scanning to its quotas
    t.init(A2);
    honest(t, 1000);
    for d in 32..=255u8 {
        for i in 0..6000u64 {
            t.connected(d, 0x5F00_0000_0000 + u64::from(d) * 1_000_000 + i, Proto::Tcp, 443, 2000 + (i / 100) as u32);
        }
    }
    let (k, c, nc) = (kept(t), t.c, newcomer(t, 4000));
    println!("224 made-up devices, 6,000 new connections each: honest {k:?} of {full:?}; evictions {} (premature {}), cap_drop {}, bucket_drop {}; table {} edges, {} addresses; newcomer {nc:?}", c.evictions, c.premature, c.cap_drop, c.bucket_drop, t.edge_count(), t.addr_count());
    let spoof = (k, nc);

    // 3. the name flood: one device connects once, then gives a million names to that address
    t.init(A2);
    honest(t, 1000);
    t.connected(200, 0x5CA0_0000_0001, Proto::Tcp, 443, 2000);
    for i in 0..1_000_000u64 {
        t.answered(0x4EFF_0000_0000 + i, 0x5CA0_0000_0001, 200, 2000 + (i / 1000) as u32);
    }
    let (k, c, nc) = (kept(t), t.c, newcomer(t, 4000));
    println!("1 device, 1,000,000 names for one address: honest {k:?} of {full:?}; it holds {} names; names in the table {} of {}; evictions {} (premature {}); newcomer {nc:?}", t.device_nodes(200).1, t.name_count(), A2.name_cap, c.evictions, c.premature);
    let flood = (k, nc, t.device_nodes(200).1);

    // 4. pinning: a device connects to every address of honest device 0 and keeps doing so; device 0 goes
    //    silent and its edges age out. What is still charged to device 0, and can it store again?
    t.init(A2);
    honest(t, 1000);
    let late = 1000 + A2.window_s + 10;
    for i in 0..ADDRS {
        t.connected(200, addr(0, i), Proto::Tcp, 443, late - 5);
    }
    t.sweep(late);
    let pinned = (t.device_edges(0), t.device_nodes(0));
    println!("pinning: device 0 holds {} edges and is still charged {:?} (addresses, names) for nodes another device keeps alive", pinned.0, pinned.1);

    // the figures, pinned
    assert_eq!((spoof, flood, pinned), (SPOOF, FLOOD, PINNED), "figures moved");
}

type Kept = (u32, u32, u32, u32);
type New = (u16, u32);
const SPOOF: (Kept, New) = ((5700, 1200, 1200, 4500), (0, 190));
const FLOOD: (Kept, New, u16) = ((5700, 1200, 1200, 4500), (150, 80), 848);
const PINNED: (u16, (u16, u16)) = (0, (150, 0));
