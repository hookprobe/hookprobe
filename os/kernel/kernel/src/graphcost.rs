// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 Amendment A2.5 item 2 (bench feature `graphtab`): what `neuro_core::graphtab` costs on this core.
//!
//! `GET /api/graphcost` (owner session) empties a full-size A2 table (40,960 edges, 16,384 nodes, about 900 KB)
//! where it stands: a `.bss` static made with `A2Tab::zeroed()` and reset with `init(A2)` (#2678), so it adds no
//! bytes to the image and nothing of its size to the stack. Then it runs a fixed workload and answers
//! the cost of each operation: a new edge, a repeated one (touch), a name and its answer, a scanning device at
//! its quotas, and a sweep of the whole table. It runs in the request, so it holds the AP loop for its duration
//! (well under a second on the CM5): bench only. The table stores and counts; nothing here decides (ADR 0023).
//! On QEMU the times are a path check, not a measurement.

use core::fmt::Write;
use neuro_core::graphtab::{A2Tab, Hop, Proto, A2};

/// All zero: in `.bss`, and a table that stores nothing until `init`.
static mut TABLE: A2Tab = A2Tab::zeroed();

/// The table, emptied and given A2's parameters: every request starts from an empty table.
fn fresh() -> &'static mut A2Tab {
    // SAFETY: only the AP's request loop calls this (one request at a time); no other reference to TABLE exists.
    let t = unsafe { &mut *core::ptr::addr_of_mut!(TABLE) };
    t.init(A2);
    t
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// (operations, total ticks, worst ticks) of one phase.
#[derive(Clone, Copy, Default)]
struct Cost {
    ops: u32,
    total: u64,
    worst: u64,
}
impl Cost {
    fn time(&mut self, f: impl FnOnce()) {
        let t0 = crate::clock::ticks();
        f();
        let dt = crate::clock::ticks().saturating_sub(t0);
        self.ops += 1;
        self.total += dt;
        self.worst = self.worst.max(dt);
    }
    fn write(&self, w: &mut crate::mcstate::JsonBuf, name: &str, freq: u64) {
        let ns = |t: u64| t.saturating_mul(1_000_000_000) / freq.max(1);
        let avg = if self.ops == 0 { 0 } else { self.total / self.ops as u64 };
        let _ = write!(w, "\"{}\":{{\"ops\":{},\"avg_ns\":{},\"worst_ns\":{}}}", name, self.ops, ns(avg), ns(self.worst));
    }
}

/// Devices in the workload, and the phases' sizes. 20,000 distinct (device, address) edges over 8,000 addresses and
/// 1,500 names: inside A2's caps and near the traffic A2 was measured on (below 9,000 nodes), so the normal phases
/// refuse nothing and the scanner meets its own quotas, not the table's caps.
const DEVS: u64 = 30;
const NEW: u32 = 20_000;
const POOL: u64 = 8_000;
const NAMES: u32 = 1_500;
const SCAN: u32 = 20_000;

/// The i-th address of the pool (7,919 is prime to 8,000, so (i mod 30, i * 7,919 mod 8,000) never repeats below
/// 24,000: every connection of phase 1 is a new edge).
fn pool(i: u32) -> u64 {
    0x5eed_0000_0000_0000 | ((i as u64 * 7_919) % POOL)
}

pub fn render(w: &mut crate::mcstate::JsonBuf) {
    let freq = crate::clock::freq();
    let tb = crate::clock::ticks();
    let t = fresh();
    let build_ticks = crate::clock::ticks().saturating_sub(tb);
    let (mut new_edge, mut touch, mut name, mut scan, mut sweep) = (Cost::default(), Cost::default(), Cost::default(), Cost::default(), Cost::default());
    let ts0 = 1_000_000u32;
    // 1. new edges: 30 devices reaching addresses of a shared pool on 443 (a new edge each, a new node at first)
    for i in 0..NEW {
        let (dev, addr) = ((i as u64 % DEVS) as u8, pool(i));
        new_edge.time(|| {
            let _ = t.connected(dev, addr, Proto::Tcp, 443, ts0 + i / 100);
        });
    }
    let edges_after_new = t.edge_count();
    // 2. touch: the same connections again (an existing edge: count and last seen)
    for i in 0..NEW {
        let (dev, addr) = ((i as u64 % DEVS) as u8, pool(i));
        touch.time(|| {
            let _ = t.connected(dev, addr, Proto::Tcp, 443, ts0 + 300 + i / 100);
        });
    }
    let touch_added = t.edge_count().saturating_sub(edges_after_new);
    // 3. a name: asked, then answered for an address the device connected to
    for i in 0..NAMES {
        let (dev, addr, nm) = ((i as u64 % DEVS) as u8, pool(i), 0xa5a5_0000_0000_0000 | i as u64);
        name.time(|| {
            t.asked(dev, nm, ts0 + 600);
            t.answered(nm, addr, dev, ts0 + 600);
        });
    }
    let normal = t.c;
    let normal_refused = normal.cap_drop + normal.bucket_drop + normal.node_quota_drop + normal.edge_quota_drop + normal.evictions;
    let (edges_normal, names_normal) = (t.edge_count(), t.name_count());
    // 3b. the two-hop walk from a device (ADR 0089 D5, the query a detection runs): device 0 holds 717 edges (667
    // connections, 50 asked names) and reaches 150 answered names (the pool wraps every 8,000: names i = 0, 10, 20
    // mod 30 answer addresses it connected to); device 250 holds none. Two passes over the edge table either way.
    let (mut walk_busy, mut walk_empty, mut own, mut named) = (Cost::default(), Cost::default(), 0u32, 0u32);
    for _ in 0..8 {
        (own, named) = (0, 0);
        walk_busy.time(|| {
            t.walk(0, |h, _| match h {
                Hop::Own => own += 1,
                Hop::Named { .. } => named += 1,
            })
        });
        walk_empty.time(|| t.walk(250, |_, _| {}));
    }
    // 4. one scanning device at its quotas: new addresses and every port of one address (refusals, folds)
    let mut r = Rng(0x0123_4567_89ab_cdef);
    let target = r.next();
    for i in 0..SCAN {
        let (addr, port) = if i % 2 == 0 { (r.next(), 22u16) } else { (target, i as u16) };
        scan.time(|| {
            let _ = t.connected(200, addr, Proto::Tcp, port, ts0 + 900 + i / 100);
        });
    }
    let (edges, addrs, names, refused) = (t.edge_count(), t.addr_count(), t.name_count(), t.device_refused(200));
    let c = t.c;
    // 5. a sweep of the whole table after the window: everything expires
    sweep.time(|| t.sweep(ts0 + 2_000 + A2.window_s));
    let left = t.edge_count();
    let ns = |x: u64| x.saturating_mul(1_000_000_000) / freq.max(1);
    let _ = write!(w, "{{\"table\":\"A2 40960 edges / 16384 nodes\",\"bytes\":{},\"build_ns\":{},", core::mem::size_of::<A2Tab>(), ns(build_ticks));
    new_edge.write(w, "new_edge", freq);
    w.raw(",");
    touch.write(w, "touch", freq);
    w.raw(",");
    name.write(w, "asked_answered", freq);
    w.raw(",");
    scan.write(w, "scanner_at_quota", freq);
    w.raw(",");
    sweep.write(w, "sweep_all", freq);
    w.raw(",");
    walk_busy.write(w, "walk_device", freq);
    w.raw(",");
    walk_empty.write(w, "walk_empty_device", freq);
    let _ = write!(w, ",\"walk_seen\":{{\"own\":{},\"named\":{}}}", own, named);
    let _ = write!(w, ",\"normal\":{{\"edges\":{},\"names\":{},\"refused\":{}}},\"edges\":{},\"addrs\":{},\"names\":{},\"touch_added\":{},\"scanner_refused\":{},\"after_sweep\":{},\"counters\":{{\"evictions\":{},\"folded_ports\":{},\"quota_replacements\":{},\"edge_quota_drop\":{},\"node_quota_drop\":{},\"cap_drop\":{},\"bucket_drop\":{}}},\"tick_ns\":{}}}",
        edges_normal, names_normal, normal_refused, edges, addrs, names, touch_added, refused, left, c.evictions, c.folded_ports, c.quota_replacements, c.edge_quota_drop, c.node_quota_drop, c.cap_drop, c.bucket_drop, ns(1).max(1));
}
