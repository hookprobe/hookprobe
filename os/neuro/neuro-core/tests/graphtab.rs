// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bit-exact conformance of `neuro_core::graphtab` against the Python reference
//! (`tools/neuro-research/graph_table_ref.py`). The reference and this test generate the same operations
//! from the same numbers; `graphtab_small.txt` and `graphtab_a2.txt` are the reference's checkpoints
//! (`graph_table_ref.py --golden`; see it for the line format).
#![cfg(feature = "graphtab")]

use neuro_core::graphtab::*;
use neuro_core::splitmix64;
use std::sync::Mutex;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        splitmix64(self.0)
    }
}

struct Cfg {
    devs: u64,
    ops: u64,
    every: u64,
    addrs: u64,
    names: u64,
    seed: u64,
    /// The reference's "classes" workload: every answer is written Observed or Inferred.
    classes: bool,
}

/// The reference keeps an answered edge's class where a connection has its port.
fn port_or_class(x: &EdgeView) -> u64 {
    if x.kind == Kind::Answered { x.class as u64 } else { x.port as u64 }
}

fn fnv(mut h: u64, v: u64, nbytes: u32) -> u64 {
    for i in 0..nbytes {
        h = (h ^ ((v >> (8 * i)) & 0xFF)).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn line<const E: usize, const N: usize>(t: &GraphTab<E, N>, ops: u64, ts: u32) -> String {
    let mut edges: Vec<EdgeView> = t.edges().collect();
    edges.sort_by_key(|x| (x.kind, x.from, x.to, port_or_class(x)));
    let mut e = 0xCBF2_9CE4_8422_2325u64;
    for x in &edges {
        e = fnv(fnv(fnv(fnv(fnv(e, x.kind as u64, 1), x.from, 8), x.to, 8), port_or_class(x), 2), x.last as u64, 4);
    }
    let mut nodes: Vec<NodeView> = t.nodes().collect();
    nodes.sort();
    let mut n = 0xCBF2_9CE4_8422_2325u64;
    for x in &nodes {
        n = fnv(fnv(fnv(fnv(n, x.is_name as u64, 1), x.id, 8), x.refs as u64, 2), x.by as u64, 1);
    }
    assert_eq!(edges.len() as u32, t.edge_count());
    assert_eq!(nodes.len() as u32, t.addr_count() + t.name_count());
    let c = &t.c;
    format!(
        "{} {} {} {} {} {} {} {} {} {} {} {} {} {:016x} {:016x}",
        ops, ts, t.edge_count(), t.addr_count(), t.name_count(), c.evictions, c.premature, c.folded_ports,
        c.quota_replacements, c.edge_quota_drop, c.node_quota_drop, c.cap_drop, c.bucket_drop, e, n
    )
}

/// The reference's `workload`, operation for operation. Returns the nanoseconds spent in the table's calls.
fn run<const E: usize, const N: usize>(t: &mut GraphTab<E, N>, cfg: &Cfg, golden: &str) -> u128 {
    const PORTS: [u16; 4] = [443, 80, 53, 123];
    const DAY: u32 = 86_400;
    let mut want = golden.lines();
    let mut r = Rng(cfg.seed);
    let (n, devs) = (cfg.ops, cfg.devs);
    let mut ts: u32 = 1_000_000;
    let mut day_end = (ts / DAY + 1) * DAY;
    let mut checked = 0;
    let mut spent = 0u128;
    for i in 0..n {
        ts += (r.next() % 40) as u32;
        let (x, y, z) = (r.next(), r.next(), r.next());
        let dev = ((x % devs) * ((x >> 8) % devs) / devs) as u8;
        let ai = (y % cfg.addrs) * ((y >> 20) % cfg.addrs) / cfg.addrs;
        let ni = (z % cfg.names) * ((z >> 20) % cfg.names) / cfg.names;
        let (addr, name) = (splitmix64(ai), splitmix64((1 << 40) | ni));
        let t0 = std::time::Instant::now();
        while ts >= day_end {
            t.sweep(day_end);
            day_end += DAY;
        }
        if n * 5 / 20 <= i && i < n * 6 / 20 {
            t.connected(devs as u8 - 1, splitmix64((2 << 40) | i), Proto::Tcp, 23, ts);
        } else if n * 9 / 20 <= i && i < n * 19 / 40 {
            t.connected(devs as u8 - 2, splitmix64(3 << 40), Proto::Tcp, (i & 0xFFFF) as u16, ts);
        } else if n * 12 / 20 <= i && i < n * 13 / 20 {
            t.asked(devs as u8 - 3, splitmix64((4 << 40) | i), ts);
        } else {
            let k = (x >> 32) % 100;
            if k < 25 {
                t.asked(dev, name, ts);
            } else if k < 85 {
                let port = if (z >> 44) % 16 != 0 { PORTS[((z >> 40) % 4) as usize] } else { ((z >> 48) & 0xFFFF) as u16 };
                let proto = if (y >> 40) % 4 != 0 { Proto::Tcp } else { Proto::Udp };
                t.connected(dev, addr, proto, port, ts);
            } else {
                if cfg.classes {
                    t.set_write_class(if (z >> 52) % 3 != 0 { CLASS_INFERRED } else { CLASS_OBSERVED });
                }
                t.answered(name, addr, dev, ts);
            }
        }
        spent += t0.elapsed().as_nanos();
        if (i + 1) % cfg.every == 0 {
            let got = line(t, i + 1, ts);
            assert_eq!(Some(got.as_str()), want.next(), "checkpoint at operation {}", i + 1);
            checked += 1;
        }
    }
    assert_eq!(want.next(), None, "the reference has more checkpoints");
    assert_eq!(checked, n / cfg.every);
    spent
}

/// The reference's `walk_line` for every device.
fn walks<const E: usize, const N: usize>(t: &GraphTab<E, N>, devs: u64, golden: &str) -> u128 {
    let mut want = golden.lines();
    let mut spent = 0u128;
    for dev in 0..devs {
        let (mut own, mut named) = (Vec::new(), Vec::new());
        let t0 = std::time::Instant::now();
        t.walk(dev as u8, |hop, e| match hop {
            Hop::Own => own.push(e),
            Hop::Named { asked } => named.push((e, asked)),
        });
        spent += t0.elapsed().as_nanos();
        own.sort();
        named.sort_by_key(|(x, _)| (x.from, x.to, x.class));
        let mut h = 0xCBF2_9CE4_8422_2325u64;
        for x in &own {
            assert_eq!(x.from, dev);
            h = fnv(fnv(fnv(fnv(h, x.kind as u64, 1), x.to, 8), x.port as u64, 2), x.last as u64, 4);
        }
        for (x, asked) in &named {
            assert_eq!(x.kind, Kind::Answered);
            h = fnv(fnv(fnv(fnv(h, x.from, 8), x.to, 8), x.last as u64, 4), *asked as u64, 1);
            if x.class != 0 {
                h = fnv(h, x.class as u64, 1);
            }
        }
        assert_eq!(own.len(), t.device_edges(dev as u8) as usize);
        let got = format!("{} {} {} {} {:016x}", dev, own.len(), named.len(), named.iter().filter(|x| x.1).count(), h);
        assert_eq!(Some(got.as_str()), want.next(), "walk from device {dev}");
    }
    assert_eq!(want.next(), None);
    spent
}

#[test]
fn graphtab_golden_small() {
    let p = Params { edge_quota: 300, addr_quota: 200, name_quota: 60, name_cap: 256, port_cap: 4, window_s: 7 * 86_400 };
    let mut t: GraphTab<2048, 1024> = GraphTab::new(p);
    let cfg = Cfg { devs: 24, ops: 200_000, every: 1000, addrs: 500, names: 150, seed: 0x0089A2, classes: false };
    run(&mut t, &cfg, include_str!("graphtab_small.txt"));
    walks(&t, cfg.devs, include_str!("graphtab_small_walk.txt"));
    let c = &t.c;
    assert!(c.evictions > 0 && c.folded_ports > 0 && c.quota_replacements > 0 && c.edge_quota_drop > 0 && c.node_quota_drop > 0);
}

/// The small table with every answer written Observed (the connection said the name) or Inferred (joined
/// through the answer memory): the two are separate edges, checkpoint for checkpoint as the reference has them.
#[test]
fn graphtab_golden_classes() {
    let p = Params { edge_quota: 300, addr_quota: 200, name_quota: 60, name_cap: 256, port_cap: 4, window_s: 7 * 86_400 };
    let mut t: GraphTab<2048, 1024> = GraphTab::new(p);
    let cfg = Cfg { devs: 24, ops: 200_000, every: 1000, addrs: 500, names: 150, seed: 0x0089D2, classes: true };
    run(&mut t, &cfg, include_str!("graphtab_classes.txt"));
    walks(&t, cfg.devs, include_str!("graphtab_classes_walk.txt"));
    let of = |c: u8| t.edges().filter(|e| e.kind == Kind::Answered && e.class == c).map(|e| (e.from, e.to)).collect::<std::collections::BTreeSet<_>>();
    let (said, joined) = (of(CLASS_OBSERVED), of(CLASS_INFERRED));
    assert!(said.intersection(&joined).count() > 0 && of(CLASS_UNSET).is_empty());
}

/// `zeroed()` then `init(p)` is the table `new(p)` makes: the same checkpoints, the first time and again
/// after the table has been used (so `init` clears everything).
#[test]
fn graphtab_init_in_place_equals_new() {
    let p = Params { edge_quota: 300, addr_quota: 200, name_quota: 60, name_cap: 256, port_cap: 4, window_s: 7 * 86_400 };
    let cfg = Cfg { devs: 24, ops: 200_000, every: 1000, addrs: 500, names: 150, seed: 0x0089A2, classes: false };
    static T: Mutex<GraphTab<2048, 1024>> = Mutex::new(GraphTab::zeroed());
    let mut t = T.lock().unwrap();
    // Before `init` it stores nothing and counts the refusals.
    t.asked(1, 7, 10);
    assert!(!t.connected(1, 9, Proto::Tcp, 443, 10));
    assert_eq!((t.edge_count(), t.addr_count(), t.name_count()), (0, 0, 0));
    assert!(t.device_refused(1) > 0);
    for _ in 0..2 {
        t.init(p);
        assert_eq!((t.edge_count(), t.device_count(), t.device_refused(1)), (0, 0, 0));
        assert_eq!(t.c, Counters::default());
        run(&mut t, &cfg, include_str!("graphtab_small.txt"));
    }
}

static A2TAB: Mutex<A2Tab> = Mutex::new(GraphTab::zeroed());

#[test]
fn graphtab_golden_a2() {
    let mut t = A2TAB.lock().unwrap();
    t.init(A2); // the way the kernel will hold it: a zeroed static, initialised in place
    let cfg = Cfg { devs: 64, ops: 600_000, every: 20_000, addrs: 60_000, names: 6000, seed: 0x0089_A2A2, classes: false };
    let ns = run(&mut t, &cfg, include_str!("graphtab_a2.txt"));
    assert!(t.c.cap_drop > 0 && t.c.bucket_drop > 0 && t.c.folded_ports > 0);
    let wns = walks(&t, cfg.devs, include_str!("graphtab_a2_walk.txt"));
    println!("graphtab A2: a walk from a device takes {} us on this host", wns / cfg.devs as u128 / 1000);
    println!(
        "graphtab A2: {} B, {} operations, {} ns an operation on this host (sweeps included)",
        std::mem::size_of::<A2Tab>(),
        cfg.ops,
        ns / cfg.ops as u128
    );
}

/// ADR 0089 A6: a table refilled from the stored events of the last window is the table that never stopped, also when
/// live traffic came first and the stored events after it. Within the quotas and the port cap; `examples/graph_refill.rs`
/// says what is left of it on a recording, where they are reached.
#[test]
fn a_refill_from_the_last_window_gives_the_same_graph() {
    const DAY: u32 = 86_400;
    let mut r = Rng(0x0089A6);
    let mut ev: Vec<(u8, u8, u64, u64, u16, u32)> = Vec::new();
    let mut ts = 1_000 * DAY;
    for _ in 0..40_000 {
        ts += (r.next() % 90) as u32; // about 20 days
        let (dev, a, n) = ((r.next() % 12) as u8, splitmix64(r.next() % 150), splitmix64((1 << 40) | (r.next() % 30)));
        if r.next().is_multiple_of(3) {
            ev.push((0, dev, n, 0, 0, ts));
        } else {
            ev.push((1, dev, a, 0, [443, 80, 22][(r.next() % 3) as usize], ts));
            if r.next().is_multiple_of(2) {
                ev.push((2, dev, n, a, 0, ts));
            }
        }
    }
    let put = |t: &mut GraphTab<16384, 1024>, e: &(u8, u8, u64, u64, u16, u32)| match e.0 {
        0 => t.asked(e.1, e.2, e.5),
        1 => {
            t.connected(e.1, e.2, Proto::Tcp, e.4, e.5);
        }
        _ => t.answered(e.2, e.3, e.1, e.5),
    };
    let all = |t: &GraphTab<16384, 1024>| {
        let mut v: Vec<_> = t.edges().map(|e| (e.kind, e.from, e.to, e.port, e.last)).collect();
        v.sort();
        v
    };
    let (mut live, mut hour) = (GraphTab::<16384, 1024>::new(A2), ev[0].5);
    for e in &ev {
        while e.5 >= hour {
            live.sweep(hour);
            hour += 3_600;
        }
        put(&mut live, e);
    }
    live.sweep(ts);
    let from = ev.partition_point(|e| e.5 <= ts - 7 * DAY);
    let want = all(&live);
    assert!(from > 10_000 && want.len() > 4_000 && live.c.evictions == 0, "{from} {} {:?}", want.len(), live.c);
    for late in [0, 3_600, 3 * DAY] {
        let cut = ev.partition_point(|e| e.5 < ts - late);
        let mut t = GraphTab::<16384, 1024>::new(A2);
        ev[cut..].iter().chain(&ev[from..cut]).for_each(|e| put(&mut t, e));
        t.sweep(ts);
        assert!(all(&t) == want, "stored events after {late} s of live ones");
    }
}
