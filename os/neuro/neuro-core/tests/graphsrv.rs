// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `neuro_core::graphsrv`: the server gives the table the reference gives, through the wire format.
//! The workload and the golden files are those of `tests/graphtab.rs` (`graph_table_ref.py`).
#![cfg(feature = "graphtab")]

use neuro_core::graphsrv::*;
use neuro_core::graphtab::*;
use neuro_core::labeltab::*;
use neuro_core::splitmix64;
use std::sync::Mutex;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        splitmix64(self.0)
    }
}

fn fnv(mut h: u64, v: u64, nbytes: u32) -> u64 {
    for i in 0..nbytes {
        h = (h ^ ((v >> (8 * i)) & 0xFF)).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

const P: Params = Params { edge_quota: 300, addr_quota: 200, name_quota: 60, name_cap: 256, port_cap: 4, window_s: 7 * 86_400 };
type Small = Server<2048, 1024>;
const OUT: usize = 0x7000;

fn cmd(s: &mut Small, c: u32, inb: &[u8]) -> (u32, Vec<u8>) {
    let mut out = vec![0xAAu8; OUT];
    let (st, n) = s.run(P, c, inb, &mut out);
    assert!(n <= OUT);
    out.truncate(n);
    (st, out)
}

fn stats(s: &mut Small) -> Stats {
    let (st, o) = cmd(s, CMD_STATS, &[]);
    assert_eq!(st, ST_OK);
    decode_stats(&o).unwrap()
}

/// The checkpoint line of the reference, from what the server serves and (the two digests) from its table.
fn line(s: &mut Small, ops: u64, ts: u32, classes: bool) -> String {
    let x = stats(s);
    let mut edges: Vec<EdgeView> = s.tab.edges().collect();
    // The reference keeps an answered edge's class where a connection has its port; 0 when classes are not in play.
    let poc = move |v: &EdgeView| if v.kind == Kind::Answered && classes { v.class as u64 } else { v.port as u64 };
    edges.sort_by_key(|v| (v.kind, v.from, v.to, poc(v)));
    let mut e = 0xCBF2_9CE4_8422_2325u64;
    for v in &edges {
        e = fnv(fnv(fnv(fnv(fnv(e, v.kind as u64, 1), v.from, 8), v.to, 8), poc(v), 2), v.last as u64, 4);
    }
    let mut nodes: Vec<NodeView> = s.tab.nodes().collect();
    nodes.sort();
    let mut n = 0xCBF2_9CE4_8422_2325u64;
    for v in &nodes {
        n = fnv(fnv(fnv(fnv(n, v.is_name as u64, 1), v.id, 8), v.refs as u64, 2), v.by as u64, 1);
    }
    let c = x.counters;
    format!(
        "{} {} {} {} {} {} {} {} {} {} {} {} {} {:016x} {:016x}",
        ops, ts, x.edges, x.addrs, x.names, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], e, n
    )
}

/// The reference's "small" workload through CMD_EVENTS and CMD_SWEEP, in batches of uneven size. With
/// `classes` it is the "classes" workload: every answer is sent as a said name or as a joined one.
fn feed(s: &mut Small, classes: bool) -> (u64, u32) {
    const PORTS: [u16; 4] = [443, 80, 53, 123];
    const DAY: u32 = 86_400;
    let (n, devs, addrs, names, every) = (200_000u64, 24u64, 500u64, 150u64, 1000u64);
    let mut want = if classes { include_str!("graphtab_classes.txt") } else { include_str!("graphtab_small.txt") }.lines();
    let mut r = Rng(if classes { 0x0089D2 } else { 0x0089A2 });
    let mut ts: u32 = 1_000_000;
    let mut day_end = (ts / DAY + 1) * DAY;
    let mut batch: Vec<u8> = Vec::new();
    let mut sent = 0u64;
    let mut flush = |s: &mut Small, batch: &mut Vec<u8>| {
        if !batch.is_empty() {
            sent += (batch.len() / EV_SIZE) as u64;
            assert_eq!(cmd(s, CMD_EVENTS, batch), (ST_OK, vec![]));
            batch.clear();
        }
    };
    for i in 0..n {
        ts += (r.next() % 40) as u32;
        let (x, y, z) = (r.next(), r.next(), r.next());
        let dev = ((x % devs) * ((x >> 8) % devs) / devs) as u8;
        let ai = (y % addrs) * ((y >> 20) % addrs) / addrs;
        let ni = (z % names) * ((z >> 20) % names) / names;
        let (addr, name) = (splitmix64(ai), splitmix64((1 << 40) | ni));
        while ts >= day_end {
            flush(s, &mut batch);
            assert_eq!(cmd(s, CMD_SWEEP, &day_end.to_le_bytes()), (ST_OK, vec![]));
            day_end += DAY;
        }
        let ev = if n * 5 / 20 <= i && i < n * 6 / 20 {
            encode_event(EV_TCP, devs as u8 - 1, 23, ts, splitmix64((2 << 40) | i), 0)
        } else if n * 9 / 20 <= i && i < n * 19 / 40 {
            encode_event(EV_TCP, devs as u8 - 2, (i & 0xFFFF) as u16, ts, splitmix64(3 << 40), 0)
        } else if n * 12 / 20 <= i && i < n * 13 / 20 {
            encode_event(EV_ASKED, devs as u8 - 3, 0, ts, splitmix64((4 << 40) | i), 0)
        } else {
            let k = (x >> 32) % 100;
            if k < 25 {
                encode_event(EV_ASKED, dev, 0, ts, name, 0)
            } else if k < 85 {
                let port = if (z >> 44) % 16 != 0 { PORTS[((z >> 40) % 4) as usize] } else { ((z >> 48) & 0xFFFF) as u16 };
                encode_event(if (y >> 40) % 4 != 0 { EV_TCP } else { EV_UDP }, dev, port, ts, addr, 0)
            } else {
                let kind = match (classes, (z >> 52) % 3 != 0) {
                    (false, _) => EV_NAME_SAID, // every answer Observed: the reference's "small" workload
                    (true, true) => EV_NAME_JOINED,
                    (true, false) => EV_NAME_SAID,
                };
                encode_event(kind, dev, 0, ts, name, addr)
            }
        };
        batch.extend_from_slice(&ev.unwrap());
        if (i + 1) % every == 0 || batch.len() / EV_SIZE > (x % 300) as usize {
            flush(s, &mut batch);
        }
        if (i + 1) % every == 0 {
            assert_eq!(Some(line(s, i + 1, ts, classes).as_str()), want.next(), "checkpoint at operation {}", i + 1);
        }
    }
    assert_eq!(want.next(), None);
    (sent, ts)
}

static SRV: Mutex<Small> = Mutex::new(Server::zeroed());

#[test]
fn the_server_gives_the_reference_table_and_walks() {
    let mut g = SRV.lock().unwrap();
    let s = &mut *g;
    let (sent, last_ts) = feed(s, false);
    let x = stats(s);
    assert_eq!((x.events_ok as u64, x.events_bad, x.batches_bad, x.last_ts, x.resets), (sent, 0, 0, last_ts, 0));
    assert!(x.sweeps > 0);

    // every device's walk, paged through a small OUT, equals the reference's line and the table's own walk
    let mut want = include_str!("graphtab_small_walk.txt").lines();
    for dev in 0..24u8 {
        let mut recs = Vec::new();
        let (mut skip, mut pages) = (0u32, 0);
        loop {
            let mut inb = [0u8; 8];
            inb[0] = dev;
            inb[4..].copy_from_slice(&skip.to_le_bytes());
            let mut out = [0u8; WALK_HDR + 50 * WALK_REC + 7]; // 50 records a page, and a tail that is not used
            let (st, n) = s.run(P, CMD_WALK, &inb, &mut out);
            assert_eq!(st, ST_OK);
            let total = u32::from_le_bytes(out[0..4].try_into().unwrap());
            let next = u32::from_le_bytes(out[4..8].try_into().unwrap());
            assert_eq!(n, WALK_HDR + (next - skip) as usize * WALK_REC);
            for r in out[WALK_HDR..n].chunks(WALK_REC) {
                recs.push(decode_walk(r, dev).expect("a record the kernel would accept"));
            }
            pages += 1;
            if next == total {
                break;
            }
            assert!(next > skip);
            skip = next;
        }
        let mut direct = Vec::new();
        s.tab.walk(dev, |hop, edge| direct.push(WalkRec { hop, edge }));
        assert_eq!(recs, direct, "paged walk from device {dev}");
        assert!(recs.iter().all(|r| r.edge.class == CLASS_OBSERVED), "every edge the events wrote is Observed");
        assert_eq!(pages, direct.len() / 50 + 1);

        let mut own: Vec<EdgeView> = recs.iter().filter(|r| r.hop == Hop::Own).map(|r| r.edge).collect();
        let mut named: Vec<(EdgeView, bool)> =
            recs.iter().filter_map(|r| if let Hop::Named { asked } = r.hop { Some((r.edge, asked)) } else { None }).collect();
        own.sort();
        named.sort();
        let mut h = 0xCBF2_9CE4_8422_2325u64;
        for v in &own {
            h = fnv(fnv(fnv(fnv(h, v.kind as u64, 1), v.to, 8), v.port as u64, 2), v.last as u64, 4);
        }
        for (v, asked) in &named {
            h = fnv(fnv(fnv(fnv(h, v.from, 8), v.to, 8), v.last as u64, 4), *asked as u64, 1);
        }
        let got = format!("{} {} {} {} {:016x}", dev, own.len(), named.len(), named.iter().filter(|v| v.1).count(), h);
        assert_eq!(Some(got.as_str()), want.next());

        let (st, o) = cmd(s, CMD_DEVICE, &[dev]);
        assert_eq!((st, o.len()), (ST_OK, DEVICE_LEN));
        assert_eq!(u16::from_le_bytes([o[0], o[1]]) as usize, own.len());
        assert_eq!(u32::from_le_bytes(o[8..12].try_into().unwrap()), s.tab.device_refused(dev));
    }
    // a skip past the end returns no record
    let (st, o) = cmd(s, CMD_WALK, &[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x7F]);
    assert_eq!((st, o.len()), (ST_OK, WALK_HDR));
    assert_eq!(o[0..4], o[4..8]);

    // INFO
    let (st, o) = cmd(s, CMD_INFO, &[]);
    let i = decode_info(&o).unwrap();
    assert_eq!(st, ST_OK);
    assert_eq!((i.abi_major, i.abi_minor, i.engine_rev, i.edge_slots, i.node_slots, i.params), (ABI_MAJOR, ABI_MINOR, ENGINE_REV, 2048, 1024, P));
    assert_eq!(i.table_bytes as usize, std::mem::size_of::<GraphTab<2048, 1024>>());

    // RESET forgets everything; the same workload then gives the same table again
    assert_eq!(cmd(s, CMD_RESET, &[]), (ST_OK, vec![]));
    let x = stats(s);
    assert_eq!((x.edges, x.addrs, x.names, x.devices, x.counters, x.resets), (0, 0, 0, 0, [0; 8], 1));
    feed(s, false);
}

/// Format 0.4: a name the connection said is Observed, a name joined through the answer memory is Inferred,
/// and the two are separate edges. Kind 2, the `EV_ANSWERED` of formats up to 0.4, is refused since 0.5.
#[test]
fn said_and_joined_names_are_two_edges_with_two_classes() {
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    let ev = |k, dev, port, ts, a, b| encode_event(k, dev, port, ts, a, b).unwrap();
    assert!(encode_event(EV_NAME_SAID, 1, 1, 0, 5, 6).is_none() && encode_event(7, 1, 0, 0, 5, 6).is_none());
    // kind 2 was EV_ANSWERED up to format 0.4: not encoded, and refused as a bad record
    assert!(encode_event(2, 1, 0, 0, 5, 6).is_none());
    let mut old = ev(EV_NAME_SAID, 1, 0, 50, 500, 600);
    old[0] = 2;
    assert_eq!(cmd(s, CMD_EVENTS, &old).0, ST_BAD_INPUT);
    let x = stats(s);
    assert_eq!((x.edges, x.events_ok, x.events_bad, x.batches_bad), (0, 0, 1, 1));
    assert_eq!(cmd(s, CMD_RESET, &[]).0, ST_OK);
    let mut b = Vec::new();
    b.extend_from_slice(&ev(EV_NAME_JOINED, 1, 0, 99, 500, 600)); // before its connection: nothing, counted
    b.extend_from_slice(&ev(EV_TCP, 1, 443, 100, 600, 0));
    b.extend_from_slice(&ev(EV_NAME_JOINED, 1, 0, 100, 500, 600));
    b.extend_from_slice(&ev(EV_NAME_SAID, 1, 0, 101, 500, 600));
    b.extend_from_slice(&ev(EV_NAME_SAID, 1, 0, 102, 501, 600)); // the join was wrong: the connection meant 501
    b.extend_from_slice(&ev(EV_NAME_JOINED, 1, 0, 103, 500, 600));
    b.extend_from_slice(&ev(EV_NAME_SAID, 1, 0, 104, 500, 600));
    assert_eq!(cmd(s, CMD_EVENTS, &b), (ST_OK, vec![]));
    let x = stats(s);
    assert_eq!((x.edges, x.addrs, x.names, x.events_ok, x.events_bad, x.answers_unused), (4, 1, 2, 7, 1, 1)); // the bad one is from before the reset
    let (st, o) = cmd(s, CMD_WALK, &[1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!((st, o.len()), (ST_OK, WALK_HDR + 4 * WALK_REC));
    let mut named: Vec<(u64, u8, u32, u16)> = o[WALK_HDR..]
        .chunks(WALK_REC)
        .map(|r| decode_walk(r, 1).unwrap())
        .filter(|r| r.hop != Hop::Own)
        .map(|r| (r.edge.from, r.edge.class, r.edge.last, r.edge.count))
        .collect();
    named.sort();
    assert_eq!(named, [(500, CLASS_OBSERVED, 104, 2), (500, CLASS_INFERRED, 103, 2), (501, CLASS_OBSERVED, 102, 1)]);
    // the connection edge itself is Observed whatever the event before it was
    let own = decode_walk(&o[WALK_HDR..WALK_HDR + WALK_REC], 1).unwrap();
    assert_eq!((own.hop, own.edge.kind, own.edge.class), (Hop::Own, Kind::Tcp, CLASS_OBSERVED));
    // answered edges are in no device's edge count
    let (_, d) = cmd(s, CMD_DEVICE, &[1]);
    assert_eq!((u16::from_le_bytes([d[0], d[1]]), u16::from_le_bytes([d[4], d[5]])), (1, 2));

    // the reference's "classes" workload through the wire format: the same 200 checkpoints
    assert_eq!(cmd(s, CMD_RESET, &[]).0, ST_OK);
    feed(s, true);
    let (mut said, mut joined) = (0, 0);
    s.tab.edges().filter(|e| e.kind == Kind::Answered).for_each(|e| match e.class {
        CLASS_OBSERVED => said += 1,
        CLASS_INFERRED => joined += 1,
        c => panic!("an answered edge of class {c}"),
    });
    assert!(said > 0 && joined > said);
    assert!(s.tab.edges().filter(|e| e.kind != Kind::Answered).all(|e| e.class == CLASS_OBSERVED));
}

/// The learning record comes back after a restart, and loading cannot rewrite what the owner said since.
#[test]
fn the_learning_record_is_put_back_after_a_restart() {
    static A: Mutex<Small> = Mutex::new(Server::zeroed());
    static B: Mutex<Small> = Mutex::new(Server::zeroed());
    let (mut ga, mut gb) = (A.lock().unwrap(), B.lock().unwrap());
    let (a, b) = (&mut *ga, &mut *gb);
    let read = |s: &mut Small| {
        let (st, o) = cmd(s, CMD_LABELS, &0u32.to_le_bytes());
        assert_eq!(st, ST_OK);
        (o[..LABELS_HDR].to_vec(), o[LABELS_HDR..].chunks(LABEL_REC).map(|r| r.to_vec()).collect::<Vec<_>>())
    };
    for i in 1..=40u64 {
        assert_eq!(cmd(a, CMD_LABEL, &encode_label(1 + (i % 3) as u8, i, 1 + (i % 3) as u8, 1 + (i % 5) as u8, 100 + i as u32)).0, ST_OK);
        assert_eq!(cmd(a, CMD_OUTCOME, &encode_outcome(2 + (i % 3) as u8, i, 200 + i as u32)).0, ST_OK);
    }
    let (_, recs) = read(a);
    assert_eq!(recs.len(), 80);
    // what the kernel would store: the first 16 bytes of each record. A new server takes them back.
    let saved: Vec<u8> = recs.iter().flat_map(|r| r[..LABEL_IN].to_vec()).collect();
    assert_eq!(cmd(b, CMD_LABELS_LOAD, &saved[..40 * LABEL_IN]).0, ST_OK); // in two parts
    assert_eq!(cmd(b, CMD_LABELS_LOAD, &saved[40 * LABEL_IN..]).0, ST_OK);
    let (hb, rb) = read(b);
    assert_eq!((rb, &hb[..4], &hb[8..20]), (recs, &80u32.to_le_bytes()[..], &[0u8; 12][..])); // the same records and classes; nothing counted
    // loading the same again changes nothing and is not a relabel
    assert_eq!(cmd(b, CMD_LABELS_LOAD, &saved).0, ST_OK);
    assert_eq!(read(b).0[8..12], [0; 4]);
    // a saved record that is off the lists is refused; the good ones beside it are kept
    let mut bad = saved[..3 * LABEL_IN].to_vec();
    bad[LABEL_IN + 13] = 9; // what
    bad[2 * LABEL_IN + 15] = 77; // a reason on a record that may be an outcome or a label: off both lists
    assert_eq!(cmd(b, CMD_LABELS_LOAD, &bad).0, ST_BAD_INPUT);
    assert_eq!(u32::from_le_bytes(read(b).0[16..20].try_into().unwrap()), 2);
    // an outcome dressed as a label's verdict, a label with kind 0
    let mut o = encode_outcome(W_HELD, 5, 1);
    let mut r = [0u8; LABEL_IN];
    r[..8].copy_from_slice(&5u64.to_le_bytes());
    r[12..16].copy_from_slice(&[T_DETECTION, W_HELD, V_RIGHT, 0]);
    assert_eq!(cmd(b, CMD_LABELS_LOAD, &r).0, ST_BAD_INPUT);
    r[12..16].copy_from_slice(&[0, W_LABEL, V_RIGHT, R_OTHER]);
    assert_eq!(cmd(b, CMD_LABELS_LOAD, &r).0, ST_BAD_INPUT);
    o[0] = W_HELD;
    // once the owner or the kernel has written in this run, loading is over
    assert_eq!(cmd(b, CMD_LABEL, &encode_label(T_DETECTION, 1, V_WRONG, R_OWN_DEVICE, 900)).0, ST_OK);
    let before = read(b).1;
    assert_eq!(cmd(b, CMD_LABELS_LOAD, &saved).0, ST_BAD_INPUT);
    assert_eq!(read(b).1, before, "a load after a label must not put the old label back");
    assert_eq!(cmd(b, CMD_OUTCOME, &o).0, ST_OK);
    // a reset opens it again
    assert_eq!(cmd(b, CMD_RESET, &[]).0, ST_OK);
    assert_eq!(cmd(b, CMD_LABELS_LOAD, &saved).0, ST_OK);
    assert_eq!(read(b).1.len(), 80);
}

/// The incident view's question: what is known about this device and this address.
#[test]
fn explain_gives_the_part_of_the_walk_that_concerns_one_address() {
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    let ev = |k, dev, port, ts, a, b| encode_event(k, dev, port, ts, a, b).unwrap();
    let explain = |s: &mut Small, dev: u8, addr: u64| {
        let mut inb = [0u8; EXPLAIN_IN];
        inb[0] = dev;
        inb[8..].copy_from_slice(&addr.to_le_bytes());
        let (st, o) = cmd(s, CMD_EXPLAIN, &inb);
        assert_eq!(st, ST_OK);
        let h: Vec<u32> = o[..EXPLAIN_HDR].chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        let mut v: Vec<_> = o[EXPLAIN_HDR..].chunks(WALK_REC).map(|r| decode_walk(r, dev).unwrap()).map(|r| (r.hop, r.edge.kind, r.edge.class, r.edge.from, r.edge.to, r.edge.port)).collect();
        v.sort();
        (h, v)
    };
    let mut b = Vec::new();
    b.extend_from_slice(&ev(EV_ASKED, 1, 0, 10, 500, 0)); // device 1 asks for 500 and 501
    b.extend_from_slice(&ev(EV_ASKED, 1, 0, 10, 501, 0));
    b.extend_from_slice(&ev(EV_TCP, 1, 443, 11, 600, 0)); // and connects to 600 on two ports, and to 601
    b.extend_from_slice(&ev(EV_UDP, 1, 443, 11, 600, 0));
    b.extend_from_slice(&ev(EV_TCP, 1, 443, 11, 601, 0));
    b.extend_from_slice(&ev(EV_NAME_JOINED, 1, 0, 12, 500, 600)); // 600 was reached as 500 (joined) and as 502 (said)
    b.extend_from_slice(&ev(EV_NAME_SAID, 1, 0, 12, 502, 600));
    b.extend_from_slice(&ev(EV_NAME_SAID, 1, 0, 12, 501, 601));
    b.extend_from_slice(&ev(EV_TCP, 2, 443, 13, 600, 0)); // two other devices also reach 600
    b.extend_from_slice(&ev(EV_TCP, 3, 80, 13, 600, 0));
    b.extend_from_slice(&ev(EV_TCP, 3, 81, 13, 600, 0));
    assert_eq!(cmd(s, CMD_EVENTS, &b).0, ST_OK);
    let (h, v) = explain(s, 1, 600);
    assert_eq!(h, [5, 5, 2]);
    assert_eq!(
        v,
        [
            (Hop::Own, Kind::Asked, CLASS_OBSERVED, 1, 500, 0),
            (Hop::Own, Kind::Tcp, CLASS_OBSERVED, 1, 600, 443),
            (Hop::Own, Kind::Udp, CLASS_OBSERVED, 1, 600, 443),
            (Hop::Named { asked: false }, Kind::Answered, CLASS_OBSERVED, 502, 600, 0),
            (Hop::Named { asked: true }, Kind::Answered, CLASS_INFERRED, 500, 600, 0),
        ]
    );
    // a device that never reached the address: only how the address is named, and who else reached it
    let (h, v) = explain(s, 9, 600);
    assert_eq!((h, v.len(), v.iter().all(|r| r.0 == Hop::Named { asked: false })), (vec![2, 2, 3], 2, true));
    // an address the table does not hold
    assert_eq!(explain(s, 1, 699), (vec![0, 0, 0], vec![]));

    // on the reference's workload: for every device and every address it connected to, explain is exactly
    // the records of the full walk that concern that address
    assert_eq!(cmd(s, CMD_RESET, &[]).0, ST_OK);
    feed(s, true);
    let mut checked = 0;
    for dev in 0..16u8 {
        let mut full = Vec::new();
        s.tab.walk(dev, |hop, e| full.push((hop, e)));
        let addrs: std::collections::BTreeSet<u64> = full.iter().filter(|(h, e)| *h == Hop::Own && e.kind != Kind::Asked).map(|(_, e)| e.to).collect();
        for &a in addrs.iter().take(40) {
            let names: Vec<u64> = full.iter().filter(|(h, e)| *h != Hop::Own && e.to == a).map(|(_, e)| e.from).collect();
            let mut want: Vec<_> = full
                .iter()
                .filter(|(h, e)| match (h, e.kind) {
                    (Hop::Own, Kind::Asked) => names.contains(&e.to),
                    _ => e.to == a,
                })
                .map(|(h, e)| (*h, e.kind, e.class, e.from, e.to, e.port))
                .collect();
            want.sort();
            let mut got = Vec::new();
            let others = s.tab.explain(dev, a, |h, e| got.push((h, e.kind, e.class, e.from, e.to, e.port)));
            got.sort();
            assert_eq!(got, want, "device {dev} address {a:x}");
            let o: std::collections::BTreeSet<u64> = s.tab.edges().filter(|e| !matches!(e.kind, Kind::Asked | Kind::Answered) && e.to == a && e.from != u64::from(dev)).map(|e| e.from).collect();
            assert_eq!(others as usize, o.len());
            checked += 1;
        }
    }
    assert!(checked > 100, "{checked}");
    // paged
    let mut inb = [0u8; EXPLAIN_IN];
    inb[0] = 1;
    let a = s.tab.edges().find(|e| e.kind == Kind::Tcp && e.from == 1).unwrap().to;
    inb[8..].copy_from_slice(&a.to_le_bytes());
    let mut out = vec![0u8; EXPLAIN_HDR + WALK_REC + 5];
    let (st, n) = s.run(P, CMD_EXPLAIN, &inb, &mut out);
    assert_eq!((st, n), (ST_OK, EXPLAIN_HDR + WALK_REC));
    assert_eq!(s.run(P, CMD_EXPLAIN, &inb, &mut [0u8; EXPLAIN_HDR - 1]), (ST_BAD_INPUT, 0));
}

/// "Who else used this?", for an address and for a name.
#[test]
fn users_are_the_devices_that_used_a_place() {
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    let ask = |name: bool, id: u64| {
        let mut inb = [0u8; USERS_IN];
        inb[0] = name as u8;
        inb[8..].copy_from_slice(&id.to_le_bytes());
        inb
    };
    let users = |s: &mut Small, name: bool, id: u64| {
        let mut out = vec![0; OUT_MAX];
        let (st, n) = s.run(P, CMD_USERS, &ask(name, id), &mut out);
        assert_eq!((st, n % USER_REC), (ST_OK, 0));
        out[..n].chunks(USER_REC).map(|r| decode_user(r, name).unwrap()).map(|u| (u.dev, u.how, u.first_h, u.last, u.count)).collect::<Vec<_>>()
    };
    const H: u32 = 3600;
    let mut b = Vec::new();
    for (k, dev, port, ts, a, x) in [
        (EV_TCP, 7, 443, 5 * H, 600, 0), (EV_TCP, 7, 80, 2 * H, 600, 0), (EV_UDP, 7, 443, 9 * H, 600, 0), (EV_TCP, 7, 443, 6 * H, 600, 0),
        (EV_UDP, 0, 53, 3 * H, 600, 0), (EV_TCP, 255, 1, 4 * H, 600, 0), (EV_TCP, 3, 443, 4 * H, 601, 0),
        (EV_ASKED, 7, 0, H, 500, 0), (EV_ASKED, 3, 0, 8 * H, 500, 0), (EV_ASKED, 3, 0, 7 * H, 500, 0),
        // device 4 connects to an address of the name and never asked for it: other names may have the address
        (EV_TCP, 4, 443, 4 * H, 602, 0), (EV_NAME_JOINED, 7, 0, 5 * H, 500, 600), (EV_NAME_SAID, 4, 0, 5 * H, 500, 602),
        // a name and an address with the same id are two places
        (EV_ASKED, 9, 0, H, 600, 0),
    ] {
        b.extend_from_slice(&encode_event(k, dev, port, ts, a, x).unwrap());
    }
    assert_eq!(cmd(s, CMD_EVENTS, &b[..11 * EV_SIZE]).0, ST_OK);
    assert_eq!(cmd(s, CMD_EVENTS_INFERRED, &b[11 * EV_SIZE..12 * EV_SIZE]).0, ST_OK);
    assert_eq!(cmd(s, CMD_EVENTS, &b[12 * EV_SIZE..]).0, ST_OK);
    assert_eq!(users(s, false, 600), [(0, User::UDP, 3, 3 * H, 1), (7, User::TCP | User::UDP, 2, 9 * H, 4), (255, User::TCP, 4, 4 * H, 1)]);
    assert_eq!(users(s, true, 500), [(3, User::ASKED, 7, 8 * H, 2), (7, User::ASKED, 1, H, 1)]);
    assert_eq!(users(s, true, 600), [(9, User::ASKED, 1, H, 1)]);
    assert_eq!((users(s, false, 500), users(s, false, 699), users(s, true, 699)), (vec![], vec![], vec![]));
    // more ports than are kept: the rest counts too, and the hours of the clock may wrap in between
    let mut b = Vec::new();
    for (i, port) in (0..8u32).zip(1000..) {
        b.extend_from_slice(&encode_event(EV_UDP, 5, port, (65_535 + i / 4) * H, 700, 0).unwrap());
    }
    assert_eq!(cmd(s, CMD_EVENTS, &b).0, ST_OK);
    assert_eq!(users(s, false, 700), [(5, User::UDP, 65_535, 65_536 * H, 8)]);

    // on the reference's workload, every place: the same as going through all edges
    assert_eq!(cmd(s, CMD_RESET, &[]).0, ST_OK);
    feed(s, true);
    let mut want = std::collections::BTreeMap::<(bool, u64), std::collections::BTreeMap<u8, (u8, u32, u32)>>::new();
    for e in s.tab.edges().filter(|e| e.kind != Kind::Answered) {
        let how = match e.kind { Kind::Asked => 1, Kind::Tcp | Kind::ManyTcp => 2, _ => 4 };
        let u = want.entry((e.kind == Kind::Asked, e.to)).or_default().entry(e.from as u8).or_default();
        *u = (u.0 | how, u.1.max(e.last), u.2 + u32::from(e.count));
    }
    assert!(want.len() > 300 && want.values().any(|v| v.len() > 3), "{}", want.len());
    for ((name, id), devs) in &want {
        assert_eq!(users(s, *name, *id).iter().map(|u| (u.0, (u.1, u.3, u.4))).collect::<Vec<_>>(), devs.iter().map(|(d, u)| (*d, *u)).collect::<Vec<_>>());
        // `explain` counts the same devices
        if !name { assert_eq!(s.tab.explain(*devs.keys().next().unwrap(), *id, |_, _| ()) as usize, devs.len() - 1) }
    }
    // what is refused, on both sides
    let mut out = vec![0; OUT_MAX];
    for i in 0..8 {
        let mut bad = ask(true, 5);
        bad[i] = 2;
        assert_eq!(s.run(P, CMD_USERS, &bad, &mut out), (ST_BAD_INPUT, 0));
    }
    assert_eq!(s.run(P, CMD_USERS, &ask(true, 5), &mut out[..256 * USER_REC - 1]), (ST_BAD_INPUT, 0));
    let rec = |how: u8, count: u8| [1, how, 0, 0, 9, 0, 0, 0, count, 0, 0, 0];
    let good: Vec<(u8, bool)> = (0..=255).flat_map(|h| [(h, false), (h, true)]).filter(|(h, n)| decode_user(&rec(*h, 1), *n).is_some()).collect();
    assert_eq!(good, [(1, true), (2, false), (4, false), (6, false)]);
    assert!(decode_user(&rec(2, 0), false).is_none() && decode_user(&rec(2, 1)[..11], false).is_none());
}

/// The owner erases a device: nothing that only it did stays, everybody else keeps what they had.
#[test]
fn a_forgotten_device_leaves_no_trace() {
    use std::collections::{BTreeMap, BTreeSet};
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    let mut r = Rng(11);
    let mut left = 0;
    for round in 0..200u32 {
        assert_eq!(cmd(s, CMD_RESET, &[]).0, ST_OK);
        // which device used which place, by the events: the check does not look at the table for it
        let mut by = BTreeMap::<(bool, u64), BTreeSet<u8>>::new();
        let mut b = Vec::new();
        for _ in 0..[30, 200, 500][round as usize % 3] {
            let x = r.next();
            // few places are shared, most belong to one device
            let dev = [0, 1, 7, 255][x as usize % 4];
            let of = |y: u64| if y & 3 == 0 { 1 + (y >> 2) % 6 } else { 1000 * (1 + dev as u64) + (y >> 2) % 40 };
            let (name, addr, ts) = (of(x >> 8), of(x >> 24), 100 + (x >> 40) as u32 % 1000);
            let mut ev = |k, port, a, z| b.extend_from_slice(&encode_event(k, dev, port, ts, a, z).unwrap());
            if x >> 60 & 1 == 0 {
                ev(EV_ASKED, 0, name, 0);
                by.entry((true, name)).or_default().insert(dev);
            } else {
                ev(if x >> 61 & 1 == 0 { EV_TCP } else { EV_UDP }, (x >> 50) as u16 % 7, addr, 0);
                ev(if x >> 62 & 1 == 0 { EV_NAME_SAID } else { EV_NAME_JOINED }, 0, name, addr);
                by.entry((false, addr)).or_default().insert(dev);
                by.entry((true, name)).or_default().insert(dev);
            }
        }
        for c in b.chunks(IN_MAX) { assert_eq!(cmd(s, CMD_EVENTS, c).0, ST_OK) }
        let gone = [0u8, 1, 7, 255][round as usize % 4];
        let own = |s: &Small| s.tab.edges().filter(|e| e.kind != Kind::Answered && e.from != u64::from(gone)).collect::<Vec<_>>();
        let (before, devices) = (own(s), s.tab.device_count());
        // a name of an address stays where others still ask for the name and connect to the address
        let uses = |asked: bool, id: u64| before.iter().any(|e| (e.kind == Kind::Asked) == asked && e.to == id);
        let named = |s: &Small| s.tab.edges().filter(|e| e.kind == Kind::Answered && uses(true, e.from) && uses(false, e.to)).collect::<Vec<_>>();
        let names = named(s);
        let held = s.tab.device_edges(gone) > 0;
        assert_eq!(cmd(s, CMD_FORGET, &[gone]), (ST_OK, vec![]));
        assert_eq!(own(s), before, "the others keep every edge of their own, in the same place");
        assert_eq!(named(s), names);
        assert_eq!((s.tab.device_edges(gone), s.tab.device_nodes(gone), s.tab.device_refused(gone)), (0, (0, 0), 0));
        assert_eq!(s.tab.device_count(), devices - u32::from(held));
        let stored: BTreeMap<(bool, u64), u8> = s.tab.nodes().map(|n| ((n.is_name, n.id), n.by)).collect();
        for (place, by_dev) in &stored {
            assert!(by[place].iter().any(|d| *d != gone), "only the forgotten device used {place:?}");
            assert!(*by_dev != gone && by[place].contains(by_dev), "it is charged to a device that used it");
        }
        // counts and references fit what is stored
        let mut refs = BTreeMap::<(bool, u64), u32>::new();
        for e in s.tab.edges() {
            *refs.entry((e.kind == Kind::Asked, e.to)).or_default() += 1;
            if e.kind == Kind::Answered { *refs.entry((true, e.from)).or_default() += 1 }
        }
        assert_eq!(s.tab.nodes().map(|n| ((n.is_name, n.id), u32::from(n.refs))).collect::<BTreeMap<_, _>>(), refs);
        assert_eq!((s.tab.addr_count() + s.tab.name_count(), s.tab.edge_count()), (stored.len() as u32, s.tab.edges().count() as u32));
        for d in 0..=255u8 {
            let n = |name| stored.iter().filter(|(p, b)| p.0 == name && **b == d).count() as u16;
            assert_eq!(s.tab.device_nodes(d), (n(false), n(true)));
        }
        left += s.tab.edges().filter(|e| e.kind == Kind::Answered).count();
        // a second time nothing happens; the number is free for another device
        let all: Vec<_> = s.tab.edges().collect();
        assert_eq!(cmd(s, CMD_FORGET, &[gone]).0, ST_OK);
        assert_eq!((s.tab.edges().collect::<Vec<_>>(), s.tab.device_count()), (all, devices - u32::from(held)));
        assert_eq!(cmd(s, CMD_EVENTS, &encode_event(EV_TCP, gone, 443, 2000, 999_999, 0).unwrap()).0, ST_OK);
        assert_eq!((s.tab.device_edges(gone), s.tab.device_nodes(gone)), (1, (1, 0)));
    }
    assert!(left > 1000, "names that others reached stay: {left}");
    let mut b = Vec::new();
    for a in 0..5000 { b.extend_from_slice(&encode_event(EV_TCP, 7, 443, 3000, 1_000_000 + a, 0).unwrap()) }
    for c in b.chunks(IN_MAX) { cmd(s, CMD_EVENTS, c); }
    assert!(s.tab.device_refused(7) > 0);
    assert_eq!(cmd(s, CMD_FORGET, &[7]).0, ST_OK);
    assert_eq!(s.tab.device_refused(7), 0);
    // an edge from a name holds the name's place in the table, which may be the number of a device: it is not that device's
    for id in 0..40 {
        assert_eq!(cmd(s, CMD_RESET, &[]).0, ST_OK);
        for e in [encode_event(EV_ASKED, 2, 0, 9, 500 + id, 0), encode_event(EV_TCP, 2, 443, 9, 600, 0), encode_event(EV_NAME_SAID, 2, 0, 9, 500 + id, 600)] {
            assert_eq!(cmd(s, CMD_EVENTS, &e.unwrap()).0, ST_OK);
        }
        for d in (0..=255).filter(|d| *d != 2) { assert_eq!(cmd(s, CMD_FORGET, &[d]).0, ST_OK) }
        assert_eq!(s.tab.edge_count(), 3);
    }
}

/// ADR 0089 D6: the owner's judgement and the outcomes, through the wire format.
#[test]
fn labels_and_outcomes_are_stored_with_their_class_and_no_text() {
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    let list = |s: &mut Small, skip: u32| {
        let (st, o) = cmd(s, CMD_LABELS, &skip.to_le_bytes());
        assert_eq!(st, ST_OK);
        let h: Vec<u32> = o[..LABELS_HDR].chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        (h, o[LABELS_HDR..].chunks(LABEL_REC).map(|r| decode_label(r).unwrap()).collect::<Vec<_>>())
    };
    assert_eq!(list(s, 0), (vec![0; 6], vec![]));
    assert_eq!(cmd(s, CMD_OUTCOME, &encode_outcome(W_HELD, 77, 100)).0, ST_OK);
    assert_eq!(cmd(s, CMD_LABEL, &encode_label(T_DETECTION, 77, V_WRONG, R_OWN_DEVICE, 101)).0, ST_OK);
    assert_eq!(cmd(s, CMD_OUTCOME, &encode_outcome(W_RETURNED, 77, 102)).0, ST_OK);
    assert_eq!(cmd(s, CMD_OUTCOME, &encode_outcome(W_RESTORED, 77, 103)).0, ST_OK);
    assert_eq!(cmd(s, CMD_LABEL, &encode_label(T_DETECTION, 77, V_RIGHT, R_REAL_ATTACK, 104)).0, ST_OK); // the owner changed their mind
    let (h, recs) = list(s, 0);
    assert_eq!(h, [4, 4, 1, 0, 0, 0]);
    let got: Vec<_> = recs.iter().map(|(r, c)| (r.what, *c, r.ts, r.verdict, r.reason)).collect();
    assert_eq!(got, [(W_HELD, CLASS_OBSERVED, 100, 0, 0), (W_LABEL, CLASS_DECLARED, 104, V_RIGHT, R_REAL_ATTACK), (W_RETURNED, CLASS_OBSERVED, 102, 0, 0), (W_RESTORED, CLASS_VERIFIED, 103, 0, 0)]);
    // the kernel's outcome command cannot write a label, and no byte of a record sets the class
    assert_eq!(cmd(s, CMD_OUTCOME, &encode_outcome(W_LABEL, 78, 105)).0, ST_BAD_INPUT);
    let mut l = encode_label(T_DETECTION, 78, V_RIGHT, R_OTHER, 105);
    l[3] = CLASS_VERIFIED; // the pad byte
    assert_eq!(cmd(s, CMD_LABEL, &l).0, ST_BAD_INPUT);
    let mut o = encode_outcome(W_HELD, 78, 105);
    o[1] = V_RIGHT;
    assert_eq!(cmd(s, CMD_OUTCOME, &o).0, ST_BAD_INPUT);
    // off the closed lists; and 16 bytes are all a label is: there is nowhere to put text
    assert_eq!(cmd(s, CMD_LABEL, &encode_label(T_DETECTION, 78, V_RIGHT, 6, 105)).0, ST_BAD_INPUT);
    assert_eq!(cmd(s, CMD_LABEL, &[b'x'; 17]).0, ST_BAD_INPUT);
    let (h, recs) = list(s, 0);
    assert_eq!((h, recs.len()), (vec![4, 4, 1, 0, 4, 0], 4));
    // the events path knows nothing of labels, and the graph's sweep does not age them
    assert_eq!(cmd(s, CMD_SWEEP, &(104 + 30 * 86_400u32).to_le_bytes()).0, ST_OK);
    assert_eq!(list(s, 0).1.len(), 4);
    assert_eq!(stats(s).edges, 0);
    // paged, and more than the table holds
    assert_eq!(cmd(s, CMD_RESET, &[]).0, ST_OK);
    assert_eq!(list(s, 0), (vec![0; 6], vec![]));
    for i in 0..600u64 {
        assert_eq!(cmd(s, CMD_LABEL, &encode_label(T_INCIDENT, i + 1, V_UNSURE, R_OTHER, i as u32)).0, ST_OK);
    }
    let (mut skip, mut all) = (0u32, Vec::new());
    loop {
        let mut out = vec![0u8; LABELS_HDR + 50 * LABEL_REC + 7];
        let (st, n) = s.run(P, CMD_LABELS, &skip.to_le_bytes(), &mut out);
        assert_eq!((st, (n - LABELS_HDR) % LABEL_REC), (ST_OK, 0));
        all.extend(out[LABELS_HDR..n].chunks(LABEL_REC).map(|r| decode_label(r).unwrap().0.target));
        let (total, next) = (u32::from_le_bytes(out[0..4].try_into().unwrap()), u32::from_le_bytes(out[4..8].try_into().unwrap()));
        assert_eq!(total as usize, LABELS);
        if next == total {
            break;
        }
        skip = next;
    }
    all.sort();
    assert_eq!(all, (89..=600).collect::<Vec<u64>>()); // the 88 least recent gave way
    assert_eq!(list(s, 9999), (vec![512, 512, 0, 88, 0, 0], vec![]));
}

/// ADR 0089 D2 rule 1 and D10's last gate: a writer with only the `Inferred` capability cannot write another
/// class. The class is the command's, so no byte of a record can claim one.
#[test]
fn a_writer_with_only_the_inferred_capability_writes_nothing_else() {
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    let ev = |k, dev, port, ts, a, b| encode_event(k, dev, port, ts, a, b).unwrap();
    // the kernel's own feed makes the connection
    assert_eq!(cmd(s, CMD_EVENTS, &ev(EV_TCP, 1, 443, 100, 600, 0)).0, ST_OK);
    // every Observed kind, the retired kind 2, an unknown kind and a malformed record: refused, nothing stored
    let mut b = Vec::new();
    for k in [EV_ASKED, EV_TCP, EV_UDP, EV_NAME_SAID] {
        b.extend_from_slice(&match k {
            EV_ASKED => ev(k, 1, 0, 101, 500, 0),
            EV_NAME_SAID => ev(k, 1, 0, 101, 500, 600),
            _ => ev(k, 1, 80, 101, 601, 0),
        });
    }
    for k in [2u8, 0, 7, 255] {
        let mut r = ev(EV_NAME_JOINED, 1, 0, 101, 500, 600);
        r[0] = k;
        b.extend_from_slice(&r);
    }
    let before = (stats(s), s.tab.edges().count());
    assert_eq!(cmd(s, CMD_EVENTS_INFERRED, &b), (ST_BAD_INPUT, vec![]));
    let x = stats(s);
    assert_eq!((x.events_refused, x.events_ok, x.events_bad, x.batches_bad), (8, 1, 0, 1));
    assert_eq!((x.edges, x.addrs, x.names, x.last_ts), (before.0.edges, before.0.addrs, before.0.names, 100));
    assert_eq!(s.tab.edges().count(), before.1);
    // what it may write is written, as Inferred, also when it sits between refused records
    let mut b = ev(EV_NAME_SAID, 1, 0, 102, 500, 600).to_vec();
    b.extend_from_slice(&ev(EV_NAME_JOINED, 1, 0, 103, 500, 600));
    b.extend_from_slice(&ev(EV_TCP, 1, 443, 104, 602, 0));
    assert_eq!(cmd(s, CMD_EVENTS_INFERRED, &b).0, ST_BAD_INPUT);
    assert_eq!(cmd(s, CMD_EVENTS_INFERRED, &ev(EV_NAME_JOINED, 1, 0, 105, 500, 600)).0, ST_OK);
    let x = stats(s);
    assert_eq!((x.events_refused, x.events_ok, x.edges, x.addrs), (10, 3, 2, 1));
    let ans: Vec<_> = s.tab.edges().filter(|e| e.kind == Kind::Answered).map(|e| (e.class, e.count, e.last)).collect();
    assert_eq!(ans, [(CLASS_INFERRED, 2, 105)]);
    // no edge anywhere is Declared or Verified, and the only Inferred one is the join
    assert!(s.tab.edges().all(|e| e.class == CLASS_OBSERVED || (e.class == CLASS_INFERRED && e.kind == Kind::Answered)));
    // the kernel's feed is not limited: the said name goes beside the joined one (rule 2)
    assert_eq!(cmd(s, CMD_EVENTS, &ev(EV_NAME_SAID, 1, 0, 106, 500, 600)).0, ST_OK);
    assert_eq!(s.tab.edges().filter(|e| e.kind == Kind::Answered).count(), 2);
    assert_eq!(cmd(s, CMD_EVENTS_INFERRED, &[0u8; 5]).0, ST_BAD_INPUT); // a short batch
}

/// A5 through the wire format: the question "which sessions came from this device", its pages, the classes, and
/// that a writer of inferred names cannot write a sign-in.
#[test]
fn sign_ins_are_stored_and_found_by_the_device_they_came_from() {
    use neuro_core::accesstab as acc;
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    let q = |q: u8, ok: u8, skip: u32, id: u64| [&[q, ok, 0, 0][..], &skip.to_le_bytes(), &id.to_le_bytes()].concat();
    let mut b = Vec::new();
    for n in 1..=40u64 {
        b.extend_from_slice(&encode_access(acc::K_SIGNED_IN, n, acc::O_USER, n % 3, 0, 0, 100));
        b.extend_from_slice(&encode_access(acc::K_USED_FROM, n, acc::O_DEVICE, n % 2, 0, 0, 100));
    }
    b.extend_from_slice(&encode_access(acc::K_REFUSED_AT, 0, acc::O_DEVICE, 1, 0, 0, 99));
    assert_eq!(cmd(s, CMD_ACCESS_EVENTS, &b), (ST_OK, vec![]));
    // in pages of 7 records
    let (mut skip, mut got, mut pages) = (0u32, Vec::new(), 0);
    loop {
        let mut out = vec![0u8; ACCESS_HDR + 7 * ACCESS_REC + 5];
        let (st, n) = s.run(P, CMD_ACCESS, &q(acc::Q_SOURCE, acc::O_DEVICE, skip, 1), &mut out);
        assert_eq!(st, ST_OK);
        assert_eq!(u32::from_le_bytes(out[..4].try_into().unwrap()), 41);
        got.extend(out[ACCESS_HDR..n].chunks(ACCESS_REC).map(|r| decode_access(r).unwrap()));
        skip = u32::from_le_bytes(out[4..8].try_into().unwrap());
        pages += 1;
        if skip == 41 {
            break;
        }
    }
    assert_eq!((got.len(), pages), (41, 6));
    assert!(got.iter().all(|(r, c)| (*c == CLASS_VERIFIED) == (r.kind == acc::K_SIGNED_IN) && (r.kind == acc::K_REFUSED_AT || r.session % 2 == 1)));
    // stray bytes, a bad record between good ones, a wrong question
    let good = encode_access(acc::K_DID, 1, acc::O_NONE, 0, acc::D_SETTING, acc::R_DONE, 101);
    let b = [&good[..], &encode_access(acc::K_REFUSED_AT, 1, acc::O_DEVICE, 1, 0, 0, 101), &good, &[1, 2, 3]].concat();
    assert_eq!(cmd(s, CMD_ACCESS_EVENTS, &b).0, ST_BAD_INPUT);
    let (_, o) = cmd(s, CMD_ACCESS, &q(acc::Q_SESSION, 0, 0, 1));
    assert_eq!(decode_access(&o[ACCESS_HDR + 2 * ACCESS_REC..]).map(|(r, _)| (r.kind, r.count)), Some((acc::K_DID, 2)));
    assert_eq!(u32::from_le_bytes(o[8..12].try_into().unwrap()), 1);
    assert_eq!(cmd(s, CMD_ACCESS, &q(5, 0, 0, 1)).0, ST_BAD_INPUT);
    // the inferred writer's command takes none of it
    assert_eq!(cmd(s, CMD_EVENTS_INFERRED, &encode_access(acc::K_SIGNED_IN, 77, acc::O_USER, 0, 0, 0, 102)).0, ST_BAD_INPUT);
    assert_eq!(cmd(s, CMD_ACCESS, &q(acc::Q_SESSION, 0, 0, 77)).1.len(), ACCESS_HDR);
    // the window and a reset
    assert_eq!(cmd(s, CMD_SWEEP, &(101 + P.window_s).to_le_bytes()).0, ST_OK);
    assert_eq!(cmd(s, CMD_ACCESS, &q(acc::Q_ALL, 0, 0, 0)).1.len(), ACCESS_HDR);
    assert_eq!(cmd(s, CMD_ACCESS_EVENTS, &encode_access(acc::K_SIGNED_IN, 5, acc::O_USER, 0, 0, 0, 9)).0, ST_OK);
    assert_eq!(cmd(s, CMD_RESET, &[]).0, ST_OK);
    assert_eq!(cmd(s, CMD_ACCESS, &q(acc::Q_ALL, 0, 0, 0)).1.len(), ACCESS_HDR);
    // random bytes never panic it and never give a record the kernel would refuse
    let mut r = Rng(0xA5);
    for _ in 0..50_000 {
        let v: Vec<u8> = (0..24 * (1 + r.next() % 4)).map(|_| if r.next().is_multiple_of(3) { r.next() as u8 } else { (r.next() % 5) as u8 }).collect();
        cmd(s, CMD_ACCESS_EVENTS, &v);
    }
    let (_, o) = cmd(s, CMD_ACCESS, &q(acc::Q_ALL, 0, 0, 0));
    assert!(o.len() > ACCESS_HDR && o[ACCESS_HDR..].chunks(ACCESS_REC).all(|r| decode_access(r).is_some()));
}

#[test]
fn bad_input_is_refused_and_counted_and_never_panics() {
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    // one good event, one of an unknown kind, one with a field that must be 0, and 5 stray bytes
    let mut b = Vec::new();
    b.extend_from_slice(&encode_event(EV_TCP, 3, 443, 100, 77, 0).unwrap());
    let mut bad = encode_event(EV_TCP, 3, 443, 100, 78, 0).unwrap();
    bad[0] = 9;
    b.extend_from_slice(&bad);
    let mut bad = encode_event(EV_ASKED, 3, 0, 100, 79, 0).unwrap();
    bad[16] = 1;
    b.extend_from_slice(&bad);
    b.extend_from_slice(&[1, 2, 3, 4, 5]);
    assert_eq!(cmd(s, CMD_EVENTS, &b), (ST_BAD_INPUT, vec![]));
    let x = stats(s);
    assert_eq!((x.edges, x.events_ok, x.events_bad, x.batches_bad), (1, 1, 2, 1));
    // an answer before its connection stores nothing and is counted; after the connection it is stored
    let ans = encode_event(EV_NAME_JOINED, 3, 0, 101, 500, 600).unwrap();
    assert_eq!(cmd(s, CMD_EVENTS, &ans).0, ST_OK);
    let x = stats(s);
    assert_eq!((x.edges, x.names, x.events_ok, x.answers_unused), (1, 0, 2, 1));
    assert_eq!(cmd(s, CMD_EVENTS, &encode_event(EV_UDP, 3, 53, 102, 600, 0).unwrap()).0, ST_OK);
    assert_eq!(cmd(s, CMD_EVENTS, &ans).0, ST_OK);
    let x = stats(s);
    assert_eq!((x.edges, x.names, x.answers_unused), (3, 1, 1));
    // the answered edge is in no device's edge count; the name it created is charged to the device named
    let (_, o) = cmd(s, CMD_DEVICE, &[3]);
    assert_eq!((u16::from_le_bytes([o[0], o[1]]), u16::from_le_bytes([o[2], o[3]]), u16::from_le_bytes([o[4], o[5]])), (2, 2, 1));
    assert_eq!(cmd(s, CMD_RESET, &[]).0, ST_OK);
    assert_eq!(encode_event(9, 0, 0, 0, 0, 0), None);
    assert_eq!(encode_event(EV_ASKED, 0, 1, 0, 0, 0), None);
    assert_eq!(encode_event(EV_TCP, 0, 1, 0, 5, 6), None);

    // wrong lengths and unknown commands
    for (c, inb) in [(CMD_SWEEP, &[1u8, 2, 3][..]), (CMD_WALK, &[0; 7][..]), (CMD_WALK, &[0, 1, 0, 0, 0, 0, 0, 0][..]), (CMD_DEVICE, &[][..]), (CMD_STATS, &[0][..]), (CMD_INFO, &[0][..]), (CMD_RESET, &[0][..])] {
        assert_eq!(cmd(s, c, inb), (ST_BAD_INPUT, vec![]), "command {c}");
    }
    assert_eq!(cmd(s, 0, &[]).0, ST_BAD_CMD);
    assert_eq!(cmd(s, CMD_EVENTS_INFERRED, &[]).0, ST_OK); // an empty batch, as CMD_EVENTS
    assert_eq!(cmd(s, 18, &[]).0, ST_BAD_CMD);
    assert_eq!(cmd(s, CMD_LABELS_LOAD, &[0; 3]).0, ST_BAD_INPUT);
    for c in [CMD_LABEL, CMD_OUTCOME, CMD_LABELS, CMD_EXPLAIN, CMD_USERS, CMD_FORGET, CMD_ACCESS, CMD_ACCESS_EVENTS] {
        assert_eq!(cmd(s, c, &[0; 3]), (ST_BAD_INPUT, vec![]), "command {c}");
    }
    assert_eq!(cmd(s, 99, &[]).0, ST_BAD_CMD);
    // an OUT too small for a fixed reply
    for (c, inb, need) in [(CMD_WALK, &[0u8; 8][..], WALK_HDR), (CMD_DEVICE, &[0u8][..], DEVICE_LEN), (CMD_STATS, &[][..], STATS_LEN), (CMD_INFO, &[][..], INFO_LEN)] {
        let mut out = vec![0u8; need - 1];
        assert_eq!(s.run(P, c, inb, &mut out), (ST_BAD_INPUT, 0));
        let mut out = vec![0u8; need];
        assert_eq!(s.run(P, c, inb, &mut out).0, ST_OK);
    }

    // 200,000 commands of pseudo-random bytes: no panic, a known status, and never more output than there is room for
    let mut r = Rng(0xBAD5EED);
    let mut out = vec![0u8; 700];
    for _ in 0..200_000 {
        let x = r.next();
        let (c, inb): (u32, Vec<u8>) = if x % 10 < 6 {
            // well-formed events with small ids, so edges repeat, fold and fill; then sometimes one byte is changed
            let mut v = Vec::new();
            for _ in 0..1 + (x >> 8) % 6 {
                let y = r.next();
                let (dev, ts, a, b) = ((y % 8) as u8, 1000 + (y >> 8) as u32 % 2_000_000, 1 + (y >> 32) % 300, 1 + (y >> 44) % 300);
                let e = match (y >> 4) % 4 {
                    0 => encode_event(EV_ASKED, dev, 0, ts, a, 0),
                    1 => encode_event(if x & 1 == 0 { EV_NAME_SAID } else { EV_NAME_JOINED }, dev, 0, ts, a, b),
                    k => encode_event(if k == 2 { EV_TCP } else { EV_UDP }, dev, (y >> 56) as u16, ts, b, 0),
                };
                v.extend_from_slice(&e.unwrap());
            }
            if x >> 20 & 3 == 0 {
                let i = (x >> 24) as usize % v.len();
                v[i] ^= 1 << ((x >> 40) % 8);
            }
            if x >> 22 & 7 == 0 {
                v.truncate((x >> 28) as usize % v.len());
            }
            (CMD_EVENTS, v)
        } else {
            let len = if x >> 8 & 3 == 0 { [0, 1, 4, 8, 24, 48][(x >> 16) as usize % 6] } else { (x >> 16) as usize % 100 };
            let small = x >> 40 & 1 == 0;
            let c = [0, 1, 2, 3, 4, 5, 6, 7, 8, CMD_USERS, CMD_FORGET][(x >> 44) as usize % 11]; // a reset only now and then, so the table fills between them
            (if c == CMD_RESET && x >> 60 != 0 { CMD_STATS } else { c }, (0..len).map(|_| if small { (r.next() % 5) as u8 } else { r.next() as u8 }).collect())
        };
        let room = (x >> 48) as usize % 700;
        let (st, n) = s.run(P, c, &inb, &mut out[..room]);
        assert!(n <= room && matches!(st, ST_OK | ST_BAD_INPUT | ST_BAD_CMD));
        if st != ST_OK {
            assert_eq!(n, 0);
        }
    }
    let x = stats(s);
    assert!(x.events_ok > 100_000 && x.events_bad > 1000 && x.sweeps > 0 && x.resets > 0 && x.edges > 100, "{x:?}");
    assert!(x.counters[0] > 0 && x.counters[6] > 0, "evictions and the caps were reached: {x:?}");
    assert_eq!(x.edges as usize, s.tab.edges().count());

    // the decoders refuse what the format does not allow
    let mut rec = [0u8; WALK_REC];
    rec[1] = 2; // tcp
    rec[6] = 1; // count
    rec[16] = 3; // from = device 3
    assert!(decode_walk(&rec, 3).is_some());
    assert!(decode_walk(&rec, 4).is_none(), "an own edge of another device");
    for (i, v) in [(0usize, 3u8), (1, 6), (2, 5), (3, 1), (14, 1), (6, 0)] {
        let mut bad = rec;
        bad[i] = v;
        assert!(decode_walk(&bad, 3).is_none(), "byte {i}");
    }
    let mut bad = rec;
    bad[0] = HOP_NAMED;
    assert!(decode_walk(&bad, 3).is_none(), "a named hop that is not an answered edge");
    assert!(decode_walk(&rec[1..], 3).is_none() && decode_stats(&[0; 107]).is_none() && decode_info(&[0; 39]).is_none());
}

/// The window's parts lie one after the other. Both sides take these numbers from here, so nothing else would notice an overlap.
#[test]
fn the_layout_and_the_version_word() {
    assert_eq!((ABI_WORD >> 16, ABI_WORD & 0xFFFF), (u32::from(ABI_MAJOR), u32::from(ABI_MINOR)));
    assert_eq!((STACK_OFF, IO_OFF, WINDOW_END), (IMAGE_MAX, IMAGE_MAX + STACK_SIZE, IMAGE_MAX + STACK_SIZE + IO_SIZE));
    const { assert!(IN_OFF >= H_ABI + 4 && OUT_OFF == IN_OFF + IN_MAX && OUT_OFF + OUT_MAX == IO_SIZE) };
}

/// A reply of any size holds as many whole records as fit, and the pages together are the whole answer.
#[test]
fn a_page_of_any_size_is_filled_and_not_overrun() {
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    let mut b = Vec::new();
    for p in 0..9u16 {
        b.extend_from_slice(&encode_event(EV_TCP, 1, 1000 + p, 10, 600, 0).unwrap()); // four ports, then "many"
        b.extend_from_slice(&encode_event(EV_UDP, 1, 1000 + p, 10, 600, 0).unwrap());
    }
    assert_eq!(cmd(s, CMD_EVENTS, &b).0, ST_OK);
    let mut kinds = Vec::new();
    s.tab.walk(1, |_, e| kinds.push(e.kind));
    kinds.sort();
    assert_eq!(kinds.len(), 10);
    assert!(kinds.contains(&Kind::ManyTcp) && kinds.contains(&Kind::ManyUdp));
    for (c, hdr) in [(CMD_WALK, WALK_HDR), (CMD_EXPLAIN, EXPLAIN_HDR)] {
        for size in hdr + WALK_REC..hdr + 4 * WALK_REC {
            let (mut skip, mut got) = (0u32, Vec::new());
            while skip < 10 {
                let mut inb = [&[1u8, 0, 0, 0][..], &skip.to_le_bytes()].concat();
                if c == CMD_EXPLAIN {
                    inb.extend_from_slice(&600u64.to_le_bytes());
                }
                let mut out = vec![0u8; size];
                let (st, n) = s.run(P, c, &inb, &mut out);
                let full = ((size - hdr) / WALK_REC).min(10 - skip as usize);
                assert_eq!((st, n), (ST_OK, hdr + full * WALK_REC), "command {c}, {size} bytes, from {skip}");
                got.extend(out[hdr..n].chunks(WALK_REC).map(|r| decode_walk(r, 1).unwrap().edge.kind));
                skip = u32::from_le_bytes(out[4..8].try_into().unwrap());
            }
            got.sort();
            assert_eq!(got, kinds);
        }
    }
}

/// A field that the format says is 0 is refused when it is not, for the kinds that `bad_input_is_refused...` does not try.
#[test]
fn an_event_with_a_stray_field_stores_nothing() {
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    assert_eq!(cmd(s, CMD_EVENTS, &encode_event(EV_TCP, 1, 443, 10, 600, 0).unwrap()).0, ST_OK);
    let mut name = encode_event(EV_NAME_SAID, 1, 0, 11, 500, 600).unwrap();
    name[2] = 1; // a name has no port
    let mut udp = encode_event(EV_UDP, 1, 53, 11, 601, 0).unwrap();
    udp[16] = 1; // a connection has no second place
    for r in [name, udp] {
        assert_eq!(cmd(s, CMD_EVENTS, &r).0, ST_BAD_INPUT);
    }
    let x = stats(s);
    assert_eq!((x.edges, x.names, x.addrs, x.devices, x.events_ok, x.events_bad), (1, 0, 1, 1, 1, 2));
}

/// What the kernel decodes comes from a server it does not trust: one wrong byte at a time.
#[test]
fn a_record_outside_the_format_is_refused_by_the_kernel_side() {
    use neuro_core::accesstab as acc;
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    let set = |r: &[u8], i: usize, v: u8| {
        let mut b = r.to_vec();
        b[i] = v;
        b
    };
    assert_eq!(cmd(s, CMD_ACCESS_EVENTS, &encode_access(acc::K_SIGNED_IN, 7, acc::O_USER, 3, 0, 0, 1234)).0, ST_OK);
    let q = [&[acc::Q_ALL, 0, 0, 0][..], &[0; 12]].concat();
    let rec = cmd(s, CMD_ACCESS, &q).1[ACCESS_HDR..].to_vec();
    let (r, class) = decode_access(&rec).unwrap();
    assert_eq!((r.session, r.target, r.first, r.last, r.count, class), (7, 3, 1234, 1234, 1, CLASS_VERIFIED));
    assert!(decode_access(&rec[..ACCESS_REC - 1]).is_none() && decode_access(&[&rec[..], &[0]].concat()).is_none());
    for (i, v, why) in [(31, 1, "the pad byte"), (26, 0, "no kind"), (26, 9, "an unknown kind"), (30, CLASS_INFERRED, "another class"), (24, 0, "seen 0 times"), (0, 0, "a sign-in without a session")] {
        assert!(decode_access(&set(&rec, i, v)).is_none(), "{why}");
    }
    let mut inb = [0u8; LABEL_IN];
    inb.copy_from_slice(&encode_label(T_DETECTION, 5, V_RIGHT, R_OTHER, 99));
    assert_eq!(cmd(s, CMD_LABEL, &inb).0, ST_OK);
    let rec = cmd(s, CMD_LABELS, &[0; 4]).1[LABELS_HDR..].to_vec();
    assert!(decode_label(&rec).is_some_and(|(r, _)| (r.target, r.ts) == (5, 99)));
    assert!(decode_label(&set(&rec, 17, 1)).is_none() && decode_label(&set(&rec, LABEL_REC - 1, 1)).is_none());
    assert!(decode_label(&[&rec[..], &[0]].concat()).is_none() && decode_label(&rec[..LABEL_REC - 1]).is_none());
    let info = cmd(s, CMD_INFO, &[]).1;
    assert!(decode_info(&info).is_some());
    for i in [33, 38, 39] {
        assert!(decode_info(&set(&info, i, 1)).is_none(), "byte {i}");
    }
    assert!(decode_info(&[&info[..], &[0]].concat()).is_none());
}

/// The servers on the device are built with overflow checks: a sum that grows too large stops the server, and the graph starts
/// again empty. So no input may do that. `Cargo.toml` sets the checks for this build too, or this test would prove nothing.
#[test]
fn no_command_makes_a_number_overflow() {
    let on = std::panic::catch_unwind(|| std::hint::black_box(u32::MAX) + std::hint::black_box(1)).is_err();
    assert!(on, "this build has no overflow checks");
    static S: Mutex<Small> = Mutex::new(Server::zeroed());
    let mut g = S.lock().unwrap();
    let s = &mut *g;
    let mut r = Rng(0x0089_000F);
    // the ends of each range, and the steps of the clock: hours, the window, and where the 16 bits of an hour start again
    const W: u32 = 7 * 86_400;
    const TIMES: [u32; 14] = [0, 1, 3599, 3600, W - 1, W, W + 1, 65_535 * 3600, 65_536 * 3600, 0x7FFF_FFFF, 0x8000_0000, u32::MAX - W, u32::MAX - 1, u32::MAX];
    let (mut ok, mut refused) = (0u32, 0u32);
    for i in 0..400_000u32 {
        let x = r.next();
        let ts = TIMES[x as usize % 14].wrapping_add((x >> 8) as u32 % 3).wrapping_sub(1);
        let id = |v: u64| [v % 40, u64::MAX - v % 40, v][(v >> 32) as usize % 3];
        let (a, b, dev) = (id(r.next()), id(r.next()), [(x >> 16) as u8 % 6, 255, (x >> 16) as u8][(x >> 24) as usize % 3]);
        let port = [0, 1, 443, 65_535, (x >> 40) as u16][(x >> 56) as usize % 5];
        let (c, mut inb): (u32, Vec<u8>) = match r.next() % 16 {
            0..=6 => {
                let kind = 1 + (x >> 32) as u8 % 6;
                let one = [port, 0][(x >> 60) as usize % 2];
                let Some(e) = encode_event(kind, dev, one, ts, a, b).or(encode_event(kind, dev, 0, ts, a, 0)).or(encode_event(EV_TCP, dev, port, ts, a, 0)) else { continue };
                (if x >> 63 == 1 { CMD_EVENTS } else { CMD_EVENTS_INFERRED }, e.repeat(1 + (x >> 50) as usize % 4))
            }
            7 => (CMD_SWEEP, ts.to_le_bytes().to_vec()),
            8 => (CMD_WALK, [[dev, 0, 0, 0], ts.to_le_bytes()].concat()),
            9 => (CMD_EXPLAIN, [&[dev, 0, 0, 0][..], &ts.to_le_bytes(), &a.to_le_bytes()].concat()),
            10 => (CMD_USERS, [&[dev % 2, 0, 0, 0, 0, 0, 0, 0][..], &a.to_le_bytes()].concat()),
            11 => (if i % 50 == 0 { CMD_FORGET } else { CMD_DEVICE }, vec![dev]),
            12 => (CMD_LABEL, encode_label(1 + dev % 3, a, 1 + port as u8 % 3, 1 + (port >> 8) as u8 % 5, ts).to_vec()),
            13 => (CMD_ACCESS_EVENTS, encode_access(1 + dev % 6, a, port as u8 % 8, b, (port >> 8) as u8 % 16, dev % 4, ts).to_vec()),
            14 => (CMD_ACCESS, [&[dev % 4, port as u8 % 8, 0, 0][..], &ts.to_le_bytes(), &a.to_le_bytes()].concat()),
            _ => ([CMD_STATS, CMD_LABELS, CMD_INFO, CMD_OUTCOME, CMD_LABELS_LOAD][x as usize % 5], ts.to_le_bytes().to_vec()),
        };
        if x % 97 == 0 && !inb.is_empty() {
            let at = b as usize % inb.len();
            inb[at] ^= (a as u8) | 1;
        }
        match cmd(s, c, &inb).0 {
            ST_OK => ok += 1,
            _ => refused += 1,
        }
    }
    assert!(ok > 250_000 && refused > 1_000, "{ok} {refused}");
    let x = stats(s);
    assert!(x.edges > 100 && x.counters.iter().any(|&c| c > 0), "the table was in use");
}
