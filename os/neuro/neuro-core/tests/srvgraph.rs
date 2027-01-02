// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The graph of a server (ADR 0089 Amendment A8), against made-up attack traffic. Every address is from the ranges for documentation.
#![cfg(feature = "graphtab")]
use neuro_core::accesstab as at;
use neuro_core::graphsrv::{encode_access, CMD_ACCESS, CMD_ACCESS_EVENTS, CMD_RESET, CMD_SWEEP, ST_BAD_CMD, ST_BAD_INPUT, ST_OK};
use neuro_core::graphtab::{CLASS_DECLARED, CLASS_OBSERVED};
use neuro_core::outstart::{start, Sent, Start};
use neuro_core::outtab::*;
use neuro_core::peerkey::Ip;
use neuro_core::srvgraph::*;

const ME: [u8; 4] = [192, 0, 2, 10];
const CLOCK: [u8; 4] = [198, 51, 100, 1];
const HOOK: [u8; 4] = [203, 0, 113, 7];

fn id(ip: [u8; 4]) -> u64 {
    neuro_core::splitmix64(0x5EED ^ u32::from_be_bytes(ip) as u64) | 1
}
fn rng(s: &mut u64) -> u64 {
    *s = s.wrapping_add(1);
    neuro_core::splitmix64(*s)
}

fn v4(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 12];
    f.extend([8, 0, 0x45, 0]);
    f.extend(((20 + l4.len()) as u16).to_be_bytes());
    f.extend([0, 0, 0, 0, 64, proto, 0, 0]);
    f.extend(src);
    f.extend(dst);
    f.extend(l4);
    f
}
fn tcp(port: u16, flags: u8) -> Vec<u8> {
    let mut b = vec![0u8; 20];
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[12] = 0x50;
    b[13] = flags;
    b
}
fn udp(port: u16) -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b
}
fn v6(next: u8, rest: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 12];
    f.extend([0x86, 0xDD, 0x60, 0, 0, 0]);
    f.extend((rest.len() as u16).to_be_bytes());
    f.extend([next, 64]);
    f.extend([0u8; 16]);
    f.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
    f.extend(rest);
    f
}

/// The kernel's part in small: a frame that leaves, read and told to the graph.
fn sends(g: &mut ServerGraph, frame: &[u8], ts: u32) {
    if let Some(s) = start(frame) {
        let a = match s.dst {
            Some(Ip::V4(a)) => id(a),
            Some(Ip::V6(_)) => 6,
            None => 0,
        };
        assert_eq!(g.run(CMD_OUT_EVENTS, &encode_out_event(W_STARTED, 0, s.proto, a, s.port, ts, (0, 0)), &mut []), (ST_OK, 0));
    }
}
fn allow(g: &mut ServerGraph, purpose: u8, proto: u8, ip: [u8; 4], port: u16, ts: u32, who: (u64, u64)) -> u32 {
    g.run(CMD_OUT_EVENTS, &encode_out_event(W_DECLARE, purpose, proto, id(ip), port, ts, who), &mut []).0
}
/// Every record over pages of `room` records, and the counters of the header.
fn read(g: &mut ServerGraph, which: u8, room: usize) -> (Vec<(Out, u8)>, [u32; 8]) {
    let (mut v, mut skip) = (Vec::new(), 0u32);
    loop {
        let mut out = vec![0xAA; OUT_HDR + room * OUT_REC + 7];
        let mut ask = [which, 0, 0, 0, 0, 0, 0, 0];
        ask[4..].copy_from_slice(&skip.to_le_bytes());
        let (st, n) = g.run(CMD_OUT, &ask, &mut out);
        assert_eq!(st, ST_OK);
        let h: [u32; 8] = core::array::from_fn(|i| u32::from_le_bytes(out[4 * i..4 * i + 4].try_into().unwrap()));
        v.extend(out[OUT_HDR..n].chunks(OUT_REC).map(|r| decode_out(r).expect("a record the kernel accepts")));
        assert!(h[1] as usize == v.len());
        if h[1] == h[0] {
            return (v, h);
        }
        assert!(h[1] > skip);
        skip = h[1];
    }
}
fn odd(g: &mut ServerGraph) -> Vec<Out> {
    read(g, 0, 50).0.into_iter().map(|r| r.0).filter(|o| o.purpose == 0).collect()
}
/// A machine with its clock and an alert hook that the owner set in session 77 from address 5.
fn machine() -> ServerGraph {
    let mut g = ServerGraph::zeroed();
    assert_eq!(allow(&mut g, P_TIME, UDP, CLOCK, 123, 10, (0, 0)), ST_OK);
    assert_eq!(allow(&mut g, P_ALERT, TCP, HOOK, 443, 20, (77, 5)), ST_OK);
    g
}

#[test]
fn a_quiet_week_shows_nothing_odd() {
    let mut g = machine();
    for h in 0..7 * 24 {
        sends(&mut g, &v4(ME, CLOCK, UDP, &udp(123)), 100 + h * 3600);
        sends(&mut g, &v4(ME, HOOK, TCP, &tcp(443, 0x02)), 200 + h * 3600);
    }
    let (v, h) = read(&mut g, 0, 50);
    assert_eq!((v.len(), h[4]), (2, 0));
    // the alert hook leads to the session that set it, and to where that one had signed in
    let hook = v.iter().find(|r| r.0.purpose == P_ALERT).unwrap();
    assert_eq!((hook.0.session, hook.0.source, hook.0.count, hook.1), (77, 5, 168, CLASS_OBSERVED));
    let (d, _) = read(&mut g, 1, 50);
    assert!(d.len() == 2 && d.iter().all(|r| r.1 == CLASS_DECLARED && r.0.last == 0));
}

#[test]
fn a_server_that_was_taken_over_is_seen_at_its_first_connection() {
    let mut g = machine();
    sends(&mut g, &v4(ME, CLOCK, UDP, &udp(123)), 100);
    sends(&mut g, &v4(ME, [203, 0, 113, 66], TCP, &tcp(443, 0x02)), 1000);
    // a place that is allowed, on another port or with another protocol, is not allowed
    sends(&mut g, &v4(ME, HOOK, TCP, &tcp(8443, 0x02)), 1001);
    sends(&mut g, &v4(ME, CLOCK, TCP, &tcp(123, 0x02)), 1002);
    sends(&mut g, &v4(ME, CLOCK, UDP, &udp(53)), 1003);
    sends(&mut g, &v4(ME, [203, 0, 113, 67], 47, &[0; 4]), 1004); // a tunnel
    let o = odd(&mut g);
    let want = [(id([203, 0, 113, 66]), 443, TCP), (id(HOOK), 8443, TCP), (id(CLOCK), 123, TCP), (id(CLOCK), 53, UDP), (id([203, 0, 113, 67]), 0, 47)];
    assert_eq!(o.iter().map(|o| (o.addr, o.port, o.proto)).collect::<Vec<_>>(), want);
    assert!(o.iter().all(|o| (o.session, o.source, o.count) == (0, 0, 1)));
}

#[test]
fn strangers_who_scan_and_visit_leave_nothing() {
    let mut g = machine();
    let mut s = 1u64;
    for i in 0..200_000u32 {
        let who = (rng(&mut s) as u32).to_be_bytes();
        // what the machine answers: SYN-ACK, data, FIN-ACK, RST, RST-ACK, a ping, "port unreachable"
        let f = match i % 7 {
            0 => v4(ME, who, TCP, &tcp(rng(&mut s) as u16, 0x12)),
            1 => v4(ME, who, TCP, &tcp(rng(&mut s) as u16, 0x18)),
            2 => v4(ME, who, TCP, &tcp(rng(&mut s) as u16, 0x11)),
            3 => v4(ME, who, TCP, &tcp(rng(&mut s) as u16, 0x04)),
            4 => v4(ME, who, TCP, &tcp(rng(&mut s) as u16, 0x14)),
            5 => v4(ME, who, 1, &[0, 0, 0, 0]),
            _ => v4(ME, who, 1, &[3, 3, 0, 0]),
        };
        sends(&mut g, &f, i);
    }
    assert!(read(&mut g, 0, 50).0.is_empty());
}

#[test]
fn noise_does_not_push_out_how_it_began() {
    let mut g = machine();
    sends(&mut g, &v4(ME, CLOCK, UDP, &udp(123)), 100);
    sends(&mut g, &v4(ME, HOOK, TCP, &tcp(443, 2)), 101);
    sends(&mut g, &v4(ME, [203, 0, 113, 66], TCP, &tcp(4444, 2)), 1000);
    // now it scans the internet: 100,000 addresses, and one address on every port
    let mut s = 2u64;
    for i in 0..100_000u32 {
        sends(&mut g, &v4(ME, (rng(&mut s) as u32).to_be_bytes(), TCP, &tcp(22, 2)), 1001 + i / 100);
    }
    for p in 1..=65_535u16 {
        sends(&mut g, &v4(ME, [203, 0, 113, 99], TCP, &tcp(p, 2)), 3000);
    }
    let o = odd(&mut g);
    assert_eq!((o.len(), o[0].addr, o[0].port), (ODD, id([203, 0, 113, 66]), 4444));
    assert!(o[..ODD_FIRST].iter().all(|o| o.first <= 1001));
    let one: Vec<_> = o.iter().filter(|o| o.addr == id([203, 0, 113, 99])).collect();
    assert_eq!((one.len(), one.iter().filter(|o| o.port == 0).count(), one.iter().map(|o| o.count).sum::<u32>()), (PORTS + 1, 1, 65_535));
    // the expected ones are still there, and every odd start was counted
    let (v, h) = read(&mut g, 0, 7);
    assert_eq!((v.iter().filter(|r| r.0.purpose != 0).count(), h[4], h[6]), (2, 1 + 100_000 + 65_535, 0));
    assert!(h[5] > 90_000);
}

#[test]
fn a_setting_that_ended_allows_nothing_and_stays_readable() {
    let mut g = machine();
    sends(&mut g, &v4(ME, HOOK, TCP, &tcp(443, 2)), 100);
    let end = encode_out_event(W_WITHDRAW, P_ALERT, TCP, id(HOOK), 443, 200, (0, 0));
    assert_eq!(g.run(CMD_OUT_EVENTS, &end, &mut []).0, ST_OK);
    assert_eq!(g.run(CMD_OUT_EVENTS, &end, &mut []).0, ST_BAD_INPUT, "there is none any more");
    sends(&mut g, &v4(ME, HOOK, TCP, &tcp(443, 2)), 300);
    let (v, _) = read(&mut g, 0, 50);
    assert_eq!(v.iter().map(|r| (r.0.purpose, r.0.count)).collect::<Vec<_>>(), [(0, 1), (P_ALERT, 1)]);
    assert_eq!(read(&mut g, 1, 50).0.iter().find(|r| r.0.purpose == P_ALERT).unwrap().0.last, 200);
    // set again by another session: the new starts are that one's
    assert_eq!(allow(&mut g, P_ALERT, TCP, HOOK, 443, 400, (78, 6)), ST_OK);
    sends(&mut g, &v4(ME, HOOK, TCP, &tcp(443, 2)), 500);
    assert!(read(&mut g, 0, 50).0.iter().any(|r| (r.0.session, r.0.source, r.0.first) == (78, 6, 500)));
}

#[test]
fn a_declaration_without_a_place_shows_too_much_and_never_too_little() {
    let mut g = ServerGraph::zeroed();
    let ip = |i: u8| [198, 51, 100, i];
    for i in 0..DECLS as u8 {
        assert_eq!(allow(&mut g, P_LOG, TCP, ip(i), 6514, 1, (0, 0)), ST_OK);
    }
    assert_eq!(allow(&mut g, P_LOG, TCP, ip(3), 6514, 2, (0, 0)), ST_OK, "the same one again");
    assert_eq!(allow(&mut g, P_LOG, TCP, ip(99), 6514, 2, (0, 0)), ST_BAD_INPUT);
    sends(&mut g, &v4(ME, ip(99), TCP, &tcp(6514, 2)), 3);
    sends(&mut g, &v4(ME, ip(0), TCP, &tcp(6514, 2)), 3);
    assert_eq!(odd(&mut g).iter().map(|o| o.addr).collect::<Vec<_>>(), [id(ip(99))]);
    assert_eq!(read(&mut g, 1, 9).1[3], 1);
    // one that ended gives its place
    g.run(CMD_OUT_EVENTS, &encode_out_event(W_WITHDRAW, P_LOG, TCP, id(ip(7)), 6514, 4, (0, 0)), &mut []);
    assert_eq!(allow(&mut g, P_LOG, TCP, ip(99), 6514, 5, (0, 0)), ST_OK);
    assert!(read(&mut g, 1, 9).0.iter().all(|r| r.0.last == 0));
}

#[test]
fn guessing_the_key_from_many_addresses_hides_neither_sessions_nor_starts() {
    let mut g = machine();
    let acc = |g: &mut ServerGraph, r: [u8; 24]| assert_eq!(g.run(CMD_ACCESS_EVENTS, &r, &mut []).0, ST_OK);
    acc(&mut g, encode_access(at::K_SIGNED_IN, 77, at::O_USER, 0, 0, 0, 15));
    acc(&mut g, encode_access(at::K_USED_FROM, 77, at::O_OUTSIDE, 5, 0, 0, 15));
    sends(&mut g, &v4(ME, [203, 0, 113, 66], TCP, &tcp(443, 2)), 50);
    let mut s = 3u64;
    for i in 0..100_000u32 {
        acc(&mut g, encode_access(at::K_REFUSED_AT, 0, at::O_OUTSIDE, rng(&mut s) | 1, 0, 0, 100 + i));
    }
    // "what was signed in from address 5?" leads to the session, and the session to the alert hook it set
    let mut ask = [0u8; 16];
    ask[..2].copy_from_slice(&[at::Q_SOURCE, at::O_OUTSIDE]);
    ask[8] = 5;
    let mut out = [0u8; 4096];
    let (st, n) = g.run(CMD_ACCESS, &ask, &mut out);
    assert_eq!((st, n), (ST_OK, 32 + 2 * 32));
    assert_eq!(odd(&mut g).len(), 1);
    assert!(read(&mut g, 1, 50).0.iter().any(|r| r.0.session == 77));
}

#[test]
fn a_week_later_it_is_forgotten_and_what_is_in_force_stays() {
    let mut g = machine();
    for i in 0..40u8 {
        sends(&mut g, &v4(ME, [203, 0, 113, i], TCP, &tcp(1, 2)), 100 + i as u32);
    }
    sends(&mut g, &v4(ME, CLOCK, UDP, &udp(123)), 100);
    let sweep = |g: &mut ServerGraph, t: u32| assert_eq!(g.run(CMD_SWEEP, &t.to_le_bytes(), &mut []).0, ST_OK);
    sweep(&mut g, 105 + WINDOW_S);
    let o = odd(&mut g);
    assert_eq!((o.len(), o[0].first, o[33].first), (34, 106, 139), "the order stays");
    assert_eq!(read(&mut g, 0, 50).0.len(), 34);
    sweep(&mut g, 1000 + WINDOW_S);
    assert!(read(&mut g, 0, 50).0.is_empty());
    assert_eq!(read(&mut g, 1, 50).0.len(), 2);
    // told late, it began earlier
    for t in [9000, 8000, 8500] {
        sends(&mut g, &v4(ME, [203, 0, 113, 66], TCP, &tcp(443, 2)), t);
    }
    assert_eq!(odd(&mut g).iter().map(|o| (o.first, o.last, o.count)).collect::<Vec<_>>(), [(8000, 9000, 3)]);
    g.run(CMD_ACCESS_EVENTS, &encode_access(at::K_SIGNED_IN, 77, at::O_USER, 0, 0, 0, 15), &mut []);
    assert_eq!(g.access.len(), 1);
    assert_eq!(g.run(CMD_RESET, &[], &mut []).0, ST_OK);
    assert!(read(&mut g, 0, 50).0.is_empty() && read(&mut g, 1, 50).0.is_empty() && g.access.is_empty());
}

#[test]
fn what_leaves_is_read_or_said_to_be_unread() {
    let to = |proto, port| Some(Start { proto, dst: Some(Ip::V4(HOOK)), port, syn: (0, 0) });
    let lost = Some(Start { proto: UNREAD, dst: None, port: 0, syn: (0, 0) });
    let f = |p, b: &[u8]| v4(ME, HOOK, p, b);
    assert_eq!(start(&f(TCP, &tcp(443, 0x02))), to(TCP, 443));
    assert_eq!(start(&f(TCP, &tcp(443, 0xC2))), to(TCP, 443), "ECN set-up");
    assert_eq!(start(&f(TCP, &tcp(443, 0x03))), to(TCP, 443), "SYN with FIN");
    assert_eq!(start(&f(TCP, &tcp(443, 0x10))), None);
    assert_eq!(start(&f(1, &[8, 0, 0, 0])), to(1, 0));
    assert_eq!(start(&f(1, &[13, 0, 0, 0])), lost);
    assert_eq!(start(&f(2, &[0x16, 0])), None);
    assert_eq!(start(&f(TCP, &tcp(443, 2)[..19])), lost);
    assert_eq!(start(&f(UNREAD, &[0; 30])), lost);
    for n in 0..34 {
        assert_eq!(start(&f(UDP, &udp(53))[..n]), lost, "cut at {n}");
    }
    // options before the ports
    let mut o = f(UDP, &[&[1u8, 1, 1, 1][..], &udp(53)].concat());
    o[14] = 0x46;
    assert_eq!(start(&o), to(UDP, 53));
    // fragments: the first, a later one, and the one that can write over the flags
    let mut q = f(TCP, &tcp(443, 2));
    q[20] = 0x20;
    assert_eq!(start(&q), to(TCP, 443));
    (q[20], q[21]) = (0, 3);
    assert_eq!(start(&q), None);
    q[21] = 1;
    assert_eq!(start(&q), lost);
    // ARP, a VLAN tag, something else
    let ether = |a, b| [&[0u8; 12][..], &[a, b], &[0; 40]].concat();
    assert_eq!((start(&ether(8, 6)), start(&ether(0x81, 0)), start(&ether(0x88, 0xCC))), (None, lost, lost));
    // IPv6, with a header on the way, neighbour discovery, membership behind hop-by-hop
    let six = |s: Option<Start>| s.map(|s| (s.proto, matches!(s.dst, Some(Ip::V6(a)) if a[15] == 9), s.port));
    assert_eq!(six(start(&v6(TCP, &tcp(443, 2)))), Some((TCP, true, 443)));
    assert_eq!(six(start(&v6(60, &[&[UDP, 0, 0, 0, 0, 0, 0, 0][..], &udp(53)].concat()))), Some((UDP, true, 53)));
    assert_eq!(six(start(&v6(44, &[&[UDP, 0, 0, 1, 0, 0, 0, 0][..], &udp(53)].concat()))), Some((UDP, true, 53)));
    assert_eq!(start(&v6(44, &[&[UDP, 0, 0, 8, 0, 0, 0, 0][..], &udp(53)].concat())), None);
    assert_eq!(start(&v6(58, &[135, 0, 0, 0])), None);
    assert_eq!(start(&v6(0, &[58, 0, 0, 0, 0, 0, 0, 0, 143, 0])), None);
    assert_eq!(six(start(&v6(58, &[128, 0, 0, 0]))), Some((58, true, 0)));
    assert_eq!(start(&v6(0, &[0u8; 64])), lost, "a chain without end");
    assert_eq!(start(&v6(60, &[6, 200, 0, 0])), lost);
}

#[test]
fn no_frame_and_no_command_stops_it() {
    let (mut s, mut g, mut most) = (4u64, ServerGraph::zeroed(), 0);
    let bases = [v4(ME, HOOK, TCP, &tcp(1, 2)), v4(ME, HOOK, 1, &[8; 9]), v6(0, &[0; 50]), v6(44, &[6; 50])];
    let mut out = [0u8; 300];
    for i in 0..300_000usize {
        let mut f = bases[i % 4].clone();
        for _ in 0..1 + rng(&mut s) % 5 {
            let at = rng(&mut s) as usize % f.len();
            f[at] = rng(&mut s) as u8;
        }
        f.truncate(rng(&mut s) as usize % (f.len() + 1));
        if let Some(x) = start(&f) {
            assert_eq!(x.dst.is_none(), x.proto == UNREAD);
        }
        sends(&mut g, &f, rng(&mut s) as u32);
        most = most.max(g.out.outs().count());
        // any bytes as events: small values, so that many of them are good
        let mut b = [0u8; 41];
        for (k, v) in [(0, 5), (1, 8), (2, 20), (4, 3), (16, 4), (24, 3), (32, 3)] {
            b[k] = (rng(&mut s) % v) as u8;
        }
        if i % 9 == 0 {
            b[rng(&mut s) as usize % 40] = 255;
        }
        b[8..12].copy_from_slice(&(rng(&mut s) as u32).to_le_bytes());
        let n = if i % 50 == 0 { rng(&mut s) as usize % 42 } else { 40 };
        g.run(CMD_OUT_EVENTS, &b[..n], &mut []);
        // a sweep or a reset seldom, so that the tables fill between two of them
        let cmd = if i % 5000 == 0 { [CMD_SWEEP, CMD_RESET][i / 5000 % 2] } else { [CMD_ACCESS_EVENTS, CMD_ACCESS, CMD_OUT, 34, 0][i % 5] };
        g.run(cmd, &b[..[4, 1, 24, 16, 8, 0, 3][rng(&mut s) as usize % 7]], &mut out);
    }
    assert!(most > ODD, "the tables were full: {most}");
    read(&mut g, 0, 3);
    read(&mut g, 1, 1);
    assert_eq!((g.run(CMD_SWEEP, &[0; 4], &mut []).0, g.run(CMD_RESET, &[], &mut []).0), (ST_OK, ST_OK));
}

#[test]
fn a_record_cannot_say_more_than_it_may() {
    let mut g = ServerGraph::zeroed();
    let bad = [
        encode_out_event(W_STARTED, P_TIME, UDP, 1, 123, 1, (0, 0)),     // a start does not say what it is for
        encode_out_event(W_STARTED, 0, UDP, 1, 123, 1, (7, 0)),          // nor who allowed it
        encode_out_event(W_STARTED, 0, UDP, 0, 123, 1, (0, 0)),          // only what was not read has no address
        encode_out_event(W_STARTED, 0, UNREAD, 1, 0, 1, (0, 0)),
        encode_out_event(W_STARTED, 0, 47, 1, 5, 1, (0, 0)),
        encode_out_event(W_DECLARE, 0, UDP, 1, 123, 1, (0, 0)),
        encode_out_event(W_DECLARE, P_PROGRAM + 1, UDP, 1, 123, 1, (0, 0)),
        encode_out_event(W_DECLARE, P_TIME, UDP, 0, 123, 1, (0, 0)),     // no "any address"
        encode_out_event(W_DECLARE, P_TIME, UDP, 1, 0, 1, (0, 0)),       // no "any port"
        encode_out_event(W_DECLARE, P_TIME, UNREAD, 1, 0, 1, (0, 0)),    // what cannot be read cannot be allowed
        encode_out_event(W_DECLARE, P_ALERT, TCP, 1, 443, 1, (0, 5)),    // a place without a session
        encode_out_event(4, 0, TCP, 1, 1, 1, (0, 0)),
    ];
    for (i, r) in bad.iter().enumerate() {
        assert_eq!(g.run(CMD_OUT_EVENTS, r, &mut []).0, ST_BAD_INPUT, "{i}");
    }
    assert_eq!(read(&mut g, 0, 5).1, [0, 0, bad.len() as u32, 0, 0, 0, 0, 0]);
    assert_eq!(g.run(CMD_OUT, &[2, 0, 0, 0, 0, 0, 0, 0], &mut [0; 99]).0, ST_BAD_INPUT);
    // the commands of a home are not here: there is no way to tell it of a visitor
    for c in [1, 3, 4, 8, 12, 16, 17] {
        assert_eq!(g.run(c, &[0; 24], &mut [0; 99]).0, ST_BAD_CMD);
    }
}

#[test]
fn a_syn_that_is_sent_again_is_one_start() {
    let syn = |sport: u16, seq: u32, ip| {
        let mut b = tcp(443, 2);
        b[..2].copy_from_slice(&sport.to_be_bytes());
        b[4..8].copy_from_slice(&seq.to_be_bytes());
        v4(ME, ip, TCP, &b)
    };
    let mut k = Sent::new();
    assert_eq!(k.sent(&syn(33_000, 7, HOOK)).map(|s| s.syn), Some((33_000, 7)));
    for _ in 0..5 {
        assert!(k.sent(&syn(33_000, 7, HOOK)).is_none());
    }
    // another sequence number, source port or place is another start
    for f in [syn(33_000, 8, HOOK), syn(33_001, 7, HOOK), syn(33_000, 7, CLOCK)] {
        assert!(k.sent(&f).is_some() && k.sent(&f).is_none());
    }
    // the clock asks from one port, each time anew
    assert!((0..3).all(|_| k.sent(&v4(ME, CLOCK, UDP, &udp(123))).is_some()));
    // noise can make one count twice, never hide one
    for i in 0..1000 {
        assert!(k.sent(&syn(34_000, i, HOOK)).is_some());
    }
    assert!(k.sent(&syn(33_000, 7, HOOK)).is_some());
}
