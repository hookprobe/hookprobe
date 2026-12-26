// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Audit E7 (Neuro doc 105, detection check doc 106, operator go 2026-12-14): DNS tunnelling by VOLUME, event-only.
//!
//! Rule 119 judges one name at a time. A tunnel is visible by its volume: many new names under one domain, record
//! types normal clients do not ask for, or DNS over TCP. These run on every client query Shield sees (any resolver,
//! UDP and TCP; `shield::on_client_frame`), keyed on the client's IPv4 address, observe-only like rule 119.
//!
//! | rule | detector | level | benign peak (doc 105) |
//! |---|---|---|---|
//! | 146 | distinct names under one registered domain from one client, 10 min | ≥ 64 | 10 |
//! | 147 | TXT / NULL / ANY queries from one client, 10 min | ≥ 32 | 0 |
//! | 148 | TCP/53 connections (SYNs) from one client, 1 h | ≥ 10 | 0 |
//!
//! Doc 106 G2 and G3 passed for 146 and 147 on iodine, dnscat2 and dns2tcp. DNS over TCP queries go through the
//! same tests (Shield parses the first data segment). R-119a (a gate on rule 119) is not built: doc 106 G4 failed.
//!
//! * The registered domain is `dga::registrable` (the label before a known one- or two-label suffix). Names are
//!   compared case-folded (DNS 0x20 mixed case is one name).
//! * Distinct names are counted exactly up to the level: a set of 64 name hashes (32-bit FNV-1a, case-folded) per
//!   (client, domain).
//! * 32 clients, 4 domains each; full tables replace the entry used longest ago. Windows start at the first query.
#![cfg_attr(not(feature = "apmode"), allow(dead_code))] // called from the AP loop only (and its gate)

const CLIENTS: usize = 32;
const DOMS: usize = 4;
const WINDOW: u64 = 600;
const TCP_WINDOW: u64 = 3600;

pub const LEVEL_NAMES: u16 = 64;
pub const LEVEL_RR: u32 = 32;
pub const LEVEL_TCP: u32 = 10;

pub const RULE_DNS_VOLUME: u16 = 146;
pub const RULE_DNS_RARE_RR: u16 = 147;
pub const RULE_DNS_TCP: u16 = 148;

const QTYPE_NULL: u16 = 10;
const QTYPE_TXT: u16 = 16;
const QTYPE_ANY: u16 = 255;

#[derive(Clone, Copy)]
struct Dom {
    h: u32,
    from: u64,
    n: u16,
    names: [u32; LEVEL_NAMES as usize],
}
const D0: Dom = Dom { h: 0, from: 0, n: 0, names: [0; LEVEL_NAMES as usize] };

#[derive(Clone, Copy)]
struct Cl {
    client: u32,
    seen: u64,
    rr_from: u64,
    rr_n: u32,
    tcp_from: u64,
    tcp_n: u32,
    d: [Dom; DOMS],
}
const C0: Cl = Cl { client: 0, seen: 0, rr_from: 0, rr_n: 0, tcp_from: 0, tcp_n: 0, d: [D0; DOMS] };

struct Tab {
    c: [Cl; CLIENTS],
    /// events raised per rule 146..=148
    fired: [u32; 3],
}
// SAFETY: one writer and reader, the AP loop on core 0 (Shield's own tables live there too).
static mut TAB: Tab = Tab { c: [C0; CLIENTS], fired: [0; 3] };
fn tab() -> &'static mut Tab {
    unsafe { &mut *core::ptr::addr_of_mut!(TAB) }
}

pub fn fired() -> [u32; 3] {
    tab().fired
}

/// A client's open windows: (rare-type queries, TCP/53 connections); (0, 0) for a client not in the table.
pub fn counts(ip: u32) -> (u32, u32) {
    tab().c.iter().find(|c| c.client == ip && ip != 0).map_or((0, 0), |c| (c.rr_n, c.tcp_n))
}

fn fnv(s: &[u8]) -> u32 {
    let mut h = 0x811c_9dc5u32;
    for &c in s {
        h = (h ^ c.to_ascii_lowercase() as u32).wrapping_mul(0x0100_0193);
    }
    h | 1
}

fn client(t: &mut Tab, ip: u32, now: u64) -> usize {
    if let Some(i) = t.c.iter().position(|c| c.client == ip) {
        t.c[i].seen = now;
        return i;
    }
    let mut o = 0;
    for (k, c) in t.c.iter().enumerate() {
        if c.client == 0 {
            o = k;
            break;
        }
        if c.seen < t.c[o].seen {
            o = k;
        }
    }
    t.c[o] = Cl { client: ip, seen: now, ..C0 };
    o
}

fn raise(t: &mut Tab, rule: u16, ip: u32) {
    // behavioural: observe-only, the 300 s refire per (rule, client), DNS corroboration axis
    if crate::rules::dns_volume_verdict(rule, ip) {
        t.fired[(rule - RULE_DNS_VOLUME) as usize] += 1;
    }
}

/// A client's DNS query that Shield parsed (UDP, or the first data segment of DNS over TCP).
pub fn query(ip: u32, name: &[u8], qtype: u16) {
    query_at(ip, name, qtype, crate::behavioral::now_secs());
}

pub fn query_at(ip: u32, name: &[u8], qtype: u16, now: u64) {
    if ip == 0 || name.is_empty() {
        return;
    }
    let t = tab();
    let i = client(t, ip, now);
    if matches!(qtype, QTYPE_TXT | QTYPE_NULL | QTYPE_ANY) {
        let c = &mut t.c[i];
        if c.rr_n == 0 || now.saturating_sub(c.rr_from) >= WINDOW {
            c.rr_from = now;
            c.rr_n = 0;
        }
        c.rr_n += 1;
        if c.rr_n >= LEVEL_RR {
            raise(t, RULE_DNS_RARE_RR, ip);
        }
    }
    let h = fnv(crate::dga::registrable(name));
    let nh = fnv(name);
    let c = &mut t.c[i];
    let k = c.d.iter().position(|d| d.h == h).unwrap_or_else(|| {
        let mut o = 0;
        for (k, d) in c.d.iter().enumerate() {
            if d.h == 0 {
                o = k;
                break;
            }
            if d.from < c.d[o].from {
                o = k;
            }
        }
        c.d[o] = Dom { h, from: now, ..D0 };
        o
    });
    let d = &mut c.d[k];
    if now.saturating_sub(d.from) >= WINDOW {
        *d = Dom { h, from: now, ..D0 };
    }
    let n = d.n as usize;
    if d.names[..n].contains(&nh) {
        return;
    }
    if n < d.names.len() {
        d.names[n] = nh;
        d.n += 1;
    }
    if d.n >= LEVEL_NAMES {
        raise(t, RULE_DNS_VOLUME, ip); // the 64th distinct name, and every new one after it (refire-gated)
    }
}

/// A client's TCP SYN to port 53 (any resolver).
pub fn tcp_syn(ip: u32) {
    tcp_syn_at(ip, crate::behavioral::now_secs());
}

pub fn tcp_syn_at(ip: u32, now: u64) {
    if ip == 0 {
        return;
    }
    let t = tab();
    let i = client(t, ip, now);
    let c = &mut t.c[i];
    if c.tcp_n == 0 || now.saturating_sub(c.tcp_from) >= TCP_WINDOW {
        c.tcp_from = now;
        c.tcp_n = 0;
    }
    c.tcp_n += 1;
    if c.tcp_n >= LEVEL_TCP {
        raise(t, RULE_DNS_TCP, ip);
    }
}

/// Audit E7b: an IPv6 client's DNS on the packet path. Counted here, before Shield sees the packet (Shield's IPv6
/// path, F-14, skips its own count of UDP queries and SYNs so nothing is counted twice). Keyed on the device attribution of the verdict call
/// (`rules::v6_attr`: its IPv4 lease, or its IPv6-only identity), the same number its IPv4 queries are keyed on, so a
/// dual-stack device's two families count together. UDP queries and TCP SYNs; an IPv4 frame is Shield's, not ours.
pub fn packet6(frame: &[u8], m: &crate::net::PacketMeta, syn: bool) {
    packet6_at(frame, m, syn, crate::rules::v6_attr(), crate::behavioral::now_secs());
}

fn packet6_at(frame: &[u8], m: &crate::net::PacketMeta, syn: bool, dev: u32, now: u64) {
    if m.ethertype != crate::net::ETHERTYPE_IPV6 || dev == 0 || m.dst_port != 53 {
        return;
    }
    if syn {
        if m.ip_proto == crate::net::IPPROTO_TCP {
            tcp_syn_at(dev, now);
        }
        return;
    }
    if m.ip_proto != crate::net::IPPROTO_UDP {
        return; // DNS over TCP data segments on IPv6: only the connections are counted
    }
    let end = m.payload_off.min(frame.len());
    let Some(dns) = frame.get(m.l4_off + 8..end) else { return };
    if let Some(q) = crate::lansvc::dns_query(dns) {
        query_at(dev, &q.name[..q.nl], q.qtype, now);
    }
}

fn reset() {
    tab().c = [C0; CLIENTS];
}

/// `[P-dns-watch]` — audit E7 (Neuro doc 105), event-only.
pub fn selftest() -> bool {
    let d = |r: u16| fired()[(r - RULE_DNS_VOLUME) as usize];
    let last = |r: u16| crate::events::peek_last().filter(|e| e.rule_id == r).map(|e| e.src);
    let t0 = 3_000_000u64;
    let mut nb = [0u8; 64];
    // "<prefix><i>.<domain>"
    fn name(nb: &mut [u8; 64], p: &[u8], i: u32, dom: &[u8]) -> usize {
        let mut n = 0;
        for &c in p {
            nb[n] = c;
            n += 1;
        }
        let mut digits = [0u8; 10];
        let mut k = 0;
        let mut v = i;
        loop {
            digits[k] = b'0' + (v % 10) as u8;
            k += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        while k > 0 {
            k -= 1;
            nb[n] = digits[k];
            n += 1;
        }
        nb[n] = b'.';
        n += 1;
        for &c in dom {
            nb[n] = c;
            n += 1;
        }
        n
    }
    let (a, b, c, e) = (0x0a63_0061u32, 0x0a63_0062u32, 0x0a63_0063u32, 0x0a63_0064u32);
    reset();
    let f0 = fired();

    // benign (doc 105's peaks): 10 names under netatmo.net, the same name 200 times in 0x20 mixed case, A / AAAA
    // only, and 9 TCP/53 connections in an hour
    for i in 0..10 {
        let n = name(&mut nb, b"cam", i, b"netatmo.net");
        query_at(a, &nb[..n], 1, t0 + i as u64);
    }
    for i in 0..200u64 {
        query_at(a, if i % 2 == 0 { b"api.Example.com" } else { b"API.example.COM" }, 28, t0 + 20 + i);
    }
    for i in 0..9u64 {
        tcp_syn_at(a, t0 + i * 300);
    }
    let benign = fired() == f0;

    // 146: 63 names under one registered domain in 10 min are silent, the 64th raises one event naming the client;
    // names spread over three domains, or over more than 10 min, never reach it
    reset();
    for i in 0..63 {
        let n = name(&mut nb, b"t", i, b"tun.example.co.uk");
        query_at(b, &nb[..n], 1, t0 + 1000 + i as u64);
    }
    let v63 = d(146) == f0[0];
    let n = name(&mut nb, b"x", 63, b"deep.tun.example.co.uk"); // the same registered domain, deeper
    query_at(b, &nb[..n], 1, t0 + 1070);
    let v64 = d(146) == f0[0] + 1 && last(146) == Some(b);
    for i in 0..60 {
        let n = name(&mut nb, b"s", i, [&b"one.com"[..], b"two.com", b"three.org"][i as usize % 3]);
        query_at(c, &nb[..n], 1, t0 + 2000 + i as u64);
    }
    for i in 0..80 {
        let n = name(&mut nb, b"slow", i, b"slow.net");
        query_at(c, &nb[..n], 1, t0 + 3000 + i as u64 * 10);
    }
    let spread = d(146) == f0[0] + 1;
    let volume = v63 && v64 && spread;

    // 147: 31 TXT / NULL / ANY queries in 10 min are silent, the 32nd raises it
    reset();
    for i in 0..31u64 {
        query_at(e, b"same.example.org", [16u16, 10, 255][i as usize % 3], t0 + 5000 + i);
    }
    let r31 = d(147) == f0[1];
    query_at(e, b"same.example.org", 16, t0 + 5040);
    let rr = r31 && d(147) == f0[1] + 1 && last(147) == Some(e);

    // 148: the 10th TCP/53 connection inside an hour raises it
    reset();
    for i in 0..9u64 {
        tcp_syn_at(c, t0 + 9000 + i);
    }
    let t9 = d(148) == f0[2];
    tcp_syn_at(c, t0 + 9100);
    let tcp = t9 && d(148) == f0[2] + 1 && last(148) == Some(c);

    // E7b: IPv6 queries of a device on the packet path reach the same detectors, keyed on the device; an IPv6
    // query outside a device attribution, and an IPv4 frame, are not counted here
    // "<label>.tun.com" as an IPv6 (or IPv4) UDP query to port 53
    fn q6(out: &mut [u8; 160], v6: bool, label: &[u8], qtype: u16) -> usize {
        out.fill(0);
        out[12..14].copy_from_slice(if v6 { &[0x86, 0xdd] } else { &[0x08, 0x00] });
        let l4 = if v6 { 54 } else { 34 };
        let qname = 1 + label.len() + 4 + 4 + 1;
        let udp = 8 + 12 + qname + 4;
        if v6 {
            out[14] = 0x60;
            out[18..20].copy_from_slice(&(udp as u16).to_be_bytes());
            out[20] = 17;
            out[21] = 64;
            out[22] = 0xfd;
            out[38] = 0x20;
        } else {
            out[14] = 0x45;
            out[16..18].copy_from_slice(&((20 + udp) as u16).to_be_bytes());
            out[22] = 64;
            out[23] = 17;
            out[26..30].copy_from_slice(&[10, 99, 0, 70]);
            out[30..34].copy_from_slice(&[1, 1, 1, 1]);
        }
        out[l4..l4 + 2].copy_from_slice(&40_001u16.to_be_bytes());
        out[l4 + 2..l4 + 4].copy_from_slice(&53u16.to_be_bytes());
        out[l4 + 4..l4 + 6].copy_from_slice(&(udp as u16).to_be_bytes());
        let d = l4 + 8;
        out[d + 5] = 1; // QDCOUNT 1
        let mut o = d + 12;
        for part in [label, b"tun", b"com"] {
            out[o] = part.len() as u8;
            out[o + 1..o + 1 + part.len()].copy_from_slice(part);
            o += 1 + part.len();
        }
        out[o] = 0;
        out[o + 1..o + 3].copy_from_slice(&qtype.to_be_bytes());
        out[o + 3..o + 5].copy_from_slice(&1u16.to_be_bytes());
        l4 + udp
    }
    reset();
    let dev6 = 0x0a63_0071u32;
    let mut fb = [0u8; 160];
    let n6 = |fb: &mut [u8; 160], i: u32, v6: bool, qt: u16| {
        let label = [b'q', b'a' + (i / 676 % 26) as u8, b'a' + (i / 26 % 26) as u8, b'a' + (i % 26) as u8];
        q6(fb, v6, &label, qt)
    };
    let mut parsed = true;
    for i in 0..63 {
        let n = n6(&mut fb, i, true, 1);
        let m = crate::net::parse(&fb[..n]);
        parsed &= m.is_some();
        if let Some(m) = m {
            packet6_at(&fb[..n], &m, false, dev6, t0 + 20_000 + i as u64);
            packet6_at(&fb[..n], &m, false, 0, t0 + 20_000 + i as u64); // no device: not counted
        }
    }
    let six63 = d(146) == f0[0] + 1; // 146 fired once above (client b)
    let n = n6(&mut fb, 63, true, 1);
    if let Some(m) = crate::net::parse(&fb[..n]) {
        packet6_at(&fb[..n], &m, false, dev6, t0 + 20_100);
    }
    let six64 = d(146) == f0[0] + 2 && last(146) == Some(dev6);
    // an IPv4 frame on the packet path is Shield's: 64 more names from another device add nothing here
    let mut v4_ignored = true;
    for i in 100..170 {
        let n = n6(&mut fb, i, false, 16);
        if let Some(m) = crate::net::parse(&fb[..n]) {
            packet6_at(&fb[..n], &m, false, 0x0a63_0072, t0 + 21_000 + i as u64);
        }
    }
    v4_ignored &= d(146) == f0[0] + 2 && d(147) == f0[1] + 1;
    let e7b = parsed && six63 && six64 && v4_ignored;

    reset();
    let reg = crate::dga::registrable(b"a.b.example.co.uk.") == b"example.co.uk" && crate::dga::registrable(b"x.example.com") == b"example.com"
        && crate::dga::registrable(b"localhost") == b"localhost";
    let pass = benign && volume && rr && tcp && reg && e7b;
    arch_aarch64::_print(format_args!(
        " [P-dns-watch] {} — audit E7 (Neuro doc 105, event-only): doc 105's benign peaks (10 names under one domain, one name in mixed case, 9 TCP/53 connections an hour) raise nothing={} | 146: 63 names under one registered domain in 10 min silent, the 64th raises one event naming the client; three domains or a slow spread never={} | 147: 31 TXT/NULL/ANY silent, the 32nd raises it={} | 148: the 10th TCP/53 connection in an hour raises it={} | registered domain (two-label suffix, trailing dot, bare name)={} | E7b: a device's IPv6 queries on the packet path count under the device (63 silent, the 64th raises it), unattributed IPv6 and IPv4 frames are not counted there={} | observe-only (rule 119's refire and DNS axis)\n",
        if pass { "PASS" } else { "FAIL" }, benign, volume, rr, tcp, reg, e7b
    ));
    pass
}
