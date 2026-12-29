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

// ---- rule 151 (Neuro doc 119, operator go 2026-12-27): a public name answered with an inside address ----
//
// "DNS rebinding": a name on the internet whose answer is a private, loopback or unspecified address, so that a page
// in a browser, or a device, is pointed at a machine inside the home. Reported, never blocked: the reply goes to the
// client unchanged. Some software does this on purpose (media servers and routers publish names that resolve to
// their LAN address), so it is one low event per client in the cooldown, not one per answer. Neuro's count on 27
// smart-home devices: 0 of 741,136 A answers; computers, phones and media servers were not in that count.
pub const RULE_DNS_PRIVATE: u16 = 151;
/// In [`private_answer`]'s result: the answer was 0.0.0.0 or `::`. On Linux such an address is the asking device itself,
/// so it is a finding; it is also what a filtering DNS service answers for a blocked name (Neuro doc 119 section 5.3).
/// Both stay reported, but at most once per device and day (operator 2026-12-28; Neuro doc 129: a TV behind such a
/// service would raise 20 to 120 events a day at one per 5 minutes), and apart from the other inside addresses: a
/// blocked advert must not hide an answer that points at another machine at home. Every one is counted.
pub const ZERO: u64 = 1 << 32;
static PRIVATE_SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ZERO_SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Answers of this kind seen since boot (every one, not only those that raised an event).
pub fn private_seen() -> u64 {
    PRIVATE_SEEN.load(core::sync::atomic::Ordering::Relaxed)
}

/// When each device was last reported for a 0.0.0.0 or `::` answer: client << 32 | seconds since start + 1; 0 = free. A
/// table of its own: in the shared cooldown table (`rules::refire_ok`) another rule's entry takes the place long before
/// a day is over. Lost at a restart, so a device can be reported once more after one.
const ZERO_DAY_S: u64 = 86_400;
const ZERO_N: usize = 128;
type ZeroDay = [core::sync::atomic::AtomicU64; ZERO_N];
static ZERO_DAY: ZeroDay = [const { core::sync::atomic::AtomicU64::new(0) }; ZERO_N];

/// May this device be reported for such an answer now? A `true` starts its day. With more than `ZERO_N` devices within
/// a day the longest-waiting one gives up its place: an event too many, never one too few.
pub fn zero_due(client: u32, now: u64) -> bool {
    zero_due_in(&ZERO_DAY, client, now)
}

fn zero_due_in(tab: &ZeroDay, client: u32, now: u64) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    let now = now.min(u32::MAX as u64 - 1) + 1;
    let (mut pick, mut oldest) = (0, u64::MAX);
    for (i, s) in tab.iter().enumerate() {
        let v = s.load(Relaxed);
        let at = v & 0xffff_ffff;
        if v != 0 && (v >> 32) as u32 == client {
            if now.saturating_sub(at) < ZERO_DAY_S {
                return false;
            }
            pick = i;
            break;
        }
        if at < oldest {
            (pick, oldest) = (i, at); // a free place has time 0
        }
    }
    tab[pick].store((client as u64) << 32 | now, Relaxed);
    true
}

/// Those of them that were 0.0.0.0 or `::` and nothing else.
pub fn zero_seen() -> u64 {
    ZERO_SEEN.load(core::sync::atomic::Ordering::Relaxed)
}

/// A name that is local by its form: one label, a reverse or special-use suffix, or a suffix home networks use.
fn local_name(n: &[u8]) -> bool {
    let last = n.rsplit(|&b| b == b'.').next().unwrap_or(n);
    !n.contains(&b'.') || matches!(last, b"local" | b"lan" | b"home" | b"internal" | b"arpa" | b"localhost" | b"localdomain" | b"test" | b"invalid" | b"corp" | b"private" | b"intranet")
}

/// Private (RFC 1918), loopback or 0.0.0.0.
fn inside_v4(a: &[u8]) -> bool {
    a[0] == 10 || a[0] == 127 || (a[0] == 172 && a[1] & 0xf0 == 16) || (a[0] == 192 && a[1] == 168) || a[..4] == [0; 4]
}

/// Unique-local, link-local, loopback or unspecified; an IPv4-mapped address by its IPv4 part.
fn inside_v6(a: &[u8]) -> bool {
    if a[..10] == [0; 10] && a[10..12] == [0xff, 0xff] {
        return inside_v4(&a[12..16]);
    }
    a[0] & 0xfe == 0xfc || (a[0] == 0xfe && a[1] & 0xc0 == 0x80) || (a[..15] == [0; 15] && a[15] <= 1)
}

/// Windows tests its connection with this name, and Microsoft's answer is this one unique-local address: ordinary on
/// every Windows computer (Neuro doc 119 section 5.3). Only the exact name with the exact address is left out: no
/// attacker chooses that answer, and nothing at home has that address by accident.
fn windows_test(name: &[u8], aaaa: &[u8]) -> bool {
    name == b"dns.msftncsi.com" && aaaa == [0xfd, 0x3e, 0x4f, 0x5a, 0x5b, 0x81, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
}

/// The first inside address among the first 16 answers of a successful one-question response to a name that is not
/// local by its form: the address as IPv4, or 0 for an IPv6 one; [`ZERO`] when every inside address is 0.0.0.0 or `::`
/// (an answer with both kinds counts by the other one). No name of the answer section is decoded: each is
/// stepped over (labels to a zero byte or to a pointer). Anything malformed ends the look with None.
pub fn private_answer(dns: &[u8]) -> Option<u64> {
    let h = dns.get(..12)?;
    if h[2] & 0x80 == 0 || h[3] & 0x0f != 0 || u16::from_be_bytes([h[4], h[5]]) != 1 {
        return None;
    }
    let mut name = [0u8; 256];
    let (nl, qe) = crate::dnswire::read_name(dns, 12, &mut name, false)?;
    if nl == 0 || local_name(&name[..nl]) {
        return None;
    }
    let mut p = qe + 4;
    let mut zero = None;
    for _ in 0..u16::from_be_bytes([h[6], h[7]]).min(16) {
        for _ in 0..128 {
            let l = *dns.get(p)? as usize;
            p += match l { 0 => 1, 0xc0..=0xff => 2, 1..=63 => 1 + l, _ => return None };
            if l == 0 || l >= 0xc0 {
                break;
            }
        }
        let r = dns.get(p..p + 10)?;
        let (ty, class, rdl) = (u16::from_be_bytes([r[0], r[1]]), u16::from_be_bytes([r[2], r[3]]), u16::from_be_bytes([r[8], r[9]]) as usize);
        let rd = dns.get(p + 10..p + 10 + rdl)?;
        if class == 1 && ty == 1 && rdl == 4 && inside_v4(rd) {
            if rd != [0; 4] {
                return Some(u32::from_be_bytes([rd[0], rd[1], rd[2], rd[3]]) as u64);
            }
            zero = Some(ZERO);
        }
        if class == 1 && ty == 28 && rdl == 16 && inside_v6(rd) && !windows_test(&name[..nl], rd) {
            if rd != [0; 16] {
                return Some(0);
            }
            zero = Some(ZERO);
        }
        p += 10 + rdl;
    }
    zero
}

/// A DNS reply on its way to `client` (Shield's reply path, both families). Never changes the reply.
pub fn reply(dns: &[u8], client: u32) {
    if client == 0 {
        return;
    }
    if let Some(addr) = private_answer(dns) {
        PRIVATE_SEEN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if addr == ZERO {
            ZERO_SEEN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        crate::rules::dns_private_verdict(client, addr as u32, addr == ZERO);
    }
}

/// `[P-dns-private]`: rule 151, event-only.
#[cfg(not(feature = "cm5"))]
pub fn private_selftest() -> bool {
    // one question `name` (wire form), then answers: (type, rdata), each owner name a pointer to the question
    fn msg(out: &mut [u8; 256], name: &[u8], flags: [u8; 2], ans: &[(u16, &[u8])]) -> usize {
        out.fill(0);
        (out[2], out[3], out[5], out[7]) = (flags[0], flags[1], 1, ans.len() as u8);
        let mut p = 12;
        out[p..p + name.len()].copy_from_slice(name);
        p += name.len();
        (out[p + 1], out[p + 3]) = (1, 1);
        p += 4;
        for (ty, rd) in ans {
            (out[p], out[p + 1]) = (0xc0, 12);
            out[p + 2..p + 4].copy_from_slice(&ty.to_be_bytes());
            (out[p + 5], out[p + 9], out[p + 11]) = (1, 60, rd.len() as u8);
            out[p + 12..p + 12 + rd.len()].copy_from_slice(rd);
            p += 12 + rd.len();
        }
        p
    }
    const OK: [u8; 2] = [0x81, 0x80];
    let pub_name = b"\x03www\x07example\x03com\x00";
    let mut b = [0u8; 256];
    let mut look = |name: &[u8], flags: [u8; 2], ans: &[(u16, &[u8])]| { let n = msg(&mut b, name, flags, ans); private_answer(&b[..n]) };
    let v6 = |first: u8, last: u8| { let mut a = [0u8; 16]; (a[0], a[15]) = (first, last); a };
    let hit4 = look(pub_name, OK, &[(1, &[192, 168, 1, 10])]) == Some(0xc0a8_010a)
        && look(pub_name, OK, &[(1, &[10, 0, 0, 5])]).is_some() && look(pub_name, OK, &[(1, &[172, 31, 0, 1])]).is_some()
        && look(pub_name, OK, &[(1, &[127, 0, 0, 1])]).is_some() && look(pub_name, OK, &[(1, &[0, 0, 0, 0])]) == Some(ZERO);
    // behind a CNAME and a public address: the third answer is the inside one
    let behind = look(pub_name, OK, &[(5, b"\x03cdn\xc0\x10"), (1, &[93, 184, 216, 34]), (1, &[10, 1, 2, 3])]) == Some(0x0a01_0203);
    let hit6 = look(pub_name, OK, &[(28, &v6(0xfd, 9))]) == Some(0) && look(pub_name, OK, &[(28, &v6(0, 1))]) == Some(0)
        && look(pub_name, OK, &[(28, &{ let mut a = v6(0, 1); (a[10], a[11], a[12], a[13]) = (0xff, 0xff, 192, 168); a })]) == Some(0);
    let public_quiet = look(pub_name, OK, &[(1, &[93, 184, 216, 34])]).is_none() && look(pub_name, OK, &[(1, &[172, 32, 0, 1])]).is_none()
        && look(pub_name, OK, &[(1, &[100, 64, 0, 1])]).is_none() && look(pub_name, OK, &[(28, &v6(0x20, 9))]).is_none()
        && look(pub_name, OK, &[(16, &[10, 0, 0, 5])]).is_none(); // a TXT record of four bytes is not an address
    let local_quiet = look(b"\x03nas\x05local\x00", OK, &[(1, &[192, 168, 1, 10])]).is_none() && look(b"\x06router\x00", OK, &[(1, &[192, 168, 1, 1])]).is_none()
        && look(b"\x03nas\x03lan\x00", OK, &[(1, &[10, 0, 0, 2])]).is_none() && look(b"\x02pc\x04home\x04arpa\x00", OK, &[(1, &[10, 0, 0, 3])]).is_none();
    // the Windows connection test is quiet; the name with another address, with one more inside answer, a name that only
    // contains it, and another name with Microsoft's address are reported
    let ms: [u8; 16] = [0xfd, 0x3e, 0x4f, 0x5a, 0x5b, 0x81, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let win = b"\x03dns\x08msftncsi\x03com\x00";
    let windows = look(win, OK, &[(28, &ms)]).is_none() && look(b"\x03DNS\x08MsftNcsi\x03com\x00", OK, &[(28, &ms)]).is_none()
        && look(win, OK, &[(28, &v6(0xfd, 1))]) == Some(0) && look(win, OK, &[(1, &[192, 168, 1, 1])]).is_some()
        && look(win, OK, &[(28, &ms), (28, &v6(0xfd, 1))]) == Some(0) && look(b"\x03dns\x08msftncsi\x03com\x04evil\x03com\x00", OK, &[(28, &ms)]) == Some(0)
        && look(pub_name, OK, &[(28, &ms)]) == Some(0);
    // 0.0.0.0 and `::` are told apart; in one answer the home address wins, in either order
    let zeros = look(pub_name, OK, &[(28, &[0; 16])]) == Some(ZERO) && look(pub_name, OK, &[(1, &[0; 4]), (1, &[10, 0, 0, 5])]) == Some(0x0a00_0005)
        && look(pub_name, OK, &[(1, &[10, 0, 0, 5]), (1, &[0; 4])]) == Some(0x0a00_0005) && look(pub_name, OK, &[(1, &[0; 4]), (28, &v6(0xfd, 9))]) == Some(0)
        && look(pub_name, OK, &[(1, &[93, 184, 216, 34]), (1, &[0; 4])]) == Some(ZERO);
    // a query, an NXDOMAIN and a truncated answer are not looked at / end the look
    let other_quiet = look(pub_name, [0x01, 0x00], &[(1, &[10, 0, 0, 5])]).is_none() && look(pub_name, [0x81, 0x83], &[(1, &[10, 0, 0, 5])]).is_none() && {
        let n = msg(&mut b, pub_name, OK, &[(1, &[10, 0, 0, 5])]);
        private_answer(&b[..n - 2]).is_none()
    };
    // the event: one per client in the cooldown, every answer counted; the address is the event's destination
    crate::rules::refire_reset();
    let (c1, c2) = (u32::from_be_bytes([10, 99, 0, 91]), u32::from_be_bytes([10, 99, 0, 92]));
    let seen0 = private_seen();
    let n = msg(&mut b, pub_name, OK, &[(1, &[192, 168, 1, 10])]);
    let last = || crate::events::peek_last().filter(|e| e.rule_id == RULE_DNS_PRIVATE).map(|e| e.src);
    reply(&b[..n], c1);
    let first = last() == Some(c1);
    reply(&b[..n], c2);
    let second_client = last() == Some(c2);
    reply(&b[..n], c1);
    let cooled = last() == Some(c2) && private_seen() - seen0 == 3;
    let n = msg(&mut b, pub_name, OK, &[(1, &[93, 184, 216, 34])]);
    reply(&b[..n], c1);
    let event = first && second_client && cooled && private_seen() - seen0 == 3;
    // 0.0.0.0 and `::` have a limit of their own: neither they nor a home address silences the other
    let (c3, z0, e0) = (u32::from_be_bytes([10, 99, 0, 93]), zero_seen(), crate::telemetry::rule_hits());
    let mut say = |a: &[u8; 4]| { let n = msg(&mut b, pub_name, OK, &[(1, a)]); reply(&b[..n], c3); crate::telemetry::rule_hits() - e0 };
    let own_wait = [say(&[0; 4]), say(&[0; 4]), say(&[192, 168, 1, 1]), say(&[192, 168, 1, 1]), say(&[0; 4])] == [1, 1, 2, 2, 2] && zero_seen() - z0 == 3;
    // once a day per device: at the start, one second before the day is over, when it is over; a second device has its
    // own day; other devices up to the table's size do not take the place; past it the oldest gives way
    let tab: ZeroDay = [const { core::sync::atomic::AtomicU64::new(0) }; ZERO_N];
    let day = zero_due_in(&tab, 7, 100) && !zero_due_in(&tab, 7, 100 + ZERO_DAY_S - 1) && zero_due_in(&tab, 8, 200)
        && (0..ZERO_N as u32 - 2).all(|i| zero_due_in(&tab, 1_000 + i, 300)) && !zero_due_in(&tab, 7, 400) && !zero_due_in(&tab, 8, 400)
        && zero_due_in(&tab, 7, 100 + ZERO_DAY_S) && zero_due_in(&tab, 9, 100 + ZERO_DAY_S) && zero_due_in(&tab, 8, 100 + ZERO_DAY_S);
    for s in ZERO_DAY.iter() {
        s.store(0, core::sync::atomic::Ordering::Relaxed); // the test address must not use up a real device's day
    }
    let zeros = zeros && own_wait && day;
    crate::rules::refire_reset();
    let pass = hit4 && behind && hit6 && public_quiet && local_quiet && windows && other_quiet && event && zeros;
    arch_aarch64::_print(format_args!(
        " [P-dns-private] {} — rule 151 (Neuro doc 119, event-only; the reply is never changed): a public name answered with 192.168/16, 10/8, 172.16/12, 127/8 or 0.0.0.0 is found={} also as the third answer behind a CNAME and a public address={} with an IPv6 unique-local, loopback or IPv4-mapped inside address={} | a public address, 172.32/16, 100.64/10, a global IPv6 address and a 4-byte TXT record are not={} a name that is local by its form (.local, .lan, home.arpa, one label) is not={} the Windows connection test is not, look-alikes are={} a query, an NXDOMAIN and a cut answer are not={} | one low event per client in the cooldown, a second client its own, every answer counted={} | 0.0.0.0 and :: are reported once per device and day, all counted, and never hide a home address={}\n",
        if pass { "PASS" } else { "FAIL" }, hit4, behind, hit6, public_quiet, local_quiet, windows, other_quiet, event, zeros));
    pass
}
