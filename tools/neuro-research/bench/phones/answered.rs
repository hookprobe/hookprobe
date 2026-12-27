// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 114 §7: did anything still answer when `slow` alerted? Counts per 10 s for ONE phone, no address in the output.
//! One classic little-endian pcap, Ethernet, IPv4, on stdin. Usage: answered <label> <the phone's private IPv4> < capture
//!   attempt: a SYN to a public address. The same address, ports and sequence number again within 3 minutes is a repeat,
//!            counted once, at the time of the first. Answered: its SYN-ACK within 10 s of the first SYN. Refused: RST or ICMP unreachable.
//!   udp:     a flow to a public address, port 53 left out, that was silent for 120 s before. Replied: a packet back within 10 s.
//!   dns:     a query to port 53 of any address. Answered: same ports and id within 10 s.
//!   life:    a packet from a public address that only a working line brings: TCP with payload or SYN-ACK, or any UDP,
//!            on however old a connection. RST, ICMP, and a bare ACK or FIN are none.
//! M  label  10 s step (since 1970)  tcp answered rst icmp  udp replied  dns answered  life
//! R  label  port  window start  time from which 8 or more were unanswered  alert   (rule `slow`: 600 s, 32, as doc 111)
use std::collections::{BTreeMap, HashMap};
use std::io::{BufReader, Read};
const WAIT: f64 = 10.0;
fn public(a: [u8; 4]) -> bool {
    !(a[0] == 10 || a[0] == 172 && a[1] & 0xf0 == 16 || a[0] == 192 && a[1] == 168 || a[0] == 0 || a[0] == 127 || a[0] >= 224 || a[0] == 169 && a[1] == 254)
}
fn u16b(b: &[u8], i: usize) -> Option<u16> { Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?])) }
fn u32b(b: &[u8], i: usize) -> Option<u32> { Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?)) }
#[derive(Default)]
struct Sw { start: f64, probed: [u64; 4], answered: [u64; 4], fired: bool, from8: Option<f64> }
impl Sw {
    fn count(&mut self, t: f64) -> u32 {
        let n = (0..4).map(|i| (self.probed[i] & !self.answered[i]).count_ones()).sum();
        if n < 8 { self.from8 = None } else if self.from8.is_none() { self.from8 = Some(t) }
        n
    }
}
fn bit(d: [u8; 4]) -> (usize, u64) { let h = (u32::from_be_bytes(d).wrapping_mul(0x9E37_79B1) >> 24) as usize; (h >> 6, 1 << (h & 63)) }
type Try = ([u8; 4], u16, u16, u32); // server, phone's port, server's port, sequence number
#[derive(Default)]
struct St {
    m: BTreeMap<u64, [u64; 9]>,
    tries: HashMap<Try, (f64, bool)>,                  // first SYN, already ended
    udp: HashMap<([u8; 4], u16, u16), (f64, f64, bool)>, // start, last packet, replied
    dns: HashMap<([u8; 4], u16, u16), (f64, bool)>,
    sw: HashMap<u16, Sw>,
    alerts: Vec<(u16, f64, f64, f64)>,
}
impl St {
    fn add(&mut self, t: f64, i: usize) { self.m.entry((t / 10.0) as u64).or_default()[i] += 1 }
    fn end(&mut self, k: Try, t: f64, i: usize) {
        if let Some(x) = self.tries.get_mut(&k) {
            if !x.1 && t - x.0 <= WAIT { x.1 = true; let t0 = x.0; self.add(t0, i) }
        }
    }
    fn frame(&mut self, f: &[u8], t: f64, me: [u8; 4]) -> Option<()> {
        let p = match u16b(f, 12)? { 0x0800 => f.get(14..)?, 0x8100 if u16b(f, 16)? == 0x0800 => f.get(18..)?, _ => return None };
        let (h, src, dst): (_, [u8; 4], [u8; 4]) = ((*p.first()? & 15) as usize * 4, p.get(12..16)?.try_into().ok()?, p.get(16..20)?.try_into().ok()?);
        if u16b(p, 6)? & 0x1fff != 0 { return None }
        let (b, out) = (p.get(h..)?, src == me);
        if !out && dst != me { return None }
        let peer = if out { dst } else { src };
        let total = match u16b(p, 2)? as usize { 0 => p.len(), n => n.min(p.len()) }; // without Ethernet's padding
        match *p.get(9)? {
            6 => {
                let (sp, dp, seq, ack, fl) = (u16b(b, 0)?, u16b(b, 2)?, u32b(b, 4)?, u32b(b, 8)?, *b.get(13)?);
                if !public(peer) { return None }
                if !out && (fl & 0x12 == 0x12 || total > h + (b[12] >> 4) as usize * 4) { self.add(t, 8) }
                if out && fl & 0x12 == 2 {
                    let k = (dst, sp, dp, seq);
                    if self.tries.get(&k).is_none_or(|x| t - x.0 > 180.0) { self.tries.insert(k, (t, false)); self.add(t, 0) }
                    let s = self.sw.entry(dp).or_insert_with(|| Sw { start: t, ..Sw::default() });
                    if t - s.start >= 600.0 { *s = Sw { start: t, ..Sw::default() } }
                    let (w, x) = bit(dst);
                    s.probed[w] |= x;
                    if s.count(t) >= 32 && !s.fired { s.fired = true; self.alerts.push((dp, s.start, s.from8.unwrap(), t)) }
                } else if !out && fl & 0x12 == 0x12 {
                    self.end((src, dp, sp, ack.wrapping_sub(1)), t, 1);
                    if let Some(s) = self.sw.get_mut(&sp) { let (w, x) = bit(src); s.answered[w] |= x; s.count(t); }
                } else if !out && fl & 4 != 0 { self.end((src, dp, sp, ack.wrapping_sub(1)), t, 2) }
            }
            17 => {
                let (sp, dp) = (u16b(b, 0)?, u16b(b, 2)?);
                if !out && public(peer) { self.add(t, 8) }
                if out && dp == 53 {
                    let k = (dst, sp, u16b(b, 8)?);
                    if self.dns.get(&k).is_none_or(|x| t - x.0 > WAIT) { self.dns.insert(k, (t, false)); self.add(t, 6) }
                } else if !out && sp == 53 {
                    if let Some(x) = self.dns.get_mut(&(src, dp, u16b(b, 8)?)) { if !x.1 && t - x.0 <= WAIT { x.1 = true; let t0 = x.0; self.add(t0, 7) } }
                } else if public(peer) {
                    let k = if out { (dst, sp, dp) } else { (src, dp, sp) };
                    match self.udp.get_mut(&k) {
                        Some(x) if t - x.1 <= 120.0 => { x.1 = t; if !out && !x.2 && t - x.0 <= WAIT { x.2 = true; let t0 = x.0; self.add(t0, 5) } }
                        // a flow the server starts is no attempt of the phone; it is remembered as already replied
                        _ => { self.udp.insert(k, (t, t, !out)); if out { self.add(t, 4) } }
                    }
                }
            }
            1 if !out && *b.first()? == 3 => { // ICMP unreachable, from any address: it quotes the phone's own packet
                let q = b.get(8..)?;
                let l = (*q.first()? & 15) as usize * 4;
                if *q.get(9)? == 6 { self.end((q.get(16..20)?.try_into().ok()?, u16b(q, l)?, u16b(q, l + 2)?, u32b(q, l + 4)?), t, 3) }
            }
            _ => {}
        }
        Some(())
    }
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let me = a[2].parse::<std::net::Ipv4Addr>().expect("an IPv4 address").octets();
    let mut r = BufReader::with_capacity(1 << 22, std::io::stdin());
    let mut h = [0u8; 24];
    r.read_exact(&mut h).expect("empty input");
    let le = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    assert!(matches!(h[..4], [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1]) && le(&h[20..]) & 0xffff == 1, "only a little-endian Ethernet pcap");
    let unit = if h[0] == 0x4d { 1e9 } else { 1e6 };
    let (mut st, mut frames, mut q, mut buf) = (St::default(), 0u64, [0u8; 16], vec![]);
    while r.read_exact(&mut q).is_ok() {
        let n = le(&q[8..12]) as usize;
        assert!(n < 1 << 20, "damaged record header after {frames} frames");
        buf.resize(n, 0);
        r.read_exact(&mut buf).expect("the capture is cut inside its last packet");
        frames += 1;
        st.frame(&buf, le(&q[..4]) as f64 + le(&q[4..8]) as f64 / unit, me);
    }
    for (m, c) in &st.m { println!("M\t{}\t{m}\t{}", a[1], c.map(|x| x.to_string()).join("\t")) }
    for (p, s, e, t) in &st.alerts { println!("R\t{}\t{p}\t{s:.3}\t{e:.3}\t{t:.3}", a[1]) }
    println!("S\t{}\tframes={frames}", a[1]);
}
