// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! intel-data's second counter for doc 116. Written from the kernel (behavioral.rs, ratelimit.rs slow_syn_at) and from the
//! definitions in docs 110 and 113, not from Neuro's scanners. One classic pcap (Ethernet, microseconds) on stdin, one day.
//! Prints ALERT<tab>rule<tab>device, once per rule and device, and nothing else. Listed device n: 10.99.0.n, fd99::n,
//! hardware address 02:99:00:00:00:n. Build: rustc --edition 2021 -O side.rs
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{stdin, BufReader, Read};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Ip { V4([u8; 4]), V6([u8; 16]) }
use Ip::*;
const PORTS: [u16; 6] = [22, 445, 3389, 5900, 5985, 5986];

fn be(b: &[u8], i: usize) -> u16 { u16::from_be_bytes([b[i], b[i + 1]]) }
/// the kernel's `is_internal`
fn inside4(a: [u8; 4]) -> bool { matches!(a, [10, ..] | [127, ..] | [192, 168, ..] | [172, 16..=31, ..]) }
fn public(a: Ip) -> bool {
    match a {
        V4(a) => !(inside4(a) || a[0] == 0 || a[0] >= 224 || a[0] == 169 && a[1] == 254),
        V6(a) => !(a[0] & 0xfe == 0xfc || a[0] == 0xff || a[0] == 0xfe && a[1] & 0xc0 == 0x80 || a[..15] == [0; 15]),
    }
}
fn device(a: Ip) -> Option<u16> {
    match a {
        V4([10, 99, 0, n]) => Some(n as u16),
        V6(a) if a[..14] == [0xfd, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] => Some(be(&a, 14)),
        _ => None,
    }
}
fn is_elf(b: &[u8]) -> bool { b.len() >= 20 && b.starts_with(b"\x7fELF") && matches!(b[4], 1 | 2) && matches!(b[5], 1 | 2) && b[6] == 1 }

struct Slow { start: i64, probed: [bool; 256], answered: [bool; 256] }
struct Win { start: i64, sum: u64 }
impl Default for Win { fn default() -> Self { Win { start: i64::MIN / 2, sum: 0 } } }
type Flow = (Ip, u16, Ip, u16); // client, its port, server, its port

#[derive(Default)]
struct All {
    alerts: BTreeSet<(&'static str, u16)>,
    seen: std::collections::VecDeque<Vec<u8>>,
    minute: HashMap<u16, Win>,
    slowup: HashMap<(u16, [u8; 4]), Win>,
    near: HashMap<u16, (i64, HashSet<Peer>)>,
    name: HashMap<[u8; 6], [u8; 4]>, // the IPv4 address a hardware address sends from
    slow: HashMap<(u16, u16), Box<Slow>>,
    head: HashSet<Flow>,
    asked: HashSet<Flow>,
}
#[derive(PartialEq, Eq, Hash)]
enum Peer { Addr([u8; 4]), Hw([u8; 6]) }

fn bit(d: [u8; 4]) -> usize { (u32::from_be_bytes(d).wrapping_mul(0x9E37_79B1) >> 24) as usize }

impl All {
    /// rule 118: a full minute window first; the slow meter sees only what the minute meter let pass and did not start with
    fn upload(&mut self, n: u16, dst: [u8; 4], len: u64, us: i64) {
        let w = self.minute.entry(n).or_default();
        if us - w.start >= 60_000_000 { *w = Win { start: us, sum: len }; return; }
        w.sum += len;
        if w.sum > 50_000_000 { self.alerts.insert(("118", n)); return; }
        let s = self.slowup.entry((n, dst)).or_default();
        if us - s.start >= 900_000_000 { *s = Win { start: us, sum: len }; return; }
        s.sum += len;
        if s.sum > 100_000_000 { self.alerts.insert(("118", n)); }
    }
    /// rule 117: as in the kernel a neighbour is its IPv4 address; one seen over IPv6 is named by the address its hardware
    /// address sends from, or by the hardware address if that is not known yet
    fn neighbour(&mut self, n: u16, dst: Ip, to: [u8; 6], us: i64) {
        let peer = match (dst, device(dst)) {
            (_, Some(k)) if k == n => return,
            (V6(_), Some(k)) => Peer::Addr([10, 99, 0, k as u8]),
            (V4(d), _) => Peer::Addr(d),
            // the runner numbers a neighbour k from 256 up: 10.99.0.0 + k, fd99:1::k, 02:99:00 and the three bytes of k
            (V6(_), None) if to[..4] == [2, 0x99, 0, 0] => Peer::Addr([10, 99, to[4], to[5]]),
            (V6(_), None) => self.name.get(&to).map_or(Peer::Hw(to), |a| Peer::Addr(*a)),
        };
        let w = self.near.entry(n).or_insert_with(|| (us, HashSet::new()));
        if us - w.0 >= 300_000_000 { *w = (us, HashSet::new()); }
        w.1.insert(peer);
        if w.1.len() > 5 { self.alerts.insert(("117", n)); }
    }
    fn frame(&mut self, f: &[u8], us: i64) {
        if f.len() < 34 { return; }
        let (mut at, mut ty) = (14, be(f, 12));
        while matches!(ty, 0x8100 | 0x88a8) && f.len() >= at + 4 { ty = be(f, at + 2); at += 4; }
        let (to, from): ([u8; 6], [u8; 6]) = (f[..6].try_into().unwrap(), f[6..12].try_into().unwrap());
        let p = &f[at..];
        let (src, dst, tcp): (Ip, Ip, &[u8]) = match ty {
            0x800 if p.len() >= 20 && p[0] >> 4 == 4 => {
                let (h, len) = ((p[0] & 15) as usize * 4, be(p, 2) as usize);
                let (s, d): ([u8; 4], [u8; 4]) = (p[12..16].try_into().unwrap(), p[16..20].try_into().unwrap());
                let mut key = p[..p.len().min(h + 32)].to_vec();
                key[8] = 0; key[10] = 0; key[11] = 0;
                let again = self.seen.contains(&key);
                self.seen.push_back(key);
                if self.seen.len() > 8 { self.seen.pop_front(); }
                if again { return; }
                if inside4(s) { self.name.insert(from, s); }
                if let Some(n) = device(V4(s)) { if !inside4(d) { self.upload(n, d, len as u64, us); } }
                if p[9] != 6 || be(p, 6) & 0x1fff != 0 || h < 20 { return; }
                (V4(s), V4(d), p.get(h..len.min(p.len())).unwrap_or(&[]))
            }
            0x86dd if p.len() >= 40 && p[0] >> 4 == 6 => {
                if p[6] != 6 { return; }
                let end = (40 + be(p, 4) as usize).min(p.len());
                (V6(p[8..24].try_into().unwrap()), V6(p[24..40].try_into().unwrap()), &p[40..end])
            }
            _ => return,
        };
        if tcp.len() < 20 { return; }
        let (sp, dp, flags) = (be(tcp, 0), be(tcp, 2), tcp[13]);
        if flags & 0x12 == 2 {
            if let Some(n) = device(src) {
                // over IPv6 only a neighbour on the LAN: not multicast, not an address on the internet
                let lan = match dst { V4(d) => inside4(d), V6(d) => d[0] != 0xff && !public(dst) };
                if lan && PORTS.contains(&dp) { self.neighbour(n, dst, to, us); }
                if let (V4(_), V4(d), true) = (src, dst, public(dst) && !cgnat(dst)) {
                    let sec = us.div_euclid(1_000_000);
                    let w = self.slow.entry((n, dp)).or_insert_with(|| Box::new(Slow { start: sec, probed: [false; 256], answered: [false; 256] }));
                    if sec - w.start >= 600 { **w = Slow { start: sec, probed: [false; 256], answered: [false; 256] }; }
                    w.probed[bit(d)] = true;
                    if (0..256).filter(|&i| w.probed[i] && !w.answered[i]).count() >= 32 { self.alerts.insert(("slow", n)); }
                }
            }
        }
        if flags & 0x12 == 0x12 {
            if let (V4(s), Some(n)) = (src, device(dst)) {
                if let Some(w) = self.slow.get_mut(&(n, sp)) { w.answered[bit(s)] = true; }
            }
        }
        let b = tcp.get((tcp[12] >> 4) as usize * 4..).unwrap_or(&[]);
        if b.is_empty() { return; }
        if let (Some(n), true) = (device(src), public(dst)) {
            if b == [0, 0, 0, 1] { self.alerts.insert(("mirai", n)); }
            if b == [0, 0] { self.asked.insert((src, sp, dst, dp)); }
        }
        if let (Some(n), true) = (device(dst), public(src)) {
            let k = (dst, dp, src, sp);
            if b == [0, 0] && self.asked.contains(&k) { self.alerts.insert(("mirai", n)); }
            let first_body = self.head.remove(&k);
            if b.starts_with(b"HTTP/1.") {
                if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                    if i + 4 == b.len() { self.head.insert(k); } else if is_elf(&b[i + 4..]) { self.alerts.insert(("elf_http", n)); }
                }
            } else if first_body && is_elf(b) { self.alerts.insert(("elf_http", n)); }
        }
    }
}
fn cgnat(a: Ip) -> bool { matches!(a, V4([100, 64..=127, ..])) }

fn main() {
    let mut r = BufReader::with_capacity(1 << 20, stdin().lock());
    let mut h = [0u8; 24];
    r.read_exact(&mut h).expect("no capture header");
    assert!(h[..4] == [0xd4, 0xc3, 0xb2, 0xa1] && h[20..22] == [1, 0], "a classic little-endian pcap, Ethernet, microseconds");
    let (mut a, mut b, mut q) = (All::default(), vec![], [0u8; 16]);
    let le = |q: &[u8], i: usize| u32::from_le_bytes(q[i..i + 4].try_into().unwrap());
    while r.read_exact(&mut q).is_ok() {
        b.resize(le(&q, 8) as usize, 0);
        if r.read_exact(&mut b).is_err() { break; }
        a.frame(&b, le(&q, 0) as i64 * 1_000_000 + le(&q, 4) as i64);
    }
    for (rule, n) in &a.alerts { println!("ALERT\t{rule}\t{n}"); }
}
