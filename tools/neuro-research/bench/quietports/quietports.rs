// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 127: different TCP ports one device tries on ONE inside device without an answer. Reads one pcap or pcapng on stdin
//! (Ethernet, Linux cooked, raw IP); the reader is that of `bulk.rs` (doc 115).
//!   A try is a SYN to an inside address. It is answered if a SYN-ACK or RST of that address and port comes back within 3 s, or
//!   later: then the port is taken off again. An ICMP refusal is no answer. The same port counts once.
//!   Alert: 40 different ports of one target within 1,800 s, sliding; at most one per sender and target in 1,800 s.
//!   The sender is the hardware address on the link, or the IP address where the capture has none.
//! Build: rustc --edition 2021 -O quietports.rs. Usage: quietports <label> < capture
//! Lines (addresses stay in the local output):
//!   A label sender ts ports addresses own_ports   addresses: inside IPv4 addresses that sent from the sender's hardware address so far;
//!     own_ports: how many of the ports the named sender tried last
//!     a try is one wait of 3 s: a SYN repeated within it is the same try, a later one is a new try of the same port
//!   D label day sender slots frames up_bytes tries tries_without_answer max_30min max_day   one device and UTC day
//!   H label hardware_address sender frames
//!   S label frames= cut= copies= v6_tries= v6_lost=
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::io::{BufReader, Read};

const LIMIT: usize = 40;
const WINDOW: f64 = 1800.0;
const WAIT: f64 = 3.0;

fn inside(a: u32) -> bool {
    let o = a.to_be_bytes();
    o[0] == 10 || o[0] == 172 && (16..=31).contains(&o[1]) || o[0] == 192 && o[1] == 168
}
fn local(a: u32) -> bool { a >> 28 >= 14 || a >> 16 == 0xa9fe }
fn ip(a: u32) -> String { a.to_be_bytes().map(|x| x.to_string()).join(".") }
fn wide(a: u32) -> [u8; 16] { let mut w = [0; 16]; w[10] = 0xff; w[11] = 0xff; w[12..].copy_from_slice(&a.to_be_bytes()); w }
/// an inside IPv6 target: link-local, unique local, or in the sender's own /64
fn inside6(s: &[u8], d: &[u8]) -> bool { d[0] == 0xfe && d[1] & 0xc0 == 0x80 || d[0] & 0xfe == 0xfc || d[0] & 0xe0 == 0x20 && s[..8] == d[..8] }

#[derive(Default)]
struct Day { slots: HashSet<u64>, frames: u64, up: u64, tries: u64, quiet: u64, m30: usize, mday: usize }
#[derive(Default)]
struct Pair { ports: HashMap<u16, (f64, u32)>, said: f64, day: u64, today: HashSet<u16> }
struct Try { at: f64, dev: [u8; 16], who: u32, answered: bool }
#[derive(Default)]
struct All { day: HashMap<(u64, u32), Day>, n: [u64; 5], last: VecDeque<Vec<u8>>, name: HashMap<[u8; 6], u32>, from: HashMap<([u8; 6], u32), u64>,
    open: HashMap<([u8; 16], [u8; 16], u16), Try>, queue: VecDeque<(f64, ([u8; 16], [u8; 16], u16))>, pair: HashMap<([u8; 16], [u8; 16]), Pair>, dev: HashMap<[u8; 16], [u8; 16]> }

impl All {
    fn who(&self, mac: [u8; 6]) -> u32 {
        self.name.get(&mac).copied().unwrap_or_else(|| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            mac.hash(&mut h);
            0xf000_0000 | h.finish() as u32 & 0x0fff_ffff
        })
    }
    /// tries that have waited long enough get their verdict
    fn settle(&mut self, now: f64, label: &str) {
        while self.queue.front().is_some_and(|q| now - q.0 >= WAIT) {
            let (_, k) = self.queue.pop_front().unwrap();
            let Some(t) = self.open.get(&k) else { continue };
            let (at, dev, who, answered) = (t.at, t.dev, t.who, t.answered);
            self.open.remove(&k);
            let d = self.day.entry(((at / 86400.0) as u64, who)).or_default();
            d.tries += 1;
            if answered { continue; }
            d.quiet += 1;
            let p = self.pair.entry((dev, k.1)).or_insert(Pair { said: f64::MIN, ..Default::default() });
            p.ports.insert(k.2, (at, who));
            p.ports.retain(|_, x| at - x.0 < WINDOW);
            if p.day != (at / 86400.0) as u64 { p.day = (at / 86400.0) as u64; p.today.clear(); }
            p.today.insert(k.2);
            d.m30 = d.m30.max(p.ports.len());
            d.mday = d.mday.max(p.today.len());
            if p.ports.len() >= LIMIT && at - p.said >= WINDOW { 
                p.said = at;
                let (own, same) = (p.ports.values().filter(|x| x.1 == who).count(), self.from.keys().filter(|x| dev[0] == 1 && dev[10..] == x.0).count().max(1));
                println!("A\t{label}\t{}\t{at:.3}\t{}\t{same}\t{own}", ip(who), p.ports.len());
            }
        }
    }
    fn tcp(&mut self, s: [u8; 16], d: [u8; 16], l4: &[u8], mac: Option<([u8; 6], u32)>, own: u32, ts: f64) {
        let (sp, dp, fl) = (u16::from_be_bytes([l4[0], l4[1]]), u16::from_be_bytes([l4[2], l4[3]]), l4[13]);
        if fl & 0x12 == 0x02 && fl & 0x04 == 0 {
            if s == d { return; }
            let dev = mac.map_or(s, |m| { let mut w = [0; 16]; w[0] = 1; w[10..].copy_from_slice(&m.0); w });
            self.dev.insert(s, dev);
            let k = (s, d, dp);
            if !self.open.contains_key(&k) { self.queue.push_back((ts, k)); self.open.insert(k, Try { at: ts, dev, who: own, answered: false }); }
        }
        if fl & 0x04 != 0 || fl & 0x12 == 0x12 {
            // an answer: s is the target, sp the port that was tried
            // it settles a waiting try, and takes off the port if an earlier try of it was counted
            if let Some(t) = self.open.get_mut(&(d, s, sp)) { t.answered = true; }
            if let Some(p) = self.dev.get(&d).and_then(|v| self.pair.get_mut(&(*v, s))) { p.ports.remove(&sp); p.today.remove(&sp); }
        }
    }
}

fn packet(f: &[u8], cut: bool, link: u32, ts: f64, label: &str, a: &mut All) -> Option<()> {
    a.n[0] += 1;
    a.n[1] += cut as u64;
    a.settle(ts, label);
    let (mut et, mut p) = match link {
        1 => (u16::from_be_bytes([*f.get(12)?, *f.get(13)?]), f.get(14..)?),
        113 => (u16::from_be_bytes([*f.get(14)?, *f.get(15)?]), f.get(16..)?),
        101 => (if f.first()? >> 4 == 6 { 0x86dd } else { 0x800 }, f),
        _ => panic!("link type {link} not handled"),
    };
    while matches!(et, 0x8100 | 0x88a8 | 0x9100) {
        et = u16::from_be_bytes([*p.get(2)?, *p.get(3)?]);
        p = p.get(4..)?;
    }
    let mac: Option<[u8; 6]> = if matches!(link, 1 | 113) { f[6..12].try_into().ok() } else { None };
    if et == 0x86dd && p.len() >= 40 {
        if p[6] == 6 && p.len() >= 54 && inside6(&p[8..24], &p[24..40]) {
            let syn = p[53] & 0x16 == 0x02;
            a.n[3] += syn as u64;
            let Some(m) = mac else { a.n[4] += syn as u64; return None };
            let who = a.who(m);
            a.tcp(p[8..24].try_into().unwrap(), p[24..40].try_into().unwrap(), &p[40..], Some((m, who)), who, ts);
        }
        return None;
    }
    if et != 0x800 || p.len() < 20 || p[0] >> 4 != 4 { return None; }
    let (hl, len) = ((p[0] & 15) as usize * 4, u16::from_be_bytes([p[2], p[3]]) as u64);
    let (src, dst) = (u32::from_be_bytes(p[12..16].try_into().unwrap()), u32::from_be_bytes(p[16..20].try_into().unwrap()));
    // the same datagram seen twice by the capture point (within 8 frames, only TTL and header checksum differ) counts once
    let mut k = p[..p.len().min(hl + 32)].to_vec();
    k[8] = 0; k[10] = 0; k[11] = 0;
    let copy = a.last.contains(&k);
    a.last.push_back(k);
    if a.last.len() > 8 { a.last.pop_front(); }
    if !inside(src) { return None; }
    let d = a.day.entry(((ts / 86400.0) as u64, src)).or_default();
    d.frames += 1;
    d.slots.insert((ts / 600.0) as u64);
    if copy { a.n[2] += 1; return None; }
    if !inside(dst) { if !local(dst) { d.up += len; } }
    if let Some(m) = mac { a.name.insert(m, src); *a.from.entry((m, src)).or_default() += 1; }
    let l4 = p.get(hl..).unwrap_or(&[]);
    if inside(dst) && p[9] == 6 && u16::from_be_bytes([p[6], p[7]]) & 0x1fff == 0 && l4.len() >= 14 {
        a.tcp(wide(src), wide(dst), l4, mac.map(|m| (m, src)), src, ts);
    }
    Some(())
}

fn main() {
    let label = std::env::args().nth(1).expect("label");
    let mut r = BufReader::with_capacity(1 << 22, std::io::stdin());
    let mut a = All::default();
    let mut m = [0u8; 4];
    r.read_exact(&mut m).expect("empty input");
    let mut b = vec![];
    if m == [0x0a, 0x0d, 0x0d, 0x0a] {
        let mut l = [0u8; 4];
        r.read_exact(&mut l).unwrap();
        b.resize(u32::from_le_bytes(l) as usize - 8, 0);
        r.read_exact(&mut b).unwrap();
        assert_eq!(b[..4], [0x4d, 0x3c, 0x2b, 0x1a], "big-endian pcapng not handled");
        let (mut ifs, mut h) = (vec![], [0u8; 8]);
        while r.read_exact(&mut h).is_ok() {
            let (t, len) = (u32::from_le_bytes(h[..4].try_into().unwrap()), u32::from_le_bytes(h[4..].try_into().unwrap()) as usize);
            assert!((12..1 << 26).contains(&len), "bad block");
            b.resize(len - 8, 0);
            if r.read_exact(&mut b).is_err() { a.n[1] += 1; break; }   // the file ends inside a block
            let u = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
            match t {
                0x0a0d0d0a => ifs.clear(),
                1 => {
                    let (mut i, mut x) = (8, 1e-6);
                    while i + 4 <= b.len() - 4 {
                        let (c, n) = (u16::from_le_bytes([b[i], b[i + 1]]), u16::from_le_bytes([b[i + 2], b[i + 3]]) as usize);
                        if c == 0 { break; }
                        if c == 9 { x = if b[i + 4] & 0x80 == 0 { 10f64.powi(-(b[i + 4] as i32)) } else { 2f64.powi(-((b[i + 4] & 0x7f) as i32)) }; }
                        i += 4 + n.div_ceil(4) * 4;
                    }
                    ifs.push((u(0) & 0xffff, x));
                }
                6 => {
                    let (link, x) = ifs[u(0) as usize];
                    let n = u(12) as usize;
                    packet(&b[20..20 + n], u(16) as usize > n, link, (((u(4) as u64) << 32) | u(8) as u64) as f64 * x, &label, &mut a);
                }
                2 | 3 => panic!("packet block of a kind not handled"),
                _ => {}
            }
        }
    } else {
        let ns = match m { [0xd4, 0xc3, 0xb2, 0xa1] => 1e6, [0x4d, 0x3c, 0xb2, 0xa1] => 1e9, _ => panic!("not a little-endian pcap") };
        let mut h = [0u8; 20];
        r.read_exact(&mut h).unwrap();
        let link = u32::from_le_bytes(h[16..].try_into().unwrap()) & 0xffff;
        let mut h = [0u8; 16];
        while r.read_exact(&mut h).is_ok() {
            let u = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().unwrap());
            b.resize(u(8) as usize, 0);
            if r.read_exact(&mut b).is_err() { a.n[1] += 1; break; }   // the file ends inside a frame
            packet(&b, u(12) > u(8), link, u(0) as f64 + u(4) as f64 / ns, &label, &mut a);
        }
    }
    a.settle(f64::MAX, &label);
    let mut days: Vec<_> = a.day.iter().collect();
    days.sort_by_key(|x| *x.0);
    for ((day, s), d) in days {
        println!("D\t{label}\t{day}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", ip(*s), d.slots.len(), d.frames, d.up, d.tries, d.quiet, d.m30, d.mday);
    }
    for ((m, s), n) in &a.from { println!("H\t{label}\t{}\t{}\t{n}", m.map(|x| format!("{x:02x}")).concat(), ip(*s)); }
    println!("S\t{label}\tframes={} cut={} copies={} v6_tries={} v6_lost={}", a.n[0], a.n[1], a.n[2], a.n[3], a.n[4]);
}
