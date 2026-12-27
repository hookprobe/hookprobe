// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 115: what kernel rules 117 (lateral movement) and 118 (bulk exfiltration) would do on a capture. Follows
//! `behavioral.rs` step by step (limits, fixed windows, order of the checks), with one difference: every device has its own
//! meter, where the kernel shares 64 slots. Reads one pcap or pcapng on stdin (Ethernet, Linux cooked, raw IP).
//! Build: rustc --edition 2021 -O bulk.rs. Usage: bulk <label> < capture
//! Lines (addresses stay in the local output):
//!   A label rule(117|118m|118s) source ts dst_port proto   the first alert of each window. 118ml / 118sl: only because of
//!     bytes to multicast, broadcast or 169.254/16, which `is_internal` takes for the internet. 117u: a neighbour without a
//!     known IPv4 name was among those counted, so one device may have counted twice
//!   E label rule(117|118) source ts   an event the owner would get: one per rule and device in 300 s, as long as it fires
//!   D label day source slots frames up_bytes max60 max900 max_peers lan_admin_syns local_bytes   one device and UTC day
//!   H label hardware_address source frames   which inside addresses a hardware address sent from
//!   S label frames= cut= len0= copies= v6_up= v6_down= v6_unclear= (bytes) v6_admin= v6_admin_lost= (attempts)
//! Rule 117 over IPv6, as `lateral_observe6`: both ends by hardware address, named by the IPv4 address that address sends
//! from (here learnt from the capture, in the kernel the DHCP lease), else by a hash shown as 240.x.x.x or above.
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::io::{BufReader, Read};

const T60: u64 = 50_000_000;
const T900: u64 = 100_000_000;
const PEERS: usize = 5;
const PORTS: [u16; 6] = [22, 445, 3389, 5900, 5985, 5986];

fn inside(a: u32) -> bool {
    let o = a.to_be_bytes();
    o[0] == 10 || o[0] == 127 || o[0] == 172 && (16..=31).contains(&o[1]) || o[0] == 192 && o[1] == 168
}
/// Counted as the internet by the kernel's address test, but never a server there.
fn local(a: u32) -> bool { a >> 28 >= 14 || a >> 16 == 0xa9fe }
fn ip(a: u32) -> String { a.to_be_bytes().map(|x| x.to_string()).join(".") }

#[derive(Default)]
struct Win { start: f64, bytes: u64, local: u64, said: bool, held: Option<String> } // held: over the limit, so far only with local bytes
#[derive(Default)]
struct Lat { start: f64, peers: HashSet<u32>, said: bool }
#[derive(Default)]
struct Day { slots: HashSet<u64>, frames: u64, up: u64, m60: u64, m900: u64, peers: usize, admin: u64, local: u64 }
#[derive(Default)]
struct All { minute: HashMap<u32, Win>, slow: HashMap<(u32, u32), Win>, lat: HashMap<u32, Lat>, day: HashMap<(u64, u32), Day>, n: [u64; 9], last: VecDeque<Vec<u8>>, name: HashMap<[u8; 6], u32>, client: HashSet<[u8; 6]>, event: HashMap<(u16, u32), u64>, from: HashMap<([u8; 6], u32), u64> }

impl All {
    /// The kernel's `refire_ok` with its 300 s, whole seconds.
    fn event(&mut self, label: &str, rule: u16, src: u32, ts: f64) {
        let (now, e) = (ts as u64, self.event.entry((rule, src)).or_insert(0));
        if now.saturating_sub(*e) >= 300 { *e = now; println!("E\t{label}\t{rule}\t{}\t{ts:.3}", ip(src)); }
    }
    fn who(&self, mac: [u8; 6]) -> u32 {
        self.name.get(&mac).copied().unwrap_or_else(|| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            mac.hash(&mut h);
            0xf000_0000 | h.finish() as u32 & 0x0fff_ffff
        })
    }
    fn admin(&mut self, label: &str, src: u32, dst: u32, port: u16, ts: f64) {
        if src == dst { return; }
        let d = self.day.entry(((ts / 86400.0) as u64, src)).or_default();
        d.admin += 1;
        let w = self.lat.entry(src).or_insert(Lat { start: f64::MIN, ..Default::default() });
        if ts - w.start >= 300.0 { *w = Lat { start: ts, ..Default::default() }; }
        w.peers.insert(dst);
        d.peers = d.peers.max(w.peers.len());
        if w.peers.len() > PEERS {
            if !w.said { w.said = true; println!("A\t{label}\t{}\t{}\t{ts:.3}\t{port}\t6", if w.peers.iter().any(|p| p >> 28 == 15) { "117u" } else { "117" }, ip(src)); }
            self.event(label, 117, src, ts);
        }
    }
}

fn packet(f: &[u8], cut: bool, link: u32, ts: f64, label: &str, a: &mut All) -> Option<()> {
    a.n[0] += 1;
    a.n[1] += cut as u64;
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
    if et == 0x86dd && p.len() >= 40 {
        // rule 118 reads IPv4 only: public IPv6 is only added up here. The sender is inside if its hardware address also sends
        // from an inside IPv4 address to the internet.
        let (sm, dm): (Option<[u8; 6]>, Option<[u8; 6]>) = match link { 1 => (f[6..12].try_into().ok(), f[..6].try_into().ok()), 113 => (f[6..12].try_into().ok(), None), _ => (None, None) };
        if p[8] & 0xe0 == 0x20 && p[24] & 0xe0 == 0x20 {
            let inside = |m: Option<[u8; 6]>| m.is_some_and(|m| a.client.contains(&m));
            let i = match (inside(sm), inside(dm)) { (true, false) => 4, (false, true) => 5, _ => 6 };
            a.n[i] += 40 + u16::from_be_bytes([p[4], p[5]]) as u64;
        }
        if p[6] == 6 && p.len() >= 54 && p[53] & 0x12 == 0x02 {
            let port = u16::from_be_bytes([p[42], p[43]]);
            if PORTS.contains(&port) {
                a.n[7] += 1;
                match (sm, dm) {
                    (Some(s), Some(d)) if d[0] & 1 == 0 => { let (s, d) = (a.who(s), a.who(d)); a.admin(label, s, d, port, ts); }
                    _ => a.n[8] += 1,
                }
            }
        }
        return None;
    }
    if et != 0x800 || p.len() < 20 || p[0] >> 4 != 4 { return None; }
    let (hl, len) = ((p[0] & 15) as usize * 4, u16::from_be_bytes([p[2], p[3]]) as u64);
    a.n[2] += (len == 0) as u64;
    let (src, dst) = (u32::from_be_bytes(p[12..16].try_into().unwrap()), u32::from_be_bytes(p[16..20].try_into().unwrap()));
    // the same datagram seen twice by the capture point (within 8 frames, only TTL and header checksum differ) counts once
    let mut k = p[..p.len().min(hl + 32)].to_vec();
    k[8] = 0; k[10] = 0; k[11] = 0;
    let copy = a.last.contains(&k);
    a.last.push_back(k);
    if a.last.len() > 8 { a.last.pop_front(); }
    if !inside(src) || src >> 24 == 127 { return None; }
    let d = a.day.entry(((ts / 86400.0) as u64, src)).or_default();
    d.frames += 1;
    d.slots.insert((ts / 600.0) as u64);
    if copy { a.n[3] += 1; return None; }
    // below the copy check: a forwarded copy carries the router's hardware address and the device's IPv4 address
    if matches!(link, 1 | 113) {
        let m: [u8; 6] = f[6..12].try_into().unwrap();
        a.name.insert(m, src);
        *a.from.entry((m, src)).or_default() += 1;
        if !inside(dst) && !local(dst) { a.client.insert(m); }
    }
    let l4 = p.get(hl..).unwrap_or(&[]);
    let first = u16::from_be_bytes([p[6], p[7]]) & 0x1fff == 0;
    let port = if first && l4.len() >= 4 && matches!(p[9], 6 | 17) { u16::from_be_bytes([l4[2], l4[3]]) } else { 0 };
    let say = |rule: &str| println!("A\t{label}\t{rule}\t{}\t{ts:.3}\t{port}\t{}", ip(src), p[9]);
    if !inside(dst) {
        let far = if local(dst) { len } else { 0 };
        d.up += len - far;
        d.local += far;
        let w = a.minute.entry(src).or_insert(Win { start: f64::MIN, ..Default::default() });
        if ts - w.start >= 60.0 {
            if let Some(l) = w.held.take() { println!("{l}"); }
            *w = Win { start: ts, bytes: len, local: far, ..Default::default() };   // the kernel returns here: the slow meter does not see this frame
            d.m60 = d.m60.max(len);
            return None;
        }
        w.bytes += len;
        w.local += far;
        d.m60 = d.m60.max(w.bytes);
        if w.bytes > T60 {
            if !w.said && w.bytes - w.local > T60 {
                (w.said, w.held) = (true, None);
                say("118m");
            } else if !w.said && w.held.is_none() {
                w.held = Some(format!("A\t{label}\t118ml\t{}\t{ts:.3}\t{port}\t{}", ip(src), p[9]));
            }
            a.event(label, 118, src, ts);
            return None;                                       // nor any frame of a minute already over the limit
        }
        let s = a.slow.entry((src, dst)).or_insert(Win { start: f64::MIN, ..Default::default() });
        if ts - s.start >= 900.0 { *s = Win { start: ts, bytes: len, ..Default::default() }; d.m900 = d.m900.max(len); return None; }
        s.bytes += len;
        d.m900 = d.m900.max(s.bytes);
        if s.bytes > T900 {
            if !s.said { s.said = true; say(if far > 0 { "118sl" } else { "118s" }); }
            a.event(label, 118, src, ts);
        }
    } else if p[9] == 6 && first && l4.len() >= 14 && l4[13] & 0x12 == 0x02 && PORTS.contains(&port) {
        a.admin(label, src, dst, port, ts);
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
    for l in a.minute.values_mut().filter_map(|w| w.held.take()) { println!("{l}"); }
    let mut days: Vec<_> = a.day.iter().collect();
    days.sort_by_key(|x| *x.0);
    for ((day, s), d) in days {
        println!("D\t{label}\t{day}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", ip(*s), d.slots.len(), d.frames, d.up, d.m60, d.m900, d.peers, d.admin, d.local);
    }
    for ((m, s), n) in &a.from { println!("H\t{label}\t{}\t{}\t{n}", m.map(|x| format!("{x:02x}")).concat(), ip(*s)); }
    println!("S\t{label}\tframes={} cut={} len0={} copies={} v6_up={} v6_down={} v6_unclear={} v6_admin={} v6_admin_lost={}", a.n[0], a.n[1], a.n[2], a.n[3], a.n[4], a.n[5], a.n[6], a.n[7], a.n[8]);
}
