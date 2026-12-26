// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 111 section 9: how large must the slow rule's kernel table be? Replays one bot's TCP SYNs and SYN-ACKs from a
//! dev capture through the kernel's table (ratelimit.rs `sweep_syn_at`, `sweep_answer`, `slot`; 600 s, 32) at several
//! sizes, mixed with SYNthetic background keys. Each trial moves the bot to a random address, so slots land differently.
//!   wait:  the kernel's policy, a colliding key waits until the slot's window ends.
//!   quiet: a colliding key may also take a slot that has fewer than 4 unanswered destinations.
//! Build: rustc --edition 2021 -O slots.rs. Usage: slots <label> <bot A.B.C.D> < capture (classic pcap, Ethernet)
use std::io::{BufReader, Read};

const WIN: f64 = 600.0;
const NEED: u32 = 32;
const SPAN: f64 = 6.0 * 3600.0; // replayed from the first SYN
const TRIALS: u64 = 200;

#[derive(Clone, Copy, Default)]
struct E { key: u64, start: f64, p: [u64; 4], a: [u64; 4], fired: bool }
impl E { fn count(&self) -> u32 { (0..4).map(|i| (self.p[i] & !self.a[i]).count_ones()).sum() } }
/// Copied from ratelimit.rs.
fn slot(key: u64, n: usize) -> usize {
    let mut x = key;
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    (x as usize) % n
}
fn key(src: u32, port: u16) -> u64 { src as u64 | (port as u64) << 32 | 4 << 48 }
fn bit(d: u32) -> (usize, u64) { let h = (d.wrapping_mul(0x9E37_79B1) >> 24) as usize; (h >> 6, 1 << (h & 63)) }

/// (time, other address, port, is SYN-ACK)
type Ev = (f64, u32, u16, bool);
struct T { t: Vec<E>, quiet: bool, skipped: u64, syns: u64 }
impl T {
    fn syn(&mut self, src: u32, dst: u32, port: u16, now: f64) -> bool {
        let k = key(src, port);
        let n = self.t.len();
        let e = &mut self.t[slot(k, n)];
        let expired = now - e.start >= WIN;
        self.syns += 1;
        if e.key != k && e.key != 0 && !expired && !(self.quiet && e.count() < 4) { self.skipped += 1; return false; }
        if e.key != k || expired { *e = E { key: k, start: now, ..E::default() } }
        let (w, b) = bit(dst);
        e.p[w] |= b;
        if !e.fired && e.count() >= NEED { e.fired = true; return true; }
        false
    }
    fn ack(&mut self, server: u32, port: u16, client: u32) {
        let k = key(client, port);
        let n = self.t.len();
        let e = &mut self.t[slot(k, n)];
        if e.key == k { let (w, b) = bit(server); e.a[w] |= b }
    }
}
struct R(u64);
impl R {
    fn next(&mut self) -> u64 { self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15); let mut z = self.0; z = (z ^ z >> 30).wrapping_mul(0xBF58_476D_1CE4_E5B9); z = (z ^ z >> 27).wrapping_mul(0x94D0_49BB_1331_11EB); z ^ z >> 31 }
    fn f(&mut self) -> f64 { (self.next() >> 11) as f64 / (1u64 << 53) as f64 }
}

/// Background: `keys` (source, port) pairs, each sends a SYN about every 5 minutes to one of 3 servers and is answered
/// 50 ms later, except 1 in 20, which is never answered.
fn background(keys: usize, r: &mut R) -> Vec<(f64, u32, u32, u16, bool)> {
    let mut v = vec![];
    for i in 0..keys {
        let (src, port, dead) = (0xC0A8_0000 | (i % 60) as u32 + 2, r.next() as u16, r.next() % 20 == 0);
        let srv = [r.next() as u32, r.next() as u32, r.next() as u32];
        let mut t = r.f() * 300.0 - 900.0; // the table is already in use when the bot starts
        while t < SPAN {
            let d = srv[(r.next() % 3) as usize];
            v.push((t, src, d, port, false));
            if !dead { v.push((t + 0.05, src, d, port, true)) }
            t += -300.0 * (1.0 - r.f()).ln();
        }
    }
    v
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let bot = a[2].split('.').fold(0u32, |x, y| x << 8 | y.parse::<u32>().unwrap());
    let mut r = BufReader::with_capacity(1 << 22, std::io::stdin());
    let mut h = [0u8; 24];
    r.read_exact(&mut h).unwrap();
    assert!(h[..4] == [0xd4, 0xc3, 0xb2, 0xa1] && h[20] == 1, "classic little-endian Ethernet pcap only");
    let (mut ev, mut h, mut f): (Vec<Ev>, _, _) = (vec![], [0u8; 16], vec![]);
    let public = |x: u32| { let b = x.to_be_bytes(); !(b[0] == 10 || b[0] == 172 && b[1] & 0xf0 == 16 || b[0] == 192 && b[1] == 168 || b[0] == 0 || b[0] == 127 || b[0] >= 224 || b[0] == 169 && b[1] == 254 || x >> 8 == bot >> 8) };
    while r.read_exact(&mut h).is_ok() {
        let u = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().unwrap());
        let (t, n) = (u(0) as f64 + u(4) as f64 / 1e6, u(8) as usize);
        assert!(n < 1 << 20);
        f.resize(n, 0);
        if r.read_exact(&mut f).is_err() { break }
        if n < 34 || f[12..14] != [8, 0] || f[14] >> 4 != 4 || f[23] != 6 || u16::from_be_bytes([f[20], f[21]]) & 0x1fff != 0 { continue }
        let o = 14 + (f[14] & 15) as usize * 4;
        if n < o + 14 { continue }
        let ip = |i: usize| u32::from_be_bytes(f[i..i + 4].try_into().unwrap());
        let (s, d) = (ip(26), ip(30));
        match f[o + 13] & 0x17 {
            2 if s == bot && public(d) => ev.push((t, d, u16::from_be_bytes([f[o + 2], f[o + 3]]), false)),
            0x12 if d == bot && public(s) => ev.push((t, s, u16::from_be_bytes([f[o], f[o + 1]]), true)),
            _ => {}
        }
    }
    let ideal = {
        // unbounded table: when would the rule first alert?
        let (mut m, mut first) = (std::collections::HashMap::<u16, E>::new(), None);
        for &(t, x, p, ack) in &ev {
            let e = m.entry(p).or_insert(E { start: t, ..E::default() });
            let (w, b) = bit(x);
            if ack { e.a[w] |= b; continue }
            if t - e.start >= WIN { *e = E { start: t, ..E::default() } }
            e.p[w] |= b;
            if e.count() >= NEED { first = Some(t); break }
        }
        first
    }.expect("no alert without collisions");
    // the replay starts one hour before the first ideal alert, or at the capture's start
    let t0 = ev[0].0.max(ideal - 3600.0);
    let ev: Vec<Ev> = ev.into_iter().filter(|e| e.0 >= t0 && e.0 < t0 + SPAN).map(|e| (e.0 - t0, e.1, e.2, e.3)).collect();
    let mut ports: Vec<u16> = ev.iter().map(|e| e.2).collect();
    ports.sort();
    ports.dedup();
    println!("# {} events {} ports {} first alert without collisions at {:.0} s (epoch {ideal:.0})", a[1], ev.len(), ports.len(), ideal - t0);
    println!("capture\tpolicy\tbackground\tport scan/s\tslots\tseen%\tseen within 15 min%\tmedian delay s\tskipped%");
    let sizes = [64usize, 128, 256, 512, 1024, 2048];
    // (background keys, SYNs a second from another device that scans the ports of one public host, unanswered)
    for (keys, scan) in [(0, 0), (100, 0), (300, 0), (1000, 0), (100, 1), (100, 10)] {
        let mut res = vec![(vec![], 0u64, 0u64); 2 * sizes.len()];
        for trial in 0..TRIALS {
            let mut r = R(trial * 7919 + keys as u64 + scan);
            let me = 0x0A00_0000 | r.next() as u32 & 0xFF_FFFF;
            let mut all: Vec<(f64, u32, u32, u16, bool)> = ev.iter().map(|e| (e.0, me, e.1, e.2, e.3)).chain(background(keys, &mut r)).collect();
            let (first, target) = (r.next() as u16, r.next() as u32);
            // the port scan runs from 10 minutes before the bot starts until 2 hours after
            all.extend((0..scan * 7800).map(|i| (i as f64 / scan as f64 - 600.0, 0xC0A8_00FE, target, first.wrapping_add(i as u16), false)));
            all.sort_by(|a, b| a.0.total_cmp(&b.0));
            for (i, o) in res.iter_mut().enumerate() {
                let mut t = T { t: vec![E::default(); sizes[i % sizes.len()]], quiet: i >= sizes.len(), skipped: 0, syns: 0 };
                for &(now, src, x, p, ack) in &all {
                    if ack { t.ack(x, p, src) } else if t.syn(src, x, p, now + 1000.0) {
                        assert!(src == me, "background alerted");
                        o.0.push((now - (ideal - t0)).max(0.0));
                        break;
                    }
                }
                o.1 += t.skipped;
                o.2 += t.syns;
            }
        }
        for (i, (late, skip, syns)) in res.iter_mut().enumerate() {
            late.sort_by(|a, b| a.total_cmp(b));
            let pc = |n: usize| 100.0 * n as f64 / TRIALS as f64;
            println!("{}\t{}\t{keys}\t{scan}\t{}\t{:.1}\t{:.1}\t{:.0}\t{:.1}", a[1], if i >= sizes.len() { "quiet" } else { "wait" }, sizes[i % sizes.len()], pc(late.len()), pc(late.iter().filter(|x| **x <= 900.0).count()), late.get(late.len() / 2).unwrap_or(&f64::NAN), 100.0 * *skip as f64 / *syns as f64);
        }
    }
}
