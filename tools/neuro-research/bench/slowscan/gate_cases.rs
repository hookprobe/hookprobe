// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Synthetic SYN / SYN-ACK sequences for a kernel self-test of the slow rule (doc 111 sections 2 and 9): 600 s, 32
//! unanswered addresses, 256 slots with the quiet takeover. Each case runs through a reference model of the slow table
//! and of rule 133's (60 s, 64 addresses, 64 slots, no takeover) and is asserted against a figure written by hand.
//! All addresses are made up. Times are whole seconds, as in ratelimit.rs. `slot`, `key` and `bit` are copied from it.
//! Build: rustc --edition 2021 -O gate_cases.rs. Usage: gate_cases (prints the table; a wrong figure panics)

#[derive(Clone, Copy, Default)]
struct E { key: u64, start: u64, p: [u64; 4], a: [u64; 4], fired: bool }
impl E { fn count(&self) -> u32 { (0..4).map(|i| (self.p[i] & !self.a[i]).count_ones()).sum() } }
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

struct T { t: Vec<E>, win: u64, need: u32, quiet: bool, skipped: u32, takeovers: u32, events: Vec<u64> }
impl T {
    fn new(n: usize, win: u64, need: u32, quiet: bool) -> T { T { t: vec![E::default(); n], win, need, quiet, skipped: 0, takeovers: 0, events: vec![] } }
    fn syn(&mut self, now: u64, src: u32, dst: u32, port: u16) {
        let (k, n) = (key(src, port), self.t.len());
        let e = &mut self.t[slot(k, n)];
        let expired = now - e.start >= self.win;
        if e.key != k && e.key != 0 && !expired {
            if !(self.quiet && e.count() < 4) { self.skipped += 1; return }
            self.takeovers += 1;
        }
        if e.key != k || expired { *e = E { key: k, start: now, ..E::default() } }
        let (w, b) = bit(dst);
        e.p[w] |= b;
        if !e.fired && e.count() >= self.need { e.fired = true; self.events.push(now) }
    }
    fn ack(&mut self, server: u32, port: u16, client: u32) {
        let (k, n) = (key(client, port), self.t.len());
        let e = &mut self.t[slot(k, n)];
        if e.key == k { let (w, b) = bit(server); e.a[w] |= b }
    }
}

const BOX: u32 = 0x0A63_0001; // the device's own address, 10.99.0.1
const DEV: u32 = 0x0A63_0042; // a LAN device, 10.99.0.66
const T0: u64 = 2_000_000;
fn lan(ip: u32) -> bool { let b = ip.to_be_bytes(); b[0] == 10 || b[0] == 172 && b[1] & 0xf0 == 16 || b[0] == 192 && b[1] == 168 || b[0] == 100 && b[1] & 0xc0 == 64 }
fn public(ip: u32) -> bool { let b = ip.to_be_bytes(); !(lan(ip) || b[0] == 0 || b[0] == 127 || b[0] >= 224 || b[0] == 169 && b[1] == 254) }

struct S { slow: T, r133: T }
impl S {
    fn new() -> S { S { slow: T::new(256, 600, 32, true), r133: T::new(64, 60, 64, false) } }
    /// The slow tier counts a LAN device's SYN to a public address. Rule 133 has no such test today, so both see the
    /// same sequence here and only the slow tier is filtered.
    fn syn(&mut self, now: u64, src: u32, dst: u32, port: u16) {
        self.r133.syn(now, src, dst, port);
        if lan(src) && src != BOX && public(dst) { self.slow.syn(now, src, dst, port) }
    }
    fn ack(&mut self, server: u32, port: u16, client: u32) { self.r133.ack(server, port, client); self.slow.ack(server, port, client) }
}
/// `n` addresses from `base` upward that all fall on different bits of the 256-bit map, so n addresses count as n.
fn targets(base: u32, n: usize) -> Vec<u32> {
    let mut m = [0u64; 4];
    (base..).filter(|&d| { let (w, b) = bit(d); let new = m[w] & b == 0; m[w] |= b; new }).take(n).collect()
}
/// The first LAN address after DEV whose key for `port` shares DEV's slot in the 256-slot table.
fn collider(port: u16) -> u32 { (DEV + 1..).find(|&s| slot(key(s, port), 256) == slot(key(DEV, port), 256)).unwrap() }

fn main() {
    let d = targets(0x2D00_0000, 200); // from 45.0.0.0
    println!("case\tslow events\tat (s from start)\trule 133 events\tskipped\ttakeovers");
    // want: slow event times from T0, number of rule 133 events, skipped, takeovers (slow table)
    let show = |name: &str, s: S, want: (&[u64], usize, u32, u32)| {
        let at: Vec<u64> = s.slow.events.iter().map(|t| t - T0).collect();
        println!("{name}\t{}\t{at:?}\t{}\t{}\t{}", at.len(), s.r133.events.len(), s.slow.skipped, s.slow.takeovers);
        assert_eq!((&at[..], s.r133.events.len(), s.slow.skipped, s.slow.takeovers), want, "{name}");
    };
    let run = |name: &str, want: (&[u64], usize, u32, u32), f: &dyn Fn(&mut S)| { let mut s = S::new(); f(&mut s); show(name, s, want) };

    run("1 31 addresses, 10 s apart", (&[], 0, 0, 0), &|s| for i in 0..31 { s.syn(T0 + i as u64 * 10, DEV, d[i], 25) });
    run("2 50 addresses, 10 s apart: the 32nd alerts, once", (&[310], 0, 0, 0), &|s| for i in 0..50 { s.syn(T0 + i as u64 * 10, DEV, d[i], 25) });
    run("3 200 addresses, one a second, all answered", (&[], 0, 0, 0), &|s| for i in 0..200 { s.syn(T0 + i as u64, DEV, d[i], 443); s.ack(d[i], 443, DEV) });
    run("4 32 addresses, one answered: silent until the 33rd", (&[320], 0, 0, 0), &|s| {
        for i in 0..31 { s.syn(T0 + i as u64 * 10, DEV, d[i], 25) }
        s.ack(d[0], 25, DEV);
        s.syn(T0 + 310, DEV, d[31], 25);
        s.syn(T0 + 320, DEV, d[32], 25);
    });
    run("5 32nd address in the window's last second", (&[599], 0, 0, 0), &|s| { for i in 0..31 { s.syn(T0 + i as u64, DEV, d[i], 25) } s.syn(T0 + 599, DEV, d[31], 25) });
    run("6 32nd address one second later: a new window", (&[], 0, 0, 0), &|s| { for i in 0..31 { s.syn(T0 + i as u64, DEV, d[i], 25) } s.syn(T0 + 600, DEV, d[31], 25) });
    run("7 100 addresses, 10 s apart: one alert in each window", (&[310, 910], 0, 0, 0), &|s| for i in 0..100 { s.syn(T0 + i as u64 * 10, DEV, d[i], 25) });
    run("8 one address, 200 SYNs", (&[], 0, 0, 0), &|s| for i in 0..200 { s.syn(T0 + i, DEV, d[0], 25) });
    run("9 20 addresses on each of two ports", (&[], 0, 0, 0), &|s| for i in 0..40 { s.syn(T0 + i as u64, DEV, d[i / 2], [23, 2323][i % 2]) });
    run("10 70 addresses in 35 s: both rules", (&[15], 1, 0, 0), &|s| for i in 0..70 { s.syn(T0 + i as u64 / 2, DEV, d[i], 22) });
    // direction: the slow tier must stay silent
    let lan_dst = targets(0x0A63_0100, 200);
    run("11 LAN device to 200 LAN addresses, 2 s apart", (&[], 0, 0, 0), &|s| for i in 0..200 { s.syn(T0 + i as u64 * 2, DEV, lan_dst[i], 445) });
    run("12 internet source to 200 public addresses, 2 s apart", (&[], 0, 0, 0), &|s| for i in 0..200 { s.syn(T0 + i as u64 * 2, 0x5000_0007, d[i], 23) });
    run("13 the box itself to 200 public addresses, 2 s apart", (&[], 0, 0, 0), &|s| for i in 0..200 { s.syn(T0 + i as u64 * 2, BOX, d[i], 443) });
    let mcast = targets(0xE000_0001, 100);
    run("14 LAN device to 100 multicast addresses, 2 s apart", (&[], 0, 0, 0), &|s| for i in 0..100 { s.syn(T0 + i as u64 * 2, DEV, mcast[i], 80) });
    // collisions in the 256-slot table
    let c = collider(25);
    run("15 slot held with 3 unanswered: the newcomer takes it", (&[310], 0, 0, 1), &|s| {
        for i in 0..3 { s.syn(T0, c, d[100 + i], 25) }
        for i in 0..32 { s.syn(T0 + i as u64 * 10, DEV, d[i], 25) }
    });
    run("16 slot held with 4 unanswered: the newcomer is skipped", (&[], 0, 32, 0), &|s| {
        for i in 0..4 { s.syn(T0, c, d[100 + i], 25) }
        for i in 0..32 { s.syn(T0 + i as u64 * 10, DEV, d[i], 25) }
    });
    run("17 a sweep being counted survives a newcomer", (&[310], 0, 10, 0), &|s| for i in 0..32 {
        s.syn(T0 + i as u64 * 10, DEV, d[i], 25);
        if (10..20).contains(&i) { s.syn(T0 + i as u64 * 10, c, d[100 + i], 25) }
    });
    run("18 slot held with 10 answered: the newcomer takes it", (&[310], 0, 0, 1), &|s| {
        for i in 0..10 { s.syn(T0, c, d[100 + i], 25); s.ack(d[100 + i], 25, c) }
        for i in 0..32 { s.syn(T0 + i as u64 * 10, DEV, d[i], 25) }
    });
    let ip = |x: u32| std::net::Ipv4Addr::from(x);
    println!("# device {}, box {}, slot sharer on port 25 {}, targets {} .. {} (200)", ip(DEV), ip(BOX), ip(c), ip(d[0]), ip(d[199]));
}
