// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 127: the count of `quietports.rs` in fixed memory, as a kernel would have to keep it. A reference model, not kernel code and not a
//! rule: whether one is built depends on the count's result and on the operator (ADR 0049 D3).
//!   64 slots of 224 bytes, one per (sender, target), in 16 groups of 4: a pair may use any slot of its group. Ports are kept as 512 bits (port mod 512): two ports on one bit count once.
//!   A new try waits 4 to 8 s in `cur` and `prev` for an answer before it counts; an answer clears the port everywhere.
//!   One window of 1,800 s from the first try, not sliding. One alert a window. `poll` must run every few seconds, else a scan
//!   that ends within the wait is never settled.
//!   In a full group a new pair may take the slot with the fewest ports, if that holds fewer than 4 and has not alerted (rule 150 does the
//!   same with single slots); otherwise the try is not counted, and `skipped` says how often.
//! It can only count less than the exact count, never more: that is what the self-test checks.
//! Build and run the self-test and the comparison: rustc --edition 2021 -O meter.rs -o meter && ./meter
use std::collections::HashMap;

pub const LIMIT: u32 = 40;
pub const WINDOW: u64 = 1800;
const WAIT: u64 = 4;
const TAKEOVER: u32 = 4;
const W: usize = 8;
const WAYS: usize = 4;

#[derive(Clone, Copy)]
pub struct Slot { key: u64, start: u64, turn: u64, set: [u64; W], prev: [u64; W], cur: [u64; W], fired: bool }
const EMPTY: Slot = Slot { key: 0, start: 0, turn: 0, set: [0; W], prev: [0; W], cur: [0; W], fired: false };
fn count(b: &[u64; W]) -> u32 { b.iter().map(|x| x.count_ones()).sum() }
fn at(port: u16) -> (usize, u64) { ((port % 512) as usize / 64, 1 << (port % 64)) }

pub struct Meter<const N: usize> { s: [Slot; N], pub skipped: u64 }
impl<const N: usize> Meter<N> {
    pub const fn new() -> Self { Meter { s: [EMPTY; N], skipped: 0 } }
    fn group(key: u64) -> usize { (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40) as usize % (N / WAYS) * WAYS }
    fn find(&self, key: u64) -> Option<usize> { let g = Self::group(key); (g..g + WAYS).find(|&i| self.s[i].key == key) }
    /// the pair's slot, or one it may take: a free or finished one, else the emptiest if it holds almost nothing
    fn place(&self, key: u64, now: u64) -> Option<usize> {
        let g = Self::group(key);
        let held = |e: &Slot| if e.key == 0 || now - e.start >= WINDOW { 0 } else if e.fired { u32::MAX } else { 1 + count(&e.set) + count(&e.prev) + count(&e.cur) };
        self.find(key).or_else(|| (g..g + WAYS).min_by_key(|&i| held(&self.s[i])).filter(|&i| held(&self.s[i]) <= TAKEOVER))
    }
    fn settle(e: &mut Slot, now: u64) -> bool {
        while e.key != 0 && now >= e.turn + WAIT && (count(&e.prev) | count(&e.cur)) > 0 {
            for i in 0..W { e.set[i] |= e.prev[i]; e.prev[i] = e.cur[i]; e.cur[i] = 0; }
            e.turn += WAIT;
        }
        if now >= e.turn + WAIT { e.turn = now; }
        if !e.fired && count(&e.set) >= LIMIT { e.fired = true; return true; }
        false
    }
    /// `key`: sender and target, never 0. True = alert.
    pub fn syn(&mut self, key: u64, port: u16, now: u64) -> bool {
        let Some(i) = self.place(key, now) else { self.skipped += 1; return false };
        let e = &mut self.s[i];
        if e.key != key || now - e.start >= WINDOW { *e = Slot { key, start: now, turn: now, ..EMPTY }; }
        let hit = Self::settle(e, now);
        let (w, b) = at(port);
        e.cur[w] |= b;
        hit
    }
    pub fn answer(&mut self, key: u64, port: u16) {
        if let Some(i) = self.find(key) { let (e, (w, b)) = (&mut self.s[i], at(port)); e.set[w] &= !b; e.prev[w] &= !b; e.cur[w] &= !b; }
    }
    pub fn poll(&mut self, now: u64, alert: &mut dyn FnMut(u64)) {
        for e in &mut self.s { if e.key != 0 && now - e.start < WINDOW && Self::settle(e, now) { alert(e.key); } }
    }
}

/// the exact count: a port without an answer counts from the moment of its try, sliding window
#[derive(Default)]
struct Exact { ports: HashMap<u64, HashMap<u16, u64>> }
impl Exact { fn peak(&mut self, k: u64, now: u64) -> usize { let p = self.ports.entry(k).or_default(); p.retain(|_, t| now - *t < WINDOW); p.len() } }

struct Rng(u64);
impl Rng { fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 } fn below(&mut self, n: u64) -> u64 { (self.next() >> 11) % n } }

/// tries in milliseconds: (time, key, port, answered after ms or none). Returns alerts (key, second); panics if the exact count was below the limit
fn play<const N: usize>(mut tries: Vec<(u64, u64, u16, Option<u64>)>, m: &mut Meter<N>) -> Vec<(u64, u64)> {
    let mut ev: Vec<(u64, u8, u64, u16)> = vec![];
    for (t, k, p, a) in tries.drain(..) { ev.push((t, 1, k, p)); if let Some(d) = a { ev.push((t + d, 0, k, p)); } }
    ev.sort();
    let end = ev.last().map_or(0, |e| e.0) + 20_000;
    let (mut x, mut out, mut clock) = (Exact::default(), vec![], 0);
    let mut poll = |m: &mut Meter<N>, x: &mut Exact, out: &mut Vec<(u64, u64)>, to: u64| while clock * 1000 <= to {
        let mut hit = vec![];
        m.poll(clock, &mut |k| hit.push(k));
        for k in hit { assert!(x.peak(k, clock) >= LIMIT as usize, "alert without 40 ports"); out.push((k, clock)); }
        clock += 2;
    };
    for (t, kind, k, p) in ev {
        poll(m, &mut x, &mut out, t);
        if kind == 0 { m.answer(k, p); x.ports.entry(k).or_default().remove(&p); continue; }
        let hit = m.syn(k, p, t / 1000);
        if hit { assert!(x.peak(k, t / 1000) >= LIMIT as usize, "alert without 40 ports"); out.push((k, t / 1000)); }
        x.ports.entry(k).or_default().insert(p, t / 1000);
    }
    poll(m, &mut x, &mut out, end);
    out
}
fn scan(n: u64, gap: u64, start: u64, key: u64, first: u16, answer: Option<u64>) -> Vec<(u64, u64, u16, Option<u64>)> { (0..n).map(|i| (start + i * gap, key, first + i as u16, answer)).collect() }

fn main() {
    println!("one slot: {} bytes, 64 slots: {} bytes", std::mem::size_of::<Slot>(), std::mem::size_of::<Meter<64>>());
    let one = |t| play(t, &mut Meter::<64>::new()).len();
    // fixed cases, the lab's own scans among them
    assert_eq!((one(scan(39, 1000, 0, 7, 1, None)), one(scan(40, 1000, 0, 7, 1, None)), one(scan(200, 20, 0, 7, 1, None)), one(scan(200, 12_000, 0, 7, 1, None))), (0, 1, 1, 1 + 1));
    assert_eq!((one(scan(200, 1000, 0, 7, 1, Some(50))), one(scan(200, 5, 0, 7, 1, Some(900))), one(scan(200, 5, 0, 7, 1, Some(3000)))), (0, 0, 0)); // answered, also many at once
    let mut again = scan(39, 1000, 0, 7, 1, None); again.extend(scan(39, 1000, 100_000, 7, 1, Some(10))); again.push((200_000, 7, 900, None)); assert_eq!(one(again), 0);
    let mut two = scan(30, 1000, 0, 7, 1, None); two.extend(scan(30, 1000, 0, 8, 100, None)); assert_eq!(one(two), 0);
    // random traffic: every alert is checked against the exact count inside play
    let mut r = Rng(0x1234_5678_9abc_def1);
    let mut alerts = 0;
    for _ in 0..3000 {
        let (keys, span, gap, share) = (1 + r.below(100), 30 + r.below(600), [100, 2000, 30_000][r.below(3) as usize], r.below(100));
        let mut t = 0;
        let tries = (0..100 + r.below(900)).map(|_| { t += r.below(2 * gap); (t, 1 + r.below(keys), 1 + r.below(span) as u16, (r.below(100) < share).then(|| 1 + r.below(3500))) }).collect();
        alerts += play(tries, &mut Meter::<64>::new()).len();
    }
    println!("self-test PASS, 3000 random mixes, {alerts} alerts, none without 40 ports in the exact count");
    // how often a scan is seen, by speed and ports, at a random moment, beside other silent pairs that hold slots
    println!("scans seen of 400, random ports; others = pairs that each keep 6 silent ports busy");
    println!("{:>6} {:>8} {:>10} {:>10} {:>10}", "ports", "every s", "others 0", "others 20", "others 60");
    for (n, gap) in [(40, 1000), (44, 1000), (50, 1000), (100, 1000), (1000, 50), (60, 25_000), (100, 25_000), (200, 40_000)] {
        let mut row = format!("{n:>6} {:>8}", gap as f64 / 1000.0);
        for others in [0u64, 20, 60] {
            let mut seen = 0;
            for _ in 0..400 {
                let (key, begin) = (1 + r.next() % 1_000_000, 100_000 + r.below(1_800_000));
                let mut ports: Vec<u16> = vec![];
                while ports.len() < n as usize { let p = 1 + r.below(65_535) as u16; if !ports.contains(&p) { ports.push(p); } }
                let mut t: Vec<_> = (0..n).map(|i| (begin + i * gap, key, ports[i as usize], None)).collect();
                let end = begin + n * gap;
                for o in 0..others { let mut at = r.below(300_000); while at < end { t.push((at, 2_000_000 + o * 7919, 1 + (at / 1000 % 6) as u16, None)); at += 60_000 + r.below(240_000); } }
                seen += play(t, &mut Meter::<64>::new()).iter().any(|a| a.0 == key) as u32;
            }
            row += &format!(" {:>9.1}%", seen as f64 / 4.0);
        }
        println!("{row}");
    }
}
