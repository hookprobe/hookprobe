// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 122 §12: "1 MB or more within 24 hours to a place this device never used", with the bounded tables a router would
//! have. A model for the bench version, not kernel code. Everything is lost at a restart. Report only.
//!
//! Build: rustc --edition 2021 -O newplace.rs
//! Usage: newplace --selftest | --cases | newplace [name=value ...] < events     (names: see `Set`)
//! Events, in order of time (minutes): `A min dev addr name` an answer; `S min dev addr net bytes` sent. Ids are u64 hex.
use std::io::{BufRead, Read};

pub const DEVS: usize = 64;
pub const NAMES: usize = 256; // per device
pub const ANS: usize = 4096; // all devices, sets of 4
pub const FRESH: usize = 512; // new places being counted, all devices
pub const LEARN: u32 = 3 * 1440;
pub const NEW: u32 = 1440;
pub const LIMIT: u64 = 1_000_000;

/// The choices measured. `u32::MAX` = never. `ttl`: an answer is dropped after that long; never = only when its set is full.
#[derive(Clone, Copy)]
pub struct Set { ttl: u32, refresh: bool, netcheck: bool, forget: u32, restart: u32, phase: u32 }
pub const BENCH: Set = Set { ttl: u32::MAX, refresh: true, netcheck: true, forget: u32::MAX, restart: u32::MAX, phase: 0 };

#[derive(Clone, Copy, Default)]
struct Name { key: u64, last: u32 }
#[derive(Clone, Copy, Default)]
struct Ans { dev: u64, addr: u64, name: u64, last: u32 }
#[derive(Clone, Copy, Default)]
struct Fresh { dev: u64, key: u64, first: u32, bytes: u64, said: bool }
struct Dev { id: u64, start: u32, last: u32, names: [Name; NAMES] }

#[derive(Default)]
pub struct Count { full_names: u64, full_devs: u64, full_fresh: u64, ans_lost: u64, most_names: usize, most_fresh: usize, named: u64, unnamed: u64 }

pub struct Model { set: Set, dev: Vec<Dev>, ans: Vec<Ans>, fresh: Vec<Fresh>, pub n: Count }

impl Model {
    pub fn new(set: Set) -> Self { Model { set, dev: Vec::new(), ans: vec![Ans::default(); ANS], fresh: vec![Fresh::default(); FRESH], n: Count::default() } }
    pub fn restart(&mut self) { self.dev.clear(); self.ans.fill(Ans::default()); self.fresh.fill(Fresh::default()); }

    fn slot(&mut self, id: u64, t: u32) -> Option<usize> {
        if let Some(i) = self.dev.iter().position(|d| d.id == id) { self.dev[i].last = t; return Some(i); }
        if self.dev.len() == DEVS { self.n.full_devs += 1; return None; } // a device too many is not judged, and that is counted
        self.dev.push(Dev { id, start: t, last: t, names: [Name::default(); NAMES] });
        Some(self.dev.len() - 1)
    }

    /// A DNS answer to `dev`: `addr` is `name`.
    pub fn answer(&mut self, t: u32, dev: u64, addr: u64, name: u64) {
        let h = (dev ^ addr.rotate_left(17)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
        let s = (h as usize % (ANS / 4)) * 4;
        let w = &mut self.ans[s..s + 4];
        let i = w.iter().position(|a| a.dev == dev && a.addr == addr).or_else(|| w.iter().position(|a| a.dev == 0)).unwrap_or_else(|| {
            let i = (0..4).min_by_key(|&i| w[i].last).unwrap();
            if self.set.ttl == u32::MAX || t - w[i].last < self.set.ttl { self.n.ans_lost += 1 }
            i
        });
        w[i] = Ans { dev, addr, name, last: t };
    }

    fn name(&mut self, t: u32, dev: u64, addr: u64) -> Option<u64> {
        let h = (dev ^ addr.rotate_left(17)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
        let s = (h as usize % (ANS / 4)) * 4;
        let (ttl, refresh) = (self.set.ttl, self.set.refresh);
        let a = self.ans[s..s + 4].iter_mut().find(|a| a.dev == dev && a.addr == addr && (ttl == u32::MAX || t - a.last < ttl))?;
        if refresh { a.last = t }
        Some(a.name)
    }

    /// `dev` sent `bytes` to `addr` (in the network `net`). Returns the place and its bytes when it is to be reported, once.
    pub fn sent(&mut self, t: u32, dev: u64, addr: u64, net: u64, bytes: u64) -> Option<(u64, u64)> {
        let (forget, netcheck) = (self.set.forget, self.set.netcheck);
        let d = self.slot(dev, t)?;
        let name = self.name(t, dev, addr);
        if name.is_some() { self.n.named += bytes } else { self.n.unnamed += bytes }
        let key = name.unwrap_or(net);
        let learning = t - self.dev[d].start < LEARN;
        let live = |n: &Name| n.key != 0 && (forget == u32::MAX || t - n.last < forget);
        let names = &mut self.dev[d].names;
        let by_net = netcheck && name.is_some() && names.iter().any(|n| n.key == net && live(n));
        let mut new = false;
        if let Some(n) = names.iter_mut().find(|n| n.key == key && live(n)) { n.last = t }
        else if let Some(i) = names.iter().position(|n| !live(n)) {
            names[i] = Name { key, last: t };
            new = !learning && !by_net;
            let used = names.iter().filter(|n| live(n)).count();
            self.n.most_names = self.n.most_names.max(used);
        } else { self.n.full_names += 1; return None } // no room: quiet, and counted
        if new {
            for f in self.fresh.iter_mut() { if f.dev == dev && f.key == key { f.dev = 0 } }
            match self.fresh.iter().position(|f| f.dev == 0 || t - f.first >= NEW) {
                Some(i) => self.fresh[i] = Fresh { dev, key, first: t, bytes: 0, said: false },
                None => { self.n.full_fresh += 1; return None }
            }
            self.n.most_fresh = self.n.most_fresh.max(self.fresh.iter().filter(|f| f.dev != 0 && t - f.first < NEW).count());
        }
        let f = self.fresh.iter_mut().find(|f| f.dev == dev && f.key == key && t - f.first < NEW)?;
        f.bytes += bytes;
        if f.bytes < LIMIT || f.said { return None }
        f.said = true;
        Some((key, f.bytes))
    }

    /// Is this device past its learning time?
    pub fn armed(&self, t: u32, dev: u64) -> bool { self.dev.iter().any(|d| d.id == dev && t - d.start >= LEARN) }
}

const D: u32 = 1440;
/// Made-up sequences with the result they must give: (what, steps, reports). `R` is a restart, `A` an answer, `S` bytes sent.
enum Step { A(u32, u64, u64, u64), S(u32, u64, u64, u64, u64), R }
use Step::*;
fn cases() -> Vec<(&'static str, Vec<Step>, Vec<(u32, u64)>)> {
    // device 1; addresses 10.. in network 1000, 20.. in 2000; names 501..
    let hello = || S(0, 1, 90, 9000, 100); // the device's first frame
    let v = |x: Vec<Step>| { let mut s = vec![hello()]; s.extend(x); s };
    let mut slow: Vec<Step> = vec![hello(), A(4 * D, 1, 10, 501)];
    slow.extend((0..50).map(|i| S(4 * D + i * 28, 1, 10, 1000, 20_000)));
    let mut stream = vec![hello(), A(60, 1, 10, 501)];
    stream.extend((0..240).map(|i| S(60 + i * 60, 1, 10, 1000, 5_000_000))); // ten days without a second answer
    let mut full = vec![hello()];
    full.extend((0..255).map(|i| S(10, 1, 3000 + i, 100_000 + i, 100)));
    full.push(S(4 * D, 1, 10, 1000, 9_000_000));
    vec![
        ("8 MB to a new name after the learning time", v(vec![A(4 * D, 1, 10, 501), S(4 * D, 1, 10, 1000, 8_000_000)]), vec![(4 * D, 501)]),
        ("one byte less than the limit", v(vec![A(4 * D, 1, 10, 501), S(4 * D, 1, 10, 1000, 999_999)]), vec![]),
        ("exactly the limit, in two parts", v(vec![A(4 * D, 1, 10, 501), S(4 * D, 1, 10, 1000, 999_999), S(4 * D + 5, 1, 10, 1000, 1)]), vec![(4 * D + 5, 501)]),
        ("50 pieces over 23 hours", slow, vec![(4 * D + 49 * 28, 501)]),
        ("one minute before the learning time ends", v(vec![S(3 * D - 1, 1, 10, 1000, 8_000_000)]), vec![]),
        ("the minute it ends", v(vec![S(3 * D, 1, 10, 1000, 8_000_000)]), vec![(3 * D, 1000)]),
        ("a known name at a new address", v(vec![A(9, 1, 10, 501), S(9, 1, 10, 1000, 100), A(5 * D, 1, 20, 501), S(5 * D, 1, 20, 2000, 8_000_000)]), vec![]),
        ("a new name at an address used without a name before", v(vec![S(9, 1, 10, 1000, 100), A(5 * D, 1, 10, 501), S(5 * D, 1, 10, 1000, 8_000_000)]), vec![]),
        ("one report, not two, for one place", v(vec![A(4 * D, 1, 10, 501), S(4 * D, 1, 10, 1000, 2_000_000), S(4 * D + 9, 1, 10, 1000, 2_000_000)]), vec![(4 * D, 501)]),
        ("two new names, two reports", v(vec![A(4 * D, 1, 10, 501), A(4 * D, 1, 20, 502), S(4 * D, 1, 10, 1000, 2_000_000), S(4 * D, 1, 20, 2000, 2_000_000)]), vec![(4 * D, 501), (4 * D, 502)]),
        ("another device's answer gives no name", v(vec![A(4 * D, 2, 10, 501), S(4 * D, 1, 10, 1000, 2_000_000)]), vec![(4 * D, 1000)]),
        ("a stream of ten days on one answer stays known", stream, vec![]),
        ("a known name, two silent days, no new answer", v(vec![A(9, 1, 10, 501), S(9, 1, 10, 1000, 100), S(5 * D, 1, 10, 1000, 8_000_000)]), vec![]),
        ("the blind spot: first contact, then the theft 24 hours later", v(vec![A(4 * D, 1, 10, 501), S(4 * D, 1, 10, 1000, 100), S(5 * D, 1, 10, 1000, 50_000_000)]), vec![]),
        ("after a restart the device learns again", v(vec![R, S(5 * D, 1, 10, 1000, 8_000_000), S(8 * D, 1, 20, 2000, 8_000_000)]), vec![(8 * D, 2000)]),
        ("a place unused for 40 days is still known", v(vec![S(9, 1, 10, 1000, 100), S(40 * D, 1, 10, 1000, 8_000_000)]), vec![]),
        ("the names table is full: quiet", full, vec![]),
    ]
}

fn run_cases(say: bool) -> bool {
    let mut ok = true;
    for (what, steps, want) in cases() {
        let mut m = Model::new(BENCH);
        let mut got = vec![];
        for s in &steps {
            match *s {
                A(t, d, a, n) => m.answer(t, d, a, n),
                S(t, d, a, n, b) => if let Some((k, _)) = m.sent(t, d, a, n, b) { got.push((t, k)) },
                R => m.restart(),
            }
        }
        if say || got != want { println!("{} {what}: {got:?}{}", if got == want { "ok  " } else { "FAIL" }, if got == want { String::new() } else { format!(", expected {want:?}") }) }
        ok &= got == want;
    }
    ok
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.first().is_some_and(|x| x == "--selftest" || x == "--cases") {
        let ok = run_cases(a[0] == "--cases");
        println!("{} ({} cases; tables {} bytes)", if ok { "PASS" } else { "FAIL" }, cases().len(),
            DEVS * std::mem::size_of::<Dev>() + ANS * std::mem::size_of::<Ans>() + FRESH * std::mem::size_of::<Fresh>());
        std::process::exit(!ok as i32);
    }
    let mut text = String::new();
    std::io::stdin().lock().read_to_string(&mut text).unwrap();
    // one argument is one setting to try, for example ttl=1440,refresh=1,net=1,forget=43200,restart=10080 ; with a restart every phase is run
    let ev: Vec<(u8, u32, u64, u64, u64, u64)> = text.as_bytes().lines().map(|l| {
        let l = l.unwrap(); let f: Vec<&str> = l.split(' ').collect(); let x = |i: usize| u64::from_str_radix(f[i], 16).unwrap();
        (f[0].as_bytes()[0], f[1].parse().unwrap(), x(2), x(3), x(4), if f[0] == "S" { f[5].parse().unwrap() } else { 0 })
    }).collect();
    assert!(ev.windows(2).all(|w| w[0].1 <= w[1].1), "events are not in order of time");
    let jobs: Vec<_> = a.iter().map(|arg| {
        let mut set = BENCH;
        for kv in arg.split(',') {
            let (k, v) = kv.split_once('=').unwrap(); let v: u32 = if v == "never" { u32::MAX } else { v.parse().unwrap() };
            match k { "ttl" => set.ttl = v, "refresh" => set.refresh = v == 1, "net" => set.netcheck = v == 1, "forget" => set.forget = v, "restart" => set.restart = v, _ => panic!("{k}") }
        }
        (arg.clone(), set)
    }).collect();
    std::thread::scope(|s| for (arg, set) in jobs {
        let ev = &ev;
        s.spawn(move || {
            let phases = if set.restart == u32::MAX { 1 } else { set.restart / D };
            let (mut al, mut dd, mut worst, mut n, mut who) = (0u64, 0u64, 0f64, Count::default(), std::collections::BTreeMap::<u64, u64>::new());
            for ph in 0..phases {
                let mut m = Model::new(Set { phase: ph * D, ..set });
                let (mut armed, mut hits) = (std::collections::HashSet::<(u64, u32)>::new(), std::collections::HashMap::<u64, u64>::new());
                let mut epoch = 0;
                for &(k, t, d, x, y, b) in ev {
                    if set.restart != u32::MAX { let e = (t + m.set.phase) / set.restart; if e != epoch { epoch = e; m.restart() } }
                    if k == b'A' { m.answer(t, d, x, y); continue }
                    if m.sent(t, d, x, y, b).is_some() { *hits.entry(d).or_default() += 1; *who.entry(d).or_default() += 1 }
                    if m.armed(t, d) { armed.insert((d, t / D)); }
                }
                al += hits.values().sum::<u64>(); dd += armed.len() as u64;
                for (d, h) in hits { worst = worst.max(h as f64 / armed.iter().filter(|x| x.0 == d).count() as f64) }
                let c = &m.n; n.full_names += c.full_names; n.full_devs += c.full_devs; n.full_fresh += c.full_fresh; n.ans_lost += c.ans_lost;
                n.most_names = n.most_names.max(c.most_names); n.most_fresh = n.most_fresh.max(c.most_fresh); n.named += c.named; n.unnamed += c.unnamed;
            }
            let p = phases as f64;
            println!("{arg}\n  starts tried {phases}; alerts {:.2}, device-days {:.0}, {:.4} per device-day, worst device {worst:.3}; bytes with a name {:.1}%; most names {}, most new places at once {}; full: names {}, devices {}, new places {}; answers pushed out {}; alerts by device {:x?}",
                al as f64 / p, dd as f64 / p, al as f64 / dd.max(1) as f64, 100.0 * n.named as f64 / (n.named + n.unnamed).max(1) as f64, n.most_names, n.most_fresh, n.full_names, n.full_devs, n.full_fresh, n.ans_lost, who);
        });
    });
}
