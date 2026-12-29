// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What one scanning device does to the events of the others at the way in of HSDE (`os/conductor/hsde-store`, `Intake`), and
//! how much it writes. Recorded events of a 20-day network, through the real `Intake`; the disk is a model: a save takes
//! 27 blocks and one page for each 50 events, 4 ms each. Results: docs/security/hsde-stream-audit-2026-12-29.md.
//!
//! Build: a crate of edition 2024 with this file as `src/main.rs` and `hsde-store = { path = ".../os/conductor/hsde-store" }`.
//! Usage: door <events dir of graph_budget3.py>
use hsde_store::intake::*;
use std::collections::HashMap;
const SCAN: u32 = 200;
// (ms, kind, device)
fn load(dir: &str) -> Vec<(u64, Kind, u32)> {
    let mut v = vec![];
    let mut fs: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "bin")).collect();
    fs.sort();
    for f in fs {
        for r in std::fs::read(f).unwrap().chunks_exact(32) {
            let g = |i: usize| i64::from_le_bytes(r[i * 8..i * 8 + 8].try_into().unwrap());
            let k = g(1);
            let (kind, dev) = match k & 255 { 0 => (Kind::Name, g(2)), 1 => (Kind::Name, k >> 8), _ => (Kind::Flow, g(2)) };
            v.push((g(0) as u64 * 1000, kind, dev as u32));
        }
    }
    v.sort_by_key(|e| e.0);
    // the recording has whole seconds: spread the events of one second evenly over it
    let mut i = 0;
    while i < v.len() {
        let j = v[i..].iter().take_while(|e| e.0 == v[i].0).count();
        for n in 0..j { v[i + n].0 += (n * 1000 / j) as u64 }
        i += j;
    }
    let t0 = v[0].0;
    v.iter_mut().for_each(|e| e.0 -= t0);
    v
}
#[derive(Default)]
struct Out { by: HashMap<u32, u64>, home: u64, home_lost: u64, scan: u64, scan_kept: u64, saves: u64, pages: u64 }
/// quota: the most places of one lane that one device may hold; 0 = none
fn run<const N: usize>(ev: impl Iterator<Item = (u64, Kind, u32)>, block_ms: u64, quota: usize) -> Out {
    let mut q: Box<Intake<N>> = unsafe { let mut b = Box::<Intake<N>>::new_uninit(); b.as_mut_ptr().write(Intake::new()); b.assume_init() };
    let (w, mut seq, mut o) = (Writer::new(0, 1, true, &Kind::ALL), 0u64, Out::default());
    let mut open: Option<(Cut, u64)> = None; // the save, and when it is done
    let mut held: HashMap<(u8, u32), (usize, usize)> = HashMap::new(); // in the open cut, after it
    let mut step = |q: &mut Intake<N>, held: &mut HashMap<(u8, u32), (usize, usize)>, now: u64, o: &mut Out| loop {
        if let Some((c, end)) = open {
            if now < end { return }
            assert!(q.saved(c, end)); open = None;
            held.values_mut().for_each(|h| h.0 = 0);
        }
        if !q.due(now) { return }
        let c = q.cut(now); let p = c.events.div_ceil(50) as u64;
        held.values_mut().for_each(|h| { h.0 += h.1; h.1 = 0 });
        o.saves += 1; o.pages += p;
        open = Some((c, now + (27 + p) * block_ms));
        if block_ms > 0 { return }
    };
    for (t, kind, dev) in ev {
        step(&mut q, &mut held, t, &mut o);
        seq += 1;
        let h = held.entry((kind as u8, dev)).or_default();
        let full = quota > 0 && h.0 + h.1 >= quota;
        let e = Event { kind, schema: 1, clock: Clock::Network, start: 1, seq, occurred: t + 1, device: dev, body: [0; 8] };
        let kept = !full && q.take(&w, &e.write(), t) == Taken::Kept;
        if kept { h.1 += 1 }
        if dev == SCAN { o.scan += 1; o.scan_kept += kept as u64 } else { o.home += 1; o.home_lost += !kept as u64; if !kept { *o.by.entry(dev).or_default() += 1 } }
    }
    o
}
fn with_scan(home: &[(u64, Kind, u32)], rate: u64) -> impl Iterator<Item = (u64, Kind, u32)> {
    let (a, n) = (home[0].0, 3600 * rate);
    let mut h = home.iter().copied().peekable();
    let mut i = 0;
    std::iter::from_fn(move || {
        let s = (i < n).then(|| a + i * 1000 / rate);
        match (h.peek(), s) { (Some(e), Some(s)) if e.0 <= s => h.next(), (None, None) => None, (_, Some(s)) => { i += 1; Some((s, Kind::Flow, SCAN)) } (Some(_), None) => h.next() }
    })
}
fn main() {
    let ev = load(&std::env::args().nth(1).unwrap());
    let d = |o: &Out| format!("home lost {}/{} = {:.2} %, scanner kept {}/{}, saves {}, pages {}", o.home_lost, o.home, 100. * o.home_lost as f64 / o.home as f64, o.scan_kept, o.scan, o.saves, o.pages);
    println!("as recorded, 4 ms a block, N=1024: {}", d(&run::<1024>(ev.iter().copied(), 4, 0)));
    for q in [64usize, 128, 256] { let o = run::<1024>(ev.iter().copied(), 4, q); println!("as recorded, device quota {q}: {}; lost by device {:?}", d(&o), o.by) }
    let mut m = HashMap::new(); // most events of one device and kind in a minute
    for e in &ev { *m.entry((e.2, e.1 as u8, e.0 / 60000)).or_insert(0u32) += 1 }
    let mut top: Vec<_> = m.into_iter().map(|(k, n)| (n, k)).collect(); top.sort(); top.reverse();
    println!("busiest device-minutes {:?}", &top[..6]);
    // every hour of day 16, each with one hour of scanning, a fresh door each time
    let hours: Vec<Vec<_>> = (0..24).step_by(4).map(|h| ev.iter().copied().filter(|e| e.0 / 3_600_000 == 15 * 24 + h).collect::<Vec<_>>()).filter(|v: &Vec<_>| !v.is_empty()).collect();
    println!("hours {} flows of the home {}", hours.len(), hours.iter().flatten().filter(|e| e.1 == Kind::Flow).count());
    std::thread::scope(|sc| {
        let mut js = vec![];
        for rate in [0u64, 100, 1000, 3000, 5000, 10000] { for quota in [0usize, 256] {
            let hours = &hours;
            js.push((rate, quota, sc.spawn(move || {
                let mut t = Out::default();
                for h in hours { let o = if rate == 0 { run::<1024>(h.iter().copied(), 4, quota) } else { run::<1024>(with_scan(h, rate), 4, quota) };
                    t.home += o.home; t.home_lost += o.home_lost; t.scan += o.scan; t.scan_kept += o.scan_kept; t.saves += o.saves; t.pages += o.pages }
                t })));
        } }
        for (r, q, j) in js { println!("scan {r}/s, device quota {q}: {}", d(&j.join().unwrap())) }
    });
}
