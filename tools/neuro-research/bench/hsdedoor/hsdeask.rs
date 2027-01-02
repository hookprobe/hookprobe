// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Does HSDE's question "the last of each" (`os/conductor/hsde-query`) give the evidence graph what a refill needs (ADR 0089 A6.3)?
//! Recorded events go through the real way in, log and question engine; every answer is compared with a plain map of the events that
//! were kept. The way in keeps at most a share of a lane for one device (`Intake::SHARE`); what it left out has to be counted right. The store is
//! memory. Then the refill's planner (`neuro_core::graphfill`) asks the same engine with a small table and has to find the same rows.
//! Addresses and names are 32-bit numbers from a table here, because the record has no room for them.
//!
//! Build: a crate with this file as `src/main.rs`, `hsde-store`, `hsde-query` and `neuro-core` (feature `graphtab`) as path dependencies.
//! Usage: ask <events dir of graph_budget3.py>
use hsde_query::*;
use hsde_store::{intake::*, log::*};
use neuro_core::graphfill as gf;
use std::{collections::{BTreeMap, HashMap}, time::Instant};

#[derive(Default)]
struct Mem(HashMap<u64, Box<Page>>);
impl Store for Mem {
    type Error = ();
    fn get(&mut self, k: u64, out: &mut Page) -> Result<Got, ()> { Ok(self.0.get(&k).map(|p| *out = **p).is_some().into()) }
    fn put(&mut self, k: u64, p: &Page) -> Result<(), ()> { self.0.insert(k, Box::new(*p)); Ok(()) }
    fn commit(&mut self) -> Result<(), ()> { Ok(()) }
}
/// `seen`: the writer saw it, otherwise it concluded it.
struct Ev { ts: u64, kind: Kind, dev: u32, x: u32, y: u32, seen: bool }
const WEEK: u64 = 7 * 86_400_000;

fn main() {
    let dir = std::env::args().nth(1).unwrap();
    let mut fs: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "bin")).collect();
    fs.sort();
    let (mut ids, mut ev) = (HashMap::<(bool, i64), u32>::new(), vec![]);
    for f in fs {
        for r in std::fs::read(f).unwrap().chunks_exact(32) {
            let g = |i: usize| i64::from_le_bytes(r[i * 8..i * 8 + 8].try_into().unwrap());
            let mut id = |name, v| { let n = ids.len() as u32 + 1; *ids.entry((name, v)).or_insert(n) };
            let (ts, k, a, b) = (g(0) as u64 * 1000, g(1), g(2), g(3));
            ev.push(match k & 255 {
                0 => Ev { ts, kind: Kind::Name, dev: a as u32, x: id(true, b), y: 0, seen: true },
                // the recording has joined names only. Those of every fourth address are taken as said, so that both are asked for
                1 => Ev { ts, kind: Kind::Name, dev: (k >> 8) as u32, x: id(true, a), y: id(false, b), seen: b % 4 == 0 },
                p => Ev { ts, kind: Kind::Flow, dev: a as u32, x: id(false, b), y: (p as u32 - 2) << 16 | (k >> 8) as u32, seen: true },
            });
        }
    }
    ev.sort_by_key(|e| e.ts);
    let (mut m, mut q, t0) = (Mem::default(), Box::new(Intake::<4096>::new()), ev[0].ts);
    let mut log = Log::open(&mut m, 1 << 20).unwrap();
    let w = [Writer::new(0, 1, true, &Kind::ALL), Writer::new(1, 1, false, &[Kind::Name])];
    let (mut seq, right) = ([0; 2], Right::new(1, &Kind::ALL, &[0, 1]));
    let how = Count { by: [Some(Field::Device), Some(Field::Body(0)), Some(Field::Body(1))], sum: None, distinct: None, order: Order::Last };
    let mut table = vec![Group::default(); 1 << 18];
    let (mut rows, mut ms, mut asked, mut plan) = (vec![], vec![], 0, vec![]);
    let mut next = t0 + 86_400_000;
    let (mut kept, mut above, mut left) = (Vec::<&Ev>::new(), HashMap::<(u32, u8), u64>::new(), vec![]);
    let mut kinds = [0; 5];
    for (n, e) in ev.iter().enumerate() {
        if e.ts >= next || n + 1 == ev.len() {
            log.save(&mut m, &mut q, e.ts).unwrap();
            let (from, to) = (next.saturating_sub(WEEK), next);
            let mut both = 0;
            for kind in [Kind::Flow, Kind::Name] {
                let at = Instant::now();
                let which = Which { from, to, kinds: &[kind], tests: &[] };
                let mut r = Run::count::<()>(&log, right, &which, how, &mut table, &mut [], [5, 6], u64::MAX).unwrap();
                let mut page = [0; PAGE];
                let a = loop { if let Some(a) = r.step(&log, &mut m, &mut page).unwrap() { break a } };
                ms.push((at.elapsed().as_secs_f64() * 1e3, log.pages().end));
                let mut plain = BTreeMap::<[u64; 3], (u64, u64, u64)>::new();
                for e in kept.iter().filter(|e| e.kind == kind && (from..to).contains(&e.ts)) {
                    let g = plain.entry([e.dev.into(), e.x.into(), e.y.into()]).or_insert((0, e.ts, 0));
                    *g = (g.0 + 1, g.1.min(e.ts), g.2.max(e.ts));
                }
                assert_eq!(a.rows, plain.len());
                for g in &table[..a.rows] { assert_eq!(plain[&g.key], (g.count, g.first, g.last)) }
                assert!(table[..a.rows].windows(2).all(|g| g[0].last >= g[1].last) && a.damaged == 0);
                left.push((a.lost, a.above));
                both += a.rows; asked += 1;
            }
            rows.push(both);
            // the planner, with a table of 4,096 places. HSDE's day ends before `next`, the planner's `to` is the last moment itself
            let limits = gf::Limits { devices: 64, places: ids.len() as u32, device_rows: 8192, questions: 4096 };
            let mut fill = gf::Refill::new(limits, gf::Clock { ms: next - 1, s: gf::START_S }, 0).unwrap();
            let (mut small, mut sent, at) = (vec![Group::default(); 4096], vec![], Instant::now());
            while let Some(p) = fill.question() {
                let test = |field, r: (u32, u32), less| Test { field, low: r.0 as u64 - less, high: r.1 as u64 - less, not: false };
                let (kind, seen) = match p.what { gf::What::Connected => (Kind::Flow, 1), gf::What::Joined => (Kind::Name, 0), _ => (Kind::Name, 1) };
                let tests = [test(Field::Device, p.device, 1), test(Field::Body(0), p.place, 0), test(Field::Body(1), p.second, 0), test(Field::Observed, (seen, seen), 0)];
                let which = Which { from: p.from, to: p.to + 1, kinds: &[kind], tests: &tests };
                let mut r = Run::count::<()>(&log, right, &which, how, &mut small, &mut [], [5, 6], u64::MAX).unwrap();
                let mut page = [0; PAGE];
                let a = loop { match r.step(&log, &mut m, &mut page) { Ok(Some(a)) => break Ok(a.rows), Ok(None) => (), Err(Stop::Groups) => break Err(gf::TooMany), Err(e) => panic!("{e:?}") } };
                let mut got = a.map(|n| small[..n].iter().map(|g| gf::Row { device: g.key[0] as u32 + 1, place: g.key[1] as u32, second: g.key[2] as u32, first: g.first, last: g.last }).collect::<Vec<_>>());
                fill.answer(got.as_deref_mut().map_err(|e| *e), |d| Some(d as u8), |p| Some(p.into()), |e| sent.push(e));
            }
            let rep = fill.report();
            // every record the graph has to get, as (kind, device, port, place, other): 1 asked, 3 TCP, 4 UDP, 5 said, 6 joined
            type Set = std::collections::BTreeSet<(u8, u32, u32, u32, u32)>;
            let want: Set = kept.iter().filter(|e| (from..to).contains(&e.ts)).map(|e| match (e.kind, e.y, e.seen) {
                (Kind::Flow, y, _) => (3 + (y >> 16) as u8, e.dev + 1, y & 0xFFFF, e.x, 0),
                (_, 0, _) => (1, e.dev + 1, 0, e.x, 0),
                (_, y, seen) => (if seen { 5 } else { 6 }, e.dev + 1, 0, e.x, y),
            }).collect();
            let n = |b: &[u8]| b.iter().rev().fold(0, |v, b| v << 8 | *b as u32);
            let got: Set = sent.iter().map(|e| (e[0], e[1].into(), n(&e[2..4]), n(&e[8..12]), n(&e[16..20]))).collect();
            assert!(got.is_subset(&want) && got.len() == rep.rows as usize);
            assert!(want.difference(&got).all(|e| e.0 == 3 || e.0 == 4), "only ports are left out");
            assert_eq!(got.len() == want.len(), rep.ports_cut == 0);
            for (i, k) in [1, 3, 4, 5, 6].into_iter().enumerate() { kinds[i] += got.iter().filter(|e| e.0 == k).count() }
            let (want, sent) = (want.len(), sent.len());
            assert_eq!((rep.wrong, rep.unknown, rep.given_up, rep.devices_cut), (0, 0, 0, 0));
            plan.push((rep.questions, rep.ports_cut, rep.rows, want, sent, at.elapsed().as_millis()));
            next += 86_400_000;
        }
        let from = usize::from(!e.seen);
        seq[from] += 1;
        let r = Event { kind: e.kind, schema: 1, clock: Clock::Network, start: 1, seq: seq[from], occurred: e.ts, device: e.dev, body: [e.x, e.y, 0, 0, 0, 0, 0, 0] };
        match q.take(&w[from], &r.write(), e.ts) {
            Taken::Kept => kept.push(e),
            Taken::Lost(Why::TooMany) => *above.entry((e.dev, e.kind as u8)).or_default() += 1,
            other => panic!("{other:?}"),
        }
        if q.due(e.ts) { log.save(&mut m, &mut q, e.ts).unwrap(); }
    }
    log.save(&mut m, &mut q, ev[ev.len() - 1].ts).unwrap();
    let of = |kind| above.iter().filter(|a| a.0.1 == kind as u8).map(|a| a.1).sum::<u64>();
    for kind in [Kind::Flow, Kind::Name] {
        let which = Which { from: 0, to: u64::MAX, kinds: &[kind], tests: &[] };
        let mut r = Run::count::<()>(&log, right, &which, how, &mut table, &mut [], [5, 6], u64::MAX).unwrap();
        let mut page = [0; PAGE];
        let a = loop { if let Some(a) = r.step(&log, &mut m, &mut page).unwrap() { break a } };
        assert_eq!(a.above, of(kind), "every event above the share is in the answer");
    }
    println!("left out, as one device had its share: {} of {}, by device and kind {above:?}; answers that say so {}", above.values().sum::<u64>(), ev.len(), left.iter().filter(|l| l.1 > 0).count());
    rows.sort();
    ms.sort_by(|a, b| a.0.total_cmp(&b.0));
    println!("{asked} questions, all equal to the plain map. events {}, places and names {}, pages {}", ev.len(), ids.len(), log.pages().end);
    println!("rows of one refill: median {}, most {}; a row is {} bytes", rows[rows.len() / 2], rows[rows.len() - 1], size_of::<Group>());
    println!("planner after each day (questions, places with ports left out, rows, rows there are, events, ms on this host): {plan:?}");
    println!("rows for the graph in all refills: asked, TCP, UDP, said, joined {kinds:?}");
    println!("slowest question {:.1} ms over {} pages", ms[ms.len() - 1].0, ms[ms.len() - 1].1);
}
