// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Every answer is compared with a plain counter that shares no code with the engine, on random events and random questions.
use hsde_query::*;
use hsde_store::intake::*;
use hsde_store::log::*;
use hsde_store::segment::Numbered;
use std::collections::BTreeMap;

#[derive(Default, Clone)]
struct Mem(BTreeMap<u64, Page>);
impl Store for Mem {
    type Error = ();
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, ()> {
        Ok(self.0.get(&key).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
        self.0.insert(key, *page);
        Ok(())
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

const KEY: [u64; 2] = [3, 4];
type Said = Result<(Answer, Vec<Group>), Stop<()>>;

fn run(mut r: Run, log: &Log, m: &mut Mem) -> Result<Answer, Stop<()>> {
    let mut b = [0; PAGE];
    loop {
        if let Some(a) = r.step(log, m, &mut b)? {
            assert_eq!(r.step(log, m, &mut b), Err(Stop::Ended));
            return Ok(a);
        }
    }
}
fn count(log: &Log, m: &mut Mem, right: Right, w: &Which, how: Count, places: usize) -> Said {
    count_in(log, m, right, w, how, places, 2_000, &[])
}
#[allow(clippy::too_many_arguments)]
fn count_in(log: &Log, m: &mut Mem, right: Right, w: &Which, how: Count, places: usize, held: usize, tables: &[Table]) -> Said {
    let mut v = vec![Value::default(); held];
    // rubbish from the question before
    let mut t = vec![Group { key: [1; BY], count: 9, ..Group::default() }; places];
    let a = Run::count(Source::from(log).with(tables), right, w, how, &mut t, &mut v[..if how.distinct.is_some() { held } else { 0 }], KEY, 10_000).and_then(|r| run(r, log, m));
    match a {
        Ok(a) => {
            assert!(t[a.rows..].iter().all(|g| *g == Group::default()));
            t.truncate(a.rows);
            Ok((a, t))
        }
        Err(e) => Err(e),
    }
}
/// `best`: the groups are split, and so many of them asked for. Without: the values.
#[allow(clippy::too_many_arguments)]
fn in_passes(log: &Log, m: &mut Mem, right: Right, w: &Which, how: Count, places: usize, held: usize, n: u32, best: Option<usize>, tables: &[Table]) -> Said {
    let mut v = vec![Value::default(); if how.distinct.is_some() { held } else { 0 }];
    let mut t = vec![Group { key: [1; BY], count: 9, ..Group::default() }; places];
    let mut l = vec![Group { key: [2; BY], count: u64::MAX, ..Group::default() }; best.unwrap_or(0)];
    let split = if best.is_some() { Split::Groups(&mut l) } else { Split::Values };
    let got = Run::count(Source::from(log).with(tables), right, w, how, &mut t, &mut v, KEY, 10_000).and_then(|r| r.passes(n, split, 1_000_000)).and_then(|r| run(r, log, m));
    let (mut rows, empty) = if best.is_some() { (l, t) } else { (t, vec![]) };
    assert!(rows[got.map_or(0, |a| a.rows)..].iter().chain(&empty).all(|g| *g == Group::default()), "nothing stays behind");
    let a = got?;
    rows.truncate(a.rows);
    Ok((a, rows))
}
fn events(log: &Log, m: &mut Mem, right: Right, w: &Which, places: usize) -> Result<(Answer, Vec<Saved>), Stop<()>> {
    events_in(log, m, right, w, places, &[])
}
fn events_in(log: &Log, m: &mut Mem, right: Right, w: &Which, places: usize, tables: &[Table]) -> Result<(Answer, Vec<Saved>), Stop<()>> {
    let rubbish = Numbered { number: u64::MAX, saved: Saved { event: event(Kind::Flow, 1, 1, 1, 1), source: 0, tenant: 1, observed: true, received: 1 } };
    let mut l = vec![Some(rubbish); places];
    let a = run(Run::events(Source::from(log).with(tables), right, w, &mut l, 10_000)?, log, m)?;
    assert!(l[a.rows..].iter().all(|e| e.is_none()));
    Ok((a, l.into_iter().flatten().map(|n| n.saved).collect()))
}

const ALL: Which = Which { from: 0, to: u64::MAX, kinds: &Kind::ALL, tests: &[] };
const BY_DEVICE: Count = Count { by: [Some(Field::Device), None, None], sum: None, distinct: None, order: Order::Key };

fn event(kind: Kind, start: u32, seq: u64, occurred: u64, device: u32) -> Event {
    Event { kind, schema: 1, clock: if occurred == 0 { Clock::Unknown } else { Clock::Network }, start, seq, occurred, device, body: [seq as u32; BODY] }
}
fn writer(source: u8, tenant: u16) -> Writer {
    Writer::new(source, tenant, true, &Kind::ALL)
}

/// A table for one field: some of its numbers, and some that no event has, each with one of three labels.
fn table(r: &mut Rng, field: Field) -> Table<'static> {
    let mut rows: Vec<(u32, u32)> = (0..7).chain([100, u32::MAX]).filter(|_| r.below(3) > 0).map(|n| (n, 0)).collect();
    // now and then more than are looked for one by one
    rows.extend((1_000..1_000 + if r.below(4) == 0 { 90 } else { 0 }).map(|n| (n, 0)));
    rows.sort();
    rows.iter_mut().for_each(|x| x.1 = 1 + r.below(3) as u32);
    Table { field, rows: rows.leak() }
}

/// The plain counter: every event in a list, every question a loop over all of it.
struct Plain(Vec<Saved>, Vec<Table<'static>>);
impl Plain {
    fn part(&self, f: Field, s: &Saved) -> u64 {
        let e = &s.event;
        match f {
            Field::Observed => if s.observed { 1 } else { 0 },
            Field::Kind => match e.kind {
                Kind::Detection => 1,
                Kind::Action => 2,
                Kind::SignIn => 3,
                Kind::Flow => 4,
                Kind::Name => 5,
                Kind::Question => 6,
            },
            Field::Device => e.device as u64,
            Field::Body(i) => e.body[i as usize] as u64,
            Field::Step(ms) => e.occurred / ms,
            Field::Joined(i) => {
                let x = self.1[i as usize];
                let of = self.part(x.field, s);
                x.rows.iter().find(|r| r.0 as u64 == of).map(|r| r.1 as u64).unwrap_or(0)
            }
        }
    }
    fn fits(&self, tenant: u16, w: &Which) -> (Vec<Saved>, u64) {
        let mut undated = 0;
        let mut found = vec![];
        for s in &self.0 {
            let e = &s.event;
            let mut ok = s.tenant == tenant && w.kinds.contains(&e.kind);
            for x in w.tests {
                let v = self.part(x.field, s);
                let inside = v >= x.low && v <= x.high;
                ok = ok && if x.not { !inside } else { inside };
            }
            if ok && e.clock == Clock::Unknown {
                undated += 1;
            } else if ok && e.occurred >= w.from && e.occurred < w.to {
                found.push(*s);
            }
        }
        (found, undated)
    }
    fn groups(&self, of: &[Saved], how: Count) -> Vec<Group> {
        let mut all: BTreeMap<[u64; BY], Vec<&Saved>> = BTreeMap::new();
        for e in of {
            let part = |i: usize| how.by[i].map(|f| self.part(f, e)).unwrap_or(0);
            all.entry([part(0), part(1), part(2)]).or_default().push(e);
        }
        let mut rows: Vec<Group> = all
            .into_iter()
            .map(|(key, e)| Group {
                key,
                count: e.len() as u64,
                sum: how.sum.map(|i| e.iter().map(|e| e.event.body[i as usize] as u64).sum()).unwrap_or(0),
                distinct: how.distinct.map(|f| e.iter().map(|e| self.part(f, e)).collect::<std::collections::BTreeSet<_>>().len() as u64).unwrap_or(0),
                first: e.iter().map(|e| e.event.occurred).min().unwrap(),
                last: e.iter().map(|e| e.event.occurred).max().unwrap(),
            })
            .collect();
        // stable: equal rows stay in the order of their keys
        match how.order {
            Order::Count => rows.sort_by_key(|g| std::cmp::Reverse(g.count)),
            Order::Sum => rows.sort_by_key(|g| std::cmp::Reverse(g.sum)),
            Order::Distinct => rows.sort_by_key(|g| std::cmp::Reverse(g.distinct)),
            Order::Last => rows.sort_by_key(|g| std::cmp::Reverse(g.last)),
            Order::Key => {}
        }
        rows
    }
}

fn filled(r: &mut Rng, ring: u64) -> (Log, Mem, Plain) {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, ring).unwrap();
    let mut i = Box::new(Intake::<256>::new());
    let mut seq = [0u64; 3];
    let mut now = 0;
    for _ in 0..2 + r.below(12) {
        for _ in 0..r.below(150) {
            now += r.below(5);
            let s = r.below(3) as usize;
            seq[s] += 1;
            let e = Event {
                // the second source concludes what it reports, and may bring no detection
                kind: Kind::ALL[if s == 1 { 1 + r.below(5) } else { r.below(6) } as usize],
                schema: 1,
                clock: [Clock::Unknown, Clock::Own, Clock::Network][r.below(10).min(2) as usize],
                start: 1,
                seq: seq[s],
                occurred: 1_000 + r.below(2_000),
                device: r.below(6) as u32,
                body: std::array::from_fn(|_| if r.below(9) == 0 { u32::MAX } else { r.below(4) as u32 }),
            };
            let e = Event { occurred: if e.clock == Clock::Unknown { 0 } else { e.occurred }, ..e };
            assert_eq!(i.take(&Writer::new(s as u8, [7, 7, 8][s], s != 1, &Kind::ALL), &e.write(), now), Taken::Kept);
        }
        log.save(&mut m, &mut i, now).unwrap();
    }
    // the log's own tests show that it holds what was saved; here it says what is still in the ring
    let mut b = [0; PAGE];
    let mut plain = vec![];
    for p in log.pages() {
        for (_, e) in log.read(&mut m, p, &mut b).unwrap() {
            if let Entry::Event(s) = e {
                plain.push(s);
            }
        }
    }
    if log.pages().start == 0 {
        assert_eq!(plain.len() as u64, seq.iter().sum::<u64>());
    }
    (log, m, Plain(plain, vec![]))
}

#[test]
fn every_answer_equals_the_plain_counter() {
    let mut r = Rng(11);
    let (mut asked, mut some, mut full, mut several) = (0, 0, 0, [0; 2]);
    for _ in 0..150 {
        let ring = [5u64, 8, 60][r.below(3) as usize];
        let (log, mut m, mut plain) = filled(&mut r, ring);
        for _ in 0..60 {
            let tenant = [7, 7, 7, 8, 8, 9][r.below(6) as usize];
            let one = r.below(2) == 0;
            let k: Vec<Kind> = if one { vec![Kind::ALL[r.below(6) as usize]] } else { Kind::ALL.into_iter().filter(|_| r.below(3) > 0).chain([Kind::Flow]).collect() };
            let single = k.iter().all(|x| *x == k[0]);
            let i = r.below(8) as u8;
            let tables = [table(&mut r, Field::Device), table(&mut r, if single { Field::Body(i) } else { Field::Device })];
            plain.1 = tables.to_vec();
            let field = |r: &mut Rng, step: bool| match r.below(if step { 6 } else { 5 }) {
                2 => Field::Joined(r.below(2) as u8),
                0 => Field::Device,
                1 if single => Field::Body(r.below(8) as u8),
                3 => Field::Observed,
                5 => Field::Step(1 + r.below(900)),
                _ => Field::Kind,
            };
            let tests: Vec<Test> = (0..r.below(5).saturating_sub(2))
                .map(|_| {
                    let low = r.below(4);
                    Test { field: field(&mut r, false), low, high: if r.below(4) == 0 { u64::MAX } else { low + r.below(3) }, not: r.below(3) == 0 }
                })
                .collect();
            let from = r.below(3_200);
            let w = Which { from, to: from + 1 + r.below(2_500), kinds: &k, tests: &tests };
            let sum = (single && r.below(2) == 0).then(|| r.below(8) as u8);
            let distinct = (r.below(2) == 0).then(|| field(&mut r, true));
            let mut orders = vec![Order::Count, Order::Key, Order::Last];
            orders.extend(sum.map(|_| Order::Sum));
            orders.extend(distinct.map(|_| Order::Distinct));
            let order = orders[r.below(orders.len() as u64) as usize];
            let by = [0, 1, 1].map(|i| (r.below(3) > i).then(|| field(&mut r, true)));
            let how = Count { by, sum, distinct, order };
            let right = Right::new(tenant, &Kind::ALL, &[0, 1]);

            let (want, undated) = plain.fits(tenant, &w);
            let rows = plain.groups(&want, how);
            let places = 1 + r.below(80) as usize;
            let held = 1 + r.below(400) as usize;
            let got = count_in(&log, &mut m, right, &w, how, places, held, &tables);
            asked += 1;
            if rows.len() > places - places / 8 || rows.iter().map(|g| g.distinct).sum::<u64>() as usize > held - held / 8 {
                assert_eq!(got, Err(Stop::Groups));
                full += 1;
            } else {
                let (a, got) = got.unwrap();
                assert_eq!(got, rows, "{w:?} {how:?}");
                assert_eq!((a.events, a.undated, a.upto), (want.len() as u64, undated, log.next()));
                assert_eq!(a.own_clock, want.iter().filter(|e| e.event.clock == Clock::Own).count() as u64);
                some += usize::from(!rows.is_empty());
            }
            // the same in as many passes as it takes
            let (places, held) = (places.max(8), 8 + held / 4);
            let (whole, _) = count_in(&log, &mut m, right, &w, how, 4_000, 4_000, &tables).unwrap();
            for split in [false, true] {
                let best = split.then(|| 1 + r.below(30) as usize);
                let room = |n: usize, of: usize| n > of - of / 8;
                // what no number of passes makes smaller
                let never = if split { rows.iter().any(|g| room(g.distinct as usize, held)) } else { how.distinct.is_none() || room(rows.len(), places) };
                if never {
                    continue;
                }
                let mut n = 1;
                let (a, got) = loop {
                    match in_passes(&log, &mut m, right, &w, how, places, held, n, best, &tables) {
                        Err(Stop::Groups) => n *= 2,
                        got => break got.unwrap(),
                    }
                    assert!(n < 4_096, "{} groups, {places} places, {held} values", rows.len());
                };
                assert_eq!(got, rows[..rows.len().min(best.unwrap_or(usize::MAX))], "{n} passes, {split}, {w:?} {how:?}");
                assert_eq!(a, Answer { rows: got.len(), ..whole });
                assert_eq!(a.groups, rows.len() as u64);
                several[usize::from(split)] += usize::from(n > 1);
            }
            let (a, list) = events_in(&log, &mut m, right, &w, places, &tables).unwrap();
            let newest: Vec<Saved> = want.iter().rev().take(places).copied().collect();
            assert_eq!(list, newest);
            assert_eq!((a.events, a.rows), (want.len() as u64, newest.len()));
        }
    }
    println!("{asked} questions, {some} with an answer that is not empty, {full} with too many groups; {several:?} in more than one pass");
    assert!(some > asked / 3 && full > 100 && several.iter().all(|n| *n > 50));
}

/// The answer to one tenant is the same whatever the other one does, as long as it fits the ring.
#[test]
fn nothing_of_another_tenant_shows() {
    let build = |other: u64| {
        let mut m = Mem::default();
        let mut log = Log::open(&mut m, 40).unwrap();
        let mut i = Intake::<64>::new();
        for n in 1..=40u64 {
            if n % 4 != 0 {
                i.take(&writer(0, 7), &event(Kind::Flow, 1, n, 1_000 + n, n as u32 % 5).write(), n);
            }
            if other > 0 {
                // it lies about its time, loses events, and brings what cannot be read
                i.take(&writer(1, 8), &event(Kind::Flow, 1, n * other, other * 1_000_000 + n, 1).write(), n);
                i.take(&writer(1, 8), &[255; RECORD], n);
            }
            if n % 10 == 0 {
                log.save(&mut m, &mut i, n).unwrap();
            }
        }
        let right = Right::new(7, &Kind::ALL, &[0]);
        [ALL, Which { from: 1_010, to: 1_030, ..ALL }].map(|w| {
            let (mut a, rows) = count(&log, &mut m, right, &w, BY_DEVICE, 64).unwrap();
            assert!(a.upto > 30);
            a.upto = 0;
            let (mut b, list) = events(&log, &mut m, right, &w, 64).unwrap();
            b.upto = 0;
            (a, rows, b, list)
        })
    };
    let alone = build(0);
    assert!(alone[0].0.lost + alone[0].0.lost_undated == 9 && alone[1].0.lost > 0 && alone[1].0.lost < 9, "{:?}", alone[1].0);
    assert_eq!(alone, build(1));
    assert_eq!(alone, build(3));
}

#[test]
fn what_is_not_a_question_or_not_allowed() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<128>::new();
    for n in 1..=120 {
        i.take(&writer(0, 7), &event(Kind::Flow, 1, n, 50, n as u32).write(), n);
    }
    log.save(&mut m, &mut i, 1).unwrap();
    let right = Right::new(7, &[Kind::Flow, Kind::Name], &[0]);
    let flow = Which { kinds: &[Kind::Flow], ..ALL };
    let mut ask = |w: &Which, how: Count| count(&log, &mut m, right, w, how, 200).map(|x| x.0.events);
    assert_eq!(ask(&flow, BY_DEVICE), Ok(120));
    assert_eq!(ask(&Which { kinds: &[Kind::Flow, Kind::Name], ..flow }, BY_DEVICE), Ok(120));
    assert_eq!(ask(&Which { kinds: &[Kind::Flow, Kind::SignIn], ..flow }, BY_DEVICE), Err(Stop::Right), "not answered with less");
    let t = |field, low, high| [Test { field, low, high, not: false }];
    let many = [t(Field::Device, 0, 1)[0]; TESTS + 1];
    let q = Err(Stop::Question);
    assert_eq!(ask(&Which { from: 5, to: 5, ..flow }, BY_DEVICE), q);
    assert_eq!(ask(&Which { kinds: &[], ..flow }, BY_DEVICE), q);
    assert_eq!(ask(&Which { tests: &many, ..flow }, BY_DEVICE), q);
    assert_eq!(ask(&Which { tests: &many[..TESTS], ..flow }, BY_DEVICE), Ok(1));
    assert_eq!(ask(&Which { tests: &t(Field::Device, 2, 1), ..flow }, BY_DEVICE), q);
    assert_eq!(ask(&Which { tests: &t(Field::Body(8), 0, 1), ..flow }, BY_DEVICE), q);
    assert_eq!(ask(&Which { tests: &t(Field::Step(60), 0, 1), ..flow }, BY_DEVICE), q);
    assert_eq!(ask(&Which { kinds: &[Kind::Flow, Kind::Name], tests: &t(Field::Body(1), 0, 1), ..flow }, BY_DEVICE), q, "it means another thing in each kind");
    let two = Which { kinds: &[Kind::Flow, Kind::Name], ..flow };
    for how in [Count { by: [None, None, Some(Field::Step(0))], ..BY_DEVICE }, Count { by: [None, None, Some(Field::Body(8))], ..BY_DEVICE }, Count { sum: Some(8), ..BY_DEVICE }, Count { order: Order::Sum, ..BY_DEVICE }, Count { order: Order::Distinct, ..BY_DEVICE }, Count { distinct: Some(Field::Step(0)), ..BY_DEVICE }, Count { distinct: Some(Field::Body(8)), ..BY_DEVICE }] {
        assert_eq!(ask(&flow, how), q, "{how:?}");
    }
    assert_eq!(ask(&two, Count { sum: Some(1), ..BY_DEVICE }), q);
    assert_eq!(ask(&two, Count { distinct: Some(Field::Body(1)), ..BY_DEVICE }), q);
    assert_eq!(count(&log, &mut m, right, &flow, BY_DEVICE, 0), q.map(|_: u64| unreachable!()));
    assert!(matches!(events(&log, &mut m, right, &flow, 0), Err(Stop::Question)));
    let mut table = [Group::default(); 200];
    assert!(matches!(Run::count::<()>(&log, right, &flow, BY_DEVICE, &mut table, &mut [Value::default(); 9], KEY, 9), Err(Stop::Question)), "memory for nothing");
    assert!(matches!(Run::count::<()>(&log, right, &flow, Count { distinct: Some(Field::Device), ..BY_DEVICE }, &mut table, &mut [], KEY, 9), Err(Stop::Question)));
    let side = Side { kinds: &[Kind::Flow], tests: &[] };
    let pair = |right, a: &Side, b: &Which, within, places: usize, pages| Run::pairs::<()>(&log, right, a, b, within, &mut vec![Pair::default(); places], pages).map(|_| ()).err();
    assert_eq!(pair(right, &side, &flow, 1, 1, 3), None);
    assert_eq!(pair(right, &side, &flow, 1, 1, 2), Some(Stop::Pages(3)));
    for (a, b, within, places) in [(&side, &flow, 0, 1), (&side, &flow, 1, 0), (&Side { kinds: &[], ..side }, &flow, 1, 1), (&side, &Which { kinds: &[], ..flow }, 1, 1), (&side, &Which { from: 50, to: 50, ..flow }, 9, 1), (&Side { tests: &many, ..side }, &flow, 1, 1)] {
        assert_eq!(pair(right, a, b, within, places, 3), Some(Stop::Question));
    }
    assert_eq!(pair(right, &Side { kinds: &[Kind::SignIn], ..side }, &flow, 1, 1, 3), Some(Stop::Right));
    assert_eq!(pair(right, &side, &Which { kinds: &[Kind::SignIn], ..flow }, 1, 1, 3), Some(Stop::Right));
    // three pages: known before anything is read
    let mut table = [Group::default(); 9];
    assert!(matches!(Run::count::<()>(&log, right, &flow, BY_DEVICE, &mut table, &mut [], KEY, 2), Err(Stop::Pages(3))));
    assert!(Run::count::<()>(&log, right, &flow, BY_DEVICE, &mut table, &mut [], KEY, 3).is_ok());
    // no part of an answer stays behind
    let mut b = [0; PAGE];
    let mut r = Run::count::<()>(&log, right, &flow, BY_DEVICE, &mut table, &mut [], KEY, 3).unwrap();
    assert_eq!(r.step(&log, &mut m, &mut b), Err(Stop::Groups));
    assert_eq!(r.step(&log, &mut m, &mut b), Err(Stop::Ended));
    assert_eq!(table, [Group::default(); 9]);
}

fn pairs(log: &Log, m: &mut Mem, right: Right, a: &Side, b: &Which, within: u64, places: usize) -> Result<(Answer, Vec<Pair>), Stop<()>> {
    pairs_in(log, m, right, a, b, within, places, &[])
}
#[allow(clippy::too_many_arguments)]
fn pairs_in(log: &Log, m: &mut Mem, right: Right, a: &Side, b: &Which, within: u64, places: usize, tables: &[Table]) -> Result<(Answer, Vec<Pair>), Stop<()>> {
    let p = Some(Point { at: 1, source: 1, start: 1, seq: 1 });
    let mut l = vec![Pair { device: 9, first: p, then: p }; places];
    let got = Run::pairs(Source::from(log).with(tables), right, a, b, within, &mut l, 10_000).and_then(|r| run(r, log, m));
    let rows = got.map_or(0, |a| a.rows);
    assert!(l[rows..].iter().all(|p| *p == Pair::default()), "nothing stays behind");
    l.truncate(rows);
    got.map(|a| (a, l))
}

#[test]
fn a_then_b_by_hand() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<64>::new();
    use Kind::{Detection as D, Flow as F, Name as A};
    // kind, time, device; stored in this order, which is not the order of the times
    let all = [(A, 1_000, 1), (F, 1_100, 1), (A, 1_050, 1), (F, 1_050, 1), (F, 1_010, 2), (A, 1_100, 2), (F, 1_151, 1), (A, 1_000, 3), (F, 1_101, 3), (A, 1_000, 0), (F, 1_001, 0), (F, 0, 1), (D, 1_001, 1)];
    for (n, (kind, at, device)) in (1..).zip(all) {
        i.take(&writer(0, 7), &event(kind, 1, n, at, device).write(), n);
    }
    log.save(&mut m, &mut i, 99).unwrap();
    let right = Right::new(7, &Kind::ALL, &[0]);
    let mut ask = |a: Kind, b: Kind, from, to, within| {
        let (a, l) = pairs(&log, &mut m, right, &Side { kinds: &[a], tests: &[] }, &Which { from, to, kinds: &[b], tests: &[] }, within, 20).unwrap();
        ((a.events, a.nameless, a.undated), l.iter().map(|p| (p.device, p.first.unwrap().seq, p.then.unwrap().seq)).collect::<Vec<_>>())
    };
    // 7 is 101 after 3, 9 is 101 after 8; 4 is at the same time as 3 and 50 after 1
    assert_eq!(ask(A, F, 0, 9_000, 100), ((5, 2, 1), vec![(1, 3, 2), (1, 1, 4)]));
    assert_eq!(ask(A, F, 0, 9_000, 101).1, [(1, 3, 7), (3, 8, 9), (1, 3, 2), (1, 1, 4)], "the newest first");
    assert_eq!(ask(A, F, 1_100, 1_101, 100), ((1, 1, 1), vec![(1, 3, 2)]), "the first half may lie before the time asked for");
    assert_eq!(ask(A, F, 1_101, 1_200, 100).1, []);
    assert_eq!(ask(F, F, 0, 9_000, 60).1, [(1, 2, 7), (1, 4, 2)], "never with itself");
    // a list that is too short gives nothing: 13 events, one without a time, two without a device, one of another kind
    let mut short = |n| pairs(&log, &mut m, right, &Side { kinds: &[A], tests: &[] }, &Which { kinds: &[F], ..ALL }, 1, n).map(|x| x.1.len());
    assert_eq!((short(9), short(8)), (Ok(0), Err(Stop::Groups)));
}

/// What the first half misses counts for the pairs too.
#[test]
fn what_may_be_missing_in_pairs() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<16>::new();
    let mut n = 0;
    for (kind, device, times, now) in [(Kind::Flow, 1, 1, 0), (Kind::Name, 5, 6, 100), (Kind::Flow, 6, 7, 300), (Kind::SignIn, 5, 14, 300)] {
        for _ in 0..times {
            n += 1;
            i.take(&writer(0, 7), &event(kind, 1, n, 1_000 + now, device).write(), now);
        }
        log.save(&mut m, &mut i, now).unwrap();
    }
    let right = Right::new(7, &Kind::ALL, &[]);
    let mut above = |a: &[Kind], b: &[Kind], from, within| pairs(&log, &mut m, right, &Side { kinds: a, tests: &[] }, &Which { from, to: 9_000, kinds: b, tests: &[] }, within, 90).unwrap().0.above;
    assert_eq!(above(&[Kind::Name], &[Kind::Flow], 1_200, 100), 2 + 3);
    assert_eq!(above(&[Kind::Name], &[Kind::Flow], 1_200, 99), 3);
    assert_eq!(above(&[Kind::Flow], &[Kind::Name], 1_000, 1), 2 + 3);
    assert_eq!(above(&[Kind::Name], &[Kind::Action], 1_200, 100), 2);
}

/// Every pair is compared with a search through all events for each second half.
#[test]
fn every_pair_equals_the_plain_search() {
    let mut r = Rng(5);
    let (mut found, mut full) = (0, 0);
    for _ in 0..150 {
        let (log, mut m, mut plain) = filled(&mut r, 60);
        for _ in 0..12 {
            let tenant = 7 + r.below(2) as u16;
            let mut kind = || [Kind::ALL[r.below(6) as usize]];
            let (ka, kb) = (kind(), kind());
            let i = r.below(8) as u8;
            let tables = [table(&mut r, Field::Device), table(&mut r, Field::Body(i))];
            plain.1 = tables.to_vec();
            let mut test = || {
                let low = r.below(4);
                [Test { field: [Field::Body(r.below(8) as u8), Field::Device, Field::Observed, Field::Joined(0), Field::Joined(1)][r.below(5) as usize], low, high: low + r.below(3), not: r.below(3) == 0 }]
            };
            let (ta, tb) = (test(), test());
            let (na, nb) = (r.below(2) as usize, r.below(2) as usize);
            let (from, within) = (r.below(3_200), 1 + r.below(400));
            let a = Side { kinds: &ka, tests: &ta[..na] };
            let b = Which { from, to: from + 1 + r.below(2_500), kinds: &kb, tests: &tb[..nb] };
            let (firsts, _) = plain.fits(tenant, &Which { from: from.saturating_sub(within), to: b.to, kinds: &ka, tests: a.tests });
            let (thens, _) = plain.fits(tenant, &b);
            let named = |l: &[Saved]| l.iter().filter(|s| s.event.device != 0).count();
            let point = |s: &Saved| Point { at: s.event.occurred, source: s.source, start: s.event.start, seq: s.event.seq };
            let mut want: Vec<(u32, Point, Point)> = vec![];
            for t in thens.iter().filter(|s| s.event.device != 0) {
                let mut best: Option<Point> = None;
                for f in &firsts {
                    let p = point(f);
                    if f.event.device == t.event.device && p.at < t.event.occurred && t.event.occurred - p.at <= within && best.is_none_or(|b| p > b) {
                        best = Some(p);
                    }
                }
                want.extend(best.map(|b| (t.event.device, b, point(t))));
            }
            want.sort_by_key(|w| std::cmp::Reverse((w.2, w.0)));
            let places = 1 + r.below(250) as usize;
            let got = pairs_in(&log, &mut m, Right::new(tenant, &Kind::ALL, &[0, 1, 2]), &a, &b, within, places, &tables);
            if named(&firsts) + named(&thens) > places {
                assert_eq!(got, Err(Stop::Groups));
                full += 1;
                continue;
            }
            let (answer, got) = got.unwrap();
            assert_eq!(got.iter().map(|p| (p.device, p.first.unwrap(), p.then.unwrap())).collect::<Vec<_>>(), want);
            assert_eq!((answer.events, answer.rows), (named(&thens) as u64, want.len()));
            // each event once, also where it is both halves
            let mut own: Vec<Point> = firsts.iter().chain(&thens).filter(|s| s.event.clock == Clock::Own).map(point).collect();
            own.sort();
            own.dedup();
            assert_eq!(answer.own_clock, own.len() as u64);
            found += want.len();
        }
    }
    println!("{found} pairs, {full} with too many events");
    assert!(found > 3_000 && full > 100);
}

/// The memory for values is used again without cleaning it.
#[test]
fn values_from_the_question_before_do_not_count() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<64>::new();
    for n in 1..=20 {
        i.take(&writer(0, 7), &event(Kind::Flow, 1, n, 50, n as u32 % 5).write(), n);
    }
    log.save(&mut m, &mut i, 1).unwrap();
    let (mut table, mut values) = ([Group::default(); 9], [Value::default(); 24]);
    let how = Count { distinct: Some(Field::Body(0)), order: Order::Distinct, ..BY_DEVICE };
    for _ in 0..2 {
        let flow = Which { kinds: &[Kind::Flow], ..ALL };
        let a = run(Run::count::<()>(&log, Right::new(7, &Kind::ALL, &[]), &flow, how, &mut table, &mut values, KEY, 9).unwrap(), &log, &mut m).unwrap();
        assert_eq!(table[..a.rows].iter().map(|g| (g.key[0], g.distinct)).collect::<Vec<_>>(), [(0, 4), (1, 4), (2, 4), (3, 4), (4, 4)]);
    }
}

fn all_entries(log: &Log, m: &mut Mem) -> usize {
    let mut b = [0; PAGE];
    log.pages().map(|p| log.read(m, p, &mut b).unwrap().count()).sum()
}

#[test]
fn saves_go_on_while_a_question_runs() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 5).unwrap();
    let mut i = Intake::<64>::new();
    let mut n = 0;
    let mut more = |log: &mut Log, m: &mut Mem, k: u64| {
        for _ in 0..k {
            n += 1;
            i.take(&writer(0, 7), &event(Kind::Flow, 1, n, 50 + n, n as u32 % 4).write(), n);
        }
        log.save(m, &mut i, n).unwrap();
    };
    more(&mut log, &mut m, 60);
    let (right, mut b) = (Right::new(7, &Kind::ALL, &[0]), [0; PAGE]);
    let (mut l, mut l2) = ([None; 100], [None; 100]);
    let mut r = Run::events::<()>(&log, right, &ALL, &mut l, 9).unwrap();
    assert_eq!(r.step(&log, &mut m, &mut b), Ok(None));
    more(&mut log, &mut m, 60);
    let a = r.step(&log, &mut m, &mut b).unwrap().unwrap();
    assert!(all_entries(&log, &mut m) > 100);
    assert_eq!((a.events, a.rows, a.upto), (60, 60, 62), "the moment of the start");
    assert_eq!(l[0].unwrap().saved.event.seq, 60);
    // five pages are full after this; the first goes while it is still to be read
    let mut r = Run::events::<()>(&log, right, &ALL, &mut l2, 9).unwrap();
    for _ in 0..3 {
        more(&mut log, &mut m, 60);
    }
    assert_eq!(r.step(&log, &mut m, &mut b), Err(Stop::Overtaken));
}

#[test]
fn an_answer_says_what_may_be_missing() {
    let mut m = Mem::default();
    let right = Right::new(7, &Kind::ALL, &[0]);
    let mut b = [0; PAGE];
    // three starts, an hour apart: events at 1000 + 10 n, received at 10 n
    for start in 1..=3u32 {
        let mut log = Log::open(&mut m, 4).unwrap();
        let mut i = Intake::<64>::new();
        let t0 = u64::from(start) * 1_000_000;
        // number 5 never comes; it is noticed at 60. Number 9 has no time
        for n in [1u64, 2, 3, 4, 6, 7, 8, 9] {
            i.take(&writer(0, 7), &event(Kind::Name, start, n, if n == 9 { 0 } else { t0 + 10 * n }, 1).write(), 10 * n);
            log.save(&mut m, &mut i, 10 * n).unwrap();
        }
    }
    let log = Log::open(&mut m, 4).unwrap();
    let mut ask = |from, to| count(&log, &mut m, right, &Which { from, to, ..ALL }, BY_DEVICE, 9).unwrap().0;
    let a = ask(0, u64::MAX);
    assert_eq!((a.events, a.undated, a.lost, a.lost_undated, a.restarts, a.damaged, a.older_gone), (21, 3, 3, 0, 2, 0, false));
    // the loss was noticed at 60, and lies there and nowhere else
    assert_eq!((ask(2_000_060, 2_000_061).lost, ask(2_000_061, 2_900_000).lost, ask(2_000_000, 2_000_060).lost), (1, 0, 0));
    // the restart lies somewhere between the last event before and the first after
    assert_eq!([ask(1_000_010, 1_000_080), ask(1_000_010, 1_000_081), ask(1_500_000, 1_500_001), ask(2_000_010, 2_000_011), ask(2_000_011, 2_000_080)].map(|a| a.restarts), [0, 1, 1, 1, 0]);
    // the clock of a device is not everybody's
    assert_eq!(a.own_clock, 0);

    // one page cannot be read: the rest is answered, and it is said
    let good = m.clone();
    m.0.get_mut(&2).unwrap()[32 + ENTRY] ^= 255;
    let (d, rows) = count(&log, &mut m, right, &ALL, BY_DEVICE, 9).unwrap();
    assert_eq!((d.damaged, d.events, rows[0].count), (1, 14, 14));
    m = good;

    // the ring turns: the first start is gone
    let mut log = Log::open(&mut m, 4).unwrap();
    let mut i = Intake::<64>::new();
    for n in 1..=60u64 {
        i.take(&writer(0, 7), &event(Kind::Name, 4, n, 4_000_000 + n, n as u32 % 4).write(), n);
    }
    log.save(&mut m, &mut i, 60).unwrap();
    assert_eq!(log.pages(), 1..5);
    let mut ask = |from| count(&log, &mut m, right, &Which { from, ..ALL }, BY_DEVICE, 9).unwrap().0;
    assert_eq!([ask(0), ask(2_000_009), ask(2_000_010), ask(3_000_000)].map(|a| a.older_gone), [true, true, false, false]);
    // for a tenant without a single event nobody can say when it begins
    let nobody = count(&log, &mut m, Right::new(9, &Kind::ALL, &[]), &ALL, BY_DEVICE, 9).unwrap().0;
    assert!(nobody.older_gone && nobody.events == 0 && nobody.lost + nobody.lost_undated == 0);

    // an empty log is answered too
    let mut empty = Mem::default();
    let log = Log::open(&mut empty, 4).unwrap();
    let mut r = Run::events::<()>(&log, right, &ALL, &mut [None; 1], 0).map(|mut r| r.step(&log, &mut empty, &mut b)).unwrap();
    assert_eq!(r.as_mut().unwrap().unwrap(), Answer { upto: 1, ..Answer::default() });
}

/// A loss before the first event of a start, and a loss of a source that is not the caller's.
#[test]
fn a_loss_without_a_place_in_time() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 4).unwrap();
    let mut i = Intake::<64>::new();
    i.take(&writer(0, 7), &event(Kind::Name, 1, 4, 5_000, 1).write(), 10);
    i.take(&writer(7, 7), &event(Kind::Name, 1, 3, 5_000, 1).write(), 10);
    log.save(&mut m, &mut i, 10).unwrap();
    let ask = |m: &mut Mem, s: &[u8]| {
        let a = count(&log, m, Right::new(7, &Kind::ALL, s), &Which { from: 1, to: 2, ..ALL }, BY_DEVICE, 9).unwrap().0;
        (a.lost, a.lost_undated)
    };
    assert_eq!([ask(&mut m, &[]), ask(&mut m, &[0]), ask(&mut m, &[7]), ask(&mut m, &[0, 7, 200])], [(0, 0), (0, 3), (0, 2), (0, 5)]);
}

/// A loss is placed by the tenant's latest event before it, in the same start and with nothing unreadable between.
#[test]
fn a_loss_is_placed_by_what_is_known_there() {
    let mut m = Mem::default();
    let right = Right::new(7, &Kind::ALL, &[0]);
    let at = |log: &Log, m: &mut Mem, from, to| {
        let a = count(log, m, right, &Which { from, to, ..ALL }, BY_DEVICE, 9).unwrap().0;
        (a.lost, a.lost_undated, a.restarts)
    };
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<64>::new();
    let put = |log: &mut Log, m: &mut Mem, i: &mut Intake<64>, start, seq, occurred, now| {
        i.take(&writer(0, 7), &event(Kind::Name, start, seq, occurred, 1).write(), now);
        log.save(m, i, now).unwrap();
    };
    // the clock is set right by a jump of a million; the loss comes after it
    put(&mut log, &mut m, &mut i, 1, 1, 1_000, 10);
    put(&mut log, &mut m, &mut i, 1, 2, 1_000_020, 20);
    put(&mut log, &mut m, &mut i, 1, 4, 1_000_030, 30);
    assert_eq!((at(&log, &mut m, 1_000, 2_000), at(&log, &mut m, 1_000_030, 1_000_031)), ((0, 0, 0), (1, 0, 0)));

    // a new start counts from its own zero: its first loss has no place, though an event stood before the restart
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<64>::new();
    put(&mut log, &mut m, &mut i, 2, 3, 2_000_000, 30);
    assert_eq!(at(&log, &mut m, 1_000_030, 1_000_031), (1, 2, 1));

    // a start without an event of the tenant: it may lie at any time after the last one
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<64>::new();
    i.take(&writer(1, 8), &event(Kind::Name, 3, 1, 9, 1).write(), 1);
    log.save(&mut m, &mut i, 1).unwrap();
    assert_eq!((at(&log, &mut m, 9_000_000, 9_000_001).2, at(&log, &mut m, 1, 2_000_000).2), (1, 1));

    // an unreadable page may hide a start
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Box::new(Intake::<128>::new());
    for n in 1..PER_PAGE as u64 * 2 {
        i.take(&writer(0, 7), &event(Kind::Name, 1, n, 1_000 + n, n as u32 % 4).write(), n);
    }
    log.save(&mut m, &mut i, 200).unwrap();
    i.take(&writer(0, 7), &event(Kind::Name, 1, 200, 1_200, 1).write(), 200);
    log.save(&mut m, &mut i, 200).unwrap();
    assert_eq!((log.pages(), at(&log, &mut m, 1_200, 1_201)), (0..3, (100, 0, 0)));
    m.0.get_mut(&2).unwrap()[32] ^= 255;
    assert_eq!(at(&log, &mut m, 1_200, 1_201), (0, 100, 0));
}

/// What a device brought above its share is told where the question is about this device, this kind and this time.
#[test]
fn an_answer_says_what_a_device_brought_above_its_share() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<16>::new();
    let mut n = 0;
    let mut put = |log: &mut Log, m: &mut Mem, tenant, kind, device, times, now| {
        for _ in 0..times {
            n += 1;
            i.take(&writer(0, tenant), &event(kind, 1, n, 1_000 + now, device).write(), now);
        }
        log.save(m, &mut i, now).unwrap();
    };
    put(&mut log, &mut m, 7, Kind::Flow, 1, 1, 10);
    put(&mut log, &mut m, 7, Kind::Flow, 5, 10, 20); // 6 above
    put(&mut log, &mut m, 7, Kind::Name, 6, 6, 30); // 2 above
    put(&mut log, &mut m, 8, Kind::Flow, 5, 104, 40); // 100 of another tenant
    let right = |t| Right::new(t, &Kind::ALL, &[]);
    let mut ask = |t, w: &Which| count(&log, &mut m, right(t), w, BY_DEVICE, 9).unwrap().0.above;
    let test = |field, v, not| [Test { field, low: v, high: v, not }];
    assert_eq!((ask(7, &ALL), ask(8, &ALL), ask(9, &ALL)), (8, 100, 0));
    assert_eq!((ask(7, &Which { kinds: &[Kind::Name], ..ALL }), ask(7, &Which { kinds: &[Kind::SignIn], ..ALL })), (2, 0));
    assert_eq!(ask(7, &Which { tests: &test(Field::Device, 5, false), ..ALL }), 6);
    assert_eq!(ask(7, &Which { tests: &test(Field::Device, 5, true), ..ALL }), 2);
    assert_eq!(ask(7, &Which { kinds: &[Kind::Flow], tests: &test(Field::Body(0), 99, false), ..ALL }), 6, "nobody knows their other fields");
    let tables = [Table { field: Field::Device, rows: &[(5, 2), (6, 3)] }, Table { field: Field::Body(0), rows: &[] }];
    let mut joined = |field, v, not| {
        let w = Which { kinds: &[Kind::Flow], tests: &test(field, v, not), ..ALL };
        count_in(&log, &mut m, right(7), &w, BY_DEVICE, 9, 9, &tables).unwrap().0.above
    };
    assert_eq!([(2, false), (3, false), (2, true), (0, false)].map(|(v, not)| joined(Field::Joined(0), v, not)), [6, 0, 0, 0]);
    assert_eq!(joined(Field::Joined(1), 1, false), 6, "a table of another field: nobody knows");
    let mut ask = |t, w: &Which| count(&log, &mut m, right(t), w, BY_DEVICE, 9).unwrap().0.above;
    assert_eq!((ask(7, &Which { from: 1_020, to: 1_021, ..ALL }), ask(7, &Which { from: 1_021, to: 1_030, ..ALL })), (6, 0));
    assert_eq!(ask(8, &Which { from: 1, to: 2, ..ALL }), 100, "its time is not known: told, not left out");
}

/// The three questions of the evidence graph (ADR 0089, A6.3). In the body here: 0 is the place, 1 the port.
#[test]
fn what_the_evidence_graph_asks() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<64>::new();
    for (n, (device, place, port)) in [(1, 80, 443), (1, 80, 443), (2, 80, 443), (1, 80, 22), (1, 81, 443), (1, 80, 443)].into_iter().enumerate() {
        let n = n as u64 + 1;
        i.take(&writer(0, 7), &Event { body: [place, port, 0, 0, 0, 0, 0, 0], ..event(Kind::Flow, 1, n, 1_000 + n, device) }.write(), n);
    }
    log.save(&mut m, &mut i, 9).unwrap();
    let right = Right::new(7, &Kind::ALL, &[0]);
    let is = |field, v| Test { field, low: v, high: v, not: false };
    let flow = Which { kinds: &[Kind::Flow], ..ALL };
    let by = [Some(Field::Device), Some(Field::Body(0)), Some(Field::Body(1))];
    let (_, rows) = count(&log, &mut m, right, &flow, Count { by, sum: None, distinct: None, order: Order::Last }, 9).unwrap();
    assert_eq!(rows.iter().map(|g| (g.key, g.count, g.last)).collect::<Vec<_>>(), [([1, 80, 443], 3, 1_006), ([1, 81, 443], 1, 1_005), ([1, 80, 22], 1, 1_004), ([2, 80, 443], 1, 1_003)]);
    let tests = [is(Field::Device, 1), is(Field::Body(0), 80)];
    let (_, list) = events(&log, &mut m, right, &Which { tests: &tests, ..flow }, 9).unwrap();
    assert_eq!(list.iter().map(|s| s.event.seq).collect::<Vec<_>>(), [6, 4, 2, 1]);
    let (_, rows) = count(&log, &mut m, right, &Which { tests: &tests[1..], ..flow }, BY_DEVICE, 9).unwrap();
    assert_eq!(rows.iter().map(|g| (g.key[0], g.first)).collect::<Vec<_>>(), [(1, 1_001), (2, 1_003)]);
}

/// Not a bar, a figure: 50,000 events on this computer.
#[test]
fn how_long_it_takes_here() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 1_100).unwrap();
    let mut i = Box::new(Intake::<512>::new());
    for n in 1..=50_000u64 {
        i.take(&writer(0, 7), &event(Kind::Flow, 1, n, 1_000 + n, (n * 7 % 1_000) as u32).write(), n);
        if n % 500 == 0 {
            log.save(&mut m, &mut i, n).unwrap();
        }
    }
    let right = Right::new(7, &Kind::ALL, &[0]);
    let mut best = std::time::Duration::MAX;
    for _ in 0..5 {
        let t = std::time::Instant::now();
        let (a, rows) = count(&log, &mut m, right, &ALL, Count { order: Order::Count, ..BY_DEVICE }, 1_200).unwrap();
        best = best.min(t.elapsed());
        assert_eq!((a.events, rows.len()), (50_000, 1_000));
    }
    println!("50,000 events in 1,000 groups: {best:?}, table {} bytes a group", size_of::<Group>());
}

/// 20,000 different values with memory for 1,024: refused in one pass, exact in more.
#[test]
fn more_values_than_the_memory_holds() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 2_000).unwrap();
    let mut i = Box::new(Intake::<256>::new());
    for n in 1..=40_000u64 {
        let mut e = event(Kind::Flow, 1, n, n, 1 + (n % 2) as u32);
        e.body[0] = (n / 2) as u32;
        assert_eq!(i.take(&writer(0, 7), &e.write(), n), Taken::Kept);
        if n % 50 == 0 {
            log.save(&mut m, &mut i, n).unwrap();
        }
    }
    let right = Right::new(7, &Kind::ALL, &[0]);
    let flow = Which { kinds: &[Kind::Flow], ..ALL };
    // how many places each of the two devices went to, how many devices went to a place
    let places = Count { distinct: Some(Field::Body(0)), order: Order::Distinct, ..BY_DEVICE };
    let devices = Count { by: [Some(Field::Body(0)), None, None], distinct: Some(Field::Device), order: Order::Distinct, sum: None };
    assert_eq!(in_passes(&log, &mut m, right, &flow, places, 8, 1_024, 8, None, &[]), Err(Stop::Groups));
    let (a, rows) = in_passes(&log, &mut m, right, &flow, places, 8, 1_024, 64, None, &[]).unwrap();
    assert_eq!((a.events, a.groups, rows.iter().map(|g| (g.count, g.distinct)).collect::<Vec<_>>()), (40_000, 2, vec![(20_000, 20_000); 2]));
    assert_eq!(in_passes(&log, &mut m, right, &flow, devices, 1_024, 2_048, 8, Some(3), &[]), Err(Stop::Groups));
    let (a, rows) = in_passes(&log, &mut m, right, &flow, devices, 1_024, 2_048, 32, Some(3), &[]).unwrap();
    // 0 and 20,000 have one device each
    assert_eq!((a.events, a.groups, a.rows), (40_000, 20_001, 3));
    assert_eq!(rows.iter().map(|g| (g.key[0], g.distinct)).collect::<Vec<_>>(), [(1, 2), (2, 2), (3, 2)]);
}

#[test]
fn passes_that_are_refused_or_overtaken() {
    let build = |ring| {
        let mut m = Mem::default();
        let mut log = Log::open(&mut m, ring).unwrap();
        let mut i = Box::new(Intake::<256>::new());
        for n in 1..=120 {
            i.take(&writer(0, 7), &event(Kind::Flow, 1, n, 50, n as u32).write(), n);
        }
        log.save(&mut m, &mut i, 1).unwrap();
        (log, m, i)
    };
    let (mut log, mut m, mut i) = build(4);
    let right = Right::new(7, &Kind::ALL, &[0]);
    let flow = Which { kinds: &[Kind::Flow], ..ALL };
    let how = Count { distinct: Some(Field::Device), ..BY_DEVICE };
    let (mut t, mut v) = (vec![Group::default(); 200], vec![Value::default(); 200]);
    let mut list = [Group::default(); 5];
    macro_rules! count {
        ($how:expr) => {
            Run::count::<()>(&log, right, &flow, $how, &mut t, &mut v[..if $how.distinct.is_some() { 200 } else { 0 }], KEY, 9).unwrap()
        };
    }
    assert_eq!(count!(how).passes::<()>(0, Split::Values, 99).err(), Some(Stop::Question));
    assert_eq!(count!(BY_DEVICE).passes::<()>(2, Split::Values, 99).err(), Some(Stop::Question), "no values to split");
    assert_eq!(count!(how).passes::<()>(2, Split::Groups(&mut []), 99).err(), Some(Stop::Question));
    assert_eq!(count!(how).passes::<()>(2, Split::Values, 99).unwrap().passes::<()>(2, Split::Values, 99).err(), Some(Stop::Question));
    let mut events = [None; 5];
    assert_eq!(Run::events::<()>(&log, right, &flow, &mut events, 9).unwrap().passes::<()>(2, Split::Values, 99).err(), Some(Stop::Question));
    // three pages, known before the start
    assert_eq!(count!(how).passes::<()>(5, Split::Values, 14).err(), Some(Stop::Pages(15)));
    assert_eq!(count!(how).passes::<()>(u32::MAX, Split::Values, 14).err(), Some(Stop::Pages(3 * u64::from(u32::MAX))));
    assert!(count!(how).passes::<()>(5, Split::Values, 15).is_ok());

    // a page that cannot be read any more in the second pass: the numbers would be of two different things
    let mut b = [0; PAGE];
    for groups in [false, true] {
        let mut worse = m.clone();
        list.fill(Group { count: 9, ..Group::default() });
        let mut r = count!(how).passes::<()>(2, if groups { Split::Groups(&mut list) } else { Split::Values }, 99).unwrap();
        for _ in 0..4 {
            assert_eq!(r.step(&log, &mut worse, &mut b), Ok(None));
        }
        worse.0.get_mut(&2).unwrap()[20] ^= 1;
        assert_eq!([r.step(&log, &mut worse, &mut b), r.step(&log, &mut worse, &mut b)], [Ok(None), Err(Stop::Overtaken)]);
        assert_eq!(r.step(&log, &mut worse, &mut b), Err(Stop::Ended));
        drop(r);
        assert!(t.iter().chain(&list[..if groups { 5 } else { 0 }]).all(|g| *g == Group::default()));
    }

    // what is saved meanwhile is in no pass
    let mut r = count!(how).passes::<()>(3, Split::Values, 99).unwrap();
    let mut end = None;
    for n in 121..=129 {
        i.take(&writer(0, 7), &event(Kind::Flow, 1, n, 50, n as u32).write(), n);
        if n == 121 {
            log.save(&mut m, &mut i, 2).unwrap();
        }
        end = r.step(&log, &mut m, &mut b).unwrap();
    }
    assert_eq!(end.map(|a| (a.events, a.groups)), Some((120, 120)));
    // and when the first page goes before the second pass
    let mut r = count!(how).passes::<()>(2, Split::Values, 99).unwrap();
    let mut said = Ok(None);
    while said == Ok(None) {
        said = r.step(&log, &mut m, &mut b);
        for n in 0..60 {
            i.take(&writer(0, 7), &event(Kind::Flow, 1, 1_000 * log.next() + n, 50, 1).write(), n);
        }
        log.save(&mut m, &mut i, 3).unwrap();
    }
    assert_eq!((said, r.step(&log, &mut m, &mut b)), (Err(Stop::Overtaken), Err(Stop::Ended)));
}

#[test]
fn tables_that_are_refused_and_one_that_puts_a_place_together_again() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<64>::new();
    for n in 1..=40u64 {
        let mut e = event(Kind::Flow, 1, n, 1_000 + n, 1 + n as u32 % 3);
        // one place had the numbers 5, 17 and 30
        e.body[0] = [5, 6, 17, 30][n as usize % 4];
        i.take(&writer(0, 7), &e.write(), n);
    }
    log.save(&mut m, &mut i, 1).unwrap();
    let right = Right::new(7, &Kind::ALL, &[0]);
    let flow = Which { kinds: &[Kind::Flow], ..ALL };
    let by = Count { by: [Some(Field::Joined(0)), None, None], distinct: Some(Field::Device), ..BY_DEVICE };
    let mut ask = |w: &Which, how: Count, tables: &[Table]| count_in(&log, &mut m, right, w, how, 9, 9, tables).map(|x| x.1.iter().map(|g| (g.key[0], g.count, g.distinct)).collect::<Vec<_>>());
    let of = |rows| Table { field: Field::Body(0), rows };
    assert_eq!(ask(&flow, by, &[of(&[(5, 1), (17, 1), (30, 1)])]).unwrap(), [(0, 10, 3), (1, 30, 3)]);
    assert_eq!(ask(&flow, by, &[of(&[])]).unwrap(), [(0, 40, 3)]);
    let q = Err(Stop::Question);
    for bad in [of(&[(5, 1), (5, 2)]), of(&[(6, 1), (5, 1)]), of(&[(5, 1), (6, 0)]), Table { field: Field::Kind, rows: &[] }, Table { field: Field::Step(9), rows: &[] }, Table { field: Field::Joined(0), rows: &[] }, Table { field: Field::Body(8), rows: &[] }] {
        assert_eq!(ask(&flow, by, &[bad]), q, "{bad:?}");
    }
    assert_eq!(ask(&flow, by, &[]), q, "there is no such table");
    assert_eq!(ask(&flow, BY_DEVICE, &[of(&[(6, 1), (5, 1)])]), q, "also when nothing asks for it");
    assert_eq!(ask(&Which { kinds: &[Kind::Flow, Kind::Name], ..ALL }, by, &[of(&[])]), q, "it means another thing in each kind");
    assert_eq!(ask(&Which { kinds: &[Kind::Flow, Kind::Name], ..ALL }, by, &[Table { field: Field::Device, rows: &[(2, 7)] }]).unwrap(), [(0, 26, 2), (7, 14, 1)]);
}
