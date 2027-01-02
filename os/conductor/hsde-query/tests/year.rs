// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a question over a year costs, with a fixed memory: pages and the longest single step. The year is made up (`hsde-store/tests/world/year.rs`).
#[path = "../../hsde-store/tests/world/year.rs"]
mod made;
use hsde_query::*;
use hsde_store::ahead::Ahead;
use hsde_store::catalogue::{Catalogue, Names, Shelf};
use hsde_store::intake::Kind;
use hsde_store::log::{Log, Page, Store, PAGE};
use hsde_store::pack::BLOCK;
use hsde_store::seal::{Name, Seal, Sealed};
use hsde_store::segment::{Columns, Numbered, COLUMNS};
use made::*;
use std::time::{Duration, Instant};

const KEY: [u64; 2] = [3, 5];
const HOUR: u64 = 3_600_000;
/// The caller's memory: 4,096 groups or values, and a list of 100.
struct Mem {
    bytes: Vec<u8>,
    block: Box<Columns>,
    table: Vec<Group>,
    values: Vec<Value>,
    best: Vec<Group>,
    list: Vec<Option<Numbered>>,
    pairs: Vec<Pair>,
}
impl Mem {
    fn new(bytes: usize) -> Mem {
        Mem { bytes: vec![0; bytes], block: Box::new([[0; BLOCK]; COLUMNS]), table: vec![Group::default(); 4_096], values: vec![Value::default(); 16_384], best: vec![Group::default(); 100], list: vec![None; 100], pairs: vec![Pair::default(); 4_096] }
    }
    fn size(&self) -> usize {
        self.bytes.len() + size_of::<Columns>() + size_of_val(&*self.table) + size_of_val(&*self.values) + size_of_val(&*self.best) + size_of_val(&*self.list) + size_of_val(&*self.pairs)
    }
}

/// To the end: the answer, and what it took. `ahead`: pages of a chapter that are read at once.
fn run<const N: usize>(y: &mut Year<N>, ahead: usize, what: &str, run: Result<Run, Stop<Broken>>) -> Answer {
    let run = run.unwrap_or_else(|e| panic!("{what}: {e:?}"));
    y.d.under.n = made::Count::default();
    let mut room = vec![[0; PAGE]; ahead];
    let mut d = Sealed { under: Ahead::new(std::mem::take(&mut y.d.under), &mut room), keys: Opened(Marks(y.d.keys.0), 0) };
    let begin = Instant::now();
    let (answer, steps, longest) = to_the_end(run, &y.log, &y.c, &mut d);
    let (time, opened) = (begin.elapsed(), d.keys.1);
    y.d.under = d.under.under;
    let n = y.d.under.n;
    println!("  {what:<58} {:>9} events, {:>6} rows of {:>6}; {opened:>6} pages opened, cipher on a CM5 {:>4.2} s; {:>6} requests, {:>6} pages from the disk; {steps:>6} steps, {:>5.0} ms here, the longest {:>5.2}", answer.events, answer.rows, answer.groups, opened as f64 * 19.4e-6, n.asked, n.got, time.as_secs_f64() * 1e3, longest.as_secs_f64() * 1e3);
    // the first days have become a year old
    assert_eq!((answer.damaged, answer.lost), (0, 0));
    answer
}
/// Counts the pages that are opened.
struct Opened(Marks, u64);
impl Seal for Opened {
    type Error = ();
    fn seal(&mut self, name: &Name, page: &mut Page) -> Result<(), ()> {
        self.0.seal(name, page)
    }
    fn open(&mut self, name: &Name, page: &mut Page) -> Result<bool, ()> {
        self.1 += 1;
        self.0.open(name, page)
    }
}
fn to_the_end<D: Shelf<Error = Broken> + Store<Error = Broken>, const N: usize>(mut run: Run, log: &Log, c: &Catalogue<N>, d: &mut D) -> (Answer, u64, Duration) {
    let (mut steps, mut longest, mut b) = (0, Duration::ZERO, [0; PAGE]);
    loop {
        let t = Instant::now();
        steps += 1;
        let done = if run.older(c, d).unwrap() { run.step(log, d, &mut b).unwrap() } else { None };
        longest = longest.max(t.elapsed());
        if let Some(a) = done {
            return (a, steps, longest);
        }
    }
}
type Broken = <hsde_store::seal::Sealed<Disk, Marks> as hsde_store::catalogue::Shelf>::Error;

/// The figures of the design's section 5. By hand: `cargo test --release -p hsde-query --test year -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn what_questions_over_a_year_cost() {
    // the same questions, a page at a time and with what comes after it
    let said = std::thread::scope(|s| [0, 8, 16, 32].map(|ahead| big(s, move || ask::<2_048>(1, ahead))).map(|t| t.join().unwrap()));
    assert!(said.iter().all(|a| *a == said[0]));
}

fn ask<const N: usize>(tenants: u16, ahead: usize) -> Vec<Answer> {
    let mut said = vec![];
    let mut y = Year::<N>::new(tenants, 8_192, 16_384);
    y.days(0, DAYS, 33_900 * u64::from(tenants));
    let longest = y.c.rows().iter().map(|r| r.len as usize).max().unwrap();
    let mut m = Mem::new(longest);
    println!("\n{ahead} pages ahead; {tenants} homes, {} events, {} chapters, {} pages; {:.2} MB of memory for questions, {:.2} of it for the longest chapter", y.taken, y.c.rows().len(), y.c.pages(), m.size() as f64 / 1e6, longest as f64 / 1e6);
    let (now, right) = (y.now + 1, Right::new(TENANT, &Kind::ALL, &[0]));
    let all = Which { from: 0, to: now, kinds: &[Kind::Flow], tests: &[] };
    let count = |by: &[Field], order| { let mut b = [None; BY]; b.iter_mut().zip(by).for_each(|(b, f)| *b = Some(*f)); hsde_query::Count { by: b, sum: None, distinct: None, order } };
    let is = |field, v: u32| Test { field, low: v.into(), high: v.into(), not: false };
    macro_rules! source { () => { Source::new(&y.log, &y.c, &mut m.bytes, &mut m.block) } }
    // the runs borrow the log and the list only for their start
    let r = Run::count(source!(), right, &all, count(&[Field::Step(24 * HOUR)], Order::Key), &mut m.table, &mut [], KEY, u64::MAX);
    said.push(run(&mut y, ahead, "connections a day, a year", r));
    let r = Run::count(source!(), right, &all, count(&[Field::Device], Order::Count), &mut m.table, &mut [], KEY, u64::MAX);
    said.push(run(&mut y, ahead, "connections of each device, a year", r));
    let how = hsde_query::Count { distinct: Some(Field::Body(0)), ..count(&[Field::Device], Order::Distinct) };
    let which = Which { from: now - 30 * DAY_MS, ..all };
    let r = Run::count(source!(), right, &which, how, &mut m.table, &mut m.values, KEY, u64::MAX).and_then(|r| r.passes(2, Split::Values, u64::MAX));
    said.push(run(&mut y, ahead, "different places of each device, 30 days, 2 passes", r));
    let r = Run::count(source!(), right, &Which { from: now - 30 * DAY_MS, ..all }, count(&[Field::Body(0)], Order::Count), &mut m.table, &mut [], KEY, u64::MAX).and_then(|r| r.passes(6, Split::Groups(&mut m.best), u64::MAX));
    said.push(run(&mut y, ahead, "the 100 places with most connections, 30 days, 6 passes", r));
    let tests = [is(Field::Device, 7)];
    let which = Which { from: now - DAY_MS, tests: &tests, ..all };
    let r = Run::count(source!(), right, &which, count(&[Field::Step(HOUR)], Order::Key), &mut m.table, &mut [], KEY, u64::MAX);
    said.push(run(&mut y, ahead, "one device by the hour, the last day", r));
    // one address over the year: first its numbers, then the events
    let (mut names, mut of, mut best) = (Names::new(TENANT), std::collections::BTreeMap::<Vec<u8>, Vec<u32>>::new(), vec![]);
    y.d.under.n = made::Count::default();
    while !names.step(&y.c, &mut y.d, &mut m.bytes, |_, n| if n.bytes.len() == 4 { of.entry(n.bytes.to_vec()).or_default().push(n.number) }).unwrap() {}
    println!("  the names of the year: {} pages", y.d.under.n.got);
    for (what, few) in [("a place that few use", true), ("a place that a device always uses", false)] {
        let mut n = of.iter().filter(|(k, _)| (u32::from_be_bytes(k[..4].try_into().unwrap()) >= 1_000_000) == few).max_by_key(|(_, n)| (if few { 0 } else { n.len() }, n.len())).unwrap().1.clone();
        n.sort();
        n.dedup();
        best.clear();
        best.extend(n.iter().map(|n| (*n, 1)));
        let tables = [Table { field: Field::Body(0), rows: &best }];
        let tests = [is(Field::Joined(0), 1)];
        let which = Which { tests: &tests, ..all };
        let r = Run::count(source!().with(&tables), right, &which, count(&[Field::Device], Order::Last), &mut m.table, &mut [], KEY, u64::MAX);
        said.push(run(&mut y, ahead, &format!("who used it, a year: {what}, {} numbers", n.len()), r));
        let r = Run::events(source!().with(&tables), right, &which, &mut m.list, u64::MAX);
        said.push(run(&mut y, ahead, "  its newest 100 connections", r));
    }
    let first = [is(Field::Device, 7)];
    let side = Side { kinds: &[Kind::Name], tests: &first };
    let which = Which { from: now - 2 * DAY_MS, to: now, kinds: &[Kind::Flow], tests: &first };
    let r = Run::pairs(source!(), right, &side, &which, 60_000, &mut m.pairs, u64::MAX);
    said.push(run(&mut y, ahead, "a name, then a connection within a minute, one device, 2 days", r));
    said
}

/// The pages with nothing but names of places are not read, whatever lies there, and the answer is the same.
#[test]
fn names_stay_where_they_are() {
    std::thread::scope(|s| big(s, || {
        let mut y = Year::<64>::new(1, 1_024, 16_384);
        y.days(0, 20, 9_000);
        let mut m = Mem::new(y.c.rows().iter().map(|r| r.len as usize).max().unwrap());
        let plain = y.devices();
        // the pages of each chapter that have names alone
        let mut names = vec![];
        for row in y.c.rows() {
            let bytes = y.c.read(&mut y.d, row, &mut m.bytes).unwrap();
            // the table of parts says that the places are the last one, and how long they are
            let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            let last = 16 + 8 * (u32_at(8) as usize - 1);
            assert!(bytes[last] == 3 && u32_at(last + 4) > 0);
            let end = row.len - u64::from(u32_at(last + 4));
            names.extend((end.div_ceil(hsde_store::seal::DATA as u64)..row.pages()).map(|p| (row.thing, p)));
        }
        assert!(names.len() > 9 && y.c.rows().iter().any(|r| r.pages() > 20));
        let mut read = [0; 2];
        for lost in [false, true] {
            if lost {
                names.iter().for_each(|(thing, page)| drop(y.d.under.pages.remove(&(true, *thing, *page)).unwrap()));
            }
            // what was in the memory before does not matter
            m.bytes.fill(0xff);
            let how = hsde_query::Count { by: [Some(Field::Device), None, None], sum: None, distinct: None, order: Order::Key };
            let all = Which { from: 0, to: u64::MAX, kinds: &[Kind::Flow, Kind::Name], tests: &[] };
            let r = Run::count(Source::new(&y.log, &y.c, &mut m.bytes, &mut m.block), Right::new(TENANT, &Kind::ALL, &[0]), &all, how, &mut m.table, &mut [], KEY, u64::MAX);
            let a = run(&mut y, 0, "events of each device", r);
            assert_eq!(m.table[..a.rows].iter().map(|g| ((TENANT, g.key[0] as u32), g.count)).collect::<std::collections::BTreeMap<_, _>>(), plain);
            let log = y.log.pages().end - y.c.sealed();
            read[usize::from(lost)] = y.d.under.n.got;
            assert!(y.d.under.n.got < (y.c.pages() + log - names.len() as u64) * 9 / 10, "nor are the columns that nobody asked for");
        }
        assert_eq!(read[0], read[1]);
    }).join().unwrap());
}
