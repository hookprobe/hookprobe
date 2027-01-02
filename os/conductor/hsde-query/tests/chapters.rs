// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A log that let its old pages go, with chapters made of them, must answer every question exactly as a log that still has them
//! all: rows, losses, restarts, what was above a share, what cannot be read.
use hsde_query::*;
use hsde_store::ahead::*;
use hsde_store::catalogue::*;
use hsde_store::chapter::*;
use hsde_store::intake::*;
use hsde_store::log::*;
use hsde_store::seal::DATA;
use hsde_store::pack::BLOCK;
use hsde_store::segment::*;
use std::collections::{BTreeMap, BTreeSet};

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
impl SeveralKeys for Mem {
    fn several_keys(&mut self, first: u64, out: &mut [Page]) -> Result<usize, ()> {
        Ok((first..).zip(out).map_while(|(k, to)| self.0.get(&k).map(|p| *to = *p)).count())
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
/// Pages in the short log.
const RING: u64 = 5;
const WHOLE: u64 = 1_000;
const ALL: Which = Which { from: 0, to: u64::MAX, kinds: &Kind::ALL, tests: &[] };

fn memory() -> Box<Columns> {
    vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap()
}

/// The same events into a log that keeps all and one with `ring` pages: gaps, floods of a device, starts, two tenants.
fn both(r: &mut Rng, ring: u64) -> [(Log, Mem); 2] {
    let mut m = [Mem::default(), Mem::default()];
    let open = |m: &mut [Mem; 2]| [Log::open(&mut m[0], WHOLE).unwrap(), Log::open(&mut m[1], ring).unwrap()];
    let mut logs = open(&mut m);
    let mut i = [Intake::<64>::new(), Intake::<64>::new()];
    let (mut seq, mut start, mut now, mut base) = ([0u64; 3], 1, 0, 1_000);
    for _ in 0..8 + r.below(25) * (1 + r.below(3)) {
        if r.below(6) == 0 {
            logs = open(&mut m);
            i = [Intake::new(), Intake::new()];
            (seq, start, now, base) = ([0; 3], start + 1, 0, base + r.below(3_000));
        }
        let flood = r.below(5) == 0;
        for _ in 0..r.below(60) {
            now += r.below(9);
            let s = r.below(3) as usize;
            seq[s] += 1 + if r.below(12) == 0 { r.below(4) } else { 0 };
            let clock = [Clock::Unknown, Clock::Own, Clock::Network][r.below(12).min(2) as usize];
            let e = Event {
                kind: Kind::ALL[if flood { 1 } else { r.below(6) as usize }],
                schema: 1,
                clock,
                start,
                seq: seq[s],
                occurred: if clock == Clock::Unknown { 0 } else { base + now - r.below(now.min(40) + 1) },
                device: if flood { 1 } else { r.below(6) as u32 },
                body: std::array::from_fn(|f| if f == 7 { seq[s] as u32 } else { r.below(4) as u32 * 5 }),
            };
            for i in &mut i {
                i.take(&Writer::new(s as u8, [7, 7, 8][s], s != 1, &Kind::ALL), &e.write(), now);
            }
        }
        for ((log, m), i) in logs.iter_mut().zip(&mut m).zip(&mut i) {
            log.save(m, i, now).unwrap();
        }
    }
    let [a, b] = logs;
    let [x, y] = m;
    [(a, x), (b, y)]
}

#[derive(Default, Clone)]
struct Disk {
    things: BTreeMap<(u64, u64), Page>,
    reads: u64,
    /// Which pages they were.
    read: BTreeSet<(u64, u64)>,
    fails: bool,
    /// Pages that a question reads at once, and how often it asked the disk.
    ahead: usize,
    asked: u64,
}
impl Several for Disk {
    fn several(&mut self, thing: u64, first: u64, out: &mut [Page]) -> Result<usize, ()> {
        self.asked += 1;
        if self.fails {
            return Err(());
        }
        let whole = |(at, to): (u64, &mut Page)| self.things.get(&(thing, at)).map(|p| *to = *p);
        Ok((first..).zip(out).map_while(whole).count())
    }
}
impl Shelf for Disk {
    type Error = ();
    fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, ()> {
        self.reads += 1;
        self.asked += 1;
        self.read.insert((thing, page));
        if self.fails {
            return Err(());
        }
        Ok(self.things.get(&(thing, page)).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, thing: u64, page: u64, _: Option<u16>, from: &Page) -> Result<(), ()> {
        self.things.insert((thing, page), *from);
        Ok(())
    }
    fn remove(&mut self, thing: u64) -> Result<(), ()> {
        self.things.retain(|k, _| k.0 != thing);
        Ok(())
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, ()> {
        Ok(self.things.range((thing + 1, 0)..).next().map(|(k, _)| k.0))
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}
type Shelved = Catalogue<200>;
/// Chapters on a disk.
type Kept = (Box<Shelved>, Disk);

/// The bytes of a chapter, with segments of at most `most` events.
fn bytes(events: &[Numbered], notes: &[Note], most: usize) -> Vec<u8> {
    let mut parts = vec![];
    for k in Kind::ALL {
        let of: Vec<Numbered> = events.iter().filter(|e| e.saved.event.kind == k).copied().collect();
        for part in of.chunks(most) {
            let mut out = vec![0; room(part.len())];
            let used = write(part, &mut vec![0; part.len()], &mut out).unwrap();
            out.truncate(used);
            parts.push(out);
        }
    }
    let whole: Vec<&[u8]> = parts.iter().map(|b| &b[..]).collect();
    let mut out = vec![0; 200 + 200 * notes.len() + parts.iter().map(|b| b.len() + 8).sum::<usize>()];
    let used = write_body(&whole, notes, &mut out).unwrap();
    out.truncate(used);
    let body = Body::open(&out).unwrap();
    assert_eq!(body.notes().map(|n| n.unwrap()).collect::<Vec<_>>(), notes);
    assert_eq!(body.segments().map(|s| s.unwrap().events).sum::<usize>(), events.len());
    out
}
/// Seal the pages before `to` that are in no chapter, with segments of at most `most` events.
fn put_away((c, d): &mut Kept, log: &Log, m: &mut Mem, tenants: &[u16], to: u64, most: usize) {
    if to <= c.sealed() {
        return;
    }
    let (mut b, mut made) = ([0; PAGE], vec![]);
    for tenant in tenants {
        let before = c.rows().iter().rev().find(|r| r.tenant == *tenant).map(|r| (r.to, r.end));
        let mut s = Sealer::new(*tenant, &[0, 1, 99], c.sealed(), before);
        let (mut events, mut notes) = (vec![], vec![]);
        for _ in c.sealed()..to {
            s.page(log, m, &mut b, |e| events.push(e), |n| notes.push(n), |_| {}).unwrap();
        }
        let (loud, one) = (Loud::find(events.iter()), s.end());
        notes.extend(loud.notes());
        let (theirs, others): (Vec<Numbered>, Vec<Numbered>) = events.iter().partition(|e| loud.has(e));
        made.push((one, bytes(&others, &notes, most)));
        if loud.notes().count() > 0 {
            made.push((Chapter { loud: true, ..one }, bytes(&theirs, &[], most)));
        }
    }
    let new: Vec<(Chapter, &[u8])> = made.iter().map(|(c, b)| (*c, &b[..])).collect();
    // the clock shows the page
    c.add(d, Some(to), &new).unwrap();
}
/// Chapters of the pages up to each of `ends`.
fn seal(log: &Log, m: &mut Mem, tenant: u16, ends: &[u64], most: usize) -> Kept {
    let mut d = Disk::default();
    let mut kept = (Box::new(Shelved::open(&mut d, 100_000, Some(0)).unwrap()), d);
    ends.iter().for_each(|e| put_away(&mut kept, log, m, &[tenant], *e, most));
    kept
}
/// The bytes of each chapter.
fn bodies((c, d): &mut Kept) -> Vec<Vec<u8>> {
    c.rows().iter().map(|r| c.read(d, r, &mut vec![0; r.len as usize]).unwrap().to_vec()).collect()
}
fn copy(k: &Kept) -> Kept {
    let mut d = k.1.clone();
    (Box::new(Shelved::open(&mut d, 100_000, None).unwrap()), d)
}
/// The same chapters after companions went for want of room: all, or every other one. Another tenant has all of its own.
fn alone(kept: &mut Kept, all_go: bool) -> (Kept, usize) {
    let mut d = Disk::default();
    let mut c = Box::new(Shelved::open(&mut d, 100_000, Some(0)).unwrap());
    let (rows, all) = (kept.0.rows().to_vec(), bodies(kept));
    let mut went = 0;
    for (i, (r, b)) in rows.iter().zip(&all).enumerate().filter(|(_, (r, _))| !r.loud) {
        let one = Chapter { tenant: r.tenant, sources: r.sources, from: r.from, to: r.to, first: r.first, end: r.end, loud: false };
        let other = Chapter { tenant: 99, ..one };
        let mut new = vec![(other, &[][..]), (Chapter { loud: true, ..other }, &[]), (one, b)];
        if rows.get(i + 1).is_some_and(|n| n.loud) {
            if all_go || r.to % 2 == 0 {
                went += 1;
            } else {
                new.push((Chapter { loud: true, ..one }, &all[i + 1]));
            }
        }
        c.add(&mut d, None, &new).unwrap();
    }
    ((c, d), went)
}
/// Memory for the longest chapter, and not a byte more.
fn longest(k: &Kept) -> Vec<u8> {
    vec![0xee; k.0.rows().iter().map(|r| r.len as usize).max().unwrap_or(0)]
}

/// Everything that an answer has.
#[derive(Clone, Debug, PartialEq)]
enum Rows {
    Groups(Vec<Group>),
    Events(Vec<Option<Numbered>>),
    Pairs(Vec<Pair>),
}
type Said = Result<(Answer, Rows), Stop<()>>;

fn go(run: Result<Run, Stop<()>>, log: &Log, m: &mut Mem, kept: Option<&mut Kept>, steps: &mut u64) -> Result<Answer, Stop<()>> {
    let Some((c, d)) = kept else { return on(run, log, m, None::<(&Shelved, &mut Disk)>, steps) };
    if d.ahead == 0 {
        return on(run, log, m, Some((&**c, d)), steps);
    }
    let mut room = vec![[0xee; PAGE]; d.ahead];
    let mut newest = room.clone();
    let (mut ahead, mut log_ahead) = (Ahead::new(std::mem::take(d), &mut room), Ahead::new(Mem(std::mem::take(&mut m.0)), &mut newest));
    let a = on(run, log, &mut log_ahead, Some((&**c, &mut ahead)), steps);
    (*d, *m) = (ahead.under, log_ahead.under);
    a
}
fn on<S: Shelf<Error = ()>>(run: Result<Run, Stop<()>>, log: &Log, m: &mut impl Store<Error = ()>, mut kept: Option<(&Shelved, &mut S)>, steps: &mut u64) -> Result<Answer, Stop<()>> {
    let (mut run, mut b) = (run?, [0; PAGE]);
    if let Some((c, d)) = &mut kept {
        while !run.older(c, *d)? {
            *steps += 1;
        }
    }
    loop {
        *steps += 1;
        if let Some(a) = run.step(log, m, &mut b)? {
            return Ok(a);
        }
        // the next pass begins with the chapters
        if let Some((c, d)) = &mut kept {
            while !run.older(c, *d)? {}
        }
    }
}

/// [`Ask::how`] in several passes: the values split, or the groups, all of which fit into the list.
fn passes(q: &Ask, log: &Log, m: &mut Mem, kept: &mut Kept, n: u32, groups: bool) -> Said {
    let (mut c, mut bytes) = (memory(), longest(kept));
    let (mut table, mut values) = (vec![Group::default(); 400], vec![Value::default(); if q.how.distinct.is_some() { 4_000 } else { 0 }]);
    let mut list = vec![Group { count: 5, ..Group::default() }; 400];
    let split = if groups { Split::Groups(&mut list) } else { Split::Values };
    let source = Source::new(log, &kept.0, &mut bytes, &mut c).with(q.tables);
    let run = Run::count(source, q.right, &q.which, q.how, &mut table, &mut values, KEY, q.budget).and_then(|r| r.passes(n, split, 1_000_000));
    let a = go(run, log, m, Some(kept), &mut 0)?;
    Ok((a, Rows::Groups(if groups { list } else { table })))
}

#[derive(Clone, Copy)]
struct Ask<'a> {
    right: Right<'a>,
    which: Which<'a>,
    how: Count,
    side: Side<'a>,
    within: u64,
    places: usize,
    budget: u64,
    tables: &'a [Table<'a>],
}
/// The three questions, from the log or from chapters and the log. How many steps they took.
fn ask(q: &Ask, log: &Log, m: &mut Mem, mut kept: Option<&mut Kept>) -> ([Said; 3], u64) {
    let mut steps = 0;
    (std::array::from_fn(|run| one(run, q, log, m, kept.as_deref_mut(), &mut steps)), steps)
}
/// One of them: the counts, the list, or the pairs.
fn one(run: usize, q: &Ask, log: &Log, m: &mut Mem, kept: Option<&mut Kept>, steps: &mut u64) -> Said {
    let (mut c, mut bytes) = (memory(), kept.as_ref().map_or(vec![], |k| longest(k)));
    let from = match &kept {
        Some(k) => Source::new(log, &k.0, &mut bytes, &mut c),
        None => log.into(),
    }
    .with(q.tables);
    match run {
        0 => {
            let (mut table, mut values) = (vec![Group { count: 5, ..Group::default() }; 400], vec![Value::default(); if q.how.distinct.is_some() { 4_000 } else { 0 }]);
            let a = Run::count(from, q.right, &q.which, q.how, &mut table, &mut values, KEY, q.budget);
            go(a, log, m, kept, steps).map(|a| (a, Rows::Groups(table)))
        }
        1 => {
            let mut list = vec![None; q.places];
            let a = Run::events(from, q.right, &q.which, &mut list, q.budget);
            go(a, log, m, kept, steps).map(|a| (a, Rows::Events(list)))
        }
        _ => {
            let mut list = vec![Pair::default(); 4_000];
            let a = Run::pairs(from, q.right, &q.side, &q.which, q.within, &mut list, q.budget);
            go(a, log, m, kept, steps).map(|a| (a, Rows::Pairs(list)))
        }
    }
}

fn random<'a>(r: &mut Rng, tests: &'a mut Vec<Test>, kinds: &'a [Kind], tenant: u16) -> Ask<'a> {
    let one = kinds.len() == 1;
    // some of the numbers that events have, some that none has, and now and then more than are looked for one by one
    let mut table = |field| {
        let more = if r.below(4) == 0 { 90 } else { 0 };
        let rows = (0..17).chain([9_999]).chain(20_000..20_000 + more).filter(|n| *n > 999 || r.below(3) == 0).map(|n| (n, 1 + n % 3)).collect::<Vec<(u32, u32)>>();
        Table { field, rows: rows.leak() }
    };
    let tables = vec![table(Field::Device), table(if one { Field::Body(tenant as u8 % 6) } else { Field::Device })].leak();
    let field = |r: &mut Rng| match r.below(5) {
        4 => Field::Joined(r.below(2) as u8),
        0 | 1 => Field::Device,
        2 if one => Field::Body(r.below(8) as u8),
        3 => Field::Observed,
        _ => Field::Kind,
    };
    for _ in 0..r.below(3) {
        let field = field(r);
        let low = r.below(if matches!(field, Field::Joined(_)) { 4 } else { 18 });
        let high = [low, low + r.below(9), u64::MAX, 1 << 40][r.below(4) as usize];
        tests.push(Test { field, low: if r.below(20) == 0 { 1 << 33 } else { low }, high: high.max(1 << 34).min(if r.below(20) == 0 { u64::MAX } else { high.max(low) }), not: r.below(3) == 0 });
    }
    tests.retain(|t| t.low <= t.high);
    let how = Count { by: [Some(field(r)), Some(Field::Step(500)), None], sum: one.then_some(7), distinct: (r.below(2) == 0).then(|| field(r)), order: Order::Count };
    let from = r.below(6_000);
    let most = [50, 6_000][r.below(2) as usize];
    let long = r.below(most);
    let which = Which { from, to: from + 1 + long, kinds, tests };
    let sources: &[u8] = [&[0, 1][..], &[1], &[]][r.below(3) as usize];
    Ask { right: Right::new(tenant, &Kind::ALL, sources), which, how, side: Side { kinds: &Kind::ALL[1..3], tests: &[] }, within: 1 + r.below(500), places: 1 + r.below(90) as usize, budget: 100_000, tables }
}

/// A device that the owner has erased is out of every answer at once, although its events are still there: the answer is the one to the same
/// question with "not this device" in both halves, from the log and from chapters.
#[test]
fn an_erased_device_is_in_no_answer() {
    let mut r = Rng(77);
    let (mut asked, mut less, mut above, mut apart) = (0, 0, 0, 0);
    for round in 0..150 {
        let [(whole, mut all), (log, mut m)] = both(&mut r, RING);
        let (start, end) = (log.pages().start, log.pages().end);
        if start == 0 {
            continue;
        }
        let mut kept = seal(&whole, &mut all, 7, &[start + r.below(end - start)], [10, 200, MOST][r.below(3) as usize]);
        let (mut let_go, went) = alone(&mut kept, true);
        for _ in 0..30 {
            let gone: Vec<u32> = (0..1 + r.below(2)).map(|_| 1 + r.below(5) as u32).collect();
            let not: Vec<Test> = gone.iter().map(|d| Test { field: Field::Device, low: u64::from(*d), high: u64::from(*d), not: true }).collect();
            let kinds: Vec<Kind> = if r.below(2) == 0 { vec![Kind::ALL[r.below(6) as usize]] } else { Kind::ALL.into_iter().filter(|_| r.below(3) > 0).chain([Kind::Flow]).collect() };
            let mut tests = vec![];
            let q = random(&mut r, &mut tests, &kinds, 7);
            let more: Vec<Test> = q.which.tests.iter().chain(&not).copied().collect();
            let with = Ask { which: Which { tests: &more, ..q.which }, side: Side { tests: &not, ..q.side }, ..q };
            let hidden = Ask { right: q.right.without(&gone), ..q };
            let want = ask(&with, &whole, &mut all, None).0;
            assert_eq!(ask(&hidden, &whole, &mut all, None).0, want, "round {round} {:?} {:?}", q.which, q.how);
            assert_eq!(ask(&hidden, &log, &mut m, Some(&mut kept)).0, want, "round {round}, chapters {:?} {:?}", q.which, q.how);
            let (a, b) = (ask(&q, &whole, &mut all, None).0[0].as_ref().unwrap().0, want[0].as_ref().unwrap().0);
            (asked, less, above) = (asked + 3, less + u32::from(b.events < a.events), above + u32::from(b.above < a.above));
            // a loud device whose events went for want of room: the note that counts them does not tell of it either
            let want = ask(&with, &log, &mut m, Some(&mut let_go)).0;
            assert_eq!(ask(&hidden, &log, &mut m, Some(&mut let_go)).0, want, "round {round}, without companions {:?} {:?}", q.which, q.how);
            let all = ask(&q, &log, &mut m, Some(&mut let_go)).0[0].as_ref().unwrap().0;
            apart += u32::from(want[0].as_ref().unwrap().0.above < all.above && went > 0 && b.above == a.above);
        }
    }
    println!("{asked} questions; {less} times events were left out, {above} times a count of what was above a share");
    println!("{apart} times only the note of a companion that went");
    assert!(asked > 5_000 && less > 500 && above > 20 && apart > 20);
}

#[test]
fn chapters_answer_like_the_log_they_came_from() {
    let mut r = Rng(21);
    let (mut asked, mut some, mut told, mut steps) = (0, 0, [0u64; 7], [0, 0]);
    let (mut companions, mut above, mut requests) = (0, 0, [0, 0]);
    for round in 0..250 {
        let [(whole, mut all), (log, mut m)] = both(&mut r, RING);
        assert_eq!((whole.next(), whole.pages().end), (log.next(), log.pages().end), "the same pages");
        let (start, end) = (log.pages().start, log.pages().end);
        if start == 0 {
            continue;
        }
        // something of the old pages, and something of those still there, cannot be read
        for p in 0..end - 1 {
            if r.below(12) == 0 {
                all.0.get_mut(&(1 + p)).unwrap()[20] ^= 0x55;
                if p >= start {
                    m.0.get_mut(&(1 + p % RING)).unwrap()[20] ^= 0x55;
                }
            }
        }
        let tenant = 7 + (r.below(4) == 0) as u16;
        // sealed up to somewhere in the pages that the log still has
        let last = start + r.below(end - start);
        let mut ends: Vec<u64> = (0..r.below(4)).map(|_| 1 + r.below(last)).chain([last]).collect();
        ends.sort();
        let mut kept = seal(&whole, &mut all, tenant, &ends, [10, 200, MOST][r.below(3) as usize]);
        for _ in 0..30 {
            let kinds: Vec<Kind> = if r.below(2) == 0 { vec![Kind::ALL[r.below(6) as usize]] } else { Kind::ALL.into_iter().filter(|_| r.below(3) > 0).chain([Kind::Flow]).collect() };
            let mut tests = vec![];
            let q = random(&mut r, &mut tests, &kinds, tenant);
            let (want, a) = ask(&q, &whole, &mut all, None);
            let (got, b) = ask(&q, &log, &mut m, Some(&mut kept));
            assert_eq!(got, want, "round {round} {:?} {:?}", q.which, q.how);
            // several pages at once: the same answer, and the disk is not asked more often
            let one = std::mem::take(&mut kept.1.asked);
            kept.1.ahead = [2, 5, 64][r.below(3) as usize];
            assert_eq!(ask(&q, &log, &mut m, Some(&mut kept)), (want.clone(), b), "ahead, round {round} {:?} {:?}", q.which, q.how);
            kept.1.ahead = 0;
            let many = std::mem::take(&mut kept.1.asked);
            assert!(many <= one, "{many} requests in place of {one}");
            (requests[0], requests[1]) = (requests[0] + one, requests[1] + many);
            for groups in [false, true] {
                if groups || q.how.distinct.is_some() {
                    assert_eq!(passes(&q, &log, &mut m, &mut kept, 2 + r.below(3) as u32, groups), want[0], "round {round}, groups {groups} {:?} {:?}", q.which, q.how);
                }
            }
            asked += 3;
            (steps[0], steps[1]) = (steps[0] + a, steps[1] + b);
            let a = want[0].as_ref().unwrap().0;
            some += u64::from(a.events > 0);
            for (t, n) in told.iter_mut().zip([a.lost, a.lost_undated, a.above, a.restarts.into(), a.damaged, a.undated, a.own_clock]) {
                *t += u64::from(n > 0);
            }
        }
        // without the companions no event is missing without a word, and nothing else changes
        let (mut less, went) = alone(&mut kept, round % 2 == 0);
        companions += went;
        for device in 0..6 {
            let tests = [Test { field: Field::Device, low: device, high: device, not: false }];
            let how = Count { by: [None; 3], sum: None, distinct: None, order: Order::Count };
            let which = Which { from: 0, to: u64::MAX, kinds: &Kind::ALL[r.below(6) as usize..], tests: &tests };
            let q = Ask { right: Right::new(tenant, &Kind::ALL, &[0, 1]), which, how, side: Side { kinds: &Kind::ALL, tests: &[] }, within: 9, places: 9, budget: 100_000, tables: &[] };
            let (a, b) = (ask(&q, &whole, &mut all, None).0[0].as_ref().unwrap().0, ask(&q, &log, &mut m, Some(&mut less)).0[0].as_ref().unwrap().0);
            assert_eq!(a.events + a.undated + a.above, b.events + b.undated + b.above, "round {round}");
            assert_eq!((a.lost, a.lost_undated, a.restarts, a.damaged, a.older_gone), (b.lost, b.lost_undated, b.restarts, b.damaged, b.older_gone));
            above += b.above - a.above;
        }
    }
    println!("{asked} questions, {some} with events; lost, lost_undated, above, restarts, damaged, undated, own_clock: {told:?}; steps {steps:?}, requests {requests:?}; {companions} companions, {above} events in them");
    assert!(companions > 60 && above > 1_000 && requests[1] * 2 < requests[0]);
    assert!(some > asked / 15 && told.iter().all(|t| *t > 50));
}

/// A log with one event of each kind and device 1 to 5 for each of 300 times, and two chapters of all but its last page.
fn plain() -> (Log, Mem, Kept) {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, WHOLE).unwrap();
    let mut i = Intake::<64>::new();
    let mut seq = 0;
    for at in 1..=300u64 {
        for kind in Kind::ALL {
            seq += 1;
            let e = Event { kind, schema: 1, clock: Clock::Network, start: 1, seq, occurred: 1_000 + at, device: 1_000 * (1 + at as u32 % 5), body: std::array::from_fn(|f| if f == 0 { 3 } else { at as u32 / 30 * 1_000 }) };
            assert_eq!(i.take(&Writer::new(0, 7, true, &Kind::ALL), &e.write(), at), Taken::Kept);
        }
        if at % 10 == 0 {
            log.save(&mut m, &mut i, at).unwrap();
        }
    }
    let end = log.pages().end - 1;
    let kept = seal(&log, &mut m, 7, &[end / 2, end], MOST);
    (log, m, kept)
}

/// Blocks in the chapters, and pages of them.
fn size(kept: &mut Kept) -> (u64, u64) {
    (bodies(kept).iter().flat_map(|b| Body::open(b).unwrap().segments()).map(|s| s.unwrap().blocks() as u64).sum(), kept.0.pages())
}

#[test]
fn a_question_reads_only_what_it_needs() {
    let (log, mut m, mut kept) = plain();
    let right = Right::new(7, &Kind::ALL, &[0]);
    let how = Count { by: [Some(Field::Device), None, None], sum: None, distinct: None, order: Order::Key };
    let side = Side { kinds: &[Kind::Flow], tests: &[] };
    let base = Ask { right, which: ALL, how, side, within: 1, places: 9, budget: 100_000, tables: &[] };
    let (all, pages) = size(&mut kept);
    let rows = kept.0.rows().to_vec();
    // the blocks and the pages that `Run::count` reads; it said before how many pages it can be at most
    let many: Vec<(u32, u32)> = (0..90).map(|n| (6_000 + n, 1)).collect();
    let tables = [Table { field: Field::Device, rows: &[(999, 1), (1_000, 2), (5_001, 1)] }, Table { field: Field::Device, rows: &many }];
    let mut need = |which: Which| {
        let (mut c, mut bytes, mut table, mut steps) = (memory(), longest(&kept), [Group::default(); 9], 0);
        let said = match Run::count::<()>(Source::new(&log, &kept.0, &mut bytes, &mut c).with(&tables), right, &which, how, &mut table, &mut [], KEY, 0) {
            Err(Stop::Pages(n)) => n,
            other => panic!("{:?}", other.err()),
        };
        let mut run = Run::count::<()>(Source::new(&log, &kept.0, &mut bytes, &mut c).with(&tables), right, &which, how, &mut table, &mut [], KEY, said).unwrap();
        (kept.1.reads, kept.1.read) = (0, BTreeSet::new());
        while !run.older(&kept.0, &mut kept.1).unwrap() {
            steps += 1;
        }
        assert!(kept.1.reads < said, "and the one page of the log that no chapter has");
        assert_eq!(kept.1.read.len() as u64, kept.1.reads, "no page twice");
        // the last step of each chapter finds that there is nothing more
        let read = rows.iter().filter(|r| r.times.needed(which.from, which.to)).count() as u64;
        (steps + u64::from(read > 0) - read - kept.1.reads, kept.1.reads)
    };
    let t = |field, low, high, not| [Test { field, low, high, not }];
    let flow = Which { kinds: &[Kind::Flow], ..ALL };
    let (of_flow, few) = need(flow);
    let of_all = need(ALL);
    assert_eq!((of_all.0, of_flow * Kind::ALL.len() as u64), (all, all), "the other kinds are left out");
    assert!(few < of_all.1 && of_all.1 < pages, "{few} {of_all:?} {pages}: nor are all columns read");
    assert!(of_flow >= 2);
    assert_eq!(need(Which { from: 5_000, ..flow }), (0, 0), "too late for any chapter: none is read");
    assert_eq!(need(Which { to: 1_001, ..flow }), (0, 0));
    assert_eq!(need(Which { from: rows[1].times.first + 1, ..flow }).0, 1);
    assert_eq!(need(Which { to: 1_002, ..flow }).0, 1, "only the first chapter");
    let mut cases = vec![];
    for (tests, skipped) in [
        (t(Field::Device, 5_001, u64::MAX, false), true),
        (t(Field::Device, 0, 999, false), true),
        (t(Field::Device, 1_001, 1_999, false), true),
        (t(Field::Device, 1 << 32, 1 << 40, false), true),
        (t(Field::Device, 4_001, 5_000, false), false),
        (t(Field::Device, 1_000, 1_000, false), false),
        (t(Field::Device, 5_001, u64::MAX, true), false),
        (t(Field::Device, 1 << 32, 1 << 40, true), false),
        (t(Field::Body(3), 10_001, 90_000, false), true),
        // one small number needs no list: only reading tells
        (t(Field::Body(0), 9, 9, false), false),
        (t(Field::Observed, 0, 0, false), false),
        // the numbers of label 1 are around the devices, and none is one
        (t(Field::Joined(0), 1, 1, false), true),
        (t(Field::Joined(0), 2, 2, false), false),
        (t(Field::Joined(0), 9, 9, false), true),
        (t(Field::Joined(0), 0, 0, true), false),
        (t(Field::Joined(0), 0, 1, true), false),
        (t(Field::Joined(0), 0, 2, true), true),
        (t(Field::Joined(0), 2, 2, true), false),
        (t(Field::Joined(1), 1, 1, false), true),
    ] {
        let (blocks, read) = need(Which { tests: &tests, ..flow });
        assert_eq!(blocks, if skipped { 0 } else { of_flow }, "{tests:?}");
        // small chapters: a list may lie on a page that the counts need anyway
        assert!(if skipped { read <= few } else { (few..pages).contains(&read) }, "{tests:?}: {read}, {few}");
        cases.push(tests);
    }
    for tests in &cases {
        let q = Ask { which: Which { tests, ..flow }, tables: &tables, ..base };
        assert_eq!(ask(&q, &log, &mut m, Some(&mut kept)).0, ask(&q, &log, &mut m, None).0);
    }
    // for pairs a segment stays when either half may be in it
    let (none, tests) = (t(Field::Device, 77, 77, false), t(Field::Device, 1_000, 1_000, false));
    for (a, b) in [(&none, &tests), (&tests, &none), (&none, &none)] {
        let q = Ask { which: Which { kinds: &[Kind::Name], tests: b, ..ALL }, side: Side { kinds: &[Kind::Flow], tests: a }, within: 9_000, ..base };
        let ([.., got], [.., want]) = (ask(&q, &log, &mut m, Some(&mut kept)).0, ask(&q, &log, &mut m, None).0);
        assert_eq!(got, want);
    }
}

#[test]
fn what_does_not_fit_is_refused_or_told() {
    let (log, mut m, mut kept) = plain();
    let how = Count { by: [Some(Field::Device), None, None], sum: None, distinct: None, order: Order::Key };
    let side = Side { kinds: &[Kind::Flow], tests: &[] };
    let base = Ask { right: Right::new(7, &Kind::ALL, &[0]), which: ALL, how, side, within: 1, places: 9, budget: 100_000, tables: &[] };
    let mut say = |q: &Ask, kept: &mut Kept| ask(q, &log, &mut m, Some(kept)).0.map(|s| s.map(|(a, _)| (a.events, a.damaged, a.older_gone)));
    let events = 300 * Kind::ALL.len() as u64;
    let of = |b: &[u8]| Body::open(b).unwrap().segments().map(|s| s.unwrap().events as u64).sum::<u64>();
    let each: Vec<u64> = bodies(&mut kept).iter().map(|b| of(b)).collect();
    assert_eq!(say(&base, &mut kept)[0], Ok((events, 0, false)));
    assert_eq!(say(&Ask { right: Right::new(7, &Kind::ALL, &[0, 2]), ..base }, &mut kept), [Err(Stop::Right); 3], "losses of source 2 are not in it");
    assert_eq!(say(&Ask { right: Right::new(7, &Kind::ALL, &[]), ..base }, &mut kept)[0], Ok((events, 0, false)));
    // a tenant without a chapter: what was before may be gone, nothing is read of somebody else's
    assert_eq!(say(&Ask { right: Right::new(8, &Kind::ALL, &[0, 2]), ..base }, &mut kept), [Ok((0, 0, true)); 3]);
    let need = kept.0.pages() + 1;
    assert_eq!(say(&Ask { budget: need, ..base }, &mut kept)[0], Ok((events, 0, false)));
    assert_eq!(say(&Ask { budget: need - 1, ..base }, &mut kept)[0], Err(Stop::Pages(need)));
    // one byte too few for the longest chapter, and none at all where no chapter has to be read
    let mut c = memory();
    let long = longest(&kept).len();
    let mut table = [Group::default(); 9];
    assert_eq!(Run::count::<()>(Source::new(&log, &kept.0, &mut vec![0; long - 1], &mut c), base.right, &ALL, how, &mut table, &mut [], KEY, 99).err(), Some(Stop::Memory(long as u64)));
    assert!(Run::count::<()>(Source::new(&log, &kept.0, &mut [], &mut c), base.right, &Which { from: 5_000, ..ALL }, how, &mut table, &mut [], KEY, 99).is_ok());
    // a page of a chapter is not there; its bytes are no chapter; a segment is none; a block is none
    let (rows, whole) = (kept.0.rows().to_vec(), bodies(&mut kept));
    let mut broken = copy(&kept);
    broken.1.things.remove(&(rows[0].thing, 0));
    assert_eq!(say(&base, &mut broken)[0], Ok((events - each[0], 1, false)));
    // the last page has columns that only a list of the events asks for
    let mut broken = copy(&kept);
    broken.1.things.remove(&(rows[0].thing, rows[0].pages() - 1));
    let said = say(&base, &mut broken);
    let less = events - Body::open(&whole[0]).unwrap().segments().last().unwrap().unwrap().events as u64;
    assert_eq!((said[0], said[1]), (Ok((events, 0, false)), Ok((less, 1, false))));
    let segments: Vec<Segment> = Body::open(&whole[0]).unwrap().segments().map(|s| s.unwrap()).collect();
    let front = whole[0].windows(segments[0].bytes().len()).position(|w| w == segments[0].bytes()).unwrap();
    let last = (0..segments[0].bytes().len()).rev().find(|i| {
        let mut b = segments[0].bytes().to_vec();
        b[*i] ^= 0xff;
        Segment::open(&b).is_ok_and(|s| (0..s.blocks()).any(|k| s.pick(k, Want::TIME, &mut std::iter::empty(), &mut memory()).is_err()))
    });
    for (at, lost) in [(0, each[0]), (front, segments[0].events as u64), (front + last.unwrap(), segments[0].events as u64)] {
        let mut broken = copy(&kept);
        broken.1.things.get_mut(&(rows[0].thing, (at / DATA) as u64)).unwrap()[at % DATA] ^= 0xff;
        assert_eq!(say(&base, &mut broken)[0], Ok((events - lost, 1, false)), "{at}");
    }
    // a column that the question does not need: the answer is whole, and only a list of the events notices
    let unread = (0..segments[0].bytes().len()).rev().find(|i| {
        let mut b = segments[0].bytes().to_vec();
        b[*i] ^= 0xff;
        Segment::open(&b).is_ok_and(|s| s.read(0, &mut memory()).is_err() && s.pick(0, Want::TIME, &mut std::iter::empty(), &mut memory()).is_ok())
    });
    let mut broken = copy(&kept);
    let at = front + unread.unwrap();
    broken.1.things.get_mut(&(rows[0].thing, (at / DATA) as u64)).unwrap()[at % DATA] ^= 0xff;
    let said = say(&base, &mut broken);
    assert_eq!((said[0], said[1]), (Ok((events, 0, false)), Ok((events - segments[0].events as u64, 1, false))));
    // the first chapter went by age: older events are gone, and only then
    let mut less = copy(&kept);
    assert_eq!(less.0.age(&mut less.1, rows[0].to, rows[0].to), Ok(1));
    assert_eq!(say(&base, &mut less)[0], Ok((events - each[0], 0, true)));
    let which = Which { from: rows[1].first.unwrap(), ..ALL };
    assert!(!say(&Ask { which, ..base }, &mut less)[0].unwrap().2);
    // a catalogue that goes further than the log
    let (short, mut n) = (Log::open(&mut Mem::default(), WHOLE).unwrap(), Mem::default());
    assert_eq!(ask(&base, &short, &mut n, Some(&mut kept)).0[0], Err(Stop::Question));
}

/// **What was not read is in no answer, and what could not be read is told.** Whatever lies in the pages that a question did not read, and in the memory
/// before, its answer stays the same. Without any one of those that it read, it says that something is missing, and has no event that is not there.
#[test]
fn only_what_was_read_counts() {
    let mut r = Rng(77);
    let (mut unread, mut lost, mut fewer) = (0, 0, 0);
    for round in 0..120 {
        let [(whole, mut all), (log, mut m)] = both(&mut r, RING);
        let (start, end) = (log.pages().start, log.pages().end);
        if start == 0 {
            continue;
        }
        let last = start + r.below(end - start);
        let kept = seal(&whole, &mut all, 7, &[1 + r.below(last), last], MOST);
        for _ in 0..12 {
            let kinds = [Kind::ALL[r.below(6) as usize]];
            let mut tests = vec![];
            let q = random(&mut r, &mut tests, &kinds, 7);
            for run in 0..3 {
                let mut said = |kept: &mut Kept| one(run, &q, &log, &mut m, Some(kept), &mut 0);
                let mut k = copy(&kept);
                k.1.read.clear();
                let (want, read) = (said(&mut k), k.1.read);
                let mut k = copy(&kept);
                for (at, page) in k.1.things.iter_mut().filter(|(at, _)| kept.0.rows().iter().any(|r| r.thing == at.0) && !read.contains(at)) {
                    page[..DATA].fill(0xa5 ^ at.1 as u8);
                    unread += 1;
                }
                assert_eq!(said(&mut k), want, "round {round} {:?} {:?}", q.which, q.how);
                let Ok((was, _)) = want else { continue };
                let pages: Vec<_> = read.iter().filter(|at| kept.0.rows().iter().any(|r| r.thing == at.0)).collect();
                if pages.is_empty() {
                    continue;
                }
                let mut k = copy(&kept);
                k.1.things.remove(pages[r.below(pages.len() as u64) as usize]);
                let (now, _) = said(&mut k).unwrap();
                assert!(now.damaged > was.damaged && now.events <= was.events, "round {round}: {was:?} {now:?}");
                lost += 1;
                fewer += u32::from(now.events < was.events);
            }
        }
    }
    println!("{unread} pages that were not read changed nothing; {lost} times one was lost, {fewer} times events with it");
    assert!(unread > 1_000 && lost > 1_000 && fewer > 100);
}

/// A chapter so long that its pages are read two at a time. Without the first of two, the second does not make it whole.
#[test]
fn a_very_long_chapter() {
    let (mut r, mut m, mut i) = (Rng(5), Mem::default(), Intake::<64>::new());
    let mut log = Log::open(&mut m, 9_000).unwrap();
    for at in 1..=140_000u64 {
        let e = Event { kind: Kind::Flow, schema: 1, clock: Clock::Network, start: 1, seq: at, occurred: 1_000 + at, device: 1 + at as u32 % 40, body: std::array::from_fn(|_| (r.below(1 << 31) << 1) as u32) };
        assert_eq!(i.take(&Writer::new(0, 7, true, &Kind::ALL), &e.write(), at), Taken::Kept);
        if at % 16 == 0 {
            log.save(&mut m, &mut i, at).unwrap();
        }
    }
    let mut kept = seal(&log, &mut m, 7, &[log.pages().end - 1], MOST);
    let row = kept.0.rows()[0];
    assert!(row.pages() > hsde_store::partly::PARTS, "{}", row.pages());
    let how = Count { by: [Some(Field::Device), None, None], sum: Some(7), distinct: None, order: Order::Key };
    let q = Ask { right: Right::new(7, &Kind::ALL, &[0]), which: Which { kinds: &[Kind::Flow], ..ALL }, how, side: Side { kinds: &[Kind::Flow], tests: &[] }, within: 1, places: 9, budget: 100_000, tables: &[] };
    let want = one(0, &q, &log, &mut m, None, &mut 0);
    assert_eq!(want.as_ref().unwrap().0.events, 140_000);
    assert_eq!(one(0, &q, &log, &mut m, Some(&mut kept), &mut 0), want);
    let read = kept.1.read.clone();
    assert!((read.len() as u64) < row.pages() / 2, "{} of {}", read.len(), row.pages());
    // the blocks of a column lie side by side, and a page can have a whole small column: at most the events of one segment go with it
    for page in read.iter().filter(|p| p.1 > 20).step_by(read.len() / 20) {
        let mut k = copy(&kept);
        k.1.things.remove(page);
        let (now, _) = one(0, &q, &log, &mut m, Some(&mut k), &mut 0).unwrap();
        let all = want.as_ref().unwrap().0.events;
        assert!(now.damaged == 1 && now.events < all && now.events + MOST as u64 >= all, "{page:?}: {now:?}");
    }
}

/// A page that is still being filled is not sealed, and nothing happens to the sealer.
#[test]
fn the_last_page_is_not_sealed() {
    let (log, mut m, _) = plain();
    let (mut b, end) = ([0; PAGE], log.pages().end);
    let mut s = Sealer::new(7, &[0], end - 2, None);
    let mut n = 0;
    s.page(&log, &mut m, &mut b, |_| n += 1, |_| (), |_| ()).unwrap();
    assert!(n > 0);
    assert_eq!(s.page(&log, &mut m, &mut b, |_| panic!(), |_| panic!(), |_| panic!()), Err(LogError::Size));
    assert_eq!(s.end().to, end - 1);
    let mut gone = Sealer::new(7, &[0], 0, None);
    let (short, mut m) = both(&mut Rng(3), RING).into_iter().nth(1).unwrap();
    assert!(short.pages().start > 0);
    assert_eq!(gone.page(&short, &mut m, &mut b, |_| panic!(), |_| panic!(), |_| panic!()), Err(LogError::Size), "that page is gone");
}

/// Time goes back at the second start, source 1 is not asked for, and pages between the chapters and the log are gone.
#[test]
fn what_a_sealer_notes() {
    let mut m = Mem::default();
    let writer = |s| Writer::new(s, 7, true, &Kind::ALL);
    let event = |start, seq, occurred| Event { kind: Kind::Name, schema: 1, clock: Clock::Network, start, seq, occurred, device: seq as u32, body: [0; BODY] }.write();
    for (start, at) in [(1, 9_000), (2, 5_000)] {
        let mut log = Log::open(&mut m, WHOLE).unwrap();
        let mut i = Intake::<256>::new();
        for n in 1..=200 {
            // number 100 of source 0 and number 50 of source 1 never come
            i.take(&writer(0), &event(start, n + u64::from(n >= 100), at + n), n);
            i.take(&writer(1), &event(start, n + u64::from(n >= 50), at + n), n);
            if n % 50 == 0 {
                log.save(&mut m, &mut i, n).unwrap();
            }
        }
    }
    let log = Log::open(&mut m, WHOLE).unwrap();
    let mut b = [0; PAGE];
    let mut sealed = |from: u64, to: u64, before| {
        let mut s = Sealer::new(7, &[0], from, before);
        let mut notes = vec![];
        for _ in from..to {
            s.page(&log, &mut m, &mut b, |_| (), |n| notes.push(n), |_| {}).unwrap();
        }
        (s.end(), notes)
    };
    let last = log.pages().end - 1;
    let (all, notes) = sealed(0, last, None);
    assert_eq!(all.first, Some(9_001), "the first in the log");
    let losses: Vec<_> = notes.iter().filter_map(|n| if let Note::Loss(l, at) = n { Some((l.source, l.count, at.is_some())) } else { None }).collect();
    assert_eq!(losses, [(0, 1, true); 2], "not those of source 1");
    let back = Note::Restarts(1, (5_001, 9_200));
    assert_eq!(notes.iter().filter(|n| matches!(n, Note::Restarts(..))).collect::<Vec<_>>(), [&back], "the earlier time first");
    // sealed in two parts it is the same, and with a page missing between them a loss has no time
    for cut in 1..last {
        let (one, mut a) = sealed(0, cut, None);
        let (two, b) = sealed(cut, last, Some((cut, one.end)));
        a.extend(b);
        assert_eq!((a, two.end), (notes.clone(), all.end));
        let mut blind = one.end;
        blind.blind();
        assert_ne!(blind, one.end);
        assert_eq!(sealed(cut, cut, Some((cut, one.end))).0.end, one.end);
        assert_eq!(sealed(cut, cut, Some((cut - 1, one.end))).0.end, blind);
    }
}

/// The log has gone on after the last chapter, and pages between the two are nowhere.
#[test]
fn pages_that_nobody_sealed_are_told() {
    let mut r = Rng(8);
    let mut seen = 0;
    for _ in 0..40 {
        let [(whole, mut all), (log, mut m)] = both(&mut r, RING);
        let start = log.pages().start;
        if start < 3 {
            continue;
        }
        let mut kept = seal(&whole, &mut all, 7, &[start - 2], MOST);
        // a log whose two pages cannot be read says the same
        for p in [start - 2, start - 1] {
            all.0.get_mut(&(1 + p)).unwrap()[20] ^= 0x55;
        }
        let mut tests = vec![];
        let q = Ask { which: Which { kinds: &[Kind::Flow], ..ALL }, ..random(&mut r, &mut tests, &[Kind::Flow], 7) };
        let (want, got) = (ask(&q, &whole, &mut all, None).0, ask(&q, &log, &mut m, Some(&mut kept)).0);
        assert_eq!(got, want);
        assert_eq!(got[0].as_ref().unwrap().0.damaged, 2);
        seen += 1;
    }
    assert!(seen > 10);
}

/// Whether older events are gone is judged by the caller's own first event, not by that of another tenant.
#[test]
fn older_events_are_judged_by_ones_own() {
    let mut r = Rng(12);
    let (mut b, mut differ) = ([0; PAGE], 0);
    for _ in 0..40 {
        let [_, (log, mut m)] = both(&mut r, RING);
        if log.pages().start == 0 {
            continue;
        }
        let mut first = [None; 2];
        for p in log.pages() {
            for (_, e) in log.read(&mut m, p, &mut b).unwrap() {
                if let (Entry::Event(s), Some(at)) = (e, e.occurred()) {
                    let f = &mut first[usize::from(s.tenant) - 7];
                    *f = f.or(Some(at));
                }
            }
        }
        differ += usize::from(first[0] != first[1]);
        for (tenant, at) in (7..).zip(first) {
            let at = at.unwrap();
            for (from, gone) in [(at, false), (at - 1, true)] {
                let mut tests = vec![];
                let q = Ask { which: Which { from, kinds: &[Kind::Flow], ..ALL }, ..random(&mut r, &mut tests, &[Kind::Flow], tenant) };
                assert_eq!(ask(&q, &log, &mut m, None).0[0].as_ref().unwrap().0.older_gone, gone);
            }
        }
    }
    assert!(differ > 10);
}

/// Not a promise: what a question costs on this machine, over made-up events, in memory. Prints; checks only that the answers agree.
#[test]
fn how_fast_here() {
    const EVENTS: u64 = 200_000;
    const LONG: u64 = 20_000;
    let mut r = Rng(4);
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, LONG).unwrap();
    let mut i = Box::new(Intake::<256>::new());
    for n in 1..=EVENTS {
        // 30 devices, 5 of 6 events a connection, each device with places of its own
        let device = 0x4000_0000 + r.below(30) as u32 * 7_919;
        let kind = if n % 6 == 0 { Kind::Name } else { Kind::Flow };
        let body = [device + r.below(40) as u32 * 104_729, [443, 53, 123, 8_883][r.below(4) as usize], r.below(60_000) as u32, r.below(900) as u32, 6, 0, 0, 0];
        let e = Event { kind, schema: 1, clock: Clock::Network, start: 1, seq: n, occurred: 1_000_000 + n * 100, device, body };
        assert_eq!(i.take(&Writer::new(0, 7, true, &Kind::ALL), &e.write(), n * 100), Taken::Kept);
        if n % 100 == 0 {
            log.save(&mut m, &mut *i, n * 100).unwrap();
        }
    }
    assert_eq!(log.pages().start, 0);
    let end = log.pages().end - 1;
    let ends: Vec<u64> = (1..=4).map(|n| end * n / 4).collect();
    let at = std::time::Instant::now();
    let mut kept = seal(&log, &mut m, 7, &ends, MOST);
    println!("seal: {:.0} ns an event", at.elapsed().as_nanos() as f64 / EVENTS as f64);
    let how = Count { by: [Some(Field::Body(1)), None, None], sum: Some(3), distinct: None, order: Order::Count };
    let all = Which { kinds: &[Kind::Flow], ..ALL };
    let device = |d: u64| [Test { field: Field::Device, low: d, high: d, not: false }];
    let (one, none) = (device(0x4000_0000), device(5));
    let mut bytes = longest(&kept);
    let bad: Vec<(u32, u32)> = (0..1_000).map(|n| (0x4000_0000 + n * 104_729 / 25, 1)).collect();
    let tables = [Table { field: Field::Body(0), rows: &bad }];
    let listed = [Test { field: Field::Joined(0), low: 1, high: 1, not: false }];
    for (name, which) in [("places on a list of 1,000", Which { tests: &listed, ..all }), ("everything", all), ("one device", Which { tests: &one, ..all }), ("a device that is not there", Which { tests: &none, ..all }), ("the last tenth", Which { from: 1_000_000 + EVENTS * 90, ..all })] {
        let mut said = vec![];
        for sealed in [false, true] {
            let (mut c, mut table, mut steps, mut best) = (memory(), [Group::default(); 16], 0, f64::MAX);
            for _ in 0..5 {
                let at = std::time::Instant::now();
                let source = if sealed { Source::new(&log, &kept.0, &mut bytes, &mut c) } else { (&log).into() };
                steps = 0;
                let run = Run::count(source.with(&tables), Right::new(7, &Kind::ALL, &[0]), &which, how, &mut table, &mut [], KEY, LONG);
                let a = go(run, &log, &mut m, sealed.then_some(&mut kept), &mut steps).unwrap();
                best = best.min(at.elapsed().as_secs_f64() * 1e3);
                said.push((a, table));
            }
            println!("{name}, {}: {best:.2} ms, {steps} steps", if sealed { "chapters" } else { "log" });
        }
        assert!(said.iter().all(|s| *s == said[0]));
    }
}

/// Seal every full page, for both tenants, and let the log go on.
fn seal_all(kept: &mut Kept, log: &mut Log, m: &mut Mem) {
    put_away(kept, log, m, &[7, 8], log.pages().end.saturating_sub(1), MOST);
    log.hold(kept.0.sealed());
}

/// Events come, the short log is held, chapters go to a disk and come back, everything starts anew now and then: the answers are
/// those of a log that keeps all.
#[test]
fn from_the_intake_to_the_disk_and_back() {
    let mut r = Rng(77);
    let (mut held, mut cleared, mut some) = (0, 0, 0);
    for round in 0..60 {
        let (mut x, mut m, mut d) = (Mem::default(), Mem::default(), Disk::default());
        let mut whole = Log::open(&mut x, WHOLE).unwrap();
        let mut log = Log::open(&mut m, RING).unwrap();
        let mut kept = (Box::new(Shelved::open(&mut d, 10_000, None).unwrap()), d);
        log.hold(kept.0.sealed());
        let mut i = [Intake::<64>::new(), Intake::<64>::new()];
        let (mut seq, mut start, mut now, mut base) = ([0u64; 2], 1, 0, 1_000);
        for _ in 0..40 {
            if r.below(9) == 0 {
                whole = Log::open(&mut x, WHOLE).unwrap();
                log = Log::open(&mut m, RING).unwrap();
                kept.0 = Box::new(Shelved::open(&mut kept.1, 10_000, None).unwrap());
                log.hold(kept.0.sealed());
                i = [Intake::new(), Intake::new()];
                (seq, start, now, base) = ([0; 2], start + 1, 0, base + now + r.below(500));
            }
            for _ in 0..r.below(60) {
                now += r.below(9);
                let s = r.below(2) as usize;
                seq[s] += 1 + u64::from(r.below(15) == 0);
                let e = Event { kind: Kind::ALL[r.below(6) as usize], schema: 1, clock: Clock::Network, start, seq: seq[s], occurred: base + now, device: r.below(6) as u32, body: std::array::from_fn(|_| r.below(4) as u32 * 5) };
                for i in &mut i {
                    i.take(&Writer::new(s as u8, 7 + s as u16, true, &Kind::ALL), &e.write(), now);
                }
            }
            whole.save(&mut x, &mut i[0], now).unwrap();
            match log.save(&mut m, &mut i[1], now) {
                Err(LogError::Held) => {
                    held += 1;
                    seal_all(&mut kept, &mut log, &mut m);
                    log.save(&mut m, &mut i[1], now).unwrap();
                }
                other => drop(other.unwrap()),
            }
            if r.below(12) == 0 {
                seal_all(&mut kept, &mut log, &mut m);
            }
            // now and then what is sealed is cleared from the log
            if r.below(12) == 0 {
                cleared += log.clear(&mut m, 1 + r.below(4)).unwrap();
            }
        }
        assert!(log.pages().start <= kept.0.sealed());
        for tenant in [7, 8] {
            for kinds in [&Kind::ALL[..], &Kind::ALL[1..2], &Kind::ALL[1..2]] {
                let mut tests = vec![];
                let q = random(&mut r, &mut tests, kinds, tenant);
                let (want, got) = (ask(&q, &whole, &mut x, None).0, ask(&q, &log, &mut m, Some(&mut kept)).0);
                assert_eq!(got, want, "round {round}");
                some += u64::from(want[0].as_ref().unwrap().0.events > 0);
            }
        }
    }
    println!("held {held} times, {cleared} pages cleared, {some} answers with events");
    assert!(held > 100 && some > 100 && cleared > 100);
}

/// What happens to the chapters while a question is under way.
#[test]
fn chapters_that_change_meanwhile() {
    let (log, mut m, kept) = plain();
    let (right, how) = (Right::new(7, &Kind::ALL, &[0]), Count { by: [Some(Field::Device), None, None], sum: None, distinct: None, order: Order::Key });
    let (rows, mut b) = (kept.0.rows().to_vec(), [0; PAGE]);
    type Change<'a> = &'a dyn Fn(&mut Kept);
    let gone = |i: usize| move |k: &mut Kept| {
        let to = k.0.rows()[i].to;
        assert_eq!(k.0.age(&mut k.1, to, if i == 0 { to } else { 0 }), Ok(i + 1));
    };
    let anew = |i: usize| move |k: &mut Kept| {
        let (r, bytes) = (k.0.rows()[i], bodies(k).remove(i));
        k.0.replace(&mut k.1, r.thing, r.first, &bytes).unwrap();
    };
    let (none, one, both, first, second): (Change, Change, Change, Change, Change) = (&|_| (), &gone(0), &gone(1), &anew(0), &anew(1));
    let mut read = |change: Change, after: usize| {
        let mut k = copy(&kept);
        let (mut c, mut bytes, mut table) = (memory(), longest(&k), [Group::default(); 9]);
        let mut run = Run::count::<()>(Source::new(&log, &k.0, &mut bytes, &mut c), right, &ALL, how, &mut table, &mut [], KEY, 999).unwrap();
        let mut said = Ok(None);
        for n in 0.. {
            if n == after {
                change(&mut k);
            }
            match run.older(&k.0, &mut k.1) {
                Ok(false) => {}
                Ok(true) => break,
                Err(e) => {
                    assert_eq!(run.older(&k.0, &mut k.1), Err(Stop::Ended));
                    assert_eq!(run.step(&log, &mut m, &mut b), Err(Stop::Ended));
                    said = Err(e);
                    break;
                }
            }
        }
        while said == Ok(None) {
            said = run.step(&log, &mut m, &mut b);
        }
        assert_eq!(said.is_err(), table == [Group::default(); 9], "nothing of a part");
        said.map(|a| (a.unwrap().events, a.unwrap().damaged))
    };
    let all = Ok((300 * Kind::ALL.len() as u64, 0));
    // steps for the first chapter: as many as come before the first page of the second one
    let long = {
        let mut k = copy(&kept);
        let (mut c, mut bytes, mut table) = (memory(), longest(&k), [Group::default(); 9]);
        let mut run = Run::count::<()>(Source::new(&log, &k.0, &mut bytes, &mut c), right, &ALL, how, &mut table, &mut [], KEY, 999).unwrap();
        (0..).find(|_| { run.older(&k.0, &mut k.1).unwrap(); k.1.read.contains(&(rows[1].thing, 0)) }).unwrap()
    };
    assert!(long > 5 + 1);
    assert_eq!(read(none, 0), all);
    for n in 0..long {
        assert_eq!(read(one, n), Err(Stop::Overtaken), "{n}");
        assert_eq!(read(first, n), if n == 0 { all } else { Err(Stop::Overtaken) }, "{n}");
        assert_eq!(read(second, n), all, "not begun yet, and all of it is there");
        assert_eq!(read(both, n), Err(Stop::Overtaken));
    }
    assert_eq!((read(one, long), read(first, long)), (all, all), "it was read before");
    assert_eq!((read(both, long), read(second, long + 1)), (Err(Stop::Overtaken), Err(Stop::Overtaken)));
    // the log before the chapters
    let (mut c, mut bytes, mut table) = (memory(), longest(&kept), [Group::default(); 9]);
    let mut run = Run::count::<()>(Source::new(&log, &kept.0, &mut bytes, &mut c), right, &ALL, how, &mut table, &mut [], KEY, 999).unwrap();
    assert_eq!(run.step(&log, &mut m, &mut b), Err(Stop::Older));
    // a disk that fails
    let mut k = copy(&kept);
    let mut run = Run::count::<()>(Source::new(&log, &k.0, &mut bytes, &mut c), right, &ALL, how, &mut table, &mut [], KEY, 999).unwrap();
    k.1.fails = true;
    assert_eq!(run.older(&k.0, &mut k.1), Err(Stop::Store(())));
}

/// One device is taken out of the chapters, and the log is cleared: its number and the address that only it had are nowhere.
#[test]
fn one_device_is_nowhere() {
    const MARKS: [u32; 2] = [0x5a5a_1234, 0x6b6b_4321];
    let (mut m, mut seq) = (Mem::default(), 0);
    let mut log = Log::open(&mut m, 50).unwrap();
    let mut i = Intake::<256>::new();
    let mut more = |log: &mut Log, m: &mut Mem, device: u32| {
        for _ in 0..200 {
            seq += 1;
            let mine = seq % 7 == 0 && device != 0;
            let e = Event { kind: Kind::Flow, schema: 1, clock: Clock::Network, start: 1, seq, occurred: 1_000 + seq, device: if mine { device } else { 1 + seq as u32 % 5 }, body: [if mine { MARKS[1] } else { 9 }; BODY] };
            assert_eq!(i.take(&Writer::new(0, 7, true, &Kind::ALL), &e.write(), seq), Taken::Kept);
            if seq % 50 == 0 {
                log.save(m, &mut i, seq).unwrap();
            }
        }
    };
    more(&mut log, &mut m, MARKS[0]);
    more(&mut log, &mut m, 0);
    let mut kept = seal(&log, &mut m, 7, &[], MOST);
    assert_eq!(log.clear(&mut m, 99), Err(LogError::Held), "nobody has said what is sealed");
    seal_all(&mut kept, &mut log, &mut m);
    let there = |m: &Mem, k: &Kept| {
        let pages = m.0.values().chain(k.1.things.values());
        pages.filter(|p| MARKS.iter().any(|x| p.windows(4).any(|w| w == x.to_le_bytes()))).count()
    };
    assert!(there(&m, &kept) > 4);
    // the chapters anew, without it: also the companion, where its events lie, and the note that tells of them
    let (rows, all) = (kept.0.rows().to_vec(), bodies(&mut kept));
    assert!(rows.iter().any(|r| r.loud));
    let mut c = memory();
    for (row, old) in rows.iter().zip(&all) {
        let body = Body::open(old).unwrap();
        let left: Vec<Numbered> = body.segments().flat_map(|s| { let s = s.unwrap(); (0..s.blocks()).flat_map(|b| s.read(b, &mut c).unwrap().collect::<Vec<_>>()).collect::<Vec<_>>() }).filter(|n| n.saved.event.device != MARKS[0]).collect();
        let notes: Vec<Note> = body.notes().map(|n| n.unwrap()).filter(|n| !matches!(n, Note::Apart(m, _) | Note::Many(m, _) if m.device == MARKS[0])).collect();
        kept.0.replace(&mut kept.1, row.thing, left.first().map(|n| n.saved.event.occurred), &bytes(&left, &notes, MOST)).unwrap();
    }
    assert!(there(&m, &kept) > 3, "the log still has it");
    let mut n = 0;
    loop {
        match log.clear(&mut m, 2).unwrap() {
            0 => break,
            some => n += some,
        }
    }
    assert_eq!((n, log.pages().start), (kept.0.sealed(), kept.0.sealed()));
    assert_eq!(there(&m, &kept), 0);
    // and the log goes on, also after a start
    more(&mut log, &mut m, 0);
    let log = Log::open(&mut m, 50).unwrap();
    let how = Count { by: [Some(Field::Device), None, None], sum: None, distinct: None, order: Order::Key };
    let q = Ask { right: Right::new(7, &Kind::ALL, &[0]), which: ALL, how, side: Side { kinds: &[Kind::Flow], tests: &[] }, within: 1, places: 9, budget: 999, tables: &[] };
    let Answer { events, damaged, rows, .. } = ask(&q, &log, &mut m, Some(&mut kept)).0[0].as_ref().unwrap().0;
    assert_eq!((events, damaged, rows), (600 - 200 / 7, 0, 5));
}
