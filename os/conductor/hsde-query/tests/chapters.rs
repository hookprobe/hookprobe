// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A log that let its old pages go, with chapters made of them, must answer every question exactly as a log that still has them
//! all: rows, losses, restarts, what was above a share, what cannot be read.
use hsde_query::*;
use hsde_store::catalogue::*;
use hsde_store::chapter::*;
use hsde_store::intake::*;
use hsde_store::log::*;
use hsde_store::pack::BLOCK;
use hsde_store::segment::*;
use std::collections::BTreeMap;

#[derive(Default, Clone)]
struct Mem(BTreeMap<u64, Page>);
impl Store for Mem {
    type Error = ();
    fn get(&mut self, key: u64, out: &mut Page) -> Result<bool, ()> {
        Ok(self.0.get(&key).map(|p| *out = *p).is_some())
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
    for _ in 0..8 + r.below(25) {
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
                kind: Kind::ALL[if flood { 1 } else { r.below(5) as usize }],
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

/// What a chapter borrows from.
struct Kept {
    tenant: u16,
    sources: u8,
    from: u64,
    to: u64,
    first: Option<u64>,
    end: Place,
    bytes: Vec<Vec<u8>>,
    notes: Vec<Note>,
}
impl Kept {
    fn segments(&self) -> Vec<Segment<'_>> {
        self.bytes.iter().map(|b| Segment::open(b).unwrap()).collect()
    }
}
/// Chapters of the pages up to each of `ends`, with segments of at most `most` events.
fn seal(log: &Log, m: &mut Mem, tenant: u16, mut from: u64, ends: &[u64], most: usize) -> Vec<Kept> {
    let (mut kept, mut before, mut b): (Vec<Kept>, _, _) = (vec![], None, [0; PAGE]);
    for end in ends {
        let mut s = Sealer::new(tenant, &[0, 1, 99], from, before);
        let (mut events, mut notes) = (vec![], vec![]);
        for _ in from..*end {
            s.page(log, m, &mut b, |e| events.push(e), |n| notes.push(n)).unwrap();
        }
        let mut bytes = vec![];
        for k in Kind::ALL {
            let of: Vec<Numbered> = events.iter().filter(|e| e.saved.event.kind == k).copied().collect();
            for part in of.chunks(most) {
                let mut out = vec![0; room(part.len())];
                let used = write(part, &mut vec![0; part.len()], &mut out).unwrap();
                out.truncate(used);
                bytes.push(out);
            }
        }
        let whole: Vec<&[u8]> = bytes.iter().map(|b| &b[..]).collect();
        let mut out = vec![0; 200 + 200 * notes.len() + bytes.iter().map(|b| b.len() + 4).sum::<usize>()];
        let used = write_body(&whole, &notes, &mut out).unwrap();
        let body = Body::open(&out[..used]).unwrap();
        assert_eq!(body.notes().map(|n| n.unwrap()).collect::<Vec<_>>(), notes);
        assert_eq!(body.segments().map(|s| s.unwrap().events).sum::<usize>(), events.len());
        let c = s.end(&[], &[]);
        assert_eq!((c.from, c.to), (from, *end));
        kept.push(Kept { tenant, sources: c.sources, from, to: *end, first: c.first, end: c.end, bytes, notes });
        before = Some((*end, c.end));
        from = *end;
    }
    kept
}

/// Everything that an answer has.
#[derive(Debug, PartialEq)]
enum Rows {
    Groups(Vec<Group>),
    Events(Vec<Option<Numbered>>),
    Pairs(Vec<Pair>),
}
type Said = Result<(Answer, Rows), Stop<()>>;

fn go(run: Result<Run, Stop<()>>, log: &Log, m: &mut Mem, steps: &mut u64) -> Result<Answer, Stop<()>> {
    let (mut run, mut b) = (run?, [0; PAGE]);
    loop {
        *steps += 1;
        if let Some(a) = run.step(log, m, &mut b)? {
            return Ok(a);
        }
    }
}

#[derive(Clone, Copy)]
struct Ask<'a> {
    right: Right,
    which: Which<'a>,
    how: Count,
    side: Side<'a>,
    within: u64,
    places: usize,
    budget: u64,
}
/// The three questions, from the log or from chapters and the log. How many steps they took.
fn ask(q: &Ask, log: &Log, m: &mut Mem, kept: Option<&[Kept]>) -> ([Said; 3], u64) {
    let segments: Vec<Vec<Segment>> = kept.unwrap_or(&[]).iter().map(|k| k.segments()).collect();
    let chapters: Vec<Chapter> = kept.unwrap_or(&[]).iter().zip(&segments).map(|(k, s)| Chapter { tenant: k.tenant, sources: k.sources, from: k.from, to: k.to, first: k.first, segments: s, notes: &k.notes, end: k.end }).collect();
    let mut steps = 0;
    let (mut c, mut table, mut values) = (memory(), vec![Group { count: 5, ..Group::default() }; 400], vec![Value::default(); if q.how.distinct.is_some() { 4_000 } else { 0 }]);
    let a = Run::count(if kept.is_some() { Source::new(log, &chapters, &mut c) } else { log.into() }, q.right, &q.which, q.how, &mut table, &mut values, KEY, q.budget);
    let a = go(a, log, m, &mut steps).map(|a| (a, Rows::Groups(table)));
    let (mut c, mut list) = (memory(), vec![None; q.places]);
    let b = Run::events(if kept.is_some() { Source::new(log, &chapters, &mut c) } else { log.into() }, q.right, &q.which, &mut list, q.budget);
    let b = go(b, log, m, &mut steps).map(|a| (a, Rows::Events(list)));
    let (mut c, mut list) = (memory(), vec![Pair::default(); 4_000]);
    let p = Run::pairs(if kept.is_some() { Source::new(log, &chapters, &mut c) } else { log.into() }, q.right, &q.side, &q.which, q.within, &mut list, q.budget);
    let p = go(p, log, m, &mut steps).map(|a| (a, Rows::Pairs(list)));
    ([a, b, p], steps)
}

fn random<'a>(r: &mut Rng, tests: &'a mut Vec<Test>, kinds: &'a [Kind], tenant: u16) -> Ask<'a> {
    let one = kinds.len() == 1;
    let field = |r: &mut Rng| match r.below(4) {
        0 | 1 => Field::Device,
        2 if one => Field::Body(r.below(8) as u8),
        3 => Field::Observed,
        _ => Field::Kind,
    };
    for _ in 0..r.below(3) {
        let low = r.below(18);
        let high = [low, low + r.below(9), u64::MAX, 1 << 40][r.below(4) as usize];
        tests.push(Test { field: field(r), low: if r.below(20) == 0 { 1 << 33 } else { low }, high: high.max(1 << 34).min(if r.below(20) == 0 { u64::MAX } else { high.max(low) }), not: r.below(3) == 0 });
    }
    tests.retain(|t| t.low <= t.high);
    let how = Count { by: [Some(field(r)), Some(Field::Step(500)), None], sum: one.then_some(7), distinct: (r.below(2) == 0).then(|| field(r)), order: Order::Count };
    let from = r.below(6_000);
    let most = [50, 6_000][r.below(2) as usize];
    let long = r.below(most);
    let which = Which { from, to: from + 1 + long, kinds, tests };
    let sources: &[u8] = [&[0, 1][..], &[1], &[]][r.below(3) as usize];
    Ask { right: Right::new(tenant, &Kind::ALL, sources), which, how, side: Side { kinds: &Kind::ALL[1..3], tests: &[] }, within: 1 + r.below(500), places: 1 + r.below(90) as usize, budget: 100_000 }
}

#[test]
fn chapters_answer_like_the_log_they_came_from() {
    let mut r = Rng(21);
    let (mut asked, mut some, mut told, mut steps) = (0, 0, [0u64; 7], [0, 0]);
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
        let kept = seal(&whole, &mut all, tenant, 0, &ends, [10, 200, MOST][r.below(3) as usize]);
        for _ in 0..30 {
            let kinds: Vec<Kind> = if r.below(2) == 0 { vec![Kind::ALL[r.below(5) as usize]] } else { Kind::ALL.into_iter().filter(|_| r.below(3) > 0).chain([Kind::Flow]).collect() };
            let mut tests = vec![];
            let q = random(&mut r, &mut tests, &kinds, tenant);
            let (want, a) = ask(&q, &whole, &mut all, None);
            let (got, b) = ask(&q, &log, &mut m, Some(&kept));
            assert_eq!(got, want, "round {round} {:?} {:?}", q.which, q.how);
            asked += 3;
            (steps[0], steps[1]) = (steps[0] + a, steps[1] + b);
            let a = want[0].as_ref().unwrap().0;
            some += u64::from(a.events > 0);
            for (t, n) in told.iter_mut().zip([a.lost, a.lost_undated, a.above, a.restarts.into(), a.damaged, a.undated, a.own_clock]) {
                *t += u64::from(n > 0);
            }
        }
    }
    println!("{asked} questions, {some} with events; lost, lost_undated, above, restarts, damaged, undated, own_clock: {told:?}; steps {steps:?}");
    assert!(some > asked / 15 && told.iter().all(|t| *t > 50));
}

/// A log with one event of each kind and device 1 to 5 for each of 300 times, and one chapter of all but its last page.
fn plain() -> (Log, Mem, Vec<Kept>) {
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
    let kept = seal(&log, &mut m, 7, 0, &[end / 2, end], MOST);
    (log, m, kept)
}

fn blocks(kept: &[Kept]) -> u64 {
    kept.iter().flat_map(|k| k.segments()).map(|s| s.blocks() as u64).sum()
}

#[test]
fn a_question_reads_only_what_it_needs() {
    let (log, mut m, kept) = plain();
    let right = Right::new(7, &Kind::ALL, &[0]);
    let how = Count { by: [Some(Field::Device), None, None], sum: None, distinct: None, order: Order::Key };
    let side = Side { kinds: &[Kind::Flow], tests: &[] };
    let base = Ask { right, which: ALL, how, side, within: 1, places: 9, budget: 100_000 };
    let all = blocks(&kept);
    // what `Run::count` says it would read
    let need = |which: Which| {
        let segments: Vec<Vec<Segment>> = kept.iter().map(|k| k.segments()).collect();
        let chapters: Vec<Chapter> = kept.iter().zip(&segments).map(|(k, s)| Chapter { tenant: k.tenant, sources: k.sources, from: k.from, to: k.to, first: k.first, segments: s, notes: &k.notes, end: k.end }).collect();
        match Run::count::<()>(Source::new(&log, &chapters, &mut memory()), right, &which, how, &mut [Group::default(); 9], &mut [], KEY, 0) {
            Err(Stop::Pages(n)) => n,
            other => panic!("{:?}", other.err()),
        }
    };
    let t = |field, low, high, not| [Test { field, low, high, not }];
    let flow = Which { kinds: &[Kind::Flow], ..ALL };
    let last = 1; // the page of the log that no chapter has
    let of_flow = need(flow) - last;
    assert_eq!((need(ALL) - last, of_flow * 5), (all, all), "the other kinds are left out");
    assert!(of_flow >= 2);
    assert_eq!(need(Which { from: 5_000, ..flow }), last, "too late for any block");
    assert_eq!(need(Which { to: 1_001, ..flow }), last);
    assert!((1..of_flow).contains(&(need(Which { to: 1_002, ..flow }) - last)));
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
    ] {
        assert_eq!(need(Which { tests: &tests, ..flow }) - last, if skipped { 0 } else { of_flow }, "{tests:?}");
        let q = Ask { which: Which { tests: &tests, ..flow }, ..base };
        assert_eq!(ask(&q, &log, &mut m, Some(&kept)).0, ask(&q, &log, &mut m, None).0);
    }
    // for pairs a segment stays when either half may be in it
    let (none, tests) = (t(Field::Device, 77, 77, false), t(Field::Device, 1_000, 1_000, false));
    for (a, b) in [(&none, &tests), (&tests, &none), (&none, &none)] {
        let q = Ask { which: Which { kinds: &[Kind::Name], tests: b, ..ALL }, side: Side { kinds: &[Kind::Flow], tests: a }, within: 9_000, ..base };
        let ([.., got], [.., want]) = (ask(&q, &log, &mut m, Some(&kept)).0, ask(&q, &log, &mut m, None).0);
        assert_eq!(got, want);
    }
}

#[test]
fn chapters_that_do_not_fit_are_refused_or_told() {
    let (log, mut m, mut kept) = plain();
    let how = Count { by: [Some(Field::Device), None, None], sum: None, distinct: None, order: Order::Key };
    let side = Side { kinds: &[Kind::Flow], tests: &[] };
    let base = Ask { right: Right::new(7, &Kind::ALL, &[0]), which: ALL, how, side, within: 1, places: 9, budget: 100_000 };
    let mut say = |q: &Ask, kept: &[Kept]| ask(q, &log, &mut m, Some(kept)).0.map(|s| s.map(|(a, _)| (a.events, a.damaged, a.older_gone)));
    let events = 300 * 5;
    assert_eq!(say(&base, &kept)[0], Ok((events, 0, false)));
    assert_eq!(say(&Ask { right: Right::new(8, &Kind::ALL, &[0]), ..base }, &kept), [Err(Stop::Right); 3], "of another tenant");
    assert_eq!(say(&Ask { right: Right::new(7, &Kind::ALL, &[0, 2]), ..base }, &kept), [Err(Stop::Right); 3], "losses of source 2 are not in it");
    assert_eq!(say(&Ask { right: Right::new(7, &Kind::ALL, &[]), ..base }, &kept)[0], Ok((events, 0, false)));
    let need = blocks(&kept) + 1;
    assert_eq!(say(&Ask { budget: need, ..base }, &kept)[0], Ok((events, 0, false)));
    assert_eq!(say(&Ask { budget: need - 1, ..base }, &kept)[0], Err(Stop::Pages(need)));
    // pages between two chapters are missing, and that is told
    let (from, mine) = (kept[1].from, kept[1].bytes.iter().map(|b| count_of(b)).sum::<u64>());
    kept[1].from += 3;
    assert_eq!(say(&base, &kept)[0], Ok((events, 3, false)));
    kept[1].from = from - 1;
    assert_eq!(say(&base, &kept), [Err(Stop::Question); 3], "a page twice");
    kept[1].from = kept[1].to + 1;
    assert_eq!(say(&base, &kept), [Err(Stop::Question); 3], "it ends before it begins");
    kept[1].from = from;
    // one that claims the last page too: every block is read all the same
    kept[1].to += 1;
    assert_eq!(say(&base, &kept)[0].unwrap().0, kept.iter().flat_map(|k| &k.bytes).map(|b| count_of(b)).sum::<u64>());
    kept[1].to -= 1;
    kept.swap(0, 1);
    assert_eq!(say(&base, &kept)[0], Err(Stop::Question), "the wrong way round");
    kept.swap(0, 1);
    // the first chapter is gone: older events are gone, and only then
    let first = kept.remove(0);
    assert_eq!(say(&base, &kept)[0], Ok((events - first.bytes.iter().map(|b| count_of(b)).sum::<u64>(), 0, true)));
    let begin = kept[0].first.unwrap();
    assert_eq!(say(&Ask { which: Which { from: begin, ..ALL }, ..base }, &kept)[0].unwrap().2, false);
    // a block that cannot be read is told, and the others are read
    let whole = kept[0].bytes[0].clone();
    let n = whole.len() - 1;
    let broken = (0..n).rev().find(|i| {
        let mut b = whole.clone();
        b[*i] ^= 0xff;
        Segment::open(&b).is_ok_and(|s| (0..s.blocks()).any(|k| s.read(k, &mut memory()).is_err()))
    });
    kept[0].bytes[0][broken.unwrap()] ^= 0xff;
    let got = say(&base, &kept)[0].unwrap();
    assert!(got.1 == 1 && got.0 < mine + 60, "{got:?}");
    // chapters that go further than the log
    kept[0].to = 9_999;
    assert_eq!(say(&base, &kept)[0], Err(Stop::Question));
}
fn count_of(bytes: &[u8]) -> u64 {
    let s = Segment::open(bytes).unwrap();
    (0..s.blocks()).map(|b| s.read(b, &mut memory()).unwrap().count() as u64).sum()
}

/// A page that is still being filled is not sealed, and nothing happens to the sealer.
#[test]
fn the_last_page_is_not_sealed() {
    let (log, mut m, _) = plain();
    let (mut b, end) = ([0; PAGE], log.pages().end);
    let mut s = Sealer::new(7, &[0], end - 2, None);
    let mut n = 0;
    s.page(&log, &mut m, &mut b, |_| n += 1, |_| ()).unwrap();
    assert!(n > 0);
    assert_eq!(s.page(&log, &mut m, &mut b, |_| panic!(), |_| panic!()), Err(LogError::Size));
    assert_eq!(s.end(&[], &[]).to, end - 1);
    let mut gone = Sealer::new(7, &[0], 0, None);
    let (short, mut m) = both(&mut Rng(3), RING).into_iter().nth(1).unwrap();
    assert!(short.pages().start > 0);
    assert_eq!(gone.page(&short, &mut m, &mut b, |_| panic!(), |_| panic!()), Err(LogError::Size), "that page is gone");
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
            s.page(&log, &mut m, &mut b, |_| (), |n| notes.push(n)).unwrap();
        }
        (s.end(&[], &[]), notes)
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
        let kept = seal(&whole, &mut all, 7, 0, &[start - 2], MOST);
        // a log whose two pages cannot be read says the same
        for p in [start - 2, start - 1] {
            all.0.get_mut(&(1 + p)).unwrap()[20] ^= 0x55;
        }
        let mut tests = vec![];
        let q = Ask { which: Which { kinds: &[Kind::Flow], ..ALL }, ..random(&mut r, &mut tests, &[Kind::Flow], 7) };
        let (want, got) = (ask(&q, &whole, &mut all, None).0, ask(&q, &log, &mut m, Some(&kept)).0);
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
    let kept = seal(&log, &mut m, 7, 0, &ends, MOST);
    println!("seal: {:.0} ns an event", at.elapsed().as_nanos() as f64 / EVENTS as f64);
    let how = Count { by: [Some(Field::Body(1)), None, None], sum: Some(3), distinct: None, order: Order::Count };
    let all = Which { kinds: &[Kind::Flow], ..ALL };
    let device = |d: u64| [Test { field: Field::Device, low: d, high: d, not: false }];
    let (one, none) = (device(0x4000_0000), device(5));
    let segments: Vec<Vec<Segment>> = kept.iter().map(|k| k.segments()).collect();
    let chapters: Vec<Chapter> = kept.iter().zip(&segments).map(|(k, s)| Chapter { tenant: 7, sources: k.sources, from: k.from, to: k.to, first: k.first, segments: s, notes: &k.notes, end: k.end }).collect();
    for (name, which) in [("everything", all), ("one device", Which { tests: &one, ..all }), ("a device that is not there", Which { tests: &none, ..all }), ("the last tenth", Which { from: 1_000_000 + EVENTS * 90, ..all })] {
        let mut said = vec![];
        for sealed in [false, true] {
            let (mut c, mut table, mut steps, mut best) = (memory(), [Group::default(); 16], 0, f64::MAX);
            for _ in 0..5 {
                let at = std::time::Instant::now();
                let source = if sealed { Source::new(&log, &chapters, &mut c) } else { (&log).into() };
                steps = 0;
                let a = go(Run::count(source, Right::new(7, &Kind::ALL, &[0]), &which, how, &mut table, &mut [], KEY, LONG), &log, &mut m, &mut steps).unwrap();
                best = best.min(at.elapsed().as_secs_f64() * 1e3);
                said.push((a, table));
            }
            println!("{name}, {}: {best:.2} ms, {steps} steps", if sealed { "chapters" } else { "log" });
        }
        assert!(said.iter().all(|s| *s == said[0]));
    }
}

#[derive(Default)]
struct Disk(BTreeMap<(u64, u64), Page>);
impl Shelf for Disk {
    type Error = ();
    fn get(&mut self, thing: u64, page: u64, out: &mut Page) -> Result<bool, ()> {
        Ok(self.0.get(&(thing, page)).map(|p| *out = *p).is_some())
    }
    fn put(&mut self, thing: u64, page: u64, from: &Page) -> Result<(), ()> {
        self.0.insert((thing, page), *from);
        Ok(())
    }
    fn remove(&mut self, thing: u64) -> Result<(), ()> {
        self.0.retain(|k, _| k.0 != thing);
        Ok(())
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, ()> {
        Ok(self.0.range((thing + 1, 0)..).next().map(|(k, _)| k.0))
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}
type Shelved = Catalogue<200>;

/// Seal every full page that is in no chapter, for both tenants, and let the log go on.
fn put_away(c: &mut Shelved, d: &mut Disk, log: &mut Log, m: &mut Mem) {
    let to = log.pages().end.saturating_sub(1);
    if to <= c.sealed() {
        return;
    }
    let mut b = [0; PAGE];
    let mut made = vec![];
    for tenant in [7, 8] {
        let before = c.rows().iter().rev().find(|r| r.tenant == tenant).map(|r| (r.to, r.end));
        let mut s = Sealer::new(tenant, &[0, 1], c.sealed(), before);
        let (mut events, mut notes, mut parts) = (vec![], vec![], vec![]);
        for _ in c.sealed()..to {
            s.page(log, m, &mut b, |e| events.push(e), |n| notes.push(n)).unwrap();
        }
        for k in Kind::ALL {
            let of: Vec<Numbered> = events.iter().filter(|e| e.saved.event.kind == k).copied().collect();
            if !of.is_empty() {
                let mut out = vec![0; room(of.len())];
                let used = write(&of, &mut vec![0; of.len()], &mut out).unwrap();
                parts.push(out[..used].to_vec());
            }
        }
        let parts: Vec<&[u8]> = parts.iter().map(|p| &p[..]).collect();
        let mut out = vec![0; 1 << 20];
        let used = write_body(&parts, &notes, &mut out).unwrap();
        out.truncate(used);
        made.push((s.end(&[], &[]), out));
    }
    let new: Vec<(Chapter, &[u8])> = made.iter().map(|(c, b)| (*c, &b[..])).collect();
    c.add(d, None, &new).unwrap();
    log.hold(c.sealed());
}

/// Events come, the short log is held, chapters go to a disk and come back, everything starts anew now and then: the answers are
/// those of a log that keeps all.
#[test]
fn from_the_intake_to_the_disk_and_back() {
    let mut r = Rng(77);
    let (mut held, mut chapters_read, mut some) = (0, 0, 0);
    for round in 0..60 {
        let (mut x, mut m, mut d) = (Mem::default(), Mem::default(), Disk::default());
        let mut whole = Log::open(&mut x, WHOLE).unwrap();
        let mut log = Log::open(&mut m, RING).unwrap();
        let mut c = Box::new(Shelved::open(&mut d, 10_000, None).unwrap());
        log.hold(c.sealed());
        let mut i = [Intake::<64>::new(), Intake::<64>::new()];
        let (mut seq, mut start, mut now, mut base) = ([0u64; 2], 1, 0, 1_000);
        for _ in 0..40 {
            if r.below(9) == 0 {
                whole = Log::open(&mut x, WHOLE).unwrap();
                log = Log::open(&mut m, RING).unwrap();
                c = Box::new(Shelved::open(&mut d, 10_000, None).unwrap());
                log.hold(c.sealed());
                i = [Intake::new(), Intake::new()];
                (seq, start, now, base) = ([0; 2], start + 1, 0, base + now + r.below(500));
            }
            for _ in 0..r.below(60) {
                now += r.below(9);
                let s = r.below(2) as usize;
                seq[s] += 1 + u64::from(r.below(15) == 0);
                let e = Event { kind: Kind::ALL[r.below(5) as usize], schema: 1, clock: Clock::Network, start, seq: seq[s], occurred: base + now, device: r.below(6) as u32, body: std::array::from_fn(|_| r.below(4) as u32 * 5) };
                for i in &mut i {
                    i.take(&Writer::new(s as u8, 7 + s as u16, true, &Kind::ALL), &e.write(), now);
                }
            }
            whole.save(&mut x, &mut i[0], now).unwrap();
            match log.save(&mut m, &mut i[1], now) {
                Err(LogError::Held) => {
                    held += 1;
                    put_away(&mut c, &mut d, &mut log, &mut m);
                    log.save(&mut m, &mut i[1], now).unwrap();
                }
                other => drop(other.unwrap()),
            }
            if r.below(12) == 0 {
                put_away(&mut c, &mut d, &mut log, &mut m);
            }
        }
        assert!(log.pages().start <= c.sealed());
        for tenant in [7, 8] {
            let kept: Vec<Kept> = c.rows().iter().filter(|r| r.tenant == tenant).map(|row| {
                let mut out = vec![0; row.len as usize];
                let body = Body::open(c.read(&mut d, row, &mut out).unwrap()).unwrap();
                let notes: Vec<Note> = body.notes().map(|n| n.unwrap()).collect();
                let segments: Vec<Segment> = body.segments().map(|s| s.unwrap()).collect();
                let c = row.chapter(&segments, &notes);
                Kept { tenant, sources: c.sources, from: c.from, to: c.to, first: c.first, end: c.end, bytes: segments.iter().map(|s| s.bytes().to_vec()).collect(), notes: c.notes.to_vec() }
            }).collect();
            chapters_read += kept.len();
            for kinds in [&Kind::ALL[..], &Kind::ALL[1..2], &Kind::ALL[1..2]] {
                let mut tests = vec![];
                let q = random(&mut r, &mut tests, kinds, tenant);
                let (want, got) = (ask(&q, &whole, &mut x, None).0, ask(&q, &log, &mut m, Some(&kept)).0);
                assert_eq!(got, want, "round {round}");
                some += u64::from(want[0].as_ref().unwrap().0.events > 0);
            }
        }
    }
    println!("held {held} times, {chapters_read} chapters read, {some} answers with events");
    assert!(held > 100 && some > 100);
}
