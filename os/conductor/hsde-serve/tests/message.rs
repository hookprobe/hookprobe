// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The messages between a program and the service: one form each, and an answer in pieces is the answer.
#[path = "../../hsde-store/tests/world/mod.rs"]
mod world;
use hsde_query::*;
use hsde_serve::message::*;
use hsde_serve::*;
use hsde_store::intake::{BODY, Clock, Event, Kind};
use hsde_store::log::Saved;
use hsde_store::segment::Numbered;
use hsde_trust::{Caller, No, Role};
use world::Rng;

const ANNA: Caller = Caller { tenant: 1, person: 5, role: Role::Analyst };

fn pick<T: Copy>(r: &mut Rng, of: &[T]) -> T {
    of[r.below(of.len() as u64) as usize]
}
fn field(r: &mut Rng) -> Field {
    let i = r.below(8) as u8;
    pick(r, &[Field::Kind, Field::Device, Field::Observed, Field::Body(i), Field::Joined(i % 4)])
}
/// Any question, with all its parts; `f` sees it.
fn any(r: &mut Rng, f: impl FnOnce(&Question)) {
    fn tests(r: &mut Rng) -> Vec<Test> {
        (0..r.below(5)).map(|_| Test { field: field(r), low: r.below(9), high: u64::MAX - r.below(9), not: r.below(2) == 1 }).collect()
    }
    fn kinds(r: &mut Rng) -> Vec<Kind> {
        Kind::ALL.into_iter().filter(|_| r.below(2) == 1).collect()
    }
    let (k1, k2, t1, t2) = (kinds(r), kinds(r), tests(r), tests(r));
    let rows: Vec<Vec<(u32, u32)>> = (0..r.below(5)).map(|_| (0..r.below(6) as u32).map(|i| (i, i + 1)).collect()).collect();
    let tables: Vec<Table> = rows.iter().map(|rows| Table { field: field(r), rows }).collect();
    let some = |r: &mut Rng| (r.below(2) == 1).then(|| if r.below(3) == 0 { Field::Step(1 + r.below(1 << 40)) } else { field(r) });
    let count = Count { by: [some(r), some(r), some(r)], sum: (r.below(2) == 1).then_some(r.below(8) as u8), distinct: some(r), order: pick(r, &[Order::Count, Order::Sum, Order::Distinct, Order::Last, Order::Key]) };
    let what = match r.below(3) {
        0 => What::Count(count),
        1 => What::List,
        _ => What::Pairs { first: Side { kinds: &k1, tests: &t1 }, within: r.below(1 << 50) },
    };
    f(&Question { what, which: Which { from: r.below(1 << 60), to: r.below(1 << 60), kinds: &k2, tests: &t2 }, tables: &tables });
}

#[test]
fn a_question_arrives_as_it_was_and_has_one_form() {
    let mut r = Rng(1);
    for _ in 0..3_000 {
        let id = r.below(1 << 60);
        let flip = (r.below(1 << 30) as usize, 1 << r.below(8));
        any(&mut r, |q| {
            let (mut b, mut rows) = ([0xee; 1_000], [(7, 7); 20]);
            let n = ask(id, q, &mut b).unwrap();
            let Some(Request::Ask { id: got, question }) = read(&b[..n], &mut rows) else { panic!("{q:?}") };
            assert_eq!((got, format!("{:?}", question.question())), (id, format!("{q:?}")));
            // without the room for it there is no message, and no part of one is taken for it
            assert_eq!(ask(id, q, &mut vec![0; n - 1]), None);
            assert!(read(&b[..n - 1], &mut [(0, 0); 20]).is_none() && read(&b[..n + 1], &mut [(0, 0); 20]).is_none());
            let need: usize = q.tables.iter().map(|t| t.rows.len()).sum();
            assert!(read(&b[..n], &mut vec![(0, 0); need]).is_some() && (need == 0 || read(&b[..n], &mut vec![(0, 0); need - 1]).is_none()));
            // one bit: refused, or another question with exactly these bytes
            b[flip.0 % n] ^= flip.1;
            if let Some(Request::Ask { id, question }) = read(&b[..n], &mut rows) {
                let mut again = [0; 1_000];
                assert_eq!(ask(id, &question.question(), &mut again), Some(n));
                assert_eq!(again[..n], b[..n]);
            }
        });
    }
}

#[test]
fn what_no_question_can_have() {
    let which = Which { from: 0, to: 9, kinds: &[Kind::Flow], tests: &[] };
    let list = Question { what: What::List, which, tables: &[] };
    let (mut b, mut rows) = ([0; 1_000], [(0, 0); 9]);
    let test = Test { field: Field::Device, low: 1, high: 1, not: false };
    let table = Table { field: Field::Device, rows: &[] };
    let step = [Test { field: Field::Step(5), ..test }];
    for q in [
        Question { which: Which { tests: &[test; 5], ..which }, ..list },
        Question { which: Which { tests: &step, ..which }, ..list },
        Question { what: What::Pairs { first: Side { kinds: &[], tests: &[test; 5] }, within: 1 }, ..list },
        Question { tables: &[table; 5], ..list },
        Question { tables: &[Table { field: Field::Step(5), rows: &[] }], ..list },
        Question { what: What::Count(Count { by: [None; 3], sum: Some(255), distinct: None, order: Order::Key }), ..list },
    ] {
        assert_eq!(ask(1, &q, &mut b), None, "{q:?}");
    }
    // each place that has to be zero, or has no such value
    let n = ask(1, &list, &mut b).unwrap();
    assert_eq!(n, 112);
    for (at, bad) in [(0, 2), (1, 3), (1, 0), (2, 1), (7, 1), (16, 0), (16, 4), (17, 64), (18, 5), (19, 1), (20, 1), (21, 5), (22, 1), (23, 1), (40, 1), (48, 1), (50, 1), (96, 2)] {
        let was = std::mem::replace(&mut b[at], bad);
        assert!(read(&b[..n], &mut rows).is_none(), "{at} {bad}");
        b[at] = was;
    }
    assert!(read(&b[..n], &mut rows).is_some());
    // four tests, and five of them said
    let n = ask(1, &Question { which: Which { tests: &[test; 4], ..which }, ..list }, &mut b).unwrap();
    assert!(read(&b[..n], &mut rows).is_some());
    b[18] = 5;
    assert!(read(&b[..n], &mut rows).is_none());
    let m = more(9, 40);
    assert!(matches!(read(&m, &mut rows), Some(Request::More { id: 9, first: 40 })));
    assert!(read(&m[..23], &mut rows).is_none() && read(&[&m[..], &[0]].concat(), &mut rows).is_none());
}

fn saved(n: u64) -> Numbered {
    let event = Event { kind: Kind::Flow, schema: 1, clock: Clock::Network, start: 3, seq: n + 1, occurred: 1_000 + n, device: 4, body: [n as u32; BODY] };
    Numbered { number: n, saved: Saved { event, source: 2, tenant: 1, observed: n % 2 == 0, received: n * 7 } }
}
fn answer(rows: usize) -> Answer {
    Answer { rows, groups: 1, events: 2, own_clock: 3, undated: 4, nameless: 5, lost: 6, lost_undated: 7, above: 8, restarts: 9, damaged: 10, older_gone: true, upto: 11 }
}
/// All rows, piece by piece as a program would ask for them, and how many pieces.
fn gather(k: &Kept, want: Answer, room: usize) -> (Vec<OneRow>, usize) {
    let (mut all, mut first, mut pieces) = (vec![], 0, 0);
    loop {
        let mut b = vec![0xee; room];
        let n = k.piece(&ANNA, 77, first, 5, 1_000, &mut b).unwrap();
        let Some(Response::Piece(p)) = response(&b[..n]) else { panic!() };
        assert_eq!((p.id, p.first, p.answer, p.passes, p.again), (77, first, want, 2, 1));
        assert!(response(&b[..n - 1]).is_none());
        all.extend(p.rows());
        pieces += 1;
        match p.next() {
            Some(next) => first = next,
            None => return (all, pieces),
        }
    }
}

#[test]
fn the_pieces_are_the_answer() {
    let events: Vec<Option<Numbered>> = (0..50).map(|n| Some(saved(n))).collect();
    let groups: Vec<Group> = (0..50).map(|n| Group { key: [n, 2, 3], count: 4, sum: 5, distinct: 6, first: 7, last: 8 }).collect();
    let point = |n| Some(Point { at: n, source: n as u8, start: 9, seq: n + 1 });
    let pairs: Vec<Pair> = (0..50).map(|n| Pair { device: 6, first: point(n), then: point(n + 1) }).collect();
    let want = [groups.iter().map(|g| OneRow::Group(*g)).collect::<Vec<_>>(), events.iter().map(|e| OneRow::Event(e.unwrap())).collect(), pairs.iter().map(|p| OneRow::Pair(*p)).collect()];
    for len in [0, 1, 49, 50] {
        for (rows, want, size) in [(Rows::Groups(&groups[..len]), &want[0], GROUP), (Rows::Events(&events[..len]), &want[1], EVENT), (Rows::Pairs(&pairs[..len]), &want[2], PAIR)] {
            let k = Kept::new(Reply { answer: answer(len), rows, passes: 2, again: 1, mark: 5 }, ANNA, 77, 1_000);
            for (room, each) in [(HEAD + size, 1), (HEAD + 7 * size - 1, 6), (HEAD + 60 * size, 60)] {
                let (all, pieces) = gather(&k, answer(len), room);
                assert_eq!(all, want[..len]);
                assert_eq!(pieces, len.div_ceil(each).max(1));
            }
            // no row fits: said, and not an empty piece for ever
            let small = k.piece(&ANNA, 77, 0, 5, 1_000, &mut vec![0; HEAD + size - 1]);
            assert_eq!(small, if len == 0 { Ok(HEAD) } else { Err(Why::Broken) });
            assert_eq!(k.piece(&ANNA, 77, len as u64 + 1, 5, 1_000, &mut [0; 4_000]), Err(Why::Question));
        }
    }
    assert_eq!(LEAST, HEAD + GROUP.max(EVENT).max(PAIR));
}

/// The rest of an answer is for the one who asked, for a minute, and only while nobody in it can have been erased.
#[test]
fn who_gets_the_rest() {
    let events = [Some(saved(1)), Some(saved(2))];
    let k = Kept::new(Reply { answer: answer(2), rows: Rows::Events(&events), passes: 1, again: 0, mark: 5 }, ANNA, 77, 1_000);
    let ask = |who, id, mark, up| k.piece(&who, id, 1, mark, up, &mut [0; 400]).err();
    assert_eq!([ask(ANNA, 77, 5, 1_000), ask(ANNA, 77, 5, 999 + HOLD)], [None, None]);
    for (who, id, mark, up) in [
        (Caller { tenant: 2, ..ANNA }, 77, 5, 1_000),
        (Caller { person: 6, ..ANNA }, 77, 5, 1_000),
        (Caller { role: Role::Viewer, ..ANNA }, 77, 5, 1_000),
        (ANNA, 78, 5, 1_000),
        (ANNA, 77, 6, 1_000),
        (ANNA, 77, 5, 1_000 + HOLD),
    ] {
        assert_eq!(ask(who, id, mark, up), Some(Why::Gone));
    }
}

#[test]
fn reasons_and_answers_that_are_none() {
    type R = Refused<&'static str>;
    let all: [(R, Option<(Why, u64)>); 16] = [
        (Refused::No(No::Question), Some((Why::Question, 0))),
        (Refused::No(No::Role), Some((Why::Right, 0))),
        (Refused::No(No::Often), Some((Why::Often, 0))),
        (Refused::No(No::Unrecorded), Some((Why::Later, 0))),
        (Refused::Stop(Stop::Question), Some((Why::Question, 0))),
        (Refused::Stop(Stop::Right), Some((Why::Right, 0))),
        (Refused::Stop(Stop::Pages(900)), Some((Why::Pages, 900))),
        (Refused::Stop(Stop::Memory(8)), Some((Why::Broken, 0))),
        (Refused::Stop(Stop::Groups), Some((Why::Groups, 0))),
        (Refused::Stop(Stop::Store("disk 3")), Some((Why::Broken, 0))),
        (Refused::Stop(Stop::Older), Some((Why::Broken, 0))),
        (Refused::Stop(Stop::Ended), Some((Why::Broken, 0))),
        (Refused::Busy, Some((Why::Later, 0))),
        (Refused::Erased, Some((Why::Later, 0))),
        (Refused::Down, Some((Why::Later, 0))),
        (Refused::Left, None),
    ];
    for (r, want) in all {
        assert_eq!(Why::of(&r), want);
        let Some((w, n)) = want else { continue };
        let b = refuse(7, w, n);
        assert!(matches!(response(&b), Some(Response::Refused { id: 7, why, number }) if (why, number) == (w, n)));
        assert!(response(&b[..23]).is_none() && response(&[&b[..], &[0]].concat()).is_none());
    }
    // a number with a reason that has none is not sent
    assert_eq!(refuse(7, Why::Right, 9), refuse(7, Why::Right, 0));
    let mut b = refuse(7, Why::Gone, 0);
    b[16] = 1;
    assert!(response(&b).is_none());
    (b[16], b[4]) = (0, 1);
    assert!(response(&b).is_none());
    b[4] = 0;
    assert!(response(&b).is_some());

    let events = [Some(saved(1)), Some(saved(2))];
    let k = Kept::new(Reply { answer: answer(2), rows: Rows::Events(&events), passes: 1, again: 0, mark: 5 }, ANNA, 77, 0);
    let mut b = [0; 400];
    let n = k.piece(&ANNA, 77, 0, 5, 0, &mut b).unwrap();
    assert_eq!(n, HEAD + 2 * EVENT);
    // version, sort, a flag, a zero, rows, first, all, zeros, an event of no kind, observed, a zero
    for (at, bad) in [(0, 0), (1, 4), (1, 1), (2, 2), (3, 1), (4, 1), (4, 3), (16, 1), (24, 1), (44, 1), (128, 1), (HEAD, 9), (HEAD + 81, 2), (HEAD + 84, 1)] {
        let was = std::mem::replace(&mut b[at], bad);
        assert!(response(&b[..n]).is_none(), "{at} {bad}");
        b[at] = was;
    }
    assert!(response(&b[..n]).is_some());
    // empty before the end: it would be asked for again and again
    b[4] = 0;
    assert!(response(&b[..HEAD]).is_none());
    b[16] = 2;
    assert!(response(&b[..HEAD]).is_some());
    b[1] = 4;
    assert!(response(&b[..HEAD]).is_none());

    let point = Some(Point { at: 1, source: 1, start: 1, seq: 1 });
    let pairs = [Pair { device: 6, first: point, then: point }];
    let k = Kept::new(Reply { answer: answer(1), rows: Rows::Pairs(&pairs), passes: 1, again: 0, mark: 5 }, ANNA, 77, 0);
    let n = k.piece(&ANNA, 77, 0, 5, 0, &mut b).unwrap();
    assert!(response(&b[..n]).is_some());
    b[HEAD + 7] = 1;
    assert!(response(&b[..n]).is_none());
}
