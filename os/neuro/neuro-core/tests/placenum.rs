// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg(feature = "graphtab")]
//! The table of lasting numbers against a plain list. `Plain` shares no code with it.
use neuro_core::placenum::*;
use std::collections::{BTreeMap, BTreeSet};

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}
struct Mem(Vec<Row>, Vec<u32>, Vec<u32>, Vec<Device>);
impl Mem {
    fn new(rows: usize, index: usize, devices: usize) -> Mem {
        Mem(vec![Row::FREE; rows], vec![7; index], vec![7; index], vec![Device::default(); devices])
    }
    fn table(&mut self, limits: Limits, mark: u32) -> Places<'_> {
        Places::new(&mut self.0, &mut self.1, &mut self.2, &mut self.3, limits, 99, mark).unwrap()
    }
}
fn key(n: u64) -> Key {
    let mut k = [0; 16];
    k[8..].copy_from_slice(&n.to_be_bytes());
    k
}
const WIDE: Limits = Limits { day: [u32::MAX; 2], share: u32::MAX };
fn num(g: Given) -> u32 {
    match g {
        Given::Number { number, .. } => number,
        Given::Unknown(w) => panic!("{w:?}"),
    }
}
const A: Kind = Kind::Address;

#[derive(Clone, Debug)]
struct P {
    number: u32,
    by: Option<u32>,
    users: BTreeSet<u32>,
    last: u32,
}

/// Random use, ageing, erasing, reserving and restarts, step by step beside a plain map.
#[test]
fn the_same_as_a_plain_list() {
    let mut took_row = 0;
    for seed in 0..120 {
        let mut r = Rng(seed);
        let limits = Limits { day: [6, 4], share: 12 };
        let (mut m, mut m2) = (Mem::new(40, 128, 6), Mem::new(40, 128, 6));
        let mut t = m.table(limits, 1);
        let mut other = Some(&mut m2);
        let mut plain: BTreeMap<(bool, u64), P> = BTreeMap::new();
        let (mut new, mut next, mut mark, mut day, mut none) = (BTreeMap::<(u32, bool), u32>::new(), 1, 1, 20_000, [0u64; 4]);
        let mut ever = BTreeSet::new();
        for step in 0..1500 {
            match r.below(100) {
                0..=2 => {
                    day += 1;
                    new.clear();
                }
                3 => {
                    let oldest = day - r.below(4) as u32;
                    let (mut gone, mut want) = (vec![], vec![]);
                    t.expire(oldest, |n| gone.push(n));
                    plain.retain(|_, p| p.last >= oldest || { want.push(p.number); false });
                    gone.sort();
                    want.sort();
                    assert_eq!(gone, want);
                }
                4 => {
                    // one device, or two that go together
                    let go: BTreeSet<u32> = (0..1 + r.below(2)).map(|_| r.below(6) as u32).filter(|d| *d != 0).collect();
                    let (mut gone, mut want) = (vec![], vec![]);
                    // the events of a place may have gone for some of its users
                    let left: BTreeSet<u32> = plain.values().filter(|p| p.users.iter().any(|u| !go.contains(u)) && r.below(4) != 0).map(|p| p.number).collect();
                    left.iter().for_each(|n| t.keep(*n));
                    t.keep(next);
                    t.erase(|d| go.contains(&d), |n| gone.push(n));
                    plain.retain(|_, p| {
                        let shared = p.by.is_none() || p.users.len() > 1 || p.users.contains(&0);
                        let theirs = p.by.is_some_and(|b| go.contains(&b));
                        if (theirs || shared) && !left.contains(&p.number) {
                            want.push(p.number);
                            return false;
                        }
                        if theirs {
                            p.by = None;
                        }
                        let w = t.place(p.number).unwrap();
                        assert_eq!((w.by, w.kept), (p.by.unwrap_or(u32::MAX), false));
                        true
                    });
                    new.retain(|k, _| !go.contains(&k.0));
                    for v in [&mut gone, &mut want] { v.sort() }
                    assert_eq!(gone, want);
                }
                5..=9 => {
                    if let Some(to) = t.reserve(8, 20) {
                        assert!(mark - next < 8 && to == next + 20);
                        t.reserved(to);
                        mark = to;
                    } else {
                        assert!(mark - next >= 8);
                    }
                }
                10 if step > 700 && other.is_some() => {
                    // the power fails: everything saved comes back, numbers go on at the mark. Each place comes from up to three
                    // chapters, in any order, and only one of them has all that was known; the rest comes from an event
                    let rows: Vec<Row> = plain.values().map(|p| *t.place(p.number).unwrap()).collect();
                    t = other.take().unwrap().table(limits, mark);
                    let mut saved: Vec<(u64, Row)> = vec![];
                    for w in &rows {
                        let event = w.by != 0 && w.by != u32::MAX && r.below(4) == 0;
                        let one = if event { Row { last: w.last - 1, shared: false, ..*w } } else { *w };
                        saved.push((r.below(1 << 30), one));
                        for _ in 0..r.below(3) {
                            // before: another device had not used it yet, and nobody was erased
                            let by = if w.by == u32::MAX { 1 + r.below(5) as u32 } else { w.by };
                            saved.push((r.below(1 << 30), Row { by, last: w.last - r.below(5) as u32 - 1, shared: false, ..*w }));
                        }
                    }
                    saved.sort_by_key(|s| s.0);
                    for (_, w) in &saved { assert!(t.restore(*w, |_| false)) }
                    for w in &rows {
                        if w.by != 0 && w.by != u32::MAX {
                            assert!(t.used(w.number, if w.shared { w.by + 1 } else { w.by }, w.last) && t.used(w.number, w.by, 0));
                        }
                        assert_eq!(t.place(w.number), Some(w));
                    }
                    assert!(!t.used(next, 1, day) && !t.used(0, 1, day));
                    (next, none) = (mark, [0; 4]);
                    new.clear();
                }
                _ => {
                    let (name, k, d) = (r.below(3) == 0, r.below(60), r.below(6) as u32);
                    let got = t.number(if name { Kind::Name } else { A }, &key(k), d, day);
                    if let Some(p) = plain.get_mut(&(name, k)) {
                        let shared = |p: &P| p.by.is_none() || p.users.len() > 1 || p.users.contains(&0);
                        let before = (shared(p), p.last + AGAIN);
                        p.users.insert(d);
                        p.last = day;
                        assert_eq!(got, Given::Number { number: p.number, save: before.0 != shared(p) || before.1 < day, instead: 0 });
                    } else {
                        let held = plain.values().filter(|p| p.by == Some(d)).count();
                        let n = new.entry((d, name)).or_default();
                        // the last days of all that could make room: the oldest one goes, if it is old enough
                        let oldest = plain.values().filter(|p| held < 12 || p.by == Some(d)).map(|p| p.last).min().unwrap_or(day);
                        let instead = held >= 12 || plain.len() == 40;
                        let why = if *n >= [6, 4][name as usize] { Some(Why::Day) } else if next == mark { Some(Why::Reserve) } else if !instead || oldest + FRESH < day { None } else if held >= 12 { Some(Why::Share) } else { Some(Why::Full) };
                        match why {
                            Some(w) => {
                                none[w as usize] += 1;
                                assert_eq!(got, Given::Unknown(w));
                            }
                            None => {
                                let Given::Number { number, save: true, instead: took } = got else { panic!("{got:?}") };
                                assert_eq!((number, took != 0), (next, instead));
                                if instead {
                                    took_row += 1;
                                    let (k, p) = plain.iter().find(|(_, p)| p.number == took).unwrap();
                                    assert!(p.last == oldest && (held < 12 || p.by == Some(d)));
                                    let k = *k;
                                    plain.remove(&k);
                                }
                                assert!(ever.insert(next), "a number given twice");
                                plain.insert((name, k), P { number: next, by: Some(d), users: [d].into(), last: day });
                                (*n, next) = (*n + 1, next + 1);
                            }
                        }
                    }
                }
            }
            assert_eq!((t.len(), t.is_empty(), t.unknown(), t.highest()), (plain.len(), plain.is_empty(), none, next - 1));
            for ((name, k), p) in &plain {
                let w = t.place(p.number).unwrap();
                assert_eq!((w.key, w.kind == Kind::Name, w.last), (key(*k), *name, p.last));
            }
            assert!(t.place(0).is_none() && t.place(next).is_none());
        }
        for n in &ever { assert_eq!(t.place(*n).is_some(), plain.values().any(|p| p.number == *n)) }
    }
    assert!(took_row > 1000, "{took_row}");
}

/// A device that scans every day of a year stays inside its share, and the others go on.
#[test]
fn a_scanner_does_not_fill_it() {
    let mut m = Mem::new(4000, 8192, 8);
    let mut t = m.table(Limits { day: [100, 50], share: 1000 }, 1);
    t.reserved(u32::MAX);
    let mut n = 1 << 32;
    for day in 0..365 {
        for _ in 0..500 {
            n += 1;
            t.number(A, &key(n), 1, day);
        }
        for d in 2..6 { assert!(num(t.number(A, &key((day as u64) << 8 | d as u64), d, day)) > 0) }
    }
    // its own oldest rows make room for its new ones, and nobody else's do
    assert_eq!(t.unknown(), [365 * 400, 0, 0, 0]);
    assert_eq!(t.len(), 1000 + 4 * 365);
}

/// Two that help each other do not get past the share, and a flood of devices does not crash it.
#[test]
fn no_way_around_the_share() {
    let mut m = Mem::new(100, 256, 3);
    let mut t = m.table(Limits { share: 10, ..WIDE }, 1);
    t.reserved(1000);
    for k in 0..50 {
        t.number(A, &key(k), 1, 5);
        t.number(A, &key(k), 2, 5);
    }
    assert_eq!((t.len(), t.unknown()), (20, [0, 40 + 30, 0, 0]));
    for d in 3..50 { t.number(A, &key(1000 + d as u64), d, 5); }
    assert_eq!((t.len(), t.unknown()[2]), (21, 46));
    // the next day an entry that holds nothing is free again; none is here
    assert_eq!(t.number(A, &key(5000), 60, 6), Given::Unknown(Why::Full));
    assert_eq!(t.number(A, &key(5001), u32::MAX, 6), Given::Unknown(Why::Full));
    t.erase(|d| d == 1, |_| ());
    assert!(num(t.number(A, &key(5000), 60, 6)) > 0);
}

/// An entry of a device is given away only when it holds nothing and its day is over, or its limit for the day would begin again.
#[test]
fn an_entry_waits_for_the_next_day() {
    let mut m = Mem::new(8, 16, 1);
    let mut t = m.table(Limits { day: [1, 1], share: 8 }, 1);
    t.reserved(100);
    t.number(A, &key(1), 1, 5);
    t.expire(6, |_| ());
    assert_eq!(t.number(A, &key(2), 1, 5), Given::Unknown(Why::Day));
    assert_eq!(t.number(A, &key(2), 2, 5), Given::Unknown(Why::Full));
    assert_eq!(num(t.number(A, &key(2), 2, 6)), 2);
}

#[test]
fn what_makes_no_sense_is_refused() {
    let bad = |rows, a, b, d, mark| Places::new(&mut vec![Row::FREE; rows], &mut vec![0; a], &mut vec![0; b], &mut vec![Device::default(); d], WIDE, 0, mark).is_err();
    assert!(bad(0, 8, 8, 1, 1) && bad(4, 7, 8, 1, 1) && bad(4, 8, 4, 1, 1) && bad(4, 4, 8, 1, 1) && bad(4, 8, 8, 0, 1) && bad(4, 8, 8, 1, 0) && !bad(4, 8, 8, 1, 1));
    let mut m = Mem::new(2, 4, 1);
    let mut t = m.table(WIDE, 10);
    assert_eq!(t.number(A, &key(1), 1, 1), Given::Unknown(Why::Reserve));
    let row = Row { key: key(1), number: 9, by: 1, last: 3, kind: A, ..Row::FREE };
    for r in [Row { number: 0, ..row }, Row { number: 10, ..row }] { assert!(!t.restore(r, |_| false)) }
    assert!(t.restore(row, |_| false));
    assert!(!t.restore(Row { key: key(2), ..row }, |_| false), "one number, two places");
    assert!(t.restore(Row { number: 8, last: 5, ..row }, |_| false) && t.place(8).is_none() && t.place(9).unwrap().last == 3, "an older number of the same place");
    assert!(!t.restore(Row { key: key(2), number: 7, by: 2, ..row }, |_| false), "no room for the device");
    assert!(t.restore(Row { key: key(2), number: 7, by: u32::MAX, ..row }, |_| false));
    assert!(!t.restore(Row { key: key(3), number: 6, ..row }, |_| false), "full");
    // a saved row that nobody holds, or that an unknown device brought, may be used by others whatever it says
    for by in [0, u32::MAX] {
        let mut m = Mem::new(2, 4, 1);
        let mut t = m.table(WIDE, 10);
        assert!(t.restore(Row { by, ..row }, |_| false));
        t.keep(9);
        t.erase(|_| true, |_| panic!());
        assert_eq!(t.place(9).map(|w| (w.by, w.shared)), Some((by, true)));
        t.erase(|_| true, |n| assert_eq!(n, 9));
        assert!(t.is_empty(), "the mark holds for one time");
    }
    // a lower mark takes nothing back, and a number that is no device brings nothing
    let mut m = Mem::new(4, 8, 1);
    let mut t = m.table(WIDE, 1);
    t.reserved(3);
    t.reserved(2);
    assert_eq!(t.number(A, &key(9), u32::MAX, 1), Given::Unknown(Why::Full));
    assert_eq!([1, 2].map(|k| num(t.number(A, &key(k), 1, 1))), [1, 2]);
    // the end of the numbers
    let mut m = Mem::new(4, 8, 1);
    let mut t = m.table(WIDE, u32::MAX - 1);
    t.reserved(u32::MAX);
    assert_eq!(num(t.number(A, &key(1), 1, 1)), u32::MAX - 1);
    assert_eq!((t.number(A, &key(2), 1, 1), t.reserve(5, 5)), (Given::Unknown(Why::Reserve), None));
}

/// A row that could not be saved is offered again, each time until it was taken, and nothing else about it changes.
#[test]
fn a_refused_row_comes_again() {
    let mut m = Mem::new(4, 8, 2);
    let mut t = m.table(WIDE, 1);
    t.reserved(10);
    let given = |number, save| Given::Number { number, save, instead: 0 };
    for (device, times) in [(1, 3), (2, 2)] {
        for _ in 0..times {
            assert_eq!(t.number(A, &key(1), device, 5), given(1, true));
            t.refused(1);
        }
        assert_eq!((t.number(A, &key(1), device, 5), t.number(A, &key(1), device, 6)), (given(1, true), given(1, false)), "another day is not worth a save");
    }
    t.refused(7);
    assert_eq!((t.len(), t.highest(), t.place(1).unwrap().shared), (1, 1, true));
    assert_eq!(core::mem::size_of::<Row>(), 32);
}

/// A home goes on for years with a table that holds some weeks: every new place gets a number, the rows that go are old, and two numbers of
/// one place become the newer one after a restart, in any order.
#[test]
fn the_newest_replaces_the_oldest() {
    let mut m = Mem::new(1000, 2048, 8);
    let mut t = m.table(Limits { day: [100, 50], share: 400 }, 1);
    t.reserved(u32::MAX);
    let mut last: BTreeMap<u32, u32> = BTreeMap::new();
    for day in 100..900 {
        for d in 1..5 {
            for k in 0..20 {
                // half of them come again after 100 days
                let place = u64::from(d) << 32 | u64::from(if k < 10 { day % 100 * 20 + k } else { day * 20 + k });
                let Given::Number { number, instead, .. } = t.number(A, &key(place), d, day) else { panic!("day {day}: {:?}", t.unknown()) };
                if instead != 0 {
                    assert!(last.remove(&instead).unwrap() + FRESH < day);
                }
                last.insert(number, day);
            }
        }
    }
    assert_eq!((t.len(), last.len(), t.unknown()), (1000, 1000, [0; 4]));
    let row = |number, last| Row { key: key(7), number, by: 1, last, ..Row::FREE };
    for order in [[3, 5, 4], [5, 4, 3], [3, 4, 5]] {
        let mut m = Mem::new(4, 8, 2);
        let mut t = m.table(WIDE, 10);
        assert!(order.iter().all(|n| t.restore(row(*n, 100 + n), |_| false)));
        assert_eq!((t.len(), t.place(5).unwrap().last, t.place(3), t.place(4)), (1, 105, None, None));
        assert!(!t.restore(Row { key: key(8), ..row(5, 1) }, |_| false));
    }
}

/// What a new place costs when the table is full: `cargo test --release --features graphtab -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn what_a_full_table_costs() {
    let mut m = Mem::new(131_072, 262_144, 64);
    let mut t = m.table(Limits { day: [1024, 512], share: 32_768 }, 1);
    t.reserved(u32::MAX);
    let (mut n, mut longest) = (0, std::time::Duration::ZERO);
    for day in 0..400 {
        let begin = std::time::Instant::now();
        for d in 1..31 {
            // device 1 scans, 30 home devices bring 400 places
            for _ in 0..if d == 1 { 1024 } else { 14 } {
                n += 1;
                let one = std::time::Instant::now();
                num(t.number(A, &key(n), d, day));
                longest = longest.max(one.elapsed());
            }
        }
        if day % 80 == 79 {
            println!("day {day}: {} rows, the whole day {:?}, the longest so far {longest:?}", t.len(), begin.elapsed());
        }
    }
}

#[test]
fn all_the_numbers_of_one_place() {
    let mut r = Rng(9);
    for room in [0, 1, 5, 64] {
        let (mut rows, mut plain) = (vec![(7, 7); room], BTreeSet::new());
        let mut n = Numbers::new(&mut rows);
        for _ in 0..200 {
            let number = r.below(70) as u32;
            n.add(number);
            if number != 0 {
                plain.insert(number);
            }
            let want: Vec<_> = plain.iter().map(|n| (*n, 1)).collect();
            assert_eq!(n.rows(), (want.len() <= room).then_some(&want[..]));
        }
    }
}

#[test]
fn a_restart_while_a_device_is_erased() {
    let row = |n: u32, by| Row { key: key(n.into()), number: n, by, ..Row::FREE };
    let (mut rows, mut a, mut b, mut devices) = (vec![Row::FREE; 8], vec![0; 16], vec![0; 16], vec![Device::default(); 2]);
    let mut t = Places::new(&mut rows, &mut a, &mut b, &mut devices, Limits { day: [8, 8], share: 8 }, 1, 9).unwrap();
    let goes = |d| d == 3;
    assert!(t.restore(row(1, 3), goes) && t.restore(row(2, 4), goes) && t.restore(row(2, 3), goes) && t.restore(row(3, 0), |_| true));
    assert!((1..4).all(|n| t.place(n).is_some_and(|r| r.by == if n == 3 { 0 } else { u32::MAX } && r.shared)));
    // somebody else needs it at once: nothing that is saved now names the device
    assert!(matches!(t.number(Kind::Address, &key(1), 5, 9), Given::Number { number: 1, save: true, .. }) && t.place(1).unwrap().by == u32::MAX);
    // and it still goes when nobody who stays has an event with it
    t.keep(1);
    let mut gone = vec![];
    t.erase(goes, |n| gone.push(n));
    assert!(gone.contains(&2) && !gone.contains(&1));
}

const DAY: u64 = 86_400;
const T: u64 = 20_000 * DAY;

/// A table of four rows, all used on the four days up to 20,003.
fn week(t: &mut Places) {
    t.reserved(100);
    (0..4).for_each(|i| assert_eq!(num(t.number(A, &key(i), 1, 20_000 + i as u32)), i as u32 + 1));
}

/// What a forged day does to the table. It is why [`Days`] is there; if this test fails, the table defends itself and the rule can go.
#[test]
fn a_day_from_a_forged_clock_does_harm() {
    let mut m = Mem::new(4, 8, 4);
    let mut t = m.table(WIDE, 1);
    week(&mut t);
    let Given::Number { instead, .. } = t.number(A, &key(9), 1, 23_650) else { panic!() };
    assert_eq!(instead, 1, "a place of this week has lost its row");
    // the right time is back, ten years of days go by, and that row is still not old
    (1..4).for_each(|n| assert!(t.used(n + 1, 1, 23_650)));
    assert_eq!(t.number(A, &key(10), 1, 23_600), Given::Unknown(Why::Full));
}

#[test]
fn the_day_goes_on_by_itself_and_only_a_confirmed_time_sets_it() {
    let mut d = Days::new(T + 3 * DAY, 50);
    let mut m = Mem::new(4, 8, 4);
    let mut t = m.table(WIDE, 1);
    week(&mut t);
    // whatever the network's clock says, it is not asked: the table is full with places of this week
    assert_eq!((d.today(50), d.today(50 + DAY - 1), d.today(50 + DAY)), (20_003, 20_003, 20_004));
    assert_eq!(t.number(A, &key(9), 1, d.today(60)), Given::Unknown(Why::Full));
    // an event that was stored under a forged clock does not make its place young for ever
    assert!(t.used(1, 1, d.of(T + 3650 * DAY, 60)) && t.place(1).unwrap().last == 20_003);
    assert_eq!((d.of(T + DAY, 60), d.of(u64::MAX, 60), d.of(0, 60)), (20_001, 20_003, 0));
    // without anybody who confirms it, the oldest still goes after its eight days
    assert_eq!(t.number(A, &key(9), 1, d.today(50 + 6 * DAY)), Given::Unknown(Why::Full));
    assert!(matches!(t.number(A, &key(9), 1, d.today(50 + 7 * DAY)), Given::Number { instead: 2, .. }));
    // the device had been switched off for a month, and a second source says so
    d.confirm(T + 40 * DAY, 100);
    assert_eq!((d.today(99), d.today(100), d.today(100 + DAY)), (20_040, 20_040, 20_041));
    // the ends of the range
    assert_eq!((Days::new(u64::MAX, 0).today(u64::MAX), Days::new(0, 0).today(0)), (u32::MAX, 0));
}
