// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg(feature = "graphtab")]
//! The refill's planner against a plain store in memory. `Plain` shares no code with it.
use neuro_core::graphfill::*;
use neuro_core::graphsrv::*;
use std::collections::BTreeSet;

const NOW: u64 = 1_800_000_000_000;
const NOW_S: u32 = START_S + 500;
const AGO: u64 = NOW - 7 * 86_400_000;

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

type Sent = (u8, u8, u16, u32, u64, u64);
fn read(e: &[u8; EV_SIZE]) -> Sent {
    let n = |a: usize, l: usize| e[a..a + l].iter().rev().fold(0u64, |v, b| v << 8 | *b as u64);
    (e[0], e[1], n(2, 2) as u16, n(4, 4) as u32, n(8, 8), n(16, 8))
}

struct Plain(Vec<(What, Row)>);
impl Plain {
    fn rows(&self, q: &Question) -> Vec<Row> {
        let fits = |r: &Row| r.device >= q.device.0 && r.device <= q.device.1 && r.place >= q.place.0 && r.place <= q.place.1 && r.second >= q.second.0 && r.second <= q.second.1;
        self.0.iter().filter(|(w, r)| *w == q.what && fits(r)).map(|(_, r)| *r).collect()
    }
}
/// Runs a refill with room for `room` rows. Device 9 has no slot, place 5 no id.
fn fill(store: &Plain, limits: Limits, room: usize) -> (Vec<Sent>, Report) {
    let mut r = Refill::new(limits, Clock { ms: NOW, s: NOW_S }, 0).unwrap();
    let mut out = vec![];
    while let Some(q) = r.question() {
        assert_eq!((q.from, q.to), (AGO, NOW));
        let mut rows = store.rows(&q);
        let rows = if rows.len() > room { Err(TooMany) } else { Ok(&mut rows[..]) };
        r.answer(rows, |d| (d != 9).then_some(d as u8 + 100), |p| (p != 5).then_some(p as u64 * 1000), |e| out.push(read(&e)));
        assert!(r.report().questions < 1_000_000);
    }
    (out, r.report())
}
const WIDE: Limits = Limits { devices: 40, places: 5000, device_rows: u32::MAX, questions: u32::MAX };

/// What must come out for a row, written down apart.
fn want(what: What, r: &Row) -> Vec<Sent> {
    if r.device == 9 || r.place == 5 || (matches!(what, What::Said | What::Joined) && r.second == 5) {
        return vec![];
    }
    let (kind, port, b) = match what {
        What::Connected if r.second > 65_535 => (4, r.second - 65_536, 0),
        What::Connected => (3, r.second, 0),
        What::Asked => (1, 0, 0),
        What::Said => (5, 0, r.second as u64 * 1000),
        What::Joined => (6, 0, r.second as u64 * 1000),
    };
    let ts = |ms: u64| (NOW_S as u64 - (NOW - ms) / 1000) as u32;
    let times = BTreeSet::from([ts(r.first), ts(r.last)]);
    times.into_iter().map(|t| (kind, r.device as u8 + 100, port as u16, t, r.place as u64 * 1000, b)).collect()
}

fn random(r: &mut Rng, n: u64, devices: u64) -> Plain {
    let (mut seen, mut all) = (BTreeSet::new(), vec![]);
    for _ in 0..n {
        let what = [What::Connected, What::Asked, What::Said, What::Joined][r.below(4) as usize];
        let second = match what {
            What::Connected => r.below(2) as u32 * 65_536 + [0, 53, 443, 65_535, r.below(65_536) as u32][r.below(5) as usize],
            What::Asked => 0,
            _ => 1 + r.below(5000) as u32,
        };
        let places = [20, 5000][r.below(2) as usize];
        let (device, place) = (1 + r.below(devices) as u32, 1 + r.below(places) as u32);
        let (a, b) = (AGO + r.below(604_800_001), AGO + r.below(604_800_001));
        if seen.insert((what as u8, device, place, second)) {
            all.push((what, Row { device, place, second, first: a.min(b), last: a.max(b) }));
        }
    }
    Plain(all)
}

/// However small the room for rows is, every row comes out once, connections before names.
#[test]
fn a_small_room_loses_nothing() {
    let mut rng = Rng(7);
    for round in 0..60 {
        let store = random(&mut rng, [3, 200, 3000][round % 3], 40);
        // at most 7 ports of a place and protocol, so that the port rule stays out of this test
        let mut ports = std::collections::BTreeMap::new();
        let store = Plain(store.0.into_iter().filter(|(w, r)| *w != What::Connected || { let n = ports.entry((r.device, r.place, r.second >> 16)).or_insert(0); *n += 1; *n < 8 }).collect());
        let room = 1 + rng.below(50) as usize;
        let (mut got, rep) = fill(&store, WIDE, room);
        let names = got.iter().position(|e| e.0 == 1 || e.0 > 4).unwrap_or(got.len());
        assert!(got[names..].iter().all(|e| e.0 == 1 || e.0 > 4), "connections first");
        let mut all: Vec<Sent> = store.0.iter().flat_map(|(w, r)| want(*w, r)).collect();
        got.sort();
        all.sort();
        assert_eq!(got, all);
        assert_eq!((rep.rows as usize, rep.events as usize), (store.0.len(), all.len()));
        assert_eq!((rep.wrong, rep.devices_cut, rep.ports_cut, rep.given_up), (0, 0, 0, 0));
        assert_eq!(rep.unknown as usize, store.0.iter().filter(|(w, r)| want(*w, r).is_empty()).count());
        // no more questions than halvings need
        assert!(rep.questions as usize <= 4 + 2 * 97 * (store.0.len() + 1));
    }
}

fn conn(device: u32, place: u32, second: u32) -> (What, Row) {
    (What::Connected, Row { device, place, second, first: NOW - 5000, last: NOW - 5000 })
}

/// A device that reached 60,000 addresses does not keep the others out, and keeps what it did before.
#[test]
fn a_scanner_is_cut_and_nobody_else() {
    let mut v: Vec<_> = (1..=30).flat_map(|p| [1, 2, 3, 4].map(|d| conn(d, p, 443))).collect();
    v.extend((1000..61_000).map(|p| conn(2, p, 23)));
    let limits = Limits { devices: 4, places: 61_000, device_rows: 3000, questions: 10_000 };
    let (got, rep) = fill(&Plain(v), limits, 1024);
    for d in [101, 102, 103, 104] {
        assert_eq!(got.iter().filter(|e| e.1 == d && e.2 == 443).count(), 29, "device {d}: 30 places, one without an id");
    }
    let scan = got.iter().filter(|e| e.2 == 23).count();
    assert!((2900..=3000 + 1024).contains(&scan), "{scan}");
    assert_eq!((rep.devices_cut, rep.given_up), (1, 0));
    assert!(rep.questions < 60, "{}", rep.questions);
}

/// A port scan of one address: some ports are enough. The other protocol and the next address still come.
#[test]
fn not_every_port_is_asked_for() {
    let mut v: Vec<_> = (0..60_000).map(|p| conn(1, 7, p)).collect();
    v.extend([conn(1, 7, 65_536 + 53), conn(1, 8, 443), conn(1, 6, 80), conn(2, 7, 22)]);
    let (got, rep) = fill(&Plain(v), Limits { devices: 2, places: 9, ..WIDE }, 100);
    let of = |kind, dev, port, place: u64| got.iter().filter(|e| (e.0, e.1, e.2, e.4) == (kind, dev, port, place * 1000)).count();
    assert_eq!([of(4, 101, 53, 7), of(3, 101, 443, 8), of(3, 101, 80, 6), of(3, 102, 22, 7)], [1; 4]);
    let tcp = got.iter().filter(|e| (e.0, e.1, e.4) == (3, 101, 7000)).count();
    assert!((8..200).contains(&tcp), "{tcp}");
    assert_eq!((rep.ports_cut, rep.devices_cut, rep.given_up), (1, 0, 0));
    assert!(rep.questions < 80, "{}", rep.questions);
}

/// The limits count for each device and each place alone: many that stay below them lose nothing.
#[test]
fn limits_are_not_added_up() {
    let v: Vec<_> = (1..=4).flat_map(|d| (10..90).map(move |p| conn(d, p, 443))).collect();
    let (got, rep) = fill(&Plain(v), Limits { devices: 4, places: 100, device_rows: 100, ..WIDE }, 50);
    assert_eq!((got.len(), rep.devices_cut), (320, 0));
    let v: Vec<_> = (10..30).flat_map(|p| (0..7).map(move |s| conn(1, p, s * 9000))).collect();
    let (got, rep) = fill(&Plain(v), Limits { devices: 1, places: 100, ..WIDE }, 3);
    assert_eq!((got.len(), rep.ports_cut), (140, 0));
}

/// Both protocols of one address are scanned: each is cut alone, and some ports of each come.
#[test]
fn a_scan_of_both_protocols_is_cut_twice() {
    let v = (0..60_000).flat_map(|p| [conn(1, 7, p), conn(1, 7, 131_071 - p)]).collect();
    let (got, rep) = fill(&Plain(v), Limits { devices: 1, places: 9, ..WIDE }, 100);
    for kind in [3, 4] {
        assert!((8..200).contains(&got.iter().filter(|e| e.0 == kind).count()));
    }
    assert_eq!((rep.ports_cut, rep.devices_cut, rep.given_up), (2, 0, 0));
}

/// Exactly as much as the limit, and nothing left to ask: nothing was cut, and the report does not say so.
#[test]
fn a_limit_that_cuts_nothing_is_not_reported() {
    let of = |n: u32| Plain((0..n).map(|p| conn(1, 1, 400 + p)).collect());
    let (got, rep) = fill(&of(3), Limits { devices: 1, places: 1, device_rows: 3, ..WIDE }, 100);
    assert_eq!((got.len(), rep.devices_cut), (3, 0));
    let (got, rep) = fill(&of(20), Limits { devices: 1, places: 1, ..WIDE }, 100);
    assert_eq!((got.len(), rep.ports_cut), (20, 0));
}

/// The graph keeps the first ports it is told of, so they come in the order in which they were first seen.
#[test]
fn oldest_first() {
    let v = (0..7).map(|i| (What::Connected, Row { first: NOW - 1000 * [3, 9, 1, 7, 5, 2, 8][i as usize], last: NOW, ..conn(1, 2, i).1 })).collect();
    let (got, _) = fill(&Plain(v), WIDE, 100);
    let mut seen = vec![];
    got.iter().for_each(|e| if !seen.contains(&e.2) { seen.push(e.2) });
    assert_eq!(seen, [1, 6, 3, 4, 0, 5, 2]);
}

#[test]
fn what_the_store_should_not_have_said_is_left_out() {
    let mut r = Refill::new(Limits { devices: 3, places: 10, ..WIDE }, Clock { ms: NOW, s: NOW_S }, 0).unwrap();
    let good = conn(1, 2, 443).1;
    let mut bad = [
        Row { device: 4, ..good }, Row { device: 0, ..good }, Row { place: 11, ..good }, Row { place: 0, ..good }, Row { second: 131_072, ..good },
        Row { first: NOW, last: NOW - 1, ..good }, Row { first: AGO - 1, ..good }, Row { last: NOW + 1, ..good },
    ];
    let mut out = vec![];
    r.answer(Ok(&mut bad), |_| Some(1), |_| Some(1), |e| out.push(e));
    assert_eq!((out.len(), r.report().wrong), (0, 8));
    let edge = Row { first: AGO, last: NOW, ..good };
    r.answer(Ok(&mut [Row { second: 0, ..edge }]), |_| Some(1), |_| Some(1), |e| out.push(e));
    assert_eq!(out.iter().map(|e| read(e).3).collect::<Vec<_>>(), [NOW_S - WINDOW_S, NOW_S]);
}

#[test]
fn it_ends_and_says_what_is_missing() {
    let store = random(&mut Rng(3), 3000, 40);
    // no room for a single row: every question fails, down to the last halving
    let small = Limits { devices: 2, places: 3, ..WIDE };
    let one = Plain(vec![conn(1, 1, 443)]);
    let (got, rep) = fill(&one, small, 0);
    assert!(got.is_empty() && rep.given_up == 1);
    // the questions are used up
    let (got, rep) = fill(&store, Limits { questions: 5, ..WIDE }, 10);
    assert!(got.is_empty() && rep.questions == 5 && rep.given_up > 0);
    // the store fails
    let mut r = Refill::new(WIDE, Clock { ms: NOW, s: NOW_S }, 0).unwrap();
    r.stop();
    assert!(r.question().is_none() && r.report().given_up == 4);
    r.answer(Err(TooMany), |_| None, |_| None, |_| unreachable!());
    // nothing is known: over at once, and that is whole
    let r = Refill::new(Limits { devices: 0, ..WIDE }, Clock { ms: NOW, s: NOW_S }, 0).unwrap();
    assert!(r.question().is_none() && r.report() == Report::default());
    // a clock that is not set, or a graph clock without room for the window
    assert!(Refill::new(WIDE, Clock { ms: 1000, s: NOW_S }, 0).is_none() && Refill::new(WIDE, Clock { ms: NOW, s: START_S - 1 }, 0).is_none());
    // the largest numbers
    let max = Limits { devices: u32::MAX, places: u32::MAX, device_rows: u32::MAX, questions: u32::MAX };
    let said = |second| (What::Said, Row { second, ..conn(1, 1, 0).1 });
    let top = Plain(vec![conn(u32::MAX, u32::MAX, 131_071), conn(u32::MAX, u32::MAX, 131_070), conn(1, 1, 0), conn(1, 1, 1), said(1), said(2)]);
    let mut r = Refill::new(max, Clock { ms: NOW, s: NOW_S }, 0).unwrap();
    let mut n = 0;
    while let Some(q) = r.question() {
        let mut rows = top.rows(&q);
        r.answer(if rows.len() > 1 { Err(TooMany) } else { Ok(&mut rows) }, |_| Some(1), |_| Some(1), |_| n += 1);
    }
    assert_eq!((n, r.report().given_up), (6, 0));
}
