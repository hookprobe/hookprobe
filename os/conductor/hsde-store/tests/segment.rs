// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Segments: what goes in comes out, what the front says is true, and damage is an error.
use hsde_store::intake::*;
use hsde_store::log::Saved;
use hsde_store::pack::BLOCK;
use hsde_store::segment::*;
use std::collections::BTreeSet;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn memory() -> Box<Columns> {
    vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap()
}
fn pack(events: &[Numbered]) -> Vec<u8> {
    let mut out = vec![0xaa; room(events.len())];
    let used = write(events, &mut vec![7; events.len()], &mut out).unwrap();
    out.truncate(used);
    out
}
fn read(bytes: &[u8]) -> Result<Vec<Numbered>, SegmentError> {
    let (s, mut m) = (Segment::open(bytes)?, memory());
    let mut all = vec![];
    for b in 0..s.blocks() {
        all.extend(s.read(b, &mut m)?);
    }
    Ok(all)
}

/// Events in which every field takes any value, or only a few.
fn any(r: &mut Rng, n: usize) -> Vec<Numbered> {
    let few = 1 + r.below(50);
    let wide = r.below(2) == 0;
    (0..n)
        .map(|_| {
            let mut v = |k: u64| if wide { r.next() } else { r.below(k) };
            let clock = [Clock::Unknown, Clock::Own, Clock::Network][v(3) as usize % 3];
            let occurred = if clock == Clock::Unknown { 0 } else { v(1 << 40).max(1) };
            let body = std::array::from_fn(|_| v(few) as u32);
            let event = Event { kind: Kind::Name, schema: 1, clock, start: v(3) as u32, seq: v(1 << 33).max(1), occurred, device: v(few) as u32, body };
            Numbered { number: v(1 << 34), saved: Saved { event, source: v(200) as u8, tenant: 9, observed: v(2) & 1 == 1, received: v(1 << 35) } }
        })
        .collect()
}

/// A home: 64 devices, few places for most, a new one now and then, one event a second.
fn home(r: &mut Rng, n: usize) -> Vec<Numbered> {
    let mut place = 1_000;
    (0..n as u64)
        .map(|i| {
            let device = 1 + (r.below(64) * r.below(64) / 64) as u32;
            let x = if r.below(40) == 0 { place += 1; place } else { device * 40 + (r.below(20) * r.below(20) / 20) as u32 };
            let received = 5_000 + i * 1_000 + r.below(900);
            let event = Event { kind: Kind::Flow, schema: 1, clock: Clock::Network, start: 4, seq: 100 + i, occurred: 1_798_000_000_000 + received - r.below(4), device, body: [x, [443, 443, 443, 53, 123][r.below(5) as usize], 0, 0, 0, 0, 0, 0] };
            Numbered { number: 1 + i * 2 + r.below(2), saved: Saved { event, source: 0, tenant: 9, observed: true, received } }
        })
        .collect()
}

#[test]
fn what_goes_in_comes_out() {
    let mut r = Rng(3);
    for n in [1, 2, 1_023, 1_024, 1_025, 2_048, 5_000].into_iter().chain((0..60).map(|i| 1 + i * 37)) {
        for events in [any(&mut r, n), home(&mut r, n)] {
            let bytes = pack(&events);
            let s = Segment::open(&bytes).unwrap();
            assert_eq!((s.events, s.tenant, s.kind, s.blocks()), (n, 9, events[0].saved.event.kind, n.div_ceil(BLOCK)));
            assert!(read(&bytes).unwrap() == events);
            // each column alone, and the front, against a plain loop
            let mut v = [0; BLOCK];
            for (b, part) in events.chunks(BLOCK).enumerate() {
                assert_eq!(s.column(b, Column::Device, &mut v), Ok(part.len()));
                assert!(part.iter().zip(&v).all(|(e, v)| e.saved.event.device == *v));
                for i in 0..8 {
                    assert_eq!(s.column(b, Column::Body(i), &mut v), Ok(part.len()));
                    assert!(part.iter().zip(&v).all(|(e, v)| e.saved.event.body[i as usize] == *v));
                }
                let dated: Vec<u64> = part.iter().filter(|e| e.saved.event.clock != Clock::Unknown).map(|e| e.saved.event.occurred).collect();
                let t = s.times(b).unwrap();
                assert_eq!(t.undated as usize, part.len() - dated.len());
                assert_eq!((t.first, t.last), (dated.iter().copied().min().unwrap_or(u64::MAX), dated.iter().copied().max().unwrap_or(0)));
                for _ in 0..20 {
                    let from = if r.below(2) == 0 { r.next() } else { t.first.saturating_add(r.below(3)).saturating_sub(1) };
                    let to = if r.below(2) == 0 { from.saturating_add(r.below(1 << 41)) } else { t.last.saturating_add(r.below(3)).saturating_sub(1) };
                    let inside = dated.iter().any(|x| (from..to).contains(x));
                    assert!(t.needed(from, to) || !inside);
                    assert!(t.undated == 0 || t.needed(from, to), "events without a time have to be told");
                }
                assert!(t.undated > 0 || !t.needed(0, t.first) && !t.needed(t.last + 1, u64::MAX));
            }
            assert_eq!((s.column(s.blocks(), Column::Device, &mut v), s.column(usize::MAX, Column::Device, &mut v)), (Err(SegmentError::Damaged), Err(SegmentError::Damaged)));
            for i in 8..=255 {
                assert!(s.column(0, Column::Body(i), &mut v).is_err() && s.has(Column::Body(i), 0, 0).is_err(), "there are eight numbers");
            }
            assert!(s.times(s.blocks()).is_err() && s.read(s.blocks(), &mut memory()).is_err());
        }
    }
}

#[test]
fn a_list_knows_exactly_who_is_there() {
    let events = home(&mut Rng(8), 8_192);
    let bytes = pack(&events);
    let s = Segment::open(&bytes).unwrap();
    let there: BTreeSet<u32> = events.iter().map(|e| e.saved.event.body[1]).collect();
    for port in 0..500 {
        assert_eq!(s.has(Column::Body(1), port, port), Ok(Some(there.contains(&port))));
        for high in [port + 1, port + 70] {
            assert_eq!(s.has(Column::Body(1), port, high), Ok(Some(there.range(port..=high).next().is_some())));
        }
    }
    // numbers all over the place and each only once: no list, so it does not say
    let mut r = Rng(1);
    let mut lone = events;
    lone.iter_mut().for_each(|e| e.saved.event.body[2] = r.next() as u32);
    let bytes = pack(&lone);
    let s = Segment::open(&bytes).unwrap();
    assert_eq!(s.has(Column::Body(2), lone[5].saved.event.body[2], u32::MAX), Ok(None));
    assert_eq!(s.has(Column::Body(8), 1, 1), Err(SegmentError::Damaged));
}

/// Taking a person out: write it again without them. Their device and the addresses only they had are in no list any more.
#[test]
fn a_device_taken_out_leaves_nothing() {
    let mut events = home(&mut Rng(4), 6_000);
    for (i, e) in events.iter_mut().enumerate().filter(|(i, _)| i % 9 == 0) {
        (e.saved.event.device, e.saved.event.body[0]) = (0xdead_0001, 0xbeef_0000 + (i % 4) as u32 * 0x101);
    }
    let holds = |b: &[u8], v: u32| b.windows(4).any(|w| w == v.to_le_bytes());
    let before = pack(&events);
    assert_eq!(Segment::open(&before).unwrap().has(Column::Device, 0xdead_0001, 0xdead_0001), Ok(Some(true)));
    assert!(holds(&before, 0xdead_0001) && holds(&before, 0xbeef_0101));
    events.retain(|e| e.saved.event.device != 0xdead_0001);
    let after = pack(&events);
    assert!(!holds(&after, 0xdead_0001) && (0..4).all(|i| !holds(&after, 0xbeef_0000 + i * 0x101)));
    assert!(read(&after).unwrap() == events);
}

#[test]
fn what_is_not_a_segment() {
    let events = home(&mut Rng(2), 1_500);
    let bytes = pack(&events);
    let mut sort = vec![0; 1_500];
    let mut out = vec![0; bytes.len() * 2 + 6_000];
    let no = |e: &[Numbered], sort: &mut [u32], out: &mut [u8]| write(e, sort, out).unwrap_err();
    assert_eq!(no(&[], &mut sort, &mut out), SegmentError::Events);
    assert_eq!(no(&events, &mut sort[..1_499], &mut out), SegmentError::Room);
    assert_eq!(no(&home(&mut Rng(1), MOST + 1), &mut vec![0; MOST + 1], &mut vec![0; 9 << 20]), SegmentError::Events);
    for change in [|e: &mut Saved| e.tenant = 8, |e: &mut Saved| e.event.kind = Kind::Name, |e: &mut Saved| e.event.schema = 2] {
        let mut other = events.clone();
        change(&mut other[1_200].saved);
        assert_eq!(no(&other, &mut sort, &mut out), SegmentError::Events);
    }
    // every room that is too small is an error and no panic
    for room in (0..bytes.len()).step_by(7) {
        assert_eq!(no(&events, &mut sort, &mut vec![0; room]), SegmentError::Room, "{room}");
        assert!(Segment::open(&bytes[..room]).is_err());
    }
    // bytes behind it do not matter
    let mut more = bytes.clone();
    more.extend([1, 2, 3]);
    assert!(read(&more).unwrap() == events);
}

/// Changes that agree with each other, so that only the check they are made for can notice them.
#[test]
fn a_forged_front() {
    let mut events = home(&mut Rng(9), 1_500);
    let good = pack(&events);
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let (times, lists) = (40 + 8 * COLUMNS, 40);
    let place = |c: usize| u32_at(&good, times + 2 * 24 + 4 * c) as usize;
    let with = |changes: &[(usize, &[u8])]| {
        let mut b = good.clone();
        changes.iter().for_each(|(at, v)| b[*at..*at + v.len()].copy_from_slice(v));
        b
    };
    let opens = |b: &[u8]| Segment::open(b).is_ok();
    assert!(opens(&with(&[])));
    // more events without a time than events
    let more = 1_025u32.to_le_bytes();
    assert!(!opens(&with(&[(times + 16, &more), (20, &more)])));
    // as many as there are, and a time all the same; and none, but no time either
    let all = 1_024u32.to_le_bytes();
    assert!(!opens(&with(&[(times + 16, &all), (20, &all)])));
    let second = [good[times + 24..times + 32].to_vec(), good[times + 32..times + 40].to_vec()].concat();
    let none = [u64::MAX.to_le_bytes(), 0u64.to_le_bytes()].concat();
    assert!(!opens(&with(&[(times, &none), (24, &second)])));
    // no event at all
    assert!(!opens(&with(&[(8, &[0; 4]), (20, &[0; 4]), (24, &none)])));
    // a list for a column that has none by design, and one that does not rise, or not everywhere
    assert!(!opens(&with(&[(lists, &[1, 0, 0, 0, 0, 0, 0, 0])])));
    let ports = lists + 8 * 12;
    let (n, at) = (u32_at(&good, ports), u32_at(&good, ports + 4) as usize);
    assert_eq!((n, u32_at(&good, at), u32_at(&good, at + 4)), (3, 53, 123));
    assert!(!opens(&with(&[(at, &123u32.to_le_bytes()), (at + 4, &53u32.to_le_bytes())])));
    assert!(!opens(&with(&[(at, &123u32.to_le_bytes())])));
    // a block that is one event short, and flags that nobody writes
    let reads = |b: &[u8]| read(b).is_ok();
    assert!(reads(&good));
    assert!(!reads(&with(&[(place(14), &1_023u16.to_le_bytes())])));
    let flags = u32_at(&good, place(0) + 4);
    assert!(!reads(&with(&[(place(0) + 4, &(flags | 1 << 11).to_le_bytes())])));
    // the same bytes as before for events with the largest numbers in every field: the room is enough
    let mut r = Rng(12);
    for e in events.iter_mut() {
        e.saved.event.body = std::array::from_fn(|_| r.next() as u32);
        (e.saved.event.device, e.saved.event.start) = (r.next() as u32, r.next() as u32);
        (e.number, e.saved.event.seq, e.saved.received) = (r.next(), r.next() | 1, r.next());
    }
    assert!(read(&pack(&events)).unwrap() == events);
}

/// Every byte changed in turn: an error, or events that are events. Never a panic, and the front never says less than is there.
#[test]
fn damage_is_an_error_or_a_whole_event() {
    let mut events = home(&mut Rng(6), 1_100);
    events[3].saved.event = Event { clock: Clock::Unknown, occurred: 0, ..events[3].saved.event };
    let good = pack(&events);
    let (mut noticed, mut front) = (0, 0);
    let mut m = memory();
    for at in 0..good.len() {
        for bit in [1, 0x80] {
            let mut bytes = good.clone();
            bytes[at] ^= bit;
            let Ok(s) = Segment::open(&bytes) else {
                noticed += 1;
                front += usize::from(at < 40);
                continue;
            };
            for b in 0..s.blocks() {
                match s.read(b, &mut m) {
                    Ok(e) => {
                        let t = s.times(b).unwrap();
                        assert!(e.into_iter().all(|e| t.needed(e.saved.event.occurred, e.saved.event.occurred + 1)));
                    }
                    Err(_) => noticed += 1,
                }
            }
        }
    }
    println!("{noticed} of {} changes noticed without the encryption tag", good.len() * 2);
    // of the head all but the tenant (4), which nothing here can check, another kind (1), and what shows only when a block is
    // read: the schema (2) and a slightly smaller number of bytes (4)
    assert!(front >= 80 - 4 - 1 - 2 - 4, "{front}");
}

#[test]
fn how_small_and_how_fast_here() {
    let n = MOST;
    let events = home(&mut Rng(7), n);
    let (mut out, mut sort) = (vec![0; 9 << 20], vec![0; n]);
    let at = std::time::Instant::now();
    let used = write(&events, &mut sort, &mut out).unwrap();
    let packed = at.elapsed();
    let s = Segment::open(&out[..used]).unwrap();
    let (mut m, mut v) = (memory(), [0; BLOCK]);
    let at = std::time::Instant::now();
    let count: usize = (0..s.blocks()).map(|b| s.read(b, &mut m).unwrap().count()).sum();
    let whole = at.elapsed();
    let at = std::time::Instant::now();
    let sum: u64 = (0..s.blocks()).map(|b| { s.column(b, Column::Device, &mut v).unwrap(); v.iter().map(|x| *x as u64).sum::<u64>() }).sum();
    let one = at.elapsed();
    let ns = |t: std::time::Duration| t.as_nanos() as f64 / n as f64;
    println!("{count} events in {used} bytes, {:.1} an event (80 in the log); ns an event: pack {:.0}, read whole {:.0}, one column {:.2} ({sum})", used as f64 / n as f64, ns(packed), ns(whole), ns(one));
    let small = pack(&events[..8_192]);
    println!("8,192 events: {:.1} bytes an event", small.len() as f64 / 8_192.0);
    assert!(used < n * 20 && small.len() < 8_192 * 20);
}

/// With tests and only some columns: the same events as a plain filter over all of them, and the wanted parts of each are true.
#[test]
fn picking_is_reading_and_leaving_out() {
    let mut r = Rng(31);
    let (mut some, mut none, mut all) = (0, 0, 0);
    for round in 0..300 {
        let n = 1 + r.below(2_500) as usize;
        let events = if round % 2 == 0 { home(&mut r, n) } else { any(&mut r, n) };
        let bytes = pack(&events);
        let s = Segment::open(&bytes).unwrap();
        let column = |r: &mut Rng| if r.below(3) == 0 { Column::Device } else { Column::Body(r.below(8) as u8) };
        let of = |e: &Numbered, c: Column| match c {
            Column::Device => e.saved.event.device,
            Column::Body(i) => e.saved.event.body[usize::from(i)],
        };
        // the bounds are often numbers that are there, so that the edges count
        let tests: Vec<Among> = (0..r.below(4))
            .map(|_| {
                let column = column(&mut r);
                let [a, b] = [0; 2].map(|_| of(&events[r.below(n as u64) as usize], column));
                Among { column, low: a.min(b), high: a.max(b), not: r.below(3) == 0 }
            })
            .collect();
        let wanted: Vec<Column> = (0..r.below(3)).map(|_| column(&mut r)).collect();
        let named = r.below(2) == 0;
        let want = wanted.iter().fold(if named { Want::NAME } else { Want::TIME }, |w, c| w.with(*c)).with(Column::Body(8));
        // what lay in the memory before does not matter
        let mut m = memory();
        m.iter_mut().for_each(|c| c.fill(r.next() as u32));
        for (b, part) in events.chunks(BLOCK).enumerate() {
            let fits = |e: &&Numbered| tests.iter().all(|t| (t.low..=t.high).contains(&of(e, t.column)) != t.not);
            let right: Vec<&Numbered> = part.iter().filter(fits).collect();
            let got: Vec<Numbered> = s.pick(b, want, &mut tests.iter().copied(), &mut m).unwrap().collect();
            assert_eq!(got.len(), right.len());
            for (g, e) in got.iter().zip(&right) {
                let (g, e) = (g.saved, e.saved);
                assert_eq!((g.source, g.observed, g.received, g.event.clock, g.event.occurred), (e.source, e.observed, e.received, e.event.clock, e.event.occurred));
                assert!(!named || (g.event.start, g.event.seq) == (e.event.start, e.event.seq));
                assert!(wanted.iter().chain(tests.iter().map(|t| &t.column)).all(|c| of(&Numbered { number: 0, saved: g }, *c) == of(&Numbered { number: 0, saved: e }, *c)));
            }
            *[&mut some, &mut none, &mut all][if right.is_empty() { 1 } else if right.len() == part.len() { 2 } else { 0 }] += 1;
            assert!(s.pick(b, Want::ALL, &mut tests.iter().copied(), &mut m).unwrap().eq(right.into_iter().copied()));
        }
        let lone = Among { column: Column::Device, low: 1, high: 0, not: false };
        assert!(s.pick(s.blocks(), want, &mut [lone].into_iter(), &mut m).is_err(), "a block that is not there");
        assert!(s.pick(0, want, &mut [Among { column: Column::Body(8), ..lone }].into_iter(), &mut m).is_err());
    }
    assert!(some > 100 && none > 20 && all > 50, "{some} {none} {all}");
}

/// Each rule for an event is checked also when only the time is wanted.
#[test]
fn an_event_that_cannot_be_damages_its_block() {
    let mut events = home(&mut Rng(3), 40);
    // nothing in the first ten columns varies, so each number stands alone in the head of its packed block
    for (i, e) in events.iter_mut().enumerate() {
        e.number = 7;
        (e.saved.received, e.saved.event.seq, e.saved.event.occurred, e.saved.event.clock) = (5, 9, 5, Clock::Own);
        e.saved.event.device = i as u32;
    }
    let good = pack(&events);
    let place = |c: usize| u32::from_le_bytes(good[40 + 8 * COLUMNS + 24 + 4 * c..][..4].try_into().unwrap()) as usize;
    let try_with = |c: usize, v: u32| {
        let mut b = good.clone();
        assert_eq!(b[place(c) + 2], 0, "one number for all");
        b[place(c) + 4..][..4].copy_from_slice(&v.to_le_bytes());
        let s = Segment::open(&b).unwrap();
        let time = s.pick(0, Want::TIME, &mut std::iter::empty(), &mut memory()).is_ok();
        (time, s.pick(0, Want::NAME, &mut std::iter::empty(), &mut memory()).is_ok(), s.read(0, &mut memory()).is_ok())
    };
    let flags = events[0].saved.source as u32 | u32::from(events[0].saved.observed) << 10;
    assert_eq!(try_with(0, flags | 1 << 8), (true, true, true));
    for v in [flags, flags | 3 << 8, flags | 1 << 8 | 1 << 11, u32::MAX] {
        assert_eq!(try_with(0, v), (false, false, false), "flags {v:x}");
    }
    assert_eq!(try_with(4, 0), (true, false, false), "number 0");
    let mut far = events.clone();
    far.iter_mut().for_each(|e| e.saved.event.seq = 3 << 32);
    assert!(read(&pack(&far)).unwrap() == far, "a number with nothing in its lower half");
    assert_eq!(try_with(5, 1), (true, true, true), "a large number");
    for c in [6, 7, 8, 9] {
        assert_eq!(try_with(c, 77), (false, false, false), "another time than in the front, {c}");
    }
}
