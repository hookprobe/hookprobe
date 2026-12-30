// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the numbers in events stand for: the bytes, the way through intake and log, the chapters, and a life with restarts, room that runs
//! short, and a person who is taken out. At each moment every event that is there can be named, and nobody else.
use hsde_store::catalogue::*;
use hsde_store::chapter::*;
use hsde_store::intake::*;
use hsde_store::log::*;
use hsde_store::named::{self, Join, Named, What, LONGEST};
use hsde_store::pack::BLOCK;
use hsde_store::seal::DATA;
use hsde_store::segment::{room, write, Numbered, Want, COLUMNS};
use std::collections::{BTreeMap, BTreeSet};

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

/// What the test knows of a place.
type Text = (What, Vec<u8>);
type Known = BTreeMap<u32, (u32, bool, Text)>;
fn text(r: &mut Rng, number: u32) -> Text {
    let mut long = |n: usize| -> Vec<u8> { number.to_be_bytes().into_iter().chain(std::iter::repeat_with(|| b'a' + r.below(26) as u8)).take(n).collect() };
    match number % 5 {
        0 => (What::V6, long(16)),
        1 => (What::Name, long(5 + number as usize * 37 % (LONGEST - 4))),
        2 => (What::Name, long(24)),
        _ => (What::V4, long(4)),
    }
}
fn named<'a>(number: u32, (by, shared, (what, bytes)): &'a (u32, bool, Text)) -> Named<'a> {
    Named { number, what: *what, by: *by, shared: *shared, bytes }
}

#[test]
fn as_bytes_and_back() {
    let mut r = Rng(1);
    let mut out = vec![0; 99_999];
    for _ in 0..300 {
        let mut known = Known::new();
        for _ in 0..r.below(60) {
            let number = [1 + r.below(200), 1 + r.below(1 << 20), u64::from(u32::MAX) - r.below(3)][r.below(3) as usize] as u32;
            let by = [0, 7, 200, 1 << 14, u32::MAX][r.below(5) as usize];
            known.insert(number, (by, r.below(2) == 0, text(&mut r, number)));
        }
        let all: Vec<Named> = known.iter().map(|(n, k)| named(*n, k)).collect();
        let used = named::write(all.iter().copied(), &mut out).unwrap();
        assert_eq!(named::read(&out[..used]).map(|p| p.unwrap()).collect::<Vec<_>>(), all);
        assert_eq!(used.checked_sub(1).and_then(|less| named::write(all.iter().copied(), &mut out.clone()[..less])), None, "a byte too little");
        // cut anywhere or changed anywhere: places that could have been written, and then nothing, or an error
        for _ in 0..used.min(60) {
            let mut b = out[..r.below(used as u64 + 1) as usize].to_vec();
            if r.below(3) > 0 && !b.is_empty() {
                let at = r.below(b.len() as u64) as usize;
                b[at] = b[at].wrapping_add(1 + r.below(255) as u8);
            }
            let read: Vec<_> = named::read(&b).collect();
            assert!(read.iter().rev().skip(1).all(|p| p.is_ok()), "nothing after an error");
            let good: Vec<Named> = read.iter().flatten().copied().collect();
            let mut again = vec![0; b.len()];
            let n = named::write(good.iter().copied(), &mut again).unwrap();
            assert_eq!(again[..n], b[..n], "there is one way to write it");
            assert!(n == b.len() || read.last().unwrap().is_err());
        }
    }
    let one = |number, what, bytes| Named { number, what, by: 1, shared: false, bytes };
    let long = [b'x'; LONGEST + 1];
    let wrong: [&[Named]; 8] = [
        &[one(0, What::V4, &[1; 4])],
        &[one(2, What::V4, &[1; 4]), one(2, What::V4, &[1; 4])],
        &[one(2, What::V4, &[1; 4]), one(1, What::V4, &[1; 4])],
        &[one(1, What::V4, &[1; 16])],
        &[one(1, What::V6, &[1; 4])],
        &[one(1, What::Name, &[])],
        &[one(1, What::Name, &long)],
        &[one(1, What::V4, &[])],
    ];
    for w in wrong {
        assert_eq!(named::write(w.iter().copied(), &mut out), None, "{w:?}");
    }
    assert_eq!(named::write([one(300, What::V4, &[9, 8, 7, 6]), one(301, What::Name, b"a.b")].into_iter(), &mut out), Some(15));
    assert_eq!(out[..15], [0xac, 2, 1, 1, 9, 8, 7, 6, 1, 3, 1, 3, b'a', b'.', b'b'], "the lasting layout");
    // written the long way
    for b in [&[0x81, 0, 1, 1, 9, 8, 7, 6][..], &[0xff, 0xff, 0xff, 0xff, 0x1f, 1, 1, 9, 8, 7, 6], &[0xff, 0xff, 0xff, 0xff, 0x8f, 1, 1, 9, 8, 7, 6]] {
        assert_eq!(named::read(b).collect::<Vec<_>>(), [Err(())]);
    }
}

fn saved(kind: Kind, device: u32, number: u64, body: [u32; 2]) -> Saved {
    let [a, b] = body;
    let event = Event { kind, schema: 1, clock: Clock::Network, start: 1, seq: number, occurred: 1_000 + number, device, body: [a, b, 3, 0, 0, 0, 0, 0] };
    Saved { event, source: 0, tenant: 5, observed: true, received: number }
}

#[test]
fn which_numbers_events_use() {
    let of = [saved(Kind::Flow, 1, 1, [7, 443]), saved(Kind::Name, 1, 2, [9, 7]), saved(Kind::Name, 1, 3, [2, 0]), saved(Kind::Detection, 1, 4, [55, 56]), saved(Kind::Flow, 1, 5, [9, 9])];
    assert_eq!(named::numbers(of.iter(), &[], &[], &mut [0; 10]), Some(&[2, 7, 9][..]));
    assert_eq!(named::numbers(of.iter(), &[9, 8], &[], &mut [0; 7]), Some(&[2, 7, 8, 9][..]));
    assert_eq!(named::numbers(of.iter(), &[9, 8, 6, 5], &[2, 5, 8, 9], &mut [0; 6]), Some(&[2, 6, 7, 9][..]));
    assert_eq!(named::numbers(of.iter(), &[], &[], &mut [0; 5]), Some(&[2, 7, 9][..]));
    assert_eq!(named::numbers(of.iter(), &[], &[], &mut [0; 4]), None);
    assert_eq!(named::numbers([].iter(), &[], &[], &mut []), Some(&[][..]));
}

#[derive(Default, Clone)]
struct Mem {
    pages: BTreeMap<u64, Page>,
    fails: bool,
}
impl Store for Mem {
    type Error = ();
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, ()> {
        Ok(self.pages.get(&key).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
        if self.fails {
            return Err(());
        }
        self.pages.insert(key, *page);
        Ok(())
    }
    fn commit(&mut self) -> Result<(), ()> {
        if self.fails { Err(()) } else { Ok(()) }
    }
}

/// All places in the log, the later ones over the earlier ones.
fn from_log(log: &Log, m: &mut Mem) -> Known {
    let (mut known, mut join, mut b) = (Known::new(), Join::default(), [0; PAGE]);
    for page in log.pages() {
        let Ok(entries) = log.read(m, page, &mut b) else { continue };
        for (_, e) in entries {
            if let Entry::Named(p) = e {
                if let Some((5, n)) = join.add(&p) {
                    known.insert(n.number, (n.by, n.shared, (n.what, n.bytes.to_vec())));
                }
            }
        }
    }
    known
}
fn w() -> Writer {
    Writer::new(0, 5, true, &Kind::ALL)
}

#[test]
fn through_the_intake_into_the_log() {
    let mut r = Rng(2);
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 90).unwrap();
    let mut i = Intake::<16>::new();
    let place = |n: u32, t: &Text| (n, (9, n % 2 == 0, t.clone()));
    let long = (What::Name, vec![b'y'; LONGEST]);
    for (n, wrong) in [(0, (What::V4, vec![1; 4])), (1, (What::V4, vec![1; 5])), (1, (What::Name, vec![]))] {
        assert!(!i.name(&w(), &named(n, &place(n, &wrong).1), 10) && !i.due(u64::MAX / 2), "nothing waits");
    }
    // four pieces each, 16 fit
    for n in 1..=4 {
        let (n, k) = place(n, &long);
        assert!(i.name(&w(), &named(n, &k), 10));
        assert_eq!(i.due(10), n > 1, "half full");
    }
    let four = (What::V4, vec![1; 4]);
    assert!(!i.name(&w(), &named(5, &place(5, &four).1), 10), "full");
    assert!(!i.name(&w(), &named(0, &place(0, &four).1), 10));
    // the save fails, and more comes: the same batch again, and the rest with the next one
    let mut other = Intake::<16>::new();
    assert!(other.name(&w(), &named(5, &place(5, &four).1), 10));
    assert!(!other.due(10 + WAIT_MS - 1) && other.due(10 + WAIT_MS), "a place alone waits like an ordinary event");
    m.fails = true;
    assert_eq!(log.save(&mut m, &mut other, 20), Err(LogError::Store(())));
    m.fails = false;
    assert!(other.name(&w(), &named(6, &place(6, &four).1), 30));
    let e = saved(Kind::Flow, 9, 1, [6, 443]).event;
    assert_eq!(other.take(&w(), &e.write(), 30), Taken::Kept);
    assert_eq!(log.save(&mut m, &mut other, 40), Ok(2), "the mark of a start, and one place");
    assert_eq!(from_log(&log, &mut m).keys().copied().collect::<Vec<_>>(), [5]);
    assert!(!other.due(30 + WAIT_MS - 1) && other.due(30 + WAIT_MS));
    assert_eq!(log.save(&mut m, &mut other, 40), Ok(2));
    assert_eq!(log.save(&mut m, &mut other, 40), Ok(0));
    // the place stands before its event
    let mut b = [0; PAGE];
    let order: Vec<bool> = log.read(&mut m, 0, &mut b).unwrap().map(|(_, e)| matches!(e, Entry::Named(_))).collect();
    assert_eq!(order, [false, true, true, false]);
    // the lasting layout: tenant 5, number 5, device 9
    assert_eq!(b[32 + 80..][..24], [5, 1, 0, 4, 5, 0, 0, 0, 5, 0, 0, 0, 9, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0]);
    assert_eq!(b[32 + 160..][..4], [5, 129, 0, 4], "shared");
    assert_eq!(log.save(&mut m, &mut i, 50), Ok(16));
    assert_eq!(from_log(&log, &mut m), (1..=4).map(|n| place(n, &long)).chain([place(5, &four), place(6, &four)]).collect());
    // every length, many rounds through the ring of the intake
    let mut want = from_log(&log, &mut m);
    for n in 100..=100 + LONGEST as u32 {
        let (n, k) = (n, (r.below(1 << 32) as u32, r.below(2) == 0, (What::Name, vec![n as u8; n as usize - 99])));
        if n - 99 > LONGEST as u32 {
            assert!(!i.name(&w(), &named(n, &k), 60));
            break;
        }
        if !i.name(&w(), &named(n, &k), 60) {
            log.save(&mut m, &mut i, 60).unwrap();
            assert!(i.name(&w(), &named(n, &k), 60));
        }
        want.insert(n, k);
    }
    log.save(&mut m, &mut i, 60).unwrap();
    assert_eq!(from_log(&log, &mut m), want);
    // a page that cannot be read costs its places and the one that goes over its edge, and mixes none
    for page in log.pages().skip(1) {
        let mut m = m.clone();
        m.pages.get_mut(&(1 + page)).unwrap()[0] ^= 0xff;
        let got = from_log(&log, &mut m);
        assert!(got.len() < want.len() && got.iter().all(|(n, k)| want.get(n) == Some(k)));
    }
}

#[test]
fn the_first_place_that_waits_counts() {
    let mut i = Intake::<16>::new();
    let k = (1, false, (What::V4, vec![1; 4]));
    assert!(i.name(&w(), &named(1, &k), 10) && i.name(&w(), &named(2, &k), 10 + WAIT_MS / 2));
    assert!(!i.due(10 + WAIT_MS - 1) && i.due(10 + WAIT_MS));
}

/// Entries that no intake writes. The page is then damaged, and gives nothing.
#[test]
fn places_in_the_log_that_cannot_be() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<16>::new();
    assert!(i.name(&w(), &named(1, &(9, false, (What::V4, vec![7; 4]))), 1));
    assert!(i.name(&w(), &named(2, &(9, false, (What::Name, vec![b'n'; 150]))), 1));
    log.save(&mut m, &mut i, 1).unwrap();
    let read = |change: &dyn Fn(&mut [u8], &mut [u8])| {
        let mut m = m.clone();
        // after the mark of the start: the address, and the first piece of the name
        let (a, b) = m.pages.get_mut(&1).unwrap()[32 + 80..].split_at_mut(80);
        change(a, b);
        log.read(&mut m, 0, &mut [0; PAGE]).map(|e| e.count())
    };
    assert_eq!(read(&|_, _| ()), Ok(5));
    assert_eq!(read(&|a, _| a[8] = 3), Ok(5), "another number could be");
    let wrong: [&dyn Fn(&mut [u8], &mut [u8]); 8] = [
        &|a, _| a[8] = 0,
        &|a, _| a[3] = 5,
        &|a, _| a[1] = 4,
        &|a, _| a[16 + 4] = 1,
        &|_, b| b[3] = 254,
        &|_, b| b[2] = 1,
        &|_, b| b[2] = 128,
        &|_, b| {
            b[2] = 192;
            b[16..80].fill(0);
        },
    ];
    for (n, w) in wrong.iter().enumerate() {
        assert_eq!(read(w), Err(LogError::Damaged), "{n}");
    }
}

/// The sealer names each place of its own tenant once.
#[test]
fn the_numbers_that_came() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 9).unwrap();
    let mut i = Intake::<64>::new();
    let (mine, other) = (w(), Writer::new(0, 6, true, &Kind::ALL));
    let long = (9, false, (What::Name, vec![b'n'; LONGEST]));
    for n in 1..=20 {
        assert!(i.name([&other, &mine, &mine][n as usize % 3], &named(n, &long), 1));
        log.save(&mut m, &mut i, 1).unwrap();
    }
    let mut came = vec![];
    let mut s = Sealer::new(5, &[0], 0, None);
    for _ in 0..log.pages().end - 1 {
        s.page(&log, &mut m, &mut [0; PAGE], |_| panic!(), |_| (), |n| came.push(n)).unwrap();
    }
    assert!(came.len() > 5);
    assert_eq!(came, (1..=20).filter(|n| n % 3 != 0).take(came.len()).collect::<Vec<_>>());
}

#[test]
fn pieces_that_do_not_belong_together() {
    let k = (1, false, (What::Name, vec![b'q'; 150]));
    let mut i = Intake::<16>::new();
    i.name(&w(), &named(3, &k), 1);
    i.cut(1);
    let p: Vec<named::Piece> = i.names().copied().collect();
    assert_eq!(p.iter().map(|p| p.at).collect::<Vec<_>>(), [0, 64, 128]);
    let go = |of: &[named::Piece]| {
        let mut j = Join::default();
        of.iter().filter_map(|p| j.add(p).map(|(t, n)| (t, n.number, n.bytes.to_vec()))).collect::<Vec<_>>()
    };
    let whole = (5, 3, vec![b'q'; 150]);
    assert_eq!(go(&p), [whole.clone()]);
    assert_eq!(go(&[p[0], p[0], p[1], p[2], p[2]]), [whole]);
    assert_eq!(go(&[p[1], p[2]]), []);
    assert_eq!(go(&[p[0], p[2]]), []);
    for other in [named::Piece { number: 4, ..p[1] }, named::Piece { tenant: 6, ..p[1] }, named::Piece { by: 2, ..p[1] }, named::Piece { shared: true, ..p[1] }, named::Piece { len: 151, ..p[1] }] {
        assert_eq!(go(&[p[0], other, p[2]]), []);
    }
}

#[derive(Clone, Default)]
struct Disk {
    things: BTreeMap<(u64, u64), Page>,
    reads: usize,
    fails: bool,
}
impl Shelf for Disk {
    type Error = ();
    fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, ()> {
        self.reads += 1;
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
type C = Catalogue<200>;

/// A chapter's bytes with the places that its events use.
fn body(events: &[Numbered], notes: &[Note], known: &Known) -> Vec<u8> {
    body_with(events, notes, known, &[], &[])
}
fn body_with(events: &[Numbered], notes: &[Note], known: &Known, came: &[u32], but: &[Numbered]) -> Vec<u8> {
    let mut parts = vec![];
    for k in Kind::ALL {
        let of: Vec<Numbered> = events.iter().filter(|e| e.saved.event.kind == k).copied().collect();
        if !of.is_empty() {
            let mut out = vec![0; room(of.len())];
            let used = write(&of, &mut vec![0; of.len()], &mut out).unwrap();
            out.truncate(used);
            parts.push(out);
        }
    }
    let mut numbers = vec![0; 2 * events.len() + came.len()];
    let mut room = vec![0; 2 * but.len()];
    let but = named::numbers(but.iter().map(|e| &e.saved), &[], &[], &mut room).unwrap();
    let numbers = named::numbers(events.iter().map(|e| &e.saved), came, but, &mut numbers).unwrap();
    let mut places = vec![0; numbers.len() * 270];
    let used = named::write(numbers.iter().filter_map(|n| Some(named(*n, known.get(n)?))), &mut places).unwrap();
    let whole: Vec<&[u8]> = parts.iter().map(|p| &p[..]).collect();
    let mut out = vec![0; 200 + 200 * notes.len() + used + parts.iter().map(|p| p.len() + 8).sum::<usize>()];
    let n = write_named(&whole, notes, &places[..used], &mut out).unwrap();
    assert_eq!(write_named(&whole, notes, &places[..used], &mut out[..n - 1]), None);
    out.truncate(n);
    out
}
fn events(b: &Body) -> Vec<Numbered> {
    let mut m = Box::new([[0; BLOCK]; COLUMNS]);
    let mut all = vec![];
    for s in b.segments() {
        let s = s.unwrap();
        (0..s.blocks()).for_each(|i| all.extend(s.pick(i, Want::ALL, &mut std::iter::empty(), &mut m).unwrap()));
    }
    all
}
/// All places of the chapters, the newest chapter first; the first of each number counts.
fn from_chapters(c: &C, d: &mut Disk) -> (Known, u64) {
    let (mut known, mut names) = (Known::new(), Names::new(5));
    let mut memory = vec![0xee; c.rows().iter().map(|r| r.len as usize).max().unwrap_or(0)];
    while !names.step(c, d, &mut memory, |_, n| {
        known.entry(n.number).or_insert((n.by, n.shared, (n.what, n.bytes.to_vec())));
    }).unwrap() {}
    (known, names.damaged)
}

#[test]
fn places_as_a_part_of_a_chapter() {
    let mut r = Rng(3);
    let known: Known = (1..=40).map(|n| (n, (n, false, text(&mut r, n)))).collect();
    let of: Vec<Numbered> = (1..=60).map(|n| Numbered { number: n, saved: saved(Kind::Flow, 1, n, [n as u32, 443]) }).collect();
    let b = body(&of, &[Note::Damaged], &known);
    let open = Body::open(&b).unwrap();
    assert_eq!(open.places().map(|p| p.unwrap().number).collect::<Vec<_>>(), (1..=40).collect::<Vec<_>>(), "41 to 60 nobody can name");
    assert_eq!((open.notes().count(), open.segments().count(), events(&open).len()), (1, 1, 60));
    // the kinds of parts stand at 16, 24 and 32, the lengths four later
    assert_eq!((b[8], b[16], b[24], b[32]), (3, 1, 2, 3));
    let mut x = b.clone();
    x[32] = 4;
    assert_eq!(Body::open(&x).err(), Some(hsde_store::segment::SegmentError::Layout));
    for (at, by) in [(36, 1), (36, 255), (20, 1), (32, 255), (24, 1), (16, 2)] {
        let mut x = b.clone();
        x[at] = x[at].wrapping_add(by);
        assert!(Body::open(&x).is_err(), "{at} {by}");
    }
    assert!(Body::open(&b[..b.len() - 1]).is_err());
    // an empty part is never written, so never read
    let bare = write_named(&[], &[], &[], &mut [0; 99]);
    assert_eq!(bare, Some(16));
    let mut x = vec![0; 24];
    x[..8].copy_from_slice(&b[..8]);
    (x[8], x[16]) = (1, 3);
    assert!(Body::open(&x).is_err());
    let mut x = b.clone();
    *x.last_mut().unwrap() = 0;
    let at = b.len() - open.places().last().map_or(0, |_| 1);
    x.truncate(at + 1);
    assert!(Body::open(&x).is_ok(), "what is in a place's bytes is not judged");
}

/// Chapters of all sizes: how many pages are read for their places, and what a broken one costs.
#[test]
fn only_the_pages_of_the_places_are_read() {
    let mut r = Rng(4);
    let mut d = Disk::default();
    let mut c = Box::new(C::open(&mut d, 99_999, Some(1)).unwrap());
    let mut known = Known::new();
    let mut want = vec![];
    for i in 0..60_u32 {
        // from none to several pages of places, behind none to several pages of events and up to 700 parts
        let numbers: Vec<u32> = (0..r.below([1, 9, 600][i as usize % 3])).map(|n| 1 + i * 1_000 + n as u32).collect();
        numbers.iter().for_each(|n| drop(known.insert(*n, (i, false, text(&mut r, *n)))));
        let mut places = vec![0; 99_999];
        let used = named::write(numbers.iter().map(|n| named(*n, &known[n])), &mut places).unwrap();
        let parts = vec![vec![1_u8; r.below(40) as usize]; r.below([1, 5, 700][i as usize / 3 % 3]) as usize];
        let whole: Vec<&[u8]> = parts.iter().map(|p| &p[..]).collect();
        let mut out = vec![0; 199_999];
        let n = write_named(&whole, &[], &places[..used], &mut out).unwrap();
        let head = 16 + 8 * (parts.len() + usize::from(used > 0));
        let (first, all) = ((n - used) / DATA, n.div_ceil(DATA));
        want.push(if used == 0 { head.div_ceil(DATA) } else { head.div_ceil(DATA) + all - first.max(head.div_ceil(DATA)).min(all) });
        let one = Chapter { tenant: 5, sources: 1, from: c.sealed(), to: c.sealed() + 1, first: None, end: Default::default(), loud: false };
        // another tenant has other names for the same numbers
        let other = body(&[Numbered { number: 1, saved: saved(Kind::Flow, 1, 1, [1, 0]) }], &[], &[(1, (0, false, (What::V4, vec![9; 4])))].into());
        c.add(&mut d, Some(1), &[(one, &out[..n]), (Chapter { tenant: 6, ..one }, &other)]).unwrap();
    }
    assert!(want.iter().any(|w| *w > 3) && want.iter().filter(|w| **w == 1).count() > 5);
    d.reads = 0;
    assert_eq!(from_chapters(&c, &mut d), (known.clone(), 0));
    assert_eq!(d.reads, want.iter().sum::<usize>());
    // too little memory, a disk that fails: said, and it goes on afterwards
    let mut names = Names::new(5);
    let mut memory = vec![0; c.rows().iter().map(|r| r.len as usize).max().unwrap()];
    let longest = c.rows().iter().filter(|r| r.tenant == 5).next_back().unwrap().len as usize;
    assert_eq!(names.step(&c, &mut d, &mut memory[..longest - 1], |_, _| ()), Err(CatalogueError::Room));
    d.fails = true;
    assert_eq!(names.step(&c, &mut d, &mut memory, |_, _| ()), Err(CatalogueError::Shelf(())));
    d.fails = false;
    let mut found = 0;
    while !names.step(&c, &mut d, &mut memory, |row, n| {
        assert_eq!((row.tenant, row.to), (5, u64::from(n.number / 1_000) + 1));
        found += 1;
    }).unwrap() {}
    assert_eq!((found, names.damaged), (known.len(), 0));
    // a chapter without its first page, and one without its last
    let rows: Vec<Row> = c.rows().iter().filter(|r| r.tenant == 5 && r.pages() > 1).copied().collect();
    d.things.remove(&(rows[0].thing, 0));
    d.things.remove(&(rows[5].thing, rows[5].pages() - 1));
    let (less, damaged) = from_chapters(&c, &mut d);
    let lost = |n: &u32| [rows[0].to, rows[5].to].contains(&(u64::from(n / 1_000) + 1));
    assert_eq!(less, known.into_iter().filter(|(n, _)| !lost(n)).collect());
    assert!((1..=2).contains(&damaged), "one that has no places is not missed");
}

/// Chapters with a beginning or places that cannot be: counted, and only what stands before the damage is given.
#[test]
fn damaged_places_are_counted() {
    let known: Known = (1..=300).map(|n| (n, (1, false, (What::Name, vec![b'n'; 30])))).collect();
    let good = body(&known.keys().map(|n| Numbered { number: 1, saved: saved(Kind::Flow, 1, 1, [*n, 0]) }).collect::<Vec<_>>(), &[], &known);
    assert!(good.len() > 2 * DATA);
    let go = |bytes: &[u8]| {
        let mut d = Disk::default();
        let mut c = Box::new(C::open(&mut d, 99, Some(1)).unwrap());
        let one = Chapter { tenant: 5, sources: 1, from: 0, to: 1, first: None, end: Default::default(), loud: false };
        c.add(&mut d, Some(1), &[(one, bytes)]).unwrap();
        d.reads = 0;
        let (k, damaged) = from_chapters(&c, &mut d);
        (k.len(), damaged, d.reads)
    };
    let changed = |at: usize, to: &[u8]| {
        let mut b = good.clone();
        b[at..at + to.len()].copy_from_slice(to);
        b
    };
    let pages = good.len().div_ceil(DATA);
    assert_eq!(go(&good), (300, 0, pages));
    assert_eq!(go(&changed(7, b"2")), (0, 1, 1), "another layout");
    assert_eq!(go(&changed(8, &[255; 4])), (0, 1, 1), "more parts than bytes");
    assert_eq!(go(&changed(28, &[255; 4])), (0, 1, 1), "more places than bytes");
    assert_eq!(go(&changed(good.len() - 34, &[0])), (299, 1, pages), "the distance of the last one");
    assert_eq!(go(&[]).1, 1);
}

/// Chapters change while somebody goes through them.
#[test]
fn chapters_that_change_meanwhile() {
    let mut d = Disk::default();
    let mut c = Box::new(C::open(&mut d, 99, Some(1)).unwrap());
    // two pages each: the beginning and the places
    let all = |i: u32| -> Known { (1..=300).map(|n| (i * 1_000 + n, (i, false, (What::Name, vec![i as u8 + 60; 30])))).collect() };
    let make = |i: u32, k: &Known| body(&all(i).keys().map(|n| Numbered { number: 1, saved: saved(Kind::Flow, 1, 1, [*n, 0]) }).collect::<Vec<_>>(), &[], k);
    for i in 0..3 {
        let one = Chapter { tenant: 5, sources: 1, from: c.sealed(), to: c.sealed() + 1, first: None, end: Default::default(), loud: false };
        c.add(&mut d, Some(1), &[(one, &make(i, &all(i)))]).unwrap();
    }
    let mut memory = vec![0; 60_000];
    let mut names = Names::new(5);
    let mut found: Vec<(u32, Vec<u8>)> = vec![];
    assert_eq!(names.step(&c, &mut d, &mut memory, |_, _| panic!("not yet")), Ok(false));
    // the newest one is written anew after its first page was read
    let less: Known = all(2).into_iter().filter(|(n, _)| n % 2 == 0).collect();
    let thing = c.rows()[2].thing;
    c.replace(&mut d, thing, None, &make(2, &less)).unwrap();
    while found.is_empty() {
        names.step(&c, &mut d, &mut memory, |_, n| found.push((n.number, n.bytes.to_vec()))).unwrap();
    }
    assert_eq!(found.iter().map(|f| f.0).collect::<Vec<_>>(), less.keys().copied().collect::<Vec<_>>());
    // the oldest two go
    names.step(&c, &mut d, &mut memory, |_, _| panic!("not yet")).unwrap();
    let one = Chapter { tenant: 5, sources: 1, from: 3, to: 4, first: None, end: Default::default(), loud: false };
    c.add(&mut d, None, &[(one, &vec![0; 95 * DATA])]).unwrap();
    assert_eq!(c.rows().iter().map(|r| r.to).collect::<Vec<_>>(), [3, 4]);
    assert_eq!(names.step(&c, &mut d, &mut memory, |_, _| panic!("nothing is left")), Ok(true));
    assert_eq!(names.damaged, 0);
}

/// Weeks of events with new places, restarts, a disk that is too small, and now and then a device that is taken out.
#[test]
fn every_event_that_is_there_can_be_named() {
    let (mut restarts, mut erased, mut gone, mut checked, mut more, mut all) = (0, 0, 0, 0, 0, 0);
    for seed in 0..40 {
        let mut r = Rng(100 + seed);
        let (mut m, mut d) = (Mem::default(), Disk::default());
        let mut log = Log::open(&mut m, 12).unwrap();
        let mut c = Box::new(C::open(&mut d, 60, Some(1)).unwrap());
        log.hold(0);
        let mut i = Box::new(Intake::<128>::new());
        // what the giver of numbers has in memory, and what was ever given
        let (mut known, mut ever, mut out) = (Known::new(), Known::new(), BTreeSet::new());
        let (mut seq, mut next, mut now) = (0, 1, 0);
        for _ in 0..250 {
            match r.below(40) {
                0 => {
                    // the power goes: what was not saved is gone, also from the memory of the giver
                    restarts += 1;
                    log = Log::open(&mut m, 12).unwrap();
                    c = Box::new(C::open(&mut d, 60, None).unwrap());
                    log.hold(c.sealed());
                    (*i, seq) = (Intake::new(), 0);
                    known = from_chapters(&c, &mut d).0;
                    known.append(&mut from_log(&log, &mut m));
                    known.retain(|n, _| !out.contains(n));
                    assert!(known.iter().all(|(n, k)| ever[n].2 == k.2));
                }
                1 if c.sealed() > 0 => {
                    // device 3 is taken out: of the events, and of the places those that only its events used
                    erased += 1;
                    seal(&mut c, &mut d, &mut log, &mut m, &known);
                    log.save(&mut m, &mut i, now).unwrap();
                    seal(&mut c, &mut d, &mut log, &mut m, &known);
                    // others may use them in the page that is still being filled
                    let (mut left, mut b) = (BTreeSet::new(), [0; PAGE]);
                    for page in log.pages() {
                        left.extend(log.read(&mut m, page, &mut b).unwrap().filter_map(|(_, e)| if let Entry::Event(s) = e { Some(s) } else { None }).filter(|s| s.event.device != 3).flat_map(|s| named::places(&s)));
                    }
                    let all: Vec<(Row, Vec<u8>)> = c.rows().to_vec().into_iter().map(|r| (r, c.read(&mut d, &r, &mut vec![0; r.len as usize]).unwrap().to_vec())).collect();
                    for (_, old) in &all {
                        left.extend(events(&Body::open(old).unwrap()).iter().filter(|e| e.saved.event.device != 3).flat_map(|e| named::places(&e.saved)));
                    }
                    for (row, old) in &all {
                        let b = Body::open(old).unwrap();
                        let of: Vec<Numbered> = events(&b).into_iter().filter(|e| e.saved.event.device != 3).collect();
                        let notes: Vec<Note> = b.notes().map(|n| n.unwrap()).filter(|n| !matches!(n, Note::Apart(m, _) if m.device == 3)).collect();
                        let had: Known = b.places().map(|p| p.unwrap()).map(|p| (p.number, (if p.by == 3 { u32::MAX } else { p.by }, p.shared, (p.what, p.bytes.to_vec())))).collect();
                        let was: BTreeSet<u32> = events(&b).iter().flat_map(|e| named::places(&e.saved)).collect();
                        // those that came here and are used elsewhere stay
                        let came: Vec<u32> = had.keys().copied().filter(|n| left.contains(n) && !was.contains(n)).collect();
                        c.replace(&mut d, row.thing, of.first().map(|e| e.saved.event.occurred), &body_with(&of, &notes, &had, &came, &[])).unwrap();
                    }
                    while log.clear(&mut m, 99).unwrap() > 0 {}
                    // the last page of the log cannot be cleared yet; its places of this device are known to the giver
                    out.extend(known.iter().filter(|(n, k)| k.0 == 3 && !left.contains(n)).map(|(n, _)| *n));
                    known.retain(|n, _| !out.contains(n));
                }
                _ => {}
            }
            for _ in 0..r.below(60) {
                now += 1 + r.below(50);
                let device = 1 + if r.below(3) == 0 { 0 } else { r.below(6) as u32 };
                let mut place = |r: &mut Rng, i: &mut Intake<128>, name: bool| {
                    if r.below(4) > 0 {
                        if let Some(n) = known.keys().copied().filter(|n| (known[n].2.0 == What::Name) == name).nth(r.below(20) as usize) {
                            return n;
                        }
                    }
                    while [1, 2].contains(&(next % 5)) != name {
                        next += 1;
                    }
                    let k = (device, false, text(r, next));
                    next += 1;
                    if !i.name(&w(), &named(next - 1, &k), now) {
                        return 0;
                    }
                    ever.insert(next - 1, k.clone());
                    known.insert(next - 1, k);
                    next - 1
                };
                let a = place(&mut r, &mut i, false);
                let e = if r.below(3) == 0 { (Kind::Name, [place(&mut r, &mut i, true), a]) } else { (Kind::Flow, [a, 443]) };
                seq += 1;
                let mut e = saved(e.0, device, seq, e.1).event;
                (e.start, e.occurred) = (log.opened(), 1_000 + now);
                i.take(&w(), &e.write(), now);
            }
            if log.save(&mut m, &mut i, now).is_err() {
                gone += seal(&mut c, &mut d, &mut log, &mut m, &known);
                log.save(&mut m, &mut i, now).unwrap();
            }
            if r.below(10) == 0 {
                // what somebody finds who has only the disk
                let (mut have, broken) = from_chapters(&c, &mut d);
                have.append(&mut from_log(&log, &mut m));
                assert_eq!(broken, 0);
                let mut used = BTreeSet::new();
                for row in c.rows().to_vec() {
                    let bytes = c.read(&mut d, &row, &mut vec![0; row.len as usize]).unwrap().to_vec();
                    let b = Body::open(&bytes).unwrap();
                    let mine: BTreeSet<u32> = events(&b).iter().flat_map(|e| named::places(&e.saved)).filter(|n| *n != 0 && !out.contains(n)).collect();
                    let has: BTreeSet<u32> = b.places().map(|p| p.unwrap().number).collect();
                    assert!(has.is_superset(&mine), "each chapter has the places of its own events");
                    (more, all) = (more + has.len() - mine.len(), all + has.len());
                    used.extend(mine);
                }
                let mut b = [0; PAGE];
                for page in log.pages() {
                    used.extend(log.read(&mut m, page, &mut b).unwrap().filter_map(|(_, e)| if let Entry::Event(s) = e { Some(s) } else { None }).flat_map(|s| named::places(&s)));
                }
                for n in used.iter().filter(|n| **n != 0 && !out.contains(n)) {
                    assert_eq!(have[n].2, ever[n].2);
                    checked += 1;
                }
                // whoever was taken out is in no chapter
                assert!(from_chapters(&c, &mut d).0.keys().all(|n| !out.contains(n)));
            }
        }
    }
    println!("{restarts} restarts, {erased} times taken out, {gone} chapters went for want of room, {checked} numbers named; {more} of {all} places are in a chapter without an event there");
    // the edge between two sealings: 3.8 % here, where a log has only 12 pages
    assert!(more * 20 < all);
    assert!(restarts > 100 && erased > 100 && gone > 100 && checked > 50_000);
}
/// All full pages of the log into a chapter, and a companion where there is one. How many old ones went.
fn seal(c: &mut C, d: &mut Disk, log: &mut Log, m: &mut Mem, known: &Known) -> usize {
    let to = log.pages().end.saturating_sub(1);
    if to <= c.sealed() {
        return 0;
    }
    let before = c.rows().last().map(|r| (r.to, r.end));
    let mut s = Sealer::new(5, &[0], c.sealed(), before);
    let (mut events, mut notes, mut came, mut b) = (vec![], vec![], vec![], [0; PAGE]);
    for _ in c.sealed()..to {
        s.page(log, m, &mut b, |e| events.push(e), |n| notes.push(n), |n| came.push(n)).unwrap();
    }
    let (loud, one) = (Loud::find(events.iter()), s.end());
    notes.extend(loud.notes());
    let (theirs, others): (Vec<Numbered>, Vec<Numbered>) = events.iter().partition(|e| loud.has(e));
    let (x, y) = (body_with(&others, &notes, known, &came, &theirs), body(&theirs, &[], known));
    let new = [(one, &x[..]), (Chapter { loud: true, ..one }, &y[..])];
    let gone = c.add(d, Some(1), &new[..1 + usize::from(!theirs.is_empty())]).unwrap();
    log.hold(c.sealed());
    gone
}

/// What the places cost, for a chapter with the shape of the recorded home: 16,000 events, 1,500 places, a quarter of them names.
#[test]
fn what_they_cost() {
    let mut r = Rng(5);
    let known: Known = (0..1_500).map(|n| (80_000 + n * 3, (r.below(30) as u32, false, if n % 4 == 0 { (What::Name, vec![b'a' + (n % 26) as u8; 12 + n as usize % 25]) } else if n % 4 == 1 { (What::V6, vec![n as u8; 16]) } else { (What::V4, vec![n as u8; 4]) }))).collect();
    let numbers: Vec<u32> = known.keys().copied().collect();
    let of: Vec<Numbered> = (0..16_000).map(|i| Numbered { number: i, saved: saved(Kind::Flow, r.below(30) as u32, i + 1, [numbers[r.below(1_500).min(r.below(1_500)) as usize], 443]) }).collect();
    let (with, without) = (body(&of, &[], &known), body(&of, &[], &Known::new()));
    let t = std::time::Instant::now();
    let mut seen = 0;
    for _ in 0..100 {
        seen += Body::open(&with).unwrap().places().filter(|p| p.is_ok()).count();
    }
    println!("{} bytes with the places, {} without; {} a place; {:.1} ns to read one", with.len(), without.len(), (with.len() - without.len()) / 1_500, t.elapsed().as_nanos() as f64 / seen as f64);
    assert!(with.len() - without.len() < 16 * 1_500);
}
