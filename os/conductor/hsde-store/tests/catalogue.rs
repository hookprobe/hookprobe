// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The rules of the catalogue by hand, a cut after every single write, and a model of what must be there after random changes.
use hsde_store::catalogue::*;
use hsde_store::chapter::*;
use hsde_store::intake::*;
use hsde_store::log::*;
use hsde_store::seal::DATA;
use hsde_store::segment::SegmentError;
use std::collections::BTreeMap;

type Things = BTreeMap<(u64, u64), Page>;

/// A disk that keeps each write at once, and stops after `left` of them.
#[derive(Clone, Default)]
struct Disk {
    things: Things,
    left: Option<usize>,
    writes: usize,
    /// Everything that was ever written, but the head: a name never stands for two things.
    ever: Things,
}
impl Disk {
    fn write(&mut self) -> Result<(), ()> {
        self.writes += 1;
        match &mut self.left {
            Some(0) => Err(()),
            Some(n) => {
                *n -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }
    fn names(&self) -> Vec<u64> {
        let mut n: Vec<u64> = self.things.keys().map(|k| k.0).collect();
        n.dedup();
        n
    }
}
impl Shelf for Disk {
    type Error = ();
    fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, ()> {
        Ok(self.things.get(&(thing, page)).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, thing: u64, page: u64, _: Option<u16>, from: &Page) -> Result<(), ()> {
        self.write()?;
        self.things.insert((thing, page), *from);
        let was = self.ever.insert((thing, page), *from);
        assert!(thing == 0 || was.is_none_or(|w| w == *from), "{thing} {page} is used again");
        Ok(())
    }
    fn remove(&mut self, thing: u64) -> Result<(), ()> {
        self.write()?;
        self.things.retain(|k, _| k.0 != thing);
        Ok(())
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, ()> {
        Ok(self.things.range((thing + 1, 0)..).next().map(|(k, _)| k.0))
    }
    fn commit(&mut self) -> Result<(), ()> {
        self.write()
    }
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

/// The end of a chapter after one event, a loss and `starts` starts.
fn end(tenant: u16, at: u64, starts: u32) -> Place {
    let mut p = Place::default();
    let event = Event { kind: Kind::Flow, schema: 1, clock: Clock::Network, start: 1, seq: 1, occurred: at, device: 1, body: [0; BODY] };
    p.pass(tenant, &Entry::Event(Saved { event, source: 0, tenant, observed: true, received: at + 9 }));
    (0..starts).for_each(|_| {
        p.pass(tenant, &Entry::Opened(2));
    });
    p
}
fn chapter(tenant: u16, from: u64, to: u64) -> Chapter {
    Chapter { tenant, sources: tenant as u8, from, to, first: (tenant != 3).then_some(to * 10), end: if tenant == 3 { Place::default() } else { end(tenant, to, (to % 3) as u32) }, loud: false }
}
/// Bytes that say whose they are.
fn bytes(tenant: u16, to: u64, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u64 * 7 + to * 31 + u64::from(tenant)) as u8).collect()
}
type C = Catalogue<60>;

fn add(c: &mut C, d: &mut Disk, to: u64, now: Option<u64>, of: &[(u16, usize)]) -> Result<usize, CatalogueError<()>> {
    let b: Vec<Vec<u8>> = of.iter().map(|(t, len)| bytes(*t, to, *len)).collect();
    let new: Vec<(Chapter, &[u8])> = of.iter().zip(&b).map(|((t, _), b)| (chapter(*t, c.sealed(), to), &b[..])).collect();
    c.add(d, now, &new)
}
fn new<'a>(c: &C, to: u64, of: &[(u16, &'a [u8])]) -> Vec<(Chapter, &'a [u8])> {
    of.iter().map(|(t, b)| (chapter(*t, c.sealed(), to), *b)).collect()
}
/// Tenant, end, since, and the bytes from the disk.
fn all(c: &C, d: &mut Disk) -> Vec<(u16, u64, Option<u64>, Vec<u8>)> {
    let mut out = vec![0; 99_999];
    c.rows().iter().map(|r| (r.tenant, r.to, r.since, c.read(d, r, &mut out).unwrap().to_vec())).collect()
}
fn short(c: &C) -> Vec<(u16, u64)> {
    c.rows().iter().map(|r| (r.tenant, r.to)).collect()
}

#[test]
fn chapters_are_there_after_a_start() {
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 100, Some(500)).unwrap();
    assert_eq!((c.sealed(), c.rows().len()), (0, 0));
    // begun, not yet used: the first moment lasts too
    c = C::open(&mut d, 100, Some(900)).unwrap();
    assert_eq!(add(&mut c, &mut d, 4, Some(1_000), &[(1, 9_000), (3, 4_032)]), Ok(0));
    assert_eq!(add(&mut c, &mut d, 9, None, &[(3, 1), (1, 0), (2, 4_033)]), Ok(0));
    assert_eq!(add(&mut c, &mut d, 10, Some(3_000), &[(1, 5), (2, 5), (3, 5)]), Ok(0));
    let want = |t, to, since, len| (t, to, Some(since), bytes(t, to, len));
    let all_of = [want(1, 4, 500, 9_000), want(3, 4, 500, 4_032), want(3, 9, 1_000, 1), want(1, 9, 1_000, 0), want(2, 9, 1_000, 4_033), want(1, 10, 1_000, 5), want(2, 10, 1_000, 5), want(3, 10, 1_000, 5)];
    assert_eq!(all(&c, &mut d), all_of);
    assert_eq!((c.pages(), c.sealed()), (3 + 1 + 1 + 2 + 3, 10));
    let again = C::open(&mut d, 100, None).unwrap();
    assert_eq!(again.rows(), c.rows());
    assert_eq!((all(&again, &mut d), again.sealed()), (all_of.to_vec(), 10));
    let r = again.rows()[1];
    assert_eq!((r.from, r.to, r.first, r.sources, r.end), (0, 4, None, 3, Place::default()));
    assert_eq!((again.rows()[0].first, again.rows()[0].end), (Some(40), end(1, 4, 1)));
    assert_eq!(d.names().len(), 1 + 1 + 7, "the head, the list, and all but the empty one");
    assert_eq!(again.read(&mut d, &r, &mut [0; 4_031]), Err(CatalogueError::Room));
    d.things.remove(&(r.thing, 0));
    assert_eq!(again.read(&mut d, &r, &mut [0; 4_032]), Err(CatalogueError::Damaged));
}

#[test]
fn what_does_not_follow_is_refused_and_changes_nothing() {
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 10, Some(1)).unwrap();
    add(&mut c, &mut d, 5, Some(2), &[(1, 10), (2, 10)]).unwrap();
    let (before, rows) = (d.things.clone(), c.rows().to_vec());
    let (a, b) = (chapter(1, 5, 8), chapter(2, 5, 8));
    let e = Err(CatalogueError::Chapters);
    assert_eq!(c.add(&mut d, None, &[]), e);
    assert_eq!(c.add(&mut d, None, &[(a, &[])]), e, "tenant 2 is missing");
    assert_eq!(c.add(&mut d, None, &[(a, &[]), (b, &[]), (a, &[])]), e);
    assert_eq!(c.add(&mut d, None, &[(a, &[]), (chapter(2, 5, 9), &[])]), e);
    for from in [4, 6] {
        assert_eq!(c.add(&mut d, None, &[(chapter(1, from, 8), &[]), (chapter(2, from, 8), &[])]), e);
    }
    assert_eq!(c.add(&mut d, None, &[(chapter(1, 5, 5), &[]), (chapter(2, 5, 5), &[])]), e, "no pages");
    assert_eq!(c.add(&mut d, None, &[(a, &[0; 5 * DATA + 1]), (b, &[0; 5 * DATA])]), Err(CatalogueError::Room));
    assert_eq!(c.replace(&mut d, 99, None, &[]), Err(CatalogueError::Unknown));
    let thing = c.rows()[0].thing;
    assert_eq!(c.replace(&mut d, thing, None, &[0; 9 * DATA + 1]), Err(CatalogueError::Room));
    assert_eq!((&d.things, c.rows()), (&before, &rows[..]));
    // bytes that are no chapter are never passed by; ones that are, by their times; and a new one has times of its own
    assert_eq!(c.rows()[0].times.undated, 1);
    let mut small = [0; 200];
    let used = write_body(&[], &[Note::Restarts(1, (3, 4))], &mut small).unwrap();
    c.replace(&mut d, thing, None, &small[..used]).unwrap();
    let t = C::open(&mut d, 10, None).unwrap().rows()[0].times;
    assert_eq!((t.first, t.last, t.undated, c.rows()[0].times), (3, 4, 0, t));
    let thing = c.rows()[0].thing;
    // and all of it may be used
    c.replace(&mut d, thing, Some(77), &[0; 9 * DATA]).unwrap();
    assert_eq!((c.rows()[0].first, c.rows()[1].first), (Some(77), Some(50)));
    assert_eq!(c.add(&mut d, None, &[(a, &[0; 5 * DATA]), (b, &[0; 5 * DATA])]), Ok(2));
    assert_eq!(short(&c), [(1, 8), (2, 8)]);
    let many: Vec<_> = (0..61).map(|t| (chapter(t, 8, 9), &[][..])).collect();
    assert_eq!(c.add(&mut d, None, &many), Err(CatalogueError::Room), "more tenants than places");
    assert_eq!((short(&c), add(&mut c, &mut d, 9, None, &[(1, 1), (2, 1)])), (vec![(1, 8), (2, 8)], Ok(1)), "and nothing went for it");
}

#[test]
fn what_goes_by_age() {
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 100, None).unwrap();
    // since: unknown, 100, 100 (no clock), 300, 400
    for (to, now) in [(1, Some(100)), (2, None), (3, Some(300)), (4, Some(400)), (5, Some(500))] {
        add(&mut c, &mut d, to, now, &[(1, 10), (2, 10)]).unwrap();
    }
    assert_eq!(c.rows().iter().map(|r| r.since).step_by(2).collect::<Vec<_>>(), [None, Some(100), Some(100), Some(300), Some(400)]);
    assert_eq!(c.age(&mut d, 199, 100), Ok(0));
    assert_eq!(c.age(&mut d, 50, 100), Ok(0), "a clock that went back removes nothing");
    let mut one = (d.clone(), C::open(&mut d.clone(), 100, None).unwrap());
    assert_eq!(c.age(&mut d, 200, 100), Ok(6), "the one of unknown age is older than the next");
    assert_eq!(short(&c), [(1, 4), (2, 4), (1, 5), (2, 5)]);
    assert_eq!((c.sealed(), C::open(&mut d, 100, None).unwrap().rows()), (5, c.rows()));
    assert_eq!(one.1.age(&mut one.0, 500, 100), Ok(10));
    assert_eq!((one.1.sealed(), one.0.names().len()), (5, 1), "only the head is left");
    add(&mut one.1, &mut one.0, 6, None, &[(9, 10)]).unwrap();
    assert_eq!(one.1.rows()[0].since, Some(500));
}

#[test]
fn who_makes_room() {
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 20, Some(1)).unwrap();
    let p = DATA;
    add(&mut c, &mut d, 1, None, &[(1, p), (2, 4 * p)]).unwrap();
    add(&mut c, &mut d, 2, None, &[(1, p), (2, 4 * p)]).unwrap();
    add(&mut c, &mut d, 3, None, &[(1, p), (2, 4 * p)]).unwrap();
    assert_eq!(add(&mut c, &mut d, 4, None, &[(1, p), (2, 4 * p)]), Ok(0), "exactly full");
    assert_eq!(add(&mut c, &mut d, 5, None, &[(1, p), (2, 4 * p)]), Ok(2));
    assert_eq!(short(&c), [(1, 1), (1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (1, 5), (2, 5)], "the oldest of the one that has the most");
    assert_eq!(c.pages(), 17);
    // by number of places
    let mut c = C::open(&mut Disk::default(), 9_999, None).unwrap();
    let mut d = Disk::default();
    c = { let _ = c; C::open(&mut d, 9_999, None).unwrap() };
    for to in 1..=20 {
        assert_eq!(add(&mut c, &mut d, to, None, &[(1, 1), (2, p + 1), (3, 1)]), Ok(0));
    }
    assert_eq!(add(&mut c, &mut d, 21, None, &[(1, 1), (2, 1), (3, 1)]), Ok(3));
    assert_eq!(c.rows().iter().filter(|r| r.tenant == 2).map(|r| r.to).collect::<Vec<_>>(), (4..=21).collect::<Vec<_>>());
}

/// Every change, cut after every single write: what is there is all of the old or all of the new, and nothing else.
#[test]
fn a_cut_after_every_write() {
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 30, Some(10)).unwrap();
    for to in 1..=4 {
        add(&mut c, &mut d, to, Some(to * 100), &[(1, 9_000), (2, 5_000)]).unwrap();
    }
    let thing = c.rows()[3].thing;
    type Make<'a> = &'a dyn Fn(&mut C, &mut Disk) -> Result<usize, CatalogueError<()>>;
    let (one, two, eight) = (bytes(1, 5, 30_000), bytes(2, 5, 5_000), bytes(8, 8, 9_000));
    let changes: [Make; 7] = [
        // the pages first, some at a time
        &|c, d| {
            let new = new(c, 5, &[(1, &one), (2, &two)]);
            while !c.ahead(d, &Change::Add { now: Some(900), new: &new }, 3)? {}
            c.add(d, Some(900), &new)
        },
        &|c, d| {
            while !c.ahead(d, &Change::Replace { thing, first: Some(7), bytes: &eight }, 1)? {}
            c.replace(d, thing, Some(7), &eight).map(|_| 0)
        },
        &|c, d| {
            while !c.ahead(d, &Change::Age { now: 500, most: 250 }, 1)? {}
            c.age(d, 500, 250)
        },
        &|c, d| add(c, d, 5, Some(900), &[(1, 9_000), (2, 5_000)]),
        &|c, d| add(c, d, 5, Some(900), &[(1, 30_000), (2, 5_000), (3, 9_000)]),
        &|c, d| c.age(d, 500, 250),
        &|c, d| c.replace(d, thing, Some(7), &bytes(8, 8, 4_097)).map(|_| 0),
    ];
    let mut cuts = 0;
    for change in changes {
        let old = (all(&c, &mut d), c.sealed());
        let mut whole = d.clone();
        whole.writes = 0;
        let mut after = C::open(&mut whole, 30, None).unwrap();
        change(&mut after, &mut whole).unwrap();
        let new = (all(&after, &mut whole), after.sealed());
        assert_ne!(old, new);
        let mut seen = [0, 0];
        for left in 0..whole.writes {
            let mut cut = d.clone();
            let mut c = C::open(&mut cut, 30, None).unwrap();
            cut.left = Some(left);
            assert_eq!(change(&mut c, &mut cut), Err(CatalogueError::Shelf(())));
            assert_eq!(change(&mut c, &mut cut), Err(CatalogueError::Reopen));
            assert_eq!(c.age(&mut cut, 9_999, 1), Err(CatalogueError::Reopen));
            assert_eq!(c.replace(&mut cut, thing, None, &[]), Err(CatalogueError::Reopen));
            // the cleaning at the start is cut too
            for more in 0..3 {
                cut.left = Some(more);
                let _ = C::open(&mut cut, 30, None);
            }
            cut.left = None;
            let mut c = C::open(&mut cut, 30, None).unwrap();
            let found = (all(&c, &mut cut), c.sealed());
            assert!(found == old || found == new, "cut after {left}");
            seen[usize::from(found == new)] += 1;
            assert_eq!(cut.names().len(), 2 + c.rows().len(), "nothing is left lying about");
            // something else comes next: what was there under any name before is never mixed up with it
            if found == old {
                let mut other = cut.clone();
                let mut c = C::open(&mut other, 30, None).unwrap();
                add(&mut c, &mut other, 5, None, &[(1, 13_000), (2, 9_000)]).unwrap();
                assert!(C::open(&mut other, 30, None).unwrap().rows() == c.rows());
            }
            // and it goes on
            if found == old {
                change(&mut c, &mut cut).unwrap();
                assert_eq!((all(&c, &mut cut), c.sealed()), new);
            }
            cuts += 1;
        }
        assert!(seen[0] > 1 && seen[1] > 0, "{seen:?}");
    }
    // the very first start
    let mut e = Disk { left: Some(0), ..Disk::default() };
    assert!(C::open(&mut e, 30, Some(1)).is_err());
    e.left = None;
    assert!(C::open(&mut e, 30, Some(1)).unwrap().rows().is_empty());
    println!("{cuts} cuts");
}

/// What is written ahead is used when the change is the one that was meant, and does no harm when it is not.
#[test]
fn pages_written_ahead() {
    let mut first = Disk::default();
    let mut c = C::open(&mut first, 60, Some(10)).unwrap();
    for to in 1..=3 {
        add(&mut c, &mut first, to, Some(to * 100), &[(1, 9_000), (2, 5_000)]).unwrap();
    }
    let thing = c.rows()[0].thing;
    let (one, two) = (bytes(1, 5, 30_000), bytes(2, 5, 5_000));
    let (first_two, other_two): ([(u16, &[u8]); 2], [(u16, &[u8]); 2]) = ([(1, &one), (2, &two)], [(1, &two), (2, &one)]);
    // 8 pages and 2 and the list; three at a time, and the last call writes nothing
    let some = |c: &mut C, d: &mut Disk, to: u64, of: &[(u16, &[u8])], pages: u64| {
        let new = new(c, to, of);
        c.ahead(d, &Change::Add { now: Some(to), new: &new }, pages)
    };
    let ahead = |c: &mut C, d: &mut Disk, calls: usize| (0..calls).map(|_| { let w = d.writes; (some(c, d, 5, &first_two, 3).unwrap(), d.writes - w) }).collect::<Vec<_>>();
    let change = |c: &mut C, d: &mut Disk| add(c, d, 5, Some(900), &[(1, 30_000), (2, 5_000)]).unwrap();
    let plain = {
        let (mut d, mut c) = (first.clone(), C::open(&mut first, 60, None).unwrap());
        change(&mut c, &mut d);
        all(&c, &mut d)
    };
    for calls in 0..6 {
        type Between<'a> = &'a dyn Fn(&mut C, &mut Disk);
        let between: [Between; 6] = [
            &|_, _| {},
            &|c, d| assert_eq!(c.age(d, 1, 9_999), Ok(0)),
            &|c, d| c.renew(d).unwrap(),
            &|c, d| assert!(!some(c, d, 5, &other_two, 1).unwrap()),
            &|c, d| assert!(!c.ahead(d, &Change::Replace { thing, first: None, bytes: &one }, 1).unwrap()),
            &|c, d| *c = C::open(d, 60, None).unwrap(),
        ];
        for (i, other) in between.into_iter().enumerate() {
            let (mut d, mut c) = (first.clone(), C::open(&mut first, 60, None).unwrap());
            let did = ahead(&mut c, &mut d, calls);
            // each with its commit
            assert_eq!(did, [(false, 4), (false, 4), (false, 4), (false, 3), (true, 0), (true, 0)][..calls]);
            let there = all(&c, &mut d);
            assert_eq!(there.len(), 6, "nobody sees them yet");
            other(&mut c, &mut d);
            let before = d.writes;
            change(&mut c, &mut d);
            let kept = if i < 2 { (3 * calls).min(11) } else { 0 };
            // the head, and what is removed: the old list and names that were given up
            let gone = 1 + if (3..5).contains(&i) { 1 + [0, 1, 1, 2, 3, 3][calls] } else { 0 };
            assert_eq!(d.writes - before, 11 - kept + 1 + gone + 1, "{calls} {i}");
            assert_eq!(all(&c, &mut d), plain);
            assert_eq!(d.names().len(), 2 + c.rows().len(), "nothing is left lying about");
            // a chapter written anew after pages for others
            some(&mut c, &mut d, 6, &first_two, 3).unwrap();
            c.replace(&mut d, thing, None, &two).unwrap();
            assert_eq!((c.read(&mut d, &c.rows()[0], &mut [0; 9_999]).unwrap(), d.names().len()), (&two[..], 2 + c.rows().len()));
            assert_eq!(C::open(&mut d, 60, None).unwrap().rows(), c.rows());
        }
    }
    // before the first chapter, and with the power gone
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 60, Some(1)).unwrap();
    assert!(!some(&mut c, &mut d, 5, &first_two, 1).unwrap());
    c.renew(&mut d).unwrap();
    assert_eq!(d.names(), [0]);
    let mut e = d.clone();
    // the pages from before are gone, and nobody counts on them; also when the same memory is loaded once more
    for again in [false, true] {
        assert!(!some(&mut c, &mut e, 5, &first_two, 1).unwrap());
        if again { c.load(&mut e, 60, None).unwrap() } else { c.renew(&mut e).unwrap() }
        change(&mut c, &mut e);
        assert_eq!(all(&c, &mut e).iter().map(|r| &r.3[..]).collect::<Vec<_>>(), [&one[..], &two[..]]);
        c.age(&mut e, u64::MAX, 1).unwrap();
        (c, e) = (C::open(&mut d, 60, None).unwrap(), d.clone());
    }
    // a name that nobody gave here is only removed
    e.things.insert((u64::MAX - 1, 0), [1; PAGE]);
    assert!(C::open(&mut e, 60, None).is_ok() && C::open(&mut e, 60, None).is_ok() && e.names() == [0]);
    assert!(!some(&mut c, &mut d, 5, &first_two, 1).unwrap());
    assert!(C::open(&mut d, 60, None).unwrap().rows().is_empty() && d.names() == [0]);
    d.left = Some(1);
    assert_eq!((some(&mut c, &mut d, 5, &first_two, 3), some(&mut c, &mut d, 5, &first_two, 3)), (Err(CatalogueError::Shelf(())), Err(CatalogueError::Reopen)));
}

/// However many chapters there are: no step writes more than it is told to, and nobody sees a change before its head.
#[test]
fn a_long_list_in_pieces() {
    let mut d = Disk::default();
    let mut c = Box::new(Catalogue::<1_500>::open(&mut d, 9_999, Some(0)).unwrap());
    let b = bytes(1, 1, 9);
    for to in 1..=700 {
        let new = [(chapter(1, c.sealed(), to), &b[..]), (chapter(2, c.sealed(), to), &b[..])];
        c.add(&mut d, Some(to * 10), &new).unwrap();
    }
    let thing = c.rows()[9].thing;
    let new = [(chapter(1, 700, 701), &b[..]), (chapter(2, 700, 701), &b[..])];
    // pages of the list after it, chapters' pages
    for (change, pages) in [(Change::Renew, 34usize), (Change::Age { now: 7_000, most: 2_000 }, 10), (Change::Replace { thing: 0, first: None, bytes: &b }, 11), (Change::Add { now: None, new: &new }, 12)] {
        // the one to replace went with the old ones
        let change = if let Change::Replace { first, bytes, .. } = change { Change::Replace { thing: c.rows()[9].thing, first, bytes } } else { change };
        let (before, mut steps, mut wrote) = (c.rows().to_vec(), 0, 0);
        loop {
            let w = d.writes;
            let done = c.ahead(&mut d, &change, 4).unwrap();
            assert!(d.writes - w <= 5 && c.rows() == before && Catalogue::<1_500>::open(&mut d.clone(), 9_999, None).unwrap().rows() == before);
            if done {
                break;
            }
            (steps, wrote) = (steps + 1, wrote + d.writes - w - 1);
        }
        assert_eq!((wrote, steps), (pages, pages.div_ceil(4)));
        let things = d.names().len();
        let w = d.writes;
        c.change(&mut d, &change).unwrap();
        assert_eq!(d.writes - w, 2 + things - d.names().len(), "the head, what goes, and the commit");
        assert!(Catalogue::<1_500>::open(&mut d, 9_999, None).unwrap().rows() == c.rows());
    }
    assert!(c.rows().iter().all(|r| r.thing != thing));
    // another change than the one that was begun: it still comes to its end
    c.ahead(&mut d, &Change::Age { now: 7_000, most: 1_000 }, 4).unwrap();
    let steps = (0..99).take_while(|_| !c.ahead(&mut d, &Change::Renew, 4).unwrap()).count();
    assert!(steps < 9, "{steps}");
    // more chapters at once than there can be
    let many: Vec<_> = (1..=17).map(|t| (chapter(t, c.sealed(), 900), &b[..])).collect();
    assert_eq!(c.add(&mut d, None, &many), Err(CatalogueError::Room));
    // the same change twice: what the first one wrote ahead is not taken for the second one's
    while !c.ahead(&mut d, &Change::Renew, 9).unwrap() {}
    for _ in 0..2 {
        c.renew(&mut d).unwrap();
        assert!(Catalogue::<1_500>::open(&mut d, 9_999, None).unwrap().rows() == c.rows());
    }
}

/// Random changes against a plain list with the same rules.
#[test]
fn random_changes_equal_a_plain_list() {
    let mut r = Rng(3);
    let mut went = [0; 2];
    for _ in 0..60 {
        let (mut d, mut now, mut to) = (Disk::default(), 1_000, 0);
        let mut c = C::open(&mut d, 40, Some(now)).unwrap();
        let mut plain: Vec<(u16, u64, Option<u64>, Vec<u8>)> = vec![];
        let mut last = now;
        for _ in 0..40 {
            now += r.below(100);
            // some pages of a change, which then comes or not
            let mut some = |c: &mut C, d: &mut Disk, change: &Change| (0..r.below(5)).for_each(|_| { let pages = 1 + r.below(6); c.ahead(d, change, pages).unwrap(); });
            some(&mut c, &mut d, &[Change::Renew, Change::Age { now, most: 700 }][now as usize % 2]);
            let kind = (now / 2) % 8;
            match kind {
                0 => {
                    let most = 200 + now % 900;
                    some(&mut c, &mut d, &Change::Age { now, most });
                    let before = plain.len();
                    plain.retain(|p| now - p.2.unwrap() < most);
                    assert_eq!(c.age(&mut d, now, most), Ok(before - plain.len()));
                    went[0] += before - plain.len();
                }
                1 if !plain.is_empty() => {
                    let i = now as usize / 16 % plain.len();
                    let less = plain[i].3.len() / 2;
                    plain[i].3 = bytes(9, i as u64, less);
                    let thing = c.rows()[i].thing;
                    some(&mut c, &mut d, &Change::Replace { thing, first: None, bytes: &plain[i].3 });
                    c.replace(&mut d, thing, None, &plain[i].3).unwrap();
                }
                2 => c = C::open(&mut d, 40, Some(now)).unwrap(),
                _ => {
                    to += 1 + r.below(9);
                    let of: Vec<(u16, usize)> = (0..4).map(|t| (t, r.below(9_000) as usize, r.below(3) == 0)).filter(|(t, _, new)| *new || plain.iter().any(|p| p.0 == *t)).map(|(t, len, _)| (t, len)).collect();
                    if of.is_empty() {
                        to = c.sealed();
                        continue;
                    }
                    let pages = |v: &[(u16, u64, Option<u64>, Vec<u8>)], t: Option<u16>| v.iter().filter(|p| t.is_none_or(|t| p.0 == t)).map(|p| p.3.len().div_ceil(DATA)).sum::<usize>();
                    let need: usize = of.iter().map(|o| o.1.div_ceil(DATA)).sum();
                    let mut gone = 0;
                    while pages(&plain, None) + need > 40 || plain.len() + of.len() > 60 {
                        let most = (0..4).map(|t| pages(&plain, Some(t))).max().unwrap();
                        // of several with as much, the one whose chapter was sealed last
                        let t = plain.iter().rev().map(|p| p.0).find(|t| pages(&plain, Some(*t)) == most).unwrap();
                        plain.remove(plain.iter().position(|p| p.0 == t).unwrap());
                        gone += 1;
                    }
                    let b: Vec<_> = of.iter().map(|(t, len)| bytes(*t, to, *len)).collect();
                    let new = new(&c, to, &of.iter().zip(&b).map(|(o, b)| (o.0, &b[..])).collect::<Vec<_>>());
                    (0..r.below(6)).for_each(|_| { c.ahead(&mut d, &Change::Add { now: Some(now), new: &new }, 1 + r.below(9)).unwrap(); });
                    assert_eq!(c.add(&mut d, Some(now), &new), Ok(gone));
                    went[1] += gone;
                    plain.extend(of.iter().map(|(t, len)| (*t, to, Some(last), bytes(*t, to, *len))));
                    last = now;
                }
            }
            assert_eq!(all(&c, &mut d), plain);
            // what was written ahead for a change that did not come goes at a start
            let mut d = d.clone();
            C::open(&mut d, 40, None).unwrap();
            assert_eq!(d.names().len(), 1 + usize::from(c.sealed() > 0) * usize::from(!plain.is_empty()) + plain.iter().filter(|p| !p.3.is_empty()).count());
        }
    }
    assert!(went[0] > 100 && went[1] > 100, "{went:?}");
}

/// Each byte of the head and the list changed: refused, or it is still what somebody could have written.
#[test]
fn a_damaged_catalogue() {
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 100, Some(1)).unwrap();
    for to in 1..=30 {
        add(&mut c, &mut d, to, Some(to), &[(1, 10), (2, 10)]).unwrap();
    }
    assert!(matches!(Catalogue::<59>::open(&mut d, 100, None), Err(CatalogueError::Room)));
    let list = *d.names().iter().find(|n| **n != 0 && c.rows().iter().all(|r| r.thing != **n)).unwrap();
    let damaged = |f: &dyn Fn(&mut Things)| {
        let mut e = d.clone();
        f(&mut e.things);
        C::open(&mut e, 100, None).err()
    };
    let (mut refused, mut of) = (0, 0);
    for key in [(0, 0), (list, 0), (list, 1)] {
        for at in 0..PAGE {
            for by in [1, 0x80] {
                of += 1;
                let no = damaged(&|t| t.get_mut(&key).unwrap()[at] ^= by).is_some();
                let used = match key { (0, _) => 48, (_, 0) => 42 * 96, _ => 18 * 96 };
                assert!(no || at < used, "{key:?} {at}: a byte that means nothing");
                refused += usize::from(no);
            }
        }
        assert_eq!(damaged(&|t| assert!(t.remove(&key).is_some())), Some(CatalogueError::Damaged), "never opened as empty");
    }
    println!("{refused} of {of} refused");
    // by hand: the end of the head and of the list; two chapters in one place; the wrong order; a place not yet given out
    let row = |t: &Things, i: usize| -> [u8; 96] { t[&(list, 0)][i * 96..][..96].try_into().unwrap() };
    let set = |t: &mut Things, i: usize, at: usize, v: u64| t.get_mut(&(list, i as u64 / 42)).unwrap()[i % 42 * 96 + at..][..8].copy_from_slice(&v.to_le_bytes());
    let cases: [(&str, &dyn Fn(&mut Things)); 12] = [
        ("head", &|t| t.get_mut(&(0, 0)).unwrap()[4_095] = 1),
        ("name", &|t| t.get_mut(&(0, 0)).unwrap()[0] = 1),
        ("same place", &|t| { let v = u64::from_le_bytes(row(t, 0)[..8].try_into().unwrap()); set(t, 1, 0, v) }),
        ("the list's place", &|t| set(t, 1, 0, list)),
        ("place 0", &|t| set(t, 1, 0, 0)),
        ("too high a place", &|t| set(t, 1, 0, 1 << 40)),
        ("begins too early", &|t| set(t, 2, 8, 0)),
        ("no pages", &|t| set(t, 58, 8, 30)),
        ("no pages in the first one", &|t| set(t, 0, 8, 1)),
        ("not in the order they were sealed", &|t| { let (a, b) = (row(t, 1), row(t, 2)); let p = t.get_mut(&(list, 0)).unwrap(); p[96..192].copy_from_slice(&b); p[192..288].copy_from_slice(&a) }),
        ("ends after the end", &|t| set(t, 59, 16, 31)),
        ("ends before an earlier one", &|t| set(t, 0, 16, 20)),
    ];
    for (name, f) in cases {
        assert_eq!(damaged(f), Some(CatalogueError::Damaged), "{name}");
    }
    assert_eq!(damaged(&|t| set(t, 1, 88, 1 << 62)), Some(CatalogueError::Damaged), "a time difference that cannot be");
    assert_eq!(damaged(&|t| t.get_mut(&(0, 0)).unwrap()[8..16].fill(0)), Some(CatalogueError::Damaged), "no list");
    assert_eq!(damaged(&|t| { let h = t.get_mut(&(0, 0)).unwrap(); h[8..16].fill(0); h[32] = 0 }), Some(CatalogueError::Damaged), "no list and no chapters, but sealed pages");
    // chapters of two tenants that do not end together
    let (mut e, mut f) = (Disk::default(), Disk::default());
    let mut two = C::open(&mut e, 9, None).unwrap();
    add(&mut two, &mut e, 5, None, &[(1, 1), (2, 1)]).unwrap();
    add(&mut two, &mut e, 10, None, &[(1, 1), (2, 1)]).unwrap();
    f.things = e.things.clone();
    let at = *f.names().iter().find(|n| **n != 0 && two.rows().iter().all(|r| r.thing != **n)).unwrap();
    f.things.get_mut(&(at, 0)).unwrap()[3 * 96 + 16] = 9;
    assert_eq!(C::open(&mut f, 9, None).err(), Some(CatalogueError::Damaged), "ends before an earlier one of somebody else");
    let next = |t: &mut Things, v: u64| t.get_mut(&(0, 0)).unwrap()[16..24].copy_from_slice(&v.to_le_bytes());
    assert_eq!(damaged(&|t| next(t, u64::MAX)), Some(CatalogueError::Damaged), "no place would be left");
    assert_eq!(damaged(&|t| next(t, list)), Some(CatalogueError::Damaged));
}

/// The log does not write over what no chapter has.
/// The same memory is used again after an error, and until then it has nothing and takes nothing.
#[test]
fn loaded_again_in_place() {
    let mut d = Disk::default();
    let mut c = C::empty();
    assert_eq!((add(&mut c, &mut d, 5, None, &[(1, 100)]), c.rows().len(), c.sealed()), (Err(CatalogueError::Reopen), 0, 0));
    assert!(d.things.is_empty());
    c.load(&mut d, 20, Some(7)).unwrap();
    for to in [5, 9, 12] {
        add(&mut c, &mut d, to, Some(to), &[(1, 5_000), (2, 100)]).unwrap();
    }
    let good = d.things.clone();
    let (rows, sealed, at) = (c.rows().to_vec(), c.sealed(), c.at());
    assert!(rows.len() == 6 && sealed == 12);
    for page in good.keys().copied().collect::<Vec<_>>() {
        d.things = good.clone();
        d.things.get_mut(&page).unwrap()[3] ^= 1;
        let (here, other) = (c.load(&mut d, 20, None), C::open(&mut d, 20, None).map(|c| c.rows().to_vec()));
        match other {
            Ok(r) => assert!(here.is_ok() && c.rows() == r),
            Err(e) => {
                assert_eq!((here, c.rows().len(), c.sealed()), (Err(e), 0, 0));
                assert_eq!((add(&mut c, &mut d, 15, None, &[(1, 100), (2, 100)]), c.age(&mut d, u64::MAX, 1), c.renew(&mut d)), (Err(CatalogueError::Reopen), Err(CatalogueError::Reopen), Err(CatalogueError::Reopen)));
            }
        }
    }
    d.things = good;
    c.load(&mut d, 20, None).unwrap();
    assert_eq!((c.rows(), c.sealed(), c.at()), (&rows[..], sealed, at));
    add(&mut c, &mut d, 15, None, &[(1, 100), (2, 100)]).unwrap();
    // and for a new disk
    let (mut new, mut other) = (Disk::default(), Disk::default());
    c.load(&mut new, 20, Some(3)).unwrap();
    C::open(&mut other, 20, Some(3)).unwrap();
    assert!(new.things == other.things && c.rows().is_empty());
    add(&mut c, &mut new, 5, None, &[(1, 100)]).unwrap();
}

#[test]
fn the_log_keeps_what_is_held() {
    #[derive(Default)]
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
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 5).unwrap();
    log.hold(0);
    let mut i = Intake::<256>::new();
    let w = Writer::new(0, 1, true, &Kind::ALL);
    let mut seq = 0;
    let mut take = |i: &mut Intake<256>, n: u64| {
        for _ in 0..n {
            seq += 1;
            let e = Event { kind: Kind::Flow, schema: 1, clock: Clock::Own, start: 1, seq, occurred: 1, device: seq as u32, body: [0; BODY] };
            assert_eq!(i.take(&w, &e.write(), seq), Taken::Kept);
        }
    };
    let per = PER_PAGE as u64;
    take(&mut i, per - 1); // with the mark of the start: one page
    log.save(&mut m, &mut i, 1).unwrap();
    for _ in 0..4 {
        take(&mut i, per);
        log.save(&mut m, &mut i, 1).unwrap();
    }
    assert_eq!(log.pages(), 0..5, "all pages are full");
    let before = m.0.clone();
    take(&mut i, 1);
    assert_eq!(log.save(&mut m, &mut i, 1), Err(LogError::Held));
    assert!(m.0 == before && log.pages() == (0..5), "nothing was written");
    log.hold(1);
    assert_eq!(log.save(&mut m, &mut i, 1), Ok(1), "it was still waiting");
    assert_eq!(log.pages(), 1..6);
    take(&mut i, per);
    assert_eq!(log.save(&mut m, &mut i, 1), Err(LogError::Held), "one entry more than fits the page");
    log.hold(2);
    assert_eq!(log.save(&mut m, &mut i, 1), Ok(PER_PAGE));
}

/// Notes and segments as bytes: back as they were, and never a panic when damaged.
#[test]
fn a_chapter_as_bytes() {
    let loss = Loss { source: 7, why: Why::Refused, count: 9, first: (1, 2), last: (3, 4), from: 5, to: 6 };
    let many = Many { tenant: 5, device: 6, kind: Kind::Name, count: 7, from: 8, to: 9 };
    let notes = [Note::Loss(loss, Some((1, 2))), Note::Loss(loss, None), Note::Many(many, Some((0, 0))), Note::Many(many, None), Note::Restarts(3, (4, 5)), Note::Damaged];
    let event = Event { kind: Kind::Flow, schema: 1, clock: Clock::Own, start: 1, seq: 1, occurred: 1, device: 1, body: [0; BODY] };
    let n = hsde_store::segment::Numbered { number: 4, saved: Saved { event, source: 0, tenant: 1, observed: true, received: 1 } };
    let mut one = vec![0; hsde_store::segment::room(1)];
    let used = hsde_store::segment::write(&[n], &mut [0], &mut one).unwrap();
    one.truncate(used);
    let mut out = vec![0; 9_000];
    let used = write_body(&[&one, &one], &notes, &mut out).unwrap();
    assert_eq!(used, 16 + 3 * 8 + 2 * one.len() + 6 * 104);
    assert_eq!(write_body(&[&one, &one], &notes, &mut out[..used - 1]), None);
    let b = Body::open(&out[..used]).unwrap();
    assert_eq!(b.notes().collect::<Vec<_>>(), notes.map(Ok));
    assert_eq!(b.segments().map(|s| s.unwrap().events).collect::<Vec<_>>(), [1, 1]);
    for cut in 0..used {
        assert!(Body::open(&out[..cut]).is_err(), "{cut}");
    }
    out[used] = 0;
    assert!(Body::open(&out[..used + 1]).is_err());
    for at in 0..used {
        for by in 1..=255 {
            out[at] ^= by;
            if let Ok(b) = Body::open(&out[..used]) {
                let same = b.notes().collect::<Result<Vec<_>, SegmentError>>().is_ok_and(|n| n == notes) && b.segments().all(|s| s.is_ok());
                assert!(!same || (40..40 + 2 * one.len()).contains(&at), "byte {at}");
            }
            out[at] ^= by;
        }
    }
    // what a question may pass it by for
    let mut times = |segments: &[&[u8]], notes: &[Note]| {
        let used = write_body(segments, notes, &mut out).unwrap();
        let t = Body::open(&out[..used]).unwrap().times();
        (t.first, t.last, t.undated)
    };
    assert_eq!(times(&[], &[]), (u64::MAX, 0, 0), "nothing: never needed");
    assert_eq!(times(&[&one], &[]), (1, 1, 0));
    assert_eq!(times(&[&one], &[Note::Restarts(3, (4, 5))]), (1, 5, 0));
    assert_eq!(times(&[], &[Note::Loss(loss, Some((9, 7))), Note::Many(many, Some((6, 8)))]), (6, 9, 0));
    for n in [Note::Loss(loss, None), Note::Many(many, None), Note::Damaged] {
        assert_eq!(times(&[&one], &[n]), (1, 1, 1));
    }
    assert_eq!(times(&[&one, &one[1..]], &[]), (1, 1, 1), "a segment that cannot be read");
    // the notes stand once, last, and only when there are some
    let used = write_body(&[&one], &notes[..2], &mut out).unwrap();
    let mut b = out[..used].to_vec();
    assert!(Body::open(&b).is_ok());
    (b[16], b[24]) = (2, 1);
    assert!(Body::open(&b).is_err(), "notes before a segment");
    b[16] = 1;
    assert!(Body::open(&b).unwrap().segments().any(|s| s.is_err()), "notes that say they are a segment");
    let half: Vec<u8> = [&out[..8], &[3, 0, 0, 0], &out[12..24], &[2, 0, 0, 0, 104, 0, 0, 0, 2, 0, 0, 0, 104, 0, 0, 0], &out[32..used]].concat();
    assert!(Body::open(&half).is_err(), "notes in two parts");
    let long = [&out[..28], &[209, 0, 0, 0], &out[32..used], &[0]].concat();
    assert!(Body::open(&long).is_err(), "a byte after the last note that the part's length counts");
    let nothing = [&out[..8], &[1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]].concat();
    assert!(Body::open(&nothing).is_err(), "notes without a note");
    let empty = write_body(&[], &[], &mut out).unwrap();
    assert_eq!((empty, Body::open(&out[..16]).unwrap().notes().count()), (16, 0));
}
