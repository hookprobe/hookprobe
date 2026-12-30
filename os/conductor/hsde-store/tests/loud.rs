// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A device that fills much of a chapter lies apart, and goes first: who is found, the order in which companions go, a cut after
//! every write, and a year in a home with a device that scans.
use hsde_store::catalogue::*;
use hsde_store::chapter::*;
use hsde_store::intake::*;
use hsde_store::log::*;
use hsde_store::seal::DATA;
use hsde_store::segment::{room, write, Numbered};
use std::collections::BTreeMap;

#[derive(Clone, Default)]
struct Disk {
    things: BTreeMap<(u64, u64), Page>,
    left: Option<usize>,
    writes: usize,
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
}
impl Shelf for Disk {
    type Error = ();
    fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, ()> {
        Ok(self.things.get(&(thing, page)).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, thing: u64, page: u64, _: Option<u16>, from: &Page) -> Result<(), ()> {
        self.write()?;
        self.things.insert((thing, page), *from);
        Ok(())
    }
    fn remove(&mut self, thing: u64) -> Result<(), ()> {
        self.write()?;
        let all: Vec<_> = self.things.range((thing, 0)..=(thing, u64::MAX)).map(|(k, _)| *k).collect();
        all.iter().for_each(|k| {
            self.things.remove(k);
        });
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

fn numbered(number: u64, kind: Kind, device: u32, occurred: u64, body: u32) -> Numbered {
    let clock = if occurred == 0 { Clock::Unknown } else { Clock::Network };
    let event = Event { kind, schema: 1, clock, start: 1, seq: number + 1, occurred, device, body: [body, 443, 0, 0, 0, 0, 0, 0] };
    Numbered { number, saved: Saved { event, source: 0, tenant: 5, observed: true, received: number } }
}

#[test]
fn who_is_found() {
    let mut r = Rng(1);
    let (mut seen, mut alerts) = ([0; 8], 0);
    for round in 0..3_000 {
        let n = 200 + r.below(400);
        // from many alike to a few that have nearly all, in runs or mixed
        let (many, few, runs) = (1 + r.below(30), 1 + r.below(8), r.below(2) == 0);
        let mut of = vec![];
        while (of.len() as u64) < n {
            let device = if r.below(4) < round % 4 { r.below(few) } else { r.below(many) } as u32;
            let kind = Kind::ALL[if r.below([9, 2][round as usize / 2 % 2]) == 0 { 0 } else { 3 }];
            for _ in 0..if runs { r.below(60) } else { 1 } {
                let at = if r.below(2_000) == 0 { 0 } else { 1_000 + r.below(9_999) };
                of.push(numbered(of.len() as u64, kind, device, at, r.below(1 + round % 16) as u32));
            }
        }
        let loud = Loud::find(of.iter());
        let mut count: BTreeMap<(u32, u8), Vec<u64>> = BTreeMap::new();
        of.iter().for_each(|e| count.entry((e.saved.event.device, e.saved.event.kind as u8)).or_default().push(e.saved.event.occurred));
        count.retain(|_, v| of.len() >= Loud::LEAST && v.len() * 8 > of.len());
        // of an alert the first and the last of each sort stay with the others
        let same = |a: &Numbered, b: &Numbered| (a.saved.event.kind, a.saved.event.device, a.saved.event.body[0]) == (b.saved.event.kind, b.saved.event.device, b.saved.event.body[0]);
        let stays = |i: usize| of[i].saved.event.kind == Kind::Detection && (!of[..i].iter().any(|e| same(e, &of[i])) || !of[i + 1..].iter().any(|e| same(e, &of[i])));
        let theirs: Vec<bool> = (0..of.len()).map(|i| count.contains_key(&(of[i].saved.event.device, of[i].saved.event.kind as u8)) && !stays(i)).collect();
        for (k, v) in &mut count {
            *v = of.iter().zip(&theirs).filter(|(e, t)| **t && (e.saved.event.device, e.saved.event.kind as u8) == *k).map(|(e, _)| e.saved.event.occurred).collect();
            alerts += usize::from(k.1 == Kind::Detection as u8);
        }
        let found: BTreeMap<(u32, u8), (u64, Option<(u64, u64)>)> = loud
            .notes()
            .map(|n| match n {
                Note::Apart(m, span) => {
                    assert_eq!((m.tenant, m.from, m.to), (5, 0, 0));
                    ((m.device, m.kind as u8), (m.count, span))
                }
                n => panic!("{n:?}"),
            })
            .collect();
        let want = count.iter().map(|(k, v)| (*k, (v.len() as u64, (!v.contains(&0)).then(|| (*v.iter().min().unwrap(), *v.iter().max().unwrap()))))).collect();
        assert_eq!(found, want);
        assert_eq!(of.iter().map(|e| loud.has(e)).collect::<Vec<_>>(), theirs);
        seen[found.len()] += 1;
    }
    assert!(seen[..6].iter().all(|n| *n > 5) && alerts > 500, "{seen:?} {alerts}");
    // an eighth is not more than an eighth
    let exact: Vec<Numbered> = (0..512).map(|i| numbered(i, Kind::Flow, i as u32 % 8, 9, 0)).collect();
    assert_eq!(Loud::find(exact.iter()).notes().count(), 0);
}

/// Somebody covers one alert with thousands: before it and after it, of one sort or of more sorts than are kept.
#[test]
fn nobody_can_cover_an_alert() {
    let mut r = Rng(7);
    for round in 0..600 {
        let kind = Kind::ALL[round % 3];
        let (n, sorts) = (300 + r.below(3_000), 1 + r.below([1, 15, 60][round / 3 % 3]));
        let at = r.below(n);
        let of: Vec<Numbered> = (0..n).map(|i| numbered(i, kind, 9, 1_000 + i, if i == at { 77 } else { r.below(sorts) as u32 })).collect();
        let loud = Loud::find(of.iter());
        assert!(!loud.has(&of[at as usize]), "{round}");
        let stay = of.iter().filter(|e| !loud.has(e)).count();
        assert!((3..=32).contains(&stay), "bounded");
        assert!(matches!(loud.notes().collect::<Vec<_>>()[..], [Note::Apart(m, Some(_))] if m.count == n - stay as u64));
        // the same as connections: all of them lie apart
        let of: Vec<Numbered> = of.iter().map(|e| numbered(e.number, Kind::Flow, 9, 1, e.saved.event.body[0])).collect();
        let loud = Loud::find(of.iter());
        assert!(of.iter().all(|e| loud.has(e)));
    }
    // of sorts that are as rare, those with the smallest numbers; from 255 on they are one
    let stay = |what: &dyn Fn(u64) -> u32| -> Vec<u64> {
        let of: Vec<Numbered> = (0..400).map(|i| numbered(i, Kind::SignIn, 9, 1, what(i))).collect();
        let loud = Loud::find(of.iter());
        of.iter().filter(|e| !loud.has(e)).map(|e| e.number).collect()
    };
    assert_eq!(stay(&|i| i as u32), (0..16).collect::<Vec<_>>());
    assert_eq!(stay(&|i| 254 + (i as u32) * 9), [0, 1, 399]);
    assert_eq!(stay(&|i| if i == 200 { u32::MAX } else { 3 }), [0, 200, 399]);
    // seventeen: the one with the most gives way
    let stays = stay(&|i| if i < 200 { 8 } else { (i as u32 - 200) % 17 });
    assert_eq!(stays, (200..400).filter(|i| (*i < 217 || *i >= 383) && (i - 200) % 17 != 8).collect::<Vec<_>>());
    // two devices do not share the places, nor do two kinds of one device
    let of: Vec<Numbered> = (0..900).map(|i| numbered(i, Kind::ALL[i as usize % 3], 1 + i as u32 / 3 % 2, 1, i as u32 / 6 % 16)).collect();
    let loud = Loud::find(of.iter());
    assert_eq!((loud.notes().count(), of.iter().filter(|e| !loud.has(e)).count()), (6, 6 * 32));
}

type C = Catalogue<40>;
/// A chapter of so many pages for tenant 1, with a companion if the second number is not 0.
fn add(c: &mut C, d: &mut Disk, now: Option<u64>, pages: &[(u16, usize, usize)]) -> Result<usize, CatalogueError<()>> {
    let b = [7; 40 * DATA];
    let mut new = vec![];
    for (tenant, quiet, loud) in pages {
        let one = Chapter { tenant: *tenant, sources: 1, from: c.sealed(), to: c.sealed() + 1, first: None, end: Place::default(), loud: false };
        new.push((one, &b[..quiet * DATA]));
        if *loud > 0 {
            new.push((Chapter { loud: true, ..one }, &b[..loud * DATA]));
        }
    }
    c.add(d, now, &new)
}
fn short(c: &C) -> Vec<(u64, bool)> {
    c.rows().iter().map(|r| (r.to, r.loud)).collect()
}

#[test]
fn which_companion_goes() {
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 30, Some(0)).unwrap();
    // since 0, 100, 200, 210, 310: the fourth was written ten times as fast
    for now in [100, 200, 210, 310] {
        assert_eq!(add(&mut c, &mut d, Some(now), &[(1, 2, 5)]), Ok(0));
    }
    assert_eq!(c.pages(), 28);
    let quiet = [(1, false), (2, false), (3, false), (4, false), (5, false)];
    // at 310: pages for the time they cover, times age: 1 * 310, 1 * 210, 10 * 110, 1 * 100
    assert_eq!(add(&mut c, &mut d, Some(410), &[(1, 2, 5)]), Ok(1));
    assert_eq!(short(&c), [quiet[0], (1, true), quiet[1], (2, true), quiet[2], quiet[3], (4, true), quiet[4], (5, true)]);
    assert_eq!(C::open(&mut d, 30, None).unwrap().rows(), c.rows());
    // now the oldest, until they have no more than a quarter; then the oldest chapter with its companion
    assert_eq!(add(&mut c, &mut d, Some(510), &[(1, 5, 0)]), Ok(1));
    assert_eq!(short(&c)[..3], [quiet[0], quiet[1], (2, true)]);
    assert_eq!(c.pages(), 30);
    let mut one = (d.clone(), C::open(&mut d.clone(), 30, None).unwrap());
    assert_eq!(add(&mut one.1, &mut one.0, None, &[(1, 13, 0)]), Ok(4), "two companions, what is oldest, and then they have more than a quarter again");
    assert_eq!(short(&one.1), [quiet[1], quiet[2], quiet[3], quiet[4], (6, false), (7, false)]);
    // a chapter takes its companion with it
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 20, Some(0)).unwrap();
    for (now, gone) in [(1, 0), (2, 0), (3, 2)] {
        assert_eq!(add(&mut c, &mut d, Some(now), &[(1, 9, 1)]), Ok(gone));
    }
    assert_eq!(short(&c), [(2, false), (2, true), (3, false), (3, true)]);

    // each of the three counts: pages, age, the time covered. (now, pages) of each, and which goes
    let cases: [(&[(u64, usize)], u64); 6] = [
        (&[(100, 2), (200, 6), (300, 3)], 2),
        (&[(100, 5), (200, 5), (300, 5)], 1),
        (&[(100, 3), (200, 4), (300, 2)], 1),
        (&[(100, 3), (120, 3), (300, 3)], 2),
        (&[(100, 2), (200, 2), (210, 6)], 3),
        // 2 * 300 is 3 * 200
        (&[(100, 2), (200, 3), (300, 1)], 1),
    ];
    for (of, goes) in cases {
        let mut d = Disk::default();
        let all = of.iter().map(|o| o.1 as u64 + 1).sum();
        let mut c = C::open(&mut d, all, Some(0)).unwrap();
        for (now, pages) in of {
            add(&mut c, &mut d, Some(*now), &[(1, 1, *pages)]).unwrap();
        }
        assert_eq!(add(&mut c, &mut d, None, &[(1, 1, 0)]), Ok(1));
        let left: Vec<u64> = c.rows().iter().filter(|r| r.loud).map(|r| r.to).collect();
        assert_eq!(left, (1..=3).filter(|t| *t != goes).collect::<Vec<_>>(), "{of:?}");
    }

    // another tenant's companions are not asked, when this one has the most
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 20, Some(0)).unwrap();
    add(&mut c, &mut d, Some(1), &[(1, 9, 0), (2, 1, 5)]).unwrap();
    assert_eq!(add(&mut c, &mut d, Some(2), &[(1, 5, 0), (2, 1, 0)]), Ok(1));
    assert_eq!(c.rows().iter().map(|r| (r.tenant, r.loud)).collect::<Vec<_>>(), [(2, false), (2, true), (1, false), (2, false)]);

    // a clock that nobody could trust: from the front
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 20, None).unwrap();
    for _ in 0..3 {
        add(&mut c, &mut d, None, &[(1, 1, 5)]).unwrap();
    }
    assert_eq!(add(&mut c, &mut d, None, &[(1, 1, 2)]), Ok(1));
    assert_eq!(short(&c)[..3], [(1, false), (2, false), (2, true)]);

    // no places left: 20 chapters with small companions; none of the chapters goes before a quarter is reached
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 9_999, Some(0)).unwrap();
    for i in 1..=20 {
        assert_eq!(add(&mut c, &mut d, Some(i), &[(1, 9, 1)]), Ok(0));
    }
    for i in 21..=30 {
        assert_eq!(add(&mut c, &mut d, Some(i), &[(1, 9, 1)]), Ok(2));
        assert_eq!(c.rows().iter().filter(|r| !r.loud).count(), i as usize);
    }
    assert_eq!(add(&mut c, &mut d, Some(31), &[(1, 9, 1)]), Ok(2));
    assert_eq!((c.rows()[0].to, c.rows().len()), (2, 40), "and now the oldest");
}

#[test]
fn a_companion_stands_behind_its_chapter() {
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 30, Some(0)).unwrap();
    let one = Chapter { tenant: 1, sources: 1, from: 0, to: 4, first: Some(3), end: Place::default(), loud: false };
    let (loud, other) = (Chapter { loud: true, ..one }, Chapter { tenant: 2, ..one });
    let b: &[u8] = &[1; 9];
    let wrong: [&[(Chapter, &[u8])]; 8] = [
        &[(loud, b)],
        &[(loud, b), (one, b)],
        &[(one, b), (other, b), (loud, b)],
        &[(one, b), (loud, b), (loud, b)],
        &[(one, b), (one, b)],
        &[(one, b), (Chapter { tenant: 2, ..loud }, b)],
        &[(one, b), (Chapter { first: None, ..loud }, b)],
        &[(one, b), (Chapter { sources: 3, ..loud }, b)],
    ];
    for new in wrong {
        assert_eq!(c.add(&mut d, None, new), Err(CatalogueError::Chapters));
    }
    assert_eq!(c.add(&mut d, None, &[(one, b), (loud, b), (other, b)]), Ok(0));
    assert_eq!(C::open(&mut d, 30, None).unwrap().rows(), c.rows());
    // a list that says otherwise is refused: its flags are byte 67 of each 96
    let list = *d.things.keys().last().unwrap();
    for (at, flags) in [(0, 9), (1, 1), (2, 9)] {
        let mut d = d.clone();
        let b = &mut d.things.get_mut(&list).unwrap()[at * 96 + 67];
        assert_eq!(*b & 9, [1, 9, 1][at]);
        *b = *b & !9 | flags;
        assert!(matches!(C::open(&mut d, 30, None), Err(CatalogueError::Damaged)), "{at}");
    }
    // and one of other pages, or a second one
    for change in [&[(96 + 8, 1)][..], &[(2 * 96 + 64, 1), (2 * 96 + 67, 9)]] {
        let mut d = d.clone();
        change.iter().for_each(|(at, to)| d.things.get_mut(&list).unwrap()[*at] = *to);
        assert!(matches!(C::open(&mut d, 30, None), Err(CatalogueError::Damaged)), "{change:?}");
    }
}

#[test]
fn a_cut_after_every_write() {
    let mut d = Disk::default();
    let mut c = C::open(&mut d, 30, Some(0)).unwrap();
    for now in [100, 200, 210, 310] {
        add(&mut c, &mut d, Some(now), &[(1, 2, 5)]).unwrap();
    }
    let (old, mut whole) = (short(&c), d.clone());
    let mut after = C::open(&mut whole, 30, None).unwrap();
    whole.writes = 0;
    add(&mut after, &mut whole, Some(410), &[(1, 2, 5)]).unwrap();
    let (new, mut seen) = (short(&after), [0, 0]);
    assert!(whole.writes > 9);
    for left in 0..whole.writes {
        let mut cut = d.clone();
        let mut c = C::open(&mut cut, 30, None).unwrap();
        cut.left = Some(left);
        assert!(add(&mut c, &mut cut, Some(410), &[(1, 2, 5)]).is_err());
        cut.left = None;
        let c = C::open(&mut cut, 30, None).unwrap();
        assert!(short(&c) == old || short(&c) == new);
        seen[usize::from(short(&c) == new)] += 1;
        let mut names: Vec<u64> = cut.things.keys().map(|k| k.0).collect();
        names.dedup();
        assert_eq!(names.len(), 2 + c.rows().len());
    }
    assert!(seen[0] > 1 && seen[1] > 0, "{seen:?}");
}

/// The bytes of a chapter of these events.
fn body(events: &[Numbered], notes: &[Note]) -> Vec<u8> {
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
    let whole: Vec<&[u8]> = parts.iter().map(|p| &p[..]).collect();
    let mut out = vec![0; 200 + 200 * notes.len() + parts.iter().map(|p| p.len() + 8).sum::<usize>()];
    let used = write_body(&whole, notes, &mut out).unwrap();
    out.truncate(used);
    out
}

#[test]
fn the_note_as_bytes() {
    let events: Vec<Numbered> = (0..400).map(|i| numbered(i, Kind::Flow, if i % 2 == 0 { 9 } else { 1_000 + i as u32 }, 1_000 + i, 0)).collect();
    let loud = Loud::find(events.iter());
    let notes: Vec<Note> = loud.notes().collect();
    let want = Note::Apart(Many { tenant: 5, device: 9, kind: Kind::Flow, count: 200, from: 0, to: 0 }, Some((1_000, 1_398)));
    assert_eq!(notes, [want]);
    let b = body(&[], &notes);
    let open = Body::open(&b).unwrap();
    assert_eq!(open.notes().map(|n| n.unwrap()).collect::<Vec<_>>(), notes);
    assert_eq!((open.times().first, open.times().last, open.times().undated), (1_000, 1_398, 0), "so a question for this time reads the note");
    assert_eq!((b[24], b[25], b.len()), (3, 1, 24 + 104));
    let dateless = Note::Apart(Many { tenant: 5, device: 9, kind: Kind::Flow, count: 200, from: 0, to: 0 }, None);
    let b = body(&[], &[dateless]);
    assert_eq!(Body::open(&b).unwrap().times().undated, 1);
    assert_eq!(Body::open(&b).unwrap().notes().next(), Some(Ok(dateless)));
}

/// A year at home, and from day 100 a device that writes five times what all others do. How many days of the others are left?
#[test]
fn a_year_with_a_device_that_scans() {
    const HOME: u64 = 2_000;
    let year = |apart: bool, scans: u64| {
        let (mut r, mut d) = (Rng(4), Disk::default());
        // room for about 400 days of this home
        let mut c = Box::new(Catalogue::<2_000>::open(&mut d, 2_600, Some(0)).unwrap());
        let (mut events, mut number, mut pages) = (vec![], 0, 0);
        let mut days = BTreeMap::new();
        for day in 0..365 {
            let scan = if day >= 100 { scans } else { 0 };
            for i in 0..HOME * (1 + scan) {
                // the television has a third of the home's events, 14 others the rest
                let device = if i % (1 + scan) > 0 { 99 } else if r.below(3) == 0 { 1 } else { 2 + r.below(14) as u32 };
                let at = 1 + day * 86_400_000 + i * 86_400_000 / (HOME * (1 + scan));
                let to = if device == 99 { r.below(1 << 32) } else { u64::from(device) * 1_000 + r.below(40) } as u32;
                events.push(numbered(number, if device != 99 && i % 3 == 0 { Kind::Name } else { Kind::Flow }, device, at, to));
                number += 1;
                if events.len() == 16_000 {
                    let loud = if apart { Loud::find(events.iter()) } else { Loud::default() };
                    let notes: Vec<Note> = loud.notes().collect();
                    let (theirs, others): (Vec<Numbered>, Vec<Numbered>) = events.iter().partition(|e| loud.has(e));
                    let one = Chapter { tenant: 5, sources: 1, from: pages, to: pages + 1, first: Some(at), end: Place::default(), loud: false };
                    let (a, b) = (body(&others, &notes), body(&theirs, &[]));
                    let mut new = vec![(one, &a[..])];
                    if !notes.is_empty() {
                        new.push((Chapter { loud: true, ..one }, &b[..]));
                    }
                    c.add(&mut d, Some(at), &new).unwrap();
                    pages += 1;
                    events.clear();
                }
            }
        }
        for r in c.rows() {
            let mut out = vec![0; r.len as usize];
            let body = Body::open(c.read(&mut d, r, &mut out).unwrap()).unwrap();
            for s in body.segments() {
                let s = s.unwrap();
                for b in 0..s.blocks() {
                    let mut m = Box::new([[0; hsde_store::pack::BLOCK]; hsde_store::segment::COLUMNS]);
                    for e in s.pick(b, hsde_store::segment::Want::ALL, &mut std::iter::empty(), &mut m).unwrap() {
                        let who = match e.saved.event.device { 99 => 2, 1 => 1, _ => 0 };
                        *days.entry((who, e.saved.event.occurred / 86_400_000)).or_insert(0) += 1;
                    }
                }
            }
        }
        let left = [0, 1, 2].map(|who| days.range((who, 0)..(who + 1, 0)).count());
        println!("apart {apart}, scans {scans}: days left of the others {}, the television {}, the scanner {}; {} pages, {} chapters", left[0], left[1], left[2], c.pages(), c.rows().len());
        left
    };
    let runs = [(false, 0), (true, 0), (false, 5), (true, 5), (true, 20)];
    let [whole, split, was, now, worse] = std::thread::scope(|s| runs.map(|(a, n)| s.spawn(move || year(a, n))).map(|t| t.join().unwrap()));
    assert!(whole[0] > 350 && split[0] > 350 && split[1] > 350);
    assert!(was[0] < 100, "{was:?}");
    assert!(now[0] > 290 && worse[0] > 230, "{now:?} {worse:?}");
}

/// Weeks of alerts from one device on a disk that is too small for them. The one that matters is still there, and so are the others' alerts.
#[test]
fn the_alert_that_matters_outlasts_the_flood() {
    let mut r = Rng(9);
    let mut d = Disk::default();
    let mut c = Box::new(Catalogue::<2_000>::open(&mut d, 300, Some(0)).unwrap());
    let (mut number, mut gone) = (0, 0);
    let (mut matter, mut others) = (vec![], vec![]);
    for chapter in 0..60 {
        let at = r.below(8_000);
        let mut events = vec![];
        for i in 0..8_000 {
            // the flood is of twenty harmless sorts, one of the sort 77 is in it, and three devices have an alert now and then
            let (device, what) = if i == at { (9, 77) } else if r.below(100) == 0 { (1 + r.below(3) as u32, 5) } else { (9, r.below(20) as u32) };
            let e = numbered(number, Kind::Detection, device, 1 + number, what);
            if what == 77 { matter.push(e.number) } else if device != 9 { others.push(e.number) }
            events.push(e);
            number += 1;
        }
        let loud = Loud::find(events.iter());
        let notes: Vec<Note> = loud.notes().collect();
        let (theirs, others): (Vec<Numbered>, Vec<Numbered>) = events.iter().partition(|e| loud.has(e));
        let one = Chapter { tenant: 5, sources: 1, from: chapter, to: chapter + 1, first: None, end: Place::default(), loud: false };
        let (a, b) = (body(&others, &notes), body(&theirs, &[]));
        gone += c.add(&mut d, Some(number), &[(one, &a), (Chapter { loud: true, ..one }, &b)]).unwrap();
    }
    let mut left = vec![];
    for row in c.rows() {
        let mut out = vec![0; row.len as usize];
        for s in Body::open(c.read(&mut d, row, &mut out).unwrap()).unwrap().segments() {
            let s = s.unwrap();
            for b in 0..s.blocks() {
                let mut m = Box::new([[0; hsde_store::pack::BLOCK]; hsde_store::segment::COLUMNS]);
                left.extend(s.pick(b, hsde_store::segment::Want::ALL, &mut std::iter::empty(), &mut m).unwrap().map(|e| (e.saved.event.device, e.saved.event.body[0], e.number)));
            }
        }
    }
    left.sort_by_key(|l| l.2);
    println!("{gone} companions went, {} of {number} alerts are left", left.len());
    assert!(gone > 30);
    assert_eq!(left.iter().filter(|l| l.1 == 77).map(|l| l.2).collect::<Vec<_>>(), matter);
    assert_eq!(left.iter().filter(|l| l.0 != 9).map(|l| l.2).collect::<Vec<_>>(), others);
}
