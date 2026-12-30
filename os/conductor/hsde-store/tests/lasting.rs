// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bytes that the first lasting layout wrote on 2026-12-30, kept beside this file. **Every later HSDE has to read them.**
//!
//! When a test here fails, the layout changed. Do not make the samples anew: give the new layout a new name, and keep a reader for the
//! old one, because devices have such bytes on their disks.
use hsde_store::catalogue::{Catalogue, CatalogueError, Shelf};
use hsde_store::chapter::{write_body, Body, Note, Sealer};
use hsde_store::intake::*;
use hsde_store::log::*;
use hsde_store::pack::BLOCK;
use hsde_store::segment::*;
use std::collections::BTreeMap;

#[path = "lasting/samples.rs"]
mod samples;

#[derive(Default, Clone, PartialEq, Debug)]
struct Disk(BTreeMap<(u64, u64), Page>);
impl Store for Disk {
    type Error = ();
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, ()> {
        Shelf::get(self, key, 0, None, out)
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
        Shelf::put(self, key, 0, None, page)
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}
impl Shelf for Disk {
    type Error = ();
    fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, ()> {
        Ok(self.0.get(&(thing, page)).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, thing: u64, page: u64, _: Option<u16>, from: &Page) -> Result<(), ()> {
        self.0.insert((thing, page), *from);
        Ok(())
    }
    fn remove(&mut self, thing: u64) -> Result<(), ()> {
        self.0.retain(|(t, _), _| *t != thing);
        Ok(())
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, ()> {
        Ok(self.0.keys().map(|k| k.0).find(|t| *t > thing))
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

/// A line for each page: thing, page, and its bytes without the zeros at the end.
fn sample(text: &str) -> Disk {
    let line = |l: &str| {
        let mut words = l.split(' ');
        let mut number = || words.next().unwrap().parse().unwrap();
        let key = (number(), number());
        let mut page = [0; PAGE];
        for (to, two) in page.iter_mut().zip(words.next().unwrap().as_bytes().chunks(2)) {
            *to = u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16).unwrap();
        }
        (key, page)
    };
    Disk(text.lines().map(line).collect())
}

fn event(n: u64) -> Event {
    let clock = [Clock::Network, Clock::Own, Clock::Network, Clock::Unknown][n as usize % 4];
    let occurred = if clock == Clock::Unknown { 0 } else { 1_790_000_000_000 + n * 1_234 };
    let body = [0x0a00_0000 + n as u32 % 3, 443, n as u32 * 77, if n == 9 { 4_000_000_000 } else { n as u32 }, 6, 0, u32::MAX - n as u32 % 2, 1];
    Event { kind: if n % 5 == 0 { Kind::Name } else { Kind::Flow }, schema: 1, clock, start: 3, seq: n + 1, occurred, device: 0x4000_0000 + n as u32 % 4, body }
}

/// Two saves with a loss in between and a start after them.
fn log() -> (Disk, Log) {
    let mut d = Disk::default();
    let mut i = Intake::<128>::new();
    for start in 0..2 {
        let mut l = Log::open(&mut d, 8).unwrap();
        for n in (start * 70..start * 70 + 60).filter(|n| *n != 20) {
            let e = event(n);
            assert_eq!(i.take(&Writer::new(1, 7, n % 2 == 0, &Kind::ALL), &e.write(), 500 + n), Taken::Kept);
        }
        l.save(&mut d, &mut i, 700).unwrap();
        if start == 1 {
            return (d, l);
        }
    }
    unreachable!()
}
fn entries(l: &Log, d: &mut Disk) -> Vec<(u64, Entry)> {
    let mut b = [0; PAGE];
    l.pages().flat_map(|p| l.read(d, p, &mut b).unwrap().collect::<Vec<_>>()).collect()
}

/// All full pages of that log as one chapter of tenant 7.
fn chapter(l: &Log, d: &mut Disk) -> (hsde_store::chapter::Chapter, Vec<u8>, Vec<Numbered>, Vec<Note>) {
    let (mut events, mut notes) = (vec![], vec![]);
    let mut s = Sealer::new(7, &[1], 0, None);
    for _ in 1..l.pages().end {
        s.page(l, d, &mut [0; PAGE], |e| events.push(e), |n| notes.push(n), |_| {}).unwrap();
    }
    events.sort_by_key(|e| (e.saved.event.kind as u8, e.number));
    let segments: Vec<Vec<u8>> = events
        .chunk_by(|a, b| a.saved.event.kind == b.saved.event.kind)
        .map(|part| {
            let mut out = vec![0; room(part.len())];
            let used = write(part, &mut vec![0; part.len()], &mut out).unwrap();
            out.truncate(used);
            out
        })
        .collect();
    let segments: Vec<&[u8]> = segments.iter().map(|s| &s[..]).collect();
    let mut out = vec![0; 1 << 20];
    let used = write_body(&segments, &notes, &mut out).unwrap();
    out.truncate(used);
    (s.end(), out, events, notes)
}

fn check(name: &str, now: &Disk, then: &str) -> Disk {
    let then = sample(then);
    if *now != then {
        let bytes = |p: &Page| p[..p.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1)].iter().map(|b| format!("{b:02x}")).collect::<String>();
        let text: String = now.0.iter().map(|((t, p), b)| format!("{t} {p} {}\n", bytes(b))).collect();
        let to = std::env::temp_dir().join(name);
        std::fs::write(&to, text).unwrap();
        panic!("the layout is not the one of the sample any more; what is written now is in {}", to.display());
    }
    then
}

#[test]
fn the_log_of_the_first_layout() {
    let (mut now, l) = log();
    let all = entries(&l, &mut now);
    assert!(all.len() > 118 && all.iter().any(|(_, e)| matches!(e, Entry::Loss(_))));
    let mut then = check("log.txt", &now, samples::LOG);
    let old = Log::open(&mut then, 8).unwrap();
    assert_eq!((entries(&old, &mut then), old.opened(), old.next()), (all, 3, l.next()));
}

#[test]
fn the_catalogue_and_its_chapter_of_the_first_layout() {
    let (mut d, l) = log();
    let (c, bytes, events, notes) = chapter(&l, &mut d);
    let mut now = Disk::default();
    let mut kept = Catalogue::<4>::open(&mut now, 100, Some(5)).unwrap();
    kept.add(&mut now, Some(6), &[(c, &bytes)]).unwrap();
    let mut then = check("catalogue.txt", &now, samples::CATALOGUE);
    let old = Catalogue::<4>::open(&mut then, 100, None).unwrap();
    assert_eq!((old.rows(), old.sealed()), (kept.rows(), l.pages().end - 1));
    let mut memory = vec![0; 1 << 20];
    let body = Body::open(old.read(&mut then, &old.rows()[0], &mut memory).unwrap()).unwrap();
    let mut columns: Box<Columns> = vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap();
    let mut found = vec![];
    for s in body.segments() {
        found.extend(s.unwrap().read(0, &mut columns).unwrap());
    }
    assert!(found == events && events.iter().any(|e| e.saved.event.kind == Kind::Name) && events.len() > 90);
    assert_eq!(body.notes().map(|n| n.unwrap()).collect::<Vec<_>>(), notes);
    assert!(notes.len() > 1);
}

/// Several blocks, all widths: too many bytes to keep, so only their sum (FNV-1a).
#[test]
fn a_large_segment_is_written_the_same() {
    let mut x = 88_172_645_463_325_252_u64;
    let mut dice = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let events: Vec<Numbered> = (1..=3_000)
        .map(|n| {
            let body = std::array::from_fn(|i| (dice() >> 32) as u32 >> (4 * i));
            let event = Event { seq: n, body, kind: Kind::Flow, ..event(n) };
            Numbered { number: n, saved: Saved { event, source: 1, tenant: 7, observed: true, received: n * 9 } }
        })
        .collect();
    let mut out = vec![0; room(events.len())];
    let used = write(&events, &mut vec![0; events.len()], &mut out).unwrap();
    let sum = out[..used].iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3));
    assert_eq!((used, sum), (90_156, 14_607_050_611_356_583_612));
}

/// After a step back to an older system: what a newer one wrote is no damage, and nothing of it is touched.
#[test]
fn what_a_newer_version_wrote_is_left_alone() {
    let (mut d, l) = log();
    let (c, bytes, ..) = chapter(&l, &mut d);
    d.0.get_mut(&(0, 0)).unwrap()[7] = b'2';
    let before = d.clone();
    assert_eq!(Log::open(&mut d, 8).err(), Some(LogError::Layout));
    let mut shelf = Disk::default();
    Catalogue::<4>::open(&mut shelf, 100, None).unwrap().add(&mut shelf, None, &[(c, &bytes)]).unwrap();
    shelf.0.get_mut(&(0, 0)).unwrap()[7] = b'3';
    shelf.0.insert((99, 0), [1; PAGE]);
    let kept = shelf.clone();
    assert_eq!(Catalogue::<4>::open(&mut shelf, 100, None).err(), Some(CatalogueError::Layout));
    assert!(d == before && shelf == kept);

    let changed = |at: usize, to: u8| {
        let mut b = bytes.clone();
        b[at] = to;
        b
    };
    let segment = 16 + 3 * 8;
    assert!(Body::open(&bytes).unwrap().segment((0, 0)).unwrap().0.is_ok() && bytes[segment..].starts_with(b"HSDESEG1"));
    assert_eq!(Body::open(&changed(7, b'2')).err(), Some(SegmentError::Layout));
    for part in 0..3 {
        assert_eq!(Body::open(&changed(16 + 8 * part, 4)).err(), Some(SegmentError::Layout), "a part that nobody knows");
    }
    for (at, to) in [(7, b'2'), (18, 200), (19, 2)] {
        let b = changed(segment + at, to);
        assert_eq!(Body::open(&b).unwrap().segment((0, 0)).unwrap().0.err(), Some(SegmentError::Layout), "{at}");
    }
    // another name altogether is damage, also with another last letter
    d.0.get_mut(&(0, 0)).unwrap()[..8].copy_from_slice(b"OTHERS!!");
    assert_eq!(Log::open(&mut d, 8).err(), Some(LogError::Damaged));
    assert_eq!(Body::open(&changed(6, b'X')).err(), Some(SegmentError::Damaged));
}
