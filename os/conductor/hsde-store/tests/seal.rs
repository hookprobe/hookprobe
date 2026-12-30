// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The log and the catalogue over sealed pages, with a real cipher in place of the kernel.
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};
use hsde_store::catalogue::*;
use hsde_store::chapter::*;
use hsde_store::intake::*;
use hsde_store::log::*;
use hsde_store::seal::*;
use std::collections::{BTreeMap, HashSet};

type Key = (u64, u64);
#[derive(Clone, Default)]
struct Disk(BTreeMap<Key, Page>);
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
        self.0.retain(|k, _| k.0 != thing);
        Ok(())
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, ()> {
        Ok(self.0.keys().map(|k| k.0).find(|t| *t > thing))
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}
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

/// XChaCha20-Poly1305 with a key for the machine and one for each tenant. The tail: nonce, check value, number of the key.
#[derive(Clone, Default)]
struct Keys {
    sealed: u64,
    gone: HashSet<u16>,
    silent: bool,
}
impl Keys {
    fn of(&self, name: &Name) -> Option<(u8, XChaCha20Poly1305)> {
        let n = match name {
            Name::Chapter { tenant, .. } if self.gone.contains(tenant) => return None,
            Name::Chapter { tenant, .. } => 1 + *tenant as u8,
            _ => 0,
        };
        Some((n, XChaCha20Poly1305::new(&[n ^ 0x5a; 32].into())))
    }
}
fn covered(name: &Name, number: &[u8]) -> Vec<u8> {
    [&name.bytes()[..], number].concat()
}
impl Seal for Keys {
    type Error = &'static str;
    fn seal(&mut self, name: &Name, page: &mut Page) -> Result<(), Self::Error> {
        if self.silent {
            return Err("silent");
        }
        let (n, key) = self.of(name).ok_or("no key")?;
        self.sealed += 1;
        let (data, tail) = page.split_at_mut(DATA);
        assert!(tail.iter().all(|x| *x == 0));
        tail[..8].copy_from_slice(&self.sealed.to_le_bytes());
        tail[40] = n;
        let nonce = *XNonce::from_slice(&tail[..24]);
        let tag = key.encrypt_in_place_detached(&nonce, &covered(name, &tail[40..]), data).unwrap();
        tail[24..40].copy_from_slice(&tag);
        Ok(())
    }
    fn open(&mut self, name: &Name, page: &mut Page) -> Result<bool, Self::Error> {
        if self.silent {
            return Err("silent");
        }
        let Some((_, key)) = self.of(name) else { return Ok(false) };
        let (data, tail) = page.split_at_mut(DATA);
        Ok(key.decrypt_in_place_detached(XNonce::from_slice(&tail[..24]), &covered(name, &tail[40..]), data, Tag::from_slice(&tail[24..40])).is_ok())
    }
}
type On = Sealed<Disk, Keys>;
fn copy(d: &On) -> On {
    Sealed { under: d.under.clone(), keys: d.keys.clone() }
}
fn new() -> On {
    Sealed { under: Disk::default(), keys: Keys::default() }
}

/// A number that stands in every event, to look for on the disk.
const MARK: u32 = 0xdead_beef;
fn fill(d: &mut On, log: &mut Log, i: &mut Intake<1024>, from: u64, n: u64) {
    for seq in from..from + n {
        let e = Event { kind: Kind::Flow, schema: 1, clock: Clock::Own, start: 1, seq, occurred: seq, device: MARK, body: [MARK; BODY] };
        assert_eq!(i.take(&Writer::new(0, 1, true, &Kind::ALL), &e.write(), seq), Taken::Kept);
    }
    log.save(d, i, from + n).unwrap();
}
fn chapter(tenant: u16, from: u64, to: u64) -> Chapter {
    Chapter { tenant, sources: 1, from, to, first: None, end: Place::default(), loud: false }
}
fn text(tenant: u16) -> Vec<u8> {
    [&MARK.to_le_bytes()[..], &tenant.to_le_bytes()].concat().repeat(2_000)
}
/// A catalogue with a chapter of three pages for tenants 1 and 2.
fn two() -> (On, Catalogue<4>) {
    let mut d = new();
    let mut c = Catalogue::open(&mut d, 20, Some(1)).unwrap();
    c.add(&mut d, Some(2), &[(chapter(1, 0, 5), &text(1)), (chapter(2, 0, 5), &text(2))]).unwrap();
    (d, c)
}
fn read(c: &Catalogue<4>, d: &mut On, at: usize) -> Result<Vec<u8>, CatalogueError<SealedError<(), &'static str>>> {
    c.read(d, &c.rows()[at], &mut vec![0; 50_000]).map(|b| b.to_vec())
}
fn marks(d: &Disk) -> usize {
    d.0.values().flat_map(|p| p.windows(4)).filter(|w| *w == MARK.to_le_bytes()).count()
}

#[test]
fn everything_comes_back_and_nothing_is_readable_on_the_disk() {
    let (mut d, mut i) = (new(), Intake::<1024>::new());
    let mut log = Log::open(&mut d, 5).unwrap();
    fill(&mut d, &mut log, &mut i, 1, 120);
    log = Log::open(&mut d, 5).unwrap();
    fill(&mut d, &mut log, &mut i, 121, 30);
    let mut b = [0; PAGE];
    let events: Vec<Entry> = log.pages().flat_map(|p| log.read(&mut d, p, &mut b).unwrap().collect::<Vec<_>>()).map(|(_, e)| e).filter(|e| matches!(e, Entry::Event(_))).collect();
    assert_eq!(events.len(), 150);
    assert_eq!(marks(&d.under), 0);

    let (mut d, c) = two();
    let again = Catalogue::<4>::open(&mut d, 20, None).unwrap();
    assert_eq!(again.rows(), c.rows());
    assert!(read(&again, &mut d, 0).unwrap() == text(1) && read(&again, &mut d, 1).unwrap() == text(2));
    assert_eq!((marks(&d.under), c.pages()), (0, 6));
    // the same bytes twice do not look the same
    let pages: HashSet<&Page> = d.under.0.values().collect();
    assert_eq!(pages.len(), d.under.0.len());
}

#[test]
fn every_byte_of_every_page_is_covered() {
    let (d, c) = two();
    let mut names = vec![];
    for r in c.rows() {
        names.extend((0..r.pages()).map(|p| (r.thing, p, Some(r.tenant))));
    }
    names.push((0, 0, None));
    names.extend(d.under.0.keys().filter(|k| k.0 != 0 && !c.rows().iter().any(|r| r.thing == k.0)).map(|k| (k.0, k.1, None)));
    assert_eq!(names.len(), d.under.0.len());
    let mut e = copy(&d);
    let mut b = [0; PAGE];
    for (thing, page, tenant) in names {
        assert_eq!(Shelf::get(&mut e, thing, page, tenant, &mut b), Ok(Got::Page));
        assert!(b[DATA..] == [0; TAIL]);
        for at in 0..PAGE {
            let x = &mut e.under.0.get_mut(&(thing, page)).unwrap()[at];
            *x ^= 1 << (at % 8);
            b = [9; PAGE];
            assert_eq!(Shelf::get(&mut e, thing, page, tenant, &mut b), Ok(Got::Broken), "byte {at}");
            assert!(b == [0; PAGE], "nothing of it is handed on");
            e.under.0.get_mut(&(thing, page)).unwrap()[at] ^= 1 << (at % 8);
        }
    }
}

#[test]
fn no_page_stands_in_for_another() {
    let (d, c) = two();
    let of = |thing: u64| c.rows().iter().find(|r| r.thing == thing).map(|r| r.tenant);
    let mut b = [0; PAGE];
    for (from, page) in &d.under.0 {
        for to in d.under.0.keys() {
            let mut e = copy(&d);
            e.under.0.insert(*to, *page);
            let got = Shelf::get(&mut e, to.0, to.1, of(to.0), &mut b);
            assert_eq!(got, Ok(if from == to { Got::Page } else { Got::Broken }), "{from:?} for {to:?}");
        }
        // nor for the log, nor as another tenant's, also where that one has the same key
        assert_eq!(Store::get(&mut Sealed { under: Disk([((from.0, 0), *page)].into()), keys: Keys::default() }, from.0, &mut b), Ok(Got::Broken));
        for tenant in [None, Some(1), Some(2), Some(257), Some(258)].into_iter().filter(|t| *t != of(from.0)) {
            assert_eq!(Shelf::get(&mut copy(&d), from.0, from.1, tenant, &mut b), Ok(Got::Broken));
        }
    }
    let names = [Name::Log(1), Name::Log(256), Name::List { thing: 1, page: 0 }, Name::List { thing: 0, page: 1 }, Name::Chapter { tenant: 0, thing: 0, page: 1 }, Name::Chapter { tenant: 1, thing: 0, page: 0 }, Name::Chapter { tenant: 256, thing: 0, page: 0 }, Name::Chapter { tenant: 0, thing: 1, page: 0 }];
    assert_eq!(names.iter().map(Name::bytes).collect::<HashSet<_>>().len(), names.len());
}

#[test]
fn what_does_not_open_is_damage_and_never_a_new_beginning() {
    let (mut d, mut i) = (new(), Intake::<1024>::new());
    let mut log = Log::open(&mut d, 5).unwrap();
    fill(&mut d, &mut log, &mut i, 1, 120);
    let mut e = copy(&d);
    e.under.0.get_mut(&(0, 0)).unwrap()[3] ^= 1;
    assert_eq!(Log::open(&mut e, 5).err(), Some(LogError::Damaged));
    let mut e = copy(&d);
    e.under.0.get_mut(&(1, 0)).unwrap()[3] ^= 1;
    let log = Log::open(&mut e, 5).unwrap();
    let mut b = [0; PAGE];
    assert_eq!(log.read(&mut e, 0, &mut b).err(), Some(LogError::Damaged));
    assert!(log.read(&mut e, 1, &mut b).is_ok(), "the others are there");

    let (d, c) = two();
    for (thing, page) in d.under.0.keys().copied() {
        let mut e = copy(&d);
        e.under.0.get_mut(&(thing, page)).unwrap()[3] ^= 1;
        let before = e.under.0.clone();
        let opened = Catalogue::<4>::open(&mut e, 20, None);
        match c.rows().iter().position(|r| r.thing == thing) {
            None => assert_eq!(opened.err(), Some(CatalogueError::Damaged)),
            Some(at) => {
                let c = opened.unwrap();
                assert_eq!(read(&c, &mut e, at), Err(CatalogueError::Damaged));
                assert!(read(&c, &mut e, 1 - at).is_ok());
            }
        }
        assert!(e.under.0 == before, "nothing was written over it");
    }
}

/// The ring writes one place again and again. A page of an earlier round opens, and its number gives it away.
#[test]
fn an_old_page_of_the_ring_put_back() {
    let (mut d, mut i) = (new(), Intake::<1024>::new());
    let mut log = Log::open(&mut d, 3).unwrap();
    let per = PER_PAGE as u64;
    for round in 0..2 {
        fill(&mut d, &mut log, &mut i, 1 + round * per, per);
    }
    let old = d.under.0[&(1, 0)];
    for round in 2..5 {
        fill(&mut d, &mut log, &mut i, 1 + round * per, per);
    }
    let page = log.pages().find(|p| p % 3 == 0).unwrap();
    let mut b = [0; PAGE];
    assert!(page > 0 && log.read(&mut d, page, &mut b).is_ok());
    d.under.0.insert((1, 0), old);
    assert_eq!(Store::get(&mut d, 1, &mut b), Ok(Got::Page));
    assert_eq!(log.read(&mut d, page, &mut b).err(), Some(LogError::Damaged));
}

#[test]
fn without_its_key_a_tenant_is_gone_and_the_others_are_not() {
    let (mut d, _) = two();
    d.keys.gone.insert(2);
    let c = Catalogue::<4>::open(&mut d, 20, None).unwrap();
    assert!(read(&c, &mut d, 0).unwrap() == text(1));
    assert_eq!(read(&c, &mut d, 1), Err(CatalogueError::Damaged));
}

#[test]
fn a_holder_that_does_not_answer_is_no_damage() {
    let (mut d, c) = two();
    d.keys.silent = true;
    let before = d.under.0.clone();
    let silent = SealedError::Seal("silent");
    assert_eq!(read(&c, &mut d, 0), Err(CatalogueError::Shelf(silent)));
    assert_eq!(Catalogue::<4>::open(&mut d, 20, None).err(), Some(CatalogueError::Shelf(silent)));
    assert_eq!(Store::put(&mut d, 7, &[0; PAGE]), Err(silent));
    assert!(d.under.0 == before, "a page that was not sealed is not written");
}

#[test]
fn the_tail_is_the_seals() {
    let mut d = new();
    for at in DATA..PAGE {
        let mut b = [0; PAGE];
        b[at] = 1;
        assert_eq!(Store::put(&mut d, 1, &b), Err(SealedError::Tail));
        assert_eq!(Shelf::put(&mut d, 1, 0, Some(1), &b), Err(SealedError::Tail));
    }
    assert!(d.under.0.is_empty());
    let mut full = [7; PAGE];
    full[DATA..].fill(0);
    Store::put(&mut d, 1, &full).unwrap();
    let mut b = [0; PAGE];
    assert_eq!(Store::get(&mut d, 1, &mut b), Ok(Got::Page));
    assert!(b == full);
    assert_eq!(Store::get(&mut d, 2, &mut b), Ok(Got::Nothing));
}

/// Taking somebody out writes a new thing under the same tenant's key, and the old one goes.
#[test]
fn a_chapter_written_anew() {
    let (mut d, mut c) = two();
    let old = c.rows()[1].thing;
    c.replace(&mut d, old, None, &text(2)[..9_000]).unwrap();
    assert!(d.under.0.keys().all(|k| k.0 != old));
    let c = Catalogue::<4>::open(&mut d, 20, None).unwrap();
    assert!(read(&c, &mut d, 1).unwrap() == text(2)[..9_000] && read(&c, &mut d, 0).unwrap() == text(1));
    let new = c.rows()[1].thing;
    assert_eq!(Shelf::get(&mut d, new, 0, Some(2), &mut [0; PAGE]), Ok(Got::Page));
    d.keys.gone.insert(2);
    assert_eq!(read(&c, &mut d, 1), Err(CatalogueError::Damaged));
}

/// The word of whoever opens the pages counts, not how a page looks.
#[test]
fn broken_is_broken_also_when_it_looks_right() {
    struct Says(Disk, Key);
    impl Store for Says {
        type Error = ();
        fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, ()> {
            let got = Store::get(&mut self.0, key, out)?;
            Ok(if self.1 == (key, 0) { Got::Broken } else { got })
        }
        fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
            Store::put(&mut self.0, key, page)
        }
        fn commit(&mut self) -> Result<(), ()> {
            Ok(())
        }
    }
    impl Shelf for Says {
        type Error = ();
        fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, ()> {
            let got = Shelf::get(&mut self.0, thing, page, None, out)?;
            Ok(if self.1 == (thing, page) { Got::Broken } else { got })
        }
        fn put(&mut self, thing: u64, page: u64, _: Option<u16>, from: &Page) -> Result<(), ()> {
            Shelf::put(&mut self.0, thing, page, None, from)
        }
        fn remove(&mut self, thing: u64) -> Result<(), ()> {
            self.0.remove(thing)
        }
        fn after(&mut self, thing: u64) -> Result<Option<u64>, ()> {
            self.0.after(thing)
        }
        fn commit(&mut self) -> Result<(), ()> {
            Ok(())
        }
    }
    const NONE: Key = (99, 99);
    let (mut d, mut i) = (Says(Disk::default(), NONE), Intake::<256>::new());
    let mut log = Log::open(&mut d, 5).unwrap();
    for seq in 1..=100 {
        let e = Event { kind: Kind::Flow, schema: 1, clock: Clock::Own, start: 1, seq, occurred: seq, device: 1, body: [1; BODY] };
        i.take(&Writer::new(0, 1, true, &Kind::ALL), &e.write(), seq);
    }
    log.save(&mut d, &mut i, 1).unwrap();
    let mut b = [0; PAGE];
    log.hold(1);
    d.1 = (0, 0);
    assert_eq!(Log::open(&mut d, 5).err(), Some(LogError::Damaged));
    assert_eq!(log.clear(&mut d, 1).err(), Some(LogError::Damaged), "no head is made from one that is broken");
    d.1 = (1, 0);
    assert_eq!(log.read(&mut d, 0, &mut b).err(), Some(LogError::Damaged));

    let mut d = Says(Disk::default(), NONE);
    let mut c = Catalogue::<4>::open(&mut d, 20, Some(1)).unwrap();
    c.add(&mut d, None, &[(chapter(1, 0, 5), &text(1))]).unwrap();
    let chapters = c.rows()[0].thing;
    for key in d.0.0.keys().copied().collect::<Vec<_>>() {
        d.1 = key;
        if key.0 == chapters {
            assert_eq!(c.read(&mut d, &c.rows()[0], &mut vec![0; 50_000]), Err(CatalogueError::Damaged));
        } else {
            assert_eq!(Catalogue::<4>::open(&mut d, 20, None).err(), Some(CatalogueError::Damaged));
        }
    }
}
