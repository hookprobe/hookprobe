// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
//! A catalogue on a damaged disk: refused, or its rows hold together and it goes on; and a chapter's bytes. Never a panic.
use hsde_store::catalogue::{Catalogue, Change, Names, Shelf};
use hsde_store::chapter::{write_named, Body, Chapter, Place};
use hsde_store::named::{self, Named, What};
use hsde_store::log::{Got, Page, PAGE};
use std::collections::BTreeMap;

struct Disk(BTreeMap<(u64, u64), Page>);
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
        Ok(thing.checked_add(1).and_then(|t| self.0.range((t, 0)..).next()).map(|(k, _)| k.0))
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

fn chapter(tenant: u16, from: u64, to: u64) -> Chapter {
    Chapter { tenant, sources: 1, from, to, first: Some(to), end: Place::default(), loud: false }
}

// changes, 4 bytes each: which page, place, and what is added to the byte; the whole input is a chapter's bytes too
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(b) = Body::open(data) {
        b.segments().for_each(|s| assert!(s.is_err() || s.is_ok_and(|s| s.blocks() > 0)));
        let whole = b.notes().all(|n| n.is_ok()) && b.segments().all(|s| s.is_ok());
        assert!(whole || b.times().undated > 0, "what cannot be read is never passed by");
    }
    // there is one way to write places: what is read before the first damage is written as the same bytes
    let places: Vec<_> = named::read(data).map_while(|p| p.ok()).collect();
    let mut again = vec![0; data.len()];
    let used = named::write(places.iter().copied(), &mut again).unwrap();
    assert_eq!(again[..used], data[..used]);
    let mut d = Disk(BTreeMap::new());
    let mut c = Catalogue::<9>::open(&mut d, 9, Some(1)).unwrap();
    // two pages of places
    let (mut part, mut body) = (vec![0; 9_999], vec![0; 9_999]);
    let used = named::write((1..=150).map(|n| Named { number: n * 2, what: What::Name, by: n, shared: false, bytes: &[b'n'; 30] }), &mut part).unwrap();
    let used = write_named(&[], &[], &part[..used], &mut body).unwrap();
    body.truncate(used);
    for to in 1..=3 {
        let from = c.sealed();
        let one = chapter(1, from, to);
        c.add(&mut d, Some(to * 10), &[(one, &body), (Chapter { loud: true, ..one }, &[4; 9]), (chapter(2, from, to), &[2; 9])]).unwrap();
    }
    let keys: Vec<_> = d.0.keys().copied().collect();
    for x in data.chunks_exact(4) {
        // mostly the parts in use: the head's 48 bytes and the list's nine rows of 96
        let at = usize::from(u16::from_le_bytes([x[1], x[2]])) % if x[0] & 128 == 0 { 864 } else { PAGE };
        let b = &mut d.0.get_mut(&keys[usize::from(x[0] & 127) % keys.len()]).unwrap()[at];
        *b = b.wrapping_add(x[3]);
    }
    let Ok(mut c) = Catalogue::<9>::open(&mut d, 9, None) else { return };
    let mut out = vec![0; 20_000];
    for r in c.rows() {
        assert!(r.from < r.to && r.to <= c.sealed());
        let _ = c.read(&mut d, r, &mut out);
    }
    let mut names = Names::new(1);
    // at most two steps more than pages for each chapter
    for step in 0.. {
        assert!(step < 200);
        if names.step(&c, &mut d, &mut out, |r, p| assert!(r.tenant == 1 && p.number != 0)).unwrap_or(true) {
            break;
        }
    }
    let (from, tenants) = (c.sealed(), c.rows().iter().map(|r| r.tenant).collect::<std::collections::BTreeSet<_>>());
    let new: Vec<(Chapter, &[u8])> = tenants.iter().map(|t| (chapter(*t, from, from.saturating_add(1)), &[3; 9][..])).collect();
    // some of it ahead, perhaps something else in between
    for (i, x) in data.iter().take(6).enumerate() {
        let change = if x % 3 == 0 { Change::Renew } else { Change::Add { now: Some(50), new: &new } };
        let _ = c.ahead(&mut d, &change, u64::from(x % 5) + i as u64);
    }
    let _ = c.add(&mut d, Some(50), &new);
    if let Ok(mut c) = Catalogue::<9>::open(&mut d, 9, None) {
        c.age(&mut d, u64::MAX, 1).unwrap();
        assert_eq!(Catalogue::<9>::open(&mut d, 9, None).unwrap().rows(), c.rows());
    }
});
