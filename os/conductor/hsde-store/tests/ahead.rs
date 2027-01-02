// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Reading ahead gives the same pages as the shelf under it, whatever is written and removed in between, and a request to the disk brings several.
use hsde_store::ahead::*;
use hsde_store::catalogue::*;
use hsde_store::log::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Clone)]
struct Disk {
    things: BTreeMap<(u64, u64), Page>,
    log: BTreeMap<u64, Page>,
    /// Cannot be read.
    bad: BTreeSet<(u64, u64)>,
    /// What was asked for: of which thing, from where, how many.
    asked: Vec<(u64, u64, usize)>,
    commits: u32,
    /// Reading several pages never works.
    plain: bool,
    full: bool,
}
impl Several for Disk {
    fn several(&mut self, thing: u64, first: u64, out: &mut [Page]) -> Result<usize, ()> {
        self.asked.push((thing, first, out.len()));
        let n = (first..first + out.len() as u64).take_while(|p| self.things.contains_key(&(thing, *p)) && !self.bad.contains(&(thing, *p))).count();
        if self.plain || n == 0 {
            // what is in the memory now means nothing
            out.iter_mut().for_each(|p| p.fill(0xbb));
            return if self.plain { Err(()) } else { Ok(0) };
        }
        out.iter_mut().zip(first..).for_each(|(to, p)| to.copy_from_slice(self.things.get(&(thing, p)).unwrap_or(&[0xbb; PAGE])));
        Ok(n)
    }
}
impl Shelf for Disk {
    type Error = ();
    fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, ()> {
        self.asked.push((thing, page, 1));
        if self.bad.contains(&(thing, page)) {
            return Err(());
        }
        Ok(self.things.get(&(thing, page)).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, thing: u64, page: u64, _: Option<u16>, from: &Page) -> Result<(), ()> {
        if self.full {
            return Err(());
        }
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
        self.commits += 1;
        Ok(())
    }
}
impl Store for Disk {
    type Error = ();
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, ()> {
        self.asked.push((u64::MAX, key, 1));
        Ok(self.log.get(&key).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
        self.log.insert(key, *page);
        Ok(())
    }
    fn commit(&mut self) -> Result<(), ()> {
        self.commits += 100;
        Ok(())
    }
}
fn get<S: Shelf>(s: &mut S, thing: u64, page: u64) -> (Result<Got, S::Error>, Page) {
    let mut b = [7; PAGE];
    (s.get(thing, page, Some(1), &mut b), b)
}
fn disk(pages: u64) -> Disk {
    let things = (1..=3).flat_map(|t| (0..pages).map(move |p| ((t, p), [(t * 50 + p) as u8; PAGE]))).collect();
    Disk { things, ..Disk::default() }
}

#[test]
fn the_same_pages_whatever_happens_in_between() {
    let mut x = 5u64;
    let mut below = |n: u64| {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (x >> 33) % n
    };
    for round in 0..600 {
        let mut plain = disk(20);
        plain.plain = round % 9 == 0;
        plain.bad = (0..below(4)).map(|_| (1 + below(3), below(20))).collect();
        let size = below(9) as usize;
        let mut room = vec![[0xee; PAGE]; size];
        let mut a = Ahead::new(plain.clone(), &mut room);
        for step in 0..60 {
            let (thing, page) = (1 + below(4), below(23));
            match below(20) {
                0 => {
                    let b = [below(250) as u8; PAGE];
                    (plain.full, a.under.full) = (step % 3 == 0, step % 3 == 0);
                    assert_eq!(Shelf::put(&mut a, thing, page, Some(1), &b), Shelf::put(&mut plain, thing, page, Some(1), &b));
                }
                1 => assert_eq!(a.remove(thing), plain.remove(thing)),
                2 => assert_eq!(Shelf::commit(&mut a), Shelf::commit(&mut plain)),
                3 => assert_eq!(a.after(thing), plain.after(thing)),
                4 => {
                    // past it
                    let b = [below(250) as u8; PAGE];
                    a.under.things.insert((thing, page), b);
                    plain.things.insert((thing, page), b);
                    a.forget();
                }
                // mostly one page after another
                5..9 => assert_eq!(get(&mut a, thing, page), get(&mut plain, thing, page), "round {round} step {step}"),
                _ => {
                    for p in page..(page + 4).min(20) {
                        assert_eq!(get(&mut a, thing, p), get(&mut plain, thing, p), "round {round} step {step}");
                    }
                }
            }
            assert_eq!(a.under.things, plain.things);
            assert_eq!(a.under.commits, plain.commits);
        }
    }
}

#[test]
fn what_a_request_brings() {
    let mut room = [[0; PAGE]; 8];
    let mut a = Ahead::new(disk(20), &mut room);
    for p in [3, 10, 5, 9, 3] {
        assert_eq!(get(&mut a, 1, p), (Ok(Got::Page), [50 + p as u8; PAGE]));
    }
    assert_eq!(a.under.asked, [(1, 3, 8)], "eight at once, and none of them again");
    // the one after them, one before them, and the same page of another thing
    for (t, p) in [(1, 11), (1, 10), (2, 10)] {
        assert_eq!(get(&mut a, t, p), (Ok(Got::Page), [(t * 50 + p) as u8; PAGE]));
    }
    assert_eq!(a.under.asked[1..], [(1, 11, 8), (1, 10, 8), (2, 10, 8)]);
    a.under.asked.clear();
    // the end, and behind it
    assert_eq!(get(&mut a, 3, 18).1, [168; PAGE]);
    assert_eq!(get(&mut a, 3, 19).1, [169; PAGE]);
    assert_eq!(get(&mut a, 3, 20).0, Ok(Got::Nothing));
    assert_eq!(a.under.asked, [(3, 18, 8), (3, 20, 8), (3, 20, 1)]);
    a.under.asked.clear();
    // one that cannot be read takes no other with it
    a.under.bad.insert((1, 6));
    assert_eq!([4, 5, 6, 7].map(|p| get(&mut a, 1, p).0), [Ok(Got::Page), Ok(Got::Page), Err(()), Ok(Got::Page)]);
    assert_eq!(a.under.asked, [(1, 4, 8), (1, 6, 8), (1, 6, 1), (1, 7, 8)]);
    a.under.asked.clear();
    // the list and the log are not read ahead, and the log does not take away what was
    let mut b = [0; PAGE];
    assert_eq!(Shelf::get(&mut a, 1, 8, None, &mut b), Ok(Got::Page));
    assert_eq!((Store::put(&mut a, 9, &[1; PAGE]), Store::commit(&mut a), Store::get(&mut a, 9, &mut b), b[0]), (Ok(()), Ok(()), Ok(Got::Page), 1));
    assert_eq!(get(&mut a, 1, 9).0, Ok(Got::Page));
    assert_eq!((&a.under.asked[..], a.under.commits), (&[(1, 8, 1), (u64::MAX, 9, 1)][..], 100));
    // whatever was changed is read again: a page, a thing, and what a commit may have undone
    let change: [fn(&mut Ahead<Disk>); 4] = [|a| Shelf::put(a, 1, 5, Some(1), &[9; PAGE]).unwrap(), |a| a.remove(1).unwrap(), |a| Shelf::commit(a).unwrap(), |a| a.forget()];
    for (change, then) in change.iter().zip([Ok(Got::Page), Ok(Got::Nothing), Ok(Got::Page), Ok(Got::Page)]) {
        let mut a = Ahead::new(disk(20), &mut room);
        assert_eq!(get(&mut a, 1, 4).0, Ok(Got::Page));
        change(&mut a);
        a.under.asked.clear();
        let (got, page) = get(&mut a, 1, 5);
        assert_eq!((got, a.under.asked[0]), (then, (1, 5, 8)));
        assert!(got == Ok(Got::Nothing) || Some(&page) == a.under.things.get(&(1, 5)));
    }
    // two are enough, and without memory for two there is nothing to gain
    let mut two = [[0; PAGE]; 2];
    let mut a = Ahead::new(disk(4), &mut two);
    assert_eq!([0, 1, 2].map(|p| get(&mut a, 1, p).0), [Ok(Got::Page); 3]);
    assert_eq!(a.under.asked, [(1, 0, 2), (1, 2, 2)]);
    for n in [0, 1] {
        let mut room = vec![[0; PAGE]; n];
        let mut a = Ahead::new(disk(4), &mut room);
        assert_eq!([0, 1, 9].map(|p| get(&mut a, 1, p).0), [Ok(Got::Page), Ok(Got::Page), Ok(Got::Nothing)]);
        assert_eq!(a.under.asked, [(1, 0, 1), (1, 1, 1), (1, 9, 1)]);
    }
}
