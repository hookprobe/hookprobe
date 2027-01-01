// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Taking devices out for good: with a real cipher, on a disk that keeps every page that was ever written, and cut off at every write and
//! every change of a key. At the end no key that is left opens anything about them, and nothing of the others is missing.
mod world;
use hsde_store::catalogue::*;
use hsde_store::chapter::*;
use hsde_store::intake::*;
use hsde_store::log::*;
use hsde_store::named::{self, Join, Named, What};
use hsde_store::round::*;
use hsde_store::seal::*;
use hsde_store::segment::{room, write, Numbered, SegmentError};
use std::collections::{BTreeMap, BTreeSet};
use world::*;

struct Life {
    d: On,
    log: Log,
    c: Box<C>,
    i: Box<Intake<256>>,
    r: Rng,
    /// Places whose name is saved, and all events that were taken and not lost with the power: their number of the source, tenant, device.
    given: BTreeSet<(u16, u32)>,
    kept: BTreeMap<(u16, u64), u32>,
    waits: Vec<(u16, u64, u32)>,
    seq: u64,
    now: u64,
}
const RING: u64 = 60;
fn writer(tenant: u16) -> Writer {
    Writer::new(tenant as u8, tenant, true, &Kind::ALL)
}
impl Life {
    fn new(seed: u64) -> Life {
        let power = Power::default();
        let mut d = Sealed { under: Disk { power: power.clone(), ..Disk::default() }, keys: Ring { power, ..Ring::default() } };
        let mut log = Log::open(&mut d, RING).unwrap();
        log.hold(0);
        let c = Box::new(C::open(&mut d, 900, Some(1)).unwrap());
        Life { d, log, c, i: Box::new(Intake::new()), r: Rng(seed), given: BTreeSet::new(), kept: BTreeMap::new(), waits: vec![], seq: 0, now: 0 }
    }
    fn power(&self) -> Power {
        self.d.under.power.clone()
    }
    /// The power comes back.
    fn start(&mut self) {
        self.power().cut.set(None);
        self.d.under.now = self.d.under.lasts.clone();
        self.log = Log::open(&mut self.d, RING).unwrap();
        self.c = Box::new(C::open(&mut self.d, 900, None).unwrap());
        self.log.hold(self.c.sealed());
        (*self.i, self.waits) = (Intake::new(), vec![]);
        let (events, names) = self.all();
        self.given = names.keys().map(|(t, n)| (*t, *n)).collect();
        // the save whose end nobody heard of may have lasted
        self.kept = events;
    }
    /// So many events of two tenants, without those who go. Device 3 has half of them.
    fn events(&mut self, n: u64, gone: &Goes) {
        for _ in 0..n {
            self.now += 1 + self.r.below(9);
            self.seq += 1;
            let tenant = 1 + self.r.below(4) as u16 / 3;
            let device = if self.r.below(2) == 0 { 3 } else { 1 + self.r.below(6) as u32 };
            if gone.device(tenant, device) {
                continue;
            }
            let own = device * 100 + self.r.below(9) as u32;
            let place = if self.r.below(3) == 0 { 1 + self.r.below(20) as u32 } else { own };
            if !self.given.contains(&(tenant, place)) {
                let t = text(place);
                let n = Named { number: place, what: What::Name, by: device, shared: false, bytes: t.as_bytes() };
                if !self.i.name(&writer(tenant), &n, self.now) {
                    continue;
                }
                self.given.insert((tenant, place));
            }
            let kind = Kind::ALL[[3, 3, 3, 4, 0][self.r.below(5) as usize]];
            let body = if kind == Kind::Detection { [device, 0, 0, 0, 0, 0, 0, 0] } else { [place, 0, 5, 0, 0, 0, 0, 0] };
            let clock = if self.r.below(30) == 0 { (Clock::Unknown, 0) } else { (Clock::Network, 1_000 + self.now) };
            let e = Event { kind, schema: 1, clock: clock.0, start: self.log.opened(), seq: self.seq, occurred: clock.1, device, body };
            if self.i.take(&writer(tenant), &e.write(), self.now) == Taken::Kept {
                self.waits.push((tenant, self.seq, device));
            }
        }
    }
    fn save(&mut self) -> Result<(), ()> {
        self.log.save(&mut self.d, &mut self.i, self.now).map_err(|_| ())?;
        self.kept.extend(self.waits.drain(..).map(|(t, s, d)| ((t, s), d)));
        Ok(())
    }
    /// All pages that can be, into a chapter for each tenant, without those who go.
    fn seal(&mut self, gone: &Goes) -> Result<(), ()> {
        let to = self.log.pages().end.saturating_sub(1);
        if to <= self.c.sealed() {
            return Ok(());
        }
        let mut made = vec![];
        for tenant in [1, 2] {
            let before = self.c.rows().iter().rev().find(|r| r.tenant == tenant).map(|r| (r.to, r.end));
            let mut s = Sealer::new(tenant, &[tenant as u8], self.c.sealed(), before);
            let (mut events, mut notes, mut came, mut b) = (vec![], vec![], vec![], [0; PAGE]);
            for _ in self.c.sealed()..to {
                s.page(&self.log, &mut self.d, &mut b, |e| events.push(e), |n| notes.push(n), |n| came.push(n)).map_err(|_| ())?;
            }
            events.retain(|e| !gone.device(tenant, e.saved.event.device));
            came.retain(|n| !gone.place(tenant, *n));
            notes.retain(|n| !matches!(n, Note::Many(m, _) if gone.device(tenant, m.device)));
            let loud = Loud::find(events.iter());
            notes.extend(loud.notes());
            let (theirs, others): (Vec<Numbered>, Vec<Numbered>) = events.iter().partition(|e| loud.has(e));
            let one = s.end();
            made.push((one, body(&others, &notes, &came, gone)));
            if !theirs.is_empty() {
                made.push((Chapter { loud: true, ..one }, body(&theirs, &[], &[], gone)));
            }
        }
        let new: Vec<(Chapter, &[u8])> = made.iter().map(|(c, b)| (*c, &b[..])).collect();
        self.c.add(&mut self.d, Some(self.now), &new).map_err(|_| ())?;
        self.log.hold(self.c.sealed());
        Ok(())
    }
    /// Everything that is on the disk now: events by their number, and names by place with who brought them.
    fn all(&mut self) -> (BTreeMap<(u16, u64), u32>, BTreeMap<(u16, u32), u32>) {
        let (mut events, mut names) = (BTreeMap::new(), BTreeMap::new());
        for row in self.c.rows().to_vec() {
            let bytes = self.c.read(&mut self.d, &row, &mut vec![0; row.len as usize]).unwrap().to_vec();
            let b = Body::open(&bytes).unwrap();
            for e in inside(&b) {
                assert_eq!(events.insert((row.tenant, e.saved.event.seq), e.saved.event.device), None, "twice");
            }
            let has: BTreeSet<u32> = b.places().map(|p| p.unwrap().number).collect();
            assert!(inside(&b).iter().flat_map(|e| named::places(&e.saved)).all(|n| n == 0 || has.contains(&n)), "each event's place has its name beside it");
            for p in b.places() {
                let p = p.unwrap();
                assert_eq!(p.bytes, text(p.number).as_bytes());
                names.insert((row.tenant, p.number), p.by);
            }
        }
        let (mut b, mut join) = ([0; PAGE], Join::default());
        for page in self.log.pages().filter(|p| *p >= self.c.sealed()) {
            let Ok(entries) = self.log.read(&mut self.d, page, &mut b) else { continue };
            for (_, e) in entries {
                match e {
                    Entry::Event(s) => assert_eq!(events.insert((s.tenant, s.event.seq), s.event.device), None),
                    Entry::Named(p) => {
                        if let Some((t, n)) = join.add(&p) {
                            names.insert((t, n.number), n.by);
                        }
                    }
                    _ => {}
                }
            }
        }
        (events, names)
    }
    /// One round to its end or until the power goes. How many steps, and how often the log had to be cleared.
    fn round(&mut self, tenants: &[u16], gone: &Goes) -> Result<(usize, usize), ()> {
        let mut m = Room::new();
        let mut round = Round::begin_for(&mut self.log, &mut self.d, tenants, |t| gone.any(t)).map_err(|_| ())?;
        let (mut steps, mut cleared) = (0, 0);
        loop {
            steps += 1;
            assert!(steps < 9_999);
            match round.step(&mut self.c, &self.log, &mut self.d, gone, &mut m.memory()).map_err(|_| ())? {
                Step::More => {}
                Step::Done => return Ok((steps, cleared)),
                Step::Log => {
                    cleared += 1;
                    self.events(3, gone);
                    self.save()?;
                    self.seal(gone)?;
                    while self.log.clear(&mut self.d, 5).map_err(|_| ())? > 0 {}
                }
            }
        }
    }
}

/// The bytes of a chapter, as whoever seals makes them. Who brought a place is told from its number.
fn body(events: &[Numbered], notes: &[Note], came: &[u32], gone: &Goes) -> Vec<u8> {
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
    let numbers = named::numbers(events.iter().map(|e| &e.saved), came, &[], &mut numbers).unwrap();
    let texts: Vec<String> = numbers.iter().map(|n| text(*n)).collect();
    let mut places = vec![0; numbers.len() * 40];
    let by = |n: u32| {
        let by = if n >= 100 { n / 100 } else { 1 + n % 6 };
        if gone.0.iter().any(|g| g.1 == by) { NOBODY } else { by }
    };
    let used = named::write(numbers.iter().zip(&texts).map(|(n, t)| Named { number: *n, what: What::Name, by: by(*n), shared: *n < 100, bytes: t.as_bytes() }), &mut places).unwrap();
    let whole: Vec<&[u8]> = parts.iter().map(|p| &p[..]).collect();
    let mut out = vec![0; 200 + 200 * notes.len() + used + parts.iter().map(|p| p.len() + 8).sum::<usize>()];
    let n = write_named(&whole, notes, &places[..used], &mut out).unwrap();
    out.truncate(n);
    out
}

/// Some weeks: chapters of both tenants, some with a companion, and pages that are not sealed yet.
fn weeks(seed: u64) -> Life {
    let mut l = Life::new(seed);
    let none = Goes::default();
    for _ in 0..3 {
        for _ in 0..14 {
            l.events(60, &none);
            l.save().unwrap();
        }
        l.seal(&none).unwrap();
        while l.log.clear(&mut l.d, 9).unwrap() > 0 {}
    }
    for _ in 0..3 {
        l.events(60, &none);
        l.save().unwrap();
    }
    l
}

/// What has to be true after a round.
fn check(l: &mut Life, gone: &Goes, before: &BTreeMap<(u16, u64), u32>) {
    let (events, names) = l.all();
    assert_eq!(events, l.kept);
    let left: BTreeMap<_, _> = before.iter().filter(|(k, d)| !gone.device(k.0, **d)).map(|(k, d)| (*k, *d)).collect();
    assert!(left.iter().all(|(k, d)| events.get(k) == Some(d)), "nothing of the others is missing");
    assert!(events.iter().all(|(k, d)| !gone.device(k.0, *d)));
    assert!(names.iter().all(|((t, n), by)| !gone.place(*t, *n) && !gone.device(*t, *by)));
    let (theirs, others) = on_the_disk(&mut l.d, gone);
    assert_eq!((theirs, in_old_logs(&mut l.d, gone, RING)), (0, 0), "no key opens anything about them");
    assert!(others > 0);
    let rows = l.c.rows().to_vec();
    assert_eq!(C::open(&mut l.d, 900, None).unwrap().rows(), rows);
}

#[test]
fn nothing_about_them_can_be_opened() {
    let (mut steps, mut waits) = (0, 0);
    for seed in 0..12 {
        let mut l = weeks(seed);
        let before = l.kept.clone();
        assert!(l.c.rows().iter().any(|r| r.loud));
        let gone = Goes(if seed % 3 == 0 { [(1, 3)].into() } else { [(1, 3), (1, 5), (2, 2)].into() });
        let (chapters, logs) = (on_the_disk(&mut l.d, &gone).0, in_old_logs(&mut l.d, &gone, RING));
        assert!(chapters > 300 && logs > 300, "they were there: {chapters} {logs}");
        l.kept.retain(|k, d| !gone.device(k.0, *d));
        // one tenant alone, or nobody of the other goes: its chapters and its key are not touched
        let tenants: &[u16] = if seed % 6 == 0 { &[1] } else { &[1, 2] };
        let things = |l: &Life| l.c.rows().iter().filter(|r| r.tenant == 2).map(|r| r.thing).collect::<Vec<_>>();
        let other = things(&l);
        let (s, w) = l.round(tenants, &gone).unwrap();
        (steps, waits) = (steps + s, waits + w);
        assert_eq!(things(&l)[..other.len()] == other, seed % 3 == 0);
        check(&mut l, &gone, &before);
        // the next round, for others
        let more = Goes(&gone.0 | &[(2, 4)].into());
        let before = l.kept.clone();
        l.kept.retain(|k, d| !more.device(k.0, *d));
        l.round(&[1, 2], &more).unwrap();
        check(&mut l, &more, &before);
    }
    println!("{steps} steps, {waits} times the log was sealed and cleared, in 12 rounds");
}

/// The power goes at every single write and every change of a key, and once more in the round that goes on.
#[test]
fn cut_off_anywhere() {
    std::thread::scope(|s| [[(1, 3), (2, 2)].into(), [(1, 3)].into()].map(|g| s.spawn(|| cuts(Goes(g)))).map(|t| t.join().unwrap()));
}
fn cuts(gone: Goes) {
    let whole = {
        let mut l = weeks(77);
        l.kept.retain(|k, d| !gone.device(k.0, *d));
        let from = l.power().done.get();
        l.round(&[1, 2], &gone).unwrap();
        l.power().done.get() - from
    };
    assert!(whole > 50, "{whole}");
    let part = whole.div_ceil(8);
    let again = std::thread::scope(|s| {
        let all: Vec<_> = (0..8).map(|t| {
            let gone = &gone;
            s.spawn(move || {
                let mut again = 0;
                for at in (t * part..((t + 1) * part).min(whole)).flat_map(|a| [(a, false), (a, true)]) {
                    let mut l = weeks(77);
                    let before = l.kept.clone();
                    let mut r = Rng(at.0 as u64 * 2 + u64::from(at.1));
                    l.power().cut.set(Some(at));
                    let mut cuts = 0;
                    while l.round(&[1, 2], gone).is_err() {
                        l.start();
                        cuts += 1;
                        again += 1;
                        if cuts < 3 {
                            l.power().cut.set(Some((r.below(whole as u64) as usize, r.below(2) == 0)));
                        }
                    }
                    l.power().cut.set(None);
                    l.kept.retain(|k, d| !gone.device(k.0, *d));
                    check(&mut l, gone, &before);
                    assert!([Of::Machine, Of::Tenant(1), Of::Tenant(2)].into_iter().all(|o| !l.d.keys.two(o).unwrap()));
                }
                again
            })
        }).collect();
        all.into_iter().map(|t| t.join().unwrap()).sum::<usize>()
    });
    println!("{whole} places to cut, each with and without the last write; {again} starts");
    assert!(again >= 2 * whole);
}

/// Reads the bytes of a chapter that a [`Room`] has just made.
fn made(m: &Room, len: usize) -> (Vec<Numbered>, Vec<Note>, Vec<(u32, u32, bool)>) {
    let b = Body::open(&m.bytes[1][..len]).unwrap();
    (inside(&b), b.notes().map(|n| n.unwrap()).collect(), b.places().map(|p| p.unwrap()).map(|p| (p.number, p.by, p.shared)).collect())
}

#[test]
fn a_chapter_without_them() {
    let e = |number: u64, kind: Kind, device: u32, place: u32, occurred: u64| {
        let clock = if occurred == 0 { Clock::Unknown } else { Clock::Network };
        let event = Event { kind, schema: 1, clock, start: 1, seq: number, occurred, device, body: [place, 0, 0, 0, 0, 0, 0, 0] };
        Numbered { number, saved: Saved { event, source: 0, tenant: 1, observed: true, received: number } }
    };
    // places: 301 only 3 uses; 7 both; 8 only 3 here, but others elsewhere; 302 and 9 came for the next chapter; 5 brought by 3
    let events = [e(1, Kind::Flow, 3, 301, 50), e(2, Kind::Flow, 4, 7, 0), e(3, Kind::Flow, 3, 7, 60), e(4, Kind::Flow, 3, 8, 70), e(5, Kind::Name, 4, 5, 80), e(6, Kind::Flow, 4, 401, 90), e(7, Kind::Detection, 3, 1, 95)];
    let many = |device| Many { tenant: 1, device, kind: Kind::Flow, count: 5, from: 1, to: 2 };
    let loss = Note::Restarts(2, (5, 6));
    let notes = [loss, Note::Many(many(3), None), Note::Many(many(4), None), Note::Apart(Many { from: 0, to: 0, ..many(3) }, None), Note::Damaged];
    let gone = Goes([(1, 3)].into());
    let bytes = body(&events, &notes, &[302, 9], &Goes::default());
    let mut m = Room::new();
    m.bytes[0][..bytes.len()].copy_from_slice(&bytes);
    let (len, first) = without(1, bytes.len(), &gone, &mut m.memory()).unwrap();
    // number 2 has no time; of the others the first in the log counts, not the first segment
    assert_eq!(first, Some(80));
    let (left, notes, places) = made(&m, len);
    assert_eq!(left, [events[1], events[5], events[4]]);
    assert_eq!(notes, [loss, Note::Many(many(4), None), Note::Damaged]);
    assert_eq!(places, [(5, 6, true), (7, 2, true), (9, 4, true), (401, 4, false)]);
    // who brought a place goes, and the place stays for the others
    let (len, _) = without(1, bytes.len(), &Goes([(1, 6)].into()), &mut m.memory()).unwrap();
    assert_eq!(made(&m, len).2[0], (5, NOBODY, true));
    assert_eq!(made(&m, len).0.len(), events.len());
    // nobody goes: the same bytes; another tenant's device 3 is another one
    for other in [Goes::default(), Goes([(2, 3)].into())] {
        let (len, first) = without(1, bytes.len(), &other, &mut m.memory()).unwrap();
        assert_eq!((&m.bytes[1][..len], first), (&bytes[..], Some(50)));
    }
    // all go
    let (len, first) = without(1, bytes.len(), &Goes([(1, 3), (1, 4), (1, 6), (1, 2)].into()), &mut m.memory()).unwrap();
    assert_eq!((made(&m, len).0.len(), first), (0, None));
    // each part of the memory one too small
    let all = Goes::default();
    let small: [&dyn Fn(&mut Room); 7] = [
        &|m| m.bytes[0].truncate(bytes.len() - 1),
        &|m| m.bytes[1].truncate(bytes.len() - 1),
        &|m| m.bytes[2].truncate(300),
        &|m| m.events.truncate(4),
        &|m| m.sort.truncate(4),
        &|m| m.used.truncate(5),
        &|m| m.notes.truncate(4),
    ];
    for (i, s) in small.iter().enumerate() {
        let mut m = Room::new();
        m.bytes[0][..bytes.len()].copy_from_slice(&bytes);
        s(&mut m);
        assert_eq!(without(1, bytes.len(), &all, &mut m.memory()), Err(SegmentError::Room), "{i}");
    }
    // the last number of a place, damaged
    m.bytes[0][bytes.len() - 21] = 0;
    assert_eq!(without(1, bytes.len(), &all, &mut m.memory()), Err(SegmentError::Damaged));
}

#[test]
fn what_cannot_be_read() {
    let gone = Goes([(1, 3)].into());
    let bad = |l: &mut Life, i: usize, change: &dyn Fn(&mut Page)| {
        // a page that is sealed rightly, with other bytes in it
        let r = l.c.rows()[i];
        let mut page = l.d.under.now[&(true, r.thing, 0)];
        let name = Name::Chapter { tenant: r.tenant, thing: r.thing, page: 0 };
        assert!(l.d.keys.open(&name, &mut page).unwrap());
        page[DATA..].fill(0);
        change(&mut page);
        l.d.keys.seal(&name, &mut page).unwrap();
        l.d.under.now.insert((true, r.thing, 0), page);
    };
    // one whose check value is wrong, one with wrong bytes: an answer goes on saying that they are damaged
    let mut l = weeks(5);
    let mine: Vec<usize> = (0..l.c.rows().len()).filter(|i| l.c.rows()[*i].tenant == 1).collect();
    let r = l.c.rows()[mine[0]];
    l.d.under.now.get_mut(&(true, r.thing, 0)).unwrap()[99] ^= 1;
    bad(&mut l, mine[1], &|p| p[16] = 1 + p[16]);
    l.round(&[1], &gone).unwrap();
    for i in &mine[..2] {
        let r = l.c.rows()[*i];
        let mut out = vec![0; r.len as usize];
        let b = Body::open(l.c.read(&mut l.d, &r, &mut out).unwrap()).unwrap();
        assert_eq!((b.notes().map(|n| n.unwrap()).collect::<Vec<_>>(), b.segments().count(), r.first), (vec![Note::Damaged], 0, None));
    }
    // one of a later version stops the round, and the older keys stay
    let mut l = weeks(5);
    bad(&mut l, mine[2], &|p| p[7] = b'9');
    let thing = l.c.rows()[mine[2]].thing;
    let step = |l: &mut Life, m: &mut Room| {
        let mut round = Round::begin(&mut l.log, &mut l.d, &[1]).unwrap();
        loop {
            match round.step(&mut l.c, &l.log, &mut l.d, &gone, &mut m.memory()) {
                Ok(Step::More) => {}
                end => return end,
            }
        }
    };
    assert_eq!(step(&mut l, &mut Room::new()), Err(RoundError::Layout));
    assert!(l.c.rows().iter().any(|r| r.thing == thing) && l.d.keys.two(Of::Tenant(1)).unwrap() && l.d.keys.two(Of::Machine).unwrap());
    // too little memory: said, nothing lost, and with enough it goes on
    let mut l = weeks(5);
    let mut m = Room::new();
    m.bytes[0].truncate(DATA);
    assert_eq!(step(&mut l, &mut m), Err(RoundError::Room));
    let mut m = Room::new();
    m.events.truncate(9);
    assert_eq!(step(&mut l, &mut m), Err(RoundError::Room));
    assert_eq!(step(&mut l, &mut Room::new()), Ok(Step::Log));
    // what is done is not done again when it goes on
    let things = |l: &Life| l.c.rows().iter().map(|r| r.thing).collect::<Vec<_>>();
    let was = things(&l);
    assert_eq!(step(&mut l, &mut Room::new()), Ok(Step::Log));
    assert_eq!(things(&l), was);
}

#[test]
fn the_log_alone() {
    let (none, gone) = (Goes::default(), Goes([(1, 3)].into()));
    // nothing was ever kept: nothing to wait for
    let mut l = Life::new(1);
    assert_eq!(l.round(&[1, 2], &gone).unwrap().1, 0);
    C::open(&mut l.d, 900, None).unwrap();
    assert!(!l.d.keys.two(Of::Machine).unwrap());
    // events, and no chapter yet
    l.events(30, &none);
    l.save().unwrap();
    let before = l.kept.clone();
    l.kept.retain(|k, d| !gone.device(k.0, *d));
    let end = l.log.pages().end;
    assert_eq!(l.round(&[1], &gone).unwrap().1, 1);
    assert!(l.log.pages().start >= end);
    check(&mut l, &gone, &before);
    // whoever still saves something about them is told so: the round does not end
    let mut l = weeks(3);
    let mut round = Round::begin(&mut l.log, &mut l.d, &[1]).unwrap();
    let mut m = Room::new();
    let mut go = |l: &mut Life| loop {
        match round.step(&mut l.c, &l.log, &mut l.d, &gone, &mut m.memory()).unwrap() {
            Step::More => {}
            end => return end,
        }
    };
    assert_eq!((go(&mut l), go(&mut l)), (Step::Log, Step::Log), "until somebody does something");
    for _ in 0..3 {
        l.events(60, &none);
        l.save().unwrap();
        l.seal(&gone).unwrap();
        while l.log.clear(&mut l.d, 99).unwrap() > 0 {}
        assert_eq!(go(&mut l), Step::Log);
    }
    l.log.turn();
    l.events(9, &gone);
    l.save().unwrap();
    l.seal(&gone).unwrap();
    while l.log.clear(&mut l.d, 99).unwrap() > 0 {}
    assert_eq!((go(&mut l), go(&mut l)), (Step::Done, Step::Done));
    // a save that failed has to be done again before a round begins
    l.events(9, &gone);
    l.power().cut.set(Some((0, false)));
    assert!(l.save().is_err());
    l.power().cut.set(None);
    assert!(matches!(Round::begin(&mut l.log, &mut l.d, &[1]), Err(RoundError::Log(LogError::Unfinished))));
    assert!(!l.d.keys.two(Of::Tenant(1)).unwrap());
    l.save().unwrap();
    assert!(Round::begin(&mut l.log, &mut l.d, &[1]).is_ok());
}

/// Steps until it has something to say.
fn go(l: &mut Life, tenants: &[u16], gone: &Goes) -> Step {
    let mut m = Room::new();
    let mut round = Round::begin(&mut l.log, &mut l.d, tenants).unwrap();
    loop {
        match round.step(&mut l.c, &l.log, &mut l.d, gone, &mut m.memory()).unwrap() {
            Step::More => {}
            end => return end,
        }
    }
}

/// A list that was written ahead before the keys changed has the older one: a round does not use it.
#[test]
fn nothing_from_before_it_is_used() {
    for pages in [0, 1, 9] {
        let mut l = weeks(5);
        let gone = Goes::default();
        let before = l.c.rows().to_vec();
        l.c.ahead(&mut l.d, &Change::Renew, pages).unwrap();
        l.round(&[1, 2], &gone).unwrap();
        assert!(before.iter().all(|r| l.c.rows().contains(r)));
        assert!(C::open(&mut l.d, 9_999, None).unwrap().rows() == l.c.rows(), "{pages}");
    }
}

/// The same when somebody else uses it after the keys changed and before the round looks: the head is new then, and the list is not.
#[test]
fn an_old_list_under_a_new_head() {
    let mut l = weeks(5);
    l.seal(&Goes::default()).unwrap();
    l.c.ahead(&mut l.d, &Change::Renew, 9).unwrap();
    // no chapter is written anew, which would bring a new list
    let mut round = Round::begin_for(&mut l.log, &mut l.d, &[1, 2], |_| false).unwrap();
    l.c.renew(&mut l.d).unwrap();
    to_its_end(&mut l, &mut round);
    assert!(C::open(&mut l.d, 9_999, None).unwrap().rows() == l.c.rows());
}

/// A chapter that was written ahead before the keys changed, and is added after the round looked at all chapters: it has the newer key.
#[test]
fn a_chapter_from_before_it_is_added_late() {
    let mut l = Life::new(3);
    for _ in 0..3 {
        l.events(60, &Goes::default());
        l.save().unwrap();
    }
    let bytes = [7; 9_000];
    let change = Change::Add { now: None, new: &[(Chapter { tenant: 1, sources: 2, from: 0, to: 1, first: None, end: Place::default(), loud: false }, &bytes)] };
    while !l.c.ahead(&mut l.d, &change, 1).unwrap() {}
    let mut round = Round::begin(&mut l.log, &mut l.d, &[1, 2]).unwrap();
    assert_eq!(round.step(&mut l.c, &l.log, &mut l.d, &Goes::default(), &mut Room::new().memory()).unwrap(), Step::More);
    l.c.change(&mut l.d, &change).unwrap();
    l.log.hold(1);
    to_its_end(&mut l, &mut round);
    let row = l.c.rows()[0];
    assert_eq!(l.c.read(&mut l.d, &row, &mut [0; 9_999]).unwrap(), bytes);
}
fn to_its_end(l: &mut Life, round: &mut Round) {
    let (gone, mut m) = (Goes::default(), Room::new());
    for n in 0.. {
        match round.step(&mut l.c, &l.log, &mut l.d, &gone, &mut m.memory()).unwrap() {
            Step::More => assert!(n < 9_999),
            Step::Log => {
                l.events(3, &gone);
                l.save().unwrap();
                // a new chapter only when that is needed: it brings a new list
                if l.log.clear(&mut l.d, 99).unwrap() == 0 {
                    l.seal(&gone).unwrap();
                }
            }
            Step::Done => break,
        }
    }
}

/// A chapter becomes too old while it is written anew.
#[test]
fn it_goes_while_it_is_written() {
    let mut l = weeks(5);
    let gone = Goes([(1, 3)].into());
    let mut m = Room::new();
    let mut round = Round::begin(&mut l.log, &mut l.d, &[1, 2]).unwrap();
    while !round.writing() {
        assert_eq!(round.step(&mut l.c, &l.log, &mut l.d, &gone, &mut m.memory()).unwrap(), Step::More);
    }
    let first = l.c.rows()[0].to;
    let next = l.c.rows().iter().find(|r| r.to > first).and_then(|r| r.since).unwrap();
    assert!(l.c.age(&mut l.d, next, 1).unwrap() > 0 && l.c.rows().iter().all(|r| r.to > first));
    assert_eq!(round.step(&mut l.c, &l.log, &mut l.d, &gone, &mut m.memory()).unwrap(), Step::More);
    assert!(!round.wrote() && !round.writing());
    while round.step(&mut l.c, &l.log, &mut l.d, &gone, &mut m.memory()).unwrap() == Step::More {}
    assert!(!l.c.rows().is_empty());
}

#[test]
fn a_page_of_others_under_the_older_key() {
    // the log has nobody who goes, and still its pages have to be written anew before the key goes
    let mut l = weeks(9);
    let gone = Goes([(1, 9)].into());
    let before = l.kept.clone();
    assert!(in_old_logs(&mut l.d, &gone, RING) == 0);
    assert_eq!(go(&mut l, &[1], &gone), Step::Log);
    // also when the newest page and the head have the newer key
    l.events(3, &gone);
    l.save().unwrap();
    let before = BTreeMap::from_iter(before.into_iter().chain(l.kept.clone()));
    assert_eq!(l.round(&[1], &gone).unwrap().1, 1);
    check(&mut l, &gone, &before);
}

#[test]
fn a_name_or_a_count_alone() {
    let gone = Goes([(1, 3)].into());
    // a round is under way and the log is clean
    let clean = || {
        let mut l = weeks(9);
        assert_eq!(go(&mut l, &[1], &gone), Step::Log);
        l.events(3, &gone);
        l.save().unwrap();
        l.seal(&gone).unwrap();
        while l.log.clear(&mut l.d, 99).unwrap() > 0 {}
        l
    };
    assert_eq!(go(&mut clean(), &[1], &gone), Step::Done);
    // the name of a place that only the device had; and one that others have, brought by it
    for number in [301, 5] {
        let mut l = clean();
        assert!(l.i.name(&writer(1), &Named { number, what: What::Name, by: 3, shared: false, bytes: b"x.example" }, 1));
        l.save().unwrap();
        assert_eq!(go(&mut l, &[1], &gone), Step::Log, "{number}");
    }
    // how many events of it were too many. A save writes that before its events, so here by hand
    let mut l = clean();
    let number = l.log.pages().end - 1;
    let (slot, name) = ((false, 1 + number % RING, 0), Name::Log(1 + number % RING));
    let mut page = l.d.under.now[&slot];
    assert!(l.d.keys.open(&name, &mut page).unwrap());
    page[DATA..].fill(0);
    let many = Entry::Many(Many { tenant: 1, device: 3, kind: Kind::Flow, count: 5, from: 1, to: 2 });
    // as the log writes it: 4 and the kind, tenant, from, how many, device, to
    page[32..32 + ENTRY].fill(0);
    for (at, v) in [(0, 4 | (Kind::Flow as u64) << 8 | 1 << 32), (8, 1), (16, 5), (24, 3), (32, 2)] {
        page[32 + at..40 + at].copy_from_slice(&u64::to_le_bytes(v));
    }
    l.d.keys.seal(&name, &mut page).unwrap();
    l.d.under.now.insert(slot, page);
    let mut b = [0; PAGE];
    assert_eq!(l.log.read(&mut l.d, number, &mut b).unwrap().next().map(|e| e.1), Some(many));
    assert_eq!(go(&mut l, &[1], &gone), Step::Log);
}

#[test]
fn a_page_is_turned_once() {
    let mut l = weeks(2);
    let pages = l.log.pages();
    assert!(l.log.turn() && l.log.turn());
    assert_eq!(l.log.pages(), pages);
    l.events(1, &Goes::default());
    l.save().unwrap();
    assert_eq!(l.log.pages(), pages.start..pages.end + 1);
    // not while a clearing is half done
    l.seal(&Goes::default()).unwrap();
    l.power().cut.set(Some((1, false)));
    assert!(l.log.clear(&mut l.d, 9).is_err());
    l.power().cut.set(None);
    assert!(!l.log.turn());
    l.log.clear(&mut l.d, 9).unwrap();
    assert!(l.log.turn());
}

#[test]
fn the_list_when_it_is_empty() {
    // the head may or may not have reached the disk: open it again first
    let mut l = Life::new(1);
    l.power().cut.set(Some((0, false)));
    assert!(matches!(l.c.renew(&mut l.d), Err(CatalogueError::Shelf(_))));
    l.power().cut.set(None);
    assert!(matches!(l.c.renew(&mut l.d), Err(CatalogueError::Reopen)));
    C::open(&mut l.d, 900, None).unwrap().renew(&mut l.d).unwrap();
    assert!(C::open(&mut l.d, 900, None).unwrap().rows().is_empty());
}
