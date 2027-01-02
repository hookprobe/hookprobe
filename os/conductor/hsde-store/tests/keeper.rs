// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The keeper through more than a year of made-up time: with starts, days switched off, a clock that is not known at first, devices that are erased, too little
//! room, and the power cut at every single write. What must be true is counted beside the store, by code that shares nothing with it.
mod world;
use hsde_store::catalogue::*;
use hsde_store::chapter::*;
use hsde_store::intake::*;
use hsde_store::keeper::*;
use hsde_store::log::*;
use hsde_store::named::{self, Join, Named, What};
use hsde_store::round::*;
use hsde_store::seal::*;
use std::collections::{BTreeMap, BTreeSet};
use world::*;

const RING: u64 = 60;
type Cat = Catalogue<400>;
const TENANTS_HERE: [u16; 2] = [1, 2];
const SOURCES_HERE: [(u8, u16); 2] = [(1, 1), (2, 2)];
/// 1970 plus some years.
const EPOCH: u64 = 1_700_000_000_000;

/// The table of numbers in memory, and the note on the disk.
#[derive(Clone, Default)]
struct Folk {
    /// (tenant, number): who brought it, whether others used it, kept.
    rows: BTreeMap<(u16, u32), (u32, bool, bool)>,
    texts: BTreeMap<u32, String>,
    /// When a place was used last. After four days without, its name is saved again (`placenum::AGAIN`): the chapter that has it may go.
    last: BTreeMap<(u16, u32), u64>,
    /// Lasting: who asked and when; who goes in this round; its beginning.
    asked: BTreeMap<(u16, u32), u64>,
    goes: BTreeMap<(u16, u32), u64>,
    began: Option<u64>,
    open: bool,
    power: Power,
    forgets: usize,
    /// Who was done, with the time.
    done: Vec<Goes>,
}
impl Gone for Folk {
    fn device(&self, tenant: u16, device: u32) -> bool {
        self.goes.contains_key(&(tenant, device))
    }
    fn place(&self, tenant: u16, number: u32) -> bool {
        !self.rows.contains_key(&(tenant, number))
    }
    fn any(&self, tenant: u16) -> bool {
        self.goes.keys().any(|k| k.0 == tenant)
    }
}
impl People for Folk {
    type Error = ();
    fn named(&self, tenant: u16, number: u32) -> Option<Named<'_>> {
        let (by, shared, _) = *self.rows.get(&(tenant, number))?;
        Some(Named { number, what: What::Name, by, shared, bytes: self.texts[&number].as_bytes() })
    }
    fn asked(&self) -> Asked {
        Asked { since: self.asked.values().chain(self.goes.values()).min().copied(), began: self.began, open: self.open }
    }
    fn begin(&mut self, now: Option<u64>) -> Result<(), ()> {
        assert!(!self.open && self.goes.is_empty());
        let (does, says) = self.power.now();
        if does {
            (self.goes, self.began, self.open) = (std::mem::take(&mut self.asked), now, true);
        }
        says.then_some(()).ok_or(())
    }
    fn keep(&mut self, tenant: u16, number: u32) {
        if let Some(r) = self.rows.get_mut(&(tenant, number)) {
            r.2 = true;
        }
    }
    // as `Places::erase`
    fn forget(&mut self) {
        let goes = self.goes.clone();
        self.forgets += 1;
        self.rows.retain(|(t, _), (by, shared, kept)| {
            let go = goes.contains_key(&(*t, *by));
            let stays = std::mem::take(kept) || !(go || *shared);
            if go {
                (*by, *shared) = (NOBODY, true);
            }
            stays
        });
    }
    fn done(&mut self) -> Result<(), ()> {
        // a second time after it failed
        if !self.open {
            return Ok(());
        }
        let (does, says) = self.power.now();
        if does {
            self.done.push(Goes(self.goes.keys().copied().collect()));
            (self.goes, self.open) = (BTreeMap::new(), false);
        }
        says.then_some(()).ok_or(())
    }
}

struct Memories {
    round: Room,
    came: Vec<u32>,
    numbers: Vec<u32>,
}
impl Memories {
    fn new(events: usize) -> Memories {
        let mut round = Room::new();
        round.events.truncate(events);
        Memories { round, came: vec![0; events], numbers: vec![0; 3 * events] }
    }
    fn work(&mut self) -> Work<'_> {
        Work { round: self.round.memory(), came: &mut self.came, numbers: &mut self.numbers }
    }
}

/// The places that an event uses.
fn uses(e: &Event) -> [u32; 2] {
    match e.kind {
        Kind::Flow => [e.body[0], 0],
        Kind::Name => [e.body[0], e.body[1]],
        _ => [0; 2],
    }
}
type Failure = Trouble<(), (), ()>;
struct Home {
    d: On,
    log: Log,
    c: Box<Cat>,
    i: Box<Intake<64>>,
    folk: Folk,
    keeper: Keeper<'static>,
    m: Memories,
    r: Rng,
    room: u64,
    seq: u64,
    /// The true time, when the machine started, and whether it knows the time.
    now: u64,
    started: u64,
    /// A second source says what time it is as soon as the keeper doubts the first.
    second: bool,
    clock: bool,
    /// The clock says so much more, or less.
    wrong: i64,
    /// What is in the store: (tenant, number of the source) to device and when it came. And what waits.
    kept: BTreeMap<(u16, u64), (u32, u64)>,
    waits: Vec<(u16, u64, u32, u64)>,
    /// Chapters that went for want of room; the latest time of an event that was let go.
    went: usize,
    longest: u64,
    starts: usize,
    /// The table has to forget first: how often it had by then.
    blind: Option<usize>,
    failed: bool,
    /// When a round wrote a chapter anew.
    wrote: Option<u64>,
    stats: [usize; 6],
}
impl Home {
    fn new(seed: u64, room: u64, events: usize) -> Home {
        Home::with(seed, room, events, Some(EPOCH))
    }
    /// `known`: the time when the disk was new, if somebody knew it.
    fn with(seed: u64, room: u64, events: usize, known: Option<u64>) -> Home {
        let power = Power::default();
        let mut d = Sealed { under: Disk { power: power.clone(), short: true, ..Disk::default() }, keys: Ring { power: power.clone(), ..Ring::default() } };
        let mut log = Log::open(&mut d, RING).unwrap();
        let c = Box::new(Cat::open(&mut d, room, known).unwrap());
        let keeper = Keeper::new(&TENANTS_HERE, &SOURCES_HERE, &mut log, &c, 0).unwrap();
        Home { d, log, c, i: Box::new(Intake::new()), folk: Folk { power, ..Folk::default() }, keeper, m: Memories::new(events), r: Rng(seed), room, seq: 0, now: EPOCH, started: EPOCH, second: false, clock: true, wrong: 0, kept: BTreeMap::new(), waits: vec![], went: 0, longest: 0, starts: 0, blind: None, failed: false, wrote: None, stats: [0; 6] }
    }
    fn power(&self) -> Power {
        self.folk.power.clone()
    }
    fn up(&self) -> u64 {
        self.now - self.started
    }
    /// The power went, and comes back after a while. The table is filled again from what the store has.
    fn start(&mut self, off: u64, clock: bool) {
        self.power().cut.set(None);
        self.starts += 1;
        self.now += off;
        (self.started, self.clock, self.wrote) = (self.now, clock, None);
        self.d.under.now = self.d.under.lasts.clone();
        self.open();
        // when each came: the store does not know it where the clock was not known
        let mut came: BTreeMap<_, _> = self.kept.iter().map(|(k, v)| (*k, v.1)).collect();
        came.extend(self.waits.drain(..).map(|w| ((w.0, w.1), w.3)));
        *self.i = Intake::new();
        let (events, names) = self.all();
        // whoever goes in a round that was cut off brought nothing: a name that is saved now lies under the newer key already
        let goes = self.folk.goes.clone();
        let brought = |t: u16, by: u32, shared| if goes.contains_key(&(t, by)) { (NOBODY, true, false) } else { (by, shared, false) };
        self.folk.rows = names.iter().map(|(k, (by, shared))| (*k, brought(k.0, *by, *shared))).collect();
        let mut kept = BTreeMap::new();
        self.folk.last.clear();
        for (k, (device, places, _)) in events {
            for place in places {
                if let Some(r) = self.folk.rows.get_mut(&(k.0, place)) {
                    r.1 |= r.0 != device;
                }
                let last = self.folk.last.entry((k.0, place)).or_default();
                *last = came[&k].max(*last);
            }
            kept.insert(k, (device, came[&k]));
        }
        self.kept = kept;
    }
    /// Open everything again, after a start or because the keeper asked for it.
    fn open(&mut self) {
        self.log = Log::open(&mut self.d, RING).unwrap();
        self.c = Box::new(Cat::open(&mut self.d, self.room, None).unwrap());
        let up = self.up();
        self.keeper = Keeper::new(&TENANTS_HERE, &SOURCES_HERE, &mut self.log, &self.c, up).unwrap();
        // some newer key may be there
        self.blind = self.folk.open.then_some(self.folk.forgets);
    }
    /// Only the catalogue, as [`Trouble::open`] asks for.
    fn open_chapters(&mut self) {
        self.c = Box::new(Cat::open(&mut self.d, self.room, None).unwrap());
        let up = self.up();
        self.keeper = Keeper::new(&TENANTS_HERE, &SOURCES_HERE, &mut self.log, &self.c, up).unwrap();
        self.blind = self.folk.open.then_some(self.folk.forgets);
    }
    fn event(&mut self, urgent: bool) {
        let tenant = 1 + self.r.below(4) as u16 / 3;
        let device = if self.r.below(2) == 0 { 3 } else { 1 + self.r.below(9) as u32 };
        let place = if self.r.below(3) == 0 { 1 + self.r.below(30) as u32 } else { device * 100 + self.r.below(8) as u32 };
        // a name stands for an address, which is a place too
        let second = if self.r.below(3) == 0 { 40 + self.r.below(20) as u32 } else { 0 };
        self.two(urgent, tenant, device, [place, second]);
    }
    fn one(&mut self, urgent: bool, tenant: u16, device: u32, place: u32) {
        self.two(urgent, tenant, device, [place, 0]);
    }
    /// The second place makes it a name.
    fn two(&mut self, urgent: bool, tenant: u16, device: u32, places: [u32; 2]) {
        self.seq += 1;
        // nothing of somebody who asked
        if self.folk.asked.contains_key(&(tenant, device)) || self.folk.device(tenant, device) || self.folk.done.iter().any(|g| g.device(tenant, device)) {
            return;
        }
        let up = self.up();
        let kind = if urgent { Kind::Detection } else { if places[1] > 0 { Kind::Name } else { [Kind::Flow, Kind::Flow, Kind::Name][self.r.below(3) as usize] } };
        let w = Writer::new(tenant as u8, tenant, true, &Kind::ALL);
        let mut body = [0; BODY];
        body[..2].copy_from_slice(&places);
        for place in places.into_iter().filter(|p| *p != 0 && !urgent) {
            let row = self.folk.rows.get(&(tenant, place)).copied();
            let shared = row.is_some_and(|r| r.1 || r.0 != device);
            let row_now = (row.map_or(device, |r| r.0), shared, row.is_some_and(|r| r.2));
            let again = self.folk.last.insert((tenant, place), self.now).is_none_or(|l| self.now - l > 4 * 86_400_000);
            if again || row.map(|r| (r.0, r.1)) != Some((row_now.0, row_now.1)) {
                let text = text(place);
                if !self.i.name(&w, &Named { number: place, what: What::Name, by: row_now.0, shared, bytes: text.as_bytes() }, up) {
                    self.folk.last.remove(&(tenant, place));
                    return;
                }
                self.folk.texts.insert(place, text);
                self.folk.rows.insert((tenant, place), row_now);
            }
        }
        let clock = if self.clock { (Clock::Network, self.now) } else { (Clock::Unknown, 0) };
        let e = Event { kind, schema: 1, clock: clock.0, start: self.log.opened(), seq: self.seq, occurred: clock.1, device, body };
        if self.i.take(&w, &e.write(), up) == Taken::Kept {
            self.waits.push((tenant, self.seq, device, self.now));
        }
    }
    fn step(&mut self) -> Result<Did, Failure> {
        let (up, wall) = (self.up(), self.clock.then(|| self.now.checked_add_signed(self.wrong).unwrap()));
        if self.second && self.keeper.doubts() {
            self.keeper.confirm(up, self.now);
        }
        let due = self.i.due(up);
        let sealed = self.c.sealed();
        let (things, forgets) = (self.c.rows().iter().map(|r| r.thing).collect::<Vec<_>>(), self.folk.forgets);
        let mut p = Parts { intake: &mut *self.i, log: &mut self.log, chapters: &mut *self.c, place: &mut self.d, people: &mut self.folk };
        let did = self.keeper.step(up, wall, &mut p, &mut self.m.work())?;
        assert!(self.blind != Some(self.folk.forgets) || self.c.sealed() == sealed, "nothing is sealed before the table has forgotten");
        // or the clearing that failed just now
        if due && !matches!(did, Did::Saved(_)) {
            // or the ring is full of pages that are in no chapter
            let full = self.log.pages().end - sealed >= RING - 1;
            assert!(did == Did::Worked && (full || std::mem::take(&mut self.failed)) || full && matches!(did, Did::Sealed { .. }), "a save comes before all else: {did:?}");
        }
        if did == Did::Worked && things.iter().zip(self.c.rows()).any(|(t, r)| *t != r.thing) {
            assert!(self.wrote.is_none_or(|w| up - w >= PAUSE), "two chapters without a pause");
            self.wrote = Some(up);
        }
        // the store, while the power stays: looking at it is no work of the keeper's
        if self.folk.forgets > forgets {
            let (events, _) = self.all();
            let waits = self.i.all().map(|e| ((e.writer.tenant, e.event.seq), (e.event.device, uses(&e.event), 0)));
            for ((t, _), (device, places, _)) in events.into_iter().chain(waits.collect::<Vec<_>>()) {
                for place in places {
                assert!(place == 0 || self.folk.device(t, device) || self.folk.rows.contains_key(&(t, place)), "the table forgot place {place} of device {device}, who stays");
                }
            }
        }
        match did {
            Did::Saved(_) => self.kept.extend(self.waits.drain(..).map(|(t, s, d, at)| ((t, s), (d, at)))),
            Did::Sealed { went, pages } => {
                assert!(pages > 0 && self.c.sealed() == sealed + pages);
                self.went += went;
                self.stats[0] += 1;
                // all that is left came later than the catalogue says
                let (at, mut b) = (self.c.at().unwrap_or(0), [0; PAGE]);
                for page in self.c.sealed()..self.log.pages().end {
                    for (_, e) in self.log.read(&mut self.d, page, &mut b).unwrap() {
                        assert!(!matches!(e, Entry::Event(s) if self.kept.get(&(s.tenant, s.event.seq)).is_some_and(|k| k.1 < at)), "older than the catalogue says");
                    }
                }
            }
            Did::Aged(n) => {
                assert!(n > 0);
                self.stats[1] += 1;
            }
            Did::Round => {
                if let Some(goes) = self.folk.done.last().cloned() {
                    self.kept.retain(|k, d| !goes.device(k.0, d.0));
                }
                self.stats[2] += 1;
            }
            _ => {}
        }
        Ok(did)
    }
    /// Until there is nothing more to do now.
    fn work(&mut self) -> Result<usize, Failure> {
        for n in 0..100_000 {
            if matches!(self.step()?, Did::Nothing | Did::Waits) {
                return Ok(n);
            }
        }
        panic!("it never ends");
    }
    /// All events with device, place and the time they have, and all names with who brought them. Each event's place has its name in the same chapter.
    fn all(&mut self) -> (BTreeMap<(u16, u64), (u32, [u32; 2], u64)>, BTreeMap<(u16, u32), (u32, bool)>) {
        let (mut events, mut names) = (BTreeMap::new(), BTreeMap::new());
        let (mut beside, mut told) = (BTreeSet::new(), BTreeSet::new());
        for row in self.c.rows().to_vec() {
            let bytes = self.c.read(&mut self.d, &row, &mut vec![0; row.len as usize]).unwrap().to_vec();
            let b = Body::open(&bytes).unwrap();
            let inside = inside(&b);
            for e in &inside {
                let e = e.saved.event;
                assert_eq!(events.insert((row.tenant, e.seq), (e.device, uses(&e), e.occurred)), None, "twice");
                assert!(e.clock == Clock::Unknown || row.since.is_none_or(|s| s <= e.occurred), "older than its chapter says");
            }
            for s in b.segments() {
                let mut m = Box::new([[0; hsde_store::pack::BLOCK]; hsde_store::segment::COLUMNS]);
                let s = s.unwrap();
                let numbers: Vec<u64> = (0..s.blocks()).flat_map(|i| s.read(i, &mut m).unwrap().map(|e| e.number).collect::<Vec<_>>()).collect();
                assert!(numbers.is_sorted_by(|a, b| a < b), "in the order of the log");
            }
            let apart: u64 = b.notes().map(|n| if let Note::Apart(m, _) = n.unwrap() { m.count } else { 0 }).sum();
            if row.loud {
                // of somebody who stays
                let left = inside.iter().any(|e| !self.folk.device(row.tenant, e.saved.event.device) && !self.folk.asked.contains_key(&(row.tenant, e.saved.event.device)));
                beside.extend(left.then_some((row.to, row.tenant)));
            } else {
                told.extend((apart > 0).then_some((row.to, row.tenant)));
            }
            let has: BTreeSet<u32> = b.places().map(|p| p.unwrap().number).collect();
            for e in &inside {
                let named = named::places(&e.saved).into_iter().all(|n| n == 0 || has.contains(&n));
                assert!(named, "each event's place has its name beside it: {:?}, row {:?}, goes {:?}, {row:?}", e.saved, self.folk.rows.get(&(row.tenant, e.saved.event.body[0])), self.folk.goes);
            }
            for p in b.places() {
                let p = p.unwrap();
                assert_eq!(p.bytes, text(p.number).as_bytes());
                let n = names.entry((row.tenant, p.number)).or_insert((p.by, p.shared));
                *n = (if p.by == NOBODY { NOBODY } else { n.0 }, n.1 || p.shared);
            }
        }
        // what lies apart is told in the chapter beside it
        assert!(beside.is_subset(&told));
        let (mut b, mut join) = ([0; PAGE], Join::default());
        for page in self.log.pages().filter(|p| *p >= self.c.sealed()) {
            for (_, e) in self.log.read(&mut self.d, page, &mut b).unwrap() {
                match e {
                    Entry::Event(s) => assert_eq!(events.insert((s.tenant, s.event.seq), (s.event.device, uses(&s.event), s.event.occurred)), None),
                    Entry::Named(p) => {
                        if let Some((t, n)) = join.add(&p) {
                            let was = names.entry((t, n.number)).or_insert((n.by, n.shared));
                            was.1 |= n.shared;
                        }
                    }
                    _ => {}
                }
            }
        }
        let texts = names.keys().map(|k| (k.1, text(k.1))).collect::<Vec<_>>();
        self.folk.texts.extend(texts);
        (events, names)
    }
    /// The store has exactly what it should.
    fn check(&mut self) {
        let (events, _) = self.all();
        let day = 86_400_000;
        for (k, (device, _, _)) in &events {
            let (d, at) = self.kept.get(k).expect("an event that nobody saved, or that was erased");
            assert_eq!(d, device);
            assert!(!self.clock || self.now - at <= 365 * day, "older than a year: {} days", (self.now - at) / day);
        }
        let now = self.now;
        // what is missing went for its age, or for want of room
        let mut gone = vec![];
        let folk = &self.folk;
        // a round that is under way has taken some of theirs out already
        self.kept.retain(|k, (d, at)| events.contains_key(k) || folk.device(k.0, *d) || { gone.push(now - *at); false });
        if self.went == 0 {
            assert!(gone.iter().all(|age| *age >= 340 * day), "it went too soon: {:?} days", gone.iter().min().map(|a| a / day));
        }
        self.stats[3] += gone.len();
        // no event waits in the log for as long as the table may forget
        let (mut b, clock) = ([0; PAGE], self.clock);
        for page in self.log.pages().filter(|p| *p >= self.c.sealed()) {
            for (_, e) in self.log.read(&mut self.d, page, &mut b).unwrap() {
                if let Entry::Event(s) = e {
                    let (_, at) = self.kept[&(s.tenant, s.event.seq)];
                    self.longest = self.longest.max(if clock { self.now - at } else { 0 });
                }
            }
        }
    }
}

/// `days` of a home: about `rate` events an hour. Its machine starts again now and then, and may be off for days.
fn live(seed: u64, days: u64, rate: u64, room: u64, events: usize) -> Home {
    let mut h = Home::new(seed, room, events);
    let day = 86_400_000;
    let end = EPOCH + days * day;
    let (mut n, mut asks, mut waited, mut offs) = (0_u64, 0, 0, 0);
    while h.now < end {
        n += 1;
        for _ in 0..h.r.below(2 * rate + 1) {
            h.now += h.r.below(200_000);
            h.event(false);
            h.work().unwrap();
        }
        if h.r.below(20) == 0 {
            let before = h.waits.len();
            h.event(true);
            let waiting = h.waits.len() - before;
            h.now += 1_001;
            assert!(waiting == 0 || matches!(h.step().unwrap(), Did::Saved(_)));
        }
        h.now += h.r.below(3_600_000);
        h.work().unwrap();
        if h.r.below(500) == 0 && h.folk.done.len() + h.folk.asked.len() + h.folk.goes.len() < 12 {
            let who = (1 + h.r.below(2) as u16, 1 + h.r.below(9) as u32);
            if !h.folk.done.iter().any(|g| g.0.contains(&who)) && !h.folk.goes.contains_key(&who) {
                h.folk.asked.entry(who).or_insert(h.now);
                asks += 1;
            }
        }
        if let Some(since) = h.folk.asked().since {
            waited = waited.max(h.now - since);
            assert!(offs > 0 || !h.folk.asked().late(h.now));
        }
        if h.r.below(300) == 0 {
            let off = [1_000, 60_000, 5 * 3_600_000, 3 * day][h.r.below(4) as usize];
            let known = h.r.below(3) > 0;
            h.start(off, known);
            offs += usize::from(off > day);
        }
        // the clock is found out later
        h.clock |= h.r.below(10) == 0;
        if n % 307 == 0 {
            h.check();
        }
    }
    h.clock = true;
    h.work().unwrap();
    h.check();
    println!("{seed}: {} starts, {asks} asked, waited {:.1} days; chapters {}, aged {}, rounds {}, {} events went by age, {} chapters for room; {} rows; longest in the log {:.1} days", h.starts, waited as f64 / day as f64, h.stats[0], h.stats[1], h.stats[2], h.stats[3], h.went, h.c.rows().len(), h.longest as f64 / day as f64);
    assert!(h.stats[2] > 0 && asks > 2);
    assert!(waited < 21 * day, "{}", waited / day);
    // three days off and a clock that is not known at once are in it
    assert!(h.longest < 12 * day, "{}", h.longest / day);
    h
}

#[test]
fn more_than_a_year() {
    std::thread::scope(|s| {
        for (seed, rate, room, events) in [(1, 3, 90_000, 9_000), (2, 1, 90_000, 9_000), (3, 6, 90_000, 700), (4, 4, 60, 9_000)] {
            s.spawn(move || {
                let h = live(seed, 420, rate, room, events);
                assert_eq!(h.went > 0, room == 60);
                assert!(room == 60 || (h.stats[1] > 3 && h.stats[3] > 50));
            });
        }
    });
}

/// Some weeks, and then most of a year later: old chapters that will go by age, new ones, and two devices that were asked for.
fn before() -> Home {
    let mut h = Home::new(5, 90_000, 9_000);
    (h.d.under.short, h.second) = (false, true);
    for part in 0..2 {
        for _ in 0..90 {
            h.now += 5 * 3_600_000;
            (0..5).for_each(|_| h.event(false));
            h.work().unwrap();
        }
        if part == 0 {
            h.start(335 * 86_400_000, true);
        }
    }
    // a device that brings more than its share, so counts and companions tell of it; and a place that it brings at the very end
    for _ in 0..8 {
        h.now += 61_000;
        (0..45).for_each(|n| h.one(false, 1, 3, 300 + n % 8));
        h.work().unwrap();
    }
    h.one(false, 1, 3, 308);
    h.now += 61_000;
    h.work().unwrap();
    h.folk.asked.extend([((1, 3), h.now), ((2, 2), h.now)]);
    h
}
/// The same home from here on, on a disk and with a power of its own. The machine starts again.
fn copy(h: &Home) -> Home {
    let mut n = Home::new(77, h.room, 9_000);
    let power = n.power();
    n.d.under = Disk { now: h.d.under.now.clone(), lasts: h.d.under.lasts.clone(), ever: h.d.under.ever.clone(), short: false, power: power.clone() };
    n.d.keys = Ring { has: h.d.keys.has.clone(), next: h.d.keys.next, nonce: h.d.keys.nonce, power: power.clone() };
    n.folk = Folk { power, ..h.folk.clone() };
    (n.kept, n.seq, n.now, n.second) = (h.kept.clone(), h.seq, h.now, h.second);
    n.start(1_000, true);
    n
}
/// Three weeks more.
fn after(h: &mut Home, mut failed: impl FnMut(&mut Home, Failure)) {
    for _ in 0..70 {
        h.now += 7 * 3_600_000;
        (0..4).for_each(|_| h.event(false));
        for _ in 0..4 {
            h.now += 61_000;
            if let Err(e) = h.work() {
                failed(h, e);
            }
        }
    }
}
fn at_the_end(h: &mut Home) {
    h.power().cut.set(None);
    for _ in 0..40 {
        h.now += 61_000;
        h.event(false);
        h.work().unwrap();
    }
    h.check();
    assert_eq!(h.folk.done.iter().flat_map(|g| g.0.iter().copied()).collect::<BTreeSet<_>>(), [(1, 3), (2, 2)].into());
    assert!(!h.folk.open && h.folk.asked.is_empty());
    assert!([Of::Machine, Of::Tenant(1), Of::Tenant(2)].into_iter().all(|o| !h.d.keys.two(o).unwrap()));
    let gone = h.folk.done[0].clone();
    assert!(h.kept.iter().all(|(k, d)| !gone.device(k.0, d.0)));
    let ((theirs, others), logs) = (on_the_disk(&mut h.d, &gone), in_old_logs(&mut h.d, &gone, RING));
    assert_eq!((theirs, logs), (0, 0), "no key opens anything about them");
    assert!(others > 0);
}

/// The power goes at every write, commit, change of a key and of the note; or only that one fails and the machine goes on.
#[test]
fn cut_off_anywhere() {
    let whole = {
        let mut h = copy(&before());
        let (from, was) = (h.power().done.get(), h.stats);
        after(&mut h, |_, e| panic!("{e:?}"));
        let n = h.power().done.get() - from;
        assert!(h.stats[0] > was[0] + 2 && h.stats[1] > was[1] && h.stats[2] == 1, "{:?}", h.stats);
        at_the_end(&mut h);
        n
    };
    println!("{whole} places");
    let next = std::sync::atomic::AtomicUsize::new(0);
    let (starts, opened) = (std::sync::atomic::AtomicUsize::new(0), std::sync::atomic::AtomicUsize::new(0));
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                let first = before();
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= 4 * whole {
                        return;
                    }
                    let (at, last, power) = (i / 4, i % 2 == 0, i / 2 % 2 == 0);
                    let mut h = copy(&first);
                    let mut r = Rng(i as u64);
                    h.power().cut.set(Some((at, last)));
                    let mut cuts = 0;
                    after(&mut h, |h, e| {
                        cuts += 1;
                        h.failed = true;
                        h.power().cut.set(None);
                        if power {
                            // after eight days off there is something to seal at once
                            h.start([1_000, 8 * 86_400_000][r.below(2) as usize], true);
                            starts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if cuts < 3 {
                                h.power().cut.set(Some((r.below(60) as usize, r.below(2) == 0)));
                            }
                        } else if e.open() {
                            h.open_chapters();
                            opened.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        if !power {
                            // the same moment again, and the disk takes everything now: what failed is done, nobody has to wait for the next save
                            h.work().unwrap_or_else(|e| panic!("place {at}, last {last}: still {e:?}"));
                        }
                    });
                    assert!(cuts > 0);
                    at_the_end(&mut h);
                }
            });
        }
    });
    println!("{whole} places to cut, each in four ways; {starts:?} starts, {opened:?} times only the catalogue was opened again");
}

#[test]
fn what_is_refused() {
    let mut h = Home::new(1, 900, 9_000);
    let c = Cat::open(&mut h.d, 900, None).unwrap();
    let mut new = |tenants: &'static [u16], sources: &'static [(u8, u16)]| Keeper::new(tenants, sources, &mut h.log, &c, 0).is_some();
    assert!(new(&[1, 2], &[(0, 1), (1, 1), (2, 2)]) && new(&[1], &[]) && new(&[1, 2, 3, 4, 5, 6, 7, 8], &[]));
    assert!(!new(&[], &[]) && !new(&[1, 1], &[]) && !new(&[1, 2, 3, 4, 5, 6, 7, 8, 9], &[]));
    assert!(!new(&[1], &[(0, 2)]) && !new(&[1, 2], &[(0, 1), (0, 2)]));
    // an event, a count, a name or a loss of somebody that the keeper does not know: it is not sealed, and it is not left out unseen
    let day = 86_400_000;
    for (case, source, tenant) in [(0, 1, 3), (1, 1, 3), (2, 5, 1), (3, 1, 3)] {
        let mut h = Home::new(1, 900, 9_000);
        h.seq = 100;
        let w = Writer::new(source, tenant, true, &[Kind::Flow]);
        let e = |kind, seq| Event { kind, schema: 1, clock: Clock::Network, start: 1, seq, occurred: EPOCH, device: 4, body: [0; BODY] }.write();
        match case {
            0 => assert_eq!(h.i.take(&w, &e(Kind::Flow, 1), 0), Taken::Kept),
            1 => (0..40).for_each(|n| { h.i.take(&w, &e(Kind::Flow, 1 + n), 0); }),
            2 => assert!(matches!(h.i.take(&w, &e(Kind::Name, 1), 0), Taken::Lost(_))),
            _ => assert!(h.i.name(&w, &Named { number: 7, what: What::V4, by: 4, shared: false, bytes: &[1, 2, 3, 4] }, 0)),
        }
        h.now += day;
        h.work().unwrap();
        h.now += 7 * day;
        h.event(false);
        h.work().unwrap();
        h.now += day;
        h.event(false);
        let got = h.work();
        let want = if case == 2 { None } else { Some(tenant) };
        assert!(matches!(got, Err(Trouble::Stranger { tenant, source: s }) if tenant == want && (case != 2 || s == source)), "{case}: {got:?}");
        assert_eq!(h.c.sealed(), 0);
        // and saves go on
        h.now += day;
        h.event(true);
        let did = h.step();
        assert!(matches!(did, Ok(Did::Saved(_))), "{case} {did:?} {}", h.waits.len());
    }
}

#[test]
fn too_little_memory() {
    // each part of the memory is too small for more than a few pages: the chapters are smaller, and nothing else changes
    let small: [&dyn Fn(&mut Memories); 6] = [
        &|m| m.round.bytes[1].truncate(9_000),
        &|m| m.round.bytes[2].truncate(6_000),
        &|m| m.round.sort.truncate(90),
        &|m| m.round.notes.truncate(3),
        &|m| m.came.truncate(40),
        &|m| m.numbers.truncate(150),
    ];
    for (i, s) in small.iter().enumerate() {
        let run = |s: &dyn Fn(&mut Memories)| {
            let mut h = Home::new(3, 90_000, 9_000);
            s(&mut h.m);
            for _ in 0..60 {
                h.now += 12 * 3_600_000;
                (0..30).for_each(|_| h.event(false));
                h.work().unwrap();
            }
            h.check();
            h.c.rows().len()
        };
        let (few, many) = (run(&|_| {}), run(s));
        assert!(many > few || i == 3, "{i}: {few} {many}");
    }
    // not even one page
    let mut h = Home::new(3, 90_000, 9_000);
    h.m.round.bytes[1].truncate(300);
    let mut failed = 0;
    for _ in 0..60 {
        h.now += 12 * 3_600_000;
        (0..30).for_each(|_| h.event(false));
        failed += usize::from(h.work() == Err(Trouble::Room));
    }
    assert!(failed > 20 && h.c.sealed() == 0);
    // the ring is full, and nothing that is in no chapter was written over
    assert_eq!(h.log.pages().start, 0);
    // with enough memory it goes on
    h.m = Memories::new(9_000);
    for _ in 0..3 {
        h.now += 61_000;
        h.event(false);
        h.work().unwrap();
    }
    assert!(h.c.sealed() > 40 && h.c.rows().len() < 30, "{}", h.c.rows().len());
    h.check();
}

/// Nobody ever knows the time: it is sealed by the time since the start, nothing goes for its age, and a round begins when somebody asks.
#[test]
fn without_a_clock() {
    let mut h = Home::new(9, 90_000, 9_000);
    h.c = Box::new(Cat::open(&mut h.d, 90_000, None).unwrap());
    h.clock = false;
    for i in 0..500 {
        h.now += 24 * 3_600_000;
        (0..4).for_each(|_| h.event(false));
        h.work().unwrap();
        if i == 200 || i == 203 {
            h.folk.asked.insert((1, 1 + (i % 7) as u32), h.now);
        }
    }
    h.check();
    assert_eq!((h.stats[1], h.stats[2]), (0, 2));
    assert!((60..80).contains(&h.stats[0]), "{}", h.stats[0]);
    // as it was when the catalogue was new
    assert_eq!(h.c.at(), Some(EPOCH));
    h.clock = true;
    // more than a year after the last time that anybody knew: somebody has to say that it is right
    for _ in 0..40 {
        assert_eq!(h.c.at(), Some(EPOCH));
        h.now += 3_600_000;
        h.work().unwrap();
    }
    assert!(h.keeper.doubts() && h.stats[1] == 0);
    h.keeper.confirm(h.up(), h.now);
    for _ in 0..12 {
        h.now += 61_000;
        h.event(false);
        h.work().unwrap();
    }
    assert!(h.c.at().is_some_and(|at| at + 2 * DAY > h.now), "as soon as the time is known: {:?} {}", h.c.at(), h.now);
    h.now += 7_200_000;
    h.work().unwrap();
    // all that was made without a clock may be older than a year, and nobody can say that it is not
    assert!(h.stats[1] > 0 && h.c.rows().iter().all(|r| r.since.is_some_and(|s| h.now - s < YEAR)));
}

#[test]
fn when_a_round_begins() {
    let day = 86_400_000;
    let begins = |h: &mut Home, days: u64| (0..days).find(|_| {
        h.now += day;
        h.event(false);
        h.work().unwrap();
        h.folk.goes.len() + h.folk.done.len() > 0
    });
    // at once, 14 days after the last one, and at once when that one is said to begin later
    for (began, wait) in [(None, 0), (Some(EPOCH - 14 * day), 0), (Some(EPOCH), 13), (Some(EPOCH - 4 * day), 9), (Some(EPOCH + 90 * day), 0)] {
        let mut h = Home::new(2, 900, 9_000);
        h.folk.began = began;
        h.folk.asked.insert((1, 4), EPOCH);
        assert_eq!(begins(&mut h, 20), Some(wait), "{began:?}");
    }
    let asked = Asked { since: Some(EPOCH), began: None, open: false };
    assert!(!asked.late(EPOCH + 28 * day - 1) && asked.late(EPOCH + 28 * day) && !Asked::default().late(EPOCH));
}

/// Most of a year on one machine, and then the clock goes wrong. What a home would have without that is what it has after it.
#[test]
fn a_clock_that_jumps() {
    const HOUR: u64 = 3_600_000;
    let year = 365 * DAY as i64;
    let mut old = Home::new(8, 90_000, 9_000);
    old.d.under.short = false;
    for _ in 0..330 {
        old.now += DAY;
        (0..3).for_each(|_| old.event(false));
        old.work().unwrap();
    }
    let chapters = |h: &Home| h.c.rows().iter().map(|r| (r.thing, r.since)).collect::<Vec<_>>();
    let hours = |h: &mut Home, n: u64| {
        for _ in 0..n {
            h.now += HOUR;
            h.event(false);
            h.work().unwrap();
        }
    };
    assert!(chapters(&old).len() > 60);
    for wrong in [2 * year, year, 40 * DAY as i64, 2 * HOUR as i64, -2 * HOUR as i64, -40 * DAY as i64, -2 * year] {
        for start in [false, true] {
            let mut h = copy(&old);
            hours(&mut h, 1);
            let (before, at) = (chapters(&h), h.c.at());
            h.wrong = wrong;
            if start {
                h.start(1_000, true);
            }
            // near enough after a start
            let believed = start && wrong.unsigned_abs() == 2 * HOUR;
            hours(&mut h, 19);
            assert_eq!(h.keeper.doubts(), !believed, "{wrong} {start}");
            if !believed {
                assert!(chapters(&h).starts_with(&before), "{wrong} {start}: nothing went, and nothing has the wrong time");
                assert!(h.c.at() == at || h.c.at().is_some_and(|a| a <= h.now && a + 2 * DAY > h.now));
            }
            // it is right again: as if nothing had been
            h.wrong = 0;
            hours(&mut h, 1);
            assert_eq!(h.keeper.doubts(), believed, "{wrong} {start}");
            if believed {
                // the right time is the one that jumps now
                h.keeper.confirm(h.up(), h.now);
            }
            hours(&mut h, 60);
            assert!(!h.keeper.doubts() && chapters(&h).starts_with(&before));
            h.check();
        }
        // it stays, also from the start on, and goes evenly for weeks: that proves nothing
        for start in [false, true] {
            let mut h = copy(&old);
            hours(&mut h, 1);
            let (before, at, n) = (chapters(&h), h.c.at(), h.stats[1]);
            h.wrong = wrong;
            if start {
                h.start(1_000, true);
            }
            if start && wrong.unsigned_abs() == 2 * HOUR {
                continue;
            }
            let sealed = h.c.sealed();
            for hour in 0..500 {
                hours(&mut h, 1);
                assert!(h.keeper.doubts() && h.stats[1] == n && chapters(&h).starts_with(&before));
                // what was there before the start waits for a while, and not for ever
                assert!(!start || (h.c.sealed() > sealed) == (hour >= 19), "{hour}");
            }
            assert!(h.c.sealed() > sealed && if start { h.c.at() == at } else { h.c.at().unwrap() + 8 * DAY > h.now }, "it counts on from the time it knew");
        }
        // now and then without a word, or right for a moment
        let mut h = copy(&old);
        hours(&mut h, 1);
        let n = h.stats[1];
        for pause in [None, Some(0)] {
            h.wrong = wrong;
            hours(&mut h, 15);
            (h.clock, h.wrong) = (pause.is_some(), 0);
            hours(&mut h, 1);
            h.clock = true;
        }
        h.wrong = wrong;
        hours(&mut h, 30);
        assert!(h.keeper.doubts() && h.stats[1] == n);
        // somebody says so
        h.keeper.confirm(h.up(), h.now.checked_add_signed(wrong).unwrap());
        hours(&mut h, 1);
        assert!(!h.keeper.doubts());
        assert_eq!(h.stats[1] > n, wrong >= 40 * DAY as i64, "{wrong}");
    }
    // switched off: a week is nothing special, and after longer somebody has to say so
    let off = FAR - (old.now - old.c.at().unwrap());
    for (off, doubt) in [(off - 2_000, false), (off, true)] {
        let mut h = copy(&old);
        h.now -= 1_000;
        h.start(off, true);
        h.work().unwrap();
        assert_eq!(h.keeper.doubts(), doubt);
        // the owner knows better
        h.keeper.confirm(h.up(), h.now);
        h.work().unwrap();
        h.event(false);
        h.now += 61_000;
        h.work().unwrap();
        assert!(!h.keeper.doubts() && h.c.at().unwrap() + 100_000 > h.now, "what came before is sealed after the next save");
    }
    // a little before the last sealing, and a little more than that
    for (wrong, doubt) in [(HOUR, false), (HOUR + 1, true)] {
        let mut h = copy(&old);
        h.now = old.c.at().unwrap();
        (h.started, h.wrong) = (h.now, -(wrong as i64));
        h.step().unwrap();
        assert_eq!(h.keeper.doubts(), doubt);
    }
    // much comes while nobody knows the time: it is sealed before the ring is full
    let mut h = copy(&old);
    h.start(30 * DAY, true);
    let sealed = h.c.sealed();
    while h.up() < 19 * HOUR {
        h.now += 61_000;
        (0..30).for_each(|_| h.event(false));
        h.work().unwrap();
        assert!((h.log.pages().end - h.c.sealed()) * 4 <= RING * 3);
    }
    assert!(h.keeper.doubts() && h.c.sealed() > sealed);
    // what creeps away is a jump as well when it is an hour
    let mut h = copy(&old);
    hours(&mut h, 1);
    h.wrong = HOUR as i64;
    hours(&mut h, 1);
    assert!(!h.keeper.doubts());
    h.wrong += 10_000;
    hours(&mut h, 1);
    assert!(h.keeper.doubts());
    // a board whose own clock is a little slow, for a year without a restart
    let mut h = copy(&old);
    for (drift, doubt) in [(3_600, false), (30_000, true)] {
        h.start(1_000, true);
        h.wrong = 0;
        for _ in 0..365 {
            // milliseconds in 24 hours: 8,640 is one in 10,000. Behind, because the plain list beside it counts in true time
            h.wrong -= drift * 86_400 / 30_000;
            hours(&mut h, 24);
        }
        assert_eq!(h.keeper.doubts(), doubt, "{drift}");
    }
}

/// The machine starts with a full ring, or in the middle of a round with a full ring: what waits can only be saved after something was sealed.
#[test]
fn a_full_ring() {
    for asked in [false, true] {
        let mut h = Home::new(3, 90_000, 9_000);
        h.m.round.bytes[1].truncate(300);
        for _ in 0..90 {
            h.now += 12 * 3_600_000;
            (0..40).for_each(|_| h.event(false));
            let _ = h.work();
        }
        assert!(h.log.pages().end >= RING - 1 && h.c.sealed() == 0, "{:?} {}", h.log.pages(), h.c.sealed());
        if asked {
            // the note was written, and nothing else
            (h.folk.goes, h.folk.open) = ([((1, 3), h.now)].into(), true);
        }
        h.start(1_000, true);
        h.m = Memories::new(9_000);
        for _ in 0..200 {
            h.now += 61_000;
            (0..4).for_each(|_| h.event(false));
            h.work().unwrap();
        }
        assert!(h.c.sealed() >= RING - 2 && h.waits.len() < 9);
        assert_eq!(h.stats[2], usize::from(asked));
        h.check();
    }
}

/// With a very busy hour the ring is never full.
#[test]
fn much_at_once() {
    let mut h = Home::new(6, 90_000, 9_000);
    let mut most = 0;
    for _ in 0..400 {
        h.now += 1_000;
        (0..100).for_each(|_| h.event(false));
        h.work().unwrap();
        most = most.max(h.log.pages().end - h.c.sealed());
    }
    assert!(h.stats[0] > 3 && most > RING / 2 && most <= RING * 2 / 3 + 8, "{most}");
    h.check();
}

/// An event a day: the log would hold more than a year.
#[test]
fn a_quiet_home() {
    let mut h = Home::new(8, 90_000, 9_000);
    let day = 86_400_000;
    let mut gone = false;
    for _ in 0..410 {
        h.now += day;
        h.event(false);
        h.now += 61_000;
        h.work().unwrap();
        let mut b = [0; PAGE];
        for page in h.log.pages() {
            for (_, e) in h.log.read(&mut h.d, page, &mut b).unwrap() {
                assert!(!matches!(e, Entry::Event(s) if h.now - s.event.occurred > 365 * day), "in the log for more than a year");
            }
        }
        gone |= h.log.pages().start > 0;
    }
    assert!(gone && h.stats[1] > 5);
    h.check();
}

/// A chapter goes on where the one before ended: a start between them is told with the time of the last event before it.
#[test]
fn a_start_between_two_chapters() {
    let mut h = Home::new(4, 90_000, 9_000);
    let day = 86_400_000;
    let weeks = |h: &mut Home| (0..16).for_each(|_| {
        h.now += day / 2;
        (0..9).for_each(|_| h.event(false));
        h.work().unwrap();
    });
    weeks(&mut h);
    let last = h.c.rows().iter().rev().find(|r| r.tenant == 1).unwrap().times.last;
    let kept = h.kept.iter().filter(|(k, _)| k.0 == 1).map(|(_, v)| v.1).max().unwrap();
    assert!(last > 0 && kept >= last);
    // until nothing of tenant 1 is in the log alone
    for _ in 0..40 {
        h.now += day / 2;
        h.one(false, 2, 4, 400);
        h.work().unwrap();
    }
    h.start(1_000, true);
    weeks(&mut h);
    let mut found = vec![];
    for row in h.c.rows().to_vec().iter().filter(|r| r.tenant == 1) {
        let mut out = vec![0; row.len as usize];
        let b = Body::open(h.c.read(&mut h.d, row, &mut out).unwrap()).unwrap();
        found.extend(b.notes().filter_map(|n| if let Note::Restarts(n, (from, to)) = n.unwrap() { Some((n, from, to)) } else { None }));
    }
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].0 == 1 && found[0].1 == kept && found[0].2 > kept, "{found:?} {kept}");
}

/// How long a round takes when somebody looks once a minute: a minute for each chapter, and little else.
#[test]
fn a_round_is_not_held_up() {
    let mut h = before();
    let (rows, mut minutes) = (h.c.rows().len(), 0);
    while h.folk.done.is_empty() {
        h.now += 61_000;
        h.event(false);
        h.work().unwrap();
        minutes += 1;
        assert!(minutes < rows + 12, "{minutes} minutes for {rows} chapters");
    }
    assert!(minutes > rows / 2);
    // the note is lost and a round is under way: it goes on to its end, or the older keys would stay for ever
    let mut h = copy(&before());
    while !h.d.keys.two(Of::Machine).unwrap() {
        h.now += 61_000;
        h.event(false);
        let _ = h.step().unwrap();
    }
    (h.folk.open, h.folk.goes) = (false, BTreeMap::new());
    h.start(1_000, true);
    for _ in 0..2 * rows + 20 {
        h.now += 61_000;
        h.event(false);
        h.work().unwrap();
    }
    assert!(!h.d.keys.two(Of::Machine).unwrap());
}

/// On a new disk nobody knew the time. As soon as somebody does, what is there is sealed, so that its age begins.
#[test]
fn the_time_is_known_at_last() {
    let mut h = Home::with(5, 90_000, 9_000, None);
    h.clock = false;
    for i in 0..60 {
        h.now += 61_000;
        h.event(false);
        h.clock = i >= 40;
        h.work().unwrap();
        assert!(h.clock || (h.c.sealed(), h.c.at()) == (0, None));
    }
    assert!(h.c.sealed() > 0 && h.c.at().is_some());
}

/// The time is found out between the decision to seal and the sealing, while an event waits that came before the decision.
#[test]
fn what_waited_is_not_older_than_the_chapter_says() {
    let mut h = Home::with(6, 90_000, 9_000, None);
    h.clock = false;
    h.event(false);
    h.now += 61_000;
    h.work().unwrap();
    h.now = EPOCH + SEAL - 30_000;
    let waits = h.now;
    h.event(false);
    h.now += 30_000;
    h.work().unwrap();
    assert!(h.waits.len() == 1 && h.c.sealed() == 0);
    h.clock = true;
    h.now += 31_000;
    h.work().unwrap();
    assert_eq!((h.waits.len(), h.c.at()), (0, Some(waits)));
}

/// Somebody who stays uses a place of one who goes: in an event that still waits, or as the address of a name in a chapter.
#[test]
fn who_stays_keeps_the_place() {
    for chapter in [false, true] {
        let mut h = Home::new(5, 90_000, 9_000);
        h.one(false, 1, 3, 350);
        h.two(false, 1, 3, [351, 352]);
        if chapter {
            h.two(false, 1, 1, [353, 352]);
        }
        for _ in 0..20 {
            h.now += 12 * 3_600_000;
            h.one(false, 2, 1, 7);
            h.work().unwrap();
        }
        assert!(h.c.sealed() > 0);
        h.folk.asked.insert((1, 3), h.now);
        if !chapter {
            h.one(false, 1, 1, 350);
        }
        for _ in 0..40 {
            // the first of these begins the round while the event waits
            h.now += if h.folk.forgets == 0 { 1_000 } else { 61_000 };
            h.one(false, 2, 1, 7);
            h.work().unwrap();
        }
        assert_eq!(h.stats[2], 1);
        assert!(h.folk.rows.contains_key(&(1, if chapter { 352 } else { 350 })) && !h.folk.rows.contains_key(&(1, 351)));
        h.check();
    }
}

/// The power goes when some or all of the newer keys are there. Then the machine is slow: things come and are saved while it looks for the places of those who stay.
#[test]
fn nothing_is_sealed_too_early() {
    let first = before();
    for all in [false, true] {
        let there = |h: &mut Home| h.d.keys.two(Of::Tenant(1)).unwrap() && h.d.keys.two(Of::Machine).unwrap() == all;
        // wherever the power has to go for that
        let mut h = (0..400).find_map(|cut| {
            let mut h = copy(&first);
            h.power().cut.set(Some((cut, false)));
            while !there(&mut h) {
                h.now += 61_000;
                h.event(false);
                if h.work().is_err() {
                    break;
                }
            }
            h.power().cut.set(None);
            there(&mut h).then_some(h)
        }).unwrap();
        h.start(8 * 86_400_000, true);
        let forgets = h.folk.forgets;
        while h.folk.forgets == forgets {
            h.now += 61_000;
            h.event(false);
            h.step().unwrap();
        }
        at_the_end(&mut h);
    }
}
