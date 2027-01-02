// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A made-up year with the whole store and the keeper, on a disk in memory that counts its pages. Each home has the size of the
//! recorded one (30 devices, 33,900 events a day, about 330 new places a day); its events are made up. **The seal here only marks a page, it does not encrypt:** pages are counted, and
//! the cipher's time on a CM5 comes from the kernel's figures.
#![allow(dead_code)]
use hsde_store::ahead::{Several, SeveralKeys};
use hsde_store::catalogue::*;
use hsde_store::intake::*;
use hsde_store::keeper::*;
use hsde_store::log::*;
use hsde_store::named::{Named, What};
use hsde_store::pack::BLOCK;
use hsde_store::round::{Gone, Keys, Memory, Of};
use hsde_store::seal::{Name, Seal, Sealed, DATA};
use hsde_store::segment::{self, Numbered, COLUMNS};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

pub const DAY_MS: u64 = 86_400_000;
pub const EPOCH: u64 = 1_700_000_000_000;
pub const DEVICES: u64 = 30;
/// The tenant that erases a device.
pub const TENANT: u16 = 1;
pub const DAYS: u64 = 365;
/// Pages for the chapters: more than a year needs.
pub const ROOM: u64 = 1 << 20;

pub struct Rng(pub u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Count {
    pub got: u64,
    pub put: u64,
    pub commits: u64,
    /// Requests that read, whatever came with each.
    pub asked: u64,
}
#[derive(Default)]
pub struct Disk {
    pub pages: BTreeMap<(bool, u64, u64), Box<Page>>,
    pub n: Count,
}
impl Disk {
    fn read(&mut self, k: (bool, u64, u64), out: &mut Page) -> Got {
        self.n.got += 1;
        self.n.asked += 1;
        self.pages.get(&k).map(|p| *out = **p).is_some().into()
    }
    fn write(&mut self, k: (bool, u64, u64), from: &Page) {
        self.n.put += 1;
        self.pages.insert(k, Box::new(*from));
    }
}
impl Several for Disk {
    fn several(&mut self, thing: u64, first: u64, out: &mut [Page]) -> Result<usize, ()> {
        let of = self.pages.range((true, thing, first)..=(true, thing, u64::MAX)).zip(first..).take_while(|(p, at)| p.0.2 == *at);
        let n = out.iter_mut().zip(of).map(|(to, (p, _))| *to = **p.1).count();
        self.n.got += n as u64;
        self.n.asked += 1;
        Ok(n)
    }
}
impl SeveralKeys for Disk {
    fn several_keys(&mut self, first: u64, out: &mut [Page]) -> Result<usize, ()> {
        let of = self.pages.range((false, first, 0)..=(false, u64::MAX, 0)).zip(first..).take_while(|(p, at)| p.0.1 == *at);
        let n = out.iter_mut().zip(of).map(|(to, (p, _))| *to = **p.1).count();
        self.n.got += n as u64;
        self.n.asked += 1;
        Ok(n)
    }
}
impl Shelf for Disk {
    type Error = ();
    fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, ()> {
        Ok(self.read((true, thing, page), out))
    }
    fn put(&mut self, thing: u64, page: u64, _: Option<u16>, from: &Page) -> Result<(), ()> {
        self.write((true, thing, page), from);
        Ok(())
    }
    fn remove(&mut self, thing: u64) -> Result<(), ()> {
        let of: Vec<_> = self.pages.range((true, thing, 0)..=(true, thing, u64::MAX)).map(|p| *p.0).collect();
        of.iter().for_each(|k| drop(self.pages.remove(k)));
        Ok(())
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, ()> {
        Ok(self.pages.range((true, thing + 1, 0)..).next().map(|(k, _)| k.1))
    }
    fn commit(&mut self) -> Result<(), ()> {
        self.n.commits += 1;
        Ok(())
    }
}
impl Store for Disk {
    type Error = ();
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, ()> {
        Ok(self.read((false, key, 0), out))
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
        self.write((false, key, 0), page);
        Ok(())
    }
    fn commit(&mut self) -> Result<(), ()> {
        self.n.commits += 1;
        Ok(())
    }
}
/// The newer key's number and whether the older one is there, for the machine and the tenants 1 to 8.
pub struct Marks(pub [(u8, bool); 9]);
pub fn at(of: Of) -> usize {
    if let Of::Tenant(t) = of { t.into() } else { 0 }
}
pub fn of(n: &Name) -> usize {
    if let Name::Chapter { tenant, .. } = n { (*tenant).into() } else { 0 }
}
impl Seal for Marks {
    type Error = ();
    fn seal(&mut self, name: &Name, page: &mut Page) -> Result<(), ()> {
        page[DATA] = self.0[of(name)].0;
        Ok(())
    }
    fn open(&mut self, name: &Name, page: &mut Page) -> Result<bool, ()> {
        let (n, two) = self.0[of(name)];
        Ok(page[DATA] == n || two && page[DATA] + 1 == n)
    }
}
impl Keys for Marks {
    fn two(&mut self, of: Of) -> Result<bool, ()> {
        Ok(self.0[at(of)].1)
    }
    fn begin(&mut self, of: Of) -> Result<(), ()> {
        let k = &mut self.0[at(of)];
        *k = (k.0 + 1, true);
        Ok(())
    }
    fn end(&mut self, of: Of) -> Result<(), ()> {
        self.0[at(of)].1 = false;
        Ok(())
    }
    fn old(&self, name: &Name, page: &Page) -> bool {
        let (n, two) = self.0[of(name)];
        two && page[DATA] + 1 == n
    }
}

pub struct Known {
    pub by: u32,
    pub shared: bool,
    pub last: u64,
    kept: bool,
    pub name: bool,
    pub text: Vec<u8>,
}
#[derive(Default)]
pub struct People1 {
    pub rows: HashMap<(u16, u32), Known>,
    /// The number that a place has now.
    pub number: HashMap<(u16, u32), u32>,
    pub asked: Option<u64>,
    goes: Option<u64>,
    began: Option<u64>,
    pub done: Option<u64>,
    /// When it was when somebody last looked.
    now: u64,
}
pub const GOES: u32 = 3;
impl Gone for People1 {
    fn device(&self, tenant: u16, device: u32) -> bool {
        self.goes.is_some() && (tenant, device) == (TENANT, GOES)
    }
    fn place(&self, tenant: u16, number: u32) -> bool {
        !self.rows.contains_key(&(tenant, number))
    }
    fn any(&self, tenant: u16) -> bool {
        tenant == TENANT
    }
}
impl People for People1 {
    type Error = ();
    fn named(&self, tenant: u16, number: u32) -> Option<Named<'_>> {
        self.rows.get(&(tenant, number)).map(|k| Named { number, what: if k.name { What::Name } else { What::V4 }, by: k.by, shared: k.shared, bytes: &k.text })
    }
    fn asked(&self) -> Asked {
        Asked { since: self.asked.or(self.goes), began: self.began, open: self.goes.is_some() }
    }
    fn begin(&mut self, now: Option<u64>) -> Result<(), ()> {
        (self.goes, self.began) = (self.asked.take(), now);
        Ok(())
    }
    fn keep(&mut self, tenant: u16, number: u32) {
        self.rows.get_mut(&(tenant, number)).into_iter().for_each(|k| k.kept = true);
    }
    fn forget(&mut self) {
        self.rows.retain(|(tenant, _), k| {
            let goes = (*tenant, k.by) == (TENANT, GOES);
            let stays = std::mem::take(&mut k.kept) || (!goes && !k.shared);
            if goes {
                (k.by, k.shared) = (hsde_store::round::NOBODY, true);
            }
            stays
        });
        let rows = &self.rows;
        self.number.retain(|(t, _), n| rows.contains_key(&(*t, *n)));
    }
    fn done(&mut self) -> Result<(), ()> {
        (self.goes, self.done) = (None, Some(self.now));
        Ok(())
    }
}

/// The caller's memory for chapters of so many events.
pub struct Room {
    pub bytes: [Vec<u8>; 3],
    events: Vec<Numbered>,
    sort: Vec<u32>,
    used: Vec<u64>,
    notes: Vec<hsde_store::chapter::Note>,
    columns: Box<[[u32; BLOCK]; COLUMNS]>,
    came: Vec<u32>,
    numbers: Vec<u32>,
}
impl Room {
    pub fn new(events: usize, tenants: usize) -> Room {
        let body = 24 * events + 32_768;
        let none = Numbered { number: 0, saved: Saved { event: Event { kind: Kind::Flow, schema: 0, clock: Clock::Unknown, start: 0, seq: 0, occurred: 0, device: 0, body: [0; BODY] }, source: 0, tenant: 0, observed: false, received: 0 } };
        Room {
            bytes: [vec![0; body], vec![0; tenants * body], vec![0; body + segment::room(events.min(SEGMENT))]],
            events: vec![none; events],
            sort: vec![0; events],
            used: vec![0; 2 * events],
            notes: vec![hsde_store::chapter::Note::Damaged; 256],
            columns: Box::new([[0; BLOCK]; COLUMNS]),
            came: vec![0; events],
            numbers: vec![0; 3 * events],
        }
    }
    pub fn size(&self) -> usize {
        self.bytes.iter().map(Vec::len).sum::<usize>() + size_of_val(&*self.events) + size_of_val(&*self.sort) + size_of_val(&*self.used) + size_of_val(&*self.notes) + size_of_val(&*self.columns) + size_of_val(&*self.came) + size_of_val(&*self.numbers)
    }
    pub fn work(&mut self) -> Work<'_> {
        let [old, new, parts] = &mut self.bytes;
        Work { round: Memory { old, new, parts, events: &mut self.events, sort: &mut self.sort, used: &mut self.used, notes: &mut self.notes, columns: &mut self.columns }, came: &mut self.came, numbers: &mut self.numbers }
    }
}

/// Each has a source of its own.
pub const SOURCES_HERE: [(u8, u16); 8] = [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (7, 8)];
pub const TENANTS_HERE: [u16; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

/// Sums and the largest single step of one kind.
#[derive(Clone, Copy, Default)]
pub struct Cost {
    steps: u64,
    pub sum: Count,
    pub most: Count,
    time: Duration,
    longest: Duration,
}
impl Cost {
    pub fn add(&mut self, n: Count, t: Duration) {
        self.steps += 1;
        self.sum = Count { got: self.sum.got + n.got, put: self.sum.put + n.put, commits: self.sum.commits + n.commits, asked: self.sum.asked + n.asked };
        self.most = Count { got: self.most.got.max(n.got), put: self.most.put.max(n.put), commits: self.most.commits.max(n.commits), asked: self.most.asked.max(n.asked) };
        self.time += t;
        self.longest = self.longest.max(t);
    }
    pub fn say(&self, what: &str) -> String {
        let (g, p) = (self.sum.got as f64, self.sum.put as f64);
        format!("  {what:<7} {:>7} steps, {g:>8} pages read, {p:>8} written; the largest step {:>5} read, {:>4} written, {:>5.1} ms here; all {:>5.1} s here, cipher on a CM5 {:>5.1} s\n", self.steps, self.most.got, self.most.put, self.longest.as_secs_f64() * 1e3, self.time.as_secs_f64(), (g * 19.4 + p * 44.5) / 1e6)
    }
}

pub fn writer(tenant: u16) -> Writer {
    Writer::new(tenant as u8 - 1, tenant, true, &Kind::ALL)
}

pub struct Year<const N: usize> {
    tenants: u16,
    pub d: Sealed<Disk, Marks>,
    pub log: Log,
    pub c: Box<Catalogue<N>>,
    pub i: Box<Intake<1024>>,
    pub folk: People1,
    pub keeper: Keeper<'static>,
    pub m: Room,
    pub r: Rng,
    pub now: u64,
    pub seq: [u64; 9],
    next: u32,
    pub taken: u64,
    /// Saves, seals with their steps, ages and clearing, a round.
    pub cost: [Cost; 4],
}
impl<const N: usize> Year<N> {
    pub fn new(tenants: u16, ring: u64, events: usize) -> Self {
        let mut d = Sealed { under: Disk::default(), keys: Marks([(1, false); 9]) };
        let mut log = Log::open(&mut d, ring).unwrap();
        let c = Box::new(Catalogue::open(&mut d, ROOM, Some(EPOCH)).unwrap());
        let keeper = Keeper::new(&TENANTS_HERE[..tenants.into()], &SOURCES_HERE[..tenants.into()], &mut log, &c, 0).unwrap();
        Year { tenants, d, log, c, i: Box::new(Intake::new()), folk: People1::default(), keeper, m: Room::new(events, tenants.into()), r: Rng(5), now: EPOCH, seq: [0; 9], next: 1, taken: 0, cost: [Cost::default(); 4] }
    }
    pub fn up(&self) -> u64 {
        self.now - EPOCH
    }
    /// The number of a place, with its name beside it when that is due.
    fn place(&mut self, w: &Writer, tenant: u16, device: u32, place: u32) -> u32 {
        let (now, up) = (self.now, self.up());
        let old = self.folk.number.get(&(tenant, place)).copied().filter(|n| now - self.folk.rows[&(tenant, *n)].last <= 8 * DAY_MS);
        let number = old.unwrap_or_else(|| {
            self.next += 1;
            self.next - 1
        });
        let name = place % 4 == 0;
        let row = self.folk.rows.entry((tenant, number)).or_insert_with(|| Known { by: device, shared: false, last: 0, kept: false, name, text: if name { format!("host-{place}.of-a-service.example").into_bytes() } else { place.to_be_bytes().to_vec() } });
        let due = now - row.last > 4 * DAY_MS || row.by != device && !row.shared;
        row.shared |= row.by != device;
        row.last = now;
        if due {
            let named = Named { number, what: if name { What::Name } else { What::V4 }, by: row.by, shared: row.shared, bytes: &row.text };
            assert!(self.i.name(w, &named, up));
        }
        self.folk.number.insert((tenant, place), number);
        number
    }
    pub fn event(&mut self, day: u64) {
        let tenant = 1 + self.r.below(self.tenants.into()) as u16;
        let device = 1 + self.r.below(DEVICES) as u32;
        // most go where the device always goes; one in fifty to a place of this day
        let place = if self.r.below(50) == 0 { 1_000_000 + day as u32 * 1_000 + self.r.below(400) as u32 } else { device * 300 + (0..5).map(|_| self.r.below(300)).min().unwrap() as u32 };
        if (tenant, device) == (TENANT, GOES) && (self.folk.asked.is_some() || self.folk.goes.is_some() || self.folk.done.is_some()) {
            return;
        }
        let w = writer(tenant);
        let number = self.place(&w, tenant, device, place);
        let second = [(Kind::Flow, 443), if place % 4 == 0 { (Kind::Name, if self.r.below(2) == 0 { 0 } else { number }) } else { (Kind::Flow, 80) }];
        for (kind, second) in second {
            self.seq[usize::from(tenant)] += 1;
            let mut body = [0; BODY];
            body[..2].copy_from_slice(&[number, second]);
            let e = Event { kind, schema: 1, clock: Clock::Network, start: 1, seq: self.seq[usize::from(tenant)], occurred: self.now, device, body };
            assert_eq!(self.i.take(&w, &e.write(), self.up()), Taken::Kept);
            self.taken += 1;
        }
    }
    pub fn work(&mut self) {
        while !matches!(self.step(), Did::Nothing | Did::Waits) {}
    }
    /// One step of the keeper, with its cost.
    pub fn step(&mut self) -> Did {
        {
            self.d.under.n = Count::default();
            let (up, now) = (self.up(), self.now);
            let t = Instant::now();
            let in_round = self.keeper.round() == Some(true);
            let sealed = self.c.sealed();
            self.folk.now = now;
            let mut p = Parts { intake: &mut *self.i, log: &mut self.log, chapters: &mut *self.c, place: &mut self.d, people: &mut self.folk };
            let did = self.keeper.step(up, Some(now), &mut p, &mut self.m.work()).unwrap();
            let t = t.elapsed();
            let kind = match did {
                Did::Saved(_) => 0,
                Did::Sealed { went, .. } => {
                    assert_eq!(went, 0, "a year has room");
                    1
                }
                Did::Aged(_) => 2,
                Did::Round => 3,
                Did::Worked if in_round && sealed == self.c.sealed() => 3,
                Did::Worked => 1,
                Did::Nothing | Did::Waits => return did,
            };
            self.cost[kind].add(self.d.under.n, t);
            did
        }
    }
    /// Every event in the chapters and in the log behind them: who has how many, by tenant and device.
    pub fn devices(&mut self) -> BTreeMap<(u16, u32), u64> {
        let mut all = BTreeMap::new();
        for row in self.c.rows() {
            let mut bytes = vec![0; row.len as usize];
            for s in hsde_store::chapter::Body::open(self.c.read(&mut self.d, row, &mut bytes).unwrap()).unwrap().segments() {
                let s = s.unwrap();
                for b in 0..s.blocks() {
                    s.pick(b, segment::Want::ALL, &mut core::iter::empty(), &mut self.m.columns).unwrap().for_each(|e| *all.entry((row.tenant, e.saved.event.device)).or_default() += 1);
                }
            }
        }
        for page in self.c.sealed()..self.log.pages().end {
            self.log.read(&mut self.d, page, &mut [0; PAGE]).unwrap().for_each(|(_, e)| if let Entry::Event(s) = e { *all.entry((s.tenant, s.event.device)).or_default() += 1 });
        }
        all
    }
    /// Looks three times a minute. `a_day`: events of all tenants.
    pub fn days(&mut self, from: u64, to: u64, a_day: u64) {
        for day in from..to {
            for minute in 0..1_440 {
                // three quarters of a day's events come from 8 in the morning to midnight
                let weight = if minute < 480 { 3 } else { 9 } * a_day;
                let mean = weight * 1_000 / 7 / 1_440 / 2;
                let n = mean / 1_000 + u64::from(self.r.below(1_000) < mean % 1_000);
                let start = EPOCH + day * DAY_MS + minute * 60_000;
                for part in 0..3 {
                    for i in (0..n).filter(|i| i * 3 / n == part) {
                        self.now = start + i * 60_000 / n;
                        self.event(day);
                    }
                    self.now = start + (part + 1) * 20_000 - 1;
                    self.work();
                }
            }
            // the table lets go of what nobody used for longer than the log can have it
            let now = self.now;
            self.folk.rows.retain(|_, k| now - k.last <= 9 * DAY_MS);
            let rows = &self.folk.rows;
            self.folk.number.retain(|(t, _), n| rows.contains_key(&(*t, *n)));
        }
    }
}

/// The list of chapters is made on the stack.
pub fn big<'s, T: Send + 's>(s: &'s std::thread::Scope<'s, '_>, f: impl FnOnce() -> T + Send + 's) -> std::thread::ScopedJoinHandle<'s, T> {
    std::thread::Builder::new().stack_size(1 << 26).spawn_scoped(s, f).unwrap()
}
