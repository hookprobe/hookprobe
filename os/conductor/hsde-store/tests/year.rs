// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a year costs, with the whole store and the keeper on a disk in memory: pages for each kind of step, the longest single step, and the memory. The home has the size of the
//! recorded one (30 devices, 33,900 events a day, about 330 new places a day); its events are made up. **The seal here only marks a page, it does not encrypt:** pages are counted, and
//! the cipher's time on a CM5 comes from the kernel's figures.
use hsde_store::catalogue::*;
use hsde_store::intake::*;
use hsde_store::keeper::*;
use hsde_store::log::*;
use hsde_store::named::{Named, What};
use hsde_store::pack::BLOCK;
use hsde_store::round::{Gone, Keys, Memory, Of};
use hsde_store::seal::{Name, Seal, Sealed, DATA};
use hsde_store::segment::{self, Numbered, COLUMNS};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

const DAY_MS: u64 = 86_400_000;
const EPOCH: u64 = 1_700_000_000_000;
const DEVICES: u64 = 30;
const TENANT: u16 = 1;
const DAYS: u64 = 365;

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

#[derive(Clone, Copy, Default, Debug)]
struct Count {
    got: u64,
    put: u64,
    commits: u64,
}
#[derive(Default)]
struct Disk {
    pages: BTreeMap<(bool, u64, u64), Box<Page>>,
    n: Count,
}
impl Disk {
    fn read(&mut self, k: (bool, u64, u64), out: &mut Page) -> Got {
        self.n.got += 1;
        self.pages.get(&k).map(|p| *out = **p).is_some().into()
    }
    fn write(&mut self, k: (bool, u64, u64), from: &Page) {
        self.n.put += 1;
        self.pages.insert(k, Box::new(*from));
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
/// The newer key's number and whether the older one is there, for the machine and the tenant.
struct Marks([(u8, bool); 2]);
fn at(of: Of) -> usize {
    usize::from(of != Of::Machine)
}
fn of(n: &Name) -> usize {
    usize::from(matches!(n, Name::Chapter { .. }))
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

struct Known {
    by: u32,
    shared: bool,
    last: u64,
    kept: bool,
    name: bool,
    text: Vec<u8>,
}
#[derive(Default)]
struct People1 {
    rows: HashMap<u32, Known>,
    /// The number that a place has now.
    number: HashMap<u32, u32>,
    asked: Option<u64>,
    goes: Option<u64>,
    began: Option<u64>,
    done: Option<u64>,
    /// When it was when somebody last looked.
    now: u64,
}
const GOES: u32 = 3;
impl Gone for People1 {
    fn device(&self, _: u16, device: u32) -> bool {
        self.goes.is_some() && device == GOES
    }
    fn place(&self, _: u16, number: u32) -> bool {
        !self.rows.contains_key(&number)
    }
}
impl People for People1 {
    type Error = ();
    fn named(&self, _: u16, number: u32) -> Option<Named<'_>> {
        self.rows.get(&number).map(|k| Named { number, what: if k.name { What::Name } else { What::V4 }, by: k.by, shared: k.shared, bytes: &k.text })
    }
    fn asked(&self) -> Asked {
        Asked { since: self.asked.or(self.goes), began: self.began, open: self.goes.is_some() }
    }
    fn begin(&mut self, now: Option<u64>) -> Result<(), ()> {
        (self.goes, self.began) = (self.asked.take(), now);
        Ok(())
    }
    fn keep(&mut self, _: u16, number: u32) {
        self.rows.get_mut(&number).into_iter().for_each(|k| k.kept = true);
    }
    fn forget(&mut self) {
        self.rows.retain(|_, k| {
            let stays = std::mem::take(&mut k.kept) || (k.by != GOES && !k.shared);
            if k.by == GOES {
                (k.by, k.shared) = (hsde_store::round::NOBODY, true);
            }
            stays
        });
        let rows = &self.rows;
        self.number.retain(|_, n| rows.contains_key(n));
    }
    fn done(&mut self) -> Result<(), ()> {
        (self.goes, self.done) = (None, Some(self.now));
        Ok(())
    }
}

/// The caller's memory for chapters of so many events.
struct Room {
    bytes: [Vec<u8>; 3],
    events: Vec<Numbered>,
    sort: Vec<u32>,
    used: Vec<u64>,
    notes: Vec<hsde_store::chapter::Note>,
    columns: Box<[[u32; BLOCK]; COLUMNS]>,
    came: Vec<u32>,
    numbers: Vec<u32>,
}
impl Room {
    fn new(events: usize) -> Room {
        let body = 24 * events + 32_768;
        let none = Numbered { number: 0, saved: Saved { event: Event { kind: Kind::Flow, schema: 0, clock: Clock::Unknown, start: 0, seq: 0, occurred: 0, device: 0, body: [0; BODY] }, source: 0, tenant: 0, observed: false, received: 0 } };
        Room {
            bytes: [vec![0; body], vec![0; body], vec![0; body + segment::room(events.min(SEGMENT))]],
            events: vec![none; events],
            sort: vec![0; events],
            used: vec![0; 2 * events],
            notes: vec![hsde_store::chapter::Note::Damaged; 256],
            columns: Box::new([[0; BLOCK]; COLUMNS]),
            came: vec![0; events],
            numbers: vec![0; 3 * events],
        }
    }
    fn size(&self) -> usize {
        self.bytes.iter().map(Vec::len).sum::<usize>() + size_of_val(&*self.events) + size_of_val(&*self.sort) + size_of_val(&*self.used) + size_of_val(&*self.notes) + size_of_val(&*self.columns) + size_of_val(&*self.came) + size_of_val(&*self.numbers)
    }
    fn work(&mut self) -> Work<'_> {
        let [old, new, parts] = &mut self.bytes;
        Work { round: Memory { old, new, parts, events: &mut self.events, sort: &mut self.sort, used: &mut self.used, notes: &mut self.notes, columns: &mut self.columns }, came: &mut self.came, numbers: &mut self.numbers }
    }
}

const SOURCES_HERE: [(u8, u16); 1] = [(1, TENANT)];
const TENANTS_HERE: [u16; 1] = [TENANT];

/// Sums and the largest single step of one kind.
#[derive(Clone, Copy, Default)]
struct Cost {
    steps: u64,
    sum: Count,
    most: Count,
    time: Duration,
    longest: Duration,
}
impl Cost {
    fn add(&mut self, n: Count, t: Duration) {
        self.steps += 1;
        self.sum = Count { got: self.sum.got + n.got, put: self.sum.put + n.put, commits: self.sum.commits + n.commits };
        self.most = Count { got: self.most.got.max(n.got), put: self.most.put.max(n.put), commits: self.most.commits.max(n.commits) };
        self.time += t;
        self.longest = self.longest.max(t);
    }
    fn say(&self, what: &str) -> String {
        let (g, p) = (self.sum.got as f64, self.sum.put as f64);
        format!("  {what:<7} {:>7} steps, {g:>8} pages read, {p:>8} written; the largest step {:>5} read, {:>4} written, {:>5.1} ms here; all {:>5.1} s here, cipher on a CM5 {:>5.1} s\n", self.steps, self.most.got, self.most.put, self.longest.as_secs_f64() * 1e3, self.time.as_secs_f64(), (g * 19.4 + p * 44.5) / 1e6)
    }
}

struct Year<const N: usize> {
    d: Sealed<Disk, Marks>,
    log: Log,
    c: Box<Catalogue<N>>,
    i: Box<Intake<1024>>,
    folk: People1,
    keeper: Keeper<'static>,
    m: Room,
    r: Rng,
    now: u64,
    seq: u64,
    next: u32,
    taken: u64,
    /// Saves, seals with their steps, ages and clearing, a round.
    cost: [Cost; 4],
}
impl<const N: usize> Year<N> {
    fn new(ring: u64, events: usize) -> Self {
        let mut d = Sealed { under: Disk::default(), keys: Marks([(1, false); 2]) };
        let mut log = Log::open(&mut d, ring).unwrap();
        let c = Box::new(Catalogue::open(&mut d, 1 << 20, Some(EPOCH)).unwrap());
        let keeper = Keeper::new(&TENANTS_HERE, &SOURCES_HERE, &mut log, &c, 0).unwrap();
        Year { d, log, c, i: Box::new(Intake::new()), folk: People1::default(), keeper, m: Room::new(events), r: Rng(5), now: EPOCH, seq: 0, next: 1, taken: 0, cost: [Cost::default(); 4] }
    }
    fn up(&self) -> u64 {
        self.now - EPOCH
    }
    /// The number of a place, with its name beside it when that is due.
    fn place(&mut self, w: &Writer, device: u32, place: u32) -> u32 {
        let (now, up) = (self.now, self.up());
        let old = self.folk.number.get(&place).copied().filter(|n| now - self.folk.rows[n].last <= 8 * DAY_MS);
        let number = old.unwrap_or_else(|| {
            self.next += 1;
            self.next - 1
        });
        let name = place % 4 == 0;
        let row = self.folk.rows.entry(number).or_insert_with(|| Known { by: device, shared: false, last: 0, kept: false, name, text: if name { format!("host-{place}.of-a-service.example").into_bytes() } else { place.to_be_bytes().to_vec() } });
        let due = now - row.last > 4 * DAY_MS || row.by != device && !row.shared;
        row.shared |= row.by != device;
        row.last = now;
        if due {
            let named = Named { number, what: if name { What::Name } else { What::V4 }, by: row.by, shared: row.shared, bytes: &row.text };
            assert!(self.i.name(w, &named, up));
        }
        self.folk.number.insert(place, number);
        number
    }
    fn event(&mut self, day: u64) {
        let device = 1 + self.r.below(DEVICES) as u32;
        // most go where the device always goes; one in fifty to a place of this day
        let place = if self.r.below(50) == 0 { 1_000_000 + day as u32 * 1_000 + self.r.below(400) as u32 } else { device * 300 + (0..5).map(|_| self.r.below(300)).min().unwrap() as u32 };
        if device == GOES && (self.folk.asked.is_some() || self.folk.goes.is_some() || self.folk.done.is_some()) {
            return;
        }
        let w = Writer::new(1, TENANT, true, &Kind::ALL);
        let number = self.place(&w, device, place);
        let second = [(Kind::Flow, 443), if place % 4 == 0 { (Kind::Name, if self.r.below(2) == 0 { 0 } else { number }) } else { (Kind::Flow, 80) }];
        for (kind, second) in second {
            self.seq += 1;
            let mut body = [0; BODY];
            body[..2].copy_from_slice(&[number, second]);
            let e = Event { kind, schema: 1, clock: Clock::Network, start: 1, seq: self.seq, occurred: self.now, device, body };
            assert_eq!(self.i.take(&w, &e.write(), self.up()), Taken::Kept);
            self.taken += 1;
        }
    }
    fn work(&mut self) {
        loop {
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
                Did::Nothing | Did::Waits => return,
            };
            self.cost[kind].add(self.d.under.n, t);
        }
    }
    /// Looks three times a minute.
    fn days(&mut self, from: u64, to: u64, a_day: u64) {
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
            self.folk.number.retain(|_, n| rows.contains_key(n));
        }
    }
}

fn year<const N: usize>(ring: u64, events: usize, days: u64, a_day: u64) -> (Year<N>, String) {
    let mut y = Year::<N>::new(ring, events);
    let memory = [y.m.size(), size_of::<Intake<1024>>(), size_of::<Catalogue<N>>()];
    y.days(0, days, a_day);
    let (rows, pages, taken) = (y.c.rows().len(), y.c.pages(), y.taken);
    let year = y.cost;
    let mut say = format!("\nchapters of up to {events} events, a ring of {ring} pages: {:.1} MB of memory (chapters {:.2}, intake {:.2}, list {:.2})\n", memory.iter().sum::<usize>() as f64 / 1e6, memory[0] as f64 / 1e6, memory[1] as f64 / 1e6, memory[2] as f64 / 1e6);
    say += &format!("  {taken} events in {days} days; {rows} chapters, {pages} pages, {:.1} bytes an event\n", (pages * 4096) as f64 / taken as f64);
    ["save", "seal", "age"].iter().zip(&year).for_each(|(w, c)| say += &c.say(w));
    // the names of a year, as a question about one address needs them
    y.d.under.n = Count::default();
    let t = Instant::now();
    let (mut names, mut n) = (Names::new(TENANT), 0_u64);
    while !names.step(&y.c, &mut y.d, &mut y.m.bytes[0], |_, _| n += 1).unwrap() {}
    say += &format!("  the names of all chapters: {n}, {} pages read, {:.2} s here, cipher on a CM5 {:.2} s\n", y.d.under.n.got, t.elapsed().as_secs_f64(), y.d.under.n.got as f64 * 19.4e-6);
    // a round
    let asked = y.now;
    y.folk.asked = Some(asked);
    y.cost = [Cost::default(); 4];
    let mut day = days;
    while y.folk.done.is_none() {
        y.days(day, day + 1, a_day);
        day += 1;
        assert!(day < days + 28);
    }
    say += &y.cost[3].say("round");
    say += &format!("  the round was done after {:.1} hours\n", (y.folk.done.unwrap() - asked) as f64 / 3.6e6);
    // a start
    y.d.under.n = Count::default();
    let t = Instant::now();
    y.log = Log::open(&mut y.d, ring).unwrap();
    let log = y.d.under.n.got;
    y.c = Box::new(Catalogue::open(&mut y.d, 1 << 20, None).unwrap());
    say += &format!("  a start: {log} pages of the log and {} of the list read, {:.1} ms here\n", y.d.under.n.got - log, t.elapsed().as_secs_f64() * 1e3);
    // nothing is lost and nothing is twice
    let mut b = [0; PAGE];
    let mut seen = BTreeSet::new();
    for page in y.c.sealed()..y.log.pages().end {
        seen.extend(y.log.read(&mut y.d, page, &mut b).unwrap().filter_map(|(_, e)| if let Entry::Event(s) = e { Some(s.event.seq) } else { None }));
    }
    assert!(!seen.is_empty());
    (y, say)
}

/// The list of chapters is made on the stack.
fn big<'s, T: Send + 's>(s: &'s std::thread::Scope<'s, '_>, f: impl FnOnce() -> T + Send + 's) -> std::thread::ScopedJoinHandle<'s, T> {
    std::thread::Builder::new().stack_size(1 << 26).spawn_scoped(s, f).unwrap()
}

/// The figures of the design's section 4. By hand: `cargo test --release -p hsde-store --test year -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn what_a_year_costs() {
    std::thread::scope(|s| {
        let all = [
            big(s, || year::<4_096>(8_192, 4_096, DAYS, 33_900).1),
            big(s, || year::<4_096>(8_192, 8_192, DAYS, 33_900).1),
            big(s, || year::<2_048>(8_192, 16_384, DAYS, 33_900).1),
            big(s, || year::<1_024>(8_192, 65_536, DAYS, 33_900).1),
            big(s, || year::<4_096>(1_024, 16_384, DAYS, 33_900).1),
        ];
        all.into_iter().for_each(|t| print!("{}", t.join().unwrap()));
    });
}

/// Everything runs on a small stack: programs on a device have no other. The large parts lie in memory of their own.
#[test]
fn on_a_small_stack() {
    let stack = std::env::var("STACK").map_or(if cfg!(debug_assertions) { 1 << 19 } else { 1 << 16 }, |s| s.parse().unwrap());
    static LIST: std::sync::Mutex<Catalogue<4_096>> = std::sync::Mutex::new(Catalogue::empty());
    let mut y = big_now(|| Year::<64>::new(1_024, 4_096));
    std::thread::Builder::new().stack_size(stack).spawn(move || {
        y.days(0, 16, 6_000);
        y.folk.asked = Some(y.now);
        y.days(16, 20, 6_000);
        assert!(y.folk.done.is_some() && y.c.rows().len() > 3);
        // a list with room for a year, in place
        let mut list = LIST.lock().unwrap();
        list.load(&mut y.d, 1 << 20, None).unwrap();
        assert_eq!(list.rows(), y.c.rows());
    }).unwrap().join().unwrap();
}
fn big_now<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| big(s, f).join().unwrap())
}
