// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Erasing devices with all the real parts together: the Conductor's keeper, which decides when, with K-NIR's table of place numbers
//! (`neuro_core::placenum`) and K-NIR's note of who goes (`neuro_core::leave`). The disk, its power and the cipher are the Conductor's own for tests.
//!
//! The power goes at each write of about three weeks in which two devices are erased. **Not here:** the kernel's feed and a real disk.
// The Conductor's file, checked by its own gate.
#[allow(clippy::single_match)]
#[path = "../../../conductor/hsde-store/tests/world/mod.rs"]
mod world;
use hsde_store::catalogue::*;
use hsde_store::chapter::*;
use hsde_store::intake::*;
use hsde_store::keeper::*;
use hsde_store::log::*;
use hsde_store::named::{self, Join, Named, What};
use hsde_store::round::*;
use hsde_store::seal::*;
use neuro_core::leave::{self, Note as Leave};
use neuro_core::placenum::{self, Given, Places};
use neuro_core::splitmix64;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use world::{in_old_logs, inside, on_the_disk, text, Disk, Goes, On, Power, Ring, Rng, Room};

const T: u16 = 1;
const RING: u64 = 60;
const EPOCH: u64 = 1_795_000_000_000;
const DAY: u64 = 86_400_000;
type Cat = Catalogue<400>;
/// Numbers of devices are so high that no number of a place, divided by 100, is one: the Conductor's search tells places by that.
const FIRST: u32 = 5_000;
const LEAVE: [u32; 2] = [FIRST + 3, FIRST + 5];

/// What `Keeper` asks for, made of the two parts of `neuro-core`. The kernel will need the same few lines.
struct Folk {
    places: Places<'static>,
    texts: BTreeMap<u32, String>,
    /// The note as it lasts on the disk, and the note in memory.
    disk: [Option<[u8; leave::SIZE]>; 2],
    note: Leave,
    /// Saved: no number from here on was given.
    mark: u32,
    seed: u64,
    power: Power,
    torn: bool,
    forgets: usize,
}
impl Folk {
    fn read(&self) -> leave::Found {
        leave::read([self.disk[0].as_ref(), self.disk[1].as_ref()]).unwrap()
    }
    fn save(&mut self, n: Leave) -> Result<(), ()> {
        let (b, first) = (n.write(), self.read().first);
        for at in [first, 1 - first] {
            let (does, says) = self.power.now();
            if does {
                self.disk[at] = Some(b);
            } else if !self.torn {
                // the page that was being written when the power went
                let mut half = self.disk[at].unwrap_or([0; leave::SIZE]);
                half[..700].copy_from_slice(&b[..700]);
                (self.disk[at], self.torn) = (Some(half), true);
            }
            if !says {
                self.note = self.read().note;
                return Err(());
            }
        }
        self.note = n;
        Ok(())
    }
    fn key(&self, place: u32) -> placenum::Key {
        let half = |salt: u64| splitmix64(self.seed ^ splitmix64(u64::from(place) << 8 | salt)).to_be_bytes();
        [half(1), half(2)].concat().try_into().unwrap()
    }
}
impl Gone for Folk {
    fn device(&self, tenant: u16, device: u32) -> bool {
        self.note.goes(tenant, device)
    }
    fn place(&self, _: u16, number: u32) -> bool {
        self.places.place(number).is_none()
    }
}
impl People for Folk {
    type Error = ();
    fn named(&self, _: u16, number: u32) -> Option<Named<'_>> {
        let row = self.places.place(number)?;
        Some(Named { number, what: What::Name, by: row.by, shared: row.shared, bytes: self.texts.get(&number)?.as_bytes() })
    }
    fn asked(&self) -> Asked {
        Asked { since: self.note.since(), began: self.note.began(), open: self.note.open() }
    }
    fn begin(&mut self, now: Option<u64>) -> Result<(), ()> {
        self.save(self.note.begin(now))
    }
    fn keep(&mut self, _: u16, number: u32) {
        self.places.keep(number);
    }
    fn forget(&mut self) {
        self.forgets += 1;
        let Folk { places, texts, note, .. } = self;
        places.erase(|d| note.goes(T, d), |n| drop(texts.remove(&n)));
    }
    fn done(&mut self) -> Result<(), ()> {
        self.save(self.note.done())
    }
}
fn table(seed: u64, mark: u32) -> Places<'static> {
    const ROWS: usize = 1_500;
    let index = || vec![0; (2 * ROWS).next_power_of_two()].leak();
    Places::new(vec![placenum::Row::FREE; ROWS].leak(), index(), index(), vec![placenum::Device::default(); 32].leak(), placenum::Limits { day: [1024, 512], share: 1024 }, seed, mark).unwrap()
}

/// Memory for the keeper.
struct Desk(Room, Vec<u32>, Vec<u32>);
/// (device, places) of an event.
type Used = (u32, [u32; 2]);
/// The number of an event: its device, and the texts of its places.
type Events = BTreeMap<u64, (u32, [String; 2])>;
struct Home {
    d: On,
    log: Log,
    c: Box<Cat>,
    i: Box<Intake<64>>,
    folk: Folk,
    keeper: Keeper<'static>,
    desk: Desk,
    r: Rng,
    now: u64,
    started: u64,
    seq: u64,
    /// By the number of the event: what is in the store, and what waits.
    kept: BTreeMap<u64, Used>,
    waits: Vec<(u64, Used)>,
    /// Whom the owner erased, and was told that it will be done.
    asked: Vec<u32>,
    /// A write that fails means that the volume is full, not that the power went.
    full: bool,
    /// How often it was: a step that began anew, and one that had to open the list again.
    undone: [usize; 2],
    /// How often the keeper had to wait for its next save after that.
    waited: usize,
}
impl Home {
    fn on(mut d: On, power: Power, disk: [Option<[u8; leave::SIZE]>; 2], mark: u32, seed: u64) -> Home {
        let mut log = Log::open(&mut d, RING).unwrap();
        let c = Box::new(Cat::open(&mut d, 90_000, Some(EPOCH)).unwrap());
        let keeper = Keeper::new(&[T], &[(1, T)], &mut log, &c, 0).unwrap();
        let folk = Folk { places: table(seed, mark), texts: BTreeMap::new(), disk, note: Leave::new(), mark, seed, power, torn: false, forgets: 0 };
        let mut room = Room::new();
        room.events.truncate(4_000);
        Home { d, log, c, i: Box::new(Intake::new()), folk, keeper, desk: Desk(room, vec![0; 4_000], vec![0; 12_000]), r: Rng(seed), now: EPOCH, started: EPOCH, seq: 0, kept: BTreeMap::new(), waits: vec![], asked: vec![], full: false, undone: [0; 2], waited: 0 }
    }
    fn new() -> Home {
        let power = Power::default();
        let d = Sealed { under: Disk { power: power.clone(), ..Disk::default() }, keys: Ring { power: power.clone(), ..Ring::default() } };
        Home::on(d, power, [None; 2], 1, 5)
    }
    /// The same from here on, with a power of its own. It starts again.
    fn copy(&self) -> Home {
        let power = Power::default();
        let under = Disk { now: self.d.under.now.clone(), lasts: self.d.under.lasts.clone(), ever: self.d.under.ever.clone(), short: false, power: power.clone() };
        let keys = Ring { has: self.d.keys.has.clone(), next: self.d.keys.next, nonce: self.d.keys.nonce, power: power.clone() };
        let mut h = Home::on(Sealed { under, keys }, power, self.folk.disk, self.folk.mark, 77);
        (h.now, h.seq, h.kept) = (self.now, self.seq, self.kept.clone());
        h.start(1_000);
        h
    }
    fn up(&self) -> u64 {
        self.now - self.started
    }
    fn open(&mut self) {
        self.log = Log::open(&mut self.d, RING).unwrap();
        *self.c = Cat::open(&mut self.d, 90_000, None).unwrap();
        let up = self.up();
        self.keeper = Keeper::new(&[T], &[(1, T)], &mut self.log, &self.c, up).unwrap();
    }
    /// The power comes back after a while. The note first, then the table from what the store has, without those who go.
    fn start(&mut self, off: u64) {
        self.folk.power.cut.set(None);
        self.now += off;
        self.started = self.now;
        self.d.under.now = self.d.under.lasts.clone();
        self.open();
        *self.i = Intake::new();
        let f = &mut self.folk;
        (f.torn, f.seed) = (false, f.seed + 1);
        let found = f.read();
        if found.mend {
            f.save(found.note).unwrap();
        } else {
            f.note = found.note;
        }
        (f.places, f.texts) = (table(f.seed, f.mark), BTreeMap::new());
        let (mut names, mut events) = (vec![], vec![]);
        let (mut join, mut b) = (Join::default(), [0; PAGE]);
        for page in self.log.pages() {
            for (_, e) in self.log.read(&mut self.d, page, &mut b).unwrap() {
                match e {
                    Entry::Named(p) => names.extend(join.add(&p).map(|(_, n)| (n.number, n.by, n.shared, n.bytes.to_vec(), 0))),
                    Entry::Event(s) => events.push(s),
                    _ => {}
                }
            }
        }
        let mut all = Names::new(T);
        let mut memory = vec![0; self.c.rows().iter().map(|r| r.len as usize).max().unwrap_or(0)];
        while !all.step(&self.c, &mut self.d, &mut memory, |row, n| names.push((n.number, n.by, n.shared, n.bytes.to_vec(), (row.times.last / DAY) as u32))).unwrap() {}
        for (number, by, shared, bytes, last) in names {
            let text = String::from_utf8(bytes).unwrap();
            let place = text["place-".len()..].split('.').next().unwrap().parse().unwrap();
            let row = placenum::Row { key: self.folk.key(place), number, by, last, kind: placenum::Kind::Name, shared, ..placenum::Row::FREE };
            let Folk { places, note, texts, .. } = &mut self.folk;
            assert!(places.restore(row, |d| note.goes(T, d)));
            if places.place(number).is_some() {
                texts.insert(number, text);
            }
        }
        assert!((1..=self.folk.places.highest()).filter_map(|n| self.folk.places.place(n)).all(|r| !self.folk.note.goes(T, r.by)), "who goes brought nothing, from the start on");
        for s in events {
            let day = (s.event.occurred / DAY) as u32;
            for n in named::places(&s).into_iter().filter(|n| *n != 0 && !self.folk.note.goes(T, s.event.device)) {
                assert!(self.folk.places.used(n, s.event.device, day), "an event that nobody can explain");
            }
        }
        // what was in memory is lost, unless the save that was cut off lasted
        let (there, _) = self.all();
        self.kept.extend(self.waits.drain(..).filter(|w| there.contains_key(&w.0)));
    }
    /// All events in the store with the texts of their places, and all names: who brought them.
    fn all(&mut self) -> (Events, Vec<u32>) {
        let (mut names, mut by, mut events) = (BTreeMap::new(), vec![], vec![]);
        let mut name = |n: &Named| {
            let text = String::from_utf8(n.bytes.to_vec()).unwrap();
            assert!(names.insert(n.number, text.clone()).is_none_or(|t| t == text), "one number, two places");
            by.push(n.by);
        };
        for row in self.c.rows().to_vec() {
            let bytes = self.c.read(&mut self.d, &row, &mut vec![0; row.len as usize]).unwrap().to_vec();
            let b = Body::open(&bytes).unwrap();
            events.extend(inside(&b).iter().map(|e| e.saved.event));
            b.places().for_each(|p| name(&p.unwrap()));
        }
        let (mut b, mut join) = ([0; PAGE], Join::default());
        for page in self.log.pages() {
            for (_, e) in self.log.read(&mut self.d, page, &mut b).unwrap() {
                match e {
                    Entry::Event(s) if page >= self.c.sealed() => events.push(s.event),
                    Entry::Named(p) => join.add(&p).iter().for_each(|(_, n)| name(n)),
                    _ => {}
                }
            }
        }
        let text = |n: &u32| if *n == 0 { String::new() } else { names.get(n).cloned().unwrap_or("?".into()) };
        (events.iter().map(|e| (e.seq, (e.device, [text(&e.body[0]), text(&e.body[1])]))).collect(), by)
    }
    /// The store against the plain list: nothing of those who stay is missing or without its name.
    fn check(&mut self) {
        let (events, _) = self.all();
        for (seq, (device, places)) in &self.kept {
            if self.folk.note.goes(T, *device) || self.asked.contains(device) && !self.folk.note.hidden(T, *device) {
                continue;
            }
            let said = places.map(|p| if p == 0 { String::new() } else { text(p) });
            assert_eq!(events.get(seq), Some(&(*device, said)), "event {seq}");
        }
        assert!(events.keys().all(|s| self.kept.contains_key(s)));
    }
    fn event(&mut self, device: u32, places: [u32; 2]) {
        // the caller's part of "out of view at once"; and later the device has another number
        if self.folk.note.hidden(T, device) || self.asked.contains(&device) {
            return;
        }
        if let Some(mark) = self.folk.places.reserve(4, 200) {
            self.folk.mark = mark;
            self.folk.places.reserved(mark);
        }
        let (up, w, day) = (self.up(), Writer::new(1, T, true, &Kind::ALL), (self.now / DAY) as u32);
        let mut body = [0; BODY];
        for (place, to) in places.into_iter().zip(&mut body).filter(|p| p.0 != 0) {
            let f = &mut self.folk;
            let key = f.key(place);
            let Given::Number { number, save, instead } = f.places.number(placenum::Kind::Name, &key, device, day) else { panic!("no number") };
            f.texts.remove(&instead);
            f.texts.insert(number, text(place));
            if save && !self.i.name(&w, &self.folk.named(T, number).unwrap(), up) {
                self.folk.places.refused(number);
                return;
            }
            *to = number;
        }
        self.seq += 1;
        let kind = if places[1] == 0 { Kind::Flow } else { Kind::Name };
        let e = Event { kind, schema: 1, clock: Clock::Network, start: self.log.opened(), seq: self.seq, occurred: self.now, device, body };
        // a flow has one place; its second number would be a port
        if self.i.take(&w, &e.write(), up) == Taken::Kept {
            self.waits.push((self.seq, (device, places)));
        }
    }
    fn some(&mut self) {
        let device = FIRST + 1 + self.r.below(8) as u32;
        // some places are of all, some come back after weeks, some are one device's own
        let one = |r: &mut Rng| if r.below(3) == 0 { 1 + r.below(30) as u32 } else { device * 100 + r.below(8) as u32 };
        let second = if self.r.below(3) == 0 { one(&mut self.r) } else { 0 };
        let first = one(&mut self.r);
        self.event(device, [first, second]);
    }
    /// What HPSF does when it is full in the middle of a step (`Fs::run`): what the step put there is as if it had never been, unless the step had made it last.
    /// **The note and the keys do not lie on that volume, so what was done to them stays.** Then the same step again, by the same keeper.
    fn undo(&mut self, was: (BTreeMap<world::Slot, Page>, BTreeMap<world::Slot, Page>), open: bool) {
        self.folk.power.cut.set(None);
        if self.d.under.lasts == was.1 {
            self.d.under.now = was.0;
        } else {
            self.d.under.now = self.d.under.lasts.clone();
        }
        self.undone[usize::from(open)] += 1;
        if open {
            *self.c = Cat::open(&mut self.d, 90_000, None).unwrap();
            let up = self.up();
            self.keeper = Keeper::new(&[T], &[(1, T)], &mut self.log, &self.c, up).unwrap().after(&self.keeper);
        }
    }
    fn work(&mut self) -> Result<(), Trouble<(), (), ()>> {
        for _ in 0..100_000 {
            let was = (self.full && self.folk.power.cut.get().is_some_and(|c| c.0 < 64)).then(|| (self.d.under.now.clone(), self.d.under.lasts.clone()));
            let mut p = Parts { intake: &mut *self.i, log: &mut self.log, chapters: &mut *self.c, place: &mut self.d, people: &mut self.folk };
            let mut w = Work { round: self.desk.0.memory(), came: &mut self.desk.1, numbers: &mut self.desk.2 };
            let did = match self.keeper.step(self.now - self.started, Some(self.now), &mut p, &mut w) {
                // A save that the round asked for had failed, and the keeper clears the log before it saves again. It goes on when the next save is due.
                Err(Trouble::Log(LogError::Unfinished)) if self.full && was.is_none() => {
                    self.waited += 1;
                    return Ok(());
                }
                Err(e) if self.full => {
                    let Some(was) = was else { panic!("once more, without a cause: {e:?}") };
                    self.undo(was, e.open());
                    continue;
                }
                did => did?,
            };
            match did {
                Did::Saved(_) => self.kept.extend(self.waits.drain(..)),
                Did::Nothing | Did::Waits => return Ok(()),
                _ => {}
            }
        }
        panic!("it never ends");
    }
}

/// Five weeks of a home, and then the owner erases two devices.
fn before() -> Home {
    let mut h = Home::new();
    for n in 0..160 {
        h.now += 5 * 3_600_000;
        (0..5).for_each(|_| h.some());
        h.work().unwrap();
        if n == 70 {
            h.start(3_600_000);
        }
    }
    h.now += 61_000;
    h.work().unwrap();
    h.check();
    h
}
/// Three weeks more. The owner asks on the first day for one device, and for the other one a day later, when the round of the first may be under way.
fn after(h: &mut Home, mut failed: impl FnMut(&mut Home)) {
    for n in 0..60 {
        for (at, d) in LEAVE.into_iter().enumerate() {
            // until the page says yes
            while n == 3 * at && !h.folk.note.hidden(T, d) && h.folk.save(h.folk.note.ask(T, d, Some(h.now)).unwrap()).is_err() {
                failed(h);
            }
            if n == 3 * at {
                h.asked.push(d);
            }
        }
        h.now += 9 * 3_600_000;
        (0..4).for_each(|_| h.some());
        for _ in 0..4 {
            h.now += 61_000;
            if h.work().is_err() {
                failed(h);
            }
        }
    }
}
fn at_the_end(h: &mut Home) {
    h.folk.power.cut.set(None);
    for _ in 0..40 {
        h.now += 61_000;
        h.some();
        h.work().unwrap();
    }
    assert!(!h.folk.note.open() && h.folk.note.all().count() == 0, "{:?}", h.folk.asked());
    h.check();
    let (events, by) = h.all();
    assert!(events.values().all(|e| !LEAVE.contains(&e.0)) && by.iter().all(|b| !LEAVE.contains(b)));
    let gone = Goes(LEAVE.map(|d| (T, d)).into());
    let ((theirs, others), logs) = (on_the_disk(&mut h.d, &gone), in_old_logs(&mut h.d, &gone, RING));
    assert_eq!((theirs, logs), (0, 0), "no key opens anything about them, in no page that was ever written");
    assert!(others > 0);
    let noted = |d: u32| h.folk.disk.iter().flatten().any(|b| b.windows(4).any(|w| w == d.to_le_bytes()));
    assert!(!LEAVE.into_iter().any(noted), "the note has forgotten them too");
    assert!(h.folk.texts.values().all(|t| !LEAVE.iter().any(|d| t.starts_with(&format!("place-{d}")))));
}

#[test]
fn two_devices_leave_and_the_power_goes_at_any_write() {
    let first = before();
    let gone = Goes(LEAVE.map(|d| (T, d)).into());
    let whole = {
        let mut h = first.copy();
        assert!(on_the_disk(&mut h.d, &gone).0 > 100 && in_old_logs(&mut h.d, &gone, RING) > 100, "the search finds what is there");
        let from = h.folk.power.done.get();
        after(&mut h, |_| panic!("nothing fails"));
        let n = h.folk.power.done.get() - from;
        assert!(h.folk.forgets == 2, "a round for each: {}", h.folk.forgets);
        at_the_end(&mut h);
        n
    };
    let (next, cut) = (AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(4, usize::from).min(8) {
            s.spawn(|| {
                let first = before();
                loop {
                    let i = next.fetch_add(1, Relaxed);
                    if i >= 2 * whole {
                        return;
                    }
                    let mut h = first.copy();
                    let mut r = Rng(i as u64);
                    h.folk.power.cut.set(Some((i / 2, i % 2 == 0)));
                    let mut cuts = 0;
                    after(&mut h, |h| {
                        cuts += 1;
                        cut.fetch_add(1, Relaxed);
                        h.start([1_000, 8 * DAY][r.below(2) as usize]);
                        // others go on at once, before the table has forgotten
                        (0..12).for_each(|_| h.some());
                        // up to twice more, soon after
                        if cuts < 3 {
                            h.folk.power.cut.set(Some((r.below(40) as usize, r.below(2) == 0)));
                        }
                    });
                    assert!(cuts > 0);
                    at_the_end(&mut h);
                }
            });
        }
    });
    println!("{whole} writes, each cut in two ways, {cut:?} cuts in all");
}

/// The store on a volume that is full at any write while two devices leave.
#[test]
fn two_devices_leave_and_the_volume_is_full_at_any_write() {
    let first = before();
    let whole = {
        let mut h = first.copy();
        let from = h.folk.power.done.get();
        after(&mut h, |_| panic!("nothing fails"));
        h.folk.power.done.get() - from
    };
    let (next, again, opened, waited) = (AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(4, usize::from).min(8) {
            s.spawn(|| {
                let first = before();
                loop {
                    let i = next.fetch_add(1, Relaxed);
                    if i >= whole {
                        return;
                    }
                    let mut h = first.copy();
                    h.full = true;
                    h.folk.power.cut.set(Some((i, false)));
                    // the page that the owner waits for is not on this volume: it is asked again
                    after(&mut h, |h| h.folk.power.cut.set(None));
                    again.fetch_add(h.undone[0], Relaxed);
                    opened.fetch_add(h.undone[1], Relaxed);
                    waited.fetch_add(h.waited, Relaxed);
                    assert!(h.waited <= 1, "it waits once at most");
                    at_the_end(&mut h);
                    // and the power goes once more at the end: what is on the disk says the same
                    h.start(1_000);
                    at_the_end(&mut h);
                }
            });
        }
    });
    println!("{whole} writes, {again:?} steps done again, {opened:?} with the list opened again, {waited:?} waited for the next save");
    assert!(again.into_inner() > 0 && opened.into_inner() > 0);
}
