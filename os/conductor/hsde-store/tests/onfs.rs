// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The whole store on HPSF: the log, the chapters, the list, letting go of what is a year old and a round, on one volume that fills
//! up and loses power. Until this test only the log had run on it; the rest ran on a shelf in memory.
use hpsf::sim::{Fate, Ram, Recorder};
use hpsf::{tree::Change, Block, BlockDev, Fs, FsError, Space};
use hsde_store::catalogue::{Catalogue, Shelf};
use hsde_store::keeper::{Did, Keeper, Parts};
use hsde_store::log::{Entry, Got, Log, Page, Store, PAGE};
use hsde_store::seal::Sealed;
use hsde_store::{place, segment};
use std::collections::BTreeMap;

#[path = "world/year.rs"]
mod made;
use made::*;

const RING: u64 = 512;

/// What a caller writes between the store and the file system: nothing but the numbers of [`place`].
struct OnFs<'f, 'm, D: BlockDev>(&'f mut Fs<'m, D>);
impl<D: BlockDev> Store for OnFs<'_, '_, D> {
    type Error = FsError;
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, FsError> {
        Ok(self.0.get(place::log(key).ok_or(FsError::Key)?, out)?.into())
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), FsError> {
        self.0.put(place::log(key).ok_or(FsError::Key)?, page)
    }
    fn commit(&mut self) -> Result<(), FsError> {
        self.0.commit()
    }
}
impl<D: BlockDev> Shelf for OnFs<'_, '_, D> {
    type Error = FsError;
    fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, FsError> {
        Ok(place::page(thing, page).map_or(Ok(false), |at| self.0.get(at, out))?.into())
    }
    fn put(&mut self, thing: u64, page: u64, _: Option<u16>, from: &Page) -> Result<(), FsError> {
        self.0.put(place::page(thing, page).ok_or(FsError::Key)?, from)
    }
    fn remove(&mut self, thing: u64) -> Result<(), FsError> {
        place::all(thing).map_or(Ok(()), |(from, to)| self.0.delete_keys(from, to))
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, FsError> {
        let Some((_, next)) = place::all(thing) else { return Ok(None) };
        Ok(self.0.next_key(next)?.and_then(place::thing))
    }
    fn commit(&mut self) -> Result<(), FsError> {
        self.0.commit()
    }
}

fn mount<D: BlockDev>(disk: D, held: bool) -> Fs<'static, D> {
    let bits = vec![0; Space::words(disk.blocks())].leak();
    let node: &mut Block = Box::leak(Box::new([0; PAGE]));
    let mut fs = Fs::mount(disk, bits, node).unwrap();
    if held {
        fs.keep_changes(vec![Change::default(); 256].leak());
    }
    fs
}

/// One home. [`Year`] makes its events; the store is the one here.
struct Home<D: BlockDev> {
    y: Year<1024>,
    fs: Fs<'static, D>,
    keys: Marks,
    log: Log,
    c: Box<Catalogue<1024>>,
    keeper: Keeper<'static>,
    full: [u64; 2],
    sealed: u64,
    aged: u64,
}
impl<D: BlockDev> Home<D> {
    fn start(disk: D, held: bool, keys: Marks, y: Year<1024>) -> Self {
        let mut fs = mount(disk, held);
        let mut d = Sealed { under: OnFs(&mut fs), keys };
        let mut log = Log::open(&mut d, RING).unwrap();
        let c = Box::new(Catalogue::open(&mut d, ROOM, Some(y.now)).unwrap());
        let keeper = Keeper::new(&TENANTS_HERE[..1], &SOURCES_HERE[..1], &mut log, &c, y.up()).unwrap();
        let keys = d.keys;
        Home { y, fs, keys, log, c, keeper, full: [0; 2], sealed: 0, aged: 0 }
    }
    /// One step. When the volume says it is full, what the step put is undone, the volume gives its old blocks back, and it is done again.
    fn step(&mut self) -> Did {
        let (up, now) = (self.y.up(), self.y.now);
        for _ in 0..3 {
            let (mut open, mut did) = (false, None);
            let (y, keys, log, c, keeper) = (&mut self.y, &mut self.keys, &mut self.log, &mut self.c, &mut self.keeper);
            let done = self.fs.run(|fs| {
                let mut d = Sealed { under: OnFs(fs), keys: Marks(keys.0) };
                let mut p = Parts { intake: &mut *y.i, log, chapters: &mut **c, place: &mut d, people: &mut y.folk };
                let r = keeper.step(up, Some(now), &mut p, &mut y.m.work());
                // the keys are not on this volume: what was done to them stays done
                keys.0 = d.keys.0;
                r.map(|d| did = Some(d)).map_err(|e| {
                    open = e.open();
                    assert!(format!("{e:?}").contains("Full"), "{e:?}");
                    FsError::Full
                })
            });
            if done.is_ok() {
                let did = did.unwrap();
                match did {
                    Did::Sealed { pages, went } => {
                        assert_eq!(went, 0);
                        self.sealed += pages;
                    }
                    Did::Aged(n) => self.aged += n as u64,
                    _ => {}
                }
                return did;
            }
            self.fs.reclaim().unwrap();
            self.full[usize::from(open)] += 1;
            if open {
                let mut d = Sealed { under: OnFs(&mut self.fs), keys: Marks(self.keys.0) };
                *self.c = Catalogue::open(&mut d, ROOM, Some(now)).unwrap();
                self.keeper = Keeper::new(&TENANTS_HERE[..1], &SOURCES_HERE[..1], &mut self.log, &self.c, up).unwrap().after(&self.keeper);
            }
        }
        panic!("full for good: {} of {} free", self.fs.space().free(), self.fs.dev_mut().blocks());
    }
    fn work(&mut self) {
        while !matches!(self.step(), Did::Nothing | Did::Waits) {}
    }
    /// Once an hour `n` times two events, then everything that is due.
    fn hours(&mut self, hours: u64, n: u64, mut each: impl FnMut(&mut Self)) {
        for _ in 0..hours {
            self.y.now += 3_600_000;
            let day = self.y.up() / DAY_MS;
            (0..n).for_each(|_| self.y.event(day));
            for _ in 0..3 {
                self.y.now += 1_000;
                self.work();
                each(self);
            }
        }
    }
    /// An event that is no alert may wait a minute for its save.
    fn a_minute_later(&mut self) {
        self.y.now += 61_000;
        self.work();
        assert_eq!(self.y.i.waiting(), 0);
    }
    /// The numbers of all events that are there, by device. None is there twice.
    fn there(&mut self) -> BTreeMap<u64, u32> {
        let mut all = BTreeMap::new();
        let mut d = Sealed { under: OnFs(&mut self.fs), keys: Marks(self.keys.0) };
        for row in self.c.rows() {
            let mut bytes = vec![0; row.len as usize];
            for s in hsde_store::chapter::Body::open(self.c.read(&mut d, row, &mut bytes).unwrap()).unwrap().segments() {
                let s = s.unwrap();
                let mut columns = Box::new([[0; hsde_store::pack::BLOCK]; segment::COLUMNS]);
                for b in 0..s.blocks() {
                    s.pick(b, segment::Want::ALL, &mut core::iter::empty(), &mut columns).unwrap().for_each(|e| assert_eq!(all.insert(e.saved.event.seq, e.saved.event.device), None, "twice"));
                }
            }
        }
        for page in self.c.sealed().max(self.log.pages().start)..self.log.pages().end {
            self.log.read(&mut d, page, &mut [0; PAGE]).unwrap().for_each(|(_, e)| match e {
                Entry::Event(s) => assert_eq!(all.insert(s.event.seq, s.event.device), None, "twice"),
                Entry::Loss(l) => panic!("{l:?}"),
                _ => {}
            });
        }
        all
    }
    /// Every block that the volume has is one that the head or the list names: nothing is left behind.
    fn nothing_left_behind(&mut self) {
        let (mut at, mut things) = (0, BTreeMap::<Option<u64>, u64>::new());
        while let Some(k) = self.fs.next_key(at).unwrap() {
            *things.entry(place::thing(k)).or_default() += 1;
            at = k + 1;
        }
        assert!(things.remove(&None).unwrap() <= RING + 1);
        assert_eq!(things.remove(&Some(0)), Some(1), "the head");
        for row in self.c.rows() {
            assert_eq!(things.remove(&Some(row.thing)), Some(row.pages()));
        }
        assert!(things.len() <= 1, "only the list is left: {things:?}");
    }
}

fn year() -> Year<1024> {
    Year::new(1, 8, 8_192)
}
const NEW: Marks = Marks([(1, false); 9]);

/// 400 days on a volume of 32 MB, which is full again and again: what is younger than a year is there, once; somebody who asked is out.
fn four_hundred_days(held: bool) {
    let mut disk = Ram::new(8_192);
    Fs::format(&mut disk).unwrap();
    let mut h = Home::start(disk, held, NEW, year());
    h.hours(200 * 24, 6, |_| {});
    h.a_minute_later();
    let before = h.there();
    assert_eq!(before.keys().copied().collect::<Vec<_>>(), (1..=h.y.seq[1]).collect::<Vec<_>>());
    assert!(before.values().any(|d| *d == GOES));
    h.y.folk.asked = Some(h.y.now);
    h.hours(200 * 24, 6, |_| {});
    assert!(h.y.folk.done.is_some());
    h.a_minute_later();
    let now = h.there();
    assert!(now.values().all(|d| *d != GOES), "out of the chapters and the log");
    // the oldest are gone, and behind the first that stays there is no hole but the events of the device that went
    let first = *now.keys().next().unwrap();
    assert!(h.aged > 0 && first > 1 && *now.keys().last().unwrap() == h.y.seq[1]);
    assert!((first..=h.y.seq[1]).all(|n| now.contains_key(&n) || before.get(&n) == Some(&GOES)));
    h.nothing_left_behind();
    // full in a save, and, where more is written, also in the middle of a chapter
    assert!(h.full[0] > 5 && (held || h.full[1] > 0), "{:?}", h.full);
    println!("held {held}: full {:?}, {} pages sealed, {} chapters, {} events", h.full, h.sealed, h.c.rows().len(), now.len());
}
#[test]
fn four_hundred_days_on_a_small_volume() {
    four_hundred_days(false);
}
#[test]
fn four_hundred_days_with_changes_held() {
    four_hundred_days(true);
}

/// The power goes at any write while the log is sealed and saved. What was saved before is there, once, and the store goes on.
fn power(held: bool) {
    let mut disk = Ram::new(4_096);
    Fs::format(&mut disk).unwrap();
    let mut h = Home::start(disk, held, NEW, year());
    // just before the second chapter is due
    h.hours(13 * 24, 20, |_| {});
    let Home { y, fs, keys, .. } = h;
    let mut h = Home::start(Recorder::new(fs.into_dev()), held, keys, y);
    // after so many writes and flushes, all events up to this one last
    let mut floor = vec![(h.fs.dev_mut().events.len(), h.y.seq[1])];
    h.hours(3 * 24, 20, |h| {
        if h.y.i.waiting() == 0 {
            floor.push((h.fs.dev_mut().events.len(), h.y.seq[1]));
        }
    });
    assert!(h.sealed > 50 && h.c.rows().len() > 1, "{}", h.sealed);
    let (now, seq, end) = (h.y.now, h.y.seq[1], h.fs.dev_mut().events.len());
    let mut r = 9_u64;
    let mut below = |n: u64| {
        r = r.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (r >> 33) % n
    };
    let mut y = year();
    y.folk = std::mem::take(&mut h.y.folk);
    let (mut chapters, mut most) = (std::collections::BTreeSet::new(), 0);
    for i in 0..250 {
        let (cut, seed) = (floor[0].0 + (end - floor[0].0) * i / 250 + below(8) as usize, below(1 << 20));
        let fate = |n: usize| [Fate::Lost, Fate::Kept, Fate::TornHead, Fate::TornTail][((n as u64 * 2_654_435_761 + seed) >> 7) as usize % 4];
        let image = h.fs.dev_mut().image_at(cut.min(end), &fate);
        y.now = now;
        let mut s = Home::start(image, held, Marks(h.keys.0), y);
        let lasts = floor.iter().rev().find(|f| f.0 <= cut).unwrap().1;
        let check = |s: &mut Home<Ram>| {
            let there = s.there();
            let n = there.len() as u64;
            assert!(there.keys().copied().eq(1..=n) && n >= lasts && n <= seq, "after {cut} writes: {n}, at least {lasts}");
            s.nothing_left_behind();
            n
        };
        let n = check(&mut s);
        chapters.insert(s.c.rows().len());
        s.y.now += 1_000;
        s.work();
        assert_eq!(check(&mut s), n, "what it does next loses nothing");
        most = most.max(n - lasts);
        y = s.y;
    }
    assert!(chapters.len() > 1, "the power went before and after a chapter was sealed");
    println!("held {held}: {} writes and flushes, {} events, at most {most} more than promised", end, seq);
}
#[test]
fn the_power_goes_while_it_is_sealed() {
    power(false);
}
#[test]
fn the_power_goes_with_changes_held() {
    power(true);
}

/// These numbers are on disks for good.
#[test]
fn where_each_page_lies() {
    assert_eq!((place::log(0), place::log(32_767), place::log(32_768)), (Some(0), Some(32_767), None));
    assert_eq!((place::page(0, 0), place::page(0, 1), place::page(1, 0)), (Some(32_768), Some(32_769), Some(65_536)));
    assert_eq!((place::page(5, 32_767), place::page(5, 32_768)), (Some(229_375), None));
    let last = place::page(place::THINGS - 1, place::PAGES - 1).unwrap();
    assert_eq!((place::page(place::THINGS, 0), place::all(u64::MAX), last + 1), (None, None, place::END));
    assert_eq!((place::thing(0), place::thing(32_767), place::thing(32_768), place::thing(last)), (None, None, Some(0), Some(place::THINGS - 1)));
    // the last one is a key that HPSF takes
    let mut disk = Ram::new(256);
    Fs::format(&mut disk).unwrap();
    let mut fs = mount(disk, false);
    let page = [7; PAGE];
    Shelf::put(&mut OnFs(&mut fs), place::THINGS - 1, place::PAGES - 1, None, &page).unwrap();
    assert_eq!(Shelf::after(&mut OnFs(&mut fs), 0), Ok(Some(place::THINGS - 1)));
    assert_eq!(Shelf::after(&mut OnFs(&mut fs), place::THINGS - 1), Ok(None));
    assert_eq!(Shelf::put(&mut OnFs(&mut fs), place::THINGS, 0, None, &page), Err(FsError::Key));
}
