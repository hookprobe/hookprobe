// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The log on HPSF, on a disk that loses power after every write, and on a store that fails at every step.
use hpsf::sim::{Event as Disk, Fate, Ram, Recorder};
use hpsf::{BlockDev, Fs, FsError, Space};
use hsde_store::intake::*;
use hsde_store::log::*;
use std::collections::BTreeMap;

const DISK: usize = 1024;
const RING: u64 = 6;

struct OnFs<'m, D: BlockDev>(Fs<'m, D>);
impl<D: BlockDev> Store for OnFs<'_, D> {
    type Error = FsError;
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, FsError> {
        Ok(self.0.get(key, out)?.into())
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), FsError> {
        self.0.put(key, page)
    }
    fn commit(&mut self) -> Result<(), FsError> {
        self.0.commit()
    }
}

/// A store in memory that fails at a chosen step, and says so before or after a commit has happened.
#[derive(Default)]
struct Mem {
    lasts: BTreeMap<u64, Page>,
    put: BTreeMap<u64, Page>,
    steps: usize,
    fail: Option<usize>,
    lie: bool,
    undo: bool,
}
impl Mem {
    fn step(&mut self) -> Result<(), &'static str> {
        self.steps += 1;
        if self.fail == Some(self.steps) {
            if self.undo {
                self.put.clear();
            }
            return Err("failed");
        }
        Ok(())
    }
}
impl Store for Mem {
    type Error = &'static str;
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, Self::Error> {
        self.step()?;
        let found = self.put.get(&key).or(self.lasts.get(&key));
        found.map(|p| *out = *p);
        Ok(found.is_some().into())
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), Self::Error> {
        self.step()?;
        self.put.insert(key, *page);
        Ok(())
    }
    fn commit(&mut self) -> Result<(), Self::Error> {
        let r = self.step();
        if r.is_ok() || self.lie {
            self.lasts.append(&mut self.put);
        }
        r
    }
}

fn w(source: u8) -> Writer {
    Writer::new(source, 7 + u16::from(source), source != 3, &[Kind::Flow, Kind::Name, Kind::Action])
}
fn ev(start: u32, seq: u64) -> [u8; RECORD] {
    Event { kind: Kind::Flow, schema: 1, clock: Clock::Own, start, seq, occurred: 5_000 + seq, device: seq as u32, body: [seq as u32; BODY] }.write()
}
fn all<S: Store>(log: &Log, s: &mut S) -> Vec<(u64, Entry)>
where
    S::Error: std::fmt::Debug,
{
    let mut b = [0; PAGE];
    log.pages().flat_map(|p| log.read(s, p, &mut b).unwrap().collect::<Vec<_>>()).collect()
}
fn numbers(e: &[(u64, Entry)]) -> Vec<u64> {
    e.iter().filter_map(|(_, e)| if let Entry::Event(s) = e { Some(s.event.seq) } else { None }).collect()
}

#[test]
fn what_was_saved_is_there_after_a_start() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, RING).unwrap();
    let mut i = Intake::<64>::new();
    assert_eq!((log.save(&mut m, &mut i, 0).unwrap(), m.steps, log.pages()), (0, 1, 0..0), "nothing to save writes nothing");
    i.take(&w(1), &ev(9, 1), 10);
    i.take(&w(3), &ev(9, 3), 20);
    assert_eq!(log.save(&mut m, &mut i, 30).unwrap(), 4);
    assert_eq!(i.waiting(), 0);
    i.take(&w(1), &ev(9, 2), 40);
    assert_eq!(log.save(&mut m, &mut i, 50).unwrap(), 1);
    let mut log = Log::open(&mut m, RING).unwrap();
    assert_eq!(log.opened(), 2);
    let got = all(&log, &mut m);
    let e = |source, seq, received| Entry::Event(Saved { event: Event::read(&ev(9, seq)).unwrap(), source, tenant: 7 + u16::from(source), observed: source != 3, received });
    let loss = Loss { source: 3, why: Why::Missing, count: 2, first: (9, 1), last: (9, 2), from: 20, to: 20 };
    assert_eq!(got, [(1, Entry::Opened(1)), (2, Entry::Loss(loss)), (3, e(1, 1, 10)), (4, e(3, 3, 20)), (5, e(1, 2, 40))]);
    assert_eq!(got[2].1.occurred(), Some(5_001));
    let mut i = Intake::<64>::new();
    i.take(&w(1), &ev(10, 1), 3);
    log.save(&mut m, &mut i, 3).unwrap();
    assert_eq!(all(&log, &mut m)[5..], [(6, Entry::Opened(2)), (7, Entry::Event(Saved { event: Event::read(&ev(10, 1)).unwrap(), source: 1, tenant: 8, observed: true, received: 3 }))]);
    assert_eq!(log.pages(), 0..2, "a start has a page of its own");
}

#[test]
fn a_device_above_its_share_is_in_the_log() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, RING).unwrap();
    let mut i = Intake::<8>::new();
    let who = Writer::new(1, 0x1234, true, &Kind::ALL);
    for n in 1..=9 {
        i.take(&who, &Event { kind: Kind::Name, device: 0xa1b2_c3d4, ..Event::read(&ev(1, n)).unwrap() }.write(), 10 * n);
    }
    assert_eq!(log.save(&mut m, &mut i, 100), Ok(5));
    let got = all(&Log::open(&mut m, RING).unwrap(), &mut m);
    assert_eq!(got[1].1, Entry::Loss(Loss { source: 1, why: Why::TooMany, count: 7, first: (1, 3), last: (1, 9), from: 30, to: 90 }));
    assert_eq!(got[2].1, Entry::Many(Many { tenant: 0x1234, device: 0xa1b2_c3d4, kind: Kind::Name, count: 7, from: 30, to: 90 }));
    assert_eq!((numbers(&got), got.len(), got[2].1.occurred()), (vec![1, 2], 5, None));
}

#[test]
fn a_full_ring_lets_the_oldest_go_and_says_so() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, RING).unwrap();
    let mut i = Intake::<256>::new();
    let mut b = [0; PAGE];
    assert_eq!(log.oldest(&mut m, &mut b).unwrap(), 1);
    for n in 1..=1000u64 {
        i.take(&w(0), &ev(1, n), n);
        if n % 30 == 0 {
            log.save(&mut m, &mut i, n).unwrap();
        }
    }
    let got = all(&log, &mut m);
    assert_eq!(log.pages().count() as u64, RING);
    assert_eq!(numbers(&got), ((991 - got.len() as u64)..=990).collect::<Vec<_>>());
    assert_eq!(got[0].0, log.oldest(&mut m, &mut b).unwrap());
    assert!(got.len() > 5 * PER_PAGE && got.windows(2).all(|x| x[0].0 + 1 == x[1].0));
    assert_eq!(got.last().unwrap().0 + 1, log.next());
    assert_eq!(m.lasts.len() as u64, RING + 1);
}

#[test]
fn a_batch_that_does_not_fit_waits() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, 2).unwrap();
    let mut i = Intake::<64>::new();
    for n in 1..PER_PAGE as u64 {
        i.take(&w(0), &ev(1, n), 0);
    }
    assert_eq!(log.save(&mut m, &mut i, 0), Ok(PER_PAGE), "one page of two");
    for n in 0..=PER_PAGE as u64 {
        i.take(&w(0), &ev(1, 100 + n), 0);
    }
    assert_eq!(log.save(&mut m, &mut i, 0), Err(LogError::Size));
    assert_eq!(i.waiting(), PER_PAGE + 1);
    assert!(matches!(Log::open(&mut Mem::default(), 1), Err(LogError::Size)));
    assert!(matches!(Log::open(&mut m, 3), Err(LogError::Size)), "another length would look in the wrong places");
}

/// The store fails at every step of a series of saves in turn; every event is there once in the end.
#[test]
fn a_save_that_fails_anywhere_is_repeated_without_a_trace() {
    let run = |fail: Option<usize>, lie: bool, undo: bool| {
        let mut m = Mem { fail, lie, undo, ..Mem::default() };
        let mut log = loop {
            if let Ok(l) = Log::open(&mut m, RING) {
                break l;
            }
        };
        let mut i = Intake::<128>::new();
        let (mut n, mut failed) = (0, 0);
        for batch in [3u64, 60, 40, 100, 1, 47, 120, 5] {
            for _ in 0..batch {
                n += 1;
                i.take(&w(0), &ev(1, n), n);
            }
            while log.save(&mut m, &mut i, n).is_err() {
                failed += 1;
                // what comes in between belongs to the next batch
                n += 1;
                i.take(&w(0), &ev(1, n), n);
                assert!(failed < 3);
            }
            // all but the last two pages are kept elsewhere; the second try asks for fewer pages than the first
            log.hold(log.pages().end.saturating_sub(2));
            let mut most = 3;
            while let Err(e) = log.clear(&mut m, most) {
                assert_eq!(e, LogError::Store("failed"));
                assert_eq!(log.save(&mut m, &mut i, n), Err(LogError::Unfinished), "not between the two");
                (failed, most) = (failed + 1, 1);
                assert!(failed < 3);
            }
            // every page that the log says is there can be read
            let (fail, steps) = (m.fail.take(), m.steps);
            all(&log, &mut m);
            (m.fail, m.steps) = (fail, steps);
        }
        while i.waiting() > 0 {
            log.save(&mut m, &mut i, n).unwrap();
        }
        let steps = m.steps;
        m.fail = None;
        let live = all(&log, &mut m);
        let again = Log::open(&mut m, RING).unwrap();
        assert_eq!(live, all(&again, &mut m));
        // of the pages that went, nothing is left but zeros
        let there = m.lasts.iter().filter(|(k, p)| **k > 0 && p.iter().any(|x| *x != 0)).count();
        assert_eq!(there, log.pages().count(), "fail {fail:?} lie {lie} undo {undo}");
        let seen = numbers(&live);
        assert_eq!(seen, (n + 1 - seen.len() as u64..=n).collect::<Vec<_>>(), "fail {fail:?} lie {lie} undo {undo}");
        steps
    };
    let steps = run(None, false, false);
    assert!(steps > 30);
    for at in 1..=steps {
        for (lie, undo) in [(false, false), (true, false), (false, true)] {
            run(Some(at), lie, undo);
        }
    }
}

/// A log on a file system that somebody else holds.
struct Lent<'f, 'm, D: BlockDev>(&'f mut Fs<'m, D>);
impl<D: BlockDev> Store for Lent<'_, '_, D> {
    type Error = FsError;
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, FsError> {
        Ok(self.0.get(key, out)?.into())
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), FsError> {
        self.0.put(key, page)
    }
    fn commit(&mut self) -> Result<(), FsError> {
        self.0.commit()
    }
}

/// HPSF gives old blocks back only when it is asked to, so a small volume is full after a while. Then it is asked, and the same save or
/// clearing is done again. No event is lost by it, also when the power goes between the two.
#[test]
fn a_full_volume_is_not_the_end() {
    const SMALL: usize = 256;
    let mut disk = Ram::new(SMALL);
    Fs::format(&mut disk).unwrap();
    let (mut bits, mut node) = (vec![0u64; Space::words(SMALL as u64)], [0u8; PAGE]);
    let mut fs = Fs::mount(disk, &mut bits, &mut node).unwrap();
    let mut log = Log::open(&mut Lent(&mut fs), RING).unwrap();
    let mut i = Intake::<128>::new();
    let (mut n, mut full) = (0, [0, 0]);
    let mut lasts = vec![];
    for _ in 0..150 {
        for _ in 0..60 {
            n += 1;
            i.take(&w(0), &ev(1, n), n);
        }
        for (what, full) in full.iter_mut().enumerate() {
            log.hold(log.pages().end.saturating_sub(1));
            loop {
                let done = fs.run(|fs| {
                    let s = &mut Lent(fs);
                    let done = if what == 0 { log.save(s, &mut i, n).map(|_| ()) } else { log.clear(s, 1).map(|_| ()) };
                    done.map_err(|e| if let LogError::Store(e) = e { e } else { panic!("{e:?}") })
                });
                if done.is_ok() {
                    break;
                }
                assert_eq!(done, Err(FsError::Full));
                fs.reclaim().unwrap();
                *full += 1;
                // the power goes here
                let (mut bits, mut node) = (vec![0u64; Space::words(SMALL as u64)], [0u8; PAGE]);
                let mut s = OnFs(Fs::mount(fs.dev_mut().clone(), &mut bits, &mut node).unwrap());
                let found = Log::open(&mut s, RING).unwrap();
                assert_eq!(all(&found, &mut s), lasts);
            }
            lasts = all(&log, &mut Lent(&mut fs));
        }
        let got = numbers(&lasts);
        assert_eq!(got, (n + 1 - got.len() as u64..=n).collect::<Vec<_>>());
    }
    assert!(full[0] > 5 && full[1] > 5, "{full:?}");
}

#[test]
fn only_what_is_kept_elsewhere_is_cleared() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, RING).unwrap();
    let mut i = Intake::<256>::new();
    let mut n = 0;
    let mut pages = |log: &mut Log, m: &mut Mem, count: u64| {
        for _ in 0..count * PER_PAGE as u64 {
            n += 1;
            i.take(&w(0), &ev(1, n), n);
            if n % 50 == 0 {
                log.save(m, &mut i, n).unwrap();
            }
        }
    };
    log.hold(0);
    assert_eq!(log.clear(&mut m, 9), Ok(0), "an empty log");
    pages(&mut log, &mut m, 4);
    let before = m.lasts.clone();
    assert_eq!((log.clear(&mut m, 9), log.pages().start), (Ok(0), 0), "the first page is held");
    log.hold(3);
    assert_eq!((log.clear(&mut m, 0), m.lasts == before), (Ok(0), true));
    assert_eq!((log.clear(&mut m, 2), log.pages().start), (Ok(2), 2));
    assert!((1..=2).all(|k| m.lasts[&k] == [0; PAGE]) && (3..=4).all(|k| m.lasts[&k] == before[&k]));
    assert_eq!((log.clear(&mut m, 9), log.clear(&mut m, 9)), (Ok(1), Ok(0)));
    let mut b = [0; PAGE];
    assert!(matches!(log.read(&mut m, 2, &mut b).map(|_| ()), Err(LogError::Damaged)), "it is not there any more");
    // round the ring, and more than there is: the page written last stays, a start finds it
    log.hold(6);
    pages(&mut log, &mut m, 5);
    let (first, last) = (log.pages().start, log.pages().end - 1);
    assert!(first > 3 && last > first);
    log.hold(last + 9);
    assert_eq!((log.clear(&mut m, 99), log.pages()), (Ok(last - first), last..last + 1));
    let mut log = Log::open(&mut m, RING).unwrap();
    assert_eq!(log.pages(), last..last + 1);
    // after a start the page before the new one is the last
    log.hold(last + 1);
    assert_eq!(log.clear(&mut m, 9), Ok(0));
    // not between a save that failed and its repetition
    let mut i = Intake::<8>::new();
    i.take(&w(0), &ev(2, 1), 1);
    m.fail = Some(m.steps + 1);
    assert!(log.save(&mut m, &mut i, 1).is_err());
    assert_eq!(log.clear(&mut m, 9), Err(LogError::Unfinished));
    log.save(&mut m, &mut i, 1).unwrap();
    assert_eq!(log.clear(&mut m, 9), Ok(1));
}

/// A device without a disk has no number for its start: it says 0 each time. Two such starts are not one.
#[test]
fn starts_without_a_number() {
    let mut m = Mem::default();
    for start in 1..=2 {
        let mut log = Log::open(&mut m, RING).unwrap();
        let mut i = Intake::<8>::new();
        for n in 1..=2 {
            assert_eq!(i.take(&w(0), &ev(0, n), n), Taken::Kept);
            assert_eq!(i.take(&w(0), &ev(0, n), n), Taken::Again);
        }
        log.save(&mut m, &mut i, 5).unwrap();
        assert_eq!(log.opened(), start);
    }
    let log = Log::open(&mut m, RING).unwrap();
    let got = all(&log, &mut m);
    assert_eq!(numbers(&got), [1, 2, 1, 2]);
    assert_eq!(got.iter().filter(|(_, e)| matches!(e, Entry::Opened(_))).count(), 2, "the log knows of both");
}

/// Each number in the head and in a page that cannot be true is refused, one at a time.
#[test]
fn numbers_that_cannot_be_true() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, RING).unwrap();
    let mut i = Intake::<64>::new();
    for n in 1..=60 {
        i.take(&w(0), &ev(1, n), n);
    }
    log.save(&mut m, &mut i, 60).unwrap();
    assert_eq!(log.pages(), 0..2);
    let (good, mut b) = (m.lasts.clone(), [0; PAGE]);
    let full = 32 + PER_PAGE * ENTRY;
    assert!(good[&1][full..].iter().chain(&good[&2][32 + 11 * ENTRY..]).all(|x| *x == 0), "the rest of a page is empty");
    let refused = |key: u64, at: usize, v: &[u8]| {
        let mut m = Mem { lasts: good.clone(), ..Mem::default() };
        m.lasts.get_mut(&key).unwrap()[at..at + v.len()].copy_from_slice(v);
        matches!(Log::open(&mut m, RING), Err(LogError::Damaged))
    };
    assert!(refused(0, 0, b"HSDFLOG1"), "another name");
    assert!(refused(0, 16, &2u64.to_le_bytes()), "the oldest page after the newest");
    assert!(refused(0, 24, &RING.to_le_bytes()), "more pages than the ring has");
    assert!(refused(0, 24, &u64::MAX.to_le_bytes()));
    assert!(refused(0, 32, &1u64.to_le_bytes()), "a log without an entry");
    assert!(refused(0, 40, &u32::MAX.to_le_bytes()), "no number left for this start");
    assert!(refused(0, 44, &0u16.to_le_bytes()) && refused(0, 44, &(PER_PAGE as u16 + 1).to_le_bytes()));
    for (at, v) in [(8, 0u64), (8, u64::MAX), (8, 13)] {
        m.lasts.get_mut(&1).unwrap()[at..at + 8].copy_from_slice(&v.to_le_bytes());
        assert!(log.read(&mut m, 0, &mut b).is_err(), "first entry {v}");
        m.lasts = good.clone();
    }
    for n in [0, PER_PAGE as u16 + 1] {
        m.lasts.get_mut(&1).unwrap()[20..22].copy_from_slice(&n.to_le_bytes());
        assert!(log.read(&mut m, 0, &mut b).is_err(), "{n} entries");
        m.lasts = good.clone();
    }
}

/// Every byte of every page and of the head is changed: no panic, and nothing false is given out as an event.
#[test]
fn damage_is_noticed_or_harmless() {
    let mut m = Mem::default();
    let mut log = Log::open(&mut m, RING).unwrap();
    let mut i = Intake::<64>::new();
    i.take(&w(1), &ev(9, 1), 10);
    i.take(&w(3), &ev(9, 3), 20);
    log.save(&mut m, &mut i, 30).unwrap();
    let mut b = [0; PAGE];
    for at in 0..PAGE {
        for bit in [1u8, 128] {
            let good = m.lasts[&0];
            m.lasts.get_mut(&0).unwrap()[at] ^= bit;
            if let Ok(l) = Log::open(&mut m, RING) {
                for p in l.pages().take(8) {
                    let _ = l.read(&mut m, p, &mut b).map(|e| e.count());
                }
            }
            assert!(at < 46 || Log::open(&mut m, RING).is_err(), "byte {at}");
            m.lasts.insert(0, good);
        }
    }
    let fresh = Log::open(&mut m, RING).unwrap();
    // HPSF's own sums find damage first. Here: a changed frame or empty byte of an entry never passes
    for at in [0, 8, 20, 32, 35, 36, 38, 39, 112, 114, 115, 116, 118, 120 + 56, 191] {
        let good = m.lasts[&1];
        m.lasts.get_mut(&1).unwrap()[at] ^= 0x40;
        assert!(fresh.read(&mut m, 0, &mut b).is_err(), "byte {at}");
        m.lasts.insert(1, good);
    }
    assert!(fresh.read(&mut m, 1, &mut b).is_err());
    m.lasts.remove(&1);
    assert!(matches!(fresh.read(&mut m, 0, &mut b).map(|_| ()), Err(LogError::Damaged)));
}

/// The gate: the power goes after every write of a series of saves, with what the drive had not confirmed lost, kept or torn.
/// and pages cleared in between. What is found is always the state after a save or a clearing, never less than the last one confirmed.
#[test]
fn a_power_cut_anywhere_leaves_whole_saves() {
    let mut base = Ram::new(DISK);
    Fs::format(&mut base).unwrap();
    let mut rec = Recorder::new(base);
    // (events recorded when the save was confirmed, what the log then held)
    let mut states = vec![(0usize, vec![])];
    let mut n = 0u64;
    let (mut writes, mut saves, mut cleared) = (0, 0, 0);
    for start in 1..=2u32 {
        let (mut bits, mut node) = (vec![0u64; Space::words(DISK as u64)], [0u8; PAGE]);
        let mut s = OnFs(Fs::mount(&mut rec, &mut bits, &mut node).unwrap());
        let mut log = Log::open(&mut s, RING).unwrap();
        let mut i = Intake::<128>::new();
        for batch in [1u64, 1, 60, 45, 2, 110, 52, 3] {
            for _ in 0..batch {
                n += 1;
                i.take(&w(0), &ev(start, n), n);
            }
            let before = s.0.dev_mut().events.len();
            log.save(&mut s, &mut i, n).unwrap();
            if batch < 4 {
                writes += s.0.dev_mut().events[before..].iter().filter(|e| matches!(e, Disk::Write(..))).count();
                saves += 1;
            }
            states.push((s.0.dev_mut().events.len(), all(&log, &mut s)));
            if batch > 50 {
                log.hold(log.pages().end - 1);
                cleared += log.clear(&mut s, 2).unwrap();
                states.push((s.0.dev_mut().events.len(), all(&log, &mut s)));
            }
        }
    }
    println!("blocks written for a small save, in the middle: {:.1}", writes as f64 / saves as f64);
    assert!(cleared > 5);
    let (rec, states) = (&rec, &states);
    let one = |way: u64| {
        let mut x = 7 + way;
        let mut dice = move || {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            x >> 40
        };
        let mut in_flight_found = 0;
        for cut in 0..=rec.events.len() {
            let sure = states.iter().rposition(|(at, _)| *at <= cut).unwrap();
            let r: Vec<Fate> = (0..rec.events.len()).map(|_| [Fate::Lost, Fate::Kept, Fate::TornHead, Fate::TornTail][dice() as usize % 4]).collect();
            let last = cut.saturating_sub(1);
            let disk = rec.image_at(cut, &|e| match way {
                0 => Fate::Lost,
                1 => Fate::Kept,
                2 if e == last => Fate::TornHead,
                3 if e == last => Fate::TornTail,
                4 if e == last => Fate::Lost,
                2..=4 => Fate::Kept,
                _ => r[e],
            });
            let (mut bits, mut node) = (vec![0u64; Space::words(DISK as u64)], [0u8; PAGE]);
            let mut s = OnFs(Fs::mount(disk, &mut bits, &mut node).unwrap());
            let mut log = Log::open(&mut s, RING).unwrap();
            let got = all(&log, &mut s);
            let which = states[sure..].iter().take(2).position(|(_, want)| *want == got);
            assert!(which.is_some(), "cut {cut} way {way}: neither the save before nor the one under way");
            in_flight_found += which.unwrap();
            if way == 6 {
                // and it goes on from there
                let mut i = Intake::<8>::new();
                i.take(&w(0), &ev(99, 1), 1);
                log.save(&mut s, &mut i, 1).unwrap();
                let after = all(&log, &mut s);
                assert!(matches!(after[after.len() - 2..], [(_, Entry::Opened(_)), (_, Entry::Event(e))] if e.event.start == 99));
            }
        }
        in_flight_found
    };
    let in_flight_found: usize = std::thread::scope(|s| (0..7).map(|way| s.spawn(move || one(way))).collect::<Vec<_>>().into_iter().map(|t| t.join().unwrap()).sum());
    assert!(in_flight_found > 0, "the test reaches the moment in which a save is on the disk and not confirmed");
}
