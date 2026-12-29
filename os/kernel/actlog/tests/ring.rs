// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The record on a store that loses its power in every write, refuses, breaks and is changed by somebody else.
use heqk_actlog::*;

const APART: u32 = 4;

#[derive(Clone)]
struct Flash {
    blocks: Vec<[u8; BLOCK]>,
    /// Writes until the power goes. The last one is torn, and so are its neighbours of the front.
    left: Option<u32>,
    /// It takes nothing.
    broken: bool,
    writes: u32,
    x: u8,
}
impl Flash {
    fn new(blocks: usize) -> Self {
        Flash { blocks: vec![[0; BLOCK]; blocks], left: None, broken: false, writes: 0, x: 1 }
    }
}
impl Store for &mut Flash {
    fn blocks(&self) -> u32 {
        self.blocks.len() as u32
    }
    fn read(&mut self, block: u32, out: &mut [u8; BLOCK]) -> bool {
        *out = self.blocks[block as usize];
        true
    }
    fn write(&mut self, block: u32, data: &[u8; BLOCK]) -> bool {
        if self.broken || self.left == Some(0) {
            return false;
        }
        self.writes += 1;
        if let Some(n) = &mut self.left {
            *n -= 1;
            if *n == 0 {
                self.x = self.x.wrapping_mul(31).wrapping_add(7);
                let x = self.x;
                if block < 2 * APART {
                    let from = (block / APART * APART) as usize;
                    self.blocks[from..from + APART as usize].iter_mut().for_each(|b| b.iter_mut().for_each(|b| *b ^= x | 1));
                } else {
                    let half = usize::from(x) * 2;
                    self.blocks[block as usize][..half].copy_from_slice(&data[..half]);
                }
                return false;
            }
        }
        self.blocks[block as usize] = *data;
        true
    }
}

/// The test looks at it while the ring has it.
struct Seen<'a>(&'a std::cell::RefCell<Flash>);
impl Store for Seen<'_> {
    fn blocks(&self) -> u32 {
        self.0.borrow_mut().blocks.len() as u32
    }
    fn read(&mut self, b: u32, out: &mut [u8; BLOCK]) -> bool {
        (&mut *self.0.borrow_mut()).read(b, out)
    }
    fn write(&mut self, b: u32, d: &[u8; BLOCK]) -> bool {
        (&mut *self.0.borrow_mut()).write(b, d)
    }
}

const SECRET: [u8; 32] = [7; 32];
const T0: u64 = 1_800_000_000;
fn open(f: &mut Flash) -> (Ring<&mut Flash>, Opened) {
    Ring::open(f, &SECRET, [1; 16], APART).unwrap()
}
fn at(s: u64) -> Time {
    Time { up: s, clock: T0 + s, trusted: true }
}
fn act(action: u16) -> Act {
    Act { what: 6, action, target: 70_000, reason: 3, user: Some(1), session: [1, 2, 3, 4], address: [9; 16] }
}
fn all(r: &mut Ring<&mut Flash>) -> Vec<(u64, Entry)> {
    let w = r.window();
    (w.oldest..=w.newest).filter_map(|n| r.page(n)).flat_map(|p| p.entries().map(|(n, e)| (n, *e)).collect::<Vec<_>>()).collect()
}

#[test]
fn a_day() {
    let mut f = Flash::new(12);
    let (mut r, opened) = open(&mut f);
    assert_eq!((opened, r.window()), (Opened::Empty, Window { oldest: 0, newest: 0, gone: 0, lost: 0 }));
    let t = r.begin(act(1), at(0)).unwrap();
    assert!(r.end(t, true, at(5)));
    // the same again within a minute, counted from the last time: one entry
    for s in [20, 79, 138] {
        let t = r.begin(act(1), at(s)).unwrap();
        assert!(r.end(t, s != 79, at(s)));
    }
    let _ = r.begin(act(1), at(198)).unwrap(); // a minute later: another one. Its outcome never comes
    let nobody = Act { user: None, ..act(1) };
    let _ = r.begin(nobody, Time { trusted: false, ..at(199) }).unwrap();
    let want = [
        (0, Entry { act: act(1), first: T0, trusted: true, span: 138, begun: 4, done: 3, failed: 1 }),
        (1, Entry { act: act(1), first: T0 + 198, trusted: true, span: 0, begun: 1, done: 0, failed: 0 }),
        (2, Entry { act: nobody, first: T0 + 199, trusted: false, span: 0, begun: 1, done: 0, failed: 0 }),
    ];
    assert_eq!(all(&mut r), want);
    let (mut r, opened) = open(&mut f);
    assert_eq!((opened, all(&mut r)), (Opened::There, want.to_vec()));
    // what was open before the start stays open: the same act now is another entry
    let t = r.begin(act(1), at(200)).unwrap();
    assert!(r.end(t, true, at(200)));
    assert_eq!(all(&mut r)[..3], want);
    assert_eq!(all(&mut r)[3].1.done, 1);
    // nothing of it can be read in the store
    assert!(!f.blocks.iter().any(|b| b.windows(4).any(|w| w == [1, 2, 3, 4] || w == [9; 4])));
}

/// The ring goes round. The window always says what there is.
#[test]
fn round_and_round() {
    let mut f = Flash::new(2 * APART as usize + 3);
    let (mut r, _) = open(&mut f);
    for n in 0..200u64 {
        let t = r.begin(act(n as u16), at(n)).unwrap();
        assert!(r.end(t, true, at(n)));
        let w = r.window();
        assert_eq!((w.newest, w.oldest, w.gone, w.lost), (n / 8, (n / 8).saturating_sub(2), (n / 8).saturating_sub(2), 0));
        let there = all(&mut r);
        assert_eq!(there.iter().map(|e| e.0).collect::<Vec<_>>(), (w.oldest * 8..=n).collect::<Vec<_>>());
        assert!(there.iter().all(|(n, e)| e.act.action == *n as u16 && e.done == 1));
        assert_eq!((r.page(w.newest + 1), w.oldest > 0 && r.page(w.oldest - 1).is_some()), (None, false));
        if n % 7 == 0 {
            let before = there;
            r = open(&mut f).0;
            assert_eq!((all(&mut r), r.window()), (before, w));
        }
    }
}

/// The power goes in every single write. Everything that `begin` returned as written is there afterwards, and every outcome
/// that `end` returned as written.
#[test]
fn power_cut_in_every_write() {
    let mut cuts = 0;
    for cut in 1.. {
        let mut f = Flash::new(2 * APART as usize + 3);
        f.x = cut as u8;
        f.left = Some(cut);
        let (mut r, _) = open(&mut f);
        let (mut begun, mut done) = (vec![], vec![]);
        for n in 0..60 {
            match r.begin(act(n), at(n.into())) {
                Ok(t) => {
                    begun.push(n);
                    if !r.end(t, true, at(n.into())) {
                        break;
                    }
                    done.push(n);
                }
                Err(_) => break,
            }
        }
        if begun.len() == 60 && done.len() == 60 {
            break;
        }
        cuts += 1;
        f.left = None;
        let (mut r, opened) = open(&mut f);
        // a cut in the very first write leaves nothing, and that is no damage anybody made
        assert!(opened == Opened::There || begun.is_empty(), "{cut}");
        let there = all(&mut r);
        let oldest = r.window().oldest * 8;
        for n in begun.iter().filter(|n| u64::from(**n) >= oldest) {
            let (number, e) = there.iter().find(|(_, e)| e.act.action == *n).unwrap_or_else(|| panic!("cut {cut}: {n} is gone"));
            assert_eq!((*number, e.begun), (u64::from(*n), 1));
            assert!(e.done == 1 || !done.contains(n), "cut {cut}: the outcome of {n} is gone");
        }
        // and it goes on, with new numbers only
        let last = there.last().map(|e| e.0);
        let t = r.begin(act(999), at(100)).unwrap();
        assert!(r.end(t, false, at(100)));
        let (number, e) = *all(&mut r).last().unwrap();
        assert!(Some(number) > last && e.act.action == 999 && e.failed == 1);
    }
    assert!(cuts > 120, "{cuts}");
}

/// The store takes nothing for a while.
#[test]
fn a_store_that_fails() {
    let mut f = Flash::new(12);
    f.broken = true;
    let (mut r, _) = open(&mut f);
    let Err(NotWritten(Some(t))) = r.begin(act(0), at(0)) else { panic!() };
    assert!(!r.end(t, true, at(0)) && !r.tick(at(60), None));
    for n in 1..8 {
        assert!(matches!(r.begin(act(n), at(60)), Err(NotWritten(Some(_)))));
    }
    // no room in memory either
    assert_eq!(r.begin(act(8), at(60)), Err(NotWritten(None)));
    assert!(!r.note(act(9), at(60)));
    assert_eq!(r.window().lost, 2);
    drop(r);
    // a ring whose store works again writes what it has in memory
    let mut f = Flash::new(12);
    struct Sometimes<'a>(&'a mut Flash, &'a std::cell::Cell<bool>);
    impl Store for Sometimes<'_> {
        fn blocks(&self) -> u32 {
            12
        }
        fn read(&mut self, b: u32, out: &mut [u8; BLOCK]) -> bool {
            (&mut *self.0).read(b, out)
        }
        fn write(&mut self, b: u32, d: &[u8; BLOCK]) -> bool {
            self.1.get() && (&mut *self.0).write(b, d)
        }
    }
    let on = std::cell::Cell::new(false);
    let (mut r, _) = Ring::open(Sometimes(&mut f, &on), &SECRET, [1; 16], APART).unwrap();
    let Err(NotWritten(Some(t))) = r.begin(act(0), at(0)) else { panic!() };
    assert!(!r.end(t, true, at(1)));
    on.set(true);
    assert!(r.tick(at(60), None));
    drop(r);
    let there = all(&mut open(&mut f).0);
    assert_eq!((there.len(), there[0].1.done), (1, 1));
}

/// An outcome that comes after its page was closed is an entry of its own.
#[test]
fn a_late_outcome() {
    let mut f = Flash::new(12);
    let (mut r, _) = open(&mut f);
    let slow = r.begin(act(0), at(0)).unwrap();
    let mut tickets = vec![];
    for n in 1..9 {
        tickets.push(r.begin(act(n), at(0)).unwrap());
    }
    assert!(r.end(slow, false, at(30)));
    assert!(r.end(tickets.pop().unwrap(), true, at(30)));
    let there = all(&mut r);
    let (n, late) = there[9];
    assert_eq!((n, late.act.what, late.act.user, late.begun, late.done, late.failed), (9, OUTCOME, Some(0), 0, 0, 1));
    assert_eq!((there[0].1.failed, there[8].1.done), (0, 1));
}

/// Strangers: at most two writes of the store and one page in a minute, and the rest is counted.
#[test]
fn a_flood() {
    let mut f = Flash::new(2 * APART as usize + 64);
    let (mut r, _) = open(&mut f);
    let (mut there, mut tries) = (0, 0u32);
    for s in 1..=3600u64 {
        for n in 0..40u32 {
            tries += 1;
            there += u32::from(r.note(Act { target: s as u32 * 40 + n, user: None, ..act(1) }, at(s)));
        }
        assert!(r.tick(at(s), None));
    }
    let w = r.window();
    assert_eq!(w.lost + there, tries);
    assert!((55..=62).contains(&w.newest), "{w:?}");
    // one address that tries all the time is one entry
    let before = all(&mut r).len();
    for s in 3601..=7200 {
        assert!(r.note(act(7), at(s)) && r.tick(at(s), None));
    }
    let now = all(&mut r);
    assert_eq!((now.len(), now.last().unwrap().1.begun, now.last().unwrap().1.span), (before + 1, 3600, 3599));
    drop(r);
    assert!((100..=62 * 2 + 62).contains(&f.writes), "{}", f.writes);
}

/// Old entries go, one page a minute, and only by a clock that is trusted.
#[test]
fn too_old() {
    let mut f = Flash::new(2 * APART as usize + 20);
    let (mut r, _) = open(&mut f);
    for n in 0..20 {
        let _ = r.begin(act(n), at(u64::from(n) * 100)).unwrap();
    }
    let keep = Some(1000);
    assert!(r.tick(Time { trusted: false, ..at(9_000_000) }, keep));
    assert_eq!(r.window().oldest, 0);
    // pages 0 and 1 are older, one after the other; the open one is not
    let mut up = 9_000_000;
    let mut tick = |r: &mut Ring<&mut Flash>, clock: u64| {
        up += 60;
        assert!(r.tick(Time { up, clock: T0 + clock, trusted: true }, keep));
        r.window().oldest
    };
    assert_eq!([1701, 1701, 2501, 2501].map(|c| tick(&mut r, c)), [1, 1, 2, 2]);
    assert_eq!(all(&mut r).iter().map(|e| e.0).collect::<Vec<_>>(), [16, 17, 18, 19]);
    r = open(&mut f).0;
    assert_eq!(r.window(), Window { oldest: 2, newest: 2, gone: 2, lost: 0 });
    // then the open one too, also from both of its places
    assert_eq!([2901, 2901, 2901].map(|c| tick(&mut r, c)), [2, 3, 3]);
    assert_eq!(all(&mut r), []);
    drop(r);
    let (r, _) = open(&mut f);
    assert_eq!(r.window().newest, 3);
    drop(r);
    let gone = f.clone();
    for b in 0..f.blocks.len() {
        // whatever of the newest is damaged, no old entry comes back
        f.blocks[b] = [1; BLOCK];
        assert_eq!(all(&mut open(&mut f).0), [], "{b}");
        f = gone.clone();
    }
}

/// Somebody changes the store, or takes blocks of it.
#[test]
fn a_store_in_other_hands() {
    let mut f = Flash::new(12);
    let (mut r, _) = open(&mut f);
    for n in 0..25 {
        let t = r.begin(act(n), at(n.into())).unwrap();
        r.end(t, true, at(n.into()));
    }
    let good = all(&mut r);
    drop(r);
    let store = f.clone();
    for bit in 0..BLOCK * 8 {
        f.blocks[9][bit / 8] ^= 1 << (bit % 8);
        let mut r = open(&mut f).0;
        assert_eq!((r.page(1), r.page(0).is_some(), r.page(2).is_some()), (None, true, true), "{bit}");
        f.blocks[9] = store.blocks[9];
    }
    // a page in another place, with another secret, of another ring
    f.blocks.swap(8, 9);
    let mut r = open(&mut f).0;
    assert_eq!((r.page(0), r.page(1)), (None, None));
    f = store.clone();
    for (secret, id) in [([8; 32], [1; 16]), (SECRET, [2; 16])] {
        assert_eq!(Ring::open(&mut f, &secret, id, APART).unwrap().1, Opened::Damaged);
    }
    // the newest page is gone: said, and it goes on behind what is left. The number of the lost page stays free
    for block in [0, APART as usize] {
        f.blocks[block] = [0; BLOCK];
    }
    let (mut r, opened) = open(&mut f);
    assert_eq!((opened, all(&mut r)), (Opened::Damaged, good[8..24].to_vec()));
    let _ = r.begin(act(77), at(100)).unwrap();
    assert_eq!((all(&mut r).last().unwrap().0, r.page(3)), (32, None));
    // given away
    assert!(r.erase());
    assert_eq!((all(&mut r), r.window().newest), (vec![], 0));
    assert!(f.blocks.iter().all(|b| *b == [0; BLOCK]));
    assert_eq!(open(&mut f).1, Opened::Empty);
}

#[test]
fn too_small() {
    for (blocks, apart, good) in [(2, 1, false), (3, 1, false), (4, 1, true), (9, 4, false), (10, 4, true), (10, 0, false), (10, u32::MAX, false)] {
        assert_eq!(Ring::open(&mut Flash::new(blocks), &SECRET, [1; 16], apart).is_some(), good, "{blocks} {apart}");
    }
}

/// Anything in any order, with power cuts in between, next to a list of what was promised.
#[test]
fn anything_in_any_order() {
    let (mut cuts, mut seen, mut expired) = (0, 0, 0);
    for seed in 1..=400u64 {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut next = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 20) % n
        };
        let mut f = Flash::new(2 * APART as usize + 2 + next(6) as usize);
        let (mut now, mut action, mut oldest) = (0, 0u16, 0);
        // the number of each act that was said to be written, and whether its outcome was too
        let mut promised: Vec<(u16, u64, bool)> = vec![];
        for _ in 0..12 {
            f.x = next(256) as u8;
            f.left = (next(3) > 0).then(|| 1 + next(30) as u32);
            let (mut r, _) = open(&mut f);
            let mut late: Vec<(Ticket, usize)> = vec![];
            for _ in 0..next(40) {
                now += next(50);
                match next(8) {
                    0..=3 => {
                        action += 1;
                        if let Ok(t) = r.begin(act(action), at(now)) {
                            let number = r.window().newest;
                            promised.push((action, number, false));
                            if next(4) == 0 {
                                late.push((t, promised.len() - 1));
                            } else if r.end(t, true, at(now)) {
                                promised.last_mut().unwrap().2 = true;
                            }
                        }
                    }
                    4 => {
                        action += 1;
                        r.note(act(action), at(now));
                    }
                    5 => {
                        if let Some((t, i)) = late.pop() {
                            let same = promised[i].1 == r.window().newest;
                            promised[i].2 |= r.end(t, true, at(now)) && same;
                        }
                    }
                    6 => {
                        r.tick(at(now), Some(2_000));
                    }
                    _ => {
                        r.tick(at(now), None);
                    }
                }
            }
            drop(r);
            cuts += u32::from(f.left == Some(0));
            f.left = None;
            let (mut r, _) = open(&mut f);
            let w = r.window();
            assert!(w.oldest >= oldest, "seed {seed}: old pages came back");
            expired += w.oldest - oldest;
            oldest = w.oldest;
            let there = all(&mut r);
            assert!(there.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1.act.action < w[1].1.act.action || w[1].1.act.what == OUTCOME || w[0].1.act.what == OUTCOME));
            for (action, page, done) in promised.iter().filter(|p| p.1 >= oldest) {
                let e = there.iter().find(|(_, e)| e.act.action == *action && e.act.what != OUTCOME);
                let Some((number, e)) = e else { panic!("seed {seed}: {action} of page {page} is gone, {w:?}") };
                assert!(number / 8 == *page && e.begun == 1 && (!done || e.done == 1), "seed {seed}: {action}");
                seen += 1;
            }
        }
    }
    assert!(cuts > 1000 && seen > 20_000 && expired > 1000, "{cuts} {seen} {expired}");
}

/// What goes into the same entry, and what does not.
#[test]
fn the_same_and_not_the_same() {
    let mut f = Flash::new(12);
    let (mut r, _) = open(&mut f);
    let t = r.begin(act(1), at(1000)).unwrap();
    assert!(r.end(t, true, at(1030)));
    assert_eq!(all(&mut r)[0].1.span, 30, "the outcome came later");
    // the clock was put back, or is not trusted any more
    let _ = r.begin(act(1), at(500)).unwrap();
    let _ = r.begin(act(1), Time { trusted: false, ..at(501) }).unwrap();
    let there = all(&mut r);
    assert_eq!(there.iter().map(|(_, e)| (e.first - T0, e.trusted, e.begun)).collect::<Vec<_>>(), [(1000, true, 1), (500, true, 1), (501, false, 1)]);
}

/// An entry counts up to 65,535, and the next one goes on.
#[test]
fn a_full_counter() {
    let mut f = Flash::new(12);
    let (mut r, _) = open(&mut f);
    for _ in 0..=u16::MAX {
        assert!(r.note(act(1), at(10)));
    }
    assert!(r.tick(at(60), None));
    assert_eq!(all(&mut r).iter().map(|(_, e)| e.begun).collect::<Vec<_>>(), [u16::MAX, 1]);
}

/// One ticket stands for several acts of a kind. Each outcome that comes after its page was closed is an entry with its own time.
#[test]
fn late_outcomes_stay_apart() {
    let mut f = Flash::new(12);
    let (mut r, _) = open(&mut f);
    let t = r.begin(act(0), at(0)).unwrap();
    assert_eq!(r.begin(act(0), at(1)).unwrap(), t);
    for n in 1..9 {
        let _ = r.begin(act(n), at(2)).unwrap();
    }
    assert!(r.end(t, true, at(5)) && r.end(t, false, at(9)));
    let late: Vec<_> = all(&mut r).into_iter().filter(|(_, e)| e.act.what == OUTCOME).map(|(_, e)| (e.first - T0, e.done, e.failed)).collect();
    assert_eq!(late, [(5, 1, 0), (9, 0, 1)]);
}

/// Pages from a time without a clock are as old as the first page behind them that knows.
#[test]
fn pages_without_a_clock() {
    let mut f = Flash::new(2 * APART as usize + 40);
    let (mut r, _) = open(&mut f);
    let none = |s: u64| Time { up: s, clock: s, trusted: false };
    let mut n = 0;
    let mut fill = |r: &mut Ring<&mut Flash>, time: Time, count: usize| {
        for _ in 0..count {
            n += 1;
            let _ = r.begin(act(n), time).unwrap();
        }
    };
    fill(&mut r, none(5), 12 * 8);
    // nobody knows how old they are
    for m in 1..5 {
        assert!(r.tick(at(1_000_000 + 60 * m), Some(1000)));
    }
    assert_eq!(r.window().oldest, 0);
    fill(&mut r, at(1_001_000), 8);
    // new entries without a clock behind old ones with one: the page is not old
    fill(&mut r, none(9), 4);
    for m in 1..40 {
        assert!(r.tick(at(1_001_500 + m), Some(1000)));
    }
    assert_eq!(r.window().oldest, 0);
    for m in 1..40 {
        assert!(r.tick(at(1_002_100 + 60 * m), Some(1000)));
    }
    assert_eq!(all(&mut r).iter().map(|(_, e)| e.first).collect::<Vec<_>>(), [9; 4]);
    // an outcome under another clock does not make the entry look younger
    let t = r.begin(act(500), at(1_005_000)).unwrap();
    assert!(r.end(t, true, Time { trusted: false, ..at(9_000_000_000) }));
    assert_eq!(all(&mut r).last().unwrap().1.span, 0);
}

/// A read that fails once says nothing about what is there: nothing is written, and nothing deleted.
#[test]
fn a_failed_read_changes_nothing() {
    struct Once<'a>(&'a mut Flash, std::rc::Rc<std::cell::Cell<Option<u32>>>);
    impl Store for Once<'_> {
        fn blocks(&self) -> u32 {
            self.0.blocks.len() as u32
        }
        fn read(&mut self, b: u32, out: &mut [u8; BLOCK]) -> bool {
            self.1.get() != Some(b) && (&mut *self.0).read(b, out)
        }
        fn write(&mut self, b: u32, d: &[u8; BLOCK]) -> bool {
            (&mut *self.0).write(b, d)
        }
    }
    let mut f = Flash::new(16);
    let (mut r, _) = open(&mut f);
    for n in 0..20 {
        let _ = r.begin(act(n), at(u64::from(n))).unwrap();
    }
    drop(r);
    let before = f.blocks.clone();
    for b in [0, APART].into_iter().chain(2 * APART..16) {
        let bad = std::rc::Rc::new(std::cell::Cell::new(Some(b)));
        assert!(Ring::open(Once(&mut f, bad), &SECRET, [1; 16], APART).is_none(), "{b}");
    }
    let bad = std::rc::Rc::new(std::cell::Cell::new(None));
    let mut r = Ring::open(Once(&mut f, bad.clone()), &SECRET, [1; 16], APART).unwrap().0;
    bad.set(Some(2 * APART));
    assert!(r.tick(at(1_000_000), Some(1000)));
    assert_eq!((r.window().oldest, r.page(0)), (0, None));
    bad.set(None);
    assert!(r.page(0).is_some());
    drop(r);
    assert!(f.blocks == before);
}

/// Somebody kept blocks and puts them back.
#[test]
fn older_blocks_put_back() {
    let grow = |f: &mut Flash, from: u16, to: u16| {
        let (mut r, _) = open(f);
        for n in from..to {
            let _ = r.begin(act(n), at(n.into())).unwrap();
        }
    };
    let fronts = [0, APART as usize];
    let mut f = Flash::new(2 * APART as usize + 32);
    grow(&mut f, 0, 3);
    let kept = fronts.map(|b| f.blocks[b]);
    grow(&mut f, 3, 100);
    let whole = f.clone();
    // a front block is no page of the ring, although it has the right number
    for k in kept {
        f.blocks[2 * APART as usize] = k;
        let (mut r, opened) = open(&mut f);
        assert_eq!((opened, r.page(0)), (Opened::There, None));
    }
    // and a page of the ring is no front block
    f = whole.clone();
    f.blocks[0] = whole.blocks[2 * APART as usize + 11];
    f.blocks[APART as usize] = [0; BLOCK];
    assert_eq!(open(&mut f).1, Opened::Damaged);
    // the front as it was long ago: the pages behind it are there and say so, and stay
    f = whole.clone();
    for (b, k) in fronts.into_iter().zip(kept) {
        f.blocks[b] = k;
    }
    let (mut r, opened) = open(&mut f);
    assert_eq!((opened, r.window().newest, all(&mut r).len()), (Opened::Damaged, 13, 96));
    let _ = r.begin(act(500), at(500)).unwrap();
    assert!(r.page(12).is_none());
    drop(r);
    // the lost page comes back: the newer one counts, and the gap stays
    f.blocks[APART as usize] = whole.blocks[APART as usize];
    let (mut r, opened) = open(&mut f);
    assert_eq!((opened, r.window().newest, all(&mut r).last().unwrap().1.act.action), (Opened::There, 13, 500));
    drop(r);
    // the first page of all is lost: 0 stays free
    let mut f = Flash::new(12);
    grow(&mut f, 0, 3);
    for b in fronts {
        f.blocks[b] = [3; BLOCK];
    }
    let (r, opened) = open(&mut f);
    assert_eq!((opened, r.window().newest), (Opened::Damaged, 1));
}

/// The full page is in the ring, and the power goes before the next one is written. Also when the ring does not take it.
#[test]
fn between_two_pages() {
    let mut f = Flash::new(12);
    let (mut r, _) = open(&mut f);
    for n in 0..8 {
        assert!(r.note(act(n), at(1)));
    }
    assert!(r.tick(at(60), None));
    assert!(r.note(act(8), at(61))); // closes the page, and is in memory only
    drop(r);
    let (mut r, opened) = open(&mut f);
    assert_eq!((opened, r.window(), all(&mut r).len()), (Opened::There, Window { oldest: 0, newest: 1, gone: 0, lost: 0 }, 8));
    for n in 0..8 {
        let _ = r.begin(act(n), at(100)).unwrap();
    }
    drop(r);
    f.broken = true;
    let shared = std::cell::RefCell::new(f);
    let mut r = Ring::open(Seen(&shared), &SECRET, [1; 16], APART).unwrap().0;
    assert_eq!(r.begin(act(50), at(200)), Err(NotWritten(None)));
    assert!(!r.tick(at(300), None));
    shared.borrow_mut().broken = false;
    assert!(r.tick(at(360), None));
    drop(r);
    let mut f = shared.into_inner();
    assert_eq!(open(&mut f).0.window().lost, 1);
}

/// The newest page is gone from both of its places. What the last full page knows is used.
#[test]
fn without_the_newest_page() {
    let lose = |f: &mut Flash| [0, APART as usize].map(|b| f.blocks[b] = [3; BLOCK]);
    // nothing else is there yet
    let mut f = Flash::new(12);
    let _ = open(&mut f).0.begin(act(1), at(0)).unwrap();
    lose(&mut f);
    assert_eq!(open(&mut f).1, Opened::Damaged);
    // the ring went round, so its last block is not the newest one
    for pages in 6..11 {
        let mut f = Flash::new(2 * APART as usize + 5);
        for n in 0..pages * 8 + 1 {
            let _ = open(&mut f).0.begin(act(n), at(0)).unwrap();
        }
        lose(&mut f);
        assert_eq!(open(&mut f).0.window().newest, u64::from(pages) + 1);
    }
    // Some were too old, and some found no room
    let mut f = Flash::new(2 * APART as usize + 5);
    let (mut r, _) = open(&mut f);
    for n in 0..60 {
        let _ = r.begin(act(n), at(u64::from(n) * 10)).unwrap();
    }
    for n in 0..20 {
        r.note(act(100 + n), at(600));
    }
    assert!(r.tick(at(660), None));
    let lost = r.window().lost;
    assert!(lost > 0);
    assert!(r.tick(at(720), Some(300)) && r.tick(at(780), Some(300)));
    for n in 200..208 {
        let _ = r.begin(act(n), at(800)).unwrap();
    }
    let before = r.window();
    assert!(before.oldest > before.newest - 4, "{before:?}");
    drop(r);
    lose(&mut f);
    let (mut r, opened) = open(&mut f);
    assert_eq!((opened, r.window()), (Opened::Damaged, Window { newest: before.newest + 1, ..before }));
    assert_eq!(all(&mut r).first().map(|e| e.0), Some(before.oldest * 8));
}

/// What was only counted is written too, and kept over a start.
#[test]
fn the_lost_ones_are_written() {
    let mut f = Flash::new(12);
    let (mut r, _) = open(&mut f);
    for n in 0..16 {
        assert!(r.note(act(n), at(60)));
    }
    assert!(r.tick(at(60), None));
    for n in 16..24 {
        assert!(r.note(act(n), at(61)));
    }
    let writes = |r: &mut Ring<&mut Flash>| r.tick(at(120), None);
    assert!(writes(&mut r));
    // the page is full and was turned in this minute already
    for n in 24..32 {
        r.note(act(n), at(121));
    }
    assert!(r.tick(at(180), None));
    for n in 32..60 {
        r.note(act(n), at(181));
    }
    assert!(r.tick(at(240), None));
    let lost = r.window().lost;
    assert!(lost > 0);
    drop(r);
    assert_eq!(open(&mut f).0.window().lost, lost);
    // the full page is written already, and only the number is new
    let mut f = Flash::new(12);
    let (mut r, _) = open(&mut f);
    for n in 0..9 {
        assert!(r.note(act(n), at(60)));
    }
    for n in 9..16 {
        let _ = r.begin(act(n), at(61)).unwrap();
    }
    assert!(!r.note(act(16), at(62)));
    assert!(r.tick(at(120), None));
    drop(r);
    assert_eq!(open(&mut f).0.window().lost, 1);
}

/// The power goes between the note that a page is too old and its deletion. The next start deletes it.
#[test]
fn a_deletion_is_finished() {
    let mut f = Flash::new(2 * APART as usize + 20);
    let (mut r, _) = open(&mut f);
    for n in 0..20 {
        let _ = r.begin(act(n), at(u64::from(n) * 10)).unwrap();
    }
    drop(r);
    f.left = Some(2); // the window is written, and the deletion is not
    let whole = f.blocks[2 * APART as usize];
    let (mut r, _) = open(&mut f);
    r.tick(at(1_000_000), Some(1000));
    assert_eq!(r.window().oldest, 1);
    drop(r);
    f.left = None;
    f.blocks[2 * APART as usize] = whole;
    assert_eq!(open(&mut f).0.window().oldest, 1);
    assert_eq!(f.blocks[2 * APART as usize], [0; BLOCK]);
    assert_ne!(f.blocks[2 * APART as usize + 1], [0; BLOCK]);
}

/// What was deleted is on the store no more, not even sealed: neither in the ring nor in the two front places.
#[test]
fn deleted_is_deleted() {
    let mut f = Flash::new(2 * APART as usize + 6);
    let (mut r, _) = open(&mut f);
    for n in 0..20 {
        let _ = r.begin(act(n), at(u64::from(n))).unwrap();
    }
    drop(r);
    let blocks = |f: &Flash| f.blocks.iter().filter(|b| **b != [0; BLOCK]).copied().collect::<Vec<_>>();
    let before = blocks(&f);
    assert_eq!(before.len(), 4, "two pages in the ring, and the newest one twice");
    let left = |f: &Flash| blocks(f).iter().filter(|b| before.contains(b)).count();
    let f = std::cell::RefCell::new(f);
    let mut r = Ring::open(Seen(&f), &SECRET, [1; 16], APART).unwrap().0;
    for (n, expect) in [2, 1, 0, 0].into_iter().enumerate() {
        assert!(r.tick(at(1_000_000 + 60 * n as u64), Some(1000)));
        let now = left(&f.borrow());
        assert!(now <= expect, "{now} left after {}", n + 1);
    }
    assert_eq!(r.page(r.window().newest).map(|p| p.entries().count()), Some(0));
    drop(r);
    // each front place alone: the older one has nothing of it either
    for other in [0, APART as usize] {
        let mut one = f.borrow().clone();
        one.blocks[other] = [0; BLOCK];
        assert!(all(&mut open(&mut one).0).is_empty(), "{other}");
    }
}

/// What the clock says about age: an entry of a clock that was not trusted has none, and the last time counts, not the first.
#[test]
fn what_is_too_old() {
    let fill = |f: &mut Flash, time: fn(u64) -> Time| {
        let (mut r, _) = open(f);
        for n in 0..8 {
            let t = r.begin(act(n), time(0)).unwrap();
            assert!(r.end(t, true, time(5000)));
        }
        let _ = r.begin(act(9), time(5000)).unwrap();
        assert_eq!(r.window().newest, 1);
    };
    for (time, now, gone) in [(at as fn(u64) -> Time, 5900, 0), (at, 6100, 1), (|s| Time { trusted: false, ..at(s) }, 9_000_000, 0)] {
        let mut f = Flash::new(12);
        fill(&mut f, time);
        assert!(open(&mut f).0.tick(at(now), Some(1000)));
        assert_eq!(open(&mut f).0.window().oldest, gone, "{now}");
    }
    // a damaged page says nothing about its age, and the next one speaks for it
    let mut f = Flash::new(12);
    fill(&mut f, at);
    f.blocks[2 * APART as usize] = [3; BLOCK];
    for (now, gone) in [(5900, 0), (6100, 1)] {
        assert!(open(&mut f).0.tick(at(now), Some(1000)));
        assert_eq!(open(&mut f).0.window().oldest, gone);
    }
}

/// The flash wears out by writing. Without anything new nothing is written, also after everything was deleted.
#[test]
fn nothing_new_writes_nothing() {
    let mut f = Flash::new(12);
    let (mut r, _) = open(&mut f);
    assert!(r.note(act(1), at(60)));
    // an outcome does not shorten an entry when the clock was put back
    let t = r.begin(act(2), at(60)).unwrap();
    assert!(r.end(t, true, at(90)) && r.end(t, true, at(30)));
    assert_eq!(all(&mut r)[1].1.span, 30);
    assert!(r.tick(at(120), None));
    drop(r);
    f.writes = 0;
    let (mut r, _) = open(&mut f);
    for n in 3..100 {
        assert!(r.tick(at(60 * n), None));
    }
    r.note(act(3), at(6000));
    assert!(r.erase() && r.tick(at(6060), None));
    drop(r);
    assert_eq!((f.writes, open(&mut f).1), (12, Opened::Empty));
    let (mut r, _) = open(&mut f);
    let _ = r.begin(act(1), at(0)).unwrap();
    drop(r);
    f.broken = true;
    assert!(!open(&mut f).0.erase());
}

/// The latest version of the page that is being written, put into the ring as well: it is not full, so it does not count there.
#[test]
fn a_front_block_in_the_ring_of_the_newest_page() {
    let mut f = Flash::new(12);
    let (mut r, _) = open(&mut f);
    for n in 0..3 {
        let _ = r.begin(act(n), at(0)).unwrap();
    }
    drop(r);
    for front in [0, APART as usize] {
        f.blocks[2 * APART as usize] = f.blocks[front];
        let (mut r, opened) = open(&mut f);
        assert_eq!((opened, r.window().newest, all(&mut r).len()), (Opened::There, 0, 3));
    }
}

/// Noted, but the full page could not be closed: the number of lost ones reaches the store when it works again.
#[test]
fn a_note_that_found_no_room() {
    let f = std::cell::RefCell::new(Flash::new(12));
    let mut r = Ring::open(Seen(&f), &SECRET, [1; 16], APART).unwrap().0;
    for n in 0..8 {
        let _ = r.begin(act(n), at(0)).unwrap();
    }
    f.borrow_mut().broken = true;
    assert!(!r.note(act(8), at(1)));
    f.borrow_mut().broken = false;
    assert!(r.tick(at(60), None));
    drop(r);
    assert_eq!(open(&mut f.into_inner()).0.window().lost, 1);
}

/// Which entry of a page says how old it is.
#[test]
fn the_age_of_a_page() {
    let none = |s: u64| Time { trusted: false, ..at(s) };
    // (entries, now, deleted): 1000 seconds are kept
    for (n, (times, now, deleted)) in [
        (vec![at(0)], 1000, false), // not older than that, just as old
        (vec![at(0)], 1001, true),
        (vec![at(0), none(5)], 9000, false),                  // written after the old one, and nobody knows when
        (vec![none(9_000_000), at(0)], 1001, true),           // a clock that was wrong before says nothing
        (vec![none(9_000_000), at(0), at(500)], 1400, false), // the last one counts
    ]
    .into_iter()
    .enumerate()
    {
        let mut f = Flash::new(12);
        let (mut r, _) = open(&mut f);
        for (i, t) in times.into_iter().enumerate() {
            let _ = r.begin(act(i as u16), t).unwrap();
        }
        assert!(r.tick(at(now), Some(1000)));
        assert_eq!(r.window().newest, u64::from(deleted), "{n}");
    }
}

/// The ring went round since the last look. The page that was looked at then is behind the window and says nothing about this one.
#[test]
fn it_looks_inside_the_window() {
    let mut f = Flash::new(12);
    let (mut r, _) = open(&mut f);
    let mut n = 0;
    let mut fill = |r: &mut Ring<&mut Flash>, pages: usize, s: u64| {
        for _ in 0..pages * 8 {
            n += 1;
            let _ = r.begin(act(n), at(s)).unwrap();
        }
    };
    fill(&mut r, 2, 0);
    assert!(r.tick(at(100), Some(1000)));
    fill(&mut r, 3, 5000);
    assert_eq!((r.window().oldest, r.window().newest), (1, 4));
    // page 1 is old, and page 2 is not
    assert!(r.tick(at(5060), Some(1000)));
    assert_eq!(r.window().oldest, 2);
    assert!(r.tick(at(5120), Some(1000)));
    assert_eq!(r.window().oldest, 2);
    fill(&mut r, 2, 9000);
    assert_eq!((r.window().oldest, r.window().newest), (3, 6));
    assert!(r.tick(at(9060), Some(4000)));
    assert_eq!(r.window().oldest, 4);
    fill(&mut r, 2, 9100);
    assert!(r.tick(at(9200), Some(4000)));
    assert_eq!(r.window().oldest, 5);
    // after everything was deleted it begins in front again
    assert!(r.erase());
    let _ = r.begin(act(1), at(9300)).unwrap();
    assert!(r.tick(at(9400), Some(50)));
    assert_eq!(r.window().newest, 1);
}
