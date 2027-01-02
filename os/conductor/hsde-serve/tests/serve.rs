// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The whole service on a simulated disk with a real cipher. What an answer must be is counted beside it, by plain code over a plain list.
#[path = "../../hsde-store/tests/world/mod.rs"]
mod world;
use hsde_query::*;
use hsde_serve::*;
use hsde_store::catalogue::Catalogue;
use hsde_store::intake::*;
use hsde_store::keeper::{self, Did, People, Trouble, Work};
use hsde_store::named::{Named, What as Sort};
use hsde_store::round::Gone;
use hsde_store::segment::COLUMNS;
use hsde_trust::{Caller, No, Policy, Role};
use std::collections::{BTreeMap, BTreeSet};
use world::{nothing, Disk, On, Power, Ring, Rng, Room};

const EPOCH: u64 = 1_700_000_000_000;
const DAY: u64 = 86_400_000;
const DOOR: u8 = 7;
const SETUP: Setup = Setup { tenants: &[1, 2], sources: &[(1, 1), (2, 2)], door: DOOR, policy: Policy::NOBODY, ring: 60, room: 90_000, pages: 100_000 };
const ANNA: Caller = Caller { tenant: 1, person: 5, role: Role::Admin };
const TEXT: &[u8] = b"a.example";

/// A place belongs to the device in its hundreds, and nobody else uses it.
#[derive(Clone, Default)]
struct Folk {
    asks: BTreeMap<(u16, u32), u64>,
    goes: BTreeMap<(u16, u32), u64>,
    done: BTreeSet<(u16, u32)>,
    began: Option<u64>,
    open: bool,
    mark: u64,
}
impl Folk {
    fn erase(&mut self, tenant: u16, device: u32, at: u64) {
        self.asks.insert((tenant, device), at);
        self.mark += 1;
    }
}
impl Gone for Folk {
    fn device(&self, tenant: u16, device: u32) -> bool {
        self.goes.contains_key(&(tenant, device))
    }
    fn place(&self, tenant: u16, number: u32) -> bool {
        self.device(tenant, number / 100)
    }
}
impl People for Folk {
    type Error = ();
    fn named(&self, tenant: u16, number: u32) -> Option<Named<'_>> {
        (!self.place(tenant, number)).then_some(Named { number, what: Sort::Name, by: number / 100, shared: false, bytes: TEXT })
    }
    fn asked(&self) -> keeper::Asked {
        keeper::Asked { since: self.asks.values().chain(self.goes.values()).min().copied(), began: self.began, open: self.open }
    }
    fn begin(&mut self, now: Option<u64>) -> Result<(), ()> {
        (self.goes, self.began, self.open) = (std::mem::take(&mut self.asks), now, true);
        Ok(())
    }
    fn keep(&mut self, _: u16, _: u32) {}
    fn forget(&mut self) {}
    fn done(&mut self) -> Result<(), ()> {
        self.done.extend(std::mem::take(&mut self.goes).into_keys());
        self.open = false;
        self.mark += 1;
        Ok(())
    }
}
impl Erased for Folk {
    fn erased(&self, tenant: u16, out: &mut [u32]) -> Option<usize> {
        let all: Vec<u32> = self.asks.keys().chain(self.goes.keys()).filter(|k| k.0 == tenant).map(|k| k.1).collect();
        out.get_mut(..all.len())?.copy_from_slice(&all);
        Some(all.len())
    }
    fn mark(&self) -> u64 {
        self.mark
    }
}

type In = Intake<64>;
type S = Service<'static, Disk, Ring, Folk, 64, 400>;
type Bring = Box<dyn FnMut(u64, &mut In, &mut Folk)>;
/// The time goes on by a millisecond a step; `bring` gets the number of the step.
struct Way {
    up: u64,
    steps: u64,
    bring: Bring,
    until: u64,
    /// The clock says so much more.
    ahead: u64,
}
impl Around<Folk, 64> for Way {
    fn now(&mut self) -> Now {
        self.up += 1;
        Now { up: self.up, wall: Some(EPOCH + self.up + self.ahead) }
    }
    fn bring(&mut self, i: &mut In, f: &mut Folk) {
        self.steps += 1;
        (self.bring)(self.steps, i, f);
    }
    fn waits(&mut self) -> bool {
        self.steps < self.until
    }
}
fn way(up: u64, bring: impl FnMut(u64, &mut In, &mut Folk) + 'static) -> Way {
    Way { up, steps: 0, bring: Box::new(bring), until: u64::MAX, ahead: 0 }
}

struct Mem {
    bytes: Vec<u8>,
    block: Box<hsde_store::segment::Columns>,
    table: Vec<Group>,
    best: Vec<Group>,
    values: Vec<Value>,
    events: Vec<Option<hsde_store::segment::Numbered>>,
    pairs: Vec<Pair>,
    gone: Vec<u32>,
}
impl Mem {
    fn new(table: usize) -> Mem {
        Mem { bytes: vec![0xee; 400_000], block: Box::new([[7; hsde_store::pack::BLOCK]; COLUMNS]), table: vec![Group::default(); table], best: vec![Group::default(); 400], values: vec![Value::default(); 9_000], events: vec![Some(nothing()); 40], pairs: vec![Pair::default(); 9_000], gone: vec![9; 4] }
    }
    fn all(&mut self) -> Memory<'_> {
        Memory { bytes: &mut self.bytes, block: &mut self.block, table: &mut self.table, best: &mut self.best, values: &mut self.values, events: &mut self.events, pairs: &mut self.pairs, gone: &mut self.gone }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Plain {
    tenant: u16,
    device: u32,
    place: u32,
    at: u64,
    seq: u64,
    kind: Kind,
}
struct Home {
    s: Option<S>,
    power: Power,
    up: u64,
    /// Of each tenant's source.
    seq: [u64; 2],
    all: Vec<Plain>,
    r: Rng,
}
fn record(start: u32, p: &Plain) -> [u8; RECORD] {
    let mut body = [0; BODY];
    body[0] = p.place;
    Event { kind: p.kind, schema: 1, clock: Clock::Network, start, seq: p.seq, occurred: p.at, device: p.device, body }.write()
}
fn writer(tenant: u16) -> Writer {
    Writer::new(tenant as u8, tenant, true, &Kind::ALL)
}
impl Home {
    fn new(seed: u64) -> Home {
        let power = Power::default();
        let place = On { under: Disk { power: power.clone(), short: true, ..Disk::default() }, keys: Ring { power: power.clone(), ..Ring::default() } };
        let mut h = Home { s: None, power, up: 0, seq: [0; 2], all: vec![], r: Rng(seed) };
        h.open(place, Folk::default());
        h
    }
    fn open(&mut self, place: On, folk: Folk) {
        let round = Box::leak(Box::new(Room::new()));
        let work = Work { round: round.memory(), came: vec![0; 9_000].leak(), numbers: vec![0; 27_000].leak() };
        let setup = Setup { policy: Policy::standard(), ..SETUP };
        let now = Now { up: self.up, wall: Some(EPOCH + self.up) };
        self.s = Some(Service::open(setup, Box::leak(Box::new(In::new())), Box::leak(Box::new(Catalogue::empty())), work, place, folk, now).ok().unwrap());
    }
    fn s(&mut self) -> &mut S {
        self.s.as_mut().unwrap()
    }
    fn now(&self) -> Now {
        Now { up: self.up, wall: Some(EPOCH + self.up) }
    }
    fn plain(&mut self, kind: Kind) -> Plain {
        let (tenant, device) = (1 + self.r.below(4) as u16 / 3, 1 + self.r.below(9) as u32);
        let seq = self.seq[usize::from(tenant) - 1] + 1;
        Plain { tenant, device, place: device * 100 + self.r.below(8) as u32, at: EPOCH + self.up, seq, kind }
    }
    fn event(&mut self) {
        let p = self.plain(Kind::Flow);
        let f = &self.s().people;
        if [&f.asks, &f.goes].iter().any(|m| m.contains_key(&(p.tenant, p.device))) || f.done.contains(&(p.tenant, p.device)) {
            return;
        }
        self.seq[usize::from(p.tenant) - 1] = p.seq;
        let (start, up) = (self.s().start(), self.up);
        if self.s().intake().take(&writer(p.tenant), &record(start, &p), up) == Taken::Kept {
            self.all.push(p);
        }
    }
    /// Until there is nothing to do now.
    fn work(&mut self) {
        for _ in 0..100_000 {
            let now = self.now();
            match self.s().turn(now) {
                Turn::Did(Did::Nothing | Did::Waits) => return,
                Turn::Did(_) | Turn::Opened => {}
                t => panic!("{t:?}"),
            }
        }
        panic!("it never ends");
    }
    fn days(&mut self, n: u64, each: u64) {
        for _ in 0..n {
            self.up += DAY;
            (0..each).for_each(|_| self.event());
            // a round writes one chapter anew a minute
            for _ in 0..15 {
                self.up += 61_000;
                self.work();
            }
        }
    }
    /// What a tenant should see: nothing of those who are erased.
    fn seen(&mut self, tenant: u16) -> Vec<Plain> {
        let f = self.s().people.clone();
        let gone = |p: &Plain| [&f.asks, &f.goes].iter().any(|m| m.contains_key(&(tenant, p.device))) || f.done.contains(&(tenant, p.device));
        self.all.iter().filter(|p| p.tenant == tenant && !gone(p)).copied().collect()
    }
    /// Ask, with what comes in meanwhile.
    fn ask<'m>(&mut self, who: &Caller, q: &Question, m: &'m mut Mem, bring: impl FnMut(u64, &mut In, &mut Folk) + 'static) -> (Result<Reply<'m>, Refused<hsde_store::seal::SealedError<(), ()>>>, u64) {
        let mut w = way(self.up, bring);
        let got = self.s().ask(who, q, [3, 4], m.all(), &mut w);
        self.up = w.up;
        (got, w.steps)
    }
}
const BY_PLACE: Count = Count { by: [Some(Field::Device), Some(Field::Body(0)), None], sum: None, distinct: None, order: Order::Key };
const ALWAYS: Which = Which { from: 0, to: u64::MAX, kinds: &[Kind::Flow], tests: &[] };
const COUNT: Question = Question { what: What::Count(BY_PLACE), which: ALWAYS, tables: &[] };
fn counted(r: &Reply) -> BTreeMap<(u32, u32), u64> {
    let Rows::Groups(g) = r.rows else { panic!() };
    g.iter().map(|g| ((g.key[0] as u32, g.key[1] as u32), g.count)).collect()
}
fn plainly(all: &[Plain]) -> BTreeMap<(u32, u32), u64> {
    all.iter().fold(BTreeMap::new(), |mut m, p| {
        *m.entry((p.device, p.place)).or_default() += 1;
        m
    })
}
fn no(_: u64, _: &mut In, _: &mut Folk) {}

/// Months of it: with questions, devices that are erased at any moment of them, and the same answer as the plain list each time.
#[test]
fn the_answers_are_right_through_months() {
    let (mut began_again, mut left) = (0, 0);
    for seed in 0..6 {
        let mut h = Home::new(seed);
        let mut m = Mem::new(200);
        for month in 0..8 {
            h.days(9 + seed, 12);
            let who = Caller { tenant: 1 + month as u16 % 2, ..ANNA };
            // somebody is erased in the middle of a question
            let (at, device) = (1 + h.r.below(20), 1 + h.r.below(9) as u32);
            let erase = month % 3 == 1;
            let now = EPOCH + h.up;
            let bring = move |n, _: &mut In, f: &mut Folk| if erase && n == at && !f.done.contains(&(who.tenant, device)) && !f.goes.contains_key(&(who.tenant, device)) { f.erase(who.tenant, device, now) };
            let (got, _) = h.ask(&who, &COUNT, &mut m, bring);
            let r = got.unwrap();
            began_again += r.again;
            assert_eq!(counted(&r), plainly(&h.seen(who.tenant)), "{seed} {month}");
            assert!(r.answer.lost == 0 && r.answer.damaged == 0);

            let (got, _) = h.ask(&who, &Question { what: What::List, ..COUNT }, &mut m, no);
            let Rows::Events(list) = got.unwrap().rows else { panic!() };
            let newest: Vec<u64> = list.iter().map(|e| e.unwrap().saved.event.seq).collect();
            let want: Vec<u64> = h.seen(who.tenant).iter().rev().map(|p| p.seq).take(40).collect();
            assert!(newest == want && !want.is_empty());

            let (from, within) = (EPOCH + h.up - 5 * DAY, 2 * DAY);
            let pairs = What::Pairs { first: Side { kinds: &[Kind::Flow], tests: &[] }, within };
            let (got, _) = h.ask(&who, &Question { what: pairs, which: Which { from, ..ALWAYS }, tables: &[] }, &mut m, no);
            let Rows::Pairs(list) = got.unwrap().rows else { panic!() };
            let all = h.seen(who.tenant);
            let want = all.iter().filter(|b| b.at >= from && all.iter().any(|a| a.device == b.device && a.at < b.at && b.at - a.at <= within)).count();
            assert_eq!(list.len(), want);
        }
        let f = &h.s().people;
        left += f.done.len();
    }
    assert!(began_again > 3 && left > 6, "{began_again} {left}");
}

/// An alert that comes while a long question runs lasts before the question is over, as soon as without one.
#[test]
fn saving_goes_before_asking() {
    let mut h = Home::new(1);
    h.days(150, 12);
    let mut m = Mem::new(200);
    let start = h.s().start();
    let want = plainly(&h.seen(1));
    let (power, alert) = (h.power.clone(), Plain { tenant: 1, seq: h.seq[0] + 1, ..h.plain(Kind::Detection) });
    let (mut before, mut lasted) = (0, None);
    let (tell, told) = std::sync::mpsc::channel();
    let (got, steps) = h.ask(&ANNA, &COUNT, &mut m, move |n, i, _| {
        if n == 21 {
            before = power.done.get();
            assert_eq!(i.take(&writer(1), &record(start, &alert), 1), Taken::Kept);
        }
        if n > 21 && lasted.is_none() && power.done.get() > before {
            lasted = Some(n);
            tell.send(n).unwrap();
        }
    });
    let r = got.unwrap();
    assert_eq!(counted(&r), want);
    assert_eq!((told.try_recv(), r.again), (Ok(22), 0), "in the same step");
    assert!(steps > 60, "{steps}");
    // the power goes right after the answer
    let (mut place, folk) = h.s.take().unwrap().close();
    place.under.now = place.under.lasts.clone();
    h.open(place, folk);
    let alerts = Question { what: What::List, which: Which { kinds: &[Kind::Detection], ..ALWAYS }, tables: &[] };
    assert_eq!(h.ask(&ANNA, &alerts, &mut m, no).0.unwrap().answer.events, 1);
}

#[test]
fn why_there_is_no_answer() {
    let mut h = Home::new(2);
    h.days(40, 12);
    let mut m = Mem::new(200);
    // it changes each time
    let (got, steps) = h.ask(&ANNA, &COUNT, &mut m, |_, _, f| f.mark += 1);
    assert_eq!((got.err(), steps), (Some(Refused::Busy), 1 + u64::from(AGAIN)));
    // three times, and then not any more
    let (got, _) = h.ask(&ANNA, &COUNT, &mut m, |n, _, f| f.mark += u64::from(n <= 3));
    assert_eq!(got.unwrap().again, 3);
    // nobody waits
    let mut w = Way { until: 5, ..way(h.up, no) };
    assert_eq!(h.s().ask(&ANNA, &COUNT, [3, 4], m.all(), &mut w).err(), Some(Refused::Left));
    assert_eq!(w.steps, 5);
    // the door
    let viewer = Caller { role: Role::Viewer, ..ANNA };
    let names = Which { kinds: &[Kind::Name], ..ALWAYS };
    let asked = [
        (Question { which: names, ..COUNT }, No::Role),
        (Question { what: What::Pairs { first: Side { kinds: &[Kind::Name], tests: &[] }, within: 5 }, ..COUNT }, No::Role),
        (Question { what: What::Pairs { first: Side { kinds: &[], tests: &[] }, within: 5 }, ..COUNT }, No::Question),
        (Question { which: Which { kinds: &[], ..ALWAYS }, ..COUNT }, No::Question),
        (Question { what: What::Pairs { first: Side { kinds: &[Kind::Flow], tests: &[] }, within: 5 }, which: Which { kinds: &[], ..ALWAYS }, tables: &[] }, No::Question),
    ];
    for (q, why) in asked {
        assert_eq!(h.ask(&viewer, &q, &mut m, no).0.err(), Some(Refused::No(why)));
    }
    // a list that is not full has no empty rows
    let day = Question { what: What::List, which: Which { from: EPOCH + h.up - DAY, ..ALWAYS }, tables: &[] };
    let r = h.ask(&ANNA, &day, &mut m, no).0.unwrap();
    assert!(matches!(r.rows, Rows::Events(l) if l.len() as u64 == r.answer.events && (1..40).contains(&l.len())));
    // more people go than there is room for: never an answer that may have one of them in it
    let now = EPOCH + h.up;
    (1..=5).for_each(|d| h.s().people.erase(1, d, now));
    assert_eq!(h.ask(&ANNA, &COUNT, &mut m, no).0.err(), Some(Refused::Erased));
    // the other tenant is not touched by that, and sees only its own
    let bob = Caller { tenant: 2, ..ANNA };
    let want = plainly(&h.seen(2));
    assert_eq!(counted(&h.ask(&bob, &COUNT, &mut m, no).0.unwrap()), want);
}

#[test]
fn many_groups_take_more_passes() {
    let mut h = Home::new(3);
    h.days(60, 12);
    let want = plainly(&h.seen(1));
    assert!(want.len() > 60);
    let mut took = BTreeSet::new();
    for table in [100, 50, 30, 16, 12] {
        let mut m = Mem::new(table);
        let r = h.ask(&ANNA, &COUNT, &mut m, no).0.unwrap();
        assert_eq!(counted(&r), want);
        took.insert(r.passes);
    }
    assert!(took.contains(&1) && took.len() > 3, "{took:?}");
    let groups = Some(Refused::Stop(Stop::Groups));
    assert_eq!(h.ask(&ANNA, &COUNT, &mut Mem::new(2), no).0.err(), groups, "not without end");
    assert_eq!(h.ask(&ANNA, &COUNT, &mut Mem { best: vec![], ..Mem::new(16) }, no).0.err(), groups);
    // also with the number of different values
    let how = Count { by: [Some(Field::Device), None, None], distinct: Some(Field::Body(0)), ..BY_PLACE };
    let mut m = Mem::new(200);
    let Rows::Groups(g) = h.ask(&ANNA, &Question { what: What::Count(how), ..COUNT }, &mut m, no).0.unwrap().rows else { panic!() };
    assert!(g.iter().all(|g| g.distinct == want.keys().filter(|k| u64::from(k.0) == g.key[0]).count() as u64));
    // and not for more pages than allowed
    let (place, folk) = h.s.take().unwrap().close();
    h.open(place, folk);
    let (got, _) = h.ask(&ANNA, &Question { which: Which { from: 1, to: 2, ..ALWAYS }, ..COUNT }, &mut m, no);
    assert_eq!(got.unwrap().answer.rows, 0);
}

#[test]
fn a_budget_of_pages() {
    let mut h = Home::new(4);
    h.days(60, 12);
    let (place, folk) = h.s.take().unwrap().close();
    let round = Box::leak(Box::new(Room::new()));
    let work = Work { round: round.memory(), came: vec![0; 9_000].leak(), numbers: vec![0; 27_000].leak() };
    let setup = Setup { policy: Policy::standard(), pages: 5, ..SETUP };
    h.s = Some(Service::open(setup, Box::leak(Box::new(In::new())), Box::leak(Box::new(Catalogue::empty())), work, place, folk, h.now()).ok().unwrap());
    let mut m = Mem::new(200);
    let got = h.ask(&ANNA, &COUNT, &mut m, no).0;
    assert!(matches!(got, Err(Refused::Stop(Stop::Pages(n))) if n > 5), "{:?}", got.err());
}

/// The disk fails for a while, everywhere. The store rests, opens its list anew where it has to, and nothing that it kept is lost.
#[test]
fn the_disk_fails_and_comes_back() {
    let (mut down, mut failed, mut refused) = (0, 0, 0);
    for at in 0..90 {
        let mut h = Home::new(5);
        h.days(13, 12);
        let now = EPOCH + h.up;
        h.s().people.erase(1, 4, now);
        h.power.cut.set(Some((at, at % 2 == 0)));
        for _ in 0..400 {
            h.up += if h.power.cut.get().is_some_and(|c| c.0 == 0) { 100 } else { 3_600_000 };
            if h.r.below(5) == 0 {
                h.event();
            }
            let now = h.now();
            match h.s().turn(now) {
                Turn::Failed(t) => {
                    failed += 1;
                    // it does not try again before the time
                    let soon = Now { up: now.up + REST - 1, ..now };
                    assert_eq!(h.s().turn(soon), Turn::Rests);
                    if h.s().health(None).down {
                        assert!(t.open() || matches!(t, Trouble::Chapters(_)));
                        down += 1;
                        refused += usize::from(h.ask(&ANNA, &COUNT, &mut Mem::new(200), no).0.err() == Some(Refused::Down));
                    }
                    if failed % 3 == 0 {
                        break;
                    }
                }
                Turn::Rests => assert!(h.s().health(None).failed > 0),
                _ => {}
            }
        }
        h.power.cut.set(None);
        h.up += 120_000;
        h.work();
        let health = h.s().health(None);
        assert!(!health.down && health.waiting == 0);
        h.days(20, 3);
        assert_eq!(h.s().health(None).failed, 0);
        assert!(h.s().people.done.contains(&(1, 4)));
        let want = plainly(&h.seen(1));
        assert_eq!(counted(&h.ask(&ANNA, &COUNT, &mut Mem::new(200), no).0.unwrap()), want, "{at}");
    }
    assert!(down > 10 && failed > down && refused == down, "{down} {failed} {refused}");
}

/// Everybody asks while nothing can be saved. The records that find no room must not stop the store later: a loss under the door's source belongs to no tenant.
#[test]
fn records_that_find_no_room() {
    let mut h = Home::new(6);
    h.days(3, 12);
    h.power.cut.set(Some((0, false)));
    let (mut unrecorded, mut roles) = (0, 0);
    for minute in 0..3 {
        for person in 0..8 {
            for _ in 0..30 {
                let role = if minute == 2 { Role::Viewer } else { Role::Admin };
                let q = Question { which: Which { kinds: &[Kind::Name], ..ALWAYS }, ..COUNT };
                match h.ask(&Caller { person, role, tenant: 1 + person as u16 % 2 }, &q, &mut Mem::new(20), no).0 {
                    Err(Refused::No(No::Unrecorded)) => unrecorded += 1,
                    Err(Refused::No(No::Role)) => roles += 1,
                    _ => {}
                }
            }
        }
        h.up += 61_000;
    }
    assert!(unrecorded > 100 && roles > 100);
    assert_eq!(h.s().health(None).missed, roles, "counted, as no record says it");
    h.power.cut.set(None);
    h.up += 120_000;
    h.work();
    h.days(30, 3);
    let want = plainly(&h.seen(1));
    let mut m = Mem::new(200);
    let r = h.ask(&ANNA, &COUNT, &mut m, no).0.unwrap();
    assert_eq!((counted(&r), r.answer.lost, r.answer.lost_undated), (want, 0, 0));
    assert_eq!(h.s().health(None).failed, 0);
}

/// A question runs while the chapters that it reads go for their age, and while the disk fails at that.
#[test]
fn the_list_changes_under_a_question() {
    for fails in [false, true] {
        let mut h = Home::new(8);
        h.days(60, 12);
        let (ahead, mut m) = (400 * DAY, Mem::new(200));
        h.up += DAY / 12;
        let up = h.up;
        h.s().confirm(up, EPOCH + up + ahead);
        if fails {
            h.power.cut.set(Some((0, false)));
        }
        let mut w = Way { ahead, ..way(h.up, no) };
        let got = h.s().ask(&ANNA, &COUNT, [3, 4], m.all(), &mut w);
        if fails {
            assert_eq!(got.err(), Some(Refused::Down));
            assert!(h.s().health(None).down);
            // opening the list only reads: the disk still takes nothing, and that stays to be seen
            for n in 2..5 {
                let at = |up| Now { up, wall: Some(EPOCH + up + ahead) };
                assert_eq!(h.s().turn(at(w.up + n * 2 * REST)), Turn::Opened);
                // nothing to do without the time is no success either
                let idle = Now { wall: None, ..at(w.up + n * 2 * REST) };
                assert!(matches!(h.s().turn(idle), Turn::Did(Did::Nothing | Did::Worked | Did::Waits)));
                assert_eq!(h.s().health(None).failed, n as u32 - 1);
                assert!(matches!(h.s().turn(at(w.up + n * 2 * REST + 1)), Turn::Failed(_)));
                assert_eq!(h.s().health(None).failed, n as u32);
            }
            h.power.cut.set(None);
            let at = Now { up: w.up + 20 * REST, wall: Some(EPOCH + w.up + 20 * REST + ahead) };
            assert_eq!(h.s().turn(at), Turn::Opened);
            assert!(matches!(h.s().turn(at), Turn::Did(Did::Aged(_))));
            assert_eq!(h.s().health(None).failed, 0);
        } else {
            let r = got.unwrap();
            assert!(r.again == 1 && r.answer.older_gone, "{r:?}");
            assert!(counted(&r).values().sum::<u64>() < h.seen(1).len() as u64);
        }
    }
}

/// What the owner is shown, and what the owner says about the clock outlives an opening of the list.
#[test]
fn health_and_the_clock() {
    let mut h = Home::new(7);
    h.days(20, 12);
    let year = 365 * DAY;
    let now = h.now();
    assert!(!h.s().health(now.wall).doubts && !h.s().health(now.wall).late);
    h.up += DAY / 12;
    let forged = Now { up: h.up, wall: Some(EPOCH + h.up + 2 * year) };
    h.s().turn(forged);
    assert!(h.s().health(None).doubts);
    // the answer is yes; then a change of the list fails
    h.s().confirm(forged.up, EPOCH + forged.up + 2 * year);
    assert!(!h.s().health(None).doubts);
    let forged = Now { up: forged.up + 3_600_000, wall: Some(EPOCH + forged.up + 3_600_000 + 2 * year) };
    h.power.cut.set(Some((0, false)));
    let t = h.s().turn(forged);
    assert!(matches!(t, Turn::Failed(Trouble::Chapters(_))), "{t:?}");
    h.power.cut.set(None);
    let later = Now { up: forged.up + REST, wall: Some(EPOCH + forged.up + REST + 2 * year) };
    assert_eq!(h.s().turn(later), Turn::Opened);
    h.s().turn(later);
    assert!(!h.s().health(None).doubts, "it was told already");
    // somebody waits for too long
    h.s().people.erase(1, 3, EPOCH);
    assert!(h.s().health(Some(EPOCH + 29 * DAY)).late && !h.s().health(Some(EPOCH + 27 * DAY)).late && !h.s().health(None).late);
}

#[test]
fn a_setup_that_cannot_be() {
    let open = |setup: Setup<'static>| {
        let round = Box::leak(Box::new(Room::new()));
        let work = Work { round: round.memory(), came: &mut [], numbers: &mut [] };
        let place = On { under: Disk::default(), keys: Ring::default() };
        Service::<_, _, _, 64, 400>::open(setup, Box::leak(Box::new(In::new())), Box::leak(Box::new(Catalogue::empty())), work, place, Folk::default(), Now { up: 0, wall: None }).err()
    };
    assert_eq!(open(SETUP), None);
    for setup in [Setup { door: 1, ..SETUP }, Setup { door: 8, ..SETUP }, Setup { tenants: &[1], ..SETUP }, Setup { tenants: &[], sources: &[], ..SETUP }] {
        assert_eq!(open(setup), Some(Closed::Setup));
    }
}

/// A program and the service, with nothing between them but bytes. Somebody is erased between two pieces of an answer.
#[test]
fn a_program_asks_in_bytes() {
    use hsde_serve::message::{ask, more, read, response, Kept, OneRow, Request, Response, Why, LEAST};
    let mut h = Home::new(9);
    h.days(60, 12);
    let (mut m, mut b, mut rows) = (Mem::new(200), [0; 2_000], [(0, 0); 20]);
    // somebody was erased before, so the mark is not the first one
    let at = EPOCH + h.up;
    h.s().people.erase(2, 3, at);
    // from a table: odd devices only
    let odd: Vec<(u32, u32)> = (1..10).step_by(2).map(|d| (d, 1)).collect();
    let tables = [Table { field: Field::Device, rows: &odd }];
    let tests = [Test { field: Field::Joined(0), low: 1, high: 1, not: false }];
    let q = Question { which: Which { tests: &tests, ..ALWAYS }, tables: &tables, ..COUNT };
    let n = ask(5, &q, &mut b).unwrap();
    let Some(Request::Ask { id, question }) = read(&b[..n], &mut rows) else { panic!() };
    let want = plainly(&h.seen(1).into_iter().filter(|p| p.device % 2 == 1).collect::<Vec<_>>());
    let reply = h.ask(&ANNA, &question.question(), &mut m, no).0.unwrap();
    let kept = Kept::new(reply, ANNA, id, h.up);
    let (mut got, mut first, mut out) = (BTreeMap::new(), 0, [0; LEAST + 200]);
    loop {
        let (mark, up) = (h.s().people.mark, h.up);
        let n = kept.piece(&ANNA, 5, first, mark, up, &mut out).unwrap();
        let Some(Response::Piece(p)) = response(&out[..n]) else { panic!() };
        got.extend(p.rows().map(|r| match r {
            OneRow::Group(g) => ((g.key[0] as u32, g.key[1] as u32), g.count),
            r => panic!("{r:?}"),
        }));
        let Some(next) = p.next() else { break };
        let Some(Request::More { id: 5, first: f }) = read(&more(5, next), &mut rows) else { panic!() };
        first = f;
    }
    assert!(got == want && want.len() > 20);
    let at = EPOCH + h.up;
    h.s().people.erase(1, 3, at);
    let (mark, up) = (h.s().people.mark, h.up);
    assert_eq!(kept.piece(&ANNA, 5, 4, mark, up, &mut out), Err(Why::Gone));
}
