// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Every row of the policy, the record behind every right, and real questions of two tenants over one log.
use hsde_query::*;
use hsde_store::intake::*;
use hsde_store::log::*;
use hsde_trust::*;
use std::collections::BTreeMap;

#[derive(Default)]
struct Mem(BTreeMap<u64, Page>);
impl Store for Mem {
    type Error = ();
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, ()> {
        Ok(self.0.get(&key).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
        self.0.insert(key, *page);
        Ok(())
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

type In = Intake<1024>;
const ROLES: [Role; 4] = [Role::Viewer, Role::Analyst, Role::Responder, Role::Admin];
const DOOR: u8 = 7;
const ANNA: Caller = Caller { tenant: 1, person: 5, role: Role::Admin };
const BOB: Caller = Caller { tenant: 2, person: 5, role: Role::Admin };
const FLOWS: Asked = Asked { form: Form::Count, kinds: &[Kind::Flow], from: 1_500, to: 9_001 };

fn room() -> Box<In> {
    Box::new(In::new())
}
fn at(now: u64) -> When {
    When { now, occurred: 1_000_000 + now, clock: Clock::Network }
}
fn records(i: &In) -> Vec<(u16, Record)> {
    i.all().map(|k| (k.writer.tenant, Record::read(&k.event).unwrap())).collect()
}
fn save(log: &mut Log, disk: &mut Mem, i: &mut In, now: u64) {
    log.save(disk, i, now).unwrap();
}

#[test]
fn the_policy_row_by_row() {
    for role in ROLES {
        for kind in Kind::ALL {
            assert!(!Policy::NOBODY.may(role, kind));
            for least in ROLES {
                let p = Policy::NOBODY.open(kind, least);
                assert_eq!(p.may(role, kind), role as u8 >= least as u8);
                assert!(Kind::ALL.into_iter().all(|k| k == kind || !p.may(role, k)), "one kind opens no other");
            }
        }
    }
    let seen = |role| Kind::ALL.into_iter().filter(|k| Policy::standard().may(role, *k)).collect::<Vec<_>>();
    let look = vec![Kind::Detection, Kind::Action, Kind::Flow];
    assert_eq!(seen(Role::Viewer), look);
    assert_eq!(seen(Role::Analyst), [look, vec![Kind::Name]].concat());
    assert_eq!(seen(Role::Responder), seen(Role::Analyst));
    assert_eq!(seen(Role::Admin), Kind::ALL);
}

#[test]
fn every_question_leaves_one_record() {
    let mut want = Vec::new();
    let (mut i, mut now) = (room(), 0);
    let mut door = Door::new(Policy::standard(), DOOR, 3);
    for role in ROLES {
        for set in 1u8..1 << Kind::ALL.len() {
            now += MINUTE / u64::from(EACH);
            let kinds: Vec<Kind> = Kind::ALL.into_iter().filter(|k| set & 1 << (*k as u8 - 1) != 0).collect();
            let form = [Form::Count, Form::List, Form::Pairs][usize::from(set) % 3];
            let who = Caller { tenant: 4, person: u64::MAX - 1, role };
            let may = kinds.iter().all(|k| Policy::standard().may(role, *k));
            let got = door.ask(&mut i, &who, &Asked { form, kinds: &kinds, from: 1_999, to: 2_001 }, &[], &[], at(now));
            assert_eq!(got.err(), (!may).then_some(No::Role));
            let outcome = if may { Outcome::Allowed } else { Outcome::Role };
            want.push((4, Record { outcome, form, kinds: set, role, person: u64::MAX - 1, from: 1, to: 3 }));
        }
    }
    assert_eq!(records(&i), want);
    let e = i.all().next().unwrap();
    assert_eq!((e.event.kind, e.event.start, e.event.seq, e.event.device, e.writer.source), (Kind::Question, 3, 1, 0, DOOR));
    assert_eq!((e.event.occurred, e.event.clock, e.writer.observed), (1_002_000, Clock::Network, true));
    // without an end, and what is no question
    for (from, to, kinds, no) in [(0, u64::MAX, &[Kind::Flow][..], None), (5, 5, &[Kind::Flow], Some(No::Question)), (0, 9, &[], Some(No::Question))] {
        let before = i.waiting();
        now += MINUTE;
        assert_eq!(door.ask(&mut i, &ANNA, &Asked { from, to, kinds, ..FLOWS }, &[], &[], at(now)).err(), no);
        assert_eq!(i.waiting() - before, usize::from(no.is_none()));
    }
    assert_eq!(records(&i).last().unwrap().1.to, u32::MAX);
    // other events are no records
    let other = Event { kind: Kind::Flow, ..e_of(&i) };
    assert_eq!(Record::read(&other), None);
    for (at, bad) in [(0, 0), (0, 5), (1, 0), (1, 4), (2, 256), (3, 0), (3, 5)] {
        let mut e = e_of(&i);
        e.body[at] = bad;
        assert_eq!(Record::read(&e), None);
    }
}
fn e_of(i: &In) -> Event {
    i.all().next().unwrap().event
}

#[test]
fn no_record_no_right() {
    let (mut i, mut now) = (Box::new(Intake::<8>::new()), 0);
    let mut door = Door::new(Policy::standard(), DOOR, 1);
    let mut ask = |i: &mut Intake<8>, now| door.ask(i, &ANNA, &FLOWS, &[], &[], at(now)).err();
    // a quarter of the lane is there for one tenant
    assert_eq!([ask(&mut i, 1), ask(&mut i, 2), ask(&mut i, 3)], [None, None, Some(No::Unrecorded)]);
    now += 4;
    let cut = i.cut(now);
    assert_eq!(ask(&mut i, now), Some(No::Unrecorded), "not before it is saved");
    assert!(i.saved(cut, now));
    assert_eq!(ask(&mut i, now), None);
    // a source that is none
    let mut nowhere = Door::new(Policy::standard(), SOURCES as u8, 1);
    assert_eq!(nowhere.ask(&mut i, &ANNA, &FLOWS, &[], &[], at(now)).err(), Some(No::Unrecorded));
}

#[test]
fn nobody_holds_the_others_up() {
    let mut i = room();
    let mut door = Door::new(Policy::standard(), DOOR, 1);
    let person = |person| Caller { person, role: Role::Viewer, ..ANNA };
    let mut ask = |i: &mut In, who: &Caller, kinds: &[Kind], now| door.ask(i, who, &Asked { kinds, ..FLOWS }, &[], &[], at(now)).err();
    let t = 50;
    for n in 0..200 {
        // refused ones count as well
        let (kinds, no) = if n % 2 == 0 { ([Kind::Flow], None) } else { ([Kind::SignIn], Some(No::Role)) };
        assert_eq!(ask(&mut i, &person(1), &kinds, t + n), if n < u64::from(EACH) { no } else { Some(No::Often) });
    }
    assert_eq!(records(&i).len(), usize::from(EACH) + 1, "the first above the limit is recorded, not each");
    assert_eq!(records(&i).last().unwrap().1.outcome, Outcome::Often);
    // the same number in another tenant is another person
    assert_eq!(ask(&mut i, &BOB, &[Kind::Flow], t + 200), None);
    for p in 2..PEOPLE as u64 {
        assert_eq!(ask(&mut i, &person(p), &[Kind::Flow], t + 200), None);
    }
    let before = i.waiting();
    for p in 100..200 {
        assert_eq!(ask(&mut i, &person(p), &[Kind::Flow], t + 300), Some(No::Often));
    }
    assert_eq!(i.waiting(), before + 1);
    assert_eq!(records(&i).last().unwrap().1, Record { outcome: Outcome::Full, form: Form::Count, kinds: 8, role: Role::Viewer, person: 100, from: 1, to: 10 });
    // those who sit still may
    assert_eq!(ask(&mut i, &person(2), &[Kind::Flow], t + 300), None);
    // a minute after the first question, and not before
    assert_eq!(ask(&mut i, &person(1), &[Kind::Flow], t + MINUTE - 1), Some(No::Often));
    assert_eq!(ask(&mut i, &person(1), &[Kind::Flow], t + MINUTE), None);
    // that seat is taken again, the others are not free yet, and the full house was told of in this minute
    let before = i.waiting();
    assert_eq!(ask(&mut i, &person(300), &[Kind::Flow], t + MINUTE), Some(No::Often));
    assert_eq!(i.waiting(), before);
}

/// Two tenants over one log: each form of question, for each of them, with one erased device.
#[test]
fn each_tenant_gets_its_own() {
    let (mut disk, mut i) = (Mem::default(), room());
    let mut log = Log::open(&mut disk, 1000).unwrap();
    let mut door = Door::new(Policy::standard(), DOOR, 1);
    for seq in 1..=40u64 {
        let tenant = 1 + (seq % 2) as u16;
        let e = Event { kind: if seq % 4 < 2 { Kind::Flow } else { Kind::Name }, schema: 1, clock: Clock::Network, start: 1, seq, occurred: 1_000 + seq * 100, device: 1 + (seq % 3) as u32, body: [tenant.into(); BODY] };
        let w = Writer::new(tenant as u8, tenant, true, &Kind::ALL);
        // each source numbers its own
        let e = Event { seq: seq.div_ceil(2), ..e };
        assert_eq!(i.take(&w, &e.write(), seq), Taken::Kept);
    }
    save(&mut log, &mut disk, &mut i, 100);
    let gone = [2];
    let both = [Kind::Flow, Kind::Name];
    let (from, to) = (1_000, 9_000);
    for (n, who) in [ANNA, BOB].into_iter().enumerate() {
        let now = 200 + n as u64;
        let mut right = |form| door.ask(&mut i, &who, &Asked { form, kinds: &both, from, to }, &[who.tenant as u8], &gone, at(now)).unwrap();
        let which = Which { from, to, kinds: &both, tests: &[] };
        let wanted = (1..=40u64).filter(|s| 1 + (s % 2) as u16 == who.tenant && 1 + s % 3 != 2).count() as u64;
        let mut page = [0; PAGE];

        let mut table = [Group::default(); 32];
        let how = Count { by: [Some(Field::Device), None, None], sum: None, distinct: None, order: Order::Key };
        let mut run = Run::count::<()>(&log, right(Form::Count), &which, how, &mut table, &mut [], [1, 2], 99).unwrap();
        let a = done(&mut run, &log, &mut disk, &mut page);
        assert_eq!((a.events, a.groups), (wanted, 2));

        let mut list = [None; 64];
        let mut run = Run::events::<()>(&log, right(Form::List), &which, &mut list, 99).unwrap();
        assert_eq!(done(&mut run, &log, &mut disk, &mut page).events, wanted);
        assert!(list.iter().flatten().all(|e| e.saved.event.body[0] == u32::from(who.tenant) && e.saved.event.device != 2));

        let mut pairs = [Pair::default(); 64];
        let later = Which { from: 2_000, ..which };
        let mut run = Run::pairs::<()>(&log, right(Form::Pairs), &Side { kinds: &both, tests: &[] }, &later, 1_000, &mut pairs, 99).unwrap();
        let rows = done(&mut run, &log, &mut disk, &mut page).rows;
        assert!(rows > 0 && pairs[..rows].iter().all(|p| p.first.unwrap().source == who.tenant as u8 && p.then.unwrap().source == who.tenant as u8));
        // the time before the first half begins was not asked for
        let early = Run::pairs::<()>(&log, right(Form::Pairs), &Side { kinds: &both, tests: &[] }, &later, 1_001, &mut pairs, 99);
        assert!(matches!(early, Err(Stop::Right)));

        // the right is for what was asked, and no more
        let narrow = door.ask(&mut i, &who, &Asked { form: Form::Count, kinds: &[Kind::Flow], from, to }, &[], &gone, at(now)).unwrap();
        for (w, ok) in [(Which { kinds: &[Kind::Flow], ..which }, true), (which, false), (Which { kinds: &[Kind::Flow], from: from - 1, ..which }, false), (Which { kinds: &[Kind::Flow], to: to + 1, ..which }, false)] {
            let run = Run::count::<()>(&log, narrow, &w, how, &mut table, &mut [], [1, 2], 99);
            assert!(if ok { run.is_ok() } else { matches!(run, Err(Stop::Right)) });
        }
    }
    // who asked can be asked, by the admin of that tenant, and holds only what that tenant did
    save(&mut log, &mut disk, &mut i, 300);
    for who in [ANNA, BOB] {
        let asked = Asked { form: Form::List, kinds: &[Kind::Question], from: 0, to: u64::MAX };
        let right = door.ask(&mut i, &who, &asked, &[], &[], at(400)).unwrap();
        let (mut list, mut page) = ([None; 64], [0; PAGE]);
        let mut run = Run::events::<()>(&log, right, &Which { from: 0, to: u64::MAX, kinds: &[Kind::Question], tests: &[] }, &mut list, 99).unwrap();
        assert_eq!(done(&mut run, &log, &mut disk, &mut page).events, 5);
        assert!(list.iter().flatten().all(|e| Record::read(&e.saved.event).unwrap().person == 5));
    }
}

fn done(run: &mut Run, log: &Log, disk: &mut Mem, page: &mut Page) -> Answer {
    loop {
        if let Some(a) = run.step(log, disk, page).unwrap() {
            return a;
        }
    }
}

/// Every tenant has its share of the lane, and together they can ask for more than it holds. What finds no room is no loss: its source is of several tenants.
#[test]
fn no_record_is_ever_a_loss() {
    let mut i = Box::new(Intake::<64>::new());
    let mut door = Door::new(Policy::standard(), DOOR, 1);
    let mut kept = 0;
    for tenant in 1..=8 {
        for _ in 0..20 {
            kept += usize::from(door.ask(&mut i, &Caller { tenant, ..ANNA }, &FLOWS, &[], &[], at(5)).is_ok());
        }
    }
    assert_eq!((kept, i.waiting(), door.missed()), (64, 64, 0), "who was allowed asks again, so nothing is missed");
    let viewer = Caller { role: Role::Viewer, tenant: 8, person: 1 };
    assert_eq!(door.ask(&mut i, &viewer, &Asked { kinds: &[Kind::Name], ..FLOWS }, &[], &[], at(70_000)).err(), Some(No::Role));
    assert_eq!(door.missed(), 1);
    i.cut(70_000);
    assert_eq!((i.losses().count(), i.many().count(), i.strays()), (0, 0, 0));
    // a door without a source of its own
    let mut nowhere = Door::new(Policy::standard(), 8, 1);
    let mut i = Box::new(Intake::<64>::new());
    assert_eq!(nowhere.ask(&mut i, &ANNA, &FLOWS, &[], &[], at(70_000)).err(), Some(No::Unrecorded));
    assert_eq!(i.strays(), 0);
}
