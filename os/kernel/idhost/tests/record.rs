// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The record of who did what, next to a whole customer: against a store that fails, lies and forgets, and a power cut at
//! every step.
use heqk_iam::{Time, Visitor};
use heqk_idhost::record::*;
use heqk_idhost::watch::Kind;
use heqk_idhost::*;
use heqk_idlog::{Op, Proof, Role, Site};
use heqk_idstore::{CustomerKey, PageBuilder, Reply, Request, MAX_REPLY, MAX_REQUEST};

#[path = "../../iam/tests/software/mod.rs"]
mod software;
use software::*;

const T: [u8; 16] = *b"customer-number1";
const T0: u64 = 1_800_000_000;
type H = Host<8, 12, 12, 32>;

fn at(up: u64) -> Time {
    Time { up, clock: Some(T0 + up) }
}
fn who(n: u8) -> Visitor {
    Visitor::v4([n; 16], [n; 4])
}
fn begin(start: Start) -> H {
    static RP: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let mut h = H::empty();
    assert!(h.start(T, *ed(1).pk, Site { origin: ORIGIN, rp_id_hash: RP.get_or_init(|| sha(b"hookprobe.example")) }, CustomerKey::new(&[7; 32]), start));
    h
}

/// The database: the changes, and the entries with their numbers.
#[derive(Clone, Default)]
struct Db {
    changes: Vec<(u64, Vec<u8>)>,
    entries: Vec<(u64, Vec<u8>)>,
    down: bool,
}
fn append(rows: &mut Vec<(u64, Vec<u8>)>, number: u64, record: &[u8]) -> Reply<'static> {
    match rows.iter().find(|r| r.0 == number) {
        Some((_, there)) if there == record => Reply::Kept,
        Some(_) => Reply::Taken,
        None if number == 1 || rows.iter().any(|r| r.0 + 1 == number) => {
            rows.push((number, record.to_vec()));
            Reply::Kept
        }
        None => Reply::Gap,
    }
}
impl Db {
    fn answer(&mut self, request: &[u8]) -> Option<Vec<u8>> {
        if self.down {
            return None;
        }
        let mut buf = vec![0; MAX_REPLY];
        let mut p = |rows: &mut dyn Iterator<Item = Vec<u8>>| {
            let mut p = PageBuilder::new(&mut buf).unwrap();
            rows.for_each(|r| assert!(p.add(&r)));
            p.finish()
        };
        let whole = |(n, r): &(u64, Vec<u8>)| [&n.to_be_bytes()[..], r].concat();
        let n = match Request::decode(request).unwrap() {
            Request::Add { number, record, .. } => append(&mut self.changes, number, record).encode(&mut buf).unwrap(),
            Request::Log { number, entry, .. } => append(&mut self.entries, number, entry).encode(&mut buf).unwrap(),
            Request::Read { from, .. } => p(&mut self.changes.iter().filter(|r| r.0 >= from).take(2).map(|r| r.1.clone())),
            Request::Logged { from, .. } => p(&mut self.entries.iter().filter(|r| r.0 >= from).take(5).map(whole)),
            Request::LastLogged { .. } => p(&mut self.entries.last().map(whole).into_iter()),
            _ => panic!(),
        };
        buf.truncate(n);
        Some(buf)
    }
}

struct Dev {
    h: H,
    r: Record,
    note: Vec<u8>,
    db: Db,
    up: u64,
    n: u32,
    /// Steps outside until the power goes.
    left: Option<u32>,
    steps: u32,
    heard: Vec<Event>,
    flaws: Vec<Flaw>,
}
#[derive(Debug, PartialEq)]
struct Dark;

/// An entry as it was read.
#[derive(Clone, Debug, PartialEq)]
struct Read {
    number: u64,
    at: Option<u64>,
    flaws: Vec<Flaw>,
    missed: [u32; CLASSES],
    changes: u64,
    events: Vec<(Option<u64>, Event)>,
}

impl Dev {
    fn new() -> Self {
        let mut d = Dev { h: begin(Start::First), r: Record::new(), note: vec![], db: Db::default(), up: 10, n: 0, left: None, steps: 0, heard: vec![], flaws: vec![] };
        d.run().unwrap();
        d
    }
    /// Person 1 is an admin with passkey 11, person 3 a viewer with passkey 13.
    fn two_people() -> Self {
        let mut d = Dev::new();
        for (user, role, key) in [(1, Role::Admin, 11), (3, Role::Viewer, 13)] {
            let until = T0 + d.up + 3600;
            d.owner(Op::Invite { role, key: *ed(100 + key).pk, until });
            d.run().unwrap();
            let r = d.random();
            let c = d.h.ask_enrol(who(201), user, at(d.up), r).unwrap();
            let (cd, att) = pk(key).create(&c);
            let c = d.h.new_key(who(201), &cd, &att, at(d.up)).unwrap();
            let sig = *ed(100 + key).sk.sign(d.h.asked(who(201)).unwrap().0, None);
            d.h.approve(who(201), &Proof::Enrol(sig, pk(key).get(&c).touch()), at(d.up)).unwrap();
            d.run().unwrap();
        }
        d
    }
    fn random(&mut self) -> [u8; 32] {
        self.n += 1;
        sha(&self.n.to_be_bytes())
    }
    fn owner(&mut self, op: Op) {
        self.h.owner_change(who(200), op, at(self.up)).unwrap();
        let sig = *ed(1).sk.sign(self.h.asked(who(200)).unwrap().0, None);
        self.h.approve(who(200), &Proof::Owner(sig), at(self.up)).unwrap();
    }
    fn role(&mut self, role: Role) {
        self.owner(Op::SetRole { user: 3, role });
    }
    fn sign_in(&mut self, key: u8) -> [u8; 32] {
        let (r, token) = (self.random(), self.random());
        let c = self.h.ask_sign_in(who(key), at(self.up), r).unwrap();
        self.h.sign_in(who(key), &pk(key).get(&c).touch(), at(self.up), &token).unwrap();
        token
    }
    /// A passkey that counts, and has come to 5.
    fn counts(&mut self, key: u8) -> [u8; 32] {
        let (r, token) = (self.random(), self.random());
        let c = self.h.ask_sign_in(who(key), at(self.up), r).unwrap();
        self.h.sign_in(who(key), &Pk { counter: 5, ..pk(key) }.get(&c).touch(), at(self.up), &token).unwrap();
        token
    }
    fn refused(&mut self, from: u8) {
        let r = self.random();
        let c = self.h.ask_sign_in(who(from), at(self.up), r).unwrap();
        self.h.sign_in(who(from), &pk(99).get(&c).touch(), at(self.up), &r).unwrap_err();
    }
    fn step(&mut self) -> Result<(), Dark> {
        self.steps += 1;
        match &mut self.left {
            Some(0) => return Err(Dark),
            Some(n) => *n -= 1,
            None => {}
        }
        Ok(())
    }
    fn take(&mut self) {
        let heard = &mut self.heard;
        self.r.take(&mut self.h, at(self.up), |e| heard.push(*e));
        while let Some(flaw) = self.r.flaw(&self.h, at(self.up)) {
            self.flaws.push(flaw);
        }
    }
    /// What the caller does, as the crate's texts say it.
    fn run(&mut self) -> Result<(), Dark> {
        let mut out = Box::new([0; MAX_NOTE]);
        loop {
            self.take();
            if let Some((job, n)) = self.r.need(&self.h, at(self.up), &mut out[..]) {
                self.step()?;
                let reply = self.db.answer(&out[..n]);
                self.step()?;
                self.r.replied(&self.h, job, reply.as_deref(), at(self.up));
                continue;
            }
            if self.r.holds() {
                return Ok(());
            }
            match self.h.need(at(self.up), &mut out) {
                Need::Nothing => return Ok(()),
                Need::Tell => {}
                Need::Keep(job, n) => {
                    self.step()?;
                    self.note = out[..n].to_vec();
                    self.step()?;
                    self.h.kept(job);
                }
                Need::Send(job, n) => {
                    self.step()?;
                    let reply = self.db.answer(&out[..n]);
                    self.step()?;
                    while self.h.replied(job, reply.as_deref(), at(self.up)) {}
                }
            }
        }
    }
    fn wait(&mut self, secs: u64) {
        for _ in 0..secs {
            self.up += 1;
            self.run().unwrap();
        }
    }
    fn restart(&mut self) {
        (self.h, self.r, self.left) = (begin(Start::Kept(&self.note)), Record::new(), None);
        self.up += 1;
    }
    fn read(&mut self) -> Vec<Read> {
        self.go_through().0
    }
    /// The whole record, as an admin reads it. The numbers before which something is missing, and whether the end was there.
    fn go_through(&mut self) -> (Vec<Read>, Vec<u64>, bool) {
        let (mut out, mut from, mut check, mut gaps) = (vec![], 0, Check::new(0), vec![]);
        loop {
            let q = Request::Logged { tenant: T, from };
            let mut b = [0; MAX_REQUEST];
            let n = q.encode(&mut b).unwrap();
            let reply = self.db.answer(&b[..n]).unwrap();
            let Some(Reply::Page(page)) = Reply::decode(&reply) else { panic!() };
            let before = out.len();
            for item in page {
                let mut plain = [0; MAX_PLAIN];
                let e = self.h.recorded(item, &mut plain).expect("not ours");
                if !check.follows(&e, at(self.up).clock) {
                    gaps.push(e.number);
                }
                out.push(Read { number: e.number, at: e.at, flaws: e.flaws().collect(), missed: e.missed, changes: e.changes, events: e.events().collect() });
                from = e.number + 1;
            }
            if out.len() == before {
                return (out, gaps, check.ended(&self.r));
            }
        }
    }
    fn told(&mut self) -> Vec<Event> {
        self.read().into_iter().flat_map(|e| e.events).map(|(_, e)| e).collect()
    }
}

#[test]
fn a_day() {
    let mut d = Dev::two_people();
    let ana = d.sign_in(11);
    let bob = d.sign_in(13);
    d.role(Role::Analyst);
    d.run().unwrap();
    d.h.sign_out(&bob);
    d.run().unwrap();
    assert_eq!(d.told().len(), 7); // four changes, two came in, a new role. The last one is still being collected
    d.wait(GATHER_SECS);
    let record = d.read();
    assert_eq!(record.iter().map(|e| (e.number, e.flaws.len(), e.missed, e.changes)).collect::<Vec<_>>(), (1..=6).map(|n| (n, 0, [0; 4], n.min(5))).collect::<Vec<_>>());
    assert!(record.iter().flat_map(|e| &e.events).all(|(t, _)| *t == Some(T0 + 10)));
    // everything that was told, in order, and nothing else
    assert_eq!(d.told(), d.heard);
    assert_eq!(d.heard.last(), Some(&Event::SignedOut(3)));
    assert_eq!(d.flaws, []);
    // a quiet day writes nothing
    d.wait(1000);
    assert_eq!(d.read().len(), 6);
    // only an admin may read it
    let (mut out, bob) = ([0; MAX_REQUEST], d.sign_in(13));
    assert!(d.h.ask_record(&ana, who(11), 4, at(d.up), &mut out).is_err()); // for too long nothing from her
    let ana = d.sign_in(11);
    let n = d.h.ask_record(&ana, who(11), 4, at(d.up), &mut out).unwrap();
    assert_eq!(Request::decode(&out[..n]), Some(Request::Logged { tenant: T, from: 4 }));
    assert_eq!(d.h.ask_record(&bob, who(13), 4, at(d.up), &mut out), Err(No::NotAllowed));
    // in the database there is nothing of it to read
    assert!(!d.db.entries.iter().any(|(_, e)| e.windows(8).any(|w| w == 5u64.to_be_bytes() || w == (T0 + 10).to_be_bytes())));
}

/// `last` names the newest entry that the store has said it keeps, and nothing before that.
#[test]
fn the_last_entry_is_one_that_the_store_has() {
    assert_eq!(Record::new().last(), None); // not asked yet
    let empty = Dev::new();
    assert_eq!((empty.db.entries.len(), empty.r.last()), (0, None)); // asked, and there is none
    let mut d = Dev::two_people();
    assert_eq!((d.db.entries.len(), d.r.last()), (4, Some(4)));
    d.db.down = true;
    d.sign_in(13);
    d.wait(GATHER_SECS + 2);
    assert_eq!(d.r.last(), Some(4)); // sent, and no answer
    d.db.down = false;
    d.wait(GATHER_SECS + 2);
    assert_eq!((d.db.entries.len(), d.r.last()), (5, Some(5)));
    d.restart();
    assert_eq!(d.r.last(), None);
    d.run().unwrap();
    assert_eq!(d.r.last(), Some(5));
}

/// The power goes after every step of a change, and again after every step of the restart. A change that happened is on record.
#[test]
fn power_cut_at_every_step() {
    let mut whole = Dev::two_people();
    whole.steps = 0;
    whole.role(Role::Analyst);
    whole.run().unwrap();
    let steps = whole.steps;
    assert_eq!(steps, 8); // keep, write, put on record, keep: each before and after
    for first in 0..steps {
        for second in 0..14 {
            let mut d = Dev::two_people();
            d.role(Role::Analyst);
            d.left = Some(first);
            assert_eq!(d.run(), Err(Dark));
            d.restart();
            d.left = Some(second);
            if d.run() == Err(Dark) {
                d.restart();
                d.run().unwrap();
            }
            d.left = None;
            let changes = d.db.changes.len() as u64;
            assert_eq!((changes, d.h.health()), (if first >= 1 { 5 } else { 4 }, Health::Ready), "{first} {second}");
            let told: Vec<u64> = d.told().iter().filter_map(|e| if let Event::Changed { number, .. } = e { Some(*number) } else { None }).collect();
            // at most told again
            let mut once = told.clone();
            once.dedup();
            assert_eq!((once, d.flaws.clone()), ((1..=changes).collect(), vec![]), "{first} {second}: {told:?}");
            assert!(d.read().iter().map(|e| e.number).eq(1..=d.db.entries.len() as u64));
            // and it goes on
            d.role(Role::Responder);
            d.run().unwrap();
            assert_eq!((d.r.changes(), d.flaws.clone()), (Some(changes + 1), vec![]));
        }
    }
}

/// The store is away for an hour. Nothing that was collected is lost, and a change waits.
#[test]
fn the_store_is_away() {
    let mut d = Dev::two_people();
    d.sign_in(13);
    d.db.down = true;
    d.role(Role::Analyst);
    d.wait(1800);
    d.sign_in(11);
    d.wait(1800);
    assert_eq!((d.db.changes.len(), d.db.entries.len()), (4, 4));
    d.db.down = false;
    d.wait(GATHER_SECS + 2);
    assert_eq!((d.db.changes.len(), d.told() == d.heard, d.flaws.clone()), (5, true, vec![Flaw::Late]));
    // it goes away between the change and its entry: the change does not count as done before it is on record
    d.role(Role::Viewer);
    d.left = Some(4);
    assert_eq!(d.run(), Err(Dark));
    (d.left, d.db.down) = (None, true);
    d.wait(200);
    assert_eq!((d.db.changes.len(), d.r.holds()), (6, true));
    assert!(d.note.len() > 100, "the note still has the change");
    d.db.down = false;
    d.wait(100);
    assert_eq!((d.told() == d.heard, d.r.holds(), d.note.len()), (true, false, 57));
}

/// Somebody deletes the end of the record.
#[test]
fn a_cut_end() {
    let mut d = Dev::two_people();
    d.wait(100);
    // while the device runs, every cut shows with the next entry. That is written down as well, and the record goes on
    d.db.entries.truncate(3);
    d.role(Role::Analyst);
    d.wait(5);
    assert_eq!((d.flaws.clone(), d.h.health(), d.db.entries.len()), (vec![Flaw::Cut], Health::Ready, 5));
    d.role(Role::Viewer);
    d.wait(5);
    let record = d.read();
    let cut = vec![Flaw::Cut];
    assert_eq!(record.iter().map(|e| (e.number, e.flaws.clone(), e.changes)).collect::<Vec<_>>(), [(1, vec![], 1), (2, vec![], 2), (3, vec![], 3), (4, vec![], 5), (5, cut, 5), (6, vec![], 6)]);
    // after a start a cut shows when a change is gone with it
    for (left, want) in [(6, vec![]), (5, vec![Flaw::Cut]), (0, vec![Flaw::Cut])] {
        let mut e = Dev { h: begin(Start::Kept(&d.note)), r: Record::new(), note: d.note.clone(), db: d.db.clone(), heard: vec![], flaws: vec![], ..Dev::new() };
        e.db.entries.truncate(left);
        e.wait(100);
        assert_eq!((e.flaws.clone(), e.db.entries.len()), (want.clone(), left + want.len()), "{left}");
        e.wait(100);
        assert_eq!(e.flaws, want, "told once");
        e.role(Role::Responder);
        e.wait(5);
        assert_eq!((e.flaws, e.r.changes()), (want, Some(7)));
    }
    // also when the cut and a change that is told again come together
    d.role(Role::Analyst);
    d.left = Some(4);
    assert_eq!(d.run(), Err(Dark));
    d.db.entries.truncate(2);
    d.flaws.clear();
    d.restart();
    d.wait(100);
    assert_eq!((d.db.changes.len(), d.flaws.clone()), (7, vec![Flaw::Cut]));
}

/// Somebody else writes into the record.
#[test]
fn a_foreign_entry() {
    for bad in [vec![9; 100], vec![1]] {
        let mut d = Dev::two_people();
        d.db.entries.push((5, bad.clone()));
        d.role(Role::Analyst);
        d.wait(5);
        // both signs: the place was taken, and what is there is not ours
        assert!(!d.flaws.is_empty() && d.flaws.iter().all(|f| *f == Flaw::Foreign));
        assert_eq!((d.h.health(), d.r.holds(), d.db.entries.len()), (Health::Ready, false, 7));
        let n = d.flaws.len();
        d.role(Role::Viewer);
        d.wait(100);
        assert_eq!((d.flaws.len(), d.db.entries.len()), (n, 8));
        // an entry of ours in another place is not ours there
        let mut e = Dev::two_people();
        e.db.entries.push((5, e.db.entries[3].1.clone()));
        e.restart();
        e.wait(5);
        assert_eq!(e.flaws.first(), Some(&Flaw::Foreign));
    }
    // no number is left after this one. The device goes on asking, slowly, and changes wait
    let mut d = Dev::two_people();
    d.restart();
    d.db.entries.push((u64::MAX, vec![9; 100]));
    d.steps = 0;
    d.wait(100);
    assert!(d.steps < 220, "{}", d.steps);
    assert!(d.flaws.contains(&Flaw::Foreign));
}

/// A stranger is refused as often as they can for an hour. It costs one entry a minute, and the number is kept.
#[test]
fn a_flood() {
    let mut d = Dev::two_people();
    d.wait(100);
    let before = d.db.entries.len();
    let mut tries = 0;
    for second in 0..3600 {
        for n in 0..3 {
            d.refused((second % 7 + n) as u8 + 30);
            tries += 1;
        }
        d.wait(1);
    }
    d.wait(100);
    let record = d.read();
    let new = &record[before..];
    assert!((55..=62).contains(&new.len()), "{}", new.len());
    let refused = new.iter().flat_map(|e| &e.events).filter(|(_, e)| matches!(e, Event::Refused(_))).count();
    let missed: u32 = new.iter().map(|e| e.missed[0]).sum();
    assert_eq!(refused + missed as usize, tries);
    assert!(new.iter().any(|e| e.events.iter().any(|(_, e)| matches!(e, Event::Attack(_)))));
    assert!(d.db.entries.iter().all(|e| e.1.len() < 1000));
}

/// The same from ever new addresses: each of them is an attack, told at once. The record still grows by one entry a minute, and
/// what somebody else does in the same minute is in it.
#[test]
fn a_flood_from_everywhere() {
    let mut d = Dev::two_people();
    d.wait(100);
    let (before, mut last) = (d.db.entries.len(), 0);
    for second in 0..180u32 {
        for n in 0..3 {
            let [_, a, b, c] = (second * 3 + n).to_be_bytes();
            let v = Visitor::v4([a, b, c, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [40 + a, b, c, 9]);
            for _ in 0..10 {
                let r = d.random();
                let c = d.h.ask_sign_in(v, at(d.up), r).unwrap();
                d.h.sign_in(v, &pk(99).get(&c).touch(), at(d.up), &r).unwrap_err();
                d.take();
            }
        }
        if second == 100 {
            d.counts(13);
            // her passkey signs with an old count: a copy of it
            last = T0 + d.up + 1;
            let r = d.random();
            let c = d.h.ask_sign_in(who(77), at(d.up), r).unwrap();
            d.h.sign_in(who(77), &Pk { counter: 1, ..pk(13) }.get(&c).touch(), at(d.up), &r).unwrap_err();
        }
        d.wait(1);
    }
    d.wait(GATHER_SECS);
    let (new, gaps, whole) = d.go_through();
    let new = &new[before..];
    assert!((3..=5).contains(&new.len()) && gaps.is_empty() && whole, "{}", new.len());
    let told = |f: &dyn Fn(&Event) -> bool| new.iter().flat_map(|e| &e.events).filter(|(_, e)| f(e)).count();
    assert!(d.heard.iter().filter(|e| matches!(e, Event::Attack(f) if f.kind == Kind::Guessing)).count() > 500);
    let missed: u32 = new.iter().map(|e| e.missed[2]).sum();
    let attacks = d.heard.iter().filter(|e| matches!(e, Event::Attack(_))).count();
    assert_eq!(told(&|e| matches!(e, Event::Attack(_))) + missed as usize, attacks);
    assert!(new.iter().all(|e| e.events.iter().filter(|(_, e)| matches!(e, Event::Attack(_))).count() <= 5));
    assert_eq!(told(&|e| *e == Event::SignedIn(3)), 1);
    assert_eq!(told(&|e| matches!(e, Event::Attack(f) if f.kind == Kind::CopiedKey && f.user == Some(3))), 1);
    // and that one did not wait for the minute
    assert!(new.iter().any(|e| e.at == Some(last) && e.events.iter().any(|(_, e)| matches!(e, Event::Attack(f) if f.kind == Kind::CopiedKey))));
}

/// Whoever is signed in cannot push out what others do, nor what they were refused themselves.
#[test]
fn an_insider_makes_noise() {
    let mut d = Dev::two_people();
    d.wait(100);
    let before = d.db.entries.len();
    let ana = d.sign_in(11);
    d.take();
    for _ in 0..30 {
        d.sign_in(13);
        d.take();
        d.refused(50);
        d.take();
    }
    // an answer to nothing, by somebody who is known
    let bob = d.sign_in(13);
    let mut out = [0; MAX_REQUEST];
    assert_eq!(d.h.drop_name(&bob, who(13), 1, at(d.up), &mut out), Err(No::NotAllowed));
    d.take();
    let n = d.h.drop_name(&ana, who(11), 3, at(d.up), &mut out).unwrap();
    assert_eq!(Request::decode(&out[..n]), Some(Request::DropName { tenant: T, person: 3 }));
    d.h.set_name(&ana, who(11), b"Somebody else", at(d.up), &mut out).unwrap();
    d.wait(GATHER_SECS + 1);
    let new = &d.read()[before..];
    let events: Vec<_> = new.iter().flat_map(|e| &e.events).map(|e| e.1).collect();
    assert_eq!(new.len(), 1);
    for want in [Event::SignedIn(1), Event::Named(1), Event::NameDropped { by: 1, whom: 3 }] {
        assert_eq!(events.iter().filter(|e| **e == want).count(), 1, "{want:?}");
    }
    assert_eq!(events.iter().filter(|e| matches!(e, Event::SignedIn(3) | Event::SignedOut(3) | Event::SessionEnded(3, _))).count(), 6);
    assert_eq!(events.iter().filter(|e| matches!(e, Event::Refused(r) if r.user.is_none())).count(), 8);
    assert_eq!((new[0].missed[0], new[0].missed[1] > 40), (22, true));
    assert!(!format!("{events:?}").contains("Somebody"));
}

/// Whoever is refused by name has places that strangers cannot take, and not all of them.
#[test]
fn refused_by_name() {
    let mut d = Dev::two_people();
    d.wait(100);
    let (ana, bob) = (d.counts(11), d.counts(13));
    for _ in 0..20 {
        d.refused(50);
        d.take();
    }
    for (token, n) in [(bob, 13), (ana, 11)] {
        for _ in 0..5 {
            let r = d.random();
            let c = d.h.ask_sign_in(who(n), at(d.up), r).unwrap();
            // with their own passkey, for a copy of it that is behind
            d.h.sign_in(who(n), &Pk { counter: 1, ..pk(n) }.get(&c).touch(), at(d.up), &token).unwrap_err();
            d.take();
        }
    }
    d.wait(GATHER_SECS + 1);
    let events = d.told();
    for user in [1, 3] {
        assert_eq!(events.iter().filter(|e| matches!(e, Event::Refused(r) if r.user == Some(user))).count(), 2, "{user}");
    }
}

/// The store takes a change and says so, and then keeps nothing any more, or says it does and hides it.
#[test]
fn a_store_that_hides() {
    let mut d = Dev::two_people();
    let changed = |d: &mut Dev, role| {
        d.h.owner_change(who(200), Op::SetRole { user: 3, role }, at(d.up)).unwrap();
        let sig = *ed(1).sk.sign(d.h.asked(who(200)).unwrap().0, None);
        let Accepted::Writing(digest) = d.h.approve(who(200), &Proof::Owner(sig), at(d.up)).unwrap() else { panic!() };
        digest
    };
    // a change without a record is not called done, and somebody is told
    let digest = changed(&mut d, Role::Analyst);
    d.left = Some(4);
    assert_eq!(d.run(), Err(Dark));
    (d.left, d.db.down) = (None, true);
    assert_eq!((d.h.written(&digest), d.r.written(&d.h, &digest)), (Written::Yes, Written::WillBe));
    d.wait(LATE_SECS - 1);
    assert_eq!(d.flaws, []);
    d.wait(2 * LATE_SECS);
    assert_eq!((d.flaws.clone(), d.r.written(&d.h, &digest)), (vec![Flaw::Late], Written::WillBe));
    d.db.down = false;
    d.wait(100);
    assert_eq!((d.r.written(&d.h, &digest), d.read().last().unwrap().flaws.clone()), (Written::Yes, vec![Flaw::Late]));
    // from here on every entry is "kept", and nobody is shown one
    let (shown, whole) = (d.db.entries.len(), d.db.clone());
    assert_eq!((d.r.last(), d.go_through().2), (Some(shown as u64), true));
    d.role(Role::Viewer);
    d.wait(5);
    let hide = |d: &mut Dev, keep: &dyn Fn(u64) -> bool| {
        let all = d.db.entries.clone();
        d.db.entries.retain(|e| keep(e.0));
        let (_, gaps, ended) = d.go_through();
        d.db.entries = all;
        (gaps, ended)
    };
    let n = shown as u64;
    assert_eq!(hide(&mut d, &|_| true), (vec![], true));
    assert_eq!(hide(&mut d, &|e| e <= n), (vec![], false));
    assert_eq!(hide(&mut d, &|e| e != 3), (vec![4], true));
    assert_eq!(hide(&mut d, &|e| e > 2), (vec![3], true));
    assert_eq!(hide(&mut d, &|_| false), (vec![], false));
    // also after a start, when it shows the device the true end and the reader another one
    d.restart();
    assert_eq!(hide(&mut d, &|_| true), (vec![], false)); // nothing is known yet
    d.wait(5);
    assert_eq!((hide(&mut d, &|e| e <= n), hide(&mut d, &|e| e > 1), hide(&mut d, &|_| true)), ((vec![], false), (vec![2], true), (vec![], true)));
    // after a year the first ones may be gone, and no others
    d.up += 200 * 86_400;
    d.role(Role::Responder);
    d.wait(5);
    let second = d.db.entries.last().unwrap().0;
    d.up += 164 * 86_400;
    assert_eq!((hide(&mut d, &|e| e >= second), hide(&mut d, &|e| e > second)), ((vec![], true), (vec![], false)));
    d.role(Role::Viewer);
    d.wait(5);
    assert_eq!((hide(&mut d, &|e| e >= second), hide(&mut d, &|e| e > second)), ((vec![], true), (vec![second + 1], true)));
    assert_eq!(hide(&mut d, &|e| e >= second && e != second + 1), (vec![], false));
    assert!(whole.entries.len() < d.db.entries.len());
}

/// Two things wrong at the same time are both told, and each of them once.
#[test]
fn more_than_one_flaw() {
    let mut d = Dev::two_people();
    d.restart();
    d.db.entries.truncate(2);
    d.db.entries.push((3, vec![9; 100]));
    // the store says that this is the end, and after that it is away
    let mut out = Box::new([0; MAX_NOTE]);
    loop {
        match d.h.need(at(d.up), &mut out) {
            Need::Nothing => break,
            Need::Tell => d.take(),
            Need::Keep(job, n) => {
                d.note = out[..n].to_vec();
                d.h.kept(job);
            }
            Need::Send(job, n) => {
                let reply = d.db.answer(&out[..n]);
                while d.h.replied(job, reply.as_deref(), at(d.up)) {}
            }
        }
    }
    assert_eq!(d.h.health(), Health::Ready);
    let (job, n) = d.r.need(&d.h, at(d.up), &mut out[..]).unwrap();
    let reply = d.db.answer(&out[..n]);
    d.r.replied(&d.h, job, reply.as_deref(), at(d.up));
    d.take();
    assert_eq!(d.flaws, [Flaw::Cut, Flaw::Foreign]);
    d.wait(100);
    assert_eq!((d.flaws.len(), d.db.entries.len()), (2, 4));
    // the same foreign entry at the end is told once, however often the store shows it
    let mut d = Dev::two_people();
    d.restart();
    d.db.entries.push((u64::MAX, vec![9; 100]));
    d.wait(200);
    assert_eq!(d.flaws, [Flaw::Foreign]);
}
