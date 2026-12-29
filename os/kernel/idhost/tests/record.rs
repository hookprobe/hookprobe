// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The record of who did what, next to a whole customer: against a store that fails, lies and forgets, and a power cut at
//! every step.
use heqk_iam::{Time, Visitor};
use heqk_idhost::record::*;
use heqk_idhost::*;
use heqk_idlog::{Op, Proof, Role, Site};
use heqk_idstore::{CustomerKey, PageBuilder, Reply, Request, MAX_REPLY, MAX_REQUEST};

#[path = "../../iam/tests/software/mod.rs"]
mod software;
use software::*;

const T: [u8; 16] = *b"customer-number1";
const T0: u64 = 1_800_000_000;
type H = Host<'static, 8, 12, 12, 32>;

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
        self.flaws.extend(self.r.flaw(&self.h));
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
    /// The whole record, as an admin reads it.
    fn read(&mut self) -> Vec<(u64, Option<Flaw>, u32, u64, Vec<(Option<u64>, Event)>)> {
        let (mut out, mut from) = (vec![], 0);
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
                out.push((e.number, e.flaw, e.missed, e.changes, e.events().collect()));
                from = e.number + 1;
            }
            if out.len() == before {
                return out;
            }
        }
    }
    fn told(&mut self) -> Vec<Event> {
        self.read().into_iter().flat_map(|e| e.4).map(|(_, e)| e).collect()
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
    assert_eq!(record.iter().map(|e| (e.0, e.1, e.2, e.3)).collect::<Vec<_>>(), (1..=6).map(|n| (n, None, 0, n.min(5))).collect::<Vec<_>>());
    assert!(record.iter().flat_map(|e| &e.4).all(|(t, _)| *t == Some(T0 + 10)));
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
            assert!(d.read().iter().map(|e| e.0).eq(1..=d.db.entries.len() as u64));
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
    assert_eq!((d.db.changes.len(), d.told() == d.heard, d.flaws.clone()), (5, true, vec![]));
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
    assert_eq!(record.iter().map(|e| (e.0, e.1, e.3)).collect::<Vec<_>>(), [(1, None, 1), (2, None, 2), (3, None, 3), (4, None, 5), (5, Some(Flaw::Cut), 5), (6, None, 6)]);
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
    // one a minute, and one more for each attack that was told, once an hour for each address
    assert!((55..=80).contains(&new.len()), "{}", new.len());
    let refused = new.iter().flat_map(|e| &e.4).filter(|(_, e)| matches!(e, Event::Refused(_))).count();
    let missed: u32 = new.iter().map(|e| e.2).sum();
    assert_eq!(refused + missed as usize, tries);
    assert!(new.iter().any(|e| e.4.iter().any(|(_, e)| matches!(e, Event::Attack(_)))));
    assert!(d.db.entries.iter().all(|e| e.1.len() < 1000));
}
