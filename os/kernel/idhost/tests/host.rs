// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The whole of one customer against a store that fails in every way a store can fail.
use heqk_iam::{Ended, Time, Visitor, Why};
use heqk_idhost::*;
use heqk_idhost::watch::{Finding, Kind};
use heqk_idlog::{Op, Proof, Role, Site, OWNER};
use heqk_idstore::{CustomerKey, PageBuilder, Reply, Request, MAX_REPLY};

#[path = "../../iam/tests/software/mod.rs"]
mod software;
use software::*;

const T: [u8; 16] = *b"customer-number1";
const T0: u64 = 1_800_000_000;
type H = Host<8, 12, 12, 32>;

fn rp() -> &'static [u8; 32] {
    static ONE: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    ONE.get_or_init(|| sha(b"hookprobe.example"))
}
fn at(up: u64) -> Time {
    Time { up, clock: Some(T0 + up) }
}
fn who(n: u8) -> Visitor {
    Visitor::v4([n; 16], [n; 4])
}
/// The browser of whoever does something, unless a test says otherwise.
const HERE: u8 = 202;
fn here() -> Visitor {
    who(HERE)
}
fn begin(tenant: [u8; 16], start: Start) -> Option<H> {
    let mut h = H::empty();
    h.start(tenant, *ed(1).pk, Site { origin: ORIGIN, rp_id_hash: rp() }, CustomerKey::new(&[7; 32]), start).then_some(h)
}
fn buffer() -> Box<[u8; MAX_NOTE]> {
    Box::new([0; MAX_NOTE])
}

/// The database and what the connector does with it.
#[derive(Clone, Default)]
struct Db {
    changes: Vec<Vec<u8>>,
    names: std::collections::BTreeMap<u64, Vec<u8>>,
}
impl Db {
    fn answer(&mut self, request: &[u8]) -> Vec<u8> {
        let mut buf = vec![0; MAX_REPLY];
        let r = match Request::decode(request).unwrap() {
            Request::Add { number, record, .. } => match (number as usize).cmp(&(self.changes.len() + 1)) {
                std::cmp::Ordering::Greater => Reply::Gap,
                std::cmp::Ordering::Equal => {
                    self.changes.push(record.to_vec());
                    Reply::Kept
                }
                std::cmp::Ordering::Less if self.changes[number as usize - 1] == record => Reply::Kept,
                std::cmp::Ordering::Less => Reply::Taken,
            },
            Request::Read { from, .. } => {
                let mut p = PageBuilder::new(&mut buf).unwrap();
                for r in self.changes.iter().skip(from as usize - 1).take(2) {
                    assert!(p.add(r));
                }
                let n = p.finish();
                buf.truncate(n);
                return buf;
            }
            Request::SetName { person, name, .. } => {
                self.names.insert(person, name.to_vec());
                Reply::Kept
            }
            Request::DropName { person, .. } => {
                self.names.remove(&person);
                Reply::Kept
            }
            Request::Log { .. } | Request::LastLogged { .. } | Request::Logged { .. } => panic!("the record has its own tests"),
            Request::Piece { .. } | Request::Pieces { .. } | Request::DropPieces { .. } => panic!("the sign-in makes no copies"),
            Request::Names { from, .. } => {
                let mut p = PageBuilder::new(&mut buf).unwrap();
                for (person, name) in self.names.range(from..) {
                    assert!(p.add(&[&person.to_be_bytes()[..], name].concat()));
                }
                let n = p.finish();
                buf.truncate(n);
                return buf;
            }
        };
        let n = r.encode(&mut buf).unwrap();
        buf.truncate(n);
        buf
    }
}

/// A device: what it keeps when the power goes, and the rest.
struct Dev {
    h: H,
    note: Vec<u8>,
    db: Db,
    up: u64,
    n: u32,
    /// Steps outside the host until the power goes. A step is keeping, sending or getting an answer.
    left: Option<u32>,
    steps: u32,
    events: Vec<Event>,
    /// The signature of the last touch that enrolled somebody.
    touch: Vec<u8>,
}
/// The power is gone.
#[derive(Debug, PartialEq)]
struct Dark;

impl Dev {
    fn new() -> Self {
        let mut d = Dev { h: begin(T, Start::First).unwrap(), note: vec![], db: Db::default(), up: 10, n: 0, left: None, steps: 0, events: vec![], touch: vec![] };
        d.run().unwrap();
        d
    }
    fn random(&mut self) -> [u8; 32] {
        self.n += 1;
        sha(&self.n.to_be_bytes())
    }
    fn step(&mut self) -> Result<(), Dark> {
        self.steps += 1;
        match &mut self.left {
            Some(0) => Err(Dark),
            Some(n) => {
                *n -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }
    /// Everything that is to be done, until nothing is.
    fn run(&mut self) -> Result<(), Dark> {
        let mut out = buffer();
        loop {
            match self.h.need(at(self.up), &mut out) {
                Need::Nothing => break,
                Need::Keep(job, n) => {
                    self.step()?;
                    self.note = out[..n].to_vec();
                    self.step()?;
                    self.h.kept(job);
                }
                Need::Tell => {
                    self.step()?;
                    self.tell();
                    self.step()?;
                }
                Need::Send(job, n) => {
                    self.step()?;
                    let r = self.db.answer(&out[..n]);
                    self.step()?;
                    while self.h.replied(job, Some(&r), at(self.up)) {}
                }
            }
        }
        self.tell();
        Ok(())
    }
    /// The record that events are put on. It outlives a power cut.
    fn tell(&mut self) {
        while let Some(e) = self.h.event() {
            self.events.push(e);
        }
    }
    /// Do exactly one thing by hand, after the events were taken.
    fn need(&mut self) -> (Need, Vec<u8>) {
        match self.need_now() {
            (Need::Tell, _) => {
                self.tell();
                self.need_now()
            }
            other => other,
        }
    }
    fn need_now(&mut self) -> (Need, Vec<u8>) {
        let mut out = buffer();
        let need = self.h.need(at(self.up), &mut out);
        let n = match need {
            Need::Nothing | Need::Tell => 0,
            Need::Keep(_, n) | Need::Send(_, n) => n,
        };
        (need, out[..n].to_vec())
    }
    /// The change that was approved is in the note and has been sent. Nothing has answered.
    fn sent(&mut self) -> (Job, Vec<u8>) {
        let (Need::Keep(job, _), note) = self.need() else { panic!() };
        self.note = note;
        self.h.kept(job);
        let (Need::Send(job, _), bytes) = self.need() else { panic!() };
        (job, bytes)
    }
    fn restart(&mut self) {
        self.h = begin(T, Start::Kept(&self.note)).unwrap();
        self.left = None;
        self.up += 1;
    }
    fn wait(&mut self, secs: u64) {
        self.up += secs;
        self.run().unwrap();
    }
    fn owner(&mut self, op: Op) -> Result<[u8; 32], No> {
        let v = who(200);
        self.h.owner_change(v, op, at(self.up))?;
        let sig = *ed(1).sk.sign(self.h.asked(v).unwrap().0, None);
        self.writing(v, &Proof::Owner(sig))
    }
    fn writing(&mut self, v: Visitor, p: &Proof) -> Result<[u8; 32], No> {
        match self.h.approve(v, p, at(self.up))? {
            Accepted::Writing(d) => Ok(d),
            Accepted::WaitsForSecond => Err(No::NothingWaits),
        }
    }
    fn invite(&mut self, role: Role, key: u8) -> Result<[u8; 32], No> {
        let until = T0 + self.up + 3600;
        self.owner(Op::Invite { role, key: *ed(key).pk, until })
    }
    fn enrol(&mut self, user: u64, invitation: u8, key: &Pk) -> Result<[u8; 32], No> {
        let (v, r) = (who(201), self.random());
        let c = self.h.ask_enrol(v, user, at(self.up), r)?;
        let (cd, att) = key.create(&c);
        let c = self.h.new_key(v, &cd, &att, at(self.up))?;
        let sig = *ed(invitation).sk.sign(self.h.asked(v).unwrap().0, None);
        let a = key.get(&c);
        self.touch = a.sig.clone();
        self.writing(v, &Proof::Enrol(sig, a.touch()))
    }
    fn sign_in(&mut self, key: &Pk) -> Result<[u8; 32], No> {
        let (v, r, token) = (here(), self.random(), self.random());
        let c = self.h.ask_sign_in(v, at(self.up), r)?;
        self.h.sign_in(v, &key.get(&c).touch(), at(self.up), &token)?;
        Ok(token)
    }
    fn change(&mut self, token: &[u8; 32], key: &Pk, op: Op) -> Result<[u8; 32], No> {
        let v = here();
        let c = self.h.ask_change(token, v, op, at(self.up))?;
        self.writing(v, &Proof::Touch(key.get(&c).touch()))
    }
    /// Person 1 is an admin with passkey 11, person 3 a viewer with passkey 13.
    fn two_people() -> Self {
        let mut d = Dev::new();
        d.invite(Role::Admin, 101).unwrap();
        d.run().unwrap();
        d.enrol(1, 101, &pk(11)).unwrap();
        d.run().unwrap();
        d.invite(Role::Viewer, 103).unwrap();
        d.run().unwrap();
        d.enrol(3, 103, &pk(13)).unwrap();
        d.run().unwrap();
        d.events.clear();
        d
    }
    fn me(&mut self, token: &[u8; 32]) -> Result<(u64, Role), No> {
        self.h.who(token, here(), at(self.up))
    }
}

fn why<T: std::fmt::Debug>(r: Result<T, No>) -> Why {
    match r {
        Err(No::Refused(r)) => r.why,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_day() {
    let mut d = Dev::new();
    assert_eq!(d.sign_in(&pk(11)), Err(No::Refused(heqk_iam::Refusal { why: Why::Unknown, user: None })));
    let mut d = Dev::two_people();
    let (ana, bob) = (d.sign_in(&pk(11)).unwrap(), d.sign_in(&pk(13)).unwrap());
    assert_eq!((d.me(&ana), d.me(&bob), d.me(&[9; 32])), (Ok((1, Role::Admin)), Ok((3, Role::Viewer)), Err(No::NotSignedIn)));
    // a viewer may not
    assert!(d.change(&bob, &pk(13), Op::RemoveUser { user: 1 }).is_err());
    assert_eq!(d.h.people(&bob, here(), at(d.up)).map(|_| ()), Err(No::NotAllowed));
    assert_eq!(d.h.waits(&bob, here(), at(d.up)).map(|_| ()), Err(No::NotAllowed));
    let t = at(d.up);
    assert_eq!(d.h.people(&ana, here(), t).unwrap().map(|(u, r, _)| (u, r)).collect::<Vec<_>>(), [(1, Role::Admin), (3, Role::Viewer)]);
    assert!(d.h.people(&ana, here(), t).unwrap().all(|(_, _, confirmed)| confirmed == T0 + 10));
    let w = d.change(&ana, &pk(11), Op::SetRole { user: 3, role: Role::Analyst }).unwrap();
    assert_eq!((d.h.written(&w), d.h.written(&[1; 32])), (Written::NotYet, Written::Unknown));
    d.run().unwrap();
    assert_eq!((d.h.written(&w), d.me(&bob)), (Written::Yes, Ok((3, Role::Analyst))));
    // everything that happened is told, by number, in order; Bob tried three things that are not for him
    let tried = Event::Attack(Finding { kind: Kind::Probing, user: Some(3), address: here().address(), count: 3 });
    let changed = Event::Changed { number: 5, by: 1, whom: 3, what: What::Role(Role::Analyst), admin_less: false };
    assert_eq!(d.events.iter().filter(|e| !matches!(e, Event::Refused(_))).copied().collect::<Vec<_>>(), [Event::SignedIn(1), Event::SignedIn(3), tried, changed]);
    d.h.sign_out(&bob);
    d.h.sign_out(&bob);
    d.run().unwrap();
    assert_eq!((d.me(&bob), d.events.last(), d.h.missed()), (Err(No::NotSignedIn), Some(&Event::SignedOut(3)), [0; 4]));
    // the session ends by itself, once
    d.up += 15 * 60;
    assert_eq!((d.me(&ana), d.me(&ana)), (Err(No::Ended(Ended::Idle)), Err(No::NotSignedIn)));
    d.run().unwrap();
    assert_eq!(d.events.last(), Some(&Event::SessionEnded(1, Ended::Idle)));
}

/// A page that asks every minute by itself keeps nobody in. A person does.
#[test]
fn a_page_left_open() {
    let mut d = Dev::two_people();
    let (ana, bob) = (d.sign_in(&pk(11)).unwrap(), d.sign_in(&pk(13)).unwrap());
    let by_itself = |d: &mut Dev, token: &[u8; 32]| {
        let t = at(d.up);
        d.h.by_itself(token, |h| (h.who(token, here(), t), h.confirmed(token, here(), t).is_ok(), h.owner_asked(token, here(), t).is_ok()))
    };
    let ana_in = (Ok((1, Role::Admin)), true, true);
    for _ in 0..14 {
        d.up += 60;
        assert_eq!(by_itself(&mut d, &ana), ana_in);
    }
    // Ana does something in the last second: another 15 minutes from here on
    d.up += 59;
    assert_eq!(d.me(&ana), Ok((1, Role::Admin)));
    for _ in 0..14 {
        d.up += 60;
        assert_eq!(by_itself(&mut d, &ana), ana_in);
    }
    d.up += 60;
    assert_eq!(by_itself(&mut d, &ana), (Err(No::Ended(Ended::Idle)), false, false));
    assert_eq!(d.me(&ana), Err(No::NotSignedIn));
    // Bob's page has asked nothing: his hour is not over, and nothing of Ana's was put into his session
    assert_eq!(d.me(&bob), Ok((3, Role::Viewer)));
    // nobody is let in by it
    assert_eq!(by_itself(&mut d, &[9; 32]), (Err(No::NotSignedIn), false, false));
    // a session that ends in between stays ended
    d.h.by_itself(&bob, |h| h.sign_out(&bob));
    assert_eq!(d.me(&bob), Err(No::NotSignedIn));
}

/// One's own passkeys, those of others for an admin, and what an admin needs to confirm the list after it has run out.
#[test]
fn lists_of_passkeys_and_people() {
    let mut d = Dev::two_people();
    let (ana, bob) = (d.sign_in(&pk(11)).unwrap(), d.sign_in(&pk(13)).unwrap());
    let keys = |d: &mut Dev, token: &[u8; 32], of: Option<u64>| d.h.keys(token, here(), of, at(d.up)).map(|k| k.map(|(k, here)| (k.id[0], k.added, k.device_bound, here)).collect::<Vec<_>>());
    let t = T0 + 10;
    assert_eq!(keys(&mut d, &ana, None), Ok(vec![(11, t, true, true)]));
    assert_eq!((keys(&mut d, &ana, Some(3)), keys(&mut d, &ana, Some(99))), (Ok(vec![(13, t, true, false)]), Ok(vec![])));
    assert_eq!((keys(&mut d, &bob, None), keys(&mut d, &bob, Some(3))), (Ok(vec![(13, t, true, true)]), Ok(vec![(13, t, true, true)])));
    assert_eq!((keys(&mut d, &bob, Some(1)), keys(&mut d, &[9; 32], None)), (Err(No::NotAllowed), Err(No::NotSignedIn)));
    // since when nobody has confirmed the list: only an admin is told, and asking is no attempt at anything
    d.run().unwrap();
    d.events.clear();
    for _ in 0..20 {
        assert_eq!((d.h.confirmed(&ana, here(), at(d.up)), d.h.confirmed(&bob, here(), at(d.up))), (Ok(Some(t)), Ok(None)));
    }
    assert_eq!((d.h.event(), d.h.confirmed(&[9; 32], here(), at(d.up))), (None, Err(No::NotSignedIn)));
    // nobody has confirmed the list for 90 days: the admin still sees it, and confirms it
    d.up += heqk_idlog::REVIEW_SECS;
    assert!(d.sign_in(&pk(13)).is_err()); // Bob's role has ended
    let ana = d.sign_in(&pk(11)).unwrap();
    assert_eq!(d.me(&ana), Ok((1, Role::Viewer)));
    // their session has the times of an admin all the same
    d.up += 15 * 60 - 1;
    assert!(d.me(&ana).is_ok());
    d.up += 15 * 60;
    assert_eq!(d.me(&ana), Err(No::Ended(Ended::Idle)));
    let ana = d.sign_in(&pk(11)).unwrap();
    let now = at(d.up);
    assert_eq!(d.h.people(&ana, here(), now).unwrap().map(|p| p.0).collect::<Vec<_>>(), [1, 3]);
    assert_eq!(keys(&mut d, &ana, Some(3)), Ok(vec![(13, t, true, false)]));
    assert_eq!(d.h.confirmed(&ana, here(), now), Ok(Some(t)));
    assert!(d.h.ask_names(&ana, here(), 0, now, &mut buffer()[..]).is_ok());
    // no more than that
    assert_eq!(d.h.ask_record(&ana, here(), 1, now, &mut buffer()[..]), Err(No::NotAllowed));
    assert_eq!(d.h.drop_name(&ana, here(), 3, now, &mut buffer()[..]), Err(No::NotAllowed));
    d.change(&ana, &pk(11), Op::Review).unwrap();
    d.run().unwrap();
    assert_eq!(d.me(&ana), Ok((1, Role::Admin)));
    assert!(d.sign_in(&pk(13)).is_ok());
}

/// Whoever has just enrolled is in with that touch: once, in that browser, soon, and only when the enrolment is written.
#[test]
fn in_with_the_touch_that_enrolled() {
    let enrolled = || {
        let mut d = Dev::new();
        d.invite(Role::Admin, 101).unwrap();
        d.run().unwrap();
        d.enrol(1, 101, &pk(11)).unwrap();
        d
    };
    let enter = |d: &mut Dev, v: Visitor| {
        let token = d.random();
        d.h.enter(v, &d.touch, at(d.up), &token).map(|who| (who, token))
    };
    let (mine, other) = (who(201), who(203));
    let mut d = enrolled();
    // not yet in the note, on its way to the store, there
    assert_eq!(enter(&mut d, mine), Err(No::Busy));
    let (job, bytes) = d.sent();
    assert_eq!(enter(&mut d, mine), Err(No::Busy));
    let r = d.db.answer(&bytes);
    while d.h.replied(job, Some(&r), at(d.up)) {}
    d.run().unwrap();
    assert_eq!(enter(&mut d, other), Err(No::NotSignedIn));
    // somebody who knows the visitor's number, and nothing else
    for guess in [&[][..], &[0; 70], &d.touch[1..]] {
        assert_eq!(d.h.enter(mine, guess, at(d.up), &[8; 32]), Err(No::NotSignedIn));
    }
    d.events.clear();
    let (person, token) = enter(&mut d, mine).unwrap();
    assert_eq!((person, d.h.who(&token, mine, at(d.up))), ((1, Role::Admin), Ok((1, Role::Admin))));
    d.run().unwrap();
    assert_eq!(d.events, [Event::SignedIn(1)]);
    assert_eq!(enter(&mut d, mine), Err(No::NotSignedIn)); // once
    d.up += 15 * 60 - 1;
    assert!(d.h.who(&token, mine, at(d.up)).is_ok());
    // up to two minutes, and not after a restart
    for (secs, good) in [(119, true), (120, false)] {
        let mut d = enrolled();
        d.run().unwrap();
        d.up += secs;
        assert_eq!(enter(&mut d, mine).is_ok(), good, "{secs}");
    }
    let mut d = enrolled();
    d.run().unwrap();
    d.restart();
    assert_eq!(enter(&mut d, mine), Err(No::NotLoaded));
    d.run().unwrap();
    assert_eq!(enter(&mut d, mine), Err(No::NotSignedIn));
    // removed, or signed out everywhere, in the meantime
    let mut d = enrolled();
    d.run().unwrap();
    d.owner(Op::RemoveUser { user: 1 }).unwrap();
    assert_eq!(enter(&mut d, mine), Err(No::Busy));
    d.run().unwrap();
    assert_eq!(enter(&mut d, mine), Err(No::Ended(Ended::Person)));
    let mut d = enrolled();
    d.run().unwrap();
    let ana = d.sign_in(&pk(11)).unwrap();
    d.h.sign_out_everywhere(&ana, here(), at(d.up)).unwrap();
    assert_eq!(enter(&mut d, mine), Err(No::NotSignedIn));
    // a change of another kind lets nobody in
    let mut d = Dev::two_people();
    let ana = d.sign_in(&pk(11)).unwrap();
    d.up += 200;
    d.change(&ana, &pk(11), Op::RemoveUser { user: 3 }).unwrap();
    d.run().unwrap();
    assert_eq!(enter(&mut d, here()), Err(No::NotSignedIn));
}

/// The owner key is replaced, and the old one opens nothing any more: also after a restart, and without a note.
#[test]
fn a_new_owner_key() {
    let mut d = Dev::two_people();
    let (old, new) = (Some(*ed(1).pk), Some(*ed(2).pk));
    let change = |d: &mut Dev, first: u8, second: u8, key: &Pk| {
        let v = who(200);
        let c = d.h.owner_change(v, Op::NewOwner { key: *ed(2).pk }, at(d.up))?;
        let text = d.h.asked(v).unwrap().0.to_vec();
        let (one, two, a) = (*ed(first).sk.sign(&text, None), *ed(second).sk.sign(&text, None), key.get(&c));
        d.writing(v, &Proof::NewOwner(one, two, a.touch()))
    };
    assert_eq!(d.h.owner().copied(), old);
    for (first, second, key) in [(2, 2, 11), (1, 1, 11), (1, 2, 13)] {
        assert_eq!(why(change(&mut d, first, second, &pk(key))), Why::Change(heqk_idlog::Refused::Proof));
    }
    assert_eq!(why(d.owner(Op::NewOwner { key: *ed(2).pk })), Why::Change(heqk_idlog::Refused::Proof)); // not alone
    let ana = d.sign_in(&pk(11)).unwrap();
    assert_eq!(why(d.change(&ana, &pk(11), Op::NewOwner { key: *ed(2).pk })), Why::Change(heqk_idlog::Refused::NotAllowed));
    d.run().unwrap();
    d.events.clear();
    change(&mut d, 1, 2, &pk(11)).unwrap();
    assert_eq!(d.h.owner().copied(), old); // until it is written
    d.run().unwrap();
    let told = Event::Changed { number: 5, by: OWNER, whom: OWNER, what: What::NewOwner, admin_less: false };
    assert_eq!((d.h.owner().copied(), &d.events[..], told.alert()), (new, &[told][..], true));
    assert!(d.me(&ana).is_ok());
    assert_eq!(why(d.owner(Op::RemoveUser { user: 3 })), Why::Change(heqk_idlog::Refused::Proof));
    // a restart begins with the first key, and finds the new one
    d.restart();
    assert_eq!(d.h.owner(), None);
    d.run().unwrap();
    assert_eq!((d.h.owner().copied(), d.h.health()), (new, Health::Ready));
    // without a note, too
    d.h = begin(T, Start::NoNote([5; 32])).unwrap();
    d.run().unwrap();
    let end = d.h.the_end().unwrap();
    assert_eq!((d.h.owner().copied(), d.h.resume(&ed(1).sk.sign(&end, None)), d.h.resume(&ed(2).sk.sign(&end, None))), (None, false, true));
    d.run().unwrap();
    assert_eq!((d.h.owner().copied(), d.h.health()), (new, Health::Ready));
}

/// Whether an admin needs hardware keys: only when it is written, and after a restart not before the list is read again.
#[test]
fn hardware_keys_only() {
    let mut d = Dev::two_people();
    assert_eq!((H::empty().hardware_only(), d.h.hardware_only()), (None, Some(false)));
    let ana = d.sign_in(&pk(11)).unwrap();
    d.change(&ana, &pk(11), Op::HardwareOnly).unwrap();
    assert_eq!(d.h.hardware_only(), Some(false));
    d.run().unwrap();
    assert_eq!(d.h.hardware_only(), Some(true));
    d.restart();
    assert_eq!(d.h.hardware_only(), None);
    d.run().unwrap();
    assert_eq!(d.h.hardware_only(), Some(true));
}

/// The owner key is lost: everybody sees that a new one is on its way, and it is an alert.
#[test]
fn a_lost_owner_key() {
    let mut d = Dev::two_people();
    let (ana, bob) = (d.sign_in(&pk(11)).unwrap(), d.sign_in(&pk(13)).unwrap());
    let asked = |d: &mut Dev, token: &[u8; 32]| d.h.owner_asked(token, here(), at(d.up));
    assert_eq!((asked(&mut d, &bob), asked(&mut d, &[9; 32])), (Ok(None), Err(No::NotSignedIn)));
    d.run().unwrap();
    d.events.clear();
    let key = *ed(2).pk;
    d.change(&ana, &pk(11), Op::AskOwner { key }).unwrap();
    d.run().unwrap();
    let told = |number, what| Event::Changed { number, by: 1, whom: 1, what, admin_less: false };
    assert_eq!((&d.events[..], told(5, What::OwnerAsked).alert()), (&[told(5, What::OwnerAsked)][..], true));
    let waits = heqk_idlog::OwnerAsked { key, by: 1, time: T0 + d.up };
    assert_eq!((asked(&mut d, &ana), asked(&mut d, &bob)), (Ok(Some(waits)), Ok(Some(waits))));
    // stopped, and asked for again; a restart does not forget it
    d.change(&ana, &pk(11), Op::KeepOwner).unwrap();
    d.run().unwrap();
    assert_eq!((asked(&mut d, &bob), told(6, What::OwnerKept).alert()), (Ok(None), true));
    d.change(&ana, &pk(11), Op::AskOwner { key }).unwrap();
    d.run().unwrap();
    d.restart();
    d.run().unwrap();
    d.up += heqk_idlog::OWNER_WAIT_SECS;
    d.events.clear();
    let ana = d.sign_in(&pk(11)).unwrap();
    assert!(asked(&mut d, &ana).unwrap().is_some());
    let v = here();
    let c = d.h.ask_change(&ana, v, Op::NewOwner { key }, at(d.up)).unwrap();
    let sig = *ed(2).sk.sign(d.h.asked(v).unwrap().0, None);
    d.writing(v, &Proof::Enrol(sig, pk(11).get(&c).touch())).unwrap();
    d.run().unwrap();
    assert_eq!((d.h.owner().copied(), asked(&mut d, &ana)), (Some(key), Ok(None)));
    assert!(d.events.contains(&told(8, What::NewOwner)) && told(8, What::NewOwner).alert());
    // that proof is not an enrolment
    let touch = pk(11).get(&c).sig;
    assert_eq!(d.h.enter(v, &touch, at(d.up), &[8; 32]), Err(No::NotSignedIn));
}

/// The power goes after every single step, and again after every step of the restart. Afterwards the change is there, once,
/// and has been told, wherever it stopped: from the moment it is in the note it cannot be lost.
#[test]
fn power_cut_at_every_step() {
    let base = || {
        let mut d = Dev::two_people();
        let ana = d.sign_in(&pk(11)).unwrap();
        d.run().unwrap();
        (d, ana)
    };
    let (mut whole, ana) = base();
    whole.steps = 0;
    whole.change(&ana, &pk(11), Op::RemoveUser { user: 3 }).unwrap();
    whole.run().unwrap();
    let steps = whole.steps;
    assert_eq!(steps, 8); // keep, write, tell, keep: each before and after
    for first in 0..steps {
        for second in 0..12 {
            let (mut d, ana) = base();
            let w = d.change(&ana, &pk(11), Op::RemoveUser { user: 3 }).unwrap();
            d.left = Some(first);
            assert_eq!(d.run(), Err(Dark));
            assert_eq!(d.h.written(&w), [Written::NotYet, Written::NotYet, Written::WillBe, Written::WillBe, Written::Yes, Written::Yes, Written::Yes, Written::Yes][first as usize]);
            // before it was in the note nobody was told anything, and it never happened
            let happened = first >= 1;
            d.restart();
            if happened && first < 7 {
                assert_eq!((d.h.written(&w), d.h.health()), (Written::WillBe, Health::Loading));
            }
            d.left = Some(second);
            if d.run() == Err(Dark) {
                d.restart();
                d.run().unwrap();
            }
            d.left = None;
            let there = d.db.changes.len() == 5;
            assert_eq!((there, d.h.health()), (happened, Health::Ready), "{first} {second}");
            assert_eq!(d.sign_in(&pk(13)).is_ok(), !happened);
            // told at least once, whenever the power went
            let told = d.events.iter().filter(|e| matches!(e, Event::Changed { number: 5, by: 1, whom: 3, what: What::Removed, .. })).count();
            assert!(if happened { (1..=3).contains(&told) } else { told == 0 }, "{first} {second} {told}");
            let ana = d.sign_in(&pk(11)).unwrap();
            let before = d.db.changes.len();
            let w = d.change(&ana, &pk(11), Op::Review).unwrap();
            d.run().unwrap();
            assert_eq!((d.h.written(&w), d.db.changes.len()), (Written::Yes, before + 1), "{first} {second}");
            assert!(!d.events.iter().any(|e| matches!(e, Event::Stopped(_))));
        }
    }
}

/// A removal is proven, and then everything goes wrong. The person is out from then on, and the alert comes.
#[test]
fn a_removal_is_not_lost() {
    // the power goes before the store has it, and the store is away afterwards
    let mut d = Dev::two_people();
    d.owner(Op::SetRole { user: 3, role: Role::Admin }).unwrap();
    d.run().unwrap();
    let ana = d.sign_in(&pk(11)).unwrap();
    let w = d.change(&ana, &pk(11), Op::RemoveUser { user: 3 }).unwrap();
    let (_, sent) = d.sent();
    d.restart();
    d.events.clear();
    let (Need::Send(job, _), _) = d.need() else { panic!() };
    while d.h.replied(job, None, at(d.up)) {}
    d.up += RETRY_SECS;
    loop {
        // the chain is read to its end, by and by; he is out all the time
        assert!(d.sign_in(&pk(13)).is_err());
        let (need, bytes) = d.need();
        let Need::Send(job, _) = need else { break };
        if bytes == sent {
            while d.h.replied(job, None, at(d.up)) {}
            break;
        }
        let r = d.db.answer(&bytes);
        while d.h.replied(job, Some(&r), at(d.up)) {}
    }
    assert_eq!((d.h.written(&w), d.h.health(), d.sign_in(&pk(13)), d.sign_in(&pk(11)).is_ok()), (Written::WillBe, Health::Writing, Err(No::Busy), true));
    // exactly the same bytes as before the cut, so it does not matter if both arrive
    d.db.answer(&sent);
    d.wait(RETRY_SECS);
    let removed = Event::Changed { number: 6, by: 1, whom: 3, what: What::Removed, admin_less: true };
    assert_eq!((d.h.written(&w), d.db.changes.len(), d.events.contains(&removed), removed.alert()), (Written::Yes, 6, true, true));

    // a connector that refuses the change and shows the chain as it was
    for refusal in [Reply::Gap, Reply::Taken] {
        let mut d = Dev::two_people();
        let (ana, bob) = (d.sign_in(&pk(11)).unwrap(), d.sign_in(&pk(13)).unwrap());
        d.change(&ana, &pk(11), Op::RemoveUser { user: 3 }).unwrap();
        let (mut job, bytes) = d.sent();
        for turn in 0..2 {
            let mut b = vec![0; 16];
            let n = refusal.encode(&mut b).unwrap();
            while d.h.replied(job, Some(&b[..n]), at(d.up)) {}
            assert_eq!((d.me(&bob), d.me(&ana)), (Err(No::Busy), Ok((1, Role::Admin))));
            if turn == 0 {
                // the chain is read again, but nobody has to wait for that: only the change is open
                assert_eq!(d.h.health(), Health::Writing);
                let (Need::Send(read, _), ask) = d.need() else { panic!() };
                let r = d.db.answer(&ask);
                while d.h.replied(read, Some(&r), at(d.up)) {}
                let (Need::Send(again, _), same) = d.need() else { panic!() };
                assert!(same == bytes);
                job = again;
            }
        }
        d.run().unwrap();
        assert_eq!((d.h.health(), d.events.last()), (Health::Stopped(Alarm::NotTaken), Some(&Event::Stopped(Alarm::NotTaken))));
        // he stays out, everybody else goes on, and nothing else is changed
        assert_eq!((d.me(&bob), d.sign_in(&pk(13)), d.me(&ana)), (Err(No::Busy), Err(No::Busy), Ok((1, Role::Admin))));
        assert_eq!(d.change(&ana, &pk(11), Op::Review), Err(No::Stopped));
        // also after a restart; and when the connector is put right, it is done
        d.restart();
        assert_eq!(d.sign_in(&pk(13)), Err(No::NotLoaded));
        d.run().unwrap();
        assert_eq!((d.h.health(), d.db.changes.len()), (Health::Ready, 5));
        assert_eq!(why(d.sign_in(&pk(13))), Why::Unknown);
    }
    // the same without a restart, after somebody has looked at it
    let mut d = Dev::two_people();
    d.invite(Role::Viewer, 105).unwrap();
    d.db.changes.truncate(2);
    let all = Dev::two_people().db;
    d.run().unwrap();
    assert_eq!(d.events[..], [Event::Reloading, Event::Stopped(Alarm::NotTaken)]);
    d.wait(1000);
    assert_eq!((d.events.len(), d.db.changes.len()), (2, 2));
    // looked at too early: it tries as often as the first time, and stops again
    d.h.reload();
    d.run().unwrap();
    assert_eq!(d.events[2..], [Event::Reloading, Event::Stopped(Alarm::NotTaken)]);
    d.db = all;
    d.h.reload();
    d.run().unwrap();
    assert_eq!((d.h.health(), d.h.changes(), d.db.changes.len()), (Health::Ready, 5, 5));
}

/// Answers that come late, twice, or belong to something else.
#[test]
fn an_answer_belongs_to_one_job() {
    let mut d = Dev::two_people();
    let ana = d.sign_in(&pk(11)).unwrap();
    let w = d.change(&ana, &pk(11), Op::Review).unwrap();
    let mut b = vec![0; 16];
    let n = Reply::Kept.encode(&mut b).unwrap();
    let yes = &b[..n];
    let (Need::Keep(old, _), note) = d.need() else { panic!() };
    // nothing more while that is open, and after a minute the same again
    assert_eq!(d.need().0, Need::Nothing);
    d.up += JOB_SECS - 1;
    assert_eq!(d.need().0, Need::Nothing);
    d.up += 1;
    let (Need::Keep(keep, _), again) = d.need() else { panic!() };
    assert!(again == note && old != keep);
    // the note that was given up is not the one that counts, and an answer of the store is not a note
    d.h.kept(old);
    while d.h.replied(old, Some(yes), at(d.up)) {}
    assert_eq!((d.need().0, d.h.health()), (Need::Nothing, Health::Writing));
    d.h.kept(keep);
    let (Need::Send(first, _), bytes) = d.need() else { panic!() };
    d.h.kept(keep);
    d.h.kept(old);
    while d.h.replied(keep, Some(yes), at(d.up)) {}
    assert_eq!((d.h.written(&w), d.need().0), (Written::WillBe, Need::Nothing));
    d.up += JOB_SECS;
    let (Need::Send(second, _), same) = d.need() else { panic!() };
    assert!(same == bytes);
    while d.h.replied(first, Some(yes), at(d.up)) {}
    assert_eq!(d.h.written(&w), Written::WillBe);
    d.db.answer(&bytes);
    while d.h.replied(second, Some(yes), at(d.up)) {}
    assert_eq!(d.h.written(&w), Written::Yes);
    while d.h.replied(second, Some(yes), at(d.up)) {}
    d.run().unwrap();
    assert_eq!((d.h.health(), d.db.changes.len()), (Health::Ready, 5));
    // a page that comes twice while the chain is read
    d.restart();
    let (Need::Send(first, _), ask) = d.need() else { panic!() };
    let page = d.db.answer(&ask);
    while d.h.replied(first, Some(&page), at(d.up)) {}
    while d.h.replied(first, Some(&page), at(d.up)) {}
    let (Need::Send(..), _) = d.need() else { panic!() };
    while d.h.replied(first, Some(&page), at(d.up)) {}
    assert_eq!(d.h.changes(), 2);
    d.up += JOB_SECS;
    d.run().unwrap();
    assert_eq!((d.h.health(), d.h.changes()), (Health::Ready, 5));
}

#[test]
fn the_note() {
    let mut d = Dev::two_people();
    d.invite(Role::Viewer, 105).unwrap();
    let (Need::Keep(..), long) = d.need() else { panic!() };
    // without a change it is short
    let short = d.note.clone();
    assert_eq!((short.len(), short[0]), (57, 1));
    assert!(long.len() > 200 && long[..57] == short[..]);
    for note in [&short, &long] {
        assert!(begin(T, Start::Kept(note)).is_some());
        // another customer's, cut anywhere, from another version, or longer than one can be
        assert!(begin([9; 16], Start::Kept(note)).is_none());
        for n in 0..note.len() {
            assert_eq!(begin(T, Start::Kept(&note[..n])).is_some(), n == 57, "{n}");
        }
        assert!(begin(T, Start::Kept(&[&[2], &note[1..]].concat())).is_none());
        assert!(begin(T, Start::Kept(&[&note[..], &[0]].concat())).is_none());
        assert!(begin(T, Start::Kept(&[&note[..], &[0; 6000]].concat())).is_none());
    }
    // its change belongs to its place
    let mut moved = long.clone();
    moved[24] += 1;
    assert!(begin(T, Start::Kept(&moved)).is_none());
    moved[17..25].fill(255);
    assert!(begin(T, Start::Kept(&moved)).is_none());
    // a database that was emptied is not a new customer, and a first start does not take over what somebody has
    d.note = short.clone();
    d.db = Db::default();
    d.restart();
    d.run().unwrap();
    assert_eq!((d.h.health(), d.sign_in(&pk(11))), (Health::Stopped(Alarm::RolledBack), Err(No::NotLoaded)));
    let mut d = Dev::two_people();
    d.h = begin(T, Start::First).unwrap();
    d.run().unwrap();
    assert_eq!((d.h.health(), d.h.changes()), (Health::Stopped(Alarm::OldNote(1)), 0));
}

#[test]
fn the_store_does_not_answer() {
    let mut d = Dev::two_people();
    let (ana, bob) = (d.sign_in(&pk(11)).unwrap(), d.sign_in(&pk(13)).unwrap());
    let w = d.change(&ana, &pk(11), Op::RemoveUser { user: 3 }).unwrap();
    // whoever it takes something from is out at once, everybody else goes on
    assert_eq!((d.me(&bob), d.me(&ana)), (Err(No::Busy), Ok((1, Role::Admin))));
    assert_eq!(d.sign_in(&pk(13)), Err(No::Busy));
    assert_eq!(d.me(&bob), Err(No::Busy));
    assert_eq!(d.h.health(), Health::Writing);
    let (mut job, sent) = d.sent();
    let mut unavailable = vec![0; 16];
    let n = Reply::Unavailable.encode(&mut unavailable).unwrap();
    for answer in [None, Some(&unavailable[..n]), Some(&b"nonsense"[..]), Some(&[][..])] {
        while d.h.replied(job, answer, at(d.up)) {}
        d.up += RETRY_SECS - 1;
        assert_eq!(d.need().0, Need::Nothing);
        d.up += 1;
        let (Need::Send(next, _), same) = d.need() else { panic!() };
        assert!(same == sent);
        job = next;
        assert_eq!(d.invite(Role::Viewer, 105), Err(No::Busy));
        assert_eq!((d.me(&bob), d.me(&ana)), (Err(No::Busy), Ok((1, Role::Admin))));
    }
    while d.h.replied(job, None, at(d.up)) {}
    d.wait(RETRY_SECS);
    assert_eq!((d.h.written(&w), d.me(&bob)), (Written::Yes, Err(No::Ended(Ended::Person))));
    // it does not answer while the chain is read, either
    d.restart();
    let (Need::Send(job, _), _) = d.need() else { panic!() };
    while d.h.replied(job, None, at(d.up)) {}
    assert_eq!((d.need().0, d.sign_in(&pk(11)), d.h.health(), d.h.changes()), (Need::Nothing, Err(No::NotLoaded), Health::Loading, 0));
    assert_eq!(d.invite(Role::Viewer, 105), Err(No::NotLoaded));
    d.wait(RETRY_SECS);
    assert!(d.sign_in(&pk(11)).is_ok());
    d.invite(Role::Viewer, 105).unwrap();
}

#[test]
fn somebody_works_on_the_database() {
    // rolled back to an older copy
    let mut d = Dev::two_people();
    let old = d.db.clone();
    d.invite(Role::Viewer, 105).unwrap();
    d.run().unwrap();
    let new = d.db.clone();
    d.db = old;
    d.restart();
    d.run().unwrap();
    assert_eq!(d.events.last(), Some(&Event::Stopped(Alarm::RolledBack)));
    assert_eq!((d.h.health(), d.h.changes()), (Health::Stopped(Alarm::RolledBack), 4));
    assert_eq!((d.sign_in(&pk(11)), d.invite(Role::Viewer, 106)), (Err(No::NotLoaded), Err(No::NotLoaded)));
    // put right, it goes on
    d.db = new.clone();
    d.h.reload();
    d.run().unwrap();
    assert_eq!((d.h.health(), d.h.changes()), (Health::Ready, 5));
    let ana = d.sign_in(&Pk { counter: 9, ..pk(11) }).unwrap();
    // a change added by somebody else, noticed at the next write: the store says that the number is taken
    d.db.changes.push(new.changes[4].clone());
    d.change(&ana, &Pk { counter: 10, ..pk(11) }, Op::Review).unwrap();
    assert_eq!(d.me(&ana), Ok((1, Role::Admin)));
    d.run().unwrap();
    assert_eq!(d.events[d.events.len() - 2..], [Event::Reloading, Event::Stopped(Alarm::Foreign(6))]);
    // nobody is locked out, or one row would be enough for that; and an old copy of the passkey is still noticed
    assert_eq!(d.me(&ana), Ok((1, Role::Admin)));
    assert_eq!(why(d.sign_in(&Pk { counter: 10, ..pk(11) })), Why::CopiedKey);
    assert_eq!(d.invite(Role::Viewer, 106), Err(No::Stopped));
    d.db.changes.pop();
    d.h.reload();
    d.run().unwrap();
    assert_eq!((d.h.health(), d.db.changes.len()), (Health::Ready, 6));
    // garbage behind the end stops changes, and only them
    let mut e = Dev::two_people();
    e.db.changes.push(vec![1; 90]);
    e.restart();
    e.run().unwrap();
    assert_eq!(e.events.last(), Some(&Event::Stopped(Alarm::Foreign(5))));
    let ana = e.sign_in(&pk(11)).unwrap();
    assert_eq!((e.me(&ana), e.change(&ana, &pk(11), Op::Review)), (Ok((1, Role::Admin)), Err(No::Stopped)));
    // garbage in the middle: not even the end is known
    let mut e = Dev::two_people();
    e.db.changes[1] = vec![1; 90];
    e.restart();
    e.run().unwrap();
    assert_eq!((e.events.last().copied(), e.sign_in(&pk(11))), (Some(Event::Stopped(Alarm::Foreign(2))), Err(No::NotLoaded)));
}

/// What the owner is told of an attack, through everything.
#[test]
fn attacks() {
    let attack = |d: &mut Dev| {
        d.run().unwrap();
        let found: Vec<_> = d.events.iter().filter_map(|e| if let Event::Attack(f) = e { Some((f.kind, f.user)) } else { None }).collect();
        assert!(d.events.iter().all(|e| !matches!(e, Event::Attack(_)) || e.alert()));
        d.events.clear();
        found
    };
    // a cookie that came to another browser
    let mut d = Dev::two_people();
    let (ana, bob) = (d.sign_in(&pk(11)).unwrap(), d.sign_in(&pk(13)).unwrap());
    assert!(d.h.who(&ana, here(), at(d.up)).is_ok());
    assert_eq!(attack(&mut d), []);
    assert!(d.h.who(&ana, who(7), at(d.up)).is_ok()); // it observes
    d.run().unwrap();
    assert_eq!(d.events, [Event::Attack(Finding { kind: Kind::SessionElsewhere, user: Some(1), address: who(7).address(), count: 1 })]);
    d.events.clear();
    // somebody tries every door
    let (t, mut out) = (at(d.up), vec![0; MAX_NOTE]);
    assert_eq!(d.h.people(&bob, here(), t).map(|_| ()), Err(No::NotAllowed));
    assert_eq!(d.h.ask_names(&bob, here(), 0, t, &mut out), Err(No::NotAllowed));
    assert_eq!(attack(&mut d), []);
    assert_eq!(why(d.change(&bob, &pk(13), Op::RemoveUser { user: 1 })), Why::Change(heqk_idlog::Refused::NotAllowed));
    assert_eq!(attack(&mut d), [(Kind::Probing, Some(3))]);
    let mut e = Dev::two_people();
    let bob = e.sign_in(&pk(13)).unwrap();
    assert_eq!(e.h.waits(&bob, here(), t).map(|_| ()), Err(No::NotAllowed));
    e.h.not_permitted(3, 16, here(), t);
    e.h.not_permitted(3, 17, here(), t);
    assert_eq!(attack(&mut e), [(Kind::Probing, Some(3))]);
    // guessing, and then somebody gets in; the reasons that are no guesses do not count
    let mut d = Dev::two_people();
    for _ in 0..20 {
        assert_eq!(why(d.h.sign_in(here(), &pk(99).get(&[1; 32]).touch(), at(d.up), &[1; 32])), Why::NotAsked);
    }
    assert_eq!(attack(&mut d), []);
    for _ in 0..9 {
        assert!(d.sign_in(&pk(99)).is_err());
        assert!(d.sign_in(&Pk { flags: 1, ..pk(13) }).is_err());
    }
    let ana = d.sign_in(&pk(11)).unwrap();
    let bob = d.sign_in(&pk(13)).unwrap();
    assert_eq!(attack(&mut d), [(Kind::Guessing, None), (Kind::AfterRefusals, Some(1)), (Kind::AfterRefusals, Some(3))]);
    // passkeys that are added from there after that
    for (token, new, by, found) in [(&ana, 21, 11, vec![(Kind::KeyAfterRefusals, Some(1))]), (&bob, 23, 13, vec![(Kind::KeyAfterRefusals, Some(3))])] {
        let r = d.random();
        let c = d.h.ask_new_key(token, here(), at(d.up), r).unwrap();
        let (cd, att) = pk(new).create(&c);
        let c = d.h.new_key(here(), &cd, &att, at(d.up)).unwrap();
        d.writing(here(), &Proof::Touch(pk(by).get(&c).touch())).unwrap();
        assert_eq!(attack(&mut d), found);
    }
    // an invitation that somebody made up
    let mut e = Dev::two_people();
    e.invite(Role::Viewer, 105).unwrap();
    e.run().unwrap();
    for i in 0..10 {
        assert_eq!(attack(&mut e), []);
        assert_eq!(why(e.enrol(5, 100 + (i % 5), &pk(15))), Why::Change(heqk_idlog::Refused::Proof));
    }
    assert_eq!(attack(&mut e), [(Kind::Guessing, None)]);
    // the copy of a passkey
    let mut d = Dev::two_people();
    d.sign_in(&Pk { counter: 5, ..pk(11) }).unwrap();
    assert_eq!(why(d.sign_in(&Pk { counter: 4, ..pk(11) })), Why::CopiedKey);
    assert_eq!(attack(&mut d), [(Kind::CopiedKey, Some(1))]);
}

#[test]
fn what_is_an_alert() {
    let what = |by, what, admin_less| Event::Changed { number: 5, by, whom: 3, what, admin_less };
    let changed = |by, admin_less| what(by, What::Reviewed, admin_less);
    // somebody gets in
    assert!([What::Invited, What::Recovered, What::HardwareOnly].map(|w| what(1, w, false)).iter().all(Event::alert));
    assert!([What::Enrolled, What::Removed, What::Role(Role::Viewer)].map(|w| what(1, w, false)).iter().all(|e| !e.alert()));
    let refused = |why| Event::Refused(heqk_iam::Refusal { why, user: None });
    assert!([changed(0, false), changed(1, true), Event::Stopped(Alarm::Own)].iter().all(Event::alert));
    assert!([changed(1, false), refused(Why::Unknown), Event::SignedIn(1), Event::Proposed { by: 1 }, Event::Reloading].iter().all(|e| !e.alert()));
}

#[test]
fn the_second_admin() {
    let mut d = Dev::two_people();
    let ana = d.sign_in(&pk(11)).unwrap();
    let t = at(d.up);
    assert_eq!(d.h.waits(&ana, here(), t).map(|_| ()), Err(No::NothingWaits));
    assert_eq!(d.h.ask_second(&ana, who(9), &[0; 32], t), Err(No::NothingWaits));
    // the first second admin comes from the owner key
    d.owner(Op::SetRole { user: 3, role: Role::Admin }).unwrap();
    d.run().unwrap();
    d.invite(Role::Viewer, 106).unwrap();
    d.run().unwrap();
    d.enrol(6, 106, &pk(16)).unwrap();
    d.run().unwrap();
    d.events.clear();
    let (bob, cleo) = (d.sign_in(&pk(13)).unwrap(), d.sign_in(&pk(16)).unwrap());
    let op = Op::SetRole { user: 6, role: Role::Admin };
    let (v, t) = (who(203), at(d.up));
    let c = d.h.ask_change(&ana, v, op, t).unwrap();
    assert_eq!(d.h.approve(v, &Proof::Touch(pk(11).get(&c).touch()), t), Ok(Accepted::WaitsForSecond));
    d.run().unwrap();
    assert_eq!(d.events.last(), Some(&Event::Proposed { by: 1 }));
    assert_eq!(d.db.changes.len(), 7);
    // the other admin sees what it is and who opened that account
    let p = d.h.waits(&bob, here(), t).unwrap();
    assert_eq!((p.change.op, p.change.author, p.opened), (op, 1, Some((0, T0 + 10))));
    let shown = p.digest;
    assert_eq!(d.h.waits(&cleo, here(), t).map(|_| ()), Err(No::NotAllowed));
    assert_eq!(d.h.ask_second(&cleo, who(9), &shown, t), Err(No::NotAllowed));
    assert!(d.h.ask_second(&ana, who(9), &shown, t).is_err());
    assert_eq!(d.h.ask_second(&bob, who(9), &[0; 32], t), Err(No::NothingWaits));
    let c = d.h.ask_second(&bob, who(9), &shown, t).unwrap();
    let Ok(Accepted::Writing(w)) = d.h.approve_second(who(9), &pk(13).get(&c).touch(), t) else { panic!() };
    // it does not wait any more, and nobody can approve it twice
    assert_eq!(d.h.waits(&bob, here(), t).map(|_| ()), Err(No::NothingWaits));
    assert_eq!(d.h.ask_second(&bob, who(9), &shown, t), Err(No::Busy));
    assert_eq!(d.h.approve_second(who(9), &pk(13).get(&c).touch(), t), Err(No::Busy));
    d.run().unwrap();
    assert_eq!((d.h.written(&w), d.me(&cleo)), (Written::Yes, Ok((6, Role::Admin))));
    // an admin who loses the role: said in the event, because one admin can still do that to all the others
    d.change(&ana, &pk(11), Op::SetRole { user: 6, role: Role::Viewer }).unwrap();
    d.run().unwrap();
    // a recovery takes over an account: all its passkeys stop
    let until = T0 + d.up + 3600;
    d.owner(Op::Recover { user: 3, key: *ed(108).pk, until }).unwrap();
    d.run().unwrap();
    d.up += heqk_idlog::LET_IN_SECS; // until then nobody else goes first
    d.change(&ana, &pk(11), Op::RemoveUser { user: 3 }).unwrap();
    d.run().unwrap();
    d.change(&ana, &pk(11), Op::RemoveUser { user: 6 }).unwrap();
    d.run().unwrap();
    let less: Vec<_> = d.events.iter().filter_map(|e| if let Event::Changed { whom, what, admin_less, .. } = e { Some((*whom, *what, *admin_less)) } else { None }).collect();
    assert_eq!(less, [(6, What::Role(Role::Admin), false), (6, What::Role(Role::Viewer), true), (3, What::Recovered, true), (3, What::Removed, false), (6, What::Removed, false)]);
    // another change makes a waiting one void
    let mut e = Dev::two_people();
    e.owner(Op::SetRole { user: 3, role: Role::Admin }).unwrap();
    e.run().unwrap();
    let ana = e.sign_in(&pk(11)).unwrap();
    let t = at(e.up);
    let until = T0 + e.up + 3600;
    let c = e.h.ask_change(&ana, v, Op::Invite { role: Role::Admin, key: *ed(107).pk, until }, t).unwrap();
    assert_eq!(e.h.approve(v, &Proof::Touch(pk(11).get(&c).touch()), t), Ok(Accepted::WaitsForSecond));
    assert!(e.h.waits(&ana, here(), t).is_ok());
    e.invite(Role::Viewer, 108).unwrap();
    e.run().unwrap();
    assert_eq!(e.h.waits(&ana, here(), t).map(|_| ()), Err(No::NothingWaits));
}

/// Whoever loses a passkey or is recovered is out from the approval on, and does not wait for the store.
#[test]
fn out_from_the_approval_on() {
    for what in 0..3 {
        let mut d = Dev::two_people();
        let bob = d.sign_in(&pk(13)).unwrap();
        let ana = d.sign_in(&pk(11)).unwrap();
        if what == 0 {
            // the last one cannot be taken away
            let (v, r) = (who(9), d.random());
            let c = d.h.ask_new_key(&bob, v, at(d.up), r).unwrap();
            let (cd, att) = pk(23).create(&c);
            let c = d.h.new_key(v, &cd, &att, at(d.up)).unwrap();
            d.writing(v, &Proof::Touch(pk(13).get(&c).touch())).unwrap();
            d.run().unwrap();
        }
        d.h.reload(); // nothing has stopped, so this does nothing
        assert_eq!(d.h.health(), Health::Ready);
        let id = pk(13).id;
        let op = match what {
            0 => Op::RemoveKey { user: 3, id: &id },
            1 => Op::Recover { user: 3, key: *ed(130).pk, until: T0 + d.up + 3600 },
            _ => Op::SetRole { user: 3, role: Role::Analyst },
        };
        d.owner(op).unwrap();
        d.h.reload();
        assert_eq!((d.h.health(), d.me(&bob), d.me(&ana)), (Health::Writing, Err(No::Busy), Ok((1, Role::Admin))), "{what}");
        assert_eq!(d.sign_in(&pk(13)), Err(No::Busy), "{what}");
        d.run().unwrap();
        assert_eq!((d.h.health(), d.me(&bob).is_ok()), (Health::Ready, what == 2), "{what}");
    }
}

/// It lives in a static and starts once. Until then nothing happens and nobody gets in.
#[test]
fn before_the_start() {
    let mut h = H::empty();
    let mut out = buffer();
    assert_eq!((h.need(at(10), &mut out), h.health(), h.the_end()), (Need::Nothing, Health::Loading, None));
    assert_eq!(h.ask_sign_in(here(), at(10), [1; 32]), Err(No::NotLoaded));
    assert_eq!(h.owner_change(here(), Op::RemoveUser { user: 1 }, at(10)), Err(No::NotLoaded));
    h.reload();
    let site = || Site { origin: ORIGIN, rp_id_hash: rp() };
    let start = |h: &mut H, start| h.start(T, *ed(1).pk, site(), CustomerKey::new(&[7; 32]), start);
    // a note of somebody else, or half of one with a change in it: still empty, and it can go on without the note
    let mut d = Dev::two_people();
    d.owner(Op::RemoveUser { user: 3 }).unwrap();
    d.sent();
    let (whole, n) = (d.note.clone(), d.note.len());
    assert!(!start(&mut h, Start::Kept(&whole[..n - 1])));
    assert_eq!((h.need(at(10), &mut out), h.health()), (Need::Nothing, Health::Loading));
    assert!(start(&mut h, Start::NoNote([5; 32])));
    assert!(!start(&mut h, Start::First));
    d.h = h;
    d.run().unwrap();
    assert_eq!((d.h.health(), d.h.the_end().unwrap()[72..].to_vec()), (Health::Stopped(Alarm::NoNote), vec![5; 32]));
}

/// One change is checked in a call, however many a page has. When the line breaks in between, it goes on from there.
#[test]
fn one_change_in_a_call() {
    let mut d = Dev::two_people();
    d.restart();
    let (Need::Send(job, _), ask) = d.need() else { panic!() };
    let page = d.db.answer(&ask);
    assert_eq!(d.h.changes(), 0);
    assert!(d.h.replied(job, Some(&page), at(d.up)));
    assert_eq!((d.h.changes(), d.h.health(), d.sign_in(&pk(11))), (1, Health::Loading, Err(No::NotLoaded)));
    assert_eq!(d.need().0, Need::Nothing); // the answer is still being read
    assert!(d.h.replied(job, Some(&page), at(d.up)));
    assert_eq!(d.h.changes(), 2);
    assert!(!d.h.replied(job, Some(&page), at(d.up)));
    assert!(!d.h.replied(job, Some(&page), at(d.up))); // done with it
    let (Need::Send(job, _), ask) = d.need() else { panic!() };
    let page = d.db.answer(&ask);
    assert!(d.h.replied(job, Some(&page), at(d.up)));
    assert!(!d.h.replied(job, None, at(d.up)));
    assert_eq!(d.h.changes(), 3);
    d.wait(RETRY_SECS);
    assert_eq!((d.h.changes(), d.h.health()), (4, Health::Ready));
}

/// The clock is wrong by years. An admin's change does not write that down, somebody is told, and the owner key goes on.
#[test]
fn a_wrong_clock() {
    let years = |up| Time { up, clock: Some(T0 + up + 9 * 365 * 86400) };
    let mut d = Dev::two_people();
    let ana = d.sign_in(&pk(11)).unwrap();
    d.run().unwrap();
    d.events.clear();
    let r = d.h.ask_change(&ana, here(), Op::Review, years(d.up));
    assert_eq!(why(r), Why::Change(heqk_idlog::Refused::Ahead));
    d.run().unwrap();
    assert_eq!((d.events.len(), d.events[0].alert()), (1, true));
    d.change(&ana, &pk(11), Op::Review).unwrap();
    d.run().unwrap();
    // nobody has changed anything for longer than that: the owner key says that the time is right
    d.up += heqk_idlog::QUIET_SECS + 1;
    let ana = d.sign_in(&pk(11)).unwrap();
    assert_eq!(why(d.change(&ana, &pk(11), Op::Review)), Why::Change(heqk_idlog::Refused::Ahead));
    d.owner(Op::SetRole { user: 1, role: Role::Admin }).unwrap();
    d.run().unwrap();
    d.change(&ana, &pk(11), Op::Review).unwrap();
    // no clock: nobody is in, and nothing is written
    let none = Time { up: d.up, clock: None };
    d.run().unwrap();
    assert_eq!(d.h.who(&ana, here(), none), Err(No::Ended(Ended::NoClock)));
    assert_eq!(why(d.h.owner_change(here(), Op::RemoveUser { user: 3 }, none)), Why::NoClock);
    assert!(d.me(&ana).is_ok());
}

/// Three admins. While Bob looks at Ana's proposal, Cleo cannot put another one in its place.
#[test]
fn a_proposal_is_not_replaced() {
    let mut d = Dev::two_people();
    d.owner(Op::SetRole { user: 3, role: Role::Admin }).unwrap();
    d.run().unwrap();
    d.invite(Role::Admin, 106).unwrap();
    d.run().unwrap();
    d.enrol(6, 106, &pk(16)).unwrap();
    d.run().unwrap();
    let (ana, bob, cleo) = (d.sign_in(&pk(11)).unwrap(), d.sign_in(&pk(13)).unwrap(), d.sign_in(&pk(16)).unwrap());
    let until = T0 + d.up + 3600;
    let invite = |key: u8| Op::Invite { role: Role::Admin, key: *ed(key).pk, until };
    let propose = |d: &mut Dev, v: u8, token: &[u8; 32], key: &Pk, op: Op| {
        let c = d.h.ask_change(token, who(v), op, at(d.up))?;
        d.h.approve(who(v), &Proof::Touch(key.get(&c).touch()), at(d.up))
    };
    // Cleo is asked before there is a proposal, and answers afterwards
    let early = d.h.ask_change(&cleo, who(60), invite(120), at(d.up)).unwrap();
    assert_eq!(propose(&mut d, 50, &ana, &pk(11), invite(119)), Ok(Accepted::WaitsForSecond));
    let shown = d.h.waits(&bob, here(), at(d.up)).unwrap().digest;
    assert_eq!(d.h.approve(who(60), &Proof::Touch(pk(16).get(&early).touch()), at(d.up)), Err(No::AnotherWaits));
    assert_eq!(propose(&mut d, 61, &cleo, &pk(16), invite(121)), Err(No::AnotherWaits));
    assert!(d.h.asked(who(61)).is_none());
    assert_eq!(d.h.take_back(&cleo, here(), at(d.up)), Err(No::NothingWaits));
    assert_eq!(d.h.waits(&bob, here(), at(d.up)).unwrap().digest, shown);
    // Ana may replace her own. Then what Bob has on his screen is void, and he has to look again
    assert_eq!(propose(&mut d, 50, &ana, &pk(11), invite(122)), Ok(Accepted::WaitsForSecond));
    assert_eq!(d.h.ask_second(&bob, who(51), &shown, at(d.up)), Err(No::NothingWaits));
    let now = d.h.waits(&bob, here(), at(d.up)).unwrap().digest;
    assert!(d.h.ask_second(&bob, who(51), &now, at(d.up)).is_ok());
    // replacing it does not make it wait longer
    d.up += 60;
    let mut e = Dev::two_people();
    e.owner(Op::SetRole { user: 3, role: Role::Admin }).unwrap();
    e.run().unwrap();
    let (a, b) = (e.sign_in(&pk(11)).unwrap(), e.sign_in(&pk(13)).unwrap());
    propose(&mut e, 50, &a, &pk(11), invite(119)).unwrap();
    e.up += heqk_iam::SECOND_SECS - 1;
    propose(&mut e, 50, &a, &pk(11), invite(120)).unwrap();
    assert!(e.h.waits(&b, here(), at(e.up)).is_ok());
    e.up += 1;
    assert_eq!(e.h.waits(&b, here(), at(e.up)).map(|_| ()), Err(No::NothingWaits));
    // she takes it back, and Cleo's can wait
    d.h.take_back(&ana, here(), at(d.up)).unwrap();
    assert_eq!(d.h.waits(&bob, here(), at(d.up)).map(|_| ()), Err(No::NothingWaits));
    assert_eq!(propose(&mut d, 61, &cleo, &pk(16), invite(121)), Ok(Accepted::WaitsForSecond));
    // after ten minutes it is over, for looking at it and for holding up others
    d.up += heqk_iam::SECOND_SECS - 1;
    assert_eq!(propose(&mut d, 50, &ana, &pk(11), invite(123)), Err(No::AnotherWaits));
    d.up += 1;
    assert_eq!(d.h.waits(&bob, here(), at(d.up)).map(|_| ()), Err(No::NothingWaits));
    assert_eq!(propose(&mut d, 50, &ana, &pk(11), invite(123)), Ok(Accepted::WaitsForSecond));
}

#[test]
fn every_session() {
    let mut d = Dev::two_people();
    let ana = d.sign_in(&pk(11)).unwrap();
    d.up += 1;
    // the fifth session of one person ends the one unused for longest, never one of somebody else
    let mut bobs = vec![];
    for _ in 0..PER_PERSON {
        bobs.push(d.sign_in(&pk(13)).unwrap());
        d.up += 1;
    }
    assert_eq!(d.me(&bobs[0]), Ok((3, Role::Viewer)));
    d.up += 1;
    bobs.push(d.sign_in(&pk(13)).unwrap());
    assert_eq!(bobs.iter().map(|t| d.me(t).is_ok()).collect::<Vec<_>>(), [true, false, true, true, true]);
    assert!(d.me(&ana).is_ok());
    let ana2 = d.sign_in(&pk(11)).unwrap();
    // all of one's own at once
    d.h.sign_out_everywhere(&bobs[0], here(), at(d.up)).unwrap();
    assert!(bobs.iter().all(|t| d.h.who(t, here(), at(d.up)) == Err(No::NotSignedIn)));
    assert!(d.me(&ana2).is_ok());
    // a clock that is not set throws nobody out for good
    assert_eq!(d.h.who(&ana2, here(), Time { up: d.up, clock: None }), Err(No::Ended(Ended::NoClock)));
    assert!(d.me(&ana2).is_ok());
    // a confirmation: this person, this action, once, and not with a cookie of somebody else
    let (v, r) = (who(9), d.random());
    let c = d.h.ask_confirm(&ana2, v, [7; 32], at(d.up), r).unwrap();
    let touch = pk(11).get(&c);
    let bob = d.sign_in(&pk(13)).unwrap();
    let (mine, r) = (who(10), d.random());
    let b = d.h.ask_confirm(&bob, mine, [8; 32], at(d.up), r).unwrap();
    assert_eq!(why(d.h.confirm(&ana2, mine, &pk(13).get(&b).touch(), at(d.up))), Why::Unknown);
    assert_eq!(d.h.confirm(&bobs[0], v, &touch.touch(), at(d.up)), Err(No::NotSignedIn));
    assert_eq!(d.h.confirm(&ana2, v, &touch.touch(), at(d.up)), Ok(([7; 32], Role::Admin)));
    assert_eq!(why(d.h.confirm(&ana2, v, &touch.touch(), at(d.up))), Why::NotAsked);
    // one more passkey for oneself, and only while signed in
    let r = d.random();
    assert_eq!(d.h.ask_new_key(&bobs[0], v, at(d.up), r), Err(No::NotSignedIn));
    let c = d.h.ask_new_key(&ana2, v, at(d.up), r).unwrap();
    let (cd, att) = pk(21).create(&c);
    let c = d.h.new_key(v, &cd, &att, at(d.up)).unwrap();
    d.writing(v, &Proof::Touch(pk(11).get(&c).touch())).unwrap();
    d.run().unwrap();
    assert_eq!(d.events.last(), Some(&Event::Changed { number: 5, by: 1, whom: 1, what: What::KeyAdded, admin_less: false }));
    // taking a passkey back ends the sessions it opened
    let with21 = d.sign_in(&pk(21)).unwrap();
    d.change(&ana2, &pk(11), Op::RemoveKey { user: 1, id: &pk(21).id }).unwrap();
    d.run().unwrap();
    assert_eq!((d.me(&with21), d.me(&ana2)), (Err(No::Ended(Ended::Key)), Ok((1, Role::Admin))));
    // the owner key can be asked, and the question taken back
    d.h.owner_change(v, Op::RemoveUser { user: 3 }, at(d.up)).unwrap();
    assert!(d.h.asked(v).is_some());
    assert_eq!(why(d.change(&ana2, &pk(11), Op::Review)), Why::Writing);
    d.h.withdraw(v);
    d.change(&ana2, &pk(11), Op::Review).unwrap();
}

/// Everybody has their places, and nobody takes one from somebody else.
#[test]
fn a_full_house() {
    let mut d = Dev::two_people();
    let mut keys = vec![pk(11), pk(13)];
    for n in 0..6u8 {
        d.invite(Role::Viewer, 110 + n).unwrap();
        d.run().unwrap();
        d.enrol(5 + 2 * u64::from(n), 110 + n, &pk(30 + n)).unwrap();
        d.run().unwrap();
        keys.push(pk(30 + n));
    }
    let tokens: Vec<_> = (0..PER_PERSON).flat_map(|_| keys.clone()).map(|k| d.sign_in(&k).unwrap()).collect();
    assert!(tokens.iter().all(|t| d.me(t).is_ok()));
    // somebody goes, and a new person finds room
    d.owner(Op::RemoveUser { user: 15 }).unwrap();
    d.run().unwrap();
    d.invite(Role::Viewer, 120).unwrap();
    d.run().unwrap();
    d.enrol(18, 120, &pk(40)).unwrap();
    d.run().unwrap();
    d.events.clear();
    d.sign_in(&pk(40)).unwrap();
    d.run().unwrap();
    assert_eq!(d.events, [vec![Event::SessionEnded(15, Ended::Person); 4], vec![Event::SignedIn(18)]].concat());
    assert_eq!(tokens.iter().filter(|t| d.me(t).is_ok()).count(), 28);
    // looking at the others does not keep them alive
    d.up += 14 * 60;
    d.sign_in(&pk(13)).unwrap();
    d.up += 60;
    d.sign_in(&pk(13)).unwrap();
    assert_eq!(d.me(&tokens[0]), Err(No::NotSignedIn)); // the admin's fifteen minutes
    assert!(d.me(&tokens[2]).is_ok());
}

/// Neither a stranger nor somebody inside can crowd out what an owner has to see, or hold up the changes with it.
#[test]
fn nobody_pushes_out_alarms() {
    let mut d = Dev::two_people();
    for _ in 0..100 {
        let _ = d.sign_in(&pk(99));
    }
    let ana = d.sign_in(&pk(11)).unwrap();
    let missed: u32 = d.h.missed().iter().sum();
    assert_eq!(d.need_now().0, Need::Tell);
    d.run().unwrap();
    let refused = d.events.iter().filter(|e| matches!(e, Event::Refused(_))).count();
    assert_eq!((refused, refused + missed as usize, d.h.missed()), (12, 100, [0; 4]));
    let told: Vec<_> = d.events.iter().filter(|e| !matches!(e, Event::Refused(_))).map(|e| (e.alert(), if let Event::Attack(f) = e { Some(f.kind) } else { None })).collect();
    assert_eq!(told, [(true, Some(Kind::Guessing)), (false, None), (true, Some(Kind::AfterRefusals))]);
    d.events.clear();
    // a viewer signs in and out all day; then his passkey turns out to be copied, and it is told
    for n in 1..100 {
        let t = d.sign_in(&Pk { counter: n, ..pk(13) }).unwrap();
        d.h.sign_out(&t);
    }
    for _ in 0..100 {
        assert!(d.sign_in(&Pk { counter: 5, ..pk(13) }).is_err());
    }
    // the owner's change goes on, although somebody causes an event before every single step, and nobody takes them
    let w = d.change(&ana, &pk(11), Op::RemoveUser { user: 3 }).unwrap();
    for _ in 0..20 {
        let _ = d.sign_in(&pk(99));
        match d.need_now() {
            (Need::Keep(job, _), note) => {
                d.note = note;
                d.h.kept(job);
            }
            (Need::Send(job, _), bytes) => {
                let r = d.db.answer(&bytes);
                while d.h.replied(job, Some(&r), at(d.up)) {}
            }
            _ => {}
        }
        if d.h.written(&w) == Written::Yes {
            break;
        }
    }
    assert_eq!(d.h.written(&w), Written::Yes);
    // but it is not done before it is told
    for _ in 0..5 {
        assert_eq!(d.need_now().0, Need::Tell);
    }
    d.run().unwrap();
    assert_eq!(d.h.health(), Health::Ready);
    let copied = |e: &&Event| matches!(e, Event::Attack(Finding { kind: Kind::CopiedKey, user: Some(3), .. }));
    assert_eq!((d.events.iter().filter(copied).count(), matches!(d.events.last(), Some(Event::Changed { whom: 3, what: What::Removed, .. }))), (1, true));
    // an alarm at the start is told although nothing is changed, and while a request is open
    d.db.changes.truncate(2);
    d.restart();
    d.events.clear();
    d.run().unwrap();
    assert_eq!(d.events, [Event::Stopped(Alarm::RolledBack)]);
    // and it has a place of its own: people who sign in and out all day, untold, do not take it
    let mut e = Dev::two_people();
    e.db.changes.push(vec![1; 90]);
    e.restart();
    e.run().unwrap();
    e.events.clear();
    for n in 1..20 {
        let t = e.sign_in(&Pk { counter: n, ..pk(13) }).unwrap();
        e.h.sign_out(&t);
    }
    e.h.reload();
    for _ in 0..20 {
        if let (Need::Send(job, _), bytes) = e.need_now() {
            let r = e.db.answer(&bytes);
            while e.h.replied(job, Some(&r), at(e.up)) {}
        }
    }
    assert_eq!(e.h.health(), Health::Stopped(Alarm::Foreign(5)));
    assert!(e.h.missed().iter().sum::<u32>() > 0);
    e.run().unwrap();
    assert!(e.events.contains(&Event::Stopped(Alarm::Foreign(5))));
    let mut e = Dev::two_people();
    e.restart();
    let (Need::Send(job, _), _) = e.need() else { panic!() };
    e.h.owner_change(here(), Op::Review, at(e.up)).unwrap_err();
    assert_eq!(e.need().0, Need::Nothing);
    while e.h.replied(job, Some(&[]), at(e.up)) {}
}

/// The device takes every event at once, and a stranger causes the next one before every step. The change still ends.
#[test]
fn a_change_ends_while_a_stranger_knocks() {
    let mut d = Dev::two_people();
    let ana = d.sign_in(&pk(11)).unwrap();
    let w = d.change(&ana, &pk(11), Op::RemoveUser { user: 3 }).unwrap();
    for _ in 0..20 {
        let _ = d.sign_in(&pk(99));
        match d.need_now() {
            (Need::Keep(job, _), note) => {
                d.note = note;
                d.h.kept(job);
            }
            (Need::Send(job, _), bytes) => {
                let r = d.db.answer(&bytes);
                while d.h.replied(job, Some(&r), at(d.up)) {}
            }
            (Need::Tell, _) => d.tell(),
            (Need::Nothing, _) => {}
        }
    }
    assert_eq!((d.h.written(&w), d.h.health()), (Written::Yes, Health::Ready));
    assert_eq!(d.note.len(), 57);
}

/// A row nobody can open after the last change, and no change of ours on its way: people get in, and looking again is "loading".
#[test]
fn looking_again_is_loading() {
    let mut d = Dev::two_people();
    d.db.changes.push(vec![1; 90]);
    d.restart();
    d.run().unwrap();
    assert_eq!(d.h.health(), Health::Stopped(Alarm::Foreign(5)));
    d.h.reload();
    assert_eq!(d.h.health(), Health::Loading);
    // nobody has taken the alarm yet, and somebody inside signs in and out all day: it is still there
    d.restart();
    while d.h.health() == Health::Loading {
        let (Need::Send(job, _), bytes) = d.need_now() else { panic!() };
        let r = d.db.answer(&bytes);
        while d.h.replied(job, Some(&r), at(d.up)) {}
    }
    d.events.clear();
    for _ in 0..40 {
        let t = d.sign_in(&pk(13)).unwrap();
        d.h.sign_out(&t);
    }
    d.tell();
    assert_eq!(d.events.iter().filter(|e| **e == Event::Stopped(Alarm::Foreign(5))).count(), 1);
    d.h.reload();
    d.db.changes.pop();
    d.run().unwrap();
    assert_eq!(d.h.health(), Health::Ready);
}

/// More attacks at once than there are places: what finds none is not used up, it is said when there is room.
#[test]
fn an_attack_without_a_place_is_said_later() {
    let mut d = Dev::two_people();
    let knock = |d: &mut Dev, from: u8| {
        let (r, token) = (d.random(), d.random());
        let c = d.h.ask_sign_in(who(from), at(d.up), r).unwrap();
        d.h.sign_in(who(from), &pk(99).get(&c).touch(), at(d.up), &token).unwrap_err();
    };
    let guessing = |d: &Dev, from: u8| d.events.iter().filter(|e| matches!(e, Event::Attack(f) if f.kind == Kind::Guessing && f.address == who(from).address())).count();
    for from in 100..112 {
        for _ in 0..10 {
            knock(&mut d, from);
        }
    }
    d.run().unwrap();
    let said: usize = (100..112).map(|a| guessing(&d, a)).sum();
    assert!((1..12).contains(&said), "{said}");
    for from in 100..112 {
        knock(&mut d, from);
        d.run().unwrap();
        assert_eq!(guessing(&d, from), 1, "{from}");
    }
}

/// A note that is older than the store: the last changes are genuine, and the device does not know them.
#[test]
fn an_old_note() {
    let mut d = Dev::two_people();
    let old = d.note.clone();
    let ana = d.sign_in(&pk(11)).unwrap();
    d.change(&ana, &pk(11), Op::RemoveUser { user: 3 }).unwrap();
    let (Need::Keep(..), on_the_way) = d.need() else { panic!() };
    d.up += JOB_SECS;
    d.run().unwrap();
    let new = d.note.clone();
    // with it, whoever was removed would get in
    d.note = old;
    d.restart();
    d.run().unwrap();
    assert_eq!((d.h.health(), d.events.last()), (Health::Stopped(Alarm::OldNote(5)), Some(&Event::Stopped(Alarm::OldNote(5)))));
    assert_eq!((d.sign_in(&pk(13)), d.sign_in(&pk(11))), (Err(No::NotLoaded), Err(No::NotLoaded)));
    d.h.reload();
    assert_eq!(d.sign_in(&pk(13)), Err(No::NotLoaded));
    d.run().unwrap();
    assert_eq!(d.h.health(), Health::Stopped(Alarm::OldNote(5)));
    // the one from before the write knows it, and so does the right one
    for note in [on_the_way, new] {
        d.note = note;
        d.restart();
        d.run().unwrap();
        assert_eq!((d.h.health(), why(d.sign_in(&pk(13)))), (Health::Ready, Why::Unknown));
    }
    // a second machine writes for the same customer while this one runs
    let mut two = Dev::two_people();
    two.note = d.note.clone();
    two.db = d.db.clone();
    two.restart();
    two.run().unwrap();
    two.invite(Role::Viewer, 105).unwrap();
    two.run().unwrap();
    d.db = two.db.clone();
    let ana = d.sign_in(&pk(11)).unwrap();
    d.change(&ana, &pk(11), Op::Review).unwrap();
    d.run().unwrap();
    assert_eq!((d.h.health(), d.me(&ana)), (Health::Stopped(Alarm::OldNote(6)), Err(No::NotLoaded)));
}

/// The note is gone for good. The owner key says where the chain ends, and only then somebody gets in.
#[test]
fn no_note() {
    let mut d = Dev::two_people();
    let changes = d.db.changes.clone();
    let lost = |d: &mut Dev| {
        let random = d.random();
        d.h = begin(T, Start::NoNote(random)).unwrap();
        d.events.clear();
        d.run().unwrap();
    };
    assert_eq!((d.h.the_end(), d.h.resume(&[0; 64])), (None, false));
    lost(&mut d);
    assert_eq!((d.h.health(), &d.events[..], d.h.changes()), (Health::Stopped(Alarm::NoNote), &[Event::Stopped(Alarm::NoNote)][..], 4));
    assert_eq!((d.sign_in(&pk(11)), d.invite(Role::Viewer, 105)), (Err(No::NotLoaded), Err(No::NotLoaded)));
    d.h.reload();
    d.run().unwrap();
    assert_eq!((d.h.health(), d.sign_in(&pk(11))), (Health::Stopped(Alarm::NoNote), Err(No::NotLoaded)));
    let end = d.h.the_end().unwrap();
    assert_eq!((&end[..24], &end[24..32], &end[64..72]), (&b"HQIDEND1customer-number1"[..], &4u64.to_be_bytes()[..], &(T0 + 10).to_be_bytes()[..]));
    // another key, another end, another customer
    let sig = |text: &[u8]| *ed(1).sk.sign(text, None);
    assert!(!d.h.resume(&ed(2).sk.sign(&end, None)));
    for i in [0, 8, 31, 32, 71, 72, 103] {
        let mut other = end;
        other[i] ^= 1;
        assert!(!d.h.resume(&sig(&other)), "{i}");
    }
    assert_eq!((d.h.health(), d.sign_in(&pk(11))), (Health::Stopped(Alarm::NoNote), Err(No::NotLoaded)));
    assert!(d.h.resume(&sig(&end)));
    assert!(!d.h.resume(&sig(&end)));
    assert_eq!(d.sign_in(&pk(11)), Err(No::NotLoaded)); // it is read once more first
    d.events.clear();
    d.run().unwrap();
    assert_eq!((&d.events[..], Event::Resumed(4).alert(), d.h.health()), (&[Event::Resumed(4)][..], true, Health::Ready));
    assert!(d.sign_in(&pk(11)).is_ok());
    // it has a note again, and goes on
    d.invite(Role::Viewer, 105).unwrap();
    d.run().unwrap();
    d.restart();
    d.run().unwrap();
    assert_eq!((d.h.health(), d.h.changes()), (Health::Ready, 5));
    // the signature is not good again: not for the end there is now, and not when somebody cuts the store back to the old one
    lost(&mut d);
    assert!(!d.h.resume(&sig(&end)));
    let all = std::mem::replace(&mut d.db.changes, changes);
    lost(&mut d);
    let again = d.h.the_end().unwrap();
    assert_eq!((again[..72] == end[..72], d.h.resume(&sig(&end))), (true, false));
    // and what the store got after the signature does not count
    assert!(d.h.resume(&sig(&again)));
    d.db.changes = all;
    d.run().unwrap();
    assert_eq!((d.h.health(), d.sign_in(&pk(11))), (Health::Stopped(Alarm::OldNote(5)), Err(No::NotLoaded)));
}

/// After a start, an admin signs in between two answers of the store, with a passkey that counts. Their change stays good.
#[test]
fn signing_in_while_a_change_goes_on() {
    let key = |n| Pk { counter: n, ..pk(11) };
    for garbage in [false, true] {
        let mut d = Dev::two_people();
        let ana = d.sign_in(&key(4)).unwrap();
        d.change(&ana, &key(5), Op::RemoveUser { user: 3 }).unwrap();
        d.sent();
        d.restart();
        if garbage {
            d.db.changes.push(vec![1; 90]);
        }
        let mut n = 6;
        for _ in 0..12 {
            match d.need() {
                (Need::Send(job, _), bytes) => {
                    let r = d.db.answer(&bytes);
                    while d.h.replied(job, Some(&r), at(d.up)) {}
                }
                (Need::Keep(job, _), note) => {
                    d.note = note;
                    d.h.kept(job);
                }
                (Need::Tell, _) => d.tell(),
                (Need::Nothing, _) => {}
            }
            if garbage && d.h.health() == Health::Stopped(Alarm::Foreign(5)) {
                assert!(d.sign_in(&key(n)).is_ok());
                assert_eq!(d.sign_in(&pk(13)), Err(No::Busy));
                n += 1;
                d.db.changes.pop();
                d.h.reload();
            }
            n += u32::from(d.sign_in(&key(n)).is_ok());
        }
        assert!(n > 8);
        assert_eq!((d.h.health(), d.db.changes.len()), (Health::Ready, 5));
        assert!(d.sign_in(&pk(13)).is_err());
    }
}

/// Bob's proposal waits. What Ana does next must not take away his touch, also when his passkey counts.
#[test]
fn a_touch_that_waits_is_kept() {
    let mut d = Dev::two_people();
    d.owner(Op::SetRole { user: 3, role: Role::Admin }).unwrap();
    d.run().unwrap();
    let bobs = |n| Pk { counter: n, ..pk(13) };
    let (ana, bob) = (d.sign_in(&pk(11)).unwrap(), d.sign_in(&bobs(1)).unwrap());
    let (t, until) = (at(d.up), T0 + 3600);
    let invite = |key: u8| Op::Invite { role: Role::Admin, key: *ed(key).pk, until };
    let hers = d.h.ask_change(&ana, who(50), invite(119), t).unwrap();
    let his = d.h.ask_change(&bob, who(51), invite(120), t).unwrap();
    assert_eq!(d.h.approve(who(51), &Proof::Touch(bobs(2).get(&his).touch()), t), Ok(Accepted::WaitsForSecond));
    assert_eq!(d.h.approve(who(50), &Proof::Touch(pk(11).get(&hers).touch()), t), Err(No::AnotherWaits));
    d.sign_in(&bobs(3)).unwrap();
    let shown = d.h.waits(&ana, here(), t).unwrap().digest;
    let c = d.h.ask_second(&ana, who(50), &shown, t).unwrap();
    assert!(matches!(d.h.approve_second(who(50), &pk(11).get(&c).touch(), t), Ok(Accepted::Writing(_))));
    // the copy of the second admin's passkey is named, whoever was first
    let shown = {
        let mut d = Dev::two_people();
        d.owner(Op::SetRole { user: 3, role: Role::Admin }).unwrap();
        d.run().unwrap();
        let (ana, bob) = (d.sign_in(&pk(11)).unwrap(), d.sign_in(&bobs(9)).unwrap());
        let hers = d.h.ask_change(&ana, who(50), invite(119), at(d.up)).unwrap();
        d.h.approve(who(50), &Proof::Touch(pk(11).get(&hers).touch()), at(d.up)).unwrap();
        // the next proposal is refused before anybody touches a key for it
        assert_eq!(d.h.ask_change(&bob, who(51), invite(120), at(d.up)), Err(No::AnotherWaits));
        let shown = d.h.waits(&bob, here(), at(d.up)).unwrap().digest;
        let c = d.h.ask_second(&bob, who(51), &shown, at(d.up)).unwrap();
        let r = d.h.approve_second(who(51), &bobs(4).get(&c).touch(), at(d.up));
        assert!(matches!(r, Err(No::Refused(r)) if r.why == Why::CopiedKey && r.user == Some(3)), "{r:?}");
        d.run().unwrap();
        d.events.iter().filter(|e| e.alert() && matches!(e, Event::Attack(f) if f.kind == Kind::CopiedKey && f.user == Some(3))).count()
    };
    assert_eq!(shown, 1);
    let copied = |user| Event::Refused(heqk_iam::Refusal { why: Why::CopiedKey, user });
    assert_eq!((copied(None).alert(), copied(Some(3)).alert()), (true, false));
    // the copy of a passkey that is used for a change is named as well
    let mut d = Dev::two_people();
    let ana = d.sign_in(&Pk { counter: 7, ..pk(11) }).unwrap();
    assert_eq!(why(d.change(&ana, &Pk { counter: 6, ..pk(11) }, Op::Review)), Why::CopiedKey);
    d.run().unwrap();
    assert!(d.events.contains(&Event::Attack(Finding { kind: Kind::CopiedKey, user: Some(1), address: here().address(), count: 1 })));
}

#[test]
fn names() {
    let mut d = Dev::two_people();
    let (ana, bob) = (d.sign_in(&pk(11)).unwrap(), d.sign_in(&pk(13)).unwrap());
    let (mut out, t) = (vec![0; MAX_NOTE], at(d.up));
    for (token, name) in [(&ana, "Ana"), (&bob, "Bob <b@example.com>")] {
        let n = d.h.set_name(token, here(), name.as_bytes(), t, &mut out).unwrap();
        assert!(!out[..n].windows(3).any(|w| w == &name.as_bytes()[..3]));
        d.db.answer(&out[..n]);
    }
    assert_eq!(d.h.ask_names(&bob, here(), 0, t, &mut out), Err(No::NotAllowed));
    assert_eq!(d.h.drop_name(&bob, here(), 1, t, &mut out), Err(No::NotAllowed));
    assert_eq!(d.h.set_name(&[1; 32], here(), b"x", t, &mut out), Err(No::NotSignedIn));
    let read = |d: &mut Dev, from: u64| {
        let (mut out, mut name) = (vec![0; MAX_NOTE], [0; 512]);
        let n = d.h.ask_names(&ana, here(), from, t, &mut out).unwrap();
        let r = d.db.answer(&out[..n]);
        let Some(Reply::Page(p)) = Reply::decode(&r) else { panic!() };
        p.map(|e| d.h.name(e, &mut name).map(|(who, n)| (who, String::from_utf8(name[..n].to_vec()).unwrap()))).collect::<Vec<_>>()
    };
    assert_eq!(read(&mut d, 0), [Some((1, "Ana".into())), Some((3, "Bob <b@example.com>".into()))]);
    assert_eq!(read(&mut d, 2).len(), 1);
    let bobs = d.db.names[&3].clone();
    let n = d.h.drop_name(&ana, here(), 3, t, &mut out).unwrap();
    d.db.answer(&out[..n]);
    // somebody gives one person the name of another
    d.db.names.insert(1, bobs);
    assert_eq!(read(&mut d, 0), [None]);
    // the longest name fits, a longer one does not
    let most = heqk_idstore::MAX_NAME - heqk_idstore::SEAL;
    assert!(d.h.set_name(&bob, here(), &vec![b'x'; most], t, &mut out).is_ok());
    assert_eq!(why(d.h.set_name(&bob, here(), &vec![b'x'; most + 1], t, &mut out)), Why::Space);
}

/// Anything in any order: people work, the store is slow, silent, answers twice or late, and the power goes. After every step:
/// whoever was removed by an approved change is out, everybody else who may be in gets in, and no approved change is lost,
/// written twice or left untold.
#[test]
fn any_order() {
    let runs: u64 = std::env::var("IDHOST_RUNS").ok().and_then(|n| n.parse().ok()).unwrap_or(60);
    let (mut cuts, mut written, mut late) = (0, 0, 0);
    for run in 1..=runs {
        let mut x = run.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut dice = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut d = Dev::two_people();
        // bytes on their way to the store, and answers on their way back. After a power cut nobody is there for the answer
        let (mut sent, mut back): (Vec<(Option<Job>, Vec<u8>)>, Vec<(Job, Vec<u8>)>) = (vec![], vec![]);
        // the change that was approved and is in a note that was kept; the notes that were asked for
        let (mut open, mut done): (Option<[u8; 32]>, Vec<[u8; 32]>) = (None, vec![]);
        let mut noted = false;
        let mut gone = false; // person 3
        let mut count = 0; // Ana's passkey is of the kind that counts
        let mut n = 0u8;
        for _ in 0..400 {
            match dice(16) {
                // the caller does what is needed, or the store does
                0..=6 => match d.need() {
                    (Need::Keep(job, _), note) => {
                        if dice(8) > 0 {
                            d.note = note;
                            noted = open.is_some();
                            if dice(8) > 0 {
                                d.h.kept(job);
                            }
                        }
                    }
                    (Need::Send(job, _), bytes) => sent.push((Some(job), bytes)),
                    (Need::Tell, _) => d.tell(),
                    (Need::Nothing, _) => {}
                },
                7..=9 if !sent.is_empty() => {
                    let i = dice(sent.len() as u64) as usize;
                    late += u32::from(i + 1 < sent.len());
                    let (job, bytes) = sent[i].clone();
                    if dice(4) > 0 {
                        sent.remove(i); // or it arrives once more later
                    }
                    let r = d.db.answer(&bytes);
                    back.extend(job.map(|job| (job, r)));
                }
                10..=11 if !back.is_empty() => {
                    let i = dice(back.len() as u64) as usize;
                    let (job, r) = back[i].clone();
                    if dice(4) > 0 {
                        back.remove(i);
                    }
                    while d.h.replied(job, if dice(6) > 0 { Some(&r) } else { None }, at(d.up)) {}
                }
                12 => d.up += dice(40),
                13 if dice(6) == 0 => {
                    // what is under way to the store stays under way; its answers are lost, and so is a change that was
                    // not in a note yet: nobody was told that it is done
                    cuts += 1;
                    d.restart();
                    back.clear();
                    sent.iter_mut().for_each(|s| s.0 = None);
                    if !noted {
                        open = None;
                    }
                }
                14 => {
                    // the owner invites somebody, or removes person 3
                    n = n.wrapping_add(1);
                    let r = if !gone && dice(5) == 0 { d.owner(Op::RemoveUser { user: 3 }) } else { d.invite(Role::Viewer, 130 + n % 100) };
                    if let Ok(w) = r {
                        (open, noted) = (Some(w), false);
                    }
                }
                _ => {
                    count += 1;
                    let r = d.sign_in(&Pk { counter: count, ..pk(11) });
                    assert!(matches!(r, Ok(_) | Err(No::NotLoaded)), "run {run}: {r:?}");
                    if let (Ok(ana), 0) = (r, dice(3)) {
                        count += 1;
                        if let Ok(w) = d.change(&ana, &Pk { counter: count, ..pk(11) }, Op::Review) {
                            (open, noted) = (Some(w), false);
                        }
                    }
                }
            }
            if let Some(w) = open {
                if d.h.written(&w) == Written::Yes {
                    (open, noted) = (None, false);
                    done.push(w);
                }
            }
            // the last invitation left no room any more: start over with this customer
            if d.db.changes.len() > 11 {
                break;
            }
            let last = d.db.changes.len();
            gone |= d.events.iter().any(|e| matches!(e, Event::Changed { whom: 3, what: What::Removed, .. }));
            if gone {
                assert!(d.sign_in(&pk(13)).is_err(), "run {run}");
            }
            assert!(!matches!(d.h.health(), Health::Stopped(_)), "run {run}: {:?}", d.h.health());
            assert!(d.h.changes() <= last as u64);
        }
        // everything calms down. What is still under way arrives, in any order
        while !sent.is_empty() {
            let (_, bytes) = sent.remove(dice(sent.len() as u64) as usize);
            d.db.answer(&bytes);
        }
        d.wait(JOB_SECS + RETRY_SECS);
        d.wait(RETRY_SECS);
        assert_eq!((d.h.health(), d.h.changes()), (Health::Ready, d.db.changes.len() as u64), "run {run}");
        if let Some(w) = open {
            assert_eq!(d.h.written(&w), Written::Yes, "run {run}");
        }
        assert!(!d.events.iter().any(|e| matches!(e, Event::Attack(f) if f.kind == Kind::CopiedKey)));
        for number in 5..=d.db.changes.len() as u64 {
            assert!(d.events.iter().any(|e| matches!(e, Event::Changed { number: n, .. } if *n == number)), "run {run}: change {number} was not told");
        }
        written += d.db.changes.len() - 4;
        // and a fresh device agrees
        d.restart();
        d.run().unwrap();
        assert_eq!(d.h.health(), Health::Ready);
    }
    assert!(cuts > runs / 2 && written as u64 > runs && late as u64 > runs / 3, "{cuts} {written} {late}");
}

/// An isolated server that crashes goes on with the bytes it kept, at another place in memory: who was in stays in, and whoever
/// was guessing has no fresh tries. What was done after the copy never happened.
#[test]
fn a_copy_of_the_bytes_goes_on() {
    type Bytes = std::mem::MaybeUninit<H>;
    fn copy(from: *const H, to: &mut Bytes) {
        // SAFETY: both are one `H` in size, and apart.
        unsafe { std::ptr::copy_nonoverlapping(from.cast::<std::mem::MaybeUninit<u8>>(), to.as_mut_ptr().cast(), size_of::<H>()) }
    }
    let mut d = Dev::two_people();
    let ana = d.sign_in(&pk(11)).unwrap();
    for _ in 0..9 {
        let r = d.random();
        let c = d.h.ask_sign_in(who(77), at(d.up), r).unwrap();
        d.h.sign_in(who(77), &pk(99).get(&c).touch(), at(d.up), &r).unwrap_err();
    }
    d.run().unwrap();
    let mut kept = Box::new(Bytes::zeroed());
    copy(&d.h, &mut kept);
    let bob = d.sign_in(&pk(13)).unwrap();
    // the crash, and another place
    d.h = H::empty();
    let mut there = Box::new([const { Bytes::zeroed() }; 2]);
    copy(kept.as_ptr(), &mut there[1]);
    // SAFETY: a bitwise copy of a started `H`, which has no pointers and no `Drop` that frees anything; the first one is not used again.
    d.h = unsafe { there[1].assume_init_read() };
    assert_eq!((d.me(&ana), d.me(&bob)), (Ok((1, Role::Admin)), Err(No::NotSignedIn)));
    let r = d.random();
    let c = d.h.ask_sign_in(who(77), at(d.up), r).unwrap();
    d.h.sign_in(who(77), &pk(99).get(&c).touch(), at(d.up), &r).unwrap_err();
    d.run().unwrap();
    assert!(d.events.iter().any(|e| matches!(e, Event::Attack(f) if f.kind == Kind::Guessing && f.count == 10)));
    d.change(&ana, &pk(11), Op::SetRole { user: 3, role: Role::Analyst }).unwrap();
    d.run().unwrap();
    assert_eq!(d.h.changes(), 5);
}

#[test]
fn the_name_of_the_site_has_a_limit() {
    for (len, good) in [(MAX_ORIGIN, true), (MAX_ORIGIN + 1, false)] {
        let origin = "https://".to_string() + &"a".repeat(len - 8);
        let mut h = H::empty();
        assert_eq!(h.start(T, *ed(1).pk, Site { origin: &origin, rp_id_hash: &[1; 32] }, CustomerKey::new(&[7; 32]), Start::First), good);
    }
}
