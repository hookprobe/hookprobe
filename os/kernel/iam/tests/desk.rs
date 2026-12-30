// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! People signing in and changing things, and everything somebody else could try.
use heqk_iam::*;
use heqk_idlog::{Log, Op, Proof, Refused, Role, Site, MAX_INVITE_SECS, MAX_RECORD};

mod software;
use software::*;

const T: [u8; 16] = *b"customer-number1";
const T0: u64 = 1_800_000_000;
const HOUR: u64 = 3600;
type Chain = Log<8, 12>;

fn site(rp: &[u8; 32]) -> Site<'_> {
    Site { origin: ORIGIN, rp_id_hash: rp }
}
fn at(up: u64) -> Time {
    Time { up, clock: Some(T0 + up) }
}
fn who(n: u8) -> Visitor {
    Visitor::v4([n; 16], [n; 4])
}

struct World {
    desk: Desk<16>,
    log: Chain,
    up: u64,
    n: u8,
    written: Vec<Vec<u8>>,
    rp: [u8; 32],
}
impl World {
    fn new() -> Self {
        World { desk: Desk::new(), log: Log::new(T, *ed(1).pk), up: 10, n: 0, written: vec![], rp: sha(b"hookprobe.example") }
    }
    fn random(&mut self) -> [u8; 32] {
        self.n += 1;
        sha(&[self.n])
    }
    /// The whole way of an approved record, as a caller must do it.
    fn finish(&mut self, visitor: Visitor, proof: &Proof) -> Result<u64, Refusal> {
        let mut out = [0; MAX_RECORD];
        let (head, rp) = (self.log.head(), self.rp);
        let step = self.desk.approve(&mut self.log, visitor, proof, None, at(self.up), &site(&rp), &mut out).inspect_err(|_| assert_eq!(head, self.log.head()))?;
        let Step::Write(a) = step else { return Err(Why::Change(Refused::SecondPerson).into()) };
        assert_eq!((a.memory.head, self.log.memory()), (head, a.memory));
        self.written.push(out[..a.len].to_vec());
        assert_eq!(self.log.apply(&out[..a.len], &site(&rp)).unwrap().number, a.number);
        assert_eq!(self.log.memory().next, None);
        Ok(a.number)
    }
    fn owner(&mut self, op: Op) -> Result<u64, Refusal> {
        self.desk.ask_change(&self.log, Author::Owner, who(200), op, at(self.up))?;
        let sig = *ed(1).sk.sign(self.desk.asked(who(200)).unwrap().0, None);
        self.finish(who(200), &Proof::Owner(sig))
    }
    fn change(&mut self, s: &Session, key: &Pk, op: Op) -> Result<u64, Refusal> {
        let c = self.desk.ask_change(&self.log, Author::Person(s), who(201), op, at(self.up))?;
        self.finish(who(201), &Proof::Touch(key.get(&c).touch()))
    }
    fn enrol(&mut self, user: u64, invite: u8, key: &Pk) -> Result<u64, Refusal> {
        let (r, v, rp) = (self.random(), who(202), self.rp);
        let c = self.desk.ask_new_key(&self.log, v, Author::Invited(user), at(self.up), r)?;
        let (cd, att) = key.create(&c);
        let c = self.desk.new_key(&self.log, v, &cd, &att, at(self.up), &site(&rp))?;
        let sig = *ed(invite).sk.sign(self.desk.asked(v).unwrap().0, None);
        self.finish(v, &Proof::Enrol(sig, key.get(&c).touch()))
    }
    fn ask(&mut self, v: Visitor) -> [u8; 32] {
        let r = self.random();
        self.desk.ask_sign_in(v, T, at(self.up), r).unwrap()
    }
    fn answer(&mut self, v: Visitor, a: &Answer) -> Result<(Session, Role), Refusal> {
        let rp = self.rp;
        self.desk.sign_in(&mut self.log, v, &a.touch(), at(self.up), &site(&rp))
    }
    fn sign_in(&mut self, key: &Pk) -> Result<(Session, Role), Refusal> {
        let c = self.ask(who(203));
        self.answer(who(203), &key.get(&c))
    }
    fn role(&self, s: &mut Session) -> Result<Role, Ended> {
        s.check(&self.log, at(self.up))
    }
}
fn elsewhere(mut s: Session) -> Session {
    s.tenant = [9; 16];
    s
}
fn why<X: std::fmt::Debug>(r: Result<X, Refusal>) -> Why {
    r.unwrap_err().why
}

/// Ana (1) is admin, Bob (3) analyst.
fn office() -> (World, Pk, Pk, Session, Session) {
    let (mut w, ana, bob) = (World::new(), pk(11), Pk { flags: 13, ..pk(12) });
    let until = T0 + HOUR;
    assert_eq!(w.owner(Op::Invite { role: Role::Admin, key: *ed(21).pk, until }), Ok(1));
    w.enrol(1, 21, &ana).unwrap();
    let (a, role) = w.sign_in(&ana).unwrap();
    assert_eq!((a.user, role), (1, Role::Admin));
    assert_eq!(w.change(&a, &ana, Op::Invite { role: Role::Analyst, key: *ed(22).pk, until }), Ok(3));
    w.enrol(3, 22, &bob).unwrap();
    let (b, role) = w.sign_in(&bob).unwrap();
    assert_eq!((b.user, role), (3, Role::Analyst));
    (w, ana, bob, a, b)
}

#[test]
fn an_ordinary_day() {
    let (mut w, ana, bob, mut a, mut b) = office();
    assert_eq!((w.role(&mut a), w.role(&mut b)), (Ok(Role::Admin), Ok(Role::Analyst)));
    // Bob is lent a higher role, and the running session has it at once and loses it by itself
    w.change(&a, &ana, Op::Lend { user: 3, role: Role::Responder, until: T0 + w.up + 600 }).unwrap();
    assert_eq!(w.role(&mut b), Ok(Role::Responder));
    w.up += 600;
    assert_eq!(w.role(&mut b), Ok(Role::Analyst));
    // Bob adds a second passkey: a new key, and a touch of the old one
    let bob2 = pk(13);
    let (v, rp, r) = (who(4), w.rp, w.random());
    let c = w.desk.ask_new_key(&w.log, v, Author::Person(&b), at(w.up), r).unwrap();
    let (cd, att) = bob2.create(&c);
    let c = w.desk.new_key(&w.log, v, &cd, &att, at(w.up), &site(&rp)).unwrap();
    assert!(matches!(w.desk.asked(v).unwrap().1.op, Op::AddKey { .. }));
    w.finish(v, &Proof::Touch(bob.get(&c).touch())).unwrap();
    let (mut b2, _) = w.sign_in(&bob2).unwrap();
    // the first key goes: its session ends, the other goes on
    w.change(&b2, &bob2, Op::RemoveKey { user: 3, id: &bob.id }).unwrap();
    assert_eq!((w.role(&mut b), w.role(&mut b2)), (Err(Ended::Key), Ok(Role::Analyst)));
    assert_eq!(why(w.sign_in(&bob)), Why::Unknown);
    // Bob leaves: all sessions end at once
    w.change(&a, &ana, Op::RemoveUser { user: 3 }).unwrap();
    assert_eq!(w.role(&mut b2), Err(Ended::Person));
    assert_eq!(why(w.sign_in(&bob2)), Why::Unknown);
    // everything that was written loads again
    let mut l: Chain = Log::new(T, *ed(1).pk);
    l.remember(w.log.memory());
    for r in &w.written {
        l.apply(r, &site(&w.rp)).unwrap();
    }
    assert_eq!(a.check(&l, at(w.up)), Ok(Role::Admin));
}

#[test]
fn sign_in_attacks() {
    let (mut w, ana, bob, ..) = office();
    let v = who(5);
    // without a question; twice; the answer to an older question; another visitor's
    assert_eq!(why(w.answer(v, &ana.get(&[0; 32]))), Why::NotAsked);
    let c = w.ask(v);
    assert!(w.answer(v, &ana.get(&c)).is_ok());
    assert_eq!(why(w.answer(v, &ana.get(&c))), Why::NotAsked);
    let old = w.ask(v);
    let new = w.ask(v);
    assert_ne!(old, new);
    assert!(matches!(why(w.answer(v, &ana.get(&old))), Why::Answer(heqk_passkey::Refused::Challenge)));
    // that wrong answer has used the question up: no second try
    assert_eq!(why(w.answer(v, &ana.get(&new))), Why::NotAsked);
    let c = w.ask(v);
    let theirs = w.ask(who(6));
    assert!(matches!(why(w.answer(who(6), &ana.get(&c))), Why::Answer(_)));
    assert_eq!(why(w.answer(who(6), &ana.get(&theirs))), Why::NotAsked);
    // another site; another key under Ana's name; a key nobody knows; no PIN
    let c = w.ask(v);
    assert_eq!(w.answer(v, &ana.get_at(&c, "https://hookprobe.example.evil.example")).unwrap_err(), Refusal { why: Why::Answer(heqk_passkey::Refused::Origin), user: Some(1) });
    let c = w.ask(v);
    let forged = Answer { id: ana.id.clone(), ..bob.get(&c) };
    // Bob's key says it can be synced, Ana's never did: no alarm about her key, because it is not hers
    assert_eq!(why(w.answer(v, &forged)), Why::Answer(heqk_passkey::Refused::Signature));
    assert_eq!(why(w.sign_in(&Pk { flags: ana.flags | 8, ..ana.clone() })), Why::CopiedKey);
    let c = w.ask(v);
    let forged = Answer { id: ana.id.clone(), ..pk(77).get(&c) };
    assert_eq!(w.answer(v, &forged).unwrap_err(), Refusal { why: Why::Answer(heqk_passkey::Refused::Signature), user: Some(1) });
    assert_eq!(why(w.sign_in(&pk(77))), Why::Unknown);
    assert_eq!(why(w.sign_in(&Pk { flags: 1, ..ana.clone() })), Why::Answer(heqk_passkey::Refused::NotVerified));
    // too late, to the second
    let c = w.ask(v);
    w.up += ANSWER_SECS - 1;
    assert!(w.answer(v, &ana.get(&c)).is_ok());
    let c = w.ask(v);
    w.up += ANSWER_SECS;
    assert_eq!(why(w.answer(v, &ana.get(&c))), Why::TooLate);
    // a question about another customer
    let r = w.random();
    let c = w.desk.ask_sign_in(v, [9; 16], at(w.up), r).unwrap();
    assert_eq!(why(w.answer(v, &ana.get(&c))), Why::Tenant);
}

#[test]
fn a_copied_key() {
    let (mut w, ana, ..) = office();
    assert!(w.sign_in(&Pk { counter: 5, ..ana.clone() }).is_ok());
    assert!(w.sign_in(&Pk { counter: 6, ..ana.clone() }).is_ok());
    for counter in [6, 5, 0] {
        assert_eq!(why(w.sign_in(&Pk { counter, ..ana.clone() })), Why::CopiedKey);
    }
    // the same counter guards changes and confirmations
    let (a, _) = w.sign_in(&Pk { counter: 7, ..ana.clone() }).unwrap();
    let op = Op::RemoveUser { user: 3 };
    assert_eq!(why(w.change(&a, &Pk { counter: 7, ..ana.clone() }, op)), Why::CopiedKey);
    w.change(&a, &Pk { counter: 8, ..ana.clone() }, op).unwrap();
    assert_eq!(why(w.sign_in(&Pk { counter: 8, ..ana.clone() })), Why::CopiedKey);
}

/// One question cannot be answered with the answer to another kind of question.
#[test]
fn kinds_do_not_mix() {
    let (mut w, ana, _, a, _) = office();
    let (v, rp) = (who(5), w.rp);
    let s = site(&rp);
    let ask = |w: &mut World, kind: usize| {
        let r = w.random();
        match kind {
            0 => w.desk.ask_sign_in(v, T, at(w.up), r),
            1 => w.desk.ask_confirm(v, &a, [3; 32], at(w.up), r),
            2 => w.desk.ask_new_key(&w.log, v, Author::Person(&a), at(w.up), r),
            _ => w.desk.ask_change(&w.log, Author::Person(&a), v, Op::RemoveUser { user: 3 }, at(w.up)),
        }
        .unwrap()
    };
    for asked in 0..4 {
        for answered in 0..4 {
            let c = ask(&mut w, asked);
            let (t, time) = (ana.get(&c), at(w.up));
            let r = match answered {
                0 => w.desk.sign_in(&mut w.log, v, &t.touch(), time, &s).map(|_| ()),
                1 => w.desk.confirm(&mut w.log, v, &a, &t.touch(), time, &s).map(|x| assert_eq!(x, [3; 32])),
                2 => {
                    let (cd, att) = pk(50).create(&c);
                    w.desk.new_key(&w.log, v, &cd, &att, time, &s).map(|_| ())
                }
                _ if asked == 3 => continue, // the honest one is tested elsewhere
                _ => w.desk.approve(&mut w.log, v, &Proof::Touch(t.touch()), None, time, &s, &mut [0; MAX_RECORD]).map(|_| ()),
            };
            if asked == answered { r.unwrap() } else { assert_eq!(why(r), Why::NotAsked, "{asked} {answered}") }
        }
    }
}

#[test]
fn confirming() {
    let (mut w, ana, bob, a, b) = office();
    let (v, rp) = (who(5), w.rp);
    let go = |w: &mut World, key: &Pk, with: &Session| {
        let r = w.random();
        let c = w.desk.ask_confirm(v, &a, sha(b"block 192.0.2.1"), at(w.up), r).unwrap();
        w.desk.confirm(&mut w.log, v, with, &key.get(&c).touch(), at(w.up), &site(&rp))
    };
    assert_eq!(go(&mut w, &ana, &a), Ok(sha(b"block 192.0.2.1")));
    assert_eq!(go(&mut w, &bob, &a), Err(Refusal { why: Why::Unknown, user: Some(3) })); // somebody else's touch
    // asked and touched by one person, and used with the session of another
    let unknown = Err(Refusal { why: Why::Unknown, user: Some(1) });
    assert_eq!((go(&mut w, &ana, &b), go(&mut w, &ana, &elsewhere(a))), (unknown, unknown));
}

#[test]
fn changes() {
    let (mut w, ana, bob, a, b) = office();
    let (v, rp) = (who(5), w.rp);
    let gone = Op::RemoveUser { user: 3 };
    // refused before anybody touches a key
    assert_eq!(why(w.desk.ask_change(&w.log, Author::Person(&b), v, gone, at(w.up))), Why::Change(Refused::NotAllowed));
    assert_eq!(why(w.desk.ask_change(&w.log, Author::Person(&elsewhere(a)), v, gone, at(w.up))), Why::Tenant);
    assert_eq!(why(w.desk.ask_change(&w.log, Author::Person(&a), v, gone, Time { up: w.up, clock: None })), Why::NoClock);
    assert!(w.desk.asked(v).is_none());
    // Bob's touch for Ana's change; Ana's touch for another change; an owner's signature by another key
    let ask = |w: &mut World, op| w.desk.ask_change(&w.log, Author::Person(&a), v, op, at(w.up)).unwrap();
    let c = ask(&mut w, gone);
    assert_eq!(why(w.finish(v, &Proof::Touch(bob.get(&c).touch()))), Why::Change(Refused::Proof));
    let other = ask(&mut w, Op::SetRole { user: 3, role: Role::Viewer });
    ask(&mut w, gone);
    assert_eq!(why(w.finish(v, &Proof::Touch(ana.get(&other).touch()))), Why::Change(Refused::Proof));
    w.desk.ask_change(&w.log, Author::Owner, v, gone, at(w.up)).unwrap();
    let sig = *ed(9).sk.sign(w.desk.asked(v).unwrap().0, None);
    assert_eq!(why(w.finish(v, &Proof::Owner(sig))), Why::Change(Refused::Proof));
    // two people ask at the same time: the first is written, the second has to ask again
    let c1 = ask(&mut w, Op::SetRole { user: 3, role: Role::Viewer });
    let v2 = who(6);
    let c2 = w.desk.ask_change(&w.log, Author::Person(&a), v2, gone, at(w.up)).unwrap();
    let mut out = [0; MAX_RECORD];
    let Step::Write(done) = w.desk.approve(&mut w.log, v, &Proof::Touch(ana.get(&c1).touch()), None, at(w.up), &site(&rp), &mut out).unwrap() else { panic!() };
    assert_eq!(why(w.desk.approve(&mut w.log, v2, &Proof::Touch(ana.get(&c2).touch()), None, at(w.up), &site(&rp), &mut [0; MAX_RECORD])), Why::Writing);
    assert_eq!(w.log.role(3, T0), Some(Role::Analyst)); // not before the store has kept it
    w.log.apply(&out[..done.len], &site(&rp)).unwrap();
    assert_eq!(w.log.role(3, T0), Some(Role::Viewer));
    let c2 = w.desk.ask_change(&w.log, Author::Person(&a), v2, gone, at(w.up)).unwrap();
    let c1 = ask(&mut w, Op::SetRole { user: 3, role: Role::Analyst });
    w.finish(v, &Proof::Touch(ana.get(&c1).touch())).unwrap();
    assert_eq!(why(w.finish(v2, &Proof::Touch(ana.get(&c2).touch()))), Why::Change(Refused::Order));
    // no room for the record: refused, and nothing is announced
    let c = ask(&mut w, gone);
    assert_eq!(why(w.desk.approve(&mut w.log, v, &Proof::Touch(ana.get(&c).touch()), None, at(w.up), &site(&rp), &mut [0; 100])), Why::Space);
    assert_eq!(w.log.memory().next, None);
    w.change(&a, &ana, gone).unwrap();
}

#[test]
fn enrolling() {
    let (mut w, ana, bob, a, _) = office();
    let until = T0 + w.up + MAX_INVITE_SECS;
    let n = w.change(&a, &ana, Op::Invite { role: Role::Viewer, key: *ed(30).pk, until }).unwrap();
    assert_eq!(why(w.enrol(n, 31, &pk(40))), Why::Change(Refused::Proof)); // without the invitation
    assert_eq!(why(w.enrol(n, 30, &bob)), Why::Change(Refused::Duplicate));
    assert_eq!(why(w.enrol(3, 30, &pk(40))), Why::Unknown); // Bob is in already
    assert_eq!(why(w.enrol(99, 30, &pk(40))), Why::Unknown);
    // a passkey made for another question
    let (v, rp, r) = (who(5), w.rp, w.random());
    w.desk.ask_new_key(&w.log, v, Author::Invited(n), at(w.up), r).unwrap();
    let (cd, att) = pk(40).create(&[1; 32]);
    assert!(matches!(why(w.desk.new_key(&w.log, v, &cd, &att, at(w.up), &site(&rp))), Why::Answer(_)));
    // one key registered, another one touched
    let r = w.random();
    let c = w.desk.ask_new_key(&w.log, v, Author::Invited(n), at(w.up), r).unwrap();
    let (cd, att) = pk(40).create(&c);
    let c = w.desk.new_key(&w.log, v, &cd, &att, at(w.up), &site(&rp)).unwrap();
    let sig = *ed(30).sk.sign(w.desk.asked(v).unwrap().0, None);
    assert_eq!(why(w.finish(v, &Proof::Enrol(sig, pk(41).get(&c).touch()))), Why::Change(Refused::Proof));
    w.enrol(n, 30, &pk(40)).unwrap();
    assert_eq!(why(w.enrol(n, 30, &pk(41))), Why::Unknown); // an invitation works once
}

#[test]
fn how_long_a_session_lasts() {
    let (w, .., a, b) = office();
    let up = w.up;
    let check = |s: &Session, steps: &[u64]| {
        let (mut s, mut last) = (*s, Ok(Role::Viewer));
        for t in steps {
            last = s.check(&w.log, at(up + t));
        }
        last
    };
    // (session, unused at most, at most)
    for (s, unused, most) in [(&a, 900, 12 * HOUR), (&b, HOUR, 24 * HOUR)] {
        assert!(check(s, &[unused - 1]).is_ok());
        assert_eq!(check(s, &[unused]), Err(Ended::Idle));
        let busy: Vec<u64> = (0..most).step_by(600).chain([most - 1]).collect();
        assert!(check(s, &busy).is_ok());
        assert_eq!(check(s, &[&busy[..], &[most]].concat()), Err(Ended::Age));
    }
    // clocks: one that is not set, one that went back
    assert_eq!(a.clone().check(&w.log, Time { up, clock: None }), Err(Ended::NoClock));
    assert_eq!(a.clone().check(&w.log, at(up - 1)), Err(Ended::Age));
    let mut s = a;
    s.check(&w.log, at(up + 50)).unwrap();
    assert_eq!(s.check(&w.log, at(up + 49)), Err(Ended::Idle));
    // another customer's people, and a chain that is not loaded
    assert_eq!(elsewhere(a).check(&w.log, at(up)), Err(Ended::Person));
    let mut l: Chain = Log::new(T, *ed(1).pk);
    l.remember(w.log.memory());
    assert_eq!(a.clone().check(&l, at(up)), Err(Ended::Person));
}

/// Everybody with IPv4 is not one address, however it is written. Whoever has an IPv6 /64 is one.
#[test]
fn addresses() {
    let long = |a: [u8; 4]| [&[0; 10][..], &[255; 2], &a].concat().try_into().unwrap();
    let (a, b) = ([192, 0, 2, 1], [192, 0, 2, 2]);
    assert_eq!(Visitor::v4([1; 16], a), Visitor::v6([1; 16], long(a)));
    assert_eq!(Visitor::v4([1; 16], a).address(), long(a));
    assert_ne!(Visitor::v4([1; 16], a).address(), Visitor::v6([1; 16], long(b)).address());
    let six = |net: u8, host: u8| Visitor::v6([1; 16], [32, 1, 13, 184, 0, 0, 0, net, 0, 0, 0, 0, 0, 0, 0, host]);
    assert_eq!(six(1, 1), six(1, 2));
    assert_ne!(six(1, 1), six(2, 1));
    assert_eq!((six(1, 1).id(), six(1, 1).address()), ([1; 16], [32, 1, 13, 184, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]));
}

/// Nobody signs in while the clock is not set or the customer's chain is not loaded.
#[test]
fn not_ready() {
    let (mut w, ana, ..) = office();
    let (v, rp) = (who(5), w.rp);
    let c = w.ask(v);
    assert_eq!(why(w.desk.sign_in(&mut w.log, v, &ana.get(&c).touch(), Time { up: w.up, clock: None }, &site(&rp))), Why::NoClock);
    let mut l: Chain = Log::new(T, *ed(1).pk);
    l.remember(w.log.memory());
    let c = w.ask(v);
    assert_eq!(why(w.desk.sign_in(&mut l, v, &ana.get(&c).touch(), at(w.up), &site(&rp))), Why::Unknown);
}

#[test]
fn many_strangers() {
    let (mut w, ana, _, a, _) = office();
    let me = who(5);
    // Ana is in the middle of a change when they come
    w.desk.ask_change(&w.log, Author::Person(&a), me, Op::RemoveUser { user: 3 }, at(w.up)).unwrap();
    // one address gets four open questions; for a fifth the oldest goes, and nobody else's
    let same = |n| Visitor::v4([n; 16], [99; 4]);
    w.ask(who(98));
    let here = Visitor::v4([5; 16], [99; 4]);
    let r = w.random();
    w.desk.ask_confirm(here, &a, [1; 32], at(w.up), r).unwrap();
    for n in 100..105 {
        w.up += 1;
        w.ask(same(n));
    }
    w.ask(same(104)); // the same browser may ask again
    let open = |w: &World, v: Visitor| w.desk.clone().sign_in(&mut w.log.clone(), v, &ana.get(&[0; 32]).touch(), at(w.up), &site(&w.rp));
    assert_eq!([98, 100, 101, 104].map(|n| why(open(&w, if n == 98 { who(n) } else { same(n) })) == Why::NotAsked), [false, true, false, false]);
    // Ana works at that address as well, and is not held up; her older question is still there
    assert_eq!(why(w.desk.clone().confirm(&mut w.log.clone(), here, &a, &ana.get(&r).touch(), at(w.up), &site(&w.rp)).map(|_| 0).and(Err::<u8, _>(Why::Space.into()))), Why::Space);
    let c = w.desk.ask_change(&w.log, Author::Person(&a), me, Op::RemoveUser { user: 3 }, at(w.up)).unwrap();
    // many addresses fill the table: the oldest sign-in goes, Ana's change stays
    w.up += 1;
    for n in 110..160 {
        w.ask(who(n));
    }
    assert_eq!(why(w.answer(same(101), &ana.get(&c))), Why::NotAsked);
    w.finish(me, &Proof::Touch(ana.get(&c).touch())).unwrap();
    // and they are forgotten after two minutes
    w.up += 1;
    for n in 100..108 {
        w.ask(same(n));
        w.up += if n == 103 { ANSWER_SECS } else { 0 };
    }
    // One person has two open questions, however many browsers and addresses; a third one costs their own oldest
    let (w, ana, _, a, b) = office();
    let mut d: Desk<6> = Desk::new();
    let confirm = |d: &mut Desk<6>, n: u8, s: &Session| d.ask_confirm(who(n), s, [n; 32], at(w.up + n as u64), [n; 32]);
    for n in [0, 10, 1, 2] {
        confirm(&mut d, n, if n == 10 { &b } else { &a }).unwrap();
    }
    let (nobody, now, rp) = (ana.get(&[99; 32]), at(w.up + 20), w.rp);
    let gone = |d: &Desk<6>, n: u8| {
        let (v, s, log) = (who(n), site(&rp), &mut w.log.clone());
        d.asked(v).is_none()
            && why(d.clone().confirm(log, v, &a, &nobody.touch(), now, &s)) == Why::NotAsked
            && why(d.clone().sign_in(log, v, &nobody.touch(), now, &s)) == Why::NotAsked
            && why(d.clone().new_key(log, v, b"", b"", now, &s)) == Why::NotAsked
    };
    assert_eq!([0, 10, 1, 2].map(|n| gone(&d, n)), [true, false, false, false]);
    // the same number at another customer is another person
    confirm(&mut d, 3, &elsewhere(a)).unwrap();
    assert_eq!([10, 1, 2, 3].map(|n| gone(&d, n)), [false; 4]);
    // every kind of question counts
    let kinds: [&dyn Fn(&mut Desk<6>); 2] = [
        &|d| assert!(d.ask_new_key(&w.log, who(50), Author::Person(&a), at(w.up), [1; 32]).is_ok()),
        &|d| assert!(d.ask_change(&w.log, Author::Person(&a), who(50), Op::Review, at(w.up)).is_ok()),
    ];
    for ask in kinds {
        let mut d = Desk::new();
        ask(&mut d);
        confirm(&mut d, 1, &a).unwrap();
        assert!(!gone(&d, 50));
        confirm(&mut d, 2, &a).unwrap();
        assert!(gone(&d, 50));
    }
    // the owner key's questions push out nobody while there is room, and each other neither
    let mut e: Desk<6> = Desk::new();
    for n in [60, 61] {
        e.ask_sign_in(who(n), T, at(w.up), [n; 32]).unwrap();
    }
    for n in 62..65 {
        e.ask_change(&w.log, Author::Owner, who(n), Op::RemoveUser { user: 3 }, at(w.up)).unwrap();
    }
    assert!((60..65).all(|n| !gone(&e, n)));
    // two places stay free for signing in and for the owner key, which pushes out strangers and nobody else
    assert_eq!(why(confirm(&mut d, 4, &elsewhere(b))), Why::TooMany);
    for n in 20..24 {
        d.ask_sign_in(who(n), T, at(w.up + n as u64), [n; 32]).unwrap();
    }
    for n in [30, 31] {
        d.ask_change(&w.log, Author::Owner, who(n), Op::RemoveUser { user: 3 }, at(w.up + 25)).unwrap();
    }
    assert_eq!(why(d.ask_sign_in(who(40), T, at(w.up + 25), [9; 32])), Why::TooMany);
    assert!(d.asked(who(30)).is_some() && d.asked(who(31)).is_some());
}

/// Ana gives Cid the admin role and Dan, the second admin, approves the same change.
#[test]
fn two_admins() {
    let (mut w, ana, bob, a, b) = office();
    let (cid, dan) = (pk(14), pk(15));
    let mut join = |role, invite: u8, key: &Pk| {
        let n = w.owner(Op::Invite { role, key: *ed(invite).pk, until: T0 + w.up + HOUR }).unwrap();
        w.enrol(n, invite, key).unwrap();
        (n, w.sign_in(key).unwrap().0)
    };
    let (cid_no, c) = join(Role::Viewer, 23, &cid);
    let raise = Op::SetRole { user: cid_no, role: Role::Admin };
    let (va, vd, rp) = (who(5), who(6), w.rp);
    let s = site(&rp);
    // alone: refused before she touches her key
    assert_eq!(why(w.desk.ask_change(&w.log, Author::Person(&a), va, raise, at(w.up))), Why::Change(Refused::OwnerKey));
    let mut join = |role, invite: u8, key: &Pk| {
        let n = w.owner(Op::Invite { role, key: *ed(invite).pk, until: T0 + w.up + HOUR }).unwrap();
        w.enrol(n, invite, key).unwrap();
        (n, w.sign_in(key).unwrap().0)
    };
    let (_, d) = join(Role::Admin, 24, &dan);
    let begin = |w: &mut World| {
        let mut out = [0; MAX_RECORD];
        let ch = w.desk.ask_change(&w.log, Author::Person(&a), va, raise, at(w.up)).unwrap();
        let step = w.desk.approve(&mut w.log, va, &Proof::Touch(ana.get(&ch).touch()), None, at(w.up), &s, &mut out).unwrap();
        let Step::Second(n) = step else { panic!("{step:?}") };
        assert_eq!(w.log.memory().next, None); // nothing is announced yet
        // only the genuine record becomes a request
        let mut bad = out[..n].to_vec();
        bad[n - 1] ^= 1;
        assert!(Waiting::new(&w.log, &bad, at(w.up), &s).is_none());
        assert!(Waiting::new(&w.log, &out[..n - 1], at(w.up), &s).is_none());
        assert!(Waiting::new(&w.log, &out, at(w.up), &s).is_none());
        Waiting::new(&w.log, &out[..n], at(w.up), &s).unwrap()
    };
    let w1 = begin(&mut w);
    assert_eq!(w1.change().unwrap().op, raise);
    let mut out = [0; MAX_RECORD];
    // the author, an analyst, a person of another customer
    for (who, x) in [(1, &a), (3, &b), (cid_no, &c)] {
        assert_eq!(w.desk.ask_second(&w.log, vd, x, &w1, at(w.up)), Err(Refusal { why: Why::Change(Refused::NotAllowed), user: Some(who) }));
    }
    assert_eq!(why(w.desk.ask_second(&w.log, vd, &elsewhere(d), &w1, at(w.up))), Why::Tenant);
    // somebody else touches; the touch was for a sign-in
    for key in [&ana, &bob] {
        let ch = w.desk.ask_second(&w.log, vd, &d, &w1, at(w.up)).unwrap();
        assert_eq!(why(w.desk.approve_second(&mut w.log, vd, &w1, &key.get(&ch).touch(), at(w.up), &s, &mut out)), Why::Unknown);
    }
    w.desk.ask_second(&w.log, vd, &d, &w1, at(w.up)).unwrap();
    assert_eq!(why(w.desk.approve_second(&mut w.log, vd, &w1, &dan.get(&[7; 32]).touch(), at(w.up), &s, &mut out)), Why::Change(Refused::Proof));
    let ch = w.ask(vd);
    assert_eq!(why(w.desk.approve_second(&mut w.log, vd, &w1, &dan.get(&ch).touch(), at(w.up), &s, &mut out)), Why::NotAsked);
    // Dan is asked about one change and gets another one put under his touch
    w.up += 1;
    let w2 = begin(&mut w);
    let ch = w.desk.ask_second(&w.log, vd, &d, &w1, at(w.up)).unwrap();
    assert_eq!(why(w.desk.approve_second(&mut w.log, vd, &w2, &dan.get(&ch).touch(), at(w.up), &s, &mut out)), Why::NotAsked);
    // ten minutes, to the second: for asking and for answering
    let start = w.up;
    w.up = start + SECOND_SECS - 1;
    let ch = w.desk.ask_second(&w.log, vd, &d, &w2, at(w.up)).unwrap();
    w.up += 1;
    assert_eq!(why(w.desk.approve_second(&mut w.log, vd, &w2, &dan.get(&ch).touch(), at(w.up), &s, &mut out)), Why::TooLate);
    assert_eq!(why(w.desk.ask_second(&w.log, vd, &d, &w2, at(w.up))), Why::TooLate);
    // another change in between: it is void
    let w3 = begin(&mut w);
    w.change(&a, &ana, Op::RemoveUser { user: 3 }).unwrap();
    assert_eq!(why(w.desk.ask_second(&w.log, vd, &d, &w3, at(w.up))), Why::Change(Refused::Order));
    assert!(w3.open(&w.log, at(w.up)).is_none()); // and it is not shown any more
    // and the good one
    let w4 = begin(&mut w);
    let ch = w.desk.ask_second(&w.log, vd, &d, &w4, at(w.up)).unwrap();
    let Step::Write(done) = w.desk.approve_second(&mut w.log, vd, &w4, &Pk { counter: 9, ..dan.clone() }.get(&ch).touch(), at(w.up), &s, &mut out).unwrap() else { panic!() };
    w.log.apply(&out[..done.len], &s).unwrap();
    assert_eq!(c.clone().check(&w.log, at(w.up)), Ok(Role::Admin));
    // the second key has counted as well: a copy of it is noticed
    assert_eq!(why(w.sign_in(&Pk { counter: 9, ..dan })), Why::CopiedKey);
}

/// Nobody has confirmed the roles for 90 days: an admin can still get in to confirm them, and only that.
#[test]
fn the_list_is_overdue() {
    let (mut w, ana, bob, ..) = office();
    w.up += heqk_idlog::REVIEW_SECS;
    assert_eq!(why(w.sign_in(&bob)), Why::Unknown);
    let (mut a, role) = w.sign_in(&ana).unwrap();
    assert_eq!(role, Role::Viewer);
    let refused = w.change(&a, &ana, Op::SetRole { user: 3, role: Role::Viewer }).unwrap_err();
    assert_eq!(refused.why, Why::Change(Refused::NotAllowed));
    w.change(&a, &ana, Op::Review).unwrap();
    assert_eq!(w.role(&mut a), Ok(Role::Admin));
    assert_eq!(w.sign_in(&bob).unwrap().1, Role::Analyst);
}

/// Strangers ask to enrol with a number they guessed. They must not take the places of people who are inside.
#[test]
fn many_strangers_with_a_guessed_invitation() {
    let (mut w, ana, bob, a, _) = office();
    let until = T0 + w.up + HOUR;
    let n = w.change(&a, &ana, Op::Invite { role: Role::Viewer, key: *ed(30).pk, until }).unwrap();
    let (v, rp) = (who(5), w.rp);
    let asked = |w: &mut World, v, n| {
        let r = w.random();
        w.desk.ask_new_key(&w.log, v, Author::Invited(n), at(w.up), r)
    };
    for no in [0, 1, 3, 99] {
        assert_eq!(why(asked(&mut w, v, no)), Why::Unknown); // nobody invited has this number
    }
    let c = asked(&mut w, v, n).unwrap();
    let (cd, att) = pk(41).create(&c);
    w.desk.new_key(&w.log, v, &cd, &att, at(w.up), &site(&rp)).unwrap(); // a stranger gets as far as this
    w.up += 1;
    for i in 100..150 {
        asked(&mut w, who(i), n).unwrap();
    }
    // the first stranger's question is gone, and everybody else can work
    assert!(w.desk.asked(v).is_none());
    w.sign_in(&bob).unwrap();
    w.change(&a, &ana, Op::RemoveUser { user: 3 }).unwrap();
    w.enrol(n, 30, &pk(40)).unwrap();
}

/// Bob changes his own passkeys while Ana removes him. Her change goes first.
#[test]
fn a_change_of_ones_own_keys_waits() {
    let (mut w, ana, bob, a, b) = office();
    let (dan, extra, va, vb, vd, rp) = (pk(15), pk(50), who(6), who(5), who(7), w.rp);
    let until = T0 + w.up + HOUR;
    let n = w.owner(Op::Invite { role: Role::Admin, key: *ed(24).pk, until }).unwrap();
    w.enrol(n, 24, &dan).unwrap();
    let d = w.sign_in(&dan).unwrap().0;
    let add = |w: &mut World, v, s: &Session| {
        let r = w.random();
        let c = w.desk.ask_new_key(&w.log, v, Author::Person(s), at(w.up), r).unwrap();
        let (cd, att) = extra.create(&c);
        w.desk.new_key(&w.log, v, &cd, &att, at(w.up), &site(&rp)).unwrap()
    };
    let gone = Op::RemoveUser { user: 3 };
    let person = |w: &mut World, v, s: &Session, op| w.desk.ask_change(&w.log, Author::Person(s), v, op, at(w.up)).unwrap();
    let start = |w: &World| World { desk: Desk::new(), log: w.log.clone(), n: w.n, written: vec![], ..*w };
    let waits = Err(Refusal { why: Why::Writing, user: Some(3) });

    // his question is older; it does not help him
    let mut x = start(&w);
    let his = add(&mut x, vb, &b);
    let hers = person(&mut x, va, &a, gone);
    assert_eq!(x.finish(vb, &Proof::Touch(bob.get(&his).touch())), waits);
    x.finish(va, &Proof::Touch(ana.get(&hers).touch())).unwrap();

    // her question ran out, and nobody has asked anything since: he can go on
    let mut x = start(&w);
    person(&mut x, va, &a, gone);
    x.up += 100;
    let his = add(&mut x, vb, &b);
    x.up += ANSWER_SECS - 100;
    x.finish(vb, &Proof::Touch(bob.get(&his).touch())).unwrap();

    // the owner key's question counts as well, and lasts ten minutes
    let mut x = start(&w);
    x.desk.ask_change(&x.log, Author::Owner, va, gone, at(x.up)).unwrap();
    let sig = *ed(1).sk.sign(x.desk.asked(va).unwrap().0, None);
    x.up += SECOND_SECS - 1;
    let his = add(&mut x, vb, &b);
    assert_eq!(x.finish(vb, &Proof::Touch(bob.get(&his).touch())), waits);
    // the owner's own questions do not wait for each other
    let mut two = start(&x);
    for v in [va, vd] {
        two.desk.ask_change(&two.log, Author::Owner, v, gone, at(two.up)).unwrap();
    }
    let sig_two = *ed(1).sk.sign(two.desk.asked(vd).unwrap().0, None);
    two.finish(vd, &Proof::Owner(sig_two)).unwrap();
    // one that is not wanted any more can be withdrawn, and nobody else's goes with it
    let mut off = start(&x);
    off.desk.ask_change(&off.log, Author::Owner, va, gone, at(off.up)).unwrap();
    let his = add(&mut off, vb, &b);
    off.desk.withdraw(va);
    off.finish(vb, &Proof::Touch(bob.get(&his).touch())).unwrap();
    // an admin waits for it as well: Ana could otherwise change something all the time, and never be removed
    let hers = person(&mut x, vd, &a, Op::Review);
    assert_eq!(why(x.finish(vd, &Proof::Touch(ana.get(&hers).touch()))), Why::Writing);
    let mut in_time = World { desk: Desk::new(), log: x.log.clone(), n: 0, written: vec![], ..x };
    x.up += 1;
    assert_eq!(why(x.finish(va, &Proof::Owner(sig))), Why::TooLate);
    in_time.up -= SECOND_SECS - 1;
    in_time.desk.ask_change(&in_time.log, Author::Owner, va, gone, at(in_time.up)).unwrap();
    let sig = *ed(1).sk.sign(in_time.desk.asked(va).unwrap().0, None);
    in_time.up += SECOND_SECS - 1;
    in_time.finish(va, &Proof::Owner(sig)).unwrap();

    // the change has its first touch and waits for the second admin, who has not looked yet
    let mut x = start(&w);
    let (mut out, s) = ([0; MAX_RECORD], site(&rp));
    let c = person(&mut x, va, &a, Op::Invite { role: Role::Admin, key: *ed(25).pk, until });
    let Step::Second(len) = x.desk.approve(&mut x.log, va, &Proof::Touch(ana.get(&c).touch()), None, at(x.up), &s, &mut out).unwrap() else { panic!() };
    let wait = Waiting::new(&x.log, &out[..len], at(x.up), &s).unwrap();
    let try_it = |x: &mut World, wait: Option<&Waiting>| {
        let his = add(x, vb, &b);
        x.desk.approve(&mut x.log, vb, &Proof::Touch(bob.get(&his).touch()), wait, at(x.up), &site(&rp), &mut [0; MAX_RECORD]).map(|_| ())
    };
    assert_eq!(try_it(&mut x, Some(&wait)), Err(Refusal { why: Why::Writing, user: Some(3) }));
    // it does not hold him up when its time is over, or when another change has made it void
    let mut late = start(&x);
    late.up += SECOND_SECS;
    try_it(&mut late, Some(&wait)).unwrap();
    let mut void = start(&x);
    void.change(&a, &ana, Op::SetRole { user: 3, role: Role::Viewer }).unwrap();
    try_it(&mut void, Some(&wait)).unwrap();
    // the second admin is about to approve
    x.desk.ask_second(&x.log, vd, &d, &wait, at(x.up)).unwrap();
    assert_eq!(try_it(&mut x, None), Err(Refusal { why: Why::Writing, user: Some(3) }));
    // the second admin's question counts among his two
    let mut busy = start(&x);
    busy.desk.ask_second(&busy.log, vd, &d, &wait, at(busy.up)).unwrap();
    for n in [80, 81] {
        busy.desk.ask_confirm(who(n), &d, [0; 32], at(busy.up + 1), [n; 32]).unwrap();
    }
    assert_eq!(why(busy.desk.approve_second(&mut busy.log, vd, &wait, &dan.get(&c).touch(), at(busy.up), &s, &mut [0; MAX_RECORD])), Why::NotAsked);
    // the owner key goes before the two of them
    let c = x.desk.ask_second(&x.log, vd, &d, &wait, at(x.up)).unwrap();
    x.desk.ask_change(&x.log, Author::Owner, va, gone, at(x.up)).unwrap();
    assert_eq!(why(x.desk.approve_second(&mut x.log, vd, &wait, &dan.get(&c).touch(), at(x.up), &s, &mut out)), Why::Writing);

    // an admin does not wait for another one, people who are not admins do not wait for each other, nor for another customer
    let mut x = start(&w);
    person(&mut x, va, &d, gone);
    let hers = add(&mut x, vd, &a);
    x.finish(vd, &Proof::Touch(ana.get(&hers).touch())).unwrap();
    let mut x = start(&w);
    let other = Chain::new(*b"customer-number2", *ed(1).pk);
    x.desk.ask_change(&other, Author::Owner, va, Op::Invite { role: Role::Admin, key: *ed(25).pk, until }, at(x.up)).unwrap();
    let c = add(&mut x, vd, &b); // Bob in a second browser
    let his = add(&mut x, vb, &b);
    assert_ne!(vb.id(), vd.id());
    x.finish(vb, &Proof::Touch(bob.get(&his).touch())).unwrap();
    assert_eq!(why(x.finish(vd, &Proof::Touch(bob.get(&c).touch()))), Why::Change(Refused::Order));

    // somebody who enrols does it once, and does not wait
    let mut y = start(&w);
    let n = y.owner(Op::Invite { role: Role::Viewer, key: *ed(26).pk, until }).unwrap();
    person(&mut y, va, &a, gone);
    y.enrol(n, 26, &pk(51)).unwrap();

    // taking his own key away waits as well
    let away = person(&mut x, vb, &b, Op::RemoveKey { user: 3, id: &extra.id });
    person(&mut x, va, &a, gone);
    assert_eq!(x.finish(vb, &Proof::Touch(bob.get(&away).touch())), waits);
}

/// The first admin goes on using the passkey while the change waits for the second one, and while it is written.
#[test]
fn a_passkey_that_goes_on_counting() {
    let (mut w, ana, _, a, _) = office();
    let (dan, rp, va, vd) = (pk(15), w.rp, who(5), who(6));
    let s = site(&rp);
    let until = T0 + w.up + HOUR;
    let n = w.owner(Op::Invite { role: Role::Admin, key: *ed(24).pk, until }).unwrap();
    w.enrol(n, 24, &dan).unwrap();
    let d = w.sign_in(&dan).unwrap().0;
    let count = |k: &Pk, counter| Pk { counter, ..k.clone() };
    let mut out = [0; MAX_RECORD];
    let c = w.desk.ask_change(&w.log, Author::Person(&a), va, Op::Invite { role: Role::Admin, key: *ed(25).pk, until }, at(w.up)).unwrap();
    let Step::Second(len) = w.desk.approve(&mut w.log, va, &Proof::Touch(count(&ana, 5).get(&c).touch()), None, at(w.up), &s, &mut out).unwrap() else { panic!() };
    let wait = Waiting::new(&w.log, &out[..len], at(w.up), &s).unwrap();
    // from the first touch on, an older copy is noticed
    assert_eq!(why(w.sign_in(&count(&ana, 5))), Why::CopiedKey);
    w.sign_in(&count(&ana, 6)).unwrap();
    let c = w.desk.ask_second(&w.log, vd, &d, &wait, at(w.up)).unwrap();
    let Step::Write(done) = w.desk.approve_second(&mut w.log, vd, &wait, &count(&dan, 3).get(&c).touch(), at(w.up), &s, &mut out).unwrap() else { panic!() };
    // both sign in again before the store has answered
    w.sign_in(&count(&ana, 7)).unwrap();
    w.sign_in(&count(&dan, 4)).unwrap();
    w.log.apply(&out[..done.len], &s).unwrap();
    for (k, last) in [(&ana, 7), (&dan, 4)] {
        assert_eq!(why(w.sign_in(&count(k, last))), Why::CopiedKey);
    }
}

/// After a power cut the announced change is not in the store.
#[test]
fn after_a_change_was_lost() {
    let (mut w, ana, _, a, _) = office();
    let (v, rp) = (who(5), w.rp);
    let c = w.desk.ask_change(&w.log, Author::Person(&a), v, Op::Review, at(w.up)).unwrap();
    let mut out = [0; MAX_RECORD];
    let Step::Write(lost) = w.desk.approve(&mut w.log, v, &Proof::Touch(ana.get(&c).touch()), None, at(w.up), &site(&rp), &mut out).unwrap() else { panic!() };
    // another one has to wait until the store has answered
    assert_eq!(why(w.change(&a, &ana, Op::RemoveUser { user: 3 })), Why::Writing);
    let mut l = Chain::new(T, *ed(1).pk);
    l.remember(lost.memory);
    for r in &w.written {
        l.apply(r, &site(&rp)).unwrap();
    }
    w.log = l;
    // the same record goes on where it stopped, and nothing else does
    assert_eq!(why(w.change(&a, &ana, Op::RemoveUser { user: 3 })), Why::Writing);
    w.log.accept(&out[..lost.len], &site(&rp)).unwrap();
    w.log.apply(&out[..lost.len], &site(&rp)).unwrap();
    w.change(&a, &ana, Op::RemoveUser { user: 3 }).unwrap();
}

/// One of two admins changes something all the time. The other one still gets in again with the owner key, and still stops a new
/// owner key that they did not want after all.
#[test]
fn an_admin_who_is_in_the_way() {
    let (mut w, ana, _, a, _) = office();
    let (dan, until, rp) = (pk(15), T0 + w.up + HOUR, w.rp);
    let n = w.owner(Op::Invite { role: Role::Admin, key: *ed(24).pk, until }).unwrap();
    w.enrol(n, 24, &dan).unwrap();
    let d = w.sign_in(&dan).unwrap().0;
    let start = |w: &World| World { desk: Desk::new(), log: w.log.clone(), n: w.n, written: vec![], ..*w };

    // the owner key lets Ana in again, and Dan is in the way
    let mut x = start(&w);
    x.owner(Op::Recover { user: 1, key: *ed(25).pk, until }).unwrap();
    for op in [Op::Review, Op::RemoveUser { user: 1 }] {
        assert_eq!(why(x.change(&d, &dan, op)), Why::Writing, "{op:?}");
    }
    let mut late = start(&x);
    late.up += heqk_idlog::LET_IN_SECS;
    late.change(&d, &dan, Op::Review).unwrap(); // not for ever
    x.enrol(1, 25, &pk(16)).unwrap();
    x.change(&d, &dan, Op::Review).unwrap();

    // both ask for a new owner key, then Ana wants to stop it
    let mut x = start(&w);
    let (va, vd, s, mut out) = (who(6), who(7), site(&rp), [0; MAX_RECORD]);
    let c = x.desk.ask_change(&x.log, Author::Person(&d), vd, Op::AskOwner { key: *ed(2).pk }, at(x.up)).unwrap();
    let Step::Second(len) = x.desk.approve(&mut x.log, vd, &Proof::Touch(dan.get(&c).touch()), None, at(x.up), &s, &mut out).unwrap() else { panic!() };
    let wait = Waiting::new(&x.log, &out[..len], at(x.up), &s).unwrap();
    let c = x.desk.ask_second(&x.log, va, &a, &wait, at(x.up)).unwrap();
    let Step::Write(done) = x.desk.approve_second(&mut x.log, va, &wait, &ana.get(&c).touch(), at(x.up), &s, &mut out).unwrap() else { panic!() };
    x.log.apply(&out[..done.len], &s).unwrap();
    let c = x.desk.ask_change(&x.log, Author::Person(&a), va, Op::KeepOwner, at(x.up)).unwrap();
    assert_eq!(why(x.change(&d, &dan, Op::Review)), Why::Writing);
    // a second one who stops it as well is not held up, and Ana's question does not count for ever
    let mut both = start(&x);
    both.desk.ask_change(&both.log, Author::Person(&a), va, Op::KeepOwner, at(both.up)).unwrap();
    let mut late = start(&both);
    late.desk.ask_change(&late.log, Author::Person(&a), va, Op::KeepOwner, at(late.up)).unwrap();
    both.change(&d, &dan, Op::KeepOwner).unwrap();
    late.up += ANSWER_SECS;
    late.change(&d, &dan, Op::Review).unwrap();
    x.finish(va, &Proof::Touch(ana.get(&c).touch())).unwrap();
    assert_eq!(x.log.owner_asked(T0 + x.up), None);
    x.change(&d, &dan, Op::Review).unwrap();
}
