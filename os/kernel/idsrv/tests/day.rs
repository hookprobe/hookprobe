// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A day at one customer through the bytes of `hal::iamabi`, as the kernel does it. It is written down in `day.bin`: every
//! input and every answer. The kernel's self-test gives the same inputs to `el0-iam` on the device and wants the same
//! answers, so it needs no passkey of its own. After a change that is meant: `WRITE_DAY=1 cargo test`.
use hal::iamabi::*;
use heqk_idsrv::Srv;
use heqk_idstore::{PageBuilder, Reply, Request, MAX_REPLY};
use std::collections::BTreeMap;

#[path = "../../iam/tests/software/mod.rs"]
mod software;
use software::*;

const T: [u8; 16] = *b"customer-number1";
const T0: u64 = 1_800_000_000;
const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/day.bin");

struct Dev {
    s: Box<Srv>,
    up: u64,
    n: u32,
    note: Vec<u8>,
    db: Vec<Vec<u8>>,
    names: BTreeMap<u64, Vec<u8>>,
    log: Vec<(u64, Vec<u8>)>,
    /// The database does not answer.
    down: bool,
    events: Vec<Ev>,
    /// The signature of the last touch that enrolled somebody.
    touch: Vec<u8>,
    /// The day: command, input, status, answer.
    day: Vec<(u32, Vec<u8>, u32, Vec<u8>)>,
}

fn browser(n: u8) -> ([u8; 16], [u8; 16]) {
    let mut a = [0; 16];
    a[10..].copy_from_slice(&[255, 255, n, n, n, n]);
    ([n; 16], a)
}

impl Dev {
    fn new() -> Self {
        Dev { s: Box::new(Srv::new()), up: 10, n: 0, note: vec![], db: vec![], names: BTreeMap::new(), log: vec![], down: false, events: vec![], touch: vec![], day: vec![] }
    }
    fn call(&mut self, who: u8, cmd: u32, f: impl FnOnce(&mut W)) -> (u32, Vec<u8>) {
        let (mut i, mut o) = (vec![0u8; IN_MAX], vec![0u8; OUT_MAX]);
        let (browser, address) = browser(who);
        let mut w = W::new(&mut i);
        w.ask(&Ask { browser, address, up: self.up, clock: T0 + self.up });
        f(&mut w);
        let n = w.len().unwrap();
        i.truncate(n);
        let (st, n) = self.s.run(cmd, &i, &mut o);
        o.truncate(n);
        assert!(answer_len(cmd & !BY_ITSELF, st, n), "the kernel takes no answer of {n} bytes to command {cmd}, status {st}");
        self.day.push((cmd, i, st, o.clone()));
        (st, o)
    }
    fn ok(&mut self, who: u8, cmd: u32, f: impl FnOnce(&mut W)) -> Vec<u8> {
        let (st, o) = self.call(who, cmd, f);
        assert_eq!(st, ST_OK, "command {cmd}: {o:?}");
        o
    }
    fn no(&mut self, who: u8, cmd: u32, f: impl FnOnce(&mut W)) -> No {
        let (st, o) = self.call(who, cmd, f);
        assert_eq!(st, ST_NO, "command {cmd}");
        No::read(&o).unwrap()
    }
    fn random(&mut self) -> [u8; 32] {
        self.n += 1;
        sha(&self.n.to_be_bytes())
    }
    fn begin(&mut self, kind: u8) -> u32 {
        let note = if kind & !START_RECORDS == START_KEPT { self.note.clone() } else { vec![] };
        let owner = *ed(1).pk;
        self.call(0, CMD_START, |w| {
            w.raw(&T).raw(&owner).raw(&sha(b"hookprobe.example")).raw(&[7; 32]).u8(kind).raw(&[9; 32]).var(ORIGIN.as_bytes()).var(&note);
        })
        .0
    }
    /// The database.
    fn store(&mut self, request: &[u8]) -> Vec<u8> {
        let mut buf = vec![0; MAX_REPLY];
        let n = match Request::decode(request).unwrap() {
            Request::Add { number, record, .. } => {
                assert_eq!(number as usize, self.db.len() + 1);
                self.db.push(record.to_vec());
                Reply::Kept.encode(&mut buf).unwrap()
            }
            Request::Read { from, .. } => {
                let mut p = PageBuilder::new(&mut buf).unwrap();
                for r in self.db.iter().skip(from as usize - 1).take(2) {
                    assert!(p.add(r));
                }
                p.finish()
            }
            Request::SetName { person, name, .. } => {
                self.names.insert(person, name.to_vec());
                Reply::Kept.encode(&mut buf).unwrap()
            }
            Request::DropName { person, .. } => {
                self.names.remove(&person);
                Reply::Kept.encode(&mut buf).unwrap()
            }
            Request::Log { number, entry, .. } => {
                assert_eq!(number, self.log.last().map_or(0, |e| e.0) + 1);
                self.log.push((number, entry.to_vec()));
                Reply::Kept.encode(&mut buf).unwrap()
            }
            Request::Names { from, .. } => page(&mut buf, self.names.iter().filter(|(n, _)| **n >= from).map(|(n, e)| (*n, e))),
            Request::Logged { from, .. } => page(&mut buf, self.log.iter().filter(|e| e.0 >= from).map(|(n, e)| (*n, e))),
            Request::LastLogged { .. } => page(&mut buf, self.log.last().map(|(n, e)| (*n, e)).into_iter()),
            Request::Piece { .. } | Request::Pieces { .. } | Request::DropPieces { .. } => panic!("the sign-in makes no copies"),
        };
        buf.truncate(n);
        buf
    }
    /// Do what it needs, until it needs nothing.
    fn run(&mut self) {
        loop {
            let o = self.ok(0, CMD_NEED, |_| {});
            let (what, job, bytes) = (o[0], u64::from_le_bytes(o[1..9].try_into().unwrap()), o[9..].to_vec());
            match what {
                NEED_NOTHING => break,
                NEED_TELL => loop {
                    let e = self.ok(0, CMD_EVENT, |_| {});
                    if e.is_empty() {
                        break;
                    }
                    self.events.push(Ev::read(&e).unwrap());
                },
                NEED_KEEP => {
                    self.note = bytes;
                    self.ok(0, CMD_KEPT, |w| {
                        w.u64(job);
                    });
                }
                _ if self.down => {
                    self.ok(0, CMD_REPLIED, |w| { w.u64(job).u8(0).var(&[]); });
                    break;
                }
                _ => {
                    let r = self.store(&bytes);
                    while self.ok(0, CMD_REPLIED, |w| { w.u64(job).u8(1).var(&r); }) == [1] {}
                }
            }
        }
    }
    fn invite(&mut self, role: u8, key: u8) {
        let until = T0 + self.up + 3600;
        let digest = self.ok(200, CMD_OWNER_CHANGE, |w| {
            w.u8(OP_INVITE).u8(role).raw(&*ed(key).pk).u64(until);
        });
        let text = self.ok(200, CMD_ASKED, |_| {});
        assert_eq!(digest, sha(&text));
        let sig = *ed(1).sk.sign(&text, None);
        let o = self.ok(200, CMD_APPROVE, |w| {
            w.u8(PROOF_OWNER).raw(&sig);
        });
        assert_eq!((o[0], &o[1..]), (0, &digest[..]));
        assert_eq!(self.ok(200, CMD_WRITTEN, |w| { w.raw(&digest); }), [1]);
        self.run();
        assert_eq!(self.ok(200, CMD_WRITTEN, |w| { w.raw(&digest); }), [3]);
    }
    fn enrol(&mut self, user: u64, invitation: u8, key: &Pk) {
        let r = self.random();
        let c = self.ok(201, CMD_ASK_ENROL, |w| {
            w.u64(user).raw(&r);
        });
        let (client, att) = key.create(&c);
        let c = self.ok(201, CMD_NEW_KEY, |w| {
            w.var(&client).var(&att);
        });
        let text = self.ok(201, CMD_ASKED, |_| {});
        let sig = *ed(invitation).sk.sign(&text, None);
        let a = key.get(&c);
        self.touch = a.sig.clone();
        self.ok(201, CMD_APPROVE, |w| {
            w.u8(PROOF_ENROL).raw(&sig);
            put(w, &a);
        });
        self.run();
    }
    /// The challenge answered with `key`, about `about` instead of the challenge if there is one.
    fn sign_in(&mut self, who: u8, key: &Pk, about: Option<&[u8]>) -> (u32, Vec<u8>, [u8; 32]) {
        let (r, token) = (self.random(), self.random());
        let c = self.ok(who, CMD_ASK_SIGN_IN, |w| {
            w.raw(&r);
        });
        let a = key.get(about.unwrap_or(&c));
        let (st, o) = self.call(who, CMD_SIGN_IN, |w| {
            w.raw(&token);
            put(w, &a);
        });
        (st, o, token)
    }
    fn change(&mut self, who: u8, token: &[u8; 32], key: &Pk, op: impl FnOnce(&mut W)) {
        let c = self.ok(who, CMD_ASK_CHANGE, |w| {
            w.raw(token);
            op(w);
        });
        let a = key.get(&c);
        self.ok(who, CMD_APPROVE, |w| {
            w.u8(PROOF_TOUCH);
            put(w, &a);
        });
        self.run();
    }
}
/// As many as fit, each with its number.
fn page<'a>(buf: &mut [u8], items: impl Iterator<Item = (u64, &'a Vec<u8>)>) -> usize {
    let mut p = PageBuilder::new(buf).unwrap();
    for (n, e) in items {
        if !p.add(&[&n.to_be_bytes()[..], e].concat()) {
            break;
        }
    }
    p.finish()
}
fn put(w: &mut W, a: &Answer) {
    w.var(&a.id).var(&a.client).var(&a.auth).var(&a.sig);
}
fn person(user: u64, role: u8) -> Vec<u8> {
    [&user.to_le_bytes()[..], &[role]].concat()
}

fn a_day() -> Dev {
    let mut d = Dev::new();
    let t = [3; 32];
    // before it has started it does nothing
    assert_eq!(d.call(0, CMD_WHO, |w| { w.raw(&t); }).0, ST_NOT_STARTED);
    assert_eq!((d.begin(START_FIRST), d.begin(START_FIRST)), (ST_OK, ST_NO));
    assert!(d.ok(0, CMD_OWNER, |_| {}).is_empty()); // it has not read the list yet
    d.run();
    d.invite(4, 101);
    d.enrol(1, 101, &pk(11));
    // in with the same touch, and out again: the kernel's self-test counts the lines of `CMD_SIGN_IN` only
    let (token, sig) = (d.random(), d.touch.clone());
    assert_eq!(d.ok(201, CMD_ENTER, |w| { w.raw(&token).var(&sig); }), person(1, 4));
    d.ok(201, CMD_SIGN_OUT, |w| { w.raw(&token); });
    d.invite(1, 103);
    d.enrol(3, 103, &pk(13));
    // the admin and a viewer
    let (st, o, ana) = d.sign_in(11, &pk(11), None);
    assert_eq!((st, o), (ST_OK, person(1, 4)));
    let (st, o, bob) = d.sign_in(13, &pk(13), None);
    assert_eq!((st, o), (ST_OK, person(3, 1)));
    // somebody with a passkey nobody knows, and an answer to another question
    let (st, o, _) = d.sign_in(66, &pk(66), None);
    assert_eq!((st, No::read(&o).unwrap().why), (ST_NO, 21));
    let (st, o, _) = d.sign_in(66, &pk(11), Some(&[1; 32]));
    assert_eq!((st, No::read(&o).unwrap().why), (ST_NO, 22));
    assert_eq!(d.no(11, CMD_WHO, |w| { w.raw(&t); }).why, 4);
    assert_eq!(d.ok(13, CMD_WHO, |w| { w.raw(&bob); }), person(3, 1));
    // the viewer becomes an analyst, and is removed
    assert_eq!(d.no(13, CMD_ASK_CHANGE, |w| { w.raw(&bob).u8(OP_ROLE).u64(3).u8(4); }).why, 24);
    d.up += 5;
    d.change(11, &ana, &pk(11), |w| { w.u8(OP_ROLE).u64(3).u8(2); });
    assert_eq!(d.ok(13, CMD_WHO, |w| { w.raw(&bob); }), person(3, 2));
    d.up += 5;
    d.change(11, &ana, &pk(11), |w| { w.u8(OP_REMOVE).u64(3); });
    let n = d.no(13, CMD_WHO, |w| { w.raw(&bob); });
    assert_eq!((n.why, n.detail), (7, 1));
    assert_eq!(d.ok(11, CMD_WHO, |w| { w.raw(&ana); }), person(1, 4));
    d.run();
    // what the pages ask for. Not one second later: the kernel's self-test asks for the admin right after this day
    let (one, since) = (1u64.to_le_bytes(), (T0 + 10).to_le_bytes());
    assert_eq!(d.ok(0, CMD_OWNER, |_| {}), *ed(1).pk);
    assert_eq!(d.ok(0, CMD_WAY_BACK, |_| {}), one);
    assert_eq!(d.ok(11, CMD_WHO | BY_ITSELF, |w| { w.raw(&ana); }), person(1, 4));
    assert_eq!(d.ok(11, CMD_PEOPLE, |w| { w.raw(&ana); }), [&person(1, 4)[..], &since[..]].concat());
    assert_eq!(d.ok(11, CMD_KEYS, |w| { w.raw(&ana).u64(0); }), [&since[..], &[KEY_HERE, 20, 0], &[11; 20]].concat());
    assert_eq!(d.ok(11, CMD_CONFIRMED, |w| { w.raw(&ana); }), since);
    assert!(d.ok(11, CMD_OWNER_ASKED, |w| { w.raw(&ana); }).is_empty());
    d.change(11, &ana, &pk(11), |w| { w.u8(OP_ASK_OWNER).raw(&*ed(2).pk); });
    let (asked, day) = (T0 + d.up, 24 * 3600);
    let when = [asked, asked + 30 * day, asked + 44 * day].map(u64::to_le_bytes).concat();
    assert_eq!(d.ok(11, CMD_OWNER_ASKED, |w| { w.raw(&ana); }), [&one[..], &when[..], &ed(2).pk[..]].concat());
    d.change(11, &ana, &pk(11), |w| { w.u8(OP_KEEP_OWNER); });
    assert!(d.ok(11, CMD_OWNER_ASKED, |w| { w.raw(&ana); }).is_empty());
    let h = d.ok(0, CMD_HEALTH, |_| {});
    assert_eq!((h.len(), h[0], u64::from_le_bytes(h[10..18].try_into().unwrap()), &h[18..]), (HEALTH_LEN, 2, 8, &[0u8; 16][..]));
    d
}

#[test]
fn the_day_is_the_one_the_kernel_has() {
    let d = a_day();
    let mut b = b"HQIDAY01".to_vec();
    for (cmd, i, st, o) in &d.day {
        for n in [*cmd, i.len() as u32, *st, o.len() as u32] {
            b.extend(n.to_le_bytes());
        }
        b.extend(i);
        b.extend(o);
    }
    if std::env::var_os("WRITE_DAY").is_some() {
        std::fs::write(FILE, &b).unwrap();
    }
    assert!(std::fs::read(FILE).unwrap() == b, "the day has changed: WRITE_DAY=1 cargo test, and look at why");
}

#[test]
fn everything_is_told_by_number() {
    let d = a_day();
    let seen: Vec<_> = d.events.iter().filter(|e| e.kind != EV_REFUSED).map(|e| (e.kind, e.what, e.role, e.by, e.whom, e.flags)).collect();
    let (by, owner) = (F_BY, F_BY | F_ALERT);
    assert_eq!(
        seen,
        [
            (EV_CHANGED, WHAT_INVITED, 0, 0, 1, owner),
            (EV_CHANGED, WHAT_ENROLLED, 0, 1, 1, by),
            (EV_SIGNED_IN, 0, 0, 1, 0, by),
            (EV_SIGNED_OUT, 0, 0, 1, 0, by),
            (EV_CHANGED, WHAT_INVITED, 0, 0, 3, owner),
            (EV_CHANGED, WHAT_ENROLLED, 0, 3, 3, by),
            (EV_SIGNED_IN, 0, 0, 1, 0, by),
            (EV_SIGNED_IN, 0, 0, 3, 0, by),
            (EV_CHANGED, WHAT_ROLE, 2, 1, 3, by),
            (EV_CHANGED, WHAT_REMOVED, 0, 1, 3, by),
            (EV_SESSION_ENDED, 1, 0, 3, 0, by),
            (EV_CHANGED, WHAT_OWNER_ASKED, 0, 1, 1, owner),
            (EV_CHANGED, WHAT_OWNER_KEPT, 0, 1, 1, owner),
        ]
    );
    let refused: Vec<_> = d.events.iter().filter(|e| e.kind == EV_REFUSED).map(|e| (e.what, e.by)).collect();
    assert_eq!(refused.len(), 3, "{refused:?}");
}

/// Not a part of the day, so that the file the kernel has stays as it is.
#[test]
fn hardware_keys_only() {
    let mut d = a_day();
    let (.., ana) = d.sign_in(11, &pk(11), None);
    d.up += 5;
    d.change(11, &ana, &pk(11), |w| { w.u8(OP_HARDWARE_ONLY); });
    let last = d.events.iter().rfind(|e| e.kind == EV_CHANGED).unwrap();
    assert_eq!((last.what, last.by, last.whom), (WHAT_HARDWARE_ONLY, 1, 1));
    d.up += 5;
    assert_eq!(d.no(11, CMD_ASK_CHANGE, |w| { w.raw(&ana).u8(OP_HARDWARE_ONLY); }).why, 24); // once is enough
}

/// A page that asks every minute by itself keeps nobody in, whatever it asks. Not a part of the day.
#[test]
fn a_page_left_open() {
    let mut d = Dev::new();
    d.begin(START_FIRST);
    d.run();
    d.invite(4, 101);
    d.enrol(1, 101, &pk(11));
    let (.., ana) = d.sign_in(11, &pk(11), None);
    let reading: [(u32, usize); 5] = [(CMD_WHO, 9), (CMD_KEYS, 31), (CMD_PEOPLE, 17), (CMD_CONFIRMED, 8), (CMD_OWNER_ASKED, 0)];
    let look = |d: &mut Dev, flag: u32| {
        reading.map(|(cmd, len)| {
            let (st, o) = d.call(11, cmd | flag, |w| {
                w.raw(&ana);
                if cmd == CMD_KEYS {
                    w.u64(0);
                }
            });
            (st, st == ST_OK && o.len() == len)
        })
    };
    let all = [(ST_OK, true); 5];
    for person in [0, 1] {
        for _ in 0..14 {
            d.up += 60;
            assert_eq!(look(&mut d, BY_ITSELF), all);
        }
        // a person does something in the last second: another 15 minutes
        if person == 0 {
            d.up += 59;
            assert_eq!(look(&mut d, 0), all);
        }
    }
    d.up += 60;
    let n = No::read(&d.call(11, CMD_WHO | BY_ITSELF, |w| { w.raw(&ana); }).1).unwrap();
    assert_eq!((n.why, n.detail), (7, 4)); // over, for want of use
    assert_eq!(look(&mut d, 0), [(ST_NO, false); 5]);
}

/// The flag with a command that does something: refused, and nothing happens. Not a part of the day.
#[test]
fn nothing_is_done_by_itself() {
    let mut d = Dev::new();
    assert_eq!(d.call(0, CMD_START | BY_ITSELF, |_| {}).0, ST_BAD_CMD);
    d.begin(START_FIRST);
    d.run();
    d.invite(4, 101);
    d.enrol(1, 101, &pk(11));
    // the same touch signs in afterwards: the question it answers is still open
    let (r, token) = (d.random(), d.random());
    let c = d.ok(11, CMD_ASK_SIGN_IN, |w| { w.raw(&r); });
    let a = pk(11).get(&c);
    assert_eq!(d.call(11, CMD_SIGN_IN | BY_ITSELF, |w| { w.raw(&token); put(w, &a); }), (ST_BAD_CMD, vec![]));
    assert_eq!(d.ok(11, CMD_SIGN_IN, |w| { w.raw(&token); put(w, &a); }), person(1, 4));
    let c = d.ok(11, CMD_ASK_CHANGE, |w| { w.raw(&token).u8(OP_ASK_OWNER).raw(&*ed(2).pk); });
    let a = pk(11).get(&c);
    assert_eq!(d.call(11, CMD_APPROVE | BY_ITSELF, |w| { w.u8(PROOF_TOUCH); put(w, &a); }), (ST_BAD_CMD, vec![]));
    d.run();
    assert!(d.ok(11, CMD_OWNER_ASKED, |w| { w.raw(&token); }).is_empty());
    d.ok(11, CMD_APPROVE, |w| { w.u8(PROOF_TOUCH); put(w, &a); });
    d.run();
    assert_eq!(d.ok(11, CMD_OWNER_ASKED, |w| { w.raw(&token); }).len(), 64);
    for cmd in (0..=100).filter(|c| !by_itself_too(*c)) {
        assert_eq!(d.call(11, cmd | BY_ITSELF, |w| { w.raw(&token); }), (ST_BAD_CMD, vec![]), "{cmd}");
    }
    assert_eq!(d.ok(11, CMD_WHO, |w| { w.raw(&token); }), person(1, 4));
}

/// The lists of the account page, byte by byte. Not a part of the day.
#[test]
fn lists_of_passkeys_and_people() {
    let mut d = Dev::new();
    d.begin(START_FIRST);
    d.run();
    d.invite(4, 101);
    d.enrol(1, 101, &pk(11));
    d.invite(1, 103);
    d.enrol(3, 103, &Pk { flags: 13, ..pk(13) }); // a passkey that may be copied
    let ((.., ana), (.., bob)) = (d.sign_in(11, &pk(11), None), d.sign_in(13, &Pk { flags: 13, ..pk(13) }, None));
    let t = (T0 + 10).to_le_bytes();
    let line = |flags: u8, id: u8| [&t[..], &[flags, 20, 0], &[id; 20]].concat();
    assert_eq!(d.ok(11, CMD_KEYS, |w| { w.raw(&ana).u64(0); }), line(KEY_HERE, 11));
    assert_eq!(d.ok(11, CMD_KEYS, |w| { w.raw(&ana).u64(3); }), line(KEY_COPIES, 13));
    assert_eq!(d.ok(13, CMD_KEYS, |w| { w.raw(&bob).u64(0); }), line(KEY_HERE | KEY_COPIES, 13));
    assert_eq!(d.no(13, CMD_KEYS, |w| { w.raw(&bob).u64(1); }).why, 5);
    assert_eq!(d.ok(11, CMD_PEOPLE, |w| { w.raw(&ana); }), [&person(1, 4)[..], &t[..], &person(3, 1)[..], &t[..]].concat());
    assert_eq!(d.no(13, CMD_PEOPLE, |w| { w.raw(&bob); }).why, 5);
    assert_eq!(d.call(11, CMD_KEYS, |w| { w.raw(&ana); }).0, ST_BAD_INPUT);
    assert_eq!(d.ok(11, CMD_CONFIRMED, |w| { w.raw(&ana); }), t);
    assert!(d.ok(13, CMD_CONFIRMED, |w| { w.raw(&bob); }).is_empty());
    // the owner key is lost
    assert!(d.ok(13, CMD_OWNER_ASKED, |w| { w.raw(&bob); }).is_empty());
    d.change(11, &ana, &pk(11), |w| { w.u8(OP_ASK_OWNER).raw(&*ed(2).pk); });
    let day = 24 * 3600;
    let want = [&1u64.to_le_bytes()[..], &t[..], &(T0 + 10 + 30 * day).to_le_bytes()[..], &(T0 + 10 + 44 * day).to_le_bytes()[..], &ed(2).pk[..]].concat();
    assert_eq!(d.ok(13, CMD_OWNER_ASKED, |w| { w.raw(&bob); }), want);
    let last = |d: &Dev| d.events.iter().rfind(|e| e.kind == EV_CHANGED).map(|e| (e.what, e.flags & F_ALERT));
    assert_eq!(last(&d), Some((WHAT_OWNER_ASKED, F_ALERT)));
    d.change(11, &ana, &pk(11), |w| { w.u8(OP_KEEP_OWNER); });
    assert_eq!(last(&d), Some((WHAT_OWNER_KEPT, F_ALERT)));
}

impl Dev {
    /// Two admins, 1 and 3, and a viewer, 5, each with a session.
    fn three_people(kind: u8) -> (Dev, [[u8; 32]; 3]) {
        let mut d = Dev::new();
        d.begin(kind);
        d.run();
        let people = [(1, 4, 11), (3, 4, 13), (5, 1, 15)];
        for (user, role, key) in people {
            d.invite(role, 90 + key);
            d.enrol(user, 90 + key, &pk(key));
        }
        let t = people.map(|(.., key)| d.sign_in(key, &pk(key), None).2);
        d.run();
        (d, t)
    }
    /// This admin approves it, and it waits for another one.
    fn propose(&mut self, who: u8, token: &[u8; 32], op: impl FnOnce(&mut W)) {
        let c = self.ok(who, CMD_ASK_CHANGE, |w| {
            w.raw(token);
            op(w);
        });
        let a = pk(who).get(&c);
        let o = self.ok(who, CMD_APPROVE, |w| {
            w.u8(PROOF_TOUCH);
            put(w, &a);
        });
        assert_eq!(o, [&[1][..], &[0; 32]].concat());
        self.run();
    }
    fn names(&mut self, token: &[u8; 32], from: u64) -> Vec<Vec<u8>> {
        let q = self.ok(11, CMD_ASK_NAMES, |w| { w.raw(token).u64(from); });
        let page = self.store(&q);
        self.items(CMD_NAME, token, from, &page)
    }
    fn record(&mut self, token: &[u8; 32], from: u64) -> Vec<Vec<u8>> {
        let q = self.ok(11, CMD_ASK_RECORD, |w| { w.raw(token).u64(from); });
        let page = self.store(&q);
        self.items(CMD_ENTRY, token, from, &page)
    }
    /// Every item of a page, and what is said behind the last one.
    fn items(&mut self, cmd: u32, token: &[u8; 32], from: u64, page: &[u8]) -> Vec<Vec<u8>> {
        let mut all = vec![];
        for at in 0u16.. {
            all.push(self.ok(11, cmd, |w| { w.raw(token).u64(from).raw(&at.to_le_bytes()).var(page); }));
            if matches!(all.last().unwrap()[0], ITEM_NONE | ITEM_NO_PAGE) {
                break;
            }
        }
        all
    }
    fn flaws(&mut self) -> Vec<u8> {
        std::iter::from_fn(|| self.ok(0, CMD_FLAW, |_| {}).first().copied()).collect()
    }
}

/// A change that takes two admins: shown whole to the second one, approved by them, or taken back.
#[test]
fn a_second_admin() {
    let (mut d, [ana, eva, bob]) = Dev::three_people(START_FIRST);
    let waits = |d: &mut Dev, who: u8, token: &[u8; 32]| d.call(who, CMD_WAITS | BY_ITSELF, |w| { w.raw(token); });
    assert_eq!(No::read(&waits(&mut d, 13, &eva).1).unwrap().why, 6); // nothing waits
    d.propose(11, &ana, |w| { w.u8(OP_ROLE).u64(5).u8(4); });
    assert_eq!(d.events.last().map(|e| (e.kind, e.by)), Some((EV_PROPOSED, 1)));
    let (st, o) = waits(&mut d, 13, &eva);
    let shown: [u8; 32] = o[..32].try_into().unwrap();
    // by person 1; the account was opened by the owner key, when it was invited
    let want = [&1u64.to_le_bytes()[..], &[1], &0u64.to_le_bytes(), &(T0 + 10).to_le_bytes()].concat();
    assert_eq!((st, &o[32..57]), (ST_OK, &want[..]));
    // what they are shown are the bytes that they approve
    let change = heqk_idlog::decode(&o[57..]).unwrap();
    assert_eq!((change.author, change.op, sha(&o[57..])), (1, heqk_idlog::Op::SetRole { user: 5, role: heqk_idlog::Role::Admin }, shown));
    assert_eq!(d.ok(0, CMD_LIST, |_| {}), [&6u64.to_le_bytes()[..], &[0]].concat());
    // not for a viewer, not by the same admin, and not something else than what was shown
    assert_eq!(No::read(&waits(&mut d, 15, &bob).1).unwrap().why, 5);
    assert_eq!(d.no(15, CMD_ASK_SECOND, |w| { w.raw(&bob).raw(&shown); }).why, 5);
    assert_eq!(d.no(11, CMD_ASK_SECOND, |w| { w.raw(&ana).raw(&shown); }).why, 24);
    assert_eq!(d.no(13, CMD_ASK_SECOND, |w| { w.raw(&eva).raw(&[1; 32]); }).why, 6);
    assert_eq!(d.ok(15, CMD_WHO, |w| { w.raw(&bob); }), person(5, 1));
    let c = d.ok(13, CMD_ASK_SECOND, |w| { w.raw(&eva).raw(&shown); });
    let a = pk(13).get(&c);
    let o = d.ok(13, CMD_APPROVE_SECOND, |w| put(w, &a));
    assert_eq!(o[0], 0);
    d.run();
    assert_eq!(d.ok(13, CMD_WRITTEN, |w| { w.raw(&o[1..]); }), [3]);
    assert_eq!(d.ok(15, CMD_WHO, |w| { w.raw(&bob); }), person(5, 4));
    assert_eq!(No::read(&waits(&mut d, 13, &eva).1).unwrap().why, 6);
    // taken back: only by who proposed it
    d.up += 5;
    d.propose(11, &ana, |w| { w.u8(OP_ASK_OWNER).raw(&*ed(2).pk); });
    assert_eq!(heqk_idlog::decode(&waits(&mut d, 13, &eva).1[57..]).unwrap().op, heqk_idlog::Op::AskOwner { key: *ed(2).pk });
    assert_eq!(d.no(13, CMD_TAKE_BACK, |w| { w.raw(&eva); }).why, 6);
    d.ok(11, CMD_TAKE_BACK, |w| { w.raw(&ana); });
    assert_eq!(No::read(&waits(&mut d, 13, &eva).1).unwrap().why, 6);
    assert!(d.ok(11, CMD_OWNER_ASKED, |w| { w.raw(&ana); }).is_empty());
}

#[test]
fn names_of_people() {
    let (mut d, [ana, _, bob]) = Dev::three_people(START_FIRST);
    let set = |d: &mut Dev, who: u8, token: &[u8; 32], name: &str| {
        let q = d.ok(who, CMD_SET_NAME, |w| { w.raw(token).var(name.as_bytes()); });
        assert!(!q.windows(3).any(|w| w == &name.as_bytes()[..3]), "the store sees no name");
        assert_eq!(Reply::decode(&d.store(&q)), Some(Reply::Kept));
    };
    set(&mut d, 11, &ana, "Ana");
    set(&mut d, 15, &bob, "Bob \u{160}\u{e1}r <b@example.com>");
    let line = |user: u64, name: &str| [&[ITEM_GOOD][..], &user.to_le_bytes(), name.as_bytes()].concat();
    assert_eq!(d.names(&ana, 0), [line(1, "Ana"), line(5, "Bob \u{160}\u{e1}r <b@example.com>"), vec![ITEM_NONE]]);
    assert_eq!(d.names(&ana, 2).len(), 2);
    for bad in ["", "  ", "a\nb", "a\u{202E}b", "a\0"] {
        assert_eq!(d.call(15, CMD_SET_NAME, |w| { w.raw(&bob).var(bad.as_bytes()); }).0, ST_BAD_INPUT, "{bad:?}");
    }
    assert_eq!(d.call(15, CMD_SET_NAME, |w| { w.raw(&bob).var(&[0xFF, 0xFE]); }).0, ST_BAD_INPUT);
    assert_eq!(d.no(15, CMD_SET_NAME, |w| { w.raw(&bob).var(&[b'x'; 600]); }).why, 26);
    // others' names are for admins only, also the opening of an answer that somebody got hold of
    assert_eq!(d.no(15, CMD_ASK_NAMES, |w| { w.raw(&bob).u64(0); }).why, 5);
    assert_eq!(d.no(15, CMD_NAME, |w| { w.raw(&bob).u64(0).raw(&[0; 2]).var(&[]); }).why, 5);
    assert_eq!(d.no(15, CMD_DROP_NAME, |w| { w.raw(&bob).u64(1); }).why, 5);
    // the store gives one person the name of another, or no page
    let ana_s = d.names[&1].clone();
    d.names.insert(5, ana_s);
    assert_eq!(d.names(&ana, 0), [line(1, "Ana"), vec![ITEM_FOREIGN], vec![ITEM_NONE]]);
    assert_eq!(d.items(CMD_NAME, &ana, 0, &[]), [[ITEM_NO_PAGE]]);
    let q = d.ok(11, CMD_DROP_NAME, |w| { w.raw(&ana).u64(5); });
    d.store(&q);
    d.run();
    assert_eq!(d.names(&ana, 0).len(), 2);
    let told: Vec<_> = d.events.iter().filter(|e| matches!(e.kind, EV_NAMED | EV_NAME_DROPPED)).map(|e| (e.kind, e.by, e.whom)).collect();
    assert_eq!(told, [(EV_NAMED, 1, 0), (EV_NAMED, 5, 0), (EV_NAME_DROPPED, 1, 5)]);
}

/// With the record in the store: two admins at work, and the admin's session.
fn a_day_on_record() -> (Dev, [[u8; 32]; 3]) {
    let (mut d, t) = Dev::three_people(START_FIRST | START_RECORDS);
    d.propose(11, &t[0], |w| { w.u8(OP_ROLE).u64(5).u8(4); });
    d.ok(11, CMD_TAKE_BACK, |w| { w.raw(&t[0]); });
    d.up += 5;
    d.change(11, &t[0], &pk(11), |w| { w.u8(OP_ROLE).u64(5).u8(2); });
    (d, t)
}

fn number(b: &[u8]) -> u64 {
    u64::from_le_bytes(b.try_into().unwrap())
}

#[test]
fn the_record_in_the_store() {
    let (mut d, [ana, _, bob]) = a_day_on_record();
    // each change is there, and each is an entry at once: 2 for each of 3 people, and the role
    assert_eq!((d.db.len(), d.log.len()), (7, 7));
    let all = d.record(&ana, 0);
    let (end, entries) = all.split_last().unwrap();
    assert_eq!((entries.len(), &end[..]), (7, &[ITEM_NONE, 1][..]));
    for (i, e) in entries.iter().enumerate() {
        let n = i as u64 + 1;
        assert_eq!((e[0], e[1], number(&e[2..10]), e[10]), (ITEM_GOOD, (n == 7) as u8, n, 0));
        // that many changes there were, and the last event of it is this change
        assert_eq!((&e[11..27], number(&e[27..35])), (&[0; 16][..], n));
        let last = Ev::read(&e[e.len() - EV_LEN..]).unwrap();
        assert_eq!((last.kind, last.number), (EV_CHANGED, n));
    }
    // the last one holds what people did before it as well
    let kinds: Vec<u8> = entries[6][ENTRY_HEAD..].chunks(ENTRY_EVENT).map(|e| Ev::read(&e[8..]).unwrap().kind).collect();
    assert_eq!(kinds, [EV_SIGNED_IN, EV_SIGNED_IN, EV_SIGNED_IN, EV_PROPOSED, EV_CHANGED]);
    assert_eq!(number(&entries[6][35..43]), T0 + d.up);
    assert!(d.flaws().is_empty());
    // what is not urgent waits for a minute
    d.ok(15, CMD_SIGN_OUT, |w| { w.raw(&bob); });
    d.run();
    assert_eq!(d.log.len(), 7);
    d.up += 61;
    d.run();
    assert_eq!(d.log.len(), 8);
    // only for an admin, also the opening
    let eva = d.sign_in(15, &pk(15), None).2;
    assert_eq!(d.no(15, CMD_ASK_RECORD, |w| { w.raw(&eva).u64(0); }).why, 5);
    assert_eq!(d.no(15, CMD_ENTRY, |w| { w.raw(&eva).u64(0).raw(&[0; 2]).var(&[]); }).why, 5);
    // from the middle; one that is taken out; one that somebody else wrote; the end cut off; no page
    assert_eq!(d.record(&ana, 8).iter().map(|e| (e[0], e[1])).collect::<Vec<_>>(), [(ITEM_GOOD, 1), (ITEM_NONE, 1)]);
    let whole = d.log.clone();
    d.log.remove(3);
    assert_eq!(d.record(&ana, 0).iter().map(|e| e[0]).collect::<Vec<_>>(), [1, 1, 1, ITEM_AFTER_A_GAP, 1, 1, 1, ITEM_NONE]);
    d.log = whole.clone();
    d.log[2].1 = whole[1].1.clone();
    assert_eq!(d.record(&ana, 0)[2], [ITEM_FOREIGN, 0]);
    d.log = whole[..7].to_vec();
    assert_eq!(d.record(&ana, 0).last().unwrap()[..], [ITEM_NONE, 0]);
    assert_eq!(d.items(CMD_ENTRY, &ana, 0, &[]), [[ITEM_NO_PAGE, 0]]);
}

#[test]
fn a_record_that_is_not_kept() {
    let (mut d, [ana, ..]) = a_day_on_record();
    d.up += 5;
    // the store takes the change and then goes away: it is in force, and not called done
    let c = d.ok(11, CMD_ASK_CHANGE, |w| { w.raw(&ana).u8(OP_ROLE).u64(5).u8(1); });
    let a = pk(11).get(&c);
    d.ok(11, CMD_APPROVE, |w| { w.u8(PROOF_TOUCH); put(w, &a); });
    while d.db.len() == 7 {
        let o = d.ok(0, CMD_NEED, |_| {});
        let (job, bytes) = (number(&o[1..9]), o[9..].to_vec());
        match o[0] {
            NEED_KEEP => { d.ok(0, CMD_KEPT, |w| { w.u64(job); }); }
            NEED_SEND => {
                let r = d.store(&bytes);
                while d.ok(0, CMD_REPLIED, |w| { w.u64(job).u8(1).var(&r); }) == [1] {}
            }
            what => panic!("{what}"),
        }
    }
    d.down = true;
    d.run();
    assert_eq!(d.ok(11, CMD_WRITTEN, |w| { w.raw(&c); }), [2]);
    assert!(d.flaws().is_empty());
    d.up += 301;
    d.run();
    assert_eq!((d.flaws(), d.flaws()), (vec![FLAW_LATE], vec![]));
    d.down = false;
    d.up += 5;
    d.run();
    assert_eq!(d.ok(11, CMD_WRITTEN, |w| { w.raw(&c); }), [3]);
    // the change, and behind it that the record came late
    let all = d.record(&ana, 8);
    assert_eq!(all.iter().map(|e| (e[0], e.get(10).copied())).collect::<Vec<_>>(), [(ITEM_GOOD, Some(0)), (ITEM_GOOD, Some(FLAW_LATE)), (ITEM_NONE, None)]);
    // a restart goes on with the next number; one that finds a change cut off the end says so
    for cut in [0, 2] {
        let log = d.log[..d.log.len() - cut].to_vec();
        let mut n = Dev { note: d.note.clone(), db: d.db.clone(), log, up: d.up, ..Dev::new() };
        assert_eq!(n.begin(START_KEPT | START_RECORDS), ST_OK);
        n.run();
        assert_eq!(n.flaws(), if cut == 0 { vec![] } else { vec![FLAW_CUT] });
        n.sign_in(11, &pk(11), None);
        n.run(); // the minute begins when the event is taken
        n.up += 61;
        n.run();
        // that the end was cut is an entry as well
        assert_eq!(n.log.last().unwrap().0, if cut == 0 { 10 } else { 9 });
    }
}

/// Not a part of the day either: in with the touch that enrolled, and another owner key.
#[test]
fn one_touch_less_and_a_new_owner_key() {
    let mut d = Dev::new();
    d.begin(START_FIRST);
    assert!(d.ok(0, CMD_OWNER, |_| {}).is_empty() && d.ok(0, CMD_WAY_BACK, |_| {}).is_empty());
    d.run();
    d.invite(4, 101);
    d.enrol(1, 101, &pk(11));
    assert_eq!(d.ok(0, CMD_WAY_BACK, |_| {}), 1u64.to_le_bytes());
    let (token, sig) = (d.random(), d.touch.clone());
    assert_eq!(d.no(202, CMD_ENTER, |w| { w.raw(&token).var(&sig); }).why, 4); // another browser
    assert_eq!(d.no(201, CMD_ENTER, |w| { w.raw(&token).var(&sig[1..]); }).why, 4); // without the touch
    assert_eq!(d.ok(201, CMD_ENTER, |w| { w.raw(&token).var(&sig); }), person(1, 4));
    assert_eq!(d.ok(201, CMD_WHO, |w| { w.raw(&token); }), person(1, 4));
    assert_eq!(d.no(201, CMD_ENTER, |w| { w.raw(&token).var(&sig); }).why, 4); // once
    assert_eq!(d.ok(0, CMD_OWNER, |_| {}), *ed(1).pk);
    let c = d.ok(200, CMD_OWNER_CHANGE, |w| {
        w.u8(OP_NEW_OWNER).raw(&*ed(2).pk);
    });
    let text = d.ok(200, CMD_ASKED, |_| {});
    let (old, new, a) = (*ed(1).sk.sign(&text, None), *ed(2).sk.sign(&text, None), pk(11).get(&c));
    d.ok(200, CMD_APPROVE, |w| {
        w.u8(PROOF_NEW_OWNER).raw(&old).raw(&new);
        put(w, &a);
    });
    d.run();
    assert_eq!(d.ok(0, CMD_OWNER, |_| {}), *ed(2).pk);
    let last = d.events.iter().rfind(|e| e.kind == EV_CHANGED).unwrap();
    assert_eq!((last.what, last.by, last.whom, last.flags & F_ALERT), (WHAT_NEW_OWNER, 0, 0, F_ALERT));
}

/// A restart with the note: nobody is signed in, the people are there.
#[test]
fn after_a_restart() {
    let mut d = a_day();
    let mut n = Dev { note: d.note.clone(), db: std::mem::take(&mut d.db), up: 1, ..Dev::new() };
    assert_eq!(n.begin(START_KEPT), ST_OK);
    n.run();
    assert_eq!((n.sign_in(11, &pk(11), None).1, n.sign_in(13, &pk(13), None).0), (person(1, 4), ST_NO));
    // a note of somebody else, or half a note
    let mut o = Dev::new();
    o.note = d.note[..20].to_vec();
    assert_eq!(o.begin(START_KEPT), ST_NO);
}

/// Every input of the day, cut at every length and with a byte too many: refused, and nothing else happens.
#[test]
fn half_an_input_does_nothing() {
    cut(&a_day());
    cut(&a_day_on_record().0);
}

fn cut(d: &Dev) {
    let mut o = vec![0; OUT_MAX];
    let mut s = Box::new(Srv::new());
    for (cmd, input, st, answer) in &d.day {
        let step = 1 + input.len() / 40;
        for n in (0..input.len()).step_by(step) {
            assert_eq!(s.run(*cmd, &input[..n], &mut o).0, if n >= ASK_LEN && *st == ST_NOT_STARTED { ST_NOT_STARTED } else { ST_BAD_INPUT }, "{cmd} {n}");
        }
        let long = [&input[..], &[0]].concat();
        assert_eq!(s.run(*cmd, &long, &mut o).0, if *st == ST_NOT_STARTED { ST_NOT_STARTED } else { ST_BAD_INPUT }, "{cmd}");
        // the day goes on as if nothing had been
        let (st2, n) = s.run(*cmd, input, &mut o);
        assert_eq!((st2, &o[..n]), (*st, &answer[..]), "{cmd}");
    }
    let ask = [0u8; ASK_LEN];
    assert_eq!((s.run(98, &ask, &mut o), s.run(CMD_SELFTEST_FAULT, &ask, &mut o)), ((ST_BAD_CMD, 0), (ST_BAD_CMD, 0)));
}
