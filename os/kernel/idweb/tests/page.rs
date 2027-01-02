// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The sign-in page against the real sign-in server, for many customers, with passkeys in software. The service around it is the kernel's
//! part in small: a store that answers late when it is told to, and drafts that are only in memory.
use hal::iamabi::*;
use heqk_idlog::{decode, Op};
use heqk_idstore::{PageBuilder, Reply, Request, MAX_REPLY};
use heqk_idsrv::Srv;
use heqk_idweb::{crowd, text::*, Cookie, Desk, Fail, Home, Out, Service, Stored, ANSWER, BEGUN, CUSTOMER, DRAFTS, SESSIONS, SIGN_IN, SPARE};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

#[path = "../../iam/tests/software/mod.rs"]
mod software;
use software::{ed, pk, sha, Answer, Pk};

const T0: u64 = 1_800_000_000;
const SITE: &str = "hookprobe.example";

struct Customer {
    srv: Box<Srv>,
    draft: bool,
    note: Vec<u8>,
    db: Vec<Vec<u8>>,
    names: BTreeMap<u64, Vec<u8>>,
    /// The kernel's lines.
    lines: Vec<([u8; 32], u64, u8)>,
    events: Vec<Ev>,
}

#[derive(Default)]
struct World {
    all: HashMap<Home, Customer>,
    answers: HashMap<u64, Vec<u8>>,
    n: u64,
    up: u64,
    /// About every so-manyth question to the service is answered with "not now". 0: none.
    lazy: u64,
    asked: u64,
    /// The store takes nothing.
    down: bool,
    /// How often the server said that this is for admins, and how often the kernel's line had to end a session.
    for_admins: u32,
    misfits: u32,
    /// The next one of these commands finds the server away.
    away: Option<u32>,
    /// How often a name was asked for.
    names: u32,
}

fn run(c: &mut Customer, a: &Ask, cmd: u32, f: &mut dyn FnMut(&mut W)) -> Result<Vec<u8>, Fail> {
    let (mut i, mut o) = (vec![0u8; IN_MAX], vec![0u8; OUT_MAX]);
    let mut w = W::new(&mut i);
    w.ask(a);
    f(&mut w);
    let n = w.len().ok_or(Fail::No(No { why: 0, detail: 0, user: 0 }))?;
    let (st, n) = c.srv.run(cmd, &i[..n], &mut o);
    o.truncate(n);
    assert!(answer_len(cmd & !BY_ITSELF, st, n));
    match st {
        ST_OK => Ok(o),
        ST_NO => Err(Fail::No(No::read(&o).unwrap())),
        ST_BAD_INPUT => Err(Fail::No(No { why: 0, detail: 0, user: 0 })),
        _ => panic!("status {st} to command {cmd}"),
    }
}

fn store(c: &mut Customer, request: &[u8]) -> Vec<u8> {
    let mut buf = vec![0; MAX_REPLY];
    let n = match Request::decode(request).unwrap() {
        Request::Add { number, record, .. } => {
            assert_eq!(number as usize, c.db.len() + 1);
            c.db.push(record.to_vec());
            Reply::Kept.encode(&mut buf)
        }
        Request::SetName { person, name, .. } => {
            c.names.insert(person, name.to_vec());
            Reply::Kept.encode(&mut buf)
        }
        Request::DropName { person, .. } => {
            c.names.remove(&person);
            Reply::Kept.encode(&mut buf)
        }
        Request::Read { from, .. } => {
            let mut p = PageBuilder::new(&mut buf).unwrap();
            let _ = c.db.iter().skip(from as usize - 1).all(|r| p.add(r));
            Some(p.finish())
        }
        Request::Names { from, .. } => {
            let mut p = PageBuilder::new(&mut buf).unwrap();
            let _ = c.names.range(from..).all(|(n, e)| p.add(&[&n.to_be_bytes()[..], e].concat()));
            Some(p.finish())
        }
        other => panic!("{other:?}"),
    };
    buf.truncate(n.unwrap());
    buf
}

impl World {
    fn now(&self) -> Ask {
        Ask { browser: [0; 16], address: [0; 16], up: self.up, clock: T0 + self.up }
    }
    /// What the servers need: the note, the store, the events.
    fn work(&mut self) {
        let (a, down) = (self.now(), self.down);
        for c in self.all.values_mut() {
            loop {
                let o = run(c, &a, CMD_NEED, &mut |_| ()).unwrap();
                let (job, bytes) = (u64::from_le_bytes(o[1..9].try_into().unwrap()), o[9..].to_vec());
                match o[0] {
                    NEED_TELL => while let Some(e) = Ev::read(&run(c, &a, CMD_EVENT, &mut |_| ()).unwrap()) {
                        // the kernel's line goes when a role goes up
                        if e.kind == EV_CHANGED && e.what == WHAT_ROLE {
                            c.lines.retain(|l| l.1 != e.whom || l.2 >= e.role);
                        }
                        c.events.push(e);
                    },
                    NEED_KEEP => {
                        c.note = bytes;
                        run(c, &a, CMD_KEPT, &mut |w| { w.u64(job); }).unwrap();
                    }
                    NEED_SEND if !down => {
                        let r = store(c, &bytes);
                        while run(c, &a, CMD_REPLIED, &mut |w| { w.u64(job).u8(1).var(&r); }).unwrap() == [1] {}
                    }
                    NEED_SEND => {
                        run(c, &a, CMD_REPLIED, &mut |w| { w.u64(job).u8(0).var(&[]); }).unwrap();
                        break;
                    }
                    _ => break,
                }
            }
        }
    }
    /// "Not now", every now and then.
    fn not_now(&mut self) -> bool {
        self.asked += 1;
        // mixed, or it would hit the same place of a request for ever
        self.lazy != 0 && u64::from(sha(&self.asked.to_be_bytes())[0]) % self.lazy == 0
    }
}

impl Service for World {
    fn random(&mut self, out: &mut [u8; 32]) -> bool {
        self.n += 1;
        *out = sha(&self.n.to_be_bytes());
        true
    }
    fn digest(&self, parts: &[&[u8]]) -> [u8; 32] {
        parts.iter().fold(Sha256::new(), |h, p| h.chain_update(p)).finalize().into()
    }
    fn verify(&self, key: &[u8; 32], text: &[u8], signature: &[u8; 64]) -> bool {
        ed25519_compact::PublicKey::new(*key).verify(text, &ed25519_compact::Signature::new(*signature)).is_ok()
    }
    fn ready(&mut self, home: &Home) -> Result<(), Fail> {
        if self.not_now() {
            return Err(Fail::Busy);
        }
        self.all.contains_key(home).then_some(()).ok_or(Fail::Unknown)
    }
    fn ask(&mut self, home: &Home, cmd: u32, a: &Ask, input: &mut dyn FnMut(&mut W), out: &mut [u8]) -> Result<usize, Fail> {
        self.names += (cmd & !BY_ITSELF == CMD_NAME) as u32;
        if self.away.take_if(|c| *c == cmd).is_some() {
            return Err(Fail::Broken);
        }
        let o = run(self.all.get_mut(home).ok_or(Fail::Unknown)?, a, cmd, input);
        self.for_admins += matches!(&o, Err(Fail::No(no)) if no.why == 5) as u32;
        let o = o?;
        out.get_mut(..o.len()).expect("room for the answer").copy_from_slice(&o);
        Ok(o.len())
    }
    fn begin(&mut self, home: &Home, owner: &[u8; 32]) -> Result<(), Fail> {
        let mut c = Customer { srv: Box::new(Srv::new()), draft: true, note: vec![], db: vec![], names: BTreeMap::new(), lines: vec![], events: vec![] };
        run(&mut c, &self.now(), CMD_START, &mut |w| {
            w.raw(home).raw(owner).raw(&sha(SITE.as_bytes())).raw(&[7; 32]).u8(START_FIRST).raw(&[9; 32]).var(software::ORIGIN.as_bytes()).var(&[]);
        })?;
        assert!(self.all.insert(*home, c).is_none());
        self.work();
        Ok(())
    }
    fn keep(&mut self, home: &Home) {
        assert!(std::mem::take(&mut self.all.get_mut(home).unwrap().draft), "once");
    }
    fn forget(&mut self, home: &Home) {
        assert!(self.all.remove(home).unwrap().draft, "only a draft is forgotten");
    }
    fn let_in(&mut self, home: &Home, _: &Ask, token: &[u8; 32], answer: &[u8]) -> Option<(u64, u8)> {
        let p = (u64::from_le_bytes(answer[..8].try_into().unwrap()), answer[8]);
        self.all.get_mut(home)?.lines.push((sha(token), p.0, p.1));
        Some(p)
    }
    fn who(&mut self, home: &Home, a: &Ask, token: &[u8; 32], by_itself: bool) -> Result<(u64, u8), Fail> {
        if self.not_now() {
            return Err(Fail::Busy);
        }
        let c = self.all.get_mut(home).ok_or(Fail::Unknown)?;
        let line = c.lines.iter().find(|l| l.0 == sha(token)).map(|l| (l.1, l.2)).ok_or(Fail::Unknown)?;
        let o = run(c, a, if by_itself { CMD_WHO | BY_ITSELF } else { CMD_WHO }, &mut |w| { w.raw(token); })?;
        let p = (u64::from_le_bytes(o[..8].try_into().unwrap()), o[8]);
        assert_eq!(p.0, line.0);
        // the kernel has let in somebody with less than that
        if p.1 > line.1 {
            self.misfits += 1;
            return Err(Fail::Unknown);
        }
        Ok(p)
    }
    fn sign_out(&mut self, home: &Home, a: &Ask, token: &[u8; 32]) {
        if let Some(c) = self.all.get_mut(home) {
            c.lines.retain(|l| l.0 != sha(token));
            let _ = run(c, a, CMD_SIGN_OUT, &mut |w| { w.raw(token); });
        }
    }
    fn send(&mut self, home: &Home, tag: u64, request: &[u8]) -> bool {
        if tag != 0 && self.not_now() {
            return false;
        }
        let r = store(self.all.get_mut(home).unwrap(), request);
        if tag != 0 {
            self.answers.insert(tag, r);
        }
        true
    }
    fn stored(&mut self, tag: u64, out: &mut [u8]) -> Stored {
        if self.answers.contains_key(&tag) && self.not_now() {
            return Stored::Waits;
        }
        self.answers.remove(&tag).map_or(Stored::Nothing, |r| {
            out[..r.len()].copy_from_slice(&r);
            Stored::Here(r.len())
        })
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// One browser with its two cookies.
#[derive(Clone)]
struct Browser {
    id: [u8; 16],
    address: [u8; 16],
    session: Option<[u8; 32]>,
}
fn browser(n: u8) -> Browser {
    let mut address = [0; 16];
    address[10..].copy_from_slice(&[255, 255, n, n, n, n]);
    Browser { id: [n; 16], address, session: None }
}
type Said = HashMap<String, String>;
type Lines = Vec<(&'static str, Vec<u8>)>;

struct Test {
    w: World,
    d: Box<Desk>,
    /// Every request that was answered with a yes is sent once more, and wants a yes again, if it is one that the page may repeat.
    twice: bool,
    /// The last answer was "not now", and the same again would be a no.
    later: bool,
}

impl Test {
    fn new() -> Self {
        Test { w: World { up: 10, ..World::default() }, d: Box::new(Desk::new()), twice: false, later: false }
    }
    /// Once, as it is.
    fn once(&mut self, b: &mut Browser, path: &str, fields: &Lines) -> Result<Said, u16> {
        let mut body: Vec<u8> = fields.iter().flat_map(|(k, v)| format!("{k}={}\n", hex(v)).into_bytes()).collect();
        let f = Fields::read(&mut body).expect("lines");
        let a = Ask { browser: b.id, address: b.address, ..self.w.now() };
        let mut out = vec![0; 32 * 1024];
        let mut t = Text::new(&mut out);
        let r = self.d.answer(&mut self.w, &heqk_idweb::Request { ask: &a, site: SITE, path, fields: &f, session: b.session.as_ref() }, &mut t);
        let n = t.len().unwrap();
        assert!(r.is_ok() || n == 0, "a no says nothing else");
        self.later = r == Err(Out::Later);
        match r {
            Ok(Cookie::New(token)) => b.session = Some(token),
            Ok(Cookie::Ends) => b.session = None,
            Ok(Cookie::Stays) => {}
            Err(no) => return Err(no.status()),
        }
        Ok(String::from_utf8(out[..n].to_vec()).unwrap().split_whitespace().map(|l| l.split_once('=').unwrap()).map(|(k, v)| (k.into(), v.into())).collect())
    }
    /// As the kernel does it: the same again while it is "not now", and not when it is [`Out::Later`].
    fn post(&mut self, b: &mut Browser, path: &str, fields: Lines) -> Result<Said, u16> {
        for _ in 0..60 {
            let r = self.once(b, path, &fields);
            self.w.work();
            if r == Err(503) && !self.later {
                continue;
            }
            if self.twice && r.is_ok() && matches!(path, "/approve" | "/me" | "/keys" | "/name" | "/withdraw" | "/sign-out") {
                let again = self.post_plain(b, path, &fields);
                assert!(again.is_ok(), "{path} once more: {again:?}");
            }
            return r;
        }
        Err(503)
    }
    fn post_plain(&mut self, b: &mut Browser, path: &str, fields: &Lines) -> Result<Said, u16> {
        (0..60).map(|_| (self.once(b, path, fields), self.w.work()).0).find(|r| *r != Err(503)).unwrap_or(Err(503))
    }
    fn ok(&mut self, b: &mut Browser, path: &str, fields: Lines) -> Said {
        self.post(b, path, fields).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    /// (the customer, a browser that is in)
    fn open(&mut self, n: u8, owner: u8, key: &Pk, name: &str) -> (Home, Browser) {
        let mut b = browser(n);
        let home = self.begin(&mut b, owner).unwrap();
        self.by_owner(&mut b, owner, vec![("op", b"invite".to_vec()), ("key", ed(owner ^ 0x40).pk.to_vec())]).unwrap();
        self.enrol(&mut b, 1, None, owner ^ 0x40, key).unwrap();
        (home, self.enter(b, name))
    }
    fn begin(&mut self, b: &mut Browser, owner: u8) -> Result<Home, u16> {
        let said = self.post(b, "/ask-open", vec![])?;
        assert_eq!((said["random"].len(), &said["site"][..]), (32, SITE));
        let said = self.post(b, "/open", vec![("owner", ed(owner).pk.to_vec())])?;
        Ok(unhex(&said["customer"]).try_into().unwrap())
    }
    fn by_owner(&mut self, b: &mut Browser, owner: u8, ask: Lines) -> Result<Said, u16> {
        let raw = unhex(&self.post(b, "/ask-owner", ask)?["raw"]);
        self.post(b, "/approve", vec![("owner", ed(owner).sk.sign(&raw, None).to_vec())])
    }
    /// Somebody who was invited brings their first passkey. `home`: from the link; the first person of an account has none.
    fn enrol(&mut self, b: &mut Browser, user: u64, home: Option<Home>, invitation: u8, key: &Pk) -> Result<(), u16> {
        let mut ask = vec![("user", user.to_be_bytes().to_vec())];
        ask.extend(home.map(|h| ("customer", h.to_vec())));
        let said = self.post(b, "/ask-new-key", ask)?;
        let (client, made) = key.create(&unhex(&said["challenge"]));
        let raw = unhex(&self.post(b, "/new-key", vec![("client", client), ("attestation", made), ("what", b"phone".to_vec())])?["raw"]);
        let a = key.get(&sha(&raw));
        TOUCH.with(|t| *t.borrow_mut() = a.sig.clone());
        let mut proof = touch(&a);
        proof.push(("invitation", ed(invitation).sk.sign(&raw, None).to_vec()));
        self.post(b, "/approve", proof).map(|_| ())
    }
    fn enter(&mut self, mut b: Browser, name: &str) -> Browser {
        let sig = TOUCH.with(|t| t.borrow().clone());
        let said = self.ok(&mut b, "/enter", vec![("sig", sig), ("called", name.into())]);
        assert!(b.session.is_some() && said.contains_key("role"));
        b
    }
    fn sign_in(&mut self, b: &mut Browser, home: Home, key: &Pk) -> Result<Said, u16> {
        let r = unhex(&self.post(b, "/ask-sign-in", vec![])?["random"]);
        let mut f = touch(&key.get(&sha(&[SIGN_IN, &r].concat())));
        f.push(("who", [&home[..], &[0; 8]].concat()));
        self.post(b, "/sign-in", f)
    }
    fn change(&mut self, b: &mut Browser, key: &Pk, ask: Lines) -> Result<Said, u16> {
        let raw = unhex(&self.post(b, "/ask-change", ask)?["raw"]);
        self.post(b, "/approve", touch(&key.get(&sha(&raw))))
    }
    /// A new person with this role, in and with a name.
    fn join(&mut self, admin: &mut Browser, by: &Pk, home: Home, role: u8, n: u8, name: &str) -> (Browser, Pk) {
        let user = self.ok(admin, "/me", vec![]);
        assert_eq!(user["role"], "4");
        self.change(admin, by, vec![("op", b"invite".to_vec()), ("role", vec![role]), ("key", ed(n).pk.to_vec())]).unwrap();
        let person = self.w.all[&home].events.iter().rev().find(|e| e.what == WHAT_INVITED && e.kind == EV_CHANGED).unwrap().whom;
        let mut b = browser(n);
        self.enrol(&mut b, person, Some(home), n, &pk(n)).unwrap();
        (self.enter(b, name), pk(n))
    }
    fn people(&mut self, b: &mut Browser) -> Vec<(u64, u8, String)> {
        let said = self.ok(b, "/keys", vec![]);
        let each = |p: &str| {
            let p: Vec<&str> = p.split('.').collect();
            (p[0].parse().unwrap(), p[1].parse().unwrap(), String::from_utf8(unhex(p[4])).unwrap())
        };
        said["people"].split(',').filter(|p| !p.is_empty()).map(each).collect()
    }
}
thread_local!(static TOUCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(vec![]) });

fn touch(a: &Answer) -> Lines {
    vec![("id", a.id.clone()), ("client", a.client.clone()), ("auth", a.auth.clone()), ("sig", a.sig.clone())]
}
fn user(n: u64) -> (&'static str, Vec<u8>) {
    ("user", n.to_be_bytes().to_vec())
}
fn op(name: &str) -> (&'static str, Vec<u8>) {
    ("op", name.as_bytes().to_vec())
}
fn key(n: u8) -> (&'static str, Vec<u8>) {
    ("key", ed(n).pk.to_vec())
}

/// A whole life of an account: opened, people invited, a role, a second passkey, a removal, the spare key.
fn a_life(t: &mut Test) {
    let ana_k = pk(11);
    let (home, mut ana) = t.open(1, 1, &ana_k, "Ana");
    assert!(!t.w.all[&home].draft);
    let me = t.ok(&mut ana, "/me", vec![]);
    assert_eq!((&me["user"][..], &me["role"][..], unhex(&me["customer"]), &me["back"][..]), ("1", "4", home.to_vec(), "1"));
    let (mut bob, bob_k) = t.join(&mut ana, &ana_k, home, 1, 21, "Bob");
    t.w.up += 5;
    assert_eq!(t.people(&mut ana), [(1, 4, "Ana".into()), (3, 1, "Bob".into())]);
    // one of their own keys more, and it goes again
    let said = t.ok(&mut ana, "/ask-new-key", vec![]);
    assert_eq!((&said["keys"][..], &said["user"][..]), (&hex(&ana_k.id)[..], "1"));
    let (client, made) = pk(12).create(&unhex(&said["challenge"]));
    let raw = unhex(&t.ok(&mut ana, "/new-key", vec![("client", client), ("attestation", made), ("what", vec![])])["raw"]);
    // approved with the key from before
    t.ok(&mut ana, "/approve", touch(&ana_k.get(&sha(&raw))));
    assert_eq!(t.ok(&mut ana, "/keys", vec![])["keys"].split(',').count(), 2);
    t.w.up += 5;
    t.change(&mut ana, &ana_k, vec![op("remove-key"), ("id", vec![12; 20])]).unwrap();
    assert_eq!(t.ok(&mut ana, "/keys", vec![])["keys"].split(',').count(), 1);
    // a role goes up: that session ends, and the new one has it
    t.w.up += 5;
    t.change(&mut ana, &ana_k, vec![op("role"), user(3), ("role", vec![3])]).unwrap();
    assert_eq!(t.post(&mut bob, "/me", vec![]), Err(403));
    assert_eq!(t.sign_in(&mut bob, home, &bob_k).unwrap()["role"], "3");
    t.ok(&mut bob, "/name", vec![("name", "Bob \u{160}".into())]);
    assert_eq!(t.people(&mut ana)[1].2, "Bob \u{160}");
    t.ok(&mut bob, "/sign-out", vec![]);
    assert_eq!(t.post(&mut bob, "/me", vec![]), Err(403));
    assert!(t.sign_in(&mut bob, home, &bob_k).is_ok());
    // removed: out at once, and the name goes too
    t.w.up += 5;
    t.change(&mut ana, &ana_k, vec![op("remove-user"), user(3)]).unwrap();
    assert_eq!(t.post(&mut bob, "/me", vec![]), Err(403));
    assert_eq!(t.sign_in(&mut bob, home, &bob_k), Err(403));
    assert_eq!(t.people(&mut ana), [(1, 4, "Ana".into())]);
    t.ok(&mut ana, "/me", vec![]);
    assert_eq!(t.w.all[&home].names.len(), 1);
    // the phone is gone: back in with the spare key, and the old passkey counts no more
    t.w.up += 5;
    let mut new = browser(31);
    let said = spare(t, &mut new, home, 1).unwrap();
    assert_eq!(said["user"], "1");
    t.by_owner(&mut new, 1, vec![op("recover"), user(1), key(41)]).unwrap();
    t.enrol(&mut new, 1, None, 41, &pk(13)).unwrap();
    let mut new = t.enter(new, "Ana");
    assert_eq!(t.ok(&mut new, "/me", vec![])["role"], "4");
    assert_eq!(t.post(&mut ana, "/me", vec![]), Err(403));
    assert_eq!(t.sign_in(&mut ana, home, &ana_k), Err(403));
}

fn spare(t: &mut Test, b: &mut Browser, home: Home, owner: u8) -> Result<Said, u16> {
    let r = unhex(&t.post(b, "/ask-spare", vec![("customer", home.to_vec())])?["challenge"]);
    t.post(b, "/spare", vec![("owner", ed(owner).sk.sign([SPARE, &home, &r].concat(), None).to_vec())])
}

#[test]
fn the_life_of_an_account() {
    a_life(&mut Test::new());
}

/// "Not now" at every place, one after the other and all the time, and every request that the page may repeat comes twice.
#[test]
fn not_now_and_once_more_change_nothing() {
    for lazy in [2, 3, 4, 5, 7, 11, 13] {
        for twice in [false, true] {
            let mut t = Test::new();
            (t.w.lazy, t.twice) = (lazy, twice);
            a_life(&mut t);
        }
    }
}

#[test]
fn nothing_of_a_draft_lasts_and_there_are_few() {
    let mut t = Test::new();
    let mut b = browser(1);
    let home = t.begin(&mut b, 1).unwrap();
    assert!(t.w.all[&home].draft);
    // the same browser once more: the first one is forgotten
    let second = t.begin(&mut b, 2).unwrap();
    assert!(!t.w.all.contains_key(&home) && t.w.all.len() == 1);
    // the invitation is made, and no passkey comes
    t.by_owner(&mut b, 2, vec![op("invite"), key(66)]).unwrap();
    assert!(t.w.all[&second].draft);
    for n in 2..=DRAFTS as u8 {
        t.w.up += 1;
        t.begin(&mut browser(n), n + 10).unwrap();
    }
    // no room: nobody who has just begun is put out
    assert_eq!(t.begin(&mut browser(50), 50), Err(503));
    assert_eq!(t.w.all.len(), DRAFTS);
    t.w.up += 121;
    t.begin(&mut browser(50), 50).unwrap();
    assert!(!t.w.all.contains_key(&second) && t.w.all.len() == DRAFTS, "the oldest one goes");
    t.w.up += 3601;
    t.ok(&mut browser(51), "/ask-open", vec![]);
    assert!(t.w.all.is_empty());
}

/// Visitors from one address take all places. Everybody else gets one all the same, and keeps it.
#[test]
fn a_crowd_does_not_keep_others_from_opening_an_account() {
    let many = |n: u8| Browser { id: [n; 16], ..browser(7) };
    for v6 in [false, true] {
        let at = |mut b: Browser, net: u8| {
            if v6 {
                b.address = [0x20, 1, 0xd, 0xb8, 0, net, b.id[0], 1, 0, 0, 0, 0, 0, 0, 0, b.id[0]];
            }
            b
        };
        let mut t = Test::new();
        for n in 1..=DRAFTS as u8 {
            t.w.up += 1;
            t.begin(&mut at(many(n), 7), n).unwrap();
        }
        // one more from there waits, and somebody from elsewhere does not
        assert_eq!(t.begin(&mut at(many(90), 7), 90), Err(503));
        let home = t.begin(&mut at(browser(60), 60), 60).unwrap();
        assert_eq!(t.w.all.len(), DRAFTS);
        // they come again and again, and take places only from each other
        for n in 100..140 {
            t.w.up += 30;
            let _ = t.begin(&mut at(many(n), 7), n);
            assert!(t.w.all.contains_key(&home), "{n}");
            assert_eq!(t.w.all.len(), DRAFTS);
        }
        // and others get in as well, as long as the crowd has more than one
        for n in [61, 62] {
            t.begin(&mut at(browser(n), n), n).unwrap();
        }
        assert!(t.w.all.contains_key(&home));
    }
}

/// The list of people costs one look at each name, and one more for each person.
#[test]
fn names_are_looked_through_once() {
    let mut t = Test::new();
    let (home, mut ana) = t.open(1, 1, &pk(11), "Ana");
    for n in 2..=6 {
        t.join(&mut ana, &pk(11), home, 1, n, "Somebody");
    }
    t.w.names = 0;
    assert_eq!(t.people(&mut ana).iter().filter(|p| !p.2.is_empty()).count(), 6);
    assert_eq!(t.w.names, 6 + 1 + 6);
}

/// A page that looks at the list by itself, every five minutes: the names are there each time, and it does not keep the admin in.
#[test]
fn a_list_that_is_left_open_keeps_nobody_in() {
    for alone in [true, false] {
        let mut t = Test::new();
        let (home, mut ana) = t.open(1, 1, &pk(11), "Ana");
        t.join(&mut ana, &pk(11), home, 1, 2, "Bob");
        let ask = || if alone { vec![("alone", vec![1])] } else { vec![] };
        let mut ended = None;
        for n in 1..=6 {
            t.w.up += 290;
            match t.post(&mut ana, "/keys", ask()) {
                Ok(said) => assert!(said["people"].contains(&hex(b"Ana")) && said["people"].contains(&hex(b"Bob"))),
                Err(no) => {
                    ended = Some((n, no));
                    break;
                }
            }
        }
        assert_eq!(ended, alone.then_some((4, 403)), "after 15 minutes without a person, and only then");
    }
}

/// Somebody else's change is on its way to the database: "not now", said once, because what was signed stands on a list that is no longer the newest.
#[test]
fn a_change_behind_another_one_is_not_now_and_not_asked_again() {
    let mut t = Test::new();
    let (home, mut ana) = t.open(1, 1, &pk(11), "Ana");
    spare(&mut t, &mut ana, home, 1).unwrap();
    t.by_owner(&mut ana, 1, vec![op("invite"), key(42)]).unwrap();
    let person = t.w.all[&home].events.iter().rev().find(|e| e.what == WHAT_INVITED && e.kind == EV_CHANGED).unwrap().whom;
    let mut eve = browser(2);
    t.enrol(&mut eve, person, Some(home), 42, &pk(12)).unwrap();
    let mut eve = t.enter(eve, "Eve");
    t.w.up += 5;
    let ask = |t: &mut Test, b: &mut Browser, n: u8| unhex(&t.ok(b, "/ask-change", vec![op("invite"), ("role", vec![1]), key(n)])["raw"]);
    let (one, two) = (ask(&mut t, &mut ana, 50), ask(&mut t, &mut eve, 51));
    // Ana's is taken and not written yet
    assert!(matches!(t.once(&mut ana, "/approve", &touch(&pk(11).get(&sha(&one)))), Ok(_) | Err(503)));
    let f = touch(&pk(12).get(&sha(&two)));
    assert_eq!((t.once(&mut eve, "/approve", &f), t.later), (Err(503), false), "it is being written: once more in a moment");
    assert_eq!((t.post(&mut eve, "/approve", f), t.later), (Err(503), true), "it is written, and never again with this one");
    // and from the beginning it goes
    t.w.up += 5;
    let (one, two) = (ask(&mut t, &mut ana, 52), ask(&mut t, &mut eve, 51));
    t.ok(&mut eve, "/approve", touch(&pk(12).get(&sha(&two))));
    // the other way round, with the first one long written: the same
    t.w.up += 5;
    assert_eq!((t.post(&mut ana, "/approve", touch(&pk(11).get(&sha(&one)))), t.later), (Err(503), true));
}

/// "Not now" is no try: the same request once more gets in.
#[test]
fn a_server_that_is_away_costs_no_question() {
    let mut t = Test::new();
    let (home, _) = t.open(1, 1, &pk(11), "Ana");
    for cmd in [CMD_ASK_SIGN_IN, CMD_SIGN_IN] {
        let mut b = browser(3);
        let r = unhex(&t.ok(&mut b, "/ask-sign-in", vec![])["random"]);
        let mut f = touch(&pk(11).get(&sha(&[SIGN_IN, &r].concat())));
        f.push(("who", home.to_vec()));
        t.w.away = Some(cmd);
        assert_eq!(t.once(&mut b, "/sign-in", &f), Err(503));
        assert!(t.once(&mut b, "/sign-in", &f).is_ok());
        assert_eq!(t.once(&mut browser(3), "/sign-in", &f), Err(403), "once");
    }
}

#[test]
fn a_few_accounts_a_day_from_one_network() {
    let mut t = Test::new();
    for n in 1..=5 {
        t.open(1, n, &pk(n), "");
        t.w.up += 1;
    }
    assert_eq!(t.begin(&mut browser(1), 6), Err(429));
    t.open(2, 6, &pk(6), "");
    t.w.up += crowd::DAY;
    t.open(1, 7, &pk(7), "");
    assert_eq!(t.w.all.len(), 7);
}

/// Two customers: neither a session nor a question nor a key of one says anything to the other.
#[test]
fn one_customer_is_nothing_to_the_other() {
    let mut t = Test::new();
    let (one, mut ana) = t.open(1, 1, &pk(11), "Ana");
    let (two, mut eve) = t.open(2, 2, &pk(12), "Eve");
    assert_ne!(one, two);
    // her passkey at the other customer, and one that nobody has
    let mut b = browser(3);
    for (home, k) in [(one, pk(12)), (two, pk(11)), (one, pk(13)), ([9; 16], pk(11)), ([0; 16], pk(11))] {
        assert_eq!(t.sign_in(&mut b, home, &k), Err(403));
        assert_eq!(b.session, None);
    }
    // the same words for a customer that there is and one that there is not
    for home in [one, [9; 16]] {
        t.ok(&mut b, "/ask-spare", vec![("customer", home.to_vec())]);
        assert_eq!(t.post(&mut b, "/spare", vec![("owner", vec![1; 64])]), Err(403));
        assert_eq!(t.post(&mut b, "/ask-owner", vec![op("recover"), user(1), key(5)]), Err(403));
    }
    assert_eq!(spare(&mut t, &mut b, one, 2), Err(403));
    // Eve has shown her own owner key and is signed in at her own, and asks for a key of somebody at the other
    spare(&mut t, &mut eve, two, 2).unwrap();
    assert_eq!(t.post(&mut eve, "/ask-new-key", vec![user(1), ("customer", one.to_vec())]), Err(403));
    assert_eq!(t.people(&mut eve), [(1, 4, "Eve".into())]);
    // a question at her own customer, approved by the passkey of the other
    let raw = unhex(&t.ok(&mut eve, "/ask-change", vec![op("review")])["raw"]);
    assert_eq!(t.post(&mut eve, "/approve", touch(&pk(11).get(&sha(&raw)))), Err(403));
    // her cookie with the other browser's number, and the other way round
    let mut mix = Browser { session: eve.session, ..ana.clone() };
    let _ = t.post(&mut mix, "/me", vec![]).map(|me| assert_eq!(unhex(&me["customer"]), two));
    assert_eq!(unhex(&t.ok(&mut ana, "/me", vec![])["customer"]), one);
    assert_eq!(t.people(&mut ana), [(1, 4, "Ana".into())]);
}

#[test]
fn what_the_owner_key_alone_cannot_do() {
    let mut t = Test::new();
    let (home, mut ana) = t.open(1, 1, &pk(11), "Ana");
    let (_, _) = t.join(&mut ana, &pk(11), home, 2, 21, "Bob");
    t.w.up += 5;
    // whoever has a copy of the key, and is not signed in
    let mut thief = browser(5);
    assert_eq!(t.post(&mut thief, "/ask-owner", vec![op("new-owner"), key(6)]), Err(403), "it has to be shown first");
    spare(&mut t, &mut thief, home, 1).unwrap();
    for ask in [vec![op("invite"), key(6)], vec![op("recover"), user(3), key(6)], vec![op("role"), user(3)], vec![op("hardware")]] {
        assert_eq!(t.post(&mut thief, "/ask-owner", ask), Err(403));
    }
    // a new owner key takes an admin's touch as well, and then the old one is nothing
    let raw = unhex(&t.ok(&mut thief, "/ask-owner", vec![op("new-owner"), key(6)])["raw"]);
    let sigs = |by: u8| vec![("owner", ed(1).sk.sign(&raw, None).to_vec()), ("new", ed(by).sk.sign(&raw, None).to_vec())];
    assert_eq!(t.post(&mut thief, "/approve", sigs(6)), Err(403));
    spare(&mut t, &mut ana, home, 1).unwrap();
    let raw = unhex(&t.ok(&mut ana, "/ask-owner", vec![op("new-owner"), key(7)])["raw"]);
    let mut proof = touch(&pk(11).get(&sha(&raw)));
    proof.extend([("owner", ed(1).sk.sign(&raw, None).to_vec()), ("new", ed(7).sk.sign(&raw, None).to_vec())]);
    t.ok(&mut ana, "/approve", proof);
    assert_eq!(t.post(&mut thief, "/ask-owner", vec![op("recover"), user(1), key(6)]), Err(403), "not the owner key any more");
    assert_eq!(spare(&mut t, &mut thief, home, 1), Err(403));
    spare(&mut t, &mut thief, home, 7).unwrap();
    // whoever has just replaced it is told so, and may remove the one whom it lets in, if that is somebody else
    let me = t.ok(&mut ana, "/me", vec![]);
    assert_eq!((&me["renewed"][..], &me["back"][..]), ("1", "1"));
    t.w.up += 5;
    assert_eq!(t.post(&mut ana, "/ask-change", vec![op("remove-user"), user(1)]), Err(403), "not oneself");
    assert_eq!(t.post(&mut ana, "/ask-change", vec![op("role"), user(1), ("role", vec![1])]), Err(403));
    for role in [0u8, 4, 9] {
        assert_eq!(t.post(&mut ana, "/ask-change", vec![op("role"), user(3), ("role", vec![role])]), Err(403), "no admin in this way");
    }
}

/// So many browsers that ask with a copy of the owner key do not keep out whoever is signed in.
#[test]
fn many_askers_with_the_owner_key() {
    let mut t = Test::new();
    let (home, mut ana) = t.open(1, 1, &pk(11), "Ana");
    spare(&mut t, &mut ana, home, 1).unwrap();
    let raw = unhex(&t.ok(&mut ana, "/ask-owner", vec![op("new-owner"), key(7)])["raw"]);
    for n in 50..90 {
        let mut b = browser(n);
        spare(&mut t, &mut b, home, 1).unwrap();
        t.ok(&mut b, "/ask-owner", vec![op("new-owner"), key(n)]);
    }
    assert!(t.sign_in(&mut browser(3), home, &pk(11)).is_ok(), "there is still room for a sign-in");
    let mut proof = touch(&pk(11).get(&sha(&raw)));
    proof.extend([("owner", ed(1).sk.sign(&raw, None).to_vec()), ("new", ed(7).sk.sign(&raw, None).to_vec())]);
    t.ok(&mut ana, "/approve", proof);
    // and with the new key all of them are out, so changes go on
    t.w.up += 5;
    t.change(&mut ana, &pk(11), vec![op("review")]).unwrap();
}

/// The owner key is lost: an admin asks for another one, a second one agrees to exactly that, everybody is told.
#[test]
fn another_owner_key_with_a_second_admin() {
    let mut t = Test::new();
    let (home, mut ana) = t.open(1, 1, &pk(11), "Ana");
    spare(&mut t, &mut ana, home, 1).unwrap();
    t.by_owner(&mut ana, 1, vec![op("invite"), key(42)]).unwrap();
    let mut eve = browser(2);
    t.enrol(&mut eve, 3, Some(home), 42, &pk(12)).unwrap();
    let mut eve = t.enter(eve, "Eve");
    t.w.up += 5;
    // one admin alone cannot make a third one: no page shows that to a second admin, so it does not stay
    assert_eq!(t.change(&mut ana, &pk(11), vec![op("recover"), user(3), key(43)]), Err(409));
    assert!(t.post(&mut ana, "/take-back", vec![]).is_err(), "nothing of it waits");
    t.w.up += 5;
    t.change(&mut eve, &pk(12), vec![op("review")]).unwrap();
    assert!(!t.ok(&mut eve, "/me", vec![]).contains_key("waits"));
    t.w.up += 5;
    let said = t.change(&mut ana, &pk(11), vec![op("ask-owner-key"), key(9)]).unwrap();
    assert_eq!(said["waits"], "1");
    let raw = unhex(&t.ok(&mut eve, "/me", vec![("alone", vec![1])])["waits"]);
    assert_eq!(decode(&raw).unwrap().op, Op::AskOwner { key: *ed(9).pk });
    // not by the one who asked, and not another one than the one that was shown
    assert!(t.post(&mut ana, "/ask-second", vec![("digest", sha(&raw).to_vec())]).is_err());
    assert!(t.post(&mut eve, "/ask-second", vec![("digest", vec![1; 32])]).is_err());
    t.ok(&mut eve, "/ask-second", vec![("digest", sha(&raw).to_vec())]);
    t.ok(&mut eve, "/approve", touch(&pk(12).get(&sha(&raw))));
    t.w.up += 60;
    for b in [&mut ana, &mut eve] {
        let asked = t.ok(b, "/me", vec![])["asked"].clone();
        let p: Vec<&str> = asked.split('.').collect();
        assert_eq!((p[0], unhex(p[2]), unhex(p[3])), ("1", 60u64.to_be_bytes().to_vec(), ed(9).pk.to_vec()));
    }
    t.change(&mut eve, &pk(12), vec![op("keep-owner-key")]).unwrap();
    assert!(!t.ok(&mut ana, "/me", vec![]).contains_key("asked"));
    // taken back before anybody agrees
    t.w.up += 5;
    t.change(&mut eve, &pk(12), vec![op("ask-owner-key"), key(8)]).unwrap();
    assert!(t.ok(&mut ana, "/me", vec![]).contains_key("waits"));
    assert!(t.post(&mut ana, "/take-back", vec![]).is_err());
    t.ok(&mut eve, "/take-back", vec![]);
    assert!(!t.ok(&mut ana, "/me", vec![]).contains_key("waits"));
}

/// Whom the owner key lets in is removed only by the admin who has just replaced that key.
#[test]
fn whom_the_owner_key_lets_in() {
    let mut t = Test::new();
    let (home, mut ana) = t.open(1, 1, &pk(11), "Ana");
    spare(&mut t, &mut ana, home, 1).unwrap();
    t.by_owner(&mut ana, 1, vec![op("invite"), key(42)]).unwrap();
    let mut late = browser(7);
    let mut eve = browser(2);
    t.enrol(&mut eve, 3, Some(home), 42, &pk(12)).unwrap();
    let mut eve = t.enter(eve, "Eve");
    t.w.up += 5;
    for ask in [vec![op("role"), user(1), ("role", vec![1])], vec![op("remove-user"), user(1)]] {
        assert_eq!(t.post(&mut eve, "/ask-change", ask), Err(403));
    }
    assert_eq!(t.post(&mut eve, "/ask-owner", vec![op("role"), user(1)]), Err(403), "she has not shown the key");
    spare(&mut t, &mut eve, home, 1).unwrap();
    assert_eq!(t.post(&mut eve, "/ask-owner", vec![op("role"), user(1)]), Err(403));
    let raw = unhex(&t.ok(&mut eve, "/ask-owner", vec![op("new-owner"), key(7)])["raw"]);
    let mut proof = touch(&pk(12).get(&sha(&raw)));
    proof.extend([("owner", ed(1).sk.sign(&raw, None).to_vec()), ("new", ed(7).sk.sign(&raw, None).to_vec())]);
    t.ok(&mut eve, "/approve", proof);
    t.w.up += 5;
    assert_eq!(t.ok(&mut eve, "/me", vec![])["renewed"], "1");
    assert!(!t.ok(&mut ana, "/me", vec![]).contains_key("renewed"), "only for her");
    t.ok(&mut eve, "/ask-change", vec![op("remove-user"), user(1)]);
    t.ok(&mut eve, "/withdraw", vec![]);
    // a link for an admin is good for a day
    spare(&mut t, &mut eve, home, 7).unwrap();
    t.by_owner(&mut eve, 7, vec![op("invite"), key(43)]).unwrap();
    let person = t.w.all[&home].events.iter().rev().find(|e| e.what == WHAT_INVITED && e.kind == EV_CHANGED).unwrap().whom;
    t.w.up += 25 * 3600;
    assert_eq!(t.enrol(&mut late, person, Some(home), 43, &pk(13)), Err(403));
}

/// An admin who was late with the list is a viewer until they have confirmed it, and comes in anew as an admin.
#[test]
fn late_with_the_list() {
    let mut t = Test::new();
    let (home, mut ana) = t.open(1, 1, &pk(11), "Ana");
    t.w.up += 91 * crowd::DAY;
    assert_eq!(t.post(&mut ana, "/me", vec![]), Err(403));
    let said = t.sign_in(&mut ana, home, &pk(11)).unwrap();
    assert_eq!((&said["role"][..], unhex(&said["confirmed"])), ("1", (91 * crowd::DAY).to_be_bytes().to_vec()));
    t.change(&mut ana, &pk(11), vec![op("review")]).unwrap();
    assert_eq!(t.post(&mut ana, "/me", vec![]), Err(403), "this session was that of a viewer");
    assert_eq!(t.sign_in(&mut ana, home, &pk(11)).unwrap()["role"], "4");
    assert_eq!(t.w.misfits, 0, "the page ended it, before the kernel saw two answers that do not fit");
    // in time: the session goes on
    t.w.up += 5;
    t.change(&mut ana, &pk(11), vec![op("review")]).unwrap();
    assert_eq!(t.ok(&mut ana, "/me", vec![])["role"], "4");
}

/// A new session ends the one that this browser had, and a viewer's page is no attempt to see what is for admins.
#[test]
fn one_session_for_a_browser() {
    let mut t = Test::new();
    let (home, mut ana) = t.open(1, 1, &pk(11), "Ana");
    let (mut bob, bob_k) = t.join(&mut ana, &pk(11), home, 1, 21, "Bob");
    for path in ["/me", "/keys"] {
        t.ok(&mut bob, path, vec![]);
    }
    assert_eq!(t.w.for_admins, 0);
    let (a, token) = (Ask { browser: bob.id, address: bob.address, ..t.w.now() }, bob.session.unwrap());
    assert!(t.w.ask(&home, CMD_PEOPLE, &a, &mut |w| { w.raw(&token); }, &mut [0; OUT_MAX]).is_err());
    assert_eq!(t.w.for_admins, 1, "this one was an attempt");
    let mut old = bob.clone();
    t.sign_in(&mut bob, home, &bob_k).unwrap();
    assert_ne!(old.session, bob.session);
    assert_eq!(t.post(&mut old, "/me", vec![]), Err(403));
    t.ok(&mut bob, "/me", vec![]);
}

/// No room for one more session: the customer with the most of them gives one up, and not the other one.
#[test]
fn a_customer_with_many_sessions() {
    let mut t = Test::new();
    let (_, mut ana) = t.open(1, 1, &pk(11), "Ana");
    let (two, mut eve) = t.open(2, 2, &pk(12), "Eve");
    for n in 0..SESSIONS as u32 + 20 {
        let mut b = browser(7);
        b.id[..4].copy_from_slice(&n.to_be_bytes());
        b.address[12..].copy_from_slice(&[10, (n >> 4) as u8, 1, n as u8]);
        t.w.up += 2;
        t.sign_in(&mut b, two, &pk(12)).unwrap();
        eve = b;
    }
    t.ok(&mut ana, "/me", vec![]);
    t.ok(&mut eve, "/me", vec![]);
}

/// The store is away: what was approved is never called done and never called refused, and it is done when the store is back.
#[test]
fn the_store_is_away() {
    let mut t = Test::new();
    let (home, mut ana) = t.open(1, 1, &pk(11), "Ana");
    let raw = unhex(&t.ok(&mut ana, "/ask-change", vec![op("invite"), ("role", vec![1]), key(21)])["raw"]);
    t.w.down = true;
    let proof = touch(&pk(11).get(&sha(&raw)));
    assert_eq!(t.post(&mut ana, "/approve", proof.clone()), Err(503));
    assert_eq!(t.ok(&mut ana, "/me", vec![])["role"], "4");
    assert!(t.post(&mut ana, "/ask-change", vec![op("review")]).is_err());
    t.w.down = false;
    t.w.up += 5;
    t.w.work();
    t.ok(&mut ana, "/approve", proof);
    assert_eq!(t.w.all[&home].db.len(), 3);
}

/// A crowd from one network takes places from itself. Whoever is in the middle of something goes on.
#[test]
fn a_crowd_puts_out_only_itself() {
    let mut t = Test::new();
    let mut b = browser(200);
    let r = unhex(&t.ok(&mut b, "/ask-open", vec![])["random"]);
    for n in 0..3000u32 {
        let mut c = browser(7);
        c.id[..4].copy_from_slice(&n.to_be_bytes());
        c.address[12..].copy_from_slice(&[10, 7, (n >> 8) as u8, n as u8]);
        t.once(&mut c, "/ask-open", &vec![]).unwrap();
    }
    let home = t.ok(&mut b, "/open", vec![("owner", ed(1).pk.to_vec())])["customer"].clone();
    assert_eq!(unhex(&home), sha(&[CUSTOMER, &ed(1).pk[..], &r].concat())[..16], "its own question is still there");
}

#[test]
fn questions_have_an_end_and_count_once() {
    let mut t = Test::new();
    let (home, _) = t.open(1, 1, &pk(11), "Ana");
    let mut b = browser(3);
    let r = unhex(&t.ok(&mut b, "/ask-sign-in", vec![])["random"]);
    let mut f = touch(&pk(11).get(&sha(&[SIGN_IN, &r].concat())));
    f.push(("who", home.to_vec()));
    t.w.up += ANSWER;
    assert_eq!(t.post(&mut b, "/sign-in", f.clone()), Err(403));
    let r = unhex(&t.ok(&mut b, "/ask-sign-in", vec![])["random"]);
    let mut f = touch(&pk(11).get(&sha(&[SIGN_IN, &r].concat())));
    f.push(("who", home.to_vec()));
    // the answer to a question for something else
    t.ok(&mut b, "/ask-open", vec![]);
    assert_eq!(t.post(&mut b, "/sign-in", f.clone()), Err(403));
    // one try for each question, also when it was the wrong passkey
    let r = unhex(&t.ok(&mut b, "/ask-sign-in", vec![])["random"]);
    for n in [12, 11] {
        let mut f = touch(&pk(n).get(&sha(&[SIGN_IN, &r].concat())));
        f.push(("who", home.to_vec()));
        assert_eq!(t.post(&mut b, "/sign-in", f), Err(403), "{n}");
    }
    // used once
    let r = unhex(&t.ok(&mut b, "/ask-sign-in", vec![])["random"]);
    let mut f = touch(&pk(11).get(&sha(&[SIGN_IN, &r].concat())));
    f.push(("who", home.to_vec()));
    assert!(t.post(&mut b, "/sign-in", f.clone()).is_ok());
    assert_eq!(t.post(&mut browser(3), "/sign-in", f), Err(403));
    // what was begun with the owner key ends too
    spare(&mut t, &mut b, home, 1).unwrap();
    t.w.up += BEGUN / 2;
    t.ok(&mut b, "/ask-sign-in", vec![]); // it is still busy with something
    t.w.up += BEGUN / 2;
    assert_eq!(t.post(&mut b, "/ask-owner", vec![op("recover"), user(1), key(5)]), Err(403));
    // without the time nobody is let in, and nobody hears "no"
    let mut body = vec![];
    let mut out = [0; 64];
    let a = Ask { clock: 0, ..t.w.now() };
    let q = heqk_idweb::Request { ask: &a, site: SITE, path: "/ask-sign-in", fields: &Fields::read(&mut body).unwrap(), session: None };
    assert_eq!(t.d.answer(&mut t.w, &q, &mut Text::new(&mut out)), Err(Out::Busy));
}

/// Anything at all in any order: nobody gets in, nothing stops it, and no customer but drafts is made.
#[test]
fn whatever_a_stranger_sends() {
    let mut t = Test::new();
    let (home, _) = t.open(1, 1, &pk(11), "Ana");
    let changes = t.w.all[&home].db.len();
    let mut x = 88172645463325252u64;
    let mut dice = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n) as usize
    };
    const PATHS: [&str; 21] = [
        "/ask-open", "/open", "/ask-spare", "/spare", "/ask-sign-in", "/sign-in", "/enter", "/sign-out", "/me", "/keys", "/ask-change", "/name", "/withdraw", "/ask-second", "/take-back",
        "/ask-new-key", "/new-key", "/ask-owner", "/approve", "/", "/people",
    ];
    let names = ["owner", "customer", "who", "id", "client", "auth", "sig", "user", "op", "key", "role", "digest", "name", "called", "attestation", "invitation", "new", "alone"];
    let mut b = browser(9);
    for i in 0..30_000 {
        if i % 50 == 0 {
            t.w.up += 1;
            b = browser(100 + dice(20) as u8);
        }
        let mut f: Lines = vec![];
        for _ in 0..dice(9) {
            let v = match dice(8) {
                0 => home.to_vec(),
                1 => ed(1).pk.to_vec(),
                2 => 1u64.to_be_bytes().to_vec(),
                3 => [&b"invite"[..], b"recover", b"role", b"new-owner", b"remove-user", b"review"][dice(6)].to_vec(),
                4 => pk(11).id,
                5 => vec![dice(256) as u8; 64],
                6 => vec![dice(6) as u8],
                _ => vec![dice(256) as u8; dice(1500)],
            };
            let n = names[dice(18)];
            if f.iter().all(|a| a.0 != n) {
                f.push((n, v));
            }
        }
        if dice(5) == 0 {
            b.session = Some([dice(4) as u8; 32]);
        }
        let path = PATHS[dice(21)];
        let _ = t.once(&mut b, path, &f);
        t.w.work();
    }
    assert_eq!(t.w.all.values().filter(|c| !c.draft).count(), 1);
    assert_eq!(t.w.all[&home].db.len(), changes);
    assert!(t.w.all.values().filter(|c| c.draft).all(|c| c.lines.is_empty()) && t.w.all.len() <= 1 + DRAFTS);
    assert_eq!(t.w.all[&home].lines.len(), 1);
}

#[test]
fn lines_of_hex_and_nothing_else() {
    let read = |s: &str| {
        let mut b = s.as_bytes().to_vec();
        Fields::read(&mut b).map(|f| (f.get("a").map(<[u8]>::to_vec), f.number("n"), f.has("b")))
    };
    assert_eq!(read(""), Some((None, None, false)));
    assert_eq!(read("a=00fFA1\nn=0000000000000102\r\n\nb=\n"), Some((Some(vec![0, 255, 161]), Some(258), true)));
    assert_eq!(read("a=01"), Some((Some(vec![1]), None, false)));
    for bad in ["a=0", "a=0g", "a", "a=01\na=01", "=\n=", "a=é"] {
        assert_eq!(read(bad), None, "{bad:?}");
    }
    let many: String = (0..13).map(|i| format!("x{i}=\n")).collect();
    assert!(read(&many).is_none() && read(&many[..many.len() - 5]).is_some());
    let mut b = [0; 30];
    let mut t = Text::new(&mut b);
    t.num(0).s(" ").num(u64::MAX).s(" ").hex(&[0, 171]);
    assert_eq!(t.len(), Some(27));
    assert_eq!(t.s("1234").len(), None);
    t.clear();
    assert!(t.is_empty() && t.s("x").len() == Some(1));
    assert_eq!(&b[..1], b"x");
}
