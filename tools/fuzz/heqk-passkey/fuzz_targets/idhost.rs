// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
// One customer's sign-in against a database in the hands of an attacker (ADR 0092 D9), with power cuts in between and a
// note that was damaged. The attacker has every record there ever was, and no key. Whatever it answers, in whatever
// order: nothing panics, no change appears that nobody approved, and an older copy than the device knows is never taken
// for the present one. The record of who did what lies there too: an entry opens only under its own number.
use heqk_iam::{Time, Visitor};
use heqk_idhost::record::{Record, MAX_PLAIN};
use heqk_idhost::*;
use heqk_idlog::{Op, Proof, Role, Site};
use heqk_idstore::{CustomerKey, PageBuilder, Reply, Request, MAX_REPLY};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

const T: [u8; 16] = [7; 16];
static KEYS: LazyLock<[ed25519_compact::KeyPair; 2]> = LazyLock::new(|| [1, 2].map(|n| ed25519_compact::KeyPair::from_seed([n; 32].into())));
type H = Host<'static, 8, 8, 8, 32>;

fn at(up: u64) -> Time {
    Time { up, clock: Some(1_800_000_000 + up) }
}

struct Dev {
    h: Box<H>,
    r: Box<Record>,
    up: u64,
    note: Vec<u8>,
    out: Box<[u8; MAX_NOTE]>,
    /// Every record that was ever sent, and what the database shows of them.
    all: Vec<Vec<u8>>,
    db: Vec<Vec<u8>>,
    /// The same of the record, with the numbers.
    all_entries: Vec<(u64, Vec<u8>)>,
    entries: Vec<(u64, Vec<u8>)>,
    /// What is being asked. `true`: by the record.
    open: Option<(bool, Job, Vec<u8>)>,
    /// How many changes the owner approved, and how many the device knows of for certain.
    approved: u64,
    known: u64,
}

impl Dev {
    fn start(&mut self, s: Start) -> bool {
        (*self.h, *self.r) = (H::empty(), Record::new());
        self.open = None;
        self.h.start(T, *KEYS[0].pk, Site { origin: "https://example.org", rp_id_hash: &[1; 32] }, CustomerKey::new(&[5; 32]), s)
    }
    fn honest(&mut self, request: &[u8]) -> Vec<u8> {
        let mut b = vec![0; MAX_REPLY];
        let r = match Request::decode(request).unwrap() {
            Request::Add { number, record, .. } => {
                if !self.all.iter().any(|r| r == record) {
                    self.all.push(record.to_vec());
                }
                match self.db.get(number as usize - 1) {
                    Some(r) if r == record => Reply::Kept,
                    Some(_) => Reply::Taken,
                    None if number as usize == self.db.len() + 1 => {
                        self.db.push(record.to_vec());
                        Reply::Kept
                    }
                    None => Reply::Gap,
                }
            }
            Request::Read { from, .. } => return page(self.db.iter().skip(from as usize - 1).take(2).cloned()),
            Request::LastLogged { .. } => return page(self.entries.last().map(numbered).into_iter()),
            Request::Log { number, entry, .. } => {
                self.all_entries.push((number, entry.to_vec()));
                match self.entries.iter().find(|e| e.0 == number) {
                    Some((_, there)) if there == entry => Reply::Kept,
                    Some(_) => Reply::Taken,
                    None if number == 1 || self.entries.iter().any(|e| e.0 + 1 == number) => {
                        self.entries.push((number, entry.to_vec()));
                        Reply::Kept
                    }
                    None => Reply::Gap,
                }
            }
            _ => unreachable!(),
        };
        let n = r.encode(&mut b).unwrap();
        b.truncate(n);
        b
    }
    fn reply(&mut self, r: Option<&[u8]>) {
        let Some((record, job, _)) = self.open.take() else { return };
        if record {
            return self.r.replied(&self.h, job, r, at(self.up));
        }
        // never more calls than a page has entries
        let calls = (0..MAX_REPLY).take_while(|_| self.h.replied(job, r, at(self.up))).count();
        assert!(calls < MAX_REPLY);
    }
    fn need(&mut self, keep: bool) {
        self.r.take(&mut self.h, at(self.up), |_| ());
        self.r.flaw(&self.h, at(self.up));
        if let Some((job, n)) = self.r.need(&self.h, at(self.up), &mut self.out[..]) {
            self.open = Some((true, job, self.out[..n].to_vec()));
            return;
        }
        if self.r.holds() {
            return;
        }
        match self.h.need(at(self.up), &mut self.out) {
            Need::Nothing | Need::Tell => {}
            Need::Send(job, n) => self.open = Some((false, job, self.out[..n].to_vec())),
            Need::Keep(job, n) => {
                self.note = self.out[..n].to_vec();
                self.known = u64::from_be_bytes(self.note[17..25].try_into().unwrap());
                if keep {
                    self.h.kept(job);
                }
            }
        }
    }
    fn invite(&mut self, forged: Option<&[u8]>) {
        let (v, until) = (Visitor::v4([9; 16], [9; 4]), 1_800_003_600 + self.up);
        if self.h.owner_change(v, Op::Invite { role: Role::Viewer, key: *KEYS[1].pk, until }, at(self.up)).is_err() {
            return;
        }
        let mut sig = *KEYS[0].sk.sign(self.h.asked(v).unwrap().0, None);
        if let Some(f) = forged {
            sig.iter_mut().zip(f).for_each(|(s, f)| *s ^= f);
        }
        let real = forged.is_none_or(|f| f.iter().take(64).all(|b| *b == 0));
        let r = self.h.approve(v, &Proof::Owner(sig), at(self.up));
        assert!(real || r.is_err());
        self.approved += u64::from(r.is_ok());
    }
}

fn numbered((n, e): &(u64, Vec<u8>)) -> Vec<u8> {
    [&n.to_be_bytes()[..], e].concat()
}

fn page(records: impl Iterator<Item = Vec<u8>>) -> Vec<u8> {
    let mut b = vec![0; MAX_REPLY];
    let mut p = PageBuilder::new(&mut b).unwrap();
    for r in records {
        if !p.add(&r) {
            break;
        }
    }
    let n = p.finish();
    b.truncate(n);
    b
}

fn new() -> Dev {
    Dev { h: Box::new(H::empty()), r: Box::new(Record::new()), all_entries: vec![], entries: vec![], up: 10, note: vec![], out: Box::new([0; MAX_NOTE]), all: vec![], db: vec![], open: None, approved: 0, known: 0 }
}

/// Two changes, everything written. And the note from the middle of the second one.
static GENUINE: LazyLock<(Vec<Vec<u8>>, Vec<u8>, Vec<u8>)> = LazyLock::new(|| {
    let (mut d, mut middle) = (new(), vec![]);
    assert!(d.start(Start::First));
    for n in 0..3 {
        for _ in 0..30 {
            d.need(true);
            if n == 2 && middle.is_empty() {
                middle = d.note.clone();
            }
            if let Some((_, _, q)) = d.open.clone() {
                let r = d.honest(&q);
                d.reply(Some(&r));
            }
        }
        assert!(d.r.changes() == Some(n) && !d.r.holds());
        assert!(d.h.health() == Health::Ready && d.h.changes() == n);
        if n < 2 {
            d.invite(None);
        }
    }
    (d.db, d.note, middle)
});

fuzz_target!(|data: &[u8]| {
    // An input goes on for a while after its own bytes, or the short ones a fuzzer starts with would end at the first page.
    let mut x = data.iter().fold(0xcbf2_9ce4_8422_2325, |x: u64, b| (x ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)) | 1;
    let mut data = data.iter().copied().chain((0..96).map(|_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 32) as u8
    }));
    let mut d = new();
    let (db, note, middle) = &*GENUINE;
    (d.db, d.all, d.note, d.approved, d.known) = (db.clone(), db.clone(), note.clone(), 2, 2);
    let Some(how) = data.next() else { return };
    let mut lost = false; // the note
    match how % 4 {
        0 => assert!(d.start(Start::Kept(note))),
        1 => {
            d.known = 0;
            assert!(d.start(Start::First));
        }
        2 => {
            lost = true;
            assert!(d.start(Start::NoNote([3; 32])));
        }
        _ => {
            // Damaged. The place where it is kept is trusted, so another end may come of it, but no change.
            let mut n = if how & 4 == 0 { note.clone() } else { middle.clone() };
            let (at, with) = (usize::from(data.next().unwrap_or(0)) << 8 | usize::from(data.next().unwrap_or(0)), data.next().unwrap_or(0));
            let at = at % n.len();
            n[at] ^= with;
            if how & 8 != 0 {
                n.truncate(at);
            }
            if !d.start(Start::Kept(&n)) {
                return;
            }
            (d.note, d.known) = (n, 0);
        }
    }
    while let Some(op) = data.next() {
        let mut next = || data.next().unwrap_or(0);
        match op % 16 {
            0..=2 => d.need(op & 16 == 0),
            3..=4 => {
                if let Some((_, _, q)) = d.open.clone() {
                    let r = d.honest(&q);
                    d.reply(Some(&r));
                }
            }
            5 => {
                let n = usize::from(next());
                let r: Vec<u8> = data.by_ref().take(n).collect();
                d.reply(Some(&r));
            }
            6 => {
                if let Some((_, _, q)) = d.open.clone() {
                    let mut r = d.honest(&q);
                    let at = (usize::from(next()) << 8 | usize::from(next())) % r.len();
                    r[at] ^= next();
                    d.reply(Some(&r));
                }
            }
            7 => {
                let record = d.open.as_ref().is_some_and(|o| o.0) && !d.all_entries.is_empty();
                let some: Vec<Vec<u8>> = (0..next() % 4).map(|_| {
                    let (i, shift) = (usize::from(next()), next());
                    if !record {
                        return d.all[i % d.all.len()].clone();
                    }
                    let (n, e) = d.all_entries[i % d.all_entries.len()].clone();
                    let moved = if shift < 128 { n } else { u64::from(shift) << 56 | n + 1 };
                    let item = numbered(&(moved, e));
                    assert!(d.h.recorded(&item, &mut [0; MAX_PLAIN]).is_some() == (moved == n), "an entry in another place");
                    item
                }).collect();
                d.reply(Some(&page(some.into_iter())));
            }
            8 => {
                let mut b = [0; 8];
                let n = [Reply::Kept, Reply::Taken, Reply::Gap][usize::from(next()) % 3].encode(&mut b).unwrap();
                d.reply(Some(&b[..n]));
            }
            9 => d.reply(None),
            10 => d.up += 1 + u64::from(next()),
            11 if d.approved < 6 => d.invite(None),
            12 => {
                let f: Vec<u8> = data.by_ref().take(3).collect();
                d.invite(Some(&f));
            }
            13 => {
                let n = d.note.clone();
                assert!(d.start(Start::Kept(&n))); // its own note is always good
                lost = false;
            }
            14 => d.h.reload(),
            _ => {
                let n = usize::from(next()) % (d.db.len() + 1);
                d.db.truncate(n);
                let n = usize::from(next()) % (d.entries.len() + 1);
                d.entries.truncate(n);
            }
        }
        assert!(d.h.changes() <= d.approved, "a change that nobody approved");
        if d.h.health() == Health::Ready {
            assert!(!lost, "without a note and without the owner");
            assert!(d.h.changes() >= d.known, "an old copy");
        }
        assert!(d.h.who(&[4; 32], Visitor::v4([9; 16], [9; 4]), at(d.up)).is_err());
    }
});
