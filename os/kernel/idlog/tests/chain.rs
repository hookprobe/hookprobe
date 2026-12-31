// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One customer's life, and then everything a thief of the database or a person inside could try.
use heqk_idlog::*;
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use sha2::{Digest, Sha256};

const T: [u8; 16] = *b"customer-number1";
const T0: u64 = 1_800_000_000;
const HOUR: u64 = 3600;
type Chain = Log<8, 12>;

fn rp() -> [u8; 32] {
    Sha256::digest(b"hookprobe.example").into()
}
fn owner() -> ed25519_compact::KeyPair {
    ed25519_compact::KeyPair::from_seed([1; 32].into())
}
fn invite(n: u8) -> ed25519_compact::KeyPair {
    ed25519_compact::KeyPair::from_seed([n; 32].into())
}

/// A passkey in software.
#[derive(Clone)]
struct Pk {
    id: Vec<u8>,
    k: SigningKey,
    bound: bool,
}
fn pk(n: u8, bound: bool) -> Pk {
    Pk { id: vec![n; 20], k: SigningKey::from_slice(&[n; 32]).unwrap(), bound }
}
impl Pk {
    fn key(&self) -> Key<'_> {
        Key { id: &self.id, public_key: self.k.verifying_key().to_sec1_point(false).as_bytes()[1..].try_into().unwrap(), device_bound: self.bound }
    }
    /// (client data, authenticator data, signature) for this challenge
    fn touch(&self, challenge: &[u8], origin: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        self.touch_with(challenge, origin, if self.bound { 5 } else { 13 })
    }
    fn touch_with(&self, challenge: &[u8], origin: &str, flags: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        self.touch_counted(challenge, origin, flags, 0)
    }
    /// flags: 1 touched, 4 the key checked its owner (PIN or finger), 8 the key can be synced
    fn touch_counted(&self, challenge: &[u8], origin: &str, flags: u8, counter: u32) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        const S: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let bits: String = challenge.iter().map(|b| format!("{b:08b}")).collect();
        let b64: String = bits.as_bytes().chunks(6).map(|c| S[usize::from_str_radix(&format!("{:0<6}", std::str::from_utf8(c).unwrap()), 2).unwrap()] as char).collect();
        let c = format!(r#"{{"type":"webauthn.get","challenge":"{b64}","origin":"{origin}"}}"#).into_bytes();
        let a = [&rp()[..], &[flags], &counter.to_be_bytes()].concat();
        let h = Sha256::digest([&a[..], &Sha256::digest(&c)[..]].concat());
        let s: Signature = self.k.sign_prehash(&h).unwrap();
        (c, a, s.to_der().as_bytes().to_vec())
    }
}

enum By<'a> {
    Owner,
    Key(u64, &'a Pk),
    Enrol(u64, u8, &'a Pk),
    /// the author, and the second person's key
    Two(u64, &'a Pk, &'a Pk),
    /// the seeds of the present and the new owner key, and an admin's key
    NewOwner(u8, u8, &'a Pk),
}

fn bytes(c: &Change) -> Vec<u8> {
    let mut b = vec![0; MAX_CHANGE];
    let n = encode(c, &mut b).unwrap();
    b.truncate(n);
    b
}
fn sealed(c: &Change, by: &By) -> Vec<u8> {
    let raw = bytes(c);
    let d = Sha256::digest(&raw);
    let ed = |k: ed25519_compact::KeyPair| *k.sk.sign(&raw, None);
    let mut out = vec![0; MAX_RECORD];
    let origin = "https://hookprobe.example";
    let n = match by {
        By::Owner => record(&raw, &Proof::Owner(ed(owner())), &mut out),
        By::Key(_, k) | By::Enrol(_, _, k) | By::Two(_, k, _) | By::NewOwner(_, _, k) => {
            let (client_data, auth_data, signature) = k.touch(&d, origin);
            let t = Touch { credential_id: &k.id, client_data: &client_data, auth_data: &auth_data, signature: &signature };
            match by {
                By::Two(_, _, k) => {
                    let (client_data, auth_data, signature) = k.touch(&d, origin);
                    record(&raw, &Proof::Two(t, Touch { credential_id: &k.id, client_data: &client_data, auth_data: &auth_data, signature: &signature }), &mut out)
                }
                By::Enrol(_, i, _) => record(&raw, &Proof::Enrol(ed(invite(*i)), t), &mut out),
                By::NewOwner(old, new, _) => record(&raw, &Proof::NewOwner(ed(invite(*old)), ed(invite(*new)), t), &mut out),
                _ => record(&raw, &Proof::Touch(t), &mut out),
            }
        }
    };
    out.truncate(n.unwrap());
    out
}

struct World {
    log: Chain,
    now: u64,
    records: Vec<Vec<u8>>,
}
impl World {
    fn empty() -> Self {
        World { log: Log::new(T, *owner().pk), now: T0, records: vec![] }
    }
    fn change<'a>(&self, by: &By, op: Op<'a>) -> Change<'a> {
        let author = match by {
            By::Owner | By::NewOwner(..) => OWNER,
            By::Key(u, _) | By::Enrol(u, _, _) | By::Two(u, ..) => *u,
        };
        Change { tenant: T, number: self.log.head().number + 1, previous: self.log.head().digest, time: self.now, author, op }
    }
    fn put(&mut self, rec: Vec<u8>) -> Result<(), Refused> {
        let before = (self.log.head(), dump(&self.log, self.now));
        let raw = &rec[2..2 + u16::from_be_bytes([rec[0], rec[1]]) as usize];
        // what `check` says before the record is written is what `apply` says after it
        let checked = self.log.check(&rec, &Site { origin: "https://hookprobe.example", rp_id_hash: &rp() }).map(|_| ());
        self.log.announce(raw);
        let r = self.log.apply(&rec, &Site { origin: "https://hookprobe.example", rp_id_hash: &rp() }).map(|_| ());
        assert_eq!(checked, r);
        match r {
            Ok(()) => self.records.push(rec),
            Err(_) => assert_eq!(before, (self.log.head(), dump(&self.log, self.now)), "a refused change left a trace"),
        }
        r
    }
    fn go(&mut self, by: By, op: Op) -> Result<(), Refused> {
        self.put(sealed(&self.change(&by, op), &by))
    }
    fn role(&self, u: u64) -> Option<Role> {
        self.log.role(u, self.now)
    }
}
fn dump(l: &Chain, now: u64) -> Vec<(u64, Role, Option<Role>)> {
    l.users().map(|(u, r)| (u, r, l.role(u, now))).collect()
}

/// Ana (1) permanent admin, Bob (3) analyst with a synced key, Cid (5) viewer with a hardware key.
fn office() -> (World, Pk, Pk, Pk) {
    let (mut w, ana, bob, cid) = (World::empty(), pk(11, true), pk(12, false), pk(13, true));
    let soon = T0 + HOUR;
    w.go(By::Owner, Op::Invite { role: Role::Admin, key: *invite(21).pk, until: soon }).unwrap();
    w.go(By::Enrol(1, 21, &ana), Op::Enrol { key: ana.key() }).unwrap();
    w.go(By::Key(1, &ana), Op::Invite { role: Role::Analyst, key: *invite(22).pk, until: soon }).unwrap();
    w.go(By::Enrol(3, 22, &bob), Op::Enrol { key: bob.key() }).unwrap();
    w.go(By::Key(1, &ana), Op::Invite { role: Role::Viewer, key: *invite(23).pk, until: soon }).unwrap();
    w.go(By::Enrol(5, 23, &cid), Op::Enrol { key: cid.key() }).unwrap();
    (w, ana, bob, cid)
}
fn load(records: &[Vec<u8>], memory: Memory) -> Result<Chain, Refused> {
    let mut l = Log::new(T, *owner().pk);
    l.remember(memory);
    for r in records {
        l.apply(r, &Site { origin: "https://hookprobe.example", rp_id_hash: &rp() })?;
    }
    Ok(l)
}

#[test]
fn an_ordinary_life() {
    let (mut w, ana, bob, cid) = office();
    assert_eq!((w.role(1), w.role(3), w.role(5)), (Some(Role::Admin), Some(Role::Analyst), Some(Role::Viewer)));
    assert_eq!(w.log.credential(&bob.id).map(|(u, c)| (u, c.backup_eligible)), Some((3, true)));
    // four hours as responder, and it ends by itself
    let until = w.now + MAX_LEND_SECS;
    w.go(By::Key(1, &ana), Op::Lend { user: 3, role: Role::Responder, until }).unwrap();
    assert_eq!((w.log.role(3, until - 1), w.log.role(3, until)), (Some(Role::Responder), Some(Role::Analyst)));
    // a second key, then the first one goes
    let bob2 = pk(14, false);
    w.go(By::Key(3, &bob), Op::AddKey { key: bob2.key() }).unwrap();
    w.go(By::Key(3, &bob2), Op::RemoveKey { user: 3, id: &bob.id }).unwrap();
    assert_eq!(w.go(By::Key(3, &bob), Op::AddKey { key: pk(15, false).key() }), Err(Refused::Proof));
    // Cid loses everything; the old key stops at once, the new invitation works once
    w.go(By::Key(1, &ana), Op::Recover { user: 5, key: *invite(24).pk, until: w.now + 60 }).unwrap();
    assert_eq!((w.role(5), w.log.credential(&cid.id)), (None, None));
    let cid2 = pk(16, true);
    w.go(By::Enrol(5, 24, &cid2), Op::Enrol { key: cid2.key() }).unwrap();
    assert_eq!(w.go(By::Enrol(5, 24, &cid), Op::Enrol { key: cid.key() }), Err(Refused::NotAllowed));
    // Cid becomes admin, Ana leaves
    w.go(By::Owner, Op::SetRole { user: 5, role: Role::Admin }).unwrap();
    w.go(By::Key(5, &cid2), Op::RemoveUser { user: 1 }).unwrap();
    assert_eq!((w.role(1), w.role(5)), (None, Some(Role::Admin)));
    assert_eq!(w.go(By::Key(1, &ana), Op::SetRole { user: 3, role: Role::Viewer }), Err(Refused::Unknown));
    // the database gives the same answer after a restart
    let l = load(&w.records, w.log.memory()).unwrap();
    assert!(l.is_current());
    assert_eq!((l.head(), dump(&l, w.now)), (w.log.head(), dump(&w.log, w.now)));
}

/// What a page shows about a person's passkeys.
#[test]
fn the_list_of_ones_own_passkeys() {
    let (mut w, ana, bob, cid) = office();
    w.now += HOUR;
    let bob2 = pk(14, true);
    w.go(By::Key(3, &bob), Op::AddKey { key: bob2.key() }).unwrap();
    let of = |w: &World, u| w.log.passkeys(u).map(|k| (k.id.to_vec(), k.added, k.device_bound)).collect::<Vec<_>>();
    assert_eq!(of(&w, 1), [(ana.id, T0, true)]);
    assert_eq!(of(&w, 3), [(bob.id.clone(), T0, false), (bob2.id, T0 + HOUR, true)]);
    assert_eq!((of(&w, 5), of(&w, 7)), (vec![(cid.id, T0, true)], vec![]));
    // the owner key sets a wrong clock right: nothing was added in the future
    w.now = T0 + 60;
    w.go(By::Owner, Op::RemoveUser { user: 5 }).unwrap();
    assert_eq!(of(&w, 3).iter().map(|k| k.1).collect::<Vec<_>>(), [T0, T0 + 60]);
}

/// Who may do what: written down by hand, compared for every author and every kind of change.
#[test]
fn every_role_and_every_change() {
    let ok = Ok(());
    let no = Err(Refused::NotAllowed);
    let two = Err(Refused::SecondPerson); // allowed, with a second admin
    #[rustfmt::skip]
    let table: [(&str, [Result<(), Refused>; 6]); 21] = [
        // author:                 owner key, admin, lent admin, responder, analyst, viewer
        ("invite viewer",          [ok, ok, no, no, no, no]),
        ("invite admin",           [ok, two, no, no, no, no]),
        ("viewer to responder",    [ok, ok, no, no, no, no]),
        ("viewer to admin",        [ok, two, no, no, no, no]),
        ("admin to viewer",        [ok, ok, no, no, no, no]),
        ("lend responder",         [ok, ok, no, no, no, no]),
        ("lend admin",             [ok, two, no, no, no, no]),
        ("recover viewer",         [ok, ok, no, no, no, no]),
        ("recover admin",          [ok, two, no, no, no, no]),
        ("remove viewer",          [ok, ok, ok, no, no, no]),
        ("remove admin",           [ok, ok, no, no, no, no]),
        ("remove a viewer's key",  [ok, ok, ok, no, no, no]),
        ("remove an admin's key",  [ok, ok, no, no, no, no]),
        ("raise myself to admin",  [Err(Refused::Unknown), ok, no, no, no, no]), // a permanent admin already is one
        ("lend myself admin",      [Err(Refused::Unknown), no, no, no, no, no]),
        ("add my own key",         [no, ok, ok, ok, ok, ok]),
        ("confirm all roles",      [no, ok, no, no, no, no]),
        ("hardware keys only",     [ok, two, no, no, no, no]),
        ("new owner key",          [Err(Refused::Proof), no, no, no, no, no]), // allowed, with more than the owner key
        ("the owner key is lost",  [no, two, no, no, no, no]),
        ("the owner key stays",    [no, no, no, no, no, no]), // nobody has asked for another one
    ];
    for (row, (what, wants)) in table.iter().enumerate() {
        for (who, want) in wants.iter().enumerate() {
            // 1 Ana admin, 3 Eva admin with two keys, 5 lent admin, 7 responder, 9 analyst, 11 viewer, 13 viewer with two keys
            let mut w = World { log: Log::new(T, *owner().pk), now: T0, records: vec![] };
            let keys: Vec<Pk> = (0..7).map(|i| pk(30 + i, true)).collect();
            for (i, role) in [Role::Admin, Role::Admin, Role::Viewer, Role::Responder, Role::Analyst, Role::Viewer, Role::Viewer].into_iter().enumerate() {
                w.go(By::Owner, Op::Invite { role, key: *invite(60 + i as u8).pk, until: T0 + HOUR }).unwrap();
                w.go(By::Enrol(2 * i as u64 + 1, 60 + i as u8, &keys[i]), Op::Enrol { key: keys[i].key() }).unwrap();
            }
            for (u, i) in [(3, 1), (13, 6)] {
                w.go(By::Key(u, &keys[i]), Op::AddKey { key: pk(80 + u as u8, true).key() }).unwrap();
            }
            w.go(By::Owner, Op::Lend { user: 5, role: Role::Admin, until: T0 + HOUR }).unwrap();
            let by = match who {
                0 => By::Owner,
                1 => By::Key(1, &keys[0]),
                n => By::Key([5, 7, 9, 11][n - 2], &keys[[2, 3, 4, 5][n - 2]]),
            };
            let me = [OWNER, 1, 5, 7, 9, 11][who];
            let (k, until, more) = (*invite(99).pk, T0 + HOUR, pk(98, true));
            let op = match row {
                0 => Op::Invite { role: Role::Viewer, key: k, until },
                1 => Op::Invite { role: Role::Admin, key: k, until },
                2 => Op::SetRole { user: 13, role: Role::Responder },
                3 => Op::SetRole { user: 13, role: Role::Admin },
                4 => Op::SetRole { user: 3, role: Role::Viewer },
                5 => Op::Lend { user: 13, role: Role::Responder, until },
                6 => Op::Lend { user: 13, role: Role::Admin, until },
                7 => Op::Recover { user: 13, key: k, until },
                8 => Op::Recover { user: 3, key: k, until },
                9 => Op::RemoveUser { user: 13 },
                10 => Op::RemoveUser { user: 3 },
                11 => Op::RemoveKey { user: 13, id: &keys[6].id },
                12 => Op::RemoveKey { user: 3, id: &keys[1].id },
                13 => Op::SetRole { user: me, role: Role::Admin },
                14 => Op::Lend { user: me, role: Role::Admin, until },
                15 => Op::AddKey { key: more.key() },
                16 => Op::Review,
                17 => Op::HardwareOnly,
                18 => Op::NewOwner { key: k },
                19 => Op::AskOwner { key: k },
                _ => Op::KeepOwner,
            };
            let mut start = World { log: w.log.clone(), now: w.now, records: vec![] };
            let got = w.go(by, op);
            assert_eq!(got, *want, "{what}, author column {who}");
            if who == 1 && got != ok {
                assert_eq!(w.go(By::Two(1, &keys[0], &keys[1]), op), if got == two { ok } else { got }, "{what}, two admins");
            } else if who == 1 {
                // a second signature where none is asked for is not the one form
                assert_eq!(start.go(By::Two(1, &keys[0], &keys[1]), op), Err(Refused::Proof), "{what}, one too many");
            }
        }
    }
}

#[test]
fn a_thief_of_the_database() {
    let (w, ana, _, cid) = office();
    let (good, m) = (w.records.clone(), w.log.memory());
    assert!(load(&good, m).unwrap().is_current());
    // one record gone, twice, or two swapped
    for i in 0..good.len() {
        let mut r = good.clone();
        r.remove(i);
        assert!(load(&r, m).map(|l| l.is_current()) != Ok(true), "without {i}");
        let mut r = good.clone();
        r.insert(i, good[i].clone());
        assert_eq!(load(&r, m).err(), Some(Refused::Order));
        if i > 0 {
            let mut r = good.clone();
            r.swap(i - 1, i);
            assert_eq!(load(&r, m).err(), Some(Refused::Order));
        }
    }
    // an old copy in full order: valid as a chain, and still not accepted
    let old = load(&good[..4], m).unwrap();
    // a caller that forgets to ask gets no answer either
    assert!(!old.is_current() && old.role(1, T0).is_none() && old.credential(&ana.id).is_none());
    // another customer's records
    let mut l: Chain = Log::new(*b"customer-number2", *owner().pk);
    l.remember(m);
    assert_eq!(l.apply(&good[0], &Site { origin: "https://hookprobe.example", rp_id_hash: &rp() }).err(), Some(Refused::Tenant));
    // a chain with a different end of the same length, signed by a real admin
    let mut fork = World { log: load(&good[..5], Memory { head: Head { number: 5, digest: Sha256::digest(&good[4][2..2 + good[4][1] as usize + 256 * good[4][0] as usize]).into() }, next: None }).unwrap(), now: T0, records: good[..5].to_vec() };
    fork.go(By::Key(1, &ana), Op::RemoveUser { user: 3 }).unwrap();
    assert_eq!(load(&fork.records, m).err(), Some(Refused::OtherChain));
    // one more change at the end that nobody announced, back-dated so that an old right still counts
    let (mut late, ..) = office();
    late.go(By::Owner, Op::Lend { user: 5, role: Role::Admin, until: T0 + HOUR }).unwrap();
    let m = late.log.memory();
    late.go(By::Key(5, &cid), Op::RemoveUser { user: 3 }).unwrap();
    assert_eq!(load(&late.records, m).err(), Some(Refused::Unannounced));
}

/// A power cut between the announcement and the end of the write: both outcomes load, and nothing else does.
#[test]
fn power_cut_while_writing() {
    let (mut w, ana, ..) = office();
    let by = By::Key(1, &ana);
    let c = w.change(&by, Op::RemoveUser { user: 3 });
    let (rec, before) = (sealed(&c, &by), w.records.clone());
    let m = w.log.announce(&bytes(&c));
    assert!(load(&before, m).unwrap().is_current());
    let after = [before.clone(), vec![rec]].concat();
    let l = load(&after, m).unwrap();
    assert!(l.is_current() && l.role(3, T0).is_none());
    assert_eq!(l.memory(), Memory { head: l.head(), next: None });
    let other = sealed(&w.change(&by, Op::RemoveUser { user: 5 }), &by);
    assert_eq!(load(&[before, vec![other]].concat(), m).err(), Some(Refused::Unannounced));
}

/// Every single changed bit of a chain with every kind of change and proof is noticed.
#[test]
fn every_changed_bit() {
    let (mut w, ana, bob, cid) = office();
    let by = || By::Key(1, &ana);
    w.go(by(), Op::Lend { user: 3, role: Role::Responder, until: T0 + HOUR }).unwrap();
    w.go(By::Key(3, &bob), Op::AddKey { key: pk(14, false).key() }).unwrap();
    w.go(by(), Op::RemoveKey { user: 3, id: &bob.id }).unwrap();
    w.go(By::Owner, Op::SetRole { user: 5, role: Role::Admin }).unwrap();
    w.go(By::Two(1, &ana, &cid), Op::Invite { role: Role::Admin, key: *invite(8).pk, until: T0 + HOUR }).unwrap();
    w.go(By::Key(5, &cid), Op::Recover { user: 3, key: *invite(9).pk, until: T0 + HOUR }).unwrap();
    w.go(by(), Op::RemoveUser { user: 5 }).unwrap();
    let site = Site { origin: "https://hookprobe.example", rp_id_hash: &rp() };
    let mut before: Chain = Log::new(T, *owner().pk);
    before.remember(w.log.memory());
    let mut n = 0;
    for (i, rec) in w.records.iter().enumerate() {
        let change = 2 + u16::from_be_bytes([rec[0], rec[1]]) as usize;
        for byte in 0..rec.len() {
            // every bit of the change, and one bit in each byte of the proof (each costs a signature check)
            for bit in (0..8).filter(|b| byte < change || *b == byte % 8) {
                let mut r = rec.clone();
                r[byte] ^= 1 << bit;
                let mut l = before.clone();
                // as if the thief had also got the changed bytes announced: the proof alone must refuse them
                if let Some(raw) = r.get(2..change) {
                    let start = l.head();
                    l.remember(Memory { head: start, next: None });
                    l.announce(raw);
                }
                assert!(l.apply(&r, &site).is_err(), "record {i} byte {byte} bit {bit}");
                n += 1;
            }
        }
        before.apply(rec, &site).unwrap();
    }
    assert!(n > 5000);
}

#[test]
fn proofs_that_do_not_fit() {
    let (w, ana, bob, cid) = office();
    let try_it = |c: &Change, rec: Vec<u8>| {
        let mut w = World { log: load(&w.records, w.log.memory()).unwrap(), now: c.time, records: vec![] };
        w.put(rec)
    };
    let op = Op::RemoveUser { user: 5 };
    let by_ana = By::Key(1, &ana);
    let c = w.change(&by_ana, op);
    assert_eq!(try_it(&c, sealed(&c, &by_ana)), Ok(()));
    // Bob touches, or the owner key signs, in Ana's name; Ana touches in the owner's name
    assert_eq!(try_it(&c, sealed(&c, &By::Key(1, &bob))), Err(Refused::Proof));
    assert_eq!(try_it(&c, sealed(&c, &By::Owner)), Err(Refused::Proof));
    let as_owner = w.change(&By::Owner, op);
    assert_eq!(try_it(&as_owner, sealed(&as_owner, &by_ana)), Err(Refused::Proof));
    // Ana's touch for another change
    let other = w.change(&by_ana, Op::RemoveUser { user: 3 });
    let (cd, ad, sig) = ana.touch(&Sha256::digest(bytes(&other)), "https://hookprobe.example");
    let with = |raw: &[u8], p: Proof| {
        let mut out = vec![0; MAX_RECORD];
        let n = record(raw, &p, &mut out).unwrap();
        out.truncate(n);
        out
    };
    let t = Touch { credential_id: &ana.id, client_data: &cd, auth_data: &ad, signature: &sig };
    assert_eq!(try_it(&c, with(&bytes(&c), Proof::Touch(t))), Err(Refused::Proof));
    // a touch on a foreign site, and one with a key of somebody else's name on it
    let (cd, ad, sig) = ana.touch(&Sha256::digest(bytes(&c)), "https://evil.example");
    assert_eq!(try_it(&c, with(&bytes(&c), Proof::Touch(Touch { credential_id: &ana.id, client_data: &cd, auth_data: &ad, signature: &sig }))), Err(Refused::Proof));
    assert_eq!(try_it(&c, sealed(&c, &By::Key(1, &Pk { id: cid.id.clone(), ..ana.clone() }))), Err(Refused::Proof));
    // a wrong number, with everything else right and signed by Ana
    for number in [c.number - 1, c.number + 1, 0, u64::MAX] {
        let c = Change { number, ..c };
        assert_eq!(try_it(&c, sealed(&c, &by_ana)), Err(Refused::Order), "number {number}");
    }
    // the right number, but made for another change before it
    let c2 = Change { previous: [9; 32], ..w.change(&by_ana, op) };
    assert_eq!(try_it(&c2, sealed(&c2, &by_ana)), Err(Refused::Order));
    // a touch alone: the key did not check who touched it
    for (flags, want) in [(5, Ok(())), (1, Err(Refused::Proof)), (4, Err(Refused::Proof))] {
        let (cd, ad, sig) = ana.touch_with(&Sha256::digest(bytes(&c)), "https://hookprobe.example", flags);
        assert_eq!(try_it(&c, with(&bytes(&c), Proof::Touch(Touch { credential_id: &ana.id, client_data: &cd, auth_data: &ad, signature: &sig }))), want, "flags {flags}");
    }
    // an enrolment proof on another kind of change, and the other way round
    assert_eq!(try_it(&c, sealed(&c, &By::Enrol(1, 21, &ana))), Err(Refused::Proof));
}

#[test]
fn invitations() {
    let (mut w, ana, ..) = office();
    let (dan, thief) = (pk(40, true), pk(41, true));
    let until = w.now + 100;
    w.go(By::Owner, Op::Invite { role: Role::Admin, key: *invite(50).pk, until }).unwrap();
    assert_eq!(w.role(7), None); // invited is not in
    assert_eq!(w.go(By::Enrol(7, 51, &thief), Op::Enrol { key: thief.key() }), Err(Refused::Proof)); // without the invitation
    let c = w.change(&By::Enrol(7, 50, &thief), Op::Enrol { key: dan.key() });
    assert_eq!(w.put(sealed(&c, &By::Enrol(7, 50, &thief))), Err(Refused::Proof)); // a key one does not hold
    assert_eq!(w.go(By::Key(7, &dan), Op::Enrol { key: dan.key() }), Err(Refused::Proof)); // a touch alone
    assert_eq!(w.go(By::Enrol(7, 50, &ana), Op::Enrol { key: ana.key() }), Err(Refused::Duplicate));
    assert_eq!(w.go(By::Enrol(3, 50, &dan), Op::Enrol { key: dan.key() }), Err(Refused::NotAllowed)); // not invited
    w.now = until + 1;
    assert_eq!(w.go(By::Enrol(7, 50, &dan), Op::Enrol { key: dan.key() }), Err(Refused::Expired));
    w.now = until;
    w.go(By::Enrol(7, 50, &dan), Op::Enrol { key: dan.key() }).unwrap();
    assert_eq!(w.role(7), Some(Role::Admin));
    w.now = T0;
    assert_eq!(w.go(By::Key(1, &ana), Op::RemoveUser { user: 3 }), Err(Refused::Time)); // back-dated
}

#[test]
fn limits_and_last_things() {
    let (mut w, ana, bob, cid) = office();
    let by = || By::Key(1, &ana);
    let k = *invite(50).pk;
    for (until, want) in [(T0, Err(Refused::Until)), (T0 - 1, Err(Refused::Until)), (T0 + MAX_LEND_SECS + 1, Err(Refused::Until)), (u64::MAX, Err(Refused::Until))] {
        assert_eq!(w.go(by(), Op::Lend { user: 5, role: Role::Responder, until }), want);
    }
    assert_eq!(w.go(by(), Op::Invite { role: Role::Viewer, key: k, until: T0 + MAX_INVITE_SECS + 1 }), Err(Refused::Until));
    assert_eq!(w.go(by(), Op::Recover { user: 5, key: k, until: T0 + MAX_INVITE_SECS + 1 }), Err(Refused::Until));
    assert_eq!(w.go(by(), Op::Lend { user: 3, role: Role::Viewer, until: T0 + 1 }), Err(Refused::NotAllowed)); // not higher
    // the last admin and the last key
    assert_eq!(w.go(by(), Op::RemoveUser { user: 1 }), Err(Refused::LastAdmin));
    assert_eq!(w.go(by(), Op::SetRole { user: 1, role: Role::Viewer }), Err(Refused::LastAdmin));
    assert_eq!(w.go(by(), Op::RemoveKey { user: 1, id: &ana.id }), Err(Refused::LastKey));
    assert_eq!(w.go(by(), Op::Recover { user: 1, key: k, until: T0 + 60 }), Err(Refused::NotAllowed));
    // an invited admin who has not enrolled does not count
    w.go(By::Owner, Op::Invite { role: Role::Admin, key: k, until: T0 + 60 }).unwrap();
    assert_eq!(w.go(by(), Op::RemoveUser { user: 1 }), Err(Refused::LastAdmin));
    w.go(by(), Op::RemoveUser { user: 7 }).unwrap(); // an invitation can be withdrawn
    // synced keys and admins do not mix where only hardware keys are allowed
    let mut strict = World { log: w.log.clone(), now: w.now, records: vec![] };
    strict.go(by(), Op::HardwareOnly).unwrap();
    assert_eq!(strict.go(by(), Op::SetRole { user: 3, role: Role::Admin }), Err(Refused::NeedsHardwareKey));
    assert_eq!(strict.go(by(), Op::Lend { user: 3, role: Role::Admin, until: T0 + 60 }), Err(Refused::NeedsHardwareKey));
    assert_eq!(strict.go(by(), Op::AddKey { key: pk(60, false).key() }), Err(Refused::NeedsHardwareKey));
    strict.go(By::Owner, Op::Lend { user: 5, role: Role::Admin, until: T0 + 60 }).unwrap();
    assert_eq!(strict.go(By::Key(5, &cid), Op::AddKey { key: pk(60, false).key() }), Err(Refused::NeedsHardwareKey));
    w.go(By::Owner, Op::Lend { user: 5, role: Role::Admin, until: T0 + 60 }).unwrap();
    // with a lent admin role nobody makes something lasting for themselves
    assert_eq!(w.go(By::Key(5, &cid), Op::SetRole { user: 5, role: Role::Responder }), Err(Refused::NotAllowed));
    assert_eq!(w.go(By::Key(5, &cid), Op::Lend { user: 5, role: Role::Responder, until: T0 + HOUR }), Err(Refused::NotAllowed));
    w.now += 60;
    assert_eq!(w.go(By::Key(5, &cid), Op::RemoveUser { user: 3 }), Err(Refused::NotAllowed)); // the loan is over
    // unknown people and keys
    assert_eq!(w.go(by(), Op::SetRole { user: 99, role: Role::Viewer }), Err(Refused::Unknown));
    assert_eq!(w.go(by(), Op::RemoveKey { user: 3, id: &cid.id }), Err(Refused::Unknown));
    assert_eq!(w.go(By::Key(3, &bob), Op::AddKey { key: cid.key() }), Err(Refused::Duplicate));
    // the owner key can recover even the last admin
    w.go(By::Owner, Op::Recover { user: 1, key: k, until: w.now + 60 }).unwrap();
    assert_eq!(w.role(1), None);
    // while the only admin is away, a lent one can still do the small things
    let (mut away, _, _, cid) = office();
    away.go(By::Owner, Op::Lend { user: 5, role: Role::Admin, until: T0 + HOUR }).unwrap();
    away.go(By::Owner, Op::Recover { user: 1, key: k, until: T0 + 60 }).unwrap();
    away.go(By::Key(5, &cid), Op::RemoveUser { user: 3 }).unwrap();
    let ana2 = pk(61, true);
    w.go(By::Enrol(1, 50, &ana2), Op::Enrol { key: ana2.key() }).unwrap();
    assert_eq!(w.role(1), Some(Role::Admin));
}

#[test]
fn full_tables() {
    let (mut w, ana, bob, cid) = office(); // 3 of 8 people, 3 of 12 keys
    for i in 0..5 {
        w.go(By::Key(1, &ana), Op::Invite { role: Role::Viewer, key: *invite(70 + i).pk, until: T0 + 60 }).unwrap();
    }
    assert_eq!(w.go(By::Key(1, &ana), Op::Invite { role: Role::Viewer, key: *invite(80).pk, until: T0 + 60 }), Err(Refused::Full));
    // five of one person, even with room for more; then the table is full for everybody
    for i in 0..4 {
        w.go(By::Key(1, &ana), Op::AddKey { key: pk(100 + i, true).key() }).unwrap();
        assert_eq!(w.log.keys(1).count(), i as usize + 2);
    }
    assert_eq!(w.go(By::Key(1, &ana), Op::AddKey { key: pk(120, true).key() }), Err(Refused::Full));
    // five are invited and have to find a place each, so nobody else takes one of the last five
    assert_eq!(w.go(By::Key(3, &bob), Op::AddKey { key: pk(110, true).key() }), Err(Refused::Full));
    for user in 7..12 {
        w.go(By::Key(1, &ana), Op::RemoveUser { user }).unwrap();
    }
    for i in 0..4 {
        w.go(By::Key(3, &bob), Op::AddKey { key: pk(110 + i, true).key() }).unwrap();
    }
    w.go(By::Key(5, &cid), Op::AddKey { key: pk(121, true).key() }).unwrap();
    assert_eq!(w.go(By::Key(5, &cid), Op::AddKey { key: pk(122, true).key() }), Err(Refused::Full));
}

/// Every change makes the ones that wait void. Somebody who changes their own passkeys all the time would block all others.
#[test]
fn a_person_who_changes_keys_all_the_time() {
    let (mut w, ana, bob, _) = office();
    let extra = pk(100, false);
    w.now += 5;
    let began = w.now;
    for i in 0..OWN_CHANGES {
        assert_eq!(if i % 2 == 0 { w.go(By::Key(3, &bob), Op::AddKey { key: extra.key() }) } else { w.go(By::Key(3, &bob), Op::RemoveKey { user: 3, id: &extra.id }) }, Ok(()));
        w.now += 60;
    }
    w.now = began + OWN_SECS - 1;
    assert_eq!(w.go(By::Key(3, &bob), Op::AddKey { key: extra.key() }), Err(Refused::TooOften));
    // it is about their own keys only, and about them only
    w.go(By::Key(1, &ana), Op::AddKey { key: pk(101, true).key() }).unwrap();
    w.now += 1;
    w.go(By::Key(3, &bob), Op::AddKey { key: extra.key() }).unwrap();
    for i in 0..OWN_CHANGES - 1 {
        assert_eq!(if i % 2 == 1 { w.go(By::Key(3, &bob), Op::AddKey { key: extra.key() }) } else { w.go(By::Key(3, &bob), Op::RemoveKey { user: 3, id: &extra.id }) }, Ok(()));
    }
    let mut twice = World { log: w.log.clone(), now: w.now, records: vec![] };
    assert_eq!(w.go(By::Key(3, &bob), Op::AddKey { key: extra.key() }), Err(Refused::TooOften));
    assert_eq!(w.go(By::Key(3, &bob), Op::RemoveKey { user: 3, id: &bob.id }), Err(Refused::TooOften));
    // an admin can always take a key away, and the count was not theirs
    w.go(By::Key(1, &ana), Op::AddKey { key: pk(102, true).key() }).unwrap();
    // a clock that was years ahead does not lock anybody out after the owner's repair
    twice.now -= 3 * OWN_SECS;
    twice.go(By::Owner, Op::SetRole { user: 5, role: Role::Viewer }).unwrap();
    assert_eq!(twice.go(By::Key(3, &bob), Op::AddKey { key: extra.key() }), Err(Refused::TooOften));
    twice.now += OWN_SECS;
    twice.go(By::Key(3, &bob), Op::AddKey { key: extra.key() }).unwrap();
}

/// One admin alone tries to get a second admin account: take the role from Dan, recover his account, ask for the role back.
#[test]
fn a_second_self() {
    let (mut w, ana, _, cid) = office();
    let (dan, eva, mine) = (pk(71, true), pk(72, true), pk(73, true));
    let mut admin = |i: u8, key: &Pk| {
        w.go(By::Owner, Op::Invite { role: Role::Admin, key: *invite(i).pk, until: T0 + HOUR }).unwrap();
        let n = w.log.head().number;
        w.go(By::Enrol(n, i, key), Op::Enrol { key: key.key() }).unwrap();
        n
    };
    let (dan_no, eva_no) = (admin(70, &dan), admin(74, &eva));
    let until = T0 + HOUR;
    let recover = |user, until| Op::Recover { user, key: *invite(75).pk, until };
    w.go(By::Key(1, &ana), Op::SetRole { user: dan_no, role: Role::Viewer }).unwrap();
    assert_eq!(w.go(By::Key(1, &ana), recover(dan_no, until)), Err(Refused::SecondPerson));
    // for 90 days, whatever role comes in between; then the account is like any other
    w.go(By::Key(1, &ana), Op::SetRole { user: dan_no, role: Role::Analyst }).unwrap();
    w.now += REVIEW_SECS - 1;
    w.go(By::Key(1, &ana), Op::Review).unwrap();
    let late = w.now + HOUR;
    assert_eq!(w.go(By::Key(1, &ana), recover(dan_no, late)), Err(Refused::SecondPerson));
    let mut fixed = World { log: w.log.clone(), now: w.now - REVIEW_SECS / 2, records: vec![] };
    w.now += 1;
    w.go(By::Key(1, &ana), recover(dan_no, late)).unwrap();
    // a clock set right by the owner key does not make it last for years
    fixed.go(By::Owner, Op::SetRole { user: 3, role: Role::Viewer }).unwrap();
    assert_eq!(fixed.go(By::Key(1, &ana), recover(dan_no, fixed.now + 9)), Err(Refused::SecondPerson));
    let mut future = World { log: fixed.log.clone(), now: fixed.now + 10 * REVIEW_SECS, records: vec![] };
    future.go(By::Owner, Op::SetRole { user: 1, role: Role::Admin }).unwrap();
    future.go(By::Owner, Op::SetRole { user: eva_no, role: Role::Viewer }).unwrap();
    future.now = fixed.now;
    future.go(By::Owner, Op::SetRole { user: 1, role: Role::Admin }).unwrap();
    future.now += REVIEW_SECS;
    future.go(By::Owner, Op::SetRole { user: 1, role: Role::Admin }).unwrap();
    future.go(By::Key(1, &ana), recover(eva_no, future.now + 9)).unwrap();

    // Cid never was an admin, so Ana can recover him alone. Everybody can see that she did
    assert_eq!(w.log.opened(5), Some((1, T0)));
    let raise = Op::SetRole { user: 5, role: Role::Admin };
    let lend = Op::Lend { user: 5, role: Role::Admin, until: w.now + 60 };
    w.go(By::Key(1, &ana), recover(5, late)).unwrap();
    assert_eq!((w.log.opened(5), w.log.opened(eva_no), w.log.opened(99)), (Some((1, w.now)), Some((OWNER, T0)), None));
    // an open recovery does not become an admin, whoever asks
    for op in [raise, lend] {
        for by in [By::Key(1, &ana), By::Two(1, &ana, &eva), By::Owner] {
            assert_eq!(w.go(by, op), Err(Refused::NotEnrolled));
        }
    }
    assert!(w.log.invited(5, late) && !w.log.invited(5, late + 1) && !w.log.invited(1, w.now) && !w.log.invited(99, w.now));
    w.go(By::Enrol(5, 75, &mine), Op::Enrol { key: mine.key() }).unwrap();
    assert!(!w.log.invited(5, w.now) && w.log.credential(&cid.id).is_none());
    w.go(By::Two(1, &ana, &eva), raise).unwrap();
}

/// A second person has to be somebody who may do anything at all: confirmed within 90 days.
#[test]
fn a_second_person_who_was_not_confirmed() {
    let (mut w, ana, ..) = office();
    let dan = pk(71, true);
    w.go(By::Owner, Op::Invite { role: Role::Admin, key: *invite(70).pk, until: T0 + HOUR }).unwrap();
    let n = w.log.head().number;
    w.go(By::Enrol(n, 70, &dan), Op::Enrol { key: dan.key() }).unwrap();
    let raise = Op::SetRole { user: 5, role: Role::Admin };
    w.now += REVIEW_SECS - 1;
    // the role given again is a confirmation, and Ana needs nobody for it
    w.go(By::Key(1, &ana), Op::SetRole { user: 1, role: Role::Admin }).unwrap();
    assert!(w.log.second(1, n, w.now) && !w.log.second(1, n, w.now + 1));
    w.now += 1;
    assert_eq!(w.go(By::Two(1, &ana, &dan), raise), Err(Refused::OwnerKey));
    // he still counts as an admin who is left, because he can confirm the list alone
    let mut gone = World { log: w.log.clone(), now: w.now, records: vec![] };
    gone.go(By::Key(1, &ana), Op::RemoveUser { user: 1 }).unwrap();
    gone.go(By::Key(n, &dan), Op::Review).unwrap();
    w.go(By::Key(n, &dan), Op::Review).unwrap();
    w.go(By::Two(1, &ana, &dan), raise).unwrap();
}

/// The change was announced, and the power went before the store had it. The same record can be written again, and no other.
#[test]
fn a_change_that_was_never_written() {
    let (w, ana, ..) = office();
    let by = || By::Key(1, &ana);
    let raw = |r: &[u8]| r[2..2 + u16::from_be_bytes([r[0], r[1]]) as usize].to_vec();
    let record = sealed(&w.change(&by(), Op::RemoveUser { user: 3 }), &by());
    let memory = w.log.clone().announce(&raw(&record));
    let s = rp();
    let site = Site { origin: "https://hookprobe.example", rp_id_hash: &s };
    let mut l = load(&w.records, memory).unwrap();
    assert_eq!(l.memory(), memory);
    let other = sealed(&w.change(&by(), Op::Review), &by());
    assert_eq!(l.apply(&other, &site).map(|_| ()), Err(Refused::Unannounced));
    l.accept(&record, &site).unwrap();
    // she signs in while the store is slow, and the record stays good
    l.seen(&ana.id, 900);
    l.apply(&record, &site).unwrap();
    assert_eq!(l.memory(), Memory { head: l.head(), next: None });
}

/// A touch that was accepted stays good for its change while the same passkey goes on counting, and for nothing else.
#[test]
fn a_touch_that_waits() {
    let (mut w, ana, ..) = office();
    let s = rp();
    let site = Site { origin: "https://hookprobe.example", rp_id_hash: &s };
    let put = |w: &World, op: Op, counter: u32| {
        let raw = bytes(&w.change(&By::Key(1, &ana), op));
        let (client_data, auth_data, signature) = ana.touch_counted(&Sha256::digest(&raw), "https://hookprobe.example", 5, counter);
        let mut out = vec![0; MAX_RECORD];
        let n = record(&raw, &Proof::Touch(Touch { credential_id: &ana.id, client_data: &client_data, auth_data: &auth_data, signature: &signature }), &mut out).unwrap();
        out.truncate(n);
        (raw, out)
    };
    let gone = Op::RemoveUser { user: 3 };
    let (raw, five) = put(&w, gone, 5);
    // refused: nothing is remembered
    assert_eq!(w.log.accept(&five[..five.len() - 1], &site).map(|_| ()), Err(Refused::Malformed));
    assert_eq!(w.log.credential(&ana.id).unwrap().1.counter, 0);
    w.log.accept(&five, &site).unwrap();
    assert_eq!(w.log.credential(&ana.id).unwrap().1.counter, 5);
    w.log.seen(&ana.id, 9);
    // the same change with another count, and another change with the same count, are not this touch
    for (op, counter) in [(gone, 4), (gone, 6), (gone, 9), (Op::Review, 5)] {
        assert_eq!(w.log.check(&put(&w, op, counter).1, &site).map(|_| ()), Err(Refused::CopiedKey), "{op:?} {counter}");
    }
    w.log.announce(&raw);
    w.log.apply(&five, &site).unwrap();
    assert_eq!(w.log.credential(&ana.id).unwrap().1.counter, 9);
}

/// What is read is written back byte for byte, whatever comes in; nothing crashes.
#[test]
fn one_form_only() {
    let (w, ..) = office();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut rnd = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 16) as usize % n.max(1)
    };
    let site = Site { origin: "https://hookprobe.example", rp_id_hash: &rp() };
    let mut read = 0;
    for _ in 0..100_000 {
        let mut r = w.records[rnd(w.records.len())].clone();
        for _ in 0..=rnd(2) {
            let most = if rnd(2) == 0 { 130 } else { usize::MAX };
            let i = rnd(r.len().min(most));
            match rnd(3) {
                0 => r[i] = rnd(256) as u8,
                1 => { r.remove(i); }
                _ => r.insert(i, rnd(256) as u8),
            }
        }
        if let Some(c) = r.get(2..).and_then(|b| (0..b.len().min(MAX_CHANGE)).rev().take(400).find_map(|n| decode(&b[..n]).map(|c| (c, n)))) {
            assert_eq!(bytes(&c.0), r[2..2 + c.1]);
            read += 1;
        }
        let mut l: Chain = Log::new(T, *owner().pk);
        l.remember(w.log.memory());
        if l.apply(&r, &site).is_ok() {
            assert_eq!(r, w.records[0]);
        }
    }
    assert!(read > 10_000);
    let (mut c, mut small) = ([0; MAX_CHANGE], [0; 20]);
    let id = [1; 255];
    let key = Key { id: &id, public_key: [2; 64], device_bound: true };
    let longest = Change { tenant: T, number: 1, previous: [0; 32], time: 0, author: 1, op: Op::Enrol { key } };
    assert_eq!(encode(&longest, &mut c), Some(MAX_CHANGE));
    assert_eq!(encode(&longest, &mut small), None);
    // a kind of change that does not exist
    let mut raw = bytes(&Change { op: Op::Review, ..longest });
    assert!(decode(&raw).is_some());
    for kind in (0..=255).filter(|k| ![9, 10, 13].contains(k)) {
        *raw.last_mut().unwrap() = kind;
        assert_eq!(decode(&raw), None, "{kind}");
    }
    // a key without an id: the shortest change that would hold one, cut by hand
    let one = Change { op: Op::Enrol { key: Key { id: &[1], ..key } }, ..longest };
    let mut b = bytes(&one);
    assert!(decode(&b).is_some());
    let at = b.len() - 1 - 64 - 2; // length, id, public key, kind
    assert_eq!(b[at..at + 2], [1, 1]);
    b[at] = 0;
    b.remove(at + 1);
    assert!(decode(&b).is_none());
}

/// A loan of the admin role leaves nothing behind: no second self, no taken-over colleague, no lasting role.
#[test]
fn nothing_outlives_a_loan() {
    let (mut w, _, _, cid) = office();
    let until = T0 + HOUR;
    w.go(By::Owner, Op::Lend { user: 5, role: Role::Admin, until }).unwrap();
    let k = *invite(90).pk;
    for op in [
        Op::Invite { role: Role::Viewer, key: k, until },
        Op::Invite { role: Role::Responder, key: k, until },
        Op::Recover { user: 3, key: k, until },
        Op::SetRole { user: 3, role: Role::Responder },
        Op::SetRole { user: 3, role: Role::Viewer },
        Op::Lend { user: 3, role: Role::Responder, until },
    ] {
        assert_eq!(w.go(By::Key(5, &cid), op), Err(Refused::NotAllowed), "{op:?}");
    }
    w.go(By::Key(5, &cid), Op::RemoveUser { user: 3 }).unwrap(); // urgent work: lock somebody out
    assert_eq!(w.log.role(5, until), Some(Role::Viewer));
}

/// One change from a wrong clock, years ahead, must not close the chain for ever.
#[test]
fn a_wrong_clock() {
    let (mut w, ana, bob, _) = office();
    let by = || By::Key(1, &ana);
    let far = T0 + 10 * 365 * 24 * HOUR;
    // an admin cannot: not a second later than this after the change before
    let quiet = w.log.last() + QUIET_SECS;
    for now in [far, quiet + 1] {
        w.now = now;
        assert_eq!(w.go(by(), Op::Review), Err(Refused::Ahead));
    }
    let mut late = office().0;
    late.now = quiet;
    late.go(by(), Op::Review).unwrap(); // late, but the list can still be confirmed
    // the owner key can, also by mistake
    w.now = far;
    w.go(By::Owner, Op::SetRole { user: 1, role: Role::Admin }).unwrap();
    w.go(by(), Op::Review).unwrap(); // by that clock nobody was confirmed for years
    w.go(by(), Op::Lend { user: 3, role: Role::Responder, until: far + HOUR }).unwrap();
    w.go(by(), Op::Invite { role: Role::Viewer, key: *invite(91).pk, until: far + HOUR }).unwrap();
    w.now = T0 + 60;
    assert_eq!(w.go(by(), Op::RemoveUser { user: 5 }), Err(Refused::Time));
    assert_eq!(w.role(3), Some(Role::Responder)); // the danger: a loan for ten years
    w.go(By::Owner, Op::SetRole { user: 5, role: Role::Viewer }).unwrap();
    assert_eq!(w.role(3), Some(Role::Analyst));
    let dan = pk(43, true);
    assert_eq!(w.go(By::Enrol(10, 91, &dan), Op::Enrol { key: dan.key() }), Err(Refused::NotAllowed));
    w.go(by(), Op::RemoveUser { user: 5 }).unwrap();
    w.go(By::Key(3, &bob), Op::AddKey { key: pk(44, false).key() }).unwrap();
    assert!(load(&w.records, w.log.memory()).unwrap().is_current());
    // what still has a sensible end stays, also when the owner key steps back a little
    w.go(by(), Op::Lend { user: 3, role: Role::Responder, until: w.now + MAX_LEND_SECS }).unwrap();
    w.go(by(), Op::Invite { role: Role::Viewer, key: *invite(92).pk, until: w.now + MAX_INVITE_SECS }).unwrap();
    let invited = w.log.head().number;
    w.go(By::Owner, Op::SetRole { user: 1, role: Role::Admin }).unwrap();
    assert_eq!(w.role(3), Some(Role::Responder));
    w.go(By::Enrol(invited, 92, &dan), Op::Enrol { key: dan.key() }).unwrap();
}

/// A copied key shows when its counter does not go up, also when it signs a change instead of a sign-in.
#[test]
fn a_copied_key() {
    let (mut w, ana, ..) = office();
    let change = |w: &mut World, counter: u32, flags: u8| {
        let c = w.change(&By::Key(1, &ana), Op::Lend { user: 5, role: Role::Analyst, until: T0 + HOUR });
        let (cd, ad, sig) = ana.touch_counted(&Sha256::digest(bytes(&c)), "https://hookprobe.example", flags, counter);
        let mut out = vec![0; MAX_RECORD];
        let n = record(&bytes(&c), &Proof::Touch(Touch { credential_id: &ana.id, client_data: &cd, auth_data: &ad, signature: &sig }), &mut out).unwrap();
        out.truncate(n);
        w.put(out)
    };
    assert_eq!(change(&mut w, 7, 5), Ok(()));
    assert_eq!(w.log.credential(&ana.id).map(|(_, c)| c.counter), Some(7));
    assert_eq!(change(&mut w, 7, 5), Err(Refused::CopiedKey));
    assert_eq!(change(&mut w, 0, 5), Err(Refused::CopiedKey));
    w.log.seen(&ana.id, 20); // a sign-in in between
    w.log.seen(&ana.id, 9); // an older one that arrives late
    assert_eq!(change(&mut w, 20, 5), Err(Refused::CopiedKey));
    assert_eq!(change(&mut w, 21, 13), Err(Refused::CopiedKey)); // suddenly a key that can be synced
    assert_eq!(change(&mut w, 21, 5), Ok(()));
    let l = load(&w.records, w.log.memory()).unwrap();
    assert_eq!(l.credential(&ana.id).map(|(_, c)| c.counter), Some(21));
}

/// The owner key may take the last admin away; people may not.
#[test]
fn the_owner_and_the_last_admin() {
    for op in [Op::RemoveUser { user: 1 }, Op::SetRole { user: 1, role: Role::Viewer }] {
        let (mut w, ana, ..) = office();
        assert_eq!(w.go(By::Key(1, &ana), op), Err(Refused::LastAdmin));
        w.go(By::Owner, op).unwrap();
        assert_ne!(w.role(1), Some(Role::Admin));
    }
}

/// Losing something is complete: a new role ends a loan, a recovery ends it too, and a removed person's keys are gone.
#[test]
fn what_is_taken_is_gone() {
    let (mut w, ana, bob, cid) = office();
    let by = || By::Key(1, &ana);
    let lend = Op::Lend { user: 5, role: Role::Responder, until: T0 + HOUR };
    w.go(by(), lend).unwrap();
    w.go(by(), Op::SetRole { user: 5, role: Role::Viewer }).unwrap();
    assert_eq!(w.role(5), Some(Role::Viewer));
    w.go(by(), lend).unwrap();
    w.go(by(), Op::Recover { user: 5, key: *invite(24).pk, until: T0 + HOUR }).unwrap();
    w.go(By::Enrol(5, 24, &cid), Op::Enrol { key: cid.key() }).unwrap();
    assert_eq!(w.role(5), Some(Role::Viewer));
    assert!(w.log.credential(&bob.id).is_some());
    w.go(by(), Op::RemoveUser { user: 3 }).unwrap();
    assert!(w.log.credential(&bob.id).is_none());
    // the key itself may come back with a new invitation
    w.go(by(), Op::Invite { role: Role::Viewer, key: *invite(25).pk, until: T0 + HOUR }).unwrap();
    let new = w.log.head().number;
    w.go(By::Enrol(new, 25, &bob), Op::Enrol { key: bob.key() }).unwrap();
    assert_eq!((w.role(3), w.role(new)), (None, Some(Role::Viewer)));
}

/// A record has one form: nothing may follow the proof.
#[test]
fn nothing_behind_the_proof() {
    let (mut w, ana, ..) = office();
    let by = By::Key(1, &ana);
    let mut rec = sealed(&w.change(&by, Op::RemoveUser { user: 3 }), &by);
    rec.push(0);
    assert_eq!(w.put(rec.clone()), Err(Refused::Malformed));
    rec.pop();
    assert_eq!(w.put(rec), Ok(()));
}

/// The admin role takes two people. Everything one of them could try alone, or with somebody who does not count.
#[test]
fn the_second_person() {
    let (mut w, ana, bob, cid) = office();
    let k = *invite(70).pk;
    let until = T0 + HOUR;
    let to_admin = Op::SetRole { user: 5, role: Role::Admin };
    // Ana is the only admin: neither alone nor with somebody else, only the owner key
    for op in [to_admin, Op::Invite { role: Role::Admin, key: k, until }, Op::Lend { user: 5, role: Role::Admin, until }] {
        for by in [By::Key(1, &ana), By::Two(1, &ana, &bob), By::Two(1, &ana, &cid), By::Two(1, &ana, &ana)] {
            assert_eq!(w.go(by, op), Err(Refused::OwnerKey), "{op:?}");
        }
    }
    // somebody invited or only lent the role is not a second admin
    w.go(By::Owner, Op::Invite { role: Role::Admin, key: k, until }).unwrap();
    let dan_number = w.log.head().number;
    w.go(By::Owner, Op::Lend { user: 5, role: Role::Admin, until }).unwrap();
    assert_eq!(w.go(By::Two(1, &ana, &cid), to_admin), Err(Refused::OwnerKey));
    // Dan is one, once he has enrolled
    let dan = pk(71, true);
    w.go(By::Enrol(dan_number, 70, &dan), Op::Enrol { key: dan.key() }).unwrap();
    let mut before = World { log: w.log.clone(), now: w.now, records: vec![] };
    assert_eq!(w.go(By::Key(1, &ana), to_admin), Err(Refused::SecondPerson));
    let more = pk(72, true);
    for second in [&ana, &bob, &cid, &pk(99, true)] {
        assert_eq!(w.go(By::Two(1, &ana, second), to_admin), Err(Refused::Proof));
    }
    assert_eq!(w.go(By::Two(5, &cid, &dan), to_admin), Err(Refused::NotAllowed)); // a lent admin does not begin one
    assert_eq!(w.go(By::Two(1, &dan, &ana), to_admin), Err(Refused::Proof)); // the author's touch comes first
    w.go(By::Key(1, &ana), Op::AddKey { key: more.key() }).unwrap();
    assert_eq!(w.go(By::Two(1, &ana, &more), to_admin), Err(Refused::Proof)); // her other key is not another person
    // Dan's touch was for another change
    let c = w.change(&By::Key(1, &ana), to_admin);
    let other = w.change(&By::Key(1, &ana), Op::Invite { role: Role::Admin, key: k, until });
    let (d, d2) = (Sha256::digest(bytes(&c)), Sha256::digest(bytes(&other)));
    let (a, b) = (ana.touch(&d, "https://hookprobe.example"), dan.touch(&d2, "https://hookprobe.example"));
    let t = |k: &'static [u8], x: &'static (Vec<u8>, Vec<u8>, Vec<u8>)| Touch { credential_id: k, client_data: &x.0, auth_data: &x.1, signature: &x.2 };
    let (a, b): (&'static _, &'static _) = (Box::leak(Box::new(a)), Box::leak(Box::new(b)));
    let (ai, di): (&'static [u8], &'static [u8]) = (ana.id.clone().leak(), dan.id.clone().leak());
    let mut out = vec![0; MAX_RECORD];
    let n = record(&bytes(&c), &Proof::Two(t(ai, a), t(di, b)), &mut out).unwrap();
    assert_eq!(w.put(out[..n].to_vec()), Err(Refused::Proof));
    // together
    w.go(By::Two(1, &ana, &dan), to_admin).unwrap();
    assert_eq!(w.role(5), Some(Role::Admin));
    // Either may begin. Both keys count, so that a copy of either is noticed later
    let c = before.change(&By::Key(dan_number, &dan), to_admin);
    let d = Sha256::digest(bytes(&c));
    let (a, b) = (dan.touch_counted(&d, "https://hookprobe.example", 5, 31), ana.touch_counted(&d, "https://hookprobe.example", 5, 32));
    let (a, b): (&'static _, &'static _) = (Box::leak(Box::new(a)), Box::leak(Box::new(b)));
    let n = record(&bytes(&c), &Proof::Two(t(di, a), t(ai, b)), &mut out).unwrap();
    before.put(out[..n].to_vec()).unwrap();
    assert_eq!([di, ai].map(|id| before.log.credential(id).map(|(_, c)| c.counter)), [Some(31), Some(32)]);
    // Ana cannot make herself the only admin and go on alone
    w.go(By::Key(1, &ana), Op::RemoveUser { user: 5 }).unwrap();
    w.go(By::Key(1, &ana), Op::SetRole { user: dan_number, role: Role::Viewer }).unwrap();
    assert_eq!(w.go(By::Key(1, &ana), Op::SetRole { user: dan_number, role: Role::Admin }), Err(Refused::OwnerKey));
}

/// A family with the passkeys that their phones and computers offer, from the first person to two admins.
#[test]
fn a_family_with_any_passkey() {
    let until = T0 + HOUR;
    let (phone, laptop, theirs) = (pk(11, false), pk(12, false), pk(13, false));
    // the owner key invites, the phone enrols, the owner key makes the admin
    let mut w = World::empty();
    w.go(By::Owner, Op::Invite { role: Role::Viewer, key: *invite(21).pk, until }).unwrap();
    w.go(By::Enrol(1, 21, &phone), Op::Enrol { key: phone.key() }).unwrap();
    w.go(By::Owner, Op::SetRole { user: 1, role: Role::Admin }).unwrap();
    assert_eq!(w.role(1), Some(Role::Admin));
    // a second device, then the phone is lost
    w.go(By::Key(1, &phone), Op::AddKey { key: laptop.key() }).unwrap();
    w.go(By::Key(1, &laptop), Op::RemoveKey { user: 1, id: &phone.id }).unwrap();
    // a second person, and the owner key makes them admin as well
    w.go(By::Key(1, &laptop), Op::Invite { role: Role::Viewer, key: *invite(22).pk, until }).unwrap();
    let second = w.log.head().number;
    w.go(By::Enrol(second, 22, &theirs), Op::Enrol { key: theirs.key() }).unwrap();
    // the admin role still takes two: with any passkey nobody gives it alone
    assert_eq!(w.go(By::Key(1, &laptop), Op::SetRole { user: second, role: Role::Admin }), Err(Refused::OwnerKey));
    w.go(By::Owner, Op::SetRole { user: second, role: Role::Admin }).unwrap();
    let third = Op::Invite { role: Role::Admin, key: *invite(23).pk, until };
    assert_eq!(w.go(By::Key(1, &laptop), third), Err(Refused::SecondPerson));
    w.go(By::Two(1, &laptop, &theirs), third).unwrap();
    assert!(load(&w.records, w.log.memory()).unwrap().is_current());
}

/// For a customer who wants more or has others under them: only hardware keys for admins, and for good.
#[test]
fn hardware_keys_only() {
    let until = T0 + HOUR;
    let (phone, key, key2) = (pk(11, false), pk(13, true), pk(14, true));
    let mut w = World::empty();
    // refused before there is an admin who can go on
    assert_eq!(w.go(By::Owner, Op::HardwareOnly), Err(Refused::NeedsHardwareKey));
    w.go(By::Owner, Op::Invite { role: Role::Admin, key: *invite(21).pk, until }).unwrap();
    assert_eq!(w.go(By::Owner, Op::HardwareOnly), Err(Refused::NeedsHardwareKey));
    w.go(By::Enrol(1, 21, &phone), Op::Enrol { key: phone.key() }).unwrap();
    // refused while the admin has the other kind, alone or beside the right one
    assert_eq!(w.go(By::Key(1, &phone), Op::HardwareOnly), Err(Refused::NeedsHardwareKey));
    w.go(By::Key(1, &phone), Op::AddKey { key: key.key() }).unwrap();
    for by in [By::Key(1, &phone), By::Key(1, &key), By::Owner] {
        assert_eq!(w.go(by, Op::HardwareOnly), Err(Refused::NeedsHardwareKey));
    }
    w.go(By::Key(1, &key), Op::RemoveKey { user: 1, id: &phone.id }).unwrap();
    assert_eq!(w.log.hardware_only(), Some(false));
    let before = w.records.len();
    w.go(By::Key(1, &key), Op::HardwareOnly).unwrap();
    // a list that may be an old one does not say no
    assert_eq!((w.log.hardware_only(), load(&w.records[..before], w.log.memory()).unwrap().hardware_only()), (Some(true), None));
    // once is enough, and there is no change that takes it back
    for by in [By::Key(1, &key), By::Owner] {
        assert_eq!(w.go(by, Op::HardwareOnly), Err(Refused::NotAllowed));
    }
    assert_eq!(w.go(By::Key(1, &key), Op::AddKey { key: phone.key() }), Err(Refused::NeedsHardwareKey));
    w.go(By::Key(1, &key), Op::AddKey { key: key2.key() }).unwrap();
    // not after a second person came and went, not after a recovery, not after a restart, not after the time was set back
    w.go(By::Key(1, &key), Op::Invite { role: Role::Viewer, key: *invite(22).pk, until }).unwrap();
    let second = w.log.head().number;
    w.go(By::Key(1, &key), Op::RemoveUser { user: second }).unwrap();
    w.go(By::Owner, Op::Recover { user: 1, key: *invite(23).pk, until }).unwrap();
    w.now -= 60;
    w.go(By::Owner, Op::Recover { user: 1, key: *invite(24).pk, until }).unwrap();
    w.log = load(&w.records, w.log.memory()).unwrap();
    assert_eq!(w.log.hardware_only(), Some(true));
    assert_eq!(w.go(By::Enrol(1, 24, &phone), Op::Enrol { key: phone.key() }), Err(Refused::NeedsHardwareKey));
    // the way in stays open for the right kind
    w.go(By::Enrol(1, 24, &key), Op::Enrol { key: key.key() }).unwrap();
    assert_eq!(w.role(1), Some(Role::Admin));
    // whoever is no admin may still use a phone, and does not become one with it, not for an hour either
    w.go(By::Key(1, &key), Op::Invite { role: Role::Viewer, key: *invite(25).pk, until }).unwrap();
    let third = w.log.head().number;
    w.go(By::Enrol(third, 25, &phone), Op::Enrol { key: phone.key() }).unwrap();
    for op in [Op::SetRole { user: third, role: Role::Admin }, Op::Lend { user: third, role: Role::Admin, until: w.now + 60 }] {
        assert_eq!(w.go(By::Owner, op), Err(Refused::NeedsHardwareKey), "{op:?}");
    }
    // it cannot begin while somebody with a phone was lent the role, or is an admin who has to confirm the list first
    let (mut w, ana, ..) = office();
    w.go(By::Owner, Op::Lend { user: 3, role: Role::Admin, until }).unwrap();
    assert_eq!(w.go(By::Key(1, &ana), Op::HardwareOnly), Err(Refused::NeedsHardwareKey));
    w.now = until;
    let mut late = World { log: w.log.clone(), now: w.now, records: vec![] };
    w.go(By::Key(1, &ana), Op::HardwareOnly).unwrap();
    late.go(By::Owner, Op::SetRole { user: 3, role: Role::Admin }).unwrap();
    late.now += REVIEW_SECS;
    assert_eq!(late.go(By::Owner, Op::HardwareOnly), Err(Refused::NeedsHardwareKey));
}

/// The owner key may have been copied: a new one takes its place, by the old one, the new one and an admin together.
#[test]
fn a_new_owner_key() {
    // the first owner key has the seed 1, as `owner()`
    let (mut w, ana, bob, cid) = office();
    let new = Op::NewOwner { key: *invite(2).pk };
    // the owner key alone, an admin alone, two admins: not enough
    assert_eq!(w.go(By::Owner, new), Err(Refused::Proof));
    assert_eq!(w.go(By::Key(1, &ana), new), Err(Refused::NotAllowed));
    // each of the three has to be right: the old key, the new key, a permanent admin
    for by in [By::NewOwner(3, 2, &ana), By::NewOwner(1, 3, &ana), By::NewOwner(2, 1, &ana), By::NewOwner(1, 2, &bob), By::NewOwner(1, 2, &pk(99, true))] {
        assert_eq!(w.go(by, new), Err(Refused::Proof));
    }
    w.go(By::Owner, Op::Lend { user: 5, role: Role::Admin, until: T0 + HOUR }).unwrap();
    assert_eq!(w.go(By::NewOwner(1, 2, &cid), new), Err(Refused::Proof));
    // the same key again is no new one, and this proof is for nothing else
    assert_eq!(w.go(By::NewOwner(1, 1, &ana), Op::NewOwner { key: *owner().pk }), Err(Refused::NotAllowed));
    assert_eq!(w.go(By::NewOwner(1, 2, &ana), Op::RemoveUser { user: 3 }), Err(Refused::Proof));
    // an admin who has to confirm the list first cannot approve it
    let mut late = World { log: w.log.clone(), now: T0 + REVIEW_SECS, records: vec![] };
    assert_eq!(late.go(By::NewOwner(1, 2, &ana), new), Err(Refused::NotEnrolled));
    assert_eq!(w.log.owner(), Some(&*owner().pk));
    w.go(By::NewOwner(1, 2, &ana), new).unwrap();
    assert_eq!(w.log.owner(), Some(&*invite(2).pk));
    // from now on the old one is worth nothing, not for a change and not for the end of the chain
    let text = b"HQIDEND1 and so on";
    let signs = |w: &World, n: u8| w.log.owner_signed(text, &invite(n).sk.sign(text, None));
    assert_eq!((signs(&w, 1), signs(&w, 2)), (false, true));
    assert_eq!(w.go(By::Owner, Op::RemoveUser { user: 3 }), Err(Refused::Proof));
    assert_eq!(w.go(By::NewOwner(1, 3, &ana), Op::NewOwner { key: *invite(3).pk }), Err(Refused::Proof));
    // the new one does everything the old one did
    let c = w.change(&By::Owner, Op::RemoveUser { user: 3 });
    let raw = bytes(&c);
    let mut rec = vec![0; MAX_RECORD];
    let n = record(&raw, &Proof::Owner(*invite(2).sk.sign(&raw, None)), &mut rec).unwrap();
    rec.truncate(n);
    w.put(rec).unwrap();
    w.go(By::NewOwner(2, 3, &ana), Op::NewOwner { key: *invite(3).pk }).unwrap();
    // the chain is still read from the first owner key, and from no other
    let l = load(&w.records, w.log.memory()).unwrap();
    assert_eq!((l.is_current(), l.owner()), (true, Some(&*invite(3).pk)));
    let mut other: Chain = Log::new(T, *invite(3).pk);
    assert_eq!((other.remember(w.log.memory()), other.owner()), ((), None));
    let site = Site { origin: "https://hookprobe.example", rp_id_hash: &rp() };
    assert_eq!(other.apply(&w.records[0], &site).map(|_| ()), Err(Refused::Proof));
}

/// The owner key is lost. An admin gets another one: slowly, and everybody who may can stop it.
#[test]
fn a_lost_owner_key() {
    let (mut w, ana, bob, cid) = office();
    let at = |w: &World, now: u64| World { log: w.log.clone(), now, records: vec![] };
    let (ask, new) = (Op::AskOwner { key: *invite(2).pk }, Op::NewOwner { key: *invite(2).pk });
    assert_eq!(w.go(By::Key(1, &ana), Op::KeepOwner), Err(Refused::NotAllowed));
    assert_eq!(w.go(By::Enrol(1, 2, &ana), new), Err(Refused::NotAllowed)); // not without asking
    assert_eq!(w.go(By::Key(1, &ana), Op::AskOwner { key: *owner().pk }), Err(Refused::NotAllowed));
    w.go(By::Key(1, &ana), ask).unwrap();
    assert_eq!(w.log.owner_asked(w.now), Some(OwnerAsked { key: *invite(2).pk, by: 1, time: T0 }));
    assert_eq!(w.go(By::Key(1, &ana), Op::AskOwner { key: *invite(3).pk }), Err(Refused::NotAllowed)); // one at a time
    assert_eq!(w.log.owner(), Some(&*owner().pk)); // the old one counts until then

    let ready = T0 + OWNER_WAIT_SECS;
    let end = ready + OWNER_FINISH_SECS;
    for (now, want) in [(T0, Err(Refused::Until)), (ready - 1, Err(Refused::Until)), (ready, Ok(())), (end - 1, Ok(())), (end, Err(Refused::Until))] {
        assert_eq!(at(&w, now).go(By::Enrol(1, 2, &ana), new), want, "{}", now - T0);
        assert_eq!(w.log.owner_asked(now).is_some(), now < end);
    }
    at(&w, end).go(By::Key(1, &ana), ask).unwrap(); // it was forgotten: from the start

    // each of the two proofs, and nobody else
    let mut late = at(&w, ready);
    assert_eq!(late.go(By::Key(1, &ana), new), Err(Refused::Proof));
    assert_eq!(late.go(By::Enrol(1, 3, &ana), new), Err(Refused::Proof));
    assert_eq!(late.go(By::Enrol(1, 2, &cid), new), Err(Refused::Proof));
    assert_eq!(late.go(By::Enrol(3, 2, &bob), new), Err(Refused::NotAllowed));
    assert_eq!(late.go(By::Enrol(1, 3, &ana), Op::NewOwner { key: *invite(3).pk }), Err(Refused::NotAllowed));
    assert_eq!(late.go(By::Two(1, &ana, &cid), new), Err(Refused::Proof));

    // stopped on the last day: by an admin, by the old key, by anything the old key signs, by "hardware keys only"
    let stops = [(By::Key(1, &ana), Op::KeepOwner), (By::Owner, Op::KeepOwner), (By::Owner, Op::RemoveUser { user: 5 }), (By::Key(1, &ana), Op::HardwareOnly)];
    for (by, op) in stops {
        let mut s = at(&w, ready - 1);
        s.go(by, op).unwrap();
        s.now = ready;
        assert_eq!(s.log.owner_asked(ready), None, "{op:?}");
        assert_eq!(s.go(By::Enrol(1, 2, &ana), new), Err(Refused::NotAllowed), "{op:?}");
        assert_eq!(s.go(By::Key(1, &ana), ask).is_ok(), op != Op::HardwareOnly);
    }
    for (user, key) in [(3, &bob), (5, &cid)] {
        assert_eq!(at(&w, ready).go(By::Key(user, key), Op::KeepOwner), Err(Refused::NotAllowed));
    }
    // other work goes on meanwhile
    w.go(By::Key(1, &ana), Op::SetRole { user: 5, role: Role::Analyst }).unwrap();
    w.now = ready;
    w.go(By::Enrol(1, 2, &ana), new).unwrap();
    assert_eq!((w.log.owner(), w.log.owner_asked(w.now)), (Some(&*invite(2).pk), None));
    assert_eq!(w.go(By::Owner, Op::RemoveUser { user: 5 }), Err(Refused::Proof));
    assert_eq!(load(&w.records, w.log.memory()).unwrap().owner(), Some(&*invite(2).pk));
}

/// The same with an admin, who could otherwise keep the other one from ever stopping them.
#[test]
fn an_admin_who_changes_something_all_the_time() {
    let (mut w, ana, bob, cid) = office();
    w.go(By::Owner, Op::SetRole { user: 5, role: Role::Admin }).unwrap();
    w.now += OWN_SECS; // what the office took is over
    let began = w.now;
    let up_and_down = [Op::SetRole { user: 3, role: Role::Viewer }, Op::SetRole { user: 3, role: Role::Analyst }];
    for i in 0..CHANGES {
        w.now += 1;
        match i % 3 {
            0 => w.go(By::Key(1, &ana), Op::Review).unwrap(),
            1 => up_and_down.map(|op| w.go(By::Key(1, &ana), op).unwrap()).into_iter().collect(), // the way down is free
            _ => w.go(By::Key(1, &ana), Op::SetRole { user: 3, role: Role::Analyst }).unwrap(),
        }
    }
    w.now = began + OWN_SECS;
    for op in [Op::Review, up_and_down[1], Op::Lend { user: 3, role: Role::Responder, until: w.now + HOUR }, Op::Invite { role: Role::Viewer, key: *invite(30).pk, until: w.now + HOUR }] {
        assert_eq!(w.go(By::Key(1, &ana), op), Err(Refused::TooOften), "{op:?}");
    }
    let copy = |w: &World| World { log: w.log.clone(), now: w.now, records: vec![] };
    // it is about them only, and they can still take away
    w.go(By::Key(5, &cid), Op::Review).unwrap();
    for op in [up_and_down[0], Op::RemoveUser { user: 3 }, Op::RemoveUser { user: 5 }] {
        copy(&w).go(By::Key(1, &ana), op).unwrap();
    }
    copy(&w).go(By::Key(3, &bob), Op::AddKey { key: pk(70, false).key() }).unwrap();
    assert_eq!(load(&w.records, w.log.memory()).unwrap().head(), w.log.head());
    w.now += 1;
    w.go(By::Key(1, &ana), Op::Review).unwrap();
}

/// What somebody made does not outlive their right to make it.
#[test]
fn invitations_end_with_whoever_made_them() {
    let until = T0 + HOUR;
    let (mut w, ana, _, cid) = office();
    w.go(By::Owner, Op::SetRole { user: 5, role: Role::Admin }).unwrap();
    let copy = |w: &World| World { log: w.log.clone(), now: w.now, records: vec![] };
    let comes = |w: &World, user, i| copy(w).go(By::Enrol(user, i, &pk(90, true)), Op::Enrol { key: pk(90, true).key() });
    let invited = |w: &mut World, by, i| {
        w.go(by, Op::Invite { role: Role::Viewer, key: *invite(i).pk, until }).unwrap();
        w.log.head().number
    };
    let (by_ana, by_cid, by_owner) = (invited(&mut w, By::Key(1, &ana), 31), invited(&mut w, By::Key(5, &cid), 32), invited(&mut w, By::Owner, 33));
    let all = |w: &World| [comes(w, by_ana, 31), comes(w, by_cid, 32), comes(w, by_owner, 33)].map(|r| r.is_ok());
    assert_eq!(all(&w), [true; 3]);
    let gone = [(By::Key(5, &cid), Op::RemoveUser { user: 1 }), (By::Key(5, &cid), Op::SetRole { user: 1, role: Role::Viewer }), (By::Owner, Op::Recover { user: 1, key: *invite(34).pk, until })];
    for (by, op) in gone {
        let mut s = copy(&w);
        s.go(by, op).unwrap();
        assert_eq!(all(&s), [false, true, true], "{op:?}");
    }
    // a copied owner key leaves nothing behind either
    w.go(By::NewOwner(1, 2, &ana), Op::NewOwner { key: *invite(2).pk }).unwrap();
    assert_eq!(all(&w), [true, true, false]);
}

/// Whoever the owner key lets in again goes first for ten minutes, but nobody who is only invited.
#[test]
fn let_in_again() {
    let (mut w, ..) = office();
    let until = T0 + HOUR;
    w.go(By::Owner, Op::Invite { role: Role::Viewer, key: *invite(31).pk, until }).unwrap();
    assert_eq!(w.log.let_in(w.now), None);
    w.go(By::Owner, Op::Recover { user: 1, key: *invite(32).pk, until }).unwrap();
    assert_eq!([0, LET_IN_SECS - 1, LET_IN_SECS].map(|s| w.log.let_in(w.now + s)), [Some(1), Some(1), None]);
    let ana = pk(33, true);
    w.go(By::Enrol(1, 32, &ana), Op::Enrol { key: ana.key() }).unwrap();
    assert_eq!(w.log.let_in(w.now), None);
}

/// Whom the owner key lets in: the first person, and after them the next admin who is really there.
#[test]
fn the_way_back() {
    let mut w = World::empty();
    assert_eq!(w.log.way_back(), None);
    let (until, ana, eva) = (T0 + HOUR, pk(11, true), pk(12, true));
    let invite_admin = |i: u8| Op::Invite { role: Role::Admin, key: *invite(i).pk, until };
    w.go(By::Owner, invite_admin(21)).unwrap();
    assert_eq!(w.log.way_back(), Some(1)); // nobody else is there
    w.go(By::Enrol(1, 21, &ana), Op::Enrol { key: ana.key() }).unwrap();
    w.go(By::Owner, invite_admin(22)).unwrap(); // 3 never comes
    w.go(By::Owner, invite_admin(23)).unwrap();
    w.go(By::Enrol(4, 23, &eva), Op::Enrol { key: eva.key() }).unwrap();
    assert_eq!(w.log.way_back(), Some(1));
    // while the first person has lost their passkeys it is still them
    let copy = |w: &World| World { log: w.log.clone(), now: w.now, records: vec![] };
    let mut lost = copy(&w);
    lost.go(By::Owner, Op::Recover { user: 1, key: *invite(24).pk, until }).unwrap();
    assert_eq!(lost.log.way_back(), Some(1));
    for op in [Op::RemoveUser { user: 1 }, Op::SetRole { user: 1, role: Role::Viewer }] {
        let mut s = copy(&w);
        s.go(By::Key(4, &eva), op).unwrap();
        assert_eq!(s.log.way_back(), Some(4), "{op:?}");
    }
    // not from a list that may be an old one
    assert_eq!(load(&w.records[..1], w.log.memory()).unwrap().way_back(), None);
}

/// The same with two admins: it takes both, and one cannot get rid of the other first.
#[test]
fn a_lost_owner_key_with_two_admins() {
    let (mut w, ana, _, cid) = office();
    let ask = Op::AskOwner { key: *invite(2).pk };
    let new = Op::NewOwner { key: *invite(2).pk };
    w.go(By::Owner, Op::SetRole { user: 5, role: Role::Admin }).unwrap();
    let copy = |w: &World| World { log: w.log.clone(), now: w.now, records: vec![] };
    assert_eq!(w.go(By::Key(1, &ana), ask), Err(Refused::SecondPerson));
    // without the other one it takes thirty days more, however they went
    for op in [Op::RemoveUser { user: 5 }, Op::SetRole { user: 5, role: Role::Viewer }] {
        let mut alone = copy(&w);
        alone.now += HOUR;
        alone.go(By::Key(1, &ana), op).unwrap();
        alone.now += OWNER_WAIT_SECS - 1;
        assert_eq!(alone.go(By::Key(1, &ana), ask), Err(Refused::Until), "{op:?}");
        alone.now += 1;
        alone.go(By::Key(1, &ana), ask).unwrap();
    }
    // nor by waiting until the other one has to confirm the list, while one's own role was given again
    let mut later = copy(&w);
    later.now += OWNER_WAIT_SECS;
    later.go(By::Key(1, &ana), Op::SetRole { user: 1, role: Role::Admin }).unwrap();
    later.now = w.now + REVIEW_SECS;
    assert_eq!(later.go(By::Key(1, &ana), ask), Err(Refused::OwnerKey));
    later.go(By::Key(1, &ana), Op::Review).unwrap();
    assert_eq!(later.go(By::Key(1, &ana), ask), Err(Refused::SecondPerson));
    later.go(By::Two(1, &ana, &cid), ask).unwrap();

    w.go(By::Two(1, &ana, &cid), ask).unwrap();
    // the other one stops it, or removes who asked
    for op in [Op::KeepOwner, Op::RemoveUser { user: 1 }, Op::SetRole { user: 1, role: Role::Viewer }] {
        let mut s = copy(&w);
        s.go(By::Key(5, &cid), op).unwrap();
        assert_eq!(s.log.owner_asked(s.now), None, "{op:?}");
    }
    // who asked cannot silence the other one: whatever they take from them ends it, and it cannot begin again for as long
    w.go(By::Key(5, &cid), Op::AddKey { key: pk(41, true).key() }).unwrap();
    for op in [Op::RemoveUser { user: 5 }, Op::SetRole { user: 5, role: Role::Viewer }, Op::RemoveKey { user: 5, id: &cid.id }] {
        let mut s = copy(&w);
        s.now += 5 * 24 * HOUR;
        s.go(By::Key(1, &ana), op).unwrap();
        assert_eq!(s.log.owner_asked(s.now), None, "{op:?}");
        assert_eq!(s.go(By::Key(1, &ana), ask), Err(Refused::Until), "{op:?}");
        s.now = w.now + OWNER_WAIT_SECS;
        assert_eq!(s.go(By::Enrol(1, 2, &ana), new), Err(Refused::NotAllowed), "{op:?}");
    }
    // one's own passkeys are one's own matter
    let mut own = copy(&w);
    own.go(By::Key(5, &cid), Op::RemoveKey { user: 5, id: &pk(41, true).id }).unwrap();
    assert!(own.log.owner_asked(own.now).is_some());
    // unless it is a passkey of whoever asked: they may have found a strange one, and then the request is none of theirs
    let extra = pk(42, true);
    own.go(By::Key(1, &ana), Op::AddKey { key: extra.key() }).unwrap();
    assert!(own.log.owner_asked(own.now).is_some());
    own.go(By::Key(1, &ana), Op::RemoveKey { user: 1, id: &extra.id }).unwrap();
    assert_eq!(own.log.owner_asked(own.now), None);
    own.go(By::Two(1, &ana, &cid), ask).unwrap(); // it may begin again at once
    // whoever of the two is there finishes it
    w.now += OWNER_WAIT_SECS;
    copy(&w).go(By::Enrol(5, 2, &cid), new).unwrap();
    // she signs in while the store is slow, and the record stays good
    let site = Site { origin: "https://hookprobe.example", rp_id_hash: &rp() };
    let (mut slow, by) = (w.log.clone(), By::Enrol(1, 2, &ana));
    let change = w.change(&by, new);
    let record = sealed(&change, &by);
    slow.accept(&record, &site).unwrap();
    slow.announce(&bytes(&change));
    slow.seen(&ana.id, 900);
    slow.apply(&record, &site).unwrap();
    assert_eq!(slow.owner(), Some(&*invite(2).pk));
    w.go(By::Enrol(1, 2, &ana), new).unwrap();
}

/// Every bit of the record that replaces the owner key counts.
#[test]
fn a_new_owner_key_bit_by_bit() {
    let (w, ana, ..) = office();
    let by = By::NewOwner(1, 2, &ana);
    let rec = sealed(&w.change(&by, Op::NewOwner { key: *invite(2).pk }), &by);
    let site = Site { origin: "https://hookprobe.example", rp_id_hash: &rp() };
    assert!(w.log.check(&rec, &site).is_ok());
    // the authenticator's flags for "backed up" are signed as well, so there is no bit that may differ
    for i in 0..rec.len() * 8 {
        let mut r = rec.clone();
        r[i / 8] ^= 1 << (i % 8);
        assert!(w.log.check(&r, &site).is_err(), "bit {i}");
    }
    for n in 0..rec.len() {
        assert!(w.log.check(&rec[..n], &site).is_err(), "cut at {n}");
    }
}

/// A version that does not know a kind of change stops there. It must not skip it: it could be the one that forbids something.
#[test]
fn an_unknown_change_is_not_skipped() {
    let (mut w, ana, ..) = office();
    let mut raw = bytes(&w.change(&By::Owner, Op::Review));
    *raw.last_mut().unwrap() = 14; // properly signed, by a newer version
    let mut newer = vec![0; MAX_RECORD];
    let n = record(&raw, &Proof::Owner(*owner().sk.sign(&raw, None)), &mut newer).unwrap();
    newer.truncate(n);
    assert_eq!(w.put(newer.clone()), Err(Refused::Malformed));
    // what stands behind it is not taken either, and nobody signs in with half a chain
    let head = Head { number: w.log.head().number + 1, digest: Sha256::digest(&raw).into() };
    let next = Change { number: head.number + 1, previous: head.digest, ..w.change(&By::Key(1, &ana), Op::Review) };
    let behind = sealed(&next, &By::Key(1, &ana));
    let mut l: Chain = Log::new(T, *owner().pk);
    l.remember(Memory { head: Head { number: next.number, digest: Sha256::digest(bytes(&next)).into() }, next: None });
    let site = Site { origin: "https://hookprobe.example", rp_id_hash: &rp() };
    for r in &w.records {
        l.apply(r, &site).unwrap();
    }
    assert_eq!(l.apply(&newer, &site).map(|_| ()), Err(Refused::Malformed));
    assert_eq!(l.apply(&behind, &site).map(|_| ()), Err(Refused::Order));
    assert!(!l.is_current() && l.role(1, T0).is_none() && l.credential(&ana.id).is_none());
}

/// Every 90 days an admin confirms the list, or the roles end.
#[test]
fn roles_that_nobody_confirms() {
    let (mut w, ana, bob, cid) = office();
    assert_eq!([1, 3, 5].map(|u| w.log.confirmed(u)), [Some(T0); 3]);
    let last = T0 + REVIEW_SECS;
    assert_eq!([1, 3, 5].map(|u| w.log.role(u, last - 1)), [Some(Role::Admin), Some(Role::Analyst), Some(Role::Viewer)]);
    assert_eq!([1, 3, 5].map(|u| w.log.role(u, last)), [Some(Role::Viewer), None, None]);
    // given again counts as confirmed, for that person only; a loan does not
    w.now = last - 10;
    w.go(By::Key(1, &ana), Op::SetRole { user: 5, role: Role::Viewer }).unwrap();
    w.go(By::Key(1, &ana), Op::Lend { user: 3, role: Role::Responder, until: last + 60 }).unwrap();
    assert_eq!([1, 3, 5].map(|u| w.log.role(u, last - 1)), [Some(Role::Admin), Some(Role::Responder), Some(Role::Viewer)]);
    w.now = last;
    assert_eq!([1, 3, 5].map(|u| w.role(u)), [Some(Role::Viewer), None, Some(Role::Viewer)]);
    // too late: nobody unconfirmed does anything, not even to their own keys. An admin confirms, and goes on
    let more = pk(90, true);
    assert_eq!(w.go(By::Key(3, &bob), Op::AddKey { key: more.key() }), Err(Refused::NotAllowed));
    assert_eq!(w.go(By::Key(3, &bob), Op::Review), Err(Refused::NotAllowed));
    assert_eq!(w.go(By::Key(5, &cid), Op::Review), Err(Refused::NotAllowed));
    for op in [Op::AddKey { key: more.key() }, Op::SetRole { user: 1, role: Role::Admin }, Op::SetRole { user: 3, role: Role::Viewer }, Op::RemoveUser { user: 3 }] {
        assert_eq!(w.go(By::Key(1, &ana), op), Err(Refused::NotAllowed), "{op:?}");
    }
    w.go(By::Key(1, &ana), Op::Review).unwrap();
    assert_eq!([1, 3, 5].map(|u| w.role(u)), [Some(Role::Admin), Some(Role::Responder), Some(Role::Viewer)]);
    assert_eq!([1, 3, 5].map(|u| w.log.confirmed(u)), [Some(last); 3]);
    // a recovery is a confirmation as well: an admin has just looked at this person
    w.now = last + REVIEW_SECS - 1;
    w.go(By::Key(1, &ana), Op::Recover { user: 5, key: *invite(24).pk, until: w.now + 60 }).unwrap();
    w.now += 1;
    let cid2 = pk(16, true);
    w.go(By::Enrol(5, 24, &cid2), Op::Enrol { key: cid2.key() }).unwrap();
    assert_eq!(w.role(5), Some(Role::Viewer));
    // confirmed with a clock months ahead, then the owner key sets the time right: it counts from the right time
    w.now = last + 3 * REVIEW_SECS;
    w.go(By::Key(1, &ana), Op::Review).unwrap();
    w.now = last + REVIEW_SECS + 60;
    let now = w.now;
    w.go(By::Owner, Op::SetRole { user: 3, role: Role::Analyst }).unwrap();
    assert_eq!([1, 3, 5].map(|u| w.log.confirmed(u)), [Some(now); 3]);
    // and it is the same after loading
    let l = load(&w.records, w.log.memory()).unwrap();
    assert_eq!([1, 3, 5].map(|u| l.confirmed(u)), [Some(now); 3]);
}
