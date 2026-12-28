// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The node and the owner against a device that is let in and turns on them.
//!
//! `lying.rs` is the node that lies. Here the node is honest and one of the owner's own devices is not: a
//! laptop with ransomware, with its keys, its sessions and the whole client; and a device that sends commands
//! it has no right to, or no meaning. Real sockets, sessions and sealed files; the node is test code around
//! the real command core and engine.
use hsp_client::msg;
use hsp_core::{Rights, Volume};
use hsp_measure::Shell;
use hsp_sync::members::{admit, enrol, join, link_object, list, overwrite, remove_at_node, repair, request, revoke, AtNode, CHECKPOINTS, KEYRING, LINKS, ROSTER};
use hsp_sync::{check, check_with, drop_snapshot, init, pull, push, restore, set_limit, set_schedule, snapshot, snapshots};
use std::collections::{BTreeMap, HashSet};

mod served;
use served::common::Grant;
use served::{big, cfg, entropy, number_of, Dir, Served};

#[path = "../../testkit/cbor.rs"]
mod cbor;
use cbor::Val;

const DAY: u64 = 86_400;
const ALL: Rights = Rights { read: true, write: true, delete: true, status: true };
const NONE: Rights = Rights { read: false, write: false, delete: false, status: false };
const DENIED: u64 = hsp_core::code::DENIED;

/// xorshift64*: a failure names the seed that made it.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// One command as the attacker writes it: the answer's error code (0 for none), its payload and its data.
fn raw(s: &mut Shell<'_, '_>, id: &mut u64, kind: u64, namespace: u64, payload: Val, data: &[u8]) -> (u64, Val, Vec<u8>) {
    *id += 1;
    let m = Val::M(vec![(Val::U(0), Val::U(1)), (Val::U(1), Val::U(kind)), (Val::U(2), Val::U(*id)), (Val::U(3), Val::U(namespace)), (Val::U(5), payload)]).bytes();
    let (message, total, _) = s.command(&m, data).expect("the node answers");
    let mut v = Val::read(&s.answer[..message]).expect("an answer reads");
    let error = v.at(7).and_then(|e| e.at(0)).and_then(|c| c.uint()).unwrap_or(0);
    (error, v.at(5).cloned().unwrap_or(Val::Null), s.answer[message..total].to_vec())
}

fn map(fields: &[(u64, Val)]) -> Val {
    Val::M(fields.iter().map(|(k, v)| (Val::U(*k), v.clone())).collect())
}

/// The files under a folder with their bytes.
fn tree(d: &Dir) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(&d.0).unwrap().flatten().filter(|e| e.file_type().unwrap().is_file()).map(|e| (e.file_name().into_string().unwrap(), std::fs::read(e.path()).unwrap())).collect()
}

#[test]
fn ransomware_with_a_members_keys_loses_to_the_owner_and_every_file_comes_back() {
    let start = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let node = Served::start_with(Volume { snapshot: true, owner: true }, Some(start));
    // The owner's device is the first. The others have every right a device has, and not the owner's.
    let member = |d| Grant { device: number_of(d), rights: vec![(1, ALL)], volume: Volume { snapshot: true, owner: false } };
    *node.grants.lock().unwrap() = vec![member(2), member(3)];
    let (a, b, c, folder) = (Dir::new("rw-a"), Dir::new("rw-b"), Dir::new("rw-c"), Dir::new("rw-folder"));
    let mut r = Rng(0x7a11);
    init(&a.0, &mut entropy()).unwrap();
    for i in 0..60 {
        let n = [40, 900, 5_000, 30_000, 120_000][r.below(5)] + r.below(40);
        folder.write(&format!("file-{i:02}.doc"), &r.bytes(n));
    }
    folder.write("film.bin", &big());
    folder.write("empty.txt", b"");
    let good = tree(&folder);
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    node.run(|s| enrol(s, &cfg(&a.0), &mut entropy())).ok().unwrap();
    let mut prints = vec![];
    for (paired, state) in [(2, &b), (3, &c)] {
        let (keys, print) = request(&state.0, &mut entropy()).unwrap();
        node.run(|s| admit(s, &cfg(&a.0), &keys, &print, &mut entropy())).unwrap();
        node.run_as(paired, 60_000, |s| join(s, &cfg(&state.0))).unwrap().unwrap();
        prints.push(print);
    }
    // The node's own snapshots: daily, 30 kept, locked 30 days. One is taken the next day.
    node.run(|s| set_schedule(s, &cfg(&a.0), DAY, 30, 30 * DAY)).unwrap();
    node.at(start + DAY);
    let kept = node.run(|s| snapshots(s, &cfg(&a.0))).unwrap();
    assert_eq!(kept.len(), 1, "{kept:?}");
    let safe = kept[0].number;
    // The owner's device looked once since the others joined, so it has read their numbers.
    // (The node's clock is a day ahead of this computer's here, so its schedule reads as odd.)
    let seen = node.run(|s| check(s, &cfg(&a.0), false)).unwrap();
    assert!(seen.records.is_none() && seen.withheld == 0 && seen.behind.is_none(), "{seen:?}");

    // The third device turns. It fetches everything, then writes over every file, three days in a row, and
    // removes every other one.
    let ruined = Dir::new("rw-ruined");
    node.run_as(3, 60_000, |s| pull(s, &cfg(&c.0), &ruined.0)).unwrap().unwrap();
    assert!(tree(&ruined) == good, "a member reads what the family stored");
    let as_bad = |f: &mut dyn FnMut(&mut Shell<'_, '_>)| node.run_as(3, 60_000, f).expect("it has its session");
    let mut id = 1 << 40;
    // What it stored first it can only write over by number: its own state stored none of these files.
    for day in 2..5u64 {
        as_bad(&mut |s| {
            for (object, name) in (1..).zip(good.keys()) {
                let bytes = r.bytes(good[name].len().min(60_000) + 1);
                let _ = overwrite(s, &cfg(&c.0), object, &bytes);
            }
        });
        node.at(start + day * DAY);
    }
    as_bad(&mut |s| {
        let mut left = vec![];
        let mut cursor = Val::U(0);
        while cursor != Val::Null {
            let (error, mut p, _) = raw(s, &mut id, msg::LIST_OBJECTS, 1, map(&[(0, cursor.clone()), (1, Val::U(8))]), &[]);
            assert_eq!(error, 0);
            if let Some(Val::A(l)) = p.at(0) {
                left.extend(l.iter().map(|e| if let Val::A(e) = e { (e[0].clone(), e[1].clone()) } else { panic!() }));
            }
            cursor = p.at(1).unwrap().clone();
        }
        assert!(left.len() > 60);
        for (object, generation) in left.iter().step_by(2) {
            let (error, ..) = raw(s, &mut id, msg::DELETE_OBJECT, 1, map(&[(0, object.clone()), (1, generation.clone())]), &[]);
            assert!(error == 0 || matches!(object, Val::U(o) if *o != u64::from(link_object(number_of(3)))), "{object:?}: {error}");
        }
    });
    // Then the way back: the node's snapshot, its number, its schedule, the limit, the owner's device.
    let bad = cfg(&c.0);
    as_bad(&mut |s| {
        let why = drop_snapshot(s, &bad, safe).unwrap_err();
        assert!(why.contains("locked until"), "{why}");
        assert!(set_schedule(s, &bad, 7 * DAY, 2, 0).is_err() && set_limit(s, &bad, 1).is_err());
        assert!(restore(s, &bad, safe, &mut entropy()).is_err());
        for (kind, payload) in [
            (msg::SET_SCHEDULE, map(&[(0, Val::U(7 * DAY)), (1, Val::U(2)), (2, Val::U(14 * DAY))])),
            (msg::SET_QUOTA, map(&[(0, Val::U(1))])),
            (msg::RESTORE_SNAPSHOT, map(&[(0, Val::U(u64::from(safe)))])),
            (msg::REMOVE_DEVICE, map(&[(0, Val::U(number_of(1)))])),
            (msg::REMOVE_DEVICE, map(&[(0, Val::U(number_of(2)))])),
            (msg::CREATE_SNAPSHOT, map(&[(0, Val::U(u64::from(safe))), (1, Val::U(0)), (2, Val::B(vec![]))])),
        ] {
            assert_eq!(raw(s, &mut id, kind, 1, payload, &[]).0, DENIED, "{kind:#x}");
        }
        // Every number a device can take, locked as long as a device can lock.
        for n in 0..32 {
            let _ = snapshot(s, &bad, n, 30);
        }
        // And the shell's records, and its own statement of its number, so that nobody can name it.
        for record in [ROSTER, KEYRING, LINKS, CHECKPOINTS] {
            let _ = overwrite(s, &bad, record, &[0x5a; 300]);
        }
        let _ = overwrite(s, &bad, link_object(number_of(3)), &[0x5a; 300]);
    });
    // Last, junk until the node takes no more.
    let junk = r.bytes(1_000_000);
    let mut stored = 0;
    as_bad(&mut |s| {
        for o in 5000.. {
            match overwrite(s, &bad, o, &junk) {
                Ok(()) => stored += 1,
                Err(e) => {
                    println!("junk ends after {stored}: {e}");
                    break;
                }
            }
        }
    });
    assert!(stored > 0);

    // The owner, on their own device, while the other still has its session: what is wrong is said, and the
    // device can be named and put out although it wrote over everything that names it.
    let ca = cfg(&a.0);
    let seen = node.run(|s| check(s, &ca, false)).expect("a check says what is wrong, whatever was written over");
    assert!(seen.open() > 30 && seen.records.is_some(), "{seen:?}");
    let members = node.run(|s| list(s, &ca)).unwrap();
    assert!(members.iter().any(|m| m.fingerprint == prints[1] && m.at_node == Some(number_of(3))), "{members:?}");
    assert_eq!(node.run(|s| remove_at_node(s, &ca, &prints[1])), Ok(AtNode::Removed(number_of(3))));
    assert!(node.run_as(3, 60_000, |_| ()).is_none(), "it has no session any more");
    // The snapshot from before it, on a volume that is full, and the records put back with it.
    let back = node.run(|s| restore(s, &ca, safe, &mut entropy())).unwrap();
    assert!(back.repaired && back.older > 0, "{back:?}");
    assert_eq!(node.run(|s| revoke(s, &ca, &prints[1], &mut entropy())), Ok((2, 2)));
    let seen = node.run(|s| check(s, &ca, false)).unwrap();
    assert!(seen.records.is_none() && seen.withheld == 0, "{seen:?}");
    let home = Dir::new("rw-home");
    let got = node.run(|s| pull(s, &ca, &home.0)).unwrap();
    assert!(tree(&home) == good, "every file is back: {} files, refused {:?}", got.files.len(), got.refused);
    // The second device takes the step back on the owner's word, and reads what is stored from now on.
    let there = Dir::new("rw-there");
    node.run_as(2, 60_000, |s| check_with(s, &cfg(&b.0), true, true)).unwrap().unwrap();
    let got = node.run_as(2, 60_000, |s| pull(s, &cfg(&b.0), &there.0)).unwrap();
    assert!(tree(&there) == good, "{got:?}");
    folder.write("after.txt", b"written after it was put out");
    let p = node.run(|s| push(s, &ca, &folder.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), p.same, p.skipped.len()), (1, good.len(), 0), "{p:?}");
    node.run_as(2, 60_000, |s| pull(s, &cfg(&b.0), &there.0)).unwrap().unwrap();
    assert_eq!(there.read("after.txt"), b"written after it was put out");
}

#[test]
fn a_member_that_revokes_the_owners_device_and_deletes_the_records_is_still_put_out() {
    let start = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let node = Served::start_with(Volume { snapshot: true, owner: true }, Some(start));
    *node.grants.lock().unwrap() = [2, 3].map(|d| Grant { device: number_of(d), rights: vec![(1, ALL)], volume: Volume { snapshot: true, owner: false } }).to_vec();
    let (a, b, c, folder) = (Dir::new("ro-a"), Dir::new("ro-b"), Dir::new("ro-c"), Dir::new("ro-folder"));
    init(&a.0, &mut entropy()).unwrap();
    folder.write("deed.pdf", b"the deed of the house");
    let ca = cfg(&a.0);
    node.run(|s| push(s, &ca, &folder.0, &mut entropy())).unwrap();
    let mine = node.run(|s| enrol(s, &ca, &mut entropy())).ok().unwrap().fingerprint;
    let mut prints = vec![];
    for (paired, state) in [(2, &b), (3, &c)] {
        let (keys, print) = request(&state.0, &mut entropy()).unwrap();
        node.run(|s| admit(s, &ca, &keys, &print, &mut entropy())).unwrap();
        node.run_as(paired, 60_000, |s| join(s, &cfg(&state.0))).unwrap().unwrap();
        prints.push(print);
    }
    // The owner's device has read every member's number once.
    node.run(|s| check(s, &ca, false)).unwrap();
    node.run(|s| snapshot(s, &ca, 1, 1)).unwrap();
    // Any member can revoke any other: the entry is rightly signed, and the epoch after it is not the owner's.
    let bad = cfg(&c.0);
    assert_eq!(node.run_as(3, 60_000, |s| revoke(s, &bad, &mine, &mut entropy())).unwrap(), Ok((2, 2)));
    let why = node.run(|s| push(s, &ca, &folder.0, &mut entropy())).unwrap_err();
    assert!(why.contains("on the roster no longer"), "{why}");
    let seen = node.run(|s| check(s, &ca, false)).unwrap();
    assert!(seen.records.as_ref().is_some_and(|r| r.contains("no longer")), "{seen:?}");
    // The node still knows whose device has the owner's right.
    assert_eq!(node.run(|s| remove_at_node(s, &ca, &prints[1])), Ok(AtNode::Removed(number_of(3))));
    let back = node.run(|s| restore(s, &ca, 1, &mut entropy())).unwrap();
    assert!(back.repaired, "{back:?}");
    assert_eq!(node.run(|s| revoke(s, &ca, &prints[1], &mut entropy())), Ok((2, 2)));
    folder.write("new.txt", b"the owner stores again");
    assert_eq!(node.run(|s| push(s, &ca, &folder.0, &mut entropy())).unwrap().stored.len(), 1);
    let out = Dir::new("ro-out");
    node.run_as(2, 60_000, |s| check_with(s, &cfg(&b.0), true, true)).unwrap().unwrap();
    node.run_as(2, 60_000, |s| pull(s, &cfg(&b.0), &out.0)).unwrap().unwrap();
    assert_eq!(tree(&out), tree(&folder));

    // A device that read the roster while the owner's device was off it holds a head the restored roster never
    // passes through. It refuses it, says so, and comes back as a new device does.
    assert_eq!(node.run_as(2, 60_000, |s| revoke(s, &cfg(&b.0), &mine, &mut entropy())).unwrap(), Ok((1, 3)));
    let back = node.run(|s| restore(s, &ca, 1, &mut entropy())).unwrap();
    assert!(back.repaired);
    node.run_as(2, 60_000, |s| check_with(s, &cfg(&b.0), true, true)).unwrap().unwrap();
    let why = node.run_as(2, 60_000, |s| pull(s, &cfg(&b.0), &out.0)).unwrap().unwrap_err();
    assert!(why.contains("does not pass through"), "{why}");
    let again = Dir::new("ro-again");
    let (keys, print) = request(&again.0, &mut entropy()).unwrap();
    node.run(|s| admit(s, &ca, &keys, &print, &mut entropy())).unwrap();
    node.run_as(2, 60_000, |s| join(s, &cfg(&again.0))).unwrap().unwrap();
    let there = Dir::new("ro-there");
    node.run_as(2, 60_000, |s| pull(s, &cfg(&again.0), &there.0)).unwrap().unwrap();
    assert_eq!(there.read("deed.pdf"), b"the deed of the house");
}

#[test]
fn records_a_device_deleted_are_put_back_by_a_member() {
    let node = Served::start();
    let (a, b, folder) = (Dir::new("dr-a"), Dir::new("dr-b"), Dir::new("dr-folder"));
    init(&a.0, &mut entropy()).unwrap();
    let ca = cfg(&a.0);
    folder.write("one.txt", b"one");
    node.run(|s| enrol(s, &ca, &mut entropy())).ok().unwrap();
    let (keys, print) = request(&b.0, &mut entropy()).unwrap();
    node.run(|s| admit(s, &ca, &keys, &print, &mut entropy())).unwrap();
    node.run(|s| push(s, &ca, &folder.0, &mut entropy())).unwrap();
    let mut id = 1 << 40;
    node.run_as(3, 60_000, |s| {
        for record in [ROSTER, KEYRING, LINKS, CHECKPOINTS] {
            let (error, mut p, _) = raw(s, &mut id, msg::GET_OBJECT, 1, map(&[(0, Val::U(u64::from(record)))]), &[]);
            if error == 0 {
                let g = p.at(0).cloned().unwrap();
                assert_eq!(raw(s, &mut id, msg::DELETE_OBJECT, 1, map(&[(0, Val::U(u64::from(record))), (1, g)]), &[]).0, 0);
            }
        }
    })
    .unwrap();
    assert!(node.run(|s| check(s, &ca, false)).unwrap().records.is_some());
    assert_eq!(node.run(|s| repair(s, &ca, &mut entropy())), Ok((true, 3)));
    let seen = node.run(|s| check(s, &ca, false)).unwrap();
    assert_eq!((seen.open(), seen.withheld), (0, 0), "{seen:?}");
    // The device that was waiting to join finds its key.
    node.run_as(2, 60_000, |s| join(s, &cfg(&b.0))).unwrap().unwrap();
    let out = Dir::new("dr-out");
    node.run_as(2, 60_000, |s| pull(s, &cfg(&b.0), &out.0)).unwrap().unwrap();
    assert_eq!(out.read("one.txt"), b"one");
}

#[test]
fn an_object_at_the_last_number_does_not_stop_the_family_from_storing_new_files() {
    let node = Served::start();
    let (a, folder, out) = (Dir::new("ln-a"), Dir::new("ln-folder"), Dir::new("ln-out"));
    init(&a.0, &mut entropy()).unwrap();
    let ca = cfg(&a.0);
    folder.write("one.txt", b"one");
    node.run(|s| push(s, &ca, &folder.0, &mut entropy())).unwrap();
    // Stored for real, by any device that may write.
    node.run_as(3, 60_000, |s| overwrite(s, &cfg(&a.0), hsp_client::LINK_FIRST - 1, &[1; 10])).unwrap().unwrap();
    folder.write("two.txt", b"two");
    folder.write("three.txt", b"three");
    let p = node.run(|s| push(s, &ca, &folder.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), p.skipped.len()), (2, 0), "{p:?}");
    node.run(|s| pull(s, &ca, &out.0)).unwrap();
    assert_eq!(tree(&out), tree(&folder));
}

/// What a command needs, from the specification's table and not from the node's code.
fn allowed(kind: u64, r: Rights, v: Volume) -> bool {
    match kind {
        msg::LIST_OBJECTS | msg::GET_OBJECT | msg::VERIFY_OBJECT => r.read,
        msg::BEGIN_PUT | msg::PUT_CHUNK | msg::COMMIT_OBJECT | msg::RESUME_TRANSFER | msg::ABORT_TRANSFER => r.write,
        msg::DELETE_OBJECT => r.delete,
        msg::GET_STORAGE_STATUS => r.status,
        msg::SET_QUOTA | msg::SET_SCHEDULE | msg::REMOVE_DEVICE | msg::RESTORE_SNAPSHOT => v.owner,
        msg::CREATE_SNAPSHOT | msg::DELETE_SNAPSHOT => v.snapshot,
        msg::LIST_SNAPSHOTS => r.read || v.snapshot || v.owner,
        _ => unreachable!(),
    }
}

const KINDS: [u64; 17] = [
    msg::LIST_OBJECTS, msg::BEGIN_PUT, msg::PUT_CHUNK, msg::COMMIT_OBJECT, msg::RESUME_TRANSFER, msg::ABORT_TRANSFER, msg::GET_OBJECT, msg::DELETE_OBJECT, msg::VERIFY_OBJECT,
    msg::GET_STORAGE_STATUS, msg::SET_QUOTA, msg::SET_SCHEDULE, msg::REMOVE_DEVICE, msg::CREATE_SNAPSHOT, msg::RESTORE_SNAPSHOT, msg::LIST_SNAPSHOTS, msg::DELETE_SNAPSHOT,
];

#[test]
fn every_command_under_every_set_of_rights_is_refused_unless_the_right_is_there() {
    let now = 1_800_000_000;
    let node = Served::start_with(Volume { snapshot: true, owner: true }, Some(now));
    let (a, folder) = (Dir::new("m-a"), Dir::new("m-folder"));
    init(&a.0, &mut entropy()).unwrap();
    folder.write("one.txt", b"a file that stays");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    node.run(|s| snapshot(s, &cfg(&a.0), 3, 0)).unwrap();
    let root = |node: &Served| node.run(|s| check(s, &cfg(&a.0), false)).unwrap().newest;
    let before = root(&node);
    let bits = |i: usize| (Rights { read: i & 1 > 0, write: i & 2 > 0, delete: i & 4 > 0, status: i & 8 > 0 }, Volume { snapshot: i & 16 > 0, owner: i & 32 > 0 });
    // `real`: what the command would do to what is there. Otherwise it names what is not there.
    let payload = |kind: u64, real: bool| {
        let o = Val::U(if real { 1 } else { 999 });
        let snap = Val::U(if real { 3 } else { 20 });
        let transfer = [(0, Val::U(1)), (1, Val::B(vec![0; 16]))];
        match kind {
            msg::LIST_OBJECTS => map(&[(0, Val::U(0)), (1, Val::U(8))]),
            msg::BEGIN_PUT => map(&[(0, Val::U(1)), (1, Val::U(1)), (2, Val::U(if real { 1 } else { 77 }))]),
            msg::PUT_CHUNK => map(&[transfer[0].clone(), transfer[1].clone(), (2, Val::U(0))]),
            msg::COMMIT_OBJECT => map(&[transfer[0].clone(), transfer[1].clone(), (2, Val::A(vec![Val::B(vec![0; 32])])), (3, Val::B(vec![1; 24])), (4, o), (5, Val::U(1))]),
            msg::RESUME_TRANSFER | msg::ABORT_TRANSFER => map(&transfer),
            msg::GET_OBJECT | msg::VERIFY_OBJECT => map(&[(0, o)]),
            msg::DELETE_OBJECT => map(&[(0, o), (1, Val::U(1))]),
            msg::GET_STORAGE_STATUS => map(&[]),
            msg::SET_QUOTA => map(&[(0, Val::U(if real { 1 } else { 0 }))]),
            msg::SET_SCHEDULE => map(&[(0, Val::U(DAY)), (1, Val::U(30)), (2, Val::U(30 * DAY))]),
            msg::REMOVE_DEVICE => map(&[(0, Val::U(if real { 1 } else { 12345 }))]),
            msg::CREATE_SNAPSHOT => map(&[(0, Val::U(9)), (1, Val::U(0)), (2, Val::B(vec![]))]),
            msg::RESTORE_SNAPSHOT | msg::DELETE_SNAPSHOT => map(&[(0, snap)]),
            msg::LIST_SNAPSHOTS => map(&[(0, Val::U(0))]),
            _ => unreachable!(),
        }
    };
    let grant = |i: usize| *node.grants.lock().unwrap() = vec![Grant { device: number_of(3), rights: vec![(1, bits(i).0)], volume: bits(i).1 }];
    let (mut id, mut refused) = (1 << 40, 0);
    // Refusals first, all of them, aimed at what is there: nothing may have changed after them.
    node.run_as(3, 60_000, |s| {
        for i in 0..64 {
            grant(i);
            for kind in KINDS.into_iter().filter(|k| !allowed(*k, bits(i).0, bits(i).1)) {
                let data = if kind == msg::PUT_CHUNK { vec![7; 4096] } else { vec![] };
                let (error, p, d) = raw(s, &mut id, kind, 1, payload(kind, true), &data);
                assert_eq!(error, DENIED, "command {kind:#x} with {:?}", bits(i));
                assert!(p == Val::Null && d.is_empty(), "a refusal says nothing else: {p:?}");
                refused += 1;
            }
        }
    })
    .unwrap();
    assert!(refused > 400, "{refused}");
    assert_eq!(root(&node), before, "a refused command changed the volume");
    // And what is allowed is not refused for want of a right.
    node.run_as(3, 60_000, |s| {
        for i in 0..64 {
            grant(i);
            for kind in KINDS.into_iter().filter(|k| allowed(*k, bits(i).0, bits(i).1)) {
                let data = if kind == msg::PUT_CHUNK { vec![7; 4096] } else { vec![] };
                assert_ne!(raw(s, &mut id, kind, 1, payload(kind, false), &data).0, DENIED, "command {kind:#x} with {:?}", bits(i));
            }
        }
        // Rights in the first namespace are none in another, whatever number is written.
        grant(15);
        for ns in [0, 2, 3, 255, 257, 1 << 32 | 1] {
            for kind in &KINDS[..10] {
                let error = raw(s, &mut id, *kind, ns, payload(*kind, true), &[]).0;
                // What is no namespace's number is a bad message.
                assert_eq!(error, if (1..256).contains(&ns) { DENIED } else { hsp_core::code::BAD_MESSAGE }, "command {kind:#x} in namespace {ns}");
            }
        }
        // A kind that is no command does nothing.
        grant(63);
        for kind in (0..0x120).filter(|k| !KINDS.contains(k)) {
            assert_ne!(raw(s, &mut id, kind, 1, map(&[(0, Val::U(1))]), &[]).0, 0, "{kind:#x}");
        }
    })
    .unwrap();
    let out = Dir::new("m-out");
    node.run(|s| pull(s, &cfg(&a.0), &out.0)).unwrap();
    assert_eq!(tree(&out), tree(&folder));
}

/// Commands sent by [`a_device_let_into_one_namespace_...`] per device; `HEQK_HOSTILE` for more.
fn commands() -> usize {
    std::env::var("HEQK_HOSTILE").ok().and_then(|n| n.parse().ok()).unwrap_or(4000)
}

#[test]
fn a_device_let_into_one_namespace_neither_changes_nor_reads_another_whatever_it_sends() {
    const LOOK: usize = 12;
    let node = Served::start_with(Volume { snapshot: true, owner: true }, Some(1_800_000_000));
    let (a, folder) = (Dir::new("x-a"), Dir::new("x-folder"));
    init(&a.0, &mut entropy()).unwrap();
    folder.write("private.txt", b"what the family stored in its own namespace");
    folder.write("big.bin", &big()[..200_000]);
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    // Two devices: every right in namespace 2 and none in 1; and one that may only read namespace 1.
    let read = Rights { read: true, status: true, ..NONE };
    *node.grants.lock().unwrap() = vec![
        Grant { device: number_of(3), rights: vec![(2, ALL)], volume: Volume::default() },
        Grant { device: number_of(4), rights: vec![(1, read)], volume: Volume::default() },
    ];
    // Everything a reader is given of namespace 1: what must never be in an answer to the other.
    let mut id = 1 << 40;
    let mut theirs: HashSet<Vec<u8>> = HashSet::new();
    let listing = |s: &mut Shell<'_, '_>, id: &mut u64| raw(s, id, msg::LIST_OBJECTS, 1, map(&[(0, Val::U(0)), (1, Val::U(8))]), &[]).1.at(0).cloned();
    let whole = node
        .run_as(4, 60_000, |s| {
            let l = listing(s, &mut id).unwrap();
            for o in 1..=2 {
                let (_, mut p, _) = raw(s, &mut id, msg::GET_OBJECT, 1, map(&[(0, Val::U(o))]), &[]);
                for k in [2, 3] {
                    if let Some(Val::B(b)) = p.at(k) {
                        theirs.extend(b.windows(LOOK).map(<[u8]>::to_vec));
                    }
                }
                let (e, mut p, d) = raw(s, &mut id, msg::GET_OBJECT, 1, map(&[(0, Val::U(o)), (1, Val::U(0)), (2, Val::U(0)), (3, Val::U(8))]), &[]);
                assert_eq!(e, 0);
                if let Some(Val::B(b)) = p.at(2) {
                    theirs.extend(b.windows(LOOK).map(<[u8]>::to_vec));
                }
                theirs.extend(d.windows(LOOK).map(<[u8]>::to_vec));
            }
            l
        })
        .unwrap();
    assert!(theirs.len() > 4096);
    for (device, seed) in [(3u8, 0xbad_5eedu64), (4, 0x0dd_5eed)] {
        let mut r = Rng(seed);
        // Numbers and tokens it has met, its own transfers' among them.
        let mut nums: Vec<u64> = vec![0, 1, 2, 3, 7, 8, 9, 63, 64, 255, 256, 65_535, 0xFFFE_0000, u64::from(ROSTER), u64::from(u32::MAX), 1 << 32, u64::MAX, number_of(1), number_of(device)];
        let mut strings: Vec<Vec<u8>> = vec![vec![], vec![0; 16], vec![9; 32], vec![1; 24]];
        let (mut done, mut errors) = (0, BTreeMap::new());
        node.run_as(device, 60_000, |s| {
            for n in 0..commands() {
                let kind = if r.below(40) == 0 { r.next() >> r.below(64) } else { KINDS[r.below(KINDS.len())] };
                let ns = [1, 2, 2, 2, 0, 3, 255, 257, u64::MAX][r.below(9)];
                // The fields the command has, now and then one more or fewer.
                let shape: &[u64] = match kind {
                    msg::LIST_OBJECTS | msg::BEGIN_PUT | msg::PUT_CHUNK | msg::CREATE_SNAPSHOT | msg::SET_SCHEDULE => &[0, 1, 2],
                    msg::COMMIT_OBJECT => &[0, 1, 2, 3, 4, 5],
                    msg::RESUME_TRANSFER | msg::ABORT_TRANSFER | msg::DELETE_OBJECT => &[0, 1],
                    msg::GET_OBJECT => [&[0][..], &[0, 1], &[0, 1, 2, 3], &[0, 4]][r.below(4)],
                    msg::GET_STORAGE_STATUS => &[],
                    _ => &[0],
                };
                let mut shape = shape.to_vec();
                match r.below(10) {
                    0 => shape.push(shape.last().map_or(0, |k| k + 1)),
                    1 => drop(shape.pop()),
                    _ => {}
                }
                if matches!(kind, msg::LIST_OBJECTS | msg::BEGIN_PUT) && r.below(4) > 0 {
                    shape.truncate(if kind == msg::BEGIN_PUT { 3 } else { 2 });
                }
                let mut p = vec![];
                for k in shape {
                    let bytes = k == 1 && (0x21..=0x24).contains(&kind) || k == 3 && kind == msg::COMMIT_OBJECT || k == 2 && kind == msg::CREATE_SNAPSHOT || r.below(30) == 0;
                    let v = if bytes {
                        Val::B(strings[r.below(strings.len())].clone())
                    } else if k == 2 && kind == msg::COMMIT_OBJECT {
                        Val::A(vec![Val::B(strings[r.below(strings.len())].clone()); r.below(3)])
                    } else if r.below(3) > 0 {
                        Val::U(r.next() % 5)
                    } else {
                        Val::U(nums[r.below(nums.len())])
                    };
                    p.push((k, v));
                }
                let data = if kind == msg::PUT_CHUNK || r.below(20) == 0 {
                    let n = [0, 1, 4096, 8192][r.below(4)];
                    r.bytes(n)
                } else { vec![] };
                let (error, answer, bulk) = raw(s, &mut id, kind, ns, map(&p), &data);
                *errors.entry(error).or_insert(0) += 1;
                done += usize::from(error == 0);
                if device == 3 {
                    let said = answer.bytes();
                    assert!(!said.windows(LOOK).chain(bulk.windows(LOOK)).any(|w| theirs.contains(w)), "seed {seed:#x}, command {n}: something of the other namespace was answered to {kind:#x}");
                    assert!(error != 0 || ns == 2, "seed {seed:#x}, command {n}: {kind:#x} ran in namespace {ns}");
                }
                if let Val::M(fields) = &answer {
                    for (_, v) in fields {
                        match v {
                            Val::U(x) if nums.len() < 60 => nums.push(*x),
                            Val::B(b) if strings.len() < 40 => strings.push(b.clone()),
                            _ => {}
                        }
                    }
                }
            }
        })
        .unwrap();
        println!("device {device}: {done} done, by error {errors:?}");
        assert!(done > commands() / 100, "the attacker got nowhere, so nothing was tested: {errors:?}");
        let after = node.run_as(4, 60_000, |s| listing(s, &mut id)).unwrap().unwrap();
        assert_eq!(after, whole, "seed {seed:#x}: device {device} changed the other namespace");
    }
    let out = Dir::new("x-out");
    node.run(|s| pull(s, &cfg(&a.0), &out.0)).unwrap();
    assert_eq!(tree(&out), tree(&folder));
}
