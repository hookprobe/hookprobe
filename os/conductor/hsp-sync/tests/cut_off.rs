// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What changes the member list, cut off after every one of its datagrams, and done by two members at once.
//! Whatever is left behind: no file is sealed under a key only one device holds, none under a key a revoked
//! device holds, and running the same command again finishes it.
use hsp_core::{Rights, Volume};
use hsp_sync::members::{admit, enrol, join, list, new_recovery, recover_signed, request, revoke};
use hsp_sync::{check, init, pull, push};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

mod served;
use served::common::Grant;
use served::{cfg, entropy, number_of, Dir, Served};

const ALL: Rights = Rights { read: true, write: true, delete: true, status: true };

/// A node, the first device and `n - 1` more that joined; every one with its state, and its fingerprint.
fn family(n: u8) -> (Served, Vec<Dir>, Vec<String>) {
    let node = Served::start_with(Volume { snapshot: true, owner: true }, None);
    *node.grants.lock().unwrap() = (2..=4).map(|d| Grant { device: number_of(d), rights: vec![(1, ALL)], volume: Volume::default() }).collect();
    let states: Vec<Dir> = (1..=n).map(|d| Dir::new(&format!("cut-state-{d}"))).collect();
    init(&states[0].0, &mut entropy()).unwrap();
    let mut prints = vec![node.run(|s| enrol(s, &cfg(&states[0].0), &mut entropy())).ok().unwrap().fingerprint];
    for d in 2..=n {
        let state = &states[d as usize - 1].0;
        let (keys, print) = request(state, &mut entropy()).unwrap();
        node.run(|s| admit(s, &cfg(&states[0].0), &keys, &print, &mut entropy())).unwrap();
        node.run_as(d, 60_000, |s| join(s, &cfg(state))).unwrap().unwrap();
        prints.push(print);
    }
    (node, states, prints)
}

/// Runs `f` with the node deaf after `after` more datagrams; the node hears again afterwards.
fn cut<T>(node: &Served, device: u8, after: usize, f: impl FnOnce(&mut hsp_measure::Shell<'_, '_>) -> T) -> Option<T> {
    node.deaf_from.store(node.heard.load(Relaxed) + after, Relaxed);
    let r = node.run_as(device, 150, f);
    node.deaf_from.store(usize::MAX, Relaxed);
    r
}

/// Runs `case` for every place to cut, several at once, from the first datagram after the handshake until a run
/// is not cut any more (`case` returns true). The number of places.
fn every_cut(case: impl Fn(usize) -> bool + Sync) -> usize {
    let (next, whole) = (AtomicUsize::new(2), AtomicUsize::new(usize::MAX));
    std::thread::scope(|t| {
        for _ in 0..12 {
            t.spawn(|| loop {
                let after = next.fetch_add(1, Relaxed);
                if after >= whole.load(Relaxed) {
                    break;
                }
                assert!(after < 500, "it never ends");
                if case(after) {
                    whole.fetch_min(after, Relaxed);
                }
            });
        }
    });
    let places = whole.load(Relaxed) - 2;
    println!("{places} places cut");
    places
}

/// Device `d` (from 0) stores `name`; `Err` is the refusal.
fn store(node: &Served, states: &[Dir], d: usize, name: &str) -> Result<(), String> {
    let folder = Dir::new("cut-store");
    folder.write(name, name.as_bytes());
    let p = node.run_as(d as u8 + 1, 20_000, |s| push(s, &cfg(&states[d].0), &folder.0, &mut entropy())).ok_or("no session")??;
    p.stored.iter().any(|s| s.0 == name).then_some(()).ok_or(format!("{p:?}"))
}

/// The names device `d` reads, each with the right content.
fn reads(node: &Served, states: &[Dir], d: usize) -> Vec<String> {
    let to = Dir::new("cut-reads");
    let _ = node.run_as(d as u8 + 1, 20_000, |s| pull(s, &cfg(&states[d].0), &to.0));
    let mut names: Vec<String> = std::fs::read_dir(&to.0).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
    names.retain(|n| std::fs::read(to.0.join(n)).unwrap() == n.as_bytes());
    names.sort();
    names
}

fn members_of(node: &Served, state: &Dir) -> Vec<String> {
    node.run(|s| list(s, &cfg(&state.0))).unwrap().into_iter().map(|m| m.fingerprint).collect()
}

#[test]
fn a_revocation_cut_off_anywhere_stores_nothing_under_a_wrong_key_and_is_finished_by_the_same_command() {
    let refused = AtomicUsize::new(0);
    let places = every_cut(|after| {
        let (node, states, prints) = family(3);
        store(&node, &states, 1, "before").unwrap();
        let done = cut(&node, 1, after, |s| revoke(s, &cfg(&states[0].0), &prints[2], &mut entropy()));
        let whole = matches!(done, Some(Ok(_)));
        let gone = !members_of(&node, &states[0]).contains(&prints[2]);
        // Both that stay store a file, or are refused.
        for (d, name) in ["by-0", "by-1"].iter().enumerate() {
            match store(&node, &states, d, name) {
                Ok(()) => {
                    assert!((0..2).all(|r| reads(&node, &states, r).contains(&name.to_string())), "after {after}: what device {d} stored is not read by both that stay");
                    assert!(!gone || !reads(&node, &states, 2).contains(&name.to_string()), "after {after}: the revoked device reads what device {d} stored since");
                }
                Err(e) => {
                    assert!(gone && e.contains("new key is not here"), "after {after}, device {d}: {e}");
                    let said = node.run(|s| check(s, &cfg(&states[0].0), false)).unwrap().records.unwrap_or_default();
                    assert!(said.contains("repair"), "{said}");
                    refused.fetch_add(1, Relaxed);
                }
            }
        }
        // The same command again finishes it.
        let (left, _) = node.run(|s| revoke(s, &cfg(&states[0].0), &prints[2], &mut entropy())).unwrap_or_else(|e| panic!("after {after}, again: {e}"));
        assert_eq!(left, 2);
        store(&node, &states, 0, "last-0").unwrap();
        store(&node, &states, 1, "last-1").unwrap();
        for d in 0..2 {
            let got = reads(&node, &states, d);
            assert!(["before", "last-0", "last-1"].iter().all(|n| got.contains(&n.to_string())), "after {after}, device {d}: {got:?}");
        }
        assert!(!reads(&node, &states, 2).iter().any(|n| n.starts_with("last")), "after {after}");
        whole
    });
    println!("{} pushes refused", refused.load(Relaxed));
    assert!(places > 20 && refused.load(Relaxed) > 0);
}

#[test]
fn an_admission_cut_off_anywhere_is_finished_by_the_same_command() {
    let places = every_cut(|after| {
        let (node, mut states, _) = family(2);
        store(&node, &states, 0, "before").unwrap();
        states.push(Dir::new("cut-state-new"));
        let (keys, print) = request(&states[2].0, &mut entropy()).unwrap();
        let done = cut(&node, 1, after, |s| admit(s, &cfg(&states[0].0), &keys, &print, &mut entropy()));
        let whole = matches!(done, Some(Ok(_)));
        // A cut right at the end can leave it done with nobody told.
        if let Err(e) = node.run(|s| admit(s, &cfg(&states[0].0), &keys, &print, &mut entropy())) {
            assert!(e.contains("a member already"), "after {after}: {e}");
        }
        node.run_as(3, 20_000, |s| join(s, &cfg(&states[2].0))).unwrap().unwrap_or_else(|e| panic!("after {after}: {e}"));
        store(&node, &states, 2, "new").unwrap();
        assert!((0..3).all(|d| reads(&node, &states, d) == ["before", "new"]), "after {after}");
        whole
    });
    assert!(places > 10);
}

#[test]
fn a_first_enrolment_and_a_new_recovery_key_cut_off_anywhere_end_with_a_key_that_recovers() {
    let recovers = |node: &Served, states: &mut Vec<Dir>, key: &str, after: usize| {
        store(node, states, 0, "kept").unwrap_or_else(|e| panic!("after {after}: {e}"));
        states.push(Dir::new("cut-state-recovered"));
        request(&states[1].0, &mut entropy()).unwrap();
        node.run_as(2, 20_000, |s| recover_signed(s, &cfg(&states[1].0), key, &mut entropy())).unwrap().unwrap_or_else(|e| panic!("after {after}: {e}"));
        assert_eq!(reads(node, states, 1), ["kept"], "after {after}");
    };
    let start = || {
        let node = Served::start_with(Volume { snapshot: true, owner: true }, None);
        *node.grants.lock().unwrap() = vec![Grant { device: number_of(2), rights: vec![(1, ALL)], volume: Volume::default() }];
        let states = vec![Dir::new("cut-state-first")];
        init(&states[0].0, &mut entropy()).unwrap();
        (node, states)
    };
    let places = every_cut(|after| {
        let (node, mut states) = start();
        let done = cut(&node, 1, after, |s| enrol(s, &cfg(&states[0].0), &mut entropy()));
        let whole = matches!(done, Some(Ok(_)));
        let key = match done {
            Some(Ok(e)) => e.recovery,
            _ => match node.run(|s| enrol(s, &cfg(&states[0].0), &mut entropy())) {
                Ok(e) => e.recovery,
                Err(e) => {
                    assert!(e.contains("`new-recovery` makes one"), "after {after}: {e}");
                    node.run(|s| new_recovery(s, &cfg(&states[0].0), &mut entropy())).unwrap().0
                }
            },
        };
        recovers(&node, &mut states, &key, after);
        whole
    });
    let more = every_cut(|after| {
        let (node, mut states) = start();
        node.run(|s| enrol(s, &cfg(&states[0].0), &mut entropy())).ok().unwrap();
        let done = cut(&node, 1, after, |s| new_recovery(s, &cfg(&states[0].0), &mut entropy()));
        let whole = matches!(done, Some(Ok(_)));
        let key = match done {
            Some(Ok(k)) => k.0,
            _ => node.run(|s| new_recovery(s, &cfg(&states[0].0), &mut entropy())).unwrap_or_else(|e| panic!("after {after}: {e}")).0,
        };
        recovers(&node, &mut states, &key, after);
        whole
    });
    assert!(places > 10 && more > 10);
}

#[test]
fn a_recovery_cut_off_anywhere_is_finished_by_the_same_command() {
    let places = every_cut(|after| {
        let node = Served::start_with(Volume { snapshot: true, owner: true }, None);
        *node.grants.lock().unwrap() = vec![Grant { device: number_of(2), rights: vec![(1, ALL)], volume: Volume::default() }];
        let states = [Dir::new("cut-state-lost"), Dir::new("cut-state-back")];
        init(&states[0].0, &mut entropy()).unwrap();
        let key = node.run(|s| enrol(s, &cfg(&states[0].0), &mut entropy())).ok().unwrap().recovery;
        store(&node, &states, 0, "kept").unwrap();
        let print = request(&states[1].0, &mut entropy()).unwrap().1;
        let again = || node.run_as(2, 20_000, |s| recover_signed(s, &cfg(&states[1].0), &key, &mut entropy())).unwrap();
        let done = cut(&node, 2, after, |s| recover_signed(s, &cfg(&states[1].0), &key, &mut entropy()));
        let whole = matches!(done, Some(Ok(_)));
        if !whole {
            if let Err(e) = again() {
                assert!(e.contains("holds a namespace key already"), "after {after}: {e}");
            }
        }
        assert!(members_of(&node, &states[0]).contains(&print), "after {after}: it has the key and is on no roster");
        store(&node, &states, 1, "new").unwrap_or_else(|e| panic!("after {after}: {e}"));
        assert!((0..2).all(|d| reads(&node, &states, d) == ["kept", "new"]), "after {after}");
        whole
    });
    assert!(places > 10);
}

/// Two members change the list at the same moment, in every pairing, many times, while a third stores.
#[test]
fn two_members_that_change_the_list_at_once_both_get_what_they_asked_for() {
    // `HSP_PAIRS`: more of them, for a search by hand.
    let pairs = std::env::var("HSP_PAIRS").ok().and_then(|n| n.parse().ok()).unwrap_or(36);
    let kinds = AtomicUsize::new(0);
    std::thread::scope(|t| {
        for _ in 0..12 {
            t.spawn(|| loop {
                let n = kinds.fetch_add(1, Relaxed);
                if n >= pairs {
                    break;
                }
                let (node, mut states, prints) = family(3);
                store(&node, &states, 1, "before").unwrap();
                states.push(Dir::new("cut-state-fourth"));
                let (keys, print) = request(&states[3].0, &mut entropy()).unwrap();
                let wait = std::time::Duration::from_millis((n / 3 % 12) as u64);
                // 0: one revokes the third device, the other admits a fourth. 1: both revoke the third. 2: both admit
                // the fourth.
                let does = |d: usize| {
                    if d == 1 {
                        std::thread::sleep(wait);
                    }
                    let adds = n % 3 == 2 || (n % 3 == 0 && d == 1);
                    node.run_as(d as u8 + 1, 20_000, |s| match adds {
                        true => admit(s, &cfg(&states[d].0), &keys, &print, &mut entropy()).map(drop),
                        false => revoke(s, &cfg(&states[d].0), &prints[2], &mut entropy()).map(drop),
                    })
                    .unwrap()
                };
                let (a, b) = std::thread::scope(|t| {
                    let a = t.spawn(|| does(0));
                    let b = t.spawn(|| does(1));
                    (a.join().unwrap(), b.join().unwrap())
                });
                for r in [&a, &b] {
                    assert!(r.is_ok() || (n % 3 == 2 && r.as_ref().unwrap_err().contains("a member already")), "{n}: {a:?} {b:?}");
                }
                assert!(a.is_ok() || b.is_ok(), "{n}: {a:?} {b:?}");
                let there = members_of(&node, &states[0]);
                assert!(there.contains(&prints[2]) == (n % 3 == 2) && there.contains(&print) == (n % 3 != 1), "{n}");
                let mut stay = vec![0, 1];
                if n % 3 != 1 {
                    node.run_as(4, 20_000, |s| join(s, &cfg(&states[3].0))).unwrap().unwrap_or_else(|e| panic!("{n}: {e}"));
                    stay.push(3);
                }
                for d in &stay {
                    store(&node, &states, *d, &format!("after-{d}")).unwrap_or_else(|e| panic!("{n}, device {d}: {e}"));
                }
                for d in &stay {
                    assert_eq!(reads(&node, &states, *d).len(), stay.len() + 1, "{n}, device {d}");
                }
                if n % 3 != 2 {
                    assert!(!reads(&node, &states, 2).iter().any(|f| f.starts_with("after")), "{n}");
                }
            });
        }
    });
}

/// The epochs of the keys the objects' manifests are sealed under, as the node holds them.
fn epochs_at(node: &Served, objects: &[u32]) -> Vec<u32> {
    node.run(|s| {
        let mut msg = vec![0u8; hsp_measure::MSG_MAX];
        let one = |o: &u32| {
            let mut d = hsp_client::Download::new(hsp_client::Client::new(1), *o, 16);
            let sent = d.next(&mut msg).unwrap().unwrap();
            let (message, _, _) = s.command(&msg[..sent.msg], &[]).unwrap();
            match d.answer(&s.answer[..message], &[]).unwrap() {
                hsp_client::Got::Info { manifest, .. } => hsp_client::seal::epoch_of(manifest).unwrap(),
                _ => panic!("no record"),
            }
        };
        objects.iter().map(one).collect()
    })
}

/// A long run stores one file after another while another member revokes a device: what it stores after that is
/// not sealed under the key the revoked device has.
#[test]
fn a_run_under_way_takes_the_new_key_when_a_member_is_revoked() {
    let (node, states, prints) = family(3);
    let folder = Dir::new("cut-long");
    for i in 0..400 {
        folder.write(&format!("f{i:03}"), format!("f{i:03}").as_bytes());
    }
    let over = std::sync::atomic::AtomicBool::new(false);
    let (pushed, late) = std::thread::scope(|t| {
        let long = t.spawn(|| {
            let r = node.run_as(2, 20_000, |s| push(s, &cfg(&states[1].0), &folder.0, &mut entropy())).unwrap();
            over.store(true, Relaxed);
            r
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        node.run(|s| revoke(s, &cfg(&states[0].0), &prints[2], &mut entropy())).unwrap();
        // The newest root the revoking device saw: what is committed after it is late.
        assert!(!over.load(Relaxed), "the run was over before the revocation");
        let seen = node.run(|s| check(s, &cfg(&states[0].0), false)).unwrap();
        (long.join().unwrap().unwrap(), seen.objects)
    });
    assert!(pushed.stored.len() == 400 && pushed.skipped.is_empty());
    assert_eq!(reads(&node, &states, 0).len(), 400);
    let under = epochs_at(&node, &pushed.stored.iter().map(|f| f.1).collect::<Vec<_>>());
    let (old, new) = (under.iter().filter(|e| **e == 1).count(), under.iter().filter(|e| **e == 2).count());
    assert_eq!(old + new, 400);
    println!("{old} files under the old key, {new} under the new, {late} objects when it was revoked");
    assert!(new > 0 && old <= late, "{old} {late}");
}
