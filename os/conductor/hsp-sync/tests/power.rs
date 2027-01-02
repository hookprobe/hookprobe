// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The node loses power while the shell stores, replaces and removes files: in every write and flush its disk is
//! asked for, and after every datagram it answered. What the shell was told is stored is there afterwards, the
//! node is not taken for one on an older disk, and the same commands again finish the work.
use hsp_sync::{check, init, pull, push, remove, verify};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

mod served;
use served::{big, cfg, entropy, Dir, Served};

/// The work: `a` replaced, `d` (three chunks) and `e` new, `b` removed. What each command said.
fn work(node: &Served, wait: i64, state: &Dir, folder: &Dir) -> [Result<String, String>; 2] {
    let stored = node.run_for(wait, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy()));
    let gone = node.run_for(wait, |s| remove(s, &cfg(&state.0), "b"));
    [stored.map(|p| format!("stored {:?}, skipped {:?}", p.stored, p.skipped)), gone.map(|_| "removed".to_string())]
}

/// One node, one cut (`set` says where), and everything that must hold afterwards. Whether the power went.
fn one(what: &str, wait: i64, set: &dyn Fn(&Served)) -> bool {
    let (node, state, folder) = (Served::start(), Dir::new("pow-state"), Dir::new("pow-folder"));
    init(&state.0, &mut entropy()).unwrap();
    for name in ["a", "b", "c"] {
        folder.write(name, name.as_bytes());
    }
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    folder.write("a", b"a, the second version");
    folder.write("d", &big());
    folder.write("e", b"e");
    std::fs::remove_file(folder.0.join("b")).unwrap();
    set(&node);
    let first = work(&node, wait, &state, &folder);
    let went = node.power.starts.load(Relaxed) > 0;
    // A busy machine: a command gave up before the cut was reached. That is not the end of the places to cut.
    if !went && first.iter().any(Result::is_err) {
        assert!(wait < 20_000, "{what}: no cut, and still (first {first:?})");
        return one(what, wait * 10, set);
    }
    // No cut after this one.
    node.power.fuse.store(usize::MAX, Relaxed);
    node.off_after.store(usize::MAX, Relaxed);
    // The node is not taken for one on an older disk, and what a command said it did is done.
    let c = node.run(|s| check(s, &cfg(&state.0), false)).unwrap_or_else(|e| panic!("{what}: {e} (first {first:?})"));
    assert!(c.findings.is_empty(), "{what}: {:?} (first {first:?})", c.findings);
    let to = Dir::new("pow-to");
    let all = |to: &Dir| ["a", "c", "d", "e"].iter().all(|n| to.0.join(n).exists() && to.read(n) == folder.read(n));
    if first[0].is_ok() {
        node.run(|s| pull(s, &cfg(&state.0), &to.0)).unwrap();
        assert!(all(&to), "{what}: the shell said it stored them");
    }
    // The same commands again finish it.
    let again = work(&node, 20_000, &state, &folder);
    for r in &again {
        if let Err(e) = r {
            assert!(e.contains("b") && first[1].is_ok() || e.contains("not stored") || e.contains("no file"), "{what}: again: {e} (first {first:?})");
        }
    }
    let to = Dir::new("pow-to");
    let got = node.run(|s| pull(s, &cfg(&state.0), &to.0)).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(all(&to) && !to.0.join("b").exists(), "{what}: (first {first:?}, again {again:?}, then {got:?})");
    // Each file is there once, and this device knows every version as its own: it can store the next.
    let c = node.run(|s| check(s, &cfg(&state.0), false)).unwrap();
    assert_eq!(c.objects, 4, "{what}: a file was stored twice (first {first:?})");
    for name in ["a", "c", "d", "e"] {
        folder.write(name, format!("{name}, the next version").as_bytes());
    }
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert!(p.stored.len() == 4 && p.skipped.is_empty(), "{what}: {p:?} (first {first:?})");
    let mut e = first.iter().filter_map(|r| r.as_ref().err());
    if let Some(e) = e.next() {
        println!("{what}: {e}");
    }
    went
}

/// `case` for 1, 2, 3 and so on, several at once, until the power does not go any more. How many times it went.
fn every(step: usize, case: impl Fn(usize) -> bool + Sync) -> usize {
    let (next, end) = (AtomicUsize::new(1), AtomicUsize::new(usize::MAX));
    std::thread::scope(|t| {
        for _ in 0..12 {
            t.spawn(|| loop {
                let at = next.fetch_add(step, Relaxed);
                if at >= end.load(Relaxed) {
                    break;
                }
                if !case(at) {
                    end.fetch_min(at, Relaxed);
                }
            });
        }
    });
    end.load(Relaxed) - 1
}

#[test]
fn power_lost_in_any_write_or_flush() {
    let n = every(1, |at| {
        one(&format!("event {at}"), 200, &|node| {
            node.power.fate.store([0, 1, at + 2][at % 3], Relaxed);
            node.power.fuse.store(node.power.events.load(Relaxed) + at, Relaxed);
        })
    });
    println!("{n} writes and flushes");
    assert!(n > 200, "it stopped before the end");
}

#[test]
fn power_lost_after_any_answer() {
    let n = every(1, |at| one(&format!("datagram {at}"), 200, &|node| node.off_after.store(node.heard.load(Relaxed) + at, Relaxed)));
    println!("{n} datagrams");
    assert!(n > 400, "it stopped before the end");
}

/// One program at work when the node goes away for a moment, with no word from it: its session is gone. The
/// program notices, opens another and goes on; an upload under way is begun again by the next run.
#[test]
fn a_program_at_work_finds_its_way_back_to_a_node_that_restarted() {
    std::thread::scope(|t| {
        for at in [6, 40, 200] {
            t.spawn(move || {
                let (node, state, folder) = (Served::start(), Dir::new("pow-long"), Dir::new("pow-long-folder"));
                init(&state.0, &mut entropy()).unwrap();
                folder.write("a", b"a");
                folder.write("d", &big());
                let began = std::time::Instant::now();
                node.run_for(90_000, |s| {
                    node.off_after.store(node.heard.load(Relaxed) + at, Relaxed);
                    let first = push(s, &cfg(&state.0), &folder.0, &mut entropy());
                    assert_eq!(node.power.starts.load(Relaxed), 1);
                    // The same program, the same connection object: no new start of it is needed.
                    println!("datagram {at}: back after {} s, the push under way: {first:?}", began.elapsed().as_secs());
                    if first.as_ref().map_or(true, |p| !p.skipped.is_empty()) {
                        let p = push(s, &cfg(&state.0), &folder.0, &mut entropy()).unwrap_or_else(|e| panic!("{at}: {first:?}, then {e}"));
                        assert!(p.skipped.is_empty() && !p.stored.is_empty(), "{at}: {p:?}");
                    }
                    let to = Dir::new("pow-long-to");
                    pull(s, &cfg(&state.0), &to.0).unwrap();
                    assert!(to.read("a") == b"a" && to.read("d") == big());
                });
            });
        }
    });
}

/// A command given up at the program's own time limit does not stand in the way of the next one.
#[test]
fn a_command_given_up_does_not_stop_the_next() {
    let (node, state) = (Served::start(), Dir::new("pow-limit"));
    init(&state.0, &mut entropy()).unwrap();
    node.run_for(400, |s| {
        check(s, &cfg(&state.0), false).unwrap();
        node.deaf_from.store(0, Relaxed);
        let e = check(s, &cfg(&state.0), false).unwrap_err();
        assert!(e.contains("no answer to a command"), "{e}");
        node.deaf_from.store(usize::MAX, Relaxed);
        check(s, &cfg(&state.0), false).unwrap();
    });
}

/// The node stored the file and the answer never came. Whatever the next command is, the shell knows the version
/// for its own: no finding says that another device replaced it, and the file can be removed by its name.
#[test]
fn a_version_it_did_not_hear_of_is_its_own() {
    let silent = AtomicUsize::new(0);
    fn one(at: usize, wait: i64, silent: &AtomicUsize) -> bool {
        let (node, state, folder) = (Served::start(), Dir::new("pow-own"), Dir::new("pow-own-folder"));
        init(&state.0, &mut entropy()).unwrap();
        folder.write("a", b"a");
        node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
        folder.write("a", b"a, the second version");
        folder.write("new", b"new");
        node.power.fate.store([0, 1, at + 2][at % 3], Relaxed);
        node.power.fuse.store(node.power.events.load(Relaxed) + at, Relaxed);
        // no other command may come between this one and the one that is looked at
        let first = node.run_for(wait, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy()));
        let went = node.power.starts.load(Relaxed) > 0;
        if !went && first.is_err() {
            assert!(wait < 20_000, "event {at}: no cut, and still {first:?}");
            return one(at, wait * 10, silent);
        }
        node.power.fuse.store(usize::MAX, Relaxed);
        silent.fetch_add(usize::from(first.is_err()), Relaxed);
        let said = format!("event {at} (first {first:?})");
        match at / 3 % 4 {
            0 => {
                let c = node.run(|s| check(s, &cfg(&state.0), false)).unwrap();
                assert!(c.findings.is_empty(), "{said}: {:?}", c.findings);
            }
            1 => {
                let p = node.run(|s| pull(s, &cfg(&state.0), &folder.0)).unwrap();
                assert!(p.checked.findings.is_empty(), "{said}: {p:?}");
                assert_eq!(folder.read("a"), b"a, the second version", "{said}");
            }
            2 => {
                let v = node.run(|s| verify(s, &cfg(&state.0), None, None)).unwrap();
                assert!(v.checked.findings.is_empty() && v.refused.is_empty(), "{said}: {v:?}");
            }
            _ => {}
        }
        let removed = node.run(|s| remove(s, &cfg(&state.0), "a"));
        assert!(removed.is_ok(), "{said}: {removed:?}");
        let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
        assert!(p.skipped.is_empty() && p.checked.findings.is_empty(), "{said}: {p:?}");
        let c = node.run(|s| check(s, &cfg(&state.0), false)).unwrap();
        assert!(c.findings.is_empty() && c.objects == 2, "{said}: {c:?}");
        went
    }
    let n = every(1, |at| one(at, 200, &silent));
    println!("{n} writes and flushes, {} times no answer", silent.load(Relaxed));
    assert!(n > 20 && silent.load(Relaxed) > 5, "it stopped before the end");
}

/// The link goes down after any datagram of an upload, and the node stays up, so it keeps what it has of it. The
/// next run stores the file, and what it stored opens: also where the node had every chunk and only the commit was
/// missing.
#[test]
fn an_upload_cut_at_any_datagram_is_finished_and_opens() {
    let taken_up = AtomicUsize::new(0);
    fn one(at: usize, wait: i64, taken_up: &AtomicUsize) -> bool {
        let (node, state, folder) = (Served::start(), Dir::new("cut-state"), Dir::new("cut-folder"));
        // Three chunks of 16 kB, so that every datagram of an upload of several chunks is a place to cut.
        let cfg = || hsp_sync::Config { chunk_blocks: 4, window: 2, ..cfg(&state.0) };
        init(&state.0, &mut entropy()).unwrap();
        folder.write("a", b"a");
        node.run(|s| push(s, &cfg(), &folder.0, &mut entropy())).unwrap();
        folder.write("a", b"a, the second version");
        folder.write("d", &big()[..40_000]);
        let from = node.heard.load(Relaxed) + at;
        node.deaf_from.store(from, Relaxed);
        let first = node.run_for(wait, |s| push(s, &cfg(), &folder.0, &mut entropy()));
        let cut = node.heard.load(Relaxed) > from;
        node.deaf_from.store(usize::MAX, Relaxed);
        if !cut && first.is_err() {
            assert!(wait < 20_000, "datagram {at}: no cut, and still {first:?}");
            return one(at, wait * 10, taken_up);
        }
        let again = node.run(|s| push(s, &cfg(), &folder.0, &mut entropy())).unwrap();
        taken_up.fetch_add(again.resumed, Relaxed);
        let to = Dir::new("cut-to");
        let got = node.run(|s| pull(s, &cfg(), &to.0)).unwrap();
        assert!(again.skipped.is_empty() && got.refused.is_empty(), "datagram {at}: first {first:?}, again {again:?}, then {got:?}");
        assert!(["a", "d"].iter().all(|n| to.read(n) == folder.read(n)), "datagram {at}");
        cut
    }
    // The first two datagrams are the session's.
    let n = every(1, |at| one(at + 2, 300, &taken_up));
    println!("{n} datagrams, {} uploads taken up", taken_up.load(Relaxed));
    assert!(n > 30 && taken_up.load(Relaxed) > 10, "it stopped before the end: {n}");
}
