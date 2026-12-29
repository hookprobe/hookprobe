// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The program killed in every change it makes to a file, a write half done included: the same command again
//! finishes the work, no key is lost, nothing is reported wrong, and every file is whole.
use hsp_core::{Rights, Volume};
use hsp_measure::Shell;
use hsp_sync::files::{die_after, power_out, watch, Killed};
use hsp_sync::members::{admit, enrol, join, new_recovery, recover, request, revoke};
use hsp_sync::{check, init, pull, push, put_back, remove, snapshot};
use std::cell::Cell;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

mod served;
use served::common::Grant;
use served::{big, cfg, entropy, number_of, Dir, Served};

const ALL: Rights = Rights { read: true, write: true, delete: true, status: true };

thread_local! {
    /// The case this thread runs: 0 the program is killed; 1 the computer loses its power in that moment and
    /// the disk everything it may lose; more: some of it, drawn from this number.
    static POWER: Cell<u64> = const { Cell::new(0) };
}

/// `f`, killed in its `at`-th change to a file (`None`), or its result if it makes fewer. The power may go in
/// that moment, or right after `f` is done ([`POWER`]).
fn killed<T>(at: usize, f: impl FnOnce() -> T) -> Option<T> {
    watch();
    die_after(at);
    let r = catch_unwind(AssertUnwindSafe(f));
    die_after(usize::MAX);
    let mut seed = POWER.get();
    match seed {
        0 => {}
        1 => drop(power_out(&mut |_| 0)),
        _ => drop(power_out(&mut |n| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        })),
    }
    match r {
        Ok(r) => Some(r),
        Err(e) if e.is::<Killed>() => None,
        Err(e) => resume_unwind(e),
    }
}

/// How many ways each place is tried: a kill, all lost, and some of it lost.
const WAYS: usize = 4;

/// `case` for every place and way, several at once, until a run is not killed any more (`case` returns true).
fn every(what: &str, least: usize, case: impl Fn(usize) -> bool + Sync) {
    let (next, whole) = (AtomicUsize::new(WAYS), AtomicUsize::new(usize::MAX));
    std::thread::scope(|t| {
        for _ in 0..12 {
            t.spawn(|| loop {
                let n = next.fetch_add(1, Relaxed);
                let (at, way) = (n / WAYS, n % WAYS);
                // The run that is not killed any more is done in every way too: the power goes after it.
                if at > whole.load(Relaxed) {
                    break;
                }
                POWER.set(if way < 2 { way } else { n } as u64);
                assert!(at < 2_000, "it never ends");
                if case(at) {
                    whole.fetch_min(at, Relaxed);
                }
            });
        }
    });
    let places = whole.load(Relaxed) - 1;
    println!("{what}: killed in {places} places");
    assert!(places >= least, "{what}: {places}");
}

fn node() -> Served {
    let node = Served::start_with(Volume { snapshot: true, owner: true }, None);
    *node.grants.lock().unwrap() = (2..=4).map(|d| Grant { device: number_of(d), rights: vec![(1, ALL)], volume: Volume::default() }).collect();
    node
}

fn run<T>(node: &Served, d: u8, f: impl FnOnce(&mut Shell<'_, '_>) -> Result<T, String>) -> Result<T, String> {
    node.run_as(d, 20_000, f).ok_or("no session")?
}

/// The device with this state fetches everything into a new folder: exactly these files, whole, and its check
/// finds nothing.
fn holds(what: &str, node: &Served, d: u8, state: &Dir, want: &[(&str, &[u8])]) {
    let to = Dir::new("kill-to");
    run(node, d, |s| pull(s, &cfg(&state.0), &to.0)).unwrap_or_else(|e| panic!("{what}: {e}"));
    let mut names: Vec<String> = std::fs::read_dir(&to.0).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, want.iter().map(|w| w.0).collect::<Vec<_>>(), "{what}");
    assert!(want.iter().all(|(n, b)| to.read(n) == *b), "{what}");
    let c = run(node, d, |s| check(s, &cfg(&state.0), false)).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!((c.open(), &c.findings), (0, &vec![]), "{what}: {c:?}");
}

fn store(node: &Served, d: u8, state: &Dir, name: &str) -> Result<(), String> {
    let folder = Dir::new("kill-store");
    folder.write(name, name.as_bytes());
    let p = run(node, d, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy()))?;
    p.stored.iter().any(|s| s.0 == name).then_some(()).ok_or(format!("{p:?}"))
}

/// Each file is on the node once, and this device knows every version as its own: it can store the next.
fn once(what: &str, node: &Served, state: &Dir, names: &[&str]) {
    let to = Dir::new("kill-once");
    // A state that has fetched nothing: every object of the node is fetched, and none stands behind another.
    let got = run(node, 1, |s| pull(s, &cfg(&state.0), &to.0)).unwrap();
    assert_eq!((got.files.len() + got.same, got.refused.len()), (names.len(), 0), "{what}: a file was stored twice: {got:?}");
    let next = Dir::new("kill-next-version");
    for name in names {
        next.write(name, b"the next version");
    }
    let p = run(node, 1, |s| push(s, &cfg(&state.0), &next.0, &mut entropy())).unwrap();
    assert!(p.stored.len() == names.len() && p.skipped.is_empty(), "{what}: {p:?}");
}

/// Device 2 becomes a member and joins.
fn joined(node: &Served, state: &Dir, second: &Dir) -> String {
    let (keys, print) = request(&second.0, &mut entropy()).unwrap();
    run(node, 1, |s| admit(s, &cfg(&state.0), &keys, &print, &mut entropy())).unwrap();
    run(node, 2, |s| join(s, &cfg(&second.0))).unwrap();
    print
}

/// A first device that is enrolled and has stored `a`.
fn first(node: &Served) -> (Dir, String) {
    let state = Dir::new("kill-state");
    init(&state.0, &mut entropy()).unwrap();
    let e = run(node, 1, |s| enrol(s, &cfg(&state.0), &mut entropy())).ok().unwrap();
    store(node, 1, &state, "a").unwrap();
    (state, e.recovery)
}

#[test]
fn the_first_run_and_the_enrolment() {
    every("init and enrol", 10, |at| {
        let (node, state) = (node(), Dir::new("kill-init"));
        let both = || {
            if !state.0.join("key").exists() {
                init(&state.0, &mut entropy())?;
            }
            run(&node, 1, |s| enrol(s, &cfg(&state.0), &mut entropy())).map(drop)
        };
        let r = killed(at, both);
        if r.is_none() {
            if let Err(e) = both() {
                // It was done but for the notes this device keeps of it.
                assert!(e.contains("new-recovery"), "{at}: {e}");
                run(&node, 1, |s| new_recovery(s, &cfg(&state.0), &mut entropy())).unwrap_or_else(|e| panic!("{at}: {e}"));
            }
        }
        store(&node, 1, &state, "a").unwrap_or_else(|e| panic!("{at}: {e}"));
        holds(&format!("init {at}"), &node, 1, &state, &[("a", b"a")]);
        r.is_some()
    });
}

#[test]
fn a_push_and_a_removal() {
    let big = big();
    every("push", 20, |at| {
        let (node, folder) = (node(), Dir::new("kill-folder"));
        let (state, _) = first(&node);
        folder.write("a", b"a, the second version");
        folder.write("b", &big);
        folder.write("c", b"c");
        let work = || run(&node, 1, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy()));
        let r = killed(at, work);
        work().unwrap_or_else(|e| panic!("{at}: {e}"));
        holds(&format!("push {at}"), &node, 1, &state, &[("a", b"a, the second version"), ("b", &big), ("c", b"c")]);
        once(&format!("push {at}"), &node, &state, &["a", "b", "c"]);
        r.is_some()
    });
    every("remove", 5, |at| {
        let node = node();
        let (state, _) = first(&node);
        store(&node, 1, &state, "b").unwrap();
        let work = || run(&node, 1, |s| remove(s, &cfg(&state.0), "a"));
        let r = killed(at, work);
        if r.is_none() {
            // Done to the end, or done now.
            if let Err(e) = work() {
                assert!(e.contains("no file of that name"), "{at}: {e}");
            }
        }
        holds(&format!("remove {at}"), &node, 1, &state, &[("b", b"b")]);
        r.is_some()
    });
}

#[test]
fn a_pull_and_a_file_put_back() {
    let big = big();
    every("pull", 10, |at| {
        let (node, folder, to, second) = (node(), Dir::new("kill-folder"), Dir::new("kill-into"), Dir::new("kill-second"));
        let (state, _) = first(&node);
        joined(&node, &state, &second);
        run(&node, 1, |s| pull(s, &cfg(&state.0), &to.0)).unwrap();
        run(&node, 2, |s| pull(s, &cfg(&second.0), &folder.0)).unwrap();
        folder.write("a", b"a, the second version");
        folder.write("b", &big);
        folder.date("a", 1_433_149_200, 5);
        folder.date("b", 1_433_149_201, 6);
        run(&node, 2, |s| push(s, &cfg(&second.0), &folder.0, &mut entropy())).unwrap();
        let work = || run(&node, 1, |s| pull(s, &cfg(&state.0), &to.0));
        let r = killed(at, work);
        // Whatever is in the folder under a file's name is one whole version.
        assert!([&b"a"[..], b"a, the second version"].contains(&&to.read("a")[..]), "{at}");
        assert!(!to.0.join("b").exists() || to.read("b") == big, "{at}");
        // The folder is stored before it is fetched again: an old version left in it must not go over the new one.
        run(&node, 1, |s| push(s, &cfg(&state.0), &to.0, &mut entropy())).unwrap_or_else(|e| panic!("{at}: {e}"));
        holds(&format!("push after pull {at}"), &node, 2, &second, &[("a", b"a, the second version"), ("b", &big)]);
        work().unwrap_or_else(|e| panic!("{at}: {e}"));
        assert!(to.read("a") == folder.read("a") && to.read("b") == big, "{at}");
        assert!(["a", "b"].iter().all(|n| to.dated(n) == folder.dated(n)), "{at}: a file without its date");
        assert_eq!(std::fs::read_dir(&to.0).unwrap().count(), 2, "{at}: something is left in the folder");
        // And this device goes on from what it fetched.
        to.write("a", b"a, the third version");
        let p = run(&node, 1, |s| push(s, &cfg(&state.0), &to.0, &mut entropy())).unwrap();
        assert_eq!(p.stored, vec![("a".to_string(), 1, 3, 20)], "{at}: {p:?}");
        r.is_some()
    });
    every("put-back", 10, |at| {
        let (node, folder) = (node(), Dir::new("kill-folder"));
        let (state, _) = first(&node);
        run(&node, 1, |s| snapshot(s, &cfg(&state.0), 0, 0)).unwrap();
        folder.write("a", b"a, the second version");
        run(&node, 1, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
        let work = || run(&node, 1, |s| put_back(s, &cfg(&state.0), 0, "a", &folder.0, &mut entropy()));
        let r = killed(at, work);
        work().unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(folder.read("a"), b"a", "{at}");
        holds(&format!("put-back {at}"), &node, 1, &state, &[("a", b"a")]);
        once(&format!("put-back {at}"), &node, &state, &["a"]);
        r.is_some()
    });
}

#[test]
fn a_second_device_comes_and_goes() {
    every("request, admit, join, revoke", 20, |at| {
        let (node, second) = (node(), Dir::new("kill-second"));
        let (state, _) = first(&node);
        // A person who runs all of it again. What was done already says so.
        let done = |r: Result<(), String>, says: &str| r.or_else(|e| if e.contains(says) { Ok(()) } else { Err(e) });
        let work = || -> Result<(), String> {
            let (keys, print) = match request(&second.0, &mut entropy()) {
                Err(e) if e.contains("holds a namespace key already") => return Ok(()),
                r => r?,
            };
            done(run(&node, 1, |s| admit(s, &cfg(&state.0), &keys, &print, &mut entropy())).map(drop), "a member already")?;
            done(run(&node, 2, |s| join(s, &cfg(&second.0))).map(drop), "holds a namespace key already")
        };
        let r = killed(at, work);
        work().unwrap_or_else(|e| panic!("{at}: {e}"));
        store(&node, 2, &second, "b").unwrap_or_else(|e| panic!("{at}: {e}"));
        let ab: [(&str, &[u8]); 2] = [("a", b"a"), ("b", b"b")];
        holds(&format!("join {at}"), &node, 1, &state, &ab);
        holds(&format!("join {at}"), &node, 2, &second, &ab);
        r.is_some()
    });
    every("revoke", 10, |at| {
        let (node, second) = (node(), Dir::new("kill-second"));
        let (state, _) = first(&node);
        let print = joined(&node, &state, &second);
        let work = || run(&node, 1, |s| revoke(s, &cfg(&state.0), &print, &mut entropy()));
        let r = killed(at, work);
        work().unwrap_or_else(|e| panic!("{at}: {e}"));
        store(&node, 1, &state, "c").unwrap_or_else(|e| panic!("{at}: {e}"));
        holds(&format!("revoke {at}"), &node, 1, &state, &[("a", b"a"), ("c", b"c")]);
        r.is_some()
    });
}

#[test]
fn a_new_recovery_key_and_a_recovery() {
    every("new-recovery", 10, |at| {
        let node = node();
        let (state, _) = first(&node);
        let work = || run(&node, 1, |s| new_recovery(s, &cfg(&state.0), &mut entropy()));
        let r = killed(at, work);
        // The key the last run shows is the one that opens everything.
        let shown = work().unwrap_or_else(|e| panic!("{at}: {e}")).0;
        store(&node, 1, &state, "b").unwrap_or_else(|e| panic!("{at}: {e}"));
        let next = Dir::new("kill-next");
        request(&next.0, &mut entropy()).unwrap();
        run(&node, 2, |s| recover(s, &cfg(&next.0), &shown, &mut entropy())).unwrap_or_else(|e| panic!("{at}: {e}"));
        holds(&format!("new-recovery {at}"), &node, 2, &next, &[("a", b"a"), ("b", b"b")]);
        r.is_some()
    });
    every("recover", 10, |at| {
        let node = node();
        let (_state, key) = first(&node);
        let next = Dir::new("kill-next");
        let work = || {
            request(&next.0, &mut entropy())?;
            run(&node, 2, |s| recover(s, &cfg(&next.0), &key, &mut entropy()))
        };
        let r = killed(at, work);
        if r.is_none() {
            if let Err(e) = work() {
                assert!(next.0.join("key").exists(), "{at}: {e}");
            }
        }
        store(&node, 2, &next, "b").unwrap_or_else(|e| panic!("{at}: {e}"));
        holds(&format!("recover {at}"), &node, 2, &next, &[("a", b"a"), ("b", b"b")]);
        r.is_some()
    });
}

/// A file renamed on one device and moved on the other: cut off anywhere, both have it once, under its new name.
#[test]
fn a_file_renamed() {
    let big = big();
    let setup = || {
        let (node, second, f1, f2) = (node(), Dir::new("kill-second"), Dir::new("kill-f1"), Dir::new("kill-f2"));
        let (state, _) = first(&node);
        joined(&node, &state, &second);
        f1.write("a", b"a");
        f1.write("sub/old", &big);
        run(&node, 1, |s| push(s, &cfg(&state.0), &f1.0, &mut entropy())).unwrap();
        run(&node, 2, |s| pull(s, &cfg(&second.0), &f2.0)).unwrap();
        run(&node, 2, |s| push(s, &cfg(&second.0), &f2.0, &mut entropy())).unwrap();
        std::fs::rename(f1.0.join("sub/old"), f1.0.join("new")).unwrap();
        (node, state, second, f1, f2)
    };
    let end = |what: &str, node: &Served, state: &Dir, second: &Dir, f1: &Dir, f2: &Dir| {
        for (d, s, f) in [(1, state, f1), (2, second, f2), (1, state, f1), (2, second, f2)] {
            let got = run(node, d, |sh| pull(sh, &cfg(&s.0), &f.0)).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(got.refused.is_empty(), "{what}: {got:?}");
            let p = run(node, d, |sh| push(sh, &cfg(&s.0), &f.0, &mut entropy())).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(p.skipped.is_empty(), "{what}: {p:?}");
        }
        for (d, s) in [(1, state), (2, second)] {
            holds(what, node, d, s, &[("a", b"a"), ("new", &big)]);
        }
        // Neither state goes on under the old name.
        for (d, s) in [(1, state), (2, second)] {
            let e = run(node, d, |sh| remove(sh, &cfg(&s.0), "sub/old")).unwrap_err();
            assert!(e.contains("no file of that name"), "{what}: {e}");
        }
        assert!(!f2.0.join("sub/old").exists() && f2.read("new") == big && f1.read("new") == big, "{what}");
    };
    every("push of a rename", 5, |at| {
        let (node, state, second, f1, f2) = setup();
        let work = || run(&node, 1, |s| push(s, &cfg(&state.0), &f1.0, &mut entropy()));
        let r = killed(at, work);
        work().unwrap_or_else(|e| panic!("{at}: {e}"));
        end(&format!("push of a rename {at}"), &node, &state, &second, &f1, &f2);
        r.is_some()
    });
    every("pull of a rename", 5, |at| {
        let (node, state, second, f1, f2) = setup();
        run(&node, 1, |s| push(s, &cfg(&state.0), &f1.0, &mut entropy())).unwrap();
        let r = killed(at, || run(&node, 2, |s| pull(s, &cfg(&second.0), &f2.0)));
        end(&format!("pull of a rename {at}"), &node, &state, &second, &f1, &f2);
        r.is_some()
    });
    // Two files of one name, fetched into a new folder: the older one goes aside.
    every("pull of two of one name", 5, |at| {
        let (node, second, f1, f2, new) = (node(), Dir::new("kill-second"), Dir::new("kill-f1"), Dir::new("kill-f2"), Dir::new("kill-new"));
        let (state, fresh) = (first(&node).0, Dir::new("kill-fresh"));
        joined(&node, &state, &second);
        f1.write("n", b"older");
        f2.write("n", b"newer");
        run(&node, 1, |s| push(s, &cfg(&state.0), &f1.0, &mut entropy())).unwrap();
        run(&node, 2, |s| push(s, &cfg(&second.0), &f2.0, &mut entropy())).unwrap();
        std::fs::copy(state.0.join("key"), fresh.0.join("key")).unwrap();
        let work = || run(&node, 1, |s| pull(s, &cfg(&fresh.0), &new.0));
        let r = killed(at, work);
        for _ in 0..2 {
            let got = work().unwrap_or_else(|e| panic!("{at}: {e}"));
            assert!(got.refused.is_empty(), "{at}: {got:?}");
        }
        assert_eq!((new.read("n"), new.read("n (object 2)")), (b"newer".to_vec(), b"older".to_vec()), "{at}");
        assert_eq!(std::fs::read_dir(&new.0).unwrap().count(), 3, "{at}");
        r.is_some()
    });
}
