// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The state folder itself: brought back from an old backup, and wanted by two programs at once.
use hsp_core::{Rights, Volume};
use hsp_measure::Shell;
use hsp_sync::files::hold;
use hsp_sync::members::{admit, enrol, join, request, revoke};
use hsp_sync::{check, init, pull, push, remove};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod served;
use served::common::Grant;
use served::{big, cfg, entropy, number_of, Dir, Served};

const ALL: Rights = Rights { read: true, write: true, delete: true, status: true };

fn node() -> Served {
    let node = Served::start_with(Volume { snapshot: true, owner: true }, None);
    *node.grants.lock().unwrap() = (2..=4).map(|d| Grant { device: number_of(d), rights: vec![(1, ALL)], volume: Volume::default() }).collect();
    node
}

fn run<T>(node: &Served, d: u8, f: impl FnOnce(&mut Shell<'_, '_>) -> Result<T, String>) -> Result<T, String> {
    node.run_as(d, 20_000, f).ok_or("no session")?
}

/// A copy of a state folder, as a backup program makes one.
fn backup(state: &Dir) -> Dir {
    let copy = Dir::new("state-backup");
    for e in std::fs::read_dir(&state.0).unwrap().flatten() {
        std::fs::copy(e.path(), copy.0.join(e.file_name())).unwrap();
    }
    copy
}

fn joined(node: &Served, state: &Dir, second: &Dir, d: u8) -> String {
    let (keys, print) = request(&second.0, &mut entropy()).unwrap();
    run(node, 1, |s| admit(s, &cfg(&state.0), &keys, &print, &mut entropy())).unwrap();
    run(node, d, |s| join(s, &cfg(&second.0))).unwrap();
    print
}

/// A computer is set up again from a backup: its state folder is the one of last week, its files are today's or
/// last week's too. Meanwhile it had stored, replaced and removed files, and a member was revoked.
#[test]
fn a_state_from_an_old_backup() {
    for (files_too, pull_first) in [(false, false), (true, false), (false, true), (true, true)] {
        let what = format!("files from the backup too: {files_too}, fetched first: {pull_first}");
        let (node, state, folder) = (node(), Dir::new("state-own"), Dir::new("state-folder"));
        let (second, third) = (Dir::new("state-second"), Dir::new("state-third"));
        init(&state.0, &mut entropy()).unwrap();
        run(&node, 1, |s| enrol(s, &cfg(&state.0), &mut entropy())).ok().unwrap();
        joined(&node, &state, &second, 2);
        let lost = joined(&node, &state, &third, 3);
        let big = big();
        for (name, text) in [("a", &b"a"[..]), ("b", b"b"), ("same", b"same")] {
            folder.write(name, text);
        }
        run(&node, 1, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();

        let old = backup(&state);
        // The week after.
        folder.write("a", b"a, the second version");
        folder.write("c", &big);
        run(&node, 1, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
        run(&node, 1, |s| remove(s, &cfg(&state.0), "b")).unwrap();
        std::fs::remove_file(folder.0.join("b")).unwrap();
        run(&node, 1, |s| revoke(s, &cfg(&state.0), &lost, &mut entropy())).unwrap();
        folder.write("d", b"d, under the new key");
        run(&node, 1, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
        let now: Vec<(&str, Vec<u8>)> = ["a", "c", "d", "same"].into_iter().map(|n| (n, folder.read(n))).collect();
        if files_too {
            folder.write("a", b"a");
            for gone in ["c", "d"] {
                std::fs::remove_file(folder.0.join(gone)).unwrap();
            }
        }

        if pull_first {
            run(&node, 1, |s| pull(s, &cfg(&old.0), &folder.0)).unwrap();
        }
        // The first thing the computer does is what it does every day.
        let p = run(&node, 1, |s| push(s, &cfg(&old.0), &folder.0, &mut entropy())).unwrap();
        // Fetched first, there is nothing to store. Not fetched, a new file of that week is stored once more under
        // another number: the old state does not know it for its own. Nothing goes over anything.
        let again = if pull_first || files_too { 0 } else { 2 };
        assert!(p.stored.len() == again && p.stored.iter().all(|f| f.2 == 1), "{what}: {p:?}");
        assert_eq!(p.skipped.len(), usize::from(!pull_first), "{what}: {p:?}");
        let to = Dir::new("state-to");
        let got = run(&node, 2, |s| pull(s, &cfg(&second.0), &to.0)).unwrap();
        assert_eq!((got.files.len(), got.refused.len()), (now.len() + again, 0), "{what}: {got:?}");
        for (name, bytes) in &now {
            assert!(to.read(name) == *bytes, "{what}: {name} is not what was stored last");
        }
        // The way out: fetch, then go on.
        run(&node, 1, |s| pull(s, &cfg(&old.0), &folder.0)).unwrap();
        for (name, bytes) in &now {
            assert!(folder.read(name) == *bytes, "{what}: {name} after the pull");
        }
        for (name, _) in &now {
            folder.write(name, b"the version after the backup");
        }
        let p = run(&node, 1, |s| push(s, &cfg(&old.0), &folder.0, &mut entropy())).unwrap();
        assert!(p.stored.len() == now.len() && p.skipped.is_empty(), "{what}: {p:?}");
        let c = run(&node, 1, |s| check(s, &cfg(&old.0), false)).unwrap();
        // The file removed in that week is all that is left to say.
        assert!(matches!(c.findings[..], [hsp_client::Finding::Gone { object: 2, .. }]), "{what}: {c:?}");
    }
}

/// While one program works with a state another is told so and does nothing; the one after a killed program is not.
#[test]
fn two_programs_at_once() {
    let program = || Command::new(env!("CARGO_BIN_EXE_hsp-sync"));
    let state = Dir::new("state-two");
    let make = |state: &Dir| program().args(["init", "--state"]).arg(&state.0).output().unwrap();
    let held = hold(&state.0).unwrap().unwrap();
    let o = make(&state);
    let said = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(!o.status.success() && said.contains("another hsp-sync is at work"), "{said}");
    assert!(!state.0.join("key").exists());
    drop(held);
    assert!(make(&state).status.success());

    // A program that waits for a node that is not there, and is killed.
    let keys = Dir::new("state-keys");
    let key = keys.0.join("key-file");
    let public = served::common::node().keys.public();
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    std::fs::write(&key, format!("seed={}\nnode_x25519={}\nnode_mlkem768={}\n", hex(&[1; 32]), hex(&public.x_pk()), hex(public.k_ek_bytes()))).unwrap();
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let at = silent.local_addr().unwrap().to_string();
    let mut first = program().args(["check", "--node", &at, "--wait", "20", "--key-file"]).arg(&key).arg("--state").arg(&state.0).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    let t = Instant::now();
    while hold(&state.0).is_ok() {
        assert!(t.elapsed() < Duration::from_secs(10) && first.try_wait().unwrap().is_none(), "the first program does not hold the state");
        std::thread::sleep(Duration::from_millis(5));
    }
    first.kill().unwrap();
    first.wait().unwrap();
    assert!(hold(&state.0).unwrap().is_some(), "a killed program still holds the state");
    // A folder that is not there is not made by asking.
    assert!(hold(&state.0.join("none")).unwrap().is_none() && !state.0.join("none").exists());
}

fn two_devices() -> (Served, Dir, Dir) {
    let (node, first, second) = (node(), Dir::new("state-one"), Dir::new("state-second"));
    init(&first.0, &mut entropy()).unwrap();
    run(&node, 1, |s| enrol(s, &cfg(&first.0), &mut entropy())).ok().unwrap();
    joined(&node, &first, &second, 2);
    (node, first, second)
}

/// Two devices write one file in turn: each fetches what the other stored, changes it and stores it.
#[test]
fn a_file_goes_back_and_forth() {
    let (node, one, two) = two_devices();
    let folders = [Dir::new("state-f1"), Dir::new("state-f2")];
    for turn in 0..6u8 {
        let d = turn % 2;
        let (state, folder) = ([&one, &two][d as usize], &folders[d as usize]);
        if turn > 0 {
            let got = run(&node, d + 1, |s| pull(s, &cfg(&state.0), &folder.0)).unwrap();
            assert!(got.refused.is_empty() && folder.read("a") == [turn - 1; 9], "{turn}: {got:?}");
        }
        folder.write("a", &[turn; 9]);
        let p = run(&node, d + 1, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
        assert_eq!(p.stored, vec![("a".to_string(), 1, u64::from(turn) + 1, 9)], "{turn}: {p:?}");
    }
}

/// A file changed here and not stored yet is not written over by a newer version from elsewhere.
#[test]
fn a_pull_keeps_a_change_that_was_not_stored() {
    let (node, one, two) = two_devices();
    let (f1, f2) = (Dir::new("state-f1"), Dir::new("state-f2"));
    f1.write("a", b"first");
    run(&node, 1, |s| push(s, &cfg(&one.0), &f1.0, &mut entropy())).unwrap();
    run(&node, 2, |s| pull(s, &cfg(&two.0), &f2.0)).unwrap();
    f2.write("a", b"from the other device");
    f2.write("new", b"their new file");
    run(&node, 2, |s| push(s, &cfg(&two.0), &f2.0, &mut entropy())).unwrap();
    f1.write("a", b"changed here, not stored");
    f1.write("new", b"a file of the same name, not stored");
    let got = run(&node, 1, |s| pull(s, &cfg(&one.0), &f1.0)).unwrap();
    assert_eq!((f1.read("a"), f1.read("new")), (b"changed here, not stored".to_vec(), b"a file of the same name, not stored".to_vec()), "{got:?}");
    assert!(got.files.is_empty() && got.refused.len() == 2, "{got:?}");
    // Moved away, the other's version comes.
    for name in ["a", "new"] {
        std::fs::rename(f1.0.join(name), f1.0.join(format!("{name} mine"))).unwrap();
    }
    let got = run(&node, 1, |s| pull(s, &cfg(&one.0), &f1.0)).unwrap();
    assert!(got.files.len() == 2 && f1.read("a") == b"from the other device", "{got:?}");
    f1.write("a", b"both together");
    let p = run(&node, 1, |s| push(s, &cfg(&one.0), &f1.0, &mut entropy())).unwrap();
    assert!(p.skipped.is_empty() && p.stored.len() == 3, "{p:?}");
}

/// Fetched into another folder than the one that is stored, a newer version does not make the old file in the
/// stored folder a change of its own.
#[test]
fn a_pull_to_a_side_folder_changes_nothing_for_the_stored_one() {
    let (node, one, two) = two_devices();
    let (f1, f2, side) = (Dir::new("state-f1"), Dir::new("state-f2"), Dir::new("state-side"));
    f1.write("a", b"first");
    run(&node, 1, |s| push(s, &cfg(&one.0), &f1.0, &mut entropy())).unwrap();
    run(&node, 2, |s| pull(s, &cfg(&two.0), &f2.0)).unwrap();
    f2.write("a", b"second");
    run(&node, 2, |s| push(s, &cfg(&two.0), &f2.0, &mut entropy())).unwrap();
    for _ in 0..2 {
        run(&node, 1, |s| pull(s, &cfg(&one.0), &side.0)).unwrap();
        assert_eq!(side.read("a"), b"second");
        let p = run(&node, 1, |s| push(s, &cfg(&one.0), &f1.0, &mut entropy())).unwrap();
        assert!(p.stored.is_empty() && p.skipped.len() == 1, "{p:?}");
    }
    // Copied over by hand, and changed.
    std::fs::copy(side.0.join("a"), f1.0.join("a")).unwrap();
    run(&node, 1, |s| pull(s, &cfg(&one.0), &f1.0)).unwrap();
    f1.write("a", b"third");
    let p = run(&node, 1, |s| push(s, &cfg(&one.0), &f1.0, &mut entropy())).unwrap();
    assert_eq!(p.stored, vec![("a".to_string(), 1, 3, 5)], "{p:?}");
}
