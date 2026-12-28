// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Several of the owner's devices at the node at the same time: real sockets, one session each, sealed files,
//! and a node with one buffer that it lends in turns (`hsp_link::desk`). In the other tests one device
//! finishes before the next begins.
use hsp_core::{Rights, Volume};
use hsp_sync::members::{admit, enrol, join, request};
use hsp_sync::{check, init, pull, push};
use std::collections::BTreeMap;
use std::time::Instant;

mod served;
use served::common::Grant;
use served::{cfg, entropy, number_of, Dir, Served};

const ALL: Rights = Rights { read: true, write: true, delete: true, status: true };

fn bytes(seed: u32, n: usize) -> Vec<u8> {
    (0..n as u32).map(|i| (i ^ seed).wrapping_mul(2_246_822_519).to_le_bytes()[2]).collect()
}

fn tree(d: &Dir) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(&d.0).unwrap().flatten().filter(|e| e.file_type().unwrap().is_file()).map(|e| (e.file_name().into_string().unwrap(), std::fs::read(e.path()).unwrap())).collect()
}

/// A node with `n` devices of one family: each has its state folder and the family's key.
fn family(n: u8) -> (Served, Vec<Dir>) {
    let node = Served::start_with(Volume { snapshot: true, owner: true }, None);
    *node.grants.lock().unwrap() = (2..=n).map(|d| Grant { device: number_of(d), rights: vec![(1, ALL)], volume: Volume::default() }).collect();
    let states: Vec<Dir> = (1..=n).map(|d| Dir::new(&format!("together-state-{d}"))).collect();
    init(&states[0].0, &mut entropy()).unwrap();
    node.run(|s| enrol(s, &cfg(&states[0].0), &mut entropy())).ok().unwrap();
    for d in 2..=n {
        let state = &states[d as usize - 1].0;
        let (keys, print) = request(state, &mut entropy()).unwrap();
        node.run(|s| admit(s, &cfg(&states[0].0), &keys, &print, &mut entropy())).unwrap();
        node.run_as(d, 60_000, |s| join(s, &cfg(state))).unwrap().unwrap();
    }
    (node, states)
}

#[test]
fn three_devices_store_at_once_and_each_reads_what_all_stored() {
    let (node, states) = family(3);
    let folders: Vec<Dir> = (1..=3).map(|d| Dir::new(&format!("together-folder-{d}"))).collect();
    for (d, folder) in folders.iter().enumerate() {
        folder.write(&format!("film-{d}.bin"), &bytes(d as u32, 1_500_000));
        for i in 0..5 {
            folder.write(&format!("note-{d}-{i}.txt"), &bytes((d * 10 + i) as u32, 700 * i + 1));
        }
    }
    let start = Instant::now();
    let took: Vec<_> = std::thread::scope(|t| {
        let all: Vec<_> = (0..3)
            .map(|d| {
                let (node, state, folder) = (&node, &states[d].0, &folders[d].0);
                t.spawn(move || {
                    let pushed = node.run_as(d as u8 + 1, 20_000, |s| push(s, &cfg(state), folder, &mut entropy())).unwrap();
                    (pushed, start.elapsed())
                })
            })
            .collect();
        all.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (pushed, at) in &took {
        println!("{at:?} {pushed:?}");
    }
    let took: Vec<_> = took.into_iter().map(|(p, at)| (p.unwrap(), at)).collect();
    for (pushed, _) in &took {
        assert!(pushed.skipped.is_empty(), "{pushed:?}");
    }
    // Every device now sees all eighteen files, at the same time as the others.
    let mut want = BTreeMap::new();
    folders.iter().for_each(|f| want.extend(tree(f)));
    assert_eq!(want.len(), 18);
    std::thread::scope(|t| {
        for d in 0..3 {
            let (node, state, want) = (&node, &states[d].0, &want);
            t.spawn(move || {
                let to = Dir::new(&format!("together-got-{d}"));
                node.run_as(d as u8 + 1, 20_000, |s| pull(s, &cfg(state), &to.0)).unwrap().unwrap();
                let got = tree(&to);
                assert_eq!(got.keys().collect::<Vec<_>>(), want.keys().collect::<Vec<_>>(), "device {d}");
                assert!(got == *want, "device {d}: a file differs");
                let seen = node.run_as(d as u8 + 1, 20_000, |s| check(s, &cfg(state), false)).unwrap().unwrap();
                assert!(seen.behind.is_none() && seen.withheld == 0, "device {d}: {seen:?}");
            });
        }
    });
}

/// Runs `f` for devices 1 to `n` at the same time.
fn at_once<T: Send>(n: u8, f: impl Fn(u8) -> T + Sync) -> Vec<T> {
    std::thread::scope(|t| {
        let all: Vec<_> = (1..=n).map(|d| { let f = &f; t.spawn(move || f(d)) }).collect();
        all.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

/// Four devices store one new file each, twelve times, all at the same moment: the same number is wanted and
/// the same shared record written every time. Every file is there once, under its own number.
#[test]
fn four_devices_that_meet_at_every_file_lose_none() {
    let (node, states) = family(4);
    let folders: Vec<Dir> = (1..=4).map(|d| Dir::new(&format!("together-meet-{d}"))).collect();
    for round in 0..12u32 {
        let out = at_once(4, |d| {
            let i = d as usize - 1;
            folders[i].write(&format!("r{round:02}-{d}.txt"), &bytes(round * 8 + u32::from(d), 3_000 + round as usize));
            node.run_as(d, 20_000, |s| push(s, &cfg(&states[i].0), &folders[i].0, &mut entropy())).unwrap()
        });
        for (d, pushed) in out.iter().enumerate() {
            let p = pushed.as_ref().unwrap_or_else(|e| panic!("round {round}, device {d}: {e}"));
            assert!(p.stored.len() == 1 && p.skipped.is_empty() && p.same == round as usize, "round {round}, device {d}: {p:?}");
        }
    }
    let mut want = BTreeMap::new();
    folders.iter().for_each(|f| want.extend(tree(f)));
    let got = at_once(4, |d| {
        let to = Dir::new(&format!("together-met-{d}"));
        let pulled = node.run_as(d, 20_000, |s| pull(s, &cfg(&states[d as usize - 1].0), &to.0)).unwrap().unwrap();
        (tree(&to), pulled)
    });
    for (got, pulled) in &got {
        assert!(want.len() == 48 && *got == want, "{pulled:?}");
    }
    // Every member's checkpoint is among the shared ones: none was written over by another's.
    let seen = node.run(|s| check(s, &cfg(&states[0].0), false)).unwrap();
    assert!(seen.behind.is_none() && seen.withheld == 0 && seen.records.is_none(), "{seen:?}");
    let marks = std::fs::read(states[0].0.join("marks")).unwrap();
    assert_eq!(marks.len() / hsp_client::keys::CHECKPOINT, 4);
}

/// Two devices changed the same file and store it at the same moment: one version is kept, the other device is
/// told, nothing is written over, and its folder still has its own version.
#[test]
fn of_two_changes_to_one_file_one_is_kept_and_the_other_device_is_told() {
    let (node, states) = family(2);
    let folders: Vec<Dir> = (1..=2).map(|d| Dir::new(&format!("together-same-{d}"))).collect();
    folders[0].write("plan.txt", b"as it was");
    node.run(|s| push(s, &cfg(&states[0].0), &folders[0].0, &mut entropy())).unwrap();
    node.run_as(2, 20_000, |s| pull(s, &cfg(&states[1].0), &folders[1].0)).unwrap().unwrap();
    for round in 0..8u32 {
        // Both hold the same version; each changes it its own way.
        let texts: Vec<Vec<u8>> = (0..2).map(|d| bytes(100 + round * 2 + d, 400_000)).collect();
        let out = at_once(2, |d| {
            let i = d as usize - 1;
            folders[i].write("plan.txt", &texts[i]);
            node.run_as(d, 20_000, |s| push(s, &cfg(&states[i].0), &folders[i].0, &mut entropy())).unwrap().unwrap()
        });
        let won: Vec<usize> = (0..2).filter(|i| out[*i].stored.len() == 1).collect();
        assert_eq!(won.len(), 1, "round {round}: {out:?}");
        let (won, lost) = (won[0], 1 - won[0]);
        assert_eq!(out[lost].skipped.len(), 1, "round {round}: {out:?}");
        assert!(folders[lost].read("plan.txt") == texts[lost], "the other's own version is untouched in its folder");
        // What the node has is the winner's, whole.
        let to = Dir::new("together-same-got");
        node.run_as(won as u8 + 1, 20_000, |s| pull(s, &cfg(&states[won].0), &to.0)).unwrap().unwrap();
        assert!(to.read("plan.txt") == texts[won], "round {round}");
        // The next run says the same and still does not write over it; then the device takes the kept version.
        let again = node.run_as(lost as u8 + 1, 20_000, |s| push(s, &cfg(&states[lost].0), &folders[lost].0, &mut entropy())).unwrap().unwrap();
        assert!(again.stored.is_empty() && again.skipped.len() == 1, "round {round}: {again:?}");
        std::fs::remove_file(folders[lost].0.join("plan.txt")).unwrap();
        node.run_as(lost as u8 + 1, 20_000, |s| pull(s, &cfg(&states[lost].0), &folders[lost].0)).unwrap().unwrap();
        assert!(folders[lost].read("plan.txt") == texts[won], "round {round}");
    }
}

/// One device stores a folder of small files without a pause while another, whose listings are many pages
/// long, checks, stores and fetches: every one of its runs ends well and nothing it held is called missing.
#[test]
fn a_device_is_not_stopped_by_another_that_stores_without_a_pause() {
    let (node, states) = family(2);
    let (photos, papers) = (Dir::new("together-photos"), Dir::new("together-papers"));
    for i in 0..120 {
        papers.write(&format!("paper-{i:03}.txt"), &bytes(i, 200));
    }
    node.run_as(2, 20_000, |s| push(s, &cfg(&states[1].0), &papers.0, &mut entropy())).unwrap().unwrap();
    for i in 0..100 {
        photos.write(&format!("photo-{i:03}.jpg"), &bytes(1_000 + i, 20_000));
    }
    let over = std::sync::atomic::AtomicBool::new(false);
    let runs = std::thread::scope(|t| {
        t.spawn(|| {
            let p = node.run(|s| push(s, &cfg(&states[0].0), &photos.0, &mut entropy()));
            over.store(true, std::sync::atomic::Ordering::Relaxed);
            let p = p.unwrap();
            assert!(p.stored.len() == 100 && p.skipped.is_empty(), "{:?}", p.skipped);
        });
        let mut runs = 0;
        while !over.load(std::sync::atomic::Ordering::Relaxed) {
            runs += 1;
            papers.write(&format!("new-{runs}.txt"), &bytes(5_000 + runs, 9_000));
            let p = node.run_as(2, 20_000, |s| push(s, &cfg(&states[1].0), &papers.0, &mut entropy())).unwrap().unwrap();
            assert!(p.stored.len() == 1 && p.skipped.is_empty() && p.checked.open() == 0, "run {runs}: {p:?}");
        }
        runs
    });
    println!("{runs} runs of the second device while the first stored");
    assert!(runs >= 3);
    let to = Dir::new("together-all");
    node.run_as(2, 20_000, |s| pull(s, &cfg(&states[1].0), &to.0)).unwrap().unwrap();
    let (mut want, got) = (tree(&photos), tree(&to));
    want.extend(tree(&papers));
    assert!(got == want, "{} of {}", got.len(), want.len());
}

/// A paired device begins a long request again and again and sends only its first datagrams, on a real session:
/// the node's one buffer is wanted by it all the time. Two others store and fetch beside it.
#[test]
fn a_device_that_never_finishes_a_request_does_not_stop_the_others() {
    use ed25519_compact::{KeyPair, Seed};
    use hsp_link::device::{Device, OUT_MAX};
    let (node, states) = family(4);
    let folders: Vec<Dir> = (1..=2).map(|d| Dir::new(&format!("together-beside-{d}"))).collect();
    folders.iter().zip(1..).for_each(|(f, d)| f.write(&format!("film-{d}.bin"), &bytes(d, 3_000_000)));
    let over = std::sync::atomic::AtomicBool::new(false);
    let (begun, took) = std::thread::scope(|t| {
        let bad = t.spawn(|| {
            let (id, keys) = (KeyPair::from_seed(Seed::new([4; 32])), served::common::node().keys.public());
            let (mut device, mut random) = (Device::new(&id, &keys), entropy());
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.connect(node.addr).unwrap();
            sock.set_read_timeout(Some(std::time::Duration::from_millis(5))).unwrap();
            let (t0, request) = (Instant::now(), vec![9u8; hsp_link::STREAM_MAX]);
            let (mut out, mut d, mut answer) = ([0u8; OUT_MAX], [0u8; 2048], vec![0u8; hsp_link::STREAM_MAX]);
            let (mut begun, mut sent, mut since) = (0, 0, 0);
            while !over.load(std::sync::atomic::Ordering::Relaxed) {
                let now = t0.elapsed().as_millis() as i64;
                if device.connected(now) && (begun == 0 || now > since + 300) {
                    device.abandon();
                    device.begin(100, request.len()).unwrap();
                    (begun, sent, since) = (begun + 1, 0, now);
                }
                while let Ok(Some(n)) = device.send(now, &mut random, &request, &mut out) {
                    sent += 1;
                    if begun == 0 || sent <= 3 {
                        sock.send(&out[..n]).unwrap();
                    }
                }
                if let Ok(n) = sock.recv(&mut d) {
                    let _ = device.receive(now, &mut d[..n], &mut answer, &mut out);
                }
            }
            begun
        });
        std::thread::sleep(std::time::Duration::from_millis(400));
        let start = Instant::now();
        let out = at_once(2, |d| {
            let i = d as usize - 1;
            node.run_as(d, 20_000, |s| push(s, &cfg(&states[i].0), &folders[i].0, &mut entropy())).unwrap().unwrap()
        });
        let took = start.elapsed();
        over.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(out.iter().all(|p| p.stored.len() == 1 && p.skipped.is_empty()), "{out:?}");
        (bad.join().unwrap(), took)
    });
    println!("{begun} requests begun and not finished; two films stored beside them in {took:?}");
    assert!(begun >= 2 && took.as_secs() < 60);
    let to = Dir::new("together-beside-got");
    node.run(|s| pull(s, &cfg(&states[0].0), &to.0)).unwrap();
    let mut want = tree(&folders[0]);
    want.extend(tree(&folders[1]));
    assert!(tree(&to) == want);
}
