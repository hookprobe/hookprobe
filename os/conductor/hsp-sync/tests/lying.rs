// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The shell against a node that lies, and against someone who listens on the network.
//!
//! The storage threat model does not trust the node. `hsp-client/tests/hostile.rs` lies to the library; here
//! the whole shell runs, with its state folder, over real sockets and real sessions. The node is a man in the
//! middle of its own command core: it sees every command in the clear, as a node does, and answers what it
//! likes ([`common::Liar`]).
//!
//! What each test asks: is a wrong byte ever written as the owner's, and is the owner told?
use hsp_client::msg;
use hsp_sync::members::{admit, enrol, join, request, RESERVED};
use hsp_sync::{check, init, pull, push, read, remove, snapshots, usage, verify};
use hsp_wire::{Limits, Reader};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

mod served;
use served::{big, cfg, common, entropy, Dir, Served};

#[path = "../../testkit/cbor.rs"]
mod cbor;
use cbor::Val;

/// A command's kind.
fn kind(m: &[u8]) -> u64 {
    Val::read(m).unwrap().at(1).unwrap().uint().unwrap()
}

/// Field `key` of a message's payload, changed.
fn with(m: &[u8], key: u64, change: impl FnOnce(&mut Val)) -> Vec<u8> {
    let mut v = Val::read(m).unwrap();
    if let Some(f) = v.at(5).and_then(|p| p.at(key)) {
        change(f);
    }
    v.bytes()
}

fn field(m: &[u8], key: u64) -> Option<Val> {
    Val::read(m)?.at(5)?.at(key).cloned()
}

/// The names under a folder with their bytes.
fn tree(d: &Dir) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(&d.0).unwrap().flatten().filter(|e| e.file_type().unwrap().is_file()).map(|e| (e.file_name().into_string().unwrap(), std::fs::read(e.path()).unwrap())).collect()
}

#[test]
fn a_deleted_object_listed_again_does_not_take_the_place_of_the_newer_file_of_its_name() {
    // The node says "deleted" and keeps the object; from then on it leaves it out of its lists until it lies.
    let show = Arc::new(AtomicBool::new(true));
    // And it can keep the newer object back, so that the older one is all it hands out.
    let hold = Arc::new(AtomicBool::new(false));
    let (s, h) = (show.clone(), hold.clone());
    let node = Served::lying(Box::new(move |m, d, honest| match kind(m) {
        msg::DELETE_OBJECT => {
            s.store(false, Ordering::Relaxed);
            // Any answer that carries the root generation where a delete's does.
            let (status, _) = honest(&with_kind(m, msg::GET_STORAGE_STATUS), &[]);
            let root = field(&status, 0).unwrap();
            let mut v = Val::read(&status).unwrap();
            *v.at(5).unwrap() = Val::M(vec![(Val::U(0), root)]);
            (v.bytes(), vec![])
        }
        msg::LIST_OBJECTS if !s.load(Ordering::Relaxed) => {
            let (a, _) = honest(m, d);
            (with(&a, 0, |l| if let Val::A(l) = l { l.retain(|e| !matches!(e, Val::A(e) if e[0] == Val::U(1))) }), vec![])
        }
        msg::GET_OBJECT if h.load(Ordering::Relaxed) && field(m, 0) == Some(Val::U(2)) => honest(&with(m, 0, |o| *o = Val::U(1)), d),
        _ => honest(m, d),
    }));
    let (mine, theirs, folder, out) = (Dir::new("r-mine"), Dir::new("r-theirs"), Dir::new("r-folder"), Dir::new("r-out"));
    init(&mine.0, &mut entropy()).unwrap();
    std::fs::copy(mine.0.join("key"), theirs.0.join("key")).unwrap();
    folder.write("will.txt", b"the first will");
    node.run(|s| push(s, &cfg(&mine.0), &folder.0, &mut entropy())).unwrap();
    // The owner deletes the file and later stores another of that name.
    remove_ok(&node, &mine, "will.txt");
    folder.write("will.txt", b"the last will, which counts");
    let p = node.run(|s| push(s, &cfg(&mine.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!(p.stored, [("will.txt".into(), 2, 1, 27)]);
    node.run(|s| pull(s, &cfg(&theirs.0), &out.0)).unwrap();
    assert_eq!(out.read("will.txt"), b"the last will, which counts");
    // Now the node lists the deleted object again, whole and rightly sealed, as something new.
    show.store(true, Ordering::Relaxed);
    for kept_back in [false, true] {
        hold.store(kept_back, Ordering::Relaxed);
        let got = node.run(|s| pull(s, &cfg(&theirs.0), &out.0)).unwrap();
        assert_eq!(out.read("will.txt"), b"the last will, which counts", "an older file took its place: {got:?}");
        assert!(got.refused.iter().any(|(o, why)| *o == 1 && why.contains("object 2")), "the owner is told: {got:?}");
    }
    // A device that has seen neither writes the newer one, whichever it meets first, and reads from it.
    hold.store(false, Ordering::Relaxed);
    let (new, there) = (Dir::new("r-new"), Dir::new("r-there"));
    std::fs::copy(mine.0.join("key"), new.0.join("key")).unwrap();
    assert_eq!(node.run(|s| read(s, &cfg(&new.0), "will.txt", 0, 99)).unwrap().bytes, b"the last will, which counts");
    node.run(|s| pull(s, &cfg(&new.0), &there.0)).unwrap();
    assert_eq!(there.read("will.txt"), b"the last will, which counts");
    // The other is there too, under a name that says what it is, and it stays that way.
    assert_eq!(there.read("will (object 1).txt"), b"the first will");
    let got = node.run(|s| pull(s, &cfg(&new.0), &there.0)).unwrap();
    assert!(got.files.is_empty() && got.refused.is_empty() && there.read("will.txt").len() == 27, "{got:?}");
}

/// The same request as another kind with no fields.
fn with_kind(m: &[u8], kind: u64) -> Vec<u8> {
    let mut v = Val::read(m).unwrap();
    *v.at(1).unwrap() = Val::U(kind);
    *v.at(5).unwrap() = Val::M(vec![]);
    v.bytes()
}

fn remove_ok(node: &Served, state: &Dir, name: &str) {
    node.run(|s| remove(s, &cfg(&state.0), name)).unwrap();
}

#[test]
fn a_made_up_object_does_not_push_a_new_file_among_the_shells_records() {
    // The node lists one object that does not exist, with the highest number a file can have.
    let node = Served::lying(Box::new(|m, d, honest| {
        let (a, data) = honest(m, d);
        if kind(m) != msg::LIST_OBJECTS || field(&a, 1).is_some_and(|c| c != Val::Null) {
            return (a, data);
        }
        let entry = Val::A(vec![Val::U(u64::from(RESERVED) - 1), Val::U(1), Val::U(1), Val::B(vec![0; 40])]);
        (with(&a, 0, |l| if let Val::A(l) = l { l.push(entry) }), data)
    }));
    let (state, folder) = (Dir::new("n-state"), Dir::new("n-folder"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("new.txt", b"a file that must not be stored where files are not looked for");
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    // Stored under the device's own next number, never as one of the records.
    assert_eq!(p.stored.iter().map(|f| f.1).collect::<Vec<_>>(), [1], "{p:?}");
}

#[test]
fn two_texts_are_never_sealed_under_one_key_when_a_cut_upload_is_taken_up_again() {
    // Another program changes the file while it goes up and changes it back once the link was cut. The hash is
    // the old one again; what the node was sent meanwhile is not.
    let (state, folder) = (Dir::new("t-state"), Dir::new("t-folder"));
    let (path, first) = (folder.0.join("big.bin"), big());
    let mut second = first.clone();
    second[300_000..].iter_mut().for_each(|b| *b ^= 0x55);
    let cut: Arc<Mutex<Option<Arc<AtomicUsize>>>> = Arc::default();
    // What was sent, by transfer, chunk and first block.
    type Parts = BTreeMap<(Vec<u8>, u64, u64), Vec<Vec<u8>>>;
    let sent: Arc<Mutex<Parts>> = Arc::default();
    let (c, k, p, runs) = (cut.clone(), sent.clone(), path.clone(), Arc::new(AtomicU64::new(0)));
    let seen = runs.clone();
    let node = Served::lying(Box::new(move |m, d, honest| {
        if kind(m) == msg::PUT_CHUNK {
            let (Some(Val::B(token)), Some(Val::U(chunk)), at) = (field(m, 1), field(m, 2), field(m, 4).and_then(|v| v.uint()).unwrap_or(0)) else { panic!() };
            k.lock().unwrap().entry((token, chunk, at)).or_default().push(d.to_vec());
            if seen.load(Ordering::Relaxed) == 0 {
                if (chunk, at) == (0, 0) {
                    std::fs::write(&p, &second).unwrap();
                }
                if (chunk, at) == (1, 16) {
                    // The link is gone from here on.
                    c.lock().unwrap().as_ref().unwrap().store(0, Ordering::Relaxed);
                }
            }
        }
        honest(m, d)
    }));
    *cut.lock().unwrap() = Some(node.deaf_from.clone());
    init(&state.0, &mut entropy()).unwrap();
    std::fs::write(&path, &first).unwrap();
    assert!(node.run_for(700, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).is_err(), "the link was cut");
    assert!(state.0.join("pending").exists());
    std::fs::write(&path, &first).unwrap();
    runs.store(1, Ordering::Relaxed);
    node.deaf_from.store(usize::MAX, Ordering::Relaxed);
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!(p.stored.len(), 1, "{p:?}");
    for ((_, chunk, at), parts) in sent.lock().unwrap().iter() {
        assert!(parts.iter().all(|x| *x == parts[0]), "chunk {chunk}, block {at}: two texts under one key; the node can take their difference");
    }
    let out = Dir::new("t-out");
    node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap();
    assert!(out.read("big.bin") == first);
}

#[test]
fn a_node_that_swaps_forgets_or_answers_old_is_refused_and_named() {
    // Which lie the node tells now.
    const HONEST: usize = 0;
    const SWAP: usize = 1; // object 1 is answered where object 2 was asked for
    const OLD: usize = 2; // the first version's record and chunks, under the newest generation
    const HIDE: usize = 3; // object 2 is not listed
    const NOTHING: usize = 4; // "committed", and nothing was
    const NONE: usize = 5; // object 2 has no chunks
    const MORE: usize = 6; // object 2 has more chunks than it has
    let mode = Arc::new(AtomicUsize::new(HONEST));
    let now = mode.clone();
    // Every honest answer to a GET, by object and part, first one kept.
    let mut kept: BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
    let node = Served::lying(Box::new(move |m, d, honest| {
        let asked = kind(m);
        let get = asked == msg::GET_OBJECT;
        let place = |m: &[u8]| Val::read(m).unwrap().at(5).unwrap().bytes();
        match now.load(Ordering::Relaxed) {
            SWAP if get && field(m, 0) == Some(Val::U(2)) => honest(&with(m, 0, |o| *o = Val::U(1)), d),
            OLD if get => {
                let (new, data) = honest(m, d);
                let Some((old, old_data)) = kept.get(&place(m)) else { return (new, data) };
                // The old payload in an answer to this request, with the generation the index knows.
                let (mut v, mut payload) = (Val::read(&new).unwrap(), Val::read(old).unwrap().at(5).unwrap().clone());
                if let (Some(g), Some(newest)) = (payload.at(0), v.at(5).and_then(|p| p.at(0)).cloned()) {
                    *g = newest;
                }
                *v.at(5).unwrap() = payload;
                (v.bytes(), old_data.clone())
            }
            lie @ (NONE | MORE) if get && field(m, 0) == Some(Val::U(2)) && field(m, 1).is_none() => {
                let (a, data) = honest(m, d);
                (with(&a, 1, |chunks| *chunks = Val::U(if lie == NONE { 0 } else { 9 })), data)
            }
            HIDE if asked == msg::LIST_OBJECTS => {
                let (a, data) = honest(m, d);
                (with(&a, 0, |l| if let Val::A(l) = l { l.retain(|e| !matches!(e, Val::A(e) if e[0] == Val::U(2))) }), data)
            }
            NOTHING if asked == msg::COMMIT_OBJECT => {
                let (status, _) = honest(&with_kind(m, msg::GET_STORAGE_STATUS), &[]);
                let (Some(object), Some(Val::U(base)), Some(root)) = (field(m, 4), field(m, 5), field(&status, 0)) else { panic!() };
                let mut v = Val::read(&status).unwrap();
                *v.at(5).unwrap() = Val::M(vec![(Val::U(0), object), (Val::U(1), Val::U(base + 1)), (Val::U(2), Val::U(1)), (Val::U(3), root)]);
                (v.bytes(), vec![])
            }
            _ => {
                let a = honest(m, d);
                if get {
                    kept.entry(place(m)).or_insert_with(|| a.clone());
                }
                a
            }
        }
    }));
    let tell = |lie: usize| mode.store(lie, Ordering::Relaxed);
    let (state, folder) = (Dir::new("s-state"), Dir::new("s-folder"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("a.txt", b"the first file");
    folder.write("b.txt", b"the second file, as it was");
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    let fresh = |name: &str| {
        // A device with the key and this device's index, and nothing fetched: it reads everything.
        let d = Dir::new(name);
        for f in ["key", "index"] {
            std::fs::copy(state.0.join(f), d.0.join(f)).unwrap();
        }
        d
    };
    // The node keeps what it answered for the first versions.
    let out = Dir::new("s-out");
    node.run(|s| pull(s, &cfg(&fresh("s-0").0), &out.0)).unwrap();
    folder.write("b.txt", b"the second file, as it is.");
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();

    for (lie, name) in [(SWAP, "s-1"), (OLD, "s-2"), (NONE, "s-3"), (MORE, "s-4")] {
        tell(lie);
        let out = Dir::new("s-got");
        let got = node.run(|s| pull(s, &cfg(&fresh(name).0), &out.0)).unwrap();
        assert_eq!(got.refused.iter().map(|r| r.0).collect::<Vec<_>>(), [2], "lie {lie}: {got:?}");
        assert_eq!(tree(&out), [("a.txt".to_string(), b"the first file".to_vec())].into(), "lie {lie}");
        let v = node.run(|s| verify(s, &cfg(&state.0), None, None)).unwrap();
        assert_eq!(v.refused.len(), 1, "lie {lie}: {v:?}");
        assert!(node.run(|s| read(s, &cfg(&state.0), "b.txt", 0, 99)).is_err(), "lie {lie}");
    }
    tell(HIDE);
    let c = node.run(|s| check(s, &cfg(&state.0), false)).unwrap();
    assert_eq!((c.open(), c.objects), (1, 2), "{c:?}");
    // The hidden file is not stored again as something new, and not dropped.
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), p.skipped.len()), (0, 1), "{p:?}");
    // "Stored", and it was not: the device believes it for this run, and the next look says so.
    tell(NOTHING);
    folder.write("c.txt", b"never stored");
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!(p.stored.len(), 1);
    let c = node.run(|s| check(s, &cfg(&state.0), false)).unwrap();
    assert_eq!((c.open(), c.objects), (1, 3), "{c:?}");
    tell(HONEST);
    assert_eq!(node.run(|s| check(s, &cfg(&state.0), false)).unwrap().open(), 1);
}

#[test]
fn a_file_said_to_have_no_chunks_is_refused_by_a_read_that_knows_it() {
    // Found by the random lies below: a read remembers how long a file's chunks are, and the next one counted
    // with the node's number of them, 0.
    let lie = Arc::new(AtomicBool::new(false));
    let l = lie.clone();
    let node = Served::lying(Box::new(move |m, d, honest| {
        let (a, data) = honest(m, d);
        let record = kind(m) == msg::GET_OBJECT && field(m, 1).is_none() && l.load(Ordering::Relaxed);
        (if record { with(&a, 1, |chunks| *chunks = Val::U(0)) } else { a }, data)
    }));
    let (state, folder) = (Dir::new("z-state"), Dir::new("z-folder"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("big.bin", &big());
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!(node.run(|s| read(s, &cfg(&state.0), "big.bin", 300_000, 9)).unwrap().bytes, big()[300_000..300_009]);
    lie.store(true, Ordering::Relaxed);
    assert!(node.run(|s| read(s, &cfg(&state.0), "big.bin", 300_000, 9)).is_err());
}

/// xorshift64*: the only source of choices, so a failure names the seed that made it.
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
}

/// Some number, string or list of the tree, changed as a liar would: extremes, neighbours, cut or doubled lists.
fn bend(v: &mut Val, r: &mut Rng) {
    match v {
        Val::M(m) if !m.is_empty() => {
            let i = r.below(m.len());
            bend(&mut m[i].1, r);
        }
        Val::A(a) if !a.is_empty() && r.below(3) > 0 => {
            let i = r.below(a.len());
            bend(&mut a[i], r);
        }
        Val::A(a) => match (a.len(), r.below(3)) {
            (0, _) => a.push(Val::A(vec![Val::U(r.next() >> r.below(64)), Val::U(1), Val::U(1), Val::B(vec![7; 40])])),
            (n, 0) => drop(a.remove(r.below(n))),
            (_, 1) => a.extend(a.clone()),
            _ => a.reverse(),
        },
        Val::U(n) => {
            *n = [n.wrapping_add(1), n.wrapping_sub(1), 0, u64::MAX, u64::from(u32::MAX), u64::from(RESERVED) - 1, r.next() >> r.below(64)][r.below(7)];
        }
        Val::B(b) if !b.is_empty() => {
            let i = r.below(b.len());
            b[i] ^= 1 << r.below(8);
        }
        other => *other = [Val::Null, Val::U(0), Val::Bool(true), Val::B(vec![])][r.below(4)].clone(),
    }
}

/// One answer in `every` changed: a field bent, an earlier answer's payload, bytes flipped, data cut, or data
/// changed with the hash beside it made to fit.
fn liar(seed: u64, every: usize, on: Arc<AtomicBool>) -> common::Liar {
    let (mut r, mut earlier) = (Rng(seed | 1), vec![]);
    Box::new(move |m, d, honest| {
        let (mut a, mut data) = honest(m, d);
        let said = (a.clone(), data.clone());
        if on.load(Ordering::Relaxed) && r.below(every) == 0 {
            match r.below(10) {
                0..=3 => {
                    let mut v = Val::read(&a).unwrap();
                    if let Some(p) = v.at(5) {
                        bend(p, &mut r);
                    }
                    a = v.bytes();
                }
                4 if !earlier.is_empty() => {
                    // What it said before, as the answer to this request.
                    let (old, old_data): &(Vec<u8>, Vec<u8>) = &earlier[r.below(earlier.len())];
                    let (mut v, mut o) = (Val::read(&a).unwrap(), Val::read(old).unwrap());
                    if let (Some(p), Some(q)) = (v.at(5), o.at(5)) {
                        *p = q.clone();
                    }
                    (a, data) = (v.bytes(), old_data.clone());
                }
                5 => {
                    let i = r.below(a.len());
                    a[i] ^= 1 << r.below(8);
                }
                6 | 7 if !data.is_empty() => {
                    let i = r.below(data.len());
                    data[i] ^= 1 << r.below(8);
                    // A chunk in one part: the hash beside it is made right again, as a liar would, so that
                    // what refuses the bytes is the owner's key and not the transport's sum.
                    if field(&a, 3) == Some(Val::U((data.len() / hsp_client::BLOCK) as u64)) {
                        a = with(&a, 2, |h| *h = Val::B(sha2::Sha256::digest(&data).to_vec()));
                    }
                }
                _ => data.truncate(r.below(data.len() + 1)),
            }
            a.truncate(common::MSG_MAX);
        }
        if earlier.len() < 64 {
            earlier.push(said);
        }
        (a, data)
    })
}

/// Trials of [`no_wrong_byte_is_written_whatever_the_node_answers`]; `HEQK_LIES` for more.
fn trials() -> u64 {
    std::env::var("HEQK_LIES").ok().and_then(|n| n.parse().ok()).unwrap_or(24)
}

#[test]
fn no_wrong_byte_is_written_whatever_the_node_answers() {
    let next = AtomicU64::new(0);
    std::thread::scope(|threads| {
        for _ in 0..4 {
            threads.spawn(|| loop {
                let seed = next.fetch_add(1, Ordering::Relaxed);
                if seed >= trials() {
                    return;
                }
                trial(seed);
            });
        }
    });
}

/// A device's life with a node that lies in one answer of a few: what it writes is what some device stored
/// under that name, whatever was answered.
fn trial(seed: u64) {
    let on = Arc::new(AtomicBool::new(false));
    let node = Served::lying(liar(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5eed, 2 + (seed % 12) as usize, on.clone()));
    let (state, second, folder, out) = (Dir::new("w-state"), Dir::new("w-second"), Dir::new("w-folder"), Dir::new("w-out"));
    let mut stored: HashSet<(String, Vec<u8>)> = HashSet::new();
    let mut write = |name: &str, bytes: Vec<u8>| {
        folder.write(name, &bytes);
        stored.insert((name.into(), bytes));
    };
    init(&state.0, &mut entropy()).unwrap();
    write("small.txt", format!("a small file of trial {seed}").into_bytes());
    write("big.bin", big()[..300_000].to_vec());
    write("empty", vec![]);
    let c = cfg(&state.0);
    // Honest at first in some trials, so that lies meet a state with something in it.
    on.store(seed.is_multiple_of(3), Ordering::Relaxed);
    let _ = node.run(|s| push(s, &c, &folder.0, &mut entropy()));
    let _ = node.run(|s| enrol(s, &c, &mut entropy()));
    if let Ok((keys, print)) = request(&second.0, &mut entropy()) {
        let _ = node.run(|s| admit(s, &c, &keys, &print, &mut entropy()));
    }
    on.store(true, Ordering::Relaxed);
    let joined = cfg(&second.0);
    let _ = node.run(|s| join(s, &joined));
    for round in 0..3 {
        write("small.txt", format!("trial {seed}, round {round}").into_bytes());
        let _ = node.run(|s| push(s, &c, &folder.0, &mut entropy()));
        let _ = node.run(|s| pull(s, &c, &out.0));
        let _ = node.run(|s| pull(s, &joined, &out.0));
        if let Ok(p) = node.run(|s| read(s, &c, "big.bin", 260_000, 20_000)) {
            assert!(p.bytes == big()[260_000..280_000], "seed {seed}: wrong bytes read");
        }
        if let Ok(v) = node.run(|s| verify(s, &c, None, None)) {
            assert!(v.whole.iter().all(|f| ["small.txt", "big.bin", "empty"].contains(&f.0.as_str())), "seed {seed}: a file nobody stored is whole: {v:?}");
        }
        let _ = node.run(|s| (check(s, &c, round == 2).is_ok(), snapshots(s, &c).is_ok(), usage(s, &c).is_ok()));
        if round == 1 {
            let _ = node.run(|s| remove(s, &c, "small.txt"));
        }
        for (name, bytes) in tree(&out) {
            assert!(name.starts_with(".hsp-sync") || stored_has(&folder, &name, &bytes, seed), "seed {seed}, round {round}: {name} holds {} bytes nobody stored", bytes.len());
        }
    }
    // Its own files are still what it wrote, and its state still opens: an honest answer gives a finding or an
    // error, never a damaged state.
    on.store(false, Ordering::Relaxed);
    if let Err(e) = node.run(|s| check(s, &c, false)) {
        assert!(!e.contains("damaged") && !e.contains("not a key file") && !e.contains("a line that is not one"), "seed {seed}: {e}");
    }
}

/// Whether these bytes were ever stored under this name in that trial.
fn stored_has(folder: &Dir, name: &str, bytes: &[u8], seed: u64) -> bool {
    match name {
        "small.txt" => bytes == format!("a small file of trial {seed}").as_bytes() || (0..3).any(|r| bytes == format!("trial {seed}, round {r}").as_bytes()),
        _ => folder.read(name) == bytes,
    }
}

/// Every run of `WINDOW` bytes of `hay`, for looking a needle up.
const LOOK: usize = 12;
fn runs(hay: &[Vec<u8>]) -> HashSet<[u8; LOOK]> {
    hay.iter().flat_map(|d| d.windows(LOOK)).map(|w| w.try_into().unwrap()).collect()
}
fn found(all: &HashSet<[u8; LOOK]>, needle: &[u8]) -> bool {
    needle.windows(LOOK).any(|w| all.contains(w))
}

#[test]
fn a_listener_on_the_network_reads_no_content_no_name_no_key_and_no_command() {
    // Every datagram, both ways, of two devices' whole life: the first stores and enrols, the second is
    // admitted, joins, fetches and stores. The node's own view of each command is kept beside it.
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let s = seen.clone();
    let node = Served::lying(Box::new(move |m, d, honest| {
        let (a, data) = honest(m, d);
        s.lock().unwrap().extend([m.to_vec(), d.to_vec(), a.clone(), data.clone()]);
        (a, data)
    }));
    node.capture();
    let (first, second, folder, out) = (Dir::new("l-first"), Dir::new("l-second"), Dir::new("l-folder"), Dir::new("l-out"));
    init(&first.0, &mut entropy()).unwrap();
    let text = b"Dear Ana, the test results came back and the doctor wants to see us on Monday.";
    folder.write("letter-to-ana-about-the-results.txt", text);
    folder.write("photos-of-the-garden.bin", &big());
    node.run(|s| push(s, &cfg(&first.0), &folder.0, &mut entropy())).unwrap();
    let enrolled = node.run(|s| enrol(s, &cfg(&first.0), &mut entropy())).unwrap();
    let (keys, print) = request(&second.0, &mut entropy()).unwrap();
    node.run(|s| admit(s, &cfg(&first.0), &keys, &print, &mut entropy())).unwrap();
    node.run(|s| join(s, &cfg(&second.0))).unwrap();
    assert_eq!(node.run(|s| pull(s, &cfg(&second.0), &out.0)).unwrap().files.len(), 2);
    folder.write("reply.txt", b"We will both be there, do not worry about the car.");
    node.run(|s| push(s, &cfg(&second.0), &folder.0, &mut entropy())).unwrap();

    let wire = node.wire.lock().unwrap().take().unwrap();
    let bytes: usize = wire.iter().map(Vec::len).sum();
    assert!(wire.len() > 1000 && bytes > 2 * 700_000, "the capture holds the traffic: {} datagrams, {bytes} bytes", wire.len());
    let seen = seen.lock().unwrap();
    let (on_wire, at_node) = (runs(&wire), runs(&seen));
    // The secrets, in the bytes a program would send: contents, names, namespace keys, both devices' secrets
    // and the recovery key as it is written down.
    let raw = |d: &Dir, f: &str| -> Vec<Vec<u8>> {
        let text = std::fs::read_to_string(d.0.join(f)).unwrap();
        text.lines().map(|l| l.rsplit('\t').next().unwrap()).map(|h| (0..32).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()).collect()
    };
    let mut secrets: Vec<(String, Vec<u8>)> = vec![("a file".into(), text.to_vec()), ("a large file".into(), big()), ("the reply".into(), folder.read("reply.txt")), ("the recovery key".into(), enrolled.recovery.clone().into_bytes())];
    secrets.extend(tree(&folder).into_keys().filter(|n| n.len() >= LOOK).map(|n| (format!("the name {n}"), n.into_bytes())));
    for (d, f) in [(&first, "key"), (&first, "device"), (&second, "key"), (&second, "device")] {
        secrets.extend(raw(d, f).into_iter().map(|k| (f.to_string(), k)));
    }
    assert!(secrets.len() >= 10);
    for (what, secret) in &secrets {
        assert!(!found(&on_wire, secret), "{what} is on the wire");
        assert!(!found(&at_node, secret), "{what} reached the node");
    }
    // The search finds what is there: the roster's public keys are plain to the node by design. And the wire
    // hides even that, and every sealed byte: nothing the node reads is seen on the way to it.
    let public: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&keys[2 * i..2 * i + 2], 16).unwrap()).collect();
    assert!(found(&at_node, &public), "the search misses what is there");
    let shared = seen.iter().filter(|m| m.len() >= 64).filter(|m| m.windows(LOOK).any(|w| w.iter().collect::<BTreeSet<_>>().len() > 6 && on_wire.contains(w))).count();
    assert_eq!(shared, 0, "a command or an answer is readable on the wire");
    // Every command was read by the strict reader before it was looked at.
    assert!(seen.iter().step_by(4).all(|m| Reader::new(m, &Limits::CONTROL).is_ok()));
}
