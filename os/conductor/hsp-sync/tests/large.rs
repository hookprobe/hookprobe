// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A folder of many files: what a run writes to its own state grows with the files, not with their square, and the
//! journal that makes it so is taken up after a run that was cut off.
use hsp_sync::files::{die_after, written, Killed};
use hsp_sync::{init, pull, push, Pulled, Pushed};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

mod served;
use served::{cfg, entropy, Dir, Served};

fn fill(folder: &Dir, n: usize) {
    for i in 0..n {
        folder.write(&format!("photos/{:03}/IMG_{i:05}.jpg", i / 200), format!("picture {i}").as_bytes());
    }
}

fn stored(node: &Served, state: &Dir, folder: &Dir) -> Result<Pushed, String> {
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy()))
}

fn fetched(node: &Served, state: &Dir, to: &Dir) -> Result<Pulled, String> {
    node.run(|s| pull(s, &cfg(&state.0), &to.0))
}

/// The files the journals are: none are left after a run that ended by itself.
fn journals(state: &Dir) -> Vec<String> {
    let mut all: Vec<String> = std::fs::read_dir(&state.0).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).filter(|n| n.ends_with(".log")).collect();
    all.sort();
    all
}

/// Bytes written to the state by a push of `n` files into an empty node, and by a pull of them.
fn cost(n: usize) -> (u64, u64) {
    let node = Served::start();
    let (state, folder, there, second) = (Dir::new("l-s"), Dir::new("l-f"), Dir::new("l-t"), Dir::new("l-s2"));
    init(&state.0, &mut entropy()).unwrap();
    std::fs::copy(state.0.join("key"), second.0.join("key")).unwrap();
    fill(&folder, n);
    let (at, t) = (written(), Instant::now());
    assert_eq!(stored(&node, &state, &folder).unwrap().stored.len(), n);
    let (up, push_took, at, t) = (written() - at, t.elapsed(), written(), Instant::now());
    assert_eq!(fetched(&node, &second, &there).unwrap().files.len(), n);
    let down = written() - at;
    println!("{n} files: {up} bytes of state in a push of {push_took:?}, {down} in a pull of {:?}", t.elapsed());
    assert!(journals(&state).is_empty() && journals(&second).is_empty());
    let t = Instant::now();
    assert_eq!((stored(&node, &state, &folder).unwrap().same, fetched(&node, &second, &there).unwrap().same), (n, n));
    println!("{n} files as they were: both in {:?}", t.elapsed());
    (up, down)
}

#[test]
fn what_a_run_writes_grows_with_the_files() {
    let (small, large) = (cost(150), cost(600));
    for (what, a, b) in [("push", small.0, large.0), ("pull", small.1, large.1)] {
        assert!(b < a * 5, "{what}: {a} bytes for 150 files, {b} for 600");
    }
}

/// For figures by hand: `FILES=2000`.
#[test]
#[ignore]
fn figures() {
    cost(std::env::var("FILES").unwrap().parse().unwrap());
}

/// A run cut off with its journals there, and a copy of its state for each case.
struct Cut {
    node: Served,
    state: Dir,
    folder: Dir,
    records: usize,
}

fn cut() -> Cut {
    let (node, state, folder) = (Served::start(), Dir::new("l-s"), Dir::new("l-f"));
    init(&state.0, &mut entropy()).unwrap();
    fill(&folder, 8);
    die_after(60);
    let r = catch_unwind(AssertUnwindSafe(|| stored(&node, &state, &folder)));
    die_after(usize::MAX);
    assert!(r.is_err_and(|e| e.is::<Killed>()));
    assert_eq!(journals(&state), ["index.log", "table.log"]);
    let records = std::fs::read_to_string(state.0.join("table.log")).unwrap().lines().count();
    assert!((3..8).contains(&records), "{records}");
    Cut { node, state, folder, records }
}

impl Cut {
    fn copy(&self) -> Dir {
        let to = Dir::new("l-copy");
        for e in std::fs::read_dir(&self.state.0).unwrap().flatten() {
            std::fs::copy(e.path(), to.0.join(e.file_name())).unwrap();
        }
        to
    }
}

/// The table's last record cut short, as a power loss leaves it: the records before it hold, the run goes on, and
/// every file is on the node once in the end.
#[test]
fn the_last_record_cut_short() {
    let c = cut();
    let (node, state, folder) = (&c.node, &c.state, &c.folder);
    let whole: Vec<Vec<u8>> = journals(state).iter().map(|j| std::fs::read(state.0.join(j)).unwrap()).collect();
    let last = |b: &[u8]| b[..b.len() - 1].iter().rposition(|c| *c == b'\n').unwrap() + 1;
    let from = last(&whole[1]);
    // And its end there without its start, as a disk that wrote the later sector first leaves it.
    let mut half = whole[1].clone();
    half[from..from + 40].fill(0);
    let upload = std::fs::read_to_string(state.0.join("pending")).unwrap();
    let upload: Vec<&str> = upload.split('\t').collect();
    let cuts = (from..whole[1].len()).step_by(9).map(|end| whole[1][..end].to_vec());
    for left in cuts.chain([half]) {
        let end = left.len();
        let copy = c.copy();
        std::fs::write(copy.0.join("table.log"), &left).unwrap();
        // Read only: the listing and the tables, nothing stored.
        let to = Dir::new("l-to");
        let got = fetched(node, &copy, &to).unwrap();
        assert!(got.refused.is_empty() && journals(&copy).is_empty(), "{end}: {got:?}");
        let table = std::fs::read_to_string(copy.0.join("table")).unwrap();
        // The records before the cut. The last one is of the upload that the run was cut off in: the node says that it has
        // it, so its row comes back as it was.
        let before = String::from_utf8_lossy(&whole[1][..from]);
        let had = |row: &&str| before.contains(&format!("+\t{row}\n"));
        assert_eq!(table.lines().filter(had).count(), before.lines().count(), "{end}");
        let back: Vec<_> = table.lines().filter(|l| !had(l)).collect();
        assert!(back.len() == 1 && back[0].starts_with(&format!("{}\t1\t{}\t", upload[0], upload[4])) && upload[10].trim_end() == back[0].rsplit('\t').next().unwrap(), "{end}: {back:?}");
    }
    let end = stored(node, state, folder).unwrap();
    assert!(end.skipped.is_empty(), "{end:?}");
    let to = Dir::new("l-to");
    assert_eq!(fetched(node, state, &to).unwrap().files.len(), 8);
}

/// A record that is damaged with whole ones after it was not left by a run that was cut off: nothing is guessed.
#[test]
fn a_damaged_record_stops_the_run() {
    let c = cut();
    for journal in ["index.log", "table.log"] {
        let copy = c.copy();
        let mut bytes = std::fs::read(copy.0.join(journal)).unwrap();
        bytes[25] ^= 1;
        std::fs::write(copy.0.join(journal), &bytes).unwrap();
        let e = stored(&c.node, &copy, &c.folder).unwrap_err();
        assert!(e.contains(journal) && e.contains("a record that is not one"), "{e}");
        assert_eq!(std::fs::read(copy.0.join(journal)).unwrap(), bytes);
    }
}

/// The power went after the table was written whole and before its journal was gone: read once more, it changes
/// nothing.
#[test]
fn a_journal_left_beside_a_finished_table() {
    let c = cut();
    let left: Vec<(String, Vec<u8>)> = journals(&c.state).into_iter().map(|j| (j.clone(), std::fs::read(c.state.0.join(j)).unwrap())).collect();
    let p = stored(&c.node, &c.state, &c.folder).unwrap();
    assert_eq!((p.stored.len() + p.same, p.skipped.len()), (8, 0), "{p:?}");
    assert!(p.same >= c.records);
    let table = std::fs::read(c.state.0.join("table")).unwrap();
    for (name, bytes) in &left {
        std::fs::write(c.state.0.join(name), bytes).unwrap();
    }
    let p = stored(&c.node, &c.state, &c.folder).unwrap();
    assert_eq!((p.same, p.stored.len()), (8, 0), "{p:?}");
    assert_eq!(std::fs::read(c.state.0.join("table")).unwrap(), table);
}
