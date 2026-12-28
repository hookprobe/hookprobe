// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! An ordinary week of two people with a folder each: files of the same name, files renamed and removed, and names
//! a disk takes for one.
use hsp_core::{Rights, Volume};
use hsp_measure::Shell;
use hsp_sync::members::{admit, enrol, join, request};
use hsp_sync::{check, init, pull, push, remove, Pulled, Pushed};
use std::path::Path;

mod served;
use served::common::Grant;
use served::{cfg, entropy, number_of, Dir, Served};

const ALL: Rights = Rights { read: true, write: true, delete: true, status: true };

/// Two members of one namespace, each with its state and its folder.
struct Two {
    node: Served,
    state: [Dir; 2],
    folder: [Dir; 2],
}

fn two() -> Two {
    let node = Served::start_with(Volume { snapshot: true, owner: true }, None);
    *node.grants.lock().unwrap() = (2..=4).map(|d| Grant { device: number_of(d), rights: vec![(1, ALL)], volume: Volume::default() }).collect();
    let t = Two { node, state: [Dir::new("week-s1"), Dir::new("week-s2")], folder: [Dir::new("week-f1"), Dir::new("week-f2")] };
    init(&t.state[0].0, &mut entropy()).unwrap();
    t.run(0, |s| enrol(s, &cfg(&t.state[0].0), &mut entropy())).ok().unwrap();
    let (keys, print) = request(&t.state[1].0, &mut entropy()).unwrap();
    t.run(0, |s| admit(s, &cfg(&t.state[0].0), &keys, &print, &mut entropy())).unwrap();
    t.run(1, |s| join(s, &cfg(&t.state[1].0))).unwrap();
    t
}

impl Two {
    fn run<T>(&self, d: usize, f: impl FnOnce(&mut Shell<'_, '_>) -> Result<T, String>) -> Result<T, String> {
        self.node.run_as(d as u8 + 1, 20_000, f).ok_or("no session")?
    }
    fn push(&self, d: usize) -> Pushed {
        self.run(d, |s| push(s, &cfg(&self.state[d].0), &self.folder[d].0, &mut entropy())).unwrap()
    }
    fn pull(&self, d: usize) -> Pulled {
        self.run(d, |s| pull(s, &cfg(&self.state[d].0), &self.folder[d].0)).unwrap()
    }
    fn remove(&self, d: usize, name: &str) -> Result<(u32, u64), String> {
        self.run(d, |s| remove(s, &cfg(&self.state[d].0), name))
    }
    fn rename(&self, d: usize, from: &str, to: &str) {
        std::fs::rename(self.folder[d].0.join(from), self.folder[d].0.join(to)).unwrap();
    }
    /// The files and folders of device `d`, `name=text`, a folder as `name/`.
    fn has(&self, d: usize) -> Vec<String> {
        fn walk(at: &Path, under: &str, out: &mut Vec<String>) {
            for e in std::fs::read_dir(at).unwrap().flatten() {
                let name = format!("{under}{}", e.file_name().to_str().unwrap());
                if e.path().is_dir() {
                    out.push(format!("{name}/"));
                    walk(&e.path(), &format!("{name}/"), out);
                } else {
                    out.push(format!("{name}={}", String::from_utf8(std::fs::read(e.path()).unwrap()).unwrap()));
                }
            }
        }
        let mut out = vec![];
        walk(&self.folder[d].0, "", &mut out);
        out.sort();
        out
    }
    /// Both fetch and store in turn: nothing more is stored, and both folders are `want`.
    fn at_rest(&self, want: &[&str]) {
        for d in [0, 1, 0, 1] {
            let got = self.pull(d);
            assert!(got.refused.is_empty(), "{d}: {got:?}");
            let p = self.push(d);
            assert!(p.stored.is_empty() && p.skipped.is_empty(), "{d}: {p:?}");
        }
        assert_eq!((self.has(0), self.has(1)), (want.iter().map(|w| w.to_string()).collect(), want.iter().map(|w| w.to_string()).collect()));
    }
}

/// Both make a `notes.txt` before they hear of each other. Neither text is lost, and the one that is there under a
/// second name is still the other person's file.
#[test]
fn two_files_of_one_name() {
    let t = two();
    t.folder[0].write("trip/notes.txt", b"mine");
    t.folder[1].write("trip/notes.txt", b"theirs");
    t.push(0);
    t.push(1);
    let got = t.pull(0);
    assert_eq!(got.files, vec![("trip/notes (object 2).txt".to_string(), 2, 1, 6)]);
    assert_eq!(t.has(0), ["trip/", "trip/notes (object 2).txt=theirs", "trip/notes.txt=mine"]);
    assert_eq!((t.push(0).stored.len(), t.pull(0).files.len()), (0, 0));
    // The other device still shows its own, and names the one it does not show.
    let got = t.pull(1);
    assert!(got.refused.len() == 1 && got.refused[0].1.contains("rename it there"), "{got:?}");
    assert_eq!(t.has(1), ["trip/", "trip/notes.txt=theirs"]);
    // A folder nobody stored from: the newer has the name, and both are there.
    let new = Dir::new("week-new");
    let fresh = Dir::new("week-fresh");
    std::fs::copy(t.state[1].0.join("key"), fresh.0.join("key")).unwrap();
    for _ in 0..2 {
        t.run(1, |s| pull(s, &cfg(&fresh.0), &new.0)).unwrap();
        assert_eq!((new.read("trip/notes.txt"), new.read("trip/notes (object 1).txt")), (b"theirs".to_vec(), b"mine".to_vec()));
    }
    // The older one changed: it comes to the name it has there.
    t.folder[0].write("trip/notes.txt", b"mine, more");
    t.push(0);
    let got = t.run(1, |s| pull(s, &cfg(&fresh.0), &new.0)).unwrap();
    assert!(got.refused.is_empty() && new.read("trip/notes (object 1).txt") == b"mine, more" && new.read("trip/notes.txt") == b"theirs", "{got:?}");
    // The other person goes on writing: it comes to the second name.
    t.folder[1].write("trip/notes.txt", b"theirs, longer");
    t.push(1);
    t.pull(0);
    assert_eq!(t.has(0), ["trip/", "trip/notes (object 2).txt=theirs, longer", "trip/notes.txt=mine, more"]);
    // Named apart by the first, both devices have both.
    t.rename(0, "trip/notes.txt", "trip/my notes.txt");
    let p = t.push(0);
    assert_eq!((p.renamed, p.stored), (vec![("trip/notes.txt".into(), "trip/my notes.txt".into())], vec![("trip/my notes.txt".into(), 1, 3, 10)]));
    t.pull(1);
    assert_eq!(t.has(1), ["trip/", "trip/my notes.txt=mine, more", "trip/notes.txt=theirs, longer"]);
    // The first changes the other's file where it has it: a change to that file, under the name it has there.
    t.folder[0].write("trip/notes (object 2).txt", b"theirs, and a word of mine");
    assert_eq!(t.push(0).stored, vec![("trip/notes (object 2).txt".into(), 2, 3, 26)]);
    let got = t.pull(1);
    assert_eq!(got.moved, vec![("trip/notes.txt".into(), "trip/notes (object 2).txt".into())]);
    t.at_rest(&["trip/", "trip/my notes.txt=mine, more", "trip/notes (object 2).txt=theirs, and a word of mine"]);
}

#[test]
fn files_and_a_folder_renamed() {
    let t = two();
    t.folder[0].write("old.txt", b"text");
    t.folder[0].write("draft/one", b"1");
    t.folder[0].write("draft/two", b"2");
    t.push(0);
    t.pull(1);
    t.push(1);
    t.rename(0, "old.txt", "new.txt");
    t.rename(0, "draft", "final");
    // Fetched first, the old names do not come back.
    let got = t.pull(0);
    assert!(got.files.is_empty() && got.same == 3, "{got:?}");
    assert_eq!(t.push(0).renamed.len(), 3);
    assert!(t.remove(0, "old.txt").unwrap_err().contains("no file of that name"));
    assert_eq!(t.pull(1).moved.len(), 3);
    t.at_rest(&["final/", "final/one=1", "final/two=2", "new.txt=text"]);
    // Renamed by the device that only ever fetched it.
    t.rename(1, "new.txt", "newer.txt");
    assert_eq!(t.push(1).renamed.len(), 1);
    t.pull(0);
    t.at_rest(&["final/", "final/one=1", "final/two=2", "newer.txt=text"]);
    // One renames, the other writes at the same time: the change is not lost.
    t.rename(0, "final/one", "final/first");
    t.push(0);
    t.folder[1].write("final/one", b"1, changed");
    let got = t.pull(1);
    assert!(got.moved.is_empty(), "{got:?}");
    assert_eq!(t.has(1)[1..4], ["final/first=1", "final/one=1, changed", "final/two=2"]);
    assert_eq!(t.push(1).stored.len(), 1);
    t.pull(0);
    t.at_rest(&["final/", "final/first=1", "final/one=1, changed", "final/two=2", "newer.txt=text"]);
    // Only capitals changed.
    t.rename(0, "newer.txt", "Newer.txt");
    assert_eq!(t.push(0).renamed.len(), 1);
    t.pull(1);
    t.at_rest(&["Newer.txt=text", "final/", "final/first=1", "final/one=1, changed", "final/two=2"]);
    // Capitals and text, before the other device looks again.
    t.rename(0, "Newer.txt", "NEWER.txt");
    t.push(0);
    t.folder[0].write("NEWER.txt", b"longer text");
    t.push(0);
    let got = t.pull(1);
    assert!(got.refused.is_empty() && got.moved.len() == 1, "{got:?}");
    t.at_rest(&["NEWER.txt=longer text", "final/", "final/first=1", "final/one=1, changed", "final/two=2"]);
}

/// Two files change names with each other. It may take a second fetch, and nothing is lost on the way.
#[test]
fn two_names_swapped() {
    let t = two();
    t.folder[0].write("a", b"first");
    t.folder[0].write("b", b"second");
    t.push(0);
    t.pull(1);
    t.push(1);
    t.rename(0, "a", "c");
    t.rename(0, "b", "a");
    t.rename(0, "c", "b");
    t.push(0);
    for _ in 0..3 {
        t.pull(1);
        t.push(1);
        let all = t.has(1).join(" ");
        assert!(all.contains("first") && all.contains("second"), "{all}");
        t.pull(0);
        t.push(0);
    }
    t.at_rest(&["a=second", "b=first"]);
}

/// A copy, an empty file and another folder are not renames.
#[test]
fn what_is_not_a_rename() {
    let t = two();
    t.folder[0].write("a", b"text");
    t.folder[0].write("empty", b"");
    t.push(0);
    t.folder[0].write("copy", b"text");
    std::fs::remove_file(t.folder[0].0.join("empty")).unwrap();
    t.folder[0].write("empty too", b"");
    let p = t.push(0);
    assert!(p.renamed.is_empty() && p.stored.iter().all(|f| f.2 == 1) && p.stored.len() == 2, "{p:?}");
    let other = Dir::new("week-other");
    other.write("elsewhere", b"text");
    let p = t.run(0, |s| push(s, &cfg(&t.state[0].0), &other.0, &mut entropy())).unwrap();
    assert!(p.renamed.is_empty() && p.stored == vec![("elsewhere".to_string(), 5, 1, 4)], "{p:?}");
}

/// A device removes a file it only fetched. The other one is told, and stores nothing over the owner's head.
#[test]
fn a_fetched_file_removed() {
    let t = two();
    t.folder[0].write("a", b"text");
    t.push(0);
    t.pull(1);
    assert_eq!(t.remove(1, "a"), Ok((1, 1)));
    std::fs::remove_file(t.folder[1].0.join("a")).unwrap();
    assert!(t.remove(1, "a").unwrap_err().contains("no file of that name"));
    assert!(t.pull(1).files.is_empty() && t.push(1).stored.is_empty());
    let p = t.push(0);
    assert!(p.stored.is_empty() && p.skipped.len() == 1 && p.skipped[0].1.contains("the owner decides first"), "{p:?}");
}

/// The owner accepts a removal on the other device. Deleted there too, the file stays away; left in the folder, the
/// next `push` stores it again, which is also how a folder fills a node that lost its files.
#[test]
fn a_removal_accepted() {
    for deleted in [true, false] {
        let t = two();
        t.folder[0].write("a", b"text");
        t.push(0);
        t.pull(1);
        t.remove(1, "a").unwrap();
        std::fs::remove_file(t.folder[1].0.join("a")).unwrap();
        t.run(0, |s| check(s, &cfg(&t.state[0].0), true)).unwrap();
        if deleted {
            std::fs::remove_file(t.folder[0].0.join("a")).unwrap();
        }
        assert_eq!(t.push(0).stored.len(), usize::from(!deleted));
        t.pull(1);
        assert_eq!(t.has(1).len(), usize::from(!deleted));
    }
}

/// Three names that some disks take for one. Whatever this disk does, every text is there, and the next runs are
/// quiet.
#[test]
fn names_that_differ_in_capitals_or_accents() {
    let t = two();
    for (name, text) in [("Photo.txt", &b"capital"[..]), ("photo.txt", b"small"), ("caf\u{e9}", b"composed"), ("cafe\u{301}", b"decomposed")] {
        // One at a time, from a new folder each: a disk that knows one name of them holds only one.
        let from = Dir::new("week-name");
        from.write(name, text);
        t.run(0, |s| push(s, &cfg(&t.state[0].0), &from.0, &mut entropy())).unwrap();
    }
    assert_eq!(t.pull(1).files.len(), 4);
    let all = t.has(1);
    assert_eq!(all.len(), 4, "{all:?}");
    for text in ["=capital", "=small", "=composed", "=decomposed"] {
        assert!(all.iter().any(|f| f.ends_with(text)), "{text}: {all:?}");
    }
    assert!(t.push(1).stored.is_empty());
    let got = t.pull(1);
    assert!(got.files.is_empty() && got.refused.is_empty(), "{got:?}");
}
