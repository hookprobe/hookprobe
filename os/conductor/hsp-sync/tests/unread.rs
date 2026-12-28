// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Files taken as unchanged without reading them (`docs/storage/finding-changed-files.md`): every change is found,
//! and what is not read is read again in time.
use hsp_sync::reading::clock_ahead;
use hsp_sync::{init, pull, push, Config, Pulled, Pushed};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

mod served;
use served::{cfg, entropy, Dir, Served};

const DAY: u64 = 86_400;

struct One {
    node: Served,
    state: Dir,
    folder: PathBuf,
    _own: Dir,
}

/// Three files, stored, and read once more when they had settled.
fn three(folder: Option<&Path>) -> One {
    let own = Dir::new("u-f");
    let o = One { node: Served::start(), state: Dir::new("u-s"), folder: folder.map_or(own.0.clone(), Into::into), _own: own };
    init(&o.state.0, &mut entropy()).unwrap();
    for n in ["a", "b", "sub/c"] {
        o.write(n, format!("text of {n}").as_bytes());
    }
    let p = o.push(60, false);
    // macOS writes a second file (`._a`) beside each on a disk without extended attributes.
    assert_eq!(p.stored.iter().filter(|f| !f.0.contains("._")).count(), 3, "{p:?}");
    o
}

impl One {
    fn write(&self, name: &str, bytes: &[u8]) {
        let path = self.folder.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    fn push(&self, ahead: u64, full: bool) -> Pushed {
        let c = Config { full, ..cfg(&self.state.0) };
        clock_ahead(ahead);
        self.node.run(|s| push(s, &c, &self.folder, &mut entropy())).unwrap()
    }
    fn pull(&self, to: &Path, ahead: u64) -> Pulled {
        let c = cfg(&self.state.0);
        clock_ahead(ahead);
        self.node.run(|s| pull(s, &c, to)).unwrap()
    }
    fn stored(&self, name: &str) -> Vec<u8> {
        let to = Dir::new("u-to");
        self.node.run(|s| pull(s, &cfg(&self.state.0), &to.0)).unwrap();
        to.read(name)
    }
    /// The bytes change and the disk says nothing of it: the notes are written as if the file had its new times
    /// when it was read with its old bytes.
    fn damage(&self, name: &str, bytes: &[u8]) {
        let notes = |state: &Path| std::fs::read_to_string(state.join("read")).unwrap();
        let sha = |text: &str| Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
        let line = |text: &str| text.lines().find(|l| l.ends_with(&format!("\t{name}"))).unwrap().to_string();
        let before = notes(&self.state.0);
        self.write(name, bytes);
        // What a run would note of the file as it is now, from a state of its own.
        let (other, node) = (Dir::new("u-other"), Served::start());
        init(&other.0, &mut entropy()).unwrap();
        node.run(|s| push(s, &cfg(&other.0), &self.folder, &mut entropy())).unwrap();
        let (old, new) = (line(&before), line(&notes(&other.0)));
        let (o, n): (Vec<_>, Vec<_>) = (old.split('\t').collect(), new.split('\t').collect());
        let joined = [o[0], n[1], n[2], o[3], o[4]].join("\t");
        let body = before.split_once('\n').unwrap().1.replace(&old, &joined);
        std::fs::write(self.state.0.join("read"), format!("{}\n{body}", sha(&body))).unwrap();
    }
}

fn set_back(path: &Path, change: impl FnOnce()) {
    let date = std::fs::metadata(path).unwrap().modified().unwrap();
    change();
    std::fs::OpenOptions::new().write(true).open(path).unwrap().set_modified(date).unwrap();
    assert_eq!(std::fs::metadata(path).unwrap().modified().unwrap(), date);
}

#[test]
fn unchanged_files_are_not_read_and_every_change_is_found() {
    let o = three(None);
    let p = o.push(60, false);
    assert_eq!((p.same, p.unread, p.oldest), (3, 3, Some(0)), "{p:?}");
    // The same length and the date set back.
    set_back(&o.folder.join("a"), || o.write("a", b"TEXT of a"));
    let p = o.push(60, false);
    assert_eq!((p.stored.len(), p.unread), (1, 2), "{p:?}");
    assert_eq!(o.stored("a"), b"TEXT of a");
    // Another file of the same length and date in its place.
    set_back(&o.folder.join("b"), || {
        o.write("new", b"TEXT of b");
        std::fs::rename(o.folder.join("new"), o.folder.join("b")).unwrap();
    });
    let p = o.push(60, false);
    assert_eq!((p.stored.len(), p.unread), (1, 2), "{p:?}");
    assert_eq!(o.stored("b"), b"TEXT of b");
    // Renamed: the new name is read, and it is the same object.
    std::fs::rename(o.folder.join("sub/c"), o.folder.join("d")).unwrap();
    let p = o.push(60, false);
    assert_eq!((p.renamed.len(), p.unread), (1, 2), "{p:?}");
    // The disk is tried with a file that does not stay and is not stored.
    let left: Vec<_> = std::fs::read_dir(&o.folder).unwrap().flatten().map(|e| e.file_name()).collect();
    assert!(!left.iter().any(|n| n.to_str().unwrap().starts_with(".hsp-sync")), "{left:?}");
    std::fs::write(o.folder.join(".hsp-sync.trial"), b"left by a run that was cut off").unwrap();
    let p = o.push(60, false);
    assert!(p.stored.is_empty() && p.skipped.is_empty(), "{p:?}");
}

#[test]
fn a_file_just_written_is_read_by_the_next_run_too() {
    let o = One { node: Served::start(), state: Dir::new("u-s"), folder: Dir::new("u-n").0.clone(), _own: Dir::new("u-o") };
    init(&o.state.0, &mut entropy()).unwrap();
    o.write("a", b"text");
    for _ in 0..3 {
        assert_eq!(o.push(0, false).unread, 0);
    }
    assert_eq!(o.push(60, false).unread, 0);
    assert_eq!(o.push(60, false).unread, 1);
    std::fs::remove_dir_all(&o.folder).unwrap();
}

#[test]
fn every_file_is_read_again_in_time_and_when_asked() {
    let o = three(None);
    let p = o.push(29 * DAY, false);
    assert_eq!((p.unread, p.oldest), (3, Some(29)), "{p:?}");
    assert_eq!(o.push(31 * DAY, false).unread, 0);
    // Read then: not again the next day.
    let p = o.push(32 * DAY, false);
    assert_eq!((p.unread, p.oldest), (3, Some(1)), "{p:?}");
    assert_eq!((o.push(32 * DAY, true).unread, o.push(32 * DAY, false).unread), (0, 3));
    // The computer's clock was wrong and is right again: a day from the future is no reason to wait.
    assert_eq!(o.push(60, false).unread, 0);
}

/// The disk damaged a file: it is named, the node keeps the good one, and the owner has two ways on.
#[test]
fn a_file_whose_bytes_changed_and_nothing_else_is_not_stored() {
    for save_again in [false, true] {
        let o = three(None);
        o.damage("a", b"tEXT of a");
        // Not read, not found: that is what the reading in time is for.
        assert_eq!(o.push(60, false).unread, 3);
        for full in [true, false, false] {
            let p = o.push(60, full);
            assert!(p.stored.is_empty() && p.skipped.len() == 1 && p.skipped[0].1.contains("damaged"), "{p:?}");
            assert_eq!(p.same, 2);
        }
        assert_eq!(o.stored("a"), b"text of a");
        // Fetched into the same folder it is named as well, and stays.
        let got = o.pull(&o.folder, 60);
        assert!(got.refused.len() == 1 && got.refused[0].1.contains("damaged"), "{got:?}");
        assert_eq!(std::fs::read(o.folder.join("a")).unwrap(), b"tEXT of a");
        if save_again {
            o.write("a", b"tEXT of a");
            assert_eq!(o.push(60, false).stored.len(), 1);
            assert_eq!(o.stored("a"), b"tEXT of a");
        } else {
            std::fs::rename(o.folder.join("a"), o.state.0.join("moved away")).unwrap();
            o.pull(&o.folder, 60);
            assert_eq!(std::fs::read(o.folder.join("a")).unwrap(), b"text of a");
            let p = o.push(60, false);
            assert_eq!((p.same, p.stored.len(), p.skipped.len()), (3, 0, 0), "{p:?}");
        }
    }
}

/// The guard against a program that rewrites the folder counts what it counted before.
#[test]
fn a_rewritten_folder_is_still_held_back() {
    let o = three(None);
    for n in ["a", "b", "sub/c"] {
        set_back(&o.folder.join(n), || o.write(n, &vec![b'X'; format!("text of {n}").len()]));
    }
    let c = Config { mass: 3, ..cfg(&o.state.0) };
    let p = o.node.run(|s| push(s, &c, &o.folder, &mut entropy())).unwrap();
    assert_eq!((p.held_back, p.stored.len()), (3, 0), "{p:?}");
}

#[test]
fn a_pull_does_not_read_them_either_and_writes_over_no_change() {
    let o = three(None);
    let to = Dir::new("u-pull");
    assert_eq!(o.pull(&to.0, 60).files.len(), 3);
    assert_eq!(o.pull(&to.0, 60).unread, 0);
    let got = o.pull(&to.0, 60);
    assert_eq!((got.same, got.unread), (3, 3), "{got:?}");
    // Changed in the folder with its date set back, and changed on the node: the folder's stays.
    set_back(&to.0.join("a"), || to.write("a", b"mine of a"));
    o.write("a", b"theirs, longer");
    o.push(60, false);
    let got = o.pull(&to.0, 60);
    assert_eq!((got.refused.len(), got.files.len()), (1, 0), "{got:?}");
    assert_eq!(to.read("a"), b"mine of a");
}

/// The notes are only notes: without them, or with damaged ones, every file is read.
#[test]
fn lost_or_damaged_notes_cost_a_reading() {
    let o = three(None);
    let path = o.state.0.join("read");
    let whole = std::fs::read(&path).unwrap();
    let mut wrong = whole.clone();
    // A digit of a hash.
    let at = wrong.len() - 20;
    wrong[at] ^= 1;
    for notes in [None, Some(&whole[..whole.len() / 2]), Some(&wrong[..]), Some(&b""[..]), Some(&b"\xff\xfe"[..])] {
        match notes {
            Some(bytes) => std::fs::write(&path, bytes).unwrap(),
            None => std::fs::remove_file(&path).unwrap(),
        }
        let p = o.push(60, false);
        assert_eq!((p.unread, p.same, p.skipped.len()), (0, 3, 0), "{p:?}");
        assert_eq!(o.push(60, false).unread, 3);
    }
}

/// By hand, `FOLDER` on an exFAT disk: it does not record a date set back, so nothing there is taken as unchanged.
#[test]
#[ignore]
fn a_disk_that_does_not_record_enough() {
    let folder = PathBuf::from(std::env::var("FOLDER").unwrap()).join("files");
    let o = three(Some(&folder));
    assert_eq!((o.push(60, false).unread, o.push(60, false).unread), (0, 0));
    set_back(&folder.join("a"), || o.write("a", b"TEXT of a"));
    let p = o.push(60, false);
    assert!(p.stored.iter().any(|f| f.0 == "a") && p.skipped.is_empty() && p.unread == 0, "{p:?}");
}

/// By hand, `FOLDER` on the Mac's own disk with an exFAT disk mounted in it as `stick`: only what is on the
/// folder's own disk is taken as unchanged.
#[test]
#[ignore]
fn another_disk_mounted_in_the_folder() {
    let folder = PathBuf::from(std::env::var("FOLDER").unwrap());
    let o = three(Some(&folder));
    o.write("stick/d", b"text of d");
    o.push(60, false);
    assert_eq!(o.push(60, false).unread, 3);
    set_back(&folder.join("stick/d"), || o.write("stick/d", b"TEXT of d"));
    let p = o.push(60, false);
    assert!(p.stored.iter().any(|f| f.0 == "stick/d") && p.unread == 3, "{p:?}");
}

/// By hand: what a push of a folder where nothing changed takes, read in full and not. `MB` files of 1 MB; the node here holds about 30.
#[test]
#[ignore]
fn figures() {
    let files: u32 = std::env::var("MB").map_or(24, |v| v.parse().unwrap());
    let o = three(None);
    for n in 0..files {
        o.write(&format!("d{}/{n}", n % 20), &n.to_le_bytes().repeat(1 << 18));
    }
    let p = o.push(60, false);
    assert_eq!((p.stored.len(), p.skipped.len()), (files as usize, 0), "{:?}", p.skipped.first());
    for full in [true, false, true, false, true, false] {
        let began = std::time::Instant::now();
        let p = o.push(60, full);
        println!("{} MB, full {full}: {:?}, {} not read", files, began.elapsed(), p.unread);
    }
}
