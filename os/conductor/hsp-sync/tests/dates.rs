// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The date a file was last changed (`docs/storage/file-dates.md`): stored with the file, given back with it, and
//! never a reason to store it again.
use hsp_sync::date::unknown;
use hsp_sync::{init, pull, pull_snapshot, push, put_back, snapshot, Pulled, Pushed};
use std::path::Path;

mod served;
use hsp_core::Volume;
use served::{cfg, entropy, Dir, Served};

struct One {
    node: Served,
    state: Dir,
    folder: Dir,
}

fn one() -> One {
    let o = One { node: Served::start_with(Volume { snapshot: true, owner: true }, None), state: Dir::new("d-s"), folder: Dir::new("d-f") };
    init(&o.state.0, &mut entropy()).unwrap();
    o
}

impl One {
    fn push(&self) -> Pushed {
        self.node.run(|s| push(s, &cfg(&self.state.0), &self.folder.0, &mut entropy())).unwrap()
    }
    fn pull(&self, to: &Path) -> Pulled {
        self.node.run(|s| pull(s, &cfg(&self.state.0), to)).unwrap()
    }
}

/// A scan of 2015, one from before 1970 and one from a camera whose clock is wrong.
const FILES: [(&str, i64, u32); 3] = [("future", 4_102_444_800, 0), ("old", -157_766_400, 250_000_000), ("sub/scan", 1_433_149_200, 123_456_789)];

#[test]
fn every_way_back_brings_the_date() {
    let o = one();
    for (n, secs, nanos) in FILES {
        o.folder.write(n, n.as_bytes());
        o.folder.date(n, secs, nanos);
    }
    assert_eq!(o.push().stored.len(), 3);
    o.node.run(|s| snapshot(s, &cfg(&o.state.0), 0, 0)).unwrap();
    let want: Vec<_> = FILES.iter().map(|f| o.folder.dated(f.0)).collect();
    let same = |d: &Dir| FILES.iter().zip(&want).all(|(f, w)| d.dated(f.0) == *w);
    let to = Dir::new("d-to");
    let got = o.pull(&to.0);
    assert!(got.files.len() == 3 && got.undated.is_empty() && same(&to), "{got:?}");

    // Written over since: the next version has its own date, there too where the older one was fetched.
    o.folder.write("sub/scan", b"a new scan");
    o.folder.date("sub/scan", 1_600_000_000, 7);
    assert_eq!(o.push().stored.len(), 1);
    assert_eq!(o.pull(&to.0).files.len(), 1);
    assert_eq!(to.dated("sub/scan"), o.folder.dated("sub/scan"));

    // The snapshot holds the older one, with the older date.
    let old = Dir::new("d-old");
    let got = o.node.run(|s| pull_snapshot(s, &cfg(&o.state.0), 0, &old.0.join("new"), None)).unwrap();
    assert!(got.files.len() == 3 && got.undated.is_empty(), "{got:?}");
    assert_eq!(std::fs::metadata(old.0.join("new/sub/scan")).unwrap().modified().unwrap(), want[2]);

    // Put back, it has that date in the folder and is stored with it again.
    o.node.run(|s| put_back(s, &cfg(&o.state.0), 0, "sub/scan", &o.folder.0, &mut entropy())).unwrap();
    assert!(same(&o.folder));
    let last = Dir::new("d-last");
    o.pull(&last.0);
    assert!(same(&last) && last.read("sub/scan") == b"sub/scan");
}

#[test]
fn a_new_date_alone_stores_nothing() {
    let o = one();
    o.folder.write("film", b"text of the film");
    o.folder.date("film", 1_433_149_200, 0);
    o.push();
    let then = o.folder.dated("film");
    o.folder.date("film", 1_600_000_000, 0);
    for _ in 0..2 {
        let p = o.push();
        assert_eq!((p.stored.len(), p.same, p.skipped.len()), (0, 1, 0), "{p:?}");
    }
    let to = Dir::new("d-to");
    o.pull(&to.0);
    assert_eq!(to.dated("film"), then);
    // Renamed, it goes up again, and with the date it has now.
    std::fs::rename(o.folder.0.join("film"), o.folder.0.join("the film")).unwrap();
    assert_eq!(o.push().renamed.len(), 1);
    o.pull(&to.0);
    assert_eq!(to.dated("the film"), o.folder.dated("the film"));
}

/// A file with the same bytes is in the folder already, never fetched there: its own date stays.
#[test]
fn a_file_that_is_there_keeps_its_date() {
    let o = one();
    o.folder.write("a", b"text of a");
    o.folder.date("a", 1_433_149_200, 0);
    o.push();
    let to = Dir::new("d-to");
    to.write("a", b"text of a");
    to.date("a", 1_000_000_000, 9);
    let mine = to.dated("a");
    for _ in 0..2 {
        o.pull(&to.0);
        assert_eq!((to.dated("a"), to.read("a")), (mine, b"text of a".to_vec()));
    }
    // A device that has the key and knows of no file fetches it, and leaves the date all the same.
    let new = Dir::new("d-new");
    std::fs::copy(o.state.0.join("key"), new.0.join("key")).unwrap();
    let got = o.node.run(|s| pull(s, &cfg(&new.0), &to.0)).unwrap();
    assert_eq!((got.files.len(), to.dated("a")), (1, mine), "{got:?}");
}

/// Onto a disk of another kind, the folder `HSP_DISK`: exFAT keeps steps of 1/100 s and nothing before 1980. There
/// the file is whole, dated now, and named.
#[test]
#[ignore = "needs an exFAT disk, its folder in HSP_DISK"]
fn onto_an_exfat_disk() {
    let to = std::path::PathBuf::from(std::env::var("HSP_DISK").unwrap()).join("fetched");
    let o = one();
    for (n, secs, nanos) in FILES {
        o.folder.write(n, n.as_bytes());
        o.folder.date(n, secs, nanos);
    }
    o.push();
    let began = std::time::SystemTime::now() - std::time::Duration::from_secs(2);
    let got = o.pull(&to);
    assert!(got.files.len() == 3 && got.undated == ["old"], "{got:?}");
    let dated = |n: &str| std::fs::metadata(to.join(n)).unwrap().modified().unwrap();
    for n in ["future", "sub/scan"] {
        let (has, want) = (dated(n), o.folder.dated(n));
        assert!(has.duration_since(want).unwrap_or_else(|e| e.duration()) < std::time::Duration::from_millis(20), "{n}: {has:?}, {want:?}");
    }
    assert!(dated("old") >= began && std::fs::read(to.join("old")).unwrap() == b"old");
    std::fs::remove_dir_all(&to).unwrap();
}

/// Files stored before dates were kept are fetched as they were then, beside files with a date.
#[test]
fn a_file_stored_without_a_date() {
    let o = one();
    o.folder.write("before", b"text of before");
    o.folder.date("before", 1_433_149_200, 0);
    unknown(true);
    o.push();
    unknown(false);
    o.folder.write("since", b"text of since");
    o.folder.date("since", 1_433_149_200, 0);
    let p = o.push();
    assert_eq!((p.stored.len(), p.same), (1, 1), "{p:?}");
    let (began, to) = (std::time::SystemTime::now(), Dir::new("d-to"));
    let got = o.pull(&to.0);
    assert!(got.files.len() == 2 && got.refused.is_empty() && got.undated.is_empty(), "{got:?}");
    assert_eq!(to.read("before"), b"text of before");
    assert!(to.dated("before") >= began - std::time::Duration::from_secs(2));
    assert_eq!(to.dated("since"), o.folder.dated("since"));
    // Stored again, it has one.
    o.folder.write("before", b"changed");
    o.folder.date("before", 1_433_149_200, 0);
    o.push();
    o.pull(&to.0);
    assert_eq!(to.dated("before"), o.folder.dated("before"));
}
