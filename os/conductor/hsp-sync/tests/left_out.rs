// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What is in the folder and is not stored: each is named, and none keeps the rest from being stored.
#![cfg(unix)]
use hsp_sync::{init, pull, push, Pushed};
use std::os::unix::fs::{symlink, PermissionsExt};

mod served;
use served::{cfg, entropy, Dir, Served};

struct One {
    node: Served,
    state: Dir,
    folder: Dir,
}

fn one() -> One {
    let o = One { node: Served::start(), state: Dir::new("o-s"), folder: Dir::new("o-f") };
    init(&o.state.0, &mut entropy()).unwrap();
    o
}

impl One {
    fn push(&self) -> Pushed {
        self.node.run(|s| push(s, &cfg(&self.state.0), &self.folder.0, &mut entropy())).unwrap()
    }
    fn lock(&self, name: &str, mode: u32) {
        std::fs::set_permissions(self.folder.0.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

#[test]
fn links_and_the_like_are_named_and_never_followed() {
    let (o, outside) = (one(), Dir::new("o-out"));
    outside.write("private", b"not in the folder");
    o.folder.write("a", b"text of a");
    let at = |n: &str| o.folder.0.join(n);
    symlink(at("a"), at("to a file")).unwrap();
    symlink(&outside.0, at("to a folder")).unwrap();
    symlink("nowhere", at("to nothing")).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(at("sock")).unwrap();
    for stored in [1, 0] {
        let p = o.push();
        let mut names: Vec<_> = p.left_out.iter().map(|l| l.0.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["sock", "to a file", "to a folder", "to nothing"], "{p:?}");
        assert!(p.left_out.iter().all(|(n, why)| why.contains("a link") == n.starts_with("to ")), "{p:?}");
        assert_eq!((p.stored.len(), p.skipped.len()), (stored, 0), "{p:?}");
    }
    let to = Dir::new("o-to");
    let got = o.node.run(|s| pull(s, &cfg(&o.state.0), &to.0)).unwrap();
    assert_eq!(got.files.len(), 1, "{got:?}");
}

#[test]
fn a_folder_that_cannot_be_read_keeps_nothing_else_from_being_stored() {
    let o = one();
    o.folder.write("shut/film", b"text of the film");
    assert_eq!(o.push().stored.len(), 1);
    o.lock("shut", 0);
    if std::fs::read_dir(o.folder.0.join("shut")).is_ok() {
        o.lock("shut", 0o755);
        return; // This user may read everything.
    }
    // A copy of a file that is out of sight is a new file: the other was not renamed.
    o.folder.write("copy", b"text of the film");
    o.folder.write("zoo", b"text of the zoo");
    let p = o.push();
    o.lock("shut", 0o755);
    assert_eq!((p.stored.len(), p.renamed.len(), p.skipped.len()), (2, 0, 1), "{p:?}");
    assert!(p.skipped[0].0 == "shut" && p.skipped[0].1.contains("could not be read"), "{p:?}");
    let p = o.push();
    assert_eq!((p.same, p.stored.len(), p.skipped.len()), (3, 0, 0), "{p:?}");
}
