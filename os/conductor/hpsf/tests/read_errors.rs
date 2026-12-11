// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a plain read answers when the device does not (spec section 6, the read-failure rule; HomePods' note on
//! #1815, 2026-12-11): a block the medium says it cannot read is damage ([`FsError::Corrupt`]); a block that did
//! not answer is [`IoError::Unavailable`], so the owner is not told "corrupt" for a bus error that passes.
use hpsf::sim::Ram;
use hpsf::{Block, BlockDev, Fs, FsError, IoError, Space, BLOCK};
use std::collections::HashMap;

/// A disk that logs where it writes and fails the reads it is told to.
struct Errs {
    ram: Ram,
    writes: Vec<u64>,
    fail: HashMap<u64, IoError>,
}

impl BlockDev for Errs {
    fn blocks(&self) -> u64 {
        self.ram.blocks()
    }
    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError> {
        match self.fail.get(&n) {
            Some(e) => Err(*e),
            None => self.ram.read(n, out),
        }
    }
    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError> {
        self.writes.push(n);
        self.ram.write(n, data)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// A store with key 3 committed: the disk, the data block of key 3, and the two copies of the tree's top node.
fn store() -> (Errs, u64, [u64; 2]) {
    let mut ram = Ram::new(256);
    Fs::format(&mut ram).unwrap();
    let mut bitmap = vec![0u64; Space::words(256)];
    let mut node = [0u8; BLOCK];
    let mut fs = Fs::mount(Errs { ram, writes: vec![], fail: HashMap::new() }, &mut bitmap, &mut node).unwrap();
    fs.put(3, &[9u8; BLOCK]).unwrap();
    fs.commit().unwrap();
    let d = fs.into_dev();
    // The data block first, then the path bottom up in two copies each, then the root.
    let w = &d.writes;
    let (data, top) = (w[0], [w[w.len() - 3], w[w.len() - 2]]);
    assert!(w[w.len() - 1] < hpsf::root::RING);
    (d, data, top)
}

fn mount_and_get(d: Errs) -> (Result<bool, FsError>, Errs) {
    let mut bitmap = vec![0u64; Space::words(256)];
    let mut node = [0u8; BLOCK];
    let mut out = [0u8; BLOCK];
    let mut fs = Fs::mount(d, &mut bitmap, &mut node).unwrap();
    let r = fs.get(3, &mut out);
    (r, fs.into_dev())
}

#[test]
fn a_block_that_does_not_answer_is_unavailable_and_one_the_medium_cannot_read_is_corrupt() {
    let (mut d, data, _) = store();
    d.fail.insert(data, IoError::Unavailable);
    let (r, mut d) = mount_and_get(d);
    assert_eq!(r, Err(FsError::Io(IoError::Unavailable)));
    d.fail.insert(data, IoError::Device);
    let (r, mut d) = mount_and_get(d);
    assert_eq!(r, Err(FsError::Corrupt));
    d.fail.clear();
    assert_eq!(mount_and_get(d).0, Ok(true));
}

#[test]
fn a_copy_that_does_not_answer_is_read_from_the_other_and_two_bad_copies_are_unavailable_if_one_may_answer() {
    let (mut d, _, top) = store();
    d.fail.insert(top[0], IoError::Unavailable);
    let (r, mut d) = mount_and_get(d);
    assert_eq!(r, Ok(true), "the second copy");
    d.fail.insert(top[1], IoError::Device);
    // The mount itself walks this tree: with no copy of its top readable now, it does not open an older root.
    let mut bitmap = vec![0u64; Space::words(256)];
    let mut node = [0u8; BLOCK];
    let r = Fs::mount(d, &mut bitmap, &mut node).map(|_| ());
    assert_eq!(r, Err(FsError::Io(IoError::Unavailable)), "one copy may answer next time: not damage");
}

#[test]
fn a_tree_whose_two_copies_the_medium_cannot_read_is_damage_at_mount() {
    let (mut d, _, top) = store();
    d.fail.insert(top[0], IoError::Device);
    d.fail.insert(top[1], IoError::Device);
    let mut bitmap = vec![0u64; Space::words(256)];
    let mut node = [0u8; BLOCK];
    assert_eq!(Fs::mount(d, &mut bitmap, &mut node).map(|_| ()), Err(FsError::Damaged));
}
