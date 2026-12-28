// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Every change this program makes to its state folder and to the files it fetches. A file is written beside its
//! place, synced, and renamed over: a program killed or a computer switched off at any moment leaves the old
//! file or the new one, and at most a `.new` beside it that the next write replaces.
//!
//! A test can end a run at any of these changes ([`die_after`]), as a kill would: nothing after it runs.
use std::cell::Cell;
use std::io::Write;
use std::path::Path;

thread_local! {
    static LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// What a run ended by [`die_after`] unwinds with.
#[doc(hidden)]
pub struct Killed;

/// For tests: the run on this thread is over in its `changes`-th change to a file from now (counted from 1; a
/// write counts twice, and is half done at the first). `usize::MAX`: never. What was left of the last count.
#[doc(hidden)]
pub fn die_after(changes: usize) -> usize {
    LEFT.replace(changes)
}

/// One change is about to be made, or a write is half done.
pub(crate) fn step() {
    LEFT.with(|l| match l.get() {
        usize::MAX => {}
        0 | 1 => {
            l.set(usize::MAX);
            std::panic::resume_unwind(Box::new(Killed));
        }
        n => l.set(n - 1),
    });
}

fn put(path: &Path, bytes: &[u8], private: bool, sync: bool) -> std::io::Result<()> {
    let new = path.with_extension("new");
    // A new file, so that one left behind with other rights is not written into.
    if let Err(e) = std::fs::remove_file(&new) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e);
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut f = options.open(&new)?;
    let (head, tail) = bytes.split_at(bytes.len() / 2);
    f.write_all(head)?;
    step();
    f.write_all(tail)?;
    if sync {
        f.sync_all()?;
    }
    step();
    std::fs::rename(&new, path)
}

/// Write a file so that a crash leaves the old one or the new one.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    put(path, bytes, false, true).map_err(|e| format!("{}: {e}", path.display()))
}

/// The same for a note that may be lost: not synced, so a computer switched off can leave it empty.
pub(crate) fn replace_note(path: &Path, bytes: &[u8]) {
    let _ = put(path, bytes, false, false);
}

/// The same for a secret: readable by its owner alone.
pub(crate) fn replace_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    put(path, bytes, true, true).map_err(|e| format!("{}: {e}", path.display()))
}

/// Remove a file. Whether it was there and is gone.
pub(crate) fn remove(path: &Path) -> bool {
    step();
    std::fs::remove_file(path).is_ok()
}

/// Give a whole, synced file its place.
pub(crate) fn rename(from: &Path, to: &Path) -> std::io::Result<()> {
    step();
    std::fs::rename(from, to)
}

/// Make a new, empty file (one being fetched).
pub(crate) fn create(path: impl AsRef<Path>) -> std::io::Result<std::fs::File> {
    step();
    std::fs::File::create(path)
}
