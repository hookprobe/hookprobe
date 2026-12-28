// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Every change this program makes to its state folder and to the files it fetches. A file is written beside its
//! place, synced, renamed over, and its folder synced: a program killed or a computer switched off at any moment
//! leaves the old file or the new one, and at most a `.new` beside it that the next write replaces. When a write
//! has returned, the new one is there after a loss of power too, and so is every change made before it in that
//! folder. (On Windows a folder cannot be synced from here: a change made just before may be lost there.)
//!
//! A test can end a run at any of these changes ([`die_after`]), as a kill would: nothing after it runs.
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::path::{Path, PathBuf};

thread_local! {
    static LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
    static WRITTEN: Cell<u64> = const { Cell::new(0) };
    /// For tests: what the disk could still lose ([`watch`]).
    static UNSYNCED: RefCell<Option<Vec<Change>>> = const { RefCell::new(None) };
}

/// A name that changed in a folder nobody has synced since.
struct Change {
    path: PathBuf,
    /// What the name held before: nothing, or these bytes.
    before: Option<Vec<u8>>,
    /// Where the bytes came from, if that name is to be there again with them.
    from: Option<PathBuf>,
    /// The bytes themselves were not synced either.
    loose: bool,
}

/// For tests: the bytes this thread wrote to its state so far.
#[doc(hidden)]
pub fn written() -> u64 {
    WRITTEN.get()
}

/// For tests: from now on remember, on this thread, what a computer that loses its power could lose.
#[doc(hidden)]
pub fn watch() {
    UNSYNCED.set(Some(vec![]));
}

/// For tests: the power went. Each name that changed in a folder not synced since is what it was at some moment
/// of that time (`draw` says which, below the number it is given; the moments of two names are not the same, as
/// a disk may keep the later change and lose the earlier). How many names went back.
#[doc(hidden)]
pub fn power_out(draw: &mut dyn FnMut(usize) -> usize) -> usize {
    let changes = UNSYNCED.take().unwrap_or_default();
    let mut names: Vec<&PathBuf> = changes.iter().map(|c| &c.path).collect();
    names.sort();
    names.dedup();
    let mut back = 0;
    for name in names {
        let own: Vec<&Change> = changes.iter().filter(|c| c.path == *name).collect();
        let kept = draw(own.len() + 1);
        back += usize::from(kept < own.len());
        for c in own[kept..].iter().rev() {
            if let (Some(from), Ok(bytes)) = (&c.from, std::fs::read(name)) {
                std::fs::write(from, bytes).unwrap();
            }
            match &c.before {
                Some(bytes) => std::fs::write(name, bytes).unwrap(),
                None => drop(std::fs::remove_file(name)),
            }
        }
        if kept > 0 && own[kept - 1].loose && draw(2) == 0 {
            std::fs::write(name, b"").unwrap();
        }
    }
    back
}

fn changes(path: &Path, from: Option<&Path>, loose: bool) {
    UNSYNCED.with_borrow_mut(|u| {
        if let Some(u) = u {
            u.push(Change { path: path.into(), before: std::fs::read(path).ok(), from: from.map(Into::into), loose });
        }
    });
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

/// The names in `folder` are on the disk as they are now.
fn sync_folder(folder: &Path) -> std::io::Result<()> {
    let folder = if folder.as_os_str().is_empty() { Path::new(".") } else { folder };
    #[cfg(unix)]
    match std::fs::File::open(folder)?.sync_all() {
        // A network share may not know the request; the files on it are as safe as it makes them.
        Err(e) if !matches!(e.kind(), std::io::ErrorKind::Unsupported | std::io::ErrorKind::InvalidInput) => return Err(e),
        _ => {}
    }
    UNSYNCED.with_borrow_mut(|u| {
        if let Some(u) = u {
            u.retain(|c| c.path.parent() != Some(folder));
        }
    });
    Ok(())
}

/// Make `folder` and the folders above it that are missing, each known to the one above.
pub fn folders(folder: &Path) -> std::io::Result<()> {
    if folder.as_os_str().is_empty() || folder.is_dir() {
        return Ok(());
    }
    let above = folder.parent().unwrap_or(Path::new("/"));
    folders(above)?;
    match std::fs::create_dir(folder) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
        _ => sync_folder(above),
    }
}

/// This state, for one program at a time: until it is dropped, or the program ends in any way.
pub struct Held(#[allow(dead_code)] std::fs::File);

/// Take the state folder for this program. Two at once would write over each other's tables, and a file could
/// be stored twice or a removal forgotten. Every function of this crate that takes a [`crate::Config`] wants its
/// caller to hold the state; the program `hsp-sync` does so for each command. `None`: there is no such folder.
pub fn hold(state: &Path) -> Result<Option<Held>, String> {
    let path = state.join("lock");
    let file = match std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    match file.try_lock() {
        Ok(()) => Ok(Some(Held(file))),
        Err(std::fs::TryLockError::WouldBlock) => Err(format!("another hsp-sync is at work with {}: nothing was done. Run it again when that one has ended", state.display())),
        Err(std::fs::TryLockError::Error(e)) => Err(format!("{}: {e}: the state folder has to be on a disk that can keep two programs apart", path.display())),
    }
}

/// How much of a write has to be on the disk when it returns.
#[derive(Clone, Copy, PartialEq)]
enum Safe {
    /// Nothing.
    No,
    /// The bytes: the name holds the old file or the new one, whole.
    Bytes,
    /// The bytes and the name.
    Name,
}

fn put(path: &Path, bytes: &[u8], private: bool, safe: Safe) -> std::io::Result<()> {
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
    WRITTEN.set(WRITTEN.get() + bytes.len() as u64);
    let (head, tail) = bytes.split_at(bytes.len() / 2);
    f.write_all(head)?;
    step();
    f.write_all(tail)?;
    if safe != Safe::No {
        f.sync_all()?;
    }
    step();
    changes(path, None, safe == Safe::No);
    std::fs::rename(&new, path)?;
    if safe == Safe::Name {
        sync_folder(path.parent().unwrap_or(path))?;
    }
    Ok(())
}

/// Write a file so that a crash leaves the old one or the new one.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    put(path, bytes, false, Safe::Name).map_err(|e| format!("{}: {e}", path.display()))
}

/// The same for a note that may be lost: not synced, so a computer switched off can leave it empty.
pub(crate) fn replace_note(path: &Path, bytes: &[u8]) {
    let _ = put(path, bytes, false, Safe::No);
}

/// The same for a note of which an older one does as well after a loss of power, as long as it is whole.
pub(crate) fn replace_older_will_do(path: &Path, bytes: &[u8]) -> Result<(), String> {
    put(path, bytes, false, Safe::Bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// The same for a secret: readable by its owner alone.
pub(crate) fn replace_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    put(path, bytes, true, Safe::Name).map_err(|e| format!("{}: {e}", path.display()))
}

/// Add one record to the end of a journal, on the disk when this returns. A program or a computer that stops on the
/// way leaves a part of this record at the end and every record before it as it was.
pub(crate) fn append(path: &Path, record: &[u8]) -> Result<(), String> {
    let add = || -> std::io::Result<()> {
        let new = !path.exists();
        if new {
            changes(path, None, false);
        }
        let mut f = std::fs::OpenOptions::new().append(true).create(true).open(path)?;
        WRITTEN.set(WRITTEN.get() + record.len() as u64);
        let (head, tail) = record.split_at(record.len() / 2);
        f.write_all(head)?;
        step();
        f.write_all(tail)?;
        f.sync_all()?;
        step();
        if new {
            sync_folder(path.parent().unwrap_or(path))?;
        }
        Ok(())
    };
    add().map_err(|e| format!("{}: {e}", path.display()))
}

/// Remove a file, if it is there, and have it gone after a loss of power too.
pub(crate) fn remove_for_good(path: &Path) -> Result<(), String> {
    if path.exists() && remove(path) {
        sync_folder(path.parent().unwrap_or(path)).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// Remove a file. Whether it was there and is gone.
pub(crate) fn remove(path: &Path) -> bool {
    step();
    changes(path, None, false);
    std::fs::remove_file(path).is_ok()
}

/// Remove a file for good, and the folders under `top` that are empty without it.
pub(crate) fn remove_from(top: &Path, path: &Path) {
    if remove(path) {
        let mut at = path.parent();
        while let Some(folder) = at {
            let _ = sync_folder(folder);
            if folder == top || !folder.starts_with(top) || std::fs::remove_dir(folder).is_err() {
                break;
            }
            at = folder.parent();
        }
    }
}

/// Whether two paths are one file: a disk may take two names that differ in capitals or in how an accent is
/// written for the same.
pub(crate) fn one_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        matches!((std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)), (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()) && a.nlink() == 1)
    }
    #[cfg(not(unix))]
    matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

/// Give a whole, synced file its place. It is there for good before the state says so: after a loss of power the
/// state would otherwise name the new version over a file that is the old one again, and the next `push` would
/// store the old one as a change.
pub(crate) fn rename(from: &Path, to: &Path) -> std::io::Result<()> {
    step();
    changes(to, Some(from), false);
    std::fs::rename(from, to)?;
    sync_folder(to.parent().unwrap_or(to))
}

/// Make a new, empty file (one being fetched).
pub(crate) fn create(path: impl AsRef<Path>) -> std::io::Result<std::fs::File> {
    step();
    std::fs::File::create(path)
}
