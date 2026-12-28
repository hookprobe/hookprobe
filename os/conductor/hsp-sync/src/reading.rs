// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Which files of a folder have to be read to know that they have not changed
//! (`docs/storage/finding-changed-files.md`).
//!
//! A file is taken as unchanged without reading it when its size, date, change time and number are what they were
//! when it was last read, its hash then is the one last stored, and the disk is one that records a date set back.
//! Every file is read again [`DAYS`] after it was last read, at most [`BYTES`] in a run, the oldest first. A file
//! that is read and has other bytes with all of these the same is not a change somebody made: [`Read::damaged`].
use super::{digest, files, hex, stamp, unhex32};
use sha2::{Digest as _, Sha256};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A file is read again after this many days. First values, not measured ones.
pub const DAYS: u64 = 30;
/// The most a run reads again for that reason alone.
pub const BYTES: u64 = 16 << 30;
/// A change this short before the reading can carry the time of one during it: such a file is read next time too.
const SETTLED: Duration = Duration::from_secs(10);
/// The notes are written after this many bytes read, and at the end.
const KEPT_EVERY: u64 = 1 << 30;
/// The file the disk is tried with.
pub(crate) const TRIAL: &str = ".hsp-sync.trial";

thread_local! {
    static AHEAD: Cell<u64> = const { Cell::new(0) };
}

/// For tests: this thread's clock is this many seconds ahead, for everything here.
#[doc(hidden)]
pub fn clock_ahead(seconds: u64) {
    AHEAD.set(seconds);
}

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default() + Duration::from_secs(AHEAD.get())
}

fn today() -> u64 {
    now().as_secs() / 86_400
}

/// A file as it was when it was last read.
struct Seen {
    /// The day, since 1970. 0: read it in every run.
    day: u64,
    len: u64,
    mark: String,
    sha: [u8; 32],
}

/// One file read, or taken as unchanged.
pub(crate) struct Read {
    pub sha: [u8; 32],
    pub len: u64,
    pub stamp: String,
    /// The bytes are not the ones last stored, and nothing else about the file changed.
    pub damaged: bool,
}

pub(crate) struct Reading<'a> {
    state: &'a Path,
    folder: &'a Path,
    seen: BTreeMap<String, Seen>,
    due: BTreeSet<String>,
    trusted: Option<bool>,
    unsaved: Option<u64>,
    /// Files taken as unchanged without reading them, and the day the longest unread of them was read.
    pub unread: usize,
    oldest: Option<u64>,
}

/// Size, date, change time and number, if this system has them all.
#[cfg(unix)]
fn mark(meta: &std::fs::Metadata) -> Option<String> {
    Some(format!("{}.{}.{}", meta.len(), stamp(meta), std::os::unix::fs::MetadataExt::ino(meta)))
}
#[cfg(not(unix))]
fn mark(_: &std::fs::Metadata) -> Option<String> {
    None
}

/// When the system last noted a change to the file, which no program sets.
#[cfg(unix)]
fn change_time(meta: &std::fs::Metadata) -> Option<(i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.ctime(), meta.ctime_nsec()))
}
#[cfg(not(unix))]
fn change_time(_: &std::fs::Metadata) -> Option<(i64, i64)> {
    None
}

/// The later of a file's date and its change time.
#[cfg(unix)]
fn last_change(meta: &std::fs::Metadata) -> Duration {
    use std::os::unix::fs::MetadataExt;
    let at = |s: i64, ns: i64| Duration::new(s.max(0) as u64, ns.clamp(0, 999_999_999) as u32);
    at(meta.mtime(), meta.mtime_nsec()).max(at(meta.ctime(), meta.ctime_nsec()))
}
#[cfg(not(unix))]
fn last_change(_: &std::fs::Metadata) -> Duration {
    Duration::MAX
}

#[cfg(unix)]
fn one_disk(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    std::os::unix::fs::MetadataExt::dev(a) == std::os::unix::fs::MetadataExt::dev(b)
}
#[cfg(not(unix))]
fn one_disk(_: &std::fs::Metadata, _: &std::fs::Metadata) -> bool {
    false
}

/// Of files last read on these days, with these lengths: the ones to read again today. At least one, however long.
fn due(files: impl Iterator<Item = (u64, u64, String)>, today: u64, most: u64) -> BTreeSet<String> {
    let mut old: Vec<_> = files.filter(|(day, ..)| *day > today || today - day >= DAYS).collect();
    old.sort();
    let (mut out, mut sum) = (BTreeSet::new(), 0u64);
    for (day, len, name) in old {
        if day != 0 {
            let first = sum == 0;
            sum = sum.saturating_add(len);
            if sum > most && !first {
                break;
            }
        }
        out.insert(name);
    }
    out
}

/// Whether the disk under `folder` gives a file another change time when its date is set back.
fn records(folder: &Path) -> bool {
    let path = folder.join(TRIAL);
    let tried = (|| -> std::io::Result<bool> {
        std::fs::write(&path, b"1")?;
        let before = std::fs::metadata(&path)?;
        // Longer than the step of a clock that a file system may keep its times by.
        std::thread::sleep(Duration::from_millis(25));
        // In place, as emptying the file can change its number: on exFAT it does, and there the times say nothing.
        let mut file = std::fs::OpenOptions::new().write(true).open(&path)?;
        file.write_all(b"2")?;
        file.set_modified(before.modified()?)?;
        drop(file);
        let after = std::fs::metadata(&path)?;
        Ok(before.modified()? == after.modified()? && change_time(&before).is_some_and(|b| Some(b) != change_time(&after)))
    })();
    let _ = std::fs::remove_file(&path);
    tried.unwrap_or(false)
}

impl<'a> Reading<'a> {
    /// What earlier runs read. `all`: everything is read again.
    pub fn open(state: &'a Path, folder: &'a Path, all: bool) -> Self {
        // Not there, cut short or damaged: nothing is known, and every file is read.
        let seen = std::fs::read_to_string(state.join("read")).ok().and_then(|text| {
            let (sum, body) = text.split_once('\n')?;
            (hex(&Sha256::digest(body.as_bytes())) == sum).then_some(())?;
            body.lines().map(|line| {
                let mut f = line.splitn(5, '\t');
                Some((Seen { day: f.next()?.parse().ok()?, len: f.next()?.parse().ok()?, mark: f.next()?.into(), sha: unhex32(f.next()?)? }, f.next()?.to_string()))
            }).map(|s| s.map(|(seen, name)| (name, seen))).collect::<Option<BTreeMap<_, _>>>()
        }).unwrap_or_default();
        let days = seen.iter().map(|(n, s)| (s.day, s.len, n.clone()));
        let due = if all { seen.keys().cloned().collect() } else { due(days, today(), BYTES) };
        Reading { state, folder, seen, due, trusted: None, unsaved: None, unread: 0, oldest: None }
    }

    /// Only these names are in the folder.
    pub fn only(&mut self, names: &BTreeSet<&str>) {
        let before = self.seen.len();
        self.seen.retain(|n, _| names.contains(n.as_str()));
        if self.seen.len() != before {
            self.unsaved.get_or_insert(0);
        }
    }

    /// Whether what the disk says of this file can be believed: the disk is tried once a run.
    fn trusted(&mut self, meta: &std::fs::Metadata) -> bool {
        let folder = self.folder;
        *self.trusted.get_or_insert_with(|| records(folder)) && std::fs::metadata(folder).is_ok_and(|f| one_disk(&f, meta))
    }

    /// The file `name` at `path`, whose bytes had the hash `stored` when they were last stored or fetched. It is read
    /// unless everything says that it still has them.
    pub fn read(&mut self, name: &str, path: &Path, stored: Option<&[u8; 32]>) -> std::io::Result<Read> {
        let (began, meta) = (now(), std::fs::metadata(path)?);
        let is = mark(&meta);
        let same = self.seen.get(name).filter(|s| is.as_ref() == Some(&s.mark) && stored == Some(&s.sha)).map(|s| (s.sha, s.day));
        let same = same.filter(|_| self.trusted(&meta));
        if let Some((sha, day)) = same.filter(|_| !self.due.contains(name)) {
            self.unread += 1;
            self.oldest = Some(self.oldest.map_or(day, |o| o.min(day)));
            return Ok(Read { sha, len: meta.len(), stamp: stamp(&meta), damaged: false });
        }
        let (sha, len, stamp) = digest(path)?;
        // Nobody touched it while it was read: what is known of it belongs to these bytes.
        let quiet = is.is_some() && std::fs::metadata(path).is_ok_and(|m| mark(&m) == is);
        let damaged = quiet && same.is_some_and(|(before, _)| before != sha);
        match self.seen.get_mut(name) {
            // Named again by every run until something is done about it.
            Some(seen) if damaged => seen.day = 0,
            _ if quiet && last_change(&meta) + SETTLED <= began => drop(self.seen.insert(name.into(), Seen { day: today(), len, mark: is.unwrap_or_default(), sha })),
            _ => drop(self.seen.remove(name)),
        }
        let unsaved = self.unsaved.unwrap_or(0) + len;
        self.unsaved = Some(unsaved);
        if unsaved >= KEPT_EVERY {
            self.save();
        }
        Ok(Read { sha, len, stamp, damaged })
    }

    /// Keep what was read. Losing it costs reading the files once more.
    pub fn save(&mut self) {
        if self.unsaved.take().is_some() {
            let body: String = self.seen.iter().map(|(name, s)| format!("{}\t{}\t{}\t{}\t{name}\n", s.day, s.len, s.mark, hex(&s.sha))).collect();
            files::replace_note(&self.state.join("read"), format!("{}\n{body}", hex(&Sha256::digest(body.as_bytes()))).as_bytes());
        }
    }

    /// How many days ago the longest unread of the files not read in this run was read.
    pub fn oldest(&self) -> Option<u64> {
        self.oldest.map(|day| today().saturating_sub(day))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_are_read_again_first_and_never_more_than_the_bound() {
        let files = |list: &[(u64, u64, &str)]| list.iter().map(|(d, l, n)| (*d, *l, n.to_string())).collect::<Vec<_>>().into_iter();
        let list = [(970, 5, "thirty days"), (971, 5, "yesterday it was not"), (900, 6, "oldest"), (950, 6, "older"), (1001, 1, "from tomorrow")];
        assert_eq!(due(files(&list), 1000, 100).into_iter().collect::<Vec<_>>(), ["from tomorrow", "older", "oldest", "thirty days"]);
        assert_eq!(due(files(&list), 1000, 12).into_iter().collect::<Vec<_>>(), ["older", "oldest"]);
        // One file larger than the bound is read all the same, and a damaged one takes no other's place.
        assert_eq!(due(files(&list), 1000, 1).into_iter().collect::<Vec<_>>(), ["oldest"]);
        assert!(due(files(&[(0, 9, "damaged"), (0, 9, "damaged too"), (900, 9, "oldest")]), 1000, 1).len() == 3);
        assert!(due(files(&[(999, 1, "new")]), 1000, 100).is_empty());
    }
}
