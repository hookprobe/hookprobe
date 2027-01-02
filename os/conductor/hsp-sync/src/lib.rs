// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A folder kept on a node's storage service: the shell a client application has around the client library.
//!
//! Three things, each the library's own, unchanged:
//!
//! - **The session** is [`hsp_measure::Shell`]: a socket, a clock, and a command sent again when it times out.
//! - **Every file is sealed here** before a byte of it leaves ([`hsp_client::seal`]): the node holds chunks it
//!   cannot read and a manifest it cannot read, which carries the file's name.
//! - **The index is a file** ([`hsp_client::index`]): the newest root generation this device has seen and the
//!   generation it holds of every object. Every run begins by taking a listing into it ([`refresh`]), so a node
//!   on an older disk is refused before anything is sent or fetched, and a single object served older is named.
//!
//! What is in the state folder:
//!
//! - `key`: the namespace key, 64 hex digits. **A file, because nothing else is built**: how a device gets a
//!   namespace key, its epochs and its recovery are `docs/storage/key-management.md`, and wait for decisions.
//!   Whoever has this file reads every object; without it no object opens.
//! - `index`: the index, written to a new file and renamed over the old one.
//! - `table`: which file is which object, with the SHA-256 of what was last stored. A convenience: it can be
//!   lost. [`pull`] needs only the key, because the names are in the manifests.
//! - `index.log`, `table.log`, `fetched.log`: what changed in those files during a run, a record for each object
//!   stored or fetched. The run's end writes the files whole and removes these; after a run that was cut off, the
//!   next command does.
//!
//! - `read`: the size, dates, number and hash of each file when it was last read, and the day ([`reading`]). It only
//!   saves reading the folder.
//! - `highest`: the highest object number this state has used, so the number of a removed object is not given
//!   to a new one (another device would see the new object as an older version of the old one).
//! - `removing`: the object and generation a `remove` asked the node to delete, until the answer is known.
//! - `putting`: the hash and name of the old file [`put_back`] is placing in the folder, until it is stored.
//! - `fetched`: what `pull` last wrote, as the table's lines: it only saves fetching a file the folder still holds.
//! - `pending`: an upload the node has begun and no run has seen end, with that one object's key, so that the
//!   next run takes it up again. One at a time, readable by its owner alone.
//! - `fetching`: how many chunks of a download that stopped are whole in the folder's side file.
//! - `device`: this device's own secret, from which its signing key and its key-wrapping key come ([`members`]).
//!   Readable by its owner alone.
//! - `roster`: the length and head of the roster as this device last saw it.
//!
//! What it does not do: it removes an object only when told to by name ([`remove`]), never because a file is
//! missing from the folder. Two devices that store
//! new files at the same moment can pick the same object number: the later one is refused, takes another
//! number and sends its file again. Two that change the same file: the first one's version is kept, and the
//! other is told.
use hsp_client::index::{self, Index, Refresh};
use hsp_client::seal::{seal_manifest, sealed_len, Key, Opening, Place, Plain, Sealing, Wrap, CHUNK_MAX, CHUNK_OVERHEAD, MANIFEST_OVERHEAD};
use hsp_client::{code, Client, Download, Finding, Got, Listing, Sent, Upload, BLOCK};
use hsp_measure::{why, Shell, MSG_MAX};
use htp_noise::entropy::EntropySource;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

#[doc(hidden)]
pub mod files;
pub mod members;
#[doc(hidden)]
pub mod date;
#[doc(hidden)]
pub mod reading;

use files::{replace, replace_private};
use date::{give, Date};
use reading::Reading;

/// The most objects the index of this shell holds: 16 MB while a command runs.
pub const ROOM: usize = 1 << 20;
/// The longest file name, in bytes: it goes into the manifest, and a stored manifest is at most 1,024 bytes.
pub const NAME_MAX: usize = 512;
/// The most epochs a state is taken through in one run: a bound on what a node's records can make it do.
const EPOCHS_MAX: u32 = 4096;
/// A file being written in the target folder before it is whole.
const PARTIAL: &str = ".hsp-sync.partial";

/// What every command needs.
pub struct Config<'a> {
    /// The state folder: `key`, `index`, `table`.
    pub state: &'a Path,
    pub namespace: u8,
    /// The node this state belongs to: its X25519 key from the pairing. An index of another node is refused.
    pub node: [u8; 32],
    /// The sealed size of a whole chunk in blocks, 1 to 1,024, and the blocks one command carries.
    pub chunk_blocks: u32,
    pub window: u32,
    /// `push` stores nothing when it would replace this many files the node already holds, or more: the owner
    /// looks first ([`MASS`]). 0: no bound.
    pub mass: usize,
    /// `push` and `pull` read every file of the folder, also those that nothing says have changed ([`reading`]).
    pub full: bool,
}

/// The default of [`Config::mass`]: the node's own first value for one device's changes in an hour
/// (`hsp_core::MASS_CHANGE`). Not measured: no home's normal use has been counted yet.
pub const MASS: usize = 100;

impl Config<'_> {
    /// The plaintext bytes a whole chunk holds.
    fn chunk(&self) -> usize {
        (self.chunk_blocks as usize * BLOCK - CHUNK_OVERHEAD).min(CHUNK_MAX)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Make the state folder and draw its namespace key. A folder that has a key is left alone: a new key would
/// open nothing that is stored.
pub fn init(state: &Path, entropy: &mut dyn EntropySource) -> Result<(), String> {
    files::folders(state).map_err(|e| format!("{}: {e}", state.display()))?;
    let path = state.join("key");
    if path.exists() {
        return Err(format!("{} is there already: it is the only key to what is stored", path.display()));
    }
    members::draw_device(state, entropy)?;
    let key = entropy.fill_32().map_err(|_| "no random numbers")?;
    replace_private(&path, format!("{}\n", hex(&key)).as_bytes())
}

/// Every namespace key this state holds, by epoch. A line of 64 hex digits alone is epoch 1 (what `init`
/// writes); the others are an epoch, a tab and the key.
fn keys(state: &Path) -> Result<BTreeMap<u32, Key>, String> {
    let path = state.join("key");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e} (run `hsp-sync init` once, or `join`)", path.display()))?;
    let mut held = BTreeMap::new();
    for line in text.lines() {
        let (epoch, key) = match line.split_once('\t') {
            Some((epoch, key)) => (epoch.parse().ok(), unhex32(key)),
            None => (Some(1), unhex32(line)),
        };
        let (Some(epoch), Some(key)) = (epoch, key) else { return Err(format!("{}: not a key file", path.display())) };
        held.insert(epoch, Key::new(key));
    }
    if held.is_empty() {
        return Err(format!("{}: holds no key", path.display()));
    }
    Ok(held)
}

/// The namespace key a stored record is sealed under, or why this device cannot open it.
fn key_for<'k>(epochs: &'k BTreeMap<u32, Key>, stored: &[u8]) -> Result<&'k Key, &'static str> {
    match hsp_client::seal::epoch_of(stored) {
        Ok(epoch) => epochs.get(&epoch).ok_or("it is sealed under a key epoch this device does not hold"),
        // Before 2027-01-02 an upload that was cut between its last chunk and its commit could be stored so.
        Err(_) if stored.is_empty() => Err("it was stored without its record, so nobody can open it. If a device still has the file, `remove` it there by its name and `push`"),
        Err(_) => Err("its record is not one this shell knows"),
    }
}

/// The key new objects are sealed under: the newest epoch's.
fn newest_key(state: &Path) -> Result<(u32, Key), String> {
    keys(state)?.pop_last().ok_or_else(|| "no key".into())
}

/// Write the key file whole: a new file readable by its owner alone, then a rename.
fn save_keys(state: &Path, held: &BTreeMap<u32, Key>) -> Result<(), String> {
    let text: String = held.iter().map(|(epoch, key)| format!("{epoch}\t{}\n", hex(key.expose()))).collect();
    replace_private(&state.join("key"), text.as_bytes())
}

fn index_why(e: index::Error) -> String {
    match e {
        index::Error::Rollback { seen, answered } => format!("the node answers root generation {answered}, and this device has seen {seen}: an older state of its disk. Nothing was taken from it and nothing sent"),
        index::Error::Room { needed } => format!("the index has no room for {needed} objects"),
        index::Error::Format | index::Error::Damaged => "the index file is damaged; it is not replaced by an empty one, because that would forget what this device has seen".into(),
        index::Error::Other => "the index file is another node's or another namespace's".into(),
        index::Error::Lower { known, given } => format!("generation {given} for an object the index holds at {known}"),
        index::Error::Listing => "the node's listing is out of order".into(),
    }
}

fn open_index<'r>(cfg: &Config<'_>, room: &'r mut [(u32, u64)]) -> Result<Index<'r>, String> {
    let mut index = match std::fs::read(cfg.state.join("index")) {
        Ok(stored) => Index::open(&stored, cfg.node, cfg.namespace, room).map_err(index_why)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Index::new(cfg.node, cfg.namespace, room),
        Err(e) => return Err(format!("the index file: {e}")),
    };
    let path = journal(cfg.state, "index");
    if path.exists() {
        for record in records(&path)? {
            let n: Vec<u64> = record.split('\t').filter_map(|n| n.parse().ok()).collect();
            let [object, generation, root] = n[..] else { return Err(damaged(&path)) };
            let object = u32::try_from(object).map_err(|_| damaged(&path))?;
            // A journal left beside an index that already has it changes nothing.
            if generation > index.floor(object) {
                index.hold(object, generation).map_err(index_why)?;
            }
            if root > index.newest() {
                index.see(root).map_err(index_why)?;
            }
        }
        save_index(cfg, &index)?;
    }
    Ok(index)
}

/// Where `file` (the index or a table) keeps what changed since it was last written whole. A run that stores or
/// fetches many files adds a record for each and writes the file whole once, at its end; after a run that was cut
/// off, the next command does. Writing it whole each time costs, over a run, the square of the number of files.
fn journal(state: &Path, file: &str) -> PathBuf {
    state.join(format!("{file}.log"))
}

fn damaged(path: &Path) -> String {
    format!("{}: a record that is not one. Nothing was changed: what this device has seen is not forgotten for it", path.display())
}

/// One record: the first eight bytes of its hash, and it. It holds no line break.
fn record(text: &str) -> Vec<u8> {
    format!("{}\t{text}\n", hex(&Sha256::digest(text.as_bytes())[..8])).into_bytes()
}

/// The whole records of a journal, in order. A last one cut short is one whose run was cut off in it.
fn records(path: &Path) -> Result<Vec<String>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (mut out, mut rest) = (vec![], &bytes[..]);
    while let Some(end) = rest.iter().position(|b| *b == b'\n') {
        let (line, after) = (&rest[..end], &rest[end + 1..]);
        match std::str::from_utf8(line).ok().and_then(|l| l.split_once('\t')).filter(|(_, text)| record(text) == rest[..=end]) {
            Some((_, text)) => out.push(text.to_string()),
            None if after.is_empty() => break,
            None => return Err(damaged(path)),
        }
        rest = after;
    }
    Ok(out)
}

/// The object is at this generation and the node answered this root: [`save_index`] for one file of many.
fn note_index(cfg: &Config<'_>, object: u32, generation: u64, index: &Index<'_>) -> Result<(), String> {
    note_root(cfg.state, index.newest());
    files::append(&journal(cfg.state, "index"), &record(&format!("{object}\t{generation}\t{}", index.newest())))
}

fn save_index(cfg: &Config<'_>, index: &Index<'_>) -> Result<(), String> {
    // The newest root this device has seen, with the time it first saw it ([`stale`] holds snapshots to it).
    note_root(cfg.state, index.newest());
    let mut out = vec![0u8; index::stored_len(index.len())];
    let n = index.store(&mut out).map_err(index_why)?;
    replace(&cfg.state.join("index"), &out[..n])?;
    files::remove_for_good(&journal(cfg.state, "index"))
}

/// One file of the folder as it was last stored.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    object: u32,
    generation: u64,
    sha: [u8; 32],
}

/// File names and their rows.
#[derive(Default)]
struct Table {
    rows: BTreeMap<String, Row>,
    /// The names of each object.
    names: BTreeMap<u32, BTreeSet<String>>,
    /// The names that changed since the table was last written or noted.
    changed: BTreeSet<String>,
}

impl std::ops::Deref for Table {
    type Target = BTreeMap<String, Row>;
    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

impl Table {
    fn insert(&mut self, name: String, row: Row) {
        self.remove(&name);
        self.names.entry(row.object).or_default().insert(name.clone());
        self.changed.insert(name.clone());
        self.rows.insert(name, row);
    }

    fn remove(&mut self, name: &str) -> Option<Row> {
        let row = self.rows.remove(name)?;
        if let Some(names) = self.names.get_mut(&row.object) {
            names.remove(name);
            if names.is_empty() {
                self.names.remove(&row.object);
            }
        }
        self.changed.insert(name.into());
        Some(row)
    }

    fn retain(&mut self, keep: impl Fn(&Row) -> bool) {
        let gone: Vec<String> = self.rows.iter().filter(|(_, r)| !keep(r)).map(|(n, _)| n.clone()).collect();
        for name in gone {
            self.remove(&name);
        }
    }

    /// The rows of one object.
    fn of(&self, object: u32) -> impl Iterator<Item = (&String, &Row)> {
        self.names.get(&object).into_iter().flatten().filter_map(|n| self.rows.get_key_value(n))
    }

    /// `name` is this version of this object, and the object has no other name.
    fn set(&mut self, name: &str, row: Row) {
        let others: Vec<String> = self.of(row.object).map(|(n, _)| n.clone()).filter(|n| n != name).collect();
        for other in others {
            self.remove(&other);
        }
        self.insert(name.into(), row);
    }
}

/// The table `file`. A line is `object generation sha256 name`, tab-separated.
fn open_table(state: &Path, file: &str) -> Result<Table, String> {
    let path = state.join(file);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut table = Table::default();
    let row = |f: &mut dyn Iterator<Item = &str>| Some((Row { object: f.next()?.parse().ok()?, generation: f.next()?.parse().ok()?, sha: unhex32(f.next()?)? }, f.next()?.to_string()));
    for line in text.lines() {
        let (row, name) = row(&mut line.splitn(4, '\t')).ok_or_else(|| format!("{}: a line that is not one", path.display()))?;
        table.insert(name, row);
    }
    let path = journal(state, file);
    if path.exists() {
        // Each record says what a name is now, so a journal left beside a table that already has it changes nothing.
        for record in records(&path)? {
            let mut f = record.split('\t');
            while let Some(what) = f.next() {
                match what {
                    "+" => {
                        let (row, name) = row(&mut f).ok_or_else(|| damaged(&path))?;
                        table.insert(name, row);
                    }
                    "-" => drop(table.remove(f.next().ok_or_else(|| damaged(&path))?)),
                    _ => return Err(damaged(&path)),
                }
            }
        }
        table.changed.clear();
        save_table(state, file, &mut table)?;
    }
    table.changed.clear();
    Ok(table)
}

fn save_table(state: &Path, file: &str, table: &mut Table) -> Result<(), String> {
    let path = journal(state, file);
    if path.exists() {
        // The journal goes after the table is written. Cut off in between, it is read once more on top of it, and
        // must say the same.
        note_table(state, file, table)?;
    }
    let text: String = table.iter().map(|(name, r)| format!("{}\t{}\t{}\t{name}\n", r.object, r.generation, hex(&r.sha))).collect();
    replace(&state.join(file), text.as_bytes())?;
    table.changed.clear();
    files::remove_for_good(&path)
}

/// What changed in the table, as one record: [`save_table`] for one file of many.
fn note_table(state: &Path, file: &str, table: &mut Table) -> Result<(), String> {
    let ops: Vec<String> = table.changed.iter().map(|name| match table.rows.get(name) {
        Some(r) => format!("+\t{}\t{}\t{}\t{name}", r.object, r.generation, hex(&r.sha)),
        None => format!("-\t{name}"),
    }).collect();
    if !ops.is_empty() {
        files::append(&journal(state, file), &record(&ops.join("\t")))?;
    }
    table.changed.clear();
    Ok(())
}

/// The end of a run: the table whole, if there is a journal.
fn settle_table(state: &Path, file: &str, table: &mut Table) -> Result<(), String> {
    if journal(state, file).exists() { save_table(state, file, table) } else { Ok(()) }
}

/// What this state fetched, without the rows of objects the table has: such a name is from before the object was
/// renamed here.
fn only_fetched(state: &Path, table: &Table) -> Result<Table, String> {
    let mut fetched = open_table(state, "fetched")?;
    fetched.retain(|r| !table.names.contains_key(&r.object));
    Ok(fetched)
}

/// The folder the last `push` stored from, as the system names it: the table is about the files in it.
fn stored_from(state: &Path) -> Option<PathBuf> {
    std::fs::read_to_string(state.join("folder")).ok().map(PathBuf::from)
}

/// `folder` as the system names it, whatever way it was given.
fn same_name(folder: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(folder).ok()
}

/// A command to its answer; the message's length and the whole length in `shell.answer`.
fn ask(shell: &mut Shell<'_, '_>, msg: &[u8], bulk: &[u8]) -> Result<(usize, usize), String> {
    shell.command(msg, bulk).map(|(message, total, _)| (message, total))
}

/// `UNAVAILABLE` and `BUSY` send the same request again, after a pause, a bounded number of times.
fn again(e: &hsp_client::Error, tries: &mut u32) -> bool {
    let busy = matches!(e, hsp_client::Error::Refused(code::UNAVAILABLE | code::BUSY, _)) && *tries < 100;
    if busy {
        *tries += 1;
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    busy
}

/// Take a listing of the namespace into the index: the root is checked, another device's new and replaced
/// objects are taken, and an object listed older than the index holds, or not listed, is returned as a
/// finding while the index keeps its generation.
///
/// A listing that moved under it, because another device stored meanwhile, is taken again once. If that one
/// moved too it is used: all it says is true, and what it can lack is a file stored while it was read, which
/// the next run sees. A page is 8 objects, so beside a device that stores a folder of photos no listing of a
/// large namespace would ever stand still.
fn refresh(shell: &mut Shell<'_, '_>, client: &mut Client, index: &mut Index<'_>) -> Result<Vec<Finding>, String> {
    let mut msg = vec![0u8; MSG_MAX];
    let mut found = vec![];
    for last in [false, true] {
        found.clear();
        let (mut listing, mut refresh, mut tries) = (Listing::new(*client, 0), Refresh::new(0), 0);
        while let Some(len) = listing.next(&mut msg).map_err(|e| why("the listing", e))? {
            let (message, _) = ask(shell, &msg[..len], &[])?;
            match listing.answer(&shell.answer[..message]) {
                Ok(page) => refresh.page(index, page, &mut |f| found.push(f)).map_err(index_why)?,
                Err(e) if again(&e, &mut tries) => {}
                Err(e) => return Err(why("the listing", e)),
            }
        }
        *client = listing.client();
        refresh.end(index, &mut |f| found.push(f));
        if last || !refresh.moved() {
            break;
        }
    }
    Ok(found)
}

/// What a run found on the node against the index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checked {
    pub findings: Vec<Finding>,
    pub objects: usize,
    pub newest: u64,
    /// A member signed that it saw a newer root generation than the node answers now (what it saw, what the
    /// node answers): the node is behind what another device stored. Only `check` looks.
    pub behind: Option<(u64, u64)>,
    /// Members whose checkpoint the node serves older than this device read it, or not at all: the
    /// checkpoints were written over, or the node is on an older disk. `repair` or the next run that stores
    /// puts them back from this device's copy. Only `check` looks.
    pub withheld: usize,
    /// What is wrong with the node's roster: written over or deleted by a device with a session, cut short, or
    /// a member took this device off it. `remove_at_node` still works ([`members::remove_at_node`]); a member
    /// puts the records back with [`members::repair`]. Only `check` looks.
    pub records: Option<String>,
    /// The node's snapshot schedule was set since this device last looked (now, and what it saw before): by
    /// the owner, from this device or another. Said once. Only `check` looks.
    pub schedule_changed: Option<(Sched, Option<Sched>)>,
    /// The node has a schedule and its own snapshots are not what it says: none in the last period, or the
    /// newest locked for less ([`kept`]). Said at every check while it is so. Only `check` looks.
    pub schedule_broken: Option<(Sched, Kept)>,
}

impl Checked {
    /// Findings the owner has to look at: an object served older than this device holds, or not listed.
    pub fn open(&self) -> usize {
        self.findings.iter().filter(|f| matches!(f, Finding::Stale { .. } | Finding::Gone { .. })).count() + usize::from(self.behind.is_some()) + self.withheld + usize::from(self.records.is_some()) + usize::from(self.schedule_broken.is_some())
    }
}

/// The listing against the index, and the index written back. `accept_gone`: the owner says the objects not
/// listed were deleted on purpose, and the index forgets them.
pub fn check(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, accept_gone: bool) -> Result<Checked, String> {
    check_with(shell, cfg, accept_gone, false)
}

/// [`check`], and with `accept_restored`: the owner says a snapshot was restored, so objects listed older than
/// this device holds them, and objects no longer listed, are what the volume now holds. The index takes both.
///
/// **This takes away the floors that would catch a node on an old disk for those objects.** It is the
/// owner's word that the step back was a restore; nothing the node says shows it.
pub fn check_with(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, accept_gone: bool, accept_restored: bool) -> Result<Checked, String> {
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    let mut findings = refresh(shell, &mut client, &mut index)?;
    removal_done(cfg, &mut index, &mut findings)?;
    let taken = |f: &Finding| matches!(f, Finding::Gone { .. }) && (accept_gone || accept_restored) || matches!(f, Finding::Stale { .. }) && accept_restored;
    for f in findings.iter().filter(|f| taken(f)) {
        index.accept(*f).map_err(index_why)?;
    }
    findings.retain(|f| !taken(f));
    save_index(cfg, &index)?;
    own_after_all(shell, cfg, &mut client, &index, &mut findings)?;
    let (behind, withheld, records) = members::behind(shell, cfg, &mut client, &mut index)?;
    save_index(cfg, &index)?;
    // A node that does not answer its schedule is not a reason to fail a check.
    let schedule_changed = schedule(shell, cfg).ok().flatten().and_then(|now| {
        let before = seen_schedule(cfg.state);
        let changed = now.set.is_some() && before.is_none_or(|b| (b.every, b.keep, b.lock, b.set) != (now.every, now.keep, now.lock, now.set));
        let _ = save_schedule(cfg.state, &now);
        changed.then_some((now, before))
    });
    // As with the schedule itself: a node that does not answer this is not a reason to fail a check.
    let schedule_broken = schedule_kept(shell, cfg).ok().flatten().filter(|(_, k)| k.open());
    Ok(Checked { findings, objects: index.len(), newest: index.newest(), behind, withheld, records, schedule_changed, schedule_broken })
}

/// A snapshot of the volume, as `snapshots` lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shot {
    /// 0 to 31 are devices' numbers; from 32 on they are the node's own, taken on its schedule.
    pub number: u8,
    /// The root generation it holds.
    pub generation: u64,
    /// Wall-clock seconds since 1970 until which no device can delete it (0: not locked).
    pub lock_until: u64,
    /// When the node says it took it (wall-clock seconds): the node's own snapshots only.
    pub taken: Option<u64>,
}

/// Whether the node's own snapshots are what its schedule says ([`kept`]). The schedule is the node's word;
/// this is what the listing shows of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    /// The node's own snapshots listed.
    pub listed: usize,
    /// The newest was taken this many seconds ago, by this computer's clock. `None`: there is none.
    pub newest_age: Option<u64>,
    /// The newest is older than a period and the slack ([`late_after`]), or there is none: the node is not
    /// taking its snapshots.
    pub late: bool,
    /// The newest is locked for this many seconds less than the schedule says (0: as it says, or it was
    /// taken before the schedule was last set).
    pub lock_short: u64,
    /// One of the node's snapshots is dated after this device saw a root and holds an older one ([`stale`]).
    pub stale: Option<Stale>,
}

impl Kept {
    /// The owner has something to look at.
    pub fn open(&self) -> bool {
        self.late || self.lock_short > 0 || self.stale.is_some()
    }
}

/// A snapshot of the node's own that is older than its date says ([`stale`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stale {
    pub number: u8,
    /// The root generation the snapshot holds.
    pub holds: u64,
    /// The root generation this device had seen, two hours or more before the snapshot's date.
    pub seen: u64,
}

/// What separates this computer's clock from the node's at most, for [`stale`].
pub const CLOCKS_APART: u64 = 7200;

/// Roots kept in the state's `roots` file: the newest, each with the time this device first saw it.
const ROOTS_KEPT: usize = 64;

fn seen_roots(state: &Path) -> Vec<(u64, u64)> {
    let Ok(text) = std::fs::read_to_string(state.join("roots")) else { return vec![] };
    text.lines().filter_map(|l| l.split_once(' ').and_then(|(t, r)| Some((t.parse().ok()?, r.parse().ok()?)))).collect()
}

/// Keep `root` with the time now, if it is newer than the newest kept. A failure to write loses a check, not data.
fn note_root(state: &Path, root: u64) {
    let mut seen = seen_roots(state);
    if root == 0 || seen.last().is_some_and(|(_, r)| *r >= root) {
        return;
    }
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else { return };
    seen.push((now.as_secs(), root));
    let from = seen.len().saturating_sub(ROOTS_KEPT);
    let text: String = seen.iter().skip(from).map(|(t, r)| format!("{t} {r}\n")).collect();
    files::replace_note(&state.join("roots"), text.as_bytes());
}

/// A snapshot of the node's own that is dated after this device saw a root generation and holds an older
/// one: the node wrote a new date on an old state. `seen` is (time, root generation) as this device saw them,
/// by this computer's clock; a snapshot is held to the roots seen [`CLOCKS_APART`] or more before its date.
///
/// What it rests on: a snapshot holds the root generation of the commit it was taken at, and root generations
/// only grow. **Not found:** a node that also writes a false generation on the snapshot; that is found by
/// restoring from it. And nothing is known of the time before this device first looked.
pub fn stale(shots: &[Shot], seen: &[(u64, u64)]) -> Option<Stale> {
    shots.iter().filter_map(|s| {
        let taken = s.taken?;
        let bound = seen.iter().filter(|(t, _)| t.saturating_add(CLOCKS_APART) <= taken).map(|(_, r)| *r).max()?;
        (s.generation < bound).then_some(Stale { number: s.number, holds: s.generation, seen: bound })
    }).next()
}

/// How old the newest of the node's snapshots may be before it is late: a period, and an eighth of one but at
/// least two hours for the two clocks and for a node that was off for a while.
pub fn late_after(every: u64) -> u64 {
    every.saturating_add((every / 8).max(7200))
}

/// The node's own snapshots in `shots` against the schedule it answers, at this computer's time `now`.
///
/// - It reads the times the node wrote on its snapshots. **A node that lies about those is not found here**:
///   what a snapshot holds is found by restoring from it. This finds a node that stopped, lost its clock,
///   or locks for less than it says.
/// - It trusts this computer's clock. A clock that is far ahead reports a late snapshot that is not.
pub fn kept(sched: &Sched, shots: &[Shot], now: u64) -> Kept {
    let own = || shots.iter().filter_map(|s| s.taken.map(|t| (t, s.lock_until)));
    let Some((taken, lock_until)) = own().max() else {
        return Kept { listed: 0, newest_age: None, late: true, lock_short: 0, stale: None };
    };
    let age = now.saturating_sub(taken);
    // A snapshot from before the schedule was last set has the lock of the schedule of its day.
    let since_set = sched.set.is_none_or(|(at, _)| taken >= at);
    let lock_short = if since_set { sched.lock.saturating_sub(lock_until.saturating_sub(taken)) } else { 0 };
    Kept { listed: own().count(), newest_age: Some(age), late: age > late_after(sched.every), lock_short, stale: None }
}

/// [`kept`] for the node as it answers now: its schedule and its listing. `None`: it has no schedule, or
/// does not say.
pub fn schedule_kept(shell: &mut Shell<'_, '_>, cfg: &Config<'_>) -> Result<Option<(Sched, Kept)>, String> {
    let Some(sched) = schedule(shell, cfg)? else { return Ok(None) };
    let shots = snapshots(shell, cfg)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| "this computer's clock is before 1970")?.as_secs();
    Ok(Some((sched, Kept { stale: stale(&shots, &seen_roots(cfg.state)), ..kept(&sched, &shots, now) })))
}

/// The node's refusal of a device without the right (`hsp_core::code::DENIED`).
const DENIED: u64 = 5;

/// One command with one answer, sent again while the node is busy.
#[allow(clippy::type_complexity)]
fn one<T>(shell: &mut Shell<'_, '_>, what: &str, write: &mut dyn FnMut(&mut [u8]) -> Result<(usize, u64), hsp_client::Error>, read: &dyn Fn(&[u8], u64) -> Result<T, hsp_client::Error>) -> Result<T, String> {
    let mut msg = vec![0u8; MSG_MAX];
    let (len, request) = write(&mut msg).map_err(|e| why(what, e))?;
    let mut tries = 0;
    loop {
        let (message, _) = ask(shell, &msg[..len], &[])?;
        match read(&shell.answer[..message], request) {
            Ok(t) => return Ok(t),
            Err(e) if again(&e, &mut tries) => {}
            Err(hsp_client::Error::Refused(DENIED, _)) => return Err(format!("{what}: the node does not let this device do that (the right is given where the device was paired)")),
            Err(hsp_client::Error::Refused(code::LOCKED, until)) => return Err(format!("{what}: the snapshot is locked until {} (seconds since 1970)", until.unwrap_or(0))),
            Err(hsp_client::Error::Refused(code::NO_CLOCK, _)) => return Err(format!("{what}: the node does not know the time yet, so it takes no lock and deletes no locked snapshot")),
            Err(hsp_client::Error::Refused(code::EXISTS, _)) => return Err(format!("{what}: that number is taken by another snapshot")),
            Err(e) => return Err(why(what, e)),
        }
    }
}

/// The longest lock this shell asks for, in days: the node refuses a longer one from a device.
pub const LOCK_DAYS_MAX: u64 = 30;

/// Take snapshot `number` (0 to 31) of the whole volume, locked for `lock_days` (0: not locked) from this
/// computer's clock. Returns the root generation it holds.
///
/// - **A lock cannot be taken back**, by this device or any other: until then the snapshot stays and its
///   blocks stay in use.
/// - The snapshot holds every namespace as the node has it now. Take it after a `push` that left nothing out.
/// - Its label says nothing: the node stores a label in the clear.
pub fn snapshot(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, number: u8, lock_days: u64) -> Result<u64, String> {
    if number > 31 || lock_days > LOCK_DAYS_MAX {
        return Err(format!("a snapshot number is 0 to 31, and a lock at most {LOCK_DAYS_MAX} days"));
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| "this computer's clock is before 1970")?.as_secs();
    let lock = if lock_days == 0 { 0 } else { now + lock_days * 86_400 };
    let mut client = Client::new(cfg.namespace);
    one(shell, "the snapshot is not taken", &mut |msg| client.create_snapshot(msg, number, lock, b"hsp-sync"), &hsp_client::snapshot_made)
}

/// Every snapshot of the volume, the node's own too.
pub fn snapshots(shell: &mut Shell<'_, '_>, cfg: &Config<'_>) -> Result<Vec<Shot>, String> {
    let (mut msg, mut out, mut tries) = (vec![0u8; MSG_MAX], vec![], 0);
    let mut list = hsp_client::Snapshots::new(Client::new(cfg.namespace));
    while let Some(len) = list.next(&mut msg).map_err(|e| why("the snapshots are not listed", e))? {
        let (message, _) = ask(shell, &msg[..len], &[])?;
        match list.answer(&shell.answer[..message]) {
            Ok(page) => out.extend(page.map(|s| Shot { number: s.number, generation: s.generation, lock_until: s.lock_until, taken: s.taken() })),
            Err(e) if again(&e, &mut tries) => {}
            Err(e) => return Err(why("the snapshots are not listed", e)),
        }
    }
    Ok(out)
}

/// Delete snapshot `number`. A locked one is refused. Returns the root generation in which it is gone.
pub fn drop_snapshot(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, number: u8) -> Result<u64, String> {
    let mut client = Client::new(cfg.namespace);
    one(shell, "the snapshot is not deleted", &mut |msg| client.delete_snapshot(msg, number), &hsp_client::snapshot_gone)
}

/// What the node counts for this namespace, as [`usage`] reads it. Blocks are 4,096 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    /// The volume's size and everything in use on it, other namespaces and snapshots too.
    pub volume: u64,
    pub volume_used: u64,
    /// The blocks this namespace's objects take now, and the blocks only snapshots still hold of what it
    /// deleted or replaced. `None`: the node does not count (an older node or volume), and enforces no limit.
    pub counted: Option<(u64, u64)>,
    /// The namespace's limit (0: none).
    pub limit: u64,
}

/// The node's numbers for this namespace. Any device that reads the namespace may ask.
///
/// - The numbers are the node's word: nothing here checks them against what this device stored.
/// - The held number is right or too high. The node brings it down when it next walks the volume.
/// - An upload not yet committed counts against the limit and is in neither number.
pub fn usage(shell: &mut Shell<'_, '_>, cfg: &Config<'_>) -> Result<Usage, String> {
    let mut client = Client::new(cfg.namespace);
    let s = one(shell, "the namespace's numbers are not read", &mut |msg| client.storage_status(msg), &hsp_client::status)?;
    Ok(Usage { volume: s.blocks, volume_used: s.used, counted: s.mine, limit: s.limit })
}

/// The owner sets this namespace's limit to `blocks` (0: no limit). Returns the root generation that holds it.
///
/// - The node takes this from the volume's owner only.
/// - A limit below what the namespace holds now deletes nothing: the node refuses every new write until the
///   namespace is below it, and what snapshots hold stays counted until they are gone.
/// - A node that does not count is refused here, so a limit is never set where it would not be enforced.
pub fn set_limit(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, blocks: u64) -> Result<u64, String> {
    if usage(shell, cfg)?.counted.is_none() {
        return Err("the limit is not set: the node does not count this volume's namespaces, so it would enforce nothing".into());
    }
    let mut client = Client::new(cfg.namespace);
    one(shell, "the limit is not set", &mut |msg| client.set_quota(msg, blocks), &hsp_client::quota_set)
}

/// The node's snapshot schedule, as [`schedule`] reads it.
pub type Sched = hsp_client::Schedule;

/// The schedule this device saw at its last `check` or `schedule`, from the state's `schedule` file.
fn seen_schedule(state: &Path) -> Option<Sched> {
    let text = std::fs::read_to_string(state.join("schedule")).ok()?;
    let v: Vec<u64> = text.split_whitespace().map(|f| f.parse().ok()).collect::<Option<_>>()?;
    match v[..] {
        [every, keep, lock] => Some(Sched { every, keep, lock, set: None, skipped: false }),
        [every, keep, lock, at, changes] => Some(Sched { every, keep, lock, set: Some((at, changes)), skipped: false }),
        _ => None,
    }
}

fn save_schedule(state: &Path, s: &Sched) -> Result<(), String> {
    let set = s.set.map_or(String::new(), |(at, changes)| format!(" {at} {changes}"));
    replace(&state.join("schedule"), format!("{} {} {}{set}\n", s.every, s.keep, s.lock).as_bytes())
}

/// The node's own snapshots: how often, how many kept, each locked for how long, and when the owner last set
/// it. `None`: the node takes none, or is one from before it said. Any device that reads the namespace may ask.
///
/// The schedule is the node's word. What it promises is checked by `snapshots`, which lists what is there.
pub fn schedule(shell: &mut Shell<'_, '_>, cfg: &Config<'_>) -> Result<Option<Sched>, String> {
    let mut client = Client::new(cfg.namespace);
    Ok(one(shell, "the schedule is not read", &mut |msg| client.storage_status(msg), &hsp_client::status)?.schedule)
}

/// The owner sets the node's snapshot schedule: one every `every` seconds, `keep` kept, each locked for `lock`
/// seconds. Returns the root generation that holds it.
///
/// - The node takes this from the volume's owner only, and only within its ranges and above its floor: a
///   period of 6 hours to 7 days, 2 to 31 kept, a lock of at least the period and 7 days and at most 30 days.
///   **It cannot be turned off here.**
/// - Snapshots already taken keep their locks. A shorter lock frees space only as the older locks run out.
/// - After a shorter period the node may go without a snapshot for some periods, until older locked ones
///   free their numbers; `schedule` says so.
pub fn set_schedule(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, every: u64, keep: u64, lock: u64) -> Result<u64, String> {
    let mut client = Client::new(cfg.namespace);
    let root = one(shell, "the schedule is not set", &mut |msg| client.set_schedule(msg, every, keep, lock), &hsp_client::schedule_set)?;
    // What this device set is what it has seen: its own change is not news to it.
    if let Ok(Some(now)) = schedule(shell, cfg) {
        save_schedule(cfg.state, &now)?;
    }
    Ok(root)
}

/// What [`restore`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Restored {
    /// The volume's root generation after it.
    pub root: u64,
    /// Objects that are now an older version than this device held, and objects that are gone.
    pub older: usize,
    pub gone: usize,
    /// The key records were put back from this device's copies (an enrolled device).
    pub repaired: bool,
}

/// The owner puts the whole volume back to snapshot `number`.
///
/// - **Every namespace goes back, and what was stored since is lost** unless another snapshot holds it. The
///   node takes this from the owner only.
/// - This device's index takes the step back: it commanded it. **Every other device still holds the newer
///   generations and refuses the restored objects** until its owner says a snapshot was restored
///   (`check --accept-restored`).
/// - The roster, the envelopes, the links and the checkpoints go back with everything else. An enrolled
///   device puts them back as it knows them ([`members::repair`]), so a device revoked since the snapshot is
///   not a member again and the newest key is handed out again.
/// - Nothing in the folder on this computer changes: `pull` fetches the restored files.
pub fn restore(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, number: u8, entropy: &mut dyn EntropySource) -> Result<Restored, String> {
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    // The index is brought up to the node first, so that what the restore changes is told apart from what
    // was open before it. Objects older than this device holds stop here: the owner looks at that first.
    // Objects that are gone do not: a device that deletes everything is what a snapshot is for.
    let before = refresh(shell, &mut client, &mut index)?;
    save_index(cfg, &index)?;
    if before.iter().any(|f| matches!(f, Finding::Stale { object, .. } if *object < members::RESERVED)) {
        return Err("the node already lists objects older than this device holds: run `check` and decide on those first".into());
    }
    let root = one(shell, "the snapshot is not restored", &mut |msg| client.restore_snapshot(msg, number), &hsp_client::snapshot_restored)?;
    index.see(root).map_err(index_why)?;
    let mut done = Restored { root, ..Restored::default() };
    for f in refresh(shell, &mut client, &mut index)? {
        // The key records go back too; they are not the owner's files, and are put back below.
        match f {
            Finding::Stale { object, .. } => done.older += usize::from(object < members::RESERVED),
            Finding::Gone { object, .. } => done.gone += usize::from(object < members::RESERVED),
            _ => continue,
        }
        index.accept(f).map_err(index_why)?;
    }
    save_index(cfg, &index)?;
    // Unfinished work was for the volume as it was.
    for left in ["pending", "fetching"] {
        files::remove(&cfg.state.join(left));
    }
    if cfg.state.join("roster").exists() {
        members::repair(shell, cfg, entropy)?;
        done.repaired = true;
    }
    Ok(done)
}

/// The highest object number this state has used for anything, removed objects included.
fn highest(state: &Path) -> u32 {
    std::fs::read_to_string(state.join("highest")).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0)
}

/// This device asked for a removal and did not hear the answer (the link or the node went away in that moment),
/// and the node does not hold the object at that generation any more: it was done. The index and the table
/// forget it and it is no finding.
fn removal_done(cfg: &Config<'_>, index: &mut Index<'_>, findings: &mut Vec<Finding>) -> Result<Option<(u32, u64)>, String> {
    let path = cfg.state.join("removing");
    let Some((object, generation)) = std::fs::read_to_string(&path).ok().and_then(|t| t.trim().split_once('\t').and_then(|(o, g)| Some((o.parse::<u32>().ok()?, g.parse::<u64>().ok()?)))) else { return Ok(None) };
    let asked = Finding::Gone { object, known: generation };
    // Not there, or forgotten already by a run that ended before its table was written.
    if !findings.contains(&asked) && index.floor(object) != 0 {
        return Ok(None);
    }
    index.forget(object);
    findings.retain(|f| *f != asked);
    let mut table = open_table(cfg.state, "table")?;
    table.retain(|r| (r.object, r.generation) != (object, generation));
    save_table(cfg.state, "table", &mut table)?;
    let mut fetched = open_table(cfg.state, "fetched")?;
    fetched.retain(|r| (r.object, r.generation) != (object, generation));
    save_table(cfg.state, "fetched", &mut fetched)?;
    save_index(cfg, index)?;
    files::remove(&path);
    Ok(Some((object, generation)))
}

/// Remove from the node the object stored for the file `name`, at the generation this device holds. Returns
/// the object and that generation.
///
/// - Only a version this device stored or fetched is removed: if another device stored a newer one, or the
///   node lists the object older or not at all, nothing is removed.
/// - The index forgets the object and keeps the root the delete answered. Another device's next listing names
///   the object as gone, and its owner accepts that there.
/// - Snapshots that hold the object keep it: space comes back when they are gone.
pub fn remove(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, name: &str) -> Result<(u32, u64), String> {
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut table = open_table(cfg.state, "table")?;
    let mut client = Client::new(cfg.namespace);
    let mut findings = refresh(shell, &mut client, &mut index)?;
    let mut fetched = only_fetched(cfg.state, &table)?;
    let done = removal_done(cfg, &mut index, &mut findings)?;
    save_index(cfg, &index)?;
    if let Some(done) = done.filter(|d| table.get(name).or_else(|| fetched.get(name)).is_some_and(|r| (r.object, r.generation) == *d)) {
        return Ok(done);
    }
    own_after_all(shell, cfg, &mut client, &index, &mut findings)?;
    table = open_table(cfg.state, "table")?;
    fetched = only_fetched(cfg.state, &table)?;
    let row = table.get(name).or_else(|| fetched.get(name)).cloned().ok_or_else(|| format!("{name}: this state has stored or fetched no file of that name"))?;
    let held = index.floor(row.object);
    if findings.iter().any(|f| matches!(f, Finding::Stale { object, .. } | Finding::Gone { object, .. } if *object == row.object)) {
        return Err(format!("{name}: the node lists object {} older than this device holds it, or not at all: the owner decides first", row.object));
    }
    if held != row.generation {
        return Err(format!("{name}: object {} is at generation {held} and this folder stored generation {}: another device's version is not removed unseen", row.object, row.generation));
    }
    // Written before the request: a run that stops after the delete must not hand the number out again.
    replace(&cfg.state.join("highest"), format!("{}\n", highest(cfg.state).max(row.object).max(table.values().map(|r| r.object).max().unwrap_or(0))).as_bytes())?;
    // And what is asked: a run that does not hear the answer knows its own removal by it.
    replace(&cfg.state.join("removing"), format!("{}\t{held}\n", row.object).as_bytes())?;
    let mut msg = vec![0u8; MSG_MAX];
    let (len, request) = client.delete_object(&mut msg, row.object, held).map_err(|e| why("the delete", e))?;
    let mut tries = 0;
    let root = loop {
        // The same request again while the node is busy: it answers a request it has seen, it does not run
        // it twice.
        let (message, _) = ask(shell, &msg[..len], &[])?;
        match hsp_client::deleted(&shell.answer[..message], request) {
            Ok(root) => break root,
            Err(e) if again(&e, &mut tries) => {}
            Err(e) => return Err(why("not removed", e)),
        }
    };
    index.forget(row.object);
    index.see(root).map_err(index_why)?;
    save_index(cfg, &index)?;
    table.remove(name);
    save_table(cfg.state, "table", &mut table)?;
    if fetched.remove(name).is_some() {
        save_table(cfg.state, "fetched", &mut fetched)?;
    }
    files::remove(&cfg.state.join("removing"));
    Ok((row.object, held))
}

/// A file on disk as an upload's plaintext, in chunks of that many bytes, one chunk read at a time. The length
/// is the one the file had when it was opened; a read that fails or comes short sets `failed` and gives
/// zeros, and the upload is then given up before its commit.
struct Stream<'f> {
    file: std::fs::File,
    len: u64,
    chunk: usize,
    failed: &'f std::cell::Cell<bool>,
}
impl Plain for Stream<'_> {
    fn len(&self, index: u16) -> usize {
        let at = u64::from(index) * self.chunk as u64;
        usize::try_from(self.len.saturating_sub(at).min(self.chunk as u64)).unwrap_or(0)
    }
    fn read(&mut self, index: u16, out: &mut [u8]) {
        use std::io::{Read, Seek, SeekFrom};
        let at = u64::from(index) * self.chunk as u64;
        if self.file.seek(SeekFrom::Start(at)).and_then(|_| self.file.read_exact(out)).is_err() {
            out.fill(0);
            self.failed.set(true);
        }
    }
}

/// When a file was last changed, as far as the system says: its times of writing and, on Unix, of any change to
/// it, which a program does not set back without moving the clock. Two equal stamps: nobody wrote the file in
/// between.
fn stamp(meta: &std::fs::Metadata) -> String {
    let since = |t: std::io::Result<std::time::SystemTime>| t.ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    #[cfg(unix)]
    let changed = (std::os::unix::fs::MetadataExt::ctime(meta), std::os::unix::fs::MetadataExt::ctime_nsec(meta));
    #[cfg(not(unix))]
    let changed = (0, 0);
    format!("{}.{}.{}", since(meta.modified()), changed.0, changed.1)
}

/// A file's SHA-256, its length and its [`stamp`], read in pieces.
fn digest(path: &Path) -> std::io::Result<([u8; 32], u64, String)> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    let (mut h, mut piece, mut len) = (Sha256::new(), vec![0u8; 1 << 16], 0u64);
    loop {
        let n = file.read(&mut piece)?;
        if n == 0 {
            break;
        }
        h.update(&piece[..n]);
        len += n as u64;
    }
    Ok((h.finalize().into(), len, stamp(&meta)))
}

/// The manifest's own bytes: a version, the file's length, in version 2 its date, then its name. Version 1 is what
/// was stored before 2026-12-29, and a file whose system tells no date.
fn manifest_of(name: &str, len: u64, date: Option<Date>) -> Vec<u8> {
    let mut m = vec![if date.is_some() { 2 } else { 1 }];
    m.extend(len.to_be_bytes());
    m.extend(date.iter().flat_map(|d| d.bytes()));
    m.extend(name.as_bytes());
    m
}

/// The length, the name and the date, if the name is one to write.
fn manifest_read(m: &[u8]) -> Option<(u64, &str, Option<Date>)> {
    let (version, rest) = m.split_first()?;
    let (len, rest) = rest.split_first_chunk()?;
    let (date, name) = match version {
        1 => (None, rest),
        2 => {
            let (date, name) = rest.split_first_chunk()?;
            (Some(Date::read(date)?), name)
        }
        _ => return None,
    };
    let name = core::str::from_utf8(name).ok().filter(|n| name_ok(n))?;
    Some((u64::from_be_bytes(*len), name, date))
}

/// A name this shell stores and restores: a relative path of plain parts, `/` between them.
fn name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= NAME_MAX && !name.contains(['\\', '\t']) && !name.chars().any(char::is_control) && name.split('/').all(|p| !p.is_empty() && p != "." && p != ".." && p != PARTIAL)
}

/// What [`files`] found besides files, each with why it is not stored.
#[derive(Default)]
struct Passed {
    /// Never stored: links, pipes and the like.
    left_out: Vec<(String, String)>,
    /// Could not be looked at or stored under its name.
    skipped: Vec<(String, String)>,
}

/// Every regular file under `folder`, by its name relative to it, in order. Links are not followed. Whatever else is
/// there is in `passed`: nothing is passed over in silence.
fn files(folder: &Path, under: &str, out: &mut Vec<(String, PathBuf)>, passed: &mut Passed) -> std::io::Result<()> {
    let mut entries = std::fs::read_dir(folder)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for e in entries {
        if under.is_empty() && e.file_name() == reading::TRIAL {
            continue;
        }
        let Some(part) = e.file_name().to_str().map(str::to_string) else {
            passed.skipped.push((e.path().display().to_string(), "a name that is not UTF-8".into()));
            continue;
        };
        let name = if under.is_empty() { part } else { format!("{under}/{part}") };
        match e.file_type() {
            // One folder that cannot be read does not keep the others from being stored.
            Ok(kind) if kind.is_dir() => {
                if let Err(e) = files(&e.path(), &name, out, passed) {
                    passed.skipped.push((name, format!("a folder that could not be read: {e}. Nothing in it was looked at")));
                }
            }
            Ok(kind) if kind.is_file() && name_ok(&name) => out.push((name, e.path())),
            Ok(kind) if kind.is_file() => passed.skipped.push((name, format!("a name this shell does not store (at most {NAME_MAX} bytes, no control characters)"))),
            Ok(kind) if kind.is_symlink() => passed.left_out.push((name, "a link. What it points to is stored only where it is itself in this folder".into())),
            Ok(_) => passed.left_out.push((name, "neither a file nor a folder".into())),
            Err(e) => passed.skipped.push((name, format!("not looked at: {e}"))),
        }
    }
    Ok(())
}

/// An upload the node has begun and this state has not seen end: what takes it up again. One at a time; the
/// file is the state's `pending`, readable by its owner alone, because it holds that one object's key.
#[derive(Clone)]
struct Pending {
    name: String,
    object: u32,
    base: u64,
    /// The chunk size and the file it was begun for: any other, and the upload begins anew under a new key.
    chunk: usize,
    len: u64,
    sha: [u8; 32],
    /// The file's [`stamp`] when it was hashed. A file changed while it went up and changed back has the hash
    /// again, and the node was sent some of the other text under this key.
    written: String,
    key: [u8; 32],
    salt: [u8; 32],
    transfer: u64,
    token: Vec<u8>,
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    s.len().is_multiple_of(2).then(|| (0..s.len() / 2).map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()).collect())?
}

fn pending(state: &Path) -> Option<Pending> {
    let text = std::fs::read_to_string(state.join("pending")).ok()?;
    let mut f = text.trim_end_matches('\n').splitn(11, '\t');
    Some(Pending {
        object: f.next()?.parse().ok()?,
        base: f.next()?.parse().ok()?,
        chunk: f.next()?.parse().ok()?,
        len: f.next()?.parse().ok()?,
        sha: unhex32(f.next()?)?,
        written: f.next()?.to_string(),
        key: unhex32(f.next()?)?,
        salt: unhex32(f.next()?)?,
        transfer: f.next()?.parse().ok()?,
        token: unhex(f.next()?)?,
        name: f.next()?.to_string(),
    })
}

fn save_pending(state: &Path, p: &Pending) -> Result<(), String> {
    let text = format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n", p.object, p.base, p.chunk, p.len, hex(&p.sha), p.written, hex(&p.key), hex(&p.salt), p.transfer, hex(&p.token), p.name);
    replace_private(&state.join("pending"), text.as_bytes())
}

fn forget_pending(state: &Path) {
    files::remove(&state.join("pending"));
}

/// What [`push`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pushed {
    pub checked: Checked,
    /// Stored: name, object, generation, bytes.
    pub stored: Vec<(String, u32, u64, u64)>,
    /// Files the node already holds as they are.
    pub same: usize,
    /// Of the files in the folder: taken as unchanged without reading them, and how many days ago the longest unread
    /// of them was read.
    pub unread: usize,
    pub oldest: Option<u64>,
    /// In the folder and never stored, and why: links, pipes and the like. No fault of the run.
    pub left_out: Vec<(String, String)>,
    /// Not stored, and why.
    pub skipped: Vec<(String, String)>,
    /// Of the stored: files that had another name before. The old name and the new one.
    pub renamed: Vec<(String, String)>,
    /// Of the stored: uploads an earlier run had begun and this one took up again.
    pub resumed: usize,
    /// Not 0: the run stored nothing, because it would have replaced this many files the node holds, which is
    /// [`Config::mass`] or more.
    pub held_back: usize,
}

/// The upload `p` was stored, and this device did not hear so: the node lists the object at the generation the
/// upload was for, and its record opens to the key drawn for this one upload, which nobody else has. The table
/// takes it as stored. The generation, or `None`: it is not there, or it is another device's.
fn stored_after_all(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &Index<'_>, p: &Pending, table: &mut Table) -> Result<Option<u64>, String> {
    let generation = p.base + 1;
    if index.floor(p.object) != generation {
        return Ok(None);
    }
    let (epochs, mut msg, mut tries) = (keys(cfg.state)?, vec![0u8; MSG_MAX], 0);
    let mut download = Download::new(*client, p.object, cfg.window).at_least(generation);
    let ours = loop {
        let Some(s) = download.next(&mut msg).map_err(|e| why("the record is not read", e))? else { break false };
        let (message, total) = ask(shell, &msg[..s.msg], &[])?;
        let (answer, data) = shell.answer[..total].split_at(message);
        match download.answer(answer, data) {
            Ok(Got::Info { generation: at, manifest, .. }) => {
                let (mut stored, place) = (manifest.to_vec(), Place { namespace: cfg.namespace, object: p.object, generation });
                let key = hsp_client::seal::epoch_of(&stored).ok().and_then(|epoch| epochs.get(&epoch));
                break at == generation
                    && key.and_then(|k| hsp_client::seal::open_manifest(k, &place, &mut stored).ok()).is_some_and(|(key, _, m)| *key.expose() == p.key && manifest_read(m).is_some_and(|(len, name, _)| (len, name) == (p.len, p.name.as_str())));
            }
            Err(e) if again(&e, &mut tries) => {}
            // Deleted or written over since: not this upload any more.
            _ => break false,
        }
    };
    *client = download.client();
    if !ours {
        return Ok(None);
    }
    table.set(&p.name, Row { object: p.object, generation, sha: p.sha });
    save_table(cfg.state, "table", table)?;
    forget_pending(cfg.state);
    Ok(Some(generation))
}

/// An upload whose answer this device did not hear, looked for in what a [`refresh`] found: if the node stored it,
/// the table takes it, and it is no finding, because no other device did it. Every command that tells the owner
/// what it found, or goes by the table, asks this first. The index is saved before.
fn own_after_all(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &Index<'_>, findings: &mut Vec<Finding>) -> Result<(), String> {
    let Some(p) = pending(cfg.state) else { return Ok(()) };
    if stored_after_all(shell, cfg, client, index, &p, &mut open_table(cfg.state, "table")?)?.is_some() {
        findings.retain(|f| !matches!(f, Finding::New { object, .. } | Finding::Newer { object, .. } if *object == p.object));
    }
    Ok(())
}

/// Why a file is neither stored nor taken as it was.
const DAMAGED: &str = "its bytes changed, and its size, date and change time did not: the disk may have damaged it, or the system did not record a change. Not stored: the node has it as it was. Move the file away and run `pull` for that one, or save it again to store it as it is now";

/// The hash of an empty file: two empty files are not one that was renamed.
const EMPTY: [u8; 32] = [0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55];

/// Store every file of `folder` that is new or changed since it was last stored. `entropy` gives each stored
/// file its own key.
///
/// A run that would replace [`Config::mass`] files or more stores nothing, new files included, and says how
/// many: a program that rewrote the folder (ransomware does) is not carried to the node by the next run.
/// What it counts is this folder against this state; a file another device replaced is not counted.
///
/// A file that is gone and is there again, byte for byte, under a new name was renamed: it is stored as the next
/// version of the same object. Its bytes go up again, because every version is sealed for itself. Renamed and
/// changed between two runs, it is a new file, and the old one stays on the node until it is removed by name.
pub fn push(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, folder: &Path, entropy: &mut dyn EntropySource) -> Result<Pushed, String> {
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    let mut findings = refresh(shell, &mut client, &mut index)?;
    removal_done(cfg, &mut index, &mut findings)?;
    save_index(cfg, &index)?;
    // A newer epoch's key, if a member made one; a device that was revoked stops here.
    members::keep_up(shell, cfg, &mut client, &mut index)?;
    members::settled(shell, cfg, &mut client, &mut index)?;
    let (mut epoch, mut namespace_key) = newest_key(cfg.state)?;
    if let Some((epoch, who)) = members::doubt(cfg.state) {
        return Err(format!("two different keys were handed out for epoch {epoch}, and nothing is stored under either. The envelope that differs from the key this device took is signed by the member {who}. A member finds which device handed out the wrong one (`hsp-sync members` on another device) and revokes it: the epoch that begins settles which key is kept"));
    }
    own_after_all(shell, cfg, &mut client, &index, &mut findings)?;
    let mut table = open_table(cfg.state, "table")?;
    // A name that is not text is not kept: then a file in the folder counts as this state's by its bytes alone.
    let home = same_name(folder).is_some_and(|p| stored_from(cfg.state) == Some(p));
    if let Some(path) = same_name(folder).filter(|_| !home) {
        if let Some(text) = path.to_str() {
            replace(&cfg.state.join("folder"), text.as_bytes())?;
        }
    }
    let fetched = only_fetched(cfg.state, &table)?;
    let mut done = Pushed::default();
    let mut list = vec![];
    let mut passed = Passed::default();
    files(folder, "", &mut list, &mut passed).map_err(|e| format!("{}: {e}", folder.display()))?;
    (done.left_out, done.skipped) = (passed.left_out, passed.skipped);
    let mut free = index.known().iter().rev().find(|k| k.0 < members::RESERVED).map_or(0, |k| k.0).max(table.values().map(|r| r.object).max().unwrap_or(0)).max(highest(cfg.state));
    // The highest number this state itself gave out: where it goes on if somebody took the last ones.
    let mut own = table.values().map(|r| r.object).max().unwrap_or(0).max(highest(cfg.state));
    // An upload an earlier run left unfinished. Its number is taken, whether or not it is taken up again.
    let mut left = pending(cfg.state);
    free = free.max(left.as_ref().map_or(0, |p| p.object));
    own = own.max(left.as_ref().map_or(0, |p| p.object));
    let (mut msg, mut bulk, mut buf) = (vec![0u8; MSG_MAX], vec![0u8; cfg.window as usize * BLOCK], vec![0u8; sealed_len(cfg.chunk())]);

    // A first pass for the hashes alone: each says whether the file is the one already stored. All of them
    // before anything is stored, so that a folder rewritten as a whole is seen as that.
    let mut reading = Reading::open(cfg.state, folder, cfg.full);
    reading.only(&list.iter().map(|l| l.0.as_str()).collect());
    let mut damaged = BTreeSet::new();
    let list: Vec<_> = list.into_iter().map(|(name, path)| {
        let stored = table.get(&name).or_else(|| fetched.get(&name)).map(|r| &r.sha);
        let read = reading.read(&name, &path, stored).map(|r| {
            if r.damaged {
                damaged.insert(name.clone());
            }
            (r.sha, r.len, r.stamp)
        });
        (read, name, path)
    }).collect();
    reading.save();
    (done.unread, done.oldest) = (reading.unread, reading.oldest());
    if cfg.mass > 0 {
        let replaced = list.iter().filter(|(d, name, _)| {
            let row = table.get(name).or_else(|| fetched.get(name));
            !damaged.contains(name) && d.as_ref().is_ok_and(|d| row.is_some_and(|r| index.floor(r.object) == r.generation && r.sha != d.0))
        }).count();
        if replaced >= cfg.mass {
            done.held_back = replaced;
            done.checked = Checked { findings, objects: index.len(), newest: index.newest(), behind: None, withheld: 0, records: None, schedule_changed: None, schedule_broken: None };
            return Ok(done);
        }
    }
    // A fetched file that is in the folder as it was fetched is this folder's from now on.
    let mut taken = false;
    for (d, name, _) in &list {
        if let (Ok(d), false, Some(row)) = (d, table.contains_key(name), table.get(name).or_else(|| fetched.get(name))) {
            if row.sha == d.0 && row.generation == index.floor(row.object) {
                let row = row.clone();
                table.insert(name.clone(), row);
                taken = true;
            }
        }
    }
    if taken {
        save_table(cfg.state, "table", &mut table)?;
    }
    // Files this folder had and has no more. One that is there under a new name with the same bytes was renamed. Only
    // in the folder of the last run: another folder never had them.
    let names: BTreeSet<&str> = list.iter().map(|l| l.1.as_str()).collect();
    let mut away: Vec<(String, Row)> = match home {
        true => table.iter().filter(|(n, r)| !names.contains(n.as_str()) && r.sha != EMPTY && index.floor(r.object) == r.generation).map(|(n, r)| (n.clone(), r.clone())).collect(),
        false => vec![],
    };
    away.retain(|(_, r)| !findings.iter().any(|f| matches!(f, Finding::Stale { object, .. } | Finding::Gone { object, .. } if *object == r.object)));
    for (read, name, path) in list {
        if damaged.contains(&name) {
            done.skipped.push((name, DAMAGED.into()));
            continue;
        }
        let (sha, len, written) = match read {
            Ok(d) => d,
            Err(e) => {
                done.skipped.push((name, format!("not read: {e}")));
                continue;
            }
        };
        // A file this state did not store but fetched is the object it was fetched from: unchanged it is left,
        // changed it becomes that object's next generation.
        let mut was = None;
        let known = table.get(&name).or_else(|| fetched.get(&name));
        if known.is_none() {
            // Gone from the disk (one in a folder that cannot be read is not), or there only because the disk takes the two names for one.
            let gone = |n: &str| std::fs::symlink_metadata(folder.join(n)).is_err_and(|e| matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory)) || files::one_file(&folder.join(n), &path);
            was = away.iter().position(|(n, r)| r.sha == sha && gone(n)).map(|i| away.remove(i));
        }
        let (mut object, base) = match known {
            Some(row) => {
                let held = index.floor(row.object);
                if findings.iter().any(|f| matches!(f, Finding::Stale { object, .. } | Finding::Gone { object, .. } if *object == row.object)) {
                    done.skipped.push((name, format!("the node lists object {} older than this device holds it, or not at all: the owner decides first", row.object)));
                    continue;
                }
                if held > row.generation {
                    done.skipped.push((name, format!("another device stored generation {held} of object {}; this folder has generation {}. Not written over", row.object, row.generation)));
                    continue;
                }
                if held == row.generation && row.sha == sha {
                    done.same += 1;
                    continue;
                }
                (row.object, held)
            }
            // The same object under its new name.
            None if was.is_some() => was.as_ref().map_or((0, 0), |(_, r)| (r.object, r.generation)),
            // A new file whose upload was begun before keeps the number it was begun under.
            None if left.as_ref().is_some_and(|p| p.name == name && p.base == 0 && index.floor(p.object) == 0) => (left.as_ref().map_or(0, |p| p.object), 0),
            None => {
                // The next number after every number taken. Any device can store an object under the last one a
                // file can have, and the node can make one up: this state then goes on from its own numbers with
                // the first that is not listed. A file never gets one of the records' numbers, where no `pull`
                // and no `verify` would look for it.
                let next = free.checked_add(1).filter(|n| *n < members::RESERVED).or_else(|| (own.saturating_add(1)..members::RESERVED).find(|n| index.floor(*n) == 0));
                let Some(next) = next else {
                    done.skipped.push((name, "no object number is left for a new file".into()));
                    continue;
                };
                own = own.max(next);
                free = free.max(next);
                (next, 0)
            }
        };
        // Taken up again only for the same bytes in the same chunks: a chunk sealed again from other bytes
        // would put two texts under one key. The hash alone does not say that nothing else was sent: a file
        // changed while it went up, and changed back since, has the hash again. Its stamp says so.
        let mut again_from = left.take_if(|p| p.name == name).filter(|p| (p.object, p.base, p.chunk, p.len, p.sha) == (object, base, cfg.chunk(), len, sha) && p.written == written);
        // An empty file is one empty chunk.
        let Ok(chunks) = u16::try_from(len.div_ceil(cfg.chunk() as u64).max(1)) else {
            done.skipped.push((name, "more chunks than an object has: take larger chunks".into()));
            continue;
        };
        // Under a limit, a file whose bytes alone are more than the limit leaves beside the namespace's files is
        // not sent: the node would take it up to the limit and then refuse it. What snapshots hold is left out
        // of this sum on purpose: that number can be too high, and the node counts it again only when a write
        // comes up against the limit, so a file held back for it would never bring the count down. An upload
        // taken up again has its room already. The node's refusal stays the rule; this only saves the sending.
        if again_from.is_none() {
            if let Ok(Usage { counted: Some((live, _)), limit, .. }) = usage(shell, cfg) {
                let (need, room) = (len.div_ceil(BLOCK as u64), limit.saturating_sub(live));
                if limit > 0 && need > room {
                    done.skipped.push((name, format!("not sent: the namespace is at its limit. The file needs {need} blocks of 4 KiB, and its files take {live} of the {limit} it may hold")));
                    continue;
                }
            }
        }
        let mut place = Place { namespace: cfg.namespace, object, generation: base + 1 };
        let (mut races, mut begun_again) = (0, false);
        let (result, root, resumed) = loop {
            let file = match std::fs::File::open(&path) {
                Ok(f) => f,
                Err(e) => break (Err(Some(format!("not read: {e}"))), None, false),
            };
            // One key for this one content. The file is read a second time as it goes up, a chunk at a time;
            // the manifest is sealed at the commit over the chunks that were sent, so what is stored always
            // opens.
            let (key_bytes, salt) = match &again_from {
                Some(p) => (p.key, p.salt),
                None => (entropy.fill_32().map_err(|_| "no random numbers")?, entropy.fill_32().map_err(|_| "no random numbers")?),
            };
            let object_key = Key::new(key_bytes);
            let failed = std::cell::Cell::new(false);
            let sealed = std::cell::OnceCell::new();
            let mut hashes = vec![[0u8; 32]; usize::from(chunks)];
            let mut source = Sealing::new(Stream { file, len, chunk: cfg.chunk(), failed: &failed }, &object_key, place, chunks, &mut buf);
            let taken_up = again_from.as_ref().and_then(|p| Upload::resume(client, object, base, cfg.window, &[], &mut hashes, p.transfer, &p.token));
            let resumed = taken_up.is_some();
            let mut upload = match taken_up {
                Some(u) => u,
                None => Upload::new(client, object, base, cfg.window, &[], &mut hashes),
            };
            let (mut tries, mut gave_up, mut kept) = (0, false, resumed);
            let result = loop {
                // Chunks the node has from an earlier run are read here. After the last of them comes the commit.
                if let Err(e) = upload.pass_held(&mut source, &mut bulk) {
                    break Err((!gave_up).then_some(e));
                }
                if upload.at_commit() && sealed.get().is_none() && !gave_up {
                    // The last moment to give it up: a file written since the first pass is not committed. Its
                    // transfer is aborted at the node, and the next run stores the file as it then is.
                    let same = std::fs::metadata(&path).ok().filter(|m| m.len() == len && stamp(m) == written);
                    let content = source.content().ok().filter(|_| !failed.get());
                    let (Some(content), Some(meta)) = (content, same) else {
                        upload.give_up();
                        gave_up = true;
                        continue;
                    };
                    // A member may have been revoked since this run began: from then on nothing is sealed under a
                    // key that member has. Asked before every commit, one small request.
                    if members::list_moved(shell, cfg, &index)? {
                        let mut asks = Client::new(cfg.namespace);
                        for f in refresh(shell, &mut asks, &mut index)? {
                            if !findings.contains(&f) {
                                findings.push(f);
                            }
                        }
                        save_index(cfg, &index)?;
                        members::keep_up(shell, cfg, &mut asks, &mut index)?;
                        members::settled(shell, cfg, &mut asks, &mut index)?;
                        if members::doubt(cfg.state).is_some() {
                            return Err("two different keys were handed out for the newest epoch while files were being stored: run again, which says by whom".into());
                        }
                        (epoch, namespace_key) = newest_key(cfg.state)?;
                    }
                    let plain = manifest_of(&name, len, Date::of(&meta));
                    let mut manifest = vec![0u8; plain.len() + MANIFEST_OVERHEAD];
                    if seal_manifest(&Wrap { namespace_key: &namespace_key, epoch, salt: &salt }, &object_key, &place, &content, &plain, &mut manifest).is_err() {
                        return Err("the manifest does not seal".into());
                    }
                    upload.set_manifest(sealed.get_or_init(|| manifest));
                }
                let s = match upload.next(&mut source, &mut msg, &mut bulk) {
                    Ok(s) => s,
                    Err(e) => break Err((!gave_up).then_some(e)),
                };
                // A run that ends here, on a link that is down, leaves `pending` for the next one.
                let (message, _) = ask(shell, &msg[..s.msg], &bulk[..s.bulk])?;
                let answered = upload.answer(&shell.answer[..message]);
                if !kept {
                    if let Some((transfer, token)) = upload.transfer() {
                        save_pending(cfg.state, &Pending { name: name.clone(), object, base, chunk: cfg.chunk(), len, sha, written: written.clone(), key: key_bytes, salt, transfer, token: token.to_vec() })?;
                        kept = true;
                    }
                }
                match answered {
                    Ok(Sent::Done { generation }) => break Ok(generation),
                    Ok(Sent::More) => {}
                    Err(e) if again(&e, &mut tries) => {}
                    // The upload gives its transfer up in its next requests, and then says why. An answer that
                    // is none leaves it where it is: the same request goes again, a bounded number of times.
                    Err(e) => {
                        tries += 1;
                        if tries > 100 {
                            break Err((!gave_up).then_some(e));
                        }
                    }
                }
            };
            client = upload.client();
            // The node started again while the file went up and knows no transfer of before.
            let forgotten = !resumed && !begun_again && matches!(result, Err(Some(hsp_client::Error::Refused(code::BAD_TRANSFER, _))));
            if forgotten {
                // It may have stored the file before it went away.
                for f in refresh(shell, &mut client, &mut index)? {
                    if !findings.contains(&f) {
                        findings.push(f);
                    }
                }
                save_index(cfg, &index)?;
                if let Some(p) = pending(cfg.state) {
                    if let Some(generation) = stored_after_all(shell, cfg, &mut client, &index, &p, &mut table)? {
                        break (Ok(generation), None, false);
                    }
                }
            }
            if resumed && !gave_up && result.is_err() || forgotten {
                // The node no longer has that transfer, or it did not end: once more from the start, under
                // a new key.
                begun_again |= forgotten;
                again_from = None;
                forget_pending(cfg.state);
                continue;
            }
            // Another device took this new file's number while it went up: the node keeps that one's file, and
            // this one is stored under another number, sealed again under a new key. The step is drawn, so
            // that devices that met once do not meet at every file.
            if base == 0 && races < members::RACES && matches!(result, Err(Some(hsp_client::Error::Refused(code::CONFLICT, _)))) {
                races += 1;
                forget_pending(cfg.state);
                again_from = None;
                for f in refresh(shell, &mut client, &mut index)? {
                    if !findings.contains(&f) {
                        findings.push(f);
                    }
                }
                save_index(cfg, &index)?;
                let step = 1 + u32::from(entropy.fill_32().map_err(|_| "no random numbers")?[0] % 64);
                let taken = index.known().iter().rev().find(|k| k.0 < members::RESERVED).map_or(0, |k| k.0).max(free);
                let next = taken.checked_add(step).filter(|n| *n < members::RESERVED).or_else(|| (own.saturating_add(1)..members::RESERVED).find(|n| index.floor(*n) == 0));
                if let Some(next) = next {
                    (object, own, free) = (next, own.max(next), free.max(next));
                    place = Place { namespace: cfg.namespace, object, generation: 1 };
                    continue;
                }
            }
            // A chunk holds a little less than its sealed size, so a file of exactly 32 sealed chunks' length is 33.
            let large = matches!(result, Err(Some(hsp_client::Error::Refused(code::TOO_LARGE, _)))).then(|| format!(". This file is {chunks} chunks of {} kB: a larger --chunk-kb makes fewer", cfg.chunk_blocks as usize * BLOCK / 1024));
            break (result.map_err(|e| e.map(|e| why("not stored", e) + large.as_deref().unwrap_or(""))), upload.root(), resumed);
        };
        // Given up: there is nothing left to take up. (A run that the link ended has returned above.) Stored: the
        // note goes only once the table has the file, so that a run that ends in between knows it for its own.
        if result.is_err() {
            forget_pending(cfg.state);
        }
        match result {
            Ok(generation) => {
                if generation != place.generation {
                    return Err(format!("{name}: stored as generation {generation} of object {object}, sealed for generation {}: it does not open. Store it again", place.generation));
                }
                // The index first: a crash after it stores the file again, and never forgets a generation.
                index.hold(object, generation).map_err(index_why)?;
                // And the root the commit answered: the listing's root is from before it, and a node put back
                // to just after that listing would otherwise pass the root check.
                if let Some(root) = root {
                    index.see(root).map_err(index_why)?;
                }
                note_index(cfg, object, generation, &index)?;
                table.set(&name, Row { object, generation, sha });
                note_table(cfg.state, "table", &mut table)?;
                forget_pending(cfg.state);
                done.renamed.extend(was.map(|(old, _)| (old, name.clone())));
                done.stored.push((name, object, generation, len));
                done.resumed += usize::from(resumed);
            }
            Err(Some(e)) => done.skipped.push((name, e)),
            Err(None) => done.skipped.push((name, "written while it was read: not stored, the next run stores it".into())),
        }
    }
    settle_table(cfg.state, "table", &mut table)?;
    if !done.stored.is_empty() {
        save_index(cfg, &index)?;
        members::mark(shell, cfg, &mut client, &mut index)?;
    }
    done.checked = Checked { findings, objects: index.len(), newest: index.newest(), behind: None, withheld: 0, records: None, schedule_changed: None, schedule_broken: None };
    Ok(done)
}

/// What [`read`] returns.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Part {
    pub object: u32,
    pub generation: u64,
    /// The file's length, from its manifest.
    pub len: u64,
    /// The bytes asked for, fewer if the file ends before.
    pub bytes: Vec<u8>,
    /// Chunks fetched and chunks the object has.
    pub fetched: u16,
    pub chunks: u16,
}

/// Chunks `first..end` of `object`, opened, with the record: its generation, the length and name its manifest
/// states, and its number of chunks. `same`: the generation an earlier call saw, which it must still have.
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn chunks_of(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, epochs: &BTreeMap<u32, Key>, object: u32, held: u64, same: Option<u64>, first: u16, end: u16) -> Result<(u64, u64, String, u16, Vec<Vec<u8>>), String> {
    let mut msg = vec![0u8; MSG_MAX];
    let mut download = match same {
        Some(generation) => Download::resume(*client, object, cfg.window, generation, first),
        None => Download::new(*client, object, cfg.window),
    }
    .at_least(held)
    .until(end);
    let (mut record, mut out, mut chunk, mut tries) = (None, vec![], Vec::<u8>::new(), 0);
    let result: Result<(), String> = loop {
        let s = match download.next(&mut msg) {
            Ok(Some(s)) => s,
            Ok(None) => break Ok(()),
            Err(e) => break Err(why("not read", e)),
        };
        let (message, total) = ask(shell, &msg[..s.msg], &[])?;
        let (answer, data) = shell.answer[..total].split_at(message);
        match download.answer(answer, data) {
            Ok(Got::Info { generation, chunks, manifest }) => {
                let mut stored = manifest.to_vec();
                let place = Place { namespace: cfg.namespace, object, generation };
                let namespace_key = match key_for(epochs, &stored) {
                    Ok(k) => k,
                    Err(e) => break Err(e.into()),
                };
                let Ok((opening, m)) = Opening::new(namespace_key, &place, &mut stored) else { break Err("its manifest does not open with this key: not stored by a holder of it, or changed since".into()) };
                let Some((len, name, _)) = manifest_read(m) else { break Err("its manifest is not one of this shell's".into()) };
                // The count beside the record is the node's word; the one in it is the owner's.
                if opening.chunks() != chunks {
                    break Err(format!("the node says it has {chunks} chunks, and its manifest {}", opening.chunks()));
                }
                record = Some((opening, generation, len, name.to_string(), chunks));
            }
            Ok(Got::Part { index, last, .. }) => {
                chunk.extend_from_slice(data);
                if last {
                    let Some((opening, ..)) = record.as_ref() else { break Err("a chunk before the record".into()) };
                    let Ok(plain) = opening.part(index, &mut chunk) else { break Err(format!("chunk {index} does not open: not the bytes that were stored")) };
                    out.push(plain.to_vec());
                    chunk.clear();
                }
            }
            Err(e) if again(&e, &mut tries) => {}
            Err(hsp_client::Error::Changed) => break Err("the file was stored again while it was read: read it again".into()),
            Err(hsp_client::Error::Stale { known, answered }) => break Err(format!("the node answers generation {answered}, and this device holds {known}: an older version. Not read")),
            Err(e) => break Err(why("not read", e)),
        }
    };
    *client = download.client();
    result?;
    let (_, generation, len, name, chunks) = record.ok_or("no record")?;
    Ok((generation, len, name, chunks, out))
}

/// Read `len` bytes from byte `from` of the file `name`, fetching only the chunks they are in (and, the first
/// time for a version of a file, its first chunk, which says how long a chunk of this file is).
///
/// - Every byte returned is the owner's and from that place in the version this device's index holds or a
///   newer one: each chunk opens only as the chunk it was stored as.
/// - **It does not say the file is whole.** The chunks not fetched are not looked at; `pull` does that.
/// - A file stored again between the two requests is refused, not mixed.
pub fn read(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, name: &str, from: u64, len: u64) -> Result<Part, String> {
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    save_index(cfg, &index)?;
    members::keep_up(shell, cfg, &mut client, &mut index)?;
    let epochs = keys(cfg.state)?;
    // The name's object: from what this device stored or fetched; else every record is read for its name.
    let mut tried = vec![];
    for table in ["table", "fetched"] {
        tried.extend(open_table(cfg.state, table)?.get(name).map(|r| r.object).filter(|o| index.floor(*o) != 0));
    }
    // The highest number first: of two objects with one name, the one stored later.
    tried.extend(index.known().iter().rev().map(|k| k.0).filter(|o| *o < members::RESERVED));
    let mut found = None;
    for object in tried {
        // The record alone. An object that does not open is some other key's, and passed over.
        if let Ok(got) = chunks_of(shell, cfg, &mut client, &epochs, object, index.floor(object), None, 0, 0) {
            if got.2 == name {
                found = Some((object, got));
                break;
            }
        }
    }
    let (object, (generation, total, _, chunks, _)) = found.ok_or_else(|| format!("no object this device can open is the file {name}"))?;
    if from >= total || len == 0 {
        return Ok(Part { object, generation, len: total, bytes: vec![], fetched: 0, chunks });
    }
    let until = from.saturating_add(len).min(total);
    let count = u64::from(chunks);
    // Every chunk but the last has the first one's length. One chunk: the file's. Else the length an earlier
    // read of this version found, if the file's length and chunk count allow it; else the first chunk is
    // fetched for it.
    let fits = |each: u64| each > 0 && (count - 1) * each < total && total <= count * each;
    let kept = if chunks == 1 { Some(total) } else { chunk_lens(cfg.state).get(&object).filter(|k| k.0 == generation).map(|k| k.1).filter(|e| fits(*e)) };
    let mut part = Part { object, generation, len: total, bytes: vec![], fetched: 0, chunks };
    let (each, mut head) = match kept {
        Some(each) => (each, vec![]),
        None => {
            let (_, _, _, _, head) = chunks_of(shell, cfg, &mut client, &epochs, object, index.floor(object), Some(generation), 0, 1)?;
            let each = head.first().map_or(0, |c| c.len() as u64);
            if !fits(each) {
                return Err("the file's chunks are not of one length: not stored by this shell".into());
            }
            part.fetched = 1;
            let mut lens = chunk_lens(cfg.state);
            lens.insert(object, (generation, each));
            let text: String = lens.iter().map(|(o, (g, e))| format!("{o}\t{g}\t{e}\n")).collect();
            replace(&cfg.state.join("chunklen"), text.as_bytes())?;
            (each, head)
        }
    };
    let (first, end) = (u16::try_from(from / each).map_err(|_| "past the last chunk")?, u16::try_from(until.div_ceil(each)).map_err(|_| "past the last chunk")?);
    let start = if head.is_empty() { first } else { first.max(1) };
    let mut data = if first == 0 && !head.is_empty() { head.remove(0) } else { vec![] };
    if end > start {
        let (again_generation, _, _, _, more) = chunks_of(shell, cfg, &mut client, &epochs, object, index.floor(object), Some(generation), start, end)?;
        if again_generation != generation || more.len() != usize::from(end - start) {
            return Err("the node did not answer the chunks asked for".into());
        }
        // Each chunk has the length its place gives it; else the bytes would be cut at the wrong places.
        let wrong = more.iter().zip(start..).any(|(c, i)| c.len() as u64 != if u64::from(i) + 1 == count { total - (count - 1) * each } else { each });
        if wrong {
            // A kept length that is not this file's: forgotten, and read once more from the first chunk.
            if kept.is_some() && chunks > 1 {
                files::remove(&cfg.state.join("chunklen"));
                return read(shell, cfg, name, from, len);
            }
            return Err("the file's chunks are not of one length: not stored by this shell".into());
        }
        part.fetched += more.len() as u16;
        data.extend(more.into_iter().flatten());
    }
    let skip = (from - u64::from(first) * each) as usize;
    let want = (until - from) as usize;
    part.bytes = data.get(skip..skip + want).ok_or("the chunks are shorter than the file's manifest says")?.to_vec();
    Ok(part)
}

/// The length of a chunk of each file a `read` has looked at: object to (generation, bytes). The state's
/// `chunklen`. It only saves fetching the first chunk again; a length that does not fit the file is not used.
fn chunk_lens(state: &Path) -> BTreeMap<u32, (u64, u64)> {
    let text = std::fs::read_to_string(state.join("chunklen")).unwrap_or_default();
    text.lines().filter_map(|l| {
        let mut f = l.split('\t');
        Some((f.next()?.parse().ok()?, (f.next()?.parse().ok()?, f.next()?.parse().ok()?)))
    }).collect()
}

/// A download that stopped: the chunks of one generation of one object that are whole in the side file, in
/// the clear. The state's `fetching`, written after every whole chunk.
#[derive(Clone, Copy)]
struct Fetching {
    object: u32,
    generation: u64,
    chunks: u16,
    bytes: u64,
    /// The length of the first chunk; every chunk but an object's last has it.
    first: u64,
}

fn fetching(state: &Path) -> Option<Fetching> {
    let text = std::fs::read_to_string(state.join("fetching")).ok()?;
    let mut f = text.trim_end().split('\t');
    Some(Fetching { object: f.next()?.parse().ok()?, generation: f.next()?.parse().ok()?, chunks: f.next()?.parse().ok()?, bytes: f.next()?.parse().ok()?, first: f.next()?.parse().ok()? })
}

fn save_fetching(state: &Path, a: &Fetching) -> Result<(), String> {
    // An older one only fetches more again: each chunk of the side file is opened again when it is taken up.
    files::replace_older_will_do(&state.join("fetching"), format!("{}\t{}\t{}\t{}\t{}\n", a.object, a.generation, a.chunks, a.bytes, a.first).as_bytes())
}

/// The side file as a download that stopped left it: cut to the whole chunks, each given to the opening as held.
/// The object is still checked as a whole at the end, so a side file that is not those chunks ends in a refusal.
fn take_up(partial: &Path, a: &Fetching, opening: &mut Opening, hash: &mut Sha256) -> Result<std::fs::File, String> {
    use std::io::{Read, Seek, SeekFrom};
    let io = |e: std::io::Error| format!("{}: {e}", partial.display());
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(partial).map_err(io)?;
    f.set_len(a.bytes).map_err(io)?;
    let (mut left, mut piece) = (a.bytes, vec![]);
    for i in 0..a.chunks {
        let len = if i + 1 < a.chunks { a.first.min(left) } else { left };
        piece.resize(usize::try_from(len).map_err(|_| "a chunk too long")?, 0);
        f.read_exact(&mut piece).map_err(io)?;
        opening.held(i, &piece).map_err(|_| "the chunks held are not this object's")?;
        hash.update(&piece);
        left -= len;
    }
    f.seek(SeekFrom::End(0)).map_err(io)?;
    Ok(f)
}

/// What [`pull`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pulled {
    pub checked: Checked,
    /// Written: name, object, generation, bytes.
    pub files: Vec<(String, u32, u64, u64)>,
    /// Of the written: files that had another name here. The old name and the new one.
    pub moved: Vec<(String, String)>,
    /// Of the written: files whose date the disk here did not take.
    pub undated: Vec<String>,
    /// Objects not written, and why.
    pub refused: Vec<(u32, String)>,
    /// Of the written: downloads an earlier run had begun and this one took up again.
    pub resumed: usize,
    /// Objects not fetched: the folder holds the file this state last fetched, at the generation the index holds.
    pub same: usize,
    /// Of those: taken as unchanged without reading them.
    pub unread: usize,
}

/// The file `name` under `to`, its folders made, with no link on the way.
fn target(to: &Path, name: &str) -> Result<PathBuf, String> {
    let mut path = to.to_path_buf();
    let parts: Vec<&str> = name.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        path.push(part);
        if !matches!(Path::new(part).components().next(), Some(Component::Normal(_))) {
            return Err("a name with a part that is not a plain name".into());
        }
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => return Err(format!("{} is a link", path.display())),
            Ok(m) if i + 1 < parts.len() && !m.is_dir() => return Err(format!("{} is not a folder", path.display())),
            Ok(m) if i + 1 == parts.len() && !m.is_file() => return Err(format!("{} is not a file", path.display())),
            Ok(_) => {}
            Err(_) if i + 1 < parts.len() => files::folders(&path).map_err(|e| format!("{}: {e}", path.display()))?,
            Err(_) => {}
        }
    }
    Ok(path)
}

/// The file `name` under `to`, if it is there as a plain file with no link on the way.
fn there(to: &Path, name: &str) -> Option<PathBuf> {
    let (mut path, parts) = (to.to_path_buf(), name.split('/').count());
    for (i, part) in name.split('/').enumerate() {
        path.push(part);
        let kind = std::fs::symlink_metadata(&path).ok()?.file_type();
        if !(if i + 1 == parts { kind.is_file() } else { kind.is_dir() }) {
            return None;
        }
    }
    name_ok(name).then_some(path)
}

/// The name a second file called `name` gets: `notes.txt` is `notes (object 7).txt`.
fn beside(name: &str, object: u32) -> String {
    let (folder, file) = name.rsplit_once('/').map_or(("", name), |_| name.split_at(name.rfind('/').map_or(0, |i| i + 1)));
    let (stem, end) = file.rfind('.').filter(|i| *i > 0).map_or((file, ""), |i| file.split_at(i));
    format!("{folder}{stem} (object {object}){end}")
}

/// Why a file in the folder is left as it is.
fn not_stored(path: &Path, object: u32, generation: u64) -> String {
    format!("{} has changes this device has not stored, and the node holds another version (object {object}, generation {generation}). Nothing was written over: move the file away and run `pull` again to have both", path.display())
}

/// Fetch every object the index holds into `to`, each under the name its manifest carries. An object is
/// written to a side file and takes its name only when it is whole: every chunk opened, as many as the manifest
/// names, under the root it names. It needs the key and nothing else of the state.
///
/// A file in `to` with bytes this state neither stored nor fetched is not written over: the object is refused and
/// named, and the owner moves the file away to have both.
///
/// Two devices that each stored a new file of one name made two objects. Both are written, one of them as
/// `name (object N)`, and a change to it is a change to that object. The plain name is for the file the stored folder
/// has, or else for the newer object: a node can list a deleted one again. The same for two names this disk takes for one
/// (`Photo.txt` and `photo.txt`). An object that has another name than before is moved.
pub fn pull(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, to: &Path) -> Result<Pulled, String> {
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    let mut findings = refresh(shell, &mut client, &mut index)?;
    removal_done(cfg, &mut index, &mut findings)?;
    save_index(cfg, &index)?;
    members::keep_up(shell, cfg, &mut client, &mut index)?;
    own_after_all(shell, cfg, &mut client, &index, &mut findings)?;
    let epochs = keys(cfg.state)?;
    files::folders(to).map_err(|e| format!("{}: {e}", to.display()))?;
    let partial = to.join(PARTIAL);
    let mut done = Pulled::default();
    let mut msg = vec![0u8; MSG_MAX];
    let mut chunk: Vec<u8> = vec![];
    // What earlier runs fetched: name to object, generation and the file's hash. It only saves fetching: a file
    // is left out when the index holds the same generation and the file in `to` still has that hash.
    let mut fetched = open_table(cfg.state, "fetched")?;
    let mut table = open_table(cfg.state, "table")?;
    let home = same_name(to).is_some_and(|p| stored_from(cfg.state) == Some(p));
    let mut reading = Reading::open(cfg.state, to, cfg.full);
    // The bytes of the files in the folder no row names, once they are asked for.
    let mut unnamed: Option<BTreeSet<[u8; 32]>> = None;

    // The object a download stopped in goes first: every object after it uses the same side file, and one that
    // is refused or fetched ahead of it would take away what there is to take up. If the index no longer holds
    // that object, what was left of it goes.
    let mut order: Vec<(u32, u64)> = index.known().iter().copied().filter(|k| k.0 < members::RESERVED).collect();
    match fetching(cfg.state).map(|a| order.iter().position(|k| k.0 == a.object)) {
        Some(Some(i)) => order[..=i].rotate_right(1),
        Some(None) => {
            files::remove(&cfg.state.join("fetching"));
            files::remove(&partial);
        }
        None => {}
    }
    for (object, held) in order {
        let have = fetched.of(object).chain(table.of(object)).find(|(_, r)| r.generation == held).map(|(n, r)| (n.clone(), r.sha));
        if let Some((name, sha)) = have {
            // Renamed here and not stored since: the old name does not come back, and `push` stores the new one.
            if home && sha != EMPTY && table.contains_key(&name) && there(to, &name).is_none() {
                let new = unnamed.get_or_insert_with(|| {
                    let (mut list, mut other) = (vec![], Passed::default());
                    let _ = files(to, "", &mut list, &mut other);
                    list.iter().filter(|(n, _)| !table.contains_key(n) && !fetched.contains_key(n)).filter_map(|(_, p)| digest(p).ok()).map(|d| d.0).collect()
                });
                if new.contains(&sha) {
                    done.same += 1;
                    continue;
                }
            }
            let path = to.join(&name);
            let plain = name_ok(&name) && std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
            let read = if plain { reading.read(&name, &path, Some(&sha)).ok() } else { None };
            if read.as_ref().is_some_and(|r| r.damaged) {
                done.refused.push((object, format!("{name}: {DAMAGED}")));
                continue;
            }
            // Before a file is written over, it is read, whatever this said.
            let here = read.map(|r| r.sha);
            if here == Some(sha) {
                if home && table.get(&name).is_some_and(|r| r.object == object && r.generation < held) {
                    // Fetched into another folder and put here by hand since.
                    table.insert(name, Row { object, generation: held, sha });
                    note_table(cfg.state, "table", &mut table)?;
                }
                done.same += 1;
                continue;
            }
            // Changed here: kept, and not fetched only to be refused.
            if here.is_some_and(|h| [&table, &fetched].iter().all(|t| t.get(&name).is_none_or(|r| r.sha != h))) {
                done.refused.push((object, not_stored(&path, object, held)));
                continue;
            }
        }
        // A download that stopped is taken up where its side file ends, if the object is still that generation.
        let mut from = fetching(cfg.state).filter(|a| a.object == object && a.chunks > 0 && std::fs::metadata(&partial).is_ok_and(|m| m.is_file() && m.len() >= a.bytes));
        let (mut follows, mut moved) = (false, None);
        let (whole, hash, resumed) = loop {
            let mut hash = Sha256::new();
            // An older generation than the index holds is refused by the download itself.
            let mut download = match &from {
                Some(a) => Download::resume(client, object, cfg.window, a.generation, a.chunks),
                None => Download::new(client, object, cfg.window),
            }
            .at_least(held);
            let mut state: Option<(Opening, String, u64, u64, Option<Date>)> = None;
            let mut file = None;
            let (mut written, mut tries) = (0u64, 0);
            let mut at = Fetching { object, generation: 0, chunks: 0, bytes: 0, first: 0 };
            chunk.clear();
            let result: Result<(), String> = loop {
                let s = match download.next(&mut msg) {
                    Ok(Some(s)) => s,
                    Ok(None) => break Ok(()),
                    Err(e) => break Err(why("not fetched", e)),
                };
                // A run that ends here, on a link that is down, leaves the side file and `fetching`.
                let (message, total) = ask(shell, &msg[..s.msg], &[])?;
                let (answer, data) = shell.answer[..total].split_at(message);
                match download.answer(answer, data) {
                    Ok(Got::Info { generation, manifest, .. }) => {
                        let mut stored = manifest.to_vec();
                        let place = Place { namespace: cfg.namespace, object, generation };
                        let namespace_key = match key_for(&epochs, &stored) {
                            Ok(k) => k,
                            Err(e) => break Err(e.into()),
                        };
                        let Ok((mut opening, m)) = Opening::new(namespace_key, &place, &mut stored) else { break Err("its manifest does not open with this key: not stored by a holder of it, or changed since".into()) };
                        let Some((len, name, date)) = manifest_read(m) else { break Err("its manifest is not one of this shell's".into()) };
                        // Numbers are not used again, so of two objects with one name the higher was stored
                        // later. The lower is one that was deleted, or another device's file of that name:
                        // the node can list a deleted object again at any time, and it opens.
                        if let Some(newer) = [&table, &fetched].iter().filter_map(|t| t.get(name)).map(|r| r.object).find(|o| *o > object && index.floor(*o) != 0).filter(|_| ![&table, &fetched].iter().any(|t| t.get(&beside(name, object)).is_some_and(|r| r.object == object))) {
                            break Err(format!("it is an older file of the name {name}, which is object {newer} now: deleted before and listed again, or stored by two devices. Not written over the newer one. If a device still has it, rename it there and `push`: it then comes under its own name"));
                        }
                        at.generation = generation;
                        file = Some(match &from {
                            Some(a) => match take_up(&partial, a, &mut opening, &mut hash) {
                                Ok(f) => {
                                    (written, at) = (a.bytes, *a);
                                    f
                                }
                                Err(e) => break Err(e),
                            },
                            None => files::create(&partial).map_err(|e| format!("{}: {e}", partial.display()))?,
                        });
                        state = Some((opening, name.to_string(), generation, len, date));
                    }
                    Ok(Got::Part { index: i, last, .. }) => {
                        chunk.extend_from_slice(data);
                        if last {
                            let (Some((opening, ..)), Some(f)) = (state.as_mut(), file.as_mut()) else { break Err("a chunk before the record".into()) };
                            let Ok(plain) = opening.chunk(i, &mut chunk) else { break Err(format!("chunk {i} does not open: not the bytes that were stored")) };
                            f.write_all(plain).and_then(|()| f.sync_data()).map_err(|e| format!("{}: {e}", partial.display()))?;
                            hash.update(plain);
                            written += plain.len() as u64;
                            // The chunk is on the disk before the state says so.
                            at = Fetching { chunks: i + 1, bytes: written, first: if i == 0 { plain.len() as u64 } else { at.first }, ..at };
                            save_fetching(cfg.state, &at)?;
                            chunk.clear();
                        }
                    }
                    Err(e) if again(&e, &mut tries) => {}
                    Err(hsp_client::Error::Stale { known, answered }) => break Err(format!("the node answers generation {answered}, and this device holds {known}: an older version. Not written")),
                    Err(e) => break Err(why("not fetched", e)),
                }
            };
            client = download.client();
            let whole = result.and_then(|()| {
                let (opening, name, generation, len, date) = state.ok_or("no record")?;
                opening.finish().map_err(|_| "the object is not whole: chunks are missing, or not the ones stored")?;
                if written != len {
                    return Err(format!("{written} bytes, and its manifest says {len}"));
                }
                let new: [u8; 32] = hash.clone().finalize().into();
                // A name another object has that the node still lists, with other bytes, or one this disk takes for the
                // same. A row the other table has a newer version of is out of date.
                let live = |r: &Row, name: &str| {
                    r.object != object && r.sha != new && index.floor(r.object) != 0
                        && !findings.iter().any(|f| matches!(f, Finding::Gone { object, .. } if *object == r.object))
                        && ![&table, &fetched].iter().any(|t| t.of(r.object).any(|(n, o)| n != name && o.generation > r.generation))
                };
                let taken = [&table, &fetched].iter().filter_map(|t| t.get(&name)).any(|r| live(r, &name));
                let taken = taken || !table.contains_key(&name) && !fetched.contains_key(&name) && there(to, &name).is_some_and(|p| digest(&p).is_ok_and(|d| d.0 != new) && table.iter().chain(fetched.iter()).any(|(n, r)| *n != name && files::one_file(&to.join(n), &p) && live(r, n)));
                // The newer of two objects has the name, as a deleted one can be listed again at any time: the older
                // file goes aside, noted before it is written over. Only a file the stored folder has keeps its name.
                let aside = fetched.get(&name).filter(|r| taken && r.object < object && !table.contains_key(&name) && live(r, &name)).cloned().map(|r| (beside(&name, r.object), r));
                let aside = aside.filter(|(n, r)| {
                    let is = |n: &str| there(to, n).and_then(|p| digest(&p).ok()).map(|d| d.0);
                    // Moved by a run that was cut off before it noted it: then only the other name is there.
                    let moved = is(n) == Some(r.sha) && std::fs::symlink_metadata(to.join(&name)).is_err();
                    name_ok(n) && (moved || is(&name) == Some(r.sha) && (is(n) == Some(r.sha) || std::fs::symlink_metadata(to.join(n)).is_err()))
                });
                let name = if taken && aside.is_none() { beside(&name, object) } else { name };
                if let Some((n, row)) = aside {
                    if there(to, &name).is_some() {
                        files::rename(&to.join(&name), &to.join(&n)).map_err(|e| format!("{}: {e}", to.join(&n).display()))?;
                    }
                    fetched.remove(&name);
                    fetched.insert(n.clone(), row);
                    note_table(cfg.state, "fetched", &mut fetched)?;
                    moved = Some((name.clone(), n));
                }
                if !name_ok(&name) {
                    return Err(format!("{name}: there are two files of the name, and it is too long to tell them apart"));
                }
                let path = target(to, &name)?;
                // What it would replace: a version this state stored or fetched, or these bytes. Anything else is a
                // change nobody has stored, and it stays.
                let here = match std::fs::symlink_metadata(&path) {
                    Ok(_) => Some(digest(&path).map_err(|e| format!("{}: {e}", path.display()))?.0),
                    Err(_) => None,
                };
                // The object's name before, and its file here if that is still the version this state knows.
                let before: Vec<(String, bool)> = table.of(object).chain(fetched.of(object)).filter(|(n, _)| **n != name).map(|(n, r)| (n.clone(), there(to, n).is_some_and(|p| digest(&p).is_ok_and(|d| d.0 == r.sha)))).collect();
                let old: BTreeSet<&str> = before.iter().filter(|b| b.1).map(|b| b.0.as_str()).collect();
                let respelled = old.iter().find(|n| files::one_file(&to.join(n), &path));
                let row = table.get(&name).map(|r| r.sha);
                if here.is_some_and(|h| h != new && Some(h) != row && respelled.is_none() && fetched.get(&name).is_none_or(|r| r.sha != h)) {
                    return Err(not_stored(&path, object, generation));
                }
                // The file is in the folder this state stores: the next change to it is a change to this version. A
                // side folder says nothing about the files in the stored one.
                follows = (row.is_some() || before.iter().any(|b| table.contains_key(&b.0))) && (home || here.is_some() && (here == row || here == Some(new)) || old.iter().any(|n| table.contains_key(*n)));
                if let Some(n) = respelled {
                    files::rename(&to.join(n), &path).map_err(|e| format!("{}: {e}", path.display()))?;
                }
                let f = file.take().ok_or("no file")?;
                // The same bytes that are there already keep the date they have here.
                let date = if here == Some(new) { std::fs::metadata(&path).ok().and_then(|m| Date::of(&m)) } else { date };
                if !give(&f, date) {
                    done.undated.push(name.clone());
                }
                f.sync_all().and_then(|()| files::rename(&partial, &path)).map_err(|e| format!("{}: {e}", path.display()))?;
                for n in old.iter().filter(|n| !files::one_file(&to.join(n), &path)) {
                    files::remove_from(to, &to.join(n));
                }
                if let Some(n) = old.iter().next() {
                    moved = Some((n.to_string(), name.clone()));
                }
                Ok((name, object, generation, len))
            });
            if from.is_some() && whole.is_err() {
                // The object was written meanwhile, or the side file is not its chunks: once more from the start.
                from = None;
                files::remove(&partial);
                continue;
            }
            break (whole, hash, from.is_some());
        };
        // Written or refused: nothing is left to take up. (A run that the link ended has returned above.)
        files::remove(&cfg.state.join("fetching"));
        match whole {
            Ok(f) => {
                // One row a name and one an object: the row of what this object or this name was before goes.
                let row = Row { object, generation: f.2, sha: hash.finalize().into() };
                if follows {
                    table.set(&f.0, row.clone());
                    note_table(cfg.state, "table", &mut table)?;
                }
                fetched.set(&f.0, row);
                note_table(cfg.state, "fetched", &mut fetched)?;
                done.files.push(f);
                done.moved.extend(moved);
                done.resumed += usize::from(resumed);
            }
            Err(e) => {
                files::remove(&partial);
                done.refused.push((object, e));
            }
        }
    }
    reading.save();
    done.unread = reading.unread;
    settle_table(cfg.state, "table", &mut table)?;
    settle_table(cfg.state, "fetched", &mut fetched)?;
    done.checked = Checked { findings, objects: index.len(), newest: index.newest(), behind: None, withheld: 0, records: None, schedule_changed: None, schedule_broken: None };
    Ok(done)
}

/// What a file a snapshot holds is against the node's state now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Since {
    /// The node holds the same version now.
    Same,
    /// Stored again since: the snapshot holds an older version.
    Changed,
    /// Not on the node now: deleted since.
    Deleted,
}

/// One file a snapshot holds ([`snapshot_files`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub name: String,
    pub object: u32,
    pub generation: u64,
    pub bytes: u64,
    pub since: Since,
}

/// What [`snapshot_files`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotFiles {
    pub files: Vec<Held>,
    /// Objects whose record this device cannot open, and why.
    pub refused: Vec<(u32, String)>,
    /// Files the node holds now that the snapshot does not: stored after it.
    pub newer: usize,
}

/// An object of a snapshot's listing: its number, its generation, and its name and bytes or why its record
/// does not open.
type Listed = (u32, u64, Result<(String, u64), String>);

/// What snapshot `number` holds, read from its listing alone: object, generation and the sealed record of each.
/// A snapshot does not change, so one listing is one view.
fn snapshot_listing(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, number: u8) -> Result<Vec<Listed>, String> {
    if number > 63 {
        return Err("a snapshot number is 0 to 63".into());
    }
    let epochs = keys(cfg.state)?;
    let mut msg = vec![0u8; MSG_MAX];
    let mut held = vec![];
    let (mut listing, mut tries) = (Listing::new(client.in_snapshot(number), 0), 0);
    while let Some(len) = listing.next(&mut msg).map_err(|e| why("the snapshot is not listed", e))? {
        let (message, _) = ask(shell, &msg[..len], &[])?;
        match listing.answer(&shell.answer[..message]) {
            Ok(page) => {
                for e in page.filter(|e| e.object < members::RESERVED) {
                    let mut sealed = e.manifest.to_vec();
                    let place = Place { namespace: cfg.namespace, object: e.object, generation: e.generation };
                    let record = match key_for(&epochs, &sealed) {
                        Err(e) => Err(e.to_string()),
                        Ok(key) => match Opening::new(key, &place, &mut sealed) {
                            Err(_) => Err("its manifest does not open with this key: not stored by a holder of it, or changed".to_string()),
                            Ok((_, m)) => manifest_read(m).map(|(len, n, _)| (n.to_string(), len)).ok_or_else(|| "its manifest is not one of this shell's".to_string()),
                        },
                    };
                    held.push((e.object, e.generation, record));
                }
            }
            Err(e) if again(&e, &mut tries) => {}
            Err(e) => return Err(why("the snapshot is not listed", e)),
        }
    }
    // The request numbers moved on; reads after this are of the current state again unless asked otherwise.
    *client = listing.client().now();
    Ok(held)
}

/// The files snapshot `number` holds and what each is against the node's state now: the same version, an
/// older one, or a file deleted since. For finding which snapshot has the file that is wanted, before
/// [`pull_snapshot`]. Reads two listings and no file: names and sizes come from the sealed records.
///
/// "Same" compares the object's number and generation. After a `restore` a generation's number can be used
/// again, so a file stored after a restore can read as the same when it is not; `verify --number` reads it.
pub fn snapshot_files(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, number: u8) -> Result<SnapshotFiles, String> {
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    save_index(cfg, &index)?;
    let now: BTreeMap<u32, u64> = index.known().iter().copied().filter(|k| k.0 < members::RESERVED).collect();
    let mut found = SnapshotFiles::default();
    let held = snapshot_listing(shell, cfg, &mut client, number)?;
    let there: BTreeSet<u32> = held.iter().map(|h| h.0).collect();
    found.newer = now.keys().filter(|o| !there.contains(o)).count();
    for (object, generation, record) in held {
        match record {
            Ok((name, bytes)) => {
                let since = match now.get(&object) {
                    Some(g) if *g == generation => Since::Same,
                    Some(_) => Since::Changed,
                    None => Since::Deleted,
                };
                found.files.push(Held { name, object, generation, bytes, since });
            }
            Err(e) => found.refused.push((object, e)),
        }
    }
    Ok(found)
}

/// What [`pull_snapshot`] wrote, or [`verify_snapshot`] read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FromSnapshot {
    /// Whole: name, object, generation, bytes. Written, by `pull_snapshot`.
    pub files: Vec<(String, u32, u64, u64)>,
    /// Of the written: files whose date the disk here did not take.
    pub undated: Vec<String>,
    /// Objects not whole or not opened, and why.
    pub refused: Vec<(u32, String)>,
    /// Bytes fetched, in the clear.
    pub bytes: u64,
    /// Objects the snapshot holds, of which a sample was read (all of them without one).
    pub of: usize,
}

/// The first `count` places of a shuffle of `order`, in their first order again.
fn draw<T: Ord>(order: &mut Vec<T>, count: usize, entropy: &mut dyn EntropySource) -> Result<(), String> {
    let count = count.min(order.len());
    for i in 0..count {
        let mut r = [0u8; 8];
        entropy.fill(&mut r).map_err(|_| "no random numbers")?;
        let j = i + (u64::from_le_bytes(r) % (order.len() - i) as u64) as usize;
        order.swap(i, j);
    }
    order.truncate(count);
    order.sort_unstable();
    Ok(())
}

/// Read files of snapshot `number` whole; with `to`, write each into that folder.
fn from_snapshot(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, number: u8, only: Option<&str>, sample: Option<(usize, &mut dyn EntropySource)>, to: Option<&Path>) -> Result<FromSnapshot, String> {
    let epochs = keys(cfg.state)?;
    let mut client = Client::new(cfg.namespace);
    let held = snapshot_listing(shell, cfg, &mut client, number)?;
    client = client.in_snapshot(number);
    let mut done = FromSnapshot::default();
    let mut order: Vec<u32> = vec![];
    for (object, _, record) in held {
        match (record, only) {
            (Ok((name, _)), Some(o)) if name != o => {}
            (Ok(_), _) => order.push(object),
            // With a name asked for, a record that does not open is not that file for this device.
            (Err(_), Some(_)) => {}
            (Err(e), None) => done.refused.push((object, e)),
        }
    }
    done.of = order.len() + done.refused.len();
    if let (Some(name), true) = (only, order.is_empty()) {
        return Err(format!("snapshot {number} holds no file named {name} that this device can open"));
    }
    if let (Some((count, entropy)), None) = (sample, only) {
        draw(&mut order, count, entropy)?;
    }
    let partial = to.map(|t| t.join(PARTIAL));
    let mut msg = vec![0u8; MSG_MAX];
    let mut chunk: Vec<u8> = vec![];
    for object in order {
        // No floor: an older generation than the index holds is what a snapshot is for.
        let mut download = Download::new(client, object, cfg.window);
        let mut state: Option<(Opening, String, u64, u64, Option<Date>)> = None;
        let mut file = None;
        let (mut read, mut tries) = (0u64, 0);
        chunk.clear();
        let result: Result<(), String> = loop {
            let s = match download.next(&mut msg) {
                Ok(Some(s)) => s,
                Ok(None) => break Ok(()),
                Err(e) => break Err(why("not fetched", e)),
            };
            let (message, total) = ask(shell, &msg[..s.msg], &[])?;
            let (answer, data) = shell.answer[..total].split_at(message);
            match download.answer(answer, data) {
                Ok(Got::Info { generation, manifest, .. }) => {
                    let mut stored = manifest.to_vec();
                    let place = Place { namespace: cfg.namespace, object, generation };
                    let namespace_key = match key_for(&epochs, &stored) {
                        Ok(k) => k,
                        Err(e) => break Err(e.into()),
                    };
                    let Ok((opening, m)) = Opening::new(namespace_key, &place, &mut stored) else { break Err("its manifest does not open with this key: not stored by a holder of it, or changed".into()) };
                    let Some((len, name, date)) = manifest_read(m) else { break Err("its manifest is not one of this shell's".into()) };
                    if let Some(p) = &partial {
                        file = Some(files::create(p).map_err(|e| format!("{}: {e}", p.display()))?);
                    }
                    state = Some((opening, name.to_string(), generation, len, date));
                }
                Ok(Got::Part { index: i, last, .. }) => {
                    chunk.extend_from_slice(data);
                    if last {
                        let Some((opening, ..)) = state.as_mut() else { break Err("a chunk before the record".into()) };
                        let Ok(plain) = opening.chunk(i, &mut chunk) else { break Err(format!("chunk {i} does not open: not the bytes that were stored")) };
                        if let (Some(f), Some(p)) = (file.as_mut(), &partial) {
                            f.write_all(plain).map_err(|e| format!("{}: {e}", p.display()))?;
                        }
                        read += plain.len() as u64;
                        chunk.clear();
                    }
                }
                Err(e) if again(&e, &mut tries) => {}
                Err(e) => break Err(why("not fetched", e)),
            }
        };
        client = download.client();
        let whole = result.and_then(|()| {
            let (opening, name, generation, len, date) = state.ok_or("no record")?;
            opening.finish().map_err(|_| "the object is not whole: chunks are missing, or not the ones stored")?;
            if read != len {
                return Err(format!("{read} bytes, and its manifest says {len}"));
            }
            if let (Some(to), Some(p)) = (to, &partial) {
                let path = target(to, &name)?;
                let f = file.take().ok_or("no file")?;
                if !give(&f, date) {
                    done.undated.push(name.clone());
                }
                f.sync_all().and_then(|()| files::rename(p, &path)).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            Ok((name, object, generation, len))
        });
        match whole {
            Ok(f) => {
                done.bytes += f.3;
                done.files.push(f);
            }
            Err(e) => {
                if let Some(p) = &partial {
                    files::remove(p);
                }
                done.refused.push((object, e));
            }
        }
    }
    Ok(done)
}

/// Fetch the files snapshot `number` holds into the folder `to`, which must be new or empty: every file as it
/// was when the snapshot was taken, the ones since changed or deleted too. With `only`, that one file.
///
/// - **Nothing is restored.** The volume, the index and the folder of `push` and `pull` are as they were. To
///   put an old file back, copy it into that folder and `push`.
/// - `to` must be new or empty, so that an old version is never written over a current file.
/// - Every chunk is opened with the namespace key, so a file written here is what a holder of the key
///   stored. That it is what the *snapshot's date* says rests on the node: a snapshot is not signed.
/// - A file stored under a key epoch this device does not hold is refused (a device that joined later).
/// - Any device that may read the namespace can do this, the owner's right is not needed: it reads only what
///   it could read when the snapshot was taken, or what its key opens.
pub fn pull_snapshot(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, number: u8, to: &Path, only: Option<&str>) -> Result<FromSnapshot, String> {
    if number > 63 {
        return Err("a snapshot number is 0 to 63".into());
    }
    files::folders(to).map_err(|e| format!("{}: {e}", to.display()))?;
    if std::fs::read_dir(to).map_err(|e| format!("{}: {e}", to.display()))?.next().is_some() {
        return Err(format!("{} is not empty: a snapshot's files go into a folder of their own, so that an old version is not written over a current file", to.display()));
    }
    from_snapshot(shell, cfg, number, only, None, Some(to))
}

/// What [`put_back`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PutBack {
    /// The file as the snapshot holds it: name, object, generation, bytes.
    pub from: (String, u32, u64, u64),
    /// The folder and the node already held those bytes: nothing was written or stored.
    pub same: bool,
    /// What the push after it did (empty when `same`).
    pub pushed: Pushed,
}

/// Put the file `name` back as snapshot `number` holds it: fetch it, write it into `folder` in place of the
/// file there (or where it was, if it was deleted), and `push`. The node then holds the old bytes as the
/// file's newest version; every other file stays as it is, on the node and in the folder.
///
/// - Not a restore: the volume is not rolled back, the owner's right is not needed, and other devices take
///   the file at their next `pull` as any new version.
/// - **A file in the folder with changes this device has not stored is not written over**: the command
///   stops and says so. A file the device last stored or fetched with the same bytes is replaced; the node
///   holds that version until the push, and a later snapshot holds it only if one was taken meanwhile.
/// - The push is the ordinary one: it stores every other changed file of the folder too, and holds back as
///   it always does.
/// - The old bytes are sealed again, under the newest key: a device that joined after the snapshot reads the
///   file from then on.
pub fn put_back(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, number: u8, name: &str, folder: &Path, entropy: &mut dyn EntropySource) -> Result<PutBack, String> {
    if !name_ok(name) {
        return Err(format!("{name} is not a name this shell stores"));
    }
    if !folder.is_dir() {
        return Err(format!("{} is not a folder", folder.display()));
    }
    let path = target(folder, name)?;
    // What the folder holds now, before anything is fetched.
    let here = match std::fs::symlink_metadata(&path) {
        Ok(_) => Some(digest(&path).map_err(|e| format!("{}: {e}", path.display()))?.0),
        Err(_) => None,
    };
    if let Some(sha) = here {
        let known = [open_table(cfg.state, "table")?, open_table(cfg.state, "fetched")?].iter().any(|t| t.get(name).is_some_and(|r| r.sha == sha));
        // Or the old file itself, put there by a run that ended before it was stored.
        let ours = std::fs::read_to_string(cfg.state.join("putting")).is_ok_and(|t| t.trim() == format!("{}\t{name}", hex(&sha)));
        if !known && !ours {
            return Err(format!("{} has changes this device has not stored: `push` first, or move the file away. Nothing was fetched", path.display()));
        }
    }
    // A place of this state's own, emptied first: what an earlier run left there is not a file of the folder.
    let side = cfg.state.join("putback");
    let _ = std::fs::remove_dir_all(&side);
    let got = pull_snapshot(shell, cfg, number, &side, Some(name));
    let done = (|| {
        let got = got?;
        if let Some((_, why)) = got.refused.first() {
            return Err(format!("{name} in snapshot {number}: {why}"));
        }
        let from = got.files.into_iter().next().ok_or("nothing was fetched")?;
        let fetched = target(&side, name)?;
        let sha = digest(&fetched).map_err(|e| format!("{}: {e}", fetched.display()))?.0;
        if here == Some(sha) && open_table(cfg.state, "table")?.get(name).is_some_and(|r| r.sha == sha) {
            return Ok(PutBack { from, same: true, pushed: Pushed::default() });
        }
        replace(&cfg.state.join("putting"), format!("{}\t{name}\n", hex(&sha)).as_bytes())?;
        // Beside the file first, then in its place in one step: a run that ends here leaves the file whole.
        let beside = path.with_file_name(PARTIAL);
        // With the date it was fetched with, which the push then stores again.
        let date = std::fs::metadata(&fetched).ok().and_then(|m| Date::of(&m));
        let dated = |f: std::fs::File| {
            give(&f, date);
            f.sync_all()
        };
        std::fs::copy(&fetched, &beside).and_then(|_| dated(std::fs::OpenOptions::new().write(true).open(&beside)?)).and_then(|()| files::rename(&beside, &path)).map_err(|e| {
            files::remove(&beside);
            format!("{}: {e}", path.display())
        })?;
        let pushed = push(shell, cfg, folder, entropy)?;
        files::remove(&cfg.state.join("putting"));
        Ok(PutBack { from, same: false, pushed })
    })();
    let _ = std::fs::remove_dir_all(&side);
    done
}

/// Read the files snapshot `number` holds and check each as [`verify`] does, writing nothing: every chunk
/// opens as the chunk it was stored as, and the file is as long as its record says. With `only`, the one
/// file of that name. With `sample`, that many files drawn at random.
///
/// This is the check that a snapshot can bring the files back, made before the day it is needed: a locked
/// snapshot that lists thirty days of files and can serve none of them reads as kept in every other check.
/// It costs a download of what is checked. It does not show that the snapshot is as old as it says.
pub fn verify_snapshot(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, number: u8, only: Option<&str>, sample: Option<(usize, &mut dyn EntropySource)>) -> Result<FromSnapshot, String> {
    from_snapshot(shell, cfg, number, only, sample, None)
}

/// What [`verify`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verified {
    pub checked: Checked,
    /// Whole on the node: name, object, generation, bytes.
    pub whole: Vec<(String, u32, u64, u64)>,
    /// Not whole, or not opened, and why.
    pub refused: Vec<(u32, String)>,
    /// Of the whole: files whose bytes are the ones this state stored or fetched at that generation.
    pub matched: usize,
    /// Of the whole: files this state stored or fetched at that generation with other bytes. After a restore a
    /// generation's number can be used again, so this is a finding for the owner, not proof of a fault.
    pub differs: Vec<String>,
    /// Bytes fetched, in the clear.
    pub bytes: u64,
    /// Objects the index holds, of which a sample was checked (all of them without one).
    pub of: usize,
}

/// Fetch every object the index holds and check it as `pull` does, writing nothing: every chunk opens as the
/// chunk it was stored as, the chunks are as many as the manifest names, and the bytes are as many as it says.
/// With `only`, the one file of that name. With `sample`, that many objects drawn at random and no more: a
/// check a large store can afford every day, which finds a fault in one object only with the chance of drawing it.
///
/// - It says what the node holds **now**. It is the owner's check that a backup can still be read, and it
///   costs a download of everything checked.
/// - An object under a key this device does not hold is refused, not passed.
/// - It changes the index (the listing is taken first, as every command does), and the table if the node stored an
///   upload whose answer never came; nothing else.
pub fn verify(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, only: Option<&str>, sample: Option<(usize, &mut dyn EntropySource)>) -> Result<Verified, String> {
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    let mut findings = refresh(shell, &mut client, &mut index)?;
    removal_done(cfg, &mut index, &mut findings)?;
    save_index(cfg, &index)?;
    members::keep_up(shell, cfg, &mut client, &mut index)?;
    own_after_all(shell, cfg, &mut client, &index, &mut findings)?;
    let epochs = keys(cfg.state)?;
    let (stored, fetched) = (open_table(cfg.state, "table")?, open_table(cfg.state, "fetched")?);
    let mut done = Verified::default();
    let mut msg = vec![0u8; MSG_MAX];
    let mut chunk: Vec<u8> = vec![];
    let mut order: Vec<(u32, u64)> = index.known().iter().copied().filter(|k| k.0 < members::RESERVED).collect();
    done.of = order.len();
    if let (Some((count, entropy)), None) = (sample, only) {
        draw(&mut order, count, entropy)?;
    }
    let mut seen = false;
    for (object, held) in order {
        // With `only`, the record alone first: an object of another name, or one that does not open, is passed over.
        if let Some(name) = only {
            if !chunks_of(shell, cfg, &mut client, &epochs, object, held, None, 0, 0).is_ok_and(|got| got.2 == name) {
                continue;
            }
        }
        let mut hash = Sha256::new();
        let mut download = Download::new(client, object, cfg.window).at_least(held);
        let mut state: Option<(Opening, String, u64, u64)> = None;
        let (mut read, mut tries) = (0u64, 0);
        chunk.clear();
        let result: Result<(), String> = loop {
            let s = match download.next(&mut msg) {
                Ok(Some(s)) => s,
                Ok(None) => break Ok(()),
                Err(e) => break Err(why("not read", e)),
            };
            let (message, total) = ask(shell, &msg[..s.msg], &[])?;
            let (answer, data) = shell.answer[..total].split_at(message);
            match download.answer(answer, data) {
                Ok(Got::Info { generation, manifest, .. }) => {
                    let mut sealed = manifest.to_vec();
                    let place = Place { namespace: cfg.namespace, object, generation };
                    let namespace_key = match key_for(&epochs, &sealed) {
                        Ok(k) => k,
                        Err(e) => break Err(e.into()),
                    };
                    let Ok((opening, m)) = Opening::new(namespace_key, &place, &mut sealed) else { break Err("its manifest does not open with this key: not stored by a holder of it, or changed since".into()) };
                    let Some((len, name, _)) = manifest_read(m) else { break Err("its manifest is not one of this shell's".into()) };
                    state = Some((opening, name.to_string(), generation, len));
                }
                Ok(Got::Part { index: i, last, .. }) => {
                    chunk.extend_from_slice(data);
                    if last {
                        let Some((opening, ..)) = state.as_mut() else { break Err("a chunk before the record".into()) };
                        let Ok(plain) = opening.chunk(i, &mut chunk) else { break Err(format!("chunk {i} does not open: not the bytes that were stored")) };
                        hash.update(plain);
                        read += plain.len() as u64;
                        chunk.clear();
                    }
                }
                Err(e) if again(&e, &mut tries) => {}
                Err(hsp_client::Error::Changed) => break Err("it was stored again while it was read: run again".into()),
                Err(hsp_client::Error::Stale { known, answered }) => break Err(format!("the node answers generation {answered}, and this device holds {known}: an older version")),
                Err(e) => break Err(why("not read", e)),
            }
        };
        client = download.client();
        let whole = result.and_then(|()| {
            let (opening, name, generation, len) = state.ok_or("no record")?;
            opening.finish().map_err(|_| "the object is not whole: chunks are missing, or not the ones stored")?;
            if read != len {
                return Err(format!("{read} bytes, and its manifest says {len}"));
            }
            Ok((name, object, generation, len))
        });
        match whole {
            Ok(f) => {
                seen = true;
                let sha: [u8; 32] = hash.finalize().into();
                // Both tables may hold the name; a row counts only for this object at this generation.
                let rows: Vec<&Row> = [&stored, &fetched].iter().filter_map(|t| t.get(&f.0)).filter(|r| r.object == object && r.generation == f.2).collect();
                if rows.iter().any(|r| r.sha != sha) {
                    done.differs.push(f.0.clone());
                } else if !rows.is_empty() {
                    done.matched += 1;
                }
                done.bytes += f.3;
                done.whole.push(f);
            }
            Err(e) => done.refused.push((object, e)),
        }
    }
    if let Some(name) = only {
        if !seen && done.refused.is_empty() {
            return Err(format!("no object this device can open is the file {name}"));
        }
    }
    done.checked = Checked { findings, objects: index.len(), newest: index.newest(), behind: None, withheld: 0, records: None, schedule_changed: None, schedule_broken: None };
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_description_is_read_as_it_was_written_or_not_at_all() {
        let date = Date::read(&[0, 0, 0, 0, 85, 108, 26, 208, 0, 0, 0, 5]);
        for d in [None, date] {
            let m = manifest_of("sub/a", 7, d);
            assert_eq!((m.len(), manifest_read(&m)), (9 + d.map_or(0, |_| Date::LEN) + 5, Some((7, "sub/a", d))));
            // Cut before the name, of another version, or with a name that is not one to write.
            assert!((0..=m.len() - 5).all(|n| manifest_read(&m[..n]).is_none()));
            assert!([0, 3, 255].iter().all(|v| manifest_read(&[&[*v], &m[1..]].concat()).is_none()));
            assert!(manifest_read(&manifest_of("../a", 7, d)).is_none());
        }
        // More than a second of nanoseconds.
        let mut m = manifest_of("a", 7, date);
        m[17] = 0xff;
        assert!(manifest_read(&m).is_none());
        let longest = manifest_of(&"n".repeat(NAME_MAX), u64::MAX, date).len() + MANIFEST_OVERHEAD;
        assert_eq!(longest, 669);
    }
}
